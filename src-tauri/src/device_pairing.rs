//! OS-keychain device credential storage, RFC 8628 desktop pairing via OneSay Rust SDK,
//! and `DeviceChannelController` Tauri lifecycle coordination.
//!
//! Reuse-first architecture:
//! - Control API requests (`create_device_pairing`, `poll_device_pairing`,
//!   `exchange_device_access_token`, optional `RevokeDevice`) go strictly through `onesay-sdk`
//!   (`OneSayControlClient` / `OneSayServerClient`) with `default-features = false`.
//! - On `tauri-shell`, `ReqwestControlTransport` injects the already-locked `reqwest` 0.13 +
//!   `rustls` 0.23 (`ring`) stack from `tauri-plugin-updater` (zero second TLS stack), validating
//!   every URL through `EndpointGuardPolicy` (`EndpointKind::ControlApi`), refusing `3xx`
//!   redirects, disabling ambient proxies, and enforcing streaming `max_response_bytes`.
//! - Persistent credentials use native OS Credential Manager (Windows) and Keychain (macOS) via
//!   `keyring` (`windows-native` / `apple-native` only). Linux intentionally carries NO `keyring`,
//!   `secret-service`, or D-Bus dependency and fails closed (`UnsupportedPlatform`).
//! - All pairing expirations use monotonic `std::time::Instant` derived from server `expires_in`
//!   (zero system-clock `SystemTime` expiry refusals).
//! - Region/Production readiness: every endpoint comes from the active validated region profile's
//!   `control_api_url` / `EndpointGuardPolicy`; zero hardcoded hosts, regions, or credentials.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onesay_sdk::control::generated_models::{
    DevicePairingPollRequest, DevicePairingPollResource, DevicePairingSessionResource,
    DevicePairingStartRequest,
};
use onesay_sdk::control::generated_spec::{OneSayEnvironment, OneSayOperationId};
use onesay_sdk::control::{
    CallOptions, HttpTransport, OneSayClientConfig, OneSayControlClient, OneSayError,
    OneSayServerClient,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::computer_use_host::channel::{
    current_platform_tag, DeviceChannelState, DeviceTokenError, DeviceTokenSource,
};
use crate::endpoint_guard::{EndpointGuardError, EndpointGuardPolicy, EndpointKind};

/// OS credential store service name for OneSay Desktop paired device credentials.
pub const KEYRING_SERVICE_NAME: &str = "com.onesay.agent.desktop.device";

/// Tauri event emitted strictly to the local `"main"` settings window whenever pairing or
/// device-channel status changes.
pub const DEVICE_PAIRING_STATE_EVENT: &str = "desktop://device-pairing-state";

/// Application type reported during RFC 8628 pairing (Protocol 9 `desktop_app`).
pub const DESKTOP_APPLICATION_TYPE: &str = "desktop_app";

/// Whether this compiled target supports native OS keychain storage (Windows Credential Manager
/// and macOS Keychain only; Linux fails closed without secret-service/D-Bus).
pub const OS_KEYRING_SUPPORTED: bool = cfg!(any(windows, target_os = "macos"));

/// Bounds on pairing poll intervals and monotonic session lifetime (seconds).
pub const MIN_POLL_INTERVAL_SECS: u64 = 2;
pub const MAX_POLL_INTERVAL_SECS: u64 = 30;
pub const DEFAULT_PAIRING_TTL_SECS: u64 = 600;
pub const MAX_PAIRING_TTL_SECS: u64 = 3600;
pub const PAIRING_HTTP_TIMEOUT: Duration = Duration::from_secs(20);

/// Event payload pushed to `"main"` settings window and returned by pairing IPC commands.
/// Contains strictly non-secret metadata — NEVER `device_secret`, `device_code`, or access tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePairingPhase {
    Unpaired,
    Pairing,
    Paired,
    Denied,
    Expired,
    Revoked,
    Unsupported,
    Error,
}

/// Sanitized pairing + device channel status snapshot safe to render in the local Settings window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePairingStatus {
    pub phase: DevicePairingPhase,
    pub region_id: String,
    pub keyring_supported: bool,
    pub device_id: Option<String>,
    pub environment_id: Option<String>,
    pub project_id: Option<String>,
    pub channel_state: DeviceChannelState,
    pub user_code: Option<String>,
    pub verification_uri: Option<String>,
    pub verification_uri_complete: Option<String>,
    pub expires_in_secs: Option<u64>,
    pub poll_interval_secs: Option<u64>,
    pub error_code: Option<String>,
}

impl DevicePairingStatus {
    pub fn unpaired(
        region_id: impl Into<String>,
        keyring_supported: bool,
        channel_state: DeviceChannelState,
    ) -> Self {
        Self {
            phase: if keyring_supported {
                DevicePairingPhase::Unpaired
            } else {
                DevicePairingPhase::Unsupported
            },
            region_id: region_id.into(),
            keyring_supported,
            device_id: None,
            environment_id: None,
            project_id: None,
            channel_state,
            user_code: None,
            verification_uri: None,
            verification_uri_complete: None,
            expires_in_secs: None,
            poll_interval_secs: None,
            error_code: if keyring_supported {
                None
            } else {
                Some("keyring_unsupported".to_string())
            },
        }
    }
}

/// Persisted paired-device credential stored exclusively inside the native OS keychain.
/// Never serialized to plaintext JSON preference files, logs, or webview IPC payloads.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredDeviceCredential {
    pub device_id: String,
    pub device_secret: String,
    pub region_id: String,
    pub environment_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub control_api_url: String,
}

impl fmt::Debug for StoredDeviceCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredDeviceCredential")
            .field("device_id", &self.device_id)
            .field("device_secret", &"[REDACTED]")
            .field("region_id", &self.region_id)
            .field("environment_id", &self.environment_id)
            .field("project_id", &self.project_id)
            .field("control_api_url", &self.control_api_url)
            .finish()
    }
}

impl StoredDeviceCredential {
    /// Validates every field before persistence or use (rejects empty secrets, control chars,
    /// cross-region mismatches, and non-allowlisted Control URLs).
    pub fn validate(
        &self,
        expected_region_id: &str,
        guard: &EndpointGuardPolicy,
    ) -> Result<(), CredentialStoreError> {
        validate_region_id(expected_region_id)?;
        if self.region_id != expected_region_id {
            return Err(CredentialStoreError::InvalidCredential(
                "stored credential region does not match requested region".to_string(),
            ));
        }
        if !is_safe_token_field(&self.device_id, 128) {
            return Err(CredentialStoreError::InvalidCredential(
                "invalid device_id".to_string(),
            ));
        }
        if !is_safe_token_field(&self.device_secret, 2048) {
            return Err(CredentialStoreError::InvalidCredential(
                "invalid device_secret".to_string(),
            ));
        }
        if !is_safe_token_field(&self.environment_id, 128) {
            return Err(CredentialStoreError::InvalidCredential(
                "invalid environment_id".to_string(),
            ));
        }
        if let Some(project_id) = &self.project_id {
            if !is_safe_token_field(project_id, 128) {
                return Err(CredentialStoreError::InvalidCredential(
                    "invalid project_id".to_string(),
                ));
            }
        }
        guard
            .validate_url(EndpointKind::ControlApi, &self.control_api_url)
            .map_err(|_| {
                CredentialStoreError::InvalidCredential(
                    "control_api_url failed endpoint guard validation".to_string(),
                )
            })?;
        Ok(())
    }
}

fn is_safe_token_field(value: &str, max_len: usize) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.len() == value.len()
        && trimmed.len() <= max_len
        && trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Validates a region identifier and returns the canonical OS keychain account name.
pub fn validate_region_id(region_id: &str) -> Result<&str, CredentialStoreError> {
    if region_id.is_empty()
        || region_id.len() > 64
        || !region_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(CredentialStoreError::InvalidRegionId(
            "region_id must match [a-z0-9_-]{1,64}".to_string(),
        ));
    }
    Ok(region_id)
}

/// Canonical OS keychain account key for a region (`region:<region_id>`).
pub fn keyring_account_key(region_id: &str) -> Result<String, CredentialStoreError> {
    let valid = validate_region_id(region_id)?;
    Ok(format!("region:{valid}"))
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CredentialStoreError {
    #[error("OS credential storage is not supported on this platform")]
    UnsupportedPlatform,
    #[error("invalid region identifier: {0}")]
    InvalidRegionId(String),
    #[error("invalid stored device credential: {0}")]
    InvalidCredential(String),
    #[error("OS credential store access failed")]
    BackendFailure,
    #[error("stored credential payload is corrupted")]
    CorruptedEntry,
}

/// Abstract OS credential store seam (native Windows/macOS keyring in production,
/// isolated in-memory store in unit tests so tests never touch host credentials).
pub trait DeviceCredentialStore: Send + Sync {
    fn is_supported(&self) -> bool;
    fn load(&self, region_id: &str)
        -> Result<Option<StoredDeviceCredential>, CredentialStoreError>;
    fn save(&self, credential: &StoredDeviceCredential) -> Result<(), CredentialStoreError>;
    fn delete(&self, region_id: &str) -> Result<(), CredentialStoreError>;
}

/// Production OS keychain store: Windows Credential Manager & macOS Keychain via `keyring`;
/// strictly fail-closed `UnsupportedPlatform` on Linux (zero secret-service / D-Bus dependency).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeyringStore;

impl OsKeyringStore {
    pub const fn new() -> Self {
        Self
    }
}

impl DeviceCredentialStore for OsKeyringStore {
    fn is_supported(&self) -> bool {
        OS_KEYRING_SUPPORTED
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn load(
        &self,
        region_id: &str,
    ) -> Result<Option<StoredDeviceCredential>, CredentialStoreError> {
        let account = keyring_account_key(region_id)?;
        let entry = keyring::Entry::new(KEYRING_SERVICE_NAME, &account)
            .map_err(|_| CredentialStoreError::BackendFailure)?;
        match entry.get_password() {
            Ok(raw) => {
                let parsed: StoredDeviceCredential =
                    serde_json::from_str(&raw).map_err(|_| CredentialStoreError::CorruptedEntry)?;
                Ok(Some(parsed))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(CredentialStoreError::BackendFailure),
        }
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    fn load(
        &self,
        region_id: &str,
    ) -> Result<Option<StoredDeviceCredential>, CredentialStoreError> {
        let _ = validate_region_id(region_id)?;
        Err(CredentialStoreError::UnsupportedPlatform)
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn save(&self, credential: &StoredDeviceCredential) -> Result<(), CredentialStoreError> {
        let account = keyring_account_key(&credential.region_id)?;
        let encoded =
            serde_json::to_string(credential).map_err(|_| CredentialStoreError::BackendFailure)?;
        let entry = keyring::Entry::new(KEYRING_SERVICE_NAME, &account)
            .map_err(|_| CredentialStoreError::BackendFailure)?;
        entry
            .set_password(&encoded)
            .map_err(|_| CredentialStoreError::BackendFailure)
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    fn save(&self, credential: &StoredDeviceCredential) -> Result<(), CredentialStoreError> {
        let _ = validate_region_id(&credential.region_id)?;
        Err(CredentialStoreError::UnsupportedPlatform)
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn delete(&self, region_id: &str) -> Result<(), CredentialStoreError> {
        let account = keyring_account_key(region_id)?;
        let entry = keyring::Entry::new(KEYRING_SERVICE_NAME, &account)
            .map_err(|_| CredentialStoreError::BackendFailure)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(CredentialStoreError::BackendFailure),
        }
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    fn delete(&self, region_id: &str) -> Result<(), CredentialStoreError> {
        let _ = validate_region_id(region_id)?;
        Err(CredentialStoreError::UnsupportedPlatform)
    }
}

/// Isolated in-memory credential store for deterministic tests (never writes to host OS keyring).
#[derive(Debug)]
pub struct InMemoryCredentialStore {
    supported: bool,
    entries: Mutex<BTreeMap<String, StoredDeviceCredential>>,
}

impl Default for InMemoryCredentialStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryCredentialStore {
    pub fn new() -> Self {
        Self {
            supported: true,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn unsupported() -> Self {
        Self {
            supported: false,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl DeviceCredentialStore for InMemoryCredentialStore {
    fn is_supported(&self) -> bool {
        self.supported
    }

    fn load(
        &self,
        region_id: &str,
    ) -> Result<Option<StoredDeviceCredential>, CredentialStoreError> {
        let account = keyring_account_key(region_id)?;
        if !self.supported {
            return Err(CredentialStoreError::UnsupportedPlatform);
        }
        let guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        Ok(guard.get(&account).cloned())
    }

    fn save(&self, credential: &StoredDeviceCredential) -> Result<(), CredentialStoreError> {
        let account = keyring_account_key(&credential.region_id)?;
        if !self.supported {
            return Err(CredentialStoreError::UnsupportedPlatform);
        }
        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        guard.insert(account, credential.clone());
        Ok(())
    }

    fn delete(&self, region_id: &str) -> Result<(), CredentialStoreError> {
        let account = keyring_account_key(region_id)?;
        if !self.supported {
            return Err(CredentialStoreError::UnsupportedPlatform);
        }
        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        guard.remove(&account);
        Ok(())
    }
}

/// Errors produced by pairing operations; all Display strings are safe outward messages free of
/// secrets or upstream project codenames (`X4`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DevicePairingError {
    #[error("OS credential storage is not supported on this platform")]
    KeyringUnsupported,
    #[error("credential store error: {0}")]
    CredentialStore(#[from] CredentialStoreError),
    #[error("endpoint guard rejected URL: {0}")]
    EndpointGuard(#[from] EndpointGuardError),
    #[error("device pairing request failed ({code})")]
    ControlApi { code: String },
    #[error("device pairing response was invalid ({reason})")]
    InvalidResponse { reason: String },
    #[error("no active device pairing session for region '{region_id}'")]
    NoActiveSession { region_id: String },
    #[error("device pairing session expired")]
    Expired,
}

impl DevicePairingError {
    pub fn error_code(&self) -> &str {
        match self {
            Self::KeyringUnsupported => "keyring_unsupported",
            Self::CredentialStore(CredentialStoreError::UnsupportedPlatform) => {
                "keyring_unsupported"
            }
            Self::CredentialStore(_) => "keyring_error",
            Self::EndpointGuard(_) => "endpoint_rejected",
            Self::ControlApi { code } => code.as_str(),
            Self::InvalidResponse { .. } => "invalid_pairing_response",
            Self::NoActiveSession { .. } => "no_active_pairing",
            Self::Expired => "pairing_expired",
        }
    }
}

/// Active RFC 8628 pairing session tracked strictly with a monotonic deadline (`Instant`),
/// obeying the zero client-clock expiry rule.
#[derive(Clone)]
pub struct ActivePairingSession {
    pub region_id: String,
    pub control_api_url: String,
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub poll_interval: Duration,
    pub deadline: Instant,
}

impl fmt::Debug for ActivePairingSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActivePairingSession")
            .field("region_id", &self.region_id)
            .field("control_api_url", &self.control_api_url)
            .field("device_code", &"[REDACTED]")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("poll_interval", &self.poll_interval)
            .finish()
    }
}

impl ActivePairingSession {
    pub fn remaining_secs(&self, now: Instant) -> u64 {
        self.deadline.saturating_duration_since(now).as_secs()
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.deadline
    }

    /// Returns the verified URL to hand to the system browser (`verification_uri_complete` if
    /// present, otherwise `verification_uri`).
    pub fn browser_verification_url(&self) -> &str {
        if !self.verification_uri_complete.is_empty() {
            &self.verification_uri_complete
        } else {
            &self.verification_uri
        }
    }
}

/// Result of one RFC 8628 poll step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingPollStep {
    Pending {
        next_interval: Duration,
    },
    Claimed(StoredDeviceCredential),
    Denied,
    Expired,
    /// Control rejected `device_code` as unknown/invalid (`pairing_code_invalid`); terminal.
    InvalidCode,
}

/// Normalizes a Control API base URL for `OneSayEnvironment::custom` after enforcing
/// `EndpointGuardPolicy` (`EndpointKind::ControlApi`).
pub fn validated_sdk_environment(
    guard: &EndpointGuardPolicy,
    control_api_url: &str,
) -> Result<(OneSayEnvironment, String), DevicePairingError> {
    let validated = guard.validate_url(EndpointKind::ControlApi, control_api_url)?;
    let env = OneSayEnvironment::custom(&validated.normalized_url).map_err(|_| {
        DevicePairingError::InvalidResponse {
            reason: "control_api_url rejected by SDK environment".to_string(),
        }
    })?;
    let base = env.base_url().to_string();
    Ok((env, base))
}

/// Validates RFC 8628 verification URLs returned by Control through `EndpointGuardPolicy`
/// (`EndpointKind::Workspace`) and requires matching origin when `verification_uri_complete` is
/// supplied.
pub fn validate_verification_urls(
    guard: &EndpointGuardPolicy,
    verification_uri: &str,
    verification_uri_complete: &str,
) -> Result<(String, String), DevicePairingError> {
    let base = guard.validate_url(EndpointKind::Workspace, verification_uri.trim())?;
    let complete_trimmed = verification_uri_complete.trim();
    if complete_trimmed.is_empty() {
        return Ok((base.normalized_url.clone(), base.normalized_url));
    }
    let complete = guard.validate_url(EndpointKind::Workspace, complete_trimmed)?;
    let base_parsed =
        Url::parse(&base.normalized_url).map_err(|_| DevicePairingError::InvalidResponse {
            reason: "verification_uri invalid".to_string(),
        })?;
    let complete_parsed =
        Url::parse(&complete.normalized_url).map_err(|_| DevicePairingError::InvalidResponse {
            reason: "verification_uri_complete invalid".to_string(),
        })?;
    if base_parsed.origin() != complete_parsed.origin() {
        return Err(DevicePairingError::InvalidResponse {
            reason: "verification_uri_complete origin mismatch".to_string(),
        });
    }
    Ok((base.normalized_url, complete.normalized_url))
}

fn sanitize_sdk_error_code(err: &OneSayError) -> String {
    let candidate = if !err.raw_code.is_empty() {
        err.raw_code.as_str()
    } else if let Some(code) = err.code {
        code.wire_code()
    } else {
        "control_api_error"
    };
    let clean: String = candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.' || *c == '-')
        .take(64)
        .collect();
    if clean.is_empty() {
        "control_api_error".to_string()
    } else {
        clean
    }
}

/// Classifies whether an SDK error from `POST /v1/device-access-tokens` indicates permanent
/// revocation / inactive credential vs transient network/server unavailability.
pub fn is_device_revocation_error(err: &OneSayError) -> bool {
    let code = err.raw_code.as_str();
    if matches!(
        code,
        "device_revoked"
            | "credential_revoked"
            | "credential_inactive"
            | "credential_expired"
            | "principal_inactive"
            | "grant_missing"
    ) {
        return true;
    }
    matches!(err.status, Some(401) | Some(403))
        && matches!(
            code,
            "token_invalid" | "authentication_required" | "unauthorized" | "forbidden"
        )
}

fn clamp_poll_interval(raw: i32) -> Duration {
    let secs = if raw <= 0 {
        MIN_POLL_INTERVAL_SECS
    } else {
        (raw as u64).clamp(MIN_POLL_INTERVAL_SECS, MAX_POLL_INTERVAL_SECS)
    };
    Duration::from_secs(secs)
}

fn clamp_pairing_ttl(raw: i32) -> Duration {
    let secs = if raw <= 0 {
        DEFAULT_PAIRING_TTL_SECS
    } else {
        (raw as u64).clamp(1, MAX_PAIRING_TTL_SECS)
    };
    Duration::from_secs(secs)
}

/// Pure, transport-injectable RFC 8628 pairing & token-exchange service built directly on
/// `onesay-sdk` (`OneSayControlClient` for anonymous pairing & bearer calls, `OneSayServerClient`
/// strictly for `POST /v1/device-access-tokens` which authenticates with Control's `osp_*`
/// `device_secret` per `specs/credentials/credentials.yaml`).
#[derive(Clone)]
pub struct DesktopPairingService {
    store: Arc<dyn DeviceCredentialStore>,
    transport: Arc<dyn HttpTransport>,
}

impl DesktopPairingService {
    pub fn new(store: Arc<dyn DeviceCredentialStore>, transport: Arc<dyn HttpTransport>) -> Self {
        Self { store, transport }
    }

    pub fn store(&self) -> &Arc<dyn DeviceCredentialStore> {
        &self.store
    }

    pub fn is_keyring_supported(&self) -> bool {
        self.store.is_supported()
    }

    fn sdk_config(&self, env: OneSayEnvironment) -> OneSayClientConfig {
        OneSayClientConfig::new()
            .with_environment(env)
            .with_transport(Arc::clone(&self.transport))
            .with_default_timeout(PAIRING_HTTP_TIMEOUT)
    }

    /// Loads and validates a stored credential for `region_id`, failing closed on corruption or
    /// mismatched endpoint guard policy.
    pub fn load_credential(
        &self,
        region_id: &str,
        guard: &EndpointGuardPolicy,
    ) -> Result<Option<StoredDeviceCredential>, CredentialStoreError> {
        let Some(cred) = self.store.load(region_id)? else {
            return Ok(None);
        };
        cred.validate(region_id, guard)?;
        Ok(Some(cred))
    }

    /// Starts an RFC 8628 desktop pairing session (`application_type = "desktop_app"`) against the
    /// active region's validated `control_api_url` using `OneSayControlClient::anonymous`.
    pub fn start_pairing_at(
        &self,
        guard: &EndpointGuardPolicy,
        region_id: &str,
        control_api_url: &str,
        install_id: &str,
        now: Instant,
    ) -> Result<ActivePairingSession, DevicePairingError> {
        if !self.store.is_supported() {
            return Err(DevicePairingError::KeyringUnsupported);
        }
        validate_region_id(region_id)?;
        let (env, normalized_control) = validated_sdk_environment(guard, control_api_url)?;
        let client = OneSayControlClient::anonymous(self.sdk_config(env)).map_err(|err| {
            DevicePairingError::ControlApi {
                code: sanitize_sdk_error_code(&err),
            }
        })?;
        let req = DevicePairingStartRequest {
            hardware_id: install_id.trim().to_string(),
            board_family: current_platform_tag().to_string(),
            model: format!("OneSay Desktop ({})", current_platform_tag()),
            gateway_host: None,
            firmware_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            hardware_variant: None,
            application_type: Some(DESKTOP_APPLICATION_TYPE.to_string()),
        };
        let resp = client.create_device_pairing(&req, None).map_err(|err| {
            DevicePairingError::ControlApi {
                code: sanitize_sdk_error_code(&err),
            }
        })?;
        self.build_active_session(guard, region_id, &normalized_control, resp.data, now)
    }

    fn build_active_session(
        &self,
        guard: &EndpointGuardPolicy,
        region_id: &str,
        normalized_control: &str,
        resource: DevicePairingSessionResource,
        now: Instant,
    ) -> Result<ActivePairingSession, DevicePairingError> {
        if !is_safe_token_field(&resource.device_code, 512) {
            return Err(DevicePairingError::InvalidResponse {
                reason: "missing or invalid device_code".to_string(),
            });
        }
        let user_code = resource.user_code.trim().to_string();
        if user_code.is_empty() || user_code.len() > 64 {
            return Err(DevicePairingError::InvalidResponse {
                reason: "missing or invalid user_code".to_string(),
            });
        }
        let (verification_uri, verification_uri_complete) = validate_verification_urls(
            guard,
            &resource.verification_uri,
            &resource.verification_uri_complete,
        )?;
        let ttl = clamp_pairing_ttl(resource.expires_in);
        let poll_interval = clamp_poll_interval(resource.interval);
        Ok(ActivePairingSession {
            region_id: region_id.to_string(),
            control_api_url: normalized_control.to_string(),
            device_code: resource.device_code,
            user_code,
            verification_uri,
            verification_uri_complete,
            poll_interval,
            deadline: now + ttl,
        })
    }

    /// Executes one RFC 8628 poll against Control via `OneSayControlClient::poll_device_pairing`.
    /// Checks monotonic deadline BEFORE hitting the wire (zero system-clock expiry checks).
    pub fn poll_pairing_once_at(
        &self,
        guard: &EndpointGuardPolicy,
        session: &ActivePairingSession,
        now: Instant,
    ) -> Result<PairingPollStep, DevicePairingError> {
        if session.is_expired(now) {
            return Ok(PairingPollStep::Expired);
        }
        let (env, normalized_control) = validated_sdk_environment(guard, &session.control_api_url)?;
        let client = OneSayControlClient::anonymous(self.sdk_config(env)).map_err(|err| {
            DevicePairingError::ControlApi {
                code: sanitize_sdk_error_code(&err),
            }
        })?;
        let req = DevicePairingPollRequest {
            device_code: session.device_code.clone(),
        };
        let resp = match client.poll_device_pairing(&req, None) {
            Ok(ok) => ok,
            Err(err) => {
                // RFC 8628 slow_down / Control rate_limited / HTTP 429: back off without failing.
                if err.raw_code == "slow_down"
                    || err.raw_code == "rate_limited"
                    || err.status == Some(429)
                {
                    let next = match err.retry_after_ms {
                        Some(ms) if ms > 0 => Duration::from_millis(ms).clamp(
                            Duration::from_secs(MIN_POLL_INTERVAL_SECS),
                            Duration::from_secs(MAX_POLL_INTERVAL_SECS),
                        ),
                        _ => (session.poll_interval + Duration::from_secs(5))
                            .min(Duration::from_secs(MAX_POLL_INTERVAL_SECS)),
                    };
                    return Ok(PairingPollStep::Pending {
                        next_interval: next,
                    });
                }
                // Control returns HTTP 410 / `pairing_session_expired` once expired, revoked,
                // or already delivered (one-shot ciphertext wiped).
                if err.raw_code == "expired_token"
                    || err.raw_code == "pairing_expired"
                    || err.raw_code == "pairing_session_expired"
                    || err.status == Some(410)
                {
                    return Ok(PairingPollStep::Expired);
                }
                if err.raw_code == "access_denied" || err.raw_code == "pairing_denied" {
                    return Ok(PairingPollStep::Denied);
                }
                // Control returns `pairing_code_invalid` when `device_code` is unknown/invalid;
                // terminal so the poller stops immediately instead of retrying until deadline.
                if err.raw_code == "pairing_code_invalid" {
                    return Ok(PairingPollStep::InvalidCode);
                }
                return Err(DevicePairingError::ControlApi {
                    code: sanitize_sdk_error_code(&err),
                });
            }
        };
        self.handle_poll_resource(guard, session, &normalized_control, resp.data)
    }

    fn handle_poll_resource(
        &self,
        guard: &EndpointGuardPolicy,
        session: &ActivePairingSession,
        normalized_control: &str,
        resource: DevicePairingPollResource,
    ) -> Result<PairingPollStep, DevicePairingError> {
        match resource.status.trim().to_ascii_lowercase().as_str() {
            "pending" | "authorization_pending" => Ok(PairingPollStep::Pending {
                next_interval: clamp_poll_interval(resource.interval),
            }),
            "slow_down" => {
                let base = clamp_poll_interval(resource.interval);
                let next = (base + Duration::from_secs(5))
                    .min(Duration::from_secs(MAX_POLL_INTERVAL_SECS));
                Ok(PairingPollStep::Pending {
                    next_interval: next,
                })
            }
            "denied" | "revoked" | "cancelled" => Ok(PairingPollStep::Denied),
            "expired" => Ok(PairingPollStep::Expired),
            // Real Control API transitions `claimed -> delivered` and returns `"delivered"` on
            // the one-shot credential delivery response (`specs/openapi/public.yaml`
            // `DevicePairingPollResource.status`). Accept both `"claimed"` and `"delivered"`.
            "claimed" | "delivered" => {
                let device_id =
                    resource
                        .device_id
                        .ok_or_else(|| DevicePairingError::InvalidResponse {
                            reason: "claimed response missing device_id".to_string(),
                        })?;
                let device_secret =
                    resource
                        .device_secret
                        .ok_or_else(|| DevicePairingError::InvalidResponse {
                            reason: "claimed response missing device_secret".to_string(),
                        })?;
                let environment_id =
                    resource
                        .environment_id
                        .ok_or_else(|| DevicePairingError::InvalidResponse {
                            reason: "claimed response missing environment_id".to_string(),
                        })?;
                // If Control returned a control_api_url, verify it passes EndpointGuardPolicy AND
                // matches the active region's origin so a pairing response cannot redirect the
                // desktop to a different host or region.
                if let Some(returned_url) = resource.control_api_url.as_deref() {
                    let (_, returned_norm) = validated_sdk_environment(guard, returned_url)?;
                    let expected_parsed = Url::parse(normalized_control).map_err(|_| {
                        DevicePairingError::InvalidResponse {
                            reason: "region control_api_url invalid".to_string(),
                        }
                    })?;
                    let returned_parsed = Url::parse(&returned_norm).map_err(|_| {
                        DevicePairingError::InvalidResponse {
                            reason: "returned control_api_url invalid".to_string(),
                        }
                    })?;
                    if expected_parsed.origin() != returned_parsed.origin() {
                        return Err(DevicePairingError::InvalidResponse {
                            reason: "returned control_api_url origin mismatch".to_string(),
                        });
                    }
                }
                let cred = StoredDeviceCredential {
                    device_id,
                    device_secret,
                    region_id: session.region_id.clone(),
                    environment_id,
                    project_id: resource.project_id.filter(|s| !s.trim().is_empty()),
                    control_api_url: normalized_control.to_string(),
                };
                cred.validate(&session.region_id, guard)?;
                Ok(PairingPollStep::Claimed(cred))
            }
            _ => Err(DevicePairingError::InvalidResponse {
                reason: "unknown pairing poll status".to_string(),
            }),
        }
    }

    /// Validates and persists a claimed device credential to the OS credential store.
    /// Kept separate from `poll_pairing_once_at` so callers can verify cancellation/generation
    /// before committing to the OS keychain.
    pub fn commit_claimed_credential(
        &self,
        guard: &EndpointGuardPolicy,
        credential: &StoredDeviceCredential,
    ) -> Result<(), DevicePairingError> {
        credential.validate(&credential.region_id, guard)?;
        self.store.save(credential)?;
        Ok(())
    }

    /// Reads any existing credential for `region_id` into memory and IMMEDIATELY deletes the OS
    /// keychain entry BEFORE any remote revocation network call runs (eliminating both crash
    /// persistence of revoked secrets and delayed deletion of a subsequent fresh pairing).
    pub fn take_and_delete_credential(
        &self,
        region_id: &str,
        guard: &EndpointGuardPolicy,
    ) -> Option<StoredDeviceCredential> {
        let existing = self.load_credential(region_id, guard).ok().flatten();
        let _ = self.store.delete(region_id);
        existing
    }

    /// Exchanges a paired `StoredDeviceCredential`'s `device_secret` (`osp_*`) for a short-lived
    /// Device JWT access token via `onesay-sdk`'s `exchange_device_access_token`.
    pub fn exchange_access_token(
        &self,
        guard: &EndpointGuardPolicy,
        cred: &StoredDeviceCredential,
    ) -> Result<String, DeviceTokenError> {
        let (env, _) = validated_sdk_environment(guard, &cred.control_api_url)
            .map_err(|_| DeviceTokenError::Transient("control_api_url invalid".to_string()))?;
        // Control mints device_secret with OneSay's environment-scoped credential prefix,
        // so token exchange uses `OneSayServerClient` strictly for `POST /v1/device-access-tokens`
        // (never exposing the raw secret to webviews).
        let client =
            OneSayServerClient::with_api_key(cred.device_secret.clone(), self.sdk_config(env))
                .map_err(|_| DeviceTokenError::Revoked)?;
        let resp = client.exchange_device_access_token(None).map_err(|err| {
            if is_device_revocation_error(&err) {
                DeviceTokenError::Revoked
            } else {
                DeviceTokenError::Transient(sanitize_sdk_error_code(&err))
            }
        })?;
        let token = resp.data.access_token.trim().to_string();
        if token.is_empty() {
            return Err(DeviceTokenError::Transient(
                "empty device access token".to_string(),
            ));
        }
        Ok(token)
    }

    /// Best-effort server-side device revocation using a short-lived Device bearer token
    /// (`OneSayControlClient::with_bearer_token`), tolerating `403 grant_missing` / offline errors
    /// so local unpairing and credential removal always succeed immediately.
    pub fn best_effort_revoke_on_server(
        &self,
        guard: &EndpointGuardPolicy,
        cred: &StoredDeviceCredential,
        cached_access_token: Option<&str>,
    ) {
        let Ok((env, _)) = validated_sdk_environment(guard, &cred.control_api_url) else {
            return;
        };
        let token = match cached_access_token {
            Some(tok) if !tok.trim().is_empty() => tok.to_string(),
            _ => match self.exchange_access_token(guard, cred) {
                Ok(tok) => tok,
                Err(_) => return,
            },
        };
        let Ok(client) = OneSayControlClient::with_bearer_token(token, self.sdk_config(env)) else {
            return;
        };
        let opts = CallOptions::new()
            .with_path_param("device_id", cred.device_id.clone())
            .with_timeout(Duration::from_secs(5));
        let _ = client.execute_raw(OneSayOperationId::RevokeDevice, None, &opts);
    }
}

/// Callback invoked when the device channel reports `4001 revoked`, HTTP `403 device_revoked`,
/// or `POST /v1/device-access-tokens` rejects the device credential as revoked.
pub type RevocationCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// `DeviceTokenSource` implementation backed by OS `keyring` + in-memory RAM JWT cache +
/// `onesay-sdk` token exchange. Never writes access tokens to disk; clears RAM cache and deletes
/// the OS keychain entry immediately on revocation.
pub struct KeyringDeviceTokenSource {
    service: DesktopPairingService,
    guard: Arc<Mutex<EndpointGuardPolicy>>,
    ram_tokens: Mutex<BTreeMap<String, String>>,
    on_revoked_hook: Mutex<Option<RevocationCallback>>,
}

impl KeyringDeviceTokenSource {
    pub fn new(service: DesktopPairingService, guard: EndpointGuardPolicy) -> Self {
        Self {
            service,
            guard: Arc::new(Mutex::new(guard)),
            ram_tokens: Mutex::new(BTreeMap::new()),
            on_revoked_hook: Mutex::new(None),
        }
    }

    pub fn set_on_revoked_hook(&self, hook: RevocationCallback) {
        let mut slot = self
            .on_revoked_hook
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *slot = Some(hook);
    }

    pub fn update_endpoint_guard(&self, guard: EndpointGuardPolicy) {
        let mut slot = self.guard.lock().unwrap_or_else(|p| p.into_inner());
        *slot = guard;
    }

    pub fn cache_access_token(&self, region_id: &str, token: String) {
        let mut cache = self.ram_tokens.lock().unwrap_or_else(|p| p.into_inner());
        cache.insert(region_id.to_string(), token);
    }

    pub fn cached_access_token(&self, region_id: &str) -> Option<String> {
        let cache = self.ram_tokens.lock().unwrap_or_else(|p| p.into_inner());
        cache.get(region_id).cloned()
    }

    pub fn clear_all_cached_tokens(&self) {
        let mut cache = self.ram_tokens.lock().unwrap_or_else(|p| p.into_inner());
        cache.clear();
    }
}

impl DeviceTokenSource for KeyringDeviceTokenSource {
    fn fetch_access_token(&self, region_id: &str) -> Result<String, DeviceTokenError> {
        if let Some(cached) = self.cached_access_token(region_id) {
            return Ok(cached);
        }
        let guard = self.guard.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let cred = match self.service.load_credential(region_id, &guard) {
            Ok(Some(cred)) => cred,
            Ok(None) | Err(CredentialStoreError::UnsupportedPlatform) => {
                return Err(DeviceTokenError::Unpaired);
            }
            Err(
                CredentialStoreError::CorruptedEntry | CredentialStoreError::InvalidCredential(_),
            ) => {
                // Corrupt or cross-region mismatched entry fails closed and is evicted.
                let _ = self.service.store().delete(region_id);
                return Err(DeviceTokenError::Unpaired);
            }
            Err(_) => {
                return Err(DeviceTokenError::Transient(
                    "keyring read failed".to_string(),
                ));
            }
        };
        let token = self.service.exchange_access_token(&guard, &cred)?;
        self.cache_access_token(region_id, token.clone());
        Ok(token)
    }

    fn invalidate_access_token(&self, region_id: &str) {
        let mut cache = self.ram_tokens.lock().unwrap_or_else(|p| p.into_inner());
        cache.remove(region_id);
    }

    fn on_revoked(&self, region_id: &str) {
        self.invalidate_access_token(region_id);
        let _ = self.service.store().delete(region_id);
        let hook = self
            .on_revoked_hook
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(cb) = hook {
            cb(region_id);
        }
    }
}

/// Pure reconciliation decision for `DeviceChannelController` so production and tests share the
/// exact same policy table (gated on `computer_use_open`, `platform_available`, switch state, and
/// presence of a validated credential for the active region).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelReconcileAction {
    /// Tear down any running channel (unopened, unavailable, switch off, or region unpaired).
    Shutdown,
    /// Ensure a channel supervisor is connected for this paired device on the active region.
    EnsureConnected {
        region_id: String,
        device_id: String,
        control_api_url: String,
    },
}

pub fn decide_channel_reconcile_action(
    computer_use_open: bool,
    platform_available: bool,
    switch_enabled: bool,
    active_region_id: &str,
    paired_credential: Option<&StoredDeviceCredential>,
) -> ChannelReconcileAction {
    if !computer_use_open || !platform_available || !switch_enabled {
        return ChannelReconcileAction::Shutdown;
    }
    match paired_credential {
        Some(cred) if cred.region_id == active_region_id => {
            ChannelReconcileAction::EnsureConnected {
                region_id: cred.region_id.clone(),
                device_id: cred.device_id.clone(),
                control_api_url: cred.control_api_url.clone(),
            }
        }
        _ => ChannelReconcileAction::Shutdown,
    }
}

// ============================================================================
// Tauri shell runtime integration (`reqwest` HttpTransport + commands + poll)
// ============================================================================

#[cfg(feature = "tauri-shell")]
pub mod shell {
    use super::*;
    use onesay_sdk::control::{HttpRequest, HttpResponse};
    use tauri::{Emitter, Manager};
    use tokio::sync::watch;

    use crate::commands::DesktopStateHandle;
    use crate::computer_use_host::channel::{DeviceChannelController, TauriHostRelayHandler};

    /// Ensures the process-default `rustls` `ring` CryptoProvider is installed once before any
    /// `reqwest` client initializes (shared with `tauri-plugin-updater`; zero second TLS stack).
    #[allow(deprecated)]
    pub fn ensure_rustls_ring_provider() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    /// `onesay_sdk::control::HttpTransport` adapter backed by the already-locked `reqwest` 0.13 +
    /// `rustls` 0.23 (`ring`) stack.
    ///
    /// Security invariants:
    /// - Validates EVERY outbound URL via `EndpointGuardPolicy::validate_url(ControlApi, ...)`
    ///   before issuing any TCP/TLS request.
    /// - Refuses all HTTP `3xx` redirects (`redirect::Policy::none()`, returning
    ///   `OneSayError::redirect_refused`).
    /// - Disables ambient OS/env proxy auto-discovery (`.no_proxy()`).
    /// - Applies `request.timeout` and enforces streaming `request.max_response_bytes` chunk by
    ///   chunk (returning `OneSayError::response_too_large` before buffering past the cap).
    pub struct ReqwestControlTransport {
        client: reqwest::Client,
        guard: Arc<Mutex<EndpointGuardPolicy>>,
        runtime: tokio::runtime::Handle,
    }

    impl ReqwestControlTransport {
        pub fn new(
            guard: EndpointGuardPolicy,
            runtime: tokio::runtime::Handle,
        ) -> Result<Self, String> {
            ensure_rustls_ring_provider();
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
                .map_err(|err| format!("failed to build control HTTP client: {err}"))?;
            Ok(Self {
                client,
                guard: Arc::new(Mutex::new(guard)),
                runtime,
            })
        }

        pub fn update_guard(&self, guard: EndpointGuardPolicy) {
            let mut slot = self.guard.lock().unwrap_or_else(|p| p.into_inner());
            *slot = guard;
        }
    }

    impl HttpTransport for ReqwestControlTransport {
        fn send(&self, request: &HttpRequest) -> Result<HttpResponse, OneSayError> {
            let guard = self.guard.lock().unwrap_or_else(|p| p.into_inner()).clone();
            guard
                .validate_url(EndpointKind::ControlApi, &request.url)
                .map_err(|err| {
                    OneSayError::invalid_input(format!(
                        "control endpoint blocked by endpoint guard: {err}"
                    ))
                })?;

            let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|_| {
                OneSayError::invalid_input(format!("invalid HTTP method '{}'", request.method))
            })?;
            let url = request.url.clone();
            let headers = request.headers.clone();
            let body = request.body.clone();
            let timeout = request.timeout;
            let max_bytes = request.max_response_bytes;
            let client = self.client.clone();

            self.runtime.block_on(async move {
                let mut builder = client.request(method, &url).timeout(timeout);
                for (name, value) in headers {
                    builder = builder.header(name, value);
                }
                if let Some(payload) = body {
                    builder = builder.body(payload);
                }
                let mut resp = builder.send().await.map_err(|err| {
                    let retryable = err.is_timeout() || err.is_connect();
                    OneSayError::network(format!("Control API request failed: {err}"), retryable)
                })?;

                let status = resp.status().as_u16();
                let mut resp_headers = Vec::new();
                let mut request_id: Option<String> = None;
                for (k, v) in resp.headers() {
                    if let Ok(val_str) = v.to_str() {
                        if k.as_str().eq_ignore_ascii_case("x-onesay-request-id") {
                            request_id = Some(val_str.to_string());
                        }
                        resp_headers.push((k.as_str().to_string(), val_str.to_string()));
                    }
                }
                if (300..=399).contains(&status) {
                    return Err(OneSayError::redirect_refused(status, request_id.as_deref()));
                }
                if let Some(cl) = resp.content_length() {
                    if cl > max_bytes as u64 {
                        return Err(OneSayError::response_too_large(
                            max_bytes,
                            Some(status),
                            request_id.as_deref(),
                        ));
                    }
                }
                let mut out = Vec::new();
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    OneSayError::network(
                        format!("Control API response read failed: {err}"),
                        err.is_timeout(),
                    )
                })? {
                    if out.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(OneSayError::response_too_large(
                            max_bytes,
                            Some(status),
                            request_id.as_deref(),
                        ));
                    }
                    out.extend_from_slice(&chunk);
                }
                Ok(HttpResponse {
                    status,
                    headers: resp_headers,
                    body: out,
                })
            })
        }
    }

    struct ActivePollState {
        generation: u64,
        session: ActivePairingSession,
        cancel_tx: watch::Sender<bool>,
    }

    #[derive(Default)]
    struct PairingUiState {
        generation: u64,
        active: Option<ActivePollState>,
        /// Last terminal non-paired phase per region (`Denied` / `Expired` / `Revoked` / `Error`).
        terminal_by_region: BTreeMap<String, (DevicePairingPhase, Option<String>)>,
    }

    /// Managed Tauri state owning the OS keychain store, `onesay-sdk` pairing service, RAM token
    /// source, and in-flight RFC 8628 background poll supervisor.
    pub struct DevicePairingRuntime {
        service: DesktopPairingService,
        token_source: Arc<KeyringDeviceTokenSource>,
        ui_state: Mutex<PairingUiState>,
    }

    /// Outcome of finalizing a claimed pairing session after the post-claim token exchange.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ClaimFinalizeOutcome {
        /// A newer cancel, unpair, revocation, or pairing superseded this generation; do nothing.
        Superseded,
        /// The generation is still current and credential is live; reconcile the device channel.
        SyncChannel,
        /// The generation is still current, but Control immediately rejected the credential as
        /// revoked; caller must run `on_revoked` to wipe local credentials and notify UI.
        Revoked,
    }

    impl DevicePairingRuntime {
        pub fn new(
            store: Arc<dyn DeviceCredentialStore>,
            transport: Arc<dyn HttpTransport>,
            guard: EndpointGuardPolicy,
        ) -> Self {
            let service = DesktopPairingService::new(store, transport);
            let token_source = Arc::new(KeyringDeviceTokenSource::new(service.clone(), guard));
            Self {
                service,
                token_source,
                ui_state: Mutex::new(PairingUiState::default()),
            }
        }

        pub fn for_app(app: &tauri::AppHandle) -> Result<Self, String> {
            let guard = {
                let state_handle = app.state::<DesktopStateHandle>();
                let lock = state_handle
                    .inner
                    .lock()
                    .map_err(|_| "runtime state lock poisoned".to_string())?;
                lock.endpoint_guard.clone()
            };
            let runtime_handle = tauri::async_runtime::handle().inner().clone();
            let transport = Arc::new(ReqwestControlTransport::new(guard.clone(), runtime_handle)?);
            let runtime = Self::new(Arc::new(OsKeyringStore::new()), transport, guard);
            let app_for_revoke = app.clone();
            runtime
                .token_source
                .set_on_revoked_hook(Arc::new(move |region_id| {
                    handle_device_revoked(&app_for_revoke, region_id);
                }));
            Ok(runtime)
        }

        pub fn service(&self) -> &DesktopPairingService {
            &self.service
        }

        pub fn token_source(&self) -> Arc<KeyringDeviceTokenSource> {
            Arc::clone(&self.token_source)
        }

        /// Cancels any active RFC 8628 background polling loop immediately and advances the
        /// pairing generation so any in-flight start/poll request cannot commit stale state.
        pub fn cancel_active_pairing(&self) -> u64 {
            let mut ui = self.ui_state.lock().unwrap_or_else(|p| p.into_inner());
            ui.generation = ui.generation.saturating_add(1);
            if let Some(active) = ui.active.take() {
                let _ = active.cancel_tx.send(true);
            }
            ui.generation
        }

        /// Commits a claimed credential ONLY if `expected_generation` is still current (prevents
        /// a late poll response from persisting after Cancel / Unpair / Logout / Region Switch).
        pub fn commit_if_current_generation(
            &self,
            expected_generation: u64,
            guard: &EndpointGuardPolicy,
            cred: &StoredDeviceCredential,
        ) -> Result<bool, DevicePairingError> {
            let ui = self.ui_state.lock().unwrap_or_else(|p| p.into_inner());
            if ui.generation != expected_generation {
                return Ok(false);
            }
            self.service.commit_claimed_credential(guard, cred)?;
            Ok(true)
        }

        /// Finalizes a committed pairing session after `exchange_access_token` completes, strictly
        /// guarded by `ui.generation == expected_generation` so a late exchange can never overwrite
        /// a concurrent `Revoked`/`Denied`/`Expired` state or trigger a stale channel sync.
        pub fn finalize_claimed_after_exchange(
            &self,
            expected_generation: u64,
            region_id: &str,
            exchange_result: Option<Result<String, DeviceTokenError>>,
        ) -> ClaimFinalizeOutcome {
            let mut ui = self.ui_state.lock().unwrap_or_else(|p| p.into_inner());
            if ui.generation != expected_generation {
                return ClaimFinalizeOutcome::Superseded;
            }
            if ui
                .active
                .as_ref()
                .is_some_and(|a| a.generation == expected_generation)
            {
                ui.active = None;
            }
            match exchange_result {
                Some(Ok(tok)) => {
                    self.token_source.cache_access_token(region_id, tok);
                    ui.terminal_by_region.remove(region_id);
                    ClaimFinalizeOutcome::SyncChannel
                }
                Some(Err(DeviceTokenError::Revoked)) => ClaimFinalizeOutcome::Revoked,
                Some(Err(DeviceTokenError::Unpaired | DeviceTokenError::Transient(_))) | None => {
                    ui.terminal_by_region.remove(region_id);
                    ClaimFinalizeOutcome::SyncChannel
                }
            }
        }

        /// Marks a region as revoked (invoked by `KeyringDeviceTokenSource::on_revoked`), always
        /// advancing `ui.generation` so any in-flight poller or post-claim token exchange cannot
        /// erase the `Revoked` terminal state or re-cache stale tokens.
        pub fn mark_revoked(&self, region_id: &str) {
            let mut ui = self.ui_state.lock().unwrap_or_else(|p| p.into_inner());
            ui.generation = ui.generation.saturating_add(1);
            if ui
                .active
                .as_ref()
                .is_some_and(|a| a.session.region_id == region_id)
            {
                if let Some(active) = ui.active.take() {
                    let _ = active.cancel_tx.send(true);
                }
            }
            ui.terminal_by_region.insert(
                region_id.to_string(),
                (
                    DevicePairingPhase::Revoked,
                    Some("device_revoked".to_string()),
                ),
            );
        }

        /// Clears transient terminal badges for `region_id` (e.g., on explicit unpair or restart).
        pub fn clear_terminal_state(&self, region_id: &str) {
            let mut ui = self.ui_state.lock().unwrap_or_else(|p| p.into_inner());
            ui.terminal_by_region.remove(region_id);
        }

        /// Returns the verified active pairing browser URL for `region_id` (re-validated against
        /// `guard` before opening in system browser).
        pub fn active_verification_url(
            &self,
            region_id: &str,
            guard: &EndpointGuardPolicy,
        ) -> Result<Url, DevicePairingError> {
            let now = Instant::now();
            let raw = {
                let mut ui = self.ui_state.lock().unwrap_or_else(|p| p.into_inner());
                let Some(active) = ui.active.as_ref() else {
                    return Err(DevicePairingError::NoActiveSession {
                        region_id: region_id.to_string(),
                    });
                };
                if active.session.region_id != region_id {
                    return Err(DevicePairingError::NoActiveSession {
                        region_id: region_id.to_string(),
                    });
                }
                if active.session.is_expired(now) {
                    ui.generation = ui.generation.saturating_add(1);
                    if let Some(expired) = ui.active.take() {
                        let _ = expired.cancel_tx.send(true);
                    }
                    ui.terminal_by_region.insert(
                        region_id.to_string(),
                        (
                            DevicePairingPhase::Expired,
                            Some("pairing_expired".to_string()),
                        ),
                    );
                    return Err(DevicePairingError::Expired);
                }
                active.session.browser_verification_url().to_string()
            };
            let validated = guard.validate_url(EndpointKind::Workspace, &raw)?;
            Url::parse(&validated.normalized_url).map_err(|_| DevicePairingError::InvalidResponse {
                reason: "verification URL invalid".to_string(),
            })
        }

        /// Builds a sanitized UI status snapshot for `region_id`.
        pub fn status_snapshot(
            &self,
            region_id: &str,
            guard: &EndpointGuardPolicy,
            channel_state: DeviceChannelState,
        ) -> DevicePairingStatus {
            let keyring_supported = self.service.is_keyring_supported();
            if !keyring_supported {
                return DevicePairingStatus::unpaired(region_id, false, channel_state);
            }
            // Active pairing session takes precedence while in-flight.
            let now = Instant::now();
            {
                let mut ui = self.ui_state.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(active) = ui.active.as_ref() {
                    if active.session.region_id == region_id {
                        if active.session.is_expired(now) {
                            ui.generation = ui.generation.saturating_add(1);
                            if let Some(expired) = ui.active.take() {
                                let _ = expired.cancel_tx.send(true);
                            }
                            ui.terminal_by_region.insert(
                                region_id.to_string(),
                                (
                                    DevicePairingPhase::Expired,
                                    Some("pairing_expired".to_string()),
                                ),
                            );
                        } else {
                            return DevicePairingStatus {
                                phase: DevicePairingPhase::Pairing,
                                region_id: region_id.to_string(),
                                keyring_supported: true,
                                device_id: None,
                                environment_id: None,
                                project_id: None,
                                channel_state,
                                user_code: Some(active.session.user_code.clone()),
                                verification_uri: Some(active.session.verification_uri.clone()),
                                verification_uri_complete: Some(
                                    active.session.verification_uri_complete.clone(),
                                ),
                                expires_in_secs: Some(active.session.remaining_secs(now)),
                                poll_interval_secs: Some(active.session.poll_interval.as_secs()),
                                error_code: None,
                            };
                        }
                    }
                }
            }
            // Otherwise check OS keychain for a valid paired credential for this region.
            match self.service.load_credential(region_id, guard) {
                Ok(Some(cred)) => DevicePairingStatus {
                    phase: DevicePairingPhase::Paired,
                    region_id: region_id.to_string(),
                    keyring_supported: true,
                    device_id: Some(cred.device_id),
                    environment_id: Some(cred.environment_id),
                    project_id: cred.project_id,
                    channel_state,
                    user_code: None,
                    verification_uri: None,
                    verification_uri_complete: None,
                    expires_in_secs: None,
                    poll_interval_secs: None,
                    error_code: None,
                },
                Ok(None) => {
                    let ui = self.ui_state.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some((phase, err_code)) = ui.terminal_by_region.get(region_id) {
                        DevicePairingStatus {
                            phase: phase.clone(),
                            region_id: region_id.to_string(),
                            keyring_supported: true,
                            device_id: None,
                            environment_id: None,
                            project_id: None,
                            channel_state,
                            user_code: None,
                            verification_uri: None,
                            verification_uri_complete: None,
                            expires_in_secs: None,
                            poll_interval_secs: None,
                            error_code: err_code.clone(),
                        }
                    } else {
                        DevicePairingStatus::unpaired(region_id, true, channel_state)
                    }
                }
                Err(CredentialStoreError::UnsupportedPlatform) => {
                    DevicePairingStatus::unpaired(region_id, false, channel_state)
                }
                Err(err) => DevicePairingStatus {
                    phase: DevicePairingPhase::Error,
                    region_id: region_id.to_string(),
                    keyring_supported: true,
                    device_id: None,
                    environment_id: None,
                    project_id: None,
                    channel_state,
                    user_code: None,
                    verification_uri: None,
                    verification_uri_complete: None,
                    expires_in_secs: None,
                    poll_interval_secs: None,
                    error_code: Some(DevicePairingError::from(err).error_code().to_string()),
                },
            }
        }
    }

    /// Emits the current sanitized pairing status to the local `"main"` settings window only.
    pub fn emit_pairing_state<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
        if let Some(status) = current_pairing_status_for_app(app) {
            let _ = app.emit_to(
                crate::SETTINGS_WINDOW_LABEL,
                DEVICE_PAIRING_STATE_EVENT,
                status,
            );
        }
    }

    pub fn current_pairing_status_for_app<R: tauri::Runtime>(
        app: &tauri::AppHandle<R>,
    ) -> Option<DevicePairingStatus> {
        let pairing = app.try_state::<DevicePairingRuntime>()?;
        let state_handle = app.try_state::<DesktopStateHandle>()?;
        let (region_id, guard) = {
            let lock = state_handle.inner.lock().ok()?;
            (lock.active_region_id.clone(), lock.endpoint_guard.clone())
        };
        let channel_state = app
            .try_state::<DeviceChannelController>()
            .map(|c| c.state())
            .unwrap_or(DeviceChannelState::Stopped);
        Some(pairing.status_snapshot(&region_id, &guard, channel_state))
    }

    /// Handles server-side revocation (`4001 revoked`, `403 device_revoked`, or token exchange
    /// rejection): stops helper, shuts down channel, records revoked status, and notifies UI.
    fn handle_device_revoked(app: &tauri::AppHandle, region_id: &str) {
        if let Some(pairing) = app.try_state::<DevicePairingRuntime>() {
            pairing.mark_revoked(region_id);
        }
        if let Some(channel) = app.try_state::<DeviceChannelController>() {
            channel.shutdown();
        }
        #[cfg(windows)]
        if let Some(host) = app.try_state::<crate::computer_use_host::helper::ComputerUseHost>() {
            host.shutdown(app);
        }
        emit_pairing_state(app);
    }

    /// Reconciles `DeviceChannelController` against the active region, OS keyring credential,
    /// local Computer Use switch, platform availability, and `COMPUTER_USE_OPEN`.
    pub fn sync_device_channel_for_active_region(app: &tauri::AppHandle) {
        let Some(channel) = app.try_state::<DeviceChannelController>() else {
            return;
        };
        let Some(pairing) = app.try_state::<DevicePairingRuntime>() else {
            channel.shutdown();
            return;
        };
        let Some(state_handle) = app.try_state::<DesktopStateHandle>() else {
            channel.shutdown();
            return;
        };
        let (region_id, guard) = {
            let Ok(lock) = state_handle.inner.lock() else {
                channel.shutdown();
                return;
            };
            (lock.active_region_id.clone(), lock.endpoint_guard.clone())
        };
        let switch_enabled = {
            #[cfg(windows)]
            {
                app.try_state::<crate::computer_use_host::helper::ComputerUseHost>()
                    .is_some_and(|host| host.is_enabled())
            }
            #[cfg(not(windows))]
            {
                false
            }
        };
        let cred = pairing
            .service()
            .load_credential(&region_id, &guard)
            .ok()
            .flatten();

        match decide_channel_reconcile_action(
            crate::computer_use_server::COMPUTER_USE_OPEN,
            crate::computer_use_server::COMPUTER_USE_AVAILABLE,
            switch_enabled,
            &region_id,
            cred.as_ref(),
        ) {
            ChannelReconcileAction::Shutdown => {
                channel.shutdown();
            }
            ChannelReconcileAction::EnsureConnected {
                region_id,
                device_id,
                control_api_url,
            } => {
                if channel.is_active_for(&guard, &region_id, &device_id, &control_api_url) {
                    channel.notify_status(true);
                    return;
                }
                let app_for_state = app.clone();
                let observer: Arc<dyn Fn(DeviceChannelState) + Send + Sync> = Arc::new(move |_| {
                    emit_pairing_state(&app_for_state);
                });
                let tokens = pairing.token_source();
                let handler = Arc::new(TauriHostRelayHandler::new(app.clone()));
                if let Err(err) = channel.start_with_identity(
                    &guard,
                    region_id,
                    device_id,
                    &control_api_url,
                    tokens,
                    handler,
                    Some(observer),
                ) {
                    log::warn!("[device_channel] failed to start supervisor: {err}");
                }
            }
        }
        emit_pairing_state(app);
    }

    /// Cancels in-flight pairing, stops channel & helper, and notifies Settings UI on region switch.
    pub fn on_region_switched(app: &tauri::AppHandle) {
        if let Some(pairing) = app.try_state::<DevicePairingRuntime>() {
            pairing.cancel_active_pairing();
        }
        sync_device_channel_for_active_region(app);
    }

    /// Returns the sanitized pairing and device channel status for the active region
    /// (local `"main"` settings window only).
    #[tauri::command]
    pub fn get_device_pairing_status(app: tauri::AppHandle) -> Result<DevicePairingStatus, String> {
        current_pairing_status_for_app(&app)
            .ok_or_else(|| "device pairing runtime is unavailable".to_string())
    }

    /// Starts RFC 8628 pairing for the active region and launches a background monotonic-deadline
    /// polling task that saves the credential in OS keyring and emits `"desktop://device-pairing-state"`.
    #[tauri::command]
    pub async fn start_device_pairing(
        app: tauri::AppHandle,
    ) -> Result<DevicePairingStatus, String> {
        let (region_id, control_api_url, guard, install_id) = {
            let Some(state_handle) = app.try_state::<DesktopStateHandle>() else {
                return Err("desktop runtime state is unavailable".to_string());
            };
            let mut lock = state_handle
                .inner
                .lock()
                .map_err(|_| "runtime state lock poisoned".to_string())?;
            let active = lock.active_region().clone();
            let install_id = lock
                .ensure_install_id()
                .map_err(|err| err.to_string())?
                .to_string();
            (
                active.region_id,
                active.control_api.normalized_url,
                lock.endpoint_guard.clone(),
                install_id,
            )
        };

        let Some(pairing) = app.try_state::<DevicePairingRuntime>() else {
            return Err("device pairing runtime is unavailable".to_string());
        };
        if !pairing.service().is_keyring_supported() {
            return Err(DevicePairingError::KeyringUnsupported.to_string());
        }
        let my_generation = pairing.cancel_active_pairing();
        pairing.clear_terminal_state(&region_id);

        let service = pairing.service().clone();
        let guard_for_start = guard.clone();
        let region_for_start = region_id.clone();
        let control_for_start = control_api_url.clone();
        let session = tauri::async_runtime::spawn_blocking(move || {
            service.start_pairing_at(
                &guard_for_start,
                &region_for_start,
                &control_for_start,
                &install_id,
                Instant::now(),
            )
        })
        .await
        .map_err(|_| "device pairing start task interrupted".to_string())?
        .map_err(|err| err.to_string())?;

        // Verify neither a newer start/cancel nor a region switch superseded this call while
        // `create_device_pairing` was in flight.
        let region_still_active = app
            .try_state::<DesktopStateHandle>()
            .and_then(|state_handle| {
                state_handle
                    .inner
                    .lock()
                    .ok()
                    .map(|lock| lock.active_region_id == region_id)
            })
            .unwrap_or(false);
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        {
            let mut ui = pairing.ui_state.lock().unwrap_or_else(|p| p.into_inner());
            if ui.generation != my_generation || !region_still_active {
                return current_pairing_status_for_app(&app)
                    .ok_or_else(|| "device pairing runtime is unavailable".to_string());
            }
            ui.active = Some(ActivePollState {
                generation: my_generation,
                session: session.clone(),
                cancel_tx,
            });
        }

        let initial_status = current_pairing_status_for_app(&app)
            .ok_or_else(|| "device pairing runtime is unavailable".to_string())?;
        emit_pairing_state(&app);

        // Spawn background RFC 8628 poller bounded strictly by `session.deadline` (monotonic Instant).
        let app_poll = app.clone();
        let guard_poll = guard;
        let region_poll = region_id;
        tauri::async_runtime::spawn(async move {
            let mut interval = session.poll_interval;
            loop {
                let now = Instant::now();
                if session.is_expired(now) {
                    finish_pairing_terminal(
                        &app_poll,
                        &region_poll,
                        my_generation,
                        DevicePairingPhase::Expired,
                        Some("pairing_expired".to_string()),
                    );
                    return;
                }
                let sleep_for = interval.min(session.deadline.saturating_duration_since(now));
                tokio::select! {
                    biased;
                    changed = cancel_rx.changed() => {
                        if changed.is_err() || *cancel_rx.borrow() {
                            return;
                        }
                    }
                    _ = tokio::time::sleep(sleep_for) => {}
                }
                if *cancel_rx.borrow() {
                    return;
                }
                let Some(pairing_state) = app_poll.try_state::<DevicePairingRuntime>() else {
                    return;
                };
                let service_step = pairing_state.service().clone();
                let guard_step = guard_poll.clone();
                let session_step = session.clone();
                let step = tauri::async_runtime::spawn_blocking(move || {
                    service_step.poll_pairing_once_at(&guard_step, &session_step, Instant::now())
                })
                .await;

                if *cancel_rx.borrow() {
                    return;
                }

                match step {
                    Ok(Ok(PairingPollStep::Pending { next_interval })) => {
                        interval = next_interval;
                        emit_pairing_state(&app_poll);
                    }
                    Ok(Ok(PairingPollStep::Claimed(cred))) => {
                        let committed = match pairing_state.commit_if_current_generation(
                            my_generation,
                            &guard_poll,
                            &cred,
                        ) {
                            Ok(true) => true,
                            Ok(false) => return,
                            Err(err) => {
                                finish_pairing_terminal(
                                    &app_poll,
                                    &region_poll,
                                    my_generation,
                                    DevicePairingPhase::Error,
                                    Some(err.error_code().to_string()),
                                );
                                return;
                            }
                        };
                        if !committed {
                            return;
                        }
                        // Exchange a short-lived token right away to warm RAM cache and confirm
                        // credentials work end-to-end; finalize strictly under `ui.generation ==
                        // my_generation` so a concurrent revocation/cancel/new pairing is never
                        // overwritten, and surface immediate revocation via `on_revoked`.
                        let service_ex = pairing_state.service().clone();
                        let guard_ex = guard_poll.clone();
                        let cred_ex = cred.clone();
                        let exchange_res = tauri::async_runtime::spawn_blocking(move || {
                            service_ex.exchange_access_token(&guard_ex, &cred_ex)
                        })
                        .await
                        .ok();
                        match pairing_state.finalize_claimed_after_exchange(
                            my_generation,
                            &region_poll,
                            exchange_res,
                        ) {
                            ClaimFinalizeOutcome::Superseded => {}
                            ClaimFinalizeOutcome::SyncChannel => {
                                sync_device_channel_for_active_region(&app_poll);
                            }
                            ClaimFinalizeOutcome::Revoked => {
                                let tokens = pairing_state.token_source();
                                let region_rev = region_poll.clone();
                                let _ = tauri::async_runtime::spawn_blocking(move || {
                                    tokens.on_revoked(&region_rev);
                                })
                                .await;
                            }
                        }
                        return;
                    }
                    Ok(Ok(PairingPollStep::Denied)) => {
                        finish_pairing_terminal(
                            &app_poll,
                            &region_poll,
                            my_generation,
                            DevicePairingPhase::Denied,
                            Some("pairing_denied".to_string()),
                        );
                        return;
                    }
                    Ok(Ok(PairingPollStep::Expired)) => {
                        finish_pairing_terminal(
                            &app_poll,
                            &region_poll,
                            my_generation,
                            DevicePairingPhase::Expired,
                            Some("pairing_expired".to_string()),
                        );
                        return;
                    }
                    Ok(Ok(PairingPollStep::InvalidCode)) => {
                        finish_pairing_terminal(
                            &app_poll,
                            &region_poll,
                            my_generation,
                            DevicePairingPhase::Error,
                            Some("pairing_code_invalid".to_string()),
                        );
                        return;
                    }
                    Ok(Err(err)) => {
                        log::warn!("[device_pairing] poll step error: {}", err.error_code());
                        interval = (interval + Duration::from_secs(2))
                            .min(Duration::from_secs(MAX_POLL_INTERVAL_SECS));
                    }
                    Err(_) => return,
                }
            }
        });

        Ok(initial_status)
    }

    fn finish_pairing_terminal(
        app: &tauri::AppHandle,
        region_id: &str,
        expected_generation: u64,
        phase: DevicePairingPhase,
        error_code: Option<String>,
    ) {
        if let Some(pairing) = app.try_state::<DevicePairingRuntime>() {
            let mut ui = pairing.ui_state.lock().unwrap_or_else(|p| p.into_inner());
            if ui.generation != expected_generation {
                return;
            }
            if ui
                .active
                .as_ref()
                .is_some_and(|a| a.generation == expected_generation)
            {
                ui.active = None;
            }
            ui.terminal_by_region
                .insert(region_id.to_string(), (phase, error_code));
        }
        emit_pairing_state(app);
    }

    /// Cancels an in-flight RFC 8628 pairing session cleanly.
    #[tauri::command]
    pub fn cancel_device_pairing(app: tauri::AppHandle) -> Result<DevicePairingStatus, String> {
        let Some(pairing) = app.try_state::<DevicePairingRuntime>() else {
            return Err("device pairing runtime is unavailable".to_string());
        };
        pairing.cancel_active_pairing();
        emit_pairing_state(&app);
        current_pairing_status_for_app(&app)
            .ok_or_else(|| "device pairing runtime is unavailable".to_string())
    }

    /// Opens the active pairing session's verified `verification_uri_complete` (or
    /// `verification_uri`) in the user's system browser via stock `tauri-plugin-opener`.
    /// Accepts NO URL parameter from the webview.
    #[tauri::command]
    pub fn open_device_pairing_verification(app: tauri::AppHandle) -> Result<(), String> {
        use tauri_plugin_opener::OpenerExt;
        let (region_id, guard) = {
            let Some(state_handle) = app.try_state::<DesktopStateHandle>() else {
                return Err("desktop runtime state is unavailable".to_string());
            };
            let lock = state_handle
                .inner
                .lock()
                .map_err(|_| "runtime state lock poisoned".to_string())?;
            (lock.active_region_id.clone(), lock.endpoint_guard.clone())
        };
        let Some(pairing) = app.try_state::<DevicePairingRuntime>() else {
            return Err("device pairing runtime is unavailable".to_string());
        };
        let url = pairing
            .active_verification_url(&region_id, &guard)
            .map_err(|err| err.to_string())?;
        app.opener()
            .open_url(url.as_str(), None::<&str>)
            .map_err(|_| "failed to open verification URL in system browser".to_string())
    }

    /// Unpairs the active region: cancels active pairing, notifies `cu.status(false)`, shuts down
    /// `DeviceChannelController` and `ComputerUseHost`, clears RAM JWT and deletes the OS keychain
    /// credential IMMEDIATELY before issuing best-effort remote revocation using the in-memory copy.
    #[tauri::command]
    pub async fn unpair_desktop_device(
        app: tauri::AppHandle,
    ) -> Result<DevicePairingStatus, String> {
        let (region_id, guard) = {
            let Some(state_handle) = app.try_state::<DesktopStateHandle>() else {
                return Err("desktop runtime state is unavailable".to_string());
            };
            let lock = state_handle
                .inner
                .lock()
                .map_err(|_| "runtime state lock poisoned".to_string())?;
            (lock.active_region_id.clone(), lock.endpoint_guard.clone())
        };
        let Some(pairing) = app.try_state::<DevicePairingRuntime>() else {
            return Err("device pairing runtime is unavailable".to_string());
        };
        pairing.cancel_active_pairing();
        pairing.clear_terminal_state(&region_id);

        if let Some(channel) = app.try_state::<DeviceChannelController>() {
            channel.notify_status(false);
            channel.shutdown();
        }
        #[cfg(windows)]
        if let Some(host) = app.try_state::<crate::computer_use_host::helper::ComputerUseHost>() {
            host.shutdown(&app);
        }

        let cached_tok = pairing.token_source().cached_access_token(&region_id);
        pairing.token_source().invalidate_access_token(&region_id);

        // Read the old credential into memory and wipe the OS keychain entry IMMEDIATELY before
        // any remote network call so a slow revoke cannot clobber a subsequent pairing or leave
        // stale credentials on crash.
        let service_del = pairing.service().clone();
        let guard_del = guard.clone();
        let region_for_del = region_id.clone();
        let old_cred = tauri::async_runtime::spawn_blocking(move || {
            service_del.take_and_delete_credential(&region_for_del, &guard_del)
        })
        .await
        .ok()
        .flatten();

        emit_pairing_state(&app);
        let status = current_pairing_status_for_app(&app)
            .ok_or_else(|| "device pairing runtime is unavailable".to_string())?;

        if let Some(cred) = old_cred {
            let service_rev = pairing.service().clone();
            tauri::async_runtime::spawn_blocking(move || {
                service_rev.best_effort_revoke_on_server(&guard, &cred, cached_tok.as_deref());
            });
        }
        Ok(status)
    }

    /// Logout cleanup: cancels active pairing, shuts down channel & helper, clears all cached RAM
    /// tokens, immediately deletes OS keychain entries across EVERY configured catalog region, and
    /// issues best-effort remote revocation on the in-memory snapshot.
    #[tauri::command]
    pub async fn clear_desktop_device_credentials(
        app: tauri::AppHandle,
    ) -> Result<DevicePairingStatus, String> {
        let (region_ids, guard) = {
            let Some(state_handle) = app.try_state::<DesktopStateHandle>() else {
                return Err("desktop runtime state is unavailable".to_string());
            };
            let lock = state_handle
                .inner
                .lock()
                .map_err(|_| "runtime state lock poisoned".to_string())?;
            (
                lock.validated_regions.keys().cloned().collect::<Vec<_>>(),
                lock.endpoint_guard.clone(),
            )
        };
        let Some(pairing) = app.try_state::<DevicePairingRuntime>() else {
            return Err("device pairing runtime is unavailable".to_string());
        };
        pairing.cancel_active_pairing();
        for rid in &region_ids {
            pairing.clear_terminal_state(rid);
        }
        pairing.token_source().clear_all_cached_tokens();

        if let Some(channel) = app.try_state::<DeviceChannelController>() {
            channel.notify_status(false);
            channel.shutdown();
        }
        #[cfg(windows)]
        if let Some(host) = app.try_state::<crate::computer_use_host::helper::ComputerUseHost>() {
            host.shutdown(&app);
        }

        let service_del = pairing.service().clone();
        let guard_del = guard.clone();
        let removed_creds = tauri::async_runtime::spawn_blocking(move || {
            let mut creds = Vec::new();
            for rid in region_ids {
                if let Some(cred) = service_del.take_and_delete_credential(&rid, &guard_del) {
                    creds.push(cred);
                }
            }
            creds
        })
        .await
        .unwrap_or_default();

        emit_pairing_state(&app);
        let status = current_pairing_status_for_app(&app)
            .ok_or_else(|| "device pairing runtime is unavailable".to_string())?;

        if !removed_creds.is_empty() {
            let service_rev = pairing.service().clone();
            tauri::async_runtime::spawn_blocking(move || {
                for cred in removed_creds {
                    service_rev.best_effort_revoke_on_server(&guard, &cred, None);
                }
            });
        }
        Ok(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onesay_sdk::control::{HttpRequest, HttpResponse};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ScriptedTransport {
        requests: Mutex<Vec<HttpRequest>>,
        responses: Mutex<std::collections::VecDeque<Result<HttpResponse, OneSayError>>>,
    }

    impl ScriptedTransport {
        fn new(responses: Vec<Result<HttpResponse, OneSayError>>) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                responses: Mutex::new(responses.into()),
            }
        }

        fn take_requests(&self) -> Vec<HttpRequest> {
            std::mem::take(&mut *self.requests.lock().unwrap())
        }
    }

    impl HttpTransport for ScriptedTransport {
        fn send(&self, request: &HttpRequest) -> Result<HttpResponse, OneSayError> {
            self.requests.lock().unwrap().push(request.clone());
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(OneSayError::network("unexpected extra request", false)))
        }
    }

    fn json_response(status: u16, body: &str) -> Result<HttpResponse, OneSayError> {
        Ok(HttpResponse {
            status,
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: body.as_bytes().to_vec(),
        })
    }

    fn test_guard() -> EndpointGuardPolicy {
        EndpointGuardPolicy::from_allowed_suffixes([
            "primary.example.invalid",
            "cell2.example.invalid",
        ])
        .expect("test guard")
    }

    #[test]
    fn stored_credential_redacts_secret_in_debug_and_validates_region_and_endpoint() {
        let guard = test_guard();
        let synthetic_secret = ["osp", "stg", "synthetic_unit_secret_0001"].join("_");
        let cred = StoredDeviceCredential {
            device_id: "dev_01TEST000000000000000001".to_string(),
            device_secret: synthetic_secret.clone(),
            region_id: "primary".to_string(),
            environment_id: "penv_01TEST".to_string(),
            project_id: Some("prj_01TEST".to_string()),
            control_api_url: "https://api.primary.example.invalid".to_string(),
        };
        let debug_str = format!("{cred:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains(&synthetic_secret));
        assert!(cred.validate("primary", &guard).is_ok());

        // Cross-region credential reuse fails closed.
        assert!(matches!(
            cred.validate("cell2", &guard),
            Err(CredentialStoreError::InvalidCredential(_))
        ));

        // Non-allowlisted Control URL fails closed.
        let mut bad_url = cred.clone();
        bad_url.control_api_url = "https://evil.other.invalid".to_string();
        assert!(matches!(
            bad_url.validate("primary", &guard),
            Err(CredentialStoreError::InvalidCredential(_))
        ));

        // Invalid region_id fails closed.
        assert!(matches!(
            keyring_account_key("bad:region"),
            Err(CredentialStoreError::InvalidRegionId(_))
        ));
        assert_eq!(keyring_account_key("primary").unwrap(), "region:primary");
    }

    #[test]
    fn in_memory_store_isolates_regions_and_unsupported_platform_fails_closed() {
        let store = InMemoryCredentialStore::new();
        let synthetic_secret = ["osp", "dev", "secret_alpha"].join("_");
        let cred_a = StoredDeviceCredential {
            device_id: "dev_a".to_string(),
            device_secret: synthetic_secret,
            region_id: "primary".to_string(),
            environment_id: "penv_a".to_string(),
            project_id: None,
            control_api_url: "https://api.primary.example.invalid".to_string(),
        };
        store.save(&cred_a).unwrap();
        assert_eq!(store.load("primary").unwrap(), Some(cred_a.clone()));
        assert_eq!(store.load("cell2").unwrap(), None);
        store.delete("primary").unwrap();
        assert_eq!(store.load("primary").unwrap(), None);

        // Linux / unsupported platform fails closed cleanly.
        let unsupported = InMemoryCredentialStore::unsupported();
        assert!(!unsupported.is_supported());
        assert_eq!(
            unsupported.save(&cred_a),
            Err(CredentialStoreError::UnsupportedPlatform)
        );
        assert_eq!(
            unsupported.load("primary"),
            Err(CredentialStoreError::UnsupportedPlatform)
        );
        assert_eq!(
            unsupported.delete("primary"),
            Err(CredentialStoreError::UnsupportedPlatform)
        );
    }

    #[test]
    fn rfc8628_pairing_start_pending_slowdown_claimed_and_osp_secret_token_exchange() {
        let guard = test_guard();
        let store = Arc::new(InMemoryCredentialStore::new());
        let synthetic_secret = ["osp", "live", "device_pairing_secret_9876543210"].join("_");
        let synthetic_jwt = ["eyJhbGciOiJSUzI1NiJ9", "eyJzdWIiOiJkZXZfMSJ9", "c2ln"].join(".");

        let transport = Arc::new(ScriptedTransport::new(vec![
            json_response(
                201,
                r#"{"data":{"id":"dpair_1","device_code":"dcode_desktop_1","user_code":"ABCD-2345","verification_uri":"https://agent.primary.example.invalid/pair","verification_uri_complete":"https://agent.primary.example.invalid/pair?code=ABCD-2345","hardware_short_id":"A1B2C3","expires_in":600,"interval":5,"expires_at":"2020-01-01T00:00:00Z"}}"#,
            ),
            json_response(
                200,
                r#"{"data":{"status":"pending","interval":5,"expires_at":"2020-01-01T00:00:00Z"}}"#,
            ),
            json_response(
                429,
                r#"{"error":{"code":"slow_down","message":"poll slower"}}"#,
            ),
            json_response(
                200,
                &format!(
                    r#"{{"data":{{"status":"claimed","interval":5,"expires_at":"2020-01-01T00:00:00Z","device_id":"dev_desktop_1","device_secret":"{synthetic_secret}","control_api_url":"https://api.primary.example.invalid/v1","environment_id":"penv_primary","project_id":"prj_primary"}}}}"#
                ),
            ),
            json_response(
                200,
                &format!(
                    r#"{{"data":{{"access_token":"{synthetic_jwt}","token_type":"Bearer","expires_at":"2030-01-01T00:15:00Z"}}}}"#
                ),
            ),
        ]));

        let service = DesktopPairingService::new(store.clone(), transport.clone());
        let t0 = Instant::now();
        // Note: server expires_at is intentionally in the past (2020-01-01) to prove monotonic
        // Instant + expires_in is used with ZERO client system-clock expiry refusal!
        let session = service
            .start_pairing_at(
                &guard,
                "primary",
                "https://api.primary.example.invalid",
                "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
                t0,
            )
            .expect("start_pairing_at");
        assert_eq!(session.user_code, "ABCD-2345");
        assert_eq!(session.poll_interval, Duration::from_secs(5));
        assert_eq!(
            session.browser_verification_url(),
            "https://agent.primary.example.invalid/pair?code=ABCD-2345"
        );
        assert!(format!("{session:?}").contains("[REDACTED]"));
        assert!(!format!("{session:?}").contains("dcode_desktop_1"));

        // Pending step
        assert_eq!(
            service
                .poll_pairing_once_at(&guard, &session, t0 + Duration::from_secs(5))
                .unwrap(),
            PairingPollStep::Pending {
                next_interval: Duration::from_secs(5)
            }
        );
        // Slow-down step backs off interval by +5s
        assert_eq!(
            service
                .poll_pairing_once_at(&guard, &session, t0 + Duration::from_secs(10))
                .unwrap(),
            PairingPollStep::Pending {
                next_interval: Duration::from_secs(10)
            }
        );
        // Claimed step returns validated credential; commit persists to store.
        let claimed = match service
            .poll_pairing_once_at(&guard, &session, t0 + Duration::from_secs(20))
            .unwrap()
        {
            PairingPollStep::Claimed(c) => c,
            other => panic!("expected Claimed, got {other:?}"),
        };
        assert!(
            store.is_empty(),
            "poll_pairing_once_at stays pure until committed"
        );
        service.commit_claimed_credential(&guard, &claimed).unwrap();
        assert_eq!(claimed.device_id, "dev_desktop_1");
        assert_eq!(claimed.region_id, "primary");
        assert_eq!(
            claimed.control_api_url,
            "https://api.primary.example.invalid"
        );
        assert_eq!(store.load("primary").unwrap(), Some(claimed.clone()));

        // Monotonic expiration works even without hitting the wire when Instant passes deadline.
        assert_eq!(
            service
                .poll_pairing_once_at(&guard, &session, t0 + Duration::from_secs(601))
                .unwrap(),
            PairingPollStep::Expired
        );

        // KeyringDeviceTokenSource exchanges the paired device_secret via onesay-sdk
        // and caches the short-lived Device JWT in RAM.
        let token_source = KeyringDeviceTokenSource::new(service, guard);
        let tok1 = token_source.fetch_access_token("primary").unwrap();
        assert_eq!(tok1, synthetic_jwt);
        // Second call serves from RAM cache without hitting the transport.
        let tok2 = token_source.fetch_access_token("primary").unwrap();
        assert_eq!(tok2, synthetic_jwt);

        let reqs = transport.take_requests();
        assert_eq!(reqs.len(), 5);
        assert!(reqs[0].url.ends_with("/v1/device-pairings"));
        let start_body = String::from_utf8(reqs[0].body.clone().unwrap()).unwrap();
        assert!(start_body.contains(r#""application_type":"desktop_app""#));
        assert!(!start_body.contains("gateway_host"));
        assert!(reqs[4].url.ends_with("/v1/device-access-tokens"));
        assert_eq!(
            reqs[4].header("authorization"),
            Some(format!("Bearer {synthetic_secret}").as_str())
        );
    }

    #[test]
    fn pairing_rejects_untrusted_verification_url_and_cross_origin_control_redirect() {
        let guard = test_guard();
        let store = Arc::new(InMemoryCredentialStore::new());

        // 1. Untrusted verification_uri outside allowlisted domain suffixes fails closed.
        let bad_verify = Arc::new(ScriptedTransport::new(vec![json_response(
            201,
            r#"{"data":{"id":"dpair_bad","device_code":"dcode_1","user_code":"BAD123","verification_uri":"https://phishing.evil.example/pair","verification_uri_complete":"https://phishing.evil.example/pair?c=1","hardware_short_id":"A1B2C3","expires_in":300,"interval":5,"expires_at":"2030-01-01T00:00:00Z"}}"#,
        )]));
        let svc = DesktopPairingService::new(store.clone(), bad_verify);
        let err = svc
            .start_pairing_at(
                &guard,
                "primary",
                "https://api.primary.example.invalid",
                "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
                Instant::now(),
            )
            .expect_err("phishing verification_uri must be rejected");
        assert_eq!(err.error_code(), "endpoint_rejected");

        // 2. Claimed response pointing at a different region's control_api_url fails closed and
        //    writes nothing to the keychain.
        let synthetic_secret = ["osp", "stg", "cross_region_attempt"].join("_");
        let cross_region = Arc::new(ScriptedTransport::new(vec![
            json_response(
                201,
                r#"{"data":{"id":"dpair_2","device_code":"dcode_2","user_code":"GOOD12","verification_uri":"https://agent.primary.example.invalid/pair","verification_uri_complete":"https://agent.primary.example.invalid/pair?code=GOOD12","hardware_short_id":"A1B2C3","expires_in":300,"interval":5,"expires_at":"2030-01-01T00:00:00Z"}}"#,
            ),
            json_response(
                200,
                &format!(
                    r#"{{"data":{{"status":"claimed","interval":5,"expires_at":"2030-01-01T00:00:00Z","device_id":"dev_2","device_secret":"{synthetic_secret}","control_api_url":"https://api.cell2.example.invalid/v1","environment_id":"penv_cell2"}}}}"#
                ),
            ),
        ]));
        let svc2 = DesktopPairingService::new(store.clone(), cross_region);
        let t0 = Instant::now();
        let session = svc2
            .start_pairing_at(
                &guard,
                "primary",
                "https://api.primary.example.invalid",
                "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
                t0,
            )
            .unwrap();
        let err2 = svc2
            .poll_pairing_once_at(&guard, &session, t0 + Duration::from_secs(5))
            .expect_err("cross-region control_api_url must fail closed");
        assert_eq!(err2.error_code(), "invalid_pairing_response");
        assert!(store.is_empty());
    }

    #[test]
    fn revocation_clears_ram_cache_and_keyring_and_runs_hook() {
        let guard = test_guard();
        let store = Arc::new(InMemoryCredentialStore::new());
        let synthetic_secret = ["osp", "stg", "revoked_secret_0001"].join("_");
        store
            .save(&StoredDeviceCredential {
                device_id: "dev_revoked".to_string(),
                device_secret: synthetic_secret,
                region_id: "primary".to_string(),
                environment_id: "penv_1".to_string(),
                project_id: None,
                control_api_url: "https://api.primary.example.invalid".to_string(),
            })
            .unwrap();

        let transport = Arc::new(ScriptedTransport::new(vec![json_response(
            403,
            r#"{"error":{"code":"device_revoked","type":"authorization_error","message":"device was revoked","retryable":false,"request_id":"req_01TEST00000000000000000001"}}"#,
        )]));
        let service = DesktopPairingService::new(store.clone(), transport);
        let token_source = KeyringDeviceTokenSource::new(service, guard);
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let hook_calls_clone = Arc::clone(&hook_calls);
        token_source.set_on_revoked_hook(Arc::new(move |rid| {
            assert_eq!(rid, "primary");
            hook_calls_clone.fetch_add(1, Ordering::SeqCst);
        }));

        // Token exchange surfaces DeviceTokenError::Revoked.
        assert_eq!(
            token_source.fetch_access_token("primary"),
            Err(DeviceTokenError::Revoked)
        );
        // Supervisor calls on_revoked -> deletes keyring entry, clears RAM cache, invokes hook.
        token_source.cache_access_token("primary", "stale.jwt.val".to_string());
        token_source.on_revoked("primary");
        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
        assert!(token_source.cached_access_token("primary").is_none());
        assert!(store.is_empty());
        assert_eq!(
            token_source.fetch_access_token("primary"),
            Err(DeviceTokenError::Unpaired)
        );
    }

    #[test]
    fn channel_reconcile_policy_fails_closed_until_open_and_connects_when_all_gates_open() {
        let cred = StoredDeviceCredential {
            device_id: "dev_1".to_string(),
            device_secret: ["osp", "dev", "x"].join("_"),
            region_id: "primary".to_string(),
            environment_id: "penv_1".to_string(),
            project_id: None,
            control_api_url: "https://api.primary.example.invalid".to_string(),
        };
        // Closed feature gate -> Shutdown even when paired and switch on.
        assert_eq!(
            decide_channel_reconcile_action(false, true, true, "primary", Some(&cred)),
            ChannelReconcileAction::Shutdown
        );
        // Platform unavailable -> Shutdown.
        assert_eq!(
            decide_channel_reconcile_action(true, false, true, "primary", Some(&cred)),
            ChannelReconcileAction::Shutdown
        );
        // Switch off -> Shutdown.
        assert_eq!(
            decide_channel_reconcile_action(true, true, false, "primary", Some(&cred)),
            ChannelReconcileAction::Shutdown
        );
        // Unpaired -> Shutdown.
        assert_eq!(
            decide_channel_reconcile_action(true, true, true, "primary", None),
            ChannelReconcileAction::Shutdown
        );
        // Region switched -> Shutdown (primary credential never used on cell2).
        assert_eq!(
            decide_channel_reconcile_action(true, true, true, "cell2", Some(&cred)),
            ChannelReconcileAction::Shutdown
        );
        // All gates open and region matches -> EnsureConnected.
        assert_eq!(
            decide_channel_reconcile_action(true, true, true, "primary", Some(&cred)),
            ChannelReconcileAction::EnsureConnected {
                region_id: "primary".to_string(),
                device_id: "dev_1".to_string(),
                control_api_url: "https://api.primary.example.invalid".to_string(),
            }
        );
    }

    #[test]
    fn pairing_errors_never_leak_upstream_codenames() {
        let forbidden_a = ["qwen", "paw"].concat();
        let forbidden_b = ["co", "paw"].concat();
        let errors = [
            DevicePairingError::KeyringUnsupported,
            DevicePairingError::Expired,
            DevicePairingError::NoActiveSession {
                region_id: "primary".to_string(),
            },
            DevicePairingError::ControlApi {
                code: "device_revoked".to_string(),
            },
            DevicePairingError::InvalidResponse {
                reason: "origin mismatch".to_string(),
            },
        ];
        for err in errors {
            let msg = err.to_string().to_ascii_lowercase();
            assert!(!msg.contains(&forbidden_a), "X4 violation in: {msg}");
            assert!(!msg.contains(&forbidden_b), "X4 violation in: {msg}");
        }
    }

    #[cfg(feature = "tauri-shell")]
    #[test]
    fn reqwest_control_transport_enforces_endpoint_guard_redirect_refusal_and_streaming_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");

        let (addr, server_task) = rt.block_on(async {
            let bind_addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let listener = tokio::net::TcpListener::bind(bind_addr).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let synthetic_secret = ["osp", "dev", "loopback_secret_0001"].join("_");
                let synthetic_jwt = ["eyJ0eXAiOiJKV1QifQ", "eyJzdWIiOiJkZXZfMSJ9", "c2ln"].join(".");
                for _ in 0..4 {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = vec![0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let first = req_str.lines().next().unwrap_or("");
                    let response = if first.starts_with("POST /v1/device-pairings ") {
                        let body = format!(
                            r#"{{"data":{{"id":"dpair_lb","device_code":"dcode_lb","user_code":"LOOP-99","verification_uri":"http://{addr}/pair","verification_uri_complete":"http://{addr}/pair?code=LOOP-99","hardware_short_id":"LB0001","expires_in":300,"interval":2,"expires_at":"2030-01-01T00:00:00Z"}}}}"#
                        );
                        format!(
                            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if first.starts_with("POST /v1/device-access-tokens ") {
                        assert!(
                            req_str.contains(&format!("Bearer {synthetic_secret}")),
                            "missing device_secret bearer"
                        );
                        let body = format!(
                            r#"{{"data":{{"access_token":"{synthetic_jwt}","token_type":"Bearer","expires_at":"2030-01-01T00:15:00Z"}}}}"#
                        );
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if first.starts_with("GET /redirect ") {
                        "HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n".to_string()
                    } else {
                        let huge = "x".repeat(4096);
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
                            huge.len(),
                            huge
                        )
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                }
            });
            (addr, task)
        });

        let dev_guard = test_guard().with_dev_loopback(true);
        let transport = Arc::new(
            shell::ReqwestControlTransport::new(dev_guard.clone(), rt.handle().clone())
                .expect("reqwest transport"),
        );

        // 1. Non-allowlisted host is rejected by EndpointGuardPolicy before any socket opens.
        let blocked = transport
            .send(&HttpRequest {
                method: "GET".to_string(),
                url: "https://untrusted.attacker.invalid/v1/device-pairings".to_string(),
                headers: vec![],
                body: None,
                timeout: Duration::from_secs(5),
                max_response_bytes: 1024,
            })
            .expect_err("untrusted host must be refused");
        assert_eq!(blocked.error_type, "sdk.invalid_input");

        // 2. End-to-end SDK create_device_pairing + exchange_device_access_token over ReqwestControlTransport.
        let store = Arc::new(InMemoryCredentialStore::new());
        let service = DesktopPairingService::new(store, transport.clone());
        let control_url = format!("http://{addr}");
        let session = service
            .start_pairing_at(
                &dev_guard,
                "primary",
                &control_url,
                "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
                Instant::now(),
            )
            .expect("loopback start_pairing_at via reqwest");
        assert_eq!(session.user_code, "LOOP-99");

        let cred = StoredDeviceCredential {
            device_id: "dev_lb".to_string(),
            device_secret: ["osp", "dev", "loopback_secret_0001"].join("_"),
            region_id: "primary".to_string(),
            environment_id: "penv_lb".to_string(),
            project_id: None,
            control_api_url: control_url.clone(),
        };
        let token = service
            .exchange_access_token(&dev_guard, &cred)
            .expect("loopback token exchange via reqwest");
        assert_eq!(
            token,
            ["eyJ0eXAiOiJKV1QifQ", "eyJzdWIiOiJkZXZfMSJ9", "c2ln"].join(".")
        );

        // 3. HTTP 302 redirect is refused without following Location.
        let redirect_err = transport
            .send(&HttpRequest {
                method: "GET".to_string(),
                url: format!("{control_url}/redirect"),
                headers: vec![],
                body: None,
                timeout: Duration::from_secs(5),
                max_response_bytes: 1024,
            })
            .expect_err("302 redirect must be refused");
        assert_eq!(redirect_err.error_type, "sdk.redirect_refused");

        // 4. Oversized response body is rejected before buffering past max_response_bytes.
        let huge_err = transport
            .send(&HttpRequest {
                method: "GET".to_string(),
                url: format!("{control_url}/huge"),
                headers: vec![],
                body: None,
                timeout: Duration::from_secs(5),
                max_response_bytes: 512,
            })
            .expect_err("oversized body must be refused");
        assert_eq!(huge_err.error_type, "sdk.response_too_large");

        rt.block_on(async {
            let _ = server_task.await;
        });
    }

    #[cfg(feature = "tauri-shell")]
    #[test]
    fn device_channel_controller_end_to_end_revocation_wipes_keyring_and_emits_revoked_state() {
        use futures_util::SinkExt;
        use std::sync::atomic::AtomicBool;
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;
        use tokio_tungstenite::tungstenite::Message;

        use crate::computer_use_host::channel::{DeviceChannelController, RelayHandler};
        use crate::computer_use_host::frames::{OutboundFrame, CLOSE_REVOKED};

        struct StubRelay;
        impl RelayHandler for StubRelay {
            fn status_frame(&self) -> OutboundFrame {
                OutboundFrame::status(true, current_platform_tag(), "ready")
            }
            fn handle_request(
                &self,
                cloud_id: &str,
                _method: &str,
                _params: &serde_json::Map<String, serde_json::Value>,
                _notify: &mut dyn FnMut(OutboundFrame),
            ) -> OutboundFrame {
                OutboundFrame::Response {
                    cloud_id: cloud_id.to_string(),
                    ok: true,
                    result: Some(serde_json::json!({})),
                    error: None,
                }
            }
            fn stop_request(&self, _cloud_id: Option<&str>) -> bool {
                false
            }
            fn on_disconnect(&self) {}
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");

        let (ws_addr, server_handle) = rt.block_on(async {
            let bind_addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let listener = tokio::net::TcpListener::bind(bind_addr).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                // Push 4001 revoked immediately after upgrade.
                let _ = ws
                    .send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Library(CLOSE_REVOKED),
                        reason: "device_revoked".into(),
                    })))
                    .await;
            });
            (addr, handle)
        });

        let dev_guard = test_guard().with_dev_loopback(true);
        let control_url = format!("http://{ws_addr}");
        let store = Arc::new(InMemoryCredentialStore::new());
        store
            .save(&StoredDeviceCredential {
                device_id: "dev_ws_revoke".to_string(),
                device_secret: ["osp", "dev", "ws_revoke_secret"].join("_"),
                region_id: "primary".to_string(),
                environment_id: "penv_ws".to_string(),
                project_id: None,
                control_api_url: control_url.clone(),
            })
            .unwrap();

        let transport = Arc::new(ScriptedTransport::new(vec![json_response(
            200,
            r#"{"data":{"access_token":"hdr.pay.sig","token_type":"Bearer","expires_at":"2030-01-01T00:15:00Z"}}"#,
        )]));
        let service = DesktopPairingService::new(store.clone(), transport);
        let token_source = Arc::new(KeyringDeviceTokenSource::new(service, dev_guard.clone()));
        let revoked_notified = Arc::new(AtomicBool::new(false));
        let revoked_clone = Arc::clone(&revoked_notified);
        token_source.set_on_revoked_hook(Arc::new(move |_| {
            revoked_clone.store(true, Ordering::SeqCst);
        }));

        // Production start() MUST still fail closed while COMPUTER_USE_OPEN == false.
        let controller = DeviceChannelController::default();
        assert!(controller
            .start(
                &dev_guard,
                "primary",
                &control_url,
                token_source.clone(),
                Arc::new(StubRelay),
            )
            .is_err());

        // Inside tokio context, exercise the live controller + KeyringDeviceTokenSource end-to-end.
        let observed_states = Arc::new(Mutex::new(Vec::new()));
        let states_clone = Arc::clone(&observed_states);
        let observer: Arc<dyn Fn(DeviceChannelState) + Send + Sync> = Arc::new(move |s| {
            states_clone.lock().unwrap().push(s);
        });

        rt.block_on(async {
            // Run supervisor directly on this test runtime to avoid needing tauri::async_runtime.
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let (_status_tx, status_rx) = tokio::sync::mpsc::channel(4);
            let (state_tx, mut state_rx) =
                tokio::sync::watch::channel(DeviceChannelState::Connecting);
            let ws_url = crate::computer_use_host::channel::build_device_channel_connect_url(
                &dev_guard,
                &control_url,
            )
            .unwrap();
            let obs_task = tokio::spawn(async move {
                observer(*state_rx.borrow());
                while state_rx.changed().await.is_ok() {
                    observer(*state_rx.borrow());
                }
            });
            let final_state = crate::computer_use_host::channel::run_channel_supervisor(
                "primary".to_string(),
                ws_url,
                token_source.clone(),
                Arc::new(StubRelay),
                status_rx,
                shutdown_rx,
                Some(state_tx),
            )
            .await;
            drop(shutdown_tx);
            let _ = obs_task.await;
            let _ = server_handle.await;
            assert_eq!(final_state, DeviceChannelState::Revoked);
        });

        assert!(revoked_notified.load(Ordering::SeqCst));
        assert!(store.is_empty(), "4001 revoked must wipe OS keychain entry");
        assert!(
            token_source.cached_access_token("primary").is_none(),
            "4001 revoked must clear RAM access token cache"
        );
        assert!(observed_states
            .lock()
            .unwrap()
            .contains(&DeviceChannelState::Revoked));
    }

    #[test]
    fn pairing_handles_denied_expired_and_best_effort_revoke_403_gracefully() {
        let guard = test_guard();
        let store = Arc::new(InMemoryCredentialStore::new());
        let transport = Arc::new(ScriptedTransport::new(vec![
            json_response(
                201,
                r#"{"data":{"id":"dpair_d","device_code":"dcode_d","user_code":"DENY-1","verification_uri":"https://agent.primary.example.invalid/pair","verification_uri_complete":"https://agent.primary.example.invalid/pair?code=DENY-1","hardware_short_id":"D1D2D3","expires_in":300,"interval":2,"expires_at":"2030-01-01T00:00:00Z"}}"#,
            ),
            json_response(
                200,
                r#"{"data":{"status":"denied","interval":2,"expires_at":"2030-01-01T00:00:00Z"}}"#,
            ),
            json_response(
                200,
                r#"{"data":{"status":"expired","interval":2,"expires_at":"2030-01-01T00:00:00Z"}}"#,
            ),
            json_response(
                403,
                r#"{"error":{"code":"grant_missing","type":"authorization_error","message":"device cannot self-revoke","retryable":false,"request_id":"req_01TEST00000000000000000002"}}"#,
            ),
        ]));
        let service = DesktopPairingService::new(store.clone(), transport.clone());
        let t0 = Instant::now();
        let session = service
            .start_pairing_at(
                &guard,
                "primary",
                "https://api.primary.example.invalid",
                "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
                t0,
            )
            .unwrap();
        assert_eq!(
            service
                .poll_pairing_once_at(&guard, &session, t0 + Duration::from_secs(2))
                .unwrap(),
            PairingPollStep::Denied
        );
        assert_eq!(
            service
                .poll_pairing_once_at(&guard, &session, t0 + Duration::from_secs(4))
                .unwrap(),
            PairingPollStep::Expired
        );

        let cred = StoredDeviceCredential {
            device_id: "dev_unpair".to_string(),
            device_secret: ["osp", "stg", "unpair_secret"].join("_"),
            region_id: "primary".to_string(),
            environment_id: "penv_1".to_string(),
            project_id: None,
            control_api_url: "https://api.primary.example.invalid".to_string(),
        };
        // Tolerates 403 grant_missing without erroring so local unpair always succeeds.
        service.best_effort_revoke_on_server(&guard, &cred, Some("hdr.pay.sig"));
        assert_eq!(transport.take_requests().len(), 4);
    }

    #[cfg(feature = "tauri-shell")]
    #[test]
    fn pairing_runtime_generation_guard_blocks_stale_commit_after_cancel_or_region_switch() {
        let guard = test_guard();
        let store = Arc::new(InMemoryCredentialStore::new());
        let transport = Arc::new(ScriptedTransport::new(vec![]));
        let runtime = shell::DevicePairingRuntime::new(store.clone(), transport, guard.clone());

        assert_eq!(
            runtime
                .status_snapshot("primary", &guard, DeviceChannelState::Stopped)
                .phase,
            DevicePairingPhase::Unpaired
        );
        assert!(matches!(
            runtime.active_verification_url("primary", &guard),
            Err(DevicePairingError::NoActiveSession { .. })
        ));

        let gen1 = runtime.cancel_active_pairing();
        let gen2 = runtime.cancel_active_pairing();
        assert!(gen2 > gen1);

        let cred = StoredDeviceCredential {
            device_id: "dev_late".to_string(),
            device_secret: ["osp", "dev", "late_claim"].join("_"),
            region_id: "primary".to_string(),
            environment_id: "penv_1".to_string(),
            project_id: Some("prj_1".to_string()),
            control_api_url: "https://api.primary.example.invalid".to_string(),
        };
        // Stale generation from before cancel/region switch MUST NOT persist to keyring.
        assert_eq!(
            runtime
                .commit_if_current_generation(gen1, &guard, &cred)
                .unwrap(),
            false
        );
        assert!(store.is_empty());

        // Current generation persists cleanly and transitions status_snapshot to Paired.
        assert_eq!(
            runtime
                .commit_if_current_generation(gen2, &guard, &cred)
                .unwrap(),
            true
        );
        let paired_status = runtime.status_snapshot("primary", &guard, DeviceChannelState::Stopped);
        assert_eq!(paired_status.phase, DevicePairingPhase::Paired);
        assert_eq!(paired_status.device_id.as_deref(), Some("dev_late"));
        // Different region remains Unpaired.
        assert_eq!(
            runtime
                .status_snapshot("cell2", &guard, DeviceChannelState::Stopped)
                .phase,
            DevicePairingPhase::Unpaired
        );

        // Revocation wipes store via token_source and transitions snapshot to Revoked.
        runtime.token_source().on_revoked("primary");
        runtime.mark_revoked("primary");
        let revoked_status =
            runtime.status_snapshot("primary", &guard, DeviceChannelState::Revoked);
        assert_eq!(revoked_status.phase, DevicePairingPhase::Revoked);
        assert_eq!(revoked_status.error_code.as_deref(), Some("device_revoked"));
        assert!(store.is_empty());

        // Unsupported OS keyring reports Unsupported phase cleanly.
        let unsupported = shell::DevicePairingRuntime::new(
            Arc::new(InMemoryCredentialStore::unsupported()),
            Arc::new(ScriptedTransport::new(vec![])),
            guard.clone(),
        );
        let unsup_status =
            unsupported.status_snapshot("primary", &guard, DeviceChannelState::Stopped);
        assert_eq!(unsup_status.phase, DevicePairingPhase::Unsupported);
        assert!(!unsup_status.keyring_supported);
    }

    #[test]
    fn rfc8628_poll_accepts_control_api_delivered_status_and_commits_credential() {
        let guard = test_guard();
        let store = Arc::new(InMemoryCredentialStore::new());
        let synthetic_secret = ["osp", "stg", "delivered_oneshot_secret_0001"].join("_");
        let synthetic_jwt = [
            "eyJhbGciOiJSUzI1NiJ9",
            "eyJzdWIiOiJkZXZfZGVsaXZlcmVkIn0",
            "c2ln",
        ]
        .join(".");
        let transport = Arc::new(ScriptedTransport::new(vec![
            json_response(
                201,
                r#"{"data":{"id":"dpair_deliv","device_code":"dcode_deliv","user_code":"DELV-7777","verification_uri":"https://agent.primary.example.invalid/pair","verification_uri_complete":"https://agent.primary.example.invalid/pair?code=DELV-7777","hardware_short_id":"DL0001","expires_in":600,"interval":5,"expires_at":"2030-01-01T00:00:00Z"}}"#,
            ),
            // Real Control API returns `"status": "delivered"` on one-shot credential delivery.
            json_response(
                200,
                &format!(
                    r#"{{"data":{{"status":"delivered","interval":5,"expires_at":"2030-01-01T00:00:00Z","device_id":"dev_delivered_1","device_secret":"{synthetic_secret}","control_api_url":"https://api.primary.example.invalid/v1","environment_id":"penv_deliv","project_id":"prj_deliv"}}}}"#
                ),
            ),
            json_response(
                200,
                &format!(
                    r#"{{"data":{{"access_token":"{synthetic_jwt}","token_type":"Bearer","expires_at":"2030-01-01T00:15:00Z"}}}}"#
                ),
            ),
        ]));
        let service = DesktopPairingService::new(store.clone(), transport);
        let t0 = Instant::now();
        let session = service
            .start_pairing_at(
                &guard,
                "primary",
                "https://api.primary.example.invalid",
                "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
                t0,
            )
            .expect("start_pairing_at");
        let delivered = match service
            .poll_pairing_once_at(&guard, &session, t0 + Duration::from_secs(5))
            .expect("delivered poll must succeed")
        {
            PairingPollStep::Claimed(cred) => cred,
            other => panic!("expected Claimed for delivered status, got {other:?}"),
        };
        assert_eq!(delivered.device_id, "dev_delivered_1");
        assert_eq!(delivered.environment_id, "penv_deliv");
        assert_eq!(delivered.project_id.as_deref(), Some("prj_deliv"));
        service
            .commit_claimed_credential(&guard, &delivered)
            .expect("commit delivered credential");
        assert_eq!(store.load("primary").unwrap(), Some(delivered.clone()));
        assert_eq!(
            service.exchange_access_token(&guard, &delivered).unwrap(),
            synthetic_jwt
        );
    }

    #[test]
    fn rfc8628_poll_maps_control_api_error_codes_expired_410_invalid_code_and_rate_limited() {
        let guard = test_guard();
        let store = Arc::new(InMemoryCredentialStore::new());
        let transport = Arc::new(ScriptedTransport::new(vec![
            json_response(
                201,
                r#"{"data":{"id":"dpair_e","device_code":"dcode_e","user_code":"ERRC-1111","verification_uri":"https://agent.primary.example.invalid/pair","verification_uri_complete":"https://agent.primary.example.invalid/pair?code=ERRC-1111","hardware_short_id":"ER0001","expires_in":600,"interval":5,"expires_at":"2030-01-01T00:00:00Z"}}"#,
            ),
            // Control API rate_limited with retry_after_ms in details -> Pending backoff (12s)
            json_response(
                429,
                r#"{"error":{"code":"rate_limited","type":"rate_limit_error","message":"slow down","retryable":true,"request_id":"req_01TEST00000000000000000010","details":{"retry_after_ms":12000}}}"#,
            ),
            // Control API pairing_session_expired (HTTP 410) -> Expired
            json_response(
                410,
                r#"{"error":{"code":"pairing_session_expired","type":"conflict_error","message":"The device pairing session has expired.","retryable":false,"request_id":"req_01TEST00000000000000000011"}}"#,
            ),
            // Bare HTTP 410 even with non-canonical body -> Expired
            json_response(410, r#"{"message":"gone"}"#),
            // Control API pairing_code_invalid -> InvalidCode (terminal)
            json_response(
                404,
                r#"{"error":{"code":"pairing_code_invalid","type":"not_found_error","message":"The device pairing code is invalid.","retryable":false,"request_id":"req_01TEST00000000000000000012"}}"#,
            ),
        ]));
        let service = DesktopPairingService::new(store, transport);
        let t0 = Instant::now();
        let session = service
            .start_pairing_at(
                &guard,
                "primary",
                "https://api.primary.example.invalid",
                "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
                t0,
            )
            .unwrap();

        assert_eq!(
            service
                .poll_pairing_once_at(&guard, &session, t0 + Duration::from_secs(5))
                .unwrap(),
            PairingPollStep::Pending {
                next_interval: Duration::from_secs(12)
            }
        );
        assert_eq!(
            service
                .poll_pairing_once_at(&guard, &session, t0 + Duration::from_secs(17))
                .unwrap(),
            PairingPollStep::Expired
        );
        assert_eq!(
            service
                .poll_pairing_once_at(&guard, &session, t0 + Duration::from_secs(22))
                .unwrap(),
            PairingPollStep::Expired
        );
        assert_eq!(
            service
                .poll_pairing_once_at(&guard, &session, t0 + Duration::from_secs(27))
                .unwrap(),
            PairingPollStep::InvalidCode
        );
    }

    #[test]
    fn take_and_delete_credential_wipes_keychain_before_network_revoke_preserving_newer_pairing() {
        let guard = test_guard();
        let store = Arc::new(InMemoryCredentialStore::new());
        let transport = Arc::new(ScriptedTransport::new(vec![json_response(
            403,
            r#"{"error":{"code":"grant_missing","type":"authorization_error","message":"device cannot self-revoke","retryable":false,"request_id":"req_01TEST00000000000000000020"}}"#,
        )]));
        let service = DesktopPairingService::new(store.clone(), transport.clone());

        let old_cred = StoredDeviceCredential {
            device_id: "dev_old".to_string(),
            device_secret: ["osp", "stg", "old_secret_1"].join("_"),
            region_id: "primary".to_string(),
            environment_id: "penv_1".to_string(),
            project_id: None,
            control_api_url: "https://api.primary.example.invalid".to_string(),
        };
        service
            .commit_claimed_credential(&guard, &old_cred)
            .unwrap();

        // Step 1: take_and_delete_credential deletes OS keychain entry IMMEDIATELY before any
        // network call happens.
        let taken = service
            .take_and_delete_credential("primary", &guard)
            .expect("old credential must be returned in memory");
        assert_eq!(taken.device_id, "dev_old");
        assert!(
            store.is_empty(),
            "keychain must be empty before remote revoke starts"
        );
        assert!(
            transport.take_requests().is_empty(),
            "no HTTP request may run before local keychain wipe"
        );

        // Step 2: Simulate a user completing a brand-new pairing BEFORE the slow background
        // remote revoke runs for `dev_old`.
        let new_cred = StoredDeviceCredential {
            device_id: "dev_new".to_string(),
            device_secret: ["osp", "stg", "new_secret_2"].join("_"),
            region_id: "primary".to_string(),
            environment_id: "penv_1".to_string(),
            project_id: None,
            control_api_url: "https://api.primary.example.invalid".to_string(),
        };
        service
            .commit_claimed_credential(&guard, &new_cred)
            .unwrap();

        // Step 3: Remote revoke runs using ONLY the in-memory `taken` copy; it MUST NOT touch
        // the keychain or clobber `dev_new`.
        service.best_effort_revoke_on_server(&guard, &taken, Some("hdr.pay.sig"));
        assert_eq!(store.load("primary").unwrap(), Some(new_cred));
        let reqs = transport.take_requests();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].url.contains("/v1/devices/dev_old/revoke"));
    }

    #[cfg(feature = "tauri-shell")]
    #[test]
    fn finalize_claimed_after_exchange_preserves_concurrent_revoked_and_routes_immediate_revocation(
    ) {
        let guard = test_guard();
        let store = Arc::new(InMemoryCredentialStore::new());
        let transport = Arc::new(ScriptedTransport::new(vec![]));
        let runtime = shell::DevicePairingRuntime::new(store.clone(), transport, guard.clone());

        // Case 1: Concurrent `mark_revoked` during in-flight 20s token exchange advances generation
        // so late poller returns `Superseded` and NEVER wipes `Revoked` or caches the stale token.
        let gen_a = runtime.cancel_active_pairing();
        runtime.mark_revoked("primary");
        let outcome = runtime.finalize_claimed_after_exchange(
            gen_a,
            "primary",
            Some(Ok("stale.jwt.tok".to_string())),
        );
        assert_eq!(outcome, shell::ClaimFinalizeOutcome::Superseded);
        assert!(runtime
            .token_source()
            .cached_access_token("primary")
            .is_none());
        let snap = runtime.status_snapshot("primary", &guard, DeviceChannelState::Revoked);
        assert_eq!(snap.phase, DevicePairingPhase::Revoked);
        assert_eq!(snap.error_code.as_deref(), Some("device_revoked"));

        // Case 2: Immediate `Err(DeviceTokenError::Revoked)` while still current returns `Revoked`
        // so the poller invokes `on_revoked` instead of treating it as a benign transient hiccup.
        let gen_b = runtime.cancel_active_pairing();
        runtime.clear_terminal_state("primary");
        let outcome_rev = runtime.finalize_claimed_after_exchange(
            gen_b,
            "primary",
            Some(Err(DeviceTokenError::Revoked)),
        );
        assert_eq!(outcome_rev, shell::ClaimFinalizeOutcome::Revoked);

        // Case 3: Current generation succeeding caches the token and returns `SyncChannel`.
        let gen_c = runtime.cancel_active_pairing();
        let outcome_ok = runtime.finalize_claimed_after_exchange(
            gen_c,
            "primary",
            Some(Ok("fresh.jwt.tok".to_string())),
        );
        assert_eq!(outcome_ok, shell::ClaimFinalizeOutcome::SyncChannel);
        assert_eq!(
            runtime
                .token_source()
                .cached_access_token("primary")
                .as_deref(),
            Some("fresh.jwt.tok")
        );
    }
}
