//! Pre-join OneSay RTC `OneSayTokenSource` (Guest, Authenticated, and Device modes).
//!
//! LiveKit-native pre-join TokenSource architectural guarantees:
//! - Zero wall-clock JWT `exp` validation (`livekit-server` validates JWT expiry authoritatively).
//! - Zero post-join Control mutation calls and zero client-side call-expiry or renewal timers.
//! - Zero outer timeout wrapping upstream `livekit::Room::connect`.
//! - Rejoin secrets live strictly in zeroizable `Vec<u8>` buffers; `clear_secrets()` cancels
//!   in-flight waits immediately, wipes secrets, and prevents late responses from writing back.

use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::control::client::{
    CallOptions, ControlApi, DeviceAgentCallStartResult, IdempotencyGenerator, OneSayClientConfig,
    OneSayControlClient, RtcConnectionCreateResult, TokenProvider,
};
use crate::control::errors::OneSayError;
use crate::control::generated::generated_models::{
    AgentCallJoinRequest, DeviceAgentCallStartRequest, RTCConnectionAgentOptions,
    RTCConnectionCapabilities, RTCConnectionCreateRequest, RTCConnectionMaterial,
    VisitorConsentRequest, VisitorConsentWithdrawRequest, VisitorContentConsentDecisionInput,
    VisitorContentConsentResource,
};
use crate::control::generated::generated_spec::{OneSayEnvironment, OneSayErrorCode};
use crate::control::idempotency::{
    derive_room_preparation_key, generate_idempotency_key, validate_idempotency_key,
};
use crate::control::transport::{HttpTransport, StdHttpTransport};
use crate::crypto::zeroize_vec;
use crate::rtc::consent::{
    parse_consent_from_jwt_claims, parse_consent_snapshot, ConsentReducer, ConsentSnapshot,
};

/// Maximum HTTP 202 room-preparation polling retries.
pub const MAX_ROOM_PREPARATION_ATTEMPTS: usize = 20;

/// Maximum clamped delay in milliseconds between HTTP 202 room-preparation polls.
pub const MAX_ROOM_PREPARATION_RETRY_DELAY_MS: u64 = 5_000;

/// Default agent profile used for Mode C device-initiated Agent Calls: `call`, the Environment's realtime Agent, the one
/// profile OneSay offers. The service refuses any other profile with `resource_not_found`.
pub const DEFAULT_DEVICE_AGENT_PROFILE: &str = "call";

const GUEST_SECRET_LENGTH: usize = 43;
const MAX_SERVER_URL_LEN: usize = 2048;
const MAX_JWT_LEN: usize = 8192;

/// Interruptible sleep callback used during HTTP 202 room-preparation polling.
/// Returns `true` if the sleep completed normally, or `false` if cancelled via `clear_secrets()`.
pub type SleepFn = Arc<dyn Fn(Duration, &AtomicBool) -> bool + Send + Sync>;

/// Non-secret metadata returned alongside an upstream `livekit::Room` after token handoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenResponseMetadata {
    pub server_url: String,
    pub participant_name: String,
    pub room_name: String,
}

/// Zeroize-on-drop pre-join LiveKit credentials ready to hand directly into unmodified
/// upstream `livekit::Room::connect(&creds.server_url(), &creds.participant_token(), options)`.
pub struct LiveKitJoinCredentials {
    server_url: String,
    participant_token: Vec<u8>,
    participant_name: String,
    room_name: String,
}

impl LiveKitJoinCredentials {
    pub(crate) fn new(
        server_url: String,
        participant_token: String,
        participant_name: String,
        room_name: String,
    ) -> Self {
        Self {
            server_url,
            participant_token: participant_token.into_bytes(),
            participant_name,
            room_name,
        }
    }

    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    pub fn participant_token(&self) -> &str {
        std::str::from_utf8(&self.participant_token).unwrap_or("")
    }

    pub fn participant_name(&self) -> &str {
        &self.participant_name
    }

    pub fn room_name(&self) -> &str {
        &self.room_name
    }

    /// Immediately zeroizes the in-memory `participant_token` bytes.
    pub fn zeroize_token(&mut self) {
        zeroize_vec(&mut self.participant_token);
    }

    /// Zeroizes `participant_token` and returns only non-secret connection metadata.
    pub fn into_metadata(mut self) -> TokenResponseMetadata {
        self.zeroize_token();
        TokenResponseMetadata {
            server_url: std::mem::take(&mut self.server_url),
            participant_name: std::mem::take(&mut self.participant_name),
            room_name: std::mem::take(&mut self.room_name),
        }
    }
}

impl Drop for LiveKitJoinCredentials {
    fn drop(&mut self) {
        self.zeroize_token();
    }
}

impl std::fmt::Debug for LiveKitJoinCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveKitJoinCredentials")
            .field("server_url", &self.server_url)
            .field("participant_token", &"<redacted>")
            .field("participant_name", &self.participant_name)
            .field("room_name", &self.room_name)
            .finish()
    }
}

/// Non-secret metadata captured from the latest successful pre-join admission.
/// Intentionally omits bearer tokens, access tokens, and rejoin secrets.
#[derive(Debug, Clone, PartialEq)]
pub struct AdmissionSnapshot {
    pub room_id: String,
    pub connection_id: String,
    pub participant_id: String,
    pub agent_call_link_id: Option<String>,
    pub connection_generation: i64,
    pub consent: Option<ConsentSnapshot>,
    pub capabilities: RTCConnectionCapabilities,
    pub microphone_publication_id: Option<String>,
}

/// Configuration for Mode A anonymous shareable Agent Call Links (`/v1/agent-calls/join`).
#[derive(Clone)]
pub struct GuestConfig {
    pub environment: OneSayEnvironment,
    pub join_secret: String,
    pub display_name: String,
    pub rejoin_secret: Option<String>,
    pub visitor_content_consent: Option<VisitorContentConsentDecisionInput>,
    pub protocol_digest: Option<String>,
    pub idempotency_key: Option<String>,
    pub transport: Arc<dyn HttpTransport>,
}

impl GuestConfig {
    pub fn new(join_secret: impl Into<String>, display_name: impl Into<String>) -> Self {
        Self {
            environment: OneSayEnvironment::production(),
            join_secret: join_secret.into(),
            display_name: display_name.into(),
            rejoin_secret: None,
            visitor_content_consent: None,
            protocol_digest: None,
            idempotency_key: None,
            transport: Arc::new(StdHttpTransport::new()),
        }
    }
}

/// Configuration for Mode B authenticated Room admission (`/v1/rtc/connections`).
#[derive(Clone)]
pub struct AuthenticatedConfig {
    pub control: Arc<dyn ControlApi>,
    pub room_id: String,
    pub app_session_id: String,
    pub delegation_id: Option<String>,
    pub media_encryption: Option<String>,
    pub microphone_source_id: Option<String>,
    pub agent: Option<RTCConnectionAgentOptions>,
    pub idempotency_key: Option<String>,
}

impl AuthenticatedConfig {
    pub fn new(
        control: Arc<dyn ControlApi>,
        room_id: impl Into<String>,
        app_session_id: impl Into<String>,
    ) -> Self {
        Self {
            control,
            room_id: room_id.into(),
            app_session_id: app_session_id.into(),
            delegation_id: None,
            media_encryption: None,
            microphone_source_id: None,
            agent: None,
            idempotency_key: None,
        }
    }
}

/// Configuration for Mode C device-initiated Agent Calls (`/v1/devices/{device_id}/agent-calls`).
/// Device-principal calls NEVER send `OneSay-Registry-Digest`.
#[derive(Clone)]
pub struct DeviceConfig {
    pub environment: OneSayEnvironment,
    pub device_id: String,
    pub agent_profile: String,
    pub source_id: Option<String>,
    pub device_token_provider: TokenProvider,
    pub idempotency_key: Option<String>,
    pub transport: Arc<dyn HttpTransport>,
}

impl DeviceConfig {
    pub fn new(device_id: impl Into<String>, device_token_provider: TokenProvider) -> Self {
        Self {
            environment: OneSayEnvironment::production(),
            device_id: device_id.into(),
            agent_profile: DEFAULT_DEVICE_AGENT_PROFILE.to_string(),
            source_id: None,
            device_token_provider,
            idempotency_key: None,
            transport: Arc::new(StdHttpTransport::new()),
        }
    }
}

/// Runtime hooks for `OneSayTokenSource` (primarily for deterministic testing).
#[derive(Clone)]
pub struct TokenSourceOptions {
    pub sleep_fn: Option<SleepFn>,
    pub idempotency_generator: IdempotencyGenerator,
}

impl Default for TokenSourceOptions {
    fn default() -> Self {
        Self {
            sleep_fn: None,
            idempotency_generator: Arc::new(|| generate_idempotency_key(None)),
        }
    }
}

enum TokenSourceMode {
    Guest {
        display_name: String,
        visitor_content_consent: Option<VisitorContentConsentDecisionInput>,
        protocol_digest: Option<String>,
        idempotency_key: Option<String>,
        client: OneSayControlClient,
    },
    Authenticated(AuthenticatedConfig),
    Device {
        device_id: String,
        agent_profile: String,
        source_id: Option<String>,
        idempotency_key: Option<String>,
        client: OneSayControlClient,
    },
}

struct MutableState {
    cleared: bool,
    used_initial_key: bool,
    join_secret_bytes: Vec<u8>,
    rejoin_secret_bytes: Vec<u8>,
    last_admission: Option<AdmissionSnapshot>,
}

/// Concurrency-safe (`Send + Sync`) pre-join OneSay RTC credential fetcher for unmodified
/// upstream `livekit::Room::connect`.
pub struct OneSayTokenSource {
    mode: TokenSourceMode,
    sleep_fn: Option<SleepFn>,
    idempotency_generator: IdempotencyGenerator,
    cancelled_flag: AtomicBool,
    wake_pair: (Mutex<bool>, Condvar),
    state: Mutex<MutableState>,
}

impl OneSayTokenSource {
    /// Constructs a Mode A `OneSayTokenSource` for anonymous shareable Agent Call Links.
    pub fn guest(
        config: GuestConfig,
        options: TokenSourceOptions,
    ) -> Result<Self, OneSayError> {
        let validated_env = OneSayEnvironment::custom(config.environment.base_url())
            .map_err(|e| OneSayError::invalid_input(e.message()))?;
        let client_cfg = OneSayClientConfig::new()
            .with_environment(validated_env)
            .with_transport(config.transport)
            .with_idempotency_generator(Arc::clone(&options.idempotency_generator));
        let client = OneSayControlClient::anonymous(client_cfg)?;

        let join_bytes = config.join_secret.into_bytes();
        let rejoin_bytes = config
            .rejoin_secret
            .map(String::into_bytes)
            .unwrap_or_default();

        Ok(Self {
            mode: TokenSourceMode::Guest {
                display_name: config.display_name,
                visitor_content_consent: config.visitor_content_consent,
                protocol_digest: config.protocol_digest,
                idempotency_key: config.idempotency_key,
                client,
            },
            sleep_fn: options.sleep_fn,
            idempotency_generator: options.idempotency_generator,
            cancelled_flag: AtomicBool::new(false),
            wake_pair: (Mutex::new(false), Condvar::new()),
            state: Mutex::new(MutableState {
                cleared: false,
                used_initial_key: false,
                join_secret_bytes: join_bytes,
                rejoin_secret_bytes: rejoin_bytes,
                last_admission: None,
            }),
        })
    }

    /// Constructs a Mode B `OneSayTokenSource` for authenticated Room admission.
    pub fn authenticated(
        config: AuthenticatedConfig,
        options: TokenSourceOptions,
    ) -> Result<Self, OneSayError> {
        Ok(Self {
            mode: TokenSourceMode::Authenticated(config),
            sleep_fn: options.sleep_fn,
            idempotency_generator: options.idempotency_generator,
            cancelled_flag: AtomicBool::new(false),
            wake_pair: (Mutex::new(false), Condvar::new()),
            state: Mutex::new(MutableState {
                cleared: false,
                used_initial_key: false,
                join_secret_bytes: Vec::new(),
                rejoin_secret_bytes: Vec::new(),
                last_admission: None,
            }),
        })
    }

    /// Constructs a Mode C `OneSayTokenSource` for device-initiated Agent Calls.
    /// Intentionally configures zero `contract_protocol` or `registry_digest`.
    pub fn device(
        config: DeviceConfig,
        options: TokenSourceOptions,
    ) -> Result<Self, OneSayError> {
        let validated_env = OneSayEnvironment::custom(config.environment.base_url())
            .map_err(|e| OneSayError::invalid_input(e.message()))?;
        let agent_profile = if config.agent_profile.trim().is_empty() {
            DEFAULT_DEVICE_AGENT_PROFILE.to_string()
        } else {
            config.agent_profile.trim().to_string()
        };
        let client_cfg = OneSayClientConfig::new()
            .with_environment(validated_env)
            .with_transport(config.transport)
            .with_idempotency_generator(Arc::clone(&options.idempotency_generator));
        let client = OneSayControlClient::with_token_provider(
            config.device_token_provider,
            client_cfg,
        )?;

        Ok(Self {
            mode: TokenSourceMode::Device {
                device_id: config.device_id,
                agent_profile,
                source_id: config.source_id,
                idempotency_key: config.idempotency_key,
                client,
            },
            sleep_fn: options.sleep_fn,
            idempotency_generator: options.idempotency_generator,
            cancelled_flag: AtomicBool::new(false),
            wake_pair: (Mutex::new(false), Condvar::new()),
            state: Mutex::new(MutableState {
                cleared: false,
                used_initial_key: false,
                join_secret_bytes: Vec::new(),
                rejoin_secret_bytes: Vec::new(),
                last_admission: None,
            }),
        })
    }

    /// Returns `true` after `clear_secrets()` has been called.
    pub fn is_cleared(&self) -> bool {
        self.cancelled_flag.load(Ordering::SeqCst)
    }

    /// Reports whether an in-memory guest `rejoin_secret` is currently cached (never exposes bytes).
    pub fn has_cached_rejoin_secret(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        !guard.cleared && !guard.rejoin_secret_bytes.is_empty()
    }

    /// Returns a cloned copy of the latest non-secret admission snapshot, if any.
    pub fn last_admission(&self) -> Option<AdmissionSnapshot> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.last_admission.clone()
    }

    /// Immediately marks this token source cleared, wakes all in-flight room-preparation waits,
    /// zeroizes `join_secret` and `rejoin_secret` `Vec<u8>` buffers in place, and blocks any
    /// late-arriving HTTP response from writing secrets back or returning credentials.
    pub fn clear_secrets(&self) {
        self.cancelled_flag.store(true, Ordering::SeqCst);
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.cleared = true;
            zeroize_vec(&mut guard.join_secret_bytes);
            zeroize_vec(&mut guard.rejoin_secret_bytes);
            guard.last_admission = None;
        }
        let (lock, cvar) = &self.wake_pair;
        let mut wake = lock.lock().unwrap_or_else(|e| e.into_inner());
        *wake = true;
        cvar.notify_all();
    }

    /// Fetches fresh pre-join LiveKit credentials from OneSay Control API.
    pub fn fetch(
        &self,
        participant_name_override: Option<&str>,
    ) -> Result<LiveKitJoinCredentials, OneSayError> {
        self.check_not_cleared()?;
        match &self.mode {
            TokenSourceMode::Guest {
                display_name,
                visitor_content_consent,
                protocol_digest,
                idempotency_key,
                client,
            } => self.fetch_guest(
                client,
                display_name,
                visitor_content_consent.as_ref(),
                protocol_digest.as_deref(),
                idempotency_key.as_deref(),
                participant_name_override,
            ),
            TokenSourceMode::Authenticated(cfg) => {
                self.fetch_authenticated(cfg, participant_name_override)
            }
            TokenSourceMode::Device {
                device_id,
                agent_profile,
                source_id,
                idempotency_key,
                client,
            } => self.fetch_device(
                client,
                device_id,
                agent_profile,
                source_id.as_deref(),
                idempotency_key.as_deref(),
                participant_name_override,
            ),
        }
    }

    /// Grants visitor content delivery consent using the guest `OneSayTokenSource`'s
    /// in-memory `join_secret` and rotated `rejoin_secret` without exposing secrets to callers.
    pub fn grant_visitor_consent(
        &self,
        notice_version: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<VisitorContentConsentResource, OneSayError> {
        let (client, protocol_digest) = match &self.mode {
            TokenSourceMode::Guest {
                client,
                protocol_digest,
                ..
            } => (client, protocol_digest.as_deref()),
            _ => {
                return Err(OneSayError::invalid_input(
                    "grant_visitor_consent is only available in guest mode",
                ));
            }
        };

        let (join_secret, rejoin_secret) = self.snapshot_guest_secrets_for_consent()?;
        let req_key = self.resolve_explicit_or_fresh_key(idempotency_key)?;
        let req = VisitorConsentRequest {
            join_secret,
            rejoin_secret,
            notice_version: notice_version
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        };
        let mut opts = CallOptions::new().with_idempotency_key(req_key);
        if let Some(digest) = protocol_digest {
            opts = opts.with_registry_digest(digest);
        }

        let resp = client.grant_visitor_content_consent(&req, Some(&opts))?;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.cleared || self.cancelled_flag.load(Ordering::SeqCst) {
            return Err(OneSayError::cancelled("token source secrets were cleared"));
        }
        update_admission_consent_locked(&mut guard, &resp.data);
        Ok(resp.data)
    }

    /// Withdraws visitor content delivery consent using the guest `OneSayTokenSource`'s
    /// in-memory `join_secret` and rotated `rejoin_secret`.
    pub fn withdraw_visitor_consent(
        &self,
        idempotency_key: Option<&str>,
    ) -> Result<VisitorContentConsentResource, OneSayError> {
        let (client, protocol_digest) = match &self.mode {
            TokenSourceMode::Guest {
                client,
                protocol_digest,
                ..
            } => (client, protocol_digest.as_deref()),
            _ => {
                return Err(OneSayError::invalid_input(
                    "withdraw_visitor_consent is only available in guest mode",
                ));
            }
        };

        let (join_secret, rejoin_secret) = self.snapshot_guest_secrets_for_consent()?;
        let req_key = self.resolve_explicit_or_fresh_key(idempotency_key)?;
        let req = VisitorConsentWithdrawRequest {
            join_secret,
            rejoin_secret,
        };
        let mut opts = CallOptions::new().with_idempotency_key(req_key);
        if let Some(digest) = protocol_digest {
            opts = opts.with_registry_digest(digest);
        }

        let resp = client.withdraw_visitor_content_consent(&req, Some(&opts))?;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.cleared || self.cancelled_flag.load(Ordering::SeqCst) {
            return Err(OneSayError::cancelled("token source secrets were cleared"));
        }
        update_admission_consent_locked(&mut guard, &resp.data);
        Ok(resp.data)
    }

    fn fetch_guest(
        &self,
        client: &OneSayControlClient,
        default_display_name: &str,
        initial_consent: Option<&VisitorContentConsentDecisionInput>,
        protocol_digest: Option<&str>,
        initial_idempotency_key: Option<&str>,
        override_name: Option<&str>,
    ) -> Result<LiveKitJoinCredentials, OneSayError> {
        let display_name = override_name
            .filter(|s| !s.is_empty())
            .unwrap_or(default_display_name);
        validate_display_name(display_name)?;

        let (join_secret, current_rejoin) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.cleared || self.cancelled_flag.load(Ordering::SeqCst) {
                return Err(OneSayError::cancelled("token source secrets were cleared"));
            }
            let js = String::from_utf8(guard.join_secret_bytes.clone()).map_err(|_| {
                OneSayError::invalid_input("join_secret is not valid UTF-8")
            })?;
            let rs = if guard.rejoin_secret_bytes.is_empty() {
                None
            } else {
                Some(
                    String::from_utf8(guard.rejoin_secret_bytes.clone()).map_err(|_| {
                        OneSayError::invalid_input("rejoin_secret is not valid UTF-8")
                    })?,
                )
            };
            (js, rs)
        };

        if !is_valid_guest_secret(&join_secret) {
            return Err(OneSayError::invalid_input(
                "join_secret must be a 43-character URL-safe token ([A-Za-z0-9_-])",
            ));
        }
        if let Some(rs) = &current_rejoin {
            if !is_valid_guest_secret(rs) {
                return Err(OneSayError::invalid_input(
                    "rejoin_secret must be a 43-character URL-safe token ([A-Za-z0-9_-])",
                ));
            }
        }

        let req_key = self.next_idempotency_key(initial_idempotency_key, false)?;

        // Only omit initial visitor_content_consent once a rejoin_secret is present,
        // so retrying after a transient first-join failure still submits initial consent.
        let consent_input = if current_rejoin.is_none() {
            initial_consent.cloned()
        } else {
            None
        };

        let join_req = AgentCallJoinRequest {
            join_secret,
            display_name: display_name.to_string(),
            rejoin_secret: current_rejoin,
            visitor_content_consent: consent_input,
        };

        let mut opts = CallOptions::new().with_idempotency_key(req_key);
        if let Some(digest) = protocol_digest {
            opts = opts.with_registry_digest(digest);
        }

        let resp = match client.join_agent_call(&join_req, Some(&opts)) {
            Ok(r) => r,
            Err(e) => {
                if self.is_cleared() {
                    return Err(OneSayError::cancelled("token source secrets were cleared"));
                }
                return Err(e);
            }
        };

        let res = resp.data;
        if res.room_id.is_empty() {
            return Err(OneSayError::response_invalid(
                "guest admission response is missing room_id",
                Some(resp.status),
                resp.request_id.as_deref(),
            ));
        }
        if !is_admitted_connection_state(&res.state) || res.revoked_at.is_some() {
            return Err(OneSayError::response_invalid(
                "guest admission returned non-connectable connection state",
                Some(resp.status),
                resp.request_id.as_deref(),
            ));
        }

        let (server_url, participant_token) = validate_connection_material(
            &res.connection_material,
            resp.status,
            resp.request_id.as_deref(),
        )?;

        if let Some(new_rejoin) = &res.rejoin_secret {
            if !is_valid_guest_secret(new_rejoin) {
                return Err(OneSayError::response_invalid(
                    "guest admission returned a malformed rejoin_secret",
                    Some(resp.status),
                    resp.request_id.as_deref(),
                ));
            }
        }

        let consent_snap =
            parse_consent_snapshot(res.content_consent_state, res.content_consent_epoch)
                .or_else(|| parse_consent_from_jwt_claims(&participant_token));

        // Re-check cleared under mutex BEFORE writing rotated rejoin_secret or last_admission.
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.cleared || self.cancelled_flag.load(Ordering::SeqCst) {
                return Err(OneSayError::cancelled("token source secrets were cleared"));
            }
            if let Some(new_rejoin) = res.rejoin_secret {
                zeroize_vec(&mut guard.rejoin_secret_bytes);
                guard.rejoin_secret_bytes = new_rejoin.into_bytes();
            }
            guard.last_admission = Some(AdmissionSnapshot {
                room_id: res.room_id.clone(),
                connection_id: res.connection_id,
                participant_id: res.participant_id,
                agent_call_link_id: Some(res.agent_call_link_id),
                connection_generation: res.connection_generation,
                consent: consent_snap,
                capabilities: res.capabilities,
                microphone_publication_id: Some(res.microphone_publication.publication_id),
            });
        }

        Ok(LiveKitJoinCredentials::new(
            server_url,
            participant_token,
            display_name.to_string(),
            res.room_id,
        ))
    }

    fn fetch_authenticated(
        &self,
        cfg: &AuthenticatedConfig,
        override_name: Option<&str>,
    ) -> Result<LiveKitJoinCredentials, OneSayError> {
        if cfg.room_id.is_empty() || cfg.app_session_id.is_empty() {
            return Err(OneSayError::invalid_input(
                "room_id and app_session_id must not be empty",
            ));
        }

        let is_delegated = cfg
            .delegation_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if is_delegated
            && cfg
                .idempotency_key
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(OneSayError::invalid_input(
                "delegated RTC connections require an explicit Consent-bound idempotency_key",
            ));
        }

        let base_key = self.next_idempotency_key(cfg.idempotency_key.as_deref(), is_delegated)?;
        let payload = RTCConnectionCreateRequest {
            room_id: cfg.room_id.clone(),
            app_session_id: cfg.app_session_id.clone(),
            media_encryption: cfg.media_encryption.clone(),
            microphone_source_id: cfg.microphone_source_id.clone(),
            agent: cfg.agent.clone(),
        };

        let mut current_key = base_key.clone();
        for attempt in 0..=MAX_ROOM_PREPARATION_ATTEMPTS {
            self.check_not_cleared()?;
            let mut opts = CallOptions::new().with_idempotency_key(current_key.clone());
            if let Some(delegation_id) = cfg.delegation_id.as_deref().filter(|s| !s.trim().is_empty()) {
                opts = opts.with_delegation_id(delegation_id);
            }

            let resp = match cfg.control.create_rtc_connection(&payload, Some(&opts)) {
                Ok(r) => r,
                Err(e) => {
                    if self.is_cleared() {
                        return Err(OneSayError::cancelled("token source secrets were cleared"));
                    }
                    return Err(e);
                }
            };

            match resp.data {
                RtcConnectionCreateResult::Admitted(res) => {
                    if res.room_id != cfg.room_id {
                        return Err(OneSayError::response_invalid(
                            "RTC connection admission targeted a different room",
                            Some(resp.status),
                            resp.request_id.as_deref(),
                        ));
                    }
                    if res.app_session_id != cfg.app_session_id {
                        return Err(OneSayError::response_invalid(
                            "RTC connection admission targeted a different application session",
                            Some(resp.status),
                            resp.request_id.as_deref(),
                        ));
                    }
                    if !is_admitted_connection_state(&res.state) || res.revoked_at.is_some() {
                        return Err(OneSayError::response_invalid(
                            "RTC connection admission returned non-connectable state",
                            Some(resp.status),
                            resp.request_id.as_deref(),
                        ));
                    }

                    let (server_url, participant_token) = validate_connection_material(
                        &res.connection_material,
                        resp.status,
                        resp.request_id.as_deref(),
                    )?;
                    let consent_snap = parse_consent_from_jwt_claims(&participant_token);
                    let mic_pub_id = res
                        .microphone_publication
                        .map(|p| p.publication_id);

                    {
                        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.cleared || self.cancelled_flag.load(Ordering::SeqCst) {
                            return Err(OneSayError::cancelled("token source secrets were cleared"));
                        }
                        guard.last_admission = Some(AdmissionSnapshot {
                            room_id: res.room_id.clone(),
                            connection_id: res.connection_id,
                            participant_id: res.participant_id,
                            agent_call_link_id: None,
                            connection_generation: res.connection_generation,
                            consent: consent_snap,
                            capabilities: res.capabilities,
                            microphone_publication_id: mic_pub_id,
                        });
                    }

                    return Ok(LiveKitJoinCredentials::new(
                        server_url,
                        participant_token,
                        override_name.unwrap_or("").to_string(),
                        res.room_id,
                    ));
                }
                RtcConnectionCreateResult::Preparing(prep) => {
                    if prep.room_id != cfg.room_id {
                        return Err(OneSayError::response_invalid(
                            "RTC room preparation response targeted a different room",
                            Some(resp.status),
                            resp.request_id.as_deref(),
                        ));
                    }
                    if prep.state != "preparing" || prep.retry_after_ms < 1 {
                        return Err(OneSayError::response_invalid(
                            "RTC room preparation response has invalid state or retry_after_ms",
                            Some(resp.status),
                            resp.request_id.as_deref(),
                        ));
                    }
                    let clamped_ms =
                        (prep.retry_after_ms as u64).min(MAX_ROOM_PREPARATION_RETRY_DELAY_MS);
                    if is_delegated || attempt >= MAX_ROOM_PREPARATION_ATTEMPTS {
                        let msg = if is_delegated {
                            "room is preparing; delegated connection requires a fresh Consent-bound retry"
                        } else {
                            "room preparation did not complete within maximum retry attempts"
                        };
                        return Err(OneSayError::room_preparing(
                            msg,
                            Some(resp.status),
                            resp.request_id.as_deref(),
                            Some(clamped_ms),
                        ));
                    }
                    // Pre-check 255-byte idempotency key ceiling BEFORE sleeping.
                    let next_key = match derive_room_preparation_key(&base_key, attempt + 1) {
                        Ok(k) => k,
                        Err(_) => {
                            return Err(OneSayError::room_preparing(
                                "room is preparing; retry with a shorter idempotency key",
                                Some(resp.status),
                                resp.request_id.as_deref(),
                                Some(clamped_ms),
                            ));
                        }
                    };
                    current_key = next_key;
                    self.sleep_tracked(Duration::from_millis(clamped_ms))?;
                }
            }
        }

        Err(OneSayError::room_preparing(
            "room preparation did not complete",
            None,
            None,
            None,
        ))
    }

    fn fetch_device(
        &self,
        client: &OneSayControlClient,
        device_id: &str,
        agent_profile: &str,
        source_id: Option<&str>,
        initial_idempotency_key: Option<&str>,
        override_name: Option<&str>,
    ) -> Result<LiveKitJoinCredentials, OneSayError> {
        if device_id.trim().is_empty() {
            return Err(OneSayError::invalid_input("device_id must not be empty"));
        }
        let base_key = self.next_idempotency_key(initial_idempotency_key, false)?;
        let req = DeviceAgentCallStartRequest {
            agent_profile: agent_profile.to_string(),
            source_id: source_id.filter(|s| !s.is_empty()).map(str::to_string),
        };

        let mut current_key = base_key.clone();
        let mut preparing_room_id: Option<String> = None;

        for attempt in 0..=MAX_ROOM_PREPARATION_ATTEMPTS {
            self.check_not_cleared()?;
            let opts = CallOptions::new().with_idempotency_key(current_key.clone());
            let resp = match client.start_device_agent_call(device_id, &req, Some(&opts)) {
                Ok(r) => r,
                Err(e) => {
                    if self.is_cleared() {
                        return Err(OneSayError::cancelled("token source secrets were cleared"));
                    }
                    return Err(e);
                }
            };

            match resp.data {
                DeviceAgentCallStartResult::Started(res) => {
                    if res.room_id.is_empty() {
                        return Err(OneSayError::response_invalid(
                            "device agent call response is missing room_id",
                            Some(resp.status),
                            resp.request_id.as_deref(),
                        ));
                    }
                    if res.connection.room_id != res.room_id {
                        return Err(OneSayError::response_invalid(
                            "device agent call connection.room_id does not match room_id",
                            Some(resp.status),
                            resp.request_id.as_deref(),
                        ));
                    }
                    if let Some(expected_room) = &preparing_room_id {
                        if expected_room != &res.room_id {
                            return Err(OneSayError::response_invalid(
                                "device agent call admission targeted a different room than preparation",
                                Some(resp.status),
                                resp.request_id.as_deref(),
                            ));
                        }
                    }
                    if !is_admitted_connection_state(&res.connection.state)
                        || res.connection.revoked_at.is_some()
                    {
                        return Err(OneSayError::response_invalid(
                            "device agent call returned non-connectable state",
                            Some(resp.status),
                            resp.request_id.as_deref(),
                        ));
                    }
                    let (server_url, participant_token) = validate_connection_material(
                        &res.connection.connection_material,
                        resp.status,
                        resp.request_id.as_deref(),
                    )?;
                    let consent_snap = parse_consent_from_jwt_claims(&participant_token);

                    {
                        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.cleared || self.cancelled_flag.load(Ordering::SeqCst) {
                            return Err(OneSayError::cancelled("token source secrets were cleared"));
                        }
                        guard.last_admission = Some(AdmissionSnapshot {
                            room_id: res.room_id.clone(),
                            connection_id: res.connection.connection_id,
                            participant_id: res.connection.participant_id,
                            agent_call_link_id: None,
                            connection_generation: res.connection.connection_generation,
                            consent: consent_snap,
                            capabilities: res.connection.capabilities,
                            microphone_publication_id: Some(res.publication.publication_id),
                        });
                    }

                    return Ok(LiveKitJoinCredentials::new(
                        server_url,
                        participant_token,
                        override_name.unwrap_or("").to_string(),
                        res.room_id,
                    ));
                }
                DeviceAgentCallStartResult::Preparing(prep) => {
                    if prep.room_id.is_empty() {
                        return Err(OneSayError::response_invalid(
                            "device room preparation response is missing room_id",
                            Some(resp.status),
                            resp.request_id.as_deref(),
                        ));
                    }
                    if let Some(prev) = &preparing_room_id {
                        if prev != &prep.room_id {
                            return Err(OneSayError::response_invalid(
                                "device room preparation response changed room_id across retries",
                                Some(resp.status),
                                resp.request_id.as_deref(),
                            ));
                        }
                    } else {
                        preparing_room_id = Some(prep.room_id.clone());
                    }
                    if prep.state != "preparing" || prep.retry_after_ms < 1 {
                        return Err(OneSayError::response_invalid(
                            "device room preparation response has invalid state or retry_after_ms",
                            Some(resp.status),
                            resp.request_id.as_deref(),
                        ));
                    }
                    let clamped_ms =
                        (prep.retry_after_ms as u64).min(MAX_ROOM_PREPARATION_RETRY_DELAY_MS);
                    if attempt >= MAX_ROOM_PREPARATION_ATTEMPTS {
                        return Err(OneSayError::room_preparing(
                            "device room preparation did not complete within maximum retry attempts",
                            Some(resp.status),
                            resp.request_id.as_deref(),
                            Some(clamped_ms),
                        ));
                    }
                    let next_key = match derive_room_preparation_key(&base_key, attempt + 1) {
                        Ok(k) => k,
                        Err(_) => {
                            return Err(OneSayError::room_preparing(
                                "device room is preparing; retry with a shorter idempotency key",
                                Some(resp.status),
                                resp.request_id.as_deref(),
                                Some(clamped_ms),
                            ));
                        }
                    };
                    current_key = next_key;
                    self.sleep_tracked(Duration::from_millis(clamped_ms))?;
                }
            }
        }

        Err(OneSayError::room_preparing(
            "device room preparation did not complete",
            None,
            None,
            None,
        ))
    }

    fn snapshot_guest_secrets_for_consent(&self) -> Result<(String, String), OneSayError> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.cleared || self.cancelled_flag.load(Ordering::SeqCst) {
            return Err(OneSayError::cancelled("token source secrets were cleared"));
        }
        if guard.join_secret_bytes.is_empty() || guard.rejoin_secret_bytes.is_empty() {
            return Err(OneSayError {
                code: Some(OneSayErrorCode::ResourceStateInvalid),
                raw_code: OneSayErrorCode::ResourceStateInvalid
                    .wire_code()
                    .to_string(),
                status: None,
                error_type: "sdk.guest_secrets_unavailable".to_string(),
                message: "guest seat secrets are unavailable; join the call before mutating visitor consent".to_string(),
                request_id: None,
                retry_after_ms: None,
                details: None,
                retryable: false,
            });
        }
        let join_secret = String::from_utf8(guard.join_secret_bytes.clone())
            .map_err(|_| OneSayError::invalid_input("join_secret is not valid UTF-8"))?;
        let rejoin_secret = String::from_utf8(guard.rejoin_secret_bytes.clone())
            .map_err(|_| OneSayError::invalid_input("rejoin_secret is not valid UTF-8"))?;
        Ok((join_secret, rejoin_secret))
    }

    fn check_not_cleared(&self) -> Result<(), OneSayError> {
        if self.cancelled_flag.load(Ordering::SeqCst) {
            return Err(OneSayError::cancelled("token source secrets were cleared"));
        }
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.cleared {
            return Err(OneSayError::cancelled("token source secrets were cleared"));
        }
        Ok(())
    }

    fn sleep_tracked(&self, duration: Duration) -> Result<(), OneSayError> {
        self.check_not_cleared()?;
        if let Some(custom_sleep) = &self.sleep_fn {
            let completed = custom_sleep(duration, &self.cancelled_flag);
            if !completed || self.is_cleared() {
                return Err(OneSayError::cancelled("token source secrets were cleared"));
            }
            return Ok(());
        }
        let deadline = Instant::now() + duration;
        let (lock, cvar) = &self.wake_pair;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if *guard || self.is_cleared() {
                return Err(OneSayError::cancelled("token source secrets were cleared"));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(());
            }
            let remaining = deadline.duration_since(now);
            let (next_guard, timeout_res) = cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
            if *guard || self.is_cleared() {
                return Err(OneSayError::cancelled("token source secrets were cleared"));
            }
            if timeout_res.timed_out() {
                return Ok(());
            }
        }
    }

    fn next_idempotency_key(
        &self,
        initial_key: Option<&str>,
        is_delegated: bool,
    ) -> Result<String, OneSayError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.used_initial_key {
            let raw_key = match initial_key {
                Some(k) if !k.is_empty() => k.to_string(),
                _ => (self.idempotency_generator)(),
            };
            let valid = validate_idempotency_key(&raw_key)?;
            guard.used_initial_key = true;
            return Ok(valid);
        }
        if is_delegated {
            if let Some(k) = initial_key.filter(|s| !s.is_empty()) {
                return validate_idempotency_key(k);
            }
        }
        validate_idempotency_key(&(self.idempotency_generator)())
    }

    fn resolve_explicit_or_fresh_key(&self, explicit: Option<&str>) -> Result<String, OneSayError> {
        if let Some(k) = explicit.filter(|s| !s.is_empty()) {
            return validate_idempotency_key(k);
        }
        validate_idempotency_key(&(self.idempotency_generator)())
    }
}

impl Drop for OneSayTokenSource {
    fn drop(&mut self) {
        self.clear_secrets();
    }
}

fn update_admission_consent_locked(
    guard: &mut MutableState,
    res: &VisitorContentConsentResource,
) {
    let Some(admission) = guard.last_admission.as_mut() else {
        return;
    };
    let Some(snap) = parse_consent_snapshot(Some(res.state), Some(res.consent_epoch)) else {
        return;
    };
    let mut reducer = ConsentReducer::new(admission.consent);
    if reducer.apply(snap) {
        admission.consent = reducer.current();
    }
}

fn validate_connection_material(
    mat: &RTCConnectionMaterial,
    status: u16,
    request_id: Option<&str>,
) -> Result<(String, String), OneSayError> {
    if mat.type_ != "livekit.v1" {
        return Err(OneSayError::response_invalid(
            "unsupported RTC connection material type",
            Some(status),
            request_id,
        ));
    }
    let trimmed_url = mat.server_url.trim();
    if trimmed_url.is_empty()
        || trimmed_url.len() > MAX_SERVER_URL_LEN
        || trimmed_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '\\'))
    {
        return Err(OneSayError::response_invalid(
            "RTC connection material server_url is invalid",
            Some(status),
            request_id,
        ));
    }
    let (scheme_raw, rest) = trimmed_url.split_once("://").ok_or_else(|| {
        OneSayError::response_invalid(
            "RTC connection material server_url is invalid",
            Some(status),
            request_id,
        )
    })?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(OneSayError::response_invalid(
            "RTC connection material server_url is invalid",
            Some(status),
            request_id,
        ));
    }
    let is_loopback = if authority.starts_with('[') {
        let close = authority.find(']').ok_or_else(|| {
            OneSayError::response_invalid(
                "RTC connection material server_url is invalid",
                Some(status),
                request_id,
            )
        })?;
        let addr = authority[1..close].parse::<Ipv6Addr>().map_err(|_| {
            OneSayError::response_invalid(
                "RTC connection material server_url is invalid",
                Some(status),
                request_id,
            )
        })?;
        let trailing = &authority[close + 1..];
        if !trailing.is_empty() {
            let port_str = trailing.strip_prefix(':').ok_or_else(|| {
                OneSayError::response_invalid(
                    "RTC connection material server_url is invalid",
                    Some(status),
                    request_id,
                )
            })?;
            validate_rtc_port(port_str, status, request_id)?;
        }
        addr == Ipv6Addr::LOCALHOST
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(OneSayError::response_invalid(
                "RTC connection material server_url is invalid",
                Some(status),
                request_id,
            ));
        }
        let host_part = match authority.split_once(':') {
            Some((h, port_str)) => {
                validate_rtc_port(port_str, status, request_id)?;
                h
            }
            None => authority,
        };
        let host = host_part.to_ascii_lowercase();
        let norm = host.trim_end_matches('.');
        if norm.is_empty()
            || host.contains("..")
            || host.starts_with('.')
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(OneSayError::response_invalid(
                "RTC connection material server_url is invalid",
                Some(status),
                request_id,
            ));
        }
        norm == "localhost" || norm == "127.0.0.1"
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if !(scheme == "wss" || (scheme == "ws" && is_loopback)) {
        return Err(OneSayError::response_invalid(
            "RTC connection material server_url must use wss:// (or loopback ws://)",
            Some(status),
            request_id,
        ));
    }

    // Deliberately NEVER inspects or rejects JWT expiry against the local wall clock:
    // livekit-server validates JWT expiry authoritatively.
    let token = mat.access_token.trim();
    if !is_valid_three_segment_jwt(token) {
        return Err(OneSayError::response_invalid(
            "RTC connection material access_token is not a valid 3-segment JWT",
            Some(status),
            request_id,
        ));
    }
    Ok((trimmed_url.to_string(), token.to_string()))
}

fn validate_rtc_port(
    port_str: &str,
    status: u16,
    request_id: Option<&str>,
) -> Result<u16, OneSayError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OneSayError::response_invalid(
            "RTC connection material server_url port is invalid",
            Some(status),
            request_id,
        ));
    }
    let port = port_str.parse::<u16>().map_err(|_| {
        OneSayError::response_invalid(
            "RTC connection material server_url port is invalid",
            Some(status),
            request_id,
        )
    })?;
    if port == 0 {
        return Err(OneSayError::response_invalid(
            "RTC connection material server_url port is invalid",
            Some(status),
            request_id,
        ));
    }
    Ok(port)
}

fn validate_display_name(name: &str) -> Result<(), OneSayError> {
    if name.trim().is_empty() || name.chars().count() > 64 {
        return Err(OneSayError::invalid_input(
            "display_name must be 1 to 64 printable characters",
        ));
    }
    if name.chars().any(|c| (c as u32) < 0x20 || (c as u32) == 0x7f) {
        return Err(OneSayError::invalid_input(
            "display_name must not contain control characters",
        ));
    }
    Ok(())
}

fn is_valid_guest_secret(val: &str) -> bool {
    val.len() == GUEST_SECRET_LENGTH
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_admitted_connection_state(state: &str) -> bool {
    state == "prepared" || state == "active"
}

fn is_valid_three_segment_jwt(token: &str) -> bool {
    if token.is_empty() || token.len() > MAX_JWT_LEN {
        return false;
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts.iter().all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}
