use crate::approval_gate::{
    current_epoch_ms, ApprovalDecision, ApprovalError, ApprovalGate, ApprovalGrant,
    ApprovalRequest, ApprovalRequestInput,
};
use crate::computer_use_helper::{
    ComputerUseHelper, HelperError, NativePlatformAdapter, OsSandboxProfile, PlatformBackendKind,
    WorkspaceSandbox,
};
use crate::diagnostics::{collect_local_diagnostics, LocalDiagnosticsReport};
use crate::endpoint_guard::{
    parse_suffix_list, EndpointGuardError, EndpointGuardPolicy, RegionEndpointProfile,
    ValidatedRegionProfile, ALLOWED_DOMAIN_SUFFIXES_ENV, ALLOW_DEV_LOOPBACK_ENV,
};
use crate::local_channel_bridge::{
    BridgeChannelRecord, BridgeError, BridgeTransportMode, HostPlatform, LocalBridgeChannel,
    LocalChannelBridgeManager, RiskDisclaimerAcceptance,
};
use crate::offline_engine::{
    OfflineEngineError, OfflineEngineManager, OfflineEngineState, OfflinePackManifest,
};
use crate::tray::DesktopLocale;
#[cfg(feature = "tauri-shell")]
use crate::tray::{build_tray_menu_model, TrayMenuModel};
use crate::updater_manifest::{
    validate_latest_manifest_json, UpdaterManifestError, ValidatedUpdaterManifest,
};
use crate::{APP_BUNDLE_ID, PRODUCT_NAME};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Mutex;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionsCatalogFile {
    pub schema_version: u32,
    pub default_region: String,
    pub allowed_domain_suffixes: Vec<String>,
    #[serde(default)]
    pub additional_icp_domain_suffixes: Vec<String>,
    pub regions: BTreeMap<String, RegionEndpointProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopStatusResponse {
    pub product_name: String,
    pub bundle_id: String,
    pub server_now_epoch_ms: u64,
    pub active_region_id: String,
    pub workspace_url: String,
    pub livekit_ws_url: String,
    pub allowed_domain_suffixes: Vec<String>,
    pub platform_backend: PlatformBackendKind,
    pub sandbox_profile: OsSandboxProfile,
    pub pending_approvals_count: usize,
    pub offline_engine_state: OfflineEngineState,
    pub local_bridge_channels: Vec<BridgeChannelRecord>,
}

/// Client payload for deciding an ApprovalCard request; timestamp is strictly read on the Rust host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitApprovalDecisionRequest {
    pub request_id: String,
    pub nonce: String,
    pub decision: ApprovalDecision,
}

/// Client payload for toggling a local home-IP channel bridge; `disclaimer_version` is never
/// auto-populated on the backend and acceptance timestamp is strictly stamped by the Rust host clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToggleLocalBridgeRequest {
    pub channel: LocalBridgeChannel,
    pub enabled: bool,
    pub disclaimer_accepted: bool,
    pub disclaimer_version: String,
    pub accepted_by_principal_id: Option<String>,
    pub revoke_disclaimer_on_disable: bool,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DesktopCommandError {
    #[error("failed to parse regions configuration JSON: {0}")]
    InvalidConfigJson(String),
    #[error("endpoint guard rejected configuration: {0}")]
    EndpointGuard(#[from] EndpointGuardError),
    #[error("unknown region_id '{region_id}'")]
    UnknownRegion { region_id: String },
    #[error("regions catalog must define at least one region")]
    NoRegionsConfigured,
    #[error("approval gate error: {0}")]
    Approval(#[from] ApprovalError),
    #[error("computer use helper error: {0}")]
    Helper(#[from] HelperError),
    #[error("offline engine error: {0}")]
    OfflineEngine(#[from] OfflineEngineError),
    #[error("local channel bridge error: {0}")]
    Bridge(#[from] BridgeError),
    #[error("updater manifest error: {0}")]
    UpdaterManifest(#[from] UpdaterManifestError),
    #[error("runtime state lock poisoned")]
    StateLockPoisoned,
}

pub struct DesktopRuntimeState {
    pub endpoint_guard: EndpointGuardPolicy,
    pub validated_regions: BTreeMap<String, ValidatedRegionProfile>,
    pub active_region_id: String,
    pub locale: DesktopLocale,
    pub approval_gate: ApprovalGate,
    pub computer_use_helper: ComputerUseHelper<NativePlatformAdapter>,
    pub offline_engine: OfflineEngineManager,
    pub local_bridge: LocalChannelBridgeManager,
}

impl DesktopRuntimeState {
    /// Initializes desktop runtime state from the multi-region JSON catalog, validating every
    /// configured endpoint through `EndpointGuardPolicy` and seeding `ApprovalGate` with OS RNG.
    pub fn from_regions_config_json(
        raw_json: &str,
        workspace_roots: Vec<String>,
        host_platform: HostPlatform,
    ) -> Result<Self, DesktopCommandError> {
        Self::from_regions_config_json_with_env(raw_json, workspace_roots, host_platform, |_| None)
    }

    /// Initializes desktop runtime state from the multi-region JSON catalog plus optional
    /// environment suffix / dev-loopback overrides. Fails closed when zero suffixes are configured.
    pub fn from_regions_config_json_with_env<F>(
        raw_json: &str,
        workspace_roots: Vec<String>,
        host_platform: HostPlatform,
        get_env: F,
    ) -> Result<Self, DesktopCommandError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let catalog: RegionsCatalogFile = serde_json::from_str(raw_json)
            .map_err(|err| DesktopCommandError::InvalidConfigJson(err.to_string()))?;

        let mut configured_suffixes = Vec::new();
        for suffix in catalog
            .allowed_domain_suffixes
            .iter()
            .chain(catalog.additional_icp_domain_suffixes.iter())
        {
            configured_suffixes.push(suffix.clone());
        }
        if let Some(env_suffixes) = get_env(ALLOWED_DOMAIN_SUFFIXES_ENV) {
            configured_suffixes.extend(parse_suffix_list(&env_suffixes));
        }
        let mut endpoint_guard = EndpointGuardPolicy::from_allowed_suffixes(configured_suffixes)?;
        if let Some(raw_dev) = get_env(ALLOW_DEV_LOOPBACK_ENV) {
            let trimmed = raw_dev.trim().to_ascii_lowercase();
            match trimmed.as_str() {
                "" | "0" | "false" => {}
                "1" | "true" => {
                    endpoint_guard = endpoint_guard.with_dev_loopback(true);
                }
                other => {
                    return Err(DesktopCommandError::EndpointGuard(
                        EndpointGuardError::InvalidEnvConfig {
                            var: ALLOW_DEV_LOOPBACK_ENV,
                            reason: format!(
                                "expected 'true', 'false', '1', or '0', got '{other}'"
                            ),
                        },
                    ));
                }
            }
        }

        let mut validated_regions = BTreeMap::new();
        for (key, profile) in &catalog.regions {
            let validated = endpoint_guard.validate_region_profile(profile)?;
            validated_regions.insert(key.clone(), validated);
        }

        if validated_regions.is_empty() {
            return Err(DesktopCommandError::NoRegionsConfigured);
        }

        let active_region_id = if catalog.default_region == "auto" {
            validated_regions
                .keys()
                .next()
                .cloned()
                .ok_or(DesktopCommandError::NoRegionsConfigured)?
        } else if validated_regions.contains_key(&catalog.default_region) {
            catalog.default_region
        } else {
            return Err(DesktopCommandError::UnknownRegion {
                region_id: catalog.default_region,
            });
        };

        let sandbox = WorkspaceSandbox::new(workspace_roots)?;
        let computer_use_helper = ComputerUseHelper::new(NativePlatformAdapter, sandbox);
        let approval_gate = ApprovalGate::new_with_os_rng()?;

        Ok(Self {
            endpoint_guard,
            validated_regions,
            active_region_id,
            locale: DesktopLocale::default(),
            approval_gate,
            computer_use_helper,
            offline_engine: OfflineEngineManager::new(),
            local_bridge: LocalChannelBridgeManager::new(host_platform),
        })
    }

    pub fn set_locale(&mut self, locale: DesktopLocale) -> DesktopLocale {
        self.locale = locale;
        self.locale
    }

    pub fn diagnostics_snapshot_at(&self, host_now_ms: u64) -> LocalDiagnosticsReport {
        collect_local_diagnostics(self, self.locale, host_now_ms)
    }

    pub fn validate_updater_manifest_json(
        &self,
        raw_json: &str,
    ) -> Result<ValidatedUpdaterManifest, DesktopCommandError> {
        Ok(validate_latest_manifest_json(
            raw_json,
            &self.endpoint_guard,
        )?)
    }

    pub fn active_region(&self) -> &ValidatedRegionProfile {
        self.validated_regions
            .get(&self.active_region_id)
            .expect("active_region_id always exists in validated_regions")
    }

    pub fn select_region(
        &mut self,
        region_id: &str,
    ) -> Result<&ValidatedRegionProfile, DesktopCommandError> {
        let key = region_id.trim();
        if !self.validated_regions.contains_key(key) {
            return Err(DesktopCommandError::UnknownRegion {
                region_id: key.to_string(),
            });
        }
        self.active_region_id = key.to_string();
        Ok(self.active_region())
    }

    pub fn status_snapshot_at(&mut self, host_now_ms: u64) -> DesktopStatusResponse {
        let pending_approvals_count = self.approval_gate.list_pending(host_now_ms).len();
        let region = self.active_region().clone();
        DesktopStatusResponse {
            product_name: PRODUCT_NAME.to_string(),
            bundle_id: APP_BUNDLE_ID.to_string(),
            server_now_epoch_ms: host_now_ms,
            active_region_id: region.region_id,
            workspace_url: region.workspace.normalized_url,
            livekit_ws_url: region.livekit_signal.normalized_url,
            allowed_domain_suffixes: self.endpoint_guard.allowed_suffixes().to_vec(),
            platform_backend: self.computer_use_helper.backend_kind(),
            sandbox_profile: self.computer_use_helper.sandbox_profile(),
            pending_approvals_count,
            offline_engine_state: self.offline_engine.state().clone(),
            local_bridge_channels: self.local_bridge.list_channels(),
        }
    }

    pub fn enqueue_approval_at(
        &mut self,
        input: ApprovalRequestInput,
        host_now_ms: u64,
    ) -> Result<ApprovalRequest, DesktopCommandError> {
        Ok(self.approval_gate.create_request(input, host_now_ms)?)
    }

    pub fn submit_approval_decision_at(
        &mut self,
        req: SubmitApprovalDecisionRequest,
        host_now_ms: u64,
    ) -> Result<Option<ApprovalGrant>, DesktopCommandError> {
        Ok(self.approval_gate.decide(
            &req.request_id,
            &req.nonce,
            req.decision,
            host_now_ms,
        )?)
    }

    pub fn start_offline_pack_download(
        &mut self,
        manifest: &OfflinePackManifest,
    ) -> Result<u64, DesktopCommandError> {
        Ok(self
            .offline_engine
            .begin_or_resume_download(manifest, &self.endpoint_guard)?)
    }

    pub fn set_offline_engine_enabled(
        &mut self,
        enabled: bool,
    ) -> Result<OfflineEngineState, DesktopCommandError> {
        self.offline_engine.set_enabled(enabled)?;
        Ok(self.offline_engine.state().clone())
    }

    /// Toggles a local bridge channel using the authoritative Rust host timestamp and strictly
    /// forwarding `req.disclaimer_version` unmodified so empty/stale versions fail closed.
    pub fn toggle_local_bridge_at(
        &mut self,
        req: ToggleLocalBridgeRequest,
        host_now_ms: u64,
    ) -> Result<BridgeChannelRecord, DesktopCommandError> {
        if !req.enabled {
            return Ok(self
                .local_bridge
                .disable_channel(req.channel, req.revoke_disclaimer_on_disable)
                .clone());
        }

        let acceptance = RiskDisclaimerAcceptance {
            channel: req.channel,
            disclaimer_version: req.disclaimer_version,
            disclaimer_accepted: req.disclaimer_accepted,
            accepted_at_epoch_ms: Some(host_now_ms),
            accepted_by_principal_id: req.accepted_by_principal_id,
            transport_mode: BridgeTransportMode::LocalHomeIp,
        };
        Ok(self.local_bridge.enable_channel(acceptance)?.clone())
    }
}

pub struct DesktopStateHandle {
    pub inner: Mutex<DesktopRuntimeState>,
}

impl DesktopStateHandle {
    pub fn new(state: DesktopRuntimeState) -> Self {
        Self {
            inner: Mutex::new(state),
        }
    }
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn get_desktop_status(
    state: tauri::State<'_, DesktopStateHandle>,
) -> Result<DesktopStatusResponse, String> {
    let host_now_ms = current_epoch_ms().map_err(|err| err.to_string())?;
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    Ok(guard.status_snapshot_at(host_now_ms))
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn select_desktop_region(
    state: tauri::State<'_, DesktopStateHandle>,
    region_id: String,
) -> Result<ValidatedRegionProfile, String> {
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    guard
        .select_region(&region_id)
        .map(Clone::clone)
        .map_err(|err| err.to_string())
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn list_pending_approvals(
    state: tauri::State<'_, DesktopStateHandle>,
) -> Result<Vec<ApprovalRequest>, String> {
    let host_now_ms = current_epoch_ms().map_err(|err| err.to_string())?;
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    Ok(guard.approval_gate.list_pending(host_now_ms))
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn submit_approval_decision(
    state: tauri::State<'_, DesktopStateHandle>,
    request: SubmitApprovalDecisionRequest,
) -> Result<Option<ApprovalGrant>, String> {
    let host_now_ms = current_epoch_ms().map_err(|err| err.to_string())?;
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    guard
        .submit_approval_decision_at(request, host_now_ms)
        .map_err(|err| err.to_string())
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn set_offline_engine_enabled(
    state: tauri::State<'_, DesktopStateHandle>,
    enabled: bool,
) -> Result<OfflineEngineState, String> {
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    guard
        .set_offline_engine_enabled(enabled)
        .map_err(|err| err.to_string())
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn toggle_local_bridge(
    state: tauri::State<'_, DesktopStateHandle>,
    request: ToggleLocalBridgeRequest,
) -> Result<BridgeChannelRecord, String> {
    let host_now_ms = current_epoch_ms().map_err(|err| err.to_string())?;
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    guard
        .toggle_local_bridge_at(request, host_now_ms)
        .map_err(|err| err.to_string())
}

/// Strictly read-only local connection, sandbox, and bridge health diagnostics using the
/// authoritative Rust host clock. Never exposes plaintext credentials, tokens, or principal IDs.
#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn get_local_diagnostics(
    state: tauri::State<'_, DesktopStateHandle>,
) -> Result<LocalDiagnosticsReport, String> {
    let host_now_ms = current_epoch_ms().map_err(|err| err.to_string())?;
    let guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    Ok(guard.diagnostics_snapshot_at(host_now_ms))
}

/// Returns the trilingual system tray menu model for the active (or requested) locale.
#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn get_tray_menu_model(
    state: tauri::State<'_, DesktopStateHandle>,
    locale: Option<String>,
    main_window_visible: Option<bool>,
) -> Result<TrayMenuModel, String> {
    let guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    let resolved_locale = locale
        .as_deref()
        .map(DesktopLocale::from_tag)
        .unwrap_or(guard.locale);
    Ok(build_tray_menu_model(
        resolved_locale,
        main_window_visible.unwrap_or(true),
    ))
}

/// Validates a 4-platform Tauri v2 `latest.json` updater manifest against SemVer 2.0, HTTPS
/// allowlist rules, and minisign signature structure.
#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn validate_updater_manifest(
    state: tauri::State<'_, DesktopStateHandle>,
    raw_json: String,
) -> Result<ValidatedUpdaterManifest, String> {
    let guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    guard
        .validate_updater_manifest_json(&raw_json)
        .map_err(|err| err.to_string())
}

/// Helper used by `lib.rs` headless self-check entry point so authoritative host time is never 0.
pub fn snapshot_with_host_clock(
    state: &mut DesktopRuntimeState,
) -> Result<DesktopStatusResponse, DesktopCommandError> {
    let host_now_ms = current_epoch_ms()?;
    Ok(state.status_snapshot_at(host_now_ms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval_gate::HighRiskActionKind;
    use crate::local_channel_bridge::CURRENT_DISCLAIMER_VERSION;

    const TEMPLATE_REGIONS_JSON: &str = include_str!("../../config/regions.template.json");

    #[test]
    fn boots_multi_region_state_and_fails_closed_on_empty_disclaimer_version() {
        let mut state = DesktopRuntimeState::from_regions_config_json(
            TEMPLATE_REGIONS_JSON,
            vec!["/Users/demo/OneSayWorkspace".to_string()],
            HostPlatform::Windows,
        )
        .expect("template regions must validate cleanly");

        let status = state.status_snapshot_at(1_000);
        assert_eq!(status.bundle_id, "com.onesay.agent.desktop");
        assert_eq!(status.product_name, "OneSay Desktop");
        assert_eq!(status.server_now_epoch_ms, 1_000);
        assert!(status.workspace_url.starts_with("https://"));
        assert!(status.livekit_ws_url.starts_with("wss://"));

        // Switch region cleanly between canonical opaque template regions (primary and cell2).
        let primary = state.select_region("primary").expect("primary region exists");
        assert_eq!(primary.workspace.host, "agent.primary.example.invalid");
        let cell2 = state.select_region("cell2").expect("cell2 region exists");
        assert_eq!(cell2.workspace.host, "agent.cell2.example.invalid");

        // Empty disclaimer_version must fail closed with DisclaimerVersionMismatch (never auto-filled).
        let empty_ver = state.toggle_local_bridge_at(
            ToggleLocalBridgeRequest {
                channel: LocalBridgeChannel::PersonalWeChat,
                enabled: true,
                disclaimer_accepted: true,
                disclaimer_version: "".to_string(),
                accepted_by_principal_id: Some("usr_1".to_string()),
                revoke_disclaimer_on_disable: false,
            },
            5_000,
        );
        assert!(matches!(
            empty_ver,
            Err(DesktopCommandError::Bridge(
                BridgeError::DisclaimerVersionMismatch { .. }
            ))
        ));

        // Zero host timestamp is also rejected fail-closed.
        let zero_ts = state.toggle_local_bridge_at(
            ToggleLocalBridgeRequest {
                channel: LocalBridgeChannel::PersonalWeChat,
                enabled: true,
                disclaimer_accepted: true,
                disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
                accepted_by_principal_id: Some("usr_1".to_string()),
                revoke_disclaimer_on_disable: false,
            },
            0,
        );
        assert!(matches!(
            zero_ts,
            Err(DesktopCommandError::Bridge(
                BridgeError::IncompleteDisclaimerEvidence
            ))
        ));

        // Approval lifecycle through command boundary with host clock injection.
        let req = state
            .enqueue_approval_at(
                ApprovalRequestInput {
                    action_kind: HighRiskActionKind::FileDelete,
                    action_summary: "Delete obsolete export".to_string(),
                    target_resource: "/Users/demo/OneSayWorkspace/old.csv".to_string(),
                    payload_canonical: r#"{"op":"delete","target_path":"/Users/demo/OneSayWorkspace/old.csv"}"#.to_string(),
                    ttl_ms: Some(30_000),
                },
                2_000,
            )
            .unwrap();
        let grant = state
            .submit_approval_decision_at(
                SubmitApprovalDecisionRequest {
                    request_id: req.request_id,
                    nonce: req.nonce,
                    decision: ApprovalDecision::Approve,
                },
                2_500,
            )
            .unwrap();
        assert!(grant.is_some());
    }
}
