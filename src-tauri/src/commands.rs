// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
use crate::approval_gate::{
    display_epoch_ms, ApprovalDecision, ApprovalError, ApprovalGate, ApprovalGrant,
    ApprovalRequest, ApprovalRequestInput,
};
use crate::computer_use_helper::{
    ComputerUseHelper, HelperError, NativePlatformAdapter, OsSandboxProfile, PlatformBackendKind,
    WorkspaceSandbox,
};
use crate::desktop_prefs::{
    generate_install_id, local_desktop_principal_id, CloseWindowAction, DesktopPreferencesStore,
    PreferencesError,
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
    /// Release channels (an `https://` origin plus optional path scope) that may host updater
    /// manifests and artifacts outside `allowed_domain_suffixes`.
    #[serde(default)]
    pub updater_release_origins: Vec<String>,
    /// Region preference order used when `default_region` is `"auto"`; required when the catalog
    /// has more than one region so the first-launch region never depends on key order.
    #[serde(default)]
    pub auto_region_order: Vec<String>,
    pub regions: BTreeMap<String, RegionEndpointProfile>,
}

/// Resolves the catalog's startup region (before any persisted user choice is applied):
/// an explicit `default_region` must name a region; `"auto"` takes the first
/// `auto_region_order` entry, or the only region of a single-region catalog. Every
/// `auto_region_order` entry must name a region exactly once. Mirrors `ui/contracts.mjs`
/// `validateCatalogRegionDefaults` / `resolveCatalogStartupRegion`.
pub fn resolve_catalog_default_region<V>(
    default_region: &str,
    auto_region_order: &[String],
    regions: &BTreeMap<String, V>,
) -> Result<String, DesktopCommandError> {
    let mut order: Vec<&str> = Vec::with_capacity(auto_region_order.len());
    for raw in auto_region_order {
        let id = raw.trim();
        if !regions.contains_key(id) {
            return Err(DesktopCommandError::InvalidAutoRegionOrder {
                reason: format!("entry '{id}' does not name a catalog region"),
            });
        }
        if order.contains(&id) {
            return Err(DesktopCommandError::InvalidAutoRegionOrder {
                reason: format!("entry '{id}' is listed twice"),
            });
        }
        order.push(id);
    }

    let default_region = default_region.trim();
    if default_region != "auto" {
        return if regions.contains_key(default_region) {
            Ok(default_region.to_string())
        } else {
            Err(DesktopCommandError::UnknownRegion {
                region_id: default_region.to_string(),
            })
        };
    }
    if let Some(first) = order.first() {
        return Ok((*first).to_string());
    }
    match regions.len() {
        0 => Err(DesktopCommandError::NoRegionsConfigured),
        1 => Ok(regions
            .keys()
            .next()
            .cloned()
            .expect("single-region catalog has one key")),
        _ => Err(DesktopCommandError::AutoRegionOrderRequired),
    }
}

/// What `apply_boot_preferences` restored from the app config directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPreferencesOutcome {
    /// `true` when the install id lives in the app config directory; `false` when the directory
    /// was unusable and an in-memory id is used for this run only.
    pub install_id_persisted: bool,
    /// The persisted region choice that was applied.
    pub restored_region_id: Option<String>,
    /// A persisted region choice that no longer names a catalog region and was ignored.
    pub ignored_region_id: Option<String>,
    /// The persisted close-window behavior restored at boot.
    pub restored_close_action: CloseWindowAction,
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
    pub close_action: CloseWindowAction,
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
/// The accepting principal is never part of the payload: the Rust side binds the trusted local
/// principal (OS account + install id, see `desktop_prefs`), and any principal field a webview
/// sends is ignored by deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToggleLocalBridgeRequest {
    pub channel: LocalBridgeChannel,
    pub enabled: bool,
    pub disclaimer_accepted: bool,
    pub disclaimer_version: String,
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
    #[error("regions catalog default_region \"auto\" with more than one region requires a non-empty auto_region_order")]
    AutoRegionOrderRequired,
    #[error("invalid regions catalog auto_region_order: {reason}")]
    InvalidAutoRegionOrder { reason: String },
    #[error("desktop preferences error: {0}")]
    Preferences(#[from] PreferencesError),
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
    /// Region the catalog rule selects before any persisted user choice (`default_region` or
    /// the `"auto"` rule).
    pub catalog_default_region_id: String,
    pub locale: DesktopLocale,
    pub approval_gate: ApprovalGate,
    pub computer_use_helper: ComputerUseHelper<NativePlatformAdapter>,
    pub offline_engine: OfflineEngineManager,
    pub local_bridge: LocalChannelBridgeManager,
    /// Trusted local principal (OS account + install id) bound on the Rust side at boot; the
    /// only principal that can accept the local bridge risk disclaimer.
    local_principal_id: Option<String>,
    /// Per-install anonymous hex identifier (loaded/created in desktop preferences at boot),
    /// sent as `hardware_id` during RFC 8628 desktop device pairing.
    install_id: Option<String>,
    /// Preferences store in the app config directory, set at boot when the directory is usable.
    preferences: Option<DesktopPreferencesStore>,
    /// Region id currently persisted in the preferences store.
    persisted_region_id: Option<String>,
    /// Close-window behavior (`ask` | `minimize_to_tray` | `quit`), restored at boot and persisted
    /// when the user changes it in Desktop Settings or via "Remember my choice".
    pub close_action: CloseWindowAction,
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
        let mut endpoint_guard = EndpointGuardPolicy::from_allowed_suffixes(configured_suffixes)?
            .with_updater_release_origins(&catalog.updater_release_origins)?;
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
                            reason: format!("expected 'true', 'false', '1', or '0', got '{other}'"),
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

        let active_region_id = resolve_catalog_default_region(
            &catalog.default_region,
            &catalog.auto_region_order,
            &validated_regions,
        )?;

        let sandbox = WorkspaceSandbox::new(workspace_roots)?;
        let computer_use_helper = ComputerUseHelper::new(NativePlatformAdapter, sandbox);
        let approval_gate = ApprovalGate::new_with_os_rng()?;

        Ok(Self {
            endpoint_guard,
            validated_regions,
            catalog_default_region_id: active_region_id.clone(),
            active_region_id,
            locale: DesktopLocale::default(),
            approval_gate,
            computer_use_helper,
            offline_engine: OfflineEngineManager::new(),
            local_bridge: LocalChannelBridgeManager::new(host_platform),
            local_principal_id: None,
            install_id: None,
            preferences: None,
            persisted_region_id: None,
            close_action: CloseWindowAction::default(),
        })
    }

    /// Applies the per-install preferences from the app config directory at boot: binds the
    /// trusted local principal (OS account + install id, never anything a webview sends) and
    /// restores the user's region choice when it still names a catalog region. An unusable
    /// directory (or none at all) never blocks startup: an in-memory install id is used for this
    /// run and region choices are not persisted.
    pub fn apply_boot_preferences(
        &mut self,
        store: Option<DesktopPreferencesStore>,
        os_account: Option<&str>,
    ) -> Result<BootPreferencesOutcome, DesktopCommandError> {
        let loaded = store.and_then(|store| match store.load_or_create_install_id() {
            Ok((install_id, prefs)) => Some((store, install_id, prefs)),
            Err(err) => {
                eprintln!("OneSay Desktop: desktop preferences unavailable: {err}");
                None
            }
        });
        let (install_id, persisted_region, persisted_close_action, install_id_persisted) =
            match loaded {
                Some((store, install_id, prefs)) => {
                    self.preferences = Some(store);
                    (install_id, prefs.region_id, prefs.close_action, true)
                }
                None => {
                    self.preferences = None;
                    (
                        generate_install_id()?,
                        None,
                        CloseWindowAction::default(),
                        false,
                    )
                }
            };
        self.install_id = Some(install_id.clone());
        self.local_principal_id = Some(local_desktop_principal_id(os_account, &install_id));
        self.close_action = persisted_close_action;

        let mut outcome = BootPreferencesOutcome {
            install_id_persisted,
            restored_region_id: None,
            ignored_region_id: None,
            restored_close_action: persisted_close_action,
        };
        if let Some(region_id) = persisted_region.map(|id| id.trim().to_string()) {
            if self.validated_regions.contains_key(&region_id) {
                self.active_region_id = region_id.clone();
                self.persisted_region_id = Some(region_id.clone());
                outcome.restored_region_id = Some(region_id);
            } else if !region_id.is_empty() {
                outcome.ignored_region_id = Some(region_id);
            }
        }
        Ok(outcome)
    }

    /// Trusted local principal bound at boot, if any.
    pub fn local_principal_id(&self) -> Option<&str> {
        self.local_principal_id.as_deref()
    }

    /// Stable per-install hex identifier bound at boot, if any.
    pub fn install_id(&self) -> Option<&str> {
        self.install_id.as_deref()
    }

    /// Returns the per-install hex identifier, generating an in-memory one if boot preferences
    /// were not applied (e.g. headless/test runs).
    pub fn ensure_install_id(&mut self) -> Result<&str, DesktopCommandError> {
        if self.install_id.is_none() {
            self.install_id = Some(generate_install_id()?);
        }
        Ok(self.install_id.as_deref().unwrap_or_default())
    }

    pub fn set_locale(&mut self, locale: DesktopLocale) -> DesktopLocale {
        self.locale = locale;
        self.locale
    }

    pub fn close_action(&self) -> CloseWindowAction {
        self.close_action
    }

    /// Updates the close-window policy and persists it in `desktop-preferences.json` when the
    /// app config directory is available.
    pub fn set_close_action(
        &mut self,
        action: CloseWindowAction,
    ) -> Result<CloseWindowAction, DesktopCommandError> {
        if let Some(store) = &self.preferences {
            store.save_close_action(action)?;
        }
        self.close_action = action;
        Ok(self.close_action)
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

    /// Selects a region on the user's request and persists the choice in the app config
    /// directory (when available) so the next launch opens the same region. A failed write keeps
    /// the selection for this run and is reported on stderr; it is retried on the next selection.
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
        if self.persisted_region_id.as_deref() != Some(key) {
            if let Some(store) = &self.preferences {
                match store.save_region_choice(key) {
                    Ok(()) => self.persisted_region_id = Some(key.to_string()),
                    Err(err) => eprintln!("OneSay Desktop: failed to persist region choice: {err}"),
                }
            }
        }
        Ok(self.active_region())
    }

    pub fn status_snapshot_at(&mut self, host_now_ms: u64) -> DesktopStatusResponse {
        let pending_approvals_count = self.approval_gate.list_pending().len();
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
            close_action: self.close_action,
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
        Ok(self
            .approval_gate
            .decide(&req.request_id, &req.nonce, req.decision, host_now_ms)?)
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
    /// forwarding `req.disclaimer_version` unmodified so empty/stale versions fail closed. The
    /// accepting principal is the trusted local principal bound at boot; without one the
    /// acceptance fails closed (`IncompleteDisclaimerEvidence`).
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
            accepted_by_principal_id: self.local_principal_id.clone(),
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
    let host_now_ms = display_epoch_ms();
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    Ok(guard.status_snapshot_at(host_now_ms))
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn select_desktop_region(
    app: tauri::AppHandle,
    state: tauri::State<'_, DesktopStateHandle>,
    region_id: String,
) -> Result<ValidatedRegionProfile, String> {
    select_desktop_region_with(&app, &state, region_id, |handle| {
        use tauri::Manager;
        if let Some(channel) =
            handle.try_state::<crate::computer_use_host::channel::DeviceChannelController>()
        {
            channel.shutdown();
        }
        #[cfg(windows)]
        {
            if let Some(host) =
                handle.try_state::<crate::computer_use_host::helper::ComputerUseHost>()
            {
                host.shutdown(handle);
            }
        }
        crate::device_pairing::shell::on_region_switched(handle);
    })
}

#[cfg(feature = "tauri-shell")]
pub(crate) fn select_desktop_region_with<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    state: &DesktopStateHandle,
    region_id: String,
    shutdown_host: impl FnOnce(&tauri::AppHandle<R>),
) -> Result<ValidatedRegionProfile, String> {
    use tauri::Manager;
    let selected = {
        let mut guard = state
            .inner
            .lock()
            .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
        guard
            .select_region(&region_id)
            .map(Clone::clone)
            .map_err(|err| err.to_string())?
    };
    if let Ok(config_dir) = app.path().app_config_dir() {
        let prefs = crate::desktop_prefs::DesktopPreferencesStore::in_dir(&config_dir).load();
        if let Err(err) = crate::desktop_prefs::tauri_store::save_in_dir(app, &config_dir, &prefs) {
            log::warn!("[prefs] failed to sync region_id into tauri-plugin-store: {err}");
        }
    }
    // A region switch ends the Computer Use helper: the next request starts a fresh one for the new region's channel.
    shutdown_host(app);
    Ok(selected)
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn list_pending_approvals(
    state: tauri::State<'_, DesktopStateHandle>,
) -> Result<Vec<ApprovalRequest>, String> {
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    Ok(guard.approval_gate.list_pending())
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn submit_approval_decision(
    app: tauri::AppHandle,
    state: tauri::State<'_, DesktopStateHandle>,
    request: SubmitApprovalDecisionRequest,
) -> Result<Option<ApprovalGrant>, String> {
    submit_approval_decision_for_runtime(&app, &state, request)
}

#[cfg(feature = "tauri-shell")]
pub(crate) fn submit_approval_decision_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    state: &DesktopStateHandle,
    request: SubmitApprovalDecisionRequest,
) -> Result<Option<ApprovalGrant>, String> {
    use tauri::Manager;
    let host_now_ms = display_epoch_ms();
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    // Computer Use (design section 6): check `action_running()` AFTER acquiring `state.inner.lock()`
    // so it is strictly ordered against `ComputerUseHost::request` (which sets `action_running` before
    // checking `count_pending_readonly()`) and `GatePrompt::decide` (which clears/sets it under the same lock).
    let computer_use = app.try_state::<crate::computer_use_host::approval::ComputerUseApprovals>();
    if computer_use
        .as_ref()
        .is_some_and(|approvals| approvals.action_running())
    {
        return Err("a Computer Use action is running; decide after it ends".to_string());
    }
    let is_computer_use = guard
        .approval_gate
        .get_request(&request.request_id)
        .is_some_and(|pending| {
            crate::computer_use_host::approval::is_computer_use_kind(pending.action_kind)
        });
    if is_computer_use {
        let waiting = computer_use
            .as_ref()
            .is_some_and(|approvals| approvals.is_waiting(&request.request_id));
        if !waiting {
            guard
                .approval_gate
                .cancel_pending(&request.request_id, false);
            return Err("this Computer Use approval card is no longer waiting".to_string());
        }
    }
    let request_id = request.request_id.clone();
    let grant = guard
        .submit_approval_decision_at(request, host_now_ms)
        .map_err(|err| err.to_string())?;
    if !is_computer_use {
        return Ok(grant);
    }
    // Deliver while still holding `guard` (strict lock order `desktop.inner` -> `approvals.waiting`,
    // non-blocking `try_send`) so no stop/timeout can observe an un-delivered `Approved` state.
    if let Some(approvals) = computer_use {
        approvals.deliver(&request_id, grant);
    }
    Ok(None)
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
    let host_now_ms = display_epoch_ms();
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
    let host_now_ms = display_epoch_ms();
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

/// Helper used by `lib.rs` headless self-check entry point: the host's wall-clock time as a display value, never refusing
/// (0 when the clock reads before 1970; approval-gate-monotonic r1b, DR-230).
pub fn snapshot_with_host_clock(state: &mut DesktopRuntimeState) -> DesktopStatusResponse {
    state.status_snapshot_at(display_epoch_ms())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval_gate::{display_epoch_ms_at, HighRiskActionKind};
    use crate::local_channel_bridge::{BridgeChannelState, CURRENT_DISCLAIMER_VERSION};
    use std::time::{Duration, UNIX_EPOCH};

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
        let primary = state
            .select_region("primary")
            .expect("primary region exists");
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

        // A host clock before 1970 (display value 0) never refuses (approval-gate-monotonic r1b, DR-230): the time is display
        // evidence only; the trusted principal and the disclaimer version still decide.
        let prefs_dir = unique_temp_dir("zero-ts");
        state
            .apply_boot_preferences(
                Some(DesktopPreferencesStore::in_dir(&prefs_dir)),
                Some("owner"),
            )
            .unwrap();
        let zero_ts = state.toggle_local_bridge_at(
            ToggleLocalBridgeRequest {
                channel: LocalBridgeChannel::PersonalWeChat,
                enabled: true,
                disclaimer_accepted: true,
                disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
                revoke_disclaimer_on_disable: false,
            },
            display_epoch_ms_at(UNIX_EPOCH - Duration::from_secs(1)),
        );
        let _ = std::fs::remove_dir_all(&prefs_dir);
        let record = zero_ts.expect("a pre-1970 host clock does not refuse the bridge");
        assert_eq!(record.state, BridgeChannelState::Ready);
        assert_eq!(record.accepted_at_epoch_ms, Some(0));

        // Approval lifecycle through command boundary with host clock injection.
        let req = state
            .enqueue_approval_at(
                ApprovalRequestInput {
                    action_kind: HighRiskActionKind::FileDelete,
                    action_summary: "Delete obsolete export".to_string(),
                    target_resource: "/Users/demo/OneSayWorkspace/old.csv".to_string(),
                    payload_canonical:
                        r#"{"op":"delete","target_path":"/Users/demo/OneSayWorkspace/old.csv"}"#
                            .to_string(),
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

    /// The display value a host clock before 1970 produces (0); r1b passes it to every command that used to refuse.
    fn pre_1970_display_ms() -> u64 {
        display_epoch_ms_at(UNIX_EPOCH - Duration::from_secs(3_600))
    }

    #[test]
    fn status_snapshot_with_a_pre_1970_clock_shows_zero_and_does_not_refuse() {
        let mut state = template_state(HostPlatform::Windows);
        let status = state.status_snapshot_at(pre_1970_display_ms());
        assert_eq!(status.server_now_epoch_ms, 0);
    }

    #[test]
    fn approval_decision_with_a_pre_1970_clock_still_grants_on_the_monotonic_deadline() {
        let mut state = template_state(HostPlatform::Windows);
        let req = state
            .enqueue_approval_at(
                ApprovalRequestInput {
                    action_kind: HighRiskActionKind::FileDelete,
                    action_summary: "Delete obsolete export".to_string(),
                    target_resource: "/Users/demo/OneSayWorkspace/old.csv".to_string(),
                    payload_canonical:
                        r#"{"op":"delete","target_path":"/Users/demo/OneSayWorkspace/old.csv"}"#
                            .to_string(),
                    ttl_ms: Some(30_000),
                },
                pre_1970_display_ms(),
            )
            .expect("a pre-1970 clock does not refuse the request");
        let grant = state
            .submit_approval_decision_at(
                SubmitApprovalDecisionRequest {
                    request_id: req.request_id,
                    nonce: req.nonce,
                    decision: ApprovalDecision::Approve,
                },
                pre_1970_display_ms(),
            )
            .expect("a pre-1970 clock does not refuse the decision");
        assert!(grant.is_some());
    }

    #[test]
    fn diagnostics_with_a_pre_1970_clock_do_not_refuse() {
        let state = template_state(HostPlatform::Windows);
        let report = state.diagnostics_snapshot_at(pre_1970_display_ms());
        let json = serde_json::to_value(&report).expect("diagnostics serialize");
        assert!(json.is_object());
    }

    #[test]
    fn headless_snapshot_never_refuses() {
        let mut state = template_state(HostPlatform::Windows);
        let status = snapshot_with_host_clock(&mut state);
        assert_eq!(status.product_name, PRODUCT_NAME);
    }

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).unwrap();
        std::env::temp_dir().join(format!(
            "onesay-desktop-commands-{label}-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ))
    }

    fn template_state(platform: HostPlatform) -> DesktopRuntimeState {
        DesktopRuntimeState::from_regions_config_json(
            TEMPLATE_REGIONS_JSON,
            vec!["/Users/demo/OneSayWorkspace".to_string()],
            platform,
        )
        .expect("template regions must validate cleanly")
    }

    fn enable_wechat_request() -> ToggleLocalBridgeRequest {
        ToggleLocalBridgeRequest {
            channel: LocalBridgeChannel::PersonalWeChat,
            enabled: true,
            disclaimer_accepted: true,
            disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
            revoke_disclaimer_on_disable: false,
        }
    }

    #[test]
    fn toggle_local_bridge_at_reaches_ready_with_the_rust_bound_local_principal() {
        let mut state = template_state(HostPlatform::Windows);
        let prefs_dir = unique_temp_dir("bridge-ready");
        let outcome = state
            .apply_boot_preferences(
                Some(DesktopPreferencesStore::in_dir(&prefs_dir)),
                Some("alice"),
            )
            .expect("boot preferences apply");
        assert!(outcome.install_id_persisted);
        let principal = state
            .local_principal_id()
            .expect("trusted local principal bound at boot")
            .to_string();
        assert!(principal.starts_with("local-os-user:alice@desktop-install:"));

        // The exact payload shape the settings UI sends (no principal field at all).
        let ui_payload: ToggleLocalBridgeRequest = serde_json::from_str(&format!(
            r#"{{"channel":"personal_wechat","enabled":true,"disclaimer_accepted":true,"disclaimer_version":"{CURRENT_DISCLAIMER_VERSION}","revoke_disclaimer_on_disable":false}}"#
        ))
        .expect("UI payload deserializes");
        let record = state
            .toggle_local_bridge_at(ui_payload, 5_000)
            .expect("bridge enables with the trusted local principal");
        assert_eq!(record.state, BridgeChannelState::Ready);
        assert!(record.disclaimer_accepted);
        assert_eq!(record.accepted_at_epoch_ms, Some(5_000));
        assert_eq!(
            record.accepted_by_principal_id.as_deref(),
            Some(principal.as_str())
        );

        // Disabling and re-enabling keeps the same trusted principal.
        state
            .toggle_local_bridge_at(
                ToggleLocalBridgeRequest {
                    enabled: false,
                    ..enable_wechat_request()
                },
                6_000,
            )
            .unwrap();
        let again = state
            .toggle_local_bridge_at(enable_wechat_request(), 7_000)
            .unwrap();
        assert_eq!(again.state, BridgeChannelState::Ready);
        assert_eq!(
            again.accepted_by_principal_id.as_deref(),
            Some(principal.as_str())
        );

        let _ = std::fs::remove_dir_all(&prefs_dir);
    }

    #[test]
    fn webview_supplied_principal_is_ignored_and_never_enables_a_bridge_by_itself() {
        let forged = format!(
            r#"{{"channel":"personal_wechat","enabled":true,"disclaimer_accepted":true,"disclaimer_version":"{CURRENT_DISCLAIMER_VERSION}","accepted_by_principal_id":"usr_attacker","revoke_disclaimer_on_disable":false}}"#
        );

        // Without a Rust-bound principal a forged principal does not help: fail closed.
        let mut unbound = template_state(HostPlatform::Windows);
        let forged_req: ToggleLocalBridgeRequest = serde_json::from_str(&forged).unwrap();
        assert!(matches!(
            unbound.toggle_local_bridge_at(forged_req, 5_000),
            Err(DesktopCommandError::Bridge(
                BridgeError::IncompleteDisclaimerEvidence
            ))
        ));
        assert_eq!(
            unbound
                .local_bridge
                .get_channel(LocalBridgeChannel::PersonalWeChat)
                .accepted_by_principal_id,
            None
        );

        // With a bound principal the forged value is dropped; the record names the local principal.
        let mut bound = template_state(HostPlatform::Windows);
        let prefs_dir = unique_temp_dir("bridge-forged");
        bound
            .apply_boot_preferences(
                Some(DesktopPreferencesStore::in_dir(&prefs_dir)),
                Some("alice"),
            )
            .unwrap();
        let forged_req: ToggleLocalBridgeRequest = serde_json::from_str(&forged).unwrap();
        let record = bound.toggle_local_bridge_at(forged_req, 5_000).unwrap();
        assert_eq!(record.state, BridgeChannelState::Ready);
        let recorded = record.accepted_by_principal_id.unwrap();
        assert_ne!(recorded, "usr_attacker");
        assert_eq!(Some(recorded.as_str()), bound.local_principal_id());
        assert!(!serde_json::to_string(&bound.status_snapshot_at(6_000))
            .unwrap()
            .contains("usr_attacker"));

        let _ = std::fs::remove_dir_all(&prefs_dir);
    }

    #[test]
    fn auto_region_uses_the_catalog_order_not_key_order() {
        // Template: default_region "auto" + auto_region_order ["primary", "cell2"]. Key order would
        // pick "cell2"; the defined rule picks "primary".
        let state = template_state(HostPlatform::Linux);
        assert_eq!(state.active_region_id, "primary");
        assert_eq!(state.catalog_default_region_id, "primary");

        let mut catalog: serde_json::Value = serde_json::from_str(TEMPLATE_REGIONS_JSON).unwrap();
        catalog["auto_region_order"] = serde_json::json!(["cell2", "primary"]);
        let reordered = DesktopRuntimeState::from_regions_config_json(
            &catalog.to_string(),
            vec!["/Users/demo/OneSayWorkspace".to_string()],
            HostPlatform::Linux,
        )
        .unwrap();
        assert_eq!(reordered.active_region_id, "cell2");

        // More than one region with "auto" and no order is ambiguous: fail closed.
        catalog["auto_region_order"] = serde_json::json!([]);
        assert!(matches!(
            DesktopRuntimeState::from_regions_config_json(
                &catalog.to_string(),
                vec!["/Users/demo/OneSayWorkspace".to_string()],
                HostPlatform::Linux,
            ),
            Err(DesktopCommandError::AutoRegionOrderRequired)
        ));
        for bad_order in [
            serde_json::json!(["primary", "primary"]),
            serde_json::json!(["primary", "nowhere"]),
        ] {
            catalog["auto_region_order"] = bad_order;
            assert!(matches!(
                DesktopRuntimeState::from_regions_config_json(
                    &catalog.to_string(),
                    vec!["/Users/demo/OneSayWorkspace".to_string()],
                    HostPlatform::Linux,
                ),
                Err(DesktopCommandError::InvalidAutoRegionOrder { .. })
            ));
        }

        // A single-region catalog needs no order; an explicit default_region still wins over it.
        let regions: BTreeMap<String, ()> = [("only".to_string(), ())].into_iter().collect();
        assert_eq!(
            resolve_catalog_default_region("auto", &[], &regions).unwrap(),
            "only"
        );
        let two: BTreeMap<String, ()> = [("a".to_string(), ()), ("b".to_string(), ())]
            .into_iter()
            .collect();
        assert_eq!(
            resolve_catalog_default_region("b", &["a".to_string()], &two).unwrap(),
            "b"
        );
        assert!(matches!(
            resolve_catalog_default_region("c", &[], &two),
            Err(DesktopCommandError::UnknownRegion { .. })
        ));
    }

    #[test]
    fn region_choice_persists_in_the_app_config_dir_and_is_validated_at_boot() {
        let prefs_dir = unique_temp_dir("region-persist");

        // First run: the user picks cell2; the choice is written to the app config dir.
        let mut first_run = template_state(HostPlatform::Linux);
        let outcome = first_run
            .apply_boot_preferences(
                Some(DesktopPreferencesStore::in_dir(&prefs_dir)),
                Some("alice"),
            )
            .unwrap();
        assert_eq!(outcome.restored_region_id, None);
        assert_eq!(first_run.active_region_id, "primary");
        first_run.select_region("cell2").unwrap();
        assert_eq!(
            DesktopPreferencesStore::in_dir(&prefs_dir)
                .load()
                .region_id
                .as_deref(),
            Some("cell2")
        );
        let first_principal = first_run.local_principal_id().unwrap().to_string();

        // Restart: the persisted choice is restored, with the same install-bound principal.
        let mut second_run = template_state(HostPlatform::Linux);
        let outcome = second_run
            .apply_boot_preferences(
                Some(DesktopPreferencesStore::in_dir(&prefs_dir)),
                Some("alice"),
            )
            .unwrap();
        assert_eq!(outcome.restored_region_id.as_deref(), Some("cell2"));
        assert_eq!(second_run.active_region_id, "cell2");
        assert_eq!(
            second_run.local_principal_id(),
            Some(first_principal.as_str())
        );

        // A persisted region that the catalog no longer has is ignored at boot.
        DesktopPreferencesStore::in_dir(&prefs_dir)
            .save_region_choice("retired-region")
            .unwrap();
        let mut third_run = template_state(HostPlatform::Linux);
        let outcome = third_run
            .apply_boot_preferences(
                Some(DesktopPreferencesStore::in_dir(&prefs_dir)),
                Some("alice"),
            )
            .unwrap();
        assert_eq!(outcome.restored_region_id, None);
        assert_eq!(outcome.ignored_region_id.as_deref(), Some("retired-region"));
        assert_eq!(third_run.active_region_id, "primary");

        let _ = std::fs::remove_dir_all(&prefs_dir);
    }

    #[test]
    fn unusable_config_dir_still_binds_a_principal_without_persisting() {
        // A regular file where the config directory should be makes every write fail.
        let blocker = unique_temp_dir("blocked");
        std::fs::write(&blocker, "not a directory").unwrap();
        let mut state = template_state(HostPlatform::Windows);
        let outcome = state
            .apply_boot_preferences(Some(DesktopPreferencesStore::in_dir(&blocker)), Some("bob"))
            .unwrap();
        assert!(!outcome.install_id_persisted);
        // No config directory at all behaves the same way.
        let mut no_dir = template_state(HostPlatform::Windows);
        assert!(
            !no_dir
                .apply_boot_preferences(None, None)
                .unwrap()
                .install_id_persisted
        );
        assert!(no_dir
            .local_principal_id()
            .unwrap()
            .starts_with("local-os-user:unknown-os-user@desktop-install:"));
        assert!(state
            .local_principal_id()
            .unwrap()
            .starts_with("local-os-user:bob@desktop-install:"));
        state.select_region("cell2").unwrap();
        assert_eq!(state.active_region_id, "cell2");
        let record = state
            .toggle_local_bridge_at(enable_wechat_request(), 5_000)
            .unwrap();
        assert_eq!(record.state, BridgeChannelState::Ready);
        let _ = std::fs::remove_file(&blocker);
    }

    #[test]
    fn updater_release_origins_come_from_the_catalog() {
        let mut catalog: serde_json::Value = serde_json::from_str(TEMPLATE_REGIONS_JSON).unwrap();
        let flat =
            "https://github.com/OneSay-AI/onesay-desktop/releases/latest/download/latest.json";
        catalog["regions"]["primary"]["updater_manifest_url"] = serde_json::json!(flat);

        let with_origin = DesktopRuntimeState::from_regions_config_json(
            &catalog.to_string(),
            vec!["/Users/demo/OneSayWorkspace".to_string()],
            HostPlatform::Linux,
        )
        .expect("flat release manifest inside the catalog's release origin validates");
        assert_eq!(
            with_origin.validated_regions["primary"]
                .updater_manifest
                .normalized_url,
            flat
        );

        catalog["updater_release_origins"] = serde_json::json!([]);
        assert!(matches!(
            DesktopRuntimeState::from_regions_config_json(
                &catalog.to_string(),
                vec!["/Users/demo/OneSayWorkspace".to_string()],
                HostPlatform::Linux,
            ),
            Err(DesktopCommandError::EndpointGuard(
                EndpointGuardError::HostNotAllowlisted { .. }
            ))
        ));

        catalog["updater_release_origins"] = serde_json::json!(["http://releases.example.com"]);
        assert!(matches!(
            DesktopRuntimeState::from_regions_config_json(
                &catalog.to_string(),
                vec!["/Users/demo/OneSayWorkspace".to_string()],
                HostPlatform::Linux,
            ),
            Err(DesktopCommandError::EndpointGuard(
                EndpointGuardError::InvalidUpdaterReleaseOrigin { .. }
            ))
        ));
    }

    #[test]
    fn close_action_persists_across_restarts_and_surfaces_in_status_snapshot() {
        let prefs_dir = unique_temp_dir("close-action-persist");

        // First run starts with default Ask, then saves MinimizeToTray.
        let mut first_run = template_state(HostPlatform::Windows);
        let outcome = first_run
            .apply_boot_preferences(
                Some(DesktopPreferencesStore::in_dir(&prefs_dir)),
                Some("alice"),
            )
            .unwrap();
        assert_eq!(outcome.restored_close_action, CloseWindowAction::Ask);
        assert_eq!(first_run.close_action(), CloseWindowAction::Ask);
        assert_eq!(
            first_run.status_snapshot_at(1_000).close_action,
            CloseWindowAction::Ask
        );

        assert_eq!(
            first_run
                .set_close_action(CloseWindowAction::MinimizeToTray)
                .unwrap(),
            CloseWindowAction::MinimizeToTray
        );
        assert_eq!(
            first_run.status_snapshot_at(2_000).close_action,
            CloseWindowAction::MinimizeToTray
        );

        // Restart restores MinimizeToTray and allows switching to Quit.
        let mut second_run = template_state(HostPlatform::Windows);
        let outcome2 = second_run
            .apply_boot_preferences(
                Some(DesktopPreferencesStore::in_dir(&prefs_dir)),
                Some("alice"),
            )
            .unwrap();
        assert_eq!(
            outcome2.restored_close_action,
            CloseWindowAction::MinimizeToTray
        );
        assert_eq!(second_run.close_action(), CloseWindowAction::MinimizeToTray);

        second_run
            .set_close_action(CloseWindowAction::Quit)
            .unwrap();
        let mut third_run = template_state(HostPlatform::Windows);
        let outcome3 = third_run
            .apply_boot_preferences(
                Some(DesktopPreferencesStore::in_dir(&prefs_dir)),
                Some("alice"),
            )
            .unwrap();
        assert_eq!(outcome3.restored_close_action, CloseWindowAction::Quit);
        assert_eq!(third_run.close_action(), CloseWindowAction::Quit);

        let _ = std::fs::remove_dir_all(&prefs_dir);
    }
}
