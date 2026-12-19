// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
//! Desktop auto-update orchestration around the stock `tauri-plugin-updater` (minisign-verified
//! downloads, stock installers). The plugin does every network request, signature check and
//! install; OneSay code only decides when to check and when an install may start:
//!
//! - a check runs at startup and every `UPDATE_CHECK_INTERVAL_SECS` against the active region's
//!   startup-validated `updater_manifest_url`;
//! - an announced update is installed only after the user confirms that exact version in the
//!   local settings window (`install_desktop_update`), then the app restarts;
//! - the settings window shows the real state (`get_desktop_update_status` and the
//!   `desktop://updater-state` event), including "off in this build" when no updater signing key
//!   is configured (unsigned development builds);
//! - a build checks for updates only with the stock downgrade protection on
//!   (`plugins.updater.requireSignedVersion: true`): the plugin then refuses an update whose
//!   signature's trusted comment does not carry exactly the version the manifest announces, so a
//!   tampered `latest.json` cannot pair a higher version with an older, validly signed artifact.
//!   A signed build without it reports updates as off instead of checking unprotected.
//!
//! The state machine below is headless and unit-tested; the `tauri-shell` half wires it to the
//! plugin and is exercised against a mock HTTP endpoint with Tauri's `MockRuntime`
//! (`cargo test --features shell-tests`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Interval between automatic background update checks (after the startup check).
pub const UPDATE_CHECK_INTERVAL_SECS: u64 = 6 * 60 * 60;

/// Event carrying a `DesktopUpdateStatus` to the local settings window on every state change.
pub const UPDATER_STATE_EVENT: &str = "desktop://updater-state";

/// Event asking the local settings window to bring the updater card into view (sent once per
/// newly announced version).
pub const UPDATER_AVAILABLE_EVENT: &str = "desktop://updater-available";

/// Key of the stock updater plugin's section in the Tauri configuration (`plugins.updater`).
pub const UPDATER_PLUGIN_CONFIG_KEY: &str = "updater";

/// The stock updater option (`plugins.updater.requireSignedVersion`) that makes the plugin refuse
/// an update unless its signature carries the version the update endpoint announced
/// (`tauri-plugin-updater` `Config::require_signed_version`).
pub const REQUIRE_SIGNED_VERSION_CONFIG_KEY: &str = "requireSignedVersion";

/// Minimum number of downloaded bytes between two progress events.
const PROGRESS_EVENT_STEP_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdaterDisabledReason {
    /// The build carries no updater signing public key (`plugins.updater.pubkey` is empty), so the
    /// stock plugin could never verify a download. Unsigned development builds are in this state.
    SigningKeyNotConfigured,
    /// The build has a signing key but not `plugins.updater.requireSignedVersion: true`, so the
    /// stock plugin would accept a signature that names no version (a downgrade to an older,
    /// validly signed release). Such a build never checks for updates.
    SignedVersionNotRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateFailureStage {
    Check,
    Install,
}

/// An update the configured endpoint announced and the user may confirm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOffer {
    pub version: String,
    pub current_version: String,
    pub notes: Option<String>,
    pub pub_date: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DesktopUpdateState {
    Disabled {
        reason: UpdaterDisabledReason,
    },
    Idle,
    Checking,
    UpToDate,
    Available {
        offer: UpdateOffer,
    },
    Downloading {
        version: String,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
    },
    Installing {
        version: String,
    },
    RestartRequired {
        version: String,
    },
    Failed {
        stage: UpdateFailureStage,
        message: String,
    },
}

/// Status returned by `get_desktop_update_status` and carried by `desktop://updater-state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopUpdateStatus {
    pub current_version: String,
    #[serde(flatten)]
    pub state: DesktopUpdateState,
    pub last_checked_at_epoch_ms: Option<u64>,
    pub automatic_check_interval_secs: u64,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UpdaterError {
    #[error("automatic updates are off in this build ({0:?})")]
    Disabled(UpdaterDisabledReason),
    #[error("an update check or install is already running")]
    Busy,
    #[error("no announced update is waiting for confirmation")]
    NothingToInstall,
    #[error("confirmed version '{confirmed}' does not match the announced update '{announced}'")]
    VersionMismatch {
        confirmed: String,
        announced: String,
    },
}

/// Reads whether the stock updater plugin can verify downloads, and bind each download to the
/// announced version, in this build.
pub fn updater_disabled_reason(
    plugin_config: Option<&serde_json::Value>,
) -> Option<UpdaterDisabledReason> {
    let pubkey = plugin_config
        .and_then(|config| config.get("pubkey"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if pubkey.is_empty() {
        return Some(UpdaterDisabledReason::SigningKeyNotConfigured);
    }
    let requires_signed_version = plugin_config
        .and_then(|config| config.get(REQUIRE_SIGNED_VERSION_CONFIG_KEY))
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    if requires_signed_version {
        None
    } else {
        Some(UpdaterDisabledReason::SignedVersionNotRequired)
    }
}

/// Headless updater state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdaterController {
    current_version: String,
    state: DesktopUpdateState,
    last_checked_at_epoch_ms: Option<u64>,
    announced_versions: BTreeSet<String>,
    last_progress_event_bytes: u64,
}

impl UpdaterController {
    pub fn new(current_version: &str, disabled: Option<UpdaterDisabledReason>) -> Self {
        Self {
            current_version: current_version.to_string(),
            state: match disabled {
                Some(reason) => DesktopUpdateState::Disabled { reason },
                None => DesktopUpdateState::Idle,
            },
            last_checked_at_epoch_ms: None,
            announced_versions: BTreeSet::new(),
            last_progress_event_bytes: 0,
        }
    }

    pub fn state(&self) -> &DesktopUpdateState {
        &self.state
    }

    pub fn status(&self) -> DesktopUpdateStatus {
        DesktopUpdateStatus {
            current_version: self.current_version.clone(),
            state: self.state.clone(),
            last_checked_at_epoch_ms: self.last_checked_at_epoch_ms,
            automatic_check_interval_secs: UPDATE_CHECK_INTERVAL_SECS,
        }
    }

    fn busy(&self) -> bool {
        matches!(
            self.state,
            DesktopUpdateState::Checking
                | DesktopUpdateState::Downloading { .. }
                | DesktopUpdateState::Installing { .. }
                | DesktopUpdateState::RestartRequired { .. }
        )
    }

    /// Starts a check. Refused while disabled or while another check or install runs.
    pub fn begin_check(&mut self) -> Result<(), UpdaterError> {
        if let DesktopUpdateState::Disabled { reason } = self.state {
            return Err(UpdaterError::Disabled(reason));
        }
        if self.busy() {
            return Err(UpdaterError::Busy);
        }
        self.state = DesktopUpdateState::Checking;
        Ok(())
    }

    /// Records a finished check. Returns `true` when an update version is announced for the first
    /// time in this run (the shell then brings the settings window forward once).
    pub fn finish_check(
        &mut self,
        outcome: Result<Option<UpdateOffer>, String>,
        now_epoch_ms: u64,
    ) -> bool {
        if self.state != DesktopUpdateState::Checking {
            return false;
        }
        self.last_checked_at_epoch_ms = Some(now_epoch_ms);
        match outcome {
            Ok(Some(offer)) => {
                let newly_announced = self.announced_versions.insert(offer.version.clone());
                self.state = DesktopUpdateState::Available { offer };
                newly_announced
            }
            Ok(None) => {
                self.state = DesktopUpdateState::UpToDate;
                false
            }
            Err(message) => {
                self.state = DesktopUpdateState::Failed {
                    stage: UpdateFailureStage::Check,
                    message,
                };
                false
            }
        }
    }

    /// Starts installing the announced update after the user confirmed `confirmed_version`.
    pub fn begin_install(&mut self, confirmed_version: &str) -> Result<UpdateOffer, UpdaterError> {
        if let DesktopUpdateState::Disabled { reason } = self.state {
            return Err(UpdaterError::Disabled(reason));
        }
        let DesktopUpdateState::Available { offer } = &self.state else {
            return Err(if self.busy() {
                UpdaterError::Busy
            } else {
                UpdaterError::NothingToInstall
            });
        };
        if offer.version != confirmed_version.trim() {
            return Err(UpdaterError::VersionMismatch {
                confirmed: confirmed_version.trim().to_string(),
                announced: offer.version.clone(),
            });
        }
        let offer = offer.clone();
        self.last_progress_event_bytes = 0;
        self.state = DesktopUpdateState::Downloading {
            version: offer.version.clone(),
            downloaded_bytes: 0,
            total_bytes: None,
        };
        Ok(offer)
    }

    /// Adds a downloaded chunk. Returns `true` when a progress event is due (every MiB and at
    /// completion), so the settings window is not flooded with one event per network chunk.
    pub fn record_download_progress(&mut self, chunk_bytes: u64, total: Option<u64>) -> bool {
        let DesktopUpdateState::Downloading {
            downloaded_bytes,
            total_bytes,
            ..
        } = &mut self.state
        else {
            return false;
        };
        *downloaded_bytes = downloaded_bytes.saturating_add(chunk_bytes);
        *total_bytes = total;
        let reached_end = total.is_some_and(|t| *downloaded_bytes >= t);
        if reached_end
            || downloaded_bytes.saturating_sub(self.last_progress_event_bytes)
                >= PROGRESS_EVENT_STEP_BYTES
        {
            self.last_progress_event_bytes = *downloaded_bytes;
            true
        } else {
            false
        }
    }

    /// The download finished and the stock installer runs.
    pub fn mark_installing(&mut self) {
        if let DesktopUpdateState::Downloading { version, .. } = &self.state {
            self.state = DesktopUpdateState::Installing {
                version: version.clone(),
            };
        }
    }

    /// Confirms the app may restart now to apply the update the stock installer already installed.
    /// Only `RestartRequired` for exactly `confirmed_version` is accepted; a check, download or
    /// install still running is `Busy` (the shell restarts on its own once that install finishes),
    /// and anything else has nothing installed to apply.
    pub fn begin_restart(&self, confirmed_version: &str) -> Result<String, UpdaterError> {
        match &self.state {
            DesktopUpdateState::Disabled { reason } => Err(UpdaterError::Disabled(*reason)),
            DesktopUpdateState::RestartRequired { version } => {
                if version == confirmed_version.trim() {
                    Ok(version.clone())
                } else {
                    Err(UpdaterError::VersionMismatch {
                        confirmed: confirmed_version.trim().to_string(),
                        announced: version.clone(),
                    })
                }
            }
            _ if self.busy() => Err(UpdaterError::Busy),
            _ => Err(UpdaterError::NothingToInstall),
        }
    }

    /// Records the install result.
    pub fn finish_install(&mut self, outcome: Result<(), String>) {
        let version = match &self.state {
            DesktopUpdateState::Downloading { version, .. }
            | DesktopUpdateState::Installing { version } => version.clone(),
            _ => return,
        };
        self.state = match outcome {
            Ok(()) => DesktopUpdateState::RestartRequired { version },
            Err(message) => DesktopUpdateState::Failed {
                stage: UpdateFailureStage::Install,
                message,
            },
        };
    }
}

/// Tauri glue: the stock updater plugin, managed state, events and IPC commands.
#[cfg(feature = "tauri-shell")]
pub mod shell {
    use super::*;
    use crate::approval_gate::display_epoch_ms;
    use crate::commands::DesktopStateHandle;
    use crate::endpoint_guard::EndpointKind;
    use crate::SETTINGS_WINDOW_LABEL;
    use std::sync::Mutex;
    use tauri::{AppHandle, Emitter, Manager, Runtime};
    use tauri_plugin_updater::{Update, UpdaterExt};
    use url::Url;

    /// Managed updater state: the headless controller plus the stock plugin's pending `Update`.
    pub struct UpdaterRuntime {
        controller: Mutex<UpdaterController>,
        pending: Mutex<Option<Update>>,
    }

    impl UpdaterRuntime {
        pub fn new(current_version: &str, disabled: Option<UpdaterDisabledReason>) -> Self {
            Self {
                controller: Mutex::new(UpdaterController::new(current_version, disabled)),
                pending: Mutex::new(None),
            }
        }

        /// Builds the runtime from the app's version and its `plugins.updater` configuration.
        pub fn for_app<R: Runtime>(app: &AppHandle<R>) -> Self {
            let disabled =
                updater_disabled_reason(app.config().plugins.0.get(UPDATER_PLUGIN_CONFIG_KEY));
            Self::new(&app.package_info().version.to_string(), disabled)
        }

        /// Runs `f` on the controller. The guard never outlives this call (so it is never held
        /// across an `.await`), and a poisoned lock is recovered: the controller only holds plain
        /// state that stays consistent between calls.
        fn with_controller<T>(&self, f: impl FnOnce(&mut UpdaterController) -> T) -> T {
            let mut guard = match self.controller.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            f(&mut guard)
        }

        fn set_pending(&self, update: Option<Update>) {
            let mut guard = match self.pending.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            *guard = update;
        }

        fn pending(&self) -> Option<Update> {
            match self.pending.lock() {
                Ok(guard) => guard.clone(),
                Err(poisoned) => poisoned.into_inner().clone(),
            }
        }

        pub fn status(&self) -> DesktopUpdateStatus {
            self.with_controller(|controller| controller.status())
        }

        fn is_disabled(&self) -> bool {
            matches!(self.status().state, DesktopUpdateState::Disabled { .. })
        }
    }

    fn offer_from_update(update: &Update) -> UpdateOffer {
        UpdateOffer {
            version: update.version.clone(),
            current_version: update.current_version.clone(),
            notes: update.body.clone().filter(|notes| !notes.trim().is_empty()),
            pub_date: update
                .raw_json
                .get("pub_date")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
        }
    }

    fn emit_status<R: Runtime>(app: &AppHandle<R>, status: &DesktopUpdateStatus) {
        let _ = app.emit_to(SETTINGS_WINDOW_LABEL, UPDATER_STATE_EVENT, status.clone());
    }

    /// Brings the local settings window forward once per newly announced version so the user
    /// can confirm (or ignore) the install there.
    fn announce_update<R: Runtime>(app: &AppHandle<R>) {
        if let Some(settings) = app.get_webview_window(SETTINGS_WINDOW_LABEL) {
            let _ = settings.unminimize();
            let _ = settings.show();
            let _ = settings.set_focus();
        }
        let _ = app.emit_to(SETTINGS_WINDOW_LABEL, UPDATER_AVAILABLE_EVENT, ());
    }

    /// The active region's startup-validated updater manifest URL, re-checked by the guard.
    pub fn active_updater_endpoint<R: Runtime>(app: &AppHandle<R>) -> Result<Url, String> {
        let state = app.state::<DesktopStateHandle>();
        let guard = state
            .inner
            .lock()
            .map_err(|_| "desktop runtime state lock poisoned".to_string())?;
        let raw = guard
            .active_region()
            .updater_manifest
            .normalized_url
            .clone();
        let verified = guard
            .endpoint_guard
            .validate_url(EndpointKind::UpdaterManifest, &raw)
            .map_err(|err| err.to_string())?;
        Url::parse(&verified.normalized_url).map_err(|err| err.to_string())
    }

    async fn check_endpoint<R: Runtime>(
        app: &AppHandle<R>,
        endpoint: Url,
    ) -> Result<Option<Update>, String> {
        let updater = app
            .updater_builder()
            .endpoints(vec![endpoint])
            .map_err(|err| err.to_string())?
            .build()
            .map_err(|err| err.to_string())?;
        updater.check().await.map_err(|err| err.to_string())
    }

    fn finish_check<R: Runtime>(
        app: &AppHandle<R>,
        runtime: &UpdaterRuntime,
        outcome: Result<Option<Update>, String>,
    ) -> DesktopUpdateStatus {
        let offer_outcome = match outcome {
            Ok(Some(update)) => {
                let offer = offer_from_update(&update);
                runtime.set_pending(Some(update));
                Ok(Some(offer))
            }
            Ok(None) => {
                runtime.set_pending(None);
                Ok(None)
            }
            Err(message) => Err(message),
        };
        let now = display_epoch_ms();
        let (status, newly_announced) = runtime.with_controller(|controller| {
            let announced = controller.finish_check(offer_outcome, now);
            (controller.status(), announced)
        });
        emit_status(app, &status);
        if newly_announced {
            announce_update(app);
        }
        status
    }

    /// Runs one update check against `endpoint` with the stock plugin.
    pub async fn run_update_check<R: Runtime>(
        app: &AppHandle<R>,
        endpoint: Url,
    ) -> DesktopUpdateStatus {
        let runtime = app.state::<UpdaterRuntime>();
        if !runtime.with_controller(|controller| controller.begin_check().is_ok()) {
            return runtime.status();
        }
        emit_status(app, &runtime.status());
        let outcome = check_endpoint(app, endpoint).await;
        finish_check(app, &runtime, outcome)
    }

    /// Checks the active region's updater endpoint (startup, periodic and user-requested checks).
    pub async fn check_active_region<R: Runtime>(app: &AppHandle<R>) -> DesktopUpdateStatus {
        match active_updater_endpoint(app) {
            Ok(endpoint) => run_update_check(app, endpoint).await,
            Err(message) => {
                let runtime = app.state::<UpdaterRuntime>();
                if !runtime.with_controller(|controller| controller.begin_check().is_ok()) {
                    return runtime.status();
                }
                finish_check(app, &runtime, Err(message))
            }
        }
    }

    /// Downloads and installs the announced update after the user confirmed `confirmed_version`,
    /// then restarts the app (on Windows the stock installer already exits it).
    pub async fn install_confirmed_update<R: Runtime>(
        app: &AppHandle<R>,
        confirmed_version: &str,
    ) -> Result<DesktopUpdateStatus, String> {
        let runtime = app.state::<UpdaterRuntime>();
        let offer = runtime
            .with_controller(|controller| controller.begin_install(confirmed_version))
            .map_err(|err| err.to_string())?;
        let Some(update) = runtime
            .pending()
            .filter(|update| update.version == offer.version)
        else {
            let message = "the announced update is no longer available; check again".to_string();
            let status = runtime.with_controller(|controller| {
                controller.finish_install(Err(message.clone()));
                controller.status()
            });
            emit_status(app, &status);
            return Err(message);
        };
        emit_status(app, &runtime.status());

        let progress_app = app.clone();
        let finished_app = app.clone();
        let result = update
            .download_and_install(
                move |chunk, total| {
                    let runtime = progress_app.state::<UpdaterRuntime>();
                    let due = runtime.with_controller(|controller| {
                        controller.record_download_progress(chunk as u64, total)
                    });
                    if due {
                        emit_status(&progress_app, &runtime.status());
                    }
                },
                move || {
                    let runtime = finished_app.state::<UpdaterRuntime>();
                    runtime.with_controller(|controller| controller.mark_installing());
                    emit_status(&finished_app, &runtime.status());
                },
            )
            .await
            .map_err(|err| err.to_string());

        let status = runtime.with_controller(|controller| {
            controller.finish_install(result.clone());
            controller.status()
        });
        emit_status(app, &status);
        match result {
            Ok(()) => app.restart(),
            Err(message) => Err(message),
        }
    }

    /// Runs the startup check now and a background check every `UPDATE_CHECK_INTERVAL_SECS`.
    /// Nothing is scheduled when the build cannot verify updates.
    pub fn start_background_update_checks<R: Runtime>(app: AppHandle<R>) {
        if app.state::<UpdaterRuntime>().is_disabled() {
            return;
        }
        let startup = app.clone();
        tauri::async_runtime::spawn(async move {
            let _ = check_active_region(&startup).await;
        });
        let _ = std::thread::Builder::new()
            .name("onesay-desktop-update-checks".to_string())
            .spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(UPDATE_CHECK_INTERVAL_SECS));
                let periodic = app.clone();
                let _ =
                    tauri::async_runtime::block_on(
                        async move { check_active_region(&periodic).await },
                    );
            });
    }

    /// Current updater status for the local settings window.
    #[tauri::command]
    pub fn get_desktop_update_status(
        runtime: tauri::State<'_, UpdaterRuntime>,
    ) -> Result<DesktopUpdateStatus, String> {
        Ok(runtime.status())
    }

    /// User-requested check of the active region's updater endpoint.
    #[tauri::command]
    pub async fn check_desktop_update(
        app: tauri::AppHandle,
    ) -> Result<DesktopUpdateStatus, String> {
        Ok(check_active_region(&app).await)
    }

    /// Installs the announced update once the user confirmed this exact version.
    #[tauri::command]
    pub async fn install_desktop_update(
        app: tauri::AppHandle,
        version: String,
    ) -> Result<DesktopUpdateStatus, String> {
        install_confirmed_update(&app, &version).await
    }

    /// Restarts the app to apply an update that is already installed (`RestartRequired`), with the
    /// stock `AppHandle::restart` the install path itself uses. While a check, download or install
    /// is still running (`UpdaterError::Busy`) it starts nothing and returns the live status, so a
    /// repeated click never surfaces an error: the shell restarts on its own when that install ends.
    #[tauri::command]
    pub fn restart_desktop_to_apply_update(
        app: tauri::AppHandle,
        version: String,
    ) -> Result<DesktopUpdateStatus, String> {
        let runtime = app.state::<UpdaterRuntime>();
        match runtime.with_controller(|controller| controller.begin_restart(&version)) {
            Ok(_) => app.restart(),
            Err(UpdaterError::Busy) => Ok(runtime.status()),
            Err(err) => Err(err.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(version: &str) -> UpdateOffer {
        UpdateOffer {
            version: version.to_string(),
            current_version: "0.1.0".to_string(),
            notes: Some("Signed release".to_string()),
            pub_date: Some("2026-12-14T00:00:00Z".to_string()),
        }
    }

    #[test]
    fn disabled_reason_reflects_the_plugin_signing_key() {
        assert_eq!(
            updater_disabled_reason(None),
            Some(UpdaterDisabledReason::SigningKeyNotConfigured)
        );
        assert_eq!(
            updater_disabled_reason(Some(
                &serde_json::json!({ "pubkey": "  ", "endpoints": [] })
            )),
            Some(UpdaterDisabledReason::SigningKeyNotConfigured)
        );
        assert_eq!(
            updater_disabled_reason(Some(&serde_json::json!({
                "pubkey": "RWQ-release-key",
                "requireSignedVersion": true
            }))),
            None
        );

        // A signing key without the stock downgrade protection never checks: missing, false or
        // not a boolean.
        for config in [
            serde_json::json!({ "pubkey": "RWQ-release-key" }),
            serde_json::json!({ "pubkey": "RWQ-release-key", "requireSignedVersion": false }),
            serde_json::json!({ "pubkey": "RWQ-release-key", "requireSignedVersion": "true" }),
            serde_json::json!({ "pubkey": "RWQ-release-key", "require_signed_version": true }),
        ] {
            assert_eq!(
                updater_disabled_reason(Some(&config)),
                Some(UpdaterDisabledReason::SignedVersionNotRequired),
                "{config}"
            );
        }
        let unprotected = UpdaterController::new(
            "0.1.0",
            Some(UpdaterDisabledReason::SignedVersionNotRequired),
        );
        let json = serde_json::to_value(unprotected.status()).unwrap();
        assert_eq!(json["state"], "disabled");
        assert_eq!(json["reason"], "signed_version_not_required");

        // The shipped base configuration turns the protection on.
        let tauri_conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(
            tauri_conf["plugins"][UPDATER_PLUGIN_CONFIG_KEY][REQUIRE_SIGNED_VERSION_CONFIG_KEY],
            serde_json::Value::Bool(true)
        );

        let mut disabled = UpdaterController::new(
            "0.1.0",
            Some(UpdaterDisabledReason::SigningKeyNotConfigured),
        );
        assert_eq!(
            disabled.begin_check(),
            Err(UpdaterError::Disabled(
                UpdaterDisabledReason::SigningKeyNotConfigured
            ))
        );
        assert_eq!(
            disabled.begin_install("0.2.0"),
            Err(UpdaterError::Disabled(
                UpdaterDisabledReason::SigningKeyNotConfigured
            ))
        );
        let json = serde_json::to_value(disabled.status()).unwrap();
        assert_eq!(json["state"], "disabled");
        assert_eq!(json["reason"], "signing_key_not_configured");
    }

    #[test]
    fn install_requires_a_confirmed_announced_version() {
        let mut controller = UpdaterController::new("0.1.0", None);
        assert_eq!(controller.status().state, DesktopUpdateState::Idle);
        assert_eq!(
            controller.begin_install("0.2.0"),
            Err(UpdaterError::NothingToInstall)
        );

        controller.begin_check().unwrap();
        assert_eq!(controller.begin_check(), Err(UpdaterError::Busy));
        assert!(controller.finish_check(Ok(Some(offer("0.2.0"))), 1_000));
        assert_eq!(controller.status().last_checked_at_epoch_ms, Some(1_000));

        // Nothing installs without the user's confirmation of the exact announced version.
        assert_eq!(
            controller.begin_install("0.3.0"),
            Err(UpdaterError::VersionMismatch {
                confirmed: "0.3.0".to_string(),
                announced: "0.2.0".to_string()
            })
        );
        assert!(matches!(
            controller.state(),
            DesktopUpdateState::Available { .. }
        ));

        let confirmed = controller.begin_install("0.2.0").unwrap();
        assert_eq!(confirmed.version, "0.2.0");
        assert_eq!(controller.begin_check(), Err(UpdaterError::Busy));
        assert_eq!(controller.begin_install("0.2.0"), Err(UpdaterError::Busy));

        // Progress events are throttled to every MiB and the final chunk.
        assert!(!controller.record_download_progress(512 * 1024, Some(3 * 1024 * 1024)));
        assert!(controller.record_download_progress(600 * 1024, Some(3 * 1024 * 1024)));
        assert!(!controller.record_download_progress(10, Some(3 * 1024 * 1024)));
        assert!(controller.record_download_progress(3 * 1024 * 1024, Some(3 * 1024 * 1024)));

        controller.mark_installing();
        assert_eq!(
            controller.state(),
            &DesktopUpdateState::Installing {
                version: "0.2.0".to_string()
            }
        );
        controller.finish_install(Ok(()));
        assert_eq!(
            controller.state(),
            &DesktopUpdateState::RestartRequired {
                version: "0.2.0".to_string()
            }
        );
        assert_eq!(controller.begin_check(), Err(UpdaterError::Busy));
    }

    #[test]
    fn restart_is_accepted_only_for_the_installed_version() {
        let mut controller = UpdaterController::new("0.1.0", None);
        // Nothing announced or installed yet.
        assert_eq!(
            controller.begin_restart("0.2.0"),
            Err(UpdaterError::NothingToInstall)
        );

        controller.begin_check().unwrap();
        // A running check is busy, never an error the user has to act on.
        assert_eq!(controller.begin_restart("0.2.0"), Err(UpdaterError::Busy));
        controller.finish_check(Ok(Some(offer("0.2.0"))), 10);
        // Announced but not installed: there is nothing to apply.
        assert_eq!(
            controller.begin_restart("0.2.0"),
            Err(UpdaterError::NothingToInstall)
        );

        controller.begin_install("0.2.0").unwrap();
        assert_eq!(controller.begin_restart("0.2.0"), Err(UpdaterError::Busy));
        controller.mark_installing();
        assert_eq!(controller.begin_restart("0.2.0"), Err(UpdaterError::Busy));

        controller.finish_install(Ok(()));
        assert_eq!(
            controller.begin_restart("0.3.0"),
            Err(UpdaterError::VersionMismatch {
                confirmed: "0.3.0".to_string(),
                announced: "0.2.0".to_string()
            })
        );
        assert_eq!(controller.begin_restart(" 0.2.0 "), Ok("0.2.0".to_string()));
        // Confirming a restart never changes the state machine.
        assert_eq!(
            controller.state(),
            &DesktopUpdateState::RestartRequired {
                version: "0.2.0".to_string()
            }
        );

        let mut failed = UpdaterController::new("0.1.0", None);
        failed.begin_check().unwrap();
        failed.finish_check(Ok(Some(offer("0.2.0"))), 10);
        failed.begin_install("0.2.0").unwrap();
        failed.finish_install(Err("installer exited".to_string()));
        assert_eq!(
            failed.begin_restart("0.2.0"),
            Err(UpdaterError::NothingToInstall)
        );

        let disabled = UpdaterController::new(
            "0.1.0",
            Some(UpdaterDisabledReason::SigningKeyNotConfigured),
        );
        assert_eq!(
            disabled.begin_restart("0.2.0"),
            Err(UpdaterError::Disabled(
                UpdaterDisabledReason::SigningKeyNotConfigured
            ))
        );
    }

    #[test]
    fn checks_report_truthful_states_and_announce_each_version_once() {
        let mut controller = UpdaterController::new("0.1.0", None);

        controller.begin_check().unwrap();
        assert!(!controller.finish_check(Ok(None), 10));
        assert_eq!(controller.state(), &DesktopUpdateState::UpToDate);

        controller.begin_check().unwrap();
        assert!(!controller.finish_check(Err("endpoint unreachable".to_string()), 20));
        assert_eq!(
            controller.state(),
            &DesktopUpdateState::Failed {
                stage: UpdateFailureStage::Check,
                message: "endpoint unreachable".to_string()
            }
        );

        controller.begin_check().unwrap();
        assert!(controller.finish_check(Ok(Some(offer("0.2.0"))), 30));
        controller.begin_check().unwrap();
        assert!(
            !controller.finish_check(Ok(Some(offer("0.2.0"))), 40),
            "the same version is announced once per run"
        );
        controller.begin_check().unwrap();
        assert!(controller.finish_check(Ok(Some(offer("0.2.1"))), 50));

        // A failed install keeps the app usable and allows a new check.
        controller.begin_install("0.2.1").unwrap();
        controller.finish_install(Err("signature verification failed".to_string()));
        assert_eq!(
            controller.state(),
            &DesktopUpdateState::Failed {
                stage: UpdateFailureStage::Install,
                message: "signature verification failed".to_string()
            }
        );
        assert!(controller.begin_check().is_ok());

        let json = serde_json::to_value(controller.status()).unwrap();
        assert_eq!(json["state"], "checking");
        assert_eq!(json["current_version"], "0.1.0");
        assert_eq!(
            json["automatic_check_interval_secs"],
            UPDATE_CHECK_INTERVAL_SECS
        );
    }
}

/// The stock updater plugin against a mock HTTP endpoint on Tauri's `MockRuntime`
/// (`cargo test --features shell-tests`). Debug builds let the plugin use `http://` endpoints
/// (it only warns), so the mock needs no TLS.
#[cfg(all(test, feature = "shell-tests"))]
mod shell_tests {
    use super::shell::{install_confirmed_update, run_update_check, UpdaterRuntime};
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime};
    use tauri::Manager;
    use url::Url;

    /// Serves canned HTTP/1.1 responses in order (one connection each) and records request paths.
    struct MockEndpoint {
        base: String,
        paths: Arc<Mutex<Vec<String>>>,
        server: Option<JoinHandle<()>>,
    }

    impl MockEndpoint {
        fn start(listener: TcpListener, responses: Vec<(u16, Vec<u8>)>) -> Self {
            let base = format!("http://{}", listener.local_addr().unwrap());
            let paths = Arc::new(Mutex::new(Vec::new()));
            let recorded = paths.clone();
            let server = std::thread::spawn(move || {
                for (status, body) in responses {
                    let Ok((mut stream, _)) = listener.accept() else {
                        return;
                    };
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut request_line = String::new();
                    reader.read_line(&mut request_line).unwrap();
                    recorded.lock().unwrap().push(
                        request_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or_default()
                            .to_string(),
                    );
                    loop {
                        let mut header = String::new();
                        if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
                            break;
                        }
                    }
                    let reason = match status {
                        200 => "OK",
                        204 => "No Content",
                        _ => "Error",
                    };
                    let head = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(head.as_bytes()).unwrap();
                    stream.write_all(&body).unwrap();
                    let _ = stream.flush();
                }
            });
            Self {
                base,
                paths,
                server: Some(server),
            }
        }

        fn finish(mut self) -> Vec<String> {
            if let Some(server) = self.server.take() {
                server.join().unwrap();
            }
            self.paths.lock().unwrap().clone()
        }
    }

    // Upstream minisign test vectors, used as shipped in tauri-plugin-updater 2.14.1
    // (`src/updater.rs`, `offline_tests`): a throwaway `tauri signer generate` key pair and the
    // signature of the payload `test` made with `tauri signer sign --app-version 2.0.0` (trusted
    // comment `...\tversion:2.0.0`), and minisign-verify's public `test` vector, signed without a
    // version (what Tauri CLI releases before 2.12.0 produce).
    const VERSIONED_PUBLIC_KEY: &str = "untrusted comment: minisign public key: A49EF4746FA6E6D7\nRWTX5qZvdPSepDGWg2bz8n6ArQnBMwgQK1geVosorcbLzcunD+KJ+cYe";
    const VERSIONED_SIGNATURE: &str = "untrusted comment: signature from tauri secret key\nRUTX5qZvdPSepPF2zsjvP/L/TQtBLRnWRvaq+4omK1UEugtQp/USrGiI1v762sDy3id3aor7bRC9ETyeot6lMHHrWoZ5hjUM1Qc=\ntrusted comment: timestamp:1791649051\tfile:payload\tversion:2.0.0\nDDq2CLOEl5cQmC2eJRHlnZPVViOZsu1CjpPKQoei4A/XBfkDqGO0B+QMrcrHgEQ5qV3mne75tdFWhJpqUXh9AA==";
    const UNVERSIONED_PUBLIC_KEY: &str = "untrusted comment: minisign public key E7620F1842B4E81F\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    const UNVERSIONED_SIGNATURE: &str = "untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1633700835\tfile:test\tprehashed\nwLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ==";
    /// The payload both vectors sign.
    const SIGNED_PAYLOAD: &[u8] = b"test";

    /// Base64 of a minisign text, the form `plugins.updater.pubkey` and manifest signatures use.
    fn base64_text(text: &str) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(text.as_bytes())
    }

    fn manifest_json(version: &str, artifact_url: &str) -> Vec<u8> {
        signed_manifest_json(version, artifact_url, "bm90LWEtcmVhbC1zaWduYXR1cmU=")
    }

    fn signed_manifest_json(version: &str, artifact_url: &str, signature: &str) -> Vec<u8> {
        let platform = serde_json::json!({ "signature": signature, "url": artifact_url });
        serde_json::to_vec(&serde_json::json!({
            "version": version,
            "notes": "Mock release notes",
            "pub_date": "2026-12-14T00:00:00Z",
            "platforms": {
                "windows-x86_64": platform,
                "darwin-aarch64": platform,
                "darwin-x86_64": platform,
                "linux-x86_64": platform,
            }
        }))
        .unwrap()
    }

    /// A mock app whose `plugins.updater` matches the shipped configuration (downgrade protection on).
    fn mock_app(pubkey: &str) -> tauri::App<MockRuntime> {
        mock_app_with_updater_config(serde_json::json!({
            "pubkey": pubkey,
            "endpoints": [],
            "requireSignedVersion": true
        }))
    }

    fn mock_app_with_updater_config(updater_config: serde_json::Value) -> tauri::App<MockRuntime> {
        let mut context = mock_context(noop_assets());
        context
            .config_mut()
            .plugins
            .0
            .insert(UPDATER_PLUGIN_CONFIG_KEY.to_string(), updater_config);
        let app = mock_builder()
            .plugin(tauri_plugin_updater::Builder::new().build())
            .build(context)
            .expect("mock app builds");
        let runtime = UpdaterRuntime::for_app(app.handle());
        app.manage(runtime);
        app
    }

    fn loopback_listener() -> TcpListener {
        TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("loopback port binds")
    }

    fn templated_endpoint(base: &str) -> Url {
        Url::parse(&format!(
            "{base}/desktop/{{{{target}}}}/{{{{arch}}}}/latest.json"
        ))
        .unwrap()
    }

    #[test]
    fn mock_endpoint_announces_an_update_that_waits_for_confirmation() {
        let app = mock_app("mock-release-public-key");
        let listener = loopback_listener();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let endpoint = MockEndpoint::start(
            listener,
            vec![(200, manifest_json("9.9.9", &format!("{base}/artifact.bin")))],
        );

        let status = tauri::async_runtime::block_on(run_update_check(
            app.handle(),
            templated_endpoint(&endpoint.base),
        ));
        let DesktopUpdateState::Available { offer } = &status.state else {
            panic!("expected an announced update, got {status:?}");
        };
        assert_eq!(offer.version, "9.9.9");
        assert_eq!(offer.current_version, "0.1.0");
        assert_eq!(offer.notes.as_deref(), Some("Mock release notes"));
        assert_eq!(offer.pub_date.as_deref(), Some("2026-12-14T00:00:00Z"));
        assert!(status.last_checked_at_epoch_ms.is_some());

        // No install happens without the user's confirmation of exactly this version.
        let mismatch =
            tauri::async_runtime::block_on(install_confirmed_update(app.handle(), "9.9.8"));
        assert!(mismatch.unwrap_err().contains("does not match"));
        assert!(matches!(
            app.state::<UpdaterRuntime>().status().state,
            DesktopUpdateState::Available { .. }
        ));

        // The plugin expanded {{target}}/{{arch}} for this platform.
        let paths = endpoint.finish();
        assert_eq!(paths.len(), 1);
        assert!(paths[0].starts_with("/desktop/") && paths[0].ends_with("/latest.json"));
        assert!(!paths[0].contains('{') && !paths[0].contains("%7B"));
    }

    #[test]
    fn confirmed_download_with_a_bad_signature_is_never_installed() {
        let app = mock_app("mock-release-public-key");
        let listener = loopback_listener();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let endpoint = MockEndpoint::start(
            listener,
            vec![
                (200, manifest_json("9.9.9", &format!("{base}/artifact.bin"))),
                (200, b"tampered-artifact-bytes".to_vec()),
            ],
        );

        let status = tauri::async_runtime::block_on(run_update_check(
            app.handle(),
            templated_endpoint(&endpoint.base),
        ));
        assert!(matches!(status.state, DesktopUpdateState::Available { .. }));

        let installed =
            tauri::async_runtime::block_on(install_confirmed_update(app.handle(), "9.9.9"));
        assert!(installed.is_err(), "unverifiable download must not install");
        assert!(matches!(
            app.state::<UpdaterRuntime>().status().state,
            DesktopUpdateState::Failed {
                stage: UpdateFailureStage::Install,
                ..
            }
        ));
        let paths = endpoint.finish();
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[1], "/artifact.bin");
    }

    #[test]
    fn no_content_and_unreachable_endpoints_report_truthful_states() {
        let app = mock_app("mock-release-public-key");
        let listener = loopback_listener();
        let endpoint = MockEndpoint::start(listener, vec![(204, Vec::new())]);
        let status = tauri::async_runtime::block_on(run_update_check(
            app.handle(),
            templated_endpoint(&endpoint.base),
        ));
        assert_eq!(status.state, DesktopUpdateState::UpToDate);
        endpoint.finish();

        // A port nobody listens on: the check fails and says so.
        let closed = loopback_listener();
        let closed_base = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        let status = tauri::async_runtime::block_on(run_update_check(
            app.handle(),
            templated_endpoint(&closed_base),
        ));
        assert!(matches!(
            status.state,
            DesktopUpdateState::Failed {
                stage: UpdateFailureStage::Check,
                ..
            }
        ));
    }

    #[test]
    fn unsigned_build_reports_disabled_and_never_contacts_the_endpoint() {
        let app = mock_app("");
        let listener = loopback_listener();
        let endpoint = MockEndpoint::start(listener, Vec::new());
        let status = tauri::async_runtime::block_on(run_update_check(
            app.handle(),
            templated_endpoint(&endpoint.base),
        ));
        assert_eq!(
            status.state,
            DesktopUpdateState::Disabled {
                reason: UpdaterDisabledReason::SigningKeyNotConfigured
            }
        );
        assert!(endpoint.finish().is_empty());
    }

    /// Serves `manifest` and then `artifact`, checks, confirms the announced version and returns the
    /// install outcome plus the final status. The download is verified before anything installs.
    fn check_and_confirm(
        app: &tauri::App<MockRuntime>,
        manifest_version: &str,
        signature: &str,
    ) -> (Result<DesktopUpdateStatus, String>, DesktopUpdateStatus) {
        let listener = loopback_listener();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let endpoint = MockEndpoint::start(
            listener,
            vec![
                (
                    200,
                    signed_manifest_json(
                        manifest_version,
                        &format!("{base}/artifact.bin"),
                        signature,
                    ),
                ),
                (200, SIGNED_PAYLOAD.to_vec()),
            ],
        );
        let status = tauri::async_runtime::block_on(run_update_check(
            app.handle(),
            templated_endpoint(&endpoint.base),
        ));
        let DesktopUpdateState::Available { offer } = &status.state else {
            panic!("expected an announced update, got {status:?}");
        };
        assert_eq!(offer.version, manifest_version);
        let installed = tauri::async_runtime::block_on(install_confirmed_update(
            app.handle(),
            manifest_version,
        ));
        let paths = endpoint.finish();
        assert_eq!(paths.len(), 2, "manifest and artifact were both requested");
        assert_eq!(paths[1], "/artifact.bin");
        (installed, app.state::<UpdaterRuntime>().status())
    }

    #[test]
    fn a_manifest_whose_version_does_not_match_its_signature_is_refused() {
        // A tampered latest.json pairs a higher version with an older, validly signed artifact
        // (signed for 2.0.0). The stock plugin verifies the signature, reads the signed version
        // from the trusted comment and refuses the mismatch before anything installs.
        let app = mock_app(&base64_text(VERSIONED_PUBLIC_KEY));
        let (installed, status) =
            check_and_confirm(&app, "9.9.9", &base64_text(VERSIONED_SIGNATURE));
        let message =
            installed.expect_err("a version that does not match its signature must not install");
        assert!(
            message.contains("signed for version 2.0.0")
                && message.contains("announced version 9.9.9"),
            "unexpected refusal: {message}"
        );
        assert!(matches!(
            status.state,
            DesktopUpdateState::Failed {
                stage: UpdateFailureStage::Install,
                ..
            }
        ));
    }

    #[test]
    fn a_signature_that_names_no_version_is_refused() {
        // With requireSignedVersion an older signature that carries no version (Tauri CLI before
        // 2.12.0) cannot stand in for the announced one either.
        let app = mock_app(&base64_text(UNVERSIONED_PUBLIC_KEY));
        let (installed, status) =
            check_and_confirm(&app, "9.9.9", &base64_text(UNVERSIONED_SIGNATURE));
        let message = installed.expect_err("a signature without a version must not install");
        assert!(
            message.contains("does not specify the version it was signed for"),
            "unexpected refusal: {message}"
        );
        assert!(matches!(
            status.state,
            DesktopUpdateState::Failed {
                stage: UpdateFailureStage::Install,
                ..
            }
        ));
    }

    #[test]
    fn a_manifest_matching_its_signed_version_verifies() {
        // The release the pipeline publishes (latest.json version == signed version) passes the same
        // checks. `Update::verify` runs the plugin's download checks without installing anything.
        let app = mock_app(&base64_text(VERSIONED_PUBLIC_KEY));
        let listener = loopback_listener();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let endpoint = MockEndpoint::start(
            listener,
            vec![(
                200,
                signed_manifest_json(
                    "2.0.0",
                    &format!("{base}/artifact.bin"),
                    &base64_text(VERSIONED_SIGNATURE),
                ),
            )],
        );
        let update = tauri::async_runtime::block_on(async {
            use tauri_plugin_updater::UpdaterExt;
            app.handle()
                .updater_builder()
                .endpoints(vec![templated_endpoint(&endpoint.base)])
                .unwrap()
                .build()
                .unwrap()
                .check()
                .await
        })
        .expect("check succeeds")
        .expect("2.0.0 is announced");
        endpoint.finish();
        assert_eq!(update.version, "2.0.0");
        update
            .verify(SIGNED_PAYLOAD)
            .expect("an artifact signed for the announced version verifies");
        assert!(update.verify(b"tampered").is_err());
    }

    #[test]
    fn a_signed_build_without_require_signed_version_never_checks() {
        for updater_config in [
            serde_json::json!({ "pubkey": base64_text(VERSIONED_PUBLIC_KEY), "endpoints": [] }),
            serde_json::json!({
                "pubkey": base64_text(VERSIONED_PUBLIC_KEY),
                "endpoints": [],
                "requireSignedVersion": false
            }),
        ] {
            let app = mock_app_with_updater_config(updater_config);
            let listener = loopback_listener();
            let endpoint = MockEndpoint::start(listener, Vec::new());
            let status = tauri::async_runtime::block_on(run_update_check(
                app.handle(),
                templated_endpoint(&endpoint.base),
            ));
            assert_eq!(
                status.state,
                DesktopUpdateState::Disabled {
                    reason: UpdaterDisabledReason::SignedVersionNotRequired
                }
            );
            assert!(
                endpoint.finish().is_empty(),
                "no request without the downgrade protection"
            );
        }
    }
}
