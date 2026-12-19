//! Computer Use policy, read-only status, Settings switch, and permanent EX-01/EX-02 refusals.
//!
//! Native Computer Use observation and input execution live exclusively in the bundled helper
//! process (`onesay-computer-use-helper`, built from the vendored upstream server and router under
//! `src-tauri/upstream/`), driven through OneSay's host seam (`crate::computer_use_host`). The
//! former in-process session layer (`ApprovedComputerUseSession`, `windows_seam`, and clipboard)
//! is retired so the desktop shell never duplicates the helper's router, COM apartment, or turn
//! state.

use crate::computer_use_helper::{
    validate_browser_form_request, ActionReceipt, BrowserFormSubmitRequest, CaptureFrameMeta,
    CaptureRequest, HelperError, InputActionRequest, NativePlatformAdapter, OsSandboxProfile,
    PlatformBackendKind,
};
use serde::{Deserialize, Serialize};

#[cfg(not(any(windows, target_os = "macos")))]
mod platform_linux;
#[cfg(target_os = "macos")]
mod platform_macos;

#[cfg(windows)]
fn desktop_locked() -> bool {
    use windows_tauri::Win32::System::StationsAndDesktops::{
        CloseDesktop, OpenInputDesktop, DESKTOP_CONTROL_FLAGS, DESKTOP_READOBJECTS,
    };
    unsafe {
        match OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS) {
            Ok(desktop) => {
                let _ = CloseDesktop(desktop);
                false
            }
            Err(_) => true,
        }
    }
}

#[cfg(target_os = "macos")]
fn desktop_locked() -> bool {
    platform_macos::desktop_locked()
}

#[cfg(not(any(windows, target_os = "macos")))]
fn desktop_locked() -> bool {
    platform_linux::desktop_locked()
}

/// Security policy governing native Computer Use execution.
///
/// Defaults strictly to disabled (`enabled: false`), single-use approval required, and permanent
/// host-shell / host-FS prohibition (`EX-01` / `EX-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerUsePolicy {
    pub enabled: bool,
    pub single_use_approval_required: bool,
    pub host_shell_prohibited: bool,
    pub host_fs_prohibited: bool,
}

impl Default for ComputerUsePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            single_use_approval_required: true,
            host_shell_prohibited: true,
            host_fs_prohibited: true,
        }
    }
}

impl ComputerUsePolicy {
    /// Creates an explicitly enabled policy that still enforces mandatory single-use
    /// `ApprovalGate` consumption and permanent `EX-01` / `EX-02` prohibitions.
    pub fn enabled_with_mandatory_approval() -> Self {
        Self {
            enabled: true,
            single_use_approval_required: true,
            host_shell_prohibited: true,
            host_fs_prohibited: true,
        }
    }

    pub fn ensure_enabled(&self) -> Result<(), HelperError> {
        if !self.enabled {
            return Err(HelperError::ComputerUseDisabled);
        }
        Ok(())
    }
}

/// Read-only status snapshot exposed to the local `"main"` settings window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerUsePolicyStatus {
    pub policy: ComputerUsePolicy,
    pub platform_backend: PlatformBackendKind,
    pub sandbox_profile: OsSandboxProfile,
    pub desktop_locked: bool,
    /// Whether this platform runs the Computer Use helper (Windows today).
    #[serde(default)]
    pub available: bool,
    /// Whether Computer Use works end to end on this build. Until it does, Settings shows the
    /// switch labelled "not open yet", never hidden.
    #[serde(default)]
    pub open: bool,
}

/// Computer Use remains fail-closed (`false`) until every end-to-end prerequisite is open:
/// Protocol 9 served, Control `desktop_app` pairing and revocation wiring, OS keychain credential
/// storage, and the runtime plugin bundle. Settings still shows the switch labelled "not open yet".
pub const COMPUTER_USE_OPEN: bool = false;

/// Whether this platform runs the Computer Use helper.
pub const COMPUTER_USE_AVAILABLE: bool = cfg!(windows);

/// Whether a saved `computer_use_enabled` preference activates Computer Use at startup:
/// gated on both platform availability and `COMPUTER_USE_OPEN` so a pre-existing preference
/// never silently enables Computer Use before the feature opens.
pub fn effective_startup_computer_use_enabled(saved_enabled: bool) -> bool {
    saved_enabled && COMPUTER_USE_AVAILABLE && COMPUTER_USE_OPEN
}

/// The status for a switch position (the switch is the persisted local preference).
pub fn computer_use_policy_status(enabled: bool) -> ComputerUsePolicyStatus {
    ComputerUsePolicyStatus {
        policy: if enabled && COMPUTER_USE_AVAILABLE && COMPUTER_USE_OPEN {
            ComputerUsePolicy::enabled_with_mandatory_approval()
        } else {
            ComputerUsePolicy::default()
        },
        platform_backend: NativePlatformAdapter::detected_backend_kind(),
        sandbox_profile: NativePlatformAdapter::detected_sandbox_profile(),
        desktop_locked: desktop_locked(),
        available: COMPUTER_USE_AVAILABLE,
        open: COMPUTER_USE_OPEN,
    }
}

/// Returns the current read-only Computer Use security policy status
/// (callable strictly from the local `"main"` settings window per `capabilities/default.json`).
#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn get_computer_use_policy_status(app: tauri::AppHandle) -> ComputerUsePolicyStatus {
    computer_use_policy_status(computer_use_switch(&app))
}

/// Turns the local Computer Use switch on or off (local `"main"` settings window only). The choice
/// is saved with the desktop preferences; off stops the helper at once and reports `cu.status`.
/// Enabling is refused while `!COMPUTER_USE_OPEN` or `!COMPUTER_USE_AVAILABLE`.
#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn set_computer_use_enabled(
    app: tauri::AppHandle,
    enabled: bool,
) -> Result<ComputerUsePolicyStatus, String> {
    use tauri::Manager;
    let config_dir = app.path().app_config_dir().map_err(|err| err.to_string())?;
    set_computer_use_enabled_in_dir(&app, &config_dir, enabled, |handle, next| {
        #[cfg(windows)]
        {
            if let Some(host) =
                handle.try_state::<crate::computer_use_host::helper::ComputerUseHost>()
            {
                host.set_enabled(handle, next);
            }
        }
        if let Some(channel) =
            handle.try_state::<crate::computer_use_host::channel::DeviceChannelController>()
        {
            channel.notify_status(next);
        }
        crate::device_pairing::shell::sync_device_channel_for_active_region(handle);
    })
}

#[cfg(feature = "tauri-shell")]
pub(crate) fn set_computer_use_enabled_in_dir<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    config_dir: &std::path::Path,
    enabled: bool,
    apply_host: impl FnOnce(&tauri::AppHandle<R>, bool),
) -> Result<ComputerUsePolicyStatus, String> {
    if enabled && !COMPUTER_USE_AVAILABLE {
        return Err("Computer Use is not available on this platform yet".to_string());
    }
    if enabled && !COMPUTER_USE_OPEN {
        return Err("Computer Use is not open yet".to_string());
    }
    crate::desktop_prefs::DesktopPreferencesStore::in_dir(config_dir)
        .save_computer_use_enabled(enabled)
        .map_err(|err| err.to_string())?;
    let prefs = crate::desktop_prefs::DesktopPreferencesStore::in_dir(config_dir).load();
    if let Err(err) = crate::desktop_prefs::tauri_store::save_in_dir(app, config_dir, &prefs) {
        log::warn!("[prefs] failed to sync computer_use_enabled into tauri-plugin-store: {err}");
    }
    apply_host(app, enabled);
    Ok(computer_use_policy_status(computer_use_switch(app)))
}

/// The switch as the running host has it (the saved preference, applied at startup).
#[cfg(feature = "tauri-shell")]
fn computer_use_switch<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
    #[cfg(windows)]
    {
        use tauri::Manager;
        app.try_state::<crate::computer_use_host::helper::ComputerUseHost>()
            .is_some_and(|host| host.is_enabled())
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        false
    }
}

/// Fail-closed native adapter hooks backing `impl ComputerUseBackend for NativePlatformAdapter`
/// in `computer_use_helper.rs`.
///
/// Host shell (`EX-01`) and arbitrary host filesystem mutations (`EX-02`) stay permanently
/// prohibited; retired full-display capture, title-targeted input, and unopened browser-form
/// submission fail closed and never fabricate receipts (live Computer Use runs exclusively through
/// the bundled helper process and `crate::computer_use_host`).
pub(crate) mod adapter {
    use super::*;

    pub(crate) fn capture_display(
        policy: &ComputerUsePolicy,
        req: &CaptureRequest,
    ) -> Result<CaptureFrameMeta, HelperError> {
        if req.max_width == 0 || req.max_height == 0 {
            return Err(HelperError::InvalidCaptureDimensions);
        }
        policy.ensure_enabled()?;
        Err(HelperError::PlatformExecutionFailed {
            code: "retired_use_helper_relay".to_string(),
            detail: "In-process full-display capture is retired; Computer Use observes specific windows through the helper relay."
                .to_string(),
        })
    }

    pub(crate) fn dispatch_input(
        policy: &ComputerUsePolicy,
        req: &InputActionRequest,
    ) -> Result<ActionReceipt, HelperError> {
        if req.target_window_title.trim().is_empty() {
            return Err(HelperError::MissingTargetWindow);
        }
        policy.ensure_enabled()?;
        Err(HelperError::PlatformExecutionFailed {
            code: "retired_use_helper_relay".to_string(),
            detail: "In-process title-targeted input dispatch is retired; Computer Use targets observed windows through the helper relay."
                .to_string(),
        })
    }

    pub(crate) fn prohibit_host_fs(operation: &str) -> Result<ActionReceipt, HelperError> {
        Err(HelperError::HostCapabilityProhibited {
            capability: operation.to_string(),
            reason: "EX-02 prohibits arbitrary host filesystem writes or deletes in the lightweight desktop companion"
                .to_string(),
        })
    }

    pub(crate) fn prohibit_host_shell() -> Result<ActionReceipt, HelperError> {
        Err(HelperError::HostCapabilityProhibited {
            capability: "execute_shell_command".to_string(),
            reason:
                "EX-01 prohibits host shell command execution in the lightweight desktop companion"
                    .to_string(),
        })
    }

    /// Authenticated browser form submission is not open: validates the request, checks the
    /// policy, and fails closed with `not_open`.
    pub(crate) fn submit_authenticated_browser_form(
        policy: &ComputerUsePolicy,
        req: &BrowserFormSubmitRequest,
    ) -> Result<ActionReceipt, HelperError> {
        validate_browser_form_request(req)?;
        policy.ensure_enabled()?;
        Err(HelperError::PlatformExecutionFailed {
            code: "not_open".to_string(),
            detail: "Authenticated browser form submission is not open yet; nothing was submitted."
                .to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_shell_and_host_fs_are_permanently_prohibited() {
        assert!(matches!(
            adapter::prohibit_host_fs("write_workspace_file"),
            Err(HelperError::HostCapabilityProhibited { capability, .. })
                if capability == "write_workspace_file"
        ));
        assert!(matches!(
            adapter::prohibit_host_fs("delete_workspace_file"),
            Err(HelperError::HostCapabilityProhibited { capability, .. })
                if capability == "delete_workspace_file"
        ));
        assert!(matches!(
            adapter::prohibit_host_shell(),
            Err(HelperError::HostCapabilityProhibited { capability, .. })
                if capability == "execute_shell_command"
        ));
    }

    #[test]
    fn retired_in_process_capture_input_and_browser_form_fail_closed() {
        let disabled = ComputerUsePolicy::default();
        let enabled = ComputerUsePolicy::enabled_with_mandatory_approval();

        let cap = CaptureRequest {
            display_index: 0,
            max_width: 1280,
            max_height: 720,
            redact_password_fields: true,
        };
        assert_eq!(
            adapter::capture_display(&disabled, &cap),
            Err(HelperError::ComputerUseDisabled)
        );
        assert!(matches!(
            adapter::capture_display(&enabled, &cap),
            Err(HelperError::PlatformExecutionFailed { code, .. })
                if code == "retired_use_helper_relay"
        ));

        let input = InputActionRequest {
            target_window_title: "Notepad".to_string(),
            operation: crate::computer_use_helper::InputOperation::PointerClick {
                x: 10,
                y: 20,
                button: "left".to_string(),
            },
        };
        assert_eq!(
            adapter::dispatch_input(&disabled, &input),
            Err(HelperError::ComputerUseDisabled)
        );
        assert!(matches!(
            adapter::dispatch_input(&enabled, &input),
            Err(HelperError::PlatformExecutionFailed { code, .. })
                if code == "retired_use_helper_relay"
        ));

        let form = BrowserFormSubmitRequest {
            target_origin: "https://erp.example.test".to_string(),
            target_path: "/submit".to_string(),
            form_action_summary: "Submit form".to_string(),
            field_names: vec!["amount".to_string()],
            form_values_sha256: "a".repeat(64),
        };
        assert_eq!(
            adapter::submit_authenticated_browser_form(&disabled, &form),
            Err(HelperError::ComputerUseDisabled)
        );
        assert!(matches!(
            adapter::submit_authenticated_browser_form(&enabled, &form),
            Err(HelperError::PlatformExecutionFailed { code, .. }) if code == "not_open"
        ));
    }

    #[test]
    fn unopened_computer_use_status_and_startup_gate_stay_disabled() {
        assert!(!COMPUTER_USE_OPEN);
        assert!(!effective_startup_computer_use_enabled(true));
        let status = computer_use_policy_status(true);
        assert!(!status.open);
        assert!(
            !status.policy.enabled,
            "policy must stay disabled while COMPUTER_USE_OPEN is false"
        );
    }
}
