// Derived from upstream source under the Apache License 2.0; the project, release and upstream path are
// listed in THIRD_PARTY_NOTICES. Changed by OneSay (Apache-2.0 section 4(b)): macOS and Linux deliver
// through the official Tauri notification plugin instead of direct platform crates, every title and
// body is sanitized first, clicks route to OneSay's local window, and the module builds only with the
// Tauri shell feature.
//! Platform notification authorization, sanitized OS delivery, and click-to-focus routing.
//!
//! - Windows (`tauri-shell`): ports upstream WinRT Toast XML + AUMID + COM
//!   `INotificationActivationCallback` activation (`notification_delivery/windows.rs`) so
//!   clicking a notification even from Action Center wakes and focuses the single `"workspace"`
//!   window without spawning duplicates, and removes closed notifications from Toast History.
//! - macOS / Linux (`tauri-shell`): reuses stock `tauri-plugin-notification` (`NotificationExt`)
//!   strictly from Rust (zero `notification:*` webview IPC) with `on_action` click routing.
//! - Every delivery path unconditionally runs [`crate::notifications::sanitize_notification_title`]
//!   and [`crate::notifications::sanitize_notification_body`] before touching OS APIs.

#[cfg(feature = "tauri-shell")]
use std::time::Duration;
use std::{collections::HashMap, fmt, sync::Mutex};

use serde::{Deserialize, Serialize};

#[cfg(all(feature = "tauri-shell", target_os = "windows"))]
#[path = "notification_delivery/windows.rs"]
mod windows;
#[cfg(all(feature = "tauri-shell", target_os = "windows"))]
pub(crate) use windows::setup;

/// Event emitted strictly to the local `"main"` settings window when a user clicks an approval
/// notification (remote `"workspace"` never receives desktop IPC events).
pub const NOTIFICATION_EVENT_OPEN_APPROVAL: &str = "desktop://open-approval";
/// Event emitted strictly to the local `"main"` settings window when a user clicks an inbox/chat
/// system notification.
pub const NOTIFICATION_EVENT_OPEN_EVENT: &str = "desktop://open-notification";
/// Event emitted strictly to the local `"main"` settings window when a notification without a
/// specific target is clicked.
pub const NOTIFICATION_EVENT_OPEN_APPROVALS: &str = "desktop://open-approvals";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalNotificationTarget {
    pub request_id: String,
    pub root_session_id: Option<String>,
    pub agent_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(tag = "kind", content = "target", rename_all = "lowercase")]
pub enum NotificationTarget {
    Approval(ApprovalNotificationTarget),
    Event(crate::notifications::NotificationEvent),
}

impl NotificationTarget {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Approval(_) => "approval",
            Self::Event(_) => "event",
        }
    }
}

/// Single-consumption activation buffer for notification clicks that arrive before the local
/// frontend has mounted its listeners.
#[derive(Default)]
pub struct ActivationState(Mutex<HashMap<String, NotificationTarget>>);

impl ActivationState {
    pub fn record(&self, target: NotificationTarget) {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(target.kind().to_owned(), target);
    }

    pub fn take(&self, kind: &str) -> Option<NotificationTarget> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(kind)
    }
}

/// Consumes a pending notification click activation target once (local `"main"` window only).
#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn take_notification_target(
    state: tauri::State<'_, ActivationState>,
    kind: String,
) -> Option<NotificationTarget> {
    state.take(&kind)
}

#[cfg(any(all(feature = "tauri-shell", target_os = "windows"), test))]
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct WindowsActivation {
    pub(crate) identifier: String,
    pub(crate) target: Option<NotificationTarget>,
}

#[cfg(any(target_os = "windows", test))]
pub fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Renders a Windows Toast Generic XML envelope with mandatory XML escaping on title, body,
/// and launch payload.
#[cfg(any(target_os = "windows", test))]
pub fn toast_xml(title: &str, body: &str, launch: &str) -> String {
    format!(
        "<toast launch=\"{}\"><visual><binding template=\"ToastGeneric\">\
         <text>{}</text><text>{}</text></binding></visual></toast>",
        xml_escape(launch),
        xml_escape(title),
        xml_escape(body)
    )
}

/// Computes a deterministic 16-character hex Windows Toast tag from an arbitrary identifier.
#[cfg(any(target_os = "windows", test))]
pub fn windows_tag(identifier: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = format!("{:x}", Sha256::digest(identifier.as_bytes()));
    digest[..16].to_owned()
}

/// Deterministic numeric notification ID derived from `identifier` for stock
/// `tauri-plugin-notification` desktop tracking (`i32` non-negative).
#[cfg(any(all(feature = "tauri-shell", not(target_os = "windows")), test))]
pub fn stable_notification_id(identifier: &str) -> i32 {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(identifier.as_bytes());
    let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) & 0x7FFF_FFFF;
    if raw == 0 {
        1
    } else {
        raw as i32
    }
}

/// Platform notification permission state aligned with frontend `DesktopNotificationPermission`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    Default,
    Granted,
    Denied,
    #[serde(rename = "native")]
    Managed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryError {
    PermissionNotGranted,
    Transient(String),
}

impl DeliveryError {
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Transient(_))
    }
}

impl fmt::Display for DeliveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionNotGranted => formatter
                .write_str("Notification permission has not been granted for OneSay Desktop"),
            Self::Transient(message) => formatter.write_str(message),
        }
    }
}

impl From<String> for DeliveryError {
    fn from(message: String) -> Self {
        Self::Transient(message)
    }
}

/// Click-activation coordinator: wakes and focuses the single existing `"workspace"` window
/// (never spawning a duplicate window), records the activation target once in `ActivationState`,
/// and emits the target event strictly to the local `"main"` settings window.
#[cfg(feature = "tauri-shell")]
pub(crate) fn activate_notification_target_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    target: Option<&NotificationTarget>,
) -> crate::SingleInstanceFocusAction {
    use tauri::{Emitter, Manager};

    let focus_action = crate::handle_second_instance_launch(app);

    if let Some(target) = target {
        if let Some(state) = app.try_state::<ActivationState>() {
            state.record(target.clone());
        }
    }

    match target {
        Some(NotificationTarget::Approval(approval)) => {
            let _ = app.emit_to(
                crate::SETTINGS_WINDOW_LABEL,
                NOTIFICATION_EVENT_OPEN_APPROVAL,
                approval,
            );
        }
        Some(NotificationTarget::Event(event)) => {
            let _ = app.emit_to(
                crate::SETTINGS_WINDOW_LABEL,
                NOTIFICATION_EVENT_OPEN_EVENT,
                event,
            );
        }
        None => {
            let _ = app.emit_to(
                crate::SETTINGS_WINDOW_LABEL,
                NOTIFICATION_EVENT_OPEN_APPROVALS,
                (),
            );
        }
    }

    focus_action
}

#[cfg(all(feature = "tauri-shell", target_os = "windows"))]
pub(super) fn open_target(app: &tauri::AppHandle, target: Option<&NotificationTarget>) {
    let app_for_thread = app.clone();
    let target_owned = target.cloned();
    let main_app = app.clone();
    let _ = app_for_thread.run_on_main_thread(move || {
        let _ = activate_notification_target_for_runtime(&main_app, target_owned.as_ref());
    });
}

#[cfg(all(feature = "tauri-shell", not(target_os = "windows")))]
fn pending_plugin_targets() -> &'static Mutex<HashMap<i32, Option<NotificationTarget>>> {
    static TARGETS: std::sync::OnceLock<Mutex<HashMap<i32, Option<NotificationTarget>>>> =
        std::sync::OnceLock::new();
    TARGETS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Installs platform notification activation hooks on app setup:
/// - Windows: registers AUMID + WinRT Toast COM activator (`notification_delivery/windows.rs`);
/// - macOS / Linux: registers stock `tauri-plugin-notification` `on_action` handler focusing the
///   single `"workspace"` window on notification click.
#[cfg(feature = "tauri-shell")]
pub(crate) fn setup_notification_activation<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
) -> Result<(), String> {
    #[cfg(not(target_os = "windows"))]
    {
        use tauri_plugin_notification::NotificationExt;
        let click_app = app.clone();
        app.notification()
            .on_action(move |action| {
                let target = action
                    .notification()
                    .and_then(|notification| {
                        pending_plugin_targets()
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .remove(&notification.id())
                    })
                    .flatten();
                let main_app = click_app.clone();
                let _ = click_app.run_on_main_thread(move || {
                    let _ = activate_notification_target_for_runtime(&main_app, target.as_ref());
                });
            })
            .map_err(|err| err.to_string())?;
    }
    #[cfg(target_os = "windows")]
    {
        let _ = app;
    }
    Ok(())
}

#[cfg(feature = "tauri-shell")]
pub async fn permission(app: &tauri::AppHandle) -> Result<Permission, String> {
    #[cfg(target_os = "windows")]
    {
        let _ = app;
        Ok(Permission::Managed)
    }
    #[cfg(not(target_os = "windows"))]
    {
        use tauri::plugin::PermissionState;
        use tauri_plugin_notification::NotificationExt;
        let state = app
            .notification()
            .permission_state()
            .map_err(|err| err.to_string())?;
        Ok(match state {
            PermissionState::Granted => Permission::Granted,
            PermissionState::Denied => Permission::Denied,
            PermissionState::Prompt | PermissionState::PromptWithRationale => Permission::Default,
        })
    }
}

#[cfg(feature = "tauri-shell")]
pub async fn request_permission(app: &tauri::AppHandle) -> Result<Permission, String> {
    #[cfg(target_os = "windows")]
    {
        let _ = app;
        Ok(Permission::Managed)
    }
    #[cfg(not(target_os = "windows"))]
    {
        use tauri::plugin::PermissionState;
        use tauri_plugin_notification::NotificationExt;
        let state = app
            .notification()
            .request_permission()
            .map_err(|err| err.to_string())?;
        Ok(match state {
            PermissionState::Granted => Permission::Granted,
            PermissionState::Denied => Permission::Denied,
            PermissionState::Prompt | PermissionState::PromptWithRationale => Permission::Default,
        })
    }
}

#[cfg(feature = "tauri-shell")]
pub async fn close(app: &tauri::AppHandle, identifier: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = app;
        windows::close(identifier).await;
    }
    #[cfg(not(target_os = "windows"))]
    {
        use tauri_plugin_notification::NotificationExt;
        let numeric_id = stable_notification_id(identifier);
        pending_plugin_targets()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&numeric_id);
        let _ = app.notification().remove_active(vec![numeric_id]);
    }
}

#[cfg(feature = "tauri-shell")]
fn schedule_expiry(app: tauri::AppHandle, identifier: &str, lifetime: Duration) {
    let identifier = identifier.to_owned();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(lifetime).await;
        close(&app, &identifier).await;
    });
}

/// Sends one native OS notification after unconditionally sanitizing title and body against
/// credentials, raw URLs, host filesystem paths, and forbidden legacy domains.
#[cfg(feature = "tauri-shell")]
pub async fn send(
    app: &tauri::AppHandle,
    identifier: &str,
    raw_title: &str,
    raw_body: &str,
    lifetime: Duration,
    click_target: Option<NotificationTarget>,
) -> Result<(), DeliveryError> {
    let title = crate::notifications::sanitize_notification_title(raw_title);
    let body = crate::notifications::sanitize_notification_body(raw_body);

    #[cfg(target_os = "windows")]
    {
        let app_id = app.config().identifier.clone();
        let identifier_owned = identifier.to_owned();
        let title_owned = title.clone();
        let body_owned = body.clone();
        tauri::async_runtime::spawn_blocking(move || {
            windows::show(
                &app_id,
                &identifier_owned,
                &title_owned,
                &body_owned,
                lifetime,
                click_target,
            )
        })
        .await
        .map_err(|error| error.to_string())??;
        schedule_expiry(app.clone(), identifier, lifetime);
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        use tauri_plugin_notification::NotificationExt;
        if permission(app).await.map_err(DeliveryError::Transient)? == Permission::Denied {
            return Err(DeliveryError::PermissionNotGranted);
        }
        let numeric_id = stable_notification_id(identifier);
        pending_plugin_targets()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(numeric_id, click_target);
        app.notification()
            .builder()
            .id(numeric_id)
            .title(title)
            .body(body)
            .show()
            .map_err(|err| DeliveryError::Transient(err.to_string()))?;
        schedule_expiry(app.clone(), identifier, lifetime);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_activation_preserves_unicode_and_complete_click_target() {
        let activation = WindowsActivation {
            identifier: "onesay-approval:request-1".into(),
            target: Some(NotificationTarget::Approval(ApprovalNotificationTarget {
                request_id: "\u{5ba1}\u{6279}<&\"1".into(),
                root_session_id: Some("\u{4f1a}\u{8bdd} /?&1".into()),
                agent_id: Some("agent-2".into()),
            })),
        };
        let json = serde_json::to_string(&activation).unwrap();
        let decoded: WindowsActivation = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.identifier, activation.identifier);
        let Some(NotificationTarget::Approval(target)) = decoded.target else {
            panic!("approval activation lost its target");
        };
        assert_eq!(target.request_id, "\u{5ba1}\u{6279}<&\"1");
        assert_eq!(
            target.root_session_id.as_deref(),
            Some("\u{4f1a}\u{8bdd} /?&1")
        );
        assert_eq!(target.agent_id.as_deref(), Some("agent-2"));
        assert!(toast_xml("Title", "Body", &json).contains("&quot;"));
    }

    #[test]
    fn activation_waits_for_listener_and_is_consumed_only_once() {
        let state = ActivationState::default();
        state.record(NotificationTarget::Approval(ApprovalNotificationTarget {
            request_id: "request-1".into(),
            root_session_id: None,
            agent_id: None,
        }));
        assert!(state.take("event").is_none());
        let Some(NotificationTarget::Approval(target)) = state.take("approval") else {
            panic!("startup activation was lost");
        };
        assert_eq!(target.request_id, "request-1");
        assert!(state.take("approval").is_none());
    }

    #[test]
    fn approval_click_target_matches_camel_case_wire_contract() {
        let target = ApprovalNotificationTarget {
            request_id: "approval-1".into(),
            root_session_id: Some("session-1".into()),
            agent_id: Some("agent-1".into()),
        };
        assert_eq!(
            serde_json::to_value(target).unwrap(),
            serde_json::json!({
                "requestId": "approval-1",
                "rootSessionId": "session-1",
                "agentId": "agent-1",
            })
        );
    }

    #[test]
    fn windows_toast_xml_is_escaped_and_tags_are_stable_and_short() {
        let xml = toast_xml("One & Say", "<approval>", "a&b\"c");
        assert!(xml.contains("One &amp; Say"));
        assert!(xml.contains("&lt;approval&gt;"));
        assert!(xml.contains("launch=\"a&amp;b&quot;c\""));

        let first = windows_tag("onesay-approval:request-1");
        assert_eq!(first, windows_tag("onesay-approval:request-1"));
        assert_eq!(first.len(), 16);
        assert_ne!(first, windows_tag("onesay-approval:request-2"));

        let id1 = stable_notification_id("onesay-event:e1");
        assert!(id1 > 0);
        assert_eq!(id1, stable_notification_id("onesay-event:e1"));
        assert_ne!(id1, stable_notification_id("onesay-event:e2"));
    }
}
