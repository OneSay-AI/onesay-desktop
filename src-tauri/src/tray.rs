// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
use crate::commands::{DesktopCommandError, DesktopRuntimeState};
use crate::endpoint_guard::EndpointKind;
#[cfg(feature = "tauri-shell")]
use crate::PRODUCT_NAME;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use url::Url;

/// Authoritative tray icon identifier registered with Tauri v2 `TrayIconBuilder`.
pub const TRAY_ICON_ID: &str = "onesay-desktop-tray";

/// Frontend event emitted when the user selects "Open Settings" from the system tray.
pub const TRAY_EVENT_OPEN_SETTINGS: &str = "desktop://tray-open-settings";

/// Frontend event emitted when the user selects "Check Status" from the system tray.
pub const TRAY_EVENT_CHECK_STATUS: &str = "desktop://tray-check-status";

/// Frontend event emitted exclusively to the local `"main"` settings window when the user
/// requests closing the desktop app while the close-window policy is `ask`.
pub const TRAY_EVENT_CLOSE_REQUESTED: &str = "desktop://close-requested";

/// Milliseconds Rust waits for the local `"main"` window to acknowledge a close confirmation
/// request before safely falling back to minimizing the workspace to the system tray.
pub const CLOSE_ACK_TIMEOUT_MS: u64 = 1500;

/// Payload emitted with [`TRAY_EVENT_CLOSE_REQUESTED`] to the local `"main"` desktop window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosePromptRequestPayload {
    pub seq: u64,
    pub settings_was_visible: bool,
}

/// Atomic close-confirmation and explicit-quit lifecycle coordinator for the desktop shell.
///
/// Tracks close request sequencing (`close_seq` / `close_ack`), explicit quit state (`quitting`),
/// and whether the local `"main"` settings window was already open prior to displaying a close
/// confirmation prompt. Headless-testable without a GUI runtime.
#[derive(Debug, Default)]
pub struct TrayRuntimeState {
    close_seq: AtomicU64,
    close_ack: AtomicU64,
    quitting: AtomicBool,
    prompt_active: AtomicBool,
    settings_was_visible_before_prompt: AtomicBool,
    workspace_hidden_to_tray: AtomicBool,
}

impl TrayRuntimeState {
    /// Starts (or refreshes) a close confirmation cycle and returns `(seq, effective_settings_was_visible)`.
    /// When a prompt is already active, the original pre-prompt settings visibility is preserved
    /// so repeated close clicks cannot overwrite it or emit an inconsistent payload.
    pub fn begin_close_prompt(&self, settings_was_visible: bool) -> (u64, bool) {
        let was_active = self.prompt_active.swap(true, Ordering::SeqCst);
        let effective_settings_was_visible = if !was_active {
            self.settings_was_visible_before_prompt
                .store(settings_was_visible, Ordering::SeqCst);
            settings_was_visible
        } else {
            self.settings_was_visible_before_prompt
                .load(Ordering::SeqCst)
        };
        let seq = self.close_seq.fetch_add(1, Ordering::SeqCst) + 1;
        (seq, effective_settings_was_visible)
    }

    /// Records acknowledgement from the local `"main"` frontend monotonically (`fetch_max`) so a
    /// delayed concurrent ack can never regress `close_ack` below a newer sequence.
    pub fn ack_close_prompt(&self) -> u64 {
        let seq = self.close_seq.load(Ordering::SeqCst);
        let prev = self.close_ack.fetch_max(seq, Ordering::SeqCst);
        prev.max(seq)
    }

    /// Returns `true` when the timeout fallback for `seq` should safely minimize to tray because
    /// the prompt is still active, no newer request superseded it, no acknowledgement arrived,
    /// and explicit quit has not begun.
    pub fn should_fallback_minimize(&self, seq: u64) -> bool {
        if self.is_quitting() || !self.is_prompt_active() {
            return false;
        }
        if self.close_seq.load(Ordering::SeqCst) != seq {
            return false;
        }
        self.close_ack.load(Ordering::SeqCst) < seq
    }

    /// Completes the active close prompt cycle, advancing `close_ack` so any pending fallback
    /// timer for the finished prompt stands down, and returns `Some(settings_was_visible)` if a
    /// prompt was active or `None` when no prompt was active.
    pub fn finish_close_prompt(&self) -> Option<bool> {
        if !self.prompt_active.swap(false, Ordering::SeqCst) {
            return None;
        }
        let current_seq = self.close_seq.load(Ordering::SeqCst);
        self.close_ack.fetch_max(current_seq, Ordering::SeqCst);
        Some(
            self.settings_was_visible_before_prompt
                .swap(false, Ordering::SeqCst),
        )
    }

    /// Marks the application as explicitly quitting. Returns `true` if quitting was already set.
    pub fn mark_quitting(&self) -> bool {
        self.quitting.swap(true, Ordering::SeqCst)
    }

    /// Returns `true` once explicit quit (tray "Quit" or `quit_desktop_app`) has been triggered.
    pub fn is_quitting(&self) -> bool {
        self.quitting.load(Ordering::SeqCst)
    }

    pub fn current_close_seq(&self) -> u64 {
        self.close_seq.load(Ordering::SeqCst)
    }

    pub fn current_close_ack(&self) -> u64 {
        self.close_ack.load(Ordering::SeqCst)
    }

    pub fn is_prompt_active(&self) -> bool {
        self.prompt_active.load(Ordering::SeqCst)
    }

    pub fn set_workspace_hidden_to_tray(&self, hidden: bool) {
        self.workspace_hidden_to_tray
            .store(hidden, Ordering::SeqCst);
    }

    pub fn is_workspace_hidden_to_tray(&self) -> bool {
        self.workspace_hidden_to_tray.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DesktopLocale {
    #[serde(rename = "en")]
    En,
    #[serde(rename = "zh-CN")]
    ZhCn,
    #[serde(rename = "ja")]
    Ja,
}

impl Default for DesktopLocale {
    fn default() -> Self {
        DesktopLocale::En
    }
}

impl DesktopLocale {
    pub fn as_str(self) -> &'static str {
        match self {
            DesktopLocale::En => "en",
            DesktopLocale::ZhCn => "zh-CN",
            DesktopLocale::Ja => "ja",
        }
    }

    pub fn all() -> [DesktopLocale; 3] {
        [DesktopLocale::En, DesktopLocale::ZhCn, DesktopLocale::Ja]
    }

    /// Parses BCP-47 locale identifiers (`en`, `en-US`, `zh`, `zh-CN`, `ja`, `ja-JP`)
    /// with deterministic fallback to `DesktopLocale::En`.
    pub fn from_tag(raw: &str) -> Self {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.starts_with("zh") {
            DesktopLocale::ZhCn
        } else if lower.starts_with("ja") {
            DesktopLocale::Ja
        } else {
            DesktopLocale::En
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayAction {
    ToggleMainWindow,
    QuickNewChat,
    OpenSettings,
    CheckStatus,
    Quit,
}

impl TrayAction {
    pub fn id(self) -> &'static str {
        match self {
            TrayAction::ToggleMainWindow => "tray.toggle_main_window",
            TrayAction::QuickNewChat => "tray.quick_new_chat",
            TrayAction::OpenSettings => "tray.open_settings",
            TrayAction::CheckStatus => "tray.check_status",
            TrayAction::Quit => "tray.quit",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim() {
            "tray.toggle_main_window" => Some(TrayAction::ToggleMainWindow),
            "tray.quick_new_chat" => Some(TrayAction::QuickNewChat),
            "tray.open_settings" => Some(TrayAction::OpenSettings),
            "tray.check_status" => Some(TrayAction::CheckStatus),
            "tray.quit" => Some(TrayAction::Quit),
            _ => None,
        }
    }

    pub fn ordered_all() -> [TrayAction; 5] {
        [
            TrayAction::ToggleMainWindow,
            TrayAction::QuickNewChat,
            TrayAction::OpenSettings,
            TrayAction::CheckStatus,
            TrayAction::Quit,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayMenuItemSpec {
    pub id: String,
    pub action: TrayAction,
    pub label: String,
    pub enabled: bool,
    pub separator_before: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayMenuModel {
    pub locale: DesktopLocale,
    pub tooltip: String,
    pub main_window_visible: bool,
    pub items: Vec<TrayMenuItemSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrayDispatchPlan {
    ShowMainWindow,
    HideMainWindow,
    OpenWorkspaceQuickNewChat {
        region_id: String,
        display_name: String,
        target_url: String,
    },
    FocusMainWindowAndEmitEvent {
        event_name: String,
    },
    QuitApplication,
}

/// Returns the localized system tray tooltip string for the given locale.
pub fn tray_tooltip_for_locale(locale: DesktopLocale) -> &'static str {
    match locale {
        DesktopLocale::En => "OneSay Desktop",
        DesktopLocale::ZhCn => "OneSay Desktop - \u{684c}\u{9762}\u{4f34}\u{4fa3}",
        DesktopLocale::Ja => "OneSay Desktop - \u{30c7}\u{30b9}\u{30af}\u{30c8}\u{30c3}\u{30d7}\u{30b3}\u{30f3}\u{30d1}\u{30cb}\u{30aa}\u{30f3}",
    }
}

/// Returns the localized tray menu item label matching `ui/i18n/{en,zh-CN,ja}.json`.
pub fn tray_label_for_action(
    locale: DesktopLocale,
    action: TrayAction,
    main_window_visible: bool,
) -> &'static str {
    match (locale, action) {
        (DesktopLocale::En, TrayAction::ToggleMainWindow) => {
            if main_window_visible {
                "Hide Workspace"
            } else {
                "Show Workspace"
            }
        }
        (DesktopLocale::En, TrayAction::QuickNewChat) => "Quick New Chat",
        (DesktopLocale::En, TrayAction::OpenSettings) => "Desktop Settings",
        (DesktopLocale::En, TrayAction::CheckStatus) => "Check Status",
        (DesktopLocale::En, TrayAction::Quit) => "Quit OneSay Desktop",

        (DesktopLocale::ZhCn, TrayAction::ToggleMainWindow) => {
            if main_window_visible {
                "\u{9690}\u{85cf}\u{5de5}\u{4f5c}\u{53f0}"
            } else {
                "\u{663e}\u{793a}\u{5de5}\u{4f5c}\u{53f0}"
            }
        }
        (DesktopLocale::ZhCn, TrayAction::QuickNewChat) => {
            "\u{5feb}\u{901f}\u{65b0}\u{5efa}\u{5bf9}\u{8bdd}"
        }
        (DesktopLocale::ZhCn, TrayAction::OpenSettings) => {
            "\u{684c}\u{9762}\u{7aef}\u{8bbe}\u{7f6e}"
        }
        (DesktopLocale::ZhCn, TrayAction::CheckStatus) => "\u{68c0}\u{67e5}\u{72b6}\u{6001}",
        (DesktopLocale::ZhCn, TrayAction::Quit) => "\u{9000}\u{51fa} OneSay Desktop",

        (DesktopLocale::Ja, TrayAction::ToggleMainWindow) => {
            if main_window_visible {
                "\u{30ef}\u{30fc}\u{30af}\u{30b9}\u{30da}\u{30fc}\u{30b9}\u{3092}\u{96a0}\u{3059}"
            } else {
                "\u{30ef}\u{30fc}\u{30af}\u{30b9}\u{30da}\u{30fc}\u{30b9}\u{3092}\u{8868}\u{793a}"
            }
        }
        (DesktopLocale::Ja, TrayAction::QuickNewChat) => {
            "\u{65b0}\u{3057}\u{3044}\u{30c1}\u{30e3}\u{30c3}\u{30c8}\u{3092}\u{4f5c}\u{6210}"
        }
        (DesktopLocale::Ja, TrayAction::OpenSettings) => {
            "\u{30c7}\u{30b9}\u{30af}\u{30c8}\u{30c3}\u{30d7}\u{8a2d}\u{5b9a}"
        }
        (DesktopLocale::Ja, TrayAction::CheckStatus) => {
            "\u{30b9}\u{30c6}\u{30fc}\u{30bf}\u{30b9}\u{3092}\u{78ba}\u{8a8d}"
        }
        (DesktopLocale::Ja, TrayAction::Quit) => "OneSay Desktop \u{3092}\u{7d42}\u{4e86}",
    }
}

/// Builds the deterministic trilingual tray menu descriptor consumed both by headless tests
/// and by the native Tauri v2 `TrayIconBuilder` menu generator.
pub fn build_tray_menu_model(locale: DesktopLocale, main_window_visible: bool) -> TrayMenuModel {
    let items = TrayAction::ordered_all()
        .into_iter()
        .map(|action| TrayMenuItemSpec {
            id: action.id().to_string(),
            action,
            label: tray_label_for_action(locale, action, main_window_visible).to_string(),
            enabled: true,
            separator_before: matches!(action, TrayAction::Quit),
        })
        .collect();

    TrayMenuModel {
        locale,
        tooltip: tray_tooltip_for_locale(locale).to_string(),
        main_window_visible,
        items,
    }
}

/// Computes the deterministic, `EndpointGuard`-verified dispatch plan for a tray action.
pub fn plan_tray_action(
    action: TrayAction,
    main_window_visible: bool,
    state: &DesktopRuntimeState,
) -> Result<TrayDispatchPlan, DesktopCommandError> {
    match action {
        TrayAction::ToggleMainWindow => {
            if main_window_visible {
                Ok(TrayDispatchPlan::HideMainWindow)
            } else {
                Ok(TrayDispatchPlan::ShowMainWindow)
            }
        }
        TrayAction::QuickNewChat => {
            let active = state.active_region();
            let verified = state
                .endpoint_guard
                .validate_url(EndpointKind::Workspace, &active.workspace.normalized_url)?;
            let mut url = Url::parse(&verified.normalized_url)
                .expect("verified workspace URL is always parseable");
            url.query_pairs_mut().append_pair("intent", "new_chat");
            Ok(TrayDispatchPlan::OpenWorkspaceQuickNewChat {
                region_id: active.region_id.clone(),
                display_name: active.display_name.clone(),
                target_url: url.to_string(),
            })
        }
        TrayAction::OpenSettings => Ok(TrayDispatchPlan::FocusMainWindowAndEmitEvent {
            event_name: TRAY_EVENT_OPEN_SETTINGS.to_string(),
        }),
        TrayAction::CheckStatus => Ok(TrayDispatchPlan::FocusMainWindowAndEmitEvent {
            event_name: TRAY_EVENT_CHECK_STATUS.to_string(),
        }),
        TrayAction::Quit => Ok(TrayDispatchPlan::QuitApplication),
    }
}

#[cfg(feature = "tauri-shell")]
fn build_native_tray_menu<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    model: &TrayMenuModel,
) -> tauri::Result<tauri::menu::Menu<R>> {
    let mut builder = tauri::menu::MenuBuilder::new(app);
    for item in &model.items {
        if item.separator_before {
            builder = builder.separator();
        }
        let menu_item = tauri::menu::MenuItemBuilder::with_id(&item.id, &item.label)
            .enabled(item.enabled)
            .build(app)?;
        builder = builder.item(&menu_item);
    }
    builder.build()
}

#[cfg(feature = "tauri-shell")]
pub fn refresh_system_tray_menu<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    locale: DesktopLocale,
    main_window_visible: bool,
) -> tauri::Result<()> {
    if let Some(tray) = app.tray_by_id(TRAY_ICON_ID) {
        let model = build_tray_menu_model(locale, main_window_visible);
        let menu = build_native_tray_menu(app, &model)?;
        tray.set_menu(Some(menu))?;
        let _ = tray.set_tooltip(Some(&model.tooltip));
    }
    Ok(())
}

#[cfg(feature = "tauri-shell")]
fn focus_settings_window_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
) -> Option<tauri::WebviewWindow<R>> {
    use tauri::Manager;
    let window = app.get_webview_window(crate::SETTINGS_WINDOW_LABEL)?;
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_focus();
    Some(window)
}

#[cfg(feature = "tauri-shell")]
fn focus_settings_window(app: &tauri::AppHandle) -> Option<tauri::WebviewWindow> {
    focus_settings_window_for_runtime(app)
}

#[cfg(feature = "tauri-shell")]
pub(crate) fn is_quitting<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
    use tauri::Manager;
    app.try_state::<TrayRuntimeState>()
        .map(|state| state.is_quitting())
        .unwrap_or(false)
}

/// Marks the desktop shell as explicitly quitting (idempotent atomic guard) and exits cleanly.
#[cfg(feature = "tauri-shell")]
pub(crate) fn exit_app<R: tauri::Runtime>(app: &tauri::AppHandle<R>, code: i32) {
    use tauri::Manager;
    if let Some(state) = app.try_state::<TrayRuntimeState>() {
        if state.mark_quitting() {
            return;
        }
    }
    app.exit(code);
}

/// Hides the Agent Workspace window to the system tray and updates the tray menu to "Show Workspace".
/// When `hide_settings_if_prompt_only` is `true`, also hides the local `"main"` settings window if
/// it was opened solely for the close confirmation prompt (or when no workspace window exists).
#[cfg(feature = "tauri-shell")]
pub(crate) fn hide_workspace_to_tray_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    hide_settings_if_prompt_only: bool,
) {
    use crate::commands::DesktopStateHandle;
    use tauri::Manager;

    let workspace_exists =
        if let Some(workspace_win) = app.get_webview_window(crate::WORKSPACE_WINDOW_LABEL) {
            let _ = workspace_win.hide();
            true
        } else {
            false
        };

    if let Some(state) = app.try_state::<TrayRuntimeState>() {
        state.set_workspace_hidden_to_tray(workspace_exists);
    }

    if hide_settings_if_prompt_only {
        let prompt_settings_was_visible = app
            .try_state::<TrayRuntimeState>()
            .and_then(|state| state.finish_close_prompt());
        let should_hide_settings =
            matches!(prompt_settings_was_visible, Some(false)) || !workspace_exists;
        if should_hide_settings {
            if let Some(settings_win) = app.get_webview_window(crate::SETTINGS_WINDOW_LABEL) {
                let _ = settings_win.hide();
            }
        }
    }

    let locale = app
        .try_state::<DesktopStateHandle>()
        .and_then(|state| state.inner.lock().ok().map(|guard| guard.locale))
        .unwrap_or_default();
    let _ = refresh_system_tray_menu(app, locale, false);
}

/// Cancels an active close confirmation prompt, hiding `"main"` again when it was opened solely
/// to present the confirmation dialog and returning focus to the active workspace window.
/// Strictly a no-op when no close prompt is active.
#[cfg(feature = "tauri-shell")]
pub(crate) fn cancel_close_prompt_for_runtime<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    use tauri::Manager;

    let Some(settings_was_visible) = app
        .try_state::<TrayRuntimeState>()
        .and_then(|state| state.finish_close_prompt())
    else {
        return;
    };

    if !settings_was_visible {
        if let Some(workspace_win) = app.get_webview_window(crate::WORKSPACE_WINDOW_LABEL) {
            if let Some(settings_win) = app.get_webview_window(crate::SETTINGS_WINDOW_LABEL) {
                let _ = settings_win.hide();
            }
            let _ = workspace_win.unminimize();
            let _ = workspace_win.show();
            let _ = workspace_win.set_focus();
        }
    }
}

/// Shows/focuses the local `"main"` settings window, emits [`TRAY_EVENT_CLOSE_REQUESTED`] to it
/// exclusively via `app.emit_to(SETTINGS_WINDOW_LABEL, ...)` (never broadcasting to the remote
/// workspace webview), and starts the timeout fallback so an unacknowledged close request safely
/// minimizes to tray instead of losing running work.
#[cfg(feature = "tauri-shell")]
pub(crate) fn request_close_confirmation_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    ack_timeout: std::time::Duration,
) -> u64 {
    use tauri::{Emitter, Manager};

    let settings_was_visible = app
        .get_webview_window(crate::SETTINGS_WINDOW_LABEL)
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false);

    let (seq, effective_settings_was_visible) = app
        .try_state::<TrayRuntimeState>()
        .map(|state| state.begin_close_prompt(settings_was_visible))
        .unwrap_or((1, settings_was_visible));

    let payload = ClosePromptRequestPayload {
        seq,
        settings_was_visible: effective_settings_was_visible,
    };
    if focus_settings_window_for_runtime(app).is_some() {
        let _ = app.emit_to(
            crate::SETTINGS_WINDOW_LABEL,
            TRAY_EVENT_CLOSE_REQUESTED,
            payload,
        );
    }

    let app_handle = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(ack_timeout);
        let should_fallback = app_handle
            .try_state::<TrayRuntimeState>()
            .map(|state| state.should_fallback_minimize(seq))
            .unwrap_or(false);
        if should_fallback {
            hide_workspace_to_tray_for_runtime(&app_handle, true);
        }
    });

    seq
}

#[cfg(feature = "tauri-shell")]
fn show_or_reopen_workspace_window(app: &tauri::AppHandle) {
    use crate::commands::DesktopStateHandle;
    use crate::{
        is_allowed_workspace_navigation_url, resolve_startup_workspace_target,
        WORKSPACE_WINDOW_LABEL,
    };
    use tauri::Manager;

    let current_locale = app
        .state::<DesktopStateHandle>()
        .inner
        .lock()
        .map(|guard| guard.locale)
        .unwrap_or_default();

    if let Some(workspace_win) = app.get_webview_window(WORKSPACE_WINDOW_LABEL) {
        let _ = workspace_win.unminimize();
        let _ = workspace_win.show();
        let _ = workspace_win.set_focus();
        if let Some(state) = app.try_state::<TrayRuntimeState>() {
            state.set_workspace_hidden_to_tray(false);
        }
        let _ = refresh_system_tray_menu(app, current_locale, true);
        return;
    }

    let target = {
        let state_handle = app.state::<DesktopStateHandle>();
        let resolved = state_handle
            .inner
            .lock()
            .ok()
            .and_then(|mut guard| resolve_startup_workspace_target(&mut guard).ok());
        resolved
    };

    let Some(target) = target else {
        let _ = focus_settings_window(app);
        let _ = refresh_system_tray_menu(app, current_locale, false);
        return;
    };

    let Ok(parsed_url) = Url::parse(&target.workspace_url) else {
        let _ = focus_settings_window(app);
        let _ = refresh_system_tray_menu(app, current_locale, false);
        return;
    };
    if !is_allowed_workspace_navigation_url(parsed_url.as_str()) {
        let _ = focus_settings_window(app);
        let _ = refresh_system_tray_menu(app, current_locale, false);
        return;
    }

    let app_handle = app.clone();
    let window_label = target.window_label;
    let title = PRODUCT_NAME.to_string();
    // Dispatch off the Win32 main UI / tray event loop to avoid wry#583 WebView2 deadlock.
    tauri::async_runtime::spawn_blocking(move || {
        let opened = crate::open_or_focus_workspace_window_blocking(
            app_handle.clone(),
            window_label,
            title,
            parsed_url,
            false,
        )
        .is_ok();
        let latest_locale = app_handle
            .state::<DesktopStateHandle>()
            .inner
            .lock()
            .map(|guard| guard.locale)
            .unwrap_or(current_locale);
        if !opened {
            let _ = focus_settings_window(&app_handle);
        }
        let _ = refresh_system_tray_menu(&app_handle, latest_locale, opened);
    });
}

#[cfg(feature = "tauri-shell")]
fn handle_native_tray_action(app: &tauri::AppHandle, action: TrayAction) {
    use crate::commands::DesktopStateHandle;
    use crate::{is_allowed_workspace_navigation_url, WORKSPACE_WINDOW_LABEL};
    use tauri::{Emitter, Manager};

    let workspace_visible = app
        .get_webview_window(WORKSPACE_WINDOW_LABEL)
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false);

    let (plan, locale) = {
        let state_handle = app.state::<DesktopStateHandle>();
        let Ok(guard) = state_handle.inner.lock() else {
            return;
        };
        let locale = guard.locale;
        match plan_tray_action(action, workspace_visible, &guard) {
            Ok(plan) => (plan, locale),
            Err(_) => return,
        }
    };

    match plan {
        TrayDispatchPlan::ShowMainWindow => {
            show_or_reopen_workspace_window(app);
        }
        TrayDispatchPlan::HideMainWindow => {
            hide_workspace_to_tray_for_runtime(app, false);
        }
        TrayDispatchPlan::OpenWorkspaceQuickNewChat {
            display_name,
            target_url,
            ..
        } => {
            let Ok(parsed_url) = Url::parse(&target_url) else {
                return;
            };
            if !is_allowed_workspace_navigation_url(parsed_url.as_str()) {
                return;
            }
            let app_handle = app.clone();
            let window_label = WORKSPACE_WINDOW_LABEL.to_string();
            let title = format!("{PRODUCT_NAME} - {display_name}");
            // Dispatch off the Win32 main UI / tray event loop to avoid wry#583 WebView2 deadlock.
            tauri::async_runtime::spawn_blocking(move || {
                let _ = crate::open_or_focus_workspace_window_blocking(
                    app_handle.clone(),
                    window_label,
                    title,
                    parsed_url,
                    true,
                );
                let visible = app_handle
                    .get_webview_window(WORKSPACE_WINDOW_LABEL)
                    .and_then(|w| w.is_visible().ok())
                    .unwrap_or(false);
                let latest_locale = app_handle
                    .state::<DesktopStateHandle>()
                    .inner
                    .lock()
                    .map(|guard| guard.locale)
                    .unwrap_or(locale);
                let _ = refresh_system_tray_menu(&app_handle, latest_locale, visible);
            });
        }
        TrayDispatchPlan::FocusMainWindowAndEmitEvent { event_name } => {
            if focus_settings_window(app).is_some() {
                let _ = app.emit_to(crate::SETTINGS_WINDOW_LABEL, &event_name, ());
            }
        }
        TrayDispatchPlan::QuitApplication => {
            exit_app(app, 0);
        }
    }
}

/// Initializes the stock Tauri v2 system tray icon and localized menu at desktop startup.
#[cfg(feature = "tauri-shell")]
pub fn setup_system_tray(app: &tauri::App, locale: DesktopLocale) -> tauri::Result<()> {
    let model = build_tray_menu_model(locale, true);
    let menu = build_native_tray_menu(app.handle(), &model)?;
    let mut tray_builder = tauri::tray::TrayIconBuilder::with_id(TRAY_ICON_ID)
        .menu(&menu)
        .tooltip(&model.tooltip)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            let should_show = matches!(
                event,
                tauri::tray::TrayIconEvent::Click {
                    button: tauri::tray::MouseButton::Left,
                    button_state: tauri::tray::MouseButtonState::Up,
                    ..
                } | tauri::tray::TrayIconEvent::DoubleClick {
                    button: tauri::tray::MouseButton::Left,
                    ..
                }
            );
            if should_show {
                show_or_reopen_workspace_window(tray.app_handle());
            }
        })
        .on_menu_event(|app, event| {
            if let Some(action) = TrayAction::from_id(event.id().as_ref()) {
                handle_native_tray_action(app, action);
            }
        });
    if let Some(icon) = app.default_window_icon().cloned() {
        tray_builder = tray_builder.icon(icon);
    }
    let _ = tray_builder.build(app)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_channel_bridge::HostPlatform;

    const TEMPLATE_REGIONS_JSON: &str = include_str!("../../config/regions.template.json");

    #[test]
    fn trilingual_tray_menu_covers_all_five_actions_with_visibility_toggle_and_clean_copy() {
        let forbidden_zh = format!("{}{}", '\u{51c0}', '\u{5ba4}');
        let forbidden_honorific = '\u{60a8}';

        for locale in DesktopLocale::all() {
            let visible_model = build_tray_menu_model(locale, true);
            let hidden_model = build_tray_menu_model(locale, false);

            assert_eq!(visible_model.locale, locale);
            assert_eq!(visible_model.items.len(), 5);
            assert_eq!(hidden_model.items.len(), 5);
            assert!(!visible_model.tooltip.trim().is_empty());

            // Show/hide label dynamically flips with visibility state.
            assert_ne!(visible_model.items[0].label, hidden_model.items[0].label);

            let ids: Vec<&str> = visible_model.items.iter().map(|i| i.id.as_str()).collect();
            assert_eq!(
                ids,
                vec![
                    "tray.toggle_main_window",
                    "tray.quick_new_chat",
                    "tray.open_settings",
                    "tray.check_status",
                    "tray.quit",
                ]
            );
            assert!(visible_model.items[4].separator_before);

            for item in visible_model.items.iter().chain(hidden_model.items.iter()) {
                assert!(!item.label.trim().is_empty());
                assert!(!item.label.contains(&forbidden_zh));
                assert!(!item.label.contains(forbidden_honorific));
                assert!(!item.label.ends_with("..."));
                assert!(!item.label.ends_with('\u{2026}'));
                assert_eq!(TrayAction::from_id(&item.id), Some(item.action));
            }
        }

        // Exact trilingual single-window workspace & desktop settings labels.
        assert_eq!(
            tray_label_for_action(DesktopLocale::En, TrayAction::ToggleMainWindow, true),
            "Hide Workspace"
        );
        assert_eq!(
            tray_label_for_action(DesktopLocale::En, TrayAction::ToggleMainWindow, false),
            "Show Workspace"
        );
        assert_eq!(
            tray_label_for_action(DesktopLocale::En, TrayAction::OpenSettings, true),
            "Desktop Settings"
        );
        assert_eq!(
            tray_label_for_action(DesktopLocale::ZhCn, TrayAction::ToggleMainWindow, true),
            "\u{9690}\u{85cf}\u{5de5}\u{4f5c}\u{53f0}"
        );
        assert_eq!(
            tray_label_for_action(DesktopLocale::ZhCn, TrayAction::ToggleMainWindow, false),
            "\u{663e}\u{793a}\u{5de5}\u{4f5c}\u{53f0}"
        );
        assert_eq!(
            tray_label_for_action(DesktopLocale::ZhCn, TrayAction::OpenSettings, true),
            "\u{684c}\u{9762}\u{7aef}\u{8bbe}\u{7f6e}"
        );
        assert_eq!(
            tray_label_for_action(DesktopLocale::Ja, TrayAction::ToggleMainWindow, true),
            "\u{30ef}\u{30fc}\u{30af}\u{30b9}\u{30da}\u{30fc}\u{30b9}\u{3092}\u{96a0}\u{3059}"
        );
        assert_eq!(
            tray_label_for_action(DesktopLocale::Ja, TrayAction::ToggleMainWindow, false),
            "\u{30ef}\u{30fc}\u{30af}\u{30b9}\u{30da}\u{30fc}\u{30b9}\u{3092}\u{8868}\u{793a}"
        );
        assert_eq!(
            tray_label_for_action(DesktopLocale::Ja, TrayAction::OpenSettings, true),
            "\u{30c7}\u{30b9}\u{30af}\u{30c8}\u{30c3}\u{30d7}\u{8a2d}\u{5b9a}"
        );

        assert_eq!(DesktopLocale::from_tag("zh-Hans"), DesktopLocale::ZhCn);
        assert_eq!(DesktopLocale::from_tag("ja-JP"), DesktopLocale::Ja);
        assert_eq!(DesktopLocale::from_tag("fr-FR"), DesktopLocale::En);
    }

    #[test]
    fn tray_action_planner_validates_workspace_and_emits_deterministic_plans() {
        let state = DesktopRuntimeState::from_regions_config_json(
            TEMPLATE_REGIONS_JSON,
            vec!["/Users/demo/OneSayWorkspace".to_string()],
            HostPlatform::Linux,
        )
        .expect("template regions must validate");

        assert_eq!(
            plan_tray_action(TrayAction::ToggleMainWindow, true, &state).unwrap(),
            TrayDispatchPlan::HideMainWindow
        );
        assert_eq!(
            plan_tray_action(TrayAction::ToggleMainWindow, false, &state).unwrap(),
            TrayDispatchPlan::ShowMainWindow
        );

        let quick_chat = plan_tray_action(TrayAction::QuickNewChat, true, &state).unwrap();
        match quick_chat {
            TrayDispatchPlan::OpenWorkspaceQuickNewChat {
                region_id,
                target_url,
                ..
            } => {
                // `default_region: "auto"` follows the catalog's `auto_region_order`, never key order.
                assert_eq!(region_id, "primary");
                assert!(target_url.starts_with("https://agent.primary.example.invalid/"));
                assert!(target_url.contains("intent=new_chat"));
            }
            other => panic!("expected OpenWorkspaceQuickNewChat, got {other:?}"),
        }

        assert_eq!(
            plan_tray_action(TrayAction::OpenSettings, false, &state).unwrap(),
            TrayDispatchPlan::FocusMainWindowAndEmitEvent {
                event_name: TRAY_EVENT_OPEN_SETTINGS.to_string(),
            }
        );
        assert_eq!(
            plan_tray_action(TrayAction::CheckStatus, false, &state).unwrap(),
            TrayDispatchPlan::FocusMainWindowAndEmitEvent {
                event_name: TRAY_EVENT_CHECK_STATUS.to_string(),
            }
        );
        assert_eq!(
            plan_tray_action(TrayAction::Quit, true, &state).unwrap(),
            TrayDispatchPlan::QuitApplication
        );
    }

    #[test]
    fn tray_runtime_state_tracks_close_seq_ack_superseding_and_explicit_quit() {
        let state = TrayRuntimeState::default();
        assert!(!state.is_quitting());
        assert!(!state.is_prompt_active());
        assert_eq!(state.finish_close_prompt(), None);

        // Starting a prompt records pre-prompt visibility and arms the fallback for seq 1.
        let (seq1, vis1) = state.begin_close_prompt(false);
        assert_eq!((seq1, vis1), (1, false));
        assert!(state.is_prompt_active());
        assert!(state.should_fallback_minimize(seq1));

        // A second close request while the prompt is already active bumps seq and preserves the
        // original false pre-prompt visibility in the returned tuple; seq 1's stale timer stands down.
        let (seq2, vis2) = state.begin_close_prompt(true);
        assert_eq!((seq2, vis2), (2, false));
        assert!(!state.should_fallback_minimize(seq1));
        assert!(state.should_fallback_minimize(seq2));

        // Frontend acknowledgement monotonically advances close_ack via fetch_max and disarms seq 2.
        assert_eq!(state.ack_close_prompt(), 2);
        assert_eq!(state.current_close_ack(), 2);
        assert!(!state.should_fallback_minimize(seq2));

        // Finishing the prompt returns Some(false) and subsequent finish returns None (no-op).
        assert_eq!(state.finish_close_prompt(), Some(false));
        assert!(!state.is_prompt_active());
        assert_eq!(state.finish_close_prompt(), None);

        // Finishing an unacknowledged prompt (e.g. user closed settings window via OS titlebar
        // before ack arrived) immediately disarms the pending fallback timer AND advances close_ack.
        let (seq3, vis3) = state.begin_close_prompt(true);
        assert_eq!((seq3, vis3), (3, true));
        assert!(state.should_fallback_minimize(seq3));
        assert_eq!(state.finish_close_prompt(), Some(true));
        assert!(!state.is_prompt_active());
        assert_eq!(state.current_close_ack(), 3);
        assert!(!state.should_fallback_minimize(seq3));

        // Explicit quit is idempotent and suppresses any pending fallback.
        let (seq4, vis4) = state.begin_close_prompt(false);
        assert_eq!((seq4, vis4), (4, false));
        assert!(state.should_fallback_minimize(seq4));
        assert!(!state.mark_quitting());
        assert!(state.mark_quitting());
        assert!(state.is_quitting());
        assert!(!state.should_fallback_minimize(seq4));
    }
}
