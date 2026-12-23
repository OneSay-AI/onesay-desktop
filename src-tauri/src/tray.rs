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

/// Frontend event emitted exclusively to the local `"main"` settings window whenever Rust
/// dismisses, cancels, or supersedes a close confirmation prompt so React resets standalone
/// dialog state immediately without relying on `document.visibilitychange`.
pub const TRAY_EVENT_CLOSE_DISMISSED: &str = "desktop://close-dismissed";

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
/// whether the local `"main"` settings window was already open prior to displaying a close
/// confirmation prompt, and whether `"main"` is currently resized into compact borderless
/// standalone close-dialog chrome. Headless-testable without a GUI runtime.
#[derive(Debug, Default)]
pub struct TrayRuntimeState {
    close_seq: AtomicU64,
    close_ack: AtomicU64,
    quitting: AtomicBool,
    prompt_active: AtomicBool,
    settings_was_visible_before_prompt: AtomicBool,
    compact_close_prompt_active: AtomicBool,
    compact_close_prompt_revealed: AtomicBool,
    workspace_hidden_to_tray: AtomicBool,
    #[cfg(feature = "tauri-shell")]
    close_prompt_lock: std::sync::Mutex<()>,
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

    /// Acknowledges an active close confirmation prompt when `expected_seq` is either `None`
    /// or matches the active `close_seq`, returning `(ack_seq, matched_active_prompt)`.
    pub fn ack_close_prompt_for_seq(&self, expected_seq: Option<u64>) -> (u64, bool) {
        if self.is_quitting() || !self.is_prompt_active() {
            return (self.close_ack.load(Ordering::SeqCst), false);
        }
        let current_seq = self.close_seq.load(Ordering::SeqCst);
        if let Some(req_seq) = expected_seq {
            if req_seq != current_seq {
                return (self.close_ack.load(Ordering::SeqCst), false);
            }
        }
        let prev = self.close_ack.fetch_max(current_seq, Ordering::SeqCst);
        (prev.max(current_seq), true)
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

    pub fn is_compact_close_prompt_active(&self) -> bool {
        self.compact_close_prompt_active.load(Ordering::SeqCst)
    }

    pub fn set_compact_close_prompt_active(&self, active: bool) -> bool {
        if !active {
            self.compact_close_prompt_revealed
                .store(false, Ordering::SeqCst);
        }
        self.compact_close_prompt_active
            .swap(active, Ordering::SeqCst)
    }

    pub fn is_compact_close_prompt_revealed(&self) -> bool {
        self.compact_close_prompt_revealed.load(Ordering::SeqCst)
    }

    pub fn set_compact_close_prompt_revealed(&self, revealed: bool) -> bool {
        self.compact_close_prompt_revealed
            .swap(revealed, Ordering::SeqCst)
    }

    /// Serializes every close-prompt transition: begin, ack and reveal, cancel, dismiss, finish
    /// and the timeout fallback, each of which decides and acts under one hold.
    ///
    /// Lock order (DR-340): `close_prompt_lock` never nests with another OneSay lock. It is
    /// released before `DesktopStateHandle.inner` is read and before the tray menu is rebuilt
    /// (both after the hide). While a background thread (the ack-timeout fallback) holds it, only
    /// atomic state calls, `get_webview_window` and non-blocking window setters (`hide`, `show`,
    /// `set_*`, `center`) run: a window getter such as `is_visible` or a menu build waits for the
    /// main thread, which may itself be waiting for this lock.
    #[cfg(feature = "tauri-shell")]
    pub(crate) fn lock_close_prompt(&self) -> std::sync::MutexGuard<'_, ()> {
        self.close_prompt_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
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
pub(crate) const SETTINGS_WINDOW_WIDTH: f64 = 1080.0;
#[cfg(feature = "tauri-shell")]
pub(crate) const SETTINGS_WINDOW_HEIGHT: f64 = 760.0;
#[cfg(feature = "tauri-shell")]
pub(crate) const SETTINGS_WINDOW_MIN_WIDTH: f64 = 880.0;
#[cfg(feature = "tauri-shell")]
pub(crate) const SETTINGS_WINDOW_MIN_HEIGHT: f64 = 600.0;
#[cfg(feature = "tauri-shell")]
pub(crate) const CLOSE_PROMPT_WINDOW_WIDTH: f64 = 460.0;
#[cfg(feature = "tauri-shell")]
pub(crate) const CLOSE_PROMPT_WINDOW_HEIGHT: f64 = 244.0;

#[cfg(feature = "tauri-shell")]
fn compute_centered_position_over_workspace<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
) -> Option<tauri::PhysicalPosition<i32>> {
    use tauri::Manager;

    let workspace_win = app.get_webview_window(crate::WORKSPACE_WINDOW_LABEL)?;
    if workspace_win.is_minimized().unwrap_or(false) || !workspace_win.is_visible().unwrap_or(true)
    {
        return None;
    }
    let ws_pos = workspace_win.outer_position().ok()?;
    let ws_size = workspace_win.outer_size().ok()?;
    let scale = workspace_win.scale_factor().ok()?;
    // Guard against Windows minimized off-screen coordinates (-32000, -32000) and degenerate sizes.
    if ws_pos.x <= -30_000
        || ws_pos.y <= -30_000
        || ws_size.width == 0
        || ws_size.height == 0
        || !scale.is_finite()
        || scale <= 0.0
    {
        return None;
    }
    let dlg_w = (CLOSE_PROMPT_WINDOW_WIDTH * scale).round() as i32;
    let dlg_h = (CLOSE_PROMPT_WINDOW_HEIGHT * scale).round() as i32;
    if dlg_w <= 0 || dlg_h <= 0 {
        return None;
    }
    let mut x = ws_pos
        .x
        .saturating_add(((ws_size.width as i32) - dlg_w) / 2);
    let mut y = ws_pos
        .y
        .saturating_add(((ws_size.height as i32) - dlg_h) / 2);
    if let Ok(Some(monitor)) = workspace_win.current_monitor() {
        let mon_pos = monitor.position();
        let mon_size = monitor.size();
        let max_x = mon_pos
            .x
            .saturating_add((mon_size.width as i32).saturating_sub(dlg_w));
        let max_y = mon_pos
            .y
            .saturating_add((mon_size.height as i32).saturating_sub(dlg_h));
        if max_x >= mon_pos.x {
            x = x.clamp(mon_pos.x, max_x);
        }
        if max_y >= mon_pos.y {
            y = y.clamp(mon_pos.y, max_y);
        }
    }
    Some(tauri::PhysicalPosition::new(x, y))
}

#[cfg(feature = "tauri-shell")]
fn configure_compact_close_prompt_window<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    settings_win: &tauri::WebviewWindow<R>,
) {
    // Disable resizability BEFORE removing decorations so wry/tao does not attach and
    // immediately detach Windows undecorated-resize subclass hooks. Move onto workspace's
    // monitor before applying logical size so mixed-DPI monitors compute the target scale factor,
    // and defer `set_skip_taskbar(true)` until AFTER `show()` so Win32 `ITaskbarList::DeleteTab`
    // operates on the shown HWND.
    let _ = settings_win.set_resizable(false);
    let _ = settings_win.set_decorations(false);
    let _ = settings_win.set_always_on_top(true);
    let target_pos = compute_centered_position_over_workspace(app);
    if let Some(pos) = target_pos {
        let _ = settings_win.set_position(tauri::Position::Physical(pos));
    }
    // Lower min_size BEFORE shrinking size so Win32 WM_GETMINMAXINFO does not clamp to 880x600.
    let _ = settings_win.set_min_size(Some(tauri::Size::Logical(tauri::LogicalSize::new(
        CLOSE_PROMPT_WINDOW_WIDTH,
        CLOSE_PROMPT_WINDOW_HEIGHT,
    ))));
    let _ = settings_win.set_size(tauri::Size::Logical(tauri::LogicalSize::new(
        CLOSE_PROMPT_WINDOW_WIDTH,
        CLOSE_PROMPT_WINDOW_HEIGHT,
    )));
    let _ = settings_win.set_shadow(true);
    if let Some(pos) = target_pos {
        let _ = settings_win.set_position(tauri::Position::Physical(pos));
    } else {
        let _ = settings_win.center();
    }
}

#[cfg(feature = "tauri-shell")]
fn restore_settings_window_chrome<R: tauri::Runtime>(settings_win: &tauri::WebviewWindow<R>) {
    // Never call `set_skip_taskbar(false)` here because callers often invoke this after `hide()`:
    // on Windows `tao`, `set_skip_taskbar(false)` calls `ITaskbarList::AddTab(hwnd)`, which creates
    // a ghost taskbar icon for a hidden window. `focus_settings_window_for_runtime_with_event`
    // restores `set_skip_taskbar(false)` only after `show()`.
    let _ = settings_win.set_always_on_top(false);
    let _ = settings_win.set_decorations(true);
    let _ = settings_win.set_resizable(true);
    let _ = settings_win.set_min_size(Some(tauri::Size::Logical(tauri::LogicalSize::new(
        SETTINGS_WINDOW_MIN_WIDTH,
        SETTINGS_WINDOW_MIN_HEIGHT,
    ))));
    let _ = settings_win.set_size(tauri::Size::Logical(tauri::LogicalSize::new(
        SETTINGS_WINDOW_WIDTH,
        SETTINGS_WINDOW_HEIGHT,
    )));
    let _ = settings_win.center();
}

#[cfg(feature = "tauri-shell")]
fn emit_close_dismissed_to_main<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    use tauri::Emitter;
    let _ = app.emit_to(crate::SETTINGS_WINDOW_LABEL, TRAY_EVENT_CLOSE_DISMISSED, ());
}

#[cfg(feature = "tauri-shell")]
fn restore_settings_window_chrome_if_compact<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    settings_win: Option<&tauri::WebviewWindow<R>>,
) -> bool {
    use tauri::Manager;
    let was_compact = app
        .try_state::<TrayRuntimeState>()
        .map(|state| state.set_compact_close_prompt_active(false))
        .unwrap_or(false);
    if was_compact {
        if let Some(window) = settings_win {
            restore_settings_window_chrome(window);
        }
    }
    was_compact
}

#[cfg(feature = "tauri-shell")]
pub(crate) fn focus_settings_window_for_runtime_with_event<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    emit_open_event: bool,
) -> Option<tauri::WebviewWindow<R>> {
    use tauri::{Emitter, Manager};
    let (window, had_prompt, was_compact) = {
        let tray_state = app.try_state::<TrayRuntimeState>();
        let _lock = tray_state.as_ref().map(|s| s.lock_close_prompt());
        let had_prompt = tray_state
            .as_ref()
            .and_then(|state| state.finish_close_prompt())
            .is_some();
        let Some(window) = app.get_webview_window(crate::SETTINGS_WINDOW_LABEL) else {
            let _ = restore_settings_window_chrome_if_compact(app, None);
            return None;
        };
        let was_compact = tray_state
            .as_ref()
            .map(|state| state.set_compact_close_prompt_active(false))
            .unwrap_or(false);
        if was_compact {
            // Hide before expanding from 460x244 to 1080x760 so the standalone close dialog
            // is never visibly stretched across the full Settings viewport.
            let _ = window.hide();
            restore_settings_window_chrome(&window);
        }
        (window, had_prompt, was_compact)
    };

    if had_prompt || was_compact {
        emit_close_dismissed_to_main(app);
        if emit_open_event {
            let _ = app.emit_to(crate::SETTINGS_WINDOW_LABEL, TRAY_EVENT_OPEN_SETTINGS, ());
        }
    }
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_skip_taskbar(false);
    let _ = window.set_focus();
    Some(window)
}

#[cfg(feature = "tauri-shell")]
pub(crate) fn focus_settings_window_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
) -> Option<tauri::WebviewWindow<R>> {
    focus_settings_window_for_runtime_with_event(app, true)
}

#[cfg(feature = "tauri-shell")]
fn focus_settings_window(app: &tauri::AppHandle) -> Option<tauri::WebviewWindow> {
    focus_settings_window_for_runtime(app)
}

/// Dismisses any active compact standalone close prompt cleanly (hiding `"main"`, restoring
/// standard Settings chrome, disarming fallback timers, and notifying `"main"` via
/// [`TRAY_EVENT_CLOSE_DISMISSED`]) without changing `"workspace"` focus.
#[cfg(feature = "tauri-shell")]
pub(crate) fn dismiss_compact_close_prompt_if_active_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
) -> bool {
    use tauri::Manager;
    let dismissed = {
        let tray_state = app.try_state::<TrayRuntimeState>();
        let _lock = tray_state.as_ref().map(|s| s.lock_close_prompt());
        let is_compact = tray_state
            .as_ref()
            .map(|s| s.is_compact_close_prompt_active())
            .unwrap_or(false);
        if !is_compact {
            return false;
        }
        if let Some(settings_win) = app.get_webview_window(crate::SETTINGS_WINDOW_LABEL) {
            let _ = settings_win.hide();
            let _ = restore_settings_window_chrome_if_compact(app, Some(&settings_win));
        } else {
            let _ = restore_settings_window_chrome_if_compact(app, None);
        }
        if let Some(state) = tray_state.as_ref() {
            let _ = state.finish_close_prompt();
        }
        true
    };
    if dismissed {
        emit_close_dismissed_to_main(app);
    }
    dismissed
}

/// Clears compact close-prompt state when `"main"` is being rebuilt after a WebView crash so
/// recovery does not re-show a freshly booted `1080x760` Settings window while `TrayRuntimeState`
/// still marks compact prompt mode active.
#[cfg(feature = "tauri-shell")]
pub(crate) fn clear_compact_close_prompt_for_recovery<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
) -> bool {
    use tauri::Manager;
    let Some(tray_state) = app.try_state::<TrayRuntimeState>() else {
        return false;
    };
    let _lock = tray_state.lock_close_prompt();
    let was_compact = tray_state.set_compact_close_prompt_active(false);
    if was_compact {
        let _ = tray_state.finish_close_prompt();
    }
    was_compact
}

/// Hides the local `"main"` settings window (e.g. on OS titlebar close or Alt+F4), disarms any
/// active close prompt, restores standard Settings chrome when dismissing a compact prompt, and
/// emits [`TRAY_EVENT_CLOSE_DISMISSED`] strictly to `"main"`.
#[cfg(feature = "tauri-shell")]
pub(crate) fn dismiss_settings_window_for_runtime<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    use tauri::Manager;
    let should_notify = {
        let tray_state = app.try_state::<TrayRuntimeState>();
        let _lock = tray_state.as_ref().map(|s| s.lock_close_prompt());
        let was_compact =
            if let Some(settings_win) = app.get_webview_window(crate::SETTINGS_WINDOW_LABEL) {
                let _ = settings_win.hide();
                restore_settings_window_chrome_if_compact(app, Some(&settings_win))
            } else {
                restore_settings_window_chrome_if_compact(app, None)
            };
        let had_prompt = tray_state
            .as_ref()
            .and_then(|state| state.finish_close_prompt())
            .is_some();
        was_compact || had_prompt
    };
    if should_notify {
        emit_close_dismissed_to_main(app);
    }
}

/// Records the frontend acknowledgement for an active close confirmation prompt. When `"main"`
/// was prepared in compact standalone dialog mode (because Settings was previously hidden), this
/// atomically verifies `expected_seq` and reveals/focuses the compact dialog under
/// `close_prompt_lock` ONLY after React has committed the dialog-only DOM, preventing both
/// Settings flashes and concurrent timeout/dismissal TOCTOU races.
#[cfg(feature = "tauri-shell")]
pub(crate) fn ack_close_prompt_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    expected_seq: Option<u64>,
) -> u64 {
    use tauri::Manager;
    let Some(tray_state) = app.try_state::<TrayRuntimeState>() else {
        return 0;
    };
    let _lock = tray_state.lock_close_prompt();
    let (seq, matched) = tray_state.ack_close_prompt_for_seq(expected_seq);
    if matched && tray_state.is_compact_close_prompt_active() && !tray_state.is_quitting() {
        if let Some(settings_win) = app.get_webview_window(crate::SETTINGS_WINDOW_LABEL) {
            let _ = tray_state.set_compact_close_prompt_revealed(true);
            let _ = settings_win.unminimize();
            let _ = settings_win.show();
            // Call `set_skip_taskbar(true)` AFTER `show()` so Windows `ITaskbarList::DeleteTab`
            // removes the taskbar button created by `ShowWindow(SW_SHOW)`.
            let _ = settings_win.set_skip_taskbar(true);
            let _ = settings_win.set_focus();
        }
    }
    seq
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
        let _lock = state.lock_close_prompt();
        if state.is_compact_close_prompt_active() || state.is_prompt_active() {
            if let Some(settings_win) = app.get_webview_window(crate::SETTINGS_WINDOW_LABEL) {
                let _ = settings_win.hide();
            }
            let _ = state.set_compact_close_prompt_active(false);
            let _ = state.finish_close_prompt();
        }
    }
    app.exit(code);
}

/// Hides the `"workspace"` window (when one exists) and records whether it now lives in the tray.
/// Only `get_webview_window`, a non-blocking `hide` and an atomic store: safe while
/// `close_prompt_lock` is held, also from the ack-timeout fallback thread.
#[cfg(feature = "tauri-shell")]
fn hide_workspace_window_to_tray<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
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
    workspace_exists
}

/// Finishes the active close prompt once the workspace went to the tray, and hides `"main"` when
/// it was opened only for the prompt (or no workspace exists), restoring Settings chrome. The
/// caller holds `close_prompt_lock` (taken from `tray_state`). Returns whether `"main"` must be
/// told through [`TRAY_EVENT_CLOSE_DISMISSED`], which the caller emits after releasing the lock.
#[cfg(feature = "tauri-shell")]
fn finish_close_prompt_after_hide_locked<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    tray_state: Option<&TrayRuntimeState>,
    workspace_exists: bool,
) -> bool {
    use tauri::Manager;
    let prompt_settings_was_visible = tray_state.and_then(|state| state.finish_close_prompt());
    let should_hide_settings =
        matches!(prompt_settings_was_visible, Some(false)) || !workspace_exists;
    let mut was_compact = false;
    if should_hide_settings {
        if let Some(settings_win) = app.get_webview_window(crate::SETTINGS_WINDOW_LABEL) {
            let _ = settings_win.hide();
            was_compact = restore_settings_window_chrome_if_compact(app, Some(&settings_win));
        } else {
            was_compact = restore_settings_window_chrome_if_compact(app, None);
        }
    }
    prompt_settings_was_visible.is_some() || was_compact
}

/// Rebuilds the tray menu ("Show Workspace") after a hide to the tray. Never called while
/// `close_prompt_lock` is held: it reads `DesktopStateHandle.inner` and builds menus.
#[cfg(feature = "tauri-shell")]
fn refresh_tray_menu_after_hide<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    use crate::commands::DesktopStateHandle;
    use tauri::Manager;
    let locale = app
        .try_state::<DesktopStateHandle>()
        .and_then(|state| state.inner.lock().ok().map(|guard| guard.locale))
        .unwrap_or_default();
    let _ = refresh_system_tray_menu(app, locale, false);
}

/// Hides the Agent Workspace window to the system tray and updates the tray menu to "Show Workspace".
/// When `hide_settings_if_prompt_only` is `true`, also hides the local `"main"` settings window if
/// it was opened solely for the close confirmation prompt (or when no workspace window exists);
/// the workspace hide and the prompt finish then happen under one `close_prompt_lock` hold.
#[cfg(feature = "tauri-shell")]
pub(crate) fn hide_workspace_to_tray_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    hide_settings_if_prompt_only: bool,
) {
    use tauri::Manager;

    if hide_settings_if_prompt_only {
        let should_notify = {
            let tray_state = app.try_state::<TrayRuntimeState>();
            let _lock = tray_state.as_ref().map(|s| s.lock_close_prompt());
            let workspace_exists = hide_workspace_window_to_tray(app);
            finish_close_prompt_after_hide_locked(app, tray_state.as_deref(), workspace_exists)
        };
        if should_notify {
            emit_close_dismissed_to_main(app);
        }
    } else {
        let _ = hide_workspace_window_to_tray(app);
        // Never leave a standalone compact close dialog floating after workspace is hidden to tray.
        let _ = dismiss_compact_close_prompt_if_active_for_runtime(app);
    }

    refresh_tray_menu_after_hide(app);
}

/// Cancels an active close confirmation prompt, hiding `"main"` again (and restoring standard
/// Settings window chrome) when it was opened solely to present the standalone confirmation
/// dialog, notifying `"main"` via [`TRAY_EVENT_CLOSE_DISMISSED`], and returning focus to the
/// active workspace window. Strictly a no-op when no close prompt is active.
#[cfg(feature = "tauri-shell")]
pub(crate) fn cancel_close_prompt_for_runtime<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    use tauri::Manager;

    let settings_was_visible = {
        let tray_state = app.try_state::<TrayRuntimeState>();
        let _lock = tray_state.as_ref().map(|s| s.lock_close_prompt());
        let Some(settings_was_visible) = tray_state
            .as_ref()
            .and_then(|state| state.finish_close_prompt())
        else {
            return;
        };

        if !settings_was_visible {
            if let Some(settings_win) = app.get_webview_window(crate::SETTINGS_WINDOW_LABEL) {
                let _ = settings_win.hide();
                let _ = restore_settings_window_chrome_if_compact(app, Some(&settings_win));
            } else {
                let _ = restore_settings_window_chrome_if_compact(app, None);
            }
        }
        settings_was_visible
    };

    emit_close_dismissed_to_main(app);

    if !settings_was_visible {
        if let Some(workspace_win) = app.get_webview_window(crate::WORKSPACE_WINDOW_LABEL) {
            let _ = workspace_win.unminimize();
            let _ = workspace_win.show();
            let _ = workspace_win.set_focus();
        }
    }
}

/// Prepares the local `"main"` window for the close confirmation prompt, emits
/// [`TRAY_EVENT_CLOSE_REQUESTED`] to it exclusively via `app.emit_to(SETTINGS_WINDOW_LABEL, ...)`
/// (never broadcasting to the remote workspace webview), and starts the timeout fallback so an
/// unacknowledged close request safely minimizes to tray instead of losing running work.
///
/// When the Settings window was previously hidden (`settings_was_visible == false`), `"main"` is
/// resized into compact borderless standalone dialog chrome *while still hidden* and is shown only
/// once the frontend commits the dialog-only view and calls `ack_close_window_request`. When
/// Settings was already open (`settings_was_visible == true`), the existing Settings window is
/// focused and presents the confirmation dialog as a modal overlay.
#[cfg(feature = "tauri-shell")]
pub(crate) fn request_close_confirmation_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    ack_timeout: std::time::Duration,
) -> u64 {
    use tauri::Manager;

    let is_compact = app
        .try_state::<TrayRuntimeState>()
        .map(|state| state.is_compact_close_prompt_active())
        .unwrap_or(false);
    let settings_was_visible = !is_compact
        && app
            .get_webview_window(crate::SETTINGS_WINDOW_LABEL)
            .and_then(|w| w.is_visible().ok())
            .unwrap_or(false);

    request_close_confirmation_with_visibility_for_runtime(app, settings_was_visible, ack_timeout)
}

#[cfg(feature = "tauri-shell")]
pub(crate) fn request_close_confirmation_with_visibility_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    settings_was_visible: bool,
    ack_timeout: std::time::Duration,
) -> u64 {
    use tauri::{Emitter, Manager};

    let (seq, payload, should_emit) = {
        let tray_state = app.try_state::<TrayRuntimeState>();
        let _lock = tray_state.as_ref().map(|s| s.lock_close_prompt());
        let settings_win = app.get_webview_window(crate::SETTINGS_WINDOW_LABEL);

        let (seq, effective_settings_was_visible) = tray_state
            .as_ref()
            .map(|state| state.begin_close_prompt(settings_was_visible))
            .unwrap_or((1, settings_was_visible));

        let payload = ClosePromptRequestPayload {
            seq,
            settings_was_visible: effective_settings_was_visible,
        };
        let should_emit = if let Some(settings_win) = settings_win {
            if effective_settings_was_visible {
                let _ = settings_win.unminimize();
                let _ = settings_win.show();
                let _ = settings_win.set_skip_taskbar(false);
                let _ = settings_win.set_focus();
            } else {
                let (was_compact, already_revealed) = tray_state
                    .as_ref()
                    .map(|state| {
                        let was = state.set_compact_close_prompt_active(true);
                        let revealed = state.is_compact_close_prompt_revealed();
                        (was, revealed)
                    })
                    .unwrap_or((false, false));
                if !was_compact {
                    configure_compact_close_prompt_window(app, &settings_win);
                } else if already_revealed {
                    let _ = settings_win.unminimize();
                    let _ = settings_win.show();
                    let _ = settings_win.set_skip_taskbar(true);
                    let _ = settings_win.set_focus();
                }
            }
            true
        } else {
            false
        };
        (seq, payload, should_emit)
    };
    if should_emit {
        let _ = app.emit_to(
            crate::SETTINGS_WINDOW_LABEL,
            TRAY_EVENT_CLOSE_REQUESTED,
            payload,
        );
    }

    let app_handle = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(ack_timeout);
        let _ = fallback_minimize_unacknowledged_close_prompt_for_runtime(&app_handle, seq);
    });

    seq
}

/// The ack-timeout fallback of close prompt `seq`: minimizes the workspace to the tray only while
/// that prompt is still active, unsuperseded and unacknowledged. Returns `true` when it acted (finished the prompt and hid what was open; with no `"workspace"` window it only hides `"main"`).
#[cfg(feature = "tauri-shell")]
pub(crate) fn fallback_minimize_unacknowledged_close_prompt_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    seq: u64,
) -> bool {
    fallback_minimize_unacknowledged_close_prompt_with_hook(app, seq, || {})
}

/// [`fallback_minimize_unacknowledged_close_prompt_for_runtime`] with a seam: `before_lock` runs
/// after the unlocked read and before `close_prompt_lock` is taken (production passes a no-op;
/// the MockRuntime shell test injects an ack, a cancel or a newer request there).
///
/// DR-340: the decision and the hide happen under one `close_prompt_lock` hold. The unlocked
/// `should_fallback_minimize(seq)` read only stands down early, because `false` stays `false` for
/// a `seq` (`close_seq` and `close_ack` only grow, `quitting` only turns on, and a finished prompt
/// restarts only under a newer `seq`); `true` can turn `false` at any moment, so it is read again
/// under the lock. An ack that reveals the compact dialog, a cancel, an OS close of Settings or a
/// newer close request landing after the first read therefore wins: the dialog is never revealed
/// and then hidden again, and a workspace the user kept never goes to the tray.
#[cfg(feature = "tauri-shell")]
pub(crate) fn fallback_minimize_unacknowledged_close_prompt_with_hook<R: tauri::Runtime, F>(
    app: &tauri::AppHandle<R>,
    seq: u64,
    before_lock: F,
) -> bool
where
    F: FnOnce(),
{
    use tauri::Manager;
    let Some(tray_state) = app.try_state::<TrayRuntimeState>() else {
        return false;
    };
    if !tray_state.should_fallback_minimize(seq) {
        return false;
    }
    before_lock();
    let should_notify = {
        let _lock = tray_state.lock_close_prompt();
        if !tray_state.should_fallback_minimize(seq) {
            return false;
        }
        let workspace_exists = hide_workspace_window_to_tray(app);
        finish_close_prompt_after_hide_locked(app, Some(&*tray_state), workspace_exists)
    };
    if should_notify {
        emit_close_dismissed_to_main(app);
    }
    refresh_tray_menu_after_hide(app);
    true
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
        let _ = dismiss_compact_close_prompt_if_active_for_runtime(app);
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
            // `focus_settings_window_for_runtime_with_event(app, false)` restores Settings chrome
            // and emits `TRAY_EVENT_CLOSE_DISMISSED` if a compact prompt was active, avoiding a
            // duplicate `TRAY_EVENT_OPEN_SETTINGS` emit before `event_name` is delivered below.
            if focus_settings_window_for_runtime_with_event(app, false).is_some() {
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

        // Compact standalone close-prompt chrome state toggles atomically and defaults to false.
        assert!(!state.is_compact_close_prompt_active());
        assert!(!state.is_compact_close_prompt_revealed());
        assert!(!state.set_compact_close_prompt_active(true));
        assert!(state.is_compact_close_prompt_active());
        assert!(!state.set_compact_close_prompt_revealed(true));
        assert!(state.is_compact_close_prompt_revealed());
        assert!(state.set_compact_close_prompt_active(false));
        assert!(!state.is_compact_close_prompt_active());
        assert!(!state.is_compact_close_prompt_revealed());

        // Sequenced ack rejects stale sequences and inactive prompts.
        let fresh = TrayRuntimeState::default();
        assert_eq!(fresh.ack_close_prompt_for_seq(Some(1)), (0, false));
        let (s1, _) = fresh.begin_close_prompt(false);
        let (s2, _) = fresh.begin_close_prompt(false);
        assert_eq!((s1, s2), (1, 2));
        assert_eq!(fresh.ack_close_prompt_for_seq(Some(1)), (0, false));
        assert_eq!(fresh.ack_close_prompt_for_seq(Some(2)), (2, true));
        assert_eq!(fresh.finish_close_prompt(), Some(false));
        assert_eq!(fresh.ack_close_prompt_for_seq(Some(2)), (2, false));
    }
}
