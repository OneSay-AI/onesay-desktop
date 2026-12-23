// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
pub mod app_updater;
pub mod approval_gate;
pub mod commands;
pub mod computer_use_helper;
pub mod computer_use_host;
// The vendored upstream Computer Use protocol version (`crate::computer_use_protocol`: the vendored host file names it, and the
// host relay checks the helper's frames against it). Unused items of the vendored files are upstream's, so dead code is allowed
// on these two mounts only.
#[allow(dead_code)]
#[rustfmt::skip]
#[path = "../upstream/computer_use_protocol.rs"]
mod computer_use_protocol;
// The vendored upstream host side of the Computer Use helper (spawn from the resource directory, readiness, kill-on-close Job
// Object, stop), with the registered helper-name rewrites; OneSay's `computer_use_host` calls it. Windows only for now: its macOS
// release path calls the upstream helper-bundle installer (`computer_use_helper::installed_bundle`), which is vendored with the
// macOS work.
#[cfg(all(feature = "tauri-shell", windows))]
#[allow(dead_code)]
#[rustfmt::skip]
#[path = "../upstream/computer_use_runtime.rs"]
mod computer_use_runtime;
pub mod computer_use_server;
pub mod deep_link_auth;
pub mod desktop_prefs;
pub mod device_pairing;
pub mod diagnostics;
pub mod endpoint_guard;
pub mod local_channel_bridge;
pub mod notification_delivery;
pub mod notifications;
pub mod offline_engine;
pub(crate) mod ssrf_reserved_hosts_gen;
pub mod third_party_notices;
pub mod tray;
pub mod updater_manifest;
pub mod webview_policy;
pub mod webview_recovery;

use crate::commands::{DesktopCommandError, DesktopRuntimeState};
use crate::desktop_prefs::CloseWindowAction;
use crate::endpoint_guard::{
    contains_forbidden_token_plan_key, is_forbidden_legacy_domain, is_local_or_loopback_host,
    normalize_fqdn_host, EndpointKind,
};
use crate::local_channel_bridge::HostPlatform;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

/// Authoritative application bundle identifier for OneSay Desktop.
pub const APP_BUNDLE_ID: &str = "com.onesay.agent.desktop";

/// Authoritative product display name for OneSay Desktop.
pub const PRODUCT_NAME: &str = "OneSay Desktop";

/// Compile-time package version reported by the companion shell.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns the standard Agent Workspace WebView `User-Agent` string for `platform`, preserving
/// the modern platform WebView engine prefix while appending `OneSayDesktop/<CARGO_PKG_VERSION>`.
pub fn desktop_webview_user_agent(platform: HostPlatform) -> String {
    crate::webview_policy::build_desktop_webview_user_agent(platform, APP_VERSION)
}

/// Compile-time environment variable processed by `build.rs` to inject a per-environment
/// multi-region discovery JSON file into `OUT_DIR/embedded_regions.json`.
pub const EMBED_REGIONS_BUILD_ENV: &str = "ONESAY_DESKTOP_EMBED_REGIONS_PATH";

/// Window label for the hidden-by-default local Desktop Settings window (the sole window
/// holding least-privilege Tauri IPC capabilities in `capabilities/default.json`).
pub const SETTINGS_WINDOW_LABEL: &str = "main";

/// Window label for the native top-level OneSay Agent Workspace Webview opened via
/// `tauri::WebviewUrl::External(url)` (bypassing `frame-ancestors 'none'` iframe restrictions).
pub const WORKSPACE_WINDOW_LABEL: &str = "workspace";

/// Action taken when a OneSay Desktop window receives a user close request (`CloseRequested`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowCloseAction {
    /// Exit the entire desktop application cleanly with zero hidden background windows left behind.
    ExitApp,
    /// Prevent window destruction and hide the Agent Workspace window to the system tray so tray
    /// clicks or second-instance launches restore it cleanly without losing session state.
    MinimizeToTray,
    /// Prevent window destruction and trigger the local close confirmation prompt in `"main"`
    /// (with a fallback to minimize-to-tray if the local window does not acknowledge).
    PromptCloseConfirmation,
    /// Prevent window destruction and hide the Desktop Settings window so it can be reopened
    /// from the system tray without terminating the active Agent Workspace session.
    HideSettingsWindow,
    /// Allow the closing window to close normally while another visible window remains open.
    AllowClose,
}

/// Deterministic close policy combining the user's persisted [`CloseWindowAction`] (`ask`,
/// `minimize_to_tray`, `quit`), the explicit tray/app `is_quitting` override, and single-window
/// workspace / hidden-settings lifecycle rules:
/// - Any unknown/child window label (`workspace-created-N`, auxiliary dialogs) closes normally.
/// - When `is_quitting` is `true`, closing `"workspace"` or `"main"` always exits the app
///   regardless of `close_action`.
/// - Closing `"workspace"` honors `close_action`:
///   - `MinimizeToTray` -> hides `"workspace"` to system tray.
///   - `Ask` -> prompts in local `"main"` window with "Remember my choice".
///   - `Quit` -> exits the app when `"main"` settings is hidden, or allows close when `"main"`
///     settings is visible.
/// - Closing `"main"` hides it while `"workspace"` exists; when `"workspace"` does not exist,
///   honors `close_action` (`MinimizeToTray` -> hide to tray, `Ask` -> prompt, `Quit` -> exit).
pub fn decide_window_close_action(
    closing_label: &str,
    workspace_exists: bool,
    settings_visible: bool,
    close_action: CloseWindowAction,
    is_quitting: bool,
) -> WindowCloseAction {
    if closing_label != WORKSPACE_WINDOW_LABEL && closing_label != SETTINGS_WINDOW_LABEL {
        return WindowCloseAction::AllowClose;
    }
    if is_quitting {
        return WindowCloseAction::ExitApp;
    }

    if closing_label == WORKSPACE_WINDOW_LABEL {
        match close_action {
            CloseWindowAction::MinimizeToTray => WindowCloseAction::MinimizeToTray,
            CloseWindowAction::Ask => WindowCloseAction::PromptCloseConfirmation,
            CloseWindowAction::Quit => {
                if settings_visible {
                    WindowCloseAction::AllowClose
                } else {
                    WindowCloseAction::ExitApp
                }
            }
        }
    } else if workspace_exists {
        WindowCloseAction::HideSettingsWindow
    } else {
        match close_action {
            CloseWindowAction::MinimizeToTray => WindowCloseAction::HideSettingsWindow,
            CloseWindowAction::Ask => WindowCloseAction::PromptCloseConfirmation,
            CloseWindowAction::Quit => WindowCloseAction::ExitApp,
        }
    }
}

/// Action taken when a second desktop instance (or macOS Dock reopen) signals the running
/// primary instance to restore focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingleInstanceFocusAction {
    /// Unminimize, show, and focus the existing native Agent Workspace window, refreshing the
    /// system tray menu to reflect workspace visibility.
    FocusWorkspaceWindow,
    /// Unminimize, show, and focus the visible Desktop Settings window while no workspace window
    /// currently exists.
    FocusSettingsWindow,
    /// Re-open (or focus) the validated Agent Workspace window off the Win32 main STA thread,
    /// falling back to the Desktop Settings window if resolution or opening fails.
    OpenOrFocusWorkspaceWindow,
}

/// Deterministic focus policy when a second OneSay Desktop launch delegates to the already-running
/// primary instance:
/// - If `"workspace"` exists (visible, minimized, or hidden to tray), focus `"workspace"`.
/// - Else if `"main"` settings is visible, focus `"main"`.
/// - Else re-open `"workspace"` through the validated startup target (with settings fallback).
pub fn decide_single_instance_action(
    workspace_exists: bool,
    settings_visible: bool,
) -> SingleInstanceFocusAction {
    if workspace_exists {
        SingleInstanceFocusAction::FocusWorkspaceWindow
    } else if settings_visible {
        SingleInstanceFocusAction::FocusSettingsWindow
    } else {
        SingleInstanceFocusAction::OpenOrFocusWorkspaceWindow
    }
}

const EMBEDDED_REGIONS_TEMPLATE: &str =
    include_str!(concat!(env!("OUT_DIR"), "/embedded_regions.json"));

/// Optional runtime environment variable pointing to a per-environment multi-region discovery
/// JSON file. Takes highest precedence over the build-time embedded regions catalog.
pub const REGIONS_CONFIG_PATH_ENV: &str = "ONESAY_DESKTOP_REGIONS_CONFIG";

/// Summary of one startup-validated regional profile exposed to the desktop companion shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionSummary {
    pub region_id: String,
    pub display_name: String,
    pub workspace_url: String,
    pub livekit_ws_url: String,
    pub updater_manifest_url: String,
}

/// Verified target returned when launching or navigating the native Agent Workspace Webview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceWindowTarget {
    pub window_label: String,
    pub region_id: String,
    pub display_name: String,
    pub workspace_url: String,
}

/// Top-level navigation guard for the native Agent Workspace Webview (`WebviewWindowBuilder::on_navigation`).
/// Enforces `https://`, forbids embedded userinfo, IP literals (blocking loopback, cloud metadata
/// `169.254.169.254` / `100.100.100.200`, and RFC1918 addresses), local/internal/arpa/single-label
/// hosts, legacy `.io` domains, and restricted token-plan keys keys (raw or percent-encoded), while remaining
/// compatible with legitimate public HTTPS OAuth redirects (Zitadel, Google, GitHub, etc.).
pub fn is_allowed_workspace_navigation_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || contains_forbidden_token_plan_key(trimmed) {
        return false;
    }
    let parsed = match Url::parse(trimmed) {
        Ok(url) => url,
        Err(_) => return false,
    };
    if parsed.scheme() != "https" {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let raw_domain = match parsed.host() {
        Some(Host::Domain(domain)) => domain,
        _ => return false,
    };
    let host = match normalize_fqdn_host(raw_domain) {
        Some(h) => h,
        None => return false,
    };
    if is_local_or_loopback_host(&host) {
        return false;
    }
    if is_forbidden_legacy_domain(&host) {
        return false;
    }
    true
}

fn load_regions_config_json() -> String {
    if let Ok(path) = std::env::var(REGIONS_CONFIG_PATH_ENV) {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return std::fs::read_to_string(trimmed).unwrap_or_else(|err| {
                panic!("failed to read {REGIONS_CONFIG_PATH_ENV} ('{trimmed}'): {err}")
            });
        }
    }
    EMBEDDED_REGIONS_TEMPLATE.to_string()
}

fn resolve_default_workspace_roots_with_env<F>(
    get_env: F,
    app_local_data_dir: Option<&std::path::Path>,
) -> Vec<String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(custom) = get_env("ONESAY_DESKTOP_WORKSPACE_ROOT") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return vec![trimmed.to_string()];
        }
    }
    #[cfg(target_os = "windows")]
    if let Some(profile) = get_env("USERPROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            return vec![format!("{trimmed}/OneSayWorkspace")];
        }
    }
    #[cfg(not(target_os = "windows"))]
    if let Some(home) = get_env("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return vec![format!("{trimmed}/OneSayWorkspace")];
        }
    }
    if let Some(local_data_dir) = app_local_data_dir {
        if !local_data_dir.as_os_str().is_empty() {
            return vec![local_data_dir
                .join("OneSayWorkspace")
                .to_string_lossy()
                .into_owned()];
        }
    }
    // Fail closed: never fall back to world-writable shared directories.
    Vec::new()
}

fn default_workspace_roots_with_app_data_dir(
    app_local_data_dir: Option<&std::path::Path>,
) -> Vec<String> {
    resolve_default_workspace_roots_with_env(|key| std::env::var(key).ok(), app_local_data_dir)
}

#[cfg(not(feature = "tauri-shell"))]
fn bootstrap_runtime_state() -> DesktopRuntimeState {
    bootstrap_runtime_state_with_app_data_dir(None)
        .expect("startup endpoint guard, workspace roots, OS RNG, and multi-region profile validation must pass")
}

fn bootstrap_runtime_state_with_app_data_dir(
    app_local_data_dir: Option<&std::path::Path>,
) -> Result<DesktopRuntimeState, DesktopCommandError> {
    let regions_json = load_regions_config_json();
    DesktopRuntimeState::from_regions_config_json_with_env(
        &regions_json,
        default_workspace_roots_with_app_data_dir(app_local_data_dir),
        HostPlatform::current(),
        |key| std::env::var(key).ok(),
    )
}

/// Lists every startup-validated regional profile in deterministic key order.
pub fn list_validated_regions(state: &DesktopRuntimeState) -> Vec<RegionSummary> {
    state
        .validated_regions
        .values()
        .map(|profile| RegionSummary {
            region_id: profile.region_id.clone(),
            display_name: profile.display_name.clone(),
            workspace_url: profile.workspace.normalized_url.clone(),
            livekit_ws_url: profile.livekit_signal.normalized_url.clone(),
            updater_manifest_url: profile.updater_manifest.normalized_url.clone(),
        })
        .collect()
}

/// Selects the requested region (when provided) and re-validates its workspace HTTPS endpoint
/// through `EndpointGuardPolicy` before opening a native external Webview window.
pub fn resolve_workspace_window_target(
    state: &mut DesktopRuntimeState,
    region_id: Option<&str>,
) -> Result<WorkspaceWindowTarget, DesktopCommandError> {
    let profile = match region_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => state.select_region(id)?.clone(),
        None => state.active_region().clone(),
    };
    let verified = state
        .endpoint_guard
        .validate_url(EndpointKind::Workspace, &profile.workspace.normalized_url)?;
    Ok(WorkspaceWindowTarget {
        window_label: WORKSPACE_WINDOW_LABEL.to_string(),
        region_id: profile.region_id,
        display_name: profile.display_name,
        workspace_url: verified.normalized_url,
    })
}

/// Resolves and re-validates the startup Agent Workspace target for the active/default region
/// through `EndpointGuardPolicy`.
pub fn resolve_startup_workspace_target(
    state: &mut DesktopRuntimeState,
) -> Result<WorkspaceWindowTarget, DesktopCommandError> {
    resolve_workspace_window_target(state, None)
}

/// Opens (or focuses, navigating when `force_navigate` or origin changed) the native top-level
/// Agent Workspace Webview window via `tauri::WebviewUrl::External(url)` with an active
/// `.on_navigation` guard. Must run off the Win32 main UI / WebView2 STA thread (via
/// `tauri::async_runtime::spawn_blocking`) so Windows WebView2 `CreateCoreWebView2Controller` +
/// `wait_with_pump` never deadlocks (`wry#583`). Falls back to focusing the existing window on
/// concurrent double-click creation races.
#[cfg(feature = "tauri-shell")]
pub(crate) fn open_or_focus_workspace_window_blocking(
    app: tauri::AppHandle,
    window_label: String,
    window_title: String,
    parsed_url: url::Url,
    force_navigate: bool,
) -> Result<(), String> {
    open_or_focus_workspace_window_blocking_for_runtime(
        app,
        window_label,
        window_title,
        parsed_url,
        force_navigate,
    )
}

#[cfg(feature = "tauri-shell")]
pub(crate) fn open_or_focus_workspace_window_blocking_for_runtime<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    window_label: String,
    window_title: String,
    parsed_url: url::Url,
    force_navigate: bool,
) -> Result<(), String> {
    use tauri::Manager;
    if !is_allowed_workspace_navigation_url(parsed_url.as_str()) {
        return Err("workspace URL rejected by top-level navigation guard".to_string());
    }

    let focus_existing =
        |existing: tauri::WebviewWindow<R>, parsed_url: url::Url| -> Result<(), String> {
            let _ = crate::tray::dismiss_compact_close_prompt_if_active_for_runtime(&app);
            let _ = existing.set_title(&window_title);
            let should_navigate = force_navigate
                || match existing.url() {
                    Ok(current) => current.origin() != parsed_url.origin(),
                    Err(_) => true,
                };
            if should_navigate {
                existing
                    .navigate(parsed_url)
                    .map_err(|err| format!("failed to navigate workspace window: {err}"))?;
            }
            let _ = existing.unminimize();
            let _ = existing.show();
            let _ = existing.set_focus();
            if let Some(state) = app.try_state::<crate::tray::TrayRuntimeState>() {
                state.set_workspace_hidden_to_tray(false);
            }
            Ok(())
        };

    if let Some(existing) = app.get_webview_window(&window_label) {
        return focus_existing(existing, parsed_url);
    }

    match build_guarded_workspace_window(&app, &window_label, &window_title, parsed_url.clone()) {
        Ok(window) => {
            let _ = crate::tray::dismiss_compact_close_prompt_if_active_for_runtime(&app);
            if let Err(err) = crate::webview_recovery::install_for_runtime(&window) {
                log::warn!("[webview] recovery hook could not attach to '{window_label}': {err}");
            }
            if let Some(state) = app.try_state::<crate::tray::TrayRuntimeState>() {
                state.set_workspace_hidden_to_tray(false);
            }
            Ok(())
        }
        Err(err) => {
            if let Some(existing) = app.get_webview_window(&window_label) {
                return focus_existing(existing, parsed_url);
            }
            Err(format!("failed to open workspace window: {err}"))
        }
    }
}

/// Snapshot of the catalog-derived webview policy (OneSay origins, workspace origins, host
/// platform) for one window's handlers.
#[cfg(feature = "tauri-shell")]
fn workspace_webview_policy<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
) -> Result<std::sync::Arc<crate::webview_policy::WorkspaceWebviewPolicy>, String> {
    use tauri::Manager;
    let state = app.state::<crate::commands::DesktopStateHandle>();
    let guard = state
        .inner
        .lock()
        .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
    Ok(std::sync::Arc::new(
        crate::webview_policy::WorkspaceWebviewPolicy::from_state(&guard),
    ))
}

/// Builds the native top-level Agent Workspace window (`WebviewUrl::External`) with every
/// workspace guard installed (`guard_workspace_webview`), explicit initial visibility, and the
/// `OneSayDesktop/<CARGO_PKG_VERSION>` WebView User-Agent identifier applied via stock
/// `WebviewWindowBuilder::user_agent`.
#[cfg(feature = "tauri-shell")]
pub(crate) fn build_guarded_workspace_window_with_visibility<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    window_label: &str,
    window_title: &str,
    url: url::Url,
    visible: bool,
) -> Result<tauri::WebviewWindow<R>, String> {
    let policy = workspace_webview_policy(app)?;
    let initial_url = url.as_str().to_string();
    let user_agent = desktop_webview_user_agent(policy.host_platform());
    let builder =
        tauri::WebviewWindowBuilder::new(app, window_label, tauri::WebviewUrl::External(url))
            .title(window_title)
            .user_agent(&user_agent)
            .visible(visible)
            .inner_size(1360.0, 860.0)
            .min_inner_size(960.0, 640.0)
            .resizable(true)
            .center()
            .background_color(tauri::window::Color(11, 16, 32, 255));
    guard_workspace_webview(
        builder,
        app.clone(),
        policy,
        crate::webview_policy::WorkspaceWebviewKind::Workspace,
        Some(&initial_url),
    )
    .build()
    .map_err(|err| err.to_string())
}

#[cfg(feature = "tauri-shell")]
pub(crate) fn build_guarded_workspace_window<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    window_label: &str,
    window_title: &str,
    url: url::Url,
) -> Result<tauri::WebviewWindow<R>, String> {
    build_guarded_workspace_window_with_visibility(app, window_label, window_title, url, true)
}

/// The stock opener plugin with its JS link interceptor off
/// (`tauri_plugin_opener::Builder::open_js_links_on_click(false)`, a stock option). The default
/// interceptor is a plugin init script that Tauri injects into every webview, the remote
/// workspace included: it cancels each `target="_blank"` click and calls
/// `plugin:opener|open_url`, which the ACL refuses for the remote workspace, so the native
/// new-window request (and `on_new_window`) never runs. With it off, `_blank` links and
/// `window.open` both reach `on_new_window`, and the shell opens system-browser URLs from Rust.
#[cfg(feature = "tauri-shell")]
pub(crate) fn workspace_opener_plugin<R: tauri::Runtime>() -> impl tauri::plugin::Plugin<R> {
    tauri_plugin_opener::Builder::new()
        .open_js_links_on_click(false)
        .build()
}

/// Hands a public `https://` URL to the system browser through the stock opener plugin
/// (Rust side only; no webview has the opener's IPC).
#[cfg(feature = "tauri-shell")]
fn open_in_system_browser<R: tauri::Runtime>(app: &tauri::AppHandle<R>, url: &url::Url) {
    use tauri_plugin_opener::OpenerExt;
    let _ = app.opener().open_url(url.as_str(), None::<&str>);
}

/// Locks a webview's main-frame state. A poisoned lock is recovered: the state is plain data that
/// stays consistent between calls.
#[cfg(feature = "tauri-shell")]
fn lock_main_frame(
    state: &std::sync::Mutex<crate::webview_policy::MainFrameState>,
) -> std::sync::MutexGuard<'_, crate::webview_policy::MainFrameState> {
    match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Takes a main frame off a document the main-frame rule refused: back to its last allowed page,
/// or the window closes when it never showed one. Run from the async runtime, so the webview is
/// not driven from inside the engine's own commit callback. Never opens the system browser.
#[cfg(feature = "tauri-shell")]
fn leave_refused_main_frame<R: tauri::Runtime>(
    window: tauri::WebviewWindow<R>,
    return_to: Option<String>,
) {
    tauri::async_runtime::spawn(async move {
        match return_to.and_then(|raw| url::Url::parse(&raw).ok()) {
            Some(url) => {
                let _ = window.navigate(url);
            }
            None => {
                let _ = window.close();
            }
        }
    });
}

/// Applies the pure download policy to a stock Tauri `DownloadEvent`, rewriting the destination to
/// a sanitized, non-overwriting path inside the OS Downloads directory (`app.path().download_dir()`)
/// or returning `false` to cancel disallowed or unsafe downloads. Never opens external apps.
#[cfg(feature = "tauri-shell")]
pub(crate) fn apply_workspace_download_event(
    policy: &crate::webview_policy::WorkspaceWebviewPolicy,
    window_kind: crate::webview_policy::WorkspaceWebviewKind,
    page_url: Option<&str>,
    main_frame: &crate::webview_policy::MainFrameState,
    download_dir: Option<&std::path::Path>,
    event: tauri::webview::DownloadEvent<'_>,
) -> bool {
    match event {
        tauri::webview::DownloadEvent::Requested { url, destination } => {
            let Some(dir) = download_dir else {
                return false;
            };
            match policy.prepare_download_destination(
                window_kind,
                url.as_str(),
                page_url,
                main_frame,
                destination.as_path(),
                dir,
            ) {
                Ok(target_path) => {
                    *destination = target_path;
                    true
                }
                Err(_) => false,
            }
        }
        tauri::webview::DownloadEvent::Finished { .. } => true,
        _ => false,
    }
}

/// Installs the guards every workspace webview (and every window it opens) carries:
/// - `on_navigation`: the public-https navigation guard (`is_allowed_workspace_navigation_url`,
///   plus a child window's initial `about:blank`), allow or cancel only. It never opens the
///   system browser: on macOS and Linux wry also asks it about subframe loads, without frame
///   information, so a hand-off would open iframe URLs externally without a user click. There it
///   also lets the inert subframe documents (`about:blank`, `about:srcdoc`, `blob:`, `data:`)
///   load while the committed main frame is on a workspace origin;
/// - `on_new_window`: `window.open` / `target="_blank"` routing (catalog OneSay origins open as
///   guarded windows, other `https://` URLs go to the system browser through the stock opener
///   plugin, everything else is denied); the only place that opens the system browser;
/// - `on_page_load`: the stock main-frame-only hook. It records the committed main-frame URL for
///   the navigation guard and judges the main frame with the main-frame rule; a refused main
///   frame returns to its last allowed page (`leave_refused_main_frame`). For the `Workspace`
///   window, `last_allowed_url` is seeded from the builder's initial catalog URL so even an early
///   commit before window registration cannot leave the window with no return target;
/// - `on_permission_request`: denied outside the catalog's workspace origins on every platform;
///   for a workspace origin, microphone only on Linux and the platform's own prompt on Windows
///   and macOS;
/// - `on_download`: stock Tauri 2 download handler confining allowed downloads (`https://` per the
///   navigation guard, or same-origin `blob:` / `data:` on a catalog workspace origin) to the OS
///   Downloads directory (`app.path().download_dir()`) with strict filename sanitization,
///   path-traversal rejection, and non-overwriting suffix deduplication.
///
/// No window built here receives Tauri IPC: capabilities stay scoped to the local `main` window.
#[cfg(feature = "tauri-shell")]
pub(crate) fn guard_workspace_webview<'a, R: tauri::Runtime, M: tauri::Manager<R>>(
    builder: tauri::WebviewWindowBuilder<'a, R, M>,
    app: tauri::AppHandle<R>,
    policy: std::sync::Arc<crate::webview_policy::WorkspaceWebviewPolicy>,
    window_kind: crate::webview_policy::WorkspaceWebviewKind,
    initial_url: Option<&str>,
) -> tauri::WebviewWindowBuilder<'a, R, M> {
    let permission_policy = policy.clone();
    let navigation_policy = policy.clone();
    let page_load_policy = policy.clone();
    let download_policy = policy.clone();
    let main_frame = std::sync::Arc::new(std::sync::Mutex::new(
        policy.initial_main_frame_state(window_kind, initial_url),
    ));
    let navigation_main_frame = main_frame.clone();
    let download_main_frame = main_frame.clone();
    let download_app = app.clone();
    builder
        .on_navigation(move |url| {
            use crate::webview_policy::NavigationDecision;
            let main_frame = lock_main_frame(&navigation_main_frame);
            match navigation_policy.decide_navigation(window_kind, url.as_str(), &main_frame) {
                NavigationDecision::Allow => true,
                NavigationDecision::Deny => false,
            }
        })
        .on_new_window(workspace_new_window_handler(app, policy))
        .on_page_load(move |window, payload| {
            use crate::webview_policy::MainFrameCommitDecision;
            use tauri::webview::PageLoadEvent;
            if !matches!(payload.event(), PageLoadEvent::Started) {
                return;
            }
            let decision = page_load_policy.record_main_frame_commit(
                window_kind,
                payload.url().as_str(),
                &mut lock_main_frame(&main_frame),
            );
            if let MainFrameCommitDecision::Leave { return_to } = decision {
                leave_refused_main_frame(window, return_to);
            }
        })
        .on_permission_request(move |webview, kind| {
            use crate::webview_policy::{PermissionDecision, WebviewPermission};
            use tauri::webview::{PermissionKind, PermissionResponse};
            let permission = if matches!(kind, PermissionKind::Microphone) {
                WebviewPermission::Microphone
            } else {
                WebviewPermission::Other
            };
            let page_url = webview.url().ok();
            match permission_policy
                .decide_permission(permission, page_url.as_ref().map(url::Url::as_str))
            {
                PermissionDecision::Allow => PermissionResponse::Allow,
                PermissionDecision::Deny => PermissionResponse::Deny,
                PermissionDecision::PlatformDefault => PermissionResponse::Default,
            }
        })
        .on_download(move |webview, event| {
            use tauri::Manager;
            if matches!(event, tauri::webview::DownloadEvent::Finished { .. }) {
                return true;
            }
            let page_url = webview.url().ok();
            let download_dir = download_app.path().download_dir().ok();
            let main_frame = lock_main_frame(&download_main_frame);
            apply_workspace_download_event(
                &download_policy,
                window_kind,
                page_url.as_ref().map(url::Url::as_str),
                &main_frame,
                download_dir.as_deref(),
                event,
            )
        })
}

/// New-window handler shared by the workspace window and the guarded windows it opens.
#[cfg(feature = "tauri-shell")]
fn workspace_new_window_handler<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    policy: std::sync::Arc<crate::webview_policy::WorkspaceWebviewPolicy>,
) -> Box<
    dyn Fn(url::Url, tauri::webview::NewWindowFeatures) -> tauri::webview::NewWindowResponse<R>
        + Send,
> {
    use crate::webview_policy::NewWindowDecision;
    use tauri::webview::NewWindowResponse;
    Box::new(
        move |url, features| match policy.decide_new_window(url.as_str()) {
            NewWindowDecision::OpenGuardedWindow => {
                match open_guarded_child_window(&app, &policy, features) {
                    Ok(window) => NewWindowResponse::Create { window },
                    Err(_) => NewWindowResponse::Deny,
                }
            }
            NewWindowDecision::OpenInSystemBrowser => {
                open_in_system_browser(&app, &url);
                NewWindowResponse::Deny
            }
            NewWindowDecision::Deny => NewWindowResponse::Deny,
        },
    )
}

/// Label for the next window opened from the workspace, following stock Tauri's
/// `OnNewWindow::AllowTauriWindow` scheme (`{label}-created-{n}`).
#[cfg(feature = "tauri-shell")]
pub(crate) fn next_child_window_label<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> String {
    use tauri::Manager;
    (0usize..)
        .map(|n| format!("{WORKSPACE_WINDOW_LABEL}-created-{n}"))
        .find(|label| app.get_webview_window(label).is_none())
        .expect("an unused child window label always exists")
}

/// Opens a guarded in-app window for a OneSay origin, the way stock Tauri does for
/// `OnNewWindow::AllowTauriWindow`: an `about:blank` window sharing the opener's webview
/// environment (`window_features`) that the webview then navigates to the requested URL.
#[cfg(feature = "tauri-shell")]
fn open_guarded_child_window<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    policy: &std::sync::Arc<crate::webview_policy::WorkspaceWebviewPolicy>,
    features: tauri::webview::NewWindowFeatures,
) -> tauri::Result<tauri::WebviewWindow<R>> {
    let blank: url::Url = "about:blank".parse().expect("about:blank is a valid URL");
    let user_agent = desktop_webview_user_agent(policy.host_platform());
    let builder = tauri::WebviewWindowBuilder::new(
        app,
        next_child_window_label(app),
        tauri::WebviewUrl::External(blank),
    )
    .window_features(features)
    .title(PRODUCT_NAME)
    .user_agent(&user_agent)
    .background_color(tauri::window::Color(11, 16, 32, 255))
    .on_document_title_changed(|window, title| {
        let _ = window.set_title(&title);
    });
    guard_workspace_webview(
        builder,
        app.clone(),
        policy.clone(),
        crate::webview_policy::WorkspaceWebviewKind::Child,
        None,
    )
    .build()
}

#[cfg(feature = "tauri-shell")]
fn show_settings_window_fallback<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    fallback_locale: crate::tray::DesktopLocale,
) {
    use tauri::Manager;
    let _ = crate::tray::focus_settings_window_for_runtime(app);
    let locale = app
        .try_state::<crate::commands::DesktopStateHandle>()
        .and_then(|state| state.inner.lock().ok().map(|guard| guard.locale))
        .unwrap_or(fallback_locale);
    let _ = crate::tray::refresh_system_tray_menu(app, locale, false);
}

#[cfg(feature = "tauri-shell")]
fn reopen_workspace_or_fallback<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    fallback_locale: crate::tray::DesktopLocale,
) {
    use tauri::Manager;

    let startup_target = app
        .try_state::<crate::commands::DesktopStateHandle>()
        .and_then(|state_handle| {
            state_handle
                .inner
                .lock()
                .ok()
                .and_then(|mut guard| resolve_startup_workspace_target(&mut guard).ok())
        });

    let Some((window_label, parsed_url)) = startup_target.and_then(|target| {
        let parsed_url = Url::parse(&target.workspace_url).ok()?;
        if !is_allowed_workspace_navigation_url(parsed_url.as_str()) {
            return None;
        }
        Some((target.window_label, parsed_url))
    }) else {
        show_settings_window_fallback(app, fallback_locale);
        return;
    };

    let app_handle = app.clone();
    let window_title = PRODUCT_NAME.to_string();
    // Dispatch off the Win32 main UI / WM_COPYDATA thread so WebView2 creation never deadlocks
    // the STA message pump (wry#583) and the forwarding instance exits without waiting.
    tauri::async_runtime::spawn_blocking(move || {
        let open_result = open_or_focus_workspace_window_blocking_for_runtime(
            app_handle.clone(),
            window_label,
            window_title,
            parsed_url,
            false,
        );
        match open_result {
            Ok(()) => {
                let locale = app_handle
                    .try_state::<crate::commands::DesktopStateHandle>()
                    .and_then(|state| state.inner.lock().ok().map(|guard| guard.locale))
                    .unwrap_or(fallback_locale);
                let _ = crate::tray::refresh_system_tray_menu(&app_handle, locale, true);
            }
            Err(_) => {
                show_settings_window_fallback(&app_handle, fallback_locale);
            }
        }
    });
}

/// Restores focus on the already-running primary desktop instance when a second process is
/// launched (via stock `tauri-plugin-single-instance`) or when macOS emits `RunEvent::Reopen`.
#[cfg(feature = "tauri-shell")]
pub(crate) fn handle_second_instance_launch<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
) -> SingleInstanceFocusAction {
    use tauri::Manager;

    let workspace_exists = app.get_webview_window(WORKSPACE_WINDOW_LABEL).is_some();
    let compact_prompt_active = app
        .try_state::<crate::tray::TrayRuntimeState>()
        .map(|state| state.is_compact_close_prompt_active())
        .unwrap_or(false);
    let settings_visible = !compact_prompt_active
        && app
            .get_webview_window(SETTINGS_WINDOW_LABEL)
            .and_then(|w| w.is_visible().ok())
            .unwrap_or(false);
    let current_locale = app
        .try_state::<crate::commands::DesktopStateHandle>()
        .and_then(|state| state.inner.lock().ok().map(|guard| guard.locale))
        .unwrap_or_default();

    let action = decide_single_instance_action(workspace_exists, settings_visible);
    match action {
        SingleInstanceFocusAction::FocusWorkspaceWindow => {
            if let Some(workspace_win) = app.get_webview_window(WORKSPACE_WINDOW_LABEL) {
                let _ = crate::tray::dismiss_compact_close_prompt_if_active_for_runtime(app);
                let _ = workspace_win.unminimize();
                let _ = workspace_win.show();
                let _ = workspace_win.set_focus();
                if let Some(state) = app.try_state::<crate::tray::TrayRuntimeState>() {
                    state.set_workspace_hidden_to_tray(false);
                }
                let _ = crate::tray::refresh_system_tray_menu(app, current_locale, true);
            } else {
                reopen_workspace_or_fallback(app, current_locale);
            }
        }
        SingleInstanceFocusAction::FocusSettingsWindow => {
            if crate::tray::focus_settings_window_for_runtime(app).is_some() {
                let _ = crate::tray::refresh_system_tray_menu(app, current_locale, false);
            } else {
                reopen_workspace_or_fallback(app, current_locale);
            }
        }
        SingleInstanceFocusAction::OpenOrFocusWorkspaceWindow => {
            reopen_workspace_or_fallback(app, current_locale);
        }
    }
    action
}

/// Outcome of dispatching a validated `onesay://auth/callback` deep link to the Agent Workspace.
#[cfg(feature = "tauri-shell")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeepLinkDispatchOutcome {
    /// Focused and navigated the existing workspace window to the same-origin `#fragment` URL.
    NavigatedExistingWorkspace,
    /// Dispatched off-STA (`spawn_blocking`) opening/navigation of the workspace window to the
    /// same-origin `#fragment` URL (falling back to settings on failure).
    OpenedWorkspaceWithCallback,
}

/// Shared fail-closed handler for `onesay://auth/callback` deep-link URLs across all entry paths
/// (Windows/Linux `tauri-plugin-single-instance` arg forwarding, macOS/runtime `on_open_url`, and
/// cold-start `std::env::args()`).
///
/// Never logs raw URLs or authorization `code`/`state` values, never spawns a duplicate workspace
/// window, and navigates only to the active region's verified `workspace_url` origin using a
/// `#fragment` (`#desktop_auth_code=...&state=...` or `#desktop_auth_error=...&state=...`).
#[cfg(feature = "tauri-shell")]
pub(crate) fn handle_deep_link_callback<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    raw_url: &str,
) -> Result<DeepLinkDispatchOutcome, String> {
    use tauri::Manager;

    let callback = crate::deep_link_auth::parse_deep_link_auth_callback(raw_url)
        .map_err(|err| err.to_string())?;

    let (target, current_locale) = {
        let Some(state_handle) = app.try_state::<crate::commands::DesktopStateHandle>() else {
            return Err("desktop runtime state unavailable".to_string());
        };
        let mut guard = state_handle
            .inner
            .lock()
            .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
        let target = resolve_startup_workspace_target(&mut guard).map_err(|err| err.to_string())?;
        (target, guard.locale)
    };

    let target_url = crate::deep_link_auth::build_workspace_callback_navigation_url(
        &target.workspace_url,
        &callback,
    )
    .map_err(|err| err.to_string())?;

    if !is_allowed_workspace_navigation_url(target_url.as_str()) {
        return Err("deep-link target URL rejected by top-level navigation guard".to_string());
    }

    if let Some(workspace_win) = app.get_webview_window(WORKSPACE_WINDOW_LABEL) {
        let _ = crate::tray::dismiss_compact_close_prompt_if_active_for_runtime(app);
        workspace_win
            .navigate(target_url)
            .map_err(|_| "failed to navigate workspace window".to_string())?;
        let _ = workspace_win.unminimize();
        let _ = workspace_win.show();
        let _ = workspace_win.set_focus();
        if let Some(state) = app.try_state::<crate::tray::TrayRuntimeState>() {
            state.set_workspace_hidden_to_tray(false);
        }
        let _ = crate::tray::refresh_system_tray_menu(app, current_locale, true);
        return Ok(DeepLinkDispatchOutcome::NavigatedExistingWorkspace);
    }

    let app_handle = app.clone();
    let window_label = target.window_label;
    let window_title = PRODUCT_NAME.to_string();
    // Dispatch off the Win32 main UI / WM_COPYDATA thread so WebView2 creation never deadlocks
    // the STA message pump (wry#583).
    tauri::async_runtime::spawn_blocking(move || {
        let open_result = open_or_focus_workspace_window_blocking_for_runtime(
            app_handle.clone(),
            window_label,
            window_title,
            target_url,
            true,
        );
        match open_result {
            Ok(()) => {
                let locale = app_handle
                    .try_state::<crate::commands::DesktopStateHandle>()
                    .and_then(|state| state.inner.lock().ok().map(|guard| guard.locale))
                    .unwrap_or(current_locale);
                let _ = crate::tray::refresh_system_tray_menu(&app_handle, locale, true);
            }
            Err(_) => {
                show_settings_window_fallback(&app_handle, current_locale);
            }
        }
    });
    Ok(DeepLinkDispatchOutcome::OpenedWorkspaceWithCallback)
}

/// Inspects process CLI arguments (`args[1..]`) for a single `onesay:` deep-link candidate and
/// routes it through [`handle_deep_link_callback`]. Returns `true` only when a valid callback was
/// accepted and dispatched; malformed or multi-argument inputs fail closed (`false`) without
/// navigating or logging raw arguments.
#[cfg(feature = "tauri-shell")]
pub(crate) fn handle_deep_link_cli_args<R: tauri::Runtime, S: AsRef<str>>(
    app: &tauri::AppHandle<R>,
    args: &[S],
) -> bool {
    let mut candidate: Option<&str> = None;
    for arg in args.iter().skip(1) {
        let s = arg.as_ref();
        if crate::deep_link_auth::is_onesay_scheme_candidate(s) {
            if candidate.is_some() {
                return false;
            }
            candidate = Some(s);
        }
    }
    match candidate {
        Some(raw_url) => handle_deep_link_callback(app, raw_url).is_ok(),
        None => false,
    }
}

/// Tauri v2 shell commands placed in a submodule (avoiding crate-root `#[macro_export]`
/// collisions in `tauri::generate_handler!`).
#[cfg(feature = "tauri-shell")]
pub mod shell_commands {
    use super::{
        is_allowed_workspace_navigation_url, list_validated_regions,
        open_or_focus_workspace_window_blocking, resolve_workspace_window_target, RegionSummary,
        WorkspaceWindowTarget, PRODUCT_NAME, WORKSPACE_WINDOW_LABEL,
    };
    use crate::commands::{DesktopCommandError, DesktopStateHandle};
    use tauri::Manager;

    /// Lists all startup-validated regional profiles for the local desktop control panel.
    #[tauri::command]
    pub fn list_desktop_regions(
        state: tauri::State<'_, DesktopStateHandle>,
    ) -> Result<Vec<RegionSummary>, String> {
        let guard = state
            .inner
            .lock()
            .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
        Ok(list_validated_regions(&guard))
    }

    /// Opens (or focuses, navigating only when switching regional origins) the native top-level
    /// Agent Workspace Webview window using `tauri::WebviewUrl::External(url)` after strict
    /// `EndpointGuard` HTTPS + allowlist verification and with an active `.on_navigation` guard.
    /// Async command dispatching window creation on `tauri::async_runtime::spawn_blocking` so
    /// Windows WebView2 never deadlocks the Win32 main UI STA thread (`wry#583`).
    #[tauri::command]
    pub async fn open_workspace_window(
        app: tauri::AppHandle,
        state: tauri::State<'_, DesktopStateHandle>,
        region_id: Option<String>,
    ) -> Result<WorkspaceWindowTarget, String> {
        let (target, locale) = {
            let mut guard = state
                .inner
                .lock()
                .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
            let target = resolve_workspace_window_target(&mut guard, region_id.as_deref())
                .map_err(|err| err.to_string())?;
            (target, guard.locale)
        };

        let parsed_url = url::Url::parse(&target.workspace_url)
            .map_err(|err| format!("failed to parse verified workspace URL: {err}"))?;
        if !is_allowed_workspace_navigation_url(parsed_url.as_str()) {
            return Err("workspace URL rejected by top-level navigation guard".to_string());
        }
        let window_title = format!("{PRODUCT_NAME} - {}", target.display_name);
        let window_label = target.window_label.clone();
        let app_for_spawn = app.clone();

        tauri::async_runtime::spawn_blocking(move || {
            open_or_focus_workspace_window_blocking(
                app_for_spawn,
                window_label,
                window_title,
                parsed_url,
                false,
            )
        })
        .await
        .map_err(|err| format!("workspace window task join error: {err}"))??;

        let _ = crate::tray::refresh_system_tray_menu(&app, locale, true);
        Ok(target)
    }

    /// Updates the active desktop locale (`en` / `zh-CN` / `ja`) and synchronizes the native
    /// system tray menu labels immediately using the Agent Workspace window visibility.
    #[tauri::command]
    pub fn set_desktop_locale(
        app: tauri::AppHandle,
        state: tauri::State<'_, DesktopStateHandle>,
        locale: String,
    ) -> Result<crate::tray::TrayMenuModel, String> {
        let parsed = crate::tray::DesktopLocale::from_tag(&locale);
        {
            let mut guard = state
                .inner
                .lock()
                .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
            guard.set_locale(parsed);
        }
        let workspace_visible = app
            .get_webview_window(WORKSPACE_WINDOW_LABEL)
            .and_then(|w| w.is_visible().ok())
            .unwrap_or(false);
        let _ = crate::tray::refresh_system_tray_menu(&app, parsed, workspace_visible);
        Ok(crate::tray::build_tray_menu_model(
            parsed,
            workspace_visible,
        ))
    }

    /// Returns the persisted close-window policy (`ask` | `minimize_to_tray` | `quit`).
    /// Callable exclusively from the local Desktop Settings window (`capabilities/default.json`).
    #[tauri::command]
    pub fn get_close_window_action(
        state: tauri::State<'_, DesktopStateHandle>,
    ) -> Result<crate::desktop_prefs::CloseWindowAction, String> {
        let guard = state
            .inner
            .lock()
            .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
        Ok(guard.close_action())
    }

    /// Returns the third-party license notices bundled with the installer (DR-222) for the local Desktop Settings
    /// window's "Open-source licenses" view: fixed files under the resource directory, never a caller-supplied path.
    #[tauri::command]
    pub fn get_third_party_notices(
        app: tauri::AppHandle,
    ) -> Result<Vec<crate::third_party_notices::ThirdPartyNotice>, String> {
        let resource_dir = app.path().resource_dir().map_err(|err| err.to_string())?;
        crate::third_party_notices::read_third_party_notices(&resource_dir)
    }

    /// Persists the user's close-window policy (`ask` | `minimize_to_tray` | `quit`) into
    /// `desktop-preferences.json` (synchronized with stock `tauri-plugin-store`) and updates the
    /// live close handler immediately.
    /// Callable exclusively from the local Desktop Settings window (`capabilities/default.json`).
    #[tauri::command]
    pub fn set_close_window_action(
        app: tauri::AppHandle,
        state: tauri::State<'_, DesktopStateHandle>,
        action: crate::desktop_prefs::CloseWindowAction,
    ) -> Result<crate::desktop_prefs::CloseWindowAction, String> {
        let updated = {
            let mut guard = state
                .inner
                .lock()
                .map_err(|_| DesktopCommandError::StateLockPoisoned.to_string())?;
            guard
                .set_close_action(action)
                .map_err(|err| err.to_string())?
        };
        if let Ok(config_dir) = app.path().app_config_dir() {
            let prefs = crate::desktop_prefs::DesktopPreferencesStore::in_dir(&config_dir).load();
            if let Err(err) =
                crate::desktop_prefs::tauri_store::save_in_dir(&app, &config_dir, &prefs)
            {
                log::warn!("[prefs] failed to sync close_action into tauri-plugin-store: {err}");
            }
        }
        Ok(updated)
    }

    /// Reads the opt-in launch-at-login state through stock `tauri-plugin-autostart`
    /// (disabled by default; callable strictly from the local `"main"` settings window).
    #[tauri::command]
    pub fn get_autostart_enabled(app: tauri::AppHandle) -> Result<bool, String> {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        {
            use tauri_plugin_autostart::ManagerExt;
            return app.autolaunch().is_enabled().map_err(|err| err.to_string());
        }
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        {
            let _ = app;
            Ok(false)
        }
    }

    /// Updates opt-in launch-at-login registration through stock `tauri-plugin-autostart`
    /// (callable strictly from the local `"main"` settings window).
    #[tauri::command]
    pub fn set_autostart_enabled(app: tauri::AppHandle, enabled: bool) -> Result<bool, String> {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        {
            use tauri_plugin_autostart::ManagerExt;
            let manager = app.autolaunch();
            if enabled {
                manager.enable().map_err(|err| err.to_string())?;
            } else {
                manager.disable().map_err(|err| err.to_string())?;
            }
            return manager.is_enabled().map_err(|err| err.to_string());
        }
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        {
            let _ = (app, enabled);
            Ok(false)
        }
    }

    /// Acknowledges an active `desktop://close-requested` prompt so the Rust fallback timer
    /// stands down while the user chooses in the local confirmation dialog, revealing the compact
    /// standalone prompt window once the frontend has committed the dialog-only view.
    #[tauri::command]
    pub fn ack_close_window_request(
        app: tauri::AppHandle,
        seq: Option<u64>,
    ) -> Result<u64, String> {
        Ok(crate::tray::ack_close_prompt_for_runtime(&app, seq))
    }

    /// Minimizes the active workspace to the system tray (hiding the local settings window too
    /// if it was opened solely to present the close confirmation prompt).
    #[tauri::command]
    pub fn minimize_workspace_to_tray(app: tauri::AppHandle) -> Result<(), String> {
        crate::tray::hide_workspace_to_tray_for_runtime(&app, true);
        Ok(())
    }

    /// Cancels an active close confirmation prompt, restoring prior settings visibility and
    /// returning focus to the active workspace window.
    #[tauri::command]
    pub fn cancel_close_window_request(app: tauri::AppHandle) -> Result<(), String> {
        crate::tray::cancel_close_prompt_for_runtime(&app);
        Ok(())
    }

    /// Explicitly quits OneSay Desktop regardless of the saved `close_action` preference.
    #[tauri::command]
    pub fn quit_desktop_app(app: tauri::AppHandle) -> Result<(), String> {
        crate::tray::exit_app(&app, 0);
        Ok(())
    }
}

/// Evaluates and executes a window `CloseRequested` event for `closing_label` from a single
/// state lock read and single policy decision, eliminating any TOCTOU window between
/// `api.prevent_close()` and executing the decided action.
#[cfg(feature = "tauri-shell")]
pub(crate) fn handle_window_close_request_with_hook<R: tauri::Runtime, F>(
    app: &tauri::AppHandle<R>,
    closing_label: &str,
    ack_timeout: std::time::Duration,
    execute_exit: bool,
    on_prevent_close: F,
) -> WindowCloseAction
where
    F: FnOnce(),
{
    use tauri::Manager;

    let workspace_exists = app.get_webview_window(WORKSPACE_WINDOW_LABEL).is_some();
    let compact_prompt_active = app
        .try_state::<crate::tray::TrayRuntimeState>()
        .map(|state| state.is_compact_close_prompt_active())
        .unwrap_or(false);
    let settings_visible = !compact_prompt_active
        && app
            .get_webview_window(SETTINGS_WINDOW_LABEL)
            .and_then(|w| w.is_visible().ok())
            .unwrap_or(false);
    let (close_action, locale) = app
        .try_state::<crate::commands::DesktopStateHandle>()
        .and_then(|state| {
            state
                .inner
                .lock()
                .ok()
                .map(|guard| (guard.close_action(), guard.locale))
        })
        .unwrap_or_default();
    let is_quitting = crate::tray::is_quitting(app);

    let decision = decide_window_close_action(
        closing_label,
        workspace_exists,
        settings_visible,
        close_action,
        is_quitting,
    );

    if decision != WindowCloseAction::AllowClose {
        on_prevent_close();
    }

    match decision {
        WindowCloseAction::ExitApp => {
            if execute_exit {
                crate::tray::exit_app(app, 0);
            }
        }
        WindowCloseAction::MinimizeToTray => {
            crate::tray::hide_workspace_to_tray_for_runtime(app, false);
        }
        WindowCloseAction::PromptCloseConfirmation => {
            let _ = crate::tray::request_close_confirmation_for_runtime(app, ack_timeout);
        }
        WindowCloseAction::HideSettingsWindow => {
            crate::tray::dismiss_settings_window_for_runtime(app);
            if !workspace_exists {
                let _ = crate::tray::refresh_system_tray_menu(app, locale, false);
            }
        }
        WindowCloseAction::AllowClose => {
            if closing_label == WORKSPACE_WINDOW_LABEL {
                let _ = crate::tray::refresh_system_tray_menu(app, locale, false);
            }
        }
    }

    decision
}

#[cfg(all(test, feature = "shell-tests"))]
pub(crate) fn handle_window_close_request_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    closing_label: &str,
    ack_timeout: std::time::Duration,
    execute_exit: bool,
) -> WindowCloseAction {
    handle_window_close_request_with_hook(app, closing_label, ack_timeout, execute_exit, || {})
}

/// Standard Tauri v2 crate-internal runner registering commands via full crate paths.
#[cfg(feature = "tauri-shell")]
pub fn run() {
    use tauri::Manager;

    let builder = tauri::Builder::default();
    // Register stock tauri-plugin-single-instance FIRST so any secondary launch forwards to the
    // running primary instance and exits before deep-link, updater, tray, or window initialization.
    #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
        if !handle_deep_link_cli_args(app, &args) {
            let _ = handle_second_instance_launch(app);
        }
    }));
    #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
    let builder = builder.plugin(tauri_plugin_autostart::init(
        tauri_plugin_autostart::MacosLauncher::LaunchAgent,
        None,
    ));
    builder
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(workspace_opener_plugin())
        .plugin(tauri_plugin_notification::init())
        .plugin(
            tauri_plugin_log::Builder::new()
                .level(log::LevelFilter::Info)
                .build(),
        )
        .plugin(tauri_plugin_store::Builder::default().build())
        .manage(crate::tray::TrayRuntimeState::default())
        .manage(crate::notifications::NotificationState::default())
        .manage(crate::notification_delivery::ActivationState::default())
        .manage(crate::webview_recovery::WebViewRecoveryState::default())
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let _ = handle_window_close_request_with_hook(
                    window.app_handle(),
                    window.label(),
                    std::time::Duration::from_millis(crate::tray::CLOSE_ACK_TIMEOUT_MS),
                    true,
                    || api.prevent_close(),
                );
            }
        })
        .setup(move |app| {
            let local_data_dir = app.path().app_local_data_dir().ok();
            let state = bootstrap_runtime_state_with_app_data_dir(local_data_dir.as_deref())?;
            let initial_locale = state.locale;
            app.manage(crate::commands::DesktopStateHandle::new(state));
            crate::tray::setup_system_tray(app, initial_locale)?;

            // Native desktop notification click activation hooks (Windows WinRT COM activator +
            // macOS/Linux stock tauri-plugin-notification action routing).
            #[cfg(target_os = "windows")]
            if let Err(err) = crate::notification_delivery::setup(app.handle()) {
                log::warn!("[notifications] failed to register Windows toast activator: {err}");
            }
            if let Err(err) = crate::notification_delivery::setup_notification_activation(app.handle()) {
                log::warn!("[notifications] failed to install activation handler: {err}");
            }

            // WebView2 browser/render crash recovery on the local `"main"` settings window.
            if let Some(main_window) = app.get_webview_window(SETTINGS_WINDOW_LABEL) {
                if let Err(err) = crate::webview_recovery::install(&main_window) {
                    log::warn!("[webview] recovery hook could not attach to main window: {err}");
                }
            }

            // Per-install preferences from the OS app config directory (stock Tauri path
            // resolver + stock tauri-plugin-store sync): bind the trusted local principal and
            // restore the user's region choice before the startup workspace target is resolved.
            {
                let config_dir = app.path().app_config_dir().ok();
                let preferences_store = config_dir
                    .as_ref()
                    .map(crate::desktop_prefs::DesktopPreferencesStore::in_dir);
                let os_account = crate::desktop_prefs::current_os_account();
                let state_handle = app.state::<crate::commands::DesktopStateHandle>();
                let applied = match state_handle.inner.lock() {
                    Ok(mut guard) => guard
                        .apply_boot_preferences(preferences_store, os_account.as_deref())
                        .map(|_| ())
                        .map_err(|err| err.to_string()),
                    Err(_) => Err(DesktopCommandError::StateLockPoisoned.to_string()),
                };
                if let Err(err) = applied {
                    log::warn!("OneSay Desktop: boot preferences not applied: {err}");
                } else if let Some(dir) = config_dir.as_deref() {
                    let loaded = crate::desktop_prefs::DesktopPreferencesStore::in_dir(dir).load();
                    if let Err(err) =
                        crate::desktop_prefs::tauri_store::save_in_dir(app.handle(), dir, &loaded)
                    {
                        log::warn!("[prefs] failed to sync boot preferences into tauri-plugin-store: {err}");
                    }
                }
            }

            app.manage(crate::computer_use_host::channel::DeviceChannelController::default());
            match crate::device_pairing::shell::DevicePairingRuntime::for_app(app.handle()) {
                Ok(pairing_runtime) => {
                    app.manage(pairing_runtime);
                }
                Err(err) => {
                    log::warn!("[device_pairing] failed to initialize pairing runtime: {err}");
                }
            }
            // Computer Use: the vendored host file's state and OneSay's host around it. Off until the Settings switch turns it on;
            // nothing starts the helper or its control endpoint before that.
            #[cfg(windows)]
            {
                app.manage(crate::computer_use_runtime::ComputerUseRuntimeState::default());
                app.manage(crate::computer_use_host::helper::ComputerUseHost::default());
                app.manage(crate::computer_use_host::approval::ComputerUseApprovals::default());
                // The saved Settings switch, gated on COMPUTER_USE_OPEN so a stored preference never silently
                // activates Computer Use before it opens; turning it on starts nothing until a request arrives.
                let saved_enabled = app
                    .path()
                    .app_config_dir()
                    .map(|dir| {
                        crate::desktop_prefs::DesktopPreferencesStore::in_dir(dir)
                            .load()
                            .computer_use_enabled
                    })
                    .unwrap_or(false);
                let enabled =
                    crate::computer_use_server::effective_startup_computer_use_enabled(saved_enabled);
                app.state::<crate::computer_use_host::helper::ComputerUseHost>()
                    .set_enabled(app.handle(), enabled);
            }
            crate::device_pairing::shell::sync_device_channel_for_active_region(app.handle());

            // Stock updater plugin: startup + periodic checks, install only after confirmation.
            app.manage(crate::app_updater::shell::UpdaterRuntime::for_app(app.handle()));
            crate::app_updater::shell::start_background_update_checks(app.handle().clone());

            // Stock deep-link plugin: register `onesay://` on portable/AppImage installs when not
            // already registered, and subscribe to runtime `on_open_url` events (macOS & active
            // instances) reusing the same fail-closed `handle_deep_link_callback` handler.
            {
                use tauri_plugin_deep_link::DeepLinkExt;
                #[cfg(any(windows, target_os = "linux"))]
                if !app
                    .deep_link()
                    .is_registered(crate::deep_link_auth::DEEP_LINK_SCHEME)
                    .unwrap_or(false)
                {
                    let _ = app.deep_link().register_all();
                }
                let deep_link_app = app.handle().clone();
                app.deep_link().on_open_url(move |event| {
                    let urls = event.urls();
                    if urls.len() == 1 {
                        let _ = handle_deep_link_callback(&deep_link_app, urls[0].as_str());
                    }
                });
            }

            // Cold-start deep-link handling (`std::env::args()` or macOS pre-setup `get_current`):
            // reuses `handle_deep_link_callback` so the workspace opens directly at the verified
            // same-origin `#desktop_auth_code=...` / `#desktop_auth_error=...` target.
            let cold_start_args: Vec<String> = std::env::args().collect();
            let mut cold_start_deep_link_handled =
                handle_deep_link_cli_args(app.handle(), &cold_start_args);
            if !cold_start_deep_link_handled {
                use tauri_plugin_deep_link::DeepLinkExt;
                if let Ok(Some(urls)) = app.deep_link().get_current() {
                    if urls.len() == 1 {
                        cold_start_deep_link_handled =
                            handle_deep_link_callback(app.handle(), urls[0].as_str()).is_ok();
                    }
                }
            }

            if !cold_start_deep_link_handled {
                let startup_target = {
                    let state_handle = app.state::<crate::commands::DesktopStateHandle>();
                    let target = state_handle
                        .inner
                        .lock()
                        .ok()
                        .and_then(|mut guard| resolve_startup_workspace_target(&mut guard).ok());
                    target
                };

                let app_handle = app.handle().clone();
                match startup_target.and_then(|target| {
                    let parsed_url = Url::parse(&target.workspace_url).ok()?;
                    if !is_allowed_workspace_navigation_url(parsed_url.as_str()) {
                        return None;
                    }
                    Some((target.window_label, parsed_url))
                }) {
                    Some((window_label, parsed_url)) => {
                        let window_title = PRODUCT_NAME.to_string();
                        // Dispatch off the Win32 main UI / WebView2 STA thread (wry#583).
                        tauri::async_runtime::spawn_blocking(move || {
                            let open_result = open_or_focus_workspace_window_blocking(
                                app_handle.clone(),
                                window_label,
                                window_title,
                                parsed_url,
                                false,
                            );
                            match open_result {
                                Ok(()) => {
                                    let locale = app_handle
                                        .state::<crate::commands::DesktopStateHandle>()
                                        .inner
                                        .lock()
                                        .map(|guard| guard.locale)
                                        .unwrap_or(initial_locale);
                                    let _ = crate::tray::refresh_system_tray_menu(
                                        &app_handle,
                                        locale,
                                        true,
                                    );
                                }
                                Err(_) => {
                                    show_settings_window_fallback(&app_handle, initial_locale);
                                }
                            }
                        });
                    }
                    None => {
                        show_settings_window_fallback(&app_handle, initial_locale);
                    }
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            crate::commands::get_desktop_status,
            crate::commands::select_desktop_region,
            crate::commands::list_pending_approvals,
            crate::commands::submit_approval_decision,
            crate::commands::set_offline_engine_enabled,
            crate::commands::toggle_local_bridge,
            crate::commands::get_local_diagnostics,
            crate::commands::get_tray_menu_model,
            crate::commands::validate_updater_manifest,
            crate::shell_commands::list_desktop_regions,
            crate::shell_commands::open_workspace_window,
            crate::shell_commands::set_desktop_locale,
            crate::shell_commands::get_close_window_action,
            crate::shell_commands::get_third_party_notices,
            crate::shell_commands::set_close_window_action,
            crate::shell_commands::ack_close_window_request,
            crate::shell_commands::minimize_workspace_to_tray,
            crate::shell_commands::cancel_close_window_request,
            crate::shell_commands::quit_desktop_app,
            crate::shell_commands::get_autostart_enabled,
            crate::shell_commands::set_autostart_enabled,
            crate::app_updater::shell::get_desktop_update_status,
            crate::app_updater::shell::check_desktop_update,
            crate::app_updater::shell::install_desktop_update,
            crate::app_updater::shell::restart_desktop_to_apply_update,
            crate::notifications::get_notification_permission,
            crate::notifications::request_notification_permission,
            crate::notifications::configure_approval_notifications,
            crate::notifications::configure_system_notifications,
            crate::notifications::deliver_desktop_notification,
            crate::notifications::open_notification_settings,
            crate::notification_delivery::take_notification_target,
            crate::webview_recovery::get_webview_recovery_status,
            crate::computer_use_server::get_computer_use_policy_status,
            crate::computer_use_server::set_computer_use_enabled,
            crate::device_pairing::shell::get_device_pairing_status,
            crate::device_pairing::shell::start_device_pairing,
            crate::device_pairing::shell::cancel_device_pairing,
            crate::device_pairing::shell::open_device_pairing_verification,
            crate::device_pairing::shell::unpair_desktop_device,
            crate::device_pairing::shell::clear_desktop_device_credentials
        ])
        .build(tauri::generate_context!())
        .expect("error while building OneSay Desktop")
        .run(|_app, _event| {
            if let tauri::RunEvent::ExitRequested { api, code, .. } = &_event {
                if code.is_none() && crate::webview_recovery::is_active() {
                    api.prevent_exit();
                }
            }
            if let tauri::RunEvent::Exit = _event {
                if let Some(pairing) =
                    _app.try_state::<crate::device_pairing::shell::DevicePairingRuntime>()
                {
                    pairing.cancel_active_pairing();
                }
                if let Some(channel) =
                    _app.try_state::<crate::computer_use_host::channel::DeviceChannelController>()
                {
                    channel.shutdown();
                }
                #[cfg(windows)]
                if let Some(host) =
                    _app.try_state::<crate::computer_use_host::helper::ComputerUseHost>()
                {
                    host.shutdown(_app);
                }
            }
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen {
                has_visible_windows: false,
                ..
            } = _event
            {
                let _ = handle_second_instance_launch(_app);
            }
        });
}

/// Headless startup self-check entry point using authoritative host `SystemTime::now()`.
#[cfg(not(feature = "tauri-shell"))]
pub fn run() {
    let mut state = bootstrap_runtime_state();
    let status = crate::commands::snapshot_with_host_clock(&mut state);
    let summary =
        serde_json::to_string_pretty(&status).expect("desktop status serialization must succeed");
    println!("{summary}");
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEMPLATE_REGIONS_JSON: &str = include_str!("../../config/regions.template.json");

    #[test]
    fn workspace_roots_fail_closed_without_home_and_use_app_local_data_dir_when_provided() {
        // AUD-A3-009: never fall back to world-writable `/tmp/OneSayWorkspace` or `C:/Users/Public/OneSayWorkspace`.
        let empty = resolve_default_workspace_roots_with_env(|_| None, None);
        assert!(
            empty.is_empty(),
            "missing env and app_local_data_dir must fail closed with empty roots, got: {empty:?}"
        );
        let state_err = DesktopRuntimeState::from_regions_config_json_with_env(
            TEMPLATE_REGIONS_JSON,
            empty,
            HostPlatform::current(),
            |_| None,
        );
        assert!(
            matches!(
                state_err,
                Err(DesktopCommandError::Helper(
                    crate::computer_use_helper::HelperError::NoAllowedRoots
                ))
            ),
            "empty workspace roots must fail closed with HelperError::NoAllowedRoots"
        );

        // Whitespace-only env values are treated as unset and also fail closed.
        let blank = resolve_default_workspace_roots_with_env(|_| Some("   ".to_string()), None);
        assert!(blank.is_empty());

        // Per-user app_local_data_dir is accepted as a private fallback when HOME/USERPROFILE is absent.
        let private_dir = if cfg!(target_os = "windows") {
            std::path::Path::new("C:/Users/alice/AppData/Local/com.onesay.agent.desktop")
        } else {
            std::path::Path::new("/home/alice/.local/share/com.onesay.agent.desktop")
        };
        let from_app_dir = resolve_default_workspace_roots_with_env(|_| None, Some(private_dir));
        assert_eq!(from_app_dir.len(), 1);
        assert!(
            from_app_dir[0].ends_with("OneSayWorkspace"),
            "app_local_data_dir fallback must scope to OneSayWorkspace: {:?}",
            from_app_dir
        );
        assert!(!from_app_dir[0].contains("/tmp/OneSayWorkspace"));
        assert!(!from_app_dir[0].contains("Users/Public"));

        // Explicit ONESAY_DESKTOP_WORKSPACE_ROOT takes priority over HOME/USERPROFILE and app_local_data_dir.
        let custom = resolve_default_workspace_roots_with_env(
            |key| match key {
                "ONESAY_DESKTOP_WORKSPACE_ROOT" => Some("/srv/custom/workspace".to_string()),
                "HOME" | "USERPROFILE" => Some("/home/ignored".to_string()),
                _ => None,
            },
            Some(private_dir),
        );
        assert_eq!(custom, vec!["/srv/custom/workspace".to_string()]);
    }

    #[test]
    fn embedded_regions_from_build_rs_satisfy_universal_invariants() {
        let mut state = DesktopRuntimeState::from_regions_config_json(
            EMBEDDED_REGIONS_TEMPLATE,
            vec!["/Users/demo/OneSayWorkspace".to_string()],
            HostPlatform::Linux,
        )
        .expect("build-time embedded regions JSON must validate cleanly");

        let regions = list_validated_regions(&state);
        assert!(
            !regions.is_empty(),
            "embedded regions catalog must contain at least one validated region"
        );
        assert!(regions
            .iter()
            .all(|r| r.workspace_url.starts_with("https://")));
        assert!(regions
            .iter()
            .all(|r| r.livekit_ws_url.starts_with("wss://")));

        let default_target = resolve_workspace_window_target(&mut state, None)
            .expect("active region target must resolve");
        assert_eq!(default_target.window_label, WORKSPACE_WINDOW_LABEL);
        assert!(default_target.workspace_url.starts_with("https://"));
        assert!(is_allowed_workspace_navigation_url(
            &default_target.workspace_url
        ));

        let unknown = resolve_workspace_window_target(&mut state, Some("nonexistent-zone"));
        assert!(matches!(
            unknown,
            Err(DesktopCommandError::UnknownRegion { .. })
        ));
    }

    #[test]
    fn template_regions_resolve_explicit_region_switch() {
        let mut state = DesktopRuntimeState::from_regions_config_json(
            TEMPLATE_REGIONS_JSON,
            vec!["/Users/demo/OneSayWorkspace".to_string()],
            HostPlatform::Linux,
        )
        .expect("template regions JSON must validate cleanly");

        assert!(list_validated_regions(&state).len() >= 2);

        let cell2_target = resolve_workspace_window_target(&mut state, Some("cell2"))
            .expect("explicit region target must resolve and select region");
        assert_eq!(cell2_target.region_id, "cell2");
        assert_eq!(state.active_region_id, "cell2");
        assert_eq!(
            cell2_target.workspace_url,
            "https://agent.cell2.example.invalid/"
        );

        let startup_target = resolve_startup_workspace_target(&mut state)
            .expect("startup workspace target must resolve active region");
        assert_eq!(startup_target.window_label, WORKSPACE_WINDOW_LABEL);
        assert_eq!(startup_target.region_id, "cell2");
        assert_eq!(
            startup_target.workspace_url,
            "https://agent.cell2.example.invalid/"
        );
        assert!(is_allowed_workspace_navigation_url(
            &startup_target.workspace_url
        ));
    }

    #[test]
    fn window_close_action_matrix_prevents_zombies_and_honors_close_policy_and_explicit_quit() {
        // 1. Quit mode preserves clean exit when settings is hidden, and allows workspace close
        //    when settings is visible.
        assert_eq!(
            decide_window_close_action(
                WORKSPACE_WINDOW_LABEL,
                true,
                false,
                CloseWindowAction::Quit,
                false
            ),
            WindowCloseAction::ExitApp
        );
        assert_eq!(
            decide_window_close_action(
                WORKSPACE_WINDOW_LABEL,
                false,
                false,
                CloseWindowAction::Quit,
                false
            ),
            WindowCloseAction::ExitApp
        );
        assert_eq!(
            decide_window_close_action(
                WORKSPACE_WINDOW_LABEL,
                true,
                true,
                CloseWindowAction::Quit,
                false
            ),
            WindowCloseAction::AllowClose
        );
        assert_eq!(
            decide_window_close_action(
                WORKSPACE_WINDOW_LABEL,
                false,
                true,
                CloseWindowAction::Quit,
                false
            ),
            WindowCloseAction::AllowClose
        );

        // 2. MinimizeToTray mode hides workspace to system tray instead of exiting.
        for settings_visible in [false, true] {
            assert_eq!(
                decide_window_close_action(
                    WORKSPACE_WINDOW_LABEL,
                    true,
                    settings_visible,
                    CloseWindowAction::MinimizeToTray,
                    false
                ),
                WindowCloseAction::MinimizeToTray
            );
        }

        // 3. Ask mode triggers the local close confirmation prompt in "main".
        for settings_visible in [false, true] {
            assert_eq!(
                decide_window_close_action(
                    WORKSPACE_WINDOW_LABEL,
                    true,
                    settings_visible,
                    CloseWindowAction::Ask,
                    false
                ),
                WindowCloseAction::PromptCloseConfirmation
            );
        }

        // 4. Closing settings ("main"): always hides while workspace exists; when workspace is
        //    absent, honors close_action (Quit -> ExitApp, MinimizeToTray -> Hide, Ask -> Prompt).
        for policy in CloseWindowAction::all() {
            assert_eq!(
                decide_window_close_action(SETTINGS_WINDOW_LABEL, true, true, policy, false),
                WindowCloseAction::HideSettingsWindow
            );
            assert_eq!(
                decide_window_close_action(SETTINGS_WINDOW_LABEL, true, false, policy, false),
                WindowCloseAction::HideSettingsWindow
            );
        }
        assert_eq!(
            decide_window_close_action(
                SETTINGS_WINDOW_LABEL,
                false,
                true,
                CloseWindowAction::Quit,
                false
            ),
            WindowCloseAction::ExitApp
        );
        assert_eq!(
            decide_window_close_action(
                SETTINGS_WINDOW_LABEL,
                false,
                false,
                CloseWindowAction::Quit,
                false
            ),
            WindowCloseAction::ExitApp
        );
        assert_eq!(
            decide_window_close_action(
                SETTINGS_WINDOW_LABEL,
                false,
                true,
                CloseWindowAction::MinimizeToTray,
                false
            ),
            WindowCloseAction::HideSettingsWindow
        );
        assert_eq!(
            decide_window_close_action(
                SETTINGS_WINDOW_LABEL,
                false,
                true,
                CloseWindowAction::Ask,
                false
            ),
            WindowCloseAction::PromptCloseConfirmation
        );

        // 5. Explicit tray/app quit (is_quitting == true) ALWAYS exits regardless of close_action.
        for policy in CloseWindowAction::all() {
            for label in [WORKSPACE_WINDOW_LABEL, SETTINGS_WINDOW_LABEL] {
                assert_eq!(
                    decide_window_close_action(label, true, false, policy, true),
                    WindowCloseAction::ExitApp
                );
                assert_eq!(
                    decide_window_close_action(label, true, true, policy, true),
                    WindowCloseAction::ExitApp
                );
            }
        }

        // 6. Any unknown/child window label closes normally under every policy.
        for policy in CloseWindowAction::all() {
            for is_quitting in [false, true] {
                assert_eq!(
                    decide_window_close_action(
                        "workspace-created-0",
                        true,
                        false,
                        policy,
                        is_quitting
                    ),
                    WindowCloseAction::AllowClose
                );
                assert_eq!(
                    decide_window_close_action(
                        "auxiliary-dialog",
                        true,
                        false,
                        policy,
                        is_quitting
                    ),
                    WindowCloseAction::AllowClose
                );
                assert_eq!(
                    decide_window_close_action("", false, false, policy, is_quitting),
                    WindowCloseAction::AllowClose
                );
            }
        }
    }

    #[test]
    fn single_instance_action_matrix_focuses_workspace_then_settings_then_reopens() {
        assert_eq!(
            decide_single_instance_action(true, false),
            SingleInstanceFocusAction::FocusWorkspaceWindow
        );
        assert_eq!(
            decide_single_instance_action(true, true),
            SingleInstanceFocusAction::FocusWorkspaceWindow
        );
        assert_eq!(
            decide_single_instance_action(false, true),
            SingleInstanceFocusAction::FocusSettingsWindow
        );
        assert_eq!(
            decide_single_instance_action(false, false),
            SingleInstanceFocusAction::OpenOrFocusWorkspaceWindow
        );
    }

    #[test]
    fn single_instance_plugin_is_registered_first_and_wired_for_reopen() {
        let source = include_str!("lib.rs");
        let run_fn = source
            .split(concat!(
                "#[cfg(feature = \"tauri-shell\")]\npub fn ",
                "run()"
            ))
            .nth(1)
            .and_then(|rest| rest.split("\n/// Headless startup").next())
            .expect("tauri-shell run() is defined in lib.rs");

        let single_instance_pos = run_fn
            .find(concat!("tauri_plugin_single_instance::", "init("))
            .expect("run() must register stock tauri-plugin-single-instance");
        let deep_link_pos = run_fn
            .find(concat!("tauri_plugin_deep_link::", "init()"))
            .expect("run() must register stock tauri-plugin-deep-link");
        let updater_pos = run_fn
            .find(concat!("tauri_plugin_updater::", "Builder::new()"))
            .expect("run() must register tauri-plugin-updater");
        let opener_pos = run_fn
            .find(concat!(".plugin(", "workspace_opener_plugin())"))
            .expect("run() must register workspace_opener_plugin");

        assert!(
            single_instance_pos < deep_link_pos
                && single_instance_pos < updater_pos
                && single_instance_pos < opener_pos,
            "tauri-plugin-single-instance must be the very first plugin registered on Builder"
        );
        assert!(
            run_fn.contains(concat!("handle_deep_link_", "cli_args(")),
            "run() must route single-instance and cold-start CLI args through handle_deep_link_cli_args"
        );
        assert!(
            run_fn.contains(concat!(".on_open_", "url(")),
            "setup() must subscribe to stock tauri-plugin-deep-link on_open_url"
        );
        assert!(
            run_fn.contains(concat!("std::env::", "args()")),
            "setup() must inspect cold-start std::env::args()"
        );
        assert!(
            run_fn.contains(concat!("handle_deep_link_", "callback(")),
            "on_open_url and cold-start must reuse handle_deep_link_callback"
        );
        assert!(
            run_fn.contains(concat!("tauri::RunEvent::", "Reopen")),
            "run() must handle macOS Dock RunEvent::Reopen"
        );
        assert_eq!(
            run_fn
                .matches(concat!("handle_second_instance_", "launch("))
                .count(),
            2,
            "single-instance callback and macOS Reopen must both call handle_second_instance_launch"
        );
    }

    #[test]
    fn desktop_webview_user_agent_includes_package_version_and_is_installed_on_builders() {
        for platform in [
            HostPlatform::Windows,
            HostPlatform::MacOs,
            HostPlatform::Linux,
        ] {
            let ua = desktop_webview_user_agent(platform);
            assert!(
                ua.ends_with(&format!(" OneSayDesktop/{APP_VERSION}")),
                "expected OneSayDesktop/{APP_VERSION} in UA: {ua}"
            );
            assert!(ua.starts_with("Mozilla/5.0 "));
        }
        let source = include_str!("lib.rs");
        assert_eq!(
            source
                .matches(concat!(".user_", "agent(&user_agent)"))
                .count(),
            2,
            "both workspace and guarded child builders must set OneSayDesktop User-Agent"
        );
    }

    #[test]
    fn workspace_navigation_guard_enforces_https_public_dns_and_blocks_ssrf_and_legacy() {
        // Positive: regional workspaces and legitimate public HTTPS OAuth identity providers.
        for allowed in [
            "https://agent.onesay.com/workspace",
            "https://auth.onesay.com/oauth/v2/authorize?client_id=desktop",
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://github.com/login/oauth/authorize",
        ] {
            assert!(
                is_allowed_workspace_navigation_url(allowed),
                "expected allowed HTTPS navigation URL: {allowed}"
            );
        }

        // Negative: insecure schemes, userinfo, IP/SSRF literals, loopback/local/internal/arpa,
        // single-label intranet hosts, malformed trailing dots, legacy .io, and restricted token-plan keys keys.
        let legacy_host = format!("{}.{}", "onesay", "io");
        let legacy_url = format!("https://agent.{legacy_host}/");
        let token_raw = format!("https://agent.onesay.com/?k={}-{}-123", "sk", "sp");
        let token_encoded = format!("https://agent.onesay.com/?k={}%2d{}%2d123", "sk", "sp");
        for blocked in [
            "",
            "http://agent.onesay.com/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "about:blank",
            "https://user:pass@agent.onesay.com/",
            "https://127.0.0.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.100.100.200/latest/meta-data/",
            "https://10.0.0.1/",
            "https://172.16.0.1/",
            "https://192.168.1.1/",
            "https://[::1]/",
            "https://localhost/",
            "https://sub.localhost/",
            "https://printer.local/",
            "https://metadata.google.internal/",
            "https://host.in-addr.arpa/",
            "https://box.localdomain/",
            "https://intranet/",
            "https://agent.onesay.com..",
            legacy_url.as_str(),
            token_raw.as_str(),
            token_encoded.as_str(),
        ] {
            assert!(
                !is_allowed_workspace_navigation_url(blocked),
                "expected navigation guard to block URL: {blocked}"
            );
        }
    }

    #[test]
    fn every_workspace_webview_builder_installs_navigation_new_window_and_permission_handlers() {
        // Needles are assembled with concat! so this test's own text never matches them.
        let source = include_str!("lib.rs");
        let guard_fn = source
            .split(concat!("pub(crate) fn ", "guard_workspace_webview"))
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("guard_workspace_webview is defined in lib.rs");
        for handler in [
            concat!(".on_", "navigation("),
            concat!(".on_", "new_window("),
            concat!(".on_", "page_load("),
            concat!(".on_", "permission_request("),
            concat!(".on_", "download("),
        ] {
            assert!(
                guard_fn.contains(handler),
                "guard_workspace_webview must install {handler}"
            );
        }
        assert!(
            guard_fn.contains(concat!(
                "policy.initial_main_frame_",
                "state(window_kind, initial_url)"
            )),
            "guard_workspace_webview must seed MainFrameState from initial_url"
        );

        // Every webview window the shell builds (workspace window and the guarded windows it
        // opens) goes through guard_workspace_webview; nothing else constructs one.
        let builders = source
            .matches(concat!("tauri::WebviewWindowBuilder", "::new("))
            .count();
        let guarded = source
            .matches(concat!("guard_workspace_webview", "(\n"))
            .count();
        assert_eq!(builders, 2, "workspace window + new-window child window");
        assert_eq!(guarded, builders);
        for kind in [
            concat!("WorkspaceWebviewKind::", "Workspace,\n"),
            concat!("WorkspaceWebviewKind::", "Child,\n"),
        ] {
            assert_eq!(
                source.matches(kind).count(),
                1,
                "one guarded builder per kind: {kind}"
            );
        }
        assert!(!include_str!("tray.rs").contains(concat!("WebviewWindowBuilder", "::new")));

        // Navigation, new-window and system-browser routing all come from the pure policy.
        assert!(guard_fn.contains(concat!(".decide_", "navigation(window_kind,")));
        assert!(source.contains(concat!("app.opener()", ".open_url(")));

        // The navigation handler never opens the system browser (on macOS and Linux it also sees
        // subframe loads): its closure holds no opener call, and the one system-browser call site
        // is the new-window handler.
        let navigation_closure = guard_fn
            .split(concat!(".on_", "navigation("))
            .nth(1)
            .and_then(|rest| rest.split(concat!(".on_", "new_window(")).next())
            .expect("on_navigation precedes on_new_window in guard_workspace_webview");
        for forbidden in [
            concat!("open_in_", "system_browser"),
            concat!("open", "er"),
            concat!("open_", "url"),
        ] {
            assert!(
                !navigation_closure.contains(forbidden),
                "the navigation handler must not reach {forbidden}"
            );
        }
        assert_eq!(
            source
                .matches(concat!("open_in_", "system_browser("))
                .count(),
            1
        );

        // The main frame is judged through the stock main-frame-only page-load hook, which feeds the
        // navigation guard's main-frame state; taking a refused main frame back never opens the
        // system browser either.
        assert!(guard_fn.contains(concat!(
            ".decide_",
            "navigation(window_kind, url.as_str(), &main_frame)"
        )));
        let page_load_closure = guard_fn
            .split(concat!(".on_", "page_load("))
            .nth(1)
            .and_then(|rest| rest.split(concat!(".on_", "permission_request(")).next())
            .expect("on_page_load precedes on_permission_request in guard_workspace_webview");
        assert!(page_load_closure.contains(concat!("PageLoadEvent::", "Started")));
        assert!(page_load_closure.contains(concat!(".record_main_frame_", "commit(")));
        assert!(
            page_load_closure.contains(concat!("leave_refused_", "main_frame(window, return_to)"))
        );
        let leave_fn = source
            .split(concat!("fn leave_refused_", "main_frame<"))
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("leave_refused_main_frame is defined in lib.rs");
        for closure in [page_load_closure, leave_fn] {
            for forbidden in [
                concat!("open_in_", "system_browser"),
                concat!("open", "er"),
                concat!("open_", "url"),
            ] {
                assert!(
                    !closure.contains(forbidden),
                    "taking a refused main frame back must not reach {forbidden}"
                );
            }
        }
        assert!(leave_fn.contains(concat!("window.", "navigate(url)")));

        let download_closure = guard_fn
            .split(concat!(".on_", "download("))
            .nth(1)
            .expect("on_download is installed in guard_workspace_webview");
        let apply_download_fn = source
            .split(concat!("pub(crate) fn apply_workspace_", "download_event("))
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("apply_workspace_download_event is defined in lib.rs");
        assert!(download_closure.contains(concat!(".path().", "download_dir()")));
        assert!(download_closure.contains(concat!("apply_workspace_", "download_event(")));
        assert!(apply_download_fn.contains(concat!("DownloadEvent::", "Requested")));
        assert!(apply_download_fn.contains(concat!(".prepare_download_", "destination(")));
        for block in [download_closure, apply_download_fn] {
            for forbidden in [
                concat!("open_in_", "system_browser"),
                concat!("open", "er"),
                concat!("open_", "url"),
            ] {
                assert!(
                    !block.contains(forbidden),
                    "the download handler must not reach {forbidden}"
                );
            }
        }

        let new_window_handler = source
            .split(concat!("fn workspace_new_window_", "handler<"))
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("workspace_new_window_handler is defined in lib.rs");
        assert!(new_window_handler.contains(concat!("open_in_", "system_browser(&app, &url)")));

        // The stock opener plugin is registered with its JS link interceptor off, so `_blank`
        // clicks in the remote workspace reach on_new_window instead of a refused IPC call.
        assert!(source.contains(concat!(".open_js_links_on_click", "(false)")));
        assert!(!source.contains(concat!("tauri_plugin_opener::", "init(")));
        assert_eq!(
            source
                .matches(concat!(".plugin(", "workspace_opener_plugin()"))
                .count(),
            2,
            "the app and the MockRuntime app register the same opener plugin"
        );
    }
}

/// Tauri `MockRuntime` checks of the shell glue (`cargo test --features shell-tests`).
#[cfg(all(test, feature = "shell-tests"))]
mod shell_tests {
    use super::*;
    use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime};
    use tauri::Manager;

    const TEMPLATE_REGIONS_JSON: &str = include_str!("../../config/regions.template.json");

    #[test]
    fn workspace_roots_fail_closed_without_home_and_use_app_local_data_dir_when_provided() {
        // AUD-A3-009: never fall back to world-writable `/tmp/OneSayWorkspace` or `C:/Users/Public/OneSayWorkspace`.
        let empty = resolve_default_workspace_roots_with_env(|_| None, None);
        assert!(
            empty.is_empty(),
            "missing env and app_local_data_dir must fail closed with empty roots, got: {empty:?}"
        );
        let state_err = DesktopRuntimeState::from_regions_config_json_with_env(
            TEMPLATE_REGIONS_JSON,
            empty,
            HostPlatform::current(),
            |_| None,
        );
        assert!(
            matches!(
                state_err,
                Err(DesktopCommandError::Helper(
                    crate::computer_use_helper::HelperError::NoAllowedRoots
                ))
            ),
            "empty workspace roots must fail closed with HelperError::NoAllowedRoots"
        );

        // Whitespace-only env values are treated as unset and also fail closed.
        let blank = resolve_default_workspace_roots_with_env(|_| Some("   ".to_string()), None);
        assert!(blank.is_empty());

        // Per-user app_local_data_dir is accepted as a private fallback when HOME/USERPROFILE is absent.
        let private_dir = if cfg!(target_os = "windows") {
            std::path::Path::new("C:/Users/alice/AppData/Local/com.onesay.agent.desktop")
        } else {
            std::path::Path::new("/home/alice/.local/share/com.onesay.agent.desktop")
        };
        let from_app_dir = resolve_default_workspace_roots_with_env(|_| None, Some(private_dir));
        assert_eq!(from_app_dir.len(), 1);
        assert!(
            from_app_dir[0].ends_with("OneSayWorkspace"),
            "app_local_data_dir fallback must scope to OneSayWorkspace: {:?}",
            from_app_dir
        );
        assert!(!from_app_dir[0].contains("/tmp/OneSayWorkspace"));
        assert!(!from_app_dir[0].contains("Users/Public"));

        // Explicit ONESAY_DESKTOP_WORKSPACE_ROOT takes priority over HOME/USERPROFILE and app_local_data_dir.
        let custom = resolve_default_workspace_roots_with_env(
            |key| match key {
                "ONESAY_DESKTOP_WORKSPACE_ROOT" => Some("/srv/custom/workspace".to_string()),
                "HOME" | "USERPROFILE" => Some("/home/ignored".to_string()),
                _ => None,
            },
            Some(private_dir),
        );
        assert_eq!(custom, vec!["/srv/custom/workspace".to_string()]);
    }

    fn mock_app_with_state() -> tauri::App<MockRuntime> {
        let app = mock_builder()
            .plugin(workspace_opener_plugin())
            .plugin(tauri_plugin_store::Builder::default().build())
            .build(mock_context(noop_assets()))
            .expect("mock app builds");
        let state = DesktopRuntimeState::from_regions_config_json(
            TEMPLATE_REGIONS_JSON,
            vec!["/Users/demo/OneSayWorkspace".to_string()],
            HostPlatform::Linux,
        )
        .expect("template regions validate");
        app.manage(crate::commands::DesktopStateHandle::new(state));
        app.manage(crate::tray::TrayRuntimeState::default());
        app.manage(crate::notifications::NotificationState::default());
        app.manage(crate::notification_delivery::ActivationState::default());
        app.manage(crate::webview_recovery::WebViewRecoveryState::default());
        app
    }

    fn build_mock_settings_window(
        app: &tauri::App<MockRuntime>,
        visible: bool,
    ) -> tauri::WebviewWindow<MockRuntime> {
        let settings_cfg = tauri::utils::config::WindowConfig {
            label: SETTINGS_WINDOW_LABEL.to_string(),
            title: "OneSay Desktop Settings".to_string(),
            visible,
            ..Default::default()
        };
        tauri::WebviewWindowBuilder::from_config(app.handle(), &settings_cfg)
            .expect("settings builder from config")
            .build()
            .expect("settings window builds")
    }

    #[test]
    fn guarded_workspace_window_builds_with_its_handlers_on_the_mock_runtime() {
        let app = mock_app_with_state();
        assert_eq!(next_child_window_label(app.handle()), "workspace-created-0");

        let url = Url::parse("https://agent.primary.example.invalid/").unwrap();
        let window =
            build_guarded_workspace_window(app.handle(), WORKSPACE_WINDOW_LABEL, PRODUCT_NAME, url)
                .expect("guarded workspace window builds");
        assert_eq!(window.label(), WORKSPACE_WINDOW_LABEL);
        assert!(app.get_webview_window(WORKSPACE_WINDOW_LABEL).is_some());
        assert_eq!(next_child_window_label(app.handle()), "workspace-created-0");
    }

    /// `_blank` clicks reach `on_new_window` only when no plugin init script intercepts them first.
    /// Page JS does not run on the MockRuntime, so this checks the closest reachable fact: the
    /// opener plugin the app registers contributes no init script at all, while the stock default
    /// (`tauri_plugin_opener::init`) injects the `_blank` interceptor that calls
    /// `plugin:opener|open_url` (refused by the ACL in the remote workspace).
    #[test]
    fn opener_plugin_injects_no_blank_link_interceptor_so_clicks_reach_on_new_window() {
        use tauri::plugin::Plugin;

        let stock_default = tauri_plugin_opener::init::<MockRuntime>();
        let interceptor = stock_default
            .initialization_script()
            .expect("the stock default injects its link interceptor");
        assert!(interceptor.contains("_blank"));
        assert!(interceptor.contains("plugin:opener|open_url"));
        assert!(interceptor.contains("preventDefault"));

        let registered = workspace_opener_plugin::<MockRuntime>();
        assert_eq!(registered.name(), "opener");
        assert_eq!(registered.initialization_script(), None);
        assert!(registered.initialization_script_2().is_none());

        // The app built with it still exposes the Rust-side opener used for system-browser URLs.
        let app = mock_app_with_state();
        assert!(app
            .try_state::<tauri_plugin_opener::Opener<MockRuntime>>()
            .is_some());
    }

    #[test]
    fn download_event_handler_applies_policy_sanitizes_deduplicates_and_rejects_unsafe_requests() {
        use crate::webview_policy::WorkspaceWebviewKind;
        use std::path::PathBuf;
        use tauri::webview::DownloadEvent;

        let app = mock_app_with_state();
        let policy = workspace_webview_policy(app.handle()).expect("policy from mock state");
        let workspace_url = "https://agent.primary.example.invalid/chat/7";
        let workspace_kind = WorkspaceWebviewKind::Workspace;
        let main_frame = policy.initial_main_frame_state(workspace_kind, Some(workspace_url));

        let temp_downloads = std::env::temp_dir().join(format!(
            "onesay-desktop-shell-download-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp_downloads);
        std::fs::create_dir_all(&temp_downloads).expect("create temp downloads dir");

        // 1. Allowed workspace blob: download sanitizes hidden dotfile and saves into Downloads.
        let mut dest = temp_downloads.join(".artifact.txt");
        let blob_url = Url::parse(
            "blob:https://agent.primary.example.invalid/2b3c4d5e-0000-4000-8000-000000000099",
        )
        .unwrap();
        assert!(apply_workspace_download_event(
            &policy,
            workspace_kind,
            Some(workspace_url),
            &main_frame,
            Some(&temp_downloads),
            DownloadEvent::Requested {
                url: blob_url.clone(),
                destination: &mut dest,
            },
        ));
        assert_eq!(dest, temp_downloads.join("artifact.txt"));

        // 2. Existing file is never overwritten: suffix " (1)" is appended.
        std::fs::write(&dest, b"existing").expect("write existing file");
        let mut dest2 = temp_downloads.join("artifact.txt");
        assert!(apply_workspace_download_event(
            &policy,
            workspace_kind,
            Some(workspace_url),
            &main_frame,
            Some(&temp_downloads),
            DownloadEvent::Requested {
                url: blob_url.clone(),
                destination: &mut dest2,
            },
        ));
        assert_eq!(dest2, temp_downloads.join("artifact (1).txt"));

        // 3. Traversal path, disallowed scheme, and missing OS download_dir are cancelled (false).
        let mut bad_dest = temp_downloads.join("..").join("escape.txt");
        let original_bad = bad_dest.clone();
        assert!(!apply_workspace_download_event(
            &policy,
            workspace_kind,
            Some(workspace_url),
            &main_frame,
            Some(&temp_downloads),
            DownloadEvent::Requested {
                url: Url::parse("https://api.primary.example.invalid/v1/file.txt").unwrap(),
                destination: &mut bad_dest,
            },
        ));
        assert_eq!(bad_dest, original_bad);

        let mut http_dest = temp_downloads.join("report.pdf");
        assert!(!apply_workspace_download_event(
            &policy,
            workspace_kind,
            Some(workspace_url),
            &main_frame,
            Some(&temp_downloads),
            DownloadEvent::Requested {
                url: Url::parse("http://agent.primary.example.invalid/report.pdf").unwrap(),
                destination: &mut http_dest,
            },
        ));

        let mut no_dir_dest = PathBuf::from("report.pdf");
        assert!(!apply_workspace_download_event(
            &policy,
            workspace_kind,
            Some(workspace_url),
            &main_frame,
            None,
            DownloadEvent::Requested {
                url: blob_url.clone(),
                destination: &mut no_dir_dest,
            },
        ));

        // 4. Finished event is acknowledged cleanly.
        assert!(apply_workspace_download_event(
            &policy,
            workspace_kind,
            Some(workspace_url),
            &main_frame,
            Some(&temp_downloads),
            DownloadEvent::Finished {
                url: blob_url,
                path: Some(dest2),
                success: true,
            },
        ));

        let _ = std::fs::remove_dir_all(&temp_downloads);
    }

    #[test]
    fn second_instance_launch_focuses_existing_workspace_without_spawning_duplicate_window() {
        let app = mock_app_with_state();
        let url = Url::parse("https://agent.primary.example.invalid/").unwrap();
        let workspace =
            build_guarded_workspace_window(app.handle(), WORKSPACE_WINDOW_LABEL, PRODUCT_NAME, url)
                .expect("guarded workspace window builds");
        assert_eq!(workspace.label(), WORKSPACE_WINDOW_LABEL);
        assert_eq!(app.webview_windows().len(), 1, "single workspace window");

        assert_eq!(
            handle_second_instance_launch(app.handle()),
            SingleInstanceFocusAction::FocusWorkspaceWindow
        );
        assert_eq!(
            app.webview_windows().len(),
            1,
            "second-instance launch must focus existing workspace without spawning a duplicate"
        );
        assert!(app.get_webview_window(WORKSPACE_WINDOW_LABEL).is_some());

        // Repeated launches continue focusing the single workspace window.
        assert_eq!(
            handle_second_instance_launch(app.handle()),
            SingleInstanceFocusAction::FocusWorkspaceWindow
        );
        assert_eq!(app.webview_windows().len(), 1);
    }

    #[test]
    fn second_instance_launch_focuses_visible_settings_when_workspace_absent() {
        let app = mock_app_with_state();
        let settings_cfg = tauri::utils::config::WindowConfig {
            label: SETTINGS_WINDOW_LABEL.to_string(),
            title: "OneSay Desktop Settings".to_string(),
            visible: true,
            ..Default::default()
        };
        let settings = tauri::WebviewWindowBuilder::from_config(app.handle(), &settings_cfg)
            .expect("settings builder from config")
            .build()
            .expect("settings window builds");
        assert_eq!(settings.label(), SETTINGS_WINDOW_LABEL);
        assert!(app.get_webview_window(WORKSPACE_WINDOW_LABEL).is_none());
        assert!(settings.is_visible().unwrap());

        assert_eq!(
            handle_second_instance_launch(app.handle()),
            SingleInstanceFocusAction::FocusSettingsWindow
        );
        assert!(app.get_webview_window(WORKSPACE_WINDOW_LABEL).is_none());
        assert_eq!(app.webview_windows().len(), 1);
    }

    #[test]
    fn second_instance_launch_reopens_workspace_off_main_thread_when_no_window_visible() {
        let app = mock_app_with_state();
        assert!(app.get_webview_window(WORKSPACE_WINDOW_LABEL).is_none());
        assert!(app.get_webview_window(SETTINGS_WINDOW_LABEL).is_none());

        assert_eq!(
            handle_second_instance_launch(app.handle()),
            SingleInstanceFocusAction::OpenOrFocusWorkspaceWindow
        );

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while app.get_webview_window(WORKSPACE_WINDOW_LABEL).is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for spawn_blocking workspace reopen"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        assert_eq!(app.webview_windows().len(), 1, "single reopened workspace");
        assert_eq!(
            handle_second_instance_launch(app.handle()),
            SingleInstanceFocusAction::FocusWorkspaceWindow
        );
        assert_eq!(
            app.webview_windows().len(),
            1,
            "subsequent launch focuses reopened workspace without duplicating it"
        );
    }

    #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
    #[test]
    fn single_instance_plugin_registers_with_mock_runtime_and_releases_lock() {
        use tauri::plugin::Plugin;

        let plugin = tauri_plugin_single_instance::init::<MockRuntime, _>(|app, _args, _cwd| {
            let _ = handle_second_instance_launch(app);
        });
        assert_eq!(plugin.name(), "single-instance");

        // Use a unique, D-Bus-valid test bundle identifier (no digit-leading segment) so this
        // test never collides with a live OneSay Desktop process on the developer's host.
        let mut context = mock_context(noop_assets());
        context.config_mut().identifier = format!("{APP_BUNDLE_ID}.test.p{}", std::process::id());
        let app = mock_builder()
            .plugin(plugin)
            .build(context)
            .expect("mock app with stock single-instance plugin builds");
        tauri_plugin_single_instance::destroy(&app);
    }

    #[test]
    fn deep_link_plugin_registers_with_mock_runtime() {
        use tauri::plugin::Plugin;

        let plugin = tauri_plugin_deep_link::init::<MockRuntime>();
        assert_eq!(plugin.name(), "deep-link");

        let app = mock_builder()
            .plugin(plugin)
            .build(mock_context(noop_assets()))
            .expect("mock app with stock deep-link plugin builds");
        assert!(app
            .try_state::<tauri_plugin_deep_link::DeepLink<MockRuntime>>()
            .is_some());
    }

    #[test]
    fn second_instance_deep_link_callback_focuses_and_navigates_existing_workspace_without_duplicate(
    ) {
        let app = mock_app_with_state();
        let initial_url = Url::parse("https://agent.primary.example.invalid/").unwrap();
        let workspace = build_guarded_workspace_window(
            app.handle(),
            WORKSPACE_WINDOW_LABEL,
            PRODUCT_NAME,
            initial_url,
        )
        .expect("guarded workspace window builds");
        assert_eq!(app.webview_windows().len(), 1);

        let code = "CodeToken_0123456789abcdef";
        let state = "StateToken_0123456789abcdef";
        let success_link = format!("onesay://auth/callback?code={code}&state={state}");
        assert!(handle_deep_link_cli_args(
            app.handle(),
            &["onesay-desktop", success_link.as_str()],
        ));
        assert_eq!(
            app.webview_windows().len(),
            1,
            "deep-link forwarding must never spawn a duplicate workspace window"
        );
        assert_eq!(
            workspace.url().expect("workspace URL readable").as_str(),
            format!(
                "https://agent.primary.example.invalid/#desktop_auth_code={code}&state={state}"
            )
        );

        // Error callback navigates the same single workspace window to #desktop_auth_error=...
        let error_link = format!("onesay://auth/callback?error=access_denied&state={state}");
        assert!(handle_deep_link_cli_args(
            app.handle(),
            &["onesay-desktop", error_link.as_str()],
        ));
        assert_eq!(app.webview_windows().len(), 1);
        assert_eq!(
            workspace.url().expect("workspace URL readable").as_str(),
            format!(
                "https://agent.primary.example.invalid/#desktop_auth_error=access_denied&state={state}"
            )
        );
    }

    #[test]
    fn second_instance_invalid_deep_link_fails_closed_without_navigating_workspace() {
        let app = mock_app_with_state();
        let initial_url = Url::parse("https://agent.primary.example.invalid/").unwrap();
        let workspace = build_guarded_workspace_window(
            app.handle(),
            WORKSPACE_WINDOW_LABEL,
            PRODUCT_NAME,
            initial_url.clone(),
        )
        .expect("guarded workspace window builds");

        let valid_link =
            "onesay://auth/callback?code=CodeToken_0123456789abcdef&state=StateToken_0123456789abcdef";
        for bad_args in [
            vec!["onesay-desktop", "onesay://evil/path"],
            vec![
                "onesay-desktop",
                "onesay://auth/callback?token=0123456789abcdef&state=StateToken_0123456789abcdef",
            ],
            vec!["onesay-desktop", valid_link, valid_link],
            vec!["onesay-desktop"],
        ] {
            assert!(
                !handle_deep_link_cli_args(app.handle(), &bad_args),
                "expected fail-closed false for args: {bad_args:?}"
            );
            assert_eq!(
                workspace.url().expect("workspace URL readable"),
                initial_url,
                "invalid or absent deep link must never navigate workspace"
            );
            // Normal single-instance focus still focuses the single window without duplicating it.
            assert_eq!(
                handle_second_instance_launch(app.handle()),
                SingleInstanceFocusAction::FocusWorkspaceWindow
            );
            assert_eq!(app.webview_windows().len(), 1);
        }
    }

    #[test]
    fn deep_link_callback_opens_workspace_off_main_thread_for_active_selected_region() {
        let app = mock_app_with_state();
        assert!(app.get_webview_window(WORKSPACE_WINDOW_LABEL).is_none());

        // Switch active region to cell2 to verify multi-region origin binding.
        {
            let state_handle = app.state::<crate::commands::DesktopStateHandle>();
            let mut guard = state_handle.inner.lock().unwrap();
            guard.select_region("cell2").expect("cell2 region selects");
        }

        let code = "Cell2Code_0123456789abcdef";
        let state = "Cell2State_0123456789abcdef";
        let link = format!("onesay://auth/callback?code={code}&state={state}");
        assert_eq!(
            handle_deep_link_callback(app.handle(), &link),
            Ok(DeepLinkDispatchOutcome::OpenedWorkspaceWithCallback)
        );

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while app.get_webview_window(WORKSPACE_WINDOW_LABEL).is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for spawn_blocking deep-link workspace open"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        assert_eq!(app.webview_windows().len(), 1);
        let workspace = app
            .get_webview_window(WORKSPACE_WINDOW_LABEL)
            .expect("workspace window exists");
        assert_eq!(
            workspace.url().expect("workspace URL readable").as_str(),
            format!("https://agent.cell2.example.invalid/#desktop_auth_code={code}&state={state}")
        );
    }

    #[test]
    fn close_policy_minimize_to_tray_hides_workspace_and_single_instance_restores_same_window() {
        let app = mock_app_with_state();
        let _settings = build_mock_settings_window(&app, false);
        let url = Url::parse("https://agent.primary.example.invalid/").unwrap();
        let workspace =
            build_guarded_workspace_window(app.handle(), WORKSPACE_WINDOW_LABEL, PRODUCT_NAME, url)
                .expect("guarded workspace window builds");
        assert_eq!(workspace.label(), WORKSPACE_WINDOW_LABEL);

        {
            let state_handle = app.state::<crate::commands::DesktopStateHandle>();
            let mut guard = state_handle.inner.lock().unwrap();
            guard
                .set_close_action(CloseWindowAction::MinimizeToTray)
                .unwrap();
        }

        // Closing workspace hides it to tray without destroying the workspace window.
        let decision = handle_window_close_request_for_runtime(
            app.handle(),
            WORKSPACE_WINDOW_LABEL,
            std::time::Duration::from_millis(50),
            false,
        );
        assert_eq!(decision, WindowCloseAction::MinimizeToTray);
        assert!(
            app.get_webview_window(WORKSPACE_WINDOW_LABEL).is_some(),
            "minimizing to tray must keep workspace window alive"
        );
        assert!(
            app.state::<crate::tray::TrayRuntimeState>()
                .is_workspace_hidden_to_tray(),
            "workspace must be marked hidden to tray"
        );

        // Single-instance relaunch cleanly restores and focuses the SAME hidden workspace window.
        assert_eq!(
            handle_second_instance_launch(app.handle()),
            SingleInstanceFocusAction::FocusWorkspaceWindow
        );
        assert!(
            !app.state::<crate::tray::TrayRuntimeState>()
                .is_workspace_hidden_to_tray(),
            "single-instance launch must restore workspace from tray"
        );
        assert_eq!(
            app.webview_windows().len(),
            2,
            "restoring from tray must never spawn a duplicate window"
        );
    }

    #[test]
    fn close_policy_ask_emits_prompt_only_to_main_honors_ack_cancel_os_close_and_timeout_fallback()
    {
        use std::sync::{Arc, Mutex};
        use tauri::Listener;

        let app = mock_app_with_state();
        let settings = build_mock_settings_window(&app, false);
        let url = Url::parse("https://agent.primary.example.invalid/").unwrap();
        let workspace =
            build_guarded_workspace_window(app.handle(), WORKSPACE_WINDOW_LABEL, PRODUCT_NAME, url)
                .expect("guarded workspace window builds");

        let settings_received = Arc::new(Mutex::new(
            Vec::<crate::tray::ClosePromptRequestPayload>::new(),
        ));
        let settings_received_clone = settings_received.clone();
        settings.listen(crate::tray::TRAY_EVENT_CLOSE_REQUESTED, move |event| {
            if let Ok(payload) =
                serde_json::from_str::<crate::tray::ClosePromptRequestPayload>(event.payload())
            {
                settings_received_clone.lock().unwrap().push(payload);
            }
        });

        let workspace_received = Arc::new(Mutex::new(Vec::<String>::new()));
        let workspace_received_clone = workspace_received.clone();
        workspace.listen(crate::tray::TRAY_EVENT_CLOSE_REQUESTED, move |event| {
            workspace_received_clone
                .lock()
                .unwrap()
                .push(event.payload().to_string());
        });

        // 1. Ask mode opens local settings prompt, emits desktop://close-requested STRICTLY to
        //    "main" (0 events delivered to remote "workspace"), prevents close, and ack prevents
        //    the fallback timer from hiding the workspace.
        let mut prevented = false;
        let decision = handle_window_close_request_with_hook(
            app.handle(),
            WORKSPACE_WINDOW_LABEL,
            std::time::Duration::from_millis(60),
            false,
            || prevented = true,
        );
        assert_eq!(decision, WindowCloseAction::PromptCloseConfirmation);
        assert!(prevented);
        let tray_state = app.state::<crate::tray::TrayRuntimeState>();
        assert!(tray_state.is_prompt_active());
        assert_eq!(tray_state.ack_close_prompt(), 1);

        std::thread::sleep(std::time::Duration::from_millis(120));
        assert!(
            !tray_state.is_workspace_hidden_to_tray(),
            "acknowledged close prompt must not trigger fallback hide"
        );
        {
            let events = settings_received.lock().unwrap();
            assert_eq!(
                events.len(),
                1,
                "local main settings window must receive 1 close prompt"
            );
            assert_eq!(events[0].seq, 1);
        }
        {
            let ws_events = workspace_received.lock().unwrap();
            assert_eq!(
                ws_events.len(),
                0,
                "remote workspace window must NEVER receive desktop://close-requested"
            );
        }

        // 2. Canceling the prompt clears active prompt state and keeps workspace open.
        crate::tray::cancel_close_prompt_for_runtime(app.handle());
        assert!(!tray_state.is_prompt_active());
        assert!(!tray_state.is_workspace_hidden_to_tray());

        // 3. Closing settings window via OS titlebar while an UNACKNOWLEDGED prompt is open
        //    finishes the prompt immediately so the 60ms fallback timer NEVER mis-hides workspace,
        //    and a subsequent stale cancel_close_prompt_for_runtime is strictly a no-op.
        let decision_os_close = handle_window_close_request_for_runtime(
            app.handle(),
            WORKSPACE_WINDOW_LABEL,
            std::time::Duration::from_millis(50),
            false,
        );
        assert_eq!(
            decision_os_close,
            WindowCloseAction::PromptCloseConfirmation
        );
        assert!(tray_state.is_prompt_active());
        let hide_decision = handle_window_close_request_for_runtime(
            app.handle(),
            SETTINGS_WINDOW_LABEL,
            std::time::Duration::from_millis(50),
            false,
        );
        assert_eq!(hide_decision, WindowCloseAction::HideSettingsWindow);
        assert!(!tray_state.is_prompt_active());
        std::thread::sleep(std::time::Duration::from_millis(110));
        assert!(
            !tray_state.is_workspace_hidden_to_tray(),
            "closing settings via OS titlebar must disarm the fallback timer"
        );
        crate::tray::cancel_close_prompt_for_runtime(app.handle());
        assert!(!tray_state.is_prompt_active());

        // 4. Without frontend ack (and without OS settings close), the fallback timer safely
        //    minimizes workspace to tray.
        let decision2 = handle_window_close_request_for_runtime(
            app.handle(),
            WORKSPACE_WINDOW_LABEL,
            std::time::Duration::from_millis(40),
            false,
        );
        assert_eq!(decision2, WindowCloseAction::PromptCloseConfirmation);
        assert!(tray_state.is_prompt_active());

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !tray_state.is_workspace_hidden_to_tray() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for unacknowledged close fallback to minimize to tray"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!tray_state.is_prompt_active());
        assert_eq!(
            workspace_received.lock().unwrap().len(),
            0,
            "remote workspace window must remain isolated across all close prompts"
        );

        // Single-instance launch restores workspace cleanly from the fallback-minimized tray state.
        assert_eq!(
            handle_second_instance_launch(app.handle()),
            SingleInstanceFocusAction::FocusWorkspaceWindow
        );
        assert!(!tray_state.is_workspace_hidden_to_tray());
    }

    #[test]
    fn close_policy_ask_uses_compact_standalone_dialog_when_settings_hidden_and_restores_chrome_on_exit_paths(
    ) {
        use std::sync::{Arc, Mutex};
        use tauri::Listener;

        let app = mock_app_with_state();
        let settings = build_mock_settings_window(&app, false);
        let url = Url::parse("https://agent.primary.example.invalid/").unwrap();
        let workspace =
            build_guarded_workspace_window(app.handle(), WORKSPACE_WINDOW_LABEL, PRODUCT_NAME, url)
                .expect("guarded workspace window builds");

        let close_events = Arc::new(Mutex::new(
            Vec::<crate::tray::ClosePromptRequestPayload>::new(),
        ));
        let close_events_clone = close_events.clone();
        settings.listen(crate::tray::TRAY_EVENT_CLOSE_REQUESTED, move |event| {
            if let Ok(payload) =
                serde_json::from_str::<crate::tray::ClosePromptRequestPayload>(event.payload())
            {
                close_events_clone.lock().unwrap().push(payload);
            }
        });

        let open_settings_events = Arc::new(Mutex::new(0usize));
        let open_settings_events_clone = open_settings_events.clone();
        settings.listen(crate::tray::TRAY_EVENT_OPEN_SETTINGS, move |_event| {
            *open_settings_events_clone.lock().unwrap() += 1;
        });

        let dismissed_events = Arc::new(Mutex::new(0usize));
        let dismissed_events_clone = dismissed_events.clone();
        settings.listen(crate::tray::TRAY_EVENT_CLOSE_DISMISSED, move |_event| {
            *dismissed_events_clone.lock().unwrap() += 1;
        });

        let workspace_events = Arc::new(Mutex::new(0usize));
        let workspace_events_clone = workspace_events.clone();
        workspace.listen(crate::tray::TRAY_EVENT_CLOSE_REQUESTED, move |_event| {
            *workspace_events_clone.lock().unwrap() += 1;
        });
        let workspace_dismissed_events = Arc::new(Mutex::new(0usize));
        let workspace_dismissed_events_clone = workspace_dismissed_events.clone();
        workspace.listen(crate::tray::TRAY_EVENT_CLOSE_DISMISSED, move |_event| {
            *workspace_dismissed_events_clone.lock().unwrap() += 1;
        });

        let tray_state = app.state::<crate::tray::TrayRuntimeState>();

        // 1. Closing workspace while Settings is hidden prepares compact standalone chrome
        //    WITHOUT revealing the compact dialog window until the frontend commits and acks.
        let seq1 = crate::tray::request_close_confirmation_with_visibility_for_runtime(
            app.handle(),
            false,
            std::time::Duration::from_millis(80),
        );
        assert_eq!(seq1, 1);
        assert!(tray_state.is_prompt_active());
        assert!(tray_state.is_compact_close_prompt_active());
        assert!(
            !tray_state.is_compact_close_prompt_revealed(),
            "compact dialog must stay hidden until standalone DOM is committed and acked"
        );
        {
            let events = close_events.lock().unwrap();
            assert_eq!(events.len(), 1);
            assert!(!events[0].settings_was_visible);
        }

        // 2. Stale/mismatched seq ack is rejected and does NOT reveal the compact dialog;
        //    matching seq ack reveals it and disarms fallback.
        assert_eq!(
            crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(99)),
            0
        );
        assert!(!tray_state.is_compact_close_prompt_revealed());
        assert_eq!(
            crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(1)),
            1
        );
        assert!(tray_state.is_compact_close_prompt_active());
        assert!(tray_state.is_compact_close_prompt_revealed());
        std::thread::sleep(std::time::Duration::from_millis(120));
        assert!(!tray_state.is_workspace_hidden_to_tray());

        // 3. Cancel hides the compact dialog, restores Settings chrome, and emits close-dismissed.
        let before_dismiss = *dismissed_events.lock().unwrap();
        crate::tray::cancel_close_prompt_for_runtime(app.handle());
        assert!(!tray_state.is_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_revealed());
        assert_eq!(*dismissed_events.lock().unwrap(), before_dismiss + 1);
        // Late ack after dismissal is strictly a no-op and never re-reveals Settings.
        assert_eq!(
            crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(1)),
            1
        );
        assert!(!tray_state.is_compact_close_prompt_revealed());

        // 4. Minimize to tray from compact prompt hides workspace & prompt, restores chrome,
        //    and emits close-dismissed.
        assert_eq!(
            crate::tray::request_close_confirmation_with_visibility_for_runtime(
                app.handle(),
                false,
                std::time::Duration::from_millis(80),
            ),
            2
        );
        assert_eq!(
            crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(2)),
            2
        );
        assert!(tray_state.is_compact_close_prompt_active());
        assert!(tray_state.is_compact_close_prompt_revealed());
        let before_min = *dismissed_events.lock().unwrap();
        crate::tray::hide_workspace_to_tray_for_runtime(app.handle(), true);
        assert!(tray_state.is_workspace_hidden_to_tray());
        assert!(!tray_state.is_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_revealed());
        assert_eq!(*dismissed_events.lock().unwrap(), before_min + 1);

        // Restore workspace for remaining checks.
        assert_eq!(
            handle_second_instance_launch(app.handle()),
            SingleInstanceFocusAction::FocusWorkspaceWindow
        );

        // 5. OS close (Alt+F4) on compact dialog hides it, disarms prompt, restores chrome,
        //    and emits close-dismissed.
        assert_eq!(
            crate::tray::request_close_confirmation_with_visibility_for_runtime(
                app.handle(),
                false,
                std::time::Duration::from_millis(80),
            ),
            3
        );
        assert_eq!(
            crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(3)),
            3
        );
        let before_os_close = *dismissed_events.lock().unwrap();
        assert_eq!(
            handle_window_close_request_for_runtime(
                app.handle(),
                SETTINGS_WINDOW_LABEL,
                std::time::Duration::from_millis(80),
                false,
            ),
            WindowCloseAction::HideSettingsWindow
        );
        assert!(!tray_state.is_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_revealed());
        assert_eq!(*dismissed_events.lock().unwrap(), before_os_close + 1);

        // 6. Opening Settings via tray (emit_open_event = false) emits close-dismissed WITHOUT
        //    double-emitting TRAY_EVENT_OPEN_SETTINGS; direct focus_settings_window_for_runtime
        //    emits both close-dismissed and open-settings.
        assert_eq!(
            crate::tray::request_close_confirmation_with_visibility_for_runtime(
                app.handle(),
                false,
                std::time::Duration::from_millis(80),
            ),
            4
        );
        assert_eq!(
            crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(4)),
            4
        );
        let before_tray_open = *open_settings_events.lock().unwrap();
        let before_tray_dismiss = *dismissed_events.lock().unwrap();
        assert!(
            crate::tray::focus_settings_window_for_runtime_with_event(app.handle(), false)
                .is_some()
        );
        assert!(!tray_state.is_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_active());
        assert_eq!(*open_settings_events.lock().unwrap(), before_tray_open);
        assert_eq!(*dismissed_events.lock().unwrap(), before_tray_dismiss + 1);

        assert_eq!(
            crate::tray::request_close_confirmation_with_visibility_for_runtime(
                app.handle(),
                false,
                std::time::Duration::from_millis(80),
            ),
            5
        );
        assert_eq!(
            crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(5)),
            5
        );
        let before_direct_open = *open_settings_events.lock().unwrap();
        assert!(crate::tray::focus_settings_window_for_runtime(app.handle()).is_some());
        assert!(!tray_state.is_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_active());
        assert_eq!(
            *open_settings_events.lock().unwrap(),
            before_direct_open + 1
        );

        // 7. QuickNewChat (open_or_focus_workspace_window_blocking_for_runtime) and OAuth deep-link
        //    callback (handle_deep_link_callback) both dismiss an active always-on-top compact prompt.
        assert_eq!(
            crate::tray::request_close_confirmation_with_visibility_for_runtime(
                app.handle(),
                false,
                std::time::Duration::from_millis(80),
            ),
            6
        );
        assert_eq!(
            crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(6)),
            6
        );
        assert!(tray_state.is_compact_close_prompt_active());
        let before_qnc_dismiss = *dismissed_events.lock().unwrap();
        open_or_focus_workspace_window_blocking_for_runtime(
            app.handle().clone(),
            WORKSPACE_WINDOW_LABEL.to_string(),
            PRODUCT_NAME.to_string(),
            Url::parse("https://agent.primary.example.invalid/?intent=new_chat").unwrap(),
            true,
        )
        .expect("QuickNewChat focuses existing workspace");
        assert!(!tray_state.is_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_active());
        assert_eq!(*dismissed_events.lock().unwrap(), before_qnc_dismiss + 1);

        assert_eq!(
            crate::tray::request_close_confirmation_with_visibility_for_runtime(
                app.handle(),
                false,
                std::time::Duration::from_millis(80),
            ),
            7
        );
        assert_eq!(
            crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(7)),
            7
        );
        assert!(tray_state.is_compact_close_prompt_active());
        let before_dl_dismiss = *dismissed_events.lock().unwrap();
        let link = "onesay://auth/callback?code=CompactCloseCode_0123456789abc&state=CompactCloseState_0123456789abc";
        assert!(handle_deep_link_cli_args(
            app.handle(),
            &["onesay-desktop", link],
        ));
        assert!(!tray_state.is_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_active());
        assert_eq!(*dismissed_events.lock().unwrap(), before_dl_dismiss + 1);

        // 8. WebView crash recovery on `"main"` while compact close prompt is active clears
        //    compact/prompt state so `"main"` does not desync or pop up as full Settings.
        assert_eq!(
            crate::tray::request_close_confirmation_with_visibility_for_runtime(
                app.handle(),
                false,
                std::time::Duration::from_millis(80),
            ),
            8
        );
        assert_eq!(
            crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(8)),
            8
        );
        assert!(tray_state.is_compact_close_prompt_active());
        assert!(crate::tray::clear_compact_close_prompt_for_recovery(
            app.handle()
        ));
        assert!(!tray_state.is_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_revealed());

        // 9. When Settings is ALREADY visible, closing workspace opens modal prompt on Settings
        //    (settings_was_visible == true, compact mode stays false).
        assert_eq!(
            handle_window_close_request_for_runtime(
                app.handle(),
                WORKSPACE_WINDOW_LABEL,
                std::time::Duration::from_millis(80),
                false,
            ),
            WindowCloseAction::PromptCloseConfirmation
        );
        assert!(!tray_state.is_compact_close_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_revealed());
        {
            let events = close_events.lock().unwrap();
            assert!(events.last().unwrap().settings_was_visible);
        }
        assert_eq!(
            crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(9)),
            9
        );
        crate::tray::cancel_close_prompt_for_runtime(app.handle());
        assert!(!tray_state.is_prompt_active());
        assert_eq!(
            *workspace_events.lock().unwrap(),
            0,
            "remote workspace must NEVER receive desktop://close-requested"
        );
        assert_eq!(
            *workspace_dismissed_events.lock().unwrap(),
            0,
            "remote workspace must NEVER receive desktop://close-dismissed"
        );
    }

    /// DR-340 (audit h126 web-ui P3): the ack-timeout fallback decides and hides under one
    /// `close_prompt_lock` hold. The hook runs where the old fallback had its window: after the
    /// unlocked `should_fallback_minimize(seq)` read and before the hide. An ack (which reveals
    /// the compact dialog), a cancel or a newer close request injected there must win.
    #[test]
    fn close_prompt_fallback_rechecks_under_the_lock_so_an_ack_between_check_and_hide_wins() {
        use std::sync::{Arc, Mutex};
        use tauri::Listener;

        let app = mock_app_with_state();
        let settings = build_mock_settings_window(&app, false);
        let url = Url::parse("https://agent.primary.example.invalid/").unwrap();
        let _workspace =
            build_guarded_workspace_window(app.handle(), WORKSPACE_WINDOW_LABEL, PRODUCT_NAME, url)
                .expect("guarded workspace window builds");
        let dismissed_events = Arc::new(Mutex::new(0usize));
        let dismissed_events_clone = dismissed_events.clone();
        settings.listen(crate::tray::TRAY_EVENT_CLOSE_DISMISSED, move |_event| {
            *dismissed_events_clone.lock().unwrap() += 1;
        });
        let dismissed = || *dismissed_events.lock().unwrap();
        let tray_state = app.state::<crate::tray::TrayRuntimeState>();
        // Each prompt's own timer is parked past the test; the test drives the fallback itself.
        let parked = std::time::Duration::from_secs(600);

        // 1. The ack lands between the fallback's check and its hide: the compact dialog it just
        //    revealed stays shown, the workspace stays out of the tray, nothing is dismissed.
        let seq1 = crate::tray::request_close_confirmation_with_visibility_for_runtime(
            app.handle(),
            false,
            parked,
        );
        assert!(tray_state.is_compact_close_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_revealed());
        let mut ack_injected = false;
        let hid = crate::tray::fallback_minimize_unacknowledged_close_prompt_with_hook(
            app.handle(),
            seq1,
            || {
                ack_injected = true;
                assert_eq!(
                    crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(seq1)),
                    seq1
                );
            },
        );
        assert!(
            ack_injected,
            "the unacknowledged prompt passed the unlocked check"
        );
        assert!(!hid, "the fallback stands down after the injected ack");
        assert!(!tray_state.is_workspace_hidden_to_tray());
        assert!(tray_state.is_prompt_active());
        assert!(tray_state.is_compact_close_prompt_active());
        assert!(
            tray_state.is_compact_close_prompt_revealed(),
            "the revealed compact dialog is never hidden again by a stale fallback"
        );
        assert_eq!(dismissed(), 0);
        crate::tray::cancel_close_prompt_for_runtime(app.handle());
        assert!(!tray_state.is_prompt_active());
        assert_eq!(dismissed(), 1);

        // 2. A cancel lands between check and hide: the workspace the user kept stays open.
        let seq2 = crate::tray::request_close_confirmation_with_visibility_for_runtime(
            app.handle(),
            false,
            parked,
        );
        let hid = crate::tray::fallback_minimize_unacknowledged_close_prompt_with_hook(
            app.handle(),
            seq2,
            || crate::tray::cancel_close_prompt_for_runtime(app.handle()),
        );
        assert!(!hid);
        assert!(!tray_state.is_workspace_hidden_to_tray());
        assert!(!tray_state.is_prompt_active());
        assert_eq!(dismissed(), 2, "only the cancel's own close-dismissed");

        // 3. A newer close request lands between check and hide: the older timer stands down and
        //    the newer prompt stays; the newer one, still unacknowledged, then does fall back.
        let seq3 = crate::tray::request_close_confirmation_with_visibility_for_runtime(
            app.handle(),
            false,
            parked,
        );
        let mut seq4 = 0;
        let hid = crate::tray::fallback_minimize_unacknowledged_close_prompt_with_hook(
            app.handle(),
            seq3,
            || {
                seq4 = crate::tray::request_close_confirmation_with_visibility_for_runtime(
                    app.handle(),
                    false,
                    parked,
                );
            },
        );
        assert!(!hid);
        assert_eq!(seq4, seq3 + 1);
        assert!(tray_state.is_prompt_active());
        assert!(!tray_state.is_workspace_hidden_to_tray());
        assert_eq!(dismissed(), 2);
        let hid = crate::tray::fallback_minimize_unacknowledged_close_prompt_with_hook(
            app.handle(),
            seq4,
            || {},
        );
        assert!(hid, "an unacknowledged prompt still falls back to the tray");
        assert!(tray_state.is_workspace_hidden_to_tray());
        assert!(!tray_state.is_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_active());
        assert!(!tray_state.is_compact_close_prompt_revealed());
        assert_eq!(dismissed(), 3);

        // 4. A prompt acknowledged before its timer stands down at the unlocked read: the hook
        //    never runs and nothing moves.
        assert_eq!(
            handle_second_instance_launch(app.handle()),
            SingleInstanceFocusAction::FocusWorkspaceWindow
        );
        let seq5 = crate::tray::request_close_confirmation_with_visibility_for_runtime(
            app.handle(),
            false,
            parked,
        );
        assert_eq!(
            crate::tray::ack_close_prompt_for_runtime(app.handle(), Some(seq5)),
            seq5
        );
        let mut hook_ran = false;
        let hid = crate::tray::fallback_minimize_unacknowledged_close_prompt_with_hook(
            app.handle(),
            seq5,
            || hook_ran = true,
        );
        assert!(!hid);
        assert!(!hook_ran);
        assert!(tray_state.is_compact_close_prompt_revealed());
        assert!(!tray_state.is_workspace_hidden_to_tray());
        crate::tray::cancel_close_prompt_for_runtime(app.handle());
        assert!(!tray_state.is_prompt_active());
    }

    #[test]
    fn close_policy_minimize_to_tray_restores_same_workspace_on_deep_link_callback() {
        let app = mock_app_with_state();
        let _settings = build_mock_settings_window(&app, false);
        let initial_url = Url::parse("https://agent.primary.example.invalid/").unwrap();
        let workspace = build_guarded_workspace_window(
            app.handle(),
            WORKSPACE_WINDOW_LABEL,
            PRODUCT_NAME,
            initial_url,
        )
        .expect("guarded workspace window builds");

        {
            let state_handle = app.state::<crate::commands::DesktopStateHandle>();
            let mut guard = state_handle.inner.lock().unwrap();
            guard
                .set_close_action(CloseWindowAction::MinimizeToTray)
                .unwrap();
        }

        // Minimize workspace to tray.
        let mut prevented = false;
        let decision = handle_window_close_request_with_hook(
            app.handle(),
            WORKSPACE_WINDOW_LABEL,
            std::time::Duration::from_millis(50),
            false,
            || prevented = true,
        );
        assert_eq!(decision, WindowCloseAction::MinimizeToTray);
        assert!(prevented);
        let tray_state = app.state::<crate::tray::TrayRuntimeState>();
        assert!(tray_state.is_workspace_hidden_to_tray());

        // Delivering a validated onesay://auth/callback deep link restores and navigates the SAME
        // hidden workspace window without spawning any duplicate window.
        let code = "TrayDeepLinkCode_0123456789abcdef";
        let state = "TrayDeepLinkState_0123456789abcdef";
        let link = format!("onesay://auth/callback?code={code}&state={state}");
        assert!(handle_deep_link_cli_args(
            app.handle(),
            &["onesay-desktop", link.as_str()],
        ));
        assert!(
            !tray_state.is_workspace_hidden_to_tray(),
            "deep-link callback must restore workspace out of tray-hidden state"
        );
        assert_eq!(
            app.webview_windows().len(),
            2,
            "deep-link restore from tray must never duplicate the workspace window"
        );
        assert_eq!(
            workspace.url().expect("workspace URL readable").as_str(),
            format!(
                "https://agent.primary.example.invalid/#desktop_auth_code={code}&state={state}"
            )
        );
    }

    #[test]
    fn close_policy_quit_and_explicit_tray_quit_override_always_exit() {
        // 1. With no visible settings window, Quit resolves directly to ExitApp.
        let app_no_settings = mock_app_with_state();
        let url = Url::parse("https://agent.primary.example.invalid/").unwrap();
        let _workspace = build_guarded_workspace_window(
            app_no_settings.handle(),
            WORKSPACE_WINDOW_LABEL,
            PRODUCT_NAME,
            url.clone(),
        )
        .expect("guarded workspace window builds");
        {
            let state_handle = app_no_settings.state::<crate::commands::DesktopStateHandle>();
            let mut guard = state_handle.inner.lock().unwrap();
            guard.set_close_action(CloseWindowAction::Quit).unwrap();
        }
        assert_eq!(
            handle_window_close_request_for_runtime(
                app_no_settings.handle(),
                WORKSPACE_WINDOW_LABEL,
                std::time::Duration::from_millis(50),
                false,
            ),
            WindowCloseAction::ExitApp
        );

        // 2. With settings window visible, Quit allows workspace close while settings stays open;
        //    explicit tray quit flag ALWAYS overrides to ExitApp under Ask / MinimizeToTray / Quit.
        let app = mock_app_with_state();
        let _settings = build_mock_settings_window(&app, true);
        let _workspace2 =
            build_guarded_workspace_window(app.handle(), WORKSPACE_WINDOW_LABEL, PRODUCT_NAME, url)
                .expect("guarded workspace window builds");
        {
            let state_handle = app.state::<crate::commands::DesktopStateHandle>();
            let mut guard = state_handle.inner.lock().unwrap();
            guard.set_close_action(CloseWindowAction::Quit).unwrap();
        }
        assert_eq!(
            handle_window_close_request_for_runtime(
                app.handle(),
                WORKSPACE_WINDOW_LABEL,
                std::time::Duration::from_millis(50),
                false,
            ),
            WindowCloseAction::AllowClose
        );

        let _ = app.state::<crate::tray::TrayRuntimeState>().mark_quitting();
        for policy in CloseWindowAction::all() {
            {
                let state_handle = app.state::<crate::commands::DesktopStateHandle>();
                let mut guard = state_handle.inner.lock().unwrap();
                guard.set_close_action(policy).unwrap();
            }
            assert_eq!(
                handle_window_close_request_for_runtime(
                    app.handle(),
                    WORKSPACE_WINDOW_LABEL,
                    std::time::Duration::from_millis(50),
                    false,
                ),
                WindowCloseAction::ExitApp
            );
        }
    }

    #[test]
    fn notification_click_focuses_single_workspace_window_and_records_target_once() {
        let app = mock_app_with_state();
        let _settings = build_mock_settings_window(&app, false);
        let url = Url::parse("https://agent.primary.example.invalid/").unwrap();
        let _workspace =
            build_guarded_workspace_window(app.handle(), WORKSPACE_WINDOW_LABEL, PRODUCT_NAME, url)
                .expect("guarded workspace window builds");

        // Hide workspace to tray first to prove notification click wakes the SAME window.
        crate::tray::hide_workspace_to_tray_for_runtime(app.handle(), false);
        assert!(app
            .state::<crate::tray::TrayRuntimeState>()
            .is_workspace_hidden_to_tray());

        let target = crate::notification_delivery::NotificationTarget::Approval(
            crate::notification_delivery::ApprovalNotificationTarget {
                request_id: "apr_0001".to_string(),
                root_session_id: Some("sess_0001".to_string()),
                agent_id: Some("agent_default".to_string()),
            },
        );
        let action = crate::notification_delivery::activate_notification_target_for_runtime(
            app.handle(),
            Some(&target),
        );
        assert_eq!(action, SingleInstanceFocusAction::FocusWorkspaceWindow);
        assert!(
            !app.state::<crate::tray::TrayRuntimeState>()
                .is_workspace_hidden_to_tray(),
            "clicking notification must wake hidden workspace from tray"
        );
        assert_eq!(
            app.webview_windows().len(),
            2,
            "clicking notification must never duplicate workspace or settings windows"
        );

        let activation = app.state::<crate::notification_delivery::ActivationState>();
        assert_eq!(activation.take("approval"), Some(target));
        assert!(activation.take("approval").is_none());
    }

    #[test]
    fn webview_recovery_rebuilds_workspace_through_endpoint_guard_and_respects_quitting() {
        let app = mock_app_with_state();
        let _settings = build_mock_settings_window(&app, false);

        // 1. Simulate a crashed workspace window torn down on browser-process exit: recovery
        //    rebuilds `"workspace"` exclusively via EndpointGuard + build_guarded_workspace_window.
        let mut reinstall_calls = 0usize;
        let cfg = crate::webview_recovery::WebViewRecoveryConfig {
            max_attempts: 2,
            base_retry_delay_ms: 1,
            max_retry_delay_ms: 5,
        };
        crate::webview_recovery::recover_window_for_runtime(
            app.handle(),
            WORKSPACE_WINDOW_LABEL,
            crate::webview_recovery::WebViewExitKind::RenderProcessExited,
            cfg,
            |_win| {
                reinstall_calls += 1;
                Ok(())
            },
        )
        .expect("workspace recovery succeeds via EndpointGuard");

        assert_eq!(reinstall_calls, 1);
        assert_eq!(
            app.webview_windows().len(),
            2,
            "workspace recovery must produce exactly one workspace + one settings window"
        );
        let rebuilt = app
            .get_webview_window(WORKSPACE_WINDOW_LABEL)
            .expect("rebuilt workspace window exists");
        assert_eq!(
            rebuilt.url().expect("rebuilt URL readable").as_str(),
            "https://agent.primary.example.invalid/"
        );

        let snap = app
            .state::<crate::webview_recovery::WebViewRecoveryState>()
            .snapshot();
        assert_eq!(snap.total_incidents, 1);
        assert_eq!(snap.successful_recoveries, 1);
        assert_eq!(snap.failed_recoveries, 0);
        assert_eq!(
            snap.last_outcome,
            crate::webview_recovery::RecoveryOutcome::Recovered
        );
        assert!(!crate::webview_recovery::is_active());

        // 2. When reinstall hook fails on every retry, recovery exhausts cleanly and sanitizes errors.
        let app_fail = mock_app_with_state();
        let _settings_fail = build_mock_settings_window(&app_fail, false);
        let fail_cfg = crate::webview_recovery::WebViewRecoveryConfig {
            max_attempts: 1,
            base_retry_delay_ms: 1,
            max_retry_delay_ms: 5,
        };
        let mut fail_attempts = 0usize;
        let err = crate::webview_recovery::recover_window_for_runtime(
            app_fail.handle(),
            WORKSPACE_WINDOW_LABEL,
            crate::webview_recovery::WebViewExitKind::RenderProcessUnresponsive,
            fail_cfg,
            |_win| {
                fail_attempts += 1;
                Err("hook failed at https://agent.example.com/?token=secretToken999".to_string())
            },
        )
        .expect_err("persistent hook failure must exhaust recovery");
        assert!(err.contains("hook failed"));
        assert_eq!(fail_attempts, 1);
        let fail_snap = app_fail
            .state::<crate::webview_recovery::WebViewRecoveryState>()
            .snapshot();
        assert_eq!(fail_snap.failed_recoveries, 1);
        assert_eq!(
            fail_snap.last_outcome,
            crate::webview_recovery::RecoveryOutcome::Exhausted
        );
        let diag_err = fail_snap.last_error.as_deref().unwrap_or("");
        assert!(!diag_err.contains("secretToken999"));
        assert!(!diag_err.contains("https://agent.example.com"));

        // 3. Once explicit quit begins, recovery must skip rebuilding.
        app.state::<crate::tray::TrayRuntimeState>().mark_quitting();
        crate::webview_recovery::recover_window_for_runtime(
            app.handle(),
            WORKSPACE_WINDOW_LABEL,
            crate::webview_recovery::WebViewExitKind::BrowserProcessFailed,
            cfg,
            |_win| {
                reinstall_calls += 1;
                Ok(())
            },
        )
        .expect("quitting skips recovery cleanly");
        assert_eq!(reinstall_calls, 1);
        assert_eq!(
            app.state::<crate::webview_recovery::WebViewRecoveryState>()
                .snapshot()
                .last_outcome,
            crate::webview_recovery::RecoveryOutcome::SkippedQuitting
        );
    }

    #[test]
    fn stock_tauri_plugin_store_roundtrips_desktop_preferences_with_rust_bound_install_id() {
        let app = mock_app_with_state();
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "onesay-tauri-store-test-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ));

        let prefs = crate::desktop_prefs::DesktopPreferences {
            schema_version: crate::desktop_prefs::PREFERENCES_SCHEMA_VERSION,
            install_id: Some("0123456789abcdef0123456789abcdef".to_string()),
            region_id: Some("cell2".to_string()),
            close_action: CloseWindowAction::MinimizeToTray,
            computer_use_enabled: true,
        };
        crate::desktop_prefs::tauri_store::save_in_dir(app.handle(), &dir, &prefs)
            .expect("tauri-plugin-store saves preferences");

        let loaded_via_plugin = crate::desktop_prefs::tauri_store::load_in_dir(app.handle(), &dir);
        assert_eq!(loaded_via_plugin, prefs);

        let loaded_via_headless =
            crate::desktop_prefs::DesktopPreferencesStore::in_dir(&dir).load();
        assert_eq!(loaded_via_headless, prefs);

        // Subsequent disk write via DesktopPreferencesStore must be picked up by
        // tauri_store::load_in_dir (store.reload() refreshes the cached in-memory Store).
        crate::desktop_prefs::DesktopPreferencesStore::in_dir(&dir)
            .save_region_choice("primary")
            .expect("headless region save succeeds");
        let reloaded_via_plugin =
            crate::desktop_prefs::tauri_store::load_in_dir(app.handle(), &dir);
        assert_eq!(reloaded_via_plugin.region_id.as_deref(), Some("primary"));
        assert_eq!(reloaded_via_plugin.install_id, prefs.install_id);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_registers_stock_notification_log_store_autostart_plugins_and_recovery_exit_guard() {
        let source = include_str!("lib.rs");
        let run_fn = source
            .split(concat!(
                "#[cfg(feature = \"tauri-shell\")]\npub fn ",
                "run()"
            ))
            .nth(1)
            .and_then(|rest| rest.split("\n/// Headless startup").next())
            .expect("tauri-shell run() exists");

        let single_pos = run_fn
            .find(concat!("tauri_plugin_single_instance::", "init("))
            .expect("single-instance registered");
        for needle in [
            concat!("tauri_plugin_notification::", "init()"),
            concat!("tauri_plugin_log::", "Builder::new()"),
            concat!("tauri_plugin_store::", "Builder::default()"),
            concat!("tauri_plugin_autostart::", "init("),
        ] {
            let pos = run_fn
                .find(needle)
                .unwrap_or_else(|| panic!("run() must register {needle}"));
            assert!(
                single_pos < pos,
                "tauri-plugin-single-instance must precede {needle}"
            );
        }
        assert!(
            run_fn.contains(concat!("webview_recovery::", "is_active()")),
            "ExitRequested must prevent exit while WebView2 recovery is active"
        );
    }

    #[test]
    fn computer_use_gate_prompt_and_submit_approval_decision_full_lifecycle() {
        use crate::approval_gate::{
            ApprovalDecision, ApprovalRequestInput, ApprovalStatus, HighRiskActionKind,
        };
        use crate::commands::{
            submit_approval_decision_for_runtime, SubmitApprovalDecisionRequest,
        };
        use crate::computer_use_host::approval::{
            deny_open_and_cancel, ComputerUseApprovals, GatePrompt,
        };
        use crate::computer_use_host::frames::OutboundFrame;
        use crate::computer_use_host::relay::ApprovalCardRequest;
        use crate::computer_use_host::session::ApprovalPrompt;

        let app = mock_app_with_state();
        let _settings = build_mock_settings_window(&app, true);
        app.manage(ComputerUseApprovals::default());

        let sample_card = || ApprovalCardRequest {
            cloud_id: "c-1".into(),
            method: "click".into(),
            params_canonical: r#"{"element_id":"uia-1","observation_id":"observation-1"}"#.into(),
            canonical_app_id: "process:c:/windows/notepad.exe".into(),
            display_name: "Notepad".into(),
            evidence_path: Some("c:/windows/notepad.exe".into()),
            risk: "medium".into(),
            warning: String::new(),
            element: Some("Save (Button)".into()),
        };

        // 1. While action_running is true, submit_approval_decision refuses even a non-CU card.
        {
            let state = app.state::<crate::commands::DesktopStateHandle>();
            let shell_req = state
                .inner
                .lock()
                .unwrap()
                .approval_gate
                .create_request(
                    ApprovalRequestInput {
                        action_kind: HighRiskActionKind::ShellCommand,
                        action_summary: "Run check".into(),
                        target_resource: "/workspace".into(),
                        payload_canonical: "{}".into(),
                        ttl_ms: Some(30_000),
                    },
                    1_000,
                )
                .unwrap();
            let approvals = app.state::<ComputerUseApprovals>();
            approvals.set_action_running(true);
            let refused = submit_approval_decision_for_runtime(
                app.handle(),
                &state,
                SubmitApprovalDecisionRequest {
                    request_id: shell_req.request_id.clone(),
                    nonce: shell_req.nonce.clone(),
                    decision: ApprovalDecision::Approve,
                },
            );
            assert!(
                refused.is_err(),
                "decisions must be refused while action_running is true"
            );
            approvals.set_action_running(false);
            let non_cu_grant = submit_approval_decision_for_runtime(
                app.handle(),
                &state,
                SubmitApprovalDecisionRequest {
                    request_id: shell_req.request_id,
                    nonce: shell_req.nonce,
                    decision: ApprovalDecision::Approve,
                },
            )
            .expect("non-CU decision succeeds once action ends");
            assert!(non_cu_grant.is_some(), "non-CU approval returns its grant");
        }

        // 2. Approve path: GatePrompt creates card, submit_approval_decision returns Ok(None) (grant stays inside host),
        //    GatePrompt spends the single-use grant and emits exactly one cu.consent { decision: "approve" }.
        let handle = app.handle().clone();
        let card = sample_card();
        let waiter = std::thread::spawn(move || {
            let mut prompt = GatePrompt::with_timeout(&handle, 5_000);
            let mut notices = Vec::new();
            let allowed = prompt.decide(&card, &mut |frame| notices.push(frame));
            (allowed, notices)
        });
        let pending_req = {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                let pending = app
                    .state::<crate::commands::DesktopStateHandle>()
                    .inner
                    .lock()
                    .unwrap()
                    .approval_gate
                    .list_pending();
                if let Some(first) = pending.into_iter().next() {
                    break first;
                }
                assert!(std::time::Instant::now() < deadline, "card opened in time");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        };
        assert_eq!(
            pending_req.action_kind,
            HighRiskActionKind::ComputerUseInput
        );
        assert!(
            !app.state::<ComputerUseApprovals>().action_running(),
            "action_running pauses while user decides"
        );
        let state = app.state::<crate::commands::DesktopStateHandle>();
        let cu_ack = submit_approval_decision_for_runtime(
            app.handle(),
            &state,
            SubmitApprovalDecisionRequest {
                request_id: pending_req.request_id.clone(),
                nonce: pending_req.nonce.clone(),
                decision: ApprovalDecision::Approve,
            },
        )
        .expect("CU approve succeeds");
        assert!(
            cu_ack.is_none(),
            "CU decision must return Ok(None) so the grant never leaves the host"
        );
        let (allowed, notices) = waiter.join().unwrap();
        assert!(allowed, "single-use grant consumed");
        assert_eq!(notices.len(), 1, "exactly one cu.consent per decided card");
        assert!(matches!(
            &notices[0],
            OutboundFrame::Consent { decision, kind, card_id, .. }
                if decision == "approve" && kind == "computer_use_input" && card_id == &pending_req.request_id
        ));
        assert_eq!(
            state
                .inner
                .lock()
                .unwrap()
                .approval_gate
                .get_request(&pending_req.request_id)
                .unwrap()
                .status,
            ApprovalStatus::Consumed
        );
        app.state::<ComputerUseApprovals>()
            .set_action_running(false);

        // 3. Stopped card: deny_open_and_cancel immediately clears the Pending entry in ApprovalGate (no 60s desktop_busy!)
        //    and emits zero cu.consent; a late submit_approval_decision is refused.
        let handle = app.handle().clone();
        let card = sample_card();
        let stop_waiter = std::thread::spawn(move || {
            let mut prompt = GatePrompt::with_timeout(&handle, 5_000);
            let mut notices = Vec::new();
            let allowed = prompt.decide(&card, &mut |frame| notices.push(frame));
            (allowed, notices)
        });
        let stopped_req = {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                let pending = app
                    .state::<crate::commands::DesktopStateHandle>()
                    .inner
                    .lock()
                    .unwrap()
                    .approval_gate
                    .list_pending();
                if let Some(first) = pending.into_iter().next() {
                    break first;
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        };
        assert!(deny_open_and_cancel(app.handle()));
        assert_eq!(
            state
                .inner
                .lock()
                .unwrap()
                .approval_gate
                .count_pending_readonly(),
            0,
            "stopped card must immediately stop blocking ApprovalGate"
        );
        let (allowed, notices) = stop_waiter.join().unwrap();
        assert!(!allowed);
        assert!(notices.is_empty(), "a stop emits no cu.consent");
        app.state::<ComputerUseApprovals>()
            .set_action_running(false);
        assert!(
            submit_approval_decision_for_runtime(
                app.handle(),
                &state,
                SubmitApprovalDecisionRequest {
                    request_id: stopped_req.request_id,
                    nonce: stopped_req.nonce,
                    decision: ApprovalDecision::Approve,
                },
            )
            .is_err(),
            "late approval of a stopped card must be refused"
        );

        // 4. Timeout path: GatePrompt::with_timeout cancels the Pending card in ApprovalGate as Expired immediately.
        let mut timeout_prompt = GatePrompt::with_timeout(app.handle(), 25);
        let mut timeout_notices = Vec::new();
        assert!(!timeout_prompt.decide(&sample_card(), &mut |f| timeout_notices.push(f)));
        assert!(timeout_notices.is_empty(), "timeout emits no cu.consent");
        assert_eq!(
            state
                .inner
                .lock()
                .unwrap()
                .approval_gate
                .count_pending_readonly(),
            0,
            "timed-out card must immediately clear from ApprovalGate so desktop is not stuck desktop_busy"
        );
        app.state::<ComputerUseApprovals>()
            .set_action_running(false);
    }

    #[test]
    fn set_computer_use_enabled_refuses_enabling_while_not_open_and_allows_disabling() {
        use crate::computer_use_server::{
            effective_startup_computer_use_enabled, set_computer_use_enabled_in_dir,
            COMPUTER_USE_OPEN,
        };
        let app = mock_app_with_state();
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "onesay-cu-open-test-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ));
        std::fs::create_dir_all(&dir).unwrap();

        assert!(!COMPUTER_USE_OPEN);
        let mut host_calls = Vec::new();
        let err = set_computer_use_enabled_in_dir(app.handle(), &dir, true, |_, next| {
            host_calls.push(next);
        })
        .expect_err("enabling must fail closed while COMPUTER_USE_OPEN is false");
        assert!(err.contains("not open"));
        assert!(host_calls.is_empty());
        assert!(
            !crate::desktop_prefs::DesktopPreferencesStore::in_dir(&dir)
                .load()
                .computer_use_enabled,
            "failed enable must not persist computer_use_enabled=true"
        );

        // Even if an older install had computer_use_enabled=true on disk, startup gates it off and disabling clears it.
        crate::desktop_prefs::DesktopPreferencesStore::in_dir(&dir)
            .save_computer_use_enabled(true)
            .unwrap();
        assert!(!effective_startup_computer_use_enabled(true));
        let status = set_computer_use_enabled_in_dir(app.handle(), &dir, false, |_, next| {
            host_calls.push(next);
        })
        .expect("disabling while not open succeeds");
        assert_eq!(host_calls, vec![false]);
        assert!(!status.policy.enabled);
        assert!(
            !crate::desktop_prefs::DesktopPreferencesStore::in_dir(&dir)
                .load()
                .computer_use_enabled
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn computer_use_host_n16_lifecycle_kill_cases_and_races() {
        use crate::approval_gate::{ApprovalRequestInput, HighRiskActionKind};
        use crate::commands::select_desktop_region_with;
        use crate::computer_use_host::approval::{ComputerUseApprovals, GatePrompt};
        use crate::computer_use_host::errors::{HostErrorCode, OutwardError};
        use crate::computer_use_host::frames::{read_pipe_frame, write_pipe_frame, OutboundFrame};
        use crate::computer_use_host::helper::{ComputerUseHost, HelperPipe};
        use crate::computer_use_host::session::{ApprovalPrompt, HostSession};
        use serde_json::{json, Map, Value};
        use std::collections::VecDeque;
        use std::io::{self, Read, Write};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::Duration;

        const VERSION: u64 = crate::computer_use_protocol::VERSION;

        /// Thread-safe in-memory duplex pipe that unblocks reads immediately when `kill()` is called.
        struct ChannelPipe {
            to_server: Arc<(Mutex<(VecDeque<u8>, bool)>, Condvar)>,
            to_client: Arc<(Mutex<(VecDeque<u8>, bool)>, Condvar)>,
        }

        impl Write for ChannelPipe {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let (lock, cv) = &*self.to_server;
                let mut guard = lock.lock().unwrap();
                if guard.1 {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "killed"));
                }
                guard.0.extend(buf);
                cv.notify_all();
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl Read for ChannelPipe {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let (lock, cv) = &*self.to_client;
                let mut guard = lock.lock().unwrap();
                while guard.0.is_empty() && !guard.1 {
                    guard = cv.wait(guard).unwrap();
                }
                if guard.0.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "killed"));
                }
                let n = buf.len().min(guard.0.len());
                for slot in buf.iter_mut().take(n) {
                    *slot = guard.0.pop_front().unwrap();
                }
                Ok(n)
            }
        }

        struct PipeKill {
            to_server: Arc<(Mutex<(VecDeque<u8>, bool)>, Condvar)>,
            to_client: Arc<(Mutex<(VecDeque<u8>, bool)>, Condvar)>,
        }

        impl PipeKill {
            fn kill(&self) {
                for pair in [&self.to_server, &self.to_client] {
                    let (lock, cv) = &**pair;
                    let mut guard = lock.lock().unwrap();
                    guard.1 = true;
                    cv.notify_all();
                }
            }
        }

        fn spawn_pipe_helper<F>(mut handler: F) -> (Box<dyn HelperPipe>, PipeKill)
        where
            F: FnMut(&Value, &mut ChannelPipe) + Send + 'static,
        {
            let c2s = Arc::new((Mutex::new((VecDeque::new(), false)), Condvar::new()));
            let s2c = Arc::new((Mutex::new((VecDeque::new(), false)), Condvar::new()));
            let client = ChannelPipe {
                to_server: c2s.clone(),
                to_client: s2c.clone(),
            };
            let mut server = ChannelPipe {
                to_server: s2c.clone(),
                to_client: c2s.clone(),
            };
            let kill = PipeKill {
                to_server: c2s,
                to_client: s2c,
            };
            std::thread::spawn(move || {
                while let Ok(frame) = read_pipe_frame(&mut server) {
                    handler(&frame, &mut server);
                }
            });
            (Box::new(client), kill)
        }

        struct AlwaysAllow;
        impl ApprovalPrompt for AlwaysAllow {
            fn decide(
                &mut self,
                _card: &crate::computer_use_host::relay::ApprovalCardRequest,
                _notify: &mut dyn FnMut(OutboundFrame),
            ) -> bool {
                true
            }
        }

        let app = mock_app_with_state();
        let _settings = build_mock_settings_window(&app, true);
        app.manage(ComputerUseHost::default());
        app.manage(ComputerUseApprovals::default());

        let host = app.state::<ComputerUseHost>();
        let stop_count = Arc::new(AtomicUsize::new(0));
        let connect_count = Arc::new(AtomicUsize::new(0));
        let active_kill: Arc<Mutex<Option<PipeKill>>> = Arc::new(Mutex::new(None));

        let make_stop = {
            let stop_count = stop_count.clone();
            let active_kill = active_kill.clone();
            move || {
                stop_count.fetch_add(1, Ordering::SeqCst);
                if let Some(kill) = active_kill.lock().unwrap().take() {
                    kill.kill();
                }
            }
        };

        // 1. Disabled by default: refuses with ComputerUseDisabled and never spawns helper.
        assert!(!host.is_enabled());
        let disabled_resp = host.request_with(
            app.handle(),
            "c-0",
            "list_windows",
            &Map::new(),
            Duration::ZERO,
            &mut AlwaysAllow,
            &mut |_| {},
            || {
                connect_count.fetch_add(1, Ordering::SeqCst);
                unreachable!("must not connect while disabled");
            },
            &make_stop,
            Vec::new,
        );
        assert_eq!(
            disabled_resp,
            OutboundFrame::error(
                "c-0",
                OutwardError::host(HostErrorCode::ComputerUseDisabled)
            )
        );
        assert_eq!(connect_count.load(Ordering::SeqCst), 0);

        // 2. Enable host: open non-CU ApprovalGate card blocks with DesktopBusy and clears action_running on drop.
        host.set_enabled_with(app.handle(), true, &make_stop);
        let pending_id = {
            let state = app.state::<crate::commands::DesktopStateHandle>();
            let req = state
                .inner
                .lock()
                .unwrap()
                .approval_gate
                .create_request(
                    ApprovalRequestInput {
                        action_kind: HighRiskActionKind::FileDelete,
                        action_summary: "Delete temp".into(),
                        target_resource: "/workspace/tmp".into(),
                        payload_canonical: "{}".into(),
                        ttl_ms: Some(30_000),
                    },
                    1_000,
                )
                .unwrap();
            req.request_id
        };
        let busy_card = host.request_with(
            app.handle(),
            "c-card",
            "list_windows",
            &Map::new(),
            Duration::ZERO,
            &mut AlwaysAllow,
            &mut |_| {},
            || unreachable!("must not connect while an approval card is open"),
            &make_stop,
            Vec::new,
        );
        assert_eq!(
            busy_card,
            OutboundFrame::error("c-card", OutwardError::host(HostErrorCode::DesktopBusy))
        );
        assert!(
            !app.state::<ComputerUseApprovals>().action_running(),
            "ActionRunning must drop cleanly on DesktopBusy"
        );
        app.state::<crate::commands::DesktopStateHandle>()
            .inner
            .lock()
            .unwrap()
            .approval_gate
            .cancel_pending(&pending_id, false);

        // 3. Disable racing inside connect() refuses to execute and stops the helper with HelperStopped.
        let before_stops = stop_count.load(Ordering::SeqCst);
        let handle_for_connect = app.handle().clone();
        let make_stop_in_connect = make_stop.clone();
        let raced_connect = host.request_with(
            app.handle(),
            "c-connect-race",
            "list_windows",
            &Map::new(),
            Duration::ZERO,
            &mut AlwaysAllow,
            &mut |_| {},
            move || {
                let (pipe, kill) = spawn_pipe_helper(|frame, srv| {
                    if frame["method"] == "hello" {
                        let _ = write_pipe_frame(
                            srv,
                            &json!({"request_id": frame["request_id"], "ok": true, "result": {"protocol_version": VERSION}}),
                        );
                    }
                });
                let session = HostSession::connect(pipe, "cap", VERSION, "hello-r")?;
                // Disable arrives right as connect() returns!
                handle_for_connect
                    .state::<ComputerUseHost>()
                    .set_enabled_with(&handle_for_connect, false, &make_stop_in_connect);
                kill.kill();
                Ok(session)
            },
            &make_stop,
            Vec::new,
        );
        assert_eq!(
            raced_connect,
            OutboundFrame::error(
                "c-connect-race",
                OutwardError::host(HostErrorCode::HelperStopped)
            )
        );
        assert!(stop_count.load(Ordering::SeqCst) > before_stops);

        // 4. Re-enable; open a CU card -> wrong cloud_id stop does nothing, matching cloud_id stop cancels card & keeps helper alive;
        //    next request runs immediately (NOT desktop_busy!) and region switch shuts down helper.
        host.set_enabled_with(app.handle(), true, &make_stop);
        let active_kill_for_spawn = active_kill.clone();
        let connect_count_for_spawn = connect_count.clone();
        let spawn_interactive =
            move || -> Result<HostSession<Box<dyn HelperPipe>>, OutwardError> {
                connect_count_for_spawn.fetch_add(1, Ordering::SeqCst);
                let mut last_click_id = String::new();
                let (pipe, kill) = spawn_pipe_helper(move |frame, srv| {
                    match frame["method"].as_str() {
                        Some("hello") => {
                            let _ = write_pipe_frame(
                                srv,
                                &json!({"request_id": frame["request_id"], "ok": true, "result": {"protocol_version": VERSION}}),
                            );
                        }
                        Some("list_windows") => {
                            let _ = write_pipe_frame(
                                srv,
                                &json!({"request_id": frame["request_id"], "ok": true, "result": {"windows": []}}),
                            );
                        }
                        Some("click") => {
                            last_click_id =
                                frame["request_id"].as_str().unwrap_or_default().to_string();
                            let _ = write_pipe_frame(
                                srv,
                                &json!({
                                    "request_id": "approval-live",
                                    "method": "request_app_approval",
                                    "params": {"canonical_app_id": "process:c:/windows/notepad.exe", "display_name": "Notepad", "identity_evidence": {}},
                                    "meta": {},
                                    "protocol_version": VERSION,
                                }),
                            );
                        }
                        None if frame["request_id"] == "approval-live" => {
                            let ok = frame["result"]["decision"] == "allow";
                            let reply = if ok {
                                json!({"request_id": last_click_id, "ok": true, "result": {"dispatched": true}})
                            } else {
                                json!({"request_id": last_click_id, "ok": false, "error": {"code": "app_denied", "message": "denied"}})
                            };
                            let _ = write_pipe_frame(srv, &reply);
                        }
                        _ => {}
                    }
                });
                *active_kill_for_spawn.lock().unwrap() = Some(kill);
                HostSession::connect(pipe, "cap", VERSION, "hello-live")
            };

        let h_thread = app.handle().clone();
        let stop_thread = make_stop.clone();
        let spawn_for_thread = spawn_interactive.clone();
        let click_thread = std::thread::spawn(move || {
            let host = h_thread.state::<ComputerUseHost>();
            let mut prompt = GatePrompt::with_timeout(&h_thread, 5_000);
            host.request_with(
                &h_thread,
                "c-live",
                "click",
                &Map::new(),
                Duration::ZERO,
                &mut prompt,
                &mut |_| {},
                spawn_for_thread,
                &stop_thread,
                Vec::new,
            )
        });
        // Wait until the CU card is open in ApprovalGate.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while app
            .state::<crate::commands::DesktopStateHandle>()
            .inner
            .lock()
            .unwrap()
            .approval_gate
            .count_pending_readonly()
            == 0
        {
            assert!(std::time::Instant::now() < deadline, "CU card opened");
            std::thread::sleep(Duration::from_millis(5));
        }

        // A concurrent second request gets DesktopBusy.
        let busy_second = host.request_with(
            app.handle(),
            "c-second",
            "list_windows",
            &Map::new(),
            Duration::ZERO,
            &mut AlwaysAllow,
            &mut |_| {},
            || unreachable!(),
            &make_stop,
            Vec::new,
        );
        assert_eq!(
            busy_second,
            OutboundFrame::error("c-second", OutwardError::host(HostErrorCode::DesktopBusy))
        );

        // Wrong cloud_id stop does NOTHING (does not cancel c-live's card or kill helper).
        let stops_before = stop_count.load(Ordering::SeqCst);
        assert!(!host.stop_request_with(app.handle(), Some("c-other"), &make_stop));
        assert_eq!(
            app.state::<crate::commands::DesktopStateHandle>()
                .inner
                .lock()
                .unwrap()
                .approval_gate
                .count_pending_readonly(),
            1
        );
        assert_eq!(stop_count.load(Ordering::SeqCst), stops_before);

        // Matching cloud_id stop cancels the card immediately without killing the helper.
        assert!(host.stop_request_with(app.handle(), Some("c-live"), &make_stop));
        assert_eq!(
            app.state::<crate::commands::DesktopStateHandle>()
                .inner
                .lock()
                .unwrap()
                .approval_gate
                .count_pending_readonly(),
            0
        );
        assert_eq!(stop_count.load(Ordering::SeqCst), stops_before);
        let stopped_card_resp = click_thread.join().unwrap();
        assert!(matches!(
            stopped_card_resp,
            OutboundFrame::Response { ok: false, error: Some(ref e), .. } if e.code == "app_denied"
        ));

        // Next request immediately succeeds (NOT desktop_busy, reuses live helper session).
        let connects_before = connect_count.load(Ordering::SeqCst);
        let followup = host.request_with(
            app.handle(),
            "c-after-stop",
            "list_windows",
            &Map::new(),
            Duration::ZERO,
            &mut AlwaysAllow,
            &mut |_| {},
            || unreachable!("should reuse live session"),
            &make_stop,
            Vec::new,
        );
        assert!(matches!(followup, OutboundFrame::Response { ok: true, .. }));
        assert_eq!(connect_count.load(Ordering::SeqCst), connects_before);

        // 5. Region switch kills the helper and drops the session.
        let stops_before_region = stop_count.load(Ordering::SeqCst);
        let state = app.state::<crate::commands::DesktopStateHandle>();
        select_desktop_region_with(app.handle(), &state, "cell2".into(), |h| {
            h.state::<ComputerUseHost>().shutdown_with(h, &make_stop);
        })
        .expect("region switch succeeds");
        assert!(stop_count.load(Ordering::SeqCst) > stops_before_region);

        // 6. Mid-action stop (no card open, helper blocked on action) kills helper and returns HelperStopped!
        let action_entered = Arc::new(AtomicBool::new(false));
        let action_entered_srv = action_entered.clone();
        let active_kill_mid = active_kill.clone();
        let h_mid = app.handle().clone();
        let stop_mid = make_stop.clone();
        let mid_thread = std::thread::spawn(move || {
            let host = h_mid.state::<ComputerUseHost>();
            host.request_with(
                &h_mid,
                "c-mid",
                "list_windows",
                &Map::new(),
                Duration::ZERO,
                &mut AlwaysAllow,
                &mut |_| {},
                move || {
                    let (pipe, kill) = spawn_pipe_helper(move |frame, srv| {
                        if frame["method"] == "hello" {
                            let _ = write_pipe_frame(
                                srv,
                                &json!({"request_id": frame["request_id"], "ok": true, "result": {"protocol_version": VERSION}}),
                            );
                        } else {
                            // Signal that action is mid-flight and intentionally hang until killed.
                            action_entered_srv.store(true, Ordering::SeqCst);
                        }
                    });
                    *active_kill_mid.lock().unwrap() = Some(kill);
                    HostSession::connect(pipe, "cap", VERSION, "hello-mid")
                },
                &stop_mid,
                Vec::new,
            )
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !action_entered.load(Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "mid-action started");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(host.stop_request_with(app.handle(), Some("c-mid"), &make_stop));
        let mid_resp = mid_thread.join().unwrap();
        assert_eq!(
            mid_resp,
            OutboundFrame::error("c-mid", OutwardError::host(HostErrorCode::HelperStopped))
        );

        // 7. desktop-helper-relay-b (r1a P3 #4): GatePrompt re-checks stopped state while holding
        // `desktop.inner`, so even if `stop_request_with` or `shutdown_with` fires between
        // `NeedsApproval` arrival and `GatePrompt` acquiring `desktop.inner`, zero approval card is
        // created, zero `cu.consent` is emitted, and no 60 s `desktop_busy` stall occurs.
        {
            use crate::computer_use_host::approval::GatePrompt;
            use crate::computer_use_host::relay::ApprovalCardRequest;
            use crate::computer_use_host::session::ApprovalPrompt;
            let mut prompt = GatePrompt::with_timeout(app.handle(), 5_000);
            let card = ApprovalCardRequest {
                cloud_id: "c-race".to_string(),
                method: "click".to_string(),
                params_canonical: "{}".to_string(),
                canonical_app_id: "process:c:/windows/notepad.exe".to_string(),
                display_name: "Notepad".to_string(),
                evidence_path: None,
                risk: "normal".to_string(),
                warning: String::new(),
                element: None,
            };
            let mut emitted = Vec::new();
            let allowed =
                prompt.decide_with_stop_check(&card, &mut |frame| emitted.push(frame), &|| true);
            assert!(!allowed, "stopped prompt must fail closed");
            assert!(
                emitted.is_empty(),
                "stopped pre-register prompt must emit zero cu.consent frames"
            );
            assert_eq!(
                app.state::<crate::commands::DesktopStateHandle>()
                    .inner
                    .lock()
                    .unwrap()
                    .approval_gate
                    .count_pending_readonly(),
                0,
                "stopped pre-register prompt must not register a pending ApprovalGate card"
            );
        }
    }
}
