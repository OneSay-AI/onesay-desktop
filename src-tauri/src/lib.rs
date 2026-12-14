pub mod approval_gate;
pub mod commands;
pub mod computer_use_helper;
pub mod diagnostics;
pub mod endpoint_guard;
pub mod local_channel_bridge;
pub mod offline_engine;
pub mod tray;
pub mod updater_manifest;

use crate::commands::{DesktopCommandError, DesktopRuntimeState};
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
    /// Prevent window destruction and hide the Desktop Settings window so it can be reopened
    /// from the system tray without terminating the active Agent Workspace session.
    HideSettingsWindow,
    /// Allow the closing window to close normally while another visible window remains open.
    AllowClose,
}

/// Deterministic close policy for single-window workspace launch mode:
/// - Closing `"workspace"` exits the app when `"main"` settings is hidden, or allows close when
///   `"main"` settings is visible.
/// - Closing `"main"` hides it while `"workspace"` exists, or exits the app if `"workspace"`
///   does not exist.
/// - Any other unknown window label is allowed to close normally.
pub fn decide_window_close_action(
    closing_label: &str,
    workspace_exists: bool,
    settings_visible: bool,
) -> WindowCloseAction {
    if closing_label == WORKSPACE_WINDOW_LABEL {
        if settings_visible {
            WindowCloseAction::AllowClose
        } else {
            WindowCloseAction::ExitApp
        }
    } else if closing_label == SETTINGS_WINDOW_LABEL {
        if workspace_exists {
            WindowCloseAction::HideSettingsWindow
        } else {
            WindowCloseAction::ExitApp
        }
    } else {
        WindowCloseAction::AllowClose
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
    if is_local_or_loopback_host(&host)
        || host == "localdomain"
        || host.ends_with(".localdomain")
    {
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

fn default_workspace_roots() -> Vec<String> {
    if let Ok(custom) = std::env::var("ONESAY_DESKTOP_WORKSPACE_ROOT") {
        if !custom.trim().is_empty() {
            return vec![custom];
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            return vec![format!("{profile}/OneSayWorkspace")];
        }
        vec!["C:/Users/Public/OneSayWorkspace".to_string()]
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(home) = std::env::var("HOME") {
            return vec![format!("{home}/OneSayWorkspace")];
        }
        vec!["/tmp/OneSayWorkspace".to_string()]
    }
}

fn bootstrap_runtime_state() -> DesktopRuntimeState {
    let regions_json = load_regions_config_json();
    DesktopRuntimeState::from_regions_config_json_with_env(
        &regions_json,
        default_workspace_roots(),
        HostPlatform::current(),
        |key| std::env::var(key).ok(),
    )
    .expect("startup endpoint guard, OS RNG, and multi-region profile validation must pass")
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
    use tauri::Manager;
    if !is_allowed_workspace_navigation_url(parsed_url.as_str()) {
        return Err("workspace URL rejected by top-level navigation guard".to_string());
    }

    let focus_existing = |existing: tauri::WebviewWindow, parsed_url: url::Url| -> Result<(), String> {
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
        Ok(())
    };

    if let Some(existing) = app.get_webview_window(&window_label) {
        return focus_existing(existing, parsed_url);
    }

    match tauri::WebviewWindowBuilder::new(
        &app,
        &window_label,
        tauri::WebviewUrl::External(parsed_url.clone()),
    )
    .title(&window_title)
    .inner_size(1360.0, 860.0)
    .min_inner_size(960.0, 640.0)
    .resizable(true)
    .center()
    .background_color(tauri::window::Color(11, 16, 32, 255))
    .on_navigation(|url| is_allowed_workspace_navigation_url(url.as_str()))
    .build()
    {
        Ok(_) => Ok(()),
        Err(err) => {
            if let Some(existing) = app.get_webview_window(&window_label) {
                return focus_existing(existing, parsed_url);
            }
            Err(format!("failed to open workspace window: {err}"))
        }
    }
}

#[cfg(feature = "tauri-shell")]
fn show_settings_window_fallback(
    app: &tauri::AppHandle,
    fallback_locale: crate::tray::DesktopLocale,
) {
    use tauri::Manager;
    if let Some(settings_win) = app.get_webview_window(SETTINGS_WINDOW_LABEL) {
        let _ = settings_win.unminimize();
        let _ = settings_win.show();
        let _ = settings_win.set_focus();
    }
    let locale = app
        .state::<crate::commands::DesktopStateHandle>()
        .inner
        .lock()
        .map(|guard| guard.locale)
        .unwrap_or(fallback_locale);
    let _ = crate::tray::refresh_system_tray_menu(app, locale, false);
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
        Ok(crate::tray::build_tray_menu_model(parsed, workspace_visible))
    }
}

/// Standard Tauri v2 crate-internal runner registering commands via full crate paths.
#[cfg(feature = "tauri-shell")]
pub fn run() {
    use tauri::Manager;

    let state = bootstrap_runtime_state();
    let initial_locale = state.locale;
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(crate::commands::DesktopStateHandle::new(state))
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                let closing_label = window.label();
                let workspace_exists = app.get_webview_window(WORKSPACE_WINDOW_LABEL).is_some();
                let settings_visible = app
                    .get_webview_window(SETTINGS_WINDOW_LABEL)
                    .and_then(|w| w.is_visible().ok())
                    .unwrap_or(false);
                match decide_window_close_action(
                    closing_label,
                    workspace_exists,
                    settings_visible,
                ) {
                    WindowCloseAction::ExitApp => {
                        api.prevent_close();
                        app.exit(0);
                    }
                    WindowCloseAction::HideSettingsWindow => {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                    WindowCloseAction::AllowClose => {
                        if closing_label == WORKSPACE_WINDOW_LABEL {
                            let locale = app
                                .state::<crate::commands::DesktopStateHandle>()
                                .inner
                                .lock()
                                .map(|guard| guard.locale)
                                .unwrap_or_default();
                            let _ = crate::tray::refresh_system_tray_menu(app, locale, false);
                        }
                    }
                }
            }
        })
        .setup(move |app| {
            crate::tray::setup_system_tray(app, initial_locale)?;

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
            crate::shell_commands::set_desktop_locale
        ])
        .run(tauri::generate_context!())
        .expect("error while running OneSay Desktop");
}

/// Headless startup self-check entry point using authoritative host `SystemTime::now()`.
#[cfg(not(feature = "tauri-shell"))]
pub fn run() {
    let mut state = bootstrap_runtime_state();
    let status = crate::commands::snapshot_with_host_clock(&mut state)
        .expect("authoritative host clock and desktop status snapshot must succeed");
    let summary =
        serde_json::to_string_pretty(&status).expect("desktop status serialization must succeed");
    println!("{summary}");
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEMPLATE_REGIONS_JSON: &str = include_str!("../../config/regions.template.json");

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
        assert!(regions.iter().all(|r| r.workspace_url.starts_with("https://")));
        assert!(regions.iter().all(|r| r.livekit_ws_url.starts_with("wss://")));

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
    fn window_close_action_matrix_prevents_zombies_and_protects_active_workspace() {
        // Closing workspace window: exits when settings hidden; allows close when settings visible.
        assert_eq!(
            decide_window_close_action(WORKSPACE_WINDOW_LABEL, true, false),
            WindowCloseAction::ExitApp
        );
        assert_eq!(
            decide_window_close_action(WORKSPACE_WINDOW_LABEL, false, false),
            WindowCloseAction::ExitApp
        );
        assert_eq!(
            decide_window_close_action(WORKSPACE_WINDOW_LABEL, true, true),
            WindowCloseAction::AllowClose
        );
        assert_eq!(
            decide_window_close_action(WORKSPACE_WINDOW_LABEL, false, true),
            WindowCloseAction::AllowClose
        );

        // Closing settings ("main") window: hides while workspace exists; exits when workspace absent.
        assert_eq!(
            decide_window_close_action(SETTINGS_WINDOW_LABEL, true, true),
            WindowCloseAction::HideSettingsWindow
        );
        assert_eq!(
            decide_window_close_action(SETTINGS_WINDOW_LABEL, true, false),
            WindowCloseAction::HideSettingsWindow
        );
        assert_eq!(
            decide_window_close_action(SETTINGS_WINDOW_LABEL, false, true),
            WindowCloseAction::ExitApp
        );
        assert_eq!(
            decide_window_close_action(SETTINGS_WINDOW_LABEL, false, false),
            WindowCloseAction::ExitApp
        );

        // Any unknown window label closes normally.
        assert_eq!(
            decide_window_close_action("auxiliary-dialog", true, false),
            WindowCloseAction::AllowClose
        );
        assert_eq!(
            decide_window_close_action("", false, false),
            WindowCloseAction::AllowClose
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
}
