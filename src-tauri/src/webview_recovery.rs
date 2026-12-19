// Derived from upstream source under the Apache License 2.0; the project, release and upstream path are
// listed in THIRD_PARTY_NOTICES. Changed by OneSay (Apache-2.0 section 4(b)): it runs on Tauri's current
// WebView2 bindings, a rebuilt workspace window re-validates its regional target through OneSay's
// endpoint guard, retries back off exponentially within a bound, and status reports are sanitized.
//! WebView2 process crash & unresponsiveness recovery with safe exponential backoff,
//! sanitized diagnostic status reporting, and full `EndpointGuard` preservation.
//!
//! Ported from the upstream desktop companion recovery module (`webview_recovery.rs`),
//! extended with OneSay's dual-window security seams:
//! - Rebuilding `"workspace"` ALWAYS re-resolves and re-validates the active regional target
//!   through `resolve_startup_workspace_target` + `is_allowed_workspace_navigation_url` +
//!   `build_guarded_workspace_window` (never bypassing `EndpointGuard` or workspace webview guards);
//! - Diagnostic status events (`desktop://webview-recovery-status`) are emitted strictly to the
//!   local `"main"` settings window (`app.emit_to("main", ...)`) with sanitized error text;
//! - Never rebuilds windows once explicit quit (`crate::tray::is_quitting`) has begun.

use std::collections::HashSet;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Event emitted strictly to the local `"main"` settings window whenever WebView recovery state
/// transitions (`recovering`, `recovered`, `exhausted`, or `skipped_quitting`).
pub const WEBVIEW_RECOVERY_EVENT: &str = "desktop://webview-recovery-status";

/// Default maximum rebuild attempts per crash incident (aligned with upstream `MAX_ATTEMPTS`).
pub const DEFAULT_MAX_ATTEMPTS: usize = 3;
/// Default initial retry delay in milliseconds (aligned with upstream `RETRY_DELAY`).
pub const DEFAULT_BASE_RETRY_DELAY_MS: u64 = 250;
/// Upper ceiling on exponential backoff delay between recovery attempts.
pub const MAX_RETRY_DELAY_MS: u64 = 4_000;

const MAX_DIAGNOSTIC_ERROR_CHARS: usize = 200;

#[cfg(all(feature = "tauri-shell", target_os = "windows"))]
const WEBVIEW_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(feature = "tauri-shell")]
const DESTROY_TIMEOUT: Duration = Duration::from_secs(2);

static ACTIVE_RECOVERIES: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "tauri-shell")]
static RECOVERY_LOCK: Mutex<()> = Mutex::new(());
/// Tracks `ICoreWebView2Environment5` COM raw pointers that already have a single shared
/// `BrowserProcessExited` handler registered, preventing repeated COM handler leaks across
/// multiple windows and recovery rebuilds.
#[cfg(any(all(feature = "tauri-shell", target_os = "windows"), test))]
static REGISTERED_ENVIRONMENTS: std::sync::LazyLock<Mutex<HashSet<usize>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashSet::new()));

#[cfg(any(all(feature = "tauri-shell", target_os = "windows"), test))]
fn try_register_environment_ptr(raw_ptr: usize) -> bool {
    if raw_ptr == 0 {
        return false;
    }
    REGISTERED_ENVIRONMENTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(raw_ptr)
}

#[cfg(any(all(feature = "tauri-shell", target_os = "windows"), test))]
fn unregister_environment_ptr(raw_ptr: usize) {
    if raw_ptr == 0 {
        return;
    }
    REGISTERED_ENVIRONMENTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&raw_ptr);
}

/// Classification of the WebView process failure that triggered recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebViewExitKind {
    BrowserProcessFailed,
    RenderProcessExited,
    RenderProcessUnresponsive,
}

/// Lifecycle state of WebView recovery reported to local diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryOutcome {
    #[default]
    Idle,
    Recovering,
    Recovered,
    Exhausted,
    SkippedQuitting,
}

/// Retry and exponential-backoff parameters for WebView crash recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebViewRecoveryConfig {
    pub max_attempts: usize,
    pub base_retry_delay_ms: u64,
    pub max_retry_delay_ms: u64,
}

impl Default for WebViewRecoveryConfig {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            base_retry_delay_ms: DEFAULT_BASE_RETRY_DELAY_MS,
            max_retry_delay_ms: MAX_RETRY_DELAY_MS,
        }
    }
}

impl WebViewRecoveryConfig {
    /// Computes bounded exponential backoff for a 1-based attempt index
    /// (`attempt = 1 -> base`, `attempt = 2 -> 2 * base`, clamped to `max_retry_delay_ms`).
    pub fn backoff_delay_ms(&self, attempt: usize) -> u64 {
        let base = self.base_retry_delay_ms.max(1);
        let ceiling = self.max_retry_delay_ms.max(base);
        let shift = attempt.saturating_sub(1).min(16) as u32;
        base.saturating_mul(1u64 << shift).min(ceiling)
    }

    pub fn backoff_delay(&self, attempt: usize) -> Duration {
        Duration::from_millis(self.backoff_delay_ms(attempt))
    }

    pub fn normalized_max_attempts(&self) -> usize {
        self.max_attempts.clamp(1, 10)
    }
}

/// Sanitized read-only diagnostic snapshot of WebView2 crash recovery activity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebViewRecoverySnapshot {
    pub active_recoveries: usize,
    pub total_incidents: u64,
    pub successful_recoveries: u64,
    pub failed_recoveries: u64,
    pub last_window_label: Option<String>,
    pub last_exit_kind: Option<WebViewExitKind>,
    pub last_outcome: RecoveryOutcome,
    pub last_attempts: usize,
    pub last_error: Option<String>,
}

impl Default for WebViewRecoverySnapshot {
    fn default() -> Self {
        Self {
            active_recoveries: 0,
            total_incidents: 0,
            successful_recoveries: 0,
            failed_recoveries: 0,
            last_window_label: None,
            last_exit_kind: None,
            last_outcome: RecoveryOutcome::Idle,
            last_attempts: 0,
            last_error: None,
        }
    }
}

#[derive(Debug, Default)]
struct WebViewRecoveryInner {
    total_incidents: u64,
    successful_recoveries: u64,
    failed_recoveries: u64,
    last_window_label: Option<String>,
    last_exit_kind: Option<WebViewExitKind>,
    last_outcome: RecoveryOutcome,
    last_attempts: usize,
    last_error: Option<String>,
    in_flight_labels: HashSet<String>,
    tracked_labels: HashSet<String>,
}

/// Thread-safe coordinator tracking in-flight recoveries and sanitized diagnostic counters.
#[derive(Debug, Default)]
pub struct WebViewRecoveryState {
    config: WebViewRecoveryConfig,
    inner: Mutex<WebViewRecoveryInner>,
}

impl WebViewRecoveryState {
    pub fn with_config(config: WebViewRecoveryConfig) -> Self {
        Self {
            config,
            inner: Mutex::new(WebViewRecoveryInner::default()),
        }
    }

    pub fn config(&self) -> WebViewRecoveryConfig {
        self.config
    }

    /// Attempts to claim an in-flight recovery slot for `window_label`.
    /// Returns `false` when a recovery for the same window is already executing, preventing
    /// duplicate concurrent rebuilds when both `ProcessFailed` and `BrowserProcessExited` fire.
    pub fn try_claim_window(&self, window_label: &str) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.in_flight_labels.insert(window_label.to_owned())
    }

    pub fn release_window(&self, window_label: &str) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.in_flight_labels.remove(window_label);
    }

    /// Acquires an RAII claim guard for `window_label`, guaranteeing `in_flight_labels` is
    /// released on normal exit, error, or panic unwind.
    pub fn claim_window_guard(&self, window_label: &str) -> Option<LocalWindowClaimGuard<'_>> {
        if self.try_claim_window(window_label) {
            Some(LocalWindowClaimGuard {
                state: self,
                label: window_label.to_owned(),
            })
        } else {
            None
        }
    }

    /// Records a window label that should be rebuilt if the shared WebView2 browser process exits.
    pub fn register_tracked_window(&self, window_label: &str) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.tracked_labels.insert(window_label.to_owned());
    }

    pub fn tracked_windows(&self) -> Vec<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut labels: Vec<String> = guard.tracked_labels.iter().cloned().collect();
        labels.sort();
        labels
    }

    pub fn begin_recovery(
        &self,
        window_label: &str,
        exit_kind: WebViewExitKind,
    ) -> WebViewRecoverySnapshot {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.total_incidents = guard.total_incidents.saturating_add(1);
        guard.last_window_label = Some(sanitize_label(window_label));
        guard.last_exit_kind = Some(exit_kind);
        guard.last_outcome = RecoveryOutcome::Recovering;
        guard.last_attempts = 0;
        guard.last_error = None;
        snapshot_from_inner(&guard)
    }

    pub fn record_success(&self, window_label: &str, attempts: usize) -> WebViewRecoverySnapshot {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.successful_recoveries = guard.successful_recoveries.saturating_add(1);
        guard.last_window_label = Some(sanitize_label(window_label));
        guard.last_outcome = RecoveryOutcome::Recovered;
        guard.last_attempts = attempts;
        guard.last_error = None;
        snapshot_from_inner(&guard)
    }

    pub fn record_exhausted(
        &self,
        window_label: &str,
        attempts: usize,
        raw_error: &str,
    ) -> WebViewRecoverySnapshot {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.failed_recoveries = guard.failed_recoveries.saturating_add(1);
        guard.last_window_label = Some(sanitize_label(window_label));
        guard.last_outcome = RecoveryOutcome::Exhausted;
        guard.last_attempts = attempts;
        let sanitized =
            crate::notifications::sanitize_notification_text(raw_error, MAX_DIAGNOSTIC_ERROR_CHARS);
        guard.last_error = if sanitized.is_empty() {
            Some("webview recovery exhausted".to_string())
        } else {
            Some(sanitized)
        };
        snapshot_from_inner(&guard)
    }

    pub fn record_skipped_quitting(&self, window_label: &str) -> WebViewRecoverySnapshot {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.last_window_label = Some(sanitize_label(window_label));
        guard.last_outcome = RecoveryOutcome::SkippedQuitting;
        guard.last_error = None;
        snapshot_from_inner(&guard)
    }

    pub fn snapshot(&self) -> WebViewRecoverySnapshot {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        snapshot_from_inner(&guard)
    }
}

fn sanitize_label(label: &str) -> String {
    let cleaned = crate::notifications::sanitize_notification_tag_part(label);
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn snapshot_from_inner(inner: &WebViewRecoveryInner) -> WebViewRecoverySnapshot {
    WebViewRecoverySnapshot {
        active_recoveries: ACTIVE_RECOVERIES.load(Ordering::Acquire),
        total_incidents: inner.total_incidents,
        successful_recoveries: inner.successful_recoveries,
        failed_recoveries: inner.failed_recoveries,
        last_window_label: inner.last_window_label.clone(),
        last_exit_kind: inner.last_exit_kind,
        last_outcome: inner.last_outcome,
        last_attempts: inner.last_attempts,
        last_error: inner.last_error.clone(),
    }
}

/// RAII guard releasing a per-window recovery claim on drop (including panic unwind).
pub struct LocalWindowClaimGuard<'a> {
    state: &'a WebViewRecoveryState,
    label: String,
}

impl Drop for LocalWindowClaimGuard<'_> {
    fn drop(&mut self) {
        self.state.release_window(&self.label);
    }
}

#[cfg(all(feature = "tauri-shell", target_os = "windows"))]
struct AppWindowClaimGuard {
    app: tauri::AppHandle,
    label: String,
}

#[cfg(all(feature = "tauri-shell", target_os = "windows"))]
impl AppWindowClaimGuard {
    fn try_acquire(app: &tauri::AppHandle, label: &str) -> Option<Self> {
        use tauri::Manager;
        if let Some(state) = app.try_state::<WebViewRecoveryState>() {
            if !state.try_claim_window(label) {
                return None;
            }
        }
        Some(Self {
            app: app.clone(),
            label: label.to_owned(),
        })
    }
}

#[cfg(all(feature = "tauri-shell", target_os = "windows"))]
impl Drop for AppWindowClaimGuard {
    fn drop(&mut self) {
        use tauri::Manager;
        if let Some(state) = self.app.try_state::<WebViewRecoveryState>() {
            state.release_window(&self.label);
        }
    }
}

/// Returns `true` while any WebView2 crash recovery is actively destroying and recreating a window,
/// allowing `RunEvent::ExitRequested` to keep the desktop shell alive across the transient zero-window gap.
pub fn is_active() -> bool {
    ACTIVE_RECOVERIES.load(Ordering::Acquire) != 0
}

#[cfg(feature = "tauri-shell")]
struct RecoveryGuard;

#[cfg(feature = "tauri-shell")]
impl RecoveryGuard {
    fn new() -> Self {
        ACTIVE_RECOVERIES.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

#[cfg(feature = "tauri-shell")]
impl Drop for RecoveryGuard {
    fn drop(&mut self) {
        ACTIVE_RECOVERIES.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Returns the current sanitized WebView crash recovery diagnostics snapshot
/// (callable strictly from the local `"main"` settings window per `capabilities/default.json`).
#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub fn get_webview_recovery_status(
    state: tauri::State<'_, WebViewRecoveryState>,
) -> WebViewRecoverySnapshot {
    state.snapshot()
}

#[cfg(feature = "tauri-shell")]
#[derive(Clone, Copy)]
pub(crate) struct WindowState {
    pub visible: bool,
    pub focused: bool,
    pub minimized: bool,
    pub maximized: bool,
    pub fullscreen: bool,
    pub position: Option<tauri::PhysicalPosition<i32>>,
    pub size: Option<tauri::PhysicalSize<u32>>,
}

#[cfg(feature = "tauri-shell")]
impl WindowState {
    pub(crate) fn capture<R: tauri::Runtime>(
        window: &tauri::WebviewWindow<R>,
        default_visible: bool,
        default_focus: bool,
        default_maximized: bool,
        default_fullscreen: bool,
    ) -> Self {
        let visible = window.is_visible().unwrap_or(default_visible);
        let focused = window.is_focused().unwrap_or(default_focus);
        let minimized = window.is_minimized().unwrap_or(false);
        let maximized = window.is_maximized().unwrap_or(default_maximized);
        let fullscreen = window.is_fullscreen().unwrap_or(default_fullscreen);

        // Normalize while hidden so normal (non-maximized) bounds can be captured reliably.
        let _ = window.hide();
        if fullscreen {
            let _ = window.set_fullscreen(false);
        }
        if minimized {
            let _ = window.unminimize();
        }
        if maximized {
            let _ = window.unmaximize();
        }

        let position = window.outer_position().ok();
        let size = window.inner_size().ok();

        Self {
            visible,
            focused,
            minimized,
            maximized,
            fullscreen,
            position,
            size,
        }
    }

    pub(crate) fn workspace_default() -> Self {
        Self {
            visible: true,
            focused: true,
            minimized: false,
            maximized: false,
            fullscreen: false,
            position: None,
            size: None,
        }
    }

    pub(crate) fn from_config(config: &tauri::utils::config::WindowConfig) -> Self {
        Self {
            visible: config.visible,
            focused: config.focus,
            minimized: false,
            maximized: config.maximized,
            fullscreen: config.fullscreen,
            position: None,
            size: None,
        }
    }
}

#[cfg(feature = "tauri-shell")]
fn emit_recovery_status<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    snapshot: &WebViewRecoverySnapshot,
) {
    use tauri::Emitter;
    // Emit strictly to the local `"main"` settings window; never broadcast to remote `"workspace"`.
    let _ = app.emit_to(
        crate::SETTINGS_WINDOW_LABEL,
        WEBVIEW_RECOVERY_EVENT,
        snapshot,
    );
}

#[cfg(feature = "tauri-shell")]
fn wait_until_destroyed<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    label: &str,
) -> Result<(), String> {
    use tauri::Manager;
    let deadline = std::time::Instant::now() + DESTROY_TIMEOUT;
    while app.get_webview_window(label).is_some() {
        if std::time::Instant::now() >= deadline {
            return Err(format!("timed out destroying window: {label}"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

#[cfg(feature = "tauri-shell")]
fn restore_state<R: tauri::Runtime>(
    window: &tauri::WebviewWindow<R>,
    state: WindowState,
) -> Result<(), String> {
    if let Some(position) = state.position {
        window
            .set_position(position)
            .map_err(|err| err.to_string())?;
    }
    if let Some(size) = state.size {
        window.set_size(size).map_err(|err| err.to_string())?;
    }
    if state.fullscreen {
        window.set_fullscreen(true).map_err(|err| err.to_string())?;
    } else if state.maximized {
        window.maximize().map_err(|err| err.to_string())?;
    }
    if state.visible {
        window.show().map_err(|err| err.to_string())?;
        if state.minimized {
            window.minimize().map_err(|err| err.to_string())?;
        } else if state.focused {
            window.set_focus().map_err(|err| err.to_string())?;
        }
    } else {
        if state.minimized {
            window.minimize().map_err(|err| err.to_string())?;
        }
        window.hide().map_err(|err| err.to_string())?;
    }
    Ok(())
}

#[cfg(feature = "tauri-shell")]
fn recreate_window_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    label: &str,
    state: WindowState,
    reinstall_hook: &mut impl FnMut(&tauri::WebviewWindow<R>) -> Result<(), String>,
) -> Result<(), String> {
    use tauri::Manager;

    if let Some(existing) = app.get_webview_window(label) {
        existing.destroy().map_err(|err| err.to_string())?;
        wait_until_destroyed(app, label)?;
    }

    let window = if label == crate::WORKSPACE_WINDOW_LABEL {
        // Re-resolve and re-validate active regional endpoint through EndpointGuardPolicy.
        // Never bypass EndpointGuard or workspace webview security guards during crash recovery.
        let target = {
            let state_handle = app
                .try_state::<crate::commands::DesktopStateHandle>()
                .ok_or_else(|| "desktop runtime state unavailable during recovery".to_string())?;
            let mut guard = state_handle
                .inner
                .lock()
                .map_err(|_| crate::commands::DesktopCommandError::StateLockPoisoned.to_string())?;
            crate::resolve_startup_workspace_target(&mut guard).map_err(|err| err.to_string())?
        };
        let parsed_url = url::Url::parse(&target.workspace_url)
            .map_err(|err| format!("failed to parse verified workspace URL: {err}"))?;
        if !crate::is_allowed_workspace_navigation_url(parsed_url.as_str()) {
            return Err("workspace URL rejected by top-level navigation guard".to_string());
        }
        let title = format!("{} - {}", crate::PRODUCT_NAME, target.display_name);
        // Build hidden (`visible = false`) so a tray-hidden workspace never flashes on screen
        // before `restore_state` restores its exact pre-crash visibility.
        crate::build_guarded_workspace_window_with_visibility(
            app, label, &title, parsed_url, false,
        )?
    } else {
        let config = app
            .config()
            .app
            .windows
            .iter()
            .find(|cfg| cfg.label == label)
            .cloned()
            .ok_or_else(|| format!("window configuration not found: {label}"))?;
        tauri::WebviewWindowBuilder::from_config(app, &config)
            .map_err(|err| err.to_string())?
            .visible(false)
            .focused(false)
            .maximized(false)
            .fullscreen(false)
            .build()
            .map_err(|err| err.to_string())?
    };

    if crate::tray::is_quitting(app) {
        return window.destroy().map_err(|err| err.to_string());
    }
    if let Err(err) = reinstall_hook(&window) {
        // Destroy half-initialized window immediately so no unmonitored/leaked window remains.
        let _ = window.destroy();
        return Err(err);
    }
    if let Err(err) = restore_state(&window, state) {
        let _ = window.destroy();
        return Err(err);
    }
    Ok(())
}

/// Core runtime-generic recovery coordinator (shared by live Windows WebView2 recovery and
/// headless `MockRuntime` `shell-tests`).
#[cfg(feature = "tauri-shell")]
pub(crate) fn recover_window_for_runtime<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    label: &str,
    exit_kind: WebViewExitKind,
    config: WebViewRecoveryConfig,
    mut reinstall_hook: impl FnMut(&tauri::WebviewWindow<R>) -> Result<(), String>,
) -> Result<(), String> {
    use tauri::Manager;

    let _active = RecoveryGuard::new();
    let _guard = RECOVERY_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if let Some(recovery_state) = app.try_state::<WebViewRecoveryState>() {
        let snap = recovery_state.begin_recovery(label, exit_kind);
        emit_recovery_status(app, &snap);
    }

    let mut state = if label == crate::WORKSPACE_WINDOW_LABEL {
        let defaults = WindowState::workspace_default();
        app.get_webview_window(label)
            .map(|window| {
                WindowState::capture(
                    &window,
                    defaults.visible,
                    defaults.focused,
                    defaults.maximized,
                    defaults.fullscreen,
                )
            })
            .unwrap_or(defaults)
    } else {
        let cfg = app
            .config()
            .app
            .windows
            .iter()
            .find(|cfg| cfg.label == label)
            .cloned()
            .ok_or_else(|| format!("window configuration not found: {label}"))?;
        app.get_webview_window(label)
            .map(|window| {
                WindowState::capture(
                    &window,
                    cfg.visible,
                    cfg.focus,
                    cfg.maximized,
                    cfg.fullscreen,
                )
            })
            .unwrap_or_else(|| WindowState::from_config(&cfg))
    };

    if label == crate::SETTINGS_WINDOW_LABEL
        && crate::tray::clear_compact_close_prompt_for_recovery(app)
    {
        // `"main"` crashed while presenting the transient compact close dialog: rebuild it
        // hidden in standard Settings chrome so a fresh boot does not pop up the full Settings
        // window or leave TrayRuntimeState stuck in compact mode.
        state.visible = false;
        state.focused = false;
        state.position = None;
        state.size = None;
    }

    let max_attempts = config.normalized_max_attempts();
    let mut last_error = String::new();
    for attempt in 1..=max_attempts {
        if crate::tray::is_quitting(app) {
            if let Some(recovery_state) = app.try_state::<WebViewRecoveryState>() {
                let snap = recovery_state.record_skipped_quitting(label);
                emit_recovery_status(app, &snap);
            }
            return Ok(());
        }
        match recreate_window_for_runtime(app, label, state, &mut reinstall_hook) {
            Ok(()) => {
                log::info!("[webview] rebuilt {label} after {exit_kind:?} on attempt {attempt}");
                if let Some(recovery_state) = app.try_state::<WebViewRecoveryState>() {
                    let snap = recovery_state.record_success(label, attempt);
                    emit_recovery_status(app, &snap);
                }
                return Ok(());
            }
            Err(err) => {
                last_error = err;
                log::warn!(
                    "[webview] recovery attempt {attempt}/{max_attempts} for {label} failed: {last_error}"
                );
                if attempt < max_attempts {
                    std::thread::sleep(config.backoff_delay(attempt));
                }
            }
        }
    }

    log::error!("[webview] recovery exhausted for {label}; keeping application alive");
    if let Some(recovery_state) = app.try_state::<WebViewRecoveryState>() {
        let snap = recovery_state.record_exhausted(label, max_attempts, &last_error);
        emit_recovery_status(app, &snap);
    }
    Err(last_error)
}

/// Runtime-generic entry point that attaches Windows WebView2 recovery hooks whenever `R` is the
/// production `tauri::Wry` runtime and acts as a clean no-op under `tauri::test::MockRuntime`.
#[cfg(feature = "tauri-shell")]
pub(crate) fn install_for_runtime<R: tauri::Runtime>(
    window: &tauri::WebviewWindow<R>,
) -> Result<(), String> {
    if let Some(wry_window) = (window as &dyn std::any::Any).downcast_ref::<tauri::WebviewWindow>()
    {
        return install(wry_window);
    }
    Ok(())
}

/// Installs Windows WebView2 browser-process exit (idempotently once per shared
/// `ICoreWebView2Environment5` instance to prevent COM handler leaks) and per-window
/// render-process failure recovery handlers on `window`.
#[cfg(all(feature = "tauri-shell", target_os = "windows"))]
pub fn install(window: &tauri::WebviewWindow) -> Result<(), String> {
    use std::sync::mpsc;
    use tauri::Manager;
    use webview2_com::{
        BrowserProcessExitedEventHandler,
        Microsoft::Web::WebView2::Win32::{
            ICoreWebView2Environment5, COREWEBVIEW2_BROWSER_PROCESS_EXIT_KIND_FAILED,
            COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED,
            COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED,
            COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_UNRESPONSIVE,
        },
        ProcessFailedEventHandler,
    };
    // Tauri's webview2-com 0.39 types implement the `windows` 0.62 `Interface` (OneSay's `windows_tauri`).
    use windows_tauri::core::Interface;

    let app_env = window.app_handle().clone();
    let app_proc = window.app_handle().clone();
    let label_proc = window.label().to_owned();
    if let Some(state) = app_env.try_state::<WebViewRecoveryState>() {
        state.register_tracked_window(&label_proc);
    }
    let (sender, receiver) = mpsc::sync_channel(1);

    window
        .with_webview(move |webview| {
            let result = (|| {
                let environment = webview
                    .environment()
                    .cast::<ICoreWebView2Environment5>()
                    .map_err(|err| err.to_string())?;
                let env_ptr = environment.as_raw() as usize;
                // Register `BrowserProcessExited` AT MOST ONCE per shared `ICoreWebView2Environment5`
                // so multi-window setups and repeated rebuilds never leak duplicate COM callbacks.
                if try_register_environment_ptr(env_ptr) {
                    let browser_exit_handler =
                        BrowserProcessExitedEventHandler::create(Box::new(move |_sender, args| {
                            let Some(args) = args else {
                                return Ok(());
                            };
                            let mut exit_kind = Default::default();
                            let mut process_id = 0;
                            unsafe {
                                args.BrowserProcessExitKind(&mut exit_kind)?;
                                args.BrowserProcessId(&mut process_id)?;
                            }
                            unregister_environment_ptr(env_ptr);
                            if exit_kind == COREWEBVIEW2_BROWSER_PROCESS_EXIT_KIND_FAILED {
                                let labels = collect_recovery_labels(&app_env);
                                for label in labels {
                                    schedule_recovery(
                                        app_env.clone(),
                                        label,
                                        process_id,
                                        WebViewExitKind::BrowserProcessFailed,
                                    );
                                }
                            }
                            Ok(())
                        }));

                    let mut env_token = 0;
                    if let Err(err) = unsafe {
                        environment.add_BrowserProcessExited(&browser_exit_handler, &mut env_token)
                    } {
                        unregister_environment_ptr(env_ptr);
                        return Err(err.to_string());
                    }
                }

                let core = unsafe { webview.controller().CoreWebView2() }
                    .map_err(|err| err.to_string())?;

                let process_failed_handler =
                    ProcessFailedEventHandler::create(Box::new(move |_sender, args| {
                        let Some(args) = args else {
                            return Ok(());
                        };
                        let mut kind = Default::default();
                        unsafe {
                            args.ProcessFailedKind(&mut kind)?;
                        }
                        let mapped = match kind {
                            k if k == COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED => {
                                Some(WebViewExitKind::BrowserProcessFailed)
                            }
                            k if k == COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED => {
                                Some(WebViewExitKind::RenderProcessExited)
                            }
                            k if k
                                == COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_UNRESPONSIVE =>
                            {
                                Some(WebViewExitKind::RenderProcessUnresponsive)
                            }
                            _ => None,
                        };
                        if let Some(exit_kind) = mapped {
                            schedule_recovery(app_proc.clone(), label_proc.clone(), 0, exit_kind);
                        }
                        Ok(())
                    }));

                let mut proc_token = 0;
                unsafe { core.add_ProcessFailed(&process_failed_handler, &mut proc_token) }
                    .map_err(|err| err.to_string())?;

                // Prove the handlers are attached to a live browser process before succeeding.
                let mut process_id = 0;
                unsafe { core.BrowserProcessId(&mut process_id) }.map_err(|err| err.to_string())?;
                (process_id != 0)
                    .then_some(())
                    .ok_or_else(|| "WebView2 browser process is not running".to_owned())
            })();
            let _ = sender.send(result);
        })
        .map_err(|err| err.to_string())?;

    receiver
        .recv_timeout(WEBVIEW_TIMEOUT)
        .map_err(|err| format!("timed out installing browser-process recovery: {err}"))?
}

#[cfg(all(feature = "tauri-shell", target_os = "windows"))]
fn collect_recovery_labels(app: &tauri::AppHandle) -> Vec<String> {
    use tauri::Manager;
    let mut labels: Vec<String> = app.webview_windows().keys().cloned().collect();
    if let Some(state) = app.try_state::<WebViewRecoveryState>() {
        for tracked in state.tracked_windows() {
            if !labels.contains(&tracked) {
                labels.push(tracked);
            }
        }
    }
    labels.sort();
    labels
}

#[cfg(all(feature = "tauri-shell", target_os = "windows"))]
fn schedule_recovery(
    app: tauri::AppHandle,
    label: String,
    process_id: u32,
    exit_kind: WebViewExitKind,
) {
    use tauri::Manager;

    if crate::tray::is_quitting(&app) {
        return;
    }

    // RAII claim guard moves into the main-thread callback and then into the worker thread;
    // any early return, dispatch error, spawn failure, or worker panic drops the guard and
    // releases `in_flight_labels` automatically.
    let Some(claim_guard) = AppWindowClaimGuard::try_acquire(&app, &label) else {
        return;
    };

    let dispatcher = app.clone();
    // Return from the COM callback before creating or destroying WebView2 controllers.
    if let Err(err) = dispatcher.run_on_main_thread(move || {
        let app_for_worker = app.clone();
        let label_for_worker = label.clone();
        if let Err(err) = std::thread::Builder::new()
            .name("onesay-webview-recovery".into())
            .spawn(move || {
                let _claim = claim_guard;
                log::warn!(
                    "[webview] process event {exit_kind:?} (pid={process_id}); rebuilding {label_for_worker}"
                );
                let config = app_for_worker
                    .try_state::<WebViewRecoveryState>()
                    .map(|s| s.config())
                    .unwrap_or_default();
                let res = recover_window_for_runtime(
                    &app_for_worker,
                    &label_for_worker,
                    exit_kind,
                    config,
                    install,
                );
                if let Err(err) = res {
                    log::error!("[webview] failed to rebuild {label_for_worker}: {err}");
                }
            })
        {
            log::error!("[webview] failed to start recovery worker: {err}");
        }
    }) {
        log::error!("[webview] failed to schedule browser-process recovery: {err}");
    }
}

/// Non-Windows no-op install hook so cross-platform call sites compile cleanly without cfg clutter.
#[cfg(all(feature = "tauri-shell", not(target_os = "windows")))]
pub fn install(_window: &tauri::WebviewWindow) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exponential_backoff_bounds_and_scales_cleanly() {
        let cfg = WebViewRecoveryConfig::default();
        assert_eq!(cfg.normalized_max_attempts(), 3);
        assert_eq!(cfg.backoff_delay_ms(1), 250);
        assert_eq!(cfg.backoff_delay_ms(2), 500);
        assert_eq!(cfg.backoff_delay_ms(3), 1_000);
        assert_eq!(cfg.backoff_delay_ms(4), 2_000);
        assert_eq!(cfg.backoff_delay_ms(5), 4_000);
        assert_eq!(cfg.backoff_delay_ms(12), 4_000);
    }

    #[test]
    fn recovery_state_tracks_incidents_deduplicates_claims_and_sanitizes_errors() {
        let state = WebViewRecoveryState::default();
        assert!(state.try_claim_window("workspace"));
        assert!(!state.try_claim_window("workspace"));
        assert!(state.try_claim_window("main"));

        let s1 = state.begin_recovery("workspace", WebViewExitKind::RenderProcessExited);
        assert_eq!(s1.total_incidents, 1);
        assert_eq!(s1.last_outcome, RecoveryOutcome::Recovering);
        assert_eq!(
            s1.last_exit_kind,
            Some(WebViewExitKind::RenderProcessExited)
        );

        let s2 = state.record_success("workspace", 2);
        assert_eq!(s2.successful_recoveries, 1);
        assert_eq!(s2.failed_recoveries, 0);
        assert_eq!(s2.last_outcome, RecoveryOutcome::Recovered);
        assert_eq!(s2.last_attempts, 2);
        assert!(s2.last_error.is_none());

        state.release_window("workspace");
        assert!(state.try_claim_window("workspace"));

        let raw_err =
            "crash loading https://agent.example.com/?token=secret123456 at C:\\Users\\alice\\app";
        let s3 = state.record_exhausted("workspace", 3, raw_err);
        assert_eq!(s3.failed_recoveries, 1);
        assert_eq!(s3.last_outcome, RecoveryOutcome::Exhausted);
        let err_text = s3.last_error.as_deref().unwrap_or("");
        assert!(!err_text.contains("https://agent.example.com"));
        assert!(!err_text.contains("secret123456"));
        assert!(!err_text.contains("C:\\Users\\alice"));
    }

    #[test]
    fn skipped_quitting_does_not_count_as_recovery_failure() {
        let state = WebViewRecoveryState::default();
        state.begin_recovery("workspace", WebViewExitKind::BrowserProcessFailed);
        let snap = state.record_skipped_quitting("workspace");
        assert_eq!(snap.last_outcome, RecoveryOutcome::SkippedQuitting);
        assert_eq!(snap.failed_recoveries, 0);
        assert_eq!(snap.successful_recoveries, 0);
    }

    #[test]
    fn raii_claim_guard_releases_label_even_on_panic_and_env_registration_is_idempotent() {
        let state = WebViewRecoveryState::default();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = state
                .claim_window_guard("workspace")
                .expect("first claim succeeds");
            assert!(
                state.claim_window_guard("workspace").is_none(),
                "concurrent duplicate claim must fail"
            );
            panic!("simulated worker panic");
        }));
        assert!(result.is_err());
        assert!(
            state.claim_window_guard("workspace").is_some(),
            "RAII Drop must release in_flight_labels even across panic unwind"
        );

        let fake_env_ptr = 0xDEAD_BEEFusize;
        unregister_environment_ptr(fake_env_ptr);
        assert!(try_register_environment_ptr(fake_env_ptr));
        assert!(
            !try_register_environment_ptr(fake_env_ptr),
            "shared ICoreWebView2Environment5 pointer must register BrowserProcessExited once"
        );
        unregister_environment_ptr(fake_env_ptr);
        assert!(try_register_environment_ptr(fake_env_ptr));
        unregister_environment_ptr(fake_env_ptr);
    }
}
