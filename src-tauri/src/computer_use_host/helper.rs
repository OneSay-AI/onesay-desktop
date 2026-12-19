//! The desktop's one Computer Use helper. It is started through the vendored host file (`prepare`, `ensure`,
//! `backend_environment`) only while Computer Use is enabled, connected over its named pipe with the capability the host file
//! generated, and stopped (`stop`) on disable, region switch and exit. Every error leaves the host as a typed OneSay code; the
//! vendored functions' own text (the helper's captured stderr, pipe and environment names) goes to the local log only.

#[cfg(all(feature = "tauri-shell", windows))]
use std::io::{Read, Write};
#[cfg(all(feature = "tauri-shell", windows))]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(all(feature = "tauri-shell", windows))]
use std::sync::{Mutex, TryLockError};
#[cfg(all(feature = "tauri-shell", windows))]
use std::time::Duration;

#[cfg(all(feature = "tauri-shell", windows))]
use serde_json::{Map, Value};

#[cfg(all(feature = "tauri-shell", windows))]
use super::errors::{HostErrorCode, OutwardError};
#[cfg(all(feature = "tauri-shell", windows))]
use super::frames::{OutboundFrame, SETTLE_MS};
#[cfg(all(feature = "tauri-shell", windows))]
use super::session::{random_host_id, ApprovalPrompt, HostSession};

/// The helper's pipe name and capability from the vendored host file's `backend_environment`. The keys are matched by their
/// suffix: their prefix is the upstream project's internal name, which this code does not repeat.
pub fn pipe_and_capability(environment: &[(String, String)]) -> Option<(String, String)> {
    let value = |suffix: &str| {
        environment
            .iter()
            .find(|(key, _)| key.ends_with(suffix))
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
    };
    Some((
        value("_COMPUTER_USE_PIPE")?,
        value("_COMPUTER_USE_CAPABILITY")?,
    ))
}

/// The Windows named-pipe path the helper listens on, for the bare name the host file generated.
pub fn pipe_path(pipe_name: &str) -> String {
    format!(r"\\.\pipe\{pipe_name}")
}

/// Any bidirectional pipe stream connecting the host to a helper (named pipe in production, in-memory fake in tests).
#[cfg(all(feature = "tauri-shell", windows))]
pub trait HelperPipe: Read + Write + Send {}
#[cfg(all(feature = "tauri-shell", windows))]
impl<T: Read + Write + Send> HelperPipe for T {}

#[cfg(all(feature = "tauri-shell", windows))]
#[derive(Debug, Clone)]
struct ActiveRequest {
    cloud_id: String,
    stopped: bool,
}

/// The one helper of this desktop and its connection. Managed Tauri state; off until the Settings switch turns it on.
#[cfg(all(feature = "tauri-shell", windows))]
#[derive(Default)]
pub struct ComputerUseHost {
    enabled: AtomicBool,
    active: Mutex<Option<ActiveRequest>>,
    shutdown_epoch: AtomicU64,
    session: Mutex<Option<HostSession<Box<dyn HelperPipe>>>>,
}

#[cfg(all(feature = "tauri-shell", windows))]
impl ComputerUseHost {
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    fn active_lock(&self) -> std::sync::MutexGuard<'_, Option<ActiveRequest>> {
        self.active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Turns Computer Use on or off; off stops the helper at once (an action in flight fails with `helper_stopped`).
    pub fn set_enabled(&self, app: &tauri::AppHandle, enabled: bool) {
        self.set_enabled_with(app, enabled, || stop_runtime(app));
    }

    pub(crate) fn set_enabled_with<R: tauri::Runtime>(
        &self,
        app: &tauri::AppHandle<R>,
        enabled: bool,
        stop_fn: impl Fn(),
    ) {
        self.enabled.store(enabled, Ordering::Release);
        if !enabled {
            self.shutdown_with(app, stop_fn);
        }
    }

    /// Stops the helper (disable, region switch, exit). Killing the process first ends a pipe read an action may be blocked on;
    /// the request path then drops its broken session and reports `helper_stopped`.
    pub fn shutdown(&self, app: &tauri::AppHandle) {
        self.shutdown_with(app, || stop_runtime(app));
    }

    pub(crate) fn shutdown_with<R: tauri::Runtime>(
        &self,
        app: &tauri::AppHandle<R>,
        stop_fn: impl Fn(),
    ) {
        self.shutdown_epoch.fetch_add(1, Ordering::SeqCst);
        if let Some(current) = self.active_lock().as_mut() {
            current.stopped = true;
        }
        deny_open_cards(app);
        stop_fn();
        if let Ok(mut session) = self.session.try_lock() {
            *session = None;
        }
    }

    /// A stop from the cloud (`cu.stop`) for the matching request in flight (`cloud_id: None` stops any in-flight request):
    /// an open card is denied and cancelled in `ApprovalGate` (the helper then answers the action as denied); otherwise a
    /// running action is ended by stopping the helper (returning `helper_stopped`). A non-matching `cloud_id` or idle host
    /// returns `false` without touching the active request.
    pub fn stop_request(&self, app: &tauri::AppHandle, cloud_id: Option<&str>) -> bool {
        self.stop_request_with(app, cloud_id, || stop_runtime(app))
    }

    pub(crate) fn stop_request_with<R: tauri::Runtime>(
        &self,
        app: &tauri::AppHandle<R>,
        cloud_id: Option<&str>,
        stop_fn: impl Fn(),
    ) -> bool {
        let matched = {
            let mut active = self.active_lock();
            match active.as_mut() {
                Some(current) if cloud_id.is_none_or(|id| id == current.cloud_id) => {
                    current.stopped = true;
                    true
                }
                _ => false,
            }
        };
        if !matched {
            return false;
        }
        if deny_open_cards(app) {
            return true;
        }
        if matches!(self.session.try_lock(), Err(TryLockError::WouldBlock)) {
            self.shutdown_epoch.fetch_add(1, Ordering::SeqCst);
            stop_fn();
            if let Ok(mut session) = self.session.try_lock() {
                *session = None;
            }
        }
        true
    }

    /// Runs one cloud request on the helper, starting and connecting it first when needed. At most one request runs at a time:
    /// a second one is refused with `desktop_busy` instead of waiting, and so is any request while an approval card of any kind
    /// is open (design section 6: synthesized input must never reach a card).
    pub fn request(
        &self,
        app: &tauri::AppHandle,
        cloud_id: &str,
        method: &str,
        params: &Map<String, Value>,
        prompt: &mut dyn ApprovalPrompt,
        notify: &mut dyn FnMut(OutboundFrame),
    ) -> OutboundFrame {
        self.request_with(
            app,
            cloud_id,
            method,
            params,
            Duration::from_millis(SETTLE_MS),
            prompt,
            notify,
            || connect(app),
            || stop_runtime(app),
            || own_window_ids(app),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn request_with<R: tauri::Runtime>(
        &self,
        app: &tauri::AppHandle<R>,
        cloud_id: &str,
        method: &str,
        params: &Map<String, Value>,
        settle: Duration,
        prompt: &mut dyn ApprovalPrompt,
        notify: &mut dyn FnMut(OutboundFrame),
        connect_fn: impl FnOnce() -> Result<HostSession<Box<dyn HelperPipe>>, OutwardError>,
        stop_fn: impl Fn(),
        own_windows_fn: impl FnOnce() -> Vec<String>,
    ) -> OutboundFrame {
        if !self.is_enabled() {
            return OutboundFrame::error(
                cloud_id,
                OutwardError::host(HostErrorCode::ComputerUseDisabled),
            );
        }
        let mut guard = match self.session.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return OutboundFrame::error(
                    cloud_id,
                    OutwardError::host(HostErrorCode::DesktopBusy),
                )
            }
        };
        let start_epoch = self.shutdown_epoch.load(Ordering::SeqCst);
        if !self.is_enabled() {
            return OutboundFrame::error(
                cloud_id,
                OutwardError::host(HostErrorCode::ComputerUseDisabled),
            );
        }
        // Start ActionRunning BEFORE acquiring `desktop.inner` to check `count_pending_readonly() > 0` so no
        // concurrent `submit_approval_decision` can pass its `action_running()` check once an action is admitted.
        let _running = ActionRunning::start(app);
        if approval_card_open(app) {
            return OutboundFrame::error(cloud_id, OutwardError::host(HostErrorCode::DesktopBusy));
        }
        let active = ActiveRequestGuard::start(&self.active, cloud_id);
        let is_stopped = || {
            !self.is_enabled()
                || self.shutdown_epoch.load(Ordering::SeqCst) != start_epoch
                || active.is_stopped()
        };
        if is_stopped() {
            *guard = None;
            stop_fn();
            return OutboundFrame::error(
                cloud_id,
                OutwardError::host(HostErrorCode::HelperStopped),
            );
        }
        if guard.as_ref().is_some_and(HostSession::is_broken) {
            *guard = None;
            stop_fn();
        }
        if guard.is_none() {
            match connect_fn() {
                Ok(session) => *guard = Some(session),
                Err(error) => {
                    stop_fn();
                    return OutboundFrame::error(
                        cloud_id,
                        if is_stopped() {
                            OutwardError::host(HostErrorCode::HelperStopped)
                        } else {
                            error
                        },
                    );
                }
            }
            // Re-check disabled/stopped state immediately after `connect()` before issuing any action or opening a card.
            if is_stopped() {
                *guard = None;
                stop_fn();
                return OutboundFrame::error(
                    cloud_id,
                    OutwardError::host(HostErrorCode::HelperStopped),
                );
            }
        }
        let host_id = match random_host_id() {
            Ok(id) => id,
            Err(error) => return OutboundFrame::error(cloud_id, error),
        };
        let Some(session) = guard.as_mut() else {
            return OutboundFrame::error(
                cloud_id,
                OutwardError::host(HostErrorCode::HelperUnavailable),
            );
        };
        // The desktop's own windows (its handles, as the helper writes window ids) are never targets.
        session.set_own_windows(own_windows_fn());
        let response = session.handle_with_stop_check(
            cloud_id,
            method,
            params,
            host_id,
            settle,
            prompt,
            notify,
            &is_stopped,
        );
        // A broken session, a helper-killing stop, a disable, or a region-switch/exit shutdown that raced this request:
        // never let a dead helper pipe stay cached in `self.session`.
        if session.is_broken()
            || !self.is_enabled()
            || self.shutdown_epoch.load(Ordering::SeqCst) != start_epoch
        {
            *guard = None;
            stop_fn();
        }
        response
    }
}

/// Starts the helper through the vendored host file and connects to it. `prepare` opens the host file's loopback control endpoint,
/// which its `ensure` requires (kept as upstream's; nothing else in this desktop is given its address or token).
#[cfg(all(feature = "tauri-shell", windows))]
fn connect(app: &tauri::AppHandle) -> Result<HostSession<Box<dyn HelperPipe>>, OutwardError> {
    use crate::computer_use_runtime as runtime;
    let start_failed = |context: &str, error: &dyn std::fmt::Display| {
        log::warn!("[computer-use] {context}: {error}");
        OutwardError::host(HostErrorCode::HelperStartFailed)
    };
    runtime::prepare(app).map_err(|error| start_failed("control endpoint", &error))?;
    runtime::ensure(app).map_err(|error| start_failed("helper start", &error))?;
    let (pipe_name, capability) = pipe_and_capability(&runtime::backend_environment(app))
        .ok_or_else(|| start_failed("helper start", &"the helper exposed no pipe or capability"))?;
    let pipe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(pipe_path(&pipe_name))
        .map_err(|error| start_failed("helper pipe", &error))?;
    let hello_id = random_host_id()?;
    HostSession::connect(
        Box::new(pipe) as Box<dyn HelperPipe>,
        &capability,
        crate::computer_use_protocol::VERSION,
        &hello_id,
    )
}

#[cfg(all(feature = "tauri-shell", windows))]
fn stop_runtime(app: &tauri::AppHandle) {
    use tauri::Manager;
    if app
        .try_state::<crate::computer_use_runtime::ComputerUseRuntimeState>()
        .is_none()
    {
        return;
    }
    if let Err(error) = crate::computer_use_runtime::stop(app) {
        log::warn!("[computer-use] helper stop: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn the_pipe_and_capability_come_from_the_host_files_environment() {
        let environment = env(&[
            ("X_COMPUTER_USE_CONTROL_HOST", "loopback"),
            ("X_COMPUTER_USE_CONTROL_TOKEN", "token"),
            ("X_COMPUTER_USE_PIPE", "pipe-1"),
            ("X_COMPUTER_USE_CAPABILITY", "secret"),
            ("X_COMPUTER_USE_PROTOCOL", "2"),
        ]);
        assert_eq!(
            pipe_and_capability(&environment),
            Some(("pipe-1".into(), "secret".into()))
        );
        // Before `ensure` the host file exposes only the control endpoint: no pipe, no connection.
        assert_eq!(pipe_and_capability(&environment[..2]), None);
        assert_eq!(
            pipe_and_capability(&env(&[
                ("X_COMPUTER_USE_PIPE", "p"),
                ("X_COMPUTER_USE_CAPABILITY", "")
            ])),
            None
        );
        assert_eq!(pipe_path("pipe-1"), r"\\.\pipe\pipe-1");
    }
}

/// Tracks the active cloud request id and whether it was stopped, clearing on drop.
#[cfg(all(feature = "tauri-shell", windows))]
struct ActiveRequestGuard<'a> {
    slot: &'a Mutex<Option<ActiveRequest>>,
}

#[cfg(all(feature = "tauri-shell", windows))]
impl<'a> ActiveRequestGuard<'a> {
    fn start(slot: &'a Mutex<Option<ActiveRequest>>, cloud_id: &str) -> Self {
        *slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(ActiveRequest {
            cloud_id: cloud_id.to_string(),
            stopped: false,
        });
        Self { slot }
    }

    fn is_stopped(&self) -> bool {
        self.slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|req| req.stopped)
    }
}

#[cfg(all(feature = "tauri-shell", windows))]
impl Drop for ActiveRequestGuard<'_> {
    fn drop(&mut self) {
        *self
            .slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

/// Marks a Computer Use action as running for its lifetime (approval decisions are refused meanwhile).
#[cfg(all(feature = "tauri-shell", windows))]
struct ActionRunning<'a, R: tauri::Runtime> {
    app: &'a tauri::AppHandle<R>,
}

#[cfg(all(feature = "tauri-shell", windows))]
impl<'a, R: tauri::Runtime> ActionRunning<'a, R> {
    fn start(app: &'a tauri::AppHandle<R>) -> Self {
        use tauri::Manager;
        if let Some(approvals) = app.try_state::<super::approval::ComputerUseApprovals>() {
            approvals.set_action_running(true);
        }
        Self { app }
    }
}

#[cfg(all(feature = "tauri-shell", windows))]
impl<R: tauri::Runtime> Drop for ActionRunning<'_, R> {
    fn drop(&mut self) {
        use tauri::Manager;
        if let Some(approvals) = self
            .app
            .try_state::<super::approval::ComputerUseApprovals>()
        {
            approvals.set_action_running(false);
        }
    }
}

/// Whether any approval card (any kind) is waiting for the person.
#[cfg(all(feature = "tauri-shell", windows))]
fn approval_card_open<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
    use tauri::Manager;
    let Some(desktop) = app.try_state::<crate::commands::DesktopStateHandle>() else {
        return false;
    };
    let open = desktop
        .inner
        .lock()
        .map(|state| state.approval_gate.count_pending_readonly() > 0);
    open.unwrap_or(true)
}

/// Denies every open Computer Use card and cancels its pending entry in `ApprovalGate`. True when one was open.
#[cfg(all(feature = "tauri-shell", windows))]
fn deny_open_cards<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
    super::approval::deny_open_and_cancel(app)
}

/// The handles of this desktop's own windows, written as the helper writes window ids (the HWND as a decimal number).
#[cfg(all(feature = "tauri-shell", windows))]
fn own_window_ids(app: &tauri::AppHandle) -> Vec<String> {
    use tauri::Manager;
    app.webview_windows()
        .values()
        .filter_map(|window| window.hwnd().ok())
        .map(|hwnd| (hwnd.0 as isize).to_string())
        .collect()
}
