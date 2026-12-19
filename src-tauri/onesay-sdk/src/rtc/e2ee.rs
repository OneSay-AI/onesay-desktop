//! Selected-mode E2EE media-key controller.
//!
//! Keys are read once at join (before `livekit::Room::connect`) and read again only on a
//! server-origin reliable rotation notice (`onesay.e2ee.rotate`, sent by LiveKit
//! `RoomService.SendData`, so `RoomEvent::DataReceived` carries no participant), on
//! `RoomEvent::Reconnected`, or for bounded self-healing (`RoomEvent::E2eeStateChanged` failure
//! states, a `RoomEvent::TrackSubscribed` from an unknown publisher). There is no periodic timer, no
//! client-clock read and no call-duration limit: a failed background read keeps the installed keys
//! and never disconnects the Room. Receivers are installed before the local sender, and the sender's
//! active key index is applied through the upstream frame-cryptor API after every sender install;
//! the sender's keys count as installed only after that activation returns.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use crate::control::client::ControlApi;
use crate::control::errors::OneSayError;
use crate::control::generated::generated_models::{
    JsonValue, RTCMediaKeyEntry, RTCMediaKeyGeneration, RTCMediaKeysResource,
};
use crate::control::generated::generated_spec::OneSayErrorCode;
use crate::crypto::{base64_decode_std, parse_rfc3339_utc, zeroize_vec};

/// Canonical 32-byte raw E2EE media key size.
pub const E2EE_MEDIA_KEY_BYTE_LENGTH: usize = 32;

/// Canonical 16-slot LiveKit key ring size (`key_index = key_generation % 16`).
pub const E2EE_KEYRING_SIZE: i64 = 16;

/// Reserved LiveKit data topic of server-origin media-key rotation notices.
pub const E2EE_ROTATION_TOPIC: &str = "onesay.e2ee.rotate";

/// Largest accepted rotation notice payload, in bytes.
pub const E2EE_MAX_ROTATION_NOTICE_BYTES: usize = 512;

/// Largest accepted number of receivers in one media-key response.
pub const E2EE_MAX_RECEIVERS: usize = 64;

/// Bounded retries of a failed background read (and of self-healing reads without progress).
pub const E2EE_MAX_BACKOFF_RETRIES: u32 = 5;

/// One-shot backoff delays of a failed background read: 1, 2, 4, 8, 16 and 30 seconds.
pub const E2EE_REFRESH_BACKOFF: [Duration; 6] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(30),
];

const LEGACY_EPOCH_MS: i64 = 30_000;
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MAX_NOTICE_FIELDS: usize = 16;
const ERROR_TYPE: &str = "sdk.rtc_encryption";
const NOTICE_REASONS: [&str; 3] = ["member_revoked", "permission_downgraded", "publisher_joined"];

/// Installer receiving validated 32-byte E2EE media keys and the local sender's active key index,
/// implemented against the upstream LiveKit key provider and frame cryptors
/// (`livekit::e2ee::key_provider::KeyProvider::set_key` and `FrameCryptor::set_key_index`).
///
/// The controller passes a borrowed slice and zeroizes its own buffer as soon as the refresh ends;
/// implementations retaining key bytes must copy them (upstream `set_key` takes an owned `Vec<u8>`).
pub trait MediaKeySink: Send + Sync {
    fn install_media_key(
        &self,
        key_data: &[u8],
        participant_identity: &str,
        key_index: u32,
    ) -> Result<(), OneSayError>;

    fn activate_sender_key_index(
        &self,
        key_index: u32,
        participant_identity: &str,
    ) -> Result<(), OneSayError>;
}

/// One `getRTCMediaKeys` read returning the connection's `RTCMediaKeysResource`.
pub type MediaKeysReader = Arc<dyn Fn() -> Result<RTCMediaKeysResource, OneSayError> + Send + Sync>;

/// Called once per failure episode (a non-retryable error or exhausted retries); installed keys
/// stay in place and the Room stays connected.
pub type MediaKeyFailedCallback = Arc<dyn Fn(OneSayError) + Send + Sync>;

/// Returns this connection's LiveKit participant identity, used only to ignore notices about the
/// local identity on a subscribe-only connection.
pub type LocalIdentityFn = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// A background task of the controller, run exactly once.
pub type MediaKeyTask = Box<dyn FnOnce() + Send + 'static>;

/// One-shot scheduling hook: runs `task` exactly once, after `delay` (zero means as soon as
/// possible), off the caller's thread. Never periodic. The default runs each task on its own
/// short-lived `std::thread`, woken early when the retry is cancelled or the controller is disposed.
pub type MediaKeyRunAfterFn = Arc<dyn Fn(Duration, MediaKeyTask) + Send + Sync>;

/// Configuration of [`OneSayMediaKeyController`].
#[derive(Clone)]
pub struct MediaKeyControllerConfig {
    pub connection_id: String,
    pub room_id: String,
    pub connection_generation: i64,
    pub read: MediaKeysReader,
    pub sink: Arc<dyn MediaKeySink>,
    pub local_identity: Option<LocalIdentityFn>,
    pub failed: Option<MediaKeyFailedCallback>,
    pub run_after: Option<MediaKeyRunAfterFn>,
}

impl MediaKeyControllerConfig {
    /// Reads keys with `ControlApi::get_rtc_media_keys` for `connection_id`.
    pub fn with_control(
        connection_id: impl Into<String>,
        room_id: impl Into<String>,
        connection_generation: i64,
        control: Arc<dyn ControlApi>,
        sink: Arc<dyn MediaKeySink>,
    ) -> Self {
        let connection_id = connection_id.into();
        let read_id = connection_id.clone();
        let read: MediaKeysReader =
            Arc::new(move || control.get_rtc_media_keys(&read_id, None).map(|r| r.data));
        Self::with_reader(connection_id, room_id, connection_generation, read, sink)
    }

    /// Reads keys with a caller-supplied `read` function.
    pub fn with_reader(
        connection_id: impl Into<String>,
        room_id: impl Into<String>,
        connection_generation: i64,
        read: MediaKeysReader,
        sink: Arc<dyn MediaKeySink>,
    ) -> Self {
        Self {
            connection_id: connection_id.into(),
            room_id: room_id.into(),
            connection_generation,
            read,
            sink,
            local_identity: None,
            failed: None,
            run_after: None,
        }
    }
}

/// Returns `true` only for a server-origin rotation notice as delivered by upstream
/// `RoomEvent::DataReceived { payload, topic, kind, participant }`: no sender participant
/// (`participant.is_none()`, LiveKit `RoomService.SendData`), `DataPacketKind::Reliable`, topic exactly
/// [`E2EE_ROTATION_TOPIC`] and a payload of 1..=512 bytes. Any peer `publish_data` carries a participant
/// and is rejected.
pub fn is_server_rotation_notice(
    payload: &[u8],
    topic: Option<&str>,
    reliable: bool,
    has_participant: bool,
) -> bool {
    !has_participant
        && reliable
        && topic == Some(E2EE_ROTATION_TOPIC)
        && !payload.is_empty()
        && payload.len() <= E2EE_MAX_ROTATION_NOTICE_BYTES
}

/// Concurrency-safe (`Send + Sync`) E2EE media-key controller for one RTC connection.
///
/// Call [`refresh`](Self::refresh) once before `livekit::Room::connect` (an error fails the join
/// closed), then feed it the upstream Room events: `DataReceived` ->
/// [`on_data_received`](Self::on_data_received), `E2eeStateChanged` failure states ->
/// [`on_encryption_error`](Self::on_encryption_error), `TrackSubscribed` ->
/// [`on_track_subscribed`](Self::on_track_subscribed), `Reconnected` ->
/// [`on_reconnected`](Self::on_reconnected), `LocalTrackPublished` ->
/// [`on_local_track_published`](Self::on_local_track_published), `Disconnected` ->
/// [`dispose`](Self::dispose). Dropping the controller disposes it.
pub struct OneSayMediaKeyController {
    core: Arc<ControllerCore>,
}

impl OneSayMediaKeyController {
    pub fn new(config: MediaKeyControllerConfig) -> Result<Self, OneSayError> {
        if config.connection_id.is_empty() {
            return Err(OneSayError::invalid_input("connection_id must not be empty"));
        }
        if config.room_id.is_empty() {
            return Err(OneSayError::invalid_input("room_id must not be empty"));
        }
        Ok(Self {
            core: Arc::new(ControllerCore {
                connection_id: config.connection_id,
                room_id: config.room_id,
                connection_generation: config.connection_generation,
                read: config.read,
                sink: config.sink,
                local_identity: config.local_identity,
                failed: config.failed,
                run_after: config.run_after,
                state: Mutex::new(ControllerState::default()),
                timer_wake: Condvar::new(),
            }),
        })
    }

    /// Reads and installs the connection's media keys (single flight: concurrent callers share one
    /// read). Blocks the calling thread for one Control read; call it from a blocking context.
    pub fn refresh(&self) -> Result<(), OneSayError> {
        let progressed = self.core.run_single_flight()?;
        let local = self.core.local_identity_for_self_filter();
        let rerun = {
            let mut st = self.core.lock();
            if st.disposed {
                false
            } else {
                st.consecutive_failures = 0;
                if progressed {
                    st.no_progress_retries = 0;
                    st.reported = false;
                    self.core.cancel_retry_timer(&mut st);
                }
                st.take_pending_work(local.as_deref())
            }
        };
        if rerun {
            self.core.trigger_background(Trigger::Notice, None);
        }
        Ok(())
    }

    /// Handles a rotation notice payload that already passed [`is_server_rotation_notice`].
    /// Invalid, stale or duplicate notices are ignored without any Control read.
    pub fn on_rotation_notice(&self, payload: &[u8]) {
        if self.core.is_disposed() {
            return;
        }
        let Some(notice) = parse_rotation_notice(payload, &self.core.room_id) else {
            return;
        };
        let local = self.core.local_identity_for_self_filter();
        {
            let mut st = self.core.lock();
            if st.disposed {
                return;
            }
            if local.as_deref() == Some(notice.publisher_identity.as_str()) {
                return;
            }
            if st
                .installed_generation
                .get(&notice.publisher_identity)
                .is_some_and(|installed| *installed >= notice.key_generation)
            {
                return;
            }
            st.consecutive_failures = 0;
            st.no_progress_retries = 0;
            st.reported = false;
            self.core.cancel_retry_timer(&mut st);
        }
        self.core.trigger_background(Trigger::Notice, Some(notice));
    }

    /// Applies the server-origin filter to an upstream `RoomEvent::DataReceived` and forwards a
    /// matching payload to [`on_rotation_notice`](Self::on_rotation_notice).
    pub fn on_data_received(
        &self,
        payload: &[u8],
        topic: Option<&str>,
        reliable: bool,
        has_participant: bool,
    ) {
        if is_server_rotation_notice(payload, topic, reliable, has_participant) {
            self.on_rotation_notice(payload);
        }
    }

    /// Self-heals after an upstream E2EE failure state (`RoomEvent::E2eeStateChanged` with
    /// `EncryptionFailed`, `DecryptionFailed`, `MissingKey` or `InternalError`).
    pub fn on_encryption_error(&self, _participant_identity: Option<&str>) {
        self.core.schedule_self_heal();
    }

    /// Self-heals when `RoomEvent::TrackSubscribed` names a publisher whose key is not installed.
    pub fn on_track_subscribed(&self, publisher_identity: &str) {
        if !is_media_identity(publisher_identity) {
            return;
        }
        {
            let st = self.core.lock();
            if st.disposed || st.known_peers.contains(publisher_identity) {
                return;
            }
        }
        self.core.schedule_self_heal();
    }

    /// Resets the backoff and reads the keys once after `RoomEvent::Reconnected`.
    pub fn on_reconnected(&self) {
        {
            let mut st = self.core.lock();
            if st.disposed {
                return;
            }
            st.consecutive_failures = 0;
            st.no_progress_retries = 0;
            st.reported = false;
            self.core.cancel_retry_timer(&mut st);
        }
        self.core.trigger_background(Trigger::Reconnected, None);
    }

    /// Re-applies the local sender's active key index after `RoomEvent::LocalTrackPublished`: upstream
    /// creates the new track's frame cryptor without a key index, so the sink's
    /// `activate_sender_key_index` sets it on the new cryptor too.
    pub fn on_local_track_published(&self) -> Result<(), OneSayError> {
        let active = {
            let st = self.core.lock();
            if st.disposed {
                return Ok(());
            }
            st.active_sender.clone()
        };
        match active {
            Some((key_index, identity)) => self.core.sink.activate_sender_key_index(key_index, &identity),
            None => Ok(()),
        }
    }

    /// The local sender's active key index, once a sender key was installed.
    pub fn active_sender_key_index(&self) -> Option<u32> {
        self.core.lock().active_sender.as_ref().map(|(key_index, _)| *key_index)
    }

    /// Stops the controller: cancels any pending retry and forgets installed-key bookkeeping. Keys
    /// already installed in LiveKit stay there.
    pub fn dispose(&self) {
        self.core.dispose();
    }

    pub fn is_disposed(&self) -> bool {
        self.core.is_disposed()
    }
}

impl Drop for OneSayMediaKeyController {
    fn drop(&mut self) {
        self.core.dispose();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trigger {
    Notice,
    Reconnected,
    SelfHeal,
    Retry,
}

struct RotationNotice {
    publisher_identity: String,
    key_generation: i64,
}

#[derive(Default)]
struct ControllerState {
    disposed: bool,
    inflight: Option<Arc<Flight>>,
    pending_general: bool,
    pending_targets: BTreeMap<String, i64>,
    observed_response: bool,
    has_local_sender: bool,
    reported: bool,
    consecutive_failures: u32,
    no_progress_retries: u32,
    retry_timer: Option<u64>,
    last_timer_id: u64,
    installed_generation: BTreeMap<String, i64>,
    installed_epochs: BTreeMap<String, BTreeSet<i64>>,
    known_peers: BTreeSet<String>,
    active_sender: Option<(u32, String)>,
}

impl ControllerState {
    fn is_installed(&self, key: &PlannedKey) -> bool {
        match key.version {
            KeyVersion::Generation(generation) => self
                .installed_generation
                .get(&key.identity)
                .is_some_and(|installed| *installed >= generation),
            KeyVersion::LegacyEpoch(epoch) => self
                .installed_epochs
                .get(&key.identity)
                .is_some_and(|epochs| epochs.contains(&epoch)),
        }
    }

    fn record_installed(&mut self, key: &PlannedKey, is_receiver: bool) {
        match key.version {
            KeyVersion::Generation(generation) => {
                let entry = self
                    .installed_generation
                    .entry(key.identity.clone())
                    .or_insert(generation);
                if generation > *entry {
                    *entry = generation;
                }
            }
            KeyVersion::LegacyEpoch(epoch) => {
                let epochs = self.installed_epochs.entry(key.identity.clone()).or_default();
                epochs.insert(epoch);
                // Bounded bookkeeping: keep at most the 16 ring slots of epochs per identity.
                while epochs.len() > E2EE_KEYRING_SIZE as usize {
                    epochs.pop_first();
                }
            }
        }
        if is_receiver {
            self.known_peers.insert(key.identity.clone());
        }
    }

    fn take_pending_work(&mut self, local_identity: Option<&str>) -> bool {
        if let Some(local) = local_identity {
            self.pending_targets.remove(local);
        }
        let installed = &self.installed_generation;
        self.pending_targets
            .retain(|identity, target| installed.get(identity).is_none_or(|current| *current < *target));
        let pending = self.pending_general || !self.pending_targets.is_empty();
        if pending {
            self.clear_pending();
        }
        pending
    }

    fn clear_pending(&mut self) {
        self.pending_general = false;
        self.pending_targets.clear();
    }
}

/// One shared refresh: concurrent callers wait for the same outcome.
struct Flight {
    outcome: Mutex<Option<Result<bool, OneSayError>>>,
    done: Condvar,
}

impl Flight {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            outcome: Mutex::new(None),
            done: Condvar::new(),
        })
    }

    fn complete(&self, outcome: Result<bool, OneSayError>) {
        let mut guard = self.outcome.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(outcome);
        self.done.notify_all();
    }

    fn wait(&self) -> Result<bool, OneSayError> {
        let guard = self.outcome.lock().unwrap_or_else(|e| e.into_inner());
        let guard = self
            .done
            .wait_while(guard, |outcome| outcome.is_none())
            .unwrap_or_else(|e| e.into_inner());
        guard.clone().unwrap_or_else(|| Err(refresh_failed("")))
    }
}

struct ControllerCore {
    connection_id: String,
    room_id: String,
    connection_generation: i64,
    read: MediaKeysReader,
    sink: Arc<dyn MediaKeySink>,
    local_identity: Option<LocalIdentityFn>,
    failed: Option<MediaKeyFailedCallback>,
    run_after: Option<MediaKeyRunAfterFn>,
    state: Mutex<ControllerState>,
    timer_wake: Condvar,
}

impl ControllerCore {
    fn lock(&self) -> MutexGuard<'_, ControllerState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_disposed(&self) -> bool {
        self.lock().disposed
    }

    fn dispose(&self) {
        let mut st = self.lock();
        st.disposed = true;
        st.clear_pending();
        st.retry_timer = None;
        st.installed_generation.clear();
        st.installed_epochs.clear();
        st.known_peers.clear();
        st.active_sender = None;
        self.timer_wake.notify_all();
    }

    fn cancel_retry_timer(&self, st: &mut ControllerState) {
        if st.retry_timer.take().is_some() {
            self.timer_wake.notify_all();
        }
    }

    /// The local identity, only when a response showed this connection has no sender key.
    fn local_identity_for_self_filter(&self) -> Option<String> {
        let applies = {
            let st = self.lock();
            st.observed_response && !st.has_local_sender
        };
        if !applies {
            return None;
        }
        self.local_identity.as_ref().and_then(|identity| identity())
    }

    fn run_single_flight(self: &Arc<Self>) -> Result<bool, OneSayError> {
        let (flight, owner) = {
            let mut st = self.lock();
            if st.disposed {
                return Err(encryption_error("RTC media keys are closed.", &self.connection_id));
            }
            match &st.inflight {
                Some(flight) => (Arc::clone(flight), false),
                None => {
                    let flight = Flight::new();
                    st.inflight = Some(Arc::clone(&flight));
                    (flight, true)
                }
            }
        };
        if owner {
            self.execute_flight(&flight);
        }
        flight.wait()
    }

    fn execute_flight(&self, flight: &Arc<Flight>) {
        let outcome = catch_unwind(AssertUnwindSafe(|| self.refresh_once()))
            .unwrap_or_else(|_| Err(refresh_failed(&self.connection_id)));
        {
            let mut st = self.lock();
            if st
                .inflight
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, flight))
            {
                st.inflight = None;
            }
        }
        flight.complete(outcome);
    }

    fn trigger_background(self: &Arc<Self>, trigger: Trigger, target: Option<RotationNotice>) {
        let flight = {
            let mut st = self.lock();
            if st.disposed {
                return;
            }
            if st.inflight.is_some() {
                match target {
                    Some(notice) => {
                        let entry = st
                            .pending_targets
                            .entry(notice.publisher_identity)
                            .or_insert(notice.key_generation);
                        if notice.key_generation > *entry {
                            *entry = notice.key_generation;
                        }
                    }
                    None => st.pending_general = true,
                }
                return;
            }
            let flight = Flight::new();
            st.inflight = Some(Arc::clone(&flight));
            flight
        };
        let core = Arc::clone(self);
        self.run_task(
            Duration::ZERO,
            None,
            Box::new(move || {
                core.execute_flight(&flight);
                let outcome = flight.wait();
                core.after_background(trigger, outcome);
            }),
        );
    }

    fn after_background(self: &Arc<Self>, trigger: Trigger, outcome: Result<bool, OneSayError>) {
        match outcome {
            Ok(progressed) => {
                let local = self.local_identity_for_self_filter();
                let rerun = {
                    let mut st = self.lock();
                    if st.disposed {
                        return;
                    }
                    st.consecutive_failures = 0;
                    if progressed {
                        st.no_progress_retries = 0;
                        st.reported = false;
                        self.cancel_retry_timer(&mut st);
                    } else if trigger == Trigger::SelfHeal {
                        st.no_progress_retries += 1;
                    }
                    st.take_pending_work(local.as_deref())
                        && (progressed || st.no_progress_retries < E2EE_MAX_BACKOFF_RETRIES)
                };
                if rerun {
                    self.trigger_background(Trigger::Notice, None);
                }
            }
            Err(error) => {
                let retry_attempt = {
                    let mut st = self.lock();
                    if st.disposed {
                        return;
                    }
                    st.clear_pending();
                    if error.retryable {
                        st.consecutive_failures += 1;
                        (st.consecutive_failures <= E2EE_MAX_BACKOFF_RETRIES)
                            .then(|| st.consecutive_failures - 1)
                    } else {
                        None
                    }
                };
                match retry_attempt {
                    Some(attempt) => self.schedule_backoff(Trigger::Retry, attempt),
                    None => self.report_failure(error),
                }
            }
        }
    }

    fn schedule_backoff(self: &Arc<Self>, trigger: Trigger, attempt: u32) {
        let timer_id = {
            let mut st = self.lock();
            if st.disposed || st.retry_timer.is_some() {
                return;
            }
            st.last_timer_id += 1;
            let id = st.last_timer_id;
            st.retry_timer = Some(id);
            id
        };
        let slot = (attempt as usize).min(E2EE_REFRESH_BACKOFF.len() - 1);
        let backoff = E2EE_REFRESH_BACKOFF[slot];
        let core = Arc::clone(self);
        self.run_task(
            backoff,
            Some(timer_id),
            Box::new(move || core.fire_retry_timer(timer_id, trigger)),
        );
    }

    fn fire_retry_timer(self: &Arc<Self>, timer_id: u64, trigger: Trigger) {
        {
            let mut st = self.lock();
            if st.retry_timer != Some(timer_id) {
                return;
            }
            st.retry_timer = None;
            if st.disposed {
                return;
            }
        }
        self.trigger_background(trigger, None);
    }

    fn schedule_self_heal(self: &Arc<Self>) {
        let backoff_attempt = {
            let mut st = self.lock();
            if st.disposed {
                return;
            }
            let npr = st.no_progress_retries;
            let cf = st.consecutive_failures;
            if st.inflight.is_some() {
                if npr < E2EE_MAX_BACKOFF_RETRIES && cf < E2EE_MAX_BACKOFF_RETRIES {
                    st.pending_general = true;
                }
                return;
            }
            if st.retry_timer.is_some() {
                return;
            }
            if npr >= E2EE_MAX_BACKOFF_RETRIES || cf >= E2EE_MAX_BACKOFF_RETRIES {
                return;
            }
            (npr != 0 || cf != 0).then(|| npr.max(cf) - 1)
        };
        match backoff_attempt {
            None => self.trigger_background(Trigger::SelfHeal, None),
            Some(attempt) => self.schedule_backoff(Trigger::SelfHeal, attempt),
        }
    }

    fn report_failure(&self, error: OneSayError) {
        {
            let mut st = self.lock();
            if st.reported || st.disposed {
                return;
            }
            st.reported = true;
        }
        if let Some(failed) = &self.failed {
            failed(error);
        }
    }

    /// Runs `task` once after `delay` through the injected hook, or on a short-lived thread that a
    /// cancelled retry or `dispose` wakes early (the task then finds its retry cancelled and returns).
    fn run_task(self: &Arc<Self>, delay: Duration, timer_id: Option<u64>, task: MediaKeyTask) {
        if let Some(hook) = &self.run_after {
            hook(delay, task);
            return;
        }
        let slot = Arc::new(Mutex::new(Some(task)));
        let thread_slot = Arc::clone(&slot);
        let core = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name("onesay-e2ee-media-keys".to_string())
            .spawn(move || {
                if let Some(id) = timer_id {
                    let st = core.lock();
                    let wait = core.timer_wake.wait_timeout_while(st, delay, |st| {
                        !st.disposed && st.retry_timer == Some(id)
                    });
                    drop(wait);
                }
                let task = thread_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
                if let Some(task) = task {
                    task();
                }
            });
        if spawned.is_err() {
            let task = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(task) = task {
                task();
            }
        }
    }

    fn refresh_once(&self) -> Result<bool, OneSayError> {
        if self.is_disposed() {
            return Ok(false);
        }
        let value = (self.read)()?;
        if self.is_disposed() {
            return Ok(false);
        }
        let plan = plan_media_keys(&value, &self.connection_id, self.connection_generation)?;
        self.install_plan(&plan)
    }

    fn install_plan(&self, plan: &MediaKeyPlan) -> Result<bool, OneSayError> {
        let mut progressed = false;
        let mut installed_receivers = 0usize;
        // Receivers FIRST, so the local sender's key is always the last one installed.
        for key in &plan.receivers {
            {
                let mut st = self.lock();
                if st.disposed {
                    continue;
                }
                if st.is_installed(key) {
                    st.known_peers.insert(key.identity.clone());
                    continue;
                }
            }
            self.sink
                .install_media_key(&key.material, &key.identity, key.key_index)?;
            {
                let mut st = self.lock();
                if !st.disposed {
                    st.record_installed(key, true);
                }
            }
            installed_receivers += 1;
            progressed = true;
        }

        {
            let mut st = self.lock();
            st.observed_response = true;
            st.has_local_sender = !plan.sender.is_empty();
        }
        // The sender LAST: re-installed whenever a receiver was installed in this refresh.
        let mut installed_any = installed_receivers > 0;
        let mut installed_sender: Vec<&PlannedKey> = Vec::with_capacity(plan.sender.len());
        for key in &plan.sender {
            let fresh = {
                let st = self.lock();
                if st.disposed {
                    continue;
                }
                !st.is_installed(key)
            };
            if !fresh && !installed_any {
                continue;
            }
            self.sink
                .install_media_key(&key.material, &key.identity, key.key_index)?;
            installed_any = true;
            if fresh {
                progressed = true;
            }
            installed_sender.push(key);
        }

        // Native LiveKit separates `set_key` from the sender's active key index: activate the index
        // of the last installed sender key once. The sender's keys count as installed only after
        // that activation returns, so a refresh after a failed activation installs and activates again.
        if let Some(last) = installed_sender.last() {
            if self.is_disposed() {
                return Ok(progressed);
            }
            self.sink
                .activate_sender_key_index(last.key_index, &last.identity)?;
            let mut st = self.lock();
            if !st.disposed {
                for key in &installed_sender {
                    st.record_installed(key, false);
                }
                st.active_sender = Some((last.key_index, last.identity.clone()));
            }
        }
        Ok(progressed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyVersion {
    Generation(i64),
    LegacyEpoch(i64),
}

/// A decoded key awaiting install; its bytes are zeroized when it is dropped.
struct PlannedKey {
    identity: String,
    version: KeyVersion,
    key_index: u32,
    material: Vec<u8>,
}

impl Drop for PlannedKey {
    fn drop(&mut self) {
        zeroize_vec(&mut self.material);
    }
}

struct MediaKeyPlan {
    receivers: Vec<PlannedKey>,
    sender: Vec<PlannedKey>,
}

fn encryption_error(message: &str, connection_id: &str) -> OneSayError {
    let code = OneSayErrorCode::ResourceStateInvalid;
    let details = (!connection_id.is_empty()).then(|| {
        let mut details = BTreeMap::new();
        details.insert(
            "resource_id".to_string(),
            JsonValue::String(connection_id.to_string()),
        );
        details
    });
    OneSayError {
        code: Some(code),
        raw_code: code.wire_code().to_string(),
        status: None,
        error_type: ERROR_TYPE.to_string(),
        message: message.to_string(),
        request_id: None,
        retry_after_ms: None,
        details,
        retryable: false,
    }
}

fn invalid_response(connection_id: &str) -> OneSayError {
    encryption_error("RTC media key response is invalid.", connection_id)
}

/// A panic in the reader or the sink: retried like a transient failure.
fn refresh_failed(connection_id: &str) -> OneSayError {
    let mut error = encryption_error("RTC media keys could not be refreshed.", connection_id);
    error.retryable = true;
    error
}

fn is_media_identity(identity: &str) -> bool {
    identity.len() == 32 && identity.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn timestamp_ms(input: &str) -> Option<i64> {
    let ts = parse_rfc3339_utc(input).ok()?;
    ts.secs
        .checked_mul(1000)?
        .checked_add(i64::from(ts.nanos / 1_000_000))
}

fn decode_media_key(encoded: &str) -> Option<Vec<u8>> {
    if encoded.len() != 44 {
        return None;
    }
    let mut decoded = base64_decode_std(encoded).ok()?;
    if decoded.len() != E2EE_MEDIA_KEY_BYTE_LENGTH {
        zeroize_vec(&mut decoded);
        return None;
    }
    Some(decoded)
}

fn plan_media_keys(
    value: &RTCMediaKeysResource,
    connection_id: &str,
    connection_generation: i64,
) -> Result<MediaKeyPlan, OneSayError> {
    // `issued_at` is parsed only; it is never compared with a local clock.
    let issued_ms = timestamp_ms(&value.issued_at);
    let Some(issued_ms) = issued_ms.filter(|_| {
        value.connection_id == connection_id
            && value.connection_generation == connection_generation
            && value.media_encryption == "e2ee"
            && value.receivers.len() <= E2EE_MAX_RECEIVERS
    }) else {
        return Err(invalid_response(connection_id));
    };
    let generation_mode = match value.key_model.as_deref() {
        Some("generation") => true,
        None => false,
        Some(_) => return Err(invalid_response(connection_id)),
    };

    let mut seen = BTreeSet::new();
    let mut receivers = Vec::new();
    let mut sender = Vec::new();
    if generation_mode {
        for receiver in &value.receivers {
            if !seen.insert(receiver.publisher_identity.as_str()) {
                return Err(encryption_error(
                    "RTC media key response contains duplicate receiver identities.",
                    connection_id,
                ));
            }
            receivers.push(plan_generation(
                &receiver.publisher_identity,
                receiver.current_key.as_ref(),
                connection_id,
            )?);
        }
        if let Some(local) = &value.sender {
            if seen.contains(local.publisher_identity.as_str()) {
                return Err(encryption_error(
                    "RTC media key response sender collides with receiver.",
                    connection_id,
                ));
            }
            sender.push(plan_generation(
                &local.publisher_identity,
                local.current_key.as_ref(),
                connection_id,
            )?);
        }
    } else {
        let expires_ms = value.expires_at.as_deref().and_then(timestamp_ms);
        let Some(expires_ms) = expires_ms.filter(|expires| {
            *expires > issued_ms
                && expires
                    .checked_sub(issued_ms)
                    .is_some_and(|window| window <= 2 * LEGACY_EPOCH_MS)
        }) else {
            return Err(invalid_response(connection_id));
        };
        for receiver in &value.receivers {
            if !seen.insert(receiver.publisher_identity.as_str()) {
                return Err(encryption_error(
                    "RTC media key response contains duplicate receiver identities.",
                    connection_id,
                ));
            }
            receivers.extend(plan_legacy(
                &receiver.publisher_identity,
                receiver.keys.as_deref(),
                issued_ms,
                expires_ms,
                connection_id,
            )?);
        }
        if let Some(local) = &value.sender {
            if seen.contains(local.publisher_identity.as_str()) {
                return Err(encryption_error(
                    "RTC media key response sender collides with receiver.",
                    connection_id,
                ));
            }
            let mut planned = plan_legacy(
                &local.publisher_identity,
                local.keys.as_deref(),
                issued_ms,
                expires_ms,
                connection_id,
            )?;
            // The current epoch (position 0) is installed LAST and becomes the active sender index.
            planned.reverse();
            sender = planned;
        }
    }
    Ok(MediaKeyPlan { receivers, sender })
}

fn plan_generation(
    identity: &str,
    current_key: Option<&RTCMediaKeyGeneration>,
    connection_id: &str,
) -> Result<PlannedKey, OneSayError> {
    // A generation entry without `current_key` (only `keys`, or no key at all) is invalid:
    // zero installs is never success.
    let Some(current) = current_key.filter(|_| is_media_identity(identity)) else {
        return Err(invalid_response(connection_id));
    };
    let generation = current.key_generation;
    if !(0..=MAX_SAFE_INTEGER).contains(&generation)
        || i64::from(current.key_index) != generation % E2EE_KEYRING_SIZE
    {
        return Err(invalid_response(connection_id));
    }
    let key_index = u32::try_from(current.key_index).map_err(|_| invalid_response(connection_id))?;
    let material = decode_media_key(&current.key).ok_or_else(|| invalid_response(connection_id))?;
    Ok(PlannedKey {
        identity: identity.to_string(),
        version: KeyVersion::Generation(generation),
        key_index,
        material,
    })
}

fn plan_legacy(
    identity: &str,
    keys: Option<&[RTCMediaKeyEntry]>,
    issued_ms: i64,
    expires_ms: i64,
    connection_id: &str,
) -> Result<Vec<PlannedKey>, OneSayError> {
    let Some(keys) = keys.filter(|keys| is_media_identity(identity) && (1..=2).contains(&keys.len()))
    else {
        return Err(invalid_response(connection_id));
    };
    let current = issued_ms.div_euclid(LEGACY_EPOCH_MS);
    // Already decoded entries are zeroized by `PlannedKey::drop` when an entry fails.
    let mut out = Vec::with_capacity(keys.len());
    for (position, entry) in keys.iter().enumerate() {
        let expected_epoch = current.checked_add(position as i64);
        let starts_ms = timestamp_ms(&entry.starts_at);
        let ends_ms = timestamp_ms(&entry.ends_at);
        let slot_start = entry.epoch.checked_mul(LEGACY_EPOCH_MS);
        let valid = (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&entry.epoch)
            && expected_epoch == Some(entry.epoch)
            && i64::from(entry.key_index) == entry.epoch % E2EE_KEYRING_SIZE
            && slot_start.is_some()
            && starts_ms == slot_start
            && ends_ms.is_some()
            && starts_ms.and_then(|start| start.checked_add(LEGACY_EPOCH_MS)) == ends_ms
            && starts_ms.is_some_and(|start| start < expires_ms);
        let Some(key_index) = u32::try_from(entry.key_index).ok().filter(|_| valid) else {
            return Err(invalid_response(connection_id));
        };
        let Some(material) = decode_media_key(&entry.key) else {
            return Err(invalid_response(connection_id));
        };
        out.push(PlannedKey {
            identity: identity.to_string(),
            version: KeyVersion::LegacyEpoch(entry.epoch),
            key_index,
            material,
        });
    }
    Ok(out)
}

#[derive(Debug, PartialEq)]
enum NoticeValue {
    Str(String),
    Int(i64),
    Other,
}

/// Strictly parses `{"v":1,"room_id":...,"publisher_identity":...,"key_generation":...,"reason":...}`:
/// exactly these five keys, no duplicates, no trailing bytes, integers without fraction or exponent.
fn parse_rotation_notice(payload: &[u8], expected_room_id: &str) -> Option<RotationNotice> {
    if payload.is_empty() || payload.len() > E2EE_MAX_ROTATION_NOTICE_BYTES {
        return None;
    }
    let text = std::str::from_utf8(payload).ok()?;
    let fields = FlatJson::new(text).object()?;
    if fields.len() != 5 {
        return None;
    }
    let field = |name: &str| fields.iter().find(|(key, _)| key == name).map(|(_, value)| value);
    if field("v")? != &NoticeValue::Int(1) {
        return None;
    }
    let NoticeValue::Str(room_id) = field("room_id")? else {
        return None;
    };
    let NoticeValue::Str(publisher_identity) = field("publisher_identity")? else {
        return None;
    };
    let NoticeValue::Int(key_generation) = field("key_generation")? else {
        return None;
    };
    let NoticeValue::Str(reason) = field("reason")? else {
        return None;
    };
    if room_id != expected_room_id
        || !is_media_identity(publisher_identity)
        || !(0..=MAX_SAFE_INTEGER).contains(key_generation)
        || !NOTICE_REASONS.contains(&reason.as_str())
    {
        return None;
    }
    Some(RotationNotice {
        publisher_identity: publisher_identity.clone(),
        key_generation: *key_generation,
    })
}

/// Minimal strict parser for one flat JSON object of scalar values (nested values are refused).
struct FlatJson<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> FlatJson<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn expect(&mut self, byte: u8) -> Option<()> {
        (self.bump()? == byte).then_some(())
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn object(mut self) -> Option<Vec<(String, NoticeValue)>> {
        self.skip_ws();
        self.expect(b'{')?;
        self.skip_ws();
        let mut fields: Vec<(String, NoticeValue)> = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
        } else {
            loop {
                self.skip_ws();
                let key = self.string()?;
                self.skip_ws();
                self.expect(b':')?;
                self.skip_ws();
                let value = self.value()?;
                if fields.len() >= MAX_NOTICE_FIELDS || fields.iter().any(|(seen, _)| *seen == key) {
                    return None;
                }
                fields.push((key, value));
                self.skip_ws();
                match self.bump()? {
                    b',' => {}
                    b'}' => break,
                    _ => return None,
                }
            }
        }
        self.skip_ws();
        (self.pos == self.bytes.len()).then_some(fields)
    }

    fn value(&mut self) -> Option<NoticeValue> {
        match self.peek()? {
            b'"' => self.string().map(NoticeValue::Str),
            b'-' | b'0'..=b'9' => self.number(),
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            _ => None,
        }
    }

    fn literal(&mut self, word: &[u8]) -> Option<NoticeValue> {
        let end = self.pos.checked_add(word.len())?;
        (self.bytes.get(self.pos..end)? == word).then(|| {
            self.pos = end;
            NoticeValue::Other
        })
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Option<NoticeValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        let mut integer = true;
        if self.peek() == Some(b'.') {
            integer = false;
            self.pos += 1;
            if self.digits() == 0 {
                return None;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            integer = false;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return None;
            }
        }
        if !integer {
            return Some(NoticeValue::Other);
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        Some(text.parse::<i64>().map_or(NoticeValue::Other, NoticeValue::Int))
    }

    fn hex4(&mut self) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            let digit = char::from(self.bump()?).to_digit(16)?;
            value = (value << 4) | digit;
        }
        Some(value)
    }

    fn string(&mut self) -> Option<String> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            match self.bump()? {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let ch = match self.bump()? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let high = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&high) {
                                self.expect(b'\\')?;
                                self.expect(b'u')?;
                                let low = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return None;
                                }
                                0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
                            } else {
                                high
                            };
                            char::from_u32(code)?
                        }
                        _ => return None,
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                byte if byte < 0x20 => return None,
                byte => out.push(byte),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLISHER: &str = "0123456789abcdef0123456789abcdef";

    fn notice(body: &str) -> Option<RotationNotice> {
        parse_rotation_notice(body.as_bytes(), "room_1")
    }

    #[test]
    fn strict_notice_parser_accepts_exactly_the_five_keys() {
        let ok = notice(&format!(
            r#"{{"v":1,"room_id":"room_1","publisher_identity":"{PUBLISHER}","key_generation":7,"reason":"member_revoked"}}"#
        ))
        .expect("valid notice");
        assert_eq!(ok.publisher_identity, PUBLISHER);
        assert_eq!(ok.key_generation, 7);

        // "room" + JSON escape of '_' (backslash, 'u', "005f") + "1" == "room_1".
        let escaped_room = ["room", "\\", "u005f", "1"].concat();
        let escaped = notice(&format!(
            r#" {{ "v" : 1 , "room_id" : "{escaped_room}", "publisher_identity":"{PUBLISHER}","key_generation":0,"reason":"publisher_joined"}} "#
        ));
        assert!(escaped.is_some(), "JSON escapes and whitespace are valid JSON");

        for bad in [
            format!(r#"{{"v":1,"v":1,"room_id":"room_1","publisher_identity":"{PUBLISHER}","key_generation":7,"reason":"member_revoked"}}"#),
            format!(r#"{{"v":1,"room_id":"room_1","room_id":"room_1","publisher_identity":"{PUBLISHER}","key_generation":7}}"#),
            format!(r#"{{"v":1,"room_id":"room_1","publisher_identity":"{PUBLISHER}","key_generation":7,"reason":"member_revoked"}}x"#),
            format!(r#"{{"v":1,"room_id":"room_1","publisher_identity":"{PUBLISHER}","key_generation":{{"n":7}},"reason":"member_revoked"}}"#),
            format!(r#"{{"v":1,"room_id":"room_1","publisher_identity":"{PUBLISHER}","key_generation":[7],"reason":"member_revoked"}}"#),
            format!(r#"{{"v":1,"room_id":"room_1","publisher_identity":"{PUBLISHER}","key_generation":-1,"reason":"member_revoked"}}"#),
            format!(r#"{{"v":1,"room_id":"room_1","publisher_identity":"{PUBLISHER}","key_generation":9007199254740992,"reason":"member_revoked"}}"#),
            format!(r#"{{"v":1,"room_id":"room_1","publisher_identity":"{PUBLISHER}","key_generation":7e0,"reason":"member_revoked"}}"#),
            format!(r#"{{"v":1.0,"room_id":"room_1","publisher_identity":"{PUBLISHER}","key_generation":7,"reason":"member_revoked"}}"#),
            format!(r#"{{"v":2,"room_id":"room_1","publisher_identity":"{PUBLISHER}","key_generation":7,"reason":"member_revoked"}}"#),
            format!(r#"{{"v":1,"room_id":"room_1","publisher_identity":"{}","key_generation":7,"reason":"member_revoked"}}"#, PUBLISHER.to_uppercase()),
            format!(r#"{{"v":1,"room_id":"room_1","publisher_identity":"{PUBLISHER}","key_generation":07,"reason":"member_revoked"}}"#),
            "\u{feff}{}".to_string(),
            "[]".to_string(),
            String::new(),
        ] {
            assert!(notice(&bad).is_none(), "must reject {bad}");
        }
        assert!(parse_rotation_notice(&[0xff, 0xfe], "room_1").is_none());
        assert!(parse_rotation_notice(&vec![b' '; E2EE_MAX_ROTATION_NOTICE_BYTES + 1], "room_1").is_none());
    }

    #[test]
    fn media_identity_is_32_lowercase_hex() {
        assert!(is_media_identity(PUBLISHER));
        assert!(!is_media_identity("0123456789ABCDEF0123456789abcdef"));
        assert!(!is_media_identity("0123456789abcdef0123456789abcde"));
        assert!(!is_media_identity("0123456789abcdef0123456789abcdeg"));
    }
}
