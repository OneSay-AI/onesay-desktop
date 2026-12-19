//! One connection to the helper process: the `hello` handshake with the capability, then requests through the [`Relay`], with
//! the helper's approval requests put to the person at the desktop.
//!
//! The pipe is any `Read + Write` (the helper's named pipe in the app, an in-memory fake in tests). A pipe error or a protocol
//! violation leaves the session broken: the caller stops the helper, and the next request starts a fresh one.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::time::Duration;

use serde_json::{json, Map, Value};

use super::errors::{HostErrorCode, OutwardError};
use super::frames::{read_pipe_frame, write_pipe_frame, OutboundFrame};
use super::relay::{ApprovalCardRequest, PipeEvent, Relay};

/// Asks the person at the desktop. Returns true only for an explicit approval; a denial, a timeout, a stop or a closed card is
/// false. `notify` carries the card's `cu.consent` when the person decides it.
pub trait ApprovalPrompt {
    fn decide(&mut self, card: &ApprovalCardRequest, notify: &mut dyn FnMut(OutboundFrame))
        -> bool;

    /// Same as [`decide`], but receives the host's stop/shutdown predicate so an implementation that acquires an internal
    /// lock (like [`super::approval::GatePrompt`]) can re-check stopped state under that lock before opening a card.
    fn decide_with_stop_check(
        &mut self,
        card: &ApprovalCardRequest,
        notify: &mut dyn FnMut(OutboundFrame),
        should_stop: &dyn Fn() -> bool,
    ) -> bool {
        if should_stop() {
            return false;
        }
        self.decide(card, notify)
    }
}

/// A random host request id (128 bits from the OS RNG), so nothing outside the host can predict it.
pub fn random_host_id() -> Result<String, OutwardError> {
    let mut bytes = [0_u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| OutwardError::host(HostErrorCode::HelperUnavailable))?;
    Ok(format!("h-{}", hex::encode(bytes)))
}

/// A connected, authenticated helper session.
pub struct HostSession<P> {
    pipe: P,
    relay: Relay,
    broken: bool,
    observations: Observations,
    windows: super::windows::WindowRules,
}

/// How many windows' last observations the host keeps.
const MAX_OBSERVED_WINDOWS: usize = 16;
/// The longest element label a card shows (an accessibility name can be a whole document line).
const MAX_ELEMENT_LABEL_CHARS: usize = 200;

/// The last observation of each window, reduced to its elements' names and roles: the card names the element an action targets.
/// Screenshot bytes are never kept.
#[derive(Default)]
struct Observations {
    /// Most recent first: (window id, observation id, element id -> "name (role)").
    by_window: Vec<(String, String, HashMap<String, String>)>,
}

impl Observations {
    fn record(&mut self, result: &Value) {
        let Some(observation_id) = result.get("observation_id").and_then(Value::as_str) else {
            return;
        };
        let window = super::windows::window_id(result.get("window").and_then(|w| w.get("id")))
            .unwrap_or_default();
        let mut labels = HashMap::new();
        let elements = result
            .get("accessibility")
            .and_then(|accessibility| accessibility.get("elements"))
            .and_then(Value::as_array);
        for element in elements.into_iter().flatten() {
            let Some(id) = element.get("id").and_then(Value::as_str) else {
                continue;
            };
            let name = element
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            let role = element
                .get("control_type_name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            let label = match (name.is_empty(), role.is_empty()) {
                (true, true) => continue,
                (false, true) => name.to_string(),
                (true, false) => format!("({role})"),
                (false, false) => format!("{name} ({role})"),
            };
            let label: String = label.split_whitespace().collect::<Vec<_>>().join(" ");
            let label = if label.chars().count() > MAX_ELEMENT_LABEL_CHARS {
                format!(
                    "{}...",
                    label
                        .chars()
                        .take(MAX_ELEMENT_LABEL_CHARS)
                        .collect::<String>()
                )
            } else {
                label
            };
            labels.insert(id.to_string(), label);
        }
        if !window.is_empty() {
            self.by_window.retain(|(known, _, _)| *known != window);
        }
        self.by_window
            .insert(0, (window, observation_id.to_string(), labels));
        self.by_window.truncate(MAX_OBSERVED_WINDOWS);
    }

    fn clear(&mut self) {
        self.by_window.clear();
    }

    fn remove_window(&mut self, window_id: &str) {
        if !window_id.is_empty() {
            self.by_window.retain(|(known, _, _)| known != window_id);
        }
    }

    /// The label of the element a request names (`observation_id` and `element_id` in its canonical params).
    fn label_for(&self, params_canonical: &str) -> Option<String> {
        let params: Value = serde_json::from_str(params_canonical).ok()?;
        let observation_id = params.get("observation_id")?.as_str()?;
        let element_id = params.get("element_id")?.as_str()?;
        self.by_window
            .iter()
            .find(|(_, observed, _)| observed == observation_id)
            .and_then(|(_, _, labels)| labels.get(element_id).cloned())
    }
}

impl<P: Read + Write> HostSession<P> {
    /// Authenticates to the helper with its capability (upstream's `hello`) and checks its protocol version.
    pub fn connect(
        mut pipe: P,
        capability: &str,
        protocol_version: u64,
        hello_id: &str,
    ) -> Result<Self, OutwardError> {
        let hello = json!({
            "request_id": hello_id,
            "method": "hello",
            "params": {"capability": capability},
            "protocol_version": protocol_version,
        });
        let start_failed = || OutwardError::host(HostErrorCode::HelperStartFailed);
        write_pipe_frame(&mut pipe, &hello).map_err(|_| start_failed())?;
        let reply = read_pipe_frame(&mut pipe).map_err(|_| start_failed())?;
        if reply.get("request_id").and_then(Value::as_str) != Some(hello_id) {
            return Err(start_failed());
        }
        if reply.get("ok").and_then(Value::as_bool) != Some(true) {
            let code = reply
                .get("error")
                .and_then(|error| error.get("code"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(OutwardError::from_helper(code));
        }
        if reply
            .get("result")
            .and_then(|result| result.get("protocol_version"))
            .and_then(Value::as_u64)
            != Some(protocol_version)
        {
            return Err(OutwardError::from_helper("protocol_mismatch"));
        }
        Ok(Self {
            pipe,
            relay: Relay::new(protocol_version),
            broken: false,
            observations: Observations::default(),
            windows: super::windows::WindowRules::default(),
        })
    }

    /// The host's own window handles (as the helper writes window ids); requests on them are refused and lists leave them out.
    pub fn set_own_windows(&mut self, ids: impl IntoIterator<Item = String>) {
        self.windows.set_own_windows(ids);
    }

    /// True after a pipe error or a protocol violation: stop the helper and connect a new session.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// Runs one cloud request to its response. `notify` receives the approval notices for the runtime; `settle` is the wait
    /// between an approval and the reply (the frame contract's `SETTLE_MS` in the app).
    #[allow(clippy::too_many_arguments)]
    pub fn handle(
        &mut self,
        cloud_id: &str,
        method: &str,
        params: &Map<String, Value>,
        host_id: String,
        settle: Duration,
        prompt: &mut dyn ApprovalPrompt,
        notify: &mut dyn FnMut(OutboundFrame),
    ) -> OutboundFrame {
        self.handle_with_stop_check(
            cloud_id,
            method,
            params,
            host_id,
            settle,
            prompt,
            notify,
            &|| false,
        )
    }

    /// Runs one cloud request to its response while polling `should_stop` before writing to the pipe, during the
    /// post-approval settle wait (refusing to write `allow` if stopped or disabled), and on pipe disconnect (returning
    /// `helper_stopped` instead of `helper_unavailable` when the host initiated the stop).
    #[allow(clippy::too_many_arguments)]
    pub fn handle_with_stop_check(
        &mut self,
        cloud_id: &str,
        method: &str,
        params: &Map<String, Value>,
        host_id: String,
        settle: Duration,
        prompt: &mut dyn ApprovalPrompt,
        notify: &mut dyn FnMut(OutboundFrame),
        should_stop: &dyn Fn() -> bool,
    ) -> OutboundFrame {
        if self.broken {
            return OutboundFrame::error(
                cloud_id,
                OutwardError::host(if should_stop() {
                    HostErrorCode::HelperStopped
                } else {
                    HostErrorCode::HelperUnavailable
                }),
            );
        }
        if should_stop() {
            return OutboundFrame::error(
                cloud_id,
                OutwardError::host(HostErrorCode::HelperStopped),
            );
        }
        if self.windows.refuses_request(params) {
            return OutboundFrame::error(
                cloud_id,
                OutwardError::host(HostErrorCode::WindowRefused),
            );
        }
        let message = match self.relay.begin(cloud_id, method, params, host_id) {
            Ok(message) => message,
            Err(refusal) => return refusal,
        };
        if write_pipe_frame(&mut self.pipe, &message).is_err() {
            return self.lost(cloud_id, should_stop());
        }
        loop {
            let incoming = match read_pipe_frame(&mut self.pipe) {
                Ok(incoming) => incoming,
                Err(_) => return self.lost(cloud_id, should_stop()),
            };
            match self.relay.on_pipe_message(&incoming) {
                PipeEvent::Response(mut response) => {
                    if let OutboundFrame::Response {
                        ok: true,
                        result: Some(result),
                        ..
                    } = &mut response
                    {
                        if !self.windows.filter_response(method, result) {
                            if let Some(wid) = super::windows::window_id(
                                result.get("window").and_then(|window| window.get("id")),
                            ) {
                                self.observations.remove_window(&wid);
                            }
                            // Observation, action_receipt or action_handoff naming a banned window: withheld.
                            return OutboundFrame::error(
                                cloud_id,
                                OutwardError::host(HostErrorCode::WindowRefused),
                            );
                        }
                        if method == "end_turn" {
                            self.observations.clear();
                            self.windows.on_end_turn();
                        } else if result.get("observation_id").is_some()
                            && result.get("accessibility").is_some()
                        {
                            self.observations.record(result);
                        }
                    }
                    return response;
                }
                PipeEvent::NeedsApproval { mut card, notice } => {
                    // desktop-helper-relay-b (r1a P3 #4): a buffered pipe frame can arrive after `cu.stop` or
                    // `shutdown` killed the helper; refuse immediately before emitting `Pending` or opening a card.
                    if should_stop() {
                        self.broken = true;
                        return OutboundFrame::error(
                            cloud_id,
                            OutwardError::host(HostErrorCode::HelperStopped),
                        );
                    }
                    card.element = self.observations.label_for(&card.params_canonical);
                    notify(notice);
                    let allow = prompt.decide_with_stop_check(&card, notify, should_stop);
                    if allow && !settle.is_zero() {
                        let deadline = std::time::Instant::now() + settle;
                        while !should_stop() {
                            let Some(remaining) =
                                deadline.checked_duration_since(std::time::Instant::now())
                            else {
                                break;
                            };
                            if remaining.is_zero() {
                                break;
                            }
                            std::thread::sleep(remaining.min(Duration::from_millis(25)));
                        }
                    }
                    // If Computer Use was disabled or stopped while deciding or settling, never send `allow` to the helper.
                    if allow && should_stop() {
                        self.broken = true;
                        if let Some((_, resolved)) = self.relay.answer_approval(false) {
                            notify(resolved);
                        }
                        return OutboundFrame::error(
                            cloud_id,
                            OutwardError::host(HostErrorCode::HelperStopped),
                        );
                    }
                    let Some((reply, resolved)) = self.relay.answer_approval(allow) else {
                        return self.lost(cloud_id, should_stop());
                    };
                    notify(resolved);
                    if write_pipe_frame(&mut self.pipe, &reply).is_err() {
                        return self.lost(cloud_id, should_stop());
                    }
                }
                PipeEvent::Violation { response } => {
                    self.broken = true;
                    return response.unwrap_or_else(|| {
                        OutboundFrame::error(
                            cloud_id,
                            OutwardError::host(HostErrorCode::HelperProtocolViolation),
                        )
                    });
                }
            }
        }
    }

    fn lost(&mut self, cloud_id: &str, host_stopped: bool) -> OutboundFrame {
        self.broken = true;
        let _ = self.relay.helper_lost();
        OutboundFrame::error(
            cloud_id,
            OutwardError::host(if host_stopped {
                HostErrorCode::HelperStopped
            } else {
                HostErrorCode::HelperUnavailable
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::computer_use_host::frames::ApprovalNotice;
    use std::collections::VecDeque;

    const VERSION: u64 = 2;

    /// A scripted helper: each complete frame the host writes is answered by `respond`, whose frames the host then reads.
    struct FakeHelper<F: FnMut(&Value) -> Vec<Value>> {
        written: Vec<u8>,
        readable: VecDeque<u8>,
        respond: F,
        seen: Vec<Value>,
    }

    impl<F: FnMut(&Value) -> Vec<Value>> FakeHelper<F> {
        fn new(respond: F) -> Self {
            Self {
                written: Vec::new(),
                readable: VecDeque::new(),
                respond,
                seen: Vec::new(),
            }
        }
    }

    impl<F: FnMut(&Value) -> Vec<Value>> Write for FakeHelper<F> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            while self.written.len() >= 4 {
                let length = u32::from_le_bytes(self.written[..4].try_into().unwrap()) as usize;
                if self.written.len() < 4 + length {
                    break;
                }
                let frame: Value = serde_json::from_slice(&self.written[4..4 + length]).unwrap();
                self.written.drain(..4 + length);
                for reply in (self.respond)(&frame) {
                    let mut bytes = Vec::new();
                    write_pipe_frame(&mut bytes, &reply).unwrap();
                    self.readable.extend(bytes);
                }
                self.seen.push(frame);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<F: FnMut(&Value) -> Vec<Value>> Read for FakeHelper<F> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.readable.len());
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "helper closed",
                ));
            }
            for slot in buf.iter_mut().take(n) {
                *slot = self.readable.pop_front().unwrap();
            }
            Ok(n)
        }
    }

    struct Answer(bool, usize);
    impl ApprovalPrompt for Answer {
        fn decide(
            &mut self,
            _card: &ApprovalCardRequest,
            _notify: &mut dyn FnMut(OutboundFrame),
        ) -> bool {
            self.1 += 1;
            self.0
        }
    }

    fn helper_with_approval() -> impl FnMut(&Value) -> Vec<Value> {
        move |frame: &Value| match frame["method"].as_str() {
            Some("hello") => vec![
                json!({"request_id": frame["request_id"], "ok": true, "result": {"protocol_version": VERSION}}),
            ],
            Some("click") => vec![json!({
                "request_id": "approval-1",
                "method": "request_app_approval",
                "params": {"canonical_app_id": "process:c:/windows/notepad.exe", "display_name": "Notepad", "identity_evidence": {}},
                "meta": {},
                "protocol_version": VERSION,
            })],
            None if frame["request_id"] == "approval-1" => {
                if frame["result"]["decision"] == "allow" {
                    vec![json!({"request_id": "h-1", "ok": true, "result": {"clicked": true}})]
                } else {
                    vec![
                        json!({"request_id": "h-1", "ok": false, "error": {"code": "app_denied", "message": "denied"}}),
                    ]
                }
            }
            _ => vec![],
        }
    }

    #[test]
    fn hello_authenticates_and_checks_the_protocol_version() {
        let session = HostSession::connect(
            FakeHelper::new(helper_with_approval()),
            "cap",
            VERSION,
            "hello-1",
        );
        assert!(session.is_ok());
        let refused = HostSession::connect(
            FakeHelper::new(|frame: &Value| {
                vec![
                    json!({"request_id": frame["request_id"], "ok": false, "error": {"code": "authentication_failed", "message": "x"}}),
                ]
            }),
            "wrong",
            VERSION,
            "hello-2",
        );
        assert_eq!(refused.err().unwrap().code, "authentication_failed");
        let other_version = HostSession::connect(
            FakeHelper::new(|frame: &Value| {
                vec![
                    json!({"request_id": frame["request_id"], "ok": true, "result": {"protocol_version": 9}}),
                ]
            }),
            "cap",
            VERSION,
            "hello-3",
        );
        assert_eq!(other_version.err().unwrap().code, "protocol_mismatch");
    }

    #[test]
    fn an_approved_action_runs_and_the_runtime_sees_pending_then_resolved() {
        let mut session = HostSession::connect(
            FakeHelper::new(helper_with_approval()),
            "cap",
            VERSION,
            "hello-1",
        )
        .unwrap();
        let mut notices = Vec::new();
        let mut prompt = Answer(true, 0);
        let response = session.handle(
            "c-1",
            "click",
            &Map::new(),
            "h-1".into(),
            Duration::ZERO,
            &mut prompt,
            &mut |frame| notices.push(frame),
        );
        assert_eq!(prompt.1, 1, "one card per action");
        assert!(matches!(response, OutboundFrame::Response { ok: true, .. }));
        assert_eq!(
            notices,
            vec![
                OutboundFrame::Approval {
                    cloud_id: "c-1".into(),
                    state: ApprovalNotice::Pending
                },
                OutboundFrame::Approval {
                    cloud_id: "c-1".into(),
                    state: ApprovalNotice::Resolved
                },
            ]
        );
        // The host's reply to the helper carries the helper's approval id and the decision; nothing else reaches the pipe.
        let reply = session
            .pipe
            .seen
            .iter()
            .find(|frame| frame["request_id"] == "approval-1")
            .unwrap();
        assert_eq!(reply["result"]["decision"], "allow");
    }

    #[test]
    fn a_denied_action_returns_the_helpers_code_and_a_broken_pipe_breaks_the_session() {
        let mut session = HostSession::connect(
            FakeHelper::new(helper_with_approval()),
            "cap",
            VERSION,
            "hello-1",
        )
        .unwrap();
        let response = session.handle(
            "c-1",
            "click",
            &Map::new(),
            "h-1".into(),
            Duration::ZERO,
            &mut Answer(false, 0),
            &mut |_| {},
        );
        let OutboundFrame::Response {
            error: Some(error), ..
        } = response
        else {
            panic!("a denial is an error response");
        };
        assert_eq!(error.code, "app_denied");
        assert!(!session.is_broken());

        // The fake helper answers nothing to this method: the read fails and the session breaks.
        let response = session.handle(
            "c-2",
            "list_windows",
            &Map::new(),
            "h-2".into(),
            Duration::ZERO,
            &mut Answer(true, 0),
            &mut |_| {},
        );
        assert_eq!(
            response,
            OutboundFrame::error("c-2", OutwardError::host(HostErrorCode::HelperUnavailable))
        );
        assert!(session.is_broken());
    }

    /// Records the card it is shown and approves it.
    struct Recorder(Vec<ApprovalCardRequest>);
    impl ApprovalPrompt for Recorder {
        fn decide(
            &mut self,
            card: &ApprovalCardRequest,
            _notify: &mut dyn FnMut(OutboundFrame),
        ) -> bool {
            self.0.push(card.clone());
            true
        }
    }

    #[test]
    fn the_card_names_the_element_from_the_last_observation_of_its_window() {
        let helper = FakeHelper::new(move |frame: &Value| match frame["method"].as_str() {
            Some("hello") => vec![
                json!({"request_id": frame["request_id"], "ok": true, "result": {"protocol_version": VERSION}}),
            ],
            Some("observe_window") => vec![
                json!({"request_id": frame["request_id"], "ok": true, "result": {
                    "observation_id": "o-1",
                    "window": {"id": "100", "title": "Untitled - Notepad"},
                    "screenshots": [{"png_base64": "AAAA"}],
                    "accessibility": {"available": true, "elements": [
                        {"id": "uia-1", "name": "Save", "control_type_name": "Button"},
                        {"id": "uia-2", "name": "  Text\n Editor ", "control_type_name": "Document"},
                    ]},
                }}),
            ],
            Some("click") => vec![json!({
                "request_id": "approval-1",
                "method": "request_app_approval",
                "params": {"canonical_app_id": "process:c:/windows/notepad.exe", "display_name": "Notepad", "identity_evidence": {}},
                "meta": {},
                "protocol_version": VERSION,
            })],
            None if frame["request_id"] == "approval-1" => {
                vec![
                    json!({"request_id": frame["request_id"].as_str().map(|_| "h-2"), "ok": true, "result": {"clicked": true}}),
                ]
            }
            _ => vec![],
        });
        let mut session = HostSession::connect(helper, "cap", VERSION, "hello-1").unwrap();
        let mut prompt = Recorder(Vec::new());
        let observed = session.handle(
            "c-1",
            "observe_window",
            &serde_json::from_value(json!({"window_id": "100"})).unwrap(),
            "h-1".into(),
            Duration::ZERO,
            &mut prompt,
            &mut |_| {},
        );
        assert!(matches!(observed, OutboundFrame::Response { ok: true, .. }));
        let click = |element: &str| {
            serde_json::from_value(json!({"observation_id": "o-1", "element_id": element})).unwrap()
        };
        session.handle(
            "c-2",
            "click",
            &click("uia-1"),
            "h-2".into(),
            Duration::ZERO,
            &mut prompt,
            &mut |_| {},
        );
        assert_eq!(prompt.0[0].element.as_deref(), Some("Save (Button)"));
        // Whitespace is collapsed; the screenshot is never part of what the host keeps.
        assert_eq!(session.observations.by_window.len(), 1);
        assert_eq!(
            session.observations.by_window[0]
                .2
                .get("uia-2")
                .map(String::as_str),
            Some("Text Editor (Document)")
        );
        assert!(!format!("{:?}", session.observations.by_window).contains("AAAA"));
        // An element the host never observed: no label.
        assert_eq!(
            session
                .observations
                .label_for(r#"{"element_id":"uia-9","observation_id":"o-1"}"#),
            None
        );
        assert_eq!(
            session
                .observations
                .label_for(r#"{"element_id":"uia-1","observation_id":"o-other"}"#),
            None
        );
    }

    #[test]
    fn lists_are_filtered_and_a_banned_window_is_refused_before_the_helper_sees_it() {
        let helper = FakeHelper::new(move |frame: &Value| match frame["method"].as_str() {
            Some("hello") => vec![
                json!({"request_id": frame["request_id"], "ok": true, "result": {"protocol_version": VERSION}}),
            ],
            Some("list_windows") => vec![
                json!({"request_id": frame["request_id"], "ok": true, "result": {"windows": [
                    {"id": "1", "app_id": "process:c:/windows/notepad.exe", "title": "notes"},
                    {"id": "2", "app_id": "process:c:/x/app.exe", "title": "Enter password"},
                    {"id": "3", "app_id": "process:c:/x/host.exe", "title": "Settings"},
                ]}}),
            ],
            _ => vec![],
        });
        let mut session = HostSession::connect(helper, "cap", VERSION, "hello-1").unwrap();
        session.set_own_windows(["3".to_string()]);
        let listed = session.handle(
            "c-1",
            "list_windows",
            &Map::new(),
            "h-1".into(),
            Duration::ZERO,
            &mut Answer(true, 0),
            &mut |_| {},
        );
        let OutboundFrame::Response {
            result: Some(result),
            ..
        } = listed
        else {
            panic!("a list response");
        };
        assert_eq!(result["windows"].as_array().unwrap().len(), 1);
        assert_eq!(result["windows"][0]["id"], "1");
        for (cloud_id, window) in [("c-2", "2"), ("c-3", "3")] {
            let refused = session.handle(
                cloud_id,
                "click",
                &serde_json::from_value(json!({"window_id": window})).unwrap(),
                "h-2".into(),
                Duration::ZERO,
                &mut Answer(true, 0),
                &mut |_| {},
            );
            assert_eq!(
                refused,
                OutboundFrame::error(cloud_id, OutwardError::host(HostErrorCode::WindowRefused))
            );
        }
        assert!(
            !session
                .pipe
                .seen
                .iter()
                .any(|frame| frame["method"] == "click"),
            "nothing reached the helper"
        );
        assert!(!session.is_broken());
    }

    #[test]
    fn host_ids_are_random_and_unpredictable() {
        let a = random_host_id().unwrap();
        let b = random_host_id().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 2 + 32);
    }

    #[test]
    fn action_receipt_updates_element_cache_unquoted_and_end_turn_clears_it() {
        let mut click_count = 0usize;
        let helper = FakeHelper::new(move |frame: &Value| match frame["method"].as_str() {
            Some("hello") => vec![
                json!({"request_id": frame["request_id"], "ok": true, "result": {"protocol_version": VERSION}}),
            ],
            Some("observe_window") => vec![json!({
                "request_id": frame["request_id"],
                "ok": true,
                "result": {
                    "observation_id": "observation-1",
                    "window": {"id": "100", "app_id": "process:c:/windows/notepad.exe", "title": "Draft"},
                    "accessibility": {"available": true, "elements": [
                        {"id": "uia-1", "name": "Next", "control_type_name": "Button"},
                    ]},
                }
            })],
            Some("click") => {
                click_count += 1;
                vec![json!({
                    "request_id": format!("approval-{click_count}"),
                    "method": "request_app_approval",
                    "params": {"canonical_app_id": "process:c:/windows/notepad.exe", "display_name": "Notepad", "identity_evidence": {}},
                    "meta": {},
                    "protocol_version": VERSION,
                })]
            }
            None if frame["request_id"] == "approval-1" => vec![json!({
                "request_id": "h-2",
                "ok": true,
                "result": {
                    "dispatched": true,
                    "observation_id": "observation-2",
                    "window": {"id": "+100", "app_id": "process:c:/windows/notepad.exe", "title": "Draft"},
                    "accessibility": {"available": true, "elements": [
                        {"id": "uia-2", "name": "Confirm", "control_type_name": "Button"},
                    ]},
                }
            })],
            None if frame["request_id"] == "approval-2" => vec![json!({
                "request_id": "h-3",
                "ok": true,
                "result": {"dispatched": true},
            })],
            Some("end_turn") => vec![json!({
                "request_id": frame["request_id"],
                "ok": true,
                "result": {},
            })],
            _ => vec![],
        });
        let mut session = HostSession::connect(helper, "cap", VERSION, "hello-1").unwrap();
        let mut prompt = Recorder(Vec::new());

        let obs = session.handle(
            "c-1",
            "observe_window",
            &serde_json::from_value(json!({"window_id": "100"})).unwrap(),
            "h-1".into(),
            Duration::ZERO,
            &mut prompt,
            &mut |_| {},
        );
        assert!(matches!(obs, OutboundFrame::Response { ok: true, .. }));
        assert_eq!(
            session.observations.by_window[0].0, "100",
            "window id must be stored unquoted and canonical"
        );

        // First click consumes observation-1 and returns an action_receipt with observation-2.
        let r1 = session.handle(
            "c-2",
            "click",
            &serde_json::from_value(
                json!({"observation_id": "observation-1", "element_id": "uia-1"}),
            )
            .unwrap(),
            "h-2".into(),
            Duration::ZERO,
            &mut prompt,
            &mut |_| {},
        );
        assert!(matches!(r1, OutboundFrame::Response { ok: true, .. }));
        assert_eq!(prompt.0[0].element.as_deref(), Some("Next (Button)"));
        assert_eq!(
            session.observations.by_window.len(),
            1,
            "+100 canonicalizes to 100 and replaces the window entry instead of duplicating it"
        );

        // Follow-up click using action_receipt's observation-2 sees the refreshed element label!
        let r2 = session.handle(
            "c-3",
            "click",
            &serde_json::from_value(
                json!({"observation_id": "observation-2", "element_id": "uia-2"}),
            )
            .unwrap(),
            "h-3".into(),
            Duration::ZERO,
            &mut prompt,
            &mut |_| {},
        );
        assert!(matches!(r2, OutboundFrame::Response { ok: true, .. }));
        assert_eq!(prompt.0[1].element.as_deref(), Some("Confirm (Button)"));

        // end_turn clears cached Observations.
        let ended = session.handle(
            "c-4",
            "end_turn",
            &Map::new(),
            "h-4".into(),
            Duration::ZERO,
            &mut prompt,
            &mut |_| {},
        );
        assert!(matches!(ended, OutboundFrame::Response { ok: true, .. }));
        assert!(session.observations.by_window.is_empty());
    }

    #[test]
    fn banned_action_handoff_and_banned_action_receipt_are_withheld_and_block_followups() {
        let mut step = 0usize;
        let helper = FakeHelper::new(move |frame: &Value| match frame["method"].as_str() {
            Some("hello") => vec![
                json!({"request_id": frame["request_id"], "ok": true, "result": {"protocol_version": VERSION}}),
            ],
            Some("observe_window") => vec![json!({
                "request_id": frame["request_id"],
                "ok": true,
                "result": {
                    "observation_id": "observation-1",
                    "window": {"id": "400", "app_id": "process:c:/windows/notepad.exe", "title": "Editor"},
                    "accessibility": {"available": true, "elements": [
                        {"id": "uia-1", "name": "Login", "control_type_name": "Button"},
                    ]},
                }
            })],
            Some("click") => {
                step += 1;
                if step == 1 {
                    // action_handoff shifted focus to a password prompt (window 401).
                    vec![json!({
                        "request_id": frame["request_id"],
                        "ok": true,
                        "result": {
                            "dispatched": true,
                            "requires_observe": true,
                            "next_action": "observe_window",
                            "window": {"id": "401", "app_id": "process:c:/x/auth.exe", "title": "Enter Password"},
                        }
                    })]
                } else {
                    // action_receipt refreshed window 400 whose title turned into a password prompt.
                    vec![json!({
                        "request_id": frame["request_id"],
                        "ok": true,
                        "result": {
                            "dispatched": true,
                            "observation_id": "observation-2",
                            "window": {"id": "400", "app_id": "process:c:/windows/notepad.exe", "title": "Password required"},
                            "accessibility": {"available": true, "elements": [
                                {"id": "uia-secret", "name": "Password box", "control_type_name": "Edit"},
                            ]},
                        }
                    })]
                }
            }
            _ => vec![],
        });
        let mut session = HostSession::connect(helper, "cap", VERSION, "hello-1").unwrap();
        let mut prompt = Answer(true, 0);

        let _ = session.handle(
            "c-1",
            "observe_window",
            &serde_json::from_value(json!({"window_id": "400"})).unwrap(),
            "h-1".into(),
            Duration::ZERO,
            &mut prompt,
            &mut |_| {},
        );
        // 1. action_handoff to banned window 401 is withheld with WindowRefused.
        let handoff = session.handle(
            "c-2",
            "click",
            &serde_json::from_value(
                json!({"observation_id": "observation-1", "element_id": "uia-1"}),
            )
            .unwrap(),
            "h-2".into(),
            Duration::ZERO,
            &mut prompt,
            &mut |_| {},
        );
        assert_eq!(
            handoff,
            OutboundFrame::error("c-2", OutwardError::host(HostErrorCode::WindowRefused))
        );
        // Subsequent observe_window targeting window 401 (even via "+401") never reaches the helper.
        let blocked_handoff_target = session.handle(
            "c-3",
            "observe_window",
            &serde_json::from_value(json!({"window_id": "+401"})).unwrap(),
            "h-3".into(),
            Duration::ZERO,
            &mut prompt,
            &mut |_| {},
        );
        assert_eq!(
            blocked_handoff_target,
            OutboundFrame::error("c-3", OutwardError::host(HostErrorCode::WindowRefused))
        );

        // 2. action_receipt whose window 400 changed title to "Password required" is withheld & evicts window 400.
        let banned_receipt = session.handle(
            "c-4",
            "click",
            &serde_json::from_value(
                json!({"observation_id": "observation-1", "element_id": "uia-1"}),
            )
            .unwrap(),
            "h-4".into(),
            Duration::ZERO,
            &mut prompt,
            &mut |_| {},
        );
        assert_eq!(
            banned_receipt,
            OutboundFrame::error("c-4", OutwardError::host(HostErrorCode::WindowRefused))
        );
        assert!(
            session.observations.by_window.is_empty(),
            "banned window's cached elements must be evicted"
        );
        // Neither old observation-1 nor predictable withheld observation-2 can reach the helper.
        for obs in ["observation-1", "observation-2"] {
            let refused = session.handle(
                "c-5",
                "click",
                &serde_json::from_value(json!({"observation_id": obs, "element_id": "uia-1"}))
                    .unwrap(),
                "h-5".into(),
                Duration::ZERO,
                &mut prompt,
                &mut |_| {},
            );
            assert_eq!(
                refused,
                OutboundFrame::error("c-5", OutwardError::host(HostErrorCode::WindowRefused))
            );
        }
        assert_eq!(
            session
                .pipe
                .seen
                .iter()
                .filter(|f| f["method"] == "click")
                .count(),
            2,
            "refused follow-up requests never reached the helper"
        );
    }

    #[test]
    fn stop_during_settle_refuses_to_send_allow_and_returns_helper_stopped() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let stopped = Arc::new(AtomicBool::new(false));
        let stop_flag = stopped.clone();
        struct ApproveThenTriggerStop(Arc<AtomicBool>);
        impl ApprovalPrompt for ApproveThenTriggerStop {
            fn decide(
                &mut self,
                _card: &ApprovalCardRequest,
                _notify: &mut dyn FnMut(OutboundFrame),
            ) -> bool {
                self.0.store(true, Ordering::SeqCst);
                true
            }
        }

        let mut session = HostSession::connect(
            FakeHelper::new(helper_with_approval()),
            "cap",
            VERSION,
            "hello-1",
        )
        .unwrap();
        let mut notices = Vec::new();
        let mut prompt = ApproveThenTriggerStop(stop_flag);
        let response = session.handle_with_stop_check(
            "c-1",
            "click",
            &Map::new(),
            "h-1".into(),
            Duration::from_millis(80),
            &mut prompt,
            &mut |frame| notices.push(frame),
            &|| stopped.load(Ordering::SeqCst),
        );
        assert_eq!(
            response,
            OutboundFrame::error("c-1", OutwardError::host(HostErrorCode::HelperStopped))
        );
        assert!(session.is_broken());
        assert!(
            !session
                .pipe
                .seen
                .iter()
                .any(|f| f["request_id"] == "approval-1"),
            "allow must never be written to the pipe once stopped or disabled"
        );
        assert_eq!(
            notices,
            vec![
                OutboundFrame::Approval {
                    cloud_id: "c-1".into(),
                    state: ApprovalNotice::Pending
                },
                OutboundFrame::Approval {
                    cloud_id: "c-1".into(),
                    state: ApprovalNotice::Resolved
                },
            ]
        );
    }

    #[test]
    fn pipe_disconnect_returns_helper_stopped_when_host_stopped_and_unavailable_otherwise() {
        let mut session = HostSession::connect(
            FakeHelper::new(helper_with_approval()),
            "cap",
            VERSION,
            "hello-1",
        )
        .unwrap();
        let response = session.handle_with_stop_check(
            "c-1",
            "list_windows",
            &Map::new(),
            "h-1".into(),
            Duration::ZERO,
            &mut Answer(true, 0),
            &mut |_| {},
            &|| {
                // Simulate host stopping while waiting for response (only after request sent -> check true on EOF).
                true
            },
        );
        assert_eq!(
            response,
            OutboundFrame::error("c-1", OutwardError::host(HostErrorCode::HelperStopped))
        );

        // Now trigger stop specifically during the pipe read (after request was written).
        let stop_on_read = std::cell::Cell::new(false);
        let mut session2 = HostSession::connect(
            FakeHelper::new(|frame: &Value| match frame["method"].as_str() {
                Some("hello") => vec![
                    json!({"request_id": frame["request_id"], "ok": true, "result": {"protocol_version": VERSION}}),
                ],
                _ => vec![],
            }),
            "cap",
            VERSION,
            "hello-1",
        )
        .unwrap();
        let calls = std::cell::Cell::new(0usize);
        let response2 = session2.handle_with_stop_check(
            "c-2",
            "list_windows",
            &Map::new(),
            "h-2".into(),
            Duration::ZERO,
            &mut Answer(true, 0),
            &mut |_| {},
            &|| {
                let n = calls.get();
                calls.set(n + 1);
                if n >= 1 {
                    stop_on_read.set(true);
                }
                stop_on_read.get()
            },
        );
        assert_eq!(
            response2,
            OutboundFrame::error("c-2", OutwardError::host(HostErrorCode::HelperStopped))
        );
        assert!(session2.is_broken());
    }

    #[test]
    fn buffered_needs_approval_after_stop_emits_no_notice_and_never_prompts() {
        // desktop-helper-relay-b (r1a P3 #4): a reverse `request_app_approval` buffered in the pipe
        // arriving after `cu.stop`/`shutdown` must fail closed with `HelperStopped` without emitting
        // `ApprovalNotice::Pending` or invoking `ApprovalPrompt`.
        let mut session = HostSession::connect(
            FakeHelper::new(|frame: &Value| match frame["method"].as_str() {
                Some("hello") => vec![
                    json!({"request_id": frame["request_id"], "ok": true, "result": {"protocol_version": VERSION}}),
                ],
                Some("click") => vec![json!({
                    "request_id": "approval-buffered",
                    "method": "request_app_approval",
                    "params": {
                        "canonical_app_id": "process:c:/windows/notepad.exe",
                        "display_name": "Notepad",
                        "identity_evidence": {},
                    },
                    "meta": {},
                    "protocol_version": VERSION,
                })],
                _ => vec![],
            }),
            "cap",
            VERSION,
            "hello-buf",
        )
        .unwrap();
        let calls = std::cell::Cell::new(0usize);
        let mut prompt = Answer(true, 0);
        let mut notices = Vec::new();
        let response = session.handle_with_stop_check(
            "c-buf",
            "click",
            &Map::new(),
            "h-buf".into(),
            Duration::ZERO,
            &mut prompt,
            &mut |frame| notices.push(frame),
            &|| {
                // First check (before write_pipe_frame) is false; second check (at PipeEvent::NeedsApproval) is true.
                let n = calls.get();
                calls.set(n + 1);
                n >= 1
            },
        );
        assert_eq!(
            response,
            OutboundFrame::error("c-buf", OutwardError::host(HostErrorCode::HelperStopped))
        );
        assert!(session.is_broken());
        assert_eq!(
            prompt.1, 0,
            "ApprovalPrompt must never be called after stop"
        );
        assert!(
            notices.is_empty(),
            "no Pending/Resolved/Consent notices may be emitted after stop: {notices:?}"
        );
    }
}
