//! The relay between the cloud's Computer Use requests and the helper process.
//!
//! A strict state machine with at most one outstanding request. The host builds every pipe message itself from a validated request
//! with a random host id; the cloud never writes a byte to the pipe, so it cannot answer the helper's approval request (upstream's
//! `approval.rs` accepts the next frame carrying the approval's predictable id as the reply). The helper's reverse
//! `request_app_approval` is held for the person at the desktop and answered only by the host. Any pipe message that is neither the
//! outstanding response nor its approval request is a protocol violation: the caller stops the helper.
//!
//! This type does no I/O: it turns requests and pipe messages into pipe messages and outbound frames, so every transition is tested
//! without a helper process.

use serde_json::{json, Map, Value};

use super::errors::{HostErrorCode, OutwardError};
use super::frames::{
    ApprovalNotice, OutboundFrame, MAX_CLOUD_ID_CHARS, MAX_REQUEST_BYTES, REFUSED_METHODS,
    SERVED_METHODS,
};

/// Longest identity string from the helper's approval request that a card shows; a longer one is a protocol violation.
const MAX_IDENTITY_CHARS: usize = 1024;

/// What the person at the desktop is asked to approve: the host's own canonical request and the helper's identity of the target
/// application. Nothing in it comes from cloud text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalCardRequest {
    pub cloud_id: String,
    pub method: String,
    /// The request params as the host sent them to the helper, serialized with sorted keys.
    pub params_canonical: String,
    pub canonical_app_id: String,
    pub display_name: String,
    pub evidence_path: Option<String>,
    pub risk: String,
    pub warning: String,
    /// The target element's name and role from the last observation of its window, filled in by the host session (from the
    /// accessibility tree only, never the screenshot); `None` when the action names no element the host observed.
    pub element: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Idle,
    InFlight {
        host_id: String,
        cloud_id: String,
        method: String,
        params_canonical: String,
    },
    AwaitingUser {
        host_id: String,
        cloud_id: String,
        method: String,
        params_canonical: String,
        approval_id: String,
    },
}

/// What a pipe message meant.
#[derive(Debug, Clone, PartialEq)]
pub enum PipeEvent {
    /// The outstanding request finished: send this response; the relay is idle again.
    Response(OutboundFrame),
    /// The helper asks whether the agent may touch an application: show `card`, send `notice` to the runtime.
    NeedsApproval {
        card: ApprovalCardRequest,
        notice: OutboundFrame,
    },
    /// The helper broke the protocol: stop it, and send `response` (when a request was in flight).
    Violation { response: Option<OutboundFrame> },
}

/// What a stop asks the caller to do.
#[derive(Debug, Clone, PartialEq)]
pub enum StopAction {
    /// Nothing was in flight (or the stop named another request).
    Nothing,
    /// An approval card was open: write `deny_reply` to the pipe and send `notice`; the helper then answers the request itself.
    DenyOpenCard {
        deny_reply: Value,
        notice: OutboundFrame,
    },
    /// The helper is mid-action: stop the helper and send `response`.
    StopHelper { response: OutboundFrame },
}

/// The host's relay for one helper connection.
#[derive(Debug)]
pub struct Relay {
    protocol_version: u64,
    state: State,
}

impl Relay {
    /// `protocol_version` is the vendored `computer_use_protocol::VERSION`.
    pub fn new(protocol_version: u64) -> Self {
        Self {
            protocol_version,
            state: State::Idle,
        }
    }

    pub fn is_idle(&self) -> bool {
        self.state == State::Idle
    }

    /// Validates a cloud request and returns the pipe message the host writes, or the error response to send instead.
    pub fn begin(
        &mut self,
        cloud_id: &str,
        method: &str,
        params: &Map<String, Value>,
        host_id: String,
    ) -> Result<Value, OutboundFrame> {
        if !valid_cloud_id(cloud_id) {
            return Err(OutboundFrame::error(
                "",
                OutwardError::host(HostErrorCode::InvalidRequest),
            ));
        }
        let refuse = |code| Err(OutboundFrame::error(cloud_id, OutwardError::host(code)));
        if self.state != State::Idle {
            return refuse(HostErrorCode::DesktopBusy);
        }
        if REFUSED_METHODS.contains(&method) || !SERVED_METHODS.contains(&method) {
            return refuse(HostErrorCode::MethodRefused);
        }
        let params_canonical = match serde_json::to_string(params) {
            Ok(text) if text.len() <= MAX_REQUEST_BYTES => text,
            Ok(_) => return refuse(HostErrorCode::RequestTooLarge),
            Err(_) => return refuse(HostErrorCode::InvalidRequest),
        };
        let message = json!({
            "request_id": host_id,
            "method": method,
            "params": params,
            "meta": {},
            "protocol_version": self.protocol_version,
        });
        self.state = State::InFlight {
            host_id,
            cloud_id: cloud_id.to_string(),
            method: method.to_string(),
            params_canonical,
        };
        Ok(message)
    }

    /// Interprets one message read from the pipe.
    pub fn on_pipe_message(&mut self, message: &Value) -> PipeEvent {
        let state = std::mem::replace(&mut self.state, State::Idle);
        match state {
            State::InFlight {
                host_id,
                cloud_id,
                method,
                params_canonical,
            } => {
                let id = message.get("request_id").and_then(Value::as_str);
                if id == Some(host_id.as_str()) && message.get("method").is_none() {
                    if let Some(ok) = message.get("ok").and_then(Value::as_bool) {
                        return PipeEvent::Response(response_frame(&cloud_id, ok, message));
                    }
                }
                if let Some(approval_id) = id.filter(|_| {
                    message.get("method").and_then(Value::as_str) == Some("request_app_approval")
                        && message.get("protocol_version").and_then(Value::as_u64)
                            == Some(self.protocol_version)
                }) {
                    if let Some(card) = card_request(&cloud_id, &method, &params_canonical, message)
                    {
                        let approval_id = approval_id.to_string();
                        self.state = State::AwaitingUser {
                            host_id,
                            cloud_id: cloud_id.clone(),
                            method,
                            params_canonical,
                            approval_id,
                        };
                        return PipeEvent::NeedsApproval {
                            card,
                            notice: OutboundFrame::Approval {
                                cloud_id,
                                state: ApprovalNotice::Pending,
                            },
                        };
                    }
                }
                violation(Some(&cloud_id))
            }
            State::AwaitingUser { cloud_id, .. } => violation(Some(&cloud_id)),
            State::Idle => violation(None),
        }
    }

    /// Answers the open approval card. Returns the pipe reply and the resolved notice; `None` when no card is open. After an `allow`
    /// the caller waits [`super::frames::SETTLE_MS`] before writing the reply.
    pub fn answer_approval(&mut self, allow: bool) -> Option<(Value, OutboundFrame)> {
        let State::AwaitingUser {
            host_id,
            cloud_id,
            method,
            params_canonical,
            approval_id,
        } = self.state.clone()
        else {
            return None;
        };
        self.state = State::InFlight {
            host_id,
            cloud_id: cloud_id.clone(),
            method,
            params_canonical,
        };
        let reply = json!({
            "request_id": approval_id,
            "ok": true,
            "result": {"decision": if allow { "allow" } else { "deny" }},
        });
        Some((
            reply,
            OutboundFrame::Approval {
                cloud_id,
                state: ApprovalNotice::Resolved,
            },
        ))
    }

    /// A stop from the runtime (out of band), the end of the turn, or a channel drop (`cloud_id` None stops whatever is in flight).
    pub fn stop(&mut self, cloud_id: Option<&str>) -> StopAction {
        let current = match &self.state {
            State::Idle => return StopAction::Nothing,
            State::InFlight { cloud_id, .. } | State::AwaitingUser { cloud_id, .. } => {
                cloud_id.clone()
            }
        };
        if cloud_id.is_some_and(|named| named != current) {
            return StopAction::Nothing;
        }
        if matches!(self.state, State::AwaitingUser { .. }) {
            let (deny_reply, notice) = self.answer_approval(false).expect("a card is open");
            return StopAction::DenyOpenCard { deny_reply, notice };
        }
        self.state = State::Idle;
        StopAction::StopHelper {
            response: OutboundFrame::error(
                &current,
                OutwardError::host(HostErrorCode::HelperStopped),
            ),
        }
    }

    /// The helper went away (it exited, or the host stopped it): the request in flight, if any, fails.
    pub fn helper_lost(&mut self) -> Option<OutboundFrame> {
        let state = std::mem::replace(&mut self.state, State::Idle);
        match state {
            State::Idle => None,
            State::InFlight { cloud_id, .. } | State::AwaitingUser { cloud_id, .. } => {
                Some(OutboundFrame::error(
                    &cloud_id,
                    OutwardError::host(HostErrorCode::HelperUnavailable),
                ))
            }
        }
    }
}

fn valid_cloud_id(cloud_id: &str) -> bool {
    !cloud_id.is_empty()
        && cloud_id.chars().count() <= MAX_CLOUD_ID_CHARS
        && cloud_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
}

fn response_frame(cloud_id: &str, ok: bool, message: &Value) -> OutboundFrame {
    if ok {
        OutboundFrame::Response {
            cloud_id: cloud_id.to_string(),
            ok: true,
            result: Some(message.get("result").cloned().unwrap_or(Value::Null)),
            error: None,
        }
    } else {
        let code = message
            .get("error")
            .and_then(|error| error.get("code"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        OutboundFrame::error(cloud_id, OutwardError::from_helper(code))
    }
}

fn violation(cloud_id: Option<&str>) -> PipeEvent {
    PipeEvent::Violation {
        response: cloud_id.map(|id| {
            OutboundFrame::error(
                id,
                OutwardError::host(HostErrorCode::HelperProtocolViolation),
            )
        }),
    }
}

fn identity_text(params: &Map<String, Value>, key: &str) -> Option<String> {
    let text = params.get(key)?.as_str()?;
    (text.chars().count() <= MAX_IDENTITY_CHARS).then(|| text.to_string())
}

fn card_request(
    cloud_id: &str,
    method: &str,
    params_canonical: &str,
    message: &Value,
) -> Option<ApprovalCardRequest> {
    let params = message.get("params")?.as_object()?;
    let canonical_app_id = identity_text(params, "canonical_app_id").filter(|id| !id.is_empty())?;
    let display_name = identity_text(params, "display_name")?;
    let evidence_path = match params.get("identity_evidence").and_then(Value::as_object) {
        Some(evidence) => match evidence.get("path") {
            Some(Value::String(path)) if path.chars().count() <= MAX_IDENTITY_CHARS => {
                Some(path.clone())
            }
            Some(_) => return None,
            None => None,
        },
        None => None,
    };
    Some(ApprovalCardRequest {
        cloud_id: cloud_id.to_string(),
        method: method.to_string(),
        params_canonical: params_canonical.to_string(),
        canonical_app_id,
        display_name,
        evidence_path,
        risk: identity_text(params, "risk").unwrap_or_default(),
        warning: identity_text(params, "warning").unwrap_or_default(),
        element: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VERSION: u64 = 2;

    fn params(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    fn reverse_frame(approval_id: &str) -> Value {
        json!({
            "request_id": approval_id,
            "method": "request_app_approval",
            "params": {
                "canonical_app_id": "process:c:/windows/notepad.exe",
                "display_name": "Notepad",
                "identity_evidence": {"path": "c:/windows/notepad.exe"},
                "risk": "low",
                "warning": "",
            },
            "meta": {"summary": "cloud text the card never shows"},
            "protocol_version": VERSION,
        })
    }

    fn begin_click(relay: &mut Relay) -> Value {
        relay
            .begin(
                "c-1",
                "click",
                &params(json!({"observation_id": "o-1", "element_id": "e-2"})),
                "h-1".into(),
            )
            .expect("an idle relay accepts a served method")
    }

    #[test]
    fn the_host_builds_the_pipe_message_with_its_own_id_and_version() {
        let mut relay = Relay::new(VERSION);
        let message = begin_click(&mut relay);
        assert_eq!(message["request_id"], "h-1");
        assert_eq!(message["method"], "click");
        assert_eq!(message["protocol_version"], VERSION);
        assert_eq!(message["meta"], json!({}));
        let event = relay
            .on_pipe_message(&json!({"request_id": "h-1", "ok": true, "result": {"done": true}}));
        assert_eq!(
            event,
            PipeEvent::Response(OutboundFrame::Response {
                cloud_id: "c-1".into(),
                ok: true,
                result: Some(json!({"done": true})),
                error: None,
            })
        );
        assert!(relay.is_idle());
    }

    #[test]
    fn one_request_at_a_time_and_refused_methods() {
        let mut relay = Relay::new(VERSION);
        begin_click(&mut relay);
        let busy = relay
            .begin("c-2", "list_windows", &Map::new(), "h-2".into())
            .unwrap_err();
        assert_eq!(
            busy,
            OutboundFrame::error("c-2", OutwardError::host(HostErrorCode::DesktopBusy))
        );

        let mut relay = Relay::new(VERSION);
        for method in ["hello", "launch_app", "unknown_method", ""] {
            let refused = relay
                .begin("c-3", method, &Map::new(), "h-3".into())
                .unwrap_err();
            assert_eq!(
                refused,
                OutboundFrame::error("c-3", OutwardError::host(HostErrorCode::MethodRefused))
            );
        }
        assert!(relay.is_idle());
        let oversized = params(json!({"text": "x".repeat(MAX_REQUEST_BYTES)}));
        let refused = relay
            .begin("c-4", "type_text", &oversized, "h-4".into())
            .unwrap_err();
        assert_eq!(
            refused,
            OutboundFrame::error("c-4", OutwardError::host(HostErrorCode::RequestTooLarge))
        );
        assert!(relay
            .begin("bad id with spaces", "click", &Map::new(), "h-5".into())
            .is_err());
    }

    #[test]
    fn the_helpers_approval_request_is_held_for_the_host_and_answered_by_it() {
        let mut relay = Relay::new(VERSION);
        begin_click(&mut relay);
        let PipeEvent::NeedsApproval { card, notice } =
            relay.on_pipe_message(&reverse_frame("approval-7"))
        else {
            panic!("the reverse frame asks for approval");
        };
        assert_eq!(card.canonical_app_id, "process:c:/windows/notepad.exe");
        assert_eq!(card.display_name, "Notepad");
        assert_eq!(card.method, "click");
        assert!(
            !card.params_canonical.contains("cloud text"),
            "the card never takes cloud meta"
        );
        assert_eq!(
            notice,
            OutboundFrame::Approval {
                cloud_id: "c-1".into(),
                state: ApprovalNotice::Pending
            }
        );

        let (reply, resolved) = relay.answer_approval(true).unwrap();
        assert_eq!(
            reply,
            json!({"request_id": "approval-7", "ok": true, "result": {"decision": "allow"}})
        );
        assert_eq!(
            resolved,
            OutboundFrame::Approval {
                cloud_id: "c-1".into(),
                state: ApprovalNotice::Resolved
            }
        );
        assert!(relay.answer_approval(true).is_none(), "one answer per card");
        assert!(matches!(
            relay.on_pipe_message(&json!({"request_id": "h-1", "ok": true, "result": {}})),
            PipeEvent::Response(_)
        ));
    }

    #[test]
    fn protocol_violations_stop_the_helper() {
        let violation_for = |id: &str| PipeEvent::Violation {
            response: Some(OutboundFrame::error(
                id,
                OutwardError::host(HostErrorCode::HelperProtocolViolation),
            )),
        };
        // An unsolicited message while idle.
        let mut relay = Relay::new(VERSION);
        assert_eq!(
            relay.on_pipe_message(&json!({"request_id": "h-9", "ok": true})),
            PipeEvent::Violation { response: None }
        );
        // A reply id that is not the outstanding one.
        let mut relay = Relay::new(VERSION);
        begin_click(&mut relay);
        assert_eq!(
            relay.on_pipe_message(&json!({"request_id": "h-other", "ok": true})),
            violation_for("c-1")
        );
        assert!(relay.is_idle());
        // A second reverse frame while a card is open.
        let mut relay = Relay::new(VERSION);
        begin_click(&mut relay);
        assert!(matches!(
            relay.on_pipe_message(&reverse_frame("approval-1")),
            PipeEvent::NeedsApproval { .. }
        ));
        assert_eq!(
            relay.on_pipe_message(&reverse_frame("approval-2")),
            violation_for("c-1")
        );
        // A reverse frame of another protocol version, or without an identity.
        let mut relay = Relay::new(VERSION);
        begin_click(&mut relay);
        let mut other_version = reverse_frame("approval-3");
        other_version["protocol_version"] = json!(VERSION + 1);
        assert_eq!(relay.on_pipe_message(&other_version), violation_for("c-1"));
        let mut relay = Relay::new(VERSION);
        begin_click(&mut relay);
        let mut no_identity = reverse_frame("approval-4");
        no_identity["params"]["canonical_app_id"] = json!("");
        assert_eq!(relay.on_pipe_message(&no_identity), violation_for("c-1"));
    }

    #[test]
    fn a_stop_denies_an_open_card_or_stops_the_helper_mid_action() {
        let mut relay = Relay::new(VERSION);
        begin_click(&mut relay);
        assert_eq!(relay.stop(Some("another-request")), StopAction::Nothing);
        relay.on_pipe_message(&reverse_frame("approval-5"));
        let StopAction::DenyOpenCard { deny_reply, .. } = relay.stop(Some("c-1")) else {
            panic!("an open card is denied");
        };
        assert_eq!(deny_reply["result"]["decision"], "deny");

        let mut relay = Relay::new(VERSION);
        begin_click(&mut relay);
        assert_eq!(
            relay.stop(None),
            StopAction::StopHelper {
                response: OutboundFrame::error(
                    "c-1",
                    OutwardError::host(HostErrorCode::HelperStopped)
                )
            }
        );
        assert!(relay.is_idle());
        assert_eq!(relay.stop(None), StopAction::Nothing);
    }

    #[test]
    fn a_helper_error_leaves_with_its_protocol_code_and_a_onesay_message() {
        let mut relay = Relay::new(VERSION);
        begin_click(&mut relay);
        let event = relay.on_pipe_message(&json!({
            "request_id": "h-1",
            "ok": false,
            "error": {"code": "stale_observation", "message": "helper text that never leaves the host"},
        }));
        let PipeEvent::Response(OutboundFrame::Response {
            error: Some(error), ..
        }) = event
        else {
            panic!("an error response");
        };
        assert_eq!(error.code, "stale_observation");
        assert!(!error.message.contains("helper text"));
    }
}
