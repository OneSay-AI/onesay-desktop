//! Frames of the desktop's Computer Use relay.
//!
//! Two layers meet here. Toward the cloud: the `cu.*` frames the device channel carries (the runtime's requests and stops in, the
//! responses, approval notices, status and consent records out). Toward the helper process: upstream's own pipe protocol, a 4-byte
//! little-endian length followed by one JSON message (upstream `computer_use_server/framing.rs`), which the host now speaks as the
//! client that upstream's Python transport is on a single-user desktop. The host never forwards cloud bytes to the pipe: it builds
//! every pipe message itself from a validated request.

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::errors::OutwardError;

/// Largest pipe message, equal to upstream's `MAX_FRAME_BYTES` (checked by a spec against the vendored source).
pub const MAX_PIPE_FRAME_BYTES: usize = 64 * 1024 * 1024;
/// Framing header headroom added to the WebSocket read limit on `GET /v1/desktop-devices:connect` (`64 KiB`).
pub const WS_FRAME_HEADER_BYTES: usize = 64 * 1024;
/// Largest WebSocket JSON text message on the desktop device channel (`64 MiB + 64 KiB`).
pub const MAX_WS_FRAME_BYTES: usize = MAX_PIPE_FRAME_BYTES + WS_FRAME_HEADER_BYTES;
/// Largest serialized `cu.request` params the channel accepts (the slow-plane request limit).
pub const MAX_REQUEST_BYTES: usize = 32 * 1024;
/// Longest cloud request id the host accepts.
pub const MAX_CLOUD_ID_CHARS: usize = 128;

/// Control WebSocket endpoint path appended to the region's validated `control_api_url`.
pub const DESKTOP_DEVICE_CONNECT_PATH: &str = "/v1/desktop-devices:connect";

/// Typed WebSocket close codes shared with Control's desktop device channel (`specs/devices/desktop-channel.yaml`).
pub const CLOSE_GOING_AWAY: u16 = 1001;
pub const CLOSE_REPLACED: u16 = 4000;
pub const CLOSE_REVOKED: u16 = 4001;
pub const CLOSE_OWNER_LOST: u16 = 4002;
pub const CLOSE_GENERATION_MISMATCH: u16 = 4003;

/// Timing contract of a Computer Use call: the card's life, the settle after an approval (upstream's
/// `_POST_APPROVAL_SETTLE_SECONDS`, above the helper's `INPUT_GUARD_GRACE_MS`), the action budget to the first response byte
/// (upstream's request deadline), the transfer allowance for the rest of a large response, and the channel margin.
pub const CARD_TTL_MS: u64 = 60_000;
pub const SETTLE_MS: u64 = 800;
pub const ACTION_BUDGET_MS: u64 = 10_000;
pub const TRANSFER_ALLOWANCE_MS: u64 = 15_000;
pub const CHANNEL_MARGIN_MS: u64 = 5_000;
/// The runtime's timeout for one `computer_use` call; at least the sum above and at most D-15's 300 s.
pub const TOOL_TIMEOUT_SECONDS: u64 = 91;

/// The methods this desktop serves. A spec compares them with the vendored router's `SERVED_METHODS`: every upstream
/// method is either here or in [`REFUSED_METHODS`], so a method an upstream release adds is refused until it is reviewed.
pub const SERVED_METHODS: &[&str] = &[
    "click",
    "close_window",
    "drag",
    "end_turn",
    "invoke_element",
    "list_apps",
    "list_windows",
    "observe_window",
    "press_key",
    "scroll",
    "sequence",
    "set_value",
    "type_text",
];

/// Upstream methods the host refuses: `hello` is the host's own handshake, and `launch_app` would start an application (EX-01:
/// the desktop starts only its own bundled helper and never launches applications).
pub const REFUSED_METHODS: &[&str] = &["hello", "launch_app"];

/// Deserializes an optional `cloud_id` field that may be omitted (`None`) or a JSON string
/// (`Some(s)`), while rejecting an explicit JSON `null` (`specs/devices/desktop-channel.schema.json`).
fn deserialize_optional_non_null_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

/// A frame the runtime sends to the desktop. Nothing here can answer an approval: approval requests come only from the pipe and are
/// answered only by the host.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum InboundFrame {
    #[serde(rename = "cu.request")]
    Request {
        cloud_id: String,
        method: String,
        #[serde(default)]
        params: Map<String, Value>,
    },
    #[serde(rename = "cu.stop")]
    Stop {
        #[serde(default, deserialize_with = "deserialize_optional_non_null_string")]
        cloud_id: Option<String>,
    },
}

/// Whether the person at the desktop is being asked: a notice so the runtime can pause its deadline, never a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalNotice {
    Pending,
    Resolved,
}

/// A frame the desktop sends. `cu.response` and `cu.approval` reach the runtime; `cu.status` and `cu.consent` end at Control.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type")]
pub enum OutboundFrame {
    #[serde(rename = "cu.response")]
    Response {
        cloud_id: String,
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<OutwardError>,
    },
    #[serde(rename = "cu.approval")]
    Approval {
        cloud_id: String,
        state: ApprovalNotice,
    },
    #[serde(rename = "cu.status")]
    Status {
        enabled: bool,
        platform: String,
        helper_state: String,
    },
    #[serde(rename = "cu.consent")]
    Consent {
        card_id: String,
        decision: String,
        digest: String,
        kind: String,
    },
}

impl OutboundFrame {
    pub fn error(cloud_id: &str, error: OutwardError) -> Self {
        Self::Response {
            cloud_id: cloud_id.to_string(),
            ok: false,
            result: None,
            error: Some(error),
        }
    }

    pub fn status(enabled: bool, platform: &str, helper_state: &str) -> Self {
        Self::Status {
            enabled,
            platform: platform.to_string(),
            helper_state: helper_state.to_string(),
        }
    }
}

/// Validates a `cloud_id` against the channel contract (`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`).
pub fn is_valid_cloud_id(cloud_id: &str) -> bool {
    let bytes = cloud_id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CLOUD_ID_CHARS {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b':' | b'-'))
}

/// Parses and validates one inbound JSON text message from Control (`cu.request` or `cu.stop`).
/// Enforces the 32 KiB request ceiling, strict schema (`deny_unknown_fields`), and `cloud_id` syntax.
pub fn parse_inbound_text(text: &str) -> Result<InboundFrame, &'static str> {
    if text.len() > MAX_REQUEST_BYTES {
        return Err("inbound frame exceeds 32 KiB limit");
    }
    let frame: InboundFrame = serde_json::from_str(text).map_err(|_| "invalid inbound frame")?;
    match &frame {
        InboundFrame::Request {
            cloud_id, method, ..
        } => {
            if !is_valid_cloud_id(cloud_id) {
                return Err("invalid cloud_id");
            }
            if method.is_empty() || method.len() > 64 {
                return Err("invalid method");
            }
        }
        InboundFrame::Stop { cloud_id } => {
            if let Some(id) = cloud_id {
                if !is_valid_cloud_id(id) {
                    return Err("invalid stop cloud_id");
                }
            }
        }
    }
    Ok(frame)
}

/// Serializes one outbound frame for the WebSocket channel, refusing any payload over `MAX_WS_FRAME_BYTES`.
pub fn serialize_outbound_text(frame: &OutboundFrame) -> Result<String, OutwardError> {
    let text = serde_json::to_string(frame)
        .map_err(|_| OutwardError::host(super::errors::HostErrorCode::HelperProtocolViolation))?;
    if text.len() > MAX_WS_FRAME_BYTES {
        return Err(OutwardError::host(
            super::errors::HostErrorCode::HelperProtocolViolation,
        ));
    }
    Ok(text)
}

/// Writes one pipe message: its length as 4 little-endian bytes, then the JSON.
pub fn write_pipe_frame(writer: &mut impl Write, message: &Value) -> io::Result<()> {
    let payload = serde_json::to_vec(message).map_err(io::Error::other)?;
    if payload.is_empty() || payload.len() > MAX_PIPE_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipe frame size out of range",
        ));
    }
    let length = u32::try_from(payload.len()).map_err(io::Error::other)?;
    writer.write_all(&length.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

/// Reads one pipe message; a length of 0 or above [`MAX_PIPE_FRAME_BYTES`] is refused before any payload is read.
pub fn read_pipe_frame(reader: &mut impl Read) -> io::Result<Value> {
    let mut header = [0_u8; 4];
    reader.read_exact(&mut header)?;
    let length = u32::from_le_bytes(header) as usize;
    if length == 0 || length > MAX_PIPE_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pipe frame size out of range",
        ));
    }
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn timing_contract_fits_the_tool_timeout_and_d15() {
        let sum_ms =
            CARD_TTL_MS + SETTLE_MS + ACTION_BUDGET_MS + TRANSFER_ALLOWANCE_MS + CHANNEL_MARGIN_MS;
        assert!(TOOL_TIMEOUT_SECONDS * 1000 >= sum_ms);
        assert!(TOOL_TIMEOUT_SECONDS <= 300);
        // The settle exceeds the helper's input guard grace (750 ms, vendored state.rs; a spec reads it).
        assert!(SETTLE_MS > 750);
    }

    #[test]
    fn pipe_frames_round_trip_and_refuse_bad_lengths() {
        let message = json!({"request_id": "h1", "ok": true, "result": {"windows": []}});
        let mut buffer = Vec::new();
        write_pipe_frame(&mut buffer, &message).unwrap();
        assert_eq!(read_pipe_frame(&mut buffer.as_slice()).unwrap(), message);

        let zero = 0_u32.to_le_bytes();
        assert!(read_pipe_frame(&mut zero.as_slice()).is_err());
        let huge = u32::try_from(MAX_PIPE_FRAME_BYTES + 1)
            .unwrap()
            .to_le_bytes();
        assert!(read_pipe_frame(&mut huge.as_slice()).is_err());
    }

    #[test]
    fn inbound_frames_cannot_carry_an_approval_answer() {
        let request: InboundFrame = serde_json::from_value(
            json!({"type": "cu.request", "cloud_id": "c1", "method": "list_windows"}),
        )
        .unwrap();
        assert!(matches!(request, InboundFrame::Request { .. }));
        for forged in [
            json!({"type": "cu.approval", "cloud_id": "c1", "decision": "allow"}),
            json!({"type": "request_app_approval", "request_id": "approval-1", "decision": "allow"}),
            json!({"type": "cu.request", "cloud_id": "c1", "method": "click", "decision": "allow"}),
            json!({"type": "cu.stop", "cloud_id": null}),
        ] {
            assert!(serde_json::from_value::<InboundFrame>(forged).is_err());
        }
        assert_eq!(
            parse_inbound_text(r#"{"type":"cu.stop"}"#).unwrap(),
            InboundFrame::Stop { cloud_id: None }
        );
        assert_eq!(
            parse_inbound_text(r#"{"type":"cu.stop","cloud_id":"c1"}"#).unwrap(),
            InboundFrame::Stop {
                cloud_id: Some("c1".to_string())
            }
        );
        assert!(parse_inbound_text(r#"{"type":"cu.stop","cloud_id":null}"#).is_err());
    }

    #[test]
    fn served_and_refused_methods_do_not_overlap() {
        for method in REFUSED_METHODS {
            assert!(!SERVED_METHODS.contains(method));
        }
    }
}
