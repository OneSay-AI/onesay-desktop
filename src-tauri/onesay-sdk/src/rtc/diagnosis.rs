//! Post-disconnect business call-end reason diagnostics (`fetch_call_end_reason`).
//!
//! Call this strictly AFTER an upstream LiveKit Room disconnects — never poll it while active.

use crate::control::client::ControlApi;
use crate::control::errors::OneSayError;

/// OneSay business termination diagnostics retrieved after a LiveKit Room disconnects
/// (for example `budget_exceeded`, `consent_revoked`, or `delegation_revoked`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallEndDiagnosis {
    pub connection_id: Option<String>,
    pub room_id: Option<String>,
    pub state: Option<String>,
    pub end_reason: Option<String>,
    pub revoked_at: Option<String>,
}

/// Request parameters specifying which ended connection or device call to inspect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallEndDiagnosisRequest {
    pub connection_id: Option<String>,
    pub device_id: Option<String>,
    pub room_id: Option<String>,
}

/// Queries OneSay Control API AFTER stock LiveKit Room disconnects to fetch OneSay's
/// authoritative business termination reason.
///
/// When `request.room_id` is provided and no returned call/connection matches that `room_id`,
/// returns `Ok(None)` so unrelated historical calls are NEVER misreported.
pub fn fetch_call_end_reason(
    api: &dyn ControlApi,
    request: &CallEndDiagnosisRequest,
) -> Result<Option<CallEndDiagnosis>, OneSayError> {
    if let Some(device_id) = request.device_id.as_deref().filter(|s| !s.is_empty()) {
        let resp = api.get_device_agent_call(device_id, None)?;
        if resp.data.is_empty() {
            return Ok(None);
        }
        let chosen = if let Some(target_room) = request.room_id.as_deref().filter(|s| !s.is_empty()) {
            match resp.data.into_iter().find(|item| item.room_id == target_room) {
                Some(item) => item,
                None => return Ok(None),
            }
        } else {
            resp.data.into_iter().next().unwrap()
        };
        return Ok(Some(CallEndDiagnosis {
            connection_id: None,
            room_id: Some(chosen.room_id),
            state: Some(chosen.state),
            end_reason: chosen.end_reason,
            revoked_at: None,
        }));
    }

    if let Some(connection_id) = request.connection_id.as_deref().filter(|s| !s.is_empty()) {
        let resp = api.get_rtc_connection(connection_id, None)?;
        let res = resp.data;
        if let Some(target_room) = request.room_id.as_deref().filter(|s| !s.is_empty()) {
            if res.room_id != target_room {
                return Ok(None);
            }
        }
        let end_reason = if res.revoked_at.is_some() {
            Some("revoked".to_string())
        } else {
            None
        };
        return Ok(Some(CallEndDiagnosis {
            connection_id: Some(res.connection_id),
            room_id: Some(res.room_id),
            state: Some(res.state),
            end_reason,
            revoked_at: res.revoked_at,
        }));
    }

    Err(OneSayError::invalid_input(
        "either device_id or connection_id must be provided to fetch_call_end_reason",
    ))
}
