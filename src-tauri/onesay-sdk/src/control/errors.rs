//! Structured OneSay API errors, credential hygiene guards, and RFC 9110 Retry-After parsing.

use std::collections::BTreeMap;
use std::fmt;

use crate::control::generated::generated_models::{JsonValue, OneSayErrorEnvelope};
use crate::control::generated::generated_spec::{
    forbidden_client_credential_prefixes, OneSayErrorCode,
};
use crate::crypto::parse_http_date_unix_secs;

/// Structured error returned by the OneSay Control API, client-side validators,
/// bounded transport guards, and RTC pre-join admission flows.
#[derive(Debug, Clone, PartialEq)]
pub struct OneSayError {
    pub code: Option<OneSayErrorCode>,
    pub raw_code: String,
    pub status: Option<u16>,
    pub error_type: String,
    pub message: String,
    pub request_id: Option<String>,
    pub retry_after_ms: Option<u64>,
    pub details: Option<BTreeMap<String, JsonValue>>,
    pub retryable: bool,
}

impl OneSayError {
    /// Creates a non-retryable client-side validation error.
    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::invalid_input_with_code(message, OneSayErrorCode::MessageInvalid)
    }

    /// Creates a non-retryable client-side validation error with an explicit canonical error code.
    pub fn invalid_input_with_code(message: impl Into<String>, code: OneSayErrorCode) -> Self {
        Self {
            code: Some(code),
            raw_code: code.wire_code().to_string(),
            status: None,
            error_type: "sdk.invalid_input".to_string(),
            message: message.into(),
            request_id: None,
            retry_after_ms: None,
            details: None,
            retryable: false,
        }
    }

    /// Creates a non-retryable error for malformed or mismatched server responses.
    pub fn response_invalid(
        message: impl Into<String>,
        status: Option<u16>,
        request_id: Option<&str>,
    ) -> Self {
        Self::response_invalid_with_type(message, status, request_id, "sdk.response_invalid")
    }

    /// Creates a non-retryable response validation error with a custom SDK error type.
    pub fn response_invalid_with_type(
        message: impl Into<String>,
        status: Option<u16>,
        request_id: Option<&str>,
        error_type: &str,
    ) -> Self {
        Self {
            code: Some(OneSayErrorCode::MessageInvalid),
            raw_code: OneSayErrorCode::MessageInvalid.wire_code().to_string(),
            status,
            error_type: error_type.to_string(),
            message: message.into(),
            request_id: clean_opt_str(request_id),
            retry_after_ms: None,
            details: None,
            retryable: false,
        }
    }

    /// Reports that a server-only `osp_*` API key was passed to a public `OneSayControlClient`.
    pub fn forbidden_server_credential() -> Self {
        Self {
            code: Some(OneSayErrorCode::TokenInvalid),
            raw_code: OneSayErrorCode::TokenInvalid.wire_code().to_string(),
            status: None,
            error_type: "sdk.forbidden_server_credential".to_string(),
            message: "server API keys (osp_*) are forbidden in public client applications; supply a short-lived bearer token or use OneSayServerClient on trusted backends".to_string(),
            request_id: None,
            retry_after_ms: None,
            details: None,
            retryable: false,
        }
    }

    /// Creates a structured network or transport error.
    pub fn network(message: impl Into<String>, retryable: bool) -> Self {
        Self {
            code: Some(OneSayErrorCode::ClientNetworkUnavailable),
            raw_code: OneSayErrorCode::ClientNetworkUnavailable
                .wire_code()
                .to_string(),
            status: None,
            error_type: "sdk.network".to_string(),
            message: message.into(),
            request_id: None,
            retry_after_ms: None,
            details: None,
            retryable,
        }
    }

    /// Creates a non-retryable error when a response exceeds `limit_bytes`.
    pub fn response_too_large(
        limit_bytes: usize,
        status: Option<u16>,
        request_id: Option<&str>,
    ) -> Self {
        Self {
            code: Some(OneSayErrorCode::MessageInvalid),
            raw_code: OneSayErrorCode::MessageInvalid.wire_code().to_string(),
            status,
            error_type: "sdk.response_too_large".to_string(),
            message: format!("response body exceeded the configured {limit_bytes}-byte limit"),
            request_id: clean_opt_str(request_id),
            retry_after_ms: None,
            details: None,
            retryable: false,
        }
    }

    /// Creates a non-retryable error when an HTTP 3xx redirect is refused.
    pub fn redirect_refused(status: u16, request_id: Option<&str>) -> Self {
        Self {
            code: Some(OneSayErrorCode::MessageInvalid),
            raw_code: OneSayErrorCode::MessageInvalid.wire_code().to_string(),
            status: Some(status),
            error_type: "sdk.redirect_refused".to_string(),
            message: format!("OneSay Control API client refused HTTP {status} redirect"),
            request_id: clean_opt_str(request_id),
            retry_after_ms: None,
            details: None,
            retryable: false,
        }
    }

    /// Creates a non-retryable error for cancelled operations or cleared token sources.
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self {
            code: Some(OneSayErrorCode::ClientNetworkUnavailable),
            raw_code: OneSayErrorCode::ClientNetworkUnavailable
                .wire_code()
                .to_string(),
            status: None,
            error_type: "sdk.request_cancelled".to_string(),
            message: message.into(),
            request_id: None,
            retry_after_ms: None,
            details: None,
            retryable: false,
        }
    }

    /// Creates a non-retryable error when HTTPS is requested without TLS support enabled.
    pub fn tls_transport_required(url: &str) -> Self {
        Self {
            code: Some(OneSayErrorCode::ClientNetworkUnavailable),
            raw_code: OneSayErrorCode::ClientNetworkUnavailable
                .wire_code()
                .to_string(),
            status: None,
            error_type: "sdk.tls_transport_required".to_string(),
            message: format!(
                "HTTPS endpoint '{url}' requires TLS support (enable the default 'rustls' feature on onesay-sdk or inject a TLS HttpTransport via with_transport())"
            ),
            request_id: None,
            retry_after_ms: None,
            details: None,
            retryable: false,
        }
    }

    /// Creates a retryable room-preparation error when HTTP 202 polling cannot continue.
    pub fn room_preparing(
        message: impl Into<String>,
        status: Option<u16>,
        request_id: Option<&str>,
        retry_after_ms: Option<u64>,
    ) -> Self {
        Self {
            code: Some(OneSayErrorCode::ServiceUnavailable),
            raw_code: OneSayErrorCode::ServiceUnavailable.wire_code().to_string(),
            status,
            error_type: "sdk.rtc_room_preparing".to_string(),
            message: message.into(),
            request_id: clean_opt_str(request_id),
            retry_after_ms,
            details: None,
            retryable: true,
        }
    }
}

impl fmt::Display for OneSayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = if !self.raw_code.is_empty() {
            self.raw_code.as_str()
        } else if let Some(c) = self.code {
            c.wire_code()
        } else {
            OneSayErrorCode::MessageInvalid.wire_code()
        };
        write!(f, "onesay: {code}: {}", self.message)?;
        if let Some(status) = self.status {
            write!(f, " (status={status})")?;
        }
        if let Some(req_id) = &self.request_id {
            write!(f, " (request_id={req_id})")?;
        }
        if let Some(retry_ms) = self.retry_after_ms {
            write!(f, " (retry_after_ms={retry_ms})")?;
        }
        Ok(())
    }
}

impl std::error::Error for OneSayError {}

/// Returns `true` if `raw` carries a server-only `osp_*` API key prefix,
/// case-insensitively and after stripping any leading whitespace and repeated
/// `"Bearer "` prefixes.
pub fn is_forbidden_server_api_key(raw: &str) -> bool {
    let mut s = raw.trim();
    loop {
        if s.len() > 6 && s.as_bytes()[..6].eq_ignore_ascii_case(b"bearer") {
            let rest = &s[6..];
            let trimmed_rest = rest.trim_start();
            if trimmed_rest.len() < rest.len() {
                s = trimmed_rest;
                continue;
            }
        }
        break;
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("osp_") {
        return true;
    }
    for prefix in forbidden_client_credential_prefixes() {
        if !prefix.is_empty() && lower.starts_with(&prefix.to_ascii_lowercase()) {
            return true;
        }
    }
    false
}

/// Validates a short-lived user, app, or device bearer token for public/client applications.
/// Strictly rejects `osp_*` server API keys (even with mixed case or leading `"Bearer "` prefixes),
/// ASCII control characters, and any internal whitespace.
pub fn validate_client_bearer_token(raw: &str) -> Result<String, OneSayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OneSayError {
            code: Some(OneSayErrorCode::AuthenticationRequired),
            raw_code: OneSayErrorCode::AuthenticationRequired
                .wire_code()
                .to_string(),
            status: None,
            error_type: "sdk.auth_missing".to_string(),
            message: "bearer token provider returned an empty credential".to_string(),
            request_id: None,
            retry_after_ms: None,
            details: None,
            retryable: false,
        });
    }
    if has_ascii_control(trimmed) {
        return Err(OneSayError::invalid_input_with_code(
            "bearer token contains invalid control characters",
            OneSayErrorCode::TokenInvalid,
        ));
    }
    if is_forbidden_server_api_key(trimmed) {
        return Err(OneSayError::forbidden_server_credential());
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        return Err(OneSayError::invalid_input_with_code(
            "bearer token must not contain whitespace",
            OneSayErrorCode::TokenInvalid,
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates a backend credential for `OneSayServerClient` (may be an `osp_*` server API key
/// or a short-lived bearer token), rejecting empty values, control characters, and internal whitespace.
pub fn validate_server_credential(raw: &str) -> Result<String, OneSayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OneSayError {
            code: Some(OneSayErrorCode::AuthenticationRequired),
            raw_code: OneSayErrorCode::AuthenticationRequired
                .wire_code()
                .to_string(),
            status: None,
            error_type: "sdk.auth_missing".to_string(),
            message: "server credential provider returned an empty credential".to_string(),
            request_id: None,
            retry_after_ms: None,
            details: None,
            retryable: false,
        });
    }
    if has_ascii_control(trimmed) {
        return Err(OneSayError::invalid_input_with_code(
            "server credential contains invalid control characters",
            OneSayErrorCode::TokenInvalid,
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        return Err(OneSayError::invalid_input_with_code(
            "server credential must not contain whitespace",
            OneSayErrorCode::TokenInvalid,
        ));
    }
    Ok(trimmed.to_string())
}

/// Decodes a canonical `OneSayErrorEnvelope` from HTTP error response bytes,
/// falling back to structured HTTP 429, 5xx transient, or invalid-response errors.
pub fn decode_api_error(
    body: &[u8],
    status: u16,
    header_request_id: Option<&str>,
    retry_after_ms: Option<u64>,
) -> OneSayError {
    let req_id = clean_opt_str(header_request_id);
    if !body.is_empty() {
        if let Ok(text) = std::str::from_utf8(body) {
            if let Ok(env) = OneSayErrorEnvelope::from_json_str(text) {
                let err = env.error;
                if !err.code.is_empty() && !err.message.is_empty() {
                    let resolved_req_id = clean_opt_str(Some(err.request_id.as_str())).or(req_id);
                    let mut resolved_retry = retry_after_ms;
                    if resolved_retry.is_none() {
                        if let Some(details) = &err.details {
                            if let Some(val) = details.get("retry_after_ms") {
                                resolved_retry = extract_retry_ms_json(val);
                            }
                        }
                    }
                    let known = OneSayErrorCode::from_wire_code(&err.code);
                    let error_type = if err.type_.is_empty() {
                        "api_error".to_string()
                    } else {
                        err.type_
                    };
                    return OneSayError {
                        code: known,
                        raw_code: err.code,
                        status: Some(status),
                        error_type,
                        message: err.message,
                        request_id: resolved_req_id,
                        retry_after_ms: resolved_retry,
                        details: err.details,
                        retryable: err.retryable,
                    };
                }
            }
        }
    }

    if status == 429 {
        return OneSayError {
            code: Some(OneSayErrorCode::RateLimited),
            raw_code: OneSayErrorCode::RateLimited.wire_code().to_string(),
            status: Some(status),
            error_type: "sdk.http_rate_limited".to_string(),
            message: "OneSay API returned HTTP 429 rate limited".to_string(),
            request_id: req_id,
            retry_after_ms,
            details: None,
            retryable: true,
        };
    }

    if status >= 500 {
        return OneSayError {
            code: Some(OneSayErrorCode::ServiceUnavailable),
            raw_code: OneSayErrorCode::ServiceUnavailable.wire_code().to_string(),
            status: Some(status),
            error_type: "sdk.http_transient".to_string(),
            message: format!("OneSay API returned transient HTTP {status}"),
            request_id: req_id,
            retry_after_ms,
            details: None,
            retryable: true,
        };
    }

    OneSayError {
        code: Some(OneSayErrorCode::MessageInvalid),
        raw_code: OneSayErrorCode::MessageInvalid.wire_code().to_string(),
        status: Some(status),
        error_type: "sdk.response_invalid".to_string(),
        message: "OneSay API error response is not a canonical error envelope".to_string(),
        request_id: req_id,
        retry_after_ms,
        details: None,
        retryable: false,
    }
}

/// Parses an RFC 9110 `Retry-After` HTTP header value (delta-seconds or IMF-fixdate)
/// relative to `reference_unix_secs` into bounded milliseconds (`0..=86_400_000`).
pub fn parse_retry_after_ms(header_value: &str, reference_unix_secs: i64) -> Option<u64> {
    let raw = header_value.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(seconds) = raw.parse::<f64>() {
        if seconds.is_finite() && seconds >= 0.0 {
            let clamped = seconds.min(86_400.0);
            return Some((clamped * 1000.0).round() as u64);
        }
    }
    if let Some(target_secs) = parse_http_date_unix_secs(raw) {
        let delta = target_secs
            .saturating_sub(reference_unix_secs)
            .clamp(0, 86_400);
        return Some((delta as u64) * 1000);
    }
    None
}

pub(crate) fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn clean_opt_str(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn extract_retry_ms_json(val: &JsonValue) -> Option<u64> {
    match val {
        JsonValue::Int(n) if *n >= 0 && *n <= i64::from(i32::MAX) => Some(*n as u64),
        JsonValue::Float(f) if f.is_finite() && *f >= 0.0 && *f <= f64::from(i32::MAX) => {
            Some(f.round() as u64)
        }
        _ => None,
    }
}
