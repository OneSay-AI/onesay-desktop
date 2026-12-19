//! Standard Webhooks HMAC-SHA256 signing and constant-time verification with replay tolerance
//! and zero-downtime multi-secret rotation.

use std::collections::BTreeMap;

use crate::control::errors::OneSayError;
use crate::control::generated::generated_models::JsonValue;
use crate::control::generated::generated_spec::OneSayErrorCode;
use crate::crypto::{
    base64_decode_std, base64_encode_std, constant_time_eq, current_unix_secs, hmac_sha256_parts,
    zeroize_vec,
};

/// Standard Webhooks unique event identifier header name.
pub const WEBHOOK_ID_HEADER: &str = "webhook-id";

/// Standard Webhooks Unix-seconds timestamp header name.
pub const WEBHOOK_TIMESTAMP_HEADER: &str = "webhook-timestamp";

/// Standard Webhooks space-separated signature list header name.
pub const WEBHOOK_SIGNATURE_HEADER: &str = "webhook-signature";

/// Standard Webhooks Base64-encoded secret prefix.
pub const WEBHOOK_SECRET_PREFIX: &str = "whsec_";

/// Default anti-replay tolerance window in seconds (5 minutes).
pub const DEFAULT_WEBHOOK_TOLERANCE_SECS: u64 = 300;

/// Configuration options for Standard Webhooks HMAC-SHA256 verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebhookVerifyOptions {
    /// Maximum permitted absolute skew between `webhook-timestamp` and `now_unix_secs`.
    /// When `0`, defaults to `DEFAULT_WEBHOOK_TOLERANCE_SECS` (300 seconds) unless disabled.
    pub tolerance_secs: u64,
    /// Skips timestamp skew checking while still requiring a valid positive integer timestamp header.
    pub disable_timestamp_check: bool,
    /// Optional reference UTC Unix timestamp in seconds for deterministic replay-window testing.
    /// When `None`, uses current system UTC seconds strictly for webhook anti-replay checking.
    pub now_unix_secs: Option<i64>,
}

impl Default for WebhookVerifyOptions {
    fn default() -> Self {
        Self {
            tolerance_secs: DEFAULT_WEBHOOK_TOLERANCE_SECS,
            disable_timestamp_check: false,
            now_unix_secs: None,
        }
    }
}

/// Canonical outbound OneSay Agent webhook event envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct WebhookEvent {
    pub event_id: String,
    pub event_type: String,
    pub schema_version: String,
    pub idempotency_key: String,
    pub occurred_at: String,
    pub environment_id: String,
    pub room_id: String,
    pub agent_execution_id: String,
    pub agent_call_link_id: Option<String>,
    pub seq: i64,
    pub external_ids: BTreeMap<String, String>,
    pub data: JsonValue,
}

impl WebhookEvent {
    /// Decodes a `WebhookEvent` from already-verified raw JSON bytes.
    pub fn from_json_bytes(raw_payload: &[u8]) -> Result<Self, OneSayError> {
        let text = std::str::from_utf8(raw_payload).map_err(|_| {
            OneSayError::response_invalid("webhook event payload is not valid UTF-8", None, None)
        })?;
        let parsed = JsonValue::parse(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding webhook event payload: {e}"),
                None,
                None,
            )
        })?;
        let obj = match parsed {
            JsonValue::Object(map) => map,
            _ => {
                return Err(OneSayError::response_invalid(
                    "webhook event payload must be a JSON object",
                    None,
                    None,
                ));
            }
        };

        let event_id = get_opt_string(&obj, "event_id").unwrap_or_default();
        let event_type = get_opt_string(&obj, "event_type").unwrap_or_default();
        if event_id.is_empty() || event_type.is_empty() {
            return Err(OneSayError::response_invalid(
                "webhook event payload is missing event_id or event_type",
                None,
                None,
            ));
        }

        let seq = match obj.get("seq") {
            Some(JsonValue::Int(n)) => *n,
            _ => 0,
        };

        let mut external_ids = BTreeMap::new();
        if let Some(JsonValue::Object(ext)) = obj.get("external_ids") {
            for (k, v) in ext {
                if let JsonValue::String(s) = v {
                    external_ids.insert(k.clone(), s.clone());
                }
            }
        }

        Ok(Self {
            event_id,
            event_type,
            schema_version: get_opt_string(&obj, "schema_version").unwrap_or_default(),
            idempotency_key: get_opt_string(&obj, "idempotency_key").unwrap_or_default(),
            occurred_at: get_opt_string(&obj, "occurred_at").unwrap_or_default(),
            environment_id: get_opt_string(&obj, "environment_id").unwrap_or_default(),
            room_id: get_opt_string(&obj, "room_id").unwrap_or_default(),
            agent_execution_id: get_opt_string(&obj, "agent_execution_id").unwrap_or_default(),
            agent_call_link_id: get_opt_string(&obj, "agent_call_link_id"),
            seq,
            external_ids,
            data: obj.get("data").cloned().unwrap_or(JsonValue::Null),
        })
    }
}

/// Computes a Standard Webhooks `v1,<base64>` HMAC-SHA256 signature header over
/// `"<webhook_id>.<timestamp_secs>.<raw_payload>"`.
pub fn sign_webhook_payload(
    secret: &str,
    webhook_id: &str,
    timestamp_secs: i64,
    raw_payload: &[u8],
) -> Result<String, OneSayError> {
    let id = webhook_id.trim();
    if id.is_empty() {
        return Err(OneSayError::invalid_input("webhook-id must not be empty"));
    }
    if timestamp_secs <= 0 {
        return Err(OneSayError::invalid_input(
            "webhook timestamp must be a positive Unix timestamp in seconds",
        ));
    }
    let mut key = decode_webhook_secret(secret)?;
    let ts_text = timestamp_secs.to_string();
    let mac = hmac_sha256_parts(
        &key,
        &[id.as_bytes(), b".", ts_text.as_bytes(), b".", raw_payload],
    );
    zeroize_vec(&mut key);
    Ok(format!("v1,{}", base64_encode_std(&mac)))
}

/// Verifies an inbound Standard Webhooks HMAC-SHA256 delivery against a single signing secret
/// using constant-time byte comparison.
pub fn verify_webhook_signature(
    raw_payload: &[u8],
    webhook_id: &str,
    webhook_timestamp: &str,
    signature_header: &str,
    secret: &str,
    options: WebhookVerifyOptions,
) -> Result<(), OneSayError> {
    verify_webhook_signature_multi(
        raw_payload,
        webhook_id,
        webhook_timestamp,
        signature_header,
        &[secret],
        options,
    )
}

/// Verifies an inbound Standard Webhooks HMAC-SHA256 delivery against one or more active
/// signing secrets (supporting zero-downtime dual-secret rotation windows).
pub fn verify_webhook_signature_multi(
    raw_payload: &[u8],
    webhook_id: &str,
    webhook_timestamp: &str,
    signature_header: &str,
    secrets: &[&str],
    options: WebhookVerifyOptions,
) -> Result<(), OneSayError> {
    let id = webhook_id.trim();
    let ts_raw = webhook_timestamp.trim();
    let sig_header = signature_header.trim();

    if id.is_empty() {
        return Err(OneSayError::invalid_input("missing webhook-id header"));
    }
    if ts_raw.is_empty() {
        return Err(OneSayError::invalid_input(
            "missing webhook-timestamp header",
        ));
    }
    if sig_header.is_empty() {
        return Err(OneSayError::invalid_input(
            "missing webhook-signature header",
        ));
    }
    if secrets.is_empty() {
        return Err(OneSayError::invalid_input(
            "at least one webhook signing secret is required",
        ));
    }

    if !ts_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OneSayError::invalid_input(
            "webhook-timestamp must be a positive Unix timestamp in seconds",
        ));
    }
    let ts_sec = ts_raw.parse::<i64>().map_err(|_| {
        OneSayError::invalid_input(
            "webhook-timestamp must be a positive Unix timestamp in seconds",
        )
    })?;
    if ts_sec <= 0 {
        return Err(OneSayError::invalid_input(
            "webhook-timestamp must be a positive Unix timestamp in seconds",
        ));
    }

    if !options.disable_timestamp_check {
        let tolerance = if options.tolerance_secs == 0 {
            DEFAULT_WEBHOOK_TOLERANCE_SECS
        } else {
            options.tolerance_secs
        };
        let reference = options.now_unix_secs.unwrap_or_else(current_unix_secs);
        let delta = reference.abs_diff(ts_sec);
        if delta > tolerance {
            return Err(OneSayError {
                code: Some(OneSayErrorCode::TokenExpired),
                raw_code: OneSayErrorCode::TokenExpired.wire_code().to_string(),
                status: None,
                error_type: "sdk.webhook_timestamp_out_of_range".to_string(),
                message: format!(
                    "webhook timestamp skew ({delta}s) exceeds allowed tolerance ({tolerance}s)"
                ),
                request_id: None,
                retry_after_ms: None,
                details: None,
                retryable: false,
            });
        }
    }

    let mut decoded_keys = Vec::with_capacity(secrets.len());
    for secret in secrets {
        match decode_webhook_secret(secret) {
            Ok(k) => decoded_keys.push(k),
            Err(e) => {
                for key in &mut decoded_keys {
                    zeroize_vec(key);
                }
                return Err(e);
            }
        }
    }

    let expected_macs: Vec<[u8; 32]> = decoded_keys
        .iter()
        .map(|key| {
            hmac_sha256_parts(
                key,
                &[id.as_bytes(), b".", ts_raw.as_bytes(), b".", raw_payload],
            )
        })
        .collect();

    for key in &mut decoded_keys {
        zeroize_vec(key);
    }

    let parts: Vec<&str> = sig_header.split_whitespace().collect();
    if parts.is_empty() {
        return Err(OneSayError::invalid_input(
            "webhook-signature header contains no signature entries",
        ));
    }

    let mut valid_v1_found = false;
    for entry in parts {
        let Some((version, b64_sig)) = entry.split_once(',') else {
            continue;
        };
        if version != "v1" || b64_sig.is_empty() {
            continue;
        }
        valid_v1_found = true;
        let Ok(received_mac) = base64_decode_std(b64_sig) else {
            continue;
        };
        for expected in &expected_macs {
            if constant_time_eq(&received_mac, expected) {
                return Ok(());
            }
        }
    }

    if !valid_v1_found {
        return Err(OneSayError {
            code: Some(OneSayErrorCode::MessageInvalid),
            raw_code: OneSayErrorCode::MessageInvalid.wire_code().to_string(),
            status: None,
            error_type: "sdk.webhook_signature_invalid".to_string(),
            message: "webhook-signature header contains no v1 signatures".to_string(),
            request_id: None,
            retry_after_ms: None,
            details: None,
            retryable: false,
        });
    }

    Err(OneSayError {
        code: Some(OneSayErrorCode::TokenInvalid),
        raw_code: OneSayErrorCode::TokenInvalid.wire_code().to_string(),
        status: None,
        error_type: "sdk.webhook_signature_invalid".to_string(),
        message: "webhook HMAC-SHA256 signature verification failed".to_string(),
        request_id: None,
        retry_after_ms: None,
        details: None,
        retryable: false,
    })
}

/// Extracts Standard Webhooks headers case-insensitively from `(name, value)` pairs and verifies `raw_payload`.
/// Empty header values are strictly rejected (never treated as disabled timestamp checks).
pub fn verify_webhook_headers(
    headers: &[(String, String)],
    raw_payload: &[u8],
    secrets: &[&str],
    options: WebhookVerifyOptions,
) -> Result<(), OneSayError> {
    let id = find_header_ci(headers, WEBHOOK_ID_HEADER).unwrap_or("");
    let ts = find_header_ci(headers, WEBHOOK_TIMESTAMP_HEADER).unwrap_or("");
    let sig = find_header_ci(headers, WEBHOOK_SIGNATURE_HEADER).unwrap_or("");
    verify_webhook_signature_multi(raw_payload, id, ts, sig, secrets, options)
}

/// Verifies `raw_payload` against `headers` and `secrets` first, then decodes the `WebhookEvent`.
pub fn parse_webhook_event(
    headers: &[(String, String)],
    raw_payload: &[u8],
    secrets: &[&str],
    options: WebhookVerifyOptions,
) -> Result<WebhookEvent, OneSayError> {
    verify_webhook_headers(headers, raw_payload, secrets, options)?;
    WebhookEvent::from_json_bytes(raw_payload)
}

/// Decodes a Standard Webhooks signing secret strictly:
/// - If prefixed with `whsec_`, strictly Base64-decodes the suffix and NEVER falls back to plaintext.
/// - Rejects empty secrets or empty decoded bytes.
fn decode_webhook_secret(raw: &str) -> Result<Vec<u8>, OneSayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OneSayError::invalid_input(
            "webhook signing secret must not be empty",
        ));
    }
    if let Some(b64) = trimmed.strip_prefix(WEBHOOK_SECRET_PREFIX) {
        if b64.is_empty() {
            return Err(OneSayError::invalid_input(
                "webhook signing secret after whsec_ prefix is empty",
            ));
        }
        let decoded = base64_decode_std(b64).map_err(|_| {
            OneSayError::invalid_input("webhook signing secret is not valid base64")
        })?;
        if decoded.is_empty() {
            return Err(OneSayError::invalid_input(
                "decoded webhook signing secret is empty",
            ));
        }
        return Ok(decoded);
    }
    Ok(trimmed.as_bytes().to_vec())
}

fn find_header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn get_opt_string(obj: &BTreeMap<String, JsonValue>, key: &str) -> Option<String> {
    match obj.get(key) {
        Some(JsonValue::String(s)) => Some(s.clone()),
        _ => None,
    }
}
