//! Canonical OpenAPI `Idempotency-Key` validation, UUIDv4 generation, and HTTP 202 room-preparation derivation.

use crate::control::errors::OneSayError;
use crate::control::generated::generated_spec::IDEMPOTENCY_KEY_HEADER;
use crate::crypto::random_uuid_v4_bytes;

/// Minimum byte length defined by the canonical OpenAPI `Idempotency-Key` schema.
pub const IDEMPOTENCY_KEY_MIN_LENGTH: usize = 8;

/// Maximum byte length defined by the canonical OpenAPI `Idempotency-Key` schema.
pub const IDEMPOTENCY_KEY_MAX_LENGTH: usize = 255;

/// Returns `true` if `key` satisfies `^[A-Za-z0-9._:-]{8,255}$`.
pub fn is_valid_idempotency_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.len() < IDEMPOTENCY_KEY_MIN_LENGTH || bytes.len() > IDEMPOTENCY_KEY_MAX_LENGTH {
        return false;
    }
    bytes.iter().all(|&b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-')
    })
}

/// Validates `key` against the canonical schema or returns a non-retryable `OneSayError`.
pub fn validate_idempotency_key(key: &str) -> Result<String, OneSayError> {
    if !is_valid_idempotency_key(key) {
        return Err(OneSayError::invalid_input(format!(
            "{IDEMPOTENCY_KEY_HEADER} must be {IDEMPOTENCY_KEY_MIN_LENGTH}..{IDEMPOTENCY_KEY_MAX_LENGTH} ASCII characters matching [A-Za-z0-9._:-]+"
        )));
    }
    Ok(key.to_string())
}

/// Generates a fresh RFC 4122 UUIDv4-backed `Idempotency-Key` with an optional
/// sanitized ASCII prefix (default `"onesay"`).
pub fn generate_idempotency_key(prefix: Option<&str>) -> String {
    let raw_prefix = prefix.unwrap_or("onesay");
    let mut sanitized = String::with_capacity(32);
    for b in raw_prefix.bytes() {
        if sanitized.len() >= 32 {
            break;
        }
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            sanitized.push(b as char);
        }
    }
    if sanitized.is_empty() {
        sanitized.push_str("onesay");
    }

    let u = random_uuid_v4_bytes();
    format!(
        "{sanitized}-{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0], u[1], u[2], u[3],
        u[4], u[5],
        u[6], u[7],
        u[8], u[9],
        u[10], u[11], u[12], u[13], u[14], u[15]
    )
}

/// Derives the deterministic HTTP 202 room-preparation retry key `"<base_key>:ready-<attempt>"`
/// and validates it against the 255-byte ceiling.
pub fn derive_room_preparation_key(base_key: &str, attempt: usize) -> Result<String, OneSayError> {
    let valid_base = validate_idempotency_key(base_key)?;
    if attempt < 1 {
        return Err(OneSayError::invalid_input(
            "room preparation attempt number must be >= 1",
        ));
    }
    let derived = format!("{valid_base}:ready-{attempt}");
    validate_idempotency_key(&derived)
}
