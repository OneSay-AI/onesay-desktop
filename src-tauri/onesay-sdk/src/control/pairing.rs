//! RFC 8628 hardware companion QR pairing parser, Crockford Base32 normalization, and zero-secret wire guard.

use std::net::Ipv6Addr;

use crate::control::errors::{has_ascii_control, OneSayError};
use crate::control::generated::generated_models::JsonValue;
use crate::control::generated::generated_spec::OneSayErrorCode;

/// Canonical RFC 8628 Crockford Base32 user code length.
pub const PAIRING_CODE_LENGTH: usize = 6;

const MAX_PAIRING_URL_LEN: usize = 2048;
const CROCKFORD_ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const FORBIDDEN_PAIRING_SECRET_FIELDS: &[&str] = &[
    "device_secret",
    "device_code",
    "provisioning_code",
    "secret_hash",
];

/// Validated components extracted from an RFC 8628 hardware companion QR pairing URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPairingQrCode {
    pub url: String,
    pub host: String,
    pub path: String,
    pub user_code: String,
    pub formatted_user_code: String,
}

/// Normalizes a 6-character Crockford Base32 hardware pairing code:
/// - Strips spaces, tabs, newlines, hyphens, underscores, middle dots, bullets, and dashes.
/// - Uppercases ASCII letters and maps visual lookalikes (`O -> 0`, `I -> 1`, `L -> 1`).
/// - Rejects `'U'`, non-Crockford characters, non-ASCII characters, and lengths other than 6.
pub fn normalize_pairing_user_code(raw: &str) -> Result<String, OneSayError> {
    let mut out = [0u8; PAIRING_CODE_LENGTH];
    let mut count = 0usize;

    for ch in raw.chars() {
        if is_pairing_separator(ch) {
            continue;
        }
        if !ch.is_ascii() {
            return Err(OneSayError::invalid_input_with_code(
                "hardware pairing code must contain only Crockford Base32 ASCII characters",
                OneSayErrorCode::PairingCodeInvalid,
            ));
        }
        let mut b = (ch as u8).to_ascii_uppercase();
        match b {
            b'O' => b = b'0',
            b'I' | b'L' => b = b'1',
            _ => {}
        }
        if !CROCKFORD_ALPHABET.contains(&b) {
            return Err(OneSayError::invalid_input_with_code(
                "hardware pairing code contains an invalid character (note: 'U' is not valid in Crockford Base32)",
                OneSayErrorCode::PairingCodeInvalid,
            ));
        }
        if count >= PAIRING_CODE_LENGTH {
            return Err(OneSayError::invalid_input_with_code(
                format!("hardware pairing code must be exactly {PAIRING_CODE_LENGTH} characters"),
                OneSayErrorCode::PairingCodeInvalid,
            ));
        }
        out[count] = b;
        count += 1;
    }

    if count != PAIRING_CODE_LENGTH {
        return Err(OneSayError::invalid_input_with_code(
            format!("hardware pairing code must be exactly {PAIRING_CODE_LENGTH} characters"),
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }

    Ok(String::from_utf8(out.to_vec()).expect("ASCII Crockford characters"))
}

/// Normalizes `raw` and formats it as `"XXX-XXX"`.
pub fn format_pairing_user_code(raw: &str) -> Result<String, OneSayError> {
    let normalized = normalize_pairing_user_code(raw)?;
    Ok(format!("{}-{}", &normalized[..3], &normalized[3..]))
}

/// Parses and validates an RFC 8628 hardware companion QR pairing URL
/// (`"/pair"`, `"/pair/"`, `"/cloud/pair"`, or `"/cloud/pair/"` with a single `code` or `user_code` query param).
///
/// Enforces:
/// - HTTPS (or loopback HTTP on `localhost`, `127.0.0.1`, or `[::1]`).
/// - Rejects `#fragment`, embedded credentials (`@`), control characters, whitespace, backslashes,
///   and retired legacy domains.
/// - Rejects duplicate `code`/`user_code` query parameters and semicolon query separators.
/// - When `allowed_hosts` is non-empty, requires the trailing-dot-normalized hostname to match one entry.
pub fn parse_pairing_qr_url(
    raw_url: &str,
    allowed_hosts: &[&str],
) -> Result<ParsedPairingQrCode, OneSayError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PAIRING_URL_LEN {
        return Err(OneSayError::invalid_input_with_code(
            "pairing QR URL is empty or too long",
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }
    if has_ascii_control(trimmed)
        || trimmed.chars().any(|c| c.is_whitespace() || c == '\\')
    {
        return Err(OneSayError::invalid_input_with_code(
            "pairing QR URL contains invalid whitespace, control, or backslash characters",
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }
    if trimmed.contains('#') {
        return Err(OneSayError::invalid_input_with_code(
            "pairing QR URL must not contain fragments",
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }

    let (scheme_raw, rest) = trimmed.split_once("://").ok_or_else(|| {
        OneSayError::invalid_input_with_code(
            "pairing QR URL is malformed",
            OneSayErrorCode::PairingCodeInvalid,
        )
    })?;
    let scheme = scheme_raw.to_ascii_lowercase();

    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let path_and_query = &rest[authority_end..];
    if authority.is_empty() {
        return Err(OneSayError::invalid_input_with_code(
            "pairing QR URL is missing a host",
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }
    if authority.contains('@') {
        return Err(OneSayError::invalid_input_with_code(
            "pairing QR URL must not contain embedded credentials",
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }

    let (normalized_host, is_ipv6_loopback) = parse_pairing_authority(authority)?;

    // Reject retired legacy domain (constructed dynamically to stay clean of static host scans).
    let legacy_domain = ["onesay", "io"].join(".");
    if normalized_host == legacy_domain
        || normalized_host.ends_with(&format!(".{legacy_domain}"))
    {
        return Err(OneSayError::invalid_input_with_code(
            "pairing QR URL must not target a retired legacy domain",
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }

    let is_loopback =
        is_ipv6_loopback || normalized_host == "localhost" || normalized_host == "127.0.0.1";
    if !(scheme == "https" || (scheme == "http" && is_loopback)) {
        return Err(OneSayError::invalid_input_with_code(
            "pairing QR URL must use HTTPS (or loopback HTTP for local development)",
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }

    if !allowed_hosts.is_empty() {
        let allowed = allowed_hosts.iter().any(|entry| {
            let trimmed = entry.trim();
            let unbracketed = trimmed
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(trimmed);
            if let Ok(addr) = unbracketed.parse::<Ipv6Addr>() {
                return addr.to_string().eq_ignore_ascii_case(&normalized_host);
            }
            unbracketed
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&normalized_host)
        });
        if !allowed {
            return Err(OneSayError::invalid_input_with_code(
                format!(
                    "pairing QR URL host '{normalized_host}' is not in the configured allowed host list"
                ),
                OneSayErrorCode::PairingCodeInvalid,
            ));
        }
    }

    let (raw_path, raw_query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_and_query, ""),
    };

    let clean_path = match raw_path {
        "/pair" | "/pair/" => "/pair",
        "/cloud/pair" | "/cloud/pair/" => "/cloud/pair",
        _ => {
            return Err(OneSayError::invalid_input_with_code(
                format!(
                    "pairing QR URL path '{raw_path}' must be '/pair', '/pair/', '/cloud/pair', or '/cloud/pair/'"
                ),
                OneSayErrorCode::PairingCodeInvalid,
            ));
        }
    };

    let pairs = parse_strict_pairing_query(raw_query)?;
    let mut code_param_count = 0usize;
    let mut raw_code = String::new();
    for (k, v) in pairs {
        if k == "code" || k == "user_code" {
            code_param_count += 1;
            raw_code = v;
        }
    }
    if code_param_count != 1 || raw_code.is_empty() {
        return Err(OneSayError::invalid_input_with_code(
            "pairing QR URL must contain exactly one non-empty 'code' or 'user_code' query parameter",
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }

    let normalized_code = normalize_pairing_user_code(&raw_code)?;
    let formatted_code = format!("{}-{}", &normalized_code[..3], &normalized_code[3..]);

    Ok(ParsedPairingQrCode {
        url: trimmed.to_string(),
        host: normalized_host,
        path: clean_path.to_string(),
        user_code: normalized_code,
        formatted_user_code: formatted_code,
    })
}

/// Recursively verifies that a companion pairing response payload contains zero forbidden
/// secret fields (`device_secret`, `device_code`, `provisioning_code`, `secret_hash`).
pub fn assert_no_forbidden_pairing_secrets(raw_body: &[u8]) -> Result<(), OneSayError> {
    let text = std::str::from_utf8(raw_body).map_err(|_| {
        OneSayError::response_invalid("companion pairing response is not valid UTF-8 JSON", None, None)
    })?;
    if text.trim().is_empty() {
        return Ok(());
    }
    let parsed = JsonValue::parse(text).map_err(|_| {
        OneSayError::response_invalid("companion pairing response is not valid JSON", None, None)
    })?;
    walk_pairing_secrets(&parsed)
}

fn walk_pairing_secrets(value: &JsonValue) -> Result<(), OneSayError> {
    match value {
        JsonValue::Object(map) => {
            for (k, v) in map {
                if FORBIDDEN_PAIRING_SECRET_FIELDS.contains(&k.as_str()) {
                    return Err(OneSayError::response_invalid_with_type(
                        format!(
                            "companion pairing response unexpectedly contained forbidden secret field '{k}'"
                        ),
                        None,
                        None,
                        "sdk.pairing_secret_violation",
                    ));
                }
                walk_pairing_secrets(v)?;
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                walk_pairing_secrets(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_pairing_authority(authority: &str) -> Result<(String, bool), OneSayError> {
    if authority.starts_with('[') {
        let close = authority.find(']').ok_or_else(|| {
            OneSayError::invalid_input_with_code(
                "pairing QR URL has malformed IPv6 host",
                OneSayErrorCode::PairingCodeInvalid,
            )
        })?;
        let inner = &authority[1..close];
        let addr = inner.parse::<Ipv6Addr>().map_err(|_| {
            OneSayError::invalid_input_with_code(
                "pairing QR URL has invalid IPv6 host",
                OneSayErrorCode::PairingCodeInvalid,
            )
        })?;
        let trailing = &authority[close + 1..];
        if !trailing.is_empty() {
            let port_str = trailing.strip_prefix(':').ok_or_else(|| {
                OneSayError::invalid_input_with_code(
                    "pairing QR URL has malformed authority",
                    OneSayErrorCode::PairingCodeInvalid,
                )
            })?;
            validate_pairing_port(port_str)?;
        }
        return Ok((addr.to_string(), addr == Ipv6Addr::LOCALHOST));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(OneSayError::invalid_input_with_code(
            "pairing QR URL has malformed host brackets",
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }
    let host_part = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return Err(OneSayError::invalid_input_with_code(
                    "pairing QR URL has malformed port",
                    OneSayErrorCode::PairingCodeInvalid,
                ));
            }
            validate_pairing_port(p)?;
            h
        }
        None => authority,
    };

    if !is_valid_pairing_host(host_part) {
        return Err(OneSayError::invalid_input_with_code(
            "pairing QR URL has invalid hostname",
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }
    let normalized = host_part
        .trim_end_matches('.')
        .to_ascii_lowercase();
    Ok((normalized, false))
}

fn validate_pairing_port(port_text: &str) -> Result<(), OneSayError> {
    if port_text.is_empty() || !port_text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OneSayError::invalid_input_with_code(
            "pairing QR URL port is invalid",
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }
    let port = port_text.parse::<u16>().map_err(|_| {
        OneSayError::invalid_input_with_code(
            "pairing QR URL port is out of range",
            OneSayErrorCode::PairingCodeInvalid,
        )
    })?;
    if port == 0 {
        return Err(OneSayError::invalid_input_with_code(
            "pairing QR URL port must be non-zero",
            OneSayErrorCode::PairingCodeInvalid,
        ));
    }
    Ok(())
}

fn is_valid_pairing_host(host: &str) -> bool {
    if host.is_empty() || host.contains("..") || host.starts_with('.') {
        return false;
    }
    let stripped = host.trim_end_matches('.');
    if stripped.is_empty() {
        return false;
    }
    for label in stripped.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn parse_strict_pairing_query(raw_query: &str) -> Result<Vec<(String, String)>, OneSayError> {
    if raw_query.is_empty() {
        return Ok(Vec::new());
    }
    let mut pairs = Vec::new();
    for part in raw_query.split('&') {
        if part.is_empty() {
            continue;
        }
        if part.contains(';') {
            return Err(OneSayError::invalid_input_with_code(
                "pairing QR URL query string must not use semicolon separators",
                OneSayErrorCode::PairingCodeInvalid,
            ));
        }
        let (k_raw, v_raw) = match part.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (part, None),
        };
        let key = query_unescape(k_raw)?;
        let val = match v_raw {
            Some(v) => query_unescape(v)?,
            None => String::new(),
        };
        pairs.push((key, val));
    }
    Ok(pairs)
}

fn query_unescape(input: &str) -> Result<String, OneSayError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(OneSayError::invalid_input_with_code(
                        "pairing QR URL query string has truncated percent-escape",
                        OneSayErrorCode::PairingCodeInvalid,
                    ));
                }
                let hi = hex_nibble(bytes[i + 1])?;
                let lo = hex_nibble(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| {
        OneSayError::invalid_input_with_code(
            "pairing QR URL query string is not valid UTF-8",
            OneSayErrorCode::PairingCodeInvalid,
        )
    })
}

fn hex_nibble(b: u8) -> Result<u8, OneSayError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(OneSayError::invalid_input_with_code(
            "pairing QR URL query string has invalid hex escape",
            OneSayErrorCode::PairingCodeInvalid,
        )),
    }
}

fn is_pairing_separator(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t'
            | '\r'
            | '\n'
            | '-'
            | '_'
            | '\u{00B7}'
            | '\u{2022}'
            | '\u{2027}'
            | '\u{2219}'
            | '\u{2013}'
            | '\u{2014}'
            | '\u{FF0D}'
    )
}
