//! Deterministic canonical JSON serialization, Consent SHA-256 digests, and AuthorityRevision parsing.

use std::cmp::Ordering;
use std::fmt;

use crate::control::errors::OneSayError;
use crate::control::generated::generated_models::JsonValue;
use crate::control::generated::generated_spec::OneSayErrorCode;
use crate::crypto::sha256_hex;

/// Domain separator prepended before hashing canonical Consent JSON.
pub const CONSENT_DOMAIN_PREFIX: &str = "onesay.consent.action.v1\n";

/// Maximum safe IEEE-754 integer (`2^53 - 1`) allowed by strict Consent canonical JSON.
pub const MAX_SAFE_CONSENT_INT: i64 = 9_007_199_254_740_991;

/// Options controlling canonical JSON serialization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CanonicalOptions {
    /// When `true`, relaxes strict Consent non-negative safe-integer rules to permit negative
    /// integers and finite floating-point numbers.
    pub allow_negative_or_floating_numbers: bool,
}

/// Serializes `value` into deterministic canonical JSON:
/// - Object keys sorted in raw UTF-8 byte order (`BTreeMap` order).
/// - Strings escaped with short control escapes plus `<`, `>`, `&`, `U+2028`, and `U+2029`.
/// - Zero extraneous whitespace; strict non-negative safe integers unless relaxed in `options`.
pub fn canonical_json(value: &JsonValue, options: CanonicalOptions) -> Result<String, OneSayError> {
    let mut out = String::new();
    append_canonical_value(&mut out, value, options.allow_negative_or_floating_numbers)?;
    Ok(out)
}

/// Parses a raw UTF-8 JSON string and returns its deterministic canonical JSON form.
pub fn canonical_json_from_str(
    raw_json: &str,
    options: CanonicalOptions,
) -> Result<String, OneSayError> {
    let parsed = JsonValue::parse(raw_json).map_err(|e| {
        OneSayError::invalid_input_with_code(
            format!("input is not valid JSON for canonical serialization: {e}"),
            OneSayErrorCode::ConsentRequestMismatch,
        )
    })?;
    canonical_json(&parsed, options)
}

/// Computes `sha256(utf8(domain_prefix + canonical_json(value)))` under strict Consent rules.
pub fn consent_digest(
    value: &JsonValue,
    domain_prefix: Option<&str>,
) -> Result<String, OneSayError> {
    let canonical = canonical_json(value, CanonicalOptions::default())?;
    Ok(consent_digest_from_canonical(&canonical, domain_prefix))
}

/// Parses `raw_json`, canonicalizes it under strict Consent rules, and returns its SHA-256 hex digest.
pub fn consent_digest_from_str(
    raw_json: &str,
    domain_prefix: Option<&str>,
) -> Result<String, OneSayError> {
    let canonical = canonical_json_from_str(raw_json, CanonicalOptions::default())?;
    Ok(consent_digest_from_canonical(&canonical, domain_prefix))
}

/// Computes `sha256(utf8(domain_prefix + canonical_json))`.
pub fn consent_digest_from_canonical(
    canonical_json_text: &str,
    domain_prefix: Option<&str>,
) -> String {
    let prefix = domain_prefix.unwrap_or(CONSENT_DOMAIN_PREFIX);
    let mut combined = String::with_capacity(prefix.len() + canonical_json_text.len());
    combined.push_str(prefix);
    combined.push_str(canonical_json_text);
    sha256_hex(combined.as_bytes())
}

/// Validated canonical positive 64-bit decimal authority revision (`"1"` .. `"9223372036854775807"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuthorityRevision(i64);

impl AuthorityRevision {
    /// Parses and validates a canonical authority revision decimal string.
    pub fn parse(raw: &str) -> Result<Self, OneSayError> {
        parse_authority_revision(raw).map(Self)
    }

    /// Parses a JSON wire string containing a canonical authority revision.
    pub fn from_json_str(raw_json: &str) -> Result<Self, OneSayError> {
        let val = JsonValue::parse(raw_json).map_err(|_| {
            OneSayError::invalid_input("authority revision JSON wire value is invalid")
        })?;
        match val {
            JsonValue::String(s) => Self::parse(&s),
            _ => Err(OneSayError::invalid_input(
                "authority revision JSON wire value must be a string",
            )),
        }
    }

    /// Returns the underlying positive `i64` revision value.
    pub const fn as_i64(self) -> i64 {
        self.0
    }
}

impl fmt::Display for AuthorityRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Returns `true` if `raw` is a valid canonical positive 64-bit decimal authority revision string.
pub fn is_valid_authority_revision(raw: &str) -> bool {
    parse_authority_revision(raw).is_ok()
}

/// Validates and parses a canonical positive 64-bit decimal authority revision string
/// (`"1"` .. `"9223372036854775807"`, rejecting signs, zero, leading zeros, and whitespace).
pub fn parse_authority_revision(raw: &str) -> Result<i64, OneSayError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 19 {
        return Err(OneSayError::invalid_input(
            "authority revision must be a positive base-10 int64 string",
        ));
    }
    if !(b'1'..=b'9').contains(&bytes[0]) {
        return Err(OneSayError::invalid_input(
            "authority revision must not be zero, signed, or zero-padded",
        ));
    }
    if !bytes[1..].iter().all(|b| b.is_ascii_digit()) {
        return Err(OneSayError::invalid_input(
            "authority revision must contain only ASCII digits",
        ));
    }
    let val = raw
        .parse::<i64>()
        .map_err(|_| OneSayError::invalid_input("authority revision exceeds int64 range"))?;
    if val < 1 {
        return Err(OneSayError::invalid_input(
            "authority revision must be >= 1",
        ));
    }
    Ok(val)
}

/// Compares two canonical authority revision strings numerically.
pub fn compare_authority_revisions(left: &str, right: &str) -> Result<Ordering, OneSayError> {
    let lv = parse_authority_revision(left)?;
    let rv = parse_authority_revision(right)?;
    Ok(lv.cmp(&rv))
}

fn append_canonical_value(
    out: &mut String,
    value: &JsonValue,
    allow_float_or_neg: bool,
) -> Result<(), OneSayError> {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Int(n) => {
            if !allow_float_or_neg && (*n < 0 || *n > MAX_SAFE_CONSENT_INT) {
                return Err(OneSayError::invalid_input_with_code(
                    "canonical Consent JSON requires non-negative safe integers",
                    OneSayErrorCode::ConsentRequestMismatch,
                ));
            }
            out.push_str(&n.to_string());
        }
        JsonValue::Float(f) => {
            if !f.is_finite() {
                return Err(OneSayError::invalid_input_with_code(
                    "canonical JSON does not permit NaN or infinite numbers",
                    OneSayErrorCode::ConsentRequestMismatch,
                ));
            }
            if !allow_float_or_neg {
                if f.is_sign_negative()
                    || *f < 0.0
                    || *f > (MAX_SAFE_CONSENT_INT as f64)
                    || f.trunc() != *f
                {
                    return Err(OneSayError::invalid_input_with_code(
                        "canonical Consent JSON requires non-negative safe integers",
                        OneSayErrorCode::ConsentRequestMismatch,
                    ));
                }
                out.push_str(&(*f as i64).to_string());
            } else if *f == 0.0 {
                out.push('0');
            } else if f.trunc() == *f
                && *f >= -(MAX_SAFE_CONSENT_INT as f64)
                && *f <= (MAX_SAFE_CONSENT_INT as f64)
            {
                out.push_str(&(*f as i64).to_string());
            } else {
                out.push_str(&f.to_string());
            }
        }
        JsonValue::String(s) => append_canonical_string(out, s),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                append_canonical_value(out, item, allow_float_or_neg)?;
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                append_canonical_string(out, k);
                out.push(':');
                append_canonical_value(out, v, allow_float_or_neg)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn append_canonical_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
