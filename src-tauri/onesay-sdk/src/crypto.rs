//! Audited cryptographic, encoding, zeroization, CSPRNG, and UTC timestamp utilities.
//!
//! Built on audited, permissive-license Rust crates while maintaining `#![forbid(unsafe_code)]`:
//! - RFC 6234 SHA-256 (`sha2`)
//! - RFC 2104 HMAC-SHA256 (`hmac` + `sha2`)
//! - RFC 5869 HKDF-SHA256 (`hmac` + `sha2` + `zeroize::Zeroizing`)
//! - Constant-time byte comparison (`subtle::ConstantTimeEq`)
//! - DSE-proof memory zeroization (`zeroize::Zeroize`)
//! - RFC 4648 Base64 standard & URL-safe encoding/decoding (`base64`)
//! - Lowercase hex encoding (`hex`)
//! - OS CSPRNG RFC 4122 UUIDv4 byte generation (`getrandom`)
//! - RFC 3339 & RFC 9110 IMF-fixdate timestamp parsing (`time`)

use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD_PAD_INDIFFERENT, URL_SAFE_NO_PAD_INDIFFERENT};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2::Digest as _;
use subtle::ConstantTimeEq;
use time::format_description::well_known::{Rfc2822, Rfc3339};
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

/// SHA-256 digest length in bytes.
pub const SHA256_LEN: usize = 32;

type HmacSha256 = Hmac<sha2::Sha256>;

/// Streaming RFC 6234 SHA-256 hasher backed by `sha2::Sha256`.
#[derive(Clone, Default)]
pub struct Sha256 {
    inner: sha2::Sha256,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            inner: sha2::Sha256::new(),
        }
    }

    pub fn update(&mut self, input: &[u8]) {
        self.inner.update(input);
    }

    pub fn finalize(self) -> [u8; SHA256_LEN] {
        self.inner.finalize().into()
    }
}

/// Computes the 32-byte RFC 6234 SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; SHA256_LEN] {
    sha2::Sha256::digest(data).into()
}

/// Computes the lowercase 64-character hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode_lower(&sha256(data))
}

/// Encodes bytes as lowercase hexadecimal.
pub fn hex_encode_lower(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Computes the 32-byte RFC 2104 HMAC-SHA256 authentication code for `message` under `key`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; SHA256_LEN] {
    hmac_sha256_parts(key, &[message])
}

/// Computes the 32-byte RFC 2104 HMAC-SHA256 over concatenated message slices.
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_LEN] {
    let mut mac =
        HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any byte length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Derives `length` bytes of keying material using RFC 5869 HKDF-SHA256 over `hmac::Hmac<sha2::Sha256>`.
///
/// Intermediate PRK and chaining block buffers are held in `zeroize::Zeroizing` wrappers so
/// volatile zeroization executes deterministically without LLVM dead-store elimination.
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Vec<u8>, &'static str> {
    if ikm.is_empty() {
        return Err("HKDF input keying material must not be empty");
    }
    if length == 0 || length > 255 * SHA256_LEN {
        return Err("HKDF output length out of range");
    }
    let zero_salt = [0u8; SHA256_LEN];
    let effective_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };

    // HKDF-Extract: PRK = HMAC-SHA256(salt, IKM)
    let prk = Zeroizing::new(hmac_sha256(effective_salt, ikm));

    // HKDF-Expand: T(i) = HMAC-SHA256(PRK, T(i-1) || info || counter)
    let blocks = length.div_ceil(SHA256_LEN);
    let mut out = Vec::with_capacity(length);
    let mut prev = Zeroizing::new([0u8; SHA256_LEN]);
    let mut has_prev = false;

    for counter in 1..=blocks {
        let counter_byte = [counter as u8];
        *prev = if has_prev {
            hmac_sha256_parts(&prk[..], &[&prev[..], info, &counter_byte])
        } else {
            hmac_sha256_parts(&prk[..], &[info, &counter_byte])
        };
        has_prev = true;
        let take = (length - out.len()).min(SHA256_LEN);
        out.extend_from_slice(&prev[..take]);
    }

    Ok(out)
}

/// Constant-time byte slice comparison (independent of mismatch position when lengths match),
/// backed by `subtle::ConstantTimeEq`.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    bool::from(left.ct_eq(right))
}

/// Overwrites all bytes in `buf` with zeroes via `zeroize::Zeroize` (volatile stores + barrier).
pub fn zeroize_slice(buf: &mut [u8]) {
    buf.zeroize();
}

/// Overwrites all initialized bytes and spare capacity in `buf` with zeroes via `zeroize::Zeroize`
/// and clears its length.
pub fn zeroize_vec(buf: &mut Vec<u8>) {
    buf.zeroize();
}

/// Encodes `input` using RFC 4648 standard Base64 with `=` padding.
pub fn base64_encode_std(input: &[u8]) -> String {
    STANDARD_PAD_INDIFFERENT.encode(input)
}

/// Encodes `input` using RFC 4648 URL-safe Base64 without padding.
pub fn base64_encode_url_nopad(input: &[u8]) -> String {
    URL_SAFE_NO_PAD_INDIFFERENT.encode(input)
}

/// Strictly decodes RFC 4648 standard Base64 (with or without `=` padding).
/// Rejects whitespace, invalid characters, misplaced or malformed padding, non-zero trailing bits,
/// and invalid lengths.
pub fn base64_decode_std(input: &str) -> Result<Vec<u8>, &'static str> {
    STANDARD_PAD_INDIFFERENT
        .decode(input)
        .map_err(|_| "invalid base64")
}

/// Strictly decodes RFC 4648 URL-safe Base64 (with or without `=` padding).
pub fn base64_decode_url(input: &str) -> Result<Vec<u8>, &'static str> {
    URL_SAFE_NO_PAD_INDIFFERENT
        .decode(input)
        .map_err(|_| "invalid base64")
}

/// Generates 16 cryptographically random RFC 4122 UUIDv4 bytes directly from the OS CSPRNG
/// via `getrandom`.
pub fn random_uuid_v4_bytes() -> [u8; 16] {
    let mut uuid = [0u8; 16];
    getrandom::getrandom(&mut uuid).expect("OS CSPRNG unavailable for UUIDv4 generation");
    uuid[6] = (uuid[6] & 0x0f) | 0x40; // RFC 4122 version 4
    uuid[8] = (uuid[8] & 0x3f) | 0x80; // RFC 4122 variant
    uuid
}

/// Returns current UTC Unix timestamp in whole seconds (used strictly for webhook anti-replay and
/// HTTP `Retry-After` dates, NEVER for RTC JWT expiry validation or E2EE media keys).
pub fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// High-precision UTC timestamp in seconds and nanoseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnixTimestamp {
    pub secs: i64,
    pub nanos: u32,
}

impl UnixTimestamp {
    pub const fn new(secs: i64, nanos: u32) -> Self {
        Self { secs, nanos }
    }

    /// Returns the current UTC timestamp. The SDK's E2EE media keys never read a local clock.
    pub fn now_utc() -> Self {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => Self {
                secs: d.as_secs() as i64,
                nanos: d.subsec_nanos(),
            },
            Err(_) => Self { secs: 0, nanos: 0 },
        }
    }

    /// Computes positive duration `self - earlier`, or `None` if `self <= earlier`
    /// or either timestamp carries invalid sub-second nanoseconds (`>= 1_000_000_000`).
    pub fn duration_since(&self, earlier: Self) -> Option<std::time::Duration> {
        if self.nanos >= 1_000_000_000 || earlier.nanos >= 1_000_000_000 {
            return None;
        }
        if *self <= earlier {
            return None;
        }
        let mut secs = i128::from(self.secs).checked_sub(i128::from(earlier.secs))?;
        let nanos = if self.nanos >= earlier.nanos {
            self.nanos - earlier.nanos
        } else {
            secs = secs.checked_sub(1)?;
            (1_000_000_000u32 - earlier.nanos) + self.nanos
        };
        let secs_u64 = u64::try_from(secs).ok()?;
        Some(std::time::Duration::new(secs_u64, nanos))
    }
}

/// Parses an RFC 3339 UTC/offset timestamp (including arbitrary fractional second precision)
/// into a `UnixTimestamp` via `time::OffsetDateTime`.
pub fn parse_rfc3339_utc(input: &str) -> Result<UnixTimestamp, &'static str> {
    let bytes = input.as_bytes();
    if bytes.len() < 20 {
        return Err("timestamp too short");
    }
    if !matches!(bytes[10], b'T' | b't' | b' ') {
        return Err("expected 'T' separator");
    }
    if bytes.get(17..19) == Some(b"60") {
        return Err("time field out of range");
    }
    let dt = OffsetDateTime::parse(input, &Rfc3339).map_err(|_| "invalid RFC 3339 timestamp")?;
    Ok(UnixTimestamp::new(dt.unix_timestamp(), dt.nanosecond()))
}

/// Parses an RFC 9110 IMF-fixdate (`"Wed, 21 Oct 2015 07:28:00 GMT"`) into Unix seconds
/// via `time::OffsetDateTime`.
pub fn parse_http_date_unix_secs(input: &str) -> Option<i64> {
    let trimmed = input.trim();
    if trimmed.contains('(') || trimmed.contains(')') {
        return None;
    }
    let (weekday, rest) = trimmed.split_once(',')?;
    if !matches!(
        weekday,
        "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun"
    ) {
        return None;
    }
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 5 || !parts[4].eq_ignore_ascii_case("GMT") {
        return None;
    }
    if parts[0].is_empty() || parts[0].len() > 2 || !parts[0].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !matches!(
        parts[1],
        "Jan"
            | "Feb"
            | "Mar"
            | "Apr"
            | "May"
            | "Jun"
            | "Jul"
            | "Aug"
            | "Sep"
            | "Oct"
            | "Nov"
            | "Dec"
    ) {
        return None;
    }
    if parts[2].len() != 4 || !parts[2].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let time_parts: Vec<&str> = parts[3].split(':').collect();
    if time_parts.len() != 3
        || time_parts
            .iter()
            .any(|seg| seg.len() != 2 || !seg.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    if time_parts[2] == "60" {
        return None;
    }
    let normalized = format!(
        "{weekday}, {} {} {} {} GMT",
        parts[0], parts[1], parts[2], parts[3]
    );
    let dt = OffsetDateTime::parse(&normalized, &Rfc2822).ok()?;
    Some(dt.unix_timestamp())
}
