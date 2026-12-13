use crate::endpoint_guard::{
    contains_forbidden_token_plan_key, has_raw_authority_userinfo, is_forbidden_legacy_domain,
    is_local_or_loopback_host, is_official_github_releases_asset_url,
    is_valid_github_release_segment, normalize_fqdn_host, EndpointGuardError, EndpointGuardPolicy,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use url::{Host, Url};

/// Canonical ASCII-sorted list of the four required Tauri v2 updater target keys.
pub const REQUIRED_UPDATER_TARGETS: &[&str] = &[
    "darwin-aarch64",
    "darwin-x86_64",
    "linux-x86_64",
    "windows-x86_64",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum UpdaterPlatformTarget {
    #[serde(rename = "darwin-aarch64")]
    DarwinAarch64,
    #[serde(rename = "darwin-x86_64")]
    DarwinX86_64,
    #[serde(rename = "linux-x86_64")]
    LinuxX86_64,
    #[serde(rename = "windows-x86_64")]
    WindowsX86_64,
}

impl UpdaterPlatformTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            UpdaterPlatformTarget::DarwinAarch64 => "darwin-aarch64",
            UpdaterPlatformTarget::DarwinX86_64 => "darwin-x86_64",
            UpdaterPlatformTarget::LinuxX86_64 => "linux-x86_64",
            UpdaterPlatformTarget::WindowsX86_64 => "windows-x86_64",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        match key.trim() {
            "darwin-aarch64" => Some(UpdaterPlatformTarget::DarwinAarch64),
            "darwin-x86_64" => Some(UpdaterPlatformTarget::DarwinX86_64),
            "linux-x86_64" => Some(UpdaterPlatformTarget::LinuxX86_64),
            "windows-x86_64" => Some(UpdaterPlatformTarget::WindowsX86_64),
            _ => None,
        }
    }

    pub fn all() -> [UpdaterPlatformTarget; 4] {
        [
            UpdaterPlatformTarget::DarwinAarch64,
            UpdaterPlatformTarget::DarwinX86_64,
            UpdaterPlatformTarget::LinuxX86_64,
            UpdaterPlatformTarget::WindowsX86_64,
        ]
    }

    /// Returns whether `filename` uses an accepted Tauri v2 auto-updater archive/binary extension
    /// for this target platform.
    pub fn accepts_updater_filename(self, filename: &str) -> bool {
        let lower = filename.to_ascii_lowercase();
        match self {
            UpdaterPlatformTarget::DarwinAarch64 | UpdaterPlatformTarget::DarwinX86_64 => {
                lower.ends_with(".app.tar.gz")
            }
            UpdaterPlatformTarget::WindowsX86_64 => {
                lower.ends_with("-setup.exe")
                    || lower.ends_with(".nsis.zip")
                    || lower.ends_with(".msi")
                    || lower.ends_with(".msi.zip")
            }
            UpdaterPlatformTarget::LinuxX86_64 => {
                lower.ends_with(".appimage") || lower.ends_with(".appimage.tar.gz")
            }
        }
    }

    /// Returns whether `filename` uses an accepted companion distribution installer extension
    /// for this platform (e.g., `.dmg` on macOS, `.msi` on Windows, `.deb` on Linux).
    pub fn accepts_companion_installer_filename(self, filename: &str) -> bool {
        let lower = filename.to_ascii_lowercase();
        match self {
            UpdaterPlatformTarget::DarwinAarch64 | UpdaterPlatformTarget::DarwinX86_64 => {
                lower.ends_with(".dmg")
            }
            UpdaterPlatformTarget::WindowsX86_64 => {
                lower.ends_with(".msi") || lower.ends_with("-setup.exe")
            }
            UpdaterPlatformTarget::LinuxX86_64 => {
                lower.ends_with(".deb") || lower.ends_with(".appimage")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<String>,
    pub build: Option<String>,
}

impl SemVer {
    pub fn bundle_version(&self) -> String {
        format!("{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.prerelease.iter().zip(other.prerelease.iter()) {
                        let cmp = match (a.parse::<u64>(), b.parse::<u64>()) {
                            (Ok(na), Ok(nb)) => na.cmp(&nb),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => a.cmp(b),
                        };
                        if cmp != Ordering::Equal {
                            return cmp;
                        }
                    }
                    self.prerelease.len().cmp(&other.prerelease.len())
                }
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdaterPlatformEntry {
    pub signature: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdaterManifest {
    pub version: String,
    pub notes: String,
    pub pub_date: String,
    pub platforms: BTreeMap<String, UpdaterPlatformEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformArtifactInput {
    pub target: UpdaterPlatformTarget,
    pub updater_filename: String,
    pub minisign_signature: String,
    #[serde(default)]
    pub companion_installers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildUpdaterManifestInput {
    pub version: String,
    pub notes: String,
    pub pub_date: String,
    pub release_base_url: String,
    pub artifacts: Vec<PlatformArtifactInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedUpdaterManifest {
    pub version: String,
    pub bundle_version: String,
    pub notes: String,
    pub pub_date: String,
    pub platform_count: usize,
    pub platforms: BTreeMap<String, UpdaterPlatformEntry>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UpdaterManifestError {
    #[error("failed to parse updater manifest JSON: {0}")]
    InvalidJson(String),
    #[error("invalid SemVer 2.0 version '{version}': {reason}")]
    InvalidSemver { version: String, reason: String },
    #[error("updater manifest notes must not be empty")]
    EmptyNotes,
    #[error("invalid ISO-8601 UTC pub_date '{pub_date}'")]
    InvalidPubDate { pub_date: String },
    #[error("missing required updater platform target '{target}'")]
    MissingRequiredPlatform { target: String },
    #[error("unexpected or unsupported updater platform target '{target}'")]
    UnexpectedPlatform { target: String },
    #[error("duplicate updater platform target '{target}'")]
    DuplicatePlatform { target: String },
    #[error("invalid release asset filename '{filename}': {reason}")]
    InvalidFilename { filename: String, reason: String },
    #[error("asset '{filename}' has incompatible extension for platform '{target}'")]
    DisallowedArtifactExtension { target: String, filename: String },
    #[error("invalid updater URL '{url}': {reason}")]
    InvalidPlatformUrl { url: String, reason: String },
    #[error("updater endpoint rejected by guard: {0}")]
    EndpointRejected(#[from] EndpointGuardError),
    #[error("invalid minisign signature structure: {reason}")]
    InvalidMinisignSignature { reason: String },
    #[error("secret or private key material detected in minisign signature field")]
    SecretMaterialInSignature,
    #[error("restricted token-plan prefix is strictly forbidden in updater manifest")]
    TokenPlanKeyForbidden,
    #[error("legacy domain is permanently forbidden in updater manifest")]
    LegacyDomainForbidden,
}

/// Parses a strict SemVer 2.0 string (`MAJOR.MINOR.PATCH[-prerelease][+build]`).
pub fn parse_semver(raw: &str) -> Result<SemVer, UpdaterManifestError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err(UpdaterManifestError::InvalidSemver {
            version: raw.to_string(),
            reason: "version must be non-empty without surrounding whitespace".to_string(),
        });
    }
    if trimmed.starts_with('v') || trimmed.starts_with('V') {
        return Err(UpdaterManifestError::InvalidSemver {
            version: raw.to_string(),
            reason: "version must not carry a leading 'v' prefix".to_string(),
        });
    }

    let (without_build, build) = match trimmed.split_once('+') {
        Some((left, right)) => {
            if right.is_empty()
                || right.split('.').any(|id| {
                    id.is_empty()
                        || !id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err(UpdaterManifestError::InvalidSemver {
                    version: raw.to_string(),
                    reason: "malformed build metadata".to_string(),
                });
            }
            (left, Some(right.to_string()))
        }
        None => (trimmed, None),
    };

    let (core, prerelease) = match without_build.split_once('-') {
        Some((left, right)) => {
            if right.is_empty() {
                return Err(UpdaterManifestError::InvalidSemver {
                    version: raw.to_string(),
                    reason: "prerelease suffix must not be empty".to_string(),
                });
            }
            let mut ids = Vec::new();
            for id in right.split('.') {
                if id.is_empty()
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(UpdaterManifestError::InvalidSemver {
                        version: raw.to_string(),
                        reason: "malformed prerelease identifier".to_string(),
                    });
                }
                if id.bytes().all(|b| b.is_ascii_digit()) && id.len() > 1 && id.starts_with('0') {
                    return Err(UpdaterManifestError::InvalidSemver {
                        version: raw.to_string(),
                        reason: "numeric prerelease identifier must not have leading zeroes"
                            .to_string(),
                    });
                }
                ids.push(id.to_string());
            }
            (left, ids)
        }
        None => (without_build, Vec::new()),
    };

    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(UpdaterManifestError::InvalidSemver {
            version: raw.to_string(),
            reason: "core version must have exactly 3 numeric segments (MAJOR.MINOR.PATCH)"
                .to_string(),
        });
    }

    let parse_num = |seg: &str| -> Result<u64, UpdaterManifestError> {
        if seg.is_empty()
            || !seg.bytes().all(|b| b.is_ascii_digit())
            || (seg.len() > 1 && seg.starts_with('0'))
        {
            return Err(UpdaterManifestError::InvalidSemver {
                version: raw.to_string(),
                reason: format!("invalid numeric segment '{seg}'"),
            });
        }
        seg.parse::<u64>().map_err(|_| UpdaterManifestError::InvalidSemver {
            version: raw.to_string(),
            reason: format!("numeric overflow in '{seg}'"),
        })
    };

    Ok(SemVer {
        major: parse_num(parts[0])?,
        minor: parse_num(parts[1])?,
        patch: parse_num(parts[2])?,
        prerelease,
        build,
    })
}

/// Returns `true` iff `candidate` is strictly newer than `current` under SemVer 2.0 precedence.
pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool, UpdaterManifestError> {
    let cur = parse_semver(current)?;
    let cand = parse_semver(candidate)?;
    Ok(cand > cur)
}

/// Validates an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`) with calendar bounds.
pub fn is_valid_iso8601_utc(raw: &str) -> bool {
    if !raw.is_ascii() {
        return false;
    }
    let bytes = raw.as_bytes();
    if bytes.len() < 20 || !raw.ends_with('Z') {
        return false;
    }
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' || bytes[13] != b':' || bytes[16] != b':' {
        return false;
    }
    let parse_u32 = |s: &str| -> Option<u32> {
        if s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_u32(&raw[0..4]),
        parse_u32(&raw[5..7]),
        parse_u32(&raw[8..10]),
        parse_u32(&raw[11..13]),
        parse_u32(&raw[14..16]),
        parse_u32(&raw[17..19]),
    ) else {
        return false;
    };
    if !(2020..=9999).contains(&year) || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return false;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap { 29 } else { 28 },
        _ => return false,
    };
    if day == 0 || day > max_day {
        return false;
    }
    let tail = &raw[19..raw.len() - 1];
    if tail.is_empty() {
        return true;
    }
    if let Some(frac) = tail.strip_prefix('.') {
        !frac.is_empty() && frac.len() <= 9 && frac.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

fn decode_base64_strict(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err("base64 length must be non-empty and a multiple of 4".to_string());
    }
    let decode_char = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (chunk_idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (chunk_idx + 1) * 4 == bytes.len();
        let a = decode_char(chunk[0]).ok_or_else(|| "invalid base64 byte".to_string())?;
        let b = decode_char(chunk[1]).ok_or_else(|| "invalid base64 byte".to_string())?;
        let c_pad = chunk[2] == b'=';
        let d_pad = chunk[3] == b'=';
        if (c_pad || d_pad) && !is_last {
            return Err("padding '=' only permitted in final base64 quantum".to_string());
        }
        if c_pad && !d_pad {
            return Err("malformed base64 padding".to_string());
        }

        out.push((a << 2) | (b >> 4));
        if !c_pad {
            let c = decode_char(chunk[2]).ok_or_else(|| "invalid base64 byte".to_string())?;
            out.push((b << 4) | (c >> 2));
            if !d_pad {
                let d = decode_char(chunk[3]).ok_or_else(|| "invalid base64 byte".to_string())?;
                out.push((c << 6) | d);
            } else if (c & 0x03) != 0 {
                return Err("non-zero trailing bits before '=' padding".to_string());
            }
        } else if (b & 0x0f) != 0 {
            return Err("non-zero trailing bits before '==' padding".to_string());
        }
    }
    Ok(out)
}

fn contains_secret_key_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let pem_begin = format!("{}{}", "-----be", "gin");
    if lower.contains(&pem_begin) {
        return true;
    }
    if lower.contains("untrusted comment:") && lower.contains("minisign") && lower.contains("secret")
    {
        return true;
    }
    false
}

fn contains_disallowed_comment_control(line: &str, allow_tab: bool) -> bool {
    line.chars().any(|c| {
        let code = c as u32;
        if allow_tab && c == '\t' {
            return false;
        }
        code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code)
    })
}

/// Validates a Tauri v2 Base64-encoded minisign signature field:
/// - Rejects empty data, control characters, PEM private keys, minisign secret keys, and restricted token-plan prefixes.
/// - Enforces strict Base64 decoding into a valid 4-line minisign UTF-8 structure:
///   1. `untrusted comment: <text>`
///   2. Base64 of 74-byte Ed25519 signature (`"ED"` or `"Ed"` + 8-byte key id + 64-byte signature)
///   3. `trusted comment: <text>`
///   4. Base64 of 64-byte global Ed25519 signature
pub fn validate_minisign_signature(raw_signature: &str) -> Result<String, UpdaterManifestError> {
    let trimmed = raw_signature.trim();
    if trimmed.is_empty() {
        return Err(UpdaterManifestError::InvalidMinisignSignature {
            reason: "signature must not be empty".to_string(),
        });
    }
    if contains_forbidden_token_plan_key(trimmed) {
        return Err(UpdaterManifestError::TokenPlanKeyForbidden);
    }
    if trimmed
        .bytes()
        .any(|b| (b < 0x20 && b != b'\r' && b != b'\n') || b == 0x7f)
    {
        return Err(UpdaterManifestError::InvalidMinisignSignature {
            reason: "signature contains disallowed control characters".to_string(),
        });
    }
    if contains_secret_key_marker(trimmed) {
        return Err(UpdaterManifestError::SecretMaterialInSignature);
    }

    let compact: String = trimmed
        .chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect();
    if compact.len() < 16 {
        return Err(UpdaterManifestError::InvalidMinisignSignature {
            reason: "signature is too short".to_string(),
        });
    }

    let outer_bytes = decode_base64_strict(&compact).map_err(|reason| {
        UpdaterManifestError::InvalidMinisignSignature {
            reason: format!("outer signature is not valid base64: {reason}"),
        }
    })?;
    let decoded = String::from_utf8(outer_bytes).map_err(|_| {
        UpdaterManifestError::InvalidMinisignSignature {
            reason: "decoded minisign envelope is not valid UTF-8".to_string(),
        }
    })?;
    if contains_forbidden_token_plan_key(&decoded) {
        return Err(UpdaterManifestError::TokenPlanKeyForbidden);
    }
    if contains_secret_key_marker(&decoded) {
        return Err(UpdaterManifestError::SecretMaterialInSignature);
    }

    let lines: Vec<&str> = decoded
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != 4 {
        return Err(UpdaterManifestError::InvalidMinisignSignature {
            reason: format!(
                "minisign signature must contain exactly 4 non-empty lines, found {}",
                lines.len()
            ),
        });
    }
    if !lines[0]
        .strip_prefix("untrusted comment:")
        .is_some_and(|rest| !rest.trim().is_empty())
        || contains_disallowed_comment_control(lines[0], false)
    {
        return Err(UpdaterManifestError::InvalidMinisignSignature {
            reason: "line 1 must be a control-free 'untrusted comment:' header".to_string(),
        });
    }

    let sig_bin = decode_base64_strict(lines[1]).map_err(|reason| {
        UpdaterManifestError::InvalidMinisignSignature {
            reason: format!("line 2 signature payload is invalid base64: {reason}"),
        }
    })?;
    if sig_bin.len() != 74 {
        return Err(UpdaterManifestError::InvalidMinisignSignature {
            reason: format!(
                "line 2 minisign binary payload must be 74 bytes, got {}",
                sig_bin.len()
            ),
        });
    }
    let alg = &sig_bin[0..2];
    if alg != b"ED" && alg != b"Ed" {
        return Err(UpdaterManifestError::InvalidMinisignSignature {
            reason: "line 2 minisign signature algorithm tag must be 'ED' or 'Ed'".to_string(),
        });
    }

    if !lines[2]
        .strip_prefix("trusted comment:")
        .is_some_and(|rest| !rest.trim().is_empty())
        || contains_disallowed_comment_control(lines[2], true)
    {
        return Err(UpdaterManifestError::InvalidMinisignSignature {
            reason: "line 3 must be a control-free 'trusted comment:' header".to_string(),
        });
    }

    let global_sig = decode_base64_strict(lines[3]).map_err(|reason| {
        UpdaterManifestError::InvalidMinisignSignature {
            reason: format!("line 4 global signature is invalid base64: {reason}"),
        }
    })?;
    if global_sig.len() != 64 {
        return Err(UpdaterManifestError::InvalidMinisignSignature {
            reason: format!(
                "line 4 minisign global signature must be 64 bytes, got {}",
                global_sig.len()
            ),
        });
    }

    Ok(compact)
}

fn validate_safe_asset_filename(filename: &str) -> Result<&str, UpdaterManifestError> {
    let trimmed = filename.trim();
    if trimmed.is_empty() || trimmed != filename {
        return Err(UpdaterManifestError::InvalidFilename {
            filename: filename.to_string(),
            reason: "filename must be non-empty without surrounding whitespace".to_string(),
        });
    }
    if trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('%')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(UpdaterManifestError::InvalidFilename {
            filename: filename.to_string(),
            reason: "filename contains traversal, separator, hidden prefix, or control chars"
                .to_string(),
        });
    }
    if !is_valid_github_release_segment(trimmed) {
        return Err(UpdaterManifestError::InvalidFilename {
            filename: filename.to_string(),
            reason: "filename must use ASCII alphanumeric, '.', '_', or '-' characters only"
                .to_string(),
        });
    }
    Ok(trimmed)
}

fn validate_updater_asset_url(
    raw_url: &str,
    target: UpdaterPlatformTarget,
    policy: &EndpointGuardPolicy,
) -> Result<String, UpdaterManifestError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(UpdaterManifestError::InvalidPlatformUrl {
            url: raw_url.to_string(),
            reason: "URL must not be empty".to_string(),
        });
    }
    if contains_forbidden_token_plan_key(trimmed) {
        return Err(UpdaterManifestError::TokenPlanKeyForbidden);
    }
    if trimmed.contains("..")
        || trimmed.to_ascii_lowercase().contains("%2e%2e")
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(UpdaterManifestError::InvalidPlatformUrl {
            url: raw_url.to_string(),
            reason: "URL must not contain traversal, backslash, query, fragment, or control chars"
                .to_string(),
        });
    }

    let parsed = Url::parse(trimmed).map_err(|err| UpdaterManifestError::InvalidPlatformUrl {
        url: raw_url.to_string(),
        reason: err.to_string(),
    })?;
    if parsed.scheme() != "https" {
        return Err(UpdaterManifestError::InvalidPlatformUrl {
            url: raw_url.to_string(),
            reason: format!("updater asset URL must use https://, got '{}'", parsed.scheme()),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || has_raw_authority_userinfo(trimmed) {
        return Err(UpdaterManifestError::EndpointRejected(
            EndpointGuardError::EmbeddedCredentialsForbidden,
        ));
    }
    if let Some(port) = parsed.port() {
        return Err(UpdaterManifestError::EndpointRejected(
            EndpointGuardError::DisallowedPort { port },
        ));
    }

    let raw_domain = match parsed.host() {
        Some(Host::Domain(domain)) => domain,
        _ => {
            return Err(UpdaterManifestError::EndpointRejected(
                EndpointGuardError::NonDomainHostForbidden,
            ))
        }
    };
    let host = normalize_fqdn_host(raw_domain).ok_or_else(|| {
        UpdaterManifestError::InvalidPlatformUrl {
            url: raw_url.to_string(),
            reason: format!("malformed DNS host '{raw_domain}'"),
        }
    })?;
    if is_local_or_loopback_host(&host) {
        return Err(UpdaterManifestError::EndpointRejected(
            EndpointGuardError::LocalHostForbidden { host },
        ));
    }
    if is_forbidden_legacy_domain(&host) {
        return Err(UpdaterManifestError::LegacyDomainForbidden);
    }

    let host_allowed = policy.allowed_suffixes().iter().any(|suffix| {
        host == *suffix || host.strip_suffix(suffix.as_str()).is_some_and(|p| p.ends_with('.'))
    }) || (!policy.allowed_suffixes().is_empty()
        && is_official_github_releases_asset_url(trimmed, &host, &parsed));
    if !host_allowed {
        return Err(UpdaterManifestError::EndpointRejected(
            EndpointGuardError::HostNotAllowlisted { host },
        ));
    }

    let filename = parsed
        .path_segments()
        .and_then(|mut segs| segs.next_back())
        .unwrap_or("");
    validate_safe_asset_filename(filename)?;
    if !target.accepts_updater_filename(filename) {
        return Err(UpdaterManifestError::DisallowedArtifactExtension {
            target: target.as_str().to_string(),
            filename: filename.to_string(),
        });
    }

    Ok(parsed.as_str().to_string())
}

/// Deterministically builds and validates a 4-platform Tauri v2 `latest.json` manifest using
/// parameterized regional or official release base URLs (zero hardcoded single-region hosts).
pub fn build_deterministic_latest_manifest(
    input: &BuildUpdaterManifestInput,
    policy: &EndpointGuardPolicy,
) -> Result<UpdaterManifest, UpdaterManifestError> {
    let semver = parse_semver(&input.version)?;
    let notes = input.notes.trim();
    if notes.is_empty() {
        return Err(UpdaterManifestError::EmptyNotes);
    }
    if contains_forbidden_token_plan_key(notes) {
        return Err(UpdaterManifestError::TokenPlanKeyForbidden);
    }
    if !is_valid_iso8601_utc(input.pub_date.trim()) {
        return Err(UpdaterManifestError::InvalidPubDate {
            pub_date: input.pub_date.clone(),
        });
    }

    let base_url = input.release_base_url.trim().trim_end_matches('/');
    if base_url.is_empty() {
        return Err(UpdaterManifestError::InvalidPlatformUrl {
            url: input.release_base_url.clone(),
            reason: "release_base_url must not be empty".to_string(),
        });
    }

    let mut platforms = BTreeMap::new();
    let mut seen_targets = BTreeSet::new();

    for artifact in &input.artifacts {
        if !seen_targets.insert(artifact.target) {
            return Err(UpdaterManifestError::DuplicatePlatform {
                target: artifact.target.as_str().to_string(),
            });
        }
        let safe_name = validate_safe_asset_filename(&artifact.updater_filename)?;
        if !artifact.target.accepts_updater_filename(safe_name) {
            return Err(UpdaterManifestError::DisallowedArtifactExtension {
                target: artifact.target.as_str().to_string(),
                filename: safe_name.to_string(),
            });
        }
        for companion in &artifact.companion_installers {
            let safe_companion = validate_safe_asset_filename(companion)?;
            if !artifact
                .target
                .accepts_companion_installer_filename(safe_companion)
            {
                return Err(UpdaterManifestError::DisallowedArtifactExtension {
                    target: artifact.target.as_str().to_string(),
                    filename: safe_companion.to_string(),
                });
            }
        }
        let normalized_sig = validate_minisign_signature(&artifact.minisign_signature)?;
        let candidate_url = format!("{base_url}/{safe_name}");
        let verified_url = validate_updater_asset_url(&candidate_url, artifact.target, policy)?;
        platforms.insert(
            artifact.target.as_str().to_string(),
            UpdaterPlatformEntry {
                signature: normalized_sig,
                url: verified_url,
            },
        );
    }

    let manifest = UpdaterManifest {
        version: semver.bundle_version(),
        notes: notes.to_string(),
        pub_date: input.pub_date.trim().to_string(),
        platforms,
    };
    validate_latest_manifest(&manifest, policy)?;
    Ok(manifest)
}

/// Validates a parsed `UpdaterManifest` against strict 4-platform completeness, SemVer 2.0,
/// ISO-8601 UTC `pub_date`, HTTPS + `EndpointGuardPolicy` allowlist, and minisign structure.
pub fn validate_latest_manifest(
    manifest: &UpdaterManifest,
    policy: &EndpointGuardPolicy,
) -> Result<ValidatedUpdaterManifest, UpdaterManifestError> {
    let semver = parse_semver(&manifest.version)?;
    let notes = manifest.notes.trim();
    if notes.is_empty() {
        return Err(UpdaterManifestError::EmptyNotes);
    }
    if contains_forbidden_token_plan_key(notes) {
        return Err(UpdaterManifestError::TokenPlanKeyForbidden);
    }
    let pub_date = manifest.pub_date.trim();
    if !is_valid_iso8601_utc(pub_date) {
        return Err(UpdaterManifestError::InvalidPubDate {
            pub_date: manifest.pub_date.clone(),
        });
    }

    for key in manifest.platforms.keys() {
        if UpdaterPlatformTarget::from_key(key).is_none() {
            return Err(UpdaterManifestError::UnexpectedPlatform {
                target: key.clone(),
            });
        }
    }

    let mut validated_platforms = BTreeMap::new();
    for target in UpdaterPlatformTarget::all() {
        let key = target.as_str();
        let entry = manifest.platforms.get(key).ok_or_else(|| {
            UpdaterManifestError::MissingRequiredPlatform {
                target: key.to_string(),
            }
        })?;
        let signature = validate_minisign_signature(&entry.signature)?;
        let url = validate_updater_asset_url(&entry.url, target, policy)?;
        validated_platforms.insert(key.to_string(), UpdaterPlatformEntry { signature, url });
    }

    Ok(ValidatedUpdaterManifest {
        version: manifest.version.clone(),
        bundle_version: semver.bundle_version(),
        notes: notes.to_string(),
        pub_date: pub_date.to_string(),
        platform_count: validated_platforms.len(),
        platforms: validated_platforms,
    })
}

/// Parses and validates a raw `latest.json` payload fail-closed.
pub fn validate_latest_manifest_json(
    raw_json: &str,
    policy: &EndpointGuardPolicy,
) -> Result<ValidatedUpdaterManifest, UpdaterManifestError> {
    if contains_forbidden_token_plan_key(raw_json) {
        return Err(UpdaterManifestError::TokenPlanKeyForbidden);
    }
    let manifest: UpdaterManifest = serde_json::from_str(raw_json)
        .map_err(|err| UpdaterManifestError::InvalidJson(err.to_string()))?;
    validate_latest_manifest(&manifest, policy)
}

/// Serializes an `UpdaterManifest` into deterministic, LF-terminated pretty JSON.
pub fn serialize_latest_manifest_json(
    manifest: &UpdaterManifest,
) -> Result<String, UpdaterManifestError> {
    let mut rendered = serde_json::to_string_pretty(manifest)
        .map_err(|err| UpdaterManifestError::InvalidJson(err.to_string()))?;
    rendered.push('\n');
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_base64_for_test(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn synthetic_minisign_signature(label: &str) -> String {
        let mut sig_payload = Vec::with_capacity(74);
        sig_payload.extend_from_slice(b"ED");
        sig_payload.extend_from_slice(&[0x11u8; 8]);
        sig_payload.extend_from_slice(&[0x22u8; 64]);
        let global_sig = [0x33u8; 64];
        let envelope = format!(
            "untrusted comment: signature for {label}\n{}\ntrusted comment: timestamp:1797163200\tfile:{label}\n{}\n",
            encode_base64_for_test(&sig_payload),
            encode_base64_for_test(&global_sig)
        );
        encode_base64_for_test(envelope.as_bytes())
    }

    fn sample_four_os_input(release_base_url: &str) -> BuildUpdaterManifestInput {
        BuildUpdaterManifestInput {
            version: "0.2.0-preview.1".to_string(),
            notes: "OneSay Desktop v0.2.0-preview.1".to_string(),
            pub_date: "2026-12-13T12:00:00Z".to_string(),
            release_base_url: release_base_url.to_string(),
            artifacts: vec![
                PlatformArtifactInput {
                    target: UpdaterPlatformTarget::WindowsX86_64,
                    updater_filename: "OneSay.Desktop_0.2.0_x64-setup.exe".to_string(),
                    minisign_signature: synthetic_minisign_signature("win-x64"),
                    companion_installers: vec!["OneSay.Desktop_0.2.0_x64_en-US.msi".to_string()],
                },
                PlatformArtifactInput {
                    target: UpdaterPlatformTarget::DarwinAarch64,
                    updater_filename: "OneSay.Desktop_0.2.0_darwin-aarch64.app.tar.gz".to_string(),
                    minisign_signature: synthetic_minisign_signature("darwin-arm64"),
                    companion_installers: vec!["OneSay.Desktop_0.2.0_aarch64.dmg".to_string()],
                },
                PlatformArtifactInput {
                    target: UpdaterPlatformTarget::DarwinX86_64,
                    updater_filename: "OneSay.Desktop_0.2.0_darwin-x64.app.tar.gz".to_string(),
                    minisign_signature: synthetic_minisign_signature("darwin-x64"),
                    companion_installers: vec!["OneSay.Desktop_0.2.0_x64.dmg".to_string()],
                },
                PlatformArtifactInput {
                    target: UpdaterPlatformTarget::LinuxX86_64,
                    updater_filename: "OneSay.Desktop_0.2.0_amd64.AppImage".to_string(),
                    minisign_signature: synthetic_minisign_signature("linux-x64"),
                    companion_installers: vec!["OneSay.Desktop_0.2.0_amd64.deb".to_string()],
                },
            ],
        }
    }

    #[test]
    fn builds_and_validates_deterministic_four_platform_manifest_across_regions_and_github() {
        let region_a_policy =
            EndpointGuardPolicy::from_allowed_suffixes(["region-a.example.com"]).unwrap();
        let input_a = sample_four_os_input("https://releases.region-a.example.com/desktop/v0.2.0");
        let manifest_a =
            build_deterministic_latest_manifest(&input_a, &region_a_policy).expect("region A build");
        assert_eq!(manifest_a.version, "0.2.0");
        let keys: Vec<&str> = manifest_a.platforms.keys().map(String::as_str).collect();
        assert_eq!(keys, REQUIRED_UPDATER_TARGETS);

        let json_1 = serialize_latest_manifest_json(&manifest_a).unwrap();
        let json_2 = serialize_latest_manifest_json(
            &build_deterministic_latest_manifest(&input_a, &region_a_policy).unwrap(),
        )
        .unwrap();
        assert_eq!(json_1, json_2, "manifest JSON serialization must be byte-deterministic");
        assert!(json_1.ends_with('\n'));

        let validated = validate_latest_manifest_json(&json_1, &region_a_policy).unwrap();
        assert_eq!(validated.platform_count, 4);
        assert_eq!(validated.bundle_version, "0.2.0");

        // Official GitHub Releases URL works with any configured policy without hardcoding a single region.
        let region_b_policy =
            EndpointGuardPolicy::from_allowed_suffixes(["region-b.example.cn"]).unwrap();
        let gh_input = sample_four_os_input(
            "https://github.com/OneSay-AI/onesay-desktop/releases/download/v0.2.0-preview.1",
        );
        let gh_manifest =
            build_deterministic_latest_manifest(&gh_input, &region_b_policy).expect("GitHub build");
        assert!(validate_latest_manifest(&gh_manifest, &region_b_policy).is_ok());
    }

    #[test]
    fn rejects_non_https_unallowlisted_and_legacy_urls_even_with_dev_loopback() {
        let dev_policy = EndpointGuardPolicy::from_allowed_suffixes(["region-a.example.com"])
            .unwrap()
            .with_dev_loopback(true);

        let http_input = sample_four_os_input("http://releases.region-a.example.com/desktop/v0.2.0");
        assert!(matches!(
            build_deterministic_latest_manifest(&http_input, &dev_policy),
            Err(UpdaterManifestError::InvalidPlatformUrl { .. })
        ));

        let loopback_input = sample_four_os_input("http://localhost:8080/desktop/v0.2.0");
        assert!(matches!(
            build_deterministic_latest_manifest(&loopback_input, &dev_policy),
            Err(UpdaterManifestError::InvalidPlatformUrl { .. })
        ));

        let ip_input = sample_four_os_input("https://203.0.113.10/desktop/v0.2.0");
        assert!(matches!(
            build_deterministic_latest_manifest(&ip_input, &dev_policy),
            Err(UpdaterManifestError::EndpointRejected(
                EndpointGuardError::NonDomainHostForbidden
            ))
        ));

        let legacy_url = format!("https://releases.{}.{}/desktop/v0.2.0", "onesay", "io");
        let legacy_input = sample_four_os_input(&legacy_url);
        assert!(matches!(
            build_deterministic_latest_manifest(&legacy_input, &dev_policy),
            Err(UpdaterManifestError::LegacyDomainForbidden)
        ));

        // Fail-closed default policy (zero configured suffixes) rejects everything.
        let empty_policy = EndpointGuardPolicy::default();
        let valid_input =
            sample_four_os_input("https://releases.region-a.example.com/desktop/v0.2.0");
        assert!(matches!(
            build_deterministic_latest_manifest(&valid_input, &empty_policy),
            Err(UpdaterManifestError::EndpointRejected(
                EndpointGuardError::HostNotAllowlisted { .. }
            ))
        ));
    }

    #[test]
    fn enforces_semver_pub_date_minisign_structure_and_four_platform_completeness() {
        let policy = EndpointGuardPolicy::from_allowed_suffixes(["region-a.example.com"]).unwrap();

        // SemVer parsing and precedence checks.
        assert!(is_newer_version("0.1.0", "0.2.0").unwrap());
        assert!(is_newer_version("0.2.0-preview.1", "0.2.0").unwrap());
        assert!(!is_newer_version("0.2.0", "0.2.0").unwrap());
        assert!(!is_newer_version("0.2.0", "0.1.9").unwrap());
        for bad_ver in ["", "v0.1.0", "0.1", "01.0.0", "0.1.0-", "0.1.0-01"] {
            assert!(parse_semver(bad_ver).is_err(), "must reject invalid semver: {bad_ver}");
        }

        // Invalid pub_date (including multibyte UTF-8 strings that must never panic on slicing).
        assert!(!is_valid_iso8601_utc("2026-02-30T12:00:00Z"));
        assert!(!is_valid_iso8601_utc("2026-12-13 12:00:00Z"));
        assert!(!is_valid_iso8601_utc("2026-12-13T12:00:0\u{00e9}Z"));
        assert!(!is_valid_iso8601_utc("2026-\u{4e2d}\u{6587}-13T12:00:00Z"));
        assert!(is_valid_iso8601_utc("2026-12-13T12:00:00.123Z"));

        let mut utf8_pubdate_manifest = build_deterministic_latest_manifest(
            &sample_four_os_input("https://releases.region-a.example.com/desktop/v0.2.0"),
            &policy,
        )
        .unwrap();
        utf8_pubdate_manifest.pub_date = "2026-12-13T12:00:0\u{00e9}Z".to_string();
        let utf8_pubdate_json = serde_json::to_string(&utf8_pubdate_manifest).unwrap();
        assert!(matches!(
            validate_latest_manifest_json(&utf8_pubdate_json, &policy),
            Err(UpdaterManifestError::InvalidPubDate { .. })
        ));

        // Uppercase / mixed-case scheme empty-'@' authority smuggling MUST be rejected fail-closed.
        for smuggled_base in [
            "HTTPS://@releases.region-a.example.com/desktop/v0.2.0",
            "HtTpS://@releases.region-a.example.com/desktop/v0.2.0",
        ] {
            let smuggled_input = sample_four_os_input(smuggled_base);
            assert!(matches!(
                build_deterministic_latest_manifest(&smuggled_input, &policy),
                Err(UpdaterManifestError::EndpointRejected(
                    EndpointGuardError::EmbeddedCredentialsForbidden
                ))
            ));
        }

        // Decoded minisign comments containing NUL or ASCII control characters MUST fail closed.
        let mut sig_payload = Vec::with_capacity(74);
        sig_payload.extend_from_slice(b"ED");
        sig_payload.extend_from_slice(&[0x11u8; 72]);
        let sig_b64 = encode_base64_for_test(&sig_payload);
        let global_b64 = encode_base64_for_test(&[0x33u8; 64]);
        for bad_envelope in [
            format!("untrusted comment: bad\x00nul\n{sig_b64}\ntrusted comment: ts:1\tfile:a\n{global_b64}\n"),
            format!("untrusted comment: bad\x07bel\n{sig_b64}\ntrusted comment: ts:1\tfile:a\n{global_b64}\n"),
            format!("untrusted comment: ok\n{sig_b64}\ntrusted comment: ts:1\x00nul\n{global_b64}\n"),
            format!("untrusted comment: ok\n{sig_b64}\ntrusted comment: ts:1\x1b[31m\n{global_b64}\n"),
        ] {
            let encoded_bad = encode_base64_for_test(bad_envelope.as_bytes());
            assert!(
                matches!(
                    validate_minisign_signature(&encoded_bad),
                    Err(UpdaterManifestError::InvalidMinisignSignature { .. })
                ),
                "control characters inside decoded minisign comments must be rejected"
            );
        }

        // Missing platform fails closed.
        let mut missing_linux =
            sample_four_os_input("https://releases.region-a.example.com/desktop/v0.2.0");
        missing_linux.artifacts.pop();
        assert!(matches!(
            build_deterministic_latest_manifest(&missing_linux, &policy),
            Err(UpdaterManifestError::MissingRequiredPlatform { target }) if target == "linux-x86_64"
        ));

        // Wrong platform extension (e.g., .dmg as updater archive or wrong companion extension).
        let mut wrong_ext =
            sample_four_os_input("https://releases.region-a.example.com/desktop/v0.2.0");
        wrong_ext.artifacts[1].updater_filename = "OneSay.Desktop_0.2.0_aarch64.dmg".to_string();
        assert!(matches!(
            build_deterministic_latest_manifest(&wrong_ext, &policy),
            Err(UpdaterManifestError::DisallowedArtifactExtension { .. })
        ));

        // Minisign structural validation rejects malformed base64, short payload, wrong alg, PEM, and secret keys.
        assert!(validate_minisign_signature("not-base64!!!").is_err());
        let short_sig = encode_base64_for_test(b"untrusted comment: short\nAAAA\ntrusted comment: ok\nAAAA\n");
        assert!(matches!(
            validate_minisign_signature(&short_sig),
            Err(UpdaterManifestError::InvalidMinisignSignature { .. })
        ));
        let pem_raw = format!("{} {}-----\nAAAA\n", "-----BEGIN", "PRIVATE KEY");
        assert_eq!(
            validate_minisign_signature(&pem_raw),
            Err(UpdaterManifestError::SecretMaterialInSignature)
        );
        let b64_secret =
            encode_base64_for_test(b"untrusted comment: minisign encrypted secret key\nRWQ...\n");
        assert_eq!(
            validate_minisign_signature(&b64_secret),
            Err(UpdaterManifestError::SecretMaterialInSignature)
        );
        let bad_token = format!("{}-{}-secret", "sk", "sp");
        assert_eq!(
            validate_minisign_signature(&bad_token),
            Err(UpdaterManifestError::TokenPlanKeyForbidden)
        );
    }
}
