// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
use crate::endpoint_guard::{
    contains_forbidden_token_plan_key, has_raw_authority_userinfo, is_forbidden_legacy_domain,
    is_local_or_loopback_host, is_safe_release_path_segment, normalize_fqdn_host,
    EndpointGuardError, EndpointGuardPolicy,
};
use base64::Engine;
use minisign_verify::{PublicKey, Signature};
pub use semver::Version as SemVer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};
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

/// Returns the pure 3-part numeric `MAJOR.MINOR.PATCH` bundle version (WiX MSI / Tauri safe).
pub fn bundle_version(version: &SemVer) -> String {
    format!("{}.{}.{}", version.major, version.minor, version.patch)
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
    #[error("invalid minisign public key structure: {reason}")]
    InvalidMinisignPublicKey { reason: String },
    #[error("minisign cryptographic signature verification failed: {reason}")]
    MinisignVerificationFailed { reason: String },
    #[error("update artifact SHA-256 mismatch: expected '{expected}', got '{actual}'")]
    ArtifactSha256Mismatch { expected: String, actual: String },
    #[error("secret or private key material detected in minisign signature field")]
    SecretMaterialInSignature,
    #[error("restricted token-plan prefix is strictly forbidden in updater manifest")]
    TokenPlanKeyForbidden,
    #[error("legacy domain is permanently forbidden in updater manifest")]
    LegacyDomainForbidden,
    #[error(
        "platform '{target}' signature is signed for version {signed:?} but the manifest announces '{announced}'; \
         sign with Tauri CLI >= 2.12.0 (it records the app version) and announce that version"
    )]
    SignedVersionMismatch {
        target: String,
        signed: Option<String>,
        announced: String,
    },
}

/// Parses a strict SemVer 2.0 string (`MAJOR.MINOR.PATCH[-prerelease][+build]`) via `semver::Version`.
pub fn parse_semver(raw: &str) -> Result<SemVer, UpdaterManifestError> {
    SemVer::parse(raw).map_err(|err| UpdaterManifestError::InvalidSemver {
        version: raw.to_string(),
        reason: err.to_string(),
    })
}

/// Returns `true` iff `candidate` is strictly newer than `current` under SemVer 2.0 precedence
/// (disregarding build metadata per SemVer 2.0.0 §10 via `semver::Version::cmp_precedence`).
pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool, UpdaterManifestError> {
    let cur = parse_semver(current)?;
    let cand = parse_semver(candidate)?;
    Ok(cand.cmp_precedence(&cur) == Ordering::Greater)
}

/// Parses and validates an ISO-8601 UTC `pub_date` (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`) via
/// `time::OffsetDateTime` (`Rfc3339`, matching `tauri-plugin-updater`), while enforcing
/// OneSay's canonical UTC wire policy (uppercase `T` separator, uppercase `Z` UTC suffix,
/// `<= 9` fractional nanosecond digits, no `:60` leap-second stand-in, and year `2020..=9999`).
pub fn parse_pub_date_utc(raw: &str) -> Result<OffsetDateTime, UpdaterManifestError> {
    let invalid = || UpdaterManifestError::InvalidPubDate {
        pub_date: raw.to_string(),
    };
    if !raw.is_ascii()
        || raw.len() > 30
        || raw.as_bytes().get(10) != Some(&b'T')
        || !raw.ends_with('Z')
        || raw.get(17..19) == Some("60")
    {
        return Err(invalid());
    }
    let parsed = OffsetDateTime::parse(raw, &Rfc3339).map_err(|_| invalid())?;
    if !(2020..=9999).contains(&parsed.year()) || parsed.offset() != UtcOffset::UTC {
        return Err(invalid());
    }
    Ok(parsed)
}

/// Validates an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`) with calendar bounds.
pub fn is_valid_iso8601_utc(raw: &str) -> bool {
    parse_pub_date_utc(raw).is_ok()
}

fn contains_secret_key_marker(text: &str, allow_signature_origin_comment: bool) -> bool {
    let lower = text.to_ascii_lowercase();
    let pem_begin = format!("{}{}", "-----be", "gin");
    if lower.contains(&pem_begin) {
        return true;
    }
    if lower.contains("encrypted secret key") {
        return true;
    }
    if lower.contains("untrusted comment:") && lower.contains("secret") {
        // Real `minisign -S` and `tauri signer sign` signatures legitimately put
        // `untrusted comment: signature from <tool> secret key` on line 1, whereas secret key
        // files use `untrusted comment: minisign [encrypted] secret key` without `signature from`.
        if allow_signature_origin_comment {
            let first_line = lower.lines().next().unwrap_or_default().trim();
            let rest = first_line
                .strip_prefix("untrusted comment:")
                .map(str::trim)
                .unwrap_or_default();
            if rest.starts_with("signature from ")
                && !lower.lines().skip(1).any(|line| line.contains("secret"))
            {
                return false;
            }
        }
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

/// Decodes a Base64-wrapped minisign text payload (signature or public key) using `base64`
/// `STANDARD` (RFC 4648 strict canonical padding and zero trailing bits), rejecting empty input,
/// control characters, PEM private keys, minisign secret keys, and restricted token-plan prefixes.
fn decode_minisign_base64_envelope(
    raw: &str,
    allow_signature_origin_comment: bool,
    map_err: impl Fn(String) -> UpdaterManifestError,
) -> Result<(String, String), UpdaterManifestError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(map_err("value must not be empty".to_string()));
    }
    if contains_forbidden_token_plan_key(trimmed) {
        return Err(UpdaterManifestError::TokenPlanKeyForbidden);
    }
    if trimmed
        .bytes()
        .any(|b| (b < 0x20 && b != b'\r' && b != b'\n') || b == 0x7f)
    {
        return Err(map_err(
            "value contains disallowed control characters".to_string(),
        ));
    }
    if contains_secret_key_marker(trimmed, allow_signature_origin_comment) {
        return Err(UpdaterManifestError::SecretMaterialInSignature);
    }

    let compact: String = trimmed
        .chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect();
    if compact.len() < 16 {
        return Err(map_err("encoded payload is too short".to_string()));
    }

    let outer_bytes = base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .map_err(|err| map_err(format!("outer payload is not valid base64: {err}")))?;
    let decoded = String::from_utf8(outer_bytes)
        .map_err(|_| map_err("decoded minisign envelope is not valid UTF-8".to_string()))?;
    if contains_forbidden_token_plan_key(&decoded) {
        return Err(UpdaterManifestError::TokenPlanKeyForbidden);
    }
    if contains_secret_key_marker(&decoded, allow_signature_origin_comment) {
        return Err(UpdaterManifestError::SecretMaterialInSignature);
    }
    Ok((compact, decoded))
}

/// Validates a Tauri v2 Base64-encoded minisign signature field via `base64` (`STANDARD`) and
/// `minisign_verify::Signature::decode`, enforcing OneSay's fail-closed comment hygiene, line
/// count, secret-key, and token-plan guards.
pub fn validate_minisign_signature(raw_signature: &str) -> Result<String, UpdaterManifestError> {
    parse_minisign_signature(raw_signature).map(|parsed| parsed.compact)
}

/// A structurally valid minisign signature field: its compact Base64 form and the text of its
/// trusted comment (covered by the global signature verified by `minisign-verify` / stock updater).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMinisignSignature {
    pub compact: String,
    pub trusted_comment: String,
}

impl ParsedMinisignSignature {
    /// The `version:` field of the trusted comment (tab-separated `key:value` pairs, the format
    /// Tauri CLI >= 2.12.0 writes, e.g. `timestamp:1700000000\tfile:app.tar.gz\tversion:1.2.3`),
    /// read the way the stock updater reads it (`tauri-plugin-updater` `signed_version`).
    pub fn signed_version(&self) -> Option<&str> {
        self.trusted_comment
            .split('\t')
            .find_map(|field| field.strip_prefix("version:"))
    }
}

fn parse_minisign_envelope(
    raw_signature: &str,
) -> Result<(ParsedMinisignSignature, Signature), UpdaterManifestError> {
    let invalid = |reason: String| UpdaterManifestError::InvalidMinisignSignature { reason };
    let (compact, decoded) = decode_minisign_base64_envelope(raw_signature, true, invalid)?;

    let envelope = decoded.trim_end_matches(['\r', '\n']);
    let lines: Vec<&str> = envelope.lines().collect();
    if lines.iter().any(|l| l.is_empty()) {
        return Err(invalid(
            "minisign signature must not contain embedded blank lines".to_string(),
        ));
    }
    if !(3..=4).contains(&lines.len()) {
        return Err(invalid(format!(
            "minisign signature must contain 3 (SLH-DSA) or 4 (Ed25519) non-empty lines, found {}",
            lines.len()
        )));
    }

    let signature = Signature::decode(envelope)
        .map_err(|err| invalid(format!("minisign signature decode failed: {err}")))?;

    // `minisign_verify::Signature::decode` ignores trailing lines after a 3-line SLH-DSA
    // signature; Ed25519 line 2 is always 74 bytes = exactly 100 canonical Base64 chars, so a
    // 4-line envelope whose line 2 is not 100 chars carries an unauthenticated trailing line.
    if lines.len() == 4 && lines[1].len() != 100 {
        return Err(invalid(
            "unexpected trailing line after 3-line minisign signature".to_string(),
        ));
    }

    let untrusted_comment = signature.untrusted_comment();
    if !untrusted_comment
        .strip_prefix("untrusted comment:")
        .is_some_and(|rest| !rest.trim().is_empty())
        || contains_disallowed_comment_control(untrusted_comment, false)
    {
        return Err(invalid(
            "line 1 must be a control-free 'untrusted comment:' header".to_string(),
        ));
    }

    let trusted_comment = signature.trusted_comment();
    if trusted_comment.trim().is_empty()
        || contains_disallowed_comment_control(trusted_comment, true)
    {
        return Err(invalid(
            "line 3 must be a control-free 'trusted comment:' header".to_string(),
        ));
    }

    Ok((
        ParsedMinisignSignature {
            compact,
            trusted_comment: trusted_comment.trim().to_string(),
        },
        signature,
    ))
}

/// Validates a minisign signature field (see `validate_minisign_signature`) and returns its parts.
pub fn parse_minisign_signature(
    raw_signature: &str,
) -> Result<ParsedMinisignSignature, UpdaterManifestError> {
    parse_minisign_envelope(raw_signature).map(|(parsed, _)| parsed)
}

/// Parses and validates a Tauri v2 Base64-encoded minisign public key (`plugins.updater.pubkey`)
/// via `base64` (`STANDARD`) and `minisign_verify::PublicKey::decode`, rejecting secret-key
/// material, forbidden token-plan prefixes, control characters, and trailing lines.
pub fn parse_minisign_public_key(raw_pubkey: &str) -> Result<PublicKey, UpdaterManifestError> {
    let invalid = |reason: String| UpdaterManifestError::InvalidMinisignPublicKey { reason };
    let (_, decoded) = decode_minisign_base64_envelope(raw_pubkey, false, invalid)?;

    let envelope = decoded.trim_end_matches(['\r', '\n']);
    let lines: Vec<&str> = envelope.lines().collect();
    if lines.len() != 2 || lines.iter().any(|l| l.is_empty()) {
        return Err(invalid(format!(
            "minisign public key must contain exactly 2 non-empty lines, found {}",
            lines.len()
        )));
    }

    let public_key = PublicKey::decode(envelope)
        .map_err(|err| invalid(format!("minisign public key decode failed: {err}")))?;
    let untrusted_comment = public_key.untrusted_comment().unwrap_or_default();
    if !untrusted_comment
        .strip_prefix("untrusted comment:")
        .is_some_and(|rest| !rest.trim().is_empty())
        || contains_disallowed_comment_control(untrusted_comment, false)
    {
        return Err(invalid(
            "line 1 must be a control-free 'untrusted comment:' header".to_string(),
        ));
    }
    Ok(public_key)
}

/// Computes the lowercase hexadecimal SHA-256 digest of an update artifact via `sha2` + `hex`.
pub fn compute_artifact_sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Verifies an update artifact's integrity and authenticity using upstream `minisign-verify`
/// (`PublicKey::decode`, `Signature::decode`, `PublicKey::verify`), `base64` (`STANDARD`), and
/// `sha2` (`Sha256`), mirroring `tauri-plugin-updater::verify_signature`:
/// 1. When `expected_sha256` is supplied, validates and checks the 64-hex SHA-256 digest first.
/// 2. Decodes and validates the Base64-encoded minisign public key and signature envelopes.
/// 3. Cryptographically verifies `artifact_bytes` and the trusted-comment global signature via
///    `minisign_verify::PublicKey::verify`.
/// 4. Only after cryptographic verification succeeds, enforces signed-version binding against
///    `announced_version` (when supplied) to block downgrade / mix-and-match attacks.
pub fn verify_minisign_artifact(
    artifact_bytes: &[u8],
    raw_signature: &str,
    raw_pubkey: &str,
    expected_sha256: Option<&str>,
    announced_version: Option<(UpdaterPlatformTarget, &str)>,
) -> Result<ParsedMinisignSignature, UpdaterManifestError> {
    if let Some(expected_hex) = expected_sha256 {
        let actual_digest = Sha256::digest(artifact_bytes);
        let actual_hex = hex::encode(actual_digest);
        let expected_trimmed = expected_hex.trim();
        let expected_bytes = hex::decode(expected_trimmed)
            .ok()
            .filter(|bytes| bytes.len() == 32)
            .ok_or_else(|| UpdaterManifestError::ArtifactSha256Mismatch {
                expected: expected_trimmed.to_string(),
                actual: actual_hex.clone(),
            })?;
        if actual_digest.as_slice() != expected_bytes.as_slice() {
            return Err(UpdaterManifestError::ArtifactSha256Mismatch {
                expected: expected_trimmed.to_ascii_lowercase(),
                actual: actual_hex,
            });
        }
    }

    let public_key = parse_minisign_public_key(raw_pubkey)?;
    let (parsed, signature) = parse_minisign_envelope(raw_signature)?;
    public_key
        .verify(artifact_bytes, &signature, true)
        .map_err(|err| UpdaterManifestError::MinisignVerificationFailed {
            reason: err.to_string(),
        })?;

    if let Some((target, announced_raw)) = announced_version {
        let announced = parse_semver(announced_raw)?;
        validate_signed_version(target, &parsed, &announced)?;
    }

    Ok(parsed)
}

/// Requires a platform signature to be signed for exactly the version the manifest announces, as
/// the stock updater does with `requireSignedVersion` (a missing signed version is refused too).
fn validate_signed_version(
    target: UpdaterPlatformTarget,
    signature: &ParsedMinisignSignature,
    announced: &SemVer,
) -> Result<(), UpdaterManifestError> {
    let signed = signature.signed_version();
    let matched = signed.is_some_and(|version| {
        let normalized = version.strip_prefix('v').unwrap_or(version);
        SemVer::parse(normalized).is_ok_and(|signed_ver| signed_ver == *announced)
    });
    if matched {
        Ok(())
    } else {
        Err(UpdaterManifestError::SignedVersionMismatch {
            target: target.as_str().to_string(),
            signed: signed.map(str::to_string),
            announced: announced.to_string(),
        })
    }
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
    if !is_safe_release_path_segment(trimmed) {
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
            reason: format!(
                "updater asset URL must use https://, got '{}'",
                parsed.scheme()
            ),
        });
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || has_raw_authority_userinfo(trimmed)
    {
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
        host == *suffix
            || host
                .strip_suffix(suffix.as_str())
                .is_some_and(|p| p.ends_with('.'))
    }) || policy.is_within_updater_release_origin(trimmed);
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
        version: bundle_version(&semver),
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
    parse_pub_date_utc(pub_date)?;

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
        let parsed_signature = parse_minisign_signature(&entry.signature)?;
        validate_signed_version(target, &parsed_signature, &semver)?;
        let signature = parsed_signature.compact;
        let url = validate_updater_asset_url(&entry.url, target, policy)?;
        validated_platforms.insert(key.to_string(), UpdaterPlatformEntry { signature, url });
    }

    Ok(ValidatedUpdaterManifest {
        version: manifest.version.clone(),
        bundle_version: bundle_version(&semver),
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
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// A structurally valid signature whose trusted comment records version 0.2.0, the bundle
    /// version of `sample_four_os_input` (the format Tauri CLI >= 2.12.0 writes).
    fn synthetic_minisign_signature(label: &str) -> String {
        synthetic_minisign_signature_with_comment(
            label,
            &format!("timestamp:1797163200\tfile:{label}\tversion:0.2.0"),
        )
    }

    fn synthetic_minisign_signature_with_comment(label: &str, trusted_comment: &str) -> String {
        let mut sig_payload = Vec::with_capacity(74);
        sig_payload.extend_from_slice(b"ED");
        sig_payload.extend_from_slice(&[0x11u8; 8]);
        sig_payload.extend_from_slice(&[0x22u8; 64]);
        let global_sig = [0x33u8; 64];
        let envelope = format!(
            "untrusted comment: signature for {label}\n{}\ntrusted comment: {trusted_comment}\n{}\n",
            encode_base64_for_test(&sig_payload),
            encode_base64_for_test(&global_sig)
        );
        encode_base64_for_test(envelope.as_bytes())
    }

    #[test]
    fn every_platform_signature_must_be_signed_for_the_announced_version() {
        let policy = EndpointGuardPolicy::from_allowed_suffixes(["region-a.example.com"]).unwrap();
        let base = "https://releases.region-a.example.com/desktop/v0.2.0";
        let parsed = parse_minisign_signature(&synthetic_minisign_signature("win-x64")).unwrap();
        assert_eq!(parsed.signed_version(), Some("0.2.0"));
        assert_eq!(
            parsed.trusted_comment,
            "timestamp:1797163200\tfile:win-x64\tversion:0.2.0"
        );

        // A signature made for another version (a tampered or mixed release), a signature that
        // names no version (Tauri CLI before 2.12.0), or a look-alike field is refused, on build
        // and on validation alike.
        for (comment, signed) in [
            (
                "timestamp:1797163200\tfile:linux-x64\tversion:0.1.9",
                Some("0.1.9"),
            ),
            (
                "timestamp:1797163200\tfile:linux-x64\tversion:0.2.0-preview.1",
                Some("0.2.0-preview.1"),
            ),
            ("timestamp:1797163200\tfile:linux-x64", None),
            (
                "timestamp:1797163200\tfile:linux-x64\tappversion:0.2.0",
                None,
            ),
            ("timestamp:1797163200 version:0.2.0", None),
        ] {
            let mut input = sample_four_os_input(base);
            input.artifacts[3].minisign_signature =
                synthetic_minisign_signature_with_comment("linux-x64", comment);
            let expected = UpdaterManifestError::SignedVersionMismatch {
                target: "linux-x86_64".to_string(),
                signed: signed.map(str::to_string),
                announced: "0.2.0".to_string(),
            };
            assert_eq!(
                build_deterministic_latest_manifest(&input, &policy),
                Err(expected.clone()),
                "{comment:?}"
            );

            let mut manifest =
                build_deterministic_latest_manifest(&sample_four_os_input(base), &policy).unwrap();
            manifest
                .platforms
                .get_mut("linux-x86_64")
                .unwrap()
                .signature = synthetic_minisign_signature_with_comment("linux-x64", comment);
            assert_eq!(
                validate_latest_manifest(&manifest, &policy),
                Err(expected),
                "{comment:?}"
            );
        }

        // A manifest announcing a higher version than its (valid) signatures is refused too.
        let mut inflated =
            build_deterministic_latest_manifest(&sample_four_os_input(base), &policy).unwrap();
        inflated.version = "9.9.9".to_string();
        assert!(matches!(
            validate_latest_manifest(&inflated, &policy),
            Err(UpdaterManifestError::SignedVersionMismatch {
                signed: Some(ref v),
                ref announced,
                ..
            }) if v == "0.2.0" && announced == "9.9.9"
        ));

        // The stock updater accepts a `v` prefix on the signed version; so does this check.
        let mut v_prefixed = sample_four_os_input(base);
        v_prefixed.artifacts[0].minisign_signature = synthetic_minisign_signature_with_comment(
            "win-x64",
            "timestamp:1797163200\tfile:win-x64\tversion:v0.2.0",
        );
        assert!(build_deterministic_latest_manifest(&v_prefixed, &policy).is_ok());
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
        let manifest_a = build_deterministic_latest_manifest(&input_a, &region_a_policy)
            .expect("region A build");
        assert_eq!(manifest_a.version, "0.2.0");
        let keys: Vec<&str> = manifest_a.platforms.keys().map(String::as_str).collect();
        assert_eq!(keys, REQUIRED_UPDATER_TARGETS);

        let json_1 = serialize_latest_manifest_json(&manifest_a).unwrap();
        let json_2 = serialize_latest_manifest_json(
            &build_deterministic_latest_manifest(&input_a, &region_a_policy).unwrap(),
        )
        .unwrap();
        assert_eq!(
            json_1, json_2,
            "manifest JSON serialization must be byte-deterministic"
        );
        assert!(json_1.ends_with('\n'));

        let validated = validate_latest_manifest_json(&json_1, &region_a_policy).unwrap();
        assert_eq!(validated.platform_count, 4);
        assert_eq!(validated.bundle_version, "0.2.0");

        // A release channel outside the allowlisted suffixes works only when the catalog declares
        // it in `updater_release_origins`; the guard holds no hard-coded release host.
        let region_b_suffix_only =
            EndpointGuardPolicy::from_allowed_suffixes(["region-b.example.cn"]).unwrap();
        let gh_input = sample_four_os_input(
            "https://github.com/OneSay-AI/onesay-desktop/releases/download/v0.2.0-preview.1",
        );
        assert!(matches!(
            build_deterministic_latest_manifest(&gh_input, &region_b_suffix_only),
            Err(UpdaterManifestError::EndpointRejected(
                EndpointGuardError::HostNotAllowlisted { .. }
            ))
        ));
        let region_b_policy = region_b_suffix_only
            .with_updater_release_origins(["https://github.com/OneSay-AI/onesay-desktop/releases"])
            .unwrap();
        let gh_manifest = build_deterministic_latest_manifest(&gh_input, &region_b_policy)
            .expect("release-origin build");
        assert!(validate_latest_manifest(&gh_manifest, &region_b_policy).is_ok());

        // Artifacts of another repository on the same host stay outside the configured origin.
        let other_repo = sample_four_os_input(
            "https://github.com/OneSay-AI/onesay-desktop-mirror/releases/download/v0.2.0-preview.1",
        );
        assert!(matches!(
            build_deterministic_latest_manifest(&other_repo, &region_b_policy),
            Err(UpdaterManifestError::EndpointRejected(
                EndpointGuardError::HostNotAllowlisted { .. }
            ))
        ));
    }

    #[test]
    fn rejects_non_https_unallowlisted_and_legacy_urls_even_with_dev_loopback() {
        let dev_policy = EndpointGuardPolicy::from_allowed_suffixes(["region-a.example.com"])
            .unwrap()
            .with_dev_loopback(true);

        let http_input =
            sample_four_os_input("http://releases.region-a.example.com/desktop/v0.2.0");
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
            assert!(
                parse_semver(bad_ver).is_err(),
                "must reject invalid semver: {bad_ver}"
            );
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
        let short_sig =
            encode_base64_for_test(b"untrusted comment: short\nAAAA\ntrusted comment: ok\nAAAA\n");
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

    #[test]
    fn enforces_semver_precedence_canonical_utc_and_minisign_envelope_boundaries() {
        // SemVer 2.0.0 §10: build metadata never determines precedence.
        assert!(!is_newer_version("1.0.0+build.1", "1.0.0+build.2").unwrap());
        assert!(!is_newer_version("1.0.0", "1.0.0+build.1").unwrap());
        // Arbitrarily large numeric prerelease identifiers compare numerically (not ASCII).
        assert!(is_newer_version(
            "1.0.0-999999999999999999999",
            "1.0.0-1000000000000000000000"
        )
        .unwrap());
        assert!(is_newer_version("1.0.0-preview.2", "1.0.0-preview.10").unwrap());
        for bad_ver in [
            " 0.1.0",
            "0.1.0 ",
            "V0.1.0",
            "0.1.0+",
            "0.1.0+a..b",
            "0.1.0.999",
        ] {
            assert!(
                parse_semver(bad_ver).is_err(),
                "must reject invalid semver: {bad_ver:?}"
            );
        }

        // Canonical ISO-8601 UTC bounds on top of `time::OffsetDateTime` (`Rfc3339`).
        let parsed_dt = parse_pub_date_utc("2024-02-29T23:59:59.123456789Z").unwrap();
        assert_eq!(parsed_dt.year(), 2024);
        assert_eq!(parsed_dt.offset(), UtcOffset::UTC);
        for bad_date in [
            "2019-12-31T23:59:59Z",
            "2026-02-29T00:00:00Z",
            "2026-12-13t12:00:00Z",
            "2026-12-13T12:00:00z",
            "2026-12-13T12:00:00+00:00",
            "2026-12-13T12:00:00+08:00",
            "2026-12-13T12:00:00.Z",
            "2026-12-13T12:00:00.1234567890Z",
            "2026-12-31T23:59:60Z",
            "2026-12-13T24:00:00Z",
            " 2026-12-13T12:00:00Z",
            "2026-12-13T12:00:00Z ",
        ] {
            assert!(
                !is_valid_iso8601_utc(bad_date),
                "must reject non-canonical or invalid pub_date: {bad_date:?}"
            );
        }

        // Double-'v' and build-metadata tampering on signed_version must be refused.
        let policy = EndpointGuardPolicy::from_allowed_suffixes(["region-a.example.com"]).unwrap();
        let base = "https://releases.region-a.example.com/desktop/v0.2.0";
        for bad_comment in [
            "timestamp:1797163200\tfile:win-x64\tversion:vv0.2.0",
            "timestamp:1797163200\tfile:win-x64\tversion:0.2.0+tampered",
        ] {
            let mut input = sample_four_os_input(base);
            input.artifacts[0].minisign_signature =
                synthetic_minisign_signature_with_comment("win-x64", bad_comment);
            assert!(matches!(
                build_deterministic_latest_manifest(&input, &policy),
                Err(UpdaterManifestError::SignedVersionMismatch { .. })
            ));
        }

        // Strict Base64 (non-zero trailing bits / missing padding) and envelope line hygiene.
        let valid_b64 = synthetic_minisign_signature("win-x64");
        let unpadded = valid_b64.trim_end_matches('=');
        if unpadded.len() != valid_b64.len() {
            assert!(validate_minisign_signature(unpadded).is_err());
        }
        // Non-zero trailing bits before `==` ("AB==" has low 4 bits of 'B' = 1 != 0).
        assert!(validate_minisign_signature("AAAAAAAAAAAAAAAAAB==").is_err());

        let mut wrong_alg = Vec::with_capacity(74);
        wrong_alg.extend_from_slice(b"XX");
        wrong_alg.extend_from_slice(&[0x11u8; 72]);
        let sig_b64 = encode_base64_for_test(&{
            let mut v = Vec::with_capacity(74);
            v.extend_from_slice(b"ED");
            v.extend_from_slice(&[0x11u8; 72]);
            v
        });
        let global_b64 = encode_base64_for_test(&[0x33u8; 64]);
        for bad_env in [
            // Unsupported algorithm tag
            format!(
                "untrusted comment: ok\n{}\ntrusted comment: ts:1\n{global_b64}\n",
                encode_base64_for_test(&wrong_alg)
            ),
            // Missing line 4 on Ed25519
            format!("untrusted comment: ok\n{sig_b64}\ntrusted comment: ts:1\n"),
            // Extra 5th trailing line
            format!(
                "untrusted comment: ok\n{sig_b64}\ntrusted comment: ts:1\n{global_b64}\nextra\n"
            ),
            // Embedded blank line
            format!("untrusted comment: ok\n\n{sig_b64}\ntrusted comment: ts:1\n{global_b64}\n"),
            // Bare CR inside comment line
            format!(
                "untrusted comment: bad\rline\n{sig_b64}\ntrusted comment: ts:1\n{global_b64}\n"
            ),
            // Missing space after `trusted comment:` (rejected by minisign-verify)
            format!("untrusted comment: ok\n{sig_b64}\ntrusted comment:ts:1\n{global_b64}\n"),
        ] {
            let encoded = encode_base64_for_test(bad_env.as_bytes());
            assert!(
                matches!(
                    validate_minisign_signature(&encoded),
                    Err(UpdaterManifestError::InvalidMinisignSignature { .. })
                ),
                "malformed minisign envelope must fail closed: {bad_env:?}"
            );
        }
    }

    #[test]
    fn verifies_real_minisign_cryptographic_vectors_sha256_and_signed_version() {
        // Upstream minisign test vectors from `tauri-plugin-updater` 2.14.1 (`offline_tests`) and
        // `minisign-verify` 0.3.2 (payload `b"test"`).
        const VERSIONED_PUBLIC_KEY: &str = "untrusted comment: minisign public key: A49EF4746FA6E6D7\nRWTX5qZvdPSepDGWg2bz8n6ArQnBMwgQK1geVosorcbLzcunD+KJ+cYe";
        const VERSIONED_SIGNATURE: &str = "untrusted comment: signature from tauri secret key\nRUTX5qZvdPSepPF2zsjvP/L/TQtBLRnWRvaq+4omK1UEugtQp/USrGiI1v762sDy3id3aor7bRC9ETyeot6lMHHrWoZ5hjUM1Qc=\ntrusted comment: timestamp:1791649051\tfile:payload\tversion:2.0.0\nDDq2CLOEl5cQmC2eJRHlnZPVViOZsu1CjpPKQoei4A/XBfkDqGO0B+QMrcrHgEQ5qV3mne75tdFWhJpqUXh9AA==";
        const UNVERSIONED_PUBLIC_KEY: &str = "untrusted comment: minisign public key E7620F1842B4E81F\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
        const UNVERSIONED_SIGNATURE: &str = "untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1633700835\tfile:test\tprehashed\nwLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ==";
        const PAYLOAD: &[u8] = b"test";

        let pk_v = encode_base64_for_test(VERSIONED_PUBLIC_KEY.as_bytes());
        let sig_v = encode_base64_for_test(VERSIONED_SIGNATURE.as_bytes());
        let pk_u = encode_base64_for_test(UNVERSIONED_PUBLIC_KEY.as_bytes());
        let sig_u = encode_base64_for_test(UNVERSIONED_SIGNATURE.as_bytes());
        let expected_sha = compute_artifact_sha256_hex(PAYLOAD);

        // 1. Valid payload + valid SHA-256 + matching signed version verifies end-to-end.
        let verified = verify_minisign_artifact(
            PAYLOAD,
            &sig_v,
            &pk_v,
            Some(&expected_sha),
            Some((UpdaterPlatformTarget::WindowsX86_64, "2.0.0")),
        )
        .expect("real minisign vector with matching SHA-256 and version must verify");
        assert_eq!(verified.signed_version(), Some("2.0.0"));

        // 2. Wrong or malformed SHA-256 fails closed before installation.
        assert!(matches!(
            verify_minisign_artifact(
                PAYLOAD,
                &sig_v,
                &pk_v,
                Some("0000000000000000000000000000000000000000000000000000000000000000"),
                Some((UpdaterPlatformTarget::WindowsX86_64, "2.0.0")),
            ),
            Err(UpdaterManifestError::ArtifactSha256Mismatch { .. })
        ));
        assert!(matches!(
            verify_minisign_artifact(PAYLOAD, &sig_v, &pk_v, Some("not-hex"), None),
            Err(UpdaterManifestError::ArtifactSha256Mismatch { .. })
        ));

        // 3. Tampered payload fails Ed25519 cryptographic verification.
        assert!(matches!(
            verify_minisign_artifact(
                b"Test",
                &sig_v,
                &pk_v,
                None,
                Some((UpdaterPlatformTarget::WindowsX86_64, "2.0.0")),
            ),
            Err(UpdaterManifestError::MinisignVerificationFailed { .. })
        ));

        // 4. Tampered trusted comment (forged version) fails global Ed25519 verification.
        let tampered_comment_sig = encode_base64_for_test(
            VERSIONED_SIGNATURE
                .replace("version:2.0.0", "version:9.9.9")
                .as_bytes(),
        );
        assert!(matches!(
            verify_minisign_artifact(
                PAYLOAD,
                &tampered_comment_sig,
                &pk_v,
                None,
                Some((UpdaterPlatformTarget::WindowsX86_64, "9.9.9")),
            ),
            Err(UpdaterManifestError::MinisignVerificationFailed { .. })
        ));

        // 5. Wrong public key (key ID mismatch) fails cryptographic verification.
        assert!(matches!(
            verify_minisign_artifact(PAYLOAD, &sig_v, &pk_u, None, None),
            Err(UpdaterManifestError::MinisignVerificationFailed { .. })
        ));

        // 6. Downgrade / mix-and-match: valid crypto sig for 2.0.0 refused when manifest claims 9.9.9.
        assert_eq!(
            verify_minisign_artifact(
                PAYLOAD,
                &sig_v,
                &pk_v,
                Some(&expected_sha),
                Some((UpdaterPlatformTarget::LinuxX86_64, "9.9.9")),
            ),
            Err(UpdaterManifestError::SignedVersionMismatch {
                target: "linux-x86_64".to_string(),
                signed: Some("2.0.0".to_string()),
                announced: "9.9.9".to_string(),
            })
        );

        // 7. Valid unversioned signature passes raw crypto check but is refused when version binding is required.
        assert!(
            verify_minisign_artifact(PAYLOAD, &sig_u, &pk_u, Some(&expected_sha), None).is_ok()
        );
        assert_eq!(
            verify_minisign_artifact(
                PAYLOAD,
                &sig_u,
                &pk_u,
                Some(&expected_sha),
                Some((UpdaterPlatformTarget::DarwinAarch64, "2.0.0")),
            ),
            Err(UpdaterManifestError::SignedVersionMismatch {
                target: "darwin-aarch64".to_string(),
                signed: None,
                announced: "2.0.0".to_string(),
            })
        );

        // 8. Secret key (encrypted or unencrypted) / signature-origin header in pubkey / PEM / trailing line fails closed.
        let secret_pk = encode_base64_for_test(
            b"untrusted comment: minisign encrypted secret key\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n",
        );
        assert_eq!(
            parse_minisign_public_key(&secret_pk),
            Err(UpdaterManifestError::SecretMaterialInSignature)
        );
        let unencrypted_secret = encode_base64_for_test(
            b"untrusted comment: minisign secret key\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n",
        );
        assert_eq!(
            validate_minisign_signature(&unencrypted_secret),
            Err(UpdaterManifestError::SecretMaterialInSignature)
        );
        assert_eq!(
            parse_minisign_public_key(&unencrypted_secret),
            Err(UpdaterManifestError::SecretMaterialInSignature)
        );
        let sig_origin_in_pubkey = encode_base64_for_test(
            b"untrusted comment: signature from minisign secret key\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n",
        );
        assert_eq!(
            parse_minisign_public_key(&sig_origin_in_pubkey),
            Err(UpdaterManifestError::SecretMaterialInSignature)
        );
        let trailing_line_pk =
            encode_base64_for_test(format!("{VERSIONED_PUBLIC_KEY}\nextra\n").as_bytes());
        assert!(matches!(
            parse_minisign_public_key(&trailing_line_pk),
            Err(UpdaterManifestError::InvalidMinisignPublicKey { .. })
        ));
    }
}
