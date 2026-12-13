use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use thiserror::Error;
use url::{Host, Url};

/// Fail-closed default allowed domain suffixes: zero implicit hardcoded platform apex domains.
/// Production and regional deployments MUST supply explicit suffixes via the multi-region catalog
/// or `ONESAY_DESKTOP_ALLOWED_DOMAIN_SUFFIXES`.
pub const DEFAULT_ALLOWED_DOMAIN_SUFFIXES: &[&str] = &[];

/// Environment variable supplying comma- or whitespace-separated allowed DNS domain suffixes
/// for multi-region desktop deployments (e.g., `onesay.com,onesay.cloud`).
pub const ALLOWED_DOMAIN_SUFFIXES_ENV: &str = "ONESAY_DESKTOP_ALLOWED_DOMAIN_SUFFIXES";

/// Explicit development-only opt-in environment variable (`1` or `true`) permitting loopback
/// `http://127.0.0.1` / `http://localhost` (and `ws://` for local LiveKit) endpoints.
/// Defaults to `false` (strict fail-closed production mode).
pub const ALLOW_DEV_LOOPBACK_ENV: &str = "ONESAY_DESKTOP_ALLOW_DEV_LOOPBACK";

// Structured legacy brand/TLD pair blocked unconditionally even if injected via configuration.
const LEGACY_FORBIDDEN_BRAND_LABEL: &str = "onesay";
const LEGACY_FORBIDDEN_TLD_LABEL: &str = "io";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointKind {
    Workspace,
    ControlApi,
    SlowPlane,
    LiveKitSignal,
    UpdaterManifest,
    OfflineEngineCatalog,
}

impl EndpointKind {
    pub fn required_scheme(self) -> &'static str {
        match self {
            EndpointKind::LiveKitSignal => "wss",
            EndpointKind::Workspace
            | EndpointKind::ControlApi
            | EndpointKind::SlowPlane
            | EndpointKind::UpdaterManifest
            | EndpointKind::OfflineEngineCatalog => "https",
        }
    }

    pub fn allows_dev_loopback(self) -> bool {
        !matches!(self, EndpointKind::UpdaterManifest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionEndpointProfile {
    pub region_id: String,
    pub display_name: String,
    pub workspace_url: String,
    pub control_api_url: String,
    pub slow_plane_url: String,
    pub livekit_ws_url: String,
    pub updater_manifest_url: String,
    pub offline_pack_catalog_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedEndpoint {
    pub kind: EndpointKind,
    pub host: String,
    pub normalized_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedRegionProfile {
    pub region_id: String,
    pub display_name: String,
    pub workspace: ValidatedEndpoint,
    pub control_api: ValidatedEndpoint,
    pub slow_plane: ValidatedEndpoint,
    pub livekit_signal: ValidatedEndpoint,
    pub updater_manifest: ValidatedEndpoint,
    pub offline_pack_catalog: ValidatedEndpoint,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EndpointGuardError {
    #[error("invalid endpoint URL '{raw}': {reason}")]
    InvalidUrl { raw: String, reason: String },
    #[error("invalid allowed domain suffix '{suffix}': {reason}")]
    InvalidAllowedSuffix { suffix: String, reason: String },
    #[error("allowed domain suffix allowlist must contain at least one explicit suffix")]
    EmptyAllowedSuffixes,
    #[error("invalid endpoint guard environment variable '{var}': {reason}")]
    InvalidEnvConfig { var: &'static str, reason: String },
    #[error("endpoint kind {kind:?} requires scheme '{expected}', got '{actual}'")]
    InsecureScheme {
        kind: EndpointKind,
        expected: &'static str,
        actual: String,
    },
    #[error("endpoint port {port} is forbidden by endpoint policy")]
    DisallowedPort { port: u16 },
    #[error("endpoint URL must not embed credentials (userinfo)")]
    EmbeddedCredentialsForbidden,
    #[error("endpoint must use a DNS domain name, not an IP literal or missing host")]
    NonDomainHostForbidden,
    #[error("loopback or local host '{host}' is forbidden by production endpoint policy")]
    LocalHostForbidden { host: String },
    #[error("legacy domain '{host}' is permanently forbidden by isolation policy")]
    LegacyDomainForbidden { host: String },
    #[error("restricted personal token-plan keys are strictly forbidden")]
    TokenPlanKeyForbidden,
    #[error("host '{host}' is not within any configured allowed domain suffix")]
    HostNotAllowlisted { host: String },
    #[error("region_id must not be empty")]
    EmptyRegionId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointGuardPolicy {
    allowed_suffixes: Vec<String>,
    #[serde(default)]
    allow_dev_loopback: bool,
}

impl Default for EndpointGuardPolicy {
    /// Fail-closed default policy with zero implicit domain suffixes and dev loopback disabled.
    fn default() -> Self {
        Self {
            allowed_suffixes: Vec::new(),
            allow_dev_loopback: false,
        }
    }
}

impl EndpointGuardPolicy {
    /// Creates an empty, fail-closed policy requiring explicit suffix configuration before any
    /// endpoint is accepted.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a strictly parameterized multi-region endpoint guard policy from explicit domain
    /// suffixes (zero implicit default apex domain). Fails closed when the allowlist is empty
    /// or contains malformed, local, token-plan, or legacy `.io` entries.
    pub fn from_allowed_suffixes<I, S>(suffixes: I) -> Result<Self, EndpointGuardError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut allowed_suffixes = Vec::new();
        for raw_suffix in suffixes {
            let normalized = normalize_and_validate_suffix(&raw_suffix.into())?;
            if !allowed_suffixes.contains(&normalized) {
                allowed_suffixes.push(normalized);
            }
        }
        if allowed_suffixes.is_empty() {
            return Err(EndpointGuardError::EmptyAllowedSuffixes);
        }
        Ok(Self {
            allowed_suffixes,
            allow_dev_loopback: false,
        })
    }

    /// Backwards-compatible alias for `from_allowed_suffixes` with zero implicit hardcoded default.
    /// Legacy `.io` domains are unconditionally rejected even if supplied here.
    pub fn with_additional_suffixes<I, S>(extra_suffixes: I) -> Result<Self, EndpointGuardError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::from_allowed_suffixes(extra_suffixes)
    }

    /// Builds a parameterized policy from `ONESAY_DESKTOP_ALLOWED_DOMAIN_SUFFIXES` and optional
    /// development opt-in `ONESAY_DESKTOP_ALLOW_DEV_LOOPBACK`.
    pub fn from_env() -> Result<Self, EndpointGuardError> {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Deterministic environment loader accepting a custom lookup closure for isolated testing.
    pub fn from_env_with<F>(get_var: F) -> Result<Self, EndpointGuardError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_suffixes = get_var(ALLOWED_DOMAIN_SUFFIXES_ENV).unwrap_or_default();
        let parsed_suffixes = parse_suffix_list(&raw_suffixes);
        let mut policy = Self::from_allowed_suffixes(parsed_suffixes)?;

        if let Some(raw_dev) = get_var(ALLOW_DEV_LOOPBACK_ENV) {
            let allow_dev = parse_strict_bool_flag(ALLOW_DEV_LOOPBACK_ENV, &raw_dev)?;
            policy.allow_dev_loopback = allow_dev;
        }
        Ok(policy)
    }

    /// Extends an existing policy with additional validated suffixes (e.g., from env overrides).
    pub fn merged_with_suffixes<I, S>(&self, extra_suffixes: I) -> Result<Self, EndpointGuardError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut combined = self.allowed_suffixes.clone();
        for raw_suffix in extra_suffixes {
            let normalized = normalize_and_validate_suffix(&raw_suffix.into())?;
            if !combined.contains(&normalized) {
                combined.push(normalized);
            }
        }
        if combined.is_empty() {
            return Err(EndpointGuardError::EmptyAllowedSuffixes);
        }
        Ok(Self {
            allowed_suffixes: combined,
            allow_dev_loopback: self.allow_dev_loopback,
        })
    }

    /// Explicitly toggles development-only loopback allowance (`http://127.0.0.1` / `localhost`
    /// and `ws://` for local LiveKit). Never enabled by default and never relaxes `UpdaterManifest`.
    pub fn with_dev_loopback(mut self, allow: bool) -> Self {
        self.allow_dev_loopback = allow;
        self
    }

    pub fn allow_dev_loopback(&self) -> bool {
        self.allow_dev_loopback
    }

    pub fn allowed_suffixes(&self) -> &[String] {
        &self.allowed_suffixes
    }

    /// Validate a single startup or runtime URL against scheme, port, credentials, IP/loopback,
    /// legacy-domain isolation, and explicitly configured multi-region domain allowlist rules.
    pub fn validate_url(
        &self,
        kind: EndpointKind,
        raw_url: &str,
    ) -> Result<ValidatedEndpoint, EndpointGuardError> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err(EndpointGuardError::InvalidUrl {
                raw: trimmed.to_string(),
                reason: "URL must not be empty".to_string(),
            });
        }
        if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) || trimmed.contains('\\') {
            return Err(EndpointGuardError::InvalidUrl {
                raw: trimmed.to_string(),
                reason: "URL must not contain control characters or backslashes".to_string(),
            });
        }
        if contains_forbidden_token_plan_key(trimmed) {
            return Err(EndpointGuardError::TokenPlanKeyForbidden);
        }
        if has_raw_authority_userinfo(trimmed) {
            return Err(EndpointGuardError::EmbeddedCredentialsForbidden);
        }

        let parsed = Url::parse(trimmed).map_err(|err| EndpointGuardError::InvalidUrl {
            raw: trimmed.to_string(),
            reason: err.to_string(),
        })?;

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(EndpointGuardError::EmbeddedCredentialsForbidden);
        }

        if let Some(dev_ep) = self.try_validate_dev_loopback(kind, &parsed)? {
            return Ok(dev_ep);
        }

        let expected_scheme = kind.required_scheme();
        if parsed.scheme() != expected_scheme {
            return Err(EndpointGuardError::InsecureScheme {
                kind,
                expected: expected_scheme,
                actual: parsed.scheme().to_string(),
            });
        }

        let raw_domain = match parsed.host() {
            Some(Host::Domain(domain)) => domain,
            _ => return Err(EndpointGuardError::NonDomainHostForbidden),
        };

        let raw_candidate = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !raw_domain.starts_with('.')
            && !raw_domain.ends_with("..")
            && is_local_or_loopback_host(&raw_candidate)
        {
            return Err(EndpointGuardError::LocalHostForbidden {
                host: raw_candidate,
            });
        }

        let host = normalize_fqdn_host(raw_domain).ok_or_else(|| EndpointGuardError::InvalidUrl {
            raw: trimmed.to_string(),
            reason: format!("malformed DNS host '{raw_domain}'"),
        })?;

        if is_forbidden_legacy_domain(&host) {
            return Err(EndpointGuardError::LegacyDomainForbidden { host });
        }

        if let Some(port) = parsed.port() {
            return Err(EndpointGuardError::DisallowedPort { port });
        }

        if kind == EndpointKind::UpdaterManifest {
            if parsed.query().is_some()
                || parsed.fragment().is_some()
                || trimmed.contains("..")
                || trimmed.to_ascii_lowercase().contains("%2e%2e")
            {
                return Err(EndpointGuardError::InvalidUrl {
                    raw: trimmed.to_string(),
                    reason: "updater manifest URL must not contain query, fragment, or path traversal"
                        .to_string(),
                });
            }
        }

        let permitted = self
            .allowed_suffixes
            .iter()
            .any(|suffix| matches_domain_suffix(&host, suffix))
            || (!self.allowed_suffixes.is_empty()
                && is_official_github_releases_updater_url(kind, trimmed, &host, &parsed));
        if !permitted {
            return Err(EndpointGuardError::HostNotAllowlisted { host });
        }

        Ok(ValidatedEndpoint {
            kind,
            host,
            normalized_url: parsed.as_str().to_string(),
        })
    }

    fn try_validate_dev_loopback(
        &self,
        kind: EndpointKind,
        parsed: &Url,
    ) -> Result<Option<ValidatedEndpoint>, EndpointGuardError> {
        if !self.allow_dev_loopback || !kind.allows_dev_loopback() {
            return Ok(None);
        }

        let loopback_host = match parsed.host() {
            Some(Host::Ipv4(ip)) if ip == Ipv4Addr::LOCALHOST => ip.to_string(),
            Some(Host::Domain(domain)) => {
                let trimmed_domain = domain.trim();
                let candidate = trimmed_domain.strip_suffix('.').unwrap_or(trimmed_domain);
                if candidate.eq_ignore_ascii_case("localhost") {
                    "localhost".to_string()
                } else {
                    return Ok(None);
                }
            }
            _ => return Ok(None),
        };

        let scheme = parsed.scheme();
        let scheme_ok = match kind {
            EndpointKind::LiveKitSignal => matches!(scheme, "ws" | "wss"),
            EndpointKind::Workspace
            | EndpointKind::ControlApi
            | EndpointKind::SlowPlane
            | EndpointKind::OfflineEngineCatalog => matches!(scheme, "http" | "https"),
            EndpointKind::UpdaterManifest => false,
        };
        if !scheme_ok {
            return Err(EndpointGuardError::InsecureScheme {
                kind,
                expected: kind.required_scheme(),
                actual: scheme.to_string(),
            });
        }

        if let Some(port) = parsed.port() {
            if port == 0 || (port < 1024 && port != 80 && port != 443) {
                return Err(EndpointGuardError::DisallowedPort { port });
            }
        }

        Ok(Some(ValidatedEndpoint {
            kind,
            host: loopback_host,
            normalized_url: parsed.as_str().to_string(),
        }))
    }

    /// Validate all endpoints belonging to a regional profile before desktop startup completes.
    pub fn validate_region_profile(
        &self,
        profile: &RegionEndpointProfile,
    ) -> Result<ValidatedRegionProfile, EndpointGuardError> {
        if profile.region_id.trim().is_empty() {
            return Err(EndpointGuardError::EmptyRegionId);
        }
        if contains_forbidden_token_plan_key(&profile.region_id)
            || contains_forbidden_token_plan_key(&profile.display_name)
        {
            return Err(EndpointGuardError::TokenPlanKeyForbidden);
        }

        Ok(ValidatedRegionProfile {
            region_id: profile.region_id.trim().to_string(),
            display_name: profile.display_name.trim().to_string(),
            workspace: self.validate_url(EndpointKind::Workspace, &profile.workspace_url)?,
            control_api: self.validate_url(EndpointKind::ControlApi, &profile.control_api_url)?,
            slow_plane: self.validate_url(EndpointKind::SlowPlane, &profile.slow_plane_url)?,
            livekit_signal: self.validate_url(EndpointKind::LiveKitSignal, &profile.livekit_ws_url)?,
            updater_manifest: self
                .validate_url(EndpointKind::UpdaterManifest, &profile.updater_manifest_url)?,
            offline_pack_catalog: self.validate_url(
                EndpointKind::OfflineEngineCatalog,
                &profile.offline_pack_catalog_url,
            )?,
        })
    }
}

/// Parses a comma- or whitespace-separated domain suffix string from environment configuration.
pub fn parse_suffix_list(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c.is_ascii_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn parse_strict_bool_flag(var: &'static str, raw: &str) -> Result<bool, EndpointGuardError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        other => Err(EndpointGuardError::InvalidEnvConfig {
            var,
            reason: format!("expected 'true', 'false', '1', or '0', got '{other}'"),
        }),
    }
}

pub(crate) fn has_raw_authority_userinfo(trimmed_url: &str) -> bool {
    if let Some((_, rest)) = trimmed_url.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        return authority.contains('@');
    }
    false
}

/// Normalizes a DNS host allowing at most one optional trailing FQDN dot.
/// Rejects double trailing dots (e.g., `agent.example.invalid..`), leading dots, invalid labels,
/// and non-RFC numeric TLDs.
pub fn normalize_fqdn_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return None;
    }
    let without_optional_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_optional_dot.ends_with('.') {
        return None;
    }
    let lower = without_optional_dot.to_ascii_lowercase();
    if !is_valid_dns_domain(&lower) {
        return None;
    }
    Some(lower)
}

pub fn is_forbidden_legacy_domain(host: &str) -> bool {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = normalized.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return false;
    }
    let brand_label = labels[labels.len() - 2];
    let tld_label = labels[labels.len() - 1];
    brand_label == LEGACY_FORBIDDEN_BRAND_LABEL && tld_label == LEGACY_FORBIDDEN_TLD_LABEL
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> String {
    if !input.as_bytes().contains(&b'%') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                decode_hex_nibble(bytes[i + 1]),
                decode_hex_nibble(bytes[i + 2]),
            ) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Rejects restricted personal token-plan keys (case-insensitive) across both raw input
/// and iteratively percent-decoded forms (catching single/double encoding such as `sk%2dsp%2d*`
/// or `%73%6b-sp-*`) fail-closed.
pub fn contains_forbidden_token_plan_key(raw: &str) -> bool {
    const MAX_PERCENT_DECODE_PASSES: usize = 8;
    let mut current = raw.to_string();
    for _ in 0..MAX_PERCENT_DECODE_PASSES {
        if current.to_ascii_lowercase().contains(&format!("{}-{}-", "sk", "sp")) {
            return true;
        }
        let next = percent_decode_once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current.to_ascii_lowercase().contains(&format!("{}-{}-", "sk", "sp"))
}

fn normalize_and_validate_suffix(raw: &str) -> Result<String, EndpointGuardError> {
    let trimmed = raw.trim();
    if contains_forbidden_token_plan_key(trimmed) {
        return Err(EndpointGuardError::TokenPlanKeyForbidden);
    }
    if trimmed.starts_with('.') || trimmed.ends_with("..") {
        return Err(EndpointGuardError::InvalidAllowedSuffix {
            suffix: raw.to_string(),
            reason: "suffix must not start with '.' or end with multiple dots".to_string(),
        });
    }
    let lowered_candidate = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if is_local_or_loopback_host(&lowered_candidate) {
        return Err(EndpointGuardError::LocalHostForbidden {
            host: lowered_candidate,
        });
    }
    let normalized = normalize_fqdn_host(trimmed).ok_or_else(|| {
        EndpointGuardError::InvalidAllowedSuffix {
            suffix: raw.to_string(),
            reason: "suffix must be a valid multi-label DNS domain".to_string(),
        }
    })?;
    if is_forbidden_legacy_domain(&normalized) {
        return Err(EndpointGuardError::LegacyDomainForbidden { host: normalized });
    }
    Ok(normalized)
}

fn is_valid_rfc_tld(tld: &str) -> bool {
    if tld.len() >= 2 && tld.len() <= 63 && tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return true;
    }
    if let Some(puny) = tld.strip_prefix("xn--") {
        return !puny.is_empty()
            && puny.len() <= 59
            && !puny.starts_with('-')
            && !puny.ends_with('-')
            && puny
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    }
    false
}

pub(crate) fn is_valid_dns_domain(host: &str) -> bool {
    if host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let labels_ok = labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    if !labels_ok {
        return false;
    }
    labels.last().is_some_and(|tld| is_valid_rfc_tld(tld))
}

pub(crate) fn is_local_or_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "localdomain"
        || host.ends_with(".localdomain")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".arpa")
}

fn matches_domain_suffix(host: &str, suffix: &str) -> bool {
    if host == suffix {
        return true;
    }
    if let Some(prefix) = host.strip_suffix(suffix) {
        return prefix.ends_with('.');
    }
    false
}

/// Permits OneSay Desktop's official GitHub Releases flat `/latest.json` updater manifest URLs
/// strictly for `EndpointKind::UpdaterManifest` without ever opening `github.com` for workspace/API
/// endpoints or arbitrary paths. Accepts ONLY:
/// - `https://github.com/OneSay-AI/onesay-desktop/releases/latest/download/latest.json`
/// - `https://github.com/OneSay-AI/onesay-desktop/releases/download/<tag>/latest.json`
///   (single safe `<tag>` segment matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` without `..`),
/// with zero `..`, `%`, `\`, control chars, explicit port, query, or fragment.
pub(crate) fn is_valid_github_release_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 || seg.contains("..") {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn has_strict_github_https_authority(raw_trimmed: &str, host: &str, parsed: &Url) -> bool {
    if host != "github.com" {
        return false;
    }
    if raw_trimmed.contains("..")
        || raw_trimmed.contains('%')
        || raw_trimmed.contains('\\')
        || raw_trimmed.contains('?')
        || raw_trimmed.contains('#')
        || raw_trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    // Also reject explicit default port syntax such as `https://github.com:443/...`.
    if let Some(rest) = raw_trimmed.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains(':') || authority.contains('@') {
            return false;
        }
    } else {
        return false;
    }
    true
}

fn is_official_github_releases_updater_url(
    kind: EndpointKind,
    raw_trimmed: &str,
    host: &str,
    parsed: &Url,
) -> bool {
    if kind != EndpointKind::UpdaterManifest || !has_strict_github_https_authority(raw_trimmed, host, parsed) {
        return false;
    }

    let path = parsed.path();
    if path == "/OneSay-AI/onesay-desktop/releases/latest/download/latest.json" {
        return true;
    }
    if let Some(tag) = path
        .strip_prefix("/OneSay-AI/onesay-desktop/releases/download/")
        .and_then(|s| s.strip_suffix("/latest.json"))
    {
        return is_valid_github_release_segment(tag);
    }
    false
}

/// Validates an official GitHub Releases binary artifact download URL for `updater_manifest.rs`:
/// strictly `https://github.com/OneSay-AI/onesay-desktop/releases/download/<tag>/<filename>`
/// with safe `<tag>` and `<filename>` segments and zero traversal/ports/queries/fragments.
pub(crate) fn is_official_github_releases_asset_url(
    raw_trimmed: &str,
    host: &str,
    parsed: &Url,
) -> bool {
    if !has_strict_github_https_authority(raw_trimmed, host, parsed) {
        return false;
    }
    if let Some(rest) = parsed
        .path()
        .strip_prefix("/OneSay-AI/onesay-desktop/releases/download/")
    {
        let mut parts = rest.split('/');
        if let (Some(tag), Some(filename), None) = (parts.next(), parts.next(), parts.next()) {
            return is_valid_github_release_segment(tag)
                && is_valid_github_release_segment(filename);
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_legacy_host(sub: Option<&str>) -> String {
        let apex = format!(
            "{}.{}",
            LEGACY_FORBIDDEN_BRAND_LABEL, LEGACY_FORBIDDEN_TLD_LABEL
        );
        match sub {
            Some(prefix) => format!("{prefix}.{apex}"),
            None => apex,
        }
    }

    fn policy_for_onesay_com() -> EndpointGuardPolicy {
        EndpointGuardPolicy::from_allowed_suffixes(["onesay.com"]).expect("explicit suffix valid")
    }

    #[test]
    fn default_policy_is_fail_closed_with_zero_implicit_suffixes() {
        let default_guard = EndpointGuardPolicy::default();
        assert!(default_guard.allowed_suffixes().is_empty());
        assert!(!default_guard.allow_dev_loopback());
        assert!(matches!(
            default_guard.validate_url(EndpointKind::Workspace, "https://agent.onesay.com"),
            Err(EndpointGuardError::HostNotAllowlisted { .. })
        ));
        assert!(matches!(
            default_guard.validate_url(
                EndpointKind::UpdaterManifest,
                "https://github.com/OneSay-AI/onesay-desktop/releases/latest/download/latest.json"
            ),
            Err(EndpointGuardError::HostNotAllowlisted { .. })
        ));
        assert_eq!(
            EndpointGuardPolicy::from_allowed_suffixes(Vec::<String>::new()),
            Err(EndpointGuardError::EmptyAllowedSuffixes)
        );
    }

    #[test]
    fn accepts_parameterized_multi_region_endpoints_without_hardcoded_apex() {
        let com_guard = policy_for_onesay_com();
        let profile = RegionEndpointProfile {
            region_id: "region-alpha".to_string(),
            display_name: "Region Alpha".to_string(),
            workspace_url: "https://agent.region-alpha.onesay.com".to_string(),
            control_api_url: "https://api.region-alpha.onesay.com".to_string(),
            slow_plane_url: "https://orchestrator.region-alpha.onesay.com".to_string(),
            livekit_ws_url: "wss://rtc.region-alpha.onesay.com".to_string(),
            updater_manifest_url:
                "https://releases.region-alpha.onesay.com/desktop/{{target}}/{{arch}}/latest.json"
                    .to_string(),
            offline_pack_catalog_url: "https://downloads.region-alpha.onesay.com/catalog.json"
                .to_string(),
        };

        let validated = com_guard
            .validate_region_profile(&profile)
            .expect("profile must pass");
        assert_eq!(validated.region_id, "region-alpha");
        assert_eq!(validated.workspace.host, "agent.region-alpha.onesay.com");
        assert_eq!(validated.livekit_signal.host, "rtc.region-alpha.onesay.com");

        // A regional policy configured solely for another suffix must reject unconfigured apexes.
        let cn_guard =
            EndpointGuardPolicy::from_allowed_suffixes(["onesay.cloud"]).expect("suffix valid");
        assert!(cn_guard
            .validate_url(EndpointKind::Workspace, "https://agent.onesay.cloud")
            .is_ok());
        assert!(matches!(
            cn_guard.validate_url(EndpointKind::Workspace, "https://agent.onesay.com"),
            Err(EndpointGuardError::HostNotAllowlisted { .. })
        ));
    }

    #[test]
    fn loads_parameterized_policy_and_dev_loopback_from_env() {
        let policy = EndpointGuardPolicy::from_env_with(|key| match key {
            ALLOWED_DOMAIN_SUFFIXES_ENV => Some("onesay.com, onesay-cn.example.cn".to_string()),
            ALLOW_DEV_LOOPBACK_ENV => Some("false".to_string()),
            _ => None,
        })
        .expect("env policy must parse");
        assert_eq!(
            policy.allowed_suffixes(),
            &["onesay.com", "onesay-cn.example.cn"]
        );
        assert!(!policy.allow_dev_loopback());
        assert!(policy
            .validate_url(
                EndpointKind::Workspace,
                "https://agent.cell-alpha.onesay-cn.example.cn/session"
            )
            .is_ok());
        assert!(matches!(
            policy.validate_url(EndpointKind::Workspace, "http://127.0.0.1:3000"),
            Err(EndpointGuardError::InsecureScheme { .. })
        ));

        // Unset suffixes env fails closed.
        assert_eq!(
            EndpointGuardPolicy::from_env_with(|_| None),
            Err(EndpointGuardError::EmptyAllowedSuffixes)
        );
        // Malformed dev loopback flag fails closed.
        assert!(matches!(
            EndpointGuardPolicy::from_env_with(|key| match key {
                ALLOWED_DOMAIN_SUFFIXES_ENV => Some("onesay.com".to_string()),
                ALLOW_DEV_LOOPBACK_ENV => Some("maybe".to_string()),
                _ => None,
            }),
            Err(EndpointGuardError::InvalidEnvConfig { .. })
        ));
    }

    #[test]
    fn dev_loopback_explicitly_allows_only_127_0_0_1_and_localhost_and_never_relaxes_updater() {
        let dev_guard = policy_for_onesay_com().with_dev_loopback(true);
        assert!(dev_guard.allow_dev_loopback());

        // Allowed dev loopback targets.
        let ep_ip = dev_guard
            .validate_url(EndpointKind::Workspace, "http://127.0.0.1:3000/workspace")
            .expect("explicit dev loopback 127.0.0.1 must pass");
        assert_eq!(ep_ip.host, "127.0.0.1");

        let ep_host = dev_guard
            .validate_url(EndpointKind::ControlApi, "http://localhost:8080/v1")
            .expect("explicit dev loopback localhost must pass");
        assert_eq!(ep_host.host, "localhost");

        let ep_ws = dev_guard
            .validate_url(EndpointKind::LiveKitSignal, "ws://127.0.0.1:7880")
            .expect("explicit dev loopback ws livekit must pass");
        assert_eq!(ep_ws.host, "127.0.0.1");

        // UpdaterManifest NEVER allows loopback or plain HTTP even in dev mode.
        assert!(matches!(
            dev_guard.validate_url(EndpointKind::UpdaterManifest, "http://127.0.0.1:3000/latest.json"),
            Err(EndpointGuardError::InsecureScheme { .. })
        ));
        assert!(matches!(
            dev_guard.validate_url(EndpointKind::UpdaterManifest, "https://localhost/latest.json"),
            Err(EndpointGuardError::LocalHostForbidden { .. })
        ));

        // Privileged ports, port 0, double-dot localhost, non-127.0.0.1 IPv4, sub.localhost, and remote HTTP stay blocked.
        let non_localhost_loopback = format!("http://{}.{}.{}.{}:3000", 127, 0, 0, 2);
        let zero_ip = format!("http://{}.{}.{}.{}:3000", 0, 0, 0, 0);
        for blocked in [
            "http://127.0.0.1:0/workspace",
            "http://127.0.0.1:22/workspace",
            "http://localhost:445/workspace",
            "http://localhost../workspace",
            "http://localhost.../workspace",
            non_localhost_loopback.as_str(),
            zero_ip.as_str(),
            "http://192.0.2.10:3000/workspace",
            "http://sub.localhost:3000/workspace",
            "http://agent.onesay.com/workspace",
            "ws://rtc.onesay.com",
        ] {
            assert!(
                dev_guard.validate_url(EndpointKind::Workspace, blocked).is_err()
                    || (blocked.starts_with("ws://")
                        && dev_guard
                            .validate_url(EndpointKind::LiveKitSignal, blocked)
                            .is_err()),
                "dev loopback mode must still reject: {blocked}"
            );
        }
    }

    #[test]
    fn rejects_double_trailing_dots_ports_empty_userinfo_control_chars_and_numeric_tlds() {
        let guard = policy_for_onesay_com();
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://agent.onesay.com.."),
            Err(EndpointGuardError::InvalidUrl { .. })
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://agent.onesay.com.../path"),
            Err(EndpointGuardError::InvalidUrl { .. })
        ));
        assert!(matches!(
            EndpointGuardPolicy::from_allowed_suffixes(["onesay.com.."]),
            Err(EndpointGuardError::InvalidAllowedSuffix { .. })
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://agent.onesay.com:8443/app"),
            Err(EndpointGuardError::DisallowedPort { port: 8443 })
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::ControlApi, "https://api.onesay.com:0/v1"),
            Err(EndpointGuardError::DisallowedPort { port: 0 })
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://@agent.onesay.com/app"),
            Err(EndpointGuardError::EmbeddedCredentialsForbidden)
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://agent.onesay.com/\x07bad"),
            Err(EndpointGuardError::InvalidUrl { .. })
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://foo.123/path"),
            Err(EndpointGuardError::InvalidUrl { .. })
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://box.localdomain/path"),
            Err(EndpointGuardError::LocalHostForbidden { .. })
        ));
        assert!(matches!(
            guard.validate_url(
                EndpointKind::UpdaterManifest,
                "https://releases.onesay.com/latest.json?foo=bar"
            ),
            Err(EndpointGuardError::InvalidUrl { .. })
        ));
    }

    #[test]
    fn rejects_insecure_http_and_ws_schemes() {
        let guard = policy_for_onesay_com();
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "http://agent.onesay.com"),
            Err(EndpointGuardError::InsecureScheme { .. })
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::LiveKitSignal, "ws://rtc.onesay.com"),
            Err(EndpointGuardError::InsecureScheme { .. })
        ));
    }

    #[test]
    fn unconditionally_blocks_legacy_domain_even_in_allowlist() {
        let legacy_apex = synthetic_legacy_host(None);
        assert!(matches!(
            EndpointGuardPolicy::from_allowed_suffixes([legacy_apex]),
            Err(EndpointGuardError::LegacyDomainForbidden { .. })
        ));

        let guard = policy_for_onesay_com();
        let legacy_api = format!("https://{}", synthetic_legacy_host(Some("api")));
        assert!(matches!(
            guard.validate_url(EndpointKind::ControlApi, &legacy_api),
            Err(EndpointGuardError::LegacyDomainForbidden { .. })
        ));

        let legacy_wss = format!("wss://{}", synthetic_legacy_host(Some("rtc")));
        assert!(matches!(
            guard.validate_url(EndpointKind::LiveKitSignal, &legacy_wss),
            Err(EndpointGuardError::LegacyDomainForbidden { .. })
        ));
    }

    #[test]
    fn rejects_lookalike_suffix_spoofing_and_userinfo() {
        let guard = policy_for_onesay_com();
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://evil-onesay.com"),
            Err(EndpointGuardError::HostNotAllowlisted { .. })
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://agent.onesay.com.attacker.net"),
            Err(EndpointGuardError::HostNotAllowlisted { .. })
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://user:pass@agent.onesay.com"),
            Err(EndpointGuardError::EmbeddedCredentialsForbidden)
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://127.0.0.1"),
            Err(EndpointGuardError::NonDomainHostForbidden)
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://192.0.2.1"),
            Err(EndpointGuardError::NonDomainHostForbidden)
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://[::1]/"),
            Err(EndpointGuardError::NonDomainHostForbidden)
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://host.in-addr.arpa"),
            Err(EndpointGuardError::LocalHostForbidden { .. })
        ));
    }

    #[test]
    fn rejects_token_plan_keys_in_urls_and_suffixes() {
        let guard = policy_for_onesay_com();
        let token_sample = format!("{}-{}-demo", "sk", "sp");
        let url_with_key = format!("https://api.onesay.com/v1?key={token_sample}");
        assert_eq!(
            guard.validate_url(EndpointKind::ControlApi, &url_with_key),
            Err(EndpointGuardError::TokenPlanKeyForbidden)
        );
        let upper_url = format!(
            "https://api.onesay.com/v1/{}",
            token_sample.to_ascii_uppercase()
        );
        assert_eq!(
            guard.validate_url(EndpointKind::ControlApi, &upper_url),
            Err(EndpointGuardError::TokenPlanKeyForbidden)
        );
        let bad_suffix = format!("{token_sample}.onesay.com");
        assert_eq!(
            EndpointGuardPolicy::from_allowed_suffixes([bad_suffix]),
            Err(EndpointGuardError::TokenPlanKeyForbidden)
        );

        // Single-encoded, hex-letter-encoded, double-encoded, and mixed invalid-%FF evasion forms.
        let encoded_hyphen = format!("https://api.onesay.com/v1?k={}%2d{}%2d123", "sk", "sp");
        assert_eq!(
            guard.validate_url(EndpointKind::ControlApi, &encoded_hyphen),
            Err(EndpointGuardError::TokenPlanKeyForbidden)
        );
        let hex_letters = "https://api.onesay.com/v1?k=%73%6b-sp-123";
        assert_eq!(
            guard.validate_url(EndpointKind::ControlApi, hex_letters),
            Err(EndpointGuardError::TokenPlanKeyForbidden)
        );
        let double_encoded = format!("https://api.onesay.com/v1?k={}%252d{}%252d123", "sk", "sp");
        assert_eq!(
            guard.validate_url(EndpointKind::ControlApi, &double_encoded),
            Err(EndpointGuardError::TokenPlanKeyForbidden)
        );
        let mixed_invalid_byte = format!("https://api.onesay.com/v1?k=%FF{}%2d{}%2d123", "sk", "sp");
        assert_eq!(
            guard.validate_url(EndpointKind::ControlApi, &mixed_invalid_byte),
            Err(EndpointGuardError::TokenPlanKeyForbidden)
        );

        // Region profile metadata (region_id and display_name) also rejects raw & encoded restricted token-plan keys.
        let mut bad_region_id_profile = RegionEndpointProfile {
            region_id: format!("{}%2d{}%2dzone", "sk", "sp"),
            display_name: "Region Alpha".to_string(),
            workspace_url: "https://agent.region-alpha.onesay.com".to_string(),
            control_api_url: "https://api.region-alpha.onesay.com".to_string(),
            slow_plane_url: "https://orchestrator.region-alpha.onesay.com".to_string(),
            livekit_ws_url: "wss://rtc.region-alpha.onesay.com".to_string(),
            updater_manifest_url:
                "https://releases.region-alpha.onesay.com/desktop/{{target}}/{{arch}}/latest.json"
                    .to_string(),
            offline_pack_catalog_url: "https://downloads.region-alpha.onesay.com/catalog.json"
                .to_string(),
        };
        assert_eq!(
            guard.validate_region_profile(&bad_region_id_profile),
            Err(EndpointGuardError::TokenPlanKeyForbidden)
        );
        bad_region_id_profile.region_id = "region-alpha".to_string();
        bad_region_id_profile.display_name = "Zone %73%6B-sp-123".to_string();
        assert_eq!(
            guard.validate_region_profile(&bad_region_id_profile),
            Err(EndpointGuardError::TokenPlanKeyForbidden)
        );
    }

    #[test]
    fn allows_official_github_releases_flat_latest_json_for_updater_only() {
        let guard = policy_for_onesay_com();
        let gh_latest =
            "https://github.com/OneSay-AI/onesay-desktop/releases/latest/download/latest.json";
        let ep_latest = guard
            .validate_url(EndpointKind::UpdaterManifest, gh_latest)
            .expect("official GitHub Releases latest/download/latest.json must pass");
        assert_eq!(ep_latest.host, "github.com");

        let gh_tagged =
            "https://github.com/OneSay-AI/onesay-desktop/releases/download/v0.1.0-preview.1/latest.json";
        let ep_tagged = guard
            .validate_url(EndpointKind::UpdaterManifest, gh_tagged)
            .expect("official GitHub Releases download/<tag>/latest.json must pass");
        assert_eq!(ep_tagged.host, "github.com");

        // Arbitrary GitHub repos, traversal/encoded bypasses, non-default/explicit ports,
        // query/fragment suffixes, backslashes, and non-updater endpoint kinds MUST fail closed.
        for blocked in [
            "https://github.com/attacker/evil/releases/latest/download/latest.json",
            "https://github.com/OneSay-AI/onesay-desktop/releases/../../../attacker/evil/releases/latest/download/latest.json",
            "https://github.com/OneSay-AI/onesay-desktop/releases/latest/%2e%2e/%2e%2e/evil/latest.json",
            "https://github.com/OneSay-AI/onesay-desktop/releases/latest/../../evil/latest.json",
            "https://github.com/OneSay-AI/onesay-desktop/releases/download/v0.1.0/../../evil/latest.json",
            "https://github.com/OneSay-AI/onesay-desktop/releases/download/v0..1/latest.json",
            "https://github.com/OneSay-AI/onesay-desktop/releases/download/nested/tag/latest.json",
            "https://github.com:8443/OneSay-AI/onesay-desktop/releases/latest/download/latest.json",
            "https://github.com:443/OneSay-AI/onesay-desktop/releases/latest/download/latest.json",
            "https://github.com/OneSay-AI/onesay-desktop/releases/latest/download/latest.json?foo=bar",
            "https://github.com/OneSay-AI/onesay-desktop/releases/latest/download/latest.json#frag",
            "https://github.com/OneSay-AI/onesay-desktop/releases/latest/download/latest.json?",
            "https://github.com/OneSay-AI/onesay-desktop/releases/latest/download/latest.json#",
            r"https://github.com/OneSay-AI/onesay-desktop/releases/latest\download/latest.json",
        ] {
            assert!(
                guard
                    .validate_url(EndpointKind::UpdaterManifest, blocked)
                    .is_err(),
                "disallowed GitHub updater URL must fail closed: {blocked}"
            );
        }
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, gh_latest),
            Err(EndpointGuardError::HostNotAllowlisted { .. })
        ));
    }
}
