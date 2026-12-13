use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};

/// Default platform apex suffix permitted for cloud-collaborative operation.
pub const DEFAULT_ALLOWED_DOMAIN_SUFFIX: &str = "onesay.com";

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
    #[error("endpoint kind {kind:?} requires scheme '{expected}', got '{actual}'")]
    InsecureScheme {
        kind: EndpointKind,
        expected: &'static str,
        actual: String,
    },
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
}

impl Default for EndpointGuardPolicy {
    fn default() -> Self {
        Self {
            allowed_suffixes: vec![DEFAULT_ALLOWED_DOMAIN_SUFFIX.to_string()],
        }
    }
}

impl EndpointGuardPolicy {
    /// Build a multi-region endpoint guard policy that always permits `onesay.com`
    /// plus any additional configured suffixes (e.g., future ICP-filed domestic domains).
    /// Legacy `.io` domains are unconditionally rejected even if supplied here.
    pub fn with_additional_suffixes<I, S>(extra_suffixes: I) -> Result<Self, EndpointGuardError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut allowed_suffixes = vec![DEFAULT_ALLOWED_DOMAIN_SUFFIX.to_string()];
        for raw_suffix in extra_suffixes {
            let normalized = normalize_and_validate_suffix(&raw_suffix.into())?;
            if !allowed_suffixes.contains(&normalized) {
                allowed_suffixes.push(normalized);
            }
        }
        Ok(Self { allowed_suffixes })
    }

    pub fn allowed_suffixes(&self) -> &[String] {
        &self.allowed_suffixes
    }

    /// Validate a single startup or runtime URL against scheme, legacy-domain isolation,
    /// and configured multi-region domain allowlist rules.
    pub fn validate_url(
        &self,
        kind: EndpointKind,
        raw_url: &str,
    ) -> Result<ValidatedEndpoint, EndpointGuardError> {
        let trimmed = raw_url.trim();
        if contains_forbidden_token_plan_key(trimmed) {
            return Err(EndpointGuardError::TokenPlanKeyForbidden);
        }
        let parsed = Url::parse(trimmed).map_err(|err| EndpointGuardError::InvalidUrl {
            raw: trimmed.to_string(),
            reason: err.to_string(),
        })?;

        let expected_scheme = kind.required_scheme();
        if parsed.scheme() != expected_scheme {
            return Err(EndpointGuardError::InsecureScheme {
                kind,
                expected: expected_scheme,
                actual: parsed.scheme().to_string(),
            });
        }

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(EndpointGuardError::EmbeddedCredentialsForbidden);
        }

        let raw_domain = match parsed.host() {
            Some(Host::Domain(domain)) => domain,
            _ => return Err(EndpointGuardError::NonDomainHostForbidden),
        };

        let host = normalize_fqdn_host(raw_domain).ok_or_else(|| EndpointGuardError::InvalidUrl {
            raw: trimmed.to_string(),
            reason: format!("malformed DNS host '{raw_domain}'"),
        })?;

        if is_local_or_loopback_host(&host) {
            return Err(EndpointGuardError::LocalHostForbidden { host });
        }

        if is_forbidden_legacy_domain(&host) {
            return Err(EndpointGuardError::LegacyDomainForbidden { host });
        }

        let permitted = self
            .allowed_suffixes
            .iter()
            .any(|suffix| matches_domain_suffix(&host, suffix))
            || is_official_github_releases_updater_url(kind, trimmed, &host, &parsed);
        if !permitted {
            return Err(EndpointGuardError::HostNotAllowlisted { host });
        }

        Ok(ValidatedEndpoint {
            kind,
            host,
            normalized_url: parsed.as_str().to_string(),
        })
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

/// Normalizes a DNS host allowing at most one optional trailing FQDN dot.
/// Rejects double trailing dots (e.g., `agent.onesay.com..`), leading dots, and invalid labels.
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
            if let (Some(hi), Some(lo)) = (decode_hex_nibble(bytes[i + 1]), decode_hex_nibble(bytes[i + 2])) {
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
    let normalized = normalize_fqdn_host(trimmed).ok_or_else(|| {
        EndpointGuardError::InvalidAllowedSuffix {
            suffix: raw.to_string(),
            reason: "suffix must be a valid multi-label DNS domain".to_string(),
        }
    })?;
    if is_local_or_loopback_host(&normalized) {
        return Err(EndpointGuardError::LocalHostForbidden { host: normalized });
    }
    if is_forbidden_legacy_domain(&normalized) {
        return Err(EndpointGuardError::LegacyDomainForbidden { host: normalized });
    }
    Ok(normalized)
}

pub(crate) fn is_valid_dns_domain(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

pub(crate) fn is_local_or_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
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
fn is_valid_github_release_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 || tag.contains("..") {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_official_github_releases_updater_url(
    kind: EndpointKind,
    raw_trimmed: &str,
    host: &str,
    parsed: &Url,
) -> bool {
    if kind != EndpointKind::UpdaterManifest || host != "github.com" {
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
        if authority.contains(':') {
            return false;
        }
    } else {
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
        return is_valid_github_release_tag(tag);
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

    #[test]
    fn accepts_multi_region_onesay_com_endpoints() {
        let guard = EndpointGuardPolicy::default();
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

        let validated = guard.validate_region_profile(&profile).expect("profile must pass");
        assert_eq!(validated.region_id, "region-alpha");
        assert_eq!(validated.workspace.host, "agent.region-alpha.onesay.com");
        assert_eq!(validated.livekit_signal.host, "rtc.region-alpha.onesay.com");
    }

    #[test]
    fn accepts_configured_icp_domain_suffix() {
        let guard = EndpointGuardPolicy::with_additional_suffixes(["onesay-cn.example.cn"])
            .expect("custom ICP suffix should register");
        let ep = guard
            .validate_url(
                EndpointKind::Workspace,
                "https://agent.cell-alpha.onesay-cn.example.cn/session",
            )
            .expect("configured suffix should pass");
        assert_eq!(ep.host, "agent.cell-alpha.onesay-cn.example.cn");
    }

    #[test]
    fn rejects_double_trailing_dots_and_malformed_hosts() {
        let guard = EndpointGuardPolicy::default();
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://agent.onesay.com.."),
            Err(EndpointGuardError::InvalidUrl { .. })
        ));
        assert!(matches!(
            guard.validate_url(EndpointKind::Workspace, "https://agent.onesay.com.../path"),
            Err(EndpointGuardError::InvalidUrl { .. })
        ));
        assert!(matches!(
            EndpointGuardPolicy::with_additional_suffixes(["onesay.com.."]),
            Err(EndpointGuardError::InvalidAllowedSuffix { .. })
        ));
    }

    #[test]
    fn rejects_insecure_http_and_ws_schemes() {
        let guard = EndpointGuardPolicy::default();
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
            EndpointGuardPolicy::with_additional_suffixes([legacy_apex]),
            Err(EndpointGuardError::LegacyDomainForbidden { .. })
        ));

        let guard = EndpointGuardPolicy::default();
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
        let guard = EndpointGuardPolicy::default();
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
            guard.validate_url(EndpointKind::Workspace, "https://host.in-addr.arpa"),
            Err(EndpointGuardError::LocalHostForbidden { .. })
        ));
    }

    #[test]
    fn rejects_token_plan_keys_in_urls_and_suffixes() {
        let guard = EndpointGuardPolicy::default();
        let token_sample = format!("{}-{}-demo", "sk", "sp");
        let url_with_key = format!("https://api.onesay.com/v1?key={token_sample}");
        assert_eq!(
            guard.validate_url(EndpointKind::ControlApi, &url_with_key),
            Err(EndpointGuardError::TokenPlanKeyForbidden)
        );
        let upper_url = format!("https://api.onesay.com/v1/{}", token_sample.to_ascii_uppercase());
        assert_eq!(
            guard.validate_url(EndpointKind::ControlApi, &upper_url),
            Err(EndpointGuardError::TokenPlanKeyForbidden)
        );
        let bad_suffix = format!("{token_sample}.onesay.com");
        assert_eq!(
            EndpointGuardPolicy::with_additional_suffixes([bad_suffix]),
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
        let guard = EndpointGuardPolicy::default();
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
