// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
use crate::commands::DesktopRuntimeState;
use crate::computer_use_helper::{OsSandboxProfile, PlatformBackendKind};
use crate::endpoint_guard::{
    contains_forbidden_token_plan_key, EndpointGuardError, EndpointGuardPolicy, EndpointKind,
    ALLOWED_DOMAIN_SUFFIXES_ENV, ALLOW_DEV_LOOPBACK_ENV,
};
use crate::local_channel_bridge::{
    BridgeChannelState, BridgeTransportMode, HostPlatform, LocalBridgeChannel,
    CURRENT_DISCLAIMER_VERSION,
};
use crate::offline_engine::OfflineEngineState;
use crate::tray::{build_tray_menu_model, DesktopLocale};
use crate::{APP_BUNDLE_ID, APP_VERSION, PRODUCT_NAME, REGIONS_CONFIG_PATH_ENV};
use serde::{Deserialize, Serialize};
use std::fs;
use url::{Host, Url};

/// Configuration environment variable names checked strictly for boolean presence (values are
/// never read into or echoed by diagnostic output).
pub const DIAGNOSTIC_ENV_FLAG_NAMES: &[&str] = &[
    REGIONS_CONFIG_PATH_ENV,
    ALLOWED_DOMAIN_SUFFIXES_ENV,
    ALLOW_DEV_LOOPBACK_ENV,
    "ONESAY_DESKTOP_WORKSPACE_ROOT",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticHealthStatus {
    Healthy,
    Degraded,
    ActionRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedEndpointDiagnostic {
    pub kind: EndpointKind,
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub policy_valid: bool,
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointGuardDiagnostic {
    pub configured_suffix_count: usize,
    pub allowed_domain_suffixes: Vec<String>,
    pub dev_loopback_enabled: bool,
    pub active_region_id: String,
    pub active_region_valid: bool,
    pub endpoints: Vec<SanitizedEndpointDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSandboxDiagnostic {
    pub configured_root_count: usize,
    pub existing_non_symlink_root_count: usize,
    pub case_insensitive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalGateDiagnostic {
    pub pending_count: usize,
    pub host_clock_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineEngineDiagnostic {
    pub state_label: String,
    pub installed: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeChannelDiagnostic {
    pub channel: LocalBridgeChannel,
    pub slowplane_channel_kind: String,
    pub state: BridgeChannelState,
    pub transport_mode: BridgeTransportMode,
    pub platform_supported: bool,
    pub disclaimer_accepted: bool,
    pub disclaimer_version_current: bool,
    pub principal_bound: bool,
    pub ready_for_outbound: bool,
    pub health: DiagnosticHealthStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayDiagnosticSummary {
    pub locale: DesktopLocale,
    pub menu_item_count: usize,
    pub action_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvFlagPresence {
    pub name: String,
    pub is_set: bool,
}

/// Strictly read-only local connection, sandbox, and bridge health snapshot.
/// Never contains plaintext tokens, URL query strings, URL userinfo, principal IDs, or env values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDiagnosticsReport {
    pub schema_version: u32,
    pub product_name: String,
    pub bundle_id: String,
    pub app_version: String,
    pub host_now_epoch_ms: u64,
    pub host_platform: HostPlatform,
    pub platform_backend: PlatformBackendKind,
    pub sandbox_profile: OsSandboxProfile,
    pub overall_health: DiagnosticHealthStatus,
    pub endpoint_guard: EndpointGuardDiagnostic,
    pub workspace_sandbox: WorkspaceSandboxDiagnostic,
    pub approval_gate: ApprovalGateDiagnostic,
    pub offline_engine: OfflineEngineDiagnostic,
    pub local_bridges: Vec<BridgeChannelDiagnostic>,
    pub tray: TrayDiagnosticSummary,
    pub config_env_presence: Vec<EnvFlagPresence>,
}

fn error_code_for_guard_error(err: &EndpointGuardError) -> &'static str {
    match err {
        EndpointGuardError::InvalidUrl { .. } => "invalid_url",
        EndpointGuardError::InvalidAllowedSuffix { .. } => "invalid_allowed_suffix",
        EndpointGuardError::EmptyAllowedSuffixes => "empty_allowed_suffixes",
        EndpointGuardError::InvalidEnvConfig { .. } => "invalid_env_config",
        EndpointGuardError::InsecureScheme { .. } => "insecure_scheme",
        EndpointGuardError::DisallowedPort { .. } => "disallowed_port",
        EndpointGuardError::EmbeddedCredentialsForbidden => "embedded_credentials_forbidden",
        EndpointGuardError::NonDomainHostForbidden => "non_domain_host_forbidden",
        EndpointGuardError::LocalHostForbidden { .. } => "local_host_forbidden",
        EndpointGuardError::LegacyDomainForbidden { .. } => "legacy_domain_forbidden",
        EndpointGuardError::TokenPlanKeyForbidden => "token_plan_key_forbidden",
        EndpointGuardError::HostNotAllowlisted { .. } => "host_not_allowlisted",
        EndpointGuardError::EmptyRegionId => "empty_region_id",
        EndpointGuardError::InvalidUpdaterReleaseOrigin { .. } => "invalid_updater_release_origin",
    }
}

/// Sanitizes an endpoint URL for read-only diagnostics: extracts ONLY scheme, host, and port
/// (stripping userinfo, paths, query strings, fragments, and secrets) and records policy validity.
pub fn sanitize_endpoint_for_diagnostics(
    kind: EndpointKind,
    raw_url: &str,
    policy: &EndpointGuardPolicy,
) -> SanitizedEndpointDiagnostic {
    let validation = policy.validate_url(kind, raw_url);
    let (policy_valid, error_code) = match &validation {
        Ok(_) => (true, None),
        Err(err) => (false, Some(error_code_for_guard_error(err).to_string())),
    };

    if contains_forbidden_token_plan_key(raw_url) {
        return SanitizedEndpointDiagnostic {
            kind,
            scheme: "redacted".to_string(),
            host: "redacted".to_string(),
            port: None,
            policy_valid: false,
            error_code: Some("token_plan_key_forbidden".to_string()),
        };
    }

    match Url::parse(raw_url.trim()) {
        Ok(parsed) => {
            let host = match parsed.host() {
                Some(Host::Domain(d)) => d.to_ascii_lowercase(),
                Some(Host::Ipv4(ip)) => ip.to_string(),
                Some(Host::Ipv6(ip)) => format!("[{ip}]"),
                None => "missing".to_string(),
            };
            SanitizedEndpointDiagnostic {
                kind,
                scheme: parsed.scheme().to_string(),
                host,
                port: parsed.port(),
                policy_valid,
                error_code,
            }
        }
        Err(_) => SanitizedEndpointDiagnostic {
            kind,
            scheme: "invalid".to_string(),
            host: "invalid".to_string(),
            port: None,
            policy_valid: false,
            error_code: error_code.or_else(|| Some("invalid_url".to_string())),
        },
    }
}

fn summarize_offline_engine(state: &OfflineEngineState) -> OfflineEngineDiagnostic {
    match state {
        OfflineEngineState::NotInstalled => OfflineEngineDiagnostic {
            state_label: "not_installed".to_string(),
            installed: false,
            enabled: false,
        },
        OfflineEngineState::Downloading { .. } => OfflineEngineDiagnostic {
            state_label: "downloading".to_string(),
            installed: false,
            enabled: false,
        },
        OfflineEngineState::Verifying { .. } => OfflineEngineDiagnostic {
            state_label: "verifying".to_string(),
            installed: false,
            enabled: false,
        },
        OfflineEngineState::Installed { enabled, .. } => OfflineEngineDiagnostic {
            state_label: "installed".to_string(),
            installed: true,
            enabled: *enabled,
        },
        OfflineEngineState::Failed { .. } => OfflineEngineDiagnostic {
            state_label: "failed".to_string(),
            installed: false,
            enabled: false,
        },
    }
}

/// Collects a strictly read-only local health and bridge diagnostic report using process env
/// presence checks (never reading or returning env values).
pub fn collect_local_diagnostics(
    state: &DesktopRuntimeState,
    locale: DesktopLocale,
    host_now_ms: u64,
) -> LocalDiagnosticsReport {
    collect_local_diagnostics_with_env(state, locale, host_now_ms, |name| {
        std::env::var_os(name)
            .map(|val| !val.to_string_lossy().trim().is_empty())
            .unwrap_or(false)
    })
}

/// Deterministic read-only diagnostic collector accepting an env-presence predicate for testing.
pub fn collect_local_diagnostics_with_env<F>(
    state: &DesktopRuntimeState,
    locale: DesktopLocale,
    host_now_ms: u64,
    is_env_set: F,
) -> LocalDiagnosticsReport
where
    F: Fn(&str) -> bool,
{
    let active = state.active_region();
    let endpoint_inputs = [
        (
            EndpointKind::Workspace,
            active.workspace.normalized_url.as_str(),
        ),
        (
            EndpointKind::ControlApi,
            active.control_api.normalized_url.as_str(),
        ),
        (
            EndpointKind::SlowPlane,
            active.slow_plane.normalized_url.as_str(),
        ),
        (
            EndpointKind::LiveKitSignal,
            active.livekit_signal.normalized_url.as_str(),
        ),
        (
            EndpointKind::UpdaterManifest,
            active.updater_manifest.normalized_url.as_str(),
        ),
        (
            EndpointKind::OfflineEngineCatalog,
            active.offline_pack_catalog.normalized_url.as_str(),
        ),
    ];

    let endpoints: Vec<SanitizedEndpointDiagnostic> = endpoint_inputs
        .into_iter()
        .map(|(kind, url)| sanitize_endpoint_for_diagnostics(kind, url, &state.endpoint_guard))
        .collect();
    let active_region_valid = endpoints.iter().all(|ep| ep.policy_valid);

    let endpoint_guard = EndpointGuardDiagnostic {
        configured_suffix_count: state.endpoint_guard.allowed_suffixes().len(),
        allowed_domain_suffixes: state.endpoint_guard.allowed_suffixes().to_vec(),
        dev_loopback_enabled: state.endpoint_guard.allow_dev_loopback(),
        active_region_id: active.region_id.clone(),
        active_region_valid,
        endpoints,
    };

    let roots = state.computer_use_helper.sandbox().allowed_roots();
    let existing_non_symlink_root_count = roots
        .iter()
        .filter(|root| {
            fs::symlink_metadata(root)
                .map(|meta| meta.is_dir() && !meta.file_type().is_symlink())
                .unwrap_or(false)
        })
        .count();
    let workspace_sandbox = WorkspaceSandboxDiagnostic {
        configured_root_count: roots.len(),
        existing_non_symlink_root_count,
        case_insensitive: state.computer_use_helper.sandbox().is_case_insensitive(),
    };

    let pending_count = state.approval_gate.count_pending_readonly();
    let approval_gate = ApprovalGateDiagnostic {
        pending_count,
        host_clock_ok: host_now_ms > 0,
    };

    let offline_engine = summarize_offline_engine(state.offline_engine.state());

    let host_platform = state.local_bridge.host_platform();
    let local_bridges: Vec<BridgeChannelDiagnostic> = state
        .local_bridge
        .list_channels()
        .into_iter()
        .map(|rec| {
            let platform_supported = rec
                .channel
                .required_host_platform()
                .map(|req| req == host_platform)
                .unwrap_or(true);
            let disclaimer_version_current = rec
                .disclaimer_version
                .as_deref()
                .is_some_and(|v| v == CURRENT_DISCLAIMER_VERSION);
            let principal_bound = rec
                .accepted_by_principal_id
                .as_deref()
                .is_some_and(|id| !id.trim().is_empty());
            let ready_for_outbound = platform_supported
                && rec.disclaimer_accepted
                && disclaimer_version_current
                && matches!(
                    rec.state,
                    BridgeChannelState::Ready | BridgeChannelState::Connected
                );
            let health = match rec.state {
                BridgeChannelState::Connected | BridgeChannelState::Ready => {
                    if platform_supported && rec.disclaimer_accepted && disclaimer_version_current {
                        DiagnosticHealthStatus::Healthy
                    } else {
                        DiagnosticHealthStatus::ActionRequired
                    }
                }
                BridgeChannelState::Disabled => DiagnosticHealthStatus::Healthy,
                BridgeChannelState::Paused => DiagnosticHealthStatus::Degraded,
                BridgeChannelState::DisclaimerRequired | BridgeChannelState::Revoked => {
                    DiagnosticHealthStatus::ActionRequired
                }
            };
            BridgeChannelDiagnostic {
                channel: rec.channel,
                slowplane_channel_kind: rec.channel.slowplane_channel_kind().to_string(),
                state: rec.state,
                transport_mode: rec.transport_mode,
                platform_supported,
                disclaimer_accepted: rec.disclaimer_accepted,
                disclaimer_version_current,
                principal_bound,
                ready_for_outbound,
                health,
            }
        })
        .collect();

    let tray_model = build_tray_menu_model(locale, true);
    let tray = TrayDiagnosticSummary {
        locale,
        menu_item_count: tray_model.items.len(),
        action_ids: tray_model.items.into_iter().map(|i| i.id).collect(),
    };

    let config_env_presence = DIAGNOSTIC_ENV_FLAG_NAMES
        .iter()
        .map(|name| EnvFlagPresence {
            name: (*name).to_string(),
            is_set: is_env_set(name),
        })
        .collect();

    let any_bridge_action_required = local_bridges
        .iter()
        .any(|b| b.health == DiagnosticHealthStatus::ActionRequired);
    let any_bridge_degraded = local_bridges
        .iter()
        .any(|b| b.health == DiagnosticHealthStatus::Degraded);
    let overall_health =
        if !active_region_valid || !approval_gate.host_clock_ok || any_bridge_action_required {
            DiagnosticHealthStatus::ActionRequired
        } else if any_bridge_degraded || offline_engine.state_label == "failed" || pending_count > 0
        {
            DiagnosticHealthStatus::Degraded
        } else {
            DiagnosticHealthStatus::Healthy
        };

    LocalDiagnosticsReport {
        schema_version: 1,
        product_name: PRODUCT_NAME.to_string(),
        bundle_id: APP_BUNDLE_ID.to_string(),
        app_version: APP_VERSION.to_string(),
        host_now_epoch_ms: host_now_ms,
        host_platform,
        platform_backend: state.computer_use_helper.backend_kind(),
        sandbox_profile: state.computer_use_helper.sandbox_profile(),
        overall_health,
        endpoint_guard,
        workspace_sandbox,
        approval_gate,
        offline_engine,
        local_bridges,
        tray,
        config_env_presence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::ToggleLocalBridgeRequest;

    const TEMPLATE_REGIONS_JSON: &str = include_str!("../../config/regions.template.json");

    #[test]
    fn read_only_diagnostics_never_leaks_credentials_queries_tokens_or_principal_ids() {
        let mut state = DesktopRuntimeState::from_regions_config_json(
            TEMPLATE_REGIONS_JSON,
            vec!["/Users/demo/OneSayWorkspace".to_string()],
            HostPlatform::Windows,
        )
        .expect("template state must boot");

        // The trusted local principal is bound on the Rust side (OS account + install id).
        state
            .apply_boot_preferences(None, Some("usr_secret_principal_987654321"))
            .expect("local principal binds");
        let sensitive_principal = state
            .local_principal_id()
            .expect("local principal bound")
            .to_string();
        assert!(sensitive_principal.contains("usr_secret_principal_987654321"));
        state
            .toggle_local_bridge_at(
                ToggleLocalBridgeRequest {
                    channel: LocalBridgeChannel::PersonalWeChat,
                    enabled: true,
                    disclaimer_accepted: true,
                    disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
                    revoke_disclaimer_on_disable: false,
                },
                10_000,
            )
            .expect("WeChat bridge enabled");

        // Snapshot before & after confirms strictly read-only execution.
        let active_before = state.active_region_id.clone();
        let bridges_before = state.local_bridge.list_channels();

        let report =
            collect_local_diagnostics_with_env(&state, DesktopLocale::ZhCn, 20_000, |name| {
                name == ALLOWED_DOMAIN_SUFFIXES_ENV
            });

        assert_eq!(state.active_region_id, active_before);
        assert_eq!(state.local_bridge.list_channels(), bridges_before);
        assert_eq!(report.schema_version, 1);
        assert_eq!(report.overall_health, DiagnosticHealthStatus::Healthy);
        assert!(report.endpoint_guard.active_region_valid);
        assert_eq!(report.endpoint_guard.endpoints.len(), 6);
        assert_eq!(report.tray.locale, DesktopLocale::ZhCn);
        assert_eq!(report.tray.menu_item_count, 5);

        let wechat_diag = report
            .local_bridges
            .iter()
            .find(|b| b.channel == LocalBridgeChannel::PersonalWeChat)
            .unwrap();
        assert!(wechat_diag.disclaimer_accepted);
        assert!(wechat_diag.disclaimer_version_current);
        assert!(wechat_diag.principal_bound);
        assert!(wechat_diag.ready_for_outbound);

        let imessage_diag = report
            .local_bridges
            .iter()
            .find(|b| b.channel == LocalBridgeChannel::PersonalIMessage)
            .unwrap();
        assert!(!imessage_diag.platform_supported);
        assert!(!imessage_diag.ready_for_outbound);

        let json = serde_json::to_string(&report).expect("diagnostics serializes cleanly");
        assert!(
            !json.contains(&sensitive_principal)
                && !json.contains("usr_secret_principal_987654321"),
            "read-only diagnostics MUST NEVER expose raw principal IDs"
        );
        assert!(
            !json.contains("OneSayWorkspace"),
            "read-only diagnostics must not echo raw local filesystem paths"
        );

        // Endpoint sanitizer strips userinfo, query tokens, fragments, and redacts forbidden prefixes.
        let policy = EndpointGuardPolicy::from_allowed_suffixes(["example.com"]).unwrap();
        let leaked_url =
            "https://alice:topsecretpass@api.example.com/v1?access_token=bearer_xyz123#frag_secret";
        let sanitized =
            sanitize_endpoint_for_diagnostics(EndpointKind::ControlApi, leaked_url, &policy);
        assert!(!sanitized.policy_valid);
        assert_eq!(
            sanitized.error_code.as_deref(),
            Some("embedded_credentials_forbidden")
        );
        let sanitized_json = serde_json::to_string(&sanitized).unwrap();
        for forbidden in [
            "alice",
            "topsecretpass",
            "access_token",
            "bearer_xyz123",
            "frag_secret",
        ] {
            assert!(
                !sanitized_json.contains(forbidden),
                "sanitized endpoint diagnostic leaked secret fragment: {forbidden}"
            );
        }

        let token_sample = format!("https://api.example.com/?k={}-{}-leak", "sk", "sp");
        let redacted =
            sanitize_endpoint_for_diagnostics(EndpointKind::ControlApi, &token_sample, &policy);
        assert!(!redacted.policy_valid);
        assert_eq!(redacted.host, "redacted");
        assert_eq!(
            redacted.error_code.as_deref(),
            Some("token_plan_key_forbidden")
        );
    }

    #[test]
    fn diagnostics_marks_action_required_when_bridge_disclaimer_revoked() {
        let mut state = DesktopRuntimeState::from_regions_config_json(
            TEMPLATE_REGIONS_JSON,
            vec!["/Users/demo/OneSayWorkspace".to_string()],
            HostPlatform::MacOs,
        )
        .unwrap();

        state
            .local_bridge
            .disable_channel(LocalBridgeChannel::PersonalQq, true);
        let report =
            collect_local_diagnostics_with_env(&state, DesktopLocale::Ja, 50_000, |_| false);
        assert_eq!(
            report.overall_health,
            DiagnosticHealthStatus::ActionRequired
        );
        let qq = report
            .local_bridges
            .iter()
            .find(|b| b.channel == LocalBridgeChannel::PersonalQq)
            .unwrap();
        assert_eq!(qq.state, BridgeChannelState::Revoked);
        assert_eq!(qq.health, DiagnosticHealthStatus::ActionRequired);
    }
}
