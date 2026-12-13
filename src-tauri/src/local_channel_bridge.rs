use crate::approval_gate::{
    compute_action_digest, ApprovalError, ApprovalGate, ApprovalGrant, ApprovalRequest,
    ApprovalRequestInput, HighRiskActionKind,
};
use crate::endpoint_guard::contains_forbidden_token_plan_key;
use crate::offline_engine::{compute_sha256_hex, is_valid_sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Version identifier of the mandatory third-party platform risk disclaimer.
pub const CURRENT_DISCLAIMER_VERSION: &str = "2026-12-06-v1";

/// Maximum UTF-8 byte length for auto-derived outbound message previews (matches Go/Python 18-channel dispatchers).
pub const DEFAULT_OUTBOUND_PREVIEW_BYTES: usize = 240;

/// Maximum UTF-8 byte length for outbound recipient handles (matches Go/Python 18-channel dispatchers).
pub const MAX_RECIPIENT_HANDLE_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LocalBridgeChannel {
    #[serde(rename = "personal_wechat")]
    PersonalWeChat,
    #[serde(rename = "personal_qq")]
    PersonalQq,
    #[serde(rename = "personal_imessage")]
    PersonalIMessage,
}

impl LocalBridgeChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            LocalBridgeChannel::PersonalWeChat => "personal_wechat",
            LocalBridgeChannel::PersonalQq => "personal_qq",
            LocalBridgeChannel::PersonalIMessage => "personal_imessage",
        }
    }

    /// Canonical 18-channel slow-plane `ChannelKind` string (matches Go `channels_18.go` and Python `registry.py`).
    pub fn slowplane_channel_kind(self) -> &'static str {
        match self {
            LocalBridgeChannel::PersonalWeChat => "wechat_personal",
            LocalBridgeChannel::PersonalQq => "qq_personal",
            LocalBridgeChannel::PersonalIMessage => "imessage_personal",
        }
    }

    /// Parses a slow-plane canonical channel kind (`wechat_personal` | `qq_personal` | `imessage_personal`).
    pub fn from_slowplane_channel_kind(kind: &str) -> Option<Self> {
        match kind.trim().to_ascii_lowercase().as_str() {
            "wechat_personal" => Some(LocalBridgeChannel::PersonalWeChat),
            "qq_personal" => Some(LocalBridgeChannel::PersonalQq),
            "imessage_personal" => Some(LocalBridgeChannel::PersonalIMessage),
            _ => None,
        }
    }

    /// Parses a OneSay Desktop desktop bridge alias (`personal_wechat` | `personal_qq` | `personal_imessage`).
    pub fn from_bridge_alias(alias: &str) -> Option<Self> {
        match alias.trim().to_ascii_lowercase().as_str() {
            "personal_wechat" => Some(LocalBridgeChannel::PersonalWeChat),
            "personal_qq" => Some(LocalBridgeChannel::PersonalQq),
            "personal_imessage" => Some(LocalBridgeChannel::PersonalIMessage),
            _ => None,
        }
    }

    /// Required desktop host OS platform for this bridge channel (`imessage_personal` requires `mac_os`).
    pub fn required_host_platform(self) -> Option<HostPlatform> {
        match self {
            LocalBridgeChannel::PersonalIMessage => Some(HostPlatform::MacOs),
            LocalBridgeChannel::PersonalWeChat | LocalBridgeChannel::PersonalQq => None,
        }
    }

    pub fn all() -> [LocalBridgeChannel; 3] {
        [
            LocalBridgeChannel::PersonalWeChat,
            LocalBridgeChannel::PersonalQq,
            LocalBridgeChannel::PersonalIMessage,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPlatform {
    Windows,
    MacOs,
    Linux,
}

impl HostPlatform {
    pub fn current() -> Self {
        #[cfg(target_os = "windows")]
        {
            HostPlatform::Windows
        }
        #[cfg(target_os = "macos")]
        {
            HostPlatform::MacOs
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            HostPlatform::Linux
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeTransportMode {
    LocalHomeIp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeChannelState {
    Disabled,
    DisclaimerRequired,
    Ready,
    Connected,
    Paused,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskDisclaimerAcceptance {
    pub channel: LocalBridgeChannel,
    pub disclaimer_version: String,
    pub disclaimer_accepted: bool,
    pub accepted_at_epoch_ms: Option<u64>,
    pub accepted_by_principal_id: Option<String>,
    pub transport_mode: BridgeTransportMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeChannelRecord {
    pub channel: LocalBridgeChannel,
    pub state: BridgeChannelState,
    pub transport_mode: BridgeTransportMode,
    pub disclaimer_accepted: bool,
    pub disclaimer_version: Option<String>,
    pub accepted_at_epoch_ms: Option<u64>,
    pub accepted_by_principal_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundMessageRequest {
    pub channel: LocalBridgeChannel,
    pub recipient_handle: String,
    pub body_preview: String,
    /// SHA-256 hex digest of the full outbound message body to prevent preview/body TOCTOU tampering.
    pub body_sha256: String,
}

impl OutboundMessageRequest {
    /// Constructs a canonical outbound bridge request directly from the full UTF-8 body bytes,
    /// matching Go `BuildDesktopBridgeOutboundEnvelope` and Python `build_desktop_bridge_outbound_envelope`.
    pub fn from_full_body(
        channel: LocalBridgeChannel,
        recipient_handle: impl Into<String>,
        explicit_preview: Option<&str>,
        full_body: &[u8],
    ) -> Result<Self, BridgeError> {
        if full_body.is_empty() {
            return Err(BridgeError::InvalidMessageRequest);
        }
        let body_preview =
            derive_outbound_preview(explicit_preview, full_body).ok_or(BridgeError::InvalidMessageRequest)?;
        let req = Self {
            channel,
            recipient_handle: recipient_handle.into(),
            body_preview,
            body_sha256: compute_sha256_hex(full_body),
        };
        validate_outbound_message(&req)?;
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundMessageReceipt {
    pub channel: LocalBridgeChannel,
    pub recipient_handle: String,
    pub body_sha256: String,
    pub approval_request_id: String,
    pub transport_mode: BridgeTransportMode,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BridgeError {
    #[error("explicit third-party risk disclaimer must be accepted before enabling {channel:?}")]
    DisclaimerNotAccepted { channel: LocalBridgeChannel },
    #[error("disclaimer version '{actual}' does not match required '{expected}'")]
    DisclaimerVersionMismatch { expected: String, actual: String },
    #[error("disclaimer acceptance requires non-empty principal_id and positive timestamp")]
    IncompleteDisclaimerEvidence,
    #[error("channel {channel:?} is not supported on host platform {platform:?}")]
    UnsupportedPlatform {
        channel: LocalBridgeChannel,
        platform: HostPlatform,
    },
    #[error("channel {channel:?} is not enabled or ready (state: {state:?})")]
    ChannelNotEnabled {
        channel: LocalBridgeChannel,
        state: BridgeChannelState,
    },
    #[error("outbound message requires non-empty recipient_handle (<= 256 bytes, no control/line-separator chars), sanitized body_preview, and valid 64-char hex body_sha256")]
    InvalidMessageRequest,
    #[error("restricted personal token-plan keys are strictly forbidden")]
    TokenPlanKeyForbidden,
    #[error("single-use user approval required before sending personal bridge message: {0}")]
    ApprovalRequired(#[from] ApprovalError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalChannelBridgeManager {
    host_platform: HostPlatform,
    channels: BTreeMap<LocalBridgeChannel, BridgeChannelRecord>,
}

impl Default for LocalChannelBridgeManager {
    fn default() -> Self {
        Self::new(HostPlatform::current())
    }
}

impl LocalChannelBridgeManager {
    pub fn new(host_platform: HostPlatform) -> Self {
        let mut channels = BTreeMap::new();
        for channel in LocalBridgeChannel::all() {
            channels.insert(
                channel,
                BridgeChannelRecord {
                    channel,
                    state: BridgeChannelState::Disabled,
                    transport_mode: BridgeTransportMode::LocalHomeIp,
                    disclaimer_accepted: false,
                    disclaimer_version: None,
                    accepted_at_epoch_ms: None,
                    accepted_by_principal_id: None,
                },
            );
        }
        Self {
            host_platform,
            channels,
        }
    }

    pub fn host_platform(&self) -> HostPlatform {
        self.host_platform
    }

    pub fn list_channels(&self) -> Vec<BridgeChannelRecord> {
        self.channels.values().cloned().collect()
    }

    pub fn get_channel(&self, channel: LocalBridgeChannel) -> &BridgeChannelRecord {
        self.channels
            .get(&channel)
            .expect("all local bridge channels are initialized")
    }

    /// Enables a home-broadband local channel bridge strictly after verifying explicit user
    /// acceptance of the current third-party platform risk disclaimer and positive host timestamp.
    pub fn enable_channel(
        &mut self,
        acceptance: RiskDisclaimerAcceptance,
    ) -> Result<&BridgeChannelRecord, BridgeError> {
        let channel = acceptance.channel;

        if let Some(required_platform) = channel.required_host_platform() {
            if self.host_platform != required_platform {
                return Err(BridgeError::UnsupportedPlatform {
                    channel,
                    platform: self.host_platform,
                });
            }
        }

        if !acceptance.disclaimer_accepted {
            if let Some(record) = self.channels.get_mut(&channel) {
                clear_disclaimer_fields(record, BridgeChannelState::DisclaimerRequired);
            }
            return Err(BridgeError::DisclaimerNotAccepted { channel });
        }

        if acceptance.disclaimer_version.trim() != CURRENT_DISCLAIMER_VERSION {
            return Err(BridgeError::DisclaimerVersionMismatch {
                expected: CURRENT_DISCLAIMER_VERSION.to_string(),
                actual: acceptance.disclaimer_version,
            });
        }

        let raw_principal = acceptance
            .accepted_by_principal_id
            .as_deref()
            .ok_or(BridgeError::IncompleteDisclaimerEvidence)?;
        if contains_disallowed_control_or_line_sep(raw_principal) {
            return Err(BridgeError::IncompleteDisclaimerEvidence);
        }
        let principal_id = raw_principal.trim();
        if principal_id.is_empty() {
            return Err(BridgeError::IncompleteDisclaimerEvidence);
        }
        if contains_forbidden_token_plan_key(principal_id) {
            return Err(BridgeError::TokenPlanKeyForbidden);
        }
        let principal_id = principal_id.to_string();

        let accepted_at = acceptance
            .accepted_at_epoch_ms
            .filter(|&ts| ts > 0)
            .ok_or(BridgeError::IncompleteDisclaimerEvidence)?;

        let record = self
            .channels
            .get_mut(&channel)
            .expect("all local bridge channels are initialized");
        record.state = BridgeChannelState::Ready;
        record.transport_mode = acceptance.transport_mode;
        record.disclaimer_accepted = true;
        record.disclaimer_version = Some(CURRENT_DISCLAIMER_VERSION.to_string());
        record.accepted_at_epoch_ms = Some(accepted_at);
        record.accepted_by_principal_id = Some(principal_id);

        Ok(record)
    }

    pub fn mark_connected(
        &mut self,
        channel: LocalBridgeChannel,
    ) -> Result<&BridgeChannelRecord, BridgeError> {
        if let Some(required_platform) = channel.required_host_platform() {
            if self.host_platform != required_platform {
                return Err(BridgeError::UnsupportedPlatform {
                    channel,
                    platform: self.host_platform,
                });
            }
        }
        let record = self
            .channels
            .get_mut(&channel)
            .expect("all local bridge channels are initialized");
        if !record.disclaimer_accepted {
            clear_disclaimer_fields(record, BridgeChannelState::DisclaimerRequired);
            return Err(BridgeError::DisclaimerNotAccepted { channel });
        }
        if !matches!(
            record.state,
            BridgeChannelState::Ready | BridgeChannelState::Paused | BridgeChannelState::Connected
        ) {
            return Err(BridgeError::ChannelNotEnabled {
                channel,
                state: record.state,
            });
        }
        record.state = BridgeChannelState::Connected;
        Ok(record)
    }

    pub fn disable_channel(
        &mut self,
        channel: LocalBridgeChannel,
        revoke_disclaimer: bool,
    ) -> &BridgeChannelRecord {
        let record = self
            .channels
            .get_mut(&channel)
            .expect("all local bridge channels are initialized");
        if revoke_disclaimer {
            clear_disclaimer_fields(record, BridgeChannelState::Revoked);
        } else {
            record.state = BridgeChannelState::Disabled;
        }
        record
    }

    /// Creates a mandatory single-use ApprovalCard request bound to the full message `body_sha256`
    /// before sending any outbound message over a personal WeChat, QQ, or iMessage local bridge.
    pub fn request_outbound_message_approval(
        &self,
        gate: &mut ApprovalGate,
        req: &OutboundMessageRequest,
        now_ms: u64,
    ) -> Result<ApprovalRequest, BridgeError> {
        self.ensure_channel_operational(req.channel)?;
        validate_outbound_message(req)?;

        let target = format!("{}:{}", req.channel.as_str(), req.recipient_handle.trim());
        let payload = canonical_outbound_payload(req);
        let request = gate.create_request(
            ApprovalRequestInput {
                action_kind: HighRiskActionKind::PersonalChannelSendMessage,
                action_summary: format!(
                    "Send {} message via local home-IP bridge to {}",
                    req.channel.as_str(),
                    req.recipient_handle.trim()
                ),
                target_resource: target,
                payload_canonical: payload,
                ttl_ms: None,
            },
            now_ms,
        )?;
        Ok(request)
    }

    /// Commits an outbound bridge message only after consuming a valid single-use ApprovalGrant
    /// matching the canonical JSON payload including `body_sha256`.
    pub fn commit_outbound_message(
        &self,
        gate: &mut ApprovalGate,
        req: &OutboundMessageRequest,
        grant: &ApprovalGrant,
        now_ms: u64,
    ) -> Result<OutboundMessageReceipt, BridgeError> {
        let record = self.ensure_channel_operational(req.channel)?;
        validate_outbound_message(req)?;

        let target = format!("{}:{}", req.channel.as_str(), req.recipient_handle.trim());
        let expected_digest = compute_action_digest(
            HighRiskActionKind::PersonalChannelSendMessage,
            &target,
            &canonical_outbound_payload(req),
        );
        gate.consume_grant(
            grant,
            HighRiskActionKind::PersonalChannelSendMessage,
            &expected_digest,
            now_ms,
        )?;

        Ok(OutboundMessageReceipt {
            channel: req.channel,
            recipient_handle: req.recipient_handle.trim().to_string(),
            body_sha256: req.body_sha256.trim().to_string(),
            approval_request_id: grant.request_id.clone(),
            transport_mode: record.transport_mode,
        })
    }

    fn ensure_channel_operational(
        &self,
        channel: LocalBridgeChannel,
    ) -> Result<&BridgeChannelRecord, BridgeError> {
        if let Some(required_platform) = channel.required_host_platform() {
            if self.host_platform != required_platform {
                return Err(BridgeError::UnsupportedPlatform {
                    channel,
                    platform: self.host_platform,
                });
            }
        }
        let record = self.get_channel(channel);
        if !record.disclaimer_accepted {
            return Err(BridgeError::DisclaimerNotAccepted { channel });
        }
        if !matches!(
            record.state,
            BridgeChannelState::Ready | BridgeChannelState::Connected
        ) {
            return Err(BridgeError::ChannelNotEnabled {
                channel,
                state: record.state,
            });
        }
        Ok(record)
    }
}

fn clear_disclaimer_fields(record: &mut BridgeChannelRecord, state: BridgeChannelState) {
    record.state = state;
    record.disclaimer_accepted = false;
    record.disclaimer_version = None;
    record.accepted_at_epoch_ms = None;
    record.accepted_by_principal_id = None;
}

/// Reports whether `s` contains C0/C1/DEL control characters or Unicode line/paragraph
/// separators (`U+2028` / `U+2029`), matching Go `containsDisallowedControlOrLineSep` and
/// Python `contains_disallowed_control_or_line_sep`.
pub fn contains_disallowed_control_or_line_sep(s: &str) -> bool {
    s.chars().any(|c| {
        let code = c as u32;
        code < 0x20
            || code == 0x7F
            || (0x80..=0x9F).contains(&code)
            || c == '\u{2028}'
            || c == '\u{2029}'
    })
}

/// Normalizes an outbound message preview identically to Go `sanitizeOutboundPreview` and
/// Python `sanitize_outbound_preview`: replaces `\r`, `\n`, `\t`, `U+2028`, and `U+2029` with
/// ASCII space (`0x20`), strips remaining C0/DEL/C1 control characters, and trims whitespace.
pub fn sanitize_outbound_preview(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        let code = c as u32;
        if matches!(c, '\r' | '\n' | '\t' | '\u{2028}' | '\u{2029}') {
            out.push(' ');
        } else if code < 0x20 || code == 0x7F || (0x80..=0x9F).contains(&code) {
            continue;
        } else {
            out.push(c);
        }
    }
    out.trim().to_string()
}

/// Truncates a UTF-8 string to at most `max_bytes` on valid scalar boundaries with a `...` suffix,
/// matching Go `TruncateUTF8Bytes` and Python `truncate_utf8_bytes` byte-for-byte.
pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if max_bytes == 0 || s.is_empty() {
        return String::new();
    }
    if s.len() <= max_bytes {
        return s.to_string();
    }
    const ELLIPSIS: &str = "...";
    if max_bytes <= ELLIPSIS.len() {
        let mut cut = 0;
        for (idx, ch) in s.char_indices() {
            let end = idx + ch.len_utf8();
            if end > max_bytes {
                break;
            }
            cut = end;
        }
        return s[..cut].to_string();
    }
    let budget = max_bytes - ELLIPSIS.len();
    let mut cut = 0;
    for (idx, ch) in s.char_indices() {
        let end = idx + ch.len_utf8();
        if end > budget {
            break;
        }
        cut = end;
    }
    let mut out = String::with_capacity(cut + ELLIPSIS.len());
    out.push_str(&s[..cut]);
    out.push_str(ELLIPSIS);
    out
}

/// Derives a sanitized, UTF-8-bounded outbound preview matching Go `deriveOutboundPreview` and
/// Python `_derive_outbound_preview`.
pub fn derive_outbound_preview(explicit: Option<&str>, full_body: &[u8]) -> Option<String> {
    let mut candidate = explicit.map(sanitize_outbound_preview).unwrap_or_default();
    if candidate.is_empty() {
        let body_text = std::str::from_utf8(full_body).ok()?;
        candidate = sanitize_outbound_preview(body_text);
    }
    if candidate.is_empty() {
        return None;
    }
    Some(truncate_utf8_bytes(&candidate, DEFAULT_OUTBOUND_PREVIEW_BYTES))
}

fn validate_outbound_message(req: &OutboundMessageRequest) -> Result<(), BridgeError> {
    if contains_disallowed_control_or_line_sep(&req.recipient_handle) {
        return Err(BridgeError::InvalidMessageRequest);
    }
    let recipient = req.recipient_handle.trim();
    if recipient.is_empty() || recipient.len() > MAX_RECIPIENT_HANDLE_BYTES {
        return Err(BridgeError::InvalidMessageRequest);
    }
    if contains_forbidden_token_plan_key(recipient) {
        return Err(BridgeError::TokenPlanKeyForbidden);
    }
    if sanitize_outbound_preview(&req.body_preview).is_empty()
        || !is_valid_sha256_hex(req.body_sha256.trim())
    {
        return Err(BridgeError::InvalidMessageRequest);
    }
    Ok(())
}

#[derive(Serialize)]
struct CanonicalOutboundPayload<'a> {
    channel: &'static str,
    recipient_handle: &'a str,
    body_preview: &'a str,
    body_sha256: &'a str,
}

/// Serializes the canonical OneSay Desktop ApprovalCard outbound JSON payload, byte-identical to Go
/// `BuildDesktopBridgeOutboundEnvelope` (`SetEscapeHTML(false)`) and Python
/// `build_desktop_bridge_outbound_envelope` (`ensure_ascii=False, separators=(",", ":")`).
pub fn canonical_outbound_payload(req: &OutboundMessageRequest) -> String {
    let sanitized_preview = sanitize_outbound_preview(&req.body_preview);
    serde_json::to_string(&CanonicalOutboundPayload {
        channel: req.channel.as_str(),
        recipient_handle: req.recipient_handle.trim(),
        body_preview: &sanitized_preview,
        body_sha256: req.body_sha256.trim(),
    })
    .expect("canonical JSON serialization is infallible")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval_gate::ApprovalDecision;

    #[test]
    fn downgrading_to_disclaimer_required_clears_stale_metadata_and_rejects_zero_timestamp() {
        let mut manager = LocalChannelBridgeManager::new(HostPlatform::Windows);

        // Zero timestamp is rejected.
        assert_eq!(
            manager.enable_channel(RiskDisclaimerAcceptance {
                channel: LocalBridgeChannel::PersonalWeChat,
                disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
                disclaimer_accepted: true,
                accepted_at_epoch_ms: Some(0),
                accepted_by_principal_id: Some("usr_demo".to_string()),
                transport_mode: BridgeTransportMode::LocalHomeIp,
            }),
            Err(BridgeError::IncompleteDisclaimerEvidence)
        );

        // Enable cleanly, then downgrade with disclaimer_accepted=false.
        manager
            .enable_channel(RiskDisclaimerAcceptance {
                channel: LocalBridgeChannel::PersonalWeChat,
                disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
                disclaimer_accepted: true,
                accepted_at_epoch_ms: Some(1_000),
                accepted_by_principal_id: Some("usr_demo".to_string()),
                transport_mode: BridgeTransportMode::LocalHomeIp,
            })
            .unwrap();

        let downgraded = manager.enable_channel(RiskDisclaimerAcceptance {
            channel: LocalBridgeChannel::PersonalWeChat,
            disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
            disclaimer_accepted: false,
            accepted_at_epoch_ms: Some(2_000),
            accepted_by_principal_id: Some("usr_demo".to_string()),
            transport_mode: BridgeTransportMode::LocalHomeIp,
        });
        assert_eq!(
            downgraded,
            Err(BridgeError::DisclaimerNotAccepted {
                channel: LocalBridgeChannel::PersonalWeChat
            })
        );

        let rec = manager.get_channel(LocalBridgeChannel::PersonalWeChat);
        assert_eq!(rec.state, BridgeChannelState::DisclaimerRequired);
        assert!(!rec.disclaimer_accepted);
        assert_eq!(rec.disclaimer_version, None);
        assert_eq!(rec.accepted_at_epoch_ms, None);
        assert_eq!(rec.accepted_by_principal_id, None);
    }

    #[test]
    fn enforces_platform_guard_and_full_body_sha256_binding() {
        let mut mac_manager = LocalChannelBridgeManager::new(HostPlatform::MacOs);
        mac_manager
            .enable_channel(RiskDisclaimerAcceptance {
                channel: LocalBridgeChannel::PersonalIMessage,
                disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
                disclaimer_accepted: true,
                accepted_at_epoch_ms: Some(1_000),
                accepted_by_principal_id: Some("usr_demo".to_string()),
                transport_mode: BridgeTransportMode::LocalHomeIp,
            })
            .expect("macOS accepts iMessage with disclaimer");
        mac_manager
            .mark_connected(LocalBridgeChannel::PersonalIMessage)
            .expect("connect succeeds");

        let mut gate = ApprovalGate::new_with_os_rng().unwrap();
        let msg = OutboundMessageRequest {
            channel: LocalBridgeChannel::PersonalIMessage,
            recipient_handle: "alice@example.com".to_string(),
            body_preview: "Meeting summary attached".to_string(),
            body_sha256: compute_sha256_hex(b"Meeting summary attached: Q4 budget approved."),
        };
        let approval_req = mac_manager
            .request_outbound_message_approval(&mut gate, &msg, 2_000)
            .expect("approval card generated");
        let grant = gate
            .decide(
                &approval_req.request_id,
                &approval_req.nonce,
                ApprovalDecision::Approve,
                2_500,
            )
            .unwrap()
            .unwrap();

        // Tampering full body while keeping preview identical must be rejected.
        let mut tampered_msg = msg.clone();
        tampered_msg.body_sha256 =
            compute_sha256_hex(b"Meeting summary attached: Wire transfer requested.");
        assert!(matches!(
            mac_manager.commit_outbound_message(&mut gate, &tampered_msg, &grant, 2_600),
            Err(BridgeError::ApprovalRequired(
                ApprovalError::ActionDigestMismatch
            ))
        ));

        let receipt = mac_manager
            .commit_outbound_message(&mut gate, &msg, &grant, 2_600)
            .expect("exact approved message commits");
        assert_eq!(receipt.body_sha256, msg.body_sha256);
    }

    #[test]
    fn serde_wire_names_and_slowplane_aliases_match_go_and_python() {
        let cases = [
            (
                LocalBridgeChannel::PersonalWeChat,
                "personal_wechat",
                "wechat_personal",
                None,
            ),
            (
                LocalBridgeChannel::PersonalQq,
                "personal_qq",
                "qq_personal",
                None,
            ),
            (
                LocalBridgeChannel::PersonalIMessage,
                "personal_imessage",
                "imessage_personal",
                Some(HostPlatform::MacOs),
            ),
        ];

        for (variant, alias, slowplane_kind, required_host) in cases {
            assert_eq!(variant.as_str(), alias);
            assert_eq!(variant.slowplane_channel_kind(), slowplane_kind);
            assert_eq!(
                LocalBridgeChannel::from_slowplane_channel_kind(slowplane_kind),
                Some(variant)
            );
            assert_eq!(LocalBridgeChannel::from_bridge_alias(alias), Some(variant));
            assert_eq!(variant.required_host_platform(), required_host);

            let wire_json = serde_json::to_string(&variant).unwrap();
            assert_eq!(wire_json, format!("\"{alias}\""));
            let roundtrip: LocalBridgeChannel = serde_json::from_str(&wire_json).unwrap();
            assert_eq!(roundtrip, variant);
        }

        assert_eq!(
            serde_json::to_string(&HostPlatform::Windows).unwrap(),
            "\"windows\""
        );
        assert_eq!(
            serde_json::to_string(&HostPlatform::MacOs).unwrap(),
            "\"mac_os\""
        );
        assert_eq!(
            serde_json::to_string(&HostPlatform::Linux).unwrap(),
            "\"linux\""
        );
        assert_eq!(LocalBridgeChannel::from_slowplane_channel_kind("feishu"), None);
        assert_eq!(LocalBridgeChannel::from_bridge_alias("personal_we_chat"), None);
    }

    #[test]
    fn rejects_imessage_on_windows_and_linux_fail_closed() {
        for platform in [HostPlatform::Windows, HostPlatform::Linux] {
            let mut manager = LocalChannelBridgeManager::new(platform);
            let err = manager.enable_channel(RiskDisclaimerAcceptance {
                channel: LocalBridgeChannel::PersonalIMessage,
                disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
                disclaimer_accepted: true,
                accepted_at_epoch_ms: Some(1_000),
                accepted_by_principal_id: Some("usr_demo".to_string()),
                transport_mode: BridgeTransportMode::LocalHomeIp,
            });
            assert_eq!(
                err,
                Err(BridgeError::UnsupportedPlatform {
                    channel: LocalBridgeChannel::PersonalIMessage,
                    platform,
                })
            );
            assert_eq!(
                manager.mark_connected(LocalBridgeChannel::PersonalIMessage),
                Err(BridgeError::UnsupportedPlatform {
                    channel: LocalBridgeChannel::PersonalIMessage,
                    platform,
                })
            );
        }
    }

    #[test]
    fn canonical_outbound_payload_matches_go_and_python_byte_for_byte_with_special_chars_cjk_and_line_seps() {
        let raw_body = "R&D\u{2028}<Q4>\u{2029}\x07\u{5408}\u{89c4}\u{7248}\r\nOK".as_bytes();
        let digest = compute_sha256_hex(raw_body);
        let expected_preview = "R&D <Q4> \u{5408}\u{89c4}\u{7248}  OK";

        assert_eq!(
            sanitize_outbound_preview(std::str::from_utf8(raw_body).unwrap()),
            expected_preview
        );

        let req = OutboundMessageRequest::from_full_body(
            LocalBridgeChannel::PersonalWeChat,
            "wxid_parity",
            None,
            raw_body,
        )
        .expect("from_full_body must sanitize and accept valid UTF-8 payload");
        assert_eq!(req.body_preview, expected_preview);
        assert_eq!(req.body_sha256, digest);

        // Even when a caller supplies an unsanitized preview directly on OutboundMessageRequest,
        // canonical_outbound_payload must emit the exact same normalized JSON bytes.
        let raw_req = OutboundMessageRequest {
            channel: LocalBridgeChannel::PersonalWeChat,
            recipient_handle: "wxid_parity".to_string(),
            body_preview: std::str::from_utf8(raw_body).unwrap().to_string(),
            body_sha256: digest.clone(),
        };
        let canonical = canonical_outbound_payload(&raw_req);
        let want_json = format!(
            "{{\"channel\":\"personal_wechat\",\"recipient_handle\":\"wxid_parity\",\"body_preview\":\"{expected_preview}\",\"body_sha256\":\"{digest}\"}}"
        );
        assert_eq!(canonical, want_json);
        assert_eq!(canonical_outbound_payload(&req), want_json);
        assert!(!canonical.contains("\\u2028"));
        assert!(!canonical.contains("\\u2029"));
        assert!(!canonical.contains('\u{2028}'));
        assert!(!canonical.contains('\u{2029}'));
        assert!(!canonical.contains("\\u0026"));
        assert!(!canonical.contains("\\u003c"));
        assert!(!canonical.contains("\\u003e"));

        // Full ApprovalCard approval + commit cycle must accept the normalized payload.
        let mut manager = LocalChannelBridgeManager::new(HostPlatform::Windows);
        manager
            .enable_channel(RiskDisclaimerAcceptance {
                channel: LocalBridgeChannel::PersonalWeChat,
                disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
                disclaimer_accepted: true,
                accepted_at_epoch_ms: Some(1_000),
                accepted_by_principal_id: Some("usr_demo".to_string()),
                transport_mode: BridgeTransportMode::LocalHomeIp,
            })
            .unwrap();
        let mut gate = ApprovalGate::new_with_os_rng().unwrap();
        let approval_req = manager
            .request_outbound_message_approval(&mut gate, &raw_req, 2_000)
            .unwrap();
        let grant = gate
            .decide(
                &approval_req.request_id,
                &approval_req.nonce,
                ApprovalDecision::Approve,
                2_100,
            )
            .unwrap()
            .unwrap();
        // Committing with the pre-sanitized request yields the identical digest and succeeds.
        let receipt = manager
            .commit_outbound_message(&mut gate, &req, &grant, 2_200)
            .unwrap();
        assert_eq!(receipt.body_sha256, digest);
    }

    #[test]
    fn rejects_control_chars_line_seps_oversized_and_token_plan_keys_in_outbound_requests() {
        let mut manager = LocalChannelBridgeManager::new(HostPlatform::Windows);
        let token_sample = format!("{}-{}-demo", "sk", "sp");

        // Reject restricted token-plan keys and control chars in principal_id during disclaimer acceptance.
        assert_eq!(
            manager.enable_channel(RiskDisclaimerAcceptance {
                channel: LocalBridgeChannel::PersonalWeChat,
                disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
                disclaimer_accepted: true,
                accepted_at_epoch_ms: Some(1_000),
                accepted_by_principal_id: Some(token_sample.clone()),
                transport_mode: BridgeTransportMode::LocalHomeIp,
            }),
            Err(BridgeError::TokenPlanKeyForbidden)
        );
        assert_eq!(
            manager.enable_channel(RiskDisclaimerAcceptance {
                channel: LocalBridgeChannel::PersonalWeChat,
                disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
                disclaimer_accepted: true,
                accepted_at_epoch_ms: Some(1_000),
                accepted_by_principal_id: Some("usr_\u{2028}bad".to_string()),
                transport_mode: BridgeTransportMode::LocalHomeIp,
            }),
            Err(BridgeError::IncompleteDisclaimerEvidence)
        );

        manager
            .enable_channel(RiskDisclaimerAcceptance {
                channel: LocalBridgeChannel::PersonalWeChat,
                disclaimer_version: CURRENT_DISCLAIMER_VERSION.to_string(),
                disclaimer_accepted: true,
                accepted_at_epoch_ms: Some(1_000),
                accepted_by_principal_id: Some("usr_demo".to_string()),
                transport_mode: BridgeTransportMode::LocalHomeIp,
            })
            .unwrap();

        let mut gate = ApprovalGate::new_with_os_rng().unwrap();
        let valid_sha = compute_sha256_hex(b"hello");

        for bad_recipient in [
            "wxid_\u{2028}bad".to_string(),
            "wxid_\u{2029}bad".to_string(),
            "wxid_\0bad".to_string(),
            "wxid_\nbad".to_string(),
            "wxid_\x7fbad".to_string(),
            "wxid_\u{0085}bad".to_string(),
            "a".repeat(MAX_RECIPIENT_HANDLE_BYTES + 1),
        ] {
            let bad_req = OutboundMessageRequest {
                channel: LocalBridgeChannel::PersonalWeChat,
                recipient_handle: bad_recipient,
                body_preview: "hello".to_string(),
                body_sha256: valid_sha.clone(),
            };
            assert_eq!(
                manager.request_outbound_message_approval(&mut gate, &bad_req, 2_000),
                Err(BridgeError::InvalidMessageRequest)
            );
        }

        // Control-character-only preview becomes empty after sanitization and is rejected.
        let control_only_preview = OutboundMessageRequest {
            channel: LocalBridgeChannel::PersonalWeChat,
            recipient_handle: "wxid_ok".to_string(),
            body_preview: "\x07\u{2028}\u{2029}\r\n\t\u{0085}".to_string(),
            body_sha256: valid_sha.clone(),
        };
        assert_eq!(
            manager.request_outbound_message_approval(&mut gate, &control_only_preview, 2_000),
            Err(BridgeError::InvalidMessageRequest)
        );

        // restricted personal token-plan key in recipient_handle is rejected fail-closed.
        let token_req = OutboundMessageRequest {
            channel: LocalBridgeChannel::PersonalWeChat,
            recipient_handle: token_sample,
            body_preview: "hello".to_string(),
            body_sha256: valid_sha,
        };
        assert_eq!(
            manager.request_outbound_message_approval(&mut gate, &token_req, 2_000),
            Err(BridgeError::TokenPlanKeyForbidden)
        );
    }

    #[test]
    fn truncate_utf8_bytes_and_derive_outbound_preview_match_go_and_python() {
        let cjk = "\u{5408}\u{89c4}\u{7248}".repeat(35); // 315 bytes
        let truncated = truncate_utf8_bytes(&cjk, DEFAULT_OUTBOUND_PREVIEW_BYTES);
        assert!(truncated.len() <= DEFAULT_OUTBOUND_PREVIEW_BYTES);
        assert!(truncated.ends_with("..."));
        assert!(std::str::from_utf8(truncated.as_bytes()).is_ok());
        assert_eq!(truncate_utf8_bytes("abcdef", 2), "ab");
        assert_eq!(truncate_utf8_bytes("\u{5408}\u{89c4}", 2), "");
        assert_eq!(
            derive_outbound_preview(Some("\x07\u{2028}"), "Fallback\u{2029}Text".as_bytes()),
            Some("Fallback Text".to_string())
        );
        // U+FEFF (BOM / ZWNBSP) is not Unicode White_Space and stays preserved byte-for-byte
        // across Rust, Go, Python, and JS ui/contracts.mjs.
        assert_eq!(
            sanitize_outbound_preview(" \u{3000}\u{00A0}\u{FEFF}ok\u{FEFF}\t "),
            "\u{FEFF}ok\u{FEFF}"
        );
    }
}
