// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// The clock approval expiry is measured on (approval-gate-monotonic, tracker DR-230): a monotonic clock, so no decision rests on
/// the device's settable wall clock ("zero client-clock expiry refusals"). The epoch fields of `ApprovalRequest` and
/// `ApprovalGrant` are for display only and are never compared. Tests inject their own clock.
pub trait ApprovalClock: Send + Sync + std::fmt::Debug {
    /// Time elapsed since this clock's fixed origin; it never moves backwards and ignores wall-clock changes.
    fn elapsed(&self) -> Duration;
}

/// The production approval clock: `std::time::Instant` from the gate's creation. On macOS `Instant` does not advance while the
/// machine sleeps, so an open card's time does not run during sleep.
#[derive(Debug)]
pub struct MonotonicApprovalClock {
    origin: Instant,
}

impl MonotonicApprovalClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for MonotonicApprovalClock {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalClock for MonotonicApprovalClock {
    fn elapsed(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// Default single-use approval validity window (60 seconds).
pub const DEFAULT_APPROVAL_TTL_MS: u64 = 60_000;
/// Hard ceiling on single-use approval lifetime (5 minutes); approvals never last indefinitely.
pub const MAX_APPROVAL_TTL_MS: u64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HighRiskActionKind {
    FileDelete,
    ShellCommand,
    BrowserAuthenticatedFormSubmit,
    PersonalChannelSendMessage,
    SensitiveWorkspaceMutation,
    ComputerUseObserve,
    ComputerUseInput,
}

impl HighRiskActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HighRiskActionKind::FileDelete => "file_delete",
            HighRiskActionKind::ShellCommand => "shell_command",
            HighRiskActionKind::BrowserAuthenticatedFormSubmit => {
                "browser_authenticated_form_submit"
            }
            HighRiskActionKind::PersonalChannelSendMessage => "personal_channel_send_message",
            HighRiskActionKind::SensitiveWorkspaceMutation => "sensitive_workspace_mutation",
            HighRiskActionKind::ComputerUseObserve => "computer_use_observe",
            HighRiskActionKind::ComputerUseInput => "computer_use_input",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    Consumed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequestInput {
    pub action_kind: HighRiskActionKind,
    pub action_summary: String,
    pub target_resource: String,
    pub payload_canonical: String,
    pub ttl_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub request_id: String,
    pub nonce: String,
    pub action_kind: HighRiskActionKind,
    pub action_summary: String,
    pub target_resource: String,
    pub action_digest_sha256: String,
    /// Wall-clock times for display only; never compared (DR-230).
    pub created_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
    /// Milliseconds left on the gate's monotonic clock when this copy was produced (`create_request`, `list_pending`), for the
    /// approval card's countdown; display only. The gate alone decides expiry.
    #[serde(default)]
    pub expires_in_ms: u64,
    pub status: ApprovalStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalGrant {
    pub request_id: String,
    pub nonce: String,
    pub action_kind: HighRiskActionKind,
    pub action_digest_sha256: String,
    /// Wall-clock times for display only; never compared (DR-230).
    pub approved_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ApprovalError {
    #[error("action_summary must not be empty")]
    EmptyActionSummary,
    #[error("target_resource must not be empty")]
    EmptyTargetResource,
    #[error("approval ttl_ms {ttl_ms} must be within 1..={max_ttl_ms}")]
    InvalidTtl { ttl_ms: u64, max_ttl_ms: u64 },
    #[error("timestamp overflow computing approval expiration")]
    TimestampOverflow,
    #[error("OS cryptographic entropy unavailable: {detail}")]
    EntropyUnavailable { detail: String },
    #[error("approval request '{request_id}' not found")]
    RequestNotFound { request_id: String },
    #[error("approval request '{request_id}' is already resolved with status {status:?}")]
    AlreadyResolved {
        request_id: String,
        status: ApprovalStatus,
    },
    #[error("approval request '{request_id}' expired and was automatically denied")]
    Expired { request_id: String },
    #[error("approval nonce mismatch")]
    NonceMismatch,
    #[error("approval nonce has already been consumed (replay blocked)")]
    ReplayBlocked,
    #[error("approval grant is not in Approved state (status: {status:?})")]
    NotApproved { status: ApprovalStatus },
    #[error("approval action digest or kind mismatch (TOCTOU modification blocked)")]
    ActionDigestMismatch,
}

/// The host's wall-clock time in milliseconds for display fields, never failing (approval-gate-monotonic r1b, DR-230): a clock set
/// before 1970 (or past `u64` milliseconds) shows 0, "unknown". No decision reads it, so it must not refuse anything either.
pub fn display_epoch_ms() -> u64 {
    display_epoch_ms_at(SystemTime::now())
}

/// `display_epoch_ms` for a given wall-clock reading (tests pass a time before 1970). It replaces the fallible
/// `current_epoch_ms`, retired in r1b with its last caller.
pub fn display_epoch_ms_at(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

/// Unicode bidirectional override/isolate/directional marks and invisible spoof codepoints
/// stripped from approval card display fields (aligned with `notifications.rs` and `webview_policy.rs`).
pub(crate) fn is_bidi_or_invisible_spoof(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

/// Strips Bidi/invisible spoofing codepoints and non-whitespace control characters from
/// multi-line approval summaries while preserving legitimate `\n` line breaks and `\t` tabs.
pub(crate) fn sanitize_approval_multiline_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else if matches!(ch, '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}') {
            out.push('\n');
        } else if ch == '\t' {
            out.push('\t');
        } else if ch.is_control() || is_bidi_or_invisible_spoof(ch) {
            continue;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Strips Bidi/invisible spoofing codepoints and control characters from single-line approval
/// fields (target resource, application display name, element label, parameter path), folding
/// line separators and tabs to spaces and trimming outer whitespace.
pub(crate) fn sanitize_approval_single_line_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push(' ');
        } else if matches!(ch, '\n' | '\t' | '\u{0085}' | '\u{2028}' | '\u{2029}') {
            out.push(' ');
        } else if ch.is_control() || is_bidi_or_invisible_spoof(ch) {
            continue;
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

/// Computes a deterministic, length-delimited SHA-256 digest binding an approval to the exact
/// high-risk action kind, target resource, and canonical JSON payload.
pub fn compute_action_digest(
    action_kind: HighRiskActionKind,
    target_resource: &str,
    payload_canonical: &str,
) -> String {
    let mut hasher = Sha256::new();
    let kind_bytes = action_kind.as_str().as_bytes();
    let target_bytes = target_resource.as_bytes();
    let payload_bytes = payload_canonical.as_bytes();

    hasher.update((kind_bytes.len() as u64).to_be_bytes());
    hasher.update(kind_bytes);
    hasher.update((target_bytes.len() as u64).to_be_bytes());
    hasher.update(target_bytes);
    hasher.update((payload_bytes.len() as u64).to_be_bytes());
    hasher.update(payload_bytes);

    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone)]
pub struct ApprovalGate {
    session_salt: [u8; 32],
    sequence: u64,
    requests: HashMap<String, ApprovalRequest>,
    consumed_nonces: HashSet<String>,
    clock: Arc<dyn ApprovalClock>,
    /// Each request's expiry on `clock` (DR-230); the request's epoch fields are display only.
    deadlines: HashMap<String, Duration>,
    /// Each request's creation sequence, for listing in creation order (r1b: numeric, not the id string).
    sequences: HashMap<String, u64>,
}

impl ApprovalGate {
    /// Initializes an approval gate with a 256-bit OS cryptographic random process salt, measuring expiry on the monotonic
    /// clock.
    pub fn new_with_os_rng() -> Result<Self, ApprovalError> {
        Self::new_with_os_rng_and_clock(Arc::new(MonotonicApprovalClock::new()))
    }

    /// As `new_with_os_rng`, with the clock expiry is measured on (tests inject a manual one).
    pub fn new_with_os_rng_and_clock(clock: Arc<dyn ApprovalClock>) -> Result<Self, ApprovalError> {
        let mut session_salt = [0u8; 32];
        getrandom::getrandom(&mut session_salt).map_err(|err| {
            ApprovalError::EntropyUnavailable {
                detail: err.to_string(),
            }
        })?;
        Ok(Self {
            session_salt,
            sequence: 0,
            requests: HashMap::new(),
            consumed_nonces: HashSet::new(),
            clock,
            deadlines: HashMap::new(),
            sequences: HashMap::new(),
        })
    }

    /// True once the request's monotonic deadline has passed (a request without one is treated as expired).
    fn is_past_deadline(&self, request_id: &str) -> bool {
        self.deadlines
            .get(request_id)
            .map_or(true, |deadline| self.clock.elapsed() > *deadline)
    }

    /// Milliseconds left before the request's monotonic deadline (0 once passed).
    fn remaining_ms(&self, request_id: &str) -> u64 {
        self.deadlines.get(request_id).map_or(0, |deadline| {
            u64::try_from(deadline.saturating_sub(self.clock.elapsed()).as_millis())
                .unwrap_or(u64::MAX)
        })
    }

    /// Creates a new pending ApprovalCard request with an unpredictable OS-random one-time nonce,
    /// bounded TTL, and immutable SHA-256 action digest. `now_ms` is the host's wall-clock time for the display fields and the
    /// nonce; the expiry is measured on the gate's monotonic clock.
    pub fn create_request(
        &mut self,
        input: ApprovalRequestInput,
        now_ms: u64,
    ) -> Result<ApprovalRequest, ApprovalError> {
        let summary_clean = sanitize_approval_multiline_text(&input.action_summary);
        let summary = summary_clean.trim();
        if summary.is_empty() {
            return Err(ApprovalError::EmptyActionSummary);
        }
        let target = sanitize_approval_single_line_text(&input.target_resource);
        if target.is_empty() {
            return Err(ApprovalError::EmptyTargetResource);
        }

        let ttl_ms = input.ttl_ms.unwrap_or(DEFAULT_APPROVAL_TTL_MS);
        if ttl_ms == 0 || ttl_ms > MAX_APPROVAL_TTL_MS {
            return Err(ApprovalError::InvalidTtl {
                ttl_ms,
                max_ttl_ms: MAX_APPROVAL_TTL_MS,
            });
        }

        // Display only (r1b): a wall-clock value never refuses, so the sum saturates.
        let expires_at_epoch_ms = now_ms.saturating_add(ttl_ms);
        let deadline = self
            .clock
            .elapsed()
            .checked_add(Duration::from_millis(ttl_ms))
            .ok_or(ApprovalError::TimestampOverflow)?;

        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(ApprovalError::TimestampOverflow)?;

        let action_digest_sha256 =
            compute_action_digest(input.action_kind, &target, &input.payload_canonical);
        let request_id = format!("apr_{:08}_{}", self.sequence, &action_digest_sha256[..12]);
        let nonce = self.derive_random_nonce(&request_id, &action_digest_sha256, now_ms)?;

        let request = ApprovalRequest {
            request_id: request_id.clone(),
            nonce,
            action_kind: input.action_kind,
            action_summary: summary.to_string(),
            target_resource: target,
            action_digest_sha256,
            created_at_epoch_ms: now_ms,
            expires_at_epoch_ms,
            expires_in_ms: ttl_ms,
            status: ApprovalStatus::Pending,
        };

        self.deadlines.insert(request_id.clone(), deadline);
        self.sequences.insert(request_id.clone(), self.sequence);
        self.requests.insert(request_id, request.clone());
        Ok(request)
    }

    /// Records the explicit user decision from the native ApprovalCard dialog and auto-denies expired requests (monotonic
    /// clock). `now_ms` is the host's wall-clock time for the grant's display field only.
    pub fn decide(
        &mut self,
        request_id: &str,
        nonce: &str,
        decision: ApprovalDecision,
        now_ms: u64,
    ) -> Result<Option<ApprovalGrant>, ApprovalError> {
        let expired = self.is_past_deadline(request_id);
        let req =
            self.requests
                .get_mut(request_id)
                .ok_or_else(|| ApprovalError::RequestNotFound {
                    request_id: request_id.to_string(),
                })?;

        if req.status != ApprovalStatus::Pending {
            return Err(ApprovalError::AlreadyResolved {
                request_id: request_id.to_string(),
                status: req.status,
            });
        }

        if expired {
            req.status = ApprovalStatus::Expired;
            return Err(ApprovalError::Expired {
                request_id: request_id.to_string(),
            });
        }

        if req.nonce != nonce {
            return Err(ApprovalError::NonceMismatch);
        }

        match decision {
            ApprovalDecision::Deny => {
                req.status = ApprovalStatus::Denied;
                Ok(None)
            }
            ApprovalDecision::Approve => {
                req.status = ApprovalStatus::Approved;
                Ok(Some(ApprovalGrant {
                    request_id: req.request_id.clone(),
                    nonce: req.nonce.clone(),
                    action_kind: req.action_kind,
                    action_digest_sha256: req.action_digest_sha256.clone(),
                    approved_at_epoch_ms: now_ms,
                    expires_at_epoch_ms: req.expires_at_epoch_ms,
                }))
            }
        }
    }

    /// Cancels a pending request from the host side (for example a Computer Use card whose action was stopped, disabled,
    /// or timed out before the person decided). Transitions `Pending` to `Expired` (when `as_expired` or past the
    /// monotonic deadline) or `Denied`, and returns true only when the request was still pending.
    pub fn cancel_pending(&mut self, request_id: &str, as_expired: bool) -> bool {
        let past = self.is_past_deadline(request_id);
        let Some(req) = self.requests.get_mut(request_id) else {
            return false;
        };
        if req.status != ApprovalStatus::Pending {
            return false;
        }
        req.status = if as_expired || past {
            ApprovalStatus::Expired
        } else {
            ApprovalStatus::Denied
        };
        true
    }

    /// Atomically verifies and consumes a single-use approval grant immediately before
    /// executing a high-risk operation. Blocks replays, expiry (monotonic clock), and TOCTOU tampering.
    pub fn consume_grant(
        &mut self,
        grant: &ApprovalGrant,
        expected_kind: HighRiskActionKind,
        expected_digest_sha256: &str,
    ) -> Result<(), ApprovalError> {
        if self.consumed_nonces.contains(&grant.nonce) {
            return Err(ApprovalError::ReplayBlocked);
        }

        let expired = self.is_past_deadline(&grant.request_id);
        let req = self.requests.get_mut(&grant.request_id).ok_or_else(|| {
            ApprovalError::RequestNotFound {
                request_id: grant.request_id.clone(),
            }
        })?;

        if req.status != ApprovalStatus::Approved {
            return Err(ApprovalError::NotApproved { status: req.status });
        }

        if expired {
            req.status = ApprovalStatus::Expired;
            return Err(ApprovalError::Expired {
                request_id: req.request_id.clone(),
            });
        }

        if req.nonce != grant.nonce {
            return Err(ApprovalError::NonceMismatch);
        }

        if req.action_kind != expected_kind
            || grant.action_kind != expected_kind
            || req.action_digest_sha256 != grant.action_digest_sha256
            || req.action_digest_sha256 != expected_digest_sha256
        {
            return Err(ApprovalError::ActionDigestMismatch);
        }

        req.status = ApprovalStatus::Consumed;
        self.consumed_nonces.insert(grant.nonce.clone());
        Ok(())
    }

    /// Marks all overdue `Pending` and unconsumed `Approved` requests as expired (auto-denied), on the monotonic clock, and prunes
    /// requests that can no longer be used (desktop-helper-relay, DR-230 review O1): a request already resolved (denied, consumed or
    /// expired) whose deadline has passed is removed with its deadline, sequence and consumed nonce, so per-action approvals do not
    /// grow the gate for the process lifetime. A later lookup answers `RequestNotFound`, so a replay is still refused; a request that
    /// expires in this sweep stays visible as `Expired` until the next one.
    pub fn sweep_expired(&mut self) -> usize {
        let now = self.clock.elapsed();
        let prunable: Vec<String> = self
            .requests
            .values()
            .filter(|req| {
                matches!(
                    req.status,
                    ApprovalStatus::Denied | ApprovalStatus::Consumed | ApprovalStatus::Expired
                ) && self
                    .deadlines
                    .get(&req.request_id)
                    .map_or(true, |deadline| now > *deadline)
            })
            .map(|req| req.request_id.clone())
            .collect();
        for request_id in prunable {
            self.prune(&request_id);
        }
        let mut expired_count = 0;
        for req in self.requests.values_mut() {
            let past = self
                .deadlines
                .get(&req.request_id)
                .map_or(true, |deadline| now > *deadline);
            if matches!(
                req.status,
                ApprovalStatus::Pending | ApprovalStatus::Approved
            ) && past
            {
                req.status = ApprovalStatus::Expired;
                expired_count += 1;
            }
        }
        expired_count
    }

    /// The pending requests, oldest first, each with its remaining time (`expires_in_ms`) for the card's countdown.
    pub fn list_pending(&mut self) -> Vec<ApprovalRequest> {
        self.sweep_expired();
        let mut pending: Vec<ApprovalRequest> = self
            .requests
            .values()
            .filter(|req| req.status == ApprovalStatus::Pending)
            .cloned()
            .collect();
        for req in &mut pending {
            req.expires_in_ms = self.remaining_ms(&req.request_id);
        }
        // Creation order by the gate's numeric sequence (never the wall clock, and not the id string, which orders only while the
        // sequence fits its zero padding).
        pending.sort_by_key(|req| {
            self.sequences
                .get(&req.request_id)
                .copied()
                .unwrap_or(u64::MAX)
        });
        pending
    }

    /// Read-only count of currently active (non-expired) pending approvals, on the monotonic clock.
    pub fn count_pending_readonly(&self) -> usize {
        self.requests
            .values()
            .filter(|req| {
                req.status == ApprovalStatus::Pending && !self.is_past_deadline(&req.request_id)
            })
            .count()
    }

    pub fn get_request(&self, request_id: &str) -> Option<&ApprovalRequest> {
        self.requests.get(request_id)
    }

    /// Number of requests the gate still holds, resolved ones included (tests and diagnostics).
    pub fn retained_len(&self) -> usize {
        self.requests.len()
    }

    fn prune(&mut self, request_id: &str) {
        if let Some(req) = self.requests.remove(request_id) {
            self.consumed_nonces.remove(&req.nonce);
        }
        self.deadlines.remove(request_id);
        self.sequences.remove(request_id);
    }

    fn derive_random_nonce(
        &self,
        request_id: &str,
        digest: &str,
        now_ms: u64,
    ) -> Result<String, ApprovalError> {
        let mut random_bytes = [0u8; 32];
        getrandom::getrandom(&mut random_bytes).map_err(|err| {
            ApprovalError::EntropyUnavailable {
                detail: err.to_string(),
            }
        })?;

        let mut hasher = Sha256::new();
        hasher.update(self.session_salt);
        hasher.update(random_bytes);
        hasher.update(self.sequence.to_be_bytes());
        hasher.update(now_ms.to_be_bytes());
        hasher.update(request_id.as_bytes());
        hasher.update(digest.as_bytes());
        Ok(hex::encode(hasher.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A clock the test moves by hand (DR-230: expiry is measured only on the gate's injected monotonic clock).
    #[derive(Debug, Default)]
    struct ManualClock(Mutex<Duration>);

    impl ManualClock {
        fn advance_ms(&self, ms: u64) {
            *self.0.lock().unwrap() += Duration::from_millis(ms);
        }
    }

    impl ApprovalClock for ManualClock {
        fn elapsed(&self) -> Duration {
            *self.0.lock().unwrap()
        }
    }

    fn gate_with_manual_clock() -> (ApprovalGate, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::default());
        let gate =
            ApprovalGate::new_with_os_rng_and_clock(clock.clone()).expect("OS RNG initialized");
        (gate, clock)
    }

    fn shell_digest() -> String {
        compute_action_digest(
            HighRiskActionKind::ShellCommand,
            "/workspace/invoices",
            r#"{"program":"ls","args":["-la"]}"#,
        )
    }

    fn sample_shell_input() -> ApprovalRequestInput {
        ApprovalRequestInput {
            action_kind: HighRiskActionKind::ShellCommand,
            action_summary: "Run local project build verification".to_string(),
            target_resource: "/workspace/invoices".to_string(),
            payload_canonical: r#"{"program":"ls","args":["-la"]}"#.to_string(),
            ttl_ms: Some(30_000),
        }
    }

    #[test]
    fn single_use_approve_and_consume_blocks_replay_and_produces_unique_nonces() {
        let mut gate = ApprovalGate::new_with_os_rng().expect("OS RNG initialized");
        let req1 = gate
            .create_request(sample_shell_input(), 1_000)
            .expect("request 1 created");
        let req2 = gate
            .create_request(sample_shell_input(), 1_000)
            .expect("request 2 created");
        assert_ne!(req1.nonce, req2.nonce);
        assert_eq!(req1.nonce.len(), 64);

        let grant = gate
            .decide(
                &req1.request_id,
                &req1.nonce,
                ApprovalDecision::Approve,
                2_000,
            )
            .expect("approve succeeds")
            .expect("grant returned");

        let expected = compute_action_digest(
            HighRiskActionKind::ShellCommand,
            "/workspace/invoices",
            r#"{"program":"ls","args":["-la"]}"#,
        );
        gate.consume_grant(&grant, HighRiskActionKind::ShellCommand, &expected)
            .expect("first consume succeeds");

        assert_eq!(
            gate.consume_grant(&grant, HighRiskActionKind::ShellCommand, &expected),
            Err(ApprovalError::ReplayBlocked)
        );
    }

    // DR-230 (replaces the retired wall-clock rollback refusal): the wall-clock values a caller passes are display fields only; a
    // wall clock set backwards or far forwards changes no decision.
    #[test]
    fn a_wall_clock_change_has_no_effect_on_decide_and_consume() {
        let (mut gate, clock) = gate_with_manual_clock();
        let req = gate.create_request(sample_shell_input(), 10_000).unwrap();

        // The wall clock went back before the request was created: still a valid decision.
        let grant = gate
            .decide(
                &req.request_id,
                &req.nonce,
                ApprovalDecision::Approve,
                9_999,
            )
            .expect("an earlier wall clock is not refused")
            .expect("grant returned");
        assert_eq!(
            grant.approved_at_epoch_ms, 9_999,
            "the display field records what was passed"
        );
        clock.advance_ms(29_000);
        gate.consume_grant(&grant, HighRiskActionKind::ShellCommand, &shell_digest())
            .expect("consumed inside the monotonic window");

        // The wall clock jumped far ahead: no expiry while the monotonic window is open.
        let req2 = gate.create_request(sample_shell_input(), 10_000).unwrap();
        let grant2 = gate
            .decide(
                &req2.request_id,
                &req2.nonce,
                ApprovalDecision::Approve,
                u64::MAX / 2,
            )
            .expect("a later wall clock does not expire the request")
            .expect("grant returned");
        gate.consume_grant(&grant2, HighRiskActionKind::ShellCommand, &shell_digest())
            .expect("consumed");
    }

    #[test]
    fn expiry_follows_the_monotonic_clock_only() {
        let (mut gate, clock) = gate_with_manual_clock();
        let req = gate.create_request(sample_shell_input(), 1_000).unwrap();
        assert_eq!(req.expires_in_ms, 30_000);
        let grant = gate
            .decide(
                &req.request_id,
                &req.nonce,
                ApprovalDecision::Approve,
                1_000,
            )
            .unwrap()
            .unwrap();
        clock.advance_ms(30_000);
        assert_eq!(
            gate.count_pending_readonly(),
            0,
            "the approved request is not pending"
        );
        clock.advance_ms(1);
        assert_eq!(
            gate.consume_grant(&grant, HighRiskActionKind::ShellCommand, &shell_digest()),
            Err(ApprovalError::Expired {
                request_id: req.request_id.clone()
            }),
            "past the monotonic deadline, whatever the wall clock says"
        );

        let late = gate.create_request(sample_shell_input(), 1_000).unwrap();
        clock.advance_ms(30_001);
        assert_eq!(
            gate.decide(
                &late.request_id,
                &late.nonce,
                ApprovalDecision::Approve,
                1_000
            ),
            Err(ApprovalError::Expired {
                request_id: late.request_id.clone()
            })
        );
    }

    #[test]
    fn list_pending_reports_the_monotonic_time_left_in_creation_order() {
        let (mut gate, clock) = gate_with_manual_clock();
        // Wall-clock values out of order: the list keeps creation order.
        let first = gate.create_request(sample_shell_input(), 50_000).unwrap();
        let second = gate.create_request(sample_shell_input(), 10_000).unwrap();
        clock.advance_ms(12_000);
        let pending = gate.list_pending();
        let ids: Vec<&str> = pending.iter().map(|req| req.request_id.as_str()).collect();
        assert_eq!(ids, [first.request_id.as_str(), second.request_id.as_str()]);
        assert!(pending.iter().all(|req| req.expires_in_ms == 18_000));
        assert_eq!(gate.count_pending_readonly(), 2);
        clock.advance_ms(18_001);
        assert!(gate.list_pending().is_empty());
    }

    #[test]
    fn list_pending_orders_by_the_numeric_sequence_past_the_id_padding() {
        let (mut gate, _clock) = gate_with_manual_clock();
        // The ids become `apr_99999999_…` then `apr_100000000_…`: string order would put the second first.
        gate.sequence = 99_999_998;
        let first = gate.create_request(sample_shell_input(), 1_000).unwrap();
        let second = gate.create_request(sample_shell_input(), 1_000).unwrap();
        assert!(second.request_id < first.request_id);
        let pending = gate.list_pending();
        let ids: Vec<&str> = pending.iter().map(|req| req.request_id.as_str()).collect();
        assert_eq!(ids, [first.request_id.as_str(), second.request_id.as_str()]);
    }

    #[test]
    fn display_epoch_ms_never_fails_and_shows_zero_before_1970() {
        let before_epoch = UNIX_EPOCH - Duration::from_secs(60);
        assert_eq!(display_epoch_ms_at(before_epoch), 0);
        assert_eq!(
            display_epoch_ms_at(UNIX_EPOCH + Duration::from_millis(1_234)),
            1_234
        );
    }

    #[test]
    fn sweep_expired_clears_both_pending_and_unconsumed_approved_requests() {
        let (mut gate, clock) = gate_with_manual_clock();
        let pending_req = gate.create_request(sample_shell_input(), 1_000).unwrap();
        let approved_req = gate.create_request(sample_shell_input(), 1_000).unwrap();

        gate.decide(
            &approved_req.request_id,
            &approved_req.nonce,
            ApprovalDecision::Approve,
            2_000,
        )
        .unwrap();

        assert_eq!(gate.sweep_expired(), 0, "nothing is due yet");
        clock.advance_ms(30_001);
        assert_eq!(gate.sweep_expired(), 2);
        assert_eq!(
            gate.get_request(&pending_req.request_id).unwrap().status,
            ApprovalStatus::Expired
        );
        assert_eq!(
            gate.get_request(&approved_req.request_id).unwrap().status,
            ApprovalStatus::Expired
        );
    }

    #[test]
    fn resolved_requests_are_pruned_after_their_deadline_and_replays_stay_refused() {
        let (mut gate, clock) = gate_with_manual_clock();
        let req = gate.create_request(sample_shell_input(), 1_000).unwrap();
        let grant = gate
            .decide(
                &req.request_id,
                &req.nonce,
                ApprovalDecision::Approve,
                2_000,
            )
            .unwrap()
            .unwrap();
        let digest = shell_digest();
        gate.consume_grant(&grant, HighRiskActionKind::ShellCommand, &digest)
            .unwrap();
        // Within the deadline the consumed request stays, and a replay is blocked.
        assert_eq!(gate.sweep_expired(), 0);
        assert_eq!(gate.retained_len(), 1);
        assert_eq!(
            gate.consume_grant(&grant, HighRiskActionKind::ShellCommand, &digest),
            Err(ApprovalError::ReplayBlocked)
        );
        // Past the deadline it is pruned with its deadline, sequence and nonce; a replay is still refused.
        clock.advance_ms(30_001);
        gate.sweep_expired();
        assert_eq!(gate.retained_len(), 0);
        assert!(
            gate.deadlines.is_empty()
                && gate.sequences.is_empty()
                && gate.consumed_nonces.is_empty()
        );
        assert!(matches!(
            gate.consume_grant(&grant, HighRiskActionKind::ShellCommand, &digest),
            Err(ApprovalError::RequestNotFound { .. })
        ));
    }

    #[test]
    fn wrong_nonce_and_tampered_digest_are_rejected() {
        let mut gate = ApprovalGate::new_with_os_rng().unwrap();
        let req = gate.create_request(sample_shell_input(), 1_000).unwrap();

        assert_eq!(
            gate.decide(
                &req.request_id,
                "wrong-nonce",
                ApprovalDecision::Approve,
                2_000
            ),
            Err(ApprovalError::NonceMismatch)
        );

        let grant = gate
            .decide(
                &req.request_id,
                &req.nonce,
                ApprovalDecision::Approve,
                2_000,
            )
            .unwrap()
            .unwrap();

        let tampered_digest = compute_action_digest(
            HighRiskActionKind::ShellCommand,
            "/workspace/invoices",
            r#"{"program":"rm","args":["-rf","/"]}"#,
        );
        assert_eq!(
            gate.consume_grant(&grant, HighRiskActionKind::ShellCommand, &tampered_digest),
            Err(ApprovalError::ActionDigestMismatch)
        );
    }

    #[test]
    fn rejects_empty_summary_and_unbounded_ttl() {
        let mut gate = ApprovalGate::new_with_os_rng().unwrap();
        let mut bad_summary = sample_shell_input();
        bad_summary.action_summary = "   ".to_string();
        assert_eq!(
            gate.create_request(bad_summary, 1_000),
            Err(ApprovalError::EmptyActionSummary)
        );

        let mut bad_ttl = sample_shell_input();
        bad_ttl.ttl_ms = Some(MAX_APPROVAL_TTL_MS + 1);
        assert!(matches!(
            gate.create_request(bad_ttl, 1_000),
            Err(ApprovalError::InvalidTtl { .. })
        ));
    }

    #[test]
    fn cancel_pending_resolves_request_immediately_and_blocks_later_decisions() {
        let (mut gate, clock) = gate_with_manual_clock();
        let stopped_req = gate.create_request(sample_shell_input(), 1_000).unwrap();
        let timed_out_req = gate.create_request(sample_shell_input(), 1_000).unwrap();
        assert_eq!(gate.count_pending_readonly(), 2);

        assert!(gate.cancel_pending(&stopped_req.request_id, false));
        assert!(
            !gate.cancel_pending(&stopped_req.request_id, false),
            "idempotent"
        );
        assert_eq!(
            gate.get_request(&stopped_req.request_id).unwrap().status,
            ApprovalStatus::Denied
        );
        assert_eq!(gate.count_pending_readonly(), 1);
        assert!(matches!(
            gate.decide(
                &stopped_req.request_id,
                &stopped_req.nonce,
                ApprovalDecision::Approve,
                2_000,
            ),
            Err(ApprovalError::AlreadyResolved {
                status: ApprovalStatus::Denied,
                ..
            })
        ));

        assert!(gate.cancel_pending(&timed_out_req.request_id, true));
        assert_eq!(
            gate.get_request(&timed_out_req.request_id).unwrap().status,
            ApprovalStatus::Expired
        );
        assert_eq!(gate.count_pending_readonly(), 0);
        assert!(gate.list_pending().is_empty());

        // Past the monotonic deadline, sweep_expired prunes both cancelled entries.
        clock.advance_ms(30_001);
        gate.sweep_expired();
        assert_eq!(gate.retained_len(), 0);
    }

    #[test]
    fn create_request_strips_bidi_overrides_isolates_and_non_whitespace_controls() {
        let mut gate = ApprovalGate::new_with_os_rng().unwrap();
        let req = gate
            .create_request(
                ApprovalRequestInput {
                    action_kind: HighRiskActionKind::ComputerUseInput,
                    action_summary: "App\u{202E}\u{0007}: type_text\n\u{2066}pay\u{2069} \u{200E}\u{200F}\u{061C}\u{001B}[31m$100\tnow\r\nline2".to_string(),
                    target_resource: "process:c:/app/\u{202E}gpj.exe\u{0000}\nspoof".to_string(),
                    payload_canonical: r#"{"method":"type_text","params":{"text":"$100"}}"#.to_string(),
                    ttl_ms: Some(30_000),
                },
                1_000,
            )
            .unwrap();
        assert_eq!(
            req.action_summary,
            "App: type_text\npay [31m$100\tnow\nline2"
        );
        assert_eq!(req.target_resource, "process:c:/app/gpj.exe spoof");
        for forbidden in [
            '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}',
            '\u{0007}', '\u{001B}', '\u{0000}',
        ] {
            assert!(!req.action_summary.contains(forbidden));
            assert!(!req.target_resource.contains(forbidden));
        }
        assert_eq!(
            req.action_digest_sha256,
            compute_action_digest(
                HighRiskActionKind::ComputerUseInput,
                &req.target_resource,
                r#"{"method":"type_text","params":{"text":"$100"}}"#,
            )
        );

        // Summary or target composed exclusively of Bidi/control chars fails closed as empty.
        let mut only_bidi_summary = sample_shell_input();
        only_bidi_summary.action_summary = "\u{202E}\u{2066}\u{2069}\u{061C}\u{0007}".to_string();
        assert_eq!(
            gate.create_request(only_bidi_summary, 1_000),
            Err(ApprovalError::EmptyActionSummary)
        );

        let mut only_bidi_target = sample_shell_input();
        only_bidi_target.target_resource = "\u{202E}\u{200F}\u{0000}\u{001B}".to_string();
        assert_eq!(
            gate.create_request(only_bidi_target, 1_000),
            Err(ApprovalError::EmptyTargetResource)
        );
    }
}
