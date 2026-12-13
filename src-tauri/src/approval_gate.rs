use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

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
    pub created_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
    pub status: ApprovalStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalGrant {
    pub request_id: String,
    pub nonce: String,
    pub action_kind: HighRiskActionKind,
    pub action_digest_sha256: String,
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
    #[error("system clock error: {detail}")]
    SystemClockError { detail: String },
    #[error("clock rollback detected: now_ms ({now_ms}) precedes reference timestamp ({reference_ms})")]
    ClockRollback { now_ms: u64, reference_ms: u64 },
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

/// Authoritative host epoch timestamp in milliseconds read strictly from Rust `SystemTime::now()`.
pub fn current_epoch_ms() -> Result<u64, ApprovalError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| ApprovalError::SystemClockError {
            detail: err.to_string(),
        })?;
    u64::try_from(duration.as_millis()).map_err(|_| ApprovalError::TimestampOverflow)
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
}

impl ApprovalGate {
    /// Initializes an approval gate with a 256-bit OS cryptographic random process salt.
    pub fn new_with_os_rng() -> Result<Self, ApprovalError> {
        let mut session_salt = [0u8; 32];
        getrandom::getrandom(&mut session_salt).map_err(|err| ApprovalError::EntropyUnavailable {
            detail: err.to_string(),
        })?;
        Ok(Self {
            session_salt,
            sequence: 0,
            requests: HashMap::new(),
            consumed_nonces: HashSet::new(),
        })
    }

    /// Creates a new pending ApprovalCard request with an unpredictable OS-random one-time nonce,
    /// bounded TTL, and immutable SHA-256 action digest.
    pub fn create_request(
        &mut self,
        input: ApprovalRequestInput,
        now_ms: u64,
    ) -> Result<ApprovalRequest, ApprovalError> {
        let summary = input.action_summary.trim();
        if summary.is_empty() {
            return Err(ApprovalError::EmptyActionSummary);
        }
        let target = input.target_resource.trim();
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

        let expires_at_epoch_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(ApprovalError::TimestampOverflow)?;

        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(ApprovalError::TimestampOverflow)?;

        let action_digest_sha256 =
            compute_action_digest(input.action_kind, target, &input.payload_canonical);
        let request_id = format!("apr_{:08}_{}", self.sequence, &action_digest_sha256[..12]);
        let nonce = self.derive_random_nonce(&request_id, &action_digest_sha256, now_ms)?;

        let request = ApprovalRequest {
            request_id: request_id.clone(),
            nonce,
            action_kind: input.action_kind,
            action_summary: summary.to_string(),
            target_resource: target.to_string(),
            action_digest_sha256,
            created_at_epoch_ms: now_ms,
            expires_at_epoch_ms,
            status: ApprovalStatus::Pending,
        };

        self.requests.insert(request_id, request.clone());
        Ok(request)
    }

    /// Records the explicit user decision from the native ApprovalCard dialog.
    /// Rejects clock rollback (`now_ms < created_at_epoch_ms`) and auto-denies expired requests.
    pub fn decide(
        &mut self,
        request_id: &str,
        nonce: &str,
        decision: ApprovalDecision,
        now_ms: u64,
    ) -> Result<Option<ApprovalGrant>, ApprovalError> {
        let req = self
            .requests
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

        if now_ms < req.created_at_epoch_ms {
            return Err(ApprovalError::ClockRollback {
                now_ms,
                reference_ms: req.created_at_epoch_ms,
            });
        }

        if now_ms > req.expires_at_epoch_ms {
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

    /// Atomically verifies and consumes a single-use approval grant immediately before
    /// executing a high-risk operation. Blocks replays, clock rollback, expiry, and TOCTOU tampering.
    pub fn consume_grant(
        &mut self,
        grant: &ApprovalGrant,
        expected_kind: HighRiskActionKind,
        expected_digest_sha256: &str,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        if self.consumed_nonces.contains(&grant.nonce) {
            return Err(ApprovalError::ReplayBlocked);
        }

        let req = self
            .requests
            .get_mut(&grant.request_id)
            .ok_or_else(|| ApprovalError::RequestNotFound {
                request_id: grant.request_id.clone(),
            })?;

        if req.status != ApprovalStatus::Approved {
            return Err(ApprovalError::NotApproved { status: req.status });
        }

        if now_ms < req.created_at_epoch_ms {
            return Err(ApprovalError::ClockRollback {
                now_ms,
                reference_ms: req.created_at_epoch_ms,
            });
        }

        if now_ms < grant.approved_at_epoch_ms {
            return Err(ApprovalError::ClockRollback {
                now_ms,
                reference_ms: grant.approved_at_epoch_ms,
            });
        }

        if now_ms > req.expires_at_epoch_ms || now_ms > grant.expires_at_epoch_ms {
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

    /// Marks all overdue `Pending` and unconsumed `Approved` requests as expired (auto-denied).
    pub fn sweep_expired(&mut self, now_ms: u64) -> usize {
        let mut expired_count = 0;
        for req in self.requests.values_mut() {
            if matches!(req.status, ApprovalStatus::Pending | ApprovalStatus::Approved)
                && now_ms > req.expires_at_epoch_ms
            {
                req.status = ApprovalStatus::Expired;
                expired_count += 1;
            }
        }
        expired_count
    }

    pub fn list_pending(&mut self, now_ms: u64) -> Vec<ApprovalRequest> {
        self.sweep_expired(now_ms);
        let mut pending: Vec<ApprovalRequest> = self
            .requests
            .values()
            .filter(|req| req.status == ApprovalStatus::Pending)
            .cloned()
            .collect();
        pending.sort_by_key(|req| (req.created_at_epoch_ms, req.request_id.clone()));
        pending
    }

    /// Read-only count of currently active (non-expired) pending approvals at `now_ms`.
    pub fn count_pending_readonly(&self, now_ms: u64) -> usize {
        self.requests
            .values()
            .filter(|req| req.status == ApprovalStatus::Pending && now_ms <= req.expires_at_epoch_ms)
            .count()
    }

    pub fn get_request(&self, request_id: &str) -> Option<&ApprovalRequest> {
        self.requests.get(request_id)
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
            .decide(&req1.request_id, &req1.nonce, ApprovalDecision::Approve, 2_000)
            .expect("approve succeeds")
            .expect("grant returned");

        let expected = compute_action_digest(
            HighRiskActionKind::ShellCommand,
            "/workspace/invoices",
            r#"{"program":"ls","args":["-la"]}"#,
        );
        gate.consume_grant(&grant, HighRiskActionKind::ShellCommand, &expected, 3_000)
            .expect("first consume succeeds");

        assert_eq!(
            gate.consume_grant(&grant, HighRiskActionKind::ShellCommand, &expected, 4_000),
            Err(ApprovalError::ReplayBlocked)
        );
    }

    #[test]
    fn clock_rollback_is_rejected_on_decide_and_consume() {
        let mut gate = ApprovalGate::new_with_os_rng().unwrap();
        let req = gate.create_request(sample_shell_input(), 10_000).unwrap();

        assert_eq!(
            gate.decide(&req.request_id, &req.nonce, ApprovalDecision::Approve, 9_999),
            Err(ApprovalError::ClockRollback {
                now_ms: 9_999,
                reference_ms: 10_000
            })
        );

        let grant = gate
            .decide(&req.request_id, &req.nonce, ApprovalDecision::Approve, 15_000)
            .unwrap()
            .unwrap();
        let expected = compute_action_digest(
            HighRiskActionKind::ShellCommand,
            "/workspace/invoices",
            r#"{"program":"ls","args":["-la"]}"#,
        );
        assert_eq!(
            gate.consume_grant(&grant, HighRiskActionKind::ShellCommand, &expected, 14_999),
            Err(ApprovalError::ClockRollback {
                now_ms: 14_999,
                reference_ms: 15_000
            })
        );
    }

    #[test]
    fn sweep_expired_clears_both_pending_and_unconsumed_approved_requests() {
        let mut gate = ApprovalGate::new_with_os_rng().unwrap();
        let pending_req = gate.create_request(sample_shell_input(), 1_000).unwrap();
        let approved_req = gate.create_request(sample_shell_input(), 1_000).unwrap();

        gate.decide(
            &approved_req.request_id,
            &approved_req.nonce,
            ApprovalDecision::Approve,
            2_000,
        )
        .unwrap();

        assert_eq!(gate.sweep_expired(40_000), 2);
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
    fn wrong_nonce_and_tampered_digest_are_rejected() {
        let mut gate = ApprovalGate::new_with_os_rng().unwrap();
        let req = gate.create_request(sample_shell_input(), 1_000).unwrap();

        assert_eq!(
            gate.decide(&req.request_id, "wrong-nonce", ApprovalDecision::Approve, 2_000),
            Err(ApprovalError::NonceMismatch)
        );

        let grant = gate
            .decide(&req.request_id, &req.nonce, ApprovalDecision::Approve, 2_000)
            .unwrap()
            .unwrap();

        let tampered_digest = compute_action_digest(
            HighRiskActionKind::ShellCommand,
            "/workspace/invoices",
            r#"{"program":"rm","args":["-rf","/"]}"#,
        );
        assert_eq!(
            gate.consume_grant(
                &grant,
                HighRiskActionKind::ShellCommand,
                &tampered_digest,
                2_500
            ),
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
}
