// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
use crate::approval_gate::{
    compute_action_digest, ApprovalError, ApprovalGate, ApprovalGrant, HighRiskActionKind,
};
use crate::endpoint_guard::{
    is_forbidden_legacy_domain, is_local_or_loopback_host, normalize_fqdn_host,
};
use crate::offline_engine::is_valid_sha256_hex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use url::{Host, Url};

const SENSITIVE_PATH_SEGMENTS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".onesay-secrets",
    "system32",
];

const SENSITIVE_ABSOLUTE_PREFIXES: &[&str] = &[
    "/etc",
    "/private/etc",
    "/system",
    "/proc",
    "/sys",
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformBackendKind {
    WindowsWinRtD3d11,
    MacOsScreenCaptureKit,
    LinuxPortalPipeWire,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsSandboxProfile {
    WindowsAppContainer,
    MacOsSeatbelt,
    LinuxBubblewrapSeccomp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionCategory {
    ReadOnlyCapture,
    InteractiveInput,
    WorkspaceFileWrite,
    WorkspaceFileDelete,
    ShellCommandExec,
    BrowserAuthenticatedFormSubmit,
    ExternalBridgeSendMessage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionRiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl ActionCategory {
    pub fn risk_level(self) -> ActionRiskLevel {
        match self {
            ActionCategory::ReadOnlyCapture => ActionRiskLevel::Low,
            ActionCategory::InteractiveInput => ActionRiskLevel::Medium,
            ActionCategory::WorkspaceFileWrite => ActionRiskLevel::High,
            ActionCategory::WorkspaceFileDelete
            | ActionCategory::ShellCommandExec
            | ActionCategory::BrowserAuthenticatedFormSubmit
            | ActionCategory::ExternalBridgeSendMessage => ActionRiskLevel::Critical,
        }
    }

    pub fn requires_explicit_approval(self) -> bool {
        matches!(
            self,
            ActionCategory::WorkspaceFileDelete
                | ActionCategory::ShellCommandExec
                | ActionCategory::BrowserAuthenticatedFormSubmit
                | ActionCategory::ExternalBridgeSendMessage
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRequest {
    pub display_index: u32,
    pub max_width: u32,
    pub max_height: u32,
    pub redact_password_fields: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureFrameMeta {
    pub backend: PlatformBackendKind,
    pub display_index: u32,
    pub width: u32,
    pub height: u32,
    pub pixel_format: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputOperation {
    PointerClick { x: i32, y: i32, button: String },
    KeyboardType { text: String },
    KeyCombo { keys: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputActionRequest {
    pub target_window_title: String,
    pub operation: InputOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCommandRequest {
    pub working_dir: String,
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserFormSubmitRequest {
    pub target_origin: String,
    pub target_path: String,
    pub form_action_summary: String,
    pub field_names: Vec<String>,
    pub form_values_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionReceipt {
    pub category: ActionCategory,
    pub backend: PlatformBackendKind,
    pub sandbox_profile: OsSandboxProfile,
    pub summary: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HelperError {
    #[error("sandbox has no allowed workspace roots configured")]
    NoAllowedRoots,
    #[error("invalid workspace root '{root}': {reason}")]
    InvalidRoot { root: String, reason: String },
    #[error("path traversal, ADS stream, or malformed path blocked: '{path}'")]
    PathTraversalBlocked { path: String },
    #[error("symlink or junction escape blocked at '{path}'")]
    SymlinkEscapeBlocked { path: String },
    #[error("filesystem verification failed for '{path}': {reason}")]
    FilesystemCheckFailed { path: String, reason: String },
    #[error("access to sensitive OS or credential path blocked: '{path}'")]
    SensitivePathBlocked { path: String },
    #[error("path '{path}' is outside every configured workspace root")]
    OutsideWorkspaceSandbox { path: String },
    #[error("capture dimensions must be non-zero")]
    InvalidCaptureDimensions,
    #[error("target_window_title must not be empty for interactive input")]
    MissingTargetWindow,
    #[error("shell command program must not be empty")]
    EmptyShellProgram,
    #[error("invalid browser form submit request: {reason}")]
    InvalidBrowserFormRequest { reason: String },
    #[error("explicit single-use user approval required: {0}")]
    ApprovalRequired(#[from] ApprovalError),
    #[error("native computer use is disabled by default until explicitly enabled by the user")]
    ComputerUseDisabled,
    #[error("host capability '{capability}' is permanently prohibited: {reason}")]
    HostCapabilityProhibited { capability: String, reason: String },
    #[error("native platform execution failed ({code}): {detail}")]
    PlatformExecutionFailed { code: String, detail: String },
    #[error("platform backend not wired in this build: {detail}")]
    PlatformAdapterUnavailable { detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSandbox {
    allowed_roots: Vec<String>,
    case_insensitive: bool,
}

impl WorkspaceSandbox {
    /// Creates a workspace sandbox using OS-native path case sensitivity (case-insensitive on
    /// Windows, case-sensitive on POSIX/Linux/macOS).
    pub fn new<I, S>(roots: I) -> Result<Self, HelperError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::with_case_sensitivity(roots, cfg!(target_os = "windows"))
    }

    pub fn with_case_sensitivity<I, S>(
        roots: I,
        case_insensitive: bool,
    ) -> Result<Self, HelperError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut normalized_roots = Vec::new();
        for raw in roots {
            let candidate = raw.into();
            let normalized = normalize_absolute_path(&candidate)?;
            if is_filesystem_root(&normalized) {
                return Err(HelperError::InvalidRoot {
                    root: candidate,
                    reason: "filesystem root directory cannot be registered as a workspace root"
                        .to_string(),
                });
            }
            if is_sensitive_path(&normalized) {
                return Err(HelperError::InvalidRoot {
                    root: candidate,
                    reason: "sensitive system directory cannot be a workspace root".to_string(),
                });
            }
            if !normalized_roots.contains(&normalized) {
                normalized_roots.push(normalized);
            }
        }
        if normalized_roots.is_empty() {
            return Err(HelperError::NoAllowedRoots);
        }
        Ok(Self {
            allowed_roots: normalized_roots,
            case_insensitive,
        })
    }

    pub fn allowed_roots(&self) -> &[String] {
        &self.allowed_roots
    }

    pub fn is_case_insensitive(&self) -> bool {
        self.case_insensitive
    }

    /// Lexical sandbox validation: blocks traversal, NTFS ADS (`:`), sensitive paths,
    /// and paths outside allowlisted roots under the sandbox's case-sensitivity policy.
    pub fn authorize_path(&self, candidate: &str) -> Result<PathBuf, HelperError> {
        let normalized = normalize_absolute_path(candidate)?;
        if is_sensitive_path(&normalized) {
            return Err(HelperError::SensitivePathBlocked {
                path: candidate.to_string(),
            });
        }

        let in_workspace = self
            .allowed_roots
            .iter()
            .any(|root| path_is_within_root(&normalized, root, self.case_insensitive));
        if !in_workspace {
            return Err(HelperError::OutsideWorkspaceSandbox {
                path: candidate.to_string(),
            });
        }

        Ok(PathBuf::from(normalized))
    }

    /// Real filesystem validation against symlink and Windows junction escapes.
    /// Must be invoked before executing real file writes, deletes, or shell working directories.
    pub fn authorize_real_path(
        &self,
        candidate: &str,
        must_exist: bool,
    ) -> Result<PathBuf, HelperError> {
        let lexical = self.authorize_path(candidate)?;

        // Match the containing allowlisted root and verify the root itself exists without symlinks.
        let lexical_str = normalize_absolute_path(&lexical.to_string_lossy())?;
        let matching_root = self
            .allowed_roots
            .iter()
            .find(|root| path_is_within_root(&lexical_str, root, self.case_insensitive))
            .ok_or_else(|| HelperError::OutsideWorkspaceSandbox {
                path: candidate.to_string(),
            })?;

        let root_path = PathBuf::from(matching_root);
        let root_meta =
            fs::symlink_metadata(&root_path).map_err(|err| HelperError::FilesystemCheckFailed {
                path: matching_root.clone(),
                reason: err.to_string(),
            })?;
        if root_meta.file_type().is_symlink() {
            return Err(HelperError::SymlinkEscapeBlocked {
                path: matching_root.clone(),
            });
        }
        let canonical_root =
            fs::canonicalize(&root_path).map_err(|err| HelperError::FilesystemCheckFailed {
                path: matching_root.clone(),
                reason: err.to_string(),
            })?;
        let canonical_root_str = normalize_canonical_fs_path(&canonical_root)?;

        // Walk every relative segment beneath the root (UTF-8 and Windows case-insensitivity safe)
        // and reject any symlink or junction along the path.
        let root_segments: Vec<&str> = matching_root
            .split('/')
            .filter(|seg| !seg.is_empty())
            .collect();
        let lexical_segments: Vec<&str> = lexical_str
            .split('/')
            .filter(|seg| !seg.is_empty())
            .collect();
        if lexical_segments.len() < root_segments.len() {
            return Err(HelperError::OutsideWorkspaceSandbox {
                path: candidate.to_string(),
            });
        }
        let relative_segments = &lexical_segments[root_segments.len()..];

        let mut cursor = root_path.clone();
        let mut deepest_existing = root_path.clone();
        let mut missing_tail: Vec<&str> = Vec::new();
        for (idx, segment) in relative_segments.iter().enumerate() {
            cursor.push(segment);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(HelperError::SymlinkEscapeBlocked {
                            path: cursor.to_string_lossy().to_string(),
                        });
                    }
                    deepest_existing = cursor.clone();
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if must_exist {
                        return Err(HelperError::FilesystemCheckFailed {
                            path: candidate.to_string(),
                            reason: "target path does not exist".to_string(),
                        });
                    }
                    missing_tail.extend_from_slice(&relative_segments[idx..]);
                    break;
                }
                Err(err) => {
                    return Err(HelperError::FilesystemCheckFailed {
                        path: cursor.to_string_lossy().to_string(),
                        reason: err.to_string(),
                    });
                }
            }
        }

        // Confirm the canonicalized target (or deepest existing parent) remains inside canonical_root.
        let canonical_existing = fs::canonicalize(&deepest_existing).map_err(|err| {
            HelperError::FilesystemCheckFailed {
                path: deepest_existing.to_string_lossy().to_string(),
                reason: err.to_string(),
            }
        })?;
        let canonical_existing_str = normalize_canonical_fs_path(&canonical_existing)?;
        if is_sensitive_path(&canonical_existing_str) {
            return Err(HelperError::SensitivePathBlocked {
                path: candidate.to_string(),
            });
        }
        if !path_is_within_root(
            &canonical_existing_str,
            &canonical_root_str,
            self.case_insensitive,
        ) {
            return Err(HelperError::SymlinkEscapeBlocked {
                path: candidate.to_string(),
            });
        }

        let mut resolved = canonical_existing;
        for seg in missing_tail {
            resolved.push(seg);
        }
        Ok(resolved)
    }
}

/// Clean-room cross-platform trait for native display capture, input automation,
/// sandboxed file operations, and approval-gated privileged actions.
pub trait ComputerUseBackend {
    fn backend_kind(&self) -> PlatformBackendKind;
    fn sandbox_profile(&self) -> OsSandboxProfile;

    fn capture_display(&self, req: &CaptureRequest) -> Result<CaptureFrameMeta, HelperError>;
    fn dispatch_input(&self, req: &InputActionRequest) -> Result<ActionReceipt, HelperError>;
    fn write_workspace_file(
        &self,
        authorized_path: &Path,
        byte_len: usize,
    ) -> Result<ActionReceipt, HelperError>;
    fn delete_workspace_file(&self, authorized_path: &Path) -> Result<ActionReceipt, HelperError>;
    fn execute_shell_command(
        &self,
        authorized_working_dir: &Path,
        normalized_program: &str,
        args: &[String],
    ) -> Result<ActionReceipt, HelperError>;
    fn submit_authenticated_browser_form(
        &self,
        req: &BrowserFormSubmitRequest,
    ) -> Result<ActionReceipt, HelperError>;
}

/// Cross-platform policy adapter wired to `crate::computer_use_server::adapter`.
///
/// Default policy stays disabled (`ComputerUsePolicy::default().enabled == false`,
/// `COMPUTER_USE_OPEN == false`); native Windows Computer Use execution lives exclusively in the
/// bundled `onesay-computer-use-helper` process behind `crate::computer_use_host` and single-use
/// `ApprovalGate`, while host shell (`EX-01`) and arbitrary host filesystem mutations (`EX-02`)
/// remain permanently prohibited.
#[derive(Debug, Clone, Default)]
pub struct NativePlatformAdapter;

impl NativePlatformAdapter {
    pub fn detected_backend_kind() -> PlatformBackendKind {
        #[cfg(target_os = "windows")]
        {
            PlatformBackendKind::WindowsWinRtD3d11
        }
        #[cfg(target_os = "macos")]
        {
            PlatformBackendKind::MacOsScreenCaptureKit
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            PlatformBackendKind::LinuxPortalPipeWire
        }
    }

    pub fn detected_sandbox_profile() -> OsSandboxProfile {
        #[cfg(target_os = "windows")]
        {
            OsSandboxProfile::WindowsAppContainer
        }
        #[cfg(target_os = "macos")]
        {
            OsSandboxProfile::MacOsSeatbelt
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            OsSandboxProfile::LinuxBubblewrapSeccomp
        }
    }
}

impl ComputerUseBackend for NativePlatformAdapter {
    fn backend_kind(&self) -> PlatformBackendKind {
        Self::detected_backend_kind()
    }

    fn sandbox_profile(&self) -> OsSandboxProfile {
        Self::detected_sandbox_profile()
    }

    fn capture_display(&self, req: &CaptureRequest) -> Result<CaptureFrameMeta, HelperError> {
        let policy = crate::computer_use_server::ComputerUsePolicy::default();
        crate::computer_use_server::adapter::capture_display(&policy, req)
    }

    fn dispatch_input(&self, req: &InputActionRequest) -> Result<ActionReceipt, HelperError> {
        let policy = crate::computer_use_server::ComputerUsePolicy::default();
        crate::computer_use_server::adapter::dispatch_input(&policy, req)
    }

    fn write_workspace_file(
        &self,
        _authorized_path: &Path,
        _byte_len: usize,
    ) -> Result<ActionReceipt, HelperError> {
        crate::computer_use_server::adapter::prohibit_host_fs("write_workspace_file")
    }

    fn delete_workspace_file(&self, _authorized_path: &Path) -> Result<ActionReceipt, HelperError> {
        crate::computer_use_server::adapter::prohibit_host_fs("delete_workspace_file")
    }

    fn execute_shell_command(
        &self,
        _authorized_working_dir: &Path,
        _normalized_program: &str,
        _args: &[String],
    ) -> Result<ActionReceipt, HelperError> {
        crate::computer_use_server::adapter::prohibit_host_shell()
    }

    fn submit_authenticated_browser_form(
        &self,
        req: &BrowserFormSubmitRequest,
    ) -> Result<ActionReceipt, HelperError> {
        let policy = crate::computer_use_server::ComputerUsePolicy::default();
        crate::computer_use_server::adapter::submit_authenticated_browser_form(&policy, req)
    }
}

pub struct ComputerUseHelper<B: ComputerUseBackend> {
    backend: B,
    sandbox: WorkspaceSandbox,
}

impl<B: ComputerUseBackend> ComputerUseHelper<B> {
    pub fn new(backend: B, sandbox: WorkspaceSandbox) -> Self {
        Self { backend, sandbox }
    }

    pub fn sandbox(&self) -> &WorkspaceSandbox {
        &self.sandbox
    }

    pub fn backend_kind(&self) -> PlatformBackendKind {
        self.backend.backend_kind()
    }

    pub fn sandbox_profile(&self) -> OsSandboxProfile {
        self.backend.sandbox_profile()
    }

    pub fn capture_display(&self, req: &CaptureRequest) -> Result<CaptureFrameMeta, HelperError> {
        if req.max_width == 0 || req.max_height == 0 {
            return Err(HelperError::InvalidCaptureDimensions);
        }
        self.backend.capture_display(req)
    }

    /// Captures a display frame strictly after consuming a single-use `ApprovalGrant` bound to
    /// the canonical `CaptureRequest` JSON payload.
    pub fn capture_display_approved(
        &self,
        req: &CaptureRequest,
        gate: &mut ApprovalGate,
        grant: &ApprovalGrant,
    ) -> Result<CaptureFrameMeta, HelperError> {
        if req.max_width == 0 || req.max_height == 0 {
            return Err(HelperError::InvalidCaptureDimensions);
        }
        let target = format!("display:{}", req.display_index);
        let expected_digest = compute_action_digest(
            HighRiskActionKind::ComputerUseObserve,
            &target,
            &canonical_capture_payload(req),
        );
        gate.consume_grant(
            grant,
            HighRiskActionKind::ComputerUseObserve,
            &expected_digest,
        )?;
        self.backend.capture_display(req)
    }

    pub fn dispatch_input(&self, req: &InputActionRequest) -> Result<ActionReceipt, HelperError> {
        if req.target_window_title.trim().is_empty() {
            return Err(HelperError::MissingTargetWindow);
        }
        self.backend.dispatch_input(req)
    }

    /// Dispatches interactive input strictly after consuming a single-use `ApprovalGrant` bound to
    /// the target window title and canonical `InputActionRequest` JSON payload.
    pub fn dispatch_input_approved(
        &self,
        req: &InputActionRequest,
        gate: &mut ApprovalGate,
        grant: &ApprovalGrant,
    ) -> Result<ActionReceipt, HelperError> {
        let title = req.target_window_title.trim();
        if title.is_empty() {
            return Err(HelperError::MissingTargetWindow);
        }
        let expected_digest = compute_action_digest(
            HighRiskActionKind::ComputerUseInput,
            title,
            &canonical_input_payload(req),
        );
        gate.consume_grant(
            grant,
            HighRiskActionKind::ComputerUseInput,
            &expected_digest,
        )?;
        self.backend.dispatch_input(req)
    }

    /// Writes a file inside an allowlisted workspace after real filesystem anti-symlink validation.
    pub fn write_workspace_file(
        &self,
        path: &str,
        byte_len: usize,
    ) -> Result<ActionReceipt, HelperError> {
        let authorized = self.sandbox.authorize_real_path(path, false)?;
        self.backend.write_workspace_file(&authorized, byte_len)
    }

    /// Deletes a file inside the allowlisted workspace only after real filesystem anti-symlink
    /// validation and consuming a valid single-use ApprovalGrant bound to the canonical path.
    pub fn delete_workspace_file(
        &self,
        path: &str,
        gate: &mut ApprovalGate,
        grant: &ApprovalGrant,
    ) -> Result<ActionReceipt, HelperError> {
        let authorized = self.sandbox.authorize_real_path(path, true)?;
        let target = normalize_canonical_fs_path(&authorized)?;
        let expected_digest = compute_action_digest(
            HighRiskActionKind::FileDelete,
            &target,
            &canonical_file_delete_payload(&target),
        );
        gate.consume_grant(grant, HighRiskActionKind::FileDelete, &expected_digest)?;
        self.backend.delete_workspace_file(&authorized)
    }

    /// Executes a shell command inside an allowlisted workspace directory only after real
    /// filesystem anti-symlink validation and consuming a valid single-use ApprovalGrant.
    pub fn execute_shell_command(
        &self,
        req: &ShellCommandRequest,
        gate: &mut ApprovalGate,
        grant: &ApprovalGrant,
    ) -> Result<ActionReceipt, HelperError> {
        let normalized_program = req.program.trim();
        if normalized_program.is_empty() {
            return Err(HelperError::EmptyShellProgram);
        }
        let authorized_dir = self.sandbox.authorize_real_path(&req.working_dir, true)?;
        let canonical_dir = normalize_canonical_fs_path(&authorized_dir)?;
        let canonical_payload = canonical_shell_payload(req)?;
        let expected_digest = compute_action_digest(
            HighRiskActionKind::ShellCommand,
            &canonical_dir,
            &canonical_payload,
        );
        gate.consume_grant(grant, HighRiskActionKind::ShellCommand, &expected_digest)?;
        self.backend
            .execute_shell_command(&authorized_dir, normalized_program, &req.args)
    }

    /// Submits an authenticated browser form only after validating HTTPS target origin/path/hash
    /// and consuming a valid single-use ApprovalGrant bound to the full canonical JSON payload.
    pub fn submit_authenticated_browser_form(
        &self,
        req: &BrowserFormSubmitRequest,
        gate: &mut ApprovalGate,
        grant: &ApprovalGrant,
    ) -> Result<ActionReceipt, HelperError> {
        let normalized_origin = validate_browser_form_request(req)?;
        let canonical_payload = canonical_browser_form_payload(req)?;
        let expected_digest = compute_action_digest(
            HighRiskActionKind::BrowserAuthenticatedFormSubmit,
            &normalized_origin,
            &canonical_payload,
        );
        gate.consume_grant(
            grant,
            HighRiskActionKind::BrowserAuthenticatedFormSubmit,
            &expected_digest,
        )?;
        self.backend.submit_authenticated_browser_form(req)
    }
}

pub fn canonical_capture_payload(req: &CaptureRequest) -> String {
    serde_json::to_string(req).expect("canonical JSON serialization is infallible")
}

pub fn canonical_input_payload(req: &InputActionRequest) -> String {
    serde_json::to_string(req).expect("canonical JSON serialization is infallible")
}

#[derive(Serialize)]
struct CanonicalFileDeletePayload<'a> {
    op: &'static str,
    target_path: &'a str,
}

pub fn canonical_file_delete_payload(normalized_target: &str) -> String {
    serde_json::to_string(&CanonicalFileDeletePayload {
        op: "delete",
        target_path: normalized_target,
    })
    .expect("canonical JSON serialization is infallible")
}

#[derive(Serialize)]
struct CanonicalShellPayload<'a> {
    program: &'a str,
    args: &'a [String],
}

pub fn canonical_shell_payload(req: &ShellCommandRequest) -> Result<String, HelperError> {
    let program = req.program.trim();
    if program.is_empty() {
        return Err(HelperError::EmptyShellProgram);
    }
    Ok(serde_json::to_string(&CanonicalShellPayload {
        program,
        args: &req.args,
    })
    .expect("canonical JSON serialization is infallible"))
}

#[derive(Serialize)]
struct CanonicalBrowserFormPayload<'a> {
    target_origin: &'a str,
    target_path: &'a str,
    form_action_summary: &'a str,
    field_names: Vec<String>,
    form_values_sha256: &'a str,
}

pub fn validate_browser_form_request(
    req: &BrowserFormSubmitRequest,
) -> Result<String, HelperError> {
    let parsed = Url::parse(req.target_origin.trim()).map_err(|err| {
        HelperError::InvalidBrowserFormRequest {
            reason: format!("invalid target_origin URL: {err}"),
        }
    })?;
    if parsed.scheme() != "https" {
        return Err(HelperError::InvalidBrowserFormRequest {
            reason: "target_origin must use https scheme".to_string(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(HelperError::InvalidBrowserFormRequest {
            reason: "target_origin must not embed credentials".to_string(),
        });
    }
    let raw_domain = match parsed.host() {
        Some(Host::Domain(domain)) => domain,
        _ => {
            return Err(HelperError::InvalidBrowserFormRequest {
                reason: "target_origin must use a valid DNS domain".to_string(),
            });
        }
    };
    let host =
        normalize_fqdn_host(raw_domain).ok_or_else(|| HelperError::InvalidBrowserFormRequest {
            reason: format!("malformed DNS host '{raw_domain}'"),
        })?;
    if is_local_or_loopback_host(&host) || is_forbidden_legacy_domain(&host) {
        return Err(HelperError::InvalidBrowserFormRequest {
            reason: format!("host '{host}' is forbidden for browser form submission"),
        });
    }

    let path = req.target_path.trim();
    if path.is_empty() || !path.starts_with('/') {
        return Err(HelperError::InvalidBrowserFormRequest {
            reason: "target_path must be a non-empty path starting with '/'".to_string(),
        });
    }
    if req.form_action_summary.trim().is_empty() {
        return Err(HelperError::InvalidBrowserFormRequest {
            reason: "form_action_summary must not be empty".to_string(),
        });
    }
    if !is_valid_sha256_hex(req.form_values_sha256.trim()) {
        return Err(HelperError::InvalidBrowserFormRequest {
            reason: "form_values_sha256 must be a 64-char lowercase hex SHA-256 digest".to_string(),
        });
    }

    let origin = match parsed.port() {
        Some(port) => format!("https://{host}:{port}"),
        None => format!("https://{host}"),
    };
    Ok(origin)
}

pub fn canonical_browser_form_payload(
    req: &BrowserFormSubmitRequest,
) -> Result<String, HelperError> {
    let origin = validate_browser_form_request(req)?;
    let mut fields = req.field_names.clone();
    fields.sort();
    Ok(serde_json::to_string(&CanonicalBrowserFormPayload {
        target_origin: &origin,
        target_path: req.target_path.trim(),
        form_action_summary: req.form_action_summary.trim(),
        field_names: fields,
        form_values_sha256: req.form_values_sha256.trim(),
    })
    .expect("canonical JSON serialization is infallible"))
}

pub fn normalize_canonical_fs_path(path: &Path) -> Result<String, HelperError> {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix("\\\\?\\").unwrap_or(&raw);
    normalize_absolute_path(stripped)
}

fn normalize_absolute_path(raw: &str) -> Result<String, HelperError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(HelperError::PathTraversalBlocked {
            path: raw.to_string(),
        });
    }
    if trimmed.starts_with("\\\\?\\")
        || trimmed.starts_with("\\\\.\\")
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
    {
        return Err(HelperError::PathTraversalBlocked {
            path: raw.to_string(),
        });
    }

    let unified = trimmed.replace('\\', "/");
    let is_windows_drive = unified.len() >= 3
        && unified.as_bytes()[0].is_ascii_alphabetic()
        && unified.as_bytes()[1] == b':'
        && unified.as_bytes()[2] == b'/';
    let is_posix_abs = unified.starts_with('/');

    if !is_windows_drive && !is_posix_abs {
        return Err(HelperError::PathTraversalBlocked {
            path: raw.to_string(),
        });
    }

    // Block ':' anywhere outside the Windows drive letter prefix to prevent NTFS ADS bypasses.
    let colon_scan = if is_windows_drive {
        &unified[2..]
    } else {
        unified.as_str()
    };
    if colon_scan.contains(':') {
        return Err(HelperError::PathTraversalBlocked {
            path: raw.to_string(),
        });
    }

    for segment in unified.split('/') {
        if segment == ".." {
            return Err(HelperError::PathTraversalBlocked {
                path: raw.to_string(),
            });
        }
    }

    let path = Path::new(&unified);
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(HelperError::PathTraversalBlocked {
                path: raw.to_string(),
            });
        }
    }

    let mut clean_segments = Vec::new();
    let (prefix, rest) = if is_windows_drive {
        (
            format!("{}:", unified[..1].to_ascii_lowercase()),
            &unified[2..],
        )
    } else {
        (String::new(), unified.as_str())
    };

    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        clean_segments.push(seg);
    }

    if is_windows_drive {
        if clean_segments.is_empty() {
            Ok(format!("{prefix}/"))
        } else {
            Ok(format!("{prefix}/{}", clean_segments.join("/")))
        }
    } else if clean_segments.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", clean_segments.join("/")))
    }
}

fn is_filesystem_root(normalized: &str) -> bool {
    if normalized == "/" {
        return true;
    }
    normalized.len() == 3
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && &normalized[1..] == ":/"
}

fn is_sensitive_path(normalized: &str) -> bool {
    let lower = normalized.to_ascii_lowercase();
    for prefix in SENSITIVE_ABSOLUTE_PREFIXES {
        if lower == *prefix || lower.starts_with(&format!("{prefix}/")) {
            return true;
        }
    }
    lower
        .split('/')
        .any(|segment| SENSITIVE_PATH_SEGMENTS.contains(&segment))
}

fn path_is_within_root(candidate: &str, root: &str, case_insensitive: bool) -> bool {
    if case_insensitive {
        let candidate_cmp = candidate.to_ascii_lowercase();
        let root_cmp = root.trim_end_matches('/').to_ascii_lowercase();
        candidate_cmp == root_cmp || candidate_cmp.starts_with(&format!("{root_cmp}/"))
    } else {
        let root_cmp = root.trim_end_matches('/');
        candidate == root_cmp || candidate.starts_with(&format!("{root_cmp}/"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval_gate::{ApprovalDecision, ApprovalRequestInput};

    struct MockComputerUseBackend;

    impl ComputerUseBackend for MockComputerUseBackend {
        fn backend_kind(&self) -> PlatformBackendKind {
            PlatformBackendKind::WindowsWinRtD3d11
        }
        fn sandbox_profile(&self) -> OsSandboxProfile {
            OsSandboxProfile::WindowsAppContainer
        }
        fn capture_display(&self, req: &CaptureRequest) -> Result<CaptureFrameMeta, HelperError> {
            Ok(CaptureFrameMeta {
                backend: self.backend_kind(),
                display_index: req.display_index,
                width: req.max_width,
                height: req.max_height,
                pixel_format: "BGRA8".to_string(),
            })
        }
        fn dispatch_input(&self, req: &InputActionRequest) -> Result<ActionReceipt, HelperError> {
            Ok(ActionReceipt {
                category: ActionCategory::InteractiveInput,
                backend: self.backend_kind(),
                sandbox_profile: self.sandbox_profile(),
                summary: format!("mock input to {}", req.target_window_title),
            })
        }
        fn write_workspace_file(
            &self,
            authorized_path: &Path,
            byte_len: usize,
        ) -> Result<ActionReceipt, HelperError> {
            Ok(ActionReceipt {
                category: ActionCategory::WorkspaceFileWrite,
                backend: self.backend_kind(),
                sandbox_profile: self.sandbox_profile(),
                summary: format!(
                    "mock write {byte_len} bytes at {}",
                    authorized_path.display()
                ),
            })
        }
        fn delete_workspace_file(
            &self,
            authorized_path: &Path,
        ) -> Result<ActionReceipt, HelperError> {
            Ok(ActionReceipt {
                category: ActionCategory::WorkspaceFileDelete,
                backend: self.backend_kind(),
                sandbox_profile: self.sandbox_profile(),
                summary: format!("mock delete {}", authorized_path.display()),
            })
        }
        fn execute_shell_command(
            &self,
            authorized_working_dir: &Path,
            normalized_program: &str,
            _args: &[String],
        ) -> Result<ActionReceipt, HelperError> {
            Ok(ActionReceipt {
                category: ActionCategory::ShellCommandExec,
                backend: self.backend_kind(),
                sandbox_profile: self.sandbox_profile(),
                summary: format!(
                    "mock shell '{normalized_program}' in {}",
                    authorized_working_dir.display()
                ),
            })
        }
        fn submit_authenticated_browser_form(
            &self,
            req: &BrowserFormSubmitRequest,
        ) -> Result<ActionReceipt, HelperError> {
            Ok(ActionReceipt {
                category: ActionCategory::BrowserAuthenticatedFormSubmit,
                backend: self.backend_kind(),
                sandbox_profile: self.sandbox_profile(),
                summary: format!("mock submit {}{}", req.target_origin, req.target_path),
            })
        }
    }

    #[test]
    fn blocks_filesystem_roots_ads_streams_case_bypass_and_traversal() {
        assert!(matches!(
            WorkspaceSandbox::new(["/"]),
            Err(HelperError::InvalidRoot { .. })
        ));
        assert!(matches!(
            WorkspaceSandbox::new(["C:/"]),
            Err(HelperError::InvalidRoot { .. })
        ));

        let posix_sandbox =
            WorkspaceSandbox::with_case_sensitivity(["/Users/demo/OneSayWorkspace"], false)
                .expect("case-sensitive sandbox created");

        assert!(posix_sandbox
            .authorize_path("/Users/demo/OneSayWorkspace/reports/q4.pdf")
            .is_ok());
        assert!(matches!(
            posix_sandbox.authorize_path("/Users/demo/onesayworkspace/reports/q4.pdf"),
            Err(HelperError::OutsideWorkspaceSandbox { .. })
        ));
        assert!(matches!(
            posix_sandbox.authorize_path("/Users/demo/OneSayWorkspace/file.txt:hidden_ads"),
            Err(HelperError::PathTraversalBlocked { .. })
        ));
        assert!(matches!(
            posix_sandbox.authorize_path("/Users/demo/OneSayWorkspace/../.ssh/id_rsa"),
            Err(HelperError::PathTraversalBlocked { .. })
        ));
        assert!(matches!(
            posix_sandbox.authorize_path("/Users/demo/OneSayWorkspace/.ssh/config"),
            Err(HelperError::SensitivePathBlocked { .. })
        ));
    }

    #[test]
    fn native_adapter_delegates_to_computer_use_server_with_default_disabled_and_ex01_ex02() {
        let adapter = NativePlatformAdapter;
        assert_eq!(
            adapter.capture_display(&CaptureRequest {
                display_index: 0,
                max_width: 1280,
                max_height: 720,
                redact_password_fields: true,
            }),
            Err(HelperError::ComputerUseDisabled)
        );
        assert_eq!(
            adapter.dispatch_input(&InputActionRequest {
                target_window_title: "Notes".to_string(),
                operation: InputOperation::KeyboardType {
                    text: "hi".to_string(),
                },
            }),
            Err(HelperError::ComputerUseDisabled)
        );
        assert!(matches!(
            adapter.write_workspace_file(Path::new("/workspace/a.txt"), 10),
            Err(HelperError::HostCapabilityProhibited { capability, .. })
                if capability == "write_workspace_file"
        ));
        assert!(matches!(
            adapter.delete_workspace_file(Path::new("/workspace/a.txt")),
            Err(HelperError::HostCapabilityProhibited { capability, .. })
                if capability == "delete_workspace_file"
        ));
        assert!(matches!(
            adapter.execute_shell_command(Path::new("/workspace"), "ls", &[]),
            Err(HelperError::HostCapabilityProhibited { capability, .. })
                if capability == "execute_shell_command"
        ));
        assert_eq!(
            adapter.submit_authenticated_browser_form(&BrowserFormSubmitRequest {
                target_origin: "https://erp.example.com".to_string(),
                target_path: "/submit".to_string(),
                form_action_summary: "Submit".to_string(),
                field_names: vec!["amount".to_string()],
                form_values_sha256: "a".repeat(64),
            }),
            Err(HelperError::ComputerUseDisabled)
        );
    }

    #[test]
    fn real_fs_workspace_enforces_approval_and_blocks_empty_shell_or_http_form() {
        let base_dir = std::env::temp_dir().join("onesay_wp09_helper_unit_test");
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();
        let temp_file = base_dir.join("temp.csv");
        fs::write(&temp_file, b"a,b\n1,2\n").unwrap();

        let base_str = normalize_canonical_fs_path(&fs::canonicalize(&base_dir).unwrap()).unwrap();
        let file_str = normalize_canonical_fs_path(&fs::canonicalize(&temp_file).unwrap()).unwrap();

        let sandbox = WorkspaceSandbox::new([base_str.clone()]).unwrap();
        let helper = ComputerUseHelper::new(MockComputerUseBackend, sandbox);
        let mut gate = ApprovalGate::new_with_os_rng().unwrap();

        let req = gate
            .create_request(
                ApprovalRequestInput {
                    action_kind: HighRiskActionKind::FileDelete,
                    action_summary: "Delete temporary CSV export".to_string(),
                    target_resource: file_str.clone(),
                    payload_canonical: canonical_file_delete_payload(&file_str),
                    ttl_ms: Some(30_000),
                },
                100,
            )
            .unwrap();
        let grant = gate
            .decide(&req.request_id, &req.nonce, ApprovalDecision::Approve, 150)
            .unwrap()
            .unwrap();

        let receipt = helper
            .delete_workspace_file(&file_str, &mut gate, &grant)
            .expect("approved delete passes against real temp workspace");
        assert_eq!(receipt.category, ActionCategory::WorkspaceFileDelete);

        // Replay must fail.
        assert!(matches!(
            helper.delete_workspace_file(&file_str, &mut gate, &grant),
            Err(HelperError::ApprovalRequired(ApprovalError::ReplayBlocked))
        ));

        // Empty shell program rejected.
        let empty_shell = ShellCommandRequest {
            working_dir: base_str,
            program: "   ".to_string(),
            args: vec![],
        };
        assert_eq!(
            canonical_shell_payload(&empty_shell),
            Err(HelperError::EmptyShellProgram)
        );

        // HTTP browser form origin rejected.
        let insecure_form = BrowserFormSubmitRequest {
            target_origin: "http://erp.example.com".to_string(),
            target_path: "/submit".to_string(),
            form_action_summary: "Submit".to_string(),
            field_names: vec!["amount".to_string()],
            form_values_sha256: "a".repeat(64),
        };
        assert!(matches!(
            validate_browser_form_request(&insecure_form),
            Err(HelperError::InvalidBrowserFormRequest { .. })
        ));

        let _ = fs::remove_dir_all(&base_dir);
    }
}
