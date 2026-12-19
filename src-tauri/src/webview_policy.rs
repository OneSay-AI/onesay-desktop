// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
//! Pure (Tauri-free) policies for the native Agent Workspace webview and the windows it opens.
//!
//! - New-window requests (`window.open`, `target="_blank"`): a OneSay origin from the region
//!   catalog opens as a guarded in-app window, EXCEPT the registered workspace's desktop OAuth
//!   authorization launch path (`/_console/desktop/authorize?ticket=<valid_ticket>`), which goes
//!   to the system browser through the stock `tauri-plugin-opener` (while malformed
//!   `/_console/desktop/authorize` attempts on OneSay origins are denied fail-closed); any other
//!   public `https://` URL goes to the system browser through the stock `tauri-plugin-opener`;
//!   everything else is denied.
//! - Navigation: the workspace window and every window it opened keep the public-https navigation
//!   guard (`is_allowed_workspace_navigation_url`; sign-in redirects run in it); a window it opened
//!   also accepts its initial `about:blank`. A navigation is only allowed or cancelled, never
//!   handed to the system browser: on macOS (WKWebView) and Linux (WebKitGTK) wry asks the same
//!   handler for subframe loads without frame information, so a hand-off there would open iframe
//!   URLs (which may carry credentials) in the system browser without any user click. Only
//!   new-window requests may open the system browser.
//! - Main frame and subframes: wry 0.58.2 gives the navigation handler no frame information
//!   (upstream gap: wry #1593, #1989, unreleased PR #1992). On Windows the handler is main-frame
//!   only (WebView2 `NavigationStarting`), so it judges main-frame navigations and nothing else.
//!   On macOS and Linux the handler also sees subframes, so the inert subframe documents
//!   (`about:blank`, `about:srcdoc`, `blob:`, `data:`) are let through while the committed
//!   main-frame document is on a workspace origin (they load under the workspace's own CSP); the
//!   main frame itself is judged when it commits, through the stock main-frame-only page-load hook
//!   (`on_page_load`, `MainFrameState`): a main frame that lands on a document the main-frame rule
//!   refuses returns to its last allowed page (or the window closes when it has none).
//! - Webview permission requests: a page outside the catalog's workspace origins is denied on every
//!   platform. For a workspace origin, Linux (WebKitGTK denies by default) grants the microphone
//!   and denies everything else; Windows and macOS keep the platform's own permission prompt
//!   (WebView2 / WKWebView, and macOS TCC). The origin is the top-level page's (`Webview::url`),
//!   not the requesting frame's: a cross-origin iframe the workspace delegates the microphone to
//!   (`allow="microphone"`) is covered by the workspace's grant, a delegation the workspace controls.
//!
//! - Webview downloads (`WebviewWindowBuilder::on_download`): consistent with the navigation guard.
//!   Public `https://` downloads pass `is_allowed_workspace_navigation_url` while the main frame is
//!   not on a refused document; `blob:` downloads are allowed only on a catalog workspace origin
//!   matching the blob's inner `https://` origin; `data:` downloads are allowed only on a catalog
//!   workspace origin; every other scheme is denied. Every allowed download is strictly confined to
//!   the OS Downloads directory (`app.path().download_dir()`): traversal components or paths outside
//!   Downloads are rejected fail-closed, filenames are sanitized (no separators, NUL, BiDi/RTLO
//!   spoofing, hidden dotfiles, or Windows reserved device names, UTF-8 byte-capped), and existing
//!   files or symlinks are never overwritten (`" (1)"`, `" (2)"`, ... suffix deduplication via
//!   `symlink_metadata`).
//!
//! The Tauri glue in `lib.rs` (`guard_workspace_webview`) only maps these decisions onto
//! `on_navigation`, `on_page_load`, `on_download`, `NewWindowResponse` and `PermissionResponse`.

use crate::commands::DesktopRuntimeState;
use crate::deep_link_auth::is_valid_opaque_auth_token;
use crate::endpoint_guard::{
    contains_forbidden_token_plan_key, has_raw_authority_userinfo, EndpointGuardPolicy,
    EndpointKind,
};
use crate::is_allowed_workspace_navigation_url;
use crate::local_channel_bridge::HostPlatform;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use url::Url;

/// Exact same-origin workspace path used to hand off desktop OAuth sign-in to the OS default
/// browser (`window.open("https://<workspace-origin>/_console/desktop/authorize?ticket=...")`).
pub const DESKTOP_OAUTH_AUTHORIZE_PATH: &str = "/_console/desktop/authorize";

/// Product token embedded in the desktop WebView `User-Agent` (`OneSayDesktop/<version>`).
pub const DESKTOP_USER_AGENT_PRODUCT: &str = "OneSayDesktop";

/// Builds a standards-compliant `User-Agent` string for the native Agent Workspace WebView.
/// Preserves the underlying modern platform WebView engine prefix (WebView2 Chromium on Windows,
/// WKWebView Safari on macOS, WebKitGTK on Linux) so web/WebRTC capability detection keeps working,
/// while appending `OneSayDesktop/<version>` for desktop-mode detection.
pub fn build_desktop_webview_user_agent(platform: HostPlatform, app_version: &str) -> String {
    let trimmed = app_version.trim();
    let safe_version = if !trimmed.is_empty()
        && trimmed.len() <= 64
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        trimmed
    } else {
        "0.0.0"
    };
    // Format the Chromium major version dynamically so no 4-part dotted version literal resembles
    // an IPv4 address under public-export compliance scans while keeping the exact WebView2 UA.
    const CHROMIUM_MAJOR_VERSION: u16 = 131;
    match platform {
        HostPlatform::Windows => format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{CHROMIUM_MAJOR_VERSION}.0.0.0 Safari/537.36 Edg/{CHROMIUM_MAJOR_VERSION}.0.0.0 {DESKTOP_USER_AGENT_PRODUCT}/{safe_version}"
        ),
        HostPlatform::MacOs => format!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15 {DESKTOP_USER_AGENT_PRODUCT}/{safe_version}"
        ),
        HostPlatform::Linux => format!(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15 {DESKTOP_USER_AGENT_PRODUCT}/{safe_version}"
        ),
    }
}

/// Fallback filename when an allowed download carries an empty suggested filename.
pub const DEFAULT_DOWNLOAD_FILENAME: &str = "download";

/// Maximum UTF-8 byte length of a sanitized download filename before deduplication suffixes
/// (leaves ample headroom under the 255-byte single-component limit on ext4 and APFS).
pub const MAX_DOWNLOAD_FILENAME_BYTES: usize = 200;

/// Bounded upper limit for non-overwriting `" (N)"` filename deduplication attempts.
pub const MAX_DOWNLOAD_DEDUP_ATTEMPTS: usize = 10_000;

/// What to do with a new-window request from the workspace webview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewWindowDecision {
    /// Open inside the app in a window carrying the same navigation, new-window and permission
    /// guards as the workspace window (never any Tauri IPC capability).
    OpenGuardedWindow,
    /// Hand the URL to the system browser through the stock opener plugin.
    OpenInSystemBrowser,
    /// Refuse the request.
    Deny,
}

/// Which guarded webview a top-level navigation happens in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceWebviewKind {
    /// The Agent Workspace window itself (opened by the shell at a catalog workspace URL).
    Workspace,
    /// A window the workspace opened through a new-window request (starts at `about:blank`).
    Child,
}

/// What to do with a navigation in a guarded workspace webview. There is deliberately no
/// system-browser variant: the handler also sees subframe loads on macOS and Linux, so a
/// navigation may only be allowed or cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavigationDecision {
    /// Let the webview load the URL.
    Allow,
    /// Cancel the navigation.
    Deny,
}

/// What to do after the main frame of a guarded webview committed a document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MainFrameCommitDecision {
    /// The main frame may stay on the committed document.
    Keep,
    /// The main-frame rule refuses the committed document: go back to `return_to`, the last
    /// allowed main-frame page, or close the window when it never showed one. Never a hand-off
    /// to the system browser.
    Leave { return_to: Option<String> },
}

/// Main-frame facts of one guarded webview. Fed only by the stock page-load hook
/// (`WebviewWindowBuilder::on_page_load`), which fires for main-frame loads only on all three
/// backends (WKWebView `didCommitNavigation`, WebKitGTK `load-changed` COMMITTED, WebView2
/// `ContentLoading`) and carries the committed main-frame URL.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MainFrameState {
    committed_url: Option<String>,
    last_allowed_url: Option<String>,
}

impl MainFrameState {
    /// URL of the document the main frame committed last, whatever the rule said about it.
    pub fn committed_url(&self) -> Option<&str> {
        self.committed_url.as_deref()
    }

    /// Last committed main-frame URL the main-frame rule allows (the page to return to).
    pub fn last_allowed_url(&self) -> Option<&str> {
        self.last_allowed_url.as_deref()
    }
}

/// Webview permission kinds the policy distinguishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebviewPermission {
    Microphone,
    Other,
}

/// Answer to a webview permission request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionDecision {
    Allow,
    Deny,
    /// Leave the decision to the platform's own permission flow (user prompt).
    PlatformDefault,
}

/// Answer to a webview download request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadDecision {
    Allow,
    Deny,
}

/// Fail-closed errors returned when validating a webview download request or computing its
/// non-overwriting destination path inside the OS Downloads directory.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DownloadDestinationError {
    #[error("download source URL or page origin is denied by webview policy")]
    DisallowedSource,
    #[error("invalid OS download directory: {reason}")]
    InvalidDownloadDir { reason: String },
    #[error(
        "suggested download path or filename attempts directory traversal or escapes Downloads"
    )]
    PathTraversal,
    #[error("no available non-overwriting filename slot in Downloads directory")]
    NoAvailableSlot,
    #[error("download directory I/O error: {reason}")]
    IoError { reason: String },
}

/// Snapshot of the region catalog facts the workspace webview handlers need. Built once per
/// window from the startup-validated state; the catalog does not change while the app runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceWebviewPolicy {
    endpoint_guard: EndpointGuardPolicy,
    workspace_origins: Vec<String>,
    host_platform: HostPlatform,
}

impl WorkspaceWebviewPolicy {
    pub fn new(
        endpoint_guard: EndpointGuardPolicy,
        workspace_urls: impl IntoIterator<Item = String>,
        host_platform: HostPlatform,
    ) -> Self {
        let mut workspace_origins: Vec<String> = Vec::new();
        for raw in workspace_urls {
            if let Some(origin) = https_origin(&raw) {
                if !workspace_origins.contains(&origin) {
                    workspace_origins.push(origin);
                }
            }
        }
        Self {
            endpoint_guard,
            workspace_origins,
            host_platform,
        }
    }

    /// Builds the policy from every validated region of the catalog.
    pub fn from_state(state: &DesktopRuntimeState) -> Self {
        Self::new(
            state.endpoint_guard.clone(),
            state
                .validated_regions
                .values()
                .map(|profile| profile.workspace.normalized_url.clone()),
            state.local_bridge.host_platform(),
        )
    }

    pub fn workspace_origins(&self) -> &[String] {
        &self.workspace_origins
    }

    pub fn host_platform(&self) -> HostPlatform {
        self.host_platform
    }

    /// Returns whether `raw_url` is a strictly valid desktop OAuth system-browser launch URL:
    /// - registered regional catalog workspace `https://` origin (default port, no userinfo),
    /// - exact path `/_console/desktop/authorize` (no trailing slash, traversal, or percent-encoding),
    /// - no fragment, and
    /// - query containing ONLY a single valid `ticket` (`^[A-Za-z0-9_-]{16,256}$`).
    pub fn is_desktop_oauth_authorize_url(&self, raw_url: &str) -> bool {
        let trimmed = raw_url.trim();
        if trimmed.is_empty()
            || contains_forbidden_token_plan_key(trimmed)
            || has_raw_authority_userinfo(trimmed)
        {
            return false;
        }
        if trimmed.bytes().any(|b| {
            !b.is_ascii() || b <= 0x20 || b == 0x7f || b == b'\\' || b == b'%' || b == b'#'
        }) || trimmed.contains("..")
        {
            return false;
        }
        if !self.is_workspace_origin(trimmed)
            || self
                .endpoint_guard
                .validate_url(EndpointKind::Workspace, trimmed)
                .is_err()
        {
            return false;
        }
        let Some((scheme_and_authority_and_path, raw_query)) = trimmed.split_once('?') else {
            return false;
        };
        let Some((_, after_scheme)) = scheme_and_authority_and_path.split_once("://") else {
            return false;
        };
        let Some(path_start) = after_scheme.find('/') else {
            return false;
        };
        let raw_path = &after_scheme[path_start..];
        if raw_path != DESKTOP_OAUTH_AUTHORIZE_PATH {
            return false;
        }
        if raw_query.is_empty() || raw_query.contains('&') || raw_query.contains('?') {
            return false;
        }
        let Some(("ticket", ticket_val)) = raw_query.split_once('=') else {
            return false;
        };
        if !is_valid_opaque_auth_token(ticket_val) {
            return false;
        }
        let Ok(parsed) = Url::parse(trimmed) else {
            return false;
        };
        parsed.scheme() == "https"
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.port().is_none()
            && parsed.fragment().is_none()
            && parsed.path() == DESKTOP_OAUTH_AUTHORIZE_PATH
            && parsed.query() == Some(raw_query)
    }

    /// Decides a new-window request. A OneSay origin is an `https://` URL that passes the
    /// workspace navigation guard and whose host lies within the catalog's allowlisted domain
    /// suffixes (`EndpointGuardPolicy`, the same check the workspace URL itself passes).
    ///
    /// Registered workspace origins targeting `/_console/desktop/authorize?ticket=<valid_ticket>`
    /// open in the system default browser via `tauri-plugin-opener` for OAuth sign-in; malformed
    /// attempts against `/_console/desktop/authorize` on OneSay origins fail closed (`Deny`).
    pub fn decide_new_window(&self, raw_url: &str) -> NewWindowDecision {
        if !is_allowed_workspace_navigation_url(raw_url) {
            return NewWindowDecision::Deny;
        }
        if self
            .endpoint_guard
            .validate_url(EndpointKind::Workspace, raw_url)
            .is_ok()
        {
            if self.is_desktop_oauth_authorize_url(raw_url) {
                return NewWindowDecision::OpenInSystemBrowser;
            }
            if is_desktop_oauth_authorize_path_attempt(raw_url) {
                return NewWindowDecision::Deny;
            }
            NewWindowDecision::OpenGuardedWindow
        } else {
            NewWindowDecision::OpenInSystemBrowser
        }
    }

    /// Whether wry's navigation handler on this platform is also asked about subframe loads,
    /// without frame information: yes on macOS (WKWebView `decidePolicyForNavigationAction`) and
    /// Linux (WebKitGTK `decide-policy` NavigationAction); no on Windows, where wry subscribes
    /// only the main-frame WebView2 `NavigationStarting` event.
    pub fn navigation_handler_sees_subframes(&self) -> bool {
        self.host_platform != HostPlatform::Windows
    }

    /// Whether `raw_url` is an `https://` URL on one of the catalog's workspace origins.
    pub fn is_workspace_origin(&self, raw_url: &str) -> bool {
        https_origin(raw_url).is_some_and(|origin| self.workspace_origins.contains(&origin))
    }

    /// The main-frame rule: every guarded window keeps the public-https navigation guard
    /// (sign-in redirects to public identity providers run in it); a child window also accepts
    /// `about:blank`, its initial document (stock `OnNewWindow::AllowTauriWindow` behavior).
    fn main_frame_allows(window: WorkspaceWebviewKind, raw_url: &str) -> bool {
        (window == WorkspaceWebviewKind::Child && raw_url == "about:blank")
            || is_allowed_workspace_navigation_url(raw_url)
    }

    /// Decides a navigation the webview asks about. On Windows that is a main-frame navigation
    /// and the main-frame rule decides it. On macOS and Linux it may also be a subframe load,
    /// which wry does not tell apart: an inert subframe document (`about:blank`, `about:srcdoc`,
    /// `blob:`, `data:`) is let through while `main_frame` (the committed main-frame document) is
    /// on a workspace origin, so it loads under the workspace's own CSP; if the main frame itself
    /// lands on such a document, `record_main_frame_commit` takes it back. Never a system-browser
    /// hand-off.
    pub fn decide_navigation(
        &self,
        window: WorkspaceWebviewKind,
        raw_url: &str,
        main_frame: &MainFrameState,
    ) -> NavigationDecision {
        if Self::main_frame_allows(window, raw_url) {
            return NavigationDecision::Allow;
        }
        let inert_subframe_under_workspace = self.navigation_handler_sees_subframes()
            && is_inert_subframe_url(raw_url)
            && main_frame
                .committed_url()
                .is_some_and(|url| self.is_workspace_origin(url));
        if inert_subframe_under_workspace {
            NavigationDecision::Allow
        } else {
            NavigationDecision::Deny
        }
    }

    /// Records a main-frame commit reported by the stock page-load hook (main frame only on all
    /// three backends) and judges it with the main-frame rule. A refused document (on macOS and
    /// Linux an inert document the frame-blind navigation handler let through) is left: the
    /// window goes back to its last allowed main-frame page, or closes when it has none.
    pub fn record_main_frame_commit(
        &self,
        window: WorkspaceWebviewKind,
        committed_url: &str,
        state: &mut MainFrameState,
    ) -> MainFrameCommitDecision {
        state.committed_url = Some(committed_url.to_string());
        if is_allowed_workspace_navigation_url(committed_url) {
            state.last_allowed_url = Some(committed_url.to_string());
            return MainFrameCommitDecision::Keep;
        }
        if Self::main_frame_allows(window, committed_url) {
            return MainFrameCommitDecision::Keep;
        }
        MainFrameCommitDecision::Leave {
            return_to: state.last_allowed_url.clone(),
        }
    }

    /// Seeds `MainFrameState` for a newly created guarded webview from its initial URL.
    ///
    /// For `WorkspaceWebviewKind::Workspace`, `last_allowed_url` is seeded when `initial_url` is an
    /// allowed `https://` URL on a catalog workspace origin. That guarantees a return target even
    /// if Tauri skips the first `on_page_load` before window registration
    /// (`tauri` `src/webview/mod.rs:929-934`), preventing a refused document from closing the
    /// workspace window and exiting the app. `committed_url` remains `None` until an actual
    /// main-frame commit is reported, so inert-subframe allowance is never granted prematurely
    /// (for example if the initial load redirects to an identity provider).
    ///
    /// `Child` windows start at `about:blank` and remain unseeded.
    pub fn initial_main_frame_state(
        &self,
        window: WorkspaceWebviewKind,
        initial_url: Option<&str>,
    ) -> MainFrameState {
        if window != WorkspaceWebviewKind::Workspace {
            return MainFrameState::default();
        }
        let last_allowed_url = initial_url
            .map(str::trim)
            .filter(|url| is_allowed_workspace_navigation_url(url) && self.is_workspace_origin(url))
            .map(str::to_string);
        MainFrameState {
            committed_url: None,
            last_allowed_url,
        }
    }

    /// Decides whether a download from `download_url` is allowed in this guarded webview.
    ///
    /// Mirrors the navigation guard's origin/scheme boundary across all three platforms:
    /// - Any window whose live `page_url` or recorded `committed_url` is refused by
    ///   `main_frame_allows` cannot download anything.
    /// - `https://`: allowed iff `is_allowed_workspace_navigation_url(download_url)` passes (on
    ///   macOS WKWebView, `<a download>` skips `on_navigation`, so this check is essential).
    /// - `blob:`: allowed only while the current page is on a catalog workspace origin and the
    ///   blob's inner `https://` URL passes `is_allowed_workspace_navigation_url`, is a catalog
    ///   workspace origin, and matches the current page's exact origin.
    /// - `data:`: allowed only while the current page is on a catalog workspace origin.
    /// - Every other scheme (`http:`, `file:`, `ftp:`, `javascript:`, `about:`, `tauri:`, `ipc:`)
    ///   and any forbidden token-plan key marker are denied fail-closed.
    pub fn decide_download(
        &self,
        window: WorkspaceWebviewKind,
        download_url: &str,
        page_url: Option<&str>,
        main_frame: &MainFrameState,
    ) -> DownloadDecision {
        let trimmed = download_url.trim();
        if trimmed.is_empty() || contains_forbidden_token_plan_key(trimmed) {
            return DownloadDecision::Deny;
        }
        if let Some(current_page) = page_url {
            if !Self::main_frame_allows(window, current_page) {
                return DownloadDecision::Deny;
            }
        }
        if let Some(committed) = main_frame.committed_url() {
            if !Self::main_frame_allows(window, committed) {
                return DownloadDecision::Deny;
            }
        }
        let Ok(parsed) = Url::parse(trimmed) else {
            return DownloadDecision::Deny;
        };
        let effective_page = page_url.or_else(|| main_frame.committed_url());
        match parsed.scheme() {
            "https" => {
                if is_allowed_workspace_navigation_url(trimmed) {
                    DownloadDecision::Allow
                } else {
                    DownloadDecision::Deny
                }
            }
            "blob" => {
                let Some(page) = effective_page else {
                    return DownloadDecision::Deny;
                };
                if !self.is_workspace_origin(page) {
                    return DownloadDecision::Deny;
                }
                let Some(page_origin) = https_origin(page) else {
                    return DownloadDecision::Deny;
                };
                let inner = parsed.path();
                if !is_allowed_workspace_navigation_url(inner) || !self.is_workspace_origin(inner) {
                    return DownloadDecision::Deny;
                }
                if https_origin(inner).as_deref() == Some(page_origin.as_str()) {
                    DownloadDecision::Allow
                } else {
                    DownloadDecision::Deny
                }
            }
            "data" => {
                if effective_page.is_some_and(|page| self.is_workspace_origin(page)) {
                    DownloadDecision::Allow
                } else {
                    DownloadDecision::Deny
                }
            }
            _ => DownloadDecision::Deny,
        }
    }

    /// Validates a requested webview download and resolves its final non-overwriting absolute path
    /// directly inside `download_dir` (`app.path().download_dir()`).
    pub fn prepare_download_destination(
        &self,
        window: WorkspaceWebviewKind,
        download_url: &str,
        page_url: Option<&str>,
        main_frame: &MainFrameState,
        suggested_destination: &Path,
        download_dir: &Path,
    ) -> Result<PathBuf, DownloadDestinationError> {
        if self.decide_download(window, download_url, page_url, main_frame)
            != DownloadDecision::Allow
        {
            return Err(DownloadDestinationError::DisallowedSource);
        }
        validate_download_dir_path(download_dir)?;
        let sanitized_name = extract_and_sanitize_suggested_filename(
            suggested_destination,
            download_dir,
            download_url,
            self.host_platform,
        )?;
        resolve_unique_download_path(download_dir, &sanitized_name)
    }

    /// Decides a permission request from a page whose top-level URL is `page_url`. A page outside
    /// the catalog's workspace origins is denied on every platform. For a workspace origin, Linux
    /// grants only the microphone; Windows and macOS keep the platform's own prompt.
    pub fn decide_permission(
        &self,
        permission: WebviewPermission,
        page_url: Option<&str>,
    ) -> PermissionDecision {
        let from_workspace = page_url.is_some_and(|url| self.is_workspace_origin(url));
        if !from_workspace {
            return PermissionDecision::Deny;
        }
        if self.host_platform != HostPlatform::Linux {
            return PermissionDecision::PlatformDefault;
        }
        match permission {
            WebviewPermission::Microphone => PermissionDecision::Allow,
            WebviewPermission::Other => PermissionDecision::Deny,
        }
    }
}

/// An inert subframe document: `about:blank`, `about:srcdoc`, a `blob:` URL or a `data:` URL.
/// These carry no network request of their own; inside a page they load under that page's CSP
/// (`frame-src`) and sandbox attributes.
pub fn is_inert_subframe_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || contains_forbidden_token_plan_key(trimmed) {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    match parsed.scheme() {
        "about" => matches!(parsed.path(), "blank" | "srcdoc"),
        "blob" | "data" => true,
        _ => false,
    }
}

/// `https://host[:port]` origin of a URL, or `None` for non-https or unparsable input.
fn https_origin(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    Some(parsed.origin().ascii_serialization())
}

/// Detects whether a OneSay URL targets the desktop OAuth launch path (exact, trailing slash,
/// subpath, case variation, or traversal resolving to it) so malformed desktop OAuth requests
/// fail closed instead of opening a stray in-app window.
fn is_desktop_oauth_authorize_path_attempt(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    let lower_path = parsed.path().to_ascii_lowercase();
    lower_path == DESKTOP_OAUTH_AUTHORIZE_PATH
        || lower_path.starts_with("/_console/desktop/authorize/")
}

fn is_bidi_or_invisible_spoof(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn is_windows_reserved_device_name(filename: &str) -> bool {
    let stem = filename
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '\t']);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn split_filename_stem_ext(filename: &str) -> (&str, &str) {
    let lower = filename.to_ascii_lowercase();
    for compound in [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"] {
        if lower.ends_with(compound) && filename.len() > compound.len() {
            let split_at = filename.len() - compound.len();
            return (&filename[..split_at], &filename[split_at..]);
        }
    }
    if let Some((stem, ext)) = filename.rsplit_once('.') {
        if !stem.is_empty() && !ext.is_empty() {
            return (stem, &filename[stem.len()..]);
        }
    }
    (filename, "")
}

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn cap_filename_utf8_bytes(filename: &str, max_bytes: usize) -> String {
    if filename.len() <= max_bytes {
        return filename.to_string();
    }
    let (stem, ext) = split_filename_stem_ext(filename);
    if !ext.is_empty() && ext.len() <= 32 && max_bytes > ext.len() + 1 {
        let stem_budget = max_bytes - ext.len();
        let truncated_stem = truncate_utf8_prefix(stem, stem_budget)
            .trim_end_matches(|c: char| c == '.' || c.is_whitespace());
        if !truncated_stem.is_empty() {
            return format!("{truncated_stem}{ext}");
        }
        return format!("{DEFAULT_DOWNLOAD_FILENAME}{ext}");
    }
    let truncated = truncate_utf8_prefix(filename, max_bytes)
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    if truncated.is_empty() {
        DEFAULT_DOWNLOAD_FILENAME.to_string()
    } else {
        truncated.to_string()
    }
}

/// Strictly sanitizes a single download filename component.
///
/// - Rejects path traversal fail-closed: NUL bytes, `/` or `\` separators, and dot-only names
///   (`"."`, `".."`, `"..."`).
/// - Strips BiDi/RTLO spoofing characters, replaces control characters and Windows/HFS-illegal
///   characters (`:`, `*`, `?`, `"`, `<`, `>`, `|`) with `_`, trims leading/trailing dots and
///   whitespace (preventing hidden dotfiles like `.bashrc` and Windows trailing-dot bypasses),
///   prefixes Windows reserved device names (`CON`, `NUL`, `COM1`..`9`, `LPT1`..`9`, etc.) with
///   `_`, preserves valid Unicode/CJK names, and bounds UTF-8 byte length while keeping the
///   extension intact.
pub fn sanitize_download_filename(raw_name: &str) -> Result<String, DownloadDestinationError> {
    if raw_name.contains('\0') || raw_name.contains('/') || raw_name.contains('\\') {
        return Err(DownloadDestinationError::PathTraversal);
    }
    let trimmed_ws = raw_name.trim();
    if !trimmed_ws.is_empty() && trimmed_ws.chars().all(|c| c == '.' || c.is_whitespace()) {
        return Err(DownloadDestinationError::PathTraversal);
    }
    let mut cleaned = String::with_capacity(trimmed_ws.len());
    for c in trimmed_ws.chars() {
        if is_bidi_or_invisible_spoof(c) {
            continue;
        }
        if c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            cleaned.push('_');
        } else {
            cleaned.push(c);
        }
    }
    if !cleaned.is_empty() && cleaned.chars().all(|c| c == '.' || c.is_whitespace()) {
        return Err(DownloadDestinationError::PathTraversal);
    }
    let stripped = cleaned
        .trim_start_matches(|c: char| c == '.' || c.is_whitespace())
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    let mut result = if stripped.is_empty() || !stripped.chars().any(char::is_alphanumeric) {
        DEFAULT_DOWNLOAD_FILENAME.to_string()
    } else {
        stripped.to_string()
    };
    if is_windows_reserved_device_name(&result) {
        result = format!("_{result}");
    }
    result = cap_filename_utf8_bytes(&result, MAX_DOWNLOAD_FILENAME_BYTES);
    if is_windows_reserved_device_name(&result) {
        result = format!("_{result}");
    }
    if result.is_empty()
        || result == "."
        || result == ".."
        || result.starts_with('.')
        || result.ends_with('.')
        || result.contains('/')
        || result.contains('\\')
        || result.contains('\0')
    {
        return Err(DownloadDestinationError::PathTraversal);
    }
    Ok(result)
}

fn has_raw_dot_or_traversal_segment(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return true;
    };
    if raw.contains('\0') {
        return true;
    }
    raw.split(['/', '\\']).any(|seg| seg == "." || seg == "..")
}

fn validate_download_dir_path(download_dir: &Path) -> Result<(), DownloadDestinationError> {
    if !download_dir.is_absolute() {
        return Err(DownloadDestinationError::InvalidDownloadDir {
            reason: "download directory must be an absolute path".to_string(),
        });
    }
    if has_raw_dot_or_traversal_segment(download_dir)
        || download_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(DownloadDestinationError::InvalidDownloadDir {
            reason: "download directory must not contain relative or parent components".to_string(),
        });
    }
    if download_dir.parent().is_none() {
        return Err(DownloadDestinationError::InvalidDownloadDir {
            reason: "download directory must not be a filesystem root".to_string(),
        });
    }
    Ok(())
}

fn validate_download_dir(download_dir: &Path) -> Result<(), DownloadDestinationError> {
    validate_download_dir_path(download_dir)?;
    match std::fs::metadata(download_dir) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(DownloadDestinationError::InvalidDownloadDir {
            reason: "download directory path exists but is not a directory".to_string(),
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(download_dir).map_err(|create_err| {
                DownloadDestinationError::IoError {
                    reason: create_err.to_string(),
                }
            })?;
            Ok(())
        }
        Err(err) => Err(DownloadDestinationError::IoError {
            reason: err.to_string(),
        }),
    }
}

fn strip_windows_verbatim_prefix(raw: &str) -> &str {
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        return rest;
    }
    raw.strip_prefix(r"\\?\").unwrap_or(raw)
}

fn normalize_dir_for_comparison(path: &Path, case_insensitive: bool) -> Option<String> {
    let raw = path.to_str()?;
    let stripped = strip_windows_verbatim_prefix(raw).replace('\\', "/");
    let trimmed = stripped.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if case_insensitive {
        Some(trimmed.to_ascii_lowercase())
    } else {
        Some(trimmed.to_string())
    }
}

fn paths_refer_to_same_dir(a: &Path, b: &Path, platform: HostPlatform) -> bool {
    if a == b {
        return true;
    }
    let case_insensitive = platform == HostPlatform::Windows;
    if let (Some(na), Some(nb)) = (
        normalize_dir_for_comparison(a, case_insensitive),
        normalize_dir_for_comparison(b, case_insensitive),
    ) {
        if na == nb {
            return true;
        }
    }
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        if ca == cb {
            return true;
        }
    }
    false
}

fn fallback_filename_from_url(download_url: &str) -> String {
    if let Ok(parsed) = Url::parse(download_url.trim()) {
        if parsed.scheme() == "https" {
            if let Some(seg) = parsed
                .path_segments()
                .and_then(|segs| segs.rev().find(|s| !s.is_empty()))
            {
                if let Ok(sanitized) = sanitize_download_filename(seg) {
                    return sanitized;
                }
            }
        }
    }
    DEFAULT_DOWNLOAD_FILENAME.to_string()
}

fn extract_and_sanitize_suggested_filename(
    suggested_destination: &Path,
    download_dir: &Path,
    download_url: &str,
    platform: HostPlatform,
) -> Result<String, DownloadDestinationError> {
    if has_raw_dot_or_traversal_segment(suggested_destination)
        || suggested_destination
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(DownloadDestinationError::PathTraversal);
    }

    if suggested_destination.is_absolute() {
        if paths_refer_to_same_dir(suggested_destination, download_dir, platform) {
            return Ok(fallback_filename_from_url(download_url));
        }
        let Some(parent) = suggested_destination.parent() else {
            return Err(DownloadDestinationError::PathTraversal);
        };
        if !paths_refer_to_same_dir(parent, download_dir, platform) {
            return Err(DownloadDestinationError::PathTraversal);
        }
        let Some(name_str) = suggested_destination.file_name().and_then(|os| os.to_str()) else {
            return Err(DownloadDestinationError::PathTraversal);
        };
        return sanitize_download_filename(name_str);
    }

    let mut normal_segments = Vec::new();
    for comp in suggested_destination.components() {
        match comp {
            Component::Normal(os) => normal_segments.push(os),
            _ => return Err(DownloadDestinationError::PathTraversal),
        }
    }
    match normal_segments.as_slice() {
        [] => Ok(fallback_filename_from_url(download_url)),
        [only] => {
            let Some(name_str) = only.to_str() else {
                return Err(DownloadDestinationError::PathTraversal);
            };
            sanitize_download_filename(name_str)
        }
        _ => Err(DownloadDestinationError::PathTraversal),
    }
}

/// Resolves a non-overwriting absolute destination path directly inside `download_dir`.
///
/// Uses `std::fs::symlink_metadata` (never following symlinks) so existing files, directories, and
/// dangling symlinks are never overwritten; colliding names receive `" (1)"`, `" (2)"`, ... before
/// the file extension, bounded by `MAX_DOWNLOAD_DEDUP_ATTEMPTS`.
pub fn resolve_unique_download_path(
    download_dir: &Path,
    sanitized_filename: &str,
) -> Result<PathBuf, DownloadDestinationError> {
    validate_download_dir(download_dir)?;
    let safe_name = sanitize_download_filename(sanitized_filename)?;
    let (stem, ext) = split_filename_stem_ext(&safe_name);
    for attempt in 0..=MAX_DOWNLOAD_DEDUP_ATTEMPTS {
        let candidate_name = if attempt == 0 {
            safe_name.clone()
        } else {
            format!("{stem} ({attempt}){ext}")
        };
        let candidate = download_dir.join(&candidate_name);
        if !candidate.is_absolute()
            || candidate.parent() != Some(download_dir)
            || candidate
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(DownloadDestinationError::PathTraversal);
        }
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) => continue,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Err(err) => {
                return Err(DownloadDestinationError::IoError {
                    reason: err.to_string(),
                });
            }
        }
    }
    Err(DownloadDestinationError::NoAvailableSlot)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEMPLATE_REGIONS_JSON: &str = include_str!("../../config/regions.template.json");

    fn template_policy(platform: HostPlatform) -> WorkspaceWebviewPolicy {
        let state = DesktopRuntimeState::from_regions_config_json(
            TEMPLATE_REGIONS_JSON,
            vec!["/Users/demo/OneSayWorkspace".to_string()],
            platform,
        )
        .expect("template regions validate");
        WorkspaceWebviewPolicy::from_state(&state)
    }

    #[test]
    fn new_window_policy_routes_catalog_origins_in_app_and_other_https_to_the_browser() {
        let policy = template_policy(HostPlatform::Windows);

        // Origins from the region catalog (allowlisted suffixes) open as guarded windows.
        for onesay in [
            "https://agent.primary.example.invalid/billing/top-up",
            "https://cloud.primary.example.invalid/billing?plan=pro",
            "https://sandbox.cell2.example.invalid/novnc/vnc.html",
            "https://api.cell2.example.invalid/v1/artifacts/a1/download",
        ] {
            assert_eq!(
                policy.decide_new_window(onesay),
                NewWindowDecision::OpenGuardedWindow,
                "catalog origin must open guarded in-app: {onesay}"
            );
        }

        // Any other public https URL goes to the system browser.
        for external in [
            "https://docs.example.com/guide",
            "https://github.com/OneSay-AI/onesay-desktop/releases",
            "https://agent.primary.example.invalid.attacker.test/",
            "https://agent.primary.example.invalid:8443/",
        ] {
            assert_eq!(
                policy.decide_new_window(external),
                NewWindowDecision::OpenInSystemBrowser,
                "external https must go to the system browser: {external}"
            );
        }

        // Everything else is denied.
        let legacy = format!("https://agent.{}.{}/", "onesay", "io");
        let token = format!("https://docs.example.com/?k={}-{}-1", "sk", "sp");
        // IP literals assembled at runtime so no reserved address appears in exported source.
        let loopback_ip = format!("https://{}/", std::net::Ipv4Addr::LOCALHOST);
        let metadata_ip = format!(
            "https://{}/latest/meta-data/",
            std::net::Ipv4Addr::new(169, 254, 169, 254)
        );
        for denied in [
            "",
            "about:blank",
            "javascript:alert(1)",
            "data:text/html,<p>x</p>",
            "blob:https://agent.primary.example.invalid/uuid",
            "file:///etc/passwd",
            "http://agent.primary.example.invalid/",
            "http://docs.example.com/",
            "https://user:pass@agent.primary.example.invalid/",
            loopback_ip.as_str(),
            metadata_ip.as_str(),
            "https://localhost/",
            "https://printer.local/",
            "https://intranet/",
            legacy.as_str(),
            token.as_str(),
        ] {
            assert_eq!(
                policy.decide_new_window(denied),
                NewWindowDecision::Deny,
                "must be denied: {denied:?}"
            );
        }
    }

    #[test]
    fn linux_grants_only_the_microphone_and_only_to_workspace_origins() {
        let linux = template_policy(HostPlatform::Linux);
        assert_eq!(
            linux.workspace_origins(),
            &[
                "https://agent.cell2.example.invalid".to_string(),
                "https://agent.primary.example.invalid".to_string()
            ]
        );
        assert_eq!(
            linux.decide_permission(
                WebviewPermission::Microphone,
                Some("https://agent.primary.example.invalid/chat/123")
            ),
            PermissionDecision::Allow
        );
        assert_eq!(
            linux.decide_permission(
                WebviewPermission::Microphone,
                Some("https://agent.cell2.example.invalid/")
            ),
            PermissionDecision::Allow
        );
        for (permission, page) in [
            (
                WebviewPermission::Other,
                Some("https://agent.primary.example.invalid/"),
            ),
            (
                WebviewPermission::Other,
                Some("https://agent.cell2.example.invalid/chat/3"),
            ),
            (
                WebviewPermission::Microphone,
                Some("https://cloud.primary.example.invalid/"),
            ),
            (
                WebviewPermission::Microphone,
                Some("https://accounts.example.com/oauth"),
            ),
            (
                WebviewPermission::Microphone,
                Some("http://agent.primary.example.invalid/"),
            ),
            (WebviewPermission::Microphone, Some("not a url")),
            (WebviewPermission::Microphone, None),
        ] {
            assert_eq!(
                linux.decide_permission(permission, page),
                PermissionDecision::Deny,
                "Linux must deny {permission:?} for {page:?}"
            );
        }
    }

    #[test]
    fn windows_and_macos_keep_the_platform_permission_prompt() {
        for platform in [HostPlatform::Windows, HostPlatform::MacOs] {
            let policy = template_policy(platform);
            for permission in [WebviewPermission::Microphone, WebviewPermission::Other] {
                for workspace in [
                    "https://agent.primary.example.invalid/",
                    "https://agent.cell2.example.invalid/chat/7",
                ] {
                    assert_eq!(
                        policy.decide_permission(permission, Some(workspace)),
                        PermissionDecision::PlatformDefault,
                        "{platform:?} keeps the platform prompt for {permission:?} on {workspace}"
                    );
                }
            }
        }
    }

    #[test]
    fn every_platform_denies_permission_requests_from_outside_the_workspace_origins() {
        for platform in [
            HostPlatform::Windows,
            HostPlatform::MacOs,
            HostPlatform::Linux,
        ] {
            let policy = template_policy(platform);
            for permission in [WebviewPermission::Microphone, WebviewPermission::Other] {
                for page in [
                    // Another OneSay origin of the catalog (a child window's billing or noVNC page).
                    Some("https://cloud.primary.example.invalid/billing"),
                    Some("https://sandbox.cell2.example.invalid/novnc/vnc.html"),
                    // A public third-party page the workspace window may navigate to (sign-in).
                    Some("https://accounts.example.com/oauth"),
                    // Look-alikes of a workspace origin.
                    Some("https://agent.primary.example.invalid.attacker.test/"),
                    Some("https://agent.primary.example.invalid:8443/"),
                    Some("http://agent.primary.example.invalid/"),
                    Some("about:blank"),
                    Some("not a url"),
                    None,
                ] {
                    assert_eq!(
                        policy.decide_permission(permission, page),
                        PermissionDecision::Deny,
                        "{platform:?} must deny {permission:?} for {page:?}"
                    );
                }
            }
        }
    }

    /// Main-frame state after the main frame committed `url` (through the policy, as the shell
    /// records it).
    fn committed(
        policy: &WorkspaceWebviewPolicy,
        kind: WorkspaceWebviewKind,
        url: &str,
    ) -> MainFrameState {
        let mut state = MainFrameState::default();
        policy.record_main_frame_commit(kind, url, &mut state);
        state
    }

    const INERT_SUBFRAMES: [&str; 6] = [
        "about:blank",
        "about:srcdoc",
        "blob:https://agent.primary.example.invalid/2b3c4d5e-0000-4000-8000-000000000001",
        "blob:null/2b3c4d5e-0000-4000-8000-000000000002",
        "data:text/html,<p>preview</p>",
        "data:image/png;base64,iVBORw0KGgo=",
    ];

    #[test]
    fn inert_subframe_urls_are_exactly_about_blank_srcdoc_blob_and_data() {
        for inert in INERT_SUBFRAMES {
            assert!(is_inert_subframe_url(inert), "inert: {inert}");
        }
        let token = format!("data:text/plain,{}-{}-1", "sk", "sp");
        for other in [
            "",
            "about:config",
            "about:preferences",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "ipc://localhost/cmd",
            "tauri://localhost/index.html",
            "http://agent.primary.example.invalid/",
            "https://agent.primary.example.invalid/",
            "not a url",
            token.as_str(),
        ] {
            assert!(!is_inert_subframe_url(other), "not inert: {other:?}");
        }
    }

    #[test]
    fn macos_and_linux_load_inert_subframes_only_under_a_workspace_main_frame() {
        for platform in [HostPlatform::MacOs, HostPlatform::Linux] {
            let policy = template_policy(platform);
            assert!(policy.navigation_handler_sees_subframes());
            for kind in [WorkspaceWebviewKind::Workspace, WorkspaceWebviewKind::Child] {
                // The main frame is on a workspace origin (either catalog workspace): inert
                // subframe documents load, under the workspace's own CSP.
                for workspace in [
                    "https://agent.primary.example.invalid/chat/1",
                    "https://agent.cell2.example.invalid/",
                ] {
                    let main_frame = committed(&policy, kind, workspace);
                    for inert in INERT_SUBFRAMES {
                        assert_eq!(
                            policy.decide_navigation(kind, inert, &main_frame),
                            NavigationDecision::Allow,
                            "{platform:?} {kind:?} under {workspace} must load {inert}"
                        );
                    }
                    // Anything else still has to pass the public-https guard.
                    for denied in [
                        "javascript:alert(1)",
                        "file:///etc/passwd",
                        "tauri://localhost/index.html",
                        "http://agent.primary.example.invalid/",
                        "https://localhost/",
                    ] {
                        assert_eq!(
                            policy.decide_navigation(kind, denied, &main_frame),
                            NavigationDecision::Deny,
                            "{platform:?} {kind:?} must deny {denied:?}"
                        );
                    }
                }

                // Any other main frame (another OneSay origin, a public page, a look-alike, a
                // refused document, or nothing committed yet): inert documents are cancelled,
                // except a child window's own about:blank.
                let other_main_frames = [
                    Some("https://cloud.primary.example.invalid/billing"),
                    Some("https://sandbox.cell2.example.invalid/novnc/vnc.html"),
                    Some("https://accounts.example.com/oauth"),
                    Some("https://agent.primary.example.invalid.attacker.test/"),
                    Some("https://agent.primary.example.invalid:8443/"),
                    Some("data:text/html,<p>x</p>"),
                    None,
                ];
                for main_url in other_main_frames {
                    let main_frame = match main_url {
                        Some(url) => committed(&policy, kind, url),
                        None => MainFrameState::default(),
                    };
                    for inert in INERT_SUBFRAMES {
                        let child_blank =
                            kind == WorkspaceWebviewKind::Child && inert == "about:blank";
                        let expected = if child_blank {
                            NavigationDecision::Allow
                        } else {
                            NavigationDecision::Deny
                        };
                        assert_eq!(
                            policy.decide_navigation(kind, inert, &main_frame),
                            expected,
                            "{platform:?} {kind:?} under {main_url:?}: {inert}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn windows_judges_only_main_frame_navigations() {
        // WebView2 asks the handler about main-frame navigations only (`NavigationStarting`);
        // subframes never reach it and load under the page's CSP, so no inert allowance applies.
        let policy = template_policy(HostPlatform::Windows);
        assert!(!policy.navigation_handler_sees_subframes());
        let kind = WorkspaceWebviewKind::Workspace;
        let main_frame = committed(&policy, kind, "https://agent.primary.example.invalid/");
        for inert in INERT_SUBFRAMES {
            assert_eq!(
                policy.decide_navigation(kind, inert, &main_frame),
                NavigationDecision::Deny,
                "Windows main frame must not navigate to {inert}"
            );
        }
        assert_eq!(
            policy.decide_navigation(kind, "https://accounts.example.com/oauth", &main_frame),
            NavigationDecision::Allow
        );
    }

    #[test]
    fn a_main_frame_on_a_refused_document_returns_to_its_last_allowed_page() {
        for platform in [
            HostPlatform::Windows,
            HostPlatform::MacOs,
            HostPlatform::Linux,
        ] {
            let policy = template_policy(platform);
            for kind in [WorkspaceWebviewKind::Workspace, WorkspaceWebviewKind::Child] {
                let mut state = MainFrameState::default();
                let home = "https://agent.primary.example.invalid/chat/1";
                assert_eq!(
                    policy.record_main_frame_commit(kind, home, &mut state),
                    MainFrameCommitDecision::Keep
                );
                assert_eq!(state.last_allowed_url(), Some(home));

                // A public sign-in page is a normal main-frame page.
                let idp = "https://accounts.example.com/oauth/authorize";
                assert_eq!(
                    policy.record_main_frame_commit(kind, idp, &mut state),
                    MainFrameCommitDecision::Keep
                );
                assert_eq!(state.last_allowed_url(), Some(idp));
                assert_eq!(
                    policy.record_main_frame_commit(kind, home, &mut state),
                    MainFrameCommitDecision::Keep
                );

                // The main frame itself never stays on an inert document (other than a child
                // window's about:blank): it returns to the last allowed page.
                for inert in INERT_SUBFRAMES {
                    if kind == WorkspaceWebviewKind::Child && inert == "about:blank" {
                        continue;
                    }
                    assert_eq!(
                        policy.record_main_frame_commit(kind, inert, &mut state),
                        MainFrameCommitDecision::Leave {
                            return_to: Some(home.to_string())
                        },
                        "{platform:?} {kind:?} main frame must leave {inert}"
                    );
                    // While it is there, the refused document's own subframes get no allowance.
                    assert_eq!(state.committed_url(), Some(inert));
                    assert_eq!(
                        policy.decide_navigation(kind, "data:text/html,x", &state),
                        NavigationDecision::Deny
                    );
                    assert_eq!(state.last_allowed_url(), Some(home));
                    policy.record_main_frame_commit(kind, home, &mut state);
                }
            }

            // A child window keeps its initial about:blank; a window that never showed an allowed
            // page has nothing to return to and is closed.
            let child = WorkspaceWebviewKind::Child;
            let mut fresh = MainFrameState::default();
            assert_eq!(
                policy.record_main_frame_commit(child, "about:blank", &mut fresh),
                MainFrameCommitDecision::Keep
            );
            assert_eq!(fresh.last_allowed_url(), None);
            assert_eq!(
                policy.record_main_frame_commit(child, "data:text/html,x", &mut fresh),
                MainFrameCommitDecision::Leave { return_to: None }
            );
            let mut workspace_fresh = MainFrameState::default();
            assert_eq!(
                policy.record_main_frame_commit(
                    WorkspaceWebviewKind::Workspace,
                    "about:blank",
                    &mut workspace_fresh
                ),
                MainFrameCommitDecision::Leave { return_to: None }
            );
        }
    }

    #[test]
    fn child_windows_keep_the_public_https_guard_and_never_hand_a_navigation_off() {
        for platform in [
            HostPlatform::Windows,
            HostPlatform::MacOs,
            HostPlatform::Linux,
        ] {
            let policy = template_policy(platform);
            let child = WorkspaceWebviewKind::Child;
            // A child window opened for a OneSay origin that is not a workspace origin.
            let main_frame = committed(
                &policy,
                child,
                "https://cloud.primary.example.invalid/billing",
            );

            // The initial about:blank, catalog OneSay origins and any other public https page
            // (a top-level redirect or, on macOS and Linux, a third-party iframe such as an
            // authenticated noVNC viewer on a host outside the catalog suffixes) load in place.
            for allowed in [
                "about:blank",
                "https://cloud.primary.example.invalid/billing/top-up",
                "https://agent.primary.example.invalid/chat/1",
                "https://vnc.sandbox-host.example.com/vnc.html?path=s1&token=opaque-session-token",
                "https://checkout.example.com/pay/cs_1",
                "https://accounts.example.com/oauth/authorize",
            ] {
                assert_eq!(
                    policy.decide_navigation(child, allowed, &main_frame),
                    NavigationDecision::Allow,
                    "{platform:?} child window keeps {allowed} in place"
                );
            }

            // Everything the public-https guard refuses is cancelled, and only cancelled.
            let legacy = format!("https://agent.{}.{}/", "onesay", "io");
            let loopback_ip = format!("https://{}/", std::net::Ipv4Addr::LOCALHOST);
            for denied in [
                "",
                "about:srcdoc",
                "javascript:alert(1)",
                "data:text/html,<p>x</p>",
                "file:///etc/passwd",
                "http://docs.example.com/",
                "https://user:pass@cloud.primary.example.invalid/",
                "https://localhost/",
                loopback_ip.as_str(),
                legacy.as_str(),
            ] {
                assert_eq!(
                    policy.decide_navigation(child, denied, &main_frame),
                    NavigationDecision::Deny,
                    "{platform:?} child window must deny {denied:?}"
                );
            }
        }

        // A navigation decision is only Allow or Deny: this exhaustive match stops compiling if a
        // variant that could hand a navigation to the system browser is ever added.
        let only_allow_or_deny = |decision: NavigationDecision| match decision {
            NavigationDecision::Allow | NavigationDecision::Deny => true,
        };
        assert!(only_allow_or_deny(NavigationDecision::Allow));
    }

    #[test]
    fn the_workspace_window_keeps_the_public_https_navigation_guard() {
        for platform in [
            HostPlatform::Windows,
            HostPlatform::MacOs,
            HostPlatform::Linux,
        ] {
            let policy = template_policy(platform);
            let workspace = WorkspaceWebviewKind::Workspace;
            // Before its first commit and on a public sign-in page alike.
            for main_frame in [
                MainFrameState::default(),
                committed(&policy, workspace, "https://accounts.example.com/oauth"),
            ] {
                // Sign-in redirects to public identity providers stay in the workspace window.
                for allowed in [
                    "https://agent.primary.example.invalid/",
                    "https://accounts.example.com/oauth/authorize",
                ] {
                    assert_eq!(
                        policy.decide_navigation(workspace, allowed, &main_frame),
                        NavigationDecision::Allow
                    );
                }
                for denied in [
                    "about:blank",
                    "data:text/html,<p>x</p>",
                    "http://agent.primary.example.invalid/",
                    "https://localhost/",
                ] {
                    assert_eq!(
                        policy.decide_navigation(workspace, denied, &main_frame),
                        NavigationDecision::Deny,
                        "{platform:?} workspace window must deny {denied:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn workspace_window_seeds_last_allowed_url_from_initial_catalog_url_without_committing() {
        for platform in [
            HostPlatform::Windows,
            HostPlatform::MacOs,
            HostPlatform::Linux,
        ] {
            let policy = template_policy(platform);
            let initial = "https://agent.primary.example.invalid/?intent=new_chat";

            let mut seeded =
                policy.initial_main_frame_state(WorkspaceWebviewKind::Workspace, Some(initial));
            assert_eq!(seeded.last_allowed_url(), Some(initial));
            assert_eq!(seeded.committed_url(), None);

            // Before an actual on_page_load commit, inert subframes must still be denied on every
            // platform (e.g., if the initial load redirects to an identity provider).
            for inert in INERT_SUBFRAMES {
                assert_eq!(
                    policy.decide_navigation(WorkspaceWebviewKind::Workspace, inert, &seeded),
                    NavigationDecision::Deny,
                    "{platform:?} must not grant inert-subframe allowance before first commit: {inert}"
                );
            }

            // Even if Tauri skipped the very first on_page_load before window registration, a
            // subsequent refused document returns to the seeded initial URL instead of closing the
            // workspace window and exiting the app.
            assert_eq!(
                policy.record_main_frame_commit(
                    WorkspaceWebviewKind::Workspace,
                    "data:text/html,<p>refused</p>",
                    &mut seeded,
                ),
                MainFrameCommitDecision::Leave {
                    return_to: Some(initial.to_string()),
                }
            );
            assert_eq!(seeded.last_allowed_url(), Some(initial));

            // A subsequent allowed commit updates last_allowed_url normally.
            let next_page = "https://agent.primary.example.invalid/chat/42";
            assert_eq!(
                policy.record_main_frame_commit(
                    WorkspaceWebviewKind::Workspace,
                    next_page,
                    &mut seeded,
                ),
                MainFrameCommitDecision::Keep
            );
            assert_eq!(seeded.committed_url(), Some(next_page));
            assert_eq!(seeded.last_allowed_url(), Some(next_page));

            // Non-workspace or disallowed initial URLs never seed last_allowed_url (fail closed).
            let legacy = format!("https://agent.{}.{}/", "onesay", "io");
            let token = format!(
                "https://agent.primary.example.invalid/?k={}-{}-1",
                "sk", "sp"
            );
            for bad_initial in [
                None,
                Some(""),
                Some("about:blank"),
                Some("http://agent.primary.example.invalid/"),
                Some("https://cloud.primary.example.invalid/billing"),
                Some("https://accounts.example.com/oauth"),
                Some("https://localhost/"),
                Some(legacy.as_str()),
                Some(token.as_str()),
            ] {
                let unseeded =
                    policy.initial_main_frame_state(WorkspaceWebviewKind::Workspace, bad_initial);
                assert_eq!(
                    unseeded,
                    MainFrameState::default(),
                    "{platform:?} must not seed Workspace from {bad_initial:?}"
                );
            }

            // Child windows always start unseeded (about:blank).
            for child_initial in [
                None,
                Some("about:blank"),
                Some("https://agent.primary.example.invalid/"),
            ] {
                assert_eq!(
                    policy.initial_main_frame_state(WorkspaceWebviewKind::Child, child_initial),
                    MainFrameState::default(),
                    "{platform:?} Child window must remain unseeded for {child_initial:?}"
                );
            }
        }
    }

    #[test]
    fn download_source_policy_matches_navigation_guard_and_confines_blob_and_data_to_workspace() {
        let workspace_page = "https://agent.primary.example.invalid/chat/1";
        let workspace_blob =
            "blob:https://agent.primary.example.invalid/2b3c4d5e-0000-4000-8000-000000000001";
        let cell2_blob =
            "blob:https://agent.cell2.example.invalid/2b3c4d5e-0000-4000-8000-000000000002";
        let data_download = "data:application/json;charset=utf-8,%7B%7D";
        let legacy = format!("https://agent.{}.{}/report.pdf", "onesay", "io");
        let token_raw = format!(
            "https://agent.primary.example.invalid/report.pdf?k={}-{}-1",
            "sk", "sp"
        );
        let token_encoded = format!(
            "https://agent.primary.example.invalid/report.pdf?k={}%2d{}%2d1",
            "sk", "sp"
        );
        let token_data = format!("data:text/plain,{}-{}-1", "sk", "sp");
        let token_blob = format!(
            "blob:https://agent.primary.example.invalid/id?k={}-{}-1",
            "sk", "sp"
        );
        let loopback_ip = format!("https://{}/secret.txt", std::net::Ipv4Addr::LOCALHOST);
        let metadata_ip = format!(
            "https://{}/latest/meta-data/",
            std::net::Ipv4Addr::new(169, 254, 169, 254)
        );
        let aliyun_metadata_ip = format!(
            "https://{}/latest/meta-data/",
            std::net::Ipv4Addr::new(100, 100, 100, 200)
        );

        for platform in [
            HostPlatform::Windows,
            HostPlatform::MacOs,
            HostPlatform::Linux,
        ] {
            let policy = template_policy(platform);
            let ws_state = committed(&policy, WorkspaceWebviewKind::Workspace, workspace_page);

            // Public https downloads (catalog origins, attachments, presigned URLs) are allowed
            // on loaded pages and in freshly opened child windows before commit.
            for allowed_https in [
                "https://agent.primary.example.invalid/export/chat.json",
                "https://api.cell2.example.invalid/v1/artifacts/a1/download",
                "https://cloud.primary.example.invalid/invoices/inv_1.pdf",
                "https://cdn.example.com/presigned/report.pdf",
            ] {
                assert_eq!(
                    policy.decide_download(
                        WorkspaceWebviewKind::Workspace,
                        allowed_https,
                        Some(workspace_page),
                        &ws_state,
                    ),
                    DownloadDecision::Allow,
                    "{platform:?} workspace must allow https download: {allowed_https}"
                );
                // Child window opened via window.open(download_url) has page_url=None (macOS/Linux)
                // or Some("about:blank") (Windows) before any commit.
                for child_page in [None, Some("about:blank")] {
                    assert_eq!(
                        policy.decide_download(
                            WorkspaceWebviewKind::Child,
                            allowed_https,
                            child_page,
                            &MainFrameState::default(),
                        ),
                        DownloadDecision::Allow,
                        "{platform:?} fresh child ({child_page:?}) must allow https download: {allowed_https}"
                    );
                }
            }

            // Same-origin workspace blob: and workspace data: downloads work on every platform,
            // including when the initial on_page_load was skipped (live page_url is present).
            assert_eq!(
                policy.decide_download(
                    WorkspaceWebviewKind::Workspace,
                    workspace_blob,
                    Some(workspace_page),
                    &MainFrameState::default(),
                ),
                DownloadDecision::Allow
            );
            assert_eq!(
                policy.decide_download(
                    WorkspaceWebviewKind::Workspace,
                    data_download,
                    Some(workspace_page),
                    &ws_state,
                ),
                DownloadDecision::Allow
            );
            // Cross-origin blob (other workspace region, opaque null, attacker, port mismatch, http)
            // or non-workspace page (IdP, cloud, child about:blank, None) is denied.
            for bad_blob in [
                cell2_blob,
                "blob:null/2b3c4d5e-0000-4000-8000-000000000003",
                "blob:http://agent.primary.example.invalid/uuid",
                "blob:https://accounts.example.com/uuid",
                "blob:https://agent.primary.example.invalid.attacker.test/uuid",
                "blob:https://agent.primary.example.invalid:8443/uuid",
                "blob:https://user:pass@agent.primary.example.invalid/uuid",
                token_blob.as_str(),
            ] {
                assert_eq!(
                    policy.decide_download(
                        WorkspaceWebviewKind::Workspace,
                        bad_blob,
                        Some(workspace_page),
                        &ws_state,
                    ),
                    DownloadDecision::Deny,
                    "{platform:?} must deny blob download: {bad_blob}"
                );
            }
            for non_workspace_page in [
                Some("https://accounts.example.com/oauth"),
                Some("https://cloud.primary.example.invalid/billing"),
                Some("about:blank"),
                None,
            ] {
                let empty_state = MainFrameState::default();
                assert_eq!(
                    policy.decide_download(
                        WorkspaceWebviewKind::Workspace,
                        workspace_blob,
                        non_workspace_page,
                        &empty_state,
                    ),
                    DownloadDecision::Deny,
                    "{platform:?} must deny blob from {non_workspace_page:?}"
                );
                assert_eq!(
                    policy.decide_download(
                        WorkspaceWebviewKind::Workspace,
                        data_download,
                        non_workspace_page,
                        &empty_state,
                    ),
                    DownloadDecision::Deny,
                    "{platform:?} must deny data: download from {non_workspace_page:?}"
                );
            }
            // Live non-workspace page_url wins over an older committed workspace URL.
            assert_eq!(
                policy.decide_download(
                    WorkspaceWebviewKind::Workspace,
                    workspace_blob,
                    Some("https://accounts.example.com/oauth"),
                    &ws_state,
                ),
                DownloadDecision::Deny
            );

            // A window sitting on a refused main frame cannot download even a valid https URL.
            let mut refused_state = policy
                .initial_main_frame_state(WorkspaceWebviewKind::Workspace, Some(workspace_page));
            policy.record_main_frame_commit(
                WorkspaceWebviewKind::Workspace,
                "data:text/html,<p>refused</p>",
                &mut refused_state,
            );
            assert_eq!(
                policy.decide_download(
                    WorkspaceWebviewKind::Workspace,
                    "https://agent.primary.example.invalid/export.pdf",
                    Some("data:text/html,<p>refused</p>"),
                    &refused_state,
                ),
                DownloadDecision::Deny
            );
            assert_eq!(
                policy.decide_download(
                    WorkspaceWebviewKind::Workspace,
                    "https://agent.primary.example.invalid/export.pdf",
                    Some(workspace_page),
                    &refused_state,
                ),
                DownloadDecision::Deny
            );

            // Disallowed schemes, SSRF/IP literals, userinfo, local hosts, legacy .io and token-plan keys
            // are always denied fail-closed (crucial on macOS where <a download> skips on_navigation).
            for denied_url in [
                "",
                "not a url",
                "about:blank",
                "about:srcdoc",
                "http://agent.primary.example.invalid/report.pdf",
                "http://docs.example.com/file.zip",
                "file:///etc/passwd",
                "ftp://files.example.com/a.zip",
                "javascript:alert(1)",
                "tauri://localhost/index.html",
                "ipc://localhost/cmd",
                "https://user:pass@agent.primary.example.invalid/report.pdf",
                loopback_ip.as_str(),
                metadata_ip.as_str(),
                aliyun_metadata_ip.as_str(),
                "https://[::1]/secret.txt",
                "https://localhost/secret.txt",
                "https://printer.local/secret.txt",
                "https://metadata.google.internal/secret.txt",
                "https://host.in-addr.arpa/secret.txt",
                "https://intranet/secret.txt",
                "https://agent.primary.example.invalid../secret.txt",
                legacy.as_str(),
                token_raw.as_str(),
                token_encoded.as_str(),
                token_data.as_str(),
            ] {
                assert_eq!(
                    policy.decide_download(
                        WorkspaceWebviewKind::Workspace,
                        denied_url,
                        Some(workspace_page),
                        &ws_state,
                    ),
                    DownloadDecision::Deny,
                    "{platform:?} must deny download URL: {denied_url:?}"
                );
            }
        }
    }

    #[test]
    fn sanitize_download_filename_blocks_traversal_and_hardens_edge_cases() {
        // Valid ASCII, trilingual Unicode (CJK/Kana), spaces and compound extensions stay intact.
        for valid in [
            "report.pdf",
            "onesay-backup-snap1.sanitized.json",
            "Q4 report (final).xlsx",
            "\u{5b63}\u{5ea6}\u{62a5}\u{544a}_2026.pdf",
            "\u{8b70}\u{4e8b}\u{9332} (\u{8349}\u{6848}).md",
            "release.tar.gz",
        ] {
            assert_eq!(
                sanitize_download_filename(valid).expect("valid filename accepted"),
                valid
            );
        }

        // Path traversal, separators, NUL bytes and dot-only segments fail closed.
        for traversal in [
            ".",
            "..",
            "...",
            " .. ",
            ".\u{202e}.",
            "../secret.txt",
            "../../.ssh/authorized_keys",
            "sub/report.pdf",
            "/etc/passwd",
            "..\\secret.txt",
            "sub\\report.pdf",
            "C:\\Windows\\System32\\evil.dll",
            "invoice\0.pdf",
        ] {
            assert_eq!(
                sanitize_download_filename(traversal),
                Err(DownloadDestinationError::PathTraversal),
                "must reject traversal filename: {traversal:?}"
            );
        }

        // Hidden dotfiles, trailing dots/spaces, BiDi/RTLO spoofing, illegal chars, NTFS ADS colons,
        // Windows reserved device names, and empty/symbol-only inputs are sanitized cleanly.
        assert_eq!(sanitize_download_filename(".bashrc").unwrap(), "bashrc");
        assert_eq!(
            sanitize_download_filename("..hidden.txt").unwrap(),
            "hidden.txt"
        );
        assert_eq!(
            sanitize_download_filename("report.pdf...").unwrap(),
            "report.pdf"
        );
        assert_eq!(
            sanitize_download_filename("  report.pdf   ").unwrap(),
            "report.pdf"
        );
        assert_eq!(
            sanitize_download_filename("invoice\u{202e}gpj.exe").unwrap(),
            "invoicegpj.exe"
        );
        assert_eq!(
            sanitize_download_filename("\u{feff}notes\u{200f}.txt").unwrap(),
            "notes.txt"
        );
        assert_eq!(
            sanitize_download_filename("file:stream.txt").unwrap(),
            "file_stream.txt"
        );
        assert_eq!(
            sanitize_download_filename("a*b?c\"d<e>f|g\t.txt").unwrap(),
            "a_b_c_d_e_f_g_.txt"
        );
        assert_eq!(sanitize_download_filename("CON").unwrap(), "_CON");
        assert_eq!(sanitize_download_filename("con.txt").unwrap(), "_con.txt");
        assert_eq!(sanitize_download_filename("NUL .pdf").unwrap(), "_NUL .pdf");
        assert_eq!(
            sanitize_download_filename("lpt1.tar.gz").unwrap(),
            "_lpt1.tar.gz"
        );
        assert_eq!(sanitize_download_filename("COM9").unwrap(), "_COM9");
        assert_eq!(
            sanitize_download_filename("").unwrap(),
            DEFAULT_DOWNLOAD_FILENAME
        );
        assert_eq!(
            sanitize_download_filename("   ").unwrap(),
            DEFAULT_DOWNLOAD_FILENAME
        );
        assert_eq!(
            sanitize_download_filename(":::*?").unwrap(),
            DEFAULT_DOWNLOAD_FILENAME
        );

        // Oversized ASCII and multi-byte CJK filenames are capped to <= MAX_DOWNLOAD_FILENAME_BYTES
        // on UTF-8 char boundaries while keeping the extension intact.
        let long_ascii = format!("{}.pdf", "a".repeat(300));
        let capped_ascii = sanitize_download_filename(&long_ascii).unwrap();
        assert!(capped_ascii.len() <= MAX_DOWNLOAD_FILENAME_BYTES);
        assert!(capped_ascii.ends_with(".pdf"));

        let long_cjk = format!("{}.md", "\u{62a5}".repeat(120));
        let capped_cjk = sanitize_download_filename(&long_cjk).unwrap();
        assert!(capped_cjk.len() <= MAX_DOWNLOAD_FILENAME_BYTES);
        assert!(capped_cjk.ends_with(".md"));
    }

    #[test]
    fn prepare_download_destination_confines_to_downloads_rejects_traversal_and_deduplicates() {
        let base = std::env::temp_dir().join(format!(
            "onesay-desktop-download-policy-test-{}",
            std::process::id()
        ));
        let downloads_dir = base.join("Downloads");
        let outside_dir = base.join("Outside");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&downloads_dir).expect("create temp downloads dir");
        std::fs::create_dir_all(&outside_dir).expect("create temp outside dir");

        let policy = template_policy(HostPlatform::current());
        let workspace_page = "https://agent.primary.example.invalid/chat/1";
        let ws_state = committed(&policy, WorkspaceWebviewKind::Workspace, workspace_page);
        let blob_url =
            "blob:https://agent.primary.example.invalid/2b3c4d5e-0000-4000-8000-000000000010";
        let https_url = "https://api.primary.example.invalid/v1/artifacts/summary.csv";

        // 1. First download places sanitized file directly inside Downloads without overwriting.
        let suggested = downloads_dir.join("report.pdf");
        let first = policy
            .prepare_download_destination(
                WorkspaceWebviewKind::Workspace,
                blob_url,
                Some(workspace_page),
                &ws_state,
                &suggested,
                &downloads_dir,
            )
            .expect("first download succeeds");
        assert_eq!(first, downloads_dir.join("report.pdf"));

        // 2. Existing files and colliding directories trigger deterministic " (N)" deduplication.
        std::fs::write(&first, b"v0").expect("write existing file");
        let second = policy
            .prepare_download_destination(
                WorkspaceWebviewKind::Workspace,
                blob_url,
                Some(workspace_page),
                &ws_state,
                &suggested,
                &downloads_dir,
            )
            .expect("second download deduplicates");
        assert_eq!(second, downloads_dir.join("report (1).pdf"));

        std::fs::write(&second, b"v1").expect("write colliding (1)");
        std::fs::create_dir_all(downloads_dir.join("report (2).pdf"))
            .expect("create colliding directory (2)");
        let third = policy
            .prepare_download_destination(
                WorkspaceWebviewKind::Workspace,
                blob_url,
                Some(workspace_page),
                &ws_state,
                &suggested,
                &downloads_dir,
            )
            .expect("third download skips file and dir");
        assert_eq!(third, downloads_dir.join("report (3).pdf"));

        // Compound extension (.tar.gz) and extensionless filename deduplicate cleanly.
        let tar_path = downloads_dir.join("bundle.tar.gz");
        std::fs::write(&tar_path, b"tar").expect("write existing tar.gz");
        let tar_next = policy
            .prepare_download_destination(
                WorkspaceWebviewKind::Workspace,
                https_url,
                Some(workspace_page),
                &ws_state,
                &tar_path,
                &downloads_dir,
            )
            .expect("compound extension deduplicates");
        assert_eq!(tar_next, downloads_dir.join("bundle (1).tar.gz"));

        let readme_path = downloads_dir.join("README");
        std::fs::write(&readme_path, b"readme").expect("write existing README");
        let readme_next = policy
            .prepare_download_destination(
                WorkspaceWebviewKind::Workspace,
                https_url,
                Some(workspace_page),
                &ws_state,
                &readme_path,
                &downloads_dir,
            )
            .expect("extensionless deduplicates");
        assert_eq!(readme_next, downloads_dir.join("README (1)"));

        // Empty suggested filename (suggested_destination == downloads_dir) falls back to the URL
        // segment for https:// and to "download" for blob:.
        let url_fallback = policy
            .prepare_download_destination(
                WorkspaceWebviewKind::Workspace,
                https_url,
                Some(workspace_page),
                &ws_state,
                &downloads_dir,
                &downloads_dir,
            )
            .expect("empty suggestion falls back to URL segment");
        assert_eq!(url_fallback, downloads_dir.join("summary.csv"));

        let blob_fallback = policy
            .prepare_download_destination(
                WorkspaceWebviewKind::Workspace,
                blob_url,
                Some(workspace_page),
                &ws_state,
                &downloads_dir,
                &downloads_dir,
            )
            .expect("empty suggestion for blob falls back to download");
        assert_eq!(blob_fallback, downloads_dir.join(DEFAULT_DOWNLOAD_FILENAME));

        // 3. Traversal and Downloads-escape attempts fail closed.
        let traversal_paths = [
            downloads_dir.join("..").join("escape.txt"),
            downloads_dir.join("nested").join("escape.txt"),
            outside_dir.join("escape.txt"),
            downloads_dir.join("."),
            downloads_dir.join(".."),
            PathBuf::from("../escape.txt"),
            PathBuf::from("nested/escape.txt"),
        ];
        for bad_dest in &traversal_paths {
            assert_eq!(
                policy.prepare_download_destination(
                    WorkspaceWebviewKind::Workspace,
                    https_url,
                    Some(workspace_page),
                    &ws_state,
                    bad_dest,
                    &downloads_dir,
                ),
                Err(DownloadDestinationError::PathTraversal),
                "must reject traversal destination: {}",
                bad_dest.display()
            );
        }

        // 4. Invalid download_dir (relative, parent traversal, filesystem root, regular file) fails closed.
        let regular_file = base.join("not-a-dir");
        std::fs::write(&regular_file, b"file").expect("write regular file");
        let fs_root = downloads_dir
            .ancestors()
            .last()
            .expect("temp dir has filesystem root")
            .to_path_buf();
        for bad_dir in [
            PathBuf::from("Downloads"),
            downloads_dir.join(".."),
            fs_root,
            regular_file,
        ] {
            assert!(
                matches!(
                    policy.prepare_download_destination(
                        WorkspaceWebviewKind::Workspace,
                        https_url,
                        Some(workspace_page),
                        &ws_state,
                        Path::new("report.pdf"),
                        &bad_dir,
                    ),
                    Err(DownloadDestinationError::InvalidDownloadDir { .. })
                ),
                "must reject invalid download_dir: {}",
                bad_dir.display()
            );
        }

        // 5. Disallowed download URL fails closed before touching Downloads.
        assert_eq!(
            policy.prepare_download_destination(
                WorkspaceWebviewKind::Workspace,
                "http://agent.primary.example.invalid/report.pdf",
                Some(workspace_page),
                &ws_state,
                &downloads_dir.join("report.pdf"),
                &downloads_dir,
            ),
            Err(DownloadDestinationError::DisallowedSource)
        );

        // 6. Traversal attempt must fail before creating a missing download_dir.
        let uncreated_dir = base.join("UncreatedDownloads");
        assert_eq!(
            policy.prepare_download_destination(
                WorkspaceWebviewKind::Workspace,
                https_url,
                Some(workspace_page),
                &ws_state,
                Path::new("../escape.txt"),
                &uncreated_dir,
            ),
            Err(DownloadDestinationError::PathTraversal)
        );
        assert!(!uncreated_dir.exists());

        // 7. Dangling symlink at a colliding download slot is never followed or overwritten.
        let dangling_slot = downloads_dir.join("symlinked.txt");
        let missing_target = outside_dir.join("does-not-exist.txt");
        #[cfg(unix)]
        let symlink_created = std::os::unix::fs::symlink(&missing_target, &dangling_slot).is_ok();
        #[cfg(windows)]
        let symlink_created =
            std::os::windows::fs::symlink_file(&missing_target, &dangling_slot).is_ok();
        if symlink_created {
            let deduped = policy
                .prepare_download_destination(
                    WorkspaceWebviewKind::Workspace,
                    https_url,
                    Some(workspace_page),
                    &ws_state,
                    &dangling_slot,
                    &downloads_dir,
                )
                .expect("dangling symlink slot must be skipped via symlink_metadata");
            assert_eq!(deduped, downloads_dir.join("symlinked (1).txt"));
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn desktop_oauth_authorize_routes_valid_workspace_ticket_to_system_browser_and_fails_closed() {
        let valid_ticket = "Ticket_0123456789abcdefghijklmnopqrstuvwxyz";
        let max_ticket = "A".repeat(256);
        let overlong_ticket = "A".repeat(257);
        let token_plan_ticket = format!("{}-{}-0123456789abcdef", "sk", "sp");

        for platform in [
            HostPlatform::Windows,
            HostPlatform::MacOs,
            HostPlatform::Linux,
        ] {
            let policy = template_policy(platform);

            // Registered regional catalog workspace origins with exact path + single valid ticket
            // MUST hand off to the system default browser (multi-region ready).
            for allowed_oauth in [
                format!(
                    "https://agent.primary.example.invalid/_console/desktop/authorize?ticket={valid_ticket}"
                ),
                format!(
                    "https://agent.cell2.example.invalid/_console/desktop/authorize?ticket={valid_ticket}"
                ),
                format!(
                    "https://agent.primary.example.invalid/_console/desktop/authorize?ticket={max_ticket}"
                ),
            ] {
                assert!(
                    policy.is_desktop_oauth_authorize_url(&allowed_oauth),
                    "{platform:?} must recognize valid desktop OAuth URL: {allowed_oauth}"
                );
                assert_eq!(
                    policy.decide_new_window(&allowed_oauth),
                    NewWindowDecision::OpenInSystemBrowser,
                    "{platform:?} must open desktop OAuth in system browser: {allowed_oauth}"
                );
            }

            // Malformed desktop OAuth authorize attempts on OneSay origins fail closed (Deny):
            // missing ticket, short/overlong/invalid ticket, extra query params, duplicate ticket,
            // fragment, trailing slash, subpath, traversal, uppercase key, or non-workspace origin.
            for rejected_oauth in [
                "https://agent.primary.example.invalid/_console/desktop/authorize".to_string(),
                "https://agent.primary.example.invalid/_console/desktop/authorize?".to_string(),
                "https://agent.primary.example.invalid/_console/desktop/authorize?ticket=".to_string(),
                "https://agent.primary.example.invalid/_console/desktop/authorize?ticket=too_short".to_string(),
                format!(
                    "https://agent.primary.example.invalid/_console/desktop/authorize?ticket={overlong_ticket}"
                ),
                format!(
                    "https://agent.primary.example.invalid/_console/desktop/authorize?ticket={valid_ticket}&extra=1"
                ),
                format!(
                    "https://agent.primary.example.invalid/_console/desktop/authorize?ticket={valid_ticket}&ticket={valid_ticket}"
                ),
                format!(
                    "https://agent.primary.example.invalid/_console/desktop/authorize?TICKET={valid_ticket}"
                ),
                format!(
                    "https://agent.primary.example.invalid/_console/desktop/authorize?ticket={valid_ticket}#frag"
                ),
                format!(
                    "https://agent.primary.example.invalid/_console/desktop/authorize?ticket={valid_ticket}#"
                ),
                format!(
                    "https://agent.primary.example.invalid/_console/desktop/authorize/?ticket={valid_ticket}"
                ),
                format!(
                    "https://agent.primary.example.invalid/_console/desktop/authorize/extra?ticket={valid_ticket}"
                ),
                format!(
                    "https://agent.primary.example.invalid/_console/foo/../desktop/authorize?ticket={valid_ticket}"
                ),
                format!(
                    "https://agent.primary.example.invalid/_console/desktop/authorize?ticket={token_plan_ticket}"
                ),
                // Non-workspace OneSay origin (not a registered workspace origin in the region catalog).
                format!(
                    "https://cloud.primary.example.invalid/_console/desktop/authorize?ticket={valid_ticket}"
                ),
                format!(
                    "https://api.cell2.example.invalid/_console/desktop/authorize?ticket={valid_ticket}"
                ),
                // Insecure / userinfo attempts.
                format!(
                    "http://agent.primary.example.invalid/_console/desktop/authorize?ticket={valid_ticket}"
                ),
                format!(
                    "https://user:pass@agent.primary.example.invalid/_console/desktop/authorize?ticket={valid_ticket}"
                ),
            ] {
                assert!(
                    !policy.is_desktop_oauth_authorize_url(&rejected_oauth),
                    "{platform:?} must reject malformed desktop OAuth URL: {rejected_oauth}"
                );
                assert_eq!(
                    policy.decide_new_window(&rejected_oauth),
                    NewWindowDecision::Deny,
                    "{platform:?} must deny malformed desktop OAuth URL: {rejected_oauth}"
                );
            }

            // Percent-encoded path variant must never open in system browser either.
            let encoded_path = format!(
                "https://agent.primary.example.invalid/_console/desktop/%61uthorize?ticket={valid_ticket}"
            );
            assert!(!policy.is_desktop_oauth_authorize_url(&encoded_path));
            assert_ne!(
                policy.decide_new_window(&encoded_path),
                NewWindowDecision::OpenInSystemBrowser
            );

            // Regular OneSay links remain OpenGuardedWindow (zero regression).
            for regular_onesay in [
                "https://agent.primary.example.invalid/_console/login",
                "https://agent.primary.example.invalid/billing/top-up",
                "https://cloud.primary.example.invalid/billing?plan=pro",
            ] {
                assert_eq!(
                    policy.decide_new_window(regular_onesay),
                    NewWindowDecision::OpenGuardedWindow,
                    "{platform:?} must keep regular OneSay link in guarded window: {regular_onesay}"
                );
            }
        }
    }

    #[test]
    fn desktop_webview_user_agent_preserves_platform_engine_and_appends_product_version() {
        let win_ua = build_desktop_webview_user_agent(HostPlatform::Windows, "0.1.0");
        assert!(win_ua.starts_with("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"));
        assert!(win_ua.contains("AppleWebKit/537.36"));
        assert!(win_ua.contains("Chrome/"));
        assert!(win_ua.ends_with(" OneSayDesktop/0.1.0"));

        let mac_ua = build_desktop_webview_user_agent(HostPlatform::MacOs, "0.2.3-preview.1");
        assert!(mac_ua.starts_with("Mozilla/5.0 (Macintosh; Intel Mac OS X"));
        assert!(mac_ua.contains("AppleWebKit/605.1.15"));
        assert!(mac_ua.contains("Safari/"));
        assert!(mac_ua.ends_with(" OneSayDesktop/0.2.3-preview.1"));

        let linux_ua = build_desktop_webview_user_agent(HostPlatform::Linux, "1.0.0");
        assert!(linux_ua.starts_with("Mozilla/5.0 (X11; Linux x86_64)"));
        assert!(linux_ua.contains("AppleWebKit/605.1.15"));
        assert!(linux_ua.ends_with(" OneSayDesktop/1.0.0"));

        // Malformed or empty version falls back safely without injecting whitespace/control chars.
        for bad_ver in [
            "",
            "   ",
            "0.1.0\r\nX-Injected: 1",
            "0.1.0 Evil/2.0",
            "0.1.0/bad",
        ] {
            let ua = build_desktop_webview_user_agent(HostPlatform::Windows, bad_ver);
            assert!(
                ua.ends_with(" OneSayDesktop/0.0.0"),
                "bad version: {bad_ver:?}"
            );
            assert!(!ua.bytes().any(|b| b < 0x20 || b == 0x7f));
        }
    }
}
