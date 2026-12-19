//! Pure (Tauri-free), fail-closed validator for `onesay://auth/callback` deep-link URLs and
//! same-origin `#fragment` workspace navigation builder.
//!
//! Security guarantees:
//! - Accepts ONLY `onesay://auth/callback` (ASCII case-insensitive scheme, strict lowercase host
//!   `auth`, exact path `/callback`, no port, no userinfo, no fragment, no percent-encoding, no
//!   path traversal, no control characters or whitespace, bounded total byte length).
//! - Accepts ONLY exact 2-parameter query shapes:
//!   - Success: `code` + `state`, both matching `^[A-Za-z0-9_-]{16,256}$`
//!   - Error: `error` (`^[a-z0-9_-]{1,64}$`) + `state` (`^[A-Za-z0-9_-]{16,256}$`)
//! - Rejects unknown/duplicate/conflicting query keys, forbidden personal token-plan prefixes,
//!   and multi-argument CLI smuggling fail-closed.
//! - Redacts sensitive callback values (`code` and `state`) in `Debug` output and never includes
//!   raw URLs or query values in error messages.
//! - Constructs the workspace navigation target using a `#fragment` (`#desktop_auth_code=...` or
//!   `#desktop_auth_error=...`) on the active region's verified `workspace_url` origin so one-time
//!   authorization codes are never sent over HTTP or recorded in reverse-proxy logs or `Referer`
//!   headers.

use crate::endpoint_guard::{contains_forbidden_token_plan_key, has_raw_authority_userinfo};
use crate::is_allowed_workspace_navigation_url;
use std::fmt;
use thiserror::Error;
use url::Url;

/// Registered custom URL scheme for OneSay Desktop (`onesay://`).
pub const DEEP_LINK_SCHEME: &str = "onesay";

/// Sole permitted authority host for desktop OAuth callbacks (`onesay://auth/callback`).
pub const DEEP_LINK_AUTH_HOST: &str = "auth";

/// Sole permitted path for desktop OAuth callbacks (`onesay://auth/callback`).
pub const DEEP_LINK_AUTH_CALLBACK_PATH: &str = "/callback";

/// Upper bound on total UTF-8 byte length of an accepted deep-link callback URL.
/// Maximum valid payload (`onesay://auth/callback?code=<256>&state=<256>`) is 547 bytes.
pub const MAX_DEEP_LINK_URL_BYTES: usize = 1024;

/// Minimum length of an opaque auth token (`code`, `state`, or OAuth launch `ticket`).
pub const MIN_OPAQUE_TOKEN_LEN: usize = 16;

/// Maximum length of an opaque auth token (`code`, `state`, or OAuth launch `ticket`).
pub const MAX_OPAQUE_TOKEN_LEN: usize = 256;

/// Minimum length of a callback `error` code.
pub const MIN_ERROR_CODE_LEN: usize = 1;

/// Maximum length of a callback `error` code.
pub const MAX_ERROR_CODE_LEN: usize = 64;

/// Validated `onesay://auth/callback` payload.
#[derive(Clone, PartialEq, Eq)]
pub enum DeepLinkAuthCallback {
    /// Successful desktop OAuth handoff carrying a one-time authorization `code` and `state`.
    Success { code: String, state: String },
    /// Failed or cancelled desktop OAuth handoff carrying a machine-readable `error` and `state`.
    Error { error: String, state: String },
}

impl DeepLinkAuthCallback {
    pub fn state(&self) -> &str {
        match self {
            Self::Success { state, .. } | Self::Error { state, .. } => state,
        }
    }

    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Success { code, .. } => Some(code),
            Self::Error { .. } => None,
        }
    }

    pub fn error(&self) -> Option<&str> {
        match self {
            Self::Success { .. } => None,
            Self::Error { error, .. } => Some(error),
        }
    }
}

/// Secret-safe `Debug` implementation that never prints `code` or `state` values.
impl fmt::Debug for DeepLinkAuthCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success { .. } => f
                .debug_struct("DeepLinkAuthCallback::Success")
                .field("code", &"[REDACTED]")
                .field("state", &"[REDACTED]")
                .finish(),
            Self::Error { error, .. } => f
                .debug_struct("DeepLinkAuthCallback::Error")
                .field("error", error)
                .field("state", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Fail-closed validation errors for desktop deep-link auth callbacks.
/// Intentionally carries zero raw URLs, query strings, codes, or state values.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum DeepLinkAuthError {
    #[error("deep-link URL must not be empty")]
    EmptyUrl,
    #[error("deep-link URL exceeds maximum allowed length")]
    UrlTooLong,
    #[error("deep-link URL contains forbidden credential material")]
    ForbiddenCredentialMaterial,
    #[error("deep-link URL contains disallowed characters")]
    DisallowedCharacters,
    #[error("deep-link URL must not contain a fragment")]
    FragmentForbidden,
    #[error("deep-link URL must not contain path traversal segments")]
    PathTraversalForbidden,
    #[error("deep-link URL must not embed credentials (userinfo)")]
    CredentialsForbidden,
    #[error("deep-link URL must use the onesay:// scheme")]
    InvalidScheme,
    #[error("deep-link URL must not specify a port")]
    PortForbidden,
    #[error("deep-link URL host must be strictly 'auth'")]
    InvalidHost,
    #[error("deep-link URL path must be strictly '/callback'")]
    InvalidPath,
    #[error("deep-link URL failed RFC 3986 URL parsing")]
    MalformedUrl,
    #[error("deep-link URL is missing required query parameters")]
    MissingQuery,
    #[error("deep-link URL query syntax is malformed")]
    MalformedQuery,
    #[error("deep-link URL contains a duplicate query parameter")]
    DuplicateQueryKey,
    #[error("deep-link URL contains an unknown or disallowed query parameter")]
    DisallowedQueryKey,
    #[error("deep-link URL mixes success code and error query parameters")]
    ConflictingQueryParameters,
    #[error("deep-link URL is missing required code/error and state parameters")]
    MissingRequiredQueryParameters,
    #[error("deep-link callback code parameter failed strict format validation")]
    InvalidCodeFormat,
    #[error("deep-link callback state parameter failed strict format validation")]
    InvalidStateFormat,
    #[error("deep-link callback error parameter failed strict format validation")]
    InvalidErrorFormat,
    #[error("active workspace URL failed navigation guard validation")]
    InvalidWorkspaceUrl,
    #[error("multiple onesay:// deep-link arguments supplied in one launch")]
    MultipleDeepLinkArguments,
}

/// Outcome of inspecting process CLI arguments (`args[1..]`) for a `onesay://` deep-link callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliDeepLinkMatch {
    /// No `onesay:` deep-link argument was present (normal launch or relaunch).
    None,
    /// Exactly one `onesay://auth/callback` argument was present and passed strict validation.
    Valid(DeepLinkAuthCallback),
    /// One or more `onesay:` arguments were present but failed strict validation (fail-closed).
    Rejected(DeepLinkAuthError),
}

/// Validates an opaque desktop auth token (`code`, `state`, or OAuth launch `ticket`):
/// strictly `^[A-Za-z0-9_-]{16,256}$` and never containing a forbidden personal token-plan prefix.
pub fn is_valid_opaque_auth_token(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < MIN_OPAQUE_TOKEN_LEN || bytes.len() > MAX_OPAQUE_TOKEN_LEN {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return false;
    }
    !contains_forbidden_token_plan_key(value)
}

/// Validates a deep-link callback error identifier:
/// strictly `^[a-z0-9_-]{1,64}$` and never containing a forbidden personal token-plan prefix.
pub fn is_valid_auth_error_code(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < MIN_ERROR_CODE_LEN || bytes.len() > MAX_ERROR_CODE_LEN {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return false;
    }
    !contains_forbidden_token_plan_key(value)
}

/// Returns whether a CLI argument looks like a `onesay:` deep-link candidate (ASCII
/// case-insensitive scheme prefix), so malformed `onesay:` invocations are caught fail-closed.
pub fn is_onesay_scheme_candidate(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() >= 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"onesay:")
}

/// Strictly validates a raw `onesay://auth/callback?...` URL fail-closed.
pub fn parse_deep_link_auth_callback(
    raw_url: &str,
) -> Result<DeepLinkAuthCallback, DeepLinkAuthError> {
    if raw_url.is_empty() {
        return Err(DeepLinkAuthError::EmptyUrl);
    }
    if raw_url.len() > MAX_DEEP_LINK_URL_BYTES {
        return Err(DeepLinkAuthError::UrlTooLong);
    }
    if contains_forbidden_token_plan_key(raw_url) {
        return Err(DeepLinkAuthError::ForbiddenCredentialMaterial);
    }
    if raw_url
        .bytes()
        .any(|b| !b.is_ascii() || b <= 0x20 || b == 0x7f || b == b'\\' || b == b'%')
    {
        return Err(DeepLinkAuthError::DisallowedCharacters);
    }
    if raw_url.contains('#') {
        return Err(DeepLinkAuthError::FragmentForbidden);
    }
    if raw_url.contains("..") {
        return Err(DeepLinkAuthError::PathTraversalForbidden);
    }
    if has_raw_authority_userinfo(raw_url) {
        return Err(DeepLinkAuthError::CredentialsForbidden);
    }

    let Some((raw_scheme, after_scheme)) = raw_url.split_once("://") else {
        return Err(DeepLinkAuthError::InvalidScheme);
    };
    if !raw_scheme.eq_ignore_ascii_case(DEEP_LINK_SCHEME) {
        return Err(DeepLinkAuthError::InvalidScheme);
    }

    let Some((authority_and_path, raw_query)) = after_scheme.split_once('?') else {
        // Distinguish host/path/port failures even when no query string is supplied.
        let (raw_authority, raw_path) = match after_scheme.find('/') {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, ""),
        };
        if raw_authority.contains(':') {
            return Err(DeepLinkAuthError::PortForbidden);
        }
        if raw_authority != DEEP_LINK_AUTH_HOST {
            return Err(DeepLinkAuthError::InvalidHost);
        }
        if raw_path != DEEP_LINK_AUTH_CALLBACK_PATH {
            return Err(DeepLinkAuthError::InvalidPath);
        }
        return Err(DeepLinkAuthError::MissingQuery);
    };

    let (raw_authority, raw_path) = match authority_and_path.find('/') {
        Some(idx) => (&authority_and_path[..idx], &authority_and_path[idx..]),
        None => (authority_and_path, ""),
    };
    if raw_authority.contains(':') {
        return Err(DeepLinkAuthError::PortForbidden);
    }
    if raw_authority != DEEP_LINK_AUTH_HOST {
        return Err(DeepLinkAuthError::InvalidHost);
    }
    if raw_path != DEEP_LINK_AUTH_CALLBACK_PATH {
        return Err(DeepLinkAuthError::InvalidPath);
    }
    if raw_query.is_empty() {
        return Err(DeepLinkAuthError::MissingQuery);
    }
    if raw_query.contains('?') {
        return Err(DeepLinkAuthError::MalformedQuery);
    }

    let parsed = Url::parse(raw_url).map_err(|_| DeepLinkAuthError::MalformedUrl)?;
    if parsed.scheme() != DEEP_LINK_SCHEME {
        return Err(DeepLinkAuthError::InvalidScheme);
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DeepLinkAuthError::CredentialsForbidden);
    }
    if parsed.port().is_some() {
        return Err(DeepLinkAuthError::PortForbidden);
    }
    if parsed.host_str() != Some(DEEP_LINK_AUTH_HOST) {
        return Err(DeepLinkAuthError::InvalidHost);
    }
    if parsed.path() != DEEP_LINK_AUTH_CALLBACK_PATH {
        return Err(DeepLinkAuthError::InvalidPath);
    }
    if parsed.fragment().is_some() {
        return Err(DeepLinkAuthError::FragmentForbidden);
    }
    if parsed.query() != Some(raw_query) {
        return Err(DeepLinkAuthError::MalformedQuery);
    }

    let mut code: Option<String> = None;
    let mut error: Option<String> = None;
    let mut state: Option<String> = None;

    for pair in raw_query.split('&') {
        if pair.is_empty() {
            return Err(DeepLinkAuthError::MalformedQuery);
        }
        let Some((key, value)) = pair.split_once('=') else {
            return Err(DeepLinkAuthError::MalformedQuery);
        };
        match key {
            "code" => {
                if code.is_some() {
                    return Err(DeepLinkAuthError::DuplicateQueryKey);
                }
                if !is_valid_opaque_auth_token(value) {
                    return Err(DeepLinkAuthError::InvalidCodeFormat);
                }
                code = Some(value.to_string());
            }
            "error" => {
                if error.is_some() {
                    return Err(DeepLinkAuthError::DuplicateQueryKey);
                }
                if !is_valid_auth_error_code(value) {
                    return Err(DeepLinkAuthError::InvalidErrorFormat);
                }
                error = Some(value.to_string());
            }
            "state" => {
                if state.is_some() {
                    return Err(DeepLinkAuthError::DuplicateQueryKey);
                }
                if !is_valid_opaque_auth_token(value) {
                    return Err(DeepLinkAuthError::InvalidStateFormat);
                }
                state = Some(value.to_string());
            }
            _ => return Err(DeepLinkAuthError::DisallowedQueryKey),
        }
    }

    match (code, error, state) {
        (Some(_), Some(_), _) => Err(DeepLinkAuthError::ConflictingQueryParameters),
        (Some(code), None, Some(state)) => Ok(DeepLinkAuthCallback::Success { code, state }),
        (None, Some(error), Some(state)) => Ok(DeepLinkAuthCallback::Error { error, state }),
        _ => Err(DeepLinkAuthError::MissingRequiredQueryParameters),
    }
}

/// Inspects process CLI arguments (`args[1..]`, skipping executable name `args[0]`) for an
/// unambiguous `onesay://auth/callback` argument.
pub fn extract_deep_link_from_cli_args<S: AsRef<str>>(args: &[S]) -> CliDeepLinkMatch {
    let mut candidate: Option<&str> = None;
    for arg in args.iter().skip(1) {
        let s = arg.as_ref();
        if is_onesay_scheme_candidate(s) {
            if candidate.is_some() {
                return CliDeepLinkMatch::Rejected(DeepLinkAuthError::MultipleDeepLinkArguments);
            }
            candidate = Some(s);
        }
    }
    match candidate {
        None => CliDeepLinkMatch::None,
        Some(raw) => match parse_deep_link_auth_callback(raw) {
            Ok(cb) => CliDeepLinkMatch::Valid(cb),
            Err(err) => CliDeepLinkMatch::Rejected(err),
        },
    }
}

/// Constructs the same-origin workspace `#fragment` navigation URL from the active region's
/// verified `workspace_url` and a validated [`DeepLinkAuthCallback`].
///
/// - Success: `https://<active-workspace-origin><base_path>#desktop_auth_code=<code>&state=<state>`
/// - Error:   `https://<active-workspace-origin><base_path>#desktop_auth_error=<error>&state=<state>`
pub fn build_workspace_callback_navigation_url(
    active_workspace_url: &str,
    callback: &DeepLinkAuthCallback,
) -> Result<Url, DeepLinkAuthError> {
    let trimmed_workspace = active_workspace_url.trim();
    if !is_allowed_workspace_navigation_url(trimmed_workspace) {
        return Err(DeepLinkAuthError::InvalidWorkspaceUrl);
    }

    let mut target =
        Url::parse(trimmed_workspace).map_err(|_| DeepLinkAuthError::InvalidWorkspaceUrl)?;
    if target.scheme() != "https" || !target.username().is_empty() || target.password().is_some() {
        return Err(DeepLinkAuthError::InvalidWorkspaceUrl);
    }
    let expected_origin = target.origin();

    let fragment = match callback {
        DeepLinkAuthCallback::Success { code, state } => {
            if !is_valid_opaque_auth_token(code) {
                return Err(DeepLinkAuthError::InvalidCodeFormat);
            }
            if !is_valid_opaque_auth_token(state) {
                return Err(DeepLinkAuthError::InvalidStateFormat);
            }
            format!("desktop_auth_code={code}&state={state}")
        }
        DeepLinkAuthCallback::Error { error, state } => {
            if !is_valid_auth_error_code(error) {
                return Err(DeepLinkAuthError::InvalidErrorFormat);
            }
            if !is_valid_opaque_auth_token(state) {
                return Err(DeepLinkAuthError::InvalidStateFormat);
            }
            format!("desktop_auth_error={error}&state={state}")
        }
    };

    target.set_query(None);
    target.set_fragment(Some(&fragment));

    if target.origin() != expected_origin
        || target.query().is_some()
        || !is_allowed_workspace_navigation_url(target.as_str())
    {
        return Err(DeepLinkAuthError::InvalidWorkspaceUrl);
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_CODE: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz012345_-";
    const VALID_STATE: &str = "StateToken_0123456789-abcdef";

    #[test]
    fn parses_valid_success_and_error_callbacks_and_redacts_debug_output() {
        // Standard success (code first and state first, case-insensitive scheme).
        for raw in [
            format!("onesay://auth/callback?code={VALID_CODE}&state={VALID_STATE}"),
            format!("onesay://auth/callback?state={VALID_STATE}&code={VALID_CODE}"),
            format!("ONESAY://auth/callback?code={VALID_CODE}&state={VALID_STATE}"),
            format!("OneSay://auth/callback?code={VALID_CODE}&state={VALID_STATE}"),
        ] {
            let parsed =
                parse_deep_link_auth_callback(&raw).expect("valid success callback must parse");
            assert_eq!(
                parsed,
                DeepLinkAuthCallback::Success {
                    code: VALID_CODE.to_string(),
                    state: VALID_STATE.to_string(),
                }
            );
            assert_eq!(parsed.code(), Some(VALID_CODE));
            assert_eq!(parsed.error(), None);
            assert_eq!(parsed.state(), VALID_STATE);

            // Secret-safe Debug must never leak code or state.
            let debug_text = format!("{parsed:?}");
            assert!(
                !debug_text.contains(VALID_CODE),
                "Debug output leaked auth code: {debug_text}"
            );
            assert!(
                !debug_text.contains(VALID_STATE),
                "Debug output leaked auth state: {debug_text}"
            );
            assert!(debug_text.contains("[REDACTED]"));
        }

        // Standard error (error first and state first, boundary lengths).
        let max_error = "a".repeat(MAX_ERROR_CODE_LEN);
        for (err_val, raw) in [
            (
                "access_denied",
                format!("onesay://auth/callback?error=access_denied&state={VALID_STATE}"),
            ),
            (
                "login-required_1",
                format!("onesay://auth/callback?state={VALID_STATE}&error=login-required_1"),
            ),
            (
                "e",
                format!("onesay://auth/callback?error=e&state={VALID_STATE}"),
            ),
            (
                max_error.as_str(),
                format!("onesay://auth/callback?error={max_error}&state={VALID_STATE}"),
            ),
        ] {
            let parsed =
                parse_deep_link_auth_callback(&raw).expect("valid error callback must parse");
            assert_eq!(
                parsed,
                DeepLinkAuthCallback::Error {
                    error: err_val.to_string(),
                    state: VALID_STATE.to_string(),
                }
            );
            assert_eq!(parsed.code(), None);
            assert_eq!(parsed.error(), Some(err_val));
            assert_eq!(parsed.state(), VALID_STATE);

            let debug_text = format!("{parsed:?}");
            assert!(!debug_text.contains(VALID_STATE));
            assert!(debug_text.contains(err_val));
        }

        // Exact token length boundaries: 16 and 256 chars.
        let tok_min = "a".repeat(MIN_OPAQUE_TOKEN_LEN);
        let tok_max = "Z".repeat(MAX_OPAQUE_TOKEN_LEN);
        assert!(parse_deep_link_auth_callback(&format!(
            "onesay://auth/callback?code={tok_min}&state={tok_max}"
        ))
        .is_ok());
    }

    #[test]
    fn rejects_invalid_scheme_host_path_port_userinfo_fragment_traversal_and_oversize() {
        let oversize = format!(
            "onesay://auth/callback?code={}&state={}",
            "a".repeat(600),
            "b".repeat(600)
        );
        let cases: &[(&str, DeepLinkAuthError)] = &[
            ("", DeepLinkAuthError::EmptyUrl),
            (oversize.as_str(), DeepLinkAuthError::UrlTooLong),
            (
                "https://auth/callback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::InvalidScheme,
            ),
            (
                "onesay:auth/callback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::InvalidScheme,
            ),
            (
                "onesay://AUTH/callback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::InvalidHost,
            ),
            (
                "onesay://evil/callback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::InvalidHost,
            ),
            (
                "onesay://auth./callback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::InvalidHost,
            ),
            (
                "onesay:///callback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::InvalidHost,
            ),
            (
                "onesay://auth:443/callback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::PortForbidden,
            ),
            (
                "onesay://user:pass@auth/callback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::CredentialsForbidden,
            ),
            (
                "onesay://@auth/callback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::CredentialsForbidden,
            ),
            (
                "onesay://auth/callback/?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::InvalidPath,
            ),
            (
                "onesay://auth/Callback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::InvalidPath,
            ),
            (
                "onesay://auth/callback/extra?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::InvalidPath,
            ),
            (
                "onesay://auth/other?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::InvalidPath,
            ),
            (
                "onesay://auth/foo/../callback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::PathTraversalForbidden,
            ),
            (
                "onesay://auth/callback?code=0123456789abcdef&state=0123456789abcdef#frag",
                DeepLinkAuthError::FragmentForbidden,
            ),
            (
                "onesay://auth/callback?code=0123456789abcdef&state=0123456789abcdef#",
                DeepLinkAuthError::FragmentForbidden,
            ),
            (
                "onesay://auth/callback?code=0123456789abcdef&state=0123456789abcdef\n",
                DeepLinkAuthError::DisallowedCharacters,
            ),
            (
                "onesay://auth/callback?code=0123456789abcdef&state=0123456789abcdef\0",
                DeepLinkAuthError::DisallowedCharacters,
            ),
            (
                "onesay://auth/callback?code=0123456789abcdef&state=0123456789abcdef ",
                DeepLinkAuthError::DisallowedCharacters,
            ),
            (
                "onesay://auth\\callback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::DisallowedCharacters,
            ),
            (
                "onesay://auth/%63allback?code=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::DisallowedCharacters,
            ),
            (
                "onesay://auth/callback?%63ode=0123456789abcdef&state=0123456789abcdef",
                DeepLinkAuthError::DisallowedCharacters,
            ),
            ("onesay://auth/callback", DeepLinkAuthError::MissingQuery),
            ("onesay://auth/callback?", DeepLinkAuthError::MissingQuery),
        ];

        for (raw, expected) in cases {
            assert_eq!(
                parse_deep_link_auth_callback(raw),
                Err(*expected),
                "unexpected result for {raw:?}"
            );
        }
    }

    #[test]
    fn rejects_unknown_keys_duplicate_keys_token_smuggling_and_bad_formats() {
        let token_plan_raw = format!("{}-{}-0123456789abcdef", "sk", "sp");
        let token_plan_encoded = format!("{}%2d{}%2d0123456789abcdef", "sk", "sp");
        let fake_jwt = format!(
            "{}.{}.{}",
            "header0123456789", "payload0123456789", "signature0123456"
        );
        let tok_too_short = "a".repeat(MIN_OPAQUE_TOKEN_LEN - 1);
        let tok_too_long = "a".repeat(MAX_OPAQUE_TOKEN_LEN + 1);
        let err_too_long = "e".repeat(MAX_ERROR_CODE_LEN + 1);

        let cases: &[(&str, DeepLinkAuthError)] = &[
            (
                &format!("onesay://auth/callback?token={VALID_CODE}&state={VALID_STATE}"),
                DeepLinkAuthError::DisallowedQueryKey,
            ),
            (
                &format!("onesay://auth/callback?access_token={VALID_CODE}&state={VALID_STATE}"),
                DeepLinkAuthError::DisallowedQueryKey,
            ),
            (
                &format!("onesay://auth/callback?jwt={fake_jwt}&state={VALID_STATE}"),
                DeepLinkAuthError::DisallowedQueryKey,
            ),
            (
                &format!(
                    "onesay://auth/callback?code={VALID_CODE}&state={VALID_STATE}&extra=1"
                ),
                DeepLinkAuthError::DisallowedQueryKey,
            ),
            (
                &format!("onesay://auth/callback?CODE={VALID_CODE}&state={VALID_STATE}"),
                DeepLinkAuthError::DisallowedQueryKey,
            ),
            (
                &format!(
                    "onesay://auth/callback?code={VALID_CODE}&code={VALID_CODE}&state={VALID_STATE}"
                ),
                DeepLinkAuthError::DuplicateQueryKey,
            ),
            (
                &format!(
                    "onesay://auth/callback?code={VALID_CODE}&state={VALID_STATE}&state={VALID_STATE}"
                ),
                DeepLinkAuthError::DuplicateQueryKey,
            ),
            (
                &format!(
                    "onesay://auth/callback?code={VALID_CODE}&error=access_denied&state={VALID_STATE}"
                ),
                DeepLinkAuthError::ConflictingQueryParameters,
            ),
            (
                &format!("onesay://auth/callback?code={VALID_CODE}"),
                DeepLinkAuthError::MissingRequiredQueryParameters,
            ),
            (
                &format!("onesay://auth/callback?state={VALID_STATE}"),
                DeepLinkAuthError::MissingRequiredQueryParameters,
            ),
            (
                &format!("onesay://auth/callback?error=access_denied"),
                DeepLinkAuthError::MissingRequiredQueryParameters,
            ),
            (
                &format!("onesay://auth/callback?code={VALID_CODE}&state={VALID_STATE}&"),
                DeepLinkAuthError::MalformedQuery,
            ),
            (
                &format!("onesay://auth/callback?code={VALID_CODE}&&state={VALID_STATE}"),
                DeepLinkAuthError::MalformedQuery,
            ),
            (
                &format!("onesay://auth/callback?code={tok_too_short}&state={VALID_STATE}"),
                DeepLinkAuthError::InvalidCodeFormat,
            ),
            (
                &format!("onesay://auth/callback?code={tok_too_long}&state={VALID_STATE}"),
                DeepLinkAuthError::InvalidCodeFormat,
            ),
            (
                &format!("onesay://auth/callback?code={fake_jwt}&state={VALID_STATE}"),
                DeepLinkAuthError::InvalidCodeFormat,
            ),
            (
                &format!("onesay://auth/callback?code=0123456789+abcdef&state={VALID_STATE}"),
                DeepLinkAuthError::InvalidCodeFormat,
            ),
            (
                &format!("onesay://auth/callback?code={VALID_CODE}&state={tok_too_short}"),
                DeepLinkAuthError::InvalidStateFormat,
            ),
            (
                &format!("onesay://auth/callback?code={VALID_CODE}&state={tok_too_long}"),
                DeepLinkAuthError::InvalidStateFormat,
            ),
            (
                &format!("onesay://auth/callback?error=AccessDenied&state={VALID_STATE}"),
                DeepLinkAuthError::InvalidErrorFormat,
            ),
            (
                &format!("onesay://auth/callback?error=&state={VALID_STATE}"),
                DeepLinkAuthError::InvalidErrorFormat,
            ),
            (
                &format!("onesay://auth/callback?error={err_too_long}&state={VALID_STATE}"),
                DeepLinkAuthError::InvalidErrorFormat,
            ),
            (
                &format!("onesay://auth/callback?code={token_plan_raw}&state={VALID_STATE}"),
                DeepLinkAuthError::ForbiddenCredentialMaterial,
            ),
            (
                &format!("onesay://auth/callback?code={token_plan_encoded}&state={VALID_STATE}"),
                DeepLinkAuthError::ForbiddenCredentialMaterial,
            ),
        ];

        for (raw, expected) in cases {
            let err = parse_deep_link_auth_callback(raw)
                .expect_err(&format!("expected rejection for {raw:?}"));
            assert_eq!(err, *expected, "unexpected error variant for {raw:?}");
            // Error display must never leak raw code/state/token material.
            let display = err.to_string();
            assert!(!display.contains(VALID_CODE));
            assert!(!display.contains(VALID_STATE));
            assert!(!display.contains(&token_plan_raw));
        }
    }

    #[test]
    fn builds_same_origin_fragment_urls_and_rejects_unsafe_workspace_urls() {
        let success_cb = DeepLinkAuthCallback::Success {
            code: VALID_CODE.to_string(),
            state: VALID_STATE.to_string(),
        };
        let error_cb = DeepLinkAuthCallback::Error {
            error: "access_denied".to_string(),
            state: VALID_STATE.to_string(),
        };

        let root_ok = build_workspace_callback_navigation_url(
            "https://agent.primary.example.invalid/",
            &success_cb,
        )
        .expect("root workspace URL builds fragment target");
        assert_eq!(
            root_ok.as_str(),
            format!(
                "https://agent.primary.example.invalid/#desktop_auth_code={VALID_CODE}&state={VALID_STATE}"
            )
        );
        assert_eq!(root_ok.query(), None);

        let subpath_err = build_workspace_callback_navigation_url(
            "https://agent.cell2.example.invalid/workspace?old=1#stale",
            &error_cb,
        )
        .expect("subpath workspace URL strips query and sets error fragment");
        assert_eq!(
            subpath_err.as_str(),
            format!(
                "https://agent.cell2.example.invalid/workspace#desktop_auth_error=access_denied&state={VALID_STATE}"
            )
        );
        assert_eq!(subpath_err.query(), None);

        let legacy_url = format!("https://agent.{}.{}/", "onesay", "io");
        let loopback_ip = format!("https://{}/", std::net::Ipv4Addr::LOCALHOST);
        for bad_workspace in [
            "",
            "http://agent.primary.example.invalid/",
            "https://localhost/",
            loopback_ip.as_str(),
            "https://user:pass@agent.primary.example.invalid/",
            legacy_url.as_str(),
            "javascript:alert(1)",
        ] {
            assert_eq!(
                build_workspace_callback_navigation_url(bad_workspace, &success_cb),
                Err(DeepLinkAuthError::InvalidWorkspaceUrl),
                "bad workspace URL must be rejected: {bad_workspace}"
            );
        }

        // Defense-in-depth: directly constructed invalid callback fails closed too.
        let forged_cb = DeepLinkAuthCallback::Success {
            code: "short".to_string(),
            state: VALID_STATE.to_string(),
        };
        assert_eq!(
            build_workspace_callback_navigation_url(
                "https://agent.primary.example.invalid/",
                &forged_cb,
            ),
            Err(DeepLinkAuthError::InvalidCodeFormat)
        );
    }

    #[test]
    fn extracts_deep_link_from_cli_args_and_blocks_multi_argument_smuggling() {
        let valid_url = format!("onesay://auth/callback?code={VALID_CODE}&state={VALID_STATE}");

        assert_eq!(
            extract_deep_link_from_cli_args(&["onesay-desktop"]),
            CliDeepLinkMatch::None
        );
        assert_eq!(
            extract_deep_link_from_cli_args(&["onesay-desktop", "--minimized"]),
            CliDeepLinkMatch::None
        );
        assert_eq!(
            extract_deep_link_from_cli_args(&["onesay-desktop", valid_url.as_str()]),
            CliDeepLinkMatch::Valid(DeepLinkAuthCallback::Success {
                code: VALID_CODE.to_string(),
                state: VALID_STATE.to_string(),
            })
        );
        assert_eq!(
            extract_deep_link_from_cli_args(&["onesay-desktop", "--flag", valid_url.as_str()]),
            CliDeepLinkMatch::Valid(DeepLinkAuthCallback::Success {
                code: VALID_CODE.to_string(),
                state: VALID_STATE.to_string(),
            })
        );
        assert_eq!(
            extract_deep_link_from_cli_args(&["onesay-desktop", "onesay://evil/path"]),
            CliDeepLinkMatch::Rejected(DeepLinkAuthError::InvalidHost)
        );
        assert_eq!(
            extract_deep_link_from_cli_args(&[
                "onesay-desktop",
                valid_url.as_str(),
                valid_url.as_str(),
            ]),
            CliDeepLinkMatch::Rejected(DeepLinkAuthError::MultipleDeepLinkArguments)
        );
    }
}
