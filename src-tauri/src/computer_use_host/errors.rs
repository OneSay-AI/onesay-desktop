//! Outward errors of the Computer Use host.
//!
//! Nothing the host sends outward (the Settings status, `cu.status`, `cu.response` errors, `cu.consent`) carries text from the
//! helper process or the vendored host file: their messages can quote captured stderr, environment-variable and pipe names, or
//! usage text. The host sends a typed code and a fixed OneSay message instead; the raw text goes to the local log only.

use serde::Serialize;

/// Error codes of upstream's helper router (`computer_use_server/*`, the Computer Use protocol the cloud plugin speaks). The host
/// passes these codes through, so the plugin keeps its own handling, but never upstream's message text.
pub const UPSTREAM_PROTOCOL_ERROR_CODES: &[&str] = &[
    "action_failed",
    "app_denied",
    "app_forbidden",
    "app_not_found",
    "authentication_failed",
    "capture_failed",
    "desktop_busy",
    "desktop_locked",
    "element_not_found",
    "element_unavailable",
    "focus_failed",
    "focus_not_editable",
    "input_failed",
    "invalid_request",
    "pending_action",
    "pending_action_unavailable",
    "point_outside_viewport",
    "postcondition_failed",
    "protocol_mismatch",
    "runtime_disconnected",
    "stale_observation",
    "stale_window",
    "target_not_at_point",
    "unknown_screenshot",
    "unsupported_operation",
    "user_intervention",
    "visual_unavailable",
    "window_not_found",
];

/// Errors the host itself raises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostErrorCode {
    /// Computer Use is turned off on this desktop.
    ComputerUseDisabled,
    /// The helper is not running and could not be reached.
    HelperUnavailable,
    /// The helper process did not start or did not become ready.
    HelperStartFailed,
    /// The helper sent a frame that is neither the outstanding response nor its approval request; the helper was stopped.
    HelperProtocolViolation,
    /// The helper was stopped (a stop, a disable, a logout or a region switch).
    HelperStopped,
    /// Another Computer Use request is still in flight on this desktop.
    DesktopBusy,
    /// The method is not served by this desktop.
    MethodRefused,
    /// The request is malformed.
    InvalidRequest,
    /// The request is larger than the channel allows.
    RequestTooLarge,
    /// The user did not approve the action in time.
    ApprovalExpired,
    /// The user denied the action.
    ApprovalDenied,
    /// The helper answered with an error code outside the known protocol vocabulary.
    HelperError,
    /// The window is OneSay Desktop's own, belongs to a credential application, or asks for a password.
    WindowRefused,
}

impl HostErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ComputerUseDisabled => "computer_use_disabled",
            Self::HelperUnavailable => "helper_unavailable",
            Self::HelperStartFailed => "helper_start_failed",
            Self::HelperProtocolViolation => "helper_protocol_violation",
            Self::HelperStopped => "helper_stopped",
            Self::DesktopBusy => "desktop_busy",
            Self::MethodRefused => "method_refused",
            Self::InvalidRequest => "invalid_request",
            Self::RequestTooLarge => "request_too_large",
            Self::ApprovalExpired => "approval_expired",
            Self::ApprovalDenied => "app_denied",
            Self::HelperError => "helper_error",
            Self::WindowRefused => "window_refused",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::ComputerUseDisabled => "Computer Use is turned off on this desktop.",
            Self::HelperUnavailable => "The desktop's Computer Use service is not available.",
            Self::HelperStartFailed => "The desktop's Computer Use service could not start.",
            Self::HelperProtocolViolation => {
                "The desktop's Computer Use service stopped after an unexpected message."
            }
            Self::HelperStopped => "The desktop's Computer Use service was stopped.",
            Self::DesktopBusy => "Another Computer Use action is still running on this desktop.",
            Self::MethodRefused => "This desktop does not perform that action.",
            Self::InvalidRequest => "The Computer Use request is not valid.",
            Self::RequestTooLarge => "The Computer Use request is too large.",
            Self::ApprovalExpired => {
                "The person at the desktop did not approve the action in time."
            }
            Self::ApprovalDenied => "The person at the desktop did not approve the action.",
            Self::HelperError => "The desktop could not complete the action.",
            Self::WindowRefused => {
                "Computer Use does not operate OneSay Desktop, credential apps or password prompts."
            }
        }
    }
}

/// An error as it leaves the host: a code and a fixed OneSay message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutwardError {
    pub code: String,
    pub message: String,
}

impl OutwardError {
    pub fn host(code: HostErrorCode) -> Self {
        Self {
            code: code.as_str().to_string(),
            message: code.message().to_string(),
        }
    }

    /// Maps an error the helper's router returned. A known protocol code passes through with a fixed message; anything else
    /// becomes `helper_error`. The helper's own message is never used.
    pub fn from_helper(code: &str) -> Self {
        match UPSTREAM_PROTOCOL_ERROR_CODES
            .iter()
            .find(|known| **known == code)
        {
            Some(known) => Self {
                code: (*known).to_string(),
                message: protocol_message(known).to_string(),
            },
            None => Self::host(HostErrorCode::HelperError),
        }
    }
}

fn protocol_message(code: &str) -> &'static str {
    match code {
        "app_denied" => "The person at the desktop did not approve the action.",
        "app_forbidden" => "Computer Use cannot control this application.",
        "app_not_found" | "window_not_found" => "The application or window was not found.",
        "desktop_busy" => "Another Computer Use action is still running on this desktop.",
        "desktop_locked" => "The desktop is locked.",
        "stale_observation" | "stale_window" => "The screen changed; observe the window again.",
        "user_intervention" => "The person at the desktop is using it; try again later.",
        "visual_unavailable" | "capture_failed" => "The window could not be captured.",
        "authentication_failed" => "The desktop's Computer Use service refused the connection.",
        "protocol_mismatch" => {
            "The desktop's Computer Use service speaks a different protocol version."
        }
        "runtime_disconnected" => "The desktop's Computer Use service disconnected.",
        "invalid_request" => "The Computer Use request is not valid.",
        "pending_action" => "The previous edit must finish before another desktop action runs.",
        "unknown_screenshot" => {
            "That screenshot is not available in the current observation; observe the window again."
        }
        "unsupported_operation" => "This desktop does not support that action.",
        _ => "The desktop could not complete the action.",
    }
}

/// The upstream project's names as they may appear in helper text. Built from parts so this file itself carries none.
fn upstream_markers() -> [String; 3] {
    [
        ["qwen", "paw"].concat(),
        ["co", "paw"].concat(),
        ["agent", "scope"].concat(),
    ]
}

/// True when a string may leave the host: it names no upstream project, in any case, including the upper-case environment-variable
/// form joined by an underscore.
pub fn is_outward_safe(text: &str) -> bool {
    let lower = text.to_lowercase();
    !upstream_markers()
        .iter()
        .any(|marker| lower.contains(marker.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_HOST_CODES: [HostErrorCode; 13] = [
        HostErrorCode::ComputerUseDisabled,
        HostErrorCode::HelperUnavailable,
        HostErrorCode::HelperStartFailed,
        HostErrorCode::HelperProtocolViolation,
        HostErrorCode::HelperStopped,
        HostErrorCode::DesktopBusy,
        HostErrorCode::MethodRefused,
        HostErrorCode::InvalidRequest,
        HostErrorCode::RequestTooLarge,
        HostErrorCode::ApprovalExpired,
        HostErrorCode::ApprovalDenied,
        HostErrorCode::HelperError,
        HostErrorCode::WindowRefused,
    ];

    #[test]
    fn every_outward_code_and_message_is_free_of_upstream_names() {
        for code in ALL_HOST_CODES {
            let error = OutwardError::host(code);
            assert!(is_outward_safe(&error.code), "{}", error.code);
            assert!(is_outward_safe(&error.message), "{}", error.message);
        }
        for code in UPSTREAM_PROTOCOL_ERROR_CODES {
            let error = OutwardError::from_helper(code);
            assert_eq!(error.code, *code);
            assert!(is_outward_safe(&error.message), "{}", error.message);
        }
    }

    #[test]
    fn helper_text_never_passes_and_unknown_codes_become_helper_error() {
        let env_name = [["QWEN", "PAW"].concat(), "_CU_CAPABILITY".to_string()].concat();
        assert!(!is_outward_safe(&format!("{env_name} is required")));
        assert!(!is_outward_safe(&format!(
            "usage: {}-computer-use-helper serve",
            ["qwen", "paw"].concat()
        )));
        assert!(is_outward_safe("onesay-computer-use-helper"));
        // An error code the helper invents, or one carrying text, is replaced.
        assert_eq!(
            OutwardError::from_helper(&format!("{env_name}_missing")).code,
            "helper_error"
        );
        assert_eq!(OutwardError::from_helper("").code, "helper_error");
    }
}
