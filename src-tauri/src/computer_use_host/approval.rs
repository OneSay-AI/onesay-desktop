//! The local approval card of one Computer Use action. The card is built only from the helper's identity (from its
//! `request_app_approval`) and the host's own canonical request, never from cloud text. It shows every string the action carries
//! in full, or the action is refused. The self-ban rules deny an action on OneSay's own or a credential application without a
//! card.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Mutex;

use serde_json::Value;

use super::frames::{OutboundFrame, CARD_TTL_MS};
use super::relay::ApprovalCardRequest;
use crate::approval_gate::{
    sanitize_approval_multiline_text, sanitize_approval_single_line_text, ApprovalGrant,
    ApprovalRequestInput, HighRiskActionKind,
};

/// Whether an approval kind belongs to Computer Use: its grant stays inside the host and is spent at once.
pub fn is_computer_use_kind(kind: HighRiskActionKind) -> bool {
    matches!(
        kind,
        HighRiskActionKind::ComputerUseObserve | HighRiskActionKind::ComputerUseInput
    )
}

/// How a waiting card ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardDecision {
    /// The person approved: the grant, spent by the waiting action.
    Approved(ApprovalGrant),
    /// The person denied.
    Denied,
    /// The host closed the card (a stop, a disable or a lost helper); not a decision of the person.
    Stopped,
}

/// The `cu.consent` for a card the person decided (approve or deny), once per card, for Control's audit record.
pub fn consent_frame(
    card_id: &str,
    approved: bool,
    digest: &str,
    kind: HighRiskActionKind,
) -> OutboundFrame {
    OutboundFrame::Consent {
        card_id: card_id.to_string(),
        decision: if approved { "approve" } else { "deny" }.to_string(),
        digest: digest.to_string(),
        kind: kind.as_str().to_string(),
    }
}

/// Computer Use cards waiting for the person, by approval request id. A decision reaches the waiting action here and never
/// returns a grant to the UI. While an action runs (outside its own card's wait), every approval decision is refused, so input
/// the action synthesizes cannot approve a card.
#[derive(Default)]
pub struct ComputerUseApprovals {
    waiting: Mutex<HashMap<String, SyncSender<CardDecision>>>,
    action_running: AtomicBool,
}

impl ComputerUseApprovals {
    /// Registers a card; the receiver gets how it ended.
    pub fn register(&self, request_id: &str) -> Receiver<CardDecision> {
        let (sender, receiver) = sync_channel(1);
        self.lock().insert(request_id.to_string(), sender);
        receiver
    }

    /// Delivers the person's decision (the grant on approval, `None` on denial) to the card waiting for it. False when no
    /// Computer Use card of that id waits.
    pub fn deliver(&self, request_id: &str, grant: Option<ApprovalGrant>) -> bool {
        match self.lock().remove(request_id) {
            Some(sender) => {
                let _ = sender.try_send(grant.map_or(CardDecision::Denied, CardDecision::Approved));
                true
            }
            None => false,
        }
    }

    /// Forgets a card that stopped waiting (decided, timed out or stopped).
    pub fn forget(&self, request_id: &str) {
        self.lock().remove(request_id);
    }

    /// Returns true while a Computer Use card of `request_id` is still waiting for a decision.
    pub fn is_waiting(&self, request_id: &str) -> bool {
        self.lock().contains_key(request_id)
    }

    /// Denies every open card (a stop, a disable or a lost helper) and returns their request ids.
    pub fn deny_open(&self) -> Vec<String> {
        let open: Vec<_> = self.lock().drain().collect();
        let mut ids = Vec::with_capacity(open.len());
        for (id, sender) in open {
            let _ = sender.try_send(CardDecision::Stopped);
            ids.push(id);
        }
        ids
    }

    pub fn has_open_card(&self) -> bool {
        !self.lock().is_empty()
    }

    pub fn set_action_running(&self, running: bool) {
        self.action_running.store(running, Ordering::SeqCst);
    }

    pub fn action_running(&self) -> bool {
        self.action_running.load(Ordering::SeqCst)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, SyncSender<CardDecision>>> {
        self.waiting
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// The longest string (and total typed text across a multi-step `sequence`) a card shows: the helper's own sequence text
/// limit, which the host applies to every text parameter.
pub const MAX_CARD_TEXT_CHARS: usize = 512;
/// Upper bound on total characters across all string parameters rendered on one card.
pub const MAX_CARD_TOTAL_STRING_CHARS: usize = MAX_CARD_TEXT_CHARS * 2;

/// Methods that only read the desktop.
const OBSERVE_METHODS: &[&str] = &["list_apps", "list_windows", "observe_window"];

/// Why an action is refused before any card is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardRefusal {
    /// OneSay's own application, or an application whose name says it handles credentials.
    SelfBanned,
    /// A text parameter longer than the card can show in full.
    TextTooLong,
    /// The canonical request is not a JSON object.
    Malformed,
}

/// Whether the application is one Computer Use never acts on: OneSay's own (any name, identity or executable path containing
/// "onesay"), a password manager, an OS authentication broker, or a localized credential/auth dialog. The helper's own rule for
/// its upstream name stays in the helper.
pub fn self_banned(card: &ApprovalCardRequest) -> bool {
    super::windows::identity_banned(&card.canonical_app_id, &card.display_name)
        || super::windows::title_banned(&card.display_name)
        || card
            .evidence_path
            .as_deref()
            .is_some_and(|path| super::windows::identity_banned(path, ""))
}

fn is_text_payload_path(path: &str) -> bool {
    path == "text" || path.ends_with(".text") || path == "value" || path.ends_with(".value")
}

/// The approval request for the gate: the kind, the full text and numeric parameters the user reads, the application as the
/// target, and the canonical method and parameters as the payload, so the grant's digest covers method + canonical params +
/// application.
pub fn card_input(card: &ApprovalCardRequest) -> Result<ApprovalRequestInput, CardRefusal> {
    if self_banned(card) {
        return Err(CardRefusal::SelfBanned);
    }
    let params: Value =
        serde_json::from_str(&card.params_canonical).map_err(|_| CardRefusal::Malformed)?;
    if !params.is_object() {
        return Err(CardRefusal::Malformed);
    }
    let mut leaves = Vec::new();
    collect_param_leaves(&params, String::new(), &mut leaves);
    let mut typed_text_chars = 0usize;
    let mut total_string_chars = 0usize;
    for (path, value, is_string) in &leaves {
        if !*is_string {
            continue;
        }
        let chars = value.chars().count();
        if chars > MAX_CARD_TEXT_CHARS {
            return Err(CardRefusal::TextTooLong);
        }
        total_string_chars = total_string_chars.saturating_add(chars);
        if total_string_chars > MAX_CARD_TOTAL_STRING_CHARS {
            return Err(CardRefusal::TextTooLong);
        }
        if is_text_payload_path(path) {
            typed_text_chars = typed_text_chars.saturating_add(chars);
            if typed_text_chars > MAX_CARD_TEXT_CHARS {
                return Err(CardRefusal::TextTooLong);
            }
        }
    }
    let kind = if OBSERVE_METHODS.contains(&card.method.as_str()) {
        HighRiskActionKind::ComputerUseObserve
    } else {
        HighRiskActionKind::ComputerUseInput
    };
    let target_resource = sanitize_approval_single_line_text(&card.canonical_app_id);
    if target_resource.is_empty() {
        return Err(CardRefusal::Malformed);
    }
    let clean_method = sanitize_approval_single_line_text(&card.method);
    if clean_method.is_empty() {
        return Err(CardRefusal::Malformed);
    }
    let clean_display_name = sanitize_approval_single_line_text(&card.display_name);
    let name = if clean_display_name.is_empty() {
        target_resource.as_str()
    } else {
        clean_display_name.as_str()
    };
    let mut summary = format!("{name}: {clean_method}");
    if let Some(element) = &card.element {
        let clean_element = sanitize_approval_single_line_text(element);
        if !clean_element.is_empty() {
            summary.push_str(&format!("\nelement: {clean_element}"));
        }
    }
    for (path, text, _) in &leaves {
        let clean_path = sanitize_approval_single_line_text(path);
        let clean_text = sanitize_approval_multiline_text(text);
        summary.push_str(&format!("\n{clean_path}: {clean_text}"));
    }
    let payload = serde_json::json!({"method": card.method, "params": params}).to_string();
    Ok(ApprovalRequestInput {
        action_kind: kind,
        action_summary: summary,
        target_resource,
        payload_canonical: payload,
        ttl_ms: Some(CARD_TTL_MS),
    })
}

/// The event that tells the local `main` window a Computer Use card is open (it then lists the pending approvals).
pub const CARD_OPENED_EVENT: &str = "desktop://computer-use-card-opened";
/// The event that tells the local `main` window a Computer Use card was stopped or timed out (it reloads pending approvals
/// and clears any dismissed modal).
pub const CARD_CLOSED_EVENT: &str = "desktop://computer-use-card-closed";

/// Atomically stops every waiting Computer Use card, cancels its matching `Pending` entry in `desktop.approval_gate`, and
/// notifies the local `"main"` window so no ghost card lingers and `approval_card_open` drops immediately.
/// Lock order is always `desktop.inner` -> `approvals.waiting` (matching `GatePrompt::decide` and `submit_approval_decision`).
#[cfg(feature = "tauri-shell")]
pub fn deny_open_and_cancel<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
    use tauri::{Emitter, Manager};
    let Some(approvals) = app.try_state::<ComputerUseApprovals>() else {
        return false;
    };
    let stopped_ids = if let Some(desktop) = app.try_state::<crate::commands::DesktopStateHandle>()
    {
        match desktop.inner.lock() {
            Ok(mut state) => {
                let ids = approvals.deny_open();
                for id in &ids {
                    state.approval_gate.cancel_pending(id, false);
                }
                ids
            }
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                let ids = approvals.deny_open();
                for id in &ids {
                    state.approval_gate.cancel_pending(id, false);
                }
                ids
            }
        }
    } else {
        approvals.deny_open()
    };
    if stopped_ids.is_empty() {
        return false;
    }
    if let Err(error) = app.emit_to(
        crate::SETTINGS_WINDOW_LABEL,
        CARD_CLOSED_EVENT,
        &stopped_ids,
    ) {
        log::warn!("[computer-use] card close event not delivered: {error}");
    }
    true
}

/// The person at the desktop, asked through the approval gate and the local `main` window. The grant is spent before the reply
/// to the helper, so it covers one attempt.
#[cfg(feature = "tauri-shell")]
pub struct GatePrompt<'a, R: tauri::Runtime = tauri::Wry> {
    pub app: &'a tauri::AppHandle<R>,
    timeout_ms: u64,
}

#[cfg(feature = "tauri-shell")]
impl<'a, R: tauri::Runtime> GatePrompt<'a, R> {
    pub fn new(app: &'a tauri::AppHandle<R>) -> Self {
        Self {
            app,
            timeout_ms: CARD_TTL_MS,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_timeout(app: &'a tauri::AppHandle<R>, timeout_ms: u64) -> Self {
        Self { app, timeout_ms }
    }
}

#[cfg(feature = "tauri-shell")]
impl<R: tauri::Runtime> GatePrompt<'_, R> {
    fn decide_inner(
        &mut self,
        card: &ApprovalCardRequest,
        notify: &mut dyn FnMut(OutboundFrame),
        should_stop: &dyn Fn() -> bool,
    ) -> bool {
        use tauri::{Emitter, Manager};
        let input = match card_input(card) {
            Ok(input) => input,
            Err(refusal) => {
                log::info!("[computer-use] action refused before a card: {refusal:?}");
                return false;
            }
        };
        let kind = input.action_kind;
        let approvals = self.app.state::<ComputerUseApprovals>();
        let desktop = self.app.state::<crate::commands::DesktopStateHandle>();
        let (request, decision) = {
            let Ok(mut state) = desktop.inner.lock() else {
                return false;
            };
            // desktop-helper-relay-b (r1a P3 #4): re-check stopped state while holding `desktop.inner` (which
            // `deny_open_and_cancel` also acquires after setting `active.stopped = true` / bumping `shutdown_epoch`),
            // establishing a total lock order so a pre-register stop can never open a late card or stall `desktop_busy`.
            if should_stop() {
                return false;
            }
            let request = match state
                .approval_gate
                .create_request(input, crate::approval_gate::display_epoch_ms())
            {
                Ok(request) => request,
                Err(error) => {
                    log::warn!("[computer-use] card not created: {error}");
                    return false;
                }
            };
            let decision = approvals.register(&request.request_id);
            // Nothing runs on the desktop while the person decides (the helper waits for the reply), so decisions are
            // accepted again until the reply; flipped under `desktop.inner` to stay ordered with `submit_approval_decision`.
            approvals.set_action_running(false);
            (request, decision)
        };
        if let Some(window) = self.app.get_webview_window(crate::SETTINGS_WINDOW_LABEL) {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
        if let Err(error) = self.app.emit_to(
            crate::SETTINGS_WINDOW_LABEL,
            CARD_OPENED_EVENT,
            &request.request_id,
        ) {
            log::warn!("[computer-use] card event not delivered: {error}");
        }
        let outcome = decision.recv_timeout(std::time::Duration::from_millis(self.timeout_ms));
        // Re-acquire `desktop.inner` first (strict lock order: `desktop.inner` -> `approvals.waiting`) so any
        // concurrent `submit_approval_decision` or `deny_open_and_cancel` either finishes cleanly before us or sees
        // `action_running == true` and the card already removed/cancelled.
        enum ResolvedCard {
            Approved(bool),
            Denied,
            Cancelled { emit_closed: bool },
        }
        let resolved = match desktop.inner.lock() {
            Ok(mut state) => {
                approvals.forget(&request.request_id);
                let final_outcome = outcome.or_else(|_| decision.try_recv().map_err(|_| ()));
                approvals.set_action_running(true);
                match final_outcome {
                    Ok(CardDecision::Approved(grant)) => {
                        let consumed = state
                            .approval_gate
                            .consume_grant(&grant, kind, &request.action_digest_sha256)
                            .is_ok();
                        ResolvedCard::Approved(consumed)
                    }
                    Ok(CardDecision::Denied) => ResolvedCard::Denied,
                    Ok(CardDecision::Stopped) => {
                        let emit_closed = state
                            .approval_gate
                            .cancel_pending(&request.request_id, false);
                        ResolvedCard::Cancelled { emit_closed }
                    }
                    Err(()) => {
                        let emit_closed = state
                            .approval_gate
                            .cancel_pending(&request.request_id, true);
                        ResolvedCard::Cancelled { emit_closed }
                    }
                }
            }
            Err(_) => {
                approvals.forget(&request.request_id);
                approvals.set_action_running(true);
                ResolvedCard::Cancelled { emit_closed: false }
            }
        };
        match resolved {
            ResolvedCard::Approved(consumed) => {
                notify(consent_frame(
                    &request.request_id,
                    true,
                    &request.action_digest_sha256,
                    kind,
                ));
                consumed
            }
            ResolvedCard::Denied => {
                notify(consent_frame(
                    &request.request_id,
                    false,
                    &request.action_digest_sha256,
                    kind,
                ));
                false
            }
            // A stop or the card's TTL: nobody decided, so no consent is reported; refresh UI if cancelled here.
            ResolvedCard::Cancelled { emit_closed } => {
                if emit_closed {
                    let _ = self.app.emit_to(
                        crate::SETTINGS_WINDOW_LABEL,
                        CARD_CLOSED_EVENT,
                        vec![request.request_id],
                    );
                }
                false
            }
        }
    }
}

#[cfg(feature = "tauri-shell")]
impl<R: tauri::Runtime> super::session::ApprovalPrompt for GatePrompt<'_, R> {
    fn decide(
        &mut self,
        card: &ApprovalCardRequest,
        notify: &mut dyn FnMut(OutboundFrame),
    ) -> bool {
        self.decide_inner(card, notify, &|| false)
    }

    fn decide_with_stop_check(
        &mut self,
        card: &ApprovalCardRequest,
        notify: &mut dyn FnMut(OutboundFrame),
        should_stop: &dyn Fn() -> bool,
    ) -> bool {
        self.decide_inner(card, notify, should_stop)
    }
}

/// Every string and numeric leaf of the parameters with its path (`steps[0].text`, `x`, `y`), in canonical (sorted) key order.
fn collect_param_leaves(value: &Value, path: String, out: &mut Vec<(String, String, bool)>) {
    match value {
        Value::String(text) => out.push((path, text.clone(), true)),
        Value::Number(num) => out.push((path, num.to_string(), false)),
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                collect_param_leaves(item, format!("{path}[{index}]"), out);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                collect_param_leaves(item, child, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval_gate::compute_action_digest;

    fn card(method: &str, params: &str, app: &str, name: &str) -> ApprovalCardRequest {
        ApprovalCardRequest {
            cloud_id: "c-1".into(),
            method: method.into(),
            params_canonical: params.into(),
            canonical_app_id: app.into(),
            display_name: name.into(),
            evidence_path: None,
            risk: "medium".into(),
            warning: String::new(),
            element: None,
        }
    }

    #[test]
    fn the_card_shows_every_string_in_full_and_binds_method_params_and_app() {
        let params = r#"{"observation_id":"o-1","steps":[{"action":"type","text":"INV-001"},{"action":"press_key","key":"TAB"}]}"#;
        let input = card_input(&card(
            "sequence",
            params,
            "process:c:/windows/notepad.exe",
            "Notepad",
        ))
        .unwrap();
        assert_eq!(input.action_kind, HighRiskActionKind::ComputerUseInput);
        assert_eq!(input.ttl_ms, Some(CARD_TTL_MS));
        assert_eq!(input.target_resource, "process:c:/windows/notepad.exe");
        assert!(input.action_summary.starts_with("Notepad: sequence\n"));
        assert!(input.action_summary.contains("\nsteps[0].text: INV-001"));
        assert!(input.action_summary.contains("\nsteps[1].key: TAB"));
        // The digest changes with the method, a parameter or the application.
        let digest = |input: &ApprovalRequestInput| {
            compute_action_digest(
                input.action_kind,
                &input.target_resource,
                &input.payload_canonical,
            )
        };
        let base = digest(&input);
        let other_text = card_input(&card(
            "sequence",
            &params.replace("INV-001", "INV-002"),
            "process:c:/windows/notepad.exe",
            "Notepad",
        ));
        assert_ne!(digest(&other_text.unwrap()), base);
        let other_app = card_input(&card(
            "sequence",
            params,
            "process:c:/windows/calc.exe",
            "Notepad",
        ));
        assert_ne!(digest(&other_app.unwrap()), base);
        let observe = card_input(&card(
            "observe_window",
            r#"{"window_id":"1"}"#,
            "process:c:/windows/notepad.exe",
            "Notepad",
        ));
        assert_eq!(
            observe.unwrap().action_kind,
            HighRiskActionKind::ComputerUseObserve
        );
    }

    #[test]
    fn text_the_card_cannot_show_in_full_is_refused() {
        let at_limit = format!(r#"{{"text":"{}"}}"#, "x".repeat(MAX_CARD_TEXT_CHARS));
        assert!(card_input(&card("type_text", &at_limit, "process:a.exe", "A")).is_ok());
        let over = format!(r#"{{"text":"{}"}}"#, "x".repeat(MAX_CARD_TEXT_CHARS + 1));
        assert_eq!(
            card_input(&card("type_text", &over, "process:a.exe", "A")),
            Err(CardRefusal::TextTooLong)
        );
        let over_value = format!(r#"{{"value":"{}"}}"#, "é".repeat(MAX_CARD_TEXT_CHARS + 1));
        assert_eq!(
            card_input(&card("set_value", &over_value, "process:a.exe", "A")),
            Err(CardRefusal::TextTooLong)
        );
        assert_eq!(
            card_input(&card("click", "[1]", "process:a.exe", "A")),
            Err(CardRefusal::Malformed)
        );
        assert_eq!(
            card_input(&card("click", "not json", "process:a.exe", "A")),
            Err(CardRefusal::Malformed)
        );
    }

    #[test]
    fn a_decision_reaches_only_the_waiting_card_and_a_stop_denies_every_open_card() {
        let approvals = ComputerUseApprovals::default();
        let first = approvals.register("r-1");
        let second = approvals.register("r-2");
        assert!(approvals.has_open_card());
        assert!(
            !approvals.deliver("r-other", None),
            "no card of that id waits"
        );
        assert!(approvals.deliver("r-1", None));
        assert_eq!(first.try_recv().unwrap(), CardDecision::Denied);
        assert!(!approvals.deliver("r-1", None), "a card is decided once");
        assert!(approvals.is_waiting("r-2"));
        assert!(!approvals.is_waiting("r-1"));
        assert_eq!(approvals.deny_open(), vec!["r-2".to_string()]);
        assert_eq!(
            second.try_recv().unwrap(),
            CardDecision::Stopped,
            "a stop is not the person's decision"
        );
        assert!(!approvals.has_open_card());
        assert!(approvals.deny_open().is_empty());
        approvals.set_action_running(true);
        assert!(approvals.action_running());
        assert_eq!(
            consent_frame("r-1", true, "d", HighRiskActionKind::ComputerUseInput),
            OutboundFrame::Consent {
                card_id: "r-1".into(),
                decision: "approve".into(),
                digest: "d".into(),
                kind: "computer_use_input".into(),
            }
        );
        assert!(is_computer_use_kind(HighRiskActionKind::ComputerUseInput));
        assert!(!is_computer_use_kind(HighRiskActionKind::ShellCommand));
    }

    #[test]
    fn onesay_and_credential_applications_are_denied_without_a_card() {
        for (app, name) in [
            (
                "process:c:/program files/onesay desktop/onesay-agent-desktop.exe",
                "OneSay Desktop",
            ),
            ("process:c:/windows/notepad.exe", "Notes about OneSay"),
            (
                "process:c:/windows/system32/credentialuibroker.exe",
                "Windows Security",
            ),
            ("process:c:/x/vault.exe", "Credential Manager"),
        ] {
            assert_eq!(
                card_input(&card("click", "{}", app, name)),
                Err(CardRefusal::SelfBanned),
                "{app} {name}"
            );
        }
        assert!(card_input(&card(
            "click",
            "{}",
            "process:c:/windows/notepad.exe",
            "Notepad"
        ))
        .is_ok());
    }

    #[test]
    fn evidence_path_self_ban_and_multi_step_sequence_text_bounds_and_numeric_summary() {
        // P3: evidence_path referencing OneSay or credentials is self-banned even with neutral app/name.
        let mut with_onesay_path = card("click", "{}", "process:app.exe", "Helper");
        with_onesay_path.evidence_path = Some("C:/Program Files/OneSay/onesay-desktop.exe".into());
        assert_eq!(card_input(&with_onesay_path), Err(CardRefusal::SelfBanned));

        let mut with_cred_path = card("click", "{}", "process:app.exe", "Dialog");
        with_cred_path.evidence_path = Some("C:/Windows/System32/CredentialUIBroker.exe".into());
        assert_eq!(card_input(&with_cred_path), Err(CardRefusal::SelfBanned));

        // P3: multi-step sequence total text length is bounded by MAX_CARD_TEXT_CHARS (512).
        let half = "a".repeat(MAX_CARD_TEXT_CHARS / 2);
        let at_total = format!(
            r#"{{"observation_id":"o-1","steps":[{{"action":"type","text":"{half}"}},{{"action":"type","text":"{half}"}}]}}"#
        );
        assert!(card_input(&card("sequence", &at_total, "process:a.exe", "A")).is_ok());

        let over_total = format!(
            r#"{{"observation_id":"o-1","steps":[{{"action":"type","text":"{half}"}},{{"action":"type","text":"{half}x"}}]}}"#
        );
        assert_eq!(
            card_input(&card("sequence", &over_total, "process:a.exe", "A")),
            Err(CardRefusal::TextTooLong)
        );

        // P3: numeric parameters (x, y, delta_y, count) appear in action_summary.
        let scroll = card_input(&card(
            "scroll",
            r#"{"observation_id":"o-1","x":320,"y":240,"delta_y":-3}"#,
            "process:a.exe",
            "A",
        ))
        .unwrap();
        assert!(scroll.action_summary.contains("\nx: 320"));
        assert!(scroll.action_summary.contains("\ny: 240"));
        assert!(scroll.action_summary.contains("\ndelta_y: -3"));
    }

    #[test]
    fn card_input_strips_bidi_and_control_spoofing_and_bans_password_managers_and_localized_auth() {
        // AUD-A3-003: Bidi overrides/isolates/marks and non-whitespace controls are stripped from summary & target.
        let mut spoofed = card(
            "type_text",
            r#"{"text":"send \u202e001$\u2066\u2069\u200e\u200f\u061c\u0007\u001b[31m"}"#,
            "process:c:/apps/\u{202E}txt.exe\u{0000}",
            "Notes\u{202E}\u{0007}",
        );
        spoofed.element = Some("Submit\u{202D}\u{2067}\nFakeButton\u{001B}".into());
        let input = card_input(&spoofed).unwrap();
        assert_eq!(input.target_resource, "process:c:/apps/txt.exe");
        assert!(input.action_summary.starts_with("Notes: type_text\n"));
        assert!(input
            .action_summary
            .contains("\nelement: Submit FakeButton\n"));
        assert!(input.action_summary.contains("\ntext: send 001$[31m"));
        for forbidden in [
            '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202D}', '\u{202E}', '\u{2066}',
            '\u{2067}', '\u{2069}', '\u{0007}', '\u{001B}', '\u{0000}',
        ] {
            assert!(!input.action_summary.contains(forbidden));
            assert!(!input.target_resource.contains(forbidden));
        }

        // All-bidi/control display_name falls back to sanitized canonical_app_id; all-bidi app_id fails closed.
        let blank_name = card_input(&card(
            "click",
            "{}",
            "process:c:/windows/notepad.exe",
            "\u{202E}\u{0007}",
        ))
        .unwrap();
        assert!(blank_name
            .action_summary
            .starts_with("process:c:/windows/notepad.exe: click"));
        assert_eq!(
            card_input(&card("click", "{}", "\u{202E}\u{0000}", "App")),
            Err(CardRefusal::Malformed)
        );

        // AUD-A3-004: password managers, OS auth brokers, and localized zh-CN/ja auth dialogs are self-banned before cards.
        for (app, name) in [
            ("process:c:/program files/keepass/keepass.exe", "KeePass"),
            ("process:c:/program files/bitwarden/bitwarden.exe", "Vault"),
            (
                "process:c:/program files/1password/1password.exe",
                "1Password",
            ),
            ("bundle:com.apple.keychainaccess", "Keychain Access"),
            ("bundle:com.apple.SecurityAgent", "SecurityAgent"),
            ("process:c:/windows/system32/consent.exe", "UAC"),
            ("process:c:/windows/system32/dialog.exe", "Windows 安全中心"),
            ("process:c:/windows/system32/dialog.exe", "パスワード入力"),
        ] {
            assert_eq!(
                card_input(&card("click", "{}", app, name)),
                Err(CardRefusal::SelfBanned),
                "expected SelfBanned for ({app}, {name})"
            );
        }
    }
}
