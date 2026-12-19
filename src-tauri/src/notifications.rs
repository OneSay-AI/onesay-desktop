// Derived from upstream source under the Apache License 2.0; the project, release and upstream path are
// listed in THIRD_PARTY_NOTICES. Changed by OneSay (Apache-2.0 section 4(b)): events arrive through
// OneSay's own webview command instead of upstream's local-backend poll, every title and body is
// sanitized before delivery, and the preferences, trackers and claims serve OneSay's two windows.
//! Native OS desktop notifications with mandatory credential/URL/path sanitization,
//! cross-process atomic claim deduplication, and background/category gating.
//!
//! Ported from the upstream desktop companion notification state machine while keeping
//! OneSay security seams external:
//! - Mandatory pre-delivery redaction of secrets, JWTs, PEM blocks, raw `http(s)`/`ws(s)` URLs,
//!   host filesystem paths, and forbidden legacy domains before any OS notification call;
//! - Zero local sidecar HTTP polling (`QPD-007` lightweight companion boundary);
//! - Least-privilege IPC restricted exclusively to the local `"main"` settings window.

use std::{
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    io::ErrorKind,
    path::Path,
    sync::Mutex,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::endpoint_guard::{contains_forbidden_token_plan_key, is_forbidden_legacy_domain};
use crate::notification_delivery;

/// Maximum character length for sanitized OS notification titles (aligned with web dispatcher).
pub const NOTIFICATION_TITLE_MAX_CHARS: usize = 120;
/// Maximum character length for sanitized OS notification bodies (aligned with web dispatcher).
pub const NOTIFICATION_BODY_MAX_CHARS: usize = 240;
/// Maximum character length for sanitized notification identifiers/tags.
pub const NOTIFICATION_TAG_MAX_CHARS: usize = 128;
/// Fallback title when the sanitized title is empty.
pub const DEFAULT_NOTIFICATION_FALLBACK_TITLE: &str = "OneSay";

const LEGACY_TLD: &str = "io";
const LEGACY_BRAND: &str = "onesay";

/// Structured system notification event matching upstream `NotificationEvent`.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct NotificationEvent {
    pub id: String,
    pub category: String,
    pub agent_id: String,
    pub title: String,
    pub body: String,
    pub created_at: f64,
    pub session_id: Option<String>,
    pub inbox_event_id: Option<String>,
}

/// Sanitized payload ready for OS notification delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedNotificationPayload {
    pub identifier: String,
    pub title: String,
    pub body: String,
}

/// Request accepted by the local `"main"` settings IPC command to deliver one native OS
/// notification after mandatory Rust-side redaction and visibility gating.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct DeliverDesktopNotificationRequest {
    pub id: String,
    pub kind: String,
    pub category: Option<String>,
    pub title: String,
    pub body: String,
    pub lifetime_secs: Option<u64>,
    pub approval_target: Option<notification_delivery::ApprovalNotificationTarget>,
    pub event_target: Option<NotificationEvent>,
}

/// Outcome of evaluating and delivering a desktop notification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliverDesktopNotificationOutcome {
    pub delivered: bool,
    pub reason: String,
    pub identifier: String,
    pub sanitized_title: String,
    pub sanitized_body: String,
}

/// System notification category preferences (aligned with upstream `SystemPreferences`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct SystemPreferences {
    pub enabled: bool,
    pub conversation: String,
    pub cron: bool,
    pub heartbeat: bool,
    pub mail: bool,
    #[serde(skip)]
    pub conversation_title: String,
}

impl SystemPreferences {
    pub fn allows(&self, category: &str, background: bool) -> bool {
        self.enabled
            && match category {
                "conversation" => {
                    self.conversation == "always"
                        || (self.conversation == "background" && background)
                }
                "cron" => self.cron && background,
                "heartbeat" => self.heartbeat && background,
                "mail" => self.mail && background,
                _ => false,
            }
    }
}

/// Approval reminder preferences (aligned with upstream `Preferences`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct ApprovalPreferences {
    pub enabled: bool,
    pub always: bool,
    pub title: String,
    pub body: String,
}

impl ApprovalPreferences {
    pub fn allows(&self, background: bool) -> bool {
        self.enabled && (self.always || background)
    }
}

/// First-snapshot seeded event deduplication tracker with retry classification.
#[derive(Default)]
pub struct EventTracker {
    seeded: bool,
    known: HashSet<String>,
    displayed: HashMap<String, String>,
}

impl EventTracker {
    pub fn fresh<'a>(&mut self, events: &'a [NotificationEvent]) -> Vec<&'a NotificationEvent> {
        let fresh = if self.seeded {
            events
                .iter()
                .filter(|event| !self.known.contains(&event.id))
                .collect()
        } else {
            Vec::new()
        };
        self.seeded = true;
        self.known = events.iter().map(|event| event.id.clone()).collect();
        self.displayed.retain(|id, _| self.known.contains(id));
        fresh
    }

    pub fn record_delivery(
        &mut self,
        event: &NotificationEvent,
        result: &Result<(), notification_delivery::DeliveryError>,
    ) {
        match result {
            Ok(()) => {
                self.displayed
                    .insert(event.id.clone(), event.category.clone());
            }
            Err(error) if error.is_retryable() => {
                self.known.remove(&event.id);
            }
            Err(_) => {}
        }
    }

    pub fn take_disallowed(&mut self, preferences: &SystemPreferences) -> Vec<String> {
        let closed: Vec<String> = self
            .displayed
            .iter()
            .filter(|(_, category)| !preferences.allows(category, true))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &closed {
            self.displayed.remove(id);
        }
        closed
    }

    pub fn displayed_len(&self) -> usize {
        self.displayed.len()
    }
}

/// First-snapshot seeded approval notification tracker.
#[derive(Default)]
pub struct ApprovalTracker {
    seeded: bool,
    known: HashSet<String>,
    displayed: HashSet<String>,
}

impl ApprovalTracker {
    pub fn fresh_ids(&mut self, pending_ids: &[String]) -> Vec<String> {
        let active: HashSet<String> = pending_ids.iter().cloned().collect();
        if !self.seeded {
            self.seeded = true;
            self.known = active;
            return Vec::new();
        }
        self.known.retain(|id| active.contains(id));
        pending_ids
            .iter()
            .filter(|id| !self.known.contains(*id))
            .cloned()
            .collect()
    }

    pub fn mark_notified(&mut self, request_id: &str) {
        self.known.insert(request_id.to_owned());
        self.displayed.insert(request_id.to_owned());
    }

    pub fn take_closed(&mut self, enabled: bool) -> Vec<String> {
        let closed: Vec<String> = self
            .displayed
            .iter()
            .filter(|id| !enabled || !self.known.contains(*id))
            .cloned()
            .collect();
        for id in &closed {
            self.displayed.remove(id);
        }
        closed
    }
}

/// Runtime state coordinating notification preferences, deduplication, and active trackers.
#[derive(Default)]
pub struct NotificationState {
    pub approval_preferences: Mutex<ApprovalPreferences>,
    pub system_preferences: Mutex<SystemPreferences>,
    pub approvals: Mutex<ApprovalTracker>,
    pub events: Mutex<EventTracker>,
}

fn is_invisible_or_bidi_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn strip_controls_and_normalize_whitespace(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(
            ch,
            '\r' | '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}' | '\t'
        ) {
            out.push(' ');
        } else if ch.is_control() || is_invisible_or_bidi_format(ch) {
            continue;
        } else {
            out.push(ch);
        }
    }
    out
}

fn redact_pem_blocks(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    let marker_begin = concat!("-----BEGIN ");
    let marker_pk = concat!("PRIVATE ", "KEY");
    let marker_end = concat!("-----END ");

    while let Some(pos) = rest.to_ascii_uppercase().find(marker_begin) {
        result.push_str(&rest[..pos]);
        let after_begin = &rest[pos..];
        let upper_after = after_begin.to_ascii_uppercase();
        if let Some(hdr_end_rel) = upper_after.find("-----") {
            let after_first_dashes = &upper_after[hdr_end_rel + 5..];
            if let Some(second_dashes) = after_first_dashes.find("-----") {
                let header = &after_first_dashes[..second_dashes];
                if header.contains(marker_pk) {
                    result.push_str("[redacted]");
                    if let Some(end_pos) = upper_after.find(marker_end) {
                        let tail = &after_begin[end_pos + marker_end.len()..];
                        if let Some(close_dashes) = tail.find("-----") {
                            rest = &tail[close_dashes + 5..];
                            continue;
                        }
                    }
                    rest = "";
                    break;
                }
            }
        }
        result.push_str(&after_begin[..marker_begin.len()]);
        rest = &after_begin[marker_begin.len()..];
    }
    result.push_str(rest);
    result
}

fn is_url_boundary_end(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | '<' | '>' | ')' | '}' | ']')
}

fn is_jwt_like_token(token: &str) -> bool {
    if !token.starts_with("eyJ") {
        return false;
    }
    let parts: Vec<&str> = token.split('.').collect();
    if !(parts.len() == 2 || parts.len() == 3) {
        return false;
    }
    parts[0].len() >= 11
        && parts[1].len() >= 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

fn is_known_secret_prefix_token(token: &str) -> bool {
    if contains_forbidden_token_plan_key(token) {
        return true;
    }
    let lower = token.to_ascii_lowercase();
    let sk_prefix = concat!("sk", "-");
    let osp_prefix = concat!("osp", "_");
    let access_key_prefix = concat!("AK", "IA");
    let cloud_ak_prefix = concat!("LT", "AI");
    if let Some(rest) = lower.strip_prefix(sk_prefix) {
        if rest.len() >= 6
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return true;
        }
    }
    if let Some(rest) = lower.strip_prefix(osp_prefix) {
        if rest.len() >= 6
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return true;
        }
    }
    if token.starts_with("AIza") && token.len() >= 12 {
        return true;
    }
    if (token.starts_with(access_key_prefix) || token.starts_with(cloud_ak_prefix))
        && token.len() >= 12
    {
        return true;
    }
    if token.len() >= 12
        && token.starts_with("gh")
        && matches!(
            token.as_bytes().get(2),
            Some(b'o' | b'p' | b'r' | b's' | b'u')
        )
        && token.as_bytes().get(3) == Some(&b'_')
    {
        return true;
    }
    if token.len() >= 12
        && token.starts_with("xox")
        && matches!(
            token.as_bytes().get(3),
            Some(b'b' | b'a' | b'p' | b'r' | b's')
        )
        && token.as_bytes().get(4) == Some(&b'-')
    {
        return true;
    }
    false
}

fn is_host_path_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    // Windows drive path (e.g. C:\Users\... or C:/Users/...)
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return true;
    }
    // Windows UNC path (\\server\share)
    if token.starts_with("\\\\") && token.len() >= 5 && token[2..].contains('\\') {
        return true;
    }
    // Home directory shorthand (~/... or ~\...)
    if token.starts_with("~/") || token.starts_with("~\\") {
        return true;
    }
    // POSIX system / user roots
    let lower = token.to_ascii_lowercase();
    for prefix in [
        "/users/",
        "/home/",
        "/var/",
        "/tmp/",
        "/opt/",
        "/etc/",
        "/root/",
        "/srv/",
        "/data/",
        "/mnt/",
        "/private/",
        "/proc/",
        "/sys/",
        "/volumes/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/lib64/",
        "/run/",
    ] {
        if lower.starts_with(prefix) {
            return true;
        }
    }
    false
}

fn is_sensitive_kv_key(raw_key: &str) -> bool {
    let key = raw_key
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | '[' | '{' | ',' | ';'))
        .to_ascii_lowercase();
    matches!(
        key.as_str(),
        "api_key"
            | "api-key"
            | "apikey"
            | "access_token"
            | "access-token"
            | "refresh_token"
            | "refresh-token"
            | "id_token"
            | "id-token"
            | "auth_token"
            | "auth-token"
            | "token"
            | "client_secret"
            | "client-secret"
            | "secret"
            | "password"
            | "passwd"
            | "pwd"
            | "x-api-key"
            | "authorization"
            | "sig"
            | "signature"
    )
}

fn is_auth_scheme(raw: &str) -> bool {
    let clean = raw.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';' | ':'
        )
    });
    clean.eq_ignore_ascii_case("bearer")
        || clean.eq_ignore_ascii_case("basic")
        || clean.eq_ignore_ascii_case("digest")
}

fn is_key_auth_scheme(raw: &str) -> bool {
    let clean = raw.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';' | ':'
        )
    });
    is_auth_scheme(clean) || clean.eq_ignore_ascii_case("token")
}

fn split_token_wrappers(token: &str) -> (&str, &str, &str) {
    let lead_len = token
        .find(|c: char| !matches!(c, '"' | '\'' | '(' | '[' | '{' | '<'))
        .unwrap_or(token.len());
    let lead = &token[..lead_len];
    let rest = &token[lead_len..];
    let trail_start = rest
        .rfind(|c: char| !is_url_boundary_end(c) && !matches!(c, ',' | ';' | '.'))
        .map(|idx| idx + rest[idx..].chars().next().map_or(0, char::len_utf8))
        .unwrap_or(0);
    let core = &rest[..trail_start];
    let trail = &rest[trail_start..];
    (lead, core, trail)
}

fn looks_like_legacy_domain(token: &str) -> bool {
    let trimmed = token
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-' && c != '@');
    if trimmed.is_empty() {
        return false;
    }
    let after_at = trimmed.rsplit('@').next().unwrap_or(trimmed);
    let host_part = after_at.split('/').next().unwrap_or(after_at);
    let host_no_port = host_part.split(':').next().unwrap_or(host_part);
    let legacy_apex = format!("{LEGACY_BRAND}.{LEGACY_TLD}");
    let legacy_suffix = format!(".{legacy_apex}");
    if is_forbidden_legacy_domain(host_no_port)
        || host_no_port.to_ascii_lowercase().ends_with(&legacy_suffix)
        || host_no_port.eq_ignore_ascii_case(&legacy_apex)
    {
        return true;
    }
    contains_legacy_domain_substring(token)
}

fn contains_legacy_domain_substring(input: &str) -> bool {
    let needle = format!("{LEGACY_BRAND}.{LEGACY_TLD}");
    let lower = input.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find(&needle) {
        let start = offset + rel;
        let end = start + needle.len();
        let left_ok =
            start == 0 || !bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'-';
        let right_ok =
            end == bytes.len() || !bytes[end].is_ascii_alphanumeric() && bytes[end] != b'-';
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn redact_token_inner(token: &str, depth: u8) -> String {
    let (lead, core, trail) = split_token_wrappers(token);
    if core.is_empty() {
        return token.to_string();
    }

    let lower_core = core.to_ascii_lowercase();
    if lower_core.starts_with("http://")
        || lower_core.starts_with("https://")
        || lower_core.starts_with("ws://")
        || lower_core.starts_with("wss://")
    {
        return format!("{lead}[redacted-url]{trail}");
    }

    // Non-HTTP/WS URI scheme with embedded credentials (e.g. postgres://user:pass@host)
    if let Some(scheme_end) = core.find("://") {
        let scheme = &core[..scheme_end];
        if !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
        {
            let after_scheme = &core[scheme_end + 3..];
            if let Some(at_pos) = after_scheme.find('@') {
                let before_at = &after_scheme[..at_pos];
                if !before_at.contains('/') && !before_at.contains('?') && !before_at.contains('#')
                {
                    let host_rest = &after_scheme[at_pos + 1..];
                    if looks_like_legacy_domain(host_rest) {
                        return format!("{lead}{scheme}://[redacted]@[redacted-domain]{trail}");
                    }
                    return format!("{lead}{scheme}://[redacted]@{host_rest}{trail}");
                }
            }
        }
    }

    if is_jwt_like_token(core) || is_known_secret_prefix_token(core) {
        return format!("{lead}[redacted]{trail}");
    }

    if is_host_path_token(core) {
        return format!("{lead}[redacted-path]{trail}");
    }

    // Inline key=value or key:value (including JSON `"key":"value"`):
    // redact sensitive keys outright, and recursively inspect non-sensitive values so embedded
    // URLs, host paths, secret prefixes, JWTs, or legacy domains are never bypassed.
    if depth < 4 {
        if let Some(sep_idx) = core.find(['=', ':']) {
            let key_part = &core[..sep_idx];
            let sep = &core[sep_idx..=sep_idx];
            let val_part = &core[sep_idx + 1..];
            if is_sensitive_kv_key(key_part) && !val_part.is_empty() {
                return format!("{lead}{key_part}{sep}[redacted]{trail}");
            }
            if !val_part.is_empty() {
                let redacted_val = redact_token_inner(val_part, depth + 1);
                if redacted_val != val_part {
                    return format!("{lead}{key_part}{sep}{redacted_val}{trail}");
                }
            }
        }
    }

    if looks_like_legacy_domain(core) {
        return format!("{lead}[redacted-domain]{trail}");
    }

    token.to_string()
}

fn redact_token(token: &str) -> String {
    redact_token_inner(token, 0)
}

/// Sanitizes arbitrary text before it reaches any OS notification daemon:
/// - Strips control characters, Unicode line separators, and Bidi/invisible format codepoints;
/// - Redacts PEM private keys, `Bearer`/`Basic` credentials (including wrapped/quoted forms and
///   `Authorization: Bearer <token>` / `Authorization=Bearer <token>` / JSON pairs), key-value
///   secrets, JWTs, known secret prefixes, raw `http(s)`/`ws(s)` URLs, URI userinfo, host OS
///   paths, embedded `k=v`/`k:v` values, and forbidden legacy `.io` domains/emails;
/// - Collapses whitespace and truncates cleanly on a UTF-8 character boundary.
pub fn sanitize_notification_text(raw: &str, max_chars: usize) -> String {
    let normalized = strip_controls_and_normalize_whitespace(raw);
    let without_pem = redact_pem_blocks(&normalized);
    let tokens: Vec<&str> = without_pem.split_whitespace().collect();
    let mut output_tokens: Vec<String> = Vec::with_capacity(tokens.len());
    let mut index = 0usize;

    while index < tokens.len() {
        let tok = tokens[index];
        let (lead, core, _trail) = split_token_wrappers(tok);

        // 1. Standalone or quoted/bracketed `Bearer <token>` / `Basic <token>` pairs.
        if is_auth_scheme(core) && index + 1 < tokens.len() {
            let (_, next_core, next_trail) = split_token_wrappers(tokens[index + 1]);
            if !next_core.is_empty() {
                output_tokens.push(format!("{lead}[redacted]{next_trail}"));
                index += 2;
                continue;
            }
        }

        // 2. Space-separated sensitive `key: <value>` / `key= <value>` (including 3-token
        //    `Authorization: Bearer <secret>` and `Authorization: Basic <secret>`).
        if let Some(key_only) = tok.strip_suffix(':').or_else(|| tok.strip_suffix('=')) {
            if is_sensitive_kv_key(key_only) && index + 1 < tokens.len() {
                let sep = &tok[key_only.len()..];
                if index + 2 < tokens.len() && is_key_auth_scheme(tokens[index + 1]) {
                    let (_, _, tail_after_secret) = split_token_wrappers(tokens[index + 2]);
                    output_tokens.push(format!("{key_only}{sep} [redacted]{tail_after_secret}"));
                    index += 3;
                    continue;
                }
                let (_, _, val_trail) = split_token_wrappers(tokens[index + 1]);
                output_tokens.push(format!("{key_only}{sep} [redacted]{val_trail}"));
                index += 2;
                continue;
            }
        }

        // 3. Inline `key=Bearer <secret>` / `{"authorization":"Bearer <secret>"}` where
        //    the auth scheme is attached to the key token and the secret is in the next token.
        if let Some(sep_idx) = core.find(['=', ':']) {
            let key_part = &core[..sep_idx];
            let sep = &core[sep_idx..=sep_idx];
            let val_part = &core[sep_idx + 1..];
            let scheme_match = is_auth_scheme(val_part)
                || (is_sensitive_kv_key(key_part) && is_key_auth_scheme(val_part));
            if scheme_match && index + 1 < tokens.len() {
                let (_, _, next_trail) = split_token_wrappers(tokens[index + 1]);
                output_tokens.push(format!("{lead}{key_part}{sep}[redacted]{next_trail}"));
                index += 2;
                continue;
            }
        }

        output_tokens.push(redact_token(tok));
        index += 1;
    }

    let joined = output_tokens.join(" ");
    let trimmed = joined.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let limit = if max_chars == 0 {
        NOTIFICATION_BODY_MAX_CHARS
    } else {
        max_chars
    };
    trimmed.chars().take(limit).collect()
}

pub fn sanitize_notification_title(raw: &str) -> String {
    let sanitized = sanitize_notification_text(raw, NOTIFICATION_TITLE_MAX_CHARS);
    if sanitized.is_empty() {
        DEFAULT_NOTIFICATION_FALLBACK_TITLE.to_string()
    } else {
        sanitized
    }
}

pub fn sanitize_notification_body(raw: &str) -> String {
    sanitize_notification_text(raw, NOTIFICATION_BODY_MAX_CHARS)
}

pub fn sanitize_notification_tag_part(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control() && !is_invisible_or_bidi_format(*ch) && !ch.is_whitespace())
        .take(NOTIFICATION_TAG_MAX_CHARS)
        .collect()
}

/// Builds a sanitized notification payload ready for delivery.
pub fn prepare_notification_payload(
    kind: &str,
    id: &str,
    raw_title: &str,
    raw_body: &str,
) -> SanitizedNotificationPayload {
    let prefix = match kind {
        "approval" => "onesay-approval",
        _ => "onesay-event",
    };
    let clean_id = sanitize_notification_tag_part(id);
    let identifier = if clean_id.is_empty() {
        format!("{prefix}:default")
    } else {
        format!("{prefix}:{clean_id}")
    };
    SanitizedNotificationPayload {
        identifier,
        title: sanitize_notification_title(raw_title),
        body: sanitize_notification_body(raw_body),
    }
}

/// Atomic cross-process claim coordinating notifications across desktop instances.
pub fn claim(directory: &Path, request_id: &str) -> std::io::Result<bool> {
    fs::create_dir_all(directory)?;
    let name = format!("{:x}.claim", Sha256::digest(request_id.as_bytes()));
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(name))
    {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error),
    }
}

pub fn release_claim(directory: &Path, request_id: &str) -> std::io::Result<()> {
    let name = format!("{:x}.claim", Sha256::digest(request_id.as_bytes()));
    match fs::remove_file(directory.join(name)) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

pub fn remove_old_claims(directory: &Path) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        if entry
            .path()
            .extension()
            .is_some_and(|extension| extension == "claim")
            && entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .is_some_and(|modified| {
                    modified.elapsed().unwrap_or_default() > Duration::from_secs(86400)
                })
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(feature = "tauri-shell")]
fn is_workspace_in_background<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
    use tauri::Manager;
    match app.get_webview_window(crate::WORKSPACE_WINDOW_LABEL) {
        Some(window) => {
            !window.is_visible().unwrap_or(false) || !window.is_focused().unwrap_or(false)
        }
        None => true,
    }
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub async fn get_notification_permission(
    app: tauri::AppHandle,
) -> Result<notification_delivery::Permission, String> {
    notification_delivery::permission(&app).await
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub async fn request_notification_permission(
    app: tauri::AppHandle,
) -> Result<notification_delivery::Permission, String> {
    notification_delivery::request_permission(&app).await
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub async fn configure_approval_notifications(
    app: tauri::AppHandle,
    enabled: bool,
    title: String,
    body: String,
    always: Option<bool>,
) -> Result<(), String> {
    use tauri::Manager;
    let state = app.state::<NotificationState>();
    let sanitized_title = sanitize_notification_title(&title);
    let sanitized_body = sanitize_notification_body(&body);
    {
        let mut prefs = state
            .approval_preferences
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *prefs = ApprovalPreferences {
            enabled,
            always: always.unwrap_or(false),
            title: sanitized_title,
            body: sanitized_body,
        };
    }
    if !enabled {
        let closed = {
            let mut tracker = state
                .approvals
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tracker.take_closed(false)
        };
        for id in closed {
            notification_delivery::close(&app, &format!("onesay-approval:{id}")).await;
        }
    }
    Ok(())
}

#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub async fn configure_system_notifications(
    app: tauri::AppHandle,
    mut preferences: SystemPreferences,
    conversation_title: String,
) -> Result<(), String> {
    use tauri::Manager;
    preferences.conversation_title = sanitize_notification_title(&conversation_title);
    let state = app.state::<NotificationState>();
    {
        let mut guard = state
            .system_preferences
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = preferences.clone();
    }
    let closed = {
        let mut tracker = state
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        tracker.take_disallowed(&preferences)
    };
    for id in closed {
        notification_delivery::close(&app, &format!("onesay-event:{id}")).await;
    }
    Ok(())
}

/// Sanitizes and delivers one native desktop notification (callable strictly from the local
/// `"main"` settings window per `capabilities/default.json`).
#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub async fn deliver_desktop_notification(
    app: tauri::AppHandle,
    request: DeliverDesktopNotificationRequest,
) -> Result<DeliverDesktopNotificationOutcome, String> {
    use tauri::Manager;
    let payload =
        prepare_notification_payload(&request.kind, &request.id, &request.title, &request.body);
    let background = is_workspace_in_background(&app);
    let state = app.state::<NotificationState>();

    let allowed = if request.kind == "approval" {
        state
            .approval_preferences
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .allows(background)
    } else {
        let category = request.category.as_deref().unwrap_or("conversation");
        state
            .system_preferences
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .allows(category, background)
    };

    if !allowed {
        return Ok(DeliverDesktopNotificationOutcome {
            delivered: false,
            reason: "gated_out".to_string(),
            identifier: payload.identifier,
            sanitized_title: payload.title,
            sanitized_body: payload.body,
        });
    }

    let clean_id = sanitize_notification_tag_part(&request.id);
    let tracked_id = if clean_id.is_empty() {
        "default".to_string()
    } else {
        clean_id
    };
    let category = request
        .category
        .as_deref()
        .unwrap_or("conversation")
        .to_string();
    let lifetime = Duration::from_secs(request.lifetime_secs.unwrap_or(300).clamp(5, 3600));
    let sanitized_event = request.event_target.map(|mut ev| {
        ev.title = sanitize_notification_title(&ev.title);
        ev.body = sanitize_notification_body(&ev.body);
        ev
    });
    let target = if let Some(approval) = request.approval_target {
        Some(notification_delivery::NotificationTarget::Approval(
            approval,
        ))
    } else {
        sanitized_event
            .clone()
            .map(notification_delivery::NotificationTarget::Event)
    };

    let delivery_result = notification_delivery::send(
        &app,
        &payload.identifier,
        &payload.title,
        &payload.body,
        lifetime,
        target,
    )
    .await;

    // Record active notification in ApprovalTracker / EventTracker so subsequent
    // configure_approval_notifications(false) or configure_system_notifications(...) calls
    // can close active OS notifications cleanly.
    if request.kind == "approval" {
        if delivery_result.is_ok() {
            state
                .approvals
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .mark_notified(&tracked_id);
        }
    } else {
        let tracked_event = sanitized_event.unwrap_or(NotificationEvent {
            id: tracked_id,
            category,
            agent_id: "default".to_string(),
            title: payload.title.clone(),
            body: payload.body.clone(),
            created_at: 0.0,
            session_id: None,
            inbox_event_id: None,
        });
        state
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .record_delivery(&tracked_event, &delivery_result);
    }

    match delivery_result {
        Ok(()) => Ok(DeliverDesktopNotificationOutcome {
            delivered: true,
            reason: "delivered".to_string(),
            identifier: payload.identifier,
            sanitized_title: payload.title,
            sanitized_body: payload.body,
        }),
        Err(notification_delivery::DeliveryError::PermissionNotGranted) => {
            Ok(DeliverDesktopNotificationOutcome {
                delivered: false,
                reason: "permission_not_granted".to_string(),
                identifier: payload.identifier,
                sanitized_title: payload.title,
                sanitized_body: payload.body,
            })
        }
        Err(notification_delivery::DeliveryError::Transient(err)) => Err(err),
    }
}

/// Opens the OS notification settings pane using stock `tauri-plugin-opener` (Windows) or
/// system settings launcher without exposing generic shell IPC to any webview.
#[cfg(feature = "tauri-shell")]
#[tauri::command]
pub async fn open_notification_settings(app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use tauri_plugin_opener::OpenerExt;
        return app
            .opener()
            .open_url("ms-settings:notifications", None::<&str>)
            .map_err(|err| err.to_string());
    }
    #[cfg(target_os = "macos")]
    {
        let app_id = app.config().identifier.clone();
        return tauri::async_runtime::spawn_blocking(move || {
            let uri = format!(
                "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id={app_id}"
            );
            let status = std::process::Command::new("open")
                .arg(uri)
                .status()
                .map_err(|e| e.to_string())?;
            if status.success() {
                return Ok(());
            }
            let status = std::process::Command::new("open")
                .arg("x-apple.systempreferences:com.apple.preference.notifications")
                .status()
                .map_err(|e| e.to_string())?;
            if status.success() {
                Ok(())
            } else {
                Err("Could not open system notification settings".to_string())
            }
        })
        .await
        .map_err(|err| err.to_string())?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = app;
        return tauri::async_runtime::spawn_blocking(move || {
            for (program, argument) in [
                ("gnome-control-center", "notifications"),
                ("systemsettings", "kcm_notifications"),
                ("xfce4-notifyd-config", ""),
            ] {
                let mut command = std::process::Command::new(program);
                if !argument.is_empty() {
                    command.arg(argument);
                }
                if command.spawn().is_ok() {
                    return Ok(());
                }
            }
            Err("Could not open system notification settings".to_string())
        })
        .await
        .map_err(|err| err.to_string())?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(id: &str) -> NotificationEvent {
        NotificationEvent {
            id: id.into(),
            category: "cron".into(),
            agent_id: "default".into(),
            title: "Done".into(),
            body: "Result".into(),
            created_at: 100.0,
            session_id: None,
            inbox_event_id: Some(id.into()),
        }
    }

    #[test]
    fn redacts_secrets_urls_paths_pem_jwts_and_legacy_domains_before_delivery() {
        let sk_tok = format!("{}-{}-1234567890", "sk", "sp");
        let osp_tok = format!("{}_{}_secret9999", "osp", "live");
        let jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjMifQ", "sigValue123"
        );
        let legacy = format!("api.{}.{}", "onesay", "io");
        let pem = format!(
            "-----BEGIN RSA {}-----\nMIIEowIBAAKCAQEA\n-----END RSA {}-----",
            "PRIVATE KEY", "PRIVATE KEY"
        );
        let raw = format!(
            "Alert\u{202E}\u{0007} Bearer secretToken987654 token=mySecretVal {sk_tok} {osp_tok} {jwt} https://agent.example.com/cb?code=abc postgres://admin:pass@db.local:5432/app {legacy} C:\\Users\\alice\\secret.txt /etc/shadow {pem}"
        );

        let sanitized = sanitize_notification_text(&raw, 400);
        for forbidden in [
            "secretToken987654",
            "mySecretVal",
            sk_tok.as_str(),
            osp_tok.as_str(),
            jwt.as_str(),
            "https://agent.example.com",
            "code=abc",
            "admin:pass",
            legacy.as_str(),
            "C:\\Users\\alice",
            "/etc/shadow",
            "MIIEowIBAAKCAQEA",
            "\u{202E}",
            "\u{0007}",
        ] {
            assert!(
                !sanitized.contains(forbidden),
                "sanitized notification leaked '{forbidden}' in: {sanitized}"
            );
        }
        assert!(sanitized.contains("[redacted]"));
        assert!(sanitized.contains("[redacted-url]"));
        assert!(sanitized.contains("[redacted-path]"));
        assert!(sanitized.contains("[redacted-domain]"));
        assert!(sanitized.contains("postgres://[redacted]@db.local:5432/app"));
    }

    #[test]
    fn redacts_adversarial_auth_schemes_nested_kv_urls_paths_secrets_and_legacy_emails() {
        let sk_live = format!("{}-{}-secret123456", "sk", "live");
        let legacy_apex = format!("{}.{}", "onesay", "io");
        let raw = format!(
            "Authorization: Bearer opaqueSecretToken999 Authorization: Basic dXNlcjpwYXNz \
             Authorization=Bearer inlineOpaqueSecret888 {{\"authorization\":\"Bearer jsonSecret777\"}} \
             \"Bearer quotedSecret666\" url=https://agent.{legacy_apex}/cb?code=abc \
             file=C:\\Users\\alice\\id_rsa src=/etc/shadow err:{sk_live} contact ops@{legacy_apex}"
        );

        let sanitized = sanitize_notification_text(&raw, 600);
        for leaked in [
            "opaqueSecretToken999",
            "dXNlcjpwYXNz",
            "inlineOpaqueSecret888",
            "jsonSecret777",
            "quotedSecret666",
            "https://agent.",
            "code=abc",
            "C:\\Users\\alice",
            "/etc/shadow",
            sk_live.as_str(),
            legacy_apex.as_str(),
        ] {
            assert!(
                !sanitized.contains(leaked),
                "adversarial notification bypass leaked '{leaked}' in: {sanitized}"
            );
        }
        assert!(sanitized.contains("[redacted]"));
        assert!(sanitized.contains("[redacted-url]"));
        assert!(sanitized.contains("[redacted-path]"));
        assert!(sanitized.contains("[redacted-domain]"));
    }

    #[test]
    fn prepare_notification_payload_falls_back_and_bounds_unicode_safely() {
        let long_cjk = "\u{5ba1}\u{6279}".repeat(200);
        let payload =
            prepare_notification_payload("approval", "req \n1", "   \x00\u{200B} ", &long_cjk);
        assert_eq!(payload.identifier, "onesay-approval:req1");
        assert_eq!(payload.title, DEFAULT_NOTIFICATION_FALLBACK_TITLE);
        assert_eq!(payload.body.chars().count(), NOTIFICATION_BODY_MAX_CHARS);
    }

    #[test]
    fn event_snapshots_seed_history_and_classify_retryable_vs_permission_denied() {
        let mut tracker = EventTracker::default();
        assert!(tracker.fresh(&[sample_event("old")]).is_empty());

        let snapshot = [sample_event("old"), sample_event("denied")];
        assert_eq!(tracker.fresh(&snapshot).len(), 1);
        tracker.record_delivery(
            &snapshot[1],
            &Err(notification_delivery::DeliveryError::PermissionNotGranted),
        );
        assert!(tracker.fresh(&snapshot).is_empty());
        assert_eq!(tracker.displayed_len(), 0);

        let retry_snap = [
            sample_event("old"),
            sample_event("denied"),
            sample_event("retry"),
        ];
        assert_eq!(tracker.fresh(&retry_snap).len(), 1);
        tracker.record_delivery(
            &retry_snap[2],
            &Err(notification_delivery::DeliveryError::Transient(
                "IPC busy".into(),
            )),
        );
        assert_eq!(tracker.fresh(&retry_snap).len(), 1);
        tracker.record_delivery(&retry_snap[2], &Ok(()));
        assert!(tracker.fresh(&retry_snap).is_empty());
        assert_eq!(tracker.displayed_len(), 1);
    }

    #[test]
    fn preferences_enforce_master_switch_background_and_always_modes() {
        let mut sys = SystemPreferences {
            enabled: true,
            conversation: "background".into(),
            cron: true,
            ..Default::default()
        };
        assert!(!sys.allows("conversation", false));
        assert!(sys.allows("conversation", true));
        sys.conversation = "always".into();
        assert!(sys.allows("conversation", false));
        assert!(!sys.allows("cron", false));
        assert!(sys.allows("cron", true));
        assert!(!sys.allows("mail", true));
        sys.enabled = false;
        assert!(!sys.allows("conversation", true));

        let mut appr = ApprovalPreferences {
            enabled: true,
            always: false,
            title: "Approval".into(),
            body: "Review".into(),
        };
        assert!(appr.allows(true));
        assert!(!appr.allows(false));
        appr.always = true;
        assert!(appr.allows(false));
        appr.enabled = false;
        assert!(!appr.allows(true));
    }

    #[test]
    fn atomic_claim_deduplicates_across_callers_and_releases_cleanly() {
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "onesay-notif-claim-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ));
        assert!(claim(&dir, "req-1").unwrap());
        assert!(!claim(&dir, "req-1").unwrap());
        release_claim(&dir, "req-1").unwrap();
        assert!(claim(&dir, "req-1").unwrap());
        let _ = fs::remove_dir_all(&dir);
    }
}
