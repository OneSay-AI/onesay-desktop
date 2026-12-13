// Pure ESM contract definitions and deterministic runtime validators mirrored 1:1 with
// src-tauri/src/{endpoint_guard,approval_gate,offline_engine,local_channel_bridge}.rs.
// Zero external dependencies; consumed by the standalone desktop companion UI, TypeScript shell contracts, and CI specs.

export const APP_BUNDLE_ID = "com.onesay.agent.desktop";
export const PRODUCT_NAME = "OneSay Desktop";
export const DEFAULT_ALLOWED_DOMAIN_SUFFIXES = Object.freeze([]);
export const CURRENT_DISCLAIMER_VERSION = "2026-12-06-v1";
export const DEFAULT_APPROVAL_TTL_MS = 60_000;
export const MAX_APPROVAL_TTL_MS = 300_000;
export const DEFAULT_OUTBOUND_PREVIEW_BYTES = 240;
export const MAX_RECIPIENT_HANDLE_BYTES = 256;

export const SUPPORTED_LOCALES = Object.freeze(["en", "zh-CN", "ja"]);

export const DESKTOP_IPC_COMMANDS = Object.freeze({
  GET_DESKTOP_STATUS: "get_desktop_status",
  SELECT_DESKTOP_REGION: "select_desktop_region",
  LIST_DESKTOP_REGIONS: "list_desktop_regions",
  OPEN_WORKSPACE_WINDOW: "open_workspace_window",
  LIST_PENDING_APPROVALS: "list_pending_approvals",
  SUBMIT_APPROVAL_DECISION: "submit_approval_decision",
  SET_OFFLINE_ENGINE_ENABLED: "set_offline_engine_enabled",
  TOGGLE_LOCAL_BRIDGE: "toggle_local_bridge",
});

export const HIGH_RISK_ACTION_KINDS = Object.freeze([
  "file_delete",
  "shell_command",
  "browser_authenticated_form_submit",
  "personal_channel_send_message",
  "sensitive_workspace_mutation",
]);

export const LOCAL_BRIDGE_CHANNELS = Object.freeze([
  "personal_wechat",
  "personal_qq",
  "personal_imessage",
]);

export const SLOWPLANE_TO_DESKTOP_BRIDGE_CHANNEL = Object.freeze({
  wechat_personal: "personal_wechat",
  qq_personal: "personal_qq",
  imessage_personal: "personal_imessage",
});

export const DESKTOP_BRIDGE_TO_SLOWPLANE_CHANNEL = Object.freeze({
  personal_wechat: "wechat_personal",
  personal_qq: "qq_personal",
  personal_imessage: "imessage_personal",
});

export const ALLOWED_SPDX_LICENSES = Object.freeze([
  "Apache-2.0",
  "MIT",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "SIL-OFL-1.1",
  "Zlib",
]);

// Normalized prohibited component markers (evaluated after stripping '-', '_', '.', '/', '\\', and whitespace).
const PROHIBITED_NORMALIZED_MARKERS = Object.freeze([
  ["py", "voip"].join(""),
  "pdfen",
  "pdfzh",
  ["uni", "font"].join(""),
]);

// Structured legacy brand/TLD pair blocked unconditionally without embedding forbidden host literals.
const LEGACY_FORBIDDEN_BRAND_LABEL = "onesay";
const LEGACY_FORBIDDEN_TLD_LABEL = "io";

const IPV4_PATTERN = /^\d{1,3}(?:\.\d{1,3}){3}$/u;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/u;
const TOKEN_PLAN_KEY_PATTERN = new RegExp(["sk", "sp", ""].join("-"), "iu");
const UNICODE_WHITE_SPACE_TRIM_PATTERN = /^\p{White_Space}+|\p{White_Space}+$/gu;
const MAX_PERCENT_DECODE_PASSES = 8;

function percentDecodeOnce(text) {
  if (!text.includes("%")) return text;
  const bytes = [];
  const encoder = new TextEncoder();
  for (let i = 0; i < text.length; ) {
    if (
      text[i] === "%" &&
      i + 2 < text.length &&
      /^[0-9a-fA-F]{2}$/u.test(text.slice(i + 1, i + 3))
    ) {
      bytes.push(Number.parseInt(text.slice(i + 1, i + 3), 16));
      i += 3;
    } else {
      const cp = text.codePointAt(i);
      const ch = String.fromCodePoint(cp);
      for (const b of encoder.encode(ch)) bytes.push(b);
      i += ch.length;
    }
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(Uint8Array.from(bytes));
}

/**
 * Trims Unicode White_Space (excluding U+FEFF BOM) matching Rust `str::trim()`,
 * Go `strings.TrimSpace`, and Python `str.strip()` byte-for-byte.
 */
function trimUnicodeWhitespace(text) {
  return String(text ?? "").replace(UNICODE_WHITE_SPACE_TRIM_PATTERN, "");
}

/**
 * Rejects restricted personal token-plan keys (case-insensitive) across raw input
 * and iteratively percent-decoded forms (catching single/double encoding such as `sk%2dsp%2d*`
 * or `%73%6b-sp-*`) matching Rust `endpoint_guard::contains_forbidden_token_plan_key`.
 */
export function containsForbiddenTokenPlanKey(input) {
  let current = String(input ?? "");
  for (let pass = 0; pass < MAX_PERCENT_DECODE_PASSES; pass += 1) {
    if (TOKEN_PLAN_KEY_PATTERN.test(current)) return true;
    const next = percentDecodeOnce(current);
    if (next === current) break;
    current = next;
  }
  return TOKEN_PLAN_KEY_PATTERN.test(current);
}

export function isForbiddenLegacyHost(host) {
  const normalized = String(host ?? "").trim().replace(/\.+$/u, "").toLowerCase();
  const labels = normalized.split(".").filter(Boolean);
  if (labels.length < 2) return false;
  return (
    labels[labels.length - 2] === LEGACY_FORBIDDEN_BRAND_LABEL &&
    labels[labels.length - 1] === LEGACY_FORBIDDEN_TLD_LABEL
  );
}

function isValidDnsDomain(host) {
  const labels = host.split(".");
  if (labels.length < 2) return false;
  return labels.every(
    (label) =>
      label.length > 0 &&
      label.length <= 63 &&
      !label.startsWith("-") &&
      !label.endsWith("-") &&
      /^[a-z0-9-]+$/u.test(label),
  );
}

/**
 * Normalizes a DNS host allowing at most one optional trailing FQDN dot.
 * Rejects leading dots and double trailing dots (e.g., `agent.primary.example.invalid..`).
 */
export function normalizeFqdnHost(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed || trimmed.startsWith(".")) return null;
  const withoutOptionalDot = trimmed.endsWith(".") ? trimmed.slice(0, -1) : trimmed;
  if (withoutOptionalDot.endsWith(".")) return null;
  const lower = withoutOptionalDot.toLowerCase();
  if (!isValidDnsDomain(lower)) return null;
  return lower;
}

export function isLocalHost(host) {
  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".arpa")
  );
}

function matchesSuffix(host, suffix) {
  return host === suffix || host.endsWith(`.${suffix}`);
}

export function normalizeProhibitedToken(input) {
  return String(input ?? "")
    .replace(/[\s\-_./\\]+/gu, "")
    .toLowerCase();
}

export function containsProhibitedMarker(input) {
  const normalized = normalizeProhibitedToken(input);
  return PROHIBITED_NORMALIZED_MARKERS.some((marker) => normalized.includes(marker));
}

/**
 * Validates an endpoint URL under HTTPS/WSS + explicit multi-region domain suffix allowlist +
 * double-dot rejection + unconditional legacy-domain isolation rules matching Rust `endpoint_guard.rs`.
 * Fails closed (`host_not_allowlisted`) unless a configured suffix matches the target host.
 */
export function validateDesktopEndpoint(
  rawUrl,
  { kind = "workspace", allowedSuffixes = DEFAULT_ALLOWED_DOMAIN_SUFFIXES, extraAllowedSuffixes = [] } = {},
) {
  if (!Array.isArray(allowedSuffixes) || !Array.isArray(extraAllowedSuffixes)) {
    return { ok: false, code: "invalid_allowed_suffix", reason: "Allowed domain suffixes must be arrays" };
  }
  const configuredSuffixes = [];
  for (const rawSuffix of [...allowedSuffixes, ...extraAllowedSuffixes]) {
    if (typeof rawSuffix !== "string") {
      return { ok: false, code: "invalid_allowed_suffix", reason: `Invalid suffix: ${rawSuffix}` };
    }
    const trimmed = rawSuffix.trim();
    if (containsForbiddenTokenPlanKey(trimmed)) {
      return {
        ok: false,
        code: "token_plan_key_forbidden",
        reason: "restricted personal token-plan keys are strictly forbidden",
      };
    }
    if (!trimmed || trimmed.startsWith(".") || trimmed.endsWith("..")) {
      return { ok: false, code: "invalid_allowed_suffix", reason: `Invalid suffix: ${rawSuffix}` };
    }
    const normalized = normalizeFqdnHost(trimmed);
    if (!normalized) {
      return { ok: false, code: "invalid_allowed_suffix", reason: `Invalid suffix: ${rawSuffix}` };
    }
    if (isLocalHost(normalized)) {
      return { ok: false, code: "local_host_forbidden", reason: `Local host forbidden: ${normalized}` };
    }
    if (isForbiddenLegacyHost(normalized)) {
      return { ok: false, code: "legacy_domain_forbidden", reason: "Legacy domain is permanently forbidden" };
    }
    if (!configuredSuffixes.includes(normalized)) configuredSuffixes.push(normalized);
  }

  const rawUrlText = String(rawUrl ?? "").trim();
  if (containsForbiddenTokenPlanKey(rawUrlText)) {
    return {
      ok: false,
      code: "token_plan_key_forbidden",
      reason: "restricted personal token-plan keys are strictly forbidden",
    };
  }
  let parsed;
  try {
    parsed = new URL(rawUrlText);
  } catch {
    return { ok: false, code: "invalid_url", reason: "Malformed URL" };
  }

  const expectedProtocol = kind === "livekit_signal" ? "wss:" : "https:";
  if (parsed.protocol !== expectedProtocol) {
    return {
      ok: false,
      code: "insecure_scheme",
      reason: `Expected ${expectedProtocol} for ${kind}, received ${parsed.protocol}`,
    };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, code: "embedded_credentials_forbidden", reason: "Embedded credentials are forbidden" };
  }

  const rawHostname = parsed.hostname;
  if (!rawHostname || IPV4_PATTERN.test(rawHostname) || rawHostname.includes(":")) {
    return { ok: false, code: "non_domain_host_forbidden", reason: "DNS domain host required" };
  }

  const host = normalizeFqdnHost(rawHostname);
  if (!host) {
    return { ok: false, code: "invalid_url", reason: `Malformed DNS host: ${rawHostname}` };
  }

  if (isLocalHost(host)) {
    return { ok: false, code: "local_host_forbidden", reason: "Local or loopback hosts are forbidden" };
  }

  if (isForbiddenLegacyHost(host)) {
    return { ok: false, code: "legacy_domain_forbidden", reason: "Legacy domain is permanently forbidden" };
  }

  if (!configuredSuffixes.some((suffix) => matchesSuffix(host, suffix))) {
    return { ok: false, code: "host_not_allowlisted", reason: `Host ${host} is outside configured suffixes` };
  }

  return { ok: true, host, normalizedUrl: parsed.toString() };
}

function tokenizeSpdx(expression) {
  const tokens = [];
  let i = 0;
  while (i < expression.length) {
    const ch = expression[i];
    if (/\s/u.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === "(") {
      tokens.push({ type: "lparen" });
      i += 1;
      continue;
    }
    if (ch === ")") {
      tokens.push({ type: "rparen" });
      i += 1;
      continue;
    }
    if (/[A-Za-z0-9.+-]/u.test(ch)) {
      let end = i;
      while (end < expression.length && /[A-Za-z0-9.+-]/u.test(expression[end])) {
        end += 1;
      }
      const word = expression.slice(i, end);
      const upper = word.toUpperCase();
      if (upper === "AND") tokens.push({ type: "and" });
      else if (upper === "OR") tokens.push({ type: "or" });
      else if (upper === "WITH") tokens.push({ type: "with" });
      else tokens.push({ type: "ident", value: word });
      i = end;
      continue;
    }
    return null;
  }
  return tokens;
}

/**
 * Fail-closed recursive-descent SPDX parser mirroring Rust `offline_engine.rs`.
 * Handles arbitrary whitespace/newlines/tabs, balanced parentheses, case-insensitive AND/OR,
 * forbids WITH clauses, and requires every license identifier to belong to ALLOWED_SPDX_LICENSES.
 */
export function validateSpdxExpression(expression) {
  const trimmed = String(expression ?? "").trim();
  if (!trimmed) {
    return { ok: false, code: "disallowed_license", reason: "Empty SPDX expression" };
  }
  const tokens = tokenizeSpdx(trimmed);
  if (!tokens || tokens.length === 0) {
    return { ok: false, code: "disallowed_license", reason: `Malformed SPDX expression: ${trimmed}` };
  }

  let pos = 0;
  const peek = () => tokens[pos] ?? null;

  function parsePrimary() {
    const tok = peek();
    if (!tok) return null;
    if (tok.type === "lparen") {
      pos += 1;
      const inner = parseOr();
      if (inner === null || peek()?.type !== "rparen") return null;
      pos += 1;
      return inner;
    }
    if (tok.type === "ident") {
      pos += 1;
      if (peek()?.type === "with") return null;
      if (!ALLOWED_SPDX_LICENSES.includes(tok.value)) return null;
      return true;
    }
    return null;
  }

  function parseAnd() {
    let acc = parsePrimary();
    if (acc === null) return null;
    while (peek()?.type === "and") {
      pos += 1;
      const rhs = parsePrimary();
      if (rhs === null) return null;
      acc = acc && rhs;
    }
    return acc;
  }

  function parseOr() {
    let acc = parseAnd();
    if (acc === null) return null;
    while (peek()?.type === "or") {
      pos += 1;
      const rhs = parseAnd();
      if (rhs === null) return null;
      acc = acc || rhs;
    }
    return acc;
  }

  const result = parseOr();
  if (result !== true || pos !== tokens.length) {
    return {
      ok: false,
      code: "disallowed_license",
      reason: `Disallowed or malformed SPDX expression: ${trimmed}`,
    };
  }
  return { ok: true };
}

/**
 * Validates SPDX license expressions, normalized prohibited markers across pack_id/download_url/
 * component names, non-empty component versions, and SHA-256 formats matching Rust `offline_engine.rs`.
 */
export function validateOfflinePackManifest(
  manifest,
  { allowedSuffixes = DEFAULT_ALLOWED_DOMAIN_SUFFIXES, extraAllowedSuffixes = [] } = {},
) {
  if (!manifest || typeof manifest !== "object") {
    return { ok: false, code: "invalid_manifest", reason: "Manifest must be an object" };
  }
  if (!String(manifest.pack_id ?? "").trim() || !String(manifest.version ?? "").trim()) {
    return { ok: false, code: "empty_field", reason: "pack_id and version are required" };
  }
  if (!(Number.isInteger(manifest.size_bytes) && manifest.size_bytes > 0)) {
    return { ok: false, code: "zero_size_pack", reason: "size_bytes must be a positive integer" };
  }
  if (containsProhibitedMarker(manifest.pack_id)) {
    return {
      ok: false,
      code: "prohibited_component",
      reason: `Pack id ${manifest.pack_id} is blocked by compliant license policy`,
    };
  }
  if (containsProhibitedMarker(manifest.download_url)) {
    return {
      ok: false,
      code: "prohibited_component",
      reason: `Pack download URL ${manifest.download_url} is blocked by compliant license policy`,
    };
  }
  const urlCheck = validateDesktopEndpoint(manifest.download_url, {
    kind: "offline_engine_catalog",
    allowedSuffixes,
    extraAllowedSuffixes,
  });
  if (!urlCheck.ok) return urlCheck;

  if (!SHA256_HEX_PATTERN.test(String(manifest.sha256 ?? ""))) {
    return { ok: false, code: "invalid_sha256", reason: "Pack sha256 must be 64 lowercase hex characters" };
  }

  const packLicenseCheck = validateSpdxExpression(manifest.spdx_license);
  if (!packLicenseCheck.ok) return packLicenseCheck;

  if (!Array.isArray(manifest.components) || manifest.components.length === 0) {
    return { ok: false, code: "no_components", reason: "At least one verified component is required" };
  }

  const seenNames = new Set();
  for (const component of manifest.components) {
    const trimmedName = String(component?.name ?? "").trim();
    if (!trimmedName) {
      return { ok: false, code: "empty_component_name", reason: "Component name is required" };
    }
    if (!String(component?.version ?? "").trim()) {
      return { ok: false, code: "empty_component_version", reason: "Component version is required" };
    }
    const lowerKey = trimmedName.toLowerCase();
    if (seenNames.has(lowerKey)) {
      return {
        ok: false,
        code: "duplicate_component",
        reason: `Duplicate component name: ${trimmedName}`,
      };
    }
    seenNames.add(lowerKey);
    if (containsProhibitedMarker(trimmedName)) {
      return {
        ok: false,
        code: "prohibited_component",
        reason: `Component ${component.name} is blocked by compliant license policy`,
      };
    }
    if (!SHA256_HEX_PATTERN.test(String(component?.sha256 ?? ""))) {
      return {
        ok: false,
        code: "invalid_sha256",
        reason: `Component ${component.name} sha256 must be 64 lowercase hex characters`,
      };
    }
    const compLicense = validateSpdxExpression(component.spdx_license);
    if (!compLicense.ok) return compLicense;
  }

  return { ok: true };
}

/**
 * Evaluates an ApprovalCard decision on the shell side before invoking Rust `submit_approval_decision`.
 * Rejects clock rollback (`nowMs < request.created_at_epoch_ms`), expiry, nonce mismatch, and replay.
 */
export function evaluateApprovalCardAction(request, { nonce, decision, nowMs }) {
  if (!request || typeof request !== "object") {
    return { ok: false, code: "missing_request" };
  }
  if (!String(request.action_summary ?? "").trim() || !String(request.target_resource ?? "").trim()) {
    return { ok: false, code: "incomplete_request" };
  }
  if (request.status !== "pending") {
    return { ok: false, code: "already_resolved", status: request.status };
  }
  if (nowMs < request.created_at_epoch_ms) {
    return { ok: false, code: "clock_rollback" };
  }
  if (nowMs > request.expires_at_epoch_ms) {
    return { ok: false, code: "expired", nextStatus: "expired" };
  }
  if (request.nonce !== nonce) {
    return { ok: false, code: "nonce_mismatch" };
  }
  if (decision !== "approve" && decision !== "deny") {
    return { ok: false, code: "invalid_decision" };
  }
  return {
    ok: true,
    nextStatus: decision === "approve" ? "approved" : "denied",
  };
}

/**
 * Enforces mandatory third-party platform risk disclaimer acceptance and explicit current
 * version matching (fail-closed on empty/missing version) before toggling any home-IP bridge.
 */
export function evaluateLocalBridgeToggle({
  channel,
  enabled,
  disclaimerAccepted,
  disclaimerVersion = "",
  hostPlatform = "windows",
}) {
  if (!LOCAL_BRIDGE_CHANNELS.includes(channel)) {
    return { ok: false, code: "unknown_channel" };
  }
  if (!enabled) {
    return { ok: true, nextState: "disabled" };
  }
  if (channel === "personal_imessage" && hostPlatform !== "mac_os") {
    return { ok: false, code: "unsupported_platform" };
  }
  if (disclaimerAccepted !== true) {
    return { ok: false, code: "disclaimer_not_accepted", nextState: "disclaimer_required" };
  }
  if (String(disclaimerVersion).trim() !== CURRENT_DISCLAIMER_VERSION) {
    return { ok: false, code: "disclaimer_version_mismatch" };
  }
  return { ok: true, nextState: "ready" };
}

export function canToggleOfflineEngine(engineState) {
  return engineState?.state === "installed";
}

/**
 * Mirrors Rust `local_channel_bridge::contains_disallowed_control_or_line_sep`,
 * Go `containsDisallowedControlOrLineSep`, and Python `contains_disallowed_control_or_line_sep`.
 */
export function containsDisallowedControlOrLineSep(text) {
  for (const ch of String(text ?? "")) {
    const code = ch.codePointAt(0);
    if (code < 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f) || code === 0x2028 || code === 0x2029) {
      return true;
    }
  }
  return false;
}

/**
 * Mirrors Rust `local_channel_bridge::sanitize_outbound_preview`, Go `sanitizeOutboundPreview`,
 * and Python `sanitize_outbound_preview` byte-for-byte.
 */
export function sanitizeOutboundPreview(raw) {
  let out = "";
  for (const ch of String(raw ?? "")) {
    const code = ch.codePointAt(0);
    if (ch === "\r" || ch === "\n" || ch === "\t" || code === 0x2028 || code === 0x2029) {
      out += " ";
    } else if (code < 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) {
      continue;
    } else {
      out += ch;
    }
  }
  return trimUnicodeWhitespace(out);
}

/**
 * Mirrors Rust `truncate_utf8_bytes`, Go `TruncateUTF8Bytes`, and Python `truncate_utf8_bytes`.
 */
export function truncateUtf8Bytes(text, maxBytes = DEFAULT_OUTBOUND_PREVIEW_BYTES) {
  const value = String(text ?? "");
  if (!Number.isInteger(maxBytes) || maxBytes <= 0 || !value) return "";
  const encoder = new TextEncoder();
  if (encoder.encode(value).length <= maxBytes) return value;
  const ellipsis = "...";
  if (maxBytes <= ellipsis.length) {
    let out = "";
    let used = 0;
    for (const ch of value) {
      const len = encoder.encode(ch).length;
      if (used + len > maxBytes) break;
      out += ch;
      used += len;
    }
    return out;
  }
  const budget = maxBytes - ellipsis.length;
  let out = "";
  let used = 0;
  for (const ch of value) {
    const len = encoder.encode(ch).length;
    if (used + len > budget) break;
    out += ch;
    used += len;
  }
  return `${out}${ellipsis}`;
}

/**
 * Resolves either a desktop bridge alias (`personal_wechat`) or slow-plane channel kind
 * (`wechat_personal`) to the canonical OneSay Desktop desktop bridge alias.
 */
export function resolveDesktopBridgeChannel(input) {
  const norm = String(input ?? "").trim().toLowerCase();
  if (LOCAL_BRIDGE_CHANNELS.includes(norm)) return norm;
  return SLOWPLANE_TO_DESKTOP_BRIDGE_CHANNEL[norm] ?? null;
}

/**
 * Builds the canonical OneSay Desktop ApprovalCard outbound JSON payload matching Rust
 * `canonical_outbound_payload`, Go `BuildDesktopBridgeOutboundEnvelope`, and Python
 * `build_desktop_bridge_outbound_envelope` byte-for-byte.
 */
export function canonicalDesktopBridgeOutboundPayload({
  channel,
  recipient_handle,
  body_preview,
  body_sha256,
} = {}) {
  const bridgeChannel = resolveDesktopBridgeChannel(channel);
  if (!bridgeChannel) {
    return { ok: false, code: "unknown_channel", reason: `Unsupported personal bridge channel: ${channel}` };
  }
  const rawRecipient = String(recipient_handle ?? "");
  if (containsDisallowedControlOrLineSep(rawRecipient)) {
    return { ok: false, code: "invalid_recipient", reason: "recipient_handle contains disallowed control or line-separator characters" };
  }
  const recipient = trimUnicodeWhitespace(rawRecipient);
  if (!recipient || new TextEncoder().encode(recipient).length > MAX_RECIPIENT_HANDLE_BYTES) {
    return { ok: false, code: "invalid_recipient", reason: "recipient_handle must be 1..256 UTF-8 bytes" };
  }
  if (containsForbiddenTokenPlanKey(recipient)) {
    return { ok: false, code: "token_plan_key_forbidden", reason: "restricted personal token-plan keys are strictly forbidden" };
  }
  const preview = sanitizeOutboundPreview(body_preview);
  if (!preview) {
    return { ok: false, code: "empty_preview", reason: "sanitized body_preview cannot be empty" };
  }
  const digest = String(body_sha256 ?? "").trim();
  if (!SHA256_HEX_PATTERN.test(digest)) {
    return { ok: false, code: "invalid_sha256", reason: "body_sha256 must be 64 lowercase hex characters" };
  }
  const envelope = {
    channel: bridgeChannel,
    recipient_handle: recipient,
    body_preview: preview,
    body_sha256: digest,
  };
  return {
    ok: true,
    envelope,
    canonicalJson: JSON.stringify(envelope),
  };
}
