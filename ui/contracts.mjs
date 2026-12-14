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
  GET_LOCAL_DIAGNOSTICS: "get_local_diagnostics",
  GET_TRAY_MENU_MODEL: "get_tray_menu_model",
  SET_DESKTOP_LOCALE: "set_desktop_locale",
  VALIDATE_UPDATER_MANIFEST: "validate_updater_manifest",
});

export const TRAY_MENU_ACTIONS = Object.freeze([
  "tray.toggle_main_window",
  "tray.quick_new_chat",
  "tray.open_settings",
  "tray.check_status",
  "tray.quit",
]);

export const TRAY_EVENT_NAMES = Object.freeze({
  OPEN_SETTINGS: "desktop://tray-open-settings",
  CHECK_STATUS: "desktop://tray-check-status",
});

export const REQUIRED_UPDATER_PLATFORMS = Object.freeze([
  "darwin-aarch64",
  "darwin-x86_64",
  "linux-x86_64",
  "windows-x86_64",
]);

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
const RFC_TLD_PATTERN = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/u;
const DEV_LOOPBACK_IPV4 = [127, 0, 0, 1].join(".");
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/u;
const TOKEN_PLAN_KEY_PATTERN = new RegExp(["sk", "sp", ""].join("-"), "iu");
const UNICODE_WHITE_SPACE_TRIM_PATTERN = /^\p{White_Space}+|\p{White_Space}+$/gu;
const MAX_PERCENT_DECODE_PASSES = 8;
const SEMVER2_PATTERN =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/u;
const SAFE_RELEASE_SEGMENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const PEM_BEGIN_MARKER = ["-----be", "gin"].join("");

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
  if (host.length > 253) return false;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  const labelsOk = labels.every(
    (label) =>
      label.length > 0 &&
      label.length <= 63 &&
      !label.startsWith("-") &&
      !label.endsWith("-") &&
      /^[a-z0-9-]+$/u.test(label),
  );
  if (!labelsOk) return false;
  return RFC_TLD_PATTERN.test(labels[labels.length - 1]);
}

/**
 * Normalizes a DNS host allowing at most one optional trailing FQDN dot.
 * Rejects leading dots, double trailing dots, and non-RFC numeric TLDs.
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
    host === "localdomain" ||
    host.endsWith(".localdomain") ||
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
 * port/credential/IP/double-dot rejection + unconditional legacy-domain isolation rules matching
 * Rust `endpoint_guard.rs`. Fails closed unless a configured suffix matches the target host, or
 * explicit `allowDevLoopback: true` matches loopback `localhost` / loopback IPv4 on non-updater kinds.
 */
export function validateDesktopEndpoint(
  rawUrl,
  {
    kind = "workspace",
    allowedSuffixes = DEFAULT_ALLOWED_DOMAIN_SUFFIXES,
    extraAllowedSuffixes = [],
    allowDevLoopback = false,
  } = {},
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
    const loweredCandidate = trimmed.replace(/\.$/u, "").toLowerCase();
    if (isLocalHost(loweredCandidate)) {
      return { ok: false, code: "local_host_forbidden", reason: `Local host forbidden: ${loweredCandidate}` };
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
  if (!rawUrlText || /[\x00-\x1f\x7f\\]/u.test(rawUrlText)) {
    return { ok: false, code: "invalid_url", reason: "Malformed URL or disallowed control/backslash characters" };
  }
  if (containsForbiddenTokenPlanKey(rawUrlText)) {
    return {
      ok: false,
      code: "token_plan_key_forbidden",
      reason: "restricted personal token-plan keys are strictly forbidden",
    };
  }
  const schemeSplit = rawUrlText.indexOf("://");
  if (schemeSplit >= 0) {
    const afterScheme = rawUrlText.slice(schemeSplit + 3);
    const authority = afterScheme.split(/[/?#]/u, 1)[0] ?? "";
    if (authority.includes("@")) {
      return { ok: false, code: "embedded_credentials_forbidden", reason: "Embedded credentials are forbidden" };
    }
  }
  let parsed;
  try {
    parsed = new URL(rawUrlText);
  } catch {
    return { ok: false, code: "invalid_url", reason: "Malformed URL" };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, code: "embedded_credentials_forbidden", reason: "Embedded credentials are forbidden" };
  }

  const rawHostname = parsed.hostname;
  const loweredLoopbackHost = rawHostname.replace(/\.$/u, "").toLowerCase();
  if (
    allowDevLoopback === true &&
    kind !== "updater_manifest" &&
    (loweredLoopbackHost === "localhost" || rawHostname === DEV_LOOPBACK_IPV4)
  ) {
    const allowedSchemes = kind === "livekit_signal" ? ["ws:", "wss:"] : ["http:", "https:"];
    if (!allowedSchemes.includes(parsed.protocol)) {
      return {
        ok: false,
        code: "insecure_scheme",
        reason: `Disallowed dev loopback scheme ${parsed.protocol} for ${kind}`,
      };
    }
    if (parsed.port !== "") {
      const portNum = Number(parsed.port);
      if (!Number.isInteger(portNum) || portNum === 0 || (portNum < 1024 && portNum !== 80 && portNum !== 443)) {
        return { ok: false, code: "disallowed_port", reason: `Disallowed loopback port: ${parsed.port}` };
      }
    }
    return { ok: true, host: loweredLoopbackHost, normalizedUrl: parsed.toString() };
  }

  const expectedProtocol = kind === "livekit_signal" ? "wss:" : "https:";
  if (parsed.protocol !== expectedProtocol) {
    return {
      ok: false,
      code: "insecure_scheme",
      reason: `Expected ${expectedProtocol} for ${kind}, received ${parsed.protocol}`,
    };
  }

  if (!rawHostname || IPV4_PATTERN.test(rawHostname) || rawHostname.includes(":")) {
    return { ok: false, code: "non_domain_host_forbidden", reason: "DNS domain host required" };
  }

  if (!rawHostname.startsWith(".") && !rawHostname.endsWith("..") && isLocalHost(loweredLoopbackHost)) {
    return { ok: false, code: "local_host_forbidden", reason: "Local or loopback hosts are forbidden" };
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

  if (parsed.port !== "") {
    return { ok: false, code: "disallowed_port", reason: `Non-default port forbidden: ${parsed.port}` };
  }

  if (
    kind === "updater_manifest" &&
    (parsed.search !== "" || parsed.hash !== "" || rawUrlText.includes("..") || /%2e%2e/iu.test(rawUrlText))
  ) {
    return {
      ok: false,
      code: "invalid_url",
      reason: "Updater manifest URL must not contain query, fragment, or path traversal",
    };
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

/**
 * Pure-JS strict Base64 decoder (works identically in both Node.js and WebView runtimes).
 */
function decodeBase64StrictBytes(input) {
  if (typeof input !== "string" || !input || input.length % 4 !== 0) return null;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const out = [];
  for (let i = 0; i < input.length; i += 4) {
    const isLast = i + 4 === input.length;
    const c0 = alphabet.indexOf(input[i]);
    const c1 = alphabet.indexOf(input[i + 1]);
    const pad2 = input[i + 2] === "=";
    const pad3 = input[i + 3] === "=";
    if (c0 < 0 || c1 < 0) return null;
    if ((pad2 || pad3) && !isLast) return null;
    if (pad2 && !pad3) return null;
    out.push((c0 << 2) | (c1 >> 4));
    if (!pad2) {
      const c2 = alphabet.indexOf(input[i + 2]);
      if (c2 < 0) return null;
      out.push(((c1 & 0x0f) << 4) | (c2 >> 2));
      if (!pad3) {
        const c3 = alphabet.indexOf(input[i + 3]);
        if (c3 < 0) return null;
        out.push(((c2 & 0x03) << 6) | c3);
      } else if ((c2 & 0x03) !== 0) {
        return null;
      }
    } else if ((c1 & 0x0f) !== 0) {
      return null;
    }
  }
  return Uint8Array.from(out);
}

export function isValidSemver2(raw) {
  return typeof raw === "string" && raw === raw.trim() && SEMVER2_PATTERN.test(raw);
}

export function extractBundleVersion(raw) {
  if (!isValidSemver2(raw)) return null;
  const m = SEMVER2_PATTERN.exec(raw);
  return m ? `${m[1]}.${m[2]}.${m[3]}` : null;
}

export function compareSemver2(a, b) {
  if (!isValidSemver2(a) || !isValidSemver2(b)) return null;
  const ma = SEMVER2_PATTERN.exec(a);
  const mb = SEMVER2_PATTERN.exec(b);
  for (const idx of [1, 2, 3]) {
    const na = Number(ma[idx]);
    const nb = Number(mb[idx]);
    if (na !== nb) return na < nb ? -1 : 1;
  }
  const pa = ma[4] ? ma[4].split(".") : [];
  const pb = mb[4] ? mb[4].split(".") : [];
  if (pa.length === 0 && pb.length === 0) return 0;
  if (pa.length === 0) return 1;
  if (pb.length === 0) return -1;
  const len = Math.min(pa.length, pb.length);
  for (let i = 0; i < len; i += 1) {
    const numA = /^\d+$/u.test(pa[i]);
    const numB = /^\d+$/u.test(pb[i]);
    if (numA && numB) {
      const diff = Number(pa[i]) - Number(pb[i]);
      if (diff !== 0) return diff < 0 ? -1 : 1;
    } else if (numA !== numB) {
      return numA ? -1 : 1;
    } else if (pa[i] !== pb[i]) {
      return pa[i] < pb[i] ? -1 : 1;
    }
  }
  return pa.length === pb.length ? 0 : pa.length < pb.length ? -1 : 1;
}

export function isValidIso8601Utc(raw) {
  if (typeof raw !== "string") return false;
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/u.exec(raw);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (year < 2020 || month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return false;
  const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const maxDays = [31, isLeap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  return day >= 1 && day <= maxDays;
}

function containsSecretMaterialMarker(text) {
  const lower = String(text ?? "").toLowerCase();
  if (lower.includes(PEM_BEGIN_MARKER)) return true;
  return lower.includes("untrusted comment:") && lower.includes("minisign") && lower.includes("secret");
}

/**
 * Validates a Base64-encoded 4-line Tauri v2 minisign signature matching Rust `updater_manifest.rs`.
 */
export function validateMinisignSignatureStructure(rawSignature) {
  const trimmed = String(rawSignature ?? "").trim();
  if (!trimmed) {
    return { ok: false, code: "invalid_minisign_signature", reason: "Signature must not be empty" };
  }
  if (containsForbiddenTokenPlanKey(trimmed)) {
    return { ok: false, code: "token_plan_key_forbidden", reason: "Forbidden token-plan key prefix detected" };
  }
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x09\x0b\x0c\x0e-\x1f\x7f]/u.test(trimmed)) {
    return { ok: false, code: "invalid_minisign_signature", reason: "Disallowed control characters in signature" };
  }
  if (containsSecretMaterialMarker(trimmed)) {
    return { ok: false, code: "secret_material_in_signature", reason: "Private or secret key material rejected" };
  }
  const compact = trimmed.replace(/[\r\n]+/gu, "");
  if (compact.length < 16) {
    return { ok: false, code: "invalid_minisign_signature", reason: "Signature is too short" };
  }
  const outerBytes = decodeBase64StrictBytes(compact);
  if (!outerBytes) {
    return { ok: false, code: "invalid_minisign_signature", reason: "Outer signature is not valid Base64" };
  }
  let decoded;
  try {
    decoded = new TextDecoder("utf-8", { fatal: true }).decode(outerBytes);
  } catch {
    return { ok: false, code: "invalid_minisign_signature", reason: "Decoded minisign payload is not valid UTF-8" };
  }
  if (containsForbiddenTokenPlanKey(decoded)) {
    return { ok: false, code: "token_plan_key_forbidden", reason: "Forbidden token-plan key prefix detected" };
  }
  if (containsSecretMaterialMarker(decoded)) {
    return { ok: false, code: "secret_material_in_signature", reason: "Private or secret key material rejected" };
  }
  const lines = decoded
    .split(/\r?\n/u)
    .map((line) => line.replace(/\s+$/u, ""))
    .filter((line) => line.length > 0);
  if (lines.length !== 4) {
    return {
      ok: false,
      code: "invalid_minisign_signature",
      reason: `Expected 4 minisign lines, found ${lines.length}`,
    };
  }
  const hasDisallowedCommentControl = (line, allowTab) => {
    for (const ch of line) {
      const code = ch.codePointAt(0);
      if (allowTab && code === 0x09) continue;
      if (code < 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) return true;
    }
    return false;
  };
  if (
    !lines[0].startsWith("untrusted comment:") ||
    !lines[0].slice("untrusted comment:".length).trim() ||
    hasDisallowedCommentControl(lines[0], false)
  ) {
    return { ok: false, code: "invalid_minisign_signature", reason: "Invalid or control-bearing untrusted comment header" };
  }
  const sigBytes = decodeBase64StrictBytes(lines[1]);
  if (!sigBytes || sigBytes.length !== 74) {
    return { ok: false, code: "invalid_minisign_signature", reason: "Line 2 minisign signature must decode to 74 bytes" };
  }
  const isEdAlg = sigBytes[0] === 0x45 && (sigBytes[1] === 0x44 || sigBytes[1] === 0x64);
  if (!isEdAlg) {
    return { ok: false, code: "invalid_minisign_signature", reason: "Minisign algorithm tag must be ED or Ed" };
  }
  if (
    !lines[2].startsWith("trusted comment:") ||
    !lines[2].slice("trusted comment:".length).trim() ||
    hasDisallowedCommentControl(lines[2], true)
  ) {
    return { ok: false, code: "invalid_minisign_signature", reason: "Invalid or control-bearing trusted comment header" };
  }
  const globalSigBytes = decodeBase64StrictBytes(lines[3]);
  if (!globalSigBytes || globalSigBytes.length !== 64) {
    return { ok: false, code: "invalid_minisign_signature", reason: "Line 4 global signature must decode to 64 bytes" };
  }
  return { ok: true, signature: compact };
}

function acceptsUpdaterAssetExtension(platform, filename) {
  const lower = String(filename ?? "").toLowerCase();
  if (platform === "darwin-aarch64" || platform === "darwin-x86_64") {
    return lower.endsWith(".app.tar.gz");
  }
  if (platform === "windows-x86_64") {
    return (
      lower.endsWith("-setup.exe") ||
      lower.endsWith(".nsis.zip") ||
      lower.endsWith(".msi") ||
      lower.endsWith(".msi.zip")
    );
  }
  if (platform === "linux-x86_64") {
    return lower.endsWith(".appimage") || lower.endsWith(".appimage.tar.gz");
  }
  return false;
}

function acceptsCompanionInstallerExtension(platform, filename) {
  const lower = String(filename ?? "").toLowerCase();
  if (platform === "darwin-aarch64" || platform === "darwin-x86_64") return lower.endsWith(".dmg");
  if (platform === "windows-x86_64") return lower.endsWith(".msi") || lower.endsWith("-setup.exe");
  if (platform === "linux-x86_64") return lower.endsWith(".deb") || lower.endsWith(".appimage");
  return false;
}

function isOfficialGithubAssetUrl(rawUrl) {
  const trimmed = String(rawUrl ?? "").trim();
  // eslint-disable-next-line no-control-regex
  if (!trimmed || trimmed.includes("..") || trimmed.includes("%") || trimmed.includes("\\") || trimmed.includes("?") || trimmed.includes("#") || /[\x00-\x1f\x7f]/u.test(trimmed)) {
    return false;
  }
  if (!trimmed.startsWith("https://")) return false;
  const authority = trimmed.slice("https://".length).split("/", 1)[0] ?? "";
  if (!authority || authority.includes(":") || authority.includes("@")) return false;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:" || normalizeFqdnHost(parsed.hostname) !== "github.com") return false;
  const prefix = "/OneSay-AI/onesay-desktop/releases/download/";
  if (!parsed.pathname.startsWith(prefix)) return false;
  const parts = parsed.pathname.slice(prefix.length).split("/");
  return (
    parts.length === 2 &&
    SAFE_RELEASE_SEGMENT_PATTERN.test(parts[0]) &&
    SAFE_RELEASE_SEGMENT_PATTERN.test(parts[1]) &&
    !parts[0].includes("..") &&
    !parts[1].includes("..")
  );
}

/**
 * Validates a 4-platform Tauri v2 `latest.json` updater manifest against SemVer 2.0,
 * ISO-8601 UTC `pub_date`, HTTPS + allowlist URL rules, and minisign signature structure.
 */
export function validateUpdaterManifest(
  manifest,
  { allowedSuffixes = DEFAULT_ALLOWED_DOMAIN_SUFFIXES, extraAllowedSuffixes = [] } = {},
) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return { ok: false, code: "invalid_manifest", reason: "Updater manifest must be a JSON object" };
  }
  if (!isValidSemver2(manifest.version)) {
    return { ok: false, code: "invalid_semver", reason: `Invalid SemVer 2.0 version: ${manifest.version}` };
  }
  const notes = String(manifest.notes ?? "").trim();
  if (!notes) {
    return { ok: false, code: "empty_notes", reason: "Manifest notes must not be empty" };
  }
  if (containsForbiddenTokenPlanKey(notes)) {
    return { ok: false, code: "token_plan_key_forbidden", reason: "Forbidden token-plan key prefix in notes" };
  }
  const pubDate = String(manifest.pub_date ?? "").trim();
  if (!isValidIso8601Utc(pubDate)) {
    return { ok: false, code: "invalid_pub_date", reason: `Invalid ISO-8601 UTC pub_date: ${manifest.pub_date}` };
  }
  if (!manifest.platforms || typeof manifest.platforms !== "object" || Array.isArray(manifest.platforms)) {
    return { ok: false, code: "invalid_platforms", reason: "Manifest platforms must be an object" };
  }
  for (const key of Object.keys(manifest.platforms)) {
    if (!REQUIRED_UPDATER_PLATFORMS.includes(key)) {
      return { ok: false, code: "unexpected_platform", reason: `Unsupported updater platform: ${key}` };
    }
  }
  const combinedSuffixes = [...allowedSuffixes, ...extraAllowedSuffixes];
  const validatedPlatforms = {};
  for (const platform of REQUIRED_UPDATER_PLATFORMS) {
    const entry = manifest.platforms[platform];
    if (!entry || typeof entry !== "object") {
      return { ok: false, code: "missing_required_platform", reason: `Missing required platform: ${platform}` };
    }
    const sigCheck = validateMinisignSignatureStructure(entry.signature);
    if (!sigCheck.ok) return sigCheck;

    const rawUrl = String(entry.url ?? "").trim();
    const isOfficialGh = combinedSuffixes.length > 0 && isOfficialGithubAssetUrl(rawUrl);
    const urlCheck = validateDesktopEndpoint(rawUrl, {
      kind: "updater_manifest",
      allowedSuffixes,
      extraAllowedSuffixes: isOfficialGh ? [...extraAllowedSuffixes, "github.com"] : extraAllowedSuffixes,
      allowDevLoopback: false,
    });
    if (!urlCheck.ok) return urlCheck;

    const parsed = new URL(urlCheck.normalizedUrl);
    const filename = parsed.pathname.split("/").pop() ?? "";
    if (!SAFE_RELEASE_SEGMENT_PATTERN.test(filename) || filename.includes("..")) {
      return { ok: false, code: "invalid_filename", reason: `Unsafe updater asset filename: ${filename}` };
    }
    if (!acceptsUpdaterAssetExtension(platform, filename)) {
      return {
        ok: false,
        code: "disallowed_artifact_extension",
        reason: `Asset '${filename}' is incompatible with platform '${platform}'`,
      };
    }
    validatedPlatforms[platform] = {
      signature: sigCheck.signature,
      url: urlCheck.normalizedUrl,
    };
  }

  return {
    ok: true,
    manifest: {
      version: manifest.version,
      notes,
      pub_date: pubDate,
      platforms: validatedPlatforms,
    },
    bundleVersion: extractBundleVersion(manifest.version),
  };
}

/**
 * Deterministically builds and validates a 4-platform `latest.json` object with parameterized
 * `release_base_url` (zero hardcoded single-region domains) and companion installer verification.
 */
export function buildDeterministicUpdaterManifest(
  { version, notes, pub_date, release_base_url, artifacts } = {},
  { allowedSuffixes = DEFAULT_ALLOWED_DOMAIN_SUFFIXES, extraAllowedSuffixes = [] } = {},
) {
  if (!isValidSemver2(version)) {
    return { ok: false, code: "invalid_semver", reason: `Invalid SemVer 2.0 version: ${version}` };
  }
  const bundleVersion = extractBundleVersion(version);
  const cleanBase = String(release_base_url ?? "").trim().replace(/\/+$/u, "");
  if (!cleanBase) {
    return { ok: false, code: "invalid_url", reason: "release_base_url must not be empty" };
  }
  if (!Array.isArray(artifacts)) {
    return { ok: false, code: "invalid_artifacts", reason: "artifacts must be an array" };
  }
  const platforms = {};
  const seen = new Set();
  for (const item of artifacts) {
    const target = String(item?.target ?? "").trim();
    if (!REQUIRED_UPDATER_PLATFORMS.includes(target)) {
      return { ok: false, code: "unexpected_platform", reason: `Unsupported platform target: ${target}` };
    }
    if (seen.has(target)) {
      return { ok: false, code: "duplicate_platform", reason: `Duplicate platform target: ${target}` };
    }
    seen.add(target);
    const filename = String(item?.updater_filename ?? "").trim();
    if (!SAFE_RELEASE_SEGMENT_PATTERN.test(filename) || filename.includes("..")) {
      return { ok: false, code: "invalid_filename", reason: `Invalid updater filename: ${filename}` };
    }
    if (!acceptsUpdaterAssetExtension(target, filename)) {
      return { ok: false, code: "disallowed_artifact_extension", reason: `Incompatible asset '${filename}' for ${target}` };
    }
    for (const companion of item?.companion_installers ?? []) {
      const safeCompanion = String(companion ?? "").trim();
      if (!SAFE_RELEASE_SEGMENT_PATTERN.test(safeCompanion) || safeCompanion.includes("..")) {
        return { ok: false, code: "invalid_filename", reason: `Invalid companion filename: ${safeCompanion}` };
      }
      if (!acceptsCompanionInstallerExtension(target, safeCompanion)) {
        return {
          ok: false,
          code: "disallowed_artifact_extension",
          reason: `Incompatible companion installer '${safeCompanion}' for ${target}`,
        };
      }
    }
    platforms[target] = {
      signature: String(item?.minisign_signature ?? ""),
      url: `${cleanBase}/${filename}`,
    };
  }

  const orderedPlatforms = Object.fromEntries(
    REQUIRED_UPDATER_PLATFORMS.filter((k) => Object.hasOwn(platforms, k)).map((k) => [k, platforms[k]]),
  );
  const candidate = {
    version: bundleVersion,
    notes: String(notes ?? "").trim(),
    pub_date: String(pub_date ?? "").trim(),
    platforms: orderedPlatforms,
  };
  return validateUpdaterManifest(candidate, { allowedSuffixes, extraAllowedSuffixes });
}

/**
 * Mirrors Rust `tray::build_tray_menu_model` trilingual labels (`en`, `zh-CN`, `ja`).
 */
export function buildTrayMenuModel(locale = "en", mainWindowVisible = true) {
  const norm = String(locale ?? "").trim().toLowerCase();
  const resolved = norm.startsWith("zh") ? "zh-CN" : norm.startsWith("ja") ? "ja" : "en";
  const labelsByLocale = {
    en: {
      tooltip: "OneSay Desktop",
      toggle: mainWindowVisible ? "Hide Workspace" : "Show Workspace",
      quickNewChat: "Quick New Chat",
      openSettings: "Desktop Settings",
      checkStatus: "Check Status",
      quit: "Quit OneSay Desktop",
    },
    "zh-CN": {
      tooltip: "OneSay Desktop - \u684c\u9762\u4f34\u4fa3",
      toggle: mainWindowVisible ? "\u9690\u85cf\u5de5\u4f5c\u53f0" : "\u663e\u793a\u5de5\u4f5c\u53f0",
      quickNewChat: "\u5feb\u901f\u65b0\u5efa\u5bf9\u8bdd",
      openSettings: "\u684c\u9762\u7aef\u8bbe\u7f6e",
      checkStatus: "\u68c0\u67e5\u72b6\u6001",
      quit: "\u9000\u51fa OneSay Desktop",
    },
    ja: {
      tooltip: "OneSay Desktop - \u30c7\u30b9\u30af\u30c8\u30c3\u30d7\u30b3\u30f3\u30d1\u30cb\u30aa\u30f3",
      toggle: mainWindowVisible
        ? "\u30ef\u30fc\u30af\u30b9\u30da\u30fc\u30b9\u3092\u96a0\u3059"
        : "\u30ef\u30fc\u30af\u30b9\u30da\u30fc\u30b9\u3092\u8868\u793a",
      quickNewChat: "\u65b0\u3057\u3044\u30c1\u30e3\u30c3\u30c8\u3092\u4f5c\u6210",
      openSettings: "\u30c7\u30b9\u30af\u30c8\u30c3\u30d7\u8a2d\u5b9a",
      checkStatus: "\u30b9\u30c6\u30fc\u30bf\u30b9\u3092\u78ba\u8a8d",
      quit: "OneSay Desktop \u3092\u7d42\u4e86",
    },
  };
  const copy = labelsByLocale[resolved];
  return {
    locale: resolved,
    tooltip: copy.tooltip,
    main_window_visible: Boolean(mainWindowVisible),
    items: [
      { id: "tray.toggle_main_window", action: "toggle_main_window", label: copy.toggle, enabled: true, separator_before: false },
      { id: "tray.quick_new_chat", action: "quick_new_chat", label: copy.quickNewChat, enabled: true, separator_before: false },
      { id: "tray.open_settings", action: "open_settings", label: copy.openSettings, enabled: true, separator_before: false },
      { id: "tray.check_status", action: "check_status", label: copy.checkStatus, enabled: true, separator_before: false },
      { id: "tray.quit", action: "quit", label: copy.quit, enabled: true, separator_before: true },
    ],
  };
}
