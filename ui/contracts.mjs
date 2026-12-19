// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
// Pure ESM contract definitions and deterministic runtime validators mirrored 1:1 with
// src-tauri/src/{endpoint_guard,approval_gate,offline_engine,local_channel_bridge}.rs.
// Zero external dependencies; consumed by the standalone desktop companion UI, TypeScript shell contracts, and CI specs.

import { isCloudMetadataHostName, isReservedHostName } from "./ssrf-reserved-hosts.generated.mjs";

export const APP_BUNDLE_ID = "com.onesay.agent.desktop";
export const PRODUCT_NAME = "OneSay Desktop";
export const DEFAULT_ALLOWED_DOMAIN_SUFFIXES = Object.freeze([]);
export const CURRENT_DISCLAIMER_VERSION = "2026-12-06-v1";
export const DEFAULT_APPROVAL_TTL_MS = 60_000;
export const MAX_APPROVAL_TTL_MS = 300_000;
export const DEFAULT_OUTBOUND_PREVIEW_BYTES = 240;
export const MAX_RECIPIENT_HANDLE_BYTES = 256;

export const SUPPORTED_LOCALES = Object.freeze(["en", "zh-CN", "ja"]);

export const CLOSE_WINDOW_ACTIONS = Object.freeze(["ask", "minimize_to_tray", "quit"]);
export const DEFAULT_CLOSE_WINDOW_ACTION = "ask";

/**
 * Normalizes a persisted or IPC close-window action string to its canonical wire value
 * (`ask` | `minimize_to_tray` | `quit`), accepting kebab-case aliases and failing closed (`null`)
 * on unknown values. Mirrors Rust `desktop_prefs::CloseWindowAction`.
 */
export function normalizeCloseWindowAction(raw) {
  const norm = String(raw ?? "").trim().toLowerCase();
  if (norm === "ask") return "ask";
  if (norm === "minimize_to_tray" || norm === "minimize-to-tray") return "minimize_to_tray";
  if (norm === "quit" || norm === "stop-service" || norm === "stop_service") return "quit";
  return null;
}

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
  GET_CLOSE_WINDOW_ACTION: "get_close_window_action",
  SET_CLOSE_WINDOW_ACTION: "set_close_window_action",
  ACK_CLOSE_WINDOW_REQUEST: "ack_close_window_request",
  MINIMIZE_WORKSPACE_TO_TRAY: "minimize_workspace_to_tray",
  CANCEL_CLOSE_WINDOW_REQUEST: "cancel_close_window_request",
  QUIT_DESKTOP_APP: "quit_desktop_app",
  VALIDATE_UPDATER_MANIFEST: "validate_updater_manifest",
  GET_DESKTOP_UPDATE_STATUS: "get_desktop_update_status",
  CHECK_DESKTOP_UPDATE: "check_desktop_update",
  INSTALL_DESKTOP_UPDATE: "install_desktop_update",
  RESTART_DESKTOP_TO_APPLY_UPDATE: "restart_desktop_to_apply_update",
  GET_THIRD_PARTY_NOTICES: "get_third_party_notices",
  // The local Computer Use switch (Rust `computer_use_server::{get_computer_use_policy_status, set_computer_use_enabled}`).
  GET_COMPUTER_USE_POLICY_STATUS: "get_computer_use_policy_status",
  SET_COMPUTER_USE_ENABLED: "set_computer_use_enabled",
  // RFC 8628 desktop device pairing & OS keyring credential management (Rust `device_pairing::shell`).
  GET_DEVICE_PAIRING_STATUS: "get_device_pairing_status",
  START_DEVICE_PAIRING: "start_device_pairing",
  CANCEL_DEVICE_PAIRING: "cancel_device_pairing",
  OPEN_DEVICE_PAIRING_VERIFICATION: "open_device_pairing_verification",
  UNPAIR_DESKTOP_DEVICE: "unpair_desktop_device",
  CLEAR_DESKTOP_DEVICE_CREDENTIALS: "clear_desktop_device_credentials",
});

/**
 * The third-party license notices bundled with the installer (DR-222), in display order, mirroring Rust
 * `third_party_notices::THIRD_PARTY_NOTICE_FILES`; each id's label is `settings.licenses.<id>`.
 */
export const THIRD_PARTY_NOTICE_IDS = Object.freeze(["upstream", "rust", "npm"]);

/**
 * Events the Rust shell emits to the local settings window when the stock Tauri updater
 * (`tauri-plugin-updater`) changes state, mirroring `app_updater.rs`.
 */
export const UPDATER_EVENT_NAMES = Object.freeze({
  STATE: "desktop://updater-state",
  AVAILABLE: "desktop://updater-available",
});

/**
 * Updater states reported by `get_desktop_update_status`, mirroring Rust `app_updater::DesktopUpdateState`.
 */
export const DESKTOP_UPDATE_STATES = Object.freeze([
  "disabled",
  "idle",
  "checking",
  "up_to_date",
  "available",
  "downloading",
  "installing",
  "restart_required",
  "failed",
]);

export const TRAY_MENU_ACTIONS = Object.freeze([
  "tray.toggle_main_window",
  "tray.quick_new_chat",
  "tray.open_settings",
  "tray.check_status",
  "tray.quit",
]);

/**
 * Computer Use events the host emits to the local `main` window (Rust `computer_use_host::approval::CARD_OPENED_EVENT` /
 * `CARD_CLOSED_EVENT`): reload pending approvals so a new card is shown or a stopped/expired card clears immediately.
 */
export const COMPUTER_USE_EVENT_NAMES = Object.freeze({
  CARD_OPENED: "desktop://computer-use-card-opened",
  CARD_CLOSED: "desktop://computer-use-card-closed",
});

/**
 * Events emitted strictly to the local `main` window when desktop device pairing or the
 * device channel state changes (Rust `device_pairing::DEVICE_PAIRING_STATE_EVENT`).
 */
export const DEVICE_PAIRING_EVENT_NAMES = Object.freeze({
  STATE: "desktop://device-pairing-state",
});

export const DEVICE_PAIRING_PHASES = Object.freeze([
  "unpaired",
  "pairing",
  "paired",
  "denied",
  "expired",
  "revoked",
  "unsupported",
  "error",
]);

export const DEVICE_CHANNEL_STATES = Object.freeze([
  "stopped",
  "connecting",
  "connected",
  "replaced",
  "revoked",
]);

export const TRAY_EVENT_NAMES = Object.freeze({
  OPEN_SETTINGS: "desktop://tray-open-settings",
  CHECK_STATUS: "desktop://tray-check-status",
  CLOSE_REQUESTED: "desktop://close-requested",
  CLOSE_DISMISSED: "desktop://close-dismissed",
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
  // Computer Use (Rust `HighRiskActionKind::ComputerUse*`): their grants stay in Rust; the card only decides.
  "computer_use_observe",
  "computer_use_input",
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
const PROHIBITED_NORMALIZED_MARKERS = /*#__PURE__*/ Object.freeze([
  ["py", "voip"].join(""),
  ["pdf", "en"].join(""),
  ["pdf", "zh"].join(""),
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
 * and iteratively percent-decoded forms matching Rust `endpoint_guard::contains_forbidden_token_plan_key`.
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
  return isReservedHostName(host) || isCloudMetadataHostName(host);
}

function matchesSuffix(host, suffix) {
  return host === suffix || host.endsWith(`.${suffix}`);
}

// Characters never allowed in an updater release origin or in a URL matched against one:
// ASCII controls, space, backslash, percent-encoding, query and fragment delimiters.
// eslint-disable-next-line no-control-regex
const RELEASE_ORIGIN_FORBIDDEN_CHARS = /[\x00-\x20\x7f\\%?#]/u;

function splitHttpsAuthorityAndPath(trimmed) {
  if (!trimmed.startsWith("https://")) return null;
  const rest = trimmed.slice("https://".length);
  const slash = rest.indexOf("/");
  const authority = slash === -1 ? rest : rest.slice(0, slash);
  const path = slash === -1 ? "" : rest.slice(slash);
  return { authority, path };
}

/**
 * Parses one `updater_release_origins` catalog entry: an `https://` DNS origin with an optional
 * path scope such as a release channel's download root (for example
 * `https://releases.example.com/desktop`). Mirrors Rust `endpoint_guard::UpdaterReleaseOrigin::parse`
 * 1:1: no userinfo, port, query, fragment, percent-encoding, backslash, traversal, IP literal,
 * local host, legacy domain, or restricted token-plan key; every path segment is a safe
 * `[A-Za-z0-9][A-Za-z0-9._-]{0,127}` segment; one trailing slash is dropped.
 */
export function parseUpdaterReleaseOrigin(raw) {
  const invalid = (reason) => ({ ok: false, code: "invalid_updater_release_origin", reason });
  if (typeof raw !== "string") return invalid(`Updater release origin must be a string (got ${typeof raw})`);
  const trimmed = raw.trim();
  if (!trimmed) return invalid("Updater release origin must not be empty");
  if (containsForbiddenTokenPlanKey(trimmed)) {
    return {
      ok: false,
      code: "token_plan_key_forbidden",
      reason: "Restricted personal token-plan keys are strictly forbidden",
    };
  }
  if (RELEASE_ORIGIN_FORBIDDEN_CHARS.test(trimmed) || trimmed.includes("..")) {
    return invalid(
      `Updater release origin must not contain whitespace, control characters, backslashes, percent-encoding, query, fragment, or traversal: ${trimmed}`,
    );
  }
  const split = splitHttpsAuthorityAndPath(trimmed);
  if (!split) return invalid(`Updater release origin must start with https:// (${trimmed})`);
  if (!split.authority || split.authority.includes("@") || split.authority.includes(":")) {
    return invalid(`Updater release origin must not carry userinfo or a port: ${trimmed}`);
  }
  const host = normalizeFqdnHost(split.authority);
  if (!host) return invalid(`Updater release origin host must be a DNS domain: ${trimmed}`);
  if (isLocalHost(host)) {
    return { ok: false, code: "local_host_forbidden", reason: `Local host forbidden: ${host}` };
  }
  if (isForbiddenLegacyHost(host)) {
    return { ok: false, code: "legacy_domain_forbidden", reason: "Legacy domain is permanently forbidden" };
  }
  let pathPrefix = split.path.endsWith("/") ? split.path.slice(0, -1) : split.path;
  if (pathPrefix && !pathPrefix.slice(1).split("/").every((seg) => SAFE_RELEASE_SEGMENT_PATTERN.test(seg))) {
    return invalid(`Updater release origin path segments must be safe release segments: ${trimmed}`);
  }
  if (pathPrefix === "/") pathPrefix = "";
  return { ok: true, origin: { host, pathPrefix, value: `https://${host}${pathPrefix}` } };
}

/**
 * Parses a list of `updater_release_origins` entries, failing closed on the first invalid entry.
 */
export function parseUpdaterReleaseOrigins(rawList) {
  if (!Array.isArray(rawList)) {
    return {
      ok: false,
      code: "invalid_updater_release_origin",
      reason: "updater_release_origins must be an array of strings",
    };
  }
  const origins = [];
  for (const raw of rawList) {
    const parsed = parseUpdaterReleaseOrigin(raw);
    if (!parsed.ok) return parsed;
    if (!origins.some((o) => o.value === parsed.origin.value)) origins.push(parsed.origin);
  }
  return { ok: true, origins };
}

/**
 * Returns whether `rawUrl` is a flat `https://` URL strictly inside the parsed release origin:
 * same host, path below the origin's path scope at a `/` boundary, at least one further path
 * segment, every remaining segment a safe release segment, and no userinfo, port, query,
 * fragment, percent-encoding, backslash, or traversal. Mirrors Rust
 * `endpoint_guard::UpdaterReleaseOrigin::contains_url`.
 */
export function isWithinUpdaterReleaseOrigin(rawUrl, origin) {
  if (!origin || typeof origin.host !== "string" || typeof origin.pathPrefix !== "string") return false;
  const trimmed = String(rawUrl ?? "").trim();
  if (RELEASE_ORIGIN_FORBIDDEN_CHARS.test(trimmed) || trimmed.includes("..")) return false;
  const split = splitHttpsAuthorityAndPath(trimmed);
  if (!split || !split.authority || split.authority.includes("@") || split.authority.includes(":")) return false;
  if (normalizeFqdnHost(split.authority) !== origin.host) return false;
  const scope = `${origin.pathPrefix}/`;
  if (!split.path.startsWith(scope)) return false;
  const remainder = split.path.slice(scope.length);
  if (!remainder) return false;
  return remainder.split("/").every((seg) => SAFE_RELEASE_SEGMENT_PATTERN.test(seg));
}

/**
 * Validates the catalog's `default_region` / `auto_region_order` pair, mirroring Rust
 * `commands::resolve_catalog_default_region`. `default_region` is `"auto"` or a region key.
 * `auto_region_order` (optional) lists region keys, each present exactly once. With `"auto"` and
 * more than one region, `auto_region_order` is required so the startup region never depends on
 * key order.
 */
export function validateCatalogRegionDefaults(catalog) {
  const regions = catalog?.regions;
  if (!regions || typeof regions !== "object" || Array.isArray(regions)) {
    return { ok: false, code: "invalid_regions", reason: "regions must be a non-empty object" };
  }
  const regionIds = Object.keys(regions);
  if (regionIds.length === 0) {
    return { ok: false, code: "invalid_regions", reason: "regions must define at least one regional profile" };
  }
  const defaultRegion = typeof catalog.default_region === "string" ? catalog.default_region.trim() : "";
  if (!defaultRegion || (defaultRegion !== "auto" && !Object.hasOwn(regions, defaultRegion))) {
    return {
      ok: false,
      code: "unknown_default_region",
      reason: `default_region '${String(catalog.default_region ?? "")}' must be "auto" or an existing region key`,
    };
  }
  const rawOrder = catalog.auto_region_order;
  if (rawOrder !== undefined && !Array.isArray(rawOrder)) {
    return { ok: false, code: "invalid_auto_region_order", reason: "auto_region_order must be an array when present" };
  }
  const order = [];
  for (const entry of rawOrder ?? []) {
    const id = typeof entry === "string" ? entry.trim() : "";
    if (!id || !Object.hasOwn(regions, id)) {
      return {
        ok: false,
        code: "invalid_auto_region_order",
        reason: `auto_region_order entry '${String(entry)}' must name an existing region key`,
      };
    }
    if (order.includes(id)) {
      return { ok: false, code: "invalid_auto_region_order", reason: `auto_region_order lists '${id}' twice` };
    }
    order.push(id);
  }
  if (defaultRegion === "auto" && regionIds.length > 1 && order.length === 0) {
    return {
      ok: false,
      code: "auto_region_order_required",
      reason: 'default_region "auto" with more than one region requires a non-empty auto_region_order',
    };
  }
  return { ok: true, defaultRegion, autoRegionOrder: order, regionIds };
}

/**
 * Resolves the startup region: the user's persisted choice when it still names a catalog region,
 * otherwise the explicit `default_region`, otherwise (for `"auto"`) the first `auto_region_order`
 * entry or the only region. Mirrors Rust `DesktopRuntimeState` boot selection.
 */
export function resolveCatalogStartupRegion(catalog, persistedRegionId = null) {
  const verdict = validateCatalogRegionDefaults(catalog);
  if (!verdict.ok) return verdict;
  const persisted = typeof persistedRegionId === "string" ? persistedRegionId.trim() : "";
  if (persisted && verdict.regionIds.includes(persisted)) {
    return { ok: true, regionId: persisted, source: "persisted_choice" };
  }
  if (verdict.defaultRegion !== "auto") {
    return { ok: true, regionId: verdict.defaultRegion, source: "default_region" };
  }
  if (verdict.autoRegionOrder.length > 0) {
    return { ok: true, regionId: verdict.autoRegionOrder[0], source: "auto_region_order" };
  }
  return { ok: true, regionId: verdict.regionIds[0], source: "single_region" };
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
 * Rust `endpoint_guard.rs`. Fails closed unless a configured suffix matches the target host, an
 * `updater_manifest` URL lies inside a configured catalog `updater_release_origins` entry, or
 * explicit `allowDevLoopback: true` matches loopback `localhost` / loopback IPv4 on non-updater kinds.
 */
export function validateDesktopEndpoint(
  rawUrl,
  {
    kind = "workspace",
    allowedSuffixes = DEFAULT_ALLOWED_DOMAIN_SUFFIXES,
    extraAllowedSuffixes = [],
    allowDevLoopback = false,
    updaterReleaseOrigins = [],
  } = {},
) {
  if (!Array.isArray(allowedSuffixes) || !Array.isArray(extraAllowedSuffixes)) {
    return { ok: false, code: "invalid_allowed_suffix", reason: "Allowed domain suffixes must be arrays" };
  }
  const releaseOrigins = parseUpdaterReleaseOrigins(updaterReleaseOrigins);
  if (!releaseOrigins.ok) return releaseOrigins;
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
        reason: "Restricted personal token-plan keys are strictly forbidden",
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
      reason: "Restricted personal token-plan keys are strictly forbidden",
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
    const releaseOrigin =
      kind === "updater_manifest"
        ? releaseOrigins.origins.find((origin) => isWithinUpdaterReleaseOrigin(rawUrlText, origin))
        : undefined;
    if (releaseOrigin) {
      return { ok: true, host, normalizedUrl: parsed.toString(), releaseOrigin: releaseOrigin.value };
    }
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
 * Evaluates an ApprovalCard decision on the shell side before invoking Rust `submit_approval_decision`: a complete pending
 * request, its own nonce and a known decision. Expiry is not judged here (approval-gate-monotonic, DR-230): the Rust gate
 * measures it on its monotonic clock and refuses an expired request; the card's epoch fields are display only.
 */
export function evaluateApprovalCardAction(request, { nonce, decision }) {
  if (!request || typeof request !== "object") {
    return { ok: false, code: "missing_request" };
  }
  if (!String(request.action_summary ?? "").trim() || !String(request.target_resource ?? "").trim()) {
    return { ok: false, code: "incomplete_request" };
  }
  if (request.status !== "pending") {
    return { ok: false, code: "already_resolved", status: request.status };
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
 * The code point ranges refused in single-line text relayed by a channel (C0, DEL and C1 including NEL, and the line and
 * paragraph separators), equal to the platform's generated single-line text guard and to Rust
 * `local_channel_bridge::DISALLOWED_TEXT_CODE_POINT_RANGES`. The desktop app is built on its own, so it keeps this copy; a
 * parity spec in the platform repository holds both tables equal to the generated ranges.
 */
export const DISALLOWED_TEXT_CODE_POINT_RANGES = Object.freeze([
  Object.freeze([0x0000, 0x001f]),
  Object.freeze([0x007f, 0x009f]),
  Object.freeze([0x2028, 0x2029]),
]);

/** Reports whether `text` holds a code point of DISALLOWED_TEXT_CODE_POINT_RANGES. */
export function containsDisallowedControlOrLineSep(text) {
  for (const ch of String(text ?? "")) {
    const code = ch.codePointAt(0);
    if (DISALLOWED_TEXT_CODE_POINT_RANGES.some(([lo, hi]) => code >= lo && code <= hi)) {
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
    return { ok: false, code: "token_plan_key_forbidden", reason: "Restricted personal token-plan keys are strictly forbidden" };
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

const STRICT_BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{4})$/u;

// Unicode Bidi overrides/isolates/directional marks + invisible spoofers + non-whitespace C0/C1 controls
// matching Rust `approval_gate::is_bidi_or_invisible_spoof` & `notifications.rs`.
// eslint-disable-next-line no-control-regex
const APPROVAL_BIDI_AND_INVISIBLE_RE = /[\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/gu;
// eslint-disable-next-line no-control-regex
const APPROVAL_DISALLOWED_CONTROL_MULTILINE_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/gu;
// eslint-disable-next-line no-control-regex
const APPROVAL_DISALLOWED_CONTROL_SINGLE_LINE_RE = /[\u0000-\u001F\u007F-\u009F]/gu;

/**
 * Defense-in-depth UI sanitizer stripping Unicode Bidi overrides/isolates/marks and non-whitespace
 * control characters before rendering untrusted approval card text inside `<bdi>` elements.
 */
export function sanitizeApprovalCardText(raw, options = {}) {
  const singleLine = options?.singleLine === true;
  let text = String(raw ?? "").replace(/\r\n?/gu, "\n").replace(/[\u0085\u2028\u2029]/gu, "\n");
  text = text.replace(APPROVAL_BIDI_AND_INVISIBLE_RE, "");
  if (singleLine) {
    text = text.replace(/[\n\t]/gu, " ").replace(APPROVAL_DISALLOWED_CONTROL_SINGLE_LINE_RE, "");
    return text.trim();
  }
  return text.replace(APPROVAL_DISALLOWED_CONTROL_MULTILINE_RE, "");
}

/**
 * Strict RFC 4648 Base64 decoder built on standard Web/Node platform APIs
 * (`Uint8Array.fromBase64` when present, falling back to `atob`/`btoa` canonical round-trip).
 * Rejects whitespace, invalid padding, non-standard alphabets, and non-zero trailing padding bits.
 */
export function decodeBase64StrictBytes(input) {
  if (typeof input !== "string" || !STRICT_BASE64_PATTERN.test(input)) {
    return null;
  }
  if (typeof Uint8Array.fromBase64 === "function") {
    try {
      return Uint8Array.fromBase64(input, {
        alphabet: "base64",
        lastChunkHandling: "strict",
      });
    } catch {
      return null;
    }
  }
  if (typeof globalThis.atob === "function" && typeof globalThis.btoa === "function") {
    try {
      const binary = globalThis.atob(input);
      if (globalThis.btoa(binary) !== input) {
        return null;
      }
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes;
    } catch {
      return null;
    }
  }
  if (typeof globalThis.Buffer === "function") {
    const buf = globalThis.Buffer.from(input, "base64");
    if (buf.toString("base64") !== input) {
      return null;
    }
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  return null;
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
  const trustedComment = lines[2].slice("trusted comment:".length).trim();
  return { ok: true, signature: compact, trustedComment, signedVersion: signedVersionOfTrustedComment(trustedComment) };
}

/**
 * The `version:` field of a minisign trusted comment (tab-separated `key:value` pairs, the format
 * Tauri CLI >= 2.12.0 writes), read the way the stock updater reads it; `null` when absent.
 * Mirrors Rust `ParsedMinisignSignature::signed_version`.
 */
export function signedVersionOfTrustedComment(trustedComment) {
  for (const field of String(trustedComment ?? "").split("\t")) {
    if (field.startsWith("version:")) return field.slice("version:".length);
  }
  return null;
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

/**
 * Validates a 4-platform Tauri v2 `latest.json` updater manifest against SemVer 2.0,
 * ISO-8601 UTC `pub_date`, HTTPS + allowlist URL rules (domain suffixes or catalog
 * `updater_release_origins`), and minisign signature structure.
 */
export function validateUpdaterManifest(
  manifest,
  {
    allowedSuffixes = DEFAULT_ALLOWED_DOMAIN_SUFFIXES,
    extraAllowedSuffixes = [],
    updaterReleaseOrigins = [],
  } = {},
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
  const validatedPlatforms = {};
  for (const platform of REQUIRED_UPDATER_PLATFORMS) {
    const entry = manifest.platforms[platform];
    if (!entry || typeof entry !== "object") {
      return { ok: false, code: "missing_required_platform", reason: `Missing required platform: ${platform}` };
    }
    const sigCheck = validateMinisignSignatureStructure(entry.signature);
    if (!sigCheck.ok) return sigCheck;
    // As the stock updater with `requireSignedVersion`: the signature must be signed for exactly
    // the announced version (a missing signed version is refused too).
    if (sigCheck.signedVersion === null || sigCheck.signedVersion.replace(/^v+/u, "") !== manifest.version) {
      return {
        ok: false,
        code: "signed_version_mismatch",
        reason:
          `Platform '${platform}' signature is signed for version ${JSON.stringify(sigCheck.signedVersion)} ` +
          `but the manifest announces '${manifest.version}'; sign with Tauri CLI >= 2.12.0 (it records the app version)`,
      };
    }

    const rawUrl = String(entry.url ?? "").trim();
    const urlCheck = validateDesktopEndpoint(rawUrl, {
      kind: "updater_manifest",
      allowedSuffixes,
      extraAllowedSuffixes,
      allowDevLoopback: false,
      updaterReleaseOrigins,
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
  {
    allowedSuffixes = DEFAULT_ALLOWED_DOMAIN_SUFFIXES,
    extraAllowedSuffixes = [],
    updaterReleaseOrigins = [],
  } = {},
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
  return validateUpdaterManifest(candidate, { allowedSuffixes, extraAllowedSuffixes, updaterReleaseOrigins });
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
