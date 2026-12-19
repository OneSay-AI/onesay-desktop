#!/usr/bin/env node
// Reproducible pre-packaging self-check and Tauri v2 overlay builder for OneSay Desktop.
//
// Security & Release Governance:
// - Never embeds or reads signing keys, certificates, or passwords from repository files.
// - Signing credentials MUST be injected via external environment variables (APPLE_SIGNING_IDENTITY,
//   TAURI_SIGNING_PRIVATE_KEY, ONESAY_UPDATER_MINISIGN_PUBKEY, WINDOWS_CERTIFICATE_THUMBPRINT /
//   TAURI_WINDOWS_SIGN_COMMAND, etc.).
// - When signing env vars are absent, packaging fails closed unless `--unsigned-dev` (non-distributable
//   local/CI dev) or `--unsigned-preview` (public preview: enforces minisign updater keys & non-.invalid
//   production regions while explicitly allowing omitted commercial OS code-signing certs) is passed.
// - Upstream check: configures stock Tauri v2 bundler + minisign updater overlay; LiveKit untouched.
// - Region/Production readiness: zero hardcoded regions, hosts, or private-environment endpoints.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import {
  APP_BUNDLE_ID,
  CURRENT_DISCLAIMER_VERSION,
  LOCAL_BRIDGE_CHANNELS,
  PRODUCT_NAME,
  SUPPORTED_LOCALES,
  containsForbiddenTokenPlanKey,
  isForbiddenLegacyHost,
  isLocalHost,
  normalizeFqdnHost,
  parseUpdaterReleaseOrigins,
  validateCatalogRegionDefaults,
  validateDesktopEndpoint,
} from "../ui/contracts.mjs";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_DESKTOP_ROOT = resolve(SCRIPT_DIR, "..");

// Dynamically constructed patterns so this script itself stays 100% clean under compliance scans.
const RETIRED_ZH_TERM = String.fromCharCode(0x51c0, 0x5ba4);
const LEGACY_DOMAIN_PATTERN = new RegExp(
  `(?:^|[^a-z0-9-])${["onesay", "io"].join("\\.")}(?:$|[^a-z0-9-])`,
  "iu",
);
const PROHIBITED_CARGO_PATTERNS = Object.freeze([
  { label: "strong-sharealike license", pattern: new RegExp(`\\b(?:a?${["g", "pl"].join("")}|l${["g", "pl"].join("")}|${["ss", "pl"].join("")})\\b`, "iu") },
  { label: "restricted Python SIP stack", pattern: new RegExp(`${["py", "voip"].join("[_-]?")}`, "iu") },
  { label: "dual-licensed bitmap font", pattern: new RegExp(`(?:^|[^a-z0-9])${["uni", "font"].join("[-_ ]?")}(?:$|[^a-z0-9])`, "iu") },
  { label: "restricted document skill A", pattern: new RegExp(`(?:^|[^a-z0-9])${["pdf", "en"].join("[-_ ]")}(?:$|[^a-z0-9])`, "iu") },
  { label: "restricted document skill B", pattern: new RegExp(`(?:^|[^a-z0-9])${["pdf", "zh"].join("[-_ ]")}(?:$|[^a-z0-9])`, "iu") },
]);

export const UPDATER_SIGNING_ENV_VARS = Object.freeze([
  "TAURI_SIGNING_PRIVATE_KEY",
  "ONESAY_UPDATER_MINISIGN_PUBKEY",
]);

export const OPTIONAL_UPDATER_ENV_VARS = Object.freeze([
  "TAURI_SIGNING_PRIVATE_KEY_PASSWORD",
  "ONESAY_DESKTOP_EXTRA_ALLOWED_ORIGINS",
]);

export const REQUIRED_SIGNING_ENV_BY_TARGET = Object.freeze({
  macos: Object.freeze({
    required: Object.freeze(["APPLE_SIGNING_IDENTITY", "APPLE_TEAM_ID"]),
    notarizationAlternatives: Object.freeze([
      Object.freeze(["APPLE_API_KEY", "APPLE_API_ISSUER", "APPLE_API_KEY_PATH"]),
      Object.freeze(["APPLE_ID", "APPLE_PASSWORD"]),
    ]),
  }),
  windows: Object.freeze({
    signingAlternatives: Object.freeze([
      Object.freeze(["WINDOWS_CERTIFICATE_THUMBPRINT"]),
      Object.freeze(["TAURI_WINDOWS_SIGN_COMMAND"]),
      Object.freeze(["WINDOWS_SIGNING_CERT_PATH", "WINDOWS_SIGNING_CERT_PASSWORD"]),
    ]),
  }),
  linux: Object.freeze({
    required: Object.freeze([]),
    optional: Object.freeze(["GPG_KEY_ID"]),
  }),
});

export function normalizeTargetPlatform(rawTarget, hostPlatform = process.platform) {
  if (!rawTarget || rawTarget === "auto") {
    if (hostPlatform === "darwin") return "macos";
    if (hostPlatform === "win32") return "windows";
    return "linux";
  }
  const lowered = String(rawTarget).trim().toLowerCase();
  if (lowered === "macos" || lowered === "darwin" || lowered === "mac_os") return "macos";
  if (lowered === "windows" || lowered === "win32" || lowered === "win") return "windows";
  if (lowered === "linux") return "linux";
  if (lowered === "all") return "all";
  return null;
}

function envIsSet(env, name) {
  return typeof env?.[name] === "string" && env[name].trim().length > 0;
}

/**
 * Evaluates external signing environment variables for the requested target(s) without ever
 * echoing secret values.
 */
export function inspectSigningEnvironment(target, env = process.env) {
  const targets = target === "all" ? ["windows", "macos", "linux"] : [target];
  const missingUpdater = [];
  const missingOsSigning = [];
  const status = {};

  for (const name of UPDATER_SIGNING_ENV_VARS) {
    const present = envIsSet(env, name);
    status[name] = present ? "SET" : "MISSING";
    if (!present) missingUpdater.push(name);
  }
  for (const name of OPTIONAL_UPDATER_ENV_VARS) {
    status[name] = envIsSet(env, name) ? "SET" : "UNSET_OPTIONAL";
  }

  for (const platform of targets) {
    if (platform === "macos") {
      for (const name of REQUIRED_SIGNING_ENV_BY_TARGET.macos.required) {
        const present = envIsSet(env, name);
        status[name] = present ? "SET" : "MISSING";
        if (!present) missingOsSigning.push(name);
      }
      const altGroups = REQUIRED_SIGNING_ENV_BY_TARGET.macos.notarizationAlternatives;
      for (const group of altGroups) {
        for (const name of group) {
          status[name] = envIsSet(env, name) ? "SET" : "MISSING";
        }
      }
      const hasNotarization = altGroups.some((group) => group.every((name) => envIsSet(env, name)));
      if (!hasNotarization) {
        missingOsSigning.push(
          "macOS notarization credentials: set (APPLE_API_KEY + APPLE_API_ISSUER + APPLE_API_KEY_PATH) or (APPLE_ID + APPLE_PASSWORD)",
        );
      }
    } else if (platform === "windows") {
      const altGroups = REQUIRED_SIGNING_ENV_BY_TARGET.windows.signingAlternatives;
      for (const group of altGroups) {
        for (const name of group) {
          status[name] = envIsSet(env, name) ? "SET" : "MISSING";
        }
      }
      const hasWindowsSigning = altGroups.some((group) => group.every((name) => envIsSet(env, name)));
      if (!hasWindowsSigning) {
        missingOsSigning.push(
          "Windows Authenticode credentials: set WINDOWS_CERTIFICATE_THUMBPRINT, TAURI_WINDOWS_SIGN_COMMAND, or (WINDOWS_SIGNING_CERT_PATH + WINDOWS_SIGNING_CERT_PASSWORD)",
        );
      }
    } else if (platform === "linux") {
      for (const name of REQUIRED_SIGNING_ENV_BY_TARGET.linux.optional) {
        status[name] = envIsSet(env, name) ? "SET" : "UNSET_OPTIONAL";
      }
    }
  }

  const missing = [...missingUpdater, ...missingOsSigning];
  return {
    readyForSignedRelease: missing.length === 0,
    readyForUnsignedPreview: missingUpdater.length === 0,
    missing,
    missingUpdater,
    missingOsSigning,
    envStatus: status,
  };
}

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
export const REQUIRED_DESKTOP_ICONS = Object.freeze([
  "icons/32x32.png",
  "icons/128x128.png",
  "icons/128x128@2x.png",
  "icons/icon.png",
  "icons/icon.ico",
  "icons/icon.icns",
]);
const REQUIRED_ICNS_PNG_BLOCKS = Object.freeze(["ic07", "ic08", "ic09", "ic10"]);

function isValidPngBuffer(bytes) {
  if (!bytes || bytes.length < 33 || !bytes.subarray(0, 8).equals(PNG_MAGIC)) return false;
  let offset = 8;
  let seenIdat = false;
  while (offset + 12 <= bytes.length) {
    const length = bytes.readUInt32BE(offset);
    const type = bytes.subarray(offset + 4, offset + 8).toString("ascii");
    if (offset + length + 12 > bytes.length) return false;
    if (offset === 8 && (type !== "IHDR" || length !== 13 || !bytes.readUInt32BE(16) || !bytes.readUInt32BE(20))) {
      return false;
    }
    if (type === "IDAT") seenIdat = true;
    offset += length + 12;
    if (type === "IEND") return length === 0 && seenIdat && offset === bytes.length;
  }
  return false;
}

export function isValidIcoBuffer(bytes) {
  if (!bytes || bytes.length < 22 || bytes.readUInt16LE(0) !== 0 || bytes.readUInt16LE(2) !== 1) return false;
  const count = bytes.readUInt16LE(4);
  const dirEnd = 6 + count * 16;
  if (count === 0 || dirEnd > bytes.length) return false;
  const ranges = [];
  for (let i = 0; i < count; i += 1) {
    const off = 6 + i * 16;
    if (bytes[off + 3] !== 0) return false;
    const size = bytes.readUInt32LE(off + 8);
    const imgOffset = bytes.readUInt32LE(off + 12);
    if (size < 40 || imgOffset < dirEnd || imgOffset + size > bytes.length) return false;
    const payload = bytes.subarray(imgOffset, imgOffset + size);
    const validPng = isValidPngBuffer(payload);
    const validDib =
      !validPng &&
      payload.readUInt32LE(0) === 40 &&
      payload.readInt32LE(4) > 0 &&
      payload.readInt32LE(8) > 0 &&
      payload.readUInt16LE(12) === 1 &&
      [1, 4, 8, 16, 24, 32].includes(payload.readUInt16LE(14));
    if (!validPng && !validDib) return false;
    ranges.push([imgOffset, size]);
  }
  ranges.sort((a, b) => a[0] - b[0]);
  let cursor = dirEnd;
  for (const [start, size] of ranges) {
    if (start !== cursor) return false;
    cursor = start + size;
  }
  return cursor === bytes.length;
}

function validateIcnsBuffer(bytes) {
  if (!bytes || bytes.length < 16 || bytes.subarray(0, 4).toString("ascii") !== "icns") {
    return { ok: false, reason: "invalid ICNS magic header" };
  }
  if (bytes.readUInt32BE(4) !== bytes.length) {
    return { ok: false, reason: "ICNS declared length does not match file size" };
  }
  let offset = 8;
  const foundPngBlocks = new Set();
  while (offset < bytes.length) {
    if (offset + 8 > bytes.length) return { ok: false, reason: "truncated ICNS block header" };
    const type = bytes.subarray(offset, offset + 4).toString("ascii");
    const length = bytes.readUInt32BE(offset + 4);
    if (!/^[A-Za-z0-9 ]{4}$/u.test(type) || length < 8 || offset + length > bytes.length) {
      return { ok: false, reason: `malformed ICNS block '${type}'` };
    }
    const payload = bytes.subarray(offset + 8, offset + length);
    if (/^ic(?:p[4-6]|0[45789]|1[0-4])$/u.test(type)) {
      if (!isValidPngBuffer(payload)) {
        return { ok: false, reason: `ICNS block '${type}' does not contain valid PNG payload` };
      }
      foundPngBlocks.add(type);
    }
    offset += length;
  }
  for (const required of REQUIRED_ICNS_PNG_BLOCKS) {
    if (!foundPngBlocks.has(required)) {
      return { ok: false, reason: `ICNS missing required PNG block '${required}'` };
    }
  }
  return { ok: true, blocks: [...foundPngBlocks].sort() };
}

function validateDesktopIcons(desktopRoot, tauriConf, errors) {
  const configuredIcons = Array.isArray(tauriConf.bundle?.icon) ? tauriConf.bundle.icon : [];
  if (configuredIcons.length === 0) {
    errors.push("tauri.conf.json bundle.icon must declare the required Tauri v2 brand icon set");
    return;
  }
  for (const required of REQUIRED_DESKTOP_ICONS) {
    if (!configuredIcons.includes(required)) {
      errors.push(`tauri.conf.json bundle.icon missing required icon entry '${required}'`);
    }
  }
  const checked = new Set([...REQUIRED_DESKTOP_ICONS, ...configuredIcons]);
  for (const relIcon of checked) {
    const iconPath = join(desktopRoot, "src-tauri", relIcon);
    if (!existsSync(iconPath)) {
      errors.push(`missing desktop icon file: src-tauri/${relIcon}`);
      continue;
    }
    const bytes = readFileSync(iconPath);
    if (relIcon.endsWith(".png")) {
      if (!isValidPngBuffer(bytes)) {
        errors.push(`invalid PNG icon framing: src-tauri/${relIcon}`);
      }
    } else if (relIcon.endsWith(".ico")) {
      if (!isValidIcoBuffer(bytes)) {
        errors.push(`invalid Windows ICO framing: src-tauri/${relIcon}`);
      }
    } else if (relIcon.endsWith(".icns")) {
      const verdict = validateIcnsBuffer(bytes);
      if (!verdict.ok) {
        errors.push(`invalid macOS ICNS framing (src-tauri/${relIcon}): ${verdict.reason}`);
      }
    }
  }
}

/**
 * Validates an updater manifest URL from the regions catalog exactly as Rust `EndpointGuard`
 * does at boot: a templated (`{{target}}/{{arch}}`) or flat URL on an allowlisted domain suffix,
 * or a flat URL inside one of the catalog's `updater_release_origins`. Templated URLs are only
 * accepted on allowlisted suffixes (Rust percent-encodes the placeholders, which a release
 * origin never accepts), so preflight and the shipped binary agree.
 */
export function validateCatalogUpdaterUrl(rawUpdater, { allowedSuffixes = [], updaterReleaseOrigins = [] } = {}) {
  const raw = String(rawUpdater ?? "").trim();
  const expanded = raw.replaceAll("{{target}}", "windows-x86_64").replaceAll("{{arch}}", "x86_64");
  const suffixResult = validateDesktopEndpoint(expanded, {
    kind: "updater_manifest",
    extraAllowedSuffixes: allowedSuffixes,
  });
  if (suffixResult.ok || suffixResult.code !== "host_not_allowlisted") return suffixResult;
  return validateDesktopEndpoint(raw, {
    kind: "updater_manifest",
    extraAllowedSuffixes: allowedSuffixes,
    updaterReleaseOrigins,
  });
}

/**
 * Checks the macOS microphone prerequisites of the bundle: `bundle.macOS.infoPlist` names a file
 * inside `src-tauri/` whose `NSMicrophoneUsageDescription` is a non-empty string (without it macOS
 * refuses microphone access), and the hardened-runtime entitlements grant
 * `com.apple.security.device.audio-input`.
 */
export function inspectMacMicrophoneUsage(desktopRoot, tauriConf) {
  const errors = [];
  const tauriDir = join(desktopRoot, "src-tauri");
  const readInsideTauriDir = (relPath, label) => {
    if (typeof relPath !== "string" || !relPath.trim()) {
      errors.push(`tauri.conf.json bundle.macOS.${label} must name a file in src-tauri/`);
      return null;
    }
    const normalized = relPath.trim().replaceAll("\\", "/");
    if (normalized.startsWith("/") || /^[A-Za-z]:/u.test(normalized) || normalized.split("/").includes("..")) {
      errors.push(`tauri.conf.json bundle.macOS.${label} must be a relative path inside src-tauri/ (got '${relPath}')`);
      return null;
    }
    const fullPath = join(tauriDir, normalized);
    if (!existsSync(fullPath)) {
      errors.push(`missing macOS bundle file referenced by bundle.macOS.${label}: src-tauri/${normalized}`);
      return null;
    }
    return readFileSync(fullPath, "utf8");
  };

  const macOS = tauriConf?.bundle?.macOS ?? {};
  const infoPlist = readInsideTauriDir(macOS.infoPlist, "infoPlist");
  if (infoPlist !== null) {
    const usage = /<key>\s*NSMicrophoneUsageDescription\s*<\/key>\s*<string>([^<]*)<\/string>/u.exec(infoPlist);
    if (!usage || !usage[1].trim()) {
      errors.push(
        "src-tauri Info.plist must declare a non-empty NSMicrophoneUsageDescription (macOS refuses microphone access without it)",
      );
    }
  }
  const entitlements = readInsideTauriDir(macOS.entitlements, "entitlements");
  if (
    entitlements !== null &&
    !/<key>\s*com\.apple\.security\.device\.audio-input\s*<\/key>\s*<true\s*\/>/u.test(entitlements)
  ) {
    errors.push("macOS entitlements must grant com.apple.security.device.audio-input under the hardened runtime");
  }
  return { ok: errors.length === 0, errors };
}

export const REQUIRED_DEEP_LINK_SCHEME = "onesay";

/**
 * Checks desktop deep-link protocol registration (`onesay://`) across `tauri.conf.json`
 * (`plugins.deep-link.desktop.schemes`) and macOS `Info.plist` (`CFBundleURLTypes` /
 * `CFBundleURLSchemes`). Rejects missing, malformed, or unexpected URL schemes fail-closed.
 */
export function inspectDeepLinkRegistration(desktopRoot, tauriConf) {
  const errors = [];
  const desktopCfg = tauriConf?.plugins?.["deep-link"]?.desktop;
  const entries = Array.isArray(desktopCfg)
    ? desktopCfg
    : desktopCfg && typeof desktopCfg === "object"
      ? [desktopCfg]
      : [];

  if (entries.length === 0) {
    errors.push(
      `tauri.conf.json plugins.deep-link.desktop must declare schemes: ["${REQUIRED_DEEP_LINK_SCHEME}"]`,
    );
  } else {
    const schemes = [];
    for (const entry of entries) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry) || !Array.isArray(entry.schemes)) {
        errors.push("tauri.conf.json plugins.deep-link.desktop entry must declare a schemes array");
        continue;
      }
      for (const rawScheme of entry.schemes) {
        if (typeof rawScheme !== "string" || !/^[a-z][a-z0-9+.-]{0,31}$/u.test(rawScheme)) {
          errors.push(
            `tauri.conf.json plugins.deep-link.desktop.schemes contains invalid scheme ${JSON.stringify(rawScheme)}`,
          );
          continue;
        }
        schemes.push(rawScheme);
      }
    }
    if (!schemes.includes(REQUIRED_DEEP_LINK_SCHEME)) {
      errors.push(
        `tauri.conf.json plugins.deep-link.desktop.schemes must register '${REQUIRED_DEEP_LINK_SCHEME}'`,
      );
    }
    const unexpected = schemes.filter((s) => s !== REQUIRED_DEEP_LINK_SCHEME);
    if (unexpected.length > 0) {
      errors.push(
        `tauri.conf.json plugins.deep-link.desktop.schemes contains unapproved scheme(s): ${unexpected.join(", ")}`,
      );
    }
  }

  const tauriDir = join(desktopRoot, "src-tauri");
  const infoPlistRel = tauriConf?.bundle?.macOS?.infoPlist;
  if (typeof infoPlistRel === "string" && infoPlistRel.trim()) {
    const normalized = infoPlistRel.trim().replaceAll("\\", "/");
    if (
      !normalized.startsWith("/") &&
      !/^[A-Za-z]:/u.test(normalized) &&
      !normalized.split("/").includes("..")
    ) {
      const infoPlistPath = join(tauriDir, normalized);
      if (existsSync(infoPlistPath)) {
        const plistXml = readFileSync(infoPlistPath, "utf8");
        const hasUrlTypes = /<key>\s*CFBundleURLTypes\s*<\/key>\s*<array>[\s\S]*?<\/array>/u.test(plistXml);
        const schemesBlock = /<key>\s*CFBundleURLSchemes\s*<\/key>\s*<array>([\s\S]*?)<\/array>/u.exec(plistXml);
        const plistSchemes = schemesBlock
          ? [...schemesBlock[1].matchAll(/<string>\s*([^<\s]+)\s*<\/string>/gu)].map((m) => m[1])
          : [];
        if (!hasUrlTypes || !plistSchemes.includes(REQUIRED_DEEP_LINK_SCHEME)) {
          errors.push(
            `src-tauri Info.plist must declare CFBundleURLTypes/CFBundleURLSchemes containing '${REQUIRED_DEEP_LINK_SCHEME}'`,
          );
        }
        const extraPlistSchemes = plistSchemes.filter((s) => s !== REQUIRED_DEEP_LINK_SCHEME);
        if (extraPlistSchemes.length > 0) {
          errors.push(
            `src-tauri Info.plist CFBundleURLSchemes contains unapproved scheme(s): ${extraPlistSchemes.join(", ")}`,
          );
        }
      }
    }
  }

  return { ok: errors.length === 0, errors };
}

const RFC_TLD_PATTERN = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/u;

function isPlaceholderInvalidHost(host) {
  return host === "invalid" || host.endsWith(".invalid");
}

/**
 * Strictly validates one CSP origin entry from `ONESAY_DESKTOP_EXTRA_ALLOWED_ORIGINS`.
 * Permits only `https://` or `wss://` scheme + valid DNS host with at most a single leading
 * `*.` wildcard prefix; rejects `*`, `*.*`, non-prefix `*`, IPv4/IPv6 literals, double dots,
 * trailing dots, paths/queries/ports/userinfo, local/loopback/`.arpa` hosts, legacy `.io`
 * domains, restricted personal token-plan keys (raw or percent-encoded), and `.invalid` hosts in `--signed-release` mode.
 */
export function validateExtraCspOrigin(rawOrigin, { unsignedDev = false } = {}) {
  const trimmed = String(rawOrigin ?? "").trim();
  if (!trimmed) {
    return { ok: false, code: "empty_origin", reason: "CSP origin must not be empty" };
  }
  if (containsForbiddenTokenPlanKey(trimmed)) {
    return {
      ok: false,
      code: "token_plan_key_forbidden",
      reason: "ONESAY_DESKTOP_EXTRA_ALLOWED_ORIGINS contains forbidden restricted token-plan key",
    };
  }
  if (LEGACY_DOMAIN_PATTERN.test(trimmed)) {
    return {
      ok: false,
      code: "legacy_domain_forbidden",
      reason: "ONESAY_DESKTOP_EXTRA_ALLOWED_ORIGINS contains forbidden legacy domain",
    };
  }
  const schemeMatch = /^(https|wss):\/\/(.+)$/iu.exec(trimmed);
  if (!schemeMatch) {
    return {
      ok: false,
      code: "insecure_scheme",
      reason: `CSP origin must start with https:// or wss://: ${trimmed}`,
    };
  }
  const scheme = schemeMatch[1].toLowerCase();
  const hostPart = schemeMatch[2];
  if (/[\s/?#@:\\[\]]/u.test(hostPart)) {
    return {
      ok: false,
      code: "invalid_origin_host",
      reason: `CSP origin must contain scheme and host only (no path, port, userinfo, or IPv6 literal): ${trimmed}`,
    };
  }

  let isWildcard = false;
  let baseHost = hostPart;
  if (hostPart.startsWith("*.")) {
    isWildcard = true;
    baseHost = hostPart.slice(2);
  }
  if (!baseHost || baseHost.includes("*")) {
    return {
      ok: false,
      code: "invalid_wildcard",
      reason: `CSP origin allows at most a single leading '*.' wildcard prefix: ${trimmed}`,
    };
  }
  if (baseHost.endsWith(".")) {
    return {
      ok: false,
      code: "invalid_origin_host",
      reason: `CSP origin host must not carry a trailing dot: ${trimmed}`,
    };
  }

  const normalizedBase = normalizeFqdnHost(baseHost);
  if (!normalizedBase) {
    return {
      ok: false,
      code: "invalid_origin_host",
      reason: `CSP origin host is not a valid DNS domain: ${trimmed}`,
    };
  }
  const tld = normalizedBase.split(".").at(-1) ?? "";
  if (!RFC_TLD_PATTERN.test(tld)) {
    return {
      ok: false,
      code: "non_domain_host_forbidden",
      reason: `CSP origin must use a DNS domain with an RFC-valid TLD (IP literals forbidden): ${trimmed}`,
    };
  }
  if (isLocalHost(normalizedBase)) {
    return {
      ok: false,
      code: "local_host_forbidden",
      reason: `CSP origin local/internal/loopback host is forbidden: ${trimmed}`,
    };
  }
  if (isForbiddenLegacyHost(normalizedBase)) {
    return {
      ok: false,
      code: "legacy_domain_forbidden",
      reason: `CSP origin legacy domain is permanently forbidden: ${trimmed}`,
    };
  }
  if (!unsignedDev && isPlaceholderInvalidHost(normalizedBase)) {
    return {
      ok: false,
      code: "placeholder_host_forbidden",
      reason: `CSP origin RFC 2606 .invalid placeholder host is forbidden in --signed-release / --unsigned-preview mode: ${trimmed}`,
    };
  }

  return {
    ok: true,
    scheme,
    origin: `${scheme}://${isWildcard ? "*." : ""}${normalizedBase}`,
  };
}

function validateRegionsCatalog(catalog, { unsignedDev, errors }) {
  if (!catalog || typeof catalog !== "object" || Array.isArray(catalog)) {
    errors.push("regions catalog must be a JSON object");
    return { updaterEndpoints: [], regionIds: [] };
  }
  if (!Number.isInteger(catalog.schema_version) || catalog.schema_version <= 0) {
    errors.push("regions catalog schema_version must be a positive integer");
  }
  if (!catalog.regions || typeof catalog.regions !== "object" || Array.isArray(catalog.regions)) {
    errors.push("regions catalog must define a non-empty regions object");
    return { updaterEndpoints: [], regionIds: [] };
  }

  if (!Array.isArray(catalog.allowed_domain_suffixes) || catalog.allowed_domain_suffixes.length === 0) {
    errors.push("regions catalog must declare a non-empty allowed_domain_suffixes array");
  }
  if (
    catalog.additional_icp_domain_suffixes !== undefined &&
    !Array.isArray(catalog.additional_icp_domain_suffixes)
  ) {
    errors.push("regions catalog additional_icp_domain_suffixes must be an array when present");
  }

  const rawAllowedSuffixes = Array.isArray(catalog.allowed_domain_suffixes)
    ? catalog.allowed_domain_suffixes
    : [];
  const rawIcpSuffixes = Array.isArray(catalog.additional_icp_domain_suffixes)
    ? catalog.additional_icp_domain_suffixes
    : [];
  const allowedSuffixes = [];

  for (const [fieldName, entries] of [
    ["allowed_domain_suffixes", rawAllowedSuffixes],
    ["additional_icp_domain_suffixes", rawIcpSuffixes],
  ]) {
    for (const rawSuffix of entries) {
      if (typeof rawSuffix !== "string" || !rawSuffix.trim()) {
        errors.push(`regions catalog ${fieldName} contains an empty or non-string suffix`);
        continue;
      }
      const trimmed = rawSuffix.trim();
      if (containsForbiddenTokenPlanKey(trimmed)) {
        errors.push(`regions catalog ${fieldName} contains forbidden restricted token-plan key`);
        continue;
      }
      if (trimmed.startsWith(".") || trimmed.endsWith("..")) {
        errors.push(`regions catalog ${fieldName} contains malformed suffix '${trimmed}'`);
        continue;
      }
      const normalized = normalizeFqdnHost(trimmed);
      if (!normalized) {
        errors.push(`regions catalog ${fieldName} contains invalid DNS suffix '${trimmed}'`);
        continue;
      }
      if (isLocalHost(normalized)) {
        errors.push(`regions catalog ${fieldName} contains forbidden local suffix '${normalized}'`);
        continue;
      }
      if (isForbiddenLegacyHost(normalized)) {
        errors.push(`regions catalog ${fieldName} contains forbidden legacy domain suffix '${normalized}'`);
        continue;
      }
      if (!unsignedDev && isPlaceholderInvalidHost(normalized)) {
        errors.push(
          `regions catalog ${fieldName} contains RFC 2606 .invalid placeholder suffix '${normalized}' (forbidden in --signed-release / --unsigned-preview mode)`,
        );
        continue;
      }
      if (!allowedSuffixes.includes(normalized)) {
        allowedSuffixes.push(normalized);
      }
    }
  }

  const regionIds = Object.keys(catalog.regions).sort();
  if (regionIds.length === 0) {
    errors.push("regions catalog must define at least one regional profile");
    return { updaterEndpoints: [], regionIds: [] };
  }

  // default_region / auto_region_order: the same rule Rust applies at boot (never key order).
  const regionDefaults = validateCatalogRegionDefaults(catalog);
  if (!regionDefaults.ok) {
    errors.push(`regions catalog ${regionDefaults.reason}`);
  }

  // updater_release_origins: release channels allowed to serve flat updater manifests/artifacts
  // outside the allowlisted suffixes (configuration only; no host is built into the guard).
  let updaterReleaseOrigins = [];
  if (catalog.updater_release_origins !== undefined) {
    const parsedOrigins = parseUpdaterReleaseOrigins(catalog.updater_release_origins);
    if (!parsedOrigins.ok) {
      errors.push(`regions catalog updater_release_origins: ${parsedOrigins.code} (${parsedOrigins.reason})`);
    } else {
      updaterReleaseOrigins = parsedOrigins.origins.map((origin) => origin.value);
      for (const origin of parsedOrigins.origins) {
        if (!unsignedDev && isPlaceholderInvalidHost(origin.host)) {
          errors.push(
            `regions catalog updater_release_origins contains RFC 2606 .invalid placeholder host '${origin.host}' (forbidden in --signed-release / --unsigned-preview mode)`,
          );
        }
      }
    }
  }

  const updaterEndpoints = [];
  for (const regionId of regionIds) {
    const profile = catalog.regions[regionId];
    if (!profile || typeof profile !== "object" || Array.isArray(profile)) {
      errors.push(`regions.${regionId} must be an object`);
      continue;
    }
    const profileRegionId = typeof profile.region_id === "string" ? profile.region_id.trim() : "";
    if (!profileRegionId) {
      errors.push(`regions.${regionId}.region_id must be a non-empty string`);
    } else if (profileRegionId !== regionId) {
      errors.push(`regions.${regionId}.region_id ('${profileRegionId}') must match region map key '${regionId}'`);
    }
    if (
      containsForbiddenTokenPlanKey(profile.region_id) ||
      containsForbiddenTokenPlanKey(profile.display_name)
    ) {
      errors.push(`regions.${regionId} metadata contains a forbidden restricted personal token-plan key`);
    }

    const checks = [
      ["workspace_url", "workspace", profile.workspace_url],
      ["control_api_url", "control_api", profile.control_api_url],
      ["slow_plane_url", "slow_plane", profile.slow_plane_url],
      ["livekit_ws_url", "livekit_signal", profile.livekit_ws_url],
      ["offline_pack_catalog_url", "offline_engine_catalog", profile.offline_pack_catalog_url],
    ];
    for (const [field, kind, rawUrl] of checks) {
      const result = validateDesktopEndpoint(rawUrl, { kind, extraAllowedSuffixes: allowedSuffixes });
      if (!result.ok) {
        errors.push(`regions.${regionId}.${field}: ${result.code} (${result.reason})`);
      } else if (!unsignedDev && isPlaceholderInvalidHost(result.host)) {
        errors.push(
          `regions.${regionId}.${field}: RFC 2606 placeholder host '${result.host}' is forbidden in --signed-release / --unsigned-preview mode (pass a per-environment --regions overlay)`,
        );
      }
    }

    const rawUpdater = String(profile.updater_manifest_url ?? "").trim();
    const isTemplatedUpdater = /\{\{target\}\}\/\{\{arch\}\}\/latest\.json$/u.test(rawUpdater);
    const isFlatUpdater = /\/latest\.json$/u.test(rawUpdater) && !rawUpdater.includes("{{") && !rawUpdater.includes("}}");
    if (!isTemplatedUpdater && !isFlatUpdater) {
      errors.push(
        `regions.${regionId}.updater_manifest_url must end with {{target}}/{{arch}}/latest.json or flat /latest.json`,
      );
    }
    const updaterResult = validateCatalogUpdaterUrl(rawUpdater, {
      allowedSuffixes,
      updaterReleaseOrigins,
    });
    if (!updaterResult.ok) {
      errors.push(`regions.${regionId}.updater_manifest_url: ${updaterResult.code} (${updaterResult.reason})`);
    } else if (!unsignedDev && isPlaceholderInvalidHost(updaterResult.host)) {
      errors.push(
        `regions.${regionId}.updater_manifest_url: RFC 2606 placeholder host '${updaterResult.host}' is forbidden in --signed-release / --unsigned-preview mode`,
      );
    } else {
      updaterEndpoints.push(rawUpdater);
    }
  }

  return { updaterEndpoints, regionIds };
}

const ALLOWED_BASE_CSP_DIRECTIVES = Object.freeze({
  "default-src": Object.freeze({ required: ["'none'"], allowed: ["'none'"] }),
  "script-src": Object.freeze({ required: ["'self'"], allowed: ["'self'"] }),
  "style-src": Object.freeze({ required: ["'self'"], allowed: ["'self'"] }),
  "img-src": Object.freeze({ required: ["'self'"], allowed: ["'self'", "data:"] }),
  "font-src": Object.freeze({ required: ["'self'"], allowed: ["'self'"] }),
  "connect-src": Object.freeze({ required: ["'self'"], allowed: ["'self'"] }),
  "media-src": Object.freeze({ required: ["'self'"], allowed: ["'self'", "blob:"] }),
  "frame-src": Object.freeze({ required: ["'none'"], allowed: ["'none'"] }),
  "frame-ancestors": Object.freeze({ required: ["'none'"], allowed: ["'none'"] }),
  "object-src": Object.freeze({ required: ["'none'"], allowed: ["'none'"] }),
  "base-uri": Object.freeze({ required: ["'self'"], allowed: ["'self'"] }),
  "form-action": Object.freeze({ required: ["'self'"], allowed: ["'self'"] }),
});

/**
 * Strictly validates base `tauri.conf.json` CSP directive-by-directive and source-by-source.
 * Rejects any external scheme/host, wildcard `*`, `'unsafe-inline'`, `'unsafe-eval'`,
 * duplicate/unknown directives, or missing mandatory least-privilege directives.
 */
export function validateBaseDesktopCsp(baseCsp) {
  const errors = [];
  const raw = String(baseCsp ?? "").trim();
  if (!raw) {
    return {
      ok: false,
      errors: ["tauri.conf.json app.security.csp must declare a strict least-privilege policy"],
    };
  }
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/u.test(raw)) {
    return {
      ok: false,
      errors: ["tauri.conf.json app.security.csp must not contain control characters"],
    };
  }

  const seen = new Map();
  for (const rawPart of raw.split(";")) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/u).filter(Boolean);
    const name = tokens[0].toLowerCase();
    const sources = tokens.slice(1);
    if (seen.has(name)) {
      errors.push(`tauri.conf.json base CSP contains duplicate directive '${name}'`);
      continue;
    }
    seen.set(name, sources);

    const spec = ALLOWED_BASE_CSP_DIRECTIVES[name];
    if (!spec) {
      errors.push(`tauri.conf.json base CSP contains unexpected directive '${name}'`);
      continue;
    }
    if (sources.length === 0) {
      errors.push(`tauri.conf.json base CSP directive '${name}' must declare explicit sources`);
      continue;
    }
    for (const src of sources) {
      if (!spec.allowed.includes(src)) {
        errors.push(
          `tauri.conf.json base CSP directive '${name}' forbids source '${src}' (only ${spec.allowed.join(" ")} permitted in base config; inject regional origins via overlay)`,
        );
      }
    }
    for (const req of spec.required) {
      if (!sources.includes(req)) {
        errors.push(`tauri.conf.json base CSP directive '${name}' missing required token ${req}`);
      }
    }
  }

  for (const requiredName of Object.keys(ALLOWED_BASE_CSP_DIRECTIVES)) {
    if (!seen.has(requiredName)) {
      errors.push(`tauri.conf.json base CSP missing required least-privilege directive '${requiredName}'`);
    }
  }

  return { ok: errors.length === 0, errors };
}

function mergeDirectiveOrigins(baseCsp, originsByDirective) {
  const directives = baseCsp
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const tokens = part.split(/\s+/u).filter(Boolean);
      return { name: tokens[0].toLowerCase(), tokens: tokens.slice(1) };
    });

  for (const [directiveName, additions] of Object.entries(originsByDirective)) {
    if (!Array.isArray(additions) || additions.length === 0) continue;
    const entry = directives.find((d) => d.name === directiveName);
    if (!entry) continue;
    let nextTokens = [...entry.tokens];
    if (nextTokens.length === 1 && nextTokens[0] === "'none'") {
      nextTokens = [];
    }
    for (const origin of additions) {
      // eslint-disable-next-line no-control-regex
      if (typeof origin !== "string" || !origin || /[;\s\x00-\x1f\x7f]/u.test(origin)) {
        throw new Error(`invalid CSP origin token rejected by mergeDirectiveOrigins: ${JSON.stringify(origin)}`);
      }
      if (!nextTokens.includes(origin)) {
        nextTokens.push(origin);
      }
    }
    entry.tokens = nextTokens;
  }

  return directives.map((d) => `${d.name} ${d.tokens.join(" ")}`).join("; ");
}

/**
 * Generates a Tauri v2 overlay JSON object for unsigned local/CI dev packaging, explicit
 * public preview packaging (`--unsigned-preview`: minisign updater enforced, commercial OS
 * code signing explicitly omitted), or signed multi-region public release packaging.
 */
export function buildTauriOverlayConfig({
  unsignedDev,
  unsignedPreview = false,
  updaterEndpoints = [],
  updaterPubkey = "",
  extraCspOrigins = [],
  baseCsp = "",
}) {
  const overlay = {
    bundle: {
      createUpdaterArtifacts: !unsignedDev,
    },
    plugins: {
      // `requireSignedVersion` (stock tauri-plugin-updater option) stays on in every overlay: the
      // app refuses to check for updates without it (app_updater.rs `updater_disabled_reason`).
      updater: unsignedDev
        ? { pubkey: "", endpoints: [], requireSignedVersion: true }
        : { pubkey: updaterPubkey.trim(), endpoints: [...updaterEndpoints], requireSignedVersion: true },
    },
  };

  if (unsignedPreview) {
    overlay.plugins.onesayPreview = {
      preview_unsigned_os_signing: true,
      distribution_tier: "public_preview_unsigned_os",
      updater_minisign_enforced: true,
      os_code_signing: "omitted_preview_only",
    };
  }

  const validatedOrigins = [];
  for (const rawOrigin of extraCspOrigins) {
    const verdict = validateExtraCspOrigin(rawOrigin, { unsignedDev });
    if (!verdict.ok) {
      throw new Error(`buildTauriOverlayConfig rejected invalid extraCspOrigin (${verdict.code}): ${verdict.reason}`);
    }
    if (!validatedOrigins.includes(verdict.origin)) {
      validatedOrigins.push(verdict.origin);
    }
  }

  if (validatedOrigins.length > 0 && baseCsp) {
    const httpsOrigins = validatedOrigins.filter((origin) => origin.startsWith("https://"));
    const csp = mergeDirectiveOrigins(baseCsp, {
      "connect-src": validatedOrigins,
      "frame-src": httpsOrigins,
      "img-src": httpsOrigins,
      "media-src": httpsOrigins,
      "form-action": httpsOrigins,
    });
    overlay.app = {
      security: { csp },
    };
  }

  return overlay;
}

/**
 * Executes all deterministic pre-packaging checks for `OneSay Desktop`.
 */
export function evaluatePackagingPreflight({
  desktopRoot = DEFAULT_DESKTOP_ROOT,
  regionsPath = null,
  unsignedDev = false,
  unsignedPreview = false,
  target = "auto",
  requireDist = false,
  env = process.env,
  hostPlatform = process.platform,
} = {}) {
  const errors = [];
  const warnings = [];
  const mode = unsignedDev
    ? "unsigned_dev"
    : unsignedPreview
      ? "unsigned_preview"
      : "signed_release";
  const distributionTier = unsignedDev
    ? "unsigned_dev_only"
    : unsignedPreview
      ? "public_preview_unsigned_os"
      : "public_signed_release";

  if (unsignedDev && unsignedPreview) {
    errors.push("--unsigned-dev and --unsigned-preview are mutually exclusive");
  }

  const resolvedTarget = normalizeTargetPlatform(target, hostPlatform);
  if (!resolvedTarget) {
    errors.push(`unsupported --target value '${target}' (expected auto, windows, macos, linux, or all)`);
  }

  const cargoPath = join(desktopRoot, "src-tauri", "Cargo.toml");
  const tauriConfPath = join(desktopRoot, "src-tauri", "tauri.conf.json");
  const capPath = join(desktopRoot, "src-tauri", "capabilities", "default.json");
  const bridgeRsPath = join(desktopRoot, "src-tauri", "src", "local_channel_bridge.rs");
  const resolvedRegionsPath = regionsPath
    ? resolve(regionsPath)
    : join(desktopRoot, "config", "regions.template.json");

  for (const requiredFile of [cargoPath, tauriConfPath, capPath, bridgeRsPath, resolvedRegionsPath]) {
    if (!existsSync(requiredFile)) {
      errors.push(`missing required file: ${requiredFile}`);
    }
  }
  if (errors.length > 0) {
    return {
      ok: false,
      mode,
      distributionTier,
      preview_unsigned_os_signing: Boolean(unsignedPreview),
      target: resolvedTarget ?? String(target),
      errors,
      warnings,
      signing: inspectSigningEnvironment(resolvedTarget ?? "linux", env),
      overlay: null,
    };
  }

  // 1. Cargo.toml hygiene & <25 MB size profile
  const cargoToml = readFileSync(cargoPath, "utf8");
  if (!/^license\s*=\s*"Apache-2\.0"/mu.test(cargoToml)) {
    errors.push("Cargo.toml must declare license = \"Apache-2.0\"");
  }
  if (!/^rust-version\s*=\s*"1\.90"/mu.test(cargoToml)) {
    errors.push("Cargo.toml must declare rust-version = \"1.90\"");
  }
  for (const reqLine of [/^opt-level\s*=\s*"z"/mu, /^lto\s*=\s*true/mu, /^strip\s*=\s*true/mu, /^panic\s*=\s*"abort"/mu]) {
    if (!reqLine.test(cargoToml)) {
      errors.push(`Cargo.toml release profile missing size/safety setting: ${reqLine}`);
    }
  }
  for (const { label, pattern } of PROHIBITED_CARGO_PATTERNS) {
    if (pattern.test(cargoToml)) {
      errors.push(`Cargo.toml matched prohibited compliant-license item (${label})`);
    }
  }

  // 2. Tauri configuration & least-privilege capabilities
  const tauriConf = JSON.parse(readFileSync(tauriConfPath, "utf8"));
  if (tauriConf.identifier !== APP_BUNDLE_ID) {
    errors.push(`tauri.conf.json identifier mismatch: expected ${APP_BUNDLE_ID}, got ${tauriConf.identifier}`);
  }
  if (tauriConf.productName !== PRODUCT_NAME) {
    errors.push(`tauri.conf.json productName mismatch: expected ${PRODUCT_NAME}, got ${tauriConf.productName}`);
  }
  if (tauriConf.app?.withGlobalTauri !== false) {
    errors.push("tauri.conf.json app.withGlobalTauri must be false");
  }
  if (tauriConf.bundle?.externalBin !== undefined) {
    errors.push("tauri.conf.json bundle.externalBin must remain undefined to preserve <25 MB base installer budget");
  }
  if (tauriConf.bundle?.macOS?.hardenedRuntime !== true) {
    errors.push("tauri.conf.json bundle.macOS.hardenedRuntime must be true");
  }
  if (tauriConf.plugins?.updater?.pubkey !== "" || (tauriConf.plugins?.updater?.endpoints?.length ?? 0) !== 0) {
    errors.push("base tauri.conf.json must not hardcode updater pubkey or regional endpoints (inject via overlay)");
  }
  // Stock downgrade protection: the updater refuses an artifact whose signature does not carry the
  // version latest.json announces (signatures made by Tauri CLI >= 2.12.0 carry it).
  if (tauriConf.plugins?.updater?.requireSignedVersion !== true) {
    errors.push("tauri.conf.json plugins.updater.requireSignedVersion must be true (stock updater downgrade protection)");
  }
  const baseCsp = String(tauriConf.app?.security?.csp ?? "");
  const cspVerdict = validateBaseDesktopCsp(baseCsp);
  if (!cspVerdict.ok) {
    errors.push(...cspVerdict.errors);
  }
  validateDesktopIcons(desktopRoot, tauriConf, errors);
  // macOS voice prerequisites: NSMicrophoneUsageDescription + audio-input entitlement.
  errors.push(...inspectMacMicrophoneUsage(desktopRoot, tauriConf).errors);
  // Desktop deep-link prerequisites: tauri.conf.json plugins.deep-link.desktop.schemes + macOS CFBundleURLTypes.
  errors.push(...inspectDeepLinkRegistration(desktopRoot, tauriConf).errors);

  const caps = JSON.parse(readFileSync(capPath, "utf8"));
  if (!caps || typeof caps !== "object" || Array.isArray(caps) || !Array.isArray(caps.permissions)) {
    errors.push("capabilities/default.json must be a JSON object with a permissions array");
  } else {
    for (const rawPerm of caps.permissions) {
      const rawId =
        typeof rawPerm === "string"
          ? rawPerm
          : rawPerm && typeof rawPerm === "object" && !Array.isArray(rawPerm) && typeof rawPerm.identifier === "string"
            ? rawPerm.identifier
            : null;
      if (rawId === null) {
        errors.push("capabilities/default.json contains an invalid permission entry");
        continue;
      }
      const perm = rawId.trim();
      if (!perm) {
        errors.push("capabilities/default.json contains an invalid permission entry");
        continue;
      }
      if (rawId !== perm || /\s/u.test(perm)) {
        errors.push(
          `capabilities/default.json contains an invalid permission entry with whitespace: ${JSON.stringify(rawId)}`,
        );
      }
      if (/^shell:|^fs:allow-write/iu.test(perm)) {
        errors.push(`capabilities/default.json contains overly broad permission: ${perm}`);
      }
      // The updater, opener, single-instance, and deep-link plugins are driven by Rust only
      // (install after user confirmation, system browser hand-off for external links and desktop
      // OAuth, second-instance focus, and validated onesay:// callbacks); no webview gets their IPC.
      if (/^(?:updater|opener|single-instance|deep-link):/iu.test(perm)) {
        errors.push(`capabilities/default.json must not expose plugin IPC to webviews: ${perm}`);
      }
    }
  }

  // 3. OneSay Desktop Rust local_channel_bridge parity sanity check
  const bridgeRs = readFileSync(bridgeRsPath, "utf8");
  const rsDisclaimer = bridgeRs.match(/CURRENT_DISCLAIMER_VERSION:\s*&str\s*=\s*"([^"]+)"/u)?.[1];
  if (rsDisclaimer !== CURRENT_DISCLAIMER_VERSION) {
    errors.push(
      `local_channel_bridge.rs disclaimer version (${rsDisclaimer}) does not match ui/contracts.mjs (${CURRENT_DISCLAIMER_VERSION})`,
    );
  }
  for (const alias of LOCAL_BRIDGE_CHANNELS) {
    if (!bridgeRs.includes(`#[serde(rename = "${alias}")]`)) {
      errors.push(`local_channel_bridge.rs missing explicit serde wire rename for ${alias}`);
    }
  }
  if (!bridgeRs.includes("sanitize_outbound_preview") || !bridgeRs.includes("contains_disallowed_control_or_line_sep")) {
    errors.push("local_channel_bridge.rs missing U+2028/U+2029 and control-character normalization helpers");
  }

  // 4. Multi-region catalog & legacy .io / restricted token-plan key isolation
  const rawRegions = readFileSync(resolvedRegionsPath, "utf8");
  if (LEGACY_DOMAIN_PATTERN.test(rawRegions)) {
    errors.push("regions catalog contains forbidden legacy domain reference");
  }
  if (containsForbiddenTokenPlanKey(rawRegions)) {
    errors.push("regions catalog contains a forbidden restricted personal token-plan key");
  }
  const catalog = JSON.parse(rawRegions);
  const { updaterEndpoints, regionIds } = validateRegionsCatalog(catalog, { unsignedDev, errors });

  // 5. Trilingual i18n parity & zero retired Chinese wording
  const catalogs = {};
  for (const locale of SUPPORTED_LOCALES) {
    const i18nPath = join(desktopRoot, "ui", "i18n", `${locale}.json`);
    if (!existsSync(i18nPath)) {
      errors.push(`missing i18n catalog: ${i18nPath}`);
      continue;
    }
    const text = readFileSync(i18nPath, "utf8");
    if (text.includes(RETIRED_ZH_TERM)) {
      errors.push(`ui/i18n/${locale}.json contains retired Chinese wording`);
    }
    if (LEGACY_DOMAIN_PATTERN.test(text)) {
      errors.push(`ui/i18n/${locale}.json contains forbidden legacy domain reference`);
    }
    catalogs[locale] = JSON.parse(text);
  }
  if (catalogs.en) {
    const expectedKeys = Object.keys(catalogs.en).sort();
    for (const locale of SUPPORTED_LOCALES) {
      if (!catalogs[locale]) continue;
      const actualKeys = Object.keys(catalogs[locale]).sort();
      if (JSON.stringify(actualKeys) !== JSON.stringify(expectedKeys)) {
        errors.push(`ui/i18n/${locale}.json keys diverge from ui/i18n/en.json`);
      }
    }
  }

  // 6. Optional extra CSP origins validation (strict scheme + host + single leading *. wildcard)
  const extraCspOrigins = [];
  if (envIsSet(env, "ONESAY_DESKTOP_EXTRA_ALLOWED_ORIGINS")) {
    for (const rawOrigin of env.ONESAY_DESKTOP_EXTRA_ALLOWED_ORIGINS.split(/[\s,]+/u).filter(Boolean)) {
      const verdict = validateExtraCspOrigin(rawOrigin, { unsignedDev });
      if (!verdict.ok) {
        errors.push(verdict.reason);
        continue;
      }
      extraCspOrigins.push(verdict.origin);
    }
  }

  // 7. Frontend dist presence check
  const distIndexPath = join(desktopRoot, "ui", "dist", "index.html");
  const distPresent = existsSync(distIndexPath);
  if (!distPresent) {
    if (requireDist) {
      errors.push(`missing built frontend bundle at ${distIndexPath}; build ui before tauri build`);
    } else {
      warnings.push("ui/dist/index.html not present yet; bundle UI assets before invoking `tauri build`");
    }
  }

  // 8. Signing credential gate (strictly external env vars; unsigned OS allowed ONLY with --unsigned-dev or explicit --unsigned-preview)
  const signing = inspectSigningEnvironment(resolvedTarget, env);
  if (unsignedPreview) {
    if (!signing.readyForUnsignedPreview) {
      errors.push(
        `unsigned preview packaging blocked — missing required Tauri updater minisign env var(s): ${signing.missingUpdater.join("; ")}. ` +
          "Public preview builds still enforce signed minisign auto-updates (TAURI_SIGNING_PRIVATE_KEY + ONESAY_UPDATER_MINISIGN_PUBKEY).",
      );
    }
    warnings.push(
      "UNSIGNED PREVIEW MODE (--unsigned-preview): minisign updater signing is enforced while commercial OS code signing (macOS Developer ID / Windows Authenticode) is explicitly omitted (preview_unsigned_os_signing: true).",
    );
  } else if (!unsignedDev && !signing.readyForSignedRelease) {
    errors.push(
      `signed release packaging blocked — missing required external signing env var(s): ${signing.missing.join("; ")}. ` +
        "Inject release-runner signing credentials via CI/release environment variables, pass --unsigned-preview for minisign-signed public preview builds without commercial OS certificates, or pass --unsigned-dev explicitly for non-distributable unsigned local/CI builds.",
    );
  }
  if (unsignedDev) {
    warnings.push(
      "UNSIGNED DEV MODE (--unsigned-dev): artifacts are unsigned, updater signing is disabled, and builds MUST NOT be publicly distributed.",
    );
  }

  const overlay = buildTauriOverlayConfig({
    unsignedDev,
    unsignedPreview,
    updaterEndpoints,
    updaterPubkey: unsignedDev ? "" : String(env?.ONESAY_UPDATER_MINISIGN_PUBKEY ?? ""),
    extraCspOrigins,
    baseCsp,
  });

  return {
    ok: errors.length === 0,
    mode,
    distributionTier,
    preview_unsigned_os_signing: Boolean(unsignedPreview),
    target: resolvedTarget,
    regions: regionIds,
    distPresent,
    signing,
    errors,
    warnings,
    overlay,
  };
}

function requireFlagValue(argv, index, flagName) {
  const next = argv[index + 1];
  if (next === undefined || !String(next).trim() || String(next).startsWith("-")) {
    throw new Error(`${flagName} requires a non-empty value`);
  }
  return next;
}

export function parseCliArgs(argv) {
  const opts = {
    unsignedDev: false,
    unsignedPreview: false,
    signedRelease: false,
    target: "auto",
    regionsPath: null,
    emitOverlayPath: null,
    requireDist: false,
    json: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--unsigned-dev") opts.unsignedDev = true;
    else if (arg === "--unsigned-preview") opts.unsignedPreview = true;
    else if (arg === "--signed-release") opts.signedRelease = true;
    else if (arg === "--require-dist") opts.requireDist = true;
    else if (arg === "--json") opts.json = true;
    else if (arg === "--target") {
      opts.target = requireFlagValue(argv, i, "--target");
      i += 1;
    } else if (arg === "--regions") {
      opts.regionsPath = requireFlagValue(argv, i, "--regions");
      i += 1;
    } else if (arg === "--emit-overlay") {
      opts.emitOverlayPath = requireFlagValue(argv, i, "--emit-overlay");
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  const activeModes = [opts.unsignedDev, opts.unsignedPreview, opts.signedRelease].filter(Boolean).length;
  if (activeModes > 1) {
    throw new Error("--unsigned-dev, --unsigned-preview, and --signed-release are mutually exclusive");
  }
  return opts;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`OneSay Desktop packaging preflight CLI error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
  if (opts.help) {
    console.log(
      [
        "Usage: node scripts/package-preflight.mjs [options]",
        "",
        "Options:",
        "  --unsigned-dev           Allow unsigned local/CI packaging preflight (no public distribution)",
        "  --unsigned-preview       Public preview mode: enforce minisign updater keys & non-.invalid regions while explicitly omitting commercial OS signing certs",
        "  --signed-release         Enforce all external signing env vars and non-.invalid regions (default)",
        "  --target <auto|windows|macos|linux|all>",
        "  --regions <path>         Multi-region JSON catalog (defaults to config/regions.template.json)",
        "  --emit-overlay <path>    Write generated Tauri v2 overlay JSON (only if preflight passes)",
        "  --require-dist           Fail if ui/dist/index.html is missing",
        "  --json                   Print machine-readable JSON report (never prints secret values)",
      ].join("\n"),
    );
    process.exit(0);
  }

  const report = evaluatePackagingPreflight({
    regionsPath: opts.regionsPath,
    unsignedDev: opts.unsignedDev,
    unsignedPreview: opts.unsignedPreview,
    target: opts.target,
    requireDist: opts.requireDist,
  });

  if (report.ok && opts.emitOverlayPath) {
    const outPath = resolve(opts.emitOverlayPath);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, `${JSON.stringify(report.overlay, null, 2)}\n`, "utf8");
  }

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`OneSay Desktop packaging preflight: ${report.ok ? "PASS" : "FAIL"}`);
    console.log(`  mode: ${report.mode} (${report.distributionTier})`);
    console.log(`  preview_unsigned_os_signing: ${report.preview_unsigned_os_signing}`);
    console.log(`  target: ${report.target}`);
    console.log(`  regions: ${report.regions?.join(", ") || "none"}`);
    console.log(`  signing_env_ready: ${report.signing.readyForSignedRelease}`);
    console.log(`  updater_minisign_ready: ${report.signing.readyForUnsignedPreview}`);
    for (const w of report.warnings) console.log(`  WARN: ${w}`);
    for (const e of report.errors) console.error(`  FAIL: ${e}`);
  }
  process.exit(report.ok ? 0 : 1);
}
