#!/usr/bin/env node
// Deterministic 4-OS release checksum, Tauri v2 updater manifest (`latest.json`), and
// normalized asset catalog (`release-assets.json`) builder for OneSay Desktop.
//
// Zero external dependencies (pure Node built-ins) so this script runs as it is on every release host and in the public export.
//
// Version contract:
// - Git Tag / GitHub Release carry the full SemVer release identifier (e.g. `v0.1.0-preview.1`).
// - Desktop installers, Tauri bundle config, Cargo manifest/lockfile, and `latest.json.version`
//   use the pure 3-part numeric `bundleVersion` (e.g. `0.1.0`) so Windows WiX MSI builds succeed
//   and installed clients compare identically against `latest.json` without update loops.
// - `latest.json.notes` carries the full release tag (`OneSay Desktop Public Preview v0.1.0-preview.1`),
//   and `release-assets.json` records `release_tag`, `display_version`, and `bundle_version`.
// - OS signing gate (DR-576): a stable release needs `--os-signature-receipts <dir>` with a matching
//   verify-os-signatures.mjs receipt per OS-signed platform; `release-assets.json.os_signing` records the result.
// - Repository and release base URL are fully parameterized; zero hardcoded regions, hosts,
//   credentials, or private environment endpoints.

import { createHash } from "node:crypto";
import { copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { basename, isAbsolute, join, relative, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import {
  isCloudMetadataHostName,
  isReservedHostName,
} from "../ui/ssrf-reserved-hosts.generated.mjs";

export const DEFAULT_PUBLIC_REPO = "OneSay-AI/onesay-desktop";
export const REQUIRED_PLATFORMS = Object.freeze([
  "windows-x86_64",
  "darwin-aarch64",
  "darwin-x86_64",
  "linux-x86_64",
]);

export const REQUIRED_PLATFORM_ARTIFACTS = Object.freeze({
  "windows-x86_64": Object.freeze({
    requiredInstallers: Object.freeze(["nsis", "msi"]),
    requiredSignedUpdater: Object.freeze(["nsis"]),
  }),
  "darwin-aarch64": Object.freeze({
    requiredInstallers: Object.freeze(["dmg"]),
    requiredSignedUpdater: Object.freeze(["app-tar-gz"]),
  }),
  "darwin-x86_64": Object.freeze({
    requiredInstallers: Object.freeze(["dmg"]),
    requiredSignedUpdater: Object.freeze(["app-tar-gz"]),
  }),
  "linux-x86_64": Object.freeze({
    requiredInstallers: Object.freeze(["appimage", "deb"]),
    requiredSignedUpdater: Object.freeze(["appimage"]),
  }),
});

// First Tauri CLI release that records the app version in the trusted comment of updater
// signatures ("Record the app version in the trusted comment of updater signatures", tauri-cli
// 2.12.0, 2026-09-26); the desktop updater requires it (`requireSignedVersion`).
export const MIN_SIGNED_VERSION_TAURI_CLI = "2.12.0";

export const GENERATED_MANIFEST_FILES = Object.freeze([
  "SHA256SUMS.txt",
  "latest.json",
  "release-assets.json",
]);

const GENERATED_MANIFEST_SET = new Set(GENERATED_MANIFEST_FILES);

// DR-576 (desktop OS signing gate): a stable release is built only from artifacts whose OS code signatures were verified on their own
// platform by tools/desktop/verify-os-signatures.mjs (signtool + Get-AuthenticodeSignature on Windows; codesign, spctl and stapler on
// macOS). Each verification writes one receipt per platform (`<platform>.os-signature-receipt.json`) naming every OS-signed artifact's
// SHA-256 and the checks that passed; --os-signature-receipts <dir> hands them to this tool, which refuses a stable (non-prerelease)
// release without a matching receipt for every OS-signed platform it publishes, and checks any receipts given for a preview.
export const OS_SIGNATURE_RECEIPT_KIND = "onesay-desktop-os-signature-receipt";
export const OS_SIGNATURE_RECEIPT_SUFFIX = ".os-signature-receipt.json";
export const OS_SIGNED_PLATFORMS = Object.freeze(["windows-x86_64", "darwin-aarch64", "darwin-x86_64"]);
// DR-576 r2: no check names an expected signer (EVSign's certificates rotate); each receipt file records its signer, which is never compared.
const AUTHENTICODE_CHECKS = Object.freeze(["signtool-verify", "authenticode-valid", "authenticode-timestamp", "authenticode-code-signing"]);
export const REQUIRED_OS_SIGNATURE_CHECKS = Object.freeze({
  nsis: AUTHENTICODE_CHECKS,
  msi: AUTHENTICODE_CHECKS,
  // The DMG's own .app, read-only mounted, gets the updater .app's checks.
  dmg: Object.freeze(["codesign-verify", "spctl-open-notarized", "stapler-validate", "dmg-app-codesign-entitlements"]),
  "app-tar-gz": Object.freeze([
    "codesign-verify-deep",
    "codesign-hardened-runtime",
    "codesign-entitlements",
    "spctl-exec-notarized",
    "stapler-validate",
  ]),
});
const RECEIPT_MAX_BYTES = 256 * 1024;

export function osSignatureReceiptFileName(platform) {
  if (!OS_SIGNED_PLATFORMS.includes(platform)) {
    throw new Error(`no OS code signature receipt exists for platform '${platform}' (OS-signed: ${OS_SIGNED_PLATFORMS.join(", ")})`);
  }
  return `${platform}${OS_SIGNATURE_RECEIPT_SUFFIX}`;
}

/**
 * Reads `<platform>.os-signature-receipt.json` files from a real directory (no symlinks, no other files).
 * Returns a Map platform -> { receipt, sha256, filename }.
 */
export function readOsSignatureReceipts(receiptsDir) {
  const rootDir = resolve(receiptsDir);
  const rootStat = lstatIfExists(rootDir);
  if (!rootStat || rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error(`--os-signature-receipts must be a real directory (not a symlink): ${rootDir}`);
  }
  const receipts = new Map();
  for (const entryName of readdirSync(rootDir).sort(asciiCompare)) {
    const fullPath = join(rootDir, entryName);
    const info = lstatSync(fullPath);
    if (info.isSymbolicLink() || !info.isFile()) {
      throw new Error(`OS signature receipts directory holds a non-regular entry: ${entryName}`);
    }
    if (!entryName.endsWith(OS_SIGNATURE_RECEIPT_SUFFIX)) {
      throw new Error(`OS signature receipts directory holds an unexpected file: ${entryName}`);
    }
    const platform = entryName.slice(0, -OS_SIGNATURE_RECEIPT_SUFFIX.length);
    if (!OS_SIGNED_PLATFORMS.includes(platform)) {
      throw new Error(`OS signature receipt for an unknown platform: ${entryName}`);
    }
    if (info.size === 0 || info.size > RECEIPT_MAX_BYTES) {
      throw new Error(`OS signature receipt ${entryName} must be 1..${RECEIPT_MAX_BYTES} bytes`);
    }
    const bytes = readFileSync(fullPath);
    let receipt;
    try {
      receipt = JSON.parse(bytes.toString("utf8"));
    } catch {
      throw new Error(`OS signature receipt ${entryName} is not valid JSON`);
    }
    receipts.set(platform, { receipt, sha256: sha256Hex(bytes), filename: entryName });
  }
  return receipts;
}

/**
 * Checks one platform's receipt against that platform's OS-signed artifacts of this release (every non-signature artifact): the same
 * bundle version, every artifact covered with its exact SHA-256 and size, every required check of its kind passed, no other file.
 */
export function assertOsSignatureReceipt(receipt, { platform, bundleVersion, items }) {
  const label = `OS signature receipt for '${platform}'`;
  if (receipt === null || typeof receipt !== "object" || Array.isArray(receipt)) throw new Error(`${label} must be a JSON object`);
  if (receipt.schema_version !== 1) throw new Error(`${label} has an unsupported schema_version`);
  if (receipt.kind !== OS_SIGNATURE_RECEIPT_KIND) throw new Error(`${label} has kind ${JSON.stringify(receipt.kind)}, not ${OS_SIGNATURE_RECEIPT_KIND}`);
  if (receipt.platform !== platform) throw new Error(`${label} names platform ${JSON.stringify(receipt.platform)}`);
  if (receipt.bundle_version !== bundleVersion) {
    throw new Error(`${label} was verified for bundle_version ${JSON.stringify(receipt.bundle_version)}, not ${bundleVersion}`);
  }
  if (typeof receipt.verified_at !== "string" || Number.isNaN(Date.parse(receipt.verified_at))) {
    throw new Error(`${label} has no valid verified_at`);
  }
  if (!Array.isArray(receipt.files)) throw new Error(`${label} has no files list`);
  const byName = new Map();
  const signers = new Set();
  for (const entry of receipt.files) {
    if (!entry || typeof entry.filename !== "string" || byName.has(entry.filename)) {
      throw new Error(`${label} has a malformed or duplicate file entry`);
    }
    // The signer is recorded, never a pass condition (DR-576 r2): it may be absent or empty, but when present it is text.
    if (entry.signer !== undefined && typeof entry.signer !== "string") {
      throw new Error(`${label}: ${entry.filename} records a signer that is not text`);
    }
    if (typeof entry.signer === "string" && entry.signer.trim()) signers.add(entry.signer.trim());
    byName.set(entry.filename, entry);
  }
  const expected = new Set();
  for (const item of items) {
    expected.add(item.filename);
    const required = REQUIRED_OS_SIGNATURE_CHECKS[item.kind];
    if (!required) throw new Error(`${label}: no OS signature check is defined for artifact kind '${item.kind}' (${item.filename})`);
    const entry = byName.get(item.filename);
    if (!entry) throw new Error(`${label}: ${item.filename} is not covered by the receipt`);
    if (entry.kind !== item.kind) throw new Error(`${label}: ${item.filename} is recorded as kind ${JSON.stringify(entry.kind)}`);
    if (entry.sha256 !== item.sha256 || entry.size_bytes !== item.sizeBytes) {
      throw new Error(`${label}: ${item.filename} sha256/size differ from the verified artifact (re-verify the published bytes)`);
    }
    const checks = Array.isArray(entry.checks) ? entry.checks : [];
    const missing = required.filter((check) => !checks.includes(check));
    if (missing.length > 0) throw new Error(`${label}: ${item.filename} lacks the passed check(s) ${missing.join(", ")}`);
  }
  for (const name of byName.keys()) {
    if (!expected.has(name)) throw new Error(`${label}: ${name} is not part of this release (a stale receipt)`);
  }
  return { signers: [...signers].sort(asciiCompare), verified_at: receipt.verified_at };
}

const SEMVER_PATTERN =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/u;

const RELEASE_TAG_PATTERN =
  /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/u;

const REPO_SLUG_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
const SOURCE_SHA_PATTERN = /^[0-9a-f]{40}$/u;
const IPV4_PATTERN = /^\d{1,3}(?:\.\d{1,3}){3}$/u;
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/u;
const LEGACY_DOMAIN_LABEL = "onesay";
const LEGACY_TLD_LABEL = "io";
const FORBIDDEN_TOKEN_PREFIX = ["sk", "sp", ""].join("-");
const PEM_BEGIN_REGEX = new RegExp(["-----BE", "GIN\\b"].join(""), "iu");
const MINISIGN_SECRET_REGEX = /untrusted\s+comment:\s*minisign\s+(?:encrypted\s+)?secret/iu;

const PLATFORM_META = Object.freeze({
  "windows-x86_64": Object.freeze({ os: "windows", arch: "x86_64" }),
  "darwin-aarch64": Object.freeze({ os: "darwin", arch: "aarch64" }),
  "darwin-x86_64": Object.freeze({ os: "darwin", arch: "x86_64" }),
  "linux-x86_64": Object.freeze({ os: "linux", arch: "x86_64" }),
});

function asciiCompare(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function isValidSemver(value) {
  return typeof value === "string" && SEMVER_PATTERN.test(value);
}

/**
 * Extracts the pure 3-part numeric bundle version (`X.Y.Z`) from a valid SemVer 2.0 string
 * (stripping any `-prerelease` or `+build` metadata so Windows WiX MSI, Cargo, Tauri config,
 * and `latest.json` share one exact numeric version).
 */
export function extractBundleVersion(semver) {
  const clean = String(semver ?? "").trim();
  const match = SEMVER_PATTERN.exec(clean);
  if (!match) {
    throw new Error(`cannot extract bundle version from invalid SemVer: ${JSON.stringify(semver)}`);
  }
  return `${match[1]}.${match[2]}.${match[3]}`;
}

export function isPrereleaseVersion(versionOrTag) {
  const raw = String(versionOrTag ?? "").trim().replace(/^v/u, "");
  const match = SEMVER_PATTERN.exec(raw);
  if (!match) return false;
  return Boolean(match[4]);
}

// DR-579 (desktop-version-must-increase; Owner decision 2026-12-22 D-V1): an installed client offers an update only for a higher numeric
// bundle version, and the bundle version strips the prerelease suffix, so every public release needs a new, higher X.Y.Z. The ledger
// (apps/agent-desktop/config/published-releases.json; config/published-releases.json in the public export) lists every public release,
// oldest first; the five previews before DR-579 share 0.1.0 and are marked legacy_same_bundle_version.
const PUBLISHED_RELEASE_KEYS = new Set(["release_tag", "bundle_version", "channel", "published_at", "legacy_same_bundle_version"]);
const LEGACY_SAME_BUNDLE_BEFORE = "2026-12-22T00:00:00Z";
const ISO_UTC_SECONDS_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/u;
const PUBLISHED_LEDGER_MAX_BYTES = 1024 * 1024;

/** Compares two numeric X.Y.Z bundle versions (numerically, not lexically): negative, 0 or positive. */
export function compareBundleVersions(a, b) {
  const pa = extractBundleVersion(a).split(".").map(Number);
  const pb = extractBundleVersion(b).split(".").map(Number);
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

/** Parses and checks the published-releases ledger text; returns its releases (oldest first). */
export function parsePublishedReleases(jsonText, label = "published releases") {
  let doc;
  try {
    doc = JSON.parse(String(jsonText));
  } catch {
    throw new Error(`${label}: not valid JSON`);
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc) || doc.schema_version !== 1) {
    throw new Error(`${label}: schema_version must be 1`);
  }
  if (!Array.isArray(doc.releases)) throw new Error(`${label}: releases must be an array`);
  const seen = new Set();
  let maxBundle = null;
  let lastPublishedAt = null;
  const releases = [];
  for (const [index, release] of doc.releases.entries()) {
    const where = `${label}: releases[${index}]`;
    if (!release || typeof release !== "object" || Array.isArray(release)) throw new Error(`${where} must be an object`);
    const unknown = Object.keys(release).find((key) => !PUBLISHED_RELEASE_KEYS.has(key));
    if (unknown !== undefined) throw new Error(`${where} has unknown key ${JSON.stringify(unknown)}`);
    const tag = release.release_tag;
    if (typeof tag !== "string" || !RELEASE_TAG_PATTERN.test(tag)) throw new Error(`${where}.release_tag must look like vX.Y.Z[-pre]`);
    if (seen.has(tag)) throw new Error(`${where}: ${tag} is listed twice`);
    seen.add(tag);
    if (release.bundle_version !== extractBundleVersion(tag.slice(1))) {
      throw new Error(`${where}.bundle_version must be ${extractBundleVersion(tag.slice(1))} (the numeric part of ${tag})`);
    }
    const expectedChannel = isPrereleaseVersion(tag) ? "preview" : "stable";
    if (release.channel !== expectedChannel) throw new Error(`${where}.channel must be ${expectedChannel} for ${tag}`);
    if (typeof release.published_at !== "string" || !ISO_UTC_SECONDS_PATTERN.test(release.published_at) || Number.isNaN(Date.parse(release.published_at))) {
      throw new Error(`${where}.published_at must be an ISO-8601 UTC time ending in Z`);
    }
    if (lastPublishedAt !== null && Date.parse(release.published_at) < Date.parse(lastPublishedAt)) {
      throw new Error(`${where}: the ledger lists releases oldest first (${release.published_at} is before ${lastPublishedAt})`);
    }
    const legacy = release.legacy_same_bundle_version;
    if (legacy !== undefined) {
      if (legacy !== true || Date.parse(release.published_at) >= Date.parse(LEGACY_SAME_BUNDLE_BEFORE)) {
        throw new Error(`${where}: legacy_same_bundle_version marks only the previews published before DR-579 (${LEGACY_SAME_BUNDLE_BEFORE})`);
      }
      if (maxBundle !== null && compareBundleVersions(release.bundle_version, maxBundle) !== 0) {
        throw new Error(`${where}: a legacy entry repeats the previous bundle version ${maxBundle}`);
      }
    } else if (maxBundle !== null && compareBundleVersions(release.bundle_version, maxBundle) <= 0) {
      throw new Error(`${where}: ${tag} (bundle ${release.bundle_version}) must be above every earlier bundle version (${maxBundle})`);
    }
    if (maxBundle === null || compareBundleVersions(release.bundle_version, maxBundle) > 0) maxBundle = release.bundle_version;
    lastPublishedAt = release.published_at;
    releases.push(Object.freeze({ ...release }));
  }
  return Object.freeze(releases);
}

export function readPublishedReleases(ledgerPath) {
  const resolved = resolve(ledgerPath);
  const info = lstatIfExists(resolved);
  if (!info || info.isSymbolicLink() || !info.isFile()) throw new Error(`published releases ledger must be a regular file: ${resolved}`);
  if (info.size === 0 || info.size > PUBLISHED_LEDGER_MAX_BYTES) throw new Error(`published releases ledger must be 1..${PUBLISHED_LEDGER_MAX_BYTES} bytes`);
  return parsePublishedReleases(readFileSync(resolved, "utf8"), basename(resolved));
}

// DR-579: the ledger is kept by hand, so the release also reads GitHub's real list
// (`gh release list -R <repo> --json tagName,isPrerelease,isDraft,publishedAt --limit 1000`, captured read-only right before
// publishing) and refuses a ledger that differs from it.
const PUBLISHED_LIVE_MAX_BYTES = 4 * 1024 * 1024;

/** Parses the JSON array `gh release list --json tagName,isPrerelease,isDraft,publishedAt` prints. */
export function parsePublishedLive(jsonText, label = "the live release list") {
  let doc;
  try {
    doc = JSON.parse(String(jsonText));
  } catch {
    throw new Error(`${label}: not valid JSON`);
  }
  if (!Array.isArray(doc)) throw new Error(`${label}: must be the JSON array \`gh release list --json tagName,isPrerelease,isDraft,publishedAt\` prints`);
  return Object.freeze(
    doc.map((release, index) => {
      if (!release || typeof release !== "object" || typeof release.tagName !== "string" || typeof release.isPrerelease !== "boolean" || typeof release.isDraft !== "boolean") {
        throw new Error(`${label}[${index}] needs tagName, isPrerelease and isDraft`);
      }
      return Object.freeze({ tagName: release.tagName, isPrerelease: release.isPrerelease, isDraft: release.isDraft });
    }),
  );
}

export function readPublishedLive(livePath) {
  const resolved = resolve(livePath);
  const info = lstatIfExists(resolved);
  if (!info || info.isSymbolicLink() || !info.isFile()) throw new Error(`the live release list must be a regular file: ${resolved}`);
  if (info.size === 0 || info.size > PUBLISHED_LIVE_MAX_BYTES) throw new Error(`the live release list must be 1..${PUBLISHED_LIVE_MAX_BYTES} bytes`);
  return parsePublishedLive(readFileSync(resolved, "utf8"), basename(resolved));
}

/**
 * Refuses a ledger that differs from the releases published on GitHub: every published (non-draft) release must be in the ledger with
 * its channel, and every ledger entry must be published. A missed append, or a release cut from a commit whose ledger lacks an earlier
 * one, then stops the build instead of reusing a published bundle version.
 */
export function assertLedgerMatchesPublished(ledgerReleases, liveReleases) {
  const published = liveReleases.filter((release) => !release.isDraft);
  const ledger = new Map(ledgerReleases.map((release) => [release.release_tag, release]));
  for (const release of published) {
    const entry = ledger.get(release.tagName);
    if (!entry) {
      throw new Error(`release ${release.tagName} is published but not in the ledger (config/published-releases.json): append it before the next release, or delete the stray release if the ledger cannot hold its tag`);
    }
    const channel = release.isPrerelease ? "preview" : "stable";
    if (entry.channel !== channel) throw new Error(`release ${release.tagName} is published as a ${channel} release, but the ledger says ${entry.channel}`);
  }
  const live = new Set(published.map((release) => release.tagName));
  for (const entry of ledgerReleases) {
    if (!live.has(entry.release_tag)) throw new Error(`the ledger lists ${entry.release_tag}, which is not a published release`);
  }
  return true;
}

// The Windows Installer's ProductVersion ceiling (major.minor.build: 255.255.65535); a bundle version above it cannot build an MSI.
const MSI_VERSION_CEILING = Object.freeze([255, 255, 65535]);

/**
 * Refuses a release whose tag is already published or whose bundle version is not above every published bundle version.
 */
export function assertNextBundleVersion(displayVersion, releases) {
  const version = String(displayVersion ?? "").trim();
  if (!isValidSemver(version)) throw new Error(`invalid release version ${JSON.stringify(displayVersion)}`);
  const tag = `v${version}`;
  if (releases.some((release) => release.release_tag === tag)) {
    throw new Error(`release ${tag} is already published (config/published-releases.json); take the next version`);
  }
  const bundle = extractBundleVersion(version);
  // The MSI's ProductVersion ceiling.
  if (bundle.split(".").map(Number).some((part, index) => part > MSI_VERSION_CEILING[index])) {
    throw new Error(`bundle version ${bundle} is above the Windows Installer ceiling ${MSI_VERSION_CEILING.join(".")} (major.minor.build)`);
  }
  const max = releases.reduce((acc, release) => (acc === null || compareBundleVersions(release.bundle_version, acc) > 0 ? release.bundle_version : acc), null);
  if (max !== null && compareBundleVersions(bundle, max) <= 0) {
    throw new Error(
      `bundle version ${bundle} of ${version} must be above every published bundle version (${max}): an installed client offers an ` +
        "update only for a higher version, and the prerelease suffix is not part of the bundle version; take the next X.Y.Z",
    );
  }
  return bundle;
}

/**
 * Returns the canonical 4-OS asset filename map for a given 3-part numeric `bundleVersion`.
 */
export function canonicalReleaseAssetNames(bundleVersion) {
  const v = extractBundleVersion(bundleVersion);
  return Object.freeze({
    "darwin-aarch64": Object.freeze({
      dmg: `OneSay.Desktop_${v}_aarch64.dmg`,
      updater: `OneSay.Desktop_${v}_darwin-aarch64.app.tar.gz`,
      updaterSig: `OneSay.Desktop_${v}_darwin-aarch64.app.tar.gz.sig`,
    }),
    "darwin-x86_64": Object.freeze({
      dmg: `OneSay.Desktop_${v}_x64.dmg`,
      updater: `OneSay.Desktop_${v}_darwin-x64.app.tar.gz`,
      updaterSig: `OneSay.Desktop_${v}_darwin-x64.app.tar.gz.sig`,
    }),
    "windows-x86_64": Object.freeze({
      nsis: `OneSay.Desktop_${v}_x64-setup.exe`,
      nsisSig: `OneSay.Desktop_${v}_x64-setup.exe.sig`,
      msi: `OneSay.Desktop_${v}_x64_en-US.msi`,
    }),
    "linux-x86_64": Object.freeze({
      appimage: `OneSay.Desktop_${v}_amd64.AppImage`,
      appimageSig: `OneSay.Desktop_${v}_amd64.AppImage.sig`,
      deb: `OneSay.Desktop_${v}_amd64.deb`,
    }),
  });
}

function isLegacyForbiddenHost(hostname) {
  const labels = String(hostname ?? "").trim().replace(/\.+$/u, "").toLowerCase().split(".").filter(Boolean);
  return (
    labels.length >= 2 &&
    labels[labels.length - 2] === LEGACY_DOMAIN_LABEL &&
    labels[labels.length - 1] === LEGACY_TLD_LABEL
  );
}

export function validateBaseUrl(rawUrl) {
  const rawTrimmed = String(rawUrl ?? "").trim();
  if (!rawTrimmed) {
    throw new Error("base URL must not be empty");
  }
  if (rawTrimmed.includes("?") || rawTrimmed.includes("#")) {
    throw new Error(`base URL must not contain query or hash fragments: ${rawUrl}`);
  }
  if (rawTrimmed.toLowerCase().includes(FORBIDDEN_TOKEN_PREFIX)) {
    throw new Error("base URL contains forbidden personal token prefix");
  }

  // Check raw path traversal before URL normalization collapses `..` segments.
  const schemeSplit = rawTrimmed.indexOf("://");
  const afterScheme = schemeSplit >= 0 ? rawTrimmed.slice(schemeSplit + 3) : rawTrimmed;
  const slashIdx = afterScheme.indexOf("/");
  const rawPath = slashIdx >= 0 ? afterScheme.slice(slashIdx) : "";
  if (
    /(?:^|\/)\.\.(?:\/|$)/u.test(rawPath) ||
    /%2e%2e/iu.test(rawPath) ||
    rawPath.includes("\\")
  ) {
    throw new Error(`base URL path must not contain traversal segments: ${rawUrl}`);
  }

  const trimmed = rawTrimmed.replace(/\/+$/u, "");
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`invalid base URL: ${rawUrl}`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`base URL must use https:// scheme, got ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("base URL must not embed credentials");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("base URL must not contain query or hash fragments");
  }
  const host = parsed.hostname.toLowerCase().replace(/\.+$/u, "");
  if (!host || IPV4_PATTERN.test(host) || host.includes(":")) {
    throw new Error(`base URL must use a DNS domain name, got '${host}'`);
  }
  if (
    isReservedHostName(host) ||
    isCloudMetadataHostName(host) ||
    host === "invalid" ||
    host.endsWith(".invalid")
  ) {
    throw new Error(`base URL must not use a local, loopback, or .invalid placeholder host: ${host}`);
  }
  if (isLegacyForbiddenHost(host)) {
    throw new Error(`base URL uses permanently forbidden legacy domain: ${host}`);
  }
  return trimmed;
}

export function assertSafeFilename(name) {
  if (typeof name !== "string" || !name || name.trim() !== name) {
    throw new Error(`invalid artifact filename: ${JSON.stringify(name)}`);
  }
  if (name === "." || name === ".." || name.includes("..") || name.includes("/") || name.includes("\\")) {
    throw new Error(`path traversal or separator forbidden in artifact filename: ${JSON.stringify(name)}`);
  }
  if (name.startsWith(".")) {
    throw new Error(`hidden dotfile forbidden in release artifacts: ${JSON.stringify(name)}`);
  }
  for (const ch of name) {
    const code = ch.codePointAt(0);
    if (code < 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) {
      throw new Error(`control character forbidden in artifact filename: ${JSON.stringify(name)}`);
    }
  }
  if (basename(name) !== name) {
    throw new Error(`non-basename artifact filename forbidden: ${JSON.stringify(name)}`);
  }
  return name;
}

function assertPathWithin(rootDir, candidatePath, label = "path") {
  const resolvedRoot = resolve(rootDir);
  const resolvedCandidate = resolve(candidatePath);
  const rel = relative(resolvedRoot, resolvedCandidate);
  if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) {
    throw new Error(`${label} escapes root directory: ${candidatePath}`);
  }
  return { resolvedCandidate, rel: rel.replaceAll("\\", "/") };
}

function lstatIfExists(targetPath) {
  try {
    return lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === "ENOENT") return null;
    throw err;
  }
}

function ensureSafeRealDirectory(dirPath, label) {
  const resolvedDir = resolve(dirPath);
  const info = lstatIfExists(resolvedDir);
  if (info) {
    if (info.isSymbolicLink()) {
      throw new Error(`${label} must not be a symbolic link: ${resolvedDir}`);
    }
    if (!info.isDirectory()) {
      throw new Error(`${label} must be a directory: ${resolvedDir}`);
    }
  } else {
    mkdirSync(resolvedDir, { recursive: true });
    const createdInfo = lstatSync(resolvedDir);
    if (createdInfo.isSymbolicLink() || !createdInfo.isDirectory()) {
      throw new Error(`${label} resolved to a symbolic link or non-directory: ${resolvedDir}`);
    }
  }
  return resolvedDir;
}

function assertNotSymlinkFile(filePath, label) {
  const info = lstatIfExists(filePath);
  if (info && info.isSymbolicLink()) {
    throw new Error(`${label} must not be a symbolic link: ${filePath}`);
  }
}

function resolveDarwinPlatform(filename, hint = "") {
  const combined = `${filename} ${hint}`.toLowerCase();
  const isArm = /(?:^|[^a-z0-9])(aarch64|arm64)(?:$|[^a-z0-9])/u.test(combined);
  const isX64 = /(?:^|[^a-z0-9])(x86_64|x64|amd64|intel)(?:$|[^a-z0-9])/u.test(combined);
  if (isArm && !isX64) return "darwin-aarch64";
  if (isX64 && !isArm) return "darwin-x86_64";
  throw new Error(
    `ambiguous macOS architecture for artifact '${filename}' (hint='${hint}'): include darwin-aarch64/aarch64/arm64 or darwin-x64/x64/x86_64 in filename or parent directory`,
  );
}

/**
 * Classifies one release artifact filename into platform, role, kind, and updater priority.
 */
export function classifyReleaseArtifact(filename, parentDirHint = "") {
  assertSafeFilename(filename);

  if (filename.endsWith(".sig")) {
    const targetFilename = filename.slice(0, -4);
    if (!targetFilename) {
      throw new Error(`invalid empty signature target filename: ${filename}`);
    }
    const targetMeta = classifyReleaseArtifact(targetFilename, parentDirHint);
    return {
      filename,
      platform: targetMeta.platform,
      role: "signature",
      kind: `${targetMeta.kind}-sig`,
      isSignature: true,
      targetFilename,
      updaterEligible: false,
      updaterPriority: Number.POSITIVE_INFINITY,
    };
  }

  const lower = filename.toLowerCase();

  // Windows artifacts
  if (lower.endsWith(".exe")) {
    return {
      filename,
      platform: "windows-x86_64",
      role: "installer",
      kind: "nsis",
      isSignature: false,
      targetFilename: null,
      updaterEligible: true,
      updaterPriority: 1,
    };
  }
  if (lower.endsWith(".nsis.zip")) {
    return {
      filename,
      platform: "windows-x86_64",
      role: "updater",
      kind: "nsis-zip",
      isSignature: false,
      targetFilename: null,
      updaterEligible: true,
      updaterPriority: 2,
    };
  }
  if (lower.endsWith(".msi")) {
    return {
      filename,
      platform: "windows-x86_64",
      role: "installer",
      kind: "msi",
      isSignature: false,
      targetFilename: null,
      updaterEligible: true,
      updaterPriority: 3,
    };
  }
  if (lower.endsWith(".msi.zip")) {
    return {
      filename,
      platform: "windows-x86_64",
      role: "updater",
      kind: "msi-zip",
      isSignature: false,
      targetFilename: null,
      updaterEligible: true,
      updaterPriority: 4,
    };
  }

  // macOS artifacts
  if (lower.endsWith(".app.tar.gz")) {
    return {
      filename,
      platform: resolveDarwinPlatform(filename, parentDirHint),
      role: "updater",
      kind: "app-tar-gz",
      isSignature: false,
      targetFilename: null,
      updaterEligible: true,
      updaterPriority: 1,
    };
  }
  if (lower.endsWith(".dmg")) {
    return {
      filename,
      platform: resolveDarwinPlatform(filename, parentDirHint),
      role: "installer",
      kind: "dmg",
      isSignature: false,
      targetFilename: null,
      updaterEligible: false,
      updaterPriority: Number.POSITIVE_INFINITY,
    };
  }

  // Linux artifacts
  if (lower.endsWith(".appimage")) {
    return {
      filename,
      platform: "linux-x86_64",
      role: "installer",
      kind: "appimage",
      isSignature: false,
      targetFilename: null,
      updaterEligible: true,
      updaterPriority: 1,
    };
  }
  if (lower.endsWith(".appimage.tar.gz")) {
    return {
      filename,
      platform: "linux-x86_64",
      role: "updater",
      kind: "appimage-tar-gz",
      isSignature: false,
      targetFilename: null,
      updaterEligible: true,
      updaterPriority: 2,
    };
  }
  if (lower.endsWith(".deb")) {
    return {
      filename,
      platform: "linux-x86_64",
      role: "installer",
      kind: "deb",
      isSignature: false,
      targetFilename: null,
      updaterEligible: false,
      updaterPriority: Number.POSITIVE_INFINITY,
    };
  }
  if (lower.endsWith(".rpm")) {
    return {
      filename,
      platform: "linux-x86_64",
      role: "installer",
      kind: "rpm",
      isSignature: false,
      targetFilename: null,
      updaterEligible: false,
      updaterPriority: Number.POSITIVE_INFINITY,
    };
  }

  throw new Error(`unrecognized release artifact file (blocked fail-closed): ${filename}`);
}

function sha256Hex(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

/**
 * Strictly validates a Tauri v2 detached `.sig` file:
 * - Valid UTF-8, non-empty, no illegal control characters.
 * - Rejects PEM headers or minisign secret key material (both raw and Base64-decoded).
 * - Enforces valid Base64 structure (`^[A-Za-z0-9+/]+={0,2}$`, length >= 16 and divisible by 4).
 */
export function validateSignatureText(rawBytes, filename) {
  const bytes = Buffer.isBuffer(rawBytes) ? rawBytes : Buffer.from(String(rawBytes ?? ""), "utf8");
  const text = bytes.toString("utf8");
  if (Buffer.compare(Buffer.from(text, "utf8"), bytes) !== 0) {
    throw new Error(`signature file '${filename}' is not valid UTF-8`);
  }
  const trimmed = text.trim();
  if (!trimmed) {
    throw new Error(`signature file '${filename}' is empty`);
  }
  for (const ch of trimmed) {
    const code = ch.codePointAt(0);
    if ((code < 0x20 && ch !== "\r" && ch !== "\n") || code === 0x7f) {
      throw new Error(`signature file '${filename}' contains illegal control characters`);
    }
  }
  if (PEM_BEGIN_REGEX.test(trimmed) || MINISIGN_SECRET_REGEX.test(trimmed)) {
    throw new Error(`signature file '${filename}' contains private/secret key material (blocked fail-closed)`);
  }
  const compact = trimmed.replace(/[\r\n]+/gu, "");
  if (compact.length < 16 || compact.length % 4 !== 0 || !BASE64_PATTERN.test(compact)) {
    throw new Error(`signature file '${filename}' is not valid Base64 minisign signature data`);
  }
  const decoded = Buffer.from(compact, "base64").toString("utf8");
  if (PEM_BEGIN_REGEX.test(decoded) || MINISIGN_SECRET_REGEX.test(decoded)) {
    throw new Error(`signature file '${filename}' decodes to private/secret key material (blocked fail-closed)`);
  }
  return compact;
}

/**
 * Reads the version a Tauri updater signature was signed for: the `version:` field of the
 * minisign trusted comment (tab-separated `key:value` pairs such as
 * `timestamp:1700000000\tfile:app.tar.gz\tversion:1.2.3`), which Tauri CLI >= 2.12.0 writes from
 * the app version and the stock updater reads (`tauri-plugin-updater` `signed_version`). Returns
 * `null` when the signature carries no trusted comment or no version (older CLI releases).
 */
export function readSignedVersion(signatureCompactBase64) {
  const decoded = Buffer.from(String(signatureCompactBase64 ?? ""), "base64").toString("utf8");
  const trustedLine = decoded.split(/\r?\n/u).find((line) => line.startsWith("trusted comment:"));
  if (!trustedLine) {
    return null;
  }
  for (const field of trustedLine.slice("trusted comment:".length).trim().split("\t")) {
    if (field.startsWith("version:")) {
      return field.slice("version:".length);
    }
  }
  return null;
}

/**
 * Fails closed unless an updater signature is signed for exactly `bundleVersion`, the version
 * `latest.json` announces. Installed clients run the stock updater with `requireSignedVersion`
 * and refuse anything else, so a release that would not pass is never published.
 */
export function assertSignedForVersion(signatureCompactBase64, bundleVersion, filename) {
  const signed = readSignedVersion(signatureCompactBase64);
  if (signed === null || signed.replace(/^v+/u, "") !== bundleVersion) {
    throw new Error(
      `updater signature '${filename}' is signed for version ${JSON.stringify(signed)} but latest.json announces ` +
        `'${bundleVersion}': build with Tauri CLI >= ${MIN_SIGNED_VERSION_TAURI_CLI} (it records the app version in ` +
        "the signature) from a tree whose tauri.conf.json version is the bundle version",
    );
  }
  return signed;
}

/**
 * Recursively collects release artifacts from `artifactsDir` while strictly refusing symlinks,
 * path traversal, duplicate flat asset names, empty files, and unrecognized artifacts.
 */
export function collectArtifacts(artifactsDir, { maxDepth = 3 } = {}) {
  const rootDir = resolve(artifactsDir);
  const rootStat = lstatIfExists(rootDir);
  if (!rootStat) {
    throw new Error(`artifacts directory does not exist: ${rootDir}`);
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error(`artifacts directory must be a real directory (not a symlink): ${rootDir}`);
  }

  const collected = [];
  const seenFilenames = new Map();

  function walk(currentDir, depth, dirHint) {
    if (depth > maxDepth) {
      throw new Error(`artifacts directory nesting exceeds max depth (${maxDepth}): ${currentDir}`);
    }
    const entries = readdirSync(currentDir).sort(asciiCompare);
    for (const entryName of entries) {
      if (depth === 0 && GENERATED_MANIFEST_SET.has(entryName)) {
        continue;
      }
      if (entryName.includes("..") || entryName.includes("/") || entryName.includes("\\")) {
        throw new Error(`unsafe entry name in artifacts directory: ${JSON.stringify(entryName)}`);
      }
      const fullPath = join(currentDir, entryName);
      assertPathWithin(rootDir, fullPath, "artifact entry");
      const info = lstatSync(fullPath);
      if (info.isSymbolicLink()) {
        throw new Error(`symlink forbidden inside artifacts directory: ${relative(rootDir, fullPath)}`);
      }
      if (info.isDirectory()) {
        if (entryName.startsWith(".")) {
          throw new Error(`hidden directory forbidden inside artifacts directory: ${entryName}`);
        }
        walk(fullPath, depth + 1, dirHint ? `${dirHint}/${entryName}` : entryName);
        continue;
      }
      if (!info.isFile()) {
        throw new Error(`non-regular file forbidden inside artifacts directory: ${relative(rootDir, fullPath)}`);
      }

      const meta = classifyReleaseArtifact(entryName, dirHint);
      if (seenFilenames.has(meta.filename)) {
        throw new Error(
          `duplicate release asset filename '${meta.filename}' found in '${seenFilenames.get(meta.filename)}' and '${relative(rootDir, fullPath)}'`,
        );
      }
      seenFilenames.set(meta.filename, relative(rootDir, fullPath).replaceAll("\\", "/"));

      const bytes = readFileSync(fullPath);
      if (bytes.length === 0) {
        throw new Error(`release artifact file must not be empty (0 bytes): ${meta.filename}`);
      }

      collected.push({
        ...meta,
        sourcePath: fullPath,
        relativePath: relative(rootDir, fullPath).replaceAll("\\", "/"),
        sizeBytes: bytes.length,
        sha256: sha256Hex(bytes),
        signatureText: meta.isSignature ? validateSignatureText(bytes, meta.filename) : null,
      });
    }
  }

  walk(rootDir, 0, "");
  collected.sort((a, b) => asciiCompare(a.filename, b.filename));
  return collected;
}

function buildAssetUrl(baseUrl, filename) {
  return `${baseUrl}/${encodeURIComponent(filename)}`;
}

/**
 * Generates deterministic `SHA256SUMS.txt`, Tauri v2 `latest.json`, and `release-assets.json`.
 * Fails closed on missing required platforms, missing required user installers (`.dmg`, `.msi`,
 * `.deb`, `.exe`, `.AppImage`), missing/empty/invalid/orphaned `.sig` files, invalid URLs,
 * invalid semver, symlinks, or path traversal.
 */
export function buildReleaseManifests({
  artifactsDir,
  version,
  tag = null,
  repo = DEFAULT_PUBLIC_REPO,
  baseUrl = null,
  outDir = null,
  stageDir = null,
  pubDate = null,
  notes = null,
  requiredPlatforms = REQUIRED_PLATFORMS,
  sourceSha = null,
  publishedReleasesPath = null,
  publishedLivePath = null,
  osSignatureReceiptsDir = null,
} = {}) {
  if (!artifactsDir) {
    throw new Error("--artifacts-dir is required");
  }
  const displayVersion = String(version ?? "").trim();
  if (!isValidSemver(displayVersion)) {
    throw new Error(`--version must be valid SemVer 2.0 (e.g. 0.1.0-preview.1), got ${JSON.stringify(version)}`);
  }
  const bundleVersion = extractBundleVersion(displayVersion);

  const cleanTag = tag ? String(tag).trim() : `v${displayVersion}`;
  if (!RELEASE_TAG_PATTERN.test(cleanTag)) {
    throw new Error(`--tag must look like vX.Y.Z (e.g. v0.1.0-preview.1), got ${JSON.stringify(cleanTag)}`);
  }
  if (cleanTag.slice(1) !== displayVersion) {
    throw new Error(`--tag (${cleanTag}) must match --version (${displayVersion})`);
  }

  // DR-579: the version policy comes before every other release check, for every release, previews too (D-V1): against the ledger,
  // and the ledger against GitHub's live list.
  if (!publishedReleasesPath) {
    throw new Error(
      `release ${cleanTag} needs --published-releases <ledger> (config/published-releases.json): its bundle version must be above every ` +
        "published one",
    );
  }
  if (!publishedLivePath) {
    throw new Error(
      `release ${cleanTag} needs --published-live <file>: the JSON of \`gh release list -R <repo> --json ` +
        "tagName,isPrerelease,isDraft,publishedAt --limit 1000\`, captured right before publishing, which the ledger must match",
    );
  }
  const publishedReleases = readPublishedReleases(publishedReleasesPath);
  assertLedgerMatchesPublished(publishedReleases, readPublishedLive(publishedLivePath));
  assertNextBundleVersion(displayVersion, publishedReleases);

  const cleanRepo = String(repo ?? DEFAULT_PUBLIC_REPO).trim();
  if (!REPO_SLUG_PATTERN.test(cleanRepo)) {
    throw new Error(`--repo must be '<owner>/<repo>', got ${JSON.stringify(repo)}`);
  }

  const resolvedBaseUrl = validateBaseUrl(
    baseUrl ?? `https://github.com/${cleanRepo}/releases/download/${cleanTag}`,
  );

  const resolvedPubDate = pubDate ? String(pubDate).trim() : new Date().toISOString();
  if (Number.isNaN(Date.parse(resolvedPubDate)) || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/u.test(resolvedPubDate)) {
    throw new Error(`--pub-date must be an ISO-8601 UTC timestamp ending in 'Z', got ${JSON.stringify(resolvedPubDate)}`);
  }

  const prerelease = isPrereleaseVersion(displayVersion);
  // DR-581 (spike C7): the public export commit every platform was built from, recorded in release-assets.json; a stable release needs it.
  const resolvedSourceSha = sourceSha === null || sourceSha === undefined ? null : String(sourceSha).trim();
  if (resolvedSourceSha !== null && !SOURCE_SHA_PATTERN.test(resolvedSourceSha)) {
    throw new Error(`--source-sha must be the full 40-character lowercase commit SHA of the public export, got ${JSON.stringify(sourceSha)}`);
  }
  if (resolvedSourceSha === null && !prerelease) {
    throw new Error("a stable release needs --source-sha: the public export commit the platform builds were made from");
  }
  const resolvedNotes = notes !== null && notes !== undefined && String(notes).trim()
    ? String(notes).trim()
    : prerelease
      ? `OneSay Desktop Public Preview ${cleanTag}`
      : `OneSay Desktop ${cleanTag}`;

  const requiredList = [...new Set(requiredPlatforms)];
  if (requiredList.length === 0) {
    throw new Error("requiredPlatforms must contain at least one target platform");
  }
  for (const platform of requiredList) {
    if (!Object.hasOwn(PLATFORM_META, platform)) {
      throw new Error(`unsupported required platform: ${platform}`);
    }
  }

  const artifacts = collectArtifacts(artifactsDir);
  if (artifacts.length === 0) {
    throw new Error(`no release artifacts found in ${resolve(artifactsDir)}`);
  }

  const byFilename = new Map(artifacts.map((item) => [item.filename, item]));
  const signaturesByTarget = new Map();

  for (const item of artifacts) {
    if (!item.isSignature) continue;
    const target = byFilename.get(item.targetFilename);
    if (!target || target.isSignature) {
      throw new Error(`orphaned signature file without matching binary artifact: ${item.filename}`);
    }
    signaturesByTarget.set(item.targetFilename, item);
  }

  const latestPlatforms = {};
  const catalogPlatforms = {};

  for (const platform of [...requiredList].sort(asciiCompare)) {
    const platformItems = artifacts.filter((item) => item.platform === platform);
    const requirement = REQUIRED_PLATFORM_ARTIFACTS[platform];

    // Enforce every required user installer kind for this platform (fail-closed).
    const installerItems = platformItems
      .filter((item) => !item.isSignature && item.role === "installer")
      .sort((a, b) => asciiCompare(a.filename, b.filename));
    const presentInstallerKinds = new Set(installerItems.map((item) => item.kind));
    for (const reqKind of requirement.requiredInstallers) {
      if (!presentInstallerKinds.has(reqKind)) {
        throw new Error(
          `missing required user installer '${reqKind}' for platform '${platform}'`,
        );
      }
    }

    // Enforce required signed updater kind(s) for this platform (fail-closed).
    const updaterCandidates = platformItems
      .filter((item) => !item.isSignature && item.updaterEligible && requirement.requiredSignedUpdater.includes(item.kind))
      .sort((a, b) => a.updaterPriority - b.updaterPriority || asciiCompare(a.filename, b.filename));

    if (updaterCandidates.length === 0) {
      throw new Error(
        `missing required updater artifact (${requirement.requiredSignedUpdater.join("/")}) for platform '${platform}'`,
      );
    }

    const signedCandidate = updaterCandidates.find((item) => signaturesByTarget.has(item.filename));
    if (!signedCandidate) {
      const expectedSig = `${updaterCandidates[0].filename}.sig`;
      throw new Error(
        `missing required minisign signature for platform '${platform}': expected '${expectedSig}'`,
      );
    }

    const sigItem = signaturesByTarget.get(signedCandidate.filename);
    assertSignedForVersion(sigItem.signatureText, bundleVersion, sigItem.filename);
    const updaterUrl = buildAssetUrl(resolvedBaseUrl, signedCandidate.filename);

    latestPlatforms[platform] = {
      signature: sigItem.signatureText,
      url: updaterUrl,
    };

    const installers = installerItems.map((item) => ({
      filename: item.filename,
      kind: item.kind,
      size_bytes: item.sizeBytes,
      sha256: item.sha256,
      url: buildAssetUrl(resolvedBaseUrl, item.filename),
    }));

    catalogPlatforms[platform] = {
      os: PLATFORM_META[platform].os,
      arch: PLATFORM_META[platform].arch,
      updater: {
        filename: signedCandidate.filename,
        kind: signedCandidate.kind,
        size_bytes: signedCandidate.sizeBytes,
        sha256: signedCandidate.sha256,
        url: updaterUrl,
        signature_filename: sigItem.filename,
        signature_sha256: sigItem.sha256,
        signature_url: buildAssetUrl(resolvedBaseUrl, sigItem.filename),
      },
      installers,
    };
  }

  // DR-576: the OS signing gate, before anything is written.
  const osSignedRequired = requiredList.filter((platform) => OS_SIGNED_PLATFORMS.includes(platform)).sort(asciiCompare);
  let osSigning;
  if (osSignatureReceiptsDir) {
    const receipts = readOsSignatureReceipts(osSignatureReceiptsDir);
    const verifiedPlatforms = {};
    for (const platform of osSignedRequired) {
      const found = receipts.get(platform);
      if (!found) {
        throw new Error(
          `missing OS signature receipt for platform '${platform}' (${osSignatureReceiptFileName(platform)}): verify its signed ` +
            "artifacts on its own host with tools/desktop/verify-os-signatures.mjs",
        );
      }
      const items = artifacts.filter((item) => item.platform === platform && !item.isSignature);
      const verdict = assertOsSignatureReceipt(found.receipt, { platform, bundleVersion, items });
      verifiedPlatforms[platform] = { ...verdict, receipt_sha256: found.sha256 };
    }
    for (const platform of receipts.keys()) {
      if (!osSignedRequired.includes(platform)) {
        throw new Error(`OS signature receipt for '${platform}', which this release does not publish`);
      }
    }
    osSigning = { status: osSignedRequired.length > 0 ? "verified" : "not_applicable", platforms: verifiedPlatforms };
  } else if (osSignedRequired.length === 0) {
    osSigning = { status: "not_applicable", platforms: {} };
  } else if (prerelease) {
    osSigning = { status: "omitted_preview", platforms: {} };
  } else {
    throw new Error(
      `stable release ${cleanTag} requires OS signature receipts for ${osSignedRequired.join(", ")}: verify each platform's signed ` +
        "artifacts on its own host with tools/desktop/verify-os-signatures.mjs and pass --os-signature-receipts <dir>",
    );
  }

  const sha256sums = `${artifacts.map((item) => `${item.sha256}  ${item.filename}`).join("\n")}\n`;

  const latest = {
    version: bundleVersion,
    notes: resolvedNotes,
    pub_date: resolvedPubDate,
    platforms: latestPlatforms,
  };

  const releaseAssets = {
    schema_version: 1,
    product: "OneSay Desktop",
    repository: cleanRepo,
    release_tag: cleanTag,
    display_version: displayVersion,
    bundle_version: bundleVersion,
    prerelease,
    pub_date: resolvedPubDate,
    source_sha: resolvedSourceSha,
    checksums_url: buildAssetUrl(resolvedBaseUrl, "SHA256SUMS.txt"),
    updater_manifest_url: buildAssetUrl(resolvedBaseUrl, "latest.json"),
    os_signing: osSigning,
    platforms: catalogPlatforms,
    assets: artifacts.map((item) => ({
      filename: item.filename,
      platform: item.platform,
      role: item.role,
      kind: item.kind,
      size_bytes: item.sizeBytes,
      sha256: item.sha256,
      url: buildAssetUrl(resolvedBaseUrl, item.filename),
    })),
  };

  const resolvedOutDir = ensureSafeRealDirectory(outDir ?? artifactsDir, "--out-dir");

  if (stageDir) {
    const resolvedStageDir = ensureSafeRealDirectory(stageDir, "--stage-dir");
    for (const item of artifacts) {
      const dest = join(resolvedStageDir, item.filename);
      assertPathWithin(resolvedStageDir, dest, "staged artifact");
      assertNotSymlinkFile(dest, "staged artifact");
      if (resolve(item.sourcePath) !== resolve(dest)) {
        copyFileSync(item.sourcePath, dest);
      }
    }
  }

  const checksumsPath = join(resolvedOutDir, "SHA256SUMS.txt");
  const latestPath = join(resolvedOutDir, "latest.json");
  const releaseAssetsPath = join(resolvedOutDir, "release-assets.json");

  for (const outFile of [checksumsPath, latestPath, releaseAssetsPath]) {
    assertNotSymlinkFile(outFile, "manifest output file");
  }

  writeFileSync(checksumsPath, sha256sums, "utf8");
  writeFileSync(latestPath, `${JSON.stringify(latest, null, 2)}\n`, "utf8");
  writeFileSync(releaseAssetsPath, `${JSON.stringify(releaseAssets, null, 2)}\n`, "utf8");

  return {
    ok: true,
    release_tag: cleanTag,
    display_version: displayVersion,
    bundle_version: bundleVersion,
    prerelease,
    pub_date: resolvedPubDate,
    platforms: Object.keys(latestPlatforms),
    asset_count: artifacts.length,
    files: {
      checksums: checksumsPath,
      latest: latestPath,
      release_assets: releaseAssetsPath,
    },
    sha256sums,
    latest,
    releaseAssets,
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
    artifactsDir: null,
    version: null,
    tag: null,
    repo: DEFAULT_PUBLIC_REPO,
    baseUrl: null,
    outDir: null,
    stageDir: null,
    pubDate: null,
    publishedReleasesPath: null,
    publishedLivePath: null,
    notes: null,
    requiredPlatforms: REQUIRED_PLATFORMS,
    sourceSha: null,
    osSignatureReceiptsDir: null,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--artifacts-dir") {
      opts.artifactsDir = requireFlagValue(argv, i, "--artifacts-dir");
      i += 1;
    } else if (arg === "--version") {
      opts.version = requireFlagValue(argv, i, "--version");
      i += 1;
    } else if (arg === "--tag") {
      opts.tag = requireFlagValue(argv, i, "--tag");
      i += 1;
    } else if (arg === "--repo") {
      opts.repo = requireFlagValue(argv, i, "--repo");
      i += 1;
    } else if (arg === "--base-url") {
      opts.baseUrl = requireFlagValue(argv, i, "--base-url");
      i += 1;
    } else if (arg === "--out-dir") {
      opts.outDir = requireFlagValue(argv, i, "--out-dir");
      i += 1;
    } else if (arg === "--stage-dir") {
      opts.stageDir = requireFlagValue(argv, i, "--stage-dir");
      i += 1;
    } else if (arg === "--pub-date") {
      opts.pubDate = requireFlagValue(argv, i, "--pub-date");
      i += 1;
    } else if (arg === "--published-releases") {
      opts.publishedReleasesPath = requireFlagValue(argv, i, "--published-releases");
      i += 1;
    } else if (arg === "--published-live") {
      opts.publishedLivePath = requireFlagValue(argv, i, "--published-live");
      i += 1;
    } else if (arg === "--notes") {
      opts.notes = requireFlagValue(argv, i, "--notes");
      i += 1;
    } else if (arg === "--required-platforms") {
      const raw = requireFlagValue(argv, i, "--required-platforms");
      opts.requiredPlatforms = raw.split(",").map((s) => s.trim()).filter(Boolean);
      i += 1;
    } else if (arg === "--source-sha") {
      opts.sourceSha = requireFlagValue(argv, i, "--source-sha");
      i += 1;
    } else if (arg === "--os-signature-receipts") {
      opts.osSignatureReceiptsDir = requireFlagValue(argv, i, "--os-signature-receipts");
      i += 1;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return opts;
}

// DR-580 r5: real paths on both sides, so a start through a symlink or a junction runs the command line instead of exiting 0 unseen.
if (process.argv[1] && realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))) {
  try {
    const opts = parseCliArgs(process.argv.slice(2));
    if (opts.help) {
      console.log(
        [
          "Usage: node build-release-manifest.mjs --artifacts-dir <dir> --version <semver> [options]",
          "",
          "Options:",
          "  --artifacts-dir <dir>         Directory containing 4-OS binaries and .sig files",
          "  --version <semver>            Full release semver (e.g. 0.1.0-preview.1)",
          "  --tag <vX.Y.Z>                Git release tag (defaults to v<version>)",
          "  --repo <owner/repo>           GitHub repository slug (default: OneSay-AI/onesay-desktop)",
          "  --base-url <https://...>      Override release download base URL",
          "  --out-dir <dir>               Output directory for SHA256SUMS.txt, latest.json, release-assets.json",
          "  --stage-dir <dir>             Optional flat publish directory receiving verified asset copies",
          "  --pub-date <ISO8601Z>         UTC timestamp for latest.json pub_date",
          "  --published-releases <file>   The published-releases ledger: the bundle version must be above every",
          "                                published one (required)",
          "  --published-live <file>       gh release list -R <repo> --json tagName,isPrerelease,isDraft,publishedAt",
          "                                --limit 1000, captured right before publishing; the ledger must match it (required)",
          "  --notes <text>                Release notes string for latest.json",
          "  --required-platforms <csv>    Required updater platforms (default: all 4 targets)",
          "  --source-sha <40 hex>         Public export commit the builds were made from (required for a stable release)",
          "  --os-signature-receipts <dir> <platform>.os-signature-receipt.json files from verify-os-signatures.mjs",
          "                                (required for a stable release with Windows or macOS targets)",
          "  --json                        Emit JSON summary",
        ].join("\n"),
      );
      process.exit(0);
    }

    const result = buildReleaseManifests(opts);
    if (opts.json) {
      console.log(JSON.stringify({
        ok: result.ok,
        release_tag: result.release_tag,
        display_version: result.display_version,
        bundle_version: result.bundle_version,
        prerelease: result.prerelease,
        pub_date: result.pub_date,
        platforms: result.platforms,
        asset_count: result.asset_count,
        files: result.files,
      }, null, 2));
    } else {
      console.log(
        `build-release-manifest PASS tag=${result.release_tag} bundle_version=${result.bundle_version} assets=${result.asset_count} platforms=${result.platforms.join(",")}`,
      );
    }
  } catch (err) {
    console.error(`build-release-manifest FAIL: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
