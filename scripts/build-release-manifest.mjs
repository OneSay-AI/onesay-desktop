#!/usr/bin/env node
// Deterministic 4-OS release checksum, Tauri v2 updater manifest (`latest.json`), and
// normalized asset catalog (`release-assets.json`) builder for OneSay Desktop.
//
// Zero external dependencies (pure Node built-ins) so this script runs cleanly
// in local builds and GitHub Actions release workflows.
//
// Version contract:
// - Git Tag / GitHub Release carry the full SemVer release identifier (e.g. `v0.1.0-preview.1`).
// - Desktop installers, Tauri bundle config, Cargo manifest/lockfile, and `latest.json.version`
//   use the pure 3-part numeric `bundleVersion` (e.g. `0.1.0`) so Windows WiX MSI builds succeed
//   and installed clients compare identically against `latest.json` without update loops.
// - `latest.json.notes` carries the full release tag (`OneSay Desktop Public Preview v0.1.0-preview.1`),
//   and `release-assets.json` records `release_tag`, `display_version`, and `bundle_version`.
// - Repository and release base URL are fully parameterized; zero hardcoded regions, hosts,
//   credentials, or private environment endpoints.

import { createHash } from "node:crypto";
import { copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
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

const SEMVER_PATTERN =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/u;

const RELEASE_TAG_PATTERN =
  /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/u;

const REPO_SLUG_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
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
    checksums_url: buildAssetUrl(resolvedBaseUrl, "SHA256SUMS.txt"),
    updater_manifest_url: buildAssetUrl(resolvedBaseUrl, "latest.json"),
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
    notes: null,
    requiredPlatforms: REQUIRED_PLATFORMS,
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
    } else if (arg === "--notes") {
      opts.notes = requireFlagValue(argv, i, "--notes");
      i += 1;
    } else if (arg === "--required-platforms") {
      const raw = requireFlagValue(argv, i, "--required-platforms");
      opts.requiredPlatforms = raw.split(",").map((s) => s.trim()).filter(Boolean);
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

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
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
          "  --notes <text>                Release notes string for latest.json",
          "  --required-platforms <csv>    Required updater platforms (default: all 4 targets)",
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
