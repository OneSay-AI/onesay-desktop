// Code generated from SSRF reserved host zones (sha256=02cd5a32da760ccde20e94b55477a561c9094a8df5bc0410d4d9418d1c626094). DO NOT EDIT.

export const SSRF_RESERVED_HOST_ZONES_SHA256 = "02cd5a32da760ccde20e94b55477a561c9094a8df5bc0410d4d9418d1c626094";

/**
 * RFC / ICANN / Kubernetes non-public DNS zones (loopback, mDNS/cluster, private-use TLDs).
 * Safe to bundle into public web surfaces (contains zero cloud-vendor or hosted-service hostnames).
 */
export const NON_PUBLIC_DNS_ZONE_LIST = /*#__PURE__*/ Object.freeze([
  "localhost",
  "localdomain",
  "local",
  "cluster.local",
  "svc",
  "kubernetes.default",
  "internal",
  "arpa",
  "intranet",
  "private",
  "corp",
  "home",
  "lan",
]);

export const RESERVED_HOST_ZONE_LIST = /*#__PURE__*/ Object.freeze([
  "localhost",
  "localdomain",
  "local",
  "cluster.local",
  "svc",
  "kubernetes.default",
  "internal",
  "arpa",
  "intranet",
  "private",
  "corp",
  "home",
  "lan",
  "metadata.google.internal",
  "metadata.goog",
  "metadata.tencentyun.com",
  "livekit.cloud",
  "livekit.run",
]);

export const CLOUD_METADATA_HOST_ZONE_LIST = /*#__PURE__*/ Object.freeze([
  "metadata",
  "metadata.internal",
  "metadata.google.internal",
  "metadata.goog",
  "metadata.azure.internal",
  "metadata.tencentyun.com",
  "instance-data",
  "instance-data.ec2.internal",
]);

const NON_PUBLIC_DNS_ZONE_SET = /*#__PURE__*/ new Set(NON_PUBLIC_DNS_ZONE_LIST);
const RESERVED_ZONE_SET = /*#__PURE__*/ new Set(RESERVED_HOST_ZONE_LIST);
const CLOUD_METADATA_ZONE_SET = /*#__PURE__*/ new Set(CLOUD_METADATA_HOST_ZONE_LIST);

const UTS46_IGNORED_HOST_CHARS_RE = /[\u00ad\u034f\u115f-\u1160\u17b4-\u17b5\u180b-\u180f\u200b-\u200d\u2060-\u2064\u206a-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0100}-\u{e01ef}]/gu;
const IDNA_LABEL_SEPARATORS_RE = /[\u3002\uff0e\uff61]/gu;
const PURE_ASCII_RE = /^[\x00-\x7f]*$/u;

function foldHostForZoneMatch(host) {
  if (typeof host !== "string" || host.length === 0) return "";
  if (PURE_ASCII_RE.test(host)) {
    const lower = host.toLowerCase();
    return lower.endsWith(".") ? lower.slice(0, -1) : lower;
  }
  const stripped = host.replace(UTS46_IGNORED_HOST_CHARS_RE, "");
  const folded = stripped
    .normalize("NFKC")
    .toLowerCase()
    .replaceAll("\u00df", "ss")
    .replace(UTS46_IGNORED_HOST_CHARS_RE, "")
    .replace(IDNA_LABEL_SEPARATORS_RE, ".");
  return folded.endsWith(".") ? folded.slice(0, -1) : folded;
}

function matchesTrailingAsciiZone(host, zones) {
  if (typeof host !== "string" || host.length === 0) return false;
  const folded = foldHostForZoneMatch(host);
  if (folded.length === 0) return false;
  const labels = folded.split(".");
  for (let i = labels.length - 1; i >= 0; i -= 1) {
    const label = labels[i] ?? "";
    if (label.length === 0 || !PURE_ASCII_RE.test(label)) {
      break;
    }
    const candidate = labels.slice(i).join(".");
    if (zones.has(candidate)) {
      return true;
    }
  }
  return false;
}

/**
 * Returns `true` when `host` equals or lies under any RFC/ICANN/Kubernetes non-public DNS zone
 * (`NON_PUBLIC_DNS_ZONE_LIST`) after Unicode NFKC + casefold + RFC 3490/UTS-46 dot normalization
 * and trailing ASCII label matching.
 */
export function isNonPublicDnsHostName(host) {
  return matchesTrailingAsciiZone(host, NON_PUBLIC_DNS_ZONE_SET);
}

/**
 * Returns `true` when `host` equals or lies under any reserved SSRF host-name zone after
 * Unicode NFKC + casefold + RFC 3490/UTS-46 dot normalization and trailing ASCII label matching.
 * This is a deny predicate, not a complete hostname validator.
 */
export function isReservedHostName(host) {
  return matchesTrailingAsciiZone(host, RESERVED_ZONE_SET);
}

/**
 * Returns `true` when `host` equals or lies under any cloud instance metadata host zone after
 * Unicode NFKC + casefold + RFC 3490/UTS-46 dot normalization and trailing ASCII label matching.
 * Safe to enforce on operator-configured internal service URLs without blocking valid .internal or .svc hosts.
 */
export function isCloudMetadataHostName(host) {
  return matchesTrailingAsciiZone(host, CLOUD_METADATA_ZONE_SET);
}
