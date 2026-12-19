// Code generated from SSRF reserved host zones (sha256=02cd5a32da760ccde20e94b55477a561c9094a8df5bc0410d4d9418d1c626094). DO NOT EDIT.

//! Canonical SSRF reserved host-name and cloud metadata host-zone predicates.
//!
//! Strips the complete 15-range UTS-46 `ignored` code-point set (plus transitional ZWJ/ZWNJ)
//! BEFORE splitting on RFC 3490/UTS-46/compatibility label separators and uses the already-installed
//! `url::Host::parse` UTS-46 (`idna` / `icu_normalizer`) pipeline per label with trailing ASCII
//! label matching so Unicode compatibility characters, fullwidth/ideographic/small dots, trailing
//! ignorables after the root dot, and post-Unicode-3.2 prefix labels cannot evade detection.

use url::Host;

/// SHA-256 hex digest of the canonical reserved host-zone table.
#[allow(dead_code)]
pub(crate) const SSRF_RESERVED_HOST_ZONES_SHA256: &str =
    "02cd5a32da760ccde20e94b55477a561c9094a8df5bc0410d4d9418d1c626094";

/// Canonical reserved internal, loopback, cluster, private-use, cloud metadata, and disallowed egress host zones.
pub(crate) const RESERVED_HOST_ZONES: &[&str] = &[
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
];

/// Canonical cloud instance metadata host zones (safe for operator-configured internal URLs as well as public URLs).
pub(crate) const CLOUD_METADATA_HOST_ZONES: &[&str] = &[
    "metadata",
    "metadata.internal",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
    "instance-data.ec2.internal",
];

fn is_uts46_ignored_host_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn is_label_separator(c: char) -> bool {
    matches!(
        c,
        '.' | '\u{2024}' | '\u{3002}' | '\u{FE52}' | '\u{FF0E}' | '\u{FF61}'
    )
}

/// Folds one raw DNS label (already stripped of UTS-46 ignored code points) into one or more
/// lowercase ASCII sub-labels via `url::Host::parse` (UTS-46 / NFKC + casefold) when non-ASCII
/// characters are present. Returns `None` if the label is empty, yields non-ASCII / punycode
/// (`xn--`), or fails UTS-46 normalization.
fn fold_single_label_to_ascii(raw_label: &str) -> Option<Vec<String>> {
    if raw_label.is_empty() {
        return None;
    }
    if raw_label.is_ascii() {
        return Some(vec![raw_label.to_ascii_lowercase()]);
    }
    // Append ".invalid" so numeric or single-label inputs are parsed strictly as DNS domains through UTS-46.
    let probe = format!("{raw_label}.invalid");
    match Host::parse(&probe) {
        Ok(Host::Domain(domain)) => {
            let folded = domain.strip_suffix(".invalid")?;
            if folded.is_empty() {
                return None;
            }
            let mut parts: Vec<String> = Vec::new();
            for sub in folded.split('.') {
                if sub.is_empty() || !sub.is_ascii() || sub.starts_with("xn--") {
                    return None;
                }
                parts.push(sub.to_ascii_lowercase());
            }
            Some(parts)
        }
        _ => None,
    }
}

fn matches_trailing_ascii_zone(host: &str, zones: &[&str]) -> bool {
    if host.is_empty() {
        return false;
    }
    // Strip the full UTS-46 ignored code-point set BEFORE splitting on label separators so trailing
    // ignorables after a root dot (e.g. "metadata.tencentyun.com.\u{200B}" or "localhost.\u{FE0F}")
    // normalize identically to Python/Go/TS and WHATWG URL parsing.
    let stripped_owned: String;
    let cleaned_host: &str = if host.is_ascii() {
        host
    } else {
        stripped_owned = host
            .chars()
            .filter(|&c| !is_uts46_ignored_host_char(c))
            .collect();
        &stripped_owned
    };
    if cleaned_host.is_empty() {
        return false;
    }

    // Split on RFC 3490 / UTS-46 / NFKC dot separators and strip at most one trailing root dot.
    let mut raw_labels: Vec<&str> = cleaned_host.split(is_label_separator).collect();
    if raw_labels.len() > 1 && raw_labels.last() == Some(&"") {
        raw_labels.pop();
    }
    if raw_labels.is_empty() {
        return false;
    }

    // Walk from the rightmost label leftwards over contiguous pure-ASCII (post-NFKC/UTS-46) labels so
    // non-ASCII or post-Unicode-3.2 prefix labels cannot hide a reserved trailing zone.
    let mut trailing_rev: Vec<String> = Vec::new();
    for raw_label in raw_labels.iter().rev() {
        let Some(ascii_parts) = fold_single_label_to_ascii(raw_label) else {
            break;
        };
        for ascii_label in ascii_parts.into_iter().rev() {
            trailing_rev.push(ascii_label);
            let candidate: String = trailing_rev
                .iter()
                .rev()
                .cloned()
                .collect::<Vec<String>>()
                .join(".");
            if zones.contains(&candidate.as_str()) {
                return true;
            }
        }
    }
    false
}

/// Returns `true` when `host` equals or lies under any zone in `RESERVED_HOST_ZONES` after
/// full UTS-46 ignored code-point stripping, RFC 3490/UTS-46/compatibility dot normalization,
/// UTS-46 NFKC/casefold, and trailing ASCII label matching. This is a deny predicate, not a
/// complete hostname validator.
pub(crate) fn is_reserved_host_name(host: &str) -> bool {
    matches_trailing_ascii_zone(host, RESERVED_HOST_ZONES)
}

/// Returns `true` when `host` equals or lies under any zone in `CLOUD_METADATA_HOST_ZONES`.
pub(crate) fn is_cloud_metadata_host_name(host: &str) -> bool {
    matches_trailing_ascii_zone(host, CLOUD_METADATA_HOST_ZONES)
}
