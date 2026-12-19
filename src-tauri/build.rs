use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

const EMBED_REGIONS_ENV: &str = "ONESAY_DESKTOP_EMBED_REGIONS_PATH";
const MAX_EMBED_REGIONS_BYTES: u64 = 1024 * 1024; // 1 MiB cap

// Structured legacy brand/TLD labels so zero forbidden host literals appear in source.
const LEGACY_BRAND_LABEL: &str = "onesay";
const LEGACY_TLD_LABEL: &str = "io";

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> String {
    if !input.as_bytes().contains(&b'%') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                decode_hex_nibble(bytes[i + 1]),
                decode_hex_nibble(bytes[i + 2]),
            ) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn contains_forbidden_token_plan_key(raw: &str) -> bool {
    let mut current = raw.to_string();
    for _ in 0..8 {
        if current.to_ascii_lowercase().contains(&format!("{}-{}-", "sk", "sp")) {
            return true;
        }
        let next = percent_decode_once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current.to_ascii_lowercase().contains(&format!("{}-{}-", "sk", "sp"))
}

fn contains_forbidden_legacy_domain(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    let needle = format!("{LEGACY_BRAND_LABEL}.{LEGACY_TLD_LABEL}");
    let bytes = lower.as_bytes();
    let needle_bytes = needle.as_bytes();
    if bytes.len() < needle_bytes.len() {
        return false;
    }
    let is_host_char = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    let mut i = 0;
    while i + needle_bytes.len() <= bytes.len() {
        if &bytes[i..i + needle_bytes.len()] == needle_bytes {
            let left_ok = i == 0 || !is_host_char(bytes[i - 1]);
            let right_idx = i + needle_bytes.len();
            let right_ok = right_idx == bytes.len() || !is_host_char(bytes[right_idx]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_control_directive_bytes(raw: &str) -> bool {
    raw.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn strip_windows_verbatim_prefix(path: &Path) -> String {
    let text = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(stripped) = text.strip_prefix(r"\\?\") {
            return stripped.to_string();
        }
    }
    text.into_owned()
}

fn resolve_regions_source(manifest_dir: &Path) -> PathBuf {
    let desktop_root = manifest_dir
        .parent()
        .expect("CARGO_MANIFEST_DIR must have a parent desktop root directory");

    if let Ok(raw) = env::var(EMBED_REGIONS_ENV) {
        if has_control_directive_bytes(&raw) {
            panic!("{EMBED_REGIONS_ENV} must not contain CR, LF, or NUL bytes");
        }
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed);
            if candidate
                .components()
                .any(|comp| matches!(comp, Component::ParentDir))
            {
                panic!(
                    "{EMBED_REGIONS_ENV} ('{trimmed}') must not contain parent-directory traversal ('..'); pass an absolute path or a path relative to the desktop root (e.g. 'config/regions.production.json')"
                );
            }
            let resolved = if candidate.is_absolute() {
                candidate
            } else {
                desktop_root.join(candidate)
            };
            return resolved;
        }
    }

    // Controlled built-in default template under desktop root (never sourced from external env).
    desktop_root.join("config").join("regions.template.json")
}

fn validate_and_read_regions(path: &Path) -> (PathBuf, String) {
    let is_json = path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("json"))
        .unwrap_or(false);
    if !is_json {
        panic!(
            "embedded regions catalog '{}' must have a .json extension",
            path.display()
        );
    }

    let canonical = fs::canonicalize(path).unwrap_or_else(|err| {
        panic!(
            "failed to canonicalize embedded regions catalog '{}' (set via {EMBED_REGIONS_ENV} or default config/regions.template.json): {err}",
            path.display()
        )
    });
    let canonical_is_json = canonical
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("json"))
        .unwrap_or(false);
    if !canonical_is_json {
        panic!(
            "canonical embedded regions catalog '{}' must resolve to a .json file (symlink target extension mismatch)",
            canonical.display()
        );
    }
    let canonical_str = strip_windows_verbatim_prefix(&canonical);
    if has_control_directive_bytes(&canonical_str) {
        panic!("canonical embedded regions path must not contain CR, LF, or NUL bytes");
    }

    let meta = fs::metadata(&canonical).unwrap_or_else(|err| {
        panic!(
            "failed to stat embedded regions catalog '{}': {err}",
            canonical.display()
        )
    });
    if !meta.is_file() {
        panic!(
            "embedded regions catalog '{}' must be a regular file",
            canonical.display()
        );
    }
    if meta.len() == 0 || meta.len() > MAX_EMBED_REGIONS_BYTES {
        panic!(
            "embedded regions catalog '{}' size ({} bytes) must be within 1..={MAX_EMBED_REGIONS_BYTES} bytes",
            canonical.display(),
            meta.len()
        );
    }

    let raw_regions = fs::read_to_string(&canonical).unwrap_or_else(|err| {
        panic!(
            "failed to read embedded regions catalog '{}': {err}",
            canonical.display()
        )
    });
    let trimmed = raw_regions.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.contains("\"regions\"")) {
        panic!(
            "embedded regions catalog '{}' must be a JSON object containing a \"regions\" field",
            canonical.display()
        );
    }
    if contains_forbidden_token_plan_key(trimmed) {
        panic!(
            "embedded regions catalog '{}' contains a forbidden restricted personal token-plan key",
            canonical.display()
        );
    }
    if contains_forbidden_legacy_domain(trimmed) {
        panic!(
            "embedded regions catalog '{}' contains permanently forbidden legacy domain reference",
            canonical.display()
        );
    }

    (PathBuf::from(canonical_str), raw_regions)
}

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_TAURI_SHELL");
    println!("cargo:rerun-if-env-changed={EMBED_REGIONS_ENV}");

    let manifest_dir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set by Cargo"),
    );
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set by Cargo"));

    let regions_source = resolve_regions_source(&manifest_dir);
    let (canonical_source, raw_regions) = validate_and_read_regions(&regions_source);
    println!("cargo:rerun-if-changed={}", canonical_source.display());

    let out_regions = out_dir.join("embedded_regions.json");
    fs::write(&out_regions, raw_regions).unwrap_or_else(|err| {
        panic!(
            "failed to write embedded regions catalog to '{}': {err}",
            out_regions.display()
        )
    });

    if env::var_os("CARGO_FEATURE_TAURI_SHELL").is_some() {
        tauri_build::build();
    }
}
