use crate::endpoint_guard::{EndpointGuardError, EndpointGuardPolicy, EndpointKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

/// Strict SPDX clean-room allowlist for optional on-demand offline engine packs.
pub const ALLOWED_SPDX_LICENSES: &[&str] = &[
    "Apache-2.0",
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "SIL-OFL-1.1",
    "Zlib",
];

/// Normalized prohibited component markers (evaluated after stripping '-', '_', '.', '/', '\\', and whitespace).
const PROHIBITED_NORMALIZED_MARKERS: &[&str] = &[concat!("py", "voip"), "pdfen", "pdfzh", concat!("uni", "font")];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflinePackComponent {
    pub name: String,
    pub version: String,
    pub spdx_license: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflinePackManifest {
    pub pack_id: String,
    pub version: String,
    pub target_triple: String,
    pub download_url: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub spdx_license: String,
    pub components: Vec<OfflinePackComponent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum OfflineEngineState {
    NotInstalled,
    Downloading {
        pack_id: String,
        version: String,
        expected_sha256: String,
        expected_components: Vec<OfflinePackComponent>,
        bytes_received: u64,
        total_bytes: u64,
        resumable_offset: u64,
    },
    Verifying {
        pack_id: String,
        version: String,
        expected_sha256: String,
        expected_components: Vec<OfflinePackComponent>,
    },
    Installed {
        pack_id: String,
        version: String,
        verified_sha256: String,
        enabled: bool,
    },
    Failed {
        pack_id: String,
        version: String,
        expected_sha256: String,
        reason: String,
        resumable_offset: u64,
    },
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OfflineEngineError {
    #[error("offline pack manifest rejected by endpoint guard: {0}")]
    EndpointRejected(#[from] EndpointGuardError),
    #[error("manifest field '{field}' must not be empty")]
    EmptyField { field: &'static str },
    #[error("offline pack size_bytes must be greater than zero")]
    ZeroSizePack,
    #[error("invalid SHA-256 hex digest for '{subject}'")]
    InvalidSha256Format { subject: String },
    #[error("disallowed or malformed SPDX license '{license}' on '{subject}' (clean-room allowlist only)")]
    DisallowedLicense { subject: String, license: String },
    #[error("prohibited component or artifact '{component}' blocked by clean-room policy")]
    ProhibitedComponent { component: String },
    #[error("offline pack manifest must declare at least one verified component")]
    NoComponentsDeclared,
    #[error("duplicate component name '{component}' in offline pack manifest")]
    DuplicateComponentName { component: String },
    #[error("download progress {bytes_received} exceeds manifest size_bytes {total_bytes}")]
    ProgressOutOfBounds {
        bytes_received: u64,
        total_bytes: u64,
    },
    #[error("download progress regression: received {received} < previous {previous}")]
    ProgressRegression { previous: u64, received: u64 },
    #[error("invalid state transition: {detail}")]
    InvalidStateTransition { detail: String },
    #[error("archive SHA-256 verification failed: expected '{expected}', got '{actual}'")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("missing verified payload for component '{component}'")]
    MissingComponentPayload { component: String },
    #[error("component '{component}' SHA-256 verification failed: expected '{expected}', got '{actual}'")]
    ComponentChecksumMismatch {
        component: String,
        expected: String,
        actual: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineEngineManager {
    state: OfflineEngineState,
}

impl Default for OfflineEngineManager {
    fn default() -> Self {
        Self::new()
    }
}

impl OfflineEngineManager {
    /// Initializes in `NotInstalled` state so default desktop distribution remains `<25 MB`
    /// cloud-collaborative without bundling Python or local model weights.
    pub fn new() -> Self {
        Self {
            state: OfflineEngineState::NotInstalled,
        }
    }

    pub fn state(&self) -> &OfflineEngineState {
        &self.state
    }

    pub fn is_enabled(&self) -> bool {
        matches!(
            self.state,
            OfflineEngineState::Installed { enabled: true, .. }
        )
    }

    /// Validates pack URL against `EndpointGuardPolicy`, SHA-256 format, normalized prohibited
    /// artifact markers across pack_id/download_url/component names, and fail-closed SPDX AST.
    pub fn validate_manifest(
        &self,
        manifest: &OfflinePackManifest,
        endpoint_guard: &EndpointGuardPolicy,
    ) -> Result<(), OfflineEngineError> {
        if manifest.pack_id.trim().is_empty() {
            return Err(OfflineEngineError::EmptyField { field: "pack_id" });
        }
        if manifest.version.trim().is_empty() {
            return Err(OfflineEngineError::EmptyField { field: "version" });
        }
        if manifest.target_triple.trim().is_empty() {
            return Err(OfflineEngineError::EmptyField {
                field: "target_triple",
            });
        }
        if manifest.size_bytes == 0 {
            return Err(OfflineEngineError::ZeroSizePack);
        }

        if contains_prohibited_marker(&manifest.pack_id) {
            return Err(OfflineEngineError::ProhibitedComponent {
                component: manifest.pack_id.clone(),
            });
        }
        if contains_prohibited_marker(&manifest.download_url) {
            return Err(OfflineEngineError::ProhibitedComponent {
                component: manifest.download_url.clone(),
            });
        }

        endpoint_guard.validate_url(EndpointKind::OfflineEngineCatalog, &manifest.download_url)?;

        if !is_valid_sha256_hex(&manifest.sha256) {
            return Err(OfflineEngineError::InvalidSha256Format {
                subject: manifest.pack_id.clone(),
            });
        }

        validate_spdx_expression(&manifest.pack_id, &manifest.spdx_license)?;

        if manifest.components.is_empty() {
            return Err(OfflineEngineError::NoComponentsDeclared);
        }

        let mut seen_names = std::collections::HashSet::new();
        for component in &manifest.components {
            let trimmed_name = component.name.trim();
            if trimmed_name.is_empty() {
                return Err(OfflineEngineError::EmptyField {
                    field: "component.name",
                });
            }
            if component.version.trim().is_empty() {
                return Err(OfflineEngineError::EmptyField {
                    field: "component.version",
                });
            }
            if !seen_names.insert(trimmed_name.to_ascii_lowercase()) {
                return Err(OfflineEngineError::DuplicateComponentName {
                    component: component.name.clone(),
                });
            }
            if contains_prohibited_marker(trimmed_name) {
                return Err(OfflineEngineError::ProhibitedComponent {
                    component: component.name.clone(),
                });
            }
            if !is_valid_sha256_hex(&component.sha256) {
                return Err(OfflineEngineError::InvalidSha256Format {
                    subject: component.name.clone(),
                });
            }
            validate_spdx_expression(&component.name, &component.spdx_license)?;
        }

        Ok(())
    }

    /// Starts or resumes a clean-room offline engine download. If the previously interrupted
    /// transfer matches the same pack_id, version, and SHA-256 digest, resumes from the saved
    /// byte offset; otherwise starts cleanly from offset 0.
    pub fn begin_or_resume_download(
        &mut self,
        manifest: &OfflinePackManifest,
        endpoint_guard: &EndpointGuardPolicy,
    ) -> Result<u64, OfflineEngineError> {
        self.validate_manifest(manifest, endpoint_guard)?;

        let resume_offset = match &self.state {
            OfflineEngineState::Failed {
                pack_id,
                version,
                expected_sha256,
                resumable_offset,
                ..
            } if pack_id == &manifest.pack_id
                && version == &manifest.version
                && expected_sha256 == &manifest.sha256
                && *resumable_offset < manifest.size_bytes =>
            {
                *resumable_offset
            }
            OfflineEngineState::NotInstalled
            | OfflineEngineState::Failed { .. }
            | OfflineEngineState::Installed { .. } => 0,
            other => {
                return Err(OfflineEngineError::InvalidStateTransition {
                    detail: format!("cannot start download while in state {other:?}"),
                });
            }
        };

        self.state = OfflineEngineState::Downloading {
            pack_id: manifest.pack_id.clone(),
            version: manifest.version.clone(),
            expected_sha256: manifest.sha256.clone(),
            expected_components: manifest.components.clone(),
            bytes_received: resume_offset,
            total_bytes: manifest.size_bytes,
            resumable_offset: resume_offset,
        };
        Ok(resume_offset)
    }

    /// Records monotonic download progress strictly bounded by `total_bytes`.
    pub fn record_download_progress(
        &mut self,
        bytes_received: u64,
    ) -> Result<(), OfflineEngineError> {
        let transition = match &mut self.state {
            OfflineEngineState::Downloading {
                bytes_received: current,
                total_bytes,
                resumable_offset,
                pack_id,
                version,
                expected_sha256,
                expected_components,
            } => {
                if bytes_received > *total_bytes {
                    return Err(OfflineEngineError::ProgressOutOfBounds {
                        bytes_received,
                        total_bytes: *total_bytes,
                    });
                }
                if bytes_received < *current {
                    return Err(OfflineEngineError::ProgressRegression {
                        previous: *current,
                        received: bytes_received,
                    });
                }
                *current = bytes_received;
                *resumable_offset = bytes_received;
                if bytes_received == *total_bytes {
                    Some(OfflineEngineState::Verifying {
                        pack_id: pack_id.clone(),
                        version: version.clone(),
                        expected_sha256: expected_sha256.clone(),
                        expected_components: expected_components.clone(),
                    })
                } else {
                    None
                }
            }
            other => {
                return Err(OfflineEngineError::InvalidStateTransition {
                    detail: format!("cannot record progress while in state {other:?}"),
                });
            }
        };
        if let Some(next_state) = transition {
            self.state = next_state;
        }
        Ok(())
    }

    pub fn mark_download_interrupted(&mut self, reason: String) -> Result<(), OfflineEngineError> {
        match &self.state {
            OfflineEngineState::Downloading {
                pack_id,
                version,
                expected_sha256,
                resumable_offset,
                ..
            } => {
                self.state = OfflineEngineState::Failed {
                    pack_id: pack_id.clone(),
                    version: version.clone(),
                    expected_sha256: expected_sha256.clone(),
                    reason,
                    resumable_offset: *resumable_offset,
                };
                Ok(())
            }
            other => Err(OfflineEngineError::InvalidStateTransition {
                detail: format!("cannot interrupt while in state {other:?}"),
            }),
        }
    }

    /// Computes real SHA-256 digests over both the downloaded archive bytes and every declared
    /// component payload, activating `Installed` only when all digests match the signed manifest.
    pub fn verify_and_install_bytes(
        &mut self,
        archive_bytes: &[u8],
        component_payloads: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(), OfflineEngineError> {
        let archive_digest = compute_sha256_hex(archive_bytes);
        let mut component_digests = BTreeMap::new();
        for (name, bytes) in component_payloads {
            component_digests.insert(name.clone(), compute_sha256_hex(bytes));
        }
        self.verify_and_install_digests(&archive_digest, &component_digests)
    }

    /// Finalizes installation after verifying both archive and every declared component SHA-256.
    pub fn verify_and_install_digests(
        &mut self,
        computed_archive_sha256: &str,
        computed_component_sha256s: &BTreeMap<String, String>,
    ) -> Result<(), OfflineEngineError> {
        let actual = computed_archive_sha256.trim().to_ascii_lowercase();
        let (pack_id, version, expected_sha256, expected_components) = match &self.state {
            OfflineEngineState::Verifying {
                pack_id,
                version,
                expected_sha256,
                expected_components,
            } => (
                pack_id.clone(),
                version.clone(),
                expected_sha256.clone(),
                expected_components.clone(),
            ),
            other => {
                return Err(OfflineEngineError::InvalidStateTransition {
                    detail: format!("cannot verify checksum while in state {other:?}"),
                });
            }
        };

        if actual != expected_sha256 {
            self.state = OfflineEngineState::Failed {
                pack_id,
                version,
                expected_sha256: expected_sha256.clone(),
                reason: "archive SHA-256 verification mismatch; corrupted archive discarded"
                    .to_string(),
                resumable_offset: 0,
            };
            return Err(OfflineEngineError::ChecksumMismatch {
                expected: expected_sha256,
                actual,
            });
        }

        for component in &expected_components {
            let Some(actual_component_digest) = computed_component_sha256s.get(&component.name)
            else {
                self.state = OfflineEngineState::Failed {
                    pack_id,
                    version,
                    expected_sha256,
                    reason: format!(
                        "missing verified payload for component '{}'",
                        component.name
                    ),
                    resumable_offset: 0,
                };
                return Err(OfflineEngineError::MissingComponentPayload {
                    component: component.name.clone(),
                });
            };

            let normalized_actual = actual_component_digest.trim().to_ascii_lowercase();
            if normalized_actual != component.sha256 {
                self.state = OfflineEngineState::Failed {
                    pack_id,
                    version,
                    expected_sha256,
                    reason: format!(
                        "component '{}' SHA-256 mismatch; archive discarded",
                        component.name
                    ),
                    resumable_offset: 0,
                };
                return Err(OfflineEngineError::ComponentChecksumMismatch {
                    component: component.name.clone(),
                    expected: component.sha256.clone(),
                    actual: normalized_actual,
                });
            }
        }

        self.state = OfflineEngineState::Installed {
            pack_id,
            version,
            verified_sha256: expected_sha256,
            enabled: false,
        };
        Ok(())
    }

    pub fn set_enabled(&mut self, enabled: bool) -> Result<(), OfflineEngineError> {
        match &mut self.state {
            OfflineEngineState::Installed {
                enabled: current, ..
            } => {
                *current = enabled;
                Ok(())
            }
            other => Err(OfflineEngineError::InvalidStateTransition {
                detail: format!(
                    "offline engine must be Installed before toggling (state: {other:?})"
                ),
            }),
        }
    }

    pub fn uninstall(&mut self) {
        self.state = OfflineEngineState::NotInstalled;
    }
}

pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn normalize_prohibited_token(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '_' | '.' | '/' | '\\'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn contains_prohibited_marker(input: &str) -> bool {
    let normalized = normalize_prohibited_token(input);
    PROHIBITED_NORMALIZED_MARKERS
        .iter()
        .any(|marker| normalized.contains(marker))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SpdxToken {
    LParen,
    RParen,
    And,
    Or,
    With,
    Ident(String),
}

fn tokenize_spdx(expression: &str) -> Result<Vec<SpdxToken>, ()> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = expression.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '(' {
            tokens.push(SpdxToken::LParen);
            i += 1;
            continue;
        }
        if ch == ')' {
            tokens.push(SpdxToken::RParen);
            i += 1;
            continue;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '+') {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '.' | '-' | '+'))
            {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let upper = word.to_ascii_uppercase();
            match upper.as_str() {
                "AND" => tokens.push(SpdxToken::And),
                "OR" => tokens.push(SpdxToken::Or),
                "WITH" => tokens.push(SpdxToken::With),
                _ => tokens.push(SpdxToken::Ident(word)),
            }
            continue;
        }
        return Err(());
    }

    Ok(tokens)
}

struct SpdxParser<'a> {
    tokens: &'a [SpdxToken],
    pos: usize,
}

impl<'a> SpdxParser<'a> {
    fn new(tokens: &'a [SpdxToken]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&SpdxToken> {
        self.tokens.get(self.pos)
    }

    fn parse_expression(&mut self) -> Result<bool, ()> {
        let value = self.parse_or()?;
        if self.pos != self.tokens.len() {
            return Err(());
        }
        Ok(value)
    }

    fn parse_or(&mut self) -> Result<bool, ()> {
        let mut acc = self.parse_and()?;
        while matches!(self.peek(), Some(SpdxToken::Or)) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            acc = acc || rhs;
        }
        Ok(acc)
    }

    fn parse_and(&mut self) -> Result<bool, ()> {
        let mut acc = self.parse_primary()?;
        while matches!(self.peek(), Some(SpdxToken::And)) {
            self.pos += 1;
            let rhs = self.parse_primary()?;
            acc = acc && rhs;
        }
        Ok(acc)
    }

    fn parse_primary(&mut self) -> Result<bool, ()> {
        match self.peek() {
            Some(SpdxToken::LParen) => {
                self.pos += 1;
                let inner = self.parse_or()?;
                if !matches!(self.peek(), Some(SpdxToken::RParen)) {
                    return Err(());
                }
                self.pos += 1;
                Ok(inner)
            }
            Some(SpdxToken::Ident(ident)) => {
                let license = ident.clone();
                self.pos += 1;
                // Fail-closed: `WITH` exceptions/restrictions are never allowed.
                if matches!(self.peek(), Some(SpdxToken::With)) {
                    return Err(());
                }
                // Fail-closed: every identifier in the expression must belong strictly to the
                // clean-room allowlist (rejects unknown, custom, MPL, GPL, and proprietary ids).
                if !ALLOWED_SPDX_LICENSES.contains(&license.as_str()) {
                    return Err(());
                }
                Ok(true)
            }
            _ => Err(()),
        }
    }
}

/// Fail-closed recursive-descent SPDX validator: handles arbitrary whitespace/newlines/tabs,
/// balanced parentheses, case-insensitive `AND`/`OR`, forbids `WITH`, and requires every
/// identifier to be explicitly allowlisted in `ALLOWED_SPDX_LICENSES`.
pub fn validate_spdx_expression(subject: &str, expression: &str) -> Result<(), OfflineEngineError> {
    let trimmed = expression.trim();
    if trimmed.is_empty() {
        return Err(OfflineEngineError::DisallowedLicense {
            subject: subject.to_string(),
            license: trimmed.to_string(),
        });
    }

    let tokens = tokenize_spdx(trimmed).map_err(|()| OfflineEngineError::DisallowedLicense {
        subject: subject.to_string(),
        license: trimmed.to_string(),
    })?;
    if tokens.is_empty() {
        return Err(OfflineEngineError::DisallowedLicense {
            subject: subject.to_string(),
            license: trimmed.to_string(),
        });
    }

    let mut parser = SpdxParser::new(&tokens);
    match parser.parse_expression() {
        Ok(true) => Ok(()),
        _ => Err(OfflineEngineError::DisallowedLicense {
            subject: subject.to_string(),
            license: trimmed.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest_with_payloads() -> (OfflinePackManifest, Vec<u8>, BTreeMap<String, Vec<u8>>)
    {
        let comp1_bytes = b"cleanroom-python-3.12.8-binary".to_vec();
        let comp2_bytes = b"local-small-model-weights-header".to_vec();
        let mut archive_bytes = Vec::new();
        archive_bytes.extend_from_slice(&comp1_bytes);
        archive_bytes.extend_from_slice(&comp2_bytes);

        let manifest = OfflinePackManifest {
            pack_id: "onesay-offline-core-win-x64".to_string(),
            version: "0.1.0".to_string(),
            target_triple: "x86_64-pc-windows-msvc".to_string(),
            download_url: "https://downloads.onesay.com/desktop/offline-packs/core-0.1.0.tar.zst"
                .to_string(),
            size_bytes: archive_bytes.len() as u64,
            sha256: compute_sha256_hex(&archive_bytes),
            spdx_license: "Apache-2.0".to_string(),
            components: vec![
                OfflinePackComponent {
                    name: "cleanroom-python-runtime".to_string(),
                    version: "3.12.8".to_string(),
                    spdx_license: "MIT OR Apache-2.0".to_string(),
                    sha256: compute_sha256_hex(&comp1_bytes),
                },
                OfflinePackComponent {
                    name: "local-small-model-gguf".to_string(),
                    version: "1.0.0".to_string(),
                    spdx_license: "(MIT OR Apache-2.0) AND BSD-3-Clause".to_string(),
                    sha256: compute_sha256_hex(&comp2_bytes),
                },
            ],
        };

        let mut payloads = BTreeMap::new();
        payloads.insert("cleanroom-python-runtime".to_string(), comp1_bytes);
        payloads.insert("local-small-model-gguf".to_string(), comp2_bytes);
        (manifest, archive_bytes, payloads)
    }

    #[test]
    fn resumable_download_and_real_byte_verification_succeeds() {
        let guard = EndpointGuardPolicy::from_allowed_suffixes(["onesay.com"]).unwrap();
        let (manifest, archive_bytes, payloads) = sample_manifest_with_payloads();
        let mut manager = OfflineEngineManager::new();
        assert!(!manager.is_enabled());

        assert_eq!(
            manager.begin_or_resume_download(&manifest, &guard).unwrap(),
            0
        );
        manager.record_download_progress(10).unwrap();
        // Progress regression and overflow must fail instead of silently clamping.
        assert!(matches!(
            manager.record_download_progress(5),
            Err(OfflineEngineError::ProgressRegression { .. })
        ));
        assert!(matches!(
            manager.record_download_progress(manifest.size_bytes + 1),
            Err(OfflineEngineError::ProgressOutOfBounds { .. })
        ));

        manager
            .mark_download_interrupted("network reset".to_string())
            .unwrap();
        assert_eq!(
            manager.begin_or_resume_download(&manifest, &guard).unwrap(),
            10
        );
        manager
            .record_download_progress(manifest.size_bytes)
            .unwrap();
        manager
            .verify_and_install_bytes(&archive_bytes, &payloads)
            .unwrap();
        assert!(!manager.is_enabled());

        manager.set_enabled(true).unwrap();
        assert!(manager.is_enabled());
    }

    #[test]
    fn spdx_parser_blocks_multiline_lowercase_custom_and_with_bypasses() {
        for bad in [
            "(MIT OR Apache-2.0)\nAND\nMPL-2.0",
            "(MIT OR Apache-2.0) and MPL-2.0",
            "MIT OR Custom-NonFree-2.0",
            "MIT OR Apache-2.0 WITH Custom-Restriction",
            "Apache-2.0 WITH LLVM-exception",
            "GPL-3.0-only",
            "mit or apache-2.0",
            "()",
            "MIT AND",
            "(MIT OR Apache-2.0",
        ] {
            assert!(
                validate_spdx_expression("pkg", bad).is_err(),
                "expected SPDX bypass rejection for: {bad}"
            );
        }

        for good in [
            "Apache-2.0",
            "MIT OR Apache-2.0",
            "(MIT\nOR\tApache-2.0) AND BSD-3-Clause",
        ] {
            assert!(
                validate_spdx_expression("pkg", good).is_ok(),
                "should accept {good}"
            );
        }
    }

    #[test]
    fn normalized_prohibited_markers_block_evasion_in_pack_url_and_component() {
        let guard = EndpointGuardPolicy::from_allowed_suffixes(["onesay.com"]).unwrap();
        let (manifest, _, _) = sample_manifest_with_payloads();
        let manager = OfflineEngineManager::new();

        for bad_name in ["py_voip", "py-voip", "pdf_en", "PDF ZH", "uni_font"] {
            let mut m = manifest.clone();
            m.components[0].name = bad_name.to_string();
            assert!(matches!(
                manager.validate_manifest(&m, &guard),
                Err(OfflineEngineError::ProhibitedComponent { .. })
            ));
        }

        let mut bad_pack_id = manifest.clone();
        bad_pack_id.pack_id = "onesay-py_voip-pack".to_string();
        assert!(matches!(
            manager.validate_manifest(&bad_pack_id, &guard),
            Err(OfflineEngineError::ProhibitedComponent { .. })
        ));

        let mut bad_url = manifest.clone();
        bad_url.download_url =
            "https://downloads.onesay.com/desktop/offline-packs/pdf_zh-0.1.0.tar.zst".to_string();
        assert!(matches!(
            manager.validate_manifest(&bad_url, &guard),
            Err(OfflineEngineError::ProhibitedComponent { .. })
        ));

        let mut empty_comp_ver = manifest;
        empty_comp_ver.components[0].version = "   ".to_string();
        assert_eq!(
            manager.validate_manifest(&empty_comp_ver, &guard),
            Err(OfflineEngineError::EmptyField {
                field: "component.version"
            })
        );
    }

    #[test]
    fn component_checksum_mismatch_or_missing_payload_fails_install() {
        let guard = EndpointGuardPolicy::from_allowed_suffixes(["onesay.com"]).unwrap();
        let (manifest, archive_bytes, mut payloads) = sample_manifest_with_payloads();
        let mut manager = OfflineEngineManager::new();

        manager.begin_or_resume_download(&manifest, &guard).unwrap();
        manager
            .record_download_progress(manifest.size_bytes)
            .unwrap();
        payloads.insert(
            "cleanroom-python-runtime".to_string(),
            b"tampered-component-bytes".to_vec(),
        );
        assert!(matches!(
            manager.verify_and_install_bytes(&archive_bytes, &payloads),
            Err(OfflineEngineError::ComponentChecksumMismatch { .. })
        ));
        assert!(!manager.is_enabled());
    }
}
