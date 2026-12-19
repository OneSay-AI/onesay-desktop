//! Third-party license notices bundled with the installer (tracker DR-222), read for the settings window's "Open-source
//! licenses" view: the upstream source the application includes (Apache-2.0 sections 4(a) and 4(c): its license, the files
//! taken unchanged and the files derived from it), and the license notices of the Rust crates and npm packages it is built
//! from. The files are generated in the repository (`licenses/`) and bundled through `tauri.conf.json` `bundle.resources`.
//! The window asks for all of them at once and names no path; only these fixed files under the resource directory are read.

use serde::Serialize;
use std::path::Path;

/// The bundled notice files, by the id the settings window shows them under, in display order.
pub const THIRD_PARTY_NOTICE_FILES: [(&str, &str); 3] = [
    ("upstream", "licenses/upstream-notices.txt"),
    ("rust", "licenses/rust-dependencies.txt"),
    ("npm", "licenses/npm-dependencies.txt"),
];

/// One bundled notice file's text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThirdPartyNotice {
    pub id: &'static str,
    pub text: String,
}

/// Reads every bundled notice file from the application's resource directory. A missing or unreadable file is an error
/// naming that file: the installer always carries all three.
pub fn read_third_party_notices(resource_dir: &Path) -> Result<Vec<ThirdPartyNotice>, String> {
    THIRD_PARTY_NOTICE_FILES
        .iter()
        .map(|(id, rel)| {
            std::fs::read_to_string(resource_dir.join(rel))
                .map(|text| ThirdPartyNotice { id, text })
                .map_err(|err| format!("third-party notice {rel} unreadable: {err}"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "onesay-desktop-notices-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("licenses")).expect("create scratch licenses dir");
        dir
    }

    #[test]
    fn reads_every_bundled_notice_in_order() {
        let dir = scratch("all");
        for (id, rel) in THIRD_PARTY_NOTICE_FILES {
            fs::write(dir.join(rel), format!("notice {id}\n")).expect("write notice");
        }
        let notices = read_third_party_notices(&dir).expect("all notices read");
        let ids: Vec<&str> = notices.iter().map(|n| n.id).collect();
        assert_eq!(ids, ["upstream", "rust", "npm"]);
        assert_eq!(notices[1].text, "notice rust\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_notice_is_an_error_naming_the_file() {
        let dir = scratch("missing");
        fs::write(dir.join("licenses/upstream-notices.txt"), "u").expect("write notice");
        let err = read_third_party_notices(&dir).expect_err("rust notices are missing");
        assert!(err.contains("licenses/rust-dependencies.txt"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_files_match_the_installer_resources() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json"))
            .expect("tauri.conf.json parses");
        let resources = conf["bundle"]["resources"]
            .as_object()
            .expect("bundle.resources is a map");
        for (_, rel) in THIRD_PARTY_NOTICE_FILES {
            assert!(
                resources
                    .values()
                    .any(|target| target.as_str() == Some(rel)),
                "tauri.conf.json bundles {rel}"
            );
        }
    }
}
