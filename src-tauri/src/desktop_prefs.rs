// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
//! Per-install desktop preferences persisted in the OS application config directory, which the
//! stock Tauri v2 path resolver supplies (`PathResolver::app_config_dir`):
//!
//! - `install_id`: a random 128-bit id created once per installation. Together with the OS
//!   account it forms the trusted local principal that accepts the local bridge risk disclaimer.
//!   It is bound on the Rust side only; nothing the webview sends can replace it.
//! - `region_id`: the region the user last chose, validated against the region catalog at boot.
//! - `close_action`: what happens when closing the primary desktop window (`ask`,
//!   `minimize_to_tray`, or `quit`), defaulting to `ask` for backward-compatible upgrades.
//!
//! The module is headless (no Tauri types) so the persistence rules are unit-tested without a GUI.

use crate::endpoint_guard::contains_forbidden_token_plan_key;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// File name of the per-install preferences document inside the app config directory.
pub const PREFERENCES_FILE_NAME: &str = "desktop-preferences.json";

/// Current preferences document schema version.
pub const PREFERENCES_SCHEMA_VERSION: u32 = 1;

/// Hex length of an install id (16 random bytes from the OS RNG).
pub const INSTALL_ID_HEX_LEN: usize = 32;

/// Upper bound for the preferences document; anything larger is treated as corrupt.
const MAX_PREFERENCES_BYTES: u64 = 64 * 1024;

/// Upper bound for the OS account part of the local principal.
const MAX_OS_ACCOUNT_CHARS: usize = 64;

/// Account label used when the OS account cannot be read or contains nothing usable.
const UNKNOWN_OS_ACCOUNT: &str = "unknown-os-user";

/// User preference for what happens when closing the primary OneSay Desktop window.
///
/// Defaults to `Ask` so the first close presents the confirmation prompt with "Remember my choice",
/// while existing `desktop-preferences.json` documents without `close_action` upgrade seamlessly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CloseWindowAction {
    /// Ask whether to minimize to the system tray or quit completely on every close.
    #[default]
    Ask,
    /// Prevent window destruction and hide the workspace window to the system tray.
    #[serde(alias = "minimize-to-tray")]
    MinimizeToTray,
    /// Quit OneSay Desktop completely whenever the primary window closes.
    #[serde(alias = "stop-service", alias = "stop_service")]
    Quit,
}

impl CloseWindowAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            CloseWindowAction::Ask => "ask",
            CloseWindowAction::MinimizeToTray => "minimize_to_tray",
            CloseWindowAction::Quit => "quit",
        }
    }

    pub const fn all() -> [CloseWindowAction; 3] {
        [
            CloseWindowAction::Ask,
            CloseWindowAction::MinimizeToTray,
            CloseWindowAction::Quit,
        ]
    }
}

fn deserialize_close_action_or_default<'de, D>(
    deserializer: D,
) -> Result<CloseWindowAction, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<CloseWindowAction>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopPreferences {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_close_action_or_default")]
    pub close_action: CloseWindowAction,
    /// The local Computer Use switch (Settings); off unless the person turned it on on this install.
    #[serde(default)]
    pub computer_use_enabled: bool,
}

impl Default for DesktopPreferences {
    fn default() -> Self {
        Self {
            schema_version: PREFERENCES_SCHEMA_VERSION,
            install_id: None,
            region_id: None,
            close_action: CloseWindowAction::default(),
            computer_use_enabled: false,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PreferencesError {
    #[error("desktop preferences I/O error: {0}")]
    Io(String),
    #[error("desktop preferences serialization error: {0}")]
    Serialize(String),
    #[error("OS random number generator failed: {0}")]
    Rng(String),
}

/// Reads and writes `desktop-preferences.json` in one directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopPreferencesStore {
    path: PathBuf,
}

impl DesktopPreferencesStore {
    /// Store for `<dir>/desktop-preferences.json` (the directory is created on first save).
    pub fn in_dir(dir: impl AsRef<Path>) -> Self {
        Self {
            path: dir.as_ref().join(PREFERENCES_FILE_NAME),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads the preferences. A missing, oversized, unreadable or malformed document yields the
    /// defaults (it is rewritten on the next save) so a damaged file never blocks startup.
    pub fn load(&self) -> DesktopPreferences {
        let Ok(meta) = fs::metadata(&self.path) else {
            return DesktopPreferences::default();
        };
        if !meta.is_file() || meta.len() > MAX_PREFERENCES_BYTES {
            return DesktopPreferences::default();
        }
        fs::read_to_string(&self.path)
            .ok()
            .and_then(|raw| serde_json::from_str::<DesktopPreferences>(&raw).ok())
            .map(|mut prefs| {
                prefs.schema_version = PREFERENCES_SCHEMA_VERSION;
                prefs
            })
            .unwrap_or_default()
    }

    /// Writes the preferences atomically (temporary file in the same directory, then rename),
    /// creating the directory when needed.
    pub fn save(&self, prefs: &DesktopPreferences) -> Result<(), PreferencesError> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir).map_err(|err| PreferencesError::Io(err.to_string()))?;
        }
        let mut rendered = serde_json::to_string_pretty(prefs)
            .map_err(|err| PreferencesError::Serialize(err.to_string()))?;
        rendered.push('\n');
        let tmp_path = self
            .path
            .with_extension(format!("json.tmp-{}", std::process::id()));
        fs::write(&tmp_path, rendered).map_err(|err| PreferencesError::Io(err.to_string()))?;
        fs::rename(&tmp_path, &self.path).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            PreferencesError::Io(err.to_string())
        })
    }

    /// Returns the persisted install id together with the loaded preferences, creating and
    /// persisting a new OS-random id when none (or a malformed one) is stored.
    pub fn load_or_create_install_id(
        &self,
    ) -> Result<(String, DesktopPreferences), PreferencesError> {
        let mut prefs = self.load();
        if let Some(existing) = prefs
            .install_id
            .as_deref()
            .filter(|id| is_valid_install_id(id))
        {
            return Ok((existing.to_string(), prefs));
        }
        let install_id = generate_install_id()?;
        prefs.install_id = Some(install_id.clone());
        self.save(&prefs)?;
        Ok((install_id, prefs))
    }

    /// Persists the user's region choice, keeping every other preference.
    pub fn save_region_choice(&self, region_id: &str) -> Result<(), PreferencesError> {
        let mut prefs = self.load();
        prefs.region_id = Some(region_id.trim().to_string());
        self.save(&prefs)
    }

    /// Persists the user's close-window preference, keeping every other preference.
    pub fn save_close_action(&self, action: CloseWindowAction) -> Result<(), PreferencesError> {
        let mut prefs = self.load();
        prefs.close_action = action;
        self.save(&prefs)
    }

    /// Persists the local Computer Use switch, keeping every other preference.
    pub fn save_computer_use_enabled(&self, enabled: bool) -> Result<(), PreferencesError> {
        let mut prefs = self.load();
        prefs.computer_use_enabled = enabled;
        self.save(&prefs)
    }
}

/// An install id is exactly 32 lowercase hex characters.
pub fn is_valid_install_id(raw: &str) -> bool {
    raw.len() == INSTALL_ID_HEX_LEN && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Creates a new install id from 16 OS-random bytes.
pub fn generate_install_id() -> Result<String, PreferencesError> {
    let mut bytes = [0u8; INSTALL_ID_HEX_LEN / 2];
    getrandom::getrandom(&mut bytes).map_err(|err| PreferencesError::Rng(err.to_string()))?;
    Ok(hex::encode(bytes))
}

/// Reads the signed-in OS account name from the process environment the OS login set up
/// (`USERNAME` on Windows, `USER` / `LOGNAME` elsewhere).
pub fn current_os_account() -> Option<String> {
    current_os_account_with(|key| std::env::var(key).ok())
}

/// Deterministic variant of [`current_os_account`] with an injectable environment lookup.
pub fn current_os_account_with<F>(get_env: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    ["USERNAME", "USER", "LOGNAME"]
        .into_iter()
        .filter_map(|key| get_env(key))
        .map(|value| value.trim().to_string())
        .find(|value| !value.is_empty())
}

/// Normalizes an OS account name for the local principal: letters and digits of any script plus
/// `.`, `_` and `-` are kept, every other character (controls, separators, spaces, `@`, `:`)
/// becomes `_`, the result is capped at 64 characters, and an empty or restricted value is
/// replaced by a fixed label.
pub fn sanitize_os_account(raw: Option<&str>) -> String {
    let sanitized: String = raw
        .unwrap_or_default()
        .trim()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(MAX_OS_ACCOUNT_CHARS)
        .collect();
    if sanitized.trim_matches('_').is_empty() || contains_forbidden_token_plan_key(&sanitized) {
        UNKNOWN_OS_ACCOUNT.to_string()
    } else {
        sanitized
    }
}

/// Trusted local principal that accepts the local bridge risk disclaimer on this device:
/// `local-os-user:<os account>@desktop-install:<install id>`.
pub fn local_desktop_principal_id(os_account: Option<&str>, install_id: &str) -> String {
    format!(
        "local-os-user:{}@desktop-install:{}",
        sanitize_os_account(os_account),
        install_id
    )
}

/// Stock `tauri-plugin-store` Rust-only persistence bridge (`STD-03`).
///
/// Shares the exact `<app_config_dir>/desktop-preferences.json` JSON key-value schema while
/// keeping OneSay's Rust-only `install_id` principal binding and `MAX_PREFERENCES_BYTES`
/// safety bounds enforced exclusively on the Rust side (zero `store:*` webview IPC).
#[cfg(feature = "tauri-shell")]
pub mod tauri_store {
    use super::{
        CloseWindowAction, DesktopPreferences, PreferencesError, MAX_PREFERENCES_BYTES,
        PREFERENCES_FILE_NAME, PREFERENCES_SCHEMA_VERSION,
    };
    use serde_json::json;
    use std::path::Path;
    use tauri::Runtime;
    use tauri_plugin_store::StoreBuilder;

    /// Loads `DesktopPreferences` through stock `tauri-plugin-store` from `<dir>/desktop-preferences.json`,
    /// falling back cleanly to defaults when the file is missing, oversized, or malformed.
    pub fn load_in_dir<R: Runtime>(app: &tauri::AppHandle<R>, dir: &Path) -> DesktopPreferences {
        let path = dir.join(PREFERENCES_FILE_NAME);
        if let Ok(meta) = std::fs::metadata(&path) {
            if !meta.is_file() || meta.len() > MAX_PREFERENCES_BYTES {
                return DesktopPreferences::default();
            }
        }
        let Ok(store) = StoreBuilder::new(app, &path).disable_auto_save().build() else {
            return DesktopPreferences::default();
        };
        // Reload from disk so external/headless atomic writes made by DesktopPreferencesStore
        // are always reflected instead of returning a stale in-memory store cache.
        if path.is_file() {
            let _ = store.reload();
        }
        let install_id = store
            .get("install_id")
            .and_then(|v| v.as_str().map(str::to_owned));
        let region_id = store
            .get("region_id")
            .and_then(|v| v.as_str().map(str::to_owned));
        let close_action = store
            .get("close_action")
            .and_then(|v| serde_json::from_value::<CloseWindowAction>(v).ok())
            .unwrap_or_default();
        let computer_use_enabled = store
            .get("computer_use_enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        DesktopPreferences {
            schema_version: PREFERENCES_SCHEMA_VERSION,
            install_id,
            region_id,
            close_action,
            computer_use_enabled,
        }
    }

    /// Synchronizes `DesktopPreferences` into `<dir>/desktop-preferences.json` via stock
    /// `tauri-plugin-store` (`Store::save()`).
    pub fn save_in_dir<R: Runtime>(
        app: &tauri::AppHandle<R>,
        dir: &Path,
        prefs: &DesktopPreferences,
    ) -> Result<(), PreferencesError> {
        std::fs::create_dir_all(dir).map_err(|err| PreferencesError::Io(err.to_string()))?;
        let path = dir.join(PREFERENCES_FILE_NAME);
        let store = StoreBuilder::new(app, &path)
            .disable_auto_save()
            .build()
            .map_err(|err| PreferencesError::Io(err.to_string()))?;
        store.set("schema_version", json!(PREFERENCES_SCHEMA_VERSION));
        match &prefs.install_id {
            Some(id) => store.set("install_id", json!(id)),
            None => {
                let _ = store.delete("install_id");
            }
        }
        match &prefs.region_id {
            Some(region) => store.set("region_id", json!(region)),
            None => {
                let _ = store.delete("region_id");
            }
        }
        store.set("close_action", json!(prefs.close_action.as_str()));
        store.set("computer_use_enabled", json!(prefs.computer_use_enabled));
        store
            .save()
            .map_err(|err| PreferencesError::Io(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_channel_bridge::contains_disallowed_control_or_line_sep;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).unwrap();
        std::env::temp_dir().join(format!(
            "onesay-desktop-prefs-{label}-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ))
    }

    #[test]
    fn install_id_is_created_once_and_reused_across_loads() {
        let dir = unique_temp_dir("install-id");
        let store = DesktopPreferencesStore::in_dir(&dir);
        assert_eq!(store.load(), DesktopPreferences::default());

        let (first, _) = store
            .load_or_create_install_id()
            .expect("install id created");
        assert!(is_valid_install_id(&first));
        assert!(store.path().is_file(), "install id must be persisted");

        let (second, prefs) = DesktopPreferencesStore::in_dir(&dir)
            .load_or_create_install_id()
            .expect("install id reloaded");
        assert_eq!(first, second, "install id must stay stable across restarts");
        assert_eq!(prefs.install_id.as_deref(), Some(first.as_str()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn region_choice_round_trips_and_keeps_install_id() {
        let dir = unique_temp_dir("region");
        let store = DesktopPreferencesStore::in_dir(&dir);
        let (install_id, _) = store.load_or_create_install_id().unwrap();
        store.save_region_choice(" cell2 ").unwrap();

        let reloaded = DesktopPreferencesStore::in_dir(&dir).load();
        assert_eq!(reloaded.region_id.as_deref(), Some("cell2"));
        assert_eq!(reloaded.install_id.as_deref(), Some(install_id.as_str()));
        assert_eq!(reloaded.schema_version, PREFERENCES_SCHEMA_VERSION);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_computer_use_switch_is_off_by_default_and_round_trips_with_the_other_preferences() {
        let dir = unique_temp_dir("computer-use");
        let store = DesktopPreferencesStore::in_dir(&dir);
        assert!(!store.load().computer_use_enabled, "off on a new install");
        store.save_region_choice("cell2").unwrap();
        store.save_computer_use_enabled(true).unwrap();
        store.save_close_action(CloseWindowAction::Quit).unwrap();
        let reloaded = DesktopPreferencesStore::in_dir(&dir).load();
        assert!(
            reloaded.computer_use_enabled,
            "kept by a later save of another preference"
        );
        assert_eq!(reloaded.region_id.as_deref(), Some("cell2"));
        assert_eq!(reloaded.close_action, CloseWindowAction::Quit);
        store.save_computer_use_enabled(false).unwrap();
        assert!(
            !DesktopPreferencesStore::in_dir(&dir)
                .load()
                .computer_use_enabled
        );
        // A file written before the switch existed loads it as off.
        fs::write(store.path(), r#"{"schema_version":1,"region_id":"cell2"}"#).unwrap();
        assert!(!store.load().computer_use_enabled);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn damaged_preferences_fall_back_to_defaults_and_get_a_fresh_install_id() {
        let dir = unique_temp_dir("damaged");
        fs::create_dir_all(&dir).unwrap();
        let store = DesktopPreferencesStore::in_dir(&dir);

        fs::write(store.path(), "{ not json").unwrap();
        assert_eq!(store.load(), DesktopPreferences::default());

        fs::write(
            store.path(),
            r#"{"schema_version":1,"install_id":"NOT-HEX","region_id":"primary"}"#,
        )
        .unwrap();
        let (install_id, prefs) = store.load_or_create_install_id().unwrap();
        assert!(is_valid_install_id(&install_id));
        assert_eq!(prefs.region_id.as_deref(), Some("primary"));

        fs::write(
            store.path(),
            "x".repeat((MAX_PREFERENCES_BYTES + 1) as usize),
        )
        .unwrap();
        assert_eq!(store.load(), DesktopPreferences::default());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_principal_is_built_from_os_account_and_install_id_only() {
        let install_id = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            local_desktop_principal_id(Some("alice"), install_id),
            "local-os-user:alice@desktop-install:0123456789abcdef0123456789abcdef"
        );
        // Unicode account names keep their letters; separators and controls are neutralized.
        let cjk = local_desktop_principal_id(Some("\u{5f20}\u{4e09}"), install_id);
        assert!(cjk.starts_with("local-os-user:\u{5f20}\u{4e09}@"));
        let hostile = local_desktop_principal_id(Some("eve\n@evil:x\u{2028}"), install_id);
        assert!(!contains_disallowed_control_or_line_sep(&hostile));
        assert!(hostile.starts_with("local-os-user:eve__evil_x@"));
        // Missing, blank or restricted accounts use the fixed label.
        let token = format!("{}-{}-abc", "sk", "sp");
        for raw in [
            None,
            Some(""),
            Some("   "),
            Some("@@@"),
            Some(token.as_str()),
        ] {
            assert_eq!(
                local_desktop_principal_id(raw, install_id),
                format!("local-os-user:{UNKNOWN_OS_ACCOUNT}@desktop-install:{install_id}")
            );
        }
        assert_eq!(
            sanitize_os_account(Some(&"a".repeat(200))).chars().count(),
            64
        );
    }

    #[test]
    fn os_account_lookup_prefers_username_then_user_then_logname() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert_eq!(
            current_os_account_with(env(&[("USERNAME", "win"), ("USER", "unix")])),
            Some("win".to_string())
        );
        assert_eq!(
            current_os_account_with(env(&[("USERNAME", "  "), ("USER", "unix")])),
            Some("unix".to_string())
        );
        assert_eq!(
            current_os_account_with(env(&[("LOGNAME", "login")])),
            Some("login".to_string())
        );
        assert_eq!(current_os_account_with(env(&[])), None);
    }

    #[test]
    fn close_action_round_trips_and_upgrades_legacy_preferences_seamlessly() {
        let dir = unique_temp_dir("close-action");
        fs::create_dir_all(&dir).unwrap();
        let store = DesktopPreferencesStore::in_dir(&dir);

        // Legacy desktop-preferences.json without close_action upgrades cleanly to Ask
        // while preserving install_id and region_id.
        let legacy_id = "0123456789abcdef0123456789abcdef";
        fs::write(
            store.path(),
            format!(r#"{{"schema_version":1,"install_id":"{legacy_id}","region_id":"cell2"}}"#),
        )
        .unwrap();
        let upgraded = store.load();
        assert_eq!(upgraded.install_id.as_deref(), Some(legacy_id));
        assert_eq!(upgraded.region_id.as_deref(), Some("cell2"));
        assert_eq!(upgraded.close_action, CloseWindowAction::Ask);

        // Explicit null close_action also upgrades cleanly to Ask.
        fs::write(
            store.path(),
            format!(
                r#"{{"schema_version":1,"install_id":"{legacy_id}","region_id":"cell2","close_action":null}}"#
            ),
        )
        .unwrap();
        assert_eq!(store.load().close_action, CloseWindowAction::Ask);

        // Every mode persists cleanly without disturbing install_id or region_id.
        for action in CloseWindowAction::all() {
            store.save_close_action(action).unwrap();
            let reloaded = DesktopPreferencesStore::in_dir(&dir).load();
            assert_eq!(reloaded.close_action, action);
            assert_eq!(reloaded.install_id.as_deref(), Some(legacy_id));
            assert_eq!(reloaded.region_id.as_deref(), Some("cell2"));
        }

        // Canonical wire format and upstream kebab-case aliases deserialize cleanly.
        assert_eq!(
            serde_json::to_string(&CloseWindowAction::Ask).unwrap(),
            r#""ask""#
        );
        assert_eq!(
            serde_json::to_string(&CloseWindowAction::MinimizeToTray).unwrap(),
            r#""minimize_to_tray""#
        );
        assert_eq!(
            serde_json::to_string(&CloseWindowAction::Quit).unwrap(),
            r#""quit""#
        );
        assert_eq!(
            serde_json::from_str::<CloseWindowAction>(r#""minimize-to-tray""#).unwrap(),
            CloseWindowAction::MinimizeToTray
        );
        assert_eq!(
            serde_json::from_str::<CloseWindowAction>(r#""stop-service""#).unwrap(),
            CloseWindowAction::Quit
        );
        assert_eq!(
            serde_json::from_str::<CloseWindowAction>(r#""stop_service""#).unwrap(),
            CloseWindowAction::Quit
        );
        assert!(serde_json::from_str::<CloseWindowAction>(r#""invalid_action""#).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
