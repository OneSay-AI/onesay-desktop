//! The host's window rules on top of the helper's own ban: OneSay's own windows (by handle), OneSay and credential applications
//! (by app identity or name), and windows whose title asks for a password or authentication, remembered per listed window id.
//! A request naming such a window is refused, lists leave them out, and an observation of one is withheld.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

/// Titles of windows that ask for a password, credential, UAC, or OS authentication across
/// English, Simplified/Traditional Chinese, and Japanese locales (applied on every platform).
const TITLE_BANS: &[&str] = &[
    // English OS authentication, UAC, and password dialogs
    "password",
    "authenticate",
    "polkit",
    "windows security",
    "credential manager",
    "user account control",
    "keychain",
    // Chinese (zh-CN / zh-TW) OS authentication, UAC, and password dialogs
    "windows 安全",
    "安全中心",
    "输入密码",
    "身份验证",
    "凭据",
    "用户帐户控制",
    "用户账户控制",
    "钥匙串",
    // Japanese (ja) OS authentication, UAC, and password dialogs
    "windows セキュリティ",
    "パスワード",
    "認証",
    "資格情報",
    "セキュリティ警告",
    "セキュリティの警告",
    "セキュリティの確認",
    "ユーザー アカウント制御",
    "ユーザーアカウント制御",
    "キーチェーン",
];

/// Password managers and OS authentication brokers banned by process name, bundle ID, executable
/// path, or display name (superset on top of `"onesay"` and `"credential"`).
const IDENTITY_BANS: &[&str] = &[
    "keepass",
    "bitwarden",
    "1password",
    "lastpass",
    "dashlane",
    "enpass",
    "keychain access",
    "keychainaccess",
    "钥匙串访问",
    "キーチェーンアクセス",
    "securityagent",
    "consent.exe",
    "credentialuibroker",
];

fn normalize_ban_field(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control() && !crate::approval_gate::is_bidi_or_invisible_spoof(*ch))
        .collect::<String>()
        .to_lowercase()
}

/// Whether an application is one Computer Use never acts on: OneSay's own (any identity or name containing "onesay"),
/// one that handles credentials, a major password manager, or an OS authentication broker. The helper's own rule for its
/// upstream name stays in the helper.
pub fn identity_banned(app_id: &str, name: &str) -> bool {
    [app_id, name]
        .iter()
        .map(|field| normalize_ban_field(field))
        .any(|field| {
            if field.contains("onesay") || field.contains("credential") {
                return true;
            }
            IDENTITY_BANS.iter().any(|ban| field.contains(ban))
        })
}

/// Whether a window title asks for a password or authentication (English, zh-CN, or ja).
pub fn title_banned(title: &str) -> bool {
    let title = normalize_ban_field(title);
    TITLE_BANS.iter().any(|ban| title.contains(ban))
}

/// Canonicalizes a window id string: any `isize`-parseable form (`"+12345"`, `"012345"`, `" 12345 "`, `"-0"`)
/// becomes its canonical decimal string, matching upstream `platform_windows/window.rs` (`value.parse::<isize>()`).
pub(crate) fn canonical_window_id(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .parse::<isize>()
        .map(|n| n.to_string())
        .unwrap_or_else(|_| trimmed.to_string())
}

/// A window id as the helper writes it (a string; a number is accepted the same way), canonicalized.
pub(crate) fn window_id(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(id) => {
            let canon = canonical_window_id(id);
            (!canon.is_empty()).then_some(canon)
        }
        Value::Number(id) => {
            if let Some(n) = id.as_i64() {
                isize::try_from(n)
                    .map(|v| v.to_string())
                    .ok()
                    .or_else(|| Some(id.to_string()))
            } else {
                Some(id.to_string())
            }
        }
        _ => None,
    }
}

/// The rules for one helper session.
#[derive(Debug, Default)]
pub struct WindowRules {
    own: HashSet<String>,
    refused: HashSet<String>,
    /// Allowed observations mapped to their canonical window id, so a window banned after observation
    /// cannot still be driven through its earlier `observation_id`.
    observation_windows: HashMap<String, String>,
    /// `observation_id`s from withheld responses (or observations of banned windows kept across `end_turn`),
    /// so sequential/predictable `observation-N` values stored in the helper cannot bypass a withheld response.
    refused_observations: HashSet<String>,
}

impl WindowRules {
    /// The host's own window handles (as the helper writes window ids), refreshed before each request.
    pub fn set_own_windows(&mut self, ids: impl IntoIterator<Item = String>) {
        self.own = ids
            .into_iter()
            .map(|id| canonical_window_id(&id))
            .filter(|id| !id.is_empty())
            .collect();
    }

    fn is_window_banned(&self, canonical_id: &str) -> bool {
        self.own.contains(canonical_id) || self.refused.contains(canonical_id)
    }

    /// Whether a request names a window or observation the host never lets the helper act on.
    pub fn refuses_request(&self, params: &Map<String, Value>) -> bool {
        if window_id(params.get("window_id")).is_some_and(|id| self.is_window_banned(&id)) {
            return true;
        }
        if let Some(obs_id) = params.get("observation_id").and_then(Value::as_str) {
            if self.refused_observations.contains(obs_id) {
                return true;
            }
            if self
                .observation_windows
                .get(obs_id)
                .is_some_and(|wid| self.is_window_banned(wid))
            {
                return true;
            }
        }
        false
    }

    /// Clears active-turn `observation_id -> window_id` bindings after `end_turn` while preserving sticky bans.
    pub fn on_end_turn(&mut self) {
        let banned_obs: Vec<String> = self
            .observation_windows
            .iter()
            .filter(|(_, wid)| self.is_window_banned(wid))
            .map(|(obs_id, _)| obs_id.clone())
            .collect();
        self.refused_observations.extend(banned_obs);
        self.observation_windows.clear();
    }

    /// Whether a window (`{id, app_id, title}`) may be shown to the cloud; a banned one is remembered by canonical id.
    fn allowed(&mut self, window: &Value) -> bool {
        let id = window_id(window.get("id")).unwrap_or_default();
        let app_id = window
            .get("app_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let display_name = window
            .get("display_name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let title = window
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let banned = self.is_window_banned(&id)
            || identity_banned(app_id, display_name)
            || title_banned(title);
        if banned && !id.is_empty() {
            self.refused.insert(id);
        }
        !banned
    }

    /// Applies the rules to a successful response: lists lose the banned windows and applications, and any response
    /// carrying `"window"` (`observe_window`, `action_receipt`, `action_handoff`) is checked and tracked. Returns
    /// false when the response must be withheld (observation/receipt/handoff of a banned window).
    pub fn filter_response(&mut self, method: &str, result: &mut Value) -> bool {
        match method {
            "list_windows" => {
                if let Some(windows) = result.get_mut("windows").and_then(Value::as_array_mut) {
                    windows.retain(|window| self.allowed(window));
                }
                true
            }
            "list_apps" => {
                if let Some(apps) = result.get_mut("apps").and_then(Value::as_array_mut) {
                    apps.retain_mut(|app| {
                        let id = app.get("id").and_then(Value::as_str).unwrap_or_default();
                        let name = app
                            .get("display_name")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if identity_banned(id, name) {
                            if let Some(windows) = app.get("windows").and_then(Value::as_array) {
                                for window in windows {
                                    if let Some(id) = window_id(window.get("id")) {
                                        self.refused.insert(id);
                                    }
                                }
                            }
                            return false;
                        }
                        if let Some(windows) = app.get_mut("windows").and_then(Value::as_array_mut)
                        {
                            windows.retain(|window| self.allowed(window));
                        }
                        true
                    });
                }
                true
            }
            _ => {
                let obs_id = result
                    .get("observation_id")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                match result.get("window").cloned() {
                    Some(window) => {
                        let wid = window_id(window.get("id"));
                        if !self.allowed(&window) {
                            if let Some(obs_id) = obs_id {
                                self.refused_observations.insert(obs_id);
                            }
                            return false;
                        }
                        if let (Some(obs_id), Some(wid)) = (obs_id, wid) {
                            self.observation_windows.insert(obs_id, wid);
                        }
                        true
                    }
                    None => true,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn params(value: Value) -> Map<String, Value> {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn lists_leave_out_onesay_credential_and_password_windows_and_requests_on_them_are_refused() {
        let mut rules = WindowRules::default();
        rules.set_own_windows(["10".to_string()]);
        let mut listed = json!({"windows": [
            {"id": "10", "app_id": "process:c:/x/host.exe", "title": "Settings"},
            {"id": "11", "app_id": "process:c:/windows/notepad.exe", "title": "Untitled - Notepad"},
            {"id": "12", "app_id": "process:c:/program files/onesay/onesay-agent-desktop.exe", "title": "Workspace"},
            {"id": "13", "app_id": "process:c:/windows/system32/credentialuibroker.exe", "title": "Windows Security"},
            {"id": "14", "app_id": "process:c:/x/app.exe", "title": "Enter your Password"},
        ]});
        assert!(rules.filter_response("list_windows", &mut listed));
        let ids: Vec<_> = listed["windows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["11"]);
        for id in ["10", "12", "13", "14"] {
            assert!(
                rules.refuses_request(&params(json!({"window_id": id}))),
                "window {id}"
            );
        }
        assert!(!rules.refuses_request(&params(json!({"window_id": "11"}))));
        assert!(
            !rules.refuses_request(&params(json!({"app": "notepad"}))),
            "no window named"
        );
    }

    #[test]
    fn apps_are_filtered_and_an_observation_of_a_banned_window_is_withheld() {
        let mut rules = WindowRules::default();
        let mut apps = json!({"apps": [
            {"id": "process:c:/program files/onesay/onesay-agent-desktop.exe", "display_name": "OneSay Desktop", "windows": [{"id": "20", "app_id": "a", "title": "t"}]},
            {"id": "process:c:/windows/notepad.exe", "display_name": "Notepad", "windows": [
                {"id": "21", "app_id": "process:c:/windows/notepad.exe", "title": "notes"},
                {"id": "22", "app_id": "process:c:/windows/notepad.exe", "title": "Authenticate to continue"},
            ]},
        ]});
        assert!(rules.filter_response("list_apps", &mut apps));
        assert_eq!(apps["apps"].as_array().unwrap().len(), 1);
        assert_eq!(apps["apps"][0]["windows"].as_array().unwrap().len(), 1);
        assert!(rules.refuses_request(&params(json!({"window_id": "20"}))));
        assert!(rules.refuses_request(&params(json!({"window_id": "22"}))));
        // A title that changes to a password prompt after listing is caught when it is observed.
        let mut observed = json!({"observation_id": "o", "window": {"id": "21", "app_id": "process:c:/windows/notepad.exe", "title": "Password required"}});
        assert!(!rules.filter_response("observe_window", &mut observed));
        assert!(rules.refuses_request(&params(json!({"window_id": "21"}))));
        let mut fine = json!({"observation_id": "o", "window": {"id": "23", "app_id": "process:c:/windows/calc.exe", "title": "Calculator"}});
        assert!(rules.filter_response("observe_window", &mut fine));
        assert!(
            rules.refuses_request(&params(json!({"window_id": 21}))),
            "a numeric id is the same window"
        );
    }

    #[test]
    fn identity_and_title_rules() {
        assert!(identity_banned("process:c:/x/OneSay.exe", ""));
        assert!(identity_banned("", "Credential Manager"));
        assert!(!identity_banned(
            "process:c:/windows/notepad.exe",
            "Notepad"
        ));
        assert!(title_banned("polkit agent"));
        assert!(!title_banned("Inbox"));
    }

    #[test]
    fn non_canonical_window_ids_cannot_bypass_own_or_refused_sets() {
        let mut rules = WindowRules::default();
        rules.set_own_windows(["0012345".to_string()]);
        let mut listed = json!({"windows": [
            {"id": "54321", "app_id": "process:c:/x/app.exe", "title": "Enter password"},
        ]});
        assert!(rules.filter_response("list_windows", &mut listed));
        for variant in ["12345", "+12345", "012345", " 0012345 ", "+0012345"] {
            assert!(
                rules.refuses_request(&params(json!({"window_id": variant}))),
                "own variant {variant} must be refused"
            );
        }
        for variant in ["54321", "+54321", "054321", " +0054321 "] {
            assert!(
                rules.refuses_request(&params(json!({"window_id": variant}))),
                "refused variant {variant} must be refused"
            );
        }
        assert!(rules.refuses_request(&params(json!({"window_id": 12345}))));
        assert!(rules.refuses_request(&params(json!({"window_id": 54321}))));
    }

    #[test]
    fn refused_and_re_titled_observation_ids_cannot_bypass_window_ban() {
        let mut rules = WindowRules::default();
        // 1. Allowed observation recorded -> later window title turns into a password prompt -> old observation_id is refused.
        let mut ok_obs = json!({
            "observation_id": "observation-1",
            "window": {"id": "200", "app_id": "process:c:/windows/notepad.exe", "title": "Draft"}
        });
        assert!(rules.filter_response("observe_window", &mut ok_obs));
        assert!(!rules.refuses_request(&params(json!({"observation_id": "observation-1"}))));

        let mut list_now = json!({"windows": [
            {"id": "200", "app_id": "process:c:/windows/notepad.exe", "title": "Enter your Password"},
        ]});
        assert!(rules.filter_response("list_windows", &mut list_now));
        assert!(
            rules.refuses_request(&params(json!({"observation_id": "observation-1"}))),
            "prior observation_id of a newly banned window must be refused"
        );

        // 2. Withheld observation_window stores predictable observation-2 in helper -> host refuses observation-2 even without window_id.
        let mut withheld = json!({
            "observation_id": "observation-2",
            "window": {"id": "201", "app_id": "process:c:/x/app.exe", "title": "Authenticate"}
        });
        assert!(!rules.filter_response("observe_window", &mut withheld));
        assert!(
            rules.refuses_request(&params(json!({"observation_id": "observation-2"}))),
            "predictable observation_id from withheld response must be refused"
        );

        // 3. Even a withheld observation without a window.id still bans its observation_id.
        let mut no_id = json!({
            "observation_id": "observation-3",
            "window": {"app_id": "process:c:/x/onesay.exe", "title": "Settings"}
        });
        assert!(!rules.filter_response("observe_window", &mut no_id));
        assert!(rules.refuses_request(&params(json!({"observation_id": "observation-3"}))));

        // 4. end_turn preserves sticky bans on refused observations and windows.
        rules.on_end_turn();
        assert!(rules.refuses_request(&params(json!({"observation_id": "observation-1"}))));
        assert!(rules.refuses_request(&params(json!({"observation_id": "observation-2"}))));
        assert!(rules.refuses_request(&params(json!({"window_id": "200"}))));
    }

    #[test]
    fn mutation_action_receipt_and_action_handoff_enforce_window_and_observation_bans() {
        let mut rules = WindowRules::default();
        rules.set_own_windows(["999".to_string()]);

        // Allowed action_receipt registers its refreshed observation_id -> window_id.
        let mut ok_receipt = json!({
            "dispatched": true,
            "observation_id": "observation-10",
            "window": {"id": "300", "app_id": "process:c:/windows/notepad.exe", "title": "Editor"},
            "accessibility": {"available": true, "elements": []}
        });
        assert!(rules.filter_response("click", &mut ok_receipt));
        assert!(!rules.refuses_request(&params(json!({"observation_id": "observation-10"}))));

        // action_receipt whose window title turned into a password prompt is withheld & bans both window and observation_id.
        let mut banned_receipt = json!({
            "dispatched": true,
            "observation_id": "observation-11",
            "window": {"id": "300", "app_id": "process:c:/windows/notepad.exe", "title": "Password prompt"},
            "accessibility": {"available": true, "elements": [{"id": "e1", "name": "Secret"}]}
        });
        assert!(!rules.filter_response("click", &mut banned_receipt));
        assert!(rules.refuses_request(&params(json!({"observation_id": "observation-11"}))));
        assert!(rules.refuses_request(&params(json!({"observation_id": "observation-10"}))));
        assert!(rules.refuses_request(&params(json!({"window_id": "+300"}))));

        // action_handoff shifting focus to a password/credential/own window is withheld and bans the window.
        let mut handoff_pw = json!({
            "dispatched": true,
            "requires_observe": true,
            "next_action": "observe_window",
            "window": {"id": "301", "app_id": "process:c:/windows/system32/credentialuibroker.exe", "title": "Windows Security"}
        });
        assert!(!rules.filter_response("invoke_element", &mut handoff_pw));
        assert!(rules.refuses_request(&params(json!({"window_id": "0301"}))));

        let mut handoff_own = json!({
            "dispatched": true,
            "requires_observe": true,
            "next_action": "observe_window",
            "window": {"id": "999", "app_id": "process:c:/x/host.exe", "title": "Settings"}
        });
        assert!(!rules.filter_response("press_key", &mut handoff_own));
    }

    #[test]
    fn bans_localized_zh_ja_auth_dialogs_password_managers_and_bidi_evasion() {
        for title in [
            "Credential Manager",
            "Windows 安全中心",
            "Windows 安全",
            "请输入密码以继续",
            "身份验证请求",
            "保存的凭据",
            "用户帐户控制",
            "钥匙串访问",
            "Windows セキュリティ",
            "パスワードを入力してください",
            "ユーザー認証が必要です",
            "資格情報マネージャー",
            "セキュリティ警告",
            "セキュリティの警告",
            "セキュリティの確認",
            "ユーザー アカウント制御",
            "ユーザーアカウント制御",
            "キーチェーンアクセス",
            "Pass\u{200B}word required",
            "输入\u{202E}密码",
        ] {
            assert!(
                title_banned(title),
                "localized/evasion auth title must be banned: {title}"
            );
        }
        assert!(!title_banned("项目周报 - 记事本"));
        assert!(!title_banned("議事録 - メモ帳"));
        assert!(!title_banned("セキュリティ設計書 - メモ帳"));

        for (app_id, name) in [
            (
                "process:c:/program files/keepass/keepass.exe",
                "Database.kdbx",
            ),
            ("process:c:/program files/bitwarden/bitwarden.exe", "Vault"),
            (
                "process:c:/program files/1password/1password.exe",
                "1Password",
            ),
            ("process:c:/program files/lastpass/lastpass.exe", "LastPass"),
            ("process:c:/program files/dashlane/dashlane.exe", "Dashlane"),
            ("process:c:/program files/enpass/enpass.exe", "Enpass"),
            ("bundle:com.apple.keychainaccess", "Keychain Access"),
            ("bundle:com.apple.SecurityAgent", "SecurityAgent"),
            ("process:c:/windows/system32/consent.exe", "UAC"),
            (
                "process:c:/windows/system32/CredentialUIBroker.exe",
                "Dialog",
            ),
            ("process:c:/x/app.exe", "Kee\u{200E}Pass"),
        ] {
            assert!(
                identity_banned(app_id, name),
                "password manager / OS auth broker must be banned: ({app_id}, {name})"
            );
        }

        // WindowRules filters localized auth dialogs and password managers out of list_windows and refuses subsequent calls.
        let mut rules = WindowRules::default();
        let mut listed = json!({"windows": [
            {"id": "401", "app_id": "process:c:/program files/bitwarden/bitwarden.exe", "title": "Vault"},
            {"id": "402", "app_id": "process:c:/x/dialog.exe", "title": "Windows 安全中心"},
            {"id": "403", "app_id": "process:c:/x/dialog.exe", "title": "パスワード入力"},
            {"id": "404", "app_id": "process:c:/windows/system32/consent.exe", "title": "Dialog"},
            {"id": "405", "app_id": "process:c:/windows/notepad.exe", "title": "Notes"},
        ]});
        assert!(rules.filter_response("list_windows", &mut listed));
        let ids: Vec<_> = listed["windows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["405"]);
        for id in ["401", "402", "403", "404"] {
            assert!(rules.refuses_request(&params(json!({"window_id": id}))));
        }
    }
}
