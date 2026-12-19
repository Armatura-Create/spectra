//! Steam files and identifiers (DESIGN §9.2, §9.5). Pure parsing here; registry
//! reads live in `win::steam_registry`.
//!
//! Minimisation (D14, AGENTS §5): only SteamID64s and timestamps leave this module,
//! never account or persona names.

use std::path::{Path, PathBuf};

use spectra_protocol::report::SteamAccount;

use crate::vdf::{self, Vdf};

/// CS2's Steam app id.
pub const CS2_APP_ID: &str = "730";
const STEAMID64_BASE: u64 = 76_561_197_960_265_728;

/// `HKU\<SID>\Software\Valve\Steam\ActiveProcess\ActiveUser` holds the 32-bit
/// account id; 0 means nobody is logged in.
pub fn steamid64_from_account_id(account_id: u32) -> Option<u64> {
    (account_id != 0).then(|| STEAMID64_BASE + u64::from(account_id))
}

/// Inverse of [`steamid64_from_account_id`] (for `userdata\<account id>` paths).
pub fn account_id_from_steamid64(steamid64: u64) -> Option<u32> {
    steamid64
        .checked_sub(STEAMID64_BASE)
        .and_then(|id| u32::try_from(id).ok())
}

/// Accounts from `config\loginusers.vdf`, sorted by SteamID64.
pub fn parse_login_users(text: &str) -> Vec<SteamAccount> {
    let Ok(doc) = vdf::parse(text) else {
        return Vec::new();
    };
    let mut accounts: Vec<SteamAccount> = doc
        .get("users")
        .map(Vdf::entries)
        .unwrap_or_default()
        .iter()
        .filter(|(id, _)| id.len() == 17 && id.bytes().all(|b| b.is_ascii_digit()))
        .map(|(id, user)| SteamAccount {
            steamid64: id.clone(),
            most_recent: user.get("MostRecent").and_then(Vdf::as_str) == Some("1"),
            last_login: user
                .get("Timestamp")
                .and_then(Vdf::as_str)
                .and_then(|t| t.parse::<i64>().ok())
                .and_then(crate::rfc3339),
        })
        .collect();
    accounts.sort_by(|a, b| a.steamid64.cmp(&b.steamid64));
    accounts
}

/// Steam library roots from `steamapps\libraryfolders.vdf`. Libraries that list
/// CS2 come first; the Steam root itself is always included as a fallback.
pub fn parse_library_folders(text: &str, steam_root: &Path) -> Vec<PathBuf> {
    let mut with_cs2 = Vec::new();
    let mut others = Vec::new();
    if let Ok(doc) = vdf::parse(text) {
        for (_, folder) in doc
            .get("libraryfolders")
            .map(Vdf::entries)
            .unwrap_or_default()
        {
            let Some(path) = folder.get("path").and_then(Vdf::as_str) else {
                continue;
            };
            let has_cs2 = folder.at(&["apps", CS2_APP_ID]).is_some();
            if has_cs2 { &mut with_cs2 } else { &mut others }.push(PathBuf::from(path));
        }
    }
    with_cs2.extend(others);
    // Windows paths are case-insensitive, and the registry's `SteamPath` is often
    // lower-case (`c:/program files (x86)/steam`) while this file keeps the case.
    if !with_cs2
        .iter()
        .any(|p| p.as_os_str().eq_ignore_ascii_case(steam_root.as_os_str()))
    {
        with_cs2.push(steam_root.to_path_buf());
    }
    with_cs2
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppManifest {
    pub build_id: Option<String>,
    pub install_dir: Option<String>,
}

/// `steamapps\appmanifest_730.acf`.
pub fn parse_app_manifest(text: &str) -> Option<AppManifest> {
    let doc = vdf::parse(text).ok()?;
    let state = doc.get("AppState")?;
    let field = |name| state.get(name).and_then(Vdf::as_str).map(str::to_owned);
    Some(AppManifest {
        build_id: field("buildid"),
        install_dir: field("installdir"),
    })
}

/// Launch options of CS2 from `userdata\<id>\config\localconfig.vdf`.
pub fn parse_launch_options(text: &str) -> Option<String> {
    let doc = vdf::parse(text).ok()?;
    doc.at(&[
        "UserLocalConfigStore",
        "Software",
        "Valve",
        "Steam",
        "apps",
        CS2_APP_ID,
        "LaunchOptions",
    ])
    .and_then(Vdf::as_str)
    .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steamid_round_trip() {
        assert_eq!(
            steamid64_from_account_id(22202),
            Some(76_561_197_960_287_930)
        );
        assert_eq!(steamid64_from_account_id(0), None);
        assert_eq!(
            account_id_from_steamid64(76_561_197_960_287_930),
            Some(22202)
        );
        assert_eq!(account_id_from_steamid64(5), None);
    }

    #[test]
    fn login_users_keep_ids_and_times_only() {
        let text = r#""users" {
            "76561197960287930" { "AccountName" "secret_login" "PersonaName" "Nick" "MostRecent" "1" "Timestamp" "1797590000" }
            "76561197960287931" { "AccountName" "other" "MostRecent" "0" "Timestamp" "bad" }
            "not-an-id" { "MostRecent" "1" }
        }"#;
        let accounts = parse_login_users(text);
        assert_eq!(accounts.len(), 2);
        assert!(accounts[0].most_recent);
        assert_eq!(
            accounts[0].last_login.as_deref(),
            Some("2026-12-18T10:33:20Z")
        );
        assert_eq!(accounts[1].last_login, None);
        let json = serde_json::to_string(&accounts).unwrap();
        assert!(
            !json.contains("secret_login") && !json.contains("Nick"),
            "{json}"
        );
    }

    #[test]
    fn libraries_with_cs2_first_and_root_fallback() {
        let text = r#""libraryfolders" {
            "0" { "path" "C:\\Steam" "apps" { "228980" "1" } }
            "1" { "path" "D:\\SteamLibrary" "apps" { "730" "1" } }
        }"#;
        let root = Path::new("C:\\Steam");
        assert_eq!(
            parse_library_folders(text, root),
            [
                PathBuf::from("D:\\SteamLibrary"),
                PathBuf::from("C:\\Steam")
            ]
        );
        assert_eq!(
            parse_library_folders("garbage {", root),
            [PathBuf::from("C:\\Steam")]
        );
        // Seen on Windows: the registry root is lower-case, the file is not.
        assert_eq!(
            parse_library_folders(text, Path::new("c:\\steam")),
            [
                PathBuf::from("D:\\SteamLibrary"),
                PathBuf::from("C:\\Steam")
            ],
            "the root is not listed twice"
        );
    }

    #[test]
    fn manifest_and_launch_options() {
        let manifest = parse_app_manifest(r#""AppState" { "appid" "730" "installdir" "Counter-Strike Global Offensive" "buildid" "20481234" }"#).unwrap();
        assert_eq!(manifest.build_id.as_deref(), Some("20481234"));
        assert_eq!(
            manifest.install_dir.as_deref(),
            Some("Counter-Strike Global Offensive")
        );

        let local = r#""UserLocalConfigStore" { "Software" { "Valve" { "Steam" { "Apps" { "730" { "LaunchOptions" "-novid -insecure" } } } } } }"#;
        assert_eq!(
            parse_launch_options(local).as_deref(),
            Some("-novid -insecure")
        );
        assert_eq!(parse_launch_options("\"x\" {}"), None);
    }
}
