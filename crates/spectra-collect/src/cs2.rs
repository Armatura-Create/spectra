//! CS2 installation facts (DESIGN §9.5, §9.8): where it is, which build,
//! executables in the game's binary directories, `.cfg` files, demo list.
//! Files on disk only — the running `cs2.exe` is never opened beyond
//! `PROCESS_QUERY_LIMITED_INFORMATION` (D12; see `win::process`).

use std::path::{Path, PathBuf};

use spectra_protocol::report::{ConfigFile, Cs2Inventory, DemoFile};

use crate::Collected;
use crate::files::{self, has_extension, read_limited};
use crate::steam::{self, AppManifest, CS2_APP_ID};

pub const MAX_GAME_FILES: usize = 2000;
pub const MAX_DEMOS: usize = 500;
/// D24: at most 64 KiB per config file and 1 MiB in total.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;
pub const MAX_CONFIG_TOTAL: usize = 1024 * 1024;
const MAX_VDF_BYTES: usize = 8 * 1024 * 1024;

/// Directories (relative to the install) whose executables are inventoried.
/// Paths are built from components: joining "a/b" would put `/` into Windows
/// paths in the report and break rule globs and comparisons.
const BINARY_DIRS: [&[&str]; 2] = [&["game", "bin", "win64"], &["game", "csgo", "bin", "win64"]];
const DEMO_DIRS: [&[&str]; 2] = [&["game", "csgo"], &["game", "csgo", "replays"]];
const CONFIG_DIR: &[&str] = &["game", "csgo", "cfg"];

fn join_all(base: &Path, parts: &[&str]) -> PathBuf {
    parts
        .iter()
        .fold(base.to_path_buf(), |path, part| path.join(part))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cs2Location {
    pub library: PathBuf,
    pub install: PathBuf,
    pub manifest: AppManifest,
}

/// Finds the CS2 install through the Steam libraries.
pub fn locate(steam_root: &Path) -> Option<Cs2Location> {
    let folders = read_limited(
        &join_all(steam_root, &["steamapps", "libraryfolders.vdf"]),
        MAX_VDF_BYTES,
    )
    .map(|(text, _)| text)
    .unwrap_or_default();
    steam::parse_library_folders(&folders, steam_root)
        .into_iter()
        .find_map(|library| {
            let manifest_path = join_all(
                &library,
                &["steamapps", &format!("appmanifest_{CS2_APP_ID}.acf")],
            );
            let (text, _) = read_limited(&manifest_path, MAX_VDF_BYTES).ok()?;
            let manifest = steam::parse_app_manifest(&text)?;
            let install = join_all(
                &library,
                &["steamapps", "common", manifest.install_dir.as_deref()?],
            );
            install.is_dir().then_some(Cs2Location {
                library,
                install,
                manifest,
            })
        })
}

/// CS2 launch options for a Steam account (`userdata\<id>\config\localconfig.vdf`).
pub fn launch_options(steam_root: &Path, account_id: u32) -> Option<String> {
    let path = join_all(
        steam_root,
        &[
            "userdata",
            &account_id.to_string(),
            "config",
            "localconfig.vdf",
        ],
    );
    let (text, truncated) = read_limited(&path, MAX_VDF_BYTES).ok()?;
    if truncated {
        return None;
    }
    steam::parse_launch_options(&text)
}

/// Files of one directory (not recursive) passing `keep`, sorted by path.
fn list(dir: &Path, keep: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|p| p.is_file() && keep(p))
        .collect();
    paths.sort();
    paths
}

/// Inventory of the installation. Per-account configs come only from the *active*
/// Steam account's `userdata\<id>\730\local\cfg` (D36): other people on the same PC
/// are not being checked.
pub fn inventory(
    steam_root: &Path,
    location: &Cs2Location,
    active_account: Option<u32>,
    launch_options: Option<String>,
) -> Collected<Cs2Inventory> {
    let mut missing = Vec::new();

    let mut game_files = Vec::new();
    for dir in BINARY_DIRS {
        let dir = join_all(&location.install, dir);
        if !dir.is_dir() {
            missing.push(dir.display().to_string());
            continue;
        }
        game_files.extend(list(&dir, |p| has_extension(p, &["exe", "dll", "sys"])));
    }
    let files_truncated = game_files.len() > MAX_GAME_FILES;
    game_files.truncate(MAX_GAME_FILES);

    let mut config_dirs = vec![join_all(&location.install, CONFIG_DIR)];
    config_dirs.extend(active_account.iter().map(|id| {
        join_all(
            steam_root,
            &["userdata", &id.to_string(), CS2_APP_ID, "local", "cfg"],
        )
    }));
    let (configs, configs_truncated) = read_configs(&config_dirs);

    let mut demos: Vec<DemoFile> = DEMO_DIRS
        .iter()
        .flat_map(|dir| {
            list(&join_all(&location.install, dir), |p| {
                has_extension(p, &["dem"])
            })
        })
        .filter_map(|path| {
            let metadata = std::fs::metadata(&path).ok()?;
            Some(DemoFile {
                name: path.file_name()?.to_string_lossy().into_owned(),
                size: metadata.len(),
                modified: metadata.modified().ok().and_then(crate::rfc3339_system),
            })
        })
        .collect();
    demos.sort_by(|a, b| a.name.cmp(&b.name));
    let demos_truncated = demos.len() > MAX_DEMOS;
    demos.truncate(MAX_DEMOS);

    let mut collected = Collected::completed(Cs2Inventory {
        install_path: Some(location.install.display().to_string()),
        build_id: location.manifest.build_id.clone(),
        launch_options,
        files: game_files.iter().map(|p| files::file_meta(p)).collect(),
        configs,
        demos,
    });
    for dir in missing {
        // Stable code in `limitations`, the path in the error message.
        collected.note("missing_directory", dir);
    }
    if files_truncated || configs_truncated || demos_truncated {
        collected.mark_truncated();
    }
    collected
}

/// D35: values of `*password*` cvars (rcon_password, sv_password, password, …) are
/// replaced: the admin sees that one is set, the backend never gets the secret.
pub const REDACTED: &str = "\"[redacted]\"";

pub fn redact_passwords(cfg: &str) -> String {
    cfg.split_inclusive('\n')
        .map(|line| {
            let (code, comment) = match line.find("//") {
                Some(i) => line.split_at(i),
                None => (line, ""),
            };
            let commands: Vec<String> = code
                .split(';')
                .map(|command| {
                    let trimmed = command.trim_start();
                    let indent = &command[..command.len() - trimmed.len()];
                    let name = trimmed.split_whitespace().next().unwrap_or("");
                    let ends_line = trimmed.ends_with('\n');
                    let has_value = !trimmed[name.len()..].trim().is_empty();
                    if name.to_ascii_lowercase().contains("password") && has_value {
                        let tail = if ends_line && comment.is_empty() {
                            "\n"
                        } else {
                            " "
                        };
                        format!("{indent}{name} {REDACTED}{tail}")
                    } else {
                        command.to_owned()
                    }
                })
                .collect();
            format!("{}{comment}", commands.join(";"))
        })
        .collect()
}

fn read_configs(dirs: &[PathBuf]) -> (Vec<ConfigFile>, bool) {
    let mut configs = Vec::new();
    let mut budget = MAX_CONFIG_TOTAL;
    let mut truncated = false;
    for path in dirs
        .iter()
        .flat_map(|dir| list(dir, |p| has_extension(p, &["cfg"])))
    {
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let limit = MAX_CONFIG_BYTES.min(budget);
        let (content, cut) = match read_limited(&path, limit) {
            Ok((text, cut)) if limit > 0 => (Some(redact_passwords(&text)), cut),
            _ => (None, size > 0),
        };
        budget -= content.as_ref().map_or(0, String::len).min(budget);
        truncated |= cut;
        configs.push(ConfigFile {
            path: path.display().to_string(),
            size,
            content,
            truncated: cut,
        });
    }
    (configs, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::tests::TempDir;
    use spectra_protocol::report::CheckStatus;

    fn fake_install(dir: &TempDir) -> PathBuf {
        let steam = dir.0.join("Steam");
        let library = dir.0.join("Library");
        dir.write(
            "Steam/steamapps/libraryfolders.vdf",
            format!(
                r#""libraryfolders" {{ "1" {{ "path" "{}" "apps" {{ "730" "1" }} }} }}"#,
                library.display().to_string().replace('\\', "\\\\")
            )
            .as_bytes(),
        );
        dir.write(
            "Library/steamapps/appmanifest_730.acf",
            br#""AppState" { "installdir" "CS2" "buildid" "777" }"#,
        );
        dir.write("Library/steamapps/common/CS2/game/bin/win64/cs2.exe", b"MZ");
        dir.write(
            "Library/steamapps/common/CS2/game/bin/win64/dxgi.dll",
            b"MZ",
        );
        dir.write(
            "Library/steamapps/common/CS2/game/bin/win64/readme.txt",
            b"no",
        );
        dir.write(
            "Library/steamapps/common/CS2/game/csgo/cfg/autoexec.cfg",
            b"bind mwheeldown +jump",
        );
        dir.write(
            "Library/steamapps/common/CS2/game/csgo/replays/match.dem",
            b"HL2DEMO",
        );
        dir.write(
            "Steam/userdata/22202/730/local/cfg/config.cfg",
            &vec![b'x'; MAX_CONFIG_BYTES + 10],
        );
        dir.write("Steam/userdata/22202/config/localconfig.vdf", br#""UserLocalConfigStore" { "Software" { "Valve" { "Steam" { "apps" { "730" { "LaunchOptions" "-novid" } } } } } }"#);
        steam
    }

    #[test]
    fn finds_and_inventories_an_installation() {
        let dir = TempDir::new("cs2");
        let steam = fake_install(&dir);
        let location = locate(&steam).unwrap();
        assert_eq!(location.manifest.build_id.as_deref(), Some("777"));

        let options = launch_options(&steam, 22202);
        assert_eq!(options.as_deref(), Some("-novid"));
        let collected = inventory(&steam, &location, Some(22202), options);
        let inv = &collected.value;

        let names: Vec<_> = inv
            .files
            .iter()
            .map(|f| {
                Path::new(&f.path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names, ["cs2.exe", "dxgi.dll"], "only executables, sorted");
        assert_eq!(inv.demos.len(), 1);
        assert_eq!(inv.configs.len(), 2);
        let big = inv
            .configs
            .iter()
            .find(|c| c.path.ends_with("config.cfg"))
            .unwrap();
        assert!(big.truncated && big.content.as_ref().unwrap().len() == MAX_CONFIG_BYTES);
        // One binary dir is missing in the fake install, and a config was cut.
        assert_eq!(collected.status, CheckStatus::Partial);
        let missing = &collected.errors[0];
        assert_eq!(missing.code, "missing_directory");
        assert!(
            Path::new(&missing.message)
                .ends_with(join_all(Path::new(""), &["csgo", "bin", "win64"]))
        );
    }

    #[test]
    fn passwords_are_redacted_everything_else_kept() {
        let cfg = "rcon_password \"hunter2\"\nsv_password secret; bind w +forward\n// password \"in comment\" stays\nname \"Player\"\n  Password abc // why\nbind mouse1 +attack";
        let out = redact_passwords(cfg);
        assert!(
            !out.contains("hunter2") && !out.contains("secret") && !out.contains("abc"),
            "{out}"
        );
        assert!(out.contains("rcon_password \"[redacted]\""), "{out}");
        assert!(out.contains("bind w +forward"), "{out}");
        assert!(out.contains("// password \"in comment\" stays"), "{out}");
        assert!(
            out.contains("name \"Player\"") && out.ends_with("bind mouse1 +attack"),
            "{out}"
        );
        assert_eq!(out.lines().count(), cfg.lines().count());
        // A bare cvar name without a value is left alone.
        assert_eq!(redact_passwords("sv_password\n"), "sv_password\n");
    }

    #[test]
    fn no_steam_no_cs2() {
        let dir = TempDir::new("empty");
        assert_eq!(locate(&dir.0), None);
    }
}
