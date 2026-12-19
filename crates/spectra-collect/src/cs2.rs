//! CS2 installation facts (DESIGN §9.5, §9.8): where it is, which build,
//! executables in the game's binary directories, `.cfg` files, demo list.
//! Files on disk only — the running `cs2.exe` is never opened beyond
//! `PROCESS_QUERY_LIMITED_INFORMATION` (D12; see `win::process`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use spectra_protocol::report::{
    ConfigFile, Cs2Inventory, DemoFile, TrustedLaunch, TrustedLaunchModule,
};

use crate::Collected;
use crate::files::{self, has_extension, read_limited, read_tail};
use crate::steam::{self, AppManifest, CS2_APP_ID};

pub const MAX_GAME_FILES: usize = 2000;
pub const MAX_DEMOS: usize = 500;
/// D24: at most 64 KiB per config file and 1 MiB in total.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;
pub const MAX_CONFIG_TOTAL: usize = 1024 * 1024;
const MAX_VDF_BYTES: usize = 8 * 1024 * 1024;
/// Config types whose content is sent (D24, D38): `.vcfg` holds binds and cvars.
const CONFIG_EXTENSIONS: [&str; 2] = ["cfg", "vcfg"];
/// CS2's module record: parsed into `trusted_launch`, never sent as text (D38).
pub const TRUSTED_LAUNCH_FILE: &str = "trustedlaunch.cfg";
/// The newest part of the record is read (CS2 appends): ~20× a 3-year history.
pub const MAX_TRUSTED_LAUNCH_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_TRUSTED_MODULES: usize = 256;
const MAX_MODULE_PATH_CHARS: usize = 1024;
/// Launch times keep only the high 32 bits of a FILETIME: 2^32 × 100 ns ≈ 429.5 s.
const HEADER_TIME_PRECISION_SECS: i64 = 430;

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
    steam::parse_launch_options(&text).map(|options| crate::redact::arguments(&options))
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

/// `cs2.install` (DESIGN §9.5): build, launch options and the executables in the
/// game's binary directories.
pub fn install(location: &Cs2Location, launch_options: Option<String>) -> Collected<Cs2Inventory> {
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

    let mut collected = Collected::completed(Cs2Inventory {
        install_path: Some(location.install.display().to_string()),
        build_id: location.manifest.build_id.clone(),
        launch_options,
        files: game_files.iter().map(|p| files::file_meta(p)).collect(),
        ..empty()
    });
    for dir in missing {
        // Stable code in `limitations`, the path in the error message.
        collected.note("missing_directory", dir);
    }
    if files_truncated {
        collected.mark_truncated();
    }
    collected
}

/// `cs2.artifacts` (DESIGN §9.8): `.cfg`/`.vcfg` files, the demo list and CS2's
/// module record. Per-account files come only from the *active* Steam account's
/// `userdata\<id>\730\local\cfg` (D36): other people on the same PC are not being
/// checked. `window_since` (Unix seconds) bounds the module record (D14).
pub fn artifacts(
    steam_root: &Path,
    location: &Cs2Location,
    active_account: Option<u32>,
    window_since: i64,
) -> Collected<Cs2Inventory> {
    let mut config_dirs = vec![join_all(&location.install, CONFIG_DIR)];
    let user_config_dir = active_account.map(|id| {
        join_all(
            steam_root,
            &["userdata", &id.to_string(), CS2_APP_ID, "local", "cfg"],
        )
    });
    config_dirs.extend(user_config_dir.clone());
    let (configs, configs_truncated) = read_configs(&config_dirs);
    let (trusted_launch, modules_truncated, record_cut) = user_config_dir
        .map(|dir| trusted_launch(&dir.join(TRUSTED_LAUNCH_FILE), window_since))
        .unwrap_or((None, false, false));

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
        configs,
        demos,
        trusted_launch,
        ..empty()
    });
    if active_account.is_none() {
        // D36: without a logged-in account we do not guess whose configs to read.
        collected
            .limitations
            .push("no_active_steam_account_user_configs_skipped".into());
    }
    if record_cut {
        collected
            .limitations
            .push("trusted_launch_oldest_entries_not_read".into());
    }
    if configs_truncated || demos_truncated || modules_truncated {
        collected.mark_truncated();
    }
    collected
}

/// [`install`] and [`artifacts`] together (for `examples/dump.rs`).
pub fn inventory(
    steam_root: &Path,
    location: &Cs2Location,
    active_account: Option<u32>,
    launch_options: Option<String>,
    window_since: i64,
) -> Collected<Cs2Inventory> {
    let mut collected = install(location, launch_options);
    let part = collected.absorb(artifacts(
        steam_root,
        location,
        active_account,
        window_since,
    ));
    merge(&mut collected.value, part);
    collected
}

fn empty() -> Cs2Inventory {
    Cs2Inventory {
        install_path: None,
        build_id: None,
        launch_options: None,
        files: Vec::new(),
        configs: Vec::new(),
        demos: Vec::new(),
        trusted_launch: None,
    }
}

/// Adds what `part` has to `into` (the two checks fill different fields).
/// Exhaustive destructuring: a new field is a compile error until merged.
pub fn merge(into: &mut Cs2Inventory, part: Cs2Inventory) {
    let Cs2Inventory {
        install_path,
        build_id,
        launch_options,
        files,
        configs,
        demos,
        trusted_launch,
    } = part;
    into.install_path = into.install_path.take().or(install_path);
    into.build_id = into.build_id.take().or(build_id);
    into.launch_options = into.launch_options.take().or(launch_options);
    into.files.extend(files);
    into.configs.extend(configs);
    into.demos.extend(demos);
    into.trusted_launch = into.trusted_launch.take().or(trusted_launch);
}

/// Third-party modules CS2 recorded within the window, with their files as they
/// are now. Returns (record, modules truncated, oldest part of the file not read).
fn trusted_launch(path: &Path, window_since: i64) -> (Option<TrustedLaunch>, bool, bool) {
    let Ok((text, cut)) = read_tail(path, MAX_TRUSTED_LAUNCH_BYTES) else {
        return (None, false, false);
    };
    let (launches, mut modules) = parse_trusted_launch(&text, window_since);
    let truncated = modules.len() > MAX_TRUSTED_MODULES;
    modules.truncate(MAX_TRUSTED_MODULES);
    for module in &mut modules {
        let on_disk = Path::new(&module.path);
        if on_disk.is_file() {
            module.file = Some(files::file_meta(on_disk));
        }
    }
    (Some(TrustedLaunch { launches, modules }), truncated, cut)
}

/// Parses `trustedlaunch.cfg` (format observed on Windows, not documented by Valve):
///
/// ```text
/// 3,3,<pid>,0x<high 32 bits of FILETIME>,0x<checksum>   one line per launch
/// ~C:\path\to\module.dll                                 a module in that launch
/// GXS:;TFL:…;DTR:…                                       per-module details (ignored)
/// ```
///
/// Returns the number of launches at or after `since` (Unix seconds) and the
/// unique modules they recorded, sorted by path; `file` is left empty.
pub fn parse_trusted_launch(text: &str, since: i64) -> (u32, Vec<TrustedLaunchModule>) {
    let mut launches = 0u32;
    let mut in_window = false;
    let mut launch_time = None;
    // path (lower-case key) → (path as recorded, launches, last launch index, last time)
    let mut seen: HashMap<String, (String, u32, u32, Option<i64>)> = HashMap::new();
    for line in text.lines() {
        if let Some(time) = launch_header_time(line) {
            // The real launch time is in [time, time + precision).
            in_window = time + HEADER_TIME_PRECISION_SECS > since;
            launch_time = Some(time);
            launches += u32::from(in_window);
            continue;
        }
        let Some(path) = line.strip_prefix('~') else {
            continue;
        };
        let path = path.trim();
        if !in_window || path.is_empty() {
            continue;
        }
        let path: String = path.chars().take(MAX_MODULE_PATH_CHARS).collect();
        let entry = seen
            .entry(path.to_lowercase())
            .or_insert_with(|| (path, 0, 0, None));
        if entry.2 != launches {
            entry.1 += 1;
            entry.2 = launches;
        }
        entry.3 = entry.3.max(launch_time);
    }
    let mut modules: Vec<TrustedLaunchModule> = seen
        .into_values()
        .map(|(path, count, _, time)| TrustedLaunchModule {
            path,
            launches: count,
            last_seen: time.and_then(crate::rfc3339),
            file: None,
        })
        .collect();
    modules.sort_by(|a, b| a.path.cmp(&b.path));
    (launches, modules)
}

/// `3,3,25188,0x1da3b5d,0x41086d3f` → Unix seconds of the launch.
fn launch_header_time(line: &str) -> Option<i64> {
    let fields: Vec<&str> = line.trim().split(',').collect();
    let [version, _, pid, time, checksum] = fields.as_slice() else {
        return None;
    };
    let decimal = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !decimal(version) || !decimal(pid) || !checksum.starts_with("0x") {
        return None;
    }
    let high = u64::from_str_radix(time.strip_prefix("0x")?, 16).ok()?;
    let filetime = u32::try_from(high).ok().map(|h| u64::from(h) << 32)?;
    i64::try_from(filetime / 10_000_000)
        .ok()
        .map(|seconds| seconds - 11_644_473_600)
}

fn read_configs(dirs: &[PathBuf]) -> (Vec<ConfigFile>, bool) {
    let mut configs = Vec::new();
    let mut budget = MAX_CONFIG_TOTAL;
    let mut truncated = false;
    let is_config = |p: &Path| {
        has_extension(p, &CONFIG_EXTENSIONS)
            && !p
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case(TRUSTED_LAUNCH_FILE))
    };
    for path in dirs.iter().flat_map(|dir| list(dir, is_config)) {
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let limit = MAX_CONFIG_BYTES.min(budget);
        let (content, cut) = match read_limited(&path, limit) {
            Ok((text, cut)) if limit > 0 => (Some(crate::redact::cfg(&text)), cut),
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
        // CS2 keeps binds and cvars in .vcfg (D38); `_lastclouded` copies are not configs.
        dir.write(
            "Steam/userdata/22202/730/local/cfg/cs2_user_keys_0_slot0.vcfg",
            b"\"config\"\n{\n\t\"bindings\"\n\t{\n\t\t\"MWHEELDOWN\"\t\t\"+jump\"\n\t}\n}\n",
        );
        dir.write(
            "Steam/userdata/22202/730/local/cfg/cs2_user_keys_0_slot0.vcfg_lastclouded",
            b"copy",
        );
        let module = library.join("steamapps/common/CS2/game/bin/win64/dxgi.dll");
        dir.write(
            "Steam/userdata/22202/730/local/cfg/trustedlaunch.cfg",
            format!(
                "{}~{}\nGXS:;TFL:19000000\n~C:\\gone\\hook.dll\nGXS:;\n",
                header(2_000_000_000),
                module.display()
            )
            .as_bytes(),
        );
        steam
    }

    /// A launch header line for Unix time `unix`, as CS2 writes it.
    fn header(unix: i64) -> String {
        let filetime = u64::try_from(unix + 11_644_473_600).unwrap() * 10_000_000;
        format!("3,3,4848,{:#x},0xcb29a25f\n", filetime >> 32)
    }

    /// `header` keeps only the high 32 bits of the FILETIME: the time it encodes.
    fn rounded(unix: i64) -> String {
        let filetime = u64::try_from(unix + 11_644_473_600).unwrap() * 10_000_000;
        let seconds = i64::try_from((filetime >> 32 << 32) / 10_000_000).unwrap();
        crate::rfc3339(seconds - 11_644_473_600).unwrap()
    }

    #[test]
    fn trusted_launch_record_is_windowed_and_deduplicated() {
        let (old, recent, latest) = (1_700_000_000, 2_000_000_000, 2_000_003_600);
        let text = [
            "garbage before the first launch\n~C:\\orphan.dll\n".to_owned(),
            header(old).replacen("3,3", "2,2", 1),
            "~C:\\Old\\only-before-window.dll\nGXS:;\n~C:\\Tools\\Shared.dll\n".into(),
            header(recent),
            "~C:\\Tools\\Shared.dll\nGXS:;TFL:19000000\n~C:\\Overlay\\hook.dll\n".into(),
            header(latest),
            "~c:\\overlay\\HOOK.dll\n~c:\\overlay\\hook.dll\n~\n3,3,x,0x1,0x2\n".into(),
        ]
        .concat();
        let (launches, modules) = parse_trusted_launch(&text, recent);
        assert_eq!(launches, 2, "only launches inside the window");
        let summary: Vec<_> = modules
            .iter()
            .map(|m| (m.path.as_str(), m.launches, m.last_seen.clone()))
            .collect();
        assert_eq!(
            summary,
            [
                ("C:\\Overlay\\hook.dll", 2, Some(rounded(latest))),
                ("C:\\Tools\\Shared.dll", 1, Some(rounded(recent))),
            ],
            "case-insensitive paths, counted once per launch, sorted"
        );
        assert!(modules.iter().all(|m| m.file.is_none()));

        let (launches, modules) = parse_trusted_launch(&text, 0);
        assert_eq!((launches, modules.len()), (3, 3));
        assert_eq!(parse_trusted_launch("", 0), (0, Vec::new()));
    }

    #[test]
    fn finds_and_inventories_an_installation() {
        let dir = TempDir::new("cs2");
        let steam = fake_install(&dir);
        let location = locate(&steam).unwrap();
        assert_eq!(location.manifest.build_id.as_deref(), Some("777"));

        let options = launch_options(&steam, 22202);
        assert_eq!(options.as_deref(), Some("-novid"));
        let collected = inventory(&steam, &location, Some(22202), options, 1_900_000_000);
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
        let config_names: Vec<_> = inv
            .configs
            .iter()
            .map(|c| Path::new(&c.path).file_name().unwrap().to_string_lossy())
            .collect();
        assert_eq!(
            config_names,
            ["autoexec.cfg", "config.cfg", "cs2_user_keys_0_slot0.vcfg"],
            "trustedlaunch.cfg is parsed, not sent as text (D38)"
        );
        let keys = inv.configs[2].content.as_deref().unwrap();
        assert!(keys.contains("\"+jump\""), "{keys}");

        let record = inv.trusted_launch.as_ref().unwrap();
        assert_eq!(record.launches, 1);
        assert_eq!(record.modules.len(), 2);
        let module = |suffix: &str| {
            record
                .modules
                .iter()
                .find(|m| m.path.ends_with(suffix))
                .unwrap()
        };
        assert!(module("hook.dll").file.is_none(), "deleted since");
        let dxgi = module("dxgi.dll").file.as_ref().unwrap();
        assert_eq!(dxgi.size, Some(2), "on-disk metadata");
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
    fn install_and_artifacts_are_separate_checks() {
        let dir = TempDir::new("cs2-split");
        let steam = fake_install(&dir);
        let location = locate(&steam).unwrap();

        let install = install(&location, None);
        assert_eq!(install.value.files.len(), 2);
        assert!(install.value.configs.is_empty() && install.value.trusted_launch.is_none());
        assert_eq!(install.errors[0].code, "missing_directory");

        let artifacts = artifacts(&steam, &location, None, 0);
        assert!(artifacts.value.files.is_empty() && artifacts.value.install_path.is_none());
        assert_eq!(
            artifacts.value.configs.len(),
            1,
            "no account: game configs only (D36)"
        );
        assert!(artifacts.value.trusted_launch.is_none());
        assert_eq!(
            artifacts.limitations,
            ["no_active_steam_account_user_configs_skipped"]
        );
        assert_eq!(artifacts.status, CheckStatus::Completed);
    }

    #[test]
    fn no_steam_no_cs2() {
        let dir = TempDir::new("empty");
        assert_eq!(locate(&dir.0), None);
    }
}
