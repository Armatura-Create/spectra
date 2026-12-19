//! Probes from the backend's ruleset (DESIGN §9.12, D6, D25–D27).
//!
//! A probe names one exact path. The client answers whether it exists and, if
//! asked, its metadata, hash and signature (files) or last write time and value
//! (registry). Never file contents, never a directory listing.
//!
//! Paths come from a third-party backend and the client runs as administrator,
//! so before touching the disk a path must:
//! - expand to `X:\…` on a local drive: no UNC, no network drive (the client
//!   talks only to the session's backend, AGENTS.md §4.11);
//! - have no reserved device names (`COM1`, `CON`, …): opening a serial port
//!   toggles its lines and reading it can block forever;
//! - have no `:` streams, wildcards, `..`, or characters Windows forbids.
//!
//! Every probe yields a result, in `probe_id` order; `exists` is always filled
//! when it could be determined. Failures are stable codes in `error`.

use std::path::{Path, PathBuf};
use std::time::Instant;

use spectra_protocol::report::{FileMeta, ProbeResult};
use spectra_protocol::rules::{MAX_PROBES, PATH_VARIABLES, Probe, ProbeData, ProbeKind};

use crate::Collected;
use crate::files::{self, FileParts};

/// D27: registry strings are cut to this many bytes (UTF-8, at a char boundary).
pub const MAX_REGISTRY_STRING_BYTES: usize = 1024;

/// Stable error codes of `ProbeResult.error` (documented in PROTOCOL §8).
pub mod code {
    /// The path starts with a variable that has no value on this machine
    /// (e.g. `%CS2%` without CS2).
    pub const VARIABLE_UNRESOLVED: &str = "variable_unresolved";
    /// Not an allowed path after expansion (wildcards, `..`, `:` streams,
    /// characters Windows forbids, wrong root).
    pub const INVALID_PATH: &str = "invalid_path";
    /// A path component is a reserved device name (`CON`, `COM1`, …).
    pub const DEVICE_NAME: &str = "device_name";
    /// UNC path or network drive: not probed (no traffic besides the backend).
    pub const NETWORK_PATH: &str = "network_path";
    pub const ACCESS_DENIED: &str = "access_denied";
    /// `sha256`/`signature` asked for a directory.
    pub const DIRECTORY: &str = "directory";
    /// Registry value of a type other than DWORD/QWORD/SZ/EXPAND_SZ (D27).
    pub const UNSUPPORTED_VALUE_TYPE: &str = "unsupported_value_type";
    /// Registry data shorter than its type needs.
    pub const MALFORMED_VALUE: &str = "malformed_value";
    /// The string was longer than 1 KiB; `value` holds its first 1 KiB (D27).
    pub const VALUE_TRUNCATED: &str = "value_truncated";
    /// The probe time budget ran out before this probe (D25).
    pub const NOT_RUN: &str = "not_run_time_budget";
    /// The probe kind cannot run on this platform (development builds only).
    pub const UNSUPPORTED_PLATFORM: &str = "unsupported_platform";
}

/// Values of the path variables, resolved for the *player's* profile (DESIGN §7.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Variables(Vec<(&'static str, PathBuf)>);

impl Variables {
    /// Sets a variable from [`PATH_VARIABLES`] (`"%CS2%"`); unknown names are ignored.
    pub fn set(&mut self, name: &str, value: PathBuf) {
        if let Some(known) = PATH_VARIABLES.iter().find(|v| v.eq_ignore_ascii_case(name)) {
            self.0.retain(|(n, _)| n != known);
            self.0.push((known, value));
        }
    }

    pub fn get(&self, name: &str) -> Option<&Path> {
        self.0
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, p)| p.as_path())
    }
}

/// Where probes look.
#[derive(Debug, Clone, Default)]
pub struct ProbeContext {
    pub variables: Variables,
    /// The player's SID: `HKCU\` means `HKU\<sid>\`. `None` = this process's HKCU.
    pub player_sid: Option<String>,
}

/// Expands a probe path to an absolute local path, or returns an error code.
///
/// `X:\…` stays as is; `%VAR%\…` is replaced by the variable's value. The rest is
/// split on `\` and `/` and checked component by component.
pub fn expand(path: &str, variables: &Variables) -> Result<PathBuf, &'static str> {
    let (base, rest) = if let Some(var) = PATH_VARIABLES.iter().find(|var| {
        path.get(..var.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(var))
    }) {
        let rest = path[var.len()..]
            .strip_prefix(['\\', '/'])
            .ok_or(code::INVALID_PATH)?;
        let base = variables.get(var).ok_or(code::VARIABLE_UNRESOLVED)?;
        (base.to_path_buf(), rest)
    } else {
        let b = path.as_bytes();
        if !(b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
            return Err(code::INVALID_PATH);
        }
        if !cfg!(windows) {
            return Err(code::UNSUPPORTED_PLATFORM);
        }
        (PathBuf::from(&path[..3]), &path[3..])
    };
    let mut expanded = base;
    for component in rest.split(['\\', '/']) {
        match component {
            "" | "." => {}
            ".." => return Err(code::INVALID_PATH),
            // Windows trims trailing dots and spaces, so `.. ` would mean `..`.
            name if name.ends_with(['.', ' ']) => return Err(code::INVALID_PATH),
            name if name.chars().any(forbidden_char) => return Err(code::INVALID_PATH),
            name if is_device_name(name) => return Err(code::DEVICE_NAME),
            name => expanded.push(name),
        }
    }
    Ok(expanded)
}

/// Characters Windows does not allow in names, plus `:` (alternate data streams)
/// and the wildcards (D25).
fn forbidden_char(c: char) -> bool {
    matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') || c.is_control()
}

/// `CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`, `LPT0`–`LPT9` (also with superscript
/// digits), `CONIN$`, `CONOUT$` — with or without an extension, any case.
/// Windows 10 maps `COM1.txt` to the device too.
pub fn is_device_name(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let mut chars = upper.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    let digit: Vec<char> = chars.collect();
    (prefix == "COM" || prefix == "LPT")
        && digit.len() == 1
        && (digit[0].is_ascii_digit() || matches!(digit[0], '¹' | '²' | '³'))
}

/// Runs probes until `deadline`; the rest are reported as [`code::NOT_RUN`].
pub fn run(
    probes: &[Probe],
    context: &ProbeContext,
    deadline: Instant,
) -> Collected<Vec<ProbeResult>> {
    #[cfg(windows)]
    let _quiet = crate::win::quiet_error_dialogs();

    let mut results = Vec::with_capacity(probes.len().min(MAX_PROBES));
    let mut not_run = 0usize;
    for probe in probes.iter().take(MAX_PROBES) {
        let result = if Instant::now() >= deadline {
            not_run += 1;
            failed(probe, code::NOT_RUN)
        } else {
            match probe.kind {
                ProbeKind::File => file(probe, &context.variables),
                ProbeKind::RegistryKey | ProbeKind::RegistryValue => registry(probe, context),
            }
        };
        results.push(result);
    }
    results.sort_by(|a, b| a.probe_id.cmp(&b.probe_id));

    let errors = results
        .iter()
        .filter(|r| {
            r.error
                .as_deref()
                .is_some_and(|e| e != code::VALUE_TRUNCATED && e != code::NOT_RUN)
        })
        .count();
    let mut collected = Collected::completed(results);
    if not_run > 0 {
        collected.mark_truncated();
        collected
            .limitations
            .push("probe_time_budget_exhausted".into());
    }
    if probes.len() > MAX_PROBES {
        collected.mark_truncated();
        collected.limitations.push("probe_limit_exceeded".into());
    }
    if errors > 0 {
        collected.note(
            "probe_errors",
            format!("{errors} probe(s) could not be answered, see their `error`"),
        );
    }
    collected
}

fn empty(probe: &Probe) -> ProbeResult {
    ProbeResult {
        probe_id: probe.id.clone(),
        exists: None,
        file: None,
        registry: None,
        error: None,
    }
}

fn failed(probe: &Probe, error: &str) -> ProbeResult {
    ProbeResult {
        error: Some(error.into()),
        ..empty(probe)
    }
}

/// Stable code for an I/O error (Windows messages are localized).
pub(crate) fn io_code(e: &std::io::Error) -> String {
    match (e.kind(), e.raw_os_error()) {
        (std::io::ErrorKind::PermissionDenied, _) => code::ACCESS_DENIED.into(),
        (_, Some(n)) => format!("os_error_{n}"),
        _ => "io_error".into(),
    }
}

fn file(probe: &Probe, variables: &Variables) -> ProbeResult {
    let path = match expand(&probe.path, variables) {
        Ok(path) => path,
        Err(error) => return failed(probe, error),
    };
    #[cfg(windows)]
    match crate::win::probes::drive(&path) {
        Ok(true) => {}
        Ok(false) => {
            return ProbeResult {
                exists: Some(false),
                ..empty(probe)
            };
        }
        Err(error) => return failed(probe, error),
    }
    let wants = |data| probe.collect.contains(&data);
    let parts = FileParts {
        metadata: wants(ProbeData::Metadata),
        sha256: wants(ProbeData::Sha256),
        signature: wants(ProbeData::Signature),
    };
    // ponytail: symlinks are followed like any program would; a link the player
    // made to a network share is not detected. Check reparse points if it matters.
    let metadata = match std::fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return ProbeResult {
                exists: Some(false),
                ..empty(probe)
            };
        }
        Err(e) => return failed(probe, &io_code(&e)),
    };
    let mut result = ProbeResult {
        exists: Some(true),
        ..empty(probe)
    };
    if metadata.is_dir() {
        // A folder can be checked for existence (D25 forbids listing, not this).
        if parts.sha256 || parts.signature {
            result.error = Some(code::DIRECTORY.into());
        }
        result.file = parts.metadata.then(|| FileMeta {
            path: path.display().to_string(),
            size: None,
            created: metadata.created().ok().and_then(crate::rfc3339_system),
            modified: metadata.modified().ok().and_then(crate::rfc3339_system),
            sha256: None,
            sha256_skipped: None,
            signature: files::not_checked(),
            version_info: None,
        });
    } else if parts.metadata || parts.sha256 || parts.signature {
        result.file = Some(files::file_meta_parts(&path, parts));
    }
    result
}

#[cfg(windows)]
fn registry(probe: &Probe, context: &ProbeContext) -> ProbeResult {
    match crate::win::probes::registry(probe, context.player_sid.as_deref()) {
        Ok((exists, registry, warning)) => ProbeResult {
            exists: Some(exists),
            registry,
            error: warning.map(Into::into),
            ..empty(probe)
        },
        Err(error) => failed(probe, &error),
    }
}

#[cfg(not(windows))]
fn registry(probe: &Probe, _context: &ProbeContext) -> ProbeResult {
    failed(probe, code::UNSUPPORTED_PLATFORM)
}

/// Cuts a registry string to [`MAX_REGISTRY_STRING_BYTES`] at a char boundary.
pub fn cut_registry_string(mut value: String) -> (String, bool) {
    if value.len() <= MAX_REGISTRY_STRING_BYTES {
        return (value, false);
    }
    let mut end = MAX_REGISTRY_STRING_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    (value, true)
}

/// Expands `%NAME%` references in a registry path value (`%USERPROFILE%\AppData`)
/// with `known` (case-insensitive). `None` if any reference stays unresolved:
/// guessing from this process's environment could point at another account.
pub fn expand_references(text: &str, known: &[(&str, &str)]) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('%')?;
        let name = &after[..end];
        let (_, value) = known.iter().find(|(n, _)| n.eq_ignore_ascii_case(name))?;
        out.push_str(value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::tests::TempDir;
    use std::time::Duration;

    fn probe(id: &str, kind: ProbeKind, path: &str, collect: &[ProbeData]) -> Probe {
        Probe {
            id: id.into(),
            kind,
            path: path.into(),
            value_name: (kind == ProbeKind::RegistryValue).then(|| "v".into()),
            collect: collect.to_vec(),
        }
    }

    #[test]
    fn device_names_are_recognized() {
        for name in [
            "CON", "con", "Nul", "COM1", "com9", "LPT1.txt", "aux.dll", "COM¹", "CONOUT$", "nul ",
        ] {
            assert!(is_device_name(name), "{name}");
        }
        for name in [
            "CONFIG",
            "COM10",
            "LPT",
            "x.con",
            "console.log",
            "nuls",
            "COMA",
        ] {
            assert!(!is_device_name(name), "{name}");
        }
    }

    #[test]
    fn expansion_checks_every_component() {
        let mut vars = Variables::default();
        vars.set("%appdata%", PathBuf::from("base"));
        let ok = expand("%APPDATA%\\X\\.\\loader.dat", &vars).unwrap();
        assert_eq!(ok, PathBuf::from("base").join("X").join("loader.dat"));

        let cases = [
            ("%CS2%\\game\\x.dll", code::VARIABLE_UNRESOLVED),
            ("%APPDATA%x.dll", code::INVALID_PATH),
            ("%APPDATA%\\a\\..\\b", code::INVALID_PATH),
            ("%APPDATA%\\a\\.. ", code::INVALID_PATH),
            ("%APPDATA%\\a\\...\\b", code::INVALID_PATH),
            ("%APPDATA%\\x.exe.", code::INVALID_PATH),
            ("%APPDATA%\\a:stream", code::INVALID_PATH),
            ("%APPDATA%\\*.dll", code::INVALID_PATH),
            ("%APPDATA%\\a|b", code::INVALID_PATH),
            ("%APPDATA%\\x\\COM1", code::DEVICE_NAME),
            ("%APPDATA%\\con.txt", code::DEVICE_NAME),
            ("%TEMP%\\x.exe", code::INVALID_PATH),
            ("\\\\server\\share\\x.exe", code::INVALID_PATH),
            ("relative\\x", code::INVALID_PATH),
        ];
        for (path, expected) in cases {
            assert_eq!(expand(path, &vars), Err(expected), "{path}");
        }
        if cfg!(windows) {
            assert_eq!(
                expand("c:\\Tools/x.exe", &vars).unwrap(),
                PathBuf::from("c:\\Tools\\x.exe")
            );
        } else {
            assert_eq!(expand("C:\\x.exe", &vars), Err(code::UNSUPPORTED_PLATFORM));
        }
    }

    #[test]
    fn references_expand_only_when_known() {
        let known = [("USERPROFILE", "C:\\Users\\p"), ("SystemDrive", "C:")];
        assert_eq!(
            expand_references("%USERPROFILE%\\AppData\\Roaming", &known).as_deref(),
            Some("C:\\Users\\p\\AppData\\Roaming")
        );
        assert_eq!(
            expand_references("%systemdrive%\\ProgramData", &known).as_deref(),
            Some("C:\\ProgramData")
        );
        assert_eq!(
            expand_references("C:\\plain", &known).as_deref(),
            Some("C:\\plain")
        );
        assert_eq!(expand_references("%USERNAME%\\x", &known), None);
        assert_eq!(expand_references("%unterminated", &known), None);
    }

    #[test]
    fn registry_strings_are_cut_at_a_char_boundary() {
        let (short, cut) = cut_registry_string("abc".into());
        assert_eq!((short.as_str(), cut), ("abc", false));
        let long = "я".repeat(MAX_REGISTRY_STRING_BYTES); // 2 bytes each
        let (value, cut) = cut_registry_string(long);
        assert!(cut);
        assert_eq!(value.len(), MAX_REGISTRY_STRING_BYTES);
        let odd = format!("a{}", "я".repeat(MAX_REGISTRY_STRING_BYTES));
        let (value, cut) = cut_registry_string(odd);
        assert!(cut && value.len() == MAX_REGISTRY_STRING_BYTES - 1);
    }

    #[test]
    fn file_probes_answer_exactly_what_was_asked() {
        let dir = TempDir::new("probes");
        dir.write("Loader/loader.dat", b"abc");
        let mut context = ProbeContext::default();
        context.variables.set("%APPDATA%", dir.0.clone());
        use ProbeData::*;
        let probes = [
            probe(
                "b-hash",
                ProbeKind::File,
                "%APPDATA%\\Loader\\loader.dat",
                &[Exists, Sha256],
            ),
            probe(
                "a-exists",
                ProbeKind::File,
                "%APPDATA%\\Loader\\loader.dat",
                &[Exists],
            ),
            probe(
                "c-missing",
                ProbeKind::File,
                "%APPDATA%\\Nope\\x.dll",
                &[Exists, Metadata],
            ),
            probe(
                "d-folder",
                ProbeKind::File,
                "%APPDATA%\\Loader",
                &[Exists, Metadata, Sha256],
            ),
            probe("e-unresolved", ProbeKind::File, "%CS2%\\x.dll", &[Exists]),
            probe("f-device", ProbeKind::File, "%APPDATA%\\COM1", &[Exists]),
        ];
        let deadline = Instant::now() + Duration::from_secs(30);
        let collected = run(&probes, &context, deadline);
        let r = &collected.value;
        let ids: Vec<_> = r.iter().map(|r| r.probe_id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "a-exists",
                "b-hash",
                "c-missing",
                "d-folder",
                "e-unresolved",
                "f-device"
            ]
        );

        assert_eq!(
            (r[0].exists, &r[0].file, &r[0].error),
            (Some(true), &None, &None)
        );

        let hashed = r[1].file.as_ref().unwrap();
        assert_eq!(
            hashed.sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            (hashed.size, &hashed.modified),
            (None, &None),
            "metadata not asked"
        );
        assert_eq!(hashed.signature, files::not_checked());

        assert_eq!((r[2].exists, &r[2].file), (Some(false), &None));

        assert_eq!(r[3].exists, Some(true));
        assert_eq!(r[3].error.as_deref(), Some(code::DIRECTORY));
        assert!(r[3].file.as_ref().unwrap().modified.is_some());

        assert_eq!(
            (r[4].exists, r[4].error.as_deref()),
            (None, Some(code::VARIABLE_UNRESOLVED))
        );
        assert_eq!(
            (r[5].exists, r[5].error.as_deref()),
            (None, Some(code::DEVICE_NAME))
        );

        // Errors are visible in the check, never a silent "completed".
        assert_eq!(
            collected.status,
            spectra_protocol::report::CheckStatus::Partial
        );
        assert!(!collected.truncated);
    }

    #[test]
    fn an_exhausted_budget_reports_every_remaining_probe() {
        let probes: Vec<Probe> = (0..3)
            .map(|i| {
                probe(
                    &format!("p{i}"),
                    ProbeKind::File,
                    "%APPDATA%\\x",
                    &[ProbeData::Exists],
                )
            })
            .collect();
        let collected = run(&probes, &ProbeContext::default(), Instant::now());
        assert_eq!(collected.value.len(), 3);
        assert!(
            collected
                .value
                .iter()
                .all(|r| r.error.as_deref() == Some(code::NOT_RUN))
        );
        assert!(collected.truncated);
        assert_eq!(collected.limitations, ["probe_time_budget_exhausted"]);
        assert_eq!(
            collected.status,
            spectra_protocol::report::CheckStatus::Partial
        );
    }
}
