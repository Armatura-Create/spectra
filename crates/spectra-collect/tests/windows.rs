//! Tests that need a real Windows machine (or a `windows-latest` CI runner).
//! On macOS they are only compiled (`cargo xwin check --all-targets`).

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use spectra_collect::probes::{self, ProbeContext, code};
use spectra_collect::win::{displays, identity, os, process, signature};
use spectra_protocol::report::{CheckStatus, ProbeResult, SignatureKind, SignatureStatus};
use spectra_protocol::rules::{Probe, ProbeData, ProbeKind};

#[test]
fn system_dll_is_valid_through_a_catalog_or_embedded_signature() {
    let system32 = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let info = signature::verify(&Path::new(&system32).join("System32").join("kernel32.dll"));
    assert_eq!(info.status, SignatureStatus::Valid, "{info:?}");
    assert_ne!(info.kind, SignatureKind::None);
    assert!(
        info.signer
            .as_deref()
            .is_some_and(|s| s.contains("Microsoft")),
        "{info:?}"
    );
}

#[test]
fn version_strings_are_read_whole() {
    let system32 = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let info = signature::version_info(&Path::new(&system32).join("System32").join("kernel32.dll"))
        .expect("version info");
    assert_eq!(info.company.as_deref(), Some("Microsoft Corporation"));
    assert!(info.product.is_some_and(|p| p.contains("Windows")));
    assert!(info.file_version.is_some_and(|v| v.starts_with("10.0")));
}

#[test]
fn this_test_binary_is_verified_unsigned_and_missing_files_are_not_checked() {
    let me = std::env::current_exe().unwrap();
    assert_eq!(signature::verify(&me).status, SignatureStatus::Unsigned);
    assert_eq!(
        signature::verify(Path::new(r"C:\definitely\missing.dll")).status,
        SignatureStatus::NotChecked
    );
}

/// Found on Windows 11: this OS DLL has an embedded signature whose chain cannot
/// be built offline (CERT_E_CHAINING) and was reported `error`; Windows accepts it
/// through a catalog, and so must we.
#[test]
fn embedded_chain_failure_falls_back_to_a_valid_catalog() {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let file = Path::new(&system_root)
        .join(r"SystemApps\ShellExperienceHost_cw5n1h2txyewy\Microsoft.Web.WebView2.Core.dll");
    if !file.is_file() {
        eprintln!("{} not present: skipped", file.display());
        return;
    }
    let info = signature::verify(&file);
    assert_eq!(
        (info.status, info.kind),
        (SignatureStatus::Valid, SignatureKind::Catalog),
        "{info:?}"
    );
}

/// Executables and DLLs (≤ 8 MiB) of installed MSIX packages that carry a
/// package signature, from the per-user package repository.
fn package_binaries(limit: usize) -> Vec<PathBuf> {
    let repository = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    let Ok(packages) = windows_registry::CURRENT_USER.open(repository) else {
        return Vec::new();
    };
    let mut roots: Vec<PathBuf> = packages
        .keys()
        .into_iter()
        .flatten()
        .filter_map(|name| {
            packages
                .open(name)
                .ok()?
                .get_string("PackageRootFolder")
                .ok()
        })
        .map(PathBuf::from)
        // SystemApps are catalog-signed; Store/MSIX apps live in WindowsApps.
        .filter(|root| root.to_string_lossy().contains(r"\WindowsApps\"))
        .filter(|root| root.join("AppxSignature.p7x").is_file())
        .collect();
    roots.sort();
    let mut found = Vec::new();
    let mut pending: Vec<(PathBuf, u8)> = roots.into_iter().map(|r| (r, 0)).collect();
    while let Some((dir, depth)) = pending.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() && depth < 3 {
                pending.push((path, depth + 1));
            } else if path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("dll"))
                && entry.metadata().is_ok_and(|m| m.len() <= 8 * 1024 * 1024)
            {
                found.push(path);
                if found.len() >= limit {
                    return found;
                }
            }
        }
    }
    found
}

/// D39, found on Windows 11: files of Store/MSIX apps (widgets, Armoury Crate)
/// have no Authenticode signature of their own and were reported `unsigned`.
#[test]
fn package_files_are_verified_through_the_package_signature() {
    let mut packaged = Vec::new();
    for file in package_binaries(400) {
        if packaged.len() >= 3 {
            break;
        }
        let info = signature::verify(&file);
        match info.kind {
            SignatureKind::Embedded | SignatureKind::Catalog => continue,
            _ => {
                assert_eq!(
                    (info.status, info.kind),
                    (SignatureStatus::Valid, SignatureKind::Package),
                    "{}: {info:?}",
                    file.display()
                );
                assert!(info.signer.is_some(), "{info:?}");
                packaged.push(file);
            }
        }
    }
    let Some(file) = packaged.first() else {
        eprintln!("no package file without its own signature found: skipped");
        return;
    };
    // The same bytes outside the package are unsigned again.
    let copy = std::env::temp_dir().join(format!("spectra-appx-{}.dll", std::process::id()));
    std::fs::copy(file, &copy).unwrap();
    let outside = signature::verify(&copy);
    let _ = std::fs::remove_file(&copy);
    assert_eq!(
        (outside.status, outside.kind),
        (SignatureStatus::Unsigned, SignatureKind::None)
    );
}

#[test]
fn own_process_is_listed_with_its_image() {
    let me = std::env::current_exe().unwrap().canonicalize().unwrap();
    let processes = process::processes();
    let entry = processes
        .value
        .iter()
        .find(|p| p.pid == std::process::id())
        .expect("own pid listed");
    let image = entry.image.as_ref().expect("own image readable");
    let listed = Path::new(&image.path).canonicalize().unwrap();
    assert_eq!(
        listed.to_string_lossy().to_lowercase(),
        me.to_string_lossy().to_lowercase()
    );
    // Unsigned image (D28): its command line is collected.
    assert!(entry.command_line.is_some());
    // D44: the client marks itself, and nothing but itself (D47: its copies).
    assert!(entry.is_client);
    for p in processes.value.iter().filter(|p| p.is_client) {
        let hash = |e: &spectra_protocol::report::FileMeta| e.sha256.clone();
        assert_eq!(p.image.as_ref().and_then(hash), hash(image), "{}", p.name);
    }
}

/// D47, issue #1: a second running copy of the client is the client too, whatever
/// its file is called; another program next to it is not.
#[test]
fn a_running_copy_of_the_client_is_the_client() {
    struct Running(std::process::Child, PathBuf);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = std::fs::remove_file(&self.1);
        }
    }
    let start = |from: &Path, name: &str, args: &[&str]| {
        let file = std::env::temp_dir().join(format!("{}-{name}", std::process::id()));
        std::fs::copy(from, &file).unwrap();
        let child = std::process::Command::new(&file)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        Running(child, file)
    };
    let me = std::env::current_exe().unwrap();
    let copy = start(
        &me,
        "copy.exe",
        &["--ignored", "--exact", "helper_that_waits_to_be_listed"],
    );
    let ping = Path::new(&std::env::var("SystemRoot").unwrap()).join("System32/ping.exe");
    let other = start(&ping, "other.exe", &["-n", "60", "127.0.0.1"]);

    let processes = process::processes().value;
    let listed = |child: &Running| {
        processes
            .iter()
            .find(|p| p.pid == child.0.id())
            .expect("child listed")
            .is_client
    };
    assert!(listed(&copy));
    assert!(!listed(&other));
}

/// Not a test: `a_running_copy_of_the_client_is_the_client` runs it in a copy of
/// this binary and stops it.
#[test]
#[ignore = "helper process"]
fn helper_that_waits_to_be_listed() {
    std::thread::sleep(std::time::Duration::from_secs(60));
}

#[test]
fn identity_os_and_displays_have_values() {
    let elevation = identity::elevation();
    assert!(
        elevation.value.process_sid.starts_with("S-1-"),
        "{elevation:?}"
    );
    let (info, _) = os::os_info().value;
    assert!(info.build >= 19045, "Windows 10 22H2 or newer: {info:?}");
    let _ = displays::monitor_count(); // CI runners may have no monitor: must not fail
}

fn probe(
    id: &str,
    kind: ProbeKind,
    path: &str,
    value: Option<&str>,
    collect: &[ProbeData],
) -> Probe {
    Probe {
        id: id.into(),
        kind,
        path: path.into(),
        value_name: value.map(Into::into),
        collect: collect.to_vec(),
    }
}

fn run_probes(probes: &[Probe], context: &ProbeContext) -> Vec<ProbeResult> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    probes::run(probes, context, deadline).value
}

/// D27 on a real registry: DWORD/QWORD/SZ/EXPAND_SZ as strings, other types
/// refused without reading their data, missing keys and values `exists: false`.
#[test]
fn registry_probes_read_values_of_allowed_types_only() {
    use ProbeData::*;
    use ProbeKind::*;
    const CV: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let player = identity::elevation().value.interactive_sid;
    let context = ProbeContext {
        player_sid: player,
        ..ProbeContext::default()
    };
    let probes = [
        probe(
            "build",
            RegistryValue,
            CV,
            Some("CurrentBuild"),
            &[Exists, Value],
        ),
        probe(
            "major",
            RegistryValue,
            CV,
            Some("CurrentMajorVersionNumber"),
            &[Value],
        ),
        probe(
            "installed",
            RegistryValue,
            CV,
            Some("InstallTime"),
            &[Value],
        ),
        probe("key", RegistryKey, CV, None, &[Exists, Metadata]),
        probe(
            "missing-key",
            RegistryKey,
            r"HKLM\SOFTWARE\SpectraDefinitelyMissing",
            None,
            &[Exists],
        ),
        probe(
            "missing-value",
            RegistryValue,
            CV,
            Some("SpectraMissing"),
            &[Exists, Value],
        ),
        probe(
            "temp",
            RegistryValue,
            r"HKCU\Environment",
            Some("TEMP"),
            &[Value],
        ),
        probe(
            "multi",
            RegistryValue,
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
            Some("BootExecute"),
            &[Value],
        ),
    ];
    let results = run_probes(&probes, &context);
    let by_id = |id: &str| results.iter().find(|r| r.probe_id == id).unwrap();
    let value = |id: &str| {
        let r = by_id(id);
        let registry = r.registry.as_ref().unwrap_or_else(|| panic!("{r:?}"));
        (
            registry.value_type.clone().unwrap(),
            registry.value.clone().unwrap(),
        )
    };

    let (ty, build) = value("build");
    assert_eq!(ty, "sz");
    assert!(build.parse::<u32>().unwrap() >= 19045);
    let (ty, major) = value("major");
    assert_eq!((ty.as_str(), major.as_str()), ("dword", "10"));
    let (ty, installed) = value("installed");
    assert_eq!(ty, "qword");
    assert!(
        installed.parse::<u64>().unwrap() > 1 << 53,
        "a FILETIME, beyond safe integers"
    );

    let key = by_id("key");
    assert_eq!(key.exists, Some(true));
    assert!(key.registry.as_ref().unwrap().last_write.is_some());
    assert_eq!(by_id("missing-key").exists, Some(false));
    assert_eq!(by_id("missing-value").exists, Some(false));

    // Unexpanded, as stored, from the player's hive.
    let (ty, temp) = value("temp");
    assert_eq!(ty, "expand_sz");
    assert!(temp.contains('%'), "{temp}");

    let multi = by_id("multi");
    assert_eq!(multi.exists, Some(true));
    assert_eq!(multi.error.as_deref(), Some(code::UNSUPPORTED_VALUE_TYPE));
    assert!(multi.registry.is_none(), "no data from a refused type");
}

/// D48: whatever the server asks for, a value that speaks of a password stays here.
#[test]
fn registry_values_with_secret_names_are_not_sent() {
    use ProbeData::*;
    const SMB: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters";
    let probes = [
        probe(
            "secret",
            ProbeKind::RegistryValue,
            SMB,
            Some("EnablePlainTextPassword"),
            &[Exists, Value],
        ),
        probe(
            "plain",
            ProbeKind::RegistryValue,
            SMB,
            Some("ServiceDll"),
            &[Exists, Value],
        ),
    ];
    let results = run_probes(&probes, &ProbeContext::default());
    let of = |id: &str| results.iter().find(|r| r.probe_id == id).unwrap();
    let secret = of("secret");
    assert_eq!((secret.exists, secret.error.as_deref()), (Some(true), None));
    let answer = secret.registry.as_ref().unwrap();
    assert_eq!(answer.value_type.as_deref(), Some("dword"));
    assert_eq!(answer.value.as_deref(), Some("[redacted]"));
    let plain = of("plain").registry.as_ref().unwrap();
    assert!(
        plain
            .value
            .as_deref()
            .unwrap()
            .to_lowercase()
            .ends_with("wkssvc.dll")
    );
}

/// Variables come from the player's profile in the registry, not from this
/// process's environment (which belongs to another account after an
/// over-the-shoulder UAC prompt).
#[test]
fn player_variables_and_drive_checks() {
    let player = identity::elevation().value.interactive_sid;
    let (variables, notes) = spectra_collect::win::probes::variables(player.as_deref());
    let profile = variables.get("%USERPROFILE%").expect("profile resolved");
    assert!(profile.is_dir(), "{profile:?}");
    let appdata = variables.get("%APPDATA%").unwrap();
    assert!(
        appdata.starts_with(profile) && appdata.is_dir(),
        "{appdata:?}"
    );
    assert!(variables.get("%LOCALAPPDATA%").unwrap().is_dir());
    assert!(variables.get("%PROGRAMDATA%").unwrap().is_dir());
    assert!(variables.get("%PROGRAMFILES%").unwrap().is_dir());
    assert!(variables.get("%PROGRAMFILES(X86)%").unwrap().is_dir());
    if player.is_some() {
        assert!(notes.is_empty(), "{notes:?}");
    }

    use spectra_collect::win::probes::drive;
    let system_drive = std::env::var("SystemDrive").unwrap();
    assert_eq!(
        drive(&PathBuf::from(format!("{system_drive}\\x"))),
        Ok(true)
    );
    let unused = (b'D'..=b'Z')
        .map(char::from)
        .find(|l| !Path::new(&format!("{l}:\\")).exists())
        .unwrap();
    assert_eq!(drive(&PathBuf::from(format!("{unused}:\\x"))), Ok(false));
    assert_eq!(
        drive(Path::new(r"\\server\share\x")),
        Err(code::NETWORK_PATH)
    );

    let context = ProbeContext {
        variables,
        player_sid: player,
    };
    let results = run_probes(
        &[
            probe(
                "folder",
                ProbeKind::File,
                "%APPDATA%\\Microsoft",
                None,
                &[ProbeData::Exists],
            ),
            probe(
                "var-not-allowed",
                ProbeKind::File,
                "%SystemRoot%\\x",
                None,
                &[ProbeData::Exists],
            ),
            probe(
                "absent-drive",
                ProbeKind::File,
                &format!("{unused}:\\cheat.exe"),
                None,
                &[ProbeData::Exists],
            ),
            probe(
                "kernel32",
                ProbeKind::File,
                &format!("{system_drive}\\Windows\\System32\\kernel32.dll"),
                None,
                &[ProbeData::Signature, ProbeData::Metadata],
            ),
        ],
        &context,
    );
    assert_eq!(results[0].probe_id, "absent-drive");
    assert_eq!(results[0].exists, Some(false));
    assert_eq!(results[1].exists, Some(true)); // folder
    let kernel32 = results[2].file.as_ref().unwrap();
    assert_eq!(kernel32.signature.status, SignatureStatus::Valid);
    assert!(kernel32.size.is_some() && kernel32.sha256.is_none());
    assert_eq!(results[3].error.as_deref(), Some(code::INVALID_PATH)); // %SystemRoot% is not allowed
}

#[test]
fn probe_check_status_reflects_errors() {
    let results = probes::run(
        &[probe(
            "x",
            ProbeKind::File,
            r"C:\a\COM1",
            None,
            &[ProbeData::Exists],
        )],
        &ProbeContext::default(),
        std::time::Instant::now() + std::time::Duration::from_secs(5),
    );
    assert_eq!(results.status, CheckStatus::Partial);
    assert_eq!(results.value[0].error.as_deref(), Some(code::DEVICE_NAME));
}
