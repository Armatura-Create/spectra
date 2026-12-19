//! Tests that need a real Windows machine (or a `windows-latest` CI runner).
//! On macOS they are only compiled (`cargo xwin check --all-targets`).

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use spectra_collect::win::{displays, identity, os, process, signature};
use spectra_protocol::report::{SignatureKind, SignatureStatus};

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
