//! Tests that need a real Windows machine (or a `windows-latest` CI runner).
//! On macOS they are only compiled (`cargo xwin check --all-targets`).

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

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
