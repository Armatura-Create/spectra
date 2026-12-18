//! `system.os` (DESIGN §9.1): version and security configuration from the registry.

use spectra_protocol::report::{OsInfo, SecurityState};
use windows_registry::LOCAL_MACHINE;

use crate::Collected;

pub fn os_info() -> Collected<(OsInfo, SecurityState)> {
    let mut os = OsInfo {
        product: "Windows".into(),
        display_version: None,
        build: 0,
        ubr: None,
        arch: if cfg!(target_arch = "x86_64") {
            "x64".into()
        } else {
            std::env::consts::ARCH.into()
        },
    };
    let mut collected = Collected::completed(());
    match LOCAL_MACHINE.open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") {
        Ok(key) => {
            os.build = key
                .get_string("CurrentBuildNumber")
                .ok()
                .and_then(|b| b.parse().ok())
                .unwrap_or(0);
            os.display_version = key.get_string("DisplayVersion").ok();
            os.ubr = key.get_u32("UBR").ok();
            if let Ok(name) = key.get_string("ProductName") {
                // Windows 11 still reports "Windows 10 …" in ProductName; the build tells.
                os.product = if os.build >= 22000 {
                    name.replacen("Windows 10", "Windows 11", 1)
                } else {
                    name
                };
            }
        }
        Err(e) => collected.note("registry", format!("CurrentVersion: {e}")),
    }

    let flag = |path: &str, name: &str| {
        LOCAL_MACHINE
            .open(path)
            .and_then(|k| k.get_u32(name))
            .ok()
            .map(|v| v == 1)
    };
    let security = SecurityState {
        secure_boot: flag(
            r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
            "UEFISecureBootEnabled",
        ),
        hvci: flag(
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled",
        ),
        // P5 (NtQuerySystemInformation / code integrity) fills these.
        test_signing: None,
        kernel_debug: None,
        vulnerable_driver_blocklist: flag(
            r"SYSTEM\CurrentControlSet\Control\CI\Config",
            "VulnerableDriverBlocklistEnable",
        ),
    };
    collected.limitations = vec![
        "hvci_is_configured_state_not_runtime".into(),
        "test_signing_and_kernel_debug_not_collected_until_p5".into(),
    ];
    Collected {
        value: (os, security),
        status: collected.status,
        truncated: false,
        limitations: collected.limitations,
        errors: collected.errors,
    }
}
