//! `system.os` (DESIGN §9.1): version from the registry; Code Integrity options,
//! kernel debugger and boot time from `NtQuerySystemInformation` (fixed-size
//! classes, readable without elevation). Registry values are the fallback.

use std::mem::size_of;

use spectra_protocol::report::{OsInfo, SecurityState};
use windows::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS, SystemCodeIntegrityInformation,
    SystemTimeOfDayInformation,
};
use windows_registry::LOCAL_MACHINE;

use crate::Collected;

/// `SystemKernelDebuggerInformation` (not in the bindings).
const KERNEL_DEBUGGER_INFORMATION: SYSTEM_INFORMATION_CLASS = SYSTEM_INFORMATION_CLASS(35);
/// `CODEINTEGRITY_OPTION_*` (ntddk.h).
const CI_TESTSIGN: u32 = 0x02;
const CI_DEBUGMODE_ENABLED: u32 = 0x80;
const CI_HVCI_KMCI_ENABLED: u32 = 0x400;

/// `SYSTEM_CODEINTEGRITY_INFORMATION`.
#[repr(C)]
#[derive(Default)]
struct CodeIntegrity {
    length: u32,
    options: u32,
}

/// `SYSTEM_KERNEL_DEBUGGER_INFORMATION`.
#[repr(C)]
#[derive(Default)]
struct KernelDebugger {
    enabled: u8,
    not_present: u8,
}

/// `SYSTEM_TIMEOFDAY_INFORMATION`.
#[repr(C)]
#[derive(Default)]
struct TimeOfDay {
    boot_time: i64,
    current_time: i64,
    time_zone_bias: i64,
    time_zone_id: u32,
    reserved: u32,
    boot_time_bias: u64,
    sleep_time_bias: u64,
}

/// A fixed-size information class into a `T`.
fn query<T>(class: SYSTEM_INFORMATION_CLASS, mut value: T) -> Option<T> {
    let mut returned = 0u32;
    let size = u32::try_from(size_of::<T>()).ok()?;
    // SAFETY: `value` is a writable, aligned `T` and `size` is exactly its size;
    // the call writes at most `size` bytes into it.
    let status =
        unsafe { NtQuerySystemInformation(class, (&raw mut value).cast(), size, &mut returned) };
    status.is_ok().then_some(value)
}

pub fn os_info() -> Collected<(OsInfo, SecurityState)> {
    let boot_time = query(SystemTimeOfDayInformation, TimeOfDay::default())
        .and_then(|t| u64::try_from(t.boot_time).ok())
        .and_then(crate::filetime_to_unix)
        .and_then(crate::rfc3339);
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
        boot_time,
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
    let ci = query(
        SystemCodeIntegrityInformation,
        CodeIntegrity {
            length: 8,
            ..CodeIntegrity::default()
        },
    )
    .map(|c| c.options);
    let debugger = query(KERNEL_DEBUGGER_INFORMATION, KernelDebugger::default());
    let hvci_configured = flag(
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    );
    let security = SecurityState {
        secure_boot: flag(
            r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
            "UEFISecureBootEnabled",
        ),
        // Running state when Code Integrity answers, configuration otherwise.
        hvci: ci
            .map(|o| o & CI_HVCI_KMCI_ENABLED != 0)
            .or(hvci_configured),
        test_signing: ci.map(|o| o & CI_TESTSIGN != 0),
        // Kernel debugging enabled in the boot configuration, attached or not.
        kernel_debug: match (ci, &debugger) {
            (None, None) => None,
            (ci, debugger) => Some(
                ci.is_some_and(|o| o & CI_DEBUGMODE_ENABLED != 0)
                    || debugger.as_ref().is_some_and(|d| d.enabled != 0),
            ),
        },
        vulnerable_driver_blocklist: flag(
            r"SYSTEM\CurrentControlSet\Control\CI\Config",
            "VulnerableDriverBlocklistEnable",
        ),
    };
    if ci.is_none() {
        collected
            .limitations
            .push("hvci_is_configured_state_not_runtime".into());
        collected.note("code_integrity", "SystemCodeIntegrityInformation failed");
    }
    if os.boot_time.is_none() {
        collected.note("boot_time", "SystemTimeOfDayInformation failed");
    }
    Collected {
        value: (os, security),
        status: collected.status,
        truncated: false,
        limitations: collected.limitations,
        errors: collected.errors,
        coverage: None,
    }
}
