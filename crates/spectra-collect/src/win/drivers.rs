//! `drivers` (DESIGN §9.6): loaded kernel modules and driver services.
//!
//! The module list comes from `NtQuerySystemInformation(SystemModuleInformation)`.
//! `EnumDeviceDrivers` (DESIGN §7.2 before P5) gives only zero addresses on
//! Windows 11 24H2+ without SeDebugPrivilege, and its file name lookup goes by
//! address; the module list still carries every full path. No privilege is
//! enabled for this (found on Windows 11 build 26300, 2026-12-19).

use spectra_protocol::report::DriverEntry;
use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS};
use windows::Win32::Foundation::STATUS_INFO_LENGTH_MISMATCH;
use windows::Win32::Globalization::{CP_ACP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS, MultiByteToWideChar};
use windows_registry::LOCAL_MACHINE;

use crate::drivers::{self, Service};
use crate::ntpath::Roots;
use crate::{Collected, files};

/// `SystemModuleInformation` (not in the bindings).
const SYSTEM_MODULE_INFORMATION: SYSTEM_INFORMATION_CLASS = SYSTEM_INFORMATION_CLASS(11);
/// The system module list: count (u32, padded to 8), then 296-byte entries whose
/// `FullPathName` (256 bytes, ANSI) starts at offset 40.
const MODULES_OFFSET: usize = 8;
const MODULE_SIZE: usize = 296;
const FULL_PATH_OFFSET: usize = 40;
const FULL_PATH_SIZE: usize = 256;
const MAX_BUFFER: usize = 16 * 1024 * 1024;

/// Kernel paths of the loaded modules, in load order.
pub fn loaded_modules() -> Result<Vec<String>, String> {
    let mut words = 64 * 1024 / 8;
    loop {
        // u64 storage: the structure holds pointers and must be 8-byte aligned.
        let mut buffer = vec![0u64; words];
        let length = u32::try_from(words * 8).map_err(|e| e.to_string())?;
        let mut returned = 0u32;
        // SAFETY: `buffer` is writable for `length` bytes and 8-byte aligned.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_MODULE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                length,
                &mut returned,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH && words * 8 < MAX_BUFFER {
            words = (returned as usize + 4096).div_ceil(8).max(words * 2);
            continue;
        }
        status.ok().map_err(|e| e.to_string())?;
        let bytes: Vec<u8> = buffer.iter().flat_map(|w| w.to_le_bytes()).collect();
        return Ok(parse_modules(&bytes, CP_ACP));
    }
}

fn parse_modules(bytes: &[u8], code_page: u32) -> Vec<String> {
    let count = bytes
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u32::from_le_bytes) as usize;
    (0..count)
        .map_while(|i| {
            let start = MODULES_OFFSET + i * MODULE_SIZE + FULL_PATH_OFFSET;
            bytes.get(start..start + FULL_PATH_SIZE)
        })
        .map(|raw| {
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            from_ansi(&raw[..end], code_page)
        })
        .filter(|path| !path.is_empty())
        .collect()
}

/// Text in `code_page` (the kernel converts module paths to the system's ANSI code
/// page, e.g. 1251 on Russian Windows) as Unicode.
fn from_ansi(bytes: &[u8], code_page: u32) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    // SAFETY: the input slice carries its length; no output buffer, only the size.
    let size =
        unsafe { MultiByteToWideChar(code_page, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None) };
    let mut wide = vec![0u16; usize::try_from(size).unwrap_or(0)];
    // SAFETY: both slices carry their lengths; `wide` has the size just asked for.
    let written = unsafe {
        MultiByteToWideChar(
            code_page,
            MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0),
            bytes,
            Some(&mut wide),
        )
    };
    match usize::try_from(written) {
        Ok(n) if n > 0 => String::from_utf16_lossy(&wide[..n.min(wide.len())]),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Kernel and file system driver services (`Type` 1 and 2).
pub fn services(roots: &Roots) -> Result<Vec<Service>, String> {
    let key = LOCAL_MACHINE
        .open(r"SYSTEM\CurrentControlSet\Services")
        .map_err(|e| e.to_string())?;
    let names = key.keys().map_err(|e| e.to_string())?;
    let mut services = Vec::new();
    for name in names {
        let Ok(service) = key.open(&name) else {
            continue;
        };
        if !matches!(service.get_u32("Type"), Ok(1 | 2)) {
            continue;
        }
        let image = service.get_string("ImagePath").ok().map_or_else(
            || format!(r"{}\System32\drivers\{name}.sys", roots.system_root),
            |path| roots.to_dos(&path),
        );
        services.push(Service {
            start: service.get_u32("Start").ok(),
            name,
            image,
        });
    }
    Ok(services)
}

pub fn collect() -> Collected<Vec<DriverEntry>> {
    let roots = super::roots();
    let mut collected = Collected::completed(Vec::new());
    let loaded: Vec<String> = match loaded_modules() {
        Ok(modules) => modules.iter().map(|m| roots.to_dos(m)).collect(),
        Err(e) => {
            collected.note("module_list", e);
            Vec::new()
        }
    };
    let services = services(&roots).unwrap_or_else(|e| {
        collected.note("services", e);
        Vec::new()
    });
    if loaded.iter().any(|path| drivers::lost_characters(path)) {
        collected
            .limitations
            .push("some_driver_paths_lost_characters".into());
    }
    let (entries, truncated) = drivers::join(
        &loaded,
        &services,
        &|path| files::file_meta(path),
        &|path| path.is_file(),
    );
    collected.value = entries;
    // A kernel rootkit can hide from every user-mode list (DESIGN §9.6).
    collected
        .limitations
        .push("kernel_rootkits_can_hide_from_user_mode".into());
    if truncated {
        collected.mark_truncated();
    }
    collected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_entries_are_read_by_offset() {
        let mut bytes = vec![0u8; MODULES_OFFSET + 2 * MODULE_SIZE];
        bytes[..4].copy_from_slice(&3u32.to_le_bytes()); // claims 3, holds 2
        let name = br"\SystemRoot\system32\ntoskrnl.exe";
        let at = MODULES_OFFSET + FULL_PATH_OFFSET;
        bytes[at..at + name.len()].copy_from_slice(name);
        let second = MODULES_OFFSET + MODULE_SIZE + FULL_PATH_OFFSET;
        bytes[second..second + 7].copy_from_slice(b"\\x\\a.sys"[..7].as_ref());
        let modules = parse_modules(&bytes, CP_ACP);
        assert_eq!(modules.len(), 2);
        assert_eq!(modules[0], r"\SystemRoot\system32\ntoskrnl.exe");
    }

    /// Issue #1: the path of a driver in a Cyrillic folder was read as UTF-8, so its
    /// file was "missing".
    #[test]
    fn module_paths_are_read_in_the_ansi_code_page() {
        let mut bytes = vec![0u8; MODULES_OFFSET + MODULE_SIZE];
        bytes[..4].copy_from_slice(&1u32.to_le_bytes());
        // `\??\C:\Users\Иван\WinDivert64.sys` in code page 1251.
        let name = b"\\??\\C:\\Users\\\xC8\xE2\xE0\xED\\WinDivert64.sys";
        let at = MODULES_OFFSET + FULL_PATH_OFFSET;
        bytes[at..at + name.len()].copy_from_slice(name);
        assert_eq!(
            parse_modules(&bytes, 1251),
            [r"\??\C:\Users\Иван\WinDivert64.sys"]
        );
    }
}
