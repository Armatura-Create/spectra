//! Windows side of probes (DESIGN §9.12): registry reads, the local-drive check
//! and the path variables of the *player's* profile (DESIGN §7.1).
//!
//! Registry keys are opened with `KEY_READ` only (`windows_registry::Key::open`).

use std::path::{Component, Path, PathBuf, Prefix};

use spectra_protocol::report::RegistryResult;
use spectra_protocol::rules::{Probe, ProbeData, ProbeKind};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, FILETIME,
};
use windows::Win32::Storage::FileSystem::GetDriveTypeW;
use windows::Win32::System::Registry::{HKEY, RegQueryInfoKeyW};
use windows::core::PCWSTR;
use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE, Type, USERS};

use super::{filetime_rfc3339, from_wide, wide};
use crate::probes::{Variables, code, cut_registry_string, expand_references};
use crate::redact;

// `GetDriveTypeW` results (WinBase.h).
const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;

/// `Ok(true)`: a local drive (mounted ISOs are CD-ROM drives and count);
/// `Ok(false)`: no such drive, so nothing exists there; `Err`: not probed.
pub fn drive(path: &Path) -> Result<bool, &'static str> {
    let letter = match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
            // UNC shares and device namespaces.
            _ => return Err(code::NETWORK_PATH),
        },
        _ => return Err(code::INVALID_PATH),
    };
    let root = wide(&format!("{}:\\", char::from(letter)));
    // SAFETY: `root` is NUL-terminated UTF-16 and outlives the call.
    match unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } {
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_RAMDISK => Ok(true),
        DRIVE_NO_ROOT_DIR => Ok(false),
        DRIVE_REMOTE => Err(code::NETWORK_PATH),
        _ => Err(code::INVALID_PATH),
    }
}

fn is(e: &windows::core::Error, error: windows::Win32::Foundation::WIN32_ERROR) -> bool {
    e.code() == error.to_hresult()
}

fn not_found(e: &windows::core::Error) -> bool {
    is(e, ERROR_FILE_NOT_FOUND) || is(e, ERROR_PATH_NOT_FOUND)
}

fn error_code(e: &windows::core::Error) -> String {
    if is(e, ERROR_ACCESS_DENIED) {
        code::ACCESS_DENIED.into()
    } else {
        // Low 16 bits of HRESULT_FROM_WIN32 are the Win32 code.
        format!("os_error_{}", e.code().0 & 0xFFFF)
    }
}

/// Opens `HKLM\…`, `HKU\…` or `HKCU\…` (= the player's `HKU\<SID>\…`) read-only;
/// `Ok(None)` if the key does not exist.
fn open(path: &str, player_sid: Option<&str>) -> Result<Option<Key>, String> {
    let (root, rest) = path.split_once('\\').unwrap_or((path, ""));
    let rest = rest.trim_end_matches('\\');
    let opened = if root.eq_ignore_ascii_case("HKLM") {
        LOCAL_MACHINE.open(rest)
    } else if root.eq_ignore_ascii_case("HKU") {
        USERS.open(rest)
    } else if root.eq_ignore_ascii_case("HKCU") {
        match player_sid {
            Some(sid) if rest.is_empty() => USERS.open(sid),
            Some(sid) => USERS.open(format!("{sid}\\{rest}")),
            None => CURRENT_USER.open(rest),
        }
    } else {
        return Err(code::INVALID_PATH.into());
    };
    match opened {
        Ok(key) => Ok(Some(key)),
        Err(e) if not_found(&e) => Ok(None),
        Err(e) => Err(error_code(&e)),
    }
}

fn last_write(key: &Key) -> Option<String> {
    let mut time = FILETIME::default();
    // SAFETY: `key` holds an open registry handle for the duration of the call;
    // the only out pointer is a valid FILETIME, all other parameters are null.
    let status = unsafe {
        RegQueryInfoKeyW(
            HKEY(key.as_raw()),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut time),
        )
    };
    status.ok().ok()?;
    filetime_rfc3339(time)
}

/// Name of a value type probes may read (D27).
fn type_name(ty: Type) -> Option<&'static str> {
    match ty {
        Type::U32 => Some("dword"),
        Type::U64 => Some("qword"),
        Type::String => Some("sz"),
        Type::ExpandString => Some("expand_sz"),
        _ => None,
    }
}

/// `(type, text, cut)` of a DWORD/QWORD/SZ/EXPAND_SZ value (D27); numbers as
/// decimal strings, strings unexpanded and cut to 1 KiB.
fn render(value: &windows_registry::Value) -> Result<(&'static str, String, bool), &'static str> {
    let name = type_name(value.ty()).ok_or(code::UNSUPPORTED_VALUE_TYPE)?;
    match value.ty() {
        Type::U32 => {
            let bytes: [u8; 4] = value
                .get(..4)
                .and_then(|b| b.try_into().ok())
                .ok_or(code::MALFORMED_VALUE)?;
            Ok((name, u32::from_le_bytes(bytes).to_string(), false))
        }
        Type::U64 => {
            let bytes: [u8; 8] = value
                .get(..8)
                .and_then(|b| b.try_into().ok())
                .ok_or(code::MALFORMED_VALUE)?;
            Ok((name, u64::from_le_bytes(bytes).to_string(), false))
        }
        _ => {
            let (text, cut) = cut_registry_string(from_wide(value.as_wide()));
            Ok((name, text, cut))
        }
    }
}

/// Answer of a registry probe:
/// `(exists, details if asked, non-fatal error code)`, or an error code.
pub type RegistryAnswer = (bool, Option<RegistryResult>, Option<&'static str>);

pub fn registry(probe: &Probe, player_sid: Option<&str>) -> Result<RegistryAnswer, String> {
    let wants = |data| probe.collect.contains(&data);
    let Some(key) = open(&probe.path, player_sid)? else {
        return Ok((false, None, None));
    };
    let mut details = RegistryResult {
        last_write: if wants(ProbeData::Metadata) {
            last_write(&key)
        } else {
            None
        },
        value_type: None,
        value: None,
    };
    let metadata = wants(ProbeData::Metadata).then(|| details.clone());
    if probe.kind == ProbeKind::RegistryKey {
        return Ok((true, metadata, None));
    }
    let name = probe.value_name.as_deref().unwrap_or("");
    // Existence first: the data is read only if it was asked for.
    let ty = match key.get_type(name) {
        Ok(ty) => ty,
        Err(e) if not_found(&e) => return Ok((false, metadata, None)),
        Err(e) => return Err(error_code(&e)),
    };
    if !wants(ProbeData::Value) {
        return Ok((true, metadata, None));
    }
    let Some(ty) = type_name(ty) else {
        return Ok((true, metadata, Some(code::UNSUPPORTED_VALUE_TYPE)));
    };
    // D48: a server must not get, say, the password of Windows autologon.
    if redact::is_secret(name) || redact::is_secret(&probe.path) {
        details.value_type = Some(ty.into());
        details.value = Some(redact::REDACTED_VALUE.into());
        return Ok((true, Some(details), None));
    }
    let value = key.get_value(name).map_err(|e| error_code(&e))?;
    match render(&value) {
        Ok((ty, text, cut)) => {
            details.value_type = Some(ty.into());
            details.value = Some(text);
            Ok((true, Some(details), cut.then_some(code::VALUE_TRUNCATED)))
        }
        Err(warning) => Ok((true, metadata, Some(warning))),
    }
}

const SHELL_FOLDERS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

/// Path variables for the player's profile, read from the registry (not from
/// this process's environment: with over-the-shoulder UAC it belongs to another
/// account). Returns the notes on what fell back to defaults.
pub fn variables(player_sid: Option<&str>) -> (Variables, Vec<String>) {
    let mut variables = Variables::default();
    let mut notes = Vec::new();
    // Machine-wide, identical for every account.
    let system: Vec<(&str, String)> = ["SystemDrive", "SystemRoot", "windir"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok().map(|value| (name, value)))
        .collect();
    let system_refs: Vec<(&str, &str)> = system.iter().map(|(n, v)| (*n, v.as_str())).collect();

    let profile = match player_sid {
        Some(sid) => LOCAL_MACHINE
            .open(format!("{PROFILE_LIST}\\{sid}"))
            .and_then(|k| k.get_string("ProfileImagePath"))
            .ok()
            .and_then(|p| expand_references(&p, &system_refs)),
        None => {
            notes.push("player SID unknown; this process's own profile is used".into());
            std::env::var("USERPROFILE").ok()
        }
    };
    let shell = match player_sid {
        Some(sid) => USERS.open(format!("{sid}\\{SHELL_FOLDERS}")),
        None => CURRENT_USER.open(SHELL_FOLDERS),
    }
    .ok();
    if let Some(profile) = &profile {
        variables.set("%USERPROFILE%", PathBuf::from(profile));
        let mut with_profile = system_refs.clone();
        with_profile.push(("USERPROFILE", profile));
        for (var, value_name, default) in [
            ("%APPDATA%", "AppData", r"AppData\Roaming"),
            ("%LOCALAPPDATA%", "Local AppData", r"AppData\Local"),
        ] {
            let configured = shell
                .as_ref()
                .and_then(|k| k.get_string(value_name).ok())
                .and_then(|v| expand_references(&v, &with_profile));
            if configured.is_none() {
                notes.push(format!("{var}: default location under the profile"));
            }
            let value = configured.unwrap_or_else(|| format!("{profile}\\{default}"));
            variables.set(var, PathBuf::from(value));
        }
    } else {
        notes.push("player profile folder not found".into());
    }

    if let Some(program_data) = LOCAL_MACHINE
        .open(PROFILE_LIST)
        .and_then(|k| k.get_string("ProgramData"))
        .ok()
        .and_then(|p| expand_references(&p, &system_refs))
    {
        variables.set("%PROGRAMDATA%", PathBuf::from(program_data));
    }
    if let Ok(current) = LOCAL_MACHINE.open(r"SOFTWARE\Microsoft\Windows\CurrentVersion") {
        for (var, value_name) in [
            ("%PROGRAMFILES%", "ProgramFilesDir"),
            ("%PROGRAMFILES(X86)%", "ProgramFilesDir (x86)"),
        ] {
            if let Ok(value) = current.get_string(value_name) {
                variables.set(var, PathBuf::from(value));
            }
        }
    }
    (variables, notes)
}
