//! P0 spike (throwaway, docs/PHASES.md item 7): Amcache.hve is held open by the
//! system. Can an elevated process read it, and does `nt-hive` parse it?
//! Prints counts and schema only (no paths or hashes): the output is shared.

use std::path::PathBuf;
use std::time::Instant;

use serde_json::{Value, json};
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, SE_BACKUP_NAME, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadFile,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

const MAX_HIVE_BYTES: usize = 256 * 1024 * 1024;

/// `{ "ok": value }` or `{ "error": message }`.
fn res<T: serde::Serialize>(r: Result<T, String>) -> Value {
    match r {
        Ok(v) => json!({ "ok": v }),
        Err(e) => json!({ "error": e }),
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn enable_backup_privilege() -> Result<(), String> {
    let mut token = HANDLE::default();
    // SAFETY: pseudo-handle of this process; valid out pointer.
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .map_err(|e| e.to_string())?
    };
    let mut luid = LUID::default();
    // SAFETY: static privilege name; valid out pointer.
    let result = unsafe { LookupPrivilegeValueW(PCWSTR::null(), SE_BACKUP_NAME, &mut luid) }
        .and_then(|()| {
            let mut privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                ..Default::default()
            };
            privileges.Privileges[0].Luid = luid;
            privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            // SAFETY: `token` is open with ADJUST_PRIVILEGES; the struct is fully initialised.
            unsafe { AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None) }
        })
        .map_err(|e| e.to_string());
    // AdjustTokenPrivileges "succeeds" with ERROR_NOT_ALL_ASSIGNED if the token lacks it.
    let last = std::io::Error::last_os_error();
    // SAFETY: closes the token opened above.
    let _ = unsafe { CloseHandle(token) };
    result?;
    if last.raw_os_error() == Some(1300) {
        return Err("ERROR_NOT_ALL_ASSIGNED: the token has no SeBackupPrivilege".into());
    }
    Ok(())
}

/// Opens with CreateFileW and reads the whole file into memory.
fn read_with(path: &str, flags: FILE_FLAGS_AND_ATTRIBUTES) -> Result<Vec<u8>, String> {
    let name = wide(path);
    // SAFETY: NUL-terminated path; the returned handle is closed below.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(name.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
    }
    .map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    let mut chunk = vec![0u8; 1024 * 1024];
    let result = loop {
        let mut read = 0u32;
        // SAFETY: `chunk` is writable for its length; `read` is a valid out pointer.
        if let Err(e) = unsafe { ReadFile(handle, Some(&mut chunk), Some(&mut read), None) } {
            break Err(e.to_string());
        }
        if read == 0 {
            break Ok(());
        }
        bytes.extend_from_slice(&chunk[..read as usize]);
        if bytes.len() > MAX_HIVE_BYTES {
            break Err("larger than the limit".into());
        }
    };
    // SAFETY: closes the handle opened above exactly once.
    let _ = unsafe { CloseHandle(handle) };
    result.map(|()| bytes)
}

fn parse(bytes: &[u8]) -> Value {
    let header = |offset: usize| {
        bytes
            .get(offset..offset + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let (primary, secondary) = (header(4), header(8));
    let validated = nt_hive::Hive::new(bytes)
        .map(|_| ())
        .map_err(|e| e.to_string());
    let hive = match nt_hive::Hive::without_validation(bytes) {
        Ok(h) => h,
        Err(e) => {
            return json!({ "regf": &bytes.get(..4) == &Some(b"regf".as_slice()), "error": e.to_string() });
        }
    };
    let started = Instant::now();
    let mut summary = json!({
        "regf": bytes.starts_with(b"regf"),
        "sequence_numbers": [primary, secondary],
        "dirty": primary != secondary,
        "full_validation": validated.err().unwrap_or_else(|| "ok".into()),
    });
    let Ok(root) = hive.root_key_node() else {
        summary["error"] = json!("no root key");
        return summary;
    };
    let mut collections = serde_json::Map::new();
    for path in [
        "Root\\InventoryApplicationFile",
        "Root\\InventoryApplication",
        "Root\\InventoryDriverBinary",
        "Root\\File",
    ] {
        let Some(Ok(key)) = root.subpath(path) else {
            collections.insert(path.into(), json!(null));
            continue;
        };
        let mut count = 0usize;
        let mut exe = 0usize;
        let mut value_names: Vec<String> = Vec::new();
        if let Some(Ok(subkeys)) = key.subkeys() {
            for entry in subkeys.flatten() {
                count += 1;
                if value_names.is_empty() {
                    if let Some(Ok(values)) = entry.values() {
                        value_names = values
                            .flatten()
                            .filter_map(|v| v.name().ok().map(|n| n.to_string()))
                            .collect();
                    }
                }
                if let Some(Ok(v)) = entry.value("LowerCaseLongPath") {
                    if v.string_data().is_ok_and(|s| s.ends_with(".exe")) {
                        exe += 1;
                    }
                }
            }
        }
        collections.insert(
            path.into(),
            json!({ "entries": count, "exe_entries": exe, "value_names_of_first": value_names }),
        );
    }
    summary["collections"] = Value::Object(collections);
    summary["walk_ms"] = json!(started.elapsed().as_millis() as u64);
    summary
}

fn main() {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let path = format!(r"{system_root}\appcompat\Programs\Amcache.hve");
    let mut report = json!({ "path_exists": std::path::Path::new(&path).exists() });

    report["std_open"] = res(std::fs::File::open(&path)
        .map(|_| "opened")
        .map_err(|e| e.to_string()));
    report["read_plain"] = res(read_with(&path, FILE_FLAGS_AND_ATTRIBUTES(0)).map(|b| b.len()));
    report["backup_privilege"] = res(enable_backup_privilege().map(|()| "enabled"));
    let backup = read_with(&path, FILE_FLAG_BACKUP_SEMANTICS);
    report["read_backup_semantics"] = res(backup.as_ref().map(Vec::len).map_err(Clone::clone));
    if let Ok(bytes) = &backup {
        report["hive"] = parse(bytes);
    }
    for log in ["LOG1", "LOG2"] {
        let p = format!(r"{system_root}\appcompat\Programs\Amcache.hve.{log}");
        report[log] = json!(std::fs::metadata(&p).map(|m| m.len()).ok());
    }

    let out = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir)
        .join("amcache-spike.json");
    let text = serde_json::to_string_pretty(&report).unwrap_or_default();
    let _ = std::fs::write(&out, &text);
    println!("{text}");
}
