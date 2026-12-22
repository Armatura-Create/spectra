//! `process.inventory` and `cs2.process` (DESIGN §9.3, §9.5).
//!
//! Every process — `cs2.exe` included — is opened with
//! `PROCESS_QUERY_LIMITED_INFORMATION` only: image path, start time, owner, and
//! (D28) the command line of `cs2.exe` and unsigned images. Never memory, never
//! modules, never handles with VM rights (D12: VAC risk for innocent players).

use std::collections::HashMap;
use std::mem::size_of;

use spectra_protocol::report::{FileMeta, ProcessEntry, SignatureStatus};
use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
use windows::Win32::Foundation::{FILETIME, HANDLE, UNICODE_STRING};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    GetProcessTimes, PROCESS_NAME_WIN32, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

use super::{OwnedHandle, filetime_rfc3339, from_wide};
use crate::{Collected, files};

pub const MAX_PROCESSES: usize = 4096;
/// Command lines are cut to this many characters.
pub const MAX_COMMAND_LINE_CHARS: usize = 4096;

/// (pid, parent pid, executable name) of every process.
pub(crate) fn snapshot() -> windows::core::Result<Vec<(u32, u32, String)>> {
    // SAFETY: no pointers involved; the returned handle is owned below.
    let snap = OwnedHandle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)? });
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut list = Vec::new();
    // SAFETY: `entry.dwSize` is set as the API requires; `entry` is a valid out pointer.
    let mut ok = unsafe { Process32FirstW(snap.0, &mut entry) }.is_ok();
    while ok && list.len() <= MAX_PROCESSES {
        list.push((
            entry.th32ProcessID,
            entry.th32ParentProcessID,
            from_wide(&entry.szExeFile),
        ));
        // SAFETY: as above.
        ok = unsafe { Process32NextW(snap.0, &mut entry) }.is_ok();
    }
    Ok(list)
}

fn image_path(process: HANDLE) -> Option<String> {
    let mut buffer = vec![0u16; 32_768];
    let mut size = buffer.len() as u32;
    // SAFETY: `buffer` holds `size` UTF-16 units; `size` is updated to the length written.
    unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut size,
        )
        .ok()?
    };
    Some(String::from_utf16_lossy(&buffer[..size as usize]))
}

fn start_time(process: HANDLE) -> Option<String> {
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: four valid out pointers.
    unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user).ok()? };
    filetime_rfc3339(created)
}

/// ⚠ Semi-documented `ProcessCommandLineInformation` (Windows 8.1+); works with
/// QUERY_LIMITED access. Any failure → `None` (DESIGN §7.2).
fn command_line(process: HANDLE) -> Option<String> {
    let mut needed = 0u32;
    // SAFETY: size query with a null buffer; only `needed` is used.
    let _ = unsafe {
        NtQueryInformationProcess(
            process,
            ProcessCommandLineInformation,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed == 0 || needed > 1024 * 1024 {
        return None;
    }
    // u64 storage keeps the UNICODE_STRING header aligned.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: `buffer` is writable for at least `needed` bytes and 8-byte aligned.
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            ProcessCommandLineInformation,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if status.is_err() {
        return None;
    }
    // SAFETY: on success the buffer starts with a UNICODE_STRING whose Buffer points
    // into the same allocation, `Length` bytes long.
    let text = unsafe {
        let header = &*buffer.as_ptr().cast::<UNICODE_STRING>();
        if header.Buffer.is_null() {
            return None;
        }
        std::slice::from_raw_parts(header.Buffer.0, usize::from(header.Length) / 2)
    };
    // D35: secrets in arguments (+rcon_password …) never enter the report.
    let line: String = String::from_utf16_lossy(text)
        .chars()
        .take(MAX_COMMAND_LINE_CHARS)
        .collect();
    Some(crate::redact::arguments(&line))
}

/// The player may have started SPECTRA twice: the other copy is the client too
/// (D47). Recognized by the content of its file, not by its name. The hash is that
/// of the file the process really runs: Windows reports a running image's current
/// path (it follows a rename) and does not let the file be written.
fn mark_client_copies(entries: &mut [ProcessEntry], own_pid: u32) {
    let hash = |e: &ProcessEntry| e.image.as_ref().and_then(|i| i.sha256.clone());
    let Some(own) = entries.iter().find(|e| e.pid == own_pid).and_then(hash) else {
        return;
    };
    for entry in entries {
        if hash(entry).as_deref() == Some(own.as_str()) {
            entry.is_client = true;
        }
    }
}

/// All processes with image metadata (cached per path) and, per D28, the command
/// line of `cs2.exe` and of processes whose image is not validly signed.
pub fn processes() -> Collected<Vec<ProcessEntry>> {
    let list = match snapshot() {
        Ok(list) => list,
        Err(e) => {
            let mut c = Collected::unavailable(Vec::new(), "process_snapshot_failed");
            c.note("snapshot", e.to_string());
            return c;
        }
    };
    let truncated = list.len() > MAX_PROCESSES;
    let mut images: HashMap<String, FileMeta> = HashMap::new();
    let mut entries = Vec::with_capacity(list.len());
    let mut unopened = 0usize;
    let own_pid = std::process::id();

    for (pid, ppid, name) in list.into_iter().take(MAX_PROCESSES) {
        let mut session = 0u32;
        // SAFETY: valid out pointer.
        let session_id = unsafe { ProcessIdToSessionId(pid, &mut session) }
            .ok()
            .map(|()| session);
        let mut entry = ProcessEntry {
            pid,
            ppid: (ppid != 0).then_some(ppid),
            name: name.clone(),
            image: None,
            started_at: None,
            session_id,
            owner_sid: None,
            command_line: None,
            is_client: pid == own_pid,
        };
        match super::open_limited(pid) {
            Some(handle) => {
                entry.started_at = start_time(handle.0);
                entry.owner_sid = super::identity::token_user_sid(handle.0).ok();
                if let Some(path) = image_path(handle.0) {
                    let meta = images
                        .entry(path.clone())
                        .or_insert_with(|| files::file_meta(path.as_ref()))
                        .clone();
                    // D28: only a *verified* bad signature counts (not errors or unreadable files).
                    let unsigned = matches!(
                        meta.signature.status,
                        SignatureStatus::Unsigned | SignatureStatus::Invalid
                    );
                    if name.eq_ignore_ascii_case("cs2.exe") || unsigned {
                        entry.command_line = command_line(handle.0);
                    }
                    entry.image = Some(meta);
                }
            }
            None => unopened += 1, // protected/system processes
        }
        entries.push(entry);
    }
    entries.sort_by_key(|e| e.pid);
    mark_client_copies(&mut entries, own_pid);

    let mut collected = Collected::completed(entries);
    if unopened > 0 {
        collected
            .limitations
            .push("some_processes_not_openable_with_limited_access".into());
    }
    collected
        .limitations
        .push("no_memory_or_module_inspection".into());
    if truncated {
        collected.mark_truncated();
    }
    collected
}
