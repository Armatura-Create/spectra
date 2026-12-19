//! Windows API collectors — the only place with `unsafe` (AGENTS.md §6).
//!
//! Rules for this module:
//! - every `unsafe` block carries a `// SAFETY:` comment with its invariant;
//! - handles are owned by [`OwnedHandle`] and closed exactly once;
//! - access is read-only and minimal: processes are opened with
//!   `PROCESS_QUERY_LIMITED_INFORMATION` only, never memory/module access (D12, D23);
//! - an access error is a check status (`unavailable`/`partial`), never a panic.
//!
//! Run on Windows 11 (`docs/WINDOWS_TESTING.md`, `tests/windows.rs`).

pub mod bam;
pub mod defender;
pub mod devices;
pub mod displays;
pub mod drivers;
pub mod eventlog;
pub mod identity;
pub mod os;
pub mod prefetch;
pub mod probes;
pub mod process;
pub mod shell;
pub mod signature;
pub mod usn;

use std::marker::PhantomData;

use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOOPENFILEERRORBOX, SetThreadErrorMode, THREAD_ERROR_MODE,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
use windows::core::PCWSTR;

/// While alive, file errors on this thread fail instead of showing a system
/// dialog ("There is no disk in the drive"). Restores the previous mode on drop.
/// Not `Send`: the mode belongs to the thread that set it.
pub struct QuietErrorDialogs(Option<THREAD_ERROR_MODE>, PhantomData<*const ()>);

pub fn quiet_error_dialogs() -> QuietErrorDialogs {
    let mut previous = THREAD_ERROR_MODE(0);
    // SAFETY: `previous` is a valid out pointer; the call affects this thread only.
    let set = unsafe {
        SetThreadErrorMode(
            SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX,
            Some(&mut previous),
        )
    };
    QuietErrorDialogs(set.is_ok().then_some(previous), PhantomData)
}

impl Drop for QuietErrorDialogs {
    fn drop(&mut self) {
        if let Some(previous) = self.0 {
            // SAFETY: restores the mode saved on this same thread (the guard is !Send).
            let _ = unsafe { SetThreadErrorMode(previous, None) };
        }
    }
}

/// A handle we opened and must close.
pub(crate) struct OwnedHandle(pub(crate) HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: the handle came from a successful Open*/Create* call, is owned
            // only by this value, and is closed exactly once here.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// The ONLY way this crate opens another process: `PROCESS_QUERY_LIMITED_INFORMATION`,
/// nothing else (D12, D23). Guarded by `tests::only_limited_process_access`.
pub(crate) fn open_limited(pid: u32) -> Option<OwnedHandle> {
    // SAFETY: plain call with a PID; on success we own the returned handle.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    Some(OwnedHandle(handle))
}

/// FILETIME (100 ns ticks since 1601) → RFC 3339; `None` for zero.
pub(crate) fn filetime_rfc3339(ft: FILETIME) -> Option<String> {
    let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    if ticks == 0 {
        return None;
    }
    let unix = i64::try_from(ticks / 10_000_000).ok()? - 11_644_473_600;
    crate::rfc3339(unix)
}

/// True if this process has a full (elevated) administrator token. The client
/// always runs elevated (D11); tests and dev tools may not.
pub fn is_elevated() -> bool {
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = HANDLE::default();
    // SAFETY: the pseudo-handle of this process and a valid out pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let token = OwnedHandle(token);
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    let size = u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(0);
    // SAFETY: valid token handle; the buffer is a TOKEN_ELEVATION of `size` bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size,
            &mut returned,
        )
    }
    .is_ok();
    ok && elevation.TokenIsElevated != 0
}

/// System root and the `\Device\…` → drive letter table (`QueryDosDeviceW`).
pub fn roots() -> crate::ntpath::Roots {
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

    let system_root = windows_registry::LOCAL_MACHINE
        .open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .and_then(|k| k.get_string("SystemRoot"))
        .ok()
        .or_else(|| std::env::var("SystemRoot").ok())
        .unwrap_or_else(|| r"C:\Windows".into());
    let mut devices = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", char::from(letter));
        let name = wide(&drive);
        let mut target = vec![0u16; 1024];
        // SAFETY: `name` is NUL-terminated; the target buffer length is the slice length.
        let written = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut target)) };
        if written > 0 {
            let device = from_wide(&target);
            if !device.is_empty() {
                devices.push((device, drive));
            }
        }
    }
    crate::ntpath::Roots {
        system_root,
        devices,
    }
}

/// NUL-terminated UTF-16 for `PCWSTR` parameters.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// UTF-16 buffer up to the first NUL.
pub(crate) fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}
