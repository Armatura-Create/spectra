//! Windows API collectors — the only place with `unsafe` (AGENTS.md §6).
//!
//! Rules for this module:
//! - every `unsafe` block carries a `// SAFETY:` comment with its invariant;
//! - handles are owned by [`OwnedHandle`] and closed exactly once;
//! - access is read-only and minimal: processes are opened with
//!   `PROCESS_QUERY_LIMITED_INFORMATION` only, never memory/module access (D12, D23);
//! - an access error is a check status (`unavailable`/`partial`), never a panic.
//!
//! NOT YET RUN ON WINDOWS: compiled with `cargo xwin check` only (see
//! `docs/WINDOWS_TESTING.md`).

pub mod displays;
pub mod identity;
pub mod os;
pub mod process;
pub mod signature;

use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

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

/// NUL-terminated UTF-16 for `PCWSTR` parameters.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// UTF-16 buffer up to the first NUL.
pub(crate) fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}
