//! Small Windows helpers for the app shell (`spectra-app`). They live here because
//! `unsafe` is allowed only in this module tree (AGENTS.md §6); none of them
//! collects anything for the report.

use windows::Win32::Foundation::{HANDLE, HGLOBAL, HWND, STILL_ACTIVE};
use windows::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::System::Threading::GetExitCodeProcess;
use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
use windows::core::PCWSTR;

use super::{open_limited, wide};

/// `CF_UNICODETEXT`.
const UNICODE_TEXT: u32 = 13;
/// Longest clipboard text looked at (a session link is far shorter).
const MAX_CLIPBOARD_CHARS: usize = 4096;

/// Whether process `pid` is running. Opened with `QUERY_LIMITED` only (D23).
pub fn process_is_running(pid: u32) -> bool {
    let Some(handle) = open_limited(pid) else {
        return false;
    };
    let mut code = 0u32;
    // SAFETY: valid process handle from `open_limited`; valid out pointer.
    let ok = unsafe { GetExitCodeProcess(handle.0, &mut code) }.is_ok();
    ok && code == STILL_ACTIVE.0 as u32
}

/// Closes the clipboard once.
struct Clipboard;

impl Drop for Clipboard {
    fn drop(&mut self) {
        // SAFETY: only constructed after OpenClipboard succeeded on this thread.
        let _ = unsafe { CloseClipboard() };
    }
}

/// Text on the clipboard, at most 4096 characters. Read once at start to find a
/// session link (FR-01); never sent anywhere.
pub fn clipboard_text() -> Option<String> {
    // SAFETY: no owner window; closed by `Clipboard` on every path below.
    unsafe { OpenClipboard(None) }.ok()?;
    let _open = Clipboard;
    // SAFETY: the clipboard is open; the handle stays owned by the clipboard.
    let data: HANDLE = unsafe { GetClipboardData(UNICODE_TEXT) }.ok()?;
    let global = HGLOBAL(data.0);
    // SAFETY: CF_UNICODETEXT data is a global memory object.
    let size = unsafe { GlobalSize(global) };
    // SAFETY: as above; unlocked below before the clipboard closes.
    let pointer = unsafe { GlobalLock(global) }.cast::<u16>();
    if pointer.is_null() {
        return None;
    }
    let units = (size / 2).min(MAX_CLIPBOARD_CHARS);
    // SAFETY: the locked block holds at least `size` bytes, i.e. `units` u16s.
    let slice = unsafe { std::slice::from_raw_parts(pointer, units) };
    let end = slice.iter().position(|&c| c == 0).unwrap_or(units);
    let text = String::from_utf16_lossy(&slice[..end]);
    // SAFETY: locked above by this thread.
    let _ = unsafe { GlobalUnlock(global) };
    Some(text)
}

/// A native error box: for problems before any window exists (no WebView2).
pub fn error_box(title: &str, text: &str) {
    let title = wide(title);
    let text = wide(text);
    // SAFETY: both strings are NUL-terminated and outlive the call; no owner window.
    unsafe {
        MessageBoxW(
            None::<HWND>,
            PCWSTR(text.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}
