//! `displays` (DESIGN §9.11, D9): number of monitors, and their layout for
//! telling which one the player streams (DESIGN §7.4).

use windows::Win32::Foundation::{LPARAM, RECT};
use windows::Win32::Graphics::Gdi::{
    DEVMODEW, ENUM_CURRENT_SETTINGS, EnumDisplayMonitors, EnumDisplaySettingsW, GetMonitorInfoW,
    HDC, HMONITOR, MONITORINFO, MONITORINFOEXW,
};
use windows::Win32::UI::WindowsAndMessaging::MONITORINFOF_PRIMARY;
use windows::core::{BOOL, PCWSTR};

use crate::Collected;

unsafe extern "system" fn count_monitor(_: HMONITOR, _: HDC, _: *mut RECT, data: LPARAM) -> BOOL {
    // SAFETY: `data` is the address of the `u32` counter passed by `monitor_count`,
    // alive for the whole synchronous enumeration.
    let count = unsafe { &mut *(data.0 as *mut u32) };
    *count += 1;
    true.into()
}

pub fn monitor_count() -> Collected<u8> {
    let mut count = 0u32;
    // SAFETY: synchronous enumeration; the callback only increments `count`.
    let ok = unsafe {
        EnumDisplayMonitors(
            None,
            None,
            Some(count_monitor),
            LPARAM(&mut count as *mut u32 as isize),
        )
    };
    if ok.as_bool() {
        Collected::completed(u8::try_from(count).unwrap_or(u8::MAX))
    } else {
        Collected::unavailable(0, "enum_display_monitors_failed")
    }
}

/// One monitor as Windows lays it out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Monitor {
    /// `HMONITOR` value: what WebView2's screen capture may name the source by [S].
    pub handle: isize,
    /// Top-left corner on the virtual desktop (orders monitors left to right).
    pub left: i32,
    pub top: i32,
    /// Display mode size in physical pixels: the size of a full-screen capture.
    pub width: u32,
    pub height: u32,
    pub primary: bool,
}

unsafe extern "system" fn push_monitor(
    monitor: HMONITOR,
    _: HDC,
    _: *mut RECT,
    data: LPARAM,
) -> BOOL {
    // SAFETY: `data` is the address of the `Vec` passed by `monitors`, alive for
    // the whole synchronous enumeration and not touched by anything else meanwhile.
    let list = unsafe { &mut *(data.0 as *mut Vec<HMONITOR>) };
    list.push(monitor);
    true.into()
}

/// Monitors left to right (then top to bottom); empty if enumeration fails.
pub fn monitors() -> Vec<Monitor> {
    let mut handles: Vec<HMONITOR> = Vec::new();
    // SAFETY: synchronous enumeration; the callback only pushes into `handles`.
    let ok = unsafe {
        EnumDisplayMonitors(
            None,
            None,
            Some(push_monitor),
            LPARAM(&mut handles as *mut Vec<HMONITOR> as isize),
        )
    };
    if !ok.as_bool() {
        return Vec::new();
    }
    let mut list: Vec<Monitor> = handles.into_iter().filter_map(describe).collect();
    list.sort_by_key(|m| (m.left, m.top));
    list
}

fn describe(handle: HMONITOR) -> Option<Monitor> {
    let mut info = MONITORINFOEXW::default();
    info.monitorInfo.cbSize = u32::try_from(size_of::<MONITORINFOEXW>()).ok()?;
    // SAFETY: `info` is a `MONITORINFOEXW` whose `cbSize` says so, which is how
    // `GetMonitorInfoW` is asked for the extended form (with the device name).
    let ok = unsafe { GetMonitorInfoW(handle, (&raw mut info).cast::<MONITORINFO>()) };
    if !ok.as_bool() {
        return None;
    }
    let rect = info.monitorInfo.rcMonitor;
    let mut mode = DEVMODEW {
        dmSize: u16::try_from(size_of::<DEVMODEW>()).ok()?,
        ..Default::default()
    };
    // SAFETY: `szDevice` is the NUL-terminated device name `GetMonitorInfoW` just
    // wrote; `mode` is a `DEVMODEW` with `dmSize` set, as the call requires.
    let ok = unsafe {
        EnumDisplaySettingsW(
            PCWSTR(info.szDevice.as_ptr()),
            ENUM_CURRENT_SETTINGS,
            &raw mut mode,
        )
    };
    // The device mode is in physical pixels whatever the process's DPI awareness;
    // the monitor rectangle is the fallback.
    let (width, height) = if ok.as_bool() {
        (mode.dmPelsWidth, mode.dmPelsHeight)
    } else {
        (
            rect.right.saturating_sub(rect.left).unsigned_abs(),
            rect.bottom.saturating_sub(rect.top).unsigned_abs(),
        )
    };
    Some(Monitor {
        handle: handle.0 as isize,
        left: rect.left,
        top: rect.top,
        width,
        height,
        primary: info.monitorInfo.dwFlags & MONITORINFOF_PRIMARY != 0,
    })
}
