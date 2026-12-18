//! `displays` (DESIGN §9.11, D9): number of monitors.

use windows::Win32::Foundation::{LPARAM, RECT};
use windows::Win32::Graphics::Gdi::{EnumDisplayMonitors, HDC, HMONITOR};
use windows::core::BOOL;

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
