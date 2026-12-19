//! Windows side of `history.prefetch`: MAM decompression with
//! `RtlDecompressBufferEx` (DESIGN §7.2) and the signs that Prefetch is off.

use windows::Wdk::Storage::FileSystem::{RtlDecompressBufferEx, RtlGetCompressionWorkSpaceSize};
use windows_registry::LOCAL_MACHINE;

use crate::prefetch::mam::{MAX_UNCOMPRESSED, XPRESS_HUFFMAN};

/// Xpress Huffman payload → `size` bytes, or `None`.
pub fn decompress(payload: &[u8], size: usize) -> Option<Vec<u8>> {
    if size > MAX_UNCOMPRESSED || u32::try_from(payload.len()).is_err() {
        return None;
    }
    let format = u16::from(XPRESS_HUFFMAN);
    let mut workspace_size = 0u32;
    let mut fragment_size = 0u32;
    // SAFETY: both out pointers are valid u32s.
    unsafe { RtlGetCompressionWorkSpaceSize(format, &mut workspace_size, &mut fragment_size) }
        .ok()
        .ok()?;
    // u64 storage keeps the workspace 8-byte aligned.
    let workspace = vec![0u64; (workspace_size as usize).div_ceil(8)];
    let mut out = vec![0u8; size];
    let mut written = 0u32;
    // SAFETY: `out` and `payload` are valid for their lengths (both < 4 GiB, checked
    // above); `workspace` has the size Windows asked for and lives through the call.
    unsafe {
        RtlDecompressBufferEx(
            format,
            &mut out,
            payload,
            &mut written,
            Some(workspace.as_ptr().cast()),
        )
    }
    .ok()
    .ok()?;
    out.truncate(written as usize);
    Some(out)
}

/// `prefetch_disabled` (EnablePrefetcher = 0) and `sysmain_disabled` (the SysMain
/// service, which writes Prefetch files, set to Disabled).
pub fn indicators() -> Vec<String> {
    let mut found = Vec::new();
    let prefetcher = LOCAL_MACHINE
        .open(r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters")
        .and_then(|k| k.get_u32("EnablePrefetcher"));
    if prefetcher == Ok(0) {
        found.push("prefetch_disabled".into());
    }
    let sysmain = LOCAL_MACHINE
        .open(r"SYSTEM\CurrentControlSet\Services\SysMain")
        .and_then(|k| k.get_u32("Start"));
    if sysmain == Ok(4) {
        found.push("sysmain_disabled".into());
    }
    found
}
