#![no_main]
//! MSIX/AppX package metadata (D39): the `APPX` digest table inside a package
//! signature and `AppxBlockMap.xml`. Both are files on the player's disk.

use libfuzzer_sys::fuzz_target;
use spectra_collect::appx;

fuzz_target!(|data: &[u8]| {
    let _ = appx::appx_digest(data, b"AXBM");
    let Ok(xml) = std::str::from_utf8(data) else {
        return;
    };
    for name in ["app.exe", r"Dir\app.exe"] {
        if let Ok(Some(entry)) = appx::block_map_entry(xml, name) {
            assert!(entry.blocks.len() <= xml.len());
        }
    }
});
