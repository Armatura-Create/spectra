#![no_main]
//! Steam's text KeyValues files: `loginusers.vdf`, `libraryfolders.vdf`,
//! `appmanifest_730.acf`, `localconfig.vdf` (launch options). All of them live in
//! folders the player can write.

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use spectra_collect::{steam, vdf};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = vdf::parse(text);
    let _ = steam::parse_login_users(text);
    let _ = steam::parse_library_folders(text, Path::new(r"C:\Program Files (x86)\Steam"));
    let _ = steam::parse_app_manifest(text);
    let _ = steam::parse_launch_options(text);
});
