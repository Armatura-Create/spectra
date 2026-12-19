#![no_main]
//! How the consent screen shows the backend's domain (D32): IDN decoding and
//! mixed-script detection on any host string.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&port, rest)) = data.split_first() else {
        return;
    };
    let Ok(host) = std::str::from_utf8(rest) else {
        return;
    };
    let port = (port % 2 == 1).then_some(8443);
    let shown = spectra_core::display::domain(host, port);
    // What the client connects to is always shown.
    assert!(shown.ascii.starts_with(host));
});
