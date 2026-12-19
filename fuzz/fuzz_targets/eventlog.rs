#![no_main]
//! Event XML rendered by `EvtRender` (System, Security, Code Integrity). Event data
//! such as service names and image paths is chosen by whoever installed them.

use libfuzzer_sys::fuzz_target;
use spectra_collect::{eventlog, ntpath::Roots};

fuzz_target!(|data: &[u8]| {
    let Ok(xml) = std::str::from_utf8(data) else {
        return;
    };
    let roots = Roots {
        system_root: r"C:\Windows".into(),
        devices: vec![(r"\Device\HarddiskVolume3".into(), "C:".into())],
    };
    let _ = roots.to_dos(xml);
    if let Some(event) = eventlog::parse(xml) {
        assert!(!event.time.is_empty() && event.event_id != 0);
        let _ = eventlog::summary(&event, &|path| roots.to_dos(path));
    }
});
