#![no_main]
//! The executable's file name comes from the backend (`Content-Disposition`), a
//! pasted link from the clipboard. Invariant: the origin the client connects to
//! has exactly the host and port that were parsed and shown in the consent (D32).

use libfuzzer_sys::fuzz_target;
use spectra_protocol::session_source::SessionSource;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for parsed in [
        SessionSource::from_file_name(text),
        SessionSource::from_link(text),
    ] {
        let Ok(source) = parsed else {
            continue;
        };
        let origin = url::Url::parse(&source.origin()).expect("origin is a URL");
        assert_eq!(origin.scheme(), "https");
        assert_eq!(origin.host_str(), Some(source.host()));
        assert_eq!(origin.port(), source.port());
        assert!(origin.username().is_empty() && origin.password().is_none());
        assert_eq!(origin.path(), "/");
        assert!(!source.code().is_empty());
        let shown = spectra_core::display::domain(source.host(), source.port());
        assert!(!shown.ascii.is_empty());
    }
});
