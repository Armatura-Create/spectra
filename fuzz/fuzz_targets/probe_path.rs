#![no_main]
//! Probe paths come from the backend (D6, D25, D41) and registry strings from the
//! player's hive. Invariants of an accepted probe path: it stays under the variable
//! it starts with, and no component is `.`/`..` (also after Windows trims trailing
//! dots and spaces), a device name, or carries a stream (`:`).

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use spectra_collect::probes::{self, Variables};

const BASES: [(&str, &str); 3] = [
    ("%USERPROFILE%", "/u/player"),
    ("%STEAM%", "/steam"),
    ("%CS2%", "/steam/cs2"),
];

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let mut variables = Variables::default();
    for (name, value) in BASES {
        variables.set(name, value.into());
    }
    if let Ok(path) = probes::expand(text, &variables) {
        let (_, base) = BASES
            .iter()
            .find(|(name, _)| {
                text.get(..name.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(name))
            })
            .expect("only variable paths expand on this platform");
        let rest = path
            .strip_prefix(Path::new(base))
            .expect("an expanded path stays under its variable");
        for component in rest.iter() {
            let component = component.to_str().expect("UTF-8 in, UTF-8 out");
            let trimmed = component.trim_end_matches(['.', ' ']);
            assert!(!trimmed.is_empty() && trimmed != "..", "{component:?}");
            assert!(!component.contains(':'), "{component:?}");
            assert!(!probes::is_device_name(component), "{component:?}");
        }
    }

    let known = [
        ("USERPROFILE", r"C:\Users\p"),
        ("SystemRoot", r"C:\Windows"),
    ];
    if let Some(expanded) = probes::expand_references(text, &known)
        && !text.contains('%')
    {
        assert_eq!(expanded, text);
    }
    let (cut, truncated) = probes::cut_registry_string(text.to_owned());
    assert!(cut.len() <= probes::MAX_REGISTRY_STRING_BYTES);
    assert!(text.starts_with(&cut));
    assert_eq!(truncated, text.len() > probes::MAX_REGISTRY_STRING_BYTES);
});
