#![no_main]
//! JCS (RFC 8785) over JSON the backend sends: the ruleset hash (D25) is computed on
//! received JSON. Canonical output must parse back to the same value and be a fixed
//! point.

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use spectra_protocol::jcs::canonicalize;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let Ok(canonical) = canonicalize(&value) else {
        return;
    };
    let reparsed: Value = serde_json::from_slice(&canonical).expect("JCS output is JSON");
    assert_eq!(reparsed, value);
    assert_eq!(
        canonicalize(&reparsed).expect("canonical JSON canonicalizes"),
        canonical
    );
});
