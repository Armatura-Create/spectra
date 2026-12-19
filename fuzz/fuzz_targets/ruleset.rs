#![no_main]
//! A backend's ruleset: parsing, validation and the pinned hash (D25), compiling
//! next to the built-in rules, and evaluating against a typical report. Rules are
//! data, never code (D5); a hostile ruleset may be rejected but must not crash or
//! stall the scan (libFuzzer reports slow inputs with `-timeout`).

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use spectra_protocol::report::RuleSource;
use spectra_protocol::rules::Ruleset;
use spectra_rules::Engine;

static BUILTIN: LazyLock<Ruleset> =
    LazyLock::new(|| spectra_rules::builtin().expect("built-in rules parse"));
static REPORT: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../spec/examples/report.typical.json"))
        .expect("example report parses")
});

fuzz_target!(|data: &[u8]| {
    let Ok(json) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let Ok((ruleset, hash)) = Ruleset::parse(&json) else {
        return;
    };
    assert_eq!(hash.len(), 64);
    let (engine, _rejected) = Engine::compile(&[
        (&BUILTIN, RuleSource::Builtin),
        (&ruleset, RuleSource::Backend),
    ]);
    let findings = engine.evaluate(&REPORT);
    for finding in &findings {
        // A backend rule can never pose as a built-in one.
        if finding.source == RuleSource::Backend {
            assert!(!finding.rule_id.starts_with("builtin/"));
        }
    }
});
