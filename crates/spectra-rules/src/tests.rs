use super::*;
use serde_json::json;
use spectra_protocol::common::Severity;

fn example_report() -> Value {
    serde_json::from_str(include_str!("../../../spec/examples/report.typical.json")).unwrap()
}

fn ruleset(rules: Value) -> Ruleset {
    let (ruleset, _) =
        Ruleset::parse(&json!({ "id": "t", "version": "1", "rules": rules })).unwrap();
    ruleset
}

fn rule(id: &str, when: Value) -> Value {
    json!({ "id": id, "version": 1, "title": id, "category": "test", "severity": "low",
            "confidence": "low", "evidence_class": "indicator", "explanation": "x", "when": when })
}

fn ids(findings: &[Finding]) -> Vec<&str> {
    findings.iter().map(|f| f.rule_id.as_str()).collect()
}

#[test]
fn builtin_rules_compile_without_rejections() {
    let builtin = builtin().unwrap();
    assert_eq!(builtin.version, BUILTIN_VERSION);
    let (_, rejected) = Engine::compile(&[(&builtin, RuleSource::Builtin)]);
    assert!(rejected.is_empty(), "{rejected:?}");
}

#[test]
fn builtin_rules_on_the_published_example() {
    let builtin = builtin().unwrap();
    let (engine, _) = Engine::compile(&[(&builtin, RuleSource::Builtin)]);
    let findings = engine.evaluate(&example_report());
    assert_eq!(ids(&findings), ["builtin/unsigned-module-in-cs2-dir"]);
    let evidence = &findings[0].evidence[0];
    assert_eq!(evidence.fact_ref, "inventory.cs2.files[0]");
    assert!(
        evidence.summary.ends_with("dxgi.dll"),
        "{}",
        evidence.summary
    );
    assert_eq!(findings[0].source, RuleSource::Builtin);
}

#[test]
fn correlation_fires_only_when_both_indicators_are_present() {
    let builtin = builtin().unwrap();
    let (engine, _) = Engine::compile(&[(&builtin, RuleSource::Builtin)]);
    let mut report = example_report();
    report["inventory"]["cs2"]["launch_options"] = json!("-novid -insecure");
    let findings = engine.evaluate(&report);
    assert_eq!(
        ids(&findings),
        [
            "builtin/cs2-insecure-launch",
            "builtin/insecure-launch-with-unsigned-module",
            "builtin/unsigned-module-in-cs2-dir"
        ]
    );
    let combined = findings
        .iter()
        .find(|f| f.severity == Severity::Critical)
        .unwrap();
    let refs: Vec<_> = combined
        .evidence
        .iter()
        .map(|e| e.fact_ref.as_str())
        .collect();
    assert_eq!(
        refs,
        ["inventory.cs2", "inventory.cs2.files[0]"],
        "evidence of both inputs"
    );
}

/// Found on a live Windows install (CS2 with Workshop Tools): Valve ships these
/// three DLLs unsigned. They must not raise the high unsigned-module finding, but
/// the same names elsewhere, or a real proxy DLL, still must.
#[test]
fn known_unsigned_valve_modules_are_suppressed_by_exact_name_and_folder() {
    let builtin = builtin().unwrap();
    let (engine, _) = Engine::compile(&[(&builtin, RuleSource::Builtin)]);
    let mut report = example_report();
    let proxy = report["inventory"]["cs2"]["files"][0].clone();
    let file = |relative: &str| {
        let mut f = proxy.clone();
        f["path"] = json!(format!(
            "D:\\SteamLibrary\\steamapps\\common\\Counter-Strike Global Offensive\\{relative}"
        ));
        f
    };
    report["inventory"]["cs2"]["files"] = json!([
        file("game\\bin\\win64\\bc7e.dll"),
        file("game\\bin\\win64\\ispc_texcomp.dll"),
        file("game\\bin\\win64\\QtAdvancedDocking-Qt5.dll"),
    ]);
    let findings = engine.evaluate(&report);
    assert_eq!(ids(&findings), ["builtin/known-unsigned-valve-modules"]);
    assert_eq!(findings[0].severity, Severity::Info);
    assert_eq!(findings[0].evidence.len(), 3, "suppression is visible");

    // A known name in another folder, or an unknown unsigned DLL, is still reported.
    report["inventory"]["cs2"]["files"] = json!([
        file("game\\bin\\win64\\bc7e.dll"),
        file("game\\csgo\\bin\\win64\\bc7e.dll"),
        file("game\\bin\\win64\\bc7e.dll.dll"),
        proxy,
    ]);
    let findings = engine.evaluate(&report);
    assert_eq!(
        ids(&findings),
        [
            "builtin/known-unsigned-valve-modules",
            "builtin/unsigned-module-in-cs2-dir"
        ]
    );
    let refs: Vec<_> = findings[1]
        .evidence
        .iter()
        .map(|e| e.fact_ref.as_str())
        .collect();
    assert_eq!(
        refs,
        [
            "inventory.cs2.files[1]",
            "inventory.cs2.files[2]",
            "inventory.cs2.files[3]"
        ]
    );
}

/// P6 acceptance: built-in rules raise nothing high or critical on a clean install
/// (`fixtures/clean-cs2-files.json`, collected on Windows), even with `-insecure`.
#[test]
fn builtin_rules_are_quiet_on_a_clean_cs2_install() {
    let fixture: Value =
        serde_json::from_str(include_str!("../fixtures/clean-cs2-files.json")).unwrap();
    let mut report = example_report();
    let install = report["inventory"]["cs2"]["install_path"]
        .as_str()
        .unwrap()
        .to_owned();
    let files: Vec<Value> = fixture["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let mut signature = f["signature"].clone();
            signature["signed_at"] = Value::Null;
            json!({ "path": format!("{install}\\{}", f["path"].as_str().unwrap()), "signature": signature })
        })
        .collect();
    assert!(files.len() > 100, "the whole binary directory");
    report["inventory"]["cs2"]["files"] = Value::Array(files);
    report["inventory"]["cs2"]["launch_options"] = json!("-insecure");

    let builtin = builtin().unwrap();
    let (engine, _) = Engine::compile(&[(&builtin, RuleSource::Builtin)]);
    let findings = engine.evaluate(&report);
    let loud: Vec<_> = findings
        .iter()
        .filter(|f| f.severity >= Severity::High)
        .map(|f| f.rule_id.as_str())
        .collect();
    assert!(loud.is_empty(), "{loud:?}");
}

#[test]
fn suppress_hides_matched_facts_from_report_rules() {
    let builtin = builtin().unwrap();
    let allow = ruleset(json!([{
        "id": "allow-overlay", "version": 1, "title": "t", "category": "allow", "severity": "info",
        "confidence": "high", "evidence_class": "observable", "explanation": "known overlay",
        "effect": "suppress",
        "when": { "match": { "fact": "inventory.cs2.files", "where": [ { "field": "path", "is": { "glob": "*\\dxgi.dll" } } ] } }
    }]));
    let (engine, rejected) = Engine::compile(&[
        (&builtin, RuleSource::Builtin),
        (&allow, RuleSource::Backend),
    ]);
    assert!(rejected.is_empty());
    let findings = engine.evaluate(&example_report());
    // The built-in rule is silenced, but the suppression itself is reported.
    assert_eq!(ids(&findings), ["allow-overlay"]);
    assert_eq!(findings[0].evidence[0].fact_ref, "inventory.cs2.files[0]");
}

/// Found in the live run on Windows (2026-12-19): a backend rule correlating with
/// the built-in suppress rule was rejected as "unresolved". Suppress rules run
/// first and produce a finding, so `finding` on them must work.
#[test]
fn findings_of_suppress_rules_can_be_correlated() {
    let builtin = builtin().unwrap();
    let rules = ruleset(json!([
        {
            "id": "allow-overlay", "version": 1, "title": "t", "category": "allow",
            "severity": "info", "confidence": "high", "evidence_class": "observable",
            "explanation": "known overlay", "effect": "suppress",
            "when": { "match": { "fact": "inventory.cs2.files", "where": [
                { "field": "path", "is": { "glob": "*\\dxgi.dll" } } ] } }
        },
        rule("overlay-and-launch", json!({ "all": [
            { "finding": "allow-overlay" },
            { "match": { "fact": "inventory.cs2", "where": [
                { "field": "build_id", "is": { "exists": true } } ] } } ] })),
        rule("never", json!({ "finding": "builtin/known-unsigned-valve-modules" })),
    ]));
    let (engine, rejected) = Engine::compile(&[
        (&builtin, RuleSource::Builtin),
        (&rules, RuleSource::Backend),
    ]);
    assert!(rejected.is_empty(), "{rejected:?}");
    let findings = engine.evaluate(&example_report());
    assert_eq!(ids(&findings), ["allow-overlay", "overlay-and-launch"]);
    // Evidence of the suppress finding is inherited; the built-in suppress rule
    // did not fire on this report, so the rule referring to it is just false.
    assert!(
        findings[1]
            .evidence
            .iter()
            .any(|e| e.fact_ref == "inventory.cs2.files[0]")
    );
}

#[test]
fn operators_and_missing_fields() {
    let rules = ruleset(json!([
        rule(
            "not-any-unsigned-driver",
            json!({ "not": { "match": { "fact": "inventory.drivers", "where": [ { "field": "name", "is": { "exists": true } } ] } } })
        ),
        rule(
            "cmdline-missing",
            json!({ "match": { "fact": "inventory.processes", "where": [ { "field": "command_line", "is": { "exists": false } } ] } })
        ),
        rule(
            "pid-range",
            json!({ "match": { "fact": "inventory.processes", "where": [ { "field": "pid", "is": { "range": { "min": 4000, "max": 5000 } } } ] } })
        ),
        rule(
            "not-in",
            json!({ "match": { "fact": "inventory.devices", "where": [ { "field": "class", "is": { "not_in": ["pci"] } } ] } })
        ),
        rule(
            "eq-miss",
            json!({ "match": { "fact": "environment.os", "where": [ { "field": "build", "is": { "eq": 1 } } ] } })
        )
    ]));
    let (engine, rejected) = Engine::compile(&[(&rules, RuleSource::Backend)]);
    assert!(rejected.is_empty(), "{rejected:?}");
    let findings = engine.evaluate(&example_report());
    // drivers is empty → `not` is true; cs2.exe has a command line → cmdline-missing false.
    assert_eq!(
        ids(&findings),
        ["not-any-unsigned-driver", "not-in", "pid-range"]
    );
    assert!(findings[0].evidence.is_empty());
}

#[test]
fn invalid_rules_are_rejected_with_reasons() {
    let bad = ruleset(json!([
        rule(
            "unknown-collection",
            json!({ "match": { "fact": "inventory.secrets", "where": [] } })
        ),
        rule(
            "unknown-field",
            json!({ "match": { "fact": "inventory.processes", "where": [ { "field": "image.signature.stauts", "is": { "eq": "x" } } ] } })
        ),
        rule(
            "bad-regex",
            json!({ "match": { "fact": "inventory.processes", "where": [ { "field": "name", "is": { "regex": "(" } } ] } })
        ),
        rule("dangling", json!({ "finding": "does-not-exist" })),
        rule("cycle-a", json!({ "finding": "cycle-b" })),
        rule("cycle-b", json!({ "finding": "cycle-a" })),
        rule("depends-on-rejected", json!({ "finding": "bad-regex" })),
        rule(
            "ok",
            json!({ "match": { "fact": "inventory.processes", "where": [] } })
        )
    ]));
    let (engine, rejected) = Engine::compile(&[(&bad, RuleSource::Backend)]);
    let rejected_ids: Vec<_> = rejected.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        rejected_ids,
        [
            "bad-regex",
            "cycle-a",
            "cycle-b",
            "dangling",
            "depends-on-rejected",
            "unknown-collection",
            "unknown-field"
        ]
    );
    assert!(rejected.iter().all(|r| !r.reason.is_empty()));
    assert_eq!(ids(&engine.evaluate(&example_report())), ["ok"]);
}

#[test]
fn suppress_rules_cannot_use_findings_and_ids_are_unique() {
    let rules = ruleset(json!([
        { "id": "s", "version": 1, "title": "t", "category": "c", "severity": "info", "confidence": "low",
          "evidence_class": "indicator", "explanation": "x", "effect": "suppress", "when": { "finding": "x" } }
    ]));
    let builtin = builtin().unwrap();
    let (_, rejected) = Engine::compile(&[
        (&builtin, RuleSource::Builtin),
        (&rules, RuleSource::Backend),
        (&builtin, RuleSource::Backend),
    ]);
    assert!(rejected.iter().any(|r| r.id == "s"));
    assert!(rejected.iter().any(|r| r.reason == "duplicate rule id"));
}

#[test]
fn evaluation_is_deterministic_and_evidence_is_capped() {
    let mut report = example_report();
    let process = report["inventory"]["processes"][0].clone();
    report["inventory"]["processes"] = Value::Array(vec![process; MAX_EVIDENCE + 10]);
    let rules = ruleset(json!([rule(
        "all-processes",
        json!({ "match": { "fact": "inventory.processes", "where": [] } })
    )]));
    let (engine, _) = Engine::compile(&[(&rules, RuleSource::Backend)]);
    let first = engine.evaluate(&report);
    assert_eq!(first[0].evidence.len(), MAX_EVIDENCE);
    assert_eq!(
        serde_json::to_string(&first).unwrap(),
        serde_json::to_string(&engine.evaluate(&report)).unwrap()
    );
}

#[test]
fn operators_are_type_checked_against_the_schema() {
    let bad = ruleset(json!([
        rule(
            "regex-on-int",
            json!({ "match": { "fact": "inventory.processes", "where": [ { "field": "pid", "is": { "regex": "1" } } ] } })
        ),
        rule(
            "range-on-string-u64",
            json!({ "match": { "fact": "inventory.usn", "where": [ { "field": "usn", "is": { "range": { "min": 1 } } } ] } })
        ),
        rule(
            "typo-in-enum",
            json!({ "match": { "fact": "inventory.processes", "where": [ { "field": "image.signature.status", "is": { "eq": "unsignd" } } ] } })
        ),
        rule(
            "int-for-string",
            json!({ "match": { "fact": "inventory.processes", "where": [ { "field": "name", "is": { "eq": 5 } } ] } })
        ),
        rule(
            "regex-on-object",
            json!({ "match": { "fact": "inventory.processes", "where": [ { "field": "image", "is": { "glob": "*" } } ] } })
        ),
        rule(
            "fine",
            json!({ "match": { "fact": "inventory.processes", "where": [ { "field": "image", "is": { "exists": true } } ] } })
        )
    ]));
    let (_, rejected) = Engine::compile(&[(&bad, RuleSource::Backend)]);
    let rejected_ids: Vec<_> = rejected.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        rejected_ids,
        [
            "int-for-string",
            "range-on-string-u64",
            "regex-on-int",
            "regex-on-object",
            "typo-in-enum"
        ]
    );
}

#[test]
fn array_fields_match_any_element() {
    let rules = ruleset(json!([
        rule(
            "created",
            json!({ "match": { "fact": "inventory.usn", "where": [ { "field": "reasons", "is": { "eq": "file_create" } } ] } })
        ),
        rule(
            "deleted",
            json!({ "match": { "fact": "inventory.usn", "where": [ { "field": "reasons", "is": { "eq": "file_delete" } } ] } })
        )
    ]));
    let (engine, rejected) = Engine::compile(&[(&rules, RuleSource::Backend)]);
    assert!(rejected.is_empty(), "{rejected:?}");
    assert_eq!(ids(&engine.evaluate(&example_report())), ["created"]);
}

#[test]
fn reserved_prefix_empty_suppress_and_predicate_cap() {
    let many: Vec<Value> = (0..=MAX_PREDICATES_PER_RULE)
        .map(|_| json!({ "field": "name", "is": { "exists": true } }))
        .collect();
    let rules = ruleset(json!([
        rule("builtin/fake", json!({ "match": { "fact": "inventory.processes", "where": [] } })),
        { "id": "hide-all", "version": 1, "title": "t", "category": "c", "severity": "info", "confidence": "low",
          "evidence_class": "indicator", "explanation": "x", "effect": "suppress",
          "when": { "match": { "fact": "inventory.cs2.files", "where": [] } } },
        rule("too-many", json!({ "match": { "fact": "inventory.processes", "where": many } }))
    ]));
    let (_, rejected) = Engine::compile(&[(&rules, RuleSource::Backend)]);
    let rejected_ids: Vec<_> = rejected.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(rejected_ids, ["builtin/fake", "hide-all", "too-many"]);
}

/// Every published example ruleset must compile cleanly next to the built-ins.
#[test]
fn published_example_rulesets_compile_without_rejections() {
    let builtin = builtin().unwrap();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/examples");
    let mut checked = 0;
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("ruleset.") {
            continue;
        }
        let value: Value =
            serde_json::from_str(&std::fs::read_to_string(entry.path()).unwrap()).unwrap();
        let (example, _) = Ruleset::parse(&value).unwrap();
        let (_, rejected) = Engine::compile(&[
            (&builtin, RuleSource::Builtin),
            (&example, RuleSource::Backend),
        ]);
        assert!(rejected.is_empty(), "{name}: {rejected:?}");
        checked += 1;
    }
    assert!(checked >= 2);
}

/// P6 acceptance: a pattern that is catastrophic for backtracking engines runs
/// in linear time here, and backtracking-only syntax is refused, not emulated.
#[test]
fn redos_patterns_stay_linear_and_backreferences_are_rejected() {
    let mut report = example_report();
    let hostile = format!("{}!", "a".repeat(200_000));
    report["inventory"]["processes"] = Value::Array(
        (0..20)
            .map(|pid| json!({ "pid": pid, "name": "x.exe", "command_line": hostile.clone() }))
            .collect(),
    );
    let rules = ruleset(json!([
        rule(
            "redos",
            json!({ "match": { "fact": "inventory.processes", "where": [
                { "field": "command_line", "is": { "regex": "^(a+)+$" } } ] } })
        ),
        rule(
            "backreference",
            json!({ "match": { "fact": "inventory.processes", "where": [
                { "field": "command_line", "is": { "regex": "(a)\\1" } } ] } })
        ),
        rule(
            "lookahead",
            json!({ "match": { "fact": "inventory.processes", "where": [
                { "field": "command_line", "is": { "regex": "a(?=b)" } } ] } })
        ),
    ]));
    let (engine, rejected) = Engine::compile(&[(&rules, RuleSource::Backend)]);
    let rejected: Vec<_> = rejected.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(rejected, ["backreference", "lookahead"]);

    let started = std::time::Instant::now();
    let findings = engine.evaluate(&report);
    let elapsed = started.elapsed();
    assert!(findings.is_empty(), "the string ends with `!`");
    // 4 MB of input; a backtracking engine would not finish this in years.
    assert!(elapsed < std::time::Duration::from_secs(5), "{elapsed:?}");
}

/// P5 meta-rules fire on their facts; crash-dump driver copies are hidden from
/// the missing-file rule (visibly, by the suppress finding).
#[test]
fn p5_meta_rules_fire_on_their_facts() {
    let mut report = example_report();
    let driver = |name: &str, path: &str, status: &str, missing: bool| {
        json!({ "name": name, "loaded": true, "service_name": null, "start_type": null,
                "file_missing": missing,
                "image": if missing { Value::Null } else { json!({ "path": path, "size": 1, "created": null,
                    "modified": null, "sha256": null, "sha256_skipped": null, "version_info": null,
                    "signature": { "status": status, "kind": "none", "signer": null, "issuer": null, "signed_at": null } }) } })
    };
    report["inventory"]["drivers"] = json!([
        driver("dump_stornvme.sys", "", "valid", true),
        driver("gone.sys", "", "valid", true),
        driver(
            "ok.sys",
            r"C:\Windows\System32\drivers\ok.sys",
            "valid",
            false
        ),
        driver(
            "evil.sys",
            r"C:\Users\p\AppData\Local\Temp\evil.sys",
            "unsigned",
            false
        ),
    ]);
    report["inventory"]["eventlog"] = json!([
        { "channel": "System", "event_id": 104, "provider": "Microsoft-Windows-Eventlog",
          "time": "2026-12-18T21:00:00Z", "summary": "Event log cleared: Application" },
        { "channel": "System", "event_id": 7045, "provider": "Service Control Manager",
          "time": "2026-12-18T21:00:00Z", "summary": "Service installed" },
    ]);
    report["inventory"]["defender"] = json!({ "realtime_protection": false, "exclusions_accessible": true,
        "path_exclusions": [r"D:\Games", r"C:\Users\p\Downloads"], "process_exclusions": [], "extension_exclusions": [] });
    report["environment"]["security"]["kernel_debug"] = json!(true);
    let check = |id: &str, limitations: Value| {
        json!({ "id": id, "stage": "history", "status": "completed", "duration_ms": 0, "coverage": null,
                "truncated": false, "limitations": limitations, "errors": [], "inventory_ref": null })
    };
    report["checks"] = json!([
        check(
            "history.prefetch",
            json!(["sysmain_disabled", "prefetch_empty"])
        ),
        check("history.usn", json!(["usn_journal_created_in_window"])),
        check("history.eventlog", json!(["prefetch_empty"])),
    ]);

    let builtin = builtin().unwrap();
    let (engine, rejected) = Engine::compile(&[(&builtin, RuleSource::Builtin)]);
    assert!(rejected.is_empty(), "{rejected:?}");
    let findings = engine.evaluate(&report);
    let evidence = |id: &str| -> Vec<String> {
        findings
            .iter()
            .find(|f| f.rule_id == id)
            .map(|f| f.evidence.iter().map(|e| e.fact_ref.clone()).collect())
            .unwrap_or_default()
    };
    assert_eq!(
        evidence("builtin/crash-dump-and-hibernation-drivers"),
        ["inventory.drivers[0]"]
    );
    assert_eq!(
        evidence("builtin/loaded-driver-file-missing"),
        ["inventory.drivers[1]"]
    );
    assert_eq!(
        evidence("builtin/unsigned-driver-loaded"),
        ["inventory.drivers[3]"]
    );
    assert_eq!(
        evidence("builtin/driver-from-user-folder"),
        ["inventory.drivers[3]"]
    );
    assert_eq!(
        evidence("builtin/event-log-cleared"),
        ["inventory.eventlog[0]"]
    );
    assert_eq!(
        evidence("builtin/kernel-debugging-enabled"),
        ["environment.security"]
    );
    assert_eq!(evidence("builtin/prefetch-disabled"), ["checks[0]"]);
    assert_eq!(
        evidence("builtin/prefetch-empty"),
        ["checks[0]"],
        "only the prefetch check"
    );
    assert_eq!(evidence("builtin/usn-journal-recreated"), ["checks[1]"]);
    assert_eq!(
        evidence("builtin/defender-exclusion-in-user-folder"),
        ["inventory.defender"]
    );
    assert_eq!(
        evidence("builtin/defender-realtime-off"),
        ["inventory.defender"]
    );
}

#[test]
fn every_builtin_rule_tells_the_admin_what_to_check() {
    let builtin = builtin().unwrap();
    for rule in &builtin.rules {
        assert!(
            rule.advice.as_deref().is_some_and(|a| !a.trim().is_empty()),
            "{} has no advice (D43)",
            rule.id
        );
    }
    // The advice travels with the finding, so any admin panel can show it.
    let (engine, _) = Engine::compile(&[(&builtin, RuleSource::Builtin)]);
    let findings = engine.evaluate(&example_report());
    let rule = builtin
        .rules
        .iter()
        .find(|r| r.id == findings[0].rule_id)
        .unwrap();
    assert_eq!(findings[0].advice, rule.advice);
}

#[test]
fn the_client_itself_is_not_an_unsigned_program_from_a_user_folder() {
    let builtin = builtin().unwrap();
    let (engine, _) = Engine::compile(&[(&builtin, RuleSource::Builtin)]);
    let mut report = example_report();
    let processes = report["inventory"]["processes"].as_array().unwrap();
    // The published example runs SPECTRA unsigned from Downloads (D44).
    let client = processes
        .iter()
        .position(|p| p["is_client"] == json!(true))
        .unwrap();
    let rule = "builtin/unsigned-process-from-user-folder";
    assert!(!ids(&engine.evaluate(&report)).contains(&rule));

    // The same program without the mark is reported.
    report["inventory"]["processes"][client]["is_client"] = json!(false);
    let findings = engine.evaluate(&report);
    let finding = findings.iter().find(|f| f.rule_id == rule).unwrap();
    assert_eq!(
        finding.evidence[0].fact_ref,
        format!("inventory.processes[{client}]")
    );
}

/// Issue #1: nothing is known about the file of a driver whose path lost letters in
/// the ANSI code page. It is not "missing", and it does not pass unnoticed either.
#[test]
fn a_loaded_driver_with_an_unreadable_path_is_reported() {
    let builtin = builtin().unwrap();
    let (engine, rejected) = Engine::compile(&[(&builtin, RuleSource::Builtin)]);
    assert!(rejected.is_empty(), "{rejected:?}");
    let rule = "builtin/loaded-driver-path-unreadable";
    let mut report = example_report();
    assert!(!ids(&engine.evaluate(&report)).contains(&rule));

    let image = report["inventory"]["processes"][0]["image"].clone();
    let mut fires = |path: &str| {
        let mut driver = json!({
            "name": "drv.sys", "loaded": true, "service_name": null, "start_type": null,
            "image": image, "file_missing": false
        });
        driver["image"]["path"] = json!(path);
        driver["image"]["signature"]["status"] = json!("not_checked");
        report["inventory"]["drivers"] = json!([driver]);
        let findings = engine.evaluate(&report);
        assert!(!ids(&findings).contains(&"builtin/loaded-driver-file-missing"));
        ids(&findings).contains(&rule)
    };
    for lost in [
        r"C:\Users\????\drv.sys",
        // A volume without a drive letter, a network path.
        r"\Device\HarddiskVolume1\?\drv.sys",
        r"\??\UNC\server\c$\?\drv.sys",
    ] {
        assert!(fires(lost), "{lost}");
    }
    for whole in [
        r"C:\x.sys",
        r"\??\UNC\server\x.sys",
        r"\Device\HarddiskVolume1\x.sys",
    ] {
        assert!(!fires(whole), "{whole}");
    }
}
