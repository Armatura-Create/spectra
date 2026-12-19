//! Report assembly, signing and upload encoding (DESIGN §11), and "what was
//! sent" for the player (D10, FR-12).

use std::cmp::Ordering;
use std::io::Write;

use serde_json::Value;
use spectra_protocol::common::ClientInfo;
use spectra_protocol::report::{
    CheckResult, DisplaySummary, Elevation, ElevationMode, Environment, Finding, IdentityBinding,
    Inventory, OsInfo, REPORT_SCHEMA, Report, RulesSummary, STANDARD_LIMITATIONS, SecurityState,
    Timing,
};
use spectra_protocol::signing::SessionKey;

use crate::error::CoreError;

/// Everything a report is made of; [`build`] adds the fixed parts and ordering.
pub struct ReportParts {
    pub session_id: String,
    pub client: ClientInfo,
    pub rules: RulesSummary,
    pub timing: Timing,
    pub environment: Environment,
    pub identity_binding: IdentityBinding,
    pub checks: Vec<CheckResult>,
    pub findings: Vec<Finding>,
    pub inventory: Inventory,
}

/// Builds a report with a fresh id, the standard limitations and deterministic
/// ordering (DESIGN §11.3): checks stay in execution order (fixed by the client
/// version), findings are sorted by rule, facts by [`normalize`].
pub fn build(parts: ReportParts) -> Result<Report, CoreError> {
    let ReportParts {
        session_id,
        client,
        rules,
        timing,
        environment,
        mut identity_binding,
        checks,
        mut findings,
        mut inventory,
    } = parts;
    findings.sort_by(|a, b| (&a.rule_id, &a.id).cmp(&(&b.rule_id, &b.id)));
    normalize(&mut inventory, &mut identity_binding);
    Ok(Report {
        schema: REPORT_SCHEMA.into(),
        report_id: new_uuid().map_err(CoreError::Random)?,
        session_id,
        client,
        rules,
        timing,
        environment,
        identity_binding,
        checks,
        findings,
        inventory,
        limitations: STANDARD_LIMITATIONS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    })
}

/// Sorts every fact collection by a stable key, so the same facts give the same
/// bytes whatever order the OS listed them in (DESIGN §11.3). Rule evidence
/// refers to these positions: run it before the rules, never after.
pub fn normalize(inventory: &mut Inventory, identity: &mut IdentityBinding) {
    fn by<T>(items: &mut [T], cmp: impl Fn(&T, &T) -> Ordering) {
        items.sort_by(cmp);
    }
    /// 64-bit counters are decimal strings: shorter is smaller.
    fn numeric(a: &str, b: &str) -> Ordering {
        a.len().cmp(&b.len()).then_with(|| a.cmp(b))
    }
    if let Some(steam) = &mut identity.steam {
        by(&mut steam.known_accounts, |a, b| {
            a.steamid64.cmp(&b.steamid64)
        });
    }
    let i = inventory;
    by(&mut i.processes, |a, b| {
        (a.pid, &a.name).cmp(&(b.pid, &b.name))
    });
    by(&mut i.drivers, |a, b| {
        (&a.name, &a.service_name).cmp(&(&b.name, &b.service_name))
    });
    by(&mut i.prefetch, |a, b| {
        (&a.executable, &a.path_hash).cmp(&(&b.executable, &b.path_hash))
    });
    by(&mut i.bam, |a, b| {
        (&a.path, &a.last_executed).cmp(&(&b.path, &b.last_executed))
    });
    by(&mut i.amcache, |a, b| {
        (&a.path, &a.recorded_at).cmp(&(&b.path, &b.recorded_at))
    });
    by(&mut i.pca, |a, b| {
        (&a.path, &a.last_run).cmp(&(&b.path, &b.last_run))
    });
    by(&mut i.usn_journals, |a, b| a.volume.cmp(&b.volume));
    by(&mut i.usn, |a, b| {
        a.volume
            .cmp(&b.volume)
            .then_with(|| numeric(&a.usn, &b.usn))
    });
    by(&mut i.eventlog, |a, b| {
        (&a.time, &a.channel, a.event_id, &a.provider, &a.summary).cmp(&(
            &b.time,
            &b.channel,
            b.event_id,
            &b.provider,
            &b.summary,
        ))
    });
    by(&mut i.devices, |a, b| {
        (&a.class, &a.instance_id).cmp(&(&b.class, &b.instance_id))
    });
    by(&mut i.probes, |a, b| a.probe_id.cmp(&b.probe_id));
    if let Some(cs2) = &mut i.cs2 {
        by(&mut cs2.files, |a, b| a.path.cmp(&b.path));
        by(&mut cs2.configs, |a, b| a.path.cmp(&b.path));
        by(&mut cs2.demos, |a, b| a.name.cmp(&b.name));
        if let Some(record) = &mut cs2.trusted_launch {
            by(&mut record.modules, |a, b| a.path.cmp(&b.path));
        }
    }
    if let Some(defender) = &mut i.defender {
        defender.path_exclusions.sort();
        defender.process_exclusions.sort();
        defender.extension_exclusions.sort();
    }
}

/// "What was sent" (D10, FR-12): the uploaded report, all of it, without the
/// assessments — `severity` and `confidence` of findings. Made from the same
/// `Report` value that is signed and uploaded, so nothing sent is hidden.
pub fn sent_view(report: &Report) -> Result<Value, CoreError> {
    let mut value = serde_json::to_value(report).map_err(|e| CoreError::Decode(e.to_string()))?;
    if let Some(findings) = value.get_mut("findings").and_then(Value::as_array_mut) {
        for finding in findings.iter_mut().filter_map(Value::as_object_mut) {
            finding.remove("severity");
            finding.remove("confidence");
        }
    }
    Ok(value)
}

/// For checks that did not run: every field says "unknown".
pub fn unknown_environment() -> Environment {
    Environment {
        os: OsInfo {
            product: "unknown".into(),
            display_version: None,
            build: 0,
            ubr: None,
            arch: std::env::consts::ARCH.into(),
            boot_time: None,
        },
        security: SecurityState {
            secure_boot: None,
            hvci: None,
            test_signing: None,
            kernel_debug: None,
            vulnerable_driver_blocklist: None,
        },
        elevation: Elevation {
            mode: ElevationMode::Unknown,
            process_sid: String::new(),
            interactive_sid: None,
        },
        displays: DisplaySummary {
            count: 0,
            streamed_index: None,
        },
    }
}

/// Signed envelope → JSON → gzip: the exact bytes of the upload body (and of its signature hash).
pub fn encode_upload(key: &SessionKey, report: &Report) -> Result<Vec<u8>, CoreError> {
    let value = serde_json::to_value(report).map_err(|e| CoreError::Decode(e.to_string()))?;
    let envelope = key.sign_report(value)?;
    let json = serde_json::to_vec(&envelope).map_err(|e| CoreError::Decode(e.to_string()))?;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(&json)
        .map_err(|e| CoreError::Decode(e.to_string()))?;
    encoder
        .finish()
        .map_err(|e| CoreError::Decode(e.to_string()))
}

/// UUID v4 (random), lower-case hyphenated.
pub fn new_uuid() -> Result<String, getrandom::Error> {
    let mut b = crate::random_bytes::<16>()?;
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_protocol::jcs;

    fn example() -> Report {
        let text = include_str!("../../../spec/examples/report.typical.json");
        serde_json::from_str(text).unwrap()
    }

    fn parts(report: Report) -> ReportParts {
        ReportParts {
            session_id: report.session_id,
            client: report.client,
            rules: report.rules,
            timing: report.timing,
            environment: report.environment,
            identity_binding: report.identity_binding,
            checks: report.checks,
            findings: report.findings,
            inventory: report.inventory,
        }
    }

    /// Same facts in any order → byte-identical JCS (P6 acceptance).
    #[test]
    fn same_facts_in_any_order_give_the_same_bytes() {
        let canonical = |mut report: Report| {
            report.report_id = "fixed".into();
            jcs::canonicalize(&serde_json::to_value(&report).unwrap()).unwrap()
        };
        let reference = canonical(build(parts(example())).unwrap());
        // Deterministic permutations of every collection: reversed and rotated.
        for rotate in 0..4 {
            let mut shuffled = example();
            let inv = &mut shuffled.inventory;
            fn permute<T>(items: &mut [T], rotate: usize) {
                items.reverse();
                if !items.is_empty() {
                    let n = rotate % items.len();
                    items.rotate_left(n);
                }
            }
            permute(&mut inv.processes, rotate);
            permute(&mut inv.drivers, rotate);
            permute(&mut inv.prefetch, rotate);
            permute(&mut inv.bam, rotate);
            permute(&mut inv.usn, rotate);
            permute(&mut inv.eventlog, rotate);
            permute(&mut inv.devices, rotate);
            permute(&mut inv.probes, rotate);
            if let Some(cs2) = &mut inv.cs2 {
                permute(&mut cs2.files, rotate);
                permute(&mut cs2.configs, rotate);
            }
            permute(&mut shuffled.findings, rotate);
            assert_eq!(
                canonical(build(parts(shuffled)).unwrap()),
                reference,
                "rotation {rotate}"
            );
        }
    }

    #[test]
    fn checks_keep_their_execution_order() {
        let mut report = example();
        report.checks.reverse();
        let expected: Vec<_> = report.checks.iter().map(|c| c.id.clone()).collect();
        let built = build(parts(report)).unwrap();
        let ids: Vec<_> = built.checks.iter().map(|c| c.id.clone()).collect();
        assert_eq!(ids, expected);
    }

    #[test]
    fn sent_view_is_the_report_without_assessments() {
        let report = example();
        assert!(!report.findings.is_empty());
        let view = sent_view(&report).unwrap();
        for finding in view["findings"].as_array().unwrap() {
            assert!(finding.get("severity").is_none() && finding.get("confidence").is_none());
            assert!(finding.get("title").is_some() && finding.get("evidence").is_some());
        }
        // Everything else is exactly what is uploaded.
        let mut full = serde_json::to_value(&report).unwrap();
        for finding in full["findings"].as_array_mut().unwrap() {
            let f = finding.as_object_mut().unwrap();
            f.remove("severity");
            f.remove("confidence");
        }
        assert_eq!(view, full);
        assert!(spectra_protocol::schema::undeclared_fields("report", &full).is_empty());
    }

    #[test]
    fn uuid_v4_shape() {
        let id = new_uuid().unwrap();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
        assert_ne!(id, new_uuid().unwrap());
    }
}
