//! Report assembly, signing and upload encoding (DESIGN §11).

use std::io::Write;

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
/// ordering of checks and findings (DESIGN §11.3).
pub fn build(parts: ReportParts) -> Result<Report, CoreError> {
    let ReportParts {
        session_id,
        client,
        rules,
        timing,
        environment,
        identity_binding,
        mut checks,
        mut findings,
        inventory,
    } = parts;
    checks.sort_by(|a, b| a.id.cmp(&b.id));
    findings.sort_by(|a, b| (&a.rule_id, &a.id).cmp(&(&b.rule_id, &b.id)));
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

/// Placeholder until the Windows collectors exist (P4): every field says "unknown".
pub fn unknown_environment() -> Environment {
    Environment {
        os: OsInfo {
            product: "unknown".into(),
            display_version: None,
            build: 0,
            ubr: None,
            arch: std::env::consts::ARCH.into(),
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

    #[test]
    fn uuid_v4_shape() {
        let id = new_uuid().unwrap();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
        assert_ne!(id, new_uuid().unwrap());
    }
}
