//! Rule evaluation over the finished facts (DESIGN §10): the built-in rules and
//! the backend's, under a timeout, reported as the `rules` check.
//!
//! The facts are the report itself, so evidence refs (`inventory.processes[3]`)
//! point into the uploaded report: the report must be in its final order.
//! A failed or partial analysis is visible in `checks`: an empty `findings`
//! never means "clean" on its own (DESIGN §11.3).

use std::time::Duration;

use spectra_protocol::common::Stage;
use spectra_protocol::report::{
    CheckError, CheckResult, CheckStatus, Finding, RejectedRule, Report, RuleSource,
};
use spectra_protocol::rules::Ruleset;
use spectra_rules::Engine;
use tokio::time::Instant;

pub const CHECK_ID: &str = "rules";

pub struct Analysis {
    pub findings: Vec<Finding>,
    pub rejected: Vec<RejectedRule>,
    /// The `rules` check for `report.checks`.
    pub check: CheckResult,
}

/// Evaluates the built-in rules and `backend` over `report` within `timeout`.
pub async fn analyze(report: &Report, backend: Option<Ruleset>, timeout: Duration) -> Analysis {
    let started = Instant::now();
    let result = match (serde_json::to_value(report), spectra_rules::builtin()) {
        (Err(e), _) => Err(("facts", e.to_string())),
        (_, Err(e)) => Err(("builtin_rules", e)),
        (Ok(facts), Ok(builtin)) => {
            let task = tokio::task::spawn_blocking(move || {
                let mut sets = vec![(&builtin, RuleSource::Builtin)];
                if let Some(backend) = &backend {
                    sets.push((backend, RuleSource::Backend));
                }
                let (engine, rejected) = Engine::compile(&sets);
                (engine.evaluate(&facts), rejected)
            });
            match tokio::time::timeout(timeout, task).await {
                Ok(Ok(evaluated)) => Ok(evaluated),
                Ok(Err(join)) if join.is_panic() => Err(("panic", "rule engine panicked".into())),
                Ok(Err(join)) => Err(("cancelled", join.to_string())),
                Err(_) => Err(("timeout", format!("no result within {timeout:?}"))),
            }
        }
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let check = |status, limitations: Vec<String>, errors| CheckResult {
        id: CHECK_ID.into(),
        stage: Stage::Analysis,
        status,
        duration_ms,
        coverage: None,
        truncated: false,
        limitations,
        errors,
        inventory_ref: None,
    };
    match result {
        Ok((findings, rejected)) => {
            let (status, limitations) = if rejected.is_empty() {
                (CheckStatus::Completed, Vec::new())
            } else {
                // Rejected rules did not run: the analysis is incomplete.
                (CheckStatus::Partial, vec!["rules_rejected".to_owned()])
            };
            Analysis {
                findings,
                rejected,
                check: check(status, limitations, Vec::new()),
            }
        }
        Err((code, message)) => Analysis {
            findings: Vec::new(),
            rejected: Vec::new(),
            check: check(
                CheckStatus::Failed,
                Vec::new(),
                vec![CheckError {
                    code: code.into(),
                    message,
                }],
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn example() -> Report {
        serde_json::from_str(include_str!("../../../spec/examples/report.typical.json")).unwrap()
    }

    #[tokio::test]
    async fn rejected_backend_rules_make_the_analysis_partial() {
        let (backend, _) = Ruleset::parse(&json!({
            "id": "b", "version": "1",
            "rules": [{ "id": "b/typo", "version": 1, "title": "t", "category": "c",
                "severity": "high", "confidence": "low", "evidence_class": "indicator",
                "explanation": "x",
                "when": { "match": { "fact": "inventory.driverz", "where": [] } } }]
        }))
        .unwrap();
        let analysis = analyze(&example(), Some(backend), Duration::from_secs(30)).await;
        assert_eq!(analysis.check.id, CHECK_ID);
        assert_eq!(analysis.check.stage, Stage::Analysis);
        assert_eq!(analysis.check.status, CheckStatus::Partial);
        assert_eq!(analysis.check.limitations, ["rules_rejected"]);
        assert_eq!(analysis.rejected[0].id, "b/typo");
        // The rules that compiled still ran.
        assert!(
            analysis
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin/unsigned-module-in-cs2-dir")
        );

        let builtin_only = analyze(&example(), None, Duration::from_secs(30)).await;
        assert_eq!(builtin_only.check.status, CheckStatus::Completed);
        assert!(builtin_only.rejected.is_empty());
    }
}
