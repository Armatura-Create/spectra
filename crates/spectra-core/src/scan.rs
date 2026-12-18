//! Check runner (DESIGN §14): every check runs on a blocking thread with its own
//! timeout; a panic or timeout becomes a `failed` result, never a crashed scan.
//! Collectors themselves arrive in P4/P5.

use std::time::Duration;

use spectra_protocol::common::Stage;
use spectra_protocol::report::{CheckError, CheckResult, CheckStatus, Coverage, Inventory};
use tokio::time::Instant;

/// What a check reports about itself; its facts go into the `&mut Inventory` it gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutcome {
    pub status: CheckStatus,
    pub coverage: Option<Coverage>,
    pub truncated: bool,
    pub limitations: Vec<String>,
    pub errors: Vec<CheckError>,
    pub inventory_ref: Option<String>,
}

impl CheckOutcome {
    pub fn completed(inventory_ref: Option<&str>) -> Self {
        Self {
            status: CheckStatus::Completed,
            coverage: None,
            truncated: false,
            limitations: Vec::new(),
            errors: Vec::new(),
            inventory_ref: inventory_ref.map(str::to_owned),
        }
    }

    fn failed(code: &str, message: String) -> Self {
        Self {
            status: CheckStatus::Failed,
            errors: vec![CheckError {
                code: code.into(),
                message,
            }],
            ..Self::completed(None)
        }
    }
}

pub type CheckFn = Box<dyn FnOnce(&mut Inventory) -> CheckOutcome + Send + 'static>;

pub struct Check {
    pub id: String,
    pub stage: Stage,
    pub timeout: Duration,
    pub run: CheckFn,
}

/// Runs checks in order within `budget`. `progress(stage, done, total)` is called
/// before each check and once at the end.
///
/// ponytail: sequential, one blocking thread at a time. A timed-out check's thread
/// keeps running until it returns (Rust cannot kill threads), so collectors must
/// bound their own work; parallelism can come later if scans are too slow.
pub async fn run_checks(
    checks: Vec<Check>,
    budget: Duration,
    mut progress: impl FnMut(Stage, usize, usize),
) -> (Vec<CheckResult>, Inventory) {
    let deadline = Instant::now() + budget;
    let total = checks.len();
    let mut results = Vec::with_capacity(total);
    let mut inventory = Inventory::default();

    for (done, check) in checks.into_iter().enumerate() {
        progress(check.stage, done, total);
        let started = Instant::now();
        let remaining = deadline.saturating_duration_since(started);
        let outcome = if remaining.is_zero() {
            CheckOutcome {
                status: CheckStatus::Skipped,
                limitations: vec!["scan_time_budget_exhausted".into()],
                ..CheckOutcome::completed(None)
            }
        } else {
            let run = check.run;
            let task = tokio::task::spawn_blocking(move || {
                let mut part = Inventory::default();
                let outcome = run(&mut part);
                (outcome, part)
            });
            match tokio::time::timeout(check.timeout.min(remaining), task).await {
                Ok(Ok((outcome, part))) => {
                    merge(&mut inventory, part);
                    outcome
                }
                Ok(Err(join)) if join.is_panic() => {
                    CheckOutcome::failed("panic", "check panicked".into())
                }
                Ok(Err(join)) => CheckOutcome::failed("cancelled", join.to_string()),
                Err(_) => CheckOutcome::failed(
                    "timeout",
                    format!("no result within {:?}", check.timeout.min(remaining)),
                ),
            }
        };
        results.push(CheckResult {
            id: check.id,
            stage: check.stage,
            status: outcome.status,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            coverage: outcome.coverage,
            truncated: outcome.truncated,
            limitations: outcome.limitations,
            errors: outcome.errors,
            inventory_ref: outcome.inventory_ref,
        });
    }
    if let Some(last) = results.last() {
        progress(last.stage, total, total);
    }
    (results, inventory)
}

/// Appends a check's facts. Exhaustive destructuring: a new inventory field is a
/// compile error here until it is merged.
fn merge(into: &mut Inventory, part: Inventory) {
    let Inventory {
        processes,
        drivers,
        prefetch,
        bam,
        amcache,
        usn_journals,
        usn,
        eventlog,
        cs2,
        devices,
        defender,
        probes,
    } = part;
    into.processes.extend(processes);
    into.drivers.extend(drivers);
    into.prefetch.extend(prefetch);
    into.bam.extend(bam);
    into.amcache.extend(amcache);
    into.usn_journals.extend(usn_journals);
    into.usn.extend(usn);
    into.eventlog.extend(eventlog);
    into.devices.extend(devices);
    into.probes.extend(probes);
    if cs2.is_some() {
        into.cs2 = cs2;
    }
    if defender.is_some() {
        into.defender = defender;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_protocol::report::BamEntry;

    fn check(
        id: &str,
        timeout: Duration,
        run: impl FnOnce(&mut Inventory) -> CheckOutcome + Send + 'static,
    ) -> Check {
        Check {
            id: id.into(),
            stage: Stage::History,
            timeout,
            run: Box::new(run),
        }
    }

    #[tokio::test]
    async fn isolates_panics_and_timeouts_and_keeps_going() {
        let checks = vec![
            check("ok", Duration::from_secs(5), |inv| {
                inv.bam.push(BamEntry {
                    path: "C:\\x.exe".into(),
                    last_executed: "t".into(),
                });
                CheckOutcome::completed(Some("inventory.bam"))
            }),
            check("boom", Duration::from_secs(5), |_| panic!("collector bug")),
            check("slow", Duration::from_millis(50), |_| {
                std::thread::sleep(Duration::from_millis(500));
                CheckOutcome::completed(None)
            }),
            check("after", Duration::from_secs(5), |_| {
                CheckOutcome::completed(None)
            }),
        ];
        let mut seen = Vec::new();
        let (results, inventory) = run_checks(checks, Duration::from_secs(30), |_, done, total| {
            seen.push((done, total))
        })
        .await;

        let status: Vec<_> = results.iter().map(|r| (r.id.as_str(), r.status)).collect();
        assert_eq!(
            status,
            [
                ("ok", CheckStatus::Completed),
                ("boom", CheckStatus::Failed),
                ("slow", CheckStatus::Failed),
                ("after", CheckStatus::Completed)
            ]
        );
        assert_eq!(results[1].errors[0].code, "panic");
        assert_eq!(results[2].errors[0].code, "timeout");
        assert_eq!(inventory.bam.len(), 1);
        assert_eq!(seen.last(), Some(&(4, 4)));
    }

    #[tokio::test]
    async fn exhausted_budget_skips_the_rest() {
        let checks = vec![
            check("slow", Duration::from_secs(5), |_| {
                std::thread::sleep(Duration::from_millis(200));
                CheckOutcome::completed(None)
            }),
            check("never", Duration::from_secs(5), |_| {
                CheckOutcome::completed(None)
            }),
        ];
        let (results, _) = run_checks(checks, Duration::from_millis(100), |_, _, _| {}).await;
        assert_eq!(results[0].status, CheckStatus::Failed); // cut by the budget
        assert_eq!(results[1].status, CheckStatus::Skipped);
        assert_eq!(results[1].limitations, ["scan_time_budget_exhausted"]);
    }
}
