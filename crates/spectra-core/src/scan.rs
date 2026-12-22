//! Check runner (DESIGN §14): every check runs on a blocking thread with its own
//! timeout; a panic or timeout becomes a `failed` result, never a crashed scan.
//! The real checks are in [`crate::checks`]; [`scan`] runs them, the rules and
//! builds the report.

use std::path::PathBuf;
use std::time::Duration;

use spectra_collect::cs2::Cs2Location;
use spectra_protocol::common::{ClientInfo, RulesetRef, Stage};
use spectra_protocol::report::{
    ChallengeState, CheckError, CheckResult, CheckStatus, Coverage, DisplaySummary, Elevation,
    Environment, IdentityBinding, Inventory, OsInfo, Report, RulesSummary, SecurityState,
    SteamIdentity, Timing,
};
use spectra_protocol::rules::Ruleset;
use tokio::time::Instant;

use crate::error::CoreError;
use crate::report::{self, ReportParts};
use crate::{analysis, checks};

/// Whole scan, rules included (P5 acceptance: 10 minutes).
pub const SCAN_BUDGET: Duration = Duration::from_secs(600);
/// Rule evaluation is linear in facts × rules; this is far above what it needs.
pub const ANALYSIS_TIMEOUT: Duration = Duration::from_secs(60);

/// What a check reports about itself; its facts go into the `&mut Facts` it gets.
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

    /// The check could not run here; `limitation` says why.
    pub fn with_status(status: CheckStatus, limitation: &str) -> Self {
        Self {
            status,
            limitations: vec![limitation.into()],
            ..Self::completed(None)
        }
    }

    pub(crate) fn failed(code: &str, message: String) -> Self {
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

/// Where things are on this machine: found by early checks, used by later ones.
/// Never sent as such.
#[derive(Debug, Clone, Default)]
pub struct Places {
    /// The interactive player, whose profile is read (DESIGN §7.1).
    pub player_sid: Option<String>,
    pub steam_root: Option<PathBuf>,
    /// Steam account id (not SteamID64) of the logged-in account.
    pub active_account: Option<u32>,
    pub cs2: Option<Cs2Location>,
}

/// Facts the checks produce: they become `environment`, `identity_binding` and
/// `inventory` of the report.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub os: Option<OsInfo>,
    pub security: Option<SecurityState>,
    pub elevation: Option<Elevation>,
    pub displays: Option<u8>,
    pub steam: Option<SteamIdentity>,
    /// Limitations of the identity signals (`identity_binding.limitations`).
    pub identity_limitations: Vec<String>,
    pub inventory: Inventory,
    pub places: Places,
}

/// What a check gets besides its output.
#[derive(Debug, Clone)]
pub struct CheckInput {
    pub places: Places,
    /// Return by then: the runner gives up on the check soon after, and its
    /// facts are lost. Collectors with their own budget (probes) stop here.
    pub deadline: std::time::Instant,
}

pub type CheckFn = Box<dyn FnOnce(&CheckInput, &mut Facts) -> CheckOutcome + Send + 'static>;

pub struct Check {
    pub id: String,
    pub stage: Stage,
    pub timeout: Duration,
    pub run: CheckFn,
}

/// Where the scan is, for the UI and the backend's progress view (DESIGN §9.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress<'a> {
    pub stage: Stage,
    /// Id of the check about to run (`history.usn`), or of the last one at the end.
    pub check: &'a str,
    pub done: usize,
    pub total: usize,
}

/// Room between a check's own deadline and the runner's timeout.
fn margin(limit: Duration) -> Duration {
    (limit / 10).min(Duration::from_secs(5))
}

/// Runs checks in order within `budget`. `progress` is called before each check
/// and once at the end. Results are in execution order.
///
/// ponytail: sequential, one blocking thread at a time. A timed-out check's thread
/// keeps running until it returns (Rust cannot kill threads), so collectors must
/// bound their own work; parallelism can come later if scans are too slow.
pub async fn run_checks(
    checks: Vec<Check>,
    budget: Duration,
    mut progress: impl FnMut(Progress<'_>),
) -> (Vec<CheckResult>, Facts) {
    let deadline = Instant::now() + budget;
    let total = checks.len();
    let mut results = Vec::with_capacity(total);
    let mut facts = Facts::default();

    for (done, check) in checks.into_iter().enumerate() {
        progress(Progress {
            stage: check.stage,
            check: &check.id,
            done,
            total,
        });
        let started = Instant::now();
        let remaining = deadline.saturating_duration_since(started);
        let limit = check.timeout.min(remaining);
        let outcome = if remaining.is_zero() {
            CheckOutcome::with_status(CheckStatus::Skipped, "scan_time_budget_exhausted")
        } else {
            let run = check.run;
            let input = CheckInput {
                places: facts.places.clone(),
                deadline: std::time::Instant::now() + limit - margin(limit),
            };
            let task = tokio::task::spawn_blocking(move || {
                let mut part = Facts::default();
                let outcome = run(&input, &mut part);
                (outcome, part)
            });
            match tokio::time::timeout(limit, task).await {
                Ok(Ok((outcome, part))) => {
                    merge(&mut facts, part);
                    outcome
                }
                Ok(Err(join)) if join.is_panic() => {
                    CheckOutcome::failed("panic", "check panicked".into())
                }
                Ok(Err(join)) => CheckOutcome::failed("cancelled", join.to_string()),
                Err(_) => CheckOutcome::failed("timeout", format!("no result within {limit:?}")),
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
        progress(Progress {
            stage: last.stage,
            check: &last.id,
            done: total,
            total,
        });
    }
    (results, facts)
}

/// Adds a check's facts. Exhaustive destructuring: a new field is a compile
/// error here until it is merged.
fn merge(into: &mut Facts, part: Facts) {
    let Facts {
        os,
        security,
        elevation,
        displays,
        steam,
        identity_limitations,
        inventory,
        places,
    } = part;
    into.os = os.or(into.os.take());
    into.security = security.or(into.security.take());
    into.elevation = elevation.or(into.elevation.take());
    into.displays = displays.or(into.displays.take());
    into.steam = steam.or(into.steam.take());
    into.identity_limitations.extend(identity_limitations);
    merge_inventory(&mut into.inventory, inventory);

    let Places {
        player_sid,
        steam_root,
        active_account,
        cs2,
    } = places;
    let p = &mut into.places;
    p.player_sid = player_sid.or(p.player_sid.take());
    p.steam_root = steam_root.or(p.steam_root.take());
    p.active_account = active_account.or(p.active_account.take());
    p.cs2 = cs2.or(p.cs2.take());
}

fn merge_inventory(into: &mut Inventory, part: Inventory) {
    let Inventory {
        processes,
        drivers,
        prefetch,
        bam,
        amcache,
        pca,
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
    into.pca.extend(pca);
    into.usn_journals.extend(usn_journals);
    into.usn.extend(usn);
    into.eventlog.extend(eventlog);
    into.devices.extend(devices);
    into.probes.extend(probes);
    match (&mut into.cs2, cs2) {
        (Some(existing), Some(part)) => spectra_collect::cs2::merge(existing, part),
        (slot @ None, part) => *slot = part,
        (Some(_), None) => {}
    }
    if defender.is_some() {
        into.defender = defender;
    }
}

/// Everything the scan needs from the session.
#[derive(Debug, Clone)]
pub struct ScanRequest {
    pub session_id: String,
    pub client: ClientInfo,
    /// N days of history (D14).
    pub window_days: u16,
    /// The backend's clock, Unix seconds: the window counts back from it.
    pub now_unix: i64,
    pub clock_skew_ms: i64,
    pub challenge_issued: bool,
    /// When the window first showed the challenge code (RFC 3339), if it did
    /// before the scan (report `identity_binding.challenge`).
    pub challenge_displayed_at: Option<String>,
    /// The backend's rules and probes with the reference the player consented to.
    pub backend_ruleset: Option<(Ruleset, RulesetRef)>,
    pub budget: Duration,
}

/// The whole scan (DESIGN §8.2 step 5): checks → report → rules → findings.
/// `progress` as in [`run_checks`], with rule analysis as
/// the last step. Facts never leave this function except as the report.
pub async fn scan(
    request: ScanRequest,
    mut progress: impl FnMut(Progress<'_>),
) -> Result<Report, CoreError> {
    let started_at = crate::rfc3339_now();
    let started = Instant::now();
    let ScanRequest {
        session_id,
        client,
        window_days,
        now_unix,
        clock_skew_ms,
        challenge_issued,
        challenge_displayed_at,
        backend_ruleset,
        budget,
    } = request;
    let (ruleset, ruleset_ref) = backend_ruleset.unzip();
    let settings = checks::Settings {
        window_since: now_unix - i64::from(window_days) * 86_400,
        window_days,
        probes: ruleset
            .as_ref()
            .map(|r| r.probes.clone())
            .unwrap_or_default(),
    };
    let plan = checks::plan(&settings);
    let total = plan.len() + 1;
    let (check_results, facts) =
        run_checks(plan, budget, |p| progress(Progress { total, ..p })).await;

    let identity_limitations = if facts.identity_limitations.is_empty() {
        vec!["not_collected".into()]
    } else {
        facts.identity_limitations.clone()
    };
    let mut report = report::build(ReportParts {
        session_id,
        client,
        rules: RulesSummary {
            builtin_version: spectra_rules::BUILTIN_VERSION.into(),
            backend_ruleset: ruleset_ref,
            rejected: Vec::new(),
        },
        timing: Timing {
            started_at,
            finished_at: String::new(),
            duration_ms: 0,
            clock_skew_ms,
        },
        environment: environment(&facts),
        identity_binding: IdentityBinding {
            steam: facts.steam,
            challenge: ChallengeState {
                // A code shown without one in the claim came with `challenge_issued`.
                issued: challenge_issued || challenge_displayed_at.is_some(),
                displayed_at: challenge_displayed_at,
            },
            limitations: identity_limitations,
        },
        checks: check_results,
        findings: Vec::new(),
        inventory: facts.inventory,
    })?;

    let at_analysis = |done| Progress {
        stage: Stage::Analysis,
        check: analysis::CHECK_ID,
        done,
        total,
    };
    progress(at_analysis(total - 1));
    let remaining = budget.saturating_sub(started.elapsed());
    let analysis = analysis::analyze(&report, ruleset, ANALYSIS_TIMEOUT.min(remaining)).await;
    report.findings = analysis.findings;
    report.rules.rejected = analysis.rejected;
    // Appended last: rules may refer to `checks[i]`, which must not move.
    report.checks.push(analysis.check);
    progress(at_analysis(total));

    report.timing.finished_at = crate::rfc3339_now();
    report.timing.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(report)
}

fn environment(facts: &Facts) -> Environment {
    let unknown = report::unknown_environment();
    Environment {
        os: facts.os.clone().unwrap_or(unknown.os),
        security: facts.security.clone().unwrap_or(unknown.security),
        elevation: facts.elevation.clone().unwrap_or(unknown.elevation),
        displays: DisplaySummary {
            count: facts.displays.unwrap_or(0),
            streamed_index: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_protocol::report::BamEntry;

    fn check(
        id: &str,
        timeout: Duration,
        run: impl FnOnce(&mut Facts) -> CheckOutcome + Send + 'static,
    ) -> Check {
        Check {
            id: id.into(),
            stage: Stage::History,
            timeout,
            run: Box::new(move |_, facts| run(facts)),
        }
    }

    #[tokio::test]
    async fn isolates_panics_and_timeouts_and_keeps_going() {
        let checks = vec![
            check("ok", Duration::from_secs(5), |facts| {
                facts.inventory.bam.push(BamEntry {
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
        let (results, facts) = run_checks(checks, Duration::from_secs(30), |p| {
            seen.push((p.done, p.total))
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
        assert_eq!(facts.inventory.bam.len(), 1);
        assert_eq!(seen.last(), Some(&(4, 4)));
    }

    #[tokio::test]
    async fn later_checks_see_places_found_by_earlier_ones() {
        let checks = vec![
            Check {
                id: "find".into(),
                stage: Stage::Preparation,
                timeout: Duration::from_secs(5),
                run: Box::new(|_, facts| {
                    facts.places.player_sid = Some("S-1-5-21-1".into());
                    CheckOutcome::completed(None)
                }),
            },
            Check {
                id: "use".into(),
                stage: Stage::Game,
                timeout: Duration::from_secs(5),
                run: Box::new(|input, facts| {
                    let left = input.deadline - std::time::Instant::now();
                    assert!(left > Duration::from_secs(3) && left < Duration::from_secs(5));
                    facts
                        .identity_limitations
                        .extend(input.places.player_sid.clone());
                    CheckOutcome::completed(None)
                }),
            },
        ];
        let (results, facts) = run_checks(checks, Duration::from_secs(30), |_| {}).await;
        assert_eq!(results[1].status, CheckStatus::Completed, "{results:?}");
        assert_eq!(facts.identity_limitations, ["S-1-5-21-1"]);
        assert_eq!(facts.places.player_sid.as_deref(), Some("S-1-5-21-1"));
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
        let (results, _) = run_checks(checks, Duration::from_millis(100), |_| {}).await;
        assert_eq!(results[0].status, CheckStatus::Failed); // cut by the budget
        assert_eq!(results[1].status, CheckStatus::Skipped);
        assert_eq!(results[1].limitations, ["scan_time_budget_exhausted"]);
    }
}
