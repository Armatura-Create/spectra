//! The real checks (DESIGN §9, §9.13): `spectra-collect` plugged into the runner,
//! in a fixed order. Early checks find the player, Steam and CS2 (`Places`);
//! later ones use them. Off Windows every system check is `unavailable`.
//!
//! `cs2.exe` itself (DESIGN §9.5 `cs2.process`) is the `cs2.exe` entry of
//! `process.inventory`, with its command line (D28).

use std::time::Duration;

use spectra_collect::Collected;
use spectra_collect::cs2;
use spectra_collect::probes::{self, ProbeContext};
use spectra_protocol::common::Stage;
use spectra_protocol::report::CheckStatus;
use spectra_protocol::rules::{PROBE_TIME_BUDGET_SECS, Probe};

use crate::scan::{Check, CheckInput, CheckOutcome, Facts};

/// What the checks need from the session.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// Start of the history window, Unix seconds (D14).
    pub window_since: i64,
    pub window_days: u16,
    /// The backend's probes (validated with the ruleset at claim).
    pub probes: Vec<Probe>,
}

/// The history window (D14).
#[derive(Debug, Clone, Copy)]
struct Window {
    since: i64,
    /// Read only by the Windows collectors (event logs, USN).
    #[cfg_attr(not(windows), allow(dead_code))]
    days: u16,
}

type SystemCheck = fn(&CheckInput, &mut Facts, Window) -> CheckOutcome;

/// The checks of a scan, in execution order (also their order in the report).
pub fn plan(settings: &Settings) -> Vec<Check> {
    let window = Window {
        since: settings.window_since,
        days: settings.window_days,
    };
    let system = |id: &str, stage, timeout, run: SystemCheck| {
        check(id, stage, timeout, move |input, facts| {
            run(input, facts, window)
        })
    };
    let probes = settings.probes.clone();
    vec![
        system("system.os", Stage::Preparation, 30, system_os),
        system("system.identity", Stage::Preparation, 30, system_identity),
        system("displays", Stage::Preparation, 10, displays),
        system("process.inventory", Stage::Processes, 120, processes),
        check("cs2.install", Stage::Game, 120, cs2_install),
        check("cs2.artifacts", Stage::Game, 60, move |input, facts| {
            cs2_artifacts(input, facts, window.since)
        }),
        system("drivers", Stage::Kernel, 240, drivers),
        system("codeintegrity", Stage::Kernel, 60, code_integrity),
        system("history.prefetch", Stage::History, 120, prefetch),
        system("history.bam", Stage::History, 30, bam),
        system("history.amcache", Stage::History, 5, amcache),
        system("history.pca", Stage::History, 30, pca),
        system("history.usn", Stage::History, 180, usn),
        system("history.eventlog", Stage::History, 120, event_log),
        system("devices", Stage::Devices, 60, devices),
        system("defender", Stage::Devices, 30, defender),
        check(
            "probes",
            Stage::Probes,
            PROBE_TIME_BUDGET_SECS + 15,
            move |input, facts| run_probes(input, facts, &probes),
        ),
    ]
}

fn check(
    id: &str,
    stage: Stage,
    timeout_secs: u64,
    run: impl FnOnce(&CheckInput, &mut Facts) -> CheckOutcome + Send + 'static,
) -> Check {
    Check {
        id: id.into(),
        stage,
        timeout: Duration::from_secs(timeout_secs),
        run: Box::new(move |input, facts| {
            // No "insert a disk" dialogs while the scan touches drives.
            #[cfg(windows)]
            let _quiet = spectra_collect::win::quiet_error_dialogs();
            run(input, facts)
        }),
    }
}

/// The value and the check's own report.
fn finish<T>(collected: Collected<T>, inventory_ref: Option<&str>) -> (T, CheckOutcome) {
    let Collected {
        value,
        status,
        truncated,
        limitations,
        errors,
        coverage,
    } = collected;
    let outcome = CheckOutcome {
        status,
        truncated,
        limitations,
        errors,
        coverage,
        ..CheckOutcome::completed(inventory_ref)
    };
    (value, outcome)
}

/// Off Windows the system checks exist but report `unavailable`.
#[cfg(not(windows))]
macro_rules! not_on_this_os {
    ($($name:ident),* $(,)?) => {$(
        fn $name(_: &CheckInput, _: &mut Facts, _: Window) -> CheckOutcome {
            CheckOutcome::with_status(CheckStatus::Unavailable, "requires_windows")
        }
    )*};
}

#[cfg(not(windows))]
not_on_this_os!(
    system_os,
    system_identity,
    displays,
    processes,
    drivers,
    code_integrity,
    prefetch,
    bam,
    amcache,
    pca,
    usn,
    event_log,
    devices,
    defender,
);

#[cfg(windows)]
fn system_os(_: &CheckInput, facts: &mut Facts, _: Window) -> CheckOutcome {
    let ((os, security), outcome) =
        finish(spectra_collect::win::os::os_info(), Some("environment.os"));
    facts.os = Some(os);
    facts.security = Some(security);
    outcome
}

/// Elevation, the player's SID, Steam identity, and where Steam and CS2 are.
#[cfg(windows)]
fn system_identity(_: &CheckInput, facts: &mut Facts, _: Window) -> CheckOutcome {
    use spectra_collect::win::identity;
    let mut collected = identity::elevation();
    let sid = collected.value.interactive_sid.clone();
    let (steam_identity, steam_root) = collected.absorb(identity::steam(sid.as_deref()));
    let (elevation, outcome) = finish(collected, Some("environment.elevation"));

    facts.places.active_account = steam_identity
        .as_ref()
        .and_then(|s| s.active_steamid64.as_deref())
        .and_then(|id| id.parse().ok())
        .and_then(spectra_collect::steam::account_id_from_steamid64);
    facts.places.cs2 = steam_root.as_deref().and_then(cs2::locate);
    facts.places.steam_root = steam_root;
    facts.places.player_sid = sid;
    facts.elevation = Some(elevation);
    facts.steam = steam_identity;
    facts.identity_limitations = outcome.limitations.clone();
    outcome
}

#[cfg(windows)]
fn displays(_: &CheckInput, facts: &mut Facts, _: Window) -> CheckOutcome {
    let (count, outcome) = finish(
        spectra_collect::win::displays::monitor_count(),
        Some("environment.displays"),
    );
    facts.displays = Some(count);
    outcome
}

#[cfg(windows)]
fn processes(_: &CheckInput, facts: &mut Facts, _: Window) -> CheckOutcome {
    let (processes, outcome) = finish(
        spectra_collect::win::process::processes(),
        Some("inventory.processes"),
    );
    facts.inventory.processes = processes;
    outcome
}

#[cfg(windows)]
fn drivers(_: &CheckInput, facts: &mut Facts, _: Window) -> CheckOutcome {
    let (drivers, outcome) = finish(
        spectra_collect::win::drivers::collect(),
        Some("inventory.drivers"),
    );
    facts.inventory.drivers = drivers;
    outcome
}

#[cfg(windows)]
fn events(
    facts: &mut Facts,
    window: Window,
    queries: &[spectra_collect::eventlog::Query],
) -> CheckOutcome {
    let roots = spectra_collect::win::roots();
    let collected =
        spectra_collect::win::eventlog::collect(queries, window.days, window.since, &roots);
    let (events, outcome) = finish(collected, Some("inventory.eventlog"));
    facts.inventory.eventlog.extend(events);
    outcome
}

#[cfg(windows)]
fn code_integrity(_: &CheckInput, facts: &mut Facts, window: Window) -> CheckOutcome {
    events(facts, window, &spectra_collect::eventlog::CODE_INTEGRITY)
}

#[cfg(windows)]
fn event_log(_: &CheckInput, facts: &mut Facts, window: Window) -> CheckOutcome {
    events(facts, window, &spectra_collect::eventlog::HISTORY)
}

#[cfg(windows)]
fn prefetch(_: &CheckInput, facts: &mut Facts, window: Window) -> CheckOutcome {
    use spectra_collect::win::prefetch::{decompress, indicators};
    let folder = std::path::Path::new(&spectra_collect::win::roots().system_root).join("Prefetch");
    let mut collected = spectra_collect::prefetch::collect(&folder, window.since, &decompress);
    // Facts for rules (`checks` collection): Prefetch switched off.
    collected.limitations.extend(indicators());
    let (entries, outcome) = finish(collected, Some("inventory.prefetch"));
    facts.inventory.prefetch = entries;
    outcome
}

#[cfg(windows)]
fn bam(input: &CheckInput, facts: &mut Facts, window: Window) -> CheckOutcome {
    let roots = spectra_collect::win::roots();
    let collected = spectra_collect::win::bam::collect(
        input.places.player_sid.as_deref(),
        window.since,
        &roots,
    );
    let (entries, outcome) = finish(collected, Some("inventory.bam"));
    facts.inventory.bam = entries;
    outcome
}

/// D40: `Amcache.hve` is held by the system without sharing; not read around it.
#[cfg(windows)]
fn amcache(_: &CheckInput, _: &mut Facts, _: Window) -> CheckOutcome {
    CheckOutcome::with_status(CheckStatus::Unavailable, "amcache_locked_by_system")
}

#[cfg(windows)]
fn pca(_: &CheckInput, facts: &mut Facts, window: Window) -> CheckOutcome {
    let root = spectra_collect::win::roots().system_root;
    let collected = spectra_collect::pca::collect(std::path::Path::new(&root), window.since);
    let (entries, outcome) = finish(collected, Some("inventory.pca"));
    facts.inventory.pca = entries;
    outcome
}

#[cfg(windows)]
fn usn(input: &CheckInput, facts: &mut Facts, window: Window) -> CheckOutcome {
    let collected = spectra_collect::win::usn::collect(window.since, window.days, input.deadline);
    let ((journals, entries), outcome) = finish(collected, Some("inventory.usn"));
    facts.inventory.usn_journals = journals;
    facts.inventory.usn = entries;
    outcome
}

#[cfg(windows)]
fn devices(_: &CheckInput, facts: &mut Facts, _: Window) -> CheckOutcome {
    let (devices, outcome) = finish(
        spectra_collect::win::devices::collect(),
        Some("inventory.devices"),
    );
    facts.inventory.devices = devices;
    outcome
}

#[cfg(windows)]
fn defender(_: &CheckInput, facts: &mut Facts, _: Window) -> CheckOutcome {
    let (info, outcome) = finish(
        spectra_collect::win::defender::collect(),
        Some("inventory.defender"),
    );
    facts.inventory.defender = Some(info);
    outcome
}

/// `unavailable` with the reason when Steam or CS2 was not found.
fn no_cs2(input: &CheckInput) -> CheckOutcome {
    let reason = if input.places.steam_root.is_none() {
        "steam_not_found"
    } else {
        "cs2_not_installed"
    };
    CheckOutcome::with_status(CheckStatus::Unavailable, reason)
}

fn cs2_install(input: &CheckInput, facts: &mut Facts) -> CheckOutcome {
    let Some(location) = &input.places.cs2 else {
        return no_cs2(input);
    };
    let options = input
        .places
        .steam_root
        .as_deref()
        .zip(input.places.active_account)
        .and_then(|(root, account)| cs2::launch_options(root, account));
    let (inventory, outcome) = finish(cs2::install(location, options), Some("inventory.cs2"));
    facts.inventory.cs2 = Some(inventory);
    outcome
}

fn cs2_artifacts(input: &CheckInput, facts: &mut Facts, window_since: i64) -> CheckOutcome {
    let (Some(location), Some(root)) = (&input.places.cs2, &input.places.steam_root) else {
        return no_cs2(input);
    };
    let collected = cs2::artifacts(root, location, input.places.active_account, window_since);
    let (inventory, outcome) = finish(collected, Some("inventory.cs2"));
    facts.inventory.cs2 = Some(inventory);
    outcome
}

fn run_probes(input: &CheckInput, facts: &mut Facts, probes: &[Probe]) -> CheckOutcome {
    if probes.is_empty() {
        return CheckOutcome::with_status(CheckStatus::Skipped, "no_probes_in_session");
    }
    #[cfg(windows)]
    let (mut variables, notes) =
        spectra_collect::win::probes::variables(input.places.player_sid.as_deref());
    #[cfg(not(windows))]
    let (mut variables, notes): (probes::Variables, Vec<String>) = Default::default();

    if let Some(root) = &input.places.steam_root {
        variables.set("%STEAM%", root.clone());
    }
    if let Some(location) = &input.places.cs2 {
        variables.set("%CS2%", location.install.clone());
    }
    let context = ProbeContext {
        variables,
        player_sid: input.places.player_sid.clone(),
    };
    // D25: 120 s for all probes, and never past the check's own deadline.
    let budget = std::time::Instant::now() + Duration::from_secs(PROBE_TIME_BUDGET_SECS);
    let mut collected = probes::run(probes, &context, budget.min(input.deadline));
    for note in notes {
        collected.note("probe_variables", note);
    }
    let (results, outcome) = finish(collected, Some("inventory.probes"));
    facts.inventory.probes = results;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_protocol::rules::{ProbeData, ProbeKind};

    #[test]
    fn plan_order_follows_the_ui_stages() {
        let ids: Vec<_> = plan(&Settings::default())
            .into_iter()
            .map(|c| (c.id, c.stage))
            .collect();
        assert_eq!(
            ids,
            [
                ("system.os".into(), Stage::Preparation),
                ("system.identity".into(), Stage::Preparation),
                ("displays".into(), Stage::Preparation),
                ("process.inventory".into(), Stage::Processes),
                ("cs2.install".into(), Stage::Game),
                ("cs2.artifacts".into(), Stage::Game),
                ("drivers".into(), Stage::Kernel),
                ("codeintegrity".into(), Stage::Kernel),
                ("history.prefetch".into(), Stage::History),
                ("history.bam".into(), Stage::History),
                ("history.amcache".into(), Stage::History),
                ("history.pca".into(), Stage::History),
                ("history.usn".into(), Stage::History),
                ("history.eventlog".into(), Stage::History),
                ("devices".into(), Stage::Devices),
                ("defender".into(), Stage::Devices),
                ("probes".into(), Stage::Probes),
            ]
        );
    }

    #[tokio::test]
    async fn probes_check_is_skipped_without_probes_and_runs_with_them() {
        let probe_check = plan(&Settings::default()).pop().unwrap();
        let (results, _) =
            crate::scan::run_checks(vec![probe_check], Duration::from_secs(60), |_| {}).await;
        assert_eq!(results[0].id, "probes");
        assert_eq!(results[0].status, CheckStatus::Skipped);
        assert_eq!(results[0].limitations, ["no_probes_in_session"]);

        let settings = Settings {
            probes: vec![Probe {
                id: "x".into(),
                kind: ProbeKind::File,
                path: "%CS2%\\game\\bin\\win64\\definitely-not-here.dll".into(),
                value_name: None,
                collect: vec![ProbeData::Exists],
            }],
            ..Settings::default()
        };
        let probe_check = plan(&settings).pop().unwrap();
        let (results, facts) =
            crate::scan::run_checks(vec![probe_check], Duration::from_secs(60), |_| {}).await;
        assert_eq!(
            results[0].inventory_ref.as_deref(),
            Some("inventory.probes")
        );
        assert_eq!(facts.inventory.probes.len(), 1);
        assert_eq!(facts.inventory.probes[0].probe_id, "x");
    }
}
