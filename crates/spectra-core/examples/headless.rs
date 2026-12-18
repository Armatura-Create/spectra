//! Headless dev client: the whole session flow without UI, against a backend that
//! uses a development CA (the mock server). Development tool only.
//!
//! ```sh
//! cargo run -p mock-server -- --rules --chat           # prints a file name and the CA path
//! SPECTRA_DEV_CA=mock-server-data/mock-ca.pem \
//!   cargo run -p spectra-core --features dev-ca --example headless -- \
//!   SPECTRA_localhost~8443_<CODE>.exe --i-am-testing
//! ```
//!
//! Consent is given automatically, so the `--i-am-testing` flag is mandatory.

use std::sync::Arc;
use std::time::Duration;

use spectra_core::report::{ReportParts, build, unknown_environment};
use spectra_core::scan::{Check, CheckOutcome, run_checks};
use spectra_core::session::{claim, consent_for, resolve};
use spectra_core::{ApiClient, ClientConfig};
use spectra_protocol::common::{ClientInfo, Stage};
use spectra_protocol::events::ControlEvent;
use spectra_protocol::report::{ChallengeState, IdentityBinding, RulesSummary, Timing};
use spectra_protocol::session::{ConsentItem, EndReason, StageStatus, StateUpdate};
use spectra_protocol::session_source::SessionSource;
use tokio::sync::watch;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.iter().any(|a| a == "--i-am-testing") {
        return Err("headless gives consent automatically; pass --i-am-testing".into());
    }
    let target = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or("pass a file name or a link")?;
    let source =
        SessionSource::from_file_name(target).or_else(|_| SessionSource::from_link(target))?;
    let ca_path =
        std::env::var("SPECTRA_DEV_CA").map_err(|_| "set SPECTRA_DEV_CA to the mock CA path")?;

    let api = Arc::new(ApiClient::new(ClientConfig {
        dev_ca_pem: Some(std::fs::read_to_string(ca_path)?),
        ..ClientConfig::default()
    })?);
    let resolved = resolve(&api, source).await?;
    let info = &resolved.info;
    println!("Backend:    {}", resolved.source.origin());
    println!(
        "Community:  {} (reported by the server)",
        info.community.name
    );
    println!(
        "Admin:      {} (reported by the server)",
        info.admin.display_name
    );
    println!("Uses:       {:?}", info.capabilities);
    println!(
        "Probes:     {}   window: {} days",
        info.probe_count, info.inventory_window_days
    );

    let consent = consent_for(
        info,
        vec![
            ConsentItem::SystemScan,
            ConsentItem::BackendProbes,
            ConsentItem::Chat,
        ],
    );
    let client_info = ClientInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        protocol: spectra_protocol::PROTOCOL_VERSION.into(),
        git_commit: None,
        binary_sha256: "0".repeat(64),
    };
    let session = claim(api.clone(), resolved, consent, client_info.clone()).await?;
    println!(
        "Claimed:    {} (clock offset {} s)",
        session.session_id(),
        session.clock_offset_secs()
    );

    let (state_tx, state_rx) = watch::channel(StateUpdate {
        stage: Stage::Preparation,
        stage_status: StageStatus::Running,
        percent: 0,
        displays: None,
        media: None,
    });
    let heartbeat = session.spawn_heartbeat(state_rx);
    let (mut events, _events_task) = session.spawn_events();

    let started = spectra_core::rfc3339_now();
    let checks = vec![Check {
        id: "demo.sleep".into(),
        stage: Stage::History,
        timeout: Duration::from_secs(5),
        run: Box::new(|_| {
            std::thread::sleep(Duration::from_millis(500));
            CheckOutcome::completed(None)
        }),
    }];
    let (checks, inventory) = run_checks(checks, Duration::from_secs(600), |stage, done, total| {
        let percent = u8::try_from(done * 100 / total.max(1)).unwrap_or(100);
        state_tx.send_modify(|s| {
            s.stage = stage;
            s.percent = percent;
        });
    })
    .await;
    state_tx.send_modify(|s| {
        s.stage = Stage::Upload;
        s.percent = 100;
    });

    let report = build(ReportParts {
        session_id: session.session_id().into(),
        client: client_info,
        rules: RulesSummary {
            builtin_version: "0".into(),
            backend_ruleset: session.info().ruleset.clone(),
            rejected: vec![],
        },
        timing: Timing {
            started_at: started,
            finished_at: spectra_core::rfc3339_now(),
            duration_ms: 500,
            clock_skew_ms: session.clock_offset_secs() * 1000,
        },
        environment: unknown_environment(),
        identity_binding: IdentityBinding {
            steam: None,
            challenge: ChallengeState {
                issued: session.claim_response().challenge.is_some(),
                displayed_at: None,
            },
            limitations: vec!["not_collected".into()],
        },
        checks,
        findings: vec![],
        inventory,
    })?;
    println!(
        "Upload:     {:?} ({})",
        session.upload_report(&report).await?,
        report.report_id
    );
    state_tx.send_modify(|s| {
        s.stage = Stage::AwaitingAdmin;
        s.stage_status = StageStatus::Done;
    });

    println!("Waiting for the admin (Ctrl-C ends the session) …");
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Some(ControlEvent::Ping(_)) => {}
                Some(ControlEvent::SessionEnded(e)) => { println!("Ended by backend: {:?}", e.reason); break; }
                Some(event) => println!("Event:      {event:?}"),
                None => { println!("Control channel closed"); break; }
            },
            _ = tokio::signal::ctrl_c() => {
                session.end(EndReason::PlayerStopped, None).await?;
                println!("Ended by player");
                break;
            }
        }
    }
    heartbeat.abort();
    Ok(())
}
