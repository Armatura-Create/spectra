//! spectra-core against the in-process mock backend (P3 acceptance).
//! Run with `cargo test --workspace --all-features` (needs the `dev-ca` feature).

#![allow(clippy::unwrap_used, clippy::expect_used)] // test crate: panics are failures

use std::sync::Arc;
use std::time::Duration;

use mock_server::{Config, Running, SessionSpec};
use spectra_core::report::{ReportParts, build, unknown_environment};
use spectra_core::retry::RetryPolicy;
use spectra_core::scan::{Check, CheckOutcome, run_checks};
use spectra_core::session::{ActiveSession, UploadOutcome, claim, consent_for, resolve};
use spectra_core::{ApiClient, ClientConfig, CoreError};
use spectra_protocol::common::{Capabilities, ClientInfo, Stage};
use spectra_protocol::events::{AdminJoined, ControlEvent, SessionEnded, SessionEndedReason};
use spectra_protocol::problem::ProblemCode;
use spectra_protocol::report::{ChallengeState, IdentityBinding, RulesSummary, Timing};
use spectra_protocol::session::{ConsentItem, DiscoveryError, EndReason, StageStatus, StateUpdate};
use spectra_protocol::session_source::SessionSource;
use tokio::sync::watch;

const ALL: Capabilities = Capabilities {
    live_media: true,
    recording: true,
    identity_challenge: true,
    backend_rules: true,
    chat: true,
};

async fn server(config: Config) -> Running {
    mock_server::start(Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        media_origin: Some("https://media.localhost".into()),
        ping_interval: Duration::from_millis(200),
        ..config
    })
    .await
    .unwrap()
}

fn client(server: &Running) -> Arc<ApiClient> {
    Arc::new(
        ApiClient::new(ClientConfig {
            retry: RetryPolicy {
                initial: Duration::from_millis(20),
                max: Duration::from_millis(200),
            },
            heartbeat_interval: Duration::from_millis(100),
            dev_ca_pem: Some(server.ca_pem.clone()),
            ..ClientConfig::default()
        })
        .unwrap(),
    )
}

fn client_info() -> ClientInfo {
    ClientInfo {
        version: "0.1.0".into(),
        protocol: "1.0".into(),
        git_commit: None,
        binary_sha256: "0".repeat(64),
    }
}

/// Exactly what the app will do: the session comes from the executable's file name.
async fn start_session(
    server: &Running,
    api: &Arc<ApiClient>,
    caps: Capabilities,
) -> (String, Arc<ActiveSession>) {
    let created = server
        .create_session(SessionSpec {
            capabilities: caps,
            ..Default::default()
        })
        .unwrap();
    let source = SessionSource::from_file_name(&created.file_name).unwrap();
    let resolved = resolve(api, source).await.unwrap();
    let consent = consent_for(&resolved.info, vec![ConsentItem::SystemScan]);
    let session = claim(api.clone(), resolved, consent, client_info())
        .await
        .unwrap();
    (created.code, session)
}

async fn report_for(session: &ActiveSession) -> spectra_protocol::report::Report {
    let checks = vec![Check {
        id: "demo.noop".into(),
        stage: Stage::Preparation,
        timeout: Duration::from_secs(5),
        run: Box::new(|_| CheckOutcome::completed(None)),
    }];
    let (checks, inventory) = run_checks(checks, Duration::from_secs(10), |_, _, _| {}).await;
    build(ReportParts {
        session_id: session.session_id().into(),
        client: client_info(),
        rules: RulesSummary {
            builtin_version: "0".into(),
            backend_ruleset: session.info().ruleset.clone(),
            rejected: vec![],
        },
        timing: Timing {
            started_at: spectra_core::rfc3339_now(),
            finished_at: spectra_core::rfc3339_now(),
            duration_ms: 0,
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
    })
    .unwrap()
}

async fn wait_for<T>(mut probe: impl FnMut() -> Option<T>) -> T {
    for _ in 0..100 {
        if let Some(value) = probe() {
            return value;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("condition not reached in 2 s");
}

#[tokio::test]
async fn full_session_against_mock() {
    let server = server(Config::default()).await;
    let api = client(&server);
    let (code, session) = start_session(&server, &api, ALL).await;
    assert_eq!(session.ruleset().unwrap().probes.len(), 2);

    // Heartbeat publishes progress.
    let (state_tx, state_rx) = watch::channel(StateUpdate {
        stage: Stage::Preparation,
        stage_status: StageStatus::Running,
        percent: 0,
        displays: None,
        media: None,
    });
    let heartbeat = session.spawn_heartbeat(state_rx);
    state_tx.send_modify(|s| {
        s.stage = Stage::History;
        s.percent = 60;
    });
    wait_for(|| server.last_state(&code).filter(|s| s.percent == 60)).await;

    // Control events arrive.
    let (mut events, events_task) = session.spawn_events();
    server.push_event(
        &code,
        ControlEvent::AdminJoined(AdminJoined {
            display_name: "Alex".into(),
            avatar_url: None,
        }),
    );
    let first = tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(first, ControlEvent::AdminJoined(ref a) if a.display_name == "Alex"));

    // Report upload, idempotent on retry.
    let report = report_for(&session).await;
    assert_eq!(
        session.upload_report(&report).await.unwrap(),
        UploadOutcome::Created
    );
    assert_eq!(
        session.upload_report(&report).await.unwrap(),
        UploadOutcome::AlreadyStored
    );
    assert_eq!(server.report_id(&code), Some(report.report_id.clone()));

    session.send_chat("микрофон не работает").await.unwrap();

    // Admin ends the session: the event task stops after delivering it.
    server.push_event(
        &code,
        ControlEvent::SessionEnded(SessionEnded {
            reason: SessionEndedReason::Admin,
        }),
    );
    let ended = loop {
        match tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .unwrap()
        {
            Some(ControlEvent::SessionEnded(e)) => break e,
            Some(_) => continue,
            None => panic!("events closed before session_ended"),
        }
    };
    assert_eq!(ended.reason, SessionEndedReason::Admin);
    tokio::time::timeout(Duration::from_secs(3), events_task)
        .await
        .unwrap()
        .unwrap();
    heartbeat.abort();
}

#[tokio::test]
async fn player_ends_session() {
    let server = server(Config::default()).await;
    let api = client(&server);
    let (code, session) = start_session(&server, &api, Capabilities::default()).await;
    session.end(EndReason::PlayerStopped, None).await.unwrap();
    assert_eq!(server.ended(&code).as_deref(), Some("PlayerStopped"));
    let after = session.post_state(&StateUpdate {
        stage: Stage::Upload,
        stage_status: StageStatus::Done,
        percent: 100,
        displays: None,
        media: None,
    });
    assert_eq!(
        after.await.unwrap_err().problem_code(),
        Some(ProblemCode::SessionExpired)
    );
}

#[tokio::test]
async fn survives_a_flaky_backend() {
    let server = server(Config {
        flaky_5xx: 0.3,
        ..Config::default()
    })
    .await;
    let api = client(&server);
    let (code, session) = start_session(&server, &api, ALL).await;
    let report = report_for(&session).await;
    session.upload_report(&report).await.unwrap();
    assert_eq!(server.report_id(&code), Some(report.report_id));
}

#[tokio::test]
async fn expired_code_is_reported_without_retries() {
    let server = server(Config::default()).await;
    let api = client(&server);
    let created = server
        .create_session(SessionSpec {
            code_ttl_s: Some(0),
            ..Default::default()
        })
        .unwrap();
    let error = resolve(
        &api,
        SessionSource::from_file_name(&created.file_name).unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.problem_code(), Some(ProblemCode::SessionExpired));
}

#[tokio::test]
async fn incompatible_backend_is_refused_at_discovery() {
    let server = server(Config {
        protocol_versions: vec!["2.0".into()],
        ..Config::default()
    })
    .await;
    let api = client(&server);
    let created = server.create_session(SessionSpec::default()).unwrap();
    let error = resolve(
        &api,
        SessionSource::from_file_name(&created.file_name).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            error,
            CoreError::Discovery(DiscoveryError::ProtocolUnsupported)
        ),
        "{error}"
    );
}

#[tokio::test]
async fn oversized_report_is_not_retried() {
    let server = server(Config {
        report_limit_bytes: 200,
        ..Config::default()
    })
    .await;
    let api = client(&server);
    let (_, session) = start_session(&server, &api, Capabilities::default()).await;
    let report = report_for(&session).await;
    let error = session.upload_report(&report).await.unwrap_err();
    assert_eq!(error.problem_code(), Some(ProblemCode::ReportTooLarge));
}

#[tokio::test]
async fn untrusted_certificate_is_rejected() {
    let server = server(Config::default()).await;
    // No dev CA: the OS roots do not know the mock's throw-away CA.
    let api = ApiClient::new(ClientConfig::default()).unwrap();
    let created = server.create_session(SessionSpec::default()).unwrap();
    let started = std::time::Instant::now();
    let error = resolve(
        &api,
        SessionSource::from_file_name(&created.file_name).unwrap(),
    )
    .await;
    assert!(matches!(error, Err(CoreError::Network(_))), "{error:?}");
    // Not retried: a certificate rejection is permanent.
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "took {:?}",
        started.elapsed()
    );
}
