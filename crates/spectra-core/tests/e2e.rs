//! spectra-core against the in-process mock backend (P3 acceptance).
//! Run with `cargo test --workspace --all-features` (needs the `dev-ca` feature).

#![allow(clippy::unwrap_used, clippy::expect_used)] // test crate: panics are failures

use std::sync::Arc;
use std::time::Duration;

use mock_server::{Config, Running, SessionSpec};
use spectra_core::media::MediaKind;
use spectra_core::report::{ReportParts, build, unknown_environment};
use spectra_core::retry::RetryPolicy;
use spectra_core::scan::{Check, CheckOutcome, run_checks};
use spectra_core::session::{ActiveSession, UploadOutcome, claim, consent_for, resolve};
use spectra_core::{ApiClient, ClientConfig, CoreError};
use spectra_protocol::common::{Capabilities, ClientInfo, Stage};
use spectra_protocol::events::{AdminJoined, ControlEvent, SessionEnded, SessionEndedReason};
use spectra_protocol::problem::ProblemCode;
use spectra_protocol::report::{
    ChallengeState, CheckStatus, IdentityBinding, RulesSummary, Timing,
};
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
        run: Box::new(|_, _| CheckOutcome::completed(None)),
    }];
    let (checks, facts) = run_checks(checks, Duration::from_secs(10), |_| {}).await;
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
        inventory: facts.inventory,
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

/// A fact reference from a finding (`inventory.processes[3]`, `environment.os`).
fn fact_at<'a>(report: &'a serde_json::Value, fact_ref: &str) -> Option<&'a serde_json::Value> {
    fact_ref
        .split('.')
        .try_fold(report, |node, part| match part.split_once('[') {
            Some((key, index)) => node
                .get(key)?
                .get(index.trim_end_matches(']').parse::<usize>().ok()?),
            None => node.get(part),
        })
}

/// P6 acceptance: the real scan — collectors (on Windows; `unavailable`
/// elsewhere), the backend's probes and rules, the built-in rules — gives a
/// report the backend accepts, valid against `report.schema.json`, with no field
/// outside the schema, and with evidence that points into the report itself.
#[tokio::test]
async fn real_scan_with_backend_probes_and_rules() {
    let server = server(Config::default()).await;
    let api = client(&server);
    let (code, session) = start_session(&server, &api, ALL).await;
    let mut progress = Vec::new();
    let mut request = session.scan_request(client_info());
    // The window sets this when it shows the code (spectra-app).
    request.challenge_displayed_at = Some("2026-12-20T19:06:15Z".into());
    let report = spectra_core::scan::scan(request, |p| {
        progress.push((p.stage, p.done, p.total));
    })
    .await
    .unwrap();
    assert_eq!(
        report.identity_binding.challenge.displayed_at.as_deref(),
        Some("2026-12-20T19:06:15Z")
    );

    let ids: Vec<_> = report.checks.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "system.os",
            "system.identity",
            "displays",
            "process.inventory",
            "cs2.install",
            "cs2.artifacts",
            "drivers",
            "codeintegrity",
            "history.prefetch",
            "history.bam",
            "history.amcache",
            "history.pca",
            "history.usn",
            "history.eventlog",
            "devices",
            "defender",
            "probes",
            "rules"
        ],
        "execution order, rules last"
    );
    assert_eq!(progress.last(), Some(&(Stage::Analysis, 18, 18)));
    let probes: Vec<_> = report
        .inventory
        .probes
        .iter()
        .map(|p| p.probe_id.as_str())
        .collect();
    assert_eq!(
        probes,
        ["loader-dat", "loader-reg"],
        "the example ruleset's probes"
    );
    if cfg!(windows) {
        // Nothing of the example loader on a developer machine.
        assert!(
            report
                .inventory
                .probes
                .iter()
                .all(|p| p.exists == Some(false))
        );
        assert!(report.environment.os.build >= 19045);
    }
    let rules = report.checks.last().unwrap();
    assert_eq!(rules.status, CheckStatus::Completed, "{rules:?}");
    assert!(
        report.rules.rejected.is_empty(),
        "{:?}",
        report.rules.rejected
    );
    assert_eq!(report.rules.backend_ruleset, session.info().ruleset);
    assert_eq!(report.rules.builtin_version, spectra_rules::BUILTIN_VERSION);

    let value = serde_json::to_value(&report).unwrap();
    for finding in &report.findings {
        for evidence in &finding.evidence {
            assert!(
                fact_at(&value, &evidence.fact_ref).is_some(),
                "{}: dangling {}",
                finding.rule_id,
                evidence.fact_ref
            );
        }
    }

    assert_eq!(
        session.upload_report(&report).await.unwrap(),
        UploadOutcome::Created
    );
    let stored = server.report(&code).unwrap();
    assert_eq!(stored, value, "the backend got exactly this report");
    let schema = serde_json::to_value(spectra_protocol::schema::schema("report").unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(&stored)
        .map(|e| e.to_string())
        .collect();
    assert!(errors.is_empty(), "{errors:#?}");
    assert_eq!(
        spectra_protocol::schema::undeclared_fields("report", &stored),
        Vec::<String>::new()
    );

    // "What was sent" is the stored report minus the assessments (D10).
    let sent = spectra_core::report::sent_view(&report).unwrap();
    assert_eq!(sent["inventory"], stored["inventory"]);
    assert_eq!(sent["checks"], stored["checks"]);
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

fn client_with(server: &Running, tweak: impl FnOnce(&mut ClientConfig)) -> Arc<ApiClient> {
    let mut config = ClientConfig {
        retry: RetryPolicy {
            initial: Duration::from_millis(20),
            max: Duration::from_millis(200),
        },
        heartbeat_interval: Duration::from_millis(100),
        dev_ca_pem: Some(server.ca_pem.clone()),
        ..ClientConfig::default()
    };
    tweak(&mut config);
    Arc::new(ApiClient::new(config).unwrap())
}

#[tokio::test]
async fn signs_with_the_backend_clock_when_clocks_disagree() {
    for skew in [3600, -3600] {
        let server = server(Config {
            clock_offset_secs: skew,
            ..Config::default()
        })
        .await;
        let api = client(&server);
        let (code, session) = start_session(&server, &api, Capabilities::default()).await;
        assert!(
            (session.clock_offset_secs() - skew).abs() <= 2,
            "offset {}",
            session.clock_offset_secs()
        );
        let report = report_for(&session).await;
        session.upload_report(&report).await.unwrap();
        assert_eq!(server.report_id(&code), Some(report.report_id));
    }
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let server = server(Config {
        redirect_to: Some("https://elsewhere.invalid/".into()),
        ..Config::default()
    })
    .await;
    let api = client(&server);
    let created = server.create_session(SessionSpec::default()).unwrap();
    let started = std::time::Instant::now();
    let error = resolve(
        &api,
        SessionSource::from_file_name(&created.file_name).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, CoreError::Status { status: 307, .. }),
        "{error}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "3xx must not be retried"
    );
}

#[tokio::test]
async fn dishonest_claim_is_refused_and_the_session_ended() {
    let server = server(Config {
        tamper_claim: true,
        ..Config::default()
    })
    .await;
    let api = client(&server);
    let created = server
        .create_session(SessionSpec {
            capabilities: ALL,
            ..Default::default()
        })
        .unwrap();
    let resolved = resolve(
        &api,
        SessionSource::from_file_name(&created.file_name).unwrap(),
    )
    .await
    .unwrap();
    let consent = consent_for(&resolved.info, vec![ConsentItem::SystemScan]);
    let error = claim(api.clone(), resolved, consent, client_info())
        .await
        .err()
        .unwrap();
    assert!(matches!(error, CoreError::Consent(_)), "{error}");
    assert_eq!(
        server.ended(&created.code).as_deref(),
        Some("ConsentMismatch")
    );
}

#[tokio::test]
async fn consumed_code_is_reported() {
    let server = server(Config::default()).await;
    let api = client(&server);
    let created = server.create_session(SessionSpec::default()).unwrap();
    let source = SessionSource::from_file_name(&created.file_name).unwrap();
    let resolved = resolve(&api, source.clone()).await.unwrap();
    let consent = consent_for(&resolved.info, vec![ConsentItem::SystemScan]);
    claim(api.clone(), resolved, consent, client_info())
        .await
        .unwrap();
    let error = resolve(&client(&server), source).await.unwrap_err();
    assert_eq!(error.problem_code(), Some(ProblemCode::SessionConsumed));
}

#[tokio::test]
async fn second_different_report_conflicts() {
    let server = server(Config::default()).await;
    let api = client(&server);
    let (_, session) = start_session(&server, &api, Capabilities::default()).await;
    session
        .upload_report(&report_for(&session).await)
        .await
        .unwrap();
    let error = session
        .upload_report(&report_for(&session).await)
        .await
        .unwrap_err();
    assert_eq!(error.problem_code(), Some(ProblemCode::ReportConflict));
}

#[tokio::test]
async fn control_channel_reconnects_without_duplicates() {
    // Pings rarer than the idle timeout: the client keeps reconnecting with Last-Event-ID.
    let server = server(Config {
        ping_interval: Duration::from_secs(30),
        ..Config::default()
    })
    .await;
    let api = client_with(&server, |c| {
        c.events_idle_timeout = Duration::from_millis(150)
    });
    let (code, session) = start_session(&server, &api, Capabilities::default()).await;
    let (mut events, _task) = session.spawn_events();
    let joined = |name: &str| {
        ControlEvent::AdminJoined(AdminJoined {
            display_name: name.into(),
            avatar_url: None,
        })
    };

    server.push_event(&code, joined("one"));
    tokio::time::sleep(Duration::from_millis(700)).await; // several idle reconnects
    server.push_event(&code, joined("two"));
    tokio::time::sleep(Duration::from_millis(700)).await;

    let mut names = Vec::new();
    while let Ok(Some(event)) =
        tokio::time::timeout(Duration::from_millis(100), events.recv()).await
    {
        if let ControlEvent::AdminJoined(a) = event {
            names.push(a.display_name);
        }
    }
    assert_eq!(names, ["one", "two"]);
}

#[tokio::test]
async fn heartbeat_stops_once_the_session_is_over() {
    let server = server(Config::default()).await;
    let api = client(&server);
    let (_, session) = start_session(&server, &api, Capabilities::default()).await;
    let (_tx, rx) = watch::channel(StateUpdate {
        stage: Stage::Preparation,
        stage_status: StageStatus::Running,
        percent: 0,
        displays: None,
        media: None,
    });
    session.end(EndReason::PlayerStopped, None).await.unwrap();
    let heartbeat = session.spawn_heartbeat(rx);
    tokio::time::timeout(Duration::from_secs(2), heartbeat)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn media_signalling_carries_the_token_and_cleans_up() {
    // Default media origin: the mock's own `/media/*`, answering with a stub SDP.
    let server = mock_server::start(Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        ..Config::default()
    })
    .await
    .unwrap();
    let api = client(&server);
    let (code, session) = start_session(&server, &api, ALL).await;
    let id = session.session_id().to_owned();
    assert!(session.has_media());

    // Not SDP: refused before anything is sent.
    assert!(
        session
            .media_negotiate(MediaKind::Publish, "hello")
            .await
            .is_err()
    );
    assert!(server.media_log(&code).is_empty());

    let offer = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n";
    let answer = session
        .media_negotiate(MediaKind::Publish, offer)
        .await
        .unwrap();
    assert!(answer.starts_with("v=0"));
    session
        .media_negotiate(MediaKind::Listen, offer)
        .await
        .unwrap();
    // A new offer replaces the previous connection: the old resource goes first.
    session
        .media_negotiate(MediaKind::Publish, offer)
        .await
        .unwrap();
    session.media_hangup().await;

    let log = server.media_log(&code);
    assert_eq!(
        log[..4],
        [
            format!("whip {id}"),
            format!("whep {id}-admin"),
            format!("delete whip {id}"),
            format!("whip {id}"),
        ]
    );
    let mut tail = log[4..].to_vec();
    tail.sort();
    assert_eq!(
        tail,
        [
            format!("delete whep {id}-admin"),
            format!("delete whip {id}")
        ]
    );

    // The media token is required: the mock refuses a request without it.
    let media = session.claim_response().media.clone().unwrap();
    let raw = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(server.ca_pem.as_bytes()).unwrap()])
        .build()
        .unwrap();
    let response = raw
        .post(&media.whip_url)
        .bearer_auth("not-the-token")
        .header("Content-Type", "application/sdp")
        .body(offer)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 401);
}

#[tokio::test]
async fn sessions_without_live_media_have_no_media_endpoints() {
    let server = server(Config::default()).await;
    let api = client(&server);
    let caps = Capabilities {
        live_media: false,
        recording: false,
        ..ALL
    };
    let (_, session) = start_session(&server, &api, caps).await;
    assert!(!session.has_media());
    assert!(session.ice_servers().is_empty());
    assert!(
        session
            .media_negotiate(MediaKind::Listen, "v=0\r\n")
            .await
            .is_err()
    );
}
