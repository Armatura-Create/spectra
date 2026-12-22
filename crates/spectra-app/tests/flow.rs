//! The app's session flow end to end against the in-process mock server, without
//! a window: what the player would see, phase by phase (P7 acceptance minus UI).
//! Run with `cargo test --workspace --all-features` (needs the `dev-ca` feature).
//! On Windows the scan is the real one (tens of seconds in debug builds).

#![allow(clippy::unwrap_used, clippy::expect_used)] // test crate: panics are failures

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mock_server::{Config, Running, SessionSpec};
use spectra_app::flow::Flow;
use spectra_app::media_bridge::{Capture, MediaStatus};
use spectra_app::model::{ChatKind, EndedReason, ErrorKind, Model, Phase};
use spectra_core::media::MediaKind;
use spectra_core::retry::RetryPolicy;
use spectra_core::{ApiClient, ClientConfig};
use spectra_protocol::common::{Capabilities, ClientInfo};
use spectra_protocol::events::{
    AdminChatMessage, AdminJoined, ChallengeIssued, ControlEvent, Empty, IdentityResult,
    IdentityStatus, MonitorSwitch, SessionEnded, SessionEndedReason,
};
use spectra_protocol::session::MicrophoneState;

const SCAN_TIMEOUT: Duration = Duration::from_secs(600);

async fn server() -> Running {
    mock_server::start(Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        ping_interval: Duration::from_millis(200),
        ..Config::default()
    })
    .await
    .unwrap()
}

struct Harness {
    flow: Arc<Flow>,
    shown: Arc<Mutex<Vec<Model>>>,
    exited: Arc<AtomicBool>,
}

fn harness(server: &Running) -> Harness {
    let api = Arc::new(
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
    );
    let shown = Arc::new(Mutex::new(Vec::new()));
    let exited = Arc::new(AtomicBool::new(false));
    let (record, exit) = (Arc::clone(&shown), Arc::clone(&exited));
    let flow = Flow::new(
        api,
        ClientInfo {
            version: "0.1.0".into(),
            protocol: spectra_protocol::PROTOCOL_VERSION.into(),
            git_commit: None,
            binary_sha256: "0".repeat(64),
        },
        tokio::runtime::Handle::current(),
        Arc::new(move |model: &Model| record.lock().unwrap().push(model.clone())),
        Arc::new(move || exit.store(true, Ordering::SeqCst)),
        Duration::ZERO,
    );
    Harness {
        flow,
        shown,
        exited,
    }
}

impl Harness {
    async fn wait(&self, what: &str, timeout: Duration, done: impl Fn(&Model) -> bool) -> Model {
        let started = std::time::Instant::now();
        loop {
            let model = self.flow.model();
            if done(&model) {
                return model;
            }
            assert!(
                started.elapsed() < timeout,
                "{what} not reached; last model: {model:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn exits(&self) {
        let started = std::time::Instant::now();
        while !self.exited.load(Ordering::SeqCst) {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "exit not called"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

fn session(server: &Running, capabilities: Capabilities) -> (String, String) {
    let created = server
        .create_session(SessionSpec {
            capabilities,
            ..Default::default()
        })
        .unwrap();
    (created.code, created.file_name)
}

const RULES_AND_CHAT: Capabilities = Capabilities {
    live_media: false,
    recording: false,
    identity_challenge: false,
    backend_rules: true,
    chat: true,
};

#[tokio::test(flavor = "multi_thread")]
async fn from_the_file_name_to_the_end_screen() {
    let server = server().await;
    let (code, file_name) = session(&server, RULES_AND_CHAT);
    let h = harness(&server);
    h.flow.start(Some(&file_name), None);

    let consent = h
        .wait("consent", Duration::from_secs(30), |m| {
            matches!(m.phase, Phase::Consent { .. })
        })
        .await;
    let Phase::Consent { session } = &consent.phase else {
        unreachable!()
    };
    assert_eq!(session.code, code);
    assert_eq!(
        (session.probe_count, session.chat, session.live_media),
        (2, true, false)
    );
    assert_eq!(session.community, "SPECTRA mock backend");
    assert_eq!(
        consent.domain.as_ref().unwrap().ascii.split(':').next(),
        Some("localhost")
    );
    assert!(!h.flow.session_active(), "nothing runs before consent");

    h.flow.consent(true);
    h.wait("scanning", Duration::from_secs(30), |m| {
        matches!(m.phase, Phase::Scanning { .. })
    })
    .await;
    assert!(h.flow.session_active(), "closing now needs confirmation");

    // Control events reach the screen while the scan runs.
    server.push_event(
        &code,
        ControlEvent::AdminJoined(AdminJoined {
            display_name: "Alex".into(),
            avatar_url: None,
        }),
    );
    server.push_event(
        &code,
        ControlEvent::ChatMessage(AdminChatMessage {
            id: "m1".into(),
            text: "<b>hi</b>\u{7}".into(),
            sent_at: "2026-12-19T15:42:00Z".into(),
        }),
    );
    let chatted = h
        .wait("admin chat", Duration::from_secs(30), |m| {
            m.chat.iter().any(|l| l.kind == ChatKind::Admin)
        })
        .await;
    let line = chatted
        .chat
        .iter()
        .find(|l| l.kind == ChatKind::Admin)
        .unwrap();
    assert_eq!(
        line.text, "<b>hi</b>",
        "control characters dropped, markup kept as text"
    );
    assert_eq!(
        chatted.admin.as_ref().map(|a| (a.name.as_str(), a.present)),
        Some(("Alex", true))
    );
    // A code issued while the scan runs: the report says that it was shown.
    server.push_event(
        &code,
        ControlEvent::ChallengeIssued(ChallengeIssued {
            code: "K7F2QX".into(),
        }),
    );
    let coded = h
        .wait("code", Duration::from_secs(30), |m| m.challenge.is_some())
        .await;
    let during_scan = matches!(&coded.phase, Phase::Scanning { scan } if scan.percent < 95 && !scan.stages.is_empty());

    h.wait("report sent", SCAN_TIMEOUT, |m| {
        matches!(m.phase, Phase::Sent)
    })
    .await;
    assert!(
        server.report_id(&code).is_some(),
        "the backend has the report"
    );
    // Off Windows the scan may be over before the code arrives.
    if during_scan {
        let report = server.report(&code).unwrap();
        let challenge = &report["identity_binding"]["challenge"];
        assert_eq!(challenge["issued"], true, "{challenge}");
        assert!(challenge["displayed_at"].is_string(), "{challenge}");
    }
    let sent = h.flow.sent_view().unwrap();
    assert_eq!(
        sent.probes.len(),
        2,
        "probe definitions for the player (D25)"
    );
    assert_eq!(
        sent.report["inventory"]["probes"].as_array().unwrap().len(),
        2
    );
    assert!(
        sent.report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f.get("severity").is_none())
    );

    Arc::clone(&h.flow)
        .send_chat("ok, waiting".into())
        .await
        .unwrap();
    assert!(
        h.flow
            .model()
            .chat
            .iter()
            .any(|l| l.kind == ChatKind::Player)
    );

    server.push_event(
        &code,
        ControlEvent::SessionEnded(SessionEnded {
            reason: SessionEndedReason::Admin,
        }),
    );
    let ended = h
        .wait("ended", Duration::from_secs(30), |m| {
            matches!(m.phase, Phase::Ended { .. })
        })
        .await;
    assert!(matches!(
        ended.phase,
        Phase::Ended {
            reason: EndedReason::Admin,
            report_sent: true,
            ..
        }
    ));
    assert_eq!(ended.expires_in, None);
    h.exits().await;

    // The UI saw every step in order.
    let phases: Vec<&'static str> = h
        .shown
        .lock()
        .unwrap()
        .iter()
        .map(|m| match m.phase {
            Phase::Resolving => "resolving",
            Phase::Consent { .. } => "consent",
            Phase::Claiming => "claiming",
            Phase::Scanning { .. } => "scanning",
            Phase::Sent => "sent",
            Phase::Ended { .. } => "ended",
            _ => "other",
        })
        .fold(Vec::new(), |mut seen, p| {
            if seen.last() != Some(&p) {
                seen.push(p);
            }
            seen
        });
    assert_eq!(
        phases,
        [
            "resolving",
            "consent",
            "claiming",
            "scanning",
            "sent",
            "ended"
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn declining_sends_nothing_and_closes() {
    let server = server().await;
    let (code, file_name) = session(&server, RULES_AND_CHAT);
    let h = harness(&server);
    h.flow.start(Some(&file_name), None);
    h.wait("consent", Duration::from_secs(30), |m| {
        matches!(m.phase, Phase::Consent { .. })
    })
    .await;
    h.flow.consent(false);
    let ended = h.flow.model();
    assert!(matches!(
        ended.phase,
        Phase::Ended {
            reason: EndedReason::Declined,
            report_sent: false,
            ..
        }
    ));
    h.exits().await;
    assert_eq!(
        server.last_state(&code),
        None,
        "never claimed, no heartbeat"
    );
    assert_eq!(server.report_id(&code), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn player_ends_the_check_during_the_scan() {
    let server = server().await;
    let (code, file_name) = session(&server, Capabilities::default());
    let h = harness(&server);
    h.flow.start(Some(&file_name), None);
    h.wait("consent", Duration::from_secs(30), |m| {
        matches!(m.phase, Phase::Consent { .. })
    })
    .await;
    h.flow.consent(true);
    h.wait("scanning", Duration::from_secs(30), |m| {
        matches!(m.phase, Phase::Scanning { .. })
    })
    .await;
    h.flow.end_check();
    let ended = h.flow.model();
    assert!(matches!(
        ended.phase,
        Phase::Ended {
            reason: EndedReason::PlayerStopped,
            ..
        }
    ));
    h.exits().await;
    assert_eq!(
        server.ended(&code).as_deref(),
        Some("PlayerStopped"),
        "the backend was told why"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn entry_screen_takes_a_clipboard_link_and_rejects_garbage() {
    let server = server().await;
    let (_, file_name) = session(&server, Capabilities::default());
    let code = file_name
        .trim_end_matches(".exe")
        .rsplit('_')
        .next()
        .unwrap()
        .to_owned();
    let link = format!("{}/check?spectra_session={code}", server.origin);
    let h = harness(&server);

    h.flow
        .start(Some("spectra.exe"), Some(format!("  {link}\n")));
    assert_eq!(
        h.flow.model().phase,
        Phase::Entry {
            clipboard_link: Some(link.clone()),
            invalid: false
        }
    );
    h.flow.start(
        Some("spectra (1).exe"),
        Some("my password is hunter2".into()),
    );
    assert_eq!(
        h.flow.model().phase,
        Phase::Entry {
            clipboard_link: None,
            invalid: false
        },
        "other clipboard text is ignored and never shown"
    );
    h.flow
        .submit_link("http://not-https.example/check?spectra_session=K7F2QX9A3M");
    assert!(matches!(
        h.flow.model().phase,
        Phase::Entry { invalid: true, .. }
    ));
    h.flow.submit_link(&link);
    h.wait("consent", Duration::from_secs(30), |m| {
        matches!(m.phase, Phase::Consent { .. })
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_code_is_explained_without_retries() {
    let server = server().await;
    let created = server
        .create_session(SessionSpec {
            code_ttl_s: Some(0),
            ..Default::default()
        })
        .unwrap();
    let h = harness(&server);
    h.flow.start(Some(&created.file_name), None);
    let error = h
        .wait("error", Duration::from_secs(30), |m| {
            matches!(m.phase, Phase::Error { .. })
        })
        .await;
    assert!(matches!(
        error.phase,
        Phase::Error {
            error: ErrorKind::SessionUnavailable,
            session_active: false,
            ..
        }
    ));
    h.flow.close();
    h.exits().await;
}

const LIVE: Capabilities = Capabilities {
    live_media: true,
    recording: true,
    identity_challenge: true,
    backend_rules: false,
    chat: true,
};

/// P8 without a window: what the media UI gets, what the admin sees in `/state`,
/// and the SDP going through Rust (the mock's stub media endpoints).
#[tokio::test(flavor = "multi_thread")]
async fn live_media_events_state_and_signalling() {
    let server = server().await;
    let (code, file_name) = session(&server, LIVE);
    let h = harness(&server);
    h.flow.start(Some(&file_name), None);
    h.wait("consent", Duration::from_secs(30), |m| {
        matches!(m.phase, Phase::Consent { .. })
    })
    .await;
    assert!(!h.flow.media_allowed(), "no microphone before consent");
    h.flow.consent(true);
    let model = h
        .wait("media", Duration::from_secs(30), |m| m.media.is_some())
        .await;
    assert!(h.flow.media_allowed());
    // Recording is announced by the session, the code comes with the claim.
    assert!(model.recording);
    assert!(
        model
            .challenge
            .as_deref()
            .is_some_and(|c| c.starts_with("SPX-"))
    );

    // The SDP exchange: Rust carries it with the media token.
    let offer = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n".to_owned();
    let answer = Arc::clone(&h.flow)
        .media_negotiate(MediaKind::Publish, offer)
        .await
        .unwrap();
    assert!(answer.starts_with("v=0"));
    assert!(server.media_log(&code)[0].starts_with("whip s_"));

    // The WebView reports its media: the admin sees it in /state (D42).
    h.flow.media_status(MediaStatus {
        publishing: true,
        listening: false,
        microphone: MicrophoneState::ChatOnly,
        screen: Some(Capture {
            label: "screen:0:0".into(),
            width: 1,
            height: 1,
            seq: 1,
        }),
    });
    let started = std::time::Instant::now();
    loop {
        let media = server.last_state(&code).and_then(|s| s.media);
        if media.is_some_and(|m| m.publishing && m.microphone == Some(MicrophoneState::ChatOnly)) {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "media state not posted"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Control events reach the model.
    let push = |event| server.push_event(&code, event).unwrap();
    push(ControlEvent::RecordingStopped(Empty {}));
    push(ControlEvent::RequestMonitorSwitch(MonitorSwitch {
        target_index: Some(1),
    }));
    push(ControlEvent::ChallengeIssued(ChallengeIssued {
        code: "K7F2QX".into(),
    }));
    push(ControlEvent::IdentityResult(IdentityResult {
        status: IdentityStatus::Confirmed,
    }));
    let model = h
        .wait("events", Duration::from_secs(30), |m| m.identity.is_some())
        .await;
    assert!(!model.recording);
    assert_eq!(model.challenge.as_deref(), Some("K7F2QX"));
    let request = model.media.as_ref().unwrap().monitor_request.unwrap();
    assert_eq!((request.seq, request.target), (1, Some(1)));
    assert!(
        model
            .chat
            .iter()
            .any(|l| l.kind == ChatKind::MonitorRequest && l.text == "2")
    );

    // A new capture answers the request.
    h.flow.media_status(MediaStatus {
        publishing: true,
        listening: true,
        microphone: MicrophoneState::On,
        screen: Some(Capture {
            label: String::new(),
            width: 1,
            height: 1,
            seq: 2,
        }),
    });
    assert!(h.flow.model().media.unwrap().monitor_request.is_none());

    // The code came with the claim: the report says when the window showed it.
    h.wait("report sent", SCAN_TIMEOUT, |m| {
        matches!(m.phase, Phase::Sent)
    })
    .await;
    let report = server.report(&code).unwrap();
    let challenge = &report["identity_binding"]["challenge"];
    assert_eq!(challenge["issued"], true, "{challenge}");
    assert!(challenge["displayed_at"].is_string(), "{challenge}");

    // The end frees the media server's resources.
    h.flow.end_check();
    h.exits().await;
    assert!(
        server
            .media_log(&code)
            .iter()
            .any(|l| l.starts_with("delete whip"))
    );
}
