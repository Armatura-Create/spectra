//! HTTP-level tests: the mock behaves as `spec/PROTOCOL.md` says, and every
//! problem code can be reproduced (P2 acceptance).

#![allow(clippy::unwrap_used, clippy::expect_used)] // test crate: panics are failures

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mock_server::{Config, Running, SessionSpec};
use reqwest::{Method, Response, StatusCode, Url};
use spectra_protocol::common::{Capabilities, ClientInfo};
use spectra_protocol::session::{
    ClaimRequest, ClaimResponse, Consent, ConsentItem, Discovery, SessionInfo, verify_claim,
};
use spectra_protocol::signing::{HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP, SessionKey};
use spectra_protocol::{HEADER_PROTOCOL, PROTOCOL_VERSION};
use tokio_stream::StreamExt;

const ALL: Capabilities = Capabilities {
    live_media: true,
    recording: true,
    identity_challenge: true,
    backend_rules: true,
    chat: true,
};
const SCAN_ONLY: Capabilities = Capabilities {
    live_media: false,
    recording: false,
    identity_challenge: false,
    backend_rules: false,
    chat: false,
};

struct Harness {
    server: Running,
    http: reqwest::Client,
}

async fn harness(config: Config) -> Harness {
    let config = Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        media_origin: Some("https://media.localhost".into()),
        ..config
    };
    let server = mock_server::start(config).await.unwrap();
    let ca = reqwest::Certificate::from_pem(server.ca_pem.as_bytes()).unwrap();
    let http = reqwest::Client::builder()
        .tls_certs_only([ca])
        .build()
        .unwrap();
    Harness { server, http }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// The client side of the protocol, reduced to what the tests need.
struct Player<'a> {
    h: &'a Harness,
    code: String,
    key: SessionKey,
    api: Url,
    claim: Option<ClaimResponse>,
}

impl<'a> Player<'a> {
    async fn new(h: &'a Harness, capabilities: Capabilities) -> Player<'a> {
        let session = h
            .server
            .create_session(SessionSpec {
                capabilities,
                ..Default::default()
            })
            .unwrap();
        let discovery: Discovery = h
            .http
            .get(format!("{}/.well-known/spectra", h.server.origin))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        Player {
            h,
            code: session.code,
            key: SessionKey::generate().unwrap(),
            api: Url::parse(&discovery.api_base).unwrap(),
            claim: None,
        }
    }

    fn url(&self, path: &str) -> Url {
        self.api.join(path).unwrap()
    }

    async fn info(&self) -> Response {
        self.h
            .http
            .get(self.url(&format!("v1/sessions/{}", self.code)))
            .header(HEADER_PROTOCOL, PROTOCOL_VERSION)
            .send()
            .await
            .unwrap()
    }

    fn claim_request(&self, info: &SessionInfo) -> ClaimRequest {
        ClaimRequest {
            client_public_key: self.key.public_key().to_base64(),
            client: ClientInfo {
                version: "0.1.0".into(),
                protocol: PROTOCOL_VERSION.into(),
                git_commit: None,
                binary_sha256: "0".repeat(64),
            },
            consent: Consent {
                accepted_at: "2026-12-18T12:00:00Z".into(),
                items: vec![ConsentItem::SystemScan],
                capabilities: info.capabilities,
                ruleset_sha256: info.ruleset.as_ref().map(|r| r.sha256.clone()),
                media_origin: info.media_origin.clone(),
                probe_count: info.probe_count,
            },
        }
    }

    async fn send_claim(&self, request: &ClaimRequest) -> Response {
        let body = serde_json::to_vec(request).unwrap();
        let url = self.url(&format!("v1/sessions/{}/claim", self.code));
        self.signed(Method::POST, url, body, &[]).await
    }

    /// Discovery → info → claim, checked with the client's own `verify_claim`.
    async fn claimed(mut self) -> Player<'a> {
        let info: SessionInfo = self.info().await.json().await.unwrap();
        info.validate().unwrap();
        let response = self.send_claim(&self.claim_request(&info)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let claim: ClaimResponse = response.json().await.unwrap();
        verify_claim(&info, &self.api, &claim).unwrap();
        self.claim = Some(claim);
        self
    }

    fn session_url(&self, tail: &str) -> Url {
        let id = &self.claim.as_ref().unwrap().session_id;
        self.url(&format!("v1/sessions/{id}/{tail}"))
    }

    fn signed_request(
        &self,
        method: Method,
        url: Url,
        body: Vec<u8>,
        timestamp: i64,
    ) -> reqwest::RequestBuilder {
        let path = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_owned(),
        };
        let sig = self
            .key
            .sign_request(method.as_str(), &path, timestamp, &body)
            .unwrap();
        let mut request = self
            .h
            .http
            .request(method, url)
            .header(HEADER_PROTOCOL, PROTOCOL_VERSION)
            .header(HEADER_TIMESTAMP, sig.timestamp.to_string())
            .header(HEADER_NONCE, sig.nonce)
            .header(HEADER_SIGNATURE, sig.signature)
            .body(body);
        if let Some(claim) = &self.claim {
            request = request.bearer_auth(&claim.session_token);
        }
        request
    }

    async fn signed(
        &self,
        method: Method,
        url: Url,
        body: Vec<u8>,
        headers: &[(&str, &str)],
    ) -> Response {
        let mut request = self.signed_request(method, url, body, now());
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.send().await.unwrap()
    }

    async fn post_json(&self, tail: &str, json: serde_json::Value) -> Response {
        self.signed(
            Method::POST,
            self.session_url(tail),
            serde_json::to_vec(&json).unwrap(),
            &[],
        )
        .await
    }

    fn report_body(&self, report_id: &str, key: &SessionKey) -> Vec<u8> {
        let mut report: serde_json::Value =
            serde_json::from_str(include_str!("../../spec/examples/report.typical.json")).unwrap();
        report["report_id"] = report_id.into();
        report["session_id"] = self.claim.as_ref().unwrap().session_id.clone().into();
        let envelope = key.sign_report(report).unwrap();
        gzip(&serde_json::to_vec(&envelope).unwrap())
    }

    async fn put_report(&self, report_id: &str) -> Response {
        let body = self.report_body(report_id, &self.key);
        self.put_report_body(report_id, body).await
    }

    async fn put_report_body(&self, report_id: &str, body: Vec<u8>) -> Response {
        let headers = [("Idempotency-Key", report_id), ("Content-Encoding", "gzip")];
        self.signed(Method::PUT, self.session_url("report"), body, &headers)
            .await
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// Asserts an RFC 9457 problem with the given status and `code`.
async fn assert_problem(response: Response, status: StatusCode, code: &str) -> serde_json::Value {
    assert_eq!(response.status(), status);
    assert_eq!(
        response.headers()["content-type"].to_str().unwrap(),
        spectra_protocol::problem::CONTENT_TYPE
    );
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["code"], code, "{body}");
    body
}

const REPORT_A: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
const REPORT_B: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

#[tokio::test]
async fn full_session_happy_path() {
    let h = harness(Config::default()).await;
    let p = Player::new(&h, ALL).await.claimed().await;
    let claim = p.claim.as_ref().unwrap();
    assert!(claim.challenge.is_some() && claim.media.is_some() && claim.ruleset.is_some());

    let state = serde_json::json!({"stage": "history", "stage_status": "running", "percent": 40});
    assert_eq!(
        p.post_json("state", state).await.status(),
        StatusCode::NO_CONTENT
    );

    assert_eq!(p.put_report(REPORT_A).await.status(), StatusCode::CREATED);
    assert_eq!(
        p.put_report(REPORT_A).await.status(),
        StatusCode::OK,
        "idempotent retry"
    );
    assert_problem(
        p.put_report(REPORT_B).await,
        StatusCode::CONFLICT,
        "report_conflict",
    )
    .await;

    let chat = serde_json::json!({"client_msg_id": "m-1", "text": "микрофон не работает"});
    assert_eq!(
        p.post_json("chat", chat.clone()).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        p.post_json("chat", chat).await.status(),
        StatusCode::NO_CONTENT,
        "dedup"
    );

    let inspected: serde_json::Value = h
        .http
        .get(format!("{}/mock/sessions/{}", h.server.origin, p.code))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inspected["report_id"], REPORT_A);
    assert_eq!(inspected["chats"].as_array().unwrap().len(), 1);
    assert_eq!(inspected["last_state"]["percent"], 40);
    // The admin page reads the stored report, findings included.
    let report: serde_json::Value = h
        .http
        .get(format!(
            "{}/mock/sessions/{}/report",
            h.server.origin, p.code
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(report["report_id"], REPORT_A);
    assert!(report["findings"].is_array());

    let end = serde_json::json!({"reason": "player_stopped"});
    assert_eq!(
        p.post_json("end", end).await.status(),
        StatusCode::NO_CONTENT
    );
    let after = serde_json::json!({"stage": "upload", "stage_status": "done", "percent": 100});
    assert_problem(
        p.post_json("state", after).await,
        StatusCode::GONE,
        "session_expired",
    )
    .await;
}

#[tokio::test]
async fn issued_file_name_and_link_parse_with_the_client_parser() {
    use spectra_protocol::session_source::SessionSource;
    let h = harness(Config::default()).await;
    let created = h.server.create_session(SessionSpec::default()).unwrap();
    for source in [
        SessionSource::from_file_name(&created.file_name).unwrap(),
        SessionSource::from_link(&created.link).unwrap(),
    ] {
        assert_eq!(source.origin(), h.server.origin);
        assert_eq!(source.code(), created.code);
    }
}

#[tokio::test]
async fn session_not_found() {
    let h = harness(Config::default()).await;
    let mut p = Player::new(&h, SCAN_ONLY).await;
    p.code = "0000000000ZZ".into();
    assert_problem(p.info().await, StatusCode::NOT_FOUND, "session_not_found").await;
}

#[tokio::test]
async fn session_expired() {
    let h = harness(Config::default()).await;
    let session = h
        .server
        .create_session(SessionSpec {
            code_ttl_s: Some(0),
            ..Default::default()
        })
        .unwrap();
    let mut p = Player::new(&h, SCAN_ONLY).await;
    p.code = session.code;
    assert_problem(p.info().await, StatusCode::GONE, "session_expired").await;
}

/// The code deadline and the session deadline are independent (PROTOCOL §5).
#[tokio::test]
async fn claimed_session_outlives_its_code_and_ends_on_its_own_deadline() {
    let h = harness(Config::default()).await;
    let state = || serde_json::json!({"stage": "history", "stage_status": "running", "percent": 1});
    // Generous limits: on a busy CI runner discovery, info and claim took more
    // than a second, and a 1 s code expired before the claim.
    for (code_ttl, duration, expect) in [(4, 60, StatusCode::NO_CONTENT), (60, 2, StatusCode::GONE)]
    {
        let created = tokio::time::Instant::now();
        let session = h
            .server
            .create_session(SessionSpec {
                code_ttl_s: Some(code_ttl),
                max_duration_s: Some(duration),
                ..Default::default()
            })
            .unwrap();
        let mut p = Player::new(&h, SCAN_ONLY).await;
        p.code = session.code;
        let p = p.claimed().await;
        // Past the shorter limit: the code's (from creation) or the session's
        // (from claim), plus a second for limits kept in whole seconds.
        let past = if code_ttl < duration {
            created + Duration::from_secs(u64::from(code_ttl))
        } else {
            tokio::time::Instant::now() + Duration::from_secs(u64::from(duration))
        };
        tokio::time::sleep_until(past + Duration::from_millis(1100)).await;
        assert_eq!(
            p.post_json("state", state()).await.status(),
            expect,
            "code_ttl={code_ttl} duration={duration}"
        );
    }
}

#[tokio::test]
async fn session_consumed() {
    let h = harness(Config::default()).await;
    let p = Player::new(&h, SCAN_ONLY).await;
    let info: SessionInfo = p.info().await.json().await.unwrap();
    let request = p.claim_request(&info);
    let first: ClaimResponse = p.send_claim(&request).await.json().await.unwrap();
    // The same key retrying after a lost response gets the original response.
    let again: ClaimResponse = p.send_claim(&request).await.json().await.unwrap();
    assert_eq!(again.session_token, first.session_token);
    // Any other key: consumed.
    let mut other = Player::new(&h, SCAN_ONLY).await;
    other.code = p.code.clone();
    let foreign = other.claim_request(&info);
    assert_problem(
        other.send_claim(&foreign).await,
        StatusCode::CONFLICT,
        "session_consumed",
    )
    .await;
    assert_problem(p.info().await, StatusCode::CONFLICT, "session_consumed").await;
}

#[tokio::test]
async fn protocol_unsupported() {
    let h = harness(Config {
        protocol_versions: vec!["2.0".into()],
        ..Config::default()
    })
    .await;
    let p = Player::new(&h, SCAN_ONLY).await;
    let body = assert_problem(
        p.info().await,
        StatusCode::UPGRADE_REQUIRED,
        "protocol_unsupported",
    )
    .await;
    assert!(body["releases_url"].is_string() && body["min_client_version"].is_string());
}

#[tokio::test]
async fn signature_invalid() {
    let h = harness(Config::default()).await;
    let p = Player::new(&h, SCAN_ONLY).await.claimed().await;

    // Signed body differs from the body sent.
    let url = p.session_url("state");
    let request = p.signed_request(Method::POST, url.clone(), b"{\"a\":1}".to_vec(), now());
    let tampered = request.body(r#"{"stage":"history","stage_status":"running","percent":1}"#);
    assert_problem(
        tampered.send().await.unwrap(),
        StatusCode::UNAUTHORIZED,
        "signature_invalid",
    )
    .await;

    // Correct signature, but outside the ±60 s window.
    let state = br#"{"stage":"history","stage_status":"running","percent":1}"#.to_vec();
    let stale = p.signed_request(Method::POST, url.clone(), state.clone(), now() - 120);
    assert_problem(
        stale.send().await.unwrap(),
        StatusCode::UNAUTHORIZED,
        "signature_invalid",
    )
    .await;

    // Report signed by a different key than the one registered at claim.
    let foreign = p.report_body(REPORT_A, &SessionKey::generate().unwrap());
    assert_problem(
        p.put_report_body(REPORT_A, foreign).await,
        StatusCode::UNAUTHORIZED,
        "signature_invalid",
    )
    .await;
}

#[tokio::test]
async fn replay_detected() {
    let h = harness(Config::default()).await;
    let p = Player::new(&h, SCAN_ONLY).await.claimed().await;
    let state = br#"{"stage":"history","stage_status":"running","percent":1}"#.to_vec();
    let request = p.signed_request(Method::POST, p.session_url("state"), state, now());
    let replay = request.try_clone().unwrap();
    assert_eq!(
        request.send().await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    assert_problem(
        replay.send().await.unwrap(),
        StatusCode::UNAUTHORIZED,
        "replay_detected",
    )
    .await;
}

#[tokio::test]
async fn rate_limited() {
    let h = harness(Config {
        lookups_per_minute: 2,
        ..Config::default()
    })
    .await;
    let p = Player::new(&h, SCAN_ONLY).await;
    assert_eq!(p.info().await.status(), StatusCode::OK);
    assert_eq!(p.info().await.status(), StatusCode::OK);
    let response = p.info().await;
    assert!(response.headers().contains_key("retry-after"));
    assert_problem(response, StatusCode::TOO_MANY_REQUESTS, "rate_limited").await;
}

#[tokio::test]
async fn report_too_large() {
    let h = harness(Config {
        report_limit_bytes: 200,
        ..Config::default()
    })
    .await;
    let p = Player::new(&h, SCAN_ONLY).await.claimed().await;
    assert_problem(
        p.put_report(REPORT_A).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "report_too_large",
    )
    .await;
}

#[tokio::test]
async fn capability_unavailable() {
    let h = harness(Config::default()).await;
    let p = Player::new(&h, SCAN_ONLY).await.claimed().await;
    let chat = serde_json::json!({"client_msg_id": "m-1", "text": "hi"});
    assert_problem(
        p.post_json("chat", chat).await,
        StatusCode::CONFLICT,
        "capability_unavailable",
    )
    .await;
}

#[tokio::test]
async fn invalid_request() {
    let h = harness(Config::default()).await;
    let p = Player::new(&h, SCAN_ONLY).await.claimed().await;
    let bad = serde_json::json!({"stage": "nowhere"});
    assert_problem(
        p.post_json("state", bad).await,
        StatusCode::BAD_REQUEST,
        "invalid_request",
    )
    .await;

    let not_gzip = p
        .signed(
            Method::PUT,
            p.session_url("report"),
            b"{}".to_vec(),
            &[("Idempotency-Key", REPORT_A)],
        )
        .await;
    assert_problem(not_gzip, StatusCode::BAD_REQUEST, "invalid_request").await;
}

#[tokio::test]
async fn consent_mismatch() {
    let h = harness(Config::default()).await;
    let p = Player::new(&h, ALL).await;
    let info: SessionInfo = p.info().await.json().await.unwrap();
    let mut request = p.claim_request(&info);
    request.consent.probe_count += 1;
    assert_problem(
        p.send_claim(&request).await,
        StatusCode::BAD_REQUEST,
        "consent_mismatch",
    )
    .await;
}

#[tokio::test]
async fn flaky_5xx() {
    let h = harness(Config {
        flaky_5xx: 1.0,
        ..Config::default()
    })
    .await;
    let response = h
        .http
        .get(format!("{}/.well-known/spectra", h.server.origin))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Reads the SSE stream until `needle` appears (or panics after 5 s).
async fn read_until(response: Response, needle: &str) -> String {
    let mut stream = response.bytes_stream();
    let mut text = String::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(chunk) = stream.next().await {
            text.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
            if text.contains(needle) {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("`{needle}` not received; got {text:?}"));
    text
}

#[tokio::test]
async fn control_events_live_and_replay() {
    let h = harness(Config {
        ping_interval: Duration::from_millis(200),
        ..Config::default()
    })
    .await;
    let p = Player::new(&h, ALL).await.claimed().await;
    let control_url = Url::parse(&p.claim.as_ref().unwrap().control_url).unwrap();

    let stream = p
        .signed(Method::GET, control_url.clone(), Vec::new(), &[])
        .await;
    assert_eq!(stream.status(), StatusCode::OK);
    let push = |event: serde_json::Value| {
        h.http
            .post(format!(
                "{}/mock/sessions/{}/events",
                h.server.origin, p.code
            ))
            .json(&event)
            .send()
    };
    push(serde_json::json!({"event": "admin_joined", "data": {"display_name": "Alex"}}))
        .await
        .unwrap();
    let text = read_until(stream, "Alex").await;
    assert!(
        text.contains("event: admin_joined") && text.contains("id: 1"),
        "{text}"
    );

    push(serde_json::json!({"event": "recording_started", "data": {}}))
        .await
        .unwrap();
    // Reconnect after event 1: only event 2 is replayed.
    let resumed = p
        .signed(
            Method::GET,
            control_url,
            Vec::new(),
            &[("Last-Event-ID", "1")],
        )
        .await;
    let text = read_until(resumed, "event: ping").await;
    assert!(
        text.contains("recording_started") && !text.contains("admin_joined"),
        "{text}"
    );
}
