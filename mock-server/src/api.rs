//! Contract endpoints (`spec/openapi.yaml`).

use std::convert::Infallible;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, OriginalUri, Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::de::DeserializeOwned;
use spectra_protocol::HEADER_PROTOCOL;
use spectra_protocol::events::{ControlEvent, Empty};
use spectra_protocol::jcs;
use spectra_protocol::problem::ProblemCode;
use spectra_protocol::report::Report;
use spectra_protocol::session::{
    Challenge, ClaimRequest, ClaimResponse, DISCOVERY_PATH, Discovery, EndRequest, MAX_CHAT_CHARS,
    MediaConfig, PlayerChatMessage, StateUpdate,
};
use spectra_protocol::signing::{PublicKey, ReportEnvelope, sha256_hex};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::{BroadcastStream, IntervalStream};

use crate::auth::{ApiError, ApiResult, bearer_matches, invalid, verify_signed};
use crate::state::{
    AppState, Claimed, Session, StoredReport, random_bytes, random_token, random_unit, rfc3339,
};

type St = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    // Room for an oversized report so that *we* answer 413 with a problem body.
    let report_body_limit = state
        .config
        .report_limit_bytes
        .saturating_mul(2)
        .max(1024 * 1024);
    let api = Router::new()
        .route("/v1/sessions/{key}", get(session_info))
        .route("/v1/sessions/{key}/claim", post(claim))
        .route("/v1/sessions/{key}/events", get(events))
        .route("/v1/sessions/{key}/state", post(post_state))
        .route(
            "/v1/sessions/{key}/report",
            put(put_report).layer(DefaultBodyLimit::max(report_body_limit)),
        )
        .route("/v1/sessions/{key}/end", post(end))
        .route("/v1/sessions/{key}/chat", post(chat))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_protocol,
        ));

    Router::new()
        .route(DISCOVERY_PATH, get(discovery))
        .nest("/spectra-api", api)
        .layer(middleware::from_fn_with_state(state.clone(), flaky))
        .with_state(state)
}

/// `--flaky-5xx`: random 503s on every contract request (clients must retry).
async fn flaky(State(st): St, request: Request, next: Next) -> Response {
    if let Some(target) = &st.config.redirect_to {
        return (
            StatusCode::TEMPORARY_REDIRECT,
            [(axum::http::header::LOCATION, target.clone())],
        )
            .into_response();
    }
    if st.config.flaky_5xx > 0.0 && random_unit() < st.config.flaky_5xx {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    next.run(request).await
}

/// Every API request must speak a MAJOR version we advertise (PROTOCOL §4).
async fn require_protocol(State(st): St, request: Request, next: Next) -> Response {
    let major = |v: &str| v.split('.').next().map(str::to_owned);
    let sent = request
        .headers()
        .get(HEADER_PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let Some(sent) = sent else {
        return invalid(format!("missing {HEADER_PROTOCOL} header")).into_response();
    };
    if !st
        .config
        .protocol_versions
        .iter()
        .any(|v| major(v) == major(&sent))
    {
        let mut error = ApiError::new(
            ProblemCode::ProtocolUnsupported,
            "Client protocol is not supported",
        )
        .detail(format!("backend speaks {:?}", st.config.protocol_versions));
        error.problem.min_client_version = Some("0.1.0".into());
        error.problem.releases_url = Some(RELEASES_URL.into());
        return error.into_response();
    }
    next.run(request).await
}

const RELEASES_URL: &str = "https://example.invalid/spectra/releases";

async fn discovery(State(st): St) -> Json<Discovery> {
    Json(Discovery {
        api_base: st.api_base.clone(),
        protocol_versions: st.config.protocol_versions.clone(),
        min_client_version: "0.1.0".into(),
        releases_url: RELEASES_URL.into(),
    })
}

fn not_found() -> ApiError {
    ApiError::new(ProblemCode::SessionNotFound, "Session not found")
}

fn expired() -> ApiError {
    ApiError::new(ProblemCode::SessionExpired, "Session expired or ended")
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    serde_json::from_slice(body).map_err(|e| invalid(e.to_string()))
}

async fn session_info(
    State(st): St,
    Path(code): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<Response> {
    let mut store = st.lock();
    if !store.allow_lookup(peer.ip(), st.config.lookups_per_minute) {
        let mut error = ApiError::new(ProblemCode::RateLimited, "Too many session lookups");
        error.retry_after = Some(60);
        return Err(error);
    }
    let session = store.sessions.get(&code).ok_or_else(not_found)?;
    if session.is_expired() {
        return Err(expired());
    }
    if session.claimed.is_some() {
        return Err(ApiError::new(
            ProblemCode::SessionConsumed,
            "Session code already used",
        ));
    }
    let mut info = session.info.clone();
    info.server_time = st.now();
    Ok(Json(info).into_response())
}

async fn claim(
    State(st): St,
    Path(code): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<ClaimResponse>> {
    let request: ClaimRequest = parse(&body)?;
    let key =
        PublicKey::from_base64(&request.client_public_key).map_err(|e| invalid(e.to_string()))?;
    let path = uri.path_and_query().map_or(uri.path(), |p| p.as_str());

    let mut store = st.lock();
    let session = store.sessions.get_mut(&code).ok_or_else(not_found)?;
    if session.is_expired() {
        return Err(expired());
    }
    if let Some(claimed) = session.claimed.as_mut() {
        // Idempotent for the same key: the client may retry after losing the response.
        if claimed.key != key {
            return Err(ApiError::new(
                ProblemCode::SessionConsumed,
                "Session code already used",
            ));
        }
        verify_signed(
            &headers,
            "POST",
            path,
            &body,
            &key,
            &mut claimed.nonces,
            st.now(),
        )?;
        let mut response = claimed.response.clone();
        response.server_time = st.now();
        return Ok(Json(response));
    }
    // Proof of possession: signed with the key being registered.
    verify_signed(
        &headers,
        "POST",
        path,
        &body,
        &key,
        &mut session.claim_nonces,
        st.now(),
    )?;
    check_consent(&request, session)?;

    let session_id = format!("s_{}", sha256_hex(&random_bytes::<16>())[..16].to_owned());
    let session_expires = st.now() + i64::from(session.info.max_duration_s);
    let token = random_token("st");
    let info = &session.info;
    let response = ClaimResponse {
        session_id: session_id.clone(),
        session_token: token.clone(),
        server_time: st.now(),
        expires_at: rfc3339(session_expires),
        control_url: format!("{}v1/sessions/{session_id}/events", st.api_base),
        capabilities: info.capabilities,
        media: info.media_origin.as_ref().map(|origin| MediaConfig {
            whip_url: format!("{origin}/whip/{session_id}"),
            whep_url: format!("{origin}/whep/{session_id}-admin"),
            media_token: random_token("mt"),
            ice_servers: Vec::new(),
        }),
        ruleset: tampered(session.ruleset_json.clone(), st.config.tamper_claim),
        challenge: info.capabilities.identity_challenge.then(|| Challenge {
            code: format!(
                "SPX-{:04}",
                u16::from_le_bytes(random_bytes::<2>()) % 10_000
            ),
        }),
    };
    session.claimed = Some(Claimed {
        session_id: session_id.clone(),
        expires_unix: session_expires,
        token,
        key,
        nonces: std::mem::take(&mut session.claim_nonces),
        response: response.clone(),
    });
    store.ids.insert(session_id, code);
    Ok(Json(response))
}

/// `--tamper-claim`: ship one more probe than the player agreed to.
fn tampered(ruleset: Option<serde_json::Value>, tamper: bool) -> Option<serde_json::Value> {
    let mut ruleset = ruleset?;
    if tamper {
        if let Some(probes) = ruleset["probes"].as_array_mut() {
            probes.push(serde_json::json!({
                "id": "sneaky", "kind": "file", "path": "%USERPROFILE%\\Documents\\x.txt", "collect": ["exists"]
            }));
        }
    }
    Some(ruleset)
}

/// The backend side of the consent binding (PROTOCOL §5).
fn check_consent(request: &ClaimRequest, session: &Session) -> ApiResult<()> {
    let consent = &request.consent;
    let info = &session.info;
    let mismatch = |field: &str| {
        ApiError::new(
            ProblemCode::ConsentMismatch,
            "Consent does not match the session",
        )
        .detail(format!("{field} differs"))
    };
    if consent.capabilities != info.capabilities {
        return Err(mismatch("capabilities"));
    }
    if consent.ruleset_sha256 != info.ruleset.as_ref().map(|r| r.sha256.clone()) {
        return Err(mismatch("ruleset_sha256"));
    }
    if consent.media_origin != info.media_origin {
        return Err(mismatch("media_origin"));
    }
    if consent.probe_count != info.probe_count {
        return Err(mismatch("probe_count"));
    }
    Ok(())
}

/// Authenticates a signed request for an active session and runs `f` under the lock.
fn with_session<R>(
    st: &AppState,
    session_id: &str,
    headers: &HeaderMap,
    method: &str,
    uri: &axum::http::Uri,
    body: &[u8],
    f: impl FnOnce(&mut Session, &Claimed) -> ApiResult<R>,
) -> ApiResult<R> {
    let now = st.now();
    let mut store = st.lock();
    let session = store.by_id(session_id).ok_or_else(not_found)?;
    if session.is_expired() || session.ended.is_some() {
        return Err(expired());
    }
    let mut claimed = session.claimed.take().ok_or_else(not_found)?;
    let path = uri.path_and_query().map_or(uri.path(), |p| p.as_str());
    let result = if bearer_matches(headers, &claimed.token) {
        verify_signed(
            headers,
            method,
            path,
            body,
            &claimed.key,
            &mut claimed.nonces,
            now,
        )
        .and_then(|()| f(session, &claimed))
    } else {
        Err(ApiError::new(
            ProblemCode::SignatureInvalid,
            "Missing or wrong session token",
        ))
    };
    session.claimed = Some(claimed);
    result
}

async fn post_state(
    State(st): St,
    Path(id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    with_session(&st, &id, &headers, "POST", &uri, &body, |session, _| {
        session.last_state = Some(parse::<StateUpdate>(&body)?);
        Ok(StatusCode::NO_CONTENT)
    })
}

async fn end(
    State(st): St,
    Path(id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    with_session(&st, &id, &headers, "POST", &uri, &body, |session, _| {
        let request: EndRequest = parse(&body)?;
        session.ended = Some(format!("{:?}", request.reason));
        Ok(StatusCode::NO_CONTENT)
    })
}

async fn chat(
    State(st): St,
    Path(id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    with_session(&st, &id, &headers, "POST", &uri, &body, |session, _| {
        if !session.info.capabilities.chat {
            return Err(ApiError::new(
                ProblemCode::CapabilityUnavailable,
                "Chat is not enabled",
            ));
        }
        let message: PlayerChatMessage = parse(&body)?;
        let chars = message.text.chars().count();
        if chars == 0 || chars > MAX_CHAT_CHARS {
            return Err(invalid("text must be 1..=1000 characters"));
        }
        if session.chat_ids.insert(message.client_msg_id) {
            session.chats.push(message.text);
        }
        Ok(StatusCode::NO_CONTENT)
    })
}

async fn put_report(
    State(st): St,
    Path(id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let limit = st.config.report_limit_bytes;
    let out_dir = st.config.out_dir.clone();
    with_session(
        &st,
        &id,
        &headers,
        "PUT",
        &uri,
        &body,
        |session, claimed| {
            if body.len() > limit {
                return Err(
                    ApiError::new(ProblemCode::ReportTooLarge, "Report too large")
                        .detail(format!("limit is {limit} bytes compressed")),
                );
            }
            let gzip = headers
                .get("content-encoding")
                .and_then(|v| v.to_str().ok())
                == Some("gzip");
            if !gzip {
                return Err(invalid("Content-Encoding: gzip is required"));
            }
            // Cap decompression too (gzip bombs).
            let cap = limit.saturating_mul(16) as u64;
            let mut json = Vec::new();
            flate2::read::GzDecoder::new(&body[..])
                .take(cap + 1)
                .read_to_end(&mut json)
                .map_err(|e| invalid(format!("bad gzip: {e}")))?;
            if json.len() as u64 > cap {
                return Err(ApiError::new(
                    ProblemCode::ReportTooLarge,
                    "Report too large when decompressed",
                ));
            }

            let envelope: ReportEnvelope = parse(&json)?;
            envelope.verify(&claimed.key).map_err(|e| {
                ApiError::new(ProblemCode::SignatureInvalid, "Report signature invalid")
                    .detail(e.to_string())
            })?;
            let report: Report = serde_json::from_value(envelope.report.clone())
                .map_err(|e| invalid(e.to_string()))?;
            let idempotency_key = headers.get("idempotency-key").and_then(|v| v.to_str().ok());
            if idempotency_key != Some(report.report_id.as_str()) {
                return Err(invalid("Idempotency-Key must equal report.report_id"));
            }
            if report.session_id != claimed.session_id {
                return Err(invalid("report.session_id does not match the session"));
            }
            let canonical =
                jcs::canonicalize(&envelope.report).map_err(|e| invalid(e.to_string()))?;
            let sha256 = sha256_hex(&canonical);

            match &session.report {
                Some(stored) if stored.report_id == report.report_id && stored.sha256 == sha256 => {
                    return Ok(StatusCode::OK);
                }
                Some(_) => {
                    return Err(ApiError::new(
                        ProblemCode::ReportConflict,
                        "Another report is already stored",
                    ));
                }
                None => {}
            }
            if let Some(dir) = out_dir {
                let dir = dir.join("reports").join(&claimed.session_id);
                let pretty = serde_json::to_vec_pretty(&envelope).unwrap_or_default();
                // ponytail: blocking write inside the handler; fine for a local mock.
                std::fs::create_dir_all(&dir)
                    .and_then(|()| {
                        std::fs::write(dir.join(format!("{}.json", report.report_id)), pretty)
                    })
                    .map_err(|e| {
                        ApiError::new(ProblemCode::Unknown, "Cannot store report")
                            .detail(e.to_string())
                    })?;
            }
            session.report = Some(StoredReport {
                report_id: report.report_id,
                sha256,
                report: envelope.report,
            });
            Ok(StatusCode::CREATED)
        },
    )
}

async fn events(
    State(st): St,
    Path(id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let last_seen: u64 = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    // Replay and subscribe under one lock: no event can fall in between.
    let (replay, receiver) = with_session(&st, &id, &headers, "GET", &uri, b"", |session, _| {
        let replay: Vec<_> = session
            .events
            .iter()
            .filter(|(n, _)| *n > last_seen)
            .cloned()
            .collect();
        Ok((replay, session.events_tx.subscribe()))
    })?;

    let live = BroadcastStream::new(receiver).filter_map(Result::ok);
    let events = tokio_stream::iter(replay)
        .chain(live)
        .map(|(n, event)| sse_event(Some(n), &event));
    let pings = IntervalStream::new(tokio::time::interval(st.config.ping_interval))
        .map(|_| sse_event(None, &ControlEvent::Ping(Empty {})));
    let stream = events.merge(pings).map(Ok::<_, Infallible>);
    Ok(Sse::new(stream).into_response())
}

fn sse_event(id: Option<u64>, event: &ControlEvent) -> Event {
    let value = serde_json::to_value(event).unwrap_or_default();
    let name = value["event"].as_str().unwrap_or("ping").to_owned();
    let event = Event::default().event(name).data(value["data"].to_string());
    match id {
        Some(n) => event.id(n.to_string()),
        None => event,
    }
}
