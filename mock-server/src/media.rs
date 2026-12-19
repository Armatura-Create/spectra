//! WHIP/WHEP for `live_media` sessions on the mock's own origin (`/media/*`).
//!
//! Without `media_upstream` the mock answers with a stub SDP: enough to test the
//! client's signalling (media token, `Location`, `DELETE`). With an upstream (a
//! local MediaMTX, `http://127.0.0.1:8889`) it relays the exchange, so a real
//! client and the test admin page (`/mock/admin`) see and hear each other.
//!
//! Paths on the media server: the player publishes to `<session_id>`, the admin
//! to `<session_id>-admin`.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};

use crate::auth::bearer_matches;
use crate::state::{AppState, Session, Store, random_token};

type St = State<Arc<AppState>>;

/// What the stub answers: a syntactically minimal SDP.
const STUB_ANSWER: &str = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=SPECTRA mock\r\nt=0 0\r\n";
const MAX_SDP_BYTES: usize = 64 * 1024;
const ADMIN_PAGE: &str = include_str!("../static/admin.html");
/// The page's scripts, in load order.
const ADMIN_SCRIPTS: [(&str, &str); 3] = [
    (
        "/mock/admin-i18n.js",
        include_str!("../static/admin-i18n.js"),
    ),
    (
        "/mock/admin-report.js",
        include_str!("../static/admin-report.js"),
    ),
    ("/mock/admin.js", include_str!("../static/admin.js")),
];

/// The contract side: what the client talks to, with the media token.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/media/whip/{path}", post(whip))
        .route("/media/whep/{path}", post(whep))
        .route("/media/resource/{*rest}", delete(hangup))
        .with_state(state)
}

/// The admin side (`/mock/*`, no authentication): the test admin page.
pub fn admin_router(state: Arc<AppState>) -> Router {
    let mut router = Router::new().route("/mock/admin", get(|| async { Html(ADMIN_PAGE) }));
    for (path, script) in ADMIN_SCRIPTS {
        router = router.route(
            path,
            get(move || async move { ([(header::CONTENT_TYPE, "text/javascript")], script) }),
        );
    }
    router
        .route("/mock/media/{kind}/{path}", post(admin_negotiate))
        .route("/mock/media/resource/{*rest}", delete(admin_hangup))
        .with_state(state)
}

fn text(status: StatusCode, message: &str) -> Response {
    (status, message.to_owned()).into_response()
}

/// The claimed, live session behind a media path, if `headers` carry its token.
fn authorized<'a>(
    store: &'a mut Store,
    path: &str,
    headers: &HeaderMap,
) -> Option<&'a mut Session> {
    let id = path.strip_suffix("-admin").unwrap_or(path);
    let session = store.by_id(id)?;
    if session.ended.is_some() || session.is_expired() {
        return None;
    }
    let token = session
        .claimed
        .as_ref()?
        .response
        .media
        .as_ref()?
        .media_token
        .clone();
    bearer_matches(headers, &token).then_some(session)
}

async fn whip(st: St, Path(path): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    negotiate(st, "whip", path, headers, body).await
}

async fn whep(st: St, Path(path): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    negotiate(st, "whep", path, headers, body).await
}

async fn negotiate(
    State(st): St,
    kind: &'static str,
    path: String,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // The player publishes to its own path and listens to the admin's.
    let id_path = match kind {
        "whep" if !path.ends_with("-admin") => {
            return text(StatusCode::NOT_FOUND, "no such stream");
        }
        "whip" if path.ends_with("-admin") => {
            return text(StatusCode::FORBIDDEN, "not your stream");
        }
        _ => path.clone(),
    };
    let is_sdp = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/sdp"));
    if !is_sdp || body.len() > MAX_SDP_BYTES || !body.starts_with(b"v=0") {
        return text(StatusCode::BAD_REQUEST, "expected an SDP offer");
    }
    {
        let mut store = st.lock();
        let Some(session) = authorized(&mut store, &id_path, &headers) else {
            return text(StatusCode::UNAUTHORIZED, "media token rejected");
        };
        session.media_log.push(format!("{kind} {path}"));
        if st.config.media_upstream.is_none() {
            let resource = format!("/media/resource/stub/{path}/{}", random_token("r"));
            session.media_resources.insert(resource.clone(), kind);
            return sdp_response(StatusCode::CREATED, STUB_ANSWER.into(), Some(resource));
        }
    }
    relay(&st, kind, &path, body, "/media/resource/up").await
}

async fn hangup(State(st): St, Path(rest): Path<String>, headers: HeaderMap) -> Response {
    // `stub/<path>/<id>` or `up/<path>/<kind>/<id>` (MediaMTX's own Location).
    let mut parts = rest.splitn(2, '/');
    let (Some(mode), Some(tail)) = (parts.next(), parts.next()) else {
        return text(StatusCode::NOT_FOUND, "no such resource");
    };
    let path = tail.split('/').next().unwrap_or_default().to_owned();
    {
        let mut store = st.lock();
        let Some(session) = authorized(&mut store, &path, &headers) else {
            return text(StatusCode::UNAUTHORIZED, "media token rejected");
        };
        if mode == "stub" {
            let resource = format!("/media/resource/{rest}");
            return match session.media_resources.remove(&resource) {
                Some(kind) => {
                    session.media_log.push(format!("delete {kind} {path}"));
                    StatusCode::OK.into_response()
                }
                None => text(StatusCode::NOT_FOUND, "no such resource"),
            };
        }
        session.media_log.push(format!("delete {path}"));
    }
    relay_delete(&st, tail).await
}

async fn admin_negotiate(
    State(st): St,
    Path((kind, path)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let kind = match kind.as_str() {
        "whip" => "whip",
        "whep" => "whep",
        _ => return text(StatusCode::NOT_FOUND, "whip or whep"),
    };
    if st.config.media_upstream.is_none() {
        return text(
            StatusCode::SERVICE_UNAVAILABLE,
            "start the mock with --media-upstream (a local MediaMTX)",
        );
    }
    relay(&st, kind, &path, body, "/mock/media/resource").await
}

async fn admin_hangup(State(st): St, Path(rest): Path<String>) -> Response {
    relay_delete(&st, &rest).await
}

fn sdp_response(status: StatusCode, sdp: String, location: Option<String>) -> Response {
    let mut response = (status, [(header::CONTENT_TYPE, "application/sdp")], sdp).into_response();
    if let Some(value) = location.and_then(|l| HeaderValue::from_str(&l).ok()) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

/// POST `<upstream>/<path>/<kind>`; the upstream's `Location` gets `prefix`.
async fn relay(st: &AppState, kind: &str, path: &str, body: Bytes, prefix: &str) -> Response {
    let Some(upstream) = &st.config.media_upstream else {
        return text(StatusCode::SERVICE_UNAVAILABLE, "no media upstream");
    };
    if path.contains('/') || path.contains("..") {
        return text(StatusCode::BAD_REQUEST, "bad path");
    }
    let url = format!("{}/{path}/{kind}", upstream.trim_end_matches('/'));
    let response = match st
        .http
        .post(url)
        .header(header::CONTENT_TYPE, "application/sdp")
        .body(body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(e) => return text(StatusCode::BAD_GATEWAY, &format!("media server: {e}")),
    };
    let status =
        StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .filter(|l| l.starts_with('/'))
        .map(|l| format!("{prefix}{l}"));
    match response.text().await {
        Ok(sdp) if status.is_success() => sdp_response(status, sdp, location),
        Ok(message) => text(status, &message),
        Err(e) => text(StatusCode::BAD_GATEWAY, &format!("media server: {e}")),
    }
}

async fn relay_delete(st: &AppState, tail: &str) -> Response {
    let Some(upstream) = &st.config.media_upstream else {
        return text(StatusCode::NOT_FOUND, "no such resource");
    };
    if tail.contains("..") {
        return text(StatusCode::BAD_REQUEST, "bad path");
    }
    let url = format!("{}/{tail}", upstream.trim_end_matches('/'));
    match st.http.delete(url).send().await {
        Ok(response) => StatusCode::from_u16(response.status().as_u16())
            .unwrap_or(StatusCode::BAD_GATEWAY)
            .into_response(),
        Err(e) => text(StatusCode::BAD_GATEWAY, &format!("media server: {e}")),
    }
}
