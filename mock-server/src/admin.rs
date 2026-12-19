//! `/mock/*` — what an admin panel would do, for tests and manual runs.
//! Not part of the contract; unauthenticated, so bind the mock to localhost only.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use spectra_protocol::events::ControlEvent;
use spectra_protocol::session::StateUpdate;

use crate::state::{AppState, CreatedSession, SessionSpec};

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/mock/sessions", post(create))
        .route("/mock/sessions/{code}", get(inspect))
        .route("/mock/sessions/{code}/events", post(push_event))
        .route("/mock/sessions/{code}/report", get(report))
        .with_state(state)
}

async fn create(
    State(st): State<Arc<AppState>>,
    Json(spec): Json<SessionSpec>,
) -> Result<Json<CreatedSession>, (StatusCode, String)> {
    st.create_session(spec)
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

#[derive(Serialize)]
struct Inspection {
    claimed_session_id: Option<String>,
    expired: bool,
    ended: Option<String>,
    last_state: Option<StateUpdate>,
    report_id: Option<String>,
    chats: Vec<String>,
    events_sent: usize,
}

async fn inspect(
    State(st): State<Arc<AppState>>,
    Path(code): Path<String>,
) -> Result<Json<Inspection>, StatusCode> {
    let store = st.lock();
    let s = store.sessions.get(&code).ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(Inspection {
        claimed_session_id: s.claimed.as_ref().map(|c| c.session_id.clone()),
        expired: s.is_expired(),
        ended: s.ended.clone(),
        last_state: s.last_state.clone(),
        report_id: s.report.as_ref().map(|r| r.report_id.clone()),
        chats: s.chats.clone(),
        events_sent: s.events.len(),
    }))
}

/// The stored report exactly as received (signature verified): what an admin
/// panel would show, findings with severity and confidence included.
async fn report(
    State(st): State<Arc<AppState>>,
    Path(code): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let store = st.lock();
    let session = store.sessions.get(&code).ok_or(StatusCode::NOT_FOUND)?;
    let stored = session.report.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(stored.report.clone()))
}

/// Body: canonical event JSON, e.g. `{"event":"admin_joined","data":{"display_name":"Alex"}}`.
async fn push_event(
    State(st): State<Arc<AppState>>,
    Path(code): Path<String>,
    Json(event): Json<ControlEvent>,
) -> Result<Json<u64>, StatusCode> {
    let mut store = st.lock();
    let session = store.sessions.get_mut(&code).ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(session.push_event(event)))
}
