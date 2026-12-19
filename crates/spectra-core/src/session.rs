//! Session lifecycle (DESIGN §8): resolve → consent → claim → active → end.

use std::sync::Arc;
use std::time::Duration;

use reqwest::Method;
use spectra_protocol::common::ClientInfo;
use spectra_protocol::events::ControlEvent;
use spectra_protocol::report::Report;
use spectra_protocol::rules::Ruleset;
use spectra_protocol::session::{
    ClaimRequest, ClaimResponse, Consent, ConsentItem, DISCOVERY_PATH, Discovery, EndReason,
    EndRequest, PlayerChatMessage, SessionInfo, StateUpdate, verify_claim,
};
use spectra_protocol::session_source::SessionSource;
use spectra_protocol::signing::SessionKey;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use url::Url;

use crate::api::{ApiClient, decode};
use crate::error::CoreError;
use crate::retry::{jittered, retry};
use crate::scan::{SCAN_BUDGET, ScanRequest};
use crate::{report, sse};

/// Budget for interactive steps before consent (discovery, session info).
const RESOLVE_BUDGET: Duration = Duration::from_secs(60);
/// Budget for one state update; the next heartbeat repeats it anyway.
const STATE_BUDGET: Duration = Duration::from_secs(10);
/// Budget for `end` (best effort on the way out).
const END_BUDGET: Duration = Duration::from_secs(10);

/// Everything shown on the consent screen.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub source: SessionSource,
    pub api_base: Url,
    pub info: SessionInfo,
}

/// Discovery + pre-consent info, both validated (DESIGN §8.2 steps 2–3).
pub async fn resolve(client: &ApiClient, source: SessionSource) -> Result<Resolved, CoreError> {
    let deadline = Instant::now() + RESOLVE_BUDGET;
    let policy = client.config.retry;
    let discovery_url = Url::parse(&source.origin())
        .and_then(|origin| origin.join(DISCOVERY_PATH))
        .map_err(|e| CoreError::Decode(e.to_string()))?;
    let discovery: Discovery =
        retry(&policy, deadline, || client.get_json(discovery_url.clone())).await?;
    let api_base = discovery.validate_for(&source)?;

    let info_url = join(&api_base, &format!("v1/sessions/{}", source.code()))?;
    let info: SessionInfo = retry(&policy, deadline, || client.get_json(info_url.clone())).await?;
    client.observe_server_time(info.server_time);
    info.validate()?;
    Ok(Resolved {
        source,
        api_base,
        info,
    })
}

/// Consent the player gave, mirrored from what they saw.
pub fn consent_for(info: &SessionInfo, items: Vec<ConsentItem>) -> Consent {
    Consent {
        accepted_at: crate::rfc3339_now(),
        items,
        capabilities: info.capabilities,
        ruleset_sha256: info.ruleset.as_ref().map(|r| r.sha256.clone()),
        media_origin: info.media_origin.clone(),
        probe_count: info.probe_count,
    }
}

/// Claims the code with a fresh key and checks the response against the consent.
/// On mismatch the session is ended with `consent_mismatch` and nothing is collected.
pub async fn claim(
    client: Arc<ApiClient>,
    resolved: Resolved,
    consent: Consent,
    client_info: ClientInfo,
) -> Result<Arc<ActiveSession>, CoreError> {
    let key = SessionKey::generate()?;
    let request = ClaimRequest {
        client_public_key: key.public_key().to_base64(),
        client: client_info,
        consent,
    };
    let body = serde_json::to_vec(&request).map_err(|e| CoreError::Decode(e.to_string()))?;
    let url = join(
        &resolved.api_base,
        &format!("v1/sessions/{}/claim", resolved.source.code()),
    )?;
    // Safe to retry: claims are idempotent for the same key (PROTOCOL §5).
    let deadline = Instant::now() + RESOLVE_BUDGET;
    let claim: ClaimResponse = retry(&client.config.retry, deadline, || async {
        let response = client
            .signed(Method::POST, &url, &body, &key, None, &[], false)
            .await?;
        decode(response).await
    })
    .await?;
    client.observe_server_time(claim.server_time);

    // verify_claim also checks that control_url is on the API origin.
    let checked = verify_claim(&resolved.info, &resolved.api_base, &claim);
    let session = ActiveSession {
        deadline: Instant::now() + Duration::from_secs(u64::from(resolved.info.max_duration_s)),
        control_url: Url::parse(&claim.control_url).unwrap_or_else(|_| resolved.api_base.clone()),
        ruleset: checked.as_ref().ok().cloned().flatten(),
        client,
        key,
        resolved,
        claim,
    };
    match checked {
        Ok(_) => Ok(Arc::new(session)),
        Err(error) => {
            let _ = session
                .end(EndReason::ConsentMismatch, Some(error.to_string()))
                .await;
            Err(error.into())
        }
    }
}

fn join(base: &Url, path: &str) -> Result<Url, CoreError> {
    base.join(path)
        .map_err(|e| CoreError::Decode(e.to_string()))
}

/// A claimed session. Shared (`Arc`) between the scan, heartbeat and event tasks.
pub struct ActiveSession {
    client: Arc<ApiClient>,
    /// Ephemeral, in memory only, zeroized on drop (AGENTS.md §4.8).
    key: SessionKey,
    resolved: Resolved,
    claim: ClaimResponse,
    ruleset: Option<Ruleset>,
    control_url: Url,
    /// Claim time + `max_duration_s`: no retries past this point.
    deadline: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadOutcome {
    Created,
    AlreadyStored,
}

impl ActiveSession {
    pub fn session_id(&self) -> &str {
        &self.claim.session_id
    }

    pub fn info(&self) -> &SessionInfo {
        &self.resolved.info
    }

    pub fn claim_response(&self) -> &ClaimResponse {
        &self.claim
    }

    pub fn ruleset(&self) -> Option<&Ruleset> {
        self.ruleset.as_ref()
    }

    pub fn clock_offset_secs(&self) -> i64 {
        self.client.clock_offset_secs()
    }

    /// What [`crate::scan::scan`] needs from this session: the window counts
    /// back from the backend's clock, and the backend ruleset comes with the
    /// reference the player consented to (verified at claim).
    pub fn scan_request(&self, client: ClientInfo) -> ScanRequest {
        ScanRequest {
            session_id: self.claim.session_id.clone(),
            client,
            window_days: self.resolved.info.inventory_window_days,
            now_unix: self.client.server_now(),
            clock_skew_ms: self.clock_offset_secs().saturating_mul(1000),
            challenge_issued: self.claim.challenge.is_some(),
            backend_ruleset: self.ruleset.clone().zip(self.resolved.info.ruleset.clone()),
            budget: SCAN_BUDGET,
        }
    }

    /// Time left until the session's deadline (claim + `max_duration_s`).
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub fn is_past_deadline(&self) -> bool {
        Instant::now() >= self.deadline
    }

    fn url(&self, tail: &str) -> Result<Url, CoreError> {
        join(
            &self.resolved.api_base,
            &format!("v1/sessions/{}/{tail}", self.claim.session_id),
        )
    }

    fn budget(&self, budget: Duration) -> Instant {
        self.deadline.min(Instant::now() + budget)
    }

    async fn post_json<T: serde::Serialize>(
        &self,
        tail: &str,
        value: &T,
        budget: Duration,
    ) -> Result<(), CoreError> {
        let url = self.url(tail)?;
        let body = serde_json::to_vec(value).map_err(|e| CoreError::Decode(e.to_string()))?;
        let token = Some(self.claim.session_token.as_str());
        retry(&self.client.config.retry, self.budget(budget), || {
            self.client
                .signed(Method::POST, &url, &body, &self.key, token, &[], false)
        })
        .await
        .map(|_| ())
    }

    pub async fn post_state(&self, state: &StateUpdate) -> Result<(), CoreError> {
        self.post_json("state", state, STATE_BUDGET).await
    }

    /// Signs, compresses and uploads the report; retried until the session deadline.
    pub async fn upload_report(&self, report: &Report) -> Result<UploadOutcome, CoreError> {
        let url = self.url("report")?;
        let body = report::encode_upload(&self.key, report)?;
        let token = Some(self.claim.session_token.as_str());
        let headers = [
            ("Idempotency-Key", report.report_id.as_str()),
            ("Content-Encoding", "gzip"),
            ("Content-Type", "application/json"),
        ];
        let response = retry(&self.client.config.retry, self.deadline, || {
            self.client
                .signed(Method::PUT, &url, &body, &self.key, token, &headers, false)
        })
        .await?;
        Ok(if response.status().as_u16() == 201 {
            UploadOutcome::Created
        } else {
            UploadOutcome::AlreadyStored
        })
    }

    /// Sends a chat message; returns its client id (used for deduplication).
    pub async fn send_chat(&self, text: &str) -> Result<String, CoreError> {
        let message = PlayerChatMessage {
            client_msg_id: report::new_uuid().map_err(CoreError::Random)?,
            text: text.to_owned(),
        };
        self.post_json("chat", &message, self.client.config.request_timeout)
            .await?;
        Ok(message.client_msg_id)
    }

    pub async fn end(&self, reason: EndReason, detail: Option<String>) -> Result<(), CoreError> {
        self.post_json("end", &EndRequest { reason, detail }, END_BUDGET)
            .await
    }

    /// Posts the latest state on every change and at least every heartbeat interval.
    pub fn spawn_heartbeat(
        self: &Arc<Self>,
        mut latest: watch::Receiver<StateUpdate>,
    ) -> JoinHandle<()> {
        let session = Arc::clone(self);
        tokio::spawn(async move {
            let interval = session.client.config.heartbeat_interval;
            while !session.is_past_deadline() {
                let state = latest.borrow_and_update().clone();
                // Transient failures are tolerated (the next beat repeats the state);
                // a permanent one (session ended or expired: 410) stops the heartbeat.
                if let Err(error) = session.post_state(&state).await {
                    if !error.is_retryable() {
                        break;
                    }
                }
                tokio::select! {
                    changed = latest.changed() => if changed.is_err() { break },
                    () = tokio::time::sleep(interval) => {}
                }
            }
        })
    }

    /// Control channel with automatic reconnection and `Last-Event-ID` replay.
    /// The task ends after `session_ended`, a non-retryable error, the session
    /// deadline, or when the receiver is dropped.
    pub fn spawn_events(self: &Arc<Self>) -> (mpsc::Receiver<ControlEvent>, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(32);
        let session = Arc::clone(self);
        let handle = tokio::spawn(async move { session.run_events(tx).await });
        (rx, handle)
    }

    async fn run_events(&self, tx: mpsc::Sender<ControlEvent>) {
        let policy = self.client.config.retry;
        let idle = self.client.config.events_idle_timeout;
        let token = Some(self.claim.session_token.as_str());
        let mut last_id: Option<String> = None;
        let mut backoff = policy.initial;

        while !self.is_past_deadline() {
            let resume = last_id.clone();
            let headers: Vec<(&str, &str)> = resume
                .as_deref()
                .map(|id| ("Last-Event-ID", id))
                .into_iter()
                .collect();
            match self
                .client
                .signed(
                    Method::GET,
                    &self.control_url,
                    b"",
                    &self.key,
                    token,
                    &headers,
                    true,
                )
                .await
            {
                Ok(mut response) => {
                    backoff = policy.initial;
                    let mut parser = sse::Parser::default();
                    // Read until the stream ends, errors or stays silent too long.
                    while let Ok(Ok(Some(chunk))) =
                        tokio::time::timeout(idle, response.chunk()).await
                    {
                        let Ok(frames) = parser.feed(&chunk) else {
                            break;
                        };
                        for frame in frames {
                            if frame.id.is_some() {
                                last_id = frame.id.clone();
                            }
                            // Malformed known events are skipped, unknown ones ignored.
                            let Ok(Some(event)) = ControlEvent::from_sse(&frame.event, &frame.data)
                            else {
                                continue;
                            };
                            let ended = matches!(event, ControlEvent::SessionEnded(_));
                            if tx.send(event).await.is_err() || ended {
                                return;
                            }
                        }
                    }
                }
                Err(error) if !error.is_retryable() => return,
                Err(_) => {}
            }
            tokio::time::sleep(jittered(backoff)).await;
            backoff = policy.next(backoff);
        }
    }
}
