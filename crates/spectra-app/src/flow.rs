//! The session as the app runs it (DESIGN §8): resolve → consent → claim →
//! scan with heartbeat and control events → report → wait for the admin → end.
//!
//! Independent of Tauri: the window shell gives `emit` (show this model) and
//! `exit` (close the app) and calls the methods below from IPC commands. Tested
//! against the mock server (`tests/flow.rs`).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use spectra_core::media::MediaKind;
use spectra_core::session::{self, ActiveSession, Resolved};
use spectra_core::{ApiClient, CoreError};
use spectra_protocol::common::{ClientInfo, Stage};
use spectra_protocol::events::{ControlEvent, SessionEndedReason};
use spectra_protocol::problem::ProblemCode;
use spectra_protocol::report::{ChallengeState, Report};
use spectra_protocol::session::{
    ConsentItem, DiscoveryError, DisplayState, EndReason, MediaState, StageStatus, StateUpdate,
};
use spectra_protocol::session_source::SessionSource;
use tokio::runtime::Handle;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::media_bridge::{self, MediaStatus};
use crate::model::{
    Admin, ChatKind, ChatLine, ConsentView, EXPIRY_WARNING_SECS, EndedReason, ErrorKind,
    MAX_CHAT_CHARS, MAX_CODE_CHARS, MAX_NAME_CHARS, MediaView, Model, MonitorRequest, Phase,
    ScanView, clean,
};

pub type Emit = Arc<dyn Fn(&Model) + Send + Sync>;

/// The report as sent, and the probe definitions behind `inventory.probes`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SentView {
    pub report: serde_json::Value,
    pub probes: Vec<spectra_protocol::rules::Probe>,
}
pub type Exit = Arc<dyn Fn() + Send + Sync>;

/// Longest link accepted from the clipboard or the entry field.
const MAX_LINK_CHARS: usize = 2048;
/// How often the time left is refreshed (the UI counts down in between).
const TICK: Duration = Duration::from_secs(15);

pub struct Flow {
    api: Arc<ApiClient>,
    client: ClientInfo,
    runtime: Handle,
    emit: Emit,
    exit: Exit,
    /// How long the end screen stays (5 s; 0 in tests).
    close_after: Duration,
    close_now: Notify,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    model: Model,
    source: Option<SessionSource>,
    resolved: Option<Resolved>,
    session: Option<Arc<ActiveSession>>,
    report: Option<Report>,
    state: Option<watch::Sender<StateUpdate>>,
    tasks: Vec<JoinHandle<()>>,
    ending: bool,
    /// `seq` of the last screen capture the WebView reported.
    capture_seq: u32,
    /// When the code for the in-game chat was first put on screen: the session
    /// screen shows `model.challenge` as soon as it is set (D20). Goes into the
    /// report, so the backend can tell "shown, not typed" from "never shown".
    challenge_shown_at: Option<String>,
}

impl Flow {
    pub fn new(
        api: Arc<ApiClient>,
        client: ClientInfo,
        runtime: Handle,
        emit: Emit,
        exit: Exit,
        close_after: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            api,
            client,
            runtime,
            emit,
            exit,
            close_after,
            close_now: Notify::new(),
            inner: Mutex::new(Inner::default()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic while holding the lock cannot leave the model half-written in a
        // way that matters more than keeping the window alive.
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Changes the state and shows the new model.
    fn update(&self, change: impl FnOnce(&mut Inner)) {
        let model = {
            let mut inner = self.lock();
            change(&mut inner);
            inner.model.clone()
        };
        (self.emit)(&model);
    }

    pub fn model(&self) -> Model {
        self.lock().model.clone()
    }

    /// A session is running: closing the window must be confirmed (D29).
    pub fn session_active(&self) -> bool {
        self.lock().model.session_active()
    }

    /// The player agreed to live media and the session runs: the WebView may
    /// open the microphone without a prompt of its own (consent was given, 13.4).
    pub fn media_allowed(&self) -> bool {
        let inner = self.lock();
        inner.model.media.is_some() && !inner.ending
    }

    /// FR-01: the session from the executable's name, else a link from the
    /// clipboard offered on the entry screen, else manual entry.
    pub fn start(self: &Arc<Self>, file_name: Option<&str>, clipboard: Option<String>) {
        if let Some(source) = file_name.and_then(|n| SessionSource::from_file_name(n).ok()) {
            return self.resolve(source);
        }
        let link = clipboard
            .map(|c| clean(c.trim(), MAX_LINK_CHARS))
            .filter(|c| SessionSource::from_link(c).is_ok());
        self.update(|i| {
            i.model.phase = Phase::Entry {
                clipboard_link: link,
                invalid: false,
            }
        });
    }

    pub fn submit_link(self: &Arc<Self>, link: &str) {
        match SessionSource::from_link(&clean(link.trim(), MAX_LINK_CHARS)) {
            Ok(source) => self.resolve(source),
            Err(_) => self.update(|i| {
                if let Phase::Entry { invalid, .. } = &mut i.model.phase {
                    *invalid = true;
                }
            }),
        }
    }

    /// After a network error before consent.
    pub fn retry(self: &Arc<Self>) {
        let source = {
            let inner = self.lock();
            match inner.model.phase {
                Phase::Error {
                    session_active: false,
                    ..
                } => inner.source.clone(),
                _ => None,
            }
        };
        if let Some(source) = source {
            self.resolve(source);
        }
    }

    fn resolve(self: &Arc<Self>, source: SessionSource) {
        self.update(|i| {
            i.model.phase = Phase::Resolving;
            i.model.domain = Some(spectra_core::display::domain(source.host(), source.port()));
            i.source = Some(source.clone());
        });
        let flow = Arc::clone(self);
        self.runtime.spawn(async move {
            match session::resolve(&flow.api, source).await {
                Ok(resolved) => flow.update(|i| {
                    i.model.phase = Phase::Consent {
                        session: consent_view(&resolved),
                    };
                    i.resolved = Some(resolved);
                }),
                Err(error) => flow.fail(&error, false),
            }
        });
    }

    /// The player's answer on the consent screen. Declining sends nothing.
    pub fn consent(self: &Arc<Self>, accept: bool) {
        let resolved = {
            let mut inner = self.lock();
            if !matches!(inner.model.phase, Phase::Consent { .. }) {
                return;
            }
            inner.resolved.take()
        };
        let Some(resolved) = resolved else {
            return;
        };
        if !accept {
            return self.finish(EndedReason::Declined, None);
        }
        self.update(|i| i.model.phase = Phase::Claiming);
        let items = consent_items(&resolved);
        let consent = session::consent_for(&resolved.info, items);
        let flow = Arc::clone(self);
        self.runtime.spawn(async move {
            match session::claim(
                Arc::clone(&flow.api),
                resolved,
                consent,
                flow.client.clone(),
            )
            .await
            {
                Ok(active) => flow.activate(active),
                Err(error) => flow.fail(&error, false),
            }
        });
    }

    fn activate(self: &Arc<Self>, active: Arc<ActiveSession>) {
        let monitors = if active.has_media() {
            media_bridge::local_monitors().len()
        } else {
            0
        };
        let displays = u8::try_from(monitors).unwrap_or(u8::MAX);
        let (state_tx, state_rx) = watch::channel(StateUpdate {
            stage: Stage::Preparation,
            stage_status: StageStatus::Running,
            percent: 0,
            displays: active.has_media().then_some(DisplayState {
                count: displays,
                streamed_index: None,
            }),
            media: active.has_media().then_some(MediaState {
                publishing: false,
                listening: false,
                microphone: None,
            }),
        });
        let heartbeat = active.spawn_heartbeat(state_rx);
        let (events, events_task) = active.spawn_events();
        let info = active.info().clone();
        self.update(|i| {
            i.model.phase = Phase::Scanning {
                scan: ScanView::at(Stage::Preparation, 0, None),
            };
            i.model.admin = Some(Admin {
                name: clean(&info.admin.display_name, MAX_NAME_CHARS),
                present: false,
                avatar: None,
            });
            i.model.chat_enabled = info.capabilities.chat;
            i.model.media = active.has_media().then(|| MediaView {
                ice_servers: active.ice_servers().to_vec(),
                displays,
                streamed: None,
                monitor_request: None,
            });
            // Shown from the start: the backend may record as soon as media flows.
            i.model.recording = info.capabilities.recording;
            i.model.challenge = active
                .claim_response()
                .challenge
                .as_ref()
                .map(|c| clean(&c.code, MAX_CODE_CHARS));
            if i.model.challenge.is_some() {
                i.challenge_shown_at = Some(spectra_core::rfc3339_now());
            }
            i.model.expires_in = Some(active.remaining().as_secs());
            i.session = Some(Arc::clone(&active));
            i.state = Some(state_tx);
            i.tasks.extend([heartbeat, events_task]);
        });
        let tasks = [
            self.runtime
                .spawn(Arc::clone(self).fetch_avatar(Arc::clone(&active))),
            self.runtime.spawn(Arc::clone(self).run_events(events)),
            self.runtime
                .spawn(Arc::clone(self).run_clock(Arc::clone(&active))),
            self.runtime.spawn(Arc::clone(self).run_scan(active)),
        ];
        self.lock().tasks.extend(tasks);
    }

    fn set_state(&self, stage: Stage, status: StageStatus, percent: u8) {
        if let Some(state) = &self.lock().state {
            state.send_modify(|s| {
                s.stage = stage;
                s.stage_status = status;
                s.percent = percent;
            });
        }
    }

    async fn fetch_avatar(self: Arc<Self>, active: Arc<ActiveSession>) {
        if let Some(avatar) = active.admin_avatar().await {
            self.update(|i| {
                if let Some(admin) = &mut i.model.admin {
                    admin.avatar = Some(avatar);
                }
            });
        }
    }

    async fn run_scan(self: Arc<Self>, active: Arc<ActiveSession>) {
        let mut request = active.scan_request(self.client.clone());
        request.challenge_displayed_at = self.lock().challenge_shown_at.clone();
        let progress = Arc::clone(&self);
        let result = spectra_core::scan::scan(request, move |p| {
            // The upload is the last step: the scan itself ends at 95%.
            let percent = u8::try_from(p.done * 95 / p.total.max(1)).unwrap_or(95);
            progress.set_state(p.stage, StageStatus::Running, percent);
            progress.update(|i| {
                if matches!(i.model.phase, Phase::Scanning { .. }) {
                    i.model.phase = Phase::Scanning {
                        scan: ScanView::at(p.stage, percent, Some(p.check.to_owned())),
                    };
                }
            });
        })
        .await;
        let mut report = match result {
            Ok(report) => report,
            Err(error) => return self.fail(&error, true),
        };
        // A code that came during the scan was shown as well.
        if let Some(shown) = self.lock().challenge_shown_at.clone() {
            report.identity_binding.challenge = ChallengeState {
                issued: true,
                displayed_at: Some(shown),
            };
        }
        self.set_state(Stage::Upload, StageStatus::Running, 95);
        self.update(|i| {
            if matches!(i.model.phase, Phase::Scanning { .. }) {
                i.model.phase = Phase::Scanning {
                    scan: ScanView::at(Stage::Upload, 95, None),
                };
            }
        });
        match active.upload_report(&report).await {
            Ok(_) => {
                self.set_state(Stage::AwaitingAdmin, StageStatus::Done, 100);
                self.update(|i| {
                    i.report = Some(report);
                    if !i.ending {
                        i.model.phase = Phase::Sent;
                    }
                });
            }
            Err(error) => {
                self.set_state(Stage::Upload, StageStatus::Failed, 95);
                self.fail(&error, true);
            }
        }
    }

    async fn run_events(self: Arc<Self>, mut events: tokio::sync::mpsc::Receiver<ControlEvent>) {
        while let Some(event) = events.recv().await {
            let now = spectra_core::rfc3339_now();
            match event {
                ControlEvent::AdminJoined(joined) => self.update(|i| {
                    let avatar = i.model.admin.take().and_then(|a| a.avatar);
                    i.model.admin = Some(Admin {
                        name: clean(&joined.display_name, MAX_NAME_CHARS),
                        present: true,
                        avatar,
                    });
                    i.model.push_chat(ChatLine {
                        kind: ChatKind::AdminJoined,
                        text: String::new(),
                        at: now,
                    });
                }),
                ControlEvent::AdminLeft(_) => self.update(|i| {
                    if let Some(admin) = &mut i.model.admin {
                        admin.present = false;
                    }
                    i.model.push_chat(ChatLine {
                        kind: ChatKind::AdminLeft,
                        text: String::new(),
                        at: now,
                    });
                }),
                ControlEvent::ChatMessage(message) => self.update(|i| {
                    i.model.push_chat(ChatLine {
                        kind: ChatKind::Admin,
                        text: clean(&message.text, MAX_CHAT_CHARS),
                        at: clean(&message.sent_at, 40),
                    });
                }),
                ControlEvent::SessionExpiring(expiring) => self.update(|i| {
                    i.model.expiring = true;
                    i.model.expires_in = Some(u64::from(expiring.seconds_left));
                }),
                ControlEvent::SessionEnded(ended) => {
                    let reason = match ended.reason {
                        SessionEndedReason::Admin => EndedReason::Admin,
                        SessionEndedReason::Expired => EndedReason::Expired,
                        SessionEndedReason::PlayerStopped => EndedReason::PlayerStopped,
                        SessionEndedReason::ConnectionLost => EndedReason::ConnectionLost,
                        SessionEndedReason::Other => EndedReason::Other,
                    };
                    return self.finish(reason, None);
                }
                ControlEvent::RequestMonitorSwitch(switch) => self.update(|i| {
                    if let Some(media) = &mut i.model.media {
                        let seq = media.monitor_request.map_or(1, |r| r.seq + 1);
                        media.monitor_request = Some(MonitorRequest {
                            seq,
                            target: switch.target_index,
                        });
                        i.model.push_chat(ChatLine {
                            kind: ChatKind::MonitorRequest,
                            text: switch
                                .target_index
                                .map(|t| (u16::from(t) + 1).to_string())
                                .unwrap_or_default(),
                            at: now,
                        });
                    }
                }),
                ControlEvent::RecordingStarted(_) => self.update(|i| i.model.recording = true),
                ControlEvent::RecordingStopped(_) => self.update(|i| i.model.recording = false),
                ControlEvent::ChallengeIssued(challenge) => self.update(|i| {
                    i.model.challenge = Some(clean(&challenge.code, MAX_CODE_CHARS));
                    i.challenge_shown_at.get_or_insert_with(|| now.clone());
                    i.model.identity = None;
                    i.model.push_chat(ChatLine {
                        kind: ChatKind::Challenge,
                        text: String::new(),
                        at: now,
                    });
                }),
                ControlEvent::IdentityResult(result) => {
                    self.update(|i| i.model.identity = Some(result.status));
                }
                ControlEvent::Ping(_) => {}
            }
        }
    }

    async fn run_clock(self: Arc<Self>, active: Arc<ActiveSession>) {
        loop {
            let left = active.remaining();
            self.update(|i| {
                i.model.expires_in = Some(left.as_secs());
                i.model.expiring |= left.as_secs() <= EXPIRY_WARNING_SECS;
            });
            if left.is_zero() {
                return self.finish(EndedReason::Expired, None);
            }
            tokio::time::sleep(left.min(TICK)).await;
        }
    }

    /// One WHIP/WHEP exchange for the WebView (DESIGN §7.4): the token and the
    /// media server's URLs stay here.
    pub async fn media_negotiate(
        self: Arc<Self>,
        kind: MediaKind,
        offer: String,
    ) -> Result<String, String> {
        let session = {
            let inner = self.lock();
            if inner.ending {
                return Err("session_over".into());
            }
            inner.session.clone().ok_or("no_session")?
        };
        session
            .media_negotiate(kind, &offer)
            .await
            .map_err(|e| clean(&e.to_string(), 300))
    }

    /// The WebView's media state: to `/state` at once (D42) and to the model.
    pub fn media_status(&self, status: MediaStatus) {
        let monitors = media_bridge::local_monitors();
        let streamed = status
            .screen
            .as_ref()
            .and_then(|capture| media_bridge::streamed_index(&monitors, capture));
        let count = u8::try_from(monitors.len()).unwrap_or(u8::MAX);
        if let Some(state) = &self.lock().state {
            state.send_modify(|s| {
                s.displays = Some(DisplayState {
                    count,
                    streamed_index: streamed,
                });
                s.media = Some(MediaState {
                    publishing: status.publishing,
                    listening: status.listening,
                    microphone: Some(status.microphone),
                });
            });
        }
        self.update(|i| {
            let new_capture = status
                .screen
                .as_ref()
                .is_some_and(|c| c.seq > i.capture_seq);
            if let Some(capture) = &status.screen {
                i.capture_seq = i.capture_seq.max(capture.seq);
            }
            if let Some(media) = &mut i.model.media {
                media.displays = count;
                media.streamed = streamed;
                // A new capture answers the admin's request.
                if new_capture {
                    media.monitor_request = None;
                }
            }
        });
    }

    /// The player's "End check" (D29), confirmed in the UI. Without a session
    /// (entry, consent, errors) it just closes the app.
    pub fn end_check(self: &Arc<Self>) {
        let session = {
            let inner = self.lock();
            if inner.ending {
                return;
            }
            inner.session.clone()
        };
        match session {
            Some(session) => self.finish(EndedReason::PlayerStopped, Some(session)),
            None => (self.exit)(),
        }
    }

    /// "Close now" on the end screen, or closing before any session exists.
    pub fn close(&self) {
        if self.lock().ending {
            self.close_now.notify_one();
        } else if !self.session_active() {
            (self.exit)();
        }
    }

    /// The end screen, then the exit. `notify` is told about the player's stop.
    fn finish(self: &Arc<Self>, reason: EndedReason, notify: Option<Arc<ActiveSession>>) {
        let (tasks, session) = {
            let mut inner = self.lock();
            if inner.ending {
                return;
            }
            inner.ending = true;
            inner.state = None;
            (std::mem::take(&mut inner.tasks), inner.session.clone())
        };
        // Heartbeat, events and the scan stop; a collector still on its blocking
        // thread ends with the process.
        for task in tasks {
            task.abort();
        }
        self.update(|i| {
            i.model.phase = Phase::Ended {
                reason,
                report_sent: i.report.is_some(),
                closing_in: u32::try_from(self.close_after.as_secs()).unwrap_or(5),
            };
            i.model.expires_in = None;
            i.model.expiring = false;
            i.model.recording = false;
        });
        let flow = Arc::clone(self);
        self.runtime.spawn(async move {
            // Media first: a backend may revoke the media token once it hears
            // about the end, and then the resources could not be deleted.
            let release = async {
                if let Some(session) = session {
                    // Best effort, 3 s at most.
                    session.media_hangup().await;
                }
                if let Some(session) = notify {
                    // Best effort with its own budget (10 s): the admin sees why.
                    let _ = session.end(EndReason::PlayerStopped, None).await;
                }
            };
            let wait = async {
                tokio::select! {
                    () = tokio::time::sleep(flow.close_after) => {}
                    () = flow.close_now.notified() => {}
                }
            };
            tokio::join!(release, wait);
            (flow.exit)();
        });
    }

    fn fail(&self, error: &CoreError, session_active: bool) {
        let kind = classify(error);
        let detail = clean(&error.to_string(), 300);
        self.update(|i| {
            if !i.ending {
                i.model.phase = Phase::Error {
                    error: kind,
                    detail: Some(detail),
                    session_active,
                };
            }
        });
    }

    /// The player sends a chat message (D30). Shown once the backend accepted it.
    pub async fn send_chat(self: Arc<Self>, text: String) -> Result<(), String> {
        let text = clean(text.trim(), MAX_CHAT_CHARS);
        let session = {
            let inner = self.lock();
            if !inner.model.chat_enabled || text.is_empty() {
                return Err("chat_unavailable".into());
            }
            inner.session.clone().ok_or("chat_unavailable")?
        };
        session.send_chat(&text).await.map_err(|e| e.to_string())?;
        self.update(|i| {
            i.model.push_chat(ChatLine {
                kind: ChatKind::Player,
                text,
                at: spectra_core::rfc3339_now(),
            })
        });
        Ok(())
    }

    /// "What was sent" (D10): the uploaded report without assessments, plus the
    /// probes the backend asked for (their paths are in the ruleset, not in the
    /// report): the player sees every probe (D25).
    pub fn sent_view(&self) -> Option<SentView> {
        let inner = self.lock();
        let report = spectra_core::report::sent_view(inner.report.as_ref()?).ok()?;
        let probes = inner
            .session
            .as_ref()
            .and_then(|s| s.ruleset())
            .map(|r| r.probes.clone())
            .unwrap_or_default();
        Some(SentView { report, probes })
    }
}

/// What the player agrees to, exactly as shown (DESIGN §13.4).
fn consent_items(resolved: &Resolved) -> Vec<ConsentItem> {
    let caps = resolved.info.capabilities;
    let mut items = vec![ConsentItem::SystemScan];
    if caps.live_media {
        items.extend([ConsentItem::ScreenShare, ConsentItem::Microphone]);
    }
    if caps.recording {
        items.push(ConsentItem::Recording);
    }
    if caps.backend_rules {
        items.push(ConsentItem::BackendProbes);
    }
    if caps.chat {
        items.push(ConsentItem::Chat);
    }
    items
}

fn consent_view(resolved: &Resolved) -> ConsentView {
    let info = &resolved.info;
    ConsentView {
        community: clean(&info.community.name, MAX_NAME_CHARS),
        admin: clean(&info.admin.display_name, MAX_NAME_CHARS),
        code: resolved.source.code().to_owned(),
        live_media: info.capabilities.live_media,
        recording: info.capabilities.recording,
        chat: info.capabilities.chat,
        probe_count: info.probe_count,
        window_days: info.inventory_window_days,
        media_host: info
            .media_origin
            .as_deref()
            .and_then(|o| url::Url::parse(o).ok())
            .and_then(|u| u.host_str().map(str::to_owned)),
        max_minutes: info.max_duration_s.div_ceil(60),
    }
}

fn classify(error: &CoreError) -> ErrorKind {
    match error {
        CoreError::Problem { problem, .. } => match problem.code {
            ProblemCode::SessionNotFound
            | ProblemCode::SessionExpired
            | ProblemCode::SessionConsumed => ErrorKind::SessionUnavailable,
            ProblemCode::ProtocolUnsupported => ErrorKind::Incompatible,
            ProblemCode::ConsentMismatch => ErrorKind::ConsentMismatch,
            ProblemCode::ReportConflict | ProblemCode::ReportTooLarge => ErrorKind::UploadFailed,
            _ => ErrorKind::Unexpected,
        },
        CoreError::Discovery(DiscoveryError::ProtocolUnsupported) => ErrorKind::Incompatible,
        CoreError::Discovery(_) => ErrorKind::BackendInvalid,
        CoreError::Consent(_) => ErrorKind::ConsentMismatch,
        // A network error that is not retried is a rejected certificate.
        CoreError::Network(_) if !error.is_retryable() => ErrorKind::Certificate,
        CoreError::Network(_) | CoreError::Status { .. } => ErrorKind::Network,
        _ => ErrorKind::Unexpected,
    }
}
