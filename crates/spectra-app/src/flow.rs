//! The session as the app runs it (DESIGN §8): resolve → consent → claim →
//! scan with heartbeat and control events → report → wait for the admin → end.
//!
//! Independent of Tauri: the window shell gives `emit` (show this model) and
//! `exit` (close the app) and calls the methods below from IPC commands. Tested
//! against the mock server (`tests/flow.rs`).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use spectra_core::session::{self, ActiveSession, Resolved};
use spectra_core::{ApiClient, CoreError};
use spectra_protocol::common::{ClientInfo, Stage};
use spectra_protocol::events::{ControlEvent, SessionEndedReason};
use spectra_protocol::problem::ProblemCode;
use spectra_protocol::report::Report;
use spectra_protocol::session::{ConsentItem, DiscoveryError, EndReason, StageStatus, StateUpdate};
use spectra_protocol::session_source::SessionSource;
use tokio::runtime::Handle;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::model::{
    Admin, ChatKind, ChatLine, ConsentView, EXPIRY_WARNING_SECS, EndedReason, ErrorKind,
    MAX_CHAT_CHARS, MAX_NAME_CHARS, Model, Phase, ScanView, clean,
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
        let (state_tx, state_rx) = watch::channel(StateUpdate {
            stage: Stage::Preparation,
            stage_status: StageStatus::Running,
            percent: 0,
            displays: None,
            media: None,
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
            });
            i.model.chat_enabled = info.capabilities.chat;
            i.model.expires_in = Some(active.remaining().as_secs());
            i.session = Some(Arc::clone(&active));
            i.state = Some(state_tx);
            i.tasks.extend([heartbeat, events_task]);
        });
        let tasks = [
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

    async fn run_scan(self: Arc<Self>, active: Arc<ActiveSession>) {
        let request = active.scan_request(self.client.clone());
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
        let report = match result {
            Ok(report) => report,
            Err(error) => return self.fail(&error, true),
        };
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
                    i.model.admin = Some(Admin {
                        name: clean(&joined.display_name, MAX_NAME_CHARS),
                        present: true,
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
                // Live media, recording, the challenge code and identity results
                // arrive with the media UI (P8).
                _ => {}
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
        let tasks = {
            let mut inner = self.lock();
            if inner.ending {
                return;
            }
            inner.ending = true;
            inner.state = None;
            std::mem::take(&mut inner.tasks)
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
        });
        let flow = Arc::clone(self);
        self.runtime.spawn(async move {
            let told = async {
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
            tokio::join!(told, wait);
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
