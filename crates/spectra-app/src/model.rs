//! What the UI shows, as one serializable snapshot (DESIGN §4: the WebView gets
//! ready-to-show data, never keys, tokens or backend URLs beyond the host).
//!
//! Strings from the backend are untrusted: they are cut to a length here and the
//! UI renders them as text only (AGENTS.md §4.9).

use serde::Serialize;
use spectra_core::display::DomainDisplay;
use spectra_protocol::common::Stage;
use spectra_protocol::events::IdentityStatus;
use spectra_protocol::session::IceServer;

/// Longest backend-provided name kept (community, admin).
pub const MAX_NAME_CHARS: usize = 64;
/// PROTOCOL §7: chat messages are at most 1000 characters.
pub const MAX_CHAT_CHARS: usize = 1000;
/// Chat lines kept on screen; older ones drop off.
pub const MAX_CHAT_LINES: usize = 200;
/// Warn this long before the session's time limit (DESIGN §8.3).
pub const EXPIRY_WARNING_SECS: u64 = 300;
/// The end screen closes the app after this many seconds (DESIGN §8.2 step 7).
pub const CLOSE_AFTER_SECS: u32 = 5;
/// Longest in-game code kept (D20; real ones are a few characters).
pub const MAX_CODE_CHARS: usize = 32;

/// Cuts untrusted text to `max` characters and drops control characters.
pub fn clean(text: &str, max: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(max)
        .collect()
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Model {
    /// Client version for the footer.
    pub version: &'static str,
    #[serde(flatten)]
    pub phase: Phase,
    /// The backend's address once known (top bar, consent).
    pub domain: Option<DomainDisplay>,
    pub admin: Option<Admin>,
    pub chat_enabled: bool,
    pub chat: Vec<ChatLine>,
    /// Seconds left in the session; the UI counts down between updates.
    pub expires_in: Option<u64>,
    /// The backend warned, or less than five minutes are left.
    pub expiring: bool,
    /// Live screen and voice (D7, D42), when the session uses them.
    pub media: Option<MediaView>,
    /// The backend records the stream: "● Recording" (DESIGN §7.4).
    pub recording: bool,
    /// Code for the in-game chat (D20), from the claim or `challenge_issued`.
    pub challenge: Option<String>,
    /// The admin's verdict on the binding (`identity_result`), shown without detail.
    pub identity: Option<IdentityStatus>,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION"),
            phase: Phase::Resolving,
            domain: None,
            admin: None,
            chat_enabled: false,
            chat: Vec::new(),
            expires_in: None,
            expiring: false,
            media: None,
            recording: false,
            challenge: None,
            identity: None,
        }
    }
}

impl Model {
    /// A session is running: closing the window must be confirmed (D29).
    pub fn session_active(&self) -> bool {
        matches!(
            self.phase,
            Phase::Claiming
                | Phase::Scanning { .. }
                | Phase::Sent
                | Phase::Error {
                    session_active: true,
                    ..
                }
        )
    }

    pub fn push_chat(&mut self, line: ChatLine) {
        self.chat.push(line);
        let excess = self.chat.len().saturating_sub(MAX_CHAT_LINES);
        self.chat.drain(..excess);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Phase {
    /// Contacting the backend before consent.
    Resolving,
    /// No session in the file name: the player pastes a link (FR-01).
    Entry {
        /// A session link found in the clipboard, offered with one click.
        clipboard_link: Option<String>,
        /// The last link given was not a SPECTRA session link.
        invalid: bool,
    },
    Consent {
        session: ConsentView,
    },
    /// Consent given, code being claimed.
    Claiming,
    Scanning {
        scan: ScanView,
    },
    /// Report uploaded; the session stays open for the admin (DESIGN §8.2 step 6).
    Sent,
    Ended {
        reason: EndedReason,
        report_sent: bool,
        closing_in: u32,
    },
    Error {
        error: ErrorKind,
        /// Technical detail in English, shown small.
        detail: Option<String>,
        /// The session still runs (an upload failed): the end button stays.
        session_active: bool,
    },
}

/// Everything the consent screen lists (DESIGN §13.4), from the public session info.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConsentView {
    /// Reported by the server.
    pub community: String,
    /// Reported by the server.
    pub admin: String,
    pub code: String,
    pub live_media: bool,
    pub recording: bool,
    pub chat: bool,
    pub probe_count: u32,
    pub window_days: u16,
    /// Host of the media server (`live_media`).
    pub media_host: Option<String>,
    pub max_minutes: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScanView {
    pub stages: Vec<StageItem>,
    pub percent: u8,
    /// Id of the running check (`history.usn`), for the stage's subtitle.
    pub check: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageState {
    Pending,
    Running,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StageItem {
    pub stage: Stage,
    pub state: StageState,
}

/// The stages the player sees, in order (DESIGN §9.13).
pub const UI_STAGES: [Stage; 9] = [
    Stage::Preparation,
    Stage::Processes,
    Stage::Game,
    Stage::Kernel,
    Stage::History,
    Stage::Devices,
    Stage::Probes,
    Stage::Analysis,
    Stage::Upload,
];

impl ScanView {
    /// `current` running, everything before it done.
    pub fn at(current: Stage, percent: u8, check: Option<String>) -> Self {
        let index = UI_STAGES.iter().position(|s| *s == current);
        let stages = UI_STAGES
            .iter()
            .enumerate()
            .map(|(i, &stage)| StageItem {
                stage,
                state: match index {
                    Some(at) if i < at => StageState::Done,
                    Some(at) if i == at => StageState::Running,
                    _ => StageState::Pending,
                },
            })
            .collect();
        Self {
            stages,
            percent,
            check,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndedReason {
    Admin,
    Expired,
    PlayerStopped,
    ConnectionLost,
    /// The player declined on the consent screen: nothing was sent.
    Declined,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// Code not found, expired or already used.
    SessionUnavailable,
    /// The backend speaks another protocol MAJOR (FR-17).
    Incompatible,
    /// No connection after retries.
    Network,
    /// The server's certificate was rejected.
    Certificate,
    /// Discovery pointed elsewhere or was malformed.
    BackendInvalid,
    /// The claim differed from what the player agreed to (DESIGN §8.2 step 4).
    ConsentMismatch,
    /// The report could not be uploaded.
    UploadFailed,
    Unexpected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Admin {
    /// Reported by the server.
    pub name: String,
    /// In the session right now (`admin_joined` / `admin_left`).
    pub present: bool,
    /// `data:` URL of a small raster image from the backend's own origin.
    pub avatar: Option<String>,
}

/// What the WebView needs to run the media (DESIGN §7.4). No URLs or tokens:
/// the SDP goes through Rust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MediaView {
    /// For the peer connections (TURN credentials are short-lived).
    pub ice_servers: Vec<IceServer>,
    /// Monitors on this PC.
    pub displays: u8,
    /// The streamed one, 0-based left to right, when it can be told.
    pub streamed: Option<u8>,
    /// The admin asks for another monitor.
    pub monitor_request: Option<MonitorRequest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MonitorRequest {
    /// Grows with every request: the UI shows a request it has not dismissed.
    pub seq: u32,
    /// 0-based, left to right; `None`: any other monitor.
    pub target: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatKind {
    Admin,
    Player,
    AdminJoined,
    AdminLeft,
    /// The admin asked for another monitor; `text` is its 1-based number or empty.
    MonitorRequest,
    /// The admin sent a code for the in-game chat.
    Challenge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChatLine {
    pub kind: ChatKind,
    /// Untrusted when from the admin: plain text only.
    pub text: String,
    /// RFC 3339.
    pub at: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_before_the_current_one_are_done() {
        let view = ScanView::at(Stage::History, 56, Some("history.usn".into()));
        let states: Vec<_> = view.stages.iter().map(|s| s.state).collect();
        use StageState::*;
        assert_eq!(
            states,
            [
                Done, Done, Done, Done, Running, Pending, Pending, Pending, Pending
            ]
        );
    }

    #[test]
    fn untrusted_text_is_cut_and_cleaned() {
        assert_eq!(clean("a\u{0}b\u{7}c\nd", 10), "abc\nd");
        assert_eq!(
            clean(&"я".repeat(100), MAX_NAME_CHARS).chars().count(),
            MAX_NAME_CHARS
        );
    }

    #[test]
    fn chat_keeps_the_newest_lines() {
        let mut model = Model::default();
        for i in 0..MAX_CHAT_LINES + 5 {
            model.push_chat(ChatLine {
                kind: ChatKind::Admin,
                text: i.to_string(),
                at: String::new(),
            });
        }
        assert_eq!(model.chat.len(), MAX_CHAT_LINES);
        assert_eq!(model.chat[0].text, "5");
    }

    #[test]
    fn serialized_shape_is_what_the_ui_reads() {
        let model = Model {
            phase: Phase::Entry {
                clipboard_link: None,
                invalid: true,
            },
            ..Model::default()
        };
        let json = serde_json::to_value(&model).unwrap();
        assert_eq!(json["phase"], "entry");
        assert_eq!(json["invalid"], true);
        assert!(json.get("version").is_some());
    }
}
