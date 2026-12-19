//! In-memory sessions.
//!
//! ponytail: one global `Mutex` over everything — fine for a test server; a real
//! backend needs per-session locking and persistent, atomic claim/nonce storage.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use spectra_protocol::common::{Capabilities, RulesetRef};
use spectra_protocol::events::ControlEvent;
use spectra_protocol::rules::{Ruleset, ruleset_sha256};
use spectra_protocol::session::{AdminInfo, ClaimResponse, Community, SessionInfo, StateUpdate};
use spectra_protocol::signing::PublicKey;
use tokio::sync::broadcast;

use crate::Config;

/// The ruleset served when a session uses `backend_rules`: the published example.
const EXAMPLE_RULESET: &str = include_str!("../../spec/examples/ruleset.rules-and-probes.json");
const CODE_ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_LEN: usize = 12;

pub struct AppState {
    pub config: Config,
    /// Plain-HTTP client for the media upstream (a local MediaMTX).
    pub http: reqwest::Client,
    /// `https://host:port` — the session origin.
    pub origin: String,
    /// `{origin}/spectra-api/` — `api_base` in discovery.
    pub api_base: String,
    store: Mutex<Store>,
}

#[derive(Default)]
pub struct Store {
    /// By one-time code.
    pub sessions: HashMap<String, Session>,
    /// session_id → code.
    pub ids: HashMap<String, String>,
    pub lookups: HashMap<IpAddr, VecDeque<Instant>>,
}

pub struct Session {
    pub info: SessionInfo,
    /// Exactly the JSON sent in the claim response (its JCS hash is pinned).
    pub ruleset_json: Option<Value>,
    /// Claim deadline of the one-time code (`SessionInfo.expires_at`).
    pub code_expires_unix: i64,
    pub claim_nonces: HashMap<String, i64>,
    pub claimed: Option<Claimed>,
    pub ended: Option<String>,
    pub last_state: Option<StateUpdate>,
    pub report: Option<StoredReport>,
    pub chats: Vec<String>,
    pub chat_ids: HashSet<String>,
    pub events: Vec<(u64, ControlEvent)>,
    pub events_tx: broadcast::Sender<(u64, ControlEvent)>,
    /// Copied from the config: the session's clock.
    pub clock_offset: i64,
    /// WHIP/WHEP requests seen (`whip s_…`, `delete whep s_…-admin`), for tests.
    pub media_log: Vec<String>,
    /// Stub media resources (no upstream): resource path → `whip`/`whep`.
    pub media_resources: HashMap<String, &'static str>,
}

pub struct Claimed {
    pub session_id: String,
    /// Claim time + `max_duration_s` (`ClaimResponse.expires_at`).
    pub expires_unix: i64,
    pub token: String,
    pub key: PublicKey,
    pub nonces: HashMap<String, i64>,
    /// Returned again to a repeated claim with the same key.
    pub response: ClaimResponse,
}

pub struct StoredReport {
    pub report_id: String,
    pub sha256: String,
    /// The verified `report` object exactly as received (for tests).
    pub report: Value,
}

/// Body of `POST /mock/sessions`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SessionSpec {
    pub capabilities: Capabilities,
    pub inventory_window_days: Option<u16>,
    /// Seconds the one-time code can be claimed (0 = already expired). Default 600.
    pub code_ttl_s: Option<u32>,
    /// Session length after claim (`max_duration_s`). Default 3600, minimum 1.
    pub max_duration_s: Option<u32>,
    /// Ruleset served with `backend_rules`, exactly as given (its hash is pinned).
    /// Default: `spec/examples/ruleset.rules-and-probes.json`.
    pub ruleset: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreatedSession {
    pub code: String,
    /// Name the backend would give the download.
    pub file_name: String,
    /// Fallback link for the clipboard/manual entry.
    pub link: String,
    pub session_info: SessionInfo,
}

impl AppState {
    pub fn new(config: Config, origin: String) -> Self {
        let api_base = format!("{origin}/spectra-api/");
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self {
            config,
            http,
            origin,
            api_base,
            store: Mutex::new(Store::default()),
        }
    }

    /// This server's notion of "now" (wall clock + `clock_offset_secs`).
    pub fn now(&self) -> i64 {
        now_unix() + self.config.clock_offset_secs
    }

    pub fn lock(&self) -> MutexGuard<'_, Store> {
        // A panic while holding the lock only happens in a buggy handler; keep serving.
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn create_session(&self, spec: SessionSpec) -> Result<CreatedSession, String> {
        let caps = spec.capabilities;
        let ruleset_json: Option<Value> = match (caps.backend_rules, spec.ruleset) {
            (false, _) => None,
            (true, Some(custom)) => Some(custom),
            (true, None) => Some(serde_json::from_str(EXAMPLE_RULESET).map_err(|e| e.to_string())?),
        };
        let (ruleset, probe_count) = match &ruleset_json {
            Some(json) => {
                let (parsed, sha256) = Ruleset::parse(json).map_err(|e| e.to_string())?;
                let probes = parsed.probes.len() as u32;
                (
                    Some(RulesetRef {
                        id: parsed.id,
                        version: parsed.version,
                        sha256,
                    }),
                    probes,
                )
            }
            None => (None, 0),
        };
        debug_assert!(
            ruleset_json
                .as_ref()
                .is_none_or(|j| ruleset_sha256(j).is_ok())
        );

        let now = self.now();
        let code_expires_unix = now + i64::from(spec.code_ttl_s.unwrap_or(600));
        let info = SessionInfo {
            community: Community {
                name: "SPECTRA mock backend".into(),
                icon_url: None,
            },
            admin: AdminInfo {
                display_name: "Mock Admin".into(),
                avatar_url: None,
            },
            expires_at: rfc3339(code_expires_unix),
            server_time: now,
            inventory_window_days: spec.inventory_window_days.unwrap_or(30),
            capabilities: caps,
            // Default: this server's own `/media/*` (stub, or relayed to an upstream).
            media_origin: caps.live_media.then(|| {
                self.config
                    .media_origin
                    .clone()
                    .unwrap_or_else(|| self.origin.clone())
            }),
            probe_count,
            ruleset,
            max_duration_s: spec.max_duration_s.unwrap_or(3600).max(1),
        };
        info.validate().map_err(|e| e.to_string())?;

        let code = random_code();
        let host_part = match self.origin.rsplit_once(':') {
            Some((_, port)) if port != "443" => format!("{}~{port}", self.config.public_host),
            _ => self.config.public_host.clone(),
        };
        let created = CreatedSession {
            file_name: format!("SPECTRA_{host_part}_{code}.exe"),
            link: format!("{}/check?spectra_session={code}", self.origin),
            code: code.clone(),
            session_info: info.clone(),
        };
        let (events_tx, _) = broadcast::channel(64);
        self.lock().sessions.insert(
            code,
            Session {
                info,
                ruleset_json,
                code_expires_unix,
                claim_nonces: HashMap::new(),
                claimed: None,
                ended: None,
                last_state: None,
                report: None,
                chats: Vec::new(),
                chat_ids: HashSet::new(),
                events: Vec::new(),
                events_tx,
                clock_offset: self.config.clock_offset_secs,
                media_log: Vec::new(),
                media_resources: HashMap::new(),
            },
        );
        Ok(created)
    }
}

impl Store {
    pub fn by_id(&mut self, session_id: &str) -> Option<&mut Session> {
        let code = self.ids.get(session_id)?;
        self.sessions.get_mut(code)
    }

    /// Sliding one-minute window per IP.
    pub fn allow_lookup(&mut self, ip: IpAddr, per_minute: usize) -> bool {
        let now = Instant::now();
        let window = self.lookups.entry(ip).or_default();
        while window
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60))
        {
            window.pop_front();
        }
        if window.len() >= per_minute {
            return false;
        }
        window.push_back(now);
        true
    }
}

impl Session {
    /// Before claim: the code deadline. After claim: claim time + `max_duration_s`.
    pub fn is_expired(&self) -> bool {
        let deadline = self
            .claimed
            .as_ref()
            .map_or(self.code_expires_unix, |c| c.expires_unix);
        now_unix() + self.clock_offset >= deadline
    }

    /// Appends to the replay log and broadcasts to connected SSE streams.
    pub fn push_event(&mut self, event: ControlEvent) -> u64 {
        let id = self.events.len() as u64 + 1;
        if let ControlEvent::SessionEnded(ended) = &event {
            self.ended = Some(format!("{:?}", ended.reason));
        }
        self.events.push((id, event.clone()));
        let _ = self.events_tx.send((id, event)); // no subscribers is fine
        id
    }
}

pub fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

pub fn rfc3339(unix: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    // ponytail: a mock may fall back to zeros if the OS RNG fails; a real backend must not.
    let _ = getrandom::fill(&mut bytes);
    bytes
}

pub fn random_token(prefix: &str) -> String {
    use base64::Engine;
    format!(
        "{prefix}_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes::<24>())
    )
}

fn random_code() -> String {
    random_bytes::<CODE_LEN>()
        .iter()
        .map(|b| CODE_ALPHABET[usize::from(*b) % CODE_ALPHABET.len()] as char)
        .collect()
}

pub fn random_unit() -> f64 {
    f64::from(u32::from_le_bytes(random_bytes::<4>())) / f64::from(u32::MAX)
}
