//! Discovery, pre-consent session info, claim and the in-session client → backend
//! messages (DESIGN §12.2–12.3).
//!
//! Messages the client *receives* ignore unknown fields: a newer backend may add
//! optional fields in a MINOR protocol version.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::PROTOCOL_VERSION;
use crate::common::{Capabilities, ClientInfo, RulesetRef, Stage};
use crate::rules::Ruleset;
use crate::session_source::SessionSource;

/// Well-known discovery path, relative to the session origin.
pub const DISCOVERY_PATH: &str = "/.well-known/spectra";

/// Longest chat message, in characters (D30).
pub const MAX_CHAT_CHARS: usize = 1000;

/// `GET /.well-known/spectra`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Discovery {
    /// Base URL of the API, ending with `/`. Must have the same origin as the
    /// session (DESIGN §12.2). Endpoint paths are resolved relative to it.
    pub api_base: String,
    /// Protocol versions the backend speaks, `MAJOR.MINOR`.
    pub protocol_versions: Vec<String>,
    pub min_client_version: String,
    pub releases_url: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DiscoveryError {
    #[error("api_base is not a valid https URL")]
    InvalidApiBase,
    #[error("api_base points to a different origin than the session")]
    ForeignOrigin,
    #[error("backend does not speak protocol {PROTOCOL_VERSION}")]
    ProtocolUnsupported,
}

impl Discovery {
    /// Checks that the API lives on the origin shown to the player and speaks our
    /// protocol MAJOR. Returns the API base URL.
    pub fn validate_for(&self, source: &SessionSource) -> Result<Url, DiscoveryError> {
        let api = Url::parse(&self.api_base).map_err(|_| DiscoveryError::InvalidApiBase)?;
        let well_formed = api.scheme() == "https"
            && api.username().is_empty()
            && api.password().is_none()
            && api.path().ends_with('/')
            && api.query().is_none()
            && api.fragment().is_none();
        if !well_formed {
            return Err(DiscoveryError::InvalidApiBase);
        }
        if api.host_str() != Some(source.host()) || api.port() != source.port() {
            return Err(DiscoveryError::ForeignOrigin);
        }
        let ours = major(PROTOCOL_VERSION);
        if !self.protocol_versions.iter().any(|v| major(v) == ours) {
            return Err(DiscoveryError::ProtocolUnsupported);
        }
        Ok(api)
    }
}

fn major(version: &str) -> Option<&str> {
    version.split_once('.').map(|(major, _)| major)
}

/// `GET /v1/sessions/{code}` — everything the player consents to, before consent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionInfo {
    pub community: Community,
    pub admin: AdminInfo,
    #[schemars(extend("format" = "date-time"))]
    pub expires_at: String,
    /// Backend clock, unix seconds. Clients sign with this offset (DESIGN §12.4).
    pub server_time: i64,
    /// Inventory window N in days (D14).
    #[schemars(range(min = 1, max = 90))]
    pub inventory_window_days: u16,
    pub capabilities: Capabilities,
    /// `https://host[:port]` of the media server; present iff `capabilities.live_media`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_origin: Option<String>,
    /// Number of probes the player agrees to (D25). The list itself is shown after the scan.
    pub probe_count: u32,
    /// Present iff `capabilities.backend_rules`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset: Option<RulesetRef>,
    /// Session time limit (D29); recommended 3600.
    pub max_duration_s: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Community {
    /// Untrusted text, shown with a "reported by the server" mark.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdminInfo {
    /// Untrusted text.
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
}

/// `POST /v1/sessions/{code}/claim`, signed with the new key (proof of possession).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClaimRequest {
    /// Ed25519 public key, base64url without padding.
    pub client_public_key: String,
    pub client: ClientInfo,
    pub consent: Consent,
}

/// What the player saw and agreed to. The backend must reject a claim whose consent
/// does not match its own session info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Consent {
    #[schemars(extend("format" = "date-time"))]
    pub accepted_at: String,
    pub items: Vec<ConsentItem>,
    pub capabilities: Capabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_origin: Option<String>,
    pub probe_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConsentItem {
    SystemScan,
    ScreenShare,
    Microphone,
    Recording,
    BackendProbes,
    Chat,
}

/// Response to a successful claim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClaimResponse {
    pub session_id: String,
    /// Bearer token for all later requests (which are also signed).
    pub session_token: String,
    pub server_time: i64,
    #[schemars(extend("format" = "date-time"))]
    pub expires_at: String,
    /// SSE endpoint (absolute URL on the API origin).
    pub control_url: String,
    /// Must equal the capabilities shown before consent.
    pub capabilities: Capabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaConfig>,
    /// Full ruleset, kept as received JSON: its hash (`rules::ruleset_sha256`) must
    /// equal `SessionInfo.ruleset.sha256`. Parse with `Ruleset::parse`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Ruleset>")]
    pub ruleset: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<Challenge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MediaConfig {
    /// WHIP endpoint for screen + microphone (RFC 9725). Origin must equal `media_origin`.
    pub whip_url: String,
    /// WHEP endpoint for the admin's voice.
    pub whep_url: String,
    /// Bearer token for WHIP/WHEP. Never handed to the WebView.
    pub media_token: String,
    pub ice_servers: Vec<IceServer>,
}

/// Same shape as WebRTC `RTCIceServer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IceServer {
    pub urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Challenge {
    /// Code the player types in the in-game chat (D20).
    pub code: String,
}

/// `POST /v1/sessions/{id}/state` — progress and heartbeat (every 15 s).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StateUpdate {
    pub stage: Stage,
    pub stage_status: StageStatus,
    #[schemars(range(max = 100))]
    pub percent: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub displays: Option<DisplayState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    Running,
    Done,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DisplayState {
    pub count: u8,
    /// Approximate (WebRTC exposes no monitor id, DESIGN §7.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streamed_index: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MediaState {
    pub publishing: bool,
    pub listening: bool,
}

/// `POST /v1/sessions/{id}/end` — the player (or the client) ends the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EndRequest {
    pub reason: EndReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// The player pressed "End check".
    PlayerStopped,
    /// Claim response differs from what the player consented to (DESIGN §8.2).
    ConsentMismatch,
    /// The client cannot continue (details in `detail`).
    ClientError,
}

/// `POST /v1/sessions/{id}/chat` — a message from the player (D30).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PlayerChatMessage {
    /// Client-generated id; the backend deduplicates retries by it.
    pub client_msg_id: String,
    #[schemars(length(min = 1, max = 1000))]
    pub text: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn discovery(api_base: &str, versions: &[&str]) -> Discovery {
        Discovery {
            api_base: api_base.into(),
            protocol_versions: versions.iter().map(|v| v.to_string()).collect(),
            min_client_version: "0.1.0".into(),
            releases_url: "https://example.invalid/releases".into(),
        }
    }

    #[test]
    fn discovery_requires_same_origin_https_and_major() {
        let src = SessionSource::from_file_name("SPECTRA_cs.example.com_K7F2QX9A3M.exe").unwrap();
        let ok = discovery("https://cs.example.com/spectra-api/", &["1.0", "2.0"]);
        assert_eq!(ok.validate_for(&src).unwrap().path(), "/spectra-api/");

        let cases = [
            (
                discovery("https://evil.example/api/", &["1.0"]),
                DiscoveryError::ForeignOrigin,
            ),
            (
                discovery("https://cs.example.com:8443/api/", &["1.0"]),
                DiscoveryError::ForeignOrigin,
            ),
            (
                discovery("http://cs.example.com/api/", &["1.0"]),
                DiscoveryError::InvalidApiBase,
            ),
            (
                discovery("https://u@cs.example.com/api", &["1.0"]),
                DiscoveryError::InvalidApiBase,
            ),
            (
                discovery("https://cs.example.com/api", &["1.0"]),
                DiscoveryError::InvalidApiBase,
            ), // no trailing slash
            (
                discovery("https://cs.example.com/api/", &["2.0", "0.9"]),
                DiscoveryError::ProtocolUnsupported,
            ),
        ];
        for (d, expected) in cases {
            assert_eq!(d.validate_for(&src), Err(expected), "{}", d.api_base);
        }
    }

    #[test]
    fn received_messages_ignore_unknown_fields() {
        let info: Discovery = serde_json::from_str(
            r#"{"api_base":"https://a.example/","protocol_versions":["1.7"],
                "min_client_version":"0.1.0","releases_url":"https://r.example","future":{"x":1}}"#,
        )
        .unwrap();
        assert_eq!(info.protocol_versions, ["1.7"]);
    }
}
