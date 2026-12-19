//! Control channel: backend → client Server-Sent Events (D22, DESIGN §12.6).
//!
//! On the wire every event is an SSE frame `event: <name>` + `data: <json>`.
//! Its canonical JSON form (used by the schema and examples) is
//! `{"event": "<name>", "data": {...}}`. Unknown event names are ignored, so a
//! backend may add events in a MINOR protocol version.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum ControlEvent {
    AdminJoined(AdminJoined),
    AdminLeft(Empty),
    RequestMonitorSwitch(MonitorSwitch),
    RecordingStarted(Empty),
    RecordingStopped(Empty),
    ChallengeIssued(ChallengeIssued),
    IdentityResult(IdentityResult),
    ChatMessage(AdminChatMessage),
    SessionExpiring(SessionExpiring),
    SessionEnded(SessionEnded),
    Ping(Empty),
}

#[derive(Debug, thiserror::Error)]
#[error("malformed `{event}` event: {source}")]
pub struct EventError {
    pub event: String,
    #[source]
    pub source: serde_json::Error,
}

impl ControlEvent {
    pub const NAMES: [&'static str; 11] = [
        "admin_joined",
        "admin_left",
        "request_monitor_switch",
        "recording_started",
        "recording_stopped",
        "challenge_issued",
        "identity_result",
        "chat_message",
        "session_expiring",
        "session_ended",
        "ping",
    ];

    /// Decodes one SSE frame. `Ok(None)` for event names this client does not know.
    pub fn from_sse(event: &str, data: &str) -> Result<Option<Self>, EventError> {
        if !Self::NAMES.contains(&event) {
            return Ok(None);
        }
        let data = if data.trim().is_empty() { "{}" } else { data };
        let error = |source| EventError {
            event: event.to_owned(),
            source,
        };
        let data: serde_json::Value = serde_json::from_str(data).map_err(error)?;
        serde_json::from_value(serde_json::json!({ "event": event, "data": data }))
            .map(Some)
            .map_err(error)
    }
}

/// Payload of events that carry no data. Accepts (and ignores) any fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Empty {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdminJoined {
    /// Untrusted text.
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MonitorSwitch {
    /// Monitor the admin asks for, if known; otherwise the player picks. 0-based,
    /// in the order of `displays.streamed_index` (left to right, then top to bottom).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_index: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChallengeIssued {
    pub code: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IdentityResult {
    pub status: IdentityStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IdentityStatus {
    Confirmed,
    Mismatch,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdminChatMessage {
    pub id: String,
    /// Untrusted text, shown as plain text only.
    #[schemars(length(min = 1, max = 1000))]
    pub text: String,
    #[schemars(extend("format" = "date-time"))]
    pub sent_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionExpiring {
    pub seconds_left: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionEnded {
    pub reason: SessionEndedReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionEndedReason {
    Admin,
    Expired,
    PlayerStopped,
    ConnectionLost,
    /// Client-side catch-all for reasons added in a later MINOR version. Never sent by backends.
    #[serde(other)]
    Other,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_known_events() {
        let e =
            ControlEvent::from_sse("admin_joined", r#"{"display_name":"Alex","extra":1}"#).unwrap();
        assert!(
            matches!(e, Some(ControlEvent::AdminJoined(AdminJoined { ref display_name, .. })) if display_name == "Alex")
        );

        assert_eq!(
            ControlEvent::from_sse("ping", "").unwrap(),
            Some(ControlEvent::Ping(Empty {}))
        );
        assert_eq!(
            ControlEvent::from_sse("session_ended", r#"{"reason":"something_new"}"#).unwrap(),
            Some(ControlEvent::SessionEnded(SessionEnded {
                reason: SessionEndedReason::Other
            }))
        );
    }

    #[test]
    fn ignores_unknown_and_rejects_malformed() {
        assert_eq!(
            ControlEvent::from_sse("confetti", r#"{"x":1}"#).unwrap(),
            None
        );
        assert!(ControlEvent::from_sse("challenge_issued", r#"{"cod":"X"}"#).is_err());
        assert!(ControlEvent::from_sse("ping", "not json").is_err());
    }

    #[test]
    fn names_cover_every_variant() {
        // Serialize one of each variant and check its tag is listed in NAMES.
        let all = [
            ControlEvent::AdminJoined(AdminJoined {
                display_name: "a".into(),
                avatar_url: None,
            }),
            ControlEvent::AdminLeft(Empty {}),
            ControlEvent::RequestMonitorSwitch(MonitorSwitch { target_index: None }),
            ControlEvent::RecordingStarted(Empty {}),
            ControlEvent::RecordingStopped(Empty {}),
            ControlEvent::ChallengeIssued(ChallengeIssued { code: "c".into() }),
            ControlEvent::IdentityResult(IdentityResult {
                status: IdentityStatus::Confirmed,
            }),
            ControlEvent::ChatMessage(AdminChatMessage {
                id: "1".into(),
                text: "t".into(),
                sent_at: "x".into(),
            }),
            ControlEvent::SessionExpiring(SessionExpiring { seconds_left: 1 }),
            ControlEvent::SessionEnded(SessionEnded {
                reason: SessionEndedReason::Admin,
            }),
            ControlEvent::Ping(Empty {}),
        ];
        let names: Vec<String> = all
            .iter()
            .map(|e| {
                serde_json::to_value(e).unwrap()["event"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(names, ControlEvent::NAMES);
    }
}
