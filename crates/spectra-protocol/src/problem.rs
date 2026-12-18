//! Error responses: RFC 9457 Problem Details + a machine-readable `code` (DESIGN §12.5).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const CONTENT_TYPE: &str = "application/problem+json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProblemCode {
    /// 400: malformed body or violated schema.
    InvalidRequest,
    /// 400: claim consent does not match the session info (PROTOCOL §5).
    ConsentMismatch,
    SessionNotFound,
    SessionExpired,
    SessionConsumed,
    ProtocolUnsupported,
    SignatureInvalid,
    ReplayDetected,
    RateLimited,
    ReportConflict,
    ReportTooLarge,
    CapabilityUnavailable,
    /// Client-side catch-all for codes added in a later MINOR version. Never sent by backends.
    #[serde(other)]
    Unknown,
}

impl ProblemCode {
    /// Whether the client may retry the same request later (DESIGN §12.5).
    /// Network errors and 5xx without a body are retried by the caller regardless.
    pub fn is_retryable(self) -> bool {
        matches!(self, Self::RateLimited)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Problem {
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_uri: Option<String>,
    pub title: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub code: ProblemCode,
    /// Present with `protocol_unsupported`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_client_version: Option<String>,
    /// Present with `protocol_unsupported`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub releases_url: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_problem_and_tolerates_unknown_codes() {
        let p: Problem = serde_json::from_str(
            r#"{"title":"Too old","status":426,"code":"protocol_unsupported",
                "min_client_version":"0.2.0","releases_url":"https://example.invalid/r","extra":1}"#,
        )
        .unwrap();
        assert_eq!(p.code, ProblemCode::ProtocolUnsupported);
        assert_eq!(p.min_client_version.as_deref(), Some("0.2.0"));

        let p: Problem =
            serde_json::from_str(r#"{"title":"x","status":400,"code":"from_the_future"}"#).unwrap();
        assert_eq!(p.code, ProblemCode::Unknown);
        assert!(!p.code.is_retryable());
    }

    #[test]
    fn serializes_codes_in_snake_case() {
        assert_eq!(
            serde_json::to_string(&ProblemCode::ReplayDetected).unwrap(),
            r#""replay_detected""#
        );
    }
}
