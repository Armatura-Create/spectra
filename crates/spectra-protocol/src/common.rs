//! Small types shared by several messages.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// How important a finding would be if true (DESIGN §10.3, D23).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// How reliable the conclusion is (DESIGN §10.3, D23).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// Kind of evidence (DESIGN §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceClass {
    /// A direct fact: a file exists, a driver is loaded, a signature is invalid.
    Observable,
    /// Suspicious, but has innocent explanations (a cleared event log).
    Indicator,
    /// A conclusion drawn from several facts.
    Heuristic,
}

/// Scan stages as shown to the player and the admin (DESIGN §9.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Preparation,
    Processes,
    Game,
    Kernel,
    History,
    Devices,
    Probes,
    Analysis,
    Upload,
    /// Report uploaded; the session stays open for the conversation with the admin.
    AwaitingAdmin,
}

/// Optional parts of the contract that this particular session uses.
/// Announced before consent and repeated in the claim response (must match).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Capabilities {
    /// Screen + microphone up (WHIP), admin voice down (WHEP).
    pub live_media: bool,
    /// The backend records the live session (D8).
    pub recording: bool,
    /// The backend issues an in-game challenge code (D20).
    pub identity_challenge: bool,
    /// The backend sends rules and/or probes (D5, D26).
    pub backend_rules: bool,
    /// Text chat fallback (D30).
    pub chat: bool,
}

/// Identifies a ruleset and pins its exact content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RulesetRef {
    pub id: String,
    pub version: String,
    /// `sha256_hex(JCS(ruleset))`, fixed before consent (D25).
    #[schemars(regex(pattern = r"^[0-9a-f]{64}$"))]
    pub sha256: String,
}

/// Client build information, self-reported (informational only, DESIGN §12.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientInfo {
    pub version: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    /// SHA-256 of the running executable as computed by itself. Not a security control.
    #[schemars(regex(pattern = r"^[0-9a-f]{64}$"))]
    pub binary_sha256: String,
}
