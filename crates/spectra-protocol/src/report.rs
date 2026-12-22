//! Investigation report (DESIGN §11). Uploaded inside a signed
//! [`ReportEnvelope`](crate::signing::ReportEnvelope).
//!
//! Invariants (DESIGN §11.3):
//! - numbers are safe integers only; 64-bit values (USN, QWORD, file ids) are decimal strings;
//! - "clean" = `status: completed` and no findings; any other status is never clean;
//! - a missing value is `null` plus a reason in the check's `limitations`;
//! - arrays are sorted deterministically by the producer.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::{ClientInfo, Confidence, EvidenceClass, RulesetRef, Severity, Stage};

pub const REPORT_SCHEMA: &str = "spectra.report/1";

/// Limitations that every report states, whatever was found (DESIGN §9, §18).
pub const STANDARD_LIMITATIONS: [&str; 4] = [
    "no_kernel_visibility",
    "no_cs2_memory_inspection",
    "dma_and_external_hardware_not_detectable",
    "client_can_be_forged_verify_with_live_session",
];

type Timestamp = String;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Report {
    /// Always [`REPORT_SCHEMA`].
    pub schema: String,
    /// UUID v4; also the upload `Idempotency-Key`.
    pub report_id: String,
    pub session_id: String,
    pub client: ClientInfo,
    pub rules: RulesSummary,
    pub timing: Timing,
    pub environment: Environment,
    pub identity_binding: IdentityBinding,
    pub checks: Vec<CheckResult>,
    pub findings: Vec<Finding>,
    pub inventory: Inventory,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RulesSummary {
    pub builtin_version: String,
    pub backend_ruleset: Option<RulesetRef>,
    pub rejected: Vec<RejectedRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RejectedRule {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Timing {
    #[schemars(extend("format" = "date-time"))]
    pub started_at: Timestamp,
    #[schemars(extend("format" = "date-time"))]
    pub finished_at: Timestamp,
    pub duration_ms: u64,
    /// `server_time − local clock`, applied to request signatures (DESIGN §12.4).
    pub clock_skew_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Environment {
    pub os: OsInfo,
    pub security: SecurityState,
    pub elevation: Elevation,
    pub displays: DisplaySummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OsInfo {
    pub product: String,
    pub display_version: Option<String>,
    pub build: u32,
    pub ubr: Option<u32>,
    pub arch: String,
    /// Last boot as Windows reports it (WMI `LastBootUpTime`). With Fast Startup
    /// a shutdown is not a boot: then it is the last restart.
    #[schemars(extend("format" = "date-time"))]
    pub boot_time: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecurityState {
    pub secure_boot: Option<bool>,
    pub hvci: Option<bool>,
    pub test_signing: Option<bool>,
    pub kernel_debug: Option<bool>,
    pub vulnerable_driver_blocklist: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Elevation {
    pub mode: ElevationMode,
    pub process_sid: String,
    pub interactive_sid: Option<String>,
}

/// `other_account`: UAC was approved with another account's credentials, so the
/// client reads the interactive player's profile explicitly (DESIGN §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ElevationMode {
    SameAccount,
    OtherAccount,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DisplaySummary {
    pub count: u8,
    /// As in `/state`: 0-based, left to right, then top to bottom.
    pub streamed_index: Option<u8>,
}

/// Client-side identity signals. All self-reported; binding is decided by the backend
/// (IP, in-game challenge, live screen — D20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IdentityBinding {
    pub steam: Option<SteamIdentity>,
    pub challenge: ChallengeState,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SteamIdentity {
    /// SteamID64 as a decimal string (64-bit).
    #[schemars(regex(pattern = r"^[0-9]{17}$"))]
    pub active_steamid64: Option<String>,
    /// 730 = CS2 running.
    pub running_app_id: Option<u32>,
    pub known_accounts: Vec<SteamAccount>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SteamAccount {
    #[schemars(regex(pattern = r"^[0-9]{17}$"))]
    pub steamid64: String,
    pub most_recent: bool,
    #[schemars(extend("format" = "date-time"))]
    pub last_login: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChallengeState {
    pub issued: bool,
    #[schemars(extend("format" = "date-time"))]
    pub displayed_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckResult {
    /// e.g. `history.usn` (DESIGN §9).
    pub id: String,
    pub stage: Stage,
    pub status: CheckStatus,
    pub duration_ms: u64,
    pub coverage: Option<Coverage>,
    pub truncated: bool,
    pub limitations: Vec<String>,
    pub errors: Vec<CheckError>,
    /// Path of the related inventory section, e.g. `inventory.usn`.
    pub inventory_ref: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Completed,
    Partial,
    Failed,
    Unavailable,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Coverage {
    #[schemars(extend("format" = "date-time"))]
    pub from: Option<Timestamp>,
    #[schemars(extend("format" = "date-time"))]
    pub to: Option<Timestamp>,
    pub requested_days: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckError {
    /// Win32/NTSTATUS name or a client code such as `timeout`, `panic`.
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub rule_version: u32,
    pub source: RuleSource,
    pub category: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub evidence_class: EvidenceClass,
    pub title: String,
    pub explanation: String,
    /// The rule's hint for the admin: what to check next (D43).
    pub advice: Option<String>,
    pub evidence: Vec<EvidenceRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleSource {
    Builtin,
    Backend,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceRef {
    /// Path of the fact, e.g. `inventory.drivers[3]`.
    #[serde(rename = "ref")]
    pub fact_ref: String,
    pub summary: String,
}

/// File metadata (DESIGN §11.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FileMeta {
    pub path: String,
    pub size: Option<u64>,
    #[schemars(extend("format" = "date-time"))]
    pub created: Option<Timestamp>,
    #[schemars(extend("format" = "date-time"))]
    pub modified: Option<Timestamp>,
    #[schemars(regex(pattern = r"^[0-9a-f]{64}$"))]
    pub sha256: Option<String>,
    pub sha256_skipped: Option<HashSkip>,
    pub signature: SignatureInfo,
    pub version_info: Option<VersionInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HashSkip {
    TooLarge,
    AccessDenied,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    pub kind: SignatureKind,
    pub signer: Option<String>,
    pub issuer: Option<String>,
    #[schemars(extend("format" = "date-time"))]
    pub signed_at: Option<Timestamp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Valid,
    Unsigned,
    Invalid,
    UntrustedRoot,
    Expired,
    NotChecked,
    Error,
}

/// Where the signature comes from. `package`: a file of an MSIX/AppX package,
/// covered by the package signature (`AppxSignature.p7x`) through the signed
/// block map (D39); `signer` is the package signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignatureKind {
    Embedded,
    Catalog,
    Package,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VersionInfo {
    pub company: Option<String>,
    pub product: Option<String>,
    pub original_filename: Option<String>,
    pub file_version: Option<String>,
}

/// Raw facts for manual review, limited to executable types and the N-day window (D14).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Inventory {
    pub processes: Vec<ProcessEntry>,
    pub drivers: Vec<DriverEntry>,
    pub prefetch: Vec<PrefetchEntry>,
    pub bam: Vec<BamEntry>,
    /// Always empty: `Amcache.hve` is held by the system (D40).
    pub amcache: Vec<AmcacheEntry>,
    /// Windows 11 launch record, instead of Amcache (D40).
    pub pca: Vec<PcaEntry>,
    pub usn_journals: Vec<UsnJournal>,
    pub usn: Vec<UsnEntry>,
    pub eventlog: Vec<EventLogEntry>,
    pub cs2: Option<Cs2Inventory>,
    pub devices: Vec<DeviceEntry>,
    pub defender: Option<DefenderInfo>,
    pub probes: Vec<ProbeResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProcessEntry {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub image: Option<FileMeta>,
    #[schemars(extend("format" = "date-time"))]
    pub started_at: Option<Timestamp>,
    pub session_id: Option<u32>,
    pub owner_sid: Option<String>,
    /// Only for `cs2.exe` and processes with an unsigned/invalid image (D28).
    pub command_line: Option<String>,
    /// This is the SPECTRA client: its own process, or another running copy of
    /// the same executable (same SHA-256; D44, D47).
    pub is_client: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DriverEntry {
    pub name: String,
    pub loaded: bool,
    pub service_name: Option<String>,
    pub start_type: Option<String>,
    pub image: Option<FileMeta>,
    /// Loaded, but its file is gone from disk.
    pub file_missing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrefetchEntry {
    pub executable: String,
    pub path_hash: String,
    pub run_count: u32,
    pub last_runs: Vec<Timestamp>,
    pub referenced_executables: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BamEntry {
    pub path: String,
    #[schemars(extend("format" = "date-time"))]
    pub last_executed: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AmcacheEntry {
    pub path: String,
    /// As stored by Windows.
    pub sha1: Option<String>,
    #[schemars(extend("format" = "date-time"))]
    pub recorded_at: Option<Timestamp>,
    pub publisher: Option<String>,
}

/// One program from the Program Compatibility Assistant's launch record
/// (`%SystemRoot%\appcompat\pca\PcaAppLaunchDic.txt`, Windows 11 22H2+): the
/// last launch of each program, no hashes (D40).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PcaEntry {
    pub path: String,
    #[schemars(extend("format" = "date-time"))]
    pub last_run: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UsnJournal {
    pub volume: String,
    /// 64-bit, decimal string.
    pub journal_id: String,
    #[schemars(extend("format" = "date-time"))]
    pub oldest_record_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UsnEntry {
    pub volume: String,
    /// 64-bit, decimal string.
    pub usn: String,
    #[schemars(extend("format" = "date-time"))]
    pub timestamp: Timestamp,
    pub path: String,
    /// e.g. `file_create`, `file_delete`, `rename_new_name`.
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EventLogEntry {
    pub channel: String,
    pub event_id: u32,
    pub provider: String,
    #[schemars(extend("format" = "date-time"))]
    pub time: Timestamp,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Cs2Inventory {
    pub install_path: Option<String>,
    pub build_id: Option<String>,
    pub launch_options: Option<String>,
    /// Executables in the game's binary directories.
    pub files: Vec<FileMeta>,
    /// `.cfg` and `.vcfg` files (D24, D38).
    pub configs: Vec<ConfigFile>,
    pub demos: Vec<DemoFile>,
    /// CS2's own record of third-party modules loaded into the game (D38);
    /// `null` without an active Steam account or without the record.
    pub trusted_launch: Option<TrustedLaunch>,
}

/// From `userdata\<active account>\730\local\cfg\trustedlaunch.cfg`, which CS2
/// appends to on every launch. Only launches within the N-day window (D14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrustedLaunch {
    /// Launches recorded within the window.
    pub launches: u32,
    /// Unique module paths from those launches, sorted by path.
    pub modules: Vec<TrustedLaunchModule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrustedLaunchModule {
    /// As recorded by CS2.
    pub path: String,
    /// Launches within the window that recorded this module.
    pub launches: u32,
    /// Latest such launch. CS2 stores the time with ~7-minute precision,
    /// rounded down.
    #[schemars(extend("format" = "date-time"))]
    pub last_seen: Option<Timestamp>,
    /// The file as it is on disk now; `null` if it no longer exists.
    pub file: Option<FileMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConfigFile {
    pub path: String,
    pub size: u64,
    /// ≤ 64 KiB per file, ≤ 1 MiB in total (D24).
    pub content: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DemoFile {
    pub name: String,
    pub size: u64,
    #[schemars(extend("format" = "date-time"))]
    pub modified: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceEntry {
    /// `pci`, `hid`, `usb`.
    pub class: String,
    pub instance_id: String,
    pub vendor_id: Option<String>,
    pub product_id: Option<String>,
    pub description: Option<String>,
    pub driver_service: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DefenderInfo {
    pub realtime_protection: Option<bool>,
    /// False when Windows denied access to the exclusion lists.
    pub exclusions_accessible: bool,
    pub path_exclusions: Vec<String>,
    pub process_exclusions: Vec<String>,
    pub extension_exclusions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProbeResult {
    pub probe_id: String,
    pub exists: Option<bool>,
    pub file: Option<FileMeta>,
    pub registry: Option<RegistryResult>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RegistryResult {
    #[schemars(extend("format" = "date-time"))]
    pub last_write: Option<Timestamp>,
    /// `dword`, `qword`, `sz`, `expand_sz`.
    pub value_type: Option<String>,
    /// Numbers as decimal strings; ≤ 1 KiB (D27).
    pub value: Option<String>,
}
