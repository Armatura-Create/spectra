//! Rulesets and probes sent by the backend (D5, D6, D25–D27, DESIGN §10.2, §9.12).
//!
//! Rules are data, never code. Unlike other received messages, rulesets are
//! **strict**: any unknown field or operator rejects the whole document, so a
//! rule is never "half understood". Evaluation lives in `spectra-rules` (phase P6).

use std::collections::HashSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::common::{Confidence, EvidenceClass, Severity};
use serde_json::Value;

use crate::jcs::{self, JcsError};
use crate::signing::sha256_hex;

/// Hard ceiling on probes per session (D25).
pub const MAX_PROBES: usize = 5000;
/// Time budget for executing all probes (D25).
pub const PROBE_TIME_BUDGET_SECS: u64 = 120;
pub const MAX_RULES: usize = 2000;
/// Deepest allowed nesting of `all`/`any`/`not`.
pub const MAX_CONDITION_DEPTH: usize = 16;
pub const MAX_PATH_CHARS: usize = 1024;

/// Variables allowed at the start of a probe path; expanded for the *player's*
/// profile, not the elevated process (DESIGN §7.1, §9.12).
pub const PATH_VARIABLES: [&str; 8] = [
    "%USERPROFILE%",
    "%APPDATA%",
    "%LOCALAPPDATA%",
    "%PROGRAMDATA%",
    "%PROGRAMFILES%",
    "%PROGRAMFILES(X86)%",
    "%STEAM%",
    "%CS2%",
];

/// Registry roots allowed in registry probes. `HKCU` means the player's hive (`HKU\<SID>`).
pub const REGISTRY_ROOTS: [&str; 3] = ["HKLM\\", "HKCU\\", "HKU\\"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Ruleset {
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// Probes run before evaluation. A ruleset may contain only probes and let the
    /// backend match results itself (D26).
    #[serde(default)]
    pub probes: Vec<Probe>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub version: u32,
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub evidence_class: EvidenceClass,
    /// Required: every finding must explain itself.
    #[schemars(length(min = 1))]
    pub explanation: String,
    /// What the admin should check next, in plain words (D43). Copied into the finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1))]
    pub advice: Option<String>,
    #[serde(default)]
    pub effect: Effect,
    pub when: Condition,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Produce a finding.
    #[default]
    Report,
    /// Hide findings of other rules for the matched facts (known-good software).
    Suppress,
}

/// Externally tagged: `{"all":[…]}`, `{"any":[…]}`, `{"not":{…}}`,
/// `{"match":{"fact":"…","where":[…]}}`, `{"finding":"rule-id"}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    All(Vec<Condition>),
    Any(Vec<Condition>),
    Not(Box<Condition>),
    /// True if at least one fact of the collection satisfies every predicate.
    Match(Match),
    /// True if the named rule produced a finding (correlation).
    Finding(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Match {
    /// Fact collection, e.g. `inventory.drivers`.
    pub fact: String,
    #[serde(rename = "where")]
    pub predicates: Vec<Predicate>,
}

/// `{"field": "signature.status", "is": {"not_in": ["valid"]}}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Predicate {
    /// Dotted path inside the fact.
    pub field: String,
    pub is: Test,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Test {
    Eq(Scalar),
    In(Vec<Scalar>),
    NotIn(Vec<Scalar>),
    /// Rust `regex` syntax: linear time, no backtracking (AGENTS.md §4.10).
    Regex(String),
    /// `*` and `?`, case-insensitive (Windows paths).
    Glob(String),
    Range(Range),
    Exists(bool),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum Scalar {
    Bool(bool),
    Int(i64),
    Str(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Range {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub id: String,
    pub kind: ProbeKind,
    /// Exact path: no wildcards, no directory listing (D25).
    pub path: String,
    /// Required for `registry_value`, forbidden otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_name: Option<String>,
    pub collect: Vec<ProbeData>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    File,
    RegistryKey,
    RegistryValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProbeData {
    Exists,
    /// Size and timestamps (files), last write time (registry keys).
    Metadata,
    Sha256,
    Signature,
    /// Registry value only: `DWORD/QWORD/SZ/EXPAND_SZ`, ≤ 1 KiB, as a string (D27).
    Value,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RulesetError {
    #[error("too many probes: {0} > {MAX_PROBES}")]
    TooManyProbes(usize),
    #[error("too many rules: {0} > {MAX_RULES}")]
    TooManyRules(usize),
    #[error("duplicate id `{0}`")]
    DuplicateId(String),
    #[error("probe `{id}`: {reason}")]
    InvalidProbe { id: String, reason: &'static str },
    #[error("rule `{0}` nests conditions deeper than {MAX_CONDITION_DEPTH}")]
    TooDeep(String),
    #[error("ruleset does not match the schema: {0}")]
    Parse(String),
    #[error("ruleset cannot be canonicalized: {0}")]
    Canonicalization(String),
}

impl Ruleset {
    /// Structural and safety checks that do not need the fact model.
    /// (Fact names and regex syntax are checked by `spectra-rules`.)
    pub fn validate(&self) -> Result<(), RulesetError> {
        if self.probes.len() > MAX_PROBES {
            return Err(RulesetError::TooManyProbes(self.probes.len()));
        }
        if self.rules.len() > MAX_RULES {
            return Err(RulesetError::TooManyRules(self.rules.len()));
        }
        let mut ids = HashSet::new();
        for id in self
            .rules
            .iter()
            .map(|r| &r.id)
            .chain(self.probes.iter().map(|p| &p.id))
        {
            if !ids.insert(id) {
                return Err(RulesetError::DuplicateId(id.clone()));
            }
        }
        for rule in &self.rules {
            if depth(&rule.when) > MAX_CONDITION_DEPTH {
                return Err(RulesetError::TooDeep(rule.id.clone()));
            }
        }
        self.probes.iter().try_for_each(Probe::validate)
    }

    /// Parses and validates a ruleset exactly as received, and returns it with its
    /// pinned hash `sha256_hex(JCS(received JSON))` (D25).
    ///
    /// The hash is taken over the *received* JSON, not a re-serialization: defaults
    /// such as `effect` must not change the hash the backend computed on its side.
    pub fn parse(received: &Value) -> Result<(Self, String), RulesetError> {
        let ruleset: Self = serde_json::from_value(received.clone())
            .map_err(|e| RulesetError::Parse(e.to_string()))?;
        ruleset.validate()?;
        Ok((ruleset, ruleset_sha256(received)?))
    }
}

/// `sha256_hex(JCS(ruleset JSON))`; backends compute the same over the JSON they send.
pub fn ruleset_sha256(ruleset_json: &Value) -> Result<String, RulesetError> {
    let canonical = jcs::canonicalize(ruleset_json)
        .map_err(|e: JcsError| RulesetError::Canonicalization(e.to_string()))?;
    Ok(sha256_hex(&canonical))
}

fn depth(c: &Condition) -> usize {
    match c {
        Condition::All(cs) | Condition::Any(cs) => 1 + cs.iter().map(depth).max().unwrap_or(0),
        Condition::Not(c) => 1 + depth(c),
        Condition::Match(_) | Condition::Finding(_) => 1,
    }
}

impl Probe {
    fn validate(&self) -> Result<(), RulesetError> {
        let fail = |reason| {
            Err(RulesetError::InvalidProbe {
                id: self.id.clone(),
                reason,
            })
        };
        let path = self.path.as_str();

        if path.is_empty() || path.chars().count() > MAX_PATH_CHARS {
            return fail("path is empty or too long");
        }
        if path.contains(['*', '?', '\0']) {
            return fail("wildcards are not allowed");
        }
        if path.split(['\\', '/']).any(|segment| segment == "..") {
            return fail("`..` segments are not allowed");
        }
        if self.collect.is_empty() {
            return fail("nothing to collect");
        }
        let is_registry = self.kind != ProbeKind::File;
        if is_registry {
            if !REGISTRY_ROOTS
                .iter()
                .any(|root| starts_with_ignore_case(path, root))
            {
                return fail("registry path must start with HKLM\\, HKCU\\ or HKU\\");
            }
        } else if !is_absolute_file_path(path) {
            return fail(
                "file path must be absolute (X:\\…) or start with an allowed %VARIABLE%\\",
            );
        }
        if (self.kind == ProbeKind::RegistryValue) != self.value_name.is_some() {
            return fail("value_name is required for registry_value and only for it");
        }
        if self.collect.contains(&ProbeData::Value) && self.kind != ProbeKind::RegistryValue {
            return fail("`value` can only be collected from registry_value");
        }
        if is_registry
            && self
                .collect
                .iter()
                .any(|c| matches!(c, ProbeData::Sha256 | ProbeData::Signature))
        {
            return fail("sha256/signature apply to files only");
        }
        Ok(())
    }
}

fn starts_with_ignore_case(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn is_absolute_file_path(path: &str) -> bool {
    let b = path.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    drive
        || PATH_VARIABLES
            .iter()
            .any(|var| starts_with_ignore_case(path, var) && path[var.len()..].starts_with('\\'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(
        kind: ProbeKind,
        path: &str,
        value_name: Option<&str>,
        collect: &[ProbeData],
    ) -> Probe {
        Probe {
            id: "p".into(),
            kind,
            path: path.into(),
            value_name: value_name.map(Into::into),
            collect: collect.to_vec(),
        }
    }

    #[test]
    fn parses_the_design_example() {
        let rs: Ruleset = serde_json::from_str(
            r#"{"id":"community.example","version":"3","rules":[{
                "id":"community.example/unsigned-dll-near-cs2","version":3,
                "title":"Unsigned DLL in the CS2 directory","category":"game_integrity",
                "severity":"high","confidence":"medium","evidence_class":"observable",
                "explanation":"…",
                "when":{"match":{"fact":"cs2.install.files","where":[
                    {"field":"ext","is":{"in":[".dll"]}},
                    {"field":"signature.status","is":{"not_in":["valid"]}}]}}}]}"#,
        )
        .unwrap();
        rs.validate().unwrap();
        assert_eq!(rs.rules[0].effect, Effect::Report);
    }

    #[test]
    fn unknown_fields_and_operators_reject_the_ruleset() {
        let unknown_op = r#"{"id":"x","version":"1","rules":[{"id":"r","version":1,"title":"t","category":"c",
            "severity":"low","confidence":"low","evidence_class":"indicator","explanation":"e",
            "when":{"match":{"fact":"f","where":[{"field":"a","is":{"startswith":"x"}}]}}}]}"#;
        assert!(serde_json::from_str::<Ruleset>(unknown_op).is_err());
        assert!(
            serde_json::from_str::<Ruleset>(r#"{"id":"x","version":"1","script":"rm -rf"}"#)
                .is_err()
        );
    }

    #[test]
    fn probe_rules() {
        use ProbeData::*;
        use ProbeKind::*;
        let ok = [
            probe(File, "%APPDATA%\\X\\loader.dat", None, &[Exists, Sha256]),
            probe(File, "c:\\Tools\\x.exe", None, &[Signature]),
            probe(RegistryValue, "HKCU\\Software\\X", Some("Path"), &[Value]),
            probe(RegistryKey, "hklm\\SOFTWARE\\X", None, &[Exists, Metadata]),
        ];
        for p in &ok {
            p.validate().unwrap();
        }
        let bad = [
            probe(File, "%APPDATA%\\X\\*.dll", None, &[Exists]),
            probe(File, "relative\\x.exe", None, &[Exists]),
            probe(File, "%TEMP%\\x.exe", None, &[Exists]), // variable not allowed
            probe(File, "C:\\a\\..\\Windows\\x", None, &[Exists]),
            probe(File, "C:\\x.exe", None, &[]),
            probe(File, "C:\\x.exe", None, &[Value]),
            probe(RegistryValue, "HKCU\\Software\\X", None, &[Value]),
            probe(RegistryKey, "HKCR\\X", None, &[Exists]),
            probe(RegistryKey, "HKLM\\X", None, &[Sha256]),
        ];
        for p in &bad {
            assert!(p.validate().is_err(), "{p:?}");
        }
    }

    #[test]
    fn ruleset_limits() {
        let p = probe(ProbeKind::File, "C:\\x.exe", None, &[ProbeData::Exists]);
        let dup = Ruleset {
            id: "x".into(),
            version: "1".into(),
            rules: vec![],
            probes: vec![p.clone(), p.clone()],
        };
        assert_eq!(dup.validate(), Err(RulesetError::DuplicateId("p".into())));

        let many = (0..=MAX_PROBES)
            .map(|i| Probe {
                id: i.to_string(),
                ..p.clone()
            })
            .collect();
        let too_many = Ruleset {
            id: "x".into(),
            version: "1".into(),
            rules: vec![],
            probes: many,
        };
        assert_eq!(
            too_many.validate(),
            Err(RulesetError::TooManyProbes(MAX_PROBES + 1))
        );
    }

    #[test]
    fn hash_covers_received_json_not_reserialization() {
        let a: Value = serde_json::from_str(r#"{"id":"x","version":"1","probes":[]}"#).unwrap();
        let b: Value =
            serde_json::from_str(r#"{ "probes" : [ ], "version" : "1", "id" : "x" }"#).unwrap();
        let c: Value = serde_json::from_str(r#"{"id":"x","version":"1"}"#).unwrap();
        let (_, ha) = Ruleset::parse(&a).unwrap();
        let (_, hb) = Ruleset::parse(&b).unwrap();
        let (_, hc) = Ruleset::parse(&c).unwrap();
        assert_eq!(ha, hb, "formatting and key order do not matter");
        assert_ne!(ha, hc, "an omitted field is a different document");
        assert!(matches!(
            Ruleset::parse(&serde_json::json!({"id": "x"})),
            Err(RulesetError::Parse(_))
        ));
    }
}
