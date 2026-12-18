//! SPECTRA rule engine (phase P6, DESIGN §10, PROTOCOL §8).
//!
//! Rules are data (D5). [`Engine::compile`] validates every rule against the
//! report schema and rejects what it cannot fully understand (the reason goes to
//! `report.rules.rejected`); [`Engine::evaluate`] runs over the report JSON and
//! returns findings that point at the exact facts (`inventory.processes[3]`).
//!
//! Semantics:
//! - `match`: true if at least one element of the collection satisfies every
//!   predicate; its evidence is all such elements (capped).
//! - `all` / `any` / `not`: boolean logic; evidence is the union of true branches.
//! - `finding`: true if that rule produced a finding (correlation); inherits its evidence.
//! - `effect: suppress`: evaluated first; matched elements are invisible to
//!   `report` rules (known-good software). Suppress rules cannot use `finding`.
//! - A missing or `null` field matches only `exists: false`.

pub mod facts;
pub mod glob;

use std::collections::{HashMap, HashSet};

use regex::{Regex, RegexBuilder};
use serde_json::Value;
use spectra_protocol::report::{EvidenceRef, Finding, RejectedRule, RuleSource};
use spectra_protocol::rules::{Condition, Effect, Rule, Ruleset, Scalar, Test};

use crate::facts::SchemaPaths;

/// Evidence entries kept per finding.
pub const MAX_EVIDENCE: usize = 50;
/// Compiled size limit per regular expression.
pub const MAX_REGEX_BYTES: usize = 1 << 20;

/// Version of the built-in rules shipped with this client.
pub const BUILTIN_VERSION: &str = "2026.12.1";
const BUILTIN_RULES: &str = include_str!("../builtin/meta.json");

/// The built-in meta-indicator rules (DESIGN §10.1).
pub fn builtin() -> Result<Ruleset, String> {
    let value: Value = serde_json::from_str(BUILTIN_RULES).map_err(|e| e.to_string())?;
    Ruleset::parse(&value)
        .map(|(ruleset, _)| ruleset)
        .map_err(|e| e.to_string())
}

enum Cond {
    All(Vec<Cond>),
    Any(Vec<Cond>),
    Not(Box<Cond>),
    Match {
        fact: String,
        predicates: Vec<(String, Check)>,
    },
    Finding(String),
}

enum Check {
    Eq(Scalar),
    In(Vec<Scalar>),
    NotIn(Vec<Scalar>),
    Regex(Regex),
    Glob(String),
    Range { min: Option<i64>, max: Option<i64> },
    Exists(bool),
}

struct Compiled {
    rule: Rule,
    source: RuleSource,
    when: Cond,
}

pub struct Engine {
    suppress: Vec<Compiled>,
    /// Report rules in dependency order (`finding` references first).
    report: Vec<Compiled>,
}

impl Engine {
    /// Compiles rulesets (built-in first, then the backend's). Rules that cannot be
    /// compiled are returned as rejected, never applied partially.
    pub fn compile(rulesets: &[(&Ruleset, RuleSource)]) -> (Self, Vec<RejectedRule>) {
        let paths = SchemaPaths::new();
        let mut rejected = Vec::new();
        let mut seen = HashSet::new();
        let mut compiled = Vec::new();
        let reject = |rejected: &mut Vec<RejectedRule>, id: &str, reason: String| {
            rejected.push(RejectedRule {
                id: id.to_owned(),
                reason,
            });
        };

        for (ruleset, source) in rulesets {
            for rule in &ruleset.rules {
                if !seen.insert(rule.id.clone()) {
                    reject(&mut rejected, &rule.id, "duplicate rule id".into());
                    continue;
                }
                match compile_cond(&rule.when, &paths) {
                    Ok(when) if rule.effect == Effect::Suppress && uses_finding(&when) => {
                        reject(
                            &mut rejected,
                            &rule.id,
                            "suppress rules cannot reference findings".into(),
                        );
                    }
                    Ok(when) => compiled.push(Compiled {
                        rule: rule.clone(),
                        source: *source,
                        when,
                    }),
                    Err(reason) => reject(&mut rejected, &rule.id, reason),
                }
            }
        }

        let (suppress, report): (Vec<_>, Vec<_>) = compiled
            .into_iter()
            .partition(|c| c.rule.effect == Effect::Suppress);
        let report = order_by_dependencies(report, &mut rejected);
        rejected.sort_by(|a, b| a.id.cmp(&b.id));
        (Self { suppress, report }, rejected)
    }

    /// Findings for a report (or any JSON with the same shape), sorted by rule id.
    pub fn evaluate(&self, facts: &Value) -> Vec<Finding> {
        let mut state = State {
            facts,
            suppressed: HashSet::new(),
            produced: HashMap::new(),
        };
        for rule in &self.suppress {
            if let Some(evidence) = state.eval(&rule.when) {
                state
                    .suppressed
                    .extend(evidence.into_iter().map(|(fact_ref, _)| fact_ref));
            }
        }
        let mut findings = Vec::new();
        for compiled in &self.report {
            let Some(mut evidence) = state.eval(&compiled.when) else {
                continue;
            };
            dedup(&mut evidence);
            let rule = &compiled.rule;
            findings.push(Finding {
                id: rule.id.clone(),
                rule_id: rule.id.clone(),
                rule_version: rule.version,
                source: compiled.source,
                category: rule.category.clone(),
                severity: rule.severity,
                confidence: rule.confidence,
                evidence_class: rule.evidence_class,
                title: rule.title.clone(),
                explanation: rule.explanation.clone(),
                evidence: evidence
                    .iter()
                    .take(MAX_EVIDENCE)
                    .map(|(fact_ref, summary)| EvidenceRef {
                        fact_ref: fact_ref.clone(),
                        summary: summary.clone(),
                    })
                    .collect(),
            });
            state.produced.insert(rule.id.clone(), evidence);
        }
        findings.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
        findings
    }
}

fn dedup(evidence: &mut Vec<(String, String)>) {
    let mut seen = HashSet::new();
    evidence.retain(|(fact_ref, _)| seen.insert(fact_ref.clone()));
}

fn uses_finding(cond: &Cond) -> bool {
    match cond {
        Cond::All(cs) | Cond::Any(cs) => cs.iter().any(uses_finding),
        Cond::Not(c) => uses_finding(c),
        Cond::Finding(_) => true,
        Cond::Match { .. } => false,
    }
}

fn dependencies(cond: &Cond, out: &mut Vec<String>) {
    match cond {
        Cond::All(cs) | Cond::Any(cs) => cs.iter().for_each(|c| dependencies(c, out)),
        Cond::Not(c) => dependencies(c, out),
        Cond::Finding(id) => out.push(id.clone()),
        Cond::Match { .. } => {}
    }
}

/// Topological order over `finding` references. Rules in a cycle, or depending
/// on a rule that does not exist or was rejected, are rejected.
fn order_by_dependencies(rules: Vec<Compiled>, rejected: &mut Vec<RejectedRule>) -> Vec<Compiled> {
    let mut pending: Vec<(Compiled, Vec<String>)> = rules
        .into_iter()
        .map(|c| {
            let mut deps = Vec::new();
            dependencies(&c.when, &mut deps);
            (c, deps)
        })
        .collect();
    let mut ordered: Vec<Compiled> = Vec::new();
    let mut done: HashSet<String> = HashSet::new();
    loop {
        let before = pending.len();
        let (ready, waiting): (Vec<_>, Vec<_>) = pending
            .into_iter()
            .partition(|(_, deps)| deps.iter().all(|d| done.contains(d)));
        for (compiled, _) in ready {
            done.insert(compiled.rule.id.clone());
            ordered.push(compiled);
        }
        pending = waiting;
        if pending.is_empty() || pending.len() == before {
            break;
        }
    }
    for (compiled, deps) in pending {
        let missing: Vec<_> = deps
            .iter()
            .filter(|d| !done.contains(*d))
            .cloned()
            .collect();
        rejected.push(RejectedRule {
            id: compiled.rule.id,
            reason: format!(
                "unresolved or cyclic finding references: {}",
                missing.join(", ")
            ),
        });
    }
    ordered
}

fn compile_cond(cond: &Condition, paths: &SchemaPaths) -> Result<Cond, String> {
    Ok(match cond {
        Condition::All(cs) => Cond::All(
            cs.iter()
                .map(|c| compile_cond(c, paths))
                .collect::<Result<_, _>>()?,
        ),
        Condition::Any(cs) => Cond::Any(
            cs.iter()
                .map(|c| compile_cond(c, paths))
                .collect::<Result<_, _>>()?,
        ),
        Condition::Not(c) => Cond::Not(Box::new(compile_cond(c, paths)?)),
        Condition::Finding(id) => Cond::Finding(id.clone()),
        Condition::Match(m) => {
            if !paths.is_collection(&m.fact) {
                return Err(format!("unknown fact collection `{}`", m.fact));
            }
            let mut predicates = Vec::with_capacity(m.predicates.len());
            for p in &m.predicates {
                if !paths.has_field(&m.fact, &p.field) {
                    return Err(format!("`{}` has no field `{}`", m.fact, p.field));
                }
                predicates.push((p.field.clone(), compile_test(&p.is)?));
            }
            Cond::Match {
                fact: m.fact.clone(),
                predicates,
            }
        }
    })
}

fn compile_test(test: &Test) -> Result<Check, String> {
    Ok(match test {
        Test::Eq(s) => Check::Eq(s.clone()),
        Test::In(list) => Check::In(list.clone()),
        Test::NotIn(list) => Check::NotIn(list.clone()),
        Test::Regex(pattern) => Check::Regex(
            RegexBuilder::new(pattern)
                .size_limit(MAX_REGEX_BYTES)
                .build()
                .map_err(|e| format!("invalid regex: {e}"))?,
        ),
        Test::Glob(pattern) => Check::Glob(pattern.clone()),
        Test::Range(r) => Check::Range {
            min: r.min,
            max: r.max,
        },
        Test::Exists(b) => Check::Exists(*b),
    })
}

type Evidence = Vec<(String, String)>;

struct State<'a> {
    facts: &'a Value,
    suppressed: HashSet<String>,
    produced: HashMap<String, Evidence>,
}

impl State<'_> {
    /// `None` = false; `Some(evidence)` = true.
    fn eval(&self, cond: &Cond) -> Option<Evidence> {
        match cond {
            Cond::All(cs) => {
                let mut evidence = Vec::new();
                for c in cs {
                    evidence.extend(self.eval(c)?);
                }
                Some(evidence)
            }
            Cond::Any(cs) => {
                let hits: Vec<Evidence> = cs.iter().filter_map(|c| self.eval(c)).collect();
                (!hits.is_empty()).then(|| hits.into_iter().flatten().collect())
            }
            Cond::Not(c) => self.eval(c).is_none().then(Vec::new),
            Cond::Finding(id) => self.produced.get(id).cloned(),
            Cond::Match { fact, predicates } => {
                let matched: Evidence = facts::elements(self.facts, fact)
                    .into_iter()
                    .filter(|(fact_ref, _)| !self.suppressed.contains(fact_ref))
                    .filter(|(_, element)| {
                        predicates
                            .iter()
                            .all(|(field, check)| check_field(element, field, check))
                    })
                    .map(|(fact_ref, element)| {
                        let summary = summary(element).unwrap_or_else(|| fact_ref.clone());
                        (fact_ref, summary)
                    })
                    .collect();
                (!matched.is_empty()).then_some(matched)
            }
        }
    }
}

fn check_field(element: &Value, field: &str, check: &Check) -> bool {
    match (check, facts::field(element, field)) {
        (Check::Exists(expected), value) => value.is_some() == *expected,
        (_, None) => false,
        (Check::Eq(s), Some(value)) => scalar_eq(value, s),
        (Check::In(list), Some(value)) => list.iter().any(|s| scalar_eq(value, s)),
        (Check::NotIn(list), Some(value)) => !list.iter().any(|s| scalar_eq(value, s)),
        (Check::Regex(re), Some(value)) => value.as_str().is_some_and(|text| re.is_match(text)),
        (Check::Glob(pattern), Some(value)) => value
            .as_str()
            .is_some_and(|text| glob::matches(pattern, text)),
        (Check::Range { min, max }, Some(value)) => value
            .as_i64()
            .is_some_and(|n| min.is_none_or(|m| n >= m) && max.is_none_or(|m| n <= m)),
    }
}

fn scalar_eq(value: &Value, scalar: &Scalar) -> bool {
    match scalar {
        Scalar::Bool(b) => value.as_bool() == Some(*b),
        Scalar::Int(i) => value.as_i64() == Some(*i),
        Scalar::Str(s) => value.as_str() == Some(s.as_str()),
    }
}

/// A short human label for a matched element.
fn summary(element: &Value) -> Option<String> {
    [
        "path",
        "image.path",
        "name",
        "executable",
        "steamid64",
        "probe_id",
        "id",
        "mode",
    ]
    .iter()
    .find_map(|key| {
        facts::field(element, key)
            .and_then(Value::as_str)
            .map(str::to_owned)
    })
}

#[cfg(test)]
mod tests;
