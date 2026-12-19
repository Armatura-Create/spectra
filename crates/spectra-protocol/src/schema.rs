//! JSON Schemas of every protocol document, generated from the Rust types.
//!
//! `spec/schemas/*.schema.json` are checked-in copies. The test
//! `checked_in_schemas_are_up_to_date` fails when a type changes without
//! regenerating them; regenerate with:
//!
//! ```sh
//! SPECTRA_BLESS=1 cargo test -p spectra-protocol schema
//! ```

use schemars::Schema;
use serde_json::Value;

macro_rules! documents {
    ($($name:literal => $ty:ty),* $(,)?) => {
        /// Document names; file `spec/schemas/<name>.schema.json`.
        pub const NAMES: &[&str] = &[$($name),*];

        pub fn schema(name: &str) -> Option<Schema> {
            match name {
                $($name => Some(schemars::schema_for!($ty)),)*
                _ => None,
            }
        }

        /// Deserializes `value` as document `name` (same rules the client applies).
        pub fn parse(name: &str, value: Value) -> Option<Result<(), String>> {
            match name {
                $($name => Some(serde_json::from_value::<$ty>(value).map(|_| ()).map_err(|e| e.to_string())),)*
                _ => None,
            }
        }
    };
}

documents! {
    "discovery" => crate::session::Discovery,
    "session-info" => crate::session::SessionInfo,
    "claim-request" => crate::session::ClaimRequest,
    "claim-response" => crate::session::ClaimResponse,
    "state-update" => crate::session::StateUpdate,
    "end-request" => crate::session::EndRequest,
    "player-chat-message" => crate::session::PlayerChatMessage,
    "control-event" => crate::events::ControlEvent,
    "ruleset" => crate::rules::Ruleset,
    "report" => crate::report::Report,
    "report-envelope" => crate::signing::ReportEnvelope,
    "problem" => crate::problem::Problem,
}

/// Paths in `value` that the schema of document `name` does not declare, e.g.
/// `inventory.processes[2].extra`. The generated schemas allow unknown fields
/// (receivers must tolerate MINOR additions), so a producer checks its own
/// output with this: every field the client sends must be in the schema
/// (AGENTS.md §5). Unknown `name` → `["<unknown document>"]`.
pub fn undeclared_fields(name: &str, value: &Value) -> Vec<String> {
    let Some(schema) = schema(name).and_then(|s| serde_json::to_value(s).ok()) else {
        return vec!["<unknown document>".into()];
    };
    let mut out = Vec::new();
    walk(&schema, &schema, value, "", &mut out);
    out
}

/// Follows `$ref` and picks the structured branch of `anyOf`/`oneOf` (`Option`).
fn resolve<'a>(root: &'a Value, mut node: &'a Value) -> &'a Value {
    for _ in 0..32 {
        if let Some(reference) = node.get("$ref").and_then(Value::as_str) {
            let name = reference.trim_start_matches("#/$defs/");
            match root.get("$defs").and_then(|d| d.get(name)) {
                Some(target) => node = target,
                None => return &Value::Null,
            }
        } else if let Some(options) = node
            .get("anyOf")
            .or_else(|| node.get("oneOf"))
            .and_then(Value::as_array)
        {
            let structured = options.iter().find(|o| {
                let o = resolve(root, o);
                o.get("properties").is_some() || o.get("items").is_some()
            });
            match structured.or_else(|| options.first()) {
                Some(option) => node = option,
                None => return &Value::Null,
            }
        } else {
            return node;
        }
    }
    &Value::Null
}

fn walk(root: &Value, node: &Value, value: &Value, path: &str, out: &mut Vec<String>) {
    let node = resolve(root, node);
    match value {
        Value::Object(map) => {
            let properties = node.get("properties");
            for (key, child) in map {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                match properties.and_then(|p| p.get(key)) {
                    Some(declared) => walk(root, declared, child, &child_path, out),
                    None => out.push(child_path),
                }
            }
        }
        Value::Array(items) => {
            if let Some(item_schema) = node.get("items") {
                for (i, item) in items.iter().enumerate() {
                    walk(root, item_schema, item, &format!("{path}[{i}]"), out);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    #[test]
    fn undeclared_fields_are_found_at_any_depth() {
        let example =
            std::fs::read_to_string(spec_dir().join("examples/report.typical.json")).unwrap();
        let mut report: Value = serde_json::from_str(&example).unwrap();
        assert_eq!(undeclared_fields("report", &report), Vec::<String>::new());

        report["inventory"]["processes"][0]["image"]["signature"]["extra"] = Value::Bool(true);
        report["rules"]["note"] = Value::from("x");
        let mut found = undeclared_fields("report", &report);
        found.sort();
        assert_eq!(
            found,
            ["inventory.processes[0].image.signature.extra", "rules.note"]
        );
    }

    fn spec_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec")
    }

    fn rendered(name: &str) -> String {
        let schema = schema(name).unwrap();
        serde_json::to_string_pretty(&schema).unwrap() + "\n"
    }

    #[test]
    fn checked_in_schemas_are_up_to_date() {
        let dir = spec_dir().join("schemas");
        let bless = std::env::var_os("SPECTRA_BLESS").is_some();
        let mut stale = Vec::new();
        for name in NAMES {
            let path = dir.join(format!("{name}.schema.json"));
            let expected = rendered(name);
            if bless {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(&path, &expected).unwrap();
            } else if std::fs::read_to_string(&path).ok().as_deref() != Some(expected.as_str()) {
                stale.push(path.display().to_string());
            }
        }
        assert!(
            stale.is_empty(),
            "stale schemas (run with SPECTRA_BLESS=1): {stale:#?}"
        );
    }

    /// Every `spec/examples/<name>.<case>.json` must validate against its schema
    /// and deserialize into the Rust type. Rulesets must also pass `Ruleset::parse`.
    #[test]
    fn examples_match_schemas_and_types() {
        let mut checked = 0;
        for entry in std::fs::read_dir(spec_dir().join("examples")).unwrap() {
            let path = entry.unwrap().path();
            let file = path.file_name().unwrap().to_string_lossy().into_owned();
            let name = file.split('.').next().unwrap();
            let schema =
                schema(name).unwrap_or_else(|| panic!("{file}: unknown document `{name}`"));
            let value: Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();

            let validator =
                jsonschema::validator_for(&serde_json::to_value(&schema).unwrap()).unwrap();
            let errors: Vec<String> = validator
                .iter_errors(&value)
                .map(|e| e.to_string())
                .collect();
            assert!(errors.is_empty(), "{file}: schema errors {errors:#?}");

            parse(name, value.clone())
                .unwrap()
                .unwrap_or_else(|e| panic!("{file}: {e}"));
            if name == "ruleset" {
                crate::rules::Ruleset::parse(&value).unwrap_or_else(|e| panic!("{file}: {e}"));
            }
            checked += 1;
        }
        assert!(
            checked >= NAMES.len(),
            "expected at least one example per document, got {checked}"
        );
    }
}
