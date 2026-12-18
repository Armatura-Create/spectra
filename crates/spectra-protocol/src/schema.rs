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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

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
