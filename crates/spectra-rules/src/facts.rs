//! The fact vocabulary is the report itself (PROTOCOL §8):
//!
//! - `match.fact` names a **collection**: a dotted path into the report JSON. An
//!   array yields its elements (`inventory.processes[3]`); an object yields itself
//!   (`environment.security`).
//! - `where[].field` is a dotted path inside one element, exactly as in
//!   `spec/schemas/report.schema.json` (e.g. `image.signature.status`).
//!
//! Both are validated against the report schema when a rule is compiled, so a
//! typo rejects the rule instead of silently never matching.

use serde_json::Value;

/// Collections rules may match on. Everything else in the report is not a fact.
pub const COLLECTIONS: [&str; 23] = [
    "environment.os",
    "environment.security",
    "environment.elevation",
    "environment.displays",
    "identity_binding",
    "identity_binding.steam",
    "identity_binding.steam.known_accounts",
    "checks",
    "inventory.processes",
    "inventory.drivers",
    "inventory.prefetch",
    "inventory.bam",
    "inventory.amcache",
    "inventory.usn_journals",
    "inventory.usn",
    "inventory.eventlog",
    "inventory.cs2",
    "inventory.cs2.files",
    "inventory.cs2.configs",
    "inventory.cs2.demos",
    "inventory.devices",
    "inventory.defender",
    "inventory.probes",
];

fn walk<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(root, |node, key| node.get(key))
}

/// Elements of a collection with their reference (`inventory.drivers[2]`).
pub fn elements<'a>(facts: &'a Value, collection: &str) -> Vec<(String, &'a Value)> {
    match walk(facts, collection) {
        Some(Value::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(i, v)| (format!("{collection}[{i}]"), v))
            .collect(),
        Some(object @ Value::Object(_)) => vec![(collection.to_owned(), object)],
        _ => Vec::new(),
    }
}

/// A field inside an element; `None` if absent or `null`.
pub fn field<'a>(element: &'a Value, path: &str) -> Option<&'a Value> {
    walk(element, path).filter(|v| !v.is_null())
}

/// Schema-driven validation of `collection` and `field` paths.
pub struct SchemaPaths {
    schema: Value,
}

impl SchemaPaths {
    pub fn new() -> Self {
        let schema = spectra_protocol::schema::schema("report")
            .and_then(|s| serde_json::to_value(s).ok())
            .unwrap_or(Value::Null);
        Self { schema }
    }

    /// Follows `$ref` and `Option` (`anyOf` with `null`) to the concrete node.
    fn resolve<'a>(&'a self, mut node: &'a Value) -> &'a Value {
        for _ in 0..16 {
            if let Some(reference) = node.get("$ref").and_then(Value::as_str) {
                let name = reference.trim_start_matches("#/$defs/");
                match self.schema.get("$defs").and_then(|d| d.get(name)) {
                    Some(target) => node = target,
                    None => return &Value::Null,
                }
            } else if let Some(options) = node.get("anyOf").and_then(Value::as_array) {
                match options
                    .iter()
                    .find(|o| o.get("type").and_then(Value::as_str) != Some("null"))
                {
                    Some(option) => node = option,
                    None => return &Value::Null,
                }
            } else {
                return node;
            }
        }
        &Value::Null
    }

    fn property<'a>(&'a self, node: &'a Value, key: &str) -> Option<&'a Value> {
        self.resolve(node)
            .get("properties")?
            .get(key)
            .map(|p| self.resolve(p))
    }

    /// Schema of one element of `collection`.
    fn element<'a>(&'a self, collection: &str) -> Option<&'a Value> {
        let node = collection
            .split('.')
            .try_fold(&self.schema, |node, key| self.property(node, key))?;
        Some(node.get("items").map_or(node, |items| self.resolve(items)))
    }

    pub fn is_collection(&self, collection: &str) -> bool {
        COLLECTIONS.contains(&collection) && self.element(collection).is_some()
    }

    pub fn has_field(&self, collection: &str, field: &str) -> bool {
        let Some(element) = self.element(collection) else {
            return false;
        };
        field
            .split('.')
            .try_fold(element, |node, key| self.property(node, key))
            .is_some()
    }
}

impl Default for SchemaPaths {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_collection_exists_in_the_report_schema() {
        let paths = SchemaPaths::new();
        for c in COLLECTIONS {
            assert!(paths.is_collection(c), "{c}");
        }
        assert!(!paths.is_collection("inventory.nope"));
        assert!(!paths.is_collection("client"), "not a fact collection");
    }

    #[test]
    fn fields_follow_the_schema_through_options_and_refs() {
        let paths = SchemaPaths::new();
        assert!(paths.has_field("inventory.processes", "image.signature.status"));
        assert!(paths.has_field("inventory.cs2.files", "path"));
        assert!(paths.has_field("environment.elevation", "mode"));
        assert!(paths.has_field("identity_binding.steam.known_accounts", "steamid64"));
        assert!(!paths.has_field("inventory.processes", "image.signature.stauts"));
        assert!(!paths.has_field("inventory.processes", "ext"));
    }

    #[test]
    fn elements_and_fields_from_a_report() {
        let facts = json!({
            "inventory": { "drivers": [ {"name": "a"}, {"name": "b", "image": null} ] },
            "environment": { "security": { "secure_boot": false } }
        });
        let drivers = elements(&facts, "inventory.drivers");
        assert_eq!(drivers[1].0, "inventory.drivers[1]");
        assert_eq!(field(drivers[1].1, "image.path"), None);
        let security = elements(&facts, "environment.security");
        assert_eq!(security[0].0, "environment.security");
        assert_eq!(field(security[0].1, "secure_boot"), Some(&json!(false)));
        assert!(elements(&facts, "inventory.usn").is_empty());
    }
}
