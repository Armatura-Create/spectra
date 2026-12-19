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
pub const COLLECTIONS: [&str; 26] = [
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
    "inventory.pca",
    "inventory.usn_journals",
    "inventory.usn",
    "inventory.eventlog",
    "inventory.cs2",
    "inventory.cs2.files",
    "inventory.cs2.configs",
    "inventory.cs2.demos",
    "inventory.cs2.trusted_launch",
    "inventory.cs2.trusted_launch.modules",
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
        self.field_type(collection, field).is_some()
    }

    /// Type of a field per the report schema (`None` if the field does not exist).
    pub fn field_type(&self, collection: &str, field: &str) -> Option<FieldType> {
        let element = self.element(collection)?;
        let node = field
            .split('.')
            .try_fold(element, |node, key| self.property(node, key))?;
        Some(self.type_of(node))
    }

    fn type_of(&self, node: &Value) -> FieldType {
        let node = self.resolve(node);
        if primary_type(node) == Some("array") {
            let items = node.get("items").map_or(&Value::Null, |i| self.resolve(i));
            return FieldType {
                array: true,
                ..self.type_of(items)
            };
        }
        // Enums: `{"type":"string","enum":[…]}`, possibly split over `oneOf`.
        let mut allowed: Vec<String> = Vec::new();
        let mut collect = |n: &Value| {
            if let Some(values) = n.get("enum").and_then(Value::as_array) {
                allowed.extend(values.iter().filter_map(Value::as_str).map(str::to_owned));
            }
            if let Some(value) = n.get("const").and_then(Value::as_str) {
                allowed.push(value.to_owned());
            }
        };
        collect(node);
        if let Some(options) = node.get("oneOf").and_then(Value::as_array) {
            options.iter().for_each(|o| collect(self.resolve(o)));
        }
        if !allowed.is_empty() {
            return FieldType {
                kind: Kind::String,
                array: false,
                allowed: Some(allowed),
            };
        }
        let kind = match primary_type(node) {
            Some("string") => Kind::String,
            Some("integer") => Kind::Integer,
            Some("boolean") => Kind::Boolean,
            _ => Kind::Object,
        };
        FieldType {
            kind,
            array: false,
            allowed: None,
        }
    }
}

/// `"type": "x"` or `"type": ["x", "null"]` → `x`.
fn primary_type(node: &Value) -> Option<&str> {
    match node.get("type")? {
        Value::String(t) => Some(t),
        Value::Array(types) => types
            .iter()
            .filter_map(Value::as_str)
            .find(|t| *t != "null"),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    String,
    Integer,
    Boolean,
    /// Objects (and anything else): only `exists` applies.
    Object,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldType {
    pub kind: Kind,
    /// An array of `kind`: a predicate holds if it holds for any element.
    pub array: bool,
    /// Allowed values of an enum field.
    pub allowed: Option<Vec<String>>,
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
    fn field_types_and_enums() {
        let paths = SchemaPaths::new();
        let status = paths
            .field_type("inventory.processes", "image.signature.status")
            .unwrap();
        assert_eq!(status.kind, Kind::String);
        assert!(status.allowed.unwrap().contains(&"unsigned".to_owned()));
        assert_eq!(
            paths.field_type("inventory.processes", "pid").unwrap().kind,
            Kind::Integer
        );
        assert_eq!(
            paths
                .field_type("environment.security", "secure_boot")
                .unwrap()
                .kind,
            Kind::Boolean
        );
        let reasons = paths.field_type("inventory.usn", "reasons").unwrap();
        assert!(reasons.array && reasons.kind == Kind::String);
        assert_eq!(
            paths.field_type("inventory.usn", "usn").unwrap().kind,
            Kind::String,
            "64-bit as string"
        );
        assert_eq!(
            paths
                .field_type("inventory.processes", "image")
                .unwrap()
                .kind,
            Kind::Object
        );
        assert_eq!(
            paths
                .field_type("checks", "stage")
                .unwrap()
                .allowed
                .unwrap()
                .len(),
            10
        );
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
