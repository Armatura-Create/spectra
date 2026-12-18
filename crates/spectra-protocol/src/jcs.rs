//! JSON Canonicalization Scheme (RFC 8785) for signed documents (D22).
//!
//! ponytail: numbers are restricted to integers within ±(2^53 − 1). The protocol has
//! no floating-point fields, and for safe integers the ES6 number formatting that
//! RFC 8785 requires is plain decimal. If floats are ever needed, implement
//! RFC 8785 §3.2.2.3 (ES6 Number serialization) or adopt a crate — don't relax the check.

use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

/// Largest integer every JSON implementation represents exactly (I-JSON, RFC 7493).
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

#[derive(Debug, Error)]
pub enum JcsError {
    #[error("non-integer numbers are not allowed in signed documents")]
    NonInteger,
    #[error("integer outside the safe range ±(2^53 - 1)")]
    IntegerOutOfRange,
    #[error("value cannot be serialized: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// Canonical UTF-8 bytes of any serializable value.
pub fn to_canonical_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, JcsError> {
    canonicalize(&serde_json::to_value(value)?)
}

/// Canonical UTF-8 bytes of a JSON value.
pub fn canonicalize(value: &Value) -> Result<Vec<u8>, JcsError> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out.into_bytes())
}

fn write_value(value: &Value, out: &mut String) -> Result<(), JcsError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if n.is_f64() {
                return Err(JcsError::NonInteger);
            }
            let in_range = match (n.as_i64(), n.as_u64()) {
                // Not `i.abs()`: it overflows on `i64::MIN`.
                (Some(i), _) => (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i),
                (None, Some(u)) => u <= MAX_SAFE_INTEGER as u64,
                (None, None) => false,
            };
            if !in_range {
                return Err(JcsError::IntegerOutOfRange);
            }
            out.push_str(&n.to_string());
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 §3.2.3: sort by UTF-16 code units, not by UTF-8 bytes.
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(item, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// ES6 `JSON.stringify` string escaping (RFC 8785 §3.2.2.2).
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn jcs(v: Value) -> String {
        String::from_utf8(canonicalize(&v).unwrap()).unwrap()
    }

    /// RFC 8785 §3.2.3 sorting example: UTF-16 order puts the emoji (U+D83D…)
    /// before U+FB33, unlike UTF-8 byte order.
    #[test]
    fn rfc8785_property_sorting() {
        let input: Value = serde_json::from_str(
            r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh",
                "1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control",
                "\u00f6":"Latin Small Letter O With Diaeresis"}"#,
        )
        .unwrap();
        let expected = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\
            \"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\
            \"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}";
        assert_eq!(jcs(input), expected);
    }

    #[test]
    fn whitespace_nesting_and_escapes() {
        let v = json!({"b": [1, -2, true, null, {"z": "q\"\\\n\u{1}", "a": 0}], "a": "é"});
        assert_eq!(
            jcs(v),
            r#"{"a":"é","b":[1,-2,true,null,{"a":0,"z":"q\"\\\n\u0001"}]}"#
        );
    }

    #[test]
    fn integer_bounds() {
        assert_eq!(jcs(json!(MAX_SAFE_INTEGER)), "9007199254740991");
        assert_eq!(jcs(json!(-MAX_SAFE_INTEGER)), "-9007199254740991");
        assert!(matches!(
            canonicalize(&json!(MAX_SAFE_INTEGER + 1)),
            Err(JcsError::IntegerOutOfRange)
        ));
        assert!(matches!(
            canonicalize(&json!(u64::MAX)),
            Err(JcsError::IntegerOutOfRange)
        ));
        assert!(matches!(
            canonicalize(&json!(i64::MIN)),
            Err(JcsError::IntegerOutOfRange)
        ));
        assert!(matches!(
            canonicalize(&json!({"x": [1.5]})),
            Err(JcsError::NonInteger)
        ));
    }

    #[test]
    fn same_data_same_bytes_regardless_of_input_order() {
        let a: Value = serde_json::from_str(r#"{"x":1,"y":{"b":2,"a":1}}"#).unwrap();
        let b: Value =
            serde_json::from_str(r#"{ "y" : { "a" : 1 , "b" : 2 } , "x" : 1 }"#).unwrap();
        assert_eq!(canonicalize(&a).unwrap(), canonicalize(&b).unwrap());
    }
}
