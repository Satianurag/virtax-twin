//! Twin Canonical JSON (TCJ v1).
//!
//! Rules (must stay byte-identical to `scripts/verify_reference.py`):
//! - no whitespace between tokens;
//! - object keys sorted by UTF-8 byte order;
//! - strings: `"` and `\` escaped, control characters below 0x20 escaped as
//!   `\b \f \n \r \t` or `\u00xx` (lowercase hex), every other character is
//!   emitted as raw UTF-8 (no `\uXXXX` escaping of non-ASCII);
//! - integers only, within ±(2^53 − 1); floating-point numbers are rejected so
//!   that no two JSON implementations can disagree about their spelling;
//! - `true`, `false`, `null` spelled literally.

use serde_json::Value;
use std::fmt;

/// Largest integer a TCJ document may carry (IEEE-754 exact integer range).
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalError {
    /// A floating-point number appeared where TCJ only allows integers.
    NonIntegerNumber,
    /// An integer did not fit the exact ±(2^53 − 1) range.
    IntegerOutOfRange(String),
}

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CanonicalError::NonIntegerNumber => {
                write!(
                    f,
                    "floating-point numbers are not allowed in Twin Canonical JSON"
                )
            }
            CanonicalError::IntegerOutOfRange(n) => {
                write!(
                    f,
                    "integer {n} is outside the TCJ safe range ±{MAX_SAFE_INTEGER}"
                )
            }
        }
    }
}

impl std::error::Error for CanonicalError {}

/// Serialize a JSON value as Twin Canonical JSON.
pub fn tcj(value: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

/// Serialize a JSON value as Twin Canonical JSON bytes.
pub fn tcj_bytes(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    Ok(tcj(value)?.into_bytes())
}

fn write_value(value: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => {
            if let Some(i) = number.as_i64() {
                if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i) {
                    return Err(CanonicalError::IntegerOutOfRange(i.to_string()));
                }
                out.push_str(&i.to_string());
            } else if let Some(u) = number.as_u64() {
                if u > MAX_SAFE_INTEGER as u64 {
                    return Err(CanonicalError::IntegerOutOfRange(u.to_string()));
                }
                out.push_str(&u.to_string());
            } else {
                return Err(CanonicalError::NonIntegerNumber);
            }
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
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(&map[*key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_object_keys_by_utf8_bytes() {
        let value = json!({"b": 1, "a": 2, "Z": 3, "aa": 4, "é": 5});
        assert_eq!(
            tcj(&value).unwrap(),
            "{\"Z\":3,\"a\":2,\"aa\":4,\"b\":1,\"é\":5}"
        );
    }

    #[test]
    fn nested_structures_have_no_whitespace() {
        let value = json!({"z": [1, true, null, {"y": "x", "b": -2}], "a": {}});
        assert_eq!(
            tcj(&value).unwrap(),
            "{\"a\":{},\"z\":[1,true,null,{\"b\":-2,\"y\":\"x\"}]}"
        );
    }

    #[test]
    fn escapes_control_characters_and_keeps_unicode_raw() {
        let value = json!({"s": "a\"b\\c\n\r\t\u{08}\u{0c}\u{01}é😀"});
        assert_eq!(
            tcj(&value).unwrap(),
            "{\"s\":\"a\\\"b\\\\c\\n\\r\\t\\b\\f\\u0001é😀\"}"
        );
    }

    #[test]
    fn rejects_floats() {
        let value = json!({"x": 1.5});
        assert_eq!(tcj(&value), Err(CanonicalError::NonIntegerNumber));
        let value = json!({"x": 1.0});
        assert_eq!(tcj(&value), Err(CanonicalError::NonIntegerNumber));
    }

    #[test]
    fn rejects_integers_outside_safe_range() {
        let value = json!({"x": 9_007_199_254_740_992_i64});
        assert!(matches!(
            tcj(&value),
            Err(CanonicalError::IntegerOutOfRange(_))
        ));
        let value = json!({"x": 9_007_199_254_740_991_i64});
        assert_eq!(tcj(&value).unwrap(), "{\"x\":9007199254740991}");
    }

    #[test]
    fn is_deterministic_regardless_of_insertion_order() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":{"d":4,"c":3}}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":{"c":3,"d":4},"b":1}"#).unwrap();
        assert_eq!(tcj(&a).unwrap(), tcj(&b).unwrap());
    }
}
