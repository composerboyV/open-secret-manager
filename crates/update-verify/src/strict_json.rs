// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Strict JSON deserialization that rejects duplicate object keys at every
//! nesting depth and enforces a bounded recursion depth.

use std::collections::HashSet;
use std::fmt;

use serde::de::{DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

const MAX_JSON_DEPTH: usize = 32;

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_depth(deserializer, 0).map(StrictValue)
    }
}

fn deserialize_depth<'de, D: Deserializer<'de>>(
    deserializer: D,
    depth: usize,
) -> Result<Value, D::Error> {
    if depth > MAX_JSON_DEPTH {
        return Err(serde::de::Error::custom("JSON nesting depth exceeded"));
    }
    deserializer.deserialize_any(StrictVisitor { depth })
}

struct StrictVisitor {
    depth: usize,
}

struct NestedValue {
    depth: usize,
    value: Value,
}

impl<'de> serde::de::DeserializeSeed<'de> for StrictVisitor {
    type Value = NestedValue;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        let value = deserialize_depth(deserializer, self.depth)?;
        Ok(NestedValue {
            depth: self.depth,
            value,
        })
    }
}

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("valid JSON without duplicate keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let next_depth = self.depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(serde::de::Error::custom("JSON nesting depth exceeded"));
        }
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictVisitor { depth: next_depth })? {
            let _ = elem.depth;
            items.push(elem.value);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let next_depth = self.depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(serde::de::Error::custom("JSON nesting depth exceeded"));
        }
        let mut seen = HashSet::new();
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom("duplicate JSON key"));
            }
            let val = map.next_value_seed(StrictVisitor { depth: next_depth })?;
            let _ = val.depth;
            out.insert(key, val.value);
        }
        Ok(Value::Object(out))
    }
}

/// Parses `bytes` as UTF-8 JSON with duplicate keys and deep nesting rejected,
/// then deserializes into `T`.
pub fn parse_strict_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "input is not valid UTF-8".to_owned())?;
    let mut de = serde_json::Deserializer::from_str(text);
    let StrictValue(value) = StrictValue::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    serde_json::from_value(value).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_json_primitives_and_nested_containers() {
        let input = br#"{
            "flag": true,
            "neg": -42,
            "pos": 42,
            "flt": 3.5,
            "empty": null,
            "plain": "hello",
            "escaped": "line1\n\"quoted\"\u0021",
            "arr": [false, -1, 0, 1.25, null, "x", {"inner": "ok"}]
        }"#;
        let val: Value = parse_strict_json(input).expect("valid strict JSON");
        assert_eq!(val["flag"], Value::Bool(true));
        assert_eq!(val["neg"], serde_json::json!(-42));
        assert_eq!(val["pos"], serde_json::json!(42));
        assert_eq!(val["flt"], serde_json::json!(3.5));
        assert_eq!(val["empty"], Value::Null);
        assert_eq!(val["escaped"], Value::String("line1\n\"quoted\"!".into()));
        assert_eq!(val["arr"][6]["inner"], Value::String("ok".into()));
    }

    #[test]
    fn rejects_duplicate_keys_trailing_bytes_bad_utf8_and_excessive_depth() {
        assert!(parse_strict_json::<Value>(br#"{"a":1,"a":2}"#).is_err());
        assert!(parse_strict_json::<Value>(br#"{"outer":[{"x":1,"x":2}]}"#).is_err());
        assert!(parse_strict_json::<Value>(br#"{"a":1} trailing"#).is_err());
        assert!(parse_strict_json::<Value>(&[0xff, 0xfe]).is_err());

        // Nesting depth > MAX_JSON_DEPTH (32) rejected for both arrays and objects.
        let deep_arr = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 2),
            "]".repeat(MAX_JSON_DEPTH + 2)
        );
        assert!(parse_strict_json::<Value>(deep_arr.as_bytes()).is_err());

        let mut deep_obj = String::new();
        for _ in 0..=(MAX_JSON_DEPTH + 1) {
            deep_obj.push_str(r#"{"a":"#);
        }
        deep_obj.push('1');
        for _ in 0..=(MAX_JSON_DEPTH + 1) {
            deep_obj.push('}');
        }
        assert!(parse_strict_json::<Value>(deep_obj.as_bytes()).is_err());
    }
}
