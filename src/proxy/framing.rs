use std::fmt;

use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::error::{McprunError, Result};

pub fn validate_frame(raw_line: &str) -> Result<&str> {
    let frame = strip_line_ending(raw_line)?;
    let mut de = serde_json::Deserializer::from_slice(frame.as_bytes());
    let valid = de
        .deserialize_any(JsonRpcEnvelopeVisitor)
        .map_err(|err| McprunError::Framing(format!("invalid JSON: {err}")))?;
    de.end()
        .map_err(|err| McprunError::Framing(format!("invalid JSON: {err}")))?;
    if !valid {
        return Err(McprunError::Framing(
            "missing or invalid jsonrpc 2.0 envelope".to_string(),
        ));
    }
    Ok(frame)
}

pub fn parse_jsonrpc_line(raw_line: &str) -> Result<Value> {
    let frame = strip_line_ending(raw_line)?;
    parse_value(frame)
}

fn parse_value(frame: &str) -> Result<Value> {
    let value: Value = serde_json::from_slice(frame.as_bytes())
        .map_err(|err| McprunError::Framing(format!("invalid JSON: {err}")))?;

    if !is_valid_jsonrpc_message(&value) {
        return Err(McprunError::Framing(
            "missing or invalid jsonrpc 2.0 envelope".to_string(),
        ));
    }

    Ok(value)
}

fn strip_line_ending(raw_line: &str) -> Result<&str> {
    let without_lf = raw_line.strip_suffix('\n').unwrap_or(raw_line);
    let frame = without_lf.strip_suffix('\r').unwrap_or(without_lf);

    if frame.is_empty() {
        return Err(McprunError::Framing("empty frame".to_string()));
    }

    if frame.contains('\n') || frame.contains('\r') {
        return Err(McprunError::Framing(
            "embedded newline or carriage return in frame".to_string(),
        ));
    }

    Ok(frame)
}

struct JsonRpcEnvelopeVisitor;

impl<'de> Visitor<'de> for JsonRpcEnvelopeVisitor {
    type Value = bool;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON-RPC 2.0 object or non-empty batch array")
    }

    fn visit_map<M>(self, map: M) -> std::result::Result<bool, M::Error>
    where
        M: MapAccess<'de>,
    {
        JsonRpcObjectVisitor.visit_map(map)
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<bool, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut count = 0usize;
        let mut all_valid = true;
        while let Some(item_valid) = seq.next_element_seed(JsonRpcObjectSeed)? {
            count += 1;
            if !item_valid {
                all_valid = false;
            }
        }
        Ok(count > 0 && all_valid)
    }
}

struct JsonRpcObjectSeed;

impl<'de> serde::de::DeserializeSeed<'de> for JsonRpcObjectSeed {
    type Value = bool;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<bool, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(JsonRpcObjectVisitor)
    }
}

struct JsonRpcObjectVisitor;

impl<'de> Visitor<'de> for JsonRpcObjectVisitor {
    type Value = bool;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON-RPC 2.0 object")
    }

    fn visit_map<M>(self, mut map: M) -> std::result::Result<bool, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut has_jsonrpc_2_0 = false;
        while let Some(key) = map.next_key::<KeyCheck>()? {
            if matches!(key, KeyCheck::JsonRpc) {
                let is_2_0 = map.next_value_seed(VersionCheckSeed)?;
                has_jsonrpc_2_0 = is_2_0;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(has_jsonrpc_2_0)
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<bool, E> {
        Ok(false)
    }

    fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<bool, E> {
        Ok(false)
    }

    fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<bool, E> {
        Ok(false)
    }

    fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<bool, E> {
        Ok(false)
    }

    fn visit_str<E: serde::de::Error>(self, _: &str) -> std::result::Result<bool, E> {
        Ok(false)
    }

    fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<bool, E> {
        Ok(false)
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<bool, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(false)
    }
}

enum KeyCheck {
    JsonRpc,
    Other,
}

impl<'de> serde::Deserialize<'de> for KeyCheck {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct KeyVisitor;

        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = KeyCheck;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object key")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<KeyCheck, E> {
                if v == "jsonrpc" {
                    Ok(KeyCheck::JsonRpc)
                } else {
                    Ok(KeyCheck::Other)
                }
            }
        }

        deserializer.deserialize_str(KeyVisitor)
    }
}

struct VersionCheckSeed;

impl<'de> serde::de::DeserializeSeed<'de> for VersionCheckSeed {
    type Value = bool;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<bool, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct VersionVisitor;

        impl<'de> Visitor<'de> for VersionVisitor {
            type Value = bool;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("jsonrpc version value")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<bool, E> {
                Ok(v == "2.0")
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<bool, E> {
                Ok(false)
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<bool, E> {
                Ok(false)
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<bool, E> {
                Ok(false)
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<bool, E> {
                Ok(false)
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<bool, E> {
                Ok(false)
            }

            fn visit_seq<A>(self, mut seq: A) -> std::result::Result<bool, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(false)
            }

            fn visit_map<M>(self, mut map: M) -> std::result::Result<bool, M::Error>
            where
                M: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(false)
            }
        }

        deserializer.deserialize_any(VersionVisitor)
    }
}

fn is_valid_jsonrpc_message(value: &Value) -> bool {
    match value {
        Value::Object(map) => is_jsonrpc_2_0_object(map),
        Value::Array(items) => {
            !items.is_empty()
                && items
                    .iter()
                    .all(|item| item.as_object().is_some_and(is_jsonrpc_2_0_object))
        }
        _ => false,
    }
}

fn is_jsonrpc_2_0_object(map: &serde_json::Map<String, Value>) -> bool {
    map.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_jsonrpc_request_object() {
        let line = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let raw = format!("{line}\n");
        let frame = validate_frame(&raw).unwrap();
        assert_eq!(frame, line);

        let parsed = parse_jsonrpc_line(&format!("{line}\r\n")).unwrap();
        assert_eq!(parsed["method"], "initialize");
    }

    #[test]
    fn accepts_valid_jsonrpc_batch_array() {
        let line = r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]"#;
        assert!(validate_frame(line).is_ok());
    }

    #[test]
    fn rejects_arbitrary_debug_text() {
        let err = validate_frame("Server listening on stdio\n").unwrap_err();
        assert!(matches!(err, McprunError::Framing(_)));
    }

    #[test]
    fn rejects_partial_json() {
        let err = validate_frame(r#"{"jsonrpc":"2.0","id":1"#).unwrap_err();
        assert!(matches!(err, McprunError::Framing(_)));
    }

    #[test]
    fn rejects_embedded_newlines_and_carriage_returns() {
        let embedded_lf = "{\"jsonrpc\":\"2.0\",\"id\":1}\n{\"jsonrpc\":\"2.0\",\"id\":2}\n";
        assert!(matches!(
            validate_frame(embedded_lf),
            Err(McprunError::Framing(_))
        ));

        let embedded_cr = "{\"jsonrpc\":\"2.0\",\"id\":1}\r{\"jsonrpc\":\"2.0\",\"id\":2}\n";
        assert!(matches!(
            validate_frame(embedded_cr),
            Err(McprunError::Framing(_))
        ));
    }

    #[test]
    fn rejects_non_jsonrpc_json_values() {
        assert!(validate_frame(r#"{"hello":"world"}"#).is_err());
        assert!(validate_frame(r#"{"jsonrpc":"1.0","id":1}"#).is_err());
        assert!(validate_frame("[]").is_err());
        assert!(validate_frame("123").is_err());
        assert!(validate_frame("\n").is_err());
        assert!(validate_frame(r#"{"jsonrpc":"2.0","id":1} trailing"#).is_err());
    }
}
