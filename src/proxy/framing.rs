use serde_json::Value;

use crate::error::{McprunError, Result};

pub fn validate_frame(raw_line: &str) -> Result<&str> {
    let frame = strip_line_ending(raw_line)?;
    parse_value(frame)?;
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
    }
}
