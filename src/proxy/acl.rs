use std::collections::HashSet;

use serde_json::Value;

use crate::policy::SandboxPolicy;

pub const POLICY_DENIED_ERROR_CODE: i64 = -32001;

pub fn build_policy_denied_response(id: &Value, tool_name: &str) -> String {
    let id_json = serde_json::to_string(id).unwrap_or_else(|_| "null".to_string());
    let message = format!("Tool '{tool_name}' is blocked by mcprun policy");
    let message_json = serde_json::to_string(&message)
        .unwrap_or_else(|_| "\"Tool is blocked by mcprun policy\"".to_string());
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{POLICY_DENIED_ERROR_CODE},\"message\":{message_json}}}}}"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedToolCall {
    pub id: Option<Value>,
    pub tool_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AclDecision {
    Allow,
    Block {
        forward_frame: Option<String>,
        blocked: Vec<BlockedToolCall>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct ToolAcl {
    allowed_tools: Option<HashSet<String>>,
    denied_tools: HashSet<String>,
}

impl ToolAcl {
    pub fn new(allowed: Option<Vec<String>>, denied: Vec<String>) -> Self {
        Self {
            allowed_tools: allowed.map(|items| items.into_iter().collect()),
            denied_tools: denied.into_iter().collect(),
        }
    }

    pub fn from_policy(policy: &SandboxPolicy) -> Self {
        Self::new(policy.allowed_tools.clone(), policy.denied_tools.clone())
    }

    pub fn is_unrestricted(&self) -> bool {
        self.allowed_tools.is_none() && self.denied_tools.is_empty()
    }

    pub fn is_tool_allowed(&self, name: &str) -> bool {
        if self.denied_tools.contains(name) {
            return false;
        }
        match &self.allowed_tools {
            Some(allowed) => allowed.contains(name),
            None => true,
        }
    }

    pub fn inspect_frame(&self, frame: &str) -> AclDecision {
        if self.is_unrestricted() {
            return AclDecision::Allow;
        }
        if !frame.contains("tools/call") && !frame.contains("\\u") {
            return AclDecision::Allow;
        }

        let Ok(value) = serde_json::from_str::<Value>(frame) else {
            return AclDecision::Allow;
        };

        match value {
            Value::Object(ref obj) => {
                if let Some(blocked) = self.check_object(obj) {
                    AclDecision::Block {
                        forward_frame: None,
                        blocked: vec![blocked],
                    }
                } else {
                    AclDecision::Allow
                }
            }
            Value::Array(items) => {
                let mut allowed_items = Vec::with_capacity(items.len());
                let mut blocked = Vec::new();
                for item in items {
                    if let Some(obj) = item.as_object()
                        && let Some(denied) = self.check_object(obj)
                    {
                        blocked.push(denied);
                        continue;
                    }
                    allowed_items.push(item);
                }
                if blocked.is_empty() {
                    AclDecision::Allow
                } else {
                    let forward_frame = if allowed_items.is_empty() {
                        None
                    } else {
                        serde_json::to_string(&Value::Array(allowed_items)).ok()
                    };
                    AclDecision::Block {
                        forward_frame,
                        blocked,
                    }
                }
            }
            _ => AclDecision::Allow,
        }
    }

    fn check_object(&self, obj: &serde_json::Map<String, Value>) -> Option<BlockedToolCall> {
        let method = obj.get("method").and_then(Value::as_str)?;
        if method != "tools/call" {
            return None;
        }

        let tool_name = obj
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str);

        match tool_name {
            Some(name) if self.is_tool_allowed(name) => None,
            Some(name) => Some(BlockedToolCall {
                id: obj.get("id").cloned(),
                tool_name: name.to_string(),
            }),
            None => Some(BlockedToolCall {
                id: obj.get("id").cloned(),
                tool_name: "<unknown>".to_string(),
            }),
        }
    }
}

pub fn extract_tool_calls(frame: &str) -> Vec<(Option<Value>, String)> {
    if !frame.contains("tools/call") && !frame.contains("\\u") {
        return Vec::new();
    }

    let Ok(value) = serde_json::from_str::<Value>(frame) else {
        return Vec::new();
    };

    let mut calls = Vec::new();
    match value {
        Value::Object(ref obj) => {
            if let Some(call) = extract_tool_call_from_obj(obj) {
                calls.push(call);
            }
        }
        Value::Array(items) => {
            for item in items {
                if let Some(obj) = item.as_object()
                    && let Some(call) = extract_tool_call_from_obj(obj)
                {
                    calls.push(call);
                }
            }
        }
        _ => {}
    }
    calls
}

fn extract_tool_call_from_obj(obj: &serde_json::Map<String, Value>) -> Option<(Option<Value>, String)> {
    let method = obj.get("method").and_then(Value::as_str)?;
    if method != "tools/call" {
        return None;
    }
    let tool_name = obj
        .get("params")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("<unknown>")
        .to_string();
    Some((obj.get("id").cloned(), tool_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_mode_permits_listed_tools_and_blocks_others() {
        let acl = ToolAcl::new(
            Some(vec!["read_file".to_string(), "list_directory".to_string()]),
            Vec::new(),
        );
        assert!(!acl.is_unrestricted());
        assert!(acl.is_tool_allowed("read_file"));
        assert!(acl.is_tool_allowed("list_directory"));
        assert!(!acl.is_tool_allowed("write_file"));

        let ok_req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{}}}"#;
        assert_eq!(acl.inspect_frame(ok_req), AclDecision::Allow);

        let denied_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_file","arguments":{}}}"#;
        assert_eq!(
            acl.inspect_frame(denied_req),
            AclDecision::Block {
                forward_frame: None,
                blocked: vec![BlockedToolCall {
                    id: Some(Value::from(2)),
                    tool_name: "write_file".to_string(),
                }],
            }
        );
    }

    #[test]
    fn denylist_mode_blocks_listed_tools_and_allows_others() {
        let acl = ToolAcl::new(
            None,
            vec![
                "delete_repository".to_string(),
                "merge_pull_request".to_string(),
            ],
        );
        assert!(acl.is_tool_allowed("get_issue"));
        assert!(!acl.is_tool_allowed("delete_repository"));
        assert!(!acl.is_tool_allowed("merge_pull_request"));

        let denied_req = r#"{"jsonrpc":"2.0","id":"req-9","method":"tools/call","params":{"name":"delete_repository","arguments":{}}}"#;
        assert_eq!(
            acl.inspect_frame(denied_req),
            AclDecision::Block {
                forward_frame: None,
                blocked: vec![BlockedToolCall {
                    id: Some(Value::String("req-9".to_string())),
                    tool_name: "delete_repository".to_string(),
                }],
            }
        );
    }

    #[test]
    fn combined_rules_prioritize_denied_tools_over_allowed_tools() {
        let acl = ToolAcl::new(
            Some(vec!["read_file".to_string(), "delete_file".to_string()]),
            vec!["delete_file".to_string()],
        );
        assert!(acl.is_tool_allowed("read_file"));
        assert!(!acl.is_tool_allowed("delete_file"));
        assert!(!acl.is_tool_allowed("write_file"));
    }

    #[test]
    fn builds_valid_jsonrpc_policy_denied_error_response() {
        let resp = build_policy_denied_response(&Value::from(42), "delete_repository");
        assert_eq!(
            resp,
            r#"{"jsonrpc":"2.0","id":42,"error":{"code":-32001,"message":"Tool 'delete_repository' is blocked by mcprun policy"}}"#
        );
        let parsed: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], 42);
        assert_eq!(parsed["error"]["code"], -32001);
        assert_eq!(
            parsed["error"]["message"],
            "Tool 'delete_repository' is blocked by mcprun policy"
        );
    }

    #[test]
    fn fast_paths_non_tools_call_messages_and_handles_batches() {
        let acl = ToolAcl::new(Some(vec!["read_file".to_string()]), Vec::new());

        for non_call in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        ] {
            assert_eq!(acl.inspect_frame(non_call), AclDecision::Allow);
        }

        let batch = r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_file"}}]"#;
        match acl.inspect_frame(batch) {
            AclDecision::Block {
                forward_frame: Some(fwd),
                blocked,
            } => {
                assert_eq!(
                    blocked,
                    vec![BlockedToolCall {
                        id: Some(Value::from(2)),
                        tool_name: "delete_file".to_string(),
                    }]
                );
                assert!(fwd.contains("read_file"));
                assert!(!fwd.contains("delete_file"));
            }
            other => panic!("unexpected decision: {other:?}"),
        }
    }
}
