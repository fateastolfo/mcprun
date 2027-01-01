pub mod writer;

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolDecision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AuditEvent {
    SessionStart {
        timestamp: String,
        server: Option<String>,
        command: String,
        sandbox_backend: String,
        network_mode: String,
    },
    ToolCall {
        timestamp: String,
        request_id: Option<Value>,
        tool_name: String,
        decision: ToolDecision,
        proxy_latency_us: u64,
    },
    PolicyViolation {
        timestamp: String,
        kind: String,
        detail: String,
    },
    SecretRedacted {
        timestamp: String,
        stream: AuditStream,
        env_key: String,
        count: usize,
    },
    SandboxStartup {
        timestamp: String,
        cold_start_us: u64,
    },
    SessionEnd {
        timestamp: String,
        exit_code: Option<i32>,
        signal: Option<i32>,
        duration_ms: u64,
    },
}

pub fn now_timestamp() -> String {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = duration.as_secs() as i64;
    let micros = duration.subsec_micros();

    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn serializes_all_audit_event_variants_to_single_line_json() {
        let ts = now_timestamp();
        let events = vec![
            AuditEvent::SessionStart {
                timestamp: ts.clone(),
                server: Some("filesystem".to_string()),
                command: "npx".to_string(),
                sandbox_backend: "macos-seatbelt".to_string(),
                network_mode: "deny_all".to_string(),
            },
            AuditEvent::SandboxStartup {
                timestamp: ts.clone(),
                cold_start_us: 4_200,
            },
            AuditEvent::ToolCall {
                timestamp: ts.clone(),
                request_id: Some(json!(1)),
                tool_name: "read_file".to_string(),
                decision: ToolDecision::Allow,
                proxy_latency_us: 42,
            },
            AuditEvent::PolicyViolation {
                timestamp: ts.clone(),
                kind: "blocked_tool_call".to_string(),
                detail: "tool 'delete_file' denied by policy".to_string(),
            },
            AuditEvent::SecretRedacted {
                timestamp: ts.clone(),
                stream: AuditStream::Stdout,
                env_key: "GITHUB_TOKEN".to_string(),
                count: 2,
            },
            AuditEvent::SessionEnd {
                timestamp: ts,
                exit_code: Some(0),
                signal: None,
                duration_ms: 150,
            },
        ];

        for event in events {
            let line = serde_json::to_string(&event).unwrap();
            assert!(!line.contains('\n'));
            assert!(!line.contains('\r'));
            let parsed: AuditEvent = serde_json::from_str(&line).unwrap();
            assert_eq!(parsed, event);
        }
    }
}
