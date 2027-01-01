use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

fn mcprun_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mcprun")
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        #[cfg(target_os = "macos")]
        let base = PathBuf::from("/private/tmp");
        #[cfg(not(target_os = "macos"))]
        let base = PathBuf::from("/var/tmp");
        let dir = base.join(format!(
            "mcprun_audit_test_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn audit_log_captures_full_lifecycle_without_leaking_secrets() {
    let root = TempDirGuard::new("full");
    let workspace = root.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let audit_path = root.path().join("audit.jsonl");
    let server_script = workspace.join("server.sh");

    let script = r#"#!/bin/sh
while IFS= read -r line; do
  printf 'stderr leak %s\n' "$API_KEY" >&2
  printf 'non-json stdout %s\n' "$API_KEY"
  printf '{"jsonrpc":"2.0","id":1,"result":{"leaked":"%s"}}\n' "$API_KEY"
done
"#;
    std::fs::write(&server_script, script).unwrap();
    let mut perms = std::fs::metadata(&server_script).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&server_script, perms).unwrap();

    let config_path = root.path().join("mcprun.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
version = "1"
[servers.demo]
command = "{cmd}"
allow_read = ["{ws}"]
denied_tools = ["delete_repo"]
"#,
            cmd = server_script.display(),
            ws = workspace.display()
        ),
    )
    .unwrap();

    let mut child = Command::new(mcprun_bin())
        .args(["run", "--config"])
        .arg(&config_path)
        .args(["--server", "demo", "--env", "API_KEY=sk-audit-secret-value", "--audit-log"])
        .arg(&audit_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut child_in = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    writeln!(
        child_in,
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"read_file","arguments":{{}}}}}}"#
    )
    .unwrap();
    child_in.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(!line.contains("sk-audit-secret-value"));
    assert!(line.contains("[REDACTED:API_KEY]"));

    writeln!(
        child_in,
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"delete_repo","arguments":{{}}}}}}"#
    )
    .unwrap();
    child_in.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let denied: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(denied["error"]["code"], -32001);

    drop(child_in);
    let status = child.wait().unwrap();
    assert!(status.success());

    let raw = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!raw.contains("sk-audit-secret-value"));

    let events: Vec<Value> = raw
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();

    assert!(events.iter().any(|e| e["event"] == "session_start"));
    assert!(events.iter().any(|e| e["event"] == "sandbox_startup"));
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "tool_call" && e["tool_name"] == "read_file" && e["decision"] == "allow")
    );
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "tool_call" && e["tool_name"] == "delete_repo" && e["decision"] == "deny")
    );
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "policy_violation" && e["kind"] == "blocked_tool_call")
    );
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "policy_violation" && e["kind"] == "quarantined_stdout")
    );
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "secret_redacted" && e["stream"] == "stdout" && e["env_key"] == "API_KEY")
    );
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "secret_redacted" && e["stream"] == "stderr" && e["env_key"] == "API_KEY")
    );
    assert!(events.iter().any(|e| e["event"] == "session_end" && e["exit_code"] == 0));
}
