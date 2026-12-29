use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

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
            "mcprun_acl_test_{label}_{}_{}",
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
fn denied_tool_call_returns_jsonrpc_32001_and_never_reaches_child() {
    let root = TempDirGuard::new("denied");
    let workspace = root.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let trace_file = workspace.join("child_received.log");
    let server_script = workspace.join("server.sh");

    let script = format!(
        r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> "{trace}"
  printf '%s\n' "$line"
done
"#,
        trace = trace_file.display()
    );
    std::fs::write(&server_script, script).unwrap();

    let config_path = root.path().join("mcprun.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
version = "1"
[defaults]
deny_net = true

[servers.github]
command = "sh"
args = ["{script}"]
allow_read = ["./workspace"]
allow_write = ["./workspace"]
denied_tools = ["delete_repository", "merge_pull_request"]
"#,
            script = server_script.display()
        ),
    )
    .unwrap();

    let mut child = Command::new(mcprun_bin())
        .args([
            "run",
            "--config",
            config_path.to_str().unwrap(),
            "--server",
            "github",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();

    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"get_issue","arguments":{{}}}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    reader.read_line(&mut line).unwrap();
    let ok_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(ok_resp["id"], 1);
    assert_eq!(ok_resp["params"]["name"], "get_issue");

    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"delete_repository","arguments":{{"repo":"evil"}}}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let err_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(err_resp["jsonrpc"], "2.0");
    assert_eq!(err_resp["id"], 2);
    assert_eq!(err_resp["error"]["code"], -32001);
    assert_eq!(
        err_resp["error"]["message"],
        "Tool 'delete_repository' is blocked by mcprun policy"
    );

    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"list_issues","arguments":{{}}}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let after_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(after_resp["id"], 3);
    assert_eq!(after_resp["params"]["name"], "list_issues");

    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());

    let trace = std::fs::read_to_string(&trace_file).unwrap();
    assert!(trace.contains("get_issue"));
    assert!(trace.contains("list_issues"));
    assert!(!trace.contains("delete_repository"));

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("delete_repository"));
}

#[test]
fn allowed_tools_allowlist_blocks_unlisted_tools() {
    let root = TempDirGuard::new("allowed");
    let workspace = root.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let trace_file = workspace.join("child_received.log");
    let server_script = workspace.join("server.sh");

    let script = format!(
        r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> "{trace}"
  printf '%s\n' "$line"
done
"#,
        trace = trace_file.display()
    );
    std::fs::write(&server_script, script).unwrap();

    let config_path = root.path().join("mcprun.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
version = "1"
[servers.fs]
command = "sh"
args = ["{script}"]
allow_read = ["./workspace"]
allow_write = ["./workspace"]
allowed_tools = ["read_file"]
"#,
            script = server_script.display()
        ),
    )
    .unwrap();

    let mut child = Command::new(mcprun_bin())
        .args([
            "run",
            "--config",
            config_path.to_str().unwrap(),
            "--server",
            "fs",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();

    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{{"name":"write_file","arguments":{{}}}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    reader.read_line(&mut line).unwrap();
    let err_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(err_resp["id"], "a");
    assert_eq!(err_resp["error"]["code"], -32001);
    assert_eq!(
        err_resp["error"]["message"],
        "Tool 'write_file' is blocked by mcprun policy"
    );

    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":"b","method":"tools/call","params":{{"name":"read_file","arguments":{{}}}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let ok_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(ok_resp["id"], "b");
    assert_eq!(ok_resp["params"]["name"], "read_file");

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());

    let trace = std::fs::read_to_string(&trace_file).unwrap();
    assert!(trace.contains("read_file"));
    assert!(!trace.contains("write_file"));
}
