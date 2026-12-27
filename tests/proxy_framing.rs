use std::io::Write;
use std::process::{Command, Stdio};

fn mcprun_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mcprun")
}

fn build_tools_call_payload(id: u64, payload_bytes: usize) -> String {
    let padding = "x".repeat(payload_bytes);
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": "echo",
            "arguments": {
                "data": padding
            }
        }
    })
    .to_string()
}

#[test]
fn forwards_1kb_and_64kb_jsonrpc_tools_call_payloads() {
    let frame_1kb = build_tools_call_payload(1, 1024);
    let frame_64kb = build_tools_call_payload(2, 64 * 1024);

    let mut child = Command::new(mcprun_bin())
        .args(["run", "--", "cat"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{frame_1kb}").unwrap();
        writeln!(stdin, "{frame_64kb}").unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], frame_1kb);
    assert_eq!(lines[1], frame_64kb);
}

#[test]
fn quarantines_non_json_banner_to_stderr_and_forwards_valid_jsonrpc() {
    let output = Command::new(mcprun_bin())
        .args([
            "run",
            "--",
            "sh",
            "-c",
            "printf 'Server starting up...\\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\\n'",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.trim(), r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#);

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("Server starting up..."));
}
