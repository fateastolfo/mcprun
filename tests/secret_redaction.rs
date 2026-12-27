use std::process::{Command, Stdio};

fn mcprun_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mcprun")
}

#[test]
fn host_env_is_isolated_and_injected_secret_is_redacted_on_stdout() {
    let output = Command::new(mcprun_bin())
        .env("HOST_SECRET", "host_only_value_xyz")
        .args([
            "run",
            "--env",
            "API_KEY=supersecret123",
            "--",
            "sh",
            "-c",
            "printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"home\":\"%s\",\"user\":\"%s\",\"host\":\"%s\",\"api\":\"%s\"}}\\n' \"$HOME\" \"$USER\" \"$HOST_SECRET\" \"$API_KEY\"",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();

    assert_eq!(parsed["result"]["home"], "");
    assert_eq!(parsed["result"]["user"], "");
    assert_eq!(parsed["result"]["host"], "");
    assert_eq!(parsed["result"]["api"], "[REDACTED:API_KEY]");
    assert!(!stdout.contains("supersecret123"));
    assert!(!stdout.contains("host_only_value_xyz"));
}

#[test]
fn injected_secret_is_redacted_on_stderr() {
    let output = Command::new(mcprun_bin())
        .args([
            "run",
            "--env",
            "API_KEY=supersecret123",
            "--",
            "sh",
            "-c",
            "printf 'token=%s\\n' \"$API_KEY\" >&2",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert!(output.status.success());
    assert!(output.stdout.is_empty());

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("token=[REDACTED:API_KEY]"));
    assert!(!stderr.contains("supersecret123"));
}
