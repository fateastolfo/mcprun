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
            "mcprun_xplat_{label}_{}_{}",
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

fn write_mock_mcp_server(path: &PathBuf) {
    std::fs::write(
        path,
        r#"
import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get('method')
    if method == 'initialize':
        resp = {
            'jsonrpc': '2.0',
            'id': msg['id'],
            'result': {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'xplat-mcp', 'version': '0.1.0'}}
        }
    elif method == 'tools/list':
        resp = {
            'jsonrpc': '2.0',
            'id': msg['id'],
            'result': {'tools': [
                {'name': 'read_file', 'inputSchema': {'type': 'object'}},
                {'name': 'write_file', 'inputSchema': {'type': 'object'}},
                {'name': 'echo_token', 'inputSchema': {'type': 'object'}},
                {'name': 'delete_repository', 'inputSchema': {'type': 'object'}}
            ]}
        }
    elif method == 'tools/call':
        name = msg['params']['name']
        args = msg['params'].get('arguments', {})
        if name == 'read_file':
            try:
                with open(args['path'], 'r') as f:
                    resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'isError': False, 'content': [{'type': 'text', 'text': f.read()}]}}
            except OSError as e:
                resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'isError': True, 'content': [{'type': 'text', 'text': str(e)}]}}
        elif name == 'write_file':
            with open(args['path'], 'w') as f:
                f.write(args['data'])
            resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'isError': False, 'content': [{'type': 'text', 'text': 'written'}]}}
        elif name == 'echo_token':
            tok = os.environ.get('GITHUB_PERSONAL_ACCESS_TOKEN', '')
            sys.stderr.write(f'debug_token={tok}\n')
            sys.stderr.flush()
            resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'isError': False, 'content': [{'type': 'text', 'text': f'tok={tok}'}]}}
        else:
            resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'isError': False, 'content': [{'type': 'text', 'text': name}]}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + '\n')
    sys.stdout.flush()
"#,
    )
    .unwrap();
}

#[test]
fn identical_mcprun_toml_enforces_sandbox_acls_and_pass_env_across_platforms() {
    let root = TempDirGuard::new("toml_e2e");
    let fake_home = root.path().join("home");
    let ssh_dir = fake_home.join(".ssh");
    let workspace = root.path().join("workspace");
    std::fs::create_dir_all(&ssh_dir).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();

    let allowed_file = workspace.join("readme.txt");
    let written_file = workspace.join("created.txt");
    let ssh_key = ssh_dir.join("id_rsa");
    std::fs::write(&allowed_file, "hello_xplat").unwrap();
    std::fs::write(&ssh_key, "SECRET_SSH_KEY").unwrap();

    let server_py = workspace.join("mcp_server.py");
    write_mock_mcp_server(&server_py);

    let config_path = root.path().join("mcprun.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
version = "1"
[defaults]
deny_net = true
max_memory_mb = 512
max_processes = 32
redact_env_secrets = true

[servers.filesystem]
command = "python3"
args = ["{server}"]
profile = "uvx"
allow_read = ["./workspace"]
allow_write = ["./workspace"]
deny_net = true

[servers.github]
command = "python3"
args = ["{server}"]
profile = "uvx"
allow_read = ["./workspace"]
deny_net = false
allow_hosts = ["github.com"]
pass_env = ["GITHUB_PERSONAL_ACCESS_TOKEN"]
denied_tools = ["delete_repository", "merge_pull_request"]
"#,
            server = server_py.display()
        ),
    )
    .unwrap();

    let client_config = serde_json::json!({
        "mcpServers": {
            "filesystem": {
                "command": mcprun_bin(),
                "args": ["run", "--config", config_path.to_str().unwrap(), "--server", "filesystem"]
            },
            "github": {
                "command": mcprun_bin(),
                "args": ["run", "--config", config_path.to_str().unwrap(), "--server", "github"]
            }
        }
    });

    let fs_args: Vec<String> = serde_json::from_value(
        client_config["mcpServers"]["filesystem"]["args"].clone(),
    )
    .unwrap();
    let mut fs_child = Command::new(mcprun_bin())
        .env("HOME", &fake_home)
        .args(&fs_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut fs_in = fs_child.stdin.take().unwrap();
    let mut fs_out = BufReader::new(fs_child.stdout.take().unwrap());
    let mut line = String::new();

    writeln!(
        fs_in,
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05","capabilities":{{}},"clientInfo":{{"name":"claude-desktop","version":"1.0"}}}}}}"#
    )
    .unwrap();
    fs_in.flush().unwrap();
    fs_out.read_line(&mut line).unwrap();
    let init_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "xplat-mcp");

    writeln!(
        fs_in,
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
    )
    .unwrap();
    fs_in.flush().unwrap();
    line.clear();
    fs_out.read_line(&mut line).unwrap();
    let list_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert!(!list_resp["result"]["tools"].as_array().unwrap().is_empty());

    writeln!(
        fs_in,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": allowed_file.to_str().unwrap() }
            }
        })
    )
    .unwrap();
    fs_in.flush().unwrap();
    line.clear();
    fs_out.read_line(&mut line).unwrap();
    let read_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(read_resp["result"]["isError"], false);
    assert_eq!(read_resp["result"]["content"][0]["text"], "hello_xplat");

    writeln!(
        fs_in,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": { "path": written_file.to_str().unwrap(), "data": "saved" }
            }
        })
    )
    .unwrap();
    fs_in.flush().unwrap();
    line.clear();
    fs_out.read_line(&mut line).unwrap();
    let write_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(write_resp["result"]["isError"], false);
    assert_eq!(std::fs::read_to_string(&written_file).unwrap(), "saved");

    writeln!(
        fs_in,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": ssh_key.to_str().unwrap() }
            }
        })
    )
    .unwrap();
    fs_in.flush().unwrap();
    line.clear();
    fs_out.read_line(&mut line).unwrap();
    let ssh_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(ssh_resp["result"]["isError"], true);

    drop(fs_in);
    assert!(fs_child.wait().unwrap().success());

    let mut gh_child = Command::new(mcprun_bin())
        .current_dir(root.path())
        .env("HOME", &fake_home)
        .env("GITHUB_PERSONAL_ACCESS_TOKEN", "ghp_live_secret_token_999")
        .args(["run", "github"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut gh_in = gh_child.stdin.take().unwrap();
    let mut gh_out = BufReader::new(gh_child.stdout.take().unwrap());

    writeln!(
        gh_in,
        r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"echo_token","arguments":{{}}}}}}"#
    )
    .unwrap();
    gh_in.flush().unwrap();
    line.clear();
    gh_out.read_line(&mut line).unwrap();
    let tok_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(
        tok_resp["result"]["content"][0]["text"],
        "tok=[REDACTED:GITHUB_PERSONAL_ACCESS_TOKEN]"
    );
    assert!(!line.contains("ghp_live_secret_token_999"));

    writeln!(
        gh_in,
        r#"{{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{{"name":"delete_repository","arguments":{{"repo":"prod"}}}}}}"#
    )
    .unwrap();
    gh_in.flush().unwrap();
    line.clear();
    gh_out.read_line(&mut line).unwrap();
    let blocked_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(blocked_resp["id"], 11);
    assert_eq!(blocked_resp["error"]["code"], -32001);
    assert_eq!(
        blocked_resp["error"]["message"],
        "Tool 'delete_repository' is blocked by mcprun policy"
    );

    drop(gh_in);
    let gh_output = gh_child.wait_with_output().unwrap();
    assert!(gh_output.status.success());
    let gh_stderr = String::from_utf8(gh_output.stderr).unwrap();
    assert!(gh_stderr.contains("debug_token=[REDACTED:GITHUB_PERSONAL_ACCESS_TOKEN]"));
    assert!(!gh_stderr.contains("ghp_live_secret_token_999"));
}
