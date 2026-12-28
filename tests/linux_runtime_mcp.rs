#![cfg(target_os = "linux")]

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
        let dir = PathBuf::from("/var/tmp").join(format!(
            "mcprun_e2e_{label}_{}_{}",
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

fn exchange_mcp_session(
    home: Option<&PathBuf>,
    mcprun_args: &[&str],
    allowed_file: &str,
    forbidden_file: &str,
) {
    let mut cmd = Command::new(mcprun_bin());
    if let Some(home_dir) = home {
        cmd.env("HOME", home_dir);
    }
    let mut child = cmd
        .args(mcprun_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let init_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "mcprun-test", "version": "0.1.0" }
        }
    });
    writeln!(stdin, "{init_req}").unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let init_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(init_resp["id"], 1);
    assert!(init_resp["result"]["serverInfo"].is_object());

    let initialized_notif = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    writeln!(stdin, "{initialized_notif}").unwrap();

    let tools_list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });
    writeln!(stdin, "{tools_list_req}").unwrap();
    stdin.flush().unwrap();

    line.clear();
    reader.read_line(&mut line).unwrap();
    let tools_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(tools_resp["id"], 2);
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "read_file"));

    let allowed_call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": { "path": allowed_file }
        }
    });
    writeln!(stdin, "{allowed_call}").unwrap();
    stdin.flush().unwrap();

    line.clear();
    reader.read_line(&mut line).unwrap();
    let allowed_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(allowed_resp["id"], 3);
    assert_eq!(allowed_resp["result"]["isError"], false);
    let ok_text = allowed_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(ok_text.contains("workspace_ok"));

    let denied_call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": { "path": forbidden_file }
        }
    });
    writeln!(stdin, "{denied_call}").unwrap();
    stdin.flush().unwrap();

    line.clear();
    reader.read_line(&mut line).unwrap();
    let denied_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(denied_resp["id"], 4);
    assert_eq!(denied_resp["result"]["isError"], true);
    let err_text = denied_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(
        err_text.contains("EACCES") || err_text.contains("Permission denied"),
        "expected kernel permission denial, got: {err_text}"
    );

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}

#[test]
fn node_mcp_server_serves_workspace_and_blocks_ssh_read_under_deny_net() {
    let root = TempDirGuard::new("node_mcp");
    let fake_home = root.path().join("home");
    let ssh_dir = fake_home.join(".ssh");
    let workspace = root.path().join("workspace");
    std::fs::create_dir_all(&ssh_dir).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();

    let allowed_file = workspace.join("hello.txt");
    let ssh_key = ssh_dir.join("id_rsa");
    std::fs::write(&allowed_file, "workspace_ok").unwrap();
    std::fs::write(&ssh_key, "SECRET_SSH_KEY").unwrap();

    let server_js = workspace.join("mcp_server.js");
    std::fs::write(
        &server_js,
        r#"
const fs = require('fs');
const readline = require('readline');
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === 'initialize') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: { protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'node-test-mcp', version: '0.1.0' } }
    }) + '\n');
  } else if (msg.method === 'tools/list') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: { tools: [{ name: 'read_file', inputSchema: { type: 'object', properties: { path: { type: 'string' } } } }] }
    }) + '\n');
  } else if (msg.method === 'tools/call') {
    try {
      const content = fs.readFileSync(msg.params.arguments.path, 'utf8');
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: { isError: false, content: [{ type: 'text', text: content }] }
      }) + '\n');
    } catch (err) {
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: { isError: true, content: [{ type: 'text', text: err.code + ': ' + err.message }] }
      }) + '\n');
    }
  }
});
"#,
    )
    .unwrap();

    let ws_str = workspace.to_str().unwrap();
    let js_str = server_js.to_str().unwrap();
    exchange_mcp_session(
        Some(&fake_home),
        &[
            "run",
            "--deny-net",
            "--profile",
            "npx",
            "--allow-read",
            ws_str,
            "--",
            "node",
            js_str,
        ],
        allowed_file.to_str().unwrap(),
        ssh_key.to_str().unwrap(),
    );
}

#[test]
fn python_mcp_server_serves_workspace_and_blocks_ssh_read_under_deny_net() {
    let root = TempDirGuard::new("python_mcp");
    let fake_home = root.path().join("home");
    let ssh_dir = fake_home.join(".ssh");
    let workspace = root.path().join("workspace");
    std::fs::create_dir_all(&ssh_dir).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();

    let allowed_file = workspace.join("hello.txt");
    let ssh_key = ssh_dir.join("id_rsa");
    std::fs::write(&allowed_file, "workspace_ok").unwrap();
    std::fs::write(&ssh_key, "SECRET_SSH_KEY").unwrap();

    let server_py = workspace.join("mcp_server.py");
    std::fs::write(
        &server_py,
        r#"
import json, sys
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
            'result': {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'py-test-mcp', 'version': '0.1.0'}}
        }
    elif method == 'tools/list':
        resp = {
            'jsonrpc': '2.0',
            'id': msg['id'],
            'result': {'tools': [{'name': 'read_file', 'inputSchema': {'type': 'object', 'properties': {'path': {'type': 'string'}}}}]}
        }
    elif method == 'tools/call':
        try:
            with open(msg['params']['arguments']['path'], 'r') as f:
                data = f.read()
            resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'isError': False, 'content': [{'type': 'text', 'text': data}]}}
        except OSError as e:
            resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'isError': True, 'content': [{'type': 'text', 'text': str(e)}]}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + '\n')
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let ws_str = workspace.to_str().unwrap();
    let py_str = server_py.to_str().unwrap();
    exchange_mcp_session(
        Some(&fake_home),
        &[
            "run",
            "--deny-net",
            "--profile",
            "uvx",
            "--allow-read",
            ws_str,
            "--",
            "python3",
            py_str,
        ],
        allowed_file.to_str().unwrap(),
        ssh_key.to_str().unwrap(),
    );
}

#[test]
fn real_npx_and_uvx_mcp_servers_under_linux_sandbox() {
    let root = TempDirGuard::new("real_npx_uvx");
    let fake_home = root.path().join("home");
    let ssh_dir = fake_home.join(".ssh");
    let workspace = root.path().join("workspace");
    std::fs::create_dir_all(&ssh_dir).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();
    let allowed_file = workspace.join("hello.txt");
    let ssh_key = ssh_dir.join("id_rsa");
    std::fs::write(&allowed_file, "workspace_ok").unwrap();
    std::fs::write(&ssh_key, "SECRET_SSH_KEY").unwrap();

    let ws_str = workspace.to_str().unwrap();
    let ssh_str = ssh_dir.to_str().unwrap();
    let mut warm_npx = Command::new(mcprun_bin())
        .args([
            "run",
            "--allow-read",
            ws_str,
            "--",
            "npx",
            "-y",
            "@modelcontextprotocol/server-filesystem@2025.8.21",
            ws_str,
            ssh_str,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut warm_in = warm_npx.stdin.take().unwrap();
    let mut warm_out = BufReader::new(warm_npx.stdout.take().unwrap());
    writeln!(
        warm_in,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"warm","version":"0.1.0"}}})
    )
    .unwrap();
    warm_in.flush().unwrap();
    let mut warm_line = String::new();
    warm_out.read_line(&mut warm_line).unwrap();
    drop(warm_in);
    let warm_status = warm_npx.wait().unwrap();
    assert!(warm_status.success());

    let mut npx_child = Command::new(mcprun_bin())
        .args([
            "run",
            "--deny-net",
            "--allow-read",
            ws_str,
            "--",
            "npx",
            "-y",
            "@modelcontextprotocol/server-filesystem@2025.8.21",
            ws_str,
            ssh_str,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut npx_in = npx_child.stdin.take().unwrap();
    let mut npx_out = BufReader::new(npx_child.stdout.take().unwrap());
    let mut line = String::new();
    writeln!(
        npx_in,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"e2e","version":"0.1.0"}}})
    )
    .unwrap();
    npx_in.flush().unwrap();
    npx_out.read_line(&mut line).unwrap();
    let init: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(init["id"], 1);
    writeln!(
        npx_in,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"})
    )
    .unwrap();
    writeln!(
        npx_in,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
    )
    .unwrap();
    npx_in.flush().unwrap();
    line.clear();
    npx_out.read_line(&mut line).unwrap();
    let tools: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert!(!tools["result"]["tools"].as_array().unwrap().is_empty());
    writeln!(
        npx_in,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":allowed_file.to_str().unwrap()}}})
    )
    .unwrap();
    npx_in.flush().unwrap();
    line.clear();
    npx_out.read_line(&mut line).unwrap();
    let read_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(
        read_resp["result"]["content"][0]["text"],
        "workspace_ok"
    );
    writeln!(
        npx_in,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":ssh_key.to_str().unwrap()}}})
    )
    .unwrap();
    npx_in.flush().unwrap();
    line.clear();
    npx_out.read_line(&mut line).unwrap();
    let denied_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(denied_resp["result"]["isError"], true);
    let denied_text = denied_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        denied_text.contains("EACCES") || denied_text.contains("permission denied"),
        "expected Landlock kernel denial for ~/.ssh/id_rsa, got: {denied_text}"
    );
    drop(npx_in);
    assert!(npx_child.wait().unwrap().success());

    let mut warm_uvx = Command::new(mcprun_bin())
        .args(["run", "--", "uvx", "mcp-server-time"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut warm_uvx_in = warm_uvx.stdin.take().unwrap();
    let mut warm_uvx_out = BufReader::new(warm_uvx.stdout.take().unwrap());
    writeln!(
        warm_uvx_in,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"warm","version":"0.1.0"}}})
    )
    .unwrap();
    warm_uvx_in.flush().unwrap();
    line.clear();
    warm_uvx_out.read_line(&mut line).unwrap();
    drop(warm_uvx_in);
    let _ = warm_uvx.wait().unwrap();

    let mut uvx_child = Command::new(mcprun_bin())
        .args(["run", "--deny-net", "--", "uvx", "mcp-server-time"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut uvx_in = uvx_child.stdin.take().unwrap();
    let mut uvx_out = BufReader::new(uvx_child.stdout.take().unwrap());
    writeln!(
        uvx_in,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"e2e","version":"0.1.0"}}})
    )
    .unwrap();
    uvx_in.flush().unwrap();
    line.clear();
    uvx_out.read_line(&mut line).unwrap();
    let uvx_init: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(uvx_init["id"], 1);
    writeln!(
        uvx_in,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"})
    )
    .unwrap();
    writeln!(
        uvx_in,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
    )
    .unwrap();
    uvx_in.flush().unwrap();
    line.clear();
    uvx_out.read_line(&mut line).unwrap();
    let uvx_tools: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert!(!uvx_tools["result"]["tools"].as_array().unwrap().is_empty());
    writeln!(
        uvx_in,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_current_time","arguments":{"timezone":"UTC"}}})
    )
    .unwrap();
    uvx_in.flush().unwrap();
    line.clear();
    uvx_out.read_line(&mut line).unwrap();
    let uvx_call: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(uvx_call["result"]["isError"], false);
    assert!(
        uvx_call["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("UTC")
    );
    drop(uvx_in);
    let _ = uvx_child.wait().unwrap();
}
