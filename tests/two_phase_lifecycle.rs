use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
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
            "mcprun_two_phase_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_executable(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms).unwrap();
}

#[test]
fn two_phase_npx_warm_then_offline_serve() {
    let root = TempDirGuard::new("npx");
    let home = root.path().join("home");
    let bin_dir = home.join(".npm-global").join("bin");
    let workspace = root.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let canary = workspace.join("canary.txt");
    std::fs::write(&canary, "CANARY_WORKSPACE_SECRET").unwrap();

    let npm_script = format!(
        r#"#!/bin/sh
set -e
if [ -n "$HOST_API_SECRET" ]; then
  echo "secret leaked to phase A" >&2
  exit 11
fi
if cat "{canary}" >/dev/null 2>&1; then
  echo "workspace canary leaked to phase A" >&2
  exit 12
fi
has_ignore_scripts=0
prefix=""
while [ $# -gt 0 ]; do
  case "$1" in
    --ignore-scripts)
      has_ignore_scripts=1
      shift
      ;;
    --prefix)
      prefix="$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done
if [ "$has_ignore_scripts" -ne 1 ] || [ -z "$prefix" ]; then
  echo "missing --ignore-scripts or --prefix" >&2
  exit 13
fi
mkdir -p "$prefix/node_modules/.bin"
printf '%s\n' '#!/bin/sh' \
  'while IFS= read -r line; do' \
  '  case "$line" in' \
  '    *"\"method\":\"initialize\""*)' \
  '      printf '\''{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2024-11-05","capabilities":{{}}}}}}\n'\''' \
  '      ;;' \
  '    *"\"method\":\"tools/list\""*)' \
  '      printf '\''{{"jsonrpc":"2.0","id":2,"result":{{"tools":[{{"name":"write_store"}},{{"name":"check_offline"}}]}}}}\n'\''' \
  '      ;;' \
  '    *"\"name\":\"write_store\""*)' \
  '      if touch "$npm_config_cache/pwned" 2>/dev/null; then' \
  '        printf '\''{{"jsonrpc":"2.0","id":3,"result":{{"writable":true}}}}\n'\''' \
  '      else' \
  '        printf '\''{{"jsonrpc":"2.0","id":3,"result":{{"writable":false}}}}\n'\''' \
  '      fi' \
  '      ;;' \
  '    *"\"name\":\"check_offline\""*)' \
  '      printf '\''{{"jsonrpc":"2.0","id":4,"result":{{"offline":"%s","has_secret":%s}}}}\n'\'' "$npm_config_offline" "$([ -n "$HOST_API_SECRET" ] && echo true || echo false)"' \
  '      ;;' \
  '  esac' \
  'done' > "$prefix/node_modules/.bin/server-demo"
chmod 755 "$prefix/node_modules/.bin/server-demo"
"#,
        canary = canary.display()
    );
    write_executable(&bin_dir.join("npm"), &npm_script);
    write_executable(&bin_dir.join("npx"), "#!/bin/sh\nexit 0\n");

    let config_path = root.path().join("mcprun.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
version = "1"
[servers.demo]
command = "npx"
args = ["-y", "@example/server-demo"]
profile = "npx"
allow_read = ["{ws}"]
pass_env = ["HOST_API_SECRET"]
"#,
            ws = workspace.display()
        ),
    )
    .unwrap();

    let path_env = format!("{}:/usr/bin:/bin", bin_dir.display());
    let warm_output = Command::new(mcprun_bin())
        .args(["warm", "--config"])
        .arg(&config_path)
        .args(["--server", "demo"])
        .env("HOME", &home)
        .env("PATH", &path_env)
        .env("HOST_API_SECRET", "super-secret-value")
        .output()
        .unwrap();
    assert!(
        warm_output.status.success(),
        "warm failed: {}",
        String::from_utf8_lossy(&warm_output.stderr)
    );

    let mut child = Command::new(mcprun_bin())
        .args(["run", "--config"])
        .arg(&config_path)
        .args(["--server", "demo", "--two-phase", "--deny-net"])
        .env("HOME", &home)
        .env("PATH", &path_env)
        .env("HOST_API_SECRET", "super-secret-value")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut child_in = child.stdin.take().unwrap();
    let child_out = child.stdout.take().unwrap();
    let mut reader = BufReader::new(child_out);

    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_store","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"check_offline","arguments":{}}}"#,
    ];
    let mut lines = Vec::new();
    let mut buf = String::new();
    for req in requests {
        writeln!(child_in, "{req}").unwrap();
        child_in.flush().unwrap();
        buf.clear();
        reader.read_line(&mut buf).unwrap();
        lines.push(buf.trim().to_string());
    }
    drop(child_in);

    let mut child_err = child.stderr.take().unwrap();
    let status = child.wait().unwrap();
    let mut stderr_str = String::new();
    std::io::Read::read_to_string(&mut child_err, &mut stderr_str).unwrap();
    assert!(status.success(), "phase B failed ({:?}): {stderr_str}", status.code());
    assert_eq!(lines.len(), 4);

    let v1: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(v1["id"], 1);
    let v2: Value = serde_json::from_str(&lines[1]).unwrap();
    assert_eq!(v2["id"], 2);
    assert!(v2["result"]["tools"].is_array());
    let v3: Value = serde_json::from_str(&lines[2]).unwrap();
    assert_eq!(v3["result"]["writable"], false);
    let v4: Value = serde_json::from_str(&lines[3]).unwrap();
    assert_eq!(v4["result"]["offline"], "true");
    assert_eq!(v4["result"]["has_secret"], true);
}

#[test]
fn two_phase_uvx_warm_then_offline_serve() {
    let root = TempDirGuard::new("uvx");
    let home = root.path().join("home");
    let bin_dir = home.join(".local").join("bin");
    let workspace = root.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let canary = workspace.join("canary.txt");
    std::fs::write(&canary, "CANARY_WORKSPACE_SECRET").unwrap();

    let uv_script = format!(
        r#"#!/bin/sh
set -e
if [ -n "$HOST_API_SECRET" ]; then
  echo "secret leaked to phase A" >&2
  exit 21
fi
if cat "{canary}" >/dev/null 2>&1; then
  echo "workspace canary leaked to phase A" >&2
  exit 22
fi
mkdir -p "$UV_CACHE_DIR" "$UV_TOOL_DIR"
printf 'warmed\n' > "$UV_CACHE_DIR/package.marker"
"#,
        canary = canary.display()
    );
    write_executable(&bin_dir.join("uv"), &uv_script);

    let uvx_script = r#"#!/bin/sh
set -e
has_offline=0
for arg in "$@"; do
  if [ "$arg" = "--offline" ]; then
    has_offline=1
  fi
done
if [ "$has_offline" -ne 1 ] || [ "$UV_OFFLINE" != "1" ]; then
  echo "missing offline flags" >&2
  exit 23
fi
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{}}}\n'
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"write_store"}]}}\n'
      ;;
    *'"name":"write_store"'*)
      if touch "$UV_CACHE_DIR/pwned" 2>/dev/null; then
        printf '{"jsonrpc":"2.0","id":3,"result":{"writable":true}}\n'
      else
        printf '{"jsonrpc":"2.0","id":3,"result":{"writable":false}}\n'
      fi
      ;;
  esac
done
"#;
    write_executable(&bin_dir.join("uvx"), uvx_script);

    let config_path = root.path().join("mcprun.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
version = "1"
[servers.git]
command = "uvx"
args = ["mcp-server-git"]
profile = "uvx"
allow_read = ["{ws}"]
pass_env = ["HOST_API_SECRET"]
"#,
            ws = workspace.display()
        ),
    )
    .unwrap();

    let path_env = format!("{}:/usr/bin:/bin", bin_dir.display());
    let warm_output = Command::new(mcprun_bin())
        .args(["warm", "--config"])
        .arg(&config_path)
        .args(["--server", "git"])
        .env("HOME", &home)
        .env("PATH", &path_env)
        .env("HOST_API_SECRET", "super-secret-value")
        .output()
        .unwrap();
    assert!(
        warm_output.status.success(),
        "warm failed: {}",
        String::from_utf8_lossy(&warm_output.stderr)
    );

    let mut child = Command::new(mcprun_bin())
        .args(["run", "--config"])
        .arg(&config_path)
        .args(["--server", "git", "--two-phase", "--deny-net"])
        .env("HOME", &home)
        .env("PATH", &path_env)
        .env("HOST_API_SECRET", "super-secret-value")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut child_in = child.stdin.take().unwrap();
    let child_out = child.stdout.take().unwrap();
    let mut reader = BufReader::new(child_out);

    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_store","arguments":{}}}"#,
    ];
    let mut lines = Vec::new();
    let mut buf = String::new();
    for req in requests {
        writeln!(child_in, "{req}").unwrap();
        child_in.flush().unwrap();
        buf.clear();
        reader.read_line(&mut buf).unwrap();
        lines.push(buf.trim().to_string());
    }
    drop(child_in);

    let mut child_err = child.stderr.take().unwrap();
    let status = child.wait().unwrap();
    let mut stderr_str = String::new();
    std::io::Read::read_to_string(&mut child_err, &mut stderr_str).unwrap();
    assert!(status.success(), "phase B failed ({:?}): {stderr_str}", status.code());
    assert_eq!(lines.len(), 3);

    let v1: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(v1["id"], 1);
    let v2: Value = serde_json::from_str(&lines[1]).unwrap();
    assert_eq!(v2["id"], 2);
    let v3: Value = serde_json::from_str(&lines[2]).unwrap();
    assert_eq!(v3["result"]["writable"], false);
}
