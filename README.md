# mcprun

`mcprun` is a single-binary OS-sandboxed execution engine and transparent `stdio` proxy for [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) servers.

It wraps `npx`, `uvx`, and native `stdio` MCP servers in host-kernel isolation (Landlock + Seccomp + namespaces on Linux, Seatbelt `sandbox-exec` on macOS) without requiring Docker, VMs, or background daemons.

## Why Use `mcprun`?

AI coding agents often spawn third-party `npx` and `uvx` MCP servers directly with full user privileges:
- Any server or `postinstall` script can read `~/.ssh`, `~/.aws`, or `~/.gnupg` and exfiltrate files over the network.
- A server given an `API_KEY` environment variable can echo that secret back into `stdout`/`stderr`, leaking it into the LLM context.
- Abrupt client disconnects (`SIGKILL` / closed `stdin`) frequently leave orphaned `node` or `python` child processes running.

`mcprun` sits transparently between any MCP client (OpenCode, Claude Desktop, Cursor, Zed, or custom agents) and the child server over `stdio`, enforcing OS-level isolation, `tools/call` ACLs, real-time secret scrubbing, deterministic process-group teardown, and structured JSONL audit logging.

---

## Quick Start

### 1. Run an Ad-Hoc MCP Server

```sh
mcprun run \
  --allow-read ./workspace \
  --allow-write ./workspace \
  --deny-net \
  --env API_KEY=sk-example \
  --audit-log ./audit.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem ./workspace
```

### 2. Configure Servers in `mcprun.toml`

`mcprun` automatically discovers `./mcprun.toml` in the current directory (or accepts `--config <PATH>`):

```toml
version = "1"

[defaults]
deny_net = true
max_memory_mb = 512
max_processes = 32
redact_env_secrets = true
audit_log = "./audit.jsonl"

[servers.filesystem]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "./workspace"]
profile = "npx"
allow_read = ["./workspace"]
allow_write = ["./workspace"]
deny_net = true
two_phase = true

[servers.github]
command = "uvx"
args = ["mcp-server-git", "--repository", "./workspace"]
profile = "uvx"
allow_read = ["./workspace"]
deny_net = false
allow_hosts = ["github.com"]
pass_env = ["GITHUB_PERSONAL_ACCESS_TOKEN"]
denied_tools = ["delete_repository", "merge_pull_request"]
```

Run a configured server:

```sh
mcprun run --server filesystem
```

### 3. Two-Phase Execution (`warm` + Offline `run`)

Separate dependency fetching (**Phase A**) from offline execution (**Phase B**) so package installation never sees your workspace or secrets, and the live MCP server runs completely offline with a read-only package store:

```sh
# Phase A: Resolve & cache dependencies with network enabled, zero workspace/secrets
mcprun warm --config mcprun.toml --server filesystem
# Or warm all uvx/npx servers in mcprun.toml:
mcprun warm --config mcprun.toml --all

# Phase B: Execute offline with the warmed store mounted read-only
mcprun run --config mcprun.toml --server filesystem --two-phase --deny-net
```

### 4. Structured Audit Telemetry (`--audit-log`)

Passing `--audit-log ./audit.jsonl` (or setting `audit_log` in `mcprun.toml`) writes single-line JSONL events on a non-blocking background writer (`O_CLOEXEC`, never inherited by the child):
- `session_start` / `session_end` (exit code, signal, duration)
- `sandbox_startup` (cold-start microseconds)
- `tool_call` (request ID, tool name, `allow`/`deny`, `proxy_latency_us`)
- `policy_violation` (blocked `tools/call`, malformed stdin, quarantined non-JSON stdout)
- `secret_redacted` (`stdout`/`stderr`, `env_key`, match count — never raw secret values)

---

## What `mcprun` Does (and Does Not Do)

### What `mcprun` Enforces
- **Filesystem isolation**: Default-deny; only explicit `--allow-read` / `--allow-write` paths and runtime toolchain paths are accessible. Sensitive paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `/etc/shadow`) are rejected unless `--unsafe-allow-sensitive` is set.
- **Network isolation**: `--deny-net` blocks outbound/inbound sockets at the OS level; `allow_hosts` restricts access to specified hosts.
- **Environment & secret scrubbing**: Clears inherited host environment (`env_clear()`), passes only `--env` / `pass_env` variables, and scrubs secret values in real time on `stdout` and `stderr` using Aho-Corasick (`[REDACTED:KEY]`).
- **JSON-RPC framing & tool ACLs**: Validates single-line JSON-RPC 2.0 on `stdio`, quarantines non-JSON `stdout` banners to `stderr`, and blocks denied `tools/call` requests with JSON-RPC `-32001` before they reach the child.
- **Process tree & resource limits**: Places the child in its own process group (`setpgid`), applies `RLIMIT_AS`, `RLIMIT_NOFILE`, and `RLIMIT_NPROC`, closes inherited FDs `> 2`, and terminates the entire process group on `SIGTERM` or `stdin` EOF.

### What `mcprun` Cannot Do
- **Not a hypervisor or microVM**: It relies on the host OS kernel (Linux Landlock/Seccomp/namespaces or macOS Seatbelt). It does not provide hardware virtualization or defend against kernel privilege-escalation exploits.
- **No TLS/HTTP payload inspection**: When network access is allowed (`allow_hosts` or `deny_net = false`), `mcprun` does not act as an HTTPS MITM proxy or inspect encrypted traffic.
- **No semantic argument validation beyond ACLs**: `allowed_tools` / `denied_tools` gate tool names on `tools/call`, not arbitrary domain-specific semantics inside tool arguments.
- **Host-dependent macOS notes**: macOS Seatbelt (`sandbox-exec`) cannot be nested inside another active Seatbelt sandbox.

---

## Benchmarks

Measured on macOS (release build, `target/release/mcprun`):

| Metric | Direct (`cat` / `python3`) | `mcprun` | `mcprun --audit-log` | Spec Target |
| :--- | :--- | :--- | :--- | :--- |
| **Cold-Start Overhead** (`cold_start` bench) | `0.81 ms` mean | `13.15 ms` mean (`12.33 ms` overhead) | — | `< 20 ms` (macOS) |
| **Proxy `stdio` p99 Latency** (10,000 frames, 1KB–64KB) | `41.92 µs` | `102.33 µs` (`60.42 µs` overhead) | `125.17 µs` (`83.25 µs` overhead) | `< 250 µs` (`< 0.25 ms`) |
| **Binary Footprint** | — | `1.21 MiB` (`1,273,280 B`), 0 runtime deps | — | `< 12 MB` |
| **Idle Supervisor RSS** | — | `2.66 MiB` (`2,720 KiB`) | — | `< 6 MB` |

---

## Build, Test, and Reproduce

### Prerequisites
- Rust toolchain (edition 2024)
- Linux (kernel with Landlock + Seccomp) or macOS (`/usr/bin/sandbox-exec`)

### Build Release Binary

```sh
cargo build --release
ls -lh target/release/mcprun
```

### Run Test Suite

```sh
cargo test
```

### Reproduce Benchmarks

```sh
cargo build --release
cargo bench --bench cold_start
cargo bench --bench proxy_latency
```
