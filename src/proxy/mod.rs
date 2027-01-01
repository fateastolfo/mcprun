pub mod acl;
pub mod framing;
pub mod scrubber;

use std::borrow::Cow;
use std::io::ErrorKind;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::audit::writer::{AuditLogger, spawn_audit_writer};
use crate::audit::{AuditEvent, AuditStream, ToolDecision, now_timestamp};
use crate::error::{McprunError, Result};
use crate::policy::{NetworkMode, SandboxPolicy};
use crate::supervisor::{self, SupervisedChild};
use acl::{AclDecision, ToolAcl, build_policy_denied_response, extract_tool_calls};
use scrubber::SecretScrubber;

const STDIN_EOF_GRACE_PERIOD: Duration = Duration::from_millis(25);
const IO_BUF_CAPACITY: usize = 64 * 1024;
const ACL_CHANNEL_CAPACITY: usize = 64;

pub async fn run(policy: &SandboxPolicy) -> Result<ExitStatus> {
    run_with_start_time(policy, Instant::now()).await
}

pub async fn run_with_start_time(
    policy: &SandboxPolicy,
    entry_time: Instant,
) -> Result<ExitStatus> {
    let scrubber = Arc::new(SecretScrubber::new(&policy.redacted_env_vars()));
    let acl = Arc::new(ToolAcl::from_policy(policy));
    let (audit, audit_handle) = match policy.audit_log {
        Some(ref path) => {
            let (logger, handle) = spawn_audit_writer(path, Arc::clone(&scrubber))?;
            (logger, Some(handle))
        }
        None => (AuditLogger::disabled(), None),
    };

    if audit.is_enabled() {
        audit.emit(AuditEvent::SessionStart {
            timestamp: now_timestamp(),
            server: policy.server_name.clone(),
            command: policy.command.clone(),
            sandbox_backend: sandbox_backend_name().to_string(),
            network_mode: format_network_mode(&policy.network_mode),
        });
    }

    let mut child = SupervisedChild::spawn(policy)?;
    if audit.is_enabled() {
        audit.emit(AuditEvent::SandboxStartup {
            timestamp: now_timestamp(),
            cold_start_us: entry_time.elapsed().as_micros() as u64,
        });
    }

    let child_stdin = child
        .take_stdin()
        .ok_or_else(|| McprunError::Supervisor("child stdin unavailable".to_string()))?;
    let child_stdout = child
        .take_stdout()
        .ok_or_else(|| McprunError::Supervisor("child stdout unavailable".to_string()))?;
    let child_stderr = child
        .take_stderr()
        .ok_or_else(|| McprunError::Supervisor("child stderr unavailable".to_string()))?;

    let (acl_tx, acl_rx) = mpsc::channel(ACL_CHANNEL_CAPACITY);

    let mut stdout_task = tokio::spawn(forward_stdout(
        child_stdout,
        tokio::io::stdout(),
        tokio::io::stderr(),
        Arc::clone(&scrubber),
        acl_rx,
        audit.clone(),
    ));
    let mut stderr_task = tokio::spawn(forward_stderr(
        child_stderr,
        tokio::io::stderr(),
        Arc::clone(&scrubber),
        audit.clone(),
    ));
    let mut stdin_task = tokio::spawn(forward_stdin(
        tokio::io::stdin(),
        child_stdin,
        acl,
        acl_tx,
        audit.clone(),
    ));

    let status = tokio::select! {
        res = child.wait() => {
            stdin_task.abort();
            res?
        }
        _ = &mut stdin_task => {
            match tokio::time::timeout(STDIN_EOF_GRACE_PERIOD, child.wait()).await {
                Ok(res) => res?,
                Err(_) => child.terminate().await?,
            }
        }
        _ = supervisor::shutdown_signal() => {
            stdin_task.abort();
            child.terminate().await?
        }
    };

    let _ = (&mut stdin_task).await;
    let _ = (&mut stdout_task).await;
    let _ = (&mut stderr_task).await;

    if audit.is_enabled() {
        audit.emit(AuditEvent::SessionEnd {
            timestamp: now_timestamp(),
            exit_code: status.code(),
            signal: status.signal(),
            duration_ms: entry_time.elapsed().as_millis() as u64,
        });
    }
    drop(audit);
    if let Some(handle) = audit_handle {
        handle.shutdown().await?;
    }

    Ok(status)
}

fn sandbox_backend_name() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "linux-landlock-seccomp"
    }
    #[cfg(target_os = "macos")]
    {
        "macos-seatbelt"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        "noop"
    }
}

fn format_network_mode(mode: &NetworkMode) -> String {
    match mode {
        NetworkMode::DenyAll => "deny_all".to_string(),
        NetworkMode::AllowAll => "allow_all".to_string(),
        NetworkMode::AllowLocalhost => "allow_localhost".to_string(),
        NetworkMode::AllowHosts(hosts) => format!("allow_hosts({})", hosts.join(",")),
    }
}

pub async fn forward_stdin<R, W>(
    reader: R,
    mut writer: W,
    acl: Arc<ToolAcl>,
    acl_tx: mpsc::Sender<String>,
    audit: AuditLogger,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::with_capacity(IO_BUF_CAPACITY, reader);
    let mut line = String::with_capacity(4096);
    let mut out_buf = Vec::with_capacity(4096);

    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            break;
        }

        let frame_start = Instant::now();
        match framing::validate_frame(&line) {
            Ok(frame) => match acl.inspect_frame(frame) {
                AclDecision::Allow => {
                    if let Err(err) = write_frame(&mut writer, frame, &mut out_buf).await {
                        if err.kind() == ErrorKind::BrokenPipe {
                            break;
                        }
                        return Err(err.into());
                    }
                    if audit.is_enabled() {
                        let latency_us = frame_start.elapsed().as_micros() as u64;
                        for (request_id, tool_name) in extract_tool_calls(frame) {
                            audit.emit(AuditEvent::ToolCall {
                                timestamp: now_timestamp(),
                                request_id,
                                tool_name,
                                decision: ToolDecision::Allow,
                                proxy_latency_us: latency_us,
                            });
                        }
                    }
                }
                AclDecision::Block {
                    forward_frame,
                    blocked,
                } => {
                    let latency_us = frame_start.elapsed().as_micros() as u64;
                    for call in blocked {
                        tracing::warn!(tool = %call.tool_name, "blocked tools/call by mcprun policy");
                        if audit.is_enabled() {
                            let ts = now_timestamp();
                            audit.emit(AuditEvent::ToolCall {
                                timestamp: ts.clone(),
                                request_id: call.id.clone(),
                                tool_name: call.tool_name.clone(),
                                decision: ToolDecision::Deny,
                                proxy_latency_us: latency_us,
                            });
                            audit.emit(AuditEvent::PolicyViolation {
                                timestamp: ts,
                                kind: "blocked_tool_call".to_string(),
                                detail: format!("tool '{}' blocked by mcprun policy", call.tool_name),
                            });
                        }
                        if let Some(ref req_id) = call.id {
                            let response = build_policy_denied_response(req_id, &call.tool_name);
                            let _ = acl_tx.send(response).await;
                        }
                    }
                    if let Some(allowed_batch) = forward_frame {
                        if let Err(err) =
                            write_frame(&mut writer, &allowed_batch, &mut out_buf).await
                        {
                            if err.kind() == ErrorKind::BrokenPipe {
                                break;
                            }
                            return Err(err.into());
                        }
                        if audit.is_enabled() {
                            let batch_latency_us = frame_start.elapsed().as_micros() as u64;
                            for (request_id, tool_name) in extract_tool_calls(&allowed_batch) {
                                audit.emit(AuditEvent::ToolCall {
                                    timestamp: now_timestamp(),
                                    request_id,
                                    tool_name,
                                    decision: ToolDecision::Allow,
                                    proxy_latency_us: batch_latency_us,
                                });
                            }
                        }
                    }
                }
            },
            Err(err) => {
                tracing::warn!(error = %err, "dropped malformed client stdin frame");
                if audit.is_enabled() {
                    audit.emit(AuditEvent::PolicyViolation {
                        timestamp: now_timestamp(),
                        kind: "malformed_stdin_frame".to_string(),
                        detail: err.to_string(),
                    });
                }
            }
        }
    }

    let _ = writer.shutdown().await;
    drop(writer);
    Ok(())
}

pub async fn forward_stdout<R, W, E>(
    reader: R,
    mut stdout_writer: W,
    mut stderr_writer: E,
    scrubber: Arc<SecretScrubber>,
    mut acl_rx: mpsc::Receiver<String>,
    audit: AuditLogger,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let mut reader = BufReader::with_capacity(IO_BUF_CAPACITY, reader);
    let mut line = String::with_capacity(4096);
    let mut out_buf = Vec::with_capacity(4096);
    let mut err_buf = Vec::with_capacity(1024);
    let mut acl_open = true;

    loop {
        tokio::select! {
            res = reader.read_line(&mut line) => {
                let bytes_read = res?;
                if bytes_read == 0 {
                    while let Ok(err_frame) = acl_rx.try_recv() {
                        if let Err(err) = write_frame(&mut stdout_writer, &err_frame, &mut out_buf).await {
                            if err.kind() == ErrorKind::BrokenPipe {
                                return Ok(());
                            }
                            return Err(err.into());
                        }
                    }
                    break;
                }

                match framing::validate_frame(&line) {
                    Ok(frame) => {
                        let (scrubbed, redactions) = if audit.is_enabled() {
                            scrubber.scrub_with_counts(frame)
                        } else {
                            (scrubber.scrub(frame), Vec::new())
                        };
                        for (env_key, count) in redactions {
                            audit.emit(AuditEvent::SecretRedacted {
                                timestamp: now_timestamp(),
                                stream: AuditStream::Stdout,
                                env_key,
                                count,
                            });
                        }
                        if matches!(scrubbed, Cow::Owned(_))
                            && let Err(err) = framing::validate_frame(&scrubbed)
                        {
                            tracing::warn!(error = %err, "quarantined invalid post-redaction stdout frame");
                            if audit.is_enabled() {
                                audit.emit(AuditEvent::PolicyViolation {
                                    timestamp: now_timestamp(),
                                    kind: "quarantined_stdout".to_string(),
                                    detail: format!("invalid post-redaction stdout frame: {err}"),
                                });
                            }
                            let _ = write_frame(&mut stderr_writer, &scrubbed, &mut err_buf).await;
                            line.clear();
                            continue;
                        }

                        if let Err(err) = write_frame(&mut stdout_writer, &scrubbed, &mut out_buf).await {
                            if err.kind() == ErrorKind::BrokenPipe {
                                line.clear();
                                break;
                            }
                            return Err(err.into());
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "quarantined non-json child stdout line to stderr");
                        let trimmed = line.trim_end_matches(['\r', '\n']);
                        let (scrubbed, redactions) = if audit.is_enabled() {
                            scrubber.scrub_with_counts(trimmed)
                        } else {
                            (scrubber.scrub(trimmed), Vec::new())
                        };
                        if audit.is_enabled() {
                            let ts = now_timestamp();
                            for (env_key, count) in redactions {
                                audit.emit(AuditEvent::SecretRedacted {
                                    timestamp: ts.clone(),
                                    stream: AuditStream::Stdout,
                                    env_key,
                                    count,
                                });
                            }
                            audit.emit(AuditEvent::PolicyViolation {
                                timestamp: ts,
                                kind: "quarantined_stdout".to_string(),
                                detail: format!("non-json stdout line quarantined: {trimmed}"),
                            });
                        }
                        if let Err(write_err) =
                            write_frame(&mut stderr_writer, &scrubbed, &mut err_buf).await
                            && write_err.kind() != ErrorKind::BrokenPipe
                        {
                            return Err(write_err.into());
                        }
                    }
                }
                line.clear();
            }
            maybe_acl = acl_rx.recv(), if acl_open => {
                match maybe_acl {
                    Some(err_frame) => {
                        if let Err(err) = write_frame(&mut stdout_writer, &err_frame, &mut out_buf).await {
                            if err.kind() == ErrorKind::BrokenPipe {
                                break;
                            }
                            return Err(err.into());
                        }
                    }
                    None => {
                        acl_open = false;
                    }
                }
            }
        }
    }

    Ok(())
}

pub async fn forward_stderr<R, E>(
    reader: R,
    mut stderr_writer: E,
    scrubber: Arc<SecretScrubber>,
    audit: AuditLogger,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    E: AsyncWrite + Unpin,
{
    let mut reader = BufReader::with_capacity(IO_BUF_CAPACITY, reader);
    let mut line = String::new();
    let mut err_buf = Vec::with_capacity(1024);

    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            break;
        }

        let trimmed = line.trim_end_matches(['\r', '\n']);
        let (scrubbed, redactions) = if audit.is_enabled() {
            scrubber.scrub_with_counts(trimmed)
        } else {
            (scrubber.scrub(trimmed), Vec::new())
        };
        for (env_key, count) in redactions {
            audit.emit(AuditEvent::SecretRedacted {
                timestamp: now_timestamp(),
                stream: AuditStream::Stderr,
                env_key,
                count,
            });
        }
        if let Err(err) = write_frame(&mut stderr_writer, &scrubbed, &mut err_buf).await {
            if err.kind() == ErrorKind::BrokenPipe {
                break;
            }
            return Err(err.into());
        }
    }

    Ok(())
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &str,
    buf: &mut Vec<u8>,
) -> std::io::Result<()> {
    buf.clear();
    buf.reserve(frame.len() + 1);
    buf.extend_from_slice(frame.as_bytes());
    buf.push(b'\n');
    writer.write_all(buf).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn forwards_valid_jsonrpc_and_drops_malformed_lines() {
        let (client_write, client_read) = tokio::io::duplex(4096);
        let (child_write, mut child_read) = tokio::io::duplex(4096);

        let (acl_tx, _acl_rx) = mpsc::channel(8);
        let task = tokio::spawn(forward_stdin(
            client_read,
            child_write,
            Arc::new(ToolAcl::default()),
            acl_tx,
            AuditLogger::disabled(),
        ));

        let mut writer = client_write;
        writer
            .write_all(b"not json\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n")
            .await
            .unwrap();
        writer.shutdown().await.unwrap();
        drop(writer);

        task.await.unwrap().unwrap();

        let mut received = String::new();
        child_read.read_to_string(&mut received).await.unwrap();
        assert_eq!(received, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
    }

    #[tokio::test]
    async fn closing_stdin_closes_child_writer() {
        let (client_write, client_read) = tokio::io::duplex(1024);
        let (child_write, mut child_read) = tokio::io::duplex(1024);

        let (acl_tx, _acl_rx) = mpsc::channel(8);
        let task = tokio::spawn(forward_stdin(
            client_read,
            child_write,
            Arc::new(ToolAcl::default()),
            acl_tx,
            AuditLogger::disabled(),
        ));
        drop(client_write);

        task.await.unwrap().unwrap();

        let mut buf = Vec::new();
        let n = child_read.read_to_end(&mut buf).await.unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn forward_stdout_scrubs_secrets_and_quarantines_non_json() {
        let mut env = HashMap::new();
        env.insert("API_KEY".to_string(), "supersecret123".to_string());
        let scrubber = Arc::new(SecretScrubber::new(&env));

        let (child_write, child_read) = tokio::io::duplex(4096);
        let (stdout_write, mut stdout_read) = tokio::io::duplex(4096);
        let (stderr_write, mut stderr_read) = tokio::io::duplex(4096);

        let (_acl_tx, acl_rx) = mpsc::channel(8);
        let task = tokio::spawn(forward_stdout(
            child_read,
            stdout_write,
            stderr_write,
            scrubber,
            acl_rx,
            AuditLogger::disabled(),
        ));

        let mut writer = child_write;
        writer
            .write_all(
                b"banner with supersecret123\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"key\":\"supersecret123\"}}\n",
            )
            .await
            .unwrap();
        writer.shutdown().await.unwrap();
        drop(writer);

        task.await.unwrap().unwrap();

        let mut out = String::new();
        stdout_read.read_to_string(&mut out).await.unwrap();
        assert_eq!(
            out,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"key\":\"[REDACTED:API_KEY]\"}}\n"
        );
        assert!(serde_json::from_str::<serde_json::Value>(out.trim()).is_ok());

        let mut err = String::new();
        stderr_read.read_to_string(&mut err).await.unwrap();
        assert_eq!(err, "banner with [REDACTED:API_KEY]\n");
    }

    #[tokio::test]
    async fn forward_stderr_scrubs_secrets_line_by_line() {
        let mut env = HashMap::new();
        env.insert("DB_PASS".to_string(), "s3cr3t!".to_string());
        let scrubber = Arc::new(SecretScrubber::new(&env));

        let (child_write, child_read) = tokio::io::duplex(4096);
        let (stderr_write, mut stderr_read) = tokio::io::duplex(4096);

        let task = tokio::spawn(forward_stderr(
            child_read,
            stderr_write,
            scrubber,
            AuditLogger::disabled(),
        ));

        let mut writer = child_write;
        writer
            .write_all(b"connecting with s3cr3t!\nready\r\n")
            .await
            .unwrap();
        writer.shutdown().await.unwrap();
        drop(writer);

        task.await.unwrap().unwrap();

        let mut err = String::new();
        stderr_read.read_to_string(&mut err).await.unwrap();
        assert_eq!(err, "connecting with [REDACTED:DB_PASS]\nready\n");
    }

    #[tokio::test]
    async fn proxy_telemetry_records_tool_calls_violations_and_redactions() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let temp = std::env::temp_dir().join(format!(
            "mcprun-proxy-audit-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let audit_path = temp.join("audit.jsonl");

        let secrets = HashMap::from([("API_KEY".to_string(), "sk-secret-value-42".to_string())]);
        let scrubber = Arc::new(SecretScrubber::new(&secrets));
        let (audit, handle) = spawn_audit_writer(&audit_path, Arc::clone(&scrubber)).unwrap();

        let acl = Arc::new(ToolAcl::new(
            Some(vec!["read_file".to_string()]),
            vec!["delete_file".to_string()],
        ));

        let (client_write, client_read) = tokio::io::duplex(4096);
        let (child_in_write, mut child_in_read) = tokio::io::duplex(4096);
        let (acl_tx, acl_rx) = mpsc::channel(8);

        let stdin_task = tokio::spawn(forward_stdin(
            client_read,
            child_in_write,
            acl,
            acl_tx,
            audit.clone(),
        ));

        let mut cw = client_write;
        cw.write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\"}}\n\
              {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_file\"}}\n",
        )
        .await
        .unwrap();
        cw.shutdown().await.unwrap();
        drop(cw);
        stdin_task.await.unwrap().unwrap();

        let mut forwarded = String::new();
        child_in_read.read_to_string(&mut forwarded).await.unwrap();
        assert!(forwarded.contains("read_file"));
        assert!(!forwarded.contains("delete_file"));

        let (child_out_write, child_out_read) = tokio::io::duplex(4096);
        let (stdout_write, mut stdout_read) = tokio::io::duplex(4096);
        let (stderr_write, mut stderr_read) = tokio::io::duplex(4096);
        let stdout_task = tokio::spawn(forward_stdout(
            child_out_read,
            stdout_write,
            stderr_write,
            Arc::clone(&scrubber),
            acl_rx,
            audit.clone(),
        ));

        let mut cow = child_out_write;
        cow.write_all(
            b"banner with sk-secret-value-42\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"token\":\"sk-secret-value-42\"}}\n",
        )
        .await
        .unwrap();
        cow.shutdown().await.unwrap();
        drop(cow);
        stdout_task.await.unwrap().unwrap();

        let mut out_s = String::new();
        stdout_read.read_to_string(&mut out_s).await.unwrap();
        assert!(!out_s.contains("sk-secret-value-42"));
        let mut err_s = String::new();
        stderr_read.read_to_string(&mut err_s).await.unwrap();
        assert!(!err_s.contains("sk-secret-value-42"));

        drop(audit);
        handle.shutdown().await.unwrap();

        let raw = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!raw.contains("sk-secret-value-42"));
        let events: Vec<AuditEvent> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        assert!(events.iter().any(|e| matches!(
            e,
            AuditEvent::ToolCall {
                tool_name,
                decision: ToolDecision::Allow,
                ..
            } if tool_name == "read_file"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            AuditEvent::ToolCall {
                tool_name,
                decision: ToolDecision::Deny,
                ..
            } if tool_name == "delete_file"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            AuditEvent::PolicyViolation { kind, .. } if kind == "blocked_tool_call"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            AuditEvent::PolicyViolation { kind, .. } if kind == "quarantined_stdout"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            AuditEvent::SecretRedacted {
                stream: AuditStream::Stdout,
                env_key,
                count: 1,
                ..
            } if env_key == "API_KEY"
        )));

        let _ = std::fs::remove_dir_all(&temp);
    }
}
