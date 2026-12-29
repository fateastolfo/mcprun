pub mod acl;
pub mod framing;
pub mod scrubber;

use std::borrow::Cow;
use std::io::ErrorKind;
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::error::{McprunError, Result};
use crate::policy::SandboxPolicy;
use crate::supervisor::{self, SupervisedChild};
use acl::{AclDecision, ToolAcl};
use scrubber::SecretScrubber;

const STDIN_EOF_GRACE_PERIOD: Duration = Duration::from_millis(25);
const IO_BUF_CAPACITY: usize = 64 * 1024;

pub async fn run(policy: &SandboxPolicy) -> Result<ExitStatus> {
    let scrubber = Arc::new(SecretScrubber::new(&policy.redacted_env_vars()));
    let acl = Arc::new(ToolAcl::from_policy(policy));
    let mut child = SupervisedChild::spawn(policy)?;

    let child_stdin = child
        .take_stdin()
        .ok_or_else(|| McprunError::Supervisor("child stdin unavailable".to_string()))?;
    let child_stdout = child
        .take_stdout()
        .ok_or_else(|| McprunError::Supervisor("child stdout unavailable".to_string()))?;
    let child_stderr = child
        .take_stderr()
        .ok_or_else(|| McprunError::Supervisor("child stderr unavailable".to_string()))?;

    let mut stdout_task = tokio::spawn(forward_stdout(
        child_stdout,
        tokio::io::stdout(),
        tokio::io::stderr(),
        Arc::clone(&scrubber),
    ));
    let mut stderr_task = tokio::spawn(forward_stderr(
        child_stderr,
        tokio::io::stderr(),
        Arc::clone(&scrubber),
    ));
    let mut stdin_task = tokio::spawn(forward_stdin(tokio::io::stdin(), child_stdin, acl));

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

    let _ = (&mut stdout_task).await;
    let _ = (&mut stderr_task).await;

    Ok(status)
}

pub async fn forward_stdin<R, W>(reader: R, mut writer: W, acl: Arc<ToolAcl>) -> Result<()>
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

        match framing::validate_frame(&line) {
            Ok(frame) => match acl.inspect_frame(frame) {
                AclDecision::Allow => {
                    if let Err(err) = write_frame(&mut writer, frame, &mut out_buf).await {
                        if err.kind() == ErrorKind::BrokenPipe {
                            break;
                        }
                        return Err(err.into());
                    }
                }
                AclDecision::Block {
                    forward_frame,
                    blocked,
                } => {
                    for call in blocked {
                        tracing::warn!(tool = %call.tool_name, "blocked tools/call by mcprun policy");
                    }
                    if let Some(allowed_batch) = forward_frame
                        && let Err(err) =
                            write_frame(&mut writer, &allowed_batch, &mut out_buf).await
                    {
                        if err.kind() == ErrorKind::BrokenPipe {
                            break;
                        }
                        return Err(err.into());
                    }
                }
            },
            Err(err) => {
                tracing::warn!(error = %err, "dropped malformed client stdin frame");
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

    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            break;
        }

        match framing::validate_frame(&line) {
            Ok(frame) => {
                let scrubbed = scrubber.scrub(frame);
                if matches!(scrubbed, Cow::Owned(_))
                    && let Err(err) = framing::validate_frame(&scrubbed)
                {
                    tracing::warn!(error = %err, "quarantined invalid post-redaction stdout frame");
                    let _ = write_frame(&mut stderr_writer, &scrubbed, &mut err_buf).await;
                    continue;
                }

                if let Err(err) = write_frame(&mut stdout_writer, &scrubbed, &mut out_buf).await {
                    if err.kind() == ErrorKind::BrokenPipe {
                        break;
                    }
                    return Err(err.into());
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "quarantined non-json child stdout line to stderr");
                let trimmed = line.trim_end_matches(['\r', '\n']);
                let scrubbed = scrubber.scrub(trimmed);
                if let Err(write_err) =
                    write_frame(&mut stderr_writer, &scrubbed, &mut err_buf).await
                    && write_err.kind() != ErrorKind::BrokenPipe
                {
                    return Err(write_err.into());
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
        let scrubbed = scrubber.scrub(trimmed);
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

        let task = tokio::spawn(forward_stdin(
            client_read,
            child_write,
            Arc::new(ToolAcl::default()),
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

        let task = tokio::spawn(forward_stdin(
            client_read,
            child_write,
            Arc::new(ToolAcl::default()),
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

        let task = tokio::spawn(forward_stdout(
            child_read,
            stdout_write,
            stderr_write,
            scrubber,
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

        let task = tokio::spawn(forward_stderr(child_read, stderr_write, scrubber));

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
}
