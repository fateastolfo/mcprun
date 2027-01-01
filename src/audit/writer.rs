use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;

use nix::fcntl::OFlag;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::audit::AuditEvent;
use crate::error::Result;
use crate::proxy::scrubber::SecretScrubber;

const AUDIT_CHANNEL_CAPACITY: usize = 4096;
const AUDIT_BUF_CAPACITY: usize = 64 * 1024;

#[derive(Clone)]
pub struct AuditLogger {
    tx: Option<mpsc::Sender<AuditEvent>>,
}

impl AuditLogger {
    pub fn disabled() -> Self {
        Self { tx: None }
    }

    pub fn is_enabled(&self) -> bool {
        self.tx.is_some()
    }

    pub fn emit(&self, event: AuditEvent) {
        if let Some(ref tx) = self.tx {
            let _ = tx.try_send(event);
        }
    }
}

pub struct AuditWriterHandle {
    task: Option<JoinHandle<Result<()>>>,
}

impl AuditWriterHandle {
    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(task) = self.task.take() {
            match task.await {
                Ok(res) => res,
                Err(err) => Err(crate::error::McprunError::Supervisor(format!(
                    "audit writer task failed: {err}"
                ))),
            }
        } else {
            Ok(())
        }
    }
}

pub fn spawn_audit_writer(
    path: &Path,
    scrubber: Arc<SecretScrubber>,
) -> Result<(AuditLogger, AuditWriterHandle)> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(OFlag::O_CLOEXEC.bits())
        .open(path)?;

    let (tx, mut rx) = mpsc::channel::<AuditEvent>(AUDIT_CHANNEL_CAPACITY);

    let task = tokio::spawn(async move {
        let mut writer = BufWriter::with_capacity(AUDIT_BUF_CAPACITY, file);
        let mut line_buf = Vec::with_capacity(512);

        while let Some(first) = rx.recv().await {
            write_scrubbed_event(&mut writer, &mut line_buf, first, &scrubber)?;
            while let Ok(next) = rx.try_recv() {
                write_scrubbed_event(&mut writer, &mut line_buf, next, &scrubber)?;
            }
            writer.flush()?;
        }

        writer.flush()?;
        Ok(())
    });

    Ok((
        AuditLogger { tx: Some(tx) },
        AuditWriterHandle { task: Some(task) },
    ))
}

fn write_scrubbed_event<W: Write>(
    writer: &mut W,
    line_buf: &mut Vec<u8>,
    mut event: AuditEvent,
    scrubber: &SecretScrubber,
) -> Result<()> {
    if let AuditEvent::PolicyViolation { ref mut detail, .. } = event {
        let scrubbed = scrubber.scrub(detail);
        if let std::borrow::Cow::Owned(s) = scrubbed {
            *detail = s;
        }
    }

    line_buf.clear();
    serde_json::to_writer(&mut *line_buf, &event).map_err(|err| {
        crate::error::McprunError::Supervisor(format!("failed to serialize audit event: {err}"))
    })?;
    line_buf.push(b'\n');
    writer.write_all(line_buf)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditStream, ToolDecision, now_timestamp};
    use serde_json::json;
    use std::collections::HashMap;
    use std::os::unix::io::AsRawFd;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[tokio::test]
    async fn writes_scrubbed_jsonl_and_flushes_on_shutdown() {
        let temp = std::env::temp_dir().join(format!(
            "mcprun-audit-writer-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let audit_path = temp.join("audit.jsonl");

        let secrets = HashMap::from([("API_KEY".to_string(), "sk-live-secret-999".to_string())]);
        let scrubber = Arc::new(SecretScrubber::new(&secrets));

        let (logger, handle) = spawn_audit_writer(&audit_path, scrubber).unwrap();
        assert!(logger.is_enabled());

        logger.emit(AuditEvent::ToolCall {
            timestamp: now_timestamp(),
            request_id: Some(json!(7)),
            tool_name: "read_file".to_string(),
            decision: ToolDecision::Allow,
            proxy_latency_us: 15,
        });
        logger.emit(AuditEvent::PolicyViolation {
            timestamp: now_timestamp(),
            kind: "quarantined_stdout".to_string(),
            detail: "bad line containing sk-live-secret-999".to_string(),
        });
        logger.emit(AuditEvent::SecretRedacted {
            timestamp: now_timestamp(),
            stream: AuditStream::Stderr,
            env_key: "API_KEY".to_string(),
            count: 1,
        });

        drop(logger);
        handle.shutdown().await.unwrap();

        let contents = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!contents.contains("sk-live-secret-999"));
        assert!(contents.contains("[REDACTED:API_KEY]"));

        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 3);
        for line in lines {
            let _: AuditEvent = serde_json::from_str(line).unwrap();
        }

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[tokio::test]
    async fn audit_log_fd_is_not_inherited_by_child_process() {
        let temp = std::env::temp_dir().join(format!(
            "mcprun-audit-fd-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let audit_path = temp.join("audit.jsonl");
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(OFlag::O_CLOEXEC.bits())
            .open(&audit_path)
            .unwrap();
        let parent_fd = file.as_raw_fd();
        assert!(parent_fd > 2);

        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg("-c")
            .arg(format!("test ! -e /dev/fd/{parent_fd}"));
        let status = cmd.status().await.unwrap();
        assert!(status.success());

        drop(file);
        let _ = std::fs::remove_dir_all(&temp);
    }
}
