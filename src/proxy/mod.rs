pub mod framing;
pub mod scrubber;

use std::io::ErrorKind;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::error::Result;

pub async fn forward_stdin<R, W>(reader: R, mut writer: W) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(reader);
    let mut line = String::new();

    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            break;
        }

        match framing::validate_frame(&line) {
            Ok(frame) => {
                if let Err(err) = write_frame(&mut writer, frame).await {
                    if err.kind() == ErrorKind::BrokenPipe {
                        break;
                    }
                    return Err(err.into());
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "dropped malformed client stdin frame");
            }
        }
    }

    let _ = writer.shutdown().await;
    drop(writer);
    Ok(())
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &str) -> std::io::Result<()> {
    writer.write_all(frame.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn forwards_valid_jsonrpc_and_drops_malformed_lines() {
        let (client_write, client_read) = tokio::io::duplex(4096);
        let (child_write, mut child_read) = tokio::io::duplex(4096);

        let task = tokio::spawn(forward_stdin(client_read, child_write));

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

        let task = tokio::spawn(forward_stdin(client_read, child_write));
        drop(client_write);

        task.await.unwrap().unwrap();

        let mut buf = Vec::new();
        let n = child_read.read_to_end(&mut buf).await.unwrap();
        assert_eq!(n, 0);
    }
}
