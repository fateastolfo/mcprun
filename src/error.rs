use thiserror::Error;

#[derive(Debug, Error)]
pub enum McprunError {
    #[error("invalid policy: {0}")]
    Policy(String),

    #[error("failed to resolve command '{command}': {source}")]
    CommandResolution {
        command: String,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to spawn child process '{command}': {source}")]
    Spawn {
        command: String,
        #[source]
        source: std::io::Error,
    },

    #[error("process supervision error: {0}")]
    Supervisor(String),

    #[error("sandbox error: {0}")]
    Sandbox(String),

    #[error("proxy framing error: {0}")]
    Framing(String),

    #[error("proxy I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, McprunError>;
