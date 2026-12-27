use std::io::IsTerminal;
use tracing_subscriber::EnvFilter;

pub fn init(verbose: bool) {
    let env_val = std::env::var("MCPRUN_LOG").ok();
    let filter = build_env_filter(verbose, env_val.as_deref());

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .try_init();
}

fn build_env_filter(verbose: bool, env_val: Option<&str>) -> EnvFilter {
    if let Some(val) = env_val
        && let Ok(filter) = EnvFilter::try_new(val)
    {
        return filter;
    }

    let default_level = if verbose { "debug" } else { "warn" };
    EnvFilter::new(default_level)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for BufferWriter {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn default_filter_uses_warn_when_not_verbose() {
        let filter = build_env_filter(false, None);
        assert_eq!(filter.to_string(), "warn");
    }

    #[test]
    fn default_filter_uses_debug_when_verbose() {
        let filter = build_env_filter(true, None);
        assert_eq!(filter.to_string(), "debug");
    }

    #[test]
    fn env_filter_overrides_verbose_flag() {
        let filter = build_env_filter(false, Some("mcprun=trace"));
        assert_eq!(filter.to_string(), "mcprun=trace");
    }

    #[test]
    fn invalid_env_filter_falls_back_to_default() {
        let filter = build_env_filter(true, Some("invalid[filter"));
        assert_eq!(filter.to_string(), "debug");
    }

    #[test]
    fn subscriber_writes_to_configured_writer() {
        let writer = BufferWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(build_env_filter(true, None))
            .with_writer(writer.clone())
            .with_ansi(false)
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("diagnostic event");
        });

        let output = String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();
        assert!(output.contains("diagnostic event"));
    }
}
