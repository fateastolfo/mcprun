mod logging;

fn main() {
    logging::init(false);
    tracing::debug!("mcprun initialized");
}
