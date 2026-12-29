use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const WARMUP_RUNS: usize = 10;
const BENCH_RUNS: usize = 100;

fn release_mcprun_bin() -> PathBuf {
    let target_root = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"));
    target_root.join("release/mcprun")
}

fn measure_invocations(program: &str, args: &[&str]) -> Vec<Duration> {
    for _ in 0..WARMUP_RUNS {
        let status = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }

    let mut samples = Vec::with_capacity(BENCH_RUNS);
    for _ in 0..BENCH_RUNS {
        let start = Instant::now();
        let status = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        let elapsed = start.elapsed();
        assert!(status.success());
        samples.push(elapsed);
    }

    samples.sort_unstable();
    samples
}

fn mean_duration(samples: &[Duration]) -> Duration {
    let total_nanos: u128 = samples.iter().map(Duration::as_nanos).sum();
    Duration::from_nanos((total_nanos / samples.len() as u128) as u64)
}

fn percentile(sorted: &[Duration], pct: f64) -> Duration {
    let idx = ((sorted.len() as f64) * pct).ceil() as usize;
    let clamped = idx.saturating_sub(1).min(sorted.len() - 1);
    sorted[clamped]
}

fn main() {
    let mcprun = release_mcprun_bin();
    assert!(
        mcprun.exists(),
        "release binary not found at {}; run cargo build --release first",
        mcprun.display()
    );

    #[cfg(target_os = "macos")]
    let true_bin = "/usr/bin/true";
    #[cfg(not(target_os = "macos"))]
    let true_bin = "/bin/true";

    let direct = measure_invocations(true_bin, &[]);
    let sandboxed = measure_invocations(
        mcprun.to_str().unwrap(),
        &["run", "--deny-net", "--", true_bin],
    );

    let direct_mean = mean_duration(&direct);
    let sandboxed_mean = mean_duration(&sandboxed);
    let overhead_mean = sandboxed_mean.saturating_sub(direct_mean);

    let direct_p95 = percentile(&direct, 0.95);
    let sandboxed_p95 = percentile(&sandboxed, 0.95);
    let overhead_p95 = sandboxed_p95.saturating_sub(direct_p95);

    println!(
        "direct    mean={:?} p50={:?} p95={:?}",
        direct_mean,
        percentile(&direct, 0.50),
        direct_p95
    );
    println!(
        "sandboxed mean={:?} p50={:?} p95={:?}",
        sandboxed_mean,
        percentile(&sandboxed, 0.50),
        sandboxed_p95
    );
    println!("overhead  mean={:?} p95={:?}", overhead_mean, overhead_p95);

    #[cfg(target_os = "linux")]
    assert!(
        overhead_mean < Duration::from_millis(8),
        "cold-start overhead {:?} exceeded 8 ms",
        overhead_mean
    );

    #[cfg(target_os = "macos")]
    assert!(
        overhead_mean < Duration::from_millis(20),
        "cold-start overhead {:?} exceeded 20 ms",
        overhead_mean
    );
}
