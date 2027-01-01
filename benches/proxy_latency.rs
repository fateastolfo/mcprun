use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const FRAME_COUNT: usize = 10_000;

fn release_mcprun_bin() -> PathBuf {
    let target_root = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"));
    target_root.join("release/mcprun")
}

fn build_frames() -> Vec<String> {
    let sizes = [1024_usize, 4096, 16384, 65536];
    sizes
        .iter()
        .enumerate()
        .map(|(idx, size)| {
            let padding = "a".repeat(*size);
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{idx},\"method\":\"tools/call\",\"params\":{{\"name\":\"bench\",\"arguments\":{{\"payload\":\"{padding}\"}}}}}}\n"
            )
        })
        .collect()
}

fn measure_round_trips(program: &str, args: &[&str], frames: &[String]) -> Vec<Duration> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let mut latencies = Vec::with_capacity(FRAME_COUNT);

    for i in 0..100 {
        let frame = &frames[i % frames.len()];
        stdin.write_all(frame.as_bytes()).unwrap();
        stdin.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
    }

    for i in 0..FRAME_COUNT {
        let frame = &frames[i % frames.len()];
        let start = Instant::now();
        stdin.write_all(frame.as_bytes()).unwrap();
        stdin.flush().unwrap();
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        let elapsed = start.elapsed();
        assert!(n > 0);
        latencies.push(elapsed);
    }

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());

    latencies.sort_unstable();
    latencies
}

fn percentile(sorted: &[Duration], pct: f64) -> Duration {
    let idx = ((sorted.len() as f64) * pct).ceil() as usize;
    let clamped = idx.saturating_sub(1).min(sorted.len() - 1);
    sorted[clamped]
}

fn main() {
    let frames = build_frames();
    let mcprun = release_mcprun_bin();
    assert!(
        mcprun.exists(),
        "release binary not found at {}; run cargo build --release first",
        mcprun.display()
    );

    let direct = measure_round_trips("cat", &[], &frames);
    let proxied = measure_round_trips(
        mcprun.to_str().unwrap(),
        &["run", "--env", "API_KEY=supersecret123", "--", "cat"],
        &frames,
    );

    let direct_p50 = percentile(&direct, 0.50);
    let direct_p95 = percentile(&direct, 0.95);
    let direct_p99 = percentile(&direct, 0.99);

    let proxied_p50 = percentile(&proxied, 0.50);
    let proxied_p95 = percentile(&proxied, 0.95);
    let proxied_p99 = percentile(&proxied, 0.99);

    let overhead_p99 = proxied_p99.saturating_sub(direct_p99);

    let audit_path = std::env::temp_dir().join(format!(
        "mcprun_bench_audit_{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit_path);
    let audited = measure_round_trips(
        mcprun.to_str().unwrap(),
        &[
            "run",
            "--env",
            "API_KEY=supersecret123",
            "--audit-log",
            audit_path.to_str().unwrap(),
            "--",
            "cat",
        ],
        &frames,
    );
    let _ = std::fs::remove_file(&audit_path);

    let audited_p50 = percentile(&audited, 0.50);
    let audited_p95 = percentile(&audited, 0.95);
    let audited_p99 = percentile(&audited, 0.99);
    let audited_overhead_p99 = audited_p99.saturating_sub(direct_p99);

    println!(
        "direct  p50={:?} p95={:?} p99={:?}",
        direct_p50, direct_p95, direct_p99
    );
    println!(
        "mcprun  p50={:?} p95={:?} p99={:?}",
        proxied_p50, proxied_p95, proxied_p99
    );
    println!("p99_overhead={:?}", overhead_p99);
    println!(
        "audited p50={:?} p95={:?} p99={:?}",
        audited_p50, audited_p95, audited_p99
    );
    println!("audited_p99_overhead={:?}", audited_overhead_p99);

    assert!(
        overhead_p99 < Duration::from_micros(250),
        "p99 overhead {:?} exceeded 0.25 ms",
        overhead_p99
    );
    assert!(
        audited_overhead_p99 < Duration::from_micros(250),
        "audited p99 overhead {:?} exceeded 0.25 ms",
        audited_overhead_p99
    );
}
