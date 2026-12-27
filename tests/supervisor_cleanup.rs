use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

fn mcprun_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mcprun")
}

fn spawn_tree_under_mcprun() -> (std::process::Child, Pid, Pid) {
    let mut mcprun = Command::new(mcprun_bin())
        .args([
            "run",
            "--",
            "sh",
            "-c",
            "sleep 60 & printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"child\":%d,\"grandchild\":%d}}\\n' \"$$\" \"$!\"; wait",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = mcprun.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();

    let parsed: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    let child_pid = Pid::from_raw(parsed["result"]["child"].as_i64().unwrap() as i32);
    let grandchild_pid = Pid::from_raw(parsed["result"]["grandchild"].as_i64().unwrap() as i32);

    (mcprun, child_pid, grandchild_pid)
}

#[test]
fn sigterm_cleans_up_process_tree_under_50ms() {
    let (mut mcprun, child_pid, grandchild_pid) = spawn_tree_under_mcprun();
    let mcprun_pid = Pid::from_raw(mcprun.id() as i32);

    let start = Instant::now();
    kill(mcprun_pid, Signal::SIGTERM).unwrap();
    let _ = mcprun.wait().unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(50),
        "cleanup took {elapsed:?}"
    );
    assert_eq!(kill(child_pid, None), Err(Errno::ESRCH));
    assert_eq!(kill(grandchild_pid, None), Err(Errno::ESRCH));
}

#[test]
fn stdin_eof_cleans_up_process_tree_under_50ms() {
    let (mut mcprun, child_pid, grandchild_pid) = spawn_tree_under_mcprun();
    let stdin = mcprun.stdin.take().unwrap();

    let start = Instant::now();
    drop(stdin);
    let _ = mcprun.wait().unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(50),
        "cleanup took {elapsed:?}"
    );
    assert_eq!(kill(child_pid, None), Err(Errno::ESRCH));
    assert_eq!(kill(grandchild_pid, None), Err(Errno::ESRCH));
}
