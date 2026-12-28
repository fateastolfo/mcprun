use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

fn mcprun_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mcprun")
}

#[cfg(target_os = "linux")]
fn collect_descendant_pids(root_pid: i32) -> Vec<Pid> {
    let mut children_map: std::collections::HashMap<i32, Vec<i32>> =
        std::collections::HashMap::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(pid) = name.parse::<i32>() else {
                continue;
            };
            if let Ok(stat) = std::fs::read_to_string(entry.path().join("stat"))
                && let Some(rparen) = stat.rfind(')')
            {
                let rest = stat[rparen + 1..].trim_start();
                let mut fields = rest.split_whitespace();
                let _state = fields.next();
                if let Some(ppid_str) = fields.next()
                    && let Ok(ppid) = ppid_str.parse::<i32>()
                {
                    children_map.entry(ppid).or_default().push(pid);
                }
            }
        }
    }

    let mut result = Vec::new();
    let mut queue = vec![root_pid];
    while let Some(curr) = queue.pop() {
        if let Some(kids) = children_map.get(&curr) {
            for &kid in kids {
                result.push(Pid::from_raw(kid));
                queue.push(kid);
            }
        }
    }
    result
}

fn spawn_tree_under_mcprun() -> (std::process::Child, Vec<Pid>) {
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

    #[cfg(target_os = "linux")]
    let tracked = collect_descendant_pids(mcprun.id() as i32);

    #[cfg(not(target_os = "linux"))]
    let tracked = vec![
        Pid::from_raw(parsed["result"]["child"].as_i64().unwrap() as i32),
        Pid::from_raw(parsed["result"]["grandchild"].as_i64().unwrap() as i32),
    ];

    let _ = parsed;
    (mcprun, tracked)
}

#[test]
fn sigterm_cleans_up_process_tree_under_50ms() {
    let (mut mcprun, tracked) = spawn_tree_under_mcprun();
    assert!(!tracked.is_empty());
    let mcprun_pid = Pid::from_raw(mcprun.id() as i32);

    let start = Instant::now();
    kill(mcprun_pid, Signal::SIGTERM).unwrap();
    let _ = mcprun.wait().unwrap();
    while start.elapsed() < Duration::from_millis(50) {
        if tracked
            .iter()
            .all(|&pid| kill(pid, None) == Err(Errno::ESRCH))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(50),
        "cleanup took {elapsed:?}"
    );
    for pid in tracked {
        assert_eq!(kill(pid, None), Err(Errno::ESRCH));
    }
}

#[test]
fn stdin_eof_cleans_up_process_tree_under_50ms() {
    let (mut mcprun, tracked) = spawn_tree_under_mcprun();
    assert!(!tracked.is_empty());
    let stdin = mcprun.stdin.take().unwrap();

    let start = Instant::now();
    drop(stdin);
    let _ = mcprun.wait().unwrap();
    while start.elapsed() < Duration::from_millis(50) {
        if tracked
            .iter()
            .all(|&pid| kill(pid, None) == Err(Errno::ESRCH))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(50),
        "cleanup took {elapsed:?}"
    );
    for pid in tracked {
        assert_eq!(kill(pid, None), Err(Errno::ESRCH));
    }
}
