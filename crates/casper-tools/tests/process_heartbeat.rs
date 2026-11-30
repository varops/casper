//! `heartbeat_seconds`: a background process reports the output it printed
//! since the last report, while it runs; the model gets it with its next
//! tool result, heartbeats that wait are merged into one, and they never
//! start a turn of their own.

use casper_core::{Tool, ToolContext};
use casper_tools::host::HostShell;
use casper_tools::process::{
    EventKind, HEARTBEAT_MIN, ProcessRegistry, StartOptions, parse_heartbeat,
};
use casper_tools::shell::{Bash, Executor};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn ws(tag: &str) -> casper_testkit::TempDir {
    casper_testkit::TempDir::new(&format!("heartbeat-{tag}"))
}

fn spawn(ws: &std::path::Path, script: &str) -> tokio::process::Child {
    tokio::process::Command::new("sh")
        .arg("-c")
        .arg(script)
        .current_dir(ws)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .process_group(0)
        .spawn()
        .unwrap()
}

#[test]
fn the_argument_is_clamped_and_checked() {
    assert_eq!(parse_heartbeat(&json!({})).unwrap(), None);
    assert_eq!(
        parse_heartbeat(&json!({"heartbeat_seconds": 0})).unwrap(),
        None
    );
    assert_eq!(
        parse_heartbeat(&json!({"heartbeat_seconds": 1})).unwrap(),
        Some(HEARTBEAT_MIN)
    );
    assert_eq!(
        parse_heartbeat(&json!({"heartbeat_seconds": 30})).unwrap(),
        Some(Duration::from_secs(30))
    );
    assert!(parse_heartbeat(&json!({"heartbeat_seconds": "soon"})).is_err());
    assert!(parse_heartbeat(&json!({"heartbeat_seconds": -5})).is_err());
}

#[tokio::test]
async fn new_output_is_reported_while_it_runs_and_waiting_ones_merge() {
    let ws = ws("merge");
    let reg = Arc::new(ProcessRegistry::default());
    let mut rx = reg.subscribe();
    let child = spawn(
        &ws,
        "for i in 1 2 3 4 5 6; do echo \"step $i\"; sleep 0.15; done; sleep 30",
    );
    let proc = reg.start_with(
        "conv",
        "long build",
        child,
        StartOptions {
            heartbeat: Some(Duration::from_millis(250)),
            ..Default::default()
        },
    );
    // People see each heartbeat as it happens.
    let first = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("a heartbeat in time")
        .unwrap();
    let EventKind::Heartbeat {
        new_lines, lines, ..
    } = &first.kind
    else {
        panic!("{first:?}")
    };
    assert!(*new_lines >= 1, "{first:?}");
    assert!(lines[0].starts_with("step"), "{lines:?}");
    assert!(
        first.notice().contains("still running"),
        "{}",
        first.notice()
    );
    // Wait for the output to stop, then a quiet interval: nothing more.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match tokio::time::timeout(Duration::from_millis(900), rx.recv()).await {
            Err(_) => break,
            Ok(_) => assert!(Instant::now() < deadline, "heartbeats never stopped"),
        }
    }
    // The model has them as one report counting every line, and they do
    // not warrant a turn of their own.
    assert!(reg.has_pending("conv"));
    assert!(!reg.has_urgent("conv"), "heartbeats ride along only");
    let taken = reg.take_for_model("conv");
    assert_eq!(taken.len(), 1, "merged: {taken:?}");
    let EventKind::Heartbeat {
        new_lines, lines, ..
    } = &taken[0].kind
    else {
        panic!("{taken:?}")
    };
    assert_eq!(*new_lines, 6, "{taken:?}");
    assert_eq!(lines.last().map(String::as_str), Some("step 6"));
    let text = casper_tools::process::render_for_model(&taken);
    assert!(text.contains("still running"), "{text}");
    assert!(text.contains("step 6"), "{text}");
    proc.kill();
}

#[tokio::test]
async fn bash_takes_heartbeat_seconds_for_background_commands() {
    let ws = ws("bash");
    let reg = Arc::new(ProcessRegistry::default());
    let tool = Bash::with_executor(Executor::Host(HostShell::new(&ws, vec![], None)))
        .with_processes(reg.clone(), "conv");
    let out = tool
        .run(
            json!({"command": "sleep 5", "background": true, "heartbeat_seconds": 20}),
            &ToolContext::new(&ws),
        )
        .await
        .unwrap();
    assert!(!out.is_error, "{}", out.content);
    assert!(out.content.contains("Every 20s"), "{}", out.content);
    let bad = tool
        .run(
            json!({"command": "sleep 1", "background": true, "heartbeat_seconds": "x"}),
            &ToolContext::new(&ws),
        )
        .await;
    assert!(bad.is_err());
    reg.kill_all();
}
