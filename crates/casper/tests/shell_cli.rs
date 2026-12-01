//! Approval-gated shell execution through the real daemon and CLI: requests
//! need an explicit decision, approvals execute exactly once, timeouts kill
//! the whole process tree, policy refusals never reach the store, and the
//! audit trail is queryable. Linux-only: execution targets /bin/sh.
#![cfg(target_os = "linux")]
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Child, Command, Output},
    thread,
    time::{Duration, Instant},
};

fn config(dir: &Path) {
    fs::write(
        dir.join("config.yaml"),
        "monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\n\
         services:\n  enabled: false\njournal:\n  enabled: false\n\
         shell:\n  enabled: true\n  timeout: 3s\n",
    )
    .unwrap();
}

fn cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_casper"))
        .arg("--config")
        .arg(dir.join("config.yaml"))
        .arg("--state")
        .arg(dir.join("state"))
        .args(args)
        .output()
        .unwrap()
}

fn spawn_daemon(dir: &Path) -> Child {
    let log = fs::File::create(dir.join("daemon.log")).unwrap();
    Command::new(env!("CARGO_BIN_EXE_casper"))
        .arg("--config")
        .arg(dir.join("config.yaml"))
        .arg("--state")
        .arg(dir.join("state"))
        .arg("start")
        .stdout(std::process::Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap()
}

struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn requests(dir: &Path) -> Vec<Value> {
    let output = cli(dir, &["approvals", "--all", "--json"]);
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn wait_for(dir: &Path, condition: impl Fn() -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(45);
    while !condition() {
        if Instant::now() >= deadline {
            let log = fs::read_to_string(dir.join("daemon.log")).unwrap_or_default();
            panic!("timed out waiting for {what}; daemon log:\n{log}");
        }
        thread::sleep(Duration::from_millis(300));
    }
}

#[test]
fn approval_gates_execution_with_timeout_audit_and_policy() {
    let dir = tempfile::tempdir().unwrap();
    config(dir.path());
    let _daemon = KillOnDrop(spawn_daemon(dir.path()));

    // The daemon never runs unapproved requests.
    let output = cli(dir.path(), &["run", "echo", "casper-shell-ok"]);
    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let id: String = serde_json::from_slice::<Value>(&output.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    thread::sleep(Duration::from_secs(5));
    assert_eq!(requests(dir.path())[0]["status"], "pending");

    // One approval, one execution, captured output.
    let output = cli(dir.path(), &["approve", &id]);
    assert!(output.status.success());
    wait_for(
        dir.path(),
        || requests(dir.path())[0]["status"] == "completed",
        "approved execution",
    );
    let completed = requests(dir.path()).remove(0);
    assert_eq!(completed["id"], id);
    assert_eq!(completed["exit_code"], 0);
    assert!(
        completed["output"]
            .as_str()
            .unwrap()
            .contains("casper-shell-ok"),
        "{}",
        completed["output"]
    );
    assert_eq!(completed["decided_by"], "cli");

    // A timeout kills the whole process tree and is audited as a timeout.
    let output = cli(dir.path(), &["run", "sleep 30 & sleep 30"]);
    let id: String = serde_json::from_slice::<Value>(&output.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(cli(dir.path(), &["approve", &id]).status.success());
    let started = Instant::now();
    wait_for(
        dir.path(),
        || {
            requests(dir.path())
                .iter()
                .any(|r| r["id"] == id && r["status"] == "timeout")
        },
        "timeout kill",
    );
    assert!(started.elapsed() < Duration::from_secs(30));

    // Policy refusals never create a request at all.
    let before = requests(dir.path()).len();
    let output = cli(dir.path(), &["run", "rm", "-rf", "/var/lib/casper"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("manual"));
    assert_eq!(requests(dir.path()).len(), before);

    // Rejected requests stay rejected and never execute.
    let output = cli(dir.path(), &["run", "echo", "never-runs"]);
    let id: String = serde_json::from_slice::<Value>(&output.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(cli(dir.path(), &["reject", &id]).status.success());
    thread::sleep(Duration::from_secs(5));
    let request = requests(dir.path())
        .into_iter()
        .find(|r| r["id"] == id)
        .unwrap();
    assert_eq!(request["status"], "rejected");
    assert!(request["output"].is_null());
}
