#[cfg(target_os = "linux")]
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_casper"))
        .args(["--config"])
        .arg(dir.join("config.yaml"))
        .args(["--state"])
        .arg(dir.join("state"))
        .arg("--json")
        .args(args)
        .output()
        .unwrap()
}

fn config(dir: &Path, memory: u8) {
    fs::write(dir.join("config.yaml"),format!("monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: {memory}\n    disk: 100\n    inodes: 100\nstorage:\n  max_samples: 3\n")).unwrap();
}

#[test]
fn init_is_private_and_never_overwrites() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    assert!(run(dir.path(), &["init"]).status.success());
    assert_eq!(
        fs::metadata(dir.path().join("config.yaml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(!run(dir.path(), &["init"]).status.success());
    assert!(run(dir.path(), &["config", "validate"]).status.success());
}

#[test]
fn status_never_creates_database() {
    let dir = tempfile::tempdir().unwrap();
    config(dir.path(), 100);
    assert!(!run(dir.path(), &["status"]).status.success());
    assert!(!dir.path().join("state").exists());
}

#[test]
#[cfg(target_os = "linux")]
fn real_cli_detects_restores_verifies_reopens_and_keeps_quiet_when_healthy() {
    let dir = tempfile::tempdir().unwrap();
    config(dir.path(), 100);
    let healthy = run(dir.path(), &["start", "--iterations", "2"]);
    assert!(healthy.status.success(), "{:?}", healthy);
    assert!(healthy.stdout.is_empty());
    let history: Vec<Value> =
        serde_json::from_slice(&run(dir.path(), &["history"]).stdout).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0]["event"], "inventory.changed");
    config(dir.path(), 0);
    let detected = run(dir.path(), &["start", "--iterations", "3"]);
    assert!(detected.status.success(), "{:?}", detected);
    let incidents: Vec<Value> =
        serde_json::from_slice(&run(dir.path(), &["incidents"]).stdout).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0]["metric"], "memory");
    assert_eq!(incidents[0]["status"], "awaiting_recovery");
    let id = incidents[0]["id"].as_str().unwrap().to_string();
    assert_eq!(
        String::from_utf8(detected.stdout)
            .unwrap()
            .matches("incident.detected")
            .count(),
        1
    );
    let repeat = run(dir.path(), &["start", "--iterations", "2"]);
    assert!(repeat.status.success(), "{:?}", repeat);
    assert!(repeat.stdout.is_empty());
    let incident: Value =
        serde_json::from_slice(&run(dir.path(), &["incident", &id]).stdout).unwrap();
    assert_eq!(incident["id"], id);
    config(dir.path(), 100);
    let recovered = run(dir.path(), &["start", "--iterations", "3"]);
    assert!(recovered.status.success(), "{:?}", recovered);
    assert_eq!(
        String::from_utf8(recovered.stdout)
            .unwrap()
            .matches("incident.resolved")
            .count(),
        1
    );
    let incident: Value =
        serde_json::from_slice(&run(dir.path(), &["incident", &id]).stdout).unwrap();
    assert_eq!(incident["status"], "resolved");
    assert!(
        incident["evidence"]["consecutive_healthy"]
            .as_u64()
            .unwrap()
            >= 2
    );
    config(dir.path(), 0);
    assert!(
        run(dir.path(), &["start", "--iterations", "3"])
            .status
            .success()
    );
    let incident: Value =
        serde_json::from_slice(&run(dir.path(), &["incident", &id]).stdout).unwrap();
    assert_eq!(incident["reopen_count"], 1);
    let conn = rusqlite::Connection::open(dir.path().join("state/casper.db")).unwrap();
    assert_eq!(
        conn.query_row("SELECT count(*) FROM samples", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
}
