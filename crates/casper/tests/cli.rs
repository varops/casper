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
    fs::write(dir.join("config.yaml"),format!("monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: {memory}\n    disk: 100\n    inodes: 100\nstorage:\n  max_samples: 3\nservices:\n  enabled: false\njournal:\n  enabled: false\n")).unwrap();
}

#[test]
#[cfg(target_os = "linux")]
fn network_cli_listener_and_dns_failure_unknown_recovery_and_timeout() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    config(dir.path(), 100);
    let path = dir.path().join("config.yaml");
    let mut text = fs::read_to_string(&path).unwrap();
    // Leave room for the 1s resolver timeout inside the consecutive-sample
    // coverage window, including debug-build scheduling under load.
    text = text.replace("interval: 1s", "interval: 2s");
    text.push_str("network:\n  dns_names: ['fixture.invalid']\n  dns_timeout: 1s\n");
    fs::write(path, text).unwrap();
    let script = dir.path().join("getent");
    let write = |body: &str| {
        fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    };
    let execute = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_casper"))
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    dir.path().display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .arg("--config")
            .arg(dir.path().join("config.yaml"))
            .arg("--state")
            .arg(dir.path().join("state"))
            .arg("--json")
            .args(args)
            .output()
            .unwrap()
    };
    write("exit 2");
    assert!(execute(&["start", "--iterations", "2"]).status.success());
    let incidents: Vec<Value> = serde_json::from_slice(&execute(&["incidents"]).stdout).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0]["metric"], "network:dns:fixture.invalid");
    let status: Value = serde_json::from_slice(&execute(&["status"]).stdout).unwrap();
    assert!(
        status["sample"]["network"]["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["address"] == "127.0.0.1" && l["port"] == port && l["protocol"] == "tcp")
    );
    write("printf '%s\\n' 'unavailable' >&2; exit 1");
    assert!(execute(&["start", "--iterations", "2"]).status.success());
    let incidents: Vec<Value> = serde_json::from_slice(&execute(&["incidents"]).stdout).unwrap();
    assert_eq!(incidents[0]["status"], "awaiting_recovery");
    write("printf '%s\\n' '127.0.0.1 STREAM fixture.invalid'");
    // The first restart poll can share a timestamp with the previous poll.
    assert!(execute(&["start", "--iterations", "3"]).status.success());
    let incidents: Vec<Value> = serde_json::from_slice(&execute(&["incidents"]).stdout).unwrap();
    assert_eq!(incidents[0]["status"], "resolved");
    write("exec sleep 3");
    assert!(execute(&["start", "--iterations", "3"]).status.success());
    let incidents: Vec<Value> = serde_json::from_slice(&execute(&["incidents"]).stdout).unwrap();
    assert_eq!(incidents[0]["status"], "awaiting_recovery");
    assert_eq!(incidents[0]["reopen_count"], 1);
}

#[test]
#[cfg(target_os = "linux")]
fn journal_cli_detects_kernel_and_rate_incidents_then_only_verifies_rate_recovery() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("journalctl");
    fs::write(dir.path().join("config.yaml"),
        "monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\nservices:\n  enabled: false\njournal:\n  error_window: 3s\n  errors_per_window: 2\n").unwrap();
    let timestamp = (chrono::Utc::now().timestamp() - 1) * 1_000_000;
    let records: String = [
        (
            "k1",
            "kernel",
            "Out of memory: Killed process 1 token=synthetic123",
        ),
        ("e1", "stdout", "connection refused"),
        ("e2", "stdout", "request timed out"),
    ]
    .into_iter()
    .map(|(cursor, transport, message)| {
        format!(
            "{}\n",
            serde_json::json!({
                "__CURSOR":cursor,"__REALTIME_TIMESTAMP":timestamp.to_string(),
                "_TRANSPORT":transport,"_SYSTEMD_UNIT":"worker.service",
                "PRIORITY":"3","MESSAGE":message
            })
        )
    })
    .collect();
    fs::write(&script, format!("#!/bin/sh\ncase \"$*\" in\n*--after-cursor=*) exit 0;;\n*) printf '%s' '{records}';;\nesac\n")).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let execute = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_casper"))
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    dir.path().display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .arg("--config")
            .arg(dir.path().join("config.yaml"))
            .arg("--state")
            .arg(dir.path().join("state"))
            .arg("--json")
            .args(args)
            .output()
            .unwrap()
    };
    let started = execute(&["start", "--once"]);
    assert!(started.status.success(), "{started:?}");
    assert_eq!(
        String::from_utf8(started.stdout)
            .unwrap()
            .matches("incident.detected")
            .count(),
        2
    );
    let incidents: Vec<Value> = serde_json::from_slice(&execute(&["incidents"]).stdout).unwrap();
    assert_eq!(incidents.len(), 2);
    assert!(
        incidents
            .iter()
            .any(|i| i["metric"] == "kernel:oom" && i["status"] == "needs_review")
    );
    assert!(
        !serde_json::to_string(&incidents)
            .unwrap()
            .contains("synthetic123")
    );
    let restored = execute(&["start", "--iterations", "5"]);
    assert!(restored.status.success(), "{restored:?}");
    let incidents: Vec<Value> = serde_json::from_slice(&execute(&["incidents"]).stdout).unwrap();
    assert!(
        incidents
            .iter()
            .any(|i| i["metric"] == "journal:worker.service" && i["status"] == "resolved")
    );
    assert!(
        incidents
            .iter()
            .any(|i| i["metric"] == "kernel:oom" && i["status"] == "needs_review")
    );
    assert!(!execute(&["health"]).status.success());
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

#[test]
#[cfg(target_os = "linux")]
fn operational_cli_backlog_cursor_reset_redaction_and_missing_coverage() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    fs::create_dir(&bin).unwrap();
    fs::write(dir.path().join("config.yaml"), "monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\njournal:\n  max_entries_per_poll: 1\n").unwrap();
    let write_script = |name: &str, body: &str| {
        let path = bin.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    };
    write_script(
        "systemctl",
        r#"case "$1" in
list-units) printf '%s\n' '[{"unit":"test.service","load":"loaded","active":"failed","sub":"failed"}]';;
show) printf '%s\n' 'Id=test.service' 'LoadState=loaded' 'ActiveState=failed' 'SubState=failed' 'Result=exit-code' 'NRestarts=0' 'ExecMainStatus=1' 'MainPID=0' 'UnitFileState=static';;
*) exit 1;;
esac"#,
    );
    let timestamp = chrono::Utc::now().timestamp() * 1_000_000;
    let first = serde_json::json!({"__CURSOR":"fixture1","__REALTIME_TIMESTAMP":timestamp.to_string(),"PRIORITY":"3","_SYSTEMD_UNIT":"test.service","MESSAGE":"worker 123 failed password=testcredential123"}).to_string();
    let second = serde_json::json!({"__CURSOR":"fixture2","__REALTIME_TIMESTAMP":(timestamp+1).to_string(),"PRIORITY":"3","_SYSTEMD_UNIT":"test.service","MESSAGE":"worker 456 failed password=testcredential456"}).to_string();
    write_script(
        "journalctl",
        &format!(
            r#"case "$*" in
*--after-cursor=fixture2*) exit 0;;
*--after-cursor=fixture1*) printf '%s\n' '{second}';;
*--after-cursor=invalid*) printf '%s\n' 'Failed to seek to cursor: Invalid argument' >&2; exit 0;;
*) printf '%s\n' '{first}' '{second}';;
esac"#
        ),
    );
    let execute = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_casper"))
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .arg("--config")
            .arg(dir.path().join("config.yaml"))
            .arg("--state")
            .arg(dir.path().join("state"))
            .arg("--json")
            .args(args)
            .output()
            .unwrap()
    };
    let started = execute(&["start", "--iterations", "3"]);
    assert!(started.status.success(), "{started:?}");
    let inventory: Value = serde_json::from_slice(&execute(&["inventory"]).stdout).unwrap();
    assert_eq!(inventory["services"][0]["unit"], "test.service");
    let logs: Vec<Value> = serde_json::from_slice(&execute(&["logs", "--errors"]).stdout).unwrap();
    assert_eq!(logs.len(), 2);
    assert!(
        logs.iter()
            .all(|v| !v["message"].as_str().unwrap().contains("testcredential"))
    );
    let groups: Vec<Value> =
        serde_json::from_slice(&execute(&["logs", "--groups"]).stdout).unwrap();
    assert_eq!(groups[0]["count"], 2);
    let incidents: Vec<Value> = serde_json::from_slice(&execute(&["incidents"]).stdout).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0]["metric"], "service:test.service");
    let conn = rusqlite::Connection::open(dir.path().join("state/casper.db")).unwrap();
    conn.execute("UPDATE journal_position SET cursor='invalid'", [])
        .unwrap();
    assert!(execute(&["start", "--iterations", "2"]).status.success());
    assert_eq!(
        conn.query_row("SELECT cursor FROM journal_position", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "fixture2"
    );
    assert_eq!(
        conn.query_row("SELECT count(*) FROM journal_entries", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM activity WHERE event='journal.cursor_reset'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    write_script("systemctl", "exit 1");
    write_script(
        "journalctl",
        "printf '%s\\n' 'permission denied' >&2; exit 1",
    );
    assert!(execute(&["start", "--iterations", "2"]).status.success());
    let status: Value = serde_json::from_slice(&execute(&["status"]).stdout).unwrap();
    assert_eq!(status["healthy"], false);
    assert!(status["sample"]["services"].is_null());
    assert_eq!(status["sample"]["warnings"].as_array().unwrap().len(), 2);
    assert_eq!(status["active_incidents"], 1);
}
