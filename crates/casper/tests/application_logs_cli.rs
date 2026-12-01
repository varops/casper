#![cfg(target_os = "linux")]
use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn run(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_casper"))
        .arg("--config")
        .arg(dir.join("config.yaml"))
        .arg("--state")
        .arg(dir.join("state"))
        .arg("--json")
        .args(args)
        .output()
        .unwrap()
}

fn data(dir: &Path, args: &[&str]) -> Value {
    let output = run(dir, args);
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn real_cli_discovers_timestamps_and_preserves_discovered_cursors_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let path = root.join("api.log");
    let held = root.join("outside/held.log");
    fs::create_dir(root.join("outside")).unwrap();
    fs::write(&held, "ERROR held by process\n").unwrap();
    let _open = fs::File::open(&held).unwrap(); // discovered through our /proc fd
    let time = chrono::Utc::now() - chrono::Duration::seconds(120);
    fs::write(
        &path,
        format!(
            "{{\"msg\":\"historical error\",\"severity\":\"error\",\"timestamp\":\"{}\"}}\n",
            time.to_rfc3339()
        ),
    )
    .unwrap();
    fs::write(root.join("auth.log"), "ERROR must not read\n").unwrap();
    fs::write(root.join("config.yaml"), format!(
        "monitoring:\n  thresholds: {{cpu: 100, memory: 100, disk: 100, inodes: 100}}\nservices: {{enabled: false}}\njournal: {{enabled: false}}\nnetwork: {{enabled: false}}\napplication_logs:\n  discover: true\n  discovery_roots: ['{}']\n  max_discovered: 16\n", root.display()
    )).unwrap();
    for _ in 0..2 {
        let out = run(&root, &["start", "--once"]);
        assert!(out.status.success(), "{out:?}");
    }
    // Discovery also picks up logs other processes on the host hold open,
    // which can be busier than the default page of 50 entries.
    let logs = data(&root, &["logs", "--limit", "1000"]);
    let historical: Vec<_> = logs
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["message"] == "historical error")
        .collect();
    assert_eq!(
        historical.len(),
        1,
        "restart must not duplicate the cursor; discovery history: {}",
        data(&root, &["history"])
    );
    assert_eq!(historical[0]["timestamp_us"], time.timestamp_micros());
    assert!(
        logs.as_array()
            .unwrap()
            .iter()
            .any(|l| l["message"] == "ERROR held by process")
    );
    assert!(!logs.to_string().contains("must not read"));
    assert!(
        data(&root, &["history"])
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["event"] == "application_log.discovered")
    );
}

#[test]
fn real_cli_file_tail_restart_rotation_truncation_and_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("worker.log");
    fs::write(dir.path().join("config.yaml"), format!(
        "monitoring:\n  thresholds:\n    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\nservices:\n  enabled: false\njournal:\n  enabled: false\nnetwork:\n  enabled: false\napplication_logs:\n  sources:\n    - name: worker\n      path: '{}'\n      format: json\n", path.display()
    )).unwrap();
    fs::write(
        &path,
        "{\"level\":\"error\",\"message\":\"failed token=synthetic123\"}\n",
    )
    .unwrap();
    let poll = || {
        let output = run(dir.path(), &["start", "--once"]);
        assert!(output.status.success(), "{output:?}");
    };
    poll();
    poll();
    let logs = data(dir.path(), &["logs", "--errors"]);
    assert_eq!(logs.as_array().unwrap().len(), 1);
    assert_eq!(logs[0]["source"], "file:worker");
    assert!(!logs.to_string().contains("synthetic"));
    fs::rename(&path, dir.path().join("worker.log.1")).unwrap();
    fs::write(&path, "{\"level\":\"info\",\"message\":\"replacement\"}\n").unwrap();
    poll();
    poll();
    assert_eq!(data(dir.path(), &["logs"])[0]["message"], "replacement");
    fs::write(
        &path,
        "{\"level\":\"error\",\"message\":\"rewritten longer replacement\"}\n",
    )
    .unwrap();
    poll();
    assert!(
        data(dir.path(), &["status"])["sample"]["warnings"]
            .to_string()
            .contains("truncated")
    );
    assert_eq!(data(dir.path(), &["logs"]).as_array().unwrap().len(), 3);
    fs::remove_file(&path).unwrap();
    poll();
    assert_eq!(run(dir.path(), &["health"]).status.code(), Some(2));
    assert!(
        data(dir.path(), &["status"])["sample"]["warnings"]
            .to_string()
            .contains("unavailable")
    );
}
