#![cfg(target_os = "linux")]
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
    thread,
};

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

fn config(dir: &Path, url: &str) {
    fs::write(
        dir.join("config.yaml"),
        format!(
            "monitoring:\n  interval: 2s\n  thresholds:\n    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\nservices:\n  enabled: false\njournal:\n  enabled: false\nnetwork:\n  enabled: false\ndocker:\n  read_only_proxy_url: '{url}'\n  timeout: 1s\n  max_bytes_per_poll: 65536\n"
        ),
    )
    .unwrap();
}

/// A fake read-only proxy. Restart counts rise on every inspection.
fn proxy(requests: Arc<Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let id = "a".repeat(64);
    thread::spawn(move || {
        let mut restarts = 0;
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
                head.push(byte[0]);
            }
            let line = String::from_utf8_lossy(&head)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
            requests.lock().unwrap().push(line.clone());
            let body: Vec<u8> = if line.starts_with("GET /v1.44/containers/json?") {
                json!([{"Id":id,"Names":["/worker"],"Image":"fixture","Labels":{"k":"label-secret"}}])
                    .to_string()
                    .into_bytes()
            } else if line.starts_with(&format!("GET /v1.44/containers/{id}/json")) {
                restarts += 1;
                json!({"Id":id,"State":{"Status":"running","ExitCode":0,"OOMKilled":false,
                    "Health":{"Status":"unhealthy"}},"RestartCount":restarts,
                    "Config":{"Tty":false,"Env":["PASSWORD=env-secret"]}})
                .to_string()
                .into_bytes()
            } else if line.starts_with(&format!("GET /v1.44/containers/{id}/logs?")) {
                let text = b"2026-01-01T00:00:00Z health check failed token=log-secret\n";
                let mut framed = vec![2, 0, 0, 0];
                framed.extend_from_slice(&(text.len() as u32).to_be_bytes());
                framed.extend_from_slice(text);
                framed
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                continue;
            };
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            let _ = stream.write_all(&body);
        }
    });
    url
}

#[test]
fn real_cli_docker_proxy_failures_restarts_logs_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    config(dir.path(), &proxy(requests.clone()));
    let output = run(dir.path(), &["start", "--iterations", "3"]);
    assert!(output.status.success(), "{output:?}");
    let incidents = data(dir.path(), &["incidents"]).to_string();
    assert!(incidents.contains("container:state:"), "{incidents}");
    assert!(incidents.contains("container:restarts:"), "{incidents}");
    let history = data(dir.path(), &["history"]).to_string();
    assert!(history.contains("container.restarted"));
    let containers = &data(dir.path(), &["inventory"])["containers"];
    assert_eq!(containers[0]["health"], "unhealthy");
    assert!(
        containers[0]["logs"][0]
            .as_str()
            .unwrap()
            .contains("[REDACTED]")
    );
    let mut stored = fs::read(dir.path().join("state/casper.db")).unwrap();
    stored.extend(fs::read(dir.path().join("state/casper.db-wal")).unwrap_or_default());
    for secret in ["label-secret", "env-secret", "log-secret"] {
        assert!(
            !String::from_utf8_lossy(&stored).contains(secret),
            "{secret}"
        );
        assert!(!incidents.contains(secret) && !containers.to_string().contains(secret));
    }
    let requests = requests.lock().unwrap();
    assert!(
        requests
            .iter()
            .all(|r| r.starts_with("GET /v1.44/containers/")),
        "{requests:?}"
    );
}

#[test]
fn real_cli_unreachable_proxy_is_unknown_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    config(dir.path(), &format!("http://127.0.0.1:{port}"));
    let output = run(dir.path(), &["start", "--once"]);
    assert!(output.status.success(), "{output:?}");
    let status = data(dir.path(), &["status"]);
    assert!(
        status["sample"]["warnings"]
            .to_string()
            .contains("Docker proxy coverage unavailable")
    );
    assert!(status["sample"]["containers"].is_null());
    assert_eq!(run(dir.path(), &["health"]).status.code(), Some(2));
}
