//! Read-only dashboard through the real daemon: loopback serving, optional
//! bearer token, read-only method policy, and page/API content.
#![cfg(any(target_os = "linux", target_os = "macos"))]
use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

const TOKEN: &str = "dashboard-test-token-0123456789";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(dir: &Path, port: u16, token: bool) {
    let token_line = if token {
        format!("  token: {TOKEN}\n")
    } else {
        String::new()
    };
    fs::write(
        dir.join("config.yaml"),
        format!(
            "monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\nservices:\n  enabled: false\njournal:\n  enabled: false\ndashboard:\n  enabled: true\n  listen: 127.0.0.1:{port}\n{token_line}"
        ),
    )
    .unwrap();
}

fn spawn_daemon(dir: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_casper"))
        .arg("--config")
        .arg(dir.join("config.yaml"))
        .arg("--state")
        .arg(dir.join("state"))
        .arg("start")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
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

fn request(port: u16, method: &str, path: &str, token: Option<&str>) -> (u16, String) {
    // The daemon needs a moment to exec and bind; retry only the connect.
    let deadline = Instant::now() + Duration::from_secs(15);
    let stream = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => break stream,
            Err(error) => {
                assert!(Instant::now() < deadline, "dashboard never bound: {error}");
                thread::sleep(Duration::from_millis(200));
            }
        }
    };
    let mut stream = stream;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    stream
        .write_all(
            format!("{method} {path} HTTP/1.1\r\nHost: x\r\n{auth}Connection: close\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let response = String::from_utf8(response).unwrap();
    let status: u16 = response.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

fn wait_for(condition: impl Fn() -> bool, what: &str) {
    let start = Instant::now();
    while !condition() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out: {what}"
        );
        thread::sleep(Duration::from_millis(250));
    }
}

#[test]
fn serves_status_page_and_json_only_with_a_token() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    config(dir.path(), port, true);
    let mut daemon = KillOnDrop(spawn_daemon(dir.path()));

    // Auth is enforced before any content exists.
    let (status, body) = request(port, "GET", "/", None);
    assert_eq!(status, 401);
    assert!(!body.contains("Casper status"));
    let (status, _) = request(port, "GET", "/api/status", Some("wrong-token-0123456789ab"));
    assert_eq!(status, 401);

    wait_for(
        || {
            let (status, body) = request(port, "GET", "/", Some(TOKEN));
            status == 200 && body.contains("All systems operational")
        },
        "healthy status page",
    );
    let (_, page) = request(port, "GET", "/", Some(TOKEN));
    assert!(page.contains("Casper status"));
    assert!(page.contains("http-equiv=refresh"));
    assert!(page.contains("Vitals"));
    assert!(page.contains("No incidents on record"));
    assert!(!page.contains("<script"));

    let (status, body) = request(port, "GET", "/api/status", Some(TOKEN));
    assert_eq!(status, 200);
    let status_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status_json["healthy"], true);
    assert_eq!(status_json["active_incidents"], 0);
    assert!(status_json["sample"]["metrics"]["memory"].is_number());
    let capacity = &status_json["sample"]["capacity"];
    for size in ["memory", "disk"] {
        let total = capacity[format!("{size}_total_bytes")].as_u64().unwrap();
        let available = capacity[format!("{size}_available_bytes")]
            .as_u64()
            .unwrap();
        assert!(total > 0 && available <= total, "{capacity}");
    }
    let (status, body) = request(port, "GET", "/api/history", Some(TOKEN));
    assert_eq!(status, 200);
    let history: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(history["bucket_seconds"], 300);
    let memory = history["peaks"]["memory"].as_array().unwrap();
    assert_eq!(memory.len(), 288);
    assert!(memory[0].is_null() && memory.iter().any(Value::is_number));
    let (status, body) = request(port, "GET", "/api/incidents", Some(TOKEN));
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        serde_json::json!([])
    );
    let (status, body) = request(port, "GET", "/api/activity", Some(TOKEN));
    assert_eq!(status, 200);
    assert!(
        !serde_json::from_str::<Vec<Value>>(&body)
            .unwrap()
            .is_empty()
    );

    // Read-only surface: mutation and unknown paths are refused.
    let (status, _) = request(port, "POST", "/", Some(TOKEN));
    assert_eq!(status, 405);
    let (status, _) = request(port, "GET", "/api/logs", Some(TOKEN));
    assert_eq!(status, 404);

    // An incident appears on the page without any restart.
    fs::write(
        dir.path().join("config.yaml"),
        fs::read_to_string(dir.path().join("config.yaml"))
            .unwrap()
            .replace("memory: 100", "memory: 0"),
    )
    .unwrap();
    drop(daemon.0.kill());
    let _ = daemon.0.wait();
    daemon.0 = spawn_daemon(dir.path());
    wait_for(
        || {
            let (status, body) = request(port, "GET", "/", Some(TOKEN));
            status == 200 && body.contains("1 active incident")
        },
        "incident banner",
    );
    let (_, page) = request(port, "GET", "/", Some(TOKEN));
    let (_, body) = request(port, "GET", "/api/incidents", Some(TOKEN));
    let incidents: Vec<Value> = serde_json::from_str(&body).unwrap();
    let id = incidents[0]["id"].as_str().unwrap();
    assert!(page.contains(&format!("href=\"/incidents/{id}\"")));
    let (status, detail) = request(port, "GET", &format!("/incidents/{id}"), Some(TOKEN));
    assert_eq!(status, 200);
    assert!(detail.contains("incident.detected"));
    assert!(detail.contains("Agent timeline"));
    assert!(detail.contains("memory"));
}

#[test]
fn loopback_default_serves_without_a_token() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    config(dir.path(), port, false);
    let _daemon = KillOnDrop(spawn_daemon(dir.path()));
    wait_for(
        || request(port, "GET", "/", None).0 == 200,
        "unauthenticated loopback page",
    );
    let (_, page) = request(port, "GET", "/", None);
    assert!(page.contains("Casper status"));
    // HEAD is a read; other methods are not.
    assert_eq!(request(port, "HEAD", "/", None).0, 200);
    assert_eq!(request(port, "DELETE", "/api/status", None).0, 405);
}

#[test]
fn embedded_daemon_stops_when_its_parent_goes_away() {
    let dir = tempfile::tempdir().unwrap();
    config(dir.path(), free_port(), false);
    let mut daemon = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_casper"))
            .arg("--config")
            .arg(dir.path().join("config.yaml"))
            .arg("--state")
            .arg(dir.path().join("state"))
            .args(["start", "--stop-on-stdin-close"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    thread::sleep(Duration::from_secs(2));
    assert!(daemon.0.try_wait().unwrap().is_none());
    drop(daemon.0.stdin.take());
    let start = Instant::now();
    loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(20), "still running");
        thread::sleep(Duration::from_millis(100));
    }
}
