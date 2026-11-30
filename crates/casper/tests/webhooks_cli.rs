//! End-to-end webhook delivery through the real CLI against a loopback
//! receiver: signature verification, retry with the same delivery ID,
//! dead-letter requeue, and queue inspection.
#![cfg(target_os = "linux")]
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const SECRET: &str = "test-webhook-signing-secret-0123456789";

struct Request {
    headers: HashMap<String, String>,
    body: String,
}

struct Receiver {
    port: u16,
    requests: Arc<Mutex<Vec<Request>>>,
    stop: Arc<AtomicBool>,
}

impl Receiver {
    fn start(failures: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let failures = Arc::new(Mutex::new(failures));
        {
            let requests = requests.clone();
            let stop = stop.clone();
            let failures = failures.clone();
            thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(stream) = stream else { continue };
                    let requests = requests.clone();
                    let failures = failures.clone();
                    thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let mut reader = BufReader::new(stream);
                        // Keep-alive: one connection can carry several deliveries.
                        while let Some(request) = read_request(&mut reader) {
                            let status = {
                                let mut left = failures.lock().unwrap();
                                if *left > 0 {
                                    *left -= 1;
                                    500
                                } else {
                                    200
                                }
                            };
                            requests.lock().unwrap().push(request);
                            let stream = reader.get_mut();
                            if stream
                                .write_all(
                                    format!("HTTP/1.1 {status} X\r\ncontent-length: 0\r\n\r\n")
                                        .as_bytes(),
                                )
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                }
            });
        }
        Self {
            port,
            requests,
            stop,
        }
    }

    fn received(&self) -> Vec<(HashMap<String, String>, String)> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| (r.headers.clone(), r.body.clone()))
            .collect()
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn read_request(reader: &mut BufReader<std::net::TcpStream>) -> Option<Request> {
    let mut headers = HashMap::new();
    let mut line = String::new();
    // Request line.
    reader.read_line(&mut line).ok()?;
    if line.trim().is_empty() {
        return None;
    }
    let method_path = line.trim().to_string();
    headers.insert(":request".into(), method_path);
    loop {
        line.clear();
        reader.read_line(&mut line).ok()?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        let (name, value) = trimmed.split_once(':')?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
    }
    let length: usize = headers.get("content-length")?.parse().ok()?;
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(Request {
        headers,
        body: String::from_utf8(body).ok()?,
    })
}

fn signature(secret: &str, timestamp: &str, body: &str) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    Mac::update(&mut mac, format!("{timestamp}.{body}").as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn run(dir: &Path, args: &[&str]) -> Output {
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

fn config(dir: &Path, memory: u8, port: u16) {
    fs::write(
        dir.join("config.yaml"),
        format!(
            "monitoring:\n  interval: 2s\n  thresholds:\n    cpu: 100\n    memory: {memory}\n    disk: 100\n    inodes: 100\nservices:\n  enabled: false\njournal:\n  enabled: false\nwebhook:\n  url: http://127.0.0.1:{port}/events\n  secret: {SECRET}\n  timeout: 1s\n  retry_interval: 1s\n"
        ),
    )
    .unwrap();
}

fn wait_for(condition: impl Fn() -> bool, timeout: Duration, what: &str) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < timeout, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn delivers_signed_events_retries_once_and_dead_letters() {
    let dir = tempfile::tempdir().unwrap();
    // Two failed attempts, then success: exercises the persistent retry path.
    let receiver = Receiver::start(2);
    config(dir.path(), 0, receiver.port);
    let detected = run(dir.path(), &["start", "--iterations", "8"]);
    assert!(detected.status.success(), "{detected:?}");
    wait_for(
        || !receiver.received().is_empty(),
        Duration::from_secs(25),
        "first delivery attempt",
    );
    wait_for(
        || {
            let rows: Vec<Value> =
                serde_json::from_slice(&run(dir.path(), &["webhooks"]).stdout).unwrap();
            rows.iter().any(|r| r["status"] == "delivered")
        },
        Duration::from_secs(25),
        "delivery to succeed after retries",
    );

    let requests = receiver.received();
    assert_eq!(requests.len(), 3, "two 500s then one 200: {requests:?}");
    let delivery_ids: Vec<&str> = requests
        .iter()
        .map(|(h, _)| h["x-casper-delivery"].as_str())
        .collect();
    assert!(
        delivery_ids.windows(2).all(|w| w[0] == w[1]),
        "at-least-once retries keep one delivery ID: {delivery_ids:?}"
    );
    for (headers, body) in &requests {
        assert_eq!(headers[":request"], "POST /events HTTP/1.1");
        assert_eq!(headers["content-type"], "application/json");
        assert_eq!(headers["x-casper-event"], "incident.detected");
        let timestamp = &headers["x-casper-timestamp"];
        assert_eq!(
            headers["x-casper-signature"],
            format!("sha256={}", signature(SECRET, timestamp, body))
        );
        let payload: Value = serde_json::from_str(body).unwrap();
        assert_eq!(payload["version"], 1);
        assert_eq!(payload["type"], "incident.detected");
        assert_eq!(payload["id"], headers["x-casper-delivery"]);
        assert!(payload["incident_id"].as_str().unwrap().starts_with("inc_"));
        assert_eq!(payload["details"]["metric"], "memory");
        assert!(payload.get("details").unwrap().to_string().len() < 4096);
    }
    let incidents: Vec<Value> =
        serde_json::from_slice(&run(dir.path(), &["incidents"]).stdout).unwrap();
    assert_eq!(incidents.len(), 1);
    let rows: Vec<Value> = serde_json::from_slice(&run(dir.path(), &["webhooks"]).stdout).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["attempts"], 2);
    assert_eq!(rows[0]["status"], "delivered");

    // Dead-lettered events are requeued explicitly, never silently dropped.
    let conn = rusqlite::Connection::open(dir.path().join("state/casper.db")).unwrap();
    conn.execute("UPDATE webhook_outbox SET status='failed'", [])
        .unwrap();
    drop(conn);
    let requeued: Value =
        serde_json::from_slice(&run(dir.path(), &["webhooks", "--retry-failed"]).stdout).unwrap();
    assert_eq!(requeued["requeued"], 1);
    let rows: Vec<Value> = serde_json::from_slice(&run(dir.path(), &["webhooks"]).stdout).unwrap();
    assert_eq!(rows[0]["status"], "pending");
    assert_eq!(rows[0]["attempts"], 0);

    // Recovery emits a second event type; redelivery resumes after requeue.
    config(dir.path(), 100, receiver.port);
    let recovered = run(dir.path(), &["start", "--iterations", "10"]);
    assert!(recovered.status.success(), "{recovered:?}");
    wait_for(
        || {
            receiver
                .received()
                .iter()
                .any(|(h, _)| h["x-casper-event"] == "incident.resolved")
        },
        Duration::from_secs(25),
        "incident.resolved delivery",
    );
    let requests = receiver.received();
    let resolved: Vec<_> = requests
        .iter()
        .filter(|(h, _)| h["x-casper-event"] == "incident.resolved")
        .collect();
    assert_eq!(resolved.len(), 1);
    let payload: Value = serde_json::from_str(&resolved[0].1).unwrap();
    assert_eq!(payload["type"], "incident.resolved");
    assert_eq!(payload["incident_id"], incidents[0]["id"]);
    // The requeued original was delivered again (at-least-once semantics).
    assert!(
        requests
            .iter()
            .filter(|(h, _)| h["x-casper-event"] == "incident.detected")
            .count()
            >= 4
    );
    let rows: Vec<Value> =
        serde_json::from_slice(&run(dir.path(), &["webhooks", "--limit", "10"]).stdout).unwrap();
    assert!(rows.iter().all(|r| r["status"] == "delivered"));
}

#[test]
fn webhook_cli_reports_without_delivery_when_unconfigured() {
    let dir = tempfile::tempdir().unwrap();
    // A healthy monitor without a webhook still creates state and schema.
    fs::write(
        dir.path().join("config.yaml"),
        "monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\nservices:\n  enabled: false\njournal:\n  enabled: false\n",
    )
    .unwrap();
    assert!(
        run(dir.path(), &["start", "--iterations", "2"])
            .status
            .success()
    );
    let rows: Vec<Value> = serde_json::from_slice(&run(dir.path(), &["webhooks"]).stdout).unwrap();
    assert!(rows.is_empty());
    let requeued: Value =
        serde_json::from_slice(&run(dir.path(), &["webhooks", "--retry-failed"]).stdout).unwrap();
    assert_eq!(requeued["requeued"], 0);
    // Listing never creates state.
    let missing = tempfile::tempdir().unwrap();
    assert!(!run(missing.path(), &["webhooks"]).status.success());
    assert!(!missing.path().join("state").exists());
}
