#![cfg(target_os = "linux")]
use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Instant,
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

#[test]
fn real_cli_passive_dependency_inference_never_probes_configured_candidates() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let _connection = std::net::TcpStream::connect(address).unwrap();
    let (_accepted, _) = listener.accept().unwrap();
    let config_path = dir.path().join("app.conf");
    fs::write(
        &config_path,
        format!("API_URL=http://{address}/private?token=synthetic\n"),
    )
    .unwrap();
    fs::write(dir.path().join("config.yaml"), format!(
        "monitoring:\n  thresholds: {{cpu: 100, memory: 100, disk: 100, inodes: 100}}\nservices: {{enabled: false}}\njournal: {{enabled: false}}\ndependencies:\n  infer: true\n  max_inferred: 128\n  config_paths: ['{}']\n", config_path.display()
    )).unwrap();
    let output = run(dir.path(), &["start", "--once"]);
    assert!(output.status.success(), "{output:?}");
    let value = data(dir.path(), &["status"]);
    let endpoints = value["sample"]["network"]["inferred_dependencies"]
        .as_array()
        .unwrap();
    for role in ["local_listener", "connection_candidate", "config_endpoint"] {
        assert!(
            endpoints
                .iter()
                .any(|e| e["target"] == address.to_string() && e["role"] == role),
            "{endpoints:?}"
        );
    }
    assert!(!value.to_string().contains("synthetic"));
    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "inferred config endpoints must not create any connection"
    );
    assert!(
        data(dir.path(), &["incidents"])
            .as_array()
            .unwrap()
            .is_empty()
    );
}

/// Serves `/health` (503 until healthy) and `/status.json` (major until healthy).
fn server(healthy: Arc<AtomicBool>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            let ok = healthy.load(Ordering::SeqCst);
            let line = String::from_utf8_lossy(&head);
            let (code, body) = if line.starts_with("GET /health ") {
                (
                    if ok {
                        "200 OK"
                    } else {
                        "503 Service Unavailable"
                    },
                    String::new(),
                )
            } else if line.starts_with("GET /status.json ") {
                let indicator = if ok { "none" } else { "major" };
                (
                    "200 OK",
                    format!("{{\"status\":{{\"indicator\":\"{indicator}\"}}}}"),
                )
            } else {
                ("404 Not Found", String::new())
            };
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    url
}

#[test]
fn real_cli_http_statuspage_tcp_and_hung_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let healthy = Arc::new(AtomicBool::new(false));
    let url = server(healthy.clone());
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    // Accepts connections but never answers: the request must time out.
    let hung = TcpListener::bind("127.0.0.1:0").unwrap();
    let hung_url = format!("http://{}/health", hung.local_addr().unwrap());
    let yaml = [
        "monitoring:",
        "  interval: 2s",
        "  thresholds: {cpu: 100, memory: 100, disk: 100, inodes: 100}",
        "services: {enabled: false}",
        "journal: {enabled: false}",
        "network: {enabled: false}",
        "dependencies:",
        "  timeout: 1s",
        "  checks:",
        &format!("    - {{name: api, kind: http, target: '{url}/health'}}"),
        &format!("    - {{name: vendor, kind: statuspage, target: '{url}/status.json'}}"),
        &format!("    - {{name: db, kind: tcp, target: '{closed}'}}"),
        &format!("    - {{name: hung, kind: http, target: '{hung_url}'}}"),
    ]
    .join("\n");
    fs::write(dir.path().join("config.yaml"), yaml).unwrap();
    let started = Instant::now();
    let output = run(dir.path(), &["start", "--iterations", "2"]);
    assert!(output.status.success(), "{output:?}");
    assert!(started.elapsed().as_secs() < 8, "{:?}", started.elapsed());
    let incidents = data(dir.path(), &["incidents"]);
    let mut metrics: Vec<_> = incidents
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["metric"].as_str().unwrap().to_owned())
        .collect();
    metrics.sort();
    assert_eq!(
        metrics,
        [
            "dependency:api",
            "dependency:db",
            "dependency:hung",
            "dependency:vendor"
        ]
    );
    let checks = &data(dir.path(), &["status"])["sample"]["dependencies"];
    assert_eq!(checks[0]["status_code"], 503);
    assert_eq!(checks[1]["indicator"], "major");
    assert_eq!(checks[2]["error"], "connect");
    assert_eq!(checks[3]["error"], "timeout");
    healthy.store(true, Ordering::SeqCst);
    // The first poll may fall within one interval of the last and is skipped.
    let output = run(dir.path(), &["start", "--iterations", "3"]);
    assert!(output.status.success(), "{output:?}");
    let incidents = data(dir.path(), &["incidents"]);
    for incident in incidents.as_array().unwrap() {
        let resolved = incident["status"] == "resolved";
        let expected =
            ["dependency:api", "dependency:vendor"].contains(&incident["metric"].as_str().unwrap());
        assert_eq!(resolved, expected, "{incident}");
    }
    drop(hung);
}

#[test]
fn real_cli_unreachable_status_page_is_unknown_not_failure() {
    let dir = tempfile::tempdir().unwrap();
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    fs::write(
        dir.path().join("config.yaml"),
        format!(
            "monitoring:\n  interval: 2s\nservices:\n  enabled: false\njournal:\n  enabled: false\nnetwork:\n  enabled: false\n\
dependencies:\n  timeout: 1s\n  checks:\n    - name: vendor\n      kind: statuspage\n      target: http://{closed}/status.json\n"
        ),
    )
    .unwrap();
    let output = run(dir.path(), &["start", "--iterations", "2"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(data(dir.path(), &["incidents"]), serde_json::json!([]));
    let status = data(dir.path(), &["status"]);
    assert!(
        status["sample"]["warnings"]
            .to_string()
            .contains("Dependency check coverage incomplete")
    );
    assert!(status["sample"]["dependencies"][0]["ok"].is_null());
}
