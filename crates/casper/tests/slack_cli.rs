//! Slack Socket Mode through the real daemon against a local mock: token
//! shape validation, incident notifications with threads, envelope
//! acknowledgement, authorized conversations, and silent treatment of
//! unauthorized users. No real Slack credentials exist anywhere in this test;
//! the token-shaped values are assembled at runtime.
#![cfg(target_os = "linux")]
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn app_token() -> String {
    ["xapp", "1", "0123456789012345678901"].join("-")
}
fn bot_token() -> String {
    [
        "xoxb",
        "01234567890123",
        "01234567890123",
        "syntheticfixture",
    ]
    .join("-")
}

fn read_request(stream: &mut TcpStream) -> (String, String) {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut body_from = None;
    while body_from.is_none() && Instant::now() < deadline {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..n]);
        body_from = buffer
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4);
    }
    let body_from = body_from.unwrap_or(buffer.len());
    let headers = String::from_utf8_lossy(&buffer[..body_from]).to_string();
    let length = headers
        .lines()
        .filter_map(|line| {
            let lower = line.to_ascii_lowercase();
            lower
                .strip_prefix("content-length: ")
                .and_then(|v| v.trim().parse::<usize>().ok())
        })
        .next()
        .unwrap_or(0);
    while buffer.len() - body_from < length && Instant::now() < deadline {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
    (
        headers,
        String::from_utf8_lossy(&buffer[body_from..]).to_string(),
    )
}

struct Mock {
    http_port: u16,
    posted: Arc<Mutex<Vec<Value>>>,
    auths: Arc<Mutex<Vec<String>>>,
    acks: Arc<Mutex<Vec<String>>>,
    envelopes: mpsc::Sender<String>,
}

/// A minimal Socket Mode peer: one HTTP endpoint pair (connections.open and
/// chat.postMessage) plus one WebSocket that records acknowledgements and
/// accepts envelopes the test wants delivered.
fn start_mock() -> Mock {
    let http_port = free_port();
    let ws_port = free_port();
    let posted = Arc::new(Mutex::new(Vec::new()));
    let auths = Arc::new(Mutex::new(Vec::new()));
    let acks = Arc::new(Mutex::new(Vec::new()));
    let (envelopes, inbox) = mpsc::channel::<String>();

    {
        let posted = posted.clone();
        let auths = auths.clone();
        thread::spawn(move || {
            let listener = TcpListener::bind(("127.0.0.1", http_port)).unwrap();
            for stream in listener.incoming() {
                let mut stream = match stream {
                    Ok(stream) => stream,
                    Err(_) => continue,
                };
                let (headers, body) = read_request(&mut stream);
                let path = headers
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                // Header names are case-insensitive; hyper writes them lowercase.
                let authorization = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .starts_with("authorization: ")
                            .then(|| line["authorization: ".len()..].trim_end().to_string())
                    })
                    .unwrap_or_default();
                auths.lock().unwrap().push(authorization);
                let reply = if path == "/apps.connections.open" {
                    json!({"ok": true, "url": format!("ws://127.0.0.1:{ws_port}")})
                } else if path == "/chat.postMessage" {
                    posted
                        .lock()
                        .unwrap()
                        .push(serde_json::from_str(&body).unwrap_or(Value::Null));
                    json!({"ok": true, "ts": "1700000000.000123"})
                } else {
                    json!({"ok": false, "error": "unknown_method"})
                };
                let body = reply.to_string();
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
    }

    {
        let acks = acks.clone();
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                use futures_util::{SinkExt, StreamExt};
                let listener = TcpListener::bind(("127.0.0.1", ws_port)).unwrap();
                listener.set_nonblocking(true).unwrap();
                let stream = tokio::net::TcpListener::from_std(listener)
                    .unwrap()
                    .accept()
                    .await
                    .unwrap()
                    .0;
                let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
                loop {
                    if let Ok(envelope) = inbox.try_recv()
                        && socket
                            .send(tokio_tungstenite::tungstenite::Message::Text(
                                envelope.into(),
                            ))
                            .await
                            .is_err()
                    {
                        break;
                    }
                    match tokio::time::timeout(Duration::from_millis(100), socket.next()).await {
                        Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Text(text)))) => {
                            acks.lock().unwrap().push(text.to_string());
                        }
                        Ok(Some(Ok(_))) => {}
                        Ok(Some(Err(_))) | Ok(None) => break,
                        Err(_) => {}
                    }
                }
            });
        });
    }

    Mock {
        http_port,
        posted,
        auths,
        acks,
        envelopes,
    }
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

fn wait_for(condition: impl Fn() -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(300));
    }
}

fn posts_with(mock: &Mock, needle: &str) -> Vec<Value> {
    mock.posted
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m["text"].as_str().is_some_and(|t| t.contains(needle)))
        .cloned()
        .collect()
}

fn dashboard_json(port: u16, path: &str) -> Value {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
}

fn cli(dir: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_casper"))
        .arg("--config")
        .arg(dir.join("config.yaml"))
        .arg("--state")
        .arg(dir.join("state"))
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn start_ai_mock() -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let handle = thread::spawn(move || {
        for tool in [true, false] {
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "AI request did not arrive");
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let (_, body) = read_request(&mut stream);
            let request: Value = serde_json::from_str(&body).unwrap();
            if !tool {
                assert!(
                    request["messages"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|message| { message["role"] == "tool" })
                );
            }
            let delta = if tool {
                json!({"tool_calls": [{"index": 0, "id": "read1", "type": "function",
                    "function": {"name": "snapshot", "arguments": "{}"}}]})
            } else {
                json!({"content": json!({
                    "summary": "The memory alert is caused by a zero-percent threshold.",
                    "facts": [{"statement": "The monitor detected a memory incident.",
                        "evidence": ["read1"]}],
                    "hypotheses": [],
                    "uncertainty": ["No process-level memory leak has been established."],
                    "recommendations": ["Review the memory threshold; 0% alerts on normal usage."]
                }).to_string()})
            };
            let body = format!(
                "data: {}\n\ndata: [DONE]\n\n",
                json!({
                    "choices": [{"index": 0, "delta": delta,
                        "finish_reason": if tool { "tool_calls" } else { "stop" }}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 100}
                })
            );
            stream.write_all(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ).as_bytes()).unwrap();
        }
    });
    (base, handle)
}

#[test]
fn automatic_analysis_and_remedy_are_posted_to_the_incident_thread_in_both_modes() {
    for socket_mode in [false, true] {
        let mock = start_mock();
        let (ai_base, ai) = start_ai_mock();
        let dir = tempfile::tempdir().unwrap();
        let dashboard_port = free_port();
        let socket_config = if socket_mode {
            format!(
                "  app_token: {}\n  authorized_users: [U012345678]\n",
                app_token()
            )
        } else {
            String::new()
        };
        fs::write(dir.path().join("config.yaml"), format!(
            "monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: 0\n    disk: 100\n    inodes: 100\n\
             services:\n  enabled: false\njournal:\n  enabled: false\nnetwork:\n  enabled: false\n\
             ai:\n  provider: openai-compatible\n  model: fixture-model\n  base_url: {ai_base}\n\
             dashboard:\n  enabled: true\n  listen: 127.0.0.1:{dashboard_port}\nshell:\n  enabled: true\n\
             slack:\n  enabled: true\n  bot_token: {}\n  channel: C012345678\n{socket_config}  api_base: http://127.0.0.1:{}\n",
            bot_token(), mock.http_port
        )).unwrap();
        let mut daemon = KillOnDrop(spawn_daemon(dir.path()));
        wait_for(
            || !posts_with(&mock, "investigation completed").is_empty(),
            "automatic investigation analysis and remedy",
        );
        let detected = posts_with(&mock, "incident detected");
        assert_eq!(detected.len(), 1);
        assert!(detected[0].get("thread_ts").is_none());
        let results = posts_with(&mock, "investigation completed");
        assert_eq!(results.len(), 1);
        let result = &results[0];
        assert_eq!(result["channel"], "C012345678");
        assert_eq!(result["thread_ts"], "1700000000.000123");
        let text = result["text"].as_str().unwrap();
        assert!(
            text.contains("*Analysis*\nThe memory alert is caused by a zero-percent threshold.")
        );
        assert!(text.contains("*Observed facts*"));
        assert!(text.contains("No process-level memory leak has been established."));
        assert!(text.contains("*Recommended remedy (not executed)*"));
        assert!(text.contains("Review the memory threshold; 0% alerts on normal usage."));
        assert!(!text.contains("\"diagnosis\""));
        assert!(!text.contains("model_calls"));
        assert!(text.len() <= 3500);
        assert_eq!(result["unfurl_links"], false);
        assert_eq!(result["link_names"], false);
        let incident = dashboard_json(dashboard_port, "/api/incidents")[0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let detail_path = format!("/api/incidents/{incident}");
        let detail = dashboard_json(dashboard_port, &detail_path);
        let updates = detail["updates"].as_array().unwrap();
        for event in [
            "incident.detected",
            "investigation.queued",
            "investigation.started",
            "investigation.completed",
        ] {
            assert!(
                updates.iter().any(|update| update["event"] == event),
                "{detail}"
            );
        }
        let completed = updates
            .iter()
            .find(|update| update["event"] == "investigation.completed")
            .unwrap();
        for section in completed["update"]["sections"].as_array().unwrap() {
            assert!(
                text.contains(section["text"].as_str().unwrap()),
                "{section}"
            );
        }
        assert!(detail["incident"]["resolved_at"].is_null());
        // Socket conversations infer the incident from the existing thread.
        // Notifications-only installations associate it explicitly in the CLI.
        let request = if socket_mode {
            mock.envelopes.send(json!({"envelope_id":"env_linked_command","type":"events_api","payload":{"event":{
                "type":"app_mention","user":"U012345678","text":"run echo timeline-command-ok",
                "channel":"C012345678","ts":"1700000009.000100","thread_ts":"1700000000.000123"}}}).to_string()).unwrap();
            wait_for(
                || {
                    !cli(dir.path(), &["approvals", "--all"])
                        .as_array()
                        .unwrap()
                        .is_empty()
                },
                "thread-linked command request",
            );
            cli(dir.path(), &["approvals", "--all"])[0]["id"]
                .as_str()
                .unwrap()
                .to_string()
        } else {
            // Put global flags before the trailing shell command.
            let output = Command::new(env!("CARGO_BIN_EXE_casper"))
                .arg("--config")
                .arg(dir.path().join("config.yaml"))
                .arg("--state")
                .arg(dir.path().join("state"))
                .arg("--json")
                .args([
                    "run",
                    "--incident",
                    &incident,
                    "echo",
                    "timeline-command-ok",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            serde_json::from_slice::<Value>(&output.stdout).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            cli(dir.path(), &["approvals", "--all"])[0]["status"],
            "pending"
        );
        cli(dir.path(), &["approve", &request]);
        wait_for(
            || !posts_with(&mock, "approved command completed").is_empty(),
            "linked command completion",
        );
        for needle in [
            "approval requested",
            "command approved",
            "executing approved command",
            "approved command completed",
        ] {
            let messages = posts_with(&mock, needle);
            assert_eq!(messages.len(), 1, "{needle}: {messages:?}");
            assert_eq!(messages[0]["thread_ts"], "1700000000.000123");
        }
        let completed = posts_with(&mock, "approved command completed");
        assert!(
            completed[0]["text"]
                .as_str()
                .unwrap()
                .contains("not a claim")
        );
        let detail = dashboard_json(dashboard_port, &detail_path);
        for event in [
            "shell.requested",
            "shell.approved",
            "shell.started",
            "shell.completed",
        ] {
            assert!(
                detail["updates"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|update| update["event"] == event),
                "{detail}"
            );
        }
        assert!(detail["incident"]["resolved_at"].is_null());
        ai.join().unwrap();
        // Another notification tick must not announce the completed job again.
        thread::sleep(Duration::from_secs(6));
        assert_eq!(posts_with(&mock, "investigation completed").len(), 1);
        daemon.0.kill().unwrap();
        daemon.0.wait().unwrap();
    }
}

#[test]
fn notifies_threads_acks_and_converses_with_authorized_users_only() {
    let mock = start_mock();
    let dir = tempfile::tempdir().unwrap();
    // The socket URL comes from the mock's connections.open reply, exactly
    // like Slack's would; only the API base travels in the config.
    let api_base = format!("http://127.0.0.1:{}", mock.http_port);
    fs::write(
        dir.path().join("config.yaml"),
        format!(
            "monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: 0\n    disk: 100\n    inodes: 100\n\
             services:\n  enabled: false\njournal:\n  enabled: false\n\
             slack:\n  enabled: true\n  app_token: {}\n  bot_token: {}\n  channel: C012345678\n\
             \x20 authorized_users: [U012345678]\n  api_base: {api_base}\n",
            app_token(),
            bot_token()
        ),
    )
    .unwrap();
    let _daemon = KillOnDrop(spawn_daemon(dir.path()));

    wait_for(
        || !posts_with(&mock, "incident detected").is_empty(),
        "incident notification",
    );
    let notification = posts_with(&mock, "incident detected")[0].clone();
    assert_eq!(notification["channel"], "C012345678");
    assert!(notification.get("thread_ts").is_none());
    assert!(
        mock.auths
            .lock()
            .unwrap()
            .iter()
            .any(|a| a == &format!("Bearer {}", app_token()))
    );

    // An authorized user gets an acknowledged envelope and a threaded reply.
    mock.envelopes
        .send(
            json!({"envelope_id": "env_1", "type": "events_api", "payload": {"event": {
                "type": "app_mention", "user": "U012345678", "text": "<@U0BOT> status",
                "channel": "C012345678", "ts": "1700000001.000100"}}})
            .to_string(),
        )
        .unwrap();
    wait_for(
        || !posts_with(&mock, "active incidents").is_empty(),
        "status reply",
    );
    wait_for(
        || {
            mock.acks
                .lock()
                .unwrap()
                .iter()
                .any(|a| a.contains("env_1"))
        },
        "envelope acknowledgement",
    );
    let reply = posts_with(&mock, "active incidents")[0].clone();
    assert_eq!(reply["thread_ts"], "1700000001.000100");

    // An unauthorized user is ignored entirely: acknowledged, never answered.
    let before = mock.posted.lock().unwrap().len();
    mock.envelopes
        .send(
            json!({"envelope_id": "env_2", "type": "events_api", "payload": {"event": {
                "type": "app_mention", "user": "U999999999", "text": "status",
                "channel": "C012345678", "ts": "1700000002.000100"}}})
            .to_string(),
        )
        .unwrap();
    wait_for(
        || {
            mock.acks
                .lock()
                .unwrap()
                .iter()
                .any(|a| a.contains("env_2"))
        },
        "unauthorized acknowledgement",
    );
    thread::sleep(Duration::from_secs(6));
    assert_eq!(mock.posted.lock().unwrap().len(), before);
}

#[test]
fn notifications_only_mode_posts_with_the_bot_token_and_never_opens_a_socket() {
    let mock = start_mock();
    let dir = tempfile::tempdir().unwrap();
    let api_base = format!("http://127.0.0.1:{}", mock.http_port);
    fs::write(
        dir.path().join("config.yaml"),
        format!(
            "monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: 0\n    disk: 100\n    inodes: 100\n\
             services:\n  enabled: false\njournal:\n  enabled: false\n\
             slack:\n  enabled: true\n  bot_token: {}\n  channel: C012345678\n  api_base: {api_base}\n",
            bot_token()
        ),
    )
    .unwrap();
    let _daemon = KillOnDrop(spawn_daemon(dir.path()));
    wait_for(
        || !posts_with(&mock, "incident detected").is_empty(),
        "incident notification",
    );
    let auths = mock.auths.lock().unwrap().clone();
    assert!(!auths.is_empty());
    assert!(
        auths
            .iter()
            .all(|a| a == &format!("Bearer {}", bot_token()))
    );
    assert!(mock.acks.lock().unwrap().is_empty());
}
