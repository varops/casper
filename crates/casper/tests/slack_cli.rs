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
