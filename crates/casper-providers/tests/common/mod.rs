//! A scripted local HTTP server for the provider tests: every request is
//! recorded, and a handler decides each answer. No network leaves the
//! machine.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    /// The request target: path and query.
    pub target: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }

    /// `application/x-www-form-urlencoded` fields.
    pub fn form(&self) -> HashMap<String, String> {
        let text = String::from_utf8_lossy(&self.body);
        reqwest::Url::parse(&format!("http://x/?{text}"))
            .map(|u| u.query_pairs().into_owned().collect())
            .unwrap_or_default()
    }

    pub fn query(&self) -> HashMap<String, String> {
        reqwest::Url::parse(&format!("http://x{}", self.target))
            .map(|u| u.query_pairs().into_owned().collect())
            .unwrap_or_default()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

pub struct Reply {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
}

impl Reply {
    pub fn json(status: u16, body: serde_json::Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: body.to_string(),
        }
    }

    pub fn sse(events: &[serde_json::Value]) -> Self {
        Self {
            status: 200,
            content_type: "text/event-stream",
            body: events.iter().map(|e| format!("data: {e}\n\n")).collect(),
        }
    }
}

pub type Log = Arc<Mutex<Vec<Seen>>>;

/// Serve on 127.0.0.1 until the test ends. Returns the base URL and the log.
pub fn serve(handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> (String, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 65536];
            let head_end = loop {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break None;
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(p);
                }
            };
            let Some(end) = head_end else { continue };
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let mut lines = head.lines();
            let first: Vec<&str> = lines.next().unwrap_or("").split(' ').collect();
            let headers: HashMap<String, String> = lines
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
                .collect();
            let len: usize = headers
                .get("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            while buf.len() < end + 4 + len {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let request = Seen {
                method: first.first().copied().unwrap_or("").to_string(),
                target: first.get(1).copied().unwrap_or("").to_string(),
                headers,
                body: buf[end + 4..].to_vec(),
            };
            seen.lock().unwrap().push(request.clone());
            let reply = handler(&request);
            let out = format!(
                "HTTP/1.1 {} X\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.status,
                reply.content_type,
                reply.body.len(),
                reply.body
            );
            let _ = stream.write_all(out.as_bytes());
        }
    });
    (url, log)
}

pub fn chat_ok(text: &str) -> Reply {
    Reply {
        status: 200,
        content_type: "text/event-stream",
        body: format!(
            "data: {}\n\ndata: [DONE]\n\n",
            serde_json::json!({"choices":[{"delta":{"content": text}}]})
        ),
    }
}

pub fn anthropic_ok(text: &str) -> Reply {
    Reply::sse(&[
        serde_json::json!({"type":"message_start","message":{"usage":{"input_tokens":3}}}),
        serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":text}}),
        serde_json::json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}),
    ])
}

pub fn responses_ok(text: &str) -> Reply {
    Reply::sse(&[
        serde_json::json!({"type":"response.output_text.delta","output_index":0,"item_id":"m","delta":text}),
        serde_json::json!({"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":3,"output_tokens":1}}}),
    ])
}

/// An unsigned JWT with these claims (enough for code that only reads
/// claims).
pub fn jwt(claims: serde_json::Value) -> String {
    use base64::Engine;
    let enc = |v: String| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
    format!(
        "{}.{}.sig",
        enc(r#"{"alg":"none"}"#.to_string()),
        enc(claims.to_string())
    )
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A fresh temp directory, removed when dropped (the test kit's).
pub struct TempDir(pub casper_testkit::TempDir);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        Self(casper_testkit::TempDir::new(&format!("prov-{tag}")))
    }
}
