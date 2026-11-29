//! A provider that goes quiet cannot hold a turn: the reply has to start,
//! a stream has to keep sending bytes, and events (not just keep-alives)
//! have to keep coming, each within its limit. A `Retry-After` is honoured
//! by the retries. Local fake servers with short limits; nothing leaves the
//! machine. Every test here sets the same limits (they are per process).

use casper_core::{CacheTtl, CompletionRequest, Message, Provider, ProviderError};
use casper_providers::http::{Timeouts, set_timeouts};
use casper_providers::{Anthropic, OpenAiCompat, Retrying};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod common;

fn short_limits() {
    set_timeouts(Timeouts {
        request: Some(Duration::from_secs(1)),
        stream_idle: Some(Duration::from_secs(2)),
    });
}

/// Read one request's head and body off `stream`; returns the body.
fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 65536];
    let end = loop {
        let n = stream.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            return buf;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < end + 4 + len {
        let n = stream.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    buf[end + 4..].to_vec()
}

/// A server that handles each connection with `handle` on its own thread.
fn raw(handle: impl Fn(TcpStream) + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = Arc::new(handle);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let handle = handle.clone();
            std::thread::spawn(move || handle(stream));
        }
    });
    url
}

fn request() -> CompletionRequest {
    CompletionRequest::new("m", vec![Message::user("hi")])
}

fn sink() -> casper_core::DeltaSink {
    tokio::sync::mpsc::unbounded_channel().0
}

fn transport(result: Result<casper_core::Completion, ProviderError>) -> String {
    match result {
        Err(ProviderError::Transport { message, .. }) => message,
        other => panic!(
            "expected a transport error, got {:?}",
            other.map(|c| c.message)
        ),
    }
}

#[tokio::test]
async fn a_reply_that_never_starts_times_out() {
    short_limits();
    let url = raw(|mut stream| {
        read_request(&mut stream);
        std::thread::sleep(Duration::from_secs(20));
    });
    let started = Instant::now();
    let error = transport(
        OpenAiCompat::new(url, "k")
            .complete(request(), sink())
            .await,
    );
    assert!(error.contains("request_timeout"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn a_stream_that_stops_sending_times_out() {
    short_limits();
    let url = raw(|mut stream| {
        read_request(&mut stream);
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        let first = "data: {\"choices\":[{\"delta\":{\"content\":\"hel\"}}]}\n\n";
        let _ = stream.write_all(format!("{:x}\r\n{first}\r\n", first.len()).as_bytes());
        let _ = stream.flush();
        std::thread::sleep(Duration::from_secs(20));
    });
    let started = Instant::now();
    let error = transport(
        OpenAiCompat::new(url, "k")
            .complete(request(), sink())
            .await,
    );
    assert!(
        error.contains("no data") || error.contains("stalled"),
        "{error}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn a_stream_of_keep_alives_alone_stalls() {
    short_limits();
    let url = raw(|mut stream| {
        read_request(&mut stream);
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        // A comment every 300 ms: bytes keep coming, no event ever does.
        for _ in 0..100 {
            let ping = ": PROCESSING\n\n";
            if stream
                .write_all(format!("{:x}\r\n{ping}\r\n", ping.len()).as_bytes())
                .is_err()
            {
                return;
            }
            let _ = stream.flush();
            std::thread::sleep(Duration::from_millis(300));
        }
    });
    let started = Instant::now();
    let error = transport(Anthropic::new(url, "k").complete(request(), sink()).await);
    assert!(
        error.contains("stalled") && error.contains("stream_idle_timeout"),
        "{error}"
    );
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(1900) && took < Duration::from_secs(6),
        "{took:?}"
    );
}

#[tokio::test]
async fn a_stall_is_retried_like_a_dropped_connection() {
    short_limits();
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = attempts.clone();
    let url = raw(move |mut stream| {
        read_request(&mut stream);
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_secs(20));
            return;
        }
        let body =
            "data: {\"choices\":[{\"delta\":{\"content\":\"second try\"}}]}\n\ndata: [DONE]\n\n";
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
    });
    let provider = Retrying::new(
        Arc::new(OpenAiCompat::new(url, "k")),
        vec![Duration::from_millis(10)],
    );
    let out = provider.complete(request(), sink()).await.unwrap();
    assert_eq!(out.message.content, "second try");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_rate_limit_without_retry_after_is_retried_after_the_pause() {
    short_limits();
    let seen = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let log = seen.clone();
    let (url, _) = common::serve(move |_| {
        let mut times = log.lock().unwrap();
        times.push(Instant::now());
        if times.len() == 1 {
            common::Reply {
                status: 429,
                content_type: "application/json",
                body: r#"{"error":"slow down"}"#.into(),
            }
        } else {
            common::Reply::sse(&[serde_json::json!({"choices":[{"delta":{"content":"ok"}}]})])
        }
    });
    let provider = Retrying::new(
        Arc::new(OpenAiCompat::new(url, "k")),
        vec![Duration::from_millis(10)],
    );
    let out = provider.complete(request(), sink()).await.unwrap();
    assert_eq!(out.message.content, "ok");
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_retry_after_header_reaches_the_error_and_the_retry() {
    short_limits();
    let attempts = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let log = attempts.clone();
    let url = raw(move |mut stream| {
        read_request(&mut stream);
        let n = {
            let mut times = log.lock().unwrap();
            times.push(Instant::now());
            times.len()
        };
        let reply = if n == 1 {
            let body = r#"{"error":{"type":"overloaded_error"}}"#;
            format!(
                "HTTP/1.1 429 Too Many\r\nRetry-After: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        } else {
            let body = "data: {\"choices\":[{\"delta\":{\"content\":\"after the wait\"}}]}\n\ndata: [DONE]\n\n";
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let _ = stream.write_all(reply.as_bytes());
    });
    // The error carries it.
    match OpenAiCompat::new(url.clone(), "k")
        .complete(request(), sink())
        .await
    {
        Err(e @ ProviderError::Http { status: 429, .. }) => {
            assert_eq!(e.retry_after(), Some(Duration::from_secs(1)));
        }
        other => panic!("{:?}", other.map(|c| c.message)),
    }
    attempts.lock().unwrap().clear();
    // And the retry waits for it, though its own pause is shorter.
    let provider = Retrying::new(
        Arc::new(OpenAiCompat::new(url, "k")),
        vec![Duration::from_millis(10)],
    );
    let out = provider.complete(request(), sink()).await.unwrap();
    assert_eq!(out.message.content, "after the wait");
    let times = attempts.lock().unwrap().clone();
    assert_eq!(times.len(), 2);
    assert!(
        times[1] - times[0] >= Duration::from_millis(950),
        "{:?}",
        times[1] - times[0]
    );
}

#[tokio::test]
async fn anthropic_caches_for_an_hour_when_asked() {
    short_limits();
    let (url, log) = common::serve(|_| {
        common::Reply::sse(&[
            serde_json::json!({"type":"message_start","message":{"usage":{"input_tokens":1}}}),
            serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}),
            serde_json::json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}),
        ])
    });
    let provider = Anthropic::new(url, "k");
    let mut long = CompletionRequest::new(
        "claude-sonnet-5",
        vec![Message::system("You are Casper."), Message::user("hi")],
    );
    long.cache_ttl = CacheTtl::Long;
    provider.complete(long, sink()).await.unwrap();
    provider
        .complete(
            CompletionRequest::new(
                "claude-sonnet-5",
                vec![Message::system("You are Casper."), Message::user("hi")],
            ),
            sink(),
        )
        .await
        .unwrap();
    let seen = log.lock().unwrap().clone();
    let first = seen[0].json().to_string();
    assert!(first.contains(r#""ttl":"1h""#), "{first}");
    assert_eq!(
        first.matches(r#""ttl":"1h""#).count(),
        first.matches("cache_control").count(),
        "every breakpoint the same lifetime"
    );
    let second = seen[1].json().to_string();
    assert!(
        second.contains("cache_control") && !second.contains("ttl"),
        "{second}"
    );
}
