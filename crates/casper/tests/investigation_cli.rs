use casper::store::Store;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

/// Emulated hosts (qemu-user) can interrupt a blocking read with EINTR.
fn read_retrying(stream: &mut impl Read, chunk: &mut [u8]) -> usize {
    loop {
        match stream.read(chunk) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => return result.unwrap(),
        }
    }
}

fn run(path: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_casper"))
        .arg("--config")
        .arg(path.join("config.yaml"))
        .arg("--state")
        .arg(path.join("state"))
        .arg("--json")
        .args(args)
        .output()
        .unwrap()
}

fn config(path: &Path, provider: &str, base: &str) {
    std::fs::write(path.join("config.yaml"),format!(
        "monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\nservices:\n  enabled: false\njournal:\n  enabled: false\nnetwork:\n  enabled: false\nai:\n  provider: {provider}\n  model: fixture-model\n  api_key: fixture-key\n  base_url: {base}\n"
    )).unwrap();
    Store::open(&path.join("state")).unwrap();
}

fn diagnosis() -> String {
    json!({"summary":"No retained sample.","facts":[{"statement":"Sample is unknown.","evidence":["read1"]}],
        "hypotheses":[],"uncertainty":["No live verification"],"recommendations":["Check monitoring"]}).to_string()
}
fn events(values: Vec<Value>) -> String {
    values
        .into_iter()
        .map(|v| format!("data: {v}\n\n"))
        .collect()
}
fn reply(provider: &str, tool: bool) -> String {
    if provider == "anthropic" {
        events(vec![
            json!({"type":"message_start","message":{"usage":{"input_tokens":100}}}),
            if tool {
                json!({"type":"content_block_start","index":0,"content_block":{
                "type":"tool_use","id":"read1","name":"snapshot","input":{}}})
            } else {
                json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":diagnosis()}})
            },
            json!({"type":"content_block_stop","index":0}),
            json!({"type":"message_delta","delta":{"stop_reason":if tool {"tool_use"} else {"end_turn"}},"usage":{"output_tokens":100}}),
            json!({"type":"message_stop"}),
        ])
    } else {
        let delta = if tool {
            json!({"tool_calls":[{"index":0,"id":"read1","type":"function",
            "function":{"name":"snapshot","arguments":"{}"}}]})
        } else {
            json!({"content":diagnosis()})
        };
        format!(
            "{}data: [DONE]\n\n",
            events(vec![
                json!({"choices":[{"index":0,"delta":delta,"finish_reason":if tool {"tool_calls"} else {"stop"}}],
                "usage":{"prompt_tokens":100,"completion_tokens":100}})
            ])
        )
    }
}

fn server(
    responses: Vec<(u16, String)>,
    delay: Duration,
) -> (String, thread::JoinHandle<Vec<(String, Value)>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let handle = thread::spawn(move || {
        let mut requests = Vec::new();
        for (status, body) in responses {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "mock request did not arrive");
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut bytes = Vec::new();
            let mut chunk = [0; 4096];
            let (header, end, length) = loop {
                let n = read_retrying(&mut stream, &mut chunk);
                assert_ne!(n, 0);
                bytes.extend_from_slice(&chunk[..n]);
                if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header = String::from_utf8(bytes[..pos].to_vec()).unwrap();
                    let length: usize = header
                        .lines()
                        .find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            key.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().unwrap())
                        })
                        .unwrap();
                    break (header, pos + 4, length);
                }
            };
            while bytes.len() < end + length {
                let n = read_retrying(&mut stream, &mut chunk);
                assert_ne!(n, 0);
                bytes.extend_from_slice(&chunk[..n]);
            }
            requests.push((
                header,
                serde_json::from_slice(&bytes[end..end + length]).unwrap(),
            ));
            thread::sleep(delay);
            let response = format!(
                "HTTP/1.1 {status} Fixture\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
        requests
    });
    (base, handle)
}

#[test]
fn real_cli_openai_and_anthropic_streaming_tool_roundtrip() {
    for provider in ["openai-compatible", "anthropic"] {
        let dir = tempfile::tempdir().unwrap();
        let (base, handle) = server(
            vec![(200, reply(provider, true)), (200, reply(provider, false))],
            Duration::ZERO,
        );
        let base = if provider == "anthropic" {
            base
        } else {
            format!("{base}/v1")
        };
        config(dir.path(), provider, &base);
        let output = run(dir.path(), &["ask", "What is happening?"]);
        assert!(output.status.success(), "{output:?}");
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["status"], "completed", "{value}");
        assert_eq!(value["result"]["tool_calls"], 1);
        assert_eq!(
            value["result"]["evidence"][0]["result"]["data"],
            Value::Null
        );
        let requests = handle.join().unwrap();
        assert_eq!(requests.len(), 2);
        let expected = if provider == "anthropic" {
            "/v1/messages"
        } else {
            "/v1/chat/completions"
        };
        assert!(requests[0].0.starts_with(&format!("POST {expected} HTTP")));
        assert!(requests[0].0.contains("fixture-key"));
        assert_eq!(requests[0].1["model"], "fixture-model");
        assert!(requests[0].1["stream"].as_bool().unwrap());
        assert_eq!(requests[0].1["max_tokens"], 8192);
        let tools = requests[0].1["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 15);
        assert!(
            tools
                .iter()
                .any(|v| v.to_string().contains("probe_dependencies"))
        );
        assert!(
            !tools
                .to_vec()
                .iter()
                .any(|v| v.to_string().contains("shell"))
        );
        let second = requests[1].1.to_string();
        assert!(second.contains("read1") && second.contains("captured_at"));
        let listed = run(
            dir.path(),
            &["investigations", value["id"].as_str().unwrap()],
        );
        assert!(listed.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&listed.stdout).unwrap()["status"],
            "completed"
        );
        assert!(
            !run(dir.path(), &["investigate", "missing"])
                .status
                .success()
        );
    }
}

#[test]
fn live_probe_reads_current_dependency_state_during_an_investigation() {
    let dir = tempfile::tempdir().unwrap();
    let open = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let (open_addr, closed_addr) = (open.local_addr().unwrap(), closed.local_addr().unwrap());
    drop(closed);
    let call = json!({"tool_calls":[{"index":0,"id":"read1","type":"function",
        "function":{"name":"probe_dependencies","arguments":"{}"}}]});
    let tool_reply = format!(
        "{}data: [DONE]\n\n",
        events(vec![
            json!({"choices":[{"index":0,"delta":call,"finish_reason":"tool_calls"}],
            "usage":{"prompt_tokens":100,"completion_tokens":100}})
        ])
    );
    let (base, handle) = server(
        vec![(200, tool_reply), (200, reply("openai-compatible", false))],
        Duration::ZERO,
    );
    std::fs::write(dir.path().join("config.yaml"), format!(
        "monitoring:\n  interval: 5s\nservices:\n  enabled: false\njournal:\n  enabled: false\nnetwork:\n  enabled: false\n\
         dependencies:\n  timeout: 1s\n  checks:\n    - {{name: up, kind: tcp, target: '{open_addr}'}}\n    - {{name: down, kind: tcp, target: '{closed_addr}'}}\n\
         ai:\n  provider: openai-compatible\n  model: fixture-model\n  api_key: fixture-key\n  base_url: {base}/v1\n"
    )).unwrap();
    let output = run(dir.path(), &["ask", "Is the database reachable now?"]);
    assert!(output.status.success(), "{output:?}");
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["status"], "completed", "{value}");
    let evidence = &value["result"]["evidence"][0];
    assert_eq!(evidence["tool"], "probe_dependencies");
    assert!(
        evidence["result"]["note"]
            .as_str()
            .unwrap()
            .starts_with("Live read-only probe")
    );
    let checks = evidence["result"]["data"].as_array().unwrap();
    let ok = |name: &str| checks.iter().find(|c| c["name"] == name).unwrap()["ok"].clone();
    assert_eq!(ok("up"), json!(true));
    assert_eq!(ok("down"), json!(false));
    let requests = handle.join().unwrap();
    assert!(requests[1].1.to_string().contains("Live read-only probe"));
    // Nothing was written back as monitoring history: the probe is read-only.
    assert!(
        Store::read_only(&dir.path().join("state"))
            .unwrap()
            .latest()
            .unwrap()
            .is_none()
    );
}

#[test]
fn real_cli_outage_restart_due_retry_and_terminal_auth_error() {
    let dir = tempfile::tempdir().unwrap();
    let (base, handle) = server(
        vec![(503, "sensitive echoed request".into())],
        Duration::ZERO,
    );
    config(dir.path(), "openai-compatible", &format!("{base}/v1"));
    let output = run(dir.path(), &["ask", "Inspect"]);
    assert!(output.status.success(), "{output:?}");
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["status"], "queued");
    assert_eq!(value["error"], "HTTP 503");
    assert!(
        !String::from_utf8(output.stdout)
            .unwrap()
            .contains("sensitive")
    );
    handle.join().unwrap();
    let (base, handle) = server(
        vec![
            (200, reply("openai-compatible", true)),
            (200, reply("openai-compatible", false)),
        ],
        Duration::ZERO,
    );
    config(dir.path(), "openai-compatible", &format!("{base}/v1"));
    let conn = rusqlite::Connection::open(dir.path().join("state/casper.db")).unwrap();
    conn.execute("UPDATE investigations SET next_at=0", [])
        .unwrap();
    let output = run(dir.path(), &["retry-investigations"]);
    assert!(output.status.success(), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["status"], "completed");
    assert_eq!(result["attempts"], 2);
    handle.join().unwrap();
    let (base, handle) = server(vec![(401, "sensitive key".into())], Duration::ZERO);
    config(dir.path(), "openai-compatible", &format!("{base}/v1"));
    let output = run(dir.path(), &["ask", "Inspect"]);
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["status"], "failed");
    assert_eq!(result["error"], "HTTP 401");
    handle.join().unwrap();
}

#[test]
fn overlapping_cli_requests_stay_queued_without_a_second_model_call() {
    let dir = tempfile::tempdir().unwrap();
    config(dir.path(), "openai-compatible", "http://127.0.0.1:1/v1");
    let _lock = casper::store::investigation_lock(&dir.path().join("state")).unwrap();
    let output = run(dir.path(), &["ask", "Inspect"]);
    assert!(output.status.success(), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["status"], "queued");
    assert_eq!(result["attempts"], 0);
    assert!(!run(dir.path(), &["retry-investigations"]).status.success());
}

#[test]
fn reasoning_replay_refusal_does_not_create_an_unbudgeted_request() {
    let dir = tempfile::tempdir().unwrap();
    let first = format!(
        "{}data: [DONE]\n\n",
        events(vec![json!({
            "choices":[{"index":0,"delta":{"reasoning_content":"A fixture reasoning block.",
                "tool_calls":[{"index":0,"id":"read1","type":"function",
                    "function":{"name":"snapshot","arguments":"{}"}}]},"finish_reason":"tool_calls"}]
        })])
    );
    let (base, handle) = server(
        vec![(200, first), (400, "reasoning refused".into())],
        Duration::ZERO,
    );
    config(dir.path(), "openai-compatible", &format!("{base}/v1"));
    let output = run(dir.path(), &["ask", "Inspect"]);
    assert!(output.status.success(), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["status"], "failed");
    assert_eq!(result["error"], "HTTP 400");
    assert_eq!(handle.join().unwrap().len(), 2);
}

#[test]
#[cfg(target_os = "linux")]
fn monitoring_continues_during_slow_provider_and_shutdown_cancels() {
    let dir = tempfile::tempdir().unwrap();
    let (base, handle) = server(
        vec![(200, reply("openai-compatible", false))],
        Duration::from_secs(6),
    );
    config(dir.path(), "openai-compatible", &format!("{base}/v1"));
    assert!(
        run(dir.path(), &["ask", "Inspect", "--queue"])
            .status
            .success()
    );
    let start = Instant::now();
    let output = run(dir.path(), &["start", "--iterations", "4"]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "provider blocked monitoring shutdown"
    );
    let conn = rusqlite::Connection::open(dir.path().join("state/casper.db")).unwrap();
    assert_eq!(
        conn.query_row("SELECT count(*) FROM samples", [], |r| r.get::<_, u32>(0))
            .unwrap(),
        4
    );
    assert!(output.stdout.is_empty());
    handle.join().unwrap();
}

#[test]
#[cfg(target_os = "linux")]
fn healthy_monitoring_with_ai_configured_performs_no_inference() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    config(
        dir.path(),
        "openai-compatible",
        &format!("http://{}/v1", listener.local_addr().unwrap()),
    );
    let output = run(dir.path(), &["start", "--iterations", "2"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(matches!(listener.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    assert!(
        Store::read_only(&dir.path().join("state"))
            .unwrap()
            .investigations(None, 100)
            .unwrap()
            .is_empty()
    );
}
