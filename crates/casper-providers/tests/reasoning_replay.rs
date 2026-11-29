//! The reasoning a chat-completions model streams before a tool call goes
//! back with that call for the rest of the turn (GLM, DeepSeek and other
//! thinking models lose their plan without it), never into later turns, and
//! an endpoint that refuses it gets the request again without it.

use casper_core::{Completion, CompletionRequest, Message, Provider};
use casper_providers::OpenAiCompat;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

type Seen = Arc<Mutex<Vec<Value>>>;

/// A model server. The first request of a task (no tool result yet) gets
/// reasoning and a tool call; after a tool result, reasoning and another
/// call until `calls` were made, then an answer. `refuse`: a 400 for any
/// request that carries `reasoning_content` (its error text, or none).
fn server(calls: usize, refuse: Option<&'static str>) -> (String, Seen) {
    server_with(calls, refuse, "400 Bad Request")
}

/// [`server`], refusing with `status`.
fn server_with(calls: usize, refuse: Option<&'static str>, status: &'static str) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen: Seen = Arc::default();
    let log = seen.clone();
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
            let Some(head_end) = head_end else { continue };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            while buf.len() < head_end + 4 + len {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let body: Value = serde_json::from_slice(&buf[head_end + 4..]).unwrap_or_default();
            log.lock().unwrap().push(body.clone());
            let messages = body["messages"].as_array().cloned().unwrap_or_default();
            let carries = messages
                .iter()
                .any(|m| m.get("reasoning_content").is_some());
            if let (Some(why), true) = (refuse, carries) {
                let error =
                    json!({"error": {"message": why, "type": "invalid_request_error"}}).to_string();
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{error}",
                        error.len()
                    )
                    .as_bytes(),
                );
                continue;
            }
            // Tool results of this task (after the last user message).
            let start = messages
                .iter()
                .rposition(|m| m["role"] == "user")
                .map(|i| i + 1)
                .unwrap_or(0);
            let made = messages[start..]
                .iter()
                .filter(|m| m["role"] == "tool")
                .count();
            let earlier = messages[..start]
                .iter()
                .filter(|m| m["role"] == "tool")
                .count();
            let chunks: Vec<Value> = if made < calls {
                let step = earlier + made + 1;
                vec![
                    json!({"choices": [{"delta": {"reasoning_content": format!("plan for step {step}")}}]}),
                    json!({"choices": [{"delta": {"tool_calls": [{"index": 0, "id": format!("c{step}"),
                        "function": {"name": "bash", "arguments": format!("{{\"command\":\"step {step}\"}}")}}]}}]}),
                    json!({"choices": [{"finish_reason": "tool_calls", "delta": {}}]}),
                ]
            } else {
                vec![
                    json!({"choices": [{"delta": {"reasoning_content": "all done"}}]}),
                    json!({"choices": [{"delta": {"content": "done"}, "finish_reason": "stop"}]}),
                ]
            };
            let mut out = String::new();
            for c in chunks {
                out.push_str(&format!("data: {c}\n\n"));
            }
            out.push_str("data: [DONE]\n\n");
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
                )
                .as_bytes(),
            );
        }
    });
    (url, seen)
}

async fn complete(provider: &OpenAiCompat, messages: Vec<Message>) -> Completion {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    provider
        .complete(CompletionRequest::new("glm-5.3-flash", messages), tx)
        .await
        .expect("completion")
}

/// What each assistant message with a tool call carried back, in order.
fn carried(body: &Value) -> Vec<Option<String>> {
    body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "assistant" && m.get("tool_calls").is_some())
        .map(|m| {
            m.get("reasoning_content")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect()
}

/// Run one task of `steps` tool calls to its answer, as the agent loop
/// would: each tool call answered "ok".
async fn task(provider: &OpenAiCompat, mut messages: Vec<Message>) -> Vec<Message> {
    loop {
        let done = complete(provider, messages.clone()).await;
        let calls = done.message.tool_calls.clone();
        messages.push(done.message);
        if calls.is_empty() {
            return messages;
        }
        for call in calls {
            messages.push(Message::tool_result(&call.id, "ok"));
        }
    }
}

#[tokio::test]
async fn each_step_sends_back_its_reasoning_and_later_turns_keep_it() {
    let (url, seen) = server(3, None);
    let provider = OpenAiCompat::new(&url, "k");
    let first = task(
        &provider,
        vec![Message::system("be brief"), Message::user("first task")],
    )
    .await;
    let bodies = seen.lock().unwrap().clone();
    assert_eq!(bodies.len(), 4, "three tool calls and the answer");
    assert_eq!(carried(&bodies[0]), Vec::<Option<String>>::new());
    assert_eq!(carried(&bodies[1]), [Some("plan for step 1".to_string())]);
    assert_eq!(
        carried(&bodies[3]),
        [
            Some("plan for step 1".to_string()),
            Some("plan for step 2".to_string()),
            Some("plan for step 3".to_string()),
        ],
        "every step keeps its plan"
    );
    // The answer's reasoning is kept too, for the turns after.
    assert!(first.last().unwrap().provider_items.is_some());

    // The next task: the whole conversation's reasoning goes back (the
    // model's template keeps what it uses), and only grows at the end.
    let mut second = first.clone();
    second.push(Message::user("second task"));
    seen.lock().unwrap().clear();
    task(&provider, second).await;
    let bodies = seen.lock().unwrap().clone();
    let last = bodies.last().unwrap();
    let all = carried(last);
    assert_eq!(all.len(), 6, "{all:?}");
    assert!(all.iter().all(Option::is_some), "{all:?}");
    let answer = last["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["role"] == "assistant" && m["content"] == "done")
        .unwrap();
    assert_eq!(answer["reasoning_content"], "all done");
}

#[tokio::test]
async fn reasoning_reloaded_from_a_saved_session_goes_back_the_same_way() {
    let (url, seen) = server(2, None);
    let provider = OpenAiCompat::new(&url, "k");
    let mut messages = vec![Message::user("a task")];
    let step = complete(&provider, messages.clone()).await;
    messages.push(step.message);
    messages.push(Message::tool_result("c1", "ok"));
    // Saved and read back, as a session store does between processes.
    let stored = serde_json::to_string(&messages).unwrap();
    let reloaded: Vec<Message> = serde_json::from_str(&stored).unwrap();
    assert_eq!(reloaded, messages, "the reasoning survives the round trip");
    complete(&provider, reloaded).await;
    let bodies = seen.lock().unwrap().clone();
    assert_eq!(
        carried(bodies.last().unwrap()),
        [Some("plan for step 1".to_string())]
    );
}

#[tokio::test]
async fn an_endpoint_that_refuses_the_reasoning_gets_the_request_without_it() {
    let (url, seen) = server(
        3,
        Some("Unrecognized request argument supplied: messages[1].reasoning_content"),
    );
    let provider = OpenAiCompat::new(&url, "k");
    let messages = task(&provider, vec![Message::user("a task")]).await;
    assert_eq!(
        messages.last().unwrap().content,
        "done",
        "the task still finished"
    );
    let bodies = seen.lock().unwrap().clone();
    // 1: no reasoning yet. 2: with it, refused. 3: the same without it.
    // Then never with it again at this endpoint and model.
    assert_eq!(carried(&bodies[1]), [Some("plan for step 1".to_string())]);
    assert_eq!(carried(&bodies[2]), [None]);
    for body in &bodies[3..] {
        assert!(carried(body).iter().all(Option::is_none), "{body}");
    }
    assert_eq!(bodies.len(), 5, "one retry in all: {}", bodies.len());
}

#[tokio::test]
async fn a_refusal_worded_otherwise_is_remembered_the_second_time() {
    let (url, seen) = server(4, Some("Extra inputs are not permitted"));
    let provider = OpenAiCompat::new(&url, "k");
    let messages = task(&provider, vec![Message::user("a task")]).await;
    assert_eq!(messages.last().unwrap().content, "done");
    let bodies = seen.lock().unwrap().clone();
    // Tried with the reasoning on two steps (each then without it), and
    // not again after the second.
    let with = bodies
        .iter()
        .filter(|b| carried(b).iter().any(Option::is_some))
        .count();
    assert_eq!(with, 2, "{} requests", bodies.len());
    assert_eq!(bodies.len(), 5 + 2, "five steps, two of them retried");
}

#[tokio::test]
async fn a_local_server_whose_template_fails_on_it_gets_it_no_more() {
    // llama.cpp answered 500 when the template could not take the field.
    let (url, seen) = server_with(
        3,
        Some("Cannot pass both content and thinking in an assistant message with tool calls!"),
        "500 Internal Server Error",
    );
    let provider = OpenAiCompat::new(&url, "k");
    let messages = task(&provider, vec![Message::user("a task")]).await;
    assert_eq!(
        messages.last().unwrap().content,
        "done",
        "the task finished"
    );
    let bodies = seen.lock().unwrap().clone();
    let with = bodies
        .iter()
        .filter(|b| carried(b).iter().any(Option::is_some))
        .count();
    assert_eq!(with, 2, "{} requests", bodies.len());
}
