//! Image parts on the wire: each adapter against a local fake server that
//! records the request body and answers with a one-word stream.

use oscar_core::{CompletionRequest, ImagePart, Message, Provider, ToolCall};
use oscar_providers::{Anthropic, OpenAiCompat, Responses};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// Serves `reply` (with `kind` as content type) to every request and keeps
/// each request body.
fn server(kind: &'static str, reply: String) -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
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
            let body = serde_json::from_slice(&buf[head_end + 4..]).unwrap_or_default();
            log.lock().unwrap().push(body);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                reply.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    (url, seen)
}

fn png(name: &str) -> ImagePart {
    ImagePart::new("image/png", "iVBORw0KGgo=").with_source(name)
}

/// A user message with an image, then a tool call whose result carries a
/// screenshot, then a second (text-only) tool result in the same batch.
fn conversation() -> Vec<Message> {
    vec![
        Message::system("You are Oscar."),
        Message::user("what is in this picture?").with_images(vec![png("cat.png")]),
        Message::assistant(
            "",
            vec![
                ToolCall {
                    id: "c1".into(),
                    name: "browser".into(),
                    arguments: json!({"action": "screenshot"}),
                },
                ToolCall {
                    id: "c2".into(),
                    name: "bash".into(),
                    arguments: json!({"command": "ls"}),
                },
            ],
        ),
        Message::tool_result("c1", "Saved viewport screenshot").with_images(vec![
            ImagePart::new("image/jpeg", "/9j/4AAQ").with_source("screenshots/1.jpg"),
        ]),
        Message::tool_result("c2", "a.txt"),
        Message::user("and now?"),
    ]
}

async fn send(provider: &dyn Provider, model: &str) {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    provider
        .complete(CompletionRequest::new(model, conversation()), tx)
        .await
        .expect("completion");
}

/// [`send`] without prompt-cache markers, so the blocks are compared as
/// they are (the markers are tested with the adapter).
async fn send_uncached(provider: &dyn Provider, model: &str) {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let mut request = CompletionRequest::new(model, conversation());
    request.cache = false;
    provider.complete(request, tx).await.expect("completion");
}

#[tokio::test]
async fn chat_completions_send_image_url_parts_and_tool_images_as_a_user_message() {
    let reply = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        json!({"choices": [{"delta": {"content": "ok"}}]})
    );
    let (url, seen) = server("text/event-stream", reply);
    send(&OpenAiCompat::new(url, "k"), "gpt-x").await;
    let body = seen.lock().unwrap()[0].clone();
    let messages = body["messages"].as_array().unwrap();
    let roles: Vec<&str> = messages
        .iter()
        .map(|m| m["role"].as_str().unwrap())
        .collect();
    // The follow-up comes after the whole run of tool messages, so every
    // call still has its result right after the assistant message.
    assert_eq!(
        roles,
        [
            "system",
            "user",
            "assistant",
            "tool",
            "tool",
            "user",
            "user"
        ]
    );

    let user = &messages[1]["content"];
    assert_eq!(
        user[0],
        json!({"type": "text", "text": "what is in this picture?"})
    );
    assert_eq!(
        user[1],
        json!({"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBORw0KGgo="}})
    );
    // Tool messages stay text-only.
    assert_eq!(messages[3]["content"], "Saved viewport screenshot");
    assert_eq!(messages[3]["tool_call_id"], "c1");
    let follow_up = messages[5]["content"].as_array().unwrap();
    assert!(
        follow_up[0]["text"]
            .as_str()
            .unwrap()
            .contains("not a message from the user")
    );
    assert_eq!(follow_up[1]["text"], "c1: screenshots/1.jpg");
    assert_eq!(
        follow_up[2]["image_url"]["url"],
        "data:image/jpeg;base64,/9j/4AAQ"
    );
    // Text-only messages keep their plain string form.
    assert_eq!(messages[6]["content"], "and now?");
}

#[tokio::test]
async fn anthropic_sends_image_blocks_and_tool_result_images() {
    let reply = format!(
        "data: {}\n\n",
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}})
    );
    let (url, seen) = server("text/event-stream", reply);
    send_uncached(&Anthropic::new(url, "k"), "claude-x").await;
    let body = seen.lock().unwrap()[0].clone();
    let messages = body["messages"].as_array().unwrap();

    let user = messages[0]["content"].as_array().unwrap();
    assert_eq!(
        user[0],
        json!({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo="}})
    );
    assert_eq!(
        user[1],
        json!({"type": "text", "text": "what is in this picture?"})
    );

    let result = &messages[2]["content"][0];
    assert_eq!(result["type"], "tool_result");
    assert_eq!(result["tool_use_id"], "c1");
    assert_eq!(
        result["content"],
        json!([
            {"type": "text", "text": "Saved viewport screenshot"},
            {"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": "/9j/4AAQ"}}
        ])
    );
    // No images: the plain string, as before.
    assert_eq!(messages[3]["content"][0]["content"], "a.txt");
    assert_eq!(messages[4]["content"], "and now?");
}

#[tokio::test]
async fn responses_send_input_image_parts_and_function_output_lists() {
    let reply = json!({"id": "r", "status": "completed",
        "output": [{"type": "message", "role": "assistant",
                    "content": [{"type": "output_text", "text": "ok"}]}]})
    .to_string();
    let (url, seen) = server("application/json", reply);
    send(&Responses::new(url, "k"), "gpt-5.6-luna").await;
    let body = seen.lock().unwrap()[0].clone();
    let input = body["input"].as_array().unwrap();

    let user = input
        .iter()
        .find(|i| i["role"] == "user")
        .expect("user message");
    assert_eq!(
        user["content"],
        json!([
            {"type": "input_text", "text": "what is in this picture?"},
            {"type": "input_image", "image_url": "data:image/png;base64,iVBORw0KGgo="}
        ])
    );
    let outputs: Vec<&Value> = input
        .iter()
        .filter(|i| i["type"] == "function_call_output")
        .collect();
    assert_eq!(
        outputs[0]["output"],
        json!([
            {"type": "input_text", "text": "Saved viewport screenshot"},
            {"type": "input_image", "image_url": "data:image/jpeg;base64,/9j/4AAQ"}
        ])
    );
    assert_eq!(outputs[1]["output"], "a.txt");
    assert_eq!(input.last().unwrap()["content"], "and now?");
}
