//! The Responses API adapter against a local fake server that streams SSE.

use async_trait::async_trait;
use casper_core::{
    Agent, AlwaysAllow, CompletionRequest, Delta, Message, Provider, ProviderError, StopReason,
    Tool, ToolCall, ToolContext, ToolError, ToolOutput, ToolSpec,
};
use casper_providers::{ProviderId, Responses, Target, build};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

const H: &str = "x-opencode-session";

#[derive(Debug, Clone)]
struct Seen {
    path: String,
    headers: HashMap<String, String>,
    body: Value,
}

/// One scripted reply: status, content type, and the body written in parts
/// (a pause between parts makes them arrive as separate chunks).
struct Reply {
    status: u16,
    kind: &'static str,
    parts: Vec<Vec<u8>>,
}

fn sse(events: &[Value]) -> Reply {
    let body: String = events
        .iter()
        .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap_or("")))
        .collect();
    Reply {
        status: 200,
        kind: "text/event-stream",
        parts: vec![body.into_bytes()],
    }
}

/// Serves the replies in order, one per request, recording each request.
fn server(replies: Vec<Reply>) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        let mut replies = replies.into_iter();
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
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let mut lines = head.lines();
            let path = lines
                .next()
                .unwrap_or("")
                .split(' ')
                .nth(1)
                .unwrap_or("")
                .to_string();
            let headers: HashMap<String, String> = lines
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
                .collect();
            let len: usize = headers
                .get("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            while buf.len() < head_end + 4 + len {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let body = serde_json::from_slice(&buf[head_end + 4..]).unwrap_or_default();
            log.lock().unwrap().push(Seen {
                path,
                headers,
                body,
            });
            let reply = replies.next().unwrap_or(Reply {
                status: 500,
                kind: "application/json",
                parts: vec![b"{\"error\":\"no more scripted replies\"}".to_vec()],
            });
            let total: usize = reply.parts.iter().map(Vec::len).sum();
            let head = format!(
                "HTTP/1.1 {} X\r\nContent-Type: {}\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n",
                reply.status, reply.kind
            );
            let _ = stream.write_all(head.as_bytes());
            for (i, part) in reply.parts.iter().enumerate() {
                if i > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                let _ = stream.write_all(part);
                let _ = stream.flush();
            }
        }
    });
    (url, seen)
}

fn reasoning(index: u64, encrypted: &str) -> [Value; 2] {
    [
        json!({"type": "response.output_item.added", "output_index": index,
               "item": {"id": format!("rs_{index}"), "type": "reasoning", "summary": []}}),
        json!({"type": "response.output_item.done", "output_index": index,
               "item": {"id": format!("rs_{index}"), "type": "reasoning", "encrypted_content": encrypted,
                        "summary": [{"type": "summary_text", "text": "thinking it over"}]}}),
    ]
}

fn message(index: u64, chunks: &[&str]) -> Vec<Value> {
    let id = format!("msg_{index}");
    let mut events = vec![
        json!({"type": "response.output_item.added", "output_index": index,
        "item": {"id": id, "type": "message", "role": "assistant", "content": []}}),
    ];
    for chunk in chunks {
        events.push(
            json!({"type": "response.output_text.delta", "output_index": index,
            "item_id": id, "content_index": 0, "delta": chunk}),
        );
    }
    events.push(
        json!({"type": "response.output_item.done", "output_index": index,
        "item": {"id": id, "type": "message", "status": "completed",
                 "content": [{"type": "output_text", "text": chunks.concat()}]}}),
    );
    events
}

fn function_call(index: u64, call_id: &str, name: &str, args: &str) -> Vec<Value> {
    let id = format!("fc_{index}");
    let (a, b) = args.split_at(args.len() / 2);
    vec![
        json!({"type": "response.output_item.added", "output_index": index,
               "item": {"id": id, "type": "function_call", "status": "in_progress",
                        "call_id": call_id, "name": name, "arguments": ""}}),
        json!({"type": "response.function_call_arguments.delta", "output_index": index, "item_id": id, "delta": a}),
        json!({"type": "response.function_call_arguments.delta", "output_index": index, "item_id": id, "delta": b}),
        json!({"type": "response.function_call_arguments.done", "output_index": index, "item_id": id, "arguments": args}),
        json!({"type": "response.output_item.done", "output_index": index,
               "item": {"id": id, "type": "function_call", "status": "completed",
                        "call_id": call_id, "name": name, "arguments": args}}),
    ]
}

fn completed(input: u64, cached: u64, output: u64) -> Value {
    json!({"type": "response.completed", "response": {"id": "resp_1", "status": "completed",
        "usage": {"input_tokens": input, "input_tokens_details": {"cached_tokens": cached},
                  "output_tokens": output, "output_tokens_details": {"reasoning_tokens": 2},
                  "total_tokens": input + output}}})
}

fn created() -> Value {
    json!({"type": "response.created", "response": {"id": "resp_1", "status": "in_progress"}})
}

fn echo_spec(name: &str) -> ToolSpec {
    ToolSpec {
        name: name.into(),
        description: "echo arguments".into(),
        parameters: json!({"type": "object", "properties": {"text": {"type": "string"}}}),
        needs_approval: false,
    }
}

async fn ask(
    provider: &dyn Provider,
    request: CompletionRequest,
) -> (Result<casper_core::Completion, ProviderError>, String) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let result = provider.complete(request, tx).await;
    let mut streamed = String::new();
    while let Ok(Delta::Text(t)) = rx.try_recv() {
        streamed.push_str(&t);
    }
    (result, streamed)
}

#[tokio::test]
async fn a_text_answer_streams_with_usage_and_a_well_formed_request() {
    let mut events = vec![created()];
    events.extend(reasoning(0, "ENC-1"));
    events.extend(message(1, &["Hel", "lo ", "there"]));
    events.push(completed(120, 100, 7));
    let (url, seen) = server(vec![sse(&events)]);

    let provider = Responses::new(format!("{url}/v1/"), "sk-test-key-123");
    let mut request = CompletionRequest::new(
        "gpt-5.6-luna",
        vec![Message::system("You are Casper."), Message::user("hi")],
    );
    request.tools = vec![echo_spec("echo")];
    let (done, streamed) = ask(&provider, request).await;
    let done = done.unwrap();

    assert_eq!(done.message.content, "Hello there");
    assert_eq!(streamed, "Hello there", "deltas reach the sink in order");
    assert_eq!(done.stop, StopReason::EndTurn);
    assert!(done.message.tool_calls.is_empty());
    assert_eq!(done.usage.prompt_tokens, 120);
    assert_eq!(done.usage.completion_tokens, 7);
    assert_eq!(done.usage.cached_tokens, 100);
    let items = done
        .message
        .provider_items
        .expect("reasoning kept for replay");
    assert_eq!(items.api, "responses");
    assert_eq!(items.model, "gpt-5.6-luna");
    assert_eq!(items.items[0]["encrypted_content"], "ENC-1");
    assert!(items.items[0].get("id").is_none(), "ids are not replayable");

    let req = seen.lock().unwrap()[0].clone();
    assert_eq!(req.path, "/v1/responses");
    assert_eq!(req.headers["authorization"], "Bearer sk-test-key-123");
    assert!(
        !req.headers.contains_key(H),
        "only OpenCode gets its header"
    );
    let b = &req.body;
    assert_eq!(b["model"], "gpt-5.6-luna");
    assert_eq!(b["stream"], true);
    assert_eq!(b["store"], false);
    assert_eq!(b["include"], json!(["reasoning.encrypted_content"]));
    assert_eq!(b["instructions"], "You are Casper.");
    // The request's own output cap (the agent sets the model's real one).
    assert_eq!(
        b["max_output_tokens"],
        casper_core::DEFAULT_MAX_OUTPUT_TOKENS
    );
    assert!(b.get("temperature").is_none(), "reasoning models refuse it");
    assert!(b.get("reasoning").is_none(), "no effort asked: none sent");
    assert_eq!(
        b["input"],
        json!([{"type": "message", "role": "user", "content": "hi"}])
    );
    assert_eq!(
        b["tools"],
        json!([{"type": "function", "name": "echo", "description": "echo arguments",
                "strict": false, "parameters": echo_spec("echo").parameters}])
    );
    assert_eq!(b["tool_choice"], "auto");
}

#[tokio::test]
async fn reasoning_effort_is_sent_and_its_summary_streams_apart() {
    let mut events = vec![created()];
    events.push(json!({"type": "response.reasoning_summary_text.delta",
        "output_index": 0, "item_id": "rs_1", "delta": "Checking the files."}));
    events.extend(reasoning(0, "ENC-1"));
    events.extend(message(1, &["Done"]));
    events.push(completed(10, 0, 3));
    let (url, seen) = server(vec![sse(&events)]);
    let provider = Responses::new(&url, "k");
    let mut request = CompletionRequest::new("gpt-5.6-luna", vec![Message::user("hi")]);
    request.reasoning = Some(casper_core::ReasoningEffort::High);
    request.no_tools = true;
    request.tools = vec![echo_spec("echo")];
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let done = provider.complete(request, tx).await.unwrap();
    assert_eq!(
        done.message.content, "Done",
        "reasoning is not part of the reply"
    );
    let mut thought = String::new();
    while let Ok(delta) = rx.try_recv() {
        if let Delta::Reasoning(t) = delta {
            thought.push_str(&t);
        }
    }
    assert_eq!(thought, "Checking the files.");
    let b = &seen.lock().unwrap()[0].body;
    assert_eq!(b["reasoning"], json!({"effort": "high", "summary": "auto"}));
    assert_eq!(b["tool_choice"], "none", "the wrap-up asks for no tools");
}

#[tokio::test]
async fn chat_era_models_get_temperature_and_no_reasoning_include() {
    let mut events = message(0, &["ok"]);
    events.push(completed(1, 0, 1));
    let (url, seen) = server(vec![sse(&events)]);
    let provider = Responses::new(&url, "k");
    let (done, _) = ask(
        &provider,
        CompletionRequest::new("gpt-4.1", vec![Message::user("hi")]),
    )
    .await;
    assert_eq!(done.unwrap().message.provider_items, None);
    let body = &seen.lock().unwrap()[0].body;
    assert_eq!(body["temperature"], 0.0);
    assert!(body.get("include").is_none());
    assert!(body.get("tools").is_none(), "no tools, no tools field");
}

struct Echo;

#[async_trait]
impl Tool for Echo {
    fn spec(&self) -> ToolSpec {
        echo_spec("echo")
    }

    async fn run(&self, args: Value, _ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        Ok(ToolOutput::ok(format!("echoed {}", args["text"])))
    }
}

/// call → output → final answer, through the real turn loop: the second
/// request replays the reasoning item, the call and its output, in order.
#[tokio::test]
async fn a_tool_call_round_trip_replays_reasoning_on_the_next_request() {
    let mut first = vec![created()];
    first.extend(reasoning(0, "ENC-A"));
    first.extend(function_call(1, "call_1", "echo", r#"{"text":"hi"}"#));
    first.push(completed(50, 0, 20));
    let mut second = vec![created()];
    second.extend(reasoning(0, "ENC-B"));
    second.extend(message(1, &["The tool said hi."]));
    second.push(completed(80, 40, 6));
    let (url, seen) = server(vec![sse(&first), sse(&second)]);

    let target = Target::new(ProviderId::OpenAiCompatible, "gpt-5.6-luna", Some(&url));
    let provider = Responses::new(target.effective_base(), "k");
    let registry = casper_core::tool::Registry::new().with(Echo);
    let ctx = ToolContext::new(std::env::current_dir().unwrap());
    let mut agent = Agent::new(
        provider,
        registry,
        AlwaysAllow,
        "gpt-5.6-luna",
        "be brief",
        ctx,
    );
    let outcome = agent.run("say hi via echo", None).await.unwrap();

    assert_eq!(outcome.text, "The tool said hi.");
    assert_eq!(outcome.turns, 2);
    assert_eq!(outcome.usage.prompt_tokens, 130);
    assert_eq!(outcome.usage.cached_tokens, 40);
    let call_msg = &outcome.messages[1];
    assert_eq!(call_msg.tool_calls[0].id, "call_1");
    assert_eq!(call_msg.tool_calls[0].arguments, json!({"text": "hi"}));
    assert!(call_msg.provider_items.is_some());
    assert_eq!(outcome.messages[2].content, "echoed \"hi\"");

    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].body["input"],
        json!([
            {"type": "message", "role": "user", "content": "say hi via echo"},
            {"type": "reasoning", "encrypted_content": "ENC-A",
             "summary": [{"type": "summary_text", "text": "thinking it over"}]},
            {"type": "function_call", "call_id": "call_1", "name": "echo",
             "arguments": r#"{"text":"hi"}"#},
            {"type": "function_call_output", "call_id": "call_1", "output": "echoed \"hi\""},
        ])
    );
    // The agent's prompt, plus the line that tells the model what it runs on.
    let instructions = requests[1].body["instructions"].as_str().unwrap();
    assert!(instructions.starts_with("be brief"), "{instructions}");
    assert!(instructions.contains("`gpt-5.6-luna`"), "{instructions}");
}

/// Encrypted reasoning is sealed to the endpoint and model that minted it.
#[tokio::test]
async fn reasoning_is_replayed_only_to_the_endpoint_and_model_that_minted_it() {
    let mut first = reasoning(0, "ENC-X").to_vec();
    first.extend(message(1, &["first answer"]));
    first.push(completed(1, 0, 1));
    let mut again = message(0, &["ok"]);
    again.push(completed(1, 0, 1));
    let (url, seen) = server(vec![sse(&first), sse(&again), sse(&again), sse(&again)]);

    let provider = Responses::new(&url, "k");
    let (done, _) = ask(
        &provider,
        CompletionRequest::new("gpt-5.6-luna", vec![Message::user("one")]),
    )
    .await;
    let history = vec![
        Message::user("one"),
        done.unwrap().message,
        Message::user("two"),
    ];
    // Same endpoint, same model; then another model; then another endpoint.
    ask(
        &provider,
        CompletionRequest::new("gpt-5.6-luna", history.clone()),
    )
    .await
    .0
    .unwrap();
    ask(
        &provider,
        CompletionRequest::new("gpt-5.6-terra", history.clone()),
    )
    .await
    .0
    .unwrap();
    let elsewhere = Responses::new(format!("{url}/other"), "k");
    ask(&elsewhere, CompletionRequest::new("gpt-5.6-luna", history))
        .await
        .0
        .unwrap();

    let inputs: Vec<Value> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.body["input"].clone())
        .collect();
    let plain = json!([
        {"type": "message", "role": "user", "content": "one"},
        {"type": "message", "role": "assistant", "content": "first answer"},
        {"type": "message", "role": "user", "content": "two"},
    ]);
    assert_eq!(
        inputs[1],
        json!([
            {"type": "message", "role": "user", "content": "one"},
            {"type": "reasoning", "encrypted_content": "ENC-X",
             "summary": [{"type": "summary_text", "text": "thinking it over"}]},
            {"type": "message", "role": "assistant", "content": "first answer"},
            {"type": "message", "role": "user", "content": "two"},
        ])
    );
    assert_eq!(inputs[2], plain, "another model cannot read the blob");
    assert_eq!(inputs[3], plain, "another endpoint cannot read the blob");
}

#[tokio::test]
async fn an_error_event_is_surfaced_and_the_key_hidden() {
    let mut events = vec![created()];
    events.extend(message(0, &["partial"]));
    events.push(json!({"type": "error", "code": "rate_limit_exceeded",
        "message": "slow down, key sk-or-v1-SECRETSECRETSECRET1234", "param": null}));
    let (url, _) = server(vec![sse(&events)]);
    let provider = Responses::new(&url, "k").with_label("opencode-go");
    let (done, _) = ask(
        &provider,
        CompletionRequest::new("gpt-5.6-luna", vec![Message::user("hi")]),
    )
    .await;
    match done {
        Err(e @ ProviderError::Api { .. }) => {
            let text = e.to_string();
            assert!(text.contains("opencode-go"), "{text}");
            assert!(text.contains("rate_limit_exceeded: slow down"), "{text}");
            assert!(!text.contains("SECRETSECRET"), "key leaked: {text}");
        }
        other => panic!("expected an API error, got {other:?}"),
    }
}

#[tokio::test]
async fn failed_and_incomplete_responses_map_to_errors_and_stop_reasons() {
    let failed = vec![
        created(),
        json!({"type": "response.failed", "response": {"status": "failed",
            "error": {"code": "server_error", "message": "upstream exploded"}}}),
    ];
    let mut incomplete = vec![created()];
    incomplete.extend(message(0, &["cut o"]));
    incomplete.push(
        json!({"type": "response.incomplete", "response": {"status": "incomplete",
        "incomplete_details": {"reason": "max_output_tokens"},
        "usage": {"input_tokens": 9, "output_tokens": 16}}}),
    );
    // A call cut off by the output limit is not run.
    let mut cut_call = vec![created()];
    cut_call.push(json!({"type": "response.output_item.added", "output_index": 0,
        "item": {"id": "fc_0", "type": "function_call", "call_id": "c", "name": "echo", "arguments": ""}}));
    cut_call.push(
        json!({"type": "response.function_call_arguments.delta", "output_index": 0,
        "item_id": "fc_0", "delta": "{\"te"}),
    );
    cut_call.push(
        json!({"type": "response.incomplete", "response": {"status": "incomplete",
        "incomplete_details": {"reason": "max_output_tokens"}}}),
    );
    // A stream cut before any terminal event, mid-call.
    let truncated = cut_call[..3].to_vec();
    let (url, _) = server(vec![
        sse(&failed),
        sse(&incomplete),
        sse(&cut_call),
        sse(&truncated),
    ]);
    let provider = Responses::new(&url, "k");
    let request = || CompletionRequest::new("gpt-5.6-luna", vec![Message::user("hi")]);

    let err = ask(&provider, request()).await.0.unwrap_err().to_string();
    assert!(err.contains("server_error: upstream exploded"), "{err}");

    let done = ask(&provider, request()).await.0.unwrap();
    assert_eq!(done.stop, StopReason::MaxTokens);
    assert_eq!(done.message.content, "cut o");
    assert_eq!(done.usage.completion_tokens, 16);

    // The cut-off call comes back without arguments and with the
    // output-limit stop: the loop never runs such a call (see the agent's
    // tests), it tells the model to split the work.
    let done = ask(&provider, request()).await.0.unwrap();
    assert_eq!(done.message.tool_calls.len(), 1);
    assert_eq!(done.message.tool_calls[0].arguments, Value::Null);
    assert_eq!(done.stop, StopReason::MaxTokens);

    let err = ask(&provider, request()).await.0.unwrap_err().to_string();
    assert!(err.contains("ended before the response completed"), "{err}");
}

#[tokio::test]
async fn http_errors_name_the_provider_and_hide_the_key() {
    let (url, _) = server(vec![Reply {
        status: 401,
        kind: "application/json",
        parts: vec![br#"{"error":{"message":"bad key sk-or-v1-SECRETSECRETSECRET1234"}}"#.to_vec()],
    }]);
    let target = Target::new(ProviderId::OpenCodeGo, "gpt-5.6-luna", Some(&url));
    let err = casper_providers::verify(&target, "sk-or-v1-SECRETSECRETSECRET1234")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("opencode-go") && err.contains("401"), "{err}");
    assert!(!err.contains("SECRETSECRET"), "key leaked: {err}");
}

/// OpenCode needs its session header on every request, and reserves some
/// function names for itself; Casper's `web_search` goes out aliased and
/// comes back under its own name.
#[tokio::test]
async fn opencode_requests_carry_the_session_header_and_alias_reserved_tools() {
    let mut first = vec![created()];
    first.extend(function_call(
        0,
        "call_ws",
        "casper_web_search",
        r#"{"text":"rust"}"#,
    ));
    first.push(completed(5, 0, 5));
    let mut second = message(0, &["found it"]);
    second.push(completed(5, 0, 2));
    let (url, seen) = server(vec![sse(&first), sse(&second)]);

    let target = Target::new(
        ProviderId::OpenCodeGo,
        "opencode-go/gpt-5.6-luna",
        Some(&format!("{url}/v1")),
    );
    let provider = build(&target, "k").unwrap();
    let mut request = CompletionRequest::new(target.model.clone(), vec![Message::user("search")]);
    request.tools = vec![echo_spec("web_search"), echo_spec("echo")];
    request.conversation = Some("20261122-session-r".into());
    let (done, _) = ask(provider.as_ref(), request.clone()).await;
    let done = done.unwrap();
    assert_eq!(done.message.tool_calls[0].name, "web_search");
    assert_eq!(done.stop, StopReason::ToolUse);

    request.messages.push(done.message);
    request
        .messages
        .push(Message::tool_result("call_ws", "results"));
    ask(provider.as_ref(), request).await.0.unwrap();

    let requests = seen.lock().unwrap().clone();
    for r in &requests {
        assert_eq!(r.path, "/v1/responses");
        let session = &r.headers[H];
        assert!(session.starts_with("casper-") && !session.contains("session"));
    }
    assert_eq!(requests[0].headers[H], requests[1].headers[H]);
    let names: Vec<&str> = requests[0].body["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["casper_web_search", "echo"]);
    assert_eq!(requests[1].body["input"][1]["name"], "casper_web_search");
    assert_eq!(requests[1].body["input"][2]["call_id"], "call_ws");
}

/// A session that switched from a chat model may hold call ids that repeat
/// per turn or exceed the API's cap; each call still meets its own output.
#[tokio::test]
async fn foreign_call_ids_are_made_unique_and_short_on_the_wire() {
    let mut events = message(0, &["ok"]);
    events.push(completed(1, 0, 1));
    let (url, seen) = server(vec![sse(&events)]);
    let call = |id: &str| ToolCall {
        id: id.into(),
        name: "echo".into(),
        arguments: json!({}),
    };
    let long = "toolu_".to_string() + &"z".repeat(80);
    let history = vec![
        Message::user("a"),
        Message::assistant("", vec![call("functions.echo:0")]),
        Message::tool_result("functions.echo:0", "r1"),
        Message::assistant("", vec![call("functions.echo:0"), call(&long)]),
        Message::tool_result("functions.echo:0", "r2"),
        Message::tool_result(&long, "r3"),
        Message::user("b"),
    ];
    let provider = Responses::new(&url, "k");
    ask(&provider, CompletionRequest::new("gpt-5.6-luna", history))
        .await
        .0
        .unwrap();
    let input = seen.lock().unwrap()[0].body["input"].clone();
    let ids: Vec<&str> = input
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["call_id"].as_str())
        .collect();
    assert_eq!(ids[0], "functions.echo:0");
    assert_eq!(ids[1], "functions.echo:0");
    assert_eq!(ids[2], "functions.echo:0_dup1");
    assert!(
        ids[3].len() <= 64 && ids[3].starts_with("call_"),
        "{}",
        ids[3]
    );
    assert_eq!(ids[4], "functions.echo:0_dup1");
    assert_eq!(ids[5], ids[3]);
}

#[tokio::test]
async fn a_json_body_and_a_character_split_across_chunks_are_handled() {
    // The whole response object at once, from an endpoint that ignored
    // `stream: true`.
    let object = json!({"id": "resp_9", "status": "completed",
        "output": [{"type": "message", "role": "assistant",
                    "content": [{"type": "output_text", "text": "whole"}]}],
        "usage": {"input_tokens": 4, "output_tokens": 1}});
    // "é" is two bytes; the body is split between them.
    let events = sse(&[
        json!({"type": "response.output_text.delta", "output_index": 0, "item_id": "m", "delta": "café"}),
        completed(1, 0, 1),
    ]);
    let body = events.parts.concat();
    let split = body.windows(2).position(|w| w == "é".as_bytes()).unwrap() + 1;
    let (url, _) = server(vec![
        Reply {
            status: 200,
            kind: "application/json",
            parts: vec![object.to_string().into_bytes()],
        },
        Reply {
            status: 200,
            kind: "text/event-stream",
            parts: vec![body[..split].to_vec(), body[split..].to_vec()],
        },
    ]);
    let provider = Responses::new(&url, "k");
    let request = || CompletionRequest::new("gpt-5.6-luna", vec![Message::user("hi")]);

    let (done, streamed) = ask(&provider, request()).await;
    let done = done.unwrap();
    assert_eq!(done.message.content, "whole");
    assert_eq!(streamed, "whole");
    assert_eq!(done.usage.prompt_tokens, 4);

    let (done, _) = ask(&provider, request()).await;
    assert_eq!(done.unwrap().message.content, "café");
}
