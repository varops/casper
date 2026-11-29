//! Getting to models: named custom providers (API, headers, body, whole
//! replies), priority processing, reasoning levels per API, key pool
//! strategies, the rate limits responses report, and minting an OpenRouter
//! key through its PKCE flow — all against local fake servers.

use async_trait::async_trait;
use base64::Engine;
use casper_core::{
    Completion, CompletionRequest, DeltaSink, Message, Provider, ProviderError, ReasoningEffort,
    StopReason, Usage,
};
use casper_providers::failover::{Cooldowns, PoolKey, Pooled, Strategy};
use casper_providers::{ApiMode, CustomWire, ProviderId, Target, build, effort_sent, fast_support};
use sha2::Digest;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
struct Seen {
    path: String,
    headers: HashMap<String, String>,
    body: serde_json::Value,
}

type Route = (&'static str, u16, String, Vec<(&'static str, &'static str)>);

/// A small HTTP server: routes by path suffix, records every request, and
/// answers with the route's status, body and extra headers.
fn server(routes: Vec<Route>) -> (String, Arc<Mutex<Vec<Seen>>>) {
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
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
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
            while buf.len() < head_end + 4 + len {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let body = serde_json::from_slice(&buf[head_end + 4..]).unwrap_or_default();
            let path = first.get(1).copied().unwrap_or("").to_string();
            log.lock().unwrap().push(Seen {
                path: path.clone(),
                headers,
                body,
            });
            let (status, payload, extra) = routes
                .iter()
                .find(|(suffix, ..)| path.split('?').next().unwrap_or("").ends_with(suffix))
                .map(|(_, s, p, h)| (*s, p.clone(), h.clone()))
                .unwrap_or((404, "{}".into(), Vec::new()));
            let kind = if payload.starts_with("data:") || payload.starts_with("event:") {
                "text/event-stream"
            } else {
                "application/json"
            };
            let mut response = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n",
                payload.len()
            );
            for (k, v) in extra {
                response.push_str(&format!("{k}: {v}\r\n"));
            }
            response.push_str("\r\n");
            response.push_str(&payload);
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (url, seen)
}

fn chat_stream(text: &str) -> String {
    format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        serde_json::json!({"choices":[{"delta":{"content": text}}]}),
        serde_json::json!({"choices":[{"delta":{},"finish_reason":"stop"}],
            "usage":{"prompt_tokens":3,"completion_tokens":2}})
    )
}

fn anthropic_stream(text: &str) -> String {
    [
        serde_json::json!({"type":"message_start","message":{"usage":{"input_tokens":3,"output_tokens":0}}}),
        serde_json::json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
        serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":text}}),
        serde_json::json!({"type":"content_block_stop","index":0}),
        serde_json::json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}),
        serde_json::json!({"type":"message_stop"}),
    ]
    .iter()
    .map(|v| format!("event: {}\ndata: {v}\n\n", v["type"].as_str().unwrap()))
    .collect()
}

fn request(model: &str) -> CompletionRequest {
    CompletionRequest::new(model, vec![Message::user("hi")])
}

async fn ask(provider: &dyn Provider, request: CompletionRequest) -> Completion {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    provider.complete(request, tx).await.unwrap()
}

fn custom() -> ProviderId {
    ProviderId::parse("custom").unwrap()
}

#[tokio::test]
async fn a_custom_provider_speaks_its_api_with_its_headers_and_body() {
    let (url, seen) = server(vec![(
        "/v1/messages",
        200,
        anthropic_stream("hello"),
        vec![],
    )]);
    let target = Target::new(custom(), "claude-x", Some(&format!("{url}/v1"))).with_custom(Some(
        CustomWire {
            name: "proxy".into(),
            mode: Some(ApiMode::AnthropicMessages),
            headers: vec![("X-Team".into(), "research".into())],
            body: vec![("metadata".into(), serde_json::json!({"user_id": "u1"}))],
            streaming: true,
        },
    ));
    assert_eq!(target.mode(), ApiMode::AnthropicMessages);
    assert_eq!(target.label(), "proxy");
    let provider = build(&target, "proxy-key").unwrap();
    let out = ask(provider.as_ref(), request("claude-x")).await;
    assert_eq!(out.message.content, "hello");
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].path, "/v1/messages");
    assert_eq!(seen[0].headers["x-team"], "research");
    assert_eq!(seen[0].headers["x-api-key"], "proxy-key");
    assert_eq!(seen[0].body["metadata"]["user_id"], "u1");
}

#[tokio::test]
async fn a_custom_provider_may_ask_for_whole_replies() {
    let whole = serde_json::json!({
        "choices": [{"message": {"content": "", "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"a\"}"}},
            {"id": "c2", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"b\"}"}}
        ]}, "finish_reason": "tool_calls"}],
        "usage": {"prompt_tokens": 7, "completion_tokens": 4}
    })
    .to_string();
    let (url, seen) = server(vec![("/chat/completions", 200, whole, vec![])]);
    let target = Target::new(custom(), "m", Some(&url)).with_custom(Some(CustomWire {
        name: "whole".into(),
        mode: Some(ApiMode::ChatCompletions),
        headers: vec![],
        body: vec![("top_k".into(), serde_json::json!(20))],
        streaming: false,
    }));
    let provider = build(&target, "").unwrap();
    let out = ask(provider.as_ref(), request("m")).await;
    assert_eq!(out.stop, StopReason::ToolUse);
    assert_eq!(out.message.tool_calls.len(), 2);
    assert_eq!(out.message.tool_calls[1].arguments["path"], "b");
    assert_eq!(out.usage.prompt_tokens, 7);
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].body["stream"], false);
    assert!(seen[0].body.get("stream_options").is_none());
    assert_eq!(seen[0].body["top_k"], 20);
    assert!(
        !seen[0].headers.contains_key("authorization"),
        "no key: none sent"
    );
}

#[tokio::test]
async fn a_built_in_provider_may_ask_for_whole_replies() {
    let whole = serde_json::json!({
        "choices": [{"message": {"content": "whole answer"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2}
    })
    .to_string();
    let (url, seen) = server(vec![("/chat/completions", 200, whole, vec![])]);
    // `[provider_settings.openai-compatible] streaming = false`.
    let target =
        Target::new(ProviderId::OpenAiCompatible, "m", Some(&url)).with_streaming(Some(false));
    let provider = build(&target, "k").unwrap();
    let out = ask(provider.as_ref(), request("m")).await;
    assert_eq!(out.message.content, "whole answer");
    assert_eq!(seen.lock().unwrap()[0].body["stream"], false);
    // Unset: streamed as before.
    let target = Target::new(ProviderId::OpenAiCompatible, "m", None);
    assert_eq!(target.streaming, None);
}

#[tokio::test]
async fn priority_processing_goes_only_where_it_is_offered() {
    // OpenAI's own API: service_tier, only on requests that ask.
    let openai = Target::new(ProviderId::OpenAiCompatible, "gpt-4.1", None);
    assert!(fast_support(&openai).is_ok());
    assert!(
        openai
            .wire("k")
            .fast_body
            .iter()
            .any(|(k, v)| k == "service_tier" && v == "priority")
    );
    // Anthropic's own API: speed fast; Opus 5 also needs the beta flag.
    let opus55 = Target::new(ProviderId::Anthropic, "claude-opus-5-5", None);
    let wire = opus55.wire("k");
    assert!(
        wire.fast_body
            .iter()
            .any(|(k, v)| k == "speed" && v == "fast")
    );
    assert!(wire.fast_headers.is_empty());
    let opus5 = Target::new(ProviderId::Anthropic, "claude-opus-5", None);
    assert!(
        opus5
            .wire("k")
            .fast_headers
            .iter()
            .any(|(k, v)| k == "anthropic-beta" && v == "fast-mode-2026-02-01")
    );
    // Elsewhere: refused, with the reason.
    let sonnet = Target::new(ProviderId::Anthropic, "claude-sonnet-4-6", None);
    assert!(
        fast_support(&sonnet)
            .unwrap_err()
            .contains("claude-opus-5-5")
    );
    let other = Target::new(ProviderId::OpenRouter, "openai/gpt-5", None);
    assert!(
        fast_support(&other)
            .unwrap_err()
            .contains("no priority processing")
    );
    let proxy = Target::new(
        ProviderId::OpenAiCompatible,
        "gpt-4.1",
        Some("http://127.0.0.1:9/v1"),
    );
    assert!(fast_support(&proxy).is_err(), "not api.openai.com");
    assert!(proxy.wire("k").fast_body.is_empty());

    // On the wire: only a request that asks carries it.
    let (url, seen) = server(vec![(
        "/v1/messages",
        200,
        anthropic_stream("quick"),
        vec![],
    )]);
    // The same model on a test endpoint: no fast mode (not Anthropic's API).
    let target = Target::new(ProviderId::Anthropic, "claude-opus-5-5", Some(&url));
    let provider = build(&target, "k").unwrap();
    let mut asked = request("claude-opus-5-5");
    asked.priority = true;
    ask(provider.as_ref(), asked).await;
    assert!(seen.lock().unwrap()[0].body.get("speed").is_none());
}

#[test]
fn provider_aliases_name_the_rows_people_expect() {
    let codex = ProviderId::parse("openai-codex");
    assert_eq!(ProviderId::parse("chatgpt"), codex);
    assert_eq!(ProviderId::parse("ChatGPT"), codex);
    let nebius = ProviderId::parse("nebius-token-factory");
    assert_eq!(ProviderId::parse("nebius"), nebius);
    assert_eq!(ProviderId::parse("tokenfactory"), nebius);
}

#[test]
fn reasoning_levels_map_to_what_each_api_takes() {
    let codex = Target::new(ProviderId::parse("openai-codex").unwrap(), "gpt-5.5", None);
    assert_eq!(
        effort_sent(&codex, ReasoningEffort::Max).as_deref(),
        Some("xhigh")
    );
    assert_eq!(
        effort_sent(&codex, ReasoningEffort::Minimal).as_deref(),
        Some("minimal")
    );
    let claude = Target::new(ProviderId::Anthropic, "claude-opus-4-6", None);
    assert_eq!(
        effort_sent(&claude, ReasoningEffort::Max).as_deref(),
        Some("max")
    );
    assert_eq!(
        effort_sent(&claude, ReasoningEffort::Xhigh).as_deref(),
        Some("high")
    );
    assert_eq!(
        effort_sent(&claude, ReasoningEffort::Minimal).as_deref(),
        Some("low")
    );
    let fable = Target::new(ProviderId::Anthropic, "claude-fable-5-2", None);
    assert_eq!(
        effort_sent(&fable, ReasoningEffort::Xhigh).as_deref(),
        Some("xhigh")
    );
    let old = Target::new(ProviderId::Anthropic, "claude-sonnet-4-5", None);
    assert_eq!(
        effort_sent(&old, ReasoningEffort::Max).as_deref(),
        Some("a 64000-token thinking budget")
    );
    let router = Target::new(ProviderId::OpenRouter, "openai/gpt-5", None);
    assert_eq!(
        effort_sent(&router, ReasoningEffort::Max).as_deref(),
        Some("high")
    );
    assert_eq!(
        effort_sent(&router, ReasoningEffort::Minimal).as_deref(),
        Some("minimal")
    );
    let none = Target::new(
        ProviderId::parse("deepseek").unwrap(),
        "deepseek-v4-pro",
        None,
    );
    assert_eq!(effort_sent(&none, ReasoningEffort::High), None);
}

/// A key that answers with its name, or fails with `status`.
struct Key {
    name: &'static str,
    status: Option<u16>,
    used: Arc<Mutex<Vec<&'static str>>>,
}

#[async_trait]
impl Provider for Key {
    fn name(&self) -> &str {
        self.name
    }
    async fn complete(
        &self,
        _request: CompletionRequest,
        _sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        self.used.lock().unwrap().push(self.name);
        match self.status {
            Some(status) => Err(ProviderError::http(self.name, status, "no")),
            None => Ok(Completion {
                message: Message::assistant(self.name, vec![]),
                usage: Usage::default(),
                stop: StopReason::EndTurn,
            }),
        }
    }
}

fn pool(strategy: Strategy, failing: Option<usize>) -> (Pooled, Arc<Mutex<Vec<&'static str>>>) {
    let used = Arc::new(Mutex::new(Vec::new()));
    let keys = ["k1", "k2", "k3"]
        .into_iter()
        .enumerate()
        .map(|(i, name)| PoolKey {
            index: i + 1,
            print: format!("p{i}"),
            adapter: Arc::new(Key {
                name,
                status: (failing == Some(i)).then_some(429),
                used: used.clone(),
            }),
        })
        .collect();
    (
        Pooled::new(ProviderId::OpenRouter, keys, Cooldowns::in_memory()).with_strategy(strategy),
        used,
    )
}

#[tokio::test]
async fn pool_strategies_pick_the_first_key_their_way() {
    let (fill, used) = pool(Strategy::FillFirst, None);
    for _ in 0..3 {
        ask(&fill, request("m")).await;
    }
    assert_eq!(*used.lock().unwrap(), ["k1", "k1", "k1"]);

    let (rr, used) = pool(Strategy::RoundRobin, None);
    for _ in 0..4 {
        ask(&rr, request("m")).await;
    }
    assert_eq!(*used.lock().unwrap(), ["k1", "k2", "k3", "k1"]);

    // Least used: k1 fails (rate limited, benched), so k2 and k3 share.
    let (least, used) = pool(Strategy::LeastUsed, Some(0));
    for _ in 0..4 {
        ask(&least, request("m")).await;
    }
    assert_eq!(*used.lock().unwrap(), ["k1", "k2", "k3", "k2", "k3"]);

    assert_eq!(Strategy::parse("round-robin"), Some(Strategy::RoundRobin));
    assert_eq!(Strategy::parse("least_used"), Some(Strategy::LeastUsed));
    assert_eq!(Strategy::parse("random"), None);
}

#[tokio::test]
async fn the_limits_a_response_reports_are_kept_for_usage() {
    let (url, _) = server(vec![(
        "/chat/completions",
        200,
        chat_stream("ok"),
        vec![
            ("x-ratelimit-limit-requests", "500"),
            ("x-ratelimit-remaining-requests", "498"),
            ("x-ratelimit-reset-requests", "2m0s"),
            ("set-cookie", "session=secret"),
        ],
    )]);
    let target = Target::new(custom(), "m", Some(&url)).with_custom(Some(CustomWire {
        name: "limits-test".into(),
        mode: Some(ApiMode::ChatCompletions),
        streaming: true,
        ..Default::default()
    }));
    let provider = build(&target, "").unwrap();
    ask(provider.as_ref(), request("m")).await;
    let snap = casper_providers::ratelimit::last("limits-test").unwrap();
    assert_eq!(snap.headers["x-ratelimit-remaining-requests"], "498");
    assert!(!snap.headers.contains_key("set-cookie"));
    let lines = casper_providers::ratelimit::describe(&snap, snap.seen_at);
    assert_eq!(lines, ["requests: 498 of 500 left, resets in 2m"]);
}

#[tokio::test]
async fn an_openrouter_key_is_minted_through_pkce() {
    let (url, seen) = server(vec![(
        "/api/v1/auth/keys",
        200,
        serde_json::json!({"key": "sk-or-v1-minted"}).to_string(),
        vec![],
    )]);
    let opened: Arc<Mutex<Option<(String, String)>>> = Arc::default();
    let note = opened.clone();
    let notify = Arc::new(move |n: casper_providers::oauth::Notice| {
        if let casper_providers::oauth::Notice::Browser { url, redirect } = n {
            *note.lock().unwrap() = Some((url, redirect));
        }
    });
    let login =
        casper_providers::oauth::OpenRouterLogin::for_base(&format!("{url}/api/v1"), notify);
    assert_eq!(login.auth_url, format!("{url}/auth"));
    let flow = tokio::spawn(casper_providers::oauth::openrouter_key(login));
    // The "browser": wait for the address, then come back with a code.
    let (auth, redirect) = loop {
        if let Some(found) = opened.lock().unwrap().clone() {
            break found;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    let auth = reqwest::Url::parse(&auth).unwrap();
    let params: HashMap<String, String> = auth.query_pairs().into_owned().collect();
    assert_eq!(params["code_challenge_method"], "S256");
    assert_eq!(params["callback_url"], redirect);
    let client = reqwest::Client::new();
    // Another path on the loopback port is not the callback.
    let port_base = redirect.rsplit_once("/callback/").unwrap().0.to_string();
    let wrong = client
        .get(format!("{port_base}/callback/not-the-nonce?code=evil"))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status().as_u16(), 404);
    let ok = client
        .get(format!("{redirect}?code=good-code"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status().as_u16(), 200);
    let key = flow.await.unwrap().unwrap();
    assert_eq!(key.expose(), "sk-or-v1-minted");
    let seen = seen.lock().unwrap();
    let exchange = &seen[0].body;
    assert_eq!(exchange["code"], "good-code");
    let verifier = exchange["code_verifier"].as_str().unwrap();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()));
    assert_eq!(params["code_challenge"], challenge);
}
