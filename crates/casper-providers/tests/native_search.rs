//! The provider's own web search (`web_search_native`): which targets offer
//! it, what goes on the wire (the server tool added, Casper's `web_search`
//! left out, nothing for side requests without tools or the wrap-up), and
//! replies with server-side search blocks read as plain text. Local fake
//! servers only.

mod common;

use casper_core::{CompletionRequest, Message, Provider, ToolSpec};
use casper_providers::{Anthropic, ProviderId, Responses, Target, native_search_support};
use common::{Reply, serve};
use serde_json::json;

fn tool(name: &str) -> ToolSpec {
    ToolSpec {
        name: name.into(),
        description: format!("the {name} tool"),
        parameters: json!({"type": "object", "properties": {}}),
        needs_approval: false,
    }
}

fn with_tools(model: &str) -> CompletionRequest {
    let mut request = CompletionRequest::new(model, vec![Message::user("what is new in Rust?")]);
    request.tools = vec![tool("read_file"), tool("web_search")];
    request
}

async fn ask(provider: &dyn Provider, request: CompletionRequest) -> casper_core::Completion {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    provider.complete(request, tx).await.unwrap()
}

fn tool_names(body: &serde_json::Value) -> Vec<String> {
    body["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|t| {
            t["name"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| format!("<{}>", t["type"].as_str().unwrap_or("")))
        })
        .collect()
}

#[test]
fn only_the_providers_own_apis_offer_it_and_only_when_asked() {
    let anthropic = Target::new(ProviderId::Anthropic, "claude-sonnet-5", None);
    assert!(
        native_search_support(&anthropic)
            .unwrap()
            .contains("Anthropic")
    );
    // Off by default: nothing changes on the wire.
    let wire = anthropic.wire("k");
    assert!(wire.server_tools.is_empty() && wire.hidden_tools.is_empty());
    let wire = anthropic.clone().with_native_search(true).wire("k");
    assert_eq!(wire.server_tools[0]["type"], "web_search_20250305");
    assert_eq!(wire.server_tools[0]["max_uses"], 5);
    assert_eq!(wire.hidden_tools, vec!["web_search".to_string()]);

    let codex = Target::new(ProviderId::parse("openai-codex").unwrap(), "gpt-5.5", None);
    assert_eq!(codex.mode(), casper_providers::ApiMode::Responses);
    assert!(native_search_support(&codex).unwrap().contains("OpenAI"));
    assert_eq!(
        codex.with_native_search(true).wire("k").server_tools[0],
        json!({"type": "web_search"})
    );

    // Elsewhere: another endpoint of the same API, OpenRouter (its plugin
    // searches on every request), OpenAI's chat completions, a local server.
    for other in [
        Target::new(ProviderId::OpenAiCompatible, "gpt-5.5", None),
        Target::new(
            ProviderId::Anthropic,
            "claude-sonnet-5",
            Some("http://127.0.0.1:9"),
        ),
        Target::new(ProviderId::OpenRouter, "openai/gpt-5.5", None),
        Target::new(
            ProviderId::OpenAiCompatible,
            "gpt-5.5",
            Some("http://127.0.0.1:9/v1"),
        ),
    ] {
        assert!(native_search_support(&other).is_err(), "{other:?}");
        let wire = other.with_native_search(true).wire("k");
        assert!(wire.server_tools.is_empty() && wire.hidden_tools.is_empty());
    }
}

#[tokio::test]
async fn anthropic_gets_its_search_tool_and_reads_search_replies_as_text() {
    // Server-side search blocks around the answer, as Anthropic streams them.
    let (url, log) = serve(|_| {
        Reply::sse(&[
            json!({"type":"message_start","message":{"usage":{"input_tokens":3}}}),
            json!({"type":"content_block_start","index":0,"content_block":{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{}}}),
            json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"query\":\"rust\"}"}}),
            json!({"type":"content_block_stop","index":0}),
            json!({"type":"content_block_start","index":1,"content_block":{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[{"type":"web_search_result","url":"https://blog.rust-lang.org/","title":"Rust Blog","encrypted_content":"abc"}]}}),
            json!({"type":"content_block_stop","index":1}),
            json!({"type":"content_block_start","index":2,"content_block":{"type":"text","text":"","citations":[]}}),
            json!({"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"Rust 2.0 is out."}}),
            json!({"type":"content_block_delta","index":2,"delta":{"type":"citations_delta","citation":{"type":"web_search_result_location","url":"https://blog.rust-lang.org/"}}}),
            json!({"type":"content_block_stop","index":2}),
            json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}),
        ])
    });
    let wire = Target::new(ProviderId::Anthropic, "claude-sonnet-5", None)
        .with_native_search(true)
        .wire("k");
    // Anthropic's wire, a local endpoint.
    let provider = Anthropic::new(url, "k").with_wire(wire);
    let out = ask(&provider, with_tools("claude-sonnet-5")).await;
    assert_eq!(out.message.content, "Rust 2.0 is out.");
    assert!(
        out.message.tool_calls.is_empty(),
        "nothing for Casper to run"
    );
    let body = log.lock().unwrap()[0].json();
    assert_eq!(
        tool_names(&body),
        vec!["read_file".to_string(), "web_search".to_string()]
    );
    assert_eq!(body["tools"][1]["type"], "web_search_20250305");
    assert!(
        body["tools"][0].get("type").is_none(),
        "read_file stays a function tool"
    );

    // A side request without tools never searches.
    let side = CompletionRequest::new("claude-sonnet-5", vec![Message::user("title this")]);
    ask(&provider, side).await;
    let body = log.lock().unwrap()[1].json();
    assert!(tool_names(&body).is_empty(), "{body}");

    // The wrap-up at the end of a turn's budget: no search either.
    let mut wrap = with_tools("claude-sonnet-5");
    wrap.no_tools = true;
    ask(&provider, wrap).await;
    let body = log.lock().unwrap()[2].json();
    assert_eq!(tool_names(&body), vec!["read_file".to_string()]);
}

#[tokio::test]
async fn responses_get_web_search_and_ignore_the_search_items() {
    let (url, log) = serve(|_| {
        Reply::sse(&[
            json!({"type":"response.output_item.added","output_index":0,"item":{"type":"web_search_call","id":"ws_1","status":"in_progress"}}),
            json!({"type":"response.web_search_call.completed","output_index":0,"item_id":"ws_1"}),
            json!({"type":"response.output_item.done","output_index":0,"item":{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"rust"}}}),
            json!({"type":"response.output_item.added","output_index":1,"item":{"type":"message","id":"msg_1","role":"assistant","content":[]}}),
            json!({"type":"response.output_text.delta","output_index":1,"item_id":"msg_1","delta":"Rust 2.0 is out."}),
            json!({"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":3,"output_tokens":5}}}),
        ])
    });
    let codex = ProviderId::parse("openai-codex").unwrap();
    let wire = Target::new(codex, "gpt-5.5", None)
        .with_native_search(true)
        .wire("k");
    let provider = Responses::new(url, "k").with_wire(wire);
    let out = ask(&provider, with_tools("gpt-5.5")).await;
    assert_eq!(out.message.content, "Rust 2.0 is out.");
    assert!(out.message.tool_calls.is_empty());
    let body = log.lock().unwrap()[0].json();
    assert_eq!(
        tool_names(&body),
        vec!["read_file".to_string(), "<web_search>".to_string()]
    );
    // Off: Casper's own tool, no server tool.
    let plain = Target::new(codex, "gpt-5.5", None).wire("k");
    let (url, log) = serve(|_| common::responses_ok("ok"));
    let provider = Responses::new(url, "k").with_wire(plain);
    ask(&provider, with_tools("gpt-5.5")).await;
    let body = log.lock().unwrap()[0].json();
    assert_eq!(
        tool_names(&body),
        vec!["read_file".to_string(), "web_search".to_string()]
    );
}
