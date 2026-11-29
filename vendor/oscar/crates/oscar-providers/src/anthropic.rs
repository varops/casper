//! Anthropic Messages API: `POST {base}/v1/messages`, streamed.
//!
//! - Prompt caching: with `request.cache`, the system prompt (which covers
//!   the tools before it) and the last three messages carry `cache_control`
//!   breakpoints, four in all, the API's maximum. The stable prefix is read
//!   from the cache on the next request; the rolling breakpoints keep the
//!   growing conversation cached as it moves.
//! - Thinking: thinking blocks (and redacted ones) come back with a
//!   signature. They are kept on the assistant message (`provider_items`,
//!   api `anthropic`) in the order the response produced them and sent back
//!   verbatim on later requests to the same endpoint and model, which tool
//!   use with thinking requires. Thinking text streams as reasoning.
//! - Reasoning effort maps to `thinking` (adaptive with `output_config.effort`
//!   on newer Claude models, a token budget on older ones); other models on
//!   Anthropic-compatible endpoints get nothing.

use crate::affinity::{Affinity, fnv1a};
use crate::limits::{Claude, Thinking, thinking_budget};
use crate::sse::each_event;
use crate::wire::{AuthStyle, Wire};
use async_trait::async_trait;
use oscar_core::{
    Completion, CompletionRequest, Delta, DeltaSink, Message, Provider, ProviderError,
    ProviderItems, ReasoningEffort, Role, Secret, StopReason, ToolCall, Usage,
};
use serde_json::{Map, Value, json};

/// `ProviderItems::api` for the thinking blocks this adapter keeps.
pub const API: &str = "anthropic";

/// Breakpoints on the most recent messages (one more goes on the system
/// prompt).
const MESSAGE_BREAKPOINTS: usize = 3;

pub struct Anthropic {
    base: String,
    key: Secret,
    version: String,
    http: reqwest::Client,
    label: String,
    affinity: Option<Affinity>,
    wire: Wire,
}

impl Anthropic {
    pub fn new(base: impl Into<String>, key: impl Into<String>) -> Self {
        let base = base.into().trim_end_matches('/').to_string();
        Self {
            // The provider's own connect limit, when it has one.
            http: crate::http::client_for(&base),
            base,
            key: Secret::new(key),
            version: "2023-06-01".to_string(),
            label: "anthropic".to_string(),
            affinity: None,
            wire: Wire::default(),
        }
    }

    /// Per-provider headers, query and auth style (some Anthropic-compatible
    /// endpoints want a bearer token instead of `x-api-key`).
    pub fn with_wire(mut self, wire: Wire) -> Self {
        self.wire = wire;
        self
    }

    /// Name used in errors (e.g. `opencode-go` for its Anthropic-routed models).
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// Send a per-conversation affinity header with every request.
    pub fn with_affinity(mut self, affinity: Affinity) -> Self {
        self.affinity = Some(affinity);
        self
    }

    /// Opaque, stable id of this endpoint, stamped on the thinking it
    /// returns: signatures are only valid where they were made.
    fn issuer(&self) -> String {
        format!("{:016x}", fnv1a(self.base.as_bytes()))
    }
}

#[async_trait]
impl Provider for Anthropic {
    fn name(&self) -> &str {
        "anthropic"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let issuer = self.issuer();
        // The provider's own web search, in place of Oscar's tool.
        let mut request = request;
        let server_tools = self.wire.wants_server_tools(&request);
        self.wire.hide_tools(&mut request);
        let mut body = request_body(&request, &issuer);
        if server_tools {
            self.wire.extend_tools(&mut body);
        }
        // Configured extra fields (a custom provider's `extra_body`) and,
        // when asked for, fast mode.
        self.wire.extend_body(&mut body);
        self.wire.extend_fast(&mut body, request.priority);

        let mut post = self
            .wire
            .apply(
                self.http.post(format!("{}/v1/messages", self.base)),
                self.key.expose(),
                AuthStyle::XApiKey,
            )
            .header("anthropic-version", &self.version);
        if let Some(a) = &self.affinity {
            post = post.header(a.header(), a.value(request.conversation.as_deref()));
        }
        post = self.wire.fast_headers(post, request.priority);
        let limits = crate::http::limits(&self.base);
        let response = crate::http::send(&self.label, post.json(&body), limits).await?;

        if !response.status().is_success() {
            return Err(crate::http::error_response(&self.label, response, 500).await);
        }

        // Each event is taken as it arrives, so text streams to the sink
        // while the model writes.
        let mut acc = Accum::default();
        each_event(response, &self.label, limits, |event| {
            if let Ok(value) = serde_json::from_str::<Value>(&event.data) {
                acc.ingest(&value, &sink);
            }
            std::ops::ControlFlow::Continue(())
        })
        .await?;
        if let Some(message) = acc.error.take() {
            return Err(ProviderError::Api {
                provider: self.label.clone(),
                message: oscar_core::redact(&message).chars().take(500).collect(),
            });
        }
        Ok(acc.finish(issuer, &request.model))
    }
}

/// The request body for `request`. `issuer` is this endpoint's id: only
/// thinking minted here, by the same model, is sent back.
pub fn request_body(request: &CompletionRequest, issuer: &str) -> Value {
    let system: String = request
        .messages
        .iter()
        .filter(|m| m.role == Role::System)
        .map(|m| m.content.clone())
        .collect::<Vec<_>>()
        .join("\n\n");
    let mut messages = to_anthropic_messages(&request.messages, issuer, &request.model);
    let mut tools: Vec<Value> = request
        .tools
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "input_schema": t.parameters,
            })
        })
        .collect();

    let mut body = Map::new();
    body.insert("model".into(), json!(request.model));
    body.insert("max_tokens".into(), json!(request.max_tokens));
    if request.cache {
        // The system prompt covers the tools before it; without one, the
        // last tool takes the breakpoint.
        if system.is_empty()
            && let Some(last) = tools.last_mut()
        {
            last["cache_control"] = ephemeral(request.cache_ttl);
        }
        mark_recent(&mut messages, MESSAGE_BREAKPOINTS, request.cache_ttl);
    }
    if request.cache && !system.is_empty() {
        body.insert(
            "system".into(),
            json!([{"type": "text", "text": system, "cache_control": ephemeral(request.cache_ttl)}]),
        );
    } else {
        body.insert("system".into(), json!(system));
    }
    body.insert("messages".into(), Value::Array(messages));
    if request.no_tools && !tools.is_empty() {
        body.insert("tool_choice".into(), json!({"type": "none"}));
    }
    body.insert("tools".into(), Value::Array(tools));
    body.insert("stream".into(), json!(true));

    let claude = Claude::parse(&request.model);
    let thinking = thinking_fields(request, claude, &mut body);
    let sampling = claude.is_none_or(|c| c.sampling());
    if sampling && !thinking {
        body.insert("temperature".into(), json!(request.temperature));
    }
    Value::Object(body)
}

/// A cache breakpoint: five minutes (the API's default, sent without a
/// `ttl`) or an hour. Every breakpoint of a request gets the same one, so
/// the API's rule that longer entries come first always holds.
pub(crate) fn ephemeral(ttl: oscar_core::CacheTtl) -> Value {
    match ttl {
        oscar_core::CacheTtl::Short => json!({"type": "ephemeral"}),
        oscar_core::CacheTtl::Long => json!({"type": "ephemeral", "ttl": "1h"}),
    }
}

/// Put a `cache_control` breakpoint on the last block of each of the last
/// `count` messages that can carry one (not on thinking, not on empty text).
fn mark_recent(messages: &mut [Value], count: usize, ttl: oscar_core::CacheTtl) {
    let mut left = count;
    for message in messages.iter_mut().rev() {
        if left == 0 {
            break;
        }
        let content = &mut message["content"];
        if let Value::String(text) = content {
            if text.is_empty() {
                continue;
            }
            *content = json!([{"type": "text", "text": text}]);
        }
        let Some(last) = content.as_array_mut().and_then(|blocks| blocks.last_mut()) else {
            continue;
        };
        let markable = match last.get("type").and_then(Value::as_str) {
            Some("thinking" | "redacted_thinking") => false,
            Some("text") => last
                .get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| !t.is_empty()),
            _ => true,
        };
        if markable {
            last["cache_control"] = ephemeral(ttl);
            left -= 1;
        }
    }
}

/// Add `thinking` / `output_config` for the reasoning effort. Returns
/// whether thinking is on (sampling parameters must then be left out).
fn thinking_fields(
    request: &CompletionRequest,
    claude: Option<Claude>,
    body: &mut Map<String, Value>,
) -> bool {
    let (Some(effort), Some(claude)) = (request.reasoning, claude) else {
        return false;
    };
    match claude.thinking() {
        Thinking::None => false,
        Thinking::Adaptive {
            can_disable,
            xhigh,
            display,
        } => {
            if effort == ReasoningEffort::None {
                if can_disable {
                    body.insert("thinking".into(), json!({"type": "disabled"}));
                    return false;
                }
                // Thinking stays on; this is as little as it goes.
                body.insert("output_config".into(), json!({"effort": "low"}));
                return true;
            }
            let level = crate::limits::adaptive_effort(effort, xhigh);
            let mut thinking = json!({"type": "adaptive"});
            if display {
                thinking["display"] = json!("summarized");
            }
            body.insert("thinking".into(), thinking);
            body.insert("output_config".into(), json!({"effort": level}));
            true
        }
        Thinking::Budget => {
            // Older models require the last assistant message of a tool round
            // to start with its thinking; when it was dropped (after a
            // compaction), this one request goes without.
            if in_tool_round_without_thinking(&request.messages) {
                return false;
            }
            match thinking_budget(effort, request.max_tokens) {
                Some(budget) => {
                    body.insert(
                        "thinking".into(),
                        json!({"type": "enabled", "budget_tokens": budget}),
                    );
                    true
                }
                None => false,
            }
        }
    }
}

/// The conversation ends in a tool round (results after the last assistant
/// message) whose assistant message carries no thinking.
fn in_tool_round_without_thinking(messages: &[Message]) -> bool {
    let Some(last) = messages.iter().rposition(|m| m.role == Role::Assistant) else {
        return false;
    };
    let round = messages[last + 1..].iter().any(|m| m.role == Role::Tool);
    let thought = messages[last]
        .provider_items
        .as_ref()
        .is_some_and(|p| p.api == API && p.items.iter().any(is_thinking));
    round && !thought
}

fn is_thinking(item: &Value) -> bool {
    matches!(
        item.get("type").and_then(Value::as_str),
        Some("thinking" | "redacted_thinking")
    )
}

#[derive(Default)]
struct Accum {
    text: String,
    /// index -> block, in the order they arrive.
    blocks: std::collections::BTreeMap<u64, Block>,
    stop: Option<String>,
    usage: Usage,
    error: Option<String>,
}

enum Block {
    Text(String),
    Tool {
        id: String,
        name: String,
        json: String,
    },
    Thinking {
        text: String,
        signature: String,
    },
    Redacted(String),
}

impl Accum {
    fn ingest(&mut self, value: &Value, sink: &DeltaSink) {
        match value.get("type").and_then(Value::as_str) {
            Some("message_start") => {
                if let Some(u) = value.pointer("/message/usage") {
                    self.read_usage(u);
                }
            }
            Some("content_block_start") => {
                let index = value.get("index").and_then(Value::as_u64).unwrap_or(0);
                let Some(block) = value.get("content_block") else {
                    return;
                };
                let text = |k: &str| {
                    block
                        .get(k)
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                };
                let fresh = match block.get("type").and_then(Value::as_str) {
                    Some("tool_use") => Block::Tool {
                        id: text("id"),
                        name: text("name"),
                        json: String::new(),
                    },
                    Some("thinking") => {
                        let thinking = text("thinking");
                        if !thinking.is_empty() {
                            let _ = sink.send(Delta::Reasoning(thinking.clone()));
                        }
                        Block::Thinking {
                            text: thinking,
                            signature: text("signature"),
                        }
                    }
                    Some("redacted_thinking") => Block::Redacted(text("data")),
                    Some("text") => {
                        let start = text("text");
                        if !start.is_empty() {
                            self.text.push_str(&start);
                            let _ = sink.send(Delta::Text(start.clone()));
                        }
                        Block::Text(start)
                    }
                    _ => return,
                };
                self.blocks.insert(index, fresh);
            }
            Some("content_block_delta") => {
                let index = value.get("index").and_then(Value::as_u64).unwrap_or(0);
                let Some(delta) = value.get("delta") else {
                    return;
                };
                let field = |k: &str| delta.get(k).and_then(Value::as_str);
                match (
                    delta.get("type").and_then(Value::as_str),
                    self.blocks.get_mut(&index),
                ) {
                    (Some("text_delta"), block) => {
                        if let Some(t) = field("text") {
                            self.text.push_str(t);
                            let _ = sink.send(Delta::Text(t.to_string()));
                            match block {
                                Some(Block::Text(text)) => text.push_str(t),
                                None => {
                                    self.blocks.insert(index, Block::Text(t.to_string()));
                                }
                                _ => {}
                            }
                        }
                    }
                    (Some("input_json_delta"), Some(Block::Tool { json, .. })) => {
                        if let Some(partial) = field("partial_json") {
                            json.push_str(partial);
                        }
                    }
                    (Some("thinking_delta"), Some(Block::Thinking { text, .. })) => {
                        if let Some(t) = field("thinking") {
                            text.push_str(t);
                            let _ = sink.send(Delta::Reasoning(t.to_string()));
                        }
                    }
                    (Some("signature_delta"), Some(Block::Thinking { signature, .. })) => {
                        if let Some(s) = field("signature") {
                            signature.push_str(s);
                        }
                    }
                    _ => {}
                }
            }
            Some("message_delta") => {
                if let Some(reason) = value.pointer("/delta/stop_reason").and_then(Value::as_str) {
                    self.stop = Some(reason.to_string());
                }
                if let Some(u) = value.get("usage") {
                    self.read_usage(u);
                }
            }
            Some("error") => {
                let error = value.get("error").unwrap_or(value);
                let kind = error.get("type").and_then(Value::as_str).unwrap_or("error");
                let message = error.get("message").and_then(Value::as_str).unwrap_or("");
                self.error = Some(format!("{kind}: {message}"));
            }
            _ => {}
        }
    }

    /// Usage arrives in `message_start` and (final counts) `message_delta`.
    /// `prompt_tokens` counts every input token: the API reports cache reads
    /// and writes apart from `input_tokens`.
    fn read_usage(&mut self, u: &Value) {
        let n = |k: &str| u.get(k).and_then(Value::as_u64);
        let input = n("input_tokens");
        let read = n("cache_read_input_tokens");
        let written = n("cache_creation_input_tokens");
        if input.is_some() || read.is_some() || written.is_some() {
            let read = read.unwrap_or(self.usage.cached_tokens);
            let written = written.unwrap_or(self.usage.cache_write_tokens);
            let input = input.unwrap_or_else(|| {
                self.usage
                    .prompt_tokens
                    .saturating_sub(self.usage.cached_tokens + self.usage.cache_write_tokens)
            });
            self.usage.prompt_tokens = input + read + written;
            self.usage.cached_tokens = read;
            self.usage.cache_write_tokens = written;
        }
        if let Some(out) = n("output_tokens") {
            self.usage.completion_tokens = out;
        }
    }

    fn finish(self, issuer: String, model: &str) -> Completion {
        let mut calls = Vec::new();
        let mut order = Vec::new();
        let mut thought = false;
        for block in self.blocks.into_values() {
            match block {
                Block::Text(text) => {
                    if !text.is_empty() {
                        order.push(json!({"ref": "text", "chars": text.chars().count()}));
                    }
                }
                Block::Tool { id, name, json } => {
                    order.push(json!({"ref": "tool_use", "id": id}));
                    let arguments = if json.trim().is_empty() {
                        json!({})
                    } else {
                        // Unparseable (cut off at the limit): `Null`, so the
                        // loop knows not to run it.
                        serde_json::from_str(&json).unwrap_or(Value::Null)
                    };
                    calls.push(ToolCall {
                        id,
                        name,
                        arguments,
                    });
                }
                Block::Thinking { text, signature } => {
                    thought = true;
                    order.push(
                        json!({"type": "thinking", "thinking": text, "signature": signature}),
                    );
                }
                Block::Redacted(data) => {
                    thought = true;
                    order.push(json!({"type": "redacted_thinking", "data": data}));
                }
            }
        }
        let stop = match self.stop.as_deref() {
            Some("max_tokens") => StopReason::MaxTokens,
            Some("tool_use") => StopReason::ToolUse,
            Some("stop_sequence") => StopReason::StopSequence,
            _ if !calls.is_empty() => StopReason::ToolUse,
            Some("end_turn") | None => StopReason::EndTurn,
            Some(_) => StopReason::Unknown,
        };
        let items = thought.then(|| ProviderItems {
            api: API.into(),
            issuer,
            model: model.into(),
            items: order,
        });
        Completion {
            message: Message::assistant(self.text, calls).with_provider_items(items),
            usage: self.usage,
            stop,
        }
    }
}

/// A base64 image content block.
fn image_block(image: &oscar_core::ImagePart) -> Value {
    json!({
        "type": "image",
        "source": {"type": "base64", "media_type": image.mime, "data": image.data},
    })
}

/// Text plus image blocks, or the plain string when there are no images.
/// Empty text blocks are refused by the API, so none is sent.
fn blocks(text: &str, images: &[oscar_core::ImagePart], images_first: bool) -> Value {
    if images.is_empty() {
        return json!(text);
    }
    let mut content: Vec<Value> = images.iter().map(image_block).collect();
    if !text.is_empty() {
        let text = json!({"type": "text", "text": text});
        if images_first {
            content.push(text);
        } else {
            content.insert(0, text);
        }
    }
    Value::Array(content)
}

/// An assistant message's content blocks. With thinking minted by this
/// endpoint and model, the blocks go back in the order the response gave
/// them (thinking verbatim, text split as it came); otherwise text, then
/// the calls.
fn assistant_content(m: &Message, issuer: &str, model: &str) -> Vec<Value> {
    let tool_use = |call: &ToolCall| {
        let input = match &call.arguments {
            Value::Object(_) => call.arguments.clone(),
            _ => json!({}),
        };
        json!({"type": "tool_use", "id": call.id, "name": call.name, "input": input})
    };
    let replay = m
        .provider_items
        .as_ref()
        .filter(|p| p.api == API && p.issuer == issuer && p.model == model)
        .map(|p| p.items.as_slice())
        .unwrap_or_default();
    let mut content: Vec<Value> = Vec::new();
    if !replay.is_empty() {
        let lengths: Vec<usize> = replay
            .iter()
            .filter(|i| i.get("ref").and_then(Value::as_str) == Some("text"))
            .filter_map(|i| i.get("chars").and_then(Value::as_u64))
            .map(|n| n as usize)
            .collect();
        // The text as it came, block by block, when it is still the text
        // that came (a joined continuation is not).
        let split = lengths.iter().sum::<usize>() == m.content.chars().count();
        let mut chars = m.content.chars();
        let mut text_sent = m.content.is_empty();
        let mut sent = vec![false; m.tool_calls.len()];
        for item in replay {
            match item.get("ref").and_then(Value::as_str) {
                Some("text") if split => {
                    let n = item.get("chars").and_then(Value::as_u64).unwrap_or(0) as usize;
                    let piece: String = chars.by_ref().take(n).collect();
                    if !piece.is_empty() {
                        content.push(json!({"type": "text", "text": piece}));
                    }
                    text_sent = true;
                }
                Some("text") if !text_sent => {
                    content.push(json!({"type": "text", "text": m.content}));
                    text_sent = true;
                }
                Some("tool_use") => {
                    let id = item.get("id").and_then(Value::as_str);
                    if let Some(i) = m.tool_calls.iter().position(|c| Some(c.id.as_str()) == id)
                        && !sent[i]
                    {
                        content.push(tool_use(&m.tool_calls[i]));
                        sent[i] = true;
                    }
                }
                Some(_) => {}
                None if is_thinking(item) => content.push(item.clone()),
                None => {}
            }
        }
        if !text_sent {
            content.push(json!({"type": "text", "text": m.content}));
        }
        for (call, done) in m.tool_calls.iter().zip(sent) {
            if !done {
                content.push(tool_use(call));
            }
        }
        return content;
    }
    if !m.content.is_empty() {
        content.push(json!({"type": "text", "text": m.content}));
    }
    content.extend(m.tool_calls.iter().map(tool_use));
    content
}

fn to_anthropic_messages(messages: &[Message], issuer: &str, model: &str) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for m in messages {
        match m.role {
            Role::System => {}
            // Images before the question, as the API guide recommends.
            Role::User => {
                out.push(json!({"role": "user", "content": blocks(&m.content, &m.images, true)}))
            }
            Role::Assistant => out.push(json!({
                "role": "assistant",
                "content": assistant_content(m, issuer, model),
            })),
            // A tool result may carry image blocks itself.
            Role::Tool => out.push(json!({
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": m.tool_call_id.clone().unwrap_or_default(),
                    "content": blocks(&m.content, &m.images, false),
                }],
            })),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(model: &str, messages: Vec<Message>) -> CompletionRequest {
        let mut r = CompletionRequest::new(model, messages);
        r.tools = vec![oscar_core::ToolSpec {
            name: "bash".into(),
            description: "run".into(),
            parameters: json!({"type": "object"}),
            needs_approval: false,
        }];
        r
    }

    fn breakpoints(body: &Value) -> usize {
        body.to_string().matches("cache_control").count()
    }

    #[test]
    fn the_system_prompt_and_the_last_three_messages_are_cached() {
        let mut messages = vec![Message::system("you are oscar")];
        for i in 0..5 {
            messages.push(Message::user(format!("q{i}")));
            messages.push(Message::assistant(format!("a{i}"), Vec::new()));
        }
        let body = request_body(&request("claude-sonnet-4-5", messages.clone()), "x");
        assert_eq!(breakpoints(&body), 4);
        assert_eq!(body["system"][0]["cache_control"]["type"], "ephemeral");
        let wire = body["messages"].as_array().unwrap();
        assert!(wire[wire.len() - 1]["content"][0]["cache_control"].is_object());
        assert!(wire[wire.len() - 3]["content"][0]["cache_control"].is_object());
        assert!(
            wire[wire.len() - 4]["content"].is_string(),
            "older messages stay plain"
        );

        let mut off = request("claude-sonnet-4-5", messages);
        off.cache = false;
        let body = request_body(&off, "x");
        assert_eq!(breakpoints(&body), 0);
        assert_eq!(body["system"], "you are oscar");
    }

    #[test]
    fn reasoning_maps_to_the_thinking_each_generation_takes() {
        let msgs = || vec![Message::user("hi")];
        let mut r = request("claude-sonnet-4-5-20250929", msgs());
        r.reasoning = Some(ReasoningEffort::High);
        r.max_tokens = 64_000;
        let body = request_body(&r, "x");
        assert_eq!(
            body["thinking"],
            json!({"type": "enabled", "budget_tokens": 16_000})
        );
        assert!(
            body.get("temperature").is_none(),
            "no sampling with thinking"
        );

        let mut r = request("claude-opus-5-5", msgs());
        r.reasoning = Some(ReasoningEffort::Xhigh);
        let body = request_body(&r, "x");
        assert_eq!(body["thinking"]["type"], "adaptive");
        assert_eq!(body["thinking"]["display"], "summarized");
        assert_eq!(body["output_config"]["effort"], "xhigh");
        assert!(body.get("temperature").is_none());

        let mut r = request("claude-opus-4-6", msgs());
        r.reasoning = Some(ReasoningEffort::Xhigh);
        let body = request_body(&r, "x");
        assert_eq!(body["output_config"]["effort"], "high", "no xhigh on 4.6");
        assert!(body["thinking"].get("display").is_none());

        let mut r = request("claude-opus-4-8", msgs());
        r.reasoning = Some(ReasoningEffort::None);
        assert_eq!(request_body(&r, "x")["thinking"]["type"], "disabled");
        let mut r = request("claude-opus-5-5", msgs());
        r.reasoning = Some(ReasoningEffort::None);
        let body = request_body(&r, "x");
        assert!(body.get("thinking").is_none(), "cannot be disabled");
        assert_eq!(body["output_config"]["effort"], "low");

        // Not a Claude model: nothing, and temperature as before.
        let mut r = request("MiniMax-M3", msgs());
        r.reasoning = Some(ReasoningEffort::High);
        let body = request_body(&r, "x");
        assert!(body.get("thinking").is_none() && body.get("output_config").is_none());
        assert_eq!(body["temperature"], 0.0);
        // No reasoning asked: no thinking, temperature where it is taken.
        let body = request_body(&request("claude-sonnet-4-5", msgs()), "x");
        assert!(body.get("thinking").is_none());
        assert_eq!(body["temperature"], 0.0);
        let body = request_body(&request("claude-opus-4-7", msgs()), "x");
        assert!(body.get("temperature").is_none(), "4.7 refuses sampling");
    }

    #[test]
    fn a_tool_round_without_its_thinking_goes_without_thinking() {
        let call = ToolCall {
            id: "t1".into(),
            name: "bash".into(),
            arguments: json!({}),
        };
        let mut r = request(
            "claude-sonnet-4-5",
            vec![
                Message::user("go"),
                Message::assistant("", vec![call]),
                Message::tool_result("t1", "ok"),
            ],
        );
        r.reasoning = Some(ReasoningEffort::Medium);
        assert!(request_body(&r, "x").get("thinking").is_none());
    }

    #[test]
    fn thinking_is_replayed_in_order_only_where_it_was_made() {
        let mut m = Message::assistant(
            "ab",
            vec![ToolCall {
                id: "t1".into(),
                name: "bash".into(),
                arguments: json!({"command": "ls"}),
            }],
        );
        m.provider_items = Some(ProviderItems {
            api: API.into(),
            issuer: "here".into(),
            model: "claude-opus-5-5".into(),
            items: vec![
                json!({"type": "thinking", "thinking": "", "signature": "sig"}),
                json!({"ref": "text", "chars": 1}),
                json!({"type": "redacted_thinking", "data": "zz"}),
                json!({"ref": "text", "chars": 1}),
                json!({"ref": "tool_use", "id": "t1"}),
            ],
        });
        let content = assistant_content(&m, "here", "claude-opus-5-5");
        let kinds: Vec<&str> = content
            .iter()
            .map(|b| b["type"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            ["thinking", "text", "redacted_thinking", "text", "tool_use"]
        );
        assert_eq!(content[0]["signature"], "sig");
        assert_eq!(content[1]["text"], "a");
        // Another endpoint or model: no thinking.
        let other = assistant_content(&m, "elsewhere", "claude-opus-5-5");
        assert_eq!(other.len(), 2);
        let other = assistant_content(&m, "here", "claude-sonnet-5-5");
        assert_eq!(other[0]["type"], "text");
    }

    #[test]
    fn a_stream_keeps_thinking_in_order_and_counts_cached_input() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut acc = Accum::default();
        for event in [
            json!({"type": "message_start", "message": {"usage": {"input_tokens": 10,
                "cache_read_input_tokens": 900, "cache_creation_input_tokens": 90}}}),
            json!({"type": "content_block_start", "index": 0,
                "content_block": {"type": "thinking", "thinking": "", "signature": ""}}),
            json!({"type": "content_block_delta", "index": 0,
                "delta": {"type": "thinking_delta", "thinking": "Let me look."}}),
            json!({"type": "content_block_delta", "index": 0,
                "delta": {"type": "signature_delta", "signature": "SIG"}}),
            json!({"type": "content_block_start", "index": 1,
                "content_block": {"type": "text", "text": ""}}),
            json!({"type": "content_block_delta", "index": 1,
                "delta": {"type": "text_delta", "text": "Reading."}}),
            json!({"type": "content_block_start", "index": 2,
                "content_block": {"type": "tool_use", "id": "t1", "name": "read_file"}}),
            json!({"type": "content_block_delta", "index": 2,
                "delta": {"type": "input_json_delta", "partial_json": "{\"path\": \"a\"}"}}),
            json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"},
                "usage": {"output_tokens": 42}}),
        ] {
            acc.ingest(&event, &tx);
        }
        let done = acc.finish("here".into(), "claude-opus-5-5");
        assert_eq!(done.stop, StopReason::ToolUse);
        assert_eq!(done.message.content, "Reading.");
        assert_eq!(done.message.tool_calls[0].arguments, json!({"path": "a"}));
        assert_eq!(done.usage.prompt_tokens, 1_000, "every input token");
        assert_eq!(done.usage.cached_tokens, 900);
        assert_eq!(done.usage.cache_write_tokens, 90);
        assert_eq!(done.usage.completion_tokens, 42);
        let items = done.message.provider_items.clone().unwrap();
        assert_eq!(items.api, API);
        assert_eq!(items.items[0]["signature"], "SIG");
        assert_eq!(items.items[0]["thinking"], "Let me look.");
        // Replayed to the same endpoint and model exactly as it came.
        let replay = assistant_content(&done.message, "here", "claude-opus-5-5");
        assert_eq!(replay[0]["type"], "thinking");
        assert_eq!(replay[1], json!({"type": "text", "text": "Reading."}));
        assert_eq!(replay[2]["type"], "tool_use");
        assert!(matches!(rx.try_recv(), Ok(Delta::Reasoning(t)) if t == "Let me look."));
        assert!(matches!(rx.try_recv(), Ok(Delta::Text(t)) if t == "Reading."));
    }

    #[test]
    fn a_tool_call_cut_off_at_the_limit_has_no_arguments() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut acc = Accum::default();
        acc.ingest(
            &json!({"type": "content_block_start", "index": 0,
                "content_block": {"type": "tool_use", "id": "t1", "name": "write_file"}}),
            &tx,
        );
        acc.ingest(
            &json!({"type": "content_block_delta", "index": 0,
                "delta": {"type": "input_json_delta", "partial_json": "{\"path\": \"a\", \"cont"}}),
            &tx,
        );
        acc.ingest(
            &json!({"type": "message_delta", "delta": {"stop_reason": "max_tokens"}}),
            &tx,
        );
        let done = acc.finish("x".into(), "m");
        assert_eq!(done.stop, StopReason::MaxTokens);
        assert_eq!(done.message.tool_calls[0].arguments, Value::Null);
    }

    #[test]
    fn no_tools_asks_for_none() {
        let mut r = request("claude-sonnet-4-5", vec![Message::user("hi")]);
        r.no_tools = true;
        assert_eq!(request_body(&r, "x")["tool_choice"]["type"], "none");
    }
}
