use crate::affinity::Affinity;
use crate::sse::each_event;
use crate::wire::{AuthStyle, Wire};
use async_trait::async_trait;
use oscar_core::{
    Completion, CompletionRequest, Delta, DeltaSink, Message, Provider, ProviderError,
    ProviderItems, ReasoningEffort, Role, Secret, StopReason, ToolCall, Usage,
};
use serde_json::{Value, json};

/// `ProviderItems::api` of what a chat-completions reply keeps to send
/// back: the reasoning the model streamed (`reasoning_content`, or
/// OpenRouter's `reasoning`) and what the provider attached to its tool
/// calls (Gemini's thought signatures). Thinking models (GLM, DeepSeek,
/// Kimi …) carry their plan in their reasoning from one step to the next;
/// without it they lose track and repeat what they just did.
pub const CHAT_REASONING: &str = oscar_core::CHAT_REASONING_API;

/// The longest reasoning kept with an assistant message (estimated
/// tokens, see [`reasoning_tokens`]). Longer is not kept at all: providers
/// ask for reasoning back whole or not at all, never cut.
const REASONING_KEPT: usize = 16_000;

/// About how many tokens `text` takes: a quarter of a token per ASCII
/// character, one per other character (Chinese, which GLM, Qwen and Kimi
/// often think in, is about a token a character).
fn reasoning_tokens(text: &str) -> usize {
    let (ascii, other) = text.chars().fold((0usize, 0usize), |(a, o), c| {
        if c.is_ascii() { (a + 1, o) } else { (a, o + 1) }
    });
    ascii.div_ceil(4) + other
}

/// Hosts whose chat endpoints refuse reasoning sent back in messages
/// (Mistral, Groq, Cerebras, SambaNova validate message fields strictly):
/// never sent there, as a custom provider may point at them.
const NO_REPLAY_HOSTS: &[&str] = &["mistral.ai", "groq.com", "cerebras.ai", "sambanova.ai"];

/// Models whose APIs want `reasoning_content` on every assistant message
/// once tools are in play (DeepSeek, Kimi/Moonshot, Xiaomi MiMo): one with
/// none stored (an older session, another model's reply) gets a space,
/// never an empty string (DeepSeek refuses that).
fn must_send(model: &str) -> bool {
    let model = model.to_ascii_lowercase();
    ["deepseek", "kimi", "moonshot", "mimo"]
        .iter()
        .any(|m| model.contains(m))
}

/// What a message with no reasoning stored carries for [`must_send`] models.
const NO_REASONING: &str = " ";

/// Whether reasoning may go back to the endpoint at `base`
/// (`OSCAR_REASONING_REPLAY=off` turns it off everywhere).
fn replays_to(base: &str) -> bool {
    if std::env::var("OSCAR_REASONING_REPLAY").is_ok_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "off" | "0" | "false" | "no"
        )
    }) {
        return false;
    }
    let host = reqwest::Url::parse(base)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default();
    !NO_REPLAY_HOSTS
        .iter()
        .any(|h| host == *h || host.ends_with(&format!(".{h}")))
}

/// Endpoints and models that refused requests with reasoning in them, by
/// how many times (refused with it, accepted without): at
/// [`REFUSALS_REMEMBERED`] (or at once when the refusal named it) it is not
/// sent there again in this process.
fn refused_reasoning() -> &'static std::sync::Mutex<std::collections::HashMap<String, u32>> {
    static REFUSED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, u32>>> =
        std::sync::OnceLock::new();
    REFUSED.get_or_init(Default::default)
}

/// Refusals, worded any way, after which reasoning is not sent again.
const REFUSALS_REMEMBERED: u32 = 2;

/// Whether the endpoint `issuer` refused reasoning for `model` (see
/// [`refused_reasoning`]).
fn refused_here(issuer: &str, model: &str) -> bool {
    refused_reasoning()
        .lock()
        .map(|r| r.get(&format!("{issuer}|{model}")).copied().unwrap_or(0) >= REFUSALS_REMEMBERED)
        .unwrap_or(false)
}

/// The message fields that carry reasoning back as text.
const REASONING_FIELDS: [&str; 2] = ["reasoning_content", "reasoning"];

/// OpenRouter's structured reasoning (text, summaries, encrypted blocks and
/// the signatures Gemini and Claude need back), sent back as it came.
const REASONING_DETAILS: &str = "reasoning_details";

/// Add one streamed `reasoning_details` entry to `details`. OpenRouter
/// streams them in fragments: consecutive text (or summary) pieces of one
/// block are joined, later pieces filling in a signature or id the first
/// left out; encrypted entries stay apart. Unjoined, a long thought would go
/// back as hundreds of one-word entries, which providers refuse.
fn add_reasoning_detail(details: &mut Vec<Value>, detail: &Value) {
    let Some(map) = detail.as_object() else {
        return;
    };
    let kind = map.get("type").and_then(Value::as_str).unwrap_or("");
    let text_key = match kind {
        "reasoning.text" => Some("text"),
        "reasoning.summary" => Some("summary"),
        _ => None,
    };
    if let (Some(key), Some(last)) = (text_key, details.last_mut())
        && last.get("type").and_then(Value::as_str) == Some(kind)
        && let Some(piece) = map.get(key).and_then(Value::as_str)
    {
        let joined = format!(
            "{}{piece}",
            last.get(key).and_then(Value::as_str).unwrap_or("")
        );
        last[key] = json!(joined);
        for fill in ["signature", "id", "format", "index"] {
            let empty = last.get(fill).is_none_or(|v| v.is_null() || v == "");
            if empty && let Some(v) = map.get(fill).filter(|v| !v.is_null() && *v != "") {
                last[fill] = v.clone();
            }
        }
        return;
    }
    details.push(detail.clone());
}

/// How a chat-completions endpoint takes a reasoning effort.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReasoningWire {
    /// It has no setting Oscar knows: the effort is not sent.
    #[default]
    None,
    /// OpenAI's top-level `reasoning_effort` (also Gemini's and Vertex's
    /// OpenAI-compatible endpoints).
    Effort,
    /// OpenRouter's `reasoning: {effort}` object.
    OpenRouter,
    /// Z.ai's `thinking` object: on (keeping earlier turns' thinking,
    /// `clear_thinking: false`, as Z.ai advises for agents) or off.
    Zai,
}

/// What `effort` becomes on a chat-completions endpoint that takes
/// reasoning `wire`'s way: `reasoning_effort` (`none`, `minimal`, `low`,
/// `medium`, `high`; `xhigh` and `max` go as `high`, the top every such
/// endpoint takes) or OpenRouter's object. `None` when nothing is sent.
pub fn chat_effort(wire: ReasoningWire, effort: ReasoningEffort) -> Option<Value> {
    let level = match effort {
        ReasoningEffort::Xhigh | ReasoningEffort::Max => "high",
        other => other.as_str(),
    };
    match wire {
        ReasoningWire::None => None,
        ReasoningWire::Zai => Some(match effort {
            ReasoningEffort::None => json!({"type": "disabled"}),
            _ => json!({"type": "enabled", "clear_thinking": false}),
        }),
        ReasoningWire::Effort => Some(json!(level)),
        ReasoningWire::OpenRouter => Some(match effort {
            ReasoningEffort::None => json!({"effort": "minimal", "exclude": true}),
            _ => json!({ "effort": level }),
        }),
    }
}

pub struct OpenAiCompat {
    base: String,
    key: Secret,
    http: reqwest::Client,
    label: String,
    affinity: Option<Affinity>,
    wire: Wire,
    reasoning: ReasoningWire,
    /// Anthropic models behind this endpoint take `cache_control` markers
    /// in content parts (OpenRouter).
    cache_markers: bool,
    /// Ask for a streamed reply (the default); off for servers that only
    /// answer whole (a custom provider with `streaming = false`).
    streaming: bool,
}

impl OpenAiCompat {
    pub fn new(base: impl Into<String>, key: impl Into<String>) -> Self {
        let base = base.into().trim_end_matches('/').to_string();
        Self {
            // The provider's own connect limit, when it has one.
            http: crate::http::client_for(&base),
            base,
            key: Secret::new(key),
            label: "openai".to_string(),
            affinity: None,
            wire: Wire::default(),
            reasoning: ReasoningWire::None,
            cache_markers: false,
            streaming: true,
        }
    }

    /// Stream replies (default), or ask for whole ones.
    pub fn with_streaming(mut self, on: bool) -> Self {
        self.streaming = on;
        self
    }

    /// How this endpoint takes a reasoning effort.
    pub fn with_reasoning_wire(mut self, reasoning: ReasoningWire) -> Self {
        self.reasoning = reasoning;
        self
    }

    /// Mark the cacheable prefix of requests to Anthropic models with
    /// `cache_control` (OpenRouter passes it on).
    pub fn with_cache_markers(mut self, on: bool) -> Self {
        self.cache_markers = on;
        self
    }

    /// Per-provider headers, query and auth style.
    pub fn with_wire(mut self, wire: Wire) -> Self {
        self.wire = wire;
        self
    }

    /// Name used in errors, so a failure says which provider it came from
    /// (`openrouter`, `opencode-go`) rather than "openai".
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// Send a per-conversation affinity header with every request.
    pub fn with_affinity(mut self, affinity: Affinity) -> Self {
        self.affinity = Some(affinity);
        self
    }
}

#[async_trait]
impl Provider for OpenAiCompat {
    fn name(&self) -> &str {
        "openai-compatible"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let issuer = self.issuer();
        let refusal_key = format!("{issuer}|{}", request.model);
        let replay = replays_to(&self.base)
            && refused_reasoning()
                .lock()
                .map(|r| r.get(&refusal_key).copied().unwrap_or(0) < REFUSALS_REMEMBERED)
                .unwrap_or(true);
        let body = self.body(&request, replay);
        let replayed = replays_reasoning(&body);
        // Kept only where it can go back (not for strict hosts, or with
        // replay off).
        let keeps = replays_to(&self.base);

        let url = format!("{}/chat/completions", self.base);
        let limits = crate::http::limits(&self.base);
        let post = |body: &Value| {
            let mut post =
                self.wire
                    .apply(self.http.post(&url), self.key.expose(), AuthStyle::Bearer);
            if let Some(a) = &self.affinity {
                post = post.header(a.header(), a.value(request.conversation.as_deref()));
            }
            self.wire.fast_headers(post, request.priority).json(body)
        };
        let mut response = crate::http::send(&self.label, post(&body), limits).await?;
        // A server that refuses the reasoning sent back (a strict one, a
        // model that wants none, a local server whose template chokes on it
        // with a 500): once more without it. Not sent there again once the
        // refusal named it, or after the second time it happened.
        if replayed
            && matches!(
                response.status(),
                reqwest::StatusCode::BAD_REQUEST
                    | reqwest::StatusCode::UNPROCESSABLE_ENTITY
                    | reqwest::StatusCode::INTERNAL_SERVER_ERROR
            )
        {
            let first = crate::http::error_response(&self.label, response, 500).await;
            let plain = self.body(&request, false);
            response = crate::http::send(&self.label, post(&plain), limits).await?;
            if response.status().is_success() {
                let named = first.to_string().to_ascii_lowercase().contains("reasoning");
                let count = refused_reasoning()
                    .lock()
                    .map(|mut refused| {
                        let count = refused.entry(refusal_key.clone()).or_insert(0);
                        *count = if named {
                            REFUSALS_REMEMBERED
                        } else {
                            *count + 1
                        };
                        *count
                    })
                    .unwrap_or(0);
                if count >= REFUSALS_REMEMBERED {
                    tracing::info!(
                        provider = %self.label,
                        model = %request.model,
                        "the endpoint refused reasoning_content in requests; not sent there again"
                    );
                }
            } else {
                tracing::debug!("the request failed with and without the reasoning: {first}");
            }
        }

        if !response.status().is_success() {
            return Err(crate::http::error_response(&self.label, response, 500).await);
        }

        if !self.streaming {
            // A whole reply: its message read as if it were one delta.
            let text = tokio::time::timeout(limits.request, response.text())
                .await
                .map_err(|_| ProviderError::Transport {
                    provider: self.label.clone(),
                    message: "timed out reading the reply (request_timeout)".into(),
                })?
                .map_err(|e| ProviderError::Transport {
                    provider: self.label.clone(),
                    message: e.to_string(),
                })?;
            let value: Value = serde_json::from_str(&text).map_err(|e| ProviderError::Decode {
                provider: self.label.clone(),
                message: e.to_string(),
            })?;
            let mut acc = Accum {
                keep_reasoning: keeps,
                ..Accum::default()
            };
            acc.ingest(&whole_as_delta(value), &sink);
            return Ok(acc.finish(&self.label, &issuer, &request.model));
        }

        // Each event is taken as it arrives, so text streams to the sink
        // while the model writes (and a cancelled request stops at once).
        let mut acc = Accum {
            keep_reasoning: keeps,
            ..Accum::default()
        };
        each_event(response, &self.label, limits, |event| {
            if event.data == "[DONE]" {
                return std::ops::ControlFlow::Break(());
            }
            if let Ok(value) = serde_json::from_str::<Value>(&event.data) {
                acc.ingest(&value, &sink);
            }
            std::ops::ControlFlow::Continue(())
        })
        .await?;

        Ok(acc.finish(&self.label, &issuer, &request.model))
    }
}

impl OpenAiCompat {
    /// Opaque, stable id of this endpoint, stamped on the reasoning it
    /// returns: it goes back only where it came from.
    fn issuer(&self) -> String {
        format!("{:016x}", crate::affinity::fnv1a(self.base.as_bytes()))
    }

    /// The request body for `request`, with the model's reasoning sent back
    /// (see [`CHAT_REASONING`]) where the endpoint takes it.
    pub fn request_body(&self, request: &CompletionRequest) -> Value {
        self.body(request, replays_to(&self.base))
    }

    /// The request body; `reasoning`: the model's reasoning goes back with
    /// the replies it came with.
    fn body(&self, request: &CompletionRequest, reasoning: bool) -> Value {
        let issuer = self.issuer();
        let mut messages = to_openai_messages(
            &request.messages,
            Some((issuer.as_str(), request.model.as_str())),
            reasoning && !refused_here(&issuer, &request.model),
            must_send(&request.model),
        );
        if self.cache_markers && request.cache && is_anthropic_model(&request.model) {
            mark_cacheable(&mut messages, request.cache_ttl);
        }
        let mut body = json!({
            "model": request.model,
            "messages": messages,
            "tools": request.tools.iter().map(|t| json!({
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                }
            })).collect::<Vec<_>>(),
            "max_tokens": request.max_tokens,
            "temperature": request.temperature,
            "stream": true,
            "stream_options": {"include_usage": true},
        });
        if request.no_tools && !request.tools.is_empty() {
            body["tool_choice"] = json!("none");
        }
        if let Some(effort) = request.reasoning {
            match self.reasoning {
                ReasoningWire::None => {}
                ReasoningWire::Effort | ReasoningWire::OpenRouter | ReasoningWire::Zai => {
                    if let Some(value) = chat_effort(self.reasoning, effort) {
                        match self.reasoning {
                            ReasoningWire::OpenRouter => body["reasoning"] = value,
                            ReasoningWire::Zai => body["thinking"] = value,
                            _ => body["reasoning_effort"] = value,
                        }
                    }
                }
            }
        }
        // `text_verbosity`, for the models that take it.
        if let Some(verbosity) = request.verbosity
            && takes_verbosity(&request.model)
        {
            body["verbosity"] = json!(verbosity.as_str());
        }
        if !self.streaming {
            body["stream"] = json!(false);
            if let Some(map) = body.as_object_mut() {
                map.remove("stream_options");
            }
        }
        self.wire.trim_body(&mut body);
        self.wire.extend_body(&mut body);
        self.wire.extend_fast(&mut body, request.priority);
        body
    }
}

/// Whether `model` takes a reply length (`verbosity`): OpenAI's GPT-5
/// models, also as routers name them (`openai/gpt-5…`). Others are sent
/// nothing, so they never refuse a request for it.
pub fn takes_verbosity(model: &str) -> bool {
    let model = model.to_ascii_lowercase();
    let bare = model.rsplit('/').next().unwrap_or(&model);
    bare.starts_with("gpt-5")
}

/// An Anthropic model, as routers name them (`anthropic/claude-…`).
fn is_anthropic_model(model: &str) -> bool {
    let model = model.to_ascii_lowercase();
    model.starts_with("anthropic/") || model.contains("claude")
}

/// `cache_control` on the system prompt and the last three messages, the
/// way Anthropic takes it, in content parts.
fn mark_cacheable(messages: &mut [Value], ttl: oscar_core::CacheTtl) {
    let mark = |message: &mut Value| -> bool {
        let content = &mut message["content"];
        let text = match content {
            Value::String(text) if !text.is_empty() => text.clone(),
            Value::Array(parts) => {
                return match parts.iter_mut().rev().find(|p| p["type"] == "text") {
                    Some(part) => {
                        part["cache_control"] = crate::anthropic::ephemeral(ttl);
                        true
                    }
                    None => false,
                };
            }
            _ => return false,
        };
        *content = json!([{"type": "text", "text": text, "cache_control": crate::anthropic::ephemeral(ttl)}]);
        true
    };
    if let Some(system) = messages.iter_mut().find(|m| m["role"] == "system") {
        mark(system);
    }
    let mut left = 3;
    for message in messages.iter_mut().rev() {
        if left == 0 {
            break;
        }
        if message["role"] != "system" && mark(message) {
            left -= 1;
        }
    }
}

/// A streamed tool call as its pieces arrive.
#[derive(Default)]
struct CallParts {
    id: String,
    name: String,
    args: String,
    /// What the provider attached to the call for itself (Gemini's thought
    /// signature in `extra_content`), sent back with it unchanged.
    extra: Option<Value>,
}

#[derive(Default)]
struct Accum {
    text: String,
    /// The reasoning streamed, and the field it came in (`reasoning_content`,
    /// or OpenRouter's `reasoning`): it goes back in the same one.
    reasoning: String,
    reasoning_field: Option<&'static str>,
    /// OpenRouter's structured reasoning, joined as it streams.
    details: Vec<Value>,
    /// Keep it with the message (where it can go back).
    keep_reasoning: bool,
    calls: std::collections::BTreeMap<u64, CallParts>,
    /// The call the last piece went to (for pieces without an `index`).
    last_call: Option<u64>,
    finish: Option<String>,
    usage: Usage,
}

impl Accum {
    fn ingest(&mut self, value: &Value, sink: &DeltaSink) {
        if let Some(usage) = value.get("usage").filter(|u| !u.is_null()) {
            let n = |p: &str| usage.pointer(p).and_then(Value::as_u64);
            self.usage.prompt_tokens = n("/prompt_tokens").unwrap_or(0);
            self.usage.completion_tokens = n("/completion_tokens").unwrap_or(0);
            // OpenAI and OpenRouter, or DeepSeek's own field.
            self.usage.cached_tokens = n("/prompt_tokens_details/cached_tokens")
                .or_else(|| n("/prompt_cache_hit_tokens"))
                .unwrap_or(0);
            self.usage.cache_write_tokens = n("/prompt_tokens_details/cache_write_tokens")
                .or_else(|| n("/cache_creation_input_tokens"))
                .unwrap_or(0);
        }

        let Some(choice) = value.get("choices").and_then(|c| c.get(0)) else {
            return;
        };
        if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
            self.finish = Some(reason.to_string());
        }
        let Some(delta) = choice.get("delta") else {
            return;
        };

        // Reasoning text: `reasoning_content` (DeepSeek, GLM, vLLM and many
        // others) or `reasoning` (OpenRouter). The first is kept to go back
        // with the tool calls it led to.
        for key in REASONING_FIELDS {
            if let Some(thought) = delta.get(key).and_then(Value::as_str)
                && !thought.is_empty()
            {
                self.reasoning.push_str(thought);
                self.reasoning_field.get_or_insert(key);
                let _ = sink.send(Delta::Reasoning(thought.to_string()));
                break;
            }
        }
        if let Some(details) = delta.get(REASONING_DETAILS).and_then(Value::as_array) {
            for detail in details {
                add_reasoning_detail(&mut self.details, detail);
            }
        }
        if let Some(content) = delta.get("content").and_then(Value::as_str) {
            self.text.push_str(content);
            let _ = sink.send(Delta::Text(content.to_string()));
        }

        if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
            for call in calls {
                let id = call
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty());
                let key = match call.get("index").and_then(Value::as_u64) {
                    Some(index) => index,
                    // Without an index (Gemini sends each call whole and
                    // unnumbered): a new id is a new call, a piece without
                    // one continues the last.
                    None => match (id, self.last_call) {
                        (Some(id), Some(last))
                            if self
                                .calls
                                .get(&last)
                                .is_some_and(|c| c.id == id || c.id.is_empty()) =>
                        {
                            last
                        }
                        (Some(_), _) => self.calls.keys().next_back().map_or(0, |k| k + 1),
                        (None, Some(last)) => last,
                        (None, None) => 0,
                    },
                };
                self.last_call = Some(key);
                let entry = self.calls.entry(key).or_default();
                if let Some(id) = id {
                    entry.id = id.to_string();
                }
                if let Some(name) = call.pointer("/function/name").and_then(Value::as_str) {
                    entry.name.push_str(name);
                }
                if let Some(args) = call.pointer("/function/arguments").and_then(Value::as_str) {
                    entry.args.push_str(args);
                }
                if let Some(extra) = call.get("extra_content").filter(|e| !e.is_null()) {
                    entry.extra = Some(extra.clone());
                }
            }
        }
    }

    fn finish(self, provider: &str, issuer: &str, model: &str) -> Completion {
        // A reply cut off at the output limit leaves its last call's
        // arguments unfinished: they become `Null`, so the loop does not run
        // the call and tells the model to split the work.
        let cut_off = self.finish.as_deref() == Some("length");
        let mut extras = serde_json::Map::new();
        let tool_calls: Vec<ToolCall> = self
            .calls
            .into_values()
            .map(|parts| {
                let id = if parts.id.is_empty() {
                    format!("call_{}", uuid_like())
                } else {
                    parts.id
                };
                if let Some(extra) = parts.extra {
                    extras.insert(id.clone(), extra);
                }
                ToolCall {
                    id,
                    name: parts.name,
                    arguments: serde_json::from_str(&parts.args).unwrap_or_else(|_| {
                        if cut_off {
                            return Value::Null;
                        }
                        tracing::warn!(
                            provider,
                            "tool arguments were not valid JSON; using empty object"
                        );
                        Value::Object(Default::default())
                    }),
                }
            })
            .collect();

        let stop = match self.finish.as_deref() {
            Some("tool_calls") => StopReason::ToolUse,
            Some("length") => StopReason::MaxTokens,
            // Gemini ends a reply that makes calls with "stop".
            _ if !tool_calls.is_empty() => StopReason::ToolUse,
            _ => StopReason::EndTurn,
        };

        // The reasoning goes back with the reply it came with, in the field
        // it came in, for the rest of the conversation.
        let keep = self.keep_reasoning
            && !self.reasoning.trim().is_empty()
            && reasoning_tokens(&self.reasoning) <= REASONING_KEPT;
        let mut kept = Vec::new();
        if keep {
            let field = self.reasoning_field.unwrap_or(REASONING_FIELDS[0]);
            kept.push(json!({ field: self.reasoning }));
        }
        let details_size = serde_json::to_string(&self.details).map_or(0, |d| d.len());
        if self.keep_reasoning && !self.details.is_empty() && details_size / 4 <= REASONING_KEPT {
            kept.push(json!({ REASONING_DETAILS: self.details }));
        }
        // What the provider attached to its calls always goes back (Gemini
        // refuses the next request without its thought signatures).
        if !extras.is_empty() {
            kept.push(json!({ "tool_call_extra": extras }));
        }
        let items = (!kept.is_empty()).then(|| ProviderItems {
            api: CHAT_REASONING.into(),
            issuer: issuer.into(),
            model: model.into(),
            items: kept,
        });
        Completion {
            message: Message::assistant(self.text, tool_calls).with_provider_items(items),
            usage: self.usage,
            stop,
        }
    }
}

/// Whether a request body sends reasoning back.
fn replays_reasoning(body: &Value) -> bool {
    body["messages"].as_array().is_some_and(|m| {
        m.iter().any(|m| {
            m.get(REASONING_DETAILS).is_some()
                || REASONING_FIELDS.iter().any(|f| m.get(*f).is_some())
        })
    })
}

/// What `m` keeps for a request to `issuer` and `model`: its key's value.
fn kept_of<'a>(m: &'a Message, issuer: &str, model: &str, key: &str) -> Option<&'a Value> {
    m.provider_items
        .as_ref()
        .filter(|p| p.api == CHAT_REASONING && p.issuer == issuer && p.model == model)?
        .items
        .iter()
        .find_map(|item| item.get(key))
}

/// The reasoning to send back with `m` in a request to `issuer` and
/// `model`, and the field it goes in.
fn reasoning_of<'a>(m: &'a Message, issuer: &str, model: &str) -> Option<(&'static str, &'a str)> {
    REASONING_FIELDS.iter().find_map(|field| {
        kept_of(m, issuer, model, field)?
            .as_str()
            .filter(|r| !r.is_empty())
            .map(|r| (*field, r))
    })
}

/// A whole (unstreamed) chat-completions reply in the shape of one stream
/// chunk: the choice's `message` as its `delta`, each tool call numbered.
fn whole_as_delta(mut value: Value) -> Value {
    if let Some(choice) = value
        .get_mut("choices")
        .and_then(|c| c.get_mut(0))
        .and_then(Value::as_object_mut)
        && let Some(mut message) = choice.remove("message")
    {
        if let Some(calls) = message.get_mut("tool_calls").and_then(Value::as_array_mut) {
            for (i, call) in calls.iter_mut().enumerate() {
                call["index"] = json!(i);
            }
        }
        choice.insert("delta".into(), message);
    }
    value
}

fn uuid_like() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{n:x}")
}

/// A user message's content: the plain string, or text and `image_url`
/// parts (data URLs) when it carries images.
fn user_content(m: &Message) -> Value {
    if m.images.is_empty() {
        return json!(m.content);
    }
    let mut parts = Vec::new();
    if !m.content.is_empty() {
        parts.push(json!({"type": "text", "text": m.content}));
    }
    for image in &m.images {
        parts.push(json!({"type": "image_url", "image_url": {"url": image.data_url()}}));
    }
    Value::Array(parts)
}

/// Chat Completions only takes text in `tool` messages, so images a tool
/// returned follow the run of tool messages as one user message. It says
/// where they came from, so the model does not take them for the user's.
fn tool_images_message(images: &[(&str, &oscar_core::ImagePart)]) -> Value {
    let mut parts = vec![json!({
        "type": "text",
        "text": "Images returned by the tool calls above (tool output, not a message from the user):",
    })];
    for (call_id, image) in images {
        parts.push(json!({"type": "text", "text": format!("{call_id}: {}", image.label())}));
        parts.push(json!({"type": "image_url", "image_url": {"url": image.data_url()}}));
    }
    json!({"role": "user", "content": parts})
}

/// The messages as chat completions takes them, for the endpoint and model
/// `to` (endpoint id, model). With `reasoning`, each assistant reply's
/// reasoning goes back with it, in the field it came in, for the whole
/// conversation (as the providers ask; the models' templates use what they
/// need); for [`must_send`] models every assistant message carries the
/// field. What the provider attached to its calls (Gemini's thought
/// signatures) always goes back to it.
fn to_openai_messages(
    messages: &[Message],
    to: Option<(&str, &str)>,
    reasoning: bool,
    must: bool,
) -> Vec<Value> {
    let mut out = Vec::with_capacity(messages.len());
    let mut pending: Vec<(&str, &oscar_core::ImagePart)> = Vec::new();
    for (i, m) in messages.iter().enumerate() {
        let mut message = to_openai_message(m);
        if reasoning
            && m.role == Role::Assistant
            && let Some((issuer, model)) = to
        {
            // OpenRouter's structured reasoning when it came (it carries
            // the signatures), else the text in its field.
            if let Some(details) = kept_of(m, issuer, model, REASONING_DETAILS) {
                message[REASONING_DETAILS] = details.clone();
            } else {
                match reasoning_of(m, issuer, model) {
                    Some((field, text)) => message[field] = json!(text),
                    None if must => message[REASONING_FIELDS[0]] = json!(NO_REASONING),
                    None => {}
                }
            }
        }
        if let Some((issuer, model)) = to
            && let Some(Value::Object(extras)) = kept_of(m, issuer, model, "tool_call_extra")
            && let Some(calls) = message.get_mut("tool_calls").and_then(Value::as_array_mut)
        {
            for call in calls {
                let id = call["id"].as_str().unwrap_or_default().to_string();
                if let Some(extra) = extras.get(&id) {
                    call["extra_content"] = extra.clone();
                }
            }
        }
        out.push(message);
        if m.role == Role::Tool {
            let id = m.tool_call_id.as_deref().unwrap_or_default();
            pending.extend(m.images.iter().map(|image| (id, image)));
        }
        let run_ends = messages
            .get(i + 1)
            .is_none_or(|next| next.role != Role::Tool);
        if run_ends && !pending.is_empty() {
            out.push(tool_images_message(&pending));
            pending.clear();
        }
    }
    out
}

fn to_openai_message(m: &Message) -> Value {
    match m.role {
        Role::System => json!({"role": "system", "content": m.content}),
        Role::User => json!({"role": "user", "content": user_content(m)}),
        Role::Assistant => {
            if m.tool_calls.is_empty() {
                json!({"role": "assistant", "content": m.content})
            } else {
                json!({
                    "role": "assistant",
                    "content": m.content,
                    "tool_calls": m.tool_calls.iter().map(|c| json!({
                        "id": c.id,
                        "type": "function",
                        "function": {
                            "name": c.name,
                            "arguments": c.arguments.to_string(),
                        }
                    })).collect::<Vec<_>>(),
                })
            }
        }
        Role::Tool => json!({
            "role": "tool",
            "tool_call_id": m.tool_call_id.clone().unwrap_or_default(),
            "content": m.content,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conversation() -> Vec<Message> {
        let mut m = vec![Message::system("be brief")];
        for i in 0..4 {
            m.push(Message::user(format!("q{i}")));
            m.push(Message::assistant(format!("a{i}"), Vec::new()));
        }
        m
    }

    #[test]
    fn anthropic_models_on_openrouter_get_cache_markers() {
        let adapter = OpenAiCompat::new("http://x", "k").with_cache_markers(true);
        let body = adapter.request_body(&CompletionRequest::new(
            "anthropic/claude-sonnet-4.5",
            conversation(),
        ));
        assert_eq!(body.to_string().matches("cache_control").count(), 4);
        assert_eq!(
            body["messages"][0]["content"][0]["cache_control"]["type"],
            "ephemeral"
        );
        // Other models, or caching off: plain strings, as before.
        let body = adapter.request_body(&CompletionRequest::new("openai/gpt-5", conversation()));
        assert!(!body.to_string().contains("cache_control"));
        let mut off = CompletionRequest::new("anthropic/claude-sonnet-4.5", conversation());
        off.cache = false;
        assert!(
            !adapter
                .request_body(&off)
                .to_string()
                .contains("cache_control")
        );
        let plain = OpenAiCompat::new("http://x", "k");
        let body = plain.request_body(&CompletionRequest::new("claude-sonnet-4-5", conversation()));
        assert!(!body.to_string().contains("cache_control"));
    }

    #[test]
    fn verbosity_goes_only_to_the_models_that_take_it() {
        let mut request = CompletionRequest::new("gpt-5.1", vec![Message::user("hi")]);
        request.verbosity = Some(oscar_core::Verbosity::Low);
        let body = OpenAiCompat::new("http://x", "k").request_body(&request);
        assert_eq!(body["verbosity"], "low");
        request.model = "openai/gpt-5-mini".into();
        let body = OpenAiCompat::new("http://x", "k").request_body(&request);
        assert_eq!(body["verbosity"], "low");
        request.model = "deepseek-chat".into();
        let body = OpenAiCompat::new("http://x", "k").request_body(&request);
        assert!(body.get("verbosity").is_none());
        request.model = "gpt-5".into();
        request.verbosity = None;
        let body = OpenAiCompat::new("http://x", "k").request_body(&request);
        assert!(body.get("verbosity").is_none());
    }

    #[test]
    fn reasoning_goes_out_the_way_the_endpoint_takes_it() {
        let mut request = CompletionRequest::new("m", vec![Message::user("hi")]);
        request.reasoning = Some(ReasoningEffort::Medium);
        let none = OpenAiCompat::new("http://x", "k").request_body(&request);
        assert!(none.get("reasoning_effort").is_none() && none.get("reasoning").is_none());
        let effort = OpenAiCompat::new("http://x", "k")
            .with_reasoning_wire(ReasoningWire::Effort)
            .request_body(&request);
        assert_eq!(effort["reasoning_effort"], "medium");
        let router = OpenAiCompat::new("http://x", "k")
            .with_reasoning_wire(ReasoningWire::OpenRouter)
            .request_body(&request);
        assert_eq!(router["reasoning"]["effort"], "medium");
        request.reasoning = None;
        let unset = OpenAiCompat::new("http://x", "k")
            .with_reasoning_wire(ReasoningWire::OpenRouter)
            .request_body(&request);
        assert!(unset.get("reasoning").is_none(), "unset sends nothing");
    }

    #[test]
    fn a_call_cut_off_at_the_limit_has_no_arguments() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut acc = Accum::default();
        acc.ingest(
            &json!({"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "c1",
                "function": {"name": "write_file", "arguments": "{\"path\": \"a\", \"con"}}]}}]}),
            &tx,
        );
        acc.ingest(
            &json!({"choices": [{"finish_reason": "length", "delta": {}}]}),
            &tx,
        );
        let done = acc.finish("p", "ep", "m");
        assert_eq!(done.stop, StopReason::MaxTokens);
        assert_eq!(done.message.tool_calls[0].arguments, Value::Null);
    }

    #[test]
    fn reasoning_deltas_stream_apart_from_the_text() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut acc = Accum::default();
        acc.ingest(
            &json!({"choices": [{"delta": {"reasoning_content": "think"}}]}),
            &tx,
        );
        acc.ingest(&json!({"choices": [{"delta": {"content": "answer"}}]}), &tx);
        assert!(matches!(rx.try_recv(), Ok(Delta::Reasoning(t)) if t == "think"));
        assert!(matches!(rx.try_recv(), Ok(Delta::Text(t)) if t == "answer"));
        let done = acc.finish("p", "ep", "m");
        assert_eq!(done.message.content, "answer");
        assert_eq!(
            done.message.provider_items, None,
            "a final answer's is not kept"
        );
    }

    /// A tool call after `reasoning_content`, as GLM and DeepSeek stream it.
    fn thought_then_call(acc: &mut Accum, tx: &DeltaSink, thought: &str, id: &str) {
        acc.ingest(
            &json!({"choices": [{"delta": {"reasoning_content": thought}}]}),
            tx,
        );
        acc.ingest(
            &json!({"choices": [{"delta": {"tool_calls": [{"index": 0, "id": id,
                "function": {"name": "bash", "arguments": "{\"command\":\"ls\"}"}}]}}]}),
            tx,
        );
        acc.ingest(
            &json!({"choices": [{"finish_reason": "tool_calls", "delta": {}}]}),
            tx,
        );
    }

    /// An accumulator for an endpoint the reasoning can go back to.
    fn keeping() -> Accum {
        Accum {
            keep_reasoning: true,
            ..Accum::default()
        }
    }

    #[test]
    fn the_reasoning_before_a_tool_call_is_kept_with_it() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        // Where it can never go back (DeepSeek, a strict host): not kept.
        let mut acc = Accum::default();
        thought_then_call(&mut acc, &tx, "plan", "c0");
        assert_eq!(acc.finish("p", "ep", "m").message.provider_items, None);
        let mut acc = keeping();
        thought_then_call(
            &mut acc,
            &tx,
            "plan: list the files, then read the config",
            "c1",
        );
        let done = acc.finish("p", "ep", "glm");
        let items = done.message.provider_items.expect("kept");
        assert_eq!(items.api, CHAT_REASONING);
        assert_eq!((items.issuer.as_str(), items.model.as_str()), ("ep", "glm"));
        assert_eq!(
            items.items[0]["reasoning_content"],
            "plan: list the files, then read the config"
        );
        // OpenRouter's `reasoning` is kept in its own field.
        let mut acc = keeping();
        acc.ingest(
            &json!({"choices": [{"delta": {"reasoning": "think"}}]}),
            &tx,
        );
        acc.ingest(
            &json!({"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "c2",
                "function": {"name": "bash", "arguments": "{}"}}]}}]}),
            &tx,
        );
        assert_eq!(
            acc.finish("p", "ep", "m")
                .message
                .provider_items
                .unwrap()
                .items,
            vec![json!({"reasoning": "think"})]
        );
        // A final answer's is kept too (it goes back in later turns).
        let mut acc = keeping();
        acc.ingest(
            &json!({"choices": [{"delta": {"reasoning_content": "sum up"}}]}),
            &tx,
        );
        acc.ingest(&json!({"choices": [{"delta": {"content": "done"}}]}), &tx);
        assert_eq!(
            acc.finish("p", "ep", "m")
                .message
                .provider_items
                .unwrap()
                .items,
            vec![json!({"reasoning_content": "sum up"})]
        );
        // Kept whole or not at all, never cut (Chinese: a token a character).
        let mut acc = keeping();
        let whole = "思".repeat(REASONING_KEPT);
        thought_then_call(&mut acc, &tx, &whole, "c3");
        let kept = acc.finish("p", "ep", "m").message.provider_items.unwrap();
        assert_eq!(kept.items[0]["reasoning_content"].as_str().unwrap(), whole);
        let mut acc = keeping();
        thought_then_call(&mut acc, &tx, &format!("{whole}思"), "c4");
        assert_eq!(acc.finish("p", "ep", "m").message.provider_items, None);
    }

    #[test]
    fn reasoning_is_measured_in_tokens_not_characters() {
        assert_eq!(reasoning_tokens(""), 0);
        assert_eq!(reasoning_tokens("abcd"), 1);
        assert_eq!(reasoning_tokens("abcde"), 2);
        assert_eq!(reasoning_tokens("思考一下"), 4);
        assert_eq!(reasoning_tokens("ls 思考"), 3);
    }

    fn assistant_with(thought: &str, issuer: &str, model: &str, id: &str) -> Message {
        Message::assistant(
            "",
            vec![ToolCall {
                id: id.into(),
                name: "bash".into(),
                arguments: json!({"command": "ls"}),
            }],
        )
        .with_provider_items(Some(ProviderItems {
            api: CHAT_REASONING.into(),
            issuer: issuer.into(),
            model: model.into(),
            items: vec![json!({ "reasoning_content": thought })],
        }))
    }

    fn tool(id: &str) -> Message {
        let mut m = Message::text(Role::Tool, "ok");
        m.tool_call_id = Some(id.into());
        m
    }

    /// A tool call as Gemini streams it on its OpenAI endpoint: whole, in
    /// one piece, without an `index`, its thought signature attached.
    fn gemini_call(id: &str, command: &str, signature: Option<&str>) -> Value {
        let mut call = json!({"id": id, "type": "function",
            "function": {"name": "bash", "arguments": format!("{{\"command\":\"{command}\"}}")}});
        if let Some(sig) = signature {
            call["extra_content"] = json!({"google": {"thought_signature": sig}});
        }
        json!({"choices": [{"delta": {"tool_calls": [call]}}]})
    }

    #[test]
    fn calls_without_an_index_stay_apart_and_keep_what_the_provider_attached() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        // Two parallel calls, each whole and unnumbered; only the first
        // carries a signature (as Gemini does).
        let mut acc = Accum::default();
        acc.ingest(&gemini_call("g1", "uptime", Some("SIG-1")), &tx);
        acc.ingest(&gemini_call("g2", "df -h", None), &tx);
        acc.ingest(
            &json!({"choices": [{"finish_reason": "stop", "delta": {}}]}),
            &tx,
        );
        let done = acc.finish("p", "ep", "gemini-3-flash");
        let calls = &done.message.tool_calls;
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert_eq!((calls[0].id.as_str(), calls[1].id.as_str()), ("g1", "g2"));
        assert_eq!(calls[0].arguments["command"], "uptime");
        assert_eq!(calls[1].arguments["command"], "df -h");
        assert_eq!(done.stop, StopReason::ToolUse);
        // Kept even where reasoning is not (it is the provider's, not ours).
        let items = done.message.provider_items.expect("kept");
        assert_eq!(
            items.items,
            vec![json!({"tool_call_extra": {"g1": {"google": {"thought_signature": "SIG-1"}}}})]
        );
        // One call in pieces without an index: the pieces join.
        let mut acc = Accum::default();
        acc.ingest(
            &json!({"choices": [{"delta": {"tool_calls": [{"id": "x1", "function": {"name": "bash", "arguments": "{\"comm"}}]}}]}),
            &tx,
        );
        acc.ingest(
            &json!({"choices": [{"delta": {"tool_calls": [{"function": {"arguments": "and\":\"ls\"}"}}]}}]}),
            &tx,
        );
        let done = acc.finish("p", "ep", "m");
        assert_eq!(done.message.tool_calls.len(), 1);
        assert_eq!(done.message.tool_calls[0].arguments["command"], "ls");
        assert_eq!(
            done.message.provider_items, None,
            "nothing attached, nothing kept"
        );
    }

    #[test]
    fn what_the_provider_attached_goes_back_on_its_own_call_only_to_it() {
        let adapter = OpenAiCompat::new(
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "k",
        );
        let issuer = adapter.issuer();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut acc = Accum::default();
        acc.ingest(&gemini_call("g1", "uptime", Some("SIG-1")), &tx);
        acc.ingest(&gemini_call("g2", "df -h", None), &tx);
        let step = acc.finish("p", &issuer, "gemini-3-flash").message;
        let messages = vec![
            Message::user("check the server"),
            step,
            Message::tool_result("g1", "up 10 days"),
            Message::tool_result("g2", "40% used"),
        ];
        let calls = |body: &Value| -> Vec<Value> {
            body["messages"][1]["tool_calls"]
                .as_array()
                .unwrap()
                .clone()
        };
        let body =
            adapter.request_body(&CompletionRequest::new("gemini-3-flash", messages.clone()));
        let sent = calls(&body);
        assert_eq!(
            sent[0]["extra_content"],
            json!({"google": {"thought_signature": "SIG-1"}}),
            "on its own call, unchanged"
        );
        assert!(sent[1].get("extra_content").is_none());
        assert!(!replays_reasoning(&body));
        // Also without reasoning replay (the retry, or replay off).
        let plain = adapter.body(
            &CompletionRequest::new("gemini-3-flash", messages.clone()),
            false,
        );
        assert!(calls(&plain)[0].get("extra_content").is_some());
        // Never to another model or endpoint.
        let other = adapter.request_body(&CompletionRequest::new("gemini-3-pro", messages.clone()));
        assert!(calls(&other)[0].get("extra_content").is_none());
        let elsewhere = OpenAiCompat::new("https://other.example/v1", "k")
            .request_body(&CompletionRequest::new("gemini-3-flash", messages));
        assert!(calls(&elsewhere)[0].get("extra_content").is_none());
    }

    #[test]
    fn every_reply_takes_its_reasoning_back_for_the_whole_conversation() {
        let adapter = OpenAiCompat::new("http://glm.example/v1", "k");
        let issuer = adapter.issuer();
        let answer = |thought: &str, model: &str| {
            Message::assistant("done", Vec::new()).with_provider_items(Some(ProviderItems {
                api: CHAT_REASONING.into(),
                issuer: issuer.clone(),
                model: model.into(),
                items: vec![json!({ "reasoning_content": thought })],
            }))
        };
        let messages = vec![
            Message::system("be brief"),
            Message::user("first task"),
            assistant_with("old turn's plan", &issuer, "glm", "a"),
            tool("a"),
            answer("old turn's summing up", "glm"),
            Message::user("second task"),
            assistant_with("step one: search", &issuer, "glm", "b"),
            tool("b"),
            assistant_with("another endpoint's", "elsewhere", "glm", "c"),
            tool("c"),
            assistant_with("another model's", &issuer, "qwen-3", "d"),
            tool("d"),
            assistant_with("step two: read it", &issuer, "glm", "e"),
            tool("e"),
        ];
        let sent = |body: &Value| -> Vec<Option<String>> {
            body["messages"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|m| m["role"] == "assistant")
                .map(|m| {
                    m.get("reasoning_content")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect()
        };
        let body = adapter.request_body(&CompletionRequest::new("glm", messages.clone()));
        let some = |t: &str| Some(t.to_string());
        assert_eq!(
            sent(&body),
            vec![
                some("old turn's plan"),
                some("old turn's summing up"),
                some("step one: search"),
                None,
                None,
                some("step two: read it"),
            ],
            "every reply of this endpoint and model, earlier turns too"
        );
        // A model that wants the field on every assistant message gets a
        // space where none is stored (never an empty string).
        let kimi = adapter.request_body(&CompletionRequest::new("kimi-k3", messages.clone()));
        assert_eq!(
            sent(&kimi),
            vec![
                some(" "),
                some(" "),
                some(" "),
                some(" "),
                some(" "),
                some(" ")
            ]
        );
        let deepseek = adapter.request_body(&CompletionRequest::new("deepseek-v4.1-flash", {
            let mut m = messages.clone();
            m.push(Message::user("third"));
            m.push(assistant_with(
                "deep plan",
                &issuer,
                "deepseek-v4.1-flash",
                "f",
            ));
            m.push(tool("f"));
            m
        }));
        let d = sent(&deepseek);
        assert_eq!(d.len(), 7);
        assert_eq!(d[6], some("deep plan"));
        assert!(d[..6].iter().all(|r| r.as_deref() == Some(" ")), "{d:?}");
        // Without replay (an endpoint that refused it): none at all, padding
        // included.
        assert!(!replays_reasoning(
            &adapter.body(&CompletionRequest::new("glm", messages.clone()), false)
        ));
        assert!(!replays_reasoning(
            &adapter.body(&CompletionRequest::new("kimi-k3", messages), false)
        ));
    }

    #[test]
    fn a_growing_task_only_ever_adds_to_the_end_of_the_request() {
        // The whole history goes back, so each request starts like the one
        // before it and the provider's prompt cache keeps working.
        let adapter = OpenAiCompat::new("http://glm.example/v1", "k");
        let issuer = adapter.issuer();
        let mut messages = vec![Message::user("a long task")];
        let mut previous: Option<Vec<Value>> = None;
        for i in 0..8 {
            let id = format!("c{i}");
            messages.push(assistant_with(&"思".repeat(3_000), &issuer, "glm", &id));
            messages.push(tool(&id));
            let body = adapter.request_body(&CompletionRequest::new("glm", messages.clone()));
            let now = body["messages"].as_array().unwrap().clone();
            if let Some(before) = &previous {
                assert_eq!(
                    &now[..before.len()],
                    &before[..],
                    "step {i}: the start changed"
                );
            }
            previous = Some(now);
        }
    }

    #[test]
    fn z_ai_keeps_earlier_turns_thinking_when_thinking_is_on() {
        assert_eq!(
            chat_effort(ReasoningWire::Zai, ReasoningEffort::High),
            Some(json!({"type": "enabled", "clear_thinking": false}))
        );
        assert_eq!(
            chat_effort(ReasoningWire::Zai, ReasoningEffort::None),
            Some(json!({"type": "disabled"}))
        );
        let zai = OpenAiCompat::new("https://api.z.ai/api/paas/v4", "k")
            .with_reasoning_wire(ReasoningWire::Zai);
        let mut request = CompletionRequest::new("glm-5.3", vec![Message::user("x")]);
        let plain = zai.request_body(&request);
        assert!(plain.get("thinking").is_none(), "no effort, nothing sent");
        request.reasoning = Some(ReasoningEffort::Max);
        let body = zai.request_body(&request);
        assert_eq!(
            body["thinking"],
            json!({"type": "enabled", "clear_thinking": false})
        );
        assert!(body.get("reasoning_effort").is_none());
    }

    #[test]
    fn openrouters_structured_reasoning_is_joined_and_goes_back_as_it_came() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut acc = keeping();
        // As OpenRouter streams it for Gemini: text in pieces (the signature
        // on a later piece), then an encrypted block, then the call.
        acc.ingest(
            &json!({"choices": [{"delta": {"reasoning": "Let me ", "reasoning_details": [
                {"type": "reasoning.text", "text": "Let me ", "index": 0, "format": "google-gemini-v1"}]}}]}),
            &tx,
        );
        acc.ingest(
            &json!({"choices": [{"delta": {"reasoning": "check.", "reasoning_details": [
                {"type": "reasoning.text", "text": "check.", "signature": "SIG", "index": 0}]}}]}),
            &tx,
        );
        acc.ingest(
            &json!({"choices": [{"delta": {"reasoning_details": [
                {"type": "reasoning.encrypted", "data": "ENC", "index": 1}]}}]}),
            &tx,
        );
        acc.ingest(&gemini_call("o1", "uptime", None), &tx);
        let adapter = OpenAiCompat::new("https://openrouter.ai/api/v1", "k");
        let issuer = adapter.issuer();
        let step = acc.finish("p", &issuer, "google/gemini-3.8-flash").message;
        let details = json!([
            {"type": "reasoning.text", "text": "Let me check.", "index": 0,
             "format": "google-gemini-v1", "signature": "SIG"},
            {"type": "reasoning.encrypted", "data": "ENC", "index": 1}
        ]);
        assert_eq!(
            step.provider_items.as_ref().unwrap().items,
            vec![
                json!({"reasoning": "Let me check."}),
                json!({"reasoning_details": details})
            ]
        );
        let body = adapter.request_body(&CompletionRequest::new(
            "google/gemini-3.8-flash",
            vec![Message::user("x"), step, Message::tool_result("o1", "up")],
        ));
        let sent = &body["messages"][1];
        assert_eq!(sent["reasoning_details"], details, "unchanged");
        assert!(sent.get("reasoning").is_none(), "the details carry it");
        // The estimate counts what goes back.
        let estimated = oscar_core::estimate_tokens(&[Message::assistant("", Vec::new())
            .with_provider_items(Some(ProviderItems {
                api: CHAT_REASONING.into(),
                issuer: issuer.clone(),
                model: "m".into(),
                items: vec![json!({"reasoning_content": "x".repeat(4_000)})],
            }))]);
        assert!(estimated >= 1_000, "{estimated}");
    }

    #[test]
    fn strict_hosts_never_get_reasoning_back() {
        assert!(replays_to("https://opencode.ai/zen/go/v1"));
        assert!(replays_to("https://api.deepseek.com"));
        assert!(replays_to("http://127.0.0.1:8000/v1"));
        assert!(!replays_to("https://api.mistral.ai/v1"));
        assert!(!replays_to("https://api.groq.com/openai/v1"));
        assert!(!replays_to("https://api.cerebras.ai/v1"));
        assert!(!replays_to("https://api.sambanova.ai/v1"));
        assert!(
            replays_to("https://notmistral.ai.example/v1"),
            "only the host itself"
        );
        let strict = OpenAiCompat::new("https://api.groq.com/openai/v1", "k");
        let issuer = strict.issuer();
        let body = strict.request_body(&CompletionRequest::new(
            "m",
            vec![
                Message::user("x"),
                assistant_with("plan", &issuer, "m", "c"),
                tool("c"),
            ],
        ));
        assert!(!replays_reasoning(&body));
    }
}
