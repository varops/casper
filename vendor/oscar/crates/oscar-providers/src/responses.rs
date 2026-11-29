//! OpenAI Responses API: `POST {base}/responses`, streamed, bearer auth.
//!
//! Requests are stateless (`store: false`): every turn sends the whole
//! conversation as input items. Reasoning models return their reasoning as
//! encrypted items. Those are kept on the assistant message
//! (`Message::provider_items`, persisted with the session) and sent back on
//! later turns, so a multi-step tool run keeps its chain of thought. An item
//! is sealed to the endpoint and model that minted it, so it is only replayed
//! there; after a model or endpoint switch the history goes out without it.

use crate::affinity::{Affinity, fnv1a};
use crate::sse::{SseEvent, each_event};
use crate::wire::{AuthStyle, Wire};
use async_trait::async_trait;
use oscar_core::{
    Completion, CompletionRequest, Delta, DeltaSink, Message, Provider, ProviderError,
    ProviderItems, Role, Secret, StopReason, ToolCall, ToolSpec, Usage,
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::ControlFlow;

/// `ProviderItems::api` for items this adapter writes.
pub const API: &str = "responses";

/// Function names OpenCode's Responses relay keeps for its own tools. A
/// client tool with one of these names is refused (HTTP 400 "custom function
/// name is reserved"), so such tools go on the wire under an alias and calls
/// are mapped back before Oscar dispatches them.
pub const OPENCODE_RESERVED_TOOL_NAMES: &[&str] = &["web_search", "search_files"];

const ALIAS_PREFIX: &str = "oscar_";
/// The API refuses longer `call_id`s.
const MAX_CALL_ID: usize = 64;

pub struct Responses {
    base: String,
    key: Secret,
    http: reqwest::Client,
    label: String,
    affinity: Option<Affinity>,
    reserved: Vec<String>,
    wire: Wire,
    codex: bool,
}

impl Responses {
    pub fn new(base: impl Into<String>, key: impl Into<String>) -> Self {
        let base = base.into().trim_end_matches('/').to_string();
        Self {
            // The provider's own connect limit, when it has one.
            http: crate::http::client_for(&base),
            base,
            key: Secret::new(key),
            label: "openai".to_string(),
            affinity: None,
            reserved: Vec::new(),
            wire: Wire::default(),
            codex: false,
        }
    }

    /// Per-provider headers, query and auth style.
    pub fn with_wire(mut self, wire: Wire) -> Self {
        self.wire = wire;
        self
    }

    /// The ChatGPT Codex backend: it refuses `max_output_tokens` and wants
    /// instructions on every request.
    pub fn with_codex_backend(mut self) -> Self {
        self.codex = true;
        self
    }

    /// Name used in errors, so a failure says which provider it came from.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// Send a per-conversation affinity header with every request.
    pub fn with_affinity(mut self, affinity: Affinity) -> Self {
        self.affinity = Some(affinity);
        self
    }

    /// Function names the endpoint reserves; tools with them are aliased.
    pub fn with_reserved_tool_names(mut self, names: &[&str]) -> Self {
        self.reserved = names.iter().map(|n| n.to_string()).collect();
        self
    }

    /// Opaque, stable id of this endpoint, stamped on the items it mints.
    fn issuer(&self) -> String {
        format!("{:016x}", fnv1a(self.base.as_bytes()))
    }

    fn transport(&self, message: impl ToString) -> ProviderError {
        ProviderError::Transport {
            provider: self.label.clone(),
            message: message.to_string(),
        }
    }
}

#[async_trait]
impl Provider for Responses {
    fn name(&self) -> &str {
        "openai-responses"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        // The provider's own web search, in place of Oscar's tool.
        let mut request = request;
        let server_tools = self.wire.wants_server_tools(&request);
        self.wire.hide_tools(&mut request);
        let names = ToolNames::new(&request.tools, &self.reserved);
        let issuer = self.issuer();
        let mut body = request_body(&request, &names, &issuer);
        if server_tools {
            self.wire.extend_tools(&mut body);
        }
        if self.codex {
            codex_body(&mut body);
        }
        // Configured extra fields (a custom provider's `extra_body`) and,
        // when asked for, priority processing.
        self.wire.extend_body(&mut body);
        self.wire.extend_fast(&mut body, request.priority);

        let mut post = self.wire.apply(
            self.http.post(format!("{}/responses", self.base)),
            self.key.expose(),
            AuthStyle::Bearer,
        );
        if let Some(a) = &self.affinity {
            post = post.header(a.header(), a.value(request.conversation.as_deref()));
        }
        post = self.wire.fast_headers(post, request.priority);
        let limits = crate::http::limits(&self.base);
        let response = crate::http::send(&self.label, post.json(&body), limits).await?;

        if !response.status().is_success() {
            return Err(crate::http::error_response(&self.label, response, 500).await);
        }

        let json_body = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/json"));
        let mut acc = Accum::new(&sink);
        if json_body {
            // An endpoint that ignored `stream: true` and sent the whole
            // response object at once.
            let text = tokio::time::timeout(limits.stream_idle, response.text())
                .await
                .map_err(|_| self.transport("timed out reading the reply (stream_idle_timeout)"))?
                .map_err(|e| self.transport(e))?;
            let value: Value = serde_json::from_str(&text).map_err(|e| ProviderError::Decode {
                provider: self.label.clone(),
                message: e.to_string(),
            })?;
            acc.terminal("response.completed", &value);
        } else {
            each_event(response, &self.label, limits, |event| acc.ingest(event)).await?;
        }
        acc.finish(&self.label, &names, issuer, &request.model)
    }
}

// --- Request ------------------------------------------------------------------

fn request_body(request: &CompletionRequest, names: &ToolNames, issuer: &str) -> Value {
    let (instructions, mut input) = to_input(&request.messages, names, issuer, &request.model);
    let mut body = Map::new();
    body.insert("model".into(), json!(request.model));
    if !instructions.is_empty() {
        if uses_developer_message(&request.model) {
            input.insert(
                0,
                json!({"type": "message", "role": "developer", "content": instructions}),
            );
        } else {
            body.insert("instructions".into(), json!(instructions));
        }
    }
    body.insert("input".into(), Value::Array(input));
    if !request.tools.is_empty() {
        body.insert("tools".into(), json!(to_tools(&request.tools, names)));
        let choice = if request.no_tools { "none" } else { "auto" };
        body.insert("tool_choice".into(), json!(choice));
        body.insert("parallel_tool_calls".into(), json!(true));
    }
    body.insert("store".into(), json!(false));
    body.insert("stream".into(), json!(true));
    body.insert("max_output_tokens".into(), json!(request.max_tokens));
    if is_reasoning_model(&request.model) {
        // Reasoning models refuse sampling knobs; their reasoning comes back
        // encrypted so it can be replayed without server-side storage.
        body.insert("include".into(), json!(["reasoning.encrypted_content"]));
        if let Some(effort) = request.reasoning {
            // A summary of the reasoning streams back to be shown.
            body.insert(
                "reasoning".into(),
                json!({"effort": responses_effort(effort), "summary": "auto"}),
            );
        }
    } else {
        body.insert("temperature".into(), json!(request.temperature));
    }
    // `text_verbosity`, for the models that take it.
    if let Some(verbosity) = request.verbosity
        && crate::openai::takes_verbosity(&request.model)
    {
        body.insert("text".into(), json!({"verbosity": verbosity.as_str()}));
    }
    Value::Object(body)
}

/// The Responses API's `reasoning.effort` for `effort`: its own levels
/// (`none`, `minimal`, `low`, `medium`, `high`, `xhigh`); `max` goes as
/// `xhigh`, the deepest it has.
pub fn responses_effort(effort: oscar_core::ReasoningEffort) -> &'static str {
    match effort {
        oscar_core::ReasoningEffort::Max => "xhigh",
        other => other.as_str(),
    }
}

/// The Codex backend refuses an output cap and requires instructions (a
/// request without a system prompt, such as setup's check, gets a short
/// one).
fn codex_body(body: &mut Value) {
    let Some(map) = body.as_object_mut() else {
        return;
    };
    map.remove("max_output_tokens");
    let has_developer = map
        .get("input")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items
                .iter()
                .any(|i| i.get("role") == Some(&json!("developer")))
        });
    if !map.contains_key("instructions") && !has_developer {
        map.insert("instructions".into(), json!("You are a helpful assistant."));
    }
}

fn to_tools(tools: &[ToolSpec], names: &ToolNames) -> Vec<Value> {
    tools
        .iter()
        .map(|t| {
            json!({
                "type": "function",
                "name": names.wire(&t.name),
                "description": t.description,
                // Strict mode demands every property be required and
                // `additionalProperties: false`; Oscar's schemas are not
                // written for it, so validation stays on Oscar's side.
                "strict": false,
                "parameters": t.parameters,
            })
        })
        .collect()
}

/// `(instructions, input items)`. Leading system messages become the
/// instructions; a later one becomes a developer message in place.
fn to_input(
    messages: &[Message],
    names: &ToolNames,
    issuer: &str,
    model: &str,
) -> (String, Vec<Value>) {
    let mut instructions: Vec<&str> = Vec::new();
    let mut input = Vec::new();
    let mut ids = WireCallIds::default();
    let mut leading = true;
    for m in messages {
        match m.role {
            Role::System => {
                if m.content.trim().is_empty() {
                    continue;
                }
                if leading {
                    instructions.push(&m.content);
                } else {
                    input.push(
                        json!({"type": "message", "role": "developer", "content": m.content}),
                    );
                }
                continue;
            }
            Role::User => {
                input.push(json!({"type": "message", "role": "user", "content": user_content(m)}));
            }
            Role::Assistant => assistant_items(m, names, &mut ids, issuer, model, &mut input),
            Role::Tool => {
                // A result with no call id cannot be paired; the API would
                // refuse the whole request.
                if let Some(id) = m.tool_call_id.as_deref().filter(|id| !id.trim().is_empty()) {
                    input.push(json!({
                        "type": "function_call_output",
                        "call_id": ids.for_output(id),
                        "output": tool_output(m),
                    }));
                }
            }
        }
        leading = false;
    }
    (instructions.join("\n\n"), input)
}

/// A user message's content: the plain string, or `input_text` and
/// `input_image` parts (data URLs) when it carries images.
fn user_content(m: &Message) -> Value {
    if m.images.is_empty() {
        return json!(m.content);
    }
    let mut parts = Vec::new();
    if !m.content.is_empty() {
        parts.push(json!({"type": "input_text", "text": m.content}));
    }
    parts.extend(m.images.iter().map(input_image));
    Value::Array(parts)
}

/// A function call's output: the string, or (with images) a list of input
/// content items, which the API takes in `function_call_output.output`.
fn tool_output(m: &Message) -> Value {
    if m.images.is_empty() {
        return json!(m.content);
    }
    let mut parts = Vec::new();
    if !m.content.is_empty() {
        parts.push(json!({"type": "input_text", "text": m.content}));
    }
    parts.extend(m.images.iter().map(input_image));
    Value::Array(parts)
}

fn input_image(image: &oscar_core::ImagePart) -> Value {
    json!({"type": "input_image", "image_url": image.data_url()})
}

/// One assistant message as input items. With replayable items from this
/// endpoint and model, they are emitted in the order the response produced
/// them (reasoning before the text or call it led to); otherwise the text
/// and then the calls.
fn assistant_items(
    m: &Message,
    names: &ToolNames,
    ids: &mut WireCallIds,
    issuer: &str,
    model: &str,
    out: &mut Vec<Value>,
) {
    let replay: &[Value] = m
        .provider_items
        .as_ref()
        .filter(|p| p.api == API && p.issuer == issuer && p.model == model)
        .map(|p| p.items.as_slice())
        .unwrap_or_default();
    let has_text = !m.content.trim().is_empty();
    let mut text_sent = !has_text;
    let mut calls_sent = vec![false; m.tool_calls.len()];
    let mut reasoning = false;

    for item in replay {
        match item.get("ref").and_then(Value::as_str) {
            Some("message") if !text_sent => {
                out.push(assistant_text(&m.content));
                text_sent = true;
            }
            Some("call") => {
                let id = item.get("call_id").and_then(Value::as_str);
                if let Some(i) = m.tool_calls.iter().position(|c| Some(c.id.as_str()) == id)
                    && !calls_sent[i]
                {
                    out.push(call_item(&m.tool_calls[i], names, ids));
                    calls_sent[i] = true;
                }
            }
            Some(_) => {}
            None if is_replayable_reasoning(item) => {
                out.push(item.clone());
                reasoning = true;
            }
            None => {}
        }
    }
    if !text_sent {
        out.push(assistant_text(&m.content));
    }
    for (call, sent) in m.tool_calls.iter().zip(calls_sent) {
        if !sent {
            out.push(call_item(call, names, ids));
        }
    }
    // A reasoning item must be followed by what it produced; an empty
    // message is refused, so a lone space stands in.
    if reasoning && !has_text && m.tool_calls.is_empty() {
        out.push(assistant_text(" "));
    }
}

fn assistant_text(text: &str) -> Value {
    json!({"type": "message", "role": "assistant", "content": text})
}

fn call_item(call: &ToolCall, names: &ToolNames, ids: &mut WireCallIds) -> Value {
    let arguments = match &call.arguments {
        Value::Null => "{}".to_string(),
        other => other.to_string(),
    };
    json!({
        "type": "function_call",
        "call_id": ids.for_call(&call.id),
        "name": names.wire(&call.name),
        "arguments": arguments,
    })
}

fn is_replayable_reasoning(item: &Value) -> bool {
    item.get("type").and_then(Value::as_str) == Some("reasoning")
        && item
            .get("encrypted_content")
            .and_then(Value::as_str)
            .is_some_and(|e| !e.is_empty())
}

/// Per-request wire ids for replayed calls. Some providers number call ids
/// per turn (`functions.read:0`), so one id can recur across a session, and
/// the API refuses a request with two calls or two outputs for one id. Every
/// repeat gets a `_dup<n>` suffix and its output takes the id its call was
/// given, in order. Ids over the API's length cap are hashed, the same way
/// for a call and its output.
#[derive(Default)]
struct WireCallIds {
    seen: HashMap<String, usize>,
    pending: HashMap<String, VecDeque<String>>,
}

impl WireCallIds {
    fn for_call(&mut self, id: &str) -> String {
        let base = clamp_call_id(id);
        let n = self.seen.entry(base.clone()).or_insert(0);
        let wire = if *n == 0 {
            base.clone()
        } else {
            clamp_call_id(&format!("{base}_dup{n}"))
        };
        *n += 1;
        self.pending
            .entry(base)
            .or_default()
            .push_back(wire.clone());
        wire
    }

    fn for_output(&mut self, id: &str) -> String {
        let base = clamp_call_id(id);
        self.pending
            .get_mut(&base)
            .and_then(VecDeque::pop_front)
            .unwrap_or(base)
    }
}

fn clamp_call_id(id: &str) -> String {
    let id = id.trim();
    if id.len() <= MAX_CALL_ID {
        id.to_string()
    } else {
        format!("call_{:016x}", fnv1a(id.as_bytes()))
    }
}

/// Tool names as sent and as received: reserved names are aliased
/// (`web_search` → `oscar_web_search`, with a numeric suffix if a real tool
/// already has that name) and mapped back on the way in.
struct ToolNames {
    to_wire: HashMap<String, String>,
    from_wire: HashMap<String, String>,
    reserved: Vec<String>,
}

impl ToolNames {
    fn new(tools: &[ToolSpec], reserved: &[String]) -> Self {
        let mut taken: HashSet<String> = tools.iter().map(|t| t.name.clone()).collect();
        let mut to_wire = HashMap::new();
        let mut from_wire = HashMap::new();
        for tool in tools.iter().filter(|t| reserved.contains(&t.name)) {
            let base = format!("{ALIAS_PREFIX}{}", tool.name);
            let mut alias = base.clone();
            let mut n = 2;
            while taken.contains(&alias) {
                alias = format!("{base}_{n}");
                n += 1;
            }
            taken.insert(alias.clone());
            to_wire.insert(tool.name.clone(), alias.clone());
            from_wire.insert(alias, tool.name.clone());
        }
        Self {
            to_wire,
            from_wire,
            reserved: reserved.to_vec(),
        }
    }

    fn wire(&self, name: &str) -> String {
        match self.to_wire.get(name) {
            Some(alias) => alias.clone(),
            None if self.reserved.iter().any(|r| r == name) => format!("{ALIAS_PREFIX}{name}"),
            None => name.to_string(),
        }
    }

    fn local(&self, name: &str) -> String {
        self.from_wire
            .get(name)
            .cloned()
            .unwrap_or_else(|| name.to_string())
    }
}

/// The id without a vendor prefix (`openai/gpt-5` → `gpt-5`), lowercased.
fn bare_model(model: &str) -> String {
    model
        .trim()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// Everything except the chat-era OpenAI families (gpt-3.5, gpt-4*,
/// chatgpt-*), which refuse reasoning parameters.
pub(crate) fn is_reasoning_model(model: &str) -> bool {
    let bare = bare_model(model);
    let bare = bare.strip_prefix("ft:").unwrap_or(&bare);
    let chat_era = bare.starts_with("gpt-3.5")
        || bare.starts_with("chatgpt-")
        || bare
            .strip_prefix("gpt-4")
            .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_digit()));
    !chat_era
}

/// GPT-6.2 and later bill top-level `instructions` as uncached input on
/// every request; the same text as a leading developer message is cached.
fn uses_developer_message(model: &str) -> bool {
    let bare = bare_model(model);
    let Some(rest) = bare.strip_prefix("gpt-") else {
        return false;
    };
    let (major, rest) = leading_number(rest);
    let ends_cleanly = |s: &str| s.is_empty() || s.starts_with(['-', '.']);
    match major {
        Some(major) if major >= 7 => ends_cleanly(rest),
        Some(6) => match rest.strip_prefix('.').map(leading_number) {
            Some((Some(minor), tail)) => minor >= 2 && ends_cleanly(tail),
            _ => false,
        },
        _ => false,
    }
}

fn leading_number(s: &str) -> (Option<u32>, &str) {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    (s[..end].parse().ok(), &s[end..])
}

// --- Response -----------------------------------------------------------------

enum Item {
    /// The stored form of a reasoning item, or `Null` when it carried no
    /// encrypted content (nothing to replay).
    Reasoning(Value),
    Message {
        text: String,
    },
    Call {
        item_id: String,
        call_id: String,
        name: String,
        arguments: String,
        /// `output_item.done` seen.
        done: bool,
        status: Option<String>,
    },
    Other,
}

/// Assembles one response from its stream events. Items are keyed by
/// `output_index` (some relays rotate item ids between events), falling back
/// to the item id.
struct Accum<'a> {
    sink: &'a DeltaSink,
    items: BTreeMap<u64, Item>,
    by_id: HashMap<String, u64>,
    text: String,
    last_text_index: Option<u64>,
    usage: Usage,
    status: Option<String>,
    incomplete_reason: Option<String>,
    error: Option<String>,
    terminal: bool,
}

impl<'a> Accum<'a> {
    fn new(sink: &'a DeltaSink) -> Self {
        Self {
            sink,
            items: BTreeMap::new(),
            by_id: HashMap::new(),
            text: String::new(),
            last_text_index: None,
            usage: Usage::default(),
            status: None,
            incomplete_reason: None,
            error: None,
            terminal: false,
        }
    }

    fn ingest(&mut self, event: SseEvent) -> ControlFlow<()> {
        let Ok(value) = serde_json::from_str::<Value>(&event.data) else {
            return ControlFlow::Continue(());
        };
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .or(event.event.as_deref())
            .unwrap_or_default()
            .to_string();
        match kind.as_str() {
            "response.output_item.added" => {
                if let Some(item) = value.get("item") {
                    self.item_added(output_index(&value), item);
                }
            }
            "response.output_item.done" => {
                if let Some(item) = value.get("item") {
                    self.item_done(output_index(&value), item);
                }
            }
            "response.output_text.delta" | "response.refusal.delta" => {
                if let Some(delta) = value.get("delta").and_then(Value::as_str) {
                    let index = self.index(output_index(&value), item_id(&value));
                    self.push_text(index, delta);
                }
            }
            // A summary of the reasoning (or, from open-weight models, the
            // reasoning itself): shown apart from the answer.
            "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                if let Some(delta) = value.get("delta").and_then(Value::as_str)
                    && !delta.is_empty()
                {
                    let _ = self.sink.send(Delta::Reasoning(delta.to_string()));
                }
            }
            "response.reasoning_summary_part.done" => {
                let _ = self.sink.send(Delta::Reasoning("\n\n".into()));
            }
            "response.function_call_arguments.delta" => {
                if let Some(delta) = value.get("delta").and_then(Value::as_str) {
                    let index = self.index(output_index(&value), item_id(&value));
                    if let Item::Call { arguments, .. } = self.call_at(index) {
                        arguments.push_str(delta);
                    }
                }
            }
            "response.function_call_arguments.done" => {
                if let Some(done) = value.get("arguments").and_then(Value::as_str) {
                    let index = self.index(output_index(&value), item_id(&value));
                    if let Item::Call { arguments, .. } = self.call_at(index) {
                        *arguments = done.to_string();
                    }
                }
            }
            "response.completed"
            | "response.incomplete"
            | "response.failed"
            | "response.cancelled"
            | "response.done" => {
                self.terminal(&kind, &value);
                return ControlFlow::Break(());
            }
            "error" => {
                // The spec puts code and message at the top level; some
                // relays nest them under `error`.
                let top_level = value.get("message").is_some() || value.get("code").is_some();
                let error = match value.get("error").filter(|e| !e.is_null()) {
                    Some(nested) if !top_level => nested,
                    _ => &value,
                };
                self.error = Some(error_text(error));
                return ControlFlow::Break(());
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    /// The slot for an event: its `output_index`, else the index its item id
    /// was first seen at, else the next free one.
    fn index(&mut self, index: Option<u64>, id: Option<&str>) -> u64 {
        let id = id.filter(|id| !id.is_empty());
        let index = index
            .or_else(|| id.and_then(|id| self.by_id.get(id).copied()))
            .unwrap_or_else(|| self.items.keys().next_back().map_or(0, |last| last + 1));
        if let Some(id) = id {
            self.by_id.entry(id.to_string()).or_insert(index);
        }
        index
    }

    fn call_at(&mut self, index: u64) -> &mut Item {
        self.items.entry(index).or_insert_with(|| Item::Call {
            item_id: String::new(),
            call_id: String::new(),
            name: String::new(),
            arguments: String::new(),
            done: false,
            status: None,
        })
    }

    fn item_added(&mut self, index: Option<u64>, item: &Value) {
        let index = self.index(index, str_field(item, "id"));
        let fresh = match str_field(item, "type") {
            Some("function_call") => Item::Call {
                item_id: str_field(item, "id").unwrap_or_default().to_string(),
                call_id: str_field(item, "call_id").unwrap_or_default().to_string(),
                name: str_field(item, "name").unwrap_or_default().to_string(),
                arguments: str_field(item, "arguments").unwrap_or_default().to_string(),
                done: false,
                status: None,
            },
            Some("message") => Item::Message {
                text: String::new(),
            },
            Some("reasoning") => Item::Reasoning(Value::Null),
            _ => Item::Other,
        };
        self.items.entry(index).or_insert(fresh);
    }

    /// The finished item is authoritative.
    fn item_done(&mut self, index: Option<u64>, item: &Value) {
        let index = self.index(index, str_field(item, "id"));
        match str_field(item, "type") {
            Some("function_call") => {
                if let Item::Call {
                    item_id,
                    call_id,
                    name,
                    arguments,
                    done,
                    status,
                } = self.call_at(index)
                {
                    for (slot, key) in [(item_id, "id"), (call_id, "call_id"), (name, "name")] {
                        if let Some(v) = str_field(item, key).filter(|v| !v.is_empty()) {
                            *slot = v.to_string();
                        }
                    }
                    if let Some(a) = str_field(item, "arguments") {
                        *arguments = a.to_string();
                    }
                    *done = true;
                    *status = str_field(item, "status").map(str::to_string);
                }
            }
            Some("message") => {
                let text = message_text(item);
                let streamed = matches!(
                    self.items.get(&index),
                    Some(Item::Message { text }) if !text.is_empty()
                );
                // An endpoint that sends the finished message without text
                // deltas (or only the final object) still shows its text.
                if !streamed && !text.is_empty() {
                    self.push_text(index, &text);
                }
            }
            Some("reasoning") => {
                self.items
                    .insert(index, Item::Reasoning(stored_reasoning(item)));
            }
            _ => {
                self.items.entry(index).or_insert(Item::Other);
            }
        }
    }

    fn push_text(&mut self, index: u64, delta: &str) {
        if delta.is_empty() {
            return;
        }
        let entry = self.items.entry(index).or_insert_with(|| Item::Message {
            text: String::new(),
        });
        if let Item::Message { text } = entry {
            text.push_str(delta);
        }
        // Separate the text of two message items.
        if self.last_text_index.is_some_and(|last| last != index) && !self.text.ends_with('\n') {
            self.text.push_str("\n\n");
            let _ = self.sink.send(Delta::Text("\n\n".into()));
        }
        self.last_text_index = Some(index);
        self.text.push_str(delta);
        let _ = self.sink.send(Delta::Text(delta.to_string()));
    }

    fn terminal(&mut self, kind: &str, value: &Value) {
        self.terminal = true;
        let response = value
            .get("response")
            .filter(|r| r.is_object())
            .unwrap_or(value);
        self.status = str_field(response, "status")
            .map(str::to_string)
            .or_else(|| kind.strip_prefix("response.").map(str::to_string));
        if let Some(u) = response.get("usage").filter(|u| u.is_object()) {
            self.usage = usage(u);
        }
        self.incomplete_reason = response
            .pointer("/incomplete_details/reason")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(error) = response.get("error").filter(|e| !e.is_null()) {
            self.error = Some(error_text(error));
        }
        // Relays that only send the final object: take its output.
        if self.items.is_empty()
            && let Some(output) = response.get("output").and_then(Value::as_array)
        {
            for (i, item) in output.iter().enumerate() {
                self.item_done(Some(i as u64), item);
            }
        }
    }

    fn finish(
        self,
        provider: &str,
        names: &ToolNames,
        issuer: String,
        model: &str,
    ) -> Result<Completion, ProviderError> {
        let api_error = |message: String| ProviderError::Api {
            provider: provider.to_string(),
            message: redact(&message),
        };
        if let Some(message) = self.error {
            return Err(api_error(message));
        }
        let status = self.status.as_deref().unwrap_or_default();
        if matches!(status, "failed" | "cancelled") {
            return Err(api_error(format!("the response {status}")));
        }
        let pending_call = self
            .items
            .values()
            .any(|i| matches!(i, Item::Call { done: false, .. }));
        if !self.terminal && (self.items.is_empty() || pending_call) {
            return Err(ProviderError::Transport {
                provider: provider.to_string(),
                message: "the response stream ended before the response completed".into(),
            });
        }

        let completed = status == "completed";
        let out_of_tokens = status == "incomplete"
            && self.incomplete_reason.as_deref() == Some("max_output_tokens");
        let mut calls = Vec::new();
        let mut order = Vec::new();
        let mut reasoning = false;
        for (index, item) in self.items {
            match item {
                Item::Reasoning(stored) if !stored.is_null() => {
                    order.push(stored);
                    reasoning = true;
                }
                Item::Message { text } if !text.is_empty() => {
                    order.push(json!({"ref": "message"}));
                }
                Item::Call {
                    item_id,
                    call_id,
                    name,
                    arguments,
                    done,
                    status,
                } => {
                    // A call cut off mid-way is never run. Cut off by the
                    // output limit, it is kept without arguments, so the
                    // model can be told to split the work.
                    let finished = if done {
                        !matches!(status.as_deref(), Some("incomplete" | "in_progress"))
                    } else {
                        completed
                    };
                    if name.is_empty() || (!finished && !out_of_tokens) {
                        continue;
                    }
                    let id = if !call_id.trim().is_empty() {
                        call_id
                    } else if let Some(suffix) = item_id.strip_prefix("fc_") {
                        format!("call_{suffix}")
                    } else {
                        format!("call_{}_{index}", unique_suffix())
                    };
                    order.push(json!({"ref": "call", "call_id": id}));
                    calls.push(ToolCall {
                        id,
                        name: names.local(&name),
                        arguments: if finished {
                            parse_arguments(&arguments, provider)
                        } else {
                            Value::Null
                        },
                    });
                }
                _ => {}
            }
        }

        let stop = if out_of_tokens {
            StopReason::MaxTokens
        } else if !calls.is_empty() {
            StopReason::ToolUse
        } else if status == "incomplete" {
            match self.incomplete_reason.as_deref() {
                Some("max_output_tokens") => StopReason::MaxTokens,
                _ => StopReason::Unknown,
            }
        } else {
            StopReason::EndTurn
        };
        let provider_items = reasoning.then(|| ProviderItems {
            api: API.to_string(),
            issuer,
            model: model.to_string(),
            items: order,
        });
        Ok(Completion {
            message: Message::assistant(self.text, calls).with_provider_items(provider_items),
            usage: self.usage,
            stop,
        })
    }
}

/// What is kept of a reasoning item for replay: the encrypted content and
/// the summary the API requires alongside it. The id is dropped (with
/// `store: false` the server cannot look it up).
fn stored_reasoning(item: &Value) -> Value {
    let Some(encrypted) = str_field(item, "encrypted_content").filter(|e| !e.is_empty()) else {
        return Value::Null;
    };
    let summary: Vec<Value> = item
        .get("summary")
        .and_then(Value::as_array)
        .map(|parts| {
            parts
                .iter()
                .filter_map(|p| str_field(p, "text"))
                .map(|text| json!({"type": "summary_text", "text": text}))
                .collect()
        })
        .unwrap_or_default();
    json!({"type": "reasoning", "encrypted_content": encrypted, "summary": summary})
}

/// Answer text of a finished message item, refusals included.
fn message_text(item: &Value) -> String {
    item.get("content")
        .and_then(Value::as_array)
        .map(|parts| {
            parts
                .iter()
                .filter_map(|p| match str_field(p, "type") {
                    Some("output_text" | "text") => str_field(p, "text"),
                    Some("refusal") => str_field(p, "refusal"),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_arguments(arguments: &str, provider: &str) -> Value {
    if arguments.trim().is_empty() {
        return Value::Object(Default::default());
    }
    serde_json::from_str(arguments).unwrap_or_else(|_| {
        tracing::warn!(
            provider,
            "tool arguments were not valid JSON; using empty object"
        );
        Value::Object(Default::default())
    })
}

fn usage(u: &Value) -> Usage {
    let number = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| u.pointer(k).and_then(Value::as_u64))
            .unwrap_or(0)
    };
    Usage {
        prompt_tokens: number(&["/input_tokens", "/prompt_tokens"]),
        completion_tokens: number(&["/output_tokens", "/completion_tokens"]),
        cached_tokens: number(&[
            "/input_tokens_details/cached_tokens",
            "/prompt_tokens_details/cached_tokens",
        ]),
        cache_write_tokens: 0,
    }
}

/// `code: message` from an error object (or whichever of the two exists).
fn error_text(error: &Value) -> String {
    let field = |k: &str| match error.get(k) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    };
    match (field("code"), field("message")) {
        (code, message) if !code.is_empty() && !message.is_empty() => format!("{code}: {message}"),
        (code, message) if code.is_empty() && message.is_empty() => match error {
            Value::String(s) if !s.trim().is_empty() => s.trim().to_string(),
            _ => "the stream reported an error".to_string(),
        },
        (code, message) => format!("{code}{message}"),
    }
}

fn str_field<'v>(value: &'v Value, key: &str) -> Option<&'v str> {
    value.get(key).and_then(Value::as_str)
}

fn output_index(value: &Value) -> Option<u64> {
    value.get("output_index").and_then(Value::as_u64)
}

fn item_id(value: &Value) -> Option<&str> {
    str_field(value, "item_id")
}

fn unique_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{n:x}")
}

fn redact(body: &str) -> String {
    oscar_core::redact(body).chars().take(500).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str) -> ToolSpec {
        ToolSpec {
            name: name.into(),
            description: String::new(),
            parameters: json!({"type": "object", "properties": {}}),
            needs_approval: false,
        }
    }

    #[test]
    fn reasoning_models_are_everything_but_the_chat_era_families() {
        for m in [
            "gpt-5.6-luna",
            "openai/gpt-5",
            "o4-mini",
            "grok-4.5",
            "muse-spark-1.2",
        ] {
            assert!(is_reasoning_model(m), "{m}");
        }
        for m in [
            "gpt-4o",
            "gpt-4.1-mini",
            "gpt-4-turbo",
            "gpt-3.5-turbo",
            "chatgpt-4o-latest",
        ] {
            assert!(!is_reasoning_model(m), "{m}");
        }
    }

    #[test]
    fn verbosity_rides_in_text_for_the_models_that_take_it() {
        let mut request = CompletionRequest::new("gpt-5.1", vec![Message::user("hi")]);
        request.verbosity = Some(oscar_core::Verbosity::High);
        let names = ToolNames::new(&request.tools, &[]);
        let body = request_body(&request, &names, "oscar");
        assert_eq!(body["text"]["verbosity"], "high");
        request.model = "gpt-4.1".into();
        let body = request_body(&request, &names, "oscar");
        assert!(body.get("text").is_none());
    }

    #[test]
    fn developer_message_models_are_gpt_6_2_and_later() {
        for m in [
            "gpt-6.2",
            "gpt-6.2-sol",
            "gpt-6.10",
            "gpt-7",
            "gpt-7.1-mini",
            "openai/gpt-10",
        ] {
            assert!(uses_developer_message(m), "{m}");
        }
        for m in [
            "gpt-6",
            "gpt-6.1-sol",
            "gpt-5.6-luna",
            "gpt-60x",
            "grok-7",
            "gpt-6.2x",
        ] {
            assert!(!uses_developer_message(m), "{m}");
        }
    }

    #[test]
    fn reserved_tool_names_are_aliased_both_ways() {
        let reserved = vec!["web_search".to_string()];
        let tools = [spec("web_search"), spec("oscar_web_search"), spec("bash")];
        let names = ToolNames::new(&tools, &reserved);
        assert_eq!(names.wire("web_search"), "oscar_web_search_2");
        assert_eq!(names.local("oscar_web_search_2"), "web_search");
        assert_eq!(names.wire("oscar_web_search"), "oscar_web_search");
        assert_eq!(names.local("oscar_web_search"), "oscar_web_search");
        assert_eq!(names.wire("bash"), "bash");
        let none = ToolNames::new(&tools, &[]);
        assert_eq!(none.wire("web_search"), "web_search");
    }

    #[test]
    fn repeated_and_oversized_call_ids_stay_paired() {
        let mut ids = WireCallIds::default();
        assert_eq!(ids.for_call("functions.read:0"), "functions.read:0");
        assert_eq!(ids.for_output("functions.read:0"), "functions.read:0");
        assert_eq!(ids.for_call("functions.read:0"), "functions.read:0_dup1");
        assert_eq!(ids.for_output("functions.read:0"), "functions.read:0_dup1");
        let long = "x".repeat(100);
        let wire = ids.for_call(&long);
        assert!(
            wire.len() <= MAX_CALL_ID && wire.starts_with("call_"),
            "{wire}"
        );
        assert_eq!(ids.for_output(&long), wire);
    }

    #[test]
    fn error_text_reads_code_and_message() {
        assert_eq!(
            error_text(&json!({"code": "rate_limit", "message": "slow down"})),
            "rate_limit: slow down"
        );
        assert_eq!(error_text(&json!({"message": "boom"})), "boom");
        assert_eq!(error_text(&json!("plain")), "plain");
        assert_eq!(error_text(&json!({})), "the stream reported an error");
    }
}
