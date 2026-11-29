use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: serde_json::Value,
}

/// Items a provider returned with an assistant message that it needs back,
/// verbatim, on later turns of the same conversation: the Responses API's
/// encrypted reasoning, Anthropic's signed thinking blocks. Opaque to
/// everything except the adapter that wrote them; other adapters ignore them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderItems {
    /// The wire protocol that produced the items (`"responses"`).
    pub api: String,
    /// Opaque id of the endpoint that minted them. Items are only valid
    /// there, so an adapter talking to another endpoint drops them.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub issuer: String,
    /// The model that minted them; encrypted reasoning is sealed to it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(default)]
    pub items: Vec<serde_json::Value>,
}

/// A file a tool produced for the user (spoken audio, say). Surfaces that
/// can deliver files send it; the others show the path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub path: std::path::PathBuf,
    pub mime: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// Provider-opaque state to replay with this message. Absent for most
    /// messages and in sessions written before it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_items: Option<ProviderItems>,
}

/// `ProviderItems::api` of what a chat-completions reply keeps to send
/// back: the model's reasoning (`reasoning_content` or `reasoning`) and
/// what the provider attached to its tool calls. Written by the
/// OpenAI-compatible adapter; counted here in the context estimate.
pub const CHAT_REASONING_API: &str = "chat-reasoning";

impl ProviderItems {
    /// The reasoning text these items send back with their message
    /// (chat-completions reasoning), in characters; 0 for other items.
    pub fn reasoning_chars(&self) -> usize {
        if self.api != CHAT_REASONING_API {
            return 0;
        }
        let text: usize = self
            .items
            .iter()
            .flat_map(|item| ["reasoning_content", "reasoning"].map(|k| item.get(k)))
            .flatten()
            .filter_map(|v| v.as_str())
            .map(str::len)
            .sum();
        // OpenRouter's structured reasoning goes back instead of the text.
        let details: usize = self
            .items
            .iter()
            .filter_map(|item| item.get("reasoning_details"))
            .map(|d| d.to_string().len())
            .sum();
        if details > 0 { details } else { text }
    }
}

/// `ProviderItems::api` values whose items are bound to the exact
/// conversation before them (Anthropic's signed thinking, directly or through
/// Bedrock): once earlier messages change they are no longer valid, and are
/// dropped rather than replayed.
pub const PREFIX_BOUND_APIS: &[&str] = &["anthropic", "bedrock-converse"];

impl ProviderItems {
    /// Bound to the conversation before them (see [`PREFIX_BOUND_APIS`]).
    pub fn prefix_bound(&self) -> bool {
        PREFIX_BOUND_APIS.contains(&self.api.as_str())
    }
}

impl Message {
    /// Drop provider items that are only valid after the exact conversation
    /// that produced them (see [`PREFIX_BOUND_APIS`]).
    pub fn drop_prefix_bound_items(&mut self) {
        if self
            .provider_items
            .as_ref()
            .is_some_and(|p| p.prefix_bound())
        {
            self.provider_items = None;
        }
    }

    pub fn system(text: impl Into<String>) -> Self {
        Self::text(Role::System, text)
    }

    pub fn user(text: impl Into<String>) -> Self {
        Self::text(Role::User, text)
    }

    pub fn text(role: Role, text: impl Into<String>) -> Self {
        Self {
            role,
            content: text.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            provider_items: None,
        }
    }

    pub fn assistant(text: impl Into<String>, tool_calls: Vec<ToolCall>) -> Self {
        Self {
            role: Role::Assistant,
            content: text.into(),
            tool_calls,
            tool_call_id: None,
            provider_items: None,
        }
    }

    pub fn tool_result(call_id: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            role: Role::Tool,
            content: text.into(),
            tool_calls: Vec::new(),
            tool_call_id: Some(call_id.into()),
            provider_items: None,
        }
    }

    /// Attach provider-opaque items to replay with this message.
    pub fn with_provider_items(mut self, items: Option<ProviderItems>) -> Self {
        self.provider_items = items;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_without_provider_items_serialise_as_before() {
        let old = r#"{"role":"assistant","content":"hi","tool_calls":[{"id":"c1","name":"bash","arguments":{}}]}"#;
        let msg: Message = serde_json::from_str(old).unwrap();
        assert_eq!(msg.provider_items, None);
        assert_eq!(serde_json::to_string(&msg).unwrap(), old);
    }

    #[test]
    fn provider_items_round_trip() {
        let msg = Message::assistant("ok", Vec::new()).with_provider_items(Some(ProviderItems {
            api: "responses".into(),
            issuer: "abc".into(),
            model: "gpt-x".into(),
            items: vec![serde_json::json!({"type": "reasoning", "encrypted_content": "e"})],
        }));
        let text = serde_json::to_string(&msg).unwrap();
        assert_eq!(serde_json::from_str::<Message>(&text).unwrap(), msg);
    }
}

/// Tokens one request (or a whole turn) used. `prompt_tokens` counts every
/// input token, cached or not; `cached_tokens` and `cache_write_tokens` are
/// the parts of it read from and written to the provider's prompt cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    /// Input tokens written to the cache (billed above the input price by
    /// Anthropic and Bedrock). Absent in usage recorded before it existed.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cache_write_tokens: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Usage {
    pub fn add(&mut self, other: Usage) {
        self.prompt_tokens += other.prompt_tokens;
        self.completion_tokens += other.completion_tokens;
        self.cached_tokens += other.cached_tokens;
        self.cache_write_tokens += other.cache_write_tokens;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    EndTurn,
    ToolUse,
    MaxTokens,
    StopSequence,
    Unknown,
}
