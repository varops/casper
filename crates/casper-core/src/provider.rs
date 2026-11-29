use crate::message::{Message, StopReason, Usage};
use async_trait::async_trait;
use thiserror::Error;

/// The output cap a request asks for when nobody chose one (the agent gets
/// the model's real limit from its caller; see `max_output_tokens`).
pub const DEFAULT_MAX_OUTPUT_TOKENS: u32 = 16_384;

/// How hard the model should think before it answers, where the provider has
/// such a setting. Each adapter maps it to its API (OpenAI reasoning effort,
/// Anthropic extended thinking, OpenRouter's `reasoning`); adapters for APIs
/// without one ignore it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum ReasoningEffort {
    /// As little reasoning as the model allows (off where it can be turned off).
    None,
    /// A token of reasoning: OpenAI's `minimal`; `low` where an API has no
    /// such level.
    Minimal,
    Low,
    Medium,
    High,
    /// The deepest setting the model has (`high` where there is no `xhigh`).
    Xhigh,
    /// Beyond `xhigh` where the API has it (Anthropic's `max`); the deepest
    /// level the model has elsewhere.
    Max,
}

impl ReasoningEffort {
    pub const ALL: [ReasoningEffort; 7] = [
        ReasoningEffort::None,
        ReasoningEffort::Minimal,
        ReasoningEffort::Low,
        ReasoningEffort::Medium,
        ReasoningEffort::High,
        ReasoningEffort::Xhigh,
        ReasoningEffort::Max,
    ];

    /// The level names, lowest first, for messages.
    pub const NAMES: &'static str = "none, minimal, low, medium, high, xhigh, max";

    /// `none`, `minimal`, `low`, `medium`, `high`, `xhigh` or `max` (also
    /// `off`, `min`, `med`, `x-high`, `maximum`), case-insensitively.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => Some(Self::None),
            "minimal" | "min" => Some(Self::Minimal),
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            "xhigh" | "x-high" => Some(Self::Xhigh),
            "max" | "maximum" => Some(Self::Max),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Xhigh => "xhigh",
            Self::Max => "max",
        }
    }
}

impl std::fmt::Display for ReasoningEffort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CompletionRequest {
    pub model: String,
    pub messages: Vec<Message>,
    pub tools: Vec<crate::tool::ToolSpec>,
    pub max_tokens: u32,
    pub temperature: f32,
    /// The conversation this request belongs to (a session id). Relays that
    /// pin a conversation to one backend use it for affinity; adapters must
    /// not send it verbatim, and most ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<String>,
    /// Which user turn this request belongs to, unique in the process (see
    /// [`next_turn`]). A provider that switched to a fallback stays on it for
    /// the rest of the turn and tries its primary again on the next one.
    /// Adapters never send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<u64>,
    /// How hard to think. `None`: send nothing, the provider's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<ReasoningEffort>,
    /// Mark the stable prefix (system prompt, tools, recent messages) for
    /// prompt caching on APIs that need it marked (Anthropic, Bedrock, and
    /// Anthropic models through OpenRouter). APIs that cache prefixes on
    /// their own ignore it.
    #[serde(default = "default_cache")]
    pub cache: bool,
    /// The tools are listed (the history refers to them) but the model must
    /// not call one: the wrap-up at the end of a turn's budget.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_tools: bool,
    /// How long the marked prefix stays cached, where the API lets the
    /// caller choose (Anthropic's `cache_control` TTL). Others ignore it.
    #[serde(default, skip_serializing_if = "CacheTtl::is_short")]
    pub cache_ttl: CacheTtl,
    /// Ask for priority processing (`/fast`) where the provider offers it
    /// (OpenAI's `service_tier: "priority"`, Anthropic's fast mode). An
    /// adapter told nothing about it (see `Wire::fast_body`) sends nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub priority: bool,
    /// How long the reply should be (`low`, `medium`, `high`;
    /// `text_verbosity`), where the model takes it (OpenAI's GPT-5 models).
    /// `None`: send nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verbosity: Option<crate::provider::Verbosity>,
}

/// How long a cached prompt prefix lives where the API takes a choice.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheTtl {
    /// Five minutes (the APIs' default): one-shot runs, requests that follow
    /// each other quickly.
    #[default]
    Short,
    /// An hour: a conversation paced by a person, where minutes pass
    /// between turns. Writing it costs more, reading it the same.
    Long,
}

impl CacheTtl {
    /// `5m`/`short` or `1h`/`long`.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "5m" | "5min" | "short" | "300" | "300s" => Some(Self::Short),
            "1h" | "60m" | "long" | "3600" | "3600s" => Some(Self::Long),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Short => "5m",
            Self::Long => "1h",
        }
    }

    pub fn is_short(&self) -> bool {
        *self == Self::Short
    }
}

fn default_cache() -> bool {
    true
}

impl CompletionRequest {
    pub fn new(model: impl Into<String>, messages: Vec<Message>) -> Self {
        Self {
            model: model.into(),
            messages,
            tools: Vec::new(),
            max_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
            temperature: 0.0,
            conversation: None,
            turn: None,
            reasoning: None,
            cache: true,
            no_tools: false,
            cache_ttl: CacheTtl::Short,
            priority: false,
            verbosity: None,
        }
    }
}

/// How long a reply should be (`text_verbosity`), for the models that take
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verbosity {
    Low,
    Medium,
    High,
}

impl Verbosity {
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// A fresh turn id, unique for the life of the process.
pub fn next_turn() -> u64 {
    static TURN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    TURN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

#[derive(Debug, Clone)]
pub enum Delta {
    Text(String),
    /// Something the user should know about how the request was served (a
    /// fallback provider answered it), said in plain words. Never model
    /// output, never part of the reply.
    Notice(String),
    /// Reasoning the model shared while it worked (a summary of its
    /// thinking). Not part of the reply; shown only where the user asked.
    Reasoning(String),
}

#[derive(Debug, Clone)]
pub struct Completion {
    pub message: Message,
    pub usage: Usage,
    pub stop: StopReason,
}

#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("provider {provider} returned HTTP {status}: {body}")]
    Http {
        provider: String,
        status: u16,
        body: String,
        /// Seconds the provider asked to wait before trying again (its
        /// `Retry-After` header), when it said.
        retry_after: Option<u64>,
    },
    #[error("provider {provider}: {message}")]
    Transport { provider: String, message: String },
    #[error("provider {provider} returned an unparseable body: {message}")]
    Decode { provider: String, message: String },
    /// The provider accepted the request but reported a failure inside the
    /// response (a stream `error` event, a failed response).
    #[error("provider {provider} reported an error: {message}")]
    Api { provider: String, message: String },
    #[error("provider {0} is not configured")]
    NotConfigured(String),
    /// The provider cannot serve this model through any API surface Casper
    /// implements. Never answered by silently falling back to another API.
    #[error("provider {provider}: model '{model}' {reason}")]
    Unsupported {
        provider: String,
        model: String,
        reason: String,
    },
}

/// Words providers use when a request is longer than the model's window.
pub const CONTEXT_PHRASES: &[&str] = &[
    "context length",
    "context_length",
    "context window",
    "context_window",
    "maximum context",
    "prompt is too long",
    "input is too long",
    "too many tokens",
    "too many input tokens",
    "reduce the length",
    "exceeds the model's maximum",
    "input length",
    "context size",
    "token limit",
    "exceeds the limit",
    "request entity too large",
    "payload too large",
];

/// A rate limit's words ("token limit per minute"), which share phrases
/// with an overflow's.
pub fn speaks_of_rate(lower: &str) -> bool {
    [
        "rate limit",
        "rate_limit",
        "per minute",
        "per hour",
        "per day",
        "tpm",
        "rpm",
    ]
    .iter()
    .any(|w| lower.contains(w))
}

impl ProviderError {
    /// An HTTP error without a `Retry-After`.
    pub fn http(provider: impl Into<String>, status: u16, body: impl Into<String>) -> Self {
        Self::Http {
            provider: provider.into(),
            status,
            body: body.into(),
            retry_after: None,
        }
    }

    /// How long the provider asked to wait before the next attempt.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            Self::Http {
                retry_after: Some(secs),
                ..
            } => Some(std::time::Duration::from_secs(*secs)),
            _ => None,
        }
    }

    /// A failure that may pass if the same request is sent again a little
    /// later: a server error or an overloaded provider, a timeout or a
    /// dropped or stalled connection, a rate limit (not a used-up quota).
    /// A refused key, a bad request or a conversation too long never are.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Http { status, body, .. } => match *status {
                429 => {
                    let body = body.to_ascii_lowercase();
                    !["insufficient_quota", "quota", "billing", "credit"]
                        .iter()
                        .any(|w| body.contains(w))
                }
                408 | 425 | 500..=599 => true,
                _ => false,
            },
            Self::Transport { .. } => true,
            Self::Api { message, .. } => {
                let text = message.to_ascii_lowercase();
                !CONTEXT_PHRASES.iter().any(|p| text.contains(p))
                    && [
                        "overloaded",
                        "rate limit",
                        "rate_limit",
                        "server_error",
                        "server error",
                        "internal error",
                        "timeout",
                        "timed out",
                        "temporarily unavailable",
                        "service unavailable",
                    ]
                    .iter()
                    .any(|p| text.contains(p))
            }
            _ => false,
        }
    }

    /// What went wrong in a few words, never the provider's body (it can
    /// echo the request): `HTTP 503`, `the connection timed out`.
    pub fn short_reason(&self) -> String {
        match self {
            Self::Http { status: 429, .. } => "rate limited (HTTP 429)".to_string(),
            Self::Http { status, .. } => format!("HTTP {status}"),
            Self::Transport { message, .. } => {
                let text = message.to_ascii_lowercase();
                if text.contains("stalled") || text.contains("no progress") {
                    "the reply stalled".to_string()
                } else if text.contains("timed out") || text.contains("timeout") {
                    "the connection timed out".to_string()
                } else {
                    "network error".to_string()
                }
            }
            Self::Api { .. } => "the provider reported an error".to_string(),
            Self::Decode { .. } => "an unreadable reply".to_string(),
            Self::NotConfigured(_) => "not configured".to_string(),
            Self::Unsupported { .. } => "unsupported model".to_string(),
        }
    }

    /// The provider an error came from.
    pub fn provider(&self) -> &str {
        match self {
            Self::Http { provider, .. }
            | Self::Transport { provider, .. }
            | Self::Decode { provider, .. }
            | Self::Api { provider, .. }
            | Self::Unsupported { provider, .. } => provider,
            Self::NotConfigured(provider) => provider,
        }
    }

    /// The provider's own words (body or message), when it said any.
    fn said(&self) -> Option<&str> {
        match self {
            Self::Http { body, .. } => Some(body),
            Self::Api { message, .. } => Some(message),
            _ => None,
        }
    }

    /// HTTP 400/413/422 (or a reported error) saying the request does not fit
    /// the model's context window. HTTP 413 (payload too large) says so
    /// whatever its words.
    pub fn is_context_overflow(&self) -> bool {
        if matches!(self, Self::Http { status: 413, .. }) {
            return true;
        }
        let fits = match self {
            Self::Http { status, .. } => matches!(status, 400 | 413 | 422),
            Self::Api { .. } => true,
            _ => false,
        };
        fits && self.said().is_some_and(|text| {
            let text = text.to_ascii_lowercase();
            CONTEXT_PHRASES.iter().any(|p| text.contains(p)) && !speaks_of_rate(&text)
        })
    }

    /// An HTTP 400 that may be an overflow worded in a way Casper does not
    /// know: its words speak of size (tokens, length, a limit, the context)
    /// or say nothing. On a long conversation compacting is tried before the
    /// turn fails. One that names another cause (a privacy setting, a key,
    /// an unknown model, a content policy) is not: compacting would rewrite
    /// the conversation for nothing.
    pub fn may_be_overflow(&self) -> bool {
        let Self::Http {
            status: 400, body, ..
        } = self
        else {
            return false;
        };
        let lower = body.to_ascii_lowercase();
        if speaks_of_rate(&lower) {
            return false;
        }
        let said = lower.trim().trim_matches(|c| c == '{' || c == '}').trim();
        said.is_empty()
            || [
                "token",
                "length",
                "too long",
                "too large",
                "size",
                "limit",
                "exceed",
                "context",
            ]
            .iter()
            .any(|w| lower.contains(w))
    }

    /// A refused request (HTTP 400/422) whose words mention one of `words`.
    pub fn refused_mentioning(&self, words: &[&str]) -> bool {
        let refused = matches!(
            self,
            Self::Http {
                status: 400 | 422,
                ..
            }
        );
        refused
            && self.said().is_some_and(|text| {
                let text = text.to_ascii_lowercase();
                words.iter().any(|w| text.contains(w))
            })
    }

    /// The context window an error message states, when it states one
    /// ("maximum context length is 131072 tokens").
    pub fn stated_window(&self) -> Option<u64> {
        let text = self.said()?.to_ascii_lowercase();
        for phrase in [
            "maximum context length is",
            "maximum context length of",
            "context length is",
            "context length of",
            "context window is",
            "context window of",
            "context window size of",
        ] {
            let Some(at) = text.find(phrase) else {
                continue;
            };
            let rest = &text[at + phrase.len()..];
            let digits: String = rest
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit() || *c == ',' || *c == '_')
                .filter(char::is_ascii_digit)
                .collect();
            if let Ok(n) = digits.parse::<u64>()
                && n >= 1000
            {
                return Some(n);
            }
        }
        // Anthropic: "prompt is too long: 215000 tokens > 200000 maximum".
        if text.contains("prompt is too long")
            && let Some((_, rest)) = text.split_once('>')
        {
            let n = first_number(rest)?;
            return (n >= 1000).then_some(n);
        }
        None
    }

    /// The output cap the provider says it allows, when it refused
    /// `requested` as too large: "max_tokens: 64000 > 32000, which is the
    /// maximum allowed", "the valid range of max_tokens is [1, 8192]",
    /// "input length and `max_tokens` exceed context limit: 190000 + 21333 >
    /// 200000", vLLM's "(30000 in the messages, 16384 in the completion)".
    /// `None` when the error is about something else.
    pub fn allowed_output_tokens(&self, requested: u32) -> Option<u32> {
        let requested = u64::from(requested);
        let text = self.said()?.to_ascii_lowercase();
        let about_output = [
            "max_tokens",
            "max_output_tokens",
            "max_completion_tokens",
            "maxtokens",
            "output tokens",
            "completion tokens",
            "in the completion",
        ]
        .iter()
        .any(|w| text.contains(w));
        if !about_output
            || !matches!(
                self,
                Self::Http {
                    status: 400 | 413 | 422,
                    ..
                }
            )
        {
            return None;
        }
        let margin = 256;
        // "input + max_tokens > limit": what is left of the window.
        if let Some((sum, limit)) = text.split_once('>')
            && let Some((left, right)) = sum.rsplit_once('+')
        {
            let input = last_number(left);
            let asked = first_number(right);
            let limit = first_number(limit);
            if let (Some(input), Some(asked), Some(limit)) = (input, asked, limit)
                && asked == requested
                && limit > input + margin
            {
                return clamp_output(limit - input - margin, requested);
            }
        }
        // vLLM: the window, and how much of it the messages took.
        if let (Some(window), Some(at)) = (self.stated_window(), text.find(" in the messages")) {
            let used = last_number(&text[..at])?;
            if window > used + margin {
                return clamp_output(window - used - margin, requested);
            }
            return None;
        }
        // Otherwise the largest number below what was asked for.
        numbers(&text)
            .into_iter()
            .filter(|n| *n >= 256 && *n < requested)
            .max()
            .and_then(|n| clamp_output(n, requested))
    }
}

fn clamp_output(n: u64, requested: u64) -> Option<u32> {
    (n >= 256 && n < requested).then(|| n.min(u64::from(u32::MAX)) as u32)
}

/// Every number in `text` (thousands separators allowed).
fn numbers(text: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let mut digits = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            digits.push(c);
        } else if c == ',' && !digits.is_empty() && chars.peek().is_some_and(char::is_ascii_digit) {
            continue;
        } else if !digits.is_empty() {
            out.extend(digits.parse::<u64>().ok());
            digits.clear();
        }
    }
    if !digits.is_empty() {
        out.extend(digits.parse::<u64>().ok());
    }
    out
}

fn first_number(text: &str) -> Option<u64> {
    numbers(text).first().copied()
}

fn last_number(text: &str) -> Option<u64> {
    numbers(text).last().copied()
}

pub type DeltaSink = tokio::sync::mpsc::UnboundedSender<Delta>;

#[async_trait]
pub trait Provider: Send + Sync {
    fn name(&self) -> &str;

    /// Complete one turn. Text deltas are pushed to `sink` as they arrive; the
    /// returned completion carries the final assistant message.
    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError>;
}

#[async_trait]
impl<T: Provider + ?Sized> Provider for Box<T> {
    fn name(&self) -> &str {
        (**self).name()
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        (**self).complete(request, sink).await
    }
}

#[async_trait]
impl<T: Provider + ?Sized> Provider for std::sync::Arc<T> {
    fn name(&self) -> &str {
        (**self).name()
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        (**self).complete(request, sink).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http(status: u16, body: &str) -> ProviderError {
        ProviderError::http("p", status, body)
    }

    #[test]
    fn efforts_parse_and_print() {
        assert_eq!(
            ReasoningEffort::parse(" HIGH "),
            Some(ReasoningEffort::High)
        );
        assert_eq!(ReasoningEffort::parse("off"), Some(ReasoningEffort::None));
        // `max` is a level of its own (Anthropic's deepest), above `xhigh`;
        // `minimal` sits between `none` and `low`.
        assert_eq!(ReasoningEffort::parse("max"), Some(ReasoningEffort::Max));
        assert_eq!(
            ReasoningEffort::parse("x-high"),
            Some(ReasoningEffort::Xhigh)
        );
        assert_eq!(
            ReasoningEffort::parse("minimal"),
            Some(ReasoningEffort::Minimal)
        );
        assert!(ReasoningEffort::Minimal < ReasoningEffort::Low);
        assert!(ReasoningEffort::Max > ReasoningEffort::Xhigh);
        assert_eq!(ReasoningEffort::parse("turbo"), None);
        for e in ReasoningEffort::ALL {
            assert_eq!(ReasoningEffort::parse(e.as_str()), Some(e));
        }
    }

    #[test]
    fn requests_from_before_these_fields_still_parse() {
        let old = r#"{"model":"m","messages":[],"tools":[],"max_tokens":10,"temperature":0.0}"#;
        let request: CompletionRequest = serde_json::from_str(old).unwrap();
        assert!(request.cache && !request.no_tools && request.reasoning.is_none());
    }

    #[test]
    fn a_400_may_be_an_overflow_only_when_it_speaks_of_size_or_says_nothing() {
        assert!(http(400, "").may_be_overflow());
        assert!(http(400, "{}").may_be_overflow());
        assert!(http(400, "input exceeds what this model takes").may_be_overflow());
        assert!(http(400, "Request too large for this endpoint").may_be_overflow());
        assert!(!http(400, "This model trains on request data. Turn it on.").may_be_overflow());
        assert!(!http(400, "Invalid API key").may_be_overflow());
        assert!(!http(400, "token limit per minute reached").may_be_overflow());
        assert!(
            !http(413, "").may_be_overflow(),
            "413 is an overflow anyway"
        );
        assert!(!http(422, "too long").may_be_overflow());
    }

    #[test]
    fn context_overflow_and_windows_are_read_from_errors() {
        let e = http(
            400,
            "This model's maximum context length is 131,072 tokens. However…",
        );
        assert!(e.is_context_overflow());
        assert_eq!(e.stated_window(), Some(131_072));
        let e = http(400, "prompt is too long: 215000 tokens > 200000 maximum");
        assert!(e.is_context_overflow());
        assert_eq!(e.stated_window(), Some(200_000));
        assert!(!http(400, "bad tool schema").is_context_overflow());
        assert!(!http(500, "context length").is_context_overflow());
    }

    #[test]
    fn allowed_output_tokens_are_read_from_refusals() {
        let anthropic = http(
            400,
            "max_tokens: 64000 > 32000, which is the maximum allowed number of output tokens",
        );
        assert_eq!(anthropic.allowed_output_tokens(64_000), Some(32_000));
        let deepseek = http(
            400,
            "Invalid max_tokens value, the valid range of max_tokens is [1, 8192]",
        );
        assert_eq!(deepseek.allowed_output_tokens(16_384), Some(8192));
        let window = http(
            400,
            "input length and `max_tokens` exceed context limit: 190000 + 21333 > 200000, \
             decrease input length or `max_tokens` and try again",
        );
        assert_eq!(window.allowed_output_tokens(21_333), Some(9_744));
        let vllm = http(
            400,
            "This model's maximum context length is 32768 tokens. However, you requested \
             40000 tokens (23616 in the messages, 16384 in the completion).",
        );
        assert_eq!(vllm.allowed_output_tokens(16_384), Some(8_896));
        assert_eq!(
            http(400, "unknown field tools").allowed_output_tokens(16_384),
            None
        );
        assert_eq!(
            http(500, "max_tokens 8192").allowed_output_tokens(16_384),
            None
        );
    }
}
