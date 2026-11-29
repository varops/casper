//! Provider registry: which providers Casper knows (the table in
//! [`crate::profiles`]), how a model id and base URL are normalised, and
//! which API surface each model needs.

use crate::affinity::{Affinity, is_opencode_host};
use crate::credential::{Credential, Refreshing};
use crate::openai::ReasoningWire;
use crate::profiles::{self, Headers, PROFILES, ProviderSpec, Routes};
use crate::responses::OPENCODE_RESERVED_TOOL_NAMES;
use crate::wire::{AuthStyle, Wire, split_query, user_agent};
use crate::{Anthropic, OpenAiCompat, Responses};
use casper_core::{Provider, ProviderError};

/// A provider id from the table. Only ids in the table can be made, so
/// [`ProviderId::spec`] always finds its row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProviderId(&'static str);

#[allow(non_upper_case_globals)]
impl ProviderId {
    pub const OpenCodeGo: Self = Self("opencode-go");
    pub const OpenRouter: Self = Self("openrouter");
    pub const OpenAiCompatible: Self = Self("openai-compatible");
    pub const Anthropic: Self = Self("anthropic");

    /// Every provider, in table order.
    pub const ALL: [ProviderId; profiles::COUNT] = {
        let mut out = [ProviderId(""); profiles::COUNT];
        let mut i = 0;
        while i < profiles::COUNT {
            out[i] = ProviderId(PROFILES[i].id);
            i += 1;
        }
        out
    };

    /// Parse a canonical id or an alias, case-insensitively. `openai` stays
    /// an alias of `openai-compatible` so existing setups keep working.
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim().to_ascii_lowercase();
        PROFILES
            .iter()
            .find(|p| p.id == value || p.aliases.contains(&value.as_str()))
            .map(|p| Self(p.id))
    }

    pub fn id(self) -> &'static str {
        self.0
    }

    pub fn spec(self) -> &'static ProviderSpec {
        PROFILES
            .iter()
            .find(|p| p.id == self.0)
            .unwrap_or(&PROFILES[0])
    }

    /// Providers offered in pickers (pre-release rows are left out).
    pub fn listed() -> impl Iterator<Item = ProviderId> {
        Self::ALL.into_iter().filter(|p| !p.spec().hidden)
    }

    /// All listed canonical ids, for error messages.
    pub fn ids() -> String {
        Self::listed()
            .map(|p| p.id())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl std::fmt::Display for ProviderId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

/// The wire protocol a model is served through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiMode {
    /// OpenAI `POST {base}/chat/completions`, bearer auth.
    ChatCompletions,
    /// Anthropic `POST {base}/v1/messages`, `x-api-key` + `anthropic-version`.
    AnthropicMessages,
    /// OpenAI Responses API `POST {base}/responses`, bearer auth.
    Responses,
    /// AWS Bedrock `POST {base}/model/{id}/converse`, SigV4 or a Bedrock
    /// API key.
    BedrockConverse,
    /// The user's own signed-in Claude Code program (`{base}` is the
    /// program), driven over stream-json; see [`crate::claude_code`].
    ClaudeCode,
}

impl ApiMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::ChatCompletions => "chat-completions",
            Self::AnthropicMessages => "anthropic-messages",
            Self::Responses => "responses",
            Self::BedrockConverse => "bedrock-converse",
            Self::ClaudeCode => "claude-code",
        }
    }

    /// Whether Casper has an adapter for this surface. All of them do today;
    /// a surface added here without an adapter must return false so `build`
    /// refuses it instead of falling back to another API.
    pub fn supported(self) -> bool {
        match self {
            Self::ChatCompletions
            | Self::AnthropicMessages
            | Self::Responses
            | Self::BedrockConverse
            | Self::ClaudeCode => true,
        }
    }
}

type RouteTable = &'static [(&'static [&'static str], ApiMode)];

/// OpenCode Go serves models through different APIs, chosen by model family.
/// Checked in order; anything else is chat completions.
const OPENCODE_GO_ROUTES: RouteTable = &[
    (&["gpt-", "grok-", "muse-spark"], ApiMode::Responses),
    (
        &["claude-", "minimax-", "qwen", "union-alpha"],
        ApiMode::AnthropicMessages,
    ),
];

/// OpenCode Zen's families.
const OPENCODE_ZEN_ROUTES: RouteTable = &[
    (&["claude-", "union-alpha"], ApiMode::AnthropicMessages),
    (&["gpt-", "grok-", "muse-spark"], ApiMode::Responses),
    (&["qwen"], ApiMode::AnthropicMessages),
];

/// Azure deployments that only accept the Responses API.
const AZURE_RESPONSES_PREFIXES: &[&str] = &["codex", "gpt-5", "o1", "o3", "o4"];

/// Azure's `api-version` defaults: Anthropic endpoints need one, and so do
/// the pre-v1 `/openai/deployments/...` paths (the v1 endpoint takes none).
const AZURE_ANTHROPIC_API_VERSION: &str = "2025-04-15";
const AZURE_DEPLOYMENTS_API_VERSION: &str = "2024-10-21";

/// The id to send to the provider. OpenCode wants the bare slug
/// (`opencode-go/glm-5.3` → `glm-5.3`); Gemini's list prefixes ids with
/// `models/`; OpenRouter ids stay namespaced (`vendor/model`), and other
/// providers are passed through.
pub fn normalize_model(provider: ProviderId, model: &str) -> String {
    let model = model.trim();
    let spec = provider.spec();
    let own = format!("{}/", spec.id);
    let prefixes: &[&str] = match spec.routes {
        Routes::OpenCodeGo => &[own.as_str()],
        Routes::OpenCodeZen => &[own.as_str(), "opencode/"],
        _ => &[spec.strip_prefix],
    };
    for prefix in prefixes.iter().filter(|p| !p.is_empty()) {
        if model.len() > prefix.len()
            && model
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        {
            return model[prefix.len()..].to_string();
        }
    }
    model.to_string()
}

fn route(table: RouteTable, slug: &str) -> ApiMode {
    table
        .iter()
        .find(|(prefixes, _)| prefixes.iter().any(|p| slug.starts_with(p)))
        .map(|(_, mode)| *mode)
        .unwrap_or(ApiMode::ChatCompletions)
}

/// A URL that mandates the Anthropic protocol: an `/anthropic` path, or Kimi
/// Code's `/coding` endpoint.
fn url_mode(base: &str) -> Option<ApiMode> {
    let (base, _) = split_query(base);
    let url = reqwest::Url::parse(&base).ok()?;
    let path = url.path().trim_end_matches('/').to_ascii_lowercase();
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    if path.ends_with("/anthropic")
        || path.ends_with("/anthropic/v1")
        || (host == "api.kimi.com" && path.starts_with("/coding"))
    {
        return Some(ApiMode::AnthropicMessages);
    }
    None
}

/// Which API surface serves `model` on `provider` at its default base URL.
pub fn api_mode(provider: ProviderId, model: &str) -> ApiMode {
    api_mode_at(provider, model, provider.spec().default_base)
}

/// Which API surface serves `model` on `provider` at `base`.
pub fn api_mode_at(provider: ProviderId, model: &str, base: &str) -> ApiMode {
    let spec = provider.spec();
    let slug = normalize_model(provider, model).to_ascii_lowercase();
    match spec.routes {
        Routes::OpenCodeGo => route(OPENCODE_GO_ROUTES, &slug),
        Routes::OpenCodeZen => route(OPENCODE_ZEN_ROUTES, &slug),
        Routes::Azure => {
            if url_mode(base) == Some(ApiMode::AnthropicMessages) {
                return ApiMode::AnthropicMessages;
            }
            let bare = slug.rsplit('/').next().unwrap_or_default();
            if AZURE_RESPONSES_PREFIXES.iter().any(|p| bare.starts_with(p)) {
                ApiMode::Responses
            } else {
                ApiMode::ChatCompletions
            }
        }
        Routes::Fixed => match url_mode(base) {
            Some(mode) if spec.detect_url => mode,
            _ => spec.mode,
        },
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host,
        "localhost" | "127.0.0.1" | "::1" | "[::1]" | "0.0.0.0"
    )
}

/// True when `base` points at this machine.
pub fn is_loopback(base: &str) -> bool {
    reqwest::Url::parse(base.trim())
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|h| is_loopback_host(&h))
}

/// The base URL to use for `mode`.
///
/// For the OpenCode relays the normalisation is symmetric, so a URL stored
/// while one mode was active still works for the other:
/// - Anthropic messages: drop a trailing `/v1` (the adapter appends
///   `/v1/messages` itself);
/// - chat completions and Responses (both under `/v1`) on an official
///   `opencode.ai` host: make sure the path ends in `/v1`, and heal the relay
///   path to the provider's own (`/zen/go` for Go, `/zen` for Zen);
/// - custom hosts (proxies) are left alone apart from the Anthropic strip.
///
/// Every other provider loses a trailing slash, and a trailing `/v1` in
/// Anthropic mode. A query string (Azure's `api-version`) is kept. Only the
/// path is edited.
pub fn normalize_base(provider: ProviderId, mode: ApiMode, base: &str) -> String {
    let base = base.trim();
    let (head, query) = match base.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (base, None),
    };
    let head = head.trim_end_matches('/');
    let normalized = normalize_path(provider, mode, head);
    match query {
        Some(q) if !q.is_empty() => format!("{normalized}?{q}"),
        _ => normalized,
    }
}

fn normalize_path(provider: ProviderId, mode: ApiMode, base: &str) -> String {
    let base = base.to_string();
    if base.is_empty() {
        return base;
    }
    let Ok(mut url) = reqwest::Url::parse(&base) else {
        return base;
    };
    let spec = provider.spec();
    let relay = match spec.routes {
        Routes::OpenCodeGo => Some("/zen/go"),
        Routes::OpenCodeZen => Some("/zen"),
        _ => None,
    };
    let mut path = url.path().trim_end_matches('/').to_string();
    let original = path.clone();
    match relay {
        Some(relay) => {
            let official = is_opencode_host(&base);
            if official && matches!(path.as_str(), "/zen" | "/zen/v1" | "/zen/go" | "/zen/go/v1") {
                let had_v1 = path.ends_with("/v1");
                path = format!("{relay}{}", if had_v1 { "/v1" } else { "" });
            }
            if mode == ApiMode::AnthropicMessages {
                if let Some(stripped) = path.strip_suffix("/v1") {
                    path = stripped.to_string();
                }
            } else if official && !path.ends_with("/v1") {
                path.push_str("/v1");
            }
        }
        None => {
            if mode == ApiMode::AnthropicMessages
                && let Some(stripped) = path.strip_suffix("/v1")
            {
                path = stripped.to_string();
            }
            // Actual's hosted relay and local daemon both serve under /v1.
            if spec.id == "actual" && path.is_empty() {
                let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
                if host == "api.actual.inc" || is_loopback_host(&host) {
                    path = "/v1".into();
                }
            }
        }
    }
    if relay.is_none() && path == original {
        return base;
    }
    url.set_path(&path);
    url.to_string().trim_end_matches('/').to_string()
}

/// Everything needed to talk to one model.
#[derive(Debug, Clone)]
pub struct Target {
    pub provider: ProviderId,
    /// As sent to the provider (already normalised).
    pub model: String,
    /// As configured (before per-mode normalisation).
    pub base: String,
    /// OpenRouter's `provider` routing object, sent only to OpenRouter.
    pub routing: Option<serde_json::Value>,
    /// A named custom provider (`[providers.<name>]` in config.toml) this
    /// target belongs to: its name and the request details it configures.
    /// `None` for the providers in the table.
    pub custom: Option<CustomWire>,
    /// `Some(false)`: ask for whole replies instead of a stream
    /// (`[provider_settings.<id>] streaming = false`; chat completions
    /// only, ignored by the other APIs). `None`: streamed.
    pub streaming: Option<bool>,
    /// Let the model search the web with the provider's own search tool
    /// where Casper knows one (`web_search_native`; see
    /// [`native_search_support`]). Off by default.
    pub native_search: bool,
}

/// What a named custom provider adds to a target: the API it speaks, extra
/// headers and body fields, and whether replies are streamed. Never a key.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CustomWire {
    /// The provider's name, used in errors and reports.
    pub name: String,
    /// The API surface; `None` picks it from the URL as `custom` does.
    pub mode: Option<ApiMode>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<(String, serde_json::Value)>,
    /// Ask for streamed replies (chat completions only can do without).
    pub streaming: bool,
}

impl Target {
    pub fn new(provider: ProviderId, model: &str, base: Option<&str>) -> Self {
        let base = base
            .map(str::trim)
            .filter(|b| !b.is_empty())
            .unwrap_or(provider.spec().default_base);
        Self {
            provider,
            model: normalize_model(provider, model),
            base: base.trim_end_matches('/').to_string(),
            routing: None,
            custom: None,
            streaming: None,
            native_search: false,
        }
    }

    /// Offer the provider's own web search tool where it has one.
    pub fn with_native_search(mut self, on: bool) -> Self {
        self.native_search = on;
        self
    }

    /// Stream replies or not (`None`: the default, streamed). Only chat
    /// completions can do without; the other APIs always stream.
    pub fn with_streaming(mut self, streaming: Option<bool>) -> Self {
        self.streaming = streaming;
        self
    }

    /// Send `routing` as OpenRouter's `provider` object (ignored for every
    /// other provider).
    pub fn with_routing(mut self, routing: Option<serde_json::Value>) -> Self {
        self.routing = routing;
        self
    }

    /// Make this a named custom provider's target.
    pub fn with_custom(mut self, custom: Option<CustomWire>) -> Self {
        self.custom = custom;
        self
    }

    /// The name requests and reports use: a custom provider's own, else the
    /// table id.
    pub fn label(&self) -> &str {
        self.custom
            .as_ref()
            .map(|c| c.name.as_str())
            .unwrap_or(self.provider.id())
    }

    pub fn mode(&self) -> ApiMode {
        if let Some(mode) = self.custom.as_ref().and_then(|c| c.mode) {
            return mode;
        }
        api_mode_at(self.provider, &self.model, &self.base)
    }

    /// Base URL for the model's API surface.
    pub fn effective_base(&self) -> String {
        normalize_base(self.provider, self.mode(), &self.base)
    }

    /// Base URL for OpenAI-style catalogue calls (`GET {base}/models`).
    pub fn catalog_base(&self) -> String {
        normalize_base(self.provider, ApiMode::ChatCompletions, &self.base)
    }

    /// OpenCode's relay rejects requests without `x-opencode-session`,
    /// whichever provider id points at it.
    pub fn needs_session_header(&self) -> bool {
        self.provider == ProviderId::OpenCodeGo
            || self.provider.spec().routes == Routes::OpenCodeZen
            || is_opencode_host(&self.base)
    }

    /// The request details this provider asks for: identification headers,
    /// Azure's key header and `api-version`, Codex account headers.
    pub fn wire(&self, key: &str) -> Wire {
        let spec = self.provider.spec();
        let mode = self.mode();
        let (_, query) = split_query(&self.base);
        let mut wire = Wire {
            query,
            ..Wire::default()
        };
        match spec.headers {
            Headers::None => {}
            Headers::UserAgent => wire.headers.push(("User-Agent".into(), user_agent())),
            Headers::Attribution => {
                wire.headers.push(("User-Agent".into(), user_agent()));
                wire.headers.push(("X-Title".into(), "Casper".into()));
            }
        }
        match mode {
            ApiMode::AnthropicMessages if spec.anthropic_bearer => {
                wire.auth = Some(AuthStyle::Bearer)
            }
            ApiMode::ChatCompletions | ApiMode::Responses if spec.api_key_header => {
                wire.auth = Some(AuthStyle::ApiKey)
            }
            _ => {}
        }
        if spec.routes == Routes::Azure && !wire.query.iter().any(|(k, _)| k == "api-version") {
            let version = if mode == ApiMode::AnthropicMessages {
                Some(AZURE_ANTHROPIC_API_VERSION)
            } else if self.base.contains("/openai/deployments/") {
                Some(AZURE_DEPLOYMENTS_API_VERSION)
            } else {
                None
            };
            if let Some(version) = version {
                wire.query.push(("api-version".into(), version.into()));
            }
        }
        if spec.codex_backend {
            wire.headers.extend(crate::oauth::codex_headers(key));
        }
        if spec.omit_temperature {
            wire.omit.push("temperature");
        }
        if self.provider == ProviderId::OpenRouter
            && let Some(routing) = &self.routing
        {
            wire.body.push(("provider".into(), routing.clone()));
        }
        if let Some(custom) = &self.custom {
            wire.headers.extend(custom.headers.iter().cloned());
            wire.body.extend(custom.body.iter().cloned());
        }
        if let Some(fast) = fast_wire(self) {
            wire.fast_body = fast.body;
            wire.fast_headers = fast.headers;
        }
        if self.native_search
            && let Some(tool) = native_search_tool(self)
        {
            // The provider searches itself: its tool is offered and Casper's
            // own `web_search` is left out of the request (Anthropic refuses
            // two tools of one name).
            wire.server_tools.push(tool);
            wire.hidden_tools.push("web_search".into());
        }
        wire
    }

    /// Why this target cannot be built at all, if it cannot.
    fn check(&self) -> Result<(), ProviderError> {
        let spec = self.provider.spec();
        if self.model.is_empty() {
            return Err(ProviderError::NotConfigured(format!(
                "{}: no model selected",
                self.provider
            )));
        }
        if self.base.is_empty() {
            return Err(ProviderError::NotConfigured(format!(
                "{}: no base URL; set {} or pass --base-url",
                self.provider, spec.base_env
            )));
        }
        if !self.mode().supported() {
            return Err(unsupported(self));
        }
        Ok(())
    }
}

/// Build a provider for `target` with a static key. A model that needs an
/// API surface Casper does not implement is an error, never a silent
/// fallback.
pub fn build(target: &Target, key: &str) -> Result<Box<dyn Provider>, ProviderError> {
    target.check()?;
    let spec = target.provider.spec();
    let label = target.label().to_string();
    let streaming =
        target.streaming.unwrap_or(true) && target.custom.as_ref().is_none_or(|c| c.streaming);
    let (base, _) = split_query(&target.effective_base());
    let wire = target.wire(key);
    let opencode = target.needs_session_header();
    let affinity = if opencode {
        Some(Affinity::opencode())
    } else if spec.codex_backend {
        Some(Affinity::with_header("session_id"))
    } else {
        None
    };
    match target.mode() {
        ApiMode::ChatCompletions => {
            let mut p = OpenAiCompat::new(base, key)
                .with_label(label)
                .with_wire(wire)
                .with_reasoning_wire(chat_reasoning_wire(target))
                .with_cache_markers(target.provider == ProviderId::OpenRouter)
                .with_streaming(streaming);
            if let Some(a) = affinity {
                p = p.with_affinity(a);
            }
            Ok(Box::new(p))
        }
        ApiMode::AnthropicMessages => {
            let mut p = Anthropic::new(base, key).with_label(label).with_wire(wire);
            if let Some(a) = affinity {
                p = p.with_affinity(a);
            }
            Ok(Box::new(p))
        }
        ApiMode::Responses => {
            let mut p = Responses::new(base, key).with_label(label).with_wire(wire);
            if opencode {
                p = p.with_reserved_tool_names(OPENCODE_RESERVED_TOOL_NAMES);
            }
            if spec.codex_backend {
                p = p.with_codex_backend();
            }
            if let Some(a) = affinity {
                p = p.with_affinity(a);
            }
            Ok(Box::new(p))
        }
        ApiMode::BedrockConverse => Ok(Box::new(crate::bedrock::Bedrock::new(
            base,
            &label,
            crate::bedrock::BedrockAuth::Bearer(casper_core::Secret::new(key)),
        ))),
        ApiMode::ClaudeCode => Ok(Box::new(
            crate::claude_code::ClaudeCode::new(crate::claude_code::Launch::of(&base))
                .with_label(label),
        )),
    }
}

/// Build a provider for `target` with any kind of credential: a key, none
/// (local servers), a refreshing sign-in token, or AWS credentials.
pub fn build_with(
    target: &Target,
    credential: Credential,
) -> Result<Box<dyn Provider>, ProviderError> {
    match credential {
        Credential::Key(key) => build(target, key.expose()),
        Credential::None => build(target, ""),
        Credential::Token(source) => {
            target.check()?;
            Ok(Box::new(Refreshing::new(target.clone(), source)))
        }
        Credential::Aws(aws) => {
            target.check()?;
            let (base, _) = split_query(&target.effective_base());
            Ok(Box::new(crate::bedrock::Bedrock::new(
                base,
                target.provider.id(),
                crate::bedrock::BedrockAuth::SigV4(aws),
            )))
        }
    }
}

/// How a chat-completions target takes a reasoning effort: OpenRouter's
/// object, OpenAI's `reasoning_effort` (OpenAI itself, Gemini and Vertex),
/// or not at all.
pub fn chat_reasoning_wire(target: &Target) -> ReasoningWire {
    let host = reqwest::Url::parse(&target.base)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default();
    match target.provider.id() {
        "openrouter" => ReasoningWire::OpenRouter,
        "gemini" | "vertex" => ReasoningWire::Effort,
        "zai" => ReasoningWire::Zai,
        "openai-compatible" if host == "api.openai.com" => ReasoningWire::Effort,
        _ => ReasoningWire::None,
    }
}

/// How `reasoning_effort` reaches `target`'s model, in words for `casper
/// doctor`; `None` when Casper knows no setting for it (the effort is then
/// not sent).
pub fn reasoning_support(target: &Target) -> Option<&'static str> {
    use crate::limits::{Claude, Thinking};
    match target.mode() {
        ApiMode::Responses if crate::responses::is_reasoning_model(&target.model) => {
            Some("OpenAI reasoning effort, with reasoning summaries")
        }
        ApiMode::Responses => None,
        ApiMode::AnthropicMessages | ApiMode::BedrockConverse => {
            match Claude::parse(&target.model).map(|c| c.thinking()) {
                Some(Thinking::Adaptive { .. }) => {
                    Some("Claude adaptive thinking at an effort level")
                }
                Some(Thinking::Budget) => Some("Claude extended thinking with a token budget"),
                _ => None,
            }
        }
        ApiMode::ClaudeCode => Some("Claude Code's effort level (--effort)"),
        ApiMode::ChatCompletions => match chat_reasoning_wire(target) {
            ReasoningWire::OpenRouter => Some("OpenRouter's reasoning parameter"),
            ReasoningWire::Effort => Some("reasoning_effort"),
            ReasoningWire::Zai => Some("Z.ai's thinking switch (earlier turns' thinking kept)"),
            ReasoningWire::None => None,
        },
    }
}

/// The level `effort` actually goes out as for `target` (`max` may be sent
/// as `high`), or `None` when no effort is sent at all. For `casper doctor`
/// and `/reasoning`, which say when a level is mapped down.
pub fn effort_sent(target: &Target, effort: casper_core::ReasoningEffort) -> Option<String> {
    use crate::limits::{Claude, Thinking};
    use casper_core::ReasoningEffort;
    reasoning_support(target)?;
    Some(match target.mode() {
        ApiMode::Responses => crate::responses::responses_effort(effort).to_string(),
        ApiMode::AnthropicMessages | ApiMode::BedrockConverse => {
            match Claude::parse(&target.model).map(|c| c.thinking()) {
                Some(Thinking::Adaptive {
                    can_disable, xhigh, ..
                }) => match effort {
                    ReasoningEffort::None if can_disable => "none (thinking off)".to_string(),
                    other => crate::limits::adaptive_effort(other, xhigh).to_string(),
                },
                _ => match crate::limits::thinking_budget(effort, 128_000) {
                    Some(budget) => format!("a {budget}-token thinking budget"),
                    None => "none (thinking off)".to_string(),
                },
            }
        }
        ApiMode::ClaudeCode => crate::claude_code::effort_level(effort).to_string(),
        ApiMode::ChatCompletions => {
            let value = crate::openai::chat_effort(chat_reasoning_wire(target), effort)?;
            match value.get("type").and_then(|t| t.as_str()) {
                // Z.ai's switch: no levels, thinking on or off.
                Some("disabled") => "none (thinking off)".to_string(),
                Some(_) => "thinking on".to_string(),
                None => value
                    .get("effort")
                    .unwrap_or(&value)
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            }
        }
    })
}

/// Priority-processing fields for one target.
struct FastWire {
    body: Vec<(String, serde_json::Value)>,
    headers: Vec<(String, String)>,
}

/// Claude models with fast mode on Anthropic's own API, and whether the
/// research-preview beta flag is needed.
const ANTHROPIC_FAST: &[(&str, bool)] = &[
    ("claude-opus-5-5", false),
    ("claude-fable-5-2", false),
    ("claude-mythos-5-2", false),
    ("claude-opus-5", true),
];

/// The beta flag fast mode needs on research-preview models.
pub const ANTHROPIC_FAST_BETA: &str = "fast-mode-2026-02-01";

fn host_of(base: &str) -> String {
    reqwest::Url::parse(base)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default()
}

fn fast_wire(target: &Target) -> Option<FastWire> {
    let host = host_of(&target.base);
    let model = target.model.trim().to_ascii_lowercase();
    match target.mode() {
        ApiMode::ChatCompletions | ApiMode::Responses
            if target.provider == ProviderId::OpenAiCompatible
                && target.custom.is_none()
                && host == "api.openai.com" =>
        {
            Some(FastWire {
                body: vec![("service_tier".into(), serde_json::json!("priority"))],
                headers: Vec::new(),
            })
        }
        ApiMode::AnthropicMessages
            if target.provider == ProviderId::Anthropic
                && target.custom.is_none()
                && host == "api.anthropic.com" =>
        {
            let (_, beta) = ANTHROPIC_FAST.iter().find(|(id, _)| model == *id)?;
            Some(FastWire {
                body: vec![("speed".into(), serde_json::json!("fast"))],
                headers: if *beta {
                    vec![("anthropic-beta".into(), ANTHROPIC_FAST_BETA.into())]
                } else {
                    Vec::new()
                },
            })
        }
        _ => None,
    }
}

/// Searches one Anthropic request may make with its own web search tool.
pub const ANTHROPIC_SEARCH_MAX_USES: u32 = 5;

/// The provider's own web search tool for `target`, whether or not
/// `native_search` is on: OpenAI's `web_search` on the Responses API (the
/// Codex backend, or api.openai.com when it is reached that way) and
/// Anthropic's server tool on api.anthropic.com (at most
/// [`ANTHROPIC_SEARCH_MAX_USES`] searches a request). `None` elsewhere.
/// OpenRouter's web plugin is not used: it runs a search with every request
/// rather than when the model asks for one. OpenAI's chat completions only
/// search with dedicated search models, which need no setting.
fn native_search_tool(target: &Target) -> Option<serde_json::Value> {
    if target.custom.is_some() {
        return None;
    }
    let host = host_of(&target.base);
    let spec = target.provider.spec();
    match target.mode() {
        ApiMode::Responses
            if spec.codex_backend
                || (target.provider == ProviderId::OpenAiCompatible
                    && host == "api.openai.com") =>
        {
            Some(serde_json::json!({"type": "web_search"}))
        }
        ApiMode::AnthropicMessages
            if target.provider == ProviderId::Anthropic && host == "api.anthropic.com" =>
        {
            Some(serde_json::json!({
                "type": "web_search_20250305",
                "name": "web_search",
                "max_uses": ANTHROPIC_SEARCH_MAX_USES,
            }))
        }
        _ => None,
    }
}

/// Whether `web_search_native` does anything for `target`: how, in words,
/// or why not.
pub fn native_search_support(target: &Target) -> Result<&'static str, String> {
    match (native_search_tool(target), target.mode()) {
        (Some(_), ApiMode::AnthropicMessages) => Ok(
            "Anthropic's web search tool (at most 5 searches a request, billed by Anthropic per \
             search)",
        ),
        (Some(_), _) => Ok("OpenAI's web_search tool (billed by OpenAI per search)"),
        (None, _) => Err(format!(
            "{} has no web search of its own that Casper uses (the openai-codex provider and \
             Anthropic's API do); Casper's web_search tool is used instead",
            target.label()
        )),
    }
}

/// Whether `/fast` (priority processing) does anything for `target`: how,
/// in words, or why not.
pub fn fast_support(target: &Target) -> Result<&'static str, String> {
    if fast_wire(target).is_some() {
        return Ok(match target.mode() {
            ApiMode::AnthropicMessages => "Anthropic fast mode (speed: fast; billed at fast rates)",
            _ => "OpenAI priority processing (service_tier: priority; billed at priority rates)",
        });
    }
    Err(match target.mode() {
        ApiMode::AnthropicMessages if target.provider == ProviderId::Anthropic => format!(
            "fast mode is offered for {} on Anthropic's API, not {}",
            ANTHROPIC_FAST
                .iter()
                .map(|(id, _)| *id)
                .collect::<Vec<_>>()
                .join(", "),
            target.model
        ),
        _ if target.provider == ProviderId::OpenAiCompatible && target.custom.is_none() => {
            "priority processing is OpenAI's own (api.openai.com); this endpoint is another"
                .to_string()
        }
        _ => format!(
            "{} has no priority processing Casper knows of (OpenAI's API and Anthropic's \
             fast-mode models do)",
            target.label()
        ),
    })
}

/// How prompts to `target` are cached, in words for `casper doctor`.
pub fn caching(target: &Target) -> &'static str {
    let claude = crate::limits::Claude::parse(&target.model).is_some();
    match target.mode() {
        ApiMode::AnthropicMessages => {
            "cache_control breakpoints on the system prompt and the last three messages"
        }
        ApiMode::BedrockConverse if claude || target.model.contains("amazon.nova") => {
            "cache points on the system prompt and the last three messages"
        }
        ApiMode::BedrockConverse => "none for this model",
        ApiMode::ChatCompletions if target.provider == ProviderId::OpenRouter && claude => {
            "cache_control breakpoints, passed on to Anthropic by OpenRouter"
        }
        _ => "automatic prefix caching by the provider (Casper keeps the prefix stable)",
    }
}

/// The error for a model served only through an API surface Casper does not
/// implement (see `ApiMode::supported`).
pub fn unsupported(target: &Target) -> ProviderError {
    ProviderError::Unsupported {
        provider: target.provider.id().to_string(),
        model: target.model.clone(),
        reason: format!(
            "requires the {} API, an API surface Casper does not support yet; \
             choose another model (see `casper model list`)",
            target.mode().label()
        ),
    }
}
