//! The provider table: one row per provider Casper can talk to.
//!
//! Every row says where the provider lives, how its key (or sign-in) is
//! found, which API surface it speaks and how its model list is fetched.
//! Keys never live here, only the names of the variables that hold them.
//! Endpoints are the providers' published ones; nothing is guessed.

use crate::registry::ApiMode;

/// How the setup picker groups providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Group {
    /// Sign in with an account or subscription instead of pasting a key.
    Subscription,
    /// First-party model APIs.
    Lab,
    /// Routers, gateways and multi-model clouds.
    Aggregator,
    /// Hyperscaler clouds with their own credentials.
    Cloud,
    /// A server on this machine or an endpoint you name.
    Local,
}

impl Group {
    pub const ALL: [Group; 5] = [
        Group::Subscription,
        Group::Lab,
        Group::Aggregator,
        Group::Cloud,
        Group::Local,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Subscription => "Subscriptions (sign in, no API key)",
            Self::Lab => "Model APIs",
            Self::Aggregator => "Aggregators and gateways",
            Self::Cloud => "Clouds",
            Self::Local => "Local and custom endpoints",
        }
    }
}

/// The interactive sign-in a provider uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthFlow {
    /// ChatGPT account for the Codex backend: device code by default, browser
    /// (PKCE, loopback on port 1455) on request, or the Codex CLI's login.
    Codex,
    /// The Qwen Code CLI's login (`~/.qwen/oauth_creds.json`), copied and
    /// refreshed in Casper's own store.
    QwenCli,
    /// MiniMax user-code grant with PKCE.
    MiniMax,
}

/// Where a provider's credential comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    /// An API key in `key_env` (or one of `alt_key_envs`).
    Key,
    /// A key is used when present; a local server may need none.
    OptionalKey,
    /// `casper auth login <id>`. A key in `key_env`, when the row names one,
    /// works instead.
    OAuth(OAuthFlow),
    /// AWS credentials (environment or shared files) or a Bedrock API key.
    Aws,
    /// A Google service account or application-default credentials.
    Google,
    /// The provider's own program holds the sign-in (Claude Code's
    /// `claude`); Casper has no key and never sees one.
    Program,
}

impl Auth {
    pub fn label(self) -> &'static str {
        match self {
            Self::Key => "api key",
            Self::OptionalKey => "api key (optional)",
            Self::OAuth(_) => "sign-in",
            Self::Aws => "aws credentials",
            Self::Google => "google credentials",
            Self::Program => "its own sign-in",
        }
    }

    pub fn oauth(self) -> Option<OAuthFlow> {
        match self {
            Self::OAuth(flow) => Some(flow),
            _ => None,
        }
    }
}

/// Per-model API routing on relays that serve several surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Routes {
    Fixed,
    OpenCodeGo,
    OpenCodeZen,
    /// Azure Foundry: an `/anthropic` endpoint speaks Anthropic messages;
    /// GPT-5, codex and o-series deployments only accept the Responses API.
    Azure,
}

/// How the model list is fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listing {
    /// `GET {base}/models` with the key as a bearer token.
    OpenAi,
    /// `GET {base}/v1/models` with `x-api-key`.
    Anthropic,
    /// `GET <url>` with the key as a bearer token.
    Url(&'static str),
    /// `GET <url>` without a key (a public list).
    Public(&'static str),
    /// The Codex backend's `{base}/models?client_version=...`.
    Codex,
    /// Bedrock's `ListFoundationModels`.
    Bedrock,
    /// No usable list endpoint: the fallback list only.
    Static,
}

/// Extra identification headers a provider asks clients to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Headers {
    None,
    /// `User-Agent: Casper/<version>`.
    UserAgent,
    /// The user agent plus `X-Title: Casper Agent`.
    Attribution,
}

/// Static facts about a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderSpec {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub display: &'static str,
    pub description: &'static str,
    pub signup_url: &'static str,
    pub group: Group,
    /// Default base URL; empty when every user has their own
    /// (`base_required`).
    pub default_base: &'static str,
    /// Environment variable holding the API key ("" when there is none).
    pub key_env: &'static str,
    /// Further key variables, checked in order after `key_env`.
    pub alt_key_envs: &'static [&'static str],
    /// Environment variable overriding the base URL.
    pub base_env: &'static str,
    /// Legacy model variable honoured for this provider, if any.
    pub model_env: Option<&'static str>,
    pub mode: ApiMode,
    pub routes: Routes,
    pub auth: Auth,
    pub listing: Listing,
    /// Shown when the live list cannot be fetched.
    pub fallback_models: &'static [&'static str],
    /// A cheap model for side tasks, where the provider documents one.
    pub aux_model: &'static str,
    pub headers: Headers,
    /// Anthropic-messages endpoints that want `Authorization: Bearer`
    /// instead of `x-api-key`.
    pub anthropic_bearer: bool,
    /// Send the key as `api-key: <key>` (Azure) instead of a bearer token
    /// on OpenAI-style requests.
    pub api_key_header: bool,
    /// The ChatGPT Codex backend: account headers, no output-token cap.
    pub codex_backend: bool,
    /// No usable default: the user supplies the base URL.
    pub base_required: bool,
    /// Pick the API surface from the URL when the user points the provider
    /// at an `/anthropic` path (or Kimi Code's `/coding`).
    pub detect_url: bool,
    /// Prefix the list endpoint puts on ids (`models/` on Gemini).
    pub strip_prefix: &'static str,
    /// The provider refuses `temperature` (Moonshot's Kimi models).
    pub omit_temperature: bool,
    /// Pre-release in the reference; offered only when asked for by name.
    pub hidden: bool,
}

impl ProviderSpec {
    /// Every key variable, in the order they are checked.
    pub fn key_envs(&self) -> impl Iterator<Item = &'static str> + '_ {
        std::iter::once(self.key_env)
            .chain(self.alt_key_envs.iter().copied())
            .filter(|k| !k.is_empty())
    }

    pub fn is_oauth(&self) -> bool {
        matches!(self.auth, Auth::OAuth(_))
    }
}

const BASE: ProviderSpec = ProviderSpec {
    id: "",
    aliases: &[],
    display: "",
    description: "",
    signup_url: "",
    group: Group::Lab,
    default_base: "",
    key_env: "",
    alt_key_envs: &[],
    base_env: "",
    model_env: None,
    mode: ApiMode::ChatCompletions,
    routes: Routes::Fixed,
    auth: Auth::Key,
    listing: Listing::OpenAi,
    fallback_models: &[],
    aux_model: "",
    headers: Headers::None,
    anthropic_bearer: false,
    api_key_header: false,
    codex_backend: false,
    base_required: false,
    detect_url: true,
    strip_prefix: "",
    omit_temperature: false,
    hidden: false,
};

pub const COUNT: usize = PROFILES.len();

/// The table. The first four rows are the providers Casper always had; their
/// ids, variables and defaults must not change.
pub const PROFILES: &[ProviderSpec] = &[
    ProviderSpec {
        id: "opencode-go",
        aliases: &["opencode_go"],
        display: "OpenCode Go",
        description: "OpenCode's open-model subscription; routes each model family to its API",
        signup_url: "",
        group: Group::Aggregator,
        default_base: "https://opencode.ai/zen/go/v1",
        key_env: "OPENCODE_GO_API_KEY",
        base_env: "OPENCODE_GO_BASE_URL",
        routes: Routes::OpenCodeGo,
        aux_model: "glm-5",
        fallback_models: &[
            "deepseek-v4.1-flash",
            "deepseek-v4-flash",
            "deepseek-v4-pro",
            "glm-5.3",
            "glm-5.3-flash",
            "kimi-k3",
            "kimi-k2.7-code",
            "minimax-m3",
            "mimo-v2.5-pro",
            "qwen3.8-max",
            "qwen3.7-max",
        ],
        detect_url: false,
        ..BASE
    },
    ProviderSpec {
        id: "openrouter",
        aliases: &["or"],
        display: "OpenRouter",
        description: "Pay-per-use aggregator for hundreds of models",
        signup_url: "https://openrouter.ai/keys",
        group: Group::Aggregator,
        default_base: "https://openrouter.ai/api/v1",
        key_env: "OPENROUTER_API_KEY",
        base_env: "OPENROUTER_BASE_URL",
        fallback_models: &[
            "z-ai/glm-5.3",
            "moonshotai/kimi-k3",
            "deepseek/deepseek-v4.1-flash-1017",
            "anthropic/claude-fable-5.2",
        ],
        detect_url: false,
        ..BASE
    },
    ProviderSpec {
        id: "openai-compatible",
        aliases: &["openai", "openai-api"],
        display: "OpenAI-compatible endpoint",
        description: "api.openai.com, or any server that speaks OpenAI chat completions",
        signup_url: "https://platform.openai.com/api-keys",
        group: Group::Lab,
        default_base: "https://api.openai.com/v1",
        key_env: "OPENAI_API_KEY",
        base_env: "OPENAI_BASE_URL",
        model_env: Some("OPENAI_MODEL"),
        listing: Listing::OpenAi,
        detect_url: false,
        ..BASE
    },
    ProviderSpec {
        id: "anthropic",
        aliases: &["claude"],
        display: "Anthropic",
        description: "Claude models with an Anthropic API key",
        signup_url: "https://console.anthropic.com/settings/keys",
        group: Group::Lab,
        default_base: "https://api.anthropic.com",
        key_env: "ANTHROPIC_API_KEY",
        base_env: "ANTHROPIC_BASE_URL",
        mode: ApiMode::AnthropicMessages,
        listing: Listing::Anthropic,
        aux_model: "claude-haiku-4-5-20251001",
        fallback_models: &[
            "claude-opus-5-5",
            "claude-sonnet-5",
            "claude-opus-4-8",
            "claude-sonnet-4-6",
            "claude-haiku-4-5-20251001",
        ],
        detect_url: false,
        ..BASE
    },
    // --- Subscriptions -------------------------------------------------------
    ProviderSpec {
        id: "openai-codex",
        aliases: &["codex", "openai_codex", "chatgpt"],
        display: "ChatGPT / Codex subscription",
        description: "Sign in with your ChatGPT account; uses the Codex models of your plan",
        signup_url: "https://chatgpt.com",
        group: Group::Subscription,
        default_base: "https://chatgpt.com/backend-api/codex",
        base_env: "OPENAI_CODEX_BASE_URL",
        mode: ApiMode::Responses,
        auth: Auth::OAuth(OAuthFlow::Codex),
        listing: Listing::Codex,
        codex_backend: true,
        detect_url: false,
        fallback_models: &[
            "gpt-6-sol",
            "gpt-6-luna",
            "gpt-5.6-sol",
            "gpt-5.6-terra",
            "gpt-5.6-luna",
            "gpt-5.5",
            "gpt-5.4-mini",
            "gpt-5.4",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "qwen-oauth",
        aliases: &["qwen", "qwen-portal", "qwen-cli"],
        display: "Qwen (Qwen Code sign-in)",
        description: "Qwen Portal with the login of the Qwen Code CLI (`qwen` must be signed in)",
        signup_url: "https://chat.qwen.ai",
        group: Group::Subscription,
        default_base: "https://portal.qwen.ai/v1",
        key_env: "QWEN_API_KEY",
        base_env: "QWEN_BASE_URL",
        auth: Auth::OAuth(OAuthFlow::QwenCli),
        listing: Listing::Static,
        fallback_models: &["qwen3-coder-plus", "qwen3-coder"],
        detect_url: false,
        ..BASE
    },
    ProviderSpec {
        id: "minimax-oauth",
        aliases: &[
            "minimax_oauth",
            "minimax-portal",
            "minimax-global",
            "minimax-oauth-io",
        ],
        display: "MiniMax (sign-in)",
        description: "MiniMax through a browser sign-in, no API key",
        signup_url: "https://api.minimax.io/",
        group: Group::Subscription,
        default_base: "https://api.minimax.io/anthropic",
        base_env: "MINIMAX_OAUTH_BASE_URL",
        mode: ApiMode::AnthropicMessages,
        auth: Auth::OAuth(OAuthFlow::MiniMax),
        listing: Listing::Static,
        anthropic_bearer: true,
        aux_model: "MiniMax-M2.7",
        fallback_models: &["MiniMax-M3", "MiniMax-M2.7", "MiniMax-M2.7-highspeed"],
        detect_url: false,
        ..BASE
    },
    ProviderSpec {
        id: "claude-code",
        aliases: &["claude_code", "claude-subscription"],
        display: "Claude Code (your Claude subscription)",
        description: "Your own signed-in Claude Code (`claude`) thinks; Casper's tools, approvals \
                      and memory stay Casper's. For your own use only",
        signup_url: "https://claude.com/claude-code",
        group: Group::Subscription,
        // The program, not a URL: `claude` on PATH, or a path.
        default_base: "claude",
        base_env: "CASPER_CLAUDE_CODE",
        mode: ApiMode::ClaudeCode,
        auth: Auth::Program,
        listing: Listing::Static,
        aux_model: "haiku",
        fallback_models: &["sonnet", "opus", "haiku", "fable"],
        detect_url: false,
        ..BASE
    },
    // --- Model APIs ----------------------------------------------------------
    ProviderSpec {
        id: "deepseek",
        aliases: &["deepseek-chat", "deep-seek"],
        display: "DeepSeek",
        description: "DeepSeek's own API",
        signup_url: "https://platform.deepseek.com/",
        default_base: "https://api.deepseek.com/v1",
        key_env: "DEEPSEEK_API_KEY",
        base_env: "DEEPSEEK_BASE_URL",
        aux_model: "deepseek-flash",
        fallback_models: &["deepseek-v4-pro", "deepseek-flash"],
        ..BASE
    },
    ProviderSpec {
        id: "xai",
        aliases: &["grok", "x-ai", "x.ai"],
        display: "xAI",
        description: "Grok models over xAI's Responses API",
        signup_url: "https://console.x.ai/",
        default_base: "https://api.x.ai/v1",
        key_env: "XAI_API_KEY",
        base_env: "XAI_BASE_URL",
        mode: ApiMode::Responses,
        headers: Headers::UserAgent,
        fallback_models: &["grok-4.6", "grok-build-0.1", "grok-4.5", "grok-4.3"],
        ..BASE
    },
    ProviderSpec {
        id: "gemini",
        aliases: &["google", "google-gemini", "google-ai-studio"],
        display: "Google AI Studio (Gemini)",
        description: "Gemini through Google's OpenAI-compatible endpoint",
        signup_url: "https://aistudio.google.com/app/apikey",
        default_base: "https://generativelanguage.googleapis.com/v1beta/openai",
        key_env: "GOOGLE_API_KEY",
        alt_key_envs: &["GEMINI_API_KEY"],
        base_env: "GEMINI_BASE_URL",
        aux_model: "gemini-3.6-flash",
        strip_prefix: "models/",
        fallback_models: &[
            "gemini-3.8-flash",
            "gemini-3.7-flash",
            "gemini-3.1-pro-preview",
            "gemini-3.6-flash",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "zai",
        aliases: &["glm", "z-ai", "z.ai", "zhipu"],
        display: "Z.AI (GLM)",
        description: "Zhipu's GLM models",
        signup_url: "https://z.ai/",
        default_base: "https://api.z.ai/api/paas/v4",
        key_env: "GLM_API_KEY",
        alt_key_envs: &["ZAI_API_KEY", "Z_AI_API_KEY"],
        base_env: "GLM_BASE_URL",
        aux_model: "glm-4.5-flash",
        fallback_models: &["glm-5.3", "glm-5.2", "glm-5", "glm-4.5-flash"],
        ..BASE
    },
    ProviderSpec {
        id: "kimi-coding",
        aliases: &["kimi", "moonshot", "kimi-for-coding"],
        display: "Kimi / Moonshot",
        description: "Moonshot's API; Kimi Code keys (sk-kimi-) go to api.kimi.com/coding",
        signup_url: "https://platform.moonshot.ai/",
        default_base: "https://api.moonshot.ai/v1",
        key_env: "KIMI_API_KEY",
        alt_key_envs: &["KIMI_CODING_API_KEY"],
        base_env: "KIMI_BASE_URL",
        headers: Headers::Attribution,
        omit_temperature: true,
        aux_model: "kimi-k2-turbo-preview",
        fallback_models: &[
            "kimi-k3",
            "kimi-k2.7-code",
            "kimi-k2.6",
            "kimi-k2-turbo-preview",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "kimi-coding-cn",
        aliases: &["kimi-cn", "moonshot-cn"],
        display: "Kimi / Moonshot (China)",
        description: "Moonshot's mainland-China endpoint",
        signup_url: "https://platform.moonshot.cn/",
        default_base: "https://api.moonshot.cn/v1",
        key_env: "KIMI_CN_API_KEY",
        base_env: "KIMI_CN_BASE_URL",
        headers: Headers::Attribution,
        omit_temperature: true,
        aux_model: "kimi-k2-turbo-preview",
        fallback_models: &[
            "kimi-k3",
            "kimi-k2.7-code",
            "kimi-k2.6",
            "kimi-k2-turbo-preview",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "minimax",
        aliases: &["mini-max"],
        display: "MiniMax",
        description: "MiniMax's global API (Anthropic-compatible)",
        signup_url: "",
        default_base: "https://api.minimax.io/anthropic",
        key_env: "MINIMAX_API_KEY",
        base_env: "MINIMAX_BASE_URL",
        mode: ApiMode::AnthropicMessages,
        listing: Listing::Static,
        anthropic_bearer: true,
        aux_model: "MiniMax-M3",
        fallback_models: &["MiniMax-M3", "MiniMax-M2.7", "MiniMax-M2.5"],
        ..BASE
    },
    ProviderSpec {
        id: "minimax-cn",
        aliases: &["minimax-china", "minimax_cn"],
        display: "MiniMax (China)",
        description: "MiniMax's mainland-China API (Anthropic-compatible)",
        signup_url: "",
        default_base: "https://api.minimaxi.com/anthropic",
        key_env: "MINIMAX_CN_API_KEY",
        base_env: "MINIMAX_CN_BASE_URL",
        mode: ApiMode::AnthropicMessages,
        listing: Listing::Static,
        anthropic_bearer: true,
        aux_model: "MiniMax-M3",
        fallback_models: &["MiniMax-M3", "MiniMax-M2.7", "MiniMax-M2.5"],
        ..BASE
    },
    ProviderSpec {
        id: "alibaba",
        aliases: &["dashscope", "alibaba-cloud", "qwen-dashscope", "aliyun"],
        display: "Qwen Cloud (Alibaba DashScope)",
        description: "Alibaba Cloud DashScope, international endpoint",
        signup_url: "https://help.aliyun.com/zh/model-studio/",
        default_base: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        key_env: "DASHSCOPE_API_KEY",
        base_env: "DASHSCOPE_BASE_URL",
        fallback_models: &[
            "qwen3.8-max",
            "qwen3.7-max",
            "qwen3.7-plus",
            "qwen3-coder-plus",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "alibaba-cn",
        aliases: &["dashscope-cn", "alibaba-cloud-cn"],
        display: "Alibaba DashScope (China)",
        description: "Alibaba Cloud DashScope, mainland-China endpoint",
        signup_url: "https://help.aliyun.com/zh/model-studio/",
        default_base: "https://dashscope.aliyuncs.com/compatible-mode/v1",
        key_env: "DASHSCOPE_API_KEY",
        base_env: "DASHSCOPE_CN_BASE_URL",
        fallback_models: &[
            "qwen3.8-max",
            "qwen3.7-max",
            "qwen3.7-plus",
            "qwen3-coder-plus",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "alibaba-coding-plan",
        aliases: &["alibaba_coding", "alibaba-coding", "dashscope-coding"],
        display: "Alibaba Cloud (Coding Plan)",
        description: "Alibaba's dedicated coding tier, international endpoint",
        signup_url: "https://help.aliyun.com/zh/model-studio/",
        default_base: "https://coding-intl.dashscope.aliyuncs.com/v1",
        key_env: "ALIBABA_CODING_PLAN_API_KEY",
        alt_key_envs: &["DASHSCOPE_API_KEY"],
        base_env: "ALIBABA_CODING_PLAN_BASE_URL",
        fallback_models: &["qwen3.7-plus", "qwen3.6-plus", "qwen3-coder-plus", "glm-5"],
        ..BASE
    },
    ProviderSpec {
        id: "alibaba-coding-plan-cn",
        aliases: &["alibaba-coding-cn", "dashscope-coding-cn"],
        display: "Alibaba Cloud (Coding Plan, China)",
        description: "Alibaba's dedicated coding tier, mainland-China endpoint",
        signup_url: "https://help.aliyun.com/zh/model-studio/",
        default_base: "https://coding.dashscope.aliyuncs.com/v1",
        key_env: "ALIBABA_CODING_PLAN_CN_API_KEY",
        alt_key_envs: &["ALIBABA_CODING_PLAN_API_KEY", "DASHSCOPE_API_KEY"],
        base_env: "ALIBABA_CODING_PLAN_CN_BASE_URL",
        fallback_models: &["qwen3.7-plus", "qwen3.6-plus", "qwen3-coder-plus", "glm-5"],
        ..BASE
    },
    ProviderSpec {
        id: "alibaba-token-plan",
        aliases: &["dashscope-token-plan"],
        display: "Alibaba Cloud (Token Plan)",
        description: "Alibaba Model Studio flat-token tier, international endpoint",
        signup_url: "https://help.aliyun.com/zh/model-studio/",
        default_base: "https://token-plan.ap-southeast-1.maas.aliyuncs.com/compatible-mode/v1",
        key_env: "ALIBABA_TOKEN_PLAN_API_KEY",
        base_env: "ALIBABA_TOKEN_PLAN_BASE_URL",
        fallback_models: &[
            "qwen3.7-max",
            "qwen3.7-plus",
            "deepseek-v4-pro",
            "kimi-k2.6",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "alibaba-token-plan-cn",
        aliases: &["dashscope-token-plan-cn"],
        display: "Alibaba Cloud (Token Plan, China)",
        description: "Alibaba Model Studio flat-token tier, mainland-China endpoint",
        signup_url: "https://help.aliyun.com/zh/model-studio/",
        default_base: "https://token-plan.cn-beijing.maas.aliyuncs.com/compatible-mode/v1",
        key_env: "ALIBABA_TOKEN_PLAN_CN_API_KEY",
        alt_key_envs: &["ALIBABA_TOKEN_PLAN_API_KEY"],
        base_env: "ALIBABA_TOKEN_PLAN_CN_BASE_URL",
        fallback_models: &[
            "qwen3.7-max",
            "qwen3.7-plus",
            "deepseek-v4-pro",
            "kimi-k2.6",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "xiaomi",
        aliases: &["mimo", "xiaomi-mimo"],
        display: "Xiaomi MiMo",
        description: "Xiaomi's MiMo models",
        signup_url: "",
        default_base: "https://api.xiaomimimo.com/v1",
        key_env: "XIAOMI_API_KEY",
        base_env: "XIAOMI_BASE_URL",
        // Its /v1/models answers 401 even with a valid key.
        listing: Listing::Static,
        fallback_models: &[
            "mimo-v2.6-pro",
            "mimo-v2.6-flash",
            "mimo-v2.5-pro",
            "mimo-v2.5",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "stepfun",
        aliases: &["step", "stepfun-coding-plan"],
        display: "StepFun Step Plan",
        description: "StepFun's agent and coding models",
        signup_url: "",
        default_base: "https://api.stepfun.ai/step_plan/v1",
        key_env: "STEPFUN_API_KEY",
        base_env: "STEPFUN_BASE_URL",
        aux_model: "step-3.5-flash",
        fallback_models: &["step-3.7-flash", "step-3.5-flash"],
        ..BASE
    },
    ProviderSpec {
        id: "arcee",
        aliases: &["arcee-ai", "arceeai"],
        display: "Arcee AI",
        description: "Arcee's Trinity models",
        signup_url: "",
        default_base: "https://api.arcee.ai/api/v1",
        key_env: "ARCEEAI_API_KEY",
        base_env: "ARCEE_BASE_URL",
        fallback_models: &[
            "trinity-large-thinking",
            "trinity-large-preview",
            "trinity-mini",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "upstage",
        aliases: &["solar"],
        display: "Upstage Solar",
        description: "Upstage's Solar API",
        signup_url: "https://console.upstage.ai/api-keys",
        default_base: "https://api.upstage.ai/v1",
        key_env: "UPSTAGE_API_KEY",
        base_env: "UPSTAGE_BASE_URL",
        fallback_models: &["solar-pro3"],
        ..BASE
    },
    ProviderSpec {
        id: "meta-ai",
        aliases: &["meta", "muse", "muse-spark", "model-api", "msl"],
        display: "Meta Model API",
        description: "Meta's Muse Spark models over the Responses API",
        signup_url: "https://developer.meta.com/ai/",
        default_base: "https://api.meta.ai/v1",
        key_env: "MODEL_API_KEY",
        alt_key_envs: &["META_API_KEY", "META_MODEL_API_KEY"],
        base_env: "META_BASE_URL",
        mode: ApiMode::Responses,
        aux_model: "muse-spark-1.2-contributor",
        fallback_models: &["muse-spark-1.2"],
        ..BASE
    },
    ProviderSpec {
        id: "nvidia",
        aliases: &["nvidia-nim", "nim", "build-nvidia", "nemotron"],
        display: "NVIDIA NIM",
        description: "NVIDIA-hosted models on build.nvidia.com",
        signup_url: "https://build.nvidia.com/",
        default_base: "https://integrate.api.nvidia.com/v1",
        key_env: "NVIDIA_API_KEY",
        base_env: "NVIDIA_BASE_URL",
        fallback_models: &[
            "nvidia/nemotron-3-super-120b-a12b",
            "nvidia/llama-3.3-70b-instruct",
            "z-ai/glm-5.3",
            "moonshotai/kimi-k2.6",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "tencent-tokenhub",
        aliases: &["tencent", "tokenhub", "tencentmaas"],
        display: "Tencent TokenHub",
        description: "Tencent's Hunyuan models through TokenHub",
        signup_url: "",
        default_base: "https://tokenhub.tencentmaas.com/v1",
        key_env: "TOKENHUB_API_KEY",
        base_env: "TOKENHUB_BASE_URL",
        fallback_models: &["hy4-preview", "hy3", "hy3-preview"],
        ..BASE
    },
    ProviderSpec {
        id: "tencent-tokenplan",
        aliases: &["tokenplan", "tencent-lkeap"],
        display: "Tencent TokenPlan",
        description: "Tencent's coding plan (Anthropic-compatible)",
        signup_url: "",
        default_base: "https://api.lkeap.cloud.tencent.com/plan/anthropic",
        key_env: "TOKENPLAN_API_KEY",
        base_env: "TOKENPLAN_BASE_URL",
        mode: ApiMode::AnthropicMessages,
        listing: Listing::Static,
        fallback_models: &["hy4-preview", "hy3", "hy3-preview"],
        ..BASE
    },
    // --- Aggregators -----------------------------------------------------------
    ProviderSpec {
        id: "opencode-zen",
        aliases: &["opencode", "opencode_zen", "zen"],
        display: "OpenCode Zen",
        description: "OpenCode's curated pay-as-you-go models",
        signup_url: "",
        group: Group::Aggregator,
        default_base: "https://opencode.ai/zen/v1",
        key_env: "OPENCODE_ZEN_API_KEY",
        base_env: "OPENCODE_ZEN_BASE_URL",
        routes: Routes::OpenCodeZen,
        headers: Headers::Attribution,
        aux_model: "gemini-3-flash",
        fallback_models: &[
            "kimi-k3",
            "glm-5.3",
            "gpt-5.5",
            "claude-sonnet-5",
            "minimax-m3",
        ],
        detect_url: false,
        ..BASE
    },
    ProviderSpec {
        id: "ai-gateway",
        aliases: &["vercel", "vercel-ai-gateway", "ai_gateway", "aigateway"],
        display: "Vercel AI Gateway",
        description: "Vercel's multi-model gateway",
        signup_url: "",
        group: Group::Aggregator,
        default_base: "https://ai-gateway.vercel.sh/v1",
        key_env: "AI_GATEWAY_API_KEY",
        base_env: "AI_GATEWAY_BASE_URL",
        headers: Headers::Attribution,
        aux_model: "google/gemini-3-flash",
        ..BASE
    },
    ProviderSpec {
        id: "kilocode",
        aliases: &["kilo-code", "kilo", "kilo-gateway"],
        display: "Kilo Code",
        description: "The Kilo gateway",
        signup_url: "",
        group: Group::Aggregator,
        default_base: "https://api.kilo.ai/api/gateway",
        key_env: "KILOCODE_API_KEY",
        base_env: "KILOCODE_BASE_URL",
        aux_model: "google/gemini-3.6-flash",
        fallback_models: &[
            "anthropic/claude-sonnet-4.6",
            "openai/gpt-5.4",
            "google/gemini-3-flash-preview",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "fireworks",
        aliases: &["fireworks-ai", "fw"],
        display: "Fireworks AI",
        description: "Fireworks' direct model API",
        signup_url: "https://app.fireworks.ai/settings/users/api-keys",
        group: Group::Aggregator,
        default_base: "https://api.fireworks.ai/inference/v1",
        key_env: "FIREWORKS_API_KEY",
        base_env: "FIREWORKS_BASE_URL",
        headers: Headers::Attribution,
        aux_model: "accounts/fireworks/models/glm-5p2",
        fallback_models: &[
            "accounts/fireworks/models/kimi-k2p6",
            "accounts/fireworks/models/glm-5p2",
            "accounts/fireworks/models/kimi-k2p7-code",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "deepinfra",
        aliases: &["deep-infra", "deepinfra-ai"],
        display: "DeepInfra",
        description: "100+ open models, pay per use",
        signup_url: "https://deepinfra.com/dash/api_keys",
        group: Group::Aggregator,
        default_base: "https://api.deepinfra.com/v1/openai",
        key_env: "DEEPINFRA_API_KEY",
        base_env: "DEEPINFRA_BASE_URL",
        aux_model: "deepseek-ai/DeepSeek-V4-Flash",
        ..BASE
    },
    ProviderSpec {
        id: "novita",
        aliases: &["novita-ai", "novitaai"],
        display: "NovitaAI",
        description: "Novita's model API",
        signup_url: "https://novita.ai/settings/key-management",
        group: Group::Aggregator,
        default_base: "https://api.novita.ai/openai/v1",
        key_env: "NOVITA_API_KEY",
        base_env: "NOVITA_BASE_URL",
        aux_model: "deepseek/deepseek-v3-0324",
        fallback_models: &[
            "moonshotai/kimi-k2.5",
            "minimax/minimax-m2.7",
            "zai-org/glm-5",
            "deepseek/deepseek-v3-0324",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "huggingface",
        aliases: &["hf", "hugging-face", "huggingface-hub"],
        display: "Hugging Face",
        description: "Hugging Face inference router",
        signup_url: "https://huggingface.co/settings/tokens",
        group: Group::Aggregator,
        default_base: "https://router.huggingface.co/v1",
        key_env: "HF_TOKEN",
        base_env: "HF_BASE_URL",
        fallback_models: &[
            "moonshotai/Kimi-K2.5",
            "Qwen/Qwen3.5-397B-A17B",
            "deepseek-ai/DeepSeek-V3.2",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "nebius-token-factory",
        aliases: &[
            "nebius",
            "nebius-tokenfactory",
            "nebius-tf",
            "token-factory",
            "tokenfactory",
        ],
        display: "Nebius Token Factory",
        description: "Nebius's OpenAI-compatible inference",
        signup_url: "https://tokenfactory.nebius.com/",
        group: Group::Aggregator,
        default_base: "https://api.tokenfactory.nebius.com/v1",
        key_env: "NEBIUS_API_KEY",
        alt_key_envs: &["NEBIUS_TOKEN_FACTORY_API_KEY"],
        base_env: "NEBIUS_BASE_URL",
        listing: Listing::Url("https://api.tokenfactory.nebius.com/v1/models?verbose=true"),
        aux_model: "nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B",
        fallback_models: &[
            "deepseek-ai/DeepSeek-V4-Pro",
            "zai-org/GLM-5.1",
            "moonshotai/Kimi-K2.5-fast",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "gmi",
        aliases: &["gmi-cloud", "gmicloud"],
        display: "GMI Cloud",
        description: "GMI's multi-model API",
        signup_url: "https://www.gmicloud.ai/",
        group: Group::Aggregator,
        default_base: "https://api.gmi-serving.com/v1",
        key_env: "GMI_API_KEY",
        base_env: "GMI_BASE_URL",
        headers: Headers::UserAgent,
        aux_model: "google/gemini-3.1-flash-lite-preview",
        fallback_models: &[
            "zai-org/GLM-5.1-FP8",
            "deepseek-ai/DeepSeek-V3.2",
            "moonshotai/Kimi-K2.5",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "ollama-cloud",
        aliases: &["ollama_cloud"],
        display: "Ollama Cloud",
        description: "Cloud-hosted open models on ollama.com",
        signup_url: "https://ollama.com/settings/keys",
        group: Group::Aggregator,
        default_base: "https://ollama.com/v1",
        key_env: "OLLAMA_API_KEY",
        base_env: "OLLAMA_BASE_URL",
        aux_model: "nemotron-3-nano:30b",
        ..BASE
    },
    ProviderSpec {
        id: "commandcode",
        aliases: &["commandcode-chat"],
        display: "CommandCode",
        description: "20+ models over an OpenAI-compatible API",
        signup_url: "https://commandcode.ai/",
        group: Group::Aggregator,
        default_base: "https://api.commandcode.ai/provider/v1",
        key_env: "COMMANDCODE_API_KEY",
        base_env: "COMMANDCODE_BASE_URL",
        listing: Listing::Public("https://api.commandcode.ai/provider/v1/models"),
        aux_model: "deepseek/deepseek-v4-flash",
        fallback_models: &[
            "deepseek/deepseek-v4-pro",
            "deepseek/deepseek-v4-flash",
            "Qwen/Qwen3.7-Max",
            "moonshotai/Kimi-K2.6",
            "zai-org/GLM-5.1",
        ],
        ..BASE
    },
    ProviderSpec {
        id: "commandcode-anthropic",
        aliases: &["commandcode-claude"],
        display: "CommandCode (Anthropic)",
        description: "Claude models through CommandCode's Anthropic-compatible API",
        signup_url: "https://commandcode.ai/",
        group: Group::Aggregator,
        default_base: "https://api.commandcode.ai/provider/v1",
        key_env: "COMMANDCODE_API_KEY",
        base_env: "COMMANDCODE_ANTHROPIC_BASE_URL",
        mode: ApiMode::AnthropicMessages,
        listing: Listing::Public("https://api.commandcode.ai/provider/v1/models"),
        anthropic_bearer: true,
        aux_model: "claude-haiku-4-5-20251001",
        fallback_models: &[
            "claude-sonnet-4-6",
            "claude-opus-4-7",
            "claude-haiku-4-5-20251001",
        ],
        detect_url: false,
        ..BASE
    },
    ProviderSpec {
        id: "router",
        aliases: &["ramp-router", "ramp", "router.com"],
        display: "Ramp Router",
        description: "router.com: picks the cheapest model that clears your quality bar",
        signup_url: "https://app.router.com/keys",
        group: Group::Aggregator,
        default_base: "https://api.router.com/v1",
        key_env: "RAMP_ROUTER_API_KEY",
        alt_key_envs: &["ROUTER_API_KEY"],
        base_env: "RAMP_ROUTER_BASE_URL",
        mode: ApiMode::Responses,
        headers: Headers::UserAgent,
        aux_model: "gpt-5.4-mini",
        ..BASE
    },
    ProviderSpec {
        id: "actual",
        aliases: &["actual-computer", "actualcomputer", "aci"],
        display: "Actual Computer",
        description: "Hosted inference at api.actual.inc, or a local daemon (no key on loopback)",
        signup_url: "https://actual.inc",
        group: Group::Aggregator,
        default_base: "https://api.actual.inc/v1",
        key_env: "ACTUAL_API_KEY",
        base_env: "ACTUAL_BASE_URL",
        detect_url: false,
        ..BASE
    },
    // --- Clouds ----------------------------------------------------------------
    ProviderSpec {
        id: "azure-foundry",
        aliases: &["azure", "azure-ai-foundry", "azure-ai"],
        display: "Azure AI Foundry",
        description: "Your Azure OpenAI / Foundry deployment (OpenAI-style or /anthropic endpoint)",
        signup_url: "https://ai.azure.com/",
        group: Group::Cloud,
        key_env: "AZURE_FOUNDRY_API_KEY",
        base_env: "AZURE_FOUNDRY_BASE_URL",
        routes: Routes::Azure,
        api_key_header: true,
        anthropic_bearer: true,
        base_required: true,
        detect_url: false,
        ..BASE
    },
    ProviderSpec {
        id: "bedrock",
        aliases: &["aws", "aws-bedrock", "amazon-bedrock", "amazon"],
        display: "AWS Bedrock",
        description: "Claude, Nova, Llama and more with your AWS credentials or a Bedrock API key",
        signup_url: "https://console.aws.amazon.com/bedrock/",
        group: Group::Cloud,
        default_base: "https://bedrock-runtime.us-east-1.amazonaws.com",
        // A Bedrock API key; without one, AWS credentials sign each request.
        key_env: "AWS_BEARER_TOKEN_BEDROCK",
        base_env: "BEDROCK_BASE_URL",
        mode: ApiMode::BedrockConverse,
        auth: Auth::Aws,
        listing: Listing::Bedrock,
        fallback_models: &[
            "us.anthropic.claude-sonnet-4-6",
            "us.anthropic.claude-haiku-4-5-20251001-v1:0",
            "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
            "us.amazon.nova-pro-v1:0",
            "us.amazon.nova-lite-v1:0",
            "deepseek.v3.2",
        ],
        detect_url: false,
        ..BASE
    },
    ProviderSpec {
        id: "vertex",
        aliases: &["google-vertex", "vertex-ai", "gcp-vertex", "vertexai"],
        display: "Google Vertex AI",
        description: "Gemini on Google Cloud with a service account or application-default credentials",
        signup_url: "https://console.cloud.google.com/vertex-ai",
        group: Group::Cloud,
        // The real endpoint is built from the project and region.
        default_base: "https://aiplatform.googleapis.com",
        base_env: "VERTEX_BASE_URL",
        auth: Auth::Google,
        listing: Listing::Static,
        aux_model: "google/gemini-3.6-flash",
        fallback_models: &[
            "google/gemini-3.8-flash",
            "google/gemini-3.7-flash",
            "google/gemini-3.1-pro-preview",
            "google/gemini-3.6-flash",
            "google/gemini-3.5-flash",
        ],
        detect_url: false,
        ..BASE
    },
    // --- Local -----------------------------------------------------------------
    ProviderSpec {
        id: "lmstudio",
        aliases: &["lm-studio"],
        display: "LM Studio",
        description: "LM Studio's local server",
        signup_url: "https://lmstudio.ai/",
        group: Group::Local,
        default_base: "http://127.0.0.1:1234/v1",
        key_env: "LM_API_KEY",
        base_env: "LM_BASE_URL",
        auth: Auth::OptionalKey,
        detect_url: false,
        ..BASE
    },
    ProviderSpec {
        id: "custom",
        aliases: &[
            "ollama",
            "local",
            "vllm",
            "llamacpp",
            "llama.cpp",
            "llama-cpp",
        ],
        display: "Custom endpoint",
        description: "Ollama, vLLM, llama.cpp or any OpenAI-compatible server you name",
        signup_url: "",
        group: Group::Local,
        key_env: "CUSTOM_API_KEY",
        base_env: "CUSTOM_BASE_URL",
        auth: Auth::OptionalKey,
        base_required: true,
        ..BASE
    },
];
