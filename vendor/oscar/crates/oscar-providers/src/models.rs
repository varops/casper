//! Model catalogue and connectivity checks.
//!
//! The live `GET {base}/models` list is authoritative. It is cached for an
//! hour under `$OSCAR_HOME/cache/`; when the endpoint cannot be reached the
//! cache (even if stale) and then a small static list are used, and the
//! result says which source it came from. Stale static names are never mixed
//! into a live list, so a delisted model is not offered while the live list
//! is available.

use crate::credential::Credential;
use crate::profiles::Listing;
use crate::registry::{
    ApiMode, ProviderId, Target, api_mode_at, build_with, normalize_base, normalize_model,
};
use crate::wire::{AuthStyle, split_query};
use oscar_core::{CompletionRequest, Message, ProviderError, ToolSpec};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const CACHE_TTL: Duration = Duration::from_secs(3600);

/// One model as read from a catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawModel {
    pub id: String,
    /// Accepts tool definitions, when the catalogue says.
    pub tools: Option<bool>,
    /// Accepts image input, when the catalogue says.
    pub vision: Option<bool>,
    /// Context window in tokens, when the catalogue says.
    pub context: Option<u64>,
    /// Most output tokens per request, when the catalogue says.
    pub max_output: Option<u64>,
}

impl RawModel {
    fn bare(id: &str) -> Self {
        Self {
            id: id.to_string(),
            tools: None,
            vision: None,
            context: None,
            max_output: None,
        }
    }
}

type RawModels = Vec<RawModel>;
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Offline fallback. Live lists replace these entirely.
pub fn static_models(provider: ProviderId) -> &'static [&'static str] {
    provider.spec().fallback_models
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelEntry {
    pub id: String,
    pub mode: ApiMode,
    /// Whether the catalogue says the model accepts tool definitions.
    /// `None` when the catalogue does not say.
    pub tools: Option<bool>,
    /// Whether the catalogue says the model accepts image input. `None`
    /// when it does not say (see [`vision_rule`] for the fallback).
    pub vision: Option<bool>,
    /// The context window in tokens, when the catalogue says (OpenRouter's
    /// `context_length` and the like). Used to pick a fallback with a larger
    /// window; never guessed.
    pub context: Option<u64>,
    /// Most output tokens per request, when the catalogue says (OpenRouter's
    /// `top_provider.max_completion_tokens`, Anthropic's `max_tokens`).
    pub max_output: Option<u64>,
}

impl ModelEntry {
    /// Usable by Oscar: a supported API surface and not known to lack tools.
    pub fn usable(&self) -> bool {
        self.mode.supported() && self.tools != Some(false)
    }

    /// Why the model cannot be used, if it cannot.
    pub fn problem(&self) -> Option<&'static str> {
        if !self.mode.supported() {
            Some("needs an API surface Oscar does not support")
        } else if self.tools == Some(false) {
            Some("does not accept tool calls")
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogSource {
    Live,
    Cache,
    Static,
}

impl CatalogSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Cache => "cached",
            Self::Static => "static fallback",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Catalog {
    pub provider: ProviderId,
    pub entries: Vec<ModelEntry>,
    pub source: CatalogSource,
    /// Why the live list was not used, when it was not.
    pub note: Option<String>,
}

impl Catalog {
    pub fn find(&self, model: &str) -> Option<&ModelEntry> {
        let model = normalize_model(self.provider, model);
        self.entries.iter().find(|e| e.id == model)
    }
}

fn entries(provider: ProviderId, base: &str, raw: RawModels) -> Vec<ModelEntry> {
    let mut out: Vec<ModelEntry> = raw
        .into_iter()
        .map(|m| {
            let id = normalize_model(provider, &m.id);
            ModelEntry {
                mode: api_mode_at(provider, &id, base),
                id,
                tools: m.tools,
                vision: m.vision,
                context: m.context,
                max_output: m.max_output,
            }
        })
        .collect();
    out.dedup_by(|a, b| a.id == b.id);
    out
}

fn cache_file(dir: &Path, provider: ProviderId, base: &str) -> std::path::PathBuf {
    let hash = crate::affinity::fnv1a(base.as_bytes());
    dir.join(format!("models-{}-{hash:016x}.json", provider.id()))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// (fetched_at, models) from a cache file.
fn read_cache(path: &Path) -> Option<(u64, RawModels)> {
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    let fetched = value["fetched_at"].as_u64()?;
    let models = value["models"]
        .as_array()?
        .iter()
        .filter_map(|m| {
            Some(RawModel {
                id: m["id"].as_str()?.to_string(),
                tools: m["tools"].as_bool(),
                vision: m["vision"].as_bool(),
                context: m["context"].as_u64(),
                max_output: m["max_output"].as_u64(),
            })
        })
        .collect();
    Some((fetched, models))
}

fn write_cache(path: &Path, base: &str, models: &[RawModel]) {
    let value = serde_json::json!({
        "fetched_at": now_secs(),
        "base": base,
        "models": models
            .iter()
            .map(|m| {
                serde_json::json!({
                    "id": m.id, "tools": m.tools, "vision": m.vision, "context": m.context,
                    "max_output": m.max_output
                })
            })
            .collect::<Vec<_>>(),
    });
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, value.to_string());
}

/// Image input from a catalogue entry: OpenRouter's
/// `architecture.input_modalities`, a models.dev-style `modalities.input`,
/// or a plain `input_modalities` list. `None` when the entry has none.
fn catalogue_vision(entry: &serde_json::Value) -> Option<bool> {
    [
        "/architecture/input_modalities",
        "/modalities/input",
        "/input_modalities",
    ]
    .iter()
    .find_map(|path| entry.pointer(path).and_then(|v| v.as_array()))
    .map(|list| list.iter().any(|m| m == "image"))
}

/// The context window a catalogue entry states: OpenRouter's
/// `context_length` (or its `top_provider`'s), `context_window`,
/// `max_context_length`, vLLM's `max_model_len`, `max_input_tokens`.
fn catalogue_context(entry: &serde_json::Value) -> Option<u64> {
    [
        "/context_length",
        "/top_provider/context_length",
        "/context_window",
        "/max_context_length",
        "/max_model_len",
        "/max_input_tokens",
    ]
    .iter()
    .find_map(|path| entry.pointer(path).and_then(serde_json::Value::as_u64))
    .filter(|n| *n > 0)
}

/// The output cap a catalogue entry states: OpenRouter's
/// `top_provider.max_completion_tokens`, `max_completion_tokens`,
/// `max_output_tokens`, models.dev's `limit.output`, and (from Anthropic's
/// own list, where it means the output cap) `max_tokens`.
fn catalogue_output(entry: &serde_json::Value, anthropic: bool) -> Option<u64> {
    let mut paths = vec![
        "/top_provider/max_completion_tokens",
        "/max_completion_tokens",
        "/max_output_tokens",
        "/limit/output",
    ];
    if anthropic {
        paths.push("/max_tokens");
    }
    paths
        .iter()
        .find_map(|path| entry.pointer(path).and_then(serde_json::Value::as_u64))
        .filter(|n| *n > 0)
}

/// Image input by model family, for catalogues that do not say. Only
/// families whose answer is well known are listed; anything else is `None`
/// (unknown), and images are then sent and a refusal handled.
pub fn vision_rule(model: &str) -> Option<bool> {
    let bare = model
        .trim()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let starts = |prefixes: &[&str]| prefixes.iter().any(|p| bare.starts_with(p));
    let has = |parts: &[&str]| parts.iter().any(|p| bare.contains(p));
    if starts(&[
        "gpt-3.5",
        "o1-mini",
        "o3-mini",
        "gpt-oss",
        "text-embedding",
        "whisper",
        "tts-",
    ]) || starts(&[
        "deepseek-r1",
        "deepseek-chat",
        "deepseek-reasoner",
        "deepseek-coder",
    ]) {
        return Some(false);
    }
    if starts(&[
        "claude-3",
        "claude-opus",
        "claude-sonnet",
        "claude-haiku",
        "claude-fable",
        "gpt-4o",
        "gpt-4.1",
        "gpt-4-turbo",
        "gpt-5",
        "o3",
        "o4",
        "gemini",
        "grok-4",
        "pixtral",
        "llava",
        "llama-4",
    ]) || has(&["-vl", "vision"])
    {
        return Some(true);
    }
    None
}

/// The cached catalogue for `provider` at `base`, however old, without
/// touching the network. `None` when nothing was ever fetched.
pub fn cached_catalog(
    provider: ProviderId,
    base: Option<&str>,
    cache_dir: &Path,
) -> Option<Catalog> {
    let target = Target::new(provider, "", base);
    let base = listing_base(&target);
    let (_, models) = read_cache(&cache_file(cache_dir, provider, &base))?;
    Some(Catalog {
        provider,
        entries: entries(provider, &base, models),
        source: CatalogSource::Cache,
        note: None,
    })
}

/// The built-in fallback catalogue for `provider` at `base` (what
/// [`catalog`] offers when there is neither a live nor a cached list).
pub fn static_catalog(provider: ProviderId, base: Option<&str>) -> Catalog {
    let target = Target::new(provider, "", base);
    Catalog {
        provider,
        entries: entries(
            provider,
            &target.base,
            static_models(provider)
                .iter()
                .map(|id| RawModel::bare(id))
                .collect(),
        ),
        source: CatalogSource::Static,
        note: None,
    }
}

/// The base URL a provider's list endpoint hangs off.
pub fn listing_base(target: &Target) -> String {
    match target.provider.spec().listing {
        Listing::Anthropic => {
            normalize_base(target.provider, ApiMode::AnthropicMessages, &target.base)
        }
        _ => target.catalog_base(),
    }
}

/// Fetch the live model list. Returns `(id, accepts tools)` pairs; tool
/// support is read from OpenRouter-style `supported_parameters` when
/// present. `base` is [`listing_base`].
pub async fn fetch_live(
    provider: ProviderId,
    base: &str,
    key: Option<&str>,
) -> Result<Vec<(String, Option<bool>)>, String> {
    Ok(fetch_models(provider, base, key)
        .await?
        .into_iter()
        .map(|m| (m.id, m.tools))
        .collect())
}

/// `GET {base}/models` (Anthropic: `{base}/v1/models`). Tool support is
/// read from OpenRouter-style `supported_parameters` and image input from
/// the entry's modalities, when present.
pub async fn fetch_models(
    provider: ProviderId,
    base: &str,
    key: Option<&str>,
) -> Result<RawModels, String> {
    let spec = provider.spec();
    let target = Target::new(provider, "", Some(base));
    let key = key.unwrap_or_default();
    let wire = target.wire(key);
    let (base, _) = split_query(base);
    let http = oscar_net::builder()
        .timeout(FETCH_TIMEOUT)
        .build()
        .map_err(|e| e.to_string())?;
    let custom = base != default_listing_base(provider);
    let (url, auth) = match spec.listing {
        Listing::Static => return Err("this provider publishes no model list".into()),
        Listing::Bedrock => {
            let auth = if key.is_empty() {
                let env = |k: &str| std::env::var(k).ok();
                let region = crate::bedrock::region_of(&base)
                    .unwrap_or_else(|| crate::bedrock::region(&env));
                crate::bedrock::BedrockAuth::SigV4(crate::bedrock::AwsCredentials::resolve(
                    &env, &region,
                )?)
            } else {
                crate::bedrock::BedrockAuth::Bearer(oscar_core::Secret::new(key))
            };
            let ids = crate::bedrock::list_models(&base, &auth).await?;
            return Ok(ids.into_iter().map(|id| RawModel::bare(&id)).collect());
        }
        Listing::Codex => return fetch_codex(&http, &base, key).await,
        Listing::Anthropic => (format!("{base}/v1/models"), AuthStyle::XApiKey),
        Listing::OpenAi => (format!("{base}/models"), AuthStyle::Bearer),
        Listing::Url(url) | Listing::Public(url) if !custom => (url.to_string(), AuthStyle::Bearer),
        Listing::Url(_) | Listing::Public(_) => (format!("{base}/models"), AuthStyle::Bearer),
    };
    // A public list is fetched without the key.
    let key = if matches!(spec.listing, Listing::Public(_)) {
        ""
    } else {
        key
    };
    let mut request = wire.apply(http.get(url), key, auth);
    if spec.listing == Listing::Anthropic {
        request = request.header("anthropic-version", "2023-06-01");
    }
    let response = request.send().await.map_err(|e| e.to_string())?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        return Err(format!(
            "HTTP {}: {}",
            status.as_u16(),
            oscar_core::redact(&body)
                .chars()
                .take(200)
                .collect::<String>()
        ));
    }
    let value: serde_json::Value = response.json().await.map_err(|e| e.to_string())?;
    let mut models: RawModels = value["data"]
        .as_array()
        .ok_or_else(|| "response has no `data` array".to_string())?
        .iter()
        .filter_map(|m| {
            let id = m["id"].as_str()?.to_string();
            let tools = m["supported_parameters"]
                .as_array()
                .map(|params| params.iter().any(|p| p == "tools"));
            Some(RawModel {
                id,
                tools,
                vision: catalogue_vision(m),
                context: catalogue_context(m),
                max_output: catalogue_output(m, spec.listing == Listing::Anthropic),
            })
        })
        .collect();
    if spec.id == "commandcode-anthropic" {
        models.retain(|m| m.id.starts_with("claude-"));
    }
    if models.is_empty() {
        return Err("the endpoint listed no models".into());
    }
    Ok(models)
}

/// The listing base of the provider's default URL, to tell a custom base.
fn default_listing_base(provider: ProviderId) -> String {
    split_query(&listing_base(&Target::new(provider, "", None))).0
}

/// The Codex backend's list: `{base}/models?client_version=...`, asked as
/// the newest client first (older versions see a frozen legacy list), then
/// as `0.0.0`.
async fn fetch_codex(http: &reqwest::Client, base: &str, key: &str) -> Result<RawModels, String> {
    if key.is_empty() {
        return Err("not signed in".into());
    }
    let mut last = String::from("no answer");
    for version in ["99.0.0", "0.0.0"] {
        let mut request = http
            .get(format!("{base}/models"))
            .query(&[("client_version", version)])
            .bearer_auth(key);
        for (name, value) in crate::oauth::codex_headers(key) {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        if status != 200 {
            last = format!("HTTP {status}");
            continue;
        }
        let value: serde_json::Value = response.json().await.map_err(|e| e.to_string())?;
        let models: RawModels = value["models"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|m| {
                m["slug"]
                    .as_str()
                    .or_else(|| m["id"].as_str())
                    .map(RawModel::bare)
            })
            .collect();
        if !models.is_empty() {
            return Ok(models);
        }
        last = "the endpoint listed no models".into();
    }
    Err(last)
}

/// The model catalogue for `provider` at the configured `base`.
pub async fn catalog(
    provider: ProviderId,
    base: Option<&str>,
    key: Option<&str>,
    cache_dir: Option<&Path>,
    refresh: bool,
) -> Catalog {
    let target = Target::new(provider, "", base);
    let configured = target.base.clone();
    let base = listing_base(&target);
    let path = cache_dir.map(|dir| cache_file(dir, provider, &base));
    let cached = path.as_deref().and_then(read_cache);

    if !refresh
        && let Some((fetched, models)) = &cached
        && now_secs().saturating_sub(*fetched) < CACHE_TTL.as_secs()
    {
        return Catalog {
            provider,
            entries: entries(provider, &configured, models.clone()),
            source: CatalogSource::Cache,
            note: None,
        };
    }

    match fetch_models(provider, &base, key).await {
        Ok(models) => {
            if let Some(path) = &path {
                write_cache(path, &base, &models);
            }
            Catalog {
                provider,
                entries: entries(provider, &configured, models),
                source: CatalogSource::Live,
                note: None,
            }
        }
        Err(error) => {
            let note = format!("live model list unavailable ({error})");
            match cached {
                Some((_, models)) => Catalog {
                    provider,
                    entries: entries(provider, &configured, models),
                    source: CatalogSource::Cache,
                    note: Some(format!("{note}; using an older cached list")),
                },
                None => Catalog {
                    provider,
                    entries: entries(
                        provider,
                        &configured,
                        static_models(provider)
                            .iter()
                            .map(|id| RawModel::bare(id))
                            .collect(),
                    ),
                    source: CatalogSource::Static,
                    note: Some(note),
                },
            }
        }
    }
}

/// One small live request: the key works, the model exists, and the model
/// accepts a tool definition (Oscar cannot work without tool calls).
pub async fn verify(target: &Target, key: &str) -> Result<(), ProviderError> {
    verify_with(target, Credential::Key(oscar_core::Secret::new(key))).await
}

/// [`verify`] with any kind of credential.
pub async fn verify_with(target: &Target, credential: Credential) -> Result<(), ProviderError> {
    let provider = build_with(target, credential)?;
    let mut request = CompletionRequest::new(
        target.model.clone(),
        vec![Message::user("Reply with the single word OK.")],
    );
    request.max_tokens = 16;
    request.tools = vec![ToolSpec {
        name: "noop".into(),
        description: "Does nothing. Do not call it.".into(),
        parameters: serde_json::json!({"type": "object", "properties": {}}),
        needs_approval: false,
    }];
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    provider.complete(request, tx).await.map(|_| ())
}
