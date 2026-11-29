//! The public model catalogue at models.dev: prices (input, output, cache
//! read, cache write), context windows and output limits per provider and
//! model.
//!
//! The catalogue is fetched from [`URL`] (one JSON document for every
//! provider), trimmed to what Oscar uses and kept in
//! `$OSCAR_HOME/cache/models-dev.json`. It is refreshed when older than
//! [`MAX_AGE`]; a failed refresh keeps the cached copy, and with no copy
//! at all callers fall back to Oscar's built-in tables. Nothing here runs
//! on its own: the CLI decides when to fetch (in the background, never in
//! the way of a turn).
//!
//! Lookups try the configured provider's entry first (its own price and
//! limits), then the model's vendor (`anthropic/claude-…` → Anthropic), then
//! any first-party provider listing the same id.

use crate::registry::ProviderId;
use oscar_core::Price;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Where the catalogue comes from.
pub const URL: &str = "https://models.dev/api.json";
/// The file under `$OSCAR_HOME/cache`.
pub const CACHE_FILE: &str = "models-dev.json";
/// How old the cached copy may get before a refresh is due.
pub const MAX_AGE: Duration = Duration::from_secs(24 * 3600);

const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// The document is a few megabytes; anything far larger is not it.
const MAX_BYTES: usize = 64 * 1024 * 1024;

/// What the catalogue says about one model on one provider.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Entry {
    pub context: Option<u64>,
    pub max_output: Option<u64>,
    /// `None` when the catalogue gives no cost for it.
    pub price: Option<Price>,
}

/// The trimmed catalogue: provider id → model id → entry.
#[derive(Debug, Clone, Default)]
pub struct Catalogue {
    /// Seconds since the epoch when it was fetched.
    pub fetched_at: u64,
    providers: BTreeMap<String, BTreeMap<String, Entry>>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn positive(value: &serde_json::Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_f64().filter(|f| *f >= 1.0).map(|f| f as u64))
        .filter(|n| *n > 0)
}

fn rate(value: &serde_json::Value) -> Option<f64> {
    value.as_f64().filter(|f| f.is_finite() && *f >= 0.0)
}

/// An entry from one model object of the catalogue (`limit.context`,
/// `limit.output`, `cost.{input,output,cache_read,cache_write}`).
fn entry(model: &serde_json::Value) -> Entry {
    let cost = &model["cost"];
    let price = match (rate(&cost["input"]), rate(&cost["output"])) {
        (Some(input), Some(output)) => Some(Price {
            input,
            output,
            // Without a cache price, cached input is billed as input.
            cached_input: rate(&cost["cache_read"]).unwrap_or(input),
            cache_write: rate(&cost["cache_write"]).unwrap_or(input),
        }),
        _ => None,
    };
    Entry {
        context: positive(&model["limit"]["context"]),
        max_output: positive(&model["limit"]["output"]),
        price,
    }
}

impl Catalogue {
    /// The catalogue from models.dev's document (`{provider: {models:
    /// {id: {...}}}}`).
    pub fn from_api(document: &serde_json::Value, fetched_at: u64) -> Result<Self, String> {
        let providers = document
            .as_object()
            .ok_or("the catalogue is not a JSON object")?;
        let mut out = BTreeMap::new();
        for (provider, body) in providers {
            let Some(models) = body["models"].as_object() else {
                continue;
            };
            let entries: BTreeMap<String, Entry> = models
                .iter()
                .map(|(id, model)| (id.to_ascii_lowercase(), entry(model)))
                .filter(|(_, e)| e.price.is_some() || e.context.is_some())
                .collect();
            if !entries.is_empty() {
                out.insert(provider.to_ascii_lowercase(), entries);
            }
        }
        if out.is_empty() {
            return Err("the catalogue lists no models".into());
        }
        Ok(Self {
            fetched_at,
            providers: out,
        })
    }

    /// The cache file's form: the same shape as models.dev, trimmed.
    fn to_cache(&self) -> serde_json::Value {
        let providers: serde_json::Map<String, serde_json::Value> = self
            .providers
            .iter()
            .map(|(provider, models)| {
                let models: serde_json::Map<String, serde_json::Value> = models
                    .iter()
                    .map(|(id, e)| {
                        let mut model = serde_json::json!({
                            "limit": {"context": e.context, "output": e.max_output},
                        });
                        if let Some(p) = e.price {
                            model["cost"] = serde_json::json!({
                                "input": p.input,
                                "output": p.output,
                                "cache_read": p.cached_input,
                                "cache_write": p.cache_write,
                            });
                        }
                        (id.clone(), model)
                    })
                    .collect();
                (provider.clone(), serde_json::json!({ "models": models }))
            })
            .collect();
        serde_json::json!({
            "fetched_at": self.fetched_at,
            "source": URL,
            "providers": providers,
        })
    }

    pub fn path(cache_dir: &Path) -> PathBuf {
        cache_dir.join(CACHE_FILE)
    }

    /// The cached copy, however old; `None` when there is none (or it is
    /// unreadable).
    pub fn load(cache_dir: &Path) -> Option<Self> {
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(Self::path(cache_dir)).ok()?).ok()?;
        let fetched_at = value["fetched_at"].as_u64()?;
        Self::from_api(&value["providers"], fetched_at).ok()
    }

    /// Write the cached copy atomically (another Oscar process may be
    /// reading it).
    pub fn save(&self, cache_dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(cache_dir).map_err(|e| format!("{}: {e}", cache_dir.display()))?;
        let path = Self::path(cache_dir);
        let tmp = cache_dir.join(format!(".{CACHE_FILE}.tmp-{}", std::process::id()));
        std::fs::write(&tmp, self.to_cache().to_string())
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// How long ago it was fetched.
    pub fn age(&self) -> Duration {
        Duration::from_secs(now_secs().saturating_sub(self.fetched_at))
    }

    pub fn is_stale(&self) -> bool {
        self.age() >= MAX_AGE
    }

    pub fn providers(&self) -> usize {
        self.providers.len()
    }

    pub fn models(&self) -> usize {
        self.providers.values().map(BTreeMap::len).sum()
    }

    /// One provider's entry for `model`, trying the forms ids come in.
    fn find_in(&self, provider: &str, model: &str) -> Option<Entry> {
        let models = self.providers.get(provider)?;
        candidates(model)
            .iter()
            .find_map(|id| models.get(id.as_str()).copied())
    }

    /// What the catalogue says about `model` as sent to `provider` (at
    /// `base`), and which catalogue entry said it (`anthropic`,
    /// `openrouter`, …). `provider` may be unknown (a price asked for by
    /// model id alone).
    pub fn lookup(
        &self,
        provider: Option<ProviderId>,
        base: Option<&str>,
        model: &str,
    ) -> Option<(String, Entry)> {
        let model = model.trim().to_ascii_lowercase();
        if model.is_empty() {
            return None;
        }
        if let Some(provider) = provider {
            for key in catalogue_ids(provider, base.unwrap_or(provider.spec().default_base)) {
                if let Some(entry) = self.find_in(key, &model) {
                    return Some((key.to_string(), entry));
                }
            }
        }
        // `vendor/model`: the vendor's own entry.
        if let Some((vendor, bare)) = model.split_once('/') {
            let vendor = vendor_id(vendor);
            if let Some(entry) = self.find_in(vendor, bare) {
                return Some((vendor.to_string(), entry));
            }
        }
        let bare = model.rsplit('/').next().unwrap_or_default();
        for key in FIRST_PARTY {
            if let Some(entry) = self.find_in(key, bare) {
                return Some((key.to_string(), entry));
            }
        }
        None
    }
}

/// Providers that sell their own models, asked when a model's provider has
/// no entry for it (a custom endpoint, an unknown relay).
const FIRST_PARTY: &[&str] = &[
    "anthropic",
    "openai",
    "google",
    "deepseek",
    "xai",
    "mistral",
    "moonshotai",
    "zai",
    "alibaba",
    "minimax",
];

/// The catalogue's name for a model vendor as routers spell it.
fn vendor_id(vendor: &str) -> &str {
    match vendor {
        "x-ai" => "xai",
        "z-ai" | "zhipuai" => "zai",
        "qwen" => "alibaba",
        "mistralai" => "mistral",
        "google" | "gemini" => "google",
        other => other,
    }
}

/// The forms a model id may take in the catalogue: as sent, without a
/// `models/` prefix (Gemini), without a cloud region (`us.anthropic.…`),
/// and Claude's dotted versions with hyphens (`claude-sonnet-4.5`).
fn candidates(model: &str) -> Vec<String> {
    let mut out = vec![model.to_string()];
    let mut push = |id: String| {
        if !id.is_empty() && !out.contains(&id) {
            out.push(id);
        }
    };
    if let Some(rest) = model.strip_prefix("models/") {
        push(rest.to_string());
    }
    for region in ["us.", "eu.", "apac.", "global.", "au.", "jp."] {
        if let Some(rest) = model.strip_prefix(region) {
            push(rest.to_string());
        }
    }
    if model.contains("claude") && model.contains('.') {
        let (head, tail) = model.rsplit_once('/').unwrap_or(("", model));
        let fixed = tail.replace('.', "-");
        push(if head.is_empty() {
            fixed
        } else {
            format!("{head}/{fixed}")
        });
    }
    out
}

/// The catalogue's ids for an Oscar provider at `base`, most specific
/// first. A generic OpenAI-compatible endpoint maps to OpenAI only at
/// OpenAI's own host.
pub fn catalogue_ids(provider: ProviderId, base: &str) -> &'static [&'static str] {
    let host = reqwest::Url::parse(base)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default();
    match provider.id() {
        "anthropic" => &["anthropic"],
        "openai-compatible" if host == "api.openai.com" => &["openai"],
        "openai-compatible" => &[],
        "openai-codex" => &["openai"],
        "openrouter" => &["openrouter"],
        "deepseek" => &["deepseek"],
        "xai" => &["xai"],
        "gemini" => &["google"],
        "vertex" => &["google-vertex", "google-vertex-anthropic"],
        "bedrock" => &["amazon-bedrock"],
        "azure-foundry" => &["azure"],
        "zai" => &["zai", "zhipuai"],
        "kimi-coding" => &["kimi-for-coding", "moonshotai"],
        "kimi-coding-cn" => &["moonshotai-cn", "moonshotai"],
        "minimax" | "minimax-oauth" => &["minimax"],
        "minimax-cn" => &["minimax-cn", "minimax"],
        "alibaba" | "alibaba-coding-plan" | "alibaba-token-plan" => &["alibaba"],
        "alibaba-cn" | "alibaba-coding-plan-cn" | "alibaba-token-plan-cn" => {
            &["alibaba-cn", "alibaba"]
        }
        "qwen-oauth" => &["alibaba"],
        "opencode-go" => &["opencode-go", "opencode"],
        "opencode-zen" => &["opencode"],
        "ai-gateway" => &["vercel"],
        "fireworks" => &["fireworks-ai"],
        "deepinfra" => &["deepinfra"],
        "novita" => &["novita-ai"],
        "huggingface" => &["huggingface"],
        "nvidia" => &["nvidia"],
        "nebius-token-factory" => &["nebius"],
        "ollama-cloud" => &["ollama-cloud"],
        "upstage" => &["upstage"],
        "xiaomi" => &["xiaomi"],
        "stepfun" => &["stepfun"],
        "kilocode" => &["kilo", "kilocode"],
        "lmstudio" => &["lmstudio"],
        _ => &[],
    }
}

/// Fetch and parse the catalogue at `url` (`User-Agent: Oscar-Agent/…`).
pub async fn fetch(url: &str) -> Result<Catalogue, String> {
    let http = oscar_net::builder()
        .timeout(FETCH_TIMEOUT)
        .user_agent(concat!("Oscar-Agent/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;
    let response = http.get(url).send().await.map_err(|e| e.to_string())?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    if response
        .content_length()
        .is_some_and(|n| n as usize > MAX_BYTES)
    {
        return Err("the catalogue is unexpectedly large".into());
    }
    let bytes = response.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() > MAX_BYTES {
        return Err("the catalogue is unexpectedly large".into());
    }
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("not JSON: {e}"))?;
    Catalogue::from_api(&value, now_secs())
}

/// Fetch the catalogue and replace the cached copy. On failure the cached
/// copy stays as it was.
pub async fn refresh(cache_dir: &Path, url: &str) -> Result<Catalogue, String> {
    let catalogue = fetch(url).await?;
    catalogue.save(cache_dir)?;
    Ok(catalogue)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> serde_json::Value {
        serde_json::json!({
            "anthropic": {"id": "anthropic", "models": {
                "claude-sonnet-4-5": {
                    "cost": {"input": 3, "output": 15, "cache_read": 0.3, "cache_write": 3.75},
                    "limit": {"context": 200000, "output": 64000}
                }
            }},
            "openrouter": {"models": {
                "anthropic/claude-sonnet-4.5": {
                    "cost": {"input": 3.1, "output": 15.5},
                    "limit": {"context": 1000000, "output": 64000}
                },
                "image-only": {"limit": {"context": 0, "output": 0}}
            }},
            "google": {"models": {
                "gemini-2.5-pro": {"cost": {"input": 1.25, "output": 10}, "limit": {"context": 1048576, "output": 65536}}
            }},
            "empty": {"models": {}}
        })
    }

    #[test]
    fn the_document_is_trimmed_and_round_trips_through_the_cache() {
        let catalogue = Catalogue::from_api(&sample(), 1).unwrap();
        assert_eq!(
            catalogue.providers(),
            3,
            "providers without models are dropped"
        );
        assert_eq!(
            catalogue.models(),
            3,
            "entries with neither cost nor limits too"
        );
        let dir = oscar_testkit::TempDir::new("models-dev");
        catalogue.save(&dir).unwrap();
        let back = Catalogue::load(&dir).unwrap();
        assert_eq!(back.fetched_at, 1);
        assert!(back.is_stale());
        assert_eq!(
            back.lookup(Some(ProviderId::Anthropic), None, "claude-sonnet-4-5"),
            catalogue.lookup(Some(ProviderId::Anthropic), None, "claude-sonnet-4-5")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lookups_prefer_the_provider_then_the_vendor_then_first_parties() {
        let c = Catalogue::from_api(&sample(), 1).unwrap();
        let (from, e) = c
            .lookup(
                Some(ProviderId::OpenRouter),
                None,
                "anthropic/claude-sonnet-4.5",
            )
            .unwrap();
        assert_eq!(from, "openrouter");
        assert_eq!(e.context, Some(1_000_000));
        let p = e.price.unwrap();
        assert!((p.input - 3.1).abs() < 1e-9);
        assert!((p.cached_input - 3.1).abs() < 1e-9, "no cache price: input");
        // Through a relay the catalogue does not list: the vendor's entry,
        // with Claude's dotted version.
        let (from, e) = c
            .lookup(
                ProviderId::parse("opencode-go"),
                None,
                "anthropic/claude-sonnet-4.5",
            )
            .unwrap();
        assert_eq!(from, "anthropic");
        assert_eq!(e.max_output, Some(64_000));
        // A custom OpenAI-compatible endpoint: first parties by bare id.
        let (from, _) = c
            .lookup(
                Some(ProviderId::OpenAiCompatible),
                Some("http://127.0.0.1:9/v1"),
                "gemini-2.5-pro",
            )
            .unwrap();
        assert_eq!(from, "google");
        assert_eq!(
            c.lookup(None, None, "models/gemini-2.5-pro").unwrap().0,
            "google"
        );
        assert_eq!(c.lookup(None, None, "no-such-model"), None);
        assert_eq!(c.lookup(None, None, "  "), None);
    }

    #[test]
    fn region_prefixes_and_bad_documents() {
        assert!(candidates("us.anthropic.claude-x").contains(&"anthropic.claude-x".to_string()));
        assert!(Catalogue::from_api(&serde_json::json!([]), 0).is_err());
        assert!(Catalogue::from_api(&serde_json::json!({"a": {"models": {}}}), 0).is_err());
    }
}
