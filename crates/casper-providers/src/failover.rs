//! Staying up when one provider does not: a short retry with backoff,
//! several keys for one provider (a pool), and fallback providers.
//!
//! The layers are ordinary [`Provider`]s, stacked by the caller:
//!
//! ```text
//! Failover ─┬─ primary:   Retrying ─ Pooled ─ one adapter per key
//!           └─ fallbacks: Retrying ─ (Pooled ─) adapter, in order
//! ```
//!
//! Every layer follows the same rules:
//! - errors are sorted by [`classify`]; only failures another attempt can fix
//!   are retried, rotated or failed over. A bad request or a refused model
//!   would fail the same way anywhere and is returned at once;
//! - nothing is attempted again once reply text has reached the caller, so a
//!   retry never repeats output;
//! - keys are never shown or logged: a key is its 1-based index in the pool
//!   and, in the cooldown file, a short one-way fingerprint.

use crate::registry::ProviderId;
use async_trait::async_trait;
use casper_core::{Completion, CompletionRequest, Delta, DeltaSink, Provider, ProviderError};
use sha2::Digest;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What kind of failure an error is, for deciding what to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// HTTP 429: too many requests for now.
    RateLimited,
    /// HTTP 402, or a 429 that says the quota or credit is used up.
    Quota,
    /// HTTP 401/403: the key or sign-in was refused, or has expired.
    Refused,
    /// HTTP 5xx and 408, an overloaded server, network errors, timeouts.
    Transient,
    /// The request is longer than the model's context window.
    ContextTooLong,
    /// HTTP 404, or a reply that says the model does not exist (a retired
    /// or misspelt model, a wrong endpoint): another provider or model can
    /// answer.
    ModelNotFound,
    /// Would fail the same way anywhere: a bad request, an unknown model,
    /// an unparseable answer.
    Fatal,
}

impl Failure {
    /// Short words for notices and `casper doctor`.
    pub fn label(self) -> &'static str {
        match self {
            Self::RateLimited => "rate limited",
            Self::Quota => "quota used up",
            Self::Refused => "key refused",
            Self::Transient => "unavailable",
            Self::ContextTooLong => "context too long",
            Self::ModelNotFound => "model not found",
            Self::Fatal => "request refused",
        }
    }

    /// Worth asking the same provider again after a pause.
    pub fn retries(self) -> bool {
        matches!(self, Self::RateLimited | Self::Transient)
    }

    /// Worth another key of the same provider.
    pub fn rotates(self) -> bool {
        matches!(self, Self::RateLimited | Self::Quota | Self::Refused)
    }

    /// Worth a fallback provider.
    pub fn falls_back(self) -> bool {
        matches!(
            self,
            Self::RateLimited | Self::Quota | Self::Refused | Self::Transient | Self::ModelNotFound
        )
    }

    /// How long a key that failed this way sits out of its pool.
    pub fn cooldown(self) -> Duration {
        match self {
            Self::RateLimited => Duration::from_secs(60),
            Self::Quota | Self::Refused => Duration::from_secs(3600),
            _ => Duration::ZERO,
        }
    }
}

use casper_core::provider::CONTEXT_PHRASES;

const QUOTA_PHRASES: &[&str] = &[
    "insufficient_quota",
    "quota",
    "billing",
    "credit",
    "payment required",
    "exceeded your current",
];

/// Said with a 400 or 422 when the model asked for does not exist.
const MODEL_NOT_FOUND_PHRASES: &[&str] = &[
    "model_not_found",
    "model not found",
    "no such model",
    "unknown model",
    "invalid model",
    "not a valid model",
    "model does not exist",
];

/// Whether `text` says the model does not exist (`The model `x` does not
/// exist` included).
fn says_model_not_found(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    has_any(&lower, MODEL_NOT_FOUND_PHRASES)
        || (lower.contains("model") && lower.contains("does not exist"))
}

fn has_any(text: &str, phrases: &[&str]) -> bool {
    let text = text.to_ascii_lowercase();
    phrases.iter().any(|p| text.contains(p))
}

/// Sort an error into a [`Failure`].
pub fn classify(error: &ProviderError) -> Failure {
    match error {
        ProviderError::Http { status, body, .. } => match *status {
            429 if has_any(body, QUOTA_PHRASES) => Failure::Quota,
            429 => Failure::RateLimited,
            402 => Failure::Quota,
            401 | 403 => Failure::Refused,
            408 | 425 => Failure::Transient,
            413 => Failure::ContextTooLong,
            400 | 422
                if has_any(body, CONTEXT_PHRASES)
                    && !casper_core::provider::speaks_of_rate(&body.to_ascii_lowercase()) =>
            {
                Failure::ContextTooLong
            }
            404 => Failure::ModelNotFound,
            400 | 422 if says_model_not_found(body) => Failure::ModelNotFound,
            500..=599 => Failure::Transient,
            _ => Failure::Fatal,
        },
        ProviderError::Transport { .. } => Failure::Transient,
        ProviderError::Api { message, .. } => {
            let text = message.to_ascii_lowercase();
            if has_any(&text, CONTEXT_PHRASES) && !casper_core::provider::speaks_of_rate(&text) {
                Failure::ContextTooLong
            } else if says_model_not_found(&text) {
                Failure::ModelNotFound
            } else if text.contains("rate limit") || text.contains("rate_limit") {
                Failure::RateLimited
            } else if [
                "overloaded",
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
            {
                Failure::Transient
            } else {
                Failure::Fatal
            }
        }
        ProviderError::Decode { .. }
        | ProviderError::NotConfigured(_)
        | ProviderError::Unsupported { .. } => Failure::Fatal,
    }
}

/// Why a request failed, in a few words, without the provider's body (it
/// can echo the request): `HTTP 503`, `network error`, `rate limited (HTTP 429)`.
pub fn reason(error: &ProviderError) -> String {
    let failure = classify(error);
    match error {
        ProviderError::Http { status, .. } => match failure {
            Failure::Transient | Failure::Fatal => format!("HTTP {status}"),
            other => format!("{} (HTTP {status})", other.label()),
        },
        ProviderError::Transport { .. } => "network error".into(),
        _ => failure.label().into(),
    }
}

/// The context window an error message states, when it states one
/// ("maximum context length is 131072 tokens"). The agent reads it too, to
/// size its compression (see `ProviderError::stated_window`).
pub fn stated_window(error: &ProviderError) -> Option<u64> {
    error.stated_window()
}

/// One attempt whose deltas are passed on to `sink`. Says whether any reply
/// text got through, because after that nothing may be attempted again.
async fn attempt(
    provider: &dyn Provider,
    request: CompletionRequest,
    sink: &DeltaSink,
) -> (Result<Completion, ProviderError>, bool) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Delta>();
    let out = sink.clone();
    let forward = tokio::spawn(async move {
        let mut streamed = false;
        while let Some(delta) = rx.recv().await {
            if let Delta::Text(text) = &delta
                && !text.is_empty()
            {
                streamed = true;
            }
            let _ = out.send(delta);
        }
        streamed
    });
    let result = provider.complete(request, tx).await;
    let streamed = forward.await.unwrap_or(true);
    (result, streamed)
}

// ---- Retrying ------------------------------------------------------------------

/// The longest a provider's `Retry-After` makes a retry wait.
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(120);

/// The pause before each retry, in order: as many retries as entries.
pub fn backoff(retries: u32) -> Vec<Duration> {
    (0..retries.min(5))
        .map(|i| Duration::from_secs(1 << (2 * i).min(4)))
        .collect()
}

/// Asks again after a pause when the provider is rate-limited or briefly
/// unavailable (see [`backoff`]).
pub struct Retrying {
    inner: Arc<dyn Provider>,
    delays: Vec<Duration>,
}

impl Retrying {
    pub fn new(inner: Arc<dyn Provider>, delays: Vec<Duration>) -> Self {
        Self { inner, delays }
    }
}

#[async_trait]
impl Provider for Retrying {
    fn name(&self) -> &str {
        self.inner.name()
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let mut tries = 0usize;
        loop {
            let (result, streamed) = attempt(self.inner.as_ref(), request.clone(), &sink).await;
            match result {
                Err(error)
                    if !streamed && tries < self.delays.len() && classify(&error).retries() =>
                {
                    // The provider's own `Retry-After` wins when it asks for
                    // longer (within reason).
                    let wait = error
                        .retry_after()
                        .map(|asked| asked.min(MAX_RETRY_AFTER))
                        .unwrap_or_default()
                        .max(self.delays[tries]);
                    tracing::warn!(
                        provider = self.inner.name(),
                        "{}; retrying in {}s",
                        reason(&error),
                        wait.as_secs()
                    );
                    tokio::time::sleep(wait).await;
                    tries += 1;
                }
                other => return other,
            }
        }
    }
}

// ---- Key pools -----------------------------------------------------------------

/// A one-way fingerprint of a key, for the cooldown file: enough to tell
/// keys apart, useless for recovering one.
pub fn fingerprint(provider: ProviderId, key: &str) -> String {
    let digest = sha2::Sha256::digest(format!("{}:{key}", provider.id()).as_bytes());
    digest[..6].iter().map(|b| format!("{b:02x}")).collect()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A key sitting out of its pool.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Cooling {
    /// Unix time the key may be used again.
    pub until: u64,
    /// Why, in a few words (`rate limited`, `key refused`).
    pub reason: String,
    /// The key's 1-based place in the pool when it failed.
    pub index: usize,
}

/// Per-key cooldowns, shared by every process using the same Casper home
/// (`$CASPER_HOME/auth/key-pool.json`): a gateway and a terminal chat do not
/// both hammer a key that was just refused. Entries are keyed by provider
/// and key fingerprint; values are never stored.
#[derive(Debug, Clone)]
pub struct Cooldowns {
    path: Option<PathBuf>,
    memory: Arc<Mutex<BTreeMap<String, Cooling>>>,
}

type CoolingFile = BTreeMap<String, Cooling>;

impl Cooldowns {
    /// In memory only (tests, and homes that cannot be written).
    pub fn in_memory() -> Self {
        Self {
            path: None,
            memory: Arc::default(),
        }
    }

    /// Backed by `path` (read when asked, written on change).
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
            memory: Arc::default(),
        }
    }

    /// The file under a Casper home.
    pub fn file(home: &Path) -> PathBuf {
        home.join("auth").join("key-pool.json")
    }

    fn slot(provider: ProviderId, print: &str) -> String {
        format!("{}:{print}", provider.id())
    }

    fn read(&self) -> CoolingFile {
        let mut out = self.memory.lock().map(|m| m.clone()).unwrap_or_default();
        if let Some(path) = &self.path
            && let Ok(bytes) = std::fs::read(path)
            && let Ok(file) = serde_json::from_slice::<CoolingFile>(&bytes)
        {
            for (slot, cooling) in file {
                match out.get(&slot) {
                    Some(known) if known.until >= cooling.until => {}
                    _ => {
                        out.insert(slot, cooling);
                    }
                }
            }
        }
        let now = now_secs();
        out.retain(|_, c| c.until > now);
        out
    }

    /// Whether this key is cooling down now, and until when.
    pub fn get(&self, provider: ProviderId, print: &str) -> Option<Cooling> {
        self.read().remove(&Self::slot(provider, print))
    }

    /// Bench a key for `failure`'s cooldown.
    pub fn cool(&self, provider: ProviderId, print: &str, index: usize, failure: Failure) {
        let span = failure.cooldown();
        if span.is_zero() {
            return;
        }
        let entry = Cooling {
            until: now_secs() + span.as_secs(),
            reason: failure.label().into(),
            index,
        };
        let mut all = self.read();
        all.insert(Self::slot(provider, print), entry.clone());
        if let Ok(mut memory) = self.memory.lock() {
            memory.insert(Self::slot(provider, print), entry);
        }
        if let Some(path) = &self.path {
            write_private(path, &serde_json::to_vec_pretty(&all).unwrap_or_default());
        }
    }

    /// Put a key back in service (it just worked).
    pub fn clear(&self, provider: ProviderId, print: &str) {
        let slot = Self::slot(provider, print);
        if let Ok(mut memory) = self.memory.lock() {
            memory.remove(&slot);
        }
        let mut all = self.read();
        if all.remove(&slot).is_some()
            && let Some(path) = &self.path
        {
            write_private(path, &serde_json::to_vec_pretty(&all).unwrap_or_default());
        }
    }
}

/// Write via a temp file, mode 0600 from the first byte. Best effort: a
/// cooldown that cannot be saved still holds in this process.
fn write_private(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let Some(dir) = path.parent() else { return };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let tmp = dir.join(format!(".key-pool.json.tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(bytes).and_then(|_| f.sync_all()));
    if written.is_ok() {
        let _ = std::fs::rename(&tmp, path);
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// One key of a pool: its place, its fingerprint and the adapter built
/// with it.
pub struct PoolKey {
    pub index: usize,
    pub print: String,
    pub adapter: Arc<dyn Provider>,
}

/// Which key of a pool a request starts with (`pool_strategy`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Strategy {
    /// Stay on one key while it works; the next only when it fails.
    #[default]
    FillFirst,
    /// Each request starts with the next key in turn.
    RoundRobin,
    /// Each request starts with the key that served the fewest requests in
    /// this process.
    LeastUsed,
}

impl Strategy {
    pub const ALL: [Strategy; 3] = [Self::FillFirst, Self::RoundRobin, Self::LeastUsed];

    /// `fill_first`, `round_robin` or `least_used` (dashes work too).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "fill_first" | "fill" | "first" => Some(Self::FillFirst),
            "round_robin" | "roundrobin" | "rotate" => Some(Self::RoundRobin),
            "least_used" | "leastused" => Some(Self::LeastUsed),
            _ => None,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::FillFirst => "fill_first",
            Self::RoundRobin => "round_robin",
            Self::LeastUsed => "least_used",
        }
    }
}

/// Several keys for one provider. Which key a request starts with follows
/// the [`Strategy`] (by default it stays on one key while it works); a key
/// that is rate-limited, out of quota or refused sits out for a while (see
/// [`Failure::cooldown`]) and the request moves to the next key at once.
/// When every key is cooling down, the one free soonest is tried.
pub struct Pooled {
    provider: ProviderId,
    keys: Vec<PoolKey>,
    cooldowns: Cooldowns,
    current: AtomicUsize,
    strategy: Strategy,
    /// Round robin: the next request's first key.
    turn: AtomicUsize,
    /// Requests each key served in this process (least used).
    uses: Vec<AtomicUsize>,
}

impl Pooled {
    pub fn new(provider: ProviderId, keys: Vec<PoolKey>, cooldowns: Cooldowns) -> Self {
        let uses = keys.iter().map(|_| AtomicUsize::new(0)).collect();
        Self {
            provider,
            keys,
            cooldowns,
            current: AtomicUsize::new(0),
            strategy: Strategy::FillFirst,
            turn: AtomicUsize::new(0),
            uses,
        }
    }

    /// Start requests the way `strategy` says.
    pub fn with_strategy(mut self, strategy: Strategy) -> Self {
        self.strategy = strategy;
        self
    }

    /// Positions to try, in order: the strategy's first key, then the rest
    /// in pool order, cooling keys left out, and if all cool, the one that
    /// is free soonest.
    fn order(&self) -> Vec<usize> {
        let n = self.keys.len();
        let start = match self.strategy {
            Strategy::FillFirst => self.current.load(Ordering::Relaxed),
            Strategy::RoundRobin => self.turn.fetch_add(1, Ordering::Relaxed),
            Strategy::LeastUsed => (0..n)
                .min_by_key(|i| (self.uses[*i].load(Ordering::Relaxed), *i))
                .unwrap_or(0),
        } % n.max(1);
        // One read of the shared file for the whole pool.
        let mut now = self.cooldowns.read();
        let cooling: Vec<Option<Cooling>> = self
            .keys
            .iter()
            .map(|k| now.remove(&Cooldowns::slot(self.provider, &k.print)))
            .collect();
        let mut free: Vec<usize> = (0..n)
            .map(|i| (start + i) % n)
            .filter(|i| cooling[*i].is_none())
            .collect();
        if self.strategy == Strategy::LeastUsed {
            free.sort_by_key(|i| (self.uses[*i].load(Ordering::Relaxed), *i));
        }
        if !free.is_empty() {
            return free;
        }
        (0..n)
            .min_by_key(|i| cooling[*i].as_ref().map(|c| c.until).unwrap_or(0))
            .into_iter()
            .collect()
    }
}

#[async_trait]
impl Provider for Pooled {
    fn name(&self) -> &str {
        self.provider.id()
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let mut last = None;
        for position in self.order() {
            let key = &self.keys[position];
            let (result, streamed) = attempt(key.adapter.as_ref(), request.clone(), &sink).await;
            match result {
                Ok(completion) => {
                    self.current.store(position, Ordering::Relaxed);
                    self.uses[position].fetch_add(1, Ordering::Relaxed);
                    return Ok(completion);
                }
                Err(error) if !streamed && classify(&error).rotates() => {
                    let failure = classify(&error);
                    self.cooldowns
                        .cool(self.provider, &key.print, key.index, failure);
                    tracing::warn!(
                        provider = self.provider.id(),
                        "key #{} {}; it sits out for {}s",
                        key.index,
                        reason(&error),
                        failure.cooldown().as_secs()
                    );
                    last = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last.unwrap_or_else(|| ProviderError::NotConfigured(self.provider.id().into())))
    }
}

// ---- Fallback providers --------------------------------------------------------

/// One provider and model a request can go to.
pub struct Candidate {
    /// The provider id, as the user wrote it in the chain.
    pub label: String,
    pub model: String,
    pub provider: Arc<dyn Provider>,
    /// The model's context window in tokens, when its catalogue says.
    pub context: Option<u64>,
}

impl Candidate {
    fn name(&self) -> String {
        format!("{} · {}", self.label, self.model)
    }
}

/// The primary and its fallbacks, tried in order. A request goes to a
/// fallback only when the primary failed in a way another provider can fix
/// (rate limit, quota, refused or expired key, server error, network): the
/// caller is told once, through a [`Delta::Notice`], and the rest of the
/// turn stays on the fallback that answered. The next turn starts with the
/// primary again.
///
/// A request longer than the primary's context window goes to the first
/// fallback whose window is known to be larger; with no such fallback the
/// error is returned as it was.
pub struct Failover {
    primary: Candidate,
    fallbacks: Vec<Candidate>,
    /// conversation → (turn, fallback position) that answered it.
    sticky: Mutex<HashMap<String, (u64, usize)>>,
}

impl Failover {
    pub fn new(primary: Candidate, fallbacks: Vec<Candidate>) -> Self {
        Self {
            primary,
            fallbacks,
            sticky: Mutex::default(),
        }
    }

    pub fn chain(&self) -> impl Iterator<Item = &Candidate> {
        std::iter::once(&self.primary).chain(self.fallbacks.iter())
    }

    fn turn_key(request: &CompletionRequest) -> Option<(String, u64)> {
        Some((request.conversation.clone()?, request.turn?))
    }

    fn remembered(&self, request: &CompletionRequest) -> Option<usize> {
        let (conversation, turn) = Self::turn_key(request)?;
        let mut sticky = self.sticky.lock().ok()?;
        match sticky.get(&conversation) {
            Some((t, position)) if *t == turn => Some(*position),
            Some(_) => {
                // A new turn: the primary gets its chance again.
                sticky.remove(&conversation);
                None
            }
            None => None,
        }
    }

    fn remember(&self, request: &CompletionRequest, position: usize) {
        if let Some((conversation, turn)) = Self::turn_key(request)
            && let Ok(mut sticky) = self.sticky.lock()
        {
            sticky.insert(conversation, (turn, position));
        }
    }

    /// Try `positions` of the fallback list in order.
    async fn fall_back(
        &self,
        request: &CompletionRequest,
        sink: &DeltaSink,
        positions: Vec<usize>,
        why: &(dyn Fn(&Candidate) -> String + Sync),
    ) -> Option<Result<Completion, ProviderError>> {
        for position in positions {
            let candidate = &self.fallbacks[position];
            let _ = sink.send(Delta::Notice(why(candidate)));
            let mut next = request.clone();
            next.model = candidate.model.clone();
            let (result, streamed) = attempt(candidate.provider.as_ref(), next, sink).await;
            match result {
                Ok(completion) => {
                    self.remember(request, position);
                    return Some(Ok(completion));
                }
                Err(error) if streamed => return Some(Err(error)),
                Err(error) => tracing::warn!(
                    fallback = %candidate.name(),
                    "fallback failed too: {}",
                    reason(&error)
                ),
            }
        }
        None
    }
}

#[async_trait]
impl Provider for Failover {
    fn name(&self) -> &str {
        self.primary.provider.name()
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let primary = self.primary.name();
        // Earlier in this turn the primary failed and a fallback answered:
        // stay there rather than wait for the primary to fail again.
        if let Some(position) = self.remembered(&request) {
            let order: Vec<usize> = (position..self.fallbacks.len()).collect();
            let why = |c: &Candidate| {
                format!(
                    "{primary} is unavailable; answering with {} for the rest of this turn",
                    c.name()
                )
            };
            if let Some(result) = self.fall_back(&request, &sink, order, &why).await {
                return result;
            }
        }

        let (result, streamed) =
            attempt(self.primary.provider.as_ref(), request.clone(), &sink).await;
        let error = match result {
            Ok(completion) => return Ok(completion),
            Err(error) if streamed || self.fallbacks.is_empty() => return Err(error),
            Err(error) => error,
        };
        let failure = classify(&error);
        let short = reason(&error);
        if failure.falls_back() {
            let order: Vec<usize> = (0..self.fallbacks.len()).collect();
            let why = |c: &Candidate| {
                format!(
                    "{primary} failed ({short}); answering with fallback {} — your next \
                     message tries {} again",
                    c.name(),
                    self.primary.label
                )
            };
            if let Some(result) = self.fall_back(&request, &sink, order, &why).await {
                return result;
            }
        } else if failure == Failure::ContextTooLong {
            let window = self.primary.context.or_else(|| stated_window(&error));
            if let Some(window) = window {
                let order: Vec<usize> = (0..self.fallbacks.len())
                    .filter(|i| self.fallbacks[*i].context.is_some_and(|c| c > window))
                    .collect();
                let why = |c: &Candidate| {
                    format!(
                        "the conversation is too long for {primary} ({window}-token window); \
                         answering with {} ({}-token window)",
                        c.name(),
                        c.context.unwrap_or_default()
                    )
                };
                if let Some(result) = self.fall_back(&request, &sink, order, &why).await {
                    return result;
                }
            }
        }
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http(status: u16, body: &str) -> ProviderError {
        ProviderError::http("p", status, body)
    }

    #[test]
    fn errors_are_sorted_by_what_can_fix_them() {
        assert_eq!(classify(&http(429, "slow down")), Failure::RateLimited);
        assert_eq!(
            classify(&http(429, r#"{"error":{"code":"insufficient_quota"}}"#)),
            Failure::Quota
        );
        assert_eq!(classify(&http(402, "")), Failure::Quota);
        assert_eq!(classify(&http(401, "bad key")), Failure::Refused);
        assert_eq!(classify(&http(403, "expired")), Failure::Refused);
        for status in [500, 502, 503, 504, 529, 408] {
            assert_eq!(classify(&http(status, "")), Failure::Transient, "{status}");
        }
        assert_eq!(
            classify(&http(
                400,
                "This model's maximum context length is 131072 tokens"
            )),
            Failure::ContextTooLong
        );
        assert_eq!(
            classify(&http(400, "messages: field required")),
            Failure::Fatal
        );
        // A missing model: another provider or model can answer (it falls
        // back), but asking the same one again would not help.
        assert_eq!(
            classify(&http(404, "no such model")),
            Failure::ModelNotFound
        );
        assert_eq!(classify(&http(404, "")), Failure::ModelNotFound);
        assert_eq!(
            classify(&http(
                400,
                r#"{"error":{"message":"x/y is not a valid model ID"}}"#
            )),
            Failure::ModelNotFound
        );
        assert_eq!(
            classify(&http(
                400,
                "The model `gpt-9` does not exist or you do not have access to it."
            )),
            Failure::ModelNotFound
        );
        assert!(Failure::ModelNotFound.falls_back());
        assert!(!Failure::ModelNotFound.retries());
        assert!(!Failure::ModelNotFound.rotates());
        assert_eq!(
            reason(&http(404, "secret body")),
            "model not found (HTTP 404)"
        );
        let transport = ProviderError::Transport {
            provider: "p".into(),
            message: "connection refused".into(),
        };
        assert_eq!(classify(&transport), Failure::Transient);
        let api = |m: &str| ProviderError::Api {
            provider: "p".into(),
            message: m.into(),
        };
        assert_eq!(classify(&api("overloaded_error")), Failure::Transient);
        assert_eq!(classify(&api("rate_limit_error")), Failure::RateLimited);
        assert_eq!(
            classify(&api("prompt is too long")),
            Failure::ContextTooLong
        );
        assert_eq!(classify(&api("invalid tool schema")), Failure::Fatal);
    }

    #[test]
    fn reasons_never_carry_the_body() {
        let error = http(503, "upstream said: secret-ish details");
        assert_eq!(reason(&error), "HTTP 503");
        assert_eq!(reason(&http(429, "x")), "rate limited (HTTP 429)");
        assert_eq!(reason(&http(401, "x")), "key refused (HTTP 401)");
    }

    #[test]
    fn a_stated_window_is_read_from_the_error() {
        assert_eq!(
            stated_window(&http(
                400,
                "This model's maximum context length is 131,072 tokens. However…"
            )),
            Some(131072)
        );
        assert_eq!(
            stated_window(&http(400, "exceeds the context window of 200000 tokens")),
            Some(200000)
        );
        assert_eq!(stated_window(&http(400, "too long")), None);
    }

    #[test]
    fn backoff_grows_and_is_bounded() {
        assert_eq!(backoff(0), Vec::<Duration>::new());
        assert_eq!(
            backoff(3),
            vec![
                Duration::from_secs(1),
                Duration::from_secs(4),
                Duration::from_secs(16)
            ]
        );
        assert_eq!(backoff(50).len(), 5);
    }

    #[test]
    fn fingerprints_differ_per_key_and_hide_it() {
        let a = fingerprint(ProviderId::OpenRouter, "sk-or-aaaa");
        let b = fingerprint(ProviderId::OpenRouter, "sk-or-bbbb");
        assert_ne!(a, b);
        assert_eq!(a.len(), 12);
        assert!(!a.contains("aaaa"));
    }

    #[test]
    fn cooldowns_persist_across_instances_and_expire() {
        let dir = casper_testkit::TempDir::new("cool");
        let path = dir.join("auth").join("key-pool.json");
        let one = Cooldowns::at(&path);
        one.cool(ProviderId::OpenRouter, "abc", 2, Failure::RateLimited);
        let two = Cooldowns::at(&path);
        let cooling = two.get(ProviderId::OpenRouter, "abc").unwrap();
        assert_eq!(cooling.index, 2);
        assert_eq!(cooling.reason, "rate limited");
        assert!(two.get(ProviderId::Anthropic, "abc").is_none());
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        two.clear(ProviderId::OpenRouter, "abc");
        assert!(
            Cooldowns::at(&path)
                .get(ProviderId::OpenRouter, "abc")
                .is_none()
        );
        // Transient failures never bench a key.
        one.cool(ProviderId::OpenRouter, "def", 1, Failure::Transient);
        assert!(one.get(ProviderId::OpenRouter, "def").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
