//! Sign-in for subscription providers: the token store, refresh, and the
//! interactive flows.
//!
//! - **openai-codex**: ChatGPT account for the Codex backend. Device code by
//!   default (works on any machine); the browser flow (authorization code
//!   with PKCE, loopback callback on port 1455 — the only redirect the public
//!   Codex client allows) on request, with the redirect address pasteable
//!   for machines whose browser is elsewhere; or a copy of the Codex CLI's
//!   own login (`$CODEX_HOME/auth.json`, read only, never written).
//! - **qwen-oauth**: a copy of the Qwen Code CLI's login
//!   (`~/.qwen/oauth_creds.json`, read only), refreshed in Casper's store.
//! - **minimax-oauth**: MiniMax's user-code grant with PKCE.
//!
//! Tokens live in `$CASPER_HOME/auth/<provider>.json`: the directory is 0700
//! and the file is created 0600 before its first byte. [`StoreSource`] hands
//! out the access token and refreshes it shortly before it expires, or when
//! the server refused it; a refresh is serialised across processes with a
//! lock file, because refresh tokens are single-use. Tokens, codes and
//! verifiers are never printed or logged, and server error descriptions are
//! not echoed (they may quote them).

use crate::credential::TokenSource;
use crate::profiles::OAuthFlow;
use crate::registry::ProviderId;
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use casper_core::{ProviderError, Secret};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const RECORD_VERSION: u64 = 1;
/// Refresh this long before the recorded expiry.
const REFRESH_SKEW_SECS: i64 = 120;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

pub const CODEX_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const CODEX_ISSUER: &str = "https://auth.openai.com";
pub const CODEX_CALLBACK_PORT: u16 = 1455;
const CODEX_CALLBACK_PATH: &str = "/auth/callback";
const CODEX_SCOPE: &str = "openid profile email offline_access";
const CODEX_DEVICE_WAIT: Duration = Duration::from_secs(15 * 60);

pub const QWEN_TOKEN_URL: &str = "https://chat.qwen.ai/api/v1/oauth2/token";
const QWEN_CLIENT_ID: &str = "f0304373b74a44d2b584a3fb70ca9e56";

pub const MINIMAX_PORTAL: &str = "https://api.minimax.io";
pub const MINIMAX_PORTAL_CN: &str = "https://api.minimaxi.com";
const MINIMAX_CLIENT_ID: &str = "78257093-7e40-4613-99e0-527b14b39113";
const MINIMAX_SCOPE: &str = "group_id profile model.completion";
const MINIMAX_GRANT: &str = "urn:ietf:params:oauth:grant-type:user_code";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn http() -> reqwest::Client {
    casper_net::builder()
        .timeout(HTTP_TIMEOUT)
        .build()
        .unwrap_or_default()
}

// --- Token store ----------------------------------------------------------------

/// A saved sign-in. Not `Debug`: it holds tokens.
#[derive(Clone, Default)]
pub struct TokenRecord {
    pub access_token: String,
    pub refresh_token: String,
    /// Unix seconds; `None` when the server did not say.
    pub expires_at: Option<i64>,
    pub obtained_at: i64,
    /// How it was obtained: `device_code`, `browser`, `codex_cli`,
    /// `qwen_cli`, `user_code`.
    pub source: String,
    /// Where refreshes go.
    pub token_url: String,
    pub client_id: String,
    /// Inference base the sign-in assigned (Qwen's portal, MiniMax region), if any.
    pub base_url: Option<String>,
    /// Account identifier (Codex workspace), for recovery checks.
    pub account: Option<String>,
}

impl TokenRecord {
    fn to_json(&self, provider: &str) -> Value {
        json!({
            "version": RECORD_VERSION,
            "provider": provider,
            "source": self.source,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "expires_at": self.expires_at,
            "obtained_at": self.obtained_at,
            "token_url": self.token_url,
            "client_id": self.client_id,
            "base_url": self.base_url,
            "account": self.account,
        })
    }

    fn from_json(value: &Value) -> Option<Self> {
        let text = |k: &str| value.get(k).and_then(Value::as_str).map(str::to_string);
        Some(Self {
            access_token: text("access_token").filter(|t| !t.is_empty())?,
            refresh_token: text("refresh_token").unwrap_or_default(),
            expires_at: value.get("expires_at").and_then(Value::as_i64),
            obtained_at: value
                .get("obtained_at")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            source: text("source").unwrap_or_default(),
            token_url: text("token_url").unwrap_or_default(),
            client_id: text("client_id").unwrap_or_default(),
            base_url: text("base_url").filter(|b| !b.is_empty()),
            account: text("account").filter(|a| !a.is_empty()),
        })
    }

    /// Expired, or expiring within `skew` seconds.
    pub fn expiring(&self, skew: i64) -> bool {
        self.expires_at.is_some_and(|at| at <= now() + skew)
    }
}

pub fn auth_dir(home: &Path) -> PathBuf {
    home.join("auth")
}

pub fn token_path(home: &Path, provider: ProviderId) -> PathBuf {
    auth_dir(home).join(format!("{}.json", provider.id()))
}

pub fn load(home: &Path, provider: ProviderId) -> Result<Option<TokenRecord>, String> {
    let path = token_path(home, provider);
    match std::fs::read(&path) {
        Ok(bytes) => {
            let value: Value = serde_json::from_slice(&bytes)
                .map_err(|e| format!("{}: not valid JSON ({e})", path.display()))?;
            Ok(TokenRecord::from_json(&value))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

pub fn save(home: &Path, provider: ProviderId, record: &TokenRecord) -> Result<(), String> {
    let dir = auth_dir(home);
    private_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = token_path(home, provider);
    let body = serde_json::to_vec_pretty(&record.to_json(provider.id())).unwrap_or_default();
    write_private(&path, &body).map_err(|e| format!("{}: {e}", path.display()))
}

/// Remove a saved sign-in. Whether there was one.
pub fn remove(home: &Path, provider: ProviderId) -> std::io::Result<bool> {
    match std::fs::remove_file(token_path(home, provider)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Create `dir` (and parents) owner-only.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// Write through a temp file created 0600 before the first byte, then
/// rename into place.
fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("path has no parent directory"))?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}-{:x}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("auth"),
        std::process::id(),
        random_u64()
    ));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    if getrandom::fill(&mut buf).is_err() {
        // No OS randomness: fall back to time and process entropy.
        let seed = random_u64();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (seed.rotate_left(i as u32 % 64) >> (i % 8)) as u8;
        }
    }
    buf
}

fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.finish()
}

fn random_token(bytes: usize) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(bytes))
}

/// A cross-process lock on one provider's record, held while a refresh is
/// in flight. A lock older than a minute is taken to be abandoned.
struct RecordLock(PathBuf);

impl RecordLock {
    async fn acquire(home: &Path, provider: ProviderId) -> Result<Self, ProviderError> {
        let dir = auth_dir(home);
        private_dir(&dir).map_err(|e| auth_error(provider, format!("{}: {e}", dir.display())))?;
        let path = dir.join(format!("{}.lock", provider.id()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let stale = std::fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|m| m.elapsed().ok())
                        .is_some_and(|age| age > Duration::from_secs(60));
                    if stale {
                        let _ = std::fs::remove_file(&path);
                        continue;
                    }
                    if tokio::time::Instant::now() > deadline {
                        return Err(auth_error(
                            provider,
                            format!("another Casper process holds {}", path.display()),
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => return Err(auth_error(provider, format!("{}: {e}", path.display()))),
            }
        }
    }
}

impl Drop for RecordLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn auth_error(provider: ProviderId, message: String) -> ProviderError {
    ProviderError::NotConfigured(format!("{provider}: {message}"))
}

/// What the store holds for one provider, for `casper auth status` and
/// doctor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginState {
    NotSignedIn,
    /// Usable; refreshed automatically before `expires_at`.
    SignedIn {
        expires_at: Option<i64>,
        source: String,
    },
    /// The access token has expired; `refreshable` when a refresh token is
    /// saved (the next request renews it).
    Expired {
        refreshable: bool,
        source: String,
    },
    /// The file exists but cannot be read.
    Unreadable(String),
}

impl LoginState {
    pub fn label(&self) -> String {
        match self {
            Self::NotSignedIn => "not signed in".into(),
            Self::SignedIn {
                expires_at: Some(at),
                ..
            } => {
                let left = at - now();
                format!("signed in (token renews in {})", duration_words(left))
            }
            Self::SignedIn { .. } => "signed in".into(),
            Self::Expired {
                refreshable: true, ..
            } => "expired (renews on the next request)".into(),
            Self::Expired { .. } => "expired — sign in again".into(),
            Self::Unreadable(why) => format!("unreadable: {why}"),
        }
    }
}

fn duration_words(secs: i64) -> String {
    match secs.max(0) {
        s if s < 120 => format!("{s}s"),
        s if s < 7200 => format!("{}m", s / 60),
        s if s < 172_800 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    }
}

pub fn login_state(home: &Path, provider: ProviderId) -> LoginState {
    match load(home, provider) {
        Ok(None) => LoginState::NotSignedIn,
        Err(e) => LoginState::Unreadable(e),
        Ok(Some(record)) if record.expiring(0) => LoginState::Expired {
            refreshable: !record.refresh_token.is_empty(),
            source: record.source,
        },
        Ok(Some(record)) => LoginState::SignedIn {
            expires_at: record.expires_at,
            source: record.source,
        },
    }
}

// --- JWT and Codex headers --------------------------------------------------------

/// The claims of a JWT, without verifying it (only used to read expiry and
/// account ids of our own tokens).
pub fn jwt_claims(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let (_, payload, _) = (parts.next()?, parts.next()?, parts.next()?);
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn jwt_exp(token: &str) -> Option<i64> {
    jwt_claims(token)?.get("exp").and_then(Value::as_i64)
}

fn codex_account(token: &str) -> Option<String> {
    jwt_claims(token)?
        .pointer("/https:~1~1api.openai.com~1auth/chatgpt_account_id")
        .and_then(Value::as_str)
        .filter(|a| !a.is_empty())
        .map(str::to_string)
}

/// Headers the Codex backend expects: who is calling (Casper identifies
/// itself), and the ChatGPT workspace and data residency from the token.
pub fn codex_headers(access_token: &str) -> Vec<(String, String)> {
    let mut headers = vec![
        ("User-Agent".to_string(), crate::wire::user_agent()),
        ("originator".to_string(), "casper".to_string()),
    ];
    let auth = jwt_claims(access_token)
        .and_then(|c| c.get("https://api.openai.com/auth").cloned())
        .unwrap_or(Value::Null);
    if let Some(account) = auth.get("chatgpt_account_id").and_then(Value::as_str)
        && !account.is_empty()
    {
        headers.push(("ChatGPT-Account-ID".into(), account.into()));
    }
    let residency = auth
        .get("chatgpt_data_residency")
        .or_else(|| auth.get("chatgpt_compute_residency"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|r| !r.is_empty());
    if let Some(residency) = residency {
        headers.push(("x-openai-internal-codex-residency".into(), residency.into()));
    }
    headers
}

// --- Endpoints ----------------------------------------------------------------------

/// Where each flow talks to. The defaults are the providers' own; tests
/// point them at local fakes.
#[derive(Debug, Clone)]
pub struct Endpoints {
    pub codex_issuer: String,
    pub codex_callback_port: u16,
    /// The Codex CLI's login file.
    pub codex_cli_auth: PathBuf,
    pub qwen_token_url: String,
    /// The Qwen Code CLI's login file.
    pub qwen_cli_creds: PathBuf,
    pub minimax_portal: String,
    pub minimax_portal_cn: String,
}

impl Endpoints {
    /// The defaults, with the overrides users already have: `CODEX_HOME`,
    /// and `HOME` for the CLIs' files.
    pub fn from_env(env: &dyn Fn(&str) -> Option<String>) -> Self {
        let env = |k: &str| env(k).filter(|v| !v.trim().is_empty());
        let home = env("HOME").map(PathBuf::from).unwrap_or_default();
        let codex_home = env("CODEX_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".codex"));
        Self {
            codex_issuer: CODEX_ISSUER.into(),
            codex_callback_port: CODEX_CALLBACK_PORT,
            codex_cli_auth: codex_home.join("auth.json"),
            qwen_token_url: QWEN_TOKEN_URL.into(),
            qwen_cli_creds: home.join(".qwen").join("oauth_creds.json"),
            minimax_portal: MINIMAX_PORTAL.into(),
            minimax_portal_cn: MINIMAX_PORTAL_CN.into(),
        }
    }

    fn default_token_url(&self, flow: OAuthFlow) -> String {
        match flow {
            OAuthFlow::Codex => format!("{}/oauth/token", self.codex_issuer),
            OAuthFlow::QwenCli => self.qwen_token_url.clone(),
            OAuthFlow::MiniMax => format!("{}/oauth/token", self.minimax_portal),
        }
    }
}

// --- Refresh --------------------------------------------------------------------------

enum RefreshError {
    /// The grant is gone: sign in again.
    Dead(String),
    /// Try again later; the saved tokens are kept.
    Transient(String),
}

/// An OAuth `error` code that is safe to show: a short word.
fn error_code(body: &Value) -> Option<String> {
    let code = match body.get("error") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Object(o)) => o
            .get("code")
            .or_else(|| o.get("type"))
            .and_then(Value::as_str)?
            .to_string(),
        _ => return None,
    };
    (!code.is_empty()
        && code.len() <= 48
        && code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
    .then_some(code)
}

const DEAD_CODES: &[&str] = &[
    "invalid_grant",
    "invalid_token",
    "invalid_request",
    "refresh_token_reused",
    "invalid_refresh_token",
    "unauthorized_client",
];

fn classify_refresh_failure(status: u16, body: &Value) -> RefreshError {
    let code = error_code(body);
    let detail = match &code {
        Some(code) => format!("HTTP {status} ({code})"),
        None => format!("HTTP {status}"),
    };
    let dead = code.as_deref().is_some_and(|c| DEAD_CODES.contains(&c))
        || matches!(status, 400 | 401 | 403) && code.is_some()
        || matches!(status, 401 | 403);
    if dead {
        RefreshError::Dead(format!("the saved sign-in was refused: {detail}"))
    } else {
        RefreshError::Transient(format!("token refresh failed: {detail}"))
    }
}

fn transport(e: reqwest::Error) -> RefreshError {
    RefreshError::Transient(format!(
        "token refresh failed: {}",
        if e.is_timeout() {
            "timed out".to_string()
        } else if e.is_connect() {
            "could not connect".to_string()
        } else {
            "network error".to_string()
        }
    ))
}

async fn refresh(
    flow: OAuthFlow,
    record: &TokenRecord,
    endpoints: &Endpoints,
) -> Result<TokenRecord, RefreshError> {
    if record.refresh_token.is_empty() {
        return Err(RefreshError::Dead("no refresh token is saved".into()));
    }
    let token_url = if record.token_url.is_empty() {
        endpoints.default_token_url(flow)
    } else {
        record.token_url.clone()
    };
    let client_id = if record.client_id.is_empty() {
        match flow {
            OAuthFlow::Codex => CODEX_CLIENT_ID,
            OAuthFlow::QwenCli => QWEN_CLIENT_ID,
            OAuthFlow::MiniMax => MINIMAX_CLIENT_ID,
        }
        .to_string()
    } else {
        record.client_id.clone()
    };
    let form = vec![
        ("grant_type", "refresh_token".to_string()),
        ("refresh_token", record.refresh_token.clone()),
        ("client_id", client_id.clone()),
    ];
    let request = http().post(&token_url).header("Accept", "application/json");
    let response = request.form(&form).send().await.map_err(transport)?;
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if status != 200 {
        return Err(classify_refresh_failure(status, &body));
    }
    if flow == OAuthFlow::MiniMax && body.get("status").and_then(Value::as_str) != Some("success") {
        return Err(RefreshError::Dead(
            "the saved sign-in was refused (no success status)".into(),
        ));
    }
    let access = body
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| RefreshError::Transient("the refresh answer has no access token".into()))?
        .trim()
        .to_string();
    let mut next = record.clone();
    next.refresh_token = body
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|t| !t.trim().is_empty())
        .map(|t| t.trim().to_string())
        .unwrap_or_else(|| record.refresh_token.clone());
    next.expires_at = expiry(flow, &access, &body);
    next.access_token = access;
    next.obtained_at = now();
    next.token_url = token_url;
    next.client_id = client_id;
    if flow == OAuthFlow::Codex {
        next.account = codex_account(&next.access_token).or(next.account);
    }
    Ok(next)
}

/// When an access token expires: the JWT's `exp` for Codex, else the
/// answer's `expires_in` (MiniMax: `expired_in`, a TTL or a unix-ms time).
fn expiry(flow: OAuthFlow, access: &str, body: &Value) -> Option<i64> {
    let number = |k: &str| match body.get(k) {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    };
    match flow {
        OAuthFlow::Codex => jwt_exp(access).or_else(|| number("expires_in").map(|s| now() + s)),
        OAuthFlow::MiniMax => number("expired_in").map(minimax_expiry),
        _ => number("expires_in")
            .map(|s| now() + s.max(1))
            .or_else(|| jwt_exp(access)),
    }
}

/// MiniMax's `expired_in` is a unix-ms timestamp upstream, but small values
/// are a TTL in seconds.
fn minimax_expiry(raw: i64) -> i64 {
    let now_ms = now() * 1000;
    if raw > now_ms / 2 {
        raw / 1000
    } else {
        now() + raw.max(1)
    }
}

// --- Token source ----------------------------------------------------------------------

/// Hands out the saved access token for one provider, refreshing it when
/// needed. Never starts an interactive sign-in.
pub struct StoreSource {
    home: PathBuf,
    provider: ProviderId,
    flow: OAuthFlow,
    endpoints: Endpoints,
}

impl StoreSource {
    pub fn new(home: &Path, provider: ProviderId, endpoints: Endpoints) -> Option<Self> {
        let flow = provider.spec().auth.oauth()?;
        Some(Self {
            home: home.to_path_buf(),
            provider,
            flow,
            endpoints,
        })
    }

    fn relogin(&self) -> String {
        format!("run `casper auth login {}`", self.provider)
    }

    fn not_signed_in(&self) -> ProviderError {
        ProviderError::NotConfigured(format!(
            "{} is not signed in: {}",
            self.provider,
            self.relogin()
        ))
    }

    /// The access token, refreshed when it expires within the skew (or
    /// always, with `force`).
    pub async fn access_token(&self, force: bool) -> Result<Secret, ProviderError> {
        let record = load(&self.home, self.provider)
            .map_err(|e| auth_error(self.provider, e))?
            .ok_or_else(|| self.not_signed_in())?;
        if !force && !record.expiring(REFRESH_SKEW_SECS) {
            return Ok(Secret::new(record.access_token));
        }
        let _lock = RecordLock::acquire(&self.home, self.provider).await?;
        // Another process may have refreshed while this one waited.
        let current = load(&self.home, self.provider)
            .map_err(|e| auth_error(self.provider, e))?
            .ok_or_else(|| self.not_signed_in())?;
        let rotated = current.access_token != record.access_token;
        if rotated && !current.expiring(REFRESH_SKEW_SECS) {
            return Ok(Secret::new(current.access_token));
        }
        match refresh(self.flow, &current, &self.endpoints).await {
            Ok(next) => {
                save(&self.home, self.provider, &next).map_err(|e| auth_error(self.provider, e))?;
                tracing::info!(provider = %self.provider, "sign-in token renewed");
                Ok(Secret::new(next.access_token))
            }
            Err(RefreshError::Dead(why)) => {
                if let Some(adopted) = self.recover(&current) {
                    save(&self.home, self.provider, &adopted)
                        .map_err(|e| auth_error(self.provider, e))?;
                    return Ok(Secret::new(adopted.access_token));
                }
                Err(ProviderError::NotConfigured(format!(
                    "{}: {why}; {}",
                    self.provider,
                    self.relogin()
                )))
            }
            Err(RefreshError::Transient(why)) if !force && !current.expiring(0) => {
                tracing::warn!(provider = %self.provider, "{why}; using the current token");
                Ok(Secret::new(current.access_token))
            }
            Err(RefreshError::Transient(why)) => Err(ProviderError::Transport {
                provider: self.provider.id().to_string(),
                message: why,
            }),
        }
    }

    /// After a refused refresh: adopt the companion CLI's login when it has
    /// a different, unexpired token for the same account (that CLI rotated
    /// the shared refresh token).
    fn recover(&self, current: &TokenRecord) -> Option<TokenRecord> {
        let adopted = match (self.flow, current.source.as_str()) {
            (OAuthFlow::Codex, _) => read_codex_cli(&self.endpoints.codex_cli_auth).ok()?,
            (OAuthFlow::QwenCli, _) => {
                read_qwen_cli(&self.endpoints.qwen_cli_creds, &self.endpoints).ok()?
            }
            _ => return None,
        };
        if adopted.access_token == current.access_token || adopted.expiring(0) {
            return None;
        }
        match (&current.account, &adopted.account) {
            (Some(ours), Some(theirs)) if ours != theirs => None,
            _ => Some(adopted),
        }
    }
}

#[async_trait]
impl TokenSource for StoreSource {
    async fn token(&self, force: bool) -> Result<Secret, ProviderError> {
        self.access_token(force).await
    }
}

// --- Companion CLI logins -----------------------------------------------------------------

/// The Codex CLI's login, as a record for Casper's store. Read only: the file
/// is never written.
pub fn read_codex_cli(path: &Path) -> Result<TokenRecord, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|_| format!("no Codex CLI login at {}", path.display()))?;
    let value: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|_| format!("{} is not valid JSON", path.display()))?;
    let tokens = value
        .get("tokens")
        .ok_or_else(|| format!("{} holds no ChatGPT login", path.display()))?;
    let field = |k: &str| {
        tokens
            .get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let access =
        field("access_token").ok_or_else(|| format!("{} holds no access token", path.display()))?;
    let refresh = field("refresh_token")
        .ok_or_else(|| format!("{} holds no refresh token", path.display()))?;
    let expires_at = jwt_exp(&access);
    if expires_at.is_some_and(|at| at <= now()) {
        return Err(format!(
            "the Codex CLI login at {} has expired; run `codex` once to renew it",
            path.display()
        ));
    }
    Ok(TokenRecord {
        account: codex_account(&access).or_else(|| field("account_id")),
        access_token: access,
        refresh_token: refresh,
        expires_at,
        obtained_at: now(),
        source: "codex_cli".into(),
        token_url: String::new(),
        client_id: CODEX_CLIENT_ID.into(),
        base_url: None,
    })
}

/// The Qwen Code CLI's login, as a record for Casper's store. Read only.
pub fn read_qwen_cli(path: &Path, endpoints: &Endpoints) -> Result<TokenRecord, String> {
    let text = std::fs::read_to_string(path).map_err(|_| {
        format!(
            "no Qwen Code login at {}; run `qwen` and sign in with Qwen OAuth first",
            path.display()
        )
    })?;
    let value: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|_| format!("{} is not valid JSON", path.display()))?;
    let field = |k: &str| {
        value
            .get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let access =
        field("access_token").ok_or_else(|| format!("{} holds no access token", path.display()))?;
    let expires_at = value
        .get("expiry_date")
        .and_then(Value::as_i64)
        .map(|ms| ms / 1000);
    Ok(TokenRecord {
        access_token: access,
        refresh_token: field("refresh_token").unwrap_or_default(),
        expires_at,
        obtained_at: now(),
        source: "qwen_cli".into(),
        token_url: endpoints.qwen_token_url.clone(),
        client_id: QWEN_CLIENT_ID.into(),
        base_url: field("resource_url").and_then(|r| qwen_base(&r)),
        account: None,
    })
}

/// `resource_url` names the portal host (`portal.qwen.ai`).
fn qwen_base(resource: &str) -> Option<String> {
    let host = resource
        .trim()
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let ok = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && (host == "qwen.ai" || host.ends_with(".qwen.ai"));
    ok.then(|| format!("https://{host}/v1"))
}

// --- Interactive sign-in ---------------------------------------------------------------------

/// What the person signing in has to do, rendered by the CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// Open `uri` and enter `code`.
    DeviceCode { uri: String, code: String },
    /// Open `url`; the browser comes back to `redirect`.
    Browser { url: String, redirect: String },
    /// Something worth a line (a fallback taken, a pasted line ignored).
    Info(String),
}

/// How to sign in to the Codex backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexMethod {
    DeviceCode,
    Browser,
    /// Copy the Codex CLI's login.
    ImportCli,
}

pub struct LoginOptions {
    pub notify: Arc<dyn Fn(Notice) + Send + Sync>,
    /// Lines typed at the terminal while the browser flow waits: a pasted
    /// redirect address completes the sign-in when the loopback callback
    /// cannot reach this machine.
    pub paste: Option<mpsc::Receiver<String>>,
    pub timeout: Duration,
    /// Floor on the polling interval (tests use zero).
    pub min_poll: Duration,
    pub endpoints: Endpoints,
    pub codex: CodexMethod,
    /// MiniMax region: `global` or `cn`.
    pub region: String,
}

impl LoginOptions {
    pub fn new(endpoints: Endpoints, notify: Arc<dyn Fn(Notice) + Send + Sync>) -> Self {
        Self {
            notify,
            paste: None,
            timeout: Duration::from_secs(600),
            min_poll: Duration::from_secs(1),
            endpoints,
            codex: CodexMethod::DeviceCode,
            region: "global".into(),
        }
    }
}

/// Sign in to `provider` and save the tokens. Returns how it was obtained.
pub async fn login(
    home: &Path,
    provider: ProviderId,
    options: LoginOptions,
) -> Result<String, String> {
    let flow = provider
        .spec()
        .auth
        .oauth()
        .ok_or_else(|| format!("{provider} does not use a sign-in; it takes an API key"))?;
    let record = match flow {
        OAuthFlow::Codex => codex_login(options).await?,
        OAuthFlow::QwenCli => qwen_login(&options).await?,
        OAuthFlow::MiniMax => minimax_login(options).await?,
    };
    save(home, provider, &record)?;
    Ok(record.source)
}

fn login_failure(what: &str, status: u16, body: &Value) -> String {
    match error_code(body) {
        Some(code) => format!("{what} failed: HTTP {status} ({code})"),
        None => format!("{what} failed: HTTP {status}"),
    }
}

fn login_transport(what: &str, e: reqwest::Error) -> String {
    let why = if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "could not connect"
    } else {
        "network error"
    };
    format!("{what} failed: {why}")
}

fn tokens_record(
    flow: OAuthFlow,
    body: &Value,
    source: &str,
    token_url: &str,
    client_id: &str,
) -> Result<TokenRecord, String> {
    let access = body
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or("the token answer has no access token")?
        .to_string();
    let refresh = body
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    Ok(TokenRecord {
        expires_at: expiry(flow, &access, body),
        account: (flow == OAuthFlow::Codex)
            .then(|| codex_account(&access))
            .flatten(),
        access_token: access,
        refresh_token: refresh,
        obtained_at: now(),
        source: source.into(),
        token_url: token_url.into(),
        client_id: client_id.into(),
        base_url: None,
    })
}

// Codex ---------------------------------------------------------------------------------

async fn codex_login(mut options: LoginOptions) -> Result<TokenRecord, String> {
    match options.codex {
        CodexMethod::ImportCli => read_codex_cli(&options.endpoints.codex_cli_auth),
        CodexMethod::DeviceCode => codex_device(&options).await,
        CodexMethod::Browser => match codex_browser(&mut options).await {
            Err(BrowserError::PortBusy(port)) => {
                (options.notify)(Notice::Info(format!(
                    "port {port} is in use (a Codex CLI sign-in may be running) and OpenAI \
                     only redirects there; using the device-code sign-in instead"
                )));
                codex_device(&options).await
            }
            Err(BrowserError::Failed(why)) => Err(why),
            Ok(record) => Ok(record),
        },
    }
}

async fn codex_device(options: &LoginOptions) -> Result<TokenRecord, String> {
    let issuer = options.endpoints.codex_issuer.trim_end_matches('/');
    let client = http();
    let response = client
        .post(format!("{issuer}/api/accounts/deviceauth/usercode"))
        .json(&json!({"client_id": CODEX_CLIENT_ID}))
        .send()
        .await
        .map_err(|e| login_transport("requesting a device code", e))?;
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if status == 429 {
        return Err(
            "OpenAI is rate-limiting sign-in requests (HTTP 429); wait a minute and try again"
                .into(),
        );
    }
    if status != 200 {
        return Err(login_failure("requesting a device code", status, &body));
    }
    let text = |k: &str| body.get(k).and_then(Value::as_str).map(str::to_string);
    let user_code = text("user_code").ok_or("the device answer has no user code")?;
    let device_auth_id = text("device_auth_id").ok_or("the device answer has no device id")?;
    let interval = match body.get("interval") {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    }
    .unwrap_or(5)
    .max(3);
    let interval = Duration::from_secs(interval)
        .min(Duration::from_secs(10))
        .max(options.min_poll);
    let interval = if options.min_poll.is_zero() {
        Duration::from_millis(20)
    } else {
        interval
    };
    (options.notify)(Notice::DeviceCode {
        uri: format!("{issuer}/codex/device"),
        code: user_code.clone(),
    });
    let deadline = tokio::time::Instant::now() + CODEX_DEVICE_WAIT.min(options.timeout);
    let answer = loop {
        if tokio::time::Instant::now() > deadline {
            return Err("the sign-in was not completed in time; run the login again".into());
        }
        tokio::time::sleep(interval).await;
        let response = match client
            .post(format!("{issuer}/api/accounts/deviceauth/token"))
            .json(&json!({"device_auth_id": device_auth_id, "user_code": user_code}))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) if e.is_timeout() || e.is_connect() => continue,
            Err(e) => return Err(login_transport("waiting for the sign-in", e)),
        };
        match response.status().as_u16() {
            200 => break response.json::<Value>().await.unwrap_or(Value::Null),
            // Still waiting for the person to finish.
            403 | 404 => continue,
            status => {
                let body: Value = response.json().await.unwrap_or(Value::Null);
                return Err(login_failure("waiting for the sign-in", status, &body));
            }
        }
    };
    let code = answer
        .get("authorization_code")
        .and_then(Value::as_str)
        .ok_or("the sign-in answer has no authorization code")?;
    let verifier = answer
        .get("code_verifier")
        .and_then(Value::as_str)
        .ok_or("the sign-in answer has no code verifier")?;
    codex_exchange(
        issuer,
        code,
        verifier,
        &format!("{issuer}/deviceauth/callback"),
        "device_code",
    )
    .await
}

async fn codex_exchange(
    issuer: &str,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
    source: &str,
) -> Result<TokenRecord, String> {
    let token_url = format!("{issuer}/oauth/token");
    let response = http()
        .post(&token_url)
        .header("Accept", "application/json")
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", CODEX_CLIENT_ID),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .map_err(|e| login_transport("exchanging the sign-in code", e))?;
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if status != 200 {
        return Err(login_failure("exchanging the sign-in code", status, &body));
    }
    tokens_record(OAuthFlow::Codex, &body, source, &token_url, CODEX_CLIENT_ID)
}

enum BrowserError {
    PortBusy(u16),
    Failed(String),
}

struct Pkce {
    verifier: String,
    challenge: String,
}

impl Pkce {
    fn new() -> Self {
        let verifier = random_token(32);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        Self {
            verifier,
            challenge,
        }
    }
}

fn form_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

async fn codex_browser(options: &mut LoginOptions) -> Result<TokenRecord, BrowserError> {
    let port = options.endpoints.codex_callback_port;
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|_| BrowserError::PortBusy(port))?;
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let redirect = format!("http://localhost:{port}{CODEX_CALLBACK_PATH}");
    let pkce = Pkce::new();
    let state = random_token(24);
    let issuer = options
        .endpoints
        .codex_issuer
        .trim_end_matches('/')
        .to_string();
    let params = [
        ("response_type", "code"),
        ("client_id", CODEX_CLIENT_ID),
        ("redirect_uri", redirect.as_str()),
        ("scope", CODEX_SCOPE),
        ("code_challenge", pkce.challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("id_token_add_organizations", "true"),
        ("state", state.as_str()),
    ];
    let query = params
        .iter()
        .map(|(k, v)| format!("{k}={}", form_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    (options.notify)(Notice::Browser {
        url: format!("{issuer}/oauth/authorize?{query}"),
        redirect: redirect.clone(),
    });
    let code = wait_for_code(
        listener,
        CODEX_CALLBACK_PATH,
        &state,
        options.paste.take(),
        options.notify.clone(),
        options.timeout,
    )
    .await
    .map_err(BrowserError::Failed)?;
    codex_exchange(&issuer, &code, &pkce.verifier, &redirect, "browser")
        .await
        .map_err(BrowserError::Failed)
}

/// Parameters of a redirect, from a request target, a full URL or a bare
/// query string.
fn redirect_params(text: &str) -> Vec<(String, String)> {
    let text = text.trim();
    let query = text.split_once('?').map_or(text, |(_, q)| q);
    let query = query.split('#').next().unwrap_or("");
    reqwest::Url::parse(&format!("http://x/?{query}"))
        .map(|u| u.query_pairs().into_owned().collect())
        .unwrap_or_default()
}

enum Redirect {
    Code(String),
    Error(String),
    WrongState,
    Nothing,
}

fn classify(params: &[(String, String)], state: &str) -> Redirect {
    let get = |k: &str| {
        params
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    let (code, error) = (get("code"), get("error"));
    if code.is_none() && error.is_none() {
        return Redirect::Nothing;
    }
    // An empty `state`: the flow has none (OpenRouter echoes no state; a
    // nonce in the callback path guards it instead).
    if !state.is_empty() && get("state").as_deref() != Some(state) {
        return Redirect::WrongState;
    }
    match (code, error) {
        (_, Some(error)) => Redirect::Error(
            error
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .take(40)
                .collect(),
        ),
        (Some(code), None) => Redirect::Code(code),
        (None, None) => Redirect::Nothing,
    }
}

async fn wait_for_code(
    listener: TcpListener,
    path: &str,
    state: &str,
    paste: Option<mpsc::Receiver<String>>,
    notify: Arc<dyn Fn(Notice) + Send + Sync>,
    timeout: Duration,
) -> Result<String, String> {
    let (tx, mut rx) = mpsc::channel::<Result<String, String>>(4);
    let server = tokio::spawn(serve_callback(
        listener,
        path.to_string(),
        state.to_string(),
        tx.clone(),
    ));
    let reader = paste.map(|lines| {
        let (state, tx) = (state.to_string(), tx.clone());
        tokio::spawn(async move { read_pasted(lines, state, tx, notify).await })
    });
    drop(tx);
    let outcome = tokio::time::timeout(timeout, rx.recv()).await;
    server.abort();
    if let Some(reader) = reader {
        reader.abort();
    }
    match outcome {
        Ok(Some(result)) => result,
        Ok(None) => Err("the sign-in callback stopped unexpectedly".into()),
        Err(_) => Err(format!(
            "no sign-in arrived within {} seconds; run the login again",
            timeout.as_secs()
        )),
    }
}

async fn read_pasted(
    mut lines: mpsc::Receiver<String>,
    state: String,
    tx: mpsc::Sender<Result<String, String>>,
    notify: Arc<dyn Fn(Notice) + Send + Sync>,
) {
    while let Some(line) = lines.recv().await {
        if line.trim().is_empty() {
            continue;
        }
        match classify(&redirect_params(&line), &state) {
            Redirect::Code(code) => {
                let _ = tx.send(Ok(code)).await;
                return;
            }
            Redirect::Error(error) => {
                let _ = tx
                    .send(Err(format!("the sign-in was refused: {error}")))
                    .await;
                return;
            }
            Redirect::WrongState => (notify)(Notice::Info(
                "that address belongs to a different sign-in attempt".into(),
            )),
            // A flow without state shows the code itself on the page: a
            // bare code pasted is the answer.
            Redirect::Nothing if state.is_empty() && bare_code(&line) => {
                let _ = tx.send(Ok(line.trim().to_string())).await;
                return;
            }
            Redirect::Nothing => (notify)(Notice::Info(
                "that is not the address the browser was sent to (no code= in it)".into(),
            )),
        }
    }
}

/// A pasted line that is a code on its own: one word of URL-safe
/// characters.
fn bare_code(line: &str) -> bool {
    let line = line.trim();
    (8..=512).contains(&line.len())
        && line
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~'))
}

// OpenRouter ------------------------------------------------------------------------------

/// OpenRouter's sign-in page and the endpoint that turns its code into a
/// key (https://openrouter.ai/docs/guides/overview/auth/oauth).
pub const OPENROUTER_AUTH_URL: &str = "https://openrouter.ai/auth";
pub const OPENROUTER_KEYS_URL: &str = "https://openrouter.ai/api/v1/auth/keys";

/// An OpenRouter key minted through OpenRouter's PKCE flow: the browser
/// signs in at OpenRouter, comes back to a loopback address with a code,
/// and the code (with the PKCE verifier) is exchanged for an API key the
/// user owns and can revoke at openrouter.ai/keys. No refresh token: the
/// key is a plain key.
pub struct OpenRouterLogin {
    pub auth_url: String,
    pub keys_url: String,
    pub notify: Arc<dyn Fn(Notice) + Send + Sync>,
    /// Lines typed while waiting: the address the browser ended on, or the
    /// code the page shows, completes the flow when the loopback address
    /// cannot be reached (another machine).
    pub paste: Option<mpsc::Receiver<String>>,
    pub timeout: Duration,
}

impl OpenRouterLogin {
    /// The flow for an OpenRouter API at `base` (`OPENROUTER_BASE_URL`, by
    /// default `https://openrouter.ai/api/v1`): the key exchange is under
    /// it, the sign-in page at its host's `/auth`.
    pub fn for_base(base: &str, notify: Arc<dyn Fn(Notice) + Send + Sync>) -> Self {
        let base = base.trim().trim_end_matches('/');
        let (auth_url, keys_url) = match reqwest::Url::parse(base) {
            Ok(url) if !base.is_empty() => {
                let origin = url.origin().ascii_serialization();
                (format!("{origin}/auth"), format!("{base}/auth/keys"))
            }
            _ => (OPENROUTER_AUTH_URL.into(), OPENROUTER_KEYS_URL.into()),
        };
        Self {
            auth_url,
            keys_url,
            notify,
            paste: None,
            timeout: Duration::from_secs(600),
        }
    }
}

/// Run the OpenRouter flow and return the new key. The key is never
/// logged or put in an error.
pub async fn openrouter_key(mut login: OpenRouterLogin) -> Result<Secret, String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| format!("cannot listen on a local port for the sign-in: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("cannot listen on a local port: {e}"))?
        .port();
    // OpenRouter sends back no state: the path's nonce stands in for it,
    // and a request to any other path is a 404.
    let path = format!("/callback/{}", random_token(16));
    let redirect = format!("http://localhost:{port}{path}");
    let pkce = Pkce::new();
    let query = [
        ("callback_url", redirect.as_str()),
        ("code_challenge", pkce.challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]
    .iter()
    .map(|(k, v)| format!("{k}={}", form_encode(v)))
    .collect::<Vec<_>>()
    .join("&");
    (login.notify)(Notice::Browser {
        url: format!("{}?{query}", login.auth_url),
        redirect: redirect.clone(),
    });
    let code = wait_for_code(
        listener,
        &path,
        "",
        login.paste.take(),
        login.notify.clone(),
        login.timeout,
    )
    .await?;
    let response = http()
        .post(&login.keys_url)
        .json(&json!({
            "code": code,
            "code_verifier": pkce.verifier,
            "code_challenge_method": "S256",
        }))
        .send()
        .await
        .map_err(|e| login_transport("exchanging the code for a key", e))?;
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if status == 403 {
        return Err(
            "OpenRouter refused the code (wrong, already used, or older than 10 \
                    minutes); run the login again"
                .into(),
        );
    }
    if status != 200 {
        return Err(login_failure(
            "exchanging the code for a key",
            status,
            &body,
        ));
    }
    body.get("key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(Secret::new)
        .ok_or_else(|| "OpenRouter's answer has no key".to_string())
}

async fn serve_callback(
    listener: TcpListener,
    path: String,
    state: String,
    tx: mpsc::Sender<Result<String, String>>,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let (path, state, tx) = (path.clone(), state.clone(), tx.clone());
        // One task per connection: an idle browser pre-connect must not hold
        // up the real redirect.
        tokio::spawn(async move {
            let _ = handle_callback(stream, &path, &state, &tx).await;
        });
    }
}

async fn handle_callback(
    mut stream: tokio::net::TcpStream,
    path: &str,
    state: &str,
    tx: &mpsc::Sender<Result<String, String>>,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut buf = [0u8; 2048];
    let read = async {
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            head.extend_from_slice(&buf[..n]);
            if head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() > 16 * 1024 {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    };
    if tokio::time::timeout(Duration::from_secs(30), read)
        .await
        .is_err()
    {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&head);
    let target = text
        .lines()
        .next()
        .and_then(|line| {
            let mut parts = line.split_whitespace();
            (parts.next() == Some("GET")).then(|| parts.next())?
        })
        .unwrap_or("");
    let target_path = target.split(['?', '#']).next().unwrap_or("");
    let (status, page, result) = if target_path != path {
        ("404 Not Found", "Not found.".to_string(), None)
    } else {
        match classify(&redirect_params(target), state) {
            Redirect::Nothing => ("404 Not Found", "Not found.".to_string(), None),
            Redirect::WrongState => (
                "400 Bad Request",
                "This sign-in link does not belong to the login that is waiting.".to_string(),
                None,
            ),
            Redirect::Error(error) => (
                "200 OK",
                format!("Sign-in failed ({error}). You can close this tab."),
                Some(Err(format!("the sign-in was refused: {error}"))),
            ),
            Redirect::Code(code) => (
                "200 OK",
                "Signed in. You can close this tab and return to the terminal.".to_string(),
                Some(Ok(code)),
            ),
        }
    };
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Casper</title></head>\
         <body><p>{page}</p></body></html>"
    );
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    if let Some(result) = result {
        let _ = tx.send(result).await;
    }
    Ok(())
}

// Qwen ------------------------------------------------------------------------------------

async fn qwen_login(options: &LoginOptions) -> Result<TokenRecord, String> {
    let record = read_qwen_cli(&options.endpoints.qwen_cli_creds, &options.endpoints)?;
    (options.notify)(Notice::Info(format!(
        "copied the Qwen Code login from {} (that file is not changed)",
        options.endpoints.qwen_cli_creds.display()
    )));
    if !record.expiring(REFRESH_SKEW_SECS) {
        return Ok(record);
    }
    // Stale: renew it now so the saved sign-in is known to work.
    refresh(OAuthFlow::QwenCli, &record, &options.endpoints)
        .await
        .map_err(|e| match e {
            RefreshError::Dead(why) | RefreshError::Transient(why) => format!(
                "the Qwen Code login has expired and could not be renewed ({why}); \
                 run `qwen` to sign in again"
            ),
        })
}

// MiniMax ---------------------------------------------------------------------------------

async fn minimax_login(options: LoginOptions) -> Result<TokenRecord, String> {
    let (portal, inference) = if options.region == "cn" {
        (
            options.endpoints.minimax_portal_cn.clone(),
            "https://api.minimaxi.com/anthropic",
        )
    } else {
        (
            options.endpoints.minimax_portal.clone(),
            "https://api.minimax.io/anthropic",
        )
    };
    let portal = portal.trim_end_matches('/').to_string();
    let pkce = Pkce::new();
    let state = random_token(16);
    let client = http();
    let request_id = random_token(16);
    let response = client
        .post(format!("{portal}/oauth/code"))
        .header("Accept", "application/json")
        .header("x-request-id", request_id)
        .form(&[
            ("response_type", "code"),
            ("client_id", MINIMAX_CLIENT_ID),
            ("scope", MINIMAX_SCOPE),
            ("code_challenge", pkce.challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", state.as_str()),
        ])
        .send()
        .await
        .map_err(|e| login_transport("starting the sign-in", e))?;
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if status != 200 {
        return Err(login_failure("starting the sign-in", status, &body));
    }
    if body.get("state").and_then(Value::as_str) != Some(state.as_str()) {
        return Err("the sign-in answer belongs to a different attempt (state mismatch)".into());
    }
    let user_code = body
        .get("user_code")
        .and_then(Value::as_str)
        .ok_or("the sign-in answer has no user code")?
        .to_string();
    let uri = body
        .get("verification_uri")
        .and_then(Value::as_str)
        .ok_or("the sign-in answer has no verification address")?
        .to_string();
    let expires = body
        .get("expired_in")
        .and_then(Value::as_i64)
        .map(minimax_expiry)
        .unwrap_or_else(|| now() + 600);
    let mut interval = Duration::from_millis(
        body.get("interval")
            .and_then(Value::as_u64)
            .unwrap_or(2000)
            .max(2000),
    )
    .max(options.min_poll);
    if options.min_poll.is_zero() {
        interval = Duration::from_millis(20);
    }
    (options.notify)(Notice::DeviceCode {
        uri,
        code: user_code.clone(),
    });
    let token_url = format!("{portal}/oauth/token");
    let deadline = tokio::time::Instant::now() + options.timeout;
    loop {
        if now() > expires || tokio::time::Instant::now() > deadline {
            return Err("the sign-in was not approved in time; run the login again".into());
        }
        tokio::time::sleep(interval).await;
        let response = client
            .post(&token_url)
            .header("Accept", "application/json")
            .form(&[
                ("grant_type", MINIMAX_GRANT),
                ("client_id", MINIMAX_CLIENT_ID),
                ("user_code", user_code.as_str()),
                ("code_verifier", pkce.verifier.as_str()),
            ])
            .send()
            .await
            .map_err(|e| login_transport("waiting for the sign-in", e))?;
        let status = response.status().as_u16();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if status != 200 {
            return Err(login_failure("waiting for the sign-in", status, &body));
        }
        match body.get("status").and_then(Value::as_str) {
            Some("success") => {
                let mut record = tokens_record(
                    OAuthFlow::MiniMax,
                    &body,
                    "user_code",
                    &token_url,
                    MINIMAX_CLIENT_ID,
                )?;
                if record.refresh_token.is_empty() {
                    return Err("the sign-in answer has no refresh token".into());
                }
                record.base_url = Some(inference.to_string());
                return Ok(record);
            }
            Some("error") => return Err("MiniMax reported an error; try again later".into()),
            _ => continue,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jwt(claims: Value) -> String {
        format!(
            "e30.{}.sig",
            URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes())
        )
    }

    #[test]
    fn codex_headers_come_from_the_token() {
        let token = jwt(json!({"exp": 1, "https://api.openai.com/auth": {
            "chatgpt_account_id": "acct-1", "chatgpt_data_residency": "eu"}}));
        let headers = codex_headers(&token);
        assert!(headers.contains(&("ChatGPT-Account-ID".into(), "acct-1".into())));
        assert!(headers.contains(&("x-openai-internal-codex-residency".into(), "eu".into())));
        assert!(headers.contains(&("originator".into(), "casper".into())));
        assert_eq!(codex_account(&token).as_deref(), Some("acct-1"));
        assert_eq!(codex_headers("not-a-jwt").len(), 2);
    }

    #[test]
    fn pkce_challenge_is_the_s256_of_the_verifier() {
        let p = Pkce::new();
        assert!(p.verifier.len() >= 43);
        assert_eq!(
            p.challenge,
            URL_SAFE_NO_PAD.encode(Sha256::digest(p.verifier.as_bytes()))
        );
    }

    #[test]
    fn pasted_redirects_are_checked_against_the_state() {
        let pasted = "http://localhost:1455/auth/callback?code=abc&state=s1";
        assert!(
            matches!(classify(&redirect_params(pasted), "s1"), Redirect::Code(c) if c == "abc")
        );
        assert!(matches!(
            classify(&redirect_params(pasted), "s2"),
            Redirect::WrongState
        ));
        assert!(matches!(
            classify(&redirect_params("hello"), "s1"),
            Redirect::Nothing
        ));
    }

    #[test]
    fn only_safe_error_codes_and_qwen_hosts_pass() {
        assert_eq!(
            error_code(&json!({"error": "invalid_grant", "error_description": "tok abc"})),
            Some("invalid_grant".into())
        );
        assert_eq!(error_code(&json!({"error": "Bad token: abc123"})), None);
        assert_eq!(
            qwen_base("portal.qwen.ai").as_deref(),
            Some("https://portal.qwen.ai/v1")
        );
        assert_eq!(qwen_base("evil.example"), None);
        assert_eq!(qwen_base("portal.qwen.ai.evil.example"), None);
        assert_eq!(qwen_base("evil.example/portal.qwen.ai"), None);
    }

    #[test]
    fn minimax_expiry_reads_both_shapes() {
        let ttl = minimax_expiry(3600);
        assert!((ttl - now() - 3600).abs() <= 2);
        let absolute = (now() + 7200) * 1000;
        assert_eq!(minimax_expiry(absolute), now() + 7200);
    }
}
