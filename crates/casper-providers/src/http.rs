//! The HTTP client the model adapters share, and the timeouts that keep a
//! silent provider from holding a turn:
//!
//! - connecting: [`Timeouts::connect`];
//! - the reply starting, and the next bytes of a stream ("read"):
//!   [`Timeouts::request`], `request_timeout` in the configuration;
//! - the next event of a stream that keeps sending keep-alives but nothing
//!   else ("stalled"): [`Timeouts::stream_idle`], `stream_idle_timeout`.
//!
//! A local server (a loopback base URL) may think for minutes before its
//! first token, so the read and stall limits it gets are longer unless they
//! were configured. Every one of these failures is a [`ProviderError::Transport`]
//! error, which the retry and recovery layers treat as worth another try.

use casper_core::ProviderError;
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

/// Connecting gives up after this long.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The reply has to start, and a stream has to send something, within this.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// A stream has to send an event (not just a keep-alive) within this.
pub const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
/// The read limit of a local server when none is configured.
pub const LOCAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(1800);
/// The stall limit of a local server when none is configured.
pub const LOCAL_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(900);
/// A whole reply that is not streamed (Bedrock) has this long.
pub const WHOLE_REPLY_TIMEOUT: Duration = Duration::from_secs(1800);

/// The timeouts as configured: `None` takes the default (which differs
/// for local servers).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Timeouts {
    pub request: Option<Duration>,
    pub stream_idle: Option<Duration>,
}

/// The timeouts for one endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub request: Duration,
    pub stream_idle: Duration,
}

impl Timeouts {
    /// The limits for a provider at `base`.
    pub fn for_base(&self, base: &str) -> Limits {
        let local = crate::registry::is_loopback(base);
        Limits {
            request: self.request.unwrap_or(if local {
                LOCAL_REQUEST_TIMEOUT
            } else {
                REQUEST_TIMEOUT
            }),
            stream_idle: self.stream_idle.unwrap_or(if local {
                LOCAL_STREAM_IDLE_TIMEOUT
            } else {
                STREAM_IDLE_TIMEOUT
            }),
        }
    }
}

static TIMEOUTS: RwLock<Timeouts> = RwLock::new(Timeouts {
    request: None,
    stream_idle: None,
});

/// Use `timeouts` for every request from now on (the CLI sets them once,
/// from the configuration).
pub fn set_timeouts(timeouts: Timeouts) {
    *TIMEOUTS.write().unwrap_or_else(|e| e.into_inner()) = timeouts;
}

/// The timeouts in force.
pub fn timeouts() -> Timeouts {
    *TIMEOUTS.read().unwrap_or_else(|e| e.into_inner())
}

/// Read limits set for one endpoint (a custom provider's
/// `request_timeout`), by base URL without a trailing slash.
fn base_timeouts() -> &'static RwLock<std::collections::HashMap<String, Duration>> {
    static MAP: OnceLock<RwLock<std::collections::HashMap<String, Duration>>> = OnceLock::new();
    MAP.get_or_init(Default::default)
}

/// Give requests to `base` (and paths under it) their own read limit.
pub fn set_base_timeout(base: &str, request: Duration) {
    base_timeouts()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(base.trim().trim_end_matches('/').to_string(), request);
}

/// The limits in force for a provider at `base`.
pub fn limits(base: &str) -> Limits {
    let mut limits = timeouts().for_base(base);
    let base = base.trim().trim_end_matches('/');
    let map = base_timeouts().read().unwrap_or_else(|e| e.into_inner());
    if let Some(own) = map
        .iter()
        .filter(|(b, _)| base == b.as_str() || base.starts_with(&format!("{b}/")))
        .max_by_key(|(b, _)| b.len())
        .map(|(_, d)| *d)
    {
        limits.request = own;
    }
    limits
}

/// Connect limits set for one endpoint (a provider's `connect_timeout`), by
/// base URL without a trailing slash.
fn base_connects() -> &'static RwLock<std::collections::HashMap<String, Duration>> {
    static MAP: OnceLock<RwLock<std::collections::HashMap<String, Duration>>> = OnceLock::new();
    MAP.get_or_init(Default::default)
}

/// Give connections to `base` (and paths under it) their own connect limit.
/// Adapters built after this use it.
pub fn set_base_connect_timeout(base: &str, connect: Duration) {
    base_connects()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(base.trim().trim_end_matches('/').to_string(), connect);
}

/// The connect limit for a provider at `base`.
pub fn connect_timeout(base: &str) -> Duration {
    let base = base.trim().trim_end_matches('/');
    let map = base_connects().read().unwrap_or_else(|e| e.into_inner());
    map.iter()
        .filter(|(b, _)| base == b.as_str() || base.starts_with(&format!("{b}/")))
        .max_by_key(|(b, _)| b.len())
        .map(|(_, d)| *d)
        .unwrap_or(CONNECT_TIMEOUT)
}

/// Extra trusted certificates for one endpoint (a custom provider's
/// `ca_bundle`), by base URL without a trailing slash.
fn base_bundles() -> &'static RwLock<std::collections::HashMap<String, std::path::PathBuf>> {
    static MAP: OnceLock<RwLock<std::collections::HashMap<String, std::path::PathBuf>>> =
        OnceLock::new();
    MAP.get_or_init(Default::default)
}

/// Trust the certificates in the PEM file `bundle` for connections to
/// `base` (and paths under it), besides the usual roots. Adapters built
/// after this use it. Certificate checks stay on.
pub fn set_base_ca_bundle(base: &str, bundle: &std::path::Path) {
    base_bundles()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            base.trim().trim_end_matches('/').to_string(),
            bundle.to_path_buf(),
        );
}

/// The `ca_bundle` of the provider at `base`, if it has one.
pub fn ca_bundle(base: &str) -> Option<std::path::PathBuf> {
    let base = base.trim().trim_end_matches('/');
    let map = base_bundles().read().unwrap_or_else(|e| e.into_inner());
    map.iter()
        .filter(|(b, _)| base == b.as_str() || base.starts_with(&format!("{b}/")))
        .max_by_key(|(b, _)| b.len())
        .map(|(_, p)| p.clone())
}

/// The client for a provider at `base`: the shared one, or (when the
/// provider has its own `connect_timeout` or `ca_bundle`) one with that
/// connect limit and those extra roots, shared by every endpoint with the
/// same settings.
pub fn client_for(base: &str) -> reqwest::Client {
    let connect = connect_timeout(base);
    let bundle = ca_bundle(base);
    if connect == CONNECT_TIMEOUT && bundle.is_none() {
        return client();
    }
    type Key = (u128, Option<std::path::PathBuf>);
    static CLIENTS: OnceLock<std::sync::Mutex<std::collections::HashMap<Key, reqwest::Client>>> =
        OnceLock::new();
    let clients = CLIENTS.get_or_init(Default::default);
    let mut clients = clients.lock().unwrap_or_else(|e| e.into_inner());
    clients
        .entry((connect.as_millis(), bundle.clone()))
        .or_insert_with(|| {
            casper_net::builder_with(bundle.as_deref())
                .connect_timeout(connect)
                .tcp_keepalive(Duration::from_secs(30))
                .build()
                .unwrap_or_default()
        })
        .clone()
}

/// The client every adapter uses: one connection pool, a connect timeout,
/// TCP keep-alive. Cheap to clone.
pub fn client() -> reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            casper_net::builder()
                .connect_timeout(CONNECT_TIMEOUT)
                .tcp_keepalive(Duration::from_secs(30))
                .build()
                .unwrap_or_default()
        })
        .clone()
}

/// Send `request`, giving up when the reply has not started within
/// `limits.request`. A failure is a transport error from `provider`.
pub async fn send(
    provider: &str,
    request: reqwest::RequestBuilder,
    limits: Limits,
) -> Result<reqwest::Response, ProviderError> {
    match tokio::time::timeout(limits.request, request.send()).await {
        Ok(Ok(response)) => {
            // The rate limits the provider reports, for `/usage`.
            crate::ratelimit::observe(provider, response.headers());
            Ok(response)
        }
        Ok(Err(e)) => Err(ProviderError::Transport {
            provider: provider.to_string(),
            message: e.to_string(),
        }),
        Err(_) => Err(ProviderError::Transport {
            provider: provider.to_string(),
            message: format!(
                "timed out: no reply within {}s (request_timeout)",
                limits.request.as_secs()
            ),
        }),
    }
}

/// The error for a reply that is not a success: its status, its body
/// (redacted, at most `max_body` characters) and its `Retry-After`.
pub async fn error_response(
    provider: &str,
    response: reqwest::Response,
    max_body: usize,
) -> ProviderError {
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_retry_after);
    let text = tokio::time::timeout(Duration::from_secs(30), response.text())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    ProviderError::Http {
        provider: provider.to_string(),
        status,
        body: casper_core::redact(&text).chars().take(max_body).collect(),
        retry_after,
    }
}

/// A `Retry-After` value in seconds: a number of seconds, or an HTTP date.
pub fn parse_retry_after(value: &str) -> Option<u64> {
    let value = value.trim();
    if let Ok(secs) = value.parse::<u64>() {
        return Some(secs);
    }
    if let Ok(secs) = value.parse::<f64>()
        && secs.is_finite()
        && secs >= 0.0
    {
        return Some(secs.ceil() as u64);
    }
    let when = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    let left = when.timestamp() - chrono::Utc::now().timestamp();
    Some(left.max(0) as u64)
}

/// Watches a stream for the two ways it can go silent: no bytes at all for
/// `request`, or nothing but keep-alives for `stream_idle`.
pub struct Watch {
    limits: Limits,
    last_event: Instant,
}

impl Watch {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            last_event: Instant::now(),
        }
    }

    /// An event (a `data:` line) arrived.
    pub fn event(&mut self) {
        self.last_event = Instant::now();
    }

    /// How long the next read may take before one of the limits is hit.
    pub fn next_wait(&self) -> Duration {
        let idle_left = self
            .limits
            .stream_idle
            .saturating_sub(self.last_event.elapsed());
        idle_left.min(self.limits.request)
    }

    /// The error when a read took [`Watch::next_wait`].
    pub fn timed_out(&self, provider: &str) -> ProviderError {
        let message = if self.last_event.elapsed() >= self.limits.stream_idle {
            format!(
                "the reply stalled: no event for {}s (stream_idle_timeout)",
                self.limits.stream_idle.as_secs()
            )
        } else {
            format!(
                "timed out: no data for {}s (request_timeout)",
                self.limits.request.as_secs()
            )
        };
        ProviderError::Transport {
            provider: provider.to_string(),
            message,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_servers_get_longer_limits_unless_configured() {
        let default = Timeouts::default();
        assert_eq!(
            default.for_base("https://api.example.com/v1").request,
            REQUEST_TIMEOUT
        );
        assert_eq!(
            default.for_base("http://127.0.0.1:8080/v1").stream_idle,
            LOCAL_STREAM_IDLE_TIMEOUT
        );
        let set = Timeouts {
            request: Some(Duration::from_secs(5)),
            stream_idle: Some(Duration::from_secs(7)),
        };
        let local = set.for_base("http://localhost:11434/v1");
        assert_eq!(local.request, Duration::from_secs(5));
        assert_eq!(local.stream_idle, Duration::from_secs(7));
    }

    #[test]
    fn a_provider_may_have_its_own_connect_limit() {
        let base = "https://connect-test.example/v1";
        assert_eq!(connect_timeout(base), CONNECT_TIMEOUT);
        set_base_connect_timeout(base, Duration::from_secs(7));
        assert_eq!(connect_timeout(base), Duration::from_secs(7));
        assert_eq!(
            connect_timeout(&format!("{base}/chat")),
            Duration::from_secs(7)
        );
        assert_eq!(
            connect_timeout("https://connect-test.example/v10"),
            CONNECT_TIMEOUT
        );
        // Building the client for it works.
        let _ = client_for(base);
    }

    #[test]
    fn retry_after_reads_seconds_and_dates() {
        assert_eq!(parse_retry_after("30"), Some(30));
        assert_eq!(parse_retry_after(" 1.5 "), Some(2));
        assert_eq!(parse_retry_after("soon"), None);
        let later = (chrono::Utc::now() + chrono::Duration::seconds(90)).to_rfc2822();
        let secs = parse_retry_after(&later).unwrap();
        assert!((85..=91).contains(&secs), "{secs}");
        assert_eq!(
            parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(0),
            "a date in the past is now"
        );
    }

    #[test]
    fn the_watch_says_which_limit_was_hit() {
        let mut watch = Watch::new(Limits {
            request: Duration::from_secs(120),
            stream_idle: Duration::from_millis(0),
        });
        assert!(watch.next_wait() <= Duration::from_millis(1));
        assert!(watch.timed_out("p").to_string().contains("stalled"));
        watch.limits.stream_idle = Duration::from_secs(600);
        watch.event();
        assert!(watch.next_wait() <= Duration::from_secs(120));
        assert!(watch.timed_out("p").to_string().contains("request_timeout"));
    }
}
