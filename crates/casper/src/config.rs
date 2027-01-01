use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub monitoring: Monitoring,
    pub storage: Storage,
    pub services: Services,
    pub journal: Journal,
    pub network: Network,
    pub application_logs: ApplicationLogs,
    pub docker: Docker,
    pub dependencies: Dependencies,
    pub webhook: Webhook,
    pub dashboard: Dashboard,
    pub slack: Slack,
    pub shell: Shell,
    pub ai: Option<Ai>,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Shell {
    /// User-requested, approval-gated shell execution. Off by default.
    pub enabled: bool,
    /// Execution timeout per request.
    pub timeout: String,
    /// Captured output cap (stdout and stderr combined).
    pub max_output: usize,
    /// How long an approval (or a pending request) stays valid.
    pub approval_expiry: String,
    /// Concurrently open (pending or approved) requests.
    pub max_pending: usize,
}

impl Default for Shell {
    fn default() -> Self {
        Self {
            enabled: false,
            timeout: "60s".into(),
            max_output: 65536,
            approval_expiry: "30m".into(),
            max_pending: 16,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Slack {
    pub enabled: bool,
    /// App-level token (`xapp-`) for Socket Mode connections.
    pub app_token: Option<String>,
    /// Bot token (`xoxb-`) for Web API calls.
    pub bot_token: Option<String>,
    /// Channel ID (C...) or name (#ops) receiving incident notifications.
    pub channel: Option<String>,
    /// Slack user IDs (U...) allowed to converse with the bot. Commands
    /// from anyone else are ignored. Empty means nobody is authorized.
    pub authorized_users: Vec<String>,
    /// Web API base URL; defaults to Slack. Overridable for development
    /// and mock validation (HTTPS, or HTTP only on loopback).
    pub api_base: Option<String>,
    /// Socket/API request timeout.
    pub timeout: String,
    /// First reconnect delay after a dropped socket; doubles to one hour.
    pub reconnect_interval: String,
}

impl Default for Slack {
    fn default() -> Self {
        Self {
            enabled: false,
            app_token: None,
            bot_token: None,
            channel: None,
            authorized_users: Vec::new(),
            api_base: None,
            timeout: "10s".into(),
            reconnect_interval: "5s".into(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dashboard {
    pub enabled: bool,
    /// `host:port`; loopback by default. Any other bind address requires a
    /// bearer token, and remains an explicit operator choice.
    pub listen: String,
    pub token: Option<String>,
}

impl Default for Dashboard {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1:7676".into(),
            token: None,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Webhook {
    pub url: Option<String>,
    pub secret: Option<String>,
    pub timeout: String,
    /// First retry delay; doubles with each failed attempt, capped at one hour.
    pub retry_interval: String,
    pub max_pending: usize,
}

impl Default for Webhook {
    fn default() -> Self {
        Self {
            url: None,
            secret: None,
            timeout: "5s".into(),
            retry_interval: "30s".into(),
            max_pending: 1024,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dependencies {
    pub timeout: String,
    pub checks: Vec<DependencyCheck>,
    pub infer: bool,
    pub config_paths: Vec<PathBuf>,
    pub max_inferred: usize,
}

impl Default for Dependencies {
    fn default() -> Self {
        Self {
            timeout: "3s".into(),
            checks: Vec::new(),
            infer: false,
            config_paths: Vec::new(),
            max_inferred: 64,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyCheck {
    pub name: String,
    /// `http`, `tcp` (`host:port`), or `statuspage` (Statuspage-style JSON).
    pub kind: String,
    pub target: String,
    pub expect_status: Option<u16>,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Docker {
    pub read_only_proxy_url: Option<String>,
    pub timeout: String,
    pub max_containers: usize,
    pub max_bytes_per_poll: usize,
    pub max_log_containers: usize,
}

impl Default for Docker {
    fn default() -> Self {
        Self {
            read_only_proxy_url: None,
            timeout: "5s".into(),
            max_containers: 64,
            max_bytes_per_poll: 1048576,
            max_log_containers: 4,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApplicationLogs {
    pub sources: Vec<LogFile>,
    pub max_bytes_per_poll: usize,
    pub max_lines_per_poll: usize,
    /// Also tail `*.log` files that running processes hold open or that were
    /// written recently under `discovery_roots`.
    pub discover: bool,
    pub discovery_roots: Vec<PathBuf>,
    pub max_discovered: usize,
}

impl Default for ApplicationLogs {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            max_bytes_per_poll: 131072,
            max_lines_per_poll: 500,
            discover: false,
            discovery_roots: vec!["/var/log".into()],
            max_discovered: 8,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogFile {
    pub name: String,
    pub path: PathBuf,
    #[serde(default = "text_format")]
    pub format: String,
    pub error_pattern: Option<String>,
    /// Event time parser: none (ingestion time), auto, rfc3339, clf, syslog
    /// or unix. JSON records read their time field.
    #[serde(default = "no_timestamp")]
    pub timestamp: String,
}

fn text_format() -> String {
    "text".into()
}

fn no_timestamp() -> String {
    "none".into()
}

pub const TIMESTAMP_PARSERS: [&str; 6] = ["none", "auto", "rfc3339", "clf", "syslog", "unix"];

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    pub enabled: bool,
    pub max_interfaces: usize,
    pub max_listeners: usize,
    pub dns_names: Vec<String>,
    pub dns_timeout: String,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            enabled: true,
            max_interfaces: 256,
            max_listeners: 1024,
            dns_names: Vec::new(),
            dns_timeout: "2s".into(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Services {
    pub enabled: bool,
    pub max_units: usize,
}

impl Default for Services {
    fn default() -> Self {
        Self {
            enabled: true,
            max_units: 256,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Journal {
    pub enabled: bool,
    pub max_entries_per_poll: usize,
    pub max_entries: usize,
    pub initial_lookback: String,
    pub error_window: String,
    pub errors_per_window: u32,
}

impl Default for Journal {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries_per_poll: 500,
            max_entries: 10000,
            initial_lookback: "5m".into(),
            error_window: "5m".into(),
            errors_per_window: 10,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Monitoring {
    pub interval: String,
    pub discovery_interval: String,
    pub sustained_samples: u32,
    pub recovery_samples: u32,
    pub max_processes: usize,
    pub thresholds: Thresholds,
}

impl Default for Monitoring {
    fn default() -> Self {
        Self {
            interval: "30s".into(),
            discovery_interval: "1h".into(),
            sustained_samples: 2,
            recovery_samples: 2,
            max_processes: 256,
            thresholds: Thresholds::default(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    pub cpu: f64,
    pub memory: f64,
    pub disk: f64,
    pub inodes: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            cpu: 90.0,
            memory: 90.0,
            disk: 85.0,
            inodes: 85.0,
        }
    }
}

impl Thresholds {
    pub fn for_metric(&self, metric: &str) -> Option<f64> {
        match metric {
            "cpu" => Some(self.cpu),
            "memory" => Some(self.memory),
            "disk" => Some(self.disk),
            "inodes" => Some(self.inodes),
            _ => None,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Storage {
    pub path: PathBuf,
    pub diagnostic_retention: String,
    pub max_samples: usize,
}

impl Default for Storage {
    fn default() -> Self {
        Self {
            path: "/var/lib/casper".into(),
            diagnostic_retention: "72h".into(),
            max_samples: 10000,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ai {
    pub provider: String,
    pub model: Option<String>,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    #[serde(default)]
    pub budgets: InvestigationBudgets,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InvestigationBudgets {
    pub timeout: String,
    pub model_calls: u32,
    pub tool_calls: u32,
    pub tokens: u32,
    pub output_tokens: u32,
    pub attempts: u32,
}

impl Default for InvestigationBudgets {
    fn default() -> Self {
        Self {
            // Sized from live runs of reasoning models, whose hidden
            // reasoning counts against the output cap.
            timeout: "120s".into(),
            model_calls: 4,
            tool_calls: 8,
            tokens: 64000,
            output_tokens: 8192,
            attempts: 5,
        }
    }
}

pub fn duration(value: &str) -> Result<Duration> {
    let split = value
        .find(|c: char| !c.is_ascii_digit())
        .context("duration needs a unit (s, m, h, d)")?;
    let number: u64 = value[..split].parse().context("invalid duration")?;
    let multiplier = match &value[split..] {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => bail!("duration unit must be s, m, h, or d"),
    };
    let seconds = number
        .checked_mul(multiplier)
        .context("duration too large")?;
    if seconds == 0 {
        bail!("duration must be positive");
    }
    Ok(Duration::from_secs(seconds))
}

fn expand(value: &mut serde_yaml_ng::Value) -> Result<()> {
    match value {
        serde_yaml_ng::Value::String(s) => {
            let mut rest = s.as_str();
            let mut expanded = String::new();
            while let Some(start) = rest.find("${") {
                expanded.push_str(&rest[..start]);
                let tail = &rest[start + 2..];
                let end = tail
                    .find('}')
                    .context("unterminated environment substitution")?;
                let name = &tail[..end];
                if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    bail!("invalid environment variable name");
                }
                let replacement = std::env::var(name)
                    .with_context(|| format!("environment variable {name} is not set"))?;
                expanded.push_str(&replacement);
                rest = &tail[end + 1..];
            }
            expanded.push_str(rest);
            *s = expanded;
        }
        serde_yaml_ng::Value::Sequence(values) => {
            for v in values {
                expand(v)?;
            }
        }
        serde_yaml_ng::Value::Mapping(values) => {
            for (_, v) in values {
                expand(v)?;
            }
        }
        _ => {}
    }
    Ok(())
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        // Substitute parsed string values, never raw YAML, so environment
        // contents cannot inject keys or alter the configuration structure.
        let mut value: serde_yaml_ng::Value = serde_yaml_ng::from_str(text)
            .map_err(|_| anyhow::anyhow!("invalid YAML configuration"))?;
        if value.is_null() {
            value = serde_yaml_ng::Value::Mapping(Default::default());
        }
        expand(&mut value)?;
        // Deserialization diagnostics can contain credential values.
        let config: Self = serde_yaml_ng::from_value(value)
            .map_err(|_| anyhow::anyhow!("invalid configuration fields or types"))?;
        config.validate()?;
        Ok(config)
    }

    /// Turns off the collectors that read systemd, the journal and `/proc`, so a
    /// platform without them reports what it does watch instead of failing coverage.
    /// Returns the names of those that were on.
    pub fn disable_linux_collectors(&mut self) -> Vec<&'static str> {
        [
            ("services", &mut self.services.enabled),
            ("journal", &mut self.journal.enabled),
            ("network", &mut self.network.enabled),
            ("dependencies.infer", &mut self.dependencies.infer),
            (
                "application_logs.discover",
                &mut self.application_logs.discover,
            ),
        ]
        .into_iter()
        .filter_map(|(name, enabled)| std::mem::take(enabled).then_some(name))
        .collect()
    }

    pub fn load(path: &Path) -> Result<Self> {
        let file = File::open(path).context("cannot open configuration")?;
        let mut text = String::new();
        file.take(1024 * 1024 + 1)
            .read_to_string(&mut text)
            .context("cannot read configuration")?;
        if text.len() > 1024 * 1024 {
            bail!("configuration exceeds 1 MiB");
        }
        Self::parse(&text)
    }

    pub fn validate(&self) -> Result<()> {
        let deps = &self.dependencies;
        if !(1..=128).contains(&deps.max_inferred)
            || deps.config_paths.len() > 8
            || (deps.infer && !self.network.enabled)
            || deps.config_paths.iter().any(|p| {
                !p.is_absolute()
                    || p.components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
            })
        {
            bail!(
                "invalid dependency inference limits (requires network collection and absolute config paths)"
            );
        }
        let mut dep_names = std::collections::BTreeSet::new();
        let interval = duration(&self.monitoring.interval)?;
        // A poll slower than the interval spaces samples beyond the sustained
        // window, so failures would never count as consecutive.
        if deps.checks.len() > 16
            || duration(&deps.timeout)? > Duration::from_secs(5)
            || (!deps.checks.is_empty() && duration(&deps.timeout)? >= interval)
            || (self.docker.read_only_proxy_url.is_some()
                && duration(&self.docker.timeout)? >= interval)
        {
            bail!(
                "invalid dependency or Docker timeout (at most 5s/10s and shorter than the monitoring interval)"
            );
        }
        for check in &deps.checks {
            let valid_target = match check.kind.as_str() {
                "http" | "statuspage" => url::Url::parse(&check.target).is_ok_and(|url| {
                    url.host_str().is_some()
                        && ["http", "https"].contains(&url.scheme())
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.query().is_none()
                        && url.fragment().is_none()
                }),
                "tcp" => check.target.rsplit_once(':').is_some_and(|(host, port)| {
                    let host = host
                        .strip_prefix('[')
                        .and_then(|h| h.strip_suffix(']'))
                        .unwrap_or(host);
                    port.parse::<u16>().is_ok_and(|p| p != 0)
                        && !host.is_empty()
                        && host.len() <= 253
                        && !host.starts_with('-')
                        && host
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
                }),
                _ => false,
            };
            if check.name.is_empty()
                || check.name.len() > 64
                || !check
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                || !dep_names.insert(&check.name)
                || check.target.len() > 2048
                || !valid_target
                || check
                    .expect_status
                    .is_some_and(|s| check.kind != "http" || !(100..=599).contains(&s))
            {
                bail!("invalid dependency check (name, kind, target, or expected status)");
            }
        }
        let docker = &self.docker;
        if duration(&docker.timeout)? > Duration::from_secs(10)
            || !(1..=256).contains(&docker.max_containers)
            || !(65536..=8388608).contains(&docker.max_bytes_per_poll)
            || docker.max_log_containers > 8
        {
            bail!("invalid Docker collection limits");
        }
        if let Some(base) = &docker.read_only_proxy_url {
            let url = url::Url::parse(base)
                .map_err(|_| anyhow::anyhow!("invalid Docker read-only proxy URL"))?;
            let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            if url.host_str().is_none()
                || !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != "/"
            {
                bail!(
                    "Docker proxy requires HTTPS (HTTP only on loopback), without credentials or a path"
                );
            }
        }
        let logs = &self.application_logs;
        let mut names = std::collections::BTreeSet::new();
        let mut paths = std::collections::BTreeSet::new();
        let most = logs.sources.len()
            + if logs.discover {
                logs.max_discovered
            } else {
                0
            };
        if logs.sources.len() > 16
            || logs.max_discovered > 16
            || logs.discovery_roots.len() > 8
            || logs.discovery_roots.iter().any(|root| {
                !root.is_absolute()
                    || root
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
            })
            || !(1024..=1048576).contains(&logs.max_bytes_per_poll)
            || !(1..=5000).contains(&logs.max_lines_per_poll)
            || logs.max_bytes_per_poll < most * 1024
            || logs.max_lines_per_poll < most
        {
            bail!("invalid application log collection limits");
        }
        for source in &logs.sources {
            if source.name.is_empty()
                || source.name.len() > 64
                || !source
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                || !names.insert(&source.name)
                || !paths.insert(&source.path)
                || !source.path.is_absolute()
                || source
                    .path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                || !["text", "json"].contains(&source.format.as_str())
                || !TIMESTAMP_PARSERS.contains(&source.timestamp.as_str())
                || source.name.starts_with("auto-")
                || (source.format == "json" && source.error_pattern.is_some())
            {
                bail!("invalid application log source");
            }
            if let Some(pattern) = &source.error_pattern
                && (pattern.len() > 1024
                    || regex::RegexBuilder::new(pattern)
                        .size_limit(1048576)
                        .build()
                        .is_err())
            {
                bail!("invalid application log error pattern");
            }
        }
        if !(1..=4096).contains(&self.network.max_interfaces)
            || !(1..=16384).contains(&self.network.max_listeners)
            || self.network.dns_names.len() > 8
            || duration(&self.network.dns_timeout)? > Duration::from_secs(5)
            || self.network.dns_names.iter().any(|s| {
                s.is_empty()
                    || s.len() > 253
                    || s.starts_with('-')
                    || s.split('.').any(|label| {
                        label.is_empty()
                            || label.len() > 63
                            || label.starts_with('-')
                            || label.ends_with('-')
                            || !label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
            })
        {
            bail!("invalid network collection limits or DNS probe names");
        }
        if !(1..=4096).contains(&self.services.max_units)
            || !(1..=5000).contains(&self.journal.max_entries_per_poll)
            || !(1..=1_000_000).contains(&self.journal.max_entries)
        {
            bail!("invalid service or journal collection limits");
        }
        if duration(&self.journal.initial_lookback)? > Duration::from_secs(86400) {
            bail!("journal initial lookback exceeds one day");
        }
        let window = duration(&self.journal.error_window)?;
        if window > Duration::from_secs(86400)
            || window > duration(&self.storage.diagnostic_retention)?
            || self.journal.errors_per_window == 0
            || self.journal.errors_per_window as usize > self.journal.max_entries
        {
            bail!(
                "invalid journal error window or count (must fit diagnostic retention and entry limit)"
            );
        }
        let interval = duration(&self.monitoring.interval)?;
        if interval > Duration::from_secs(86400) {
            bail!("monitoring interval exceeds one day");
        }
        if duration(&self.monitoring.discovery_interval)? < interval {
            bail!("discovery interval must not be shorter than monitoring interval");
        }
        if duration(&self.storage.diagnostic_retention)? > Duration::from_secs(366 * 86400) {
            bail!("diagnostic retention exceeds one year");
        }
        for metric in ["cpu", "memory", "disk", "inodes"] {
            let value = self.monitoring.thresholds.for_metric(metric).unwrap();
            if !value.is_finite() || !(0.0..=100.0).contains(&value) {
                bail!("thresholds must be finite percentages from 0 to 100");
            }
        }
        if !(1..=100).contains(&self.monitoring.sustained_samples)
            || !(1..=100).contains(&self.monitoring.recovery_samples)
        {
            bail!("sample counts must be between 1 and 100");
        }
        if !(1..=4096).contains(&self.monitoring.max_processes) {
            bail!("max_processes must be between 1 and 4096");
        }
        if !(1..=1_000_000).contains(&self.storage.max_samples) {
            bail!("max_samples must be between 1 and 1000000");
        }
        if self.storage.path.as_os_str().is_empty() {
            bail!("storage path cannot be empty");
        }
        let webhook = &self.webhook;
        if let Some(url) = &webhook.url {
            let parsed =
                url::Url::parse(url).map_err(|_| anyhow::anyhow!("invalid webhook URL"))?;
            let loopback = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            if parsed.host_str().is_none()
                || !(parsed.scheme() == "https" || (parsed.scheme() == "http" && loopback))
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.query().is_some()
                || parsed.fragment().is_some()
            {
                bail!(
                    "webhook URL requires HTTPS (HTTP only on loopback), without credentials, query or fragment"
                );
            }
            let secret = webhook
                .secret
                .as_ref()
                .context("webhook requires a signing secret")?;
            if !(16..=256).contains(&secret.len()) {
                bail!("webhook secret must be 16 to 256 bytes");
            }
            if duration(&webhook.timeout)? > Duration::from_secs(10)
                || duration(&webhook.timeout)? >= interval
                || duration(&webhook.retry_interval)? > Duration::from_secs(3600)
                || !(8..=4096).contains(&webhook.max_pending)
            {
                bail!("invalid webhook timeout, retry interval (at most 1h), or pending limit");
            }
        } else if webhook.secret.is_some() {
            bail!("webhook secret requires a webhook URL");
        }
        let dashboard = &self.dashboard;
        if dashboard.enabled {
            let Some((host, port)) = dashboard.listen.rsplit_once(':') else {
                bail!("dashboard listen must be host:port");
            };
            if port.parse::<u16>().is_ok_and(|p| p == 0) || port.parse::<u16>().is_err() {
                bail!("invalid dashboard port");
            }
            let host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host);
            let loopback = host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if let Some(token) = &dashboard.token
                && !(16..=256).contains(&token.len())
            {
                bail!("dashboard token must be 16 to 256 bytes");
            }
            if !loopback && dashboard.token.is_none() {
                bail!("a non-loopback dashboard requires a bearer token");
            }
        } else if dashboard.token.is_some() || dashboard.listen != Dashboard::default().listen {
            bail!("dashboard listen/token require dashboard.enabled");
        }
        let shell = &self.shell;
        if !shell.enabled
            && (shell.timeout != Shell::default().timeout
                || shell.max_output != Shell::default().max_output
                || shell.approval_expiry != Shell::default().approval_expiry
                || shell.max_pending != Shell::default().max_pending)
        {
            bail!("shell settings require shell.enabled");
        }
        if shell.enabled
            && (duration(&shell.timeout)? > Duration::from_secs(300)
                || !(1024..=1048576).contains(&shell.max_output)
                || duration(&shell.approval_expiry)? > Duration::from_secs(86400)
                || !(1..=64).contains(&shell.max_pending))
        {
            bail!("invalid shell execution limits (timeout ≤ 300s, output ≤ 1 MiB, expiry ≤ 1d)");
        }
        let slack = &self.slack;
        if !slack.enabled {
            if slack.app_token.is_some()
                || slack.bot_token.is_some()
                || slack.channel.is_some()
                || !slack.authorized_users.is_empty()
            {
                bail!("slack settings require slack.enabled");
            }
        } else {
            let token_shape = |token: &str, prefix: &str| {
                token.starts_with(prefix)
                    && token.len() >= prefix.len() + 16
                    && token.len() <= 256
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            };
            // The bot token posts notifications; the optional app-level token
            // adds Socket Mode so authorized users can talk to Casper.
            if !slack
                .bot_token
                .as_ref()
                .is_some_and(|t| token_shape(t, "xoxb-"))
            {
                bail!("slack requires a valid xoxb- bot token");
            }
            if slack
                .app_token
                .as_ref()
                .is_some_and(|t| !token_shape(t, "xapp-"))
            {
                bail!("slack app_token must be a valid xapp- app-level token");
            }
            if slack.app_token.is_none() && !slack.authorized_users.is_empty() {
                bail!("slack authorized_users requires an app_token (Socket Mode)");
            }
            let channel = slack.channel.as_ref().context("slack requires a channel")?;
            let valid_channel = channel.strip_prefix('#').is_some_and(|name| {
                (1..=80).contains(&name.len())
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
            }) || (channel.starts_with('C')
                && (9..=12).contains(&channel.len())
                && channel.bytes().all(|b| b.is_ascii_alphanumeric()));
            if !valid_channel {
                bail!("slack channel must be a channel ID (C...) or #name");
            }
            if slack.authorized_users.len() > 32
                || slack.authorized_users.iter().any(|u| {
                    !u.starts_with('U')
                        || !(9..=12).contains(&u.len())
                        || !u.bytes().all(|b| b.is_ascii_alphanumeric())
                })
            {
                bail!("invalid slack authorized user IDs (U..., at most 32)");
            }
            if duration(&slack.timeout)? > Duration::from_secs(30)
                || duration(&slack.reconnect_interval)? > Duration::from_secs(3600)
            {
                bail!("invalid slack timeouts");
            }
            if let Some(base) = &slack.api_base {
                let url =
                    url::Url::parse(base).map_err(|_| anyhow::anyhow!("invalid Slack API base"))?;
                let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
                if url.host_str().is_none()
                    || !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.query().is_some()
                    || url.fragment().is_some()
                    || url.path().len() > 64
                {
                    bail!("Slack API base requires HTTPS (HTTP only on loopback)");
                }
            }
        }
        if let Some(ai) = &self.ai {
            if !["openai-compatible", "anthropic"].contains(&ai.provider.as_str()) {
                bail!("unsupported AI provider");
            }
            if ai
                .model
                .as_ref()
                .is_none_or(|m| m.trim().is_empty() || m.len() > 256)
            {
                bail!("AI requires an explicit model");
            }
            if ai.provider == "anthropic" && ai.api_key.as_ref().is_none_or(|k| k.is_empty()) {
                bail!("Anthropic requires an API key");
            }
            if let Some(base) = &ai.base_url {
                let url =
                    url::Url::parse(base).map_err(|_| anyhow::anyhow!("invalid AI base URL"))?;
                let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
                if url.host_str().is_none()
                    || !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.query().is_some()
                    || url.fragment().is_some()
                {
                    bail!(
                        "AI base URL requires HTTPS (HTTP only on loopback), without credentials, query or fragment"
                    );
                }
            }
            let b = &ai.budgets;
            if duration(&b.timeout)? > Duration::from_secs(300)
                || !(1..=8).contains(&b.model_calls)
                || !(0..=32).contains(&b.tool_calls)
                || !(4096..=128000).contains(&b.tokens)
                || !(256..=8192).contains(&b.output_tokens)
                || b.output_tokens >= b.tokens
                || !(1..=10).contains(&b.attempts)
            {
                bail!("invalid investigation budgets");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_config_and_limits() {
        assert!(Config::parse("monitoring:\n  interval: 0s").is_err());
        assert!(Config::parse("monitoring:\n  thresholds:\n    cpu: 101").is_err());
        assert!(Config::parse("storage:\n  max_samples: 0").is_err());
        assert!(Config::parse("approval_required: false").is_err());
        assert!(Config::parse("monitoring:\n  intervall: 30s").is_err());
        assert_eq!(duration("30s").unwrap().as_secs(), 30);
        assert_eq!(Config::parse("").unwrap().monitoring.sustained_samples, 2);
        for text in [
            "journal:\n  error_window: 0s",
            "journal:\n  errors_per_window: 0",
            "journal:\n  errors_per_window: 11\n  max_entries: 10",
            "journal:\n  error_window: 2d",
            "storage:\n  diagnostic_retention: 1m",
            "network:\n  dns_names: ['-oops']",
            "network:\n  dns_names: ['https://example.com']",
            "network:\n  dns_timeout: 6s",
            "network:\n  max_listeners: 0",
        ] {
            assert!(Config::parse(text).is_err(), "{text}");
        }
    }
    #[test]
    fn substitution_cannot_inject_yaml() {
        let mut v = serde_yaml_ng::Value::String("${PATH}".into());
        expand(&mut v).unwrap();
        assert_eq!(v.as_str().unwrap(), std::env::var("PATH").unwrap());
        assert!(Config::parse("storage:\n  path: ${CASPER_TEST_MISSING_7A721}").is_err());
        assert!(Config::parse("storage:\n  path: '${BROKEN'").is_err());
    }
    #[test]
    fn docker_is_opt_in_and_bounded() {
        assert!(Config::default().docker.read_only_proxy_url.is_none());
        for value in [
            "unix:///var/run/docker.sock",
            "http://docker-proxy:2375",
            "https://user:secret@example.com",
            "https://example.com/path",
            "https://example.com?token=secret",
            "https://example.com#fragment",
        ] {
            assert!(Config::parse(&format!("docker:\n  read_only_proxy_url: '{value}'")).is_err());
        }
        for text in [
            "docker:\n  timeout: 11s",
            "docker:\n  max_containers: 257",
            "docker:\n  max_bytes_per_poll: 8388609",
            "docker:\n  max_log_containers: 9",
            "docker:\n  socket: /var/run/docker.sock",
        ] {
            assert!(Config::parse(text).is_err(), "{text}");
        }
        assert!(Config::parse("docker:\n  read_only_proxy_url: http://127.0.0.1:2375").is_ok());
        assert!(Config::parse("docker:\n  read_only_proxy_url: https://proxy.example.com").is_ok());
    }
    #[test]
    fn dependency_checks_are_bounded_and_credential_free() {
        for text in [
            "dependencies:\n  max_inferred: 129",
            "dependencies:\n  max_inferred: 0",
            "dependencies:\n  config_paths: [relative]",
            "dependencies:\n  config_paths: [/tmp/../etc/app]",
            "dependencies:\n  infer: true\nnetwork:\n  enabled: false",
        ] {
            assert!(Config::parse(text).is_err(), "{text}");
        }
        assert!(
            Config::parse("dependencies:\n  infer: true\n  config_paths: [/etc/app.conf]").is_ok()
        );
        let base = "dependencies:\n  checks:\n    - name: db\n";
        for body in [
            "      kind: tcp\n      target: db.internal:0",
            "      kind: tcp\n      target: db.internal",
            "      kind: http\n      target: https://user:pass@example.com/health",
            "      kind: http\n      target: https://example.com/health?token=secret",
            "      kind: http\n      target: file:///etc/passwd",
            "      kind: statuspage\n      target: https://example.com\n      expect_status: 200",
            "      kind: ping\n      target: example.com",
        ] {
            assert!(Config::parse(&format!("{base}{body}")).is_err(), "{body}");
        }
        assert!(Config::parse("dependencies:\n  timeout: 6s").is_err());
        assert!(
            Config::parse(&format!(
                "monitoring:\n  interval: 3s\n{base}      kind: tcp\n      target: db:5432"
            ))
            .is_err()
        );
        assert!(
            Config::parse(
                "monitoring:\n  interval: 5s\ndocker:\n  read_only_proxy_url: http://127.0.0.1:2375"
            )
            .is_err()
        );
        for body in [
            "      kind: tcp\n      target: '[::1]:5432'",
            "      kind: tcp\n      target: db.internal:5432",
            "      kind: http\n      target: https://example.com/health\n      expect_status: 204",
            "      kind: statuspage\n      target: https://status.example.com/api/v2/status.json",
        ] {
            assert!(Config::parse(&format!("{base}{body}")).is_ok(), "{body}");
        }
    }
    #[test]
    fn webhook_configuration_is_signed_and_bounded() {
        assert!(Config::default().webhook.url.is_none());
        let valid = "webhook:\n  url: http://127.0.0.1:9876/events\n  secret: 0123456789abcdef";
        assert!(Config::parse(valid).is_ok());
        assert!(
            Config::parse(
                "webhook:\n  url: https://hooks.example.com/events\n  secret: 0123456789abcdef"
            )
            .is_ok()
        );
        for text in [
            "webhook:\n  url: http://hooks.example.com/events\n  secret: 0123456789abcdef",
            "webhook:\n  url: https://user:pass@hooks.example.com\n  secret: 0123456789abcdef",
            "webhook:\n  url: https://hooks.example.com/events?token=x\n  secret: 0123456789abcdef",
            "webhook:\n  url: https://hooks.example.com/events",
            "webhook:\n  url: https://hooks.example.com/events\n  secret: short",
            "webhook:\n  secret: 0123456789abcdef",
            "webhook:\n  url: https://hooks.example.com/events\n  secret: 0123456789abcdef\n  timeout: 11s",
            "webhook:\n  url: https://hooks.example.com/events\n  secret: 0123456789abcdef\n  max_pending: 7",
            "webhook:\n  url: https://hooks.example.com/events\n  secret: 0123456789abcdef\n  retry_interval: 2h",
        ] {
            assert!(Config::parse(text).is_err(), "{text}");
        }
        assert!(
            Config::parse("monitoring:\n  interval: 5s\nwebhook:\n  url: https://hooks.example.com\n  secret: 0123456789abcdef").is_err()
        );
    }
    #[test]
    fn dashboard_is_loopback_by_default_and_token_guarded() {
        assert!(!Config::default().dashboard.enabled);
        assert!(Config::parse("dashboard:\n  enabled: true").is_ok());
        assert!(
            Config::parse(
                "dashboard:\n  enabled: true\n  listen: '127.0.0.1:9999'\n  token: 0123456789abcdef"
            )
            .is_ok()
        );
        for text in [
            "dashboard:\n  enabled: true\n  listen: '0.0.0.0:7676'",
            "dashboard:\n  enabled: true\n  listen: '10.0.0.5:7676'",
            "dashboard:\n  enabled: true\n  listen: '127.0.0.1:0'",
            "dashboard:\n  enabled: true\n  listen: '127.0.0.1'",
            "dashboard:\n  enabled: true\n  listen: '[::1]:7676'\n  token: short",
            "dashboard:\n  listen: '127.0.0.1:9999'",
            "dashboard:\n  token: 0123456789abcdef",
        ] {
            assert!(Config::parse(text).is_err(), "{text}");
        }
        assert!(
            Config::parse(
                "dashboard:\n  enabled: true\n  listen: '[::1]:7676'\n  token: 0123456789abcdef"
            )
            .is_ok()
        );
        assert!(
            Config::parse(
                "dashboard:\n  enabled: true\n  listen: '0.0.0.0:7676'\n  token: 0123456789abcdef"
            )
            .is_ok()
        );
    }
    #[test]
    fn shell_execution_is_off_by_default_and_bounded() {
        assert!(!Config::default().shell.enabled);
        assert!(Config::parse("shell:\n  enabled: true").is_ok());
        assert!(
            Config::parse("shell:\n  enabled: true\n  timeout: 300s\n  max_output: 1048576\n  approval_expiry: 24h\n  max_pending: 64").is_ok()
        );
        for text in [
            "shell:\n  timeout: 90s",
            "shell:\n  enabled: true\n  timeout: 301s",
            "shell:\n  enabled: true\n  max_output: 1023",
            "shell:\n  enabled: true\n  approval_expiry: 2d",
            "shell:\n  enabled: true\n  max_pending: 65",
        ] {
            assert!(Config::parse(text).is_err(), "{text}");
        }
    }
    #[test]
    fn slack_configuration_is_explicit_and_bounded() {
        assert!(!Config::default().slack.enabled);
        // Token-shaped fixtures are assembled at runtime so source scanners
        // do not mistake them for credentials.
        let app_token = ["xapp", "1", "abcdefghij0123456789"].join("-");
        let bot_token = ["xoxb", "abcdefghij0123456789"].join("-");
        let base = &format!(
            "slack:\n  enabled: true\n  app_token: {app_token}\n  bot_token: {bot_token}\n  channel: '#ops'"
        );
        assert!(Config::parse(base).is_ok());
        assert!(
            Config::parse(&format!(
                "{base}\n  authorized_users: [U0123ABCDEF, U9876ZYXWV]"
            ))
            .is_ok()
        );
        assert!(Config::parse(&base.replace("'#ops'", "C0123ABCDEF")).is_ok());
        let notify_only = base.replace(&format!("  app_token: {app_token}\n"), "");
        assert!(Config::parse(&notify_only).is_ok());
        assert!(
            Config::parse(&format!("{notify_only}\n  authorized_users: [U0123ABCDEF]")).is_err()
        );
        assert!(Config::parse(&base.replace(&bot_token, "not-a-bot-token")).is_err());
        for text in [
            &format!("slack:\n  app_token: {app_token}"),
            "slack:\n  enabled: true",
            &base.replace(&app_token, "not-an-app-token"),
            &base.replace("#ops", "#Ops Channel"),
            &base.replace("#ops", ""),
            &format!("{base}\n  authorized_users: [not-a-user]"),
            &format!("{base}\n  timeout: 31s"),
            &format!("{base}\n  reconnect_interval: 2h"),
        ] {
            assert!(Config::parse(text).is_err(), "{text}");
        }
    }
    #[test]
    fn ai_configuration_is_explicit_and_bounded() {
        for text in [
            "ai:\n  provider: openai-compatible",
            "ai:\n  provider: anthropic\n  model: fixture",
            "ai:\n  provider: openai-compatible\n  model: fixture\n  base_url: http://example.com",
            "ai:\n  provider: openai-compatible\n  model: fixture\n  base_url: https://user:pass@example.com",
            "ai:\n  provider: openai-compatible\n  model: fixture\n  budgets:\n    model_calls: 9",
            "ai:\n  provider: openai-compatible\n  model: fixture\n  budgets:\n    attempts: 0",
            "ai:\n  provider: openai-compatible\n  model: fixture\n  budgets:\n    timeout: 301s",
        ] {
            assert!(Config::parse(text).is_err(), "{text}");
        }
        assert!(Config::parse("ai:\n  provider: openai-compatible\n  model: fixture\n  base_url: http://127.0.0.1:1234/v1").is_ok());
    }
}
