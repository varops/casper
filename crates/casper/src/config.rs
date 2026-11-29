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
    pub ai: Option<Ai>,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApplicationLogs {
    pub sources: Vec<LogFile>,
    pub max_bytes_per_poll: usize,
    pub max_lines_per_poll: usize,
}

impl Default for ApplicationLogs {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            max_bytes_per_poll: 131072,
            max_lines_per_poll: 500,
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
}

fn text_format() -> String {
    "text".into()
}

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
            timeout: "60s".into(),
            model_calls: 4,
            tool_calls: 8,
            tokens: 32000,
            output_tokens: 2048,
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
        let logs = &self.application_logs;
        let mut names = std::collections::BTreeSet::new();
        let mut paths = std::collections::BTreeSet::new();
        if logs.sources.len() > 16
            || !(1024..=1048576).contains(&logs.max_bytes_per_poll)
            || !(1..=5000).contains(&logs.max_lines_per_poll)
            || logs.max_bytes_per_poll < logs.sources.len() * 1024
            || logs.max_lines_per_poll < logs.sources.len()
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
