//! Read-only HTTP sources.
//!
//! Configured per machine in `$CASPER_HOME/sources.json`:
//!
//! ```json
//! { "sources": { "billing": { "base_url": "http://127.0.0.1:8080",
//!                             "allow": ["/schema/"] } } }
//! ```
//!
//! Failures are typed on purpose. "The source is down" and "the record does not
//! exist" are different facts, and a model that confuses them invents answers.

#![forbid(unsafe_code)]

use casper_core::{Tool, ToolContext, ToolOutput, ToolSpec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Source {
    pub base_url: String,
    #[serde(default)]
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceConfig {
    #[serde(default)]
    pub sources: BTreeMap<String, Source>,
}

impl SourceConfig {
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }
}

#[derive(Debug)]
pub enum SourceError {
    Unknown {
        requested: String,
        configured: Vec<String>,
    },
    Unavailable {
        source: String,
        reason: String,
    },
    NotFound {
        source: String,
        path: String,
    },
    Rejected {
        source: String,
        reason: String,
    },
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown {
                requested,
                configured,
            } => write!(
                f,
                "source '{requested}' is not configured; configured: {}",
                if configured.is_empty() {
                    "(none)".to_string()
                } else {
                    configured.join(", ")
                }
            ),
            Self::Unavailable { source, reason } => {
                write!(f, "source '{source}' is unavailable: {reason}")
            }
            Self::NotFound { source, path } => write!(
                f,
                "source '{source}' is reachable, but has no record at '{path}'"
            ),
            Self::Rejected { source, reason } => {
                write!(f, "source '{source}' refused the request: {reason}")
            }
        }
    }
}

pub struct Sources {
    config: SourceConfig,
    http: reqwest::Client,
}

impl Sources {
    pub fn new(config: SourceConfig) -> Self {
        let http = casper_net::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self { config, http }
    }

    pub fn from_home(home: &std::path::Path) -> Option<Self> {
        let config = SourceConfig::load(&home.join("sources.json")).ok()?;
        if config.sources.is_empty() {
            None
        } else {
            Some(Self::new(config))
        }
    }

    pub fn is_empty(&self) -> bool {
        self.config.sources.is_empty()
    }

    pub async fn query(&self, source: &str, path: &str) -> Result<String, SourceError> {
        let Some(config) = self.config.sources.get(source) else {
            return Err(SourceError::Unknown {
                requested: source.to_string(),
                configured: self.config.sources.keys().cloned().collect(),
            });
        };

        if !path.starts_with('/') || path.contains("..") {
            return Err(SourceError::Rejected {
                source: source.to_string(),
                reason: "path must start with '/' and must not contain '..'".into(),
            });
        }
        if !config.allow.is_empty() && !config.allow.iter().any(|prefix| path.starts_with(prefix)) {
            return Err(SourceError::Rejected {
                source: source.to_string(),
                reason: format!("path is not in the allowlist ({})", config.allow.join(", ")),
            });
        }

        let url = format!("{}{}", config.base_url.trim_end_matches('/'), path);
        let response = match self.http.get(&url).send().await {
            Ok(r) => r,
            Err(e) => {
                return Err(SourceError::Unavailable {
                    source: source.to_string(),
                    reason: if e.is_timeout() {
                        "timed out".to_string()
                    } else if e.is_connect() {
                        "connection refused".to_string()
                    } else {
                        e.to_string()
                    },
                });
            }
        };

        match response.status().as_u16() {
            200..=299 => {
                let body = response.text().await.unwrap_or_default();
                Ok(body.chars().take(16_000).collect())
            }
            404 => Err(SourceError::NotFound {
                source: source.to_string(),
                path: path.to_string(),
            }),
            403 | 401 => Err(SourceError::Rejected {
                source: source.to_string(),
                reason: format!("HTTP {}", response.status()),
            }),
            status => Err(SourceError::Unavailable {
                source: source.to_string(),
                reason: format!("HTTP {status}"),
            }),
        }
    }
}

pub struct SourceQueryTool {
    sources: std::sync::Arc<Sources>,
}

impl SourceQueryTool {
    pub fn new(sources: std::sync::Arc<Sources>) -> Self {
        Self { sources }
    }
}

#[async_trait::async_trait]
impl Tool for SourceQueryTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "source_query".into(),
            description: "Read one path from a configured read-only source (HTTP GET). \
                          Returns a typed error when the source is down, the record is missing,              \
                          or the path is not allowed."
                .into(),
            parameters: serde_json::json!({
                "type":"object",
                "properties":{
                    "source":{"type":"string","description":"configured source name"},
                    "path":{"type":"string","description":"absolute path, e.g. /schema/billing/owner"}
                },
                "required":["source","path"],
                "additionalProperties":false
            }),
            needs_approval: false,
        }
    }

    /// Only reads: runs alongside other reads of the same reply.
    fn parallel_safe(&self, _args: &serde_json::Value) -> bool {
        true
    }

    async fn run(
        &self,
        args: serde_json::Value,
        _ctx: &ToolContext,
    ) -> Result<ToolOutput, casper_core::ToolError> {
        let source = args.get("source").and_then(|v| v.as_str()).ok_or_else(|| {
            casper_core::ToolError::InvalidArgs {
                tool: "source_query".into(),
                message: "missing 'source'".into(),
            }
        })?;
        let path = args.get("path").and_then(|v| v.as_str()).ok_or_else(|| {
            casper_core::ToolError::InvalidArgs {
                tool: "source_query".into(),
                message: "missing 'path'".into(),
            }
        })?;

        match self.sources.query(source, path).await {
            Ok(body) => Ok(ToolOutput::ok(body)),
            Err(e) => Ok(ToolOutput::error(e.to_string())),
        }
    }
}
