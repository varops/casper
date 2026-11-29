//! AWS Bedrock through the Converse API.
//!
//! `POST {base}/model/{model id}/converse`, signed with AWS Signature
//! Version 4 (service `bedrock`), or sent with a Bedrock API key
//! (`AWS_BEARER_TOKEN_BEDROCK`) as a bearer token. Credentials come from
//! the standard variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
//! `AWS_SESSION_TOKEN`) or a profile in the shared files (`AWS_PROFILE`,
//! `~/.aws/credentials`, `~/.aws/config`). Single sign-on, `credential_process`
//! and instance roles are not read: export the keys they produce instead.
//!
//! The non-streaming call is used: the answer arrives whole and is passed
//! on as one text delta.
//!
//! Prompt caching: with `request.cache`, models that support it (Claude
//! 3.5 and later, Amazon Nova) get cache points after the system prompt and
//! on the last three messages. Claude's reasoning comes back as
//! `reasoningContent` blocks; they are kept on the assistant message (api
//! `bedrock-converse`) and sent back to the same endpoint and model.

use crate::affinity::fnv1a;
use crate::limits::{Claude, Thinking, thinking_budget};
use crate::wire::user_agent;
use async_trait::async_trait;
use casper_core::{
    Completion, CompletionRequest, Delta, DeltaSink, Message, Provider, ProviderError,
    ProviderItems, ReasoningEffort, Role, Secret, StopReason, ToolCall, Usage,
};
use hmac::{Hmac, KeyInit, Mac};

/// `ProviderItems::api` for the reasoning blocks this adapter keeps.
pub const API: &str = "bedrock-converse";
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const DEFAULT_REGION: &str = "us-east-1";

/// AWS access keys. Not `Debug`.
#[derive(Clone)]
pub struct AwsCredentials {
    pub access_key: String,
    secret_key: Secret,
    session_token: Option<Secret>,
    pub region: String,
    /// Where the keys were found (for reports; never the keys).
    pub source: String,
}

impl AwsCredentials {
    pub fn new(
        access_key: &str,
        secret_key: &str,
        session_token: Option<&str>,
        region: &str,
    ) -> Self {
        Self {
            access_key: access_key.to_string(),
            secret_key: Secret::new(secret_key),
            session_token: session_token.filter(|t| !t.is_empty()).map(Secret::new),
            region: region.to_string(),
            source: "explicit".into(),
        }
    }

    /// From the environment, then the shared credentials and config files.
    /// `region` is the region to sign for.
    pub fn resolve(env: &dyn Fn(&str) -> Option<String>, region: &str) -> Result<Self, String> {
        let env = |k: &str| {
            env(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        if let (Some(id), Some(secret)) = (env("AWS_ACCESS_KEY_ID"), env("AWS_SECRET_ACCESS_KEY")) {
            let mut creds = Self::new(&id, &secret, env("AWS_SESSION_TOKEN").as_deref(), region);
            creds.source = "env AWS_ACCESS_KEY_ID".into();
            return Ok(creds);
        }
        let profile = env("AWS_PROFILE").unwrap_or_else(|| "default".into());
        let home = env("HOME").map(PathBuf::from).unwrap_or_default();
        let credentials_file = env("AWS_SHARED_CREDENTIALS_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".aws").join("credentials"));
        let config_file = env("AWS_CONFIG_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".aws").join("config"));
        for (path, section) in [
            (&credentials_file, profile.clone()),
            (
                &config_file,
                if profile == "default" {
                    "default".to_string()
                } else {
                    format!("profile {profile}")
                },
            ),
        ] {
            let values = ini_section(path, &section);
            let get = |k: &str| {
                values
                    .iter()
                    .find(|(key, _)| key == k)
                    .map(|(_, v)| v.clone())
            };
            if let (Some(id), Some(secret)) =
                (get("aws_access_key_id"), get("aws_secret_access_key"))
            {
                let mut creds =
                    Self::new(&id, &secret, get("aws_session_token").as_deref(), region);
                creds.source = format!("profile {profile} in {}", path.display());
                return Ok(creds);
            }
        }
        Err(format!(
            "no AWS credentials: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, name a profile \
             with keys in {} (AWS_PROFILE), or set AWS_BEARER_TOKEN_BEDROCK to a Bedrock API key",
            credentials_file.display()
        ))
    }
}

/// The region to use: the environment, then the profile's config.
pub fn region(env: &dyn Fn(&str) -> Option<String>) -> String {
    let get = |k: &str| {
        env(k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    if let Some(region) = get("AWS_REGION").or_else(|| get("AWS_DEFAULT_REGION")) {
        return region;
    }
    let profile = get("AWS_PROFILE").unwrap_or_else(|| "default".into());
    let config = get("AWS_CONFIG_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            get("HOME")
                .map(PathBuf::from)
                .unwrap_or_default()
                .join(".aws")
                .join("config")
        });
    let section = if profile == "default" {
        "default".to_string()
    } else {
        format!("profile {profile}")
    };
    ini_section(&config, &section)
        .into_iter()
        .find(|(k, _)| k == "region")
        .map(|(_, v)| v)
        .unwrap_or_else(|| DEFAULT_REGION.into())
}

/// `https://bedrock-runtime.<region>.amazonaws.com`.
pub fn runtime_url(region: &str) -> String {
    format!("https://bedrock-runtime.{region}.amazonaws.com")
}

/// The region in a `bedrock-runtime.<region>.amazonaws.com` (or control
/// plane `bedrock.<region>...`) URL.
pub fn region_of(base: &str) -> Option<String> {
    let host = reqwest::Url::parse(base)
        .ok()?
        .host_str()?
        .to_ascii_lowercase();
    let rest = host
        .strip_prefix("bedrock-runtime.")
        .or_else(|| host.strip_prefix("bedrock."))?;
    let region = rest.split('.').next()?;
    (!region.is_empty() && rest[region.len()..].starts_with(".amazonaws.com"))
        .then(|| region.to_string())
}

/// `key = value` pairs of one `[section]` of an INI file.
fn ini_section(path: &Path, section: &str) -> Vec<(String, String)> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut current = String::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            current = name.trim().to_string();
            continue;
        }
        if current == section
            && let Some((k, v)) = line.split_once('=')
        {
            out.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    out
}

// --- SigV4 ----------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// RFC 3986 encoding as SigV4 wants it: unreserved characters kept,
/// everything else `%XX`.
pub fn uri_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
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

/// The headers that sign one request: `x-amz-date`, the session token if
/// any, and `authorization`. `amz_date` is `YYYYMMDDTHHMMSSZ`.
pub fn sign(
    creds: &AwsCredentials,
    service: &str,
    method: &str,
    url: &reqwest::Url,
    headers: &[(&str, &str)],
    body: &[u8],
    amz_date: &str,
) -> Vec<(String, String)> {
    let date = &amz_date[..8.min(amz_date.len())];
    let host = match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_string(),
    };
    // Every path segment encoded once more (all services but S3).
    let canonical_uri = {
        let path = url.path();
        let encoded: Vec<String> = path.split('/').map(uri_encode).collect();
        let joined = encoded.join("/");
        if joined.is_empty() {
            "/".to_string()
        } else {
            joined
        }
    };
    let mut query: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (uri_encode(&k), uri_encode(&v)))
        .collect();
    query.sort();
    let canonical_query = query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut signed: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    signed.push(("host".into(), host));
    signed.push(("x-amz-date".into(), amz_date.to_string()));
    if let Some(token) = &creds.session_token {
        signed.push(("x-amz-security-token".into(), token.expose().to_string()));
    }
    signed.sort();
    let canonical_headers: String = signed.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = signed
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{}",
        hex(&Sha256::digest(body))
    );
    let scope = format!("{date}/{}/{service}/aws4_request", creds.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(&Sha256::digest(canonical_request.as_bytes()))
    );
    let k_date = hmac(
        format!("AWS4{}", creds.secret_key.expose()).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac(&k_date, creds.region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex(&hmac(&k_signing, string_to_sign.as_bytes()));
    let mut out = vec![("x-amz-date".to_string(), amz_date.to_string())];
    if let Some(token) = &creds.session_token {
        out.push(("x-amz-security-token".into(), token.expose().to_string()));
    }
    out.push((
        "authorization".into(),
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            creds.access_key
        ),
    ));
    out
}

fn amz_now() -> String {
    chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

// --- Adapter ----------------------------------------------------------------------

/// How Bedrock requests are authenticated.
#[derive(Clone)]
pub enum BedrockAuth {
    /// A Bedrock API key, sent as a bearer token.
    Bearer(Secret),
    SigV4(AwsCredentials),
}

pub struct Bedrock {
    base: String,
    label: String,
    auth: BedrockAuth,
    http: reqwest::Client,
}

impl Bedrock {
    pub fn new(base: impl Into<String>, label: &str, auth: BedrockAuth) -> Self {
        let base = base.into().trim_end_matches('/').to_string();
        Self {
            // The provider's own connect limit, when it has one.
            http: crate::http::client_for(&base),
            base,
            label: label.to_string(),
            auth,
        }
    }

    fn transport(&self, message: impl ToString) -> ProviderError {
        ProviderError::Transport {
            provider: self.label.clone(),
            message: message.to_string(),
        }
    }
}

/// An authenticated request (bearer or SigV4) with a JSON body or none.
async fn send(
    http: &reqwest::Client,
    auth: &BedrockAuth,
    method: reqwest::Method,
    url: reqwest::Url,
    body: Option<Vec<u8>>,
) -> Result<reqwest::Response, reqwest::Error> {
    let bytes = body.unwrap_or_default();
    let mut request = http
        .request(method.clone(), url.clone())
        .header("User-Agent", user_agent())
        .header("Accept", "application/json");
    let content_type = "application/json";
    if !bytes.is_empty() {
        request = request.header("Content-Type", content_type);
    }
    match auth {
        BedrockAuth::Bearer(key) => request = request.bearer_auth(key.expose()),
        BedrockAuth::SigV4(creds) => {
            let signed: Vec<(&str, &str)> = if bytes.is_empty() {
                Vec::new()
            } else {
                vec![("content-type", content_type)]
            };
            for (k, v) in sign(
                creds,
                "bedrock",
                method.as_str(),
                &url,
                &signed,
                &bytes,
                &amz_now(),
            ) {
                request = request.header(k, v);
            }
        }
    }
    if !bytes.is_empty() {
        request = request.body(bytes);
    }
    request.send().await
}

#[async_trait]
impl Provider for Bedrock {
    fn name(&self) -> &str {
        "bedrock"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let url = reqwest::Url::parse(&format!(
            "{}/model/{}/converse",
            self.base,
            uri_encode(&request.model)
        ))
        .map_err(|e| self.transport(format!("bad base URL: {e}")))?;
        let issuer = format!("{:016x}", fnv1a(self.base.as_bytes()));
        let body = converse_body_at(&request, &issuer);
        // Not streamed: the whole reply comes at once, so the limit is on
        // the whole of it.
        let whole = crate::http::WHOLE_REPLY_TIMEOUT.max(crate::http::limits(&self.base).request);
        let call = async {
            let response = send(
                &self.http,
                &self.auth,
                reqwest::Method::POST,
                url,
                Some(body.to_string().into_bytes()),
            )
            .await
            .map_err(|e| self.transport(e))?;
            let status = response.status().as_u16();
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(crate::http::parse_retry_after);
            let text = response.text().await.map_err(|e| self.transport(e))?;
            Ok::<_, ProviderError>((status, retry_after, text))
        };
        let (status, retry_after, text) =
            tokio::time::timeout(whole, call).await.map_err(|_| {
                self.transport(format!(
                    "timed out: no complete reply within {}s",
                    whole.as_secs()
                ))
            })??;
        if !(200..300).contains(&status) {
            return Err(ProviderError::Http {
                provider: self.label.clone(),
                status,
                body: casper_core::redact(&text).chars().take(500).collect(),
                retry_after,
            });
        }
        let value: Value = serde_json::from_str(&text).map_err(|e| ProviderError::Decode {
            provider: self.label.clone(),
            message: e.to_string(),
        })?;
        Ok(parse_converse(&value, &sink, issuer, &request.model))
    }
}

/// Bedrock models that take cache points.
fn caches(model: &str) -> bool {
    Claude::parse(model).is_some_and(|c| c.major >= 4 || (c.major == 3 && c.minor >= 5))
        || model.to_ascii_lowercase().contains("amazon.nova")
}

/// [`converse_body_at`] for a request with no endpoint to replay reasoning to.
pub fn converse_body(request: &CompletionRequest) -> Value {
    converse_body_at(request, "")
}

/// The Converse request: system blocks apart, roles alternating (adjacent
/// messages of one role merged, tool results riding in user turns), no
/// empty text blocks. Reasoning minted at `issuer` by the same model goes
/// back first in its assistant message.
pub fn converse_body_at(request: &CompletionRequest, issuer: &str) -> Value {
    let mut system: Vec<Value> = request
        .messages
        .iter()
        .filter(|m| m.role == Role::System && !m.content.trim().is_empty())
        .map(|m| json!({"text": m.content}))
        .collect();
    let mut messages: Vec<(String, Vec<Value>)> = Vec::new();
    for m in &request.messages {
        let (role, blocks) = match m.role {
            Role::System => continue,
            Role::User => (
                "user",
                text_block(&m.content).into_iter().collect::<Vec<_>>(),
            ),
            Role::Assistant => {
                let mut blocks: Vec<Value> = m
                    .provider_items
                    .as_ref()
                    .filter(|p| {
                        p.api == API
                            && !issuer.is_empty()
                            && p.issuer == issuer
                            && p.model == request.model
                    })
                    .map(|p| p.items.clone())
                    .unwrap_or_default();
                blocks.extend(text_block(&m.content));
                for call in &m.tool_calls {
                    let input = match &call.arguments {
                        Value::Object(_) => call.arguments.clone(),
                        _ => json!({}),
                    };
                    blocks.push(json!({"toolUse": {
                        "toolUseId": call.id, "name": call.name, "input": input}}));
                }
                ("assistant", blocks)
            }
            Role::Tool => {
                let content = if m.content.is_empty() {
                    " "
                } else {
                    m.content.as_str()
                };
                (
                    "user",
                    vec![json!({"toolResult": {
                        "toolUseId": m.tool_call_id.clone().unwrap_or_default(),
                        "content": [{"text": content}]}})],
                )
            }
        };
        if blocks.is_empty() {
            continue;
        }
        match messages.last_mut() {
            Some((last, existing)) if last == role => existing.extend(blocks),
            _ => messages.push((role.to_string(), blocks)),
        }
    }
    let mut tools: Vec<Value> = request
        .tools
        .iter()
        .map(|t| {
            json!({
                "toolSpec": {"name": t.name, "description": t.description,
                             "inputSchema": {"json": t.parameters}}
            })
        })
        .collect();
    if request.cache && caches(&request.model) {
        let point = json!({"cachePoint": {"type": "default"}});
        // After the system prompt (which covers the tools before it), or
        // after the tools when there is none; then the last three messages.
        if !system.is_empty() {
            system.push(point.clone());
        } else if !tools.is_empty() {
            tools.push(point.clone());
        }
        for (_, content) in messages.iter_mut().rev().take(3) {
            content.push(point.clone());
        }
    }
    let mut body = json!({
        "messages": messages
            .into_iter()
            .map(|(role, content)| json!({"role": role, "content": content}))
            .collect::<Vec<_>>(),
        "inferenceConfig": {"maxTokens": request.max_tokens, "temperature": request.temperature},
    });
    if !system.is_empty() {
        body["system"] = json!(system);
    }
    if !tools.is_empty() {
        body["toolConfig"] = json!({"tools": tools});
    }
    if let Some(fields) = reasoning_fields(request) {
        // Thinking takes no temperature.
        if let Some(config) = body["inferenceConfig"].as_object_mut() {
            config.remove("temperature");
        }
        body["additionalModelRequestFields"] = fields;
    }
    body
}

/// Claude's thinking for the reasoning effort, as Bedrock passes it to the
/// model; nothing for other models.
fn reasoning_fields(request: &CompletionRequest) -> Option<Value> {
    let effort = request.reasoning?;
    let claude = Claude::parse(&request.model)?;
    match claude.thinking() {
        Thinking::Adaptive {
            can_disable, xhigh, ..
        } => match effort {
            ReasoningEffort::None if can_disable => None,
            ReasoningEffort::None => Some(json!({"output_config": {"effort": "low"}})),
            other => Some(json!({
                "thinking": {"type": "adaptive"},
                "output_config": {"effort": crate::limits::adaptive_effort(other, xhigh)}
            })),
        },
        Thinking::Budget => {
            // The last assistant message of a tool round must start with its
            // reasoning; without it, this request goes without.
            let last = request
                .messages
                .iter()
                .rposition(|m| m.role == Role::Assistant);
            if let Some(last) = last {
                let round = request.messages[last + 1..]
                    .iter()
                    .any(|m| m.role == Role::Tool);
                let reasoned = request.messages[last]
                    .provider_items
                    .as_ref()
                    .is_some_and(|p| p.api == API && !p.items.is_empty());
                if round && !reasoned {
                    return None;
                }
            }
            let budget = thinking_budget(effort, request.max_tokens)?;
            Some(json!({"thinking": {"type": "enabled", "budget_tokens": budget}}))
        }
        Thinking::None => None,
    }
}

fn text_block(text: &str) -> Option<Value> {
    (!text.trim().is_empty()).then(|| json!({"text": text}))
}

fn parse_converse(value: &Value, sink: &DeltaSink, issuer: String, model: &str) -> Completion {
    let mut text = String::new();
    let mut calls = Vec::new();
    let mut reasoning = Vec::new();
    if let Some(blocks) = value
        .pointer("/output/message/content")
        .and_then(Value::as_array)
    {
        for block in blocks {
            if let Some(content) = block.get("reasoningContent") {
                if let Some(thought) = content
                    .pointer("/reasoningText/text")
                    .and_then(Value::as_str)
                    .filter(|t| !t.is_empty())
                {
                    let _ = sink.send(Delta::Reasoning(thought.to_string()));
                }
                reasoning.push(block.clone());
            }
            if let Some(t) = block.get("text").and_then(Value::as_str) {
                text.push_str(t);
            }
            if let Some(tool) = block.get("toolUse") {
                calls.push(ToolCall {
                    id: tool
                        .get("toolUseId")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    name: tool
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    arguments: tool.get("input").cloned().unwrap_or_else(|| json!({})),
                });
            }
        }
    }
    if !text.is_empty() {
        let _ = sink.send(Delta::Text(text.clone()));
    }
    let number = |p: &str| value.pointer(p).and_then(Value::as_u64).unwrap_or(0);
    // `inputTokens` leaves out what was read from or written to the cache.
    let (read, written) = (
        number("/usage/cacheReadInputTokens"),
        number("/usage/cacheWriteInputTokens"),
    );
    let usage = Usage {
        prompt_tokens: number("/usage/inputTokens") + read + written,
        completion_tokens: number("/usage/outputTokens"),
        cached_tokens: read,
        cache_write_tokens: written,
    };
    let stop = match value.get("stopReason").and_then(Value::as_str) {
        Some("tool_use") => StopReason::ToolUse,
        Some("max_tokens") => StopReason::MaxTokens,
        _ if !calls.is_empty() => StopReason::ToolUse,
        Some("end_turn" | "stop_sequence") | None => StopReason::EndTurn,
        Some(_) => StopReason::Unknown,
    };
    let items = (!reasoning.is_empty()).then(|| ProviderItems {
        api: API.into(),
        issuer,
        model: model.into(),
        items: reasoning,
    });
    Completion {
        message: Message::assistant(text, calls).with_provider_items(items),
        usage,
        stop,
    }
}

/// Models in the region: on-demand foundation models that write text, and
/// the system inference profiles (`us.anthropic...`). `base` is the runtime
/// URL; the control plane is `bedrock.<region>.amazonaws.com` unless `base`
/// is somewhere else (a proxy or a test server).
pub async fn list_models(base: &str, auth: &BedrockAuth) -> Result<Vec<String>, String> {
    let control = match region_of(base) {
        Some(region) if base.contains("amazonaws.com") => {
            format!("https://bedrock.{region}.amazonaws.com")
        }
        _ => base.trim_end_matches('/').to_string(),
    };
    let http = casper_net::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let get = |path: &str| {
        let url = reqwest::Url::parse(&format!("{control}{path}"));
        let http = http.clone();
        async move {
            let url = url.map_err(|e| e.to_string())?;
            let response = send(&http, auth, reqwest::Method::GET, url, None)
                .await
                .map_err(|e| e.to_string())?;
            let status = response.status().as_u16();
            let text = response.text().await.unwrap_or_default();
            if status != 200 {
                return Err(format!(
                    "HTTP {status}: {}",
                    casper_core::redact(&text)
                        .chars()
                        .take(200)
                        .collect::<String>()
                ));
            }
            serde_json::from_str::<Value>(&text).map_err(|e| e.to_string())
        }
    };
    let models = get("/foundation-models?byOutputModality=TEXT").await?;
    let mut ids: Vec<String> = models
        .get("modelSummaries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|m| {
            m.get("inferenceTypesSupported")
                .and_then(Value::as_array)
                .is_none_or(|t| t.iter().any(|t| t == "ON_DEMAND"))
        })
        .filter_map(|m| m.get("modelId").and_then(Value::as_str).map(str::to_string))
        .collect();
    if let Ok(profiles) = get("/inference-profiles?typeEquals=SYSTEM_DEFINED").await {
        ids.extend(
            profiles
                .get("inferenceProfileSummaries")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|p| p.get("inferenceProfileId").and_then(Value::as_str))
                .map(str::to_string),
        );
    }
    if ids.is_empty() {
        return Err("the region listed no models".into());
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worked example from AWS's Signature Version 4 documentation
    /// (`GET` IAM `ListUsers`, 2015-08-30).
    #[test]
    fn signatures_match_the_aws_documentation_example() {
        let creds = AwsCredentials::new(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
        );
        let url =
            reqwest::Url::parse("https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08")
                .unwrap();
        let headers = sign(
            &creds,
            "iam",
            "GET",
            &url,
            &[(
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8",
            )],
            b"",
            "20150830T123600Z",
        );
        let auth = &headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap()
            .1;
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, \
             Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn model_ids_are_encoded_twice_in_the_canonical_path() {
        assert_eq!(
            uri_encode("anthropic.claude-v2:1"),
            "anthropic.claude-v2%3A1"
        );
        assert_eq!(
            uri_encode("anthropic.claude-v2%3A1"),
            "anthropic.claude-v2%253A1"
        );
        assert_eq!(
            region_of("https://bedrock-runtime.eu-west-1.amazonaws.com").as_deref(),
            Some("eu-west-1")
        );
        assert_eq!(region_of("http://127.0.0.1:9"), None);
    }

    #[test]
    fn converse_roles_alternate_and_tool_results_ride_in_user_turns() {
        let mut request = CompletionRequest::new(
            "m",
            vec![
                Message::system("be brief"),
                Message::user("hi"),
                Message::assistant(
                    "",
                    vec![
                        ToolCall {
                            id: "t1".into(),
                            name: "a".into(),
                            arguments: json!({"x": 1}),
                        },
                        ToolCall {
                            id: "t2".into(),
                            name: "b".into(),
                            arguments: Value::Null,
                        },
                    ],
                ),
                Message::tool_result("t1", "one"),
                Message::tool_result("t2", ""),
            ],
        );
        request.max_tokens = 64;
        let body = converse_body(&request);
        assert_eq!(body["system"][0]["text"], "be brief");
        let messages = body["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[1]["content"][1]["toolUse"]["input"], json!({}));
        assert_eq!(messages[2]["role"], "user");
        assert_eq!(messages[2]["content"].as_array().unwrap().len(), 2);
        assert_eq!(body["inferenceConfig"]["maxTokens"], 64);
    }

    #[test]
    fn claude_gets_cache_points_and_its_reasoning_back() {
        let model = "us.anthropic.claude-sonnet-4-5-20250929-v1:0";
        let mut thought = Message::assistant("Looking.", Vec::new());
        thought.provider_items = Some(ProviderItems {
            api: API.into(),
            issuer: "here".into(),
            model: model.into(),
            items: vec![
                json!({"reasoningContent": {"reasoningText": {"text": "hm", "signature": "S"}}}),
            ],
        });
        let mut request = CompletionRequest::new(
            model,
            vec![
                Message::system("be brief"),
                Message::user("hi"),
                thought,
                Message::user("go on"),
            ],
        );
        request.reasoning = Some(ReasoningEffort::Medium);
        request.max_tokens = 32_000;
        let body = converse_body_at(&request, "here");
        assert_eq!(body["system"][1]["cachePoint"]["type"], "default");
        assert_eq!(body.to_string().matches("cachePoint").count(), 4);
        assert_eq!(
            body["messages"][1]["content"][0]["reasoningContent"]["reasoningText"]["signature"],
            "S",
            "reasoning goes back first, verbatim"
        );
        assert_eq!(
            body["additionalModelRequestFields"]["thinking"],
            json!({"type": "enabled", "budget_tokens": 8_000})
        );
        assert!(body["inferenceConfig"].get("temperature").is_none());
        // Elsewhere, or for another model: none of it.
        let body = converse_body_at(&request, "elsewhere");
        assert!(
            body["messages"][1]["content"][0]
                .get("reasoningContent")
                .is_none()
        );
        let mut plain = CompletionRequest::new("amazon.titan-text", request.messages.clone());
        plain.reasoning = Some(ReasoningEffort::Medium);
        let body = converse_body_at(&plain, "here");
        assert!(!body.to_string().contains("cachePoint"));
        assert!(body.get("additionalModelRequestFields").is_none());
    }

    #[test]
    fn converse_usage_counts_cache_reads_and_writes_as_input() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let value = json!({
            "output": {"message": {"content": [
                {"reasoningContent": {"reasoningText": {"text": "thinking", "signature": "S"}}},
                {"text": "ok"}
            ]}},
            "stopReason": "end_turn",
            "usage": {"inputTokens": 5, "outputTokens": 2, "cacheReadInputTokens": 100,
                      "cacheWriteInputTokens": 20}
        });
        let done = parse_converse(&value, &tx, "here".into(), "m");
        assert_eq!(done.usage.prompt_tokens, 125);
        assert_eq!(done.usage.cached_tokens, 100);
        assert_eq!(done.usage.cache_write_tokens, 20);
        assert_eq!(done.message.content, "ok");
        assert!(done.message.provider_items.is_some());
        assert!(matches!(rx.try_recv(), Ok(Delta::Reasoning(t)) if t == "thinking"));
    }
}
