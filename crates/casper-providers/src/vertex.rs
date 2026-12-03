//! Google Vertex AI: Gemini through Vertex's OpenAI-compatible endpoint,
//! `https://{region-}aiplatform.googleapis.com/v1beta1/projects/{project}/
//! locations/{region}/endpoints/openapi`, with a short-lived Google access
//! token as the bearer.
//!
//! The token comes from, in order:
//! - a service-account key file (`VERTEX_CREDENTIALS_PATH` or
//!   `GOOGLE_APPLICATION_CREDENTIALS`): a JWT signed with the account's RSA
//!   key (RS256) is exchanged for a token;
//! - application-default credentials from `gcloud auth application-default
//!   login` (`~/.config/gcloud/application_default_credentials.json`): the
//!   saved refresh token is exchanged for a token.
//!
//! The project is `VERTEX_PROJECT_ID`, `GOOGLE_CLOUD_PROJECT`, or the one
//! named in the credentials file; the region is `VERTEX_REGION` (default
//! `global`).

use crate::credential::TokenSource;
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use casper_core::{ProviderError, Secret};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_REGION: &str = "global";
const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// Mint a new token this long before the current one expires.
const SKEW_SECS: i64 = 300;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Vertex's OpenAI-compatible base URL. `global` uses the bare host.
pub fn endpoint(project: &str, region: &str) -> String {
    let host = if region == "global" {
        "aiplatform.googleapis.com".to_string()
    } else {
        format!("{region}-aiplatform.googleapis.com")
    };
    format!("https://{host}/v1beta1/projects/{project}/locations/{region}/endpoints/openapi")
}

enum Kind {
    ServiceAccount {
        email: String,
        /// PKCS#8 DER of the RSA private key.
        key: Secret,
    },
    AuthorizedUser {
        client_id: String,
        client_secret: Secret,
        refresh_token: Secret,
    },
}

/// Google credentials that mint access tokens. Not `Debug`.
pub struct GoogleAuth {
    kind: Kind,
    token_url: String,
    pub project: String,
    pub region: String,
    /// Where the credentials came from (a path; never their contents).
    pub source: String,
    cache: tokio::sync::Mutex<Option<(Secret, i64)>>,
}

impl GoogleAuth {
    /// Read the credentials named by the environment (see the module docs).
    pub fn resolve(env: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        let get = |k: &str| {
            env(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let explicit = ["VERTEX_CREDENTIALS_PATH", "GOOGLE_APPLICATION_CREDENTIALS"]
            .into_iter()
            .find_map(|k| get(k).map(|p| (k, PathBuf::from(p))));
        let path = match &explicit {
            Some((name, path)) => {
                if !path.is_file() {
                    return Err(format!(
                        "{name} names {}, which does not exist",
                        path.display()
                    ));
                }
                path.clone()
            }
            None => get("CLOUDSDK_CONFIG")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    get("HOME")
                        .map(PathBuf::from)
                        .unwrap_or_default()
                        .join(".config")
                        .join("gcloud")
                })
                .join("application_default_credentials.json"),
        };
        let text = std::fs::read_to_string(&path).map_err(|_| {
            format!(
                "no Google credentials: set VERTEX_CREDENTIALS_PATH (or GOOGLE_APPLICATION_CREDENTIALS) \
                 to a service-account key file, or run `gcloud auth application-default login` \
                 (expected {})",
                path.display()
            )
        })?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|_| format!("{} is not valid JSON", path.display()))?;
        let mut auth = Self::from_json(&value, &path.display().to_string())?;
        if let Some(project) = get("VERTEX_PROJECT_ID").or_else(|| get("GOOGLE_CLOUD_PROJECT")) {
            auth.project = project;
        }
        if auth.project.is_empty() {
            return Err(format!(
                "no Google Cloud project: set VERTEX_PROJECT_ID ({} names none)",
                path.display()
            ));
        }
        if let Some(region) = get("VERTEX_REGION") {
            auth.region = region;
        }
        Ok(auth)
    }

    /// From the contents of a credentials file.
    pub fn from_json(value: &Value, source: &str) -> Result<Self, String> {
        let text = |k: &str| {
            value
                .get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .filter(|v| !v.is_empty())
        };
        let token_url = text("token_uri").unwrap_or_else(|| TOKEN_URL.to_string());
        let (kind, project) = match text("type").as_deref() {
            Some("service_account") => {
                let email = text("client_email").ok_or(format!("{source}: no client_email"))?;
                let pem = text("private_key").ok_or(format!("{source}: no private_key"))?;
                let der =
                    pem_to_der(&pem).ok_or(format!("{source}: private_key is not a PEM key"))?;
                aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&der)
                    .map_err(|_| format!("{source}: private_key is not a PKCS#8 RSA key"))?;
                (
                    Kind::ServiceAccount {
                        email,
                        key: Secret::new(STANDARD.encode(&der)),
                    },
                    text("project_id"),
                )
            }
            Some("authorized_user") => (
                Kind::AuthorizedUser {
                    client_id: text("client_id").ok_or(format!("{source}: no client_id"))?,
                    client_secret: Secret::new(
                        text("client_secret").ok_or(format!("{source}: no client_secret"))?,
                    ),
                    refresh_token: Secret::new(
                        text("refresh_token").ok_or(format!("{source}: no refresh_token"))?,
                    ),
                },
                text("quota_project_id"),
            ),
            other => {
                return Err(format!(
                    "{source}: credentials of type {} are not supported (use a service-account \
                     key or gcloud application-default credentials)",
                    other.unwrap_or("(none)")
                ));
            }
        };
        Ok(Self {
            kind,
            token_url,
            project: project.unwrap_or_default(),
            region: DEFAULT_REGION.into(),
            source: source.to_string(),
            cache: tokio::sync::Mutex::new(None),
        })
    }

    pub fn endpoint(&self) -> String {
        endpoint(&self.project, &self.region)
    }

    /// The signed JWT a service account trades for a token.
    fn assertion(&self, email: &str, key: &Secret) -> Result<String, String> {
        let der = STANDARD
            .decode(key.expose())
            .map_err(|_| "the service-account key could not be read".to_string())?;
        let pair = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&der)
            .map_err(|_| "the service-account key is not a PKCS#8 RSA key".to_string())?;
        let iat = now();
        let header = URL_SAFE_NO_PAD.encode(json!({"alg": "RS256", "typ": "JWT"}).to_string());
        let claims = URL_SAFE_NO_PAD.encode(
            json!({
                "iss": email,
                "scope": SCOPE,
                "aud": self.token_url,
                "iat": iat,
                "exp": iat + 3600,
            })
            .to_string(),
        );
        let message = format!("{header}.{claims}");
        let mut signature = vec![0u8; pair.public_modulus_len()];
        pair.sign(
            &aws_lc_rs::signature::RSA_PKCS1_SHA256,
            &aws_lc_rs::rand::SystemRandom::new(),
            message.as_bytes(),
            &mut signature,
        )
        .map_err(|_| "signing the token request failed".to_string())?;
        Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }

    async fn mint(&self) -> Result<(Secret, i64), String> {
        let form: Vec<(&str, String)> = match &self.kind {
            Kind::ServiceAccount { email, key } => vec![
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:jwt-bearer".into(),
                ),
                ("assertion", self.assertion(email, key)?),
            ],
            Kind::AuthorizedUser {
                client_id,
                client_secret,
                refresh_token,
            } => vec![
                ("grant_type", "refresh_token".into()),
                ("client_id", client_id.clone()),
                ("client_secret", client_secret.expose().to_string()),
                ("refresh_token", refresh_token.expose().to_string()),
            ],
        };
        let http = casper_net::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        let response = http
            .post(&self.token_url)
            .header("Accept", "application/json")
            .form(&form)
            .send()
            .await
            .map_err(|e| {
                format!(
                    "Google token request failed: {}",
                    if e.is_timeout() {
                        "timed out"
                    } else {
                        "network error"
                    }
                )
            })?;
        let status = response.status().as_u16();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if status != 200 {
            let code = body
                .get("error")
                .and_then(Value::as_str)
                .filter(|c| {
                    c.len() <= 40 && c.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                })
                .map(|c| format!(" ({c})"))
                .unwrap_or_default();
            return Err(format!(
                "Google refused the credentials in {}: HTTP {status}{code}",
                self.source
            ));
        }
        let token = body
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or("the Google token answer has no access token")?;
        let expires_in = body
            .get("expires_in")
            .and_then(Value::as_i64)
            .unwrap_or(3600);
        Ok((Secret::new(token), now() + expires_in))
    }
}

#[async_trait]
impl TokenSource for GoogleAuth {
    async fn token(&self, force: bool) -> Result<Secret, ProviderError> {
        let mut cache = self.cache.lock().await;
        if !force
            && let Some((token, expires)) = cache.as_ref()
            && *expires > now() + SKEW_SECS
        {
            return Ok(token.clone());
        }
        let (token, expires) = self
            .mint()
            .await
            .map_err(|message| ProviderError::NotConfigured(format!("vertex: {message}")))?;
        *cache = Some((token.clone(), expires));
        Ok(token)
    }
}

/// The DER bytes inside a `-----BEGIN PRIVATE KEY-----` block.
fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("-----") && !l.is_empty())
        .collect();
    STANDARD.decode(body).ok()
}
