//! Credentials beyond a static key: sign-in tokens that expire and are
//! refreshed, and the provider wrapper that uses them.
//!
//! [`Refreshing`] asks its [`TokenSource`] for a token before every request
//! (the source refreshes it shortly before it expires), builds the adapter
//! for that token once, and when the provider still answers 401 it forces
//! one refresh and retries once. A 401 arrives before any streamed text, so
//! the retry never duplicates output.

use crate::bedrock::AwsCredentials;
use crate::registry::{Target, build};
use async_trait::async_trait;
use casper_core::{Completion, CompletionRequest, DeltaSink, Provider, ProviderError, Secret};
use std::sync::Arc;

/// A source of short-lived bearer tokens.
#[async_trait]
pub trait TokenSource: Send + Sync {
    /// A usable access token. With `force`, refresh even if the current one
    /// has not expired (the server refused it).
    async fn token(&self, force: bool) -> Result<Secret, ProviderError>;
}

/// What a provider authenticates with.
#[derive(Clone)]
pub enum Credential {
    /// A static API key.
    Key(Secret),
    /// No credential (a local server).
    None,
    /// A sign-in token that is refreshed as needed.
    Token(Arc<dyn TokenSource>),
    /// AWS SigV4 credentials.
    Aws(AwsCredentials),
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Key(_) => "Credential::Key(***)",
            Self::None => "Credential::None",
            Self::Token(_) => "Credential::Token(***)",
            Self::Aws(_) => "Credential::Aws(***)",
        })
    }
}

/// A provider whose bearer token comes from a [`TokenSource`].
pub struct Refreshing {
    target: Target,
    source: Arc<dyn TokenSource>,
    /// The adapter built for the last token, keyed by a fingerprint of it.
    current: tokio::sync::Mutex<Option<(u64, Arc<dyn Provider>)>>,
}

impl Refreshing {
    pub fn new(target: Target, source: Arc<dyn TokenSource>) -> Self {
        Self {
            target,
            source,
            current: tokio::sync::Mutex::new(None),
        }
    }

    async fn adapter(&self, force: bool) -> Result<Arc<dyn Provider>, ProviderError> {
        let token = self.source.token(force).await?;
        let print = crate::affinity::fnv1a(token.expose().as_bytes());
        let mut current = self.current.lock().await;
        if let Some((known, adapter)) = current.as_ref()
            && *known == print
        {
            return Ok(adapter.clone());
        }
        let adapter: Arc<dyn Provider> = Arc::from(build(&self.target, token.expose())?);
        *current = Some((print, adapter.clone()));
        Ok(adapter)
    }
}

#[async_trait]
impl Provider for Refreshing {
    fn name(&self) -> &str {
        self.target.provider.id()
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let adapter = self.adapter(false).await?;
        match adapter.complete(request.clone(), sink.clone()).await {
            Err(ProviderError::Http { status: 401, .. }) => {
                let adapter = self.adapter(true).await?;
                adapter.complete(request, sink).await
            }
            other => other,
        }
    }
}
