//! Asking the human for a secret (a password to save), with the input hidden.
//!
//! Like [`crate::Clarifier`], but what comes back never enters the
//! conversation: the caller uses it directly (stores it, types it into a
//! page) and tells the model only that it happened. A surface where typed
//! text would be kept in a chat history (Matrix and other chat rooms) must
//! not ask; it answers [`SecretReply::Unavailable`] with the reason.

#![forbid(unsafe_code)]

use crate::secret::Secret;
use async_trait::async_trait;

/// One input in the prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretField {
    pub label: String,
    /// Hidden while typed (a password); otherwise shown (a username).
    pub masked: bool,
}

impl SecretField {
    pub fn shown(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            masked: false,
        }
    }

    pub fn masked(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            masked: true,
        }
    }
}

/// What to ask. `title` and `detail` are Casper's own words (never model
/// text), so the human can trust them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRequest {
    pub title: String,
    pub detail: String,
    pub fields: Vec<SecretField>,
}

/// The answer: one value per field, in order.
pub enum SecretReply {
    Submitted(Vec<Secret>),
    /// The human declined (Esc, empty answer, end of input).
    Cancelled,
    /// Nobody can be asked safely here; the text says why and what to do.
    Unavailable(String),
}

impl std::fmt::Debug for SecretReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Submitted(values) => write!(f, "Submitted({} value(s))", values.len()),
            Self::Cancelled => f.write_str("Cancelled"),
            Self::Unavailable(why) => write!(f, "Unavailable({why:?})"),
        }
    }
}

#[async_trait]
pub trait SecretPrompt: Send + Sync {
    async fn ask_secret(&self, request: &SecretRequest) -> SecretReply;

    /// Whether this surface can ask at all (tools mention the alternative
    /// when it cannot).
    fn available(&self) -> bool {
        true
    }
}

/// For surfaces with nobody to ask (headless runs, the harness).
pub struct NoSecretPrompt;

#[async_trait]
impl SecretPrompt for NoSecretPrompt {
    async fn ask_secret(&self, _request: &SecretRequest) -> SecretReply {
        SecretReply::Unavailable("there is no one to ask on this surface".into())
    }

    fn available(&self) -> bool {
        false
    }
}

/// For chat surfaces: a typed secret would stay in the room's history.
pub struct ChatHistoryRefusal;

#[async_trait]
impl SecretPrompt for ChatHistoryRefusal {
    fn available(&self) -> bool {
        false
    }

    async fn ask_secret(&self, _request: &SecretRequest) -> SecretReply {
        SecretReply::Unavailable(
            "a password typed here would be kept in the chat history, so Casper does not ask \
             for one in a chat"
                .into(),
        )
    }
}
