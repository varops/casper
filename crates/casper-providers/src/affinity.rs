//! Conversation affinity for relays that route by a per-conversation header.
//!
//! OpenCode's relay (Zen / Go) refuses a request without an
//! `x-opencode-session` header (HTTP 400 `MissingSessionID`) and uses its
//! value to send every turn of one conversation to the same backend, which
//! keeps that backend's prompt cache warm. The value only has to be opaque
//! and stable per conversation, so Casper sends a hash of the session id —
//! never the id itself. A request with no conversation (setup's verify call,
//! the background reviewer) gets a random per-adapter value instead.

use std::hash::{BuildHasher, Hasher};

pub const OPENCODE_SESSION_HEADER: &str = "x-opencode-session";

/// The header one adapter attaches to each request.
#[derive(Debug, Clone)]
pub struct Affinity {
    header: &'static str,
    fallback: String,
}

impl Affinity {
    pub fn opencode() -> Self {
        Self::with_header(OPENCODE_SESSION_HEADER)
    }

    /// The same opaque per-conversation value under another header (the
    /// Codex backend's `session_id`, which scopes its prompt cache).
    pub fn with_header(header: &'static str) -> Self {
        Self {
            header,
            fallback: format!("casper-oneshot-{:016x}", random_u64()),
        }
    }

    pub fn header(&self) -> &'static str {
        self.header
    }

    /// Stable for one conversation, distinct across conversations, and not
    /// reversible to the local session id.
    pub fn value(&self, conversation: Option<&str>) -> String {
        match conversation.map(str::trim).filter(|c| !c.is_empty()) {
            Some(c) => format!("casper-{:016x}", fnv1a(c.as_bytes())),
            None => self.fallback.clone(),
        }
    }
}

/// True when `base` is hosted on opencode.ai, whatever provider id it is
/// configured under (an `openai-compatible` entry pointed at the relay still
/// needs the header).
pub fn is_opencode_host(base: &str) -> bool {
    reqwest::Url::parse(base.trim())
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|h| h == "opencode.ai" || h.ends_with(".opencode.ai"))
}

/// 64-bit FNV-1a. Not cryptographic; used for opaque stable names.
pub(crate) fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Random enough to tell one-shot callers apart; std's per-process random
/// hasher keys avoid a dependency.
fn random_u64() -> u64 {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.write_u128(nanos);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_stable_per_conversation_and_hide_the_id() {
        let a = Affinity::opencode();
        let b = Affinity::opencode();
        let one = a.value(Some("matrix-ca47bcea2513c8cc"));
        assert_eq!(one, b.value(Some("matrix-ca47bcea2513c8cc")));
        assert_ne!(one, a.value(Some("matrix-0000000000000000")));
        assert!(!one.contains("ca47bcea"), "{one}");
        assert!(one.starts_with("casper-"));
    }

    #[test]
    fn requests_without_a_conversation_get_a_per_adapter_value() {
        let a = Affinity::opencode();
        let b = Affinity::opencode();
        assert_eq!(a.value(None), a.value(Some("  ")));
        assert!(a.value(None).starts_with("casper-oneshot-"));
        assert_ne!(a.value(None), b.value(None));
    }

    #[test]
    fn opencode_hosts_are_recognised_by_host_not_substring() {
        assert!(is_opencode_host("https://opencode.ai/zen/go/v1"));
        assert!(is_opencode_host("https://api.OpenCode.ai/v1"));
        assert!(!is_opencode_host("https://opencode.ai.evil.example/v1"));
        assert!(!is_opencode_host("https://openrouter.ai/api/v1"));
        assert!(!is_opencode_host("not a url"));
    }
}
