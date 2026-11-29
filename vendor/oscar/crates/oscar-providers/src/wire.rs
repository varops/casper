//! Per-provider request details the adapters apply to every request: extra
//! headers (identification, account headers), query parameters (Azure's
//! `api-version`) and how the credential is sent.

use reqwest::RequestBuilder;

/// How the credential goes on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStyle {
    /// `Authorization: Bearer <key>`.
    Bearer,
    /// `x-api-key: <key>` (Anthropic).
    XApiKey,
    /// `api-key: <key>` (Azure).
    ApiKey,
}

/// Extra request details. Header values here are never credentials; the
/// key is passed to [`Wire::apply`] separately.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wire {
    pub headers: Vec<(String, String)>,
    pub query: Vec<(String, String)>,
    /// `None`: the adapter's own default.
    pub auth: Option<AuthStyle>,
    /// Request body fields the provider refuses (Moonshot: `temperature`).
    pub omit: Vec<&'static str>,
    /// Fields added to every request body (OpenRouter's `provider`
    /// routing object). Never credentials.
    pub body: Vec<(String, serde_json::Value)>,
    /// Fields added to a request that asks for priority processing
    /// (`/fast`): OpenAI's `service_tier`, Anthropic's `speed`. Empty where
    /// the provider has none, so such a request goes out as usual.
    pub fast_body: Vec<(String, serde_json::Value)>,
    /// Headers that go with `fast_body` (a beta flag).
    pub fast_headers: Vec<(String, String)>,
    /// The provider's own tools (its web search), added to a request that
    /// offers tools (an agent's turn; side requests without tools get
    /// none).
    pub server_tools: Vec<serde_json::Value>,
    /// Oscar's tools left out of every request (the one a server tool
    /// stands in for).
    pub hidden_tools: Vec<String>,
}

impl Wire {
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
            && self.query.is_empty()
            && self.auth.is_none()
            && self.omit.is_empty()
            && self.body.is_empty()
            && self.fast_body.is_empty()
            && self.fast_headers.is_empty()
            && self.server_tools.is_empty()
            && self.hidden_tools.is_empty()
    }

    /// Whether the request gets the server tools: it offers tools of its
    /// own (side requests without tools never search) and may call them
    /// (not the wrap-up at the end of a turn's budget). Call before
    /// [`Wire::hide_tools`].
    pub fn wants_server_tools(&self, request: &oscar_core::CompletionRequest) -> bool {
        !self.server_tools.is_empty() && !request.tools.is_empty() && !request.no_tools
    }

    /// Leave the hidden tools out of `request`.
    pub fn hide_tools(&self, request: &mut oscar_core::CompletionRequest) {
        if !self.hidden_tools.is_empty() {
            request
                .tools
                .retain(|t| !self.hidden_tools.contains(&t.name));
        }
    }

    /// Add the server tools to a request body's `tools` (made when the body
    /// has none).
    pub fn extend_tools(&self, body: &mut serde_json::Value) {
        if self.server_tools.is_empty() {
            return;
        }
        let Some(map) = body.as_object_mut() else {
            return;
        };
        let tools = map
            .entry("tools")
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        if let Some(list) = tools.as_array_mut() {
            list.extend(self.server_tools.iter().cloned());
        }
    }

    /// The priority-processing fields on a request body that asks for them.
    pub fn extend_fast(&self, body: &mut serde_json::Value, priority: bool) {
        if !priority {
            return;
        }
        if let Some(map) = body.as_object_mut() {
            for (key, value) in &self.fast_body {
                map.insert(key.clone(), value.clone());
            }
        }
    }

    /// The priority-processing headers on a request that asks for them.
    pub fn fast_headers(&self, request: RequestBuilder, priority: bool) -> RequestBuilder {
        if !priority || self.fast_body.is_empty() {
            return request;
        }
        let mut request = request;
        for (name, value) in &self.fast_headers {
            request = request.header(name.as_str(), value.as_str());
        }
        request
    }

    /// Credential, headers and query on one request. An empty key sends no
    /// credential at all (local servers).
    pub fn apply(&self, request: RequestBuilder, key: &str, default: AuthStyle) -> RequestBuilder {
        let mut request = request;
        if !key.is_empty() {
            request = match self.auth.unwrap_or(default) {
                AuthStyle::Bearer => request.bearer_auth(key),
                AuthStyle::XApiKey => request.header("x-api-key", key),
                AuthStyle::ApiKey => request.header("api-key", key),
            };
        }
        for (name, value) in &self.headers {
            request = request.header(name.as_str(), value.as_str());
        }
        if !self.query.is_empty() {
            request = request.query(&self.query);
        }
        request
    }

    /// Add the configured extra fields to a request body.
    pub fn extend_body(&self, body: &mut serde_json::Value) {
        if let Some(map) = body.as_object_mut() {
            for (key, value) in &self.body {
                map.insert(key.clone(), value.clone());
            }
        }
    }

    /// Drop the fields the provider refuses from a request body.
    pub fn trim_body(&self, body: &mut serde_json::Value) {
        if let Some(map) = body.as_object_mut() {
            for field in &self.omit {
                map.remove(*field);
            }
        }
    }
}

/// `Oscar-Agent/<version>`.
pub fn user_agent() -> String {
    format!("Oscar-Agent/{}", env!("CARGO_PKG_VERSION"))
}

/// Split `?a=b&c=d` off a base URL: adapters append paths, so a query has to
/// travel separately.
pub fn split_query(base: &str) -> (String, Vec<(String, String)>) {
    let base = base.trim();
    let Some((head, query)) = base.split_once('?') else {
        return (base.trim_end_matches('/').to_string(), Vec::new());
    };
    let pairs = reqwest::Url::parse(&format!("http://x/?{query}"))
        .map(|u| u.query_pairs().into_owned().collect())
        .unwrap_or_default();
    (head.trim_end_matches('/').to_string(), pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_are_split_off_the_base() {
        let (base, query) =
            split_query("https://r.openai.azure.com/openai/v1/?api-version=2024-10-21");
        assert_eq!(base, "https://r.openai.azure.com/openai/v1");
        assert_eq!(query, vec![("api-version".into(), "2024-10-21".into())]);
        let (base, query) = split_query("https://x/v1/");
        assert_eq!(base, "https://x/v1");
        assert!(query.is_empty());
    }
}
