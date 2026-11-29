//! OpenRouter provider routing: which of the providers behind OpenRouter
//! may serve a request and in what order, sent as the `provider` object of
//! each chat request to OpenRouter (and to no other provider).
//!
//! Every setting is optional; with none set nothing is sent and OpenRouter
//! routes as it does by default.

use serde_json::{Value, json};

/// How OpenRouter ranks the providers that can serve a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    /// Cheapest first.
    Price,
    /// Most tokens per second first.
    Throughput,
    /// Lowest time to first token first.
    Latency,
}

impl Sort {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "price" | "cost" | "cheapest" => Some(Self::Price),
            "throughput" | "speed" => Some(Self::Throughput),
            "latency" => Some(Self::Latency),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Price => "price",
            Self::Throughput => "throughput",
            Self::Latency => "latency",
        }
    }
}

/// The provider preferences, as configured.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Routing {
    pub sort: Option<Sort>,
    /// Only these providers (OpenRouter's slugs).
    pub only: Vec<String>,
    /// Never these.
    pub ignore: Vec<String>,
    /// Try these first, in this order.
    pub order: Vec<String>,
    /// `Some(false)`: only providers that do not keep or train on prompts.
    pub data_collection: Option<bool>,
    /// `Some(false)`: no provider outside `order`/`only` when those fail.
    pub allow_fallbacks: Option<bool>,
}

/// Config keys and the variables they stand for.
pub const KEYS: [(&str, &str); 6] = [
    ("openrouter_sort", "CASPER_OPENROUTER_SORT"),
    ("openrouter_only", "CASPER_OPENROUTER_ONLY"),
    ("openrouter_ignore", "CASPER_OPENROUTER_IGNORE"),
    ("openrouter_order", "CASPER_OPENROUTER_ORDER"),
    (
        "openrouter_data_collection",
        "CASPER_OPENROUTER_DATA_COLLECTION",
    ),
    (
        "openrouter_allow_fallbacks",
        "CASPER_OPENROUTER_ALLOW_FALLBACKS",
    ),
];

/// A comma-separated list of provider slugs (a TOML array arrives joined).
fn slugs(value: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for slug in value
        .split([',', ' ', '\n'])
        .map(|s| {
            s.trim()
                .trim_matches(['"', '\'', '[', ']'])
                .to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty())
    {
        if !out.contains(&slug) {
            out.push(slug);
        }
    }
    out
}

impl Routing {
    /// The settings from `get` (variable name → value), with a note for
    /// every value that could not be used.
    pub fn from_lookup(get: &dyn Fn(&str) -> Option<String>) -> (Self, Vec<String>) {
        let mut notes = Vec::new();
        let mut routing = Self::default();
        let value = |var: &str| get(var).filter(|v| !v.trim().is_empty());
        if let Some(raw) = value("CASPER_OPENROUTER_SORT") {
            routing.sort = Sort::parse(&raw);
            if routing.sort.is_none() {
                notes.push(format!(
                    "openrouter_sort `{raw}` is not price, throughput or latency; not sent"
                ));
            }
        }
        routing.only = value("CASPER_OPENROUTER_ONLY")
            .map(|v| slugs(&v))
            .unwrap_or_default();
        routing.ignore = value("CASPER_OPENROUTER_IGNORE")
            .map(|v| slugs(&v))
            .unwrap_or_default();
        routing.order = value("CASPER_OPENROUTER_ORDER")
            .map(|v| slugs(&v))
            .unwrap_or_default();
        if let Some(raw) = value("CASPER_OPENROUTER_DATA_COLLECTION") {
            routing.data_collection = match raw.trim().to_ascii_lowercase().as_str() {
                "allow" | "on" | "yes" | "true" => Some(true),
                "deny" | "off" | "no" | "false" => Some(false),
                _ => {
                    notes.push(format!(
                        "openrouter_data_collection `{raw}` is not allow or deny; not sent"
                    ));
                    None
                }
            };
        }
        if let Some(raw) = value("CASPER_OPENROUTER_ALLOW_FALLBACKS") {
            routing.allow_fallbacks = match raw.trim().to_ascii_lowercase().as_str() {
                "on" | "yes" | "true" | "1" | "allow" => Some(true),
                "off" | "no" | "false" | "0" | "deny" => Some(false),
                _ => {
                    notes.push(format!(
                        "openrouter_allow_fallbacks `{raw}` is not on or off; not sent"
                    ));
                    None
                }
            };
        }
        let clash: Vec<&String> = routing
            .only
            .iter()
            .filter(|s| routing.ignore.contains(s))
            .collect();
        if !clash.is_empty() {
            notes.push(format!(
                "openrouter_only and openrouter_ignore both name {}: OpenRouter will not use it",
                clash
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        (routing, notes)
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The `provider` object of a request; `None` when nothing is set.
    pub fn to_json(&self) -> Option<Value> {
        if self.is_empty() {
            return None;
        }
        let mut object = serde_json::Map::new();
        if let Some(sort) = self.sort {
            object.insert("sort".into(), json!(sort.as_str()));
        }
        for (key, list) in [
            ("only", &self.only),
            ("ignore", &self.ignore),
            ("order", &self.order),
        ] {
            if !list.is_empty() {
                object.insert(key.into(), json!(list));
            }
        }
        if let Some(allow) = self.data_collection {
            object.insert(
                "data_collection".into(),
                json!(if allow { "allow" } else { "deny" }),
            );
        }
        if let Some(allow) = self.allow_fallbacks {
            object.insert("allow_fallbacks".into(), json!(allow));
        }
        Some(Value::Object(object))
    }

    /// In words, for `casper doctor`.
    pub fn describe(&self) -> String {
        if self.is_empty() {
            return "OpenRouter's default (no provider preferences set)".into();
        }
        let mut parts = Vec::new();
        if let Some(sort) = self.sort {
            parts.push(format!("sorted by {}", sort.as_str()));
        }
        if !self.order.is_empty() {
            parts.push(format!("first {}", self.order.join(", ")));
        }
        if !self.only.is_empty() {
            parts.push(format!("only {}", self.only.join(", ")));
        }
        if !self.ignore.is_empty() {
            parts.push(format!("never {}", self.ignore.join(", ")));
        }
        match self.data_collection {
            Some(true) => parts.push("data collection allowed".into()),
            Some(false) => parts.push("no providers that keep or train on prompts".into()),
            None => {}
        }
        match self.allow_fallbacks {
            Some(true) => parts.push("other providers as fallback".into()),
            Some(false) => parts.push("no other providers as fallback".into()),
            None => {}
        }
        parts.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }
    }

    #[test]
    fn settings_become_the_provider_object() {
        let (routing, notes) = Routing::from_lookup(&lookup(&[
            ("CASPER_OPENROUTER_SORT", "Throughput"),
            ("CASPER_OPENROUTER_ONLY", "anthropic, Google,anthropic"),
            ("CASPER_OPENROUTER_ORDER", "google, anthropic"),
            ("CASPER_OPENROUTER_IGNORE", "deepinfra"),
            ("CASPER_OPENROUTER_DATA_COLLECTION", "deny"),
            ("CASPER_OPENROUTER_ALLOW_FALLBACKS", "off"),
        ]));
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(
            routing.to_json().unwrap(),
            json!({
                "sort": "throughput",
                "only": ["anthropic", "google"],
                "ignore": ["deepinfra"],
                "order": ["google", "anthropic"],
                "data_collection": "deny",
                "allow_fallbacks": false,
            })
        );
        assert!(routing.describe().contains("sorted by throughput"));
    }

    #[test]
    fn nothing_set_sends_nothing_and_bad_values_say_why() {
        let (routing, notes) = Routing::from_lookup(&lookup(&[]));
        assert!(routing.is_empty() && notes.is_empty());
        assert_eq!(routing.to_json(), None);
        let (routing, notes) = Routing::from_lookup(&lookup(&[
            ("CASPER_OPENROUTER_SORT", "fastest"),
            ("CASPER_OPENROUTER_DATA_COLLECTION", "maybe"),
            ("CASPER_OPENROUTER_ONLY", "a"),
            ("CASPER_OPENROUTER_IGNORE", "a"),
        ]));
        assert_eq!(routing.sort, None);
        assert_eq!(notes.len(), 3, "{notes:?}");
        assert_eq!(
            routing.to_json().unwrap(),
            json!({"only": ["a"], "ignore": ["a"]})
        );
    }
}
