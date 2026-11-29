//! OpenRouter provider routing on the wire, and the models.dev catalogue
//! fetched from a local fake.

mod common;

use common::{Reply, TempDir, chat_ok, serve};
use oscar_core::{CompletionRequest, Message};
use oscar_providers::models_dev::{self, Catalogue};
use oscar_providers::routing::Routing;
use oscar_providers::{ProviderId, Target, build};

async fn ask(target: &Target) {
    let provider = build(target, "key").unwrap();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let request = CompletionRequest::new(target.model.clone(), vec![Message::user("hi")]);
    provider.complete(request, tx).await.unwrap();
}

fn routing() -> Option<serde_json::Value> {
    let (routing, notes) = Routing::from_lookup(&|name| match name {
        "OSCAR_OPENROUTER_SORT" => Some("price".into()),
        "OSCAR_OPENROUTER_ONLY" => Some("anthropic,google".into()),
        "OSCAR_OPENROUTER_DATA_COLLECTION" => Some("deny".into()),
        _ => None,
    });
    assert!(notes.is_empty());
    routing.to_json()
}

#[tokio::test]
async fn openrouter_requests_carry_the_provider_object() {
    let (url, seen) = serve(|_| chat_ok("ok"));
    let target = Target::new(
        ProviderId::OpenRouter,
        "anthropic/claude-sonnet-4.5",
        Some(&url),
    )
    .with_routing(routing());
    ask(&target).await;
    let body = seen.lock().unwrap()[0].json();
    assert_eq!(
        body["provider"],
        serde_json::json!({"sort": "price", "only": ["anthropic", "google"], "data_collection": "deny"})
    );
}

#[tokio::test]
async fn no_other_provider_gets_it_and_nothing_set_sends_nothing() {
    let (url, seen) = serve(|_| chat_ok("ok"));
    let target = Target::new(
        ProviderId::parse("deepseek").unwrap(),
        "deepseek-chat",
        Some(&url),
    )
    .with_routing(routing());
    ask(&target).await;
    assert!(seen.lock().unwrap()[0].json().get("provider").is_none());

    let (url, seen) = serve(|_| chat_ok("ok"));
    let target = Target::new(ProviderId::OpenRouter, "openai/gpt-5", Some(&url));
    ask(&target).await;
    assert!(seen.lock().unwrap()[0].json().get("provider").is_none());
}

fn catalogue_document() -> String {
    serde_json::json!({
        "anthropic": {"models": {
            "claude-sonnet-4-5": {
                "cost": {"input": 3, "output": 15, "cache_read": 0.3, "cache_write": 3.75},
                "limit": {"context": 200000, "output": 64000}
            }
        }},
        "openrouter": {"models": {
            "moonshotai/kimi-k3": {
                "cost": {"input": 0.6, "output": 2.5, "cache_read": 0.15},
                "limit": {"context": 262144, "output": 32768}
            }
        }}
    })
    .to_string()
}

#[tokio::test]
async fn the_catalogue_is_fetched_cached_and_kept_when_a_refresh_fails() {
    let dir = TempDir::new("models-dev");
    let cache = dir.0.join("cache");
    let (url, seen) = serve(|_| Reply {
        status: 200,
        content_type: "application/json",
        body: catalogue_document(),
    });
    let fetched = models_dev::refresh(&cache, &format!("{url}/api.json"))
        .await
        .unwrap();
    assert_eq!(fetched.models(), 2);
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].path(), "/api.json");
        assert!(
            seen[0]
                .header("user-agent")
                .unwrap()
                .starts_with("Oscar-Agent/")
        );
    }
    let cached = Catalogue::load(&cache).unwrap();
    assert!(!cached.is_stale());
    let (from, entry) = cached
        .lookup(Some(ProviderId::OpenRouter), None, "moonshotai/kimi-k3")
        .unwrap();
    assert_eq!(from, "openrouter");
    assert_eq!(entry.context, Some(262_144));
    let price = entry.price.unwrap();
    assert!((price.cached_input - 0.15).abs() < 1e-9);
    assert!(
        (price.cache_write - 0.6).abs() < 1e-9,
        "no write price: input"
    );

    // A server that fails leaves the cached copy as it was.
    let (bad, _) = serve(|_| Reply {
        status: 503,
        content_type: "text/plain",
        body: "down".into(),
    });
    assert!(models_dev::refresh(&cache, &bad).await.is_err());
    let (junk, _) = serve(|_| Reply {
        status: 200,
        content_type: "application/json",
        body: "{\"not\": \"a catalogue\"}".into(),
    });
    assert!(models_dev::refresh(&cache, &junk).await.is_err());
    assert_eq!(Catalogue::load(&cache).unwrap().models(), 2);
}
