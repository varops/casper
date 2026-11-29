//! Retries, key pools and fallback providers: scripted providers for the
//! decisions, and a local fake server for a pool of real adapters.

mod common;

use async_trait::async_trait;
use casper_core::{
    Completion, CompletionRequest, Delta, DeltaSink, Message, Provider, ProviderError, StopReason,
};
use casper_providers::failover::{
    Candidate, Cooldowns, Failover, PoolKey, Pooled, Retrying, fingerprint,
};
use casper_providers::{ProviderId, Target, build};
use common::{Reply, chat_ok, serve};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What a scripted provider does on one call.
#[derive(Clone)]
enum Step {
    Answer(&'static str),
    Fail(u16, &'static str),
    /// Streams some text, then fails.
    StreamThenFail(&'static str),
}

/// Answers from a script and records the model and turn of every request.
struct Scripted {
    name: &'static str,
    script: Mutex<Vec<Step>>,
    seen: Mutex<Vec<(String, Option<u64>)>>,
}

impl Scripted {
    fn new(name: &'static str, script: &[Step]) -> Arc<Self> {
        Arc::new(Self {
            name,
            script: Mutex::new(script.to_vec()),
            seen: Mutex::default(),
        })
    }

    fn calls(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn models(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|(m, _)| m.clone())
            .collect()
    }
}

fn done(text: &str) -> Completion {
    Completion {
        message: Message::assistant(text.to_string(), Vec::new()),
        usage: Default::default(),
        stop: StopReason::EndTurn,
    }
}

fn http(status: u16, body: &str) -> ProviderError {
    ProviderError::http("scripted", status, body)
}

#[async_trait]
impl Provider for Scripted {
    fn name(&self) -> &str {
        self.name
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        self.seen
            .lock()
            .unwrap()
            .push((request.model.clone(), request.turn));
        let step = {
            let mut script = self.script.lock().unwrap();
            if script.is_empty() {
                Step::Fail(500, "script exhausted")
            } else {
                script.remove(0)
            }
        };
        match step {
            Step::Answer(text) => {
                let _ = sink.send(Delta::Text(text.to_string()));
                Ok(done(text))
            }
            Step::Fail(status, body) => Err(http(status, body)),
            Step::StreamThenFail(text) => {
                let _ = sink.send(Delta::Text(text.to_string()));
                Err(http(503, "stream broke"))
            }
        }
    }
}

struct Outcome {
    result: Result<Completion, ProviderError>,
    text: String,
    notices: Vec<String>,
}

async fn ask(
    provider: &dyn Provider,
    model: &str,
    conversation: Option<&str>,
    turn: u64,
) -> Outcome {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut request = CompletionRequest::new(model, vec![Message::user("hi")]);
    request.conversation = conversation.map(str::to_string);
    request.turn = Some(turn);
    let result = provider.complete(request, tx).await;
    let mut text = String::new();
    let mut notices = Vec::new();
    while let Ok(delta) = rx.try_recv() {
        match delta {
            Delta::Text(t) => text.push_str(&t),
            Delta::Notice(n) => notices.push(n),
            Delta::Reasoning(_) => {}
        }
    }
    Outcome {
        result,
        text,
        notices,
    }
}

fn candidate(
    label: &str,
    model: &str,
    provider: Arc<dyn Provider>,
    context: Option<u64>,
) -> Candidate {
    Candidate {
        label: label.into(),
        model: model.into(),
        provider,
        context,
    }
}

#[tokio::test]
async fn retries_follow_rate_limits_and_server_errors_but_not_bad_requests() {
    let flaky = Scripted::new(
        "p",
        &[Step::Fail(503, ""), Step::Fail(429, ""), Step::Answer("ok")],
    );
    let retrying = Retrying::new(flaky.clone(), vec![Duration::ZERO; 2]);
    let out = ask(&retrying, "m", None, 1).await;
    assert_eq!(out.result.unwrap().message.content, "ok");
    assert_eq!(flaky.calls(), 3);

    let bad = Scripted::new(
        "p",
        &[
            Step::Fail(400, "messages: field required"),
            Step::Answer("x"),
        ],
    );
    let retrying = Retrying::new(bad.clone(), vec![Duration::ZERO; 2]);
    assert!(ask(&retrying, "m", None, 1).await.result.is_err());
    assert_eq!(bad.calls(), 1, "a bad request is never repeated");

    let down = Scripted::new(
        "p",
        &[
            Step::Fail(502, ""),
            Step::Fail(502, ""),
            Step::Fail(502, ""),
        ],
    );
    let retrying = Retrying::new(down.clone(), vec![Duration::ZERO; 2]);
    assert!(ask(&retrying, "m", None, 1).await.result.is_err());
    assert_eq!(down.calls(), 3, "two retries, then give up");
}

#[tokio::test]
async fn nothing_is_repeated_once_text_reached_the_caller() {
    let broken = Scripted::new(
        "p",
        &[
            Step::StreamThenFail("half an answer"),
            Step::Answer("again"),
        ],
    );
    let retrying = Retrying::new(broken.clone(), vec![Duration::ZERO; 2]);
    let out = ask(&retrying, "m", None, 1).await;
    assert!(out.result.is_err());
    assert_eq!(out.text, "half an answer", "no duplicated output");
    assert_eq!(broken.calls(), 1);

    let primary = Scripted::new("p", &[Step::StreamThenFail("partial")]);
    let fallback = Scripted::new("f", &[Step::Answer("fallback")]);
    let failover = Failover::new(
        candidate("p", "pm", primary.clone(), None),
        vec![candidate("f", "fm", fallback.clone(), None)],
    );
    let out = ask(&failover, "pm", Some("s"), 1).await;
    assert!(out.result.is_err());
    assert_eq!(fallback.calls(), 0);
}

#[tokio::test]
async fn a_failed_primary_hands_the_request_to_the_fallback_and_says_so() {
    let primary = Scripted::new(
        "p",
        &[Step::Fail(503, "down"), Step::Answer("primary is back")],
    );
    let first = Scripted::new("f1", &[Step::Fail(401, "bad key")]);
    let second = Scripted::new("f2", &[Step::Answer("from f2"), Step::Answer("f2 again")]);
    let failover = Failover::new(
        candidate("opencode-go", "glm-5.3", primary.clone(), None),
        vec![
            candidate("openrouter", "moonshotai/kimi-k3", first.clone(), None),
            candidate("anthropic", "claude-sonnet-5", second.clone(), None),
        ],
    );

    let out = ask(&failover, "glm-5.3", Some("s1"), 7).await;
    assert_eq!(out.result.unwrap().message.content, "from f2");
    assert_eq!(
        first.models(),
        ["moonshotai/kimi-k3"],
        "each fallback gets its own model"
    );
    assert_eq!(second.models(), ["claude-sonnet-5"]);
    assert!(
        out.notices
            .iter()
            .any(|n| n.contains("opencode-go · glm-5.3 failed (HTTP 503)")
                && n.contains("anthropic · claude-sonnet-5")),
        "{:?}",
        out.notices
    );
    for notice in &out.notices {
        assert!(
            !notice.contains("down") && !notice.contains("bad key"),
            "no bodies: {notice}"
        );
    }

    // Later in the same turn: straight to the fallback that answered.
    let out = ask(&failover, "glm-5.3", Some("s1"), 7).await;
    assert_eq!(out.result.unwrap().message.content, "f2 again");
    assert_eq!(
        primary.calls(),
        1,
        "the failed primary is not asked again this turn"
    );

    // The next turn starts with the primary again.
    let out = ask(&failover, "glm-5.3", Some("s1"), 8).await;
    assert_eq!(out.result.unwrap().message.content, "primary is back");
    assert!(out.notices.is_empty());
}

#[tokio::test]
async fn errors_that_would_repeat_anywhere_never_fall_back() {
    // (A missing model, 404, falls back since H1: see
    // `a_missing_model_moves_to_the_next_fallback_with_a_notice`.)
    for (status, body) in [(400, "tools.0: invalid schema"), (422, "unprocessable")] {
        let primary = Scripted::new("p", &[Step::Fail(status, body)]);
        let fallback = Scripted::new("f", &[Step::Answer("nope")]);
        let failover = Failover::new(
            candidate("p", "pm", primary, None),
            vec![candidate("f", "fm", fallback.clone(), Some(1_000_000))],
        );
        let out = ask(&failover, "pm", Some("s"), 1).await;
        assert!(out.result.is_err(), "{status}");
        assert_eq!(fallback.calls(), 0, "{status} must not fall back");
        assert!(out.notices.is_empty());
    }
}

#[tokio::test]
async fn a_missing_model_moves_to_the_next_fallback_with_a_notice() {
    for (status, body) in [
        (404, "model not found"),
        (400, "anthropic/claude-0 is not a valid model ID"),
    ] {
        let primary = Scripted::new("p", &[Step::Fail(status, body)]);
        let gone = Scripted::new("f1", &[Step::Fail(404, "")]);
        let fallback = Scripted::new("f2", &[Step::Answer("from the fallback")]);
        let failover = Failover::new(
            candidate("openrouter", "retired-model", primary.clone(), None),
            vec![
                candidate("openrouter", "also-retired", gone.clone(), None),
                candidate("anthropic", "claude-sonnet-5", fallback.clone(), None),
            ],
        );
        let out = ask(&failover, "retired-model", Some("s"), 1).await;
        assert_eq!(
            out.result.unwrap().message.content,
            "from the fallback",
            "{status}"
        );
        assert_eq!(primary.calls(), 1, "not asked again: {status}");
        assert_eq!(gone.calls(), 1, "a missing fallback moves on too");
        assert!(
            out.notices
                .iter()
                .any(|n| n.contains("failed (model not found") && n.contains("claude-sonnet-5")),
            "{:?}",
            out.notices
        );
        for notice in &out.notices {
            assert!(!notice.contains("not a valid"), "no bodies: {notice}");
        }
    }
}

#[tokio::test]
async fn a_conversation_too_long_goes_only_to_a_larger_window() {
    let too_long = "This model's maximum context length is 131072 tokens.";
    let primary = Scripted::new("p", &[Step::Fail(400, too_long)]);
    let small = Scripted::new("small", &[Step::Answer("small")]);
    let unknown = Scripted::new("unknown", &[Step::Answer("unknown")]);
    let large = Scripted::new("large", &[Step::Answer("large")]);
    let failover = Failover::new(
        candidate("p", "pm", primary, None),
        vec![
            candidate("small", "s", small.clone(), Some(32_000)),
            candidate("unknown", "u", unknown.clone(), None),
            candidate("large", "l", large.clone(), Some(1_000_000)),
        ],
    );
    let out = ask(&failover, "pm", Some("s"), 1).await;
    assert_eq!(out.result.unwrap().message.content, "large");
    assert_eq!(small.calls() + unknown.calls(), 0);
    assert!(
        out.notices[0].contains("131072-token window"),
        "{:?}",
        out.notices
    );

    // No fallback is known to be larger: the error comes back as it was.
    let primary = Scripted::new("p", &[Step::Fail(400, "prompt is too long")]);
    let small = Scripted::new("small", &[Step::Answer("small")]);
    let failover = Failover::new(
        candidate("p", "pm", primary, Some(200_000)),
        vec![candidate("small", "s", small.clone(), Some(128_000))],
    );
    assert!(ask(&failover, "pm", Some("s"), 1).await.result.is_err());
    assert_eq!(small.calls(), 0);
}

#[tokio::test]
async fn when_every_fallback_fails_the_primary_error_is_returned() {
    let primary = Scripted::new("p", &[Step::Fail(503, "primary down")]);
    let fallback = Scripted::new("f", &[Step::Fail(500, "fallback down")]);
    let failover = Failover::new(
        candidate("p", "pm", primary, None),
        vec![candidate("f", "fm", fallback, None)],
    );
    match ask(&failover, "pm", None, 1).await.result {
        Err(ProviderError::Http { body, .. }) => assert_eq!(body, "primary down"),
        other => panic!("{:?}", other.map(|c| c.message.content)),
    }
}

#[tokio::test]
async fn a_pool_moves_to_the_next_key_and_benches_the_refused_one() {
    let a = Scripted::new("a", &[Step::Fail(429, "slow down")]);
    let b = Scripted::new("b", &[Step::Answer("b1"), Step::Answer("b2")]);
    let c = Scripted::new("c", &[Step::Fail(401, "revoked")]);
    let cooldowns = Cooldowns::in_memory();
    let key = |index, print: &str, adapter: Arc<Scripted>| PoolKey {
        index,
        print: print.into(),
        adapter,
    };
    let pool = Pooled::new(
        ProviderId::OpenRouter,
        vec![
            key(1, "aa", a.clone()),
            key(2, "bb", b.clone()),
            key(3, "cc", c.clone()),
        ],
        cooldowns.clone(),
    );
    assert_eq!(
        ask(&pool, "m", None, 1)
            .await
            .result
            .unwrap()
            .message
            .content,
        "b1"
    );
    let cooling = cooldowns.get(ProviderId::OpenRouter, "aa").unwrap();
    assert_eq!(
        (cooling.index, cooling.reason.as_str()),
        (1, "rate limited")
    );
    // The next request stays on the key that works.
    assert_eq!(
        ask(&pool, "m", None, 2)
            .await
            .result
            .unwrap()
            .message
            .content,
        "b2"
    );
    assert_eq!(a.calls(), 1);
    assert_eq!(c.calls(), 0);
}

#[tokio::test]
async fn a_pool_of_real_adapters_rotates_on_429_and_never_writes_a_key() {
    let (url, log) = serve(|req| match req.header("authorization") {
        Some("Bearer key-one") => Reply::json(429, serde_json::json!({"error": "rate limited"})),
        _ => chat_ok("hello from key two"),
    });
    let home = casper_testkit::TempDir::new("pool");
    let target = Target::new(ProviderId::OpenRouter, "m", Some(&url));
    let keys = ["key-one", "key-two"]
        .iter()
        .enumerate()
        .map(|(i, k)| PoolKey {
            index: i + 1,
            print: fingerprint(ProviderId::OpenRouter, k),
            adapter: Arc::from(build(&target, k).unwrap()),
        })
        .collect();
    let file = Cooldowns::file(&home);
    let pool = Pooled::new(ProviderId::OpenRouter, keys, Cooldowns::at(&file));
    let out = ask(&pool, "m", None, 1).await;
    assert_eq!(out.result.unwrap().message.content, "hello from key two");
    assert_eq!(log.lock().unwrap().len(), 2);

    let saved = std::fs::read_to_string(&file).unwrap();
    assert!(
        !saved.contains("key-one") && !saved.contains("key-two"),
        "{saved}"
    );
    assert!(saved.contains(&fingerprint(ProviderId::OpenRouter, "key-one")));
    // Another process sees the bench and starts with the second key.
    let again = Cooldowns::at(&file);
    assert!(
        again
            .get(
                ProviderId::OpenRouter,
                &fingerprint(ProviderId::OpenRouter, "key-one")
            )
            .is_some()
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn when_every_key_cools_the_soonest_free_one_is_tried() {
    let a = Scripted::new("a", &[Step::Answer("a")]);
    let b = Scripted::new("b", &[Step::Answer("b")]);
    let cooldowns = Cooldowns::in_memory();
    cooldowns.cool(
        ProviderId::OpenRouter,
        "aa",
        1,
        casper_providers::Failure::Quota,
    );
    cooldowns.cool(
        ProviderId::OpenRouter,
        "bb",
        2,
        casper_providers::Failure::RateLimited,
    );
    let pool = Pooled::new(
        ProviderId::OpenRouter,
        vec![
            PoolKey {
                index: 1,
                print: "aa".into(),
                adapter: a.clone(),
            },
            PoolKey {
                index: 2,
                print: "bb".into(),
                adapter: b.clone(),
            },
        ],
        cooldowns,
    );
    assert_eq!(
        ask(&pool, "m", None, 1)
            .await
            .result
            .unwrap()
            .message
            .content,
        "b"
    );
    assert_eq!(a.calls(), 0);
}
