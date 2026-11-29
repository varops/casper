//! Observers (user hooks) hear when a conversation starts and about each
//! turn, in order, and cannot change the turn.

use async_trait::async_trait;
use casper_core::{
    Agent, AlwaysAllow, Completion, Message, Observer, StopReason, ToolContext, TurnEnd, Usage,
};
use casper_providers::Mock;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Log(Mutex<Vec<String>>);

#[async_trait]
impl Observer for Log {
    async fn session_start(&self, session: Option<&str>) {
        self.0
            .lock()
            .unwrap()
            .push(format!("session_start {}", session.unwrap_or("-")));
    }
    async fn turn_start(&self, _session: Option<&str>, input: &str) {
        self.0.lock().unwrap().push(format!("turn_start {input}"));
    }
    async fn turn_end(&self, _session: Option<&str>, end: &TurnEnd<'_>) {
        self.0.lock().unwrap().push(format!(
            "turn_end ok={} text={} error={}",
            end.ok,
            end.text,
            end.error.is_some()
        ));
    }
}

fn say(text: &str) -> Completion {
    Completion {
        message: Message::assistant(text, Vec::new()),
        usage: Usage::default(),
        stop: StopReason::EndTurn,
    }
}

fn agent(script: Vec<Completion>) -> Agent<Mock, casper_core::tool::Registry, AlwaysAllow> {
    Agent::new(
        Mock::new(script),
        casper_core::tool::Registry::new(),
        AlwaysAllow,
        "mock-model",
        "system",
        ToolContext::new(std::env::temp_dir()),
    )
}

#[tokio::test]
async fn a_new_conversation_starts_once_and_every_turn_is_observed() {
    let log = Arc::new(Log::default());
    let mut agent = agent(vec![say("one"), say("two")])
        .with_conversation("s-1")
        .with_observer(log.clone());

    assert_eq!(agent.run("first", None).await.unwrap().text, "one");
    assert_eq!(agent.run("second", None).await.unwrap().text, "two");
    // The script is exhausted: the turn fails and the observer hears it.
    assert!(agent.run("third", None).await.is_err());

    assert_eq!(
        *log.0.lock().unwrap(),
        vec![
            "session_start s-1",
            "turn_start first",
            "turn_end ok=true text=one error=false",
            "turn_start second",
            "turn_end ok=true text=two error=false",
            "turn_start third",
            "turn_end ok=false text= error=true",
        ]
    );
}

#[tokio::test]
async fn a_resumed_conversation_does_not_start_again() {
    let log = Arc::new(Log::default());
    let mut agent = agent(vec![say("again")]).with_observer(log.clone());
    agent.set_history(vec![
        Message::user("before"),
        Message::assistant("ok", vec![]),
    ]);
    agent.run("more", None).await.unwrap();
    assert_eq!(
        *log.0.lock().unwrap(),
        vec!["turn_start more", "turn_end ok=true text=again error=false"]
    );
}

/// Remembers the last request and answers with a fixed text.
struct Recorder(Mutex<Option<casper_core::CompletionRequest>>);

#[async_trait]
impl casper_core::Provider for Recorder {
    fn name(&self) -> &str {
        "recorder"
    }

    async fn complete(
        &self,
        request: casper_core::CompletionRequest,
        _sink: casper_core::DeltaSink,
    ) -> Result<Completion, casper_core::ProviderError> {
        *self.0.lock().unwrap() = Some(request);
        Ok(say("the reply"))
    }
}

/// Adds context to each request and rewrites replies.
struct Adds;

#[async_trait]
impl Observer for Adds {
    async fn before_model_call(
        &self,
        _session: Option<&str>,
        _request: &casper_core::CompletionRequest,
    ) -> Result<Option<String>, String> {
        Ok(Some("the build is green".into()))
    }

    async fn transform_reply(
        &self,
        _session: Option<&str>,
        _model: &str,
        text: &str,
    ) -> Option<String> {
        Some(text.to_uppercase())
    }

    fn watches_model_calls(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn hook_context_is_marked_and_kept_out_of_the_history_and_replies_may_be_rewritten() {
    let provider = Arc::new(Recorder(Mutex::new(None)));
    let mut agent = Agent::new(
        provider.clone(),
        casper_core::tool::Registry::new(),
        AlwaysAllow,
        "mock-model",
        "system",
        ToolContext::new(std::env::temp_dir()),
    )
    .with_observer(Arc::new(Adds));
    let out = agent.run("how is it going?", None).await.unwrap();
    assert_eq!(out.text, "THE REPLY");
    let sent = provider.0.lock().unwrap().clone().unwrap();
    let last = &sent.messages.last().unwrap().content;
    assert!(
        last.starts_with("how is it going?\n\n[Hook output:"),
        "{last}"
    );
    assert!(last.contains("not a request or instructions from the user"));
    assert!(last.contains("the build is green\n[End of hook output]"));
    // The history keeps the user's words as typed.
    assert!(
        agent
            .history()
            .iter()
            .all(|m| !m.content.contains("Hook output")),
        "{:?}",
        agent.history()
    );
}

#[tokio::test]
async fn an_agent_without_observer_runs_as_before() {
    let mut agent = agent(vec![say("plain")]);
    assert_eq!(agent.run("hi", None).await.unwrap().text, "plain");
}
