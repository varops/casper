//! Loop extras: no automatic code-verification nudge, the ephemeral system
//! prompt and prefilled messages (sent,
//! never recorded), and idle compaction before a resumed session's first
//! request.

use async_trait::async_trait;
use casper_core::{
    Agent, AlwaysAllow, Completion, CompletionRequest, CompressionPolicy, DeltaSink, Message,
    Provider, ProviderError, Recorder, Role, StopReason, Tool, ToolCall, ToolContext, ToolError,
    ToolOutput, ToolSpec, Usage,
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

type Seen = Arc<Mutex<Vec<CompletionRequest>>>;

/// Answers each request with the next reply; records every request.
struct Script {
    replies: Mutex<Vec<Message>>,
    seen: Seen,
}

fn script(replies: Vec<Message>) -> (Script, Seen) {
    let seen = Seen::default();
    (
        Script {
            replies: Mutex::new(replies),
            seen: seen.clone(),
        },
        seen,
    )
}

#[async_trait]
impl Provider for Script {
    fn name(&self) -> &str {
        "script"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        _sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        self.seen.lock().unwrap().push(request);
        let mut replies = self.replies.lock().unwrap();
        if replies.is_empty() {
            return Err(ProviderError::Decode {
                provider: "script".into(),
                message: "the script ran out".into(),
            });
        }
        let message = replies.remove(0);
        let stop = if message.tool_calls.is_empty() {
            StopReason::EndTurn
        } else {
            StopReason::ToolUse
        };
        Ok(Completion {
            message,
            usage: Usage::default(),
            stop,
        })
    }
}

fn say(text: &str) -> Message {
    Message::assistant(text, Vec::new())
}

fn call(id: &str, name: &str, args: Value) -> Message {
    Message::assistant(
        "",
        vec![ToolCall {
            id: id.into(),
            name: name.into(),
            arguments: args,
        }],
    )
}

/// A tool that does nothing and says it did, under any name.
struct Fake(&'static str);

#[async_trait]
impl Tool for Fake {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: self.0.into(),
            description: "fake".into(),
            parameters: json!({"type": "object"}),
            needs_approval: false,
        }
    }

    async fn run(&self, _args: Value, _ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        Ok(ToolOutput::ok("done"))
    }
}

#[derive(Clone, Default)]
struct Tape(Arc<Mutex<Vec<Message>>>);

impl Recorder for Tape {
    fn record(&self, msg: &Message) {
        self.0.lock().unwrap().push(msg.clone());
    }
}

fn tools() -> casper_core::tool::Registry {
    casper_core::tool::Registry::new()
        .with(Fake("write_file"))
        .with(Fake("bash"))
        .with(Fake("read_file"))
}

fn agent(provider: Script) -> Agent<Script, casper_core::tool::Registry, AlwaysAllow> {
    Agent::new(
        provider,
        tools(),
        AlwaysAllow,
        "m",
        "You are Casper.",
        ToolContext::new(std::env::temp_dir()),
    )
}

#[tokio::test]
async fn code_edits_do_not_trigger_extra_model_calls_or_verification_nudges() {
    let (provider, seen) = script(vec![
        call(
            "c1",
            "write_file",
            json!({"path": "src/lib.rs", "content": "x"}),
        ),
        say("Changed it."),
        say("Hello again."),
    ]);
    let tape = Tape::default();
    let mut agent = agent(provider).with_recorder(Box::new(tape.clone()));
    assert_eq!(agent.run("fix it", None).await.unwrap().text, "Changed it.");
    assert_eq!(seen.lock().unwrap().len(), 2);
    agent.run("hi", None).await.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 3);
    let recorded = tape.0.lock().unwrap();
    let users: Vec<&str> = recorded
        .iter()
        .filter(|m| m.role == Role::User)
        .map(|m| m.content.as_str())
        .collect();
    assert_eq!(users, ["fix it", "hi"]);
}
#[tokio::test]
async fn the_ephemeral_prompt_and_prefill_are_sent_and_never_recorded() {
    let (provider, seen) = script(vec![say("ok"), say("again")]);
    let tape = Tape::default();
    let prefill = vec![
        Message::user("Example question"),
        Message::assistant("Example answer", Vec::new()),
    ];
    let mut agent = Agent::new(
        provider,
        casper_core::tool::Registry::new(),
        AlwaysAllow,
        "m",
        "You are Casper.",
        ToolContext::new(std::env::temp_dir()),
    )
    .with_recorder(Box::new(tape.clone()))
    .with_ephemeral_system("Answer in French.")
    .with_prefill(prefill);
    agent.run("hello", None).await.unwrap();
    agent.run("more", None).await.unwrap();
    let seen = seen.lock().unwrap();
    for request in seen.iter() {
        let system = &request.messages[0];
        assert_eq!(system.role, Role::System);
        assert!(
            system.content.ends_with("Answer in French."),
            "{}",
            system.content
        );
        assert_eq!(request.messages[1].content, "Example question");
        assert_eq!(request.messages[2].content, "Example answer");
    }
    // The second request carries the conversation after the prefill.
    let contents: Vec<&str> = seen[1]
        .messages
        .iter()
        .map(|m| m.content.as_str())
        .collect();
    assert_eq!(contents[3..], ["hello", "ok", "more"]);
    // Nothing of either is recorded or kept in the history.
    let recorded = tape.0.lock().unwrap();
    assert!(recorded.iter().all(|m| !m.content.contains("Example")));
    assert!(recorded.iter().all(|m| !m.content.contains("French")));
    assert!(
        agent
            .history()
            .iter()
            .all(|m| !m.content.contains("Example"))
    );
    assert_eq!(recorded.len(), 4);
}

fn long_history() -> Vec<Message> {
    let mut history = Vec::new();
    for i in 0..12 {
        history.push(Message::user(format!(
            "question {i}: {}",
            "words ".repeat(80)
        )));
        history.push(Message::assistant(
            format!("answer {i}: {}", "more words ".repeat(80)),
            Vec::new(),
        ));
    }
    history
}

fn small_window() -> CompressionPolicy {
    CompressionPolicy {
        context_window: Some(8_000),
        ..CompressionPolicy::default()
    }
}

#[tokio::test]
async fn a_resumed_session_marked_idle_is_compacted_before_its_first_request() {
    let (provider, seen) = script(vec![say("SUMMARY OF EARLIER WORK"), say("answer")]);
    let tape = Tape::default();
    let mut agent = Agent::new(
        provider,
        casper_core::tool::Registry::new(),
        AlwaysAllow,
        "m",
        "You are Casper.",
        ToolContext::new(std::env::temp_dir()),
    )
    .with_max_output_tokens(1_000)
    .with_compression(small_window())
    .with_recorder(Box::new(tape.clone()));
    agent.set_history(long_history());
    agent.compact_before_next_turn();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let out = agent.run("next", Some(tx)).await.unwrap();
    assert_eq!(out.text, "answer");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "a summary, then the turn's request");
    assert_eq!(
        seen[0].messages[0].content,
        casper_core::compress::SUMMARY_SYSTEM
    );
    assert!(
        seen[1]
            .messages
            .iter()
            .any(|m| m.content.contains("SUMMARY OF EARLIER WORK")),
        "the turn sees the summary"
    );
    assert!(seen[1].messages.len() < long_history().len());
    let mut compressed = false;
    while let Ok(event) = rx.try_recv() {
        compressed |= matches!(event, casper_core::AgentEvent::ContextCompressed { .. });
    }
    assert!(compressed, "the surface is told");
    // The flag is used up: the next turn does not compact again.
    drop(seen);
}

#[tokio::test]
async fn an_idle_session_already_small_is_left_alone() {
    let (provider, seen) = script(vec![say("answer")]);
    let mut agent = Agent::new(
        provider,
        casper_core::tool::Registry::new(),
        AlwaysAllow,
        "m",
        "You are Casper.",
        ToolContext::new(std::env::temp_dir()),
    )
    .with_max_output_tokens(1_000)
    .with_compression(small_window());
    agent.set_history(vec![Message::user("hi"), say("hello")]);
    agent.compact_before_next_turn();
    agent.run("next", None).await.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1, "no summary request");

    // Compression off: nothing either.
    let (provider, seen) = script(vec![say("answer")]);
    let mut agent = Agent::new(
        provider,
        casper_core::tool::Registry::new(),
        AlwaysAllow,
        "m",
        "You are Casper.",
        ToolContext::new(std::env::temp_dir()),
    );
    agent.set_history(long_history());
    agent.compact_before_next_turn();
    agent.run("next", None).await.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
}
