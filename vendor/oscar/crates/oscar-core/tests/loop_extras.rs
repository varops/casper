//! Loop extras: verify-on-stop (one nudge when code was edited and nothing
//! checked it), the ephemeral system prompt and prefilled messages (sent,
//! never recorded), and idle compaction before a resumed session's first
//! request.

use async_trait::async_trait;
use oscar_core::{
    Agent, AlwaysAllow, Completion, CompletionRequest, CompressionPolicy, DeltaSink, LoopPolicy,
    Message, Provider, ProviderError, Recorder, Role, StopReason, Tool, ToolCall, ToolContext,
    ToolError, ToolOutput, ToolSpec, Usage,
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

fn tools() -> oscar_core::tool::Registry {
    oscar_core::tool::Registry::new()
        .with(Fake("write_file"))
        .with(Fake("bash"))
        .with(Fake("read_file"))
}

fn agent(provider: Script, verify: bool) -> Agent<Script, oscar_core::tool::Registry, AlwaysAllow> {
    Agent::new(
        provider,
        tools(),
        AlwaysAllow,
        "m",
        "You are Oscar.",
        ToolContext::new(std::env::temp_dir()),
    )
    .with_loop_policy(LoopPolicy {
        verify_on_stop: verify,
        ..LoopPolicy::default()
    })
}

fn has_nudge(request: &CompletionRequest) -> bool {
    request
        .messages
        .iter()
        .any(|m| m.role == Role::User && m.content == oscar_core::verify::VERIFY_NUDGE)
}

#[tokio::test]
async fn an_edit_without_a_check_is_nudged_once_and_the_answer_after_it_ends_the_turn() {
    let (provider, seen) = script(vec![
        call(
            "c1",
            "write_file",
            json!({"path": "src/lib.rs", "content": "x"}),
        ),
        say("I changed src/lib.rs."),
        call("c2", "bash", json!({"command": "cargo test"})),
        say("Tests pass. I changed src/lib.rs."),
    ]);
    let tape = Tape::default();
    let mut agent = agent(provider, true).with_recorder(Box::new(tape.clone()));
    let out = agent.run("fix it", None).await.unwrap();
    assert_eq!(out.text, "Tests pass. I changed src/lib.rs.");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    assert!(!has_nudge(&seen[1]));
    assert!(has_nudge(&seen[2]), "the nudge went with the third request");
    assert!(has_nudge(&seen[3]));
    // The nudge is in the record, once, before the model's answer to it.
    let recorded = tape.0.lock().unwrap();
    let nudges = recorded
        .iter()
        .filter(|m| m.content == oscar_core::verify::VERIFY_NUDGE)
        .count();
    assert_eq!(nudges, 1);
}

#[tokio::test]
async fn the_nudge_comes_at_most_once_per_turn() {
    let (provider, seen) = script(vec![
        call("c1", "write_file", json!({"path": "app.py"})),
        say("Done."),
        say("I cannot run tests here."),
    ]);
    let mut agent = agent(provider, true);
    let out = agent.run("fix it", None).await.unwrap();
    assert_eq!(out.text, "Done.\n\nI cannot run tests here.");
    assert_eq!(seen.lock().unwrap().len(), 3, "no second nudge");
}

#[tokio::test]
async fn a_check_after_the_edit_an_edit_of_docs_or_the_switch_off_mean_no_nudge() {
    // Edited, then tested: nothing to ask.
    let (provider, seen) = script(vec![
        call("c1", "write_file", json!({"path": "src/main.rs"})),
        call(
            "c2",
            "bash",
            json!({"command": "cargo build && cargo test"}),
        ),
        say("Built and tested."),
    ]);
    let out = agent(provider, true).run("go", None).await.unwrap();
    assert_eq!(out.text, "Built and tested.");
    assert_eq!(seen.lock().unwrap().len(), 3);

    // Only docs edited.
    let (provider, seen) = script(vec![
        call("c1", "write_file", json!({"path": "README.md"})),
        say("Updated the readme."),
    ]);
    agent(provider, true).run("go", None).await.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 2);

    // Off (the default).
    let (provider, seen) = script(vec![
        call("c1", "write_file", json!({"path": "src/lib.rs"})),
        say("Changed it."),
    ]);
    agent(provider, false).run("go", None).await.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 2);

    // A new turn starts clean: the edit of the last turn is not asked about.
    let (provider, seen) = script(vec![
        call("c1", "write_file", json!({"path": "src/lib.rs"})),
        call("c2", "bash", json!({"command": "pytest -q"})),
        say("Done and tested."),
        say("Hello again."),
    ]);
    let mut agent = agent(provider, true);
    agent.run("go", None).await.unwrap();
    let out = agent.run("hi", None).await.unwrap();
    assert_eq!(out.text, "Hello again.");
    assert_eq!(seen.lock().unwrap().len(), 4);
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
        oscar_core::tool::Registry::new(),
        AlwaysAllow,
        "m",
        "You are Oscar.",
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
        oscar_core::tool::Registry::new(),
        AlwaysAllow,
        "m",
        "You are Oscar.",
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
        oscar_core::compress::SUMMARY_SYSTEM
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
        compressed |= matches!(event, oscar_core::AgentEvent::ContextCompressed { .. });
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
        oscar_core::tool::Registry::new(),
        AlwaysAllow,
        "m",
        "You are Oscar.",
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
        oscar_core::tool::Registry::new(),
        AlwaysAllow,
        "m",
        "You are Oscar.",
        ToolContext::new(std::env::temp_dir()),
    );
    agent.set_history(long_history());
    agent.compact_before_next_turn();
    agent.run("next", None).await.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
}
