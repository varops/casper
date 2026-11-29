use async_trait::async_trait;
use casper_core::{
    Agent, AlwaysAllow, Completion, Message, Provider, StopReason, Tool, ToolCall, ToolContext,
    ToolError, ToolOutput, ToolSpec, Usage,
};
use casper_providers::Mock;
use serde_json::json;

struct Echo;

#[async_trait]
impl Tool for Echo {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "echo".into(),
            description: "echo arguments".into(),
            parameters: json!({"type":"object"}),
            needs_approval: false,
        }
    }

    async fn run(
        &self,
        args: serde_json::Value,
        _ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        Ok(ToolOutput::ok(args.to_string()))
    }
}

fn call(id: &str, text: &str) -> Completion {
    Completion {
        message: Message::assistant(
            "",
            vec![ToolCall {
                id: id.into(),
                name: "echo".into(),
                arguments: json!({"text": text}),
            }],
        ),
        usage: Usage::default(),
        stop: StopReason::ToolUse,
    }
}

fn say(text: &str) -> Completion {
    Completion {
        message: Message::assistant(text, Vec::new()),
        usage: Usage::default(),
        stop: StopReason::EndTurn,
    }
}

fn ctx() -> ToolContext {
    ToolContext::new(std::env::current_dir().unwrap())
}

#[tokio::test]
async fn runs_tool_then_answers() {
    let provider = Mock::new(vec![call("c1", "hello"), say("all done")]);
    let registry = casper_core::tool::Registry::new().with(Echo);
    let mut agent = Agent::new(
        provider,
        registry,
        AlwaysAllow,
        "mock-model",
        "system",
        ctx(),
    );

    let outcome = agent.run("do it", None).await.unwrap();
    assert_eq!(outcome.text, "all done");
    assert_eq!(outcome.turns, 2);
    assert_eq!(outcome.messages.len(), 4);
    assert_eq!(outcome.messages[2].role, casper_core::Role::Tool);
    assert!(outcome.messages[2].content.contains("hello"));
}

#[tokio::test]
async fn loop_guard_stops_identical_tool_calls() {
    let provider = Mock::new(vec![
        call("c1", "same"),
        call("c2", "same"),
        call("c3", "same"),
        call("c4", "same"),
        say("never"),
    ]);
    let registry = casper_core::tool::Registry::new().with(Echo);
    let mut agent = Agent::new(provider, registry, AlwaysAllow, "m", "s", ctx());
    let err = agent.run("loop", None).await.unwrap_err();
    assert!(matches!(err, casper_core::AgentError::LoopGuard { .. }));

    // The aborted batch must still be resumable: every tool_call has a result.
    let mut pending: Vec<String> = Vec::new();
    for msg in agent.history() {
        for call in &msg.tool_calls {
            pending.push(call.id.clone());
        }
        if let Some(id) = &msg.tool_call_id {
            pending.retain(|p| p != id);
        }
    }
    assert!(
        pending.is_empty(),
        "dangling tool calls after loop guard: {pending:?}"
    );
}

#[tokio::test]
async fn provider_events_are_forwarded() {
    let provider = Mock::new(vec![say("streamed words here")]);
    let registry = casper_core::tool::Registry::new();
    let mut agent = Agent::new(provider, registry, AlwaysAllow, "m", "s", ctx());
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let collector = tokio::spawn(async move {
        let mut text = String::new();
        while let Some(ev) = rx.recv().await {
            if let casper_core::AgentEvent::Delta { text: t } = ev {
                text.push_str(&t);
            }
        }
        text
    });
    agent.run("go", Some(tx)).await.unwrap();
    assert_eq!(collector.await.unwrap(), "streamed words here");
}

#[test]
fn mock_is_exhaustible() {
    let p = Mock::text_only("x");
    assert_eq!(p.calls_remaining(), 1);
    let _ = Provider::name(&p);
}

#[tokio::test]
async fn loop_guard_at_k_gt_zero_closes_only_the_remaining_calls() {
    // One batch with four identical calls: the guard trips at index 2.
    let four = Completion {
        message: Message::assistant(
            "",
            (0..4)
                .map(|i| ToolCall {
                    id: format!("c{i}"),
                    name: "echo".into(),
                    arguments: json!({"text": "same"}),
                })
                .collect(),
        ),
        usage: Usage::default(),
        stop: StopReason::ToolUse,
    };
    let provider = Mock::new(vec![four, say("never")]);
    let registry = casper_core::tool::Registry::new().with(Echo);
    let mut agent = Agent::new(provider, registry, AlwaysAllow, "m", "s", ctx());
    let err = agent.run("loop", None).await.unwrap_err();
    assert!(matches!(err, casper_core::AgentError::LoopGuard { .. }));

    let mut results: Vec<String> = Vec::new();
    let mut calls: Vec<String> = Vec::new();
    for msg in agent.history() {
        for call in &msg.tool_calls {
            calls.push(call.id.clone());
        }
        if let Some(id) = &msg.tool_call_id {
            results.push(id.clone());
        }
    }
    for call in &calls {
        assert_eq!(
            results.iter().filter(|r| *r == call).count(),
            1,
            "call {call} does not have exactly one result (calls={calls:?}, results={results:?})"
        );
    }
}
