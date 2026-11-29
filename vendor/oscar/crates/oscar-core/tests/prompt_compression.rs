use async_trait::async_trait;
use oscar_core::{
    Agent, AlwaysAllow, Completion, CompletionRequest, CompressionPolicy, DeltaSink, Message,
    Provider, ProviderError, Role, StopReason, SystemPrompt, ToolContext, Usage, compress,
    estimate_chars,
};
use std::sync::{Arc, Mutex};

#[test]
fn tiers_render_in_fixed_order_and_skip_empty() {
    let p = SystemPrompt::new("STABLE", "CONTEXT", "VOLATILE");
    assert_eq!(p.render(), "STABLE\n\nCONTEXT\n\nVOLATILE");

    let sparse = SystemPrompt::new("STABLE", "", "VOLATILE");
    assert_eq!(sparse.render(), "STABLE\n\nVOLATILE");

    let empty = SystemPrompt::default();
    assert_eq!(empty.render(), "");
}

#[test]
fn identical_state_renders_identically() {
    let build = || SystemPrompt::new("id", "ws=/tmp/x", "today=2026-11-22");
    let a = build();
    let b = build();
    assert_eq!(a.render(), b.render());
    assert_eq!(a.fingerprint(), b.fingerprint());
}

#[test]
fn volatile_churn_keeps_the_cacheable_prefix() {
    let morning = SystemPrompt::new("id", "ws=/tmp/x", "today=2026-11-22 09:00");
    let evening = SystemPrompt::new("id", "ws=/tmp/x", "today=2026-11-22 21:00");
    assert!(morning.same_prefix(&evening));
    assert_ne!(morning.render(), evening.render());
    assert_ne!(morning.fingerprint(), evening.fingerprint());
}

fn big_history() -> Vec<Message> {
    let mut h = vec![Message::system("sys"), Message::user("start")];
    for i in 0..97 {
        h.push(Message::assistant(format!("step {i}"), Vec::new()));
        h.push(Message::tool_result(
            format!("c{i}"),
            "x".repeat(2000), // large tool output, the thing to elide
        ));
    }
    for i in 0..5 {
        h.push(Message::user(format!("final-{i}")));
    }
    h
}

#[test]
fn compression_keeps_head_and_tail() {
    let history = big_history();
    let before = estimate_chars(&history);
    let policy = CompressionPolicy {
        keep_head: 2,
        keep_tail: 6,
        budget_chars: 4_000,
        ..CompressionPolicy::default()
    };
    let out = compress(&history, &policy);

    assert!(out.summarized || out.elided_tool_outputs > 0);
    assert!(out.messages.len() < history.len());
    assert!(estimate_chars(&out.messages) < before / 4);

    assert_eq!(out.messages[0].content, "sys");
    assert_eq!(out.messages[1].content, "start");
    let tail = &history[history.len() - 5..];
    let out_tail = &out.messages[out.messages.len() - 5..];
    for (a, b) in tail.iter().zip(out_tail.iter()) {
        assert_eq!(a.content, b.content, "tail message changed");
    }
    assert!(
        out.messages
            .iter()
            .any(|m| m.content.contains("context compressed")),
        "expected a compression marker"
    );
}

#[test]
fn small_history_is_untouched() {
    let history = vec![Message::system("s"), Message::user("hi")];
    let out = compress(&history, &CompressionPolicy::default());
    assert_eq!(out.messages.len(), history.len());
    assert!(!out.summarized);
    assert_eq!(out.elided_tool_outputs, 0);
}

#[test]
fn tool_outputs_are_elided_before_messages_are_dropped() {
    let mut history = vec![Message::system("s")];
    for i in 0..10 {
        history.push(Message::user(format!("q{i}")));
        history.push(Message::tool_result(format!("c{i}"), "y".repeat(3000)));
    }
    history.push(Message::user("tail"));
    let policy = CompressionPolicy {
        keep_head: 1,
        keep_tail: 1,
        budget_chars: 20_000,
        ..CompressionPolicy::default()
    };
    let out = compress(&history, &policy);
    assert!(out.elided_tool_outputs > 0);
    assert!(!out.summarized, "elision alone should be enough here");
}

struct Capture {
    seen: Arc<Mutex<Vec<usize>>>,
}

#[async_trait]
impl Provider for Capture {
    fn name(&self) -> &str {
        "capture"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        _sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        self.seen.lock().unwrap().push(request.messages.len());
        Ok(Completion {
            message: Message::assistant("ok", Vec::new()),
            usage: Usage::default(),
            stop: StopReason::EndTurn,
        })
    }
}

#[tokio::test]
async fn agent_compresses_what_the_model_sees() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let provider = Capture { seen: seen.clone() };
    let mut agent = Agent::new(
        provider,
        oscar_core::tool::Registry::new(),
        AlwaysAllow,
        "m",
        "s",
        ToolContext::new(std::env::current_dir().unwrap()),
    )
    .with_compression(CompressionPolicy {
        keep_head: 2,
        keep_tail: 6,
        budget_chars: 4_000,
        ..CompressionPolicy::default()
    });

    agent.set_history(big_history());
    let outcome = agent.run("go", None).await.unwrap();

    let counts = seen.lock().unwrap();
    assert!(!counts.is_empty(), "provider was never called");
    let count = counts[0];
    assert!(
        count < 150,
        "model saw {count} messages; compression did not apply"
    );
    assert_eq!(outcome.messages.last().unwrap().role, Role::Assistant);
}

#[test]
fn compression_never_splits_a_tool_call_from_its_result() {
    use oscar_core::{ToolCall, Usage};

    let mut history = vec![Message::system("s"), Message::user("start")];
    for i in 0..40 {
        history.push(Message::assistant(
            format!("step {i}"),
            vec![ToolCall {
                id: format!("c{i}"),
                name: "read_file".into(),
                arguments: serde_json::json!({"path": "x"}),
            }],
        ));
        history.push(Message::tool_result(format!("c{i}"), "y".repeat(3000)));
    }
    for i in 0..5 {
        history.push(Message::user(format!("tail-{i}")));
    }

    let policy = CompressionPolicy {
        keep_head: 2,
        keep_tail: 6,
        budget_chars: 4_000,
        ..CompressionPolicy::default()
    };
    let out = compress(&history, &policy);
    let msgs = out.messages;

    // Every tool result must still follow the assistant message that asked for it.
    let mut pending: Vec<String> = Vec::new();
    for m in &msgs {
        assert!(
            !(m.role == Role::Tool && pending.is_empty()),
            "tool result with no preceding call: {:?}",
            m.tool_call_id
        );
        for call in &m.tool_calls {
            pending.push(call.id.clone());
        }
        if m.role == Role::Tool
            && let Some(id) = &m.tool_call_id
        {
            pending.retain(|p| p != id);
        }
    }
    assert!(
        pending.is_empty(),
        "dangling tool calls after compression: {pending:?}"
    );

    // Usage import keeps the type referenced in this test module.
    let _ = Usage::default();
}

#[test]
fn assembled_prompt_is_stable_for_unchanged_state() {
    use oscar_core::identity::{ContextFile, workspace_context};

    let ws = oscar_testkit::TempDir::new("prompt");
    std::fs::write(ws.join("AGENTS.md"), "run cargo test\n").unwrap();
    let files = workspace_context(&ws);

    let build = |date: &str| {
        oscar_core::prompt::assemble(
            "You are Oscar.",
            &ws,
            &oscar_core::Reach::Workspace,
            &files,
            "1. deploys use ./ship.sh",
            "- demo: Demonstrate a skill.",
            date,
        )
    };

    let a = build("2026-11-22");
    let b = build("2026-11-22");
    assert_eq!(a.render(), b.render(), "same state must render identically");
    assert!(a.render().contains("run cargo test"));
    assert!(
        a.render().contains("mounted at /work") && a.render().contains("no network"),
        "the model is told what the shell sandbox looks like"
    );

    assert!(
        a.context.contains("Never print secrets") && a.context.contains("`vision_analyze`"),
        "the secret and helper rules are in the cached context tier"
    );
    // No "I'll keep an eye on it" with nothing scheduled.
    assert!(
        a.context
            .contains("never say you will keep an eye on something")
            && a.context.contains("the `cronjob` tool"),
        "{}",
        a.context
    );

    let c = build("2026-11-23");
    assert!(a.same_prefix(&c), "date belongs in the volatile tier");

    let other = oscar_testkit::TempDir::new("prompt2");
    let d = oscar_core::prompt::assemble(
        "You are Oscar.",
        &other,
        &oscar_core::Reach::Workspace,
        &[],
        "",
        "",
        "2026-11-22",
    );
    let host = oscar_core::prompt::assemble(
        "You are Oscar.",
        &other,
        &oscar_core::Reach::Host {
            protected: vec![],
            readable: vec![],
        },
        &[],
        "",
        "",
        "2026-11-22",
    );
    assert!(host.render().contains("run on this machine") && !host.render().contains("/work"));
    assert!(!a.same_prefix(&d), "workspace belongs in the context tier");

    let _ = ContextFile {
        label: String::new(),
        path: ws.to_path_buf(),
        text: String::new(),
        truncated: false,
    };
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&other);
}
