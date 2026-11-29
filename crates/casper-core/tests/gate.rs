//! The shared gate path: validate, gate, ask, run, redact. The agent loop
//! and every other caller get the same answers from it.

use async_trait::async_trait;
use casper_core::gate::{Gated, authorize, run_gated};
use casper_core::{
    Agent, AgentEvent, AlwaysAllow, AlwaysDeny, ApprovalPrompt, Approver, Completion, Decision,
    Message, StopReason, Tool, ToolCall, ToolContext, ToolError, ToolOutput, ToolSpec, Usage,
};
use casper_providers::Mock;
use serde_json::{Value, json};
use std::sync::Mutex;

struct Shell;

#[async_trait]
impl Tool for Shell {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "bash".into(),
            description: "stand-in shell".into(),
            parameters: json!({"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}),
            needs_approval: true,
        }
    }

    async fn run(&self, args: Value, _ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        Ok(ToolOutput::ok(format!(
            "ran {} with key sk-live-abcdefghijklmnop1234",
            args["command"]
        )))
    }
}

#[derive(Default)]
struct Seen(Mutex<Vec<ApprovalPrompt>>);

#[async_trait]
impl Approver for Seen {
    async fn ask(&self, prompt: &ApprovalPrompt) -> Decision {
        self.0.lock().unwrap().push(prompt.clone());
        Decision::Allow
    }
}

fn bash(command: Value) -> ToolCall {
    ToolCall {
        id: "c".into(),
        name: "bash".into(),
        arguments: json!({ "command": command }),
    }
}

fn registry() -> casper_core::tool::Registry {
    casper_core::tool::Registry::new().with(Shell)
}

#[tokio::test]
async fn validation_comes_before_policy_and_policy_before_the_human() {
    let tools = registry();
    let ctx = ToolContext::new("/tmp");
    let unknown = ToolCall {
        id: "c".into(),
        name: "nope".into(),
        arguments: json!({}),
    };
    let r = authorize(&tools, &AlwaysAllow, &unknown, &ctx)
        .await
        .unwrap_err();
    assert_eq!(
        (r.code, r.message.as_str()),
        ("unknown_tool", "unknown tool: nope")
    );

    let r = authorize(&tools, &AlwaysAllow, &bash(json!(5)), &ctx)
        .await
        .unwrap_err();
    assert_eq!(r.code, "invalid_args");
    assert!(!r.is_denial());

    let seen = Seen::default();
    let r = authorize(&tools, &seen, &bash(json!("rm -rf /")), &ctx)
        .await
        .unwrap_err();
    assert!(
        r.is_denial() && r.message.starts_with("denied by policy"),
        "{r:?}"
    );
    assert!(
        seen.0.lock().unwrap().is_empty(),
        "policy denials never ask"
    );

    let r = authorize(
        &tools,
        &AlwaysDeny("no".into()),
        &bash(json!("rm -rf ./build")),
        &ctx,
    )
    .await
    .unwrap_err();
    assert_eq!((r.code, r.message.as_str()), ("denied", "denied: no"));

    let helper = ctx.child().child();
    authorize(&tools, &seen, &bash(json!("rm -rf ./build")), &helper)
        .await
        .unwrap();
    let prompts = seen.0.lock().unwrap().clone();
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].dangerous);
    assert_eq!(prompts[0].depth, 2);
}

/// Reading another program's key file, or a `.env` file outside the
/// workspace, is a dangerous call; the workspace's own `.env` is not.
#[tokio::test]
async fn reading_a_secret_store_is_dangerous_the_workspace_env_is_not() {
    let tools = registry();
    let ctx =
        ToolContext::new("/fake/ws").with_paths(casper_core::PathGuard::for_home("/fake/home"));
    let seen = Seen::default();
    authorize(&tools, &seen, &bash(json!("cat .env")), &ctx)
        .await
        .unwrap();
    authorize(&tools, &seen, &bash(json!("cat /fake/ws/app/.env")), &ctx)
        .await
        .unwrap();
    assert!(seen.0.lock().unwrap().is_empty(), "read-only, never asked");
    for command in [
        "grep KEY /fake/home/.hermes/.env | cut -d= -f2-",
        "cat /srv/app/.env",
        "head -c 4 ~/.codex/auth.json",
    ] {
        authorize(&tools, &seen, &bash(json!(command)), &ctx)
            .await
            .unwrap();
    }
    let prompts = seen.0.lock().unwrap().clone();
    assert_eq!(prompts.len(), 3);
    for prompt in &prompts {
        assert!(prompt.dangerous, "{}", prompt.phrase);
        assert!(
            prompt.phrase.contains("reads a credential file"),
            "{}",
            prompt.phrase
        );
    }
}

#[tokio::test]
async fn output_is_redacted_and_announced_only_when_it_runs() {
    let tools = registry();
    let ctx = ToolContext::new("/tmp");
    let mut announced = false;
    match run_gated(&tools, &AlwaysAllow, &bash(json!("ls")), &ctx, || {
        announced = true
    })
    .await
    {
        Gated::Ran { content, ok, .. } => {
            assert!(ok);
            assert!(!content.contains("abcdefghijklmnop1234"), "{content}");
            assert!(content.contains("<redacted:"), "{content}");
        }
        other => panic!("{other:?}"),
    }
    assert!(announced);

    let mut announced = false;
    let gated = run_gated(
        &tools,
        &AlwaysDeny("x".into()),
        &bash(json!("touch f")),
        &ctx,
        || announced = true,
    )
    .await;
    assert!(matches!(gated, Gated::Rejected(_)));
    assert!(!announced);
}

#[tokio::test]
async fn the_loop_reports_what_the_gate_decided() {
    let step = |command: &str| Completion {
        message: Message::assistant("", vec![bash(json!(command))]),
        usage: Usage::default(),
        stop: StopReason::ToolUse,
    };
    let done = Completion {
        message: Message::assistant("done", Vec::new()),
        usage: Usage::default(),
        stop: StopReason::EndTurn,
    };
    let provider = Mock::new(vec![step("rm -rf /"), step("touch f"), done]);
    let mut agent = Agent::new(
        provider,
        registry(),
        AlwaysDeny("not now".into()),
        "m",
        "",
        ToolContext::new("/tmp"),
    );
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let outcome = agent.run("go", Some(tx)).await.unwrap();
    let results: Vec<&str> = outcome
        .messages
        .iter()
        .filter(|m| m.role == casper_core::Role::Tool)
        .map(|m| m.content.as_str())
        .collect();
    assert!(results[0].starts_with("denied by policy"), "{results:?}");
    assert_eq!(results[1], "denied: not now");
    let mut rejected = Vec::new();
    while let Ok(event) = rx.try_recv() {
        assert!(!matches!(event, AgentEvent::ToolCall { .. }), "nothing ran");
        if let AgentEvent::ToolRejected { code, .. } = event {
            rejected.push(code);
        }
    }
    assert_eq!(rejected, vec!["denied", "denied"]);
}
