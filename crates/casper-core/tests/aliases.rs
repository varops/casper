//! Other agents' tool names reach Casper's tools through the shared gate:
//! same policy, same human, same result; the model is offered only Casper's
//! names.

use async_trait::async_trait;
use casper_core::gate::{Gated, resolve, run_gated};
use casper_core::{
    ApprovalPrompt, Approver, Decision, Tool, ToolCall, ToolContext, ToolError, ToolOutput,
    ToolSpec, Toolbox,
};
use serde_json::{Value, json};
use std::sync::Mutex;

/// A tool that echoes its name and arguments.
struct Echo {
    name: String,
    schema: Value,
    approval: bool,
}

#[async_trait]
impl Tool for Echo {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: self.name.clone(),
            description: "echo".into(),
            parameters: self.schema.clone(),
            needs_approval: self.approval,
        }
    }

    async fn run(&self, args: Value, _ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        Ok(ToolOutput::ok(format!("{} {}", self.name, args)))
    }
}

fn echo(name: &str, schema: Value, approval: bool) -> Echo {
    Echo {
        name: name.into(),
        schema,
        approval,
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

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: "c".into(),
        name: name.into(),
        arguments,
    }
}

fn tools() -> casper_core::tool::Registry {
    casper_core::tool::Registry::new()
        .with(echo(
            "bash",
            json!({"type":"object","properties":{"command":{"type":"string"},"watch":{"type":"array"}},"required":["command"],"additionalProperties":false}),
            true,
        ))
        .with(echo(
            "task",
            json!({"type":"object","properties":{"task":{"type":"string"},"tools":{"type":"array"}},"additionalProperties":false}),
            false,
        ))
        .with(echo(
            "mcp_github_create_issue",
            json!({"type":"object","properties":{"title":{"type":"string"}}}),
            true,
        ))
        .with(echo(
            // How a name past 64 characters is registered: cut, plus a hash.
            &format!("mcp_{}_{}_0a1b2c3d", "x".repeat(30), "y".repeat(20)),
            json!({"type":"object","properties":{}}),
            true,
        ))
}

#[tokio::test]
async fn calls_under_other_names_run_caspers_tool_through_the_same_gate() {
    let tools = tools();
    let ctx = ToolContext::new("/tmp");
    let seen = Seen::default();

    // `terminal` is bash: a read-only command runs without a question.
    let Gated::Ran { content, ok, .. } = run_gated(
        &tools,
        &seen,
        &call(
            "terminal",
            json!({"command": "ls", "watch_patterns": ["x"]}),
        ),
        &ctx,
        || {},
    )
    .await
    else {
        panic!("terminal runs as bash")
    };
    assert!(ok, "{content}");
    assert!(content.starts_with("bash "), "{content}");
    assert!(content.contains("\"watch\""), "renamed: {content}");
    assert!(seen.0.lock().unwrap().is_empty());

    // A deny-tier command stays refused under the other name.
    let refused = run_gated(
        &tools,
        &seen,
        &call("terminal", json!({"command": "mkfs.ext4 /dev/sda"})),
        &ctx,
        || {},
    )
    .await;
    assert!(matches!(refused, Gated::Rejected(r) if r.is_denial()));

    // An ask-tier command asks, as bash.
    let _ = run_gated(
        &tools,
        &seen,
        &call("terminal", json!({"command": "touch x"})),
        &ctx,
        || {},
    )
    .await;
    assert_eq!(seen.0.lock().unwrap()[0].tool, "bash");

    // delegate_task is task, with `goal` read as `task`.
    let Gated::Ran { content, .. } = run_gated(
        &tools,
        &seen,
        &call(
            "delegate_task",
            json!({"goal": "look", "toolsets": ["web"]}),
        ),
        &ctx,
        || {},
    )
    .await
    else {
        panic!("delegate_task runs as task")
    };
    assert!(content.contains("\"task\":\"look\""), "{content}");

    // MCP tools under the double-underscore form, short and long.
    let short = call("mcp__github__create_issue", json!({}));
    assert_eq!(resolve(&tools, &short).name, "mcp_github_create_issue");
    let long = call(
        &format!("mcp__{}__{}", "x".repeat(30), "y".repeat(30)),
        json!({}),
    );
    let resolved = resolve(&tools, &long);
    assert_eq!(resolved.name.len(), 64, "{}", resolved.name);
    assert!(resolved.name.ends_with("_0a1b2c3d"));
}

#[tokio::test]
async fn aliases_never_reach_a_tool_that_is_not_offered() {
    let tools = tools();
    let ctx = ToolContext::new("/tmp");
    // web_extract → web_fetch, which this toolbox does not have.
    let r = run_gated(
        &tools,
        &casper_core::AlwaysAllow,
        &call("web_extract", json!({"urls": ["https://x"]})),
        &ctx,
        || {},
    )
    .await;
    assert!(matches!(r, Gated::Rejected(r) if r.code == "unknown_tool"));
    // The model is offered Casper's names only.
    let names: Vec<String> = tools.specs().into_iter().map(|s| s.name).collect();
    assert!(
        !names
            .iter()
            .any(|n| n == "terminal" || n == "delegate_task")
    );
    // A tool really registered under an alias keeps its call.
    let own = casper_core::tool::Registry::new().with(echo(
        "terminal",
        json!({"type":"object","properties":{}}),
        false,
    ));
    let own_call = call("terminal", json!({}));
    assert_eq!(resolve(&own, &own_call).name, "terminal");
    // A bad argument names both.
    let r = run_gated(
        &tools,
        &casper_core::AlwaysAllow,
        &call("terminal", json!({"cmd": "ls"})),
        &ctx,
        || {},
    )
    .await;
    let Gated::Rejected(r) = r else {
        panic!("invalid")
    };
    assert!(
        r.message.contains("bash (called as terminal)"),
        "{}",
        r.message
    );
}
