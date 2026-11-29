//! Delegation beyond one level, and several helpers at once.

use async_trait::async_trait;
use casper_core::{
    ApprovalPrompt, Approver, Completion, CompletionRequest, Decision, DeltaSink, Message,
    Provider, ProviderError, Role, StopReason, TaskTool, Tool, ToolCall, ToolContext, ToolError,
    ToolOutput, ToolSpec, Toolbox, Usage,
};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Plays every agent in the tree, deciding from the request alone:
/// - "delegate <rest>": call `task` with <rest> (whether or not offered);
/// - "ask <x>": call `write_note`, which needs approval;
/// - "explode": fail;
/// - anything else: a leaf, which works for a while and reports.
///
/// Once a tool result is in, it relays it. It records what each agent was
/// asked and whether `task` was offered, and how many leaves ran at once.
#[derive(Default)]
struct Puppet {
    seen: Mutex<Vec<(String, bool)>>,
    working: AtomicUsize,
    peak: AtomicUsize,
}

impl Puppet {
    fn seen(&self) -> Vec<(String, bool)> {
        self.seen.lock().unwrap().clone()
    }

    fn peak(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }
}

fn reply(message: Message) -> Completion {
    let stop = if message.tool_calls.is_empty() {
        StopReason::EndTurn
    } else {
        StopReason::ToolUse
    };
    Completion {
        message,
        usage: Usage::default(),
        stop,
    }
}

fn call(name: &str, arguments: Value) -> Message {
    Message::assistant(
        "",
        vec![ToolCall {
            id: format!("call-{name}"),
            name: name.into(),
            arguments,
        }],
    )
}

fn leaf_delay(input: &str) -> Duration {
    match input {
        "slow" => Duration::from_millis(300),
        "medium" => Duration::from_millis(150),
        "fast" => Duration::ZERO,
        _ => Duration::from_millis(50),
    }
}

#[async_trait]
impl Provider for Puppet {
    fn name(&self) -> &str {
        "puppet"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        _sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let input = request
            .messages
            .iter()
            .find(|m| m.role == Role::User)
            .map(|m| m.content.clone())
            .unwrap_or_default();
        if let Some(result) = request.messages.iter().rev().find(|m| m.role == Role::Tool) {
            return Ok(reply(Message::assistant(
                format!("relayed: {}", result.content),
                Vec::new(),
            )));
        }
        let offered = request.tools.iter().any(|t| t.name == "task");
        self.seen.lock().unwrap().push((input.clone(), offered));
        if let Some(rest) = input.strip_prefix("delegate ") {
            return Ok(reply(call("task", json!({ "task": rest }))));
        }
        if let Some(rest) = input.strip_prefix("ask ") {
            return Ok(reply(call("write_note", json!({ "text": rest }))));
        }
        if input == "explode" {
            return Err(ProviderError::Transport {
                provider: "puppet".into(),
                message: "boom".into(),
            });
        }
        let now = self.working.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(leaf_delay(&input)).await;
        self.working.fetch_sub(1, Ordering::SeqCst);
        Ok(reply(Message::assistant(
            format!("leaf report: {input}"),
            Vec::new(),
        )))
    }
}

/// A tool that needs approval.
struct WriteNote;

#[async_trait]
impl Tool for WriteNote {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "write_note".into(),
            description: "write a note".into(),
            parameters: json!({"type": "object"}),
            needs_approval: true,
        }
    }

    async fn run(&self, args: Value, _ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        Ok(ToolOutput::ok(format!("noted {}", args["text"])))
    }
}

/// Allows everything, recording prompts and how many were open at once.
#[derive(Default)]
struct Human {
    prompts: Mutex<Vec<ApprovalPrompt>>,
    open: AtomicUsize,
    most_open: AtomicUsize,
}

#[async_trait]
impl Approver for Human {
    async fn ask(&self, prompt: &ApprovalPrompt) -> Decision {
        let now = self.open.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_open.fetch_max(now, Ordering::SeqCst);
        self.prompts.lock().unwrap().push(prompt.clone());
        tokio::time::sleep(Duration::from_millis(40)).await;
        self.open.fetch_sub(1, Ordering::SeqCst);
        Decision::Allow
    }
}

fn base() -> Arc<dyn Toolbox> {
    Arc::new(casper_core::tool::Registry::new().with(WriteNote))
}

fn ctx(depth: u8) -> ToolContext {
    let mut ctx = ToolContext::new("/tmp");
    ctx.depth = depth;
    ctx
}

fn task_tool(puppet: &Arc<Puppet>, human: &Arc<Human>) -> TaskTool {
    TaskTool::new(puppet.clone(), base(), human.clone(), "m", "system")
}

#[tokio::test]
async fn at_depth_one_helpers_get_no_task_tool_and_the_tool_refuses() {
    let (puppet, human) = (Arc::new(Puppet::default()), Arc::new(Human::default()));
    let tool = task_tool(&puppet, &human);
    assert_eq!(tool.max_depth(), 1);

    let out = tool
        .run(json!({"task": "delegate deeper"}), &ctx(0))
        .await
        .unwrap();
    // The helper was not offered `task`; calling it anyway is an unknown tool.
    assert_eq!(puppet.seen(), vec![("delegate deeper".to_string(), false)]);
    assert!(
        out.content.contains("unknown tool: task"),
        "{}",
        out.content
    );

    let err = tool
        .run(json!({"task": "anything"}), &ctx(1))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("depth"), "{err}");
}

#[tokio::test]
async fn at_depth_two_helpers_delegate_once_more_and_no_further() {
    let (puppet, human) = (Arc::new(Puppet::default()), Arc::new(Human::default()));
    let tool = task_tool(&puppet, &human).with_max_depth(2);

    let out = tool
        .run(json!({"task": "delegate delegate delegate leaf"}), &ctx(0))
        .await
        .unwrap();
    assert_eq!(
        puppet.seen(),
        vec![
            ("delegate delegate delegate leaf".to_string(), true),
            ("delegate delegate leaf".to_string(), false),
        ],
        "depth 1 is offered task, depth 2 is not"
    );
    assert!(
        out.content.contains("unknown tool: task"),
        "{}",
        out.content
    );

    // The helper's own `task` call went through the shared approver, marked
    // with its depth.
    let prompts = human.prompts.lock().unwrap().clone();
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert_eq!((prompts[0].tool.as_str(), prompts[0].depth), ("task", 1));

    // The tool's own guard, independent of the toolbox.
    assert!(tool.run(json!({"task": "leaf"}), &ctx(2)).await.is_err());
    let ok = tool.run(json!({"task": "leaf"}), &ctx(1)).await.unwrap();
    assert!(ok.content.contains("leaf report: leaf"), "{}", ok.content);
}

#[tokio::test]
async fn the_depth_is_capped() {
    let (puppet, human) = (Arc::new(Puppet::default()), Arc::new(Human::default()));
    assert_eq!(task_tool(&puppet, &human).with_max_depth(9).max_depth(), 3);
    assert_eq!(task_tool(&puppet, &human).with_max_depth(0).max_depth(), 1);
}

#[tokio::test]
async fn parallel_tasks_come_back_in_the_order_given() {
    let (puppet, human) = (Arc::new(Puppet::default()), Arc::new(Human::default()));
    let tool = task_tool(&puppet, &human);
    let out = tool
        .run(
            json!({"tasks": [{"task": "slow"}, {"task": "medium"}, {"task": "fast"}]}),
            &ctx(0),
        )
        .await
        .unwrap();
    assert!(!out.is_error);
    let at = |needle: &str| {
        out.content
            .find(needle)
            .unwrap_or_else(|| panic!("{needle} missing: {}", out.content))
    };
    assert!(at("[1/3] slow") < at("leaf report: slow"));
    assert!(at("leaf report: slow") < at("[2/3] medium"));
    assert!(at("leaf report: medium") < at("[3/3] fast"));
    assert!(at("leaf report: fast") > at("leaf report: medium"));
    assert!(puppet.peak() >= 2, "the helpers ran one after another");
}

#[tokio::test]
async fn no_more_than_the_cap_run_at_once() {
    let (puppet, human) = (Arc::new(Puppet::default()), Arc::new(Human::default()));
    let tool = task_tool(&puppet, &human).with_max_concurrency(2);
    let tasks: Vec<Value> = (1..=6).map(|i| json!({"task": format!("t{i}")})).collect();
    let out = tool.run(json!({ "tasks": tasks }), &ctx(0)).await.unwrap();
    assert_eq!(puppet.peak(), 2);
    let mut last = 0;
    for i in 1..=6 {
        let pos = out.content.find(&format!("leaf report: t{i}")).unwrap();
        assert!(pos > last, "out of order: {}", out.content);
        last = pos;
    }
    assert!(out.content.starts_with("6 helper reports (6 ok, 0 failed)"));
}

#[tokio::test]
async fn parallel_helpers_put_one_question_at_a_time_to_the_human() {
    let (puppet, human) = (Arc::new(Puppet::default()), Arc::new(Human::default()));
    let tool = task_tool(&puppet, &human);
    let out = tool
        .run(
            json!({"tasks": [{"task": "ask a"}, {"task": "ask b"}, {"task": "ask c"}]}),
            &ctx(0),
        )
        .await
        .unwrap();
    assert!(!out.is_error, "{}", out.content);
    let prompts = human.prompts.lock().unwrap().clone();
    assert_eq!(prompts.len(), 3);
    assert!(
        prompts
            .iter()
            .all(|p| p.tool == "write_note" && p.depth == 1)
    );
    assert_eq!(human.most_open.load(Ordering::SeqCst), 1);
    assert_eq!(out.content.matches("relayed: noted").count(), 3);
}

#[tokio::test]
async fn a_failed_helper_is_reported_in_its_place() {
    let (puppet, human) = (Arc::new(Puppet::default()), Arc::new(Human::default()));
    let tool = task_tool(&puppet, &human);
    let out = tool
        .run(
            json!({"tasks": [{"task": "fast"}, {"task": "explode"}, {"task": "fast", "context": "same again"}]}),
            &ctx(0),
        )
        .await
        .unwrap();
    assert!(!out.is_error);
    assert!(out.content.contains("(2 ok, 1 failed)"), "{}", out.content);
    let failed = out.content.find("failed: helper failed").unwrap();
    assert!(out.content.find("[2/3]").unwrap() < failed);
    assert!(failed < out.content.find("[3/3]").unwrap());
    // The context reaches the helper with its task.
    assert!(
        puppet
            .seen()
            .iter()
            .any(|(input, _)| input.contains("Context:\nsame again"))
    );

    let all_failed = tool
        .run(json!({"tasks": [{"task": "explode"}]}), &ctx(0))
        .await
        .unwrap();
    assert!(all_failed.is_error);
}

#[tokio::test]
async fn the_batch_shape_is_checked() {
    let (puppet, human) = (Arc::new(Puppet::default()), Arc::new(Human::default()));
    let tool = task_tool(&puppet, &human);
    let both = tool
        .run(json!({"task": "a", "tasks": [{"task": "b"}]}), &ctx(0))
        .await;
    assert!(
        matches!(both, Err(ToolError::InvalidArgs { .. })),
        "{both:?}"
    );
    let many: Vec<Value> = (0..33).map(|i| json!({"task": format!("t{i}")})).collect();
    let err = tool
        .run(json!({ "tasks": many }), &ctx(0))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("too many tasks"), "{err}");
    let err = tool
        .run(json!({"tasks": [{"task": "  "}]}), &ctx(0))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("tasks[0]"), "{err}");
    assert!(tool.run(json!({}), &ctx(0)).await.is_err());
    // An empty batch next to a single task is the single form.
    let single = tool
        .run(json!({"task": "fast", "tasks": []}), &ctx(0))
        .await
        .unwrap();
    assert!(
        single.content.starts_with("helper report"),
        "{}",
        single.content
    );
    assert!(puppet.seen().iter().all(|(input, _)| input != "b"));

    // The published schema validates both forms and the old one.
    let schema = tool.spec().parameters;
    for args in [
        json!({"task": "x"}),
        json!({"task": "x", "max_turns": 3}),
        json!({"tasks": [{"task": "x", "context": "y", "max_turns": 2}]}),
    ] {
        casper_core::schema::validate(&args, &schema).unwrap();
    }
}

#[tokio::test]
async fn helpers_do_not_see_hidden_tools() {
    let (puppet, human) = (Arc::new(Puppet::default()), Arc::new(Human::default()));
    let hidden: Arc<dyn Toolbox> = Arc::new(casper_core::Without::new(base(), ["write_note"]));
    assert!(hidden.specs().is_empty());
    assert!(hidden.spec_for("write_note").is_none());
    let tool = TaskTool::new(puppet.clone(), hidden, human.clone(), "m", "s");
    let out = tool.run(json!({"task": "ask x"}), &ctx(0)).await.unwrap();
    assert!(
        out.content.contains("unknown tool: write_note"),
        "{}",
        out.content
    );
    assert!(human.prompts.lock().unwrap().is_empty());
}
