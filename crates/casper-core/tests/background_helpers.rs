//! Helpers in the background: `task` with `background: true`, the board that
//! tracks them, the `helpers` tool, reports to the model, steer and stop.
//! The model is a slow fake that decides from the request alone.

use async_trait::async_trait;
use casper_core::background::{HelperBoard, HelperEventKind, HelperState, WithHelperReports};
use casper_core::{
    ApprovalPrompt, Approver, Completion, CompletionRequest, Decision, DeltaSink, HelpersTool,
    Message, Provider, ProviderError, Role, StopReason, TaskTool, Tool, ToolCall, ToolContext,
    ToolError, ToolOutput, ToolSpec, Toolbox, Usage,
};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const STEER_MARK: &str = "[A message from the user arrived";

/// Plays every helper, from its task (the first user message):
/// - `slow <ms> <words>`: waits, then reports `<words>`;
/// - `tool <ms>`: calls `slow_tool` for that long, then reports, quoting a
///   steer it was given meanwhile;
/// - `ask <x>`: calls `write_note` (needs approval), then reports;
/// - a steer as the newest message (a follow-up): reports that it followed it.
struct Script;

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

fn steer_text(message: &Message) -> Option<String> {
    message.content.find(STEER_MARK).map(|at| {
        message.content[at..]
            .lines()
            .last()
            .unwrap_or("")
            .to_string()
    })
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
        let users: Vec<&Message> = request
            .messages
            .iter()
            .filter(|m| m.role == Role::User)
            .collect();
        let task = users.first().map(|m| m.content.clone()).unwrap_or_default();
        let last = request.messages.last().cloned();
        // A follow-up for a steer its turn never took.
        if users.len() > 1
            && let Some(last) = &last
            && last.role == Role::User
            && let Some(text) = steer_text(last)
            && !request.messages.iter().any(|m| m.role == Role::Tool)
        {
            return Ok(reply(Message::assistant(
                format!("followed: {text}"),
                Vec::new(),
            )));
        }
        let tool_ran = request.messages.iter().any(|m| m.role == Role::Tool);
        let mut words = task.split_whitespace();
        match words.next() {
            Some("slow") => {
                let ms: u64 = words.next().and_then(|w| w.parse().ok()).unwrap_or(100);
                let rest: Vec<&str> = words.collect();
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Ok(reply(Message::assistant(rest.join(" "), Vec::new())))
            }
            Some("tool") if !tool_ran => {
                let ms: u64 = words.next().and_then(|w| w.parse().ok()).unwrap_or(100);
                Ok(reply(call("slow_tool", json!({ "ms": ms }))))
            }
            Some("tool") => {
                let steered = request.messages.iter().find_map(steer_text);
                Ok(reply(Message::assistant(
                    match steered {
                        Some(text) => format!("tool done, steered: {text}"),
                        None => "tool done".to_string(),
                    },
                    Vec::new(),
                )))
            }
            Some("ask") if !tool_ran => Ok(reply(call("write_note", json!({ "text": "x" })))),
            Some("ask") => Ok(reply(Message::assistant("noted", Vec::new()))),
            _ => Ok(reply(Message::assistant(
                format!("did: {task}"),
                Vec::new(),
            ))),
        }
    }
}

/// Sleeps for `ms` milliseconds.
struct SlowTool;

#[async_trait]
impl Tool for SlowTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "slow_tool".into(),
            description: "takes a while".into(),
            parameters: json!({"type": "object"}),
            needs_approval: false,
        }
    }

    async fn run(&self, args: Value, _ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let ms = args["ms"].as_u64().unwrap_or(100);
        tokio::time::sleep(Duration::from_millis(ms)).await;
        Ok(ToolOutput::ok("slept"))
    }
}

/// Needs approval.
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

    async fn run(&self, _args: Value, _ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        Ok(ToolOutput::ok("noted"))
    }
}

/// Allows everything, slowly, counting how many questions were open at once.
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
        tokio::time::sleep(Duration::from_millis(80)).await;
        self.open.fetch_sub(1, Ordering::SeqCst);
        Decision::Allow
    }
}

fn tools() -> Arc<dyn Toolbox> {
    Arc::new(
        casper_core::tool::Registry::new()
            .with(SlowTool)
            .with(WriteNote),
    )
}

fn ctx() -> ToolContext {
    ToolContext::new("/tmp")
}

fn task_tool(board: &Arc<HelperBoard>, approver: Arc<dyn Approver>) -> TaskTool {
    TaskTool::new(Arc::new(Script), tools(), approver, "fake-model", "system")
        .with_board(board.clone(), "conv")
}

fn yes() -> Arc<dyn Approver> {
    Arc::new(casper_core::AlwaysAllow)
}

/// Wait until `check` holds (at most two seconds).
async fn until(check: impl Fn() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "timed out waiting"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_background_helper_returns_at_once_and_reports_when_done() {
    let board = HelperBoard::new();
    board.open("conv");
    let mut events = board.subscribe();
    let tool = task_tool(&board, yes());
    let started = Instant::now();
    let out = tool
        .run(
            json!({"task": "slow 300 found three bugs", "background": true}),
            &ctx(),
        )
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "the call returns at once"
    );
    assert!(out.content.contains("h1 — slow 300"), "{}", out.content);
    let helper = board.find("conv", "h1").unwrap();
    assert_eq!(helper.state(), HelperState::Running);
    assert!(helper.background);
    assert!(!board.has_pending("conv"), "nothing to report yet");

    assert!(helper.wait(Duration::from_secs(2)).await);
    assert_eq!(helper.state(), HelperState::Finished);
    assert!(board.has_pending("conv"));
    let reports = board.take_for_model("conv");
    assert_eq!(reports.len(), 1);
    assert!(reports[0].contains("Background helper h1"), "{reports:?}");
    assert!(reports[0].contains("found three bugs"), "{reports:?}");
    assert!(board.take_for_model("conv").is_empty(), "given once");

    let first = events.recv().await.unwrap();
    assert_eq!(first.kind, HelperEventKind::Started);
    let second = events.recv().await.unwrap();
    assert!(matches!(second.kind, HelperEventKind::Finished { .. }));
    assert!(second.notice().starts_with("◆ helper h1 finished after"));
}

#[tokio::test]
async fn background_is_offered_only_to_an_open_conversation_and_the_main_agent() {
    let board = HelperBoard::new();
    let tool = task_tool(&board, yes());
    let offered = |tool: &TaskTool| tool.spec().parameters["properties"]["background"].is_object();
    assert!(!offered(&tool), "a conversation the board has not opened");
    let err = tool
        .run(json!({"task": "slow 10 x", "background": true}), &ctx())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("only in a chat"), "{err}");

    board.open("conv");
    assert!(offered(&tool));
    assert!(tool.spec().description.contains("helpers"));
    let tool = tool.with_max_depth(2);
    let mut deeper = ctx();
    deeper.depth = 1;
    let err = tool
        .run(json!({"task": "slow 10 x", "background": true}), &deeper)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("only the main agent"), "{err}");
}

#[tokio::test]
async fn at_most_max_background_helpers_run_at_once() {
    let board = HelperBoard::new();
    board.open("conv");
    let tool = task_tool(&board, yes()).with_max_background(2);
    tool.run(
        json!({"tasks": [{"task": "slow 400 a"}, {"task": "slow 400 b"}], "background": true}),
        &ctx(),
    )
    .await
    .unwrap();
    assert_eq!(board.running_background("conv"), 2);
    let err = tool
        .run(json!({"task": "slow 10 c", "background": true}), &ctx())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("at most 2"), "{err}");
    // Once they are done there is room again.
    for id in ["h1", "h2"] {
        assert!(
            board
                .find("conv", id)
                .unwrap()
                .wait(Duration::from_secs(2))
                .await
        );
    }
    tool.run(json!({"task": "slow 10 c", "background": true}), &ctx())
        .await
        .unwrap();
}

#[tokio::test]
async fn the_next_tool_result_carries_the_report() {
    let board = HelperBoard::new();
    board.open("conv");
    let tool = task_tool(&board, yes());
    tool.run(
        json!({"task": "slow 50 all green", "background": true}),
        &ctx(),
    )
    .await
    .unwrap();
    let helper = board.find("conv", "h1").unwrap();
    helper.wait(Duration::from_secs(2)).await;
    let wrapped = WithHelperReports::new(tools(), board.clone(), "conv");
    let out = wrapped
        .execute(
            &ToolCall {
                id: "c1".into(),
                name: "slow_tool".into(),
                arguments: json!({"ms": 1}),
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert!(out.content.starts_with("slept"), "{}", out.content);
    assert!(
        out.content
            .contains("[Background helper report — not from the user]"),
        "{}",
        out.content
    );
    assert!(out.content.contains("all green"), "{}", out.content);
    assert!(!board.has_pending("conv"));
}

#[tokio::test]
async fn the_helpers_tool_lists_waits_for_and_returns_a_report() {
    let board = HelperBoard::new();
    board.open("conv");
    let tool = task_tool(&board, yes());
    let helpers = HelpersTool::new(board.clone(), "conv");
    let empty = helpers
        .run(json!({"action": "list"}), &ctx())
        .await
        .unwrap();
    assert!(empty.content.contains("No helpers"));
    tool.run(
        json!({"task": "slow 250 the answer", "background": true}),
        &ctx(),
    )
    .await
    .unwrap();
    let list = helpers
        .run(json!({"action": "list"}), &ctx())
        .await
        .unwrap();
    assert!(list.content.contains("h1 · running"), "{}", list.content);
    assert!(list.content.contains("fake-model"), "{}", list.content);
    let early = helpers
        .run(json!({"action": "result", "id": "h1"}), &ctx())
        .await
        .unwrap();
    assert!(early.content.contains("still running"), "{}", early.content);
    let waited = helpers
        .run(json!({"action": "wait", "id": "h1", "timeout": 5}), &ctx())
        .await
        .unwrap();
    assert!(waited.content.contains("the answer"), "{}", waited.content);
    assert!(
        !board.has_pending("conv"),
        "the model has the result: no second report"
    );
    let status = helpers
        .run(json!({"action": "status", "id": "1"}), &ctx())
        .await
        .unwrap();
    assert!(
        status.content.contains("finished after"),
        "{}",
        status.content
    );
    assert!(
        status.content.contains("Recent activity"),
        "{}",
        status.content
    );
    let missing = helpers
        .run(json!({"action": "status", "id": "h9"}), &ctx())
        .await
        .unwrap();
    assert!(missing.is_error);
    // Another conversation sees nothing of it.
    let other = HelpersTool::new(board.clone(), "elsewhere");
    let none = other
        .run(json!({"action": "status", "id": "h1"}), &ctx())
        .await
        .unwrap();
    assert!(none.is_error);
}

#[tokio::test]
async fn a_steer_joins_after_the_next_tool_result() {
    let board = HelperBoard::new();
    board.open("conv");
    let tool = task_tool(&board, yes());
    tool.run(json!({"task": "tool 300", "background": true}), &ctx())
        .await
        .unwrap();
    let helper = board.find("conv", "h1").unwrap();
    // Wait until its tool runs, then steer.
    until(|| helper.activity(10).iter().any(|l| l.contains("slow_tool"))).await;
    let reply = board.steer("conv", "h1", "use the blue one").unwrap();
    assert!(reply.contains("after its next tool result"));
    assert!(helper.wait(Duration::from_secs(2)).await);
    let report = helper.report().unwrap();
    assert!(
        report.contains("tool done, steered: use the blue one"),
        "{report}"
    );
}

#[tokio::test]
async fn a_steer_its_turn_never_took_runs_as_a_follow_up() {
    let board = HelperBoard::new();
    board.open("conv");
    let tool = task_tool(&board, yes());
    tool.run(
        json!({"task": "slow 300 plain", "background": true}),
        &ctx(),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    board.steer("conv", "h1", "also check the docs").unwrap();
    let helper = board.find("conv", "h1").unwrap();
    assert!(helper.wait(Duration::from_secs(2)).await);
    let report = helper.report().unwrap();
    assert!(report.contains("followed: also check the docs"), "{report}");
}

#[tokio::test]
async fn a_stopped_helper_ends_quickly_and_says_so() {
    let board = HelperBoard::new();
    board.open("conv");
    let mut events = board.subscribe();
    let tool = task_tool(&board, yes());
    tool.run(json!({"task": "tool 5000", "background": true}), &ctx())
        .await
        .unwrap();
    let helper = board.find("conv", "h1").unwrap();
    until(|| helper.activity(10).iter().any(|l| l.contains("slow_tool"))).await;
    let started = Instant::now();
    board.stop("conv", "h1").unwrap();
    assert!(helper.wait(Duration::from_secs(2)).await);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(helper.state(), HelperState::Stopped);
    let reports = board.take_for_model("conv");
    assert!(
        reports[0].contains("was stopped by the user"),
        "{reports:?}"
    );
    assert!(
        reports[0].contains("slow_tool"),
        "its last steps: {reports:?}"
    );
    assert!(board.stop("conv", "h1").is_err(), "already stopped");
    assert!(board.steer("conv", "h1", "more").is_err());
    let _started = events.recv().await.unwrap();
    assert!(matches!(
        events.recv().await.unwrap().kind,
        HelperEventKind::Stopped { .. }
    ));
}

#[tokio::test]
async fn questions_from_several_background_helpers_come_one_at_a_time() {
    let board = HelperBoard::new();
    board.open("conv");
    let human = Arc::new(Human::default());
    // As the surfaces do: every approver of the conversation takes turns.
    let approver = board.one_at_a_time("conv", human.clone());
    let main_agent = board.one_at_a_time("conv", human.clone());
    let tool = task_tool(&board, approver);
    tool.run(
        json!({"tasks": [{"task": "ask a"}, {"task": "ask b"}, {"task": "ask c"}], "background": true}),
        &ctx(),
    )
    .await
    .unwrap();
    // The conversation itself asks meanwhile too.
    let prompt = ApprovalPrompt {
        tool: "bash".into(),
        phrase: "shell command requires approval".into(),
        detail: "ls".into(),
        depth: 0,
        dangerous: false,
        workspace: None,
    };
    assert_eq!(main_agent.ask(&prompt).await, Decision::Allow);
    for id in ["h1", "h2", "h3"] {
        let helper = board.find("conv", id).unwrap();
        assert!(helper.wait(Duration::from_secs(3)).await);
        assert_eq!(helper.state(), HelperState::Finished);
    }
    assert_eq!(human.most_open.load(Ordering::SeqCst), 1);
    let prompts = human.prompts.lock().unwrap();
    assert_eq!(prompts.len(), 4);
    assert!(
        prompts
            .iter()
            .filter(|p| p.phrase.starts_with("[helper h"))
            .count()
            == 3,
        "each helper's question says who asks: {prompts:?}"
    );
}

/// Answers every question after a while, counting how many were open.
#[derive(Default)]
struct Asker {
    open: AtomicUsize,
    most_open: AtomicUsize,
}

#[async_trait]
impl casper_core::Clarifier for Asker {
    async fn ask(
        &self,
        questions: &[casper_core::Question],
    ) -> (Vec<casper_core::Answer>, casper_core::ClarifyOutcome) {
        let now = self.open.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_open.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(60)).await;
        self.open.fetch_sub(1, Ordering::SeqCst);
        (
            vec![casper_core::Answer::Skipped; questions.len()],
            casper_core::ClarifyOutcome::Submitted,
        )
    }
}

#[tokio::test]
async fn clarify_questions_of_one_conversation_come_one_at_a_time() {
    let board = HelperBoard::new();
    let asker = Arc::new(Asker::default());
    let question = casper_core::Question {
        question: "which one?".into(),
        choices: vec!["a".into(), "b".into()],
        multi_select: false,
    };
    let asks: Vec<_> = (0..3)
        .map(|_| board.one_question_at_a_time("conv", asker.clone()))
        .collect();
    futures_util::future::join_all(asks.iter().map(|c| c.ask(std::slice::from_ref(&question))))
        .await;
    assert_eq!(asker.most_open.load(Ordering::SeqCst), 1);
    // Another conversation does not wait for this one.
    let other = board.one_question_at_a_time("elsewhere", asker.clone());
    let mine = board.one_question_at_a_time("conv", asker.clone());
    asker.most_open.store(0, Ordering::SeqCst);
    futures_util::future::join(
        other.ask(std::slice::from_ref(&question)),
        mine.ask(std::slice::from_ref(&question)),
    )
    .await;
    assert_eq!(asker.most_open.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn closing_the_conversation_stops_its_helpers_without_reports() {
    let board = HelperBoard::new();
    board.open("conv");
    let tool = task_tool(&board, yes());
    tool.run(json!({"task": "tool 5000", "background": true}), &ctx())
        .await
        .unwrap();
    let helper = board.find("conv", "h1").unwrap();
    until(|| helper.activity(10).iter().any(|l| l.contains("slow_tool"))).await;
    let started = Instant::now();
    board.close("conv").await;
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(helper.state(), HelperState::Stopped);
    assert!(!board.is_open("conv"));
    assert!(!board.has_pending("conv"));
    assert!(!tool.spec().parameters["properties"]["background"].is_object());
}

#[tokio::test]
async fn a_foreground_helper_whose_caller_is_stopped_does_not_show_as_running() {
    let board = HelperBoard::new();
    board.open("conv");
    let tool = task_tool(&board, yes());
    let call = tokio::spawn(async move { tool.run(json!({"task": "tool 5000"}), &ctx()).await });
    until(|| board.list("conv").first().is_some_and(|h| h.is_running())).await;
    // The turn waiting for it is stopped: its call is dropped mid-way.
    call.abort();
    let _ = call.await;
    let helper = board.list("conv").remove(0);
    assert_eq!(helper.state(), HelperState::Stopped);
    assert!(!board.has_pending("conv"), "nobody waits for its report");
}

#[tokio::test]
async fn foreground_helpers_are_tracked_and_steerable_but_not_reported() {
    let board = HelperBoard::new();
    board.open("conv");
    let tool = task_tool(&board, yes());
    let watcher = {
        let board = board.clone();
        tokio::spawn(async move {
            until(|| board.list("conv").first().is_some_and(|h| h.is_running())).await;
            let helper = board.list("conv").remove(0);
            assert!(!helper.background);
            until(|| helper.activity(10).iter().any(|l| l.contains("slow_tool"))).await;
            board.steer("conv", &helper.id, "be brief").unwrap();
        })
    };
    let out = tool.run(json!({"task": "tool 300"}), &ctx()).await.unwrap();
    watcher.await.unwrap();
    assert!(out.content.contains("steered: be brief"), "{}", out.content);
    let helper = board.list("conv").remove(0);
    assert_eq!(helper.state(), HelperState::Finished);
    assert!(
        !board.has_pending("conv"),
        "its caller had the result already"
    );
}
