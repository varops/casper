//! Typing while a turn runs: redirect, steer, stop and leftovers, driven by
//! a provider that streams slowly so the timing is deterministic.

use async_trait::async_trait;
use casper_core::{
    Agent, AgentError, AgentEvent, AlwaysAllow, Completion, CompletionRequest, Delta, DeltaSink,
    Message, Provider, ProviderError, Recorder, Role, StopReason, Taken, Tool, ToolCall,
    ToolContext, ToolError, ToolOutput, ToolSpec, TurnControl, Usage,
};
use serde_json::json;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// One scripted reply: text streamed in chunks `every` apart, then the
/// completion.
struct Step {
    chunks: Vec<&'static str>,
    every: Duration,
    completion: Completion,
}

#[derive(Default)]
struct Script {
    steps: Mutex<VecDeque<Step>>,
    /// The messages of every request that started.
    seen: Mutex<Vec<Vec<Message>>>,
}

#[derive(Clone)]
struct Slow(Arc<Script>);

#[async_trait]
impl Provider for Slow {
    fn name(&self) -> &str {
        "slow"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        self.0.seen.lock().unwrap().push(request.messages.clone());
        let step = self.0.steps.lock().unwrap().pop_front();
        let Some(step) = step else {
            return Err(ProviderError::Api {
                provider: "slow".into(),
                message: "script exhausted".into(),
            });
        };
        for chunk in step.chunks {
            tokio::time::sleep(step.every).await;
            let _ = sink.send(Delta::Text(chunk.into()));
        }
        if step.every > Duration::ZERO {
            tokio::time::sleep(step.every).await;
        }
        Ok(step.completion)
    }
}

fn say(text: &str) -> Completion {
    Completion {
        message: Message::assistant(text, Vec::new()),
        usage: Usage::default(),
        stop: StopReason::EndTurn,
    }
}

fn calls(names: &[(&str, &str)]) -> Completion {
    Completion {
        message: Message::assistant(
            "",
            names
                .iter()
                .map(|(id, name)| ToolCall {
                    id: (*id).into(),
                    name: (*name).into(),
                    arguments: json!({}),
                })
                .collect(),
        ),
        usage: Usage::default(),
        stop: StopReason::ToolUse,
    }
}

fn step(chunks: Vec<&'static str>, every_ms: u64, completion: Completion) -> Step {
    Step {
        chunks,
        every: Duration::from_millis(every_ms),
        completion,
    }
}

/// A tool that takes `ms` to finish.
struct Sleepy(&'static str, u64);

#[async_trait]
impl Tool for Sleepy {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: self.0.into(),
            description: "takes a while".into(),
            parameters: json!({"type": "object"}),
            needs_approval: false,
        }
    }

    async fn run(&self, _: serde_json::Value, _: &ToolContext) -> Result<ToolOutput, ToolError> {
        tokio::time::sleep(Duration::from_millis(self.1)).await;
        Ok(ToolOutput::ok(format!("{} finished", self.0)))
    }
}

/// A long "command" that steps aside when the turn is redirected, like a
/// foreground shell command moved to the background.
struct Steps;

#[async_trait]
impl Tool for Steps {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "build".into(),
            description: "a long build".into(),
            parameters: json!({"type": "object"}),
            needs_approval: false,
        }
    }

    async fn run(&self, _: serde_json::Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let control = ctx
            .control
            .clone()
            .expect("the main agent's calls see the control");
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(30)) => Ok(ToolOutput::ok("built")),
            () = control.detach_requested() => Ok(ToolOutput::ok("moved to the background")),
        }
    }
}

#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<Message>>>);

impl Recorder for Kept {
    fn record(&self, msg: &Message) {
        self.0.lock().unwrap().push(msg.clone());
    }
}

fn new_agent(
    script: &Arc<Script>,
    tools: casper_core::tool::Registry,
) -> (Agent<Slow, casper_core::tool::Registry, AlwaysAllow>, Kept) {
    let kept = Kept::default();
    let agent = Agent::new(
        Slow(script.clone()),
        tools,
        AlwaysAllow,
        "m",
        "system",
        ToolContext::new(std::env::temp_dir()),
    )
    .with_recorder(Box::new(kept.clone()))
    .with_control(TurnControl::new().with_burst_window(Duration::from_millis(60)));
    (agent, kept)
}

fn new_script(steps: Vec<Step>) -> Arc<Script> {
    Arc::new(Script {
        steps: Mutex::new(steps.into()),
        ..Default::default()
    })
}

/// Every call has its result, in order: what real providers require.
fn assert_consistent(history: &[Message]) {
    let mut open: Vec<String> = Vec::new();
    for m in history {
        if m.role == Role::Assistant {
            assert!(open.is_empty(), "calls left open before {m:?}");
            open = m.tool_calls.iter().map(|c| c.id.clone()).collect();
        } else if let Some(id) = &m.tool_call_id {
            assert_eq!(open.first(), Some(id), "result out of order");
            open.remove(0);
        } else {
            assert!(open.is_empty(), "a message between calls and results");
        }
    }
    assert!(open.is_empty(), "calls without results: {open:?}");
}

async fn run(
    agent: &mut Agent<Slow, casper_core::tool::Registry, AlwaysAllow>,
    input: &str,
) -> (Result<casper_core::RunOutcome, AgentError>, Vec<AgentEvent>) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let result = agent.run(input, Some(tx)).await;
    let mut events = Vec::new();
    while let Ok(e) = rx.try_recv() {
        events.push(e);
    }
    (result, events)
}

#[tokio::test]
async fn a_redirect_cuts_the_reply_off_and_asks_again_with_the_new_message() {
    let script = new_script(vec![
        step(
            vec!["I will ", "write the ", "long essay ", "now..."],
            100,
            say("never finished"),
        ),
        step(vec!["Short ", "answer."], 5, say("Short answer.")),
    ]);
    let (mut agent, kept) = new_agent(&script, casper_core::tool::Registry::new());
    let control = agent.control();
    tokio::spawn({
        let control = control.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert_eq!(control.redirect("just the short version"), Taken::Yes);
        }
    });
    let (result, events) = run(&mut agent, "write an essay").await;
    let outcome = result.unwrap();
    assert_eq!(outcome.text, "Short answer.");
    assert!(events.iter().any(
        |e| matches!(e, AgentEvent::Redirected { text, cut: true } if text == "just the short version")
    ));
    // The second request carried the redirect, framed; the cut-off reply
    // is not in the history.
    let seen = script.seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "one restart, never a doubled turn");
    let last = seen[1].last().unwrap();
    assert_eq!(last.role, Role::User);
    assert!(last.content.contains("The user interrupted you"));
    assert!(last.content.contains("unfinished reply was discarded"));
    assert!(last.content.ends_with("just the short version"));
    assert!(
        !agent
            .history()
            .iter()
            .any(|m| m.content.contains("never finished"))
    );
    // The store keeps what the user typed.
    let kept = kept.0.lock().unwrap();
    assert!(
        kept.iter()
            .any(|m| m.role == Role::User && m.content == "just the short version")
    );
    assert!(!control.is_running());
    assert_eq!(control.take_leftover(), None);
}

#[tokio::test]
async fn a_redirect_lets_the_running_tool_finish_and_skips_the_rest_of_the_batch() {
    let script = new_script(vec![
        step(
            vec![],
            0,
            calls(&[("c1", "slow"), ("c2", "slow"), ("c3", "slow")]),
        ),
        step(vec![], 0, say("Changed course.")),
    ]);
    let tools = casper_core::tool::Registry::new().with(Sleepy("slow", 200));
    let (mut agent, _) = new_agent(&script, tools);
    let control = agent.control();
    tokio::spawn({
        let control = control.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            control.redirect("stop that, do Y");
        }
    });
    let (result, events) = run(&mut agent, "do X three times").await;
    assert_eq!(result.unwrap().text, "Changed course.");
    let history = agent.history();
    assert_consistent(history);
    let results: Vec<&str> = history
        .iter()
        .filter(|m| m.role == Role::Tool)
        .map(|m| m.content.as_str())
        .collect();
    assert_eq!(
        results,
        vec![
            "slow finished",
            casper_core::INTERRUPTED_RESULT,
            casper_core::INTERRUPTED_RESULT
        ],
        "the running call finished; the others never ran"
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, AgentEvent::ToolRejected { code, .. } if code == "interrupted"))
            .count(),
        2
    );
    let seen = script.seen.lock().unwrap();
    let last = seen[1].last().unwrap();
    assert!(last.content.contains("The user interrupted you"));
    assert!(!last.content.contains("unfinished reply"));
    assert!(last.content.ends_with("stop that, do Y"));
}

#[tokio::test]
async fn a_long_command_steps_aside_on_a_redirect() {
    let script = new_script(vec![
        step(vec![], 0, calls(&[("c1", "build")])),
        step(
            vec![],
            0,
            say("Looking at the other thing while it builds."),
        ),
    ]);
    let tools = casper_core::tool::Registry::new().with(Steps);
    let (mut agent, _) = new_agent(&script, tools);
    let control = agent.control();
    tokio::spawn({
        let control = control.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            control.redirect("meanwhile, check the logs");
        }
    });
    let started = std::time::Instant::now();
    let (result, _) = run(&mut agent, "build it").await;
    assert!(result.is_ok());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the redirect did not wait for the 30 s build"
    );
    assert!(
        agent
            .history()
            .iter()
            .any(|m| m.role == Role::Tool && m.content == "moved to the background")
    );
}

#[tokio::test]
async fn a_steer_before_any_tool_is_refused_and_one_that_never_lands_comes_back() {
    let script = new_script(vec![
        step(vec![], 0, calls(&[("c1", "quick")])),
        step(vec!["Done, ", "in English."], 100, say("Done, in English.")),
    ]);
    let tools = casper_core::tool::Registry::new().with(Sleepy("quick", 1));
    let (mut agent, _) = new_agent(&script, tools);
    let control = agent.control();
    let probe = tokio::spawn({
        let control = control.clone();
        async move {
            // Running, but no tool has run yet: the caller must queue.
            while !control.is_running() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let early = control.steer("too early");
            // After the batch, during the final reply: taken, but no tool
            // result follows it in this turn.
            while !control.accepts_steer() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            (early, control.steer("answer in French"))
        }
    });
    let (result, events) = run(&mut agent, "count the files").await;
    let (early, late) = probe.await.unwrap();
    assert_eq!(early, Taken::No);
    assert_eq!(late, Taken::Yes);
    assert_eq!(result.unwrap().text, "Done, in English.");
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AgentEvent::Steered { .. }))
    );
    assert_eq!(
        control.take_leftover().as_deref(),
        Some("answer in French"),
        "never lost: the caller runs it next"
    );
    assert_eq!(script.seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_steer_during_a_batch_lands_after_its_results() {
    let script = new_script(vec![
        step(vec![], 0, calls(&[("c1", "quick")])),
        step(vec![], 0, calls(&[("c2", "slow")])),
        step(vec![], 0, say("Used the hint.")),
    ]);
    let tools = casper_core::tool::Registry::new()
        .with(Sleepy("quick", 1))
        .with(Sleepy("slow", 300));
    let (mut agent, kept) = new_agent(&script, tools);
    let control = agent.control();
    let steer = tokio::spawn({
        let control = control.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            control.steer("the file is in /tmp")
        }
    });
    let (result, events) = run(&mut agent, "find the file").await;
    assert_eq!(steer.await.unwrap(), Taken::Yes);
    assert_eq!(result.unwrap().text, "Used the hint.");
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AgentEvent::Steered { text } if text == "the file is in /tmp"))
    );
    let history = agent.history();
    assert_consistent(history);
    // The steer sits right after the slow call's result, as a user message.
    let at = history
        .iter()
        .position(|m| m.content.contains("the file is in /tmp"))
        .unwrap();
    assert_eq!(history[at - 1].content, "slow finished");
    assert_eq!(history[at].role, Role::User);
    assert!(
        history[at]
            .content
            .contains("arrived while you were working")
    );
    let seen = script.seen.lock().unwrap();
    assert_eq!(seen.len(), 3, "no restart");
    assert!(
        kept.0
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.content == "the file is in /tmp")
    );
    assert_eq!(control.take_leftover(), None);
}

#[tokio::test]
async fn a_stop_ends_the_turn_during_a_reply_or_a_tool_and_keeps_the_history_valid() {
    // During the reply.
    let script = new_script(vec![step(vec!["a", "b", "c", "d"], 100, say("never"))]);
    let (mut agent, _) = new_agent(&script, casper_core::tool::Registry::new());
    let control = agent.control();
    tokio::spawn({
        let control = control.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            assert!(control.stop());
        }
    });
    let (result, _) = run(&mut agent, "go").await;
    assert!(matches!(result, Err(AgentError::Stopped)));
    assert_consistent(agent.history());
    assert!(!control.is_running());

    // During a tool: it is cut off and the rest of the batch closed.
    let script = new_script(vec![step(
        vec![],
        0,
        calls(&[("c1", "slow"), ("c2", "slow")]),
    )]);
    let tools = casper_core::tool::Registry::new().with(Sleepy("slow", 10_000));
    let (mut agent, _) = new_agent(&script, tools);
    let control = agent.control();
    tokio::spawn({
        let control = control.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            control.stop();
        }
    });
    let started = std::time::Instant::now();
    let (result, _) = run(&mut agent, "go").await;
    assert!(matches!(result, Err(AgentError::Stopped)));
    assert!(started.elapsed() < Duration::from_secs(5));
    let history = agent.history();
    assert_consistent(history);
    assert_eq!(
        history
            .iter()
            .filter(|m| m.content == casper_core::STOPPED_RESULT)
            .count(),
        2
    );
    // The next turn runs normally.
    script
        .steps
        .lock()
        .unwrap()
        .push_back(step(vec![], 0, say("hello again")));
    let (result, _) = run(&mut agent, "again").await;
    assert_eq!(result.unwrap().text, "hello again");
}

#[tokio::test]
async fn messages_close_together_fold_into_one_redirect() {
    let script = new_script(vec![
        step(vec!["x", "x", "x", "x", "x"], 100, say("never")),
        step(vec![], 0, say("Both noted.")),
    ]);
    let (mut agent, _) = new_agent(&script, casper_core::tool::Registry::new());
    let control = agent.control();
    tokio::spawn({
        let control = control.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            control.redirect("use tabs");
            tokio::time::sleep(Duration::from_millis(30)).await;
            control.redirect("and 2-space indents in YAML");
        }
    });
    let (result, events) = run(&mut agent, "format the repo").await;
    assert_eq!(result.unwrap().text, "Both noted.");
    let redirects: Vec<&AgentEvent> = events
        .iter()
        .filter(|e| matches!(e, AgentEvent::Redirected { .. }))
        .collect();
    assert_eq!(redirects.len(), 1, "one redirect for the burst");
    let seen = script.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(
        seen[1]
            .last()
            .unwrap()
            .content
            .ends_with("use tabs\n\nand 2-space indents in YAML")
    );
}

#[tokio::test]
async fn a_redirect_after_the_final_answer_comes_back_as_the_next_turn() {
    let script = new_script(vec![step(vec![], 0, say("All done."))]);
    let (mut agent, _) = new_agent(&script, casper_core::tool::Registry::new());
    let control = agent.control();
    let (result, _) = run(&mut agent, "hi").await;
    assert!(result.is_ok());
    // Idle: nothing is taken, the caller starts a turn instead.
    assert_eq!(control.redirect("one more thing"), Taken::No);
    assert_eq!(control.take_leftover(), None);
}

#[tokio::test]
async fn notes_for_the_model_ride_with_the_next_message_when_idle() {
    let script = new_script(vec![step(vec![], 0, say("Noted."))]);
    let (mut agent, kept) = new_agent(&script, casper_core::tool::Registry::new());
    let control = agent.control();
    control.note_for_model("background process proc_1 (`make`) exited with status 0.");
    let (result, _) = run(&mut agent, "what now?").await;
    assert!(result.is_ok());
    let seen = script.seen.lock().unwrap();
    let user = seen[0].iter().rfind(|m| m.role == Role::User).unwrap();
    assert!(user.content.starts_with("what now?"));
    assert!(user.content.contains("[Casper: background process proc_1"));
    // The store keeps what the user typed.
    assert!(
        kept.0
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.content == "what now?")
    );
}
