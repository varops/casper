//! The loop's limits: the turn budget and its wrap-up, replies cut off at
//! the output limit, refusals another request can fix, and compression
//! with a model-written summary (persisted so a session replays as the
//! model saw it).

use async_trait::async_trait;
use casper_core::{
    Agent, AgentEvent, AlwaysAllow, CallSettings, Completion, CompletionRequest, CompressionPolicy,
    DeltaSink, Message, Provider, ProviderError, ProviderItems, ReasoningEffort, Recorder, Role,
    StopReason, Tool, ToolCall, ToolContext, ToolError, ToolOutput, ToolSpec, Usage, model_view,
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

type Step = Box<dyn Fn(&CompletionRequest) -> Result<Completion, ProviderError> + Send + Sync>;

/// Answers each request with the next step; records every request.
struct Script {
    steps: Mutex<Vec<Step>>,
    seen: Arc<Mutex<Vec<CompletionRequest>>>,
}

impl Script {
    fn new(steps: Vec<Step>) -> (Self, Arc<Mutex<Vec<CompletionRequest>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                steps: Mutex::new(steps),
                seen: seen.clone(),
            },
            seen,
        )
    }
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
        self.seen.lock().unwrap().push(request.clone());
        let step = {
            let mut steps = self.steps.lock().unwrap();
            assert!(!steps.is_empty(), "the script ran out");
            steps.remove(0)
        };
        step(&request)
    }
}

fn done(message: Message, stop: StopReason) -> Completion {
    Completion {
        message,
        usage: Usage {
            prompt_tokens: 100,
            completion_tokens: 10,
            ..Usage::default()
        },
        stop,
    }
}

fn say(text: &'static str) -> Step {
    Box::new(move |_| {
        Ok(done(
            Message::assistant(text, Vec::new()),
            StopReason::EndTurn,
        ))
    })
}

fn cut(text: &'static str) -> Step {
    Box::new(move |_| {
        Ok(done(
            Message::assistant(text, Vec::new()),
            StopReason::MaxTokens,
        ))
    })
}

fn call(id: &'static str, args: Value) -> Step {
    Box::new(move |_| {
        Ok(done(
            Message::assistant(
                "",
                vec![ToolCall {
                    id: id.into(),
                    name: "echo".into(),
                    arguments: args.clone(),
                }],
            ),
            StopReason::ToolUse,
        ))
    })
}

fn refuse(status: u16, body: &'static str) -> Step {
    Box::new(move |_| Err(ProviderError::http("p", status, body)))
}

/// Counts its runs.
struct Echo(Arc<Mutex<usize>>);

#[async_trait]
impl Tool for Echo {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "echo".into(),
            description: "echo".into(),
            parameters: json!({"type": "object"}),
            needs_approval: false,
        }
    }

    async fn run(&self, args: Value, _ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        *self.0.lock().unwrap() += 1;
        Ok(ToolOutput::ok(args.to_string()))
    }
}

#[derive(Clone, Default)]
struct Tape(Arc<Mutex<Vec<Message>>>);

impl Recorder for Tape {
    fn record(&self, msg: &Message) {
        self.0.lock().unwrap().push(msg.clone());
    }
}

fn agent(
    provider: Script,
) -> (
    Agent<Script, casper_core::tool::Registry, AlwaysAllow>,
    Arc<Mutex<usize>>,
) {
    let runs = Arc::new(Mutex::new(0));
    let agent = Agent::new(
        provider,
        casper_core::tool::Registry::new().with(Echo(runs.clone())),
        AlwaysAllow,
        "m",
        "system",
        ToolContext::new(std::env::current_dir().unwrap()),
    );
    (agent, runs)
}

fn collect() -> (
    Option<tokio::sync::mpsc::UnboundedSender<AgentEvent>>,
    tokio::sync::mpsc::UnboundedReceiver<AgentEvent>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    (Some(tx), rx)
}

fn drain(rx: &mut tokio::sync::mpsc::UnboundedReceiver<AgentEvent>) -> Vec<AgentEvent> {
    let mut out = Vec::new();
    while let Ok(e) = rx.try_recv() {
        out.push(e);
    }
    out
}

/// Every call has exactly one result.
fn paired(history: &[Message]) -> bool {
    let calls: Vec<&str> = history
        .iter()
        .flat_map(|m| m.tool_calls.iter().map(|c| c.id.as_str()))
        .collect();
    calls.iter().all(|id| {
        history
            .iter()
            .filter(|m| m.tool_call_id.as_deref() == Some(*id))
            .count()
            == 1
    })
}

#[tokio::test]
async fn the_default_budget_is_generous_and_helpers_have_their_own() {
    const {
        // Runs nobody watches keep a finite budget (chats set none: see
        // `no_limit_means_no_wrap_up`).
        assert!(casper_core::DEFAULT_MAX_TURNS >= 90);
        // Helpers have their own budget: finite, and generous enough to
        // finish a task.
        assert!(casper_core::DEFAULT_HELPER_MAX_TURNS >= 200);
        assert!(casper_core::NO_TURN_LIMIT == 0);
    }
    let (script, _) = Script::new(Vec::new());
    let (agent, _) = agent(script);
    assert_eq!(agent.max_turns(), casper_core::DEFAULT_MAX_TURNS);
    let agent = agent.with_max_turns(casper_core::NO_TURN_LIMIT);
    assert_eq!(agent.max_turns(), 0, "0 is no limit, not one call");
}

#[tokio::test]
async fn at_the_budget_the_turn_ends_with_a_summary_not_an_error() {
    let mut steps: Vec<Step> = (0..5)
        .map(|i| call(["a", "b", "c", "d", "e"][i], json!({"n": i})))
        .collect();
    steps.push(say("I read five files; next is the parser. Say continue."));
    steps.push(say("Carrying on."));
    let (script, seen) = Script::new(steps);
    let (agent, runs) = agent(script);
    let mut agent = agent.with_max_turns(5);
    let (tx, mut rx) = collect();
    let out = agent.run("do a long job", tx).await.unwrap();

    assert!(out.stopped_at_limit);
    assert_eq!(out.turns, 5);
    assert_eq!(*runs.lock().unwrap(), 5);
    assert!(out.text.contains("Say continue"));
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 6, "five calls and the wrap-up");
    let last = requests.last().unwrap();
    assert!(last.no_tools, "the wrap-up asks for no tools");
    let note = &last.messages.last().unwrap().content;
    assert!(note.contains("Do not call any tools"), "{note}");
    // The warning came before the end, on a tool result.
    assert!(
        requests[..5]
            .iter()
            .any(|r| r.messages.last().unwrap().content.contains("are left")),
        "the model is told to wrap up as the budget nears"
    );
    let events = drain(&mut rx);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AgentEvent::TurnBudget { stopped: false, .. }))
    );
    assert!(events.iter().any(|e| matches!(
        e,
        AgentEvent::TurnBudget {
            stopped: true,
            max: 5,
            ..
        }
    )));
    assert!(paired(agent.history()));
    assert_eq!(agent.history().last().unwrap().role, Role::Assistant);

    // "continue" is an ordinary next turn, with a fresh budget.
    let next = agent.run("continue", None).await.unwrap();
    assert_eq!(next.text, "Carrying on.");
    assert!(!next.stopped_at_limit);
}

#[tokio::test]
async fn a_failed_wrap_up_still_ends_the_turn_with_a_note() {
    let (script, _) = Script::new(vec![
        call("a", json!({})),
        call("b", json!({"x": 1})),
        refuse(500, "down"),
    ]);
    let (agent, _) = agent(script);
    let mut agent = agent.with_max_turns(2);
    let (tx, mut rx) = collect();
    let out = agent.run("go", tx).await.unwrap();
    assert!(out.stopped_at_limit);
    assert!(out.text.contains("continue"), "{}", out.text);
    assert!(out.text.contains("echo"), "the last steps are named");
    assert!(
        drain(&mut rx)
            .iter()
            .any(|e| matches!(e, AgentEvent::Delta { text } if text == &out.text)),
        "the note is shown like a reply"
    );
    assert!(paired(agent.history()));
}

#[tokio::test]
async fn text_cut_off_at_the_limit_is_continued_and_joined() {
    let (script, seen) = Script::new(vec![cut("Hel"), cut("lo, "), say("world")]);
    let (agent, _) = agent(script);
    let tape = Tape::default();
    let mut agent = agent.with_recorder(Box::new(tape.clone()));
    let (tx, mut rx) = collect();
    let out = agent.run("greet", tx).await.unwrap();
    assert_eq!(out.text, "Hello, world");
    assert_eq!(out.turns, 1);
    // One reply in the history and the transcript, not three pieces.
    assert_eq!(agent.history().len(), 2);
    assert_eq!(tape.0.lock().unwrap().len(), 2);
    let requests = seen.lock().unwrap().clone();
    let second = &requests[1].messages;
    assert_eq!(second[second.len() - 2].content, "Hel");
    assert!(second.last().unwrap().content.contains("cut off"));
    let third = &requests[2].messages;
    assert_eq!(
        third.len(),
        second.len() + 2,
        "the pieces so far, each nudged"
    );
    let truncations = drain(&mut rx)
        .into_iter()
        .filter(|e| {
            matches!(
                e,
                AgentEvent::OutputTruncated {
                    continued: true,
                    tool_call: false,
                    ..
                }
            )
        })
        .count();
    assert_eq!(truncations, 2);
    assert_eq!(out.usage.completion_tokens, 30, "every piece is counted");
}

#[tokio::test]
async fn continuation_stops_after_its_limit() {
    let mut steps: Vec<Step> = Vec::new();
    for _ in 0..=casper_core::MAX_CONTINUATIONS {
        steps.push(cut("x"));
    }
    let (script, _) = Script::new(steps);
    let (agent, _) = agent(script);
    let mut agent = agent;
    let (tx, mut rx) = collect();
    let out = agent.run("go", tx).await.unwrap();
    assert_eq!(out.text.len(), casper_core::MAX_CONTINUATIONS + 1);
    assert!(drain(&mut rx).iter().any(|e| matches!(
        e,
        AgentEvent::OutputTruncated {
            continued: false,
            ..
        }
    )));
}

#[tokio::test]
async fn a_tool_call_cut_off_at_the_limit_never_runs() {
    let cut_call: Step = Box::new(|_| {
        Ok(done(
            Message::assistant(
                "writing the file",
                vec![
                    ToolCall {
                        id: "ok".into(),
                        name: "echo".into(),
                        arguments: json!({"a": 1}),
                    },
                    ToolCall {
                        id: "cut".into(),
                        name: "echo".into(),
                        arguments: Value::Null,
                    },
                ],
            ),
            StopReason::MaxTokens,
        ))
    });
    let (script, seen) = Script::new(vec![cut_call, say("split it")]);
    let (agent, runs) = agent(script);
    let mut agent = agent.with_max_output_tokens(8_000);
    let (tx, mut rx) = collect();
    let out = agent.run("write a big file", tx).await.unwrap();
    assert_eq!(out.text, "split it");
    assert_eq!(*runs.lock().unwrap(), 1, "only the complete call ran");
    let history = agent.history();
    assert_eq!(
        history[1].tool_calls[1].arguments,
        json!({}),
        "stored as valid JSON"
    );
    let result = history
        .iter()
        .find(|m| m.tool_call_id.as_deref() == Some("cut"))
        .unwrap();
    assert!(result.content.contains("cut off") && result.content.contains("8000"));
    assert!(paired(history));
    let events = drain(&mut rx);
    assert!(events.iter().any(|e| matches!(
        e,
        AgentEvent::OutputTruncated {
            tool_call: true,
            limit: 8_000,
            ..
        }
    )));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AgentEvent::ToolRejected { code, .. } if code == "truncated"))
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn call_settings_reach_every_request_and_refusals_are_fixed_once() {
    let (script, seen) = Script::new(vec![
        refuse(
            400,
            "max_tokens: 64000 > 32000, which is the maximum allowed number of output tokens",
        ),
        refuse(400, "Unrecognized request argument: reasoning_effort"),
        refuse(400, "cache_control is not supported here"),
        say("fine"),
    ]);
    let (agent, _) = agent(script);
    let mut agent = agent.with_call_settings(CallSettings {
        max_output_tokens: 64_000,
        reasoning: Some(ReasoningEffort::High),
        prompt_cache: true,
        ..CallSettings::default()
    });
    let (tx, mut rx) = collect();
    let out = agent.run("hi", tx).await.unwrap();
    assert_eq!(out.text, "fine");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests[0].max_tokens, 64_000);
    assert_eq!(requests[0].reasoning, Some(ReasoningEffort::High));
    assert!(requests[0].cache);
    assert_eq!(requests[1].max_tokens, 32_000, "the allowed cap is used");
    assert_eq!(requests[2].reasoning, None, "the refused effort is dropped");
    assert!(!requests[3].cache, "refused cache markers are dropped");
    assert_eq!(agent.call_settings().max_output_tokens, 32_000, "for good");
    let notices = drain(&mut rx)
        .into_iter()
        .filter(|e| matches!(e, AgentEvent::ProviderNotice { .. }))
        .count();
    assert_eq!(notices, 2);
}

fn long_history(pairs: usize) -> Vec<Message> {
    let mut h = Vec::new();
    for i in 0..pairs {
        h.push(Message::user(format!("question {i} {}", "q".repeat(400))));
        h.push(Message::assistant(
            format!("answer {i} {}", "a".repeat(400)),
            Vec::new(),
        ));
    }
    h
}

#[tokio::test]
async fn past_the_threshold_the_middle_becomes_a_written_summary() {
    let summarise: Step = Box::new(|r| {
        assert!(r.tools.is_empty(), "the summariser gets no tools");
        assert!(r.messages[1].content.contains("question 3"));
        Ok(done(
            Message::assistant("- the user asked many questions", Vec::new()),
            StopReason::EndTurn,
        ))
    });
    let (script, seen) = Script::new(vec![summarise, say("ok")]);
    let (agent, _) = agent(script);
    let tape = Tape::default();
    let mut agent = agent
        .with_recorder(Box::new(tape.clone()))
        .with_max_output_tokens(1_000)
        .with_compression(CompressionPolicy::for_window(8_000).with_threshold(0.5));
    agent.set_history(long_history(20));
    let (tx, mut rx) = collect();
    let out = agent.run("and now?", tx).await.unwrap();
    assert_eq!(out.text, "ok");
    assert_eq!(
        out.usage.prompt_tokens, 200,
        "the summary's tokens are counted"
    );

    let history = agent.history();
    assert!(history.len() < 20, "{} messages", history.len());
    assert_eq!(
        history[0].content,
        long_history(1)[0].content,
        "the first exchange stays"
    );
    let summary = history
        .iter()
        .find(|m| m.content.starts_with(casper_core::compress::SUMMARY_PREFIX))
        .expect("a summary message");
    assert!(summary.content.contains("many questions"));
    assert_eq!(history[history.len() - 2].content, "and now?");
    let answer = &seen.lock().unwrap()[1];
    assert!(answer.messages.len() < 20);

    // The transcript keeps every message said and one compaction record;
    // replayed, it is what the model saw.
    let mut stored = long_history(20);
    stored.extend(tape.0.lock().unwrap().iter().cloned());
    assert!(
        stored
            .iter()
            .any(casper_core::compress::is_compaction_marker)
    );
    assert_eq!(model_view(stored.clone()), history.to_vec());
    let mut resumed = Agent::new(
        Script::new(Vec::new()).0,
        casper_core::tool::Registry::new(),
        AlwaysAllow,
        "m",
        "s",
        ToolContext::new(std::env::current_dir().unwrap()),
    );
    resumed.set_history(stored);
    assert_eq!(resumed.history(), history);

    assert!(drain(&mut rx).iter().any(|e| matches!(
        e,
        AgentEvent::ContextCompressed {
            summarized: true,
            replaced,
            tokens_before,
            tokens_after,
            ..
        } if *replaced > 0 && tokens_after < tokens_before
    )));
}

#[tokio::test]
async fn when_the_summary_fails_the_fallback_still_fits_the_conversation() {
    let (script, _) = Script::new(vec![refuse(500, "summariser down"), say("ok")]);
    let (agent, _) = agent(script);
    let tape = Tape::default();
    let mut agent = agent
        .with_recorder(Box::new(tape.clone()))
        .with_max_output_tokens(1_000)
        .with_compression(CompressionPolicy::for_window(8_000).with_threshold(0.5));
    agent.set_history(long_history(30));
    let (tx, mut rx) = collect();
    let out = agent.run("next", tx).await.unwrap();
    assert_eq!(out.text, "ok");
    assert!(agent.history().len() < 30);
    assert!(drain(&mut rx).iter().any(|e| matches!(
        e,
        AgentEvent::ContextCompressed {
            summarized: false,
            ..
        }
    )));
    // Recorded too, so the session replays the same way.
    let mut stored = long_history(30);
    stored.extend(tape.0.lock().unwrap().iter().cloned());
    assert_eq!(model_view(stored), agent.history().to_vec());
}

#[tokio::test]
async fn a_conversation_too_long_for_the_window_is_compressed_and_sent_again() {
    let (script, seen) = Script::new(vec![
        refuse(
            400,
            "This model's maximum context length is 6000 tokens. However, you requested more.",
        ),
        say("- summary of it all"),
        say("answered"),
    ]);
    let (agent, _) = agent(script);
    let mut agent = agent
        .with_max_output_tokens(500)
        .with_compression(CompressionPolicy::for_window(1_000_000));
    agent.set_history(long_history(20));
    let out = agent.run("q", None).await.unwrap();
    assert_eq!(out.text, "answered");
    assert_eq!(
        agent.compression().unwrap().context_window,
        Some(6_000),
        "the window is learned from the error"
    );
    let requests = seen.lock().unwrap().clone();
    assert!(requests[2].messages.len() < requests[0].messages.len());
}

#[tokio::test]
async fn a_plain_refusal_on_a_long_conversation_is_taken_for_an_overflow() {
    // A provider that words its overflow in a way Casper does not know: on a
    // long conversation the 400 is compacted away, not repeated on every
    // later message.
    let (script, seen) = Script::new(vec![
        refuse(
            400,
            r#"{"error":{"message":"Invalid request: input over the size this endpoint takes"}}"#,
        ),
        say("- summary of it all"),
        say("answered"),
    ]);
    let (built, _) = agent(script);
    let mut long = built
        .with_max_output_tokens(500)
        .with_compression(CompressionPolicy::for_window(1_000_000));
    long.set_history(long_history(30));
    let out = long.run("q", None).await.unwrap();
    assert_eq!(out.text, "answered");
    let requests = seen.lock().unwrap().clone();
    assert!(requests[2].messages.len() < requests[0].messages.len());

    // On a short conversation the same 400 is the provider's answer.
    let (script, _) = Script::new(vec![refuse(
        400,
        r#"{"error":{"message":"Invalid request: input over the size this endpoint takes"}}"#,
    )]);
    let (built, _) = agent(script);
    let mut short = built.with_compression(CompressionPolicy::for_window(1_000_000));
    short.set_history(long_history(3));
    assert!(short.run("q", None).await.is_err());

    // A 400 that names another cause (here a provider's privacy setting) is
    // the provider's answer even on a long conversation: nothing is
    // compacted, the history stays as it was.
    let (script, seen) = Script::new(vec![refuse(
        400,
        r#"{"error":{"type":"invalid_request_error","message":"This model trains on request data. Turn on the setting to use it."}}"#,
    )]);
    let (built, _) = agent(script);
    let mut policy = built.with_compression(CompressionPolicy::for_window(1_000_000));
    policy.set_history(long_history(30));
    assert!(policy.run("q", None).await.is_err());
    assert_eq!(seen.lock().unwrap().len(), 1, "no summary was asked for");
}

#[tokio::test]
async fn a_summary_no_shorter_than_what_it_replaces_is_not_applied() {
    // Short exchanges summarised at length: compressing would make the
    // conversation bigger, so it is left as it was.
    let wordy: Step = Box::new(|_| {
        Ok(done(
            Message::assistant(
                format!("- {}", "a long summary line ".repeat(400)),
                Vec::new(),
            ),
            StopReason::EndTurn,
        ))
    });
    let (script, _) = Script::new(vec![wordy]);
    let (built, _) = agent(script);
    let mut agent = built.with_compression(CompressionPolicy::for_window(1_000_000));
    let mut short = Vec::new();
    for i in 0..8 {
        short.push(Message::user(format!("q{i}")));
        short.push(Message::assistant(format!("a{i}"), Vec::new()));
    }
    agent.set_history(short.clone());
    let report = agent.compress_now(None, None).await;
    assert!(report.not_smaller, "{report:?}");
    assert!(!report.compressed);
    assert_eq!(agent.history().to_vec(), short, "left as it was");
}

#[tokio::test]
async fn compress_now_works_on_demand_with_a_focus() {
    let summarise: Step = Box::new(|r| {
        assert!(r.messages[1].content.contains("the database migration"));
        Ok(done(
            Message::assistant("- kept: migration notes", Vec::new()),
            StopReason::EndTurn,
        ))
    });
    let (script, _) = Script::new(vec![summarise]);
    let (built, _) = agent(script);
    let mut busy = built.with_compression(CompressionPolicy::for_window(1_000_000));
    busy.set_history(long_history(10));
    let report = busy
        .compress_now(Some("the database migration"), None)
        .await;
    assert!(report.compressed && report.summarized);
    assert!(report.tokens_after < report.tokens_before);
    assert_eq!(report.usage.prompt_tokens, 100);
    // Nothing left to squeeze: a report that says so, no request.
    let (script, _) = Script::new(Vec::new());
    let (mut short, _) = agent(script);
    short.set_history(long_history(1));
    assert!(!short.compress_now(None, None).await.compressed);
}

#[tokio::test]
async fn compress_now_falls_back_when_the_summariser_fails() {
    let (script, _) = Script::new(vec![refuse(500, "down")]);
    let (built, _) = agent(script);
    let tape = Tape::default();
    let mut busy = built
        .with_recorder(Box::new(tape.clone()))
        .with_compression(CompressionPolicy::for_window(1_000_000));
    busy.set_history(long_history(12));
    let report = busy.compress_now(None, None).await;
    assert!(report.compressed && !report.summarized, "{report:?}");
    assert!(report.replaced > 0);
    assert!(report.tokens_after < report.tokens_before);
    let mut stored = long_history(12);
    stored.extend(tape.0.lock().unwrap().iter().cloned());
    assert_eq!(model_view(stored), busy.history().to_vec());
}

#[tokio::test]
async fn compress_here_keeps_the_last_exchanges_and_a_preview_changes_nothing() {
    let summarise: Step = Box::new(|_| {
        Ok(done(
            Message::assistant("- the summary", Vec::new()),
            StopReason::EndTurn,
        ))
    });
    let (script, seen) = Script::new(vec![summarise]);
    let (built, _) = agent(script);
    let mut busy = built.with_compression(CompressionPolicy::for_window(1_000_000));
    busy.set_history(long_history(10));
    // A preview: what would go, no request, nothing changed.
    let preview = busy
        .compress_preview(Some(3))
        .expect("something to compress");
    assert!(preview.exchanges >= 6, "{preview:?}");
    assert!(
        preview.replaced_tokens > preview.kept_tokens / 2,
        "{preview:?}"
    );
    assert!(
        preview.last.as_deref().unwrap().starts_with("question 6"),
        "{preview:?}"
    );
    assert!(seen.lock().unwrap().is_empty(), "no model was asked");
    assert_eq!(busy.history().len(), 20);
    // Keeping the last three exchanges word for word.
    let report = busy.compress_keeping(None, Some(3), None).await;
    assert!(report.compressed && report.summarized, "{report:?}");
    let tail: Vec<&str> = busy
        .history()
        .iter()
        .rev()
        .take(6)
        .map(|m| m.content.split(' ').take(2).collect::<Vec<_>>())
        .map(|w| if w[0] == "question" { "q" } else { "a" })
        .collect();
    assert_eq!(tail, ["a", "q", "a", "q", "a", "q"]);
    assert!(
        busy.history()
            .iter()
            .rev()
            .nth(5)
            .unwrap()
            .content
            .starts_with("question 7")
    );
    // The parts of a request, estimated.
    let parts = busy.context_parts();
    assert!(parts.conversation > 0 && parts.system > 0);
    assert_eq!(parts.window, Some(1_000_000));
    // Too short for the exchanges asked to keep: nothing to do.
    let (script, _) = Script::new(Vec::new());
    let (mut short, _) = agent(script);
    short.set_history(long_history(2));
    assert!(short.compress_preview(Some(5)).is_none());
}

#[tokio::test]
async fn loaded_history_drops_thinking_bound_to_the_old_conversation() {
    let (script, _) = Script::new(Vec::new());
    let (agent, _) = agent(script);
    let mut agent = agent;
    let mut thought = Message::assistant("a", Vec::new());
    thought.provider_items = Some(ProviderItems {
        api: "anthropic".into(),
        issuer: "x".into(),
        model: "m".into(),
        items: vec![json!({"type": "thinking", "thinking": "", "signature": "s"})],
    });
    let mut sealed = thought.clone();
    sealed.provider_items.as_mut().unwrap().api = "responses".into();
    agent.set_history(vec![Message::user("q"), thought, sealed]);
    assert!(agent.history()[1].provider_items.is_none());
    assert!(agent.history()[2].provider_items.is_some());
}

#[tokio::test]
async fn a_warm_request_reads_the_conversation_and_asks_for_one_token() {
    let (provider, seen) = Script::new(vec![Box::new(|_| {
        Ok(done(
            Message::assistant("hello there", vec![]),
            StopReason::EndTurn,
        ))
    })]);
    let (mut agent, _) = agent(provider);
    // Nothing to keep yet.
    assert!(agent.warm_request().is_none());
    agent.run("hi", None).await.unwrap();
    let turn = seen.lock().unwrap()[0].clone();
    let warm = agent.warm_request().expect("a conversation to keep");
    assert_eq!(warm.max_tokens, 1);
    assert!(warm.reasoning.is_none());
    // The same prefix as the next turn: system prompt, tools, history.
    assert_eq!(warm.tools.len(), turn.tools.len());
    assert!(!warm.no_tools);
    assert_eq!(warm.messages[0].role, Role::System);
    assert_eq!(warm.messages[0].content, turn.messages[0].content);
    let n = warm.messages.len();
    assert_eq!(warm.messages[n - 2].content, "hello there");
    assert_eq!(warm.messages[n - 1].role, Role::User);
    // Nothing was added to the conversation.
    assert_eq!(agent.history().len(), 2);
    // Without prompt caching there is nothing to keep warm.
    let agent = agent.with_prompt_cache(false);
    assert!(agent.warm_request().is_none());
}
