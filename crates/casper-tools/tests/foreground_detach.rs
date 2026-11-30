//! A foreground `bash` command in a turn the user can redirect: it runs to
//! the end as before, and steps aside into the background (not killed) when
//! the user redirects, with a notice for the model and the user when it
//! exits.

use casper_core::{Tool, ToolContext, TurnControl};
use casper_tools::host::HostShell;
use casper_tools::process::{EventKind, ProcessManage, ProcessRegistry};
use casper_tools::shell::{Bash, Executor};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

fn setup(
    tag: &str,
) -> (
    casper_testkit::TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let root = casper_testkit::TempDir::new(&format!("detach-{tag}"));
    let ws = root.join("ws");
    let home = root.join("home");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    (root, ws, home)
}

fn bash(ws: &std::path::Path, home: &std::path::Path, reg: &Arc<ProcessRegistry>) -> Bash {
    Bash::with_executor(Executor::Host(HostShell::new(
        ws,
        vec![home.to_path_buf()],
        Some(home.join("audit").join("commands.jsonl")),
    )))
    .with_processes(reg.clone(), "s1")
}

fn ctx(ws: &std::path::Path, control: &TurnControl) -> ToolContext {
    let mut ctx = ToolContext::new(ws);
    ctx.control = Some(control.clone());
    ctx
}

#[tokio::test]
async fn a_foreground_command_in_a_turn_still_returns_its_whole_output() {
    let (_root, ws, home) = setup("plain");
    let reg = Arc::new(ProcessRegistry::default());
    let control = TurnControl::new();
    let mut reports = reg.subscribe();
    let _turn = control.begin();
    let tool = bash(&ws, &home, &reg);
    let out = tool
        .run(
            json!({"command": "echo one; echo two >&2; printf three"}),
            &ctx(&ws, &control),
        )
        .await
        .unwrap();
    assert!(!out.is_error, "{}", out.content);
    for word in ["one", "two", "three"] {
        assert!(out.content.contains(word), "{}", out.content);
    }
    let failed = tool
        .run(json!({"command": "echo nope; exit 3"}), &ctx(&ws, &control))
        .await
        .unwrap();
    assert!(failed.is_error);
    assert!(failed.content.contains("[exit status 3]"));
    assert!(
        reg.list("s1").is_empty(),
        "finished foreground runs are not kept"
    );
    assert!(
        reports.try_recv().is_err(),
        "a foreground run reports through its result only"
    );
    // The host audit line carries the exit status, as before.
    let audit = std::fs::read_to_string(home.join("audit").join("commands.jsonl")).unwrap();
    assert!(audit.contains("\"status\":3"), "{audit}");
    // Timeouts still stop it.
    let slow = tool
        .run(
            json!({"command": "sleep 30", "timeout_ms": 300}),
            &ctx(&ws, &control),
        )
        .await;
    assert!(format!("{slow:?}").contains("timed out"));
}

#[tokio::test]
async fn a_redirect_moves_the_running_command_to_the_background_and_tells_when_it_ends() {
    let (_root, ws, home) = setup("moved");
    let reg = Arc::new(ProcessRegistry::default());
    let control = TurnControl::new();
    let mut reports = reg.subscribe();
    let turn = control.begin();
    let tool = bash(&ws, &home, &reg);
    let ctx = ctx(&ws, &control);
    let redirect = {
        let control = control.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(400)).await;
            control.redirect("check the docs meanwhile")
        })
    };
    let started = std::time::Instant::now();
    let out = tool
        .run(
            json!({"command": "echo building; sleep 1.5; echo built"}),
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(redirect.await.unwrap(), casper_core::Taken::Yes);
    assert!(
        started.elapsed() < Duration::from_millis(1_400),
        "the call returned before the command ended"
    );
    let v: Value = serde_json::from_str(&out.content).unwrap();
    assert_eq!(v["moved_to_background"], true);
    assert!(v["output_so_far"].as_str().unwrap().contains("building"));
    let id = v["process_id"].as_str().unwrap().to_string();

    // Not killed: listed for process_manage, and it finishes.
    let listed: Vec<String> = reg.list("s1").iter().map(|p| p.id.clone()).collect();
    assert_eq!(listed, vec![id.clone()]);
    drop(turn);

    // Its exit is reported once, through the registry's reports (as with
    // `notify_on_complete`): to the people watching…
    let event = tokio::time::timeout(Duration::from_secs(10), reports.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.process_id, id);
    assert!(
        matches!(event.kind, EventKind::Exited { code: 0, .. }),
        "{:?}",
        event.kind
    );
    // …and to the model, with its next tool call or turn.
    let for_model = reg.take_for_model("s1");
    assert_eq!(for_model.len(), 1, "{for_model:?}");
    assert!(for_model[0].for_model().contains("exited with status 0"));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), reports.recv())
            .await
            .is_err(),
        "one report, not two"
    );
    let pm = ProcessManage::new(reg.clone(), "s1");
    let log = pm
        .run(
            json!({"action": "log", "process_id": id}),
            &ToolContext::new(&ws),
        )
        .await
        .unwrap();
    assert!(log.content.contains("built"), "{}", log.content);
    // The redirect itself waits for the caller (no agent took it here).
    assert_eq!(
        control.take_leftover().as_deref(),
        Some("check the docs meanwhile")
    );
}

#[tokio::test]
async fn a_stopped_turn_kills_its_foreground_command() {
    let (_root, ws, home) = setup("stopped");
    let reg = Arc::new(ProcessRegistry::default());
    let control = TurnControl::new();
    let _turn = control.begin();
    let tool = bash(&ws, &home, &reg);
    let marker = ws.join("still-running");
    let command = format!("sleep 1; touch {}", marker.display());
    let ctx = ctx(&ws, &control);
    let run = tool.run(json!({ "command": command }), &ctx);
    // Dropping the call (what a stop does) kills the command.
    let _ = tokio::time::timeout(Duration::from_millis(200), run).await;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(!marker.exists(), "the command was killed with its call");
    assert!(reg.list("s1").is_empty());
}
