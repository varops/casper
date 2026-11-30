//! Background-process reports: an exit or a watched line becomes a report
//! for people (subscribers) and for the model (the inbox, and the next tool
//! result); reports never flood, and what the model already saw is not
//! repeated.

use casper_core::{Tool, ToolCall, ToolContext, Toolbox};
use casper_tools::host::HostShell;
use casper_tools::process::{EventKind, ProcessManage, ProcessRegistry, WithProcessNotices};
use casper_tools::shell::{Bash, Executor};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

fn ws(tag: &str) -> casper_testkit::TempDir {
    casper_testkit::TempDir::new(&format!("notify-{tag}"))
}

fn bash(ws: &std::path::Path, reg: &Arc<ProcessRegistry>, owner: &str, notify: bool) -> Bash {
    Bash::with_executor(Executor::Host(HostShell::new(ws, vec![], None)))
        .with_processes(reg.clone(), owner)
        .with_notify_default(notify)
}

async fn start(tool: &Bash, args: Value, ws: &std::path::Path) -> String {
    let out = tool.run(args, &ToolContext::new(ws)).await.unwrap();
    assert!(!out.is_error, "{}", out.content);
    let v: Value = serde_json::from_str(&out.content).unwrap();
    v["process_id"].as_str().unwrap().to_string()
}

async fn next_event(
    rx: &mut tokio::sync::broadcast::Receiver<casper_tools::process::ProcessEvent>,
) -> casper_tools::process::ProcessEvent {
    tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("a report in time")
        .expect("the channel is open")
}

#[tokio::test]
async fn an_exit_is_reported_to_people_and_to_the_model_once() {
    let ws = ws("exit");
    let reg = Arc::new(ProcessRegistry::default());
    let mut rx = reg.subscribe();
    let tool = bash(&ws, &reg, "conv", true);
    let id = start(
        &tool,
        json!({"command": "echo built; exit 3", "background": true}),
        &ws,
    )
    .await;
    let event = next_event(&mut rx).await;
    assert_eq!(event.process_id, id);
    assert_eq!(event.owner, "conv");
    assert!(
        matches!(event.kind, EventKind::Exited { code: 3, .. }),
        "{event:?}"
    );
    assert!(
        event.notice().contains("exited with status 3"),
        "{}",
        event.notice()
    );
    assert!(event.tail.contains("built"));
    assert!(reg.has_pending("conv"));
    assert!(
        !reg.has_pending("other"),
        "reports belong to their conversation"
    );
    let taken = reg.take_for_model("conv");
    assert_eq!(taken.len(), 1);
    assert!(reg.take_for_model("conv").is_empty(), "given once");
}

#[tokio::test]
async fn no_report_without_notify_or_after_a_requested_kill() {
    let ws = ws("quiet");
    let reg = Arc::new(ProcessRegistry::default());
    let tool = bash(&ws, &reg, "conv", false);
    start(&tool, json!({"command": "true", "background": true}), &ws).await;
    let manage = ProcessManage::new(reg.clone(), "conv");
    let id = start(
        &bash(&ws, &reg, "conv", true),
        json!({"command": "sleep 30", "background": true}),
        &ws,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let out = manage
        .run(
            json!({"action": "kill", "process_id": id}),
            &ToolContext::new(&ws),
        )
        .await
        .unwrap();
    assert!(out.content.contains("exited"), "{}", out.content);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!reg.has_pending("conv"), "{:?}", reg.take_for_model("conv"));
}

#[tokio::test]
async fn an_exit_the_model_already_waited_for_is_not_repeated() {
    let ws = ws("seen");
    let reg = Arc::new(ProcessRegistry::default());
    let mut rx = reg.subscribe();
    let id = start(
        &bash(&ws, &reg, "conv", true),
        json!({"command": "sleep 0.2", "background": true}),
        &ws,
    )
    .await;
    let manage = ProcessManage::new(reg.clone(), "conv");
    manage
        .run(
            json!({"action": "wait", "process_id": id, "timeout": 10}),
            &ToolContext::new(&ws),
        )
        .await
        .unwrap();
    // People still see it.
    assert!(matches!(
        next_event(&mut rx).await.kind,
        EventKind::Exited { .. }
    ));
    assert!(!reg.has_pending("conv"));
}

#[tokio::test]
async fn watched_lines_are_reported_without_flooding() {
    let ws = ws("watch");
    let reg = Arc::new(ProcessRegistry::default());
    let mut rx = reg.subscribe();
    let tool = bash(&ws, &reg, "conv", true);
    start(
        &tool,
        json!({
            "command": "for i in $(seq 1 50); do echo \"ERROR $i\"; echo fine; done; sleep 0.5",
            "background": true,
            "watch": ["ERROR", "/never \\d+/"],
        }),
        &ws,
    )
    .await;
    let mut matched = Vec::new();
    loop {
        let e = next_event(&mut rx).await;
        match e.kind {
            EventKind::Exited { .. } => break,
            EventKind::Matched { .. } => matched.push(e),
            EventKind::WatchStopped => panic!("not that many reports"),
            EventKind::Heartbeat { .. } => panic!("no heartbeat was asked for"),
        }
    }
    assert_eq!(
        matched.len(),
        1,
        "one report inside the interval: {matched:?}"
    );
    let EventKind::Matched {
        pattern,
        lines,
        more,
    } = &matched[0].kind
    else {
        unreachable!()
    };
    assert_eq!(pattern, "ERROR");
    assert_eq!(lines[0], "ERROR 1");
    assert!(
        lines.len() <= 10 && lines.len() + more <= 50,
        "{lines:?} +{more}"
    );
}

#[tokio::test]
async fn bad_watch_patterns_are_refused() {
    let ws = ws("badwatch");
    let reg = Arc::new(ProcessRegistry::default());
    let tool = bash(&ws, &reg, "conv", true);
    let err = tool
        .run(
            json!({"command": "true", "background": true, "watch": ["/(/"]}),
            &ToolContext::new(&ws),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("bad watch regex"), "{err}");
}

#[tokio::test]
async fn the_next_tool_result_carries_waiting_reports() {
    let ws = ws("boundary");
    let reg = Arc::new(ProcessRegistry::default());
    let mut rx = reg.subscribe();
    let base: Arc<dyn Toolbox> =
        Arc::new(casper_core::tool::Registry::new().with(bash(&ws, &reg, "conv", true)));
    let tools = WithProcessNotices::new(base, reg.clone(), "conv");
    let ctx = ToolContext::new(&ws);
    let call = |args: Value| ToolCall {
        id: "c".into(),
        name: "bash".into(),
        arguments: args,
    };
    tools
        .execute(
            &call(json!({"command": "echo hi; exit 1", "background": true})),
            &ctx,
        )
        .await
        .unwrap();
    next_event(&mut rx).await;
    let out = tools
        .execute(&call(json!({"command": "echo next"})), &ctx)
        .await
        .unwrap();
    assert!(out.content.starts_with("next"), "{}", out.content);
    assert!(out.content.contains("not from the user"), "{}", out.content);
    assert!(
        out.content.contains("exited with status 1"),
        "{}",
        out.content
    );
    let again = tools
        .execute(&call(json!({"command": "echo third"})), &ctx)
        .await
        .unwrap();
    assert!(!again.content.contains("Background process"), "once only");
}
