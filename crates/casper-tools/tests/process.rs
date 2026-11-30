//! Background processes: start, read, feed, wait, stop; scoped to their
//! conversation; the same guards as a foreground command.

use casper_core::{Tool, ToolContext};
use casper_tools::host::HostShell;
use casper_tools::process::{ProcessManage, ProcessRegistry};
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
    let root = casper_testkit::TempDir::new(&format!("proc-{tag}"));
    let ws = root.join("ws");
    let home = root.join("home");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    (root, ws, home)
}

fn tools(
    ws: &std::path::Path,
    home: &std::path::Path,
    reg: &Arc<ProcessRegistry>,
    owner: &str,
) -> (Bash, ProcessManage) {
    let bash = Bash::with_executor(Executor::Host(HostShell::new(
        ws,
        vec![home.to_path_buf()],
        None,
    )))
    .with_processes(reg.clone(), owner);
    (bash, ProcessManage::new(reg.clone(), owner))
}

async fn call(tool: &dyn Tool, args: Value, ctx: &ToolContext) -> Value {
    let out = tool.run(args, ctx).await.unwrap();
    assert!(!out.is_error, "{}", out.content);
    serde_json::from_str(&out.content).unwrap_or(Value::String(out.content))
}

#[tokio::test]
async fn a_background_process_is_read_fed_waited_on_and_stopped() {
    let (_root, ws, home) = setup("life");
    let reg = Arc::new(ProcessRegistry::default());
    let (bash, pm) = tools(&ws, &home, &reg, "s1");
    let ctx = ToolContext::new(&ws);

    let started = call(
        &bash,
        json!({"command": "echo ready; read line; echo got:$line; sleep 30", "background": true}),
        &ctx,
    )
    .await;
    let id = started["process_id"].as_str().unwrap().to_string();
    assert!(id.starts_with("proc_"));

    tokio::time::sleep(Duration::from_millis(300)).await;
    let polled = call(
        &pm,
        json!({"action": "poll", "process_id": &id[5..9]}),
        &ctx,
    )
    .await;
    assert_eq!(
        polled["new_output"], "ready\n",
        "a prefix finds it: {polled}"
    );
    let again = call(&pm, json!({"action": "poll", "process_id": id}), &ctx).await;
    assert_eq!(again["new_output"], "", "poll returns only what is new");

    call(
        &pm,
        json!({"action": "submit", "process_id": id, "data": "hello"}),
        &ctx,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let log = call(
        &pm,
        json!({"action": "log", "process_id": id, "offset": 0}),
        &ctx,
    )
    .await;
    assert_eq!(log["output"], "ready\ngot:hello\n");

    let listed = call(&pm, json!({"action": "list"}), &ctx).await;
    assert!(
        listed["processes"][0]["status"]
            .as_str()
            .unwrap()
            .starts_with("running")
    );

    let killed = call(&pm, json!({"action": "kill", "process_id": id}), &ctx).await;
    assert!(
        killed["status"].as_str().unwrap().starts_with("exited"),
        "{killed}"
    );
}

#[tokio::test]
async fn wait_returns_the_exit_and_the_tail() {
    let (_root, ws, home) = setup("wait");
    let reg = Arc::new(ProcessRegistry::default());
    let (bash, pm) = tools(&ws, &home, &reg, "s1");
    let ctx = ToolContext::new(&ws);
    let started = call(
        &bash,
        json!({"command": "echo one; sleep 0.2; echo two; exit 3", "background": true}),
        &ctx,
    )
    .await;
    let waited = call(
        &pm,
        json!({"action": "wait", "process_id": started["process_id"], "timeout": 10}),
        &ctx,
    )
    .await;
    assert_eq!(waited["status"], "exited with 3");
    assert_eq!(waited["output_tail"], "one\ntwo\n");
}

#[tokio::test]
async fn processes_belong_to_their_conversation() {
    let (_root, ws, home) = setup("owner");
    let reg = Arc::new(ProcessRegistry::default());
    let (bash, _) = tools(&ws, &home, &reg, "mine");
    let (_, theirs) = tools(&ws, &home, &reg, "theirs");
    let ctx = ToolContext::new(&ws);
    let started = call(
        &bash,
        json!({"command": "sleep 30", "background": true}),
        &ctx,
    )
    .await;
    let id = started["process_id"].as_str().unwrap();
    let out = theirs
        .run(json!({"action": "kill", "process_id": id}), &ctx)
        .await
        .unwrap();
    assert!(out.is_error && out.content.contains("no background process"));
    let listed = theirs.run(json!({"action": "list"}), &ctx).await.unwrap();
    assert!(listed.content.contains("No background processes"));
    reg.kill_all();
}

#[tokio::test]
async fn the_same_guards_apply_and_no_conversation_means_no_background() {
    let (_root, ws, home) = setup("guards");
    let reg = Arc::new(ProcessRegistry::default());
    let (bash, _) = tools(&ws, &home, &reg, "s1");
    let ctx = ToolContext::new(&ws);
    let out = bash
        .run(json!({"command": format!("cat {}/credentials.env", home.display()), "background": true}), &ctx)
        .await
        .unwrap();
    assert!(
        out.is_error && out.content.contains("Casper's own data"),
        "{}",
        out.content
    );

    let plain = Bash::with_executor(Executor::Host(HostShell::new(&ws, vec![], None)));
    let out = plain
        .run(json!({"command": "sleep 1", "background": true}), &ctx)
        .await
        .unwrap();
    assert!(out.is_error && out.content.contains("not available here"));
}

#[tokio::test]
async fn kill_stops_everything_the_process_started() {
    let (_root, ws, home) = setup("group");
    let reg = Arc::new(ProcessRegistry::default());
    let (bash, pm) = tools(&ws, &home, &reg, "s1");
    let ctx = ToolContext::new(&ws);
    let marker = format!("casper-proc-child-{}", std::process::id());
    let started = call(
        &bash,
        json!({"command": format!("sh -c 'exec -a {marker} sleep 60' & sleep 60"), "background": true}),
        &ctx,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let running = || {
        std::process::Command::new("pgrep")
            .args(["-f", &marker])
            .output()
            .map(|o| !o.stdout.is_empty())
            .unwrap_or(false)
    };
    assert!(running(), "the grandchild runs");
    call(
        &pm,
        json!({"action": "kill", "process_id": started["process_id"]}),
        &ctx,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!running(), "the whole group is gone");
}
