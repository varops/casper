//! `bash` options: `workdir`, `timeout` in seconds, moving a long command
//! to the background by itself, `pty: true`, and secret variables passed on
//! purpose. Host executor, each test with its own workspace and home.

use casper_core::{PathGuard, Tool, ToolContext};
use casper_tools::env_pass::{EnvPass, skills_for};
use casper_tools::host::HostShell;
use casper_tools::process::{EventKind, ProcessManage, ProcessRegistry};
use casper_tools::shell::{Bash, Executor};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn setup(tag: &str) -> (casper_testkit::TempDir, PathBuf, PathBuf) {
    let root = casper_testkit::TempDir::new(&format!("bashopt-{tag}"));
    let ws = root.join("ws");
    let home = root.join("home");
    std::fs::create_dir_all(ws.join("sub dir")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let (ws, home) = (ws.canonicalize().unwrap(), home.canonicalize().unwrap());
    (root, ws, home)
}

fn host(ws: &Path, home: &Path) -> HostShell {
    HostShell::new(ws, vec![home.join(".casper")], None)
}

fn ctx(ws: &Path, home: &Path) -> ToolContext {
    ToolContext::new(ws).with_paths(PathGuard::for_home(home))
}

#[tokio::test]
async fn workdir_and_timeout_in_seconds() {
    let (_root, ws, home) = setup("workdir");
    let tool = Bash::with_executor(Executor::Host(host(&ws, &home)));
    let ctx = ctx(&ws, &home);
    let out = tool
        .run(json!({"command": "pwd", "workdir": "sub dir"}), &ctx)
        .await
        .unwrap();
    assert!(!out.is_error, "{}", out.content);
    assert!(out.content.trim().ends_with("sub dir"), "{}", out.content);
    // Outside the workspace, or not a folder: refused.
    let err = tool
        .run(json!({"command": "pwd", "workdir": ".."}), &ctx)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("outside"), "{err}");
    std::fs::write(ws.join("file.txt"), "x").unwrap();
    let err = tool
        .run(json!({"command": "pwd", "workdir": "file.txt"}), &ctx)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not a folder"), "{err}");
    // `timeout` is seconds.
    let started = std::time::Instant::now();
    let err = tool
        .run(json!({"command": "sleep 20", "timeout": 1}), &ctx)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("timed out after 1s"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(10));
    // The schema offers both forms.
    let spec = tool.spec();
    assert!(spec.parameters["properties"]["timeout"].is_object());
    assert!(spec.parameters["properties"]["timeout_ms"].is_object());
    assert!(spec.parameters["properties"]["workdir"].is_object());
    assert!(spec.parameters["properties"]["pty"].is_object());
}

#[tokio::test]
async fn a_long_command_moves_to_the_background_by_itself() {
    let (_root, ws, home) = setup("autobg");
    let reg = Arc::new(ProcessRegistry::default());
    let mut reports = reg.subscribe();
    let tool = Bash::with_executor(Executor::Host(host(&ws, &home)))
        .with_processes(reg.clone(), "s-auto")
        .with_auto_background(Some(Duration::from_secs(1)));
    assert!(tool.spec().description.contains("moves to the background"));
    let ctx = ctx(&ws, &home);
    // A quick command returns as usual.
    let quick = tool
        .run(json!({"command": "echo quick"}), &ctx)
        .await
        .unwrap();
    assert_eq!(quick.content.trim(), "quick");
    let started = std::time::Instant::now();
    let out = tool
        .run(json!({"command": "echo begun; sleep 3; echo ended"}), &ctx)
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_millis(2_800));
    let v: Value = serde_json::from_str(&out.content).unwrap();
    assert_eq!(v["moved_to_background"], true);
    assert!(v["note"].as_str().unwrap().contains("longer than 1s"));
    let id = v["process_id"].as_str().unwrap().to_string();
    assert_eq!(
        reg.list("s-auto")
            .iter()
            .map(|p| p.id.clone())
            .collect::<Vec<_>>(),
        vec![id.clone()]
    );
    let event = tokio::time::timeout(Duration::from_secs(10), reports.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.process_id, id);
    assert!(matches!(event.kind, EventKind::Exited { code: 0, .. }));
    // Off by default: the same command just runs.
    let plain = Bash::with_executor(Executor::Host(host(&ws, &home)))
        .with_processes(reg.clone(), "s-plain");
    let out = plain
        .run(json!({"command": "sleep 1.2; echo done"}), &ctx)
        .await
        .unwrap();
    assert_eq!(out.content.trim(), "done");
}

#[tokio::test]
async fn pty_commands_see_a_terminal_and_take_input() {
    let (_root, ws, home) = setup("pty");
    let reg = Arc::new(ProcessRegistry::default());
    let tool =
        Bash::with_executor(Executor::Host(host(&ws, &home))).with_processes(reg.clone(), "s-pty");
    let ctx = ctx(&ws, &home);
    let out = tool
        .run(
            json!({"command": "if [ -t 0 ] && [ -t 1 ]; then echo on-a-tty; else echo no-tty; fi", "pty": true}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(out.content.contains("on-a-tty"), "{}", out.content);
    let piped = tool
        .run(
            json!({"command": "if [ -t 1 ]; then echo on-a-tty; else echo no-tty; fi"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(piped.content.contains("no-tty"), "{}", piped.content);

    // In the background, driven with process_manage.
    let started = tool
        .run(
            json!({"command": "read -r name; echo \"hello $name\"", "pty": true, "background": true}),
            &ctx,
        )
        .await
        .unwrap();
    let v: Value = serde_json::from_str(&started.content).unwrap();
    assert!(v["note"].as_str().unwrap().contains("terminal"));
    let id = v["process_id"].as_str().unwrap().to_string();
    let pm = ProcessManage::new(reg.clone(), "s-pty");
    let sent = pm
        .run(
            json!({"action": "submit", "process_id": id, "data": "casper"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(!sent.is_error, "{}", sent.content);
    let waited = pm
        .run(
            json!({"action": "wait", "process_id": id, "timeout": 10}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(
        waited.content.contains("hello casper"),
        "{}",
        waited.content
    );
}

#[tokio::test]
async fn skill_and_configured_variables_are_passed_others_are_not() {
    let (_root, ws, home) = setup("env");
    let skills = skills_for("bash-env-test-conversation");
    let pass = EnvPass::new(
        vec!["LISTED_TOKEN".into()],
        |name| match name {
            "LISTED_TOKEN" => Some("listed-value".into()),
            "DEPLOY_API_KEY" => Some("skill-value".into()),
            "OPENAI_API_KEY" => Some("casper-own-value".into()),
            _ => None,
        },
        |name| name == "OPENAI_API_KEY",
    )
    .with_skills(skills.clone());
    let tool = Bash::with_executor(Executor::Host(host(&ws, &home))).with_env(pass);
    let ctx = ctx(&ws, &home);
    let show = json!({"command": "echo \"[${LISTED_TOKEN:-}] [${DEPLOY_API_KEY:-}] [${OPENAI_API_KEY:-}]\""});
    let out = tool.run(show.clone(), &ctx).await.unwrap();
    assert_eq!(out.content.trim(), "[listed-value] [] []");
    // A loaded skill declares DEPLOY_API_KEY (and asks for Casper's own key,
    // which is never passed for a skill).
    skills.add(["DEPLOY_API_KEY".to_string(), "OPENAI_API_KEY".to_string()]);
    let out = tool.run(show, &ctx).await.unwrap();
    assert_eq!(out.content.trim(), "[listed-value] [skill-value] []");
}
