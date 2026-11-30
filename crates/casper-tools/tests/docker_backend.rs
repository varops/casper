//! The Docker backend against a fake `docker` program that records every
//! call and emulates a container sharing the workspace path (it runs
//! `exec` locally). No real container is ever started.

use casper_core::{Tool, ToolContext};
use casper_tools::docker::{DockerBox, DockerConfig, DockerUser};
use casper_tools::process::{ProcessManage, ProcessRegistry};
use casper_tools::shell::{Bash, Executor};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const FAKE_DOCKER: &str = r#"#!/bin/bash
dir="$(dirname "$0")"
log="$dir/calls.log"; state="$dir/state"; mkdir -p "$state"
printf '%s' "$*" | tr '\n' '~' >> "$log"; echo >> "$log"
[ -n "$OPENAI_API_KEY$FAKE_SECRET_TOKEN" ] && echo "SECRET VISIBLE" >> "$log"
case "$1" in
  version) echo "27.1.0"; exit 0;;
  inspect) name="${@: -1}"; if [ -f "$state/$name" ]; then echo true; exit 0; fi; echo "No such object: $name" >&2; exit 1;;
  run) while [ $# -gt 0 ]; do [ "$1" = "--name" ] && name="$2"; shift; done
       [ -f "$state/$name" ] && { echo "Conflict" >&2; exit 125; }
       echo "${CASPER_FAKE_PID:-0}" > "$state/$name"; echo "fakeid"; exit 0;;
  rm) shift; [ "$1" = "-f" ] && shift; rm -f "$state/$1"; exit 0;;
  ps) for f in "$state"/*; do [ -f "$f" ] && printf '%s\t%s\n' "$(basename "$f")" "$(cat "$f")"; done; exit 0;;
  exec) shift
        while [ $# -gt 0 ]; do case "$1" in -i) shift;; -w|-e) shift 2;; *) break;; esac; done
        name="$1"; shift
        [ -f "$state/$name" ] || { echo "No such container: $name" >&2; exit 1; }
        exec "$@";;
esac
echo "fake docker: unknown command $1" >&2; exit 2
"#;

struct Setup {
    ws: PathBuf,
    bin: PathBuf,
    _root: casper_testkit::TempDir,
}

fn setup(tag: &str) -> Setup {
    let root = casper_testkit::TempDir::new(&format!("docker-{tag}"));
    let ws = root.join("ws");
    let bin = root.join("bin");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    casper_testkit::write_executable(&bin.join("docker"), FAKE_DOCKER);
    Setup {
        ws: ws.canonicalize().unwrap(),
        bin,
        _root: root,
    }
}

fn boxed(s: &Setup, tweak: impl FnOnce(&mut DockerConfig)) -> Arc<DockerBox> {
    let mut config = DockerConfig::new(&s.ws);
    config.program = s.bin.join("docker");
    config.audit = Some(s.bin.join("audit.jsonl"));
    tweak(&mut config);
    Arc::new(DockerBox::new(config))
}

fn calls(s: &Setup) -> Vec<String> {
    std::fs::read_to_string(s.bin.join("calls.log"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

fn count(s: &Setup, prefix: &str) -> usize {
    calls(s).iter().filter(|c| c.starts_with(prefix)).count()
}

#[tokio::test]
async fn the_container_is_made_once_reused_and_hardened() {
    let s = setup("reuse");
    std::fs::create_dir_all(s.ws.join(".git")).unwrap();
    let b = boxed(&s, |c| c.network = false);
    let (out, code) = b
        .exec("pwd; echo hi > made.txt", Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out.trim(),
        s.ws.display().to_string(),
        "starts in the workspace"
    );
    assert_eq!(
        std::fs::read_to_string(s.ws.join("made.txt")).unwrap(),
        "hi\n"
    );
    let (out, code) = b.exec("exit 4", Duration::from_secs(10)).await.unwrap();
    assert_eq!(code, 4, "{out}");
    assert_eq!(count(&s, "run "), 1, "{:?}", calls(&s));
    assert_eq!(count(&s, "exec "), 2);
    let run = calls(&s)
        .into_iter()
        .find(|c| c.starts_with("run "))
        .unwrap();
    let ws = s.ws.display().to_string();
    for needed in [
        format!("-v {ws}:{ws}"),
        format!("-v {ws}/.git:{ws}/.git:ro"),
        "--cap-drop ALL".to_string(),
        "--security-opt no-new-privileges".to_string(),
        "--network none".to_string(),
        "--user ".to_string(),
        "--label casper.agent=1".to_string(),
        format!("-w {ws}"),
    ] {
        assert!(run.contains(&needed), "{needed} missing from {run}");
    }
    assert!(!calls(&s).iter().any(|c| c.contains("SECRET VISIBLE")));
    let audit = std::fs::read_to_string(s.bin.join("audit.jsonl")).unwrap();
    assert!(
        audit.contains("docker_command") && audit.contains("exit 4"),
        "{audit}"
    );
}

#[tokio::test]
async fn a_git_entry_made_by_a_command_is_disarmed_and_refused() {
    let s = setup("git");
    let b = boxed(&s, |_| {});
    let err = b
        .exec(
            "mkdir -p sub/.git && echo x > sub/.git/config",
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
    assert!(err.contains(".git"), "{err}");
    assert!(!s.ws.join("sub/.git").exists(), "disarmed");
}

#[tokio::test]
async fn a_new_git_folder_recreates_the_container_with_it_read_only() {
    let s = setup("newgit");
    let b = boxed(&s, |_| {});
    b.exec("true", Duration::from_secs(10)).await.unwrap();
    std::fs::create_dir_all(s.ws.join("repo/.git")).unwrap();
    b.exec("true", Duration::from_secs(10)).await.unwrap();
    let runs: Vec<String> = calls(&s)
        .into_iter()
        .filter(|c| c.starts_with("run "))
        .collect();
    assert_eq!(runs.len(), 2, "{:?}", calls(&s));
    assert!(runs[1].contains("repo/.git:ro"), "{}", runs[1]);
    assert!(count(&s, "rm -f ") >= 1);
}

#[tokio::test]
async fn a_timeout_stops_the_command_inside_the_container() {
    let s = setup("timeout");
    let b = boxed(&s, |_| {});
    let err = b
        .exec("sleep 2; touch late.txt", Duration::from_millis(400))
        .await
        .unwrap_err();
    assert!(err.contains("timed out"), "{err}");
    assert!(
        calls(&s)
            .iter()
            .any(|c| c.starts_with("exec ") && c.contains("kill -TERM"))
    );
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(!s.ws.join("late.txt").exists(), "the command was stopped");
}

#[tokio::test]
async fn background_processes_run_in_the_container_and_stop_there() {
    let s = setup("bg");
    let b = boxed(&s, |_| {});
    let reg = Arc::new(ProcessRegistry::default());
    let bash = Bash::with_executor(Executor::Docker(b.clone())).with_processes(reg.clone(), "c");
    let manage = ProcessManage::new(reg.clone(), "c");
    let ctx = ToolContext::new(&s.ws);
    let out = bash
        .run(
            json!({"command": "echo started; read line; echo got $line; sleep 30; touch late.txt", "background": true}),
            &ctx,
        )
        .await
        .unwrap();
    let v: Value = serde_json::from_str(&out.content).unwrap();
    let id = v["process_id"].as_str().unwrap().to_string();
    let send = manage
        .run(
            json!({"action": "submit", "process_id": id, "data": "ping"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(!send.is_error, "{}", send.content);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let log = manage
        .run(json!({"action": "log", "process_id": id}), &ctx)
        .await
        .unwrap();
    assert!(log.content.contains("got ping"), "{}", log.content);
    let killed = manage
        .run(json!({"action": "kill", "process_id": id}), &ctx)
        .await
        .unwrap();
    assert!(
        killed.content.contains("exited"),
        "{}\n{:#?}",
        killed.content,
        calls(&s)
    );
    assert!(
        calls(&s)
            .iter()
            .any(|c| c.starts_with("exec ") && c.contains("kill -TERM"))
    );
}

#[tokio::test]
async fn idle_and_exit_remove_the_container() {
    let s = setup("idle");
    let b = boxed(&s, |c| c.user = DockerUser::Root);
    b.exec("true", Duration::from_secs(10)).await.unwrap();
    assert!(
        !b.reap_if_idle(Duration::from_secs(3600)).await,
        "not idle yet"
    );
    assert!(b.reap_if_idle(Duration::ZERO).await);
    assert!(!s.bin.join("state").join(b.name()).exists());
    b.exec("true", Duration::from_secs(10)).await.unwrap();
    assert_eq!(count(&s, "run "), 2, "made again on the next command");
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn clean_removes_containers_whose_casper_is_gone() {
    let s = setup("clean");
    let state = s.bin.join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("casper-dead"), "999999999").unwrap();
    std::fs::write(state.join("casper-alive"), std::process::id().to_string()).unwrap();
    let removed = casper_tools::docker::clean(&s.bin.join("docker"), false).unwrap();
    assert_eq!(removed, ["casper-dead"]);
    assert!(state.join("casper-alive").exists());
    let removed = casper_tools::docker::clean(&s.bin.join("docker"), true).unwrap();
    assert_eq!(removed, ["casper-alive"]);
}

#[tokio::test]
async fn without_docker_commands_are_refused_not_run_elsewhere() {
    let s = setup("missing");
    let b = boxed(&s, |c| {
        c.program = Path::new("/nonexistent/docker").to_path_buf()
    });
    let err = b
        .exec("touch ran.txt", Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err.contains("cannot be run"), "{err}");
    assert!(!s.ws.join("ran.txt").exists());
}
