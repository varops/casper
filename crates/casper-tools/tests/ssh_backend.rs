//! The SSH backend against a fake `ssh` that records every call and runs
//! the remote command locally (a separate folder plays the remote
//! workspace). No real connection is ever made.

use casper_core::{Reach, Remote, Tool, ToolContext};
use casper_tools::file_state::{FileState, Guarded, Tracked};
use casper_tools::process::{ProcessManage, ProcessRegistry};
use casper_tools::shell::{Bash, Executor};
use casper_tools::ssh::{HostKeyCheck, SshConfig, SshHost};
#[cfg(target_os = "linux")]
use casper_tools::{EditFile, Patch, SearchFiles};
use casper_tools::{ReadFile, WriteFile};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const FAKE_SSH: &str = r#"#!/bin/bash
dir="$(dirname "$0")"; log="$dir/calls.log"
printf '%s' "$*" | tr '\n' '~' >> "$log"; echo >> "$log"
[ -n "$OPENAI_API_KEY$FAKE_SECRET_TOKEN" ] && echo "SECRET VISIBLE" >> "$log"
host=""; op=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o|-p|-i|-l) shift 2;;
    -O) op="$2"; shift 2;;
    -n|-T) shift;;
    --) shift; break;;
    *) if [ -z "$host" ]; then host="$1"; shift; else break; fi;;
  esac
done
[ -n "$op" ] && exit 0
if [ "$host" = "unreachable" ]; then
  echo "ssh: connect to host unreachable port 22: Connection refused" >&2; exit 255
fi
exec sh -c "$*"
"#;

struct Setup {
    remote: PathBuf,
    local: PathBuf,
    bin: PathBuf,
    _root: casper_testkit::TempDir,
}

fn setup(tag: &str) -> Setup {
    let root = casper_testkit::TempDir::new(&format!("ssh-{tag}"));
    let s = Setup {
        remote: root.join("remote"),
        local: root.join("local"),
        bin: root.join("bin"),
        _root: root,
    };
    for d in [&s.remote, &s.local, &s.bin] {
        std::fs::create_dir_all(d).unwrap();
    }
    // Written by another process: a program another test thread starts at
    // that moment cannot hold it open for writing (ETXTBSY when run).
    casper_testkit::write_executable(&s.bin.join("ssh"), FAKE_SSH);
    Setup {
        remote: s.remote.canonicalize().unwrap(),
        ..s
    }
}

fn host(s: &Setup, name: &str) -> Arc<SshHost> {
    Arc::new(SshHost::new(SshConfig {
        program: s.bin.join("ssh"),
        host: name.into(),
        user: Some("dev".into()),
        port: None,
        key: None,
        workspace: Some(s.remote.clone()),
        host_key_check: HostKeyCheck::AcceptNew,
        control_dir: s.bin.clone(),
        audit: Some(s.bin.join("audit.jsonl")),
    }))
}

fn ctx(s: &Setup, h: &Arc<SshHost>) -> ToolContext {
    ToolContext::new(&s.local).with_reach(Reach::Remote(Remote(h.clone())))
}

fn calls(s: &Setup) -> Vec<String> {
    std::fs::read_to_string(s.bin.join("calls.log"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

#[tokio::test]
async fn commands_run_remotely_through_one_multiplexed_checked_connection() {
    let s = setup("exec");
    let h = host(&s, "box");
    let (out, code) = h
        .exec("pwd; echo hi > made.txt; exit 5", Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(code, 5, "{out}");
    assert_eq!(out.trim(), s.remote.display().to_string());
    assert!(s.remote.join("made.txt").exists());
    assert!(!s.local.join("made.txt").exists());
    let call = &calls(&s)[0];
    for needed in [
        "ControlMaster=auto",
        "ControlPersist=600",
        "StrictHostKeyChecking=accept-new",
        "BatchMode=yes",
        "-l dev",
    ] {
        assert!(call.contains(needed), "{needed} missing: {call}");
    }
    assert!(call.contains(&format!("ControlPath={}/%C", s.bin.display())));
    assert!(!call.contains("StrictHostKeyChecking=no"));
    assert!(!calls(&s).iter().any(|c| c.contains("SECRET VISIBLE")));
    let audit = std::fs::read_to_string(s.bin.join("audit.jsonl")).unwrap();
    assert!(
        audit.contains("ssh_command") && audit.contains("dev@box"),
        "{audit}"
    );
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn file_tools_read_write_edit_patch_and_search_on_the_remote_host() {
    let s = setup("files");
    let h = host(&s, "box");
    let c = ctx(&s, &h);
    let out = WriteFile
        .run(json!({"path": "notes.txt", "content": "alpha\nbeta\n"}), &c)
        .await
        .unwrap();
    assert!(!out.is_error, "{}", out.content);
    assert_eq!(
        std::fs::read_to_string(s.remote.join("notes.txt")).unwrap(),
        "alpha\nbeta\n"
    );
    assert!(!s.local.join("notes.txt").exists(), "nothing local");
    let read = ReadFile
        .run(json!({"path": "notes.txt"}), &c)
        .await
        .unwrap();
    assert!(read.content.contains("1\talpha"), "{}", read.content);
    EditFile
        .run(
            json!({"path": "notes.txt", "old": "beta", "new": "gamma"}),
            &c,
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(s.remote.join("notes.txt")).unwrap(),
        "alpha\ngamma\n"
    );
    let patched = Patch
        .run(
            json!({"patch": "*** Begin Patch\n*** Add File: sub/new.md\n+hello\n*** Update File: notes.txt\n@@\n alpha\n-gamma\n+delta\n*** End Patch"}),
            &c,
        )
        .await;
    // sub/ does not exist remotely: all-or-nothing, nothing written.
    assert!(patched.is_err(), "{patched:?}");
    assert_eq!(
        std::fs::read_to_string(s.remote.join("notes.txt")).unwrap(),
        "alpha\ngamma\n"
    );
    std::fs::create_dir_all(s.remote.join("sub")).unwrap();
    let patched = Patch
        .run(
            json!({"patch": "*** Begin Patch\n*** Add File: sub/new.md\n+hello\n*** Update File: notes.txt\n@@\n alpha\n-gamma\n+delta\n*** End Patch"}),
            &c,
        )
        .await
        .unwrap();
    assert!(!patched.is_error, "{}", patched.content);
    assert_eq!(
        std::fs::read_to_string(s.remote.join("sub/new.md")).unwrap(),
        "hello\n"
    );
    assert_eq!(
        std::fs::read_to_string(s.remote.join("notes.txt")).unwrap(),
        "alpha\ndelta\n"
    );
    let found = SearchFiles
        .run(json!({"pattern": "delta"}), &c)
        .await
        .unwrap();
    assert!(
        found.content.contains("notes.txt:2:delta"),
        "{}",
        found.content
    );
    assert!(
        found.content.contains("searched on dev@box"),
        "{}",
        found.content
    );
    let names = SearchFiles
        .run(json!({"pattern": "*.md", "target": "files"}), &c)
        .await
        .unwrap();
    assert!(names.content.contains("sub/new.md"), "{}", names.content);
    let missing = ReadFile.run(json!({"path": "nope.txt"}), &c).await;
    assert!(missing.is_err());
    // A new file keeps the usual mode; an existing one keeps its own.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        s.remote.join("notes.txt"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    WriteFile
        .run(json!({"path": "notes.txt", "content": "x\n"}), &c)
        .await
        .unwrap();
    let mode = std::fs::metadata(s.remote.join("notes.txt"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[tokio::test]
async fn the_stale_file_guard_works_over_ssh() {
    let s = setup("guard");
    let h = host(&s, "box");
    let c = ctx(&s, &h);
    std::fs::write(s.remote.join("a.txt"), "one\n").unwrap();
    let state = Arc::new(FileState::default());
    let read = Tracked::new(ReadFile, state.clone());
    let write = Guarded::new(WriteFile, state.clone());
    read.run(json!({"path": "a.txt"}), &c).await.unwrap();
    std::fs::write(s.remote.join("a.txt"), "changed remotely\n").unwrap();
    let out = write
        .run(json!({"path": "a.txt", "content": "mine\n"}), &c)
        .await
        .unwrap();
    assert!(
        out.is_error && out.content.contains("changed since you read it"),
        "{}",
        out.content
    );
    assert_eq!(
        std::fs::read_to_string(s.remote.join("a.txt")).unwrap(),
        "changed remotely\n"
    );
}

#[tokio::test]
async fn background_processes_run_remotely_and_a_timeout_stops_the_remote_command() {
    let s = setup("bg");
    let h = host(&s, "box");
    let reg = Arc::new(ProcessRegistry::default());
    let bash = Bash::with_executor(Executor::Ssh(h.clone())).with_processes(reg.clone(), "c");
    let manage = ProcessManage::new(reg.clone(), "c");
    let c = ctx(&s, &h);
    let out = bash
        .run(
            json!({"command": "echo remote-$(pwd); sleep 30; touch late.txt", "background": true}),
            &c,
        )
        .await
        .unwrap();
    let v: Value = serde_json::from_str(&out.content).unwrap();
    let id = v["process_id"].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let log = manage
        .run(json!({"action": "log", "process_id": id}), &c)
        .await
        .unwrap();
    assert!(
        log.content
            .contains(&format!("remote-{}", s.remote.display())),
        "{}",
        log.content
    );
    let killed = manage
        .run(json!({"action": "kill", "process_id": id}), &c)
        .await
        .unwrap();
    assert!(killed.content.contains("exited"), "{}", killed.content);

    let err = h
        .exec("sleep 2; touch late2.txt", Duration::from_millis(400))
        .await
        .unwrap_err();
    assert!(err.contains("timed out"), "{err}");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(!s.remote.join("late.txt").exists() && !s.remote.join("late2.txt").exists());
}

#[tokio::test]
async fn an_unreachable_host_is_reported_not_worked_around() {
    let s = setup("down");
    let h = host(&s, "unreachable");
    let err = h.exec("true", Duration::from_secs(10)).await.unwrap_err();
    assert!(err.contains("could not reach dev@unreachable"), "{err}");
    assert!(h.probe().is_err());
    assert_eq!(
        host(&s, "box").probe().unwrap(),
        std::process::Command::new("uname")
            .arg("-n")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap()
    );
}

#[test]
#[cfg(target_os = "linux")]
fn the_socket_folder_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let home = casper_testkit::TempDir::new("ssh-home");
    let dir = casper_tools::ssh::control_dir(&home).unwrap();
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700, "{}", dir.display());
}
