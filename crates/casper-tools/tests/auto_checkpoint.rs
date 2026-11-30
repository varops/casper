//! Automatic checkpoints: a file is saved once per turn before its first
//! change; restoring puts the turn back (removing files it created), under
//! the caller's reach rules, and can itself be undone.

use casper_core::{Reach, Tool, ToolContext};
use casper_tools::{
    AutoCheckpoints, CheckpointStore, CheckpointTool, Checkpointed, EditFile, Patch, WriteFile,
};
use serde_json::json;
use std::path::Path;
use std::sync::Arc;

fn tmp(tag: &str) -> casper_testkit::TempDir {
    casper_testkit::TempDir::canonical(&format!("autockpt-{tag}"))
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

fn ctx(ws: &Path, turn: u64) -> ToolContext {
    let mut ctx = ToolContext::new(ws);
    ctx.turn = turn;
    ctx
}

#[tokio::test]
async fn one_checkpoint_per_turn_with_each_files_state_before_its_first_change() {
    let root = tmp("turn");
    let ws = root.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("a.txt"), "a1\n").unwrap();
    let store_dir = root.join("checkpoints");
    let auto = Arc::new(AutoCheckpoints::new(CheckpointStore::new(&store_dir), &ws));
    let write = Checkpointed::new(WriteFile, auto.clone());
    let edit = Checkpointed::new(EditFile, auto.clone());
    let patch = Checkpointed::new(Patch, auto.clone());
    assert_eq!(write.spec().name, "write_file");
    assert!(write.spec().needs_approval);

    // Turn 7: three changes to a.txt, one new file.
    let t7 = ctx(&ws, 7);
    edit.run(json!({"path": "a.txt", "old": "a1", "new": "a2"}), &t7)
        .await
        .unwrap();
    write
        .run(json!({"path": "a.txt", "content": "a3\n"}), &t7)
        .await
        .unwrap();
    patch
        .run(json!({"patch": "*** Add File: b.txt\n+b1\n"}), &t7)
        .await
        .unwrap();
    // Turn 8: another change.
    let t8 = ctx(&ws, 8);
    write
        .run(json!({"path": "a.txt", "content": "a4\n"}), &t8)
        .await
        .unwrap();

    let store = CheckpointStore::new(&store_dir);
    let recent = store.recent(10).unwrap();
    assert_eq!(recent.len(), 2, "{recent:?}");
    let (newest, turn7) = (&recent[0], &recent[1]);
    assert!(newest.auto && turn7.auto);
    assert_eq!(turn7.files.len(), 2, "a.txt once, b.txt once: {turn7:?}");
    assert!(
        turn7.line(&ws).contains("a.txt, b.txt"),
        "{}",
        turn7.line(&ws)
    );

    // Rolling back turn 7 brings a.txt back to a1 and removes b.txt.
    let report = store
        .restore_auto(&turn7.id, &|p: &Path| {
            casper_tools::resolve_in_workspace(&ws, &p.display().to_string())
        })
        .unwrap();
    assert_eq!(report.restored, 1);
    assert_eq!(report.removed, 1);
    assert_eq!(read(&ws.join("a.txt")), "a1\n");
    assert!(!ws.join("b.txt").exists());

    // ... and the rollback itself can be rolled back.
    let undo = report.undo.clone().expect("an undo checkpoint");
    assert!(report.describe(&turn7.id).contains(&undo));
    store
        .restore_auto(&undo, &|p: &Path| {
            casper_tools::resolve_in_workspace(&ws, &p.display().to_string())
        })
        .unwrap();
    assert_eq!(read(&ws.join("a.txt")), "a4\n");
    assert_eq!(read(&ws.join("b.txt")), "b1\n");
}

#[tokio::test]
async fn refused_or_failed_calls_change_nothing_and_binaries_are_skipped() {
    let root = tmp("skip");
    let ws = root.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("blob.bin"), b"\0\x01\x02").unwrap();
    std::fs::write(ws.join("big.txt"), "x".repeat(4096)).unwrap();
    let store_dir = root.join("checkpoints");
    let auto = Arc::new(
        AutoCheckpoints::new(CheckpointStore::new(&store_dir), &ws).with_max_file_bytes(1024),
    );
    let write = Checkpointed::new(WriteFile, auto.clone());
    let t = ctx(&ws, 1);
    write
        .run(json!({"path": "blob.bin", "content": "text now"}), &t)
        .await
        .unwrap();
    write
        .run(json!({"path": "big.txt", "content": "small"}), &t)
        .await
        .unwrap();
    let store = CheckpointStore::new(&store_dir);
    let info = &store.recent(1).unwrap()[0];
    let reasons: Vec<&str> = info.skipped.iter().map(|(_, r)| r.as_str()).collect();
    assert_eq!(reasons, ["binary", "larger than 1 KiB"], "{info:?}");
    let report = store
        .restore_auto(&info.id, &|p: &Path| {
            casper_tools::resolve_in_workspace(&ws, &p.display().to_string())
        })
        .unwrap();
    assert_eq!(report.restored, 0);
    assert_eq!(report.skipped.len(), 2);
    assert!(report.describe(&info.id).contains("never copied"));
    assert_eq!(read(&ws.join("big.txt")), "small", "skipped files stay");
}

#[tokio::test]
async fn old_automatic_checkpoints_are_pruned_and_manual_ones_kept() {
    let root = tmp("prune");
    let ws = root.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("f.txt"), "0").unwrap();
    let store_dir = root.join("checkpoints");
    CheckpointStore::new(&store_dir)
        .create("manual-one", &ws)
        .unwrap();
    let auto = Arc::new(AutoCheckpoints::new(CheckpointStore::new(&store_dir), &ws).with_keep(3));
    let write = Checkpointed::new(WriteFile, auto);
    for turn in 1..=6u64 {
        write
            .run(
                json!({"path": "f.txt", "content": turn.to_string()}),
                &ctx(&ws, turn),
            )
            .await
            .unwrap();
    }
    let store = CheckpointStore::new(&store_dir);
    let ids = store.list().unwrap();
    let autos = ids.iter().filter(|id| id.starts_with("auto-")).count();
    assert_eq!(autos, 3, "{ids:?}");
    assert!(ids.contains(&"manual-one".to_string()));
}

#[tokio::test]
async fn restore_obeys_the_callers_reach_and_never_writes_git() {
    let root = tmp("reach");
    let ws = root.join("ws");
    let elsewhere = root.join("elsewhere");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("x.txt"), "before\n").unwrap();
    let store_dir = root.join("checkpoints");
    let host = ToolContext::new(&ws).with_reach(Reach::Host {
        protected: vec![root.join("home")],
        readable: vec![],
    });
    let mut host_turn = host.clone();
    host_turn.turn = 3;
    let auto = Arc::new(AutoCheckpoints::new(CheckpointStore::new(&store_dir), &ws));
    let write = Checkpointed::new(WriteFile, auto);
    let target = elsewhere.join("x.txt").display().to_string();
    write
        .run(json!({"path": target, "content": "after\n"}), &host_turn)
        .await
        .unwrap();
    let store = CheckpointStore::new(&store_dir);
    let id = store.recent(1).unwrap()[0].id.clone();

    // The checkpoint tool restores with the call's reach: in workspace mode
    // a file outside the workspace is refused, whole.
    let tool = CheckpointTool::new(CheckpointStore::new(&store_dir));
    let err = tool
        .run(
            json!({"action": "restore", "id": id}),
            &ToolContext::new(&ws),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("nothing was restored"), "{err}");
    assert_eq!(read(&elsewhere.join("x.txt")), "after\n");

    // In host mode it is restored.
    let out = tool
        .run(json!({"action": "restore", "id": id}), &host)
        .await
        .unwrap();
    assert!(
        out.content.contains("restored 1 file(s)"),
        "{}",
        out.content
    );
    assert_eq!(read(&elsewhere.join("x.txt")), "before\n");

    // A manifest edited to point into .git is refused.
    let manifest_path = store_dir.join(&id).join("manifest.json");
    let mut manifest: serde_json::Value = serde_json::from_str(&read(&manifest_path)).unwrap();
    std::fs::create_dir_all(ws.join(".git")).unwrap();
    manifest["files"][0]["path"] = json!(ws.join(".git/config").display().to_string());
    manifest["files"][0]["state"] = json!("absent");
    std::fs::write(&manifest_path, manifest.to_string()).unwrap();
    let err = tool
        .run(json!({"action": "restore", "id": id}), &host)
        .await
        .unwrap_err();
    assert!(err.to_string().contains(".git"), "{err}");

    // The listing names the files.
    let out = tool.run(json!({"action": "list"}), &host).await.unwrap();
    assert!(out.content.contains(&id), "{}", out.content);
}

#[tokio::test]
async fn a_restore_can_take_some_files_or_several_turns_and_the_copies_can_be_read() {
    let root = tmp("some");
    let ws = root.join("ws");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/a.rs"), "a1\n").unwrap();
    std::fs::write(ws.join("b.txt"), "b1\n").unwrap();
    let store_dir = root.join("checkpoints");
    let auto = Arc::new(AutoCheckpoints::new(CheckpointStore::new(&store_dir), &ws));
    let write = Checkpointed::new(WriteFile, auto.clone());
    // Turn 1 changes both and adds c.txt; turn 2 changes a.rs again.
    let t1 = ctx(&ws, 1);
    for (path, text) in [("src/a.rs", "a2\n"), ("b.txt", "b2\n"), ("c.txt", "c2\n")] {
        write
            .run(json!({"path": path, "content": text}), &t1)
            .await
            .unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(1100));
    write
        .run(json!({"path": "src/a.rs", "content": "a3\n"}), &ctx(&ws, 2))
        .await
        .unwrap();
    let store = CheckpointStore::new(&store_dir);
    let recent = store.recent(10).unwrap();
    let (turn2, turn1) = (recent[0].id.clone(), recent[1].id.clone());

    // What turn 1 saved, readable for a diff.
    let saved = store.saved_files(&turn1).unwrap();
    assert_eq!(saved.len(), 3, "{saved:?}");
    let a = saved.iter().find(|(p, _)| p.ends_with("src/a.rs")).unwrap();
    assert_eq!(a.1.as_deref(), Some(&b"a1\n"[..]));
    let c = saved.iter().find(|(p, _)| p.ends_with("c.txt")).unwrap();
    assert!(c.1.is_none(), "c.txt did not exist before turn 1");

    let tool = CheckpointTool::new(CheckpointStore::new(&store_dir));
    let here = ToolContext::new(&ws);
    // Only b.txt from turn 1.
    let out = tool
        .run(
            json!({"action": "restore", "id": turn1, "files": ["b.txt"]}),
            &here,
        )
        .await
        .unwrap();
    assert!(
        out.content.contains("restored 1 file(s)"),
        "{}",
        out.content
    );
    assert_eq!(read(&ws.join("b.txt")), "b1\n");
    assert_eq!(read(&ws.join("src/a.rs")), "a3\n", "left alone");
    assert!(ws.join("c.txt").exists(), "left alone");
    // A file the checkpoint does not hold: nothing at all.
    let err = tool
        .run(
            json!({"action": "restore", "id": turn1, "files": ["b.txt", "nope.rs"]}),
            &here,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("nope.rs"), "{err}");

    // Both turns, newest first: everything as before turn 1.
    let out = tool
        .run(json!({"action": "restore", "ids": [turn2, turn1]}), &here)
        .await
        .unwrap();
    assert_eq!(out.content.lines().count(), 2, "{}", out.content);
    assert_eq!(read(&ws.join("src/a.rs")), "a1\n");
    assert!(!ws.join("c.txt").exists());
    let err = tool
        .run(json!({"action": "restore", "ids": ["manual-1"]}), &here)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not an automatic"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}
