//! `patch`: fuzzy replace, several edits, multi-file patches; all-or-nothing
//! and under the same guards as `write_file`.

use casper_core::{Reach, Tool, ToolContext};
use casper_tools::Patch;
use serde_json::{Value, json};
use std::path::Path;

fn tmp(tag: &str) -> casper_testkit::TempDir {
    casper_testkit::TempDir::canonical(&format!("patch-{tag}"))
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

async fn apply(ctx: &ToolContext, args: Value) -> Result<String, String> {
    match Patch.run(args, ctx).await {
        Ok(out) if !out.is_error => Ok(out.content),
        Ok(out) => Err(out.content),
        Err(e) => Err(e.to_string()),
    }
}

#[tokio::test]
async fn fuzzy_replace_keeps_indentation_and_crlf() {
    let ws = tmp("fuzzy");
    let file = ws.join("app.py");
    std::fs::write(
        &file,
        "class App:\r\n    def run(self):\r\n        if ready:\r\n            go()\r\n",
    )
    .unwrap();
    let ctx = ToolContext::new(&ws);
    // The model's copy has no indentation and LF endings.
    let out = apply(
        &ctx,
        json!({"path": "app.py", "old": "if ready:\n    go()", "new": "if ready:\n    log()\n    go()"}),
    )
    .await
    .unwrap();
    assert!(out.contains("matched ignoring indentation"), "{out}");
    assert!(
        out.contains("log()"),
        "the result shows the new lines: {out}"
    );
    assert_eq!(
        read(&file),
        "class App:\r\n    def run(self):\r\n        if ready:\r\n            log()\r\n            go()\r\n"
    );
}

#[tokio::test]
async fn ambiguity_is_reported_and_replace_all_opts_in() {
    let ws = tmp("ambiguous");
    let file = ws.join("a.txt");
    std::fs::write(&file, "x = 1\ny = 2\nx = 1\n").unwrap();
    let ctx = ToolContext::new(&ws);
    let err = apply(
        &ctx,
        json!({"path": "a.txt", "old": "x = 1", "new": "x = 3"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("matches 2 places"), "{err}");
    assert!(err.contains("lines 1, 3"), "{err}");
    assert_eq!(read(&file), "x = 1\ny = 2\nx = 1\n", "nothing written");
    apply(
        &ctx,
        json!({"path": "a.txt", "old": "x = 1", "new": "x = 3", "replace_all": true}),
    )
    .await
    .unwrap();
    assert_eq!(read(&file), "x = 3\ny = 2\nx = 3\n");
}

#[tokio::test]
async fn several_edits_are_all_or_nothing() {
    let ws = tmp("edits");
    let file = ws.join("cfg.toml");
    std::fs::write(&file, "name = \"a\"\nport = 1\n").unwrap();
    let ctx = ToolContext::new(&ws);
    let err = apply(
        &ctx,
        json!({"path": "cfg.toml", "edits": [
            {"old": "name = \"a\"", "new": "name = \"b\""},
            {"old": "missing = 1", "new": "x"}
        ]}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("edit 2"), "{err}");
    assert!(err.contains("nothing was written"), "{err}");
    assert_eq!(read(&file), "name = \"a\"\nport = 1\n");

    let out = apply(
        &ctx,
        json!({"path": "cfg.toml", "edits": [
            {"old": "name = \"a\"", "new": "name = \"b\""},
            {"old": "port = 1", "new": "port = 2"}
        ]}),
    )
    .await
    .unwrap();
    assert!(out.contains("2 edits"), "{out}");
    assert_eq!(read(&file), "name = \"b\"\nport = 2\n");
}

#[tokio::test]
async fn multi_file_patch_adds_updates_moves_and_deletes() {
    let ws = tmp("multi");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(
        ws.join("src/lib.rs"),
        "pub fn a() -> u32 {\n    1\n}\n\npub fn b() -> u32 {\n    1\n}\n",
    )
    .unwrap();
    std::fs::write(ws.join("old.txt"), "bye\n").unwrap();
    std::fs::write(ws.join("rename.txt"), "keep\nchange\n").unwrap();
    let ctx = ToolContext::new(&ws);
    let patch = "*** Begin Patch\n\
*** Add File: docs/../NEW.md\n\
+# New\n\
+text\n\
*** Update File: src/lib.rs\n\
@@ pub fn b() -> u32 {\n\
-    1\n\
+    2\n\
*** Update File: rename.txt\n\
*** Move to: renamed.txt\n\
\x20keep\n\
-change\n\
+changed\n\
*** Delete File: old.txt\n\
*** End Patch\n";
    std::fs::create_dir_all(ws.join("docs")).unwrap();
    let out = apply(&ctx, json!({ "patch": patch })).await.unwrap();
    assert!(out.contains("added"), "{out}");
    assert!(out.contains("updated"), "{out}");
    assert!(out.contains("moved"), "{out}");
    assert!(out.contains("deleted"), "{out}");
    assert_eq!(read(&ws.join("NEW.md")), "# New\ntext\n");
    assert_eq!(
        read(&ws.join("src/lib.rs")),
        "pub fn a() -> u32 {\n    1\n}\n\npub fn b() -> u32 {\n    2\n}\n"
    );
    assert_eq!(read(&ws.join("renamed.txt")), "keep\nchanged\n");
    assert!(!ws.join("rename.txt").exists());
    assert!(!ws.join("old.txt").exists());
}

#[tokio::test]
async fn a_failing_operation_leaves_every_file_untouched() {
    let ws = tmp("atomic");
    std::fs::write(ws.join("a.txt"), "one\n").unwrap();
    std::fs::write(ws.join("b.txt"), "two\n").unwrap();
    let ctx = ToolContext::new(&ws);
    let patch = "*** Begin Patch\n\
*** Update File: a.txt\n\
-one\n\
+ONE\n\
*** Delete File: b.txt\n\
*** Update File: b-missing.txt\n\
-x\n\
+y\n\
*** End Patch";
    let err = apply(&ctx, json!({ "patch": patch })).await.unwrap_err();
    assert!(err.contains("does not exist"), "{err}");
    assert_eq!(read(&ws.join("a.txt")), "one\n");
    assert_eq!(read(&ws.join("b.txt")), "two\n");

    // A hunk whose context is not there: nothing written either.
    let patch = "*** Update File: a.txt\n-one\n+ONE\n*** Update File: b.txt\n-zzz\n+y\n";
    let err = apply(&ctx, json!({ "patch": patch })).await.unwrap_err();
    assert!(err.contains("hunk 1 of"), "{err}");
    assert_eq!(read(&ws.join("a.txt")), "one\n");

    // Adding a file that exists is refused.
    let patch = "*** Add File: a.txt\n+clobber\n";
    let err = apply(&ctx, json!({ "patch": patch })).await.unwrap_err();
    assert!(err.contains("already exists"), "{err}");
}

#[tokio::test]
async fn same_guards_as_write_file() {
    let root = tmp("guards");
    let ws = root.join("ws");
    std::fs::create_dir_all(ws.join(".git")).unwrap();
    std::fs::write(ws.join(".git/config"), "[core]\n").unwrap();
    std::fs::write(ws.join("a.txt"), "token\n").unwrap();
    let ctx = ToolContext::new(&ws);

    let err = apply(
        &ctx,
        json!({"path": ".git/config", "old": "[core]", "new": "[core]\nhooksPath=/tmp"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains(".git"), "{err}");
    let err = apply(
        &ctx,
        json!({"patch": "*** Add File: .git/hooks/pre-commit\n+evil\n"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains(".git"), "{err}");

    let outside = root.join("outside.txt");
    std::fs::write(&outside, "x\n").unwrap();
    let err = apply(
        &ctx,
        json!({"patch": format!("*** Delete File: {}\n", outside.display())}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("outside the workspace"), "{err}");
    assert!(outside.exists());

    let err = apply(
        &ctx,
        json!({"path": "a.txt", "old": "token", "new": "<redacted:API_KEY>"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("redaction marker"), "{err}");

    // Host mode: Casper's own home stays out of reach.
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("credentials.env"), "K=v\n").unwrap();
    let host = ToolContext::new(&ws).with_reach(Reach::Host {
        protected: vec![home.clone()],
        readable: vec![],
    });
    let err = apply(
        &host,
        json!({"path": home.join("credentials.env").display().to_string(), "old": "K=v", "new": "K=w"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("Casper's own data"), "{err}");
    // ... while a file outside the workspace is fine in host mode.
    apply(
        &host,
        json!({"path": outside.display().to_string(), "old": "x", "new": "y"}),
    )
    .await
    .unwrap();
    assert_eq!(read(&outside), "y\n");
}

#[tokio::test]
async fn already_applied_edits_are_recognised() {
    let ws = tmp("applied");
    std::fs::write(ws.join("a.txt"), "new text\n").unwrap();
    let ctx = ToolContext::new(&ws);
    let err = apply(
        &ctx,
        json!({"path": "a.txt", "old": "old text", "new": "new text"}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("may already be applied"), "{err}");
}
