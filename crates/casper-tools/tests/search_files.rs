//! `search_files`: contents and names, .gitignore, binaries, paging, and the
//! same reach as `read_file`.

use casper_core::{Reach, Tool, ToolContext};
use casper_tools::SearchFiles;
use serde_json::{Value, json};
use std::path::Path;

fn tmp(tag: &str) -> casper_testkit::TempDir {
    casper_testkit::TempDir::canonical(&format!("search-{tag}"))
}

fn write(root: &Path, rel: &str, body: impl AsRef<[u8]>) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
}

async fn search(ctx: &ToolContext, args: Value) -> String {
    let out = SearchFiles.run(args.clone(), ctx).await.unwrap();
    assert!(!out.is_error, "{args}: {}", out.content);
    out.content
}

fn project(tag: &str) -> casper_testkit::TempDir {
    let ws = tmp(tag);
    write(
        &ws,
        "src/main.rs",
        "fn main() {\n    // TODO: wire it\n    run();\n}\n",
    );
    write(
        &ws,
        "src/lib.rs",
        "pub fn run() {\n    todo!(\"later\");\n}\n",
    );
    write(&ws, "notes/plan.md", "# Plan\n- TODO write docs\n");
    write(&ws, ".gitignore", "target/\n*.log\n");
    write(&ws, "target/debug/out.rs", "// TODO generated\n");
    write(&ws, "build.log", "TODO in a log\n");
    write(&ws, ".hidden/secret.txt", "TODO hidden\n");
    write(&ws, "image.bin", b"TODO\0\x01\x02binary");
    ws
}

#[tokio::test]
async fn finds_content_honouring_gitignore_hidden_and_binaries() {
    let ws = project("content");
    let ctx = ToolContext::new(&ws);
    let out = search(&ctx, json!({"pattern": "TODO"})).await;
    assert!(out.contains("src/main.rs\n  2: "), "{out}");
    assert!(
        out.contains("notes/plan.md\n  2: - TODO write docs"),
        "{out}"
    );
    // Smart case: lower-case would also find `todo!`; upper-case does not.
    assert!(!out.contains("src/lib.rs"), "{out}");
    for ignored in ["target/", "build.log", ".hidden", "image.bin"] {
        assert!(!out.contains(ignored), "{ignored} leaked: {out}");
    }
    assert!(out.contains("skipped 1 binary file"), "{out}");

    let out = search(&ctx, json!({"pattern": "todo"})).await;
    assert!(out.contains("src/lib.rs"), "smart case: {out}");

    // Hidden and ignored files on request; binaries never.
    let out = search(
        &ctx,
        json!({"pattern": "TODO", "hidden": true, "no_ignore": true}),
    )
    .await;
    assert!(out.contains(".hidden/secret.txt"), "{out}");
    assert!(out.contains("build.log"), "{out}");
    assert!(out.contains("target/debug/out.rs"), "{out}");
    assert!(!out.contains("image.bin\n"), "{out}");
}

#[tokio::test]
async fn literal_regex_glob_context_and_output_modes() {
    let ws = project("modes");
    let ctx = ToolContext::new(&ws);
    let out = search(&ctx, json!({"pattern": "todo!(", "literal": true})).await;
    assert!(out.contains("src/lib.rs\n  2:"), "{out}");

    let err = SearchFiles
        .run(json!({"pattern": "todo!("}), &ctx)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("literal=true"), "{err}");

    let out = search(
        &ctx,
        json!({"pattern": r"fn \w+\(", "glob": "*.rs", "context": 1}),
    )
    .await;
    assert!(
        out.contains("src/lib.rs\n  1: pub fn run() {\n  2- "),
        "{out}"
    );
    assert!(out.contains("src/main.rs\n  1: fn main() {"), "{out}");
    assert!(!out.contains("plan.md"), "{out}");

    let out = search(&ctx, json!({"pattern": "TODO", "output": "files"})).await;
    assert!(out.contains("src/main.rs (1 matching lines)"), "{out}");
    let out = search(&ctx, json!({"pattern": "TODO", "output": "count"})).await;
    assert!(out.contains("2 matching line(s) in 2 file(s)"), "{out}");

    let out = search(&ctx, json!({"pattern": "nothing-like-this"})).await;
    assert!(out.contains("no matches"), "{out}");
}

#[tokio::test]
async fn file_names_by_glob() {
    let ws = project("names");
    let ctx = ToolContext::new(&ws);
    let out = search(&ctx, json!({"pattern": "*.rs", "target": "files"})).await;
    assert!(out.contains("src/lib.rs\nsrc/main.rs"), "{out}");
    assert!(!out.contains("target/"), "{out}");
    let out = search(&ctx, json!({"pattern": "src/**/m*.rs", "target": "files"})).await;
    assert!(out.starts_with("src/main.rs"), "{out}");
    assert!(!out.contains("lib.rs"), "{out}");
    let out = search(
        &ctx,
        json!({"pattern": "*.md", "target": "files", "path": "notes"}),
    )
    .await;
    assert!(out.starts_with("notes/plan.md"), "{out}");
}

#[tokio::test]
async fn results_are_paged() {
    let ws = tmp("paging");
    let body: String = (1..=25).map(|i| format!("match {i}\n")).collect();
    write(&ws, "many.txt", body);
    let ctx = ToolContext::new(&ws);
    let out = search(&ctx, json!({"pattern": "match", "limit": 10})).await;
    assert!(out.contains("  10: match 10"), "{out}");
    assert!(!out.contains("match 11"), "{out}");
    assert!(out.contains("offset 10 shows them"), "{out}");
    let out = search(&ctx, json!({"pattern": "match", "limit": 10, "offset": 20})).await;
    assert!(out.contains("  21: match 21"), "{out}");
    assert!(out.contains("  25: match 25"), "{out}");
    assert!(!out.contains("  20: "), "{out}");
    assert!(out.contains("all shown"), "{out}");
}

#[tokio::test]
async fn huge_files_are_skipped() {
    let ws = tmp("huge");
    let mut big = "needle\n".repeat(10);
    big.push_str(&"x".repeat(casper_tools::file_search::MAX_FILE_BYTES as usize));
    write(&ws, "big.txt", big);
    write(&ws, "small.txt", "needle\n");
    let ctx = ToolContext::new(&ws);
    let out = search(&ctx, json!({"pattern": "needle"})).await;
    assert!(out.contains("small.txt"), "{out}");
    assert!(!out.contains("big.txt\n"), "{out}");
    assert!(out.contains("1 file(s) over 4 MiB"), "{out}");
}

#[tokio::test]
async fn workspace_mode_stays_in_the_workspace() {
    let ws = project("reach-ws");
    let outside = tmp("reach-outside");
    write(&outside, "x.txt", "TODO outside\n");
    std::os::unix::fs::symlink(&outside, ws.join("linked")).unwrap();
    let ctx = ToolContext::new(&ws);
    let err = SearchFiles
        .run(
            json!({"pattern": "TODO", "path": outside.display().to_string()}),
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("outside"), "{err}");
    // A symlink inside the workspace is not followed out of it.
    let out = search(&ctx, json!({"pattern": "outside", "no_ignore": true})).await;
    assert!(!out.contains("x.txt"), "{out}");
}

#[tokio::test]
async fn host_mode_skips_caspers_home_except_skills() {
    let root = tmp("reach-host");
    let ws = root.join("project");
    let home = root.join(".casper");
    write(&ws, "a.txt", "marker in project\n");
    write(&home, "credentials.env", "marker=secret\n");
    write(&home, "skills/demo/SKILL.md", "marker in a skill\n");
    let ctx = ToolContext::new(&ws).with_reach(Reach::Host {
        protected: vec![home.clone()],
        readable: vec![home.join("skills")],
    });
    let out = search(
        &ctx,
        json!({"pattern": "marker", "path": root.display().to_string(), "hidden": true}),
    )
    .await;
    assert!(out.contains("a.txt"), "{out}");
    assert!(out.contains("skills/demo/SKILL.md"), "{out}");
    assert!(!out.contains("credentials.env"), "{out}");
    assert!(!out.contains("secret"), "{out}");

    // Pointing straight at Casper's home is refused, its skills are not.
    let err = SearchFiles
        .run(
            json!({"pattern": "marker", "path": home.display().to_string()}),
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("Casper's own data"), "{err}");
    let out = search(
        &ctx,
        json!({"pattern": "marker", "path": home.join("skills").display().to_string()}),
    )
    .await;
    assert!(out.contains("SKILL.md"), "{out}");
}
