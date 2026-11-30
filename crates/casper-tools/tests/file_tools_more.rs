//! File tools: missing folders created within reach, a diff from
//! edit_file, syntax warnings after writes, "did you mean" for a missing
//! file, and credential locations and `.env` files never written or read.
//! Every case uses its own workspace and a fake home folder.

use casper_core::{PathGuard, Reach, Tool, ToolContext};
use casper_tools::file_search::listing;
use casper_tools::{EditFile, Patch, ReadFile, SearchFiles, WriteFile};
use serde_json::json;
use std::path::{Path, PathBuf};

fn setup(tag: &str) -> (casper_testkit::TempDir, PathBuf, PathBuf) {
    let root = casper_testkit::TempDir::new(&format!("ftm-{tag}"));
    let ws = root.join("ws");
    let home = root.join("home");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let (ws, home) = (ws.canonicalize().unwrap(), home.canonicalize().unwrap());
    (root, ws, home)
}

fn ctx(ws: &Path, home: &Path) -> ToolContext {
    ToolContext::new(ws).with_paths(PathGuard::for_home(home))
}

#[tokio::test]
async fn write_file_creates_missing_folders_within_reach_only() {
    let (_root, ws, home) = setup("mkdir");
    let ctx = ctx(&ws, &home);
    let out = WriteFile
        .run(json!({"path": "a/b/c/notes.txt", "content": "hi"}), &ctx)
        .await
        .unwrap();
    assert!(out.content.contains("created 3 folders"), "{}", out.content);
    assert_eq!(
        std::fs::read_to_string(ws.join("a/b/c/notes.txt")).unwrap(),
        "hi"
    );
    // Never inside .git, never outside the workspace.
    std::fs::create_dir_all(ws.join(".git")).unwrap();
    let err = WriteFile
        .run(
            json!({"path": ".git/hooks/x/pre-commit", "content": "x"}),
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains(".git"), "{err}");
    assert!(!ws.join(".git/hooks").exists());
    let err = WriteFile
        .run(json!({"path": "../escape/x.txt", "content": "x"}), &ctx)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("outside"), "{err}");
    assert!(!ws.parent().unwrap().join("escape").exists());
    // A link in the workspace leading out is not followed.
    std::os::unix::fs::symlink(&home, ws.join("link")).unwrap();
    let err = WriteFile
        .run(json!({"path": "link/new/x.txt", "content": "x"}), &ctx)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("outside"), "{err}");
    assert!(!home.join("new").exists());
}

#[tokio::test]
async fn credential_locations_are_never_written_in_host_mode() {
    let (_root, ws, home) = setup("creds");
    let casper_home = home.join(".casper");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/authorized_keys"), "old").unwrap();
    let ctx = ToolContext::new(&ws)
        .with_reach(Reach::Host {
            protected: vec![casper_home.clone()],
            readable: vec![],
        })
        .with_paths(PathGuard::for_home(&home));
    for path in [
        home.join(".ssh/authorized_keys"),
        home.join(".ssh/id_new"),
        home.join(".aws/credentials"),
        home.join(".kube/config"),
        home.join(".netrc"),
        home.join(".gnupg/gpg.conf"),
    ] {
        let p = path.display().to_string();
        let err = WriteFile
            .run(json!({"path": p, "content": "planted"}), &ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("credential"), "{p}: {err}");
    }
    assert_eq!(
        std::fs::read_to_string(home.join(".ssh/authorized_keys")).unwrap(),
        "old"
    );
    assert!(!home.join(".aws").exists(), "no folder made on the way");
    let err = EditFile
        .run(
            json!({"path": home.join(".ssh/authorized_keys").display().to_string(), "old": "old", "new": "x"}),
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("credential"), "{err}");
    let err = Patch
        .run(
            json!({"path": home.join(".ssh/authorized_keys").display().to_string(), "old": "old", "new": "x"}),
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("credential"), "{err}");
    // The client config is an ordinary file.
    WriteFile
        .run(
            json!({"path": home.join(".ssh/config").display().to_string(), "content": "Host x\n"}),
            &ctx,
        )
        .await
        .unwrap();
    // A configured extra path is refused too; the escape hatch lifts only
    // the built-in list.
    let extra = ctx
        .clone()
        .with_paths(PathGuard::for_home(&home).with_extra(vec![home.join("vault")]));
    let err = WriteFile
        .run(
            json!({"path": home.join("vault/db.txt").display().to_string(), "content": "x"}),
            &extra,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("protected_paths"), "{err}");
    let open = ctx
        .clone()
        .with_paths(PathGuard::for_home(&home).allowing_credentials(true));
    WriteFile
        .run(
            json!({"path": home.join(".netrc").display().to_string(), "content": "machine x"}),
            &open,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn env_and_credential_files_are_not_read_or_searched() {
    let (_root, ws, home) = setup("reads");
    std::fs::write(ws.join(".env"), "API_TOKEN=abc123secret\n").unwrap();
    std::fs::write(ws.join(".env.local"), "OTHER=abc123secret\n").unwrap();
    std::fs::write(ws.join(".env.example"), "API_TOKEN=\n").unwrap();
    std::fs::write(ws.join("app.txt"), "uses abc123secret? no\n").unwrap();
    let ctx = ctx(&ws, &home);
    for path in [".env", ".env.local"] {
        let err = ReadFile.run(json!({"path": path}), &ctx).await.unwrap_err();
        assert!(err.to_string().contains(".env"), "{path}: {err}");
    }
    let ok = ReadFile
        .run(json!({"path": ".env.example"}), &ctx)
        .await
        .unwrap();
    assert!(ok.content.contains("API_TOKEN="));
    let found = SearchFiles
        .run(
            json!({"pattern": "abc123secret", "hidden": true, "output": "files"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(found.content.contains("app.txt"), "{}", found.content);
    assert!(!found.content.contains(".env"), "{}", found.content);
    let err = SearchFiles
        .run(json!({"pattern": "abc", "path": ".env"}), &ctx)
        .await
        .unwrap_err();
    assert!(err.to_string().contains(".env"), "{err}");
    // Names are still listed (nothing is read).
    let (entries, _) = listing(&ctx, &ws, 1, 50);
    assert!(entries.iter().any(|e| e == "app.txt"), "{entries:?}");

    // Credential files in host mode.
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "PRIVATE").unwrap();
    let host = ctx.clone().with_reach(Reach::Host {
        protected: vec![],
        readable: vec![],
    });
    let err = ReadFile
        .run(
            json!({"path": home.join(".ssh/id_ed25519").display().to_string()}),
            &host,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("credential"), "{err}");
}

#[tokio::test]
async fn edit_file_returns_a_diff_and_writes_are_syntax_checked() {
    let (_root, ws, home) = setup("diff");
    let ctx = ctx(&ws, &home);
    std::fs::write(ws.join("lib.rs"), "fn a() {}\nfn b() {}\nfn c() {}\n").unwrap();
    let out = EditFile
        .run(
            json!({"path": "lib.rs", "old": "fn b() {}", "new": "fn b() { todo!() }"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(out.content.contains("--- a/lib.rs"), "{}", out.content);
    assert!(
        out.content.contains("-fn b() {}\n+fn b() { todo!() }"),
        "{}",
        out.content
    );

    let out = WriteFile
        .run(
            json!({"path": "conf/app.json", "content": "{\"a\": 1,}"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(
        out.content.contains("warning: app.json is not valid JSON"),
        "{}",
        out.content
    );
    let out = WriteFile
        .run(
            json!({"path": "conf/ok.yaml", "content": "a: 1\nb: [2, 3]\n"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(!out.content.contains("warning"), "{}", out.content);
    std::fs::write(ws.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
    let out = EditFile
        .run(
            json!({"path": "Cargo.toml", "old": "[package]", "new": "[package"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(out.content.contains("not valid TOML"), "{}", out.content);
    let out = Patch
        .run(
            json!({"patch": "*** Begin Patch\n*** Add File: bad.yaml\n+a: [1, 2\n*** End Patch"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(out.content.contains("not valid YAML"), "{}", out.content);
}

#[tokio::test]
async fn a_missing_file_suggests_names_nearby() {
    let (_root, ws, home) = setup("suggest");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/main.rs"), "fn main() {}\n").unwrap();
    let ctx = ctx(&ws, &home);
    let err = ReadFile
        .run(json!({"path": "src/mian.rs"}), &ctx)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("Did you mean: src/main.rs"),
        "{err}"
    );
    let err = ReadFile
        .run(json!({"path": "sr/main.rs"}), &ctx)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("src/"), "{err}");
}
