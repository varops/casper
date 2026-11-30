use casper_core::{Tool, ToolContext};
use casper_tools::WriteFile;
use casper_tools::{EditFile, ReadFile, resolve_in_workspace};

fn ws() -> casper_testkit::TempDir {
    casper_testkit::TempDir::new("fs")
}

#[test]
fn rejects_parent_traversal() {
    let root = ws();
    let err = resolve_in_workspace(&root, "../etc/passwd").unwrap_err();
    assert!(
        format!("{err}").contains("outside") || format!("{err}").contains("escapes"),
        "{err}"
    );
}

#[test]
fn rejects_absolute_outside() {
    let root = ws();
    let err = resolve_in_workspace(&root, "/etc/passwd").unwrap_err();
    assert!(format!("{err}").contains("outside") || format!("{err}").contains("escapes"));
}

#[test]
fn rejects_symlink_escape() {
    let root = ws();
    let elsewhere = casper_testkit::TempDir::new("outside");
    let outside = elsewhere.join("target.txt");
    std::fs::write(&outside, "nope").unwrap();
    let link = root.join("link");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let err = resolve_in_workspace(&root, "link").unwrap_err();
    assert!(format!("{err}").contains("outside"));
}

#[tokio::test]
async fn read_and_edit_inside_workspace() {
    let root = ws();
    std::fs::write(root.join("a.txt"), "alpha beta\n").unwrap();
    let ctx = ToolContext::new(root.to_path_buf());

    let out = ReadFile
        .run(serde_json::json!({"path":"a.txt"}), &ctx)
        .await
        .unwrap();
    assert!(out.content.contains("alpha beta"));

    EditFile
        .run(
            serde_json::json!({"path":"a.txt","old":"beta","new":"gamma"}),
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join("a.txt")).unwrap(),
        "alpha gamma\n"
    );
}

#[tokio::test]
async fn ambiguous_edit_is_refused() {
    let root = ws();
    std::fs::write(root.join("b.txt"), "x x\n").unwrap();
    let ctx = ToolContext::new(root.to_path_buf());
    let err = EditFile
        .run(
            serde_json::json!({"path":"b.txt","old":"x","new":"y"}),
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(format!("{err}").contains("ambiguous"));
}

#[test]
fn rejects_dangling_symlink_target() {
    let root = ws();
    let elsewhere = casper_testkit::TempDir::new("outside");
    let outside = elsewhere.join("dangling.txt");
    let link = root.join("dangling");
    let _ = std::fs::remove_file(&link);
    let _ = std::fs::remove_file(&outside);
    std::os::unix::fs::symlink(&outside, &link).unwrap();

    let err = resolve_in_workspace(&root, "dangling").unwrap_err();
    assert!(
        format!("{err}").contains("outside") || format!("{err}").contains("symlink"),
        "{err}"
    );
}

#[test]
fn rejects_write_through_symlinked_directory() {
    let root = ws();
    let outside = casper_testkit::TempDir::new("outdir");
    let link = root.join("dirlink");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&outside, &link).unwrap();

    let err = resolve_in_workspace(&root, "dirlink/new.txt").unwrap_err();
    assert!(format!("{err}").contains("outside"), "{err}");
    assert!(!outside.join("new.txt").exists());
}

#[test]
fn rejects_traversal_out_of_a_real_subdirectory() {
    let root = ws();
    std::fs::create_dir_all(root.join("sub")).unwrap();
    let err = resolve_in_workspace(&root, "sub/../../etc/passwd").unwrap_err();
    assert!(format!("{err}").contains("outside") || format!("{err}").contains("escapes"));
}

#[tokio::test]
async fn write_file_refuses_symlinked_targets() {
    let root = ws();
    let outside = casper_testkit::TempDir::new("wext");

    let dangling = root.join("dl");
    let _ = std::fs::remove_file(&dangling);
    std::os::unix::fs::symlink(outside.join("x.txt"), &dangling).unwrap();

    let ctx = ToolContext::new(root.to_path_buf());
    let err = WriteFile
        .run(serde_json::json!({"path":"dl","content":"pwn"}), &ctx)
        .await
        .unwrap_err();
    assert!(format!("{err}").contains("symlink"), "{err}");
    assert!(!outside.join("x.txt").exists());

    let dir_link = root.join("dl2");
    let _ = std::fs::remove_file(&dir_link);
    std::os::unix::fs::symlink(&outside, &dir_link).unwrap();
    let err = WriteFile
        .run(
            serde_json::json!({"path":"dl2/new.txt","content":"pwn"}),
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(format!("{err}").contains("outside"), "{err}");
    assert!(!outside.join("new.txt").exists());
}

#[tokio::test]
async fn file_tools_refuse_git_paths() {
    let root = ws();
    std::fs::create_dir_all(root.join(".git")).unwrap();
    let ctx = ToolContext::new(root.to_path_buf());

    let err = WriteFile
        .run(
            serde_json::json!({"path":".git/config","content":"[core]\n\tfsmonitor = x\n"}),
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(format!("{err}").contains(".git"), "{err}");

    let err = EditFile
        .run(
            serde_json::json!({"path":".git/config","old":"a","new":"b"}),
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(format!("{err}").contains(".git"), "{err}");

    // Reads are still allowed.
    std::fs::write(root.join(".git/config"), "[core]\n").unwrap();
    ReadFile
        .run(serde_json::json!({"path":".git/config"}), &ctx)
        .await
        .unwrap();
}
