//! File tools at the gate: `patch` asks like `write_file` and `edit_file`
//! (a multi-file patch is shown as written); `search_files` reads only.

use casper_approval::{Gate, SessionAllows, gate};
use serde_json::json;

#[test]
fn patch_asks_like_the_other_writers() {
    for (tool, args) in [
        ("write_file", json!({"path": "a", "content": "x"})),
        ("edit_file", json!({"path": "a", "old": "x", "new": "y"})),
        ("patch", json!({"path": "a", "old": "x", "new": "y"})),
        (
            "patch",
            json!({"path": "a", "edits": [{"old": "x", "new": "y"}]}),
        ),
    ] {
        match gate(tool, &args, true) {
            Gate::Ask(prompt) => {
                assert_eq!(prompt.tool, tool);
                assert!(!prompt.dangerous);
                assert_eq!(prompt.detail, args.to_string(), "{tool}");
                assert_eq!(
                    SessionAllows::scope(&prompt).as_deref(),
                    Some(format!("{tool} for the rest of the session").as_str())
                );
            }
            other => panic!("{tool} did not ask: {other:?}"),
        }
    }
}

#[test]
fn a_patch_text_is_shown_as_written() {
    let text = "*** Begin Patch\n*** Delete File: old.txt\n*** End Patch";
    match gate("patch", &json!({"patch": text}), true) {
        Gate::Ask(prompt) => {
            assert_eq!(prompt.detail, text);
            assert_eq!(prompt.phrase, "patch requires approval");
        }
        other => panic!("patch did not ask: {other:?}"),
    }
}

#[test]
fn searching_files_needs_no_approval() {
    assert!(matches!(
        gate("search_files", &json!({"pattern": "TODO"}), false),
        Gate::Allow
    ));
}
