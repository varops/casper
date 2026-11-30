//! A cheap syntax check after a file is written: JSON, YAML, and TOML,
//! by extension. A problem comes back as a warning on the tool's result
//! (the write itself has happened); other files are not looked at.

use std::path::Path;

/// Files above this size are not checked (the check must stay cheap).
const MAX_CHECKED_BYTES: usize = 2 * 1024 * 1024;

/// The warning for `text` written to `path`, or `None` when it parses or
/// is not a checked kind.
pub fn check(path: &Path, text: &str) -> Option<String> {
    if text.len() > MAX_CHECKED_BYTES {
        return None;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;
    let (kind, problem) = match ext.as_str() {
        "json" => ("JSON", json(text)),
        "yaml" | "yml" => ("YAML", yaml(text)),
        "toml" => ("TOML", toml_text(text)),
        _ => return None,
    };
    problem.map(|why| {
        format!(
            "warning: {} is not valid {kind}: {why}",
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        )
    })
}

fn json(text: &str) -> Option<String> {
    if text.trim().is_empty() {
        return None;
    }
    serde_json::from_str::<serde_json::Value>(text)
        .err()
        .map(|e| e.to_string())
}

fn yaml(text: &str) -> Option<String> {
    yaml_rust2::YamlLoader::load_from_str(text)
        .err()
        .map(|e| e.to_string())
}

fn toml_text(text: &str) -> Option<String> {
    toml::from_str::<toml::Table>(text).err().map(|e| {
        e.to_string()
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_string()
    })
}

/// A short unified diff of one edit: the changed lines with up to three
/// lines of context, at most `max_lines` lines long.
pub fn unified_diff(path: &str, before: &str, after: &str, max_lines: usize) -> String {
    let old: Vec<&str> = before.split('\n').collect();
    let new: Vec<&str> = after.split('\n').collect();
    // The common start and end bound the changed region.
    let mut start = 0;
    while start < old.len() && start < new.len() && old[start] == new[start] {
        start += 1;
    }
    let mut end_old = old.len();
    let mut end_new = new.len();
    while end_old > start && end_new > start && old[end_old - 1] == new[end_new - 1] {
        end_old -= 1;
        end_new -= 1;
    }
    if start == end_old && start == end_new {
        return String::new();
    }
    const CONTEXT: usize = 3;
    let from = start.saturating_sub(CONTEXT);
    let tail_old = (end_old + CONTEXT).min(old.len());
    let tail_new = (end_new + CONTEXT).min(new.len());
    let mut lines = vec![
        format!("--- a/{path}"),
        format!("+++ b/{path}"),
        format!(
            "@@ -{},{} +{},{} @@",
            from + 1,
            tail_old - from,
            from + 1,
            tail_new - from
        ),
    ];
    for line in &old[from..start] {
        lines.push(format!(" {line}"));
    }
    for line in &old[start..end_old] {
        lines.push(format!("-{line}"));
    }
    for line in &new[start..end_new] {
        lines.push(format!("+{line}"));
    }
    for line in &old[end_old..tail_old] {
        lines.push(format!(" {line}"));
    }
    if lines.len() > max_lines {
        let more = lines.len() - max_lines;
        lines.truncate(max_lines);
        lines.push(format!("… ({more} more diff lines)"));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broken_files_warn_good_ones_do_not() {
        let p = |n: &str| std::path::PathBuf::from(n);
        assert!(
            check(&p("a.json"), "{\"a\": 1,}")
                .unwrap()
                .contains("not valid JSON")
        );
        assert!(check(&p("a.json"), "{\"a\": [1, 2]}").is_none());
        assert!(
            check(&p("c.yaml"), "a: [1, 2\nb: c")
                .unwrap()
                .contains("YAML")
        );
        assert!(check(&p("c.yml"), "a:\n  - 1\n  - 2\nb: {x: y}\n").is_none());
        assert!(
            check(&p("Cargo.toml"), "[package\nname = 1")
                .unwrap()
                .contains("TOML")
        );
        assert!(check(&p("Cargo.toml"), "[package]\nname = \"x\"\n").is_none());
        assert!(check(&p("notes.md"), "{{{").is_none());
        assert!(check(&p("Makefile"), "{{{").is_none());
    }

    #[test]
    fn diffs_show_the_change_with_context() {
        let before = "a\nb\nc\nd\ne\nf\ng\nh\n";
        let after = "a\nb\nc\nd\nE\nf\ng\nh\n";
        let diff = unified_diff("x.txt", before, after, 40);
        assert_eq!(
            diff,
            "--- a/x.txt\n+++ b/x.txt\n@@ -2,7 +2,7 @@\n b\n c\n d\n-e\n+E\n f\n g\n h"
        );
        let grown = unified_diff("x", "one\n", "one\ntwo\nthree\n", 40);
        assert!(grown.contains("+two\n+three"), "{grown}");
        let long_new: String = (0..100).map(|i| format!("{i}\n")).collect();
        let cut = unified_diff("x", "", &long_new, 10);
        assert!(cut.ends_with("more diff lines)"), "{cut}");
        assert_eq!(unified_diff("x", "same", "same", 10), "");
    }
}
