//! "Did you mean": names close to a path that does not exist, for
//! `read_file`'s error.

use casper_core::{Reach, ToolContext};
use std::path::{Component, Path, PathBuf};

/// How many names to suggest.
const MAX_SUGGESTIONS: usize = 5;
/// Entries looked at when searching the workspace for the same file name.
const WALK_BUDGET: usize = 20_000;
const WALK_DEPTH: usize = 8;
/// Folders never searched.
const SKIP: [&str; 6] = [
    ".git",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    ".casper",
];

/// A note for an error about `requested` not existing: similar names in
/// the nearest folder that exists, and files with the same name elsewhere
/// in the workspace. Empty when there is nothing to suggest.
pub fn nearby(ctx: &ToolContext, requested: &str) -> String {
    if matches!(ctx.reach, Reach::Remote(_)) {
        return String::new();
    }
    let workspace = ctx
        .workspace
        .canonicalize()
        .unwrap_or_else(|_| ctx.workspace.clone());
    let candidate = if Path::new(requested).is_absolute() {
        PathBuf::from(requested)
    } else {
        workspace.join(requested)
    };
    let mut lexical = PathBuf::new();
    for c in candidate.components() {
        match c {
            Component::ParentDir => {
                lexical.pop();
            }
            Component::CurDir => {}
            other => lexical.push(other),
        }
    }
    // The nearest folder that exists, and the first name below it that
    // does not.
    let mut dir = lexical.clone();
    let mut missing = None;
    while !dir.is_dir() {
        missing = dir.file_name().map(|n| n.to_string_lossy().into_owned());
        if !dir.pop() {
            return String::new();
        }
    }
    let Some(missing) = missing else {
        return String::new();
    };
    // Only folders within reach are listed.
    if crate::resolve_for_read(ctx, &dir.display().to_string()).is_err() {
        return String::new();
    }
    let shown = |p: &Path| match p.strip_prefix(&workspace) {
        Ok(rel) if !rel.as_os_str().is_empty() => rel.display().to_string(),
        _ => p.display().to_string(),
    };
    let mut out: Vec<String> = Vec::new();
    let mut scored: Vec<(f64, String)> = std::fs::read_dir(&dir)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let score = similarity(&missing, &name);
                    (score >= 0.75 && name != ".git").then_some((score, name))
                })
                .collect()
        })
        .unwrap_or_default();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    for (_, name) in scored.into_iter().take(MAX_SUGGESTIONS) {
        let path = dir.join(&name);
        let mut label = shown(&path);
        if path.is_dir() {
            label.push('/');
        }
        out.push(label);
    }
    // The same file name somewhere else in the workspace.
    if let Some(file) = lexical
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        && workspace.is_dir()
        && lexical.starts_with(&workspace)
    {
        for found in same_name(&workspace, &file) {
            let label = shown(&found);
            if out.len() >= MAX_SUGGESTIONS {
                break;
            }
            if !out.contains(&label) && found != lexical {
                out.push(label);
            }
        }
    }
    if out.is_empty() {
        String::new()
    } else {
        format!("\nDid you mean: {}?", out.join(", "))
    }
}

/// 0.0 (unlike) to 1.0 (the same), case-insensitive.
fn similarity(a: &str, b: &str) -> f64 {
    let (a, b) = (a.to_lowercase(), b.to_lowercase());
    if a == b {
        return 1.0;
    }
    let stem = |s: &str| s.split('.').next().unwrap_or("").to_string();
    let jw = strsim::jaro_winkler(&a, &b);
    // `config.yml` for `config.yaml`: same stem, another extension.
    if !stem(&a).is_empty() && stem(&a) == stem(&b) {
        return jw.max(0.9);
    }
    jw.max(strsim::normalized_levenshtein(&a, &b))
}

/// Files called `name` under `root`, breadth first, within the budget.
fn same_name(root: &Path, name: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut queue = std::collections::VecDeque::from([(root.to_path_buf(), 0usize)]);
    let mut seen = 0usize;
    while let Some((dir, depth)) = queue.pop_front() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > WALK_BUDGET {
                return found;
            }
            let entry_name = entry.file_name().to_string_lossy().into_owned();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if depth < WALK_DEPTH && !SKIP.contains(&entry_name.as_str()) {
                    queue.push_back((entry.path(), depth + 1));
                }
            } else if entry_name == name {
                found.push(entry.path());
                if found.len() >= MAX_SUGGESTIONS {
                    return found;
                }
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_close_to_a_missing_path() {
        let ws = casper_testkit::TempDir::new("suggest");
        std::fs::create_dir_all(ws.join("src/deep")).unwrap();
        std::fs::write(ws.join("src/main.rs"), "").unwrap();
        std::fs::write(ws.join("src/deep/config.yaml"), "").unwrap();
        std::fs::write(ws.join("README.md"), "").unwrap();
        let ctx = ToolContext::new(&ws);
        let hint = nearby(&ctx, "src/mian.rs");
        assert!(hint.contains("src/main.rs"), "{hint}");
        let hint = nearby(&ctx, "readme.md");
        assert!(hint.contains("README.md"), "{hint}");
        let hint = nearby(&ctx, "config.yaml");
        assert!(hint.contains("src/deep/config.yaml"), "{hint}");
        let hint = nearby(&ctx, "src/deep/config.yml");
        assert!(hint.contains("src/deep/config.yaml"), "{hint}");
        let hint = nearby(&ctx, "srcc/main.rs");
        assert!(hint.contains("src/"), "{hint}");
        assert_eq!(nearby(&ctx, "zzzzqqq.txt"), "");
        // Nothing outside the workspace is listed.
        assert_eq!(nearby(&ctx, "/etc/passwdd"), "");
        let _ = std::fs::remove_dir_all(&ws);
    }
}
