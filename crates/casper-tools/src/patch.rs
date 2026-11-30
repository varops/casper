//! `patch`: edit files when an exact `edit_file` is too brittle.
//!
//! Three forms, each all-or-nothing:
//! - `path` + `old` + `new`: one replacement found even when indentation or
//!   whitespace differ (see [`crate::fuzzy`]); it must match once (or
//!   `replace_all`), and an ambiguous match is reported with its lines.
//! - `path` + `edits`: several replacements in one file, applied in order to
//!   the text in memory; the file is written only if all of them apply.
//! - `patch`: a multi-file patch (add, update with context hunks, delete,
//!   move); nothing is written unless every operation applies.
//!
//! Every path goes through the same checks as `write_file`: the call's reach
//! (workspace only, or the host minus Casper's own data), never inside `.git`,
//! never a redaction marker. The file's line endings and byte-order mark are
//! kept.

use crate::files::{Fs, Kind};
use crate::fuzzy::{self, LineEndings, Strategy};
use crate::{has_git_component, resolve_for, schema, spec};
use async_trait::async_trait;
use casper_core::{Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use serde_json::json;
use std::path::{Path, PathBuf};

const TOOL: &str = "patch";
/// Files larger than this are not patched (use a script).
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Lines shown around a replacement in the result.
const SNIPPET_CONTEXT: usize = 2;
const SNIPPET_MAX_LINES: usize = 40;

pub struct Patch;

fn invalid(message: impl Into<String>) -> ToolError {
    ToolError::InvalidArgs {
        tool: TOOL.into(),
        message: message.into(),
    }
}

fn failed(message: impl Into<String>) -> ToolError {
    ToolError::Failed(message.into())
}

#[async_trait]
impl Tool for Patch {
    fn spec(&self) -> ToolSpec {
        spec(
            TOOL,
            "Edit files, all-or-nothing. Three forms: (1) path+old+new: replace `old` even if its \
             indentation or whitespace differs from the file (it must match once, or set \
             replace_all); the file's indentation and line endings are kept. (2) path+edits: \
             several {old,new} replacements in one file, applied in order. (3) patch: a \
             multi-file patch text:\n\
             *** Begin Patch\n\
             *** Add File: path\n+line\n\
             *** Update File: path\n*** Move to: new/path (optional)\n@@ optional line from \
             above the change\n context line\n-removed line\n+added line\n\
             *** Delete File: path\n\
             *** End Patch\n\
             Relative paths are in the workspace.",
            schema(
                json!({
                    "path": {"type": "string", "description": "forms 1 and 2: the file to edit"},
                    "old": {"type": "string", "description": "form 1: the text to replace"},
                    "new": {"type": "string", "description": "form 1: the replacement"},
                    "replace_all": {"type": "boolean", "description": "form 1: replace every match instead of requiring one"},
                    "edits": {
                        "type": "array",
                        "description": "form 2: replacements applied in order",
                        "items": {
                            "type": "object",
                            "properties": {
                                "old": {"type": "string"},
                                "new": {"type": "string"},
                                "replace_all": {"type": "boolean"}
                            },
                            "required": ["old", "new"],
                            "additionalProperties": false
                        }
                    },
                    "patch": {"type": "string", "description": "form 3: the patch text"}
                }),
                &[],
            ),
            true,
        )
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        let request = Request::parse(&args)?;
        // On a remote host every check and write is a round trip: the whole
        // plan runs off the async runtime.
        let ctx = ctx.clone();
        Fs::of(&ctx)
            .blocking(move |fs| {
                let plan = request.plan(&ctx, &fs)?;
                let mut summary = plan.summary.clone();
                // Written JSON, YAML, TOML and Lua files are checked.
                let warnings: Vec<String> = plan
                    .changes
                    .iter()
                    .filter_map(|c| {
                        c.content
                            .as_deref()
                            .and_then(|text| crate::syntax::check(&c.path, text))
                    })
                    .collect();
                apply(&fs, plan.changes)?;
                for warning in warnings {
                    summary.push('\n');
                    summary.push_str(&warning);
                }
                Ok(ToolOutput::ok(summary))
            })
            .await
    }
}

/// The files a call would change, resolved by the tool's own rules: what an
/// automatic checkpoint must snapshot first. Unparseable calls give none
/// (they fail before writing anything).
pub fn targets(args: &serde_json::Value, ctx: &ToolContext) -> Vec<PathBuf> {
    let Ok(request) = Request::parse(args) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    let mut add = |p: &str| {
        if let Ok(resolved) = resolve_for(ctx, p) {
            paths.push(resolved);
        }
    };
    match &request {
        Request::Edits { path, .. } => add(path),
        Request::Patch(ops) => {
            for op in ops {
                match op {
                    Op::Add { path, .. } | Op::Delete { path } => add(path),
                    Op::Update { path, move_to, .. } => {
                        add(path);
                        if let Some(to) = move_to {
                            add(to);
                        }
                    }
                }
            }
        }
    }
    paths
}

#[derive(Debug, Clone)]
struct Edit {
    old: String,
    new: String,
    all: bool,
}

enum Request {
    Edits { path: String, edits: Vec<Edit> },
    Patch(Vec<Op>),
}

impl Request {
    fn parse(args: &serde_json::Value) -> Result<Self, ToolError> {
        let text = |key: &str| args.get(key).and_then(|v| v.as_str());
        let has = |key: &str| args.get(key).is_some_and(|v| !v.is_null());
        if let Some(patch) = text("patch") {
            if has("path") || has("old") || has("new") || has("edits") {
                return Err(invalid(
                    "give either `patch`, or `path` with `old`/`new` or `edits`, not both",
                ));
            }
            return Ok(Request::Patch(parse_patch(patch).map_err(invalid)?));
        }
        let path = text("path")
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| invalid("give `patch`, or `path` with `old`/`new` or `edits`"))?
            .to_string();
        let mut edits = Vec::new();
        if let Some(list) = args.get("edits").and_then(|v| v.as_array()) {
            if has("old") || has("new") {
                return Err(invalid("give `old`/`new` or `edits`, not both"));
            }
            for (i, item) in list.iter().enumerate() {
                let field = |k: &str| {
                    item.get(k)
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                        .ok_or_else(|| invalid(format!("edits[{i}] needs a string `{k}`")))
                };
                edits.push(Edit {
                    old: field("old")?,
                    new: field("new")?,
                    all: item
                        .get("replace_all")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                });
            }
            if edits.is_empty() {
                return Err(invalid("`edits` is empty"));
            }
        } else {
            let old = text("old").ok_or_else(|| invalid("missing `old` (or `edits`)"))?;
            let new = text("new").ok_or_else(|| invalid("missing `new`"))?;
            edits.push(Edit {
                old: old.to_string(),
                new: new.to_string(),
                all: args
                    .get("replace_all")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            });
        }
        for (i, e) in edits.iter().enumerate() {
            if e.old.is_empty() {
                return Err(invalid(format!("edit {} has an empty `old`", i + 1)));
            }
        }
        Ok(Request::Edits { path, edits })
    }

    fn plan(&self, ctx: &ToolContext, fs: &Fs) -> Result<Plan, ToolError> {
        match self {
            Request::Edits { path, edits } => plan_edits(ctx, fs, path, edits),
            Request::Patch(ops) => plan_patch(ctx, fs, ops),
        }
    }
}

/// One file operation from a patch text.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    Add {
        path: String,
        content: String,
    },
    Delete {
        path: String,
    },
    Update {
        path: String,
        move_to: Option<String>,
        hunks: Vec<Hunk>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Hunk {
    /// The `@@` line: text from a line above the change, to place it.
    hint: Option<String>,
    /// (kind, text): ' ' context, '-' removed, '+' added.
    lines: Vec<(char, String)>,
}

impl Hunk {
    fn old_text(&self) -> String {
        self.side(&[' ', '-'])
    }

    fn new_text(&self) -> String {
        self.side(&[' ', '+'])
    }

    fn side(&self, kinds: &[char]) -> String {
        let lines: Vec<&str> = self
            .lines
            .iter()
            .filter(|(k, _)| kinds.contains(k))
            .map(|(_, t)| t.as_str())
            .collect();
        lines.join("\n")
    }
}

/// Parse a patch text. The `*** Begin Patch` / `*** End Patch` markers are
/// optional; anything before the first file header is refused rather than
/// guessed at.
fn parse_patch(text: &str) -> Result<Vec<Op>, String> {
    let text = fuzzy::normalize_newlines(text);
    let mut ops: Vec<Op> = Vec::new();
    let mut current: Option<Op> = None;
    let mut hunk: Option<Hunk> = None;

    fn flush_hunk(current: &mut Option<Op>, hunk: &mut Option<Hunk>) {
        if let (Some(Op::Update { hunks, .. }), Some(mut h)) = (current.as_mut(), hunk.take()) {
            // Blank context at the edges carries no information (and a blank
            // line before the next header is usually just spacing).
            let blank = |l: &(char, String)| l.0 == ' ' && l.1.trim().is_empty();
            while h.lines.last().is_some_and(blank) {
                h.lines.pop();
            }
            while h.lines.first().is_some_and(blank) {
                h.lines.remove(0);
            }
            if !h.lines.is_empty() || h.hint.is_some() {
                hunks.push(h);
            }
        }
    }
    fn header<'a>(line: &'a str, name: &str) -> Option<&'a str> {
        line.strip_prefix("*** ")
            .and_then(|rest| rest.strip_prefix(name))
            .and_then(|rest| rest.strip_prefix(':'))
            .map(str::trim)
            .filter(|p| !p.is_empty())
    }

    for (number, line) in text.lines().enumerate() {
        let at = |msg: &str| format!("patch line {}: {msg}", number + 1);
        let trimmed = line.trim_end();
        if trimmed == "*** Begin Patch" {
            continue;
        }
        if trimmed == "*** End Patch" {
            break;
        }
        if trimmed == "*** End of File" {
            continue;
        }
        let new_op = if let Some(path) = header(trimmed, "Add File") {
            Some(Op::Add {
                path: path.to_string(),
                content: String::new(),
            })
        } else if let Some(path) = header(trimmed, "Delete File") {
            Some(Op::Delete {
                path: path.to_string(),
            })
        } else if let Some(path) = header(trimmed, "Update File") {
            Some(Op::Update {
                path: path.to_string(),
                move_to: None,
                hunks: Vec::new(),
            })
        } else if let Some(spec) = header(trimmed, "Move File") {
            let (from, to) = spec
                .split_once("->")
                .ok_or_else(|| at("`*** Move File:` needs `from -> to`"))?;
            Some(Op::Update {
                path: from.trim().to_string(),
                move_to: Some(to.trim().to_string()),
                hunks: Vec::new(),
            })
        } else {
            None
        };
        if let Some(op) = new_op {
            flush_hunk(&mut current, &mut hunk);
            if let Some(done) = current.take() {
                ops.push(done);
            }
            current = Some(op);
            continue;
        }
        if let Some(to) = header(trimmed, "Move to") {
            match current.as_mut() {
                Some(Op::Update { move_to, hunks, .. }) if hunks.is_empty() && hunk.is_none() => {
                    *move_to = Some(to.to_string());
                }
                _ => return Err(at("`*** Move to:` belongs right after `*** Update File:`")),
            }
            continue;
        }
        match current.as_mut() {
            None => {
                if trimmed.is_empty() {
                    continue;
                }
                return Err(at(
                    "expected a file header (`*** Add File:`, `*** Update File:`, `*** Delete File:`)",
                ));
            }
            Some(Op::Add { content, .. }) => {
                let Some(body) = line.strip_prefix('+') else {
                    if trimmed.is_empty() {
                        continue;
                    }
                    return Err(at("every line of an added file starts with `+`"));
                };
                content.push_str(body);
                content.push('\n');
            }
            Some(Op::Delete { .. }) => {
                if !trimmed.is_empty() {
                    return Err(at("a deleted file takes no lines"));
                }
            }
            Some(Op::Update { .. }) => {
                if let Some(rest) = line.strip_prefix("@@") {
                    flush_hunk(&mut current, &mut hunk);
                    let hint = hunk_hint(rest);
                    hunk = Some(Hunk {
                        hint: (!hint.is_empty()).then(|| hint.to_string()),
                        lines: Vec::new(),
                    });
                    continue;
                }
                let h = hunk.get_or_insert_with(Hunk::default);
                match line.chars().next() {
                    Some(kind @ (' ' | '-' | '+')) => {
                        h.lines.push((kind, line[1..].to_string()));
                    }
                    // A blank line inside a hunk is blank context.
                    None => h.lines.push((' ', String::new())),
                    Some(_) => {
                        return Err(at(
                            "hunk lines start with ' ' (context), '-' (remove) or '+' (add)",
                        ));
                    }
                }
            }
        }
    }
    flush_hunk(&mut current, &mut hunk);
    if let Some(done) = current.take() {
        ops.push(done);
    }
    if ops.is_empty() {
        return Err("the patch has no file operations".into());
    }
    for op in &ops {
        if let Op::Update {
            path,
            move_to: None,
            hunks,
        } = op
            && hunks.iter().all(|h| h.lines.is_empty())
        {
            return Err(format!("`*** Update File: {path}` has no changes"));
        }
    }
    Ok(ops)
}

/// The text of an `@@` line that places a hunk. Unified-diff line numbers
/// (`@@ -12,4 +12,5 @@ fn main`) are dropped: only the text after them
/// counts.
fn hunk_hint(rest: &str) -> &str {
    let rest = rest.trim();
    let numbers = rest.starts_with('-') && rest[1..].starts_with(|c: char| c.is_ascii_digit());
    let rest = if numbers {
        match rest.find("@@") {
            Some(at) => &rest[at + 2..],
            None => "",
        }
    } else {
        rest
    };
    rest.trim().trim_end_matches("@@").trim()
}

/// What will be written: every file's new content (or removal), checked.
struct Change {
    path: PathBuf,
    /// `None`: remove the file.
    content: Option<String>,
    /// What was there before (for rolling back a half-done commit).
    original: Option<Vec<u8>>,
}

struct Plan {
    changes: Vec<Change>,
    summary: String,
}

/// Resolve a path for writing with `write_file`'s checks.
fn writable(ctx: &ToolContext, fs: &Fs, requested: &str) -> Result<PathBuf, ToolError> {
    let resolved = resolve_for(ctx, requested)?;
    if has_git_component(&resolved) {
        return Err(failed(format!(
            "refusing to write inside .git ({requested}): git configuration is executed by the host"
        )));
    }
    crate::check_writable(ctx, &resolved)?;
    if matches!(fs.kind(&resolved), Ok(Some(Kind::Dir))) {
        return Err(failed(format!("{} is a directory", resolved.display())));
    }
    if let Some(parent) = resolved.parent()
        && !matches!(fs.kind(parent), Ok(Some(Kind::Dir)))
    {
        return Err(failed(format!(
            "parent directory does not exist: {}",
            parent.display()
        )));
    }
    Ok(resolved)
}

fn refuse_marker(text: &str) -> Result<(), ToolError> {
    if text.contains("<redacted:") {
        return Err(failed(
            "the new text contains a redaction marker; refusing to write a masked secret",
        ));
    }
    Ok(())
}

/// Read a text file for editing: its bytes, its line-ending style and the
/// `\n`-only body.
fn read_text(fs: &Fs, path: &Path) -> Result<(Vec<u8>, LineEndings, String), ToolError> {
    let len = match fs.kind(path) {
        Ok(Some(Kind::File { len })) => len,
        Ok(Some(_)) => return Err(failed(format!("read {}: not a file", path.display()))),
        Ok(None) => {
            return Err(failed(format!(
                "read {}: No such file or directory (os error 2)",
                path.display()
            )));
        }
        Err(e) => return Err(failed(format!("read {}: {e}", path.display()))),
    };
    if len > MAX_FILE_BYTES {
        return Err(failed(format!(
            "{} is {} bytes; patch edits files up to {} MiB",
            path.display(),
            len,
            MAX_FILE_BYTES / 1024 / 1024
        )));
    }
    let bytes = fs
        .read(path, MAX_FILE_BYTES)
        .map_err(|e| failed(format!("read {}: {e}", path.display())))?;
    if crate::file_search::looks_binary(&bytes) {
        return Err(failed(format!("{} is a binary file", path.display())));
    }
    let text = String::from_utf8(bytes.clone())
        .map_err(|_| failed(format!("{} is not UTF-8 text", path.display())))?;
    let (style, body) = LineEndings::detect(&text);
    Ok((bytes, style, body))
}

fn plan_edits(
    ctx: &ToolContext,
    fs: &Fs,
    requested: &str,
    edits: &[Edit],
) -> Result<Plan, ToolError> {
    let path = writable(ctx, fs, requested)?;
    let (original, style, mut body) = read_text(fs, &path)?;
    let shown = path.display().to_string();
    let mut notes = Vec::new();
    let mut touched: Vec<(usize, usize)> = Vec::new();
    for (i, edit) in edits.iter().enumerate() {
        refuse_marker(&edit.new)?;
        let old = fuzzy::normalize_newlines(&edit.old);
        let new = fuzzy::normalize_newlines(&edit.new);
        let label = if edits.len() == 1 {
            "`old`".to_string()
        } else {
            format!("edit {} `old`", i + 1)
        };
        let replaced = match fuzzy::replace(&body, &old, &new, edit.all) {
            Ok(r) => r,
            Err(e) => {
                let mut msg = e.message(&label, &shown);
                if matches!(e, fuzzy::FindError::NotFound { .. })
                    && !new.is_empty()
                    && body.contains(&new)
                {
                    msg.push_str(
                        "; `new` is already in the file, so this edit may already be applied",
                    );
                }
                if edits.len() > 1 {
                    msg.push_str(" (nothing was written)");
                }
                return Err(failed(msg));
            }
        };
        if replaced.strategy != Strategy::Exact {
            notes.push(format!(
                "{} matched {}",
                if edits.len() == 1 {
                    "`old`".to_string()
                } else {
                    format!("edit {}", i + 1)
                },
                replaced.strategy.describe()
            ));
        }
        body = replaced.text;
        // Earlier snippets shift with this edit; keep only the newest
        // position of each, which is good enough for a preview.
        touched.extend(replaced.inserted.iter().copied());
    }
    let updated = style.apply(&body);
    let count = edits.len();
    let mut summary = format!(
        "edited {shown} ({count} edit{})",
        if count == 1 { "" } else { "s" }
    );
    for note in &notes {
        summary.push_str(&format!("\n{note}"));
    }
    if let Some(snippet) = snippet(&body, &touched) {
        summary.push('\n');
        summary.push_str(&snippet);
    }
    Ok(Plan {
        changes: vec![Change {
            path,
            content: Some(updated),
            original: Some(original),
        }],
        summary,
    })
}

/// The lines around the inserted text, numbered like `read_file`.
fn snippet(body: &str, inserted: &[(usize, usize)]) -> Option<String> {
    let (first, last) = inserted
        .iter()
        .fold(None, |acc: Option<(usize, usize)>, (s, e)| {
            Some(match acc {
                None => (*s, *e),
                Some((a, b)) => (a.min(*s), b.max(*e)),
            })
        })?;
    let lines: Vec<&str> = body.split('\n').collect();
    let first_line = fuzzy::line_of(body, first).saturating_sub(1);
    let last_line = fuzzy::line_of(body, last.saturating_sub(1).max(first)).saturating_sub(1);
    let from = first_line.saturating_sub(SNIPPET_CONTEXT);
    let to = (last_line + SNIPPET_CONTEXT).min(lines.len().saturating_sub(1));
    let mut out = String::new();
    for (shown, (i, line)) in lines.iter().enumerate().take(to + 1).skip(from).enumerate() {
        if shown >= SNIPPET_MAX_LINES {
            out.push_str("     …\n");
            break;
        }
        out.push_str(&format!("{:>6}\t{}\n", i + 1, line));
    }
    Some(out.trim_end().to_string())
}

/// Apply one update hunk to `body` at or after `cursor`. Returns the new
/// body, the position after the change, and how it matched.
fn apply_hunk(
    body: &str,
    hunk: &Hunk,
    cursor: usize,
    file: &str,
    index: usize,
) -> Result<(String, usize, Strategy), String> {
    let old = hunk.old_text();
    let new = hunk.new_text();
    let label = format!("hunk {index}");
    // Where the hint line is: the change comes after it.
    let mut floor = cursor;
    if let Some(hint) = &hunk.hint {
        let found = body[cursor..]
            .find(hint.as_str())
            .map(|at| cursor + at)
            .or_else(|| {
                // The hint itself may differ in whitespace.
                let want = hint.split_whitespace().collect::<Vec<_>>().join(" ");
                let mut offset = 0;
                for line in body.split_inclusive('\n') {
                    if offset >= cursor
                        && line
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                            .contains(&want)
                    {
                        return Some(offset);
                    }
                    offset += line.len();
                }
                None
            });
        match found {
            Some(at) => floor = at,
            None => {
                return Err(format!(
                    "{label} of {file}: the @@ line `{hint}` is not in the file"
                ));
            }
        }
    }
    if old.trim().is_empty() {
        // Only additions: after the hint line, or at the end of the file.
        let mut text = body.to_string();
        let at = if hunk.hint.is_some() {
            body[floor..]
                .find('\n')
                .map(|n| floor + n + 1)
                .unwrap_or(body.len())
        } else {
            body.len()
        };
        let mut insert = new.clone();
        insert.push('\n');
        if at == text.len() && !text.is_empty() && !text.ends_with('\n') {
            insert.insert(0, '\n');
        }
        text.insert_str(at, &insert);
        return Ok((text, at + insert.len(), Strategy::Exact));
    }
    let (strategy, spans) = fuzzy::find_all(body, &old)
        .map_err(|e| format!("{label} of {file}: {}", e.message("its context", file)))?;
    let after: Vec<fuzzy::Span> = spans.into_iter().filter(|s| s.start >= floor).collect();
    match after.len() {
        0 => Err(format!(
            "{label} of {file}: its context is only found above an earlier hunk or the @@ line; \
             hunks must be in file order"
        )),
        1 => {
            let replaced = fuzzy::splice(body, &after, &new, strategy);
            let end = replaced.inserted.first().map(|(_, e)| *e).unwrap_or(0);
            Ok((replaced.text, end, strategy))
        }
        _ => Err(format!(
            "{label} of {file}: {}",
            fuzzy::ambiguous(body, strategy, &after)
                .message("its context", file)
                .replace(
                    ", or set replace_all",
                    ", or an @@ line naming a line above it"
                )
        )),
    }
}

fn plan_patch(ctx: &ToolContext, fs: &Fs, ops: &[Op]) -> Result<Plan, ToolError> {
    let mut changes: Vec<Change> = Vec::new();
    let mut lines = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut claim = |path: &PathBuf| -> Result<(), ToolError> {
        if seen.contains(path) {
            return Err(failed(format!(
                "{} appears twice in the patch; combine its changes into one operation",
                path.display()
            )));
        }
        seen.push(path.clone());
        Ok(())
    };
    for op in ops {
        match op {
            Op::Add { path, content } => {
                refuse_marker(content)?;
                let target = writable(ctx, fs, path)?;
                claim(&target)?;
                if fs.exists_nofollow(&target) {
                    return Err(failed(format!(
                        "cannot add {}: it already exists (use *** Update File)",
                        target.display()
                    )));
                }
                lines.push(format!(
                    "added {} ({} lines)",
                    target.display(),
                    content.lines().count()
                ));
                changes.push(Change {
                    path: target,
                    content: Some(content.clone()),
                    original: None,
                });
            }
            Op::Delete { path } => {
                let target = writable(ctx, fs, path)?;
                claim(&target)?;
                match fs.kind_nofollow(&target) {
                    None => {
                        return Err(failed(format!(
                            "cannot delete {}: it does not exist",
                            target.display()
                        )));
                    }
                    Some(Kind::File { .. }) => {}
                    Some(_) => {
                        return Err(failed(format!(
                            "cannot delete {}: not a regular file",
                            target.display()
                        )));
                    }
                }
                let original = fs
                    .read(&target, crate::files::READ_MAX_BYTES)
                    .map_err(|e| failed(format!("read {}: {e}", target.display())))?;
                lines.push(format!("deleted {}", target.display()));
                changes.push(Change {
                    path: target,
                    content: None,
                    original: Some(original),
                });
            }
            Op::Update {
                path,
                move_to,
                hunks,
            } => {
                let source = writable(ctx, fs, path)?;
                claim(&source)?;
                if !matches!(fs.kind(&source), Ok(Some(Kind::File { .. }))) {
                    return Err(failed(format!(
                        "cannot update {}: it does not exist",
                        source.display()
                    )));
                }
                let (original, style, mut body) = read_text(fs, &source)?;
                let shown = source.display().to_string();
                let mut cursor = 0;
                let mut loose = Vec::new();
                for (i, hunk) in hunks.iter().enumerate() {
                    if hunk.lines.is_empty() {
                        continue;
                    }
                    let new_side = hunk.new_text();
                    refuse_marker(&new_side)?;
                    let (next, end, strategy) =
                        apply_hunk(&body, hunk, cursor, &shown, i + 1).map_err(failed)?;
                    if strategy != Strategy::Exact {
                        loose.push(format!("hunk {} matched {}", i + 1, strategy.describe()));
                    }
                    body = next;
                    cursor = end.min(body.len());
                }
                let updated = style.apply(&body);
                let added = hunks
                    .iter()
                    .flat_map(|h| &h.lines)
                    .filter(|(k, _)| *k == '+')
                    .count();
                let removed = hunks
                    .iter()
                    .flat_map(|h| &h.lines)
                    .filter(|(k, _)| *k == '-')
                    .count();
                match move_to {
                    Some(to) => {
                        let dest = writable(ctx, fs, to)?;
                        if dest == source {
                            return Err(failed(format!("{shown} is moved onto itself")));
                        }
                        claim(&dest)?;
                        if fs.exists_nofollow(&dest) {
                            return Err(failed(format!(
                                "cannot move {shown} to {}: it already exists",
                                dest.display()
                            )));
                        }
                        lines.push(format!(
                            "moved {shown} to {} (+{added} -{removed})",
                            dest.display()
                        ));
                        changes.push(Change {
                            path: dest,
                            content: Some(updated),
                            original: None,
                        });
                        changes.push(Change {
                            path: source,
                            content: None,
                            original: Some(original),
                        });
                    }
                    None => {
                        lines.push(format!("updated {shown} (+{added} -{removed})"));
                        changes.push(Change {
                            path: source,
                            content: Some(updated),
                            original: Some(original),
                        });
                    }
                }
                for note in loose {
                    lines.push(format!("  {note}"));
                }
            }
        }
    }
    Ok(Plan {
        changes,
        summary: lines.join("\n"),
    })
}

/// Write every change; if one fails, put back what was already written.
fn apply(fs: &Fs, changes: Vec<Change>) -> Result<(), ToolError> {
    let mut done: Vec<&Change> = Vec::new();
    for change in &changes {
        let result = match &change.content {
            Some(text) => fs.write(&change.path, text.as_bytes()),
            None => fs.remove(&change.path),
        };
        if let Err(e) = result {
            let mut undo_problems = Vec::new();
            for prior in done.iter().rev() {
                let undone = match &prior.original {
                    Some(bytes) => fs.write(&prior.path, bytes),
                    None => fs.remove(&prior.path),
                };
                if let Err(u) = undone {
                    undo_problems.push(format!("{}: {u}", prior.path.display()));
                }
            }
            let mut msg = format!(
                "writing {} failed: {e}; nothing was changed",
                change.path.display()
            );
            if !undo_problems.is_empty() {
                msg = format!(
                    "writing {} failed: {e}; undoing the earlier writes also failed for {}",
                    change.path.display(),
                    undo_problems.join(", ")
                );
            }
            return Err(failed(msg));
        }
        done.push(change);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_operation() {
        let ops = parse_patch(
            "*** Begin Patch\n\
             *** Add File: new.txt\n+hello\n+world\n\
             *** Update File: src/a.rs\n*** Move to: src/b.rs\n@@ fn main\n ctx\n-old\n+new\n\
             *** Delete File: gone.txt\n\
             *** End Patch\n",
        )
        .unwrap();
        assert_eq!(ops.len(), 3);
        assert_eq!(
            ops[0],
            Op::Add {
                path: "new.txt".into(),
                content: "hello\nworld\n".into()
            }
        );
        match &ops[1] {
            Op::Update {
                path,
                move_to,
                hunks,
            } => {
                assert_eq!(path, "src/a.rs");
                assert_eq!(move_to.as_deref(), Some("src/b.rs"));
                assert_eq!(hunks[0].hint.as_deref(), Some("fn main"));
                assert_eq!(hunks[0].old_text(), "ctx\nold");
                assert_eq!(hunks[0].new_text(), "ctx\nnew");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            ops[2],
            Op::Delete {
                path: "gone.txt".into()
            }
        );
    }

    #[test]
    fn unified_diff_numbers_are_not_hints() {
        assert_eq!(hunk_hint(" -12,4 +12,5 @@ fn main()"), "fn main()");
        assert_eq!(hunk_hint(" -1 +1 @@"), "");
        assert_eq!(hunk_hint(" impl Foo @@"), "impl Foo");
        let ops = parse_patch("*** Update File: a\n@@\n ctx\n-x\n+y\n\n*** End Patch").unwrap();
        match &ops[0] {
            Op::Update { hunks, .. } => {
                assert_eq!(hunks[0].hint, None);
                assert_eq!(hunks[0].lines.len(), 3, "trailing blank context dropped");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn refuses_malformed_patches() {
        assert!(parse_patch("hello").is_err());
        assert!(parse_patch("*** Begin Patch\n*** End Patch").is_err());
        assert!(parse_patch("*** Add File: x\nno plus").is_err());
        assert!(parse_patch("*** Update File: x\n").is_err());
        assert!(parse_patch("*** Update File: x\n?bad\n").is_err());
    }

    #[test]
    fn hunks_follow_hints_and_file_order() {
        let body = "fn a() {\n    x();\n}\nfn b() {\n    x();\n}\n";
        let hunk = Hunk {
            hint: Some("fn b()".into()),
            lines: vec![('-', "    x();".into()), ('+', "    y();".into())],
        };
        let (text, _, _) = apply_hunk(body, &hunk, 0, "f", 1).unwrap();
        assert_eq!(text, "fn a() {\n    x();\n}\nfn b() {\n    y();\n}\n");

        let no_hint = Hunk {
            hint: None,
            lines: vec![('-', "    x();".into()), ('+', "    y();".into())],
        };
        let err = apply_hunk(body, &no_hint, 0, "f", 1).unwrap_err();
        assert!(err.contains("matches 2 places"), "{err}");
    }
}
