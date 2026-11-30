//! `search_files`: search file contents (regex or literal) and file names
//! (glob), honouring `.gitignore`, skipping binaries and huge files.
//!
//! Read-only, so it runs without approval, but it reaches exactly what
//! `read_file` reaches: the workspace in workspace mode; in host mode any
//! path except Casper's own home, whose skill folders stay readable. The walk
//! never follows symbolic links and never enters `.git`.

use crate::{schema, spec, string_arg, u64_arg};
use async_trait::async_trait;
use casper_core::{Reach, Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const TOOL: &str = "search_files";
/// Files larger than this are skipped (logs, dumps, data files).
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_LIMIT: u64 = 100;
const MAX_LIMIT: u64 = 1000;
const MAX_CONTEXT: u64 = 10;
/// A matching line longer than this is cut (minified code).
const MAX_LINE_CHARS: usize = 400;
/// Output cap, whatever the limit.
const MAX_OUTPUT_BYTES: usize = 128 * 1024;
/// Bounds on one search, so a search from `/` ends.
const MAX_FILES_SCANNED: usize = 200_000;
const TIME_BUDGET: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Content,
    Files,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    /// Matching lines with numbers (and context).
    Matches,
    /// Paths of matching files, with how many lines matched.
    Files,
    /// Only the totals.
    Count,
}

#[derive(Debug, Clone)]
struct Query {
    target: Target,
    pattern: String,
    literal: bool,
    case_insensitive: bool,
    include: Option<String>,
    context: usize,
    output: OutputMode,
    limit: usize,
    offset: usize,
    hidden: bool,
    no_ignore: bool,
}

/// What may be walked: the reach rules of `read_file`, applied per entry.
#[derive(Debug, Clone, Default)]
struct Fence {
    /// Workspace mode: nothing outside this root (real paths).
    inside: Option<PathBuf>,
    /// Host mode: Casper's own data (real paths).
    protected: Vec<PathBuf>,
    /// Host mode: folders inside `protected` that may still be read.
    readable: Vec<PathBuf>,
    /// Credential and `.env` files: their contents are never searched.
    secrets: Option<casper_core::PathGuard>,
}

impl Fence {
    fn from(ctx: &ToolContext) -> Self {
        Self {
            secrets: Some(ctx.paths.clone()),
            ..Self::reach(ctx)
        }
    }

    /// Whether the contents of `path` may not be searched.
    fn secret(&self, path: &Path) -> bool {
        self.secrets
            .as_ref()
            .is_some_and(|g| g.read_block(path).is_some())
    }

    fn reach(ctx: &ToolContext) -> Self {
        let real = |p: &PathBuf| p.canonicalize().unwrap_or_else(|_| p.clone());
        match &ctx.reach {
            Reach::Workspace => Fence {
                inside: Some(real(&ctx.workspace)),
                ..Default::default()
            },
            Reach::Host {
                protected,
                readable,
            } => Fence {
                inside: None,
                protected: protected.iter().map(real).collect(),
                readable: readable.iter().map(real).collect(),
                secrets: None,
            },
            // Searched on the remote host itself (see `remote_search`); the
            // local walk never runs.
            Reach::Remote(_) => Fence {
                inside: Some(PathBuf::from("/nonexistent-remote-fence")),
                ..Default::default()
            },
        }
    }

    /// Whether the walk may look at (or descend into) `path`.
    fn allows(&self, path: &Path) -> bool {
        if let Some(root) = &self.inside
            && !path.starts_with(root)
        {
            return false;
        }
        if !self.protected.iter().any(|p| path.starts_with(p)) {
            return true;
        }
        // Inside Casper's home: a readable folder, something in one, or a
        // directory on the way to one.
        self.readable
            .iter()
            .any(|r| path.starts_with(r) || r.starts_with(path))
    }

    /// Whether a match at `path` may be reported (an ancestor of a readable
    /// folder is walked through, never shown).
    fn shows(&self, path: &Path) -> bool {
        if !self.allows(path) {
            return false;
        }
        !self.protected.iter().any(|p| path.starts_with(p))
            || self.readable.iter().any(|r| path.starts_with(r))
    }
}

pub struct SearchFiles;

#[async_trait]
impl Tool for SearchFiles {
    fn spec(&self) -> ToolSpec {
        spec(
            TOOL,
            "Search file contents (regex or literal text) or find files by name (glob). Honours \
             .gitignore, skips hidden files, binaries and files over 4 MiB. Relative paths are \
             in the workspace; it reaches what read_file reaches. Results are paged: `limit` \
             (default 100) and `offset`. Use this instead of grep/find in bash.",
            schema(
                json!({
                    "pattern": {"type": "string", "description": "content: a regex (Rust syntax), or plain text with literal=true. files: a glob such as *.rs or src/**/test_*.py"},
                    "target": {"type": "string", "enum": ["content", "files"], "description": "content (default): search inside files; files: match file names"},
                    "path": {"type": "string", "description": "directory or file to search (default: the workspace)"},
                    "literal": {"type": "boolean", "description": "content: the pattern is plain text, not a regex"},
                    "case": {"type": "string", "enum": ["smart", "sensitive", "insensitive"], "description": "smart (default): insensitive unless the pattern has an upper-case letter"},
                    "glob": {"type": "string", "description": "content: only files whose name (or path, with /) matches this glob, e.g. *.rs"},
                    "context": {"type": "integer", "description": "content: lines of context before and after each match (0-10)"},
                    "output": {"type": "string", "enum": ["matches", "files", "count"], "description": "content: matching lines (default), only the matching files with counts, or only totals"},
                    "limit": {"type": "integer", "description": "maximum results returned (default 100, max 1000)"},
                    "offset": {"type": "integer", "description": "skip this many results (paging)"},
                    "hidden": {"type": "boolean", "description": "also search hidden files and folders (.git is never searched)"},
                    "no_ignore": {"type": "boolean", "description": "do not honour .gitignore and .ignore files"}
                }),
                &["pattern"],
            ),
            false,
        )
    }

    /// Only reads: runs alongside other reads of the same reply.
    fn parallel_safe(&self, _args: &serde_json::Value) -> bool {
        true
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        let query = parse(&args)?;
        let requested = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .unwrap_or(".")
            .to_string();
        let root = crate::resolve_for_read(ctx, &requested)?;
        if let Reach::Remote(remote) = &ctx.reach {
            let remote = remote.0.clone();
            return tokio::task::spawn_blocking(move || {
                remote_search(&query, &root, remote.as_ref())
            })
            .await
            .map_err(|e| ToolError::Failed(format!("search stopped: {e}")))?;
        }
        if !root.exists() {
            return Ok(ToolOutput::error(format!(
                "{} does not exist",
                root.display()
            )));
        }
        let fence = Fence::from(ctx);
        if !fence.allows(&root) {
            return Err(ToolError::Failed(format!(
                "{} is out of reach for tools",
                root.display()
            )));
        }
        if query.target == Target::Content && root.is_file() {
            crate::check_readable(ctx, &root)?;
        }
        let workspace = ctx
            .workspace
            .canonicalize()
            .unwrap_or_else(|_| ctx.workspace.clone());
        let found = tokio::task::spawn_blocking(move || search(&query, &root, &fence, &workspace))
            .await
            .map_err(|e| ToolError::Failed(format!("search stopped: {e}")))??;
        Ok(ToolOutput::ok(found))
    }
}

fn invalid(message: impl Into<String>) -> ToolError {
    ToolError::InvalidArgs {
        tool: TOOL.into(),
        message: message.into(),
    }
}

fn parse(args: &serde_json::Value) -> Result<Query, ToolError> {
    let pattern = string_arg(TOOL, args, "pattern")?;
    if pattern.is_empty() {
        return Err(invalid("`pattern` must not be empty"));
    }
    let text = |key: &str| args.get(key).and_then(|v| v.as_str()).map(str::trim);
    let flag = |key: &str| args.get(key).and_then(|v| v.as_bool()).unwrap_or(false);
    let target = match text("target") {
        None | Some("") | Some("content") => Target::Content,
        Some("files") | Some("names") => Target::Files,
        Some(other) => return Err(invalid(format!("unknown target '{other}'"))),
    };
    let case_insensitive = match text("case") {
        None | Some("") | Some("smart") => !pattern.chars().any(char::is_uppercase),
        Some("sensitive") => false,
        Some("insensitive") => true,
        Some(other) => return Err(invalid(format!("unknown case '{other}'"))),
    };
    let output = match text("output") {
        None | Some("") | Some("matches") | Some("content") => OutputMode::Matches,
        Some("files") | Some("files_with_matches") => OutputMode::Files,
        Some("count") => OutputMode::Count,
        Some(other) => return Err(invalid(format!("unknown output '{other}'"))),
    };
    Ok(Query {
        target,
        pattern,
        literal: flag("literal"),
        case_insensitive,
        include: text("glob").filter(|g| !g.is_empty()).map(str::to_string),
        context: u64_arg(args, "context").unwrap_or(0).min(MAX_CONTEXT) as usize,
        output,
        limit: u64_arg(args, "limit")
            .unwrap_or(DEFAULT_LIMIT)
            .clamp(1, MAX_LIMIT) as usize,
        offset: u64_arg(args, "offset").unwrap_or(0) as usize,
        hidden: flag("hidden"),
        no_ignore: flag("no_ignore"),
    })
}

/// Kernel and device file systems: never walked into (their files are not
/// files, and some block when read).
fn is_virtual(path: &Path) -> bool {
    ["/proc", "/sys", "/dev"]
        .iter()
        .any(|root| path.starts_with(root))
}

/// A glob that matches the file name, or the relative path when it has a `/`.
struct NameGlob {
    matcher: globset::GlobMatcher,
    whole_path: bool,
}

impl NameGlob {
    fn new(pattern: &str, case_insensitive: bool) -> Result<Self, ToolError> {
        let whole_path = pattern.contains('/');
        let glob = globset::GlobBuilder::new(pattern.trim_start_matches("./"))
            .case_insensitive(case_insensitive)
            .literal_separator(whole_path)
            .build()
            .map_err(|e| invalid(format!("bad glob '{pattern}': {e}")))?;
        Ok(Self {
            matcher: glob.compile_matcher(),
            whole_path,
        })
    }

    fn is_match(&self, relative: &Path) -> bool {
        if self.whole_path {
            self.matcher.is_match(relative)
        } else {
            relative
                .file_name()
                .is_some_and(|name| self.matcher.is_match(name))
        }
    }
}

/// How a path is shown: relative to the workspace when inside it.
fn shown(path: &Path, workspace: &Path) -> String {
    match path.strip_prefix(workspace) {
        Ok(rel) if !rel.as_os_str().is_empty() => rel.display().to_string(),
        _ => path.display().to_string(),
    }
}

/// Bytes that look like a binary file: a NUL in the first 8 KiB.
pub fn looks_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|b| *b == 0)
}

fn cut_line(line: &str) -> String {
    if line.chars().count() <= MAX_LINE_CHARS {
        return line.to_string();
    }
    let cut: String = line.chars().take(MAX_LINE_CHARS).collect();
    format!("{cut} … [line cut]")
}

struct Walk {
    files: Vec<PathBuf>,
    /// Why the walk stopped early, if it did.
    stopped: Option<String>,
    skipped_large: usize,
}

fn walk(query: &Query, root: &Path, fence: &Fence, started: Instant) -> Walk {
    let mut builder = ignore::WalkBuilder::new(root);
    builder
        .follow_links(false)
        .hidden(!query.hidden)
        .ignore(!query.no_ignore)
        .git_ignore(!query.no_ignore)
        .git_global(!query.no_ignore)
        .git_exclude(!query.no_ignore)
        .parents(!query.no_ignore)
        // .gitignore applies even outside a git repository.
        .require_git(false)
        .sort_by_file_name(|a, b| a.cmp(b));
    let fence_for_filter = fence.clone();
    builder.filter_entry(move |entry| {
        let path = entry.path();
        if entry.depth() > 0 && (entry.file_name() == ".git" || is_virtual(path)) {
            return false;
        }
        // Entries carry the walked path; the root is already a real path and
        // links are never followed, so this is the real path too.
        fence_for_filter.allows(path)
    });
    let mut out = Walk {
        files: Vec::new(),
        stopped: None,
        skipped_large: 0,
    };
    for entry in builder.build() {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        if !fence.shows(entry.path()) {
            continue;
        }
        if query.target == Target::Content {
            // Credential and `.env` files are not read, so not searched.
            if fence.secret(entry.path()) {
                continue;
            }
            match entry.metadata() {
                Ok(meta) if meta.len() > MAX_FILE_BYTES => {
                    out.skipped_large += 1;
                    continue;
                }
                // Nothing to find in an empty file (and kernel files that
                // report no size can block a read).
                Ok(meta) if meta.len() == 0 => continue,
                Ok(_) => {}
                Err(_) => continue,
            }
        }
        out.files.push(entry.into_path());
        if out.files.len() >= MAX_FILES_SCANNED {
            out.stopped = Some(format!(
                "stopped after {MAX_FILES_SCANNED} files; narrow `path` or `glob`"
            ));
            break;
        }
        if started.elapsed() > TIME_BUDGET {
            out.stopped = Some(format!(
                "stopped after {}s; narrow `path` or `glob`",
                TIME_BUDGET.as_secs()
            ));
            break;
        }
    }
    out
}

fn search(
    query: &Query,
    root: &Path,
    fence: &Fence,
    workspace: &Path,
) -> Result<String, ToolError> {
    let started = Instant::now();
    match query.target {
        Target::Files => find_files(query, root, fence, workspace, started),
        Target::Content => grep(query, root, fence, workspace, started),
    }
}

fn find_files(
    query: &Query,
    root: &Path,
    fence: &Fence,
    workspace: &Path,
    started: Instant,
) -> Result<String, ToolError> {
    let glob = NameGlob::new(&query.pattern, query.case_insensitive)?;
    let walked = walk(query, root, fence, started);
    let hits: Vec<&PathBuf> = walked
        .files
        .iter()
        .filter(|path| {
            let relative = path.strip_prefix(root).unwrap_or(path);
            glob.is_match(relative)
        })
        .collect();
    let total = hits.len();
    let mut out = String::new();
    for path in hits.iter().skip(query.offset).take(query.limit) {
        out.push_str(&shown(path, workspace));
        out.push('\n');
    }
    let shown_count = total.saturating_sub(query.offset).min(query.limit);
    if total == 0 {
        out.push_str(&format!("no files match '{}'\n", query.pattern));
    } else {
        out.push_str(&page_note(query, shown_count, Some(total), false));
    }
    if let Some(why) = walked.stopped {
        out.push_str(&format!("[{why}]\n"));
    }
    Ok(out.trim_end().to_string())
}

fn page_note(query: &Query, shown: usize, total: Option<usize>, more: bool) -> String {
    let first = query.offset + 1;
    let last = query.offset + shown;
    match total {
        Some(total) if last < total => {
            format!("[results {first}-{last} of {total}; offset {last} shows more]\n")
        }
        Some(total) => format!("[{total} result(s)]\n"),
        None if more => format!("[results {first}-{last}; more exist: offset {last} shows them]\n"),
        None if shown == 0 => format!("[no results after offset {}]\n", query.offset),
        None => format!("[results {first}-{last}, all shown]\n"),
    }
}

fn grep(
    query: &Query,
    root: &Path,
    fence: &Fence,
    workspace: &Path,
    started: Instant,
) -> Result<String, ToolError> {
    let source = if query.literal {
        regex::escape(&query.pattern)
    } else {
        query.pattern.clone()
    };
    let regex = regex::RegexBuilder::new(&source)
        .case_insensitive(query.case_insensitive)
        .size_limit(8 * 1024 * 1024)
        .build()
        .map_err(|e| {
            invalid(format!(
                "bad regex: {e}. Pass literal=true to search for the text as written"
            ))
        })?;
    let include = match &query.include {
        Some(g) => Some(NameGlob::new(g, false)?),
        None => None,
    };
    let walked = walk(query, root, fence, started);

    // A result is a matching line (matches mode) or a matching file.
    let wanted = query.offset + query.limit;
    let mut results = 0usize;
    let mut more = false;
    let mut files_matched = 0usize;
    let mut lines_matched = 0usize;
    let mut skipped_binary = 0usize;
    let mut out = String::new();
    let mut stopped = walked.stopped.clone();
    let counting = query.output == OutputMode::Count;

    for path in &walked.files {
        if let Some(glob) = &include {
            let relative = path.strip_prefix(root).unwrap_or(path);
            if !glob.is_match(relative) {
                continue;
            }
        }
        if started.elapsed() > TIME_BUDGET && stopped.is_none() {
            stopped = Some(format!(
                "stopped after {}s; narrow `path` or `glob`",
                TIME_BUDGET.as_secs()
            ));
            break;
        }
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        if looks_binary(&bytes) {
            skipped_binary += 1;
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.lines().collect();
        let hits: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| regex.is_match(line))
            .map(|(i, _)| i)
            .collect();
        if hits.is_empty() {
            continue;
        }
        files_matched += 1;
        lines_matched += hits.len();
        if counting {
            continue;
        }
        let name = shown(path, workspace);
        match query.output {
            OutputMode::Files => {
                results += 1;
                if results > wanted {
                    more = true;
                    break;
                }
                if results > query.offset {
                    out.push_str(&format!("{name} ({} matching lines)\n", hits.len()));
                }
            }
            OutputMode::Matches => {
                // Lines of this file that fall in the page.
                let mut page_hits = Vec::new();
                for line in &hits {
                    results += 1;
                    if results > wanted {
                        more = true;
                        break;
                    }
                    if results > query.offset {
                        page_hits.push(*line);
                    }
                }
                if !page_hits.is_empty() {
                    out.push_str(&format!("{name}\n"));
                    out.push_str(&render_hits(&lines, &page_hits, &hits, query.context));
                }
                if more {
                    break;
                }
            }
            OutputMode::Count => {}
        }
        if out.len() > MAX_OUTPUT_BYTES {
            stopped = Some(format!(
                "output reached {} KiB; use a smaller `limit` or output=files",
                MAX_OUTPUT_BYTES / 1024
            ));
            more = true;
            break;
        }
    }

    let mut tail = String::new();
    if counting {
        tail.push_str(&format!(
            "{lines_matched} matching line(s) in {files_matched} file(s)\n"
        ));
    } else if results == 0 {
        tail.push_str(&format!("no matches for '{}'\n", query.pattern));
    } else {
        let shown_count = results
            .min(wanted)
            .saturating_sub(query.offset)
            .min(query.limit);
        tail.push_str(&page_note(query, shown_count, None, more));
    }
    if skipped_binary > 0 || walked.skipped_large > 0 {
        tail.push_str(&format!(
            "[skipped {skipped_binary} binary file(s) and {} file(s) over {} MiB]\n",
            walked.skipped_large,
            MAX_FILE_BYTES / 1024 / 1024
        ));
    }
    if let Some(why) = stopped {
        tail.push_str(&format!("[{why}]\n"));
    }
    if out.len() > MAX_OUTPUT_BYTES {
        let mut end = MAX_OUTPUT_BYTES;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        out.push_str("\n…\n");
    }
    out.push_str(&tail);
    Ok(out.trim_end().to_string())
}

/// A folder's contents for a listing: relative paths (folders end in `/`),
/// at most `depth` levels and `limit` entries, with `.gitignore`, hidden
/// files and `.git` left out, under `ctx`'s reach. The flag says whether
/// entries were left out for the limit.
pub fn listing(ctx: &ToolContext, root: &Path, depth: usize, limit: usize) -> (Vec<String>, bool) {
    let fence = Fence::from(ctx);
    if !fence.allows(root) {
        return (Vec::new(), false);
    }
    let mut builder = ignore::WalkBuilder::new(root);
    builder
        .follow_links(false)
        .require_git(false)
        .max_depth(Some(depth.max(1)))
        .sort_by_file_name(|a, b| a.cmp(b));
    let filter_fence = fence.clone();
    builder.filter_entry(move |entry| {
        !(entry.depth() > 0 && (entry.file_name() == ".git" || is_virtual(entry.path())))
            && filter_fence.allows(entry.path())
    });
    let mut out = Vec::new();
    let mut more = false;
    for entry in builder.build().flatten() {
        if entry.depth() == 0 || !fence.shows(entry.path()) {
            continue;
        }
        if out.len() >= limit {
            more = true;
            break;
        }
        let relative = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .display()
            .to_string();
        let is_dir = entry.file_type().is_some_and(|t| t.is_dir());
        out.push(if is_dir {
            format!("{relative}/")
        } else {
            relative
        });
    }
    (out, more)
}

/// Matching lines as `  12: text`, context lines as `  11- text`, and `--`
/// between groups that do not touch. `all_hits` marks every match in the
/// file (a context line that matches is shown as a match).
fn render_hits(lines: &[&str], page: &[usize], all_hits: &[usize], context: usize) -> String {
    let mut out = String::new();
    let mut last_shown: Option<usize> = None;
    for &hit in page {
        let from = hit.saturating_sub(context);
        let to = (hit + context).min(lines.len().saturating_sub(1));
        let start = match last_shown {
            Some(last) if from <= last + 1 => last + 1,
            Some(_) => {
                out.push_str("  --\n");
                from
            }
            None => from,
        };
        for (i, line) in lines.iter().enumerate().take(to + 1).skip(start) {
            let mark = if all_hits.binary_search(&i).is_ok() {
                ':'
            } else {
                '-'
            };
            out.push_str(&format!("  {}{mark} {}\n", i + 1, cut_line(line)));
        }
        last_shown = Some(last_shown.map_or(to, |l| l.max(to)));
    }
    out
}

/// The search on a remote host (the SSH backend): `rg` there when it is
/// installed (it honours `.gitignore` and takes the same regex syntax),
/// otherwise `grep -E` / `find`. The same caps and paging apply; paths are
/// shown relative to the remote workspace.
const REMOTE_SEARCH: &str = r#"
target="$1"; pattern="$2"; root="$3"; literal="$4"; icase="$5"; glob="$6"
context="$7"; hidden="$8"; noignore="$9"; shift 9; maxsize="$1"
if command -v rg >/dev/null 2>&1; then
  set -- --color never
  [ "$hidden" = 1 ] && set -- "$@" --hidden
  [ "$noignore" = 1 ] && set -- "$@" --no-ignore
  if [ "$target" = files ]; then
    if [ "$icase" = 1 ]; then set -- "$@" --iglob "$pattern"; else set -- "$@" -g "$pattern"; fi
    exec rg --files "$@" -g '!.git' -- "$root"
  fi
  set -- "$@" --line-number --no-heading --with-filename --max-filesize "$maxsize" -g '!.git'
  [ "$icase" = 1 ] && set -- "$@" -i || set -- "$@" -s
  [ "$literal" = 1 ] && set -- "$@" -F
  [ "$context" -gt 0 ] && set -- "$@" -C "$context"
  [ -n "$glob" ] && set -- "$@" -g "$glob"
  exec rg "$@" -e "$pattern" -- "$root"
fi
if [ "$target" = files ]; then
  case "$pattern" in */*) test=-path; pattern="*/$pattern";; *) test=-name;; esac
  [ "$icase" = 1 ] && test="-i${test#-}"
  exec find "$root" -name .git -prune -o -type f "$test" "$pattern" -print
fi
set -- -rnIH --exclude-dir=.git
[ "$icase" = 1 ] && set -- "$@" -i
if [ "$literal" = 1 ]; then set -- "$@" -F; else set -- "$@" -E; fi
[ "$context" -gt 0 ] && set -- "$@" -C "$context"
[ -n "$glob" ] && set -- "$@" "--include=$glob"
exec grep "$@" -e "$pattern" -- "$root"
"#;

fn remote_search(
    query: &Query,
    root: &Path,
    remote: &dyn casper_core::RemoteFs,
) -> Result<ToolOutput, ToolError> {
    let flag = |b: bool| if b { "1" } else { "0" }.to_string();
    let args = vec![
        match query.target {
            Target::Files => "files".to_string(),
            Target::Content => "content".to_string(),
        },
        query.pattern.clone(),
        root.display().to_string(),
        flag(query.literal),
        flag(query.case_insensitive),
        query.include.clone().unwrap_or_default(),
        query.context.to_string(),
        flag(query.hidden),
        flag(query.no_ignore),
        MAX_FILE_BYTES.to_string(),
    ];
    let (stdout, stderr, code) = remote
        .run(REMOTE_SEARCH, &args, TIME_BUDGET)
        .map_err(|e| ToolError::Failed(format!("search on {} failed: {e}", remote.label())))?;
    // grep and rg exit 1 for "no match"; 2 and up are errors.
    if code > 1 {
        let why = String::from_utf8_lossy(&stderr);
        return Ok(ToolOutput::error(format!(
            "search on {} failed: {}",
            remote.label(),
            why.trim()
        )));
    }
    let workspace = remote.root();
    let text = String::from_utf8_lossy(&stdout);
    let relative = |line: &str| -> String {
        let prefix = format!("{}/", workspace.display());
        line.strip_prefix(&prefix).unwrap_or(line).to_string()
    };
    let mut out = String::new();
    match query.target {
        Target::Files => {
            let mut files: Vec<String> = text.lines().map(relative).collect();
            files.sort();
            let total = files.len();
            for f in files.iter().skip(query.offset).take(query.limit) {
                out.push_str(f);
                out.push('\n');
            }
            if total == 0 {
                out.push_str(&format!("no files match '{}'\n", query.pattern));
            } else {
                let shown_count = total.saturating_sub(query.offset).min(query.limit);
                out.push_str(&page_note(query, shown_count, Some(total), false));
            }
        }
        Target::Content => {
            // `path:line:text` for matches, `path-line-text` for context,
            // `--` between groups.
            let mut per_file: Vec<(String, usize)> = Vec::new();
            let mut matches: Vec<String> = Vec::new();
            for line in text.lines() {
                if line == "--" {
                    matches.push("--".into());
                    continue;
                }
                let line = relative(line);
                let is_match = line
                    .split(':')
                    .nth(1)
                    .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
                if is_match {
                    let file = line.split(':').next().unwrap_or("").to_string();
                    match per_file.last_mut() {
                        Some((f, n)) if *f == file => *n += 1,
                        _ => per_file.push((file, 1)),
                    }
                }
                matches.push(cut_line(&line));
            }
            let lines_matched: usize = per_file.iter().map(|(_, n)| n).sum();
            match query.output {
                OutputMode::Count => out.push_str(&format!(
                    "{lines_matched} matching line(s) in {} file(s)\n",
                    per_file.len()
                )),
                OutputMode::Files => {
                    for (file, n) in per_file.iter().skip(query.offset).take(query.limit) {
                        out.push_str(&format!("{file} ({n} matching lines)\n"));
                    }
                    let total = per_file.len();
                    if total == 0 {
                        out.push_str(&format!("no matches for '{}'\n", query.pattern));
                    } else {
                        let shown_count = total.saturating_sub(query.offset).min(query.limit);
                        out.push_str(&page_note(query, shown_count, Some(total), false));
                    }
                }
                OutputMode::Matches => {
                    // Page by matching lines; context lines ride along.
                    let mut seen = 0usize;
                    let mut shown_count = 0usize;
                    for line in &matches {
                        let is_match = line.split(':').nth(1).is_some_and(|n| {
                            !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())
                        });
                        if is_match {
                            seen += 1;
                            if seen > query.offset + query.limit {
                                break;
                            }
                        }
                        if seen > query.offset {
                            if is_match {
                                shown_count += 1;
                            }
                            out.push_str(line);
                            out.push('\n');
                        }
                        if out.len() > MAX_OUTPUT_BYTES {
                            out.push_str("…\n");
                            break;
                        }
                    }
                    if lines_matched == 0 {
                        out.push_str(&format!("no matches for '{}'\n", query.pattern));
                    } else {
                        out.push_str(&page_note(query, shown_count, Some(lines_matched), false));
                    }
                }
            }
        }
    }
    out.push_str(&format!("[searched on {}]\n", remote.label()));
    Ok(ToolOutput::ok(out.trim_end().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_groups_merge_and_separate() {
        let lines = vec!["a", "b", "hit1", "c", "hit2", "d", "e", "f", "g", "hit3"];
        let hits = vec![2, 4, 9];
        let out = render_hits(&lines, &hits, &hits, 1);
        assert_eq!(
            out,
            "  2- b\n  3: hit1\n  4- c\n  5: hit2\n  6- d\n  --\n  9- g\n  10: hit3\n"
        );
    }

    #[test]
    fn fence_keeps_out_of_caspers_home_but_lets_skills_through() {
        let fence = Fence {
            inside: None,
            protected: vec![PathBuf::from("/h/.casper")],
            readable: vec![PathBuf::from("/h/.casper/skills")],
            secrets: None,
        };
        assert!(fence.allows(Path::new("/h/project/a.rs")));
        assert!(
            fence.allows(Path::new("/h/.casper")),
            "on the way to skills"
        );
        assert!(!fence.shows(Path::new("/h/.casper/credentials.env")));
        assert!(!fence.allows(Path::new("/h/.casper/credentials.env")));
        assert!(fence.shows(Path::new("/h/.casper/skills/x/SKILL.md")));
        let ws = Fence {
            inside: Some(PathBuf::from("/w")),
            ..Default::default()
        };
        assert!(ws.allows(Path::new("/w/src")));
        assert!(!ws.allows(Path::new("/etc/passwd")));
    }

    #[test]
    fn kernel_file_systems_are_not_walked() {
        assert!(is_virtual(Path::new("/proc/kmsg")));
        assert!(is_virtual(Path::new("/sys/kernel")));
        assert!(is_virtual(Path::new("/dev/sda")));
        assert!(!is_virtual(Path::new("/devops/notes.md")));
        assert!(!is_virtual(Path::new("/home/u/proc/x")));
    }

    #[test]
    fn smart_case_and_bad_regex() {
        let q = parse(&json!({"pattern": "foo"})).unwrap();
        assert!(q.case_insensitive);
        let q = parse(&json!({"pattern": "Foo"})).unwrap();
        assert!(!q.case_insensitive);
        let q = parse(&json!({"pattern": "Foo", "case": "insensitive"})).unwrap();
        assert!(q.case_insensitive);
        assert!(parse(&json!({"pattern": ""})).is_err());
        assert!(parse(&json!({"pattern": "x", "target": "nope"})).is_err());
    }
}
