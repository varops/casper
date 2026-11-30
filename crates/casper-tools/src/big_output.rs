//! Large tool outputs: saved in full, shown as head + tail + where.
//!
//! A tool result longer than the limit (48 KiB by default) is not simply
//! cut. Its full text, redacted like everything the model sees, is written
//! to a file in the workspace's `.casper/outputs/` folder (or, when that
//! folder would be inside Casper's own home, to `$CASPER_HOME/outputs`, which
//! file tools may read), and the model gets the beginning, the end and the
//! file's path, so it can read the rest with `read_file` (offset/limit) or
//! search it with `search_files`. The folder carries a `.gitignore` of `*`
//! (git ignores it) and checkpoints skip `.casper`. Files older than seven
//! days, and the oldest beyond 200 files or 64 MiB, are removed on each
//! save. With the SSH backend the folder is in the remote workspace, where
//! the file tools read.

#![forbid(unsafe_code)]

use crate::files::Fs;
use casper_core::{ToolCall, ToolContext, ToolError, ToolOutput, ToolSpec, Toolbox};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Results longer than this (bytes) are saved and shortened.
pub const DEFAULT_LIMIT: usize = 48 * 1024;
/// What the model sees of a saved output: its first and last bytes.
const HEAD: usize = 8 * 1024;
const TAIL: usize = 12 * 1024;
/// Saved outputs kept: at most this many, this old, this much in total.
const KEEP_FILES: usize = 200;
const KEEP_DAYS: u64 = 7;
const KEEP_BYTES: u64 = 64 * 1024 * 1024;
/// Tools whose output is never saved: `read_file` pages itself (and is how
/// a saved output is read back).
const EXEMPT: &[&str] = &["read_file"];

/// Where outputs are saved, and above what size.
pub struct OutputStore {
    fs: Fs,
    dir: PathBuf,
    /// Paths under this are shown relative to it.
    workspace: PathBuf,
    limit: usize,
}

impl OutputStore {
    pub fn new(fs: Fs, dir: PathBuf, workspace: PathBuf) -> Self {
        Self {
            fs,
            dir,
            workspace,
            limit: DEFAULT_LIMIT,
        }
    }

    /// Save outputs longer than `limit` bytes (at least 4 KiB).
    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = limit.max(4 * 1024);
        self
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// `text` as the model should see it: unchanged when short; otherwise
    /// saved in full and shortened to head + note + tail.
    pub fn shrink(&self, tool: &str, text: &str) -> String {
        if text.len() <= self.limit || EXEMPT.contains(&tool) {
            return text.to_string();
        }
        let text = casper_core::redact(text);
        let lines = text.lines().count();
        let head = cut_back(&text, HEAD);
        let tail = cut_front(&text, TAIL);
        let omitted = text.len().saturating_sub(head.len() + tail.len());
        let note = match self.save(tool, &text) {
            Ok(path) => format!(
                "… [{omitted} bytes not shown. The full output ({} bytes, {lines} lines) is \
                 saved at {}: read it with read_file (offset/limit) or search it with \
                 search_files.]",
                text.len(),
                self.shown(&path)
            ),
            Err(e) => format!(
                "… [{omitted} bytes not shown; the full output ({} bytes) could not be saved: \
                 {e}]",
                text.len()
            ),
        };
        format!("{head}\n\n{note}\n\n{tail}")
    }

    fn shown(&self, path: &Path) -> String {
        match path.strip_prefix(&self.workspace) {
            Ok(rel) => rel.display().to_string(),
            Err(_) => path.display().to_string(),
        }
    }

    fn save(&self, tool: &str, text: &str) -> Result<PathBuf, String> {
        let name = format!(
            "{}-{}-{:06x}.txt",
            chrono::Utc::now().format("%Y%m%d-%H%M%S"),
            tool.chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '-'
                })
                .take(40)
                .collect::<String>(),
            crate::files::fnv1a(text.as_bytes()) & 0xff_ffff
        );
        let path = self.dir.join(name);
        match &self.fs {
            Fs::Local => {
                std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
                let ignore = self.dir.join(".gitignore");
                if !ignore.exists() {
                    let _ = std::fs::write(&ignore, "*\n");
                }
                std::fs::write(&path, text).map_err(|e| e.to_string())?;
                prune_local(&self.dir);
            }
            Fs::Remote(remote) => {
                let dir = self.dir.display().to_string();
                remote
                    .run(
                        "mkdir -p -- \"$1\" && { [ -e \"$1/.gitignore\" ] || echo '*' > \"$1/.gitignore\"; }",
                        std::slice::from_ref(&dir),
                        std::time::Duration::from_secs(20),
                    )
                    .map_err(|e| e.to_string())?;
                remote
                    .write(&path, text.as_bytes())
                    .map_err(|e| e.to_string())?;
                let _ = remote.run(
                    &format!(
                        "find \"$1\" -maxdepth 1 -type f -name '*.txt' -mtime +{KEEP_DAYS} -exec rm -f {{}} + ; \
                         ls -1t \"$1\"/*.txt 2>/dev/null | tail -n +{} | while IFS= read -r f; do rm -f \"$f\"; done",
                        KEEP_FILES + 1
                    ),
                    &[dir],
                    std::time::Duration::from_secs(20),
                );
            }
        }
        Ok(path)
    }
}

/// At most `max` bytes from the start, ending on a line break when one is
/// near.
fn cut_back(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    match text[..end].rfind('\n') {
        Some(nl) if nl >= end / 2 => &text[..nl],
        _ => &text[..end],
    }
}

/// At most `max` bytes from the end, starting after a line break when one
/// is near.
fn cut_front(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    match text[start..].find('\n') {
        Some(nl) if nl < max / 2 => &text[start + nl + 1..],
        _ => &text[start..],
    }
}

/// Keep the newest files: none older than [`KEEP_DAYS`], at most
/// [`KEEP_FILES`], at most [`KEEP_BYTES`] together.
fn prune_local(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    let mut files: Vec<(std::time::SystemTime, u64, PathBuf)> = entries
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "txt"))
        .filter_map(|e| {
            let meta = e.metadata().ok()?;
            meta.is_file()
                .then(|| (meta.modified().unwrap_or(now), meta.len(), e.path()))
        })
        .collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    let max_age = std::time::Duration::from_secs(KEEP_DAYS * 24 * 3600);
    let mut total = 0u64;
    for (i, (modified, len, path)) in files.iter().enumerate() {
        total += len;
        let old = now.duration_since(*modified).unwrap_or_default() > max_age;
        if old || i >= KEEP_FILES || (i > 0 && total > KEEP_BYTES) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// A toolbox whose long results are saved and shortened.
pub struct SavingOutputs {
    inner: Arc<dyn Toolbox>,
    store: Arc<OutputStore>,
}

impl SavingOutputs {
    pub fn new(inner: Arc<dyn Toolbox>, store: Arc<OutputStore>) -> Self {
        Self { inner, store }
    }
}

#[async_trait::async_trait]
impl Toolbox for SavingOutputs {
    fn specs(&self) -> Vec<ToolSpec> {
        self.inner.specs()
    }

    fn needs_approval(&self, tool: &str) -> bool {
        self.inner.needs_approval(tool)
    }

    fn spec_for(&self, tool: &str) -> Option<ToolSpec> {
        self.inner.spec_for(tool)
    }

    fn parallel_safe(&self, call: &ToolCall) -> bool {
        self.inner.parallel_safe(call)
    }

    async fn execute(&self, call: &ToolCall, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let mut out = self.inner.execute(call, ctx).await?;
        if out.content.len() > self.store.limit() && !EXEMPT.contains(&call.name.as_str()) {
            let store = self.store.clone();
            let (name, text) = (call.name.clone(), std::mem::take(&mut out.content));
            out.content = match &store.fs {
                Fs::Local => store.shrink(&name, &text),
                Fs::Remote(_) => tokio::task::spawn_blocking(move || store.shrink(&name, &text))
                    .await
                    .unwrap_or_else(|e| format!("(output lost: {e})")),
            };
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(tag: &str) -> (OutputStore, casper_testkit::TempDir) {
        let ws = casper_testkit::TempDir::new(&format!("big-{tag}"));
        let dir = ws.join(".casper/outputs");
        (OutputStore::new(Fs::Local, dir, ws.to_path_buf()), ws)
    }

    #[test]
    fn short_output_is_untouched_and_long_output_is_saved_whole() {
        let (store, ws) = store("save");
        assert_eq!(store.shrink("bash", "small"), "small");
        let text: String = (0..20_000).map(|i| format!("line {i}\n")).collect();
        let shown = store.shrink("bash", &text);
        assert!(shown.len() < HEAD + TAIL + 400, "{}", shown.len());
        assert!(shown.starts_with("line 0\n"));
        assert!(shown.trim_end().ends_with("line 19999"));
        assert!(shown.contains("read it with read_file"), "{shown}");
        let saved: Vec<PathBuf> = std::fs::read_dir(ws.join(".casper/outputs"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "txt"))
            .collect();
        assert_eq!(saved.len(), 1);
        assert_eq!(std::fs::read_to_string(&saved[0]).unwrap(), text);
        let rel = saved[0].strip_prefix(&ws).unwrap().display().to_string();
        assert!(
            shown.contains(&rel),
            "the path is shown relative to the workspace"
        );
        assert_eq!(
            std::fs::read_to_string(ws.join(".casper/outputs/.gitignore")).unwrap(),
            "*\n"
        );
        assert_eq!(
            store.shrink("read_file", &text),
            text,
            "read_file is exempt"
        );
    }

    #[test]
    fn secrets_are_redacted_before_saving() {
        let (store, ws) = store("redact");
        // Synthetic probe assembled at runtime: no credential-shaped literal
        // exists in the repository, and this is not a real secret.
        let secret = format!("sk-{}", "synthetic-fixture-".repeat(3));
        let text = format!("{secret}\n{}", "x\n".repeat(40_000));
        let shown = store.shrink("bash", &text);
        assert!(!shown.contains(&secret));
        for entry in std::fs::read_dir(ws.join(".casper/outputs"))
            .unwrap()
            .flatten()
        {
            let body = std::fs::read_to_string(entry.path()).unwrap();
            assert!(
                !body.contains(&secret),
                "saved unredacted: {}",
                entry.path().display()
            );
        }
    }

    #[test]
    fn old_and_surplus_files_are_pruned() {
        let (store, ws) = store("prune");
        let dir = ws.join(".casper/outputs");
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..KEEP_FILES + 5 {
            std::fs::write(dir.join(format!("old-{i:04}.txt")), "x").unwrap();
        }
        let text = "y".repeat(DEFAULT_LIMIT + 10);
        store.shrink("bash", &text);
        let count = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "txt"))
            .count();
        assert!(count <= KEEP_FILES, "{count}");
    }

    #[test]
    fn cuts_land_on_char_and_line_boundaries() {
        let text = "é".repeat(10_000);
        assert!(cut_back(&text, 1001).len() <= 1001);
        assert!(cut_front(&text, 1001).len() <= 1001);
        let lines = "aaaa\nbbbb\ncccc\n";
        assert_eq!(cut_back(lines, 8), "aaaa");
        assert_eq!(cut_front(lines, 8), "cccc\n");
    }
}
