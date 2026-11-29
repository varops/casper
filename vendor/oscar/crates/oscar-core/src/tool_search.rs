//! Tool search: when the tools on offer would make every request large
//! (dozens of MCP tools, say), the model is sent the core tools plus
//! `tool_search`, and finds the rest by keyword or intent. Tools it finds
//! are listed in every following request of that toolbox's life (the
//! session in a chat, the turn in a chat gateway, which builds one per
//! message).
//!
//! Only what is *listed* changes. A tool found this way is the same tool:
//! its specification, schema validation and approval come from the toolbox
//! underneath, unchanged ([`Toolbox::spec_for`] answers for every tool,
//! listed or not), so a call to an unlisted tool is checked and approved
//! exactly like any other — and starts listing it.

#![forbid(unsafe_code)]

use crate::message::ToolCall;
use crate::tool::{ToolContext, ToolError, ToolOutput, ToolSpec, Toolbox};
use async_trait::async_trait;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

/// The search tool's name.
pub const TOOL_SEARCH: &str = "tool_search";

/// Tools always listed: what nearly every task needs. Everything else is
/// found through `tool_search` when it is on.
pub const CORE_TOOLS: &[&str] = &[
    "read_file",
    "write_file",
    "edit_file",
    "patch",
    "search_files",
    "bash",
    "web_fetch",
    "web_search",
    "skill_view",
    "memory",
    "todo_list",
    "task",
    "execute_code",
    "clarify",
    "browser",
    "send_file",
];

/// Results per search unless the model asks for more, and the most it
/// may ask for.
const DEFAULT_RESULTS: usize = 5;
const MAX_RESULTS: usize = 15;

/// When tool search is used (`tool_search` in the configuration).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// When the tools would pass a [`Threshold`].
    #[default]
    Auto,
    /// Whenever some tool can be left out.
    On,
    /// Never: every tool is listed.
    Off,
}

impl Mode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Some(Self::Auto),
            "on" | "true" | "yes" | "1" | "always" => Some(Self::On),
            "off" | "false" | "no" | "0" | "never" => Some(Self::Off),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

/// Past either limit, `auto` turns tool search on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Threshold {
    /// Number of tools.
    pub max_tools: usize,
    /// Total size of the tool definitions, in characters of JSON (about
    /// four per token).
    pub max_chars: usize,
}

impl Default for Threshold {
    fn default() -> Self {
        Self {
            max_tools: 40,
            max_chars: 40_000,
        }
    }
}

/// The size of a set of definitions as sent (characters of JSON).
pub fn definitions_size(specs: &[ToolSpec]) -> usize {
    specs
        .iter()
        .map(|s| serde_json::to_string(s).map(|t| t.len()).unwrap_or(0))
        .sum()
}

/// Whether tool search should be on for `specs` (the full set).
pub fn wanted(mode: Mode, specs: &[ToolSpec], core: &[&str], threshold: Threshold) -> bool {
    let deferrable = specs.iter().any(|s| !core.contains(&s.name.as_str()));
    match mode {
        Mode::Off => false,
        Mode::On => deferrable,
        Mode::Auto => {
            deferrable
                && (specs.len() > threshold.max_tools
                    || definitions_size(specs) > threshold.max_chars)
        }
    }
}

/// A toolbox that lists its core tools, `tool_search`, and the tools found
/// so far; everything else stays callable through the toolbox underneath.
pub struct ToolSearch {
    inner: Arc<dyn Toolbox>,
    core: BTreeSet<String>,
    found: Mutex<BTreeSet<String>>,
    /// What can be found, summarised (stable for the toolbox's life, so the
    /// listed definitions change only when a tool is found).
    summary: String,
    hidden: usize,
}

impl ToolSearch {
    pub fn new<S: Into<String>>(
        inner: Arc<dyn Toolbox>,
        core: impl IntoIterator<Item = S>,
    ) -> Self {
        let core: BTreeSet<String> = core.into_iter().map(Into::into).collect();
        let deferred: Vec<String> = inner
            .specs()
            .into_iter()
            .map(|s| s.name)
            .filter(|n| !core.contains(n) && n != TOOL_SEARCH)
            .collect();
        Self {
            summary: summarise(&deferred),
            hidden: deferred.len(),
            inner,
            core,
            found: Mutex::new(BTreeSet::new()),
        }
    }

    /// `inner` behind tool search when `mode` and `threshold` call for it,
    /// otherwise `inner` as it is.
    pub fn wrap(
        inner: Arc<dyn Toolbox>,
        mode: Mode,
        threshold: Threshold,
        core: &[&str],
    ) -> Arc<dyn Toolbox> {
        if wanted(mode, &inner.specs(), core, threshold) {
            Arc::new(Self::new(inner, core.iter().copied()))
        } else {
            inner
        }
    }

    /// Names found so far.
    pub fn found(&self) -> Vec<String> {
        self.found
            .lock()
            .map(|f| f.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn listed(&self, name: &str) -> bool {
        self.core.contains(name) || self.found.lock().is_ok_and(|f| f.contains(name))
    }

    fn add(&self, names: impl IntoIterator<Item = String>) {
        if let Ok(mut found) = self.found.lock() {
            found.extend(names);
        }
    }

    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: TOOL_SEARCH.into(),
            description: format!(
                "Find and load tools that are not listed yet. To keep requests small, {} tools \
                 are left out of the list until you need them: {}. Describe what you need in a \
                 few words (keywords or intent, e.g. \"github pull requests\", \"schedule a \
                 job\"); matching tools are listed from your next step on, and you call them \
                 directly. `select:name1,name2` loads tools by exact name.",
                self.hidden, self.summary
            ),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "what the tool should do, or select:<names>"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "most tools to load (default 5, at most 15)"
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
            needs_approval: false,
        }
    }

    /// The best matches for `query` among the tools not listed yet (and,
    /// for `select:`, any tool by exact name).
    pub fn search(&self, query: &str, limit: usize) -> Vec<ToolSpec> {
        let specs = self.inner.specs();
        let query = query.trim();
        if let Some(names) = query.strip_prefix("select:") {
            let wanted: Vec<&str> = names
                .split(',')
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .collect();
            return specs
                .into_iter()
                .filter(|s| wanted.contains(&s.name.as_str()) && s.name != TOOL_SEARCH)
                .collect();
        }
        let candidates: Vec<ToolSpec> = specs
            .into_iter()
            .filter(|s| !self.listed(&s.name) && s.name != TOOL_SEARCH)
            .collect();
        if let Some(exact) = candidates.iter().find(|s| s.name == query) {
            return vec![exact.clone()];
        }
        let terms = words(query);
        if terms.is_empty() {
            return Vec::new();
        }
        let mut scored: Vec<(u32, ToolSpec)> = candidates
            .into_iter()
            .map(|s| (score(&s, &terms), s))
            .filter(|(score, _)| *score > 0)
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
        scored.into_iter().take(limit).map(|(_, s)| s).collect()
    }

    fn run_search(&self, args: &serde_json::Value) -> ToolOutput {
        let query = args["query"].as_str().unwrap_or_default();
        let limit = args["limit"]
            .as_u64()
            .map(|n| (n as usize).clamp(1, MAX_RESULTS))
            .unwrap_or(DEFAULT_RESULTS);
        let hits = self.search(query, limit);
        if hits.is_empty() {
            return ToolOutput::ok(format!(
                "No tool matched {query:?}. Try other words: what the tool does or the service \
                 it talks to. Not listed yet: {}.",
                self.summary
            ));
        }
        self.add(hits.iter().map(|s| s.name.clone()));
        let mut text = format!(
            "Loaded {} tool(s); they are listed from your next step on — call them directly:\n",
            hits.len()
        );
        for spec in &hits {
            let first: String = spec
                .description
                .lines()
                .next()
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            text.push_str(&format!("- {}: {first}\n", spec.name));
        }
        ToolOutput::ok(text.trim_end().to_string())
    }
}

#[async_trait]
impl Toolbox for ToolSearch {
    fn specs(&self) -> Vec<ToolSpec> {
        let mut specs: Vec<ToolSpec> = self
            .inner
            .specs()
            .into_iter()
            .filter(|s| self.listed(&s.name))
            .collect();
        specs.push(self.spec());
        specs
    }

    fn needs_approval(&self, tool: &str) -> bool {
        tool != TOOL_SEARCH && self.inner.needs_approval(tool)
    }

    /// Every tool's own specification, listed or not: validation and
    /// approval do not depend on how a tool was found.
    fn spec_for(&self, tool: &str) -> Option<ToolSpec> {
        if tool == TOOL_SEARCH {
            return Some(self.spec());
        }
        self.inner.spec_for(tool)
    }

    /// The search itself changes which tools are listed, so it runs alone.
    fn parallel_safe(&self, call: &ToolCall) -> bool {
        call.name != TOOL_SEARCH && self.inner.parallel_safe(call)
    }

    fn system_note(&self) -> Option<String> {
        let mut note = format!(
            "Not every tool is listed: {} tools (such as {}) are left out to keep requests small. \
             When you need a capability you do not see, call `{TOOL_SEARCH}` with a few words \
             about it first; the tools it finds are listed from your next step on.",
            self.hidden, self.summary
        );
        if let Some(inner) = self.inner.system_note() {
            note = format!("{inner}\n\n{note}");
        }
        Some(note)
    }

    async fn execute(&self, call: &ToolCall, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        if call.name == TOOL_SEARCH {
            return Ok(self.run_search(&call.arguments));
        }
        // Called without being found first (it was in an earlier turn):
        // it ran through the same checks, and is listed from now on.
        if !self.listed(&call.name) && self.inner.spec_for(&call.name).is_some() {
            self.add([call.name.clone()]);
        }
        self.inner.execute(call, ctx).await
    }
}

/// Deferred tools in a few words: MCP tools by server, the rest by name.
fn summarise(names: &[String]) -> String {
    let mut servers: BTreeMap<String, usize> = BTreeMap::new();
    let mut others: Vec<&str> = Vec::new();
    for name in names {
        match name
            .strip_prefix("mcp_")
            .and_then(|rest| rest.split_once('_'))
        {
            Some((server, _)) => *servers.entry(server.to_string()).or_default() += 1,
            None => others.push(name),
        }
    }
    let mut parts: Vec<String> = servers
        .iter()
        .map(|(server, n)| format!("{n} from the {server} MCP server"))
        .collect();
    others.sort_unstable();
    let shown = others.len().min(12);
    if shown > 0 {
        let mut list = others[..shown].join(", ");
        if others.len() > shown {
            list.push_str(&format!(" and {} more", others.len() - shown));
        }
        parts.push(list);
    }
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join("; ")
    }
}

const STOP: &[&str] = &[
    "the", "an", "to", "of", "for", "and", "or", "in", "on", "with", "my", "me", "is", "it",
    "that", "this", "tool", "tools", "use", "using", "want", "need", "please", "can", "how", "do",
    "from", "by", "at", "some", "any", "find", "load", "get", "let",
];

/// Lowercase words of `text`, without filler, roughly stemmed
/// (`issues` and `issue` → `issu`, `scheduling` → `schedul`).
fn words(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for word in text
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= 2 && !STOP.contains(w))
    {
        let stem = stem(word);
        if !out.contains(&stem) {
            out.push(stem);
        }
    }
    out
}

fn stem(word: &str) -> String {
    let mut w = word.to_string();
    if let Some(base) = w.strip_suffix("ies").filter(|b| b.len() >= 2) {
        w = format!("{base}y");
    } else if let Some(base) = w
        .strip_suffix("es")
        .filter(|b| b.len() >= 2 && ["s", "x", "z", "ch", "sh"].iter().any(|e| b.ends_with(e)))
    {
        w = base.to_string();
    } else if w.len() > 3 && w.ends_with('s') && !w.ends_with("ss") {
        w.pop();
    }
    if let Some(base) = w.strip_suffix("ing").filter(|b| b.len() >= 3) {
        w = base.to_string();
    } else if let Some(base) = w.strip_suffix("ed").filter(|b| b.len() >= 3) {
        w = base.to_string();
    }
    if w.len() > 3 && w.ends_with('e') {
        w.pop();
    }
    w
}

/// How well `spec` matches: words of its name count most, then its
/// description, then its parameters' names.
fn score(spec: &ToolSpec, terms: &[String]) -> u32 {
    let name = words(&spec.name.replace('_', " "));
    let description = words(&spec.description);
    let params: Vec<String> = spec.parameters["properties"]
        .as_object()
        .map(|p| p.keys().flat_map(|k| words(&k.replace('_', " "))).collect())
        .unwrap_or_default();
    let lower_name = spec.name.to_ascii_lowercase();
    let lower_description = spec.description.to_ascii_lowercase();
    let mut total = 0;
    let mut matched = 0;
    for term in terms {
        let mut points = 0;
        if name.contains(term) {
            points += 6;
        } else if lower_name.contains(term.as_str()) {
            points += 3;
        }
        if description.contains(term) {
            points += 2;
        } else if lower_description.contains(term.as_str()) {
            points += 1;
        }
        if params.contains(term) {
            points += 1;
        }
        if points > 0 {
            matched += 1;
        }
        total += points;
    }
    // Every word matched: a clear winner over partial matches.
    if matched == terms.len() && terms.len() > 1 {
        total += 4;
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool::{Registry, Tool};

    struct Named(&'static str, &'static str, bool);

    #[async_trait]
    impl Tool for Named {
        fn spec(&self) -> ToolSpec {
            ToolSpec {
                name: self.0.into(),
                description: self.1.into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {"title": {"type": "string"}},
                    "additionalProperties": false
                }),
                needs_approval: self.2,
            }
        }

        async fn run(
            &self,
            _args: serde_json::Value,
            _ctx: &ToolContext,
        ) -> Result<ToolOutput, ToolError> {
            Ok(ToolOutput::ok(format!("ran {}", self.0)))
        }
    }

    fn toolbox() -> Arc<dyn Toolbox> {
        Arc::new(
            Registry::new()
                .with(Named("read_file", "Read a file.", false))
                .with(Named("bash", "Run a shell command.", true))
                .with(Named(
                    "mcp_github_create_issue",
                    "Create an issue in a GitHub repository.",
                    true,
                ))
                .with(Named(
                    "mcp_github_list_pull_requests",
                    "List pull requests of a repository.",
                    false,
                ))
                .with(Named(
                    "mcp_linear_create_ticket",
                    "Create a Linear ticket.",
                    true,
                ))
                .with(Named(
                    "cronjob",
                    "Schedule a prompt to run later or repeatedly.",
                    true,
                ))
                .with(Named(
                    "kanban",
                    "The shared board: cards and their status.",
                    false,
                )),
        )
    }

    fn call(name: &str, args: serde_json::Value) -> ToolCall {
        ToolCall {
            id: "c1".into(),
            name: name.into(),
            arguments: args,
        }
    }

    #[test]
    fn auto_turns_on_past_the_threshold_only() {
        let specs = toolbox().specs();
        let small = Threshold {
            max_tools: 100,
            max_chars: 1_000_000,
        };
        assert!(!wanted(Mode::Auto, &specs, CORE_TOOLS, small));
        assert!(wanted(Mode::On, &specs, CORE_TOOLS, small));
        assert!(!wanted(Mode::Off, &specs, CORE_TOOLS, Threshold::default()));
        let few = Threshold {
            max_tools: 3,
            max_chars: 1_000_000,
        };
        assert!(wanted(Mode::Auto, &specs, CORE_TOOLS, few));
        let tiny = Threshold {
            max_tools: 100,
            max_chars: 100,
        };
        assert!(wanted(Mode::Auto, &specs, CORE_TOOLS, tiny));
        // Nothing to leave out: never on.
        let core_only = &specs[..0];
        assert!(!wanted(Mode::On, core_only, CORE_TOOLS, few));
        assert_eq!(Mode::parse("ON"), Some(Mode::On));
        assert_eq!(Mode::parse("sometimes"), None);
    }

    #[tokio::test]
    async fn found_tools_are_listed_from_the_next_request_on() {
        let search = ToolSearch::new(toolbox(), CORE_TOOLS.iter().copied());
        let listed =
            |s: &ToolSearch| -> Vec<String> { s.specs().into_iter().map(|t| t.name).collect() };
        assert_eq!(listed(&search), vec!["bash", "read_file", "tool_search"]);
        let note = search.system_note().unwrap();
        assert!(note.contains("tool_search") && note.contains("2 from the github MCP server"));
        assert!(search.spec().description.contains("cronjob, kanban"));

        let ctx = ToolContext::new("/tmp");
        let out = search
            .execute(
                &call(TOOL_SEARCH, serde_json::json!({"query": "github issues"})),
                &ctx,
            )
            .await
            .unwrap();
        let first = out.content.find("mcp_github_create_issue").unwrap();
        let second = out.content.find("mcp_github_list_pull_requests").unwrap();
        assert!(first < second, "the best match first: {}", out.content);
        assert!(!out.content.contains("linear"), "{}", out.content);
        assert!(
            search.search("github", 5).is_empty(),
            "found tools are not offered again"
        );
        let now = listed(&search);
        assert!(now.contains(&"mcp_github_create_issue".to_string()));
        assert!(!now.contains(&"cronjob".to_string()));

        // Intent words find tools by their descriptions.
        assert_eq!(
            search.search("schedule something every morning", 5)[0].name,
            "cronjob"
        );
        assert!(search.search("zzz qqq", 5).is_empty());
        let none = search
            .execute(
                &call(TOOL_SEARCH, serde_json::json!({"query": "zzz"})),
                &ctx,
            )
            .await
            .unwrap();
        assert!(none.content.starts_with("No tool matched"));
        // select: loads exact names.
        search
            .execute(
                &call(
                    TOOL_SEARCH,
                    serde_json::json!({"query": "select:kanban, nope"}),
                ),
                &ctx,
            )
            .await
            .unwrap();
        assert!(search.found().contains(&"kanban".to_string()));
    }

    #[tokio::test]
    async fn unlisted_tools_keep_their_own_spec_and_approval() {
        let search = ToolSearch::new(toolbox(), CORE_TOOLS.iter().copied());
        // Not listed, yet its spec (and so validation and approval) is the
        // underlying tool's.
        let spec = search.spec_for("mcp_linear_create_ticket").unwrap();
        assert!(spec.needs_approval);
        assert!(search.needs_approval("mcp_linear_create_ticket"));
        assert!(!search.needs_approval(TOOL_SEARCH));
        assert!(search.spec_for("no_such_tool").is_none());
        // Calling it directly runs it and lists it.
        let out = search
            .execute(
                &call("mcp_linear_create_ticket", serde_json::json!({})),
                &ToolContext::new("/tmp"),
            )
            .await
            .unwrap();
        assert_eq!(out.content, "ran mcp_linear_create_ticket");
        assert!(
            search
                .found()
                .contains(&"mcp_linear_create_ticket".to_string())
        );
    }

    #[test]
    fn wrap_leaves_small_toolboxes_alone() {
        let inner = toolbox();
        let wrapped = ToolSearch::wrap(inner.clone(), Mode::Auto, Threshold::default(), CORE_TOOLS);
        assert_eq!(wrapped.specs().len(), inner.specs().len());
        assert!(wrapped.system_note().is_none());
        let wrapped = ToolSearch::wrap(inner, Mode::On, Threshold::default(), CORE_TOOLS);
        assert!(wrapped.spec_for(TOOL_SEARCH).is_some());
    }
}
