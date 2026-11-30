//! Tools over the session store: `session_search` (recall from past
//! conversations) and `todo_list` (the session's task list). Both read and
//! write only local data, so neither asks for approval.

#![forbid(unsafe_code)]

use crate::{SearchFilter, SearchScope, StateError, Store, StoredMessage};
use async_trait::async_trait;
use casper_core::{Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

/// Longest message content a scroll window shows.
const SCROLL_CONTENT_LIMIT: usize = 2_000;
/// Longest first prompt shown when browsing.
const PREVIEW_LIMIT: usize = 160;

fn short_date(rfc3339: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(rfc3339)
        .map(|d| {
            d.with_timezone(&chrono::Utc)
                .format("%Y-%m-%d %H:%M UTC")
                .to_string()
        })
        .unwrap_or_else(|_| rfc3339.to_string())
}

fn clip(text: &str, limit: usize) -> String {
    if text.chars().count() > limit {
        text.chars().take(limit).collect::<String>() + "… [truncated]"
    } else {
        text.to_string()
    }
}

fn db_error(e: StateError) -> ToolError {
    ToolError::Failed(format!("session store: {e}"))
}

fn json_error(message: impl Into<String>) -> ToolOutput {
    ToolOutput::error(json!({ "error": message.into() }).to_string())
}

fn clamp(value: Option<&Value>, default: usize, low: usize, high: usize) -> usize {
    value
        .and_then(Value::as_i64)
        .map(|v| v.clamp(low as i64, high as i64) as usize)
        .unwrap_or(default)
}

/// `session_search`: full-text recall over past sessions in the store.
pub struct SessionSearchTool {
    store: Arc<Mutex<Store>>,
    /// The session this agent is in: its latest turn is never returned.
    session: String,
}

impl SessionSearchTool {
    pub fn new(store: Arc<Mutex<Store>>, session: impl Into<String>) -> Self {
        Self {
            store,
            session: session.into(),
        }
    }

    fn shape_message(m: &StoredMessage, anchor: Option<i64>) -> Value {
        let content = if m.withheld {
            "(tool output withheld: secrets were redacted from it)".to_string()
        } else {
            clip(&casper_core::redact(&m.content), SCROLL_CONTENT_LIMIT)
        };
        let mut entry = json!({
            "message_id": m.id,
            "role": m.role,
            "date": short_date(&m.created_at),
            "content": content,
        });
        if anchor == Some(m.id) {
            entry["anchor"] = json!(true);
        }
        entry
    }

    fn search(&self, store: &Store, query: &str, args: &Value) -> Result<ToolOutput, ToolError> {
        let session = args
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let roles: Vec<String> = args
            .get("role_filter")
            .and_then(Value::as_str)
            .map(|r| {
                r.split(',')
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| matches!(s.as_str(), "user" | "assistant" | "tool"))
                    .collect()
            })
            .unwrap_or_default();
        let limit = clamp(
            args.get("limit"),
            if session.is_some() { 5 } else { 3 },
            1,
            20,
        );
        let scope = SearchScope {
            session,
            roles,
            current: Some(&self.session),
            limit,
        };
        let now = chrono::Utc::now();
        let bound = |key: &str| -> Result<Option<String>, String> {
            match args.get(key).and_then(Value::as_str).map(str::trim) {
                None | Some("") => Ok(None),
                Some(text) => crate::time_bound(text, now)
                    .map(Some)
                    .map_err(|e| format!("{key}: {e}")),
            }
        };
        let filter = match (bound("after"), bound("before")) {
            (Ok(after), Ok(before)) => SearchFilter {
                after,
                before,
                exclude: args
                    .get("exclude_sessions")
                    .and_then(Value::as_array)
                    .map(|ids| {
                        ids.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .take(100)
                            .collect()
                    })
                    .unwrap_or_default(),
            },
            (Err(e), _) | (_, Err(e)) => return Ok(json_error(e)),
        };
        let hits = match store.search_filtered(query, &scope, &filter) {
            Ok(hits) => hits,
            Err(StateError::Other(message)) => return Ok(json_error(message)),
            Err(e) => return Err(db_error(e)),
        };
        let results: Vec<Value> = hits
            .iter()
            .map(|h| {
                json!({
                    "session_id": h.session_id,
                    "date": short_date(&h.created_at),
                    "session_started": short_date(&h.session_started),
                    "message_id": h.message_id,
                    "role": h.role,
                    "snippet": h.snippet,
                })
            })
            .collect();
        let mut out = json!({
            "mode": "search",
            "query": query,
            "count": results.len(),
            "results": results,
        });
        if let Some(session) = session {
            out["session_id"] = json!(session);
        }
        out["hint"] = json!(if hits.is_empty() {
            "No matches. Try other words, a prefix (deploy*), or role_filter with 'tool'."
        } else {
            "Matched words are between >>> and <<<. To read around a match, call again with \
             its session_id and around_message_id = its message_id."
        });
        Ok(ToolOutput::ok(out.to_string()))
    }

    fn scroll(
        &self,
        store: &Store,
        session: &str,
        around: Option<i64>,
        window: usize,
    ) -> Result<ToolOutput, ToolError> {
        let Some((messages, before, after)) = store
            .messages_around(session, around, window, Some(&self.session))
            .map_err(db_error)?
        else {
            return Ok(json_error(match around {
                Some(id) => format!(
                    "message {id} is not in session {session} (or belongs to the current turn)"
                ),
                None => format!("session {session} not found"),
            }));
        };
        if messages.is_empty() && around.is_none() {
            let known = store.session_exists(session).map_err(db_error)?;
            if !known {
                return Ok(json_error(format!("session {session} not found")));
            }
        }
        let out = json!({
            "mode": if around.is_some() { "scroll" } else { "read" },
            "session_id": session,
            "around_message_id": around,
            "window": window,
            "messages": messages.iter().map(|m| Self::shape_message(m, around)).collect::<Vec<_>>(),
            "messages_before": before,
            "messages_after": after,
            "hint": "To scroll on, call again with around_message_id = the last message_id \
                     (forward) or the first (back). messages_before / messages_after say how \
                     much lies beyond each end.",
        });
        Ok(ToolOutput::ok(out.to_string()))
    }

    fn browse(&self, store: &Store, limit: usize) -> Result<ToolOutput, ToolError> {
        let sessions = store
            .recent_sessions(limit, Some(&self.session))
            .map_err(db_error)?;
        let list: Vec<Value> = sessions
            .iter()
            .map(|s| {
                json!({
                    "session_id": s.id,
                    "title": s.title,
                    "started": short_date(&s.created_at),
                    "last_active": short_date(&s.updated_at),
                    "messages": s.messages,
                    "first_prompt": s.first_prompt.as_deref()
                        .map(|p| clip(&casper_core::redact(p).split_whitespace().collect::<Vec<_>>().join(" "), PREVIEW_LIMIT)),
                })
            })
            .collect();
        let out = json!({
            "mode": "browse",
            "count": list.len(),
            "sessions": list,
            "hint": "Pass session_id to read one from the start, or query to search them all.",
        });
        Ok(ToolOutput::ok(out.to_string()))
    }
}

#[async_trait]
impl Tool for SessionSearchTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "session_search".into(),
            description: "Search and read past conversations stored on this machine. \
                `query` finds the best-matching message in each past session (full-text, \
                FTS5); with `session_id` too, every match inside that session. \
                `session_id` with `around_message_id` scrolls a window of messages around one \
                message; `session_id` alone reads a session from the start; no arguments \
                lists recent sessions. A search can be bounded in time (`after`, `before`: \
                dates or 7d/24h) and leave out sessions already seen (`exclude_sessions`). \
                Use it for 'what did we decide about X', 'where did we \
                leave Y'. It searches history only: when the user names a file, URL or live \
                system, look there first. Tool output is left out unless role_filter asks for \
                it, and tool output that had secrets redacted is never shown."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Words or phrases to find. FTS5 syntax works: \"exact phrase\", deploy*, OR, NOT. Omit to browse or read."
                    },
                    "session_id": {
                        "type": "string",
                        "description": "A session to look inside: with query, search only it; with around_message_id, scroll it; alone, read it from the start."
                    },
                    "around_message_id": {
                        "type": "integer",
                        "description": "Scroll: the message to centre on (message_id from a result or an earlier window). Needs session_id."
                    },
                    "window": {
                        "type": "integer",
                        "description": "Scroll: messages on each side of the anchor, 1-20 (default 5)."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Most results, 1-20: sessions for a search across sessions (default 3), matches within one session (default 5), sessions when browsing (default 10)."
                    },
                    "role_filter": {
                        "type": "string",
                        "description": "Comma-separated roles to search: default 'user,assistant'; 'user,assistant,tool' includes tool output."
                    },
                    "after": {
                        "type": "string",
                        "description": "Search: only messages from this time on: a date (2026-11-01), a date and time (2026-11-01T10:00, UTC) or how long ago (7d, 24h, 2w)."
                    },
                    "before": {
                        "type": "string",
                        "description": "Search: only messages before this time (same forms as after)."
                    },
                    "exclude_sessions": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Search: leave these session_ids out (sessions already looked at)."
                    }
                },
                "additionalProperties": false
            }),
            needs_approval: false,
        }
    }

    /// Only reads: runs alongside other reads of the same reply.
    fn parallel_safe(&self, _args: &serde_json::Value) -> bool {
        true
    }

    async fn run(&self, args: Value, _ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let session = args
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let around = args.get("around_message_id").and_then(Value::as_i64);
        let store = self
            .store
            .lock()
            .map_err(|_| ToolError::Failed("session store poisoned".into()))?;

        if let (Some(session), Some(around)) = (session, around) {
            let window = clamp(args.get("window"), 5, 1, 20);
            return self.scroll(&store, session, Some(around), window);
        }
        if around.is_some() {
            return Ok(json_error(
                "around_message_id needs the session_id it belongs to",
            ));
        }
        if !query.is_empty() {
            return self.search(&store, query, &args);
        }
        if let Some(session) = session {
            let window = clamp(args.get("window"), 5, 1, 20);
            return self.scroll(&store, session, None, window);
        }
        self.browse(&store, clamp(args.get("limit"), 10, 1, 20))
    }
}

/// Statuses a task-list item can have. `done` is accepted for `completed`.
const STATUSES: [&str; 4] = ["pending", "in_progress", "completed", "cancelled"];
/// Longest item text; longer text keeps its head.
pub const MAX_TODO_CONTENT_CHARS: usize = 4_000;
/// Most items a list keeps; the head (highest priority) survives.
pub const MAX_TODO_ITEMS: usize = 256;
const TRUNCATED: &str = "… [truncated]";

/// One item of a session's task list. List position is priority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoItem {
    pub id: String,
    pub content: String,
    pub status: String,
    /// Another item's id: this one is its subtask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

fn status_of(value: &str) -> Option<&'static str> {
    let value = value.trim().to_lowercase();
    if value == "done" {
        return Some("completed");
    }
    STATUSES.iter().copied().find(|s| *s == value)
}

fn cap_content(content: &str) -> String {
    if content.chars().count() > MAX_TODO_CONTENT_CHARS {
        let keep = MAX_TODO_CONTENT_CHARS - TRUNCATED.chars().count();
        content.chars().take(keep).collect::<String>() + TRUNCATED
    } else {
        content.to_string()
    }
}

fn text_field<'a>(item: &'a Value, key: &str) -> Option<&'a str> {
    item.get(key).and_then(Value::as_str).map(str::trim)
}

/// Collapse repeated ids: the last occurrence wins, in its own position.
fn dedupe(items: &[Value]) -> Vec<&Value> {
    items
        .iter()
        .enumerate()
        .filter(|(i, item)| {
            let id = text_field(item, "id").unwrap_or("");
            !items[i + 1..]
                .iter()
                .any(|later| text_field(later, "id").unwrap_or("") == id)
        })
        .map(|(_, item)| item)
        .collect()
}

/// A complete new item, or why it cannot be one.
fn fresh_item(item: &Value) -> Result<TodoItem, String> {
    let id = text_field(item, "id")
        .filter(|s| !s.is_empty())
        .ok_or("every item needs an id")?;
    let content = text_field(item, "content").unwrap_or("");
    if content.is_empty() {
        return Err(format!(
            "item '{id}' has no content: each item needs a short description"
        ));
    }
    let status = match text_field(item, "status") {
        None | Some("") => "pending",
        Some(s) => status_of(s).ok_or_else(|| {
            format!(
                "item '{id}': status '{s}' is not one of {}",
                STATUSES.join(", ")
            )
        })?,
    };
    let parent = text_field(item, "parent")
        .filter(|p| !p.is_empty() && *p != id)
        .map(String::from);
    Ok(TodoItem {
        id: id.to_string(),
        content: cap_content(content),
        status: status.to_string(),
        parent,
    })
}

/// Drop parents that do not exist and break cycles; such items become
/// top-level.
fn sanitize_parents(items: &mut [TodoItem]) {
    let ids: Vec<String> = items.iter().map(|i| i.id.clone()).collect();
    for item in items.iter_mut() {
        if item.parent.as_ref().is_some_and(|p| !ids.contains(p)) {
            item.parent = None;
        }
    }
    for index in 0..items.len() {
        let mut seen = vec![items[index].id.clone()];
        let mut node = index;
        while let Some(parent) = items[node].parent.clone() {
            if seen.contains(&parent) {
                items[index].parent = None;
                break;
            }
            seen.push(parent.clone());
            match items.iter().position(|i| i.id == parent) {
                Some(next) => node = next,
                None => break,
            }
        }
    }
}

/// A flat list whose first `in_progress` item sits behind a `pending` one:
/// lift it ahead of the first pending item. Nested lists keep their order.
fn normalize_order(items: &mut Vec<TodoItem>) {
    if items.iter().any(|i| i.parent.is_some()) {
        return;
    }
    let Some(active) = items.iter().position(|i| i.status == "in_progress") else {
        return;
    };
    if let Some(pending) = items[..active].iter().position(|i| i.status == "pending") {
        let item = items.remove(active);
        items.insert(pending, item);
    }
}

/// Apply a write to `current`: replace the list, or merge by id.
pub fn write_todos(
    current: &[TodoItem],
    todos: &[Value],
    merge: bool,
) -> Result<Vec<TodoItem>, String> {
    let mut items: Vec<TodoItem> = if merge {
        let mut items = current.to_vec();
        for update in dedupe(todos) {
            let Some(id) = text_field(update, "id").filter(|s| !s.is_empty()) else {
                continue;
            };
            match items.iter_mut().find(|i| i.id == id) {
                None => items.push(fresh_item(update)?),
                Some(existing) => {
                    if let Some(content) = text_field(update, "content").filter(|c| !c.is_empty()) {
                        existing.content = cap_content(content);
                    }
                    if let Some(status) = text_field(update, "status").filter(|s| !s.is_empty()) {
                        existing.status = status_of(status)
                            .ok_or_else(|| {
                                format!(
                                    "item '{id}': status '{status}' is not one of {}",
                                    STATUSES.join(", ")
                                )
                            })?
                            .to_string();
                    }
                    if let Some(parent) = update.get("parent") {
                        existing.parent = parent
                            .as_str()
                            .map(str::trim)
                            .filter(|p| !p.is_empty() && *p != id)
                            .map(String::from);
                    }
                }
            }
        }
        items
    } else {
        dedupe(todos)
            .into_iter()
            .map(fresh_item)
            .collect::<Result<_, _>>()?
    };
    normalize_order(&mut items);
    items.truncate(MAX_TODO_ITEMS);
    sanitize_parents(&mut items);
    Ok(items)
}

fn render(items: &[TodoItem], revision: i64) -> String {
    let mut summary = json!({ "total": items.len() });
    for status in STATUSES {
        summary[status] = json!(items.iter().filter(|i| i.status == status).count());
    }
    json!({ "todos": items, "revision": revision, "summary": summary }).to_string()
}

/// `todo_list`: the session's task list, kept in the session database so it
/// survives restarts.
pub struct TodoTool {
    store: Arc<Mutex<Store>>,
    session: String,
}

impl TodoTool {
    pub fn new(store: Arc<Mutex<Store>>, session: impl Into<String>) -> Self {
        Self {
            store,
            session: session.into(),
        }
    }
}

#[async_trait]
impl Tool for TodoTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "todo_list".into(),
            description: "Keep a task list for multi-step work (3 or more steps, or when the \
                user gives several tasks). Call with no arguments to read it. List order is \
                priority; keep only one item in_progress at a time; nest subtasks with \
                parent. Mark an item completed only once the work is verified, never on \
                intent; if something fails, cancel it and add a revised item. The list \
                belongs to this conversation and survives restarts. Always returns the \
                whole list."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "todos": {
                        "type": "array",
                        "description": "Items to write. Without merge they replace the list (an empty array clears it).",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": {"type": "string"},
                                "content": {"type": "string", "description": "What the step is (required for a new item)"},
                                "status": {
                                    "type": "string",
                                    "enum": ["pending", "in_progress", "completed", "cancelled", "done"],
                                    "description": "Default pending; done means completed"
                                },
                                "parent": {"type": "string", "description": "Optional id of another item, making this its subtask"}
                            },
                            "required": ["id"]
                        }
                    },
                    "merge": {
                        "type": "boolean",
                        "description": "true: update items by id (only the fields given) and add new ones. false (default): replace the whole list with this one."
                    }
                },
                "additionalProperties": false
            }),
            needs_approval: false,
        }
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        if ctx.depth > 0 {
            return Ok(json_error(
                "todo_list belongs to the main conversation; a helper reports its progress in \
                 its final answer instead",
            ));
        }
        let store = self
            .store
            .lock()
            .map_err(|_| ToolError::Failed("session store poisoned".into()))?;
        let (stored, revision) = store.todos(&self.session).map_err(db_error)?;
        let current: Vec<TodoItem> = serde_json::from_value(stored).unwrap_or_default();
        let Some(todos) = args.get("todos").filter(|v| !v.is_null()) else {
            return Ok(ToolOutput::ok(render(&current, revision)));
        };
        let Some(todos) = todos.as_array() else {
            return Ok(json_error("todos must be a list"));
        };
        let merge = args.get("merge").and_then(Value::as_bool).unwrap_or(false);
        let items = match write_todos(&current, todos, merge) {
            Ok(items) => items,
            Err(message) => return Ok(json_error(message)),
        };
        let revision = if items == current {
            revision
        } else {
            revision + 1
        };
        let value = serde_json::to_value(&items)
            .map_err(|e| ToolError::Failed(format!("task list: {e}")))?;
        store
            .save_todos(&self.session, &value, revision)
            .map_err(db_error)?;
        Ok(ToolOutput::ok(render(&items, revision)))
    }
}
