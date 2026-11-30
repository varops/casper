//! Durable session store.
//!
//! One writer, WAL, one committed transaction per appended message. A message
//! that was shown to the user is already on disk, so `kill -9` loses at most
//! the in-flight turn.
//!
//! Message text is also kept in an FTS5 index (`messages_fts`), maintained by
//! triggers on `messages` so every writer (this crate, the repair path, an
//! older Casper build) keeps it in step. Tool outputs in which secrets were
//! redacted are never indexed. Each session can also hold a task list
//! (`todos`). See [`tools`] for the agent tools over both.
//!
//! The same database holds scheduled jobs and their runs, the chats Casper
//! may post to ([`jobs`]), and the kanban board ([`kanban`]).

#![forbid(unsafe_code)]

pub mod jobs;
pub mod kanban;
pub mod sessions;
pub mod tools;

pub use jobs::{Job, JobMessage, JobRun, JobSettings, KnownChat, NewJob, RunFinish};
pub use kanban::{Board, BoardEvent, Card, CardFilter, Comment, KanbanTool, NewCard, Watch};
pub use sessions::{
    Insights, PromptAt, Resolved, SessionInfo, SessionQuery, StoreStats, UsageByModel, origin,
};
pub use tools::{SessionSearchTool, TodoItem, TodoTool};

use casper_core::{Message, Recorder, Role};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::{Arc, Mutex};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StateError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Other(String),
}

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    model TEXT NOT NULL,
    workspace TEXT NOT NULL,
    title TEXT,
    archived_at TEXT,
    pinned INTEGER NOT NULL DEFAULT 0,
    parent_id TEXT
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    tool_calls TEXT NOT NULL DEFAULT '[]',
    tool_call_id TEXT,
    created_at TEXT NOT NULL,
    provider_items TEXT,
    images TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS messages_seq ON messages(session_id, seq);
CREATE TABLE IF NOT EXISTS room_settings (
    platform TEXT NOT NULL,
    room TEXT NOT NULL,
    session TEXT,
    model TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (platform, room)
);
CREATE TABLE IF NOT EXISTS usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    prompt_tokens INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    cached_tokens INTEGER NOT NULL,
    cost_usd REAL NOT NULL,
    created_at TEXT NOT NULL,
    model TEXT
);
"#;

/// Current schema version. 3 added `messages.provider_items`; 4 added
/// full-text search over messages and the per-session task list; 5 added
/// `messages.images`; 6 added scheduled jobs and their runs, the chats
/// Casper has talked in, and the kanban board; 7 added session housekeeping
/// (`sessions.archived_at`, `pinned`, `parent_id`), the model on each usage
/// row, and indexes for listing sessions and reading usage by time; 8 added
/// per-job settings and health (skills, model, working folder, time zone,
/// scripts, retries, failure streaks, cancel requests), the chat messages a
/// job's result was delivered as, and kanban watches; 9 added per-session
/// settings (`session_settings`: a session's personality); 10 added standing
/// work (`standing`: goals, loops and heartbeats kept across restarts).
pub const SCHEMA_VERSION: i64 = 10;

/// Version 7: nullable (or defaulted) columns only, so an older binary keeps
/// reading and writing the database; `(table, column, definition)`.
const V7_COLUMNS: [(&str, &str, &str); 4] = [
    ("sessions", "archived_at", "TEXT"),
    ("sessions", "pinned", "INTEGER NOT NULL DEFAULT 0"),
    ("sessions", "parent_id", "TEXT"),
    ("usage", "model", "TEXT"),
];

/// Version 8: per-job settings and health, and the targets a run's result
/// already reached. Nullable or defaulted columns only, so a version 7
/// binary keeps reading and writing jobs.
const V8_COLUMNS: [(&str, &str, &str); 18] = [
    ("jobs", "skills", "TEXT"),
    ("jobs", "model", "TEXT"),
    ("jobs", "reasoning", "TEXT"),
    ("jobs", "workdir", "TEXT"),
    ("jobs", "timezone", "TEXT"),
    ("jobs", "grace_secs", "INTEGER"),
    ("jobs", "toolsets", "TEXT"),
    ("jobs", "script", "TEXT"),
    ("jobs", "check_script", "TEXT"),
    ("jobs", "context_from", "TEXT"),
    ("jobs", "wrap", "INTEGER"),
    ("jobs", "fail_streak", "INTEGER NOT NULL DEFAULT 0"),
    ("jobs", "alerted", "INTEGER NOT NULL DEFAULT 0"),
    ("jobs", "retry_at", "INTEGER"),
    ("jobs", "retry_attempt", "INTEGER NOT NULL DEFAULT 0"),
    ("jobs", "cancel_requested", "INTEGER NOT NULL DEFAULT 0"),
    ("job_runs", "delivered", "TEXT"),
    ("job_runs", "trigger", "TEXT"),
];

/// Version 8's tables: where a run's result was posted (so a reply to it
/// can carry the result), and the chats watching the board. New tables
/// only; every statement is idempotent.
const V8_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS job_messages (
    platform TEXT NOT NULL,
    room TEXT NOT NULL,
    message_id TEXT NOT NULL,
    run_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (platform, room, message_id)
);
CREATE INDEX IF NOT EXISTS job_messages_run ON job_messages(run_id);
CREATE TABLE IF NOT EXISTS kanban_watches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    platform TEXT NOT NULL,
    room TEXT NOT NULL,
    board TEXT,
    card INTEGER,
    wake INTEGER NOT NULL DEFAULT 0,
    created_by TEXT,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS kanban_watches_unique
    ON kanban_watches(platform, room, IFNULL(board, ''), IFNULL(card, 0));
"#;

/// Version 9: settings that belong to one session (its personality), by
/// name. A new table only; idempotent. An older binary ignores it.
const V9_SESSION_SETTINGS: &str = r#"
CREATE TABLE IF NOT EXISTS session_settings (
    session_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (session_id, key)
);
"#;

/// v10: goals/loops/heartbeats. What keeps coming back on its own (a
/// session's standing goal, its `/loop` and `/heartbeat`, a chat room's
/// `!loop` and `!heartbeat`), so it survives a restart. `scope` is
/// `session` (owner: the session id) or `room` (owner: platform, room and
/// sender joined by newlines); `kind` is `goal`, `loop` or `heartbeat`;
/// `state` is JSON. A new table only; idempotent. An older binary ignores
/// it.
const V10_STANDING: &str = r#"
CREATE TABLE IF NOT EXISTS standing (
    scope TEXT NOT NULL,
    owner TEXT NOT NULL,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (scope, owner, kind)
);
"#;

/// Version 7's indexes. Idempotent.
const V7_INDEXES: &str = r#"
CREATE INDEX IF NOT EXISTS sessions_updated ON sessions(updated_at);
CREATE INDEX IF NOT EXISTS usage_created ON usage(created_at);
CREATE INDEX IF NOT EXISTS usage_session ON usage(session_id);
"#;

/// Version 6: new tables only, so an older binary keeps reading and writing
/// the rest of the database. Every statement is idempotent.
const JOBS_AND_BOARD_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    prompt TEXT NOT NULL,
    schedule TEXT NOT NULL,
    origin TEXT,
    deliver TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run INTEGER,
    last_run INTEGER,
    last_status TEXT,
    run_count INTEGER NOT NULL DEFAULT 0,
    max_runs INTEGER,
    catch_up INTEGER NOT NULL DEFAULT 1,
    running_since INTEGER,
    created_session TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS jobs_next_run ON jobs(next_run);
CREATE TABLE IF NOT EXISTS job_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    scheduled_for INTEGER,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    status TEXT NOT NULL,
    output TEXT NOT NULL DEFAULT '',
    refused INTEGER NOT NULL DEFAULT 0,
    session_id TEXT,
    deliver_to TEXT,
    delivery TEXT NOT NULL DEFAULT 'none',
    attachments TEXT,
    attempts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS job_runs_job ON job_runs(job_id, id);
CREATE INDEX IF NOT EXISTS job_runs_delivery ON job_runs(delivery);
CREATE TABLE IF NOT EXISTS chats (
    platform TEXT NOT NULL,
    room TEXT NOT NULL,
    sender TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (platform, room)
);
CREATE TABLE IF NOT EXISTS scheduler_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kanban_boards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    columns TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kanban_cards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    board_id INTEGER NOT NULL REFERENCES kanban_boards(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    assignee TEXT,
    priority INTEGER NOT NULL DEFAULT 0,
    origin TEXT,
    created_by TEXT NOT NULL,
    archived INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS kanban_cards_board ON kanban_cards(board_id, status);
CREATE TABLE IF NOT EXISTS kanban_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id INTEGER NOT NULL REFERENCES kanban_cards(id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'comment',
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS kanban_comments_card ON kanban_comments(card_id, id);
CREATE TABLE IF NOT EXISTS kanban_links (
    card_id INTEGER NOT NULL REFERENCES kanban_cards(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (card_id, kind, target)
);
"#;

/// Tables and triggers a current database has; a database missing any of
/// them is migrated.
const EXPECTED_OBJECTS: [&str; 21] = [
    "messages_fts",
    "messages_fts_insert",
    "messages_fts_delete",
    "messages_fts_update",
    "todos",
    "jobs",
    "job_runs",
    "chats",
    "scheduler_state",
    "kanban_boards",
    "kanban_cards",
    "kanban_comments",
    "kanban_links",
    "sessions_updated",
    "usage_created",
    "usage_session",
    "job_messages",
    "kanban_watches",
    "kanban_watches_unique",
    "session_settings",
    "standing",
];

/// The version that introduced the search index: a database older than this
/// has its index built from scratch.
const SEARCH_VERSION: i64 = 4;

/// A message the search index may hold: it has text, and it is not a tool
/// output in which secrets were redacted. Shared by the triggers, the
/// backfill and the queries, so the three cannot drift apart. `{p}` is the
/// row prefix (`new.`, `m.` or nothing).
fn indexable(p: &str) -> String {
    format!(
        "(length({p}content) > 0 AND NOT ({p}role = 'tool' AND instr({p}content, '<redacted:') > 0))"
    )
}

/// Version 4. Every statement is idempotent: run twice, or over a database an
/// older Casper opened (and wrote to) in between, it ends in the same state.
fn search_schema() -> String {
    let new_row = indexable("new.");
    format!(
        r#"
CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    content,
    tokenize = 'porter unicode61 remove_diacritics 2'
);
CREATE TRIGGER IF NOT EXISTS messages_fts_insert AFTER INSERT ON messages
WHEN {new_row}
BEGIN
    INSERT INTO messages_fts(rowid, content) VALUES (new.id, new.content);
END;
CREATE TRIGGER IF NOT EXISTS messages_fts_delete AFTER DELETE ON messages
BEGIN
    DELETE FROM messages_fts WHERE rowid = old.id;
END;
CREATE TRIGGER IF NOT EXISTS messages_fts_update AFTER UPDATE OF content, role ON messages
BEGIN
    DELETE FROM messages_fts WHERE rowid = old.id;
    INSERT INTO messages_fts(rowid, content) SELECT new.id, new.content WHERE {new_row};
END;
CREATE TABLE IF NOT EXISTS todos (
    session_id TEXT PRIMARY KEY,
    items TEXT NOT NULL DEFAULT '[]',
    revision INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
"#
    )
}

/// Add the version 7 and 8 columns a table lacks. Tables that do not exist
/// yet are skipped (they are created with the version 6 schema, then this
/// runs again). Idempotent.
fn add_columns(conn: &Connection) -> Result<(), StateError> {
    for (table, column, definition) in V7_COLUMNS.into_iter().chain(V8_COLUMNS) {
        let table_exists = conn
            .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1")?
            .exists(params![table])?;
        if !table_exists {
            continue;
        }
        let present = conn
            .prepare(&format!(
                "SELECT 1 FROM pragma_table_info('{table}') WHERE name = '{column}'"
            ))?
            .exists([])?;
        if !present {
            conn.execute(
                &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
                [],
            )?;
        }
    }
    Ok(())
}

/// Bring a database to [`SCHEMA_VERSION`] in one transaction. The search
/// index is rebuilt from `messages` whenever it was just created or the
/// recorded version is older, so a database written by an older Casper (which
/// kept no index) comes out fully searchable. A newer version is left alone.
fn migrate(conn: &Connection) -> Result<(), StateError> {
    // Version 3: a nullable column, so an older binary can still read and
    // write the database.
    let has_provider_items = conn
        .prepare("SELECT 1 FROM pragma_table_info('messages') WHERE name = 'provider_items'")?
        .exists([])?;
    if !has_provider_items {
        conn.execute("ALTER TABLE messages ADD COLUMN provider_items TEXT", [])?;
    }
    // Version 5: another nullable column.
    let has_images = conn
        .prepare("SELECT 1 FROM pragma_table_info('messages') WHERE name = 'images'")?
        .exists([])?;
    if !has_images {
        conn.execute("ALTER TABLE messages ADD COLUMN images TEXT", [])?;
    }
    // Versions 7 and 8: more columns of the same kind (on the tables that
    // exist yet; the job tables get theirs once they are created below).
    add_columns(conn)?;
    // The common case, read-only: already current, nothing missing.
    let version: Option<i64> =
        conn.query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))?;
    let names = EXPECTED_OBJECTS
        .iter()
        .map(|n| format!("'{n}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let present: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM sqlite_master WHERE name IN ({names})"),
        [],
        |r| r.get(0),
    )?;
    if present == EXPECTED_OBJECTS.len() as i64 && version.unwrap_or(0) >= SCHEMA_VERSION {
        return Ok(());
    }
    // IMMEDIATE: two processes opening the same old database migrate one
    // after the other instead of both reading "old" and both rebuilding.
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| -> Result<(), StateError> {
        let version: Option<i64> =
            conn.query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))?;
        let had_index: bool = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'messages_fts'",
            [],
            |r| r.get::<_, i64>(0).map(|n| n > 0),
        )?;
        conn.execute_batch(&search_schema())?;
        // Version 6.
        conn.execute_batch(JOBS_AND_BOARD_SCHEMA)?;
        // Version 7.
        conn.execute_batch(V7_INDEXES)?;
        // Version 8.
        conn.execute_batch(V8_SCHEMA)?;
        // Version 9.
        conn.execute_batch(V9_SESSION_SETTINGS)?;
        // Version 10: goals/loops/heartbeats.
        conn.execute_batch(V10_STANDING)?;
        add_columns(conn)?;
        if !had_index || version.unwrap_or(0) < SEARCH_VERSION {
            conn.execute("DELETE FROM messages_fts", [])?;
            conn.execute(
                &format!(
                    "INSERT INTO messages_fts(rowid, content)
                     SELECT id, content FROM messages WHERE {}",
                    indexable("")
                ),
                [],
            )?;
        }
        match version {
            None => {
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    params![SCHEMA_VERSION],
                )?;
            }
            Some(v) if v < SCHEMA_VERSION => {
                conn.execute(
                    "UPDATE schema_version SET version = ?1",
                    params![SCHEMA_VERSION],
                )?;
            }
            Some(_) => {}
        }
        Ok(())
    })();
    match result {
        Ok(()) => conn.execute_batch("COMMIT")?,
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            return Err(e);
        }
    }
    Ok(())
}

/// `images` column value. Casper has no image support, so the column (kept
/// for schema compatibility) is always NULL and never read back.
fn images_to_db(_msg: &Message) -> Result<Option<String>, StateError> {
    Ok(None)
}

/// `provider_items` column value: NULL when the message has none.
fn provider_items_to_db(msg: &Message) -> Result<Option<String>, StateError> {
    Ok(match &msg.provider_items {
        Some(items) => Some(serde_json::to_string(items)?),
        None => None,
    })
}

/// A value that does not parse (hand-edited, or from a newer Casper) is
/// dropped rather than failing the whole history: the items are an
/// optimisation for the provider, never needed to read the transcript.
fn provider_items_from_db(text: Option<String>) -> Option<casper_core::ProviderItems> {
    text.and_then(|t| serde_json::from_str(&t).ok())
}

pub struct Store {
    conn: Connection,
}

/// One search hit: the best-ranked message of a session, or one of the
/// matches inside the session searched within.
/// One model's share of a session's usage (see [`Store::usage_by_model`]).
#[derive(Debug, Clone, PartialEq)]
pub struct UsageRow {
    pub model: String,
    pub prompt: u64,
    pub completion: u64,
    pub cached: u64,
    /// The cost of the turns that had a price.
    pub cost: f64,
    /// Turns without a price.
    pub unpriced: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SearchHit {
    pub session_id: String,
    pub message_id: i64,
    pub role: String,
    /// When the message was written (RFC 3339).
    pub created_at: String,
    /// When its session started (RFC 3339).
    pub session_started: String,
    /// Text around the match, the matched terms between `>>>` and `<<<`.
    pub snippet: String,
}

/// One stored message, as scrolling returns it.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredMessage {
    pub id: i64,
    pub session_id: String,
    pub seq: i64,
    pub role: String,
    pub content: String,
    pub created_at: String,
    /// A tool output in which secrets were redacted: callers must not show
    /// its content.
    pub withheld: bool,
}

/// A session as browsing lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionSummary {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    pub messages: u64,
    /// The first user message, as stored.
    pub first_prompt: Option<String>,
    /// The session's title, once it has one.
    pub title: Option<String>,
}

/// What a search may look at.
#[derive(Debug, Clone, Default)]
pub struct SearchScope<'a> {
    /// Only this session (all its matches); otherwise every session, best
    /// match per session.
    pub session: Option<&'a str>,
    /// Roles to match; empty means user and assistant.
    pub roles: Vec<String>,
    /// The session asking: its latest turn (the question being asked now and
    /// everything after it) is never returned.
    pub current: Option<&'a str>,
    pub limit: usize,
}

/// More bounds for a search: messages from `after` on and before `before`
/// (RFC 3339 times in UTC, see [`time_bound`]), and sessions left out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchFilter {
    pub after: Option<String>,
    pub before: Option<String>,
    pub exclude: Vec<String>,
}

/// A time bound from what a person or the model writes: an RFC 3339 time,
/// a date (`2026-11-01`), a date and time (`2026-11-01T10:00`), or how long
/// ago (`30m`, `24h`, `7d`, `2w`). As RFC 3339 in UTC, like stored times.
pub fn time_bound(text: &str, now: DateTime<Utc>) -> Result<String, String> {
    let t = text.trim();
    let format = |at: DateTime<Utc>| at.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    if let Some(unit) = t.chars().last()
        && let Ok(n) = t[..t.len() - unit.len_utf8()].trim().parse::<i64>()
    {
        let secs = match unit.to_ascii_lowercase() {
            'm' => Some(60),
            'h' => Some(3_600),
            'd' => Some(86_400),
            'w' => Some(7 * 86_400),
            _ => None,
        };
        if let Some(secs) = secs {
            return Ok(format(
                now - chrono::Duration::seconds(n.saturating_mul(secs)),
            ));
        }
    }
    if let Ok(at) = DateTime::parse_from_rfc3339(t) {
        return Ok(format(at.with_timezone(&Utc)));
    }
    for pattern in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M"] {
        if let Ok(at) = chrono::NaiveDateTime::parse_from_str(t, pattern) {
            return Ok(format(at.and_utc()));
        }
    }
    if let Ok(day) = chrono::NaiveDate::parse_from_str(t, "%Y-%m-%d")
        && let Some(at) = day.and_hms_opt(0, 0, 0)
    {
        return Ok(format(at.and_utc()));
    }
    Err(format!(
        "`{t}` is not a time: use a date (2026-11-01), a date and time (2026-11-01T10:00) or \
         how long ago (7d, 24h, 2w)"
    ))
}

/// A session's history as loaded for a new turn.
#[derive(Debug, Clone)]
pub struct TurnHistory {
    pub messages: Vec<Message>,
    /// Tool call ids that had no result and were given a synthetic one.
    pub repaired: Vec<String>,
}

fn role_from_db(role: &str) -> Role {
    match role {
        "system" => Role::System,
        "user" => Role::User,
        "assistant" => Role::Assistant,
        _ => Role::Tool,
    }
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StateError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| StateError::Other(format!("create {}: {e}", parent.display())))?;
        }
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        // The gateway (its scheduler) and `casper cron` / `casper kanban` in a
        // terminal write to the same file: a writer waits for the lock
        // instead of failing with SQLITE_BUSY.
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        Ok(Self { conn })
    }

    pub fn in_memory() -> Result<Self, StateError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        Ok(Self { conn })
    }

    /// The schema version recorded in the database.
    pub fn schema_version(&self) -> Result<i64, StateError> {
        Ok(self
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| {
                r.get::<_, Option<i64>>(0)
            })?
            .unwrap_or(0))
    }

    pub fn create_session(&self, model: &str, workspace: &str) -> Result<String, StateError> {
        self.create_session_with_id(&uuid::Uuid::new_v4().to_string(), model, workspace)
    }

    pub fn create_session_with_id(
        &self,
        id: &str,
        model: &str,
        workspace: &str,
    ) -> Result<String, StateError> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO sessions (id, created_at, updated_at, model, workspace) VALUES (?1, ?2, ?2, ?3, ?4)",
            params![id, now, model, workspace],
        )?;
        Ok(id.to_string())
    }

    pub fn session_exists(&self, id: &str) -> Result<bool, StateError> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sessions WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    pub fn append(&self, session: &str, msg: &Message) -> Result<u64, StateError> {
        let seq: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM messages WHERE session_id = ?1",
            params![session],
            |r| r.get(0),
        )?;
        let tool_calls = serde_json::to_string(&msg.tool_calls)?;
        let provider_items = provider_items_to_db(msg)?;
        let images = images_to_db(msg)?;
        let role = match msg.role {
            Role::System => "system",
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::Tool => "tool",
        };
        self.conn.execute(
            "INSERT INTO messages (session_id, seq, role, content, tool_calls, tool_call_id, created_at, provider_items, images)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                session,
                seq,
                role,
                msg.content,
                tool_calls,
                msg.tool_call_id,
                Utc::now().to_rfc3339(),
                provider_items,
                images
            ],
        )?;
        // A session written to again is in use: it leaves the archive.
        self.conn.execute(
            "UPDATE sessions SET updated_at = ?2, archived_at = NULL WHERE id = ?1",
            params![session, Utc::now().to_rfc3339()],
        )?;
        Ok(seq as u64)
    }

    /// Remove the most recent user message and everything after it (the
    /// reply, its tool calls and results), in one transaction. Returns the
    /// removed user text, or `None` when there is no user message. Usage rows
    /// are kept: the tokens were spent. The next append continues after the
    /// remaining maximum seq, so seqs stay unique.
    pub fn undo_last_turn(&self, session: &str) -> Result<Option<String>, StateError> {
        Ok(self.rewind(session, 1)?.pop())
    }

    /// Per-room overrides set by chat commands: the current session (after
    /// `!new`) and the model (after `!model <id>`).
    pub fn room_settings(
        &self,
        platform: &str,
        room: &str,
    ) -> Result<(Option<String>, Option<String>), StateError> {
        Ok(self
            .conn
            .query_row(
                "SELECT session, model FROM room_settings WHERE platform = ?1 AND room = ?2",
                params![platform, room],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((None, None)))
    }

    /// Every current session a chat command chose: (platform, room,
    /// session). The room may be a person's own conversation in a group
    /// room (`<room>~<user>`, see the gateways).
    pub fn room_sessions(&self) -> Result<Vec<(String, String, String)>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT platform, room, session FROM room_settings WHERE session IS NOT NULL
             ORDER BY platform, room",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn set_room_session(
        &self,
        platform: &str,
        room: &str,
        session: &str,
    ) -> Result<(), StateError> {
        self.conn.execute(
            "INSERT INTO room_settings (platform, room, session, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(platform, room) DO UPDATE SET session = ?3, updated_at = ?4",
            params![platform, room, session, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn set_room_model(
        &self,
        platform: &str,
        room: &str,
        model: &str,
    ) -> Result<(), StateError> {
        self.conn.execute(
            "INSERT INTO room_settings (platform, room, model, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(platform, room) DO UPDATE SET model = ?3, updated_at = ?4",
            params![platform, room, model, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// Forget a room's own model: it follows the main model again.
    pub fn clear_room_model(&self, platform: &str, room: &str) -> Result<(), StateError> {
        self.conn.execute(
            "UPDATE room_settings SET model = NULL, updated_at = ?3 WHERE platform = ?1 AND room = ?2",
            params![platform, room, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn messages(&self, session: &str) -> Result<Vec<Message>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT role, content, tool_calls, tool_call_id, provider_items, images FROM messages
             WHERE session_id = ?1 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![session], |row| {
            let role: String = row.get(0)?;
            let content: String = row.get(1)?;
            let tool_calls: String = row.get(2)?;
            let tool_call_id: Option<String> = row.get(3)?;
            let provider_items: Option<String> = row.get(4)?;
            Ok((role, content, tool_calls, tool_call_id, provider_items))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (role, content, tool_calls, tool_call_id, provider_items) = row?;
            out.push(Message {
                role: role_from_db(&role),
                content,
                tool_calls: serde_json::from_str(&tool_calls).unwrap_or_default(),
                tool_call_id,
                provider_items: provider_items_from_db(provider_items),
            });
        }
        Ok(out)
    }

    /// Load a session's history for a new turn, repairing it first.
    ///
    /// Every load path (CLI `run`/`chat`, the Matrix handler, the harness)
    /// goes through here, so a session interrupted while a tool call was
    /// pending is fixed before its history reaches a provider. Call it only
    /// before a turn starts, never while this process has a call in flight.
    pub fn history_for_turn(&self, session: &str) -> Result<TurnHistory, StateError> {
        let repaired = self.repair_interrupted_calls(session)?;
        Ok(TurnHistory {
            messages: self.messages(session)?,
            repaired,
        })
    }

    /// Insert a synthetic `tool` result for every assistant tool call that has
    /// no result, directly after the call's tool block and before any later
    /// message. Nothing is deleted. Later rows are renumbered in the same
    /// transaction (negated first, so `UNIQUE(session_id, seq)` never sees a
    /// collision mid-update). A repaired session has no gaps, so a second call
    /// is a no-op. Returns the repaired call ids.
    pub fn repair_interrupted_calls(&self, session: &str) -> Result<Vec<String>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, seq, role, content, tool_calls, tool_call_id FROM messages
             WHERE session_id = ?1 ORDER BY seq ASC",
        )?;
        let rows: Vec<(i64, i64, Message)> = stmt
            .query_map(params![session], |row| {
                let role: String = row.get(2)?;
                let tool_calls: String = row.get(4)?;
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    Message {
                        role: role_from_db(&role),
                        content: row.get(3)?,
                        tool_calls: serde_json::from_str(&tool_calls).unwrap_or_default(),
                        tool_call_id: row.get(5)?,
                        // Only call/result pairing matters for the repair.
                        provider_items: None,
                    },
                ))
            })?
            .collect::<Result<_, _>>()?;
        drop(stmt);

        let history: Vec<Message> = rows.iter().map(|(_, _, m)| m.clone()).collect();
        let gaps = casper_core::missing_tool_results(&history);
        let Some(first) = gaps.first() else {
            return Ok(Vec::new());
        };

        // Rows up to and including the first gap keep their seq; everything
        // after is laid out again with the synthetic results in place.
        let mut next_seq = rows[first.after].1 + 1;
        let mut moves: Vec<(i64, i64)> = Vec::new(); // (row id, new seq)
        let mut inserts: Vec<(i64, String)> = Vec::new(); // (seq, call id)
        let mut gaps_iter = gaps.iter().peekable();
        for (index, (id, seq, _)) in rows.iter().enumerate() {
            if index > first.after {
                if *seq != next_seq {
                    moves.push((*id, next_seq));
                }
                next_seq += 1;
            }
            if gaps_iter.peek().is_some_and(|gap| gap.after == index) {
                let gap = gaps_iter.next().expect("peeked");
                for call_id in &gap.call_ids {
                    inserts.push((next_seq, call_id.clone()));
                    next_seq += 1;
                }
            }
        }

        let now = Utc::now().to_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        for (id, _) in &moves {
            tx.execute(
                "UPDATE messages SET seq = -seq - 1 WHERE id = ?1",
                params![id],
            )?;
        }
        for (id, seq) in &moves {
            tx.execute(
                "UPDATE messages SET seq = ?2 WHERE id = ?1",
                params![id, seq],
            )?;
        }
        for (seq, call_id) in &inserts {
            tx.execute(
                "INSERT INTO messages (session_id, seq, role, content, tool_calls, tool_call_id, created_at)
                 VALUES (?1, ?2, 'tool', ?3, '[]', ?4, ?5)",
                params![
                    session,
                    seq,
                    casper_core::INTERRUPTED_TOOL_RESULT,
                    call_id,
                    now
                ],
            )?;
        }
        tx.execute(
            "UPDATE sessions SET updated_at = ?2 WHERE id = ?1",
            params![session, now],
        )?;
        tx.commit()?;

        let repaired: Vec<String> = inserts.into_iter().map(|(_, id)| id).collect();
        tracing::warn!(
            session,
            calls = ?repaired,
            "repaired interrupted tool calls: a previous process stopped while they were pending"
        );
        Ok(repaired)
    }

    /// Where the session's latest turn starts: the seq of its last user
    /// message. Searches never return that message or anything after it.
    fn latest_turn_start(&self, session: &str) -> Result<Option<i64>, StateError> {
        Ok(self.conn.query_row(
            "SELECT MAX(seq) FROM messages WHERE session_id = ?1 AND role = 'user'",
            params![session],
            |r| r.get(0),
        )?)
    }

    /// Full-text search over stored messages, best match first. Across
    /// sessions, each session appears once (its best match); within one
    /// session (`scope.session`), every match up to the limit. The query is
    /// FTS5 syntax; one that does not parse is retried as plain words, and
    /// several words that match nothing together are retried as alternatives.
    pub fn search(&self, query: &str, scope: &SearchScope) -> Result<Vec<SearchHit>, StateError> {
        self.search_filtered(query, scope, &SearchFilter::default())
    }

    /// [`Store::search`] within time bounds and without some sessions.
    pub fn search_filtered(
        &self,
        query: &str,
        scope: &SearchScope,
        filter: &SearchFilter,
    ) -> Result<Vec<SearchHit>, StateError> {
        let words = query_words(query);
        let raw = query.trim();
        let any_of = (words.len() > 1).then(|| quoted(&words, " OR "));
        match self.search_once(raw, &words, scope, filter) {
            Ok(hits) if !hits.is_empty() => Ok(hits),
            // Plain words that never occur together: any of them will do.
            Ok(hits) => match any_of.filter(|_| is_plain(raw)) {
                Some(any_of) => self.search_once(&any_of, &words, scope, filter),
                None => Ok(hits),
            },
            Err(error) => {
                if words.is_empty() {
                    return Err(StateError::Other(format!(
                        "search query not understood: {error}"
                    )));
                }
                let hits = self.search_once(&quoted(&words, " "), &words, scope, filter)?;
                match any_of {
                    Some(any_of) if hits.is_empty() => {
                        self.search_once(&any_of, &words, scope, filter)
                    }
                    _ => Ok(hits),
                }
            }
        }
    }

    fn search_once(
        &self,
        fts_query: &str,
        words: &[String],
        scope: &SearchScope,
        filter: &SearchFilter,
    ) -> Result<Vec<SearchHit>, StateError> {
        use rusqlite::types::Value as Sql;
        let roles: Vec<String> = if scope.roles.is_empty() {
            vec!["user".into(), "assistant".into()]
        } else {
            scope.roles.clone()
        };
        let cutoff = match scope.current {
            Some(current) => self.latest_turn_start(current)?.unwrap_or(i64::MAX),
            None => i64::MAX,
        };
        let mut values: Vec<Sql> = vec![
            Sql::Text(fts_query.to_string()),
            Sql::Text(scope.current.unwrap_or("").to_string()),
            Sql::Integer(cutoff),
        ];
        let role_slots: Vec<String> = roles
            .iter()
            .map(|role| {
                values.push(Sql::Text(role.clone()));
                format!("?{}", values.len())
            })
            .collect();
        let session_clause = match scope.session {
            Some(session) => {
                values.push(Sql::Text(session.to_string()));
                format!("AND m.session_id = ?{}", values.len())
            }
            None => String::new(),
        };
        // Time bounds (RFC 3339 in UTC, compared as text like the stored
        // times) and sessions left out.
        let mut filter_clause = String::new();
        if let Some(after) = &filter.after {
            values.push(Sql::Text(after.clone()));
            filter_clause.push_str(&format!(" AND m.created_at >= ?{}", values.len()));
        }
        if let Some(before) = &filter.before {
            values.push(Sql::Text(before.clone()));
            filter_clause.push_str(&format!(" AND m.created_at < ?{}", values.len()));
        }
        if !filter.exclude.is_empty() {
            let slots: Vec<String> = filter
                .exclude
                .iter()
                .map(|id| {
                    values.push(Sql::Text(id.clone()));
                    format!("?{}", values.len())
                })
                .collect();
            filter_clause.push_str(&format!(" AND m.session_id NOT IN ({})", slots.join(", ")));
        }
        let limit = scope.limit.max(1);
        // Across sessions, scan well past the limit so a session with many
        // matches cannot crowd the others out before de-duplication.
        let scan = if scope.session.is_some() { limit } else { 300 };
        let sql = format!(
            "SELECT m.id, m.session_id, m.role, m.created_at, s.created_at, m.content
             FROM messages_fts
             JOIN messages m ON m.id = messages_fts.rowid
             JOIN sessions s ON s.id = m.session_id
             WHERE messages_fts MATCH ?1
               AND m.role IN ({roles})
               AND {indexable}
               AND NOT (m.session_id = ?2 AND m.seq >= ?3)
               {session_clause}{filter_clause}
             ORDER BY bm25(messages_fts), m.id DESC
             LIMIT {scan}",
            roles = role_slots.join(", "),
            indexable = indexable("m."),
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;
        let mut hits: Vec<SearchHit> = Vec::new();
        for row in rows {
            let (message_id, session_id, role, created_at, session_started, content) = row?;
            if scope.session.is_none() && hits.iter().any(|h| h.session_id == session_id) {
                continue;
            }
            hits.push(SearchHit {
                session_id,
                message_id,
                role,
                created_at,
                session_started,
                snippet: snippet(&casper_core::redact(&content), words),
            });
            if hits.len() >= limit {
                break;
            }
        }
        Ok(hits)
    }

    /// A window of a session's messages: `window` before the anchor message,
    /// the anchor, and `window` after it (from the start when `around` is
    /// `None`). Returns `(messages, before, after)`, the counts saying how
    /// many messages lie beyond each end, or `None` when the anchor is not a
    /// message of that session. When `current` is this session, its latest
    /// turn is left out.
    pub fn messages_around(
        &self,
        session: &str,
        around: Option<i64>,
        window: usize,
        current: Option<&str>,
    ) -> Result<Option<(Vec<StoredMessage>, u64, u64)>, StateError> {
        let cutoff = match current {
            Some(current) if current == session => {
                self.latest_turn_start(session)?.unwrap_or(i64::MAX)
            }
            _ => i64::MAX,
        };
        let anchor_seq: Option<i64> = match around {
            Some(id) => {
                let Some(seq) = self
                    .conn
                    .query_row(
                        "SELECT seq FROM messages WHERE id = ?1 AND session_id = ?2",
                        params![id, session],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()?
                else {
                    return Ok(None);
                };
                if seq >= cutoff {
                    return Ok(None);
                }
                Some(seq)
            }
            None => None,
        };
        let window = window as i64;
        let columns = "id, session_id, seq, role, content, created_at";
        let read =
            |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Result<Vec<StoredMessage>, StateError> {
                let mut stmt = self.conn.prepare(sql)?;
                let rows = stmt.query_map(p, |r| {
                    let role: String = r.get(3)?;
                    let content: String = r.get(4)?;
                    let withheld = role == "tool" && content.contains("<redacted:");
                    Ok(StoredMessage {
                        id: r.get(0)?,
                        session_id: r.get(1)?,
                        seq: r.get(2)?,
                        role,
                        content,
                        created_at: r.get(5)?,
                        withheld,
                    })
                })?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            };
        let mut messages = match anchor_seq {
            Some(seq) => {
                let mut before = read(
                    &format!(
                        "SELECT {columns} FROM messages WHERE session_id = ?1 AND seq < ?2
                         ORDER BY seq DESC LIMIT ?3"
                    ),
                    &[&session, &seq, &window],
                )?;
                before.reverse();
                before
            }
            None => Vec::new(),
        };
        let from = anchor_seq.unwrap_or(i64::MIN);
        let take = if anchor_seq.is_some() {
            window + 1
        } else {
            2 * window + 1
        };
        messages.extend(read(
            &format!(
                "SELECT {columns} FROM messages WHERE session_id = ?1 AND seq >= ?2 AND seq < ?3
                 ORDER BY seq ASC LIMIT ?4"
            ),
            &[&session, &from, &cutoff, &take],
        )?);
        let (first, last) = match (messages.first(), messages.last()) {
            (Some(f), Some(l)) => (f.seq, l.seq),
            _ => return Ok(Some((messages, 0, 0))),
        };
        let count = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Result<u64, StateError> {
            Ok(self.conn.query_row(sql, p, |r| r.get::<_, i64>(0))? as u64)
        };
        let before = count(
            "SELECT COUNT(*) FROM messages WHERE session_id = ?1 AND seq < ?2",
            &[&session, &first],
        )?;
        let after = count(
            "SELECT COUNT(*) FROM messages WHERE session_id = ?1 AND seq > ?2 AND seq < ?3",
            &[&session, &last, &cutoff],
        )?;
        Ok(Some((messages, before, after)))
    }

    /// The most recently active sessions, newest first, leaving out `except`
    /// and archived sessions.
    pub fn recent_sessions(
        &self,
        limit: usize,
        except: Option<&str>,
    ) -> Result<Vec<SessionSummary>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT s.id, s.created_at, s.updated_at,
                    (SELECT COUNT(*) FROM messages m WHERE m.session_id = s.id),
                    (SELECT content FROM messages m WHERE m.session_id = s.id AND m.role = 'user'
                     ORDER BY m.seq ASC LIMIT 1),
                    s.title
             FROM sessions s
             WHERE s.id <> ?1
               AND s.archived_at IS NULL
               AND EXISTS (SELECT 1 FROM messages m WHERE m.session_id = s.id)
             ORDER BY s.updated_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![except.unwrap_or(""), limit as i64], |r| {
            Ok(SessionSummary {
                id: r.get(0)?,
                created_at: r.get(1)?,
                updated_at: r.get(2)?,
                messages: r.get::<_, i64>(3)? as u64,
                first_prompt: r.get(4)?,
                title: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// The session's task list as JSON and its revision (`[]`, 0 when none).
    pub fn todos(&self, session: &str) -> Result<(serde_json::Value, i64), StateError> {
        let row: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT items, revision FROM todos WHERE session_id = ?1",
                params![session],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((items, revision)) => Ok((serde_json::from_str(&items)?, revision)),
            None => Ok((serde_json::Value::Array(Vec::new()), 0)),
        }
    }

    /// Replace the session's task list.
    pub fn save_todos(
        &self,
        session: &str,
        items: &serde_json::Value,
        revision: i64,
    ) -> Result<(), StateError> {
        self.conn.execute(
            "INSERT INTO todos (session_id, items, revision, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(session_id) DO UPDATE SET items = ?2, revision = ?3, updated_at = ?4",
            params![
                session,
                serde_json::to_string(items)?,
                revision,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn message_count(&self, session: &str) -> Result<u64, StateError> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM messages WHERE session_id = ?1",
            params![session],
            |r| r.get(0),
        )?;
        Ok(n as u64)
    }

    /// Append one turn's usage. `cost` is `None` for models with no price table
    /// entry; stored as -1 so "unknown" is not silently counted as free.
    pub fn record_usage(
        &self,
        session: &str,
        usage: casper_core::Usage,
        cost: Option<f64>,
    ) -> Result<(), StateError> {
        self.record_model_usage(session, None, usage, cost)
    }

    /// [`Store::record_usage`], with the model that spent the tokens, so
    /// reports can price them again with current prices and say which
    /// models were used.
    pub fn record_model_usage(
        &self,
        session: &str,
        model: Option<&str>,
        usage: casper_core::Usage,
        cost: Option<f64>,
    ) -> Result<(), StateError> {
        self.conn.execute(
            "INSERT INTO usage (session_id, prompt_tokens, completion_tokens, cached_tokens, cost_usd, created_at, model)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                session,
                usage.prompt_tokens as i64,
                usage.completion_tokens as i64,
                usage.cached_tokens as i64,
                cost.unwrap_or(-1.0),
                Utc::now().to_rfc3339(),
                model
            ],
        )?;
        Ok(())
    }

    /// (prompt, completion, cached, known_cost, unknown_turns)
    pub fn usage_totals(&self, session: &str) -> Result<(u64, u64, u64, f64, u64), StateError> {
        let row = self.conn.query_row(
            "SELECT COALESCE(SUM(prompt_tokens),0), COALESCE(SUM(completion_tokens),0),
                    COALESCE(SUM(cached_tokens),0),
                    COALESCE(SUM(CASE WHEN cost_usd >= 0 THEN cost_usd ELSE 0 END),0),
                    COALESCE(SUM(CASE WHEN cost_usd < 0 THEN 1 ELSE 0 END),0)
             FROM usage WHERE session_id = ?1",
            params![session],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, i64>(2)? as u64,
                    r.get::<_, f64>(3)?,
                    r.get::<_, i64>(4)? as u64,
                ))
            },
        )?;
        Ok(row)
    }

    /// One session's usage per model, in first-use order: (model, prompt,
    /// completion, cached, known cost, turns without a price). Turns with
    /// no model recorded are under "".
    pub fn usage_by_model(&self, session: &str) -> Result<Vec<UsageRow>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT COALESCE(model, ''), COALESCE(SUM(prompt_tokens),0),
                    COALESCE(SUM(completion_tokens),0), COALESCE(SUM(cached_tokens),0),
                    COALESCE(SUM(CASE WHEN cost_usd >= 0 THEN cost_usd ELSE 0 END),0),
                    COALESCE(SUM(CASE WHEN cost_usd < 0 THEN 1 ELSE 0 END),0),
                    MIN(rowid)
             FROM usage WHERE session_id = ?1
             GROUP BY COALESCE(model, '') ORDER BY MIN(rowid)",
        )?;
        let rows = stmt.query_map(params![session], |r| {
            Ok(UsageRow {
                model: r.get(0)?,
                prompt: r.get::<_, i64>(1)? as u64,
                completion: r.get::<_, i64>(2)? as u64,
                cached: r.get::<_, i64>(3)? as u64,
                cost: r.get(4)?,
                unpriced: r.get::<_, i64>(5)? as u64,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn list_sessions(&self) -> Result<Vec<(String, String, String)>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, created_at, model FROM sessions ORDER BY updated_at DESC LIMIT 50",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}

/// FTS5 operators: part of the syntax, never search terms.
const OPERATORS: [&str; 4] = ["AND", "OR", "NOT", "NEAR"];

/// The words of a query, without FTS5 operators or punctuation.
fn query_words(query: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    for word in query.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
        if word.is_empty() || OPERATORS.contains(&word) {
            continue;
        }
        let word = word.to_lowercase();
        if !words.contains(&word) {
            words.push(word);
        }
    }
    words
}

/// Words joined as quoted FTS5 strings: never a syntax error.
fn quoted(words: &[String], separator: &str) -> String {
    words
        .iter()
        .map(|w| format!("\"{}\"", w.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(separator)
}

/// A query of bare words only: no phrases, prefixes, groups, columns or
/// operators the user meant literally.
fn is_plain(query: &str) -> bool {
    !query.contains(['"', '*', '(', ')', ':', '^', '+'])
        && !query.split_whitespace().any(|w| OPERATORS.contains(&w))
}

/// Does `word` look like a match for query word `term`? The index stems
/// words ("running" finds "run"), so a shared stem-length prefix counts.
fn matches_term(word: &str, term: &str) -> bool {
    let shared = word
        .chars()
        .zip(term.chars())
        .take_while(|(a, b)| a == b)
        .count();
    let shorter = word.chars().count().min(term.chars().count());
    word == term || (shorter >= 3 && (shared == shorter || (shared >= 3 && shared + 3 >= shorter)))
}

/// Words around the first match in `text` (already redacted), the matching
/// words between `>>>` and `<<<`, whitespace folded. Built here rather than
/// by FTS5 so the cut is made in redacted text: a snippet cut out of the raw
/// text could start in the middle of a secret, after the prefix that makes
/// it recognisable.
fn snippet(text: &str, terms: &[String]) -> String {
    const BEFORE: usize = 12;
    const AFTER: usize = 24;
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut start: Option<usize> = None;
    for (i, c) in text.char_indices() {
        let inside = c.is_alphanumeric() || c == '_';
        match (inside, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                spans.push((s, i));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        spans.push((s, text.len()));
    }
    if spans.is_empty() {
        return text.chars().take(200).collect();
    }
    let hit = |&(s, e): &(usize, usize)| {
        let word = text[s..e].to_lowercase();
        terms.iter().any(|t| matches_term(&word, t))
    };
    let first = spans.iter().position(hit).unwrap_or(0);
    let from = first.saturating_sub(BEFORE);
    let to = (first + AFTER).min(spans.len() - 1);
    let mut out = String::new();
    if from > 0 {
        out.push('…');
    }
    let mut cursor = if from == 0 { 0 } else { spans[from].0 };
    for span in &spans[from..=to] {
        out.push_str(&text[cursor..span.0]);
        if hit(span) {
            out.push_str(">>>");
            out.push_str(&text[span.0..span.1]);
            out.push_str("<<<");
        } else {
            out.push_str(&text[span.0..span.1]);
        }
        cursor = span.1;
    }
    if to + 1 < spans.len() {
        out.push('…');
    } else {
        out.push_str(&text[cursor..]);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Handle used by the agent loop to persist messages as they are produced.
pub struct SessionWriter {
    store: Arc<Mutex<Store>>,
    session: String,
}

impl SessionWriter {
    pub fn new(store: Arc<Mutex<Store>>, session: impl Into<String>) -> Self {
        Self {
            store,
            session: session.into(),
        }
    }
}

impl Recorder for SessionWriter {
    fn record(&self, msg: &Message) {
        if let Ok(store) = self.store.lock()
            && let Err(e) = store.append(&self.session, msg)
        {
            tracing::error!("failed to persist message: {e}");
        }
    }
}
