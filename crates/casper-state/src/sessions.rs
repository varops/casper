//! Sessions as things to manage: titles, listing and finding, archive and
//! pin, branching and rewinding, references that keep a session from being
//! deleted, store statistics and maintenance, and the aggregates behind
//! `casper insights`.
//!
//! Message text is never changed here. A branch copies a session's rows as
//! stored (redacted tool outputs stay redacted); a rewind deletes whole
//! exchanges from the end; a delete removes a session and everything that
//! belongs to it (messages, usage, task list).

use crate::{StateError, Store};
use chrono::Utc;
use rusqlite::{OptionalExtension, params};

/// Where a session came from, by the shape of its id: `terminal` (the
/// chats and `casper run`), `matrix`, `telegram`, `discord`, `cron`,
/// `kanban` (the board worker), `api`, `editor` (ACP), `dashboard`,
/// `imported` (`casper sessions import`), else `other`.
pub fn origin(id: &str) -> &'static str {
    const PREFIXES: [(&str, &str); 10] = [
        ("s-", "terminal"),
        ("matrix-", "matrix"),
        ("telegram-", "telegram"),
        ("discord-", "discord"),
        ("cron-", "cron"),
        ("card-", "kanban"),
        ("api-", "api"),
        ("acp-", "editor"),
        ("dash-", "dashboard"),
        ("imp-", "imported"),
    ];
    PREFIXES
        .iter()
        .find(|(prefix, _)| id.starts_with(prefix))
        .map(|(_, name)| *name)
        .unwrap_or("other")
}

/// The session setting that records an API response id (see
/// [`Store::remember_api_response`]).
const API_RESPONSE: &str = "api_response:";
/// API response ids remembered at most.
pub const API_RESPONSES_KEPT: usize = 5000;

/// One user message of a session, for browsing back through it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptAt {
    /// Its place in the session (forks are made before it).
    pub seq: u64,
    pub text: String,
    /// When it was stored (RFC 3339).
    pub at: String,
    /// The start of the reply: the first assistant text after it.
    pub reply: Option<String>,
}

/// A session as lists and `show` see it.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionInfo {
    pub id: String,
    /// RFC 3339.
    pub created_at: String,
    /// RFC 3339: the last message (or change).
    pub updated_at: String,
    pub model: String,
    pub workspace: String,
    pub title: Option<String>,
    /// When it was archived; `None` while active.
    pub archived_at: Option<String>,
    pub pinned: bool,
    /// The session it was branched from.
    pub parent: Option<String>,
    pub messages: u64,
    /// The first user message, as stored.
    pub first_prompt: Option<String>,
}

impl SessionInfo {
    /// The title, else the start of the first message (one line, at most
    /// `width` characters), else `(empty)`.
    pub fn label(&self, width: usize) -> String {
        let text = match (&self.title, &self.first_prompt) {
            (Some(title), _) if !title.trim().is_empty() => title.trim().to_string(),
            (_, Some(prompt)) => casper_core::redact(prompt)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            _ => return "(empty)".into(),
        };
        clip(&text, width)
    }

    pub fn origin(&self) -> &'static str {
        origin(&self.id)
    }
}

/// `text` cut to `width` characters, with `…` when cut.
pub fn clip(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Which sessions a list shows.
#[derive(Debug, Clone, Default)]
pub struct SessionQuery<'a> {
    /// `Some(false)`: active only; `Some(true)`: archived only; `None`: both.
    pub archived: Option<bool>,
    /// Words in the title, the id, or the messages (full-text).
    pub search: Option<&'a str>,
    /// Only sessions started in this workspace.
    pub workspace: Option<&'a str>,
    /// Only this id and the ids under it (`<id>-…`): a chat's own
    /// sessions.
    pub id_prefix: Option<&'a str>,
    /// Only sessions of this origin (see [`origin`]).
    pub origin: Option<&'a str>,
    /// Also sessions without messages.
    pub include_empty: bool,
    /// 0: no limit.
    pub limit: usize,
}

/// What a name the user typed (an id, an id prefix, a title) refers to.
#[derive(Debug, Clone, PartialEq)]
pub enum Resolved {
    One(Box<SessionInfo>),
    /// Several match; the most recent first.
    Many(Vec<SessionInfo>),
    None,
}

/// The whole store at a glance (`casper sessions stats`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StoreStats {
    pub sessions: u64,
    pub archived: u64,
    pub pinned: u64,
    /// Sessions without a single message.
    pub empty: u64,
    pub titled: u64,
    pub messages: u64,
    pub tool_messages: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    /// Cost recorded when the tokens were spent (known prices only).
    pub recorded_cost: f64,
    pub oldest: Option<String>,
    pub newest: Option<String>,
    /// Sessions per origin, most first.
    pub by_origin: Vec<(String, u64)>,
}

/// Tokens one model spent in a window, as recorded.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UsageByModel {
    pub model: String,
    pub turns: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    /// The cost recorded at the time (known prices only).
    pub recorded_cost: f64,
    /// Turns recorded without a price.
    pub unpriced_turns: u64,
}

/// The raw aggregates behind `casper insights`, for messages and usage
/// written at or after `since`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Insights {
    pub since: String,
    /// Sessions with a message in the window.
    pub sessions: u64,
    /// Sessions started in the window (with at least one message).
    pub new_sessions: u64,
    pub user_messages: u64,
    pub assistant_messages: u64,
    pub tool_messages: u64,
    pub by_model: Vec<UsageByModel>,
    /// Tool calls the model made, by tool, most first.
    pub tools: Vec<(String, u64)>,
    /// Calls refused by an approver (a human, or the approval mode).
    pub refused_by_approver: u64,
    /// Calls refused by policy before anyone was asked.
    pub refused_by_policy: u64,
    /// `(day, user messages, sessions)` for every day with activity, by
    /// day (UTC, `YYYY-MM-DD`).
    pub days: Vec<(String, u64, u64)>,
    /// Active sessions per origin, most first.
    pub by_origin: Vec<(String, u64)>,
}

const INFO_COLUMNS: &str = "s.id, s.created_at, s.updated_at, s.model, s.workspace, s.title,
     s.archived_at, s.pinned, s.parent_id,
     (SELECT COUNT(*) FROM messages m WHERE m.session_id = s.id),
     (SELECT content FROM messages m WHERE m.session_id = s.id AND m.role = 'user'
      ORDER BY m.seq ASC LIMIT 1)";

fn info_row(r: &rusqlite::Row) -> rusqlite::Result<SessionInfo> {
    Ok(SessionInfo {
        id: r.get(0)?,
        created_at: r.get(1)?,
        updated_at: r.get(2)?,
        model: r.get(3)?,
        workspace: r.get(4)?,
        title: r.get(5)?,
        archived_at: r.get(6)?,
        pinned: r.get::<_, i64>(7)? != 0,
        parent: r.get(8)?,
        messages: r.get::<_, i64>(9)? as u64,
        first_prompt: r.get(10)?,
    })
}

/// `%text%` for LIKE, with LIKE's wildcards in `text` taken literally.
fn like(text: &str) -> String {
    let escaped = text
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

impl Store {
    /// One session, or `None`.
    pub fn session_info(&self, id: &str) -> Result<Option<SessionInfo>, StateError> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {INFO_COLUMNS} FROM sessions s WHERE s.id = ?1"),
                params![id],
                info_row,
            )
            .optional()?)
    }

    /// Sessions matching `query`, the most recently active first.
    pub fn find_sessions(&self, query: &SessionQuery) -> Result<Vec<SessionInfo>, StateError> {
        use rusqlite::types::Value as Sql;
        let mut clauses: Vec<String> = Vec::new();
        let mut values: Vec<Sql> = Vec::new();
        let slot = |values: &mut Vec<Sql>, value: Sql| {
            values.push(value);
            format!("?{}", values.len())
        };
        match query.archived {
            Some(true) => clauses.push("s.archived_at IS NOT NULL".into()),
            Some(false) => clauses.push("s.archived_at IS NULL".into()),
            None => {}
        }
        if !query.include_empty {
            clauses.push("EXISTS (SELECT 1 FROM messages m WHERE m.session_id = s.id)".into());
        }
        if let Some(workspace) = query.workspace {
            let p = slot(&mut values, Sql::Text(workspace.to_string()));
            clauses.push(format!("s.workspace = {p}"));
        }
        if let Some(prefix) = query.id_prefix {
            let p = slot(&mut values, Sql::Text(prefix.to_string()));
            let under = slot(&mut values, Sql::Text(format!("{prefix}-")));
            clauses.push(format!(
                "(s.id = {p} OR substr(s.id, 1, length({under})) = {under})"
            ));
        }
        if let Some(search) = query.search.map(str::trim).filter(|s| !s.is_empty()) {
            let text = slot(&mut values, Sql::Text(like(search)));
            let words = crate::query_words(search);
            let fts = if words.is_empty() {
                String::new()
            } else {
                let p = slot(&mut values, Sql::Text(crate::quoted(&words, " ")));
                format!(
                    " OR s.id IN (SELECT m.session_id FROM messages_fts
                       JOIN messages m ON m.id = messages_fts.rowid
                       WHERE messages_fts MATCH {p})"
                )
            };
            clauses.push(format!(
                "(s.title LIKE {text} ESCAPE '\\' OR s.id LIKE {text} ESCAPE '\\'{fts})"
            ));
        }
        let filter = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let limit = if query.limit == 0 {
            String::new()
        } else {
            format!("LIMIT {}", query.limit)
        };
        let sql = format!(
            "SELECT {INFO_COLUMNS} FROM sessions s {filter}
             ORDER BY s.updated_at DESC, s.id DESC {limit}"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values), info_row)?;
        let mut out: Vec<SessionInfo> = rows.collect::<Result<_, _>>()?;
        if let Some(wanted) = query.origin {
            out.retain(|s| s.origin() == wanted);
        }
        Ok(out)
    }

    /// What `name` refers to among the sessions `scope` allows: an exact
    /// id, an exact title (any case), a unique id prefix, then a title that
    /// contains it. Archived sessions count (resuming one brings it back).
    pub fn resolve_session(
        &self,
        name: &str,
        scope: &SessionQuery,
    ) -> Result<Resolved, StateError> {
        let name = name.trim();
        if name.is_empty() {
            return Ok(Resolved::None);
        }
        let all = self.find_sessions(&SessionQuery {
            archived: None,
            search: None,
            include_empty: true,
            limit: 0,
            ..scope.clone()
        })?;
        if let Some(exact) = all.iter().find(|s| s.id == name) {
            return Ok(Resolved::One(Box::new(exact.clone())));
        }
        let lower = name.to_lowercase();
        let pick = |found: Vec<&SessionInfo>| -> Option<Resolved> {
            match found.len() {
                0 => None,
                1 => Some(Resolved::One(Box::new(found[0].clone()))),
                _ => Some(Resolved::Many(found.into_iter().cloned().collect())),
            }
        };
        let titled = |s: &&SessionInfo| s.title.as_deref().map(str::to_lowercase);
        if let Some(found) = pick(
            all.iter()
                .filter(|s| titled(s).as_deref() == Some(lower.as_str()))
                .collect(),
        ) {
            return Ok(found);
        }
        if let Some(found) = pick(all.iter().filter(|s| s.id.starts_with(name)).collect()) {
            return Ok(found);
        }
        if let Some(found) = pick(
            all.iter()
                .filter(|s| titled(s).is_some_and(|t| t.contains(&lower)))
                .collect(),
        ) {
            return Ok(found);
        }
        Ok(Resolved::None)
    }

    /// The most recently active session with messages that `query` allows
    /// (`casper -c`: this workspace's terminal sessions).
    pub fn latest_session(&self, query: &SessionQuery) -> Result<Option<SessionInfo>, StateError> {
        Ok(self
            .find_sessions(&SessionQuery {
                include_empty: false,
                limit: if query.origin.is_some() { 0 } else { 1 },
                ..query.clone()
            })?
            .into_iter()
            .next())
    }

    pub fn session_title(&self, id: &str) -> Result<Option<String>, StateError> {
        Ok(self
            .conn
            .query_row(
                "SELECT title FROM sessions WHERE id = ?1",
                params![id],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }

    /// Set (or with `None`, clear) the title. False when there is no such
    /// session.
    pub fn set_session_title(&self, id: &str, title: Option<&str>) -> Result<bool, StateError> {
        let title = title.map(str::trim).filter(|t| !t.is_empty());
        Ok(self.conn.execute(
            "UPDATE sessions SET title = ?2 WHERE id = ?1",
            params![id, title],
        )? > 0)
    }

    /// Set the title only when the session has none, so a title the user
    /// chose is never replaced by a generated one. True when it was set.
    pub fn set_title_if_unset(&self, id: &str, title: &str) -> Result<bool, StateError> {
        let title = title.trim();
        if title.is_empty() {
            return Ok(false);
        }
        Ok(self.conn.execute(
            "UPDATE sessions SET title = ?2 WHERE id = ?1 AND (title IS NULL OR title = '')",
            params![id, title],
        )? > 0)
    }

    /// Archive (or bring back) a session: archived sessions leave the
    /// lists, stay searchable, and come back on their own when written to.
    pub fn set_session_archived(&self, id: &str, archived: bool) -> Result<bool, StateError> {
        let changed = if archived {
            self.conn.execute(
                "UPDATE sessions SET archived_at = COALESCE(archived_at, ?2) WHERE id = ?1",
                params![id, Utc::now().to_rfc3339()],
            )?
        } else {
            self.conn.execute(
                "UPDATE sessions SET archived_at = NULL WHERE id = ?1",
                params![id],
            )?
        };
        Ok(changed > 0)
    }

    /// Pin (or unpin): a pinned session is never archived or deleted by
    /// housekeeping.
    pub fn set_session_pinned(&self, id: &str, pinned: bool) -> Result<bool, StateError> {
        Ok(self.conn.execute(
            "UPDATE sessions SET pinned = ?2 WHERE id = ?1",
            params![id, pinned as i64],
        )? > 0)
    }

    /// Why a session must not be deleted without asking: it is pinned, a
    /// scheduled job was created in it or ran in it, or a kanban card links
    /// to it. Empty when nothing refers to it.
    pub fn session_references(&self, id: &str) -> Result<Vec<String>, StateError> {
        let mut out = Vec::new();
        let pinned: Option<i64> = self
            .conn
            .query_row(
                "SELECT pinned FROM sessions WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        if pinned.unwrap_or(0) != 0 {
            out.push("pinned".to_string());
        }
        let strings = |sql: &str| -> Result<Vec<String>, StateError> {
            let mut stmt = self.conn.prepare(sql)?;
            let rows = stmt.query_map(params![id], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<Result<_, _>>()?)
        };
        for name in strings("SELECT name FROM jobs WHERE created_session = ?1")? {
            out.push(format!("scheduled job \"{name}\" was created here"));
        }
        for name in strings(
            "SELECT DISTINCT j.name FROM job_runs r JOIN jobs j ON j.id = r.job_id
             WHERE r.session_id = ?1",
        )? {
            out.push(format!("a run of scheduled job \"{name}\""));
        }
        for card in strings(
            "SELECT CAST(card_id AS TEXT) FROM kanban_links WHERE kind = 'session' AND target = ?1",
        )? {
            out.push(format!("kanban card #{card} links to it"));
        }
        Ok(out)
    }

    /// Delete a session with its messages, usage and task list. False when
    /// there was no such session. Callers check [`Store::session_references`]
    /// first; this does not.
    pub fn delete_session(&self, id: &str) -> Result<bool, StateError> {
        let tx = self.conn.unchecked_transaction()?;
        // Explicitly, so the search index triggers run whatever the foreign
        // key setting of this connection.
        tx.execute("DELETE FROM messages WHERE session_id = ?1", params![id])?;
        tx.execute("DELETE FROM usage WHERE session_id = ?1", params![id])?;
        tx.execute("DELETE FROM todos WHERE session_id = ?1", params![id])?;
        tx.execute(
            "DELETE FROM session_settings WHERE session_id = ?1",
            params![id],
        )?;
        tx.execute(
            "DELETE FROM standing WHERE scope = 'session' AND owner = ?1",
            params![id],
        )?;
        let removed = tx.execute("DELETE FROM sessions WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(removed > 0)
    }

    /// Sessions last active before `cutoff` (RFC 3339), each with what
    /// refers to it ([`Store::session_references`]).
    pub fn sessions_idle_since(
        &self,
        cutoff: &str,
    ) -> Result<Vec<(SessionInfo, Vec<String>)>, StateError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {INFO_COLUMNS} FROM sessions s WHERE s.updated_at < ?1
             ORDER BY s.updated_at ASC"
        ))?;
        let rows: Vec<SessionInfo> = stmt
            .query_map(params![cutoff], info_row)?
            .collect::<Result<_, _>>()?;
        drop(stmt);
        rows.into_iter()
            .map(|s| {
                let refs = self.session_references(&s.id)?;
                Ok((s, refs))
            })
            .collect()
    }

    /// Fork `from` into a new session `new_id`: the same model, workspace
    /// and task list, every message copied as stored, `parent` set. Usage
    /// stays with the original (it was spent there). Returns the number of
    /// messages copied, or `None` when `from` does not exist.
    pub fn branch_session(
        &self,
        from: &str,
        new_id: &str,
        title: Option<&str>,
    ) -> Result<Option<u64>, StateError> {
        let tx = self.conn.unchecked_transaction()?;
        let now = Utc::now().to_rfc3339();
        let created = tx.execute(
            "INSERT INTO sessions (id, created_at, updated_at, model, workspace, title, parent_id)
             SELECT ?2, ?3, ?3, model, workspace, ?4, id FROM sessions WHERE id = ?1",
            params![
                from,
                new_id,
                now,
                title.map(str::trim).filter(|t| !t.is_empty())
            ],
        )?;
        if created == 0 {
            return Ok(None);
        }
        let copied = tx.execute(
            "INSERT INTO messages (session_id, seq, role, content, tool_calls, tool_call_id,
                                   created_at, provider_items, images)
             SELECT ?2, seq, role, content, tool_calls, tool_call_id, created_at,
                    provider_items, images
             FROM messages WHERE session_id = ?1 ORDER BY seq",
            params![from, new_id],
        )?;
        tx.execute(
            "INSERT INTO todos (session_id, items, revision, updated_at)
             SELECT ?2, items, revision, ?3 FROM todos WHERE session_id = ?1",
            params![from, new_id, now],
        )?;
        // The branch keeps the session's settings (its personality).
        tx.execute(
            "INSERT OR REPLACE INTO session_settings (session_id, key, value, updated_at)
             SELECT ?2, key, value, ?3 FROM session_settings WHERE session_id = ?1",
            params![from, new_id, now],
        )?;
        tx.commit()?;
        Ok(Some(copied as u64))
    }

    /// A setting of one session (`personality`), if it is set.
    pub fn session_setting(&self, session: &str, key: &str) -> Result<Option<String>, StateError> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM session_settings WHERE session_id = ?1 AND key = ?2",
                params![session, key],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Set (or, with `None`, clear) a setting of one session.
    pub fn set_session_setting(
        &self,
        session: &str,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), StateError> {
        match value {
            Some(value) => self.conn.execute(
                "INSERT INTO session_settings (session_id, key, value, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(session_id, key) DO UPDATE SET value = ?3, updated_at = ?4",
                params![session, key, value, Utc::now().to_rfc3339()],
            )?,
            None => self.conn.execute(
                "DELETE FROM session_settings WHERE session_id = ?1 AND key = ?2",
                params![session, key],
            )?,
        };
        Ok(())
    }

    /// Remember that response `id` of the API server continues `session`
    /// (`previous_response_id`), across restarts. Kept as a setting of the
    /// session (`api_response:<id>`, its value the session's own id), so it
    /// goes when the session is deleted and needs no table of its own; a
    /// branch's copies name the original and are ignored. The newest
    /// [`API_RESPONSES_KEPT`] are kept.
    pub fn remember_api_response(&self, id: &str, session: &str) -> Result<(), StateError> {
        self.remember_api_response_keeping(id, session, API_RESPONSES_KEPT)
    }

    /// [`Store::remember_api_response`], keeping the newest `keep`.
    pub fn remember_api_response_keeping(
        &self,
        id: &str,
        session: &str,
        keep: usize,
    ) -> Result<(), StateError> {
        self.set_session_setting(session, &format!("{API_RESPONSE}{id}"), Some(session))?;
        self.conn.execute(
            "DELETE FROM session_settings WHERE rowid IN (
                 SELECT rowid FROM session_settings
                 WHERE substr(key, 1, ?1) = ?2
                 ORDER BY updated_at DESC, rowid DESC
                 LIMIT -1 OFFSET ?3)",
            params![API_RESPONSE.len() as i64, API_RESPONSE, keep as i64],
        )?;
        Ok(())
    }

    /// The session response `id` continues, if it was remembered and the
    /// session still exists.
    pub fn api_response_session(&self, id: &str) -> Result<Option<String>, StateError> {
        Ok(self
            .conn
            .query_row(
                "SELECT st.value FROM session_settings st JOIN sessions s ON s.id = st.session_id
                 WHERE st.key = ?1 AND st.value = st.session_id LIMIT 1",
                params![format!("{API_RESPONSE}{id}")],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Standing work kept across restarts (a goal, a loop, a heartbeat):
    /// its JSON state, if any. `scope` is `session` or `room`.
    pub fn standing(
        &self,
        scope: &str,
        owner: &str,
        kind: &str,
    ) -> Result<Option<String>, StateError> {
        Ok(self
            .conn
            .query_row(
                "SELECT state FROM standing WHERE scope = ?1 AND owner = ?2 AND kind = ?3",
                params![scope, owner, kind],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Keep (or, with `None`, drop) one piece of standing work.
    pub fn set_standing(
        &self,
        scope: &str,
        owner: &str,
        kind: &str,
        state: Option<&str>,
    ) -> Result<(), StateError> {
        match state {
            Some(state) => self.conn.execute(
                "INSERT INTO standing (scope, owner, kind, state, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(scope, owner, kind) DO UPDATE SET state = ?4, updated_at = ?5",
                params![scope, owner, kind, state, Utc::now().to_rfc3339()],
            )?,
            None => self.conn.execute(
                "DELETE FROM standing WHERE scope = ?1 AND owner = ?2 AND kind = ?3",
                params![scope, owner, kind],
            )?,
        };
        Ok(())
    }

    /// Every piece of standing work in `scope`: (owner, kind, state), by
    /// owner then kind.
    pub fn standing_in(&self, scope: &str) -> Result<Vec<(String, String, String)>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT owner, kind, state FROM standing WHERE scope = ?1 ORDER BY owner, kind",
        )?;
        let rows = stmt
            .query_map(params![scope], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }

    /// Fork `from` into a new session `new_id` holding only the messages
    /// before message `before_seq` (the conversation as it was just before
    /// that message), like [`Store::branch_session`] otherwise. `None` when
    /// `from` does not exist.
    pub fn branch_session_before(
        &self,
        from: &str,
        new_id: &str,
        title: Option<&str>,
        before_seq: u64,
    ) -> Result<Option<u64>, StateError> {
        let tx = self.conn.unchecked_transaction()?;
        let now = Utc::now().to_rfc3339();
        let created = tx.execute(
            "INSERT INTO sessions (id, created_at, updated_at, model, workspace, title, parent_id)
             SELECT ?2, ?3, ?3, model, workspace, ?4, id FROM sessions WHERE id = ?1",
            params![
                from,
                new_id,
                now,
                title.map(str::trim).filter(|t| !t.is_empty())
            ],
        )?;
        if created == 0 {
            return Ok(None);
        }
        let copied = tx.execute(
            "INSERT INTO messages (session_id, seq, role, content, tool_calls, tool_call_id,
                                   created_at, provider_items, images)
             SELECT ?2, seq, role, content, tool_calls, tool_call_id, created_at,
                    provider_items, images
             FROM messages WHERE session_id = ?1 AND seq < ?3 ORDER BY seq",
            params![from, new_id, before_seq as i64],
        )?;
        tx.execute(
            "INSERT INTO todos (session_id, items, revision, updated_at)
             SELECT ?2, items, revision, ?3 FROM todos WHERE session_id = ?1",
            params![from, new_id, now],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO session_settings (session_id, key, value, updated_at)
             SELECT ?2, key, value, ?3 FROM session_settings WHERE session_id = ?1",
            params![from, new_id, now],
        )?;
        tx.commit()?;
        Ok(Some(copied as u64))
    }

    /// The user's messages in `session`, oldest first, each with its place
    /// (`seq`), when it was sent, and the start of the reply to it (the
    /// first assistant text before the next user message). For browsing
    /// back through a conversation.
    pub fn prompt_index(&self, session: &str) -> Result<Vec<PromptAt>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, role, content, created_at FROM messages
             WHERE session_id = ?1 AND role IN ('user', 'assistant') ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![session], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut out: Vec<PromptAt> = Vec::new();
        for row in rows {
            let (seq, role, content, at) = row?;
            if role == "user" {
                out.push(PromptAt {
                    seq: seq as u64,
                    text: content,
                    at,
                    reply: None,
                });
            } else if let Some(last) = out.last_mut()
                && last.reply.is_none()
                && !content.trim().is_empty()
            {
                last.reply = Some(content);
            }
        }
        Ok(out)
    }

    /// Remove the last `exchanges` exchanges (a user message and everything
    /// after it, up to the next user message) in one transaction. Returns the
    /// removed user messages, oldest first; empty when there was none. Usage
    /// rows are kept: the tokens were spent.
    pub fn rewind(&self, session: &str, exchanges: usize) -> Result<Vec<String>, StateError> {
        if exchanges == 0 {
            return Ok(Vec::new());
        }
        let tx = self.conn.unchecked_transaction()?;
        let users: Vec<(i64, String)> = {
            let mut stmt = tx.prepare(
                "SELECT seq, content FROM messages
                 WHERE session_id = ?1 AND role = 'user'
                 ORDER BY seq DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![session, exchanges as i64], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
            rows.collect::<Result<_, _>>()?
        };
        let Some((from, _)) = users.last() else {
            return Ok(Vec::new());
        };
        tx.execute(
            "DELETE FROM messages WHERE session_id = ?1 AND seq >= ?2",
            params![session, from],
        )?;
        tx.execute(
            "UPDATE sessions SET updated_at = ?2 WHERE id = ?1",
            params![session, Utc::now().to_rfc3339()],
        )?;
        tx.commit()?;
        Ok(users.into_iter().rev().map(|(_, text)| text).collect())
    }

    /// The whole store at a glance.
    pub fn store_stats(&self) -> Result<StoreStats, StateError> {
        let count = |sql: &str| -> Result<u64, StateError> {
            Ok(self.conn.query_row(sql, [], |r| r.get::<_, i64>(0))? as u64)
        };
        let mut stats = StoreStats {
            sessions: count("SELECT COUNT(*) FROM sessions")?,
            archived: count("SELECT COUNT(*) FROM sessions WHERE archived_at IS NOT NULL")?,
            pinned: count("SELECT COUNT(*) FROM sessions WHERE pinned <> 0")?,
            empty: count(
                "SELECT COUNT(*) FROM sessions s
                 WHERE NOT EXISTS (SELECT 1 FROM messages m WHERE m.session_id = s.id)",
            )?,
            titled: count("SELECT COUNT(*) FROM sessions WHERE title IS NOT NULL AND title <> ''")?,
            messages: count("SELECT COUNT(*) FROM messages")?,
            tool_messages: count("SELECT COUNT(*) FROM messages WHERE role = 'tool'")?,
            ..Default::default()
        };
        let (prompt, completion, cost) = self.conn.query_row(
            "SELECT COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0),
                    COALESCE(SUM(CASE WHEN cost_usd >= 0 THEN cost_usd ELSE 0 END), 0)
             FROM usage",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, f64>(2)?,
                ))
            },
        )?;
        stats.prompt_tokens = prompt as u64;
        stats.completion_tokens = completion as u64;
        stats.recorded_cost = cost;
        let (oldest, newest) = self.conn.query_row(
            "SELECT MIN(created_at), MAX(updated_at) FROM sessions",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        stats.oldest = oldest;
        stats.newest = newest;
        let mut stmt = self.conn.prepare("SELECT id FROM sessions")?;
        let ids = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut by_origin: Vec<(String, u64)> = Vec::new();
        for id in ids {
            let name = origin(&id?);
            match by_origin.iter_mut().find(|(o, _)| o == name) {
                Some((_, n)) => *n += 1,
                None => by_origin.push((name.to_string(), 1)),
            }
        }
        by_origin.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        stats.by_origin = by_origin;
        Ok(stats)
    }

    /// Compact the search index, let SQLite refresh its statistics, fold the
    /// write-ahead log back and rebuild the file without its free pages.
    pub fn optimize(&self) -> Result<(), StateError> {
        self.conn.execute(
            "INSERT INTO messages_fts(messages_fts) VALUES ('optimize')",
            [],
        )?;
        self.conn.execute_batch("PRAGMA optimize;")?;
        self.conn.execute_batch("VACUUM;")?;
        // Returns a row; read it rather than execute it.
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }

    /// The aggregates behind `casper insights` for everything written at or
    /// after `since` (RFC 3339).
    pub fn insights(&self, since: &str) -> Result<Insights, StateError> {
        let mut out = Insights {
            since: since.to_string(),
            ..Default::default()
        };
        let count = |sql: &str| -> Result<u64, StateError> {
            Ok(self
                .conn
                .query_row(sql, params![since], |r| r.get::<_, i64>(0))? as u64)
        };
        out.sessions =
            count("SELECT COUNT(DISTINCT session_id) FROM messages WHERE created_at >= ?1")?;
        out.new_sessions = count(
            "SELECT COUNT(*) FROM sessions s WHERE s.created_at >= ?1
             AND EXISTS (SELECT 1 FROM messages m WHERE m.session_id = s.id)",
        )?;
        out.user_messages =
            count("SELECT COUNT(*) FROM messages WHERE created_at >= ?1 AND role = 'user'")?;
        out.assistant_messages =
            count("SELECT COUNT(*) FROM messages WHERE created_at >= ?1 AND role = 'assistant'")?;
        out.tool_messages =
            count("SELECT COUNT(*) FROM messages WHERE created_at >= ?1 AND role = 'tool'")?;
        out.refused_by_approver = count(
            "SELECT COUNT(*) FROM messages WHERE created_at >= ?1 AND role = 'tool'
             AND substr(content, 1, 8) = 'denied: '",
        )?;
        out.refused_by_policy = count(
            "SELECT COUNT(*) FROM messages WHERE created_at >= ?1 AND role = 'tool'
             AND substr(content, 1, 18) = 'denied by policy: '",
        )?;

        // Usage by model: the row's own model, else its session's.
        let mut stmt = self.conn.prepare(
            "SELECT COALESCE(u.model, s.model, '?') AS m, COUNT(*),
                    SUM(u.prompt_tokens), SUM(u.completion_tokens), SUM(u.cached_tokens),
                    SUM(CASE WHEN u.cost_usd >= 0 THEN u.cost_usd ELSE 0 END),
                    SUM(CASE WHEN u.cost_usd < 0 THEN 1 ELSE 0 END)
             FROM usage u LEFT JOIN sessions s ON s.id = u.session_id
             WHERE u.created_at >= ?1
             GROUP BY m ORDER BY SUM(u.prompt_tokens) + SUM(u.completion_tokens) DESC, m",
        )?;
        let rows = stmt.query_map(params![since], |r| {
            Ok(UsageByModel {
                model: r.get(0)?,
                turns: r.get::<_, i64>(1)? as u64,
                prompt_tokens: r.get::<_, i64>(2)? as u64,
                completion_tokens: r.get::<_, i64>(3)? as u64,
                cached_tokens: r.get::<_, i64>(4)? as u64,
                recorded_cost: r.get(5)?,
                unpriced_turns: r.get::<_, i64>(6)? as u64,
            })
        })?;
        out.by_model = rows.collect::<Result<_, _>>()?;
        drop(stmt);

        // Tool calls, by name.
        let mut stmt = self.conn.prepare(
            "SELECT tool_calls FROM messages
             WHERE created_at >= ?1 AND role = 'assistant' AND tool_calls <> '[]'",
        )?;
        let rows = stmt.query_map(params![since], |r| r.get::<_, String>(0))?;
        let mut tools: Vec<(String, u64)> = Vec::new();
        for row in rows {
            let calls: Vec<casper_core::ToolCall> = serde_json::from_str(&row?).unwrap_or_default();
            for call in calls {
                match tools.iter_mut().find(|(name, _)| *name == call.name) {
                    Some((_, n)) => *n += 1,
                    None => tools.push((call.name, 1)),
                }
            }
        }
        tools.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        out.tools = tools;
        drop(stmt);

        // Days.
        let mut stmt = self.conn.prepare(
            "SELECT substr(created_at, 1, 10) AS day,
                    SUM(CASE WHEN role = 'user' THEN 1 ELSE 0 END),
                    COUNT(DISTINCT session_id)
             FROM messages WHERE created_at >= ?1
             GROUP BY day ORDER BY day",
        )?;
        let rows = stmt.query_map(params![since], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
            ))
        })?;
        out.days = rows.collect::<Result<_, _>>()?;
        drop(stmt);

        // Origins of the active sessions.
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT session_id FROM messages WHERE created_at >= ?1")?;
        let rows = stmt.query_map(params![since], |r| r.get::<_, String>(0))?;
        let mut by_origin: Vec<(String, u64)> = Vec::new();
        for id in rows {
            let name = origin(&id?);
            match by_origin.iter_mut().find(|(o, _)| o == name) {
                Some((_, n)) => *n += 1,
                None => by_origin.push((name.to_string(), 1)),
            }
        }
        by_origin.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        out.by_origin = by_origin;
        Ok(out)
    }

    /// When session housekeeping last ran (unix seconds), so a gateway that
    /// restarts does not run it more than once a day.
    pub fn housekeeping_ran_at(&self) -> Result<Option<i64>, StateError> {
        let value: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM scheduler_state WHERE key = 'sessions_housekeeping'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(value.and_then(|v| v.parse().ok()))
    }

    pub fn set_housekeeping_ran_at(&self, at: i64) -> Result<(), StateError> {
        self.conn.execute(
            "INSERT INTO scheduler_state (key, value) VALUES ('sessions_housekeeping', ?1)
             ON CONFLICT(key) DO UPDATE SET value = ?1",
            params![at.to_string()],
        )?;
        Ok(())
    }

    /// Every message of a session with its time, for exports: `(seq,
    /// created_at, message)`.
    pub fn transcript(
        &self,
        session: &str,
    ) -> Result<Vec<(i64, String, casper_core::Message)>, StateError> {
        let times: Vec<(i64, String)> = {
            let mut stmt = self.conn.prepare(
                "SELECT seq, created_at FROM messages WHERE session_id = ?1 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(params![session], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        let messages = self.messages(session)?;
        Ok(times
            .into_iter()
            .zip(messages)
            .map(|((seq, at), m)| (seq, at, m))
            .collect())
    }
}
