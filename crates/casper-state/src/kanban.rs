//! The kanban board: longer work the user and the agent share.
//!
//! Boards have columns (by default `todo`, `ready`, `doing`, `blocked`,
//! `review`, `done`; the last column counts as finished). Cards carry a
//! title, a description, a column, an assignee (`user`, `agent` or
//! `helper`), a priority, comments, and links to sessions, scheduled jobs,
//! URLs and other cards — `depends_on` another card holds a card back until
//! that one is finished. Moves are kept as `event` comments, so a card's
//! comments are also its history.
//!
//! [`KanbanTool`] is the model's way in (`kanban`); `casper kanban` and the
//! `!kanban` chat command use the same store.

use crate::{StateError, Store};
use async_trait::async_trait;
use casper_core::{Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use chrono::Utc;
use rusqlite::{OptionalExtension, Row, params};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

/// Columns of a board created without its own.
pub const DEFAULT_COLUMNS: [&str; 6] = ["todo", "ready", "doing", "blocked", "review", "done"];
/// The board used when none is named; created on first use.
pub const DEFAULT_BOARD: &str = "main";
/// Who a card can be assigned to.
pub const ASSIGNEES: [&str; 3] = ["user", "agent", "helper"];
/// What a card can link to.
pub const LINK_KINDS: [&str; 5] = ["session", "job", "card", "depends_on", "url"];
/// Open (not archived) cards a board holds at most.
pub const MAX_OPEN_CARDS: usize = 500;
const MAX_TITLE: usize = 200;
const MAX_TEXT: usize = 8_000;
const MAX_COLUMNS: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Board {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub columns: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl Board {
    /// The column that counts as finished.
    pub fn done_column(&self) -> &str {
        self.columns.last().map(String::as_str).unwrap_or("done")
    }

    /// Where work waits to be picked up: `ready` if the board has it, else
    /// its first column.
    pub fn ready_column(&self) -> &str {
        if self.has("ready") {
            "ready"
        } else {
            self.columns.first().map(String::as_str).unwrap_or("todo")
        }
    }

    pub fn has(&self, column: &str) -> bool {
        self.columns.iter().any(|c| c == column)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    pub id: i64,
    pub board: String,
    pub title: String,
    pub description: String,
    pub status: String,
    pub assignee: Option<String>,
    pub priority: i64,
    /// The chat it was created from (`telegram:5`), if any.
    pub origin: Option<String>,
    pub created_by: String,
    pub archived: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    pub id: i64,
    pub author: String,
    /// `comment`, or `event` for a move or an assignment.
    pub kind: String,
    pub body: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub kind: String,
    pub target: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct NewCard {
    /// Board slug; the default board when empty.
    pub board: String,
    pub title: String,
    pub description: String,
    /// A column of the board; its first column when `None`.
    pub status: Option<String>,
    pub assignee: Option<String>,
    pub priority: i64,
    pub origin: Option<String>,
    pub created_by: String,
}

/// A chat that is told when cards finish, block or fail: on every board,
/// on one board, or for one card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watch {
    pub id: i64,
    pub platform: String,
    pub room: String,
    /// One board (slug); `None` with no card: every board.
    pub board: Option<String>,
    /// One card.
    pub card: Option<i64>,
    /// Also start a turn in that chat about it.
    pub wake: bool,
    pub created_by: Option<String>,
}

impl Watch {
    /// What it watches, for people: `every board`, `board main`, `card #4`.
    pub fn scope(&self) -> String {
        match (&self.board, self.card) {
            (_, Some(card)) => format!("card #{card}"),
            (Some(board), None) => format!("board {board}"),
            (None, None) => "every board".into(),
        }
    }

    /// Whether `event` is about what this watches.
    pub fn covers(&self, event: &BoardEvent) -> bool {
        match (&self.board, self.card) {
            (_, Some(card)) => card == event.card,
            (Some(board), None) => *board == event.board,
            (None, None) => true,
        }
    }
}

/// A change on the board, from a card's history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardEvent {
    /// The history entry (comment) id: events are read in this order.
    pub id: i64,
    pub card: i64,
    pub board: String,
    pub title: String,
    /// The card's column now.
    pub status: String,
    /// The board's finished column.
    pub done_column: String,
    pub author: String,
    pub body: String,
}

impl BoardEvent {
    /// `completed`, `blocked` or `failed` when the event is one a watcher
    /// is told about; `None` for other moves and edits.
    pub fn outcome(&self) -> Option<&'static str> {
        if self.body.starts_with("run failed") {
            return Some("failed");
        }
        let to = self.body.strip_prefix("moved ")?.rsplit_once(" → ")?.1;
        if to == self.done_column {
            Some("completed")
        } else if to == "blocked" {
            Some("blocked")
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CardFilter {
    pub board: Option<String>,
    pub status: Option<String>,
    pub assignee: Option<String>,
    pub include_archived: bool,
    pub limit: usize,
}

fn other(message: impl Into<String>) -> StateError {
    StateError::Other(message.into())
}

fn clip(text: &str, limit: usize) -> String {
    if text.chars().count() > limit {
        text.chars().take(limit).collect::<String>() + "… [truncated]"
    } else {
        text.to_string()
    }
}

/// A board slug: lowercase letters, digits and dashes.
fn valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 40
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn board_from(r: &Row) -> rusqlite::Result<Board> {
    let columns: String = r.get(4)?;
    Ok(Board {
        id: r.get(0)?,
        slug: r.get(1)?,
        name: r.get(2)?,
        description: r.get(3)?,
        columns: serde_json::from_str(&columns)
            .unwrap_or_else(|_| DEFAULT_COLUMNS.iter().map(|c| c.to_string()).collect()),
        created_at: r.get(5)?,
        updated_at: r.get(6)?,
    })
}

const CARD_COLUMNS: &str = "c.id, b.slug, c.title, c.description, c.status, c.assignee, \
     c.priority, c.origin, c.created_by, c.archived, c.created_at, c.updated_at";

fn card_from(r: &Row) -> rusqlite::Result<Card> {
    Ok(Card {
        id: r.get(0)?,
        board: r.get(1)?,
        title: r.get(2)?,
        description: r.get(3)?,
        status: r.get(4)?,
        assignee: r.get(5)?,
        priority: r.get(6)?,
        origin: r.get(7)?,
        created_by: r.get(8)?,
        archived: r.get::<_, i64>(9)? != 0,
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

fn watch_from(r: &Row) -> rusqlite::Result<Watch> {
    Ok(Watch {
        id: r.get(0)?,
        platform: r.get(1)?,
        room: r.get(2)?,
        board: r.get(3)?,
        card: r.get(4)?,
        wake: r.get::<_, i64>(5)? != 0,
        created_by: r.get(6)?,
    })
}

/// `user`, `agent`, `helper`, or nothing (`none`, empty).
pub fn parse_assignee(value: &str) -> Result<Option<String>, String> {
    let v = value.trim().to_ascii_lowercase();
    if v.is_empty() || v == "none" || v == "nobody" {
        return Ok(None);
    }
    if ASSIGNEES.contains(&v.as_str()) {
        Ok(Some(v))
    } else {
        Err(format!(
            "assignee `{value}` is not one of user, agent, helper (or none)"
        ))
    }
}

impl Store {
    /// A board by slug.
    pub fn kanban_board(&self, slug: &str) -> Result<Option<Board>, StateError> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, slug, name, description, columns, created_at, updated_at
                 FROM kanban_boards WHERE slug = ?1",
                params![slug],
                board_from,
            )
            .optional()?)
    }

    /// A board by slug, the default board (created on first use) when the
    /// slug is empty.
    pub fn kanban_board_or_default(&self, slug: Option<&str>) -> Result<Board, StateError> {
        match slug.map(str::trim).filter(|s| !s.is_empty()) {
            Some(slug) => self.kanban_board(slug)?.ok_or_else(|| {
                other(format!(
                    "no board `{slug}` (boards are listed with action `boards`)"
                ))
            }),
            None => match self.kanban_board(DEFAULT_BOARD)? {
                Some(board) => Ok(board),
                None => self.create_kanban_board(DEFAULT_BOARD, "Main", "", &[]),
            },
        }
    }

    pub fn kanban_boards(&self) -> Result<Vec<Board>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, slug, name, description, columns, created_at, updated_at
             FROM kanban_boards ORDER BY id",
        )?;
        let rows = stmt.query_map([], board_from)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Create a board; `columns` empty means the default columns.
    pub fn create_kanban_board(
        &self,
        slug: &str,
        name: &str,
        description: &str,
        columns: &[String],
    ) -> Result<Board, StateError> {
        let slug = slug.trim().to_ascii_lowercase();
        if !valid_slug(&slug) {
            return Err(other(format!(
                "board name `{slug}` must be lowercase letters, digits and dashes (at most 40)"
            )));
        }
        if self.kanban_board(&slug)?.is_some() {
            return Err(other(format!("a board `{slug}` already exists")));
        }
        let mut cols: Vec<String> = Vec::new();
        for c in columns {
            let c = c.trim().to_ascii_lowercase();
            if c.is_empty() {
                continue;
            }
            if !valid_slug(&c) {
                return Err(other(format!(
                    "column `{c}` must be lowercase letters, digits and dashes"
                )));
            }
            if !cols.contains(&c) {
                cols.push(c);
            }
        }
        if cols.is_empty() {
            cols = DEFAULT_COLUMNS.iter().map(|c| c.to_string()).collect();
        }
        if cols.len() < 2 || cols.len() > MAX_COLUMNS {
            return Err(other(format!(
                "a board needs 2 to {MAX_COLUMNS} columns; the last one counts as finished"
            )));
        }
        let now = Utc::now().to_rfc3339();
        let name = if name.trim().is_empty() {
            slug.clone()
        } else {
            clip(name.trim(), MAX_TITLE)
        };
        self.conn.execute(
            "INSERT INTO kanban_boards (slug, name, description, columns, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![
                slug,
                name,
                clip(description.trim(), MAX_TEXT),
                serde_json::to_string(&cols)?,
                now
            ],
        )?;
        self.kanban_board(&slug)?
            .ok_or_else(|| other("board vanished after insert"))
    }

    /// Remove a board and all its cards.
    pub fn delete_kanban_board(&self, slug: &str) -> Result<bool, StateError> {
        let Some(board) = self.kanban_board(slug)? else {
            return Ok(false);
        };
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM kanban_comments WHERE card_id IN (SELECT id FROM kanban_cards WHERE board_id = ?1)",
            params![board.id],
        )?;
        tx.execute(
            "DELETE FROM kanban_links WHERE card_id IN (SELECT id FROM kanban_cards WHERE board_id = ?1)",
            params![board.id],
        )?;
        tx.execute(
            "DELETE FROM kanban_cards WHERE board_id = ?1",
            params![board.id],
        )?;
        tx.execute("DELETE FROM kanban_boards WHERE id = ?1", params![board.id])?;
        tx.commit()?;
        Ok(true)
    }

    pub fn kanban_card(&self, id: i64) -> Result<Option<Card>, StateError> {
        Ok(self
            .conn
            .query_row(
                &format!(
                    "SELECT {CARD_COLUMNS} FROM kanban_cards c
                     JOIN kanban_boards b ON b.id = c.board_id WHERE c.id = ?1"
                ),
                params![id],
                card_from,
            )
            .optional()?)
    }

    fn card_or_err(&self, id: i64) -> Result<Card, StateError> {
        self.kanban_card(id)?
            .ok_or_else(|| other(format!("no card #{id}")))
    }

    pub fn create_kanban_card(&self, new: &NewCard) -> Result<Card, StateError> {
        let board = self.kanban_board_or_default(Some(&new.board))?;
        let title = new.title.trim();
        if title.is_empty() {
            return Err(other("a card needs a title"));
        }
        let open: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM kanban_cards WHERE board_id = ?1 AND archived = 0",
            params![board.id],
            |r| r.get(0),
        )?;
        if open as usize >= MAX_OPEN_CARDS {
            return Err(other(format!(
                "board `{}` has {MAX_OPEN_CARDS} open cards; archive finished ones first",
                board.slug
            )));
        }
        let status = match new
            .status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => {
                let s = s.to_ascii_lowercase();
                if !board.has(&s) {
                    return Err(other(format!(
                        "board `{}` has no column `{s}` (columns: {})",
                        board.slug,
                        board.columns.join(", ")
                    )));
                }
                s
            }
            None => board.columns[0].clone(),
        };
        let assignee = match &new.assignee {
            Some(a) => parse_assignee(a).map_err(other)?,
            None => None,
        };
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO kanban_cards (board_id, title, description, status, assignee, priority,
                                       origin, created_by, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
            params![
                board.id,
                clip(title, MAX_TITLE),
                clip(new.description.trim(), MAX_TEXT),
                status,
                assignee,
                new.priority.clamp(-100, 100),
                new.origin,
                new.created_by,
                now
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        self.card_or_err(id)
    }

    /// Cards, by column order then priority (highest first) then age.
    pub fn kanban_cards(&self, filter: &CardFilter) -> Result<Vec<Card>, StateError> {
        let board = match filter.board.as_deref().filter(|b| !b.trim().is_empty()) {
            Some(slug) => Some(self.kanban_board_or_default(Some(slug))?),
            None => None,
        };
        let assignee = match filter.assignee.as_deref() {
            Some(a) => Some(parse_assignee(a).map_err(other)?),
            None => None,
        };
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {CARD_COLUMNS} FROM kanban_cards c JOIN kanban_boards b ON b.id = c.board_id
             WHERE (?1 IS NULL OR c.board_id = ?1)
               AND (?2 IS NULL OR c.status = ?2)
               AND (?3 = 0 OR c.archived = 0)
             ORDER BY b.id, c.priority DESC, c.id"
        ))?;
        let rows = stmt.query_map(
            params![
                board.as_ref().map(|b| b.id),
                filter
                    .status
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase()),
                (!filter.include_archived) as i64
            ],
            card_from,
        )?;
        let mut cards: Vec<Card> = rows.collect::<Result<Vec<_>, _>>()?;
        if let Some(wanted) = assignee {
            cards.retain(|c| c.assignee == wanted);
        }
        // Column order within each board.
        let boards = self.kanban_boards()?;
        let rank = |card: &Card| -> (usize, usize) {
            let board = boards
                .iter()
                .position(|b| b.slug == card.board)
                .unwrap_or(0);
            let column = boards
                .get(board)
                .and_then(|b| b.columns.iter().position(|c| *c == card.status))
                .unwrap_or(usize::MAX);
            (board, column)
        };
        cards.sort_by_key(|c| (rank(c), -c.priority, c.id));
        if filter.limit > 0 {
            cards.truncate(filter.limit);
        }
        Ok(cards)
    }

    /// Change a card's title, description, assignee or priority (the fields
    /// given). An assignment is recorded as an event.
    pub fn edit_kanban_card(
        &self,
        id: i64,
        title: Option<&str>,
        description: Option<&str>,
        assignee: Option<Option<String>>,
        priority: Option<i64>,
        actor: &str,
    ) -> Result<Card, StateError> {
        let card = self.card_or_err(id)?;
        let title = match title.map(str::trim) {
            Some("") => return Err(other("a card needs a title")),
            Some(t) => clip(t, MAX_TITLE),
            None => card.title.clone(),
        };
        let description = description
            .map(|d| clip(d.trim(), MAX_TEXT))
            .unwrap_or(card.description.clone());
        let new_assignee = assignee.clone().unwrap_or(card.assignee.clone());
        let priority = priority
            .map(|p| p.clamp(-100, 100))
            .unwrap_or(card.priority);
        self.conn.execute(
            "UPDATE kanban_cards SET title = ?2, description = ?3, assignee = ?4, priority = ?5,
                                     updated_at = ?6 WHERE id = ?1",
            params![
                id,
                title,
                description,
                new_assignee,
                priority,
                Utc::now().to_rfc3339()
            ],
        )?;
        if assignee.is_some() && new_assignee != card.assignee {
            self.add_kanban_comment(
                id,
                actor,
                "event",
                &format!(
                    "assigned to {}",
                    new_assignee.as_deref().unwrap_or("nobody")
                ),
            )?;
        }
        self.card_or_err(id)
    }

    /// Move a card to another column of its board (recorded as an event).
    pub fn move_kanban_card(&self, id: i64, status: &str, actor: &str) -> Result<Card, StateError> {
        let card = self.card_or_err(id)?;
        let board = self.kanban_board_or_default(Some(&card.board))?;
        let status = status.trim().to_ascii_lowercase();
        if !board.has(&status) {
            return Err(other(format!(
                "board `{}` has no column `{status}` (columns: {})",
                board.slug,
                board.columns.join(", ")
            )));
        }
        if status == card.status {
            return Ok(card);
        }
        self.conn.execute(
            "UPDATE kanban_cards SET status = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, status, Utc::now().to_rfc3339()],
        )?;
        self.add_kanban_comment(
            id,
            actor,
            "event",
            &format!("moved {} → {status}", card.status),
        )?;
        self.card_or_err(id)
    }

    /// Move a card from `from` to `to` only if it is still in `from` (a
    /// worker taking a card). `false` when someone moved it meanwhile.
    pub fn take_kanban_card(
        &self,
        id: i64,
        from: &str,
        to: &str,
        actor: &str,
    ) -> Result<bool, StateError> {
        let changed = self.conn.execute(
            "UPDATE kanban_cards SET status = ?3, updated_at = ?4
             WHERE id = ?1 AND status = ?2 AND archived = 0",
            params![id, from, to, Utc::now().to_rfc3339()],
        )?;
        if changed == 1 {
            self.add_kanban_comment(id, actor, "event", &format!("moved {from} → {to}"))?;
        }
        Ok(changed == 1)
    }

    /// Archive (or bring back) a card.
    pub fn archive_kanban_card(
        &self,
        id: i64,
        archived: bool,
        actor: &str,
    ) -> Result<Card, StateError> {
        let card = self.card_or_err(id)?;
        if card.archived != archived {
            self.conn.execute(
                "UPDATE kanban_cards SET archived = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, archived as i64, Utc::now().to_rfc3339()],
            )?;
            self.add_kanban_comment(
                id,
                actor,
                "event",
                if archived { "archived" } else { "unarchived" },
            )?;
        }
        self.card_or_err(id)
    }

    /// Delete a card with its comments and links (and links to it).
    pub fn delete_kanban_card(&self, id: i64) -> Result<bool, StateError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM kanban_comments WHERE card_id = ?1",
            params![id],
        )?;
        tx.execute("DELETE FROM kanban_links WHERE card_id = ?1", params![id])?;
        tx.execute(
            "DELETE FROM kanban_links WHERE kind IN ('card', 'depends_on') AND target = ?1",
            params![id.to_string()],
        )?;
        let n = tx.execute("DELETE FROM kanban_cards WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn add_kanban_comment(
        &self,
        card: i64,
        author: &str,
        kind: &str,
        body: &str,
    ) -> Result<Comment, StateError> {
        let body = body.trim();
        if body.is_empty() {
            return Err(other("a comment needs text"));
        }
        self.card_or_err(card)?;
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO kanban_comments (card_id, author, kind, body, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![card, author, kind, clip(body, MAX_TEXT), now],
        )?;
        if kind == "comment" {
            self.conn.execute(
                "UPDATE kanban_cards SET updated_at = ?2 WHERE id = ?1",
                params![card, now],
            )?;
        }
        Ok(Comment {
            id: self.conn.last_insert_rowid(),
            author: author.to_string(),
            kind: kind.to_string(),
            body: clip(body, MAX_TEXT),
            created_at: now,
        })
    }

    /// A card's comments and events, oldest first (the last `limit`).
    pub fn kanban_comments(&self, card: i64, limit: usize) -> Result<Vec<Comment>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, author, kind, body, created_at FROM (
                SELECT * FROM kanban_comments WHERE card_id = ?1 ORDER BY id DESC LIMIT ?2
             ) ORDER BY id",
        )?;
        let rows = stmt.query_map(params![card, limit.max(1) as i64], |r| {
            Ok(Comment {
                id: r.get(0)?,
                author: r.get(1)?,
                kind: r.get(2)?,
                body: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Have a chat told about finished, blocked and failed cards: on every
    /// board (`board` and `card` both `None`), one board, or one card.
    /// Watching the same thing again only updates `wake`.
    pub fn add_kanban_watch(
        &self,
        platform: &str,
        room: &str,
        board: Option<&str>,
        card: Option<i64>,
        wake: bool,
        by: Option<&str>,
    ) -> Result<Watch, StateError> {
        let board = match (board, card) {
            (_, Some(card)) => {
                self.card_or_err(card)?;
                None
            }
            (Some(slug), None) => {
                let slug = slug.trim().to_ascii_lowercase();
                if self.kanban_board(&slug)?.is_none() {
                    return Err(other(format!("no board `{slug}`")));
                }
                Some(slug)
            }
            (None, None) => None,
        };
        match self.find_kanban_watch(platform, room, board.as_deref(), card)? {
            Some(watch) => {
                self.conn.execute(
                    "UPDATE kanban_watches SET wake = ?2 WHERE id = ?1",
                    params![watch.id, wake as i64],
                )?;
            }
            None => {
                self.conn.execute(
                    "INSERT INTO kanban_watches (platform, room, board, card, wake, created_by,
                                                 created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        platform,
                        room,
                        board,
                        card,
                        wake as i64,
                        by,
                        Utc::now().to_rfc3339()
                    ],
                )?;
            }
        }
        self.find_kanban_watch(platform, room, board.as_deref(), card)?
            .ok_or_else(|| other("the watch vanished after it was saved"))
    }

    fn find_kanban_watch(
        &self,
        platform: &str,
        room: &str,
        board: Option<&str>,
        card: Option<i64>,
    ) -> Result<Option<Watch>, StateError> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, platform, room, board, card, wake, created_by FROM kanban_watches
                 WHERE platform = ?1 AND room = ?2 AND IFNULL(board, '') = IFNULL(?3, '')
                   AND IFNULL(card, 0) = IFNULL(?4, 0)",
                params![platform, room, board, card],
                watch_from,
            )
            .optional()?)
    }

    /// Stop a chat's watch on exactly this (`None`, `None`: the watch on
    /// every board); `all` removes every watch of the chat. Returns how
    /// many were removed.
    pub fn remove_kanban_watch(
        &self,
        platform: &str,
        room: &str,
        board: Option<&str>,
        card: Option<i64>,
        all: bool,
    ) -> Result<usize, StateError> {
        if all {
            return Ok(self.conn.execute(
                "DELETE FROM kanban_watches WHERE platform = ?1 AND room = ?2",
                params![platform, room],
            )?);
        }
        let board = board.map(|b| b.trim().to_ascii_lowercase());
        Ok(self.conn.execute(
            "DELETE FROM kanban_watches
             WHERE platform = ?1 AND room = ?2 AND IFNULL(board, '') = IFNULL(?3, '')
               AND IFNULL(card, 0) = IFNULL(?4, 0)",
            params![platform, room, board, card],
        )?)
    }

    /// The watches (of one platform, or all).
    pub fn kanban_watches(&self, platform: Option<&str>) -> Result<Vec<Watch>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, platform, room, board, card, wake, created_by FROM kanban_watches
             WHERE ?1 IS NULL OR platform = ?1 ORDER BY id",
        )?;
        let rows = stmt.query_map(params![platform], watch_from)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// The newest history entry id (where a new watcher starts reading).
    pub fn last_kanban_event_id(&self) -> Result<i64, StateError> {
        Ok(self
            .conn
            .query_row("SELECT IFNULL(MAX(id), 0) FROM kanban_comments", [], |r| {
                r.get(0)
            })?)
    }

    /// Board events after history entry `after`, oldest first (at most
    /// `limit`): moves and failed runs, with their card and board.
    pub fn kanban_events_after(
        &self,
        after: i64,
        limit: usize,
    ) -> Result<Vec<BoardEvent>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT k.id, c.id, b.slug, c.title, c.status, b.columns, k.author, k.body
             FROM kanban_comments k
             JOIN kanban_cards c ON c.id = k.card_id
             JOIN kanban_boards b ON b.id = c.board_id
             WHERE k.id > ?1 AND k.kind = 'event'
             ORDER BY k.id LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after, limit.max(1) as i64], |r| {
            let columns: String = r.get(5)?;
            let columns: Vec<String> = serde_json::from_str(&columns).unwrap_or_default();
            Ok(BoardEvent {
                id: r.get(0)?,
                card: r.get(1)?,
                board: r.get(2)?,
                title: r.get(3)?,
                status: r.get(4)?,
                done_column: columns.last().cloned().unwrap_or_else(|| "done".into()),
                author: r.get(6)?,
                body: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Link a card to a session, a job, a URL or another card. A
    /// `depends_on` link that would make a loop is refused.
    pub fn link_kanban_card(
        &self,
        card: i64,
        kind: &str,
        target: &str,
        actor: &str,
    ) -> Result<(), StateError> {
        let kind = kind.trim().to_ascii_lowercase();
        let target = target.trim().trim_start_matches('#').to_string();
        if !LINK_KINDS.contains(&kind.as_str()) {
            return Err(other(format!(
                "link kind `{kind}` is not one of {}",
                LINK_KINDS.join(", ")
            )));
        }
        if target.is_empty() {
            return Err(other("a link needs a target"));
        }
        self.card_or_err(card)?;
        match kind.as_str() {
            "card" | "depends_on" => {
                let other_id: i64 = target
                    .parse()
                    .map_err(|_| other(format!("`{target}` is not a card number")))?;
                if other_id == card {
                    return Err(other("a card cannot link to itself"));
                }
                self.card_or_err(other_id)?;
                if kind == "depends_on" && self.depends_on_path(other_id, card)? {
                    return Err(other(format!(
                        "#{other_id} already depends on #{card}: that would be a loop"
                    )));
                }
            }
            "url" if !(target.starts_with("https://") || target.starts_with("http://")) => {
                return Err(other("a url link must start with http:// or https://"));
            }
            "job" if self.job(&target)?.is_none() => {
                return Err(other(format!("no scheduled job `{target}`")));
            }
            "session" if !self.session_exists(&target)? => {
                return Err(other(format!("no session `{target}`")));
            }
            _ => {}
        }
        let added = self.conn.execute(
            "INSERT OR IGNORE INTO kanban_links (card_id, kind, target, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![card, kind, target, Utc::now().to_rfc3339()],
        )?;
        if added > 0 && kind == "depends_on" {
            self.add_kanban_comment(card, actor, "event", &format!("depends on #{target}"))?;
        }
        Ok(())
    }

    pub fn unlink_kanban_card(
        &self,
        card: i64,
        kind: &str,
        target: &str,
    ) -> Result<bool, StateError> {
        let target = target.trim().trim_start_matches('#');
        Ok(self.conn.execute(
            "DELETE FROM kanban_links WHERE card_id = ?1 AND kind = ?2 AND target = ?3",
            params![card, kind.trim().to_ascii_lowercase(), target],
        )? > 0)
    }

    pub fn kanban_links(&self, card: i64) -> Result<Vec<Link>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT kind, target, created_at FROM kanban_links WHERE card_id = ?1
             ORDER BY created_at, kind, target",
        )?;
        let rows = stmt.query_map(params![card], |r| {
            Ok(Link {
                kind: r.get(0)?,
                target: r.get(1)?,
                created_at: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Does `from` depend on `to`, directly or through other cards?
    fn depends_on_path(&self, from: i64, to: i64) -> Result<bool, StateError> {
        let mut seen = vec![from];
        let mut queue = vec![from];
        while let Some(node) = queue.pop() {
            if node == to {
                return Ok(true);
            }
            for link in self.kanban_links(node)? {
                if link.kind != "depends_on" {
                    continue;
                }
                if let Ok(next) = link.target.parse::<i64>()
                    && !seen.contains(&next)
                {
                    seen.push(next);
                    queue.push(next);
                }
            }
        }
        Ok(false)
    }

    /// The cards `card` depends on that are not finished yet.
    pub fn kanban_blockers(&self, card: i64) -> Result<Vec<Card>, StateError> {
        let mut out = Vec::new();
        for link in self.kanban_links(card)? {
            if link.kind != "depends_on" {
                continue;
            }
            let Ok(id) = link.target.parse::<i64>() else {
                continue;
            };
            if let Some(dep) = self.kanban_card(id)? {
                let board = self.kanban_board_or_default(Some(&dep.board))?;
                if dep.status != board.done_column() && !dep.archived {
                    out.push(dep);
                }
            }
        }
        Ok(out)
    }

    /// The next card for `assignee` to pick up: in the board's ready column,
    /// not held back by an unfinished dependency, highest priority first,
    /// then oldest. Every board when `board` is `None`.
    pub fn next_kanban_card(
        &self,
        board: Option<&str>,
        assignee: &str,
    ) -> Result<Option<Card>, StateError> {
        let boards = match board.filter(|b| !b.trim().is_empty()) {
            Some(slug) => vec![self.kanban_board_or_default(Some(slug))?],
            None => self.kanban_boards()?,
        };
        for board in boards {
            let cards = self.kanban_cards(&CardFilter {
                board: Some(board.slug.clone()),
                status: Some(board.ready_column().to_string()),
                assignee: Some(assignee.to_string()),
                include_archived: false,
                limit: 0,
            })?;
            for card in cards {
                if self.kanban_blockers(card.id)?.is_empty() {
                    return Ok(Some(card));
                }
            }
        }
        Ok(None)
    }
}

// ---- the model's tool ------------------------------------------------------

fn db_error(e: StateError) -> ToolError {
    ToolError::Failed(format!("kanban: {e}"))
}

fn refusal(message: impl Into<String>) -> ToolOutput {
    ToolOutput::error(json!({ "error": message.into() }).to_string())
}

/// A failed store call becomes a message the model can act on; only a
/// database failure is a tool failure.
fn outcome(result: Result<Value, StateError>) -> Result<ToolOutput, ToolError> {
    match result {
        Ok(value) => Ok(ToolOutput::ok(value.to_string())),
        Err(StateError::Other(message)) => Ok(refusal(message)),
        Err(e) => Err(db_error(e)),
    }
}

fn short_date(rfc3339: &str) -> String {
    rfc3339.get(..16).unwrap_or(rfc3339).replace('T', " ")
}

/// A card as lists show it.
pub fn card_brief(store: &Store, card: &Card) -> Result<Value, StateError> {
    let blockers: Vec<i64> = store
        .kanban_blockers(card.id)?
        .iter()
        .map(|c| c.id)
        .collect();
    let mut out = json!({
        "id": card.id,
        "board": card.board,
        "title": card.title,
        "status": card.status,
        "assignee": card.assignee,
        "priority": card.priority,
        "updated": short_date(&card.updated_at),
    });
    if !blockers.is_empty() {
        out["waiting_for"] = json!(blockers);
    }
    if card.archived {
        out["archived"] = json!(true);
    }
    Ok(out)
}

/// A card with its description, links and recent comments.
pub fn card_full(store: &Store, card: &Card) -> Result<Value, StateError> {
    let mut out = card_brief(store, card)?;
    out["description"] = json!(card.description);
    out["created_by"] = json!(card.created_by);
    out["created"] = json!(short_date(&card.created_at));
    let links: Vec<Value> = store
        .kanban_links(card.id)?
        .into_iter()
        .map(|l| json!({"kind": l.kind, "target": l.target}))
        .collect();
    out["links"] = json!(links);
    let comments: Vec<Value> = store
        .kanban_comments(card.id, 30)?
        .into_iter()
        .map(|c| {
            json!({
                "author": c.author,
                "kind": c.kind,
                "text": c.body,
                "at": short_date(&c.created_at),
            })
        })
        .collect();
    out["comments"] = json!(comments);
    Ok(out)
}

/// `kanban`: the shared board, for the model.
pub struct KanbanTool {
    store: Arc<Mutex<Store>>,
    /// The conversation this agent is in (linked by `start`).
    session: String,
    /// The chat this agent answers in, recorded on cards it creates.
    origin: Option<String>,
}

impl KanbanTool {
    pub fn new(store: Arc<Mutex<Store>>, session: impl Into<String>) -> Self {
        Self {
            store,
            session: session.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: Option<String>) -> Self {
        self.origin = origin;
        self
    }
}

fn text<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str).map(str::trim)
}

fn card_id(args: &Value) -> Result<i64, StateError> {
    match args.get("card_id") {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().trim_start_matches('#').parse().ok(),
        _ => None,
    }
    .ok_or_else(|| other("this action needs card_id (the card's number)"))
}

impl KanbanTool {
    fn act(
        &self,
        store: &Store,
        action: &str,
        args: &Value,
        actor: &str,
    ) -> Result<Value, StateError> {
        let board_arg = text(args, "board").filter(|b| !b.is_empty());
        match action {
            "boards" => {
                // The default board exists once anyone looks.
                store.kanban_board_or_default(None)?;
                let mut boards = Vec::new();
                for b in store.kanban_boards()? {
                    let cards = store.kanban_cards(&CardFilter {
                        board: Some(b.slug.clone()),
                        ..Default::default()
                    })?;
                    let counts: serde_json::Map<String, Value> = b
                        .columns
                        .iter()
                        .map(|c| {
                            (
                                c.clone(),
                                json!(cards.iter().filter(|card| &card.status == c).count()),
                            )
                        })
                        .collect();
                    boards.push(json!({
                        "board": b.slug,
                        "name": b.name,
                        "description": b.description,
                        "columns": b.columns,
                        "cards": counts,
                    }));
                }
                Ok(json!({ "boards": boards }))
            }
            "create_board" => {
                let slug = text(args, "board")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| other("create_board needs board (its short name)"))?;
                let columns: Vec<String> = args
                    .get("columns")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let b = store.create_kanban_board(
                    slug,
                    text(args, "title").unwrap_or(""),
                    text(args, "description").unwrap_or(""),
                    &columns,
                )?;
                Ok(json!({"created_board": b.slug, "columns": b.columns}))
            }
            "list" => {
                let cards = store.kanban_cards(&CardFilter {
                    board: board_arg.map(String::from),
                    status: text(args, "status")
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    assignee: text(args, "assignee")
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    include_archived: args
                        .get("include_archived")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    limit: 100,
                })?;
                let list = cards
                    .iter()
                    .map(|c| card_brief(store, c))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(json!({ "count": list.len(), "cards": list }))
            }
            "show" => {
                let card = store.card_or_err(card_id(args)?)?;
                card_full(store, &card)
            }
            "create" => {
                let card = store.create_kanban_card(&NewCard {
                    board: board_arg.unwrap_or("").to_string(),
                    title: text(args, "title").unwrap_or("").to_string(),
                    description: text(args, "description").unwrap_or("").to_string(),
                    status: text(args, "status").map(String::from),
                    assignee: text(args, "assignee").map(String::from),
                    priority: args.get("priority").and_then(Value::as_i64).unwrap_or(0),
                    origin: self.origin.clone(),
                    created_by: actor.to_string(),
                })?;
                Ok(json!({ "created": card_brief(store, &card)? }))
            }
            "update" => {
                let id = card_id(args)?;
                let assignee = match text(args, "assignee") {
                    Some(a) => Some(parse_assignee(a).map_err(other)?),
                    None => None,
                };
                let mut card = store.edit_kanban_card(
                    id,
                    text(args, "title"),
                    args.get("description").and_then(Value::as_str),
                    assignee,
                    args.get("priority").and_then(Value::as_i64),
                    actor,
                )?;
                if let Some(status) = text(args, "status").filter(|s| !s.is_empty()) {
                    card = store.move_kanban_card(id, status, actor)?;
                }
                Ok(json!({ "updated": card_brief(store, &card)? }))
            }
            "move" => {
                let status = text(args, "status")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| other("move needs status (a column of the board)"))?;
                let card = store.move_kanban_card(card_id(args)?, status, actor)?;
                Ok(json!({ "moved": card_brief(store, &card)? }))
            }
            "comment" => {
                let id = card_id(args)?;
                store.add_kanban_comment(id, actor, "comment", text(args, "text").unwrap_or(""))?;
                Ok(json!({ "commented_on": id }))
            }
            "link" | "unlink" => {
                let id = card_id(args)?;
                let kind = text(args, "kind")
                    .filter(|k| !k.is_empty())
                    .ok_or_else(|| {
                        other(format!("{action} needs kind ({})", LINK_KINDS.join(", ")))
                    })?;
                let target = text(args, "target").unwrap_or("");
                if action == "link" {
                    store.link_kanban_card(id, kind, target, actor)?;
                } else if !store.unlink_kanban_card(id, kind, target)? {
                    return Err(other(format!("card #{id} has no {kind} link to {target}")));
                }
                let card = store.card_or_err(id)?;
                card_full(store, &card)
            }
            "start" => {
                let id = card_id(args)?;
                let card = store.card_or_err(id)?;
                let board = store.kanban_board_or_default(Some(&card.board))?;
                if !board.has("doing") {
                    return Err(other(format!(
                        "board `{}` has no `doing` column; use move instead",
                        board.slug
                    )));
                }
                let blockers = store.kanban_blockers(id)?;
                if !blockers.is_empty() {
                    let ids: Vec<String> = blockers.iter().map(|c| format!("#{}", c.id)).collect();
                    return Err(other(format!(
                        "card #{id} waits for {} to be finished first",
                        ids.join(", ")
                    )));
                }
                let role = if actor == "helper" { "helper" } else { "agent" };
                store.edit_kanban_card(id, None, None, Some(Some(role.into())), None, actor)?;
                let card = store.move_kanban_card(id, "doing", actor)?;
                if store.session_exists(&self.session)? {
                    store.link_kanban_card(id, "session", &self.session, actor)?;
                }
                card_full(store, &card)
            }
            "block" | "finish" => {
                let id = card_id(args)?;
                let card = store.card_or_err(id)?;
                let board = store.kanban_board_or_default(Some(&card.board))?;
                let note = text(args, "text").unwrap_or("");
                let (column, label) = if action == "block" {
                    if note.is_empty() {
                        return Err(other("block needs text: what the card is waiting for"));
                    }
                    ("blocked".to_string(), "blocked")
                } else if args.get("review").and_then(Value::as_bool).unwrap_or(false)
                    && board.has("review")
                {
                    ("review".to_string(), "for review")
                } else {
                    (board.done_column().to_string(), "finished")
                };
                if !board.has(&column) {
                    return Err(other(format!(
                        "board `{}` has no `{column}` column; use move instead",
                        board.slug
                    )));
                }
                if !note.is_empty() {
                    store.add_kanban_comment(id, actor, "comment", &format!("{label}: {note}"))?;
                }
                let card = store.move_kanban_card(id, &column, actor)?;
                Ok(json!({ label: card_brief(store, &card)? }))
            }
            "next" => {
                let who = text(args, "assignee")
                    .filter(|a| !a.is_empty())
                    .unwrap_or("agent");
                match store.next_kanban_card(board_arg, who)? {
                    Some(card) => Ok(json!({ "next": card_full(store, &card)? })),
                    None => Ok(json!({
                        "next": null,
                        "note": format!("no card assigned to {who} is ready to start"),
                    })),
                }
            }
            "archive" => {
                let card = store.archive_kanban_card(card_id(args)?, true, actor)?;
                Ok(json!({ "archived": card_brief(store, &card)? }))
            }
            other_action => Err(other(format!(
                "unknown action `{other_action}`: boards, create_board, list, show, create, \
                 update, move, comment, link, unlink, start, block, finish, next, archive"
            ))),
        }
    }
}

#[async_trait]
impl Tool for KanbanTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "kanban".into(),
            description: "The kanban board you share with the user for longer work that spans \
                conversations. Cards have a title, description, column (status), assignee \
                (user, agent = you, helper), priority (higher first), comments and links. \
                Default board `main` with columns todo, ready, doing, blocked, review, done. \
                Actions: boards; create_board (board, columns); list (board, status, assignee); \
                show (card_id); create (title, description, status, assignee, priority); update \
                (card_id + fields); move (card_id, status); comment (card_id, text); link / \
                unlink (card_id, kind = session|job|card|depends_on|url, target); start \
                (card_id: assign to you, move to doing, link this conversation); block (card_id, \
                text = what it waits for); finish (card_id, text = summary of what was done, \
                review = true to put it in review instead of done); next (the highest-priority \
                ready card assigned to you whose dependencies are finished); archive (card_id). \
                Comment on cards as you work so the user can follow; finish a card only when \
                the work is done and verified."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["boards", "create_board", "list", "show", "create", "update", "move",
                                 "comment", "link", "unlink", "start", "block", "finish", "next", "archive"]
                    },
                    "board": {"type": "string", "description": "Board short name (default: main)"},
                    "card_id": {"type": "integer", "description": "The card's number"},
                    "title": {"type": "string", "description": "Card title (create, update); board display name (create_board)"},
                    "description": {"type": "string"},
                    "status": {"type": "string", "description": "A column of the board"},
                    "assignee": {"type": "string", "description": "user, agent, helper, or none"},
                    "priority": {"type": "integer", "description": "-100 to 100, higher first (default 0)"},
                    "text": {"type": "string", "description": "Comment text; the reason for block; the summary for finish"},
                    "kind": {"type": "string", "enum": ["session", "job", "card", "depends_on", "url"]},
                    "target": {"type": "string", "description": "Session id, job id, card number or URL"},
                    "columns": {"type": "array", "items": {"type": "string"}, "description": "create_board: its columns; the last counts as finished"},
                    "review": {"type": "boolean", "description": "finish: move to review instead of done"},
                    "include_archived": {"type": "boolean"}
                },
                "required": ["action"],
                "additionalProperties": false
            }),
            needs_approval: false,
        }
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let action = text(&args, "action").unwrap_or("").to_string();
        // Who wrote it is decided here, never by an argument.
        let actor = if ctx.depth > 0 { "helper" } else { "agent" };
        let store = self
            .store
            .lock()
            .map_err(|_| ToolError::Failed("session store poisoned".into()))?;
        outcome(self.act(&store, &action, &args, actor))
    }
}
