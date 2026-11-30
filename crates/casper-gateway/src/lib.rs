//! Gateway core: access control, message chunking, an idempotent delivery
//! ledger, and a transport trait.
//!
//! Adapters contain no agent logic. They turn platform events into `Inbound`
//! and implement `Transport`; everything that decides *whether* to answer and
//! *whether a message was already sent* lives here, once.

#![forbid(unsafe_code)]

mod activity;
pub mod chat;
pub mod commands;
pub mod outbox;

pub use activity::DEFAULT_PREVIEW_LENGTH;

/// What a file is, from its bytes (for the adapters' media decisions).
pub use casper_core::mime;

use activity::{Step, StepOutcome};
use async_trait::async_trait;
use chat::{Offer, OfferStyle, Offers};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Inbound {
    pub platform: String,
    pub room: String,
    pub sender: String,
    pub text: String,
    pub thread: Option<String>,
    pub mentioned: bool,
    /// Platform event id, used as the idempotency key when present.
    #[serde(default)]
    pub event_id: Option<String>,
    /// A picture or voice note that came with the message (its text is the
    /// caption, possibly empty). Absent for plain text and in rows queued
    /// before media existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<Media>,
    /// Who and where, beyond the ids (group rooms, display names, roles).
    /// Empty in private chats and in rows queued before it existed.
    #[serde(default, skip_serializing_if = "Meta::is_empty")]
    pub meta: Meta,
}

/// What the platform says about a message beyond its ids: whether it came
/// from a group room, how people see the sender and the room, the sender's
/// roles, and whether the sender is a bot.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Meta {
    /// A room with more people than the user and the bot (a group chat, a
    /// server channel, a forum topic).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub group: bool,
    /// The sender's display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_name: Option<String>,
    /// The room's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_name: Option<String>,
    /// The sender's roles where the platform has them (Discord role ids).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// The sender is a bot (admitted through `<platform>_allow_bots`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_bot: bool,
    /// Earlier messages in the room should go with this one as context
    /// (Discord, on a mention in a server channel).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub backfill: bool,
    /// The platform's id of the message this one replies to (as `send`
    /// returned it for Casper's own messages), when it is a reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// More files that came with the message, after [`Inbound::media`]:
    /// the other parts of a Telegram album, folded into one turn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more_media: Vec<Media>,
}

impl Meta {
    pub fn is_empty(&self) -> bool {
        *self == Meta::default()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    Image,
    /// A voice note or an audio file.
    Audio,
    /// A video (sent natively where the platform plays videos).
    Video,
    /// Any other file (a document, an archive).
    File,
}

/// Media attached to an inbound message: what the transport needs to fetch
/// it again ([`Transport::fetch_media`]), and what the handler needs to know
/// about it. Nothing is downloaded until the handler asks. Kind, type and
/// name are what the platform *says*; the handler checks the bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Media {
    pub kind: MediaKind,
    /// The platform's reference: a Matrix `mxc://` URI, a Telegram
    /// `file_id`, a Discord attachment URL.
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Sent as a voice message (recorded in the app), not an audio file.
    #[serde(default)]
    pub voice: bool,
    /// Platform-specific decryption data (Matrix: the encrypted-file object
    /// with key, iv and hashes) for media from an encrypted room.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<serde_json::Value>,
}

/// A file to send into a room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMedia {
    pub kind: MediaKind,
    pub bytes: Vec<u8>,
    pub mime: String,
    pub name: String,
    /// Present it as a voice message where the platform has them.
    pub voice: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    Admitted,
    /// Deliberately silent: not addressed to us, or a room we were not invited to.
    Ignored(&'static str),
    /// Explicit refusal, safe to say out loud to the sender.
    Refused(&'static str),
}

/// Users allowed at run time beyond the configured list (people an admin
/// approved by pairing): asked on every check, so an approval or a
/// revocation applies at once.
#[derive(Clone, Default)]
pub struct ExtraUsers(Option<UserCheck>);

/// Whether a user is allowed (see [`ExtraUsers`]).
pub type UserCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;

impl ExtraUsers {
    pub fn new(check: impl Fn(&str) -> bool + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(check)))
    }

    pub fn contains(&self, user: &str) -> bool {
        self.0.as_ref().is_some_and(|check| check(user))
    }
}

impl std::fmt::Debug for ExtraUsers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "ExtraUsers(on)"
        } else {
            "ExtraUsers(off)"
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct Access {
    pub allowed_users: BTreeSet<String>,
    pub allowed_rooms: BTreeSet<String>,
    pub allow_all_users: bool,
    pub require_mention: bool,
    /// The gateway's own account. Its messages are never admitted and its
    /// reactions never resolve an approval, even with `allow_all_users`:
    /// approval prompts are pre-seeded with the bot's own ✅/❌.
    pub own_user: Option<String>,
    /// Allowed beyond `allowed_users` (approved by pairing).
    pub extra_users: ExtraUsers,
    /// Who may answer an approval prompt. `None`: every allowed user (as
    /// before approvers existed).
    pub approvers: Option<BTreeSet<String>>,
    /// Roles whose members are allowed like listed users (Discord role ids,
    /// `DISCORD_ALLOWED_ROLES`).
    pub allowed_roles: BTreeSet<String>,
}

impl Access {
    fn is_self(&self, sender: &str) -> bool {
        self.own_user.as_deref() == Some(sender)
    }

    /// Whether `sender` may talk to the bot: on the list (or everyone is),
    /// or approved by pairing. Never the bot itself.
    pub fn allows(&self, sender: &str) -> bool {
        self.allows_as(sender, &[])
    }

    /// [`Self::allows`] for a sender with `roles` (Discord): members of an
    /// allowed role are allowed like listed users.
    pub fn allows_as(&self, sender: &str, roles: &[String]) -> bool {
        !self.is_self(sender)
            && (self.allow_all_users
                || self.allowed_users.contains(sender)
                || self.extra_users.contains(sender)
                || roles.iter().any(|r| self.allowed_roles.contains(r)))
    }

    /// Whether `sender` may answer an approval prompt.
    pub fn may_approve(&self, sender: &str) -> bool {
        self.may_approve_as(sender, &[])
    }

    /// [`Self::may_approve`] for a sender with `roles`.
    pub fn may_approve_as(&self, sender: &str, roles: &[String]) -> bool {
        self.allows_as(sender, roles)
            && self
                .approvers
                .as_ref()
                .is_none_or(|approvers| approvers.contains(sender))
    }

    pub fn admit(&self, inbound: &Inbound) -> Admission {
        if self.is_self(&inbound.sender) {
            return Admission::Ignored("own message");
        }
        if !self.allowed_rooms.is_empty() && !self.allowed_rooms.contains(&inbound.room) {
            return Admission::Ignored("room not allowed");
        }
        if !self.allows_as(&inbound.sender, &inbound.meta.roles) {
            return Admission::Refused("sender not allowed");
        }
        if self.require_mention && !inbound.mentioned {
            return Admission::Ignored("not mentioned");
        }
        Admission::Admitted
    }
}

/// Split a long message on paragraph, then line, then space boundaries, never
/// inside an open code fence.
pub fn chunk(text: &str, limit: usize) -> Vec<String> {
    if limit == 0 || text.chars().count() <= limit {
        return vec![text.to_string()];
    }

    // Split first, without fence awareness; then wrap each piece so a fence is
    // closed before the cut and reopened after it.
    let mut pieces: Vec<String> = Vec::new();
    let mut rest = text.to_string();
    while rest.chars().count() > limit {
        let window: String = rest.chars().take(limit).collect();
        let mut cut = window.rfind("\n\n").map(|i| i + 2);
        if cut.is_none() {
            cut = window.rfind('\n');
        }
        if cut.is_none() {
            cut = window.rfind(' ');
        }
        let cut = cut.unwrap_or(window.len()).max(1);
        pieces.push(rest[..cut].to_string());
        rest = rest[cut..].trim_start().to_string();
    }
    if !rest.is_empty() {
        pieces.push(rest);
    }

    let mut balance = 0usize;
    let mut out = Vec::with_capacity(pieces.len());
    for piece in pieces {
        let inside_at_start = balance % 2 == 1;
        balance += piece.matches("```").count();
        let inside_at_end = balance % 2 == 1;

        let mut rendered = String::new();
        if inside_at_start {
            rendered.push_str("```\n");
        }
        rendered.push_str(&piece);
        if inside_at_end {
            rendered.push_str("\n```");
        }
        out.push(rendered);
    }
    out
}

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("database: {0}")]
    Db(String),
    #[error("transport: {0}")]
    Transport(String),
    #[error("delivery refused: {0}")]
    Refused(&'static str),
    /// The platform could not be reached or answered with a server error
    /// (5xx): worth sending again later. A reply that fails this way is
    /// retried (see [`Gateway::retry_due`]).
    #[error("platform unavailable: {0}")]
    Unavailable(String),
}

impl GatewayError {
    /// Whether sending again later may work (network trouble, a 5xx).
    pub fn is_temporary(&self) -> bool {
        matches!(self, Self::Unavailable(_))
    }
}

/// The reply a handler gives for a turn the user stopped; the gateway marks
/// such a turn as cancelled rather than done.
pub const STOPPED_REPLY: &str = "Stopped.";

/// Whether a reply is a request to say nothing: exactly `[SILENT]` or
/// `NO_REPLY` (any case; spaces inside the brackets and invisible format
/// characters ignored). A sentence that merely contains one is a reply.
pub fn is_silent(text: &str) -> bool {
    let clean: String = text
        .chars()
        .filter(|c| !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2060}'..='\u{2064}' | '\u{feff}'))
        .collect();
    let clean = clean.trim();
    let squeezed: String = clean.chars().filter(|c| !c.is_whitespace()).collect();
    squeezed.eq_ignore_ascii_case("[SILENT]") || clean.eq_ignore_ascii_case("NO_REPLY")
}

/// What a message sent while a turn runs became, for the busy
/// acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    /// The running turn was redirected to it (⚡).
    Redirected,
    /// It waits for the running turn to end (⏳).
    Queued,
    /// It joins the running turn after its next step (⏩).
    Steered,
}

impl Busy {
    pub fn emoji(self) -> &'static str {
        match self {
            Self::Redirected => "⚡",
            Self::Queued => "⏳",
            Self::Steered => "⏩",
        }
    }

    pub fn note(self) -> &'static str {
        match self {
            Self::Redirected => "⚡ Redirected: reading your new message.",
            Self::Queued => "⏳ Queued: I answer it when the current turn ends.",
            Self::Steered => "⏩ Steering: it joins what I am doing after the next step.",
        }
    }
}

/// How much of a turn's tool activity a chat sees (`progress`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProgressMode {
    /// No activity message.
    Off,
    /// A line for each tool the first time it runs in an activity message
    /// (repeats counted), with a short preview of the latest call.
    New,
    /// A line for every tool call with a short preview: the command in a
    /// code block, else the main argument (the default).
    #[default]
    All,
    /// Every call in full: the whole command, every argument (redacted).
    Verbose,
}

impl ProgressMode {
    /// `off`, `new`, `all`, `verbose` (`detailed` for verbose, as before).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "0" | "false" | "no" => Some(Self::Off),
            "new" => Some(Self::New),
            "all" | "on" | "safe" => Some(Self::All),
            "verbose" | "detailed" => Some(Self::Verbose),
            _ => None,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::New => "new",
            Self::All => "all",
            Self::Verbose => "verbose",
        }
    }

    /// The next mode for `!verbose`: off → new → all → verbose → off.
    pub fn next(self) -> Self {
        match self {
            Self::Off => Self::New,
            Self::New => Self::All,
            Self::All => Self::Verbose,
            Self::Verbose => Self::Off,
        }
    }
}

/// Where a silence token (`[SILENT]`, `NO_REPLY`) is honoured
/// (`allow_silence`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Silence {
    /// Never: the token is replaced by a short note.
    Off,
    /// In group rooms (the default); a private chat gets the note.
    #[default]
    Groups,
    /// Everywhere.
    On,
}

impl Silence {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" | "no" | "false" | "0" | "never" => Some(Self::Off),
            "groups" | "group" | "default" => Some(Self::Groups),
            "on" | "yes" | "true" | "1" | "all" | "always" => Some(Self::On),
            _ => None,
        }
    }

    pub fn allows(self, group: bool) -> bool {
        match self {
            Self::Off => false,
            Self::Groups => group,
            Self::On => true,
        }
    }
}

/// Said in place of a silence token where silence is not allowed: a
/// message that needed an answer must not vanish.
pub const SILENCE_NOTE: &str = "(Nothing to add from me.)";

/// A long reply goes out as a file once it would take more messages than
/// this (`long_reply_messages`; 0 never).
pub const LONG_REPLY_MESSAGES: usize = 8;

/// The label on a reply delivered late, after its first send failed or a
/// restart cut its delivery short.
pub const RECOVERED_LABEL: &str = "♻️ recovered reply";

/// How a turn ended, for the reaction on the user's message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnOutcome {
    Done,
    Failed,
    /// The user stopped it: the working mark is just taken away.
    Cancelled,
}

/// Ledger key of an inbound event's admission/claim row.
fn inbound_key(event_id: &str) -> String {
    format!("inbound:{event_id}")
}

/// An inbound row left mid-flight; see [`Ledger::unfinished`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unfinished {
    pub key: String,
    pub room: String,
    pub status: String,
    pub reply: Option<String>,
    pub chunk_limit: Option<usize>,
}

/// What [`Gateway::work_one`] did with the event it claimed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Worked {
    /// The handler ran and its reply was delivered.
    Replied { event_id: String, chunks: usize },
    /// The handler failed: one "please resend" notice, the row is `failed`.
    Failed { event_id: String, error: String },
    /// The sender is not allowed: one refusal, the handler did not run.
    Refused { event_id: String },
    /// Not addressed to us: nothing sent, the handler did not run.
    Ignored { event_id: String },
    /// The handler ran and its reply is stored, but the platform could not
    /// be reached to deliver it: it is sent again later
    /// ([`Gateway::retry_due`]).
    Retrying { event_id: String, error: String },
}

/// What [`Gateway::recover`] finished at startup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Recovered {
    /// Stored replies whose remaining chunks were delivered.
    pub resumed: usize,
    /// Handlers that were running when the process died: marked `failed`,
    /// one notice each, never re-run.
    pub interrupted: usize,
}

/// Outcome of the shared execution path.
enum Ran {
    Delivered(usize),
    HandlerFailed(GatewayError),
    /// Delivery failed for now; a retry is scheduled.
    Deferred(GatewayError),
}

/// A reply whose delivery failed for now is sent again after these delays
/// (then every [`RETRY_LATER`]), until [`RETRY_GIVE_UP`] after the first
/// failure.
pub const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(30), Duration::from_secs(120)];
/// The delay between later retries.
pub const RETRY_LATER: Duration = Duration::from_secs(600);
/// A reply not delivered this long after its first failure is given up.
pub const RETRY_GIVE_UP: Duration = Duration::from_secs(24 * 3600);

/// A reply waiting to be sent again; see [`Ledger::due_retries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retry {
    pub key: String,
    pub room: String,
    pub tries: u32,
    pub first_failed: chrono::DateTime<chrono::Utc>,
}

/// A turn a restart (or a crash) cut off, kept so the next message in its
/// room can pick it up again; see [`Ledger::take_cut_off`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutOff {
    pub room: String,
    /// What the user had asked.
    pub text: String,
    pub at: chrono::DateTime<chrono::Utc>,
}

/// Idempotency: a retry must not double-post. The key is chosen by the caller
/// (event id, turn id + index) so a restart can resume without re-sending.
///
/// The connection sits behind a mutex so a ledger (and the [`Gateway`] that
/// owns one) can be shared by tasks on different threads; every call holds
/// the lock only for its own statements.
pub struct Ledger {
    conn: Mutex<rusqlite::Connection>,
}

/// A notice whose options decide on something that waits for a person: a
/// skill proposal or memory changes ([`Ledger::remember_decision`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Where the notice was posted.
    pub room: String,
    /// Carried by its buttons; a press with another never counts.
    pub token: String,
    /// What waits (`skill`, `memory`): the caller's word for it.
    pub kind: String,
    /// The ids of what waits (no spaces in them).
    pub items: Vec<String>,
}

/// How long a decision notice answers presses.
pub const DECISIONS_KEPT_DAYS: i64 = 30;

impl Ledger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, GatewayError> {
        if let Some(parent) = path.as_ref().parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = rusqlite::Connection::open(path).map_err(|e| GatewayError::Db(e.to_string()))?;
        // The sync loop and workers may hold separate connections to this file;
        // a writer waits for the lock instead of failing with SQLITE_BUSY.
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| GatewayError::Db(e.to_string()))?;
        // WAL with synchronous=NORMAL (as the state database): a commit does
        // not wait for the disk while it holds the write lock, so a busy disk
        // (an fsync stalled behind other programs' writes for seconds) cannot
        // keep the other connections waiting past their busy timeout. A
        // commit is still never lost when Casper stops or crashes; only a power
        // cut can take back the last ones, and the file stays consistent.
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS sync_cursor (
                platform TEXT PRIMARY KEY,
                cursor TEXT NOT NULL,
                updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS deliveries (
                platform TEXT NOT NULL,
                key TEXT NOT NULL,
                room TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                reply TEXT,
                chunk_limit INTEGER,
                payload TEXT,
                PRIMARY KEY (platform, key)
             );
             CREATE TABLE IF NOT EXISTS retries (
                platform TEXT NOT NULL,
                key TEXT NOT NULL,
                room TEXT NOT NULL,
                tries INTEGER NOT NULL,
                first_failed TEXT NOT NULL,
                next_at TEXT NOT NULL,
                PRIMARY KEY (platform, key)
             );
             CREATE TABLE IF NOT EXISTS room_overrides (
                platform TEXT NOT NULL,
                room TEXT NOT NULL,
                key TEXT NOT NULL,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (platform, room, key)
             );
             CREATE TABLE IF NOT EXISTS cut_off (
                platform TEXT NOT NULL,
                room TEXT NOT NULL,
                text TEXT NOT NULL,
                at TEXT NOT NULL,
                PRIMARY KEY (platform, room)
             );
             CREATE TABLE IF NOT EXISTS decisions (
                platform TEXT NOT NULL,
                message TEXT NOT NULL,
                room TEXT NOT NULL,
                token TEXT NOT NULL,
                kind TEXT NOT NULL,
                items TEXT NOT NULL,
                at TEXT NOT NULL,
                PRIMARY KEY (platform, message)
             );",
        )
        .map_err(|e| GatewayError::Db(e.to_string()))?;

        // Forward-only migrations for databases created before these columns.
        let mut columns = std::collections::BTreeSet::new();
        if let Ok(mut stmt) = conn.prepare("PRAGMA table_info(deliveries)")
            && let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(1))
        {
            for name in rows.flatten() {
                columns.insert(name);
            }
        }
        for (name, kind) in [
            ("reply", "TEXT"),
            ("chunk_limit", "INTEGER"),
            ("payload", "TEXT"),
        ] {
            if !columns.contains(name) {
                let _ = conn.execute(
                    &format!("ALTER TABLE deliveries ADD COLUMN {name} {kind}"),
                    [],
                );
            }
        }
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// The connection, for one call's statements.
    fn db(&self) -> std::sync::MutexGuard<'_, rusqlite::Connection> {
        // A panic while holding the lock leaves nothing half-written that
        // SQLite has not already rolled back, so a poisoned lock is usable.
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn sent(&self, platform: &str, key: &str) -> bool {
        self.db()
            .query_row(
                "SELECT status FROM deliveries WHERE platform = ?1 AND key = ?2",
                rusqlite::params![platform, key],
                |row| row.get::<_, String>(0),
            )
            .map(|status| matches!(status.as_str(), "sent" | "sending" | "replied" | "running"))
            .unwrap_or(false)
    }

    /// (status, reply text, chunk limit)
    pub fn entry(
        &self,
        platform: &str,
        key: &str,
    ) -> Option<(String, Option<String>, Option<usize>)> {
        self.db()
            .query_row(
                "SELECT status, reply, chunk_limit FROM deliveries WHERE platform = ?1 AND key = ?2",
                rusqlite::params![platform, key],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<i64>>(2)?.map(|v| v as usize),
                    ))
                },
            )
            .ok()
    }

    /// Insert a `running` claim if the key is new. Returns false if it existed.
    pub fn claim(&self, platform: &str, key: &str, room: &str) -> Result<bool, GatewayError> {
        let changed = self
            .db()
            .execute(
                "INSERT OR IGNORE INTO deliveries (platform, key, room, status, attempts, updated_at)
                 VALUES (?1, ?2, ?3, 'running', 1, ?4)",
                rusqlite::params![platform, key, room, chrono::Utc::now().to_rfc3339()],
            )
            .map_err(|e| GatewayError::Db(e.to_string()))?;
        Ok(changed == 1)
    }

    pub fn set_replied(
        &self,
        platform: &str,
        key: &str,
        reply: &str,
        chunk_limit: usize,
    ) -> Result<(), GatewayError> {
        self.db()
            .execute(
                "UPDATE deliveries SET status = 'replied', reply = ?3, chunk_limit = ?4, updated_at = ?5
                 WHERE platform = ?1 AND key = ?2",
                rusqlite::params![
                    platform,
                    key,
                    reply,
                    chunk_limit as i64,
                    chrono::Utc::now().to_rfc3339()
                ],
            )
            .map_err(|e| GatewayError::Db(e.to_string()))?;
        Ok(())
    }

    pub fn cursor(&self, platform: &str) -> Option<String> {
        self.db()
            .query_row(
                "SELECT cursor FROM sync_cursor WHERE platform = ?1",
                rusqlite::params![platform],
                |row| row.get(0),
            )
            .ok()
    }

    /// Commit a plan whose platform is implied by its admissions.
    ///
    /// A plan that admits nothing (a redelivered batch, or reactions only) has
    /// no platform to file its cursor under. Rather than guess, the cursor is
    /// left where it was: re-syncing from an older cursor only redelivers
    /// events, which admission already deduplicates. The sync loop should call
    /// [`Ledger::commit_plan_for`], which names the platform explicitly.
    pub fn commit_plan(&self, plan: &Plan) -> Result<(), GatewayError> {
        match plan.admit.first().map(|e| e.platform.clone()) {
            Some(platform) => self.commit_plan_for(&platform, plan),
            None => self.commit_plan_for_inner(None, plan),
        }
    }

    /// Commit admissions and the cursor for `platform` in one transaction.
    /// Every admitted event must belong to `platform`.
    pub fn commit_plan_for(&self, platform: &str, plan: &Plan) -> Result<(), GatewayError> {
        self.commit_plan_for_inner(Some(platform), plan)
    }

    fn commit_plan_for_inner(
        &self,
        platform: Option<&str>,
        plan: &Plan,
    ) -> Result<(), GatewayError> {
        if let Some(platform) = platform
            && let Some(stray) = plan.admit.iter().find(|e| e.platform != platform)
        {
            return Err(GatewayError::Db(format!(
                "plan for platform '{platform}' admits an event from '{}'",
                stray.platform
            )));
        }
        // One transaction: admissions and cursor move together or not at all.
        self.immediate(|conn| {
            for event in &plan.admit {
                let Some(id) = &event.event_id else {
                    continue;
                };
                // The admission row is the work item: it carries the event, so
                // a worker can run it after a restart without the platform
                // redelivering it.
                let payload =
                    serde_json::to_string(event).map_err(|e| GatewayError::Db(e.to_string()))?;
                conn.execute(
                    "INSERT OR IGNORE INTO deliveries
                         (platform, key, room, status, attempts, updated_at, payload)
                         VALUES (?1, ?2, ?3, 'queued', 0, ?4, ?5)",
                    rusqlite::params![
                        event.platform,
                        format!("inbound:{id}"),
                        event.room,
                        chrono::Utc::now().to_rfc3339(),
                        payload
                    ],
                )
                .map_err(|e| GatewayError::Db(e.to_string()))?;
            }
            if let (Some(cursor), Some(platform)) = (&plan.cursor, platform) {
                conn.execute(
                    "INSERT INTO sync_cursor (platform, cursor, updated_at) VALUES (?1, ?2, ?3)
                         ON CONFLICT(platform) DO UPDATE SET cursor = excluded.cursor,
                         updated_at = excluded.updated_at",
                    rusqlite::params![platform, cursor, chrono::Utc::now().to_rfc3339()],
                )
                .map_err(|e| GatewayError::Db(e.to_string()))?;
            }
            Ok(())
        })
    }

    /// Claim the oldest `queued` admission for `platform`: flip it to
    /// `running` and return its event.
    ///
    /// The select and the flip are one `BEGIN IMMEDIATE` transaction, and the
    /// update is guarded by `status = 'queued'`, so a row is never returned
    /// twice, also not to workers holding separate connections. A row whose
    /// payload is missing or does not match its key (admitted before payloads
    /// were stored, or damaged) can never run; it is marked `failed` and
    /// skipped so it cannot block the queue.
    pub fn claim_queued(&self, platform: &str) -> Result<Option<Inbound>, GatewayError> {
        use rusqlite::OptionalExtension;
        loop {
            let claimed = self.immediate(|conn| {
                let row = conn
                    .query_row(
                        "SELECT key, payload FROM deliveries
                         WHERE platform = ?1 AND status = 'queued' AND key LIKE 'inbound:%'
                         ORDER BY rowid LIMIT 1",
                        rusqlite::params![platform],
                        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
                    )
                    .optional()
                    .map_err(|e| GatewayError::Db(e.to_string()))?;
                let Some((key, payload)) = row else {
                    return Ok(None);
                };
                let inbound = payload
                    .and_then(|p| serde_json::from_str::<Inbound>(&p).ok())
                    .filter(|i| {
                        i.platform == platform
                            && i.event_id.as_deref().map(|id| format!("inbound:{id}"))
                                == Some(key.clone())
                    });
                let status = if inbound.is_some() {
                    "running"
                } else {
                    "failed"
                };
                let changed = conn
                    .execute(
                        "UPDATE deliveries SET status = ?3, attempts = attempts + 1, updated_at = ?4
                         WHERE platform = ?1 AND key = ?2 AND status = 'queued'",
                        rusqlite::params![platform, key, status, chrono::Utc::now().to_rfc3339()],
                    )
                    .map_err(|e| GatewayError::Db(e.to_string()))?;
                if changed != 1 {
                    return Err(GatewayError::Db(format!(
                        "queued row {key} changed under an immediate transaction"
                    )));
                }
                Ok(Some(inbound))
            })?;
            match claimed {
                None => return Ok(None),
                Some(Some(inbound)) => return Ok(Some(inbound)),
                // Undecodable row, now `failed`: look for the next one.
                Some(None) => continue,
            }
        }
    }

    /// [`Ledger::claim_queued`], folding into the claimed message the
    /// queued ones right behind it that belong to the same burst: the same
    /// room and sender, plain text (no media, not a command), each queued
    /// within `window` of the one before. Folded rows become `merged`
    /// (terminal); their text joins the first one's, so a burst of short
    /// messages is one turn, not several.
    pub fn claim_queued_burst(
        &self,
        platform: &str,
        window: Duration,
    ) -> Result<Option<Inbound>, GatewayError> {
        self.claim_queued_burst_where(platform, window, &|_| true)
    }

    /// [`Ledger::claim_queued_burst`], taking the oldest queued message that
    /// `free` accepts: messages for a conversation with a turn running are
    /// left queued, in order, while other conversations' messages run. The
    /// caller's `free` must give the same answer for every message of one
    /// conversation, so they keep their order.
    pub fn claim_queued_burst_where(
        &self,
        platform: &str,
        window: Duration,
        free: &dyn Fn(&Inbound) -> bool,
    ) -> Result<Option<Inbound>, GatewayError> {
        let db = |e: rusqlite::Error| GatewayError::Db(e.to_string());
        self.immediate(|conn| {
            let rows: Vec<(i64, String, Option<String>, String)> = {
                let mut stmt = conn
                    .prepare(
                        "SELECT rowid, key, payload, updated_at FROM deliveries
                         WHERE platform = ?1 AND status = 'queued' AND key LIKE 'inbound:%'
                         ORDER BY rowid",
                    )
                    .map_err(db)?;
                stmt.query_map(rusqlite::params![platform], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })
                .map_err(db)?
                .collect::<Result<_, _>>()
                .map_err(db)?
            };
            for (rowid, key, payload, queued_at) in rows {
                let inbound = payload
                    .and_then(|p| serde_json::from_str::<Inbound>(&p).ok())
                    .filter(|i| {
                        i.platform == platform
                            && i.event_id.as_deref().map(inbound_key) == Some(key.clone())
                    });
                let now = chrono::Utc::now().to_rfc3339();
                let Some(inbound) = inbound else {
                    // Undecodable: it can never run, so it must not block
                    // the queue.
                    conn.execute(
                        "UPDATE deliveries SET status = 'failed', attempts = attempts + 1,
                         updated_at = ?3 WHERE platform = ?1 AND key = ?2",
                        rusqlite::params![platform, key, now],
                    )
                    .map_err(db)?;
                    continue;
                };
                if !free(&inbound) {
                    continue;
                }
                return Self::claim_row(conn, platform, window, rowid, &key, &queued_at, inbound)
                    .map(Some);
            }
            Ok(None)
        })
    }

    /// Flip one queued row to `running` and fold its burst into it.
    fn claim_row(
        conn: &rusqlite::Connection,
        platform: &str,
        window: Duration,
        rowid: i64,
        key: &str,
        queued_at: &str,
        mut inbound: Inbound,
    ) -> Result<Inbound, GatewayError> {
        let db = |e: rusqlite::Error| GatewayError::Db(e.to_string());
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE deliveries SET status = 'running', attempts = attempts + 1,
             updated_at = ?3 WHERE platform = ?1 AND key = ?2 AND status = 'queued'",
            rusqlite::params![platform, key, now],
        )
        .map_err(db)?;
        let plain = |i: &Inbound| i.media.is_none() && commands::parse(&i.text).is_none();
        if plain(&inbound) && !window.is_zero() {
            let mut stmt = conn
                .prepare(
                    "SELECT key, payload, updated_at FROM deliveries
                     WHERE platform = ?1 AND room = ?2 AND status = 'queued'
                     AND key LIKE 'inbound:%' AND rowid > ?3 ORDER BY rowid",
                )
                .map_err(db)?;
            let followers: Vec<(String, Option<String>, String)> = stmt
                .query_map(rusqlite::params![platform, inbound.room, rowid], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .map_err(db)?
                .collect::<Result<_, _>>()
                .map_err(db)?;
            let at = |t: &str| chrono::DateTime::parse_from_rfc3339(t).ok();
            let mut previous = at(queued_at);
            for (next_key, payload, next_at) in followers {
                let Some(next) = payload.and_then(|p| serde_json::from_str::<Inbound>(&p).ok())
                else {
                    break;
                };
                let close = match (previous, at(&next_at)) {
                    (Some(a), Some(b)) => (b - a).to_std().map(|gap| gap <= window).unwrap_or(true),
                    _ => false,
                };
                if !close || next.sender != inbound.sender || !plain(&next) {
                    break;
                }
                conn.execute(
                    "UPDATE deliveries SET status = 'merged', updated_at = ?3
                     WHERE platform = ?1 AND key = ?2 AND status = 'queued'",
                    rusqlite::params![platform, next_key, now],
                )
                .map_err(db)?;
                inbound.text = format!("{}\n\n{}", inbound.text, next.text);
                previous = at(&next_at);
            }
        }
        Ok(inbound)
    }

    /// The messages waiting in `room`, oldest first (`!queue`).
    pub fn queued_in_room(&self, platform: &str, room: &str) -> Vec<Inbound> {
        let conn = self.db();
        let Ok(mut stmt) = conn.prepare(
            "SELECT payload FROM deliveries WHERE platform = ?1 AND room = ?2
             AND status = 'queued' AND key LIKE 'inbound:%' ORDER BY rowid",
        ) else {
            return Vec::new();
        };
        stmt.query_map(rusqlite::params![platform, room], |row| {
            row.get::<_, Option<String>>(0)
        })
        .map(|rows| {
            rows.flatten()
                .flatten()
                .filter_map(|p| serde_json::from_str::<Inbound>(&p).ok())
                .collect()
        })
        .unwrap_or_default()
    }

    /// Drop the messages waiting in `room` (`!queue clear`); how many.
    pub fn drop_queued_in_room(&self, platform: &str, room: &str) -> Result<usize, GatewayError> {
        self.db()
            .execute(
                "UPDATE deliveries SET status = 'dropped', updated_at = ?3
                 WHERE platform = ?1 AND room = ?2 AND status = 'queued' AND key LIKE 'inbound:%'",
                rusqlite::params![platform, room, chrono::Utc::now().to_rfc3339()],
            )
            .map_err(|e| GatewayError::Db(e.to_string()))
    }

    /// Drop the queued messages among `events` (event ids) in `room`, the
    /// ones still waiting only; how many.
    pub fn drop_queued_events(
        &self,
        platform: &str,
        room: &str,
        events: &[String],
    ) -> Result<usize, GatewayError> {
        self.immediate(|conn| {
            let now = chrono::Utc::now().to_rfc3339();
            let mut dropped = 0;
            for id in events {
                dropped += conn
                    .execute(
                        "UPDATE deliveries SET status = 'dropped', updated_at = ?4
                         WHERE platform = ?1 AND room = ?2 AND key = ?3 AND status = 'queued'",
                        rusqlite::params![platform, room, inbound_key(id), now],
                    )
                    .map_err(|e| GatewayError::Db(e.to_string()))?;
            }
            Ok(dropped)
        })
    }

    /// A message the running turn took as it arrived (a redirect or a
    /// steer): recorded as handled, so it is never run on its own, also
    /// not after a restart.
    pub fn absorb(&self, inbound: &Inbound) {
        if let Some(id) = &inbound.event_id {
            self.record(&inbound.platform, &inbound_key(id), &inbound.room, "merged");
        }
    }

    /// Run `f` inside `BEGIN IMMEDIATE`: the write lock is taken up front, so a
    /// read-then-write cannot fail halfway with `SQLITE_BUSY` on the upgrade.
    fn immediate<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, GatewayError>,
    ) -> Result<T, GatewayError> {
        let conn = self.db();
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| GatewayError::Db(e.to_string()))?;
        match f(&conn) {
            Ok(value) => {
                conn.execute_batch("COMMIT")
                    .map_err(|e| GatewayError::Db(e.to_string()))?;
                Ok(value)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn mark_failed(&self, platform: &str, key: &str) -> Result<(), GatewayError> {
        self.db()
            .execute(
                "UPDATE deliveries SET status = 'failed', updated_at = ?3 WHERE platform = ?1 AND key = ?2",
                rusqlite::params![platform, key, chrono::Utc::now().to_rfc3339()],
            )
            .map_err(|e| GatewayError::Db(e.to_string()))?;
        Ok(())
    }

    pub fn mark_sent(&self, platform: &str, key: &str) -> Result<(), GatewayError> {
        self.db()
            .execute(
                "UPDATE deliveries SET status = 'sent', updated_at = ?3 WHERE platform = ?1 AND key = ?2",
                rusqlite::params![platform, key, chrono::Utc::now().to_rfc3339()],
            )
            .map_err(|e| GatewayError::Db(e.to_string()))?;
        Ok(())
    }

    /// Terminal state for an admitted event that was not addressed to us.
    pub fn mark_ignored(&self, platform: &str, key: &str) -> Result<(), GatewayError> {
        self.db()
            .execute(
                "UPDATE deliveries SET status = 'ignored', updated_at = ?3 WHERE platform = ?1 AND key = ?2",
                rusqlite::params![platform, key, chrono::Utc::now().to_rfc3339()],
            )
            .map_err(|e| GatewayError::Db(e.to_string()))?;
        Ok(())
    }

    /// Inbound rows a dead process left mid-flight: `running` (handler started,
    /// no reply stored) or `replied` (reply stored, delivery not finished).
    pub fn unfinished(&self, platform: &str) -> Result<Vec<Unfinished>, GatewayError> {
        let conn = self.db();
        let mut stmt = conn
            .prepare(
                "SELECT key, room, status, reply, chunk_limit FROM deliveries
                 WHERE platform = ?1 AND key LIKE 'inbound:%' AND status IN ('running', 'replied')
                 ORDER BY rowid",
            )
            .map_err(|e| GatewayError::Db(e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params![platform], |row| {
                Ok(Unfinished {
                    key: row.get(0)?,
                    room: row.get(1)?,
                    status: row.get(2)?,
                    reply: row.get(3)?,
                    chunk_limit: row.get::<_, Option<i64>>(4)?.map(|v| v as usize),
                })
            })
            .map_err(|e| GatewayError::Db(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| GatewayError::Db(e.to_string()))
    }

    pub fn record(&self, platform: &str, key: &str, room: &str, status: &str) {
        let _ = self.db().execute(
            "INSERT INTO deliveries (platform, key, room, status, attempts, updated_at)
             VALUES (?1, ?2, ?3, ?4, 1, ?5)
             ON CONFLICT(platform, key) DO UPDATE SET
                status = excluded.status,
                attempts = deliveries.attempts + 1,
                updated_at = excluded.updated_at",
            rusqlite::params![platform, key, room, status, chrono::Utc::now().to_rfc3339()],
        );
    }

    // ---- Room settings changed from the chat --------------------------------

    /// A setting of `room` changed from the chat (`!verbose`, `!mention`,
    /// `!sethome`, beside what admins set with `!voice`): `None` when never
    /// set. Platform-wide settings use the room [`PLATFORM_WIDE`].
    pub fn pref(&self, platform: &str, room: &str, name: &str) -> Option<String> {
        self.db()
            .query_row(
                "SELECT value FROM room_overrides WHERE platform = ?1 AND room = ?2 AND key = ?3",
                rusqlite::params![platform, room, name],
                |row| row.get(0),
            )
            .ok()
    }

    /// Set (or, with `None`, clear) a room setting.
    pub fn set_pref(
        &self,
        platform: &str,
        room: &str,
        name: &str,
        value: Option<&str>,
    ) -> Result<(), GatewayError> {
        let db = self.db();
        let result = match value {
            Some(value) => db.execute(
                "INSERT INTO room_overrides (platform, room, key, value, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(platform, room, key) DO UPDATE SET
                    value = excluded.value, updated_at = excluded.updated_at",
                rusqlite::params![platform, room, name, value, chrono::Utc::now().to_rfc3339()],
            ),
            None => db.execute(
                "DELETE FROM room_overrides WHERE platform = ?1 AND room = ?2 AND key = ?3",
                rusqlite::params![platform, room, name],
            ),
        };
        result
            .map(|_| ())
            .map_err(|e| GatewayError::Db(e.to_string()))
    }

    /// Every room of `platform` with setting `name`: (room, value).
    pub fn prefs_named(&self, platform: &str, name: &str) -> Vec<(String, String)> {
        let conn = self.db();
        let Ok(mut stmt) =
            conn.prepare("SELECT room, value FROM room_overrides WHERE platform = ?1 AND key = ?2")
        else {
            return Vec::new();
        };
        stmt.query_map(rusqlite::params![platform, name], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    // ---- Notices a press decides on -----------------------------------------

    /// Keep what a press on `message` decides (a skill proposal, memory
    /// changes): kept across restarts, so a notice answers its buttons and
    /// pills as long as what it names waits. Older than
    /// [`DECISIONS_KEPT_DAYS`] days are dropped.
    pub fn remember_decision(
        &self,
        platform: &str,
        message: &str,
        decision: &Decision,
    ) -> Result<(), GatewayError> {
        let db = self.db();
        let cutoff =
            (chrono::Utc::now() - chrono::Duration::days(DECISIONS_KEPT_DAYS)).to_rfc3339();
        let _ = db.execute(
            "DELETE FROM decisions WHERE at < ?1",
            rusqlite::params![cutoff],
        );
        db.execute(
            "INSERT INTO decisions (platform, message, room, token, kind, items, at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(platform, message) DO UPDATE SET
                room = excluded.room, token = excluded.token, kind = excluded.kind,
                items = excluded.items, at = excluded.at",
            rusqlite::params![
                platform,
                message,
                decision.room,
                decision.token,
                decision.kind,
                decision.items.join(" "),
                chrono::Utc::now().to_rfc3339()
            ],
        )
        .map(|_| ())
        .map_err(|e| GatewayError::Db(e.to_string()))
    }

    /// What a press on `message` decides, when it is such a notice.
    pub fn decision(&self, platform: &str, message: &str) -> Option<Decision> {
        self.db()
            .query_row(
                "SELECT room, token, kind, items FROM decisions
                 WHERE platform = ?1 AND message = ?2",
                rusqlite::params![platform, message],
                |row| {
                    Ok(Decision {
                        room: row.get(0)?,
                        token: row.get(1)?,
                        kind: row.get(2)?,
                        items: row
                            .get::<_, String>(3)?
                            .split_whitespace()
                            .map(str::to_string)
                            .collect(),
                    })
                },
            )
            .ok()
    }

    /// The notice decides nothing any more (what it named is gone).
    pub fn forget_decision(&self, platform: &str, message: &str) {
        let _ = self.db().execute(
            "DELETE FROM decisions WHERE platform = ?1 AND message = ?2",
            rusqlite::params![platform, message],
        );
    }

    // ---- Replies sent again later -------------------------------------------

    /// Schedule (or reschedule) the delivery of a stored reply that failed
    /// for now. Returns false when it has been failing for longer than
    /// [`RETRY_GIVE_UP`]: the caller gives up on it.
    pub fn schedule_retry(
        &self,
        platform: &str,
        key: &str,
        room: &str,
    ) -> Result<bool, GatewayError> {
        let now = chrono::Utc::now();
        let db = |e: rusqlite::Error| GatewayError::Db(e.to_string());
        self.immediate(|conn| {
            use rusqlite::OptionalExtension;
            let known: Option<(u32, String)> = conn
                .query_row(
                    "SELECT tries, first_failed FROM retries WHERE platform = ?1 AND key = ?2",
                    rusqlite::params![platform, key],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(db)?;
            let (tries, first) = match known {
                Some((tries, first)) => (
                    tries + 1,
                    chrono::DateTime::parse_from_rfc3339(&first)
                        .map(|t| t.with_timezone(&chrono::Utc))
                        .unwrap_or(now),
                ),
                None => (1, now),
            };
            let delay = RETRY_DELAYS
                .get(tries as usize - 1)
                .copied()
                .unwrap_or(RETRY_LATER);
            let next = now + chrono::Duration::from_std(delay).unwrap_or_default();
            if next - first > chrono::Duration::from_std(RETRY_GIVE_UP).unwrap_or_default() {
                conn.execute(
                    "DELETE FROM retries WHERE platform = ?1 AND key = ?2",
                    rusqlite::params![platform, key],
                )
                .map_err(db)?;
                return Ok(false);
            }
            conn.execute(
                "INSERT INTO retries (platform, key, room, tries, first_failed, next_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(platform, key) DO UPDATE SET
                    tries = excluded.tries, next_at = excluded.next_at",
                rusqlite::params![
                    platform,
                    key,
                    room,
                    tries,
                    first.to_rfc3339(),
                    next.to_rfc3339()
                ],
            )
            .map_err(db)?;
            Ok(true)
        })
    }

    /// Replies whose next delivery attempt is due.
    pub fn due_retries(&self, platform: &str) -> Vec<Retry> {
        let conn = self.db();
        let Ok(mut stmt) = conn.prepare(
            "SELECT key, room, tries, first_failed FROM retries
             WHERE platform = ?1 AND next_at <= ?2 ORDER BY next_at",
        ) else {
            return Vec::new();
        };
        stmt.query_map(
            rusqlite::params![platform, chrono::Utc::now().to_rfc3339()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, u32>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .map(|rows| {
            rows.flatten()
                .map(|(key, room, tries, first)| Retry {
                    key,
                    room,
                    tries,
                    first_failed: chrono::DateTime::parse_from_rfc3339(&first)
                        .map(|t| t.with_timezone(&chrono::Utc))
                        .unwrap_or_else(|_| chrono::Utc::now()),
                })
                .collect()
        })
        .unwrap_or_default()
    }

    /// The reply is out (or given up): no more retries.
    pub fn clear_retry(&self, platform: &str, key: &str) {
        let _ = self.db().execute(
            "DELETE FROM retries WHERE platform = ?1 AND key = ?2",
            rusqlite::params![platform, key],
        );
    }

    /// Whether a retry is scheduled for `key`.
    pub fn retrying(&self, platform: &str, key: &str) -> bool {
        self.db()
            .query_row(
                "SELECT 1 FROM retries WHERE platform = ?1 AND key = ?2",
                rusqlite::params![platform, key],
                |_| Ok(()),
            )
            .is_ok()
    }

    // ---- Turns a restart cut off --------------------------------------------

    /// Remember that the turn on `text` in `room` was cut off, so the next
    /// message there can pick it up (one per room: the latest).
    pub fn note_cut_off(&self, platform: &str, room: &str, text: &str) {
        let _ = self.db().execute(
            "INSERT INTO cut_off (platform, room, text, at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(platform, room) DO UPDATE SET text = excluded.text, at = excluded.at",
            rusqlite::params![platform, room, text, chrono::Utc::now().to_rfc3339()],
        );
    }

    /// The turn cut off in `room`, taken (it is offered once).
    pub fn take_cut_off(&self, platform: &str, room: &str) -> Option<CutOff> {
        let db = self.db();
        let found = db
            .query_row(
                "SELECT text, at FROM cut_off WHERE platform = ?1 AND room = ?2",
                rusqlite::params![platform, room],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .ok()?;
        let _ = db.execute(
            "DELETE FROM cut_off WHERE platform = ?1 AND room = ?2",
            rusqlite::params![platform, room],
        );
        Some(CutOff {
            room: room.to_string(),
            text: found.0,
            at: chrono::DateTime::parse_from_rfc3339(&found.1)
                .map(|t| t.with_timezone(&chrono::Utc))
                .unwrap_or_else(|_| chrono::Utc::now()),
        })
    }

    /// The payload of an inbound row (the message as it was queued).
    pub fn payload(&self, platform: &str, key: &str) -> Option<Inbound> {
        self.db()
            .query_row(
                "SELECT payload FROM deliveries WHERE platform = ?1 AND key = ?2",
                rusqlite::params![platform, key],
                |row| row.get::<_, Option<String>>(0),
            )
            .ok()
            .flatten()
            .and_then(|p| serde_json::from_str(&p).ok())
    }
}

/// The room name under which platform-wide settings are kept (the home
/// channel set with `!sethome`).
pub const PLATFORM_WIDE: &str = "*";

/// Per-room answering rules changed from the chat (`!mention`), shared by
/// the adapter that decides what is addressed to the bot and the gateway
/// that changes them; kept in gateway.db (room setting `mention`). Cheap
/// to clone: clones share the rules.
#[derive(Clone, Default)]
pub struct RoomRules {
    mention: Arc<std::sync::RwLock<HashMap<String, bool>>>,
}

/// What decides whether a message in a group opens a thread of its own
/// (Discord's `auto_thread`, Matrix's `matrix_auto_thread`), so the
/// conversation it starts stays apart from the room.
pub struct ThreadAsk<'a> {
    /// The platform's switch.
    pub enabled: bool,
    pub direct: bool,
    pub mentioned: bool,
    /// Already in a thread: it continues there.
    pub in_thread: bool,
    /// A reply continues where it is.
    pub reply: bool,
    /// A command is answered in place.
    pub command: bool,
    pub room: &'a str,
    /// Rooms where every message is for the bot: answered in place.
    pub free_response: &'a BTreeSet<String>,
    /// Rooms answered in place even with the switch on.
    pub no_thread: &'a BTreeSet<String>,
    pub rules: &'a RoomRules,
}

/// Whether `ask`'s message gets a thread: a mention in a group room, at
/// the top level, where the room is not answered message by message.
pub fn wants_thread(ask: &ThreadAsk<'_>) -> bool {
    ask.enabled
        && !ask.direct
        && ask.mentioned
        && !ask.in_thread
        && !ask.reply
        && !ask.command
        && !ask.free_response.contains(ask.room)
        && !ask.no_thread.contains(ask.room)
        && ask.rules.require_mention(ask.room) != Some(false)
}

impl RoomRules {
    /// The rules of `platform` as stored.
    pub fn load(ledger: &Ledger, platform: &str) -> Self {
        let rules = Self::default();
        for (room, value) in ledger.prefs_named(platform, "mention") {
            if let Ok(mut map) = rules.mention.write() {
                map.insert(room, value == "on");
            }
        }
        rules
    }

    /// `Some(true)`: answer only when mentioned in `room`; `Some(false)`:
    /// answer every message there; `None`: the platform's setting.
    pub fn require_mention(&self, room: &str) -> Option<bool> {
        self.mention.read().ok()?.get(room).copied()
    }

    pub fn set_require_mention(&self, room: &str, rule: Option<bool>) {
        if let Ok(mut map) = self.mention.write() {
            match rule {
                Some(on) => map.insert(room.to_string(), on),
                None => map.remove(room),
            };
        }
    }
}

impl std::fmt::Debug for RoomRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let rules = self.mention.read().map(|m| m.clone()).unwrap_or_default();
        f.debug_struct("RoomRules")
            .field("mention", &rules)
            .finish()
    }
}

/// Settings compare by what they say, not by who shares them.
impl PartialEq for RoomRules {
    fn eq(&self, other: &Self) -> bool {
        let a = self.mention.read().map(|m| m.clone()).unwrap_or_default();
        let b = other.mention.read().map(|m| m.clone()).unwrap_or_default();
        a == b
    }
}

impl Eq for RoomRules {}

/// Whether `text` is someone asking to pick up a turn a restart cut off
/// ("continue", "go on", "yes"…).
pub fn is_go_on(text: &str) -> bool {
    let word: String = text
        .trim()
        .trim_end_matches(|c: char| c.is_ascii_punctuation() || c.is_whitespace())
        .to_lowercase();
    matches!(
        word.as_str(),
        "continue"
            | "go on"
            | "resume"
            | "carry on"
            | "please continue"
            | "keep going"
            | "yes"
            | "y"
            | "ok"
            | "okay"
            | "go"
            | "sure"
    )
}

/// A bare answer to a waiting approval: yes-words allow once, no-words
/// deny ("yes", "ok", "go", "sure", "approve" / "no", "nope", "deny"; any
/// case, trailing punctuation allowed). Anything else is `None`.
pub fn bare_answer(text: &str) -> Option<Choice> {
    let word: String = text
        .trim()
        .trim_end_matches(|c: char| c.is_ascii_punctuation() || c.is_whitespace())
        .to_lowercase();
    match word.as_str() {
        "yes" | "y" | "ok" | "okay" | "go" | "sure" | "approve" => Some(Choice::Once),
        "no" | "n" | "nope" | "deny" => Some(Choice::Deny),
        _ => None,
    }
}

#[async_trait]
pub trait Transport: Send + Sync {
    async fn send(&self, room: &str, text: &str) -> Result<String, GatewayError>;

    /// Add a reaction to an existing message, so the client can offer clickable
    /// options. Platforms without reactions ignore this.
    async fn react(&self, _room: &str, _target: &str, _key: &str) -> Result<(), GatewayError> {
        Ok(())
    }

    /// Send with an explicit idempotency key. Transports that can deduplicate
    /// natively (Matrix transaction ids) must use it; the default ignores it.
    async fn send_keyed(&self, room: &str, text: &str, _key: &str) -> Result<String, GatewayError> {
        self.send(room, text).await
    }

    /// Piece `index` of the reply to the message `reply_to`, with `key`
    /// as in [`Transport::send_keyed`] (empty: none). Platforms that point
    /// a reply at the message it answers do it here (Discord's
    /// `reply_to_mode`); the default sends it plainly.
    async fn send_reply(
        &self,
        room: &str,
        text: &str,
        key: &str,
        _reply_to: &str,
        _index: usize,
    ) -> Result<String, GatewayError> {
        if key.is_empty() {
            self.send(room, text).await
        } else {
            self.send_keyed(room, text, key).await
        }
    }
    /// A short, sanitized progress note. Default: a normal message.
    async fn notice(&self, room: &str, text: &str) -> Result<(), GatewayError> {
        self.send(room, text).await.map(|_| ())
    }

    /// Whether `edit` can replace an earlier message in place. Platforms that
    /// can (Matrix, Discord, Telegram) get one live activity message per
    /// turn; the others get notices.
    fn can_edit(&self) -> bool {
        false
    }

    /// Send a status message (a notice where the platform has one) and
    /// return its id, so `edit` can update it.
    async fn status(&self, room: &str, text: &str) -> Result<String, GatewayError> {
        self.send(room, text).await
    }

    /// Replace the text of a message sent with `status`. Only called when
    /// `can_edit` is true.
    async fn edit(&self, _room: &str, _event_id: &str, _text: &str) -> Result<(), GatewayError> {
        Err(GatewayError::Transport(
            "this platform cannot edit messages".into(),
        ))
    }

    /// Whether a reply may be posted early and edited as it is written
    /// (streaming). Default: when the platform can edit.
    fn can_stream(&self) -> bool {
        self.can_edit()
    }

    /// The least time between two edits of a streamed reply (the platform's
    /// rate limits decide).
    fn stream_every(&self) -> Duration {
        Duration::from_secs(3)
    }

    /// Replace the text of a reply sent with `send` (a streamed reply).
    /// `last`: the final text, worth waiting out a rate limit for; earlier
    /// edits may be dropped (the next one replaces them). Default: `edit`.
    async fn edit_reply(
        &self,
        room: &str,
        event_id: &str,
        text: &str,
        _last: bool,
    ) -> Result<(), GatewayError> {
        self.edit(room, event_id, text).await
    }

    /// What users type before a command here: `!` (Matrix clients keep `/`
    /// for themselves, Discord too) or `/` (Telegram).
    fn command_prefix(&self) -> &'static str {
        "!"
    }

    /// Whether `send_choices` attaches buttons. Without them, options are
    /// reaction pills and the message lists what each pill means.
    fn has_buttons(&self) -> bool {
        false
    }

    /// Whether the client takes a code fence of more than three backticks
    /// (CommonMark), so a fence longer than any backtick run inside keeps
    /// all the text inside it. Discord's does not: there the fence is three
    /// backticks and the text's own runs are broken up instead.
    fn long_fences(&self) -> bool {
        true
    }

    /// Send `text` with `offers` under it and return the message id.
    /// Default: the text, then each offer's emoji as a reaction pill on it
    /// (our own reactions never answer anything). The message is what
    /// counts: a pill that fails or takes too long is skipped, and so are
    /// the ones after it (the text says what to type instead).
    async fn send_choices(
        &self,
        room: &str,
        text: &str,
        offers: &Offers,
    ) -> Result<String, GatewayError> {
        let id = self.send(room, text).await?;
        for offer in &offers.options {
            if let Some(emoji) = &offer.emoji
                && tokio::time::timeout(PILL_WITHIN, self.react(room, &id, emoji))
                    .await
                    .is_err()
            {
                break;
            }
        }
        Ok(id)
    }

    /// Show that an answer is being written. Platforms with a typing
    /// indicator show it for a few seconds; the default does nothing.
    async fn typing(&self, _room: &str) -> Result<(), GatewayError> {
        Ok(())
    }

    /// How often to repeat [`Transport::typing`] while a turn runs (each call
    /// shows the indicator for a few seconds on most platforms).
    fn typing_every(&self) -> Duration {
        Duration::from_secs(4)
    }

    /// The indicator is no longer needed (the reply is out).
    async fn stop_typing(&self, _room: &str) -> Result<(), GatewayError> {
        Ok(())
    }

    /// Mark the user's message as read.
    async fn read_receipt(&self, _room: &str, _event_id: &str) -> Result<(), GatewayError> {
        Ok(())
    }

    /// A turn on the user's message started: show that it is being worked
    /// on (👀). Default: nothing.
    async fn mark_working(&self, _room: &str, _event_id: &str) -> Result<(), GatewayError> {
        Ok(())
    }

    /// The turn ended: take the working mark away and show how it went
    /// (✅ / ❌; nothing for a stopped turn). Default: nothing.
    async fn mark_done(
        &self,
        _room: &str,
        _event_id: &str,
        _outcome: TurnOutcome,
    ) -> Result<(), GatewayError> {
        Ok(())
    }

    /// Download (and, where needed, decrypt) media that came with an
    /// inbound message. Platforms without media refuse.
    async fn fetch_media(&self, _media: &Media) -> Result<Vec<u8>, GatewayError> {
        Err(GatewayError::Refused(
            "this transport cannot download media",
        ))
    }

    /// Upload a file and post it into the room; returns the event id.
    async fn send_media(
        &self,
        _room: &str,
        _media: &OutboundMedia,
    ) -> Result<String, GatewayError> {
        Err(GatewayError::Refused("this transport cannot send media"))
    }

    /// Several pictures and videos as one album where the platform has
    /// albums (Telegram: 2 to 10 items); one result per item, in order.
    /// Default: one after the other.
    async fn send_album(
        &self,
        room: &str,
        items: &[OutboundMedia],
    ) -> Vec<Result<String, GatewayError>> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(self.send_media(room, item).await);
        }
        out
    }

    /// Say that a message sent while a turn runs was taken (redirect,
    /// queue, steer). Default: a short notice; platforms with free
    /// reactions put the emoji on the message instead.
    async fn acknowledge(
        &self,
        room: &str,
        _event_id: &str,
        busy: Busy,
    ) -> Result<(), GatewayError> {
        self.notice(room, busy.note()).await
    }

    /// Remove one of our own messages (the activity message, with
    /// `cleanup_progress`). Platforms that cannot refuse.
    async fn delete(&self, _room: &str, _event_id: &str) -> Result<(), GatewayError> {
        Err(GatewayError::Refused(
            "this platform cannot delete messages",
        ))
    }

    /// The largest file [`Transport::fetch_media`] fetches, when the
    /// platform has its own limit.
    fn download_limit(&self) -> Option<u64> {
        None
    }

    /// Up to `limit` messages before `before` in `room`, oldest first, as
    /// (author, text): context for a mention in a busy channel. Default:
    /// none.
    async fn recent(
        &self,
        _room: &str,
        _before: &str,
        _limit: usize,
    ) -> Result<Vec<(String, String)>, GatewayError> {
        Ok(Vec::new())
    }

    /// Open a fresh thread named `title` in `room` (a forum topic, a
    /// Discord thread, a Matrix thread) for a conversation handed over from
    /// a terminal, post `opening` as its first message, and return the room
    /// id the thread is addressed by. `None`: the platform (or this room)
    /// has no threads; nothing was posted and the conversation goes to the
    /// room itself. Default: none.
    async fn open_thread(
        &self,
        _room: &str,
        _title: &str,
        _opening: &str,
    ) -> Result<Option<String>, GatewayError> {
        Ok(None)
    }

    /// Name the topic `room` is after its conversation's title (a Telegram
    /// topic in a private chat). `false`: nothing was renamed (no topic,
    /// or the platform does not rename). Default: nothing.
    async fn rename_thread(&self, _room: &str, _title: &str) -> Result<bool, GatewayError> {
        Ok(false)
    }
}

/// A shared transport is a transport, so one adapter can serve the gateway,
/// its approvals and the handler's notices.
#[async_trait]
impl<T: Transport + ?Sized> Transport for Arc<T> {
    async fn send(&self, room: &str, text: &str) -> Result<String, GatewayError> {
        (**self).send(room, text).await
    }
    async fn react(&self, room: &str, target: &str, key: &str) -> Result<(), GatewayError> {
        (**self).react(room, target, key).await
    }
    async fn send_keyed(&self, room: &str, text: &str, key: &str) -> Result<String, GatewayError> {
        (**self).send_keyed(room, text, key).await
    }
    async fn send_reply(
        &self,
        room: &str,
        text: &str,
        key: &str,
        reply_to: &str,
        index: usize,
    ) -> Result<String, GatewayError> {
        (**self).send_reply(room, text, key, reply_to, index).await
    }
    async fn notice(&self, room: &str, text: &str) -> Result<(), GatewayError> {
        (**self).notice(room, text).await
    }
    fn can_edit(&self) -> bool {
        (**self).can_edit()
    }
    async fn status(&self, room: &str, text: &str) -> Result<String, GatewayError> {
        (**self).status(room, text).await
    }
    async fn edit(&self, room: &str, event_id: &str, text: &str) -> Result<(), GatewayError> {
        (**self).edit(room, event_id, text).await
    }
    fn can_stream(&self) -> bool {
        (**self).can_stream()
    }
    fn stream_every(&self) -> Duration {
        (**self).stream_every()
    }
    async fn edit_reply(
        &self,
        room: &str,
        event_id: &str,
        text: &str,
        last: bool,
    ) -> Result<(), GatewayError> {
        (**self).edit_reply(room, event_id, text, last).await
    }
    fn command_prefix(&self) -> &'static str {
        (**self).command_prefix()
    }
    fn has_buttons(&self) -> bool {
        (**self).has_buttons()
    }
    fn long_fences(&self) -> bool {
        (**self).long_fences()
    }
    async fn send_choices(
        &self,
        room: &str,
        text: &str,
        offers: &Offers,
    ) -> Result<String, GatewayError> {
        (**self).send_choices(room, text, offers).await
    }
    async fn typing(&self, room: &str) -> Result<(), GatewayError> {
        (**self).typing(room).await
    }
    async fn fetch_media(&self, media: &Media) -> Result<Vec<u8>, GatewayError> {
        (**self).fetch_media(media).await
    }
    async fn send_media(&self, room: &str, media: &OutboundMedia) -> Result<String, GatewayError> {
        (**self).send_media(room, media).await
    }
    async fn send_album(
        &self,
        room: &str,
        items: &[OutboundMedia],
    ) -> Vec<Result<String, GatewayError>> {
        (**self).send_album(room, items).await
    }
    fn typing_every(&self) -> Duration {
        (**self).typing_every()
    }
    async fn stop_typing(&self, room: &str) -> Result<(), GatewayError> {
        (**self).stop_typing(room).await
    }
    async fn read_receipt(&self, room: &str, event_id: &str) -> Result<(), GatewayError> {
        (**self).read_receipt(room, event_id).await
    }
    async fn mark_working(&self, room: &str, event_id: &str) -> Result<(), GatewayError> {
        (**self).mark_working(room, event_id).await
    }
    async fn mark_done(
        &self,
        room: &str,
        event_id: &str,
        outcome: TurnOutcome,
    ) -> Result<(), GatewayError> {
        (**self).mark_done(room, event_id, outcome).await
    }
    async fn acknowledge(
        &self,
        room: &str,
        event_id: &str,
        busy: Busy,
    ) -> Result<(), GatewayError> {
        (**self).acknowledge(room, event_id, busy).await
    }
    async fn delete(&self, room: &str, event_id: &str) -> Result<(), GatewayError> {
        (**self).delete(room, event_id).await
    }
    fn download_limit(&self) -> Option<u64> {
        (**self).download_limit()
    }
    async fn recent(
        &self,
        room: &str,
        before: &str,
        limit: usize,
    ) -> Result<Vec<(String, String)>, GatewayError> {
        (**self).recent(room, before, limit).await
    }
    async fn open_thread(
        &self,
        room: &str,
        title: &str,
        opening: &str,
    ) -> Result<Option<String>, GatewayError> {
        (**self).open_thread(room, title, opening).await
    }
    async fn rename_thread(&self, room: &str, title: &str) -> Result<bool, GatewayError> {
        (**self).rename_thread(room, title).await
    }
}

/// Whether `url` is a proxy a chat platform's client can use
/// (`TELEGRAM_PROXY`, `DISCORD_PROXY`, `MATRIX_PROXY`): `http://`,
/// `https://`, `socks5://` or `socks5h://`, with a host. When not, the
/// reason, never the URL (it may carry a password).
pub fn check_proxy_url(url: &str) -> Result<(), String> {
    let url = url.trim();
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err("not a URL (use http://, https://, socks5:// or socks5h://)".into());
    };
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "socks5" | "socks5h") {
        return Err(format!(
            "the scheme `{}` is not http, https, socks5 or socks5h",
            scheme.chars().take(12).collect::<String>()
        ));
    }
    let host = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest);
    let host = host.split('/').next().unwrap_or("");
    if host.is_empty() || host.starts_with(':') {
        return Err("the proxy URL has no host".into());
    }
    Ok(())
}

/// Deterministic room → session mapping, so a restart resumes the same session
/// without a table.
pub fn session_for(platform: &str, room: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in room.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{platform}-{hash:08x}")
}

/// Progress notes collected during one turn. They are sent before the final
/// reply, deduplicated by tool name, and carry no arguments or output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    Allow,
    /// Allowed, and the human asked not to be asked again this session.
    AllowSession,
    Deny(String),
}

/// A human's answer to an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Once,
    Session,
    /// Allow, and save the rule the prompt showed (only where one was
    /// offered; elsewhere it counts as allowing once).
    Always,
    Deny,
}

/// The answer to [`Approvals::request_offering`]: an [`Approval`], or
/// "allow always" when the prompt offered a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answered {
    Approval(Approval),
    /// Allowed, and the human chose to save the rule shown.
    Always,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Resolve {
    Applied,
    Unknown,
    Unauthorized,
    Expired,
}

struct Pending {
    room: String,
    tx: tokio::sync::oneshot::Sender<Choice>,
    deadline: std::time::Instant,
    /// Carried by this prompt's buttons; a press with another token (an
    /// old prompt, a forged id) never answers it.
    token: String,
}

impl Choice {
    /// The id of this choice's button.
    pub fn offer_id(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Session => "session",
            Self::Always => "always",
            Self::Deny => "deny",
        }
    }

    pub fn from_offer_id(id: &str) -> Option<Self> {
        match id {
            "once" => Some(Self::Once),
            "session" => Some(Self::Session),
            "always" => Some(Self::Always),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }

    /// The choice a reaction pill stands for, or `None` for any other key
    /// (ignored: the fail-closed direction). Clients add variation selectors
    /// to emoji (Element sends "✅️", not "✅"), so those are dropped first.
    pub fn from_reaction(key: &str) -> Option<Self> {
        let key: String = key
            .trim()
            .chars()
            .filter(|c| !matches!(c, '\u{fe0f}' | '\u{fe0e}'))
            .collect();
        match key.trim() {
            "🔁" | "🔂" | "♾" | "session" => Some(Self::Session),
            "📌" | "always" => Some(Self::Always),
            "✅" | "✔" | "☑" | "👍" | "yes" | "allow" | "y" => Some(Self::Once),
            "❌" | "✖" | "☒" | "👎" | "no" | "deny" | "n" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// The longest `!deny <reason>` passed on (characters).
const MAX_DENY_REASON: usize = 2000;

/// What the session option covers when the caller does not say.
const SESSION_SCOPE: &str = "for this session";

/// Characters of a command an approval prompt shows in the chat: the prompt
/// stays one message on every platform (Discord takes 2,000 characters, the
/// options included). A longer command is cut there, the prompt says so,
/// and all of it goes out as a file just before, so the person can read the
/// whole command before answering.
pub const APPROVAL_INLINE_CHARS: usize = 1500;

/// Characters of a whole approval prompt (the command, why it asks, the
/// options): one Discord message (2,000) with room to spare. A command that
/// would take it past this is cut, at most to [`APPROVAL_INLINE_CHARS`],
/// shorter when the rest is long.
pub const APPROVAL_PROMPT_CHARS: usize = 1900;

/// Characters of a cut command a prompt always shows, however long the rest.
const APPROVAL_MIN_SHOWN: usize = 200;

/// `text` without a run of three backticks (a zero-width space breaks each
/// one up), for a client whose code fences are always three backticks: no
/// text inside can close the fence early.
fn without_fence_runs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = 0;
    for c in text.chars() {
        if c == '`' {
            if run == 2 {
                out.push('\u{200b}');
                run = 0;
            }
            run += 1;
        } else {
            run = 0;
        }
        out.push(c);
    }
    out
}

/// The options under an approval prompt.
fn approval_offers(token: String, offer_session: bool, offer_always: bool) -> Offers {
    let offer = |choice: Choice, label: &str, emoji: &str, style| Offer {
        id: choice.offer_id().into(),
        label: label.into(),
        emoji: Some(emoji.into()),
        style,
    };
    let mut options = Vec::new();
    if offer_session {
        options.push(offer(
            Choice::Once,
            "✅ Allow once",
            "✅",
            OfferStyle::Success,
        ));
        options.push(offer(
            Choice::Session,
            "🔁 Allow for this session",
            "🔁",
            OfferStyle::Primary,
        ));
    } else {
        options.push(offer(Choice::Once, "✅ Allow", "✅", OfferStyle::Success));
    }
    if offer_always {
        options.push(offer(
            Choice::Always,
            "📌 Always allow",
            "📌",
            OfferStyle::Secondary,
        ));
    }
    options.push(offer(Choice::Deny, "❌ Deny", "❌", OfferStyle::Danger));
    Offers { token, options }
}

/// Approvals live in the chat, which means the reply itself is the authority.
/// Everything here fails closed: an unauthorized reaction, an unknown target,
/// a send failure, or a timeout all end in `Deny`.
pub struct Approvals {
    transport: Arc<dyn Transport>,
    timeout: Duration,
    seq: AtomicU64,
    pending: Mutex<HashMap<String, Pending>>,
    /// What the human said with a denial (`!deny <reason>`), by prompt,
    /// until the waiting call reads it.
    reasons: Mutex<HashMap<String, String>>,
    /// How long posting a prompt may take ([`APPROVAL_POST_WITHIN`]).
    post_within: Mutex<Duration>,
}

/// How long posting an approval prompt may take (its file, when the command
/// is long, and the prompt itself, each). A prompt that is not in the chat
/// by then is a refusal: nobody can answer what they cannot see, and the
/// turn must not wait for a platform that does not answer.
pub const APPROVAL_POST_WITHIN: Duration = Duration::from_secs(90);

/// How long seeding one reaction pill under a message may take. The pills
/// are a convenience (the message says what to type instead), so a slow one
/// is skipped.
const PILL_WITHIN: Duration = Duration::from_secs(10);

/// How long telling a room that a prompt could not be posted, or ran out,
/// may take.
const POST_FAILURE_NOTE_WITHIN: Duration = Duration::from_secs(30);

/// How long an approval waits for its answer, as a prompt says it: "5 min",
/// "90 s", "1 h 30 min".
pub fn spoken_wait(wait: Duration) -> String {
    let seconds = wait.as_secs().max(1);
    match (seconds / 3600, seconds % 3600 / 60, seconds % 60) {
        (0, 0, s) => format!("{s} s"),
        (0, m, 0) => format!("{m} min"),
        (0, 1, s) => format!("{} s", 60 + s),
        (0, m, s) => format!("{m} min {s} s"),
        (h, 0, _) => format!("{h} h"),
        (h, m, _) => format!("{h} h {m} min"),
    }
}

impl Approvals {
    pub fn new(transport: Arc<dyn Transport>, timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            transport,
            timeout,
            seq: AtomicU64::new(0),
            pending: Mutex::new(HashMap::new()),
            reasons: Mutex::new(HashMap::new()),
            post_within: Mutex::new(APPROVAL_POST_WITHIN),
        })
    }

    /// Give a prompt `within` to be posted instead of
    /// [`APPROVAL_POST_WITHIN`].
    pub fn posting_within(self: Arc<Self>, within: Duration) -> Arc<Self> {
        *self.post_within.lock().unwrap() = within;
        self
    }

    /// The prompt for `name` could not be posted (`why`): the call is
    /// refused, and the room is told so beside the turn (which does not
    /// wait for a platform that may still not answer). The note names the
    /// tool only: the command was never shown, and is not shown here.
    fn refuse_unposted(&self, room: &str, name: &str, id: u64, why: &str) -> Answered {
        eprintln!("approval {id}: the prompt could not be posted: {why}");
        let (transport, room) = (self.transport.clone(), room.to_string());
        let note = format!(
            "⚠️ I could not post the approval prompt for {name} here ({why}), so I did not run \
             it. Nothing was approved."
        );
        tokio::spawn(async move {
            match tokio::time::timeout(POST_FAILURE_NOTE_WITHIN, transport.notice(&room, &note))
                .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("approval {id}: the room could not be told: {e}"),
                Err(_) => eprintln!("approval {id}: the room could not be told in time"),
            }
        });
        Answered::Approval(Approval::Deny(format!("could not ask for approval: {why}")))
    }

    /// Refuse the prompt posted as `target`, passing what the human said
    /// to the model (`!deny <reason>`). The same checks as any answer.
    pub fn deny_with_reason(
        &self,
        access: &Access,
        room: &str,
        sender: &str,
        roles: &[String],
        target: &str,
        reason: &str,
    ) -> Resolve {
        if !access.may_approve_as(sender, roles) {
            return Resolve::Unauthorized;
        }
        let reason: String = reason.trim().chars().take(MAX_DENY_REASON).collect();
        if !reason.is_empty() {
            self.reasons
                .lock()
                .unwrap()
                .insert(target.to_string(), reason);
        }
        let resolved = self.resolve_choice_as(access, room, sender, roles, target, Choice::Deny);
        if resolved != Resolve::Applied {
            self.reasons.lock().unwrap().remove(target);
        }
        resolved
    }

    /// What a denial of `target` tells the model.
    fn denial(&self, target: &str) -> String {
        match self.reasons.lock().unwrap().remove(target) {
            Some(reason) => format!("the user said no in the chat, and said: {reason}"),
            None => "denied in chat".into(),
        }
    }

    pub async fn request(&self, room: &str, name: &str, summary: &str) -> Approval {
        self.request_with(room, name, summary, true).await
    }

    /// Ask in `room`. With `offer_session`, a third option allows the same
    /// thing for the rest of the session; dangerous commands get only two.
    pub async fn request_with(
        &self,
        room: &str,
        name: &str,
        summary: &str,
        offer_session: bool,
    ) -> Approval {
        self.request_scoped(room, name, summary, offer_session.then_some(SESSION_SCOPE))
            .await
    }

    /// Like [`Self::request_with`], with the session option saying what it
    /// covers (`"this exact command for the rest of the session"`), so nobody
    /// expects it to cover more than it does.
    pub async fn request_scoped(
        &self,
        room: &str,
        name: &str,
        summary: &str,
        session_scope: Option<&str>,
    ) -> Approval {
        match self
            .request_offering(room, name, summary, session_scope, None)
            .await
        {
            Answered::Approval(approval) => approval,
            Answered::Always => Approval::Allow,
        }
    }

    /// Like [`Self::request_scoped`], also offering "allow always" with the
    /// exact rule it saves (`always`), shown before anyone answers.
    pub async fn request_offering(
        &self,
        room: &str,
        name: &str,
        summary: &str,
        session_scope: Option<&str>,
        always: Option<&str>,
    ) -> Answered {
        self.request_with_reason(room, name, None, summary, session_scope, always)
            .await
    }

    /// Like [`Self::request_offering`], with `reason` (why it asks: a
    /// dangerous command's warning, the process that gets the input …) on
    /// its own line above the command. A command longer than
    /// [`APPROVAL_INLINE_CHARS`] is shown in part, the prompt says so, and
    /// all of it is sent as `approval-<ref>.txt` just before the prompt.
    pub async fn request_with_reason(
        &self,
        room: &str,
        name: &str,
        reason: Option<&str>,
        summary: &str,
        session_scope: Option<&str>,
        always: Option<&str>,
    ) -> Answered {
        let offer_session = session_scope.is_some();
        let scope = session_scope.unwrap_or(SESSION_SCOPE);
        let id = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let post_within = *self.post_within.lock().unwrap();
        let p = self.transport.command_prefix();
        // One option per line: the reaction pills under the message are laid
        // out by the client, the legend above them is ours to make readable.
        // Buttons carry their own labels.
        let options = match (self.transport.has_buttons(), offer_session) {
            (false, true) => format!(
                "✅ allow once\n🔁 allow {scope}\n❌ deny\n\
                 Or type {p}approve, {p}approve session or {p}deny."
            ),
            // No session grant here (a dangerous command, or a tool of an
            // untrusted server: the line above says which).
            (false, false) => format!(
                "⚠️ I ask for this one every time.\n✅ allow\n❌ deny\n\
                 Or type {p}approve or {p}deny."
            ),
            (true, true) if scope == SESSION_SCOPE => {
                format!("Press a button, or type {p}approve, {p}approve session or {p}deny.")
            }
            (true, true) => format!(
                "🔁 allows {scope}.\n\
                 Press a button, or type {p}approve, {p}approve session or {p}deny."
            ),
            (true, false) => format!(
                "⚠️ I ask for this one every time.\nPress a button, or type {p}approve or {p}deny."
            ),
        };
        // "Always" names the exact rule it saves before anyone presses it.
        let options = match always {
            Some(rule) => format!(
                "📌 always allow: saves the rule `{rule}`, so commands it covers run without \
                 asking ({p}approve always)\n{options}"
            ),
            None => options,
        };
        // Secrets masked first, in the command and the reason: a cut or an
        // escape must never leave a piece of one that the masking of the
        // whole message no longer recognises.
        let summary = casper_core::redact(summary);
        // Shown as written: outside the fence its Markdown would render (two
        // `~` in `~/.config … ~/.config` struck the paths through).
        let reason = reason
            .filter(|r| !r.trim().is_empty())
            .map(|r| {
                format!(
                    "{}\n",
                    activity::escape_inline(&casper_core::redact(r.trim()))
                )
            })
            .unwrap_or_default();
        // The command sits in a fence nothing inside it can close, so a client
        // that renders Markdown still shows exactly what is being approved.
        let long_fences = self.transport.long_fences();
        let fenced = |text: &str| -> (String, String) {
            if long_fences {
                let longest = text.split(|c| c != '`').map(str::len).max().unwrap_or(0);
                ("`".repeat(longest.max(2) + 1), text.to_string())
            } else {
                ("```".to_string(), without_fence_runs(text))
            }
        };
        // How long there is to answer, and what no answer means, in every
        // prompt.
        let wait = spoken_wait(self.timeout);
        let compose = |fence: &str, shown: &str, cut: &str| {
            format!(
                "Approval needed for {name}:\n{reason}{fence}\n{shown}\n{fence}\n{cut}⏳ {wait} to \
                 answer, then it counts as denied.\n{options} (ref {id})"
            )
        };
        let (fence, shown) = fenced(&summary);
        let whole = compose(&fence, &shown, "");
        let text = if whole.chars().count() <= APPROVAL_PROMPT_CHARS {
            whole
        } else {
            // Longer than one message carries: its start here, all of it in a
            // file sent just before (masked like the prompt), so nobody
            // approves what they cannot see.
            let total = summary.chars().count();
            let file = format!("approval-{id}.txt");
            let media = OutboundMedia {
                kind: MediaKind::File,
                bytes: summary.clone().into_bytes(),
                mime: "text/plain".into(),
                name: file.clone(),
                voice: false,
            };
            let lines = match summary.lines().count() {
                1 => "1 line".to_string(),
                n => format!("{n} lines"),
            };
            let sent =
                match tokio::time::timeout(post_within, self.transport.send_media(room, &media))
                    .await
                {
                    Ok(Ok(_)) => true,
                    Ok(Err(e)) => {
                        eprintln!("approval {id}: its file could not be sent: {e}");
                        false
                    }
                    Err(_) => {
                        eprintln!("approval {id}: its file could not be sent in time");
                        false
                    }
                };
            let note = |shown: usize| {
                if sent {
                    format!(
                        "✂️ Cut short: this is the first {shown} of {total} characters \
                         ({lines}). All of it is in {file}, just above.\n"
                    )
                } else {
                    format!(
                        "✂️ Cut short: this is the first {shown} of {total} characters \
                         ({lines}), and the rest could not be sent. Deny it if you need to see \
                         all of it.\n"
                    )
                }
            };
            // As much of the start as fits beside the rest of the prompt (at
            // most APPROVAL_INLINE_CHARS), so it stays one message.
            let mut keep = APPROVAL_INLINE_CHARS.min(total);
            loop {
                let head: String = summary.chars().take(keep).collect();
                let (fence, shown) = fenced(&head);
                let text = compose(&fence, &shown, &note(keep));
                let over = text.chars().count().saturating_sub(APPROVAL_PROMPT_CHARS);
                if over == 0 || keep <= APPROVAL_MIN_SHOWN {
                    break text;
                }
                keep = keep.saturating_sub(over).max(APPROVAL_MIN_SHOWN);
            }
        };
        // Buttons where the platform has them; otherwise the options are
        // pre-seeded as reactions on our own message, which the client shows
        // as pills. Our own reactions are from the bot, so `resolve` ignores
        // them.
        let offers = approval_offers(chat::new_token('a'), offer_session, always.is_some());
        // Posted within `post_within`, or refused: an error and a platform
        // that does not answer both end in `Deny`, never in a call that
        // runs unseen or a turn that waits without end.
        let posting = self.transport.send_choices(room, &text, &offers);
        let event_id = match tokio::time::timeout(post_within, posting).await {
            Ok(Ok(id)) => id,
            Ok(Err(e)) => return self.refuse_unposted(room, name, id, &e.to_string()),
            Err(_) => {
                let why = format!(
                    "the chat did not take the prompt within {}s",
                    post_within.as_secs().max(1)
                );
                return self.refuse_unposted(room, name, id, &why);
            }
        };

        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending.lock().unwrap().insert(
            event_id.clone(),
            Pending {
                room: room.to_string(),
                tx,
                deadline: std::time::Instant::now() + self.timeout,
                token: offers.token,
            },
        );
        Answered::Approval(match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(Choice::Always)) if always.is_some() => return Answered::Always,
            Ok(Ok(Choice::Once | Choice::Always)) => Approval::Allow,
            Ok(Ok(Choice::Session)) if offer_session => Approval::AllowSession,
            Ok(Ok(Choice::Session)) => Approval::Allow,
            Ok(Ok(Choice::Deny)) => Approval::Deny(self.denial(&event_id)),
            Ok(Err(_)) => Approval::Deny("approval channel closed".into()),
            Err(_) => {
                self.pending.lock().unwrap().remove(&event_id);
                // Said in the chat, beside the turn: a prompt never runs
                // out without a word.
                let (transport, room) = (self.transport.clone(), room.to_string());
                let note = format!("⌛ No answer within {wait}: {name} was not run.");
                tokio::spawn(async move {
                    let said = transport.notice(&room, &note);
                    if !matches!(
                        tokio::time::timeout(POST_FAILURE_NOTE_WITHIN, said).await,
                        Ok(Ok(()))
                    ) {
                        eprintln!("approval {id}: the room could not be told that it ran out");
                    }
                });
                Approval::Deny("approval timed out".into())
            }
        })
    }

    /// A reaction arrives as (room, sender, target event, allow).
    /// The most recent approval waiting in `room`, for `!approve` / `!deny`.
    pub fn pending_for_room(&self, room: &str) -> Option<String> {
        let pending = self.pending.lock().unwrap();
        pending
            .iter()
            .filter(|(_, entry)| entry.room == room)
            .max_by_key(|(_, entry)| entry.deadline)
            .map(|(target, _)| target.clone())
    }

    /// The room the prompt posted as `target` waits in (a platform may
    /// report a press on it from the thread's room).
    pub fn room_of(&self, target: &str) -> Option<String> {
        self.pending
            .lock()
            .unwrap()
            .get(target)
            .map(|entry| entry.room.clone())
    }

    pub fn resolve(
        &self,
        access: &Access,
        room: &str,
        sender: &str,
        target: &str,
        allow: bool,
    ) -> Resolve {
        let choice = if allow { Choice::Once } else { Choice::Deny };
        self.resolve_choice(access, room, sender, target, choice)
    }

    /// A button press. `token` and `option` come from the button's data and
    /// `target` is the message the button sits on: only the prompt that
    /// posted that message with that token, in that room, is answered, and
    /// only by an allowed user who is not the bot.
    pub fn resolve_offer(
        &self,
        access: &Access,
        room: &str,
        sender: &str,
        target: &str,
        token: &str,
        option: &str,
    ) -> Resolve {
        self.resolve_offer_as(access, room, sender, &[], target, token, option)
    }

    /// [`Self::resolve_offer`] for a presser with `roles` (Discord): members
    /// of an allowed role answer like listed users.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_offer_as(
        &self,
        access: &Access,
        room: &str,
        sender: &str,
        roles: &[String],
        target: &str,
        token: &str,
        option: &str,
    ) -> Resolve {
        if !access.may_approve_as(sender, roles) {
            return Resolve::Unauthorized;
        }
        let Some(choice) = Choice::from_offer_id(option) else {
            return Resolve::Unknown;
        };
        let bound = self
            .pending
            .lock()
            .unwrap()
            .get(target)
            .is_some_and(|entry| entry.token == token);
        if !bound {
            return Resolve::Unknown;
        }
        self.resolve_choice_as(access, room, sender, roles, target, choice)
    }

    pub fn resolve_choice(
        &self,
        access: &Access,
        room: &str,
        sender: &str,
        target: &str,
        choice: Choice,
    ) -> Resolve {
        self.resolve_choice_as(access, room, sender, &[], target, choice)
    }

    /// [`Self::resolve_choice`] for a sender with `roles`.
    pub fn resolve_choice_as(
        &self,
        access: &Access,
        room: &str,
        sender: &str,
        roles: &[String],
        target: &str,
        choice: Choice,
    ) -> Resolve {
        if !access.may_approve_as(sender, roles) {
            return Resolve::Unauthorized;
        }
        let mut pending = self.pending.lock().unwrap();
        let Some(entry) = pending.get(target) else {
            return Resolve::Unknown;
        };
        if entry.room != room {
            return Resolve::Unknown;
        }
        if std::time::Instant::now() > entry.deadline {
            pending.remove(target);
            return Resolve::Expired;
        }
        let entry = pending.remove(target).unwrap();
        let _ = entry.tx.send(choice);
        Resolve::Applied
    }
}

#[derive(Default)]
pub struct Progress {
    session: String,
    notices: std::sync::Mutex<Vec<String>>,
    seen: std::sync::Mutex<BTreeSet<String>>,
    room: String,
    approvals: Option<Arc<Approvals>>,
    /// Set when the platform can edit: activity messages, kept current.
    live: Option<Arc<dyn Transport>>,
    /// How much of the activity shows (`progress`).
    mode: ProgressMode,
    /// Characters of a call's preview in `all` and `new` (0: the default,
    /// [`DEFAULT_PREVIEW_LENGTH`]).
    preview_len: usize,
    /// No activity at all (`progress = off`): no message, no notices.
    quiet: bool,
    /// The most characters an activity message holds (0: no limit); a full
    /// one is finished and the next lines go into a new one.
    max_chars: usize,
    /// Messages posted in each room through the gateway, beyond the
    /// activity messages: something posted under an activity message (the
    /// model's text before a call, a notice, a question) finishes it, and
    /// the next lines go into a new one under it.
    posts: Option<Arc<Posts>>,
    state: tokio::sync::Mutex<LiveState>,
    /// Set when replies stream: where, and the most characters per message.
    stream_to: Option<(Arc<dyn Transport>, usize)>,
    stream: tokio::sync::Mutex<Stream>,
    /// Where text the model writes before a tool call goes when it was not
    /// streamed into the chat (see [`Progress::deliver_preamble`]), and the
    /// most characters per message.
    say_to: Option<(Arc<dyn Transport>, usize)>,
    /// Text the model wrote since the last tool call, streamed or not.
    preamble: std::sync::Mutex<String>,
    /// A streamed reply stops growing new messages past this many (a long
    /// reply goes out as a file at the end); 0: no cap.
    stream_cap: usize,
    /// The message being answered: a streamed reply points at it where the
    /// platform does that.
    reply_to: Option<String>,
    /// How long the platform gets to take one message the turn posts on
    /// its way (zero: [`ON_THE_WAY_WITHIN`]).
    send_within: Duration,
}

/// How long the platform gets to take one message a turn posts on its way
/// (a tool line, the text before a call, a piece of a streamed reply), by
/// default. Every transport has time limits of its own; this one holds
/// whatever the transport does, so a turn never waits without end for a
/// message that only says what it is doing: it goes on without it.
pub const ON_THE_WAY_WITHIN: Duration = Duration::from_secs(90);

/// A reply being streamed: posted once it has been written for a while,
/// then edited as it grows (one message per chunk).
#[derive(Default)]
struct Stream {
    /// Everything written since the stream started.
    text: String,
    /// The messages posted for it, and what each shows.
    ids: Vec<String>,
    shown: Vec<String>,
    first: Option<std::time::Instant>,
    last: Option<std::time::Instant>,
    /// Posting failed: no more streaming this turn (the reply is still
    /// delivered whole at the end).
    broken: bool,
}

/// A reply is posted early only once it has been written for this long:
/// quick replies arrive whole, as before, and a preamble before a tool
/// call is not posted on its own.
const STREAM_AFTER: Duration = Duration::from_secs(2);

/// Shown at the end of a reply that is still being written.
const WRITING: &str = " …";

/// The part of a reply that can be shown while it streams: up to the last
/// whitespace, so a word (or a secret, which redaction must see whole) is
/// never shown half written.
fn streamable(text: &str) -> &str {
    match text.rfind(char::is_whitespace) {
        Some(at) => text[..at].trim_end(),
        None => "",
    }
}

#[derive(Default)]
struct LiveState {
    /// The turn's activity messages, oldest first; new lines go to the last.
    segments: Vec<Segment>,
    /// When an activity message was last written: edits come at most every
    /// [`EDIT_EVERY`], whichever message they are for.
    rendered: Option<std::time::Instant>,
    /// "⏳ still working — N min" under the newest activity message, on
    /// long turns.
    footer: Option<String>,
    /// Messages posted in the room (see [`Progress::posts`]) when the last
    /// line was added.
    posts_seen: u64,
}

/// One activity message and its lines.
#[derive(Default)]
struct Segment {
    message: Option<String>,
    steps: Vec<Step>,
    /// Changed since it was last written.
    dirty: bool,
}

/// Messages posted per room through a gateway's transport, not counting the
/// activity messages (`status`, `edit`).
#[derive(Default)]
pub(crate) struct Posts(Mutex<HashMap<String, u64>>);

impl Posts {
    fn bump(&self, room: &str) {
        if let Ok(mut rooms) = self.0.lock() {
            *rooms.entry(room.to_string()).or_default() += 1;
        }
    }

    /// How many messages went into `room` so far.
    fn count(&self, room: &str) -> u64 {
        self.0
            .lock()
            .map(|rooms| rooms.get(room).copied().unwrap_or(0))
            .unwrap_or(0)
    }
}

/// A transport that counts what is posted in each room (see [`Posts`]).
/// The gateway sends through one, and so should everything that posts into
/// its rooms while turns run (notices, questions, the outbox): see
/// [`Gateway::shared_transport`].
struct Counted {
    inner: Arc<dyn Transport>,
    posts: Arc<Posts>,
}

impl Counted {
    fn count<T>(&self, room: &str, sent: Result<T, GatewayError>) -> Result<T, GatewayError> {
        if sent.is_ok() {
            self.posts.bump(room);
        }
        sent
    }
}

#[async_trait]
impl Transport for Counted {
    async fn send(&self, room: &str, text: &str) -> Result<String, GatewayError> {
        self.count(room, self.inner.send(room, text).await)
    }

    async fn send_keyed(&self, room: &str, text: &str, key: &str) -> Result<String, GatewayError> {
        self.count(room, self.inner.send_keyed(room, text, key).await)
    }

    async fn send_reply(
        &self,
        room: &str,
        text: &str,
        key: &str,
        reply_to: &str,
        index: usize,
    ) -> Result<String, GatewayError> {
        let sent = self
            .inner
            .send_reply(room, text, key, reply_to, index)
            .await;
        self.count(room, sent)
    }

    async fn react(&self, room: &str, target: &str, key: &str) -> Result<(), GatewayError> {
        self.inner.react(room, target, key).await
    }

    async fn notice(&self, room: &str, text: &str) -> Result<(), GatewayError> {
        self.count(room, self.inner.notice(room, text).await)
    }

    fn can_edit(&self) -> bool {
        self.inner.can_edit()
    }

    async fn status(&self, room: &str, text: &str) -> Result<String, GatewayError> {
        self.inner.status(room, text).await
    }

    async fn edit(&self, room: &str, event_id: &str, text: &str) -> Result<(), GatewayError> {
        self.inner.edit(room, event_id, text).await
    }

    fn can_stream(&self) -> bool {
        self.inner.can_stream()
    }

    fn stream_every(&self) -> Duration {
        self.inner.stream_every()
    }

    async fn edit_reply(
        &self,
        room: &str,
        event_id: &str,
        text: &str,
        last: bool,
    ) -> Result<(), GatewayError> {
        self.inner.edit_reply(room, event_id, text, last).await
    }

    fn command_prefix(&self) -> &'static str {
        self.inner.command_prefix()
    }

    fn has_buttons(&self) -> bool {
        self.inner.has_buttons()
    }

    fn long_fences(&self) -> bool {
        self.inner.long_fences()
    }

    async fn send_choices(
        &self,
        room: &str,
        text: &str,
        offers: &Offers,
    ) -> Result<String, GatewayError> {
        self.count(room, self.inner.send_choices(room, text, offers).await)
    }

    async fn typing(&self, room: &str) -> Result<(), GatewayError> {
        self.inner.typing(room).await
    }

    fn typing_every(&self) -> Duration {
        self.inner.typing_every()
    }

    async fn stop_typing(&self, room: &str) -> Result<(), GatewayError> {
        self.inner.stop_typing(room).await
    }

    async fn read_receipt(&self, room: &str, event_id: &str) -> Result<(), GatewayError> {
        self.inner.read_receipt(room, event_id).await
    }

    async fn mark_working(&self, room: &str, event_id: &str) -> Result<(), GatewayError> {
        self.inner.mark_working(room, event_id).await
    }

    async fn mark_done(
        &self,
        room: &str,
        event_id: &str,
        outcome: TurnOutcome,
    ) -> Result<(), GatewayError> {
        self.inner.mark_done(room, event_id, outcome).await
    }

    async fn fetch_media(&self, media: &Media) -> Result<Vec<u8>, GatewayError> {
        self.inner.fetch_media(media).await
    }

    async fn send_media(&self, room: &str, media: &OutboundMedia) -> Result<String, GatewayError> {
        self.count(room, self.inner.send_media(room, media).await)
    }

    async fn send_album(
        &self,
        room: &str,
        items: &[OutboundMedia],
    ) -> Vec<Result<String, GatewayError>> {
        let sent = self.inner.send_album(room, items).await;
        if sent.iter().any(Result::is_ok) {
            self.posts.bump(room);
        }
        sent
    }

    async fn acknowledge(
        &self,
        room: &str,
        event_id: &str,
        busy: Busy,
    ) -> Result<(), GatewayError> {
        self.inner.acknowledge(room, event_id, busy).await
    }

    async fn delete(&self, room: &str, event_id: &str) -> Result<(), GatewayError> {
        self.inner.delete(room, event_id).await
    }

    fn download_limit(&self) -> Option<u64> {
        self.inner.download_limit()
    }

    async fn recent(
        &self,
        room: &str,
        before: &str,
        limit: usize,
    ) -> Result<Vec<(String, String)>, GatewayError> {
        self.inner.recent(room, before, limit).await
    }

    async fn open_thread(
        &self,
        room: &str,
        title: &str,
        opening: &str,
    ) -> Result<Option<String>, GatewayError> {
        self.inner.open_thread(room, title, opening).await
    }

    async fn rename_thread(&self, room: &str, title: &str) -> Result<bool, GatewayError> {
        self.inner.rename_thread(room, title).await
    }
}

/// Minimum time between edits of the activity message; the last state is
/// always written by `finish`. Homeservers allow a burst of about ten events
/// and then one every few seconds, so a busy turn must not edit faster.
const EDIT_EVERY: Duration = Duration::from_secs(3);

/// An icon per tool family, so a glance tells reading from writing from
/// running.
pub fn tool_icon(name: &str) -> &'static str {
    match name {
        "read_file" => "📖",
        "write_file" | "edit_file" => "✏️",
        "bash" => "💻",
        "web_fetch" => "🌐",
        "web_search" => "🔍",
        "browser" => "🧭",
        "source_query" => "🔎",
        "skill_view" | "skill_create" => "📚",
        "memory" | "hindsight" | "mnemosyne" | "honcho" | "mem0" | "supermemory" | "retaindb"
        | "byterover" | "cognee" => "🧠",
        n if [
            "hindsight_",
            "mnemosyne_",
            "honcho_",
            "mem0_",
            "supermemory_",
            "retaindb_",
            "brv_",
            "cognee_",
        ]
        .iter()
        .any(|p| n.starts_with(p)) =>
        {
            "🧠"
        }
        "checkpoint" => "💾",
        "task" => "🤝",
        "text_to_speech" => "🔊",
        n if n.starts_with("mcp") => "🔌",
        _ => "⚙️",
    }
}

impl Progress {
    pub fn new(session: impl Into<String>) -> Self {
        Self {
            session: session.into(),
            ..Default::default()
        }
    }

    pub fn session(&self) -> &str {
        &self.session
    }

    /// Show every call in full (`verbose`) or with a short preview (`all`).
    pub fn set_detailed(&mut self, detailed: bool) {
        self.mode = if detailed {
            ProgressMode::Verbose
        } else {
            ProgressMode::All
        };
    }

    /// How much of the activity to show (`progress`).
    pub fn set_mode(&mut self, mode: ProgressMode) {
        self.mode = mode;
        self.quiet = mode == ProgressMode::Off;
        if self.quiet {
            self.live = None;
        }
    }

    /// Characters of a call's preview in `all` and `new` (0: the default,
    /// [`DEFAULT_PREVIEW_LENGTH`]).
    pub fn set_preview_length(&mut self, chars: usize) {
        self.preview_len = chars;
    }

    fn verbose(&self) -> bool {
        self.mode == ProgressMode::Verbose
    }

    /// `send`, as a failed send when the platform has not taken it in time
    /// ([`ON_THE_WAY_WITHIN`]): what a turn posts on its way never holds
    /// the turn up for good.
    async fn in_time<T>(
        &self,
        send: impl std::future::Future<Output = Result<T, GatewayError>>,
    ) -> Result<T, GatewayError> {
        let within = if self.send_within.is_zero() {
            ON_THE_WAY_WITHIN
        } else {
            self.send_within
        };
        match tokio::time::timeout(within, send).await {
            Ok(sent) => sent,
            Err(_) => Err(GatewayError::Unavailable(format!(
                "the chat did not take the message within {}s",
                within.as_secs().max(1)
            ))),
        }
    }

    /// The newest activity message, once one was posted.
    pub async fn activity_message(&self) -> Option<String> {
        let state = self.state.lock().await;
        state.segments.iter().rev().find_map(|s| s.message.clone())
    }

    /// Every activity message of the turn, oldest first (for
    /// `cleanup_progress`).
    pub async fn activity_messages(&self) -> Vec<String> {
        let state = self.state.lock().await;
        state
            .segments
            .iter()
            .filter_map(|s| s.message.clone())
            .collect()
    }

    /// The turn is over without [`Self::finish`] (it failed): the newest
    /// activity message no longer says "still working". Its lines stay as
    /// they are (a call that was running is not marked as finished).
    pub async fn stop_saying_still_working(&self) {
        let mut state = self.state.lock().await;
        if state.footer.take().is_none() {
            return;
        }
        if let Some(last) = state.segments.len().checked_sub(1)
            && !state.segments[last].steps.is_empty()
        {
            self.render(&mut state, last, true).await;
        }
    }

    /// The activity messages that never showed a line of their own: all
    /// they said was "still working", which is over once the reply is out.
    pub async fn bare_activity_messages(&self) -> Vec<String> {
        let state = self.state.lock().await;
        state
            .segments
            .iter()
            .filter(|s| s.steps.is_empty())
            .filter_map(|s| s.message.clone())
            .collect()
    }

    /// A long turn is still running after `elapsed`: say so under the
    /// newest activity (posting an activity message if there is none yet).
    pub async fn heartbeat(&self, elapsed: Duration) {
        if self.live.is_none() {
            return;
        }
        let minutes = (elapsed.as_secs() / 60).max(1);
        let mut state = self.state.lock().await;
        state.footer = Some(format!("⏳ still working — {minutes} min"));
        if state.segments.is_empty() {
            state.segments.push(Segment::default());
        }
        let last = state.segments.len() - 1;
        self.render(&mut state, last, true).await;
    }

    /// True when progress is one live, edited message (no separate notices).
    pub fn is_live(&self) -> bool {
        self.live.is_some()
    }

    /// A tool call started; `summary` is the loop's one-line summary of it.
    /// Without the arguments the summary stands in for them (see
    /// [`Self::step_started_with`]).
    pub async fn step_started(&self, name: &str, summary: &str) {
        self.step_started_with(name, summary, &serde_json::Value::Null)
            .await
    }

    /// A tool call started, with the arguments the model gave it: `all` and
    /// `new` show a short preview of them (a command in a code block, else
    /// the main argument), `verbose` all of them. Redacted, cleaned and
    /// escaped before they are shown.
    pub async fn step_started_with(
        &self,
        name: &str,
        summary: &str,
        arguments: &serde_json::Value,
    ) {
        self.tool(name);
        if self.quiet {
            return;
        }
        let shown = activity::shown(
            name,
            summary,
            arguments,
            self.preview_len,
            self.max_chars.saturating_mul(3) / 4,
        );
        let mut state = self.state.lock().await;
        if self.mode == ProgressMode::New {
            let at = self.open_segment(&mut state).await;
            if let Some(step) = state.segments[at]
                .steps
                .iter_mut()
                .find(|s| s.name == name && !matches!(s.outcome, StepOutcome::Note(_)))
            {
                // Seen before in this message: the same line counts it and
                // shows the latest call.
                step.count += 1;
                step.started = std::time::Instant::now();
                step.outcome = StepOutcome::Running;
                step.shown = shown;
                self.render(&mut state, at, false).await;
                return;
            }
        }
        let at = self
            .add_line(&mut state, Step::new(name, shown, StepOutcome::Running))
            .await;
        self.render(&mut state, at, false).await;
    }

    /// The most recent running call of `name` ended.
    pub async fn step_finished(&self, name: &str, ok: bool) {
        let mut state = self.state.lock().await;
        if let Some((at, step)) = running(&mut state, name) {
            step.outcome = StepOutcome::Finished {
                ok,
                took: step.started.elapsed(),
            };
            self.render(&mut state, at, false).await;
        }
    }

    /// A call was refused (policy or approval) and never ran.
    pub async fn step_refused(&self, name: &str) {
        if self.quiet {
            return;
        }
        let mut state = self.state.lock().await;
        let at = match running(&mut state, name) {
            Some((at, step)) => {
                step.outcome = StepOutcome::Refused;
                at
            }
            None => {
                let bare = activity::Shown::Line {
                    short: None,
                    full: None,
                };
                self.add_line(&mut state, Step::new(name, bare, StepOutcome::Refused))
                    .await
            }
        };
        self.render(&mut state, at, false).await;
    }

    /// A line that is not a tool call, shown with `name`'s icon, e.g.
    /// "hindsight: recalled 3 memories". Counts only; never recalled text.
    pub async fn note(&self, name: &str, text: &str) {
        if self.quiet {
            return;
        }
        let mut state = self.state.lock().await;
        let text = StepOutcome::Note(text.chars().filter(|c| !c.is_control()).collect());
        let bare = activity::Shown::Line {
            short: None,
            full: None,
        };
        let at = self.add_line(&mut state, Step::new(name, bare, text)).await;
        self.render(&mut state, at, false).await;
    }

    /// Write the final state of the activity messages.
    pub async fn finish(&self) {
        let mut state = self.state.lock().await;
        if state.footer.take().is_some()
            && let Some(last) = state.segments.last_mut()
        {
            last.dirty = true;
        }
        for segment in state.segments.iter_mut() {
            for step in segment.steps.iter_mut() {
                if matches!(step.outcome, StepOutcome::Running) {
                    step.outcome = StepOutcome::Finished {
                        ok: true,
                        took: step.started.elapsed(),
                    };
                    segment.dirty = true;
                }
            }
        }
        for at in 0..state.segments.len() {
            if state.segments[at].dirty {
                self.render(&mut state, at, true).await;
            }
        }
    }

    /// The activity message new lines go to. When something was posted in
    /// the room since the last line (the model's text before a call, a
    /// notice, a question), the newest activity message is finished as it
    /// is and the next lines go into a new one under it, so text that
    /// introduces a command is followed by it. Only then: a burst of calls
    /// with nothing posted between them stays in one message.
    async fn open_segment(&self, state: &mut LiveState) -> usize {
        if let Some(posts) = &self.posts {
            let now = posts.count(&self.room);
            let moved = now != state.posts_seen;
            state.posts_seen = now;
            let shown = state.segments.last().is_some_and(|s| s.message.is_some());
            if moved && shown {
                self.close_newest(state).await;
            }
        }
        if state.segments.is_empty() {
            state.segments.push(Segment::default());
        }
        state.segments.len() - 1
    }

    /// Add `step` as a line of its own, in the activity message it belongs
    /// in: a new one after a post (see [`Self::open_segment`]) or when the
    /// newest is full.
    async fn add_line(&self, state: &mut LiveState, step: Step) -> usize {
        let at = self.open_segment(state).await;
        state.segments[at].steps.push(step);
        // Room for the status and the footer to grow.
        let room = self.max_chars.saturating_sub(120);
        if self.max_chars > 0
            && state.segments[at].steps.len() > 1
            && activity::render_steps(&state.segments[at].steps, self.verbose())
                .chars()
                .count()
                > room
        {
            let step = state.segments[at].steps.pop().expect("just added");
            self.close_newest(state).await;
            let at = state.segments.len() - 1;
            state.segments[at].steps.push(step);
            return at;
        }
        at
    }

    /// Finish the newest activity message as it is (its last changes
    /// written, the footer moved to the next) and start a new one.
    async fn close_newest(&self, state: &mut LiveState) {
        let Some(at) = state.segments.len().checked_sub(1) else {
            state.segments.push(Segment::default());
            return;
        };
        let had_footer = state.footer.is_some() && state.segments[at].message.is_some();
        state.segments.push(Segment::default());
        if state.segments[at].steps.is_empty() {
            // It only said "still working": the new one says it now.
            if let (Some(transport), Some(id)) = (&self.live, state.segments[at].message.clone())
                && self
                    .in_time(transport.delete(&self.room, &id))
                    .await
                    .is_ok()
            {
                state.segments.remove(at);
            }
            return;
        }
        if had_footer || state.segments[at].dirty {
            self.render(state, at, true).await;
        }
    }

    /// Write activity message `at` (posting it the first time). Edits wait
    /// [`EDIT_EVERY`] after the last write unless `force`d; what waits is
    /// written by a later one, or by [`Self::finish`].
    async fn render(&self, state: &mut LiveState, at: usize, force: bool) {
        let Some(transport) = &self.live else {
            return;
        };
        let newest = at + 1 == state.segments.len();
        let mut text = activity::render_steps(&state.segments[at].steps, self.verbose());
        if newest && let Some(footer) = &state.footer {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(footer);
        }
        if text.is_empty() {
            return;
        }
        match state.segments[at].message.clone() {
            None => {
                // What was posted before it is above it (read first: a post
                // in between costs at most a new message, never order).
                let above = self.posts.as_ref().map(|p| p.count(&self.room));
                if let Ok(id) = self.in_time(transport.status(&self.room, &text)).await {
                    let segment = &mut state.segments[at];
                    segment.message = Some(id);
                    segment.dirty = false;
                    state.rendered = Some(std::time::Instant::now());
                    if newest && let Some(above) = above {
                        state.posts_seen = above;
                    }
                }
            }
            Some(id) => {
                let due = force || state.rendered.is_none_or(|t| t.elapsed() >= EDIT_EVERY);
                if !due {
                    state.segments[at].dirty = true;
                    return;
                }
                if self
                    .in_time(transport.edit(&self.room, &id, &text))
                    .await
                    .is_ok()
                {
                    state.segments[at].dirty = false;
                    state.rendered = Some(std::time::Instant::now());
                } else {
                    state.segments[at].dirty = true;
                }
            }
        }
    }

    /// Record that a tool ran. Callers pass the tool *name*, never its input.
    pub fn tool(&self, name: &str) {
        if self.quiet {
            return;
        }
        let mut seen = self.seen.lock().unwrap();
        if seen.insert(name.to_string()) {
            self.notices.lock().unwrap().push(format!("· {name}"));
        }
    }

    /// Stream replies into the room through `transport`, at most `limit`
    /// characters per message.
    pub fn set_streaming(&mut self, transport: Arc<dyn Transport>, limit: usize, room: &str) {
        self.room = room.to_string();
        self.stream_to = Some((transport, limit.max(100)));
    }

    /// Text the model wrote: posted early once it has been written for a
    /// while, then edited as it grows (rate-limited per platform).
    pub async fn stream_delta(&self, delta: &str) {
        if let Ok(mut preamble) = self.preamble.lock() {
            preamble.push_str(delta);
        }
        let Some((transport, limit)) = &self.stream_to else {
            return;
        };
        let mut stream = self.stream.lock().await;
        if stream.broken {
            return;
        }
        stream.text.push_str(delta);
        let first = *stream.first.get_or_insert_with(std::time::Instant::now);
        let due = if stream.ids.is_empty() {
            first.elapsed() >= STREAM_AFTER
        } else {
            stream
                .last
                .is_none_or(|t| t.elapsed() >= transport.stream_every())
        };
        if !due {
            return;
        }
        let shown = streamable(&stream.text).to_string();
        if shown.is_empty() {
            return;
        }
        self.sync(&mut stream, transport.as_ref(), *limit, &shown, false)
            .await;
    }

    /// The reply in progress is over without being the answer (a tool call
    /// follows it, or the user redirected the turn): what was posted is
    /// brought up to date (`cut`: marked as cut off) and the next text
    /// starts a new reply. Nothing posted: it is dropped.
    pub async fn stream_reset(&self, cut: bool) {
        if let Ok(mut preamble) = self.preamble.lock() {
            preamble.clear();
        }
        let Some((transport, limit)) = &self.stream_to else {
            return;
        };
        let mut stream = self.stream.lock().await;
        if !stream.ids.is_empty() && !stream.broken {
            let mut text = stream.text.trim_end().to_string();
            if cut {
                text.push_str(" — (cut off: you sent a new message)");
            }
            self.sync(&mut stream, transport.as_ref(), *limit, &text, true)
                .await;
        }
        *stream = Stream::default();
    }

    /// Send the room the text the model wrote before a tool call ("I'll
    /// read the logs first"), quietly, when it was not already streamed
    /// there: replies that do not stream, and preambles too quick to have
    /// been posted.
    /// Call it when a tool call starts, before [`Self::stream_reset`]. Not
    /// the answer; nothing when the activity is off (`progress = off`).
    pub async fn deliver_preamble(&self) {
        let text = match self.preamble.lock() {
            Ok(mut preamble) => std::mem::take(&mut *preamble),
            Err(_) => return,
        };
        let text = text.trim();
        if text.is_empty() || self.quiet {
            return;
        }
        if !self.stream.lock().await.ids.is_empty() {
            // Already in the chat: the reset brings it up to date.
            return;
        }
        let Some((transport, limit)) = &self.say_to else {
            return;
        };
        let text = casper_core::redact(text);
        let mut text: String = text.chars().take(*limit).collect();
        if text.chars().count() == *limit {
            text = text.chars().take(limit.saturating_sub(1)).collect();
            text.push('…');
        }
        // Sent quietly (no ping for each step), like the activity.
        let _ = self.in_time(transport.notice(&self.room, &text)).await;
    }

    /// The answer, into the messages streamed for it: `true` when they now
    /// show it (the caller sends nothing more); `false` when nothing was
    /// streamed and the caller delivers it as usual.
    pub async fn finish_stream(&self, text: &str) -> bool {
        let Some((transport, limit)) = &self.stream_to else {
            return false;
        };
        let mut stream = self.stream.lock().await;
        if stream.ids.is_empty() {
            *stream = Stream::default();
            return false;
        }
        stream.broken = false;
        self.sync(&mut stream, transport.as_ref(), *limit, text, true)
            .await;
        *stream = Stream::default();
        true
    }

    /// The messages streamed for the reply so far (taken: the stream ends).
    pub async fn take_stream(&self) -> Vec<String> {
        let mut stream = self.stream.lock().await;
        std::mem::take(&mut *stream).ids
    }

    /// Make the streamed messages show `text`: edit those that changed,
    /// post new ones for text past the last. `last`: the final state (no
    /// "still writing" mark; rate limits waited out).
    async fn sync(
        &self,
        stream: &mut Stream,
        transport: &dyn Transport,
        limit: usize,
        text: &str,
        last: bool,
    ) {
        let room = self.room.clone();
        let room = room.as_str();
        let room_for_mark = if last { 0 } else { WRITING.len() };
        let pieces = chunk(text, limit.saturating_sub(room_for_mark).max(50));
        let count = pieces.len();
        for (i, piece) in pieces.into_iter().enumerate() {
            let shown = if !last && i + 1 == count {
                format!("{piece}{WRITING}")
            } else {
                piece
            };
            if !last && self.stream_cap > 0 && i >= self.stream_cap && i >= stream.ids.len() {
                // Long enough to go out as a file: no more messages for it.
                break;
            }
            if i < stream.ids.len() {
                if stream.shown[i] == shown {
                    continue;
                }
                let id = stream.ids[i].clone();
                // Rate-limited or refused: the next edit (or the final one)
                // carries the change.
                if self
                    .in_time(transport.edit_reply(room, &id, &shown, last))
                    .await
                    .is_ok()
                {
                    stream.shown[i] = shown;
                }
            } else {
                let sent = match &self.reply_to {
                    Some(to) => {
                        self.in_time(transport.send_reply(room, &shown, "", to, i))
                            .await
                    }
                    None => self.in_time(transport.send(room, &shown)).await,
                };
                match sent {
                    Ok(id) => {
                        stream.ids.push(id);
                        stream.shown.push(shown);
                    }
                    Err(_) => {
                        stream.broken = true;
                        break;
                    }
                }
            }
        }
        stream.last = Some(std::time::Instant::now());
    }

    /// Ask the room. Fails closed when no broker is configured.
    pub async fn approve(&self, name: &str, summary: &str) -> Approval {
        match &self.approvals {
            Some(approvals) => approvals.request(&self.room, name, summary).await,
            None => Approval::Deny("no approval channel".into()),
        }
    }

    pub fn drain(&self) -> Vec<String> {
        std::mem::take(&mut *self.notices.lock().unwrap())
    }
}

/// The most recent running call of `name`, in whichever activity message
/// it is, and that message's index.
fn running<'a>(state: &'a mut LiveState, name: &str) -> Option<(usize, &'a mut Step)> {
    state
        .segments
        .iter_mut()
        .enumerate()
        .rev()
        .find_map(|(at, segment)| {
            segment
                .steps
                .iter_mut()
                .rev()
                .find(|s| s.name == name && matches!(s.outcome, StepOutcome::Running))
                .map(|step| (at, step))
        })
}

#[async_trait]
pub trait Handler: Send + Sync {
    async fn respond(&self, inbound: &Inbound, progress: &Progress)
    -> Result<String, GatewayError>;
}

/// Whether a room is waiting for a human (a question the handler asked):
/// the typing indicator pauses meanwhile.
pub type Waiting = Arc<dyn Fn(&str) -> bool + Send + Sync>;

pub struct Gateway {
    transport: Arc<dyn Transport>,
    ledger: Ledger,
    limit: usize,
    approvals: Arc<Approvals>,
    /// How much tool activity the chat sees (a room can change it with
    /// `!verbose`).
    progress: ProgressMode,
    /// Read receipt, 👀 while working, then ✅/❌ (on by default).
    reactions: bool,
    /// The typing indicator while the model works (on by default).
    typing: bool,
    /// Beyond approvals (always counted): what else means a human is asked.
    waiting: Option<Waiting>,
    /// Post replies early and edit them as they are written, where the
    /// platform can.
    streaming: bool,
    /// Queued messages this close together are one turn (see
    /// [`Ledger::claim_queued_burst`]).
    fold: Duration,
    /// A long turn says it is still working this often (zero: never).
    still_every: Duration,
    /// Remove the activity messages once the reply is out.
    cleanup_progress: bool,
    /// Characters of a call's preview in the activity (0: the default).
    preview_len: usize,
    /// What went into each room through `transport` (see [`Posts`]).
    posts: Arc<Posts>,
    /// Where `[SILENT]` / `NO_REPLY` means saying nothing.
    silence: Silence,
    /// A reply longer than this many messages goes out as a file with a
    /// preview (0: never).
    long_reply: usize,
    /// How long one message a turn posts on its way may take (zero:
    /// [`ON_THE_WAY_WITHIN`]).
    send_within: Duration,
}

/// Messages queued within this long of each other are folded into one turn.
pub const FOLD_WINDOW: Duration = Duration::from_millis(1_500);

/// How often a long turn says it is still working, by default.
pub const STILL_WORKING: Duration = Duration::from_secs(180);

/// A short, file-name-safe id for an event (the name of a reply's file).
fn short_id(event_id: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in event_id.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:08x}", hash as u32)
}

/// The start of `text` for a preview: about `limit` characters, cut at a
/// line or word boundary.
fn preview_of(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let window: String = text.chars().take(limit).collect();
    let cut = window
        .rfind("\n\n")
        .or_else(|| window.rfind('\n'))
        .or_else(|| window.rfind(' '))
        .filter(|at| *at > limit / 3)
        .unwrap_or(window.len());
    window[..cut].trim_end().to_string()
}

impl Gateway {
    pub fn new<T: Transport + 'static>(transport: T, ledger: Ledger, limit: usize) -> Self {
        let posts = Arc::new(Posts::default());
        let transport: Arc<dyn Transport> = Arc::new(Counted {
            inner: Arc::new(transport),
            posts: posts.clone(),
        });
        let approvals = Approvals::new(transport.clone(), Duration::from_secs(300));
        Self {
            transport,
            ledger,
            limit,
            approvals,
            progress: ProgressMode::All,
            reactions: true,
            typing: true,
            waiting: None,
            streaming: false,
            fold: Duration::ZERO,
            still_every: STILL_WORKING,
            cleanup_progress: false,
            preview_len: 0,
            posts,
            silence: Silence::Groups,
            long_reply: 0,
            send_within: Duration::ZERO,
        }
    }

    /// Give the platform `within` to take one message a turn posts on its
    /// way (a tool line, the text before a call) instead of
    /// [`ON_THE_WAY_WITHIN`].
    pub fn with_send_limit(mut self, within: Duration) -> Self {
        self.send_within = within;
        self
    }

    /// Fold queued messages this close together into one turn (default
    /// zero: never; the chat gateways use [`FOLD_WINDOW`]). Folded messages
    /// end `merged`: they ran as part of the first one.
    pub fn with_fold_window(mut self, window: Duration) -> Self {
        self.fold = window;
        self
    }

    /// The delivery ledger (the queue lives there).
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Stream replies (post early, edit as they are written) where the
    /// transport can.
    pub fn with_streaming(mut self, on: bool) -> Self {
        self.streaming = on;
        self
    }

    /// Show call summaries (redacted) in the activity message, not only tool
    /// names. Off by default: the notice carries name, status and time only.
    pub fn with_detailed_progress(mut self, detailed: bool) -> Self {
        self.progress = if detailed {
            ProgressMode::Verbose
        } else {
            ProgressMode::All
        };
        self
    }

    /// How much tool activity the chat sees, unless a room chose otherwise
    /// (`!verbose`).
    pub fn with_progress(mut self, mode: ProgressMode) -> Self {
        self.progress = mode;
        self
    }

    /// Turn the working marks off (read receipt, 👀/✅/❌).
    pub fn with_reactions(mut self, on: bool) -> Self {
        self.reactions = on;
        self
    }

    /// Turn the typing indicator off.
    pub fn with_typing(mut self, on: bool) -> Self {
        self.typing = on;
        self
    }

    /// How often a long turn says it is still working (zero: never).
    pub fn with_still_working(mut self, every: Duration) -> Self {
        self.still_every = every;
        self
    }

    /// Remove the turn's activity messages once the reply is out.
    pub fn with_cleanup_progress(mut self, on: bool) -> Self {
        self.cleanup_progress = on;
        self
    }

    /// Characters of a call's preview in the activity message (`all`,
    /// `new`; 0: [`DEFAULT_PREVIEW_LENGTH`]).
    pub fn with_tool_preview_length(mut self, chars: usize) -> Self {
        self.preview_len = chars;
        self
    }

    /// Where a silence token means saying nothing.
    pub fn with_silence(mut self, silence: Silence) -> Self {
        self.silence = silence;
        self
    }

    /// Send a reply that would take more than `messages` messages as a
    /// file with a short preview (0: never).
    pub fn with_long_reply(mut self, messages: usize) -> Self {
        self.long_reply = messages;
        self
    }

    /// Typing shows while the model works, not while a human is asked: a
    /// waiting approval always counts, and `waiting` says what else does (a
    /// `clarify` question).
    pub fn with_waiting(mut self, waiting: Waiting) -> Self {
        self.waiting = Some(waiting);
        self
    }

    pub fn with_approval_timeout(mut self, timeout: Duration) -> Self {
        self.approvals = Approvals::new(self.transport.clone(), timeout);
        self
    }

    pub fn approvals(&self) -> Arc<Approvals> {
        self.approvals.clone()
    }

    pub fn transport(&self) -> &dyn Transport {
        self.transport.as_ref()
    }

    /// The gateway's transport, to share: whatever else posts into its
    /// rooms while turns run (notices, questions, the outbox) should send
    /// through it, so a turn's next tool lines go under what was posted
    /// rather than into an activity message above it.
    pub fn shared_transport(&self) -> Arc<dyn Transport> {
        self.transport.clone()
    }

    /// The progress mode `room` uses: its own (`!verbose`) or the
    /// platform's.
    pub fn progress_for(&self, platform: &str, room: &str) -> ProgressMode {
        self.ledger
            .pref(platform, room, "progress")
            .and_then(|v| ProgressMode::parse(&v))
            .unwrap_or(self.progress)
    }

    /// The platform's progress mode (rooms without their own).
    pub fn default_progress(&self) -> ProgressMode {
        self.progress
    }

    /// Admit, run the handler, then deliver. Execution is at-most-once:
    /// the inbound key is claimed before the handler runs and the reply text is
    /// stored, so a redelivery resumes delivery without re-running tools.
    ///
    /// This is [`Gateway::work_one`] for an event the caller already holds:
    /// it claims by inserting a `running` row instead of taking a `queued`
    /// one, then runs the same path.
    pub async fn handle<H: Handler>(
        &self,
        access: &Access,
        inbound: &Inbound,
        handler: &H,
    ) -> Result<Option<usize>, GatewayError> {
        match access.admit(inbound) {
            Admission::Ignored(_) => return Ok(None),
            Admission::Refused(reason) => {
                // Best effort: a room Casper may not post in must not turn a
                // stranger's message into an error.
                if let Some(event_id) = &inbound.event_id
                    && let Err(e) = self.refuse(inbound, event_id, reason).await
                {
                    eprintln!(
                        "{}: could not tell {} no ({e}); ignored",
                        inbound.platform, inbound.sender
                    );
                }
                return Ok(None);
            }
            Admission::Admitted => {}
        }

        let Some(event_id) = inbound.event_id.clone() else {
            return Err(GatewayError::Transport(
                "inbound event has no id; refusing to deliver without a dedupe key".into(),
            ));
        };
        let handled_key = inbound_key(&event_id);

        if !self
            .ledger
            .claim(&inbound.platform, &handled_key, &inbound.room)?
        {
            // Already claimed: queued for a worker, finished, or interrupted
            // mid-run. Never re-run the handler; resume only a stored reply.
            if let Some((status, Some(text), limit)) =
                self.ledger.entry(&inbound.platform, &handled_key)
                && status == "replied"
            {
                let sent = self
                    .resume(&inbound.platform, &inbound.room, &event_id, &text, limit)
                    .await?;
                return Ok(Some(sent));
            }
            return Ok(Some(0));
        }

        match self.run_claimed(inbound, &event_id, handler).await? {
            Ran::Delivered(sent) => Ok(Some(sent)),
            Ran::HandlerFailed(e) | Ran::Deferred(e) => Err(e),
        }
    }

    /// Take one `queued` admission for `platform` and run it: access check,
    /// then the same respond → store reply → deliver → `sent` path as
    /// [`Gateway::handle`]. Returns `None` when the queue is empty.
    ///
    /// The row is flipped to `running` before the handler starts, so an event
    /// reaches the handler at most once, whatever crashes afterwards. A handler
    /// error is reported as [`Worked::Failed`] (one notice was sent and the row
    /// is terminal); `Err` means the ledger or transport failed, and the row is
    /// left for [`Gateway::recover`].
    pub async fn work_one<H: Handler>(
        &self,
        access: &Access,
        platform: &str,
        handler: &H,
    ) -> Result<Option<Worked>, GatewayError> {
        let Some(inbound) = self.claim_next(platform, &|_| true)? else {
            return Ok(None);
        };
        self.work_claimed(access, &inbound, handler).await.map(Some)
    }

    /// Claim the oldest queued message of `platform` that `free` accepts
    /// (its conversation has no turn running), folding its burst; the row
    /// is `running` once this returns. Run it with
    /// [`Gateway::work_claimed`]. This is how several conversations are
    /// answered at once: one claim per free conversation, each run on its
    /// own.
    pub fn claim_next(
        &self,
        platform: &str,
        free: &dyn Fn(&Inbound) -> bool,
    ) -> Result<Option<Inbound>, GatewayError> {
        self.ledger
            .claim_queued_burst_where(platform, self.fold, free)
    }

    /// Run a message [`Gateway::claim_next`] claimed: access check, then
    /// respond → store reply → deliver → `sent`, as [`Gateway::work_one`].
    pub async fn work_claimed<H: Handler>(
        &self,
        access: &Access,
        inbound: &Inbound,
        handler: &H,
    ) -> Result<Worked, GatewayError> {
        let platform = inbound.platform.as_str();
        // `claim_queued` only returns rows whose payload matches an
        // `inbound:<event_id>` key, so the id is present.
        let event_id = inbound.event_id.clone().unwrap_or_default();
        let key = inbound_key(&event_id);

        // Admission at sync time records what arrived; who may be answered is
        // decided here, before the handler, exactly as `handle` does.
        match access.admit(inbound) {
            Admission::Ignored(_) => {
                self.ledger.mark_ignored(platform, &key)?;
                return Ok(Worked::Ignored { event_id });
            }
            Admission::Refused(reason) => {
                // Best effort: when the refusal cannot be sent (a room Casper
                // may not post in, the platform down), the message is
                // ignored rather than left running for ever.
                if let Err(e) = self.refuse(inbound, &event_id, reason).await {
                    eprintln!(
                        "{platform}: could not tell {} no ({e}); ignored",
                        inbound.sender
                    );
                    self.ledger.mark_ignored(platform, &key)?;
                    return Ok(Worked::Ignored { event_id });
                }
                self.ledger.mark_sent(platform, &key)?;
                return Ok(Worked::Refused { event_id });
            }
            Admission::Admitted => {}
        }

        Ok(match self.run_claimed(inbound, &event_id, handler).await? {
            Ran::Delivered(chunks) => Worked::Replied { event_id, chunks },
            Ran::HandlerFailed(e) => Worked::Failed {
                event_id,
                error: e.to_string(),
            },
            Ran::Deferred(e) => Worked::Retrying {
                event_id,
                error: e.to_string(),
            },
        })
    }

    /// A claimed message whose turn ended abnormally (it panicked): the row
    /// becomes `failed` and the user gets the usual "please resend" notice,
    /// as for a handler error.
    pub async fn abandon(&self, inbound: &Inbound) {
        let Some(event_id) = &inbound.event_id else {
            return;
        };
        let key = inbound_key(event_id);
        if self
            .ledger
            .entry(&inbound.platform, &key)
            .is_some_and(|(status, _, _)| status == "running")
        {
            let _ = self.ledger.mark_failed(&inbound.platform, &key);
            let _ = self
                .transport
                .notice(
                    &inbound.room,
                    "I couldn't finish that; please resend the message.",
                )
                .await;
        }
    }

    /// Finish what a dead process left behind. Call once at startup, before
    /// any worker or `handle` runs: every `running` row is assumed to belong
    /// to a process that no longer exists.
    ///
    /// - `replied`: the reply was stored; deliver the chunks not yet sent
    ///   (labelled as recovered). When the platform cannot be reached, a
    ///   retry is scheduled instead.
    /// - `running`: the handler may have had side effects and is never re-run.
    ///   The row becomes `failed` first, then one "back online" notice says
    ///   what was cut off and offers to pick it up (the next message
    ///   "continue" does; see [`Ledger::take_cut_off`]), so a crash here can
    ///   lose the notice but never repeat it.
    pub async fn recover(&self, platform: &str) -> Result<Recovered, GatewayError> {
        let mut recovered = Recovered::default();
        for row in self.ledger.unfinished(platform)? {
            let Some(event_id) = row.key.strip_prefix("inbound:") else {
                continue;
            };
            match (row.status.as_str(), row.reply) {
                ("replied", Some(text)) => {
                    if self.ledger.retrying(platform, &row.key) {
                        // `retry_due` owns it.
                        continue;
                    }
                    match self
                        .deliver_reply(
                            platform,
                            &row.room,
                            event_id,
                            &text,
                            &[],
                            row.chunk_limit.unwrap_or(self.limit),
                            true,
                        )
                        .await
                    {
                        Ok(_) => {
                            self.ledger.mark_sent(platform, &row.key)?;
                            recovered.resumed += 1;
                        }
                        Err(e) if e.is_temporary() => {
                            self.ledger.schedule_retry(platform, &row.key, &row.room)?;
                        }
                        Err(e) => return Err(e),
                    }
                }
                _ => {
                    self.ledger.mark_failed(platform, &row.key)?;
                    let asked = self
                        .ledger
                        .payload(platform, &row.key)
                        .map(|i| i.text)
                        .filter(|t| !t.trim().is_empty());
                    let notice = match &asked {
                        Some(text) => {
                            self.ledger.note_cut_off(platform, &row.room, text);
                            let shown: String = text.chars().take(80).collect();
                            let more = if text.chars().count() > 80 { "…" } else { "" };
                            let p = self.transport.command_prefix();
                            format!(
                                "♻️ Back online. I was interrupted before I could answer \
                                 “{shown}{more}”. Reply “continue” and I pick it up, \
                                 {p}discard drops it, or resend \
                                 the message."
                            )
                        }
                        None => "♻️ Back online. I was interrupted before I could answer; \
                                 please resend the message."
                            .to_string(),
                    };
                    let _ = self.transport.notice(&row.room, &notice).await;
                    recovered.interrupted += 1;
                }
            }
        }
        Ok(recovered)
    }

    /// Send again the replies whose delivery failed for now and whose next
    /// attempt is due (after 30 s, 2 min, then every 10 min, for up to 24 h
    /// after the first failure); each goes out labelled as recovered. Call
    /// this every few seconds. Returns how many were delivered.
    pub async fn retry_due(&self, platform: &str) -> usize {
        let mut delivered = 0;
        for retry in self.ledger.due_retries(platform) {
            let Some(event_id) = retry.key.strip_prefix("inbound:") else {
                self.ledger.clear_retry(platform, &retry.key);
                continue;
            };
            let (status, text, limit) = match self.ledger.entry(platform, &retry.key) {
                Some((status, Some(text), limit)) => (status, text, limit),
                _ => {
                    self.ledger.clear_retry(platform, &retry.key);
                    continue;
                }
            };
            if status != "replied" {
                self.ledger.clear_retry(platform, &retry.key);
                continue;
            }
            match self
                .deliver_reply(
                    platform,
                    &retry.room,
                    event_id,
                    &text,
                    &[],
                    limit.unwrap_or(self.limit),
                    true,
                )
                .await
            {
                Ok(_) => {
                    let _ = self.ledger.mark_sent(platform, &retry.key);
                    self.ledger.clear_retry(platform, &retry.key);
                    delivered += 1;
                }
                Err(e) if e.is_temporary() => {
                    if !self
                        .ledger
                        .schedule_retry(platform, &retry.key, &retry.room)
                        .unwrap_or(false)
                    {
                        // Failing for a day: give up.
                        let _ = self.ledger.mark_failed(platform, &retry.key);
                    }
                }
                Err(_) => {
                    let _ = self.ledger.mark_failed(platform, &retry.key);
                    self.ledger.clear_retry(platform, &retry.key);
                }
            }
        }
        delivered
    }

    /// The one execution path, for an event whose row the caller has already
    /// claimed as `running`.
    async fn run_claimed<H: Handler>(
        &self,
        inbound: &Inbound,
        event_id: &str,
        handler: &H,
    ) -> Result<Ran, GatewayError> {
        let key = inbound_key(event_id);
        let mut progress = Progress {
            session: session_for(&inbound.platform, &inbound.room),
            room: inbound.room.clone(),
            approvals: Some(self.approvals.clone()),
            live: self.transport.can_edit().then(|| self.transport.clone()),
            stream_to: (self.streaming && self.transport.can_stream())
                .then(|| (self.transport.clone(), self.limit)),
            say_to: Some((self.transport.clone(), self.limit)),
            stream_cap: self.long_reply,
            reply_to: Some(event_id.to_string()),
            max_chars: self.limit,
            posts: Some(self.posts.clone()),
            send_within: self.send_within,
            ..Default::default()
        };
        progress.set_mode(self.progress_for(&inbound.platform, &inbound.room));
        progress.set_preview_length(self.preview_len);
        let asking = {
            let approvals = self.approvals.clone();
            let waiting = self.waiting.clone();
            move |room: &str| {
                approvals.pending_for_room(room).is_some()
                    || waiting.as_ref().is_some_and(|w| w(room))
            }
        };
        // While the turn runs the user sees it is being worked on: a read
        // receipt, 👀 on their message and the typing indicator. All of it runs
        // beside the turn, never in its way: a slow homeserver must not hold
        // the answer up. The outcome (✅/❌, or nothing when stopped) follows
        // once the reply is out.
        let marks = (self.reactions || self.typing).then(|| {
            let (done, outcome) = tokio::sync::oneshot::channel::<TurnOutcome>();
            let transport = self.transport.clone();
            let room = inbound.room.clone();
            let event = event_id.to_string();
            let asking = asking.clone();
            let (reactions, typing) = (self.reactions, self.typing);
            tokio::spawn(async move {
                let quick = Duration::from_secs(10);
                if reactions {
                    let _ =
                        tokio::time::timeout(quick, transport.read_receipt(&room, &event)).await;
                    let _ =
                        tokio::time::timeout(quick, transport.mark_working(&room, &event)).await;
                }
                let every = transport.typing_every();
                let mut outcome = outcome;
                let finished = loop {
                    tokio::select! {
                        result = &mut outcome => break result.ok(),
                        _ = async {
                            // Typing while the model works; a human being
                            // asked is not something Casper is typing.
                            if !typing {
                                std::future::pending::<()>().await;
                            } else if asking(&room) {
                                // Look again soon: the answer can come any time.
                                tokio::time::sleep(every.min(Duration::from_secs(2))).await;
                            } else {
                                let _ = tokio::time::timeout(quick, transport.typing(&room)).await;
                                tokio::time::sleep(every).await;
                            }
                        } => {}
                    }
                };
                if typing {
                    let _ = tokio::time::timeout(quick, transport.stop_typing(&room)).await;
                }
                if reactions && let Some(outcome) = finished {
                    let _ =
                        tokio::time::timeout(quick, transport.mark_done(&room, &event, outcome))
                            .await;
                }
            });
            done
        });
        // A long turn says now and then that it is still at it. The note is
        // written beside the turn, never in its place: both are run, side
        // by side, until the turn ends. Written in the turn's place
        // (awaited where the timer fires, the turn not run meanwhile), the
        // note waits for whatever lock the turn holds at that moment (the
        // activity message's while a tool line is posted, the transport's
        // own while a message is encrypted) and the turn can never release
        // it: the turn hangs for good, and so does everything else that
        // needs the transport's lock (on Matrix, receiving for every room).
        let answer = {
            let started = std::time::Instant::now();
            let respond = handler.respond(inbound, &progress);
            if self.still_every.is_zero() {
                respond.await
            } else {
                let ended = tokio::sync::Notify::new();
                let still = async {
                    loop {
                        tokio::select! {
                            () = ended.notified() => break,
                            () = tokio::time::sleep(self.still_every) => {}
                        }
                        if !asking(&inbound.room) {
                            progress.heartbeat(started.elapsed()).await;
                        }
                    }
                };
                let turn = async {
                    let answer = respond.await;
                    // A note on its way is finished (it has its own time
                    // limit), never cut off half posted; no new one starts.
                    ended.notify_one();
                    answer
                };
                let (answer, ()) = tokio::join!(turn, still);
                answer
            }
        };
        let outcome = match &answer {
            Ok(text) if text == STOPPED_REPLY => TurnOutcome::Cancelled,
            Ok(_) => TurnOutcome::Done,
            Err(_) => TurnOutcome::Failed,
        };
        let text = match answer {
            Ok(text) => text,
            Err(e) => {
                // Never replay started work, but do not leave the user with
                // silence: one notice, then the claim is terminal. Nothing
                // goes on saying "still working" above it.
                progress.stop_saying_still_working().await;
                self.drop_bare_activity(&progress, &inbound.room).await;
                let _ = self
                    .transport
                    .notice(
                        &inbound.room,
                        "I couldn't finish that; please resend the message.",
                    )
                    .await;
                self.ledger.mark_failed(&inbound.platform, &key)?;
                if let Some(done) = marks {
                    let _ = done.send(outcome);
                }
                return Ok(Ran::HandlerFailed(e));
            }
        };
        // `[SILENT]` / `NO_REPLY`: nothing where silence is allowed, a short
        // note elsewhere.
        let text = if is_silent(&text) {
            if self.silence.allows(inbound.meta.group) {
                String::new()
            } else {
                SILENCE_NOTE.to_string()
            }
        } else {
            text
        };
        self.ledger
            .set_replied(&inbound.platform, &key, &text, self.limit)?;

        if progress.is_live() {
            progress.finish().await;
        } else {
            for notice in progress.drain() {
                let _ = self.transport.notice(&inbound.room, &notice).await;
            }
        }

        // A streamed reply gets its final text in the messages already
        // posted; the rest of a long one is sent after them.
        let streamed = progress.take_stream().await;
        let delivered = if text.is_empty() {
            for id in &streamed {
                let _ = self.transport.delete(&inbound.room, id).await;
            }
            Ok(0)
        } else {
            let streamed: &[String] = if text == STOPPED_REPLY {
                &[]
            } else {
                &streamed
            };
            self.deliver_reply(
                &inbound.platform,
                &inbound.room,
                event_id,
                &text,
                streamed,
                self.limit,
                false,
            )
            .await
        };
        let sent = match delivered {
            Ok(sent) => sent,
            Err(e) if e.is_temporary() => {
                // The reply is stored: it goes out when the platform is back
                // (nothing then knows of this turn's activity messages, so
                // one that only said "still working" goes now).
                if !self
                    .ledger
                    .schedule_retry(&inbound.platform, &key, &inbound.room)?
                {
                    self.ledger.mark_failed(&inbound.platform, &key)?;
                }
                self.drop_bare_activity(&progress, &inbound.room).await;
                if let Some(done) = marks {
                    let _ = done.send(outcome);
                }
                return Ok(Ran::Deferred(e));
            }
            Err(e) => {
                self.drop_bare_activity(&progress, &inbound.room).await;
                return Err(e);
            }
        };
        self.ledger.mark_sent(&inbound.platform, &key)?;
        // With `cleanup_progress` the activity goes away once the reply is
        // out. Without it, only a message that said nothing but "still
        // working": under the answer it would say so for good.
        let over = if self.cleanup_progress {
            progress.activity_messages().await
        } else {
            progress.bare_activity_messages().await
        };
        for id in over {
            let _ = self.transport.delete(&inbound.room, &id).await;
        }
        if let Some(done) = marks {
            let _ = done.send(outcome);
        }
        Ok(Ran::Delivered(sent))
    }

    /// The turn is over, however it ended: an activity message that said
    /// nothing but "still working" goes away (a moment's try each; the
    /// platform may be the reason the turn ended badly).
    async fn drop_bare_activity(&self, progress: &Progress, room: &str) {
        for id in progress.bare_activity_messages().await {
            let _ = tokio::time::timeout(Duration::from_secs(10), self.transport.delete(room, &id))
                .await;
        }
    }

    /// Deliver a stored reply (skipping chunks already sent) and finish the
    /// row: the platform redelivered the event while the process runs.
    async fn resume(
        &self,
        platform: &str,
        room: &str,
        event_id: &str,
        text: &str,
        limit: Option<usize>,
    ) -> Result<usize, GatewayError> {
        let sent = self
            .deliver_reply(
                platform,
                room,
                event_id,
                text,
                &[],
                limit.unwrap_or(self.limit),
                false,
            )
            .await?;
        self.ledger.mark_sent(platform, &inbound_key(event_id))?;
        Ok(sent)
    }

    /// Tell a sender they are not allowed, keyed by their event so a
    /// redelivery does not say it twice.
    async fn refuse(
        &self,
        inbound: &Inbound,
        event_id: &str,
        reason: &str,
    ) -> Result<usize, GatewayError> {
        self.deliver(
            &inbound.platform,
            &inbound.room,
            event_id,
            &format!("Not allowed: {reason}."),
        )
        .await
    }

    pub async fn deliver(
        &self,
        platform: &str,
        room: &str,
        idempotency_key: &str,
        text: &str,
    ) -> Result<usize, GatewayError> {
        self.deliver_with_limit(platform, room, idempotency_key, text, self.limit, false)
            .await
    }

    /// A turn's reply: as messages (into those streamed for it, when any),
    /// or, when it would take more than `long_reply` messages, as a file
    /// with a short preview. `recovered`: the reply is late (a retry, or
    /// after a restart) and says so.
    #[allow(clippy::too_many_arguments)]
    async fn deliver_reply(
        &self,
        platform: &str,
        room: &str,
        event_id: &str,
        text: &str,
        streamed: &[String],
        limit: usize,
        recovered: bool,
    ) -> Result<usize, GatewayError> {
        let pieces = chunk(text, limit).len();
        if self.long_reply > 0 && pieces > self.long_reply && text != STOPPED_REPLY {
            match self
                .deliver_as_file(platform, room, event_id, text, streamed, recovered)
                .await
            {
                // The platform takes no files: messages after all.
                Err(GatewayError::Refused(_)) => {}
                other => return other,
            }
        }
        if streamed.is_empty() {
            self.deliver_with_limit(platform, room, event_id, text, limit, recovered)
                .await
        } else {
            self.deliver_streamed(platform, room, event_id, text, streamed)
                .await
        }
    }

    /// A long reply as `reply-<id>.md` (redacted like every reply), after a
    /// preview message saying so. Messages streamed for it become the
    /// preview (the first) or go away (the rest).
    async fn deliver_as_file(
        &self,
        platform: &str,
        room: &str,
        event_id: &str,
        text: &str,
        streamed: &[String],
        recovered: bool,
    ) -> Result<usize, GatewayError> {
        let name = format!("reply-{}.md", short_id(event_id));
        let mut sent = 0;
        let preview_key = format!("{event_id}:0");
        if !self.ledger.sent(platform, &preview_key) {
            let label = if recovered {
                format!("{RECOVERED_LABEL}\n\n")
            } else {
                String::new()
            };
            let preview = format!(
                "{label}{}\n\n… (a long reply: all {} characters are in {name})",
                preview_of(text, 1200),
                text.chars().count()
            );
            let edited = match streamed.first() {
                Some(id) => self
                    .transport
                    .edit_reply(room, id, &preview, true)
                    .await
                    .is_ok(),
                None => false,
            };
            if !edited {
                self.transport
                    .send_keyed(room, &preview, &preview_key)
                    .await?;
            }
            for id in streamed.iter().skip(1) {
                let _ = self.transport.delete(room, id).await;
            }
            self.ledger.record(platform, &preview_key, room, "sent");
            sent += 1;
        }
        let file_key = format!("{event_id}:file");
        if !self.ledger.sent(platform, &file_key) {
            let media = OutboundMedia {
                kind: MediaKind::File,
                bytes: casper_core::redact(text).into_bytes(),
                mime: "text/markdown".into(),
                name,
                voice: false,
            };
            self.transport.send_media(room, &media).await?;
            self.ledger.record(platform, &file_key, room, "sent");
            sent += 1;
        }
        Ok(sent)
    }

    async fn deliver_with_limit(
        &self,
        platform: &str,
        room: &str,
        idempotency_key: &str,
        text: &str,
        limit: usize,
        recovered: bool,
    ) -> Result<usize, GatewayError> {
        let mut sent = 0usize;
        for (index, part) in chunk(text, limit).into_iter().enumerate() {
            let key = format!("{idempotency_key}:{index}");
            if self.ledger.sent(platform, &key) {
                continue;
            }
            // A late reply says so once, on the first piece it sends.
            let part = if recovered && sent == 0 {
                format!("{RECOVERED_LABEL}\n\n{part}")
            } else {
                part
            };
            self.transport
                .send_reply(room, &part, &key, idempotency_key, index)
                .await?;
            self.ledger.record(platform, &key, room, "sent");
            sent += 1;
        }
        Ok(sent)
    }

    /// Deliver a reply whose start was streamed into `streamed`: those
    /// messages are edited to the final chunks (sent anew when an edit
    /// fails), the rest sent. Keyed like [`Gateway::deliver`].
    async fn deliver_streamed(
        &self,
        platform: &str,
        room: &str,
        idempotency_key: &str,
        text: &str,
        streamed: &[String],
    ) -> Result<usize, GatewayError> {
        let mut sent = 0usize;
        for (index, part) in chunk(text, self.limit).into_iter().enumerate() {
            let key = format!("{idempotency_key}:{index}");
            if self.ledger.sent(platform, &key) {
                continue;
            }
            let edited = match streamed.get(index) {
                Some(id) => self
                    .transport
                    .edit_reply(room, id, &part, true)
                    .await
                    .is_ok(),
                None => false,
            };
            if !edited {
                self.transport
                    .send_reply(room, &part, &key, idempotency_key, index)
                    .await?;
            }
            self.ledger.record(platform, &key, room, "sent");
            sent += 1;
        }
        Ok(sent)
    }

    pub async fn notice(&self, room: &str, text: &str) -> Result<(), GatewayError> {
        self.transport.notice(room, text).await
    }
}

/// Platform-neutral reaction, so the sync seam does not depend on Matrix types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reaction {
    pub room: String,
    pub sender: String,
    pub target: String,
    pub allow: bool,
    /// With `allow`: allow for the rest of the session (🔁).
    pub session: bool,
}

impl Reaction {
    pub fn choice(&self) -> Choice {
        match (self.allow, self.session) {
            (false, _) => Choice::Deny,
            (true, true) => Choice::Session,
            (true, false) => Choice::Once,
        }
    }
}

/// One sync batch: messages, reactions, and the cursor the platform returned.
#[derive(Debug, Clone, Default)]
pub struct Batch {
    pub events: Vec<Inbound>,
    pub reactions: Vec<Reaction>,
    pub cursor: Option<String>,
}

/// The result of planning a batch. Pure: nothing is written until `commit`.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    pub admit: Vec<Inbound>,
    pub resolve: Vec<Reaction>,
    pub cursor: Option<String>,
}

/// Decide what a batch contributes. Reads the ledger, never writes.
pub fn plan(batch: &Batch, ledger: &Ledger) -> Plan {
    let admit = batch
        .events
        .iter()
        .filter(|event| {
            let Some(id) = &event.event_id else {
                return false;
            };
            ledger
                .entry(&event.platform, &format!("inbound:{id}"))
                .is_none()
        })
        .cloned()
        .collect();

    Plan {
        admit,
        resolve: batch.reactions.clone(),
        cursor: batch.cursor.clone(),
    }
}

/// Commit admissions and the cursor in one transaction. The admission rows are
/// the work queue; workers move them `queued -> running -> replied -> sent`.
pub fn commit(plan: &Plan, ledger: &Ledger) -> Result<(), GatewayError> {
    ledger.commit_plan(plan)
}

/// [`commit`] with the platform named explicitly, so a batch that admits
/// nothing (redeliveries, reactions only) still advances its own cursor.
pub fn commit_for(platform: &str, plan: &Plan, ledger: &Ledger) -> Result<(), GatewayError> {
    ledger.commit_plan_for(platform, plan)
}

/// Wraps a transport and redacts every outbound string. Gateway text can
/// contain model output; this is the egress choke point.
pub struct RedactingTransport<T: Transport> {
    inner: T,
}

impl<T: Transport> RedactingTransport<T> {
    pub fn new(inner: T) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl<T: Transport> Transport for RedactingTransport<T> {
    async fn send(&self, room: &str, text: &str) -> Result<String, GatewayError> {
        self.inner.send(room, &casper_core::redact(text)).await
    }

    async fn send_keyed(&self, room: &str, text: &str, key: &str) -> Result<String, GatewayError> {
        self.inner
            .send_keyed(room, &casper_core::redact(text), key)
            .await
    }

    async fn send_reply(
        &self,
        room: &str,
        text: &str,
        key: &str,
        reply_to: &str,
        index: usize,
    ) -> Result<String, GatewayError> {
        self.inner
            .send_reply(room, &casper_core::redact(text), key, reply_to, index)
            .await
    }

    async fn react(&self, room: &str, target: &str, key: &str) -> Result<(), GatewayError> {
        self.inner.react(room, target, key).await
    }

    async fn notice(&self, room: &str, text: &str) -> Result<(), GatewayError> {
        self.inner.notice(room, &casper_core::redact(text)).await
    }

    fn can_edit(&self) -> bool {
        self.inner.can_edit()
    }

    async fn status(&self, room: &str, text: &str) -> Result<String, GatewayError> {
        self.inner.status(room, &casper_core::redact(text)).await
    }

    async fn edit(&self, room: &str, event_id: &str, text: &str) -> Result<(), GatewayError> {
        self.inner
            .edit(room, event_id, &casper_core::redact(text))
            .await
    }

    fn can_stream(&self) -> bool {
        self.inner.can_stream()
    }

    fn stream_every(&self) -> Duration {
        self.inner.stream_every()
    }

    async fn edit_reply(
        &self,
        room: &str,
        event_id: &str,
        text: &str,
        last: bool,
    ) -> Result<(), GatewayError> {
        self.inner
            .edit_reply(room, event_id, &casper_core::redact(text), last)
            .await
    }

    fn command_prefix(&self) -> &'static str {
        self.inner.command_prefix()
    }

    fn has_buttons(&self) -> bool {
        self.inner.has_buttons()
    }

    fn long_fences(&self) -> bool {
        self.inner.long_fences()
    }

    async fn send_choices(
        &self,
        room: &str,
        text: &str,
        offers: &Offers,
    ) -> Result<String, GatewayError> {
        let mut clean = offers.clone();
        for offer in &mut clean.options {
            offer.label = casper_core::redact(&offer.label);
        }
        self.inner
            .send_choices(room, &casper_core::redact(text), &clean)
            .await
    }

    async fn typing(&self, room: &str) -> Result<(), GatewayError> {
        self.inner.typing(room).await
    }

    async fn fetch_media(&self, media: &Media) -> Result<Vec<u8>, GatewayError> {
        self.inner.fetch_media(media).await
    }

    /// The file name is redacted like any outbound text; the bytes are the
    /// user's own media (spoken audio) and pass as they are.
    async fn send_media(&self, room: &str, media: &OutboundMedia) -> Result<String, GatewayError> {
        let mut media = media.clone();
        media.name = casper_core::redact(&media.name);
        self.inner.send_media(room, &media).await
    }

    async fn send_album(
        &self,
        room: &str,
        items: &[OutboundMedia],
    ) -> Vec<Result<String, GatewayError>> {
        let items: Vec<OutboundMedia> = items
            .iter()
            .map(|m| {
                let mut m = m.clone();
                m.name = casper_core::redact(&m.name);
                m
            })
            .collect();
        self.inner.send_album(room, &items).await
    }

    fn typing_every(&self) -> Duration {
        self.inner.typing_every()
    }

    async fn stop_typing(&self, room: &str) -> Result<(), GatewayError> {
        self.inner.stop_typing(room).await
    }

    async fn read_receipt(&self, room: &str, event_id: &str) -> Result<(), GatewayError> {
        self.inner.read_receipt(room, event_id).await
    }

    async fn mark_working(&self, room: &str, event_id: &str) -> Result<(), GatewayError> {
        self.inner.mark_working(room, event_id).await
    }

    async fn mark_done(
        &self,
        room: &str,
        event_id: &str,
        outcome: TurnOutcome,
    ) -> Result<(), GatewayError> {
        self.inner.mark_done(room, event_id, outcome).await
    }

    async fn acknowledge(
        &self,
        room: &str,
        event_id: &str,
        busy: Busy,
    ) -> Result<(), GatewayError> {
        self.inner.acknowledge(room, event_id, busy).await
    }

    async fn delete(&self, room: &str, event_id: &str) -> Result<(), GatewayError> {
        self.inner.delete(room, event_id).await
    }

    fn download_limit(&self) -> Option<u64> {
        self.inner.download_limit()
    }

    /// Other people's words, coming in: nothing to redact on the way out.
    async fn recent(
        &self,
        room: &str,
        before: &str,
        limit: usize,
    ) -> Result<Vec<(String, String)>, GatewayError> {
        self.inner.recent(room, before, limit).await
    }

    async fn open_thread(
        &self,
        room: &str,
        title: &str,
        opening: &str,
    ) -> Result<Option<String>, GatewayError> {
        self.inner
            .open_thread(
                room,
                &casper_core::redact(title),
                &casper_core::redact(opening),
            )
            .await
    }

    async fn rename_thread(&self, room: &str, title: &str) -> Result<bool, GatewayError> {
        self.inner
            .rename_thread(room, &casper_core::redact(title))
            .await
    }
}
