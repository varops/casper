//! Conversations side by side, and what a turn's delivery does beyond
//! sending text: replies retried when the platform is down, silence in
//! groups, long replies as files, progress modes, the "still working"
//! line, the activity message cleaned up, and turns a restart cut off.

use async_trait::async_trait;
use casper_gateway::{
    Access, Gateway, GatewayError, Handler, Inbound, Ledger, Meta, OutboundMedia, Progress,
    ProgressMode, RECOVERED_LABEL, RoomRules, SILENCE_NOTE, Silence, Transport, Worked,
    bare_answer, commit_for, is_go_on, is_silent, plan,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What the fake platform saw.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Out {
    Text {
        room: String,
        text: String,
    },
    Status {
        id: String,
        text: String,
    },
    Edit {
        id: String,
        text: String,
    },
    File {
        room: String,
        name: String,
        bytes: Vec<u8>,
    },
    Deleted {
        id: String,
    },
}

#[derive(Clone, Default)]
struct Wire {
    log: Arc<Mutex<Vec<Out>>>,
    ids: Arc<AtomicUsize>,
    /// Sends fail as "platform unavailable" while set.
    down: Arc<AtomicBool>,
    editable: bool,
}

impl Wire {
    fn editable() -> Self {
        Self {
            editable: true,
            ..Default::default()
        }
    }

    fn log(&self) -> Vec<Out> {
        self.log.lock().unwrap().clone()
    }

    fn texts(&self) -> Vec<String> {
        self.log()
            .into_iter()
            .filter_map(|o| match o {
                Out::Text { text, .. } => Some(text),
                _ => None,
            })
            .collect()
    }

    fn id(&self) -> String {
        format!("m{}", self.ids.fetch_add(1, Ordering::SeqCst))
    }
}

#[async_trait]
impl Transport for Wire {
    async fn send(&self, room: &str, text: &str) -> Result<String, GatewayError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(GatewayError::Unavailable("connection refused".into()));
        }
        self.log.lock().unwrap().push(Out::Text {
            room: room.into(),
            text: text.into(),
        });
        Ok(self.id())
    }

    fn can_edit(&self) -> bool {
        self.editable
    }

    async fn status(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        let id = self.id();
        self.log.lock().unwrap().push(Out::Status {
            id: id.clone(),
            text: text.into(),
        });
        Ok(id)
    }

    async fn edit(&self, _room: &str, id: &str, text: &str) -> Result<(), GatewayError> {
        self.log.lock().unwrap().push(Out::Edit {
            id: id.into(),
            text: text.into(),
        });
        Ok(())
    }

    async fn send_media(&self, room: &str, media: &OutboundMedia) -> Result<String, GatewayError> {
        self.log.lock().unwrap().push(Out::File {
            room: room.into(),
            name: media.name.clone(),
            bytes: media.bytes.clone(),
        });
        Ok(self.id())
    }

    async fn delete(&self, _room: &str, id: &str) -> Result<(), GatewayError> {
        self.log
            .lock()
            .unwrap()
            .push(Out::Deleted { id: id.into() });
        Ok(())
    }
}

/// `slow` takes 1.5 s; `tools` runs `bash` three times and `read_file`
/// once; `long` writes a long reply; `silent` says `[SILENT]`; anything
/// else is echoed.
struct Script {
    started: Arc<Mutex<Vec<(String, Instant)>>>,
}

#[async_trait]
impl Handler for Script {
    async fn respond(
        &self,
        inbound: &Inbound,
        progress: &Progress,
    ) -> Result<String, GatewayError> {
        self.started
            .lock()
            .unwrap()
            .push((inbound.room.clone(), Instant::now()));
        if inbound.text.contains("slow") {
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        if inbound.text.contains("tools") {
            for name in ["bash", "bash", "read_file", "bash"] {
                progress.step_started(name, "x").await;
                progress.step_finished(name, true).await;
            }
        }
        if inbound.text.contains("long") {
            return Ok((1..=40)
                .map(|i| format!("Paragraph {i}: {}", "words ".repeat(30)))
                .collect::<Vec<_>>()
                .join("\n\n"));
        }
        if inbound.text.contains("silent") {
            return Ok("[SILENT]".into());
        }
        Ok(format!("echo: {}", inbound.text))
    }
}

fn script() -> Script {
    Script {
        started: Arc::default(),
    }
}

fn tmp(tag: &str) -> casper_testkit::TempDir {
    casper_testkit::TempDir::new(&format!("conc-{tag}"))
}

fn says(id: &str, room: &str, text: &str) -> Inbound {
    Inbound {
        platform: "test".into(),
        room: room.into(),
        sender: "@alice:test".into(),
        text: text.into(),
        mentioned: true,
        event_id: Some(id.into()),
        ..Default::default()
    }
}

fn queue(ledger: &Ledger, events: Vec<Inbound>) {
    let planned = plan(
        &casper_gateway::Batch {
            events,
            reactions: vec![],
            cursor: None,
        },
        ledger,
    );
    commit_for("test", &planned, ledger).unwrap();
}

fn open() -> Access {
    Access {
        allow_all_users: true,
        ..Default::default()
    }
}

#[test]
fn a_busy_conversation_keeps_its_messages_queued_in_order_while_others_run() {
    let dir = tmp("claim");
    let ledger = Ledger::open(dir.join("g.db")).unwrap();
    queue(
        &ledger,
        vec![
            says("a1", "!a", "first in a"),
            says("b1", "!b", "first in b"),
            says("a2", "!a", "!status"),
            says("c1", "!c", "first in c"),
        ],
    );
    let busy = |i: &Inbound| i.room != "!a";
    let next = |free: &dyn Fn(&Inbound) -> bool| {
        ledger
            .claim_queued_burst_where("test", Duration::ZERO, free)
            .unwrap()
            .and_then(|i| i.event_id)
    };
    // Room a has a turn running: b and c go first, a's messages wait.
    assert_eq!(next(&busy).as_deref(), Some("b1"));
    assert_eq!(next(&busy).as_deref(), Some("c1"));
    assert_eq!(next(&busy), None);
    assert_eq!(ledger.queued_in_room("test", "!a").len(), 2);
    // Free again: a's messages run in the order they came.
    assert_eq!(next(&|_| true).as_deref(), Some("a1"));
    assert_eq!(next(&|_| true).as_deref(), Some("a2"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_rooms_answer_side_by_side_while_one_turn_is_slow() {
    let dir = tmp("side");
    let db = dir.join("g.db");
    let wire = Wire::default();
    let handler = Arc::new(script());
    let gw = Arc::new(Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 1000));
    queue(
        &Ledger::open(&db).unwrap(),
        vec![
            says("s1", "!slow", "slow one"),
            says("q1", "!quick", "quick one"),
        ],
    );
    let begun = Instant::now();
    let mut tasks = Vec::new();
    while let Some(inbound) = gw.claim_next("test", &|_| true).unwrap() {
        let (gw, handler) = (gw.clone(), handler.clone());
        tasks.push(tokio::spawn(async move {
            gw.work_claimed(&open(), &inbound, &*handler).await.unwrap()
        }));
    }
    assert_eq!(tasks.len(), 2, "both claimed at once");
    // The quick room's reply is out while the slow turn still runs.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !wire.texts().contains(&"echo: quick one".to_string()) {
        assert!(Instant::now() < deadline, "{:?}", wire.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        begun.elapsed() < Duration::from_millis(1200),
        "the quick reply waited for the slow turn"
    );
    assert!(!wire.texts().contains(&"echo: slow one".to_string()));
    for task in tasks {
        assert!(matches!(task.await.unwrap(), Worked::Replied { .. }));
    }
    assert!(wire.texts().contains(&"echo: slow one".to_string()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A stranger's message whose refusal cannot be sent (a room Casper may not
/// post in, the platform down) is ignored, never left running.
#[tokio::test]
async fn a_refusal_that_cannot_be_sent_leaves_the_message_ignored() {
    let dir = tmp("refuse");
    let db = dir.join("g.db");
    let wire = Wire::default();
    let gw = Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 1000);
    queue(&Ledger::open(&db).unwrap(), vec![says("x1", "!x", "hello")]);
    wire.down.store(true, Ordering::SeqCst);
    let nobody = Access::default();
    let worked = gw.work_one(&nobody, "test", &script()).await.unwrap();
    assert!(
        matches!(worked, Some(Worked::Ignored { ref event_id }) if event_id == "x1"),
        "{worked:?}"
    );
    let ledger = Ledger::open(&db).unwrap();
    assert_eq!(ledger.entry("test", "inbound:x1").unwrap().0, "ignored");
    // With the platform up, a stranger is still told no.
    wire.down.store(false, Ordering::SeqCst);
    queue(&ledger, vec![says("x2", "!x", "hello again")]);
    let worked = gw.work_one(&nobody, "test", &script()).await.unwrap();
    assert!(matches!(worked, Some(Worked::Refused { .. })), "{worked:?}");
    assert!(wire.texts().iter().any(|t| t.starts_with("Not allowed")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_reply_the_platform_could_not_take_is_sent_again_labelled() {
    let dir = tmp("retry");
    let db = dir.join("g.db");
    let wire = Wire::default();
    let gw = Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 1000);
    queue(&Ledger::open(&db).unwrap(), vec![says("r1", "!r", "hello")]);
    wire.down.store(true, Ordering::SeqCst);
    let worked = gw.work_one(&open(), "test", &script()).await.unwrap();
    assert!(
        matches!(worked, Some(Worked::Retrying { ref event_id, .. }) if event_id == "r1"),
        "{worked:?}"
    );
    let ledger = Ledger::open(&db).unwrap();
    assert_eq!(ledger.entry("test", "inbound:r1").unwrap().0, "replied");
    assert!(ledger.retrying("test", "inbound:r1"));
    // Not due yet: nothing happens.
    wire.down.store(false, Ordering::SeqCst);
    assert_eq!(gw.retry_due("test").await, 0);
    // A restart does not race the retry for it.
    assert_eq!(gw.recover("test").await.unwrap().resumed, 0);
    // Due: sent, labelled as recovered, and done.
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE retries SET next_at = '2000-01-01T00:00:00+00:00'",
            [],
        )
        .unwrap();
    assert_eq!(gw.retry_due("test").await, 1);
    let texts = wire.texts();
    assert_eq!(texts.len(), 1, "{texts:?}");
    assert!(texts[0].starts_with(RECOVERED_LABEL), "{texts:?}");
    assert!(texts[0].ends_with("echo: hello"), "{texts:?}");
    assert_eq!(ledger.entry("test", "inbound:r1").unwrap().0, "sent");
    assert!(!ledger.retrying("test", "inbound:r1"));
    assert_eq!(gw.retry_due("test").await, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn retries_back_off_and_give_up_after_a_day() {
    let dir = tmp("backoff");
    let db = dir.join("g.db");
    let ledger = Ledger::open(&db).unwrap();
    let next = || -> chrono::DateTime<chrono::Utc> {
        let at: String = rusqlite::Connection::open(&db)
            .unwrap()
            .query_row("SELECT next_at FROM retries", [], |r| r.get(0))
            .unwrap();
        chrono::DateTime::parse_from_rfc3339(&at).unwrap().into()
    };
    let now = chrono::Utc::now();
    assert!(ledger.schedule_retry("test", "inbound:x", "!r").unwrap());
    let first = (next() - now).num_seconds();
    assert!((28..=32).contains(&first), "{first}");
    assert!(ledger.schedule_retry("test", "inbound:x", "!r").unwrap());
    let second = (next() - now).num_seconds();
    assert!((118..=122).contains(&second), "{second}");
    // A day after the first failure: given up.
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE retries SET first_failed = '2000-01-01T00:00:00+00:00'",
            [],
        )
        .unwrap();
    assert!(!ledger.schedule_retry("test", "inbound:x", "!r").unwrap());
    assert!(!ledger.retrying("test", "inbound:x"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn silence_is_honoured_in_groups_and_noted_in_private_chats() {
    let dir = tmp("silence");
    let db = dir.join("g.db");
    let wire = Wire::default();
    let gw = Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 1000);
    let mut group = says("g1", "!group", "be silent");
    group.meta = Meta {
        group: true,
        ..Default::default()
    };
    queue(
        &Ledger::open(&db).unwrap(),
        vec![group, says("d1", "!dm", "be silent")],
    );
    gw.work_one(&open(), "test", &script()).await.unwrap();
    gw.work_one(&open(), "test", &script()).await.unwrap();
    assert_eq!(wire.texts(), vec![SILENCE_NOTE.to_string()]);
    let ledger = Ledger::open(&db).unwrap();
    assert_eq!(ledger.entry("test", "inbound:g1").unwrap().0, "sent");
    // Off: a note in the group too.
    let gw =
        Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 1000).with_silence(Silence::Off);
    let mut again = says("g2", "!group", "be silent");
    again.meta.group = true;
    queue(&ledger, vec![again]);
    gw.work_one(&open(), "test", &script()).await.unwrap();
    assert_eq!(wire.texts().len(), 2);
    assert!(is_silent(" [ SILENT ] "));
    assert!(is_silent("no_reply"));
    assert!(is_silent("\u{200b}[SILENT]"));
    assert!(!is_silent("Use [SILENT] when nothing changed"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_very_long_reply_goes_out_as_a_file_with_a_preview() {
    let dir = tmp("long");
    let db = dir.join("g.db");
    let wire = Wire::default();
    let gw = Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 400).with_long_reply(8);
    queue(
        &Ledger::open(&db).unwrap(),
        vec![says("l1", "!r", "a long one"), says("s1", "!r", "short")],
    );
    gw.work_one(&open(), "test", &script()).await.unwrap();
    let log = wire.log();
    let texts = wire.texts();
    assert_eq!(
        texts.len(),
        1,
        "one preview, not dozens of messages: {texts:?}"
    );
    assert!(texts[0].starts_with("Paragraph 1:"), "{texts:?}");
    assert!(texts[0].contains("reply-"), "{texts:?}");
    let file = log
        .iter()
        .find_map(|o| match o {
            Out::File { name, bytes, .. } => Some((name.clone(), bytes.clone())),
            _ => None,
        })
        .expect("the reply as a file");
    assert!(
        file.0.starts_with("reply-") && file.0.ends_with(".md"),
        "{}",
        file.0
    );
    let body = String::from_utf8(file.1).unwrap();
    assert!(body.contains("Paragraph 40:"), "the whole reply");
    // Short replies are untouched.
    gw.work_one(&open(), "test", &script()).await.unwrap();
    assert_eq!(wire.texts().last().unwrap(), "echo: short");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn progress_modes_show_more_or_less_of_the_activity() {
    let run = |mode: ProgressMode| async move {
        let dir = tmp(&format!("mode-{}", mode.id()));
        let db = dir.join("g.db");
        let wire = Wire::editable();
        let gw = Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 1000).with_progress(mode);
        queue(&Ledger::open(&db).unwrap(), vec![says("t1", "!r", "tools")]);
        gw.work_one(&open(), "test", &script()).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        // The activity as it was last shown.
        wire.log().into_iter().rev().find_map(|o| match o {
            Out::Status { text, .. } | Out::Edit { text, .. } => Some(text),
            _ => None,
        })
    };
    let all = run(ProgressMode::All).await.unwrap();
    // Every call: three commands, the two in a row under one header.
    assert_eq!(all.matches("`x` ").count(), 3, "{all}");
    assert!(!all.contains("```"), "previews are inline: {all}");
    assert_eq!(all.matches("💻 bash").count(), 2, "{all}");
    assert!(all.contains("📖 read_file: \"x\""), "{all}");
    let new = run(ProgressMode::New).await.unwrap();
    assert_eq!(new.matches("bash").count(), 1, "{new}");
    assert!(new.contains("bash ×3"), "{new}");
    assert!(new.contains("read_file"), "{new}");
    assert_eq!(run(ProgressMode::Off).await, None, "no activity message");
    // A room's own choice wins over the platform's.
    let dir = tmp("mode-room");
    let db = dir.join("g.db");
    let ledger = Ledger::open(&db).unwrap();
    ledger
        .set_pref("test", "!quiet", "progress", Some("off"))
        .unwrap();
    let gw = Gateway::new(Wire::editable(), Ledger::open(&db).unwrap(), 1000);
    assert_eq!(gw.progress_for("test", "!quiet"), ProgressMode::Off);
    assert_eq!(gw.progress_for("test", "!other"), ProgressMode::All);
    assert_eq!(ProgressMode::Off.next(), ProgressMode::New);
    assert_eq!(ProgressMode::Verbose.next(), ProgressMode::Off);
    assert_eq!(ProgressMode::parse("detailed"), Some(ProgressMode::Verbose));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_long_turn_says_it_is_still_working_and_the_activity_can_be_cleaned_up() {
    let dir = tmp("still");
    let db = dir.join("g.db");
    let wire = Wire::editable();
    let gw = Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 1000)
        .with_still_working(Duration::from_millis(400))
        .with_cleanup_progress(true);
    queue(
        &Ledger::open(&db).unwrap(),
        vec![says("w1", "!r", "slow one")],
    );
    gw.work_one(&open(), "test", &script()).await.unwrap();
    let log = wire.log();
    let (status_id, first) = log
        .iter()
        .find_map(|o| match o {
            Out::Status { id, text } => Some((id.clone(), text.clone())),
            _ => None,
        })
        .expect("an activity message for the long turn");
    assert!(first.contains("still working"), "{first}");
    // The reply came, then the activity message went away.
    let reply = log
        .iter()
        .position(|o| matches!(o, Out::Text { text, .. } if text == "echo: slow one"))
        .unwrap();
    let deleted = log
        .iter()
        .position(|o| matches!(o, Out::Deleted { id } if *id == status_id))
        .expect("cleaned up");
    assert!(deleted > reply, "{log:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_turn_cut_off_by_a_restart_is_offered_once_after_it() {
    let dir = tmp("cutoff");
    let db = dir.join("g.db");
    {
        let ledger = Ledger::open(&db).unwrap();
        queue(&ledger, vec![says("c1", "!r", "summarise the logs")]);
        assert!(ledger.claim_queued("test").unwrap().is_some());
    }
    let wire = Wire::default();
    let gw = Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 1000);
    let recovered = gw.recover("test").await.unwrap();
    assert_eq!(recovered.interrupted, 1);
    let ledger = Ledger::open(&db).unwrap();
    assert_eq!(ledger.entry("test", "inbound:c1").unwrap().0, "failed");
    let cut = ledger.take_cut_off("test", "!r").expect("remembered");
    assert_eq!(cut.text, "summarise the logs");
    assert_eq!(ledger.take_cut_off("test", "!r"), None, "offered once");
    assert!(is_go_on("Continue."));
    assert!(is_go_on("go on"));
    assert!(!is_go_on("continue with something else"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bare_words_answer_approvals_and_room_rules_persist() {
    use casper_gateway::Choice;
    for yes in ["yes", "Y", "ok", "Okay!", "go", "sure.", "approve"] {
        assert_eq!(bare_answer(yes), Some(Choice::Once), "{yes}");
    }
    for no in ["no", "N", "nope", "deny!"] {
        assert_eq!(bare_answer(no), Some(Choice::Deny), "{no}");
    }
    for other in ["yes please run it", "maybe", "", "no way"] {
        assert_eq!(bare_answer(other), None, "{other}");
    }
    let dir = tmp("rules");
    let ledger = Ledger::open(dir.join("g.db")).unwrap();
    ledger
        .set_pref("test", "!a", "mention", Some("off"))
        .unwrap();
    ledger
        .set_pref("test", "!b", "mention", Some("on"))
        .unwrap();
    let rules = RoomRules::load(&ledger, "test");
    assert_eq!(rules.require_mention("!a"), Some(false));
    assert_eq!(rules.require_mention("!b"), Some(true));
    assert_eq!(rules.require_mention("!c"), None);
    ledger.set_pref("test", "!a", "mention", None).unwrap();
    assert_eq!(RoomRules::load(&ledger, "test").require_mention("!a"), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn role_members_are_allowed_like_listed_users() {
    let mut access = Access {
        own_user: Some("bot".into()),
        ..Default::default()
    };
    access.allowed_users.insert("alice".into());
    access.allowed_roles.insert("mods".into());
    assert!(access.allows_as("alice", &[]));
    assert!(access.allows_as("carol", &["mods".into()]));
    assert!(!access.allows_as("mallory", &["members".into()]));
    assert!(!access.allows_as("bot", &["mods".into()]), "never the bot");
    let mut message = says("x", "!r", "hi");
    message.sender = "carol".into();
    message.meta.roles = vec!["mods".into()];
    assert_eq!(access.admit(&message), casper_gateway::Admission::Admitted);
}
