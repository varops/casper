//! The sync seam: `plan` → `commit` → worker. These tests use a real on-disk
//! ledger and fake transports; no adapter, homeserver or provider.

use async_trait::async_trait;
use casper_gateway::{
    Access, Approval, Batch, Gateway, GatewayError, Handler, Inbound, Ledger, Progress, Reaction,
    Recovered, Transport, Worked, commit, commit_for, plan,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// One outbound message as the fake platform saw it.
#[derive(Debug, Clone)]
struct Sent {
    /// The platform event id the send returned (approvals are keyed by it).
    id: String,
    room: String,
    text: String,
    /// Idempotency key for reply chunks; `None` for notices and approvals.
    key: Option<String>,
    notice: bool,
}

/// Fake transport shared across "restarts": every gateway instance gets a
/// clone, so the log survives a crash. `fail_after = Some(n)` lets `n` more
/// keyed sends through, then fails every keyed send (a crash mid-delivery).
#[derive(Clone, Default)]
struct Wire {
    log: Arc<Mutex<Vec<Sent>>>,
    fail_after: Arc<Mutex<Option<usize>>>,
    ids: Arc<AtomicUsize>,
}

impl Wire {
    /// The same wire for the next gateway instance, with a new failure budget.
    fn failing_after(&self, n: Option<usize>) -> Self {
        *self.fail_after.lock().unwrap() = n;
        self.clone()
    }

    fn sent(&self) -> Vec<Sent> {
        self.log.lock().unwrap().clone()
    }

    fn record(&self, room: &str, text: &str, key: Option<&str>, notice: bool) -> String {
        let id = format!("$out-{}", self.ids.fetch_add(1, Ordering::SeqCst));
        self.log.lock().unwrap().push(Sent {
            id: id.clone(),
            room: room.into(),
            text: text.into(),
            key: key.map(str::to_string),
            notice,
        });
        id
    }
}

#[async_trait]
impl Transport for Wire {
    async fn send(&self, room: &str, text: &str) -> Result<String, GatewayError> {
        Ok(self.record(room, text, None, false))
    }

    async fn send_keyed(&self, room: &str, text: &str, key: &str) -> Result<String, GatewayError> {
        {
            let mut budget = self.fail_after.lock().unwrap();
            match budget.as_mut() {
                Some(0) => return Err(GatewayError::Transport("injected crash".into())),
                Some(n) => *n -= 1,
                None => {}
            }
        }
        Ok(self.record(room, text, Some(key), false))
    }

    async fn notice(&self, room: &str, text: &str) -> Result<(), GatewayError> {
        self.record(room, text, None, true);
        Ok(())
    }
}

/// Scripted handler. The event text picks the behaviour: `#fail` errors,
/// `#long` replies in several chunks, `#hang` signals `hung` and never returns
/// (the test then kills the process mid-run), `#approve` asks the room and
/// waits. Every call is counted by event id; an event without an id is
/// counted under `"<none>"`.
#[derive(Clone, Default)]
struct Script {
    calls: Arc<Mutex<HashMap<String, usize>>>,
    hung: Arc<tokio::sync::Notify>,
}

impl Script {
    fn calls(&self, id: &str) -> usize {
        self.calls.lock().unwrap().get(id).copied().unwrap_or(0)
    }

    fn all_calls(&self) -> HashMap<String, usize> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl Handler for Script {
    async fn respond(
        &self,
        inbound: &Inbound,
        progress: &Progress,
    ) -> Result<String, GatewayError> {
        let id = inbound.event_id.clone().unwrap_or_else(|| "<none>".into());
        *self.calls.lock().unwrap().entry(id.clone()).or_default() += 1;
        if inbound.text.contains("#fail") {
            return Err(GatewayError::Transport(format!("provider 503 for {id}")));
        }
        if inbound.text.contains("#hang") {
            self.hung.notify_one();
            std::future::pending::<()>().await;
        }
        if inbound.text.contains("#approve") {
            return Ok(match progress.approve("bash", "ls").await {
                Approval::Allow | Approval::AllowSession => format!("approved and ran for {id}"),
                Approval::Deny(why) => format!("denied for {id}: {why}"),
            });
        }
        if inbound.text.contains("#long") {
            return Ok(format!("long reply for {id}. ").repeat(12));
        }
        Ok(format!("reply to {id}"))
    }
}

fn open_access() -> Access {
    Access {
        allow_all_users: true,
        ..Default::default()
    }
}

fn says(platform: &str, id: &str, text: &str) -> Inbound {
    Inbound {
        text: text.into(),
        ..event(platform, id)
    }
}

fn tmpdir(tag: &str) -> casper_testkit::TempDir {
    casper_testkit::TempDir::new(&format!("sync-{tag}"))
}

fn event(platform: &str, id: &str) -> Inbound {
    Inbound {
        platform: platform.into(),
        room: "!room".into(),
        sender: "@alice:test".into(),
        text: format!("message {id}"),
        thread: None,
        mentioned: true,
        event_id: Some(id.into()),
        media: None,
        meta: Default::default(),
    }
}

fn reaction(target: &str) -> Reaction {
    Reaction {
        room: "!room".into(),
        sender: "@alice:test".into(),
        target: target.into(),
        allow: true,
        session: false,
    }
}

#[test]
fn a_cursor_is_never_filed_under_a_guessed_platform() {
    let dir = tmpdir("cursor");
    let ledger = Ledger::open(dir.join("deliveries.db")).unwrap();

    // Reactions only: nothing is admitted, so the platform is unknown to
    // `commit`. It must not invent one ("default" used to be written).
    let reactions_only = Batch {
        events: vec![],
        reactions: vec![reaction("$x")],
        cursor: Some("c1".into()),
    };
    commit(&plan(&reactions_only, &ledger), &ledger).unwrap();
    assert_eq!(ledger.cursor("default"), None, "cursor filed under a guess");
    assert_eq!(ledger.cursor("matrix"), None);

    // Named explicitly, the same batch advances its own platform's cursor.
    commit_for("matrix", &plan(&reactions_only, &ledger), &ledger).unwrap();
    assert_eq!(ledger.cursor("matrix").as_deref(), Some("c1"));

    // A plan cannot file another platform's events under this cursor.
    let mixed = Batch {
        events: vec![event("slack", "s1")],
        reactions: vec![],
        cursor: Some("c2".into()),
    };
    assert!(commit_for("matrix", &plan(&mixed, &ledger), &ledger).is_err());
    assert_eq!(
        ledger.cursor("matrix").as_deref(),
        Some("c1"),
        "moved on error"
    );
    assert!(
        ledger.entry("slack", "inbound:s1").is_none(),
        "admitted on error"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn admission_rows_carry_the_event_and_are_claimed_in_order_once() {
    let dir = tmpdir("claim");
    let ledger = Ledger::open(dir.join("deliveries.db")).unwrap();
    let mut second = event("matrix", "e2");
    second.thread = Some("$thread".into());
    let batch = Batch {
        events: vec![event("matrix", "e1"), second.clone(), event("matrix", "e3")],
        reactions: vec![],
        cursor: Some("c1".into()),
    };
    commit_for("matrix", &plan(&batch, &ledger), &ledger).unwrap();

    let first = ledger.claim_queued("matrix").unwrap().expect("e1 queued");
    assert_eq!(first, event("matrix", "e1"), "payload round-trips");
    assert_eq!(ledger.entry("matrix", "inbound:e1").unwrap().0, "running");
    assert_eq!(ledger.claim_queued("matrix").unwrap(), Some(second));
    assert_eq!(
        ledger.claim_queued("matrix").unwrap().unwrap().event_id,
        Some("e3".into())
    );
    assert_eq!(
        ledger.claim_queued("matrix").unwrap(),
        None,
        "claimed twice"
    );
    assert_eq!(
        ledger.claim_queued("slack").unwrap(),
        None,
        "wrong platform"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn claim_queued_never_returns_a_row_twice_across_connections() {
    let dir = tmpdir("claim-race");
    let db = dir.join("deliveries.db");
    let ids: Vec<String> = (0..200).map(|i| format!("r{i}")).collect();
    {
        let ledger = Ledger::open(&db).unwrap();
        let batch = Batch {
            events: ids.iter().map(|id| event("matrix", id)).collect(),
            reactions: vec![],
            cursor: Some("c1".into()),
        };
        commit_for("matrix", &plan(&batch, &ledger), &ledger).unwrap();
    }

    // Two workers, each with its own connection, drain the queue concurrently.
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let db = db.clone();
            std::thread::spawn(move || {
                let ledger = Ledger::open(&db).unwrap();
                let mut mine = Vec::new();
                while let Some(inbound) = ledger.claim_queued("matrix").unwrap() {
                    mine.push(inbound.event_id.unwrap());
                }
                mine
            })
        })
        .collect();
    let mut all: Vec<String> = workers
        .into_iter()
        .flat_map(|w| w.join().unwrap())
        .collect();
    let claimed = all.len();
    all.sort();
    all.dedup();
    assert_eq!(claimed, all.len(), "a row was claimed by both workers");
    let mut expected = ids.clone();
    expected.sort();
    assert_eq!(all, expected, "a queued row was never claimed");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_ledger_from_before_payloads_is_migrated_and_never_runs_a_payloadless_row() {
    let dir = tmpdir("migrate");
    let db = dir.join("deliveries.db");
    {
        // The schema as it was before reply/chunk_limit/payload existed.
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE deliveries (
                platform TEXT NOT NULL, key TEXT NOT NULL, room TEXT NOT NULL,
                status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL, PRIMARY KEY (platform, key));
             INSERT INTO deliveries VALUES ('matrix', 'inbound:old', '!room', 'queued', 0, 'then');",
        )
        .unwrap();
    }

    let ledger = Ledger::open(&db).unwrap();
    // The old row has no payload: it cannot be run, and must not block the
    // queue or be retried.
    assert_eq!(ledger.claim_queued("matrix").unwrap(), None);
    assert_eq!(ledger.entry("matrix", "inbound:old").unwrap().0, "failed");

    // New admissions on the migrated table work.
    let batch = Batch {
        events: vec![event("matrix", "new")],
        reactions: vec![],
        cursor: Some("c1".into()),
    };
    commit_for("matrix", &plan(&batch, &ledger), &ledger).unwrap();
    assert_eq!(
        ledger.claim_queued("matrix").unwrap(),
        Some(event("matrix", "new"))
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn queue(ledger: &Ledger, events: Vec<Inbound>, cursor: &str) {
    let batch = Batch {
        events,
        reactions: vec![],
        cursor: Some(cursor.into()),
    };
    commit_for("matrix", &plan(&batch, ledger), ledger).unwrap();
}

#[tokio::test]
async fn work_one_runs_each_queued_event_once_on_the_same_path_as_handle() {
    let dir = tmpdir("work");
    let db = dir.join("deliveries.db");
    let wire = Wire::default();
    let script = Script::default();
    let gw = Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 100);
    queue(
        &Ledger::open(&db).unwrap(),
        vec![event("matrix", "w1"), says("matrix", "w2", "#long")],
        "c1",
    );

    let first = gw
        .work_one(&open_access(), "matrix", &script)
        .await
        .unwrap();
    assert_eq!(
        first,
        Some(Worked::Replied {
            event_id: "w1".into(),
            chunks: 1
        })
    );
    let second = gw
        .work_one(&open_access(), "matrix", &script)
        .await
        .unwrap();
    assert!(
        matches!(second, Some(Worked::Replied { ref event_id, chunks }) if event_id == "w2" && chunks > 1),
        "{second:?}"
    );
    assert_eq!(
        gw.work_one(&open_access(), "matrix", &script)
            .await
            .unwrap(),
        None
    );

    let ledger = Ledger::open(&db).unwrap();
    assert_eq!(ledger.entry("matrix", "inbound:w1").unwrap().0, "sent");
    assert_eq!(ledger.entry("matrix", "inbound:w2").unwrap().0, "sent");
    assert_eq!(wire.sent()[0].text, "reply to w1");

    // A redelivery through `handle` finds the worker's claim and does nothing.
    let again = gw
        .handle(&open_access(), &event("matrix", "w1"), &script)
        .await;
    assert_eq!(again.unwrap(), Some(0));
    assert_eq!(script.calls("w1"), 1);
    assert_eq!(script.calls("w2"), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn queued_events_are_access_checked_before_the_handler() {
    let dir = tmpdir("work-access");
    let db = dir.join("deliveries.db");
    let wire = Wire::default();
    let script = Script::default();
    let gw = Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 100);

    let mut access = Access::default();
    access.allowed_users.insert("@alice:test".into());
    access.allowed_rooms.insert("!room".into());

    let mut stranger = event("matrix", "a1");
    stranger.sender = "@mallory:test".into();
    let mut elsewhere = event("matrix", "a2");
    elsewhere.room = "!other".into();
    queue(
        &Ledger::open(&db).unwrap(),
        vec![stranger, elsewhere, event("matrix", "a3")],
        "c1",
    );

    let refused = gw.work_one(&access, "matrix", &script).await.unwrap();
    assert_eq!(
        refused,
        Some(Worked::Refused {
            event_id: "a1".into()
        })
    );
    let ignored = gw.work_one(&access, "matrix", &script).await.unwrap();
    assert_eq!(
        ignored,
        Some(Worked::Ignored {
            event_id: "a2".into()
        })
    );
    let replied = gw.work_one(&access, "matrix", &script).await.unwrap();
    assert!(
        matches!(replied, Some(Worked::Replied { .. })),
        "{replied:?}"
    );

    assert_eq!(script.calls("a1"), 0, "refused sender reached the handler");
    assert_eq!(script.calls("a2"), 0, "ignored event reached the handler");
    let sent = wire.sent();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert!(sent[0].text.starts_with("Not allowed"), "{sent:?}");
    assert_eq!(sent[0].room, "!room", "refusal went to the wrong room");
    let ledger = Ledger::open(&db).unwrap();
    assert_eq!(ledger.entry("matrix", "inbound:a1").unwrap().0, "sent");
    assert_eq!(ledger.entry("matrix", "inbound:a2").unwrap().0, "ignored");
    assert_eq!(ledger.entry("matrix", "inbound:a3").unwrap().0, "sent");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_worker_handler_error_fails_once_with_one_notice() {
    let dir = tmpdir("work-fail");
    let db = dir.join("deliveries.db");
    let wire = Wire::default();
    let script = Script::default();
    let gw = Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 100);
    queue(
        &Ledger::open(&db).unwrap(),
        vec![says("matrix", "f1", "#fail")],
        "c1",
    );

    let out = gw
        .work_one(&open_access(), "matrix", &script)
        .await
        .unwrap();
    assert!(
        matches!(out, Some(Worked::Failed { ref event_id, .. }) if event_id == "f1"),
        "{out:?}"
    );
    assert_eq!(
        gw.work_one(&open_access(), "matrix", &script)
            .await
            .unwrap(),
        None
    );
    assert_eq!(gw.recover("matrix").await.unwrap(), Recovered::default());

    assert_eq!(script.calls("f1"), 1);
    let sent = wire.sent();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(
        sent[0].notice && sent[0].text.contains("resend"),
        "{sent:?}"
    );
    assert_eq!(
        Ledger::open(&db)
            .unwrap()
            .entry("matrix", "inbound:f1")
            .unwrap()
            .0,
        "failed"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn recover_finishes_stored_replies_and_fails_interrupted_runs_once() {
    let dir = tmpdir("recover");
    let db = dir.join("deliveries.db");
    let wire = Wire::default();
    {
        // A dead process: one reply stored with its first chunk already sent,
        // one handler that was running when it died.
        let ledger = Ledger::open(&db).unwrap();
        queue(
            &ledger,
            vec![event("matrix", "r1"), event("matrix", "r2")],
            "c1",
        );
        assert!(ledger.claim_queued("matrix").unwrap().is_some());
        ledger
            .set_replied("matrix", "inbound:r1", "first part.\n\nsecond part.", 15)
            .unwrap();
        ledger.record("matrix", "r1:0", "!room", "sent");
        assert!(ledger.claim_queued("matrix").unwrap().is_some());
    }

    let gw = Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 100);
    let recovered = gw.recover("matrix").await.unwrap();
    assert_eq!(
        recovered,
        Recovered {
            resumed: 1,
            interrupted: 1
        }
    );
    let sent = wire.sent();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(
        sent[0].key.as_deref(),
        Some("r1:1"),
        "resent an already-sent chunk"
    );
    assert!(
        sent[1].notice && sent[1].text.contains("resend"),
        "{sent:?}"
    );

    let ledger = Ledger::open(&db).unwrap();
    assert_eq!(ledger.entry("matrix", "inbound:r1").unwrap().0, "sent");
    assert_eq!(ledger.entry("matrix", "inbound:r2").unwrap().0, "failed");

    // Recovering again does nothing: no second notice, no resend.
    assert_eq!(gw.recover("matrix").await.unwrap(), Recovered::default());
    assert_eq!(wire.sent().len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Crash-and-restart property test
// ---------------------------------------------------------------------------

/// xorshift64*: deterministic batches without a test dependency.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % n
    }
}

/// The platform's history for one seed. Batch `i` carries cursor `c{i}`. New
/// events have mixed behaviours; batches also redeliver earlier events, carry
/// events without an id, and carry reactions to unknown targets.
fn history(seed: u64) -> Vec<Batch> {
    let mut rng = Rng::new(seed);
    let mut seen: Vec<Inbound> = Vec::new();
    let mut next = 0usize;
    let mut batches = Vec::new();
    for i in 0..(3 + rng.below(6)) {
        let mut events = Vec::new();
        for _ in 0..rng.below(5) {
            let text = match rng.below(20) {
                0..=10 => "plain",
                11..=14 => "#long",
                15..=17 => "#fail",
                _ => "#hang",
            };
            let event = says("matrix", &format!("e{next}"), text);
            next += 1;
            seen.push(event.clone());
            events.push(event);
        }
        if !seen.is_empty() && rng.below(3) == 0 {
            // The platform redelivers something it already sent.
            events.push(seen[rng.below(seen.len() as u64) as usize].clone());
        }
        if rng.below(3) == 0 {
            events.push(Inbound {
                event_id: None,
                media: None,
                ..says("matrix", "unused", "an event without an id")
            });
        }
        let reactions = if rng.below(3) == 0 {
            vec![reaction(&format!("$unknown-{i}"))]
        } else {
            vec![]
        };
        batches.push(Batch {
            events,
            reactions,
            cursor: Some(format!("c{i}")),
        });
    }
    batches
}

fn cursor_index(ledger: &Ledger) -> Option<usize> {
    ledger
        .cursor("matrix")
        .map(|c| c.trim_start_matches('c').parse().unwrap())
}

/// The cursor never advances past an event that was not admitted: every
/// event with an id, in every batch up to the stored cursor, has a row.
fn assert_cursor_covers_admissions(ledger: &Ledger, batches: &[Batch], seed: u64) {
    let Some(upto) = cursor_index(ledger) else {
        return;
    };
    for batch in &batches[..=upto] {
        for event in &batch.events {
            if let Some(id) = &event.event_id {
                assert!(
                    ledger.entry("matrix", &format!("inbound:{id}")).is_some(),
                    "seed {seed}: cursor c{upto} advanced past unadmitted event {id}"
                );
            }
        }
    }
}

#[derive(Default, Debug)]
struct Crashes {
    before_commit: usize,
    after_commit: usize,
    mid_delivery: usize,
    mid_run: usize,
}

#[tokio::test]
async fn crash_and_restart_never_runs_an_event_twice_or_strands_it() {
    const SEEDS: u64 = 64;
    let access = open_access();
    let mut crashes = Crashes::default();

    for seed in 1..=SEEDS {
        let dir = tmpdir(&format!("prop-{seed}"));
        let db = dir.join("deliveries.db");
        let batches = history(seed);
        let wire = Wire::default();
        let script = Script::default();
        let mut rng = Rng::new(seed ^ 0xc0ff_ee00);
        // Injected crashes per seed; once spent, the process runs clean (a
        // `#hang` event still kills it, but each can be claimed only once).
        let mut budget = 1 + rng.below(5);

        let mut lives = 0;
        'life: loop {
            lives += 1;
            assert!(lives < 100, "seed {seed}: did not converge");

            // A fresh process: new gateway, new connections, same file.
            let fail_after = if budget > 0 && rng.below(3) == 0 {
                budget -= 1;
                Some(rng.below(3) as usize)
            } else {
                None
            };
            let gw = Gateway::new(
                wire.failing_after(fail_after),
                Ledger::open(&db).unwrap(),
                40,
            );
            let sync = Ledger::open(&db).unwrap();
            assert_cursor_covers_admissions(&sync, &batches, seed);
            if gw.recover("matrix").await.is_err() {
                crashes.mid_delivery += 1;
                continue 'life;
            }

            loop {
                // The platform redelivers from the stored cursor.
                let next = cursor_index(&sync).map_or(0, |i| i + 1);
                let synced = next >= batches.len();
                if !synced && rng.below(2) == 0 {
                    let planned = plan(&batches[next], &sync);
                    if budget > 0 && rng.below(6) == 0 {
                        budget -= 1;
                        crashes.before_commit += 1;
                        continue 'life;
                    }
                    commit_for("matrix", &planned, &sync).unwrap();
                    assert_cursor_covers_admissions(&sync, &batches, seed);
                    for r in &planned.resolve {
                        let _ = gw
                            .approvals()
                            .resolve(&access, &r.room, &r.sender, &r.target, r.allow);
                    }
                    if budget > 0 && rng.below(6) == 0 {
                        budget -= 1;
                        crashes.after_commit += 1;
                        continue 'life;
                    }
                    continue;
                }

                let outcome = tokio::select! {
                    biased;
                    _ = script.hung.notified() => None,
                    worked = gw.work_one(&access, "matrix", &script) => Some(worked),
                };
                match outcome {
                    // Killed while the handler was running.
                    None => {
                        crashes.mid_run += 1;
                        continue 'life;
                    }
                    // The transport died mid-delivery; so does the process.
                    Some(Err(_)) => {
                        crashes.mid_delivery += 1;
                        continue 'life;
                    }
                    Some(Ok(None)) if synced => break 'life,
                    Some(Ok(_)) => {}
                }
            }
        }

        let ledger = Ledger::open(&db).unwrap();

        // At most once: no event reached the handler twice, across every crash.
        let calls = script.all_calls();
        for (id, n) in &calls {
            assert!(*n <= 1, "seed {seed}: {id} reached the handler {n} times");
        }
        // An event without an id never reaches the handler…
        assert_eq!(script.calls("<none>"), 0, "seed {seed}: id-less event ran");

        // …and is never admitted: one row per distinct id, nothing else.
        let ids: std::collections::BTreeSet<String> = batches
            .iter()
            .flat_map(|b| b.events.iter().filter_map(|e| e.event_id.clone()))
            .collect();
        let rows: i64 = rusqlite::Connection::open(&db)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM deliveries WHERE key LIKE 'inbound:%'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            rows as usize,
            ids.len(),
            "seed {seed}: unexpected admissions"
        );

        // No admitted event is stranded: every one ends `sent` or `failed`, a
        // sent one ran exactly once and its reply went out.
        let mut failed = 0;
        for id in &ids {
            let (status, _, _) = ledger
                .entry("matrix", &format!("inbound:{id}"))
                .unwrap_or_else(|| panic!("seed {seed}: {id} was never admitted"));
            match status.as_str() {
                "sent" => {
                    assert_eq!(
                        calls.get(id),
                        Some(&1),
                        "seed {seed}: {id} sent without running"
                    );
                    assert!(
                        wire.sent()
                            .iter()
                            .any(|s| s.key.as_deref() == Some(&format!("{id}:0"))),
                        "seed {seed}: {id} marked sent but never delivered"
                    );
                }
                "failed" => failed += 1,
                other => panic!("seed {seed}: {id} stranded as '{other}'"),
            }
        }

        // The cursor reached the end of the history.
        assert_eq!(
            ledger.cursor("matrix"),
            Some(format!("c{}", batches.len() - 1)),
            "seed {seed}"
        );

        // No chunk was delivered twice, and every failed event got exactly
        // one "please resend" notice.
        let sent = wire.sent();
        let mut keys: Vec<&String> = sent.iter().filter_map(|s| s.key.as_ref()).collect();
        let total = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(
            keys.len(),
            total,
            "seed {seed}: a chunk was delivered twice"
        );
        let notices = sent
            .iter()
            .filter(|s| s.notice && s.text.contains("resend"))
            .count();
        assert_eq!(notices, failed, "seed {seed}: one notice per failed event");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // The seeds must actually exercise every crash point.
    assert!(crashes.before_commit > 0, "{crashes:?}");
    assert!(crashes.after_commit > 0, "{crashes:?}");
    assert!(crashes.mid_delivery > 0, "{crashes:?}");
    assert!(crashes.mid_run > 0, "{crashes:?}");
}

#[tokio::test]
async fn a_reaction_resolves_an_approval_while_the_handler_runs() {
    use casper_gateway::Resolve;

    let dir = tmpdir("approve");
    let db = dir.join("deliveries.db");
    let wire = Wire::default();
    let script = Script::default();
    let access = open_access();
    let gw = Gateway::new(wire.clone(), Ledger::open(&db).unwrap(), 100)
        .with_approval_timeout(std::time::Duration::from_secs(10));
    let sync = Ledger::open(&db).unwrap();
    queue(&sync, vec![says("matrix", "q1", "#approve")], "c1");
    let approvals = gw.approvals();

    let worker = gw.work_one(&access, "matrix", &script);
    let platform = async {
        // Wait until the running handler has asked the room.
        let target = loop {
            if let Some(ask) = wire
                .sent()
                .into_iter()
                .find(|s| s.text.starts_with("Approval needed"))
            {
                break ask.id;
            }
            tokio::task::yield_now().await;
        };
        assert_eq!(
            sync.entry("matrix", "inbound:q1").unwrap().0,
            "running",
            "the handler must still be running when the reaction arrives"
        );

        // The reaction arrives in the next sync batch, through the seam.
        let batch = Batch {
            events: vec![],
            reactions: vec![Reaction {
                room: "!room".into(),
                sender: "@alice:test".into(),
                target,
                allow: true,
                session: false,
            }],
            cursor: Some("c2".into()),
        };
        let planned = plan(&batch, &sync);
        commit_for("matrix", &planned, &sync).unwrap();
        planned
            .resolve
            .iter()
            .map(|r| approvals.resolve(&access, &r.room, &r.sender, &r.target, r.allow))
            .collect::<Vec<_>>()
    };

    let (worked, resolutions) = tokio::join!(worker, platform);
    assert_eq!(resolutions, vec![Resolve::Applied]);
    assert_eq!(
        worked.unwrap(),
        Some(Worked::Replied {
            event_id: "q1".into(),
            chunks: 1
        })
    );
    assert!(
        wire.sent()
            .iter()
            .any(|s| s.text == "approved and ran for q1"),
        "{:?}",
        wire.sent()
    );
    assert_eq!(sync.entry("matrix", "inbound:q1").unwrap().0, "sent");
    assert_eq!(sync.cursor("matrix").as_deref(), Some("c2"));
    assert_eq!(script.calls("q1"), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
