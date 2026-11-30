//! The scheduler with a hand-moved clock, a scripted runner and a fake
//! chat: timing, missed runs, delivery retries, timeouts, limits. No real
//! waiting (time-outs use tokio's paused clock).

use async_trait::async_trait;
use casper_cron::ops::{self, Ctx, Spec};
use casper_cron::{
    Deliver, DeliverError, Limits, ManualClock, Message, RunOutput, RunRequest, Runner, Scheduler,
    Target,
};
use casper_state::Store;
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn utc(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn berlin() -> Tz {
    "Europe/Berlin".parse().unwrap()
}

/// Answers each run with `reply(prompt)`; records what it was asked.
struct Script {
    asked: Mutex<Vec<RunRequest>>,
    reply: Box<dyn Fn(&RunRequest) -> RunOutput + Send + Sync>,
    /// Runs wait for this when set (to hold a slot).
    gate: Option<Arc<tokio::sync::Notify>>,
    forever: bool,
}

impl Script {
    fn answering(text: &'static str) -> Arc<Self> {
        Arc::new(Self {
            asked: Mutex::default(),
            reply: Box::new(move |_| RunOutput {
                ok: true,
                text: text.into(),
                ..Default::default()
            }),
            gate: None,
            forever: false,
        })
    }

    fn count(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

#[async_trait]
impl Runner for Script {
    async fn run(&self, request: &RunRequest) -> RunOutput {
        self.asked.lock().unwrap().push(request.clone());
        if let Some(gate) = &self.gate {
            gate.notified().await;
        }
        if self.forever {
            std::future::pending::<()>().await;
        }
        (self.reply)(request)
    }
}

/// A chat that can be down.
#[derive(Default)]
struct Chat {
    down: Mutex<bool>,
    refuse: Mutex<bool>,
    sent: Mutex<Vec<(Target, Message)>>,
}

impl Chat {
    fn texts(&self) -> Vec<String> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|(_, m)| m.text.clone())
            .collect()
    }
}

#[async_trait]
impl Deliver for Chat {
    async fn deliver(&self, target: &Target, message: &Message) -> Result<(), DeliverError> {
        if *self.down.lock().unwrap() {
            return Err(DeliverError::Unavailable("telegram is not running".into()));
        }
        if *self.refuse.lock().unwrap() {
            return Err(DeliverError::Failed("not an allowed chat".into()));
        }
        self.sent
            .lock()
            .unwrap()
            .push((target.clone(), message.clone()));
        Ok(())
    }
}

struct World {
    store: Arc<Mutex<Store>>,
    clock: Arc<ManualClock>,
    chat: Arc<Chat>,
    scheduler: Arc<Scheduler>,
}

fn world(runner: Arc<dyn Runner>, limits: Limits, start: &str) -> World {
    let store = Arc::new(Mutex::new(Store::in_memory().unwrap()));
    let clock = Arc::new(ManualClock::new(utc(start)));
    let chat = Arc::new(Chat::default());
    let scheduler = Scheduler::new(
        store.clone(),
        clock.clone(),
        runner,
        chat.clone(),
        berlin(),
        limits,
    );
    World {
        store,
        clock,
        chat,
        scheduler,
    }
}

impl World {
    fn add(&self, schedule: &str, spec: impl FnOnce(&mut Spec)) -> String {
        let store = self.store.lock().unwrap();
        let mut s = Spec {
            name: Some("Report".into()),
            prompt: "Write the report".into(),
            schedule: schedule.into(),
            deliver: Target::parse("telegram:5"),
            origin: Some("telegram:5".into()),
            ..Default::default()
        };
        spec(&mut s);
        ops::create(
            &Ctx {
                store: &store,
                now: casper_cron::Clock::now(self.clock.as_ref()),
                tz: berlin(),
                limits: Limits {
                    min_interval: 60,
                    ..Limits::default()
                },
            },
            s,
        )
        .unwrap()
        .id
    }

    /// One check, waiting for the runs it started.
    async fn check(&self) -> casper_cron::scheduler::Checked {
        let (checked, handles) = self.scheduler.check().await;
        for h in handles {
            h.await.unwrap();
        }
        checked
    }

    fn job(&self, id: &str) -> casper_state::Job {
        self.store.lock().unwrap().job(id).unwrap().unwrap()
    }

    fn runs(&self, id: &str) -> Vec<casper_state::JobRun> {
        self.store.lock().unwrap().job_runs(Some(id), 100).unwrap()
    }
}

#[tokio::test]
async fn a_due_job_runs_once_and_its_result_reaches_the_chat() {
    let script = Script::answering("All quiet on the servers.");
    let w = world(script.clone(), Limits::default(), "2026-11-23T10:00:00Z");
    let id = w.add("every 30m", |_| {});
    // Not due yet.
    assert!(w.check().await.started.is_empty());
    assert_eq!(script.count(), 0);

    w.clock.advance(30 * 60);
    let checked = w.check().await;
    assert_eq!(checked.started, vec![id.clone()]);
    assert_eq!(script.count(), 1);
    let asked = script.asked.lock().unwrap()[0].clone();
    assert!(asked.session.starts_with(&format!("cron-{id}-")));
    assert_eq!(asked.late_by, 0);

    let texts = w.chat.texts();
    assert_eq!(texts.len(), 1);
    assert!(
        texts[0].starts_with(&format!("⏰ Report (job {id})")),
        "{}",
        texts[0]
    );
    assert!(texts[0].contains("All quiet on the servers."));
    let sent = w.chat.sent.lock().unwrap()[0].clone();
    assert_eq!(sent.0, Target::parse("telegram:5").unwrap());
    assert_eq!(sent.1.job_id.as_deref(), Some(id.as_str()));

    let job = w.job(&id);
    assert_eq!(job.run_count, 1);
    assert_eq!(job.last_status.as_deref(), Some("ok"));
    assert_eq!(
        job.next_run,
        Some(utc("2026-11-23T11:00:00Z").timestamp()),
        "the next slot"
    );
    let runs = w.runs(&id);
    assert_eq!(
        (runs[0].status.as_str(), runs[0].delivery.as_str()),
        ("ok", "sent")
    );

    // Checking again at the same moment runs nothing.
    assert!(w.check().await.started.is_empty());
    assert_eq!(script.count(), 1);
}

#[tokio::test]
async fn a_held_scheduler_starts_nothing_until_it_is_let_go() {
    let script = Script::answering("Ran after the stop.");
    let w = world(script.clone(), Limits::default(), "2026-11-23T10:00:00Z");
    w.add("every 30m", |_| {});
    let held = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let flag = held.clone();
    w.scheduler
        .hold_while(move || flag.load(std::sync::atomic::Ordering::SeqCst));
    assert!(w.scheduler.held());
    w.clock.advance(30 * 60);
    let running = tokio::spawn(w.scheduler.clone().run_forever(Duration::from_millis(20)));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(script.count(), 0, "due, but held");

    held.store(false, std::sync::atomic::Ordering::SeqCst);
    w.scheduler.wake_handle().notify_one();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while script.count() == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "never ran once let go"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(script.count(), 1);
    running.abort();
}

#[tokio::test]
async fn after_downtime_a_missed_job_runs_once_not_once_per_miss() {
    let script = Script::answering("done");
    let w = world(script.clone(), Limits::default(), "2026-11-23T10:00:00Z");
    let id = w.add("every 30m", |_| {});
    // Casper was not running for three hours and ten minutes.
    w.clock.set(utc("2026-11-23T13:40:00Z"));
    let checked = w.check().await;
    assert_eq!(checked.started, vec![id.clone()]);
    assert_eq!(script.count(), 1);
    let request = script.asked.lock().unwrap()[0].clone();
    assert_eq!(request.occurrences, 7);
    let text = &w.chat.texts()[0];
    assert!(text.contains("late"), "{text}");
    assert!(
        text.contains("due 7 times meanwhile; it ran once"),
        "{text}"
    );
    // Back on the grid, after now.
    assert_eq!(
        w.job(&id).next_run,
        Some(utc("2026-11-23T14:00:00Z").timestamp())
    );
    for _ in 0..3 {
        assert!(w.check().await.started.is_empty());
    }
    assert_eq!(script.count(), 1);
}

#[tokio::test]
async fn without_catch_up_a_run_too_late_is_skipped_and_recorded() {
    let script = Script::answering("done");
    let w = world(script.clone(), Limits::default(), "2026-11-23T10:00:00Z");
    let late = w.add("every 1h", |s| s.catch_up = Some(false));
    let in_grace = w.add("every 2h", |s| s.catch_up = Some(false));
    // 11:00 and 12:00 are due. At 12:20 the hourly job (grace 30 min) is
    // 80 minutes late; the two-hourly one is 20 minutes late (grace 1 h).
    w.clock.set(utc("2026-11-23T12:20:00Z"));
    let checked = w.check().await;
    assert_eq!(checked.missed, vec![late.clone()]);
    assert_eq!(checked.started, vec![in_grace.clone()]);
    let runs = w.runs(&late);
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].status, "missed");
    assert!(
        runs[0].output.contains("missed twice") || runs[0].output.contains("2 times"),
        "{}",
        runs[0].output
    );
    assert_eq!(
        w.job(&late).next_run,
        Some(utc("2026-11-23T13:00:00Z").timestamp())
    );
    assert_eq!(w.job(&late).run_count, 0);
}

#[tokio::test]
async fn a_one_time_job_runs_once_then_is_finished() {
    let script = Script::answering("Time to stretch.");
    let w = world(script.clone(), Limits::default(), "2026-11-23T10:00:00Z");
    let id = w.add("in 20 minutes", |_| {});
    w.clock.advance(20 * 60);
    w.check().await;
    let job = w.job(&id);
    assert_eq!((job.state(), job.next_run), ("finished", None));
    w.clock.advance(3600);
    w.check().await;
    assert_eq!(script.count(), 1);
}

#[tokio::test]
async fn repeat_stops_a_job_after_that_many_runs() {
    let script = Script::answering("tick");
    let w = world(script.clone(), Limits::default(), "2026-11-23T10:00:00Z");
    let id = w.add("every 10m", |s| s.repeat = Some(2));
    for _ in 0..5 {
        w.clock.advance(600);
        w.check().await;
    }
    assert_eq!(script.count(), 2);
    assert_eq!(w.job(&id).state(), "finished");
}

#[tokio::test]
async fn a_result_waits_for_its_platform_and_is_sent_when_it_is_back() {
    let script = Script::answering("Backup finished.");
    let w = world(script.clone(), Limits::default(), "2026-11-23T10:00:00Z");
    let id = w.add("every 1h", |_| {});
    *w.chat.down.lock().unwrap() = true;
    w.clock.advance(3600);
    w.check().await;
    assert!(w.chat.texts().is_empty());
    assert_eq!(w.runs(&id)[0].delivery, "pending");

    // Still down at the next check: still waiting, the job is not re-run.
    w.clock.advance(60);
    w.check().await;
    assert_eq!(w.runs(&id)[0].delivery, "pending");
    assert_eq!(script.count(), 1);

    *w.chat.down.lock().unwrap() = false;
    w.clock.advance(60);
    let checked = w.check().await;
    assert_eq!(checked.delivered, 1);
    let texts = w.chat.texts();
    assert_eq!(texts.len(), 1);
    assert!(texts[0].contains("Backup finished."), "{}", texts[0]);
    let run = &w.runs(&id)[0];
    assert_eq!(run.delivery, "sent");
    assert_eq!(
        w.chat.sent.lock().unwrap()[0].1.key,
        format!("cron-run-{}", run.id)
    );

    // A chat that is no longer allowed: given up, not retried.
    *w.chat.refuse.lock().unwrap() = true;
    w.clock.advance(3600);
    w.check().await;
    assert!(
        w.runs(&id)[0]
            .delivery
            .starts_with("failed: not an allowed chat")
    );
}

#[tokio::test]
async fn a_result_that_waits_more_than_a_day_is_given_up() {
    let script = Script::answering("x");
    let w = world(script, Limits::default(), "2026-11-23T10:00:00Z");
    let id = w.add("in 5 minutes", |_| {});
    *w.chat.down.lock().unwrap() = true;
    w.clock.advance(300);
    w.check().await;
    w.clock.advance(25 * 3600);
    w.check().await;
    assert!(w.runs(&id)[0].delivery.starts_with("failed"));
}

#[tokio::test]
async fn silent_answers_and_jobs_without_a_chat_send_nothing() {
    let script = Script::answering("[SILENT] nothing changed");
    let w = world(script.clone(), Limits::default(), "2026-11-23T10:00:00Z");
    let quiet = w.add("every 1h", |_| {});
    let stored = w.add("every 1h", |s| s.deliver = None);
    w.clock.advance(3600);
    // One slot: the second job starts at the next check.
    w.check().await;
    w.check().await;
    assert_eq!(script.count(), 2);
    assert!(w.chat.texts().is_empty());
    assert_eq!(w.runs(&quiet)[0].delivery, "silent");
    assert_eq!(w.runs(&stored)[0].delivery, "none");
    assert!(w.runs(&stored)[0].output.contains("nothing changed"));
}

#[tokio::test]
async fn refused_calls_are_reported_with_the_result() {
    let script = Arc::new(Script {
        asked: Mutex::default(),
        reply: Box::new(|_| RunOutput {
            ok: true,
            text: "I could not restart the service.".into(),
            refused: vec!["bash: systemctl restart web (needs approval)".into()],
            attachments: Vec::new(),
            ..Default::default()
        }),
        gate: None,
        forever: false,
    });
    let w = world(script, Limits::default(), "2026-11-23T10:00:00Z");
    let id = w.add("every 1h", |_| {});
    w.clock.advance(3600);
    w.check().await;
    let text = &w.chat.texts()[0];
    assert!(text.contains("nobody was there to give it"), "{text}");
    assert!(text.contains("• bash: systemctl restart web"), "{text}");
    let run = &w.runs(&id)[0];
    assert_eq!(run.refused, 1);
    assert!(run.output.contains("systemctl restart web"));
}

#[tokio::test]
async fn failures_are_delivered_as_failures() {
    let script = Arc::new(Script {
        asked: Mutex::default(),
        reply: Box::new(|_| RunOutput {
            ok: false,
            text: "provider: 503 Service Unavailable".into(),
            ..Default::default()
        }),
        gate: None,
        forever: false,
    });
    let w = world(script, Limits::default(), "2026-11-23T10:00:00Z");
    let id = w.add("every 1h", |_| {});
    w.clock.advance(3600);
    w.check().await;
    assert!(w.chat.texts()[0].starts_with("⚠️ Report failed"));
    assert_eq!(w.job(&id).last_status.as_deref(), Some("error"));
}

#[tokio::test(start_paused = true)]
async fn a_run_longer_than_the_limit_is_stopped() {
    let script = Arc::new(Script {
        asked: Mutex::default(),
        reply: Box::new(|_| RunOutput::default()),
        gate: None,
        forever: true,
    });
    let limits = Limits {
        timeout: Duration::from_secs(90),
        ..Limits::default()
    };
    let w = world(script.clone(), limits, "2026-11-23T10:00:00Z");
    let id = w.add("every 1h", |_| {});
    w.clock.advance(3600);
    w.check().await;
    let job = w.job(&id);
    assert_eq!(job.last_status.as_deref(), Some("timeout"));
    assert_eq!(job.running_since, None, "released");
    assert!(w.chat.texts()[0].contains("Stopped after 1 minute 30 seconds"));
}

#[tokio::test]
async fn runs_wait_for_a_free_slot() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let script = Arc::new(Script {
        asked: Mutex::default(),
        reply: Box::new(|_| RunOutput {
            ok: true,
            text: "ok".into(),
            ..Default::default()
        }),
        gate: Some(gate.clone()),
        forever: false,
    });
    let w = world(script.clone(), Limits::default(), "2026-11-23T10:00:00Z");
    let first = w.add("every 1h", |_| {});
    let second = w.add("every 1h", |s| s.name = Some("Second".into()));
    w.clock.advance(3600);
    let (checked, handles) = w.scheduler.check().await;
    assert_eq!(checked.started, vec![first.clone()], "one slot");
    tokio::task::yield_now().await;
    // While the first runs, the second waits (and is not claimed).
    let (checked, _) = w.scheduler.check().await;
    assert!(checked.started.is_empty());
    assert_eq!(
        w.job(&second).next_run,
        Some(utc("2026-11-23T11:00:00Z").timestamp())
    );
    gate.notify_one();
    for h in handles {
        h.await.unwrap();
    }
    let (checked, handles) = w.scheduler.check().await;
    assert_eq!(checked.started, vec![second.clone()]);
    gate.notify_one();
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(script.count(), 2);
}

#[tokio::test]
async fn a_run_cut_short_by_a_crash_is_reported_and_not_repeated() {
    let script = Script::answering("x");
    let w = world(script.clone(), Limits::default(), "2026-11-23T10:00:00Z");
    let id = w.add("every 1h", |_| {});
    {
        let store = w.store.lock().unwrap();
        store
            .claim_job_run(
                &id,
                utc("2026-11-23T11:00:00Z").timestamp(),
                Some(utc("2026-11-23T12:00:00Z").timestamp()),
                utc("2026-11-23T11:00:00Z").timestamp(),
                "cron-dead",
            )
            .unwrap()
            .unwrap();
    }
    // A new process starts at 11:30.
    w.clock.set(utc("2026-11-23T11:30:00Z"));
    assert_eq!(w.scheduler.recover().await, 1);
    let checked = w.check().await;
    assert!(checked.started.is_empty());
    assert_eq!(checked.delivered, 1);
    assert!(
        w.chat.texts()[0].contains("was interrupted"),
        "{:?}",
        w.chat.texts()
    );
    assert_eq!(script.count(), 0);
}

#[tokio::test]
async fn a_cron_job_follows_local_time() {
    let script = Script::answering("Good morning.");
    let w = world(script.clone(), Limits::default(), "2026-11-23T10:00:00Z");
    let id = w.add("weekdays at 7:30", |_| {});
    // Tuesday 07:30 in Berlin is 06:30 UTC.
    assert_eq!(
        w.job(&id).next_run,
        Some(utc("2026-11-24T06:30:00Z").timestamp())
    );
    w.clock.set(utc("2026-11-24T06:30:00Z"));
    w.check().await;
    assert_eq!(script.count(), 1);
    // Friday's run is followed by Monday's.
    w.clock.set(utc("2026-11-27T06:30:00Z"));
    w.check().await;
    assert_eq!(
        w.job(&id).next_run,
        Some(utc("2026-11-30T06:30:00Z").timestamp())
    );
}
