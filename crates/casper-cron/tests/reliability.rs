//! Per-job settings, re-runs after an unreachable provider, failure
//! streaks reported once, blocked configurations, cancelling, several
//! chats, results without their wrapper, and one job's result in another's
//! prompt. Hand-moved clock, scripted runner, fake chats; no real waiting.

use async_trait::async_trait;
use casper_cron::ops::{self, Changes, Ctx, Spec};
use casper_cron::{
    Deliver, DeliverError, Limits, ManualClock, Message, RunOutput, RunRequest, Runner, Scheduler,
    Target,
};
use casper_state::{Job, JobSettings, Store};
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

type Reply = Box<dyn Fn(&RunRequest, usize) -> RunOutput + Send + Sync>;

/// Answers each run with `reply(request, n)` (n counts from 0).
struct Runs {
    asked: Mutex<Vec<RunRequest>>,
    reply: Reply,
    blocked: Mutex<Option<String>>,
    forever: bool,
}

impl Runs {
    fn new(reply: impl Fn(&RunRequest, usize) -> RunOutput + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            asked: Mutex::default(),
            reply: Box::new(reply),
            blocked: Mutex::default(),
            forever: false,
        })
    }

    fn count(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

#[async_trait]
impl Runner for Runs {
    async fn run(&self, request: &RunRequest) -> RunOutput {
        let n = {
            let mut asked = self.asked.lock().unwrap();
            asked.push(request.clone());
            asked.len() - 1
        };
        if self.forever {
            std::future::pending::<()>().await;
        }
        (self.reply)(request, n)
    }

    async fn preflight(&self, _job: &Job) -> Option<String> {
        self.blocked.lock().unwrap().clone()
    }
}

fn ok(text: &str) -> RunOutput {
    RunOutput {
        ok: true,
        text: text.into(),
        ..Default::default()
    }
}

fn unreachable() -> RunOutput {
    RunOutput {
        ok: false,
        text: "The run failed: connection refused".into(),
        unreachable: true,
        ..Default::default()
    }
}

/// Chats: some refuse, all can be down; the home channels are telegram:5
/// and discord:7.
#[derive(Default)]
struct Chats {
    down: Mutex<bool>,
    refuse: Mutex<Vec<String>>,
    sent: Mutex<Vec<(Target, Message)>>,
    next_id: Mutex<u64>,
}

impl Chats {
    fn texts(&self) -> Vec<String> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|(_, m)| m.text.clone())
            .collect()
    }

    fn targets(&self) -> Vec<String> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|(t, _)| t.to_string())
            .collect()
    }
}

#[async_trait]
impl Deliver for Chats {
    async fn deliver(&self, target: &Target, message: &Message) -> Result<(), DeliverError> {
        self.deliver_ids(target, message).await.map(|_| ())
    }

    async fn deliver_ids(
        &self,
        target: &Target,
        message: &Message,
    ) -> Result<Vec<String>, DeliverError> {
        if *self.down.lock().unwrap() {
            return Err(DeliverError::Unavailable("down".into()));
        }
        if self.refuse.lock().unwrap().contains(&target.to_string()) {
            return Err(DeliverError::Failed("not an allowed chat".into()));
        }
        self.sent
            .lock()
            .unwrap()
            .push((target.clone(), message.clone()));
        let mut id = self.next_id.lock().unwrap();
        *id += 1;
        Ok(vec![format!("m{id}")])
    }

    fn home_channels(&self) -> Vec<Target> {
        vec![
            Target::parse("telegram:5").unwrap(),
            Target::parse("discord:7").unwrap(),
        ]
    }
}

struct World {
    store: Arc<Mutex<Store>>,
    clock: Arc<ManualClock>,
    chats: Arc<Chats>,
    scheduler: Arc<Scheduler>,
}

fn world(runner: Arc<dyn Runner>, limits: Limits) -> World {
    let store = Arc::new(Mutex::new(Store::in_memory().unwrap()));
    let clock = Arc::new(ManualClock::new(utc("2026-11-23T10:00:00Z")));
    let chats = Arc::new(Chats::default());
    let scheduler = Scheduler::new(
        store.clone(),
        clock.clone(),
        runner,
        chats.clone(),
        berlin(),
        limits,
    );
    World {
        store,
        clock,
        chats,
        scheduler,
    }
}

impl World {
    fn ctx<'a>(&self, store: &'a Store) -> Ctx<'a> {
        Ctx {
            store,
            now: casper_cron::Clock::now(self.clock.as_ref()),
            tz: berlin(),
            limits: Limits::default(),
        }
    }

    fn add(&self, schedule: &str, spec: impl FnOnce(&mut Spec)) -> String {
        let store = self.store.lock().unwrap();
        let mut s = Spec {
            name: Some("Report".into()),
            prompt: "Write the report".into(),
            schedule: schedule.into(),
            deliver: Target::parse("telegram:5"),
            ..Default::default()
        };
        spec(&mut s);
        ops::create(&self.ctx(&store), s).unwrap().id
    }

    async fn check(&self) -> casper_cron::scheduler::Checked {
        let (checked, handles) = self.scheduler.check().await;
        for h in handles {
            h.await.unwrap();
        }
        checked
    }

    fn job(&self, id: &str) -> Job {
        self.store.lock().unwrap().job(id).unwrap().unwrap()
    }

    fn runs(&self, id: &str) -> Vec<casper_state::JobRun> {
        self.store.lock().unwrap().job_runs(Some(id), 100).unwrap()
    }
}

#[tokio::test]
async fn an_unreachable_provider_is_tried_again_after_5_15_and_30_minutes() {
    let runs = Runs::new(|_, _| unreachable());
    let w = world(runs.clone(), Limits::default());
    let id = w.add("every 1d", |_| {});
    w.clock.advance(86_400);
    w.check().await;
    assert_eq!(runs.count(), 1);
    // Not sent: a re-run is planned 5 minutes later.
    assert!(w.chats.texts().is_empty());
    let job = w.job(&id);
    let first = casper_cron::Clock::now(w.clock.as_ref()).timestamp();
    assert_eq!(job.retry_at, Some(first + 300));
    assert_eq!(job.retry_attempt, 1);
    assert!(
        w.runs(&id)[0].output.contains("trying again"),
        "{}",
        w.runs(&id)[0].output
    );
    assert_eq!(w.runs(&id)[0].delivery, "muted");

    for (delay, attempt) in [(300, 1), (900, 2), (1800, 3)] {
        w.clock.advance(delay - 1);
        assert!(w.check().await.retried.is_empty(), "not yet");
        w.clock.advance(1);
        let checked = w.check().await;
        assert_eq!(checked.retried, vec![id.clone()], "re-run {attempt}");
        let asked = runs.asked.lock().unwrap().last().unwrap().clone();
        assert_eq!(asked.attempt, attempt);
        assert_eq!(w.runs(&id)[0].trigger.as_deref(), Some("retry"));
    }
    // Three re-runs failed: now the failure is reported, once.
    assert_eq!(runs.count(), 4);
    let texts = w.chats.texts();
    assert_eq!(texts.len(), 1, "{texts:?}");
    assert!(texts[0].starts_with("⚠️ Report failed"), "{}", texts[0]);
    let job = w.job(&id);
    assert_eq!((job.retry_at, job.retry_attempt), (None, 0));
    assert_eq!(job.fail_streak, 1);
    assert!(job.alerted);
    // The regular schedule went on meanwhile.
    assert_eq!(job.next_run, Some(utc("2026-11-25T10:00:00Z").timestamp()));
}

#[tokio::test]
async fn other_failures_are_not_run_again() {
    let runs = Runs::new(|_, _| RunOutput {
        ok: false,
        text: "the tool crashed".into(),
        ..Default::default()
    });
    let w = world(runs.clone(), Limits::default());
    let id = w.add("every 1d", |_| {});
    w.clock.advance(86_400);
    w.check().await;
    assert_eq!(w.job(&id).retry_at, None);
    assert_eq!(w.chats.texts().len(), 1);
    // Switched off: an unreachable provider is not retried either.
    let runs = Runs::new(|_, _| unreachable());
    let w = world(
        runs,
        Limits {
            retry_unreachable: false,
            ..Limits::default()
        },
    );
    let id = w.add("every 1d", |_| {});
    w.clock.advance(86_400);
    w.check().await;
    assert_eq!(w.job(&id).retry_at, None);
    assert_eq!(w.chats.texts().len(), 1);
}

#[tokio::test]
async fn a_failure_streak_is_reported_once_and_the_recovery_is_said() {
    let runs = Runs::new(|_, n| {
        if n < 3 {
            RunOutput {
                ok: false,
                text: format!("failure number {n}"),
                ..Default::default()
            }
        } else {
            ok("All good again.")
        }
    });
    let w = world(runs.clone(), Limits::default());
    let id = w.add("every 1h", |_| {});
    for _ in 0..4 {
        w.clock.advance(3600);
        w.check().await;
    }
    assert_eq!(runs.count(), 4);
    let texts = w.chats.texts();
    assert_eq!(texts.len(), 2, "{texts:?}");
    assert!(texts[0].contains("failure number 0"));
    assert!(texts[0].contains("not sent until it works again"));
    assert!(texts[1].contains("All good again."));
    assert!(
        texts[1].contains("works again after 3 failed runs"),
        "{}",
        texts[1]
    );
    let runs = w.runs(&id);
    // Newest first: ok, muted, muted, sent.
    assert_eq!(runs[1].delivery, "muted");
    assert!(
        runs[1].output.contains("Failure 3 in a row"),
        "{}",
        runs[1].output
    );
    let job = w.job(&id);
    assert_eq!((job.fail_streak, job.alerted), (0, false));
}

#[tokio::test]
async fn a_job_the_configuration_cannot_run_is_blocked_and_reported_once() {
    let runs = Runs::new(|_, _| ok("ran"));
    *runs.blocked.lock().unwrap() = Some("OPENROUTER_API_KEY is not set".into());
    let w = world(runs.clone(), Limits::default());
    let id = w.add("every 1h", |_| {});
    for _ in 0..3 {
        w.clock.advance(3600);
        w.check().await;
    }
    assert_eq!(runs.count(), 0, "no model call");
    let job = w.job(&id);
    assert_eq!(job.last_status.as_deref(), Some("blocked_config"));
    let texts = w.chats.texts();
    assert_eq!(texts.len(), 1, "{texts:?}");
    assert!(texts[0].contains("could not run"), "{}", texts[0]);
    assert!(texts[0].contains("OPENROUTER_API_KEY"));
    assert_eq!(w.runs(&id)[0].delivery, "muted");
    let status = {
        let store = w.store.lock().unwrap();
        ops::status_lines(&w.ctx(&store), 300).join("\n")
    };
    assert!(status.contains("blocked"), "{status}");
    // Fixed: the next run works and says so.
    *runs.blocked.lock().unwrap() = None;
    w.clock.advance(3600);
    w.check().await;
    assert_eq!(runs.count(), 1);
    assert!(w.chats.texts()[1].contains("works again"));
}

#[tokio::test]
async fn markers_skips_and_wrapper_settings() {
    let runs = Runs::new(|request, _| match request.job.name.as_str() {
        "Failing" => ok("[CRON_FAILURE]\nThe disk is 99% full."),
        "Quiet" => RunOutput {
            ok: true,
            text: "the check said there is nothing new".into(),
            skipped: true,
            ..Default::default()
        },
        _ => ok("Plain answer."),
    });
    let w = world(runs.clone(), Limits::default());
    let failing = w.add("every 1h", |s| s.name = Some("Failing".into()));
    let quiet = w.add("every 1h", |s| s.name = Some("Quiet".into()));
    let bare = w.add("every 1h", |s| {
        s.name = Some("Bare".into());
        s.settings.wrap = Some(false);
    });
    w.clock.advance(3600);
    for _ in 0..3 {
        w.check().await;
    }
    assert_eq!(w.job(&failing).last_status.as_deref(), Some("error"));
    assert_eq!(w.job(&quiet).last_status.as_deref(), Some("skipped"));
    assert_eq!(w.runs(&quiet)[0].delivery, "none");
    let sent = w.chats.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 2);
    let fail = sent.iter().find(|(_, m)| m.text.contains("disk")).unwrap();
    assert!(
        fail.1.text.starts_with("⚠️ Failing failed"),
        "{}",
        fail.1.text
    );
    assert!(!fail.1.text.contains("[CRON_FAILURE]"));
    let plain = sent.iter().find(|(_, m)| m.text.contains("Plain")).unwrap();
    assert_eq!(plain.1.text, "Plain answer.", "no header");
    assert_eq!(plain.1.job_id, None, "no footer");
    let _ = bare;
    // The global switch: everything unwrapped.
    let runs = Runs::new(|_, _| ok("Just this."));
    let w = world(
        runs,
        Limits {
            wrap: false,
            ..Limits::default()
        },
    );
    w.add("every 1h", |_| {});
    w.clock.advance(3600);
    w.check().await;
    assert_eq!(w.chats.texts(), ["Just this."]);
}

#[tokio::test]
async fn results_fan_out_to_several_chats_and_all_home_channels() {
    let runs = Runs::new(|_, _| ok("News."));
    let w = world(runs, Limits::default());
    let two = w.add("every 1h", |s| {
        s.deliver_more = vec![Target::parse("matrix:!r:x").unwrap()];
    });
    w.clock.advance(3600);
    w.check().await;
    assert_eq!(
        w.job(&two).deliver.as_deref(),
        Some("telegram:5,matrix:!r:x")
    );
    assert_eq!(w.chats.targets(), ["telegram:5", "matrix:!r:x"]);
    assert_eq!(w.runs(&two)[0].delivery, "sent");
    // The messages can be found again (a reply to one carries its result).
    let found = w
        .store
        .lock()
        .unwrap()
        .job_message("matrix", "!r:x", "m2")
        .unwrap()
        .unwrap();
    assert_eq!(found.run.job_id, two);
    assert_eq!(found.job_name.as_deref(), Some("Report"));

    let w = world(Runs::new(|_, _| ok("To everyone.")), Limits::default());
    let all = w.add("every 1h", |s| {
        s.deliver_all = true;
    });
    assert_eq!(w.job(&all).deliver.as_deref(), Some("telegram:5,all"));
    w.clock.advance(3600);
    w.check().await;
    // telegram:5 once, though both the list and `all` name it.
    assert_eq!(w.chats.targets(), ["telegram:5", "discord:7"]);
}

#[tokio::test]
async fn one_chat_failing_does_not_stop_the_others_and_waits_are_retried() {
    let w = world(Runs::new(|_, _| ok("Hello.")), Limits::default());
    let id = w.add("every 1h", |s| {
        s.deliver_more = vec![Target::parse("discord:7").unwrap()];
    });
    w.chats.refuse.lock().unwrap().push("discord:7".into());
    w.clock.advance(3600);
    w.check().await;
    let run = &w.runs(&id)[0];
    assert!(
        run.delivery.starts_with("partly failed: discord:7"),
        "{}",
        run.delivery
    );
    assert_eq!(w.job(&id).last_status.as_deref(), Some("ok"));

    // Every chat refuses: the job is `delivery_failed`, not failing.
    w.chats.refuse.lock().unwrap().push("telegram:5".into());
    w.clock.advance(3600);
    w.check().await;
    let job = w.job(&id);
    assert_eq!(job.last_status.as_deref(), Some("delivery_failed"));
    assert_eq!(job.fail_streak, 0);

    // One platform down: only the chats not reached yet are tried again.
    w.chats.refuse.lock().unwrap().clear();
    *w.chats.down.lock().unwrap() = true;
    w.clock.advance(3600);
    w.check().await;
    assert_eq!(w.runs(&id)[0].delivery, "pending");
    *w.chats.down.lock().unwrap() = false;
    w.clock.advance(60);
    let before = w.chats.texts().len();
    assert_eq!(w.check().await.delivered, 1);
    assert_eq!(w.chats.texts().len(), before + 2);
}

#[tokio::test(start_paused = true)]
async fn a_running_job_can_be_cancelled_from_anywhere() {
    let runs = Arc::new(Runs {
        asked: Mutex::default(),
        reply: Box::new(|_, _| ok("never")),
        blocked: Mutex::default(),
        forever: true,
    });
    let w = world(runs, Limits::default());
    let id = w.add("every 1h", |_| {});
    w.clock.advance(3600);
    let (checked, handles) = w.scheduler.check().await;
    assert_eq!(checked.started, vec![id.clone()]);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    {
        let store = w.store.lock().unwrap();
        let job = ops::cancel(&w.ctx(&store), &id).unwrap();
        assert!(job.cancel_requested);
    }
    for h in handles {
        tokio::time::timeout(Duration::from_secs(10), h)
            .await
            .expect("stopped soon after the request")
            .unwrap();
    }
    let job = w.job(&id);
    assert_eq!(job.last_status.as_deref(), Some("cancelled"));
    assert!(!job.cancel_requested && job.running_since.is_none());
    assert!(w.chats.texts().is_empty(), "a cancel is not reported");
    let store = w.store.lock().unwrap();
    assert!(
        ops::cancel(&w.ctx(&store), &id)
            .unwrap_err()
            .contains("not running")
    );
}

#[tokio::test]
async fn a_job_can_read_another_jobs_last_result() {
    let runs = Runs::new(|request, _| match request.job.name.as_str() {
        "Collect" => ok("Three new issues: #1, #2, #3."),
        _ => ok(&format!(
            "Summary based on: {}",
            request.context.clone().unwrap_or_default()
        )),
    });
    let w = world(runs.clone(), Limits::default());
    let collect = w.add("every 1h", |s| s.name = Some("Collect".into()));
    let summary = w.add("every 2h", |s| {
        s.name = Some("Summarise".into());
        s.settings.context_from = Some("collect".into());
    });
    assert_eq!(
        w.job(&summary).settings.context_from.as_deref(),
        Some(collect.as_str()),
        "stored as the id"
    );
    w.clock.advance(3600);
    w.check().await;
    w.clock.advance(3600);
    w.check().await;
    w.check().await;
    let asked = runs.asked.lock().unwrap().clone();
    let summary_run = asked.iter().find(|r| r.job.id == summary).unwrap();
    let context = summary_run.context.clone().unwrap();
    assert!(context.contains("Three new issues"), "{context}");
    assert!(context.contains(&collect), "{context}");
}

#[tokio::test]
async fn per_job_zone_and_grace() {
    let runs = Runs::new(|_, _| ok("ok"));
    let w = world(runs.clone(), Limits::default());
    let tokyo = w.add("every day at 9am", |s| {
        s.settings.timezone = Some("Asia/Tokyo".into());
    });
    // 09:00 in Tokyo is 00:00 UTC.
    assert_eq!(
        w.job(&tokyo).next_run,
        Some(utc("2026-11-24T00:00:00Z").timestamp())
    );
    // Moving the job to Berlin moves its next run.
    {
        let store = w.store.lock().unwrap();
        ops::update(
            &w.ctx(&store),
            &tokyo,
            Changes {
                timezone: Some(Some("Europe/Berlin".into())),
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert_eq!(
        w.job(&tokyo).next_run,
        Some(utc("2026-11-24T08:00:00Z").timestamp())
    );
    {
        let store = w.store.lock().unwrap();
        ops::remove(&w.ctx(&store), &tokyo).unwrap();
    }
    // Grace: without catch-up, a job 40 minutes late runs only when its
    // grace allows it.
    let strict = w.add("every 1d", |s| {
        s.catch_up = Some(false);
        s.settings.grace_secs = Some(600);
    });
    let lenient = w.add("every 1d", |s| {
        s.catch_up = Some(false);
        s.settings.grace_secs = Some(3600);
    });
    w.clock.set(utc("2026-11-24T10:40:00Z"));
    let checked = w.check().await;
    assert_eq!(checked.missed, vec![strict]);
    assert_eq!(checked.started, vec![lenient]);
}

#[test]
fn settings_are_checked_and_stored() {
    let store = Store::in_memory().unwrap();
    let ctx = Ctx {
        store: &store,
        now: utc("2026-11-23T10:00:00Z"),
        tz: berlin(),
        limits: Limits::default(),
    };
    let spec = |settings: JobSettings| Spec {
        prompt: "x".into(),
        schedule: "every 1h".into(),
        settings,
        ..Default::default()
    };
    for (settings, hint) in [
        (
            JobSettings {
                reasoning: Some("extreme".into()),
                ..Default::default()
            },
            "reasoning",
        ),
        (
            JobSettings {
                timezone: Some("Mars/Base".into()),
                ..Default::default()
            },
            "IANA",
        ),
        (
            JobSettings {
                model: Some("two words".into()),
                ..Default::default()
            },
            "spaces",
        ),
        (
            JobSettings {
                script: Some("echo hi\u{202e}".into()),
                ..Default::default()
            },
            "invisible",
        ),
        (
            JobSettings {
                skills: vec!["../etc".into(), "a b".into()],
                ..Default::default()
            },
            "skill name",
        ),
        (
            JobSettings {
                context_from: Some("nope".into()),
                ..Default::default()
            },
            "no job",
        ),
        (
            JobSettings {
                grace_secs: Some(100_000),
                ..Default::default()
            },
            "grace",
        ),
    ] {
        let err = ops::create(&ctx, spec(settings)).unwrap_err();
        assert!(err.contains(hint), "{hint}: {err}");
    }
    let job = ops::create(
        &ctx,
        Spec {
            prompt: String::new(),
            schedule: "30m".into(),
            settings: JobSettings {
                script: Some("df -h /".into()),
                skills: vec!["ops".into(), "ops".into()],
                model: Some("openrouter:qwen/qwen3".into()),
                reasoning: Some("LOW".into()),
                timezone: Some("utc".into()),
                wrap: Some(false),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(job.schedule, "every 30m", "a bare duration repeats");
    assert_eq!(job.prompt, "(script) df -h /");
    assert_eq!(job.settings.skills, ["ops"]);
    assert_eq!(job.settings.reasoning.as_deref(), Some("low"));
    assert_eq!(job.settings.timezone.as_deref(), Some("UTC"));
    let lines = ops::settings_lines(&job).join("\n");
    assert!(
        lines.contains("script: df -h /") && lines.contains("wrap: off"),
        "{lines}"
    );
    assert!(ops::line(&job, ctx.now, ctx.tz).contains("(script)"));
    // Clearing a setting puts the global one back.
    let cleared = ops::update(
        &ctx,
        &job.id,
        Changes {
            model: Some(None),
            wrap: Some(None),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(cleared.settings.model, None);
    assert_eq!(cleared.settings.wrap, None);
    assert_eq!(cleared.settings.script.as_deref(), Some("df -h /"));
    // Pause and resume them all.
    assert_eq!(ops::pause_all(&ctx).unwrap(), 1);
    assert_eq!(store.job(&job.id).unwrap().unwrap().state(), "paused");
    assert_eq!(ops::resume_all(&ctx).unwrap().len(), 1);
    assert_eq!(store.job(&job.id).unwrap().unwrap().state(), "scheduled");
}
