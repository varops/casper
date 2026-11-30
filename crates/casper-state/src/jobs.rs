//! Scheduled jobs, their runs, and the chats Casper has talked in.
//!
//! A job is a prompt run as an agent turn on a schedule (see `casper-cron`
//! for the schedules and the scheduler). Times are Unix seconds (UTC).
//!
//! A run is claimed in one transaction that also moves the job to its next
//! time, so whatever crashes afterwards, an occurrence runs at most once:
//! a process that dies mid-run leaves a `running` row that the next start
//! marks `interrupted`, and the job does not run that occurrence again.

use crate::{StateError, Store};
use chrono::Utc;
use rusqlite::{OptionalExtension, Row, params};

/// A scheduled job as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub id: String,
    pub name: String,
    pub prompt: String,
    /// The canonical schedule (`cron 0 9 * * *`, `every 30m`,
    /// `once 2026-11-24T08:00:00Z`).
    pub schedule: String,
    /// Where it was created: `telegram:5`, `matrix:!room:server`, `tui`,
    /// `cli`.
    pub origin: Option<String>,
    /// Where results go (`platform:room`), or `None` to only store them.
    pub deliver: Option<String>,
    /// `false` while paused.
    pub enabled: bool,
    /// The next time it runs; `None` when it has no further run.
    pub next_run: Option<i64>,
    pub last_run: Option<i64>,
    pub last_status: Option<String>,
    pub run_count: i64,
    /// Stop after this many runs (`None`: no limit).
    pub max_runs: Option<i64>,
    /// After downtime, run a missed occurrence once even when it is late
    /// beyond the grace window.
    pub catch_up: bool,
    /// Set while a run is in flight.
    pub running_since: Option<i64>,
    /// The conversation it was created in.
    pub created_session: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    /// What it runs with (version 8).
    pub settings: JobSettings,
    /// Failed runs in a row (0 after a good one).
    pub fail_streak: i64,
    /// The current failure streak was reported; later failures in it are
    /// stored, not sent, until a run succeeds.
    pub alerted: bool,
    /// A re-run after the model's provider could not be reached, when one
    /// is due.
    pub retry_at: Option<i64>,
    /// Re-runs done for the occurrence that failed (0 to 3).
    pub retry_attempt: i64,
    /// Someone asked to stop the run in flight.
    pub cancel_requested: bool,
}

/// What a job runs with, beyond its prompt and schedule. Everything is
/// optional; `None` (or empty) means the global setting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobSettings {
    /// Skills loaded in full for the run.
    pub skills: Vec<String>,
    /// `model` or `provider:model`.
    pub model: Option<String>,
    /// Reasoning effort (`none`, `low`, `medium`, `high`, `xhigh`).
    pub reasoning: Option<String>,
    /// The folder the run works in, inside what tools may reach.
    pub workdir: Option<String>,
    /// IANA time zone of the schedule.
    pub timezone: Option<String>,
    /// How late (seconds) a missed run may still start when catch-up is off.
    pub grace_secs: Option<i64>,
    /// Which tools the run gets (a toolset spec like `web,files,-bash`).
    pub toolsets: Option<String>,
    /// A command run instead of the model; its output is the result.
    pub script: Option<String>,
    /// A command run before the model that decides whether to wake it.
    pub check: Option<String>,
    /// Another job whose last result goes into this one's prompt.
    pub context_from: Option<String>,
    /// `Some(false)`: deliver the result alone, without the header and
    /// footer lines; `None`: as the global `cron_wrap` says.
    pub wrap: Option<bool>,
}

impl JobSettings {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl Job {
    /// Paused, finished, or scheduled.
    pub fn state(&self) -> &'static str {
        if self.running_since.is_some() {
            "running"
        } else if !self.enabled {
            "paused"
        } else if self.next_run.is_none() {
            "finished"
        } else {
            "scheduled"
        }
    }
}

/// A job to insert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewJob {
    pub id: String,
    pub name: String,
    pub prompt: String,
    pub schedule: String,
    pub origin: Option<String>,
    pub deliver: Option<String>,
    pub next_run: Option<i64>,
    pub max_runs: Option<i64>,
    pub catch_up: bool,
    pub enabled: bool,
    pub created_session: Option<String>,
}

/// One run of a job (or a recorded miss).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRun {
    pub id: i64,
    pub job_id: String,
    pub scheduled_for: Option<i64>,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    /// `running`, `ok`, `error`, `timeout`, `missed`, `interrupted`.
    pub status: String,
    pub output: String,
    /// Tool calls refused because nobody was there to approve them.
    pub refused: i64,
    pub session_id: Option<String>,
    pub deliver_to: Option<String>,
    /// `none`, `pending`, `sent`, `silent`, or `failed: <why>`.
    pub delivery: String,
    /// Files to send with the result (JSON), kept for a retried delivery.
    pub attachments: Option<String>,
    pub attempts: i64,
    /// Targets (`platform:room`) the result already reached, when it goes
    /// to several.
    pub delivered: Vec<String>,
    /// `retry` (after the provider was unreachable), `manual`, or `None`
    /// for a scheduled run.
    pub trigger: Option<String>,
}

/// A chat message a run's result was posted as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobMessage {
    pub run: JobRun,
    pub job_name: Option<String>,
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunFinish {
    pub status: String,
    pub output: String,
    pub refused: i64,
    pub delivery: String,
    pub attachments: Option<String>,
}

/// A chat where an allowed user has talked to Casper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownChat {
    pub platform: String,
    pub room: String,
    /// The allowed user who spoke there last.
    pub sender: String,
    pub last_seen: String,
}

const JOB_COLUMNS: &str = "id, name, prompt, schedule, origin, deliver, enabled, next_run, \
     last_run, last_status, run_count, max_runs, catch_up, running_since, created_session, \
     created_at, updated_at, skills, model, reasoning, workdir, timezone, grace_secs, toolsets, \
     script, check_script, context_from, wrap, fail_streak, alerted, retry_at, retry_attempt, \
     cancel_requested";

const RUN_COLUMNS: &str = "id, job_id, scheduled_for, started_at, finished_at, status, output, \
     refused, session_id, deliver_to, delivery, attachments, attempts, delivered, trigger";

/// A list column: comma separated, blanks dropped.
fn list_from(text: Option<String>) -> Vec<String> {
    text.map(|t| {
        t.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    })
    .unwrap_or_default()
}

fn list_to(items: &[String]) -> Option<String> {
    (!items.is_empty()).then(|| items.join(","))
}

fn job_from(r: &Row) -> rusqlite::Result<Job> {
    Ok(Job {
        id: r.get(0)?,
        name: r.get(1)?,
        prompt: r.get(2)?,
        schedule: r.get(3)?,
        origin: r.get(4)?,
        deliver: r.get(5)?,
        enabled: r.get::<_, i64>(6)? != 0,
        next_run: r.get(7)?,
        last_run: r.get(8)?,
        last_status: r.get(9)?,
        run_count: r.get(10)?,
        max_runs: r.get(11)?,
        catch_up: r.get::<_, i64>(12)? != 0,
        running_since: r.get(13)?,
        created_session: r.get(14)?,
        created_at: r.get(15)?,
        updated_at: r.get(16)?,
        settings: JobSettings {
            skills: list_from(r.get(17)?),
            model: r.get(18)?,
            reasoning: r.get(19)?,
            workdir: r.get(20)?,
            timezone: r.get(21)?,
            grace_secs: r.get(22)?,
            toolsets: r.get(23)?,
            script: r.get(24)?,
            check: r.get(25)?,
            context_from: r.get(26)?,
            wrap: r.get::<_, Option<i64>>(27)?.map(|w| w != 0),
        },
        fail_streak: r.get(28)?,
        alerted: r.get::<_, i64>(29)? != 0,
        retry_at: r.get(30)?,
        retry_attempt: r.get(31)?,
        cancel_requested: r.get::<_, i64>(32)? != 0,
    })
}

fn run_from(r: &Row) -> rusqlite::Result<JobRun> {
    Ok(JobRun {
        id: r.get(0)?,
        job_id: r.get(1)?,
        scheduled_for: r.get(2)?,
        started_at: r.get(3)?,
        finished_at: r.get(4)?,
        status: r.get(5)?,
        output: r.get(6)?,
        refused: r.get(7)?,
        session_id: r.get(8)?,
        deliver_to: r.get(9)?,
        delivery: r.get(10)?,
        attachments: r.get(11)?,
        attempts: r.get(12)?,
        delivered: list_from(r.get(13)?),
        trigger: r.get(14)?,
    })
}

/// Runs kept per job; older ones are pruned as new ones finish.
pub const RUNS_KEPT_PER_JOB: i64 = 50;

impl Store {
    pub fn insert_job(&self, job: &NewJob) -> Result<(), StateError> {
        self.insert_job_with(job, &JobSettings::default())
    }

    /// Insert a job with its settings, in one transaction.
    pub fn insert_job_with(&self, job: &NewJob, settings: &JobSettings) -> Result<(), StateError> {
        let now = Utc::now().to_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO jobs (id, name, prompt, schedule, origin, deliver, enabled, next_run,
                               max_runs, catch_up, created_session, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
            params![
                job.id,
                job.name,
                job.prompt,
                job.schedule,
                job.origin,
                job.deliver,
                job.enabled as i64,
                job.next_run,
                job.max_runs,
                job.catch_up as i64,
                job.created_session,
                now
            ],
        )?;
        write_settings(&tx, &job.id, settings)?;
        tx.commit()?;
        Ok(())
    }

    pub fn job(&self, id: &str) -> Result<Option<Job>, StateError> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {JOB_COLUMNS} FROM jobs WHERE id = ?1"),
                params![id],
                job_from,
            )
            .optional()?)
    }

    /// Jobs a user's reference names: the job with exactly this id, else
    /// every job with this name (case-insensitive). More than one means the
    /// name is ambiguous.
    pub fn find_jobs(&self, id_or_name: &str) -> Result<Vec<Job>, StateError> {
        let wanted = id_or_name.trim();
        if let Some(job) = self.job(wanted)? {
            return Ok(vec![job]);
        }
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {JOB_COLUMNS} FROM jobs WHERE lower(name) = lower(?1) ORDER BY created_at"
        ))?;
        let rows = stmt.query_map(params![wanted], job_from)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Every job, by creation.
    pub fn jobs(&self) -> Result<Vec<Job>, StateError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {JOB_COLUMNS} FROM jobs ORDER BY created_at, id"
        ))?;
        let rows = stmt.query_map([], job_from)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn job_count(&self) -> Result<usize, StateError> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM jobs", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    /// Write the fields a user can change: name, prompt, schedule,
    /// delivery, enabled, next run, run limit, catch-up and the settings.
    pub fn update_job(&self, job: &Job) -> Result<(), StateError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE jobs SET name = ?2, prompt = ?3, schedule = ?4, deliver = ?5, enabled = ?6,
                             next_run = ?7, max_runs = ?8, catch_up = ?9, updated_at = ?10
             WHERE id = ?1",
            params![
                job.id,
                job.name,
                job.prompt,
                job.schedule,
                job.deliver,
                job.enabled as i64,
                job.next_run,
                job.max_runs,
                job.catch_up as i64,
                Utc::now().to_rfc3339()
            ],
        )?;
        write_settings(&tx, &job.id, &job.settings)?;
        tx.commit()?;
        Ok(())
    }

    /// Pause every enabled job; returns how many were paused.
    pub fn pause_all_jobs(&self) -> Result<usize, StateError> {
        Ok(self.conn.execute(
            "UPDATE jobs SET enabled = 0, updated_at = ?1 WHERE enabled = 1",
            params![Utc::now().to_rfc3339()],
        )?)
    }

    /// The failure streak after a run: `streak` failures in a row, and
    /// whether that streak has been reported.
    pub fn set_job_health(&self, id: &str, streak: i64, alerted: bool) -> Result<(), StateError> {
        self.conn.execute(
            "UPDATE jobs SET fail_streak = ?2, alerted = ?3 WHERE id = ?1",
            params![id, streak, alerted as i64],
        )?;
        Ok(())
    }

    /// A job's status as lists show it (`delivery_failed` when the run was
    /// fine but its result reached no chat).
    pub fn set_job_status(&self, id: &str, status: &str) -> Result<(), StateError> {
        self.conn.execute(
            "UPDATE jobs SET last_status = ?2 WHERE id = ?1",
            params![id, status],
        )?;
        Ok(())
    }

    /// Re-run the job at `at` (attempt `attempt`, counting from 1), or
    /// clear a planned re-run with `None` (and attempt 0).
    pub fn set_job_retry(&self, id: &str, at: Option<i64>, attempt: i64) -> Result<(), StateError> {
        self.conn.execute(
            "UPDATE jobs SET retry_at = ?2, retry_attempt = ?3 WHERE id = ?1",
            params![id, at, attempt],
        )?;
        Ok(())
    }

    /// Ask the scheduler running this job to stop it. `false` when it is
    /// not running.
    pub fn request_job_cancel(&self, id: &str) -> Result<bool, StateError> {
        Ok(self.conn.execute(
            "UPDATE jobs SET cancel_requested = 1 WHERE id = ?1 AND running_since IS NOT NULL",
            params![id],
        )? == 1)
    }

    /// Whether someone asked to stop this job's run.
    pub fn job_cancel_requested(&self, id: &str) -> Result<bool, StateError> {
        Ok(self
            .conn
            .query_row(
                "SELECT cancel_requested FROM jobs WHERE id = ?1",
                params![id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0)
            != 0)
    }

    /// The last run of a job that produced a result (status `ok`).
    pub fn last_ok_run(&self, job_id: &str) -> Result<Option<JobRun>, StateError> {
        Ok(self
            .conn
            .query_row(
                &format!(
                    "SELECT {RUN_COLUMNS} FROM job_runs WHERE job_id = ?1 AND status = 'ok'
                     ORDER BY id DESC LIMIT 1"
                ),
                params![job_id],
                run_from,
            )
            .optional()?)
    }

    /// One run.
    pub fn job_run(&self, run: i64) -> Result<Option<JobRun>, StateError> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {RUN_COLUMNS} FROM job_runs WHERE id = ?1"),
                params![run],
                run_from,
            )
            .optional()?)
    }

    /// The result reached `target` (one of several it goes to).
    pub fn mark_run_delivered(&self, run: i64, target: &str) -> Result<(), StateError> {
        let current: Option<String> = self
            .conn
            .query_row(
                "SELECT delivered FROM job_runs WHERE id = ?1",
                params![run],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let mut list = list_from(current);
        if !list.iter().any(|t| t == target) {
            list.push(target.to_string());
        }
        self.conn.execute(
            "UPDATE job_runs SET delivered = ?2 WHERE id = ?1",
            params![run, list_to(&list)],
        )?;
        Ok(())
    }

    /// What started a run (`manual`, `retry`).
    pub fn set_run_trigger(&self, run: i64, trigger: &str) -> Result<(), StateError> {
        self.conn.execute(
            "UPDATE job_runs SET trigger = ?2 WHERE id = ?1",
            params![run, trigger],
        )?;
        Ok(())
    }

    /// The chat messages a run's result was posted as (entries older than
    /// 30 days are dropped meanwhile).
    pub fn record_job_messages(
        &self,
        run: i64,
        platform: &str,
        room: &str,
        ids: &[String],
        now: i64,
    ) -> Result<(), StateError> {
        for id in ids.iter().filter(|i| !i.is_empty()) {
            self.conn.execute(
                "INSERT OR REPLACE INTO job_messages (platform, room, message_id, run_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![platform, room, id, run, now],
            )?;
        }
        self.conn.execute(
            "DELETE FROM job_messages WHERE created_at < ?1",
            params![now - 30 * 86_400],
        )?;
        Ok(())
    }

    /// The run whose result was posted as `message_id` in this chat.
    pub fn job_message(
        &self,
        platform: &str,
        room: &str,
        message_id: &str,
    ) -> Result<Option<JobMessage>, StateError> {
        let run: Option<i64> = self
            .conn
            .query_row(
                "SELECT run_id FROM job_messages
                 WHERE platform = ?1 AND room = ?2 AND message_id = ?3",
                params![platform, room, message_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(run) = run.map(|id| self.job_run(id)).transpose()?.flatten() else {
            return Ok(None);
        };
        let job_name = self.job(&run.job_id)?.map(|j| j.name);
        Ok(Some(JobMessage { run, job_name }))
    }

    /// Remove a job and its run history. `false` when there was none.
    pub fn delete_job(&self, id: &str) -> Result<bool, StateError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM job_runs WHERE job_id = ?1", params![id])?;
        let n = tx.execute("DELETE FROM jobs WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(n > 0)
    }

    /// Enabled jobs whose next run is at or before `now` and that are not
    /// running, earliest first.
    pub fn due_jobs(&self, now: i64) -> Result<Vec<Job>, StateError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {JOB_COLUMNS} FROM jobs
             WHERE enabled = 1 AND next_run IS NOT NULL AND next_run <= ?1
               AND running_since IS NULL
             ORDER BY next_run, created_at"
        ))?;
        let rows = stmt.query_map(params![now], job_from)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Enabled jobs with a re-run due at or before `now` (after the
    /// provider was unreachable) that are not running.
    pub fn due_retries(&self, now: i64) -> Result<Vec<Job>, StateError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {JOB_COLUMNS} FROM jobs
             WHERE enabled = 1 AND retry_at IS NOT NULL AND retry_at <= ?1
               AND running_since IS NULL
             ORDER BY retry_at, created_at"
        ))?;
        let rows = stmt.query_map(params![now], job_from)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// The earliest next run (or re-run) of an enabled job that is not
    /// running.
    pub fn next_due(&self) -> Result<Option<i64>, StateError> {
        let (next, retry): (Option<i64>, Option<i64>) = self.conn.query_row(
            "SELECT MIN(next_run), MIN(retry_at) FROM jobs
             WHERE enabled = 1 AND running_since IS NULL",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(match (next, retry) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        })
    }

    /// Claim the re-run planned at `expected_retry` and start it: the plan
    /// is cleared (its attempt count kept), the job marked running, and a
    /// `running` row written with trigger `retry`. `None` when the job
    /// changed meanwhile.
    pub fn claim_job_retry(
        &self,
        id: &str,
        expected_retry: i64,
        now: i64,
        session: &str,
    ) -> Result<Option<i64>, StateError> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE jobs SET retry_at = NULL, running_since = ?3, cancel_requested = 0,
                             updated_at = ?4
             WHERE id = ?1 AND enabled = 1 AND retry_at = ?2 AND running_since IS NULL",
            params![id, expected_retry, now, Utc::now().to_rfc3339()],
        )?;
        if changed != 1 {
            return Ok(None);
        }
        let deliver: Option<String> =
            tx.query_row("SELECT deliver FROM jobs WHERE id = ?1", params![id], |r| {
                r.get(0)
            })?;
        tx.execute(
            "INSERT INTO job_runs (job_id, scheduled_for, started_at, status, session_id,
                                   deliver_to, trigger)
             VALUES (?1, ?2, ?3, 'running', ?4, ?5, 'retry')",
            params![id, expected_retry, now, session, deliver],
        )?;
        let run = tx.last_insert_rowid();
        tx.commit()?;
        Ok(Some(run))
    }

    /// Claim the occurrence due at `expected_next` and start a run: in one
    /// transaction the job moves to `next` (or to no further run), is
    /// marked running, and a `running` row is written. Returns the run id,
    /// or `None` when the job changed meanwhile (another scheduler claimed
    /// it, or it was paused, edited or removed): nothing is run then.
    pub fn claim_job_run(
        &self,
        id: &str,
        expected_next: i64,
        next: Option<i64>,
        now: i64,
        session: &str,
    ) -> Result<Option<i64>, StateError> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE jobs SET next_run = ?3, running_since = ?4, updated_at = ?5,
                             cancel_requested = 0, retry_at = NULL
             WHERE id = ?1 AND enabled = 1 AND next_run = ?2 AND running_since IS NULL",
            params![id, expected_next, next, now, Utc::now().to_rfc3339()],
        )?;
        if changed != 1 {
            return Ok(None);
        }
        let deliver: Option<String> =
            tx.query_row("SELECT deliver FROM jobs WHERE id = ?1", params![id], |r| {
                r.get(0)
            })?;
        tx.execute(
            "INSERT INTO job_runs (job_id, scheduled_for, started_at, status, session_id, deliver_to)
             VALUES (?1, ?2, ?3, 'running', ?4, ?5)",
            params![id, expected_next, now, session, deliver],
        )?;
        let run = tx.last_insert_rowid();
        tx.commit()?;
        Ok(Some(run))
    }

    /// Skip the occurrence due at `expected_next` (it was missed while
    /// Casper was not running, and is too late to run): the job moves to
    /// `next`, and one `missed` row records how many occurrences were
    /// skipped. `false` when the job changed meanwhile.
    pub fn skip_missed(
        &self,
        id: &str,
        expected_next: i64,
        next: Option<i64>,
        now: i64,
        note: &str,
    ) -> Result<bool, StateError> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE jobs SET next_run = ?3, last_status = 'missed', updated_at = ?4
             WHERE id = ?1 AND enabled = 1 AND next_run = ?2 AND running_since IS NULL",
            params![id, expected_next, next, Utc::now().to_rfc3339()],
        )?;
        if changed != 1 {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO job_runs (job_id, scheduled_for, started_at, finished_at, status, output)
             VALUES (?1, ?2, ?3, ?3, 'missed', ?4)",
            params![id, expected_next, now, note],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Record how a run ended and release the job. Old runs beyond
    /// [`RUNS_KEPT_PER_JOB`] are pruned.
    pub fn finish_job_run(
        &self,
        run: i64,
        job_id: &str,
        now: i64,
        end: &RunFinish,
    ) -> Result<(), StateError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE job_runs SET finished_at = ?2, status = ?3, output = ?4, refused = ?5,
                                 delivery = ?6, attachments = ?7
             WHERE id = ?1",
            params![
                run,
                now,
                end.status,
                end.output,
                end.refused,
                end.delivery,
                end.attachments
            ],
        )?;
        tx.execute(
            "UPDATE jobs SET running_since = NULL, last_run = ?2, last_status = ?3,
                             run_count = run_count + 1, cancel_requested = 0, updated_at = ?4
             WHERE id = ?1",
            params![job_id, now, end.status, Utc::now().to_rfc3339()],
        )?;
        tx.execute(
            "DELETE FROM job_runs WHERE job_id = ?1 AND id NOT IN
                (SELECT id FROM job_runs WHERE job_id = ?1 ORDER BY id DESC LIMIT ?2)",
            params![job_id, RUNS_KEPT_PER_JOB],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// A run's delivery state after an attempt.
    pub fn set_run_delivery(&self, run: i64, delivery: &str) -> Result<(), StateError> {
        self.conn.execute(
            "UPDATE job_runs SET delivery = ?2, attempts = attempts + 1 WHERE id = ?1",
            params![run, delivery],
        )?;
        Ok(())
    }

    /// Finished runs whose result still waits to be delivered, oldest
    /// first, started at or after `since`.
    pub fn pending_deliveries(&self, since: i64) -> Result<Vec<JobRun>, StateError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {RUN_COLUMNS} FROM job_runs
             WHERE delivery = 'pending' AND status <> 'running' AND started_at >= ?1
             ORDER BY id"
        ))?;
        let rows = stmt.query_map(params![since], run_from)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Give up on deliveries older than `before`.
    pub fn expire_deliveries(&self, before: i64) -> Result<usize, StateError> {
        Ok(self.conn.execute(
            "UPDATE job_runs SET delivery = 'failed: the chat was not reachable in time'
             WHERE delivery = 'pending' AND started_at < ?1",
            params![before],
        )?)
    }

    /// Recent runs, newest first: of one job, or of every job.
    pub fn job_runs(&self, job_id: Option<&str>, limit: usize) -> Result<Vec<JobRun>, StateError> {
        let limit = limit.max(1) as i64;
        let rows = match job_id {
            Some(id) => {
                let mut stmt = self.conn.prepare(&format!(
                    "SELECT {RUN_COLUMNS} FROM job_runs WHERE job_id = ?1 ORDER BY id DESC LIMIT ?2"
                ))?;
                stmt.query_map(params![id, limit], run_from)?
                    .collect::<Result<Vec<_>, _>>()?
            }
            None => {
                let mut stmt = self.conn.prepare(&format!(
                    "SELECT {RUN_COLUMNS} FROM job_runs ORDER BY id DESC LIMIT ?1"
                ))?;
                stmt.query_map(params![limit], run_from)?
                    .collect::<Result<Vec<_>, _>>()?
            }
        };
        Ok(rows)
    }

    /// Runs a dead process left `running`: each becomes `interrupted` and
    /// its job is released (its next run was already moved on, so the
    /// occurrence is not run again). Returns them, with `note` as output
    /// and delivery `pending` where the job delivers somewhere.
    pub fn interrupt_stale_runs(&self, now: i64, note: &str) -> Result<Vec<JobRun>, StateError> {
        let tx = self.conn.unchecked_transaction()?;
        let stale: Vec<i64> = {
            let mut stmt = tx.prepare("SELECT id FROM job_runs WHERE status = 'running'")?;
            stmt.query_map([], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?
        };
        for id in &stale {
            tx.execute(
                "UPDATE job_runs SET status = 'interrupted', finished_at = ?2, output = ?3,
                    delivery = CASE WHEN deliver_to IS NULL THEN 'none' ELSE 'pending' END
                 WHERE id = ?1",
                params![id, now, note],
            )?;
        }
        tx.execute(
            "UPDATE jobs SET running_since = NULL, last_status = 'interrupted', updated_at = ?1
             WHERE running_since IS NOT NULL",
            params![Utc::now().to_rfc3339()],
        )?;
        let runs = {
            let mut out = Vec::new();
            for id in &stale {
                out.push(tx.query_row(
                    &format!("SELECT {RUN_COLUMNS} FROM job_runs WHERE id = ?1"),
                    params![id],
                    run_from,
                )?);
            }
            out
        };
        tx.commit()?;
        Ok(runs)
    }

    /// The scheduler checked in at `now`.
    pub fn scheduler_heartbeat(&self, now: i64) -> Result<(), StateError> {
        self.conn.execute(
            "INSERT INTO scheduler_state (key, value) VALUES ('heartbeat', ?1)
             ON CONFLICT(key) DO UPDATE SET value = ?1",
            params![now.to_string()],
        )?;
        Ok(())
    }

    /// When a scheduler last checked in.
    pub fn last_scheduler_heartbeat(&self) -> Result<Option<i64>, StateError> {
        let value: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM scheduler_state WHERE key = 'heartbeat'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(value.and_then(|v| v.parse().ok()))
    }

    /// A value the scheduler and the gateway's watchers keep between runs
    /// (cursors), by key.
    pub fn state_value(&self, key: &str) -> Result<Option<String>, StateError> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM scheduler_state WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn set_state_value(&self, key: &str, value: &str) -> Result<(), StateError> {
        self.conn.execute(
            "INSERT INTO scheduler_state (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = ?2",
            params![key, value],
        )?;
        Ok(())
    }

    /// An allowed user talked to Casper in this chat.
    pub fn note_chat(&self, platform: &str, room: &str, sender: &str) -> Result<(), StateError> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO chats (platform, room, sender, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT(platform, room) DO UPDATE SET sender = ?3, last_seen = ?4",
            params![platform, room, sender, now],
        )?;
        Ok(())
    }

    /// The chats Casper has talked in, most recent first.
    pub fn known_chats(&self, platform: Option<&str>) -> Result<Vec<KnownChat>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT platform, room, sender, last_seen FROM chats
             WHERE ?1 IS NULL OR platform = ?1 ORDER BY last_seen DESC",
        )?;
        let rows = stmt.query_map(params![platform], |r| {
            Ok(KnownChat {
                platform: r.get(0)?,
                room: r.get(1)?,
                sender: r.get(2)?,
                last_seen: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// One known chat.
    pub fn known_chat(&self, platform: &str, room: &str) -> Result<Option<KnownChat>, StateError> {
        Ok(self
            .conn
            .query_row(
                "SELECT platform, room, sender, last_seen FROM chats
                 WHERE platform = ?1 AND room = ?2",
                params![platform, room],
                |r| {
                    Ok(KnownChat {
                        platform: r.get(0)?,
                        room: r.get(1)?,
                        sender: r.get(2)?,
                        last_seen: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }
}

/// The version 8 settings columns of one job.
fn write_settings(
    conn: &rusqlite::Connection,
    id: &str,
    settings: &JobSettings,
) -> Result<(), StateError> {
    conn.execute(
        "UPDATE jobs SET skills = ?2, model = ?3, reasoning = ?4, workdir = ?5, timezone = ?6,
                         grace_secs = ?7, toolsets = ?8, script = ?9, check_script = ?10,
                         context_from = ?11, wrap = ?12
         WHERE id = ?1",
        params![
            id,
            list_to(&settings.skills),
            settings.model,
            settings.reasoning,
            settings.workdir,
            settings.timezone,
            settings.grace_secs,
            settings.toolsets,
            settings.script,
            settings.check,
            settings.context_from,
            settings.wrap.map(i64::from)
        ],
    )?;
    Ok(())
}
