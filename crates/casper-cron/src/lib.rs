//! Scheduled jobs: schedules, the scheduler, and the `cronjob` tool.
//!
//! A job is a prompt Casper runs as an agent turn on a schedule — a cron
//! expression, an interval (`every 30m`) or one time (`in 20 minutes`, an
//! ISO time) — in the user's time zone. Its result goes to the chat it was
//! created from, to a named chat, or nowhere (it is stored). Jobs live in
//! the state database (`casper_state::jobs`).

#![forbid(unsafe_code)]

pub mod cronexpr;
pub mod ops;
pub mod schedule;
pub mod scheduler;
pub mod tool;
pub mod zone;

pub use chrono_tz::Tz;
pub use schedule::Schedule;
pub use scheduler::{
    Clock, Deliver, DeliverError, Limits, ManualClock, Message, RunOutput, RunRequest, Runner,
    Scheduler, SystemClock, Target,
};
pub use tool::{CronTool, Origin, Targets};
