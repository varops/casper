//! Stalled helpers (`helper_stall_seconds`): a helper that shows no progress
//! for too long is stopped and hands back what it did so far.
//!
//! Progress is anything its loop reports: streamed text or reasoning, a
//! tool call starting or finishing, a reply's usage, a provider notice.
//! While one of its calls runs, the allowance is [`IN_TOOL_FACTOR`] times
//! longer (builds and test suites are slow and quiet); while it waits for a
//! person (an approval), it is never stalled: the approval has its own
//! timeout. This is separate from `helper_timeout`, the wall-clock limit.

#![forbid(unsafe_code)]

use crate::agent::{AgentEvent, Approver, Decision};
use crate::tool::ToolContext;
use async_trait::async_trait;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A helper silent this long is stalled unless configured otherwise.
/// Long enough for a reasoning model that streams nothing while it thinks
/// (a dead provider is caught sooner by the request's own read timeout).
pub const DEFAULT_HELPER_STALL: Duration = Duration::from_secs(900);

/// While a call runs, the allowance is this many times the limit.
pub const IN_TOOL_FACTOR: u32 = 4;

#[derive(Debug)]
struct State {
    last: Instant,
    /// A call has started and not finished.
    in_tool: bool,
    /// Questions to a person in flight.
    asking: usize,
}

/// What one helper did last, and when.
#[derive(Debug, Clone)]
pub struct Activity(Arc<Mutex<State>>);

impl Default for Activity {
    fn default() -> Self {
        Self::new()
    }
}

impl Activity {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(State {
            last: Instant::now(),
            in_tool: false,
            asking: 0,
        })))
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut state)
    }

    /// The helper's loop reported `event`: progress.
    pub fn saw(&self, event: &AgentEvent) {
        self.with(|s| {
            s.last = Instant::now();
            match event {
                AgentEvent::ToolCall { .. } => s.in_tool = true,
                AgentEvent::ToolResult { .. }
                | AgentEvent::ToolRejected { .. }
                | AgentEvent::ToolOutput { .. } => s.in_tool = false,
                _ => {}
            }
        });
    }

    fn begin_asking(&self) {
        self.with(|s| s.asking += 1);
    }

    fn end_asking(&self) {
        self.with(|s| {
            s.asking = s.asking.saturating_sub(1);
            s.last = Instant::now();
        });
    }

    /// How long until the helper counts as stalled under `limit`; `None`
    /// while it waits for a person.
    fn left(&self, limit: Duration) -> Option<Duration> {
        self.with(|s| {
            if s.asking > 0 {
                return None;
            }
            let allowed = if s.in_tool {
                limit.saturating_mul(IN_TOOL_FACTOR)
            } else {
                limit
            };
            Some(allowed.saturating_sub(s.last.elapsed()))
        })
    }

    /// Resolves once the helper has shown no progress for `limit` (longer
    /// while a call runs, never while it asks a person). Never resolves
    /// without a limit.
    pub async fn stalled(&self, limit: Option<Duration>) {
        let Some(limit) = limit.filter(|l| !l.is_zero()) else {
            return std::future::pending().await;
        };
        // Looked at again at least this often (a question may start or end).
        let step = (limit / 4).clamp(Duration::from_millis(20), Duration::from_secs(5));
        loop {
            match self.left(limit) {
                Some(left) if left.is_zero() => return,
                Some(left) => tokio::time::sleep(left.min(step)).await,
                None => tokio::time::sleep(step).await,
            }
        }
    }
}

/// The helper's approver, marking the time it waits for a person (no stall
/// then). Everything else goes to `inner` unchanged.
pub struct Watching {
    inner: Arc<dyn Approver>,
    activity: Activity,
}

impl Watching {
    pub fn new(inner: Arc<dyn Approver>, activity: Activity) -> Self {
        Self { inner, activity }
    }
}

/// Ends the wait even when the question is dropped (the helper was
/// stopped while it asked).
struct Asking<'a>(&'a Activity);

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        self.0.end_asking();
    }
}

#[async_trait]
impl Approver for Watching {
    async fn ask(&self, prompt: &casper_approval::Prompt) -> Decision {
        self.activity.begin_asking();
        let _asking = Asking(&self.activity);
        self.inner.ask(prompt).await
    }

    async fn ask_in(&self, prompt: &casper_approval::Prompt, ctx: &ToolContext) -> Decision {
        self.activity.begin_asking();
        let _asking = Asking(&self.activity);
        self.inner.ask_in(prompt, ctx).await
    }

    fn rules(&self) -> Option<Arc<casper_approval::Rules>> {
        self.inner.rules()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn silence_stalls_a_running_call_gets_longer_and_a_question_never() {
        let limit = Duration::from_millis(80);
        let quiet = Activity::new();
        let started = Instant::now();
        quiet.stalled(Some(limit)).await;
        assert!(started.elapsed() >= limit);

        let busy = Activity::new();
        busy.saw(&AgentEvent::ToolCall {
            name: "bash".into(),
            summary: "cargo test".into(),
            arguments: serde_json::Value::Null,
        });
        let started = Instant::now();
        busy.stalled(Some(limit)).await;
        assert!(started.elapsed() >= limit * IN_TOOL_FACTOR - Duration::from_millis(5));

        let asking = Activity::new();
        asking.begin_asking();
        let waited = tokio::time::timeout(limit * 3, asking.stalled(Some(limit))).await;
        assert!(waited.is_err(), "never stalled while a person is asked");

        // No limit: never.
        let none = Activity::new();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), none.stalled(None))
                .await
                .is_err()
        );
    }
}
