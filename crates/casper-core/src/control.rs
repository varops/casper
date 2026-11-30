//! Steering a running turn from the outside: what a surface does when the
//! user types while Casper works.
//!
//! A [`TurnControl`] is shared between an [`crate::Agent`] and the surface
//! that drives it (the full-screen chat, the line chat, a chat gateway). The
//! surface keeps a clone and calls:
//!
//! - [`TurnControl::redirect`]: the user's message replaces what the turn was
//!   doing. A model request in flight is cancelled and asked again with the
//!   message added; a running tool finishes first, except a foreground shell
//!   command, which steps aside into the background (see
//!   [`TurnControl::detach_requested`]). Messages that arrive close together
//!   are folded into one redirect.
//! - [`TurnControl::steer`]: the message joins the running turn after the
//!   next batch of tool results, without a restart. Only once the turn has
//!   run tools; otherwise the caller queues it instead.
//! - [`TurnControl::stop`]: the turn ends now; a running tool is cut off.
//!
//! What the turn did not take (a steer that never found a tool result, a
//! redirect that arrived as the final answer was written) is handed back by
//! [`TurnControl::take_leftover`], for the surface to run as the next turn,
//! so nothing the user typed is lost and no two turns ever overlap.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// What Enter does while a turn runs (`busy_input_mode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BusyMode {
    /// The message redirects the running turn (the default).
    #[default]
    Interrupt,
    /// The message waits and becomes the next turn.
    Queue,
    /// The message joins the running turn after the next tool result.
    Steer,
}

impl BusyMode {
    /// `interrupt` (also `redirect`), `queue` or `steer`; anything else is
    /// `None`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "interrupt" | "redirect" => Some(Self::Interrupt),
            "queue" => Some(Self::Queue),
            "steer" => Some(Self::Steer),
            _ => None,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::Interrupt => "interrupt",
            Self::Queue => "queue",
            Self::Steer => "steer",
        }
    }

    /// The verb a status line shows for Enter (`redirect`, `queue`, `steer`).
    pub fn verb(self) -> &'static str {
        match self {
            Self::Interrupt => "redirect",
            Self::Queue => "queue",
            Self::Steer => "steer",
        }
    }
}

/// Whether the running turn took a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// The running turn has it.
    Yes,
    /// No turn is running, or this one cannot take it now (a steer before
    /// any tool ran): the caller queues it or starts a turn with it.
    No,
}

/// Messages that arrive within this long of each other are folded into one
/// redirect instead of restarting the request once per message.
pub const DEFAULT_BURST_WINDOW: Duration = Duration::from_millis(700);

#[derive(Default)]
struct State {
    running: bool,
    /// The running turn has run a batch of tools: a steer can land.
    tool_loop: bool,
    /// Folded redirect text, and when the newest part arrived.
    redirect: Option<(String, Instant)>,
    steers: Vec<String>,
    stop: bool,
    /// Notes for the model that did not come from the user (a background
    /// process finished): given to the running turn at its next tool
    /// boundary, or with the next turn.
    notes: Vec<String>,
}

struct Inner {
    state: Mutex<State>,
    /// Woken when a redirect or a stop arrives.
    wake: tokio::sync::Notify,
    /// Bumped on every redirect: a foreground command listening steps aside.
    detach: tokio::sync::watch::Sender<u64>,
    burst: Mutex<Duration>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            wake: tokio::sync::Notify::new(),
            detach: tokio::sync::watch::channel(0).0,
            burst: Mutex::new(DEFAULT_BURST_WINDOW),
        }
    }
}

/// A handle on the turns of one agent. Cheap to clone; every clone controls
/// the same agent.
#[derive(Clone, Default)]
pub struct TurnControl {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for TurnControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state();
        f.debug_struct("TurnControl")
            .field("running", &state.running)
            .field("redirect", &state.redirect.is_some())
            .field("steers", &state.steers.len())
            .field("stop", &state.stop)
            .finish()
    }
}

/// One turn's hold on the control: the turn is running while it lives.
pub struct Running {
    control: TurnControl,
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut state = self.control.state();
        state.running = false;
        state.tool_loop = false;
        state.stop = false;
    }
}

impl TurnControl {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fold messages arriving within `window` of each other into one
    /// redirect (default [`DEFAULT_BURST_WINDOW`]).
    pub fn with_burst_window(self, window: Duration) -> Self {
        *self.inner.burst.lock().unwrap_or_else(|e| e.into_inner()) = window;
        self
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Nothing here is left half-written by a panic.
        self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn burst(&self) -> Duration {
        *self.inner.burst.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a turn is running now.
    pub fn is_running(&self) -> bool {
        self.state().running
    }

    /// Whether the running turn has run tools, so a steer would land.
    pub fn accepts_steer(&self) -> bool {
        let state = self.state();
        state.running && state.tool_loop
    }

    /// The user's message redirects the running turn. [`Taken::No`] when
    /// no turn is running: the caller starts one with the message.
    pub fn redirect(&self, text: impl Into<String>) -> Taken {
        let text = text.into();
        {
            let mut state = self.state();
            if !state.running || state.stop {
                return Taken::No;
            }
            let now = Instant::now();
            state.redirect = Some(match state.redirect.take() {
                Some((earlier, _)) => (format!("{earlier}\n\n{text}"), now),
                None => (text, now),
            });
        }
        self.inner.detach.send_modify(|n| *n += 1);
        self.inner.wake.notify_waiters();
        Taken::Yes
    }

    /// The user's message joins the running turn after its next batch of
    /// tool results. [`Taken::No`] when no turn runs or it has not run a
    /// tool yet: the caller queues the message instead.
    pub fn steer(&self, text: impl Into<String>) -> Taken {
        let mut state = self.state();
        if !state.running || !state.tool_loop || state.stop {
            return Taken::No;
        }
        state.steers.push(text.into());
        Taken::Yes
    }

    /// A message that joins the running turn after its next batch of tool
    /// results, even when no tool has run yet; one the turn never takes
    /// comes back from [`TurnControl::take_leftover`]. For helpers, steered
    /// by the user from outside their turn. [`Taken::No`] when no turn runs.
    pub fn steer_soon(&self, text: impl Into<String>) -> Taken {
        let mut state = self.state();
        if !state.running || state.stop {
            return Taken::No;
        }
        state.steers.push(text.into());
        Taken::Yes
    }

    /// End the running turn now. False when nothing runs.
    pub fn stop(&self) -> bool {
        {
            let mut state = self.state();
            if !state.running {
                return false;
            }
            state.stop = true;
        }
        self.inner.wake.notify_waiters();
        true
    }

    /// What the last turn did not take, joined: a redirect that came too
    /// late, steers that never met a tool result. The caller runs it as the
    /// next turn. `None` while a turn runs (it may still take them).
    pub fn take_leftover(&self) -> Option<String> {
        let mut state = self.state();
        if state.running {
            return None;
        }
        let mut parts: Vec<String> = Vec::new();
        if let Some((text, _)) = state.redirect.take() {
            parts.push(text);
        }
        parts.append(&mut state.steers);
        (!parts.is_empty()).then(|| parts.join("\n\n"))
    }

    /// A note for the model that is not the user's words: the running turn
    /// gets it at its next tool boundary, an idle agent with its next turn.
    /// (Background-process reports have their own path, through the
    /// process registry.)
    pub fn note_for_model(&self, text: impl Into<String>) {
        self.state().notes.push(text.into());
    }

    /// For tools: resolves when the user redirects the running turn, so a
    /// long foreground command can step aside into the background instead
    /// of holding the redirect up. Never resolves on a stop (the tool is
    /// cut off then).
    pub fn detach_requested(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut rx = self.inner.detach.subscribe();
        let control = self.clone();
        async move {
            loop {
                if control.state().redirect.is_some() {
                    return;
                }
                if rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        }
    }

    // ---- the loop's side ----

    /// A turn starts; it runs until the returned guard is dropped. The agent
    /// calls this for each turn; a custom loop (or a test) may too.
    pub fn begin(&self) -> Running {
        let mut state = self.state();
        state.running = true;
        state.tool_loop = false;
        state.stop = false;
        Running {
            control: self.clone(),
        }
    }

    pub(crate) fn set_tool_loop(&self) {
        self.state().tool_loop = true;
    }

    pub(crate) fn stop_requested(&self) -> bool {
        self.state().stop
    }

    /// A redirect or a stop is waiting.
    pub(crate) fn interrupt_pending(&self) -> bool {
        let state = self.state();
        state.stop || state.redirect.is_some()
    }

    /// Resolves when a redirect or a stop is waiting (at once if one is).
    pub(crate) async fn interrupted(&self) {
        loop {
            let notified = self.inner.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.interrupt_pending() {
                return;
            }
            notified.await;
        }
    }

    /// Resolves when a stop is waiting (at once if one is); a redirect does
    /// not count.
    pub(crate) async fn stopped(&self) {
        loop {
            let notified = self.inner.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.stop_requested() {
                return;
            }
            notified.await;
        }
    }

    /// The waiting redirect, once no more of it arrived for the burst
    /// window. `None` when there is none, or a stop came meanwhile.
    pub(crate) async fn settled_redirect(&self) -> Option<String> {
        let window = self.burst();
        loop {
            let wait = {
                let mut state = self.state();
                if state.stop {
                    return None;
                }
                let (_, at) = state.redirect.as_ref()?;
                let quiet = at.elapsed();
                if quiet >= window {
                    return state.redirect.take().map(|(text, _)| text);
                }
                window - quiet
            };
            let notified = self.inner.wake.notified();
            let _ = tokio::time::timeout(wait, notified).await;
        }
    }

    pub(crate) fn take_steers(&self) -> Vec<String> {
        std::mem::take(&mut self.state().steers)
    }

    pub(crate) fn take_notes(&self) -> Vec<String> {
        std::mem::take(&mut self.state().notes)
    }
}

/// What the model is told with a redirect: the user interrupted, and their
/// message comes first.
pub fn redirect_message(text: &str, cut_reply: bool) -> String {
    let cut = if cut_reply {
        " while you were replying (your unfinished reply was discarded)"
    } else {
        ""
    };
    format!(
        "[The user interrupted you{cut}. Their message below takes priority over what you were \
         doing: follow it. Tool results above are real and still stand; calls marked as not \
         run did not run.]\n\n{text}"
    )
}

/// What the model is told with a steer: a message that arrived while it
/// worked, to take into account without dropping the task.
pub fn steer_message(text: &str) -> String {
    format!(
        "[A message from the user arrived while you were working. Take it into account and \
         carry on with the task; it changes the task only where it says so.]\n\n{text}"
    )
}

/// Whether `text` is a user message that joins a turn already running (a
/// steer or a redirect, worded as above) rather than starting a new one.
pub fn joins_running_turn(text: &str) -> bool {
    text.starts_with("[The user interrupted you")
        || text.starts_with("[A message from the user arrived while you were working")
}

/// Notes for the model that are not the user's words.
pub fn notes_message(notes: &[String]) -> String {
    let mut out = String::from("[Casper:");
    for note in notes {
        out.push(' ');
        out.push_str(note.trim());
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_parse_and_name_themselves() {
        assert_eq!(BusyMode::parse("Interrupt"), Some(BusyMode::Interrupt));
        assert_eq!(BusyMode::parse("redirect"), Some(BusyMode::Interrupt));
        assert_eq!(BusyMode::parse(" queue "), Some(BusyMode::Queue));
        assert_eq!(BusyMode::parse("steer"), Some(BusyMode::Steer));
        assert_eq!(BusyMode::parse("shout"), None);
        assert_eq!(BusyMode::default(), BusyMode::Interrupt);
        assert_eq!(BusyMode::Interrupt.verb(), "redirect");
    }

    #[test]
    fn nothing_is_taken_while_idle() {
        let control = TurnControl::new();
        assert_eq!(control.redirect("x"), Taken::No);
        assert_eq!(control.steer("x"), Taken::No);
        assert!(!control.stop());
        assert_eq!(control.take_leftover(), None);
    }

    #[test]
    fn steers_wait_for_a_tool_loop_and_leftovers_come_back_once() {
        let control = TurnControl::new();
        let running = control.begin();
        assert_eq!(control.steer("too early"), Taken::No);
        control.set_tool_loop();
        assert_eq!(control.steer("one"), Taken::Yes);
        assert_eq!(control.redirect("two"), Taken::Yes);
        assert_eq!(control.redirect("three"), Taken::Yes);
        assert_eq!(control.take_leftover(), None, "still running");
        drop(running);
        assert!(!control.is_running());
        assert_eq!(
            control.take_leftover().as_deref(),
            Some("two\n\nthree\n\none")
        );
        assert_eq!(control.take_leftover(), None);
    }

    #[test]
    fn a_soon_steer_lands_before_any_tool_ran_and_comes_back_if_unused() {
        let control = TurnControl::new();
        assert_eq!(control.steer_soon("idle"), Taken::No);
        let running = control.begin();
        assert_eq!(control.steer_soon("early"), Taken::Yes);
        assert_eq!(control.take_steers(), vec!["early".to_string()]);
        assert_eq!(control.steer_soon("late"), Taken::Yes);
        drop(running);
        assert_eq!(control.take_leftover().as_deref(), Some("late"));
    }

    #[tokio::test]
    async fn a_burst_is_folded_into_one_redirect() {
        // A wide window so a slow scheduler (e.g. an emulated CI host) still
        // delivers the second message inside it.
        let control = TurnControl::new().with_burst_window(Duration::from_millis(400));
        let _running = control.begin();
        control.redirect("first");
        let later = control.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            later.redirect("second");
        });
        let started = Instant::now();
        let text = control.settled_redirect().await;
        assert_eq!(text.as_deref(), Some("first\n\nsecond"));
        assert!(started.elapsed() >= Duration::from_millis(400));
        assert!(!control.interrupt_pending());
    }

    #[tokio::test]
    async fn a_redirect_asks_listening_tools_to_step_aside_and_a_stop_does_not() {
        let control = TurnControl::new();
        let _running = control.begin();
        let detach = control.detach_requested();
        control.stop();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), control.detach_requested())
                .await
                .is_err(),
            "a stop cuts the tool off instead"
        );
        drop(detach);
        let control = TurnControl::new();
        let _running = control.begin();
        let detach = tokio::spawn(control.detach_requested());
        tokio::time::sleep(Duration::from_millis(10)).await;
        control.redirect("now");
        tokio::time::timeout(Duration::from_secs(2), detach)
            .await
            .unwrap()
            .unwrap();
    }
}
