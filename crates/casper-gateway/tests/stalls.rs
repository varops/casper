//! A slow platform must never freeze a turn, and a turn must never freeze
//! the platform.
//!
//! The "still working" note of a long turn is written beside the turn, not
//! in its place: when it comes due while the turn is in the middle of
//! posting something (a tool line, the model's text before a call), both
//! finish. Written in the turn's place, the note waited for a lock the turn
//! held (the activity message's, or one inside the platform's transport,
//! like the Matrix encryption layer's) while the turn, no longer run, could
//! never release it: the turn hung for good, and so did everything else
//! that needed the transport's lock (on Matrix, receiving for every room).
//!
//! An approval prompt that cannot be posted in time is a refusal, said in
//! the room when that is possible.

use async_trait::async_trait;
use casper_gateway::{
    Access, Approval, Approvals, Gateway, GatewayError, Handler, Inbound, Ledger, Progress,
    Transport,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A platform whose sends take a while, with a lock held for as long as one
/// is on its way (as the Matrix encryption layer holds one while it shares
/// keys and encrypts).
#[derive(Clone, Default)]
struct Slow {
    log: Arc<Mutex<Vec<String>>>,
    /// Held across every send.
    lock: Arc<tokio::sync::Mutex<()>>,
    /// How long a status message takes to post.
    status: Duration,
    /// How long a plain message takes to post.
    send: Duration,
    /// Messages holding this text are never answered by the platform.
    never: Option<&'static str>,
}

impl Slow {
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn wrote(&self, what: &str) -> bool {
        self.log().iter().any(|line| line.contains(what))
    }

    /// What receiving does between two batches: it needs the lock too.
    async fn receive(&self) {
        let _held = self.lock.lock().await;
    }

    async fn post(&self, kind: &str, text: &str, takes: Duration) -> Result<String, GatewayError> {
        let _held = self.lock.lock().await;
        if self.never.is_some_and(|never| text.contains(never)) {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(takes).await;
        let mut log = self.log.lock().unwrap();
        log.push(format!("{kind}: {text}"));
        Ok(format!("m{}", log.len()))
    }
}

#[async_trait]
impl Transport for Slow {
    async fn send(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        self.post("text", text, self.send).await
    }
    fn can_edit(&self) -> bool {
        true
    }
    async fn status(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        self.post("status", text, self.status).await
    }
    async fn edit(&self, _room: &str, _id: &str, text: &str) -> Result<(), GatewayError> {
        self.post("edit", text, Duration::ZERO).await.map(|_| ())
    }
}

/// A turn that runs one command and, when `says` is set, writes a line
/// into the room first (as the model's text before a call is).
struct Turn {
    room: Arc<dyn Transport>,
    says: Option<&'static str>,
}

#[async_trait]
impl Handler for Turn {
    async fn respond(&self, _: &Inbound, progress: &Progress) -> Result<String, GatewayError> {
        if let Some(text) = self.says {
            self.room.send("!r", text).await?;
        }
        progress.step_started("bash", "make").await;
        progress.step_finished("bash", true).await;
        Ok("All good.".into())
    }
}

fn inbound() -> Inbound {
    Inbound {
        platform: "test".into(),
        room: "!r".into(),
        sender: "@yuri".into(),
        text: "apply the updates".into(),
        thread: None,
        mentioned: true,
        event_id: Some("$e1".into()),
        media: None,
        meta: Default::default(),
    }
}

fn access() -> Access {
    let mut access = Access::default();
    access.allowed_users.insert("@yuri".into());
    access
}

/// Run one turn on `chat`, the "still working" note due after `still`. The
/// turn has `within` to finish.
async fn turn(tag: &str, chat: &Slow, says: Option<&'static str>, still: Duration) {
    let dir = casper_testkit::TempDir::new(&format!("gw-stalls-{tag}"));
    let ledger = Ledger::open(dir.join("g.db")).unwrap();
    let gw = Gateway::new(chat.clone(), ledger, 4000)
        .with_reactions(false)
        .with_typing(false)
        .with_still_working(still);
    let turn = Turn {
        room: gw.shared_transport(),
        says,
    };
    let done = tokio::time::timeout(
        Duration::from_secs(10),
        gw.handle(&access(), &inbound(), &turn),
    )
    .await;
    assert!(
        done.is_ok(),
        "the turn froze: the still-working note waited for the turn it had stopped; so far: {:#?}",
        chat.log()
    );
    done.unwrap().unwrap();
}

/// The production freeze, at its smallest: the note comes due while the
/// tool line is on its way to the platform (the turn holds the activity
/// message's lock for as long as that takes).
#[tokio::test]
async fn still_working_due_while_a_tool_line_is_being_posted_does_not_freeze_the_turn() {
    let chat = Slow {
        status: Duration::from_millis(600),
        ..Default::default()
    };
    turn("tool-line", &chat, None, Duration::from_millis(200)).await;
    assert!(chat.wrote("status: 💻 bash"), "{:#?}", chat.log());
    assert!(chat.wrote("text: All good."), "{:#?}", chat.log());
}

/// The same, with the lock inside the transport (Matrix: the encryption
/// layer's, held while a message is encrypted): the turn is posting a
/// message when the note comes due. The turn finishes, and receiving, which
/// needs the same lock, is not locked out for good.
#[tokio::test]
async fn still_working_due_while_the_turn_sends_does_not_freeze_the_turn_or_receiving() {
    let chat = Slow {
        send: Duration::from_millis(600),
        ..Default::default()
    };
    let receiving = {
        let chat = chat.clone();
        tokio::spawn(async move {
            // Well after the note came due, while the turn is (or was)
            // stuck.
            tokio::time::sleep(Duration::from_millis(400)).await;
            chat.receive().await;
        })
    };
    turn(
        "send",
        &chat,
        Some("Checks done. Applying the updates now."),
        Duration::from_millis(200),
    )
    .await;
    assert!(chat.wrote("text: Checks done."), "{:#?}", chat.log());
    assert!(chat.wrote("still working"), "{:#?}", chat.log());
    assert!(chat.wrote("text: All good."), "{:#?}", chat.log());
    tokio::time::timeout(Duration::from_secs(5), receiving)
        .await
        .expect("receiving froze: the transport's lock was never released")
        .unwrap();
}

/// A platform that takes the tool line and never answers, whatever time
/// limits its transport has or lacks: the turn waits as long as a message
/// on its way may take, then goes on without the line and answers.
#[tokio::test]
async fn a_tool_line_the_platform_never_takes_costs_its_time_limit_not_the_turn() {
    let chat = Slow {
        never: Some("💻 bash"),
        ..Default::default()
    };
    let dir = casper_testkit::TempDir::new("gw-stalls-never");
    let ledger = Ledger::open(dir.join("g.db")).unwrap();
    let gw = Gateway::new(chat.clone(), ledger, 4000)
        .with_reactions(false)
        .with_typing(false)
        .with_send_limit(Duration::from_millis(300));
    let turn = Turn {
        room: gw.shared_transport(),
        says: Some("Checks done. Applying the updates now."),
    };
    tokio::time::timeout(
        Duration::from_secs(10),
        gw.handle(&access(), &inbound(), &turn),
    )
    .await
    .unwrap_or_else(|_| panic!("the turn waited for its tool line: {:#?}", chat.log()))
    .unwrap();
    assert!(chat.wrote("text: Checks done."), "{:#?}", chat.log());
    assert!(!chat.wrote("💻 bash"), "{:#?}", chat.log());
    assert!(chat.wrote("text: All good."), "{:#?}", chat.log());
}

/// The note that was on its way when the turn ended is finished, not cut
/// off half posted (in the room, and nobody knowing its id): it goes away
/// once the answer is out, like every message that only ever said "still
/// working".
#[tokio::test]
async fn a_still_working_note_on_its_way_when_the_turn_ends_is_not_left_behind() {
    /// Keeps what each message shows now; a status takes a while to post.
    #[derive(Clone, Default)]
    struct Board(Arc<Mutex<Vec<String>>>);
    #[async_trait]
    impl Transport for Board {
        async fn send(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
            let mut shown = self.0.lock().unwrap();
            shown.push(text.to_string());
            Ok(format!("{}", shown.len() - 1))
        }
        fn can_edit(&self) -> bool {
            true
        }
        async fn status(&self, room: &str, text: &str) -> Result<String, GatewayError> {
            // In the room at once; the platform says so a while later.
            let id = self.send(room, text).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            id
        }
        async fn edit(&self, _room: &str, id: &str, text: &str) -> Result<(), GatewayError> {
            self.0.lock().unwrap()[id.parse::<usize>().unwrap()] = text.to_string();
            Ok(())
        }
        async fn delete(&self, _room: &str, id: &str) -> Result<(), GatewayError> {
            self.0.lock().unwrap()[id.parse::<usize>().unwrap()] = String::new();
            Ok(())
        }
    }
    /// Thinks for a while without a call, then answers.
    struct Thinks;
    #[async_trait]
    impl Handler for Thinks {
        async fn respond(&self, _: &Inbound, _: &Progress) -> Result<String, GatewayError> {
            tokio::time::sleep(Duration::from_millis(450)).await;
            Ok("All good.".into())
        }
    }
    let chat = Board::default();
    let dir = casper_testkit::TempDir::new("gw-stalls-note-ends");
    let ledger = Ledger::open(dir.join("g.db")).unwrap();
    // The note comes due at 200 ms and takes 500 ms to post; the turn ends
    // at 450 ms, while it is on its way.
    let gw = Gateway::new(chat.clone(), ledger, 4000)
        .with_reactions(false)
        .with_typing(false)
        .with_still_working(Duration::from_millis(200));
    tokio::time::timeout(
        Duration::from_secs(10),
        gw.handle(&access(), &inbound(), &Thinks),
    )
    .await
    .expect("the turn ended")
    .unwrap();
    let shown = chat.0.lock().unwrap().clone();
    assert!(
        shown.iter().any(|text| text == "All good."),
        "the answer: {shown:#?}"
    );
    assert!(
        !shown.iter().any(|text| text.contains("still working")),
        "a note was left behind after the answer: {shown:#?}"
    );
}

/// A prompt the platform never takes: refused once the time to post it is
/// up (never allowed, never waited for without end), and the room is told.
#[tokio::test]
async fn an_approval_prompt_that_cannot_be_posted_is_refused_and_said() {
    let chat = Slow {
        never: Some("Approval needed"),
        ..Default::default()
    };
    let approvals = Approvals::new(Arc::new(chat.clone()), Duration::from_secs(300))
        .posting_within(Duration::from_millis(300));
    let asked = tokio::time::timeout(
        Duration::from_secs(10),
        approvals.request("!r", "bash", "apt-get upgrade -y"),
    )
    .await
    .expect("asking never ended: the prompt could not be posted and nobody gave up");
    let Approval::Deny(why) = asked else {
        panic!("a prompt nobody saw was not refused: {asked:?}");
    };
    assert!(why.contains("could not ask for approval"), "{why}");
    assert_eq!(approvals.pending_for_room("!r"), None, "nothing waits");
    // Said in the room, beside the turn (it does not wait for that either).
    for _ in 0..100 {
        if chat.wrote("did not run") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let log = chat.log();
    let said = log
        .iter()
        .find(|line| line.contains("did not run"))
        .unwrap_or_else(|| panic!("the room was not told: {log:#?}"));
    assert!(said.contains("bash"), "{said}");
    assert!(
        !said.contains("apt-get"),
        "the note names the tool, not the command: {said}"
    );
}

/// A prompt whose posting fails outright is refused as before, and the
/// room hears why when a plain message still gets through.
#[tokio::test]
async fn an_approval_prompt_that_fails_to_post_is_refused_and_said() {
    #[derive(Clone, Default)]
    struct NoPrompts(Arc<Mutex<Vec<String>>>);
    #[async_trait]
    impl Transport for NoPrompts {
        async fn send(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
            if text.contains("Approval needed") {
                return Err(GatewayError::Unavailable("http: connection reset".into()));
            }
            self.0.lock().unwrap().push(text.to_string());
            Ok("m1".into())
        }
    }
    let chat = NoPrompts::default();
    let approvals = Approvals::new(Arc::new(chat.clone()), Duration::from_secs(300));
    let asked = approvals.request("!r", "bash", "apt-get upgrade -y").await;
    let Approval::Deny(why) = asked else {
        panic!("not refused: {asked:?}");
    };
    assert!(why.contains("could not ask for approval"), "{why}");
    for _ in 0..100 {
        if !chat.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let said = chat.0.lock().unwrap().clone();
    assert_eq!(said.len(), 1, "{said:#?}");
    assert!(said[0].contains("did not run"), "{said:#?}");
}

/// A room that shows what each message says now; its plain messages fail
/// (for the moment) while `down`.
#[derive(Clone, Default)]
struct Shown {
    messages: Arc<Mutex<Vec<String>>>,
    down: Arc<Mutex<bool>>,
}

impl Shown {
    fn now(&self) -> Vec<String> {
        self.messages.lock().unwrap().clone()
    }

    fn post(&self, text: &str) -> String {
        let mut messages = self.messages.lock().unwrap();
        messages.push(text.to_string());
        format!("{}", messages.len() - 1)
    }
}

#[async_trait]
impl Transport for Shown {
    async fn send(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        if *self.down.lock().unwrap() {
            return Err(GatewayError::Unavailable("http: 502".into()));
        }
        Ok(self.post(text))
    }
    fn can_edit(&self) -> bool {
        true
    }
    async fn status(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        Ok(self.post(text))
    }
    async fn edit(&self, _room: &str, id: &str, text: &str) -> Result<(), GatewayError> {
        self.messages.lock().unwrap()[id.parse::<usize>().unwrap()] = text.to_string();
        Ok(())
    }
    async fn delete(&self, _room: &str, id: &str) -> Result<(), GatewayError> {
        self.messages.lock().unwrap()[id.parse::<usize>().unwrap()] = String::new();
        Ok(())
    }
}

/// Thinks for a while without a call (long enough for a "still working"
/// note), then answers, or fails.
struct ThinksThen {
    fails: bool,
}

#[async_trait]
impl Handler for ThinksThen {
    async fn respond(&self, _: &Inbound, _: &Progress) -> Result<String, GatewayError> {
        tokio::time::sleep(Duration::from_millis(450)).await;
        if self.fails {
            Err(GatewayError::Unavailable("the model is down".into()))
        } else {
            Ok("All good.".into())
        }
    }
}

/// A turn in `chat` whose note comes due before it ends.
async fn thinks(tag: &str, chat: &Shown, fails: bool) {
    let dir = casper_testkit::TempDir::new(&format!("gw-stalls-{tag}"));
    let gw = Gateway::new(chat.clone(), Ledger::open(dir.join("g.db")).unwrap(), 4000)
        .with_reactions(false)
        .with_typing(false)
        .with_still_working(Duration::from_millis(200));
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        gw.handle(&access(), &inbound(), &ThinksThen { fails }),
    )
    .await
    .expect("the turn ended");
}

/// The same for a turn that ran a tool before it failed: its activity
/// message keeps the tool's line and stops saying "still working".
#[tokio::test]
async fn a_failed_turn_with_a_tool_line_stops_saying_still_working() {
    /// One call, a wait long enough for the note, then a failure.
    struct WorksThenFails;
    #[async_trait]
    impl Handler for WorksThenFails {
        async fn respond(&self, _: &Inbound, progress: &Progress) -> Result<String, GatewayError> {
            progress.step_started("bash", "make").await;
            progress.step_finished("bash", true).await;
            tokio::time::sleep(Duration::from_millis(450)).await;
            Err(GatewayError::Unavailable("the model is down".into()))
        }
    }
    let chat = Shown::default();
    let dir = casper_testkit::TempDir::new("gw-stalls-note-failed-tool");
    let gw = Gateway::new(chat.clone(), Ledger::open(dir.join("g.db")).unwrap(), 4000)
        .with_reactions(false)
        .with_typing(false)
        .with_still_working(Duration::from_millis(200));
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        gw.handle(&access(), &inbound(), &WorksThenFails),
    )
    .await
    .expect("the turn ended");
    let shown = chat.now();
    assert!(
        shown.iter().any(|text| text.contains("💻 bash")),
        "the tool's line stays: {shown:#?}"
    );
    assert!(
        shown.iter().any(|text| text.contains("couldn't finish")),
        "{shown:#?}"
    );
    assert!(
        !shown.iter().any(|text| text.contains("still working")),
        "left behind: {shown:#?}"
    );
}

/// A turn that fails after its "still working" note leaves the failure
/// notice in the room, not a note that says it is still at it.
#[tokio::test]
async fn a_still_working_note_is_not_left_behind_by_a_turn_that_fails() {
    let chat = Shown::default();
    thinks("note-failed", &chat, true).await;
    let shown = chat.now();
    assert!(
        shown.iter().any(|text| text.contains("couldn't finish")),
        "{shown:#?}"
    );
    assert!(
        !shown.iter().any(|text| text.contains("still working")),
        "left behind: {shown:#?}"
    );
}

/// Nor does a turn whose reply the platform cannot take yet (it is sent
/// again later, by something that knows nothing of the turn's messages).
#[tokio::test]
async fn a_still_working_note_is_not_left_behind_when_the_reply_has_to_wait() {
    let chat = Shown::default();
    *chat.down.lock().unwrap() = true;
    thinks("note-late", &chat, false).await;
    let shown = chat.now();
    assert!(
        !shown.iter().any(|text| text == "All good."),
        "the reply waits: {shown:#?}"
    );
    assert!(
        !shown.iter().any(|text| text.contains("still working")),
        "left behind: {shown:#?}"
    );
}
