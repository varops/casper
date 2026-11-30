//! The activity message keeps to the chronology of the chat: when the
//! model's text before a call (or any other message) is posted while a turn
//! runs, the next tool lines go into a new activity message under it, so
//! "Let me check the nginx config:" is followed by the commands it
//! introduces. Calls with nothing posted between them share one message.

use async_trait::async_trait;
use casper_gateway::{
    Access, Gateway, GatewayError, Handler, Inbound, Ledger, Progress, Transport,
};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Out {
    Text(String, String),
    Notice(String),
    Status(String, String),
    Edit(String, String),
    Deleted(String),
}

#[derive(Clone, Default)]
struct Chat {
    log: Arc<Mutex<Vec<Out>>>,
    ids: Arc<AtomicUsize>,
}

impl Chat {
    fn id(&self) -> String {
        format!("m{}", self.ids.fetch_add(1, Ordering::SeqCst))
    }

    fn log(&self) -> Vec<Out> {
        self.log.lock().unwrap().clone()
    }

    /// Each activity message as last shown, oldest first, with its id.
    fn activity(&self) -> Vec<(String, String)> {
        let mut shown: Vec<(String, String)> = Vec::new();
        for out in self.log() {
            match out {
                Out::Status(id, text) => shown.push((id, text)),
                Out::Edit(id, text) => {
                    if let Some(entry) = shown.iter_mut().find(|(i, _)| *i == id) {
                        entry.1 = text;
                    }
                }
                _ => {}
            }
        }
        shown
    }

    /// Where in the log `pick` first matches.
    fn position(&self, pick: impl Fn(&Out) -> bool) -> usize {
        let log = self.log();
        log.iter()
            .position(pick)
            .unwrap_or_else(|| panic!("not in the log: {log:#?}"))
    }
}

#[async_trait]
impl Transport for Chat {
    async fn send(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        let id = self.id();
        self.log
            .lock()
            .unwrap()
            .push(Out::Text(id.clone(), text.into()));
        Ok(id)
    }
    async fn notice(&self, _room: &str, text: &str) -> Result<(), GatewayError> {
        self.log.lock().unwrap().push(Out::Notice(text.into()));
        Ok(())
    }
    fn can_edit(&self) -> bool {
        true
    }
    fn stream_every(&self) -> Duration {
        Duration::from_millis(100)
    }
    async fn status(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        let id = self.id();
        self.log
            .lock()
            .unwrap()
            .push(Out::Status(id.clone(), text.into()));
        Ok(id)
    }
    async fn edit(&self, _room: &str, id: &str, text: &str) -> Result<(), GatewayError> {
        self.log
            .lock()
            .unwrap()
            .push(Out::Edit(id.into(), text.into()));
        Ok(())
    }
    async fn delete(&self, _room: &str, id: &str) -> Result<(), GatewayError> {
        self.log.lock().unwrap().push(Out::Deleted(id.into()));
        Ok(())
    }
}

/// What the model does in a turn, as the chat gateway reports it.
#[derive(Clone)]
enum Act {
    /// Text the model writes (`every` between words).
    Say(&'static str, Duration),
    /// A tool call with its arguments, and whether it worked.
    Call(&'static str, serde_json::Value),
    /// A notice posted into the room by something else (a question, a
    /// background report), through the gateway's shared transport.
    Notice(&'static str),
    Wait(Duration),
}

struct Turn {
    acts: Vec<Act>,
    room: Arc<dyn Transport>,
}

#[async_trait]
impl Handler for Turn {
    async fn respond(&self, _: &Inbound, progress: &Progress) -> Result<String, GatewayError> {
        for act in &self.acts {
            match act {
                Act::Say(text, every) => {
                    for word in text.split_inclusive(' ') {
                        tokio::time::sleep(*every).await;
                        progress.stream_delta(word).await;
                    }
                }
                Act::Call(name, arguments) => {
                    // As `run_turn` does: the text before the call first.
                    progress.deliver_preamble().await;
                    progress.stream_reset(false).await;
                    progress.step_started_with(name, name, arguments).await;
                    progress.step_finished(name, true).await;
                }
                Act::Notice(text) => {
                    let _ = self.room.notice("!r", text).await;
                }
                Act::Wait(pause) => tokio::time::sleep(*pause).await,
            }
        }
        progress.stream_delta("All good.").await;
        Ok("All good.".into())
    }
}

fn inbound() -> Inbound {
    Inbound {
        platform: "test".into(),
        room: "!r".into(),
        sender: "@yuri".into(),
        text: "check nginx".into(),
        thread: None,
        mentioned: true,
        event_id: Some("$e1".into()),
        media: None,
        meta: Default::default(),
    }
}

async fn run(tag: &str, acts: Vec<Act>, tune: impl FnOnce(Gateway) -> Gateway) -> Chat {
    let chat = Chat::default();
    let dir = casper_testkit::TempDir::new(&format!("gw-activity-{tag}"));
    let ledger = Ledger::open(dir.join("g.db")).unwrap();
    let gw = tune(Gateway::new(chat.clone(), ledger, 4000).with_reactions(false));
    let turn = Turn {
        acts,
        room: gw.shared_transport(),
    };
    let mut access = Access::default();
    access.allowed_users.insert("@yuri".into());
    gw.handle(&access, &inbound(), &turn).await.unwrap();
    chat
}

/// `text` with each duration (`0.3s`) as `#s`.
fn timeless(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(|c: char| c.is_ascii_digit()) {
        let end = rest[at..]
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .map_or(rest.len(), |n| at + n);
        out.push_str(&rest[..at]);
        if rest[end..].starts_with('s') && rest[at..end].contains('.') {
            out.push('#');
        } else {
            out.push_str(&rest[at..end]);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

fn nginx() -> Vec<Act> {
    let now = Duration::ZERO;
    vec![
        Act::Say("Let me check the nginx config:", now),
        Act::Call("bash", json!({"command": "nginx -t"})),
        Act::Call(
            "bash",
            json!({"command": "cat /etc/nginx/sites-enabled/default"}),
        ),
        Act::Say("And the main file:", now),
        Act::Call("read_file", json!({"path": "/etc/nginx/nginx.conf"})),
    ]
}

#[tokio::test]
async fn tool_lines_after_the_models_text_go_into_a_new_activity_message_under_it() {
    let chat = run("preamble", nginx(), |gw| gw).await;
    let activity = chat.activity();
    assert_eq!(activity.len(), 2, "{:#?}", chat.log());
    let (first, second) = (&activity[0], &activity[1]);
    // The two commands in a row share the first message and one header.
    assert_eq!(
        timeless(&first.1),
        "💻 bash\n`nginx -t` ✓ #s\n`cat /etc/nginx/sites-enabled/default` ✓ #s",
        "{:#?}",
        chat.log()
    );
    assert_eq!(
        timeless(&second.1),
        "📖 read_file: \"/etc/nginx/nginx.conf\" ✓ #s"
    );
    // In the order the chat shows them.
    let said = chat.position(|o| *o == Out::Notice("Let me check the nginx config:".into()));
    let commands = chat.position(|o| matches!(o, Out::Status(id, _) if *id == first.0));
    let more = chat.position(|o| *o == Out::Notice("And the main file:".into()));
    let read = chat.position(|o| matches!(o, Out::Status(id, _) if *id == second.0));
    let reply = chat.position(|o| matches!(o, Out::Text(_, t) if t == "All good."));
    assert!(
        said < commands && commands < more && more < read && read < reply,
        "{:#?}",
        chat.log()
    );
    // The first message was finished (its last state written) and left as
    // it was once the next one started.
    let after: Vec<Out> = chat.log()[read..].to_vec();
    assert!(
        !after
            .iter()
            .any(|o| matches!(o, Out::Edit(id, _) if *id == first.0)),
        "{after:#?}"
    );
}

#[tokio::test]
async fn cleanup_removes_every_activity_message_of_the_turn() {
    let chat = run("cleanup", nginx(), |gw| gw.with_cleanup_progress(true)).await;
    let activity = chat.activity();
    assert_eq!(activity.len(), 2, "{:#?}", chat.log());
    let reply = chat.position(|o| matches!(o, Out::Text(_, t) if t == "All good."));
    for (id, _) in &activity {
        let deleted = chat.position(|o| *o == Out::Deleted(id.clone()));
        assert!(deleted > reply, "after the reply: {:#?}", chat.log());
    }
    // Nothing else was taken back (the model's text stays).
    let deleted = chat
        .log()
        .iter()
        .filter(|o| matches!(o, Out::Deleted(_)))
        .count();
    assert_eq!(deleted, 2);
}

#[tokio::test]
async fn any_notice_posted_meanwhile_starts_a_new_activity_message() {
    let chat = run(
        "notice",
        vec![
            Act::Call("web_search", json!({"query": "nginx 502"})),
            Act::Notice("❓ Which site?"),
            Act::Call("read_file", json!({"path": "sites/a.conf"})),
        ],
        |gw| gw,
    )
    .await;
    let activity = chat.activity();
    assert_eq!(activity.len(), 2, "{:#?}", chat.log());
    assert!(activity[0].1.starts_with("🔍 web_search: \"nginx 502\""));
    assert!(activity[1].1.starts_with("📖 read_file: \"sites/a.conf\""));
    let asked = chat.position(|o| *o == Out::Notice("❓ Which site?".into()));
    let read = chat.position(|o| matches!(o, Out::Status(id, _) if *id == activity[1].0));
    assert!(asked < read, "{:#?}", chat.log());
}

#[tokio::test]
async fn a_burst_of_calls_with_nothing_between_is_one_message() {
    let calls: Vec<Act> = ["ls", "pwd", "id", "df -h", "uptime", "free -m"]
        .into_iter()
        .map(|command| Act::Call("bash", json!({ "command": command })))
        .collect();
    let chat = run("burst", calls, |gw| gw).await;
    let log = chat.log();
    let statuses = log.iter().filter(|o| matches!(o, Out::Status(..))).count();
    assert_eq!(statuses, 1, "{log:#?}");
    // Edits are throttled: the quick burst is written once more at the end.
    let edits = log.iter().filter(|o| matches!(o, Out::Edit(..))).count();
    assert!(edits <= 1, "{log:#?}");
    let (_, text) = &chat.activity()[0];
    assert_eq!(text.matches("💻 bash").count(), 1, "one header: {text}");
    assert_eq!(
        text.lines().count(),
        7,
        "a header, one line per command: {text}"
    );
    assert!(
        !text.contains("```"),
        "previews are inline, not blocks: {text}"
    );
}

#[tokio::test]
async fn still_working_goes_on_the_newest_activity_message() {
    let chat = run(
        "still",
        vec![
            Act::Call("bash", json!({"command": "make"})),
            Act::Say("Now the tests:", Duration::ZERO),
            Act::Call("bash", json!({"command": "make test"})),
            Act::Wait(Duration::from_millis(900)),
        ],
        |gw| gw.with_still_working(Duration::from_millis(300)),
    )
    .await;
    let activity = chat.activity();
    assert_eq!(activity.len(), 2, "{:#?}", chat.log());
    let still = |id: &str| {
        chat.log().iter().any(|o| match o {
            Out::Status(i, t) | Out::Edit(i, t) => i == id && t.contains("still working"),
            _ => false,
        })
    };
    assert!(!still(&activity[0].0), "{:#?}", chat.log());
    assert!(still(&activity[1].0), "{:#?}", chat.log());
    assert!(
        !activity[1].1.contains("still working"),
        "gone once the turn is over: {}",
        activity[1].1
    );
}

#[tokio::test]
async fn still_working_before_any_call_is_the_message_the_calls_go_into() {
    let chat = run(
        "still-first",
        vec![
            Act::Wait(Duration::from_millis(500)),
            Act::Call("bash", json!({"command": "make"})),
        ],
        |gw| gw.with_still_working(Duration::from_millis(300)),
    )
    .await;
    let activity = chat.activity();
    assert_eq!(activity.len(), 1, "{:#?}", chat.log());
    assert!(activity[0].1.starts_with("💻 bash\n`make`"));
    assert!(
        !chat.log().iter().any(|o| matches!(o, Out::Deleted(_))),
        "{:#?}",
        chat.log()
    );
}

#[tokio::test]
async fn a_still_working_message_with_a_notice_under_it_moves_below_the_notice() {
    let chat = run(
        "still-moves",
        vec![
            Act::Wait(Duration::from_millis(500)),
            Act::Notice("📎 build log attached"),
            Act::Call("bash", json!({"command": "make"})),
        ],
        |gw| gw.with_still_working(Duration::from_millis(300)),
    )
    .await;
    let activity = chat.activity();
    assert_eq!(activity.len(), 2, "{:#?}", chat.log());
    assert!(activity[0].1.contains("still working"), "{:#?}", chat.log());
    // It said nothing else: taken back, and the calls go under the notice.
    chat.position(|o| *o == Out::Deleted(activity[0].0.clone()));
    let notice = chat.position(|o| *o == Out::Notice("📎 build log attached".into()));
    let next = chat.position(|o| matches!(o, Out::Status(id, _) if *id == activity[1].0));
    assert!(notice < next, "{:#?}", chat.log());
    assert!(activity[1].1.starts_with("💻 bash\n`make`"));
}

#[tokio::test]
async fn a_streamed_preamble_also_starts_a_new_activity_message() {
    let chat = run(
        "streamed",
        vec![
            Act::Call("read_file", json!({"path": "a.txt"})),
            Act::Say(
                "Reading the next file now, slowly ",
                Duration::from_millis(450),
            ),
            Act::Call("read_file", json!({"path": "b.txt"})),
        ],
        |gw| gw.with_streaming(true),
    )
    .await;
    let activity = chat.activity();
    assert_eq!(activity.len(), 2, "{:#?}", chat.log());
    let streamed = chat.position(|o| matches!(o, Out::Text(_, t) if t.starts_with("Reading")));
    let next = chat.position(|o| matches!(o, Out::Status(id, _) if *id == activity[1].0));
    assert!(streamed < next, "{:#?}", chat.log());
    assert!(activity[1].1.contains("b.txt"));
    assert!(!activity[0].1.contains("b.txt"));
}
