//! Streamed replies: posted once written for a while, edited as they grow
//! (whole words only), finished in place, split at the end like any reply;
//! quick replies arrive whole as before. And the ledger's queue: bursts
//! folded into one turn, listed, dropped, absorbed.

use async_trait::async_trait;
use casper_gateway::{
    Access, Gateway, GatewayError, Handler, Inbound, Ledger, Progress, Transport,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Default)]
struct Chat {
    log: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl Transport for Chat {
    async fn send(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        let mut log = self.log.lock().unwrap();
        log.push(format!("send {text}"));
        Ok(format!("m{}", log.len()))
    }
    fn can_edit(&self) -> bool {
        true
    }
    fn stream_every(&self) -> Duration {
        Duration::from_millis(100)
    }
    async fn edit(&self, _room: &str, id: &str, text: &str) -> Result<(), GatewayError> {
        self.log.lock().unwrap().push(format!("edit {id} {text}"));
        Ok(())
    }
}

/// Writes `words`, `every` apart, as a model would.
struct Writer {
    words: Vec<&'static str>,
    every: Duration,
}

#[async_trait]
impl Handler for Writer {
    async fn respond(&self, _: &Inbound, progress: &Progress) -> Result<String, GatewayError> {
        for word in &self.words {
            tokio::time::sleep(self.every).await;
            progress.stream_delta(word).await;
        }
        Ok(self.words.concat())
    }
}

fn inbound(id: &str, text: &str) -> Inbound {
    Inbound {
        platform: "test".into(),
        room: "!r".into(),
        sender: "@yuri".into(),
        text: text.into(),
        thread: None,
        mentioned: true,
        event_id: Some(id.into()),
        media: None,
        meta: Default::default(),
    }
}

fn access() -> Access {
    let mut access = Access::default();
    access.allowed_users.insert("@yuri".into());
    access
}

/// A ledger in a folder of its own; keep the folder as long as the ledger.
fn ledger(tag: &str) -> (Ledger, casper_testkit::TempDir) {
    let dir = casper_testkit::TempDir::new(&format!("gw-stream-{tag}"));
    (Ledger::open(dir.join("g.db")).unwrap(), dir)
}

async fn run(tag: &str, writer: Writer, limit: usize, streaming: bool) -> Vec<String> {
    let chat = Chat::default();
    let (ledger, _dir) = ledger(tag);
    let gw = Gateway::new(chat.clone(), ledger, limit)
        .with_reactions(false)
        .with_streaming(streaming);
    gw.handle(&access(), &inbound("$e1", "hi"), &writer)
        .await
        .unwrap();
    chat.log.lock().unwrap().clone()
}

#[tokio::test]
async fn a_slow_reply_is_posted_early_edited_and_finished_in_place() {
    let words = vec![
        "one ", "two ", "three ", "four ", "five ", "six ", "seven ", "eight",
    ];
    let log = run(
        "slow",
        Writer {
            words: words.clone(),
            every: Duration::from_millis(400),
        },
        4000,
        true,
    )
    .await;
    let sends: Vec<&String> = log.iter().filter(|l| l.starts_with("send ")).collect();
    assert_eq!(sends.len(), 1, "one message: {log:#?}");
    assert!(
        sends[0].ends_with(" …"),
        "marked as still writing: {log:#?}"
    );
    // Whole words only, never a half-written one.
    assert!(!sends[0].contains("eigh"), "{log:#?}");
    let last = log.last().unwrap();
    assert_eq!(last, &format!("edit m1 {}", words.concat()), "{log:#?}");
}

#[tokio::test]
async fn a_quick_reply_arrives_whole_as_before() {
    let log = run(
        "quick",
        Writer {
            words: vec!["all ", "at ", "once"],
            every: Duration::from_millis(10),
        },
        4000,
        true,
    )
    .await;
    assert_eq!(log, vec!["send all at once".to_string()]);
}

#[tokio::test]
async fn streaming_off_sends_the_reply_whole() {
    let log = run(
        "off",
        Writer {
            words: vec!["one ", "two ", "three ", "four ", "five ", "six"],
            every: Duration::from_millis(500),
        },
        4000,
        false,
    )
    .await;
    assert_eq!(log, vec!["send one two three four five six".to_string()]);
}

#[tokio::test]
async fn a_long_streamed_reply_is_split_like_any_other() {
    let words: Vec<&'static str> = std::iter::repeat_n("lorem ", 60).collect();
    let mut all = words.clone();
    all.push("end");
    let log = run(
        "long",
        Writer {
            words: all.clone(),
            every: Duration::from_millis(40),
        },
        120,
        true,
    )
    .await;
    let expected = casper_gateway::chunk(&all.concat(), 120);
    assert!(expected.len() > 1);
    // Each final piece is shown: the streamed messages edited to it, the
    // rest sent.
    let mut shown: std::collections::BTreeMap<String, String> = Default::default();
    let mut order = Vec::new();
    for line in &log {
        if let Some(text) = line.strip_prefix("send ") {
            let id = format!("m{}", log.iter().position(|l| l == line).unwrap() + 1);
            order.push(id.clone());
            shown.insert(id, text.to_string());
        } else if let Some(rest) = line.strip_prefix("edit ") {
            let (id, text) = rest.split_once(' ').unwrap();
            shown.insert(id.to_string(), text.to_string());
        }
    }
    let finals: Vec<String> = order.iter().map(|id| shown[id].clone()).collect();
    assert_eq!(finals, expected, "{log:#?}");
}

#[tokio::test]
async fn a_cut_reply_keeps_what_was_shown_and_says_so() {
    struct Cut;
    #[async_trait]
    impl Handler for Cut {
        async fn respond(&self, _: &Inbound, progress: &Progress) -> Result<String, GatewayError> {
            for word in ["long ", "answer ", "being ", "written ", "here ", "now "] {
                tokio::time::sleep(Duration::from_millis(500)).await;
                progress.stream_delta(word).await;
            }
            // The user redirected: what was shown stays, marked as cut.
            progress.stream_reset(true).await;
            progress.stream_delta("Short.").await;
            Ok("Short.".into())
        }
    }
    let chat = Chat::default();
    let (ledger, _dir) = ledger("cut");
    let gw = Gateway::new(chat.clone(), ledger, 4000)
        .with_reactions(false)
        .with_streaming(true);
    gw.handle(&access(), &inbound("$e1", "hi"), &Cut)
        .await
        .unwrap();
    let log = chat.log.lock().unwrap().clone();
    assert!(
        log.iter()
            .any(|l| l.starts_with("edit m1 long answer") && l.contains("cut off")),
        "{log:#?}"
    );
    assert_eq!(log.last().unwrap(), "send Short.", "{log:#?}");
}

#[test]
fn a_burst_is_one_turn_and_the_queue_can_be_listed_and_dropped() {
    let (ledger, _dir) = ledger("burst");
    let plan = casper_gateway::Plan {
        admit: vec![
            inbound("$a", "first"),
            inbound("$b", "second"),
            inbound("$c", "!status"),
            inbound("$d", "after the command"),
        ],
        resolve: Vec::new(),
        cursor: Some("c1".into()),
    };
    ledger.commit_plan_for("test", &plan).unwrap();
    let listed: Vec<String> = ledger
        .queued_in_room("test", "!r")
        .into_iter()
        .map(|i| i.text)
        .collect();
    assert_eq!(
        listed,
        vec!["first", "second", "!status", "after the command"]
    );
    let claimed = ledger
        .claim_queued_burst("test", Duration::from_secs(2))
        .unwrap()
        .unwrap();
    assert_eq!(claimed.text, "first\n\nsecond", "a command ends the burst");
    assert_eq!(claimed.event_id.as_deref(), Some("$a"));
    let next = ledger
        .claim_queued_burst("test", Duration::from_secs(2))
        .unwrap()
        .unwrap();
    assert_eq!(next.text, "!status", "commands are never folded");
    assert_eq!(ledger.drop_queued_in_room("test", "!r").unwrap(), 1);
    assert!(ledger.queued_in_room("test", "!r").is_empty());
    assert!(
        ledger
            .claim_queued_burst("test", Duration::from_secs(2))
            .unwrap()
            .is_none()
    );
    // An absorbed message (a redirect) is never run on its own.
    let late = inbound("$e", "redirect text");
    ledger.absorb(&late);
    let replan = casper_gateway::plan(
        &casper_gateway::Batch {
            events: vec![late],
            reactions: Vec::new(),
            cursor: None,
        },
        &ledger,
    );
    assert!(
        replan.admit.is_empty(),
        "a redelivery is not admitted again"
    );
}

#[test]
fn other_senders_and_media_are_not_folded() {
    let (ledger, _dir) = ledger("senders");
    let mut other = inbound("$b", "from bob");
    other.sender = "@bob".into();
    let mut picture = inbound("$c", "look");
    picture.media = Some(casper_gateway::Media {
        kind: casper_gateway::MediaKind::Image,
        url: "mxc://x".into(),
        mime: None,
        name: None,
        size: None,
        duration_ms: None,
        voice: false,
        encryption: None,
    });
    let plan = casper_gateway::Plan {
        admit: vec![inbound("$a", "from yuri"), other, picture],
        resolve: Vec::new(),
        cursor: None,
    };
    ledger.commit_plan_for("test", &plan).unwrap();
    let texts: Vec<String> = (0..3)
        .map(|_| {
            ledger
                .claim_queued_burst("test", Duration::from_secs(2))
                .unwrap()
                .unwrap()
                .text
        })
        .collect();
    assert_eq!(texts, vec!["from yuri", "from bob", "look"]);
}
