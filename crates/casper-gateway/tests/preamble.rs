//! Text the model writes before a tool call reaches the chat: quietly, as
//! a message of its own, when it was not streamed there (replies that do
//! not stream, preambles too quick to be posted); never twice.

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
    async fn notice(&self, _room: &str, text: &str) -> Result<(), GatewayError> {
        self.log.lock().unwrap().push(format!("notice {text}"));
        Ok(())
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

/// A turn as the chat gateway runs it: a preamble (written `slowly` or at
/// once), a tool call, then the answer.
struct Turn {
    preamble: Vec<&'static str>,
    every: Duration,
}

#[async_trait]
impl Handler for Turn {
    async fn respond(&self, _: &Inbound, progress: &Progress) -> Result<String, GatewayError> {
        for word in &self.preamble {
            tokio::time::sleep(self.every).await;
            progress.stream_delta(word).await;
        }
        // The tool call starts.
        progress.deliver_preamble().await;
        progress.stream_reset(false).await;
        progress.step_started("read_file", "logs.txt").await;
        progress.step_finished("read_file", true).await;
        progress.stream_delta("All good.").await;
        Ok("All good.".into())
    }
}

fn inbound() -> Inbound {
    Inbound {
        platform: "test".into(),
        room: "!r".into(),
        sender: "@yuri".into(),
        text: "check the logs".into(),
        thread: None,
        mentioned: true,
        event_id: Some("$e1".into()),
        media: None,
        meta: Default::default(),
    }
}

async fn run(tag: &str, turn: Turn, streaming: bool) -> Vec<String> {
    let chat = Chat::default();
    let dir = casper_testkit::TempDir::new(&format!("gw-preamble-{tag}"));
    let ledger = Ledger::open(dir.join("g.db")).unwrap();
    let gw = Gateway::new(chat.clone(), ledger, 4000)
        .with_reactions(false)
        .with_streaming(streaming);
    let mut access = Access::default();
    access.allowed_users.insert("@yuri".into());
    gw.handle(&access, &inbound(), &turn).await.unwrap();
    chat.log.lock().unwrap().clone()
}

#[tokio::test]
async fn a_preamble_is_delivered_when_replies_do_not_stream() {
    let log = run(
        "plain",
        Turn {
            preamble: vec!["I'll read ", "the logs first."],
            every: Duration::ZERO,
        },
        false,
    )
    .await;
    let preambles: Vec<&String> = log
        .iter()
        .filter(|l| l.contains("the logs first"))
        .collect();
    assert_eq!(preambles.len(), 1, "{log:#?}");
    assert_eq!(preambles[0], "notice I'll read the logs first.");
    assert!(log.iter().any(|l| l.ends_with("All good.")), "{log:#?}");
    // The answer is not the preamble.
    assert!(
        !log.iter().any(|l| l.contains("first.All good")),
        "{log:#?}"
    );
}

#[tokio::test]
async fn a_quick_preamble_is_delivered_when_replies_stream() {
    let log = run(
        "quick",
        Turn {
            preamble: vec!["Looking."],
            every: Duration::ZERO,
        },
        true,
    )
    .await;
    let preambles: Vec<&String> = log.iter().filter(|l| l.contains("Looking.")).collect();
    assert_eq!(preambles, vec!["notice Looking."], "{log:#?}");
}

#[tokio::test]
async fn a_streamed_preamble_is_not_sent_again() {
    let log = run(
        "streamed",
        Turn {
            preamble: vec!["I ", "will ", "read ", "the ", "logs ", "first. "],
            every: Duration::from_millis(500),
        },
        true,
    )
    .await;
    assert!(
        log.iter().any(|l| l.starts_with("send I will")),
        "streamed: {log:#?}"
    );
    assert!(
        !log.iter().any(|l| l.starts_with("notice I will")),
        "not twice: {log:#?}"
    );
}
