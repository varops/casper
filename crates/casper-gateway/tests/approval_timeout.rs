//! An approval prompt says how long there is to answer and what no answer
//! means, and when the time is up the chat is told: nothing runs out
//! without a word.

use async_trait::async_trait;
use casper_gateway::{Approval, Approvals, GatewayError, Transport, spoken_wait};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A chat that keeps what was posted.
#[derive(Clone, Default)]
struct Chat(Arc<Mutex<Vec<String>>>);

impl Chat {
    fn said(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

#[async_trait]
impl Transport for Chat {
    async fn send(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        let mut said = self.0.lock().unwrap();
        said.push(text.to_string());
        Ok(format!("m{}", said.len()))
    }
}

#[test]
fn a_wait_is_said_the_way_people_say_it() {
    for (seconds, said) in [
        (5, "5 s"),
        (45, "45 s"),
        (60, "1 min"),
        (90, "90 s"),
        (125, "2 min 5 s"),
        (300, "5 min"),
        (1800, "30 min"),
        (3600, "1 h"),
        (5400, "1 h 30 min"),
        (86_400, "24 h"),
    ] {
        assert_eq!(spoken_wait(Duration::from_secs(seconds)), said);
    }
}

#[tokio::test]
async fn a_prompt_says_how_long_there_is_to_answer() {
    let chat = Chat::default();
    let approvals = Approvals::new(Arc::new(chat.clone()), Duration::from_secs(300));
    let asking = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request("!r", "bash", "apt-get upgrade -y").await })
    };
    for _ in 0..100 {
        if !chat.said().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let prompt = chat.said().first().cloned().expect("a prompt");
    assert!(prompt.starts_with("Approval needed for bash:"), "{prompt}");
    assert!(
        prompt.contains("\n⏳ 5 min to answer, then it counts as denied.\n"),
        "{prompt}"
    );
    // The command comes before it, how to answer after it.
    let limit = prompt.find("⏳").unwrap();
    assert!(
        prompt.find("apt-get upgrade -y").unwrap() < limit,
        "{prompt}"
    );
    assert!(prompt.find("allow").unwrap() > limit, "{prompt}");
    asking.abort();
}

#[tokio::test]
async fn a_prompt_that_runs_out_is_a_refusal_the_chat_hears_about() {
    let chat = Chat::default();
    let approvals = Approvals::new(Arc::new(chat.clone()), Duration::from_secs(2));
    let asked = tokio::time::timeout(
        Duration::from_secs(20),
        approvals.request("!r", "bash", "apt-get upgrade -y"),
    )
    .await
    .expect("the wait ended");
    assert!(
        matches!(&asked, Approval::Deny(why) if why == "approval timed out"),
        "{asked:?}"
    );
    assert_eq!(approvals.pending_for_room("!r"), None, "nothing waits");
    for _ in 0..100 {
        if chat.said().len() > 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let said = chat.said();
    assert!(
        said[0].contains("⏳ 2 s to answer, then it counts as denied."),
        "{said:#?}"
    );
    assert_eq!(
        said.last().map(String::as_str),
        Some("⌛ No answer within 2 s: bash was not run."),
        "{said:#?}"
    );
    // The command is not repeated in it.
    assert!(!said.last().unwrap().contains("apt-get"));
}

#[tokio::test]
async fn an_answered_prompt_says_nothing_more() {
    let chat = Chat::default();
    let approvals = Approvals::new(Arc::new(chat.clone()), Duration::from_secs(2));
    let asking = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request("!r", "bash", "make test").await })
    };
    let mut access = casper_gateway::Access::default();
    access.allowed_users.insert("@yuri".into());
    let mut target = None;
    for _ in 0..100 {
        target = approvals.pending_for_room("!r");
        if target.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    approvals.resolve(&access, "!r", "@yuri", &target.expect("it waits"), true);
    assert!(matches!(asking.await.unwrap(), Approval::Allow));
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let said = chat.said();
    assert!(
        !said.iter().any(|text| text.contains("No answer within")),
        "{said:#?}"
    );
}
