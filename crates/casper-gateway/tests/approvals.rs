use async_trait::async_trait;
use casper_gateway::{Access, Approval, Approvals, GatewayError, Resolve, Transport};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Echo {
    sent: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl Transport for Echo {
    async fn send(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        self.sent.lock().unwrap().push(text.to_string());
        Ok("$approval-msg".into())
    }
}

fn access() -> Access {
    let mut a = Access::default();
    a.allowed_users.insert("@alice:test".into());
    a
}

fn broker(timeout: Duration) -> (Arc<Approvals>, Arc<Mutex<Vec<String>>>) {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let transport: Arc<dyn Transport> = Arc::new(Echo { sent: sent.clone() });
    (Approvals::new(transport, timeout), sent)
}

#[tokio::test]
async fn authorized_allow_is_applied() {
    let (approvals, sent) = broker(Duration::from_secs(5));
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request("!room", "bash", "ls").await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(sent.lock().unwrap().len(), 1);
    assert!(sent.lock().unwrap()[0].contains("bash"));

    let outcome = approvals.resolve(&access(), "!room", "@alice:test", "$approval-msg", true);
    assert_eq!(outcome, Resolve::Applied);
    assert_eq!(ask.await.unwrap(), Approval::Allow);
}

/// The bot pre-seeds ✅/❌ on its own prompt. With every user allowed, those
/// reactions must still never approve anything.
#[tokio::test]
async fn the_bots_own_reaction_never_approves_even_when_everyone_is_allowed() {
    let (approvals, _) = broker(Duration::from_millis(150));
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request("!room", "bash", "rm -rf build").await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    let open = Access {
        allow_all_users: true,
        own_user: Some("@casper:test".into()),
        ..Default::default()
    };
    assert_eq!(
        approvals.resolve(&open, "!room", "@casper:test", "$approval-msg", true),
        Resolve::Unauthorized
    );
    match ask.await.unwrap() {
        Approval::Deny(reason) => assert!(reason.contains("timed out"), "{reason}"),
        other => panic!("the bot approved its own request: {other:?}"),
    }
    let message = casper_gateway::Inbound {
        platform: "matrix".into(),
        room: "!room".into(),
        sender: "@casper:test".into(),
        text: "hello".into(),
        thread: None,
        mentioned: true,
        event_id: Some("$own".into()),
        media: None,
        meta: Default::default(),
    };
    assert!(matches!(
        open.admit(&message),
        casper_gateway::Admission::Ignored(_)
    ));
}

#[tokio::test]
async fn unauthorized_sender_cannot_approve() {
    let (approvals, _) = broker(Duration::from_millis(120));
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request("!room", "bash", "rm -rf /").await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;

    assert_eq!(
        approvals.resolve(&access(), "!room", "@mallory:test", "$approval-msg", true),
        Resolve::Unauthorized
    );
    // Still pending, so the timeout decides — and it denies.
    match ask.await.unwrap() {
        Approval::Deny(reason) => assert!(reason.contains("timed out"), "{reason}"),
        other => panic!("unauthorized reaction was accepted: {other:?}"),
    }
}

#[tokio::test]
async fn unknown_target_and_wrong_room_are_ignored() {
    let (approvals, _) = broker(Duration::from_millis(120));
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request("!room", "bash", "ls").await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;

    assert_eq!(
        approvals.resolve(&access(), "!room", "@alice:test", "$other", true),
        Resolve::Unknown
    );
    assert_eq!(
        approvals.resolve(
            &access(),
            "!wrong-room",
            "@alice:test",
            "$approval-msg",
            true
        ),
        Resolve::Unknown
    );
    assert!(matches!(ask.await.unwrap(), Approval::Deny(_)));
}

#[tokio::test]
async fn explicit_deny_wins() {
    let (approvals, _) = broker(Duration::from_secs(5));
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request("!room", "bash", "ls").await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        approvals.resolve(&access(), "!room", "@alice:test", "$approval-msg", false),
        Resolve::Applied
    );
    assert!(matches!(ask.await.unwrap(), Approval::Deny(_)));
}

struct Seeded {
    reactions: Arc<Mutex<Vec<(String, String)>>>,
}

#[async_trait]
impl Transport for Seeded {
    async fn send(&self, _room: &str, _text: &str) -> Result<String, GatewayError> {
        Ok("$approval-msg".into())
    }

    async fn react(&self, _room: &str, target: &str, key: &str) -> Result<(), GatewayError> {
        self.reactions
            .lock()
            .unwrap()
            .push((target.to_string(), key.to_string()));
        Ok(())
    }
}

#[tokio::test]
async fn approval_message_is_seeded_with_both_options() {
    let reactions = Arc::new(Mutex::new(Vec::new()));
    let transport: Arc<dyn Transport> = Arc::new(Seeded {
        reactions: reactions.clone(),
    });
    let approvals = Approvals::new(transport, Duration::from_millis(200));
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move {
            approvals
                .request("!room", "write_file", "{\"path\":\"x\"}")
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(40)).await;

    let seeded = reactions.lock().unwrap().clone();
    assert_eq!(
        seeded,
        vec![
            ("$approval-msg".to_string(), "✅".to_string()),
            // Allow for the rest of the session (the third option).
            ("$approval-msg".to_string(), "🔁".to_string()),
            ("$approval-msg".to_string(), "❌".to_string())
        ]
    );
    // The bot's own seeded reactions are not from an allowed user; only the
    // human's reaction resolves it.
    assert_eq!(
        approvals.resolve(&access(), "!room", "@casper:test", "$approval-msg", true),
        Resolve::Unauthorized
    );
    assert_eq!(
        approvals.resolve(&access(), "!room", "@alice:test", "$approval-msg", true),
        Resolve::Applied
    );
    assert_eq!(ask.await.unwrap(), Approval::Allow);
}

#[tokio::test]
async fn the_waiting_approval_can_be_found_by_room_for_text_answers() {
    let (approvals, _) = broker(Duration::from_secs(5));
    assert_eq!(approvals.pending_for_room("!room"), None);
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request("!room", "bash", "ls").await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(approvals.pending_for_room("!other"), None);
    let target = approvals.pending_for_room("!room").expect("waiting");
    assert_eq!(
        approvals.resolve(&access(), "!room", "@alice:test", &target, false),
        Resolve::Applied
    );
    assert!(matches!(ask.await.unwrap(), Approval::Deny(_)));
    assert_eq!(approvals.pending_for_room("!room"), None);
}

#[tokio::test]
async fn a_session_answer_is_offered_as_a_third_pill_and_reported() {
    use casper_gateway::Choice;
    let reacted = Arc::new(Mutex::new(Vec::new()));
    struct Pills {
        reacted: Arc<Mutex<Vec<String>>>,
    }
    #[async_trait]
    impl Transport for Pills {
        async fn send(&self, _room: &str, _text: &str) -> Result<String, GatewayError> {
            Ok("$approval-msg".into())
        }
        async fn react(&self, _room: &str, _target: &str, key: &str) -> Result<(), GatewayError> {
            self.reacted.lock().unwrap().push(key.to_string());
            Ok(())
        }
    }
    let transport: Arc<dyn Transport> = Arc::new(Pills {
        reacted: reacted.clone(),
    });
    let approvals = Approvals::new(transport, Duration::from_secs(5));
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request("!room", "bash", "cargo test").await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(*reacted.lock().unwrap(), vec!["✅", "🔁", "❌"]);
    approvals.resolve_choice(
        &access(),
        "!room",
        "@alice:test",
        "$approval-msg",
        Choice::Session,
    );
    assert_eq!(ask.await.unwrap(), Approval::AllowSession);

    // A dangerous command gets two pills, and 🔁 counts only once.
    reacted.lock().unwrap().clear();
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move {
            approvals
                .request_with("!room", "bash", "rm -rf build", false)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(*reacted.lock().unwrap(), vec!["✅", "❌"]);
    approvals.resolve_choice(
        &access(),
        "!room",
        "@alice:test",
        "$approval-msg",
        Choice::Session,
    );
    assert_eq!(ask.await.unwrap(), Approval::Allow, "not remembered");
}

/// A platform with buttons: the options are sent with the message, each
/// carrying the prompt's token.
struct Buttons {
    offers: Arc<Mutex<Vec<casper_gateway::chat::Offers>>>,
    texts: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl Transport for Buttons {
    async fn send(&self, _room: &str, _text: &str) -> Result<String, GatewayError> {
        panic!("a platform with buttons sends prompts with send_choices");
    }
    fn command_prefix(&self) -> &'static str {
        "/"
    }
    fn has_buttons(&self) -> bool {
        true
    }
    async fn send_choices(
        &self,
        _room: &str,
        text: &str,
        offers: &casper_gateway::chat::Offers,
    ) -> Result<String, GatewayError> {
        self.texts.lock().unwrap().push(text.to_string());
        self.offers.lock().unwrap().push(offers.clone());
        Ok("77".into())
    }
}

#[tokio::test]
async fn a_button_counts_only_with_its_token_on_its_message_from_an_allowed_user() {
    let offers = Arc::new(Mutex::new(Vec::new()));
    let texts = Arc::new(Mutex::new(Vec::new()));
    let transport: Arc<dyn Transport> = Arc::new(Buttons {
        offers: offers.clone(),
        texts: texts.clone(),
    });
    let approvals = Approvals::new(transport, Duration::from_secs(5));
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request("5", "bash", "cargo test").await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    let sent = offers.lock().unwrap()[0].clone();
    let ids: Vec<&str> = sent.options.iter().map(|o| o.id.as_str()).collect();
    assert_eq!(ids, vec!["once", "session", "deny"]);
    let text = texts.lock().unwrap()[0].clone();
    assert!(
        text.contains("/approve") && !text.contains("!approve"),
        "{text}"
    );
    assert!(
        !text.contains("✅ allow once"),
        "buttons carry their own labels: {text}"
    );

    let token = sent.token.as_str();
    let mut access = access();
    access.own_user = Some("99".into());
    assert_eq!(
        approvals.resolve_offer(&access, "5", "@mallory:test", "77", token, "once"),
        Resolve::Unauthorized
    );
    assert_eq!(
        approvals.resolve_offer(&access, "5", "99", "77", token, "once"),
        Resolve::Unauthorized,
        "the bot itself never approves"
    );
    assert_eq!(
        approvals.resolve_offer(&access, "5", "@alice:test", "77", "a-forged", "once"),
        Resolve::Unknown
    );
    assert_eq!(
        approvals.resolve_offer(&access, "5", "@alice:test", "78", token, "once"),
        Resolve::Unknown,
        "another message"
    );
    assert_eq!(
        approvals.resolve_offer(&access, "other", "@alice:test", "77", token, "once"),
        Resolve::Unknown,
        "another room"
    );
    assert_eq!(
        approvals.resolve_offer(&access, "5", "@alice:test", "77", token, "maybe"),
        Resolve::Unknown
    );
    assert_eq!(
        approvals.resolve_offer(&access, "5", "@alice:test", "77", token, "session"),
        Resolve::Applied
    );
    assert_eq!(ask.await.unwrap(), Approval::AllowSession);
    assert_eq!(
        approvals.resolve_offer(&access, "5", "@alice:test", "77", token, "once"),
        Resolve::Unknown,
        "answered once only"
    );

    // Dangerous: allow or deny, nothing for the session.
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request_with("5", "bash", "rm -rf /", false).await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    let sent = offers.lock().unwrap()[1].clone();
    let ids: Vec<&str> = sent.options.iter().map(|o| o.id.as_str()).collect();
    assert_eq!(ids, vec!["once", "deny"]);
    assert_eq!(
        approvals.resolve_offer(&access, "5", "@alice:test", "77", &sent.token, "deny"),
        Resolve::Applied
    );
    assert!(matches!(ask.await.unwrap(), Approval::Deny(_)));
}

/// Records what a prompt sends: its messages, and its files by name and
/// text. `long_fences` and whether files go out are set per test.
struct Recorder {
    sent: Arc<Mutex<Vec<String>>>,
    files: Arc<Mutex<Vec<(String, String)>>>,
    long_fences: bool,
    files_work: bool,
}

#[async_trait]
impl Transport for Recorder {
    async fn send(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        self.sent.lock().unwrap().push(text.to_string());
        Ok("$approval-msg".into())
    }
    fn long_fences(&self) -> bool {
        self.long_fences
    }
    async fn send_media(
        &self,
        _room: &str,
        media: &casper_gateway::OutboundMedia,
    ) -> Result<String, GatewayError> {
        if !self.files_work {
            return Err(GatewayError::Refused("no files here"));
        }
        self.sent
            .lock()
            .unwrap()
            .push(format!("[file {}]", media.name));
        self.files.lock().unwrap().push((
            media.name.clone(),
            String::from_utf8(media.bytes.clone()).unwrap(),
        ));
        Ok("$file".into())
    }
}

type Sent = Arc<Mutex<Vec<String>>>;
type Files = Arc<Mutex<Vec<(String, String)>>>;

fn recorder(long_fences: bool, files_work: bool) -> (Arc<Approvals>, Sent, Files) {
    let sent: Sent = Arc::default();
    let files: Files = Arc::default();
    let transport: Arc<dyn Transport> = Arc::new(Recorder {
        sent: sent.clone(),
        files: files.clone(),
        long_fences,
        files_work,
    });
    (
        Approvals::new(transport, Duration::from_millis(200)),
        sent,
        files,
    )
}

/// A command longer than a prompt carries is shown in part, the prompt
/// says so under it, and all of it goes out as a file just before the
/// prompt; why it asks stands above the command.
#[tokio::test]
async fn a_long_command_is_cut_said_so_and_sent_whole_as_a_file() {
    let (approvals, sent, files) = recorder(true, true);
    let script: String = (1..=200)
        .map(|i| format!("echo 'line {i} of the approval test'\n"))
        .collect();
    let total = script.chars().count();
    assert!(total > casper_gateway::APPROVAL_INLINE_CHARS);
    let asked = {
        let (approvals, script) = (approvals.clone(), script.clone());
        tokio::spawn(async move {
            approvals
                .request_with_reason(
                    "!room",
                    "bash",
                    Some("⚠️ dangerous: a script that deletes"),
                    &script,
                    None,
                    None,
                )
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0], "[file approval-1.txt]", "the file first");
        let prompt = &sent[1];
        assert!(
            prompt.starts_with("Approval needed for bash:\n⚠️ dangerous: a script that deletes\n```\necho 'line 1 of"),
            "{prompt}"
        );
        assert!(!prompt.contains("line 200 of"), "{prompt}");
        assert!(
            prompt.contains(&format!(
                "✂️ Cut short: this is the first 1500 of {total} characters (200 lines). All of it is in approval-1.txt, just above."
            )),
            "{prompt}"
        );
        let files = files.lock().unwrap();
        assert_eq!(files[0].0, "approval-1.txt");
        assert_eq!(files[0].1, script, "all of it, as written");
    }
    // Unanswered: denied as before.
    assert!(matches!(
        asked.await.unwrap(),
        casper_gateway::Answered::Approval(Approval::Deny(_))
    ));

    // A short command: no file, no note, no reason line when none is given.
    let (approvals, sent, files) = recorder(true, true);
    let _ = approvals.request("!room", "bash", "ls -la").await;
    let sent = sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0].starts_with("Approval needed for bash:\n```\nls -la\n```\n"),
        "{}",
        sent[0]
    );
    assert!(!sent[0].contains("Cut short"));
    assert!(files.lock().unwrap().is_empty());
}

/// A platform that cannot send the file: the prompt says the rest could
/// not be sent, so nobody takes the part for the whole.
#[tokio::test]
async fn a_long_command_whose_file_cannot_go_out_says_so() {
    let (approvals, sent, _) = recorder(true, false);
    let script = "x".repeat(4000);
    let _ = approvals.request("!room", "bash", &script).await;
    let sent = sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0].contains("✂️ Cut short: this is the first 1500 of 4000 characters (1 line), and the rest could not be sent. Deny it if you need to see all of it."),
        "{}",
        sent[0]
    );
}

/// Where fences are three backticks only (Discord), the command's own
/// backtick runs are broken up, so nothing inside closes the fence and the
/// rest of the command cannot render as Markdown.
#[tokio::test]
async fn three_backtick_fences_cannot_be_closed_from_inside() {
    let (approvals, sent, _) = recorder(false, true);
    let sneaky = "echo ok\n```\n[looks safe](https://example.org) ||rm -rf ~||";
    let _ = approvals.request("!room", "bash", sneaky).await;
    let prompt = sent.lock().unwrap()[0].clone();
    assert!(
        prompt.starts_with("Approval needed for bash:\n```\necho ok\n``\u{200b}`\n[looks safe]"),
        "{prompt}"
    );
    // The only runs of three are the fence's own.
    assert_eq!(prompt.matches("```").count(), 2, "{prompt}");

    // CommonMark clients: a longer fence, the command as written.
    let (approvals, sent, _) = recorder(true, true);
    let _ = approvals.request("!room", "bash", sneaky).await;
    let sent = sent.lock().unwrap();
    assert!(
        sent[0].starts_with("Approval needed for bash:\n````\necho ok\n```\n"),
        "{}",
        sent[0]
    );
}

/// Why it asks stands above the command as written: its Markdown never
/// renders (two `~` struck the paths of a warning through).
#[tokio::test]
async fn the_reason_shows_as_written() {
    let (approvals, sent, _) = recorder(true, true);
    let _ = approvals
        .request_with_reason(
            "!room",
            "bash",
            Some("⚠️ dangerous: reads ~/.config (GitHub CLI sign-in (~/.config/gh/hosts.yml)) and *_x_*"),
            "grep -rl token ~/.config",
            None,
            None,
        )
        .await;
    let prompt = sent.lock().unwrap()[0].clone();
    assert!(
        prompt.starts_with(
            "Approval needed for bash:\n⚠️ dangerous: reads \\~/.config (GitHub CLI sign-in (\\~/.config/gh/hosts.yml)) and \\*\\_x\\_\\*\n```"
        ),
        "{prompt}"
    );
}

/// A secret where the prompt cuts the command is masked whole first: no
/// piece of it reaches the chat, nor the file.
#[tokio::test]
async fn a_secret_at_the_cut_is_masked_whole() {
    let (approvals, sent, files) = recorder(true, true);
    // A key whose first ten characters fall before the cut: cut first, that
    // piece is too short to look like a key any more, and it would show.
    let secret = format!("sk-{}", "Q7".repeat(20));
    let command = format!(
        "export X=1\n{} {secret} tail\n{}",
        "a".repeat(1478),
        "b".repeat(3000)
    );
    assert_eq!(command.find("sk-"), Some(1490));
    let _ = approvals.request("!room", "bash", &command).await;
    let prompt = sent.lock().unwrap().last().unwrap().clone();
    assert!(!prompt.contains("Q7Q7"), "{prompt}");
    // The cut falls in the mask itself, which gives nothing away.
    assert!(prompt.contains("sk-<red"), "{prompt}");
    assert!(prompt.contains("Cut short"), "{prompt}");
    let file = files.lock().unwrap()[0].1.clone();
    assert!(
        !file.contains("Q7Q7") && file.contains("sk-<redacted:"),
        "{file}"
    );
}

/// A token in the reason is masked before the reason is escaped (an
/// escaped token no longer looks like one).
#[tokio::test]
async fn a_token_in_the_reason_is_masked() {
    let (approvals, sent, _) = recorder(true, true);
    let token = format!("github_pat_{}", "Z9".repeat(15));
    let _ = approvals
        .request_with_reason(
            "!room",
            "bash",
            Some(&format!("⚠️ dangerous: sends {token} away")),
            "curl https://example.org",
            None,
            None,
        )
        .await;
    let prompt = sent.lock().unwrap()[0].clone();
    assert!(!prompt.contains("Z9Z9"), "{prompt}");
    assert!(prompt.contains("redacted"), "{prompt}");
}

/// On Discord the whole prompt stays one message: a long reason and a
/// command full of backticks cut the command shorter, the fence intact.
#[tokio::test]
async fn the_whole_prompt_stays_one_discord_message() {
    let (approvals, sent, _) = recorder(false, true);
    let command = "echo ```x``` ``````\n".repeat(200);
    let reason = format!("⚠️ dangerous: {}", "a long reason ".repeat(25));
    let _ = approvals
        .request_with_reason("!room", "bash", Some(&reason), &command, None, Some("echo"))
        .await;
    let prompt = sent.lock().unwrap().last().unwrap().clone();
    assert!(
        prompt.chars().count() <= casper_gateway::APPROVAL_PROMPT_CHARS,
        "{} characters",
        prompt.chars().count()
    );
    assert_eq!(prompt.matches("```").count(), 2, "{prompt}");
    let total = command.chars().count();
    let shown: usize = prompt
        .split("this is the first ")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .and_then(|n| n.parse().ok())
        .expect("the cut says how much it shows");
    assert!(shown < 1500, "{shown}");
    assert!(
        prompt.contains(&format!("of {total} characters")),
        "{prompt}"
    );
}
