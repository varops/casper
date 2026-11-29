//! Sign-in flows against fake OAuth endpoints: device code (Codex,
//! MiniMax), PKCE with a loopback callback driven by the test and the paste
//! fallback, copies of the companion CLIs' logins, refresh before expiry and
//! after a 401, and the token store's permissions.

mod common;

use base64::Engine;
use casper_core::{CompletionRequest, Message};
use casper_providers::oauth::{
    self, CodexMethod, Endpoints, LoginOptions, LoginState, Notice, StoreSource, TokenRecord,
};
use casper_providers::{Credential, ProviderId, Target, TokenSource, build_with};
use common::{Reply, TempDir, chat_ok, jwt, now, serve};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn endpoints(url: &str, dir: &Path) -> Endpoints {
    Endpoints {
        codex_issuer: url.to_string(),
        codex_callback_port: 0,
        codex_cli_auth: dir.join("codex").join("auth.json"),
        qwen_token_url: format!("{url}/qwen/token"),
        qwen_cli_creds: dir.join("qwen").join("oauth_creds.json"),
        minimax_portal: url.to_string(),
        minimax_portal_cn: url.to_string(),
    }
}

type Notices = Arc<Mutex<Vec<Notice>>>;

fn options(endpoints: Endpoints) -> (LoginOptions, Notices) {
    let notices: Notices = Arc::new(Mutex::new(Vec::new()));
    let sink = notices.clone();
    let mut options = LoginOptions::new(endpoints, Arc::new(move |n| sink.lock().unwrap().push(n)));
    options.min_poll = Duration::ZERO;
    options.timeout = Duration::from_secs(20);
    (options, notices)
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn s256(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn id(name: &str) -> ProviderId {
    ProviderId::parse(name).unwrap()
}

#[tokio::test]
async fn the_token_store_is_private_and_renews_an_expired_sign_in() {
    let (url, seen) = serve(|req| {
        if req.path() == "/qwen/token"
            && req.form().get("refresh_token").map(String::as_str) == Some("q-refresh-1")
        {
            Reply::json(
                200,
                json!({"access_token": "q-access-2", "refresh_token": "q-refresh-2",
                       "expires_in": 3600}),
            )
        } else {
            Reply::json(400, json!({"error": "invalid_grant"}))
        }
    });
    let home = TempDir::new("store");
    let creds = home.0.join("qwen").join("oauth_creds.json");
    std::fs::create_dir_all(creds.parent().unwrap()).unwrap();
    std::fs::write(
        &creds,
        json!({"access_token": "q-access-1", "refresh_token": "q-refresh-1",
               "expiry_date": (now() + 3600) * 1000})
        .to_string(),
    )
    .unwrap();
    let (opts, _) = options(endpoints(&url, &home.0));
    oauth::login(&home.0, id("qwen-oauth"), opts).await.unwrap();
    assert!(
        seen.lock().unwrap().is_empty(),
        "a fresh login is used as it is"
    );
    let path = oauth::token_path(&home.0, id("qwen-oauth"));
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    assert!(matches!(
        oauth::login_state(&home.0, id("qwen-oauth")),
        LoginState::SignedIn { .. }
    ));

    // Expired: the next token request renews it, and the new pair is saved.
    let mut expired = oauth::load(&home.0, id("qwen-oauth")).unwrap().unwrap();
    expired.expires_at = Some(now() - 10);
    oauth::save(&home.0, id("qwen-oauth"), &expired).unwrap();
    assert!(matches!(
        oauth::login_state(&home.0, id("qwen-oauth")),
        LoginState::Expired {
            refreshable: true,
            ..
        }
    ));
    let store = StoreSource::new(&home.0, id("qwen-oauth"), endpoints(&url, &home.0)).unwrap();
    assert_eq!(store.token(false).await.unwrap().expose(), "q-access-2");
    let saved = oauth::load(&home.0, id("qwen-oauth")).unwrap().unwrap();
    assert_eq!(saved.refresh_token, "q-refresh-2");
    assert_eq!(mode(&path), 0o600);
}

fn codex_server(token: String) -> (String, common::Log, Arc<Mutex<String>>) {
    let challenge = Arc::new(Mutex::new(String::new()));
    let expected = challenge.clone();
    let polls = Arc::new(AtomicUsize::new(0));
    let (url, seen) = serve(move |req| match req.path() {
        "/api/accounts/deviceauth/usercode" => {
            assert_eq!(req.json()["client_id"], "app_EMoamEEZ73f0CkXaXp7hrann");
            Reply::json(
                200,
                json!({"device_auth_id": "da-1", "user_code": "CODE-77", "interval": "5"}),
            )
        }
        "/api/accounts/deviceauth/token" => {
            if polls.fetch_add(1, Ordering::SeqCst) == 0 {
                Reply::json(403, json!({}))
            } else {
                Reply::json(
                    200,
                    json!({"authorization_code": "ac-1", "code_verifier": "cv-1"}),
                )
            }
        }
        "/oauth/token" => {
            let form = req.form();
            let ok = match form["grant_type"].as_str() {
                "authorization_code" if form["code"] == "ac-1" => {
                    form["code_verifier"] == "cv-1"
                        && form["redirect_uri"].ends_with("/deviceauth/callback")
                }
                "authorization_code" => {
                    form["code"] == "pkce-code"
                        && s256(&form["code_verifier"]) == *expected.lock().unwrap()
                        && form["redirect_uri"].starts_with("http://localhost:")
                }
                _ => false,
            };
            if ok {
                Reply::json(
                    200,
                    json!({"access_token": token, "refresh_token": "cx-refresh-1", "id_token": "x"}),
                )
            } else {
                Reply::json(400, json!({"error": "invalid_grant"}))
            }
        }
        _ => Reply::json(404, json!({})),
    });
    (url, seen, challenge)
}

fn codex_token(account: &str) -> String {
    jwt(json!({"exp": now() + 3600,
               "https://api.openai.com/auth": {"chatgpt_account_id": account}}))
}

#[tokio::test]
async fn codex_device_code_login() {
    let token = codex_token("acct-7");
    let (url, _, _) = codex_server(token.clone());
    let home = TempDir::new("codex-device");
    let (opts, notices) = options(endpoints(&url, &home.0));
    assert_eq!(
        oauth::login(&home.0, id("openai-codex"), opts)
            .await
            .unwrap(),
        "device_code"
    );
    assert_eq!(
        notices.lock().unwrap()[0],
        Notice::DeviceCode {
            uri: format!("{url}/codex/device"),
            code: "CODE-77".into()
        }
    );
    let record = oauth::load(&home.0, id("openai-codex")).unwrap().unwrap();
    assert_eq!(record.access_token, token);
    assert_eq!(record.account.as_deref(), Some("acct-7"));
    assert!(record.expires_at.unwrap() > now());
}

#[tokio::test]
async fn codex_browser_login_through_the_loopback_callback() {
    let token = codex_token("acct-8");
    let (url, _, challenge) = codex_server(token.clone());
    let home = TempDir::new("codex-browser");
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut opts = LoginOptions::new(
        endpoints(&url, &home.0),
        Arc::new(move |n| {
            let _ = tx.send(n);
        }),
    );
    opts.codex = CodexMethod::Browser;
    opts.timeout = Duration::from_secs(20);
    let dir = home.0.to_path_buf();
    let login = tokio::spawn(async move { oauth::login(&dir, id("openai-codex"), opts).await });

    let Some(Notice::Browser {
        url: authorize,
        redirect,
    }) = rx.recv().await
    else {
        panic!("no browser notice");
    };
    let params: std::collections::HashMap<String, String> = reqwest::Url::parse(&authorize)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    assert!(authorize.starts_with(&format!("{url}/oauth/authorize?")));
    assert_eq!(params["code_challenge_method"], "S256");
    assert_eq!(params["redirect_uri"], redirect);
    assert_eq!(params["scope"], "openid profile email offline_access");
    *challenge.lock().unwrap() = params["code_challenge"].clone();
    let state = &params["state"];

    // A redirect from another attempt is refused and does not finish.
    let http = reqwest::Client::new();
    let wrong = http
        .get(format!("{redirect}?code=pkce-code&state=nope"))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status().as_u16(), 400);
    let ok = http
        .get(format!("{redirect}?code=pkce-code&state={state}"))
        .send()
        .await
        .unwrap();
    assert!(ok.text().await.unwrap().contains("Signed in"));

    assert_eq!(login.await.unwrap().unwrap(), "browser");
    let record = oauth::load(&home.0, id("openai-codex")).unwrap().unwrap();
    assert_eq!(record.access_token, token);
    assert_eq!(record.refresh_token, "cx-refresh-1");
}

#[tokio::test]
async fn codex_browser_login_accepts_a_pasted_redirect_on_headless_machines() {
    let token = codex_token("acct-9");
    let (url, _, challenge) = codex_server(token);
    let home = TempDir::new("codex-paste");
    let (notice_tx, mut notices) = tokio::sync::mpsc::unbounded_channel();
    let (paste_tx, paste_rx) = tokio::sync::mpsc::channel(4);
    let mut opts = LoginOptions::new(
        endpoints(&url, &home.0),
        Arc::new(move |n| {
            let _ = notice_tx.send(n);
        }),
    );
    opts.codex = CodexMethod::Browser;
    opts.paste = Some(paste_rx);
    opts.timeout = Duration::from_secs(20);
    let dir = home.0.to_path_buf();
    let login = tokio::spawn(async move { oauth::login(&dir, id("openai-codex"), opts).await });
    let Some(Notice::Browser {
        url: authorize,
        redirect,
    }) = notices.recv().await
    else {
        panic!("no browser notice");
    };
    let params: std::collections::HashMap<String, String> = reqwest::Url::parse(&authorize)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    *challenge.lock().unwrap() = params["code_challenge"].clone();
    paste_tx.send("not an address".into()).await.unwrap();
    assert!(matches!(notices.recv().await, Some(Notice::Info(_))));
    paste_tx
        .send(format!(
            "{redirect}?code=pkce-code&state={}",
            params["state"]
        ))
        .await
        .unwrap();
    assert_eq!(login.await.unwrap().unwrap(), "browser");
}

#[tokio::test]
async fn a_busy_callback_port_falls_back_to_the_device_code() {
    let token = codex_token("acct-1");
    let (url, _, _) = codex_server(token);
    let home = TempDir::new("codex-busy");
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut ends = endpoints(&url, &home.0);
    ends.codex_callback_port = taken.local_addr().unwrap().port();
    let (mut opts, notices) = options(ends);
    opts.codex = CodexMethod::Browser;
    assert_eq!(
        oauth::login(&home.0, id("openai-codex"), opts)
            .await
            .unwrap(),
        "device_code"
    );
    let notices = notices.lock().unwrap();
    assert!(matches!(&notices[0], Notice::Info(text) if text.contains("device-code")));
    assert!(matches!(&notices[1], Notice::DeviceCode { .. }));
}

fn write_codex_cli(dir: &Path, access: &str, refresh: &str) -> std::path::PathBuf {
    let path = dir.join("codex").join("auth.json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        json!({"OPENAI_API_KEY": null, "tokens": {"access_token": access, "refresh_token": refresh,
               "id_token": "x", "account_id": "acct-9"}, "last_refresh": "2026-11-20T00:00:00Z"})
        .to_string(),
    )
    .unwrap();
    path
}

#[tokio::test]
async fn the_codex_cli_login_is_copied_read_only_and_adopted_after_a_refused_refresh() {
    let (url, seen) = serve(|req| {
        if req.form().get("refresh_token").map(String::as_str) == Some("stale-refresh") {
            Reply::json(
                400,
                json!({"error": "invalid_grant", "error_description": "token stale-refresh reused"}),
            )
        } else {
            Reply::json(500, json!({}))
        }
    });
    let home = TempDir::new("codex-cli");
    let cli_token = codex_token("acct-9");
    let path = write_codex_cli(&home.0, &cli_token, "cli-refresh");
    let before = std::fs::read(&path).unwrap();
    let mut ends = endpoints(&url, &home.0);
    let (mut opts, _) = options(ends.clone());
    opts.codex = CodexMethod::ImportCli;
    assert_eq!(
        oauth::login(&home.0, id("openai-codex"), opts)
            .await
            .unwrap(),
        "codex_cli"
    );
    let record = oauth::load(&home.0, id("openai-codex")).unwrap().unwrap();
    assert_eq!(record.access_token, cli_token);
    assert_eq!(record.refresh_token, "cli-refresh");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the CLI's file is never written"
    );

    // Our copy went stale and the CLI rotated the shared refresh token: the
    // refused refresh adopts the CLI's newer login for the same account.
    let stale = TokenRecord {
        access_token: codex_token("acct-9").replace("sig", "old"),
        refresh_token: "stale-refresh".into(),
        expires_at: Some(now() - 5),
        token_url: format!("{url}/oauth/token"),
        account: Some("acct-9".into()),
        source: "codex_cli".into(),
        ..TokenRecord::default()
    };
    oauth::save(&home.0, id("openai-codex"), &stale).unwrap();
    let store = StoreSource::new(&home.0, id("openai-codex"), ends.clone()).unwrap();
    assert_eq!(store.token(false).await.unwrap().expose(), cli_token);
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(std::fs::read(&path).unwrap(), before);

    // A login for another workspace is not adopted; the error names the
    // sign-in command and no token.
    oauth::save(
        &home.0,
        id("openai-codex"),
        &TokenRecord {
            account: Some("acct-other".into()),
            ..stale.clone()
        },
    )
    .unwrap();
    ends.codex_cli_auth = path;
    let store = StoreSource::new(&home.0, id("openai-codex"), ends).unwrap();
    let err = store.token(false).await.err().unwrap().to_string();
    assert!(err.contains("casper auth login openai-codex"), "{err}");
    assert!(err.contains("invalid_grant"), "{err}");
    assert!(
        !err.contains("stale-refresh") && !err.contains(&cli_token),
        "{err}"
    );
}

#[tokio::test]
async fn a_401_forces_one_refresh_and_a_retry() {
    let (url, seen) = serve(|req| match req.path() {
        "/api/oauth/token" => Reply::json(
            200,
            json!({"access_token": "new-token", "refresh_token": "r-2", "expires_in": 3600}),
        ),
        _ if req.header("authorization") == Some("Bearer new-token") => chat_ok("renewed"),
        _ => Reply::json(401, json!({"error": {"message": "token expired"}})),
    });
    let home = TempDir::new("retry");
    oauth::save(
        &home.0,
        id("qwen-oauth"),
        &TokenRecord {
            access_token: "old-token".into(),
            refresh_token: "r-1".into(),
            expires_at: Some(now() + 3600),
            token_url: format!("{url}/api/oauth/token"),
            source: "device_code".into(),
            ..TokenRecord::default()
        },
    )
    .unwrap();
    let store = StoreSource::new(&home.0, id("qwen-oauth"), endpoints(&url, &home.0)).unwrap();
    let target = Target::new(id("qwen-oauth"), "qwen-model", Some(&url));
    let provider = build_with(&target, Credential::Token(Arc::new(store))).unwrap();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let done = provider
        .complete(
            CompletionRequest::new("qwen-model", vec![Message::user("hi")]),
            tx,
        )
        .await
        .unwrap();
    assert_eq!(done.message.content, "renewed");
    let paths: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.path().to_string())
        .collect();
    assert_eq!(
        paths,
        ["/chat/completions", "/api/oauth/token", "/chat/completions"]
    );
    assert_eq!(
        oauth::load(&home.0, id("qwen-oauth"))
            .unwrap()
            .unwrap()
            .access_token,
        "new-token"
    );
}

#[tokio::test]
async fn tokens_are_renewed_shortly_before_expiry_and_only_once_across_callers() {
    let refreshes = Arc::new(AtomicUsize::new(0));
    let count = refreshes.clone();
    let (url, _) = serve(move |req| {
        // Single-use refresh tokens: only the first use succeeds.
        if req.form().get("refresh_token").map(String::as_str) == Some("r-1")
            && count.fetch_add(1, Ordering::SeqCst) == 0
        {
            Reply::json(
                200,
                json!({"access_token": "fresh", "refresh_token": "r-2", "expires_in": 3600}),
            )
        } else {
            Reply::json(400, json!({"error": "refresh_token_reused"}))
        }
    });
    let home = TempDir::new("skew");
    let record = |expires: i64| TokenRecord {
        access_token: "current".into(),
        refresh_token: "r-1".into(),
        expires_at: Some(expires),
        token_url: format!("{url}/api/oauth/token"),
        ..TokenRecord::default()
    };
    // An hour left: used as is.
    oauth::save(&home.0, id("qwen-oauth"), &record(now() + 3600)).unwrap();
    let a = StoreSource::new(&home.0, id("qwen-oauth"), endpoints(&url, &home.0)).unwrap();
    assert_eq!(a.token(false).await.unwrap().expose(), "current");
    assert_eq!(refreshes.load(Ordering::SeqCst), 0);
    // A minute left: renewed first, by exactly one of two concurrent callers.
    oauth::save(&home.0, id("qwen-oauth"), &record(now() + 60)).unwrap();
    let b = StoreSource::new(&home.0, id("qwen-oauth"), endpoints(&url, &home.0)).unwrap();
    let (x, y) = tokio::join!(a.token(false), b.token(false));
    assert_eq!(x.unwrap().expose(), "fresh");
    assert_eq!(y.unwrap().expose(), "fresh");
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_qwen_code_login_is_copied_and_renewed_without_touching_its_file() {
    let (url, seen) = serve(|req| {
        let form = req.form();
        if req.path() == "/qwen/token"
            && form["client_id"] == "f0304373b74a44d2b584a3fb70ca9e56"
            && form["refresh_token"] == "q-refresh"
        {
            Reply::json(
                200,
                json!({"access_token": "q-new", "refresh_token": "q-refresh-2",
                                    "expires_in": 21600, "resource_url": "portal.qwen.ai"}),
            )
        } else {
            Reply::json(400, json!({"error": "invalid_grant"}))
        }
    });
    let home = TempDir::new("qwen");
    let creds = home.0.join("qwen").join("oauth_creds.json");
    std::fs::create_dir_all(creds.parent().unwrap()).unwrap();
    let text =
        json!({"access_token": "q-old", "refresh_token": "q-refresh", "token_type": "Bearer",
                      "resource_url": "portal.qwen.ai", "expiry_date": (now() - 60) * 1000})
        .to_string();
    std::fs::write(&creds, &text).unwrap();
    let (opts, _) = options(endpoints(&url, &home.0));
    assert_eq!(
        oauth::login(&home.0, id("qwen"), opts).await.unwrap(),
        "qwen_cli"
    );
    let record = oauth::load(&home.0, id("qwen-oauth")).unwrap().unwrap();
    assert_eq!(record.access_token, "q-new");
    assert_eq!(
        record.base_url.as_deref(),
        Some("https://portal.qwen.ai/v1")
    );
    assert_eq!(std::fs::read_to_string(&creds).unwrap(), text);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn minimax_user_code_login_and_refresh() {
    let challenge = Arc::new(Mutex::new(String::new()));
    let saved = challenge.clone();
    let polls = Arc::new(AtomicUsize::new(0));
    // The expiry the refresh answered with (unix ms): the test compares
    // with what was sent, not with a clock read later (a second may pass).
    let refreshed_until = Arc::new(Mutex::new(0i64));
    let sent_until = refreshed_until.clone();
    let (url, _) = serve(move |req| {
        let form = req.form();
        match (req.path(), form.get("grant_type").map(String::as_str)) {
            ("/oauth/code", _) => {
                assert_eq!(form["code_challenge_method"], "S256");
                assert_eq!(form["scope"], "group_id profile model.completion");
                *saved.lock().unwrap() = form["code_challenge"].clone();
                Reply::json(
                    200,
                    json!({"user_code": "MM-1", "verification_uri": "https://minimax.example/verify",
                                        "expired_in": 600, "interval": 2000, "state": form["state"]}),
                )
            }
            ("/oauth/token", Some("urn:ietf:params:oauth:grant-type:user_code")) => {
                assert_eq!(s256(&form["code_verifier"]), *saved.lock().unwrap());
                if polls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Reply::json(200, json!({"status": "pending"}))
                } else {
                    Reply::json(
                        200,
                        json!({"status": "success", "access_token": "mm-a1",
                                            "refresh_token": "mm-r1", "expired_in": 3600}),
                    )
                }
            }
            ("/oauth/token", Some("refresh_token")) if form["refresh_token"] == "mm-r1" => {
                let until = (now() + 7200) * 1000;
                *sent_until.lock().unwrap() = until;
                Reply::json(
                    200,
                    json!({"status": "success", "access_token": "mm-a2",
                                        "refresh_token": "mm-r2", "expired_in": until}),
                )
            }
            _ => Reply::json(400, json!({})),
        }
    });
    let home = TempDir::new("minimax");
    let (opts, notices) = options(endpoints(&url, &home.0));
    let before = now();
    assert_eq!(
        oauth::login(&home.0, id("minimax-oauth"), opts)
            .await
            .unwrap(),
        "user_code"
    );
    assert!(
        matches!(&notices.lock().unwrap()[0], Notice::DeviceCode { code, .. } if code == "MM-1")
    );
    let record = oauth::load(&home.0, id("minimax-oauth")).unwrap().unwrap();
    let after = now();
    assert_eq!(
        record.base_url.as_deref(),
        Some("https://api.minimax.io/anthropic")
    );
    // A TTL in seconds counts from when the token came: between the clock
    // before and after signing in.
    assert!((before + 3600..=after + 3600).contains(&record.expires_at.unwrap()));
    oauth::save(
        &home.0,
        id("minimax-oauth"),
        &TokenRecord {
            expires_at: Some(now() - 1),
            ..record
        },
    )
    .unwrap();
    let store = StoreSource::new(&home.0, id("minimax-oauth"), endpoints(&url, &home.0)).unwrap();
    assert_eq!(store.token(false).await.unwrap().expose(), "mm-a2");
    let renewed = oauth::load(&home.0, id("minimax-oauth")).unwrap().unwrap();
    assert_eq!(renewed.refresh_token, "mm-r2");
    // A unix-ms `expired_in` is that instant, in seconds.
    let sent = *refreshed_until.lock().unwrap();
    assert!(sent > 0, "the refresh was asked for");
    assert_eq!(renewed.expires_at, Some(sent / 1000));
}

#[tokio::test]
async fn signing_in_is_refused_for_key_providers_and_a_missing_login_says_how() {
    let home = TempDir::new("refuse");
    let (opts, _) = options(endpoints("http://127.0.0.1:9", &home.0));
    let err = oauth::login(&home.0, ProviderId::Anthropic, opts)
        .await
        .unwrap_err();
    assert!(err.contains("API key"), "{err}");
    let store = StoreSource::new(
        &home.0,
        id("openai-codex"),
        endpoints("http://127.0.0.1:9", &home.0),
    )
    .unwrap();
    let err = store.token(false).await.err().unwrap().to_string();
    assert!(
        err.contains("not signed in") && err.contains("casper auth login openai-codex"),
        "{err}"
    );
    assert!(oauth::remove(&home.0, id("openai-codex")).is_ok_and(|removed| !removed));
}
