//! The provider table and the wire each profile puts on requests, against
//! local fake servers (one per API surface).

mod common;

use common::{Reply, anthropic_ok, chat_ok, responses_ok, serve};
use oscar_core::{CompletionRequest, Message};
use oscar_providers::profiles::{Listing, PROFILES};
use oscar_providers::{
    ApiMode, Auth, CatalogSource, ProviderId, Target, api_mode, api_mode_at, build, catalog,
    normalize_model,
};
use std::collections::HashSet;

async fn ask(target: &Target, key: &str) -> String {
    let provider = build(target, key).unwrap();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let mut request = CompletionRequest::new(target.model.clone(), vec![Message::user("hi")]);
    request.max_tokens = 32;
    request.conversation = Some("session-1".into());
    provider
        .complete(request, tx)
        .await
        .unwrap()
        .message
        .content
}

#[test]
fn every_profile_is_complete_and_ids_and_aliases_are_unique() {
    let mut names = HashSet::new();
    for spec in PROFILES {
        assert!(!spec.id.is_empty() && !spec.display.is_empty(), "{spec:?}");
        assert!(
            !spec.description.is_empty(),
            "{} has no description",
            spec.id
        );
        assert!(
            !spec.base_env.is_empty(),
            "{} has no base URL variable",
            spec.id
        );
        if spec.auth == Auth::Program {
            // Claude Code: the base is the program, not a URL.
            assert!(!spec.default_base.contains("://"), "{}", spec.id);
        } else if spec.base_required {
            assert!(spec.default_base.is_empty(), "{}", spec.id);
        } else {
            let url = reqwest::Url::parse(spec.default_base)
                .unwrap_or_else(|_| panic!("{}: bad base {}", spec.id, spec.default_base));
            assert!(
                url.scheme() == "https" || spec.auth == Auth::OptionalKey,
                "{}: {}",
                spec.id,
                spec.default_base
            );
        }
        match spec.auth {
            Auth::Key => assert!(!spec.key_env.is_empty(), "{} needs a key variable", spec.id),
            Auth::Program => assert!(spec.key_env.is_empty(), "{} holds no key", spec.id),
            Auth::OptionalKey | Auth::OAuth(_) | Auth::Aws | Auth::Google => {}
        }
        assert!(spec.mode.supported(), "{}", spec.id);
        let id = ProviderId::parse(spec.id).unwrap();
        assert_eq!(id.id(), spec.id);
        for name in std::iter::once(spec.id).chain(spec.aliases.iter().copied()) {
            assert!(
                names.insert(name.to_ascii_lowercase()),
                "{name} is used twice"
            );
            assert_eq!(ProviderId::parse(name), Some(id), "{name}");
        }
        for model in spec.fallback_models {
            assert!(
                api_mode(id, model).supported(),
                "{}: fallback {model} needs an unsupported API",
                spec.id
            );
        }
    }
    assert_eq!(ProviderId::ALL.len(), PROFILES.len());
    assert!(PROFILES.len() >= 45, "{}", PROFILES.len());
}

#[test]
fn the_reference_providers_are_all_here() {
    for id in [
        "deepseek",
        "xai",
        "gemini",
        "fireworks",
        "deepinfra",
        "nvidia",
        "novita",
        "huggingface",
        "nebius-token-factory",
        "upstage",
        "arcee",
        "stepfun",
        "zai",
        "kimi-coding",
        "kimi-coding-cn",
        "alibaba",
        "alibaba-cn",
        "alibaba-coding-plan",
        "alibaba-coding-plan-cn",
        "alibaba-token-plan",
        "alibaba-token-plan-cn",
        "xiaomi",
        "meta-ai",
        "lmstudio",
        "ollama-cloud",
        "opencode-zen",
        "kilocode",
        "ai-gateway",
        "gmi",
        "tencent-tokenhub",
        "tencent-tokenplan",
        "commandcode",
        "commandcode-anthropic",
        "router",
        "actual",
        "custom",
        "minimax",
        "minimax-cn",
        "azure-foundry",
        "bedrock",
        "vertex",
        "openai-codex",
        "qwen-oauth",
        "minimax-oauth",
    ] {
        assert!(ProviderId::parse(id).is_some(), "{id} missing");
    }
}

/// Oscar never signs in to Claude itself: Anthropic stays API-key only,
/// and a Claude subscription is used only through the user's own Claude
/// Code (`claude-code`, whose program holds the sign-in; no key, no token).
#[test]
fn anthropic_is_api_key_only() {
    for alias in ["claude-oauth", "claude-max", "claude-pro"] {
        assert_eq!(ProviderId::parse(alias), None, "{alias}");
    }
    let cc = ProviderId::parse("claude-code").expect("claude-code");
    assert_eq!(cc.spec().auth, Auth::Program);
    assert!(cc.spec().key_envs().next().is_none(), "no key, no token");
    let spec = ProviderId::Anthropic.spec();
    assert_eq!(spec.auth, Auth::Key);
    assert!(spec.key_envs().all(|k| k == "ANTHROPIC_API_KEY"));
    assert!(
        PROFILES
            .iter()
            .all(|p| !p.key_envs().any(|k| k == "CLAUDE_CODE_OAUTH_TOKEN"))
    );
}

#[test]
fn routing_follows_each_profile() {
    let p = |id| ProviderId::parse(id).unwrap();
    assert_eq!(api_mode(p("xai"), "grok-4.6"), ApiMode::Responses);
    assert_eq!(api_mode(p("meta-ai"), "muse-spark-1.2"), ApiMode::Responses);
    assert_eq!(api_mode(p("openai-codex"), "gpt-6-sol"), ApiMode::Responses);
    assert_eq!(
        api_mode(p("minimax"), "MiniMax-M3"),
        ApiMode::AnthropicMessages
    );
    assert_eq!(api_mode(p("bedrock"), "x"), ApiMode::BedrockConverse);
    assert_eq!(
        api_mode(p("deepseek"), "deepseek-flash"),
        ApiMode::ChatCompletions
    );
    // OpenCode Zen routes by family.
    let zen = p("opencode-zen");
    assert_eq!(api_mode(zen, "claude-sonnet-5"), ApiMode::AnthropicMessages);
    assert_eq!(api_mode(zen, "opencode/gpt-5.5"), ApiMode::Responses);
    assert_eq!(api_mode(zen, "qwen3.6-plus"), ApiMode::AnthropicMessages);
    assert_eq!(api_mode(zen, "kimi-k3"), ApiMode::ChatCompletions);
    // Azure: /anthropic endpoints, and Responses-only deployments.
    let azure = p("azure");
    let base = "https://r.openai.azure.com/openai/v1";
    assert_eq!(
        api_mode_at(azure, "gpt-4.1", base),
        ApiMode::ChatCompletions
    );
    assert_eq!(api_mode_at(azure, "gpt-5.4-mini", base), ApiMode::Responses);
    assert_eq!(api_mode_at(azure, "o4-mini", base), ApiMode::Responses);
    assert_eq!(
        api_mode_at(
            azure,
            "claude-sonnet-5",
            "https://r.services.ai.azure.com/anthropic"
        ),
        ApiMode::AnthropicMessages
    );
    // A user pointing a chat provider at an /anthropic path or Kimi Code.
    assert_eq!(
        api_mode_at(p("kimi-coding"), "kimi-k3", "https://api.kimi.com/coding"),
        ApiMode::AnthropicMessages
    );
    assert_eq!(
        api_mode_at(p("zai"), "glm-5", "https://api.z.ai/api/anthropic"),
        ApiMode::AnthropicMessages
    );
    // The legacy ids never route by URL.
    assert_eq!(
        api_mode_at(ProviderId::OpenAiCompatible, "m", "http://proxy/anthropic"),
        ApiMode::ChatCompletions
    );
    assert_eq!(
        normalize_model(p("gemini"), "models/gemini-3.6-flash"),
        "gemini-3.6-flash"
    );
}

#[tokio::test]
async fn chat_profiles_send_their_identification_headers() {
    let (url, seen) = serve(|_| chat_ok("ok"));
    let target = Target::new(
        ProviderId::parse("fireworks").unwrap(),
        "accounts/fireworks/models/glm-5p2",
        Some(&url),
    );
    assert_eq!(ask(&target, "fw-key").await, "ok");
    let req = seen.lock().unwrap()[0].clone();
    assert_eq!(req.path(), "/chat/completions");
    assert_eq!(req.header("authorization"), Some("Bearer fw-key"));
    assert_eq!(req.header("x-title"), Some("Oscar Agent"));
    assert!(
        req.header("user-agent")
            .unwrap()
            .starts_with("Oscar-Agent/")
    );

    // A plain profile sends neither.
    let (url, seen) = serve(|_| chat_ok("ok"));
    let target = Target::new(
        ProviderId::parse("deepseek").unwrap(),
        "deepseek-flash",
        Some(&url),
    );
    ask(&target, "k").await;
    let req = seen.lock().unwrap()[0].clone();
    assert!(req.header("x-title").is_none());
    assert_eq!(req.json()["temperature"], 0.0);

    // Moonshot refuses a temperature for its Kimi models.
    let (url, seen) = serve(|_| chat_ok("ok"));
    let target = Target::new(ProviderId::parse("kimi").unwrap(), "kimi-k3", Some(&url));
    ask(&target, "k").await;
    assert!(seen.lock().unwrap()[0].json().get("temperature").is_none());
}

#[tokio::test]
async fn anthropic_compatible_profiles_use_bearer_or_x_api_key_as_documented() {
    let (url, seen) = serve(|_| anthropic_ok("hi"));
    let minimax = Target::new(
        ProviderId::parse("minimax").unwrap(),
        "MiniMax-M3",
        Some(&format!("{url}/anthropic")),
    );
    assert_eq!(ask(&minimax, "mm-key").await, "hi");
    let req = seen.lock().unwrap()[0].clone();
    assert_eq!(req.path(), "/anthropic/v1/messages");
    assert_eq!(req.header("authorization"), Some("Bearer mm-key"));
    assert!(req.header("x-api-key").is_none());

    // CommandCode's base ends in /v1, which the adapter must not double.
    let (url, seen) = serve(|_| anthropic_ok("hi"));
    let cc = Target::new(
        ProviderId::parse("commandcode-anthropic").unwrap(),
        "claude-sonnet-4-6",
        Some(&format!("{url}/provider/v1")),
    );
    ask(&cc, "cc").await;
    assert_eq!(seen.lock().unwrap()[0].path(), "/provider/v1/messages");

    let (url, seen) = serve(|_| anthropic_ok("hi"));
    let plan = Target::new(
        ProviderId::parse("tencent-tokenplan").unwrap(),
        "hy3",
        Some(&format!("{url}/plan/anthropic")),
    );
    ask(&plan, "tp").await;
    let req = seen.lock().unwrap()[0].clone();
    assert_eq!(req.header("x-api-key"), Some("tp"));
    assert!(req.header("authorization").is_none());
}

#[tokio::test]
async fn responses_profiles_and_the_codex_backend() {
    let (url, seen) = serve(|_| responses_ok("grok"));
    let xai = Target::new(ProviderId::parse("xai").unwrap(), "grok-4.6", Some(&url));
    assert_eq!(ask(&xai, "xk").await, "grok");
    let req = seen.lock().unwrap()[0].clone();
    assert_eq!(req.path(), "/responses");
    assert_eq!(req.json()["max_output_tokens"], 32);
    assert!(
        req.header("user-agent")
            .unwrap()
            .starts_with("Oscar-Agent/")
    );

    let token = common::jwt(serde_json::json!({
        "exp": common::now() + 3600,
        "https://api.openai.com/auth": {"chatgpt_account_id": "acct-42"}
    }));
    let (url, seen) = serve(|_| responses_ok("codex"));
    let codex = Target::new(
        ProviderId::parse("openai-codex").unwrap(),
        "gpt-6-sol",
        Some(&format!("{url}/backend-api/codex")),
    );
    assert_eq!(ask(&codex, &token).await, "codex");
    let req = seen.lock().unwrap()[0].clone();
    assert_eq!(req.path(), "/backend-api/codex/responses");
    let body = req.json();
    assert!(body.get("max_output_tokens").is_none(), "{body}");
    assert_eq!(body["store"], false);
    assert_eq!(body["stream"], true);
    assert!(body["instructions"].as_str().is_some_and(|i| !i.is_empty()));
    assert_eq!(req.header("chatgpt-account-id"), Some("acct-42"));
    assert_eq!(req.header("originator"), Some("oscar-agent"));
    let session = req.header("session_id").unwrap();
    assert!(session.starts_with("oscar-") && !session.contains("session-1"));
    assert_eq!(
        req.header("authorization"),
        Some(format!("Bearer {token}").as_str())
    );
}

#[tokio::test]
async fn azure_sends_the_api_key_header_and_api_version() {
    let (url, seen) = serve(|req| {
        if req.path().ends_with("/messages") {
            anthropic_ok("claude")
        } else if req.path().ends_with("/responses") {
            responses_ok("resp")
        } else {
            chat_ok("chat")
        }
    });
    let azure = ProviderId::parse("azure-foundry").unwrap();
    // The v1 endpoint: api-key header, no api-version needed.
    let target = Target::new(azure, "gpt-4.1", Some(&format!("{url}/openai/v1")));
    assert_eq!(ask(&target, "az-key").await, "chat");
    // An explicit api-version in the base URL travels as a query.
    let target = Target::new(
        azure,
        "gpt-4.1",
        Some(&format!("{url}/openai/v1?api-version=2025-04-01-preview")),
    );
    ask(&target, "az-key").await;
    // Pre-v1 deployment paths get the GA api-version.
    let target = Target::new(
        azure,
        "my-deploy",
        Some(&format!("{url}/openai/deployments/my-deploy")),
    );
    ask(&target, "az-key").await;
    // GPT-5 deployments go to the Responses API.
    let target = Target::new(azure, "gpt-5.4", Some(&format!("{url}/openai/v1")));
    assert_eq!(ask(&target, "az-key").await, "resp");
    // An /anthropic endpoint: Messages, bearer, its api-version.
    let target = Target::new(azure, "claude-sonnet-5", Some(&format!("{url}/anthropic")));
    assert_eq!(ask(&target, "az-key").await, "claude");

    let log = seen.lock().unwrap().clone();
    assert_eq!(log[0].path(), "/openai/v1/chat/completions");
    assert_eq!(log[0].header("api-key"), Some("az-key"));
    assert!(log[0].header("authorization").is_none());
    assert!(!log[0].query().contains_key("api-version"));
    assert_eq!(log[1].path(), "/openai/v1/chat/completions");
    assert_eq!(log[1].query()["api-version"], "2025-04-01-preview");
    assert_eq!(
        log[2].path(),
        "/openai/deployments/my-deploy/chat/completions"
    );
    assert_eq!(log[2].query()["api-version"], "2024-10-21");
    assert_eq!(log[3].path(), "/openai/v1/responses");
    assert_eq!(log[3].header("api-key"), Some("az-key"));
    assert_eq!(log[4].path(), "/anthropic/v1/messages");
    assert_eq!(log[4].query()["api-version"], "2025-04-15");
    assert_eq!(log[4].header("authorization"), Some("Bearer az-key"));
}

#[tokio::test]
async fn a_base_url_is_required_where_there_is_no_default() {
    let target = Target::new(ProviderId::parse("custom").unwrap(), "llama3", None);
    let err = build(&target, "").err().unwrap().to_string();
    assert!(err.contains("CUSTOM_BASE_URL"), "{err}");
    // A local server takes no key at all.
    let (url, seen) = serve(|_| chat_ok("local"));
    let target = Target::new(ProviderId::parse("ollama").unwrap(), "llama3", Some(&url));
    assert_eq!(ask(&target, "").await, "local");
    assert!(seen.lock().unwrap()[0].header("authorization").is_none());
}

#[tokio::test]
async fn catalogues_follow_each_listing_kind() {
    // Gemini prefixes ids with models/.
    let (url, _) = serve(|_| {
        Reply::json(
            200,
            serde_json::json!({"data": [{"id": "models/gemini-3.6-flash"}]}),
        )
    });
    let cat = catalog(
        ProviderId::parse("gemini").unwrap(),
        Some(&url),
        Some("g"),
        None,
        true,
    )
    .await;
    assert_eq!(cat.source, CatalogSource::Live);
    assert!(cat.find("gemini-3.6-flash").is_some());

    // The Codex backend lists `models[].slug`, asked as the newest client.
    let (url, seen) = serve(|req| {
        if req.query().get("client_version").map(String::as_str) == Some("99.0.0") {
            Reply::json(
                200,
                serde_json::json!({"models": [{"slug": "gpt-6-sol"}, {"slug": "gpt-5.5"}]}),
            )
        } else {
            Reply::json(400, serde_json::json!({}))
        }
    });
    let token = common::jwt(serde_json::json!({"exp": common::now() + 600}));
    let cat = catalog(
        ProviderId::parse("openai-codex").unwrap(),
        Some(&url),
        Some(&token),
        None,
        true,
    )
    .await;
    assert_eq!(cat.source, CatalogSource::Live, "{:?}", cat.note);
    assert_eq!(cat.entries.len(), 2);
    assert_eq!(cat.find("gpt-6-sol").unwrap().mode, ApiMode::Responses);
    assert_eq!(seen.lock().unwrap()[0].path(), "/models");

    // A public list is fetched without the key.
    let (url, seen) = serve(|_| {
        Reply::json(
            200,
            serde_json::json!({"data": [{"id": "claude-sonnet-4-6"}, {"id": "glm-5"}]}),
        )
    });
    let cat = catalog(
        ProviderId::parse("commandcode-anthropic").unwrap(),
        Some(&url),
        Some("secret"),
        None,
        true,
    )
    .await;
    assert_eq!(
        cat.entries.len(),
        1,
        "only Claude models on the Anthropic route"
    );
    assert!(seen.lock().unwrap()[0].header("authorization").is_none());

    // No list endpoint: the curated fallback, and the note says why.
    let cat = catalog(
        ProviderId::parse("xiaomi").unwrap(),
        None,
        Some("x"),
        None,
        true,
    )
    .await;
    assert_eq!(cat.source, CatalogSource::Static);
    assert!(!cat.entries.is_empty());
    assert_eq!(
        ProviderId::parse("xiaomi").unwrap().spec().listing,
        Listing::Static
    );
}
