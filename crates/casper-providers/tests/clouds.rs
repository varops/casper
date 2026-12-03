//! Bedrock (SigV4 + Converse, or a Bedrock API key) and Vertex (a
//! service-account JWT or application-default credentials for a token),
//! against local fakes.

mod common;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use casper_core::{CompletionRequest, Message, StopReason, ToolSpec};
use casper_providers::bedrock::{AwsCredentials, BedrockAuth, list_models};
use casper_providers::vertex::{self, GoogleAuth};
use casper_providers::{Credential, ProviderId, Target, TokenSource, build, build_with};
use common::{Reply, chat_ok, serve};
use serde_json::json;
use std::sync::Arc;

/// A key generated for these tests only; it signs nothing real.
const TEST_KEY: &str = include_str!("fixtures/throwaway-rsa-test-key.pem");

fn converse_reply() -> Reply {
    Reply::json(
        200,
        json!({
            "output": {"message": {"role": "assistant", "content": [
                {"text": "Looking."},
                {"toolUse": {"toolUseId": "tu-1", "name": "read_file", "input": {"path": "a.txt"}}}
            ]}},
            "stopReason": "tool_use",
            "usage": {"inputTokens": 12, "outputTokens": 5, "cacheReadInputTokens": 3}
        }),
    )
}

fn request() -> CompletionRequest {
    let mut request = CompletionRequest::new(
        "anthropic.claude-v2:1",
        vec![Message::system("be brief"), Message::user("read a.txt")],
    );
    request.tools = vec![ToolSpec {
        name: "read_file".into(),
        description: "Read a file".into(),
        parameters: json!({"type": "object", "properties": {"path": {"type": "string"}}}),
        needs_approval: false,
    }];
    request
}

#[tokio::test]
async fn bedrock_converse_is_signed_with_sigv4() {
    let (url, seen) = serve(|_| converse_reply());
    let creds = AwsCredentials::new(
        "AKIDTESTKEY",
        "test-secret",
        Some("session-tok"),
        "eu-west-1",
    );
    let target = Target::new(
        ProviderId::parse("bedrock").unwrap(),
        "anthropic.claude-v2:1",
        Some(&url),
    );
    let provider = build_with(&target, Credential::Aws(creds)).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let done = provider.complete(request(), tx).await.unwrap();
    assert_eq!(done.message.content, "Looking.");
    assert_eq!(done.stop, StopReason::ToolUse);
    assert_eq!(done.message.tool_calls[0].name, "read_file");
    assert_eq!(
        done.message.tool_calls[0].arguments,
        json!({"path": "a.txt"})
    );
    assert_eq!(done.usage.cached_tokens, 3);
    assert!(rx.try_recv().is_ok(), "the text is passed on as a delta");

    let req = seen.lock().unwrap()[0].clone();
    assert_eq!(req.method, "POST");
    assert_eq!(req.target, "/model/anthropic.claude-v2%3A1/converse");
    let auth = req.header("authorization").unwrap();
    assert!(
        auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDTESTKEY/")
            && auth.contains("/eu-west-1/bedrock/aws4_request")
            && auth.contains("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token"),
        "{auth}"
    );
    assert_eq!(req.header("x-amz-security-token"), Some("session-tok"));
    assert!(
        req.header("x-amz-date")
            .is_some_and(|d| d.len() == 16 && d.ends_with('Z'))
    );
    let body = req.json();
    assert_eq!(body["system"][0]["text"], "be brief");
    assert_eq!(body["messages"][0]["content"][0]["text"], "read a.txt");
    assert_eq!(
        body["toolConfig"]["tools"][0]["toolSpec"]["inputSchema"]["json"]["type"],
        "object"
    );
}

#[tokio::test]
async fn a_bedrock_api_key_is_a_bearer_token_and_errors_hide_secrets() {
    let (url, seen) = serve(|req| {
        if req.header("authorization") == Some("Bearer bedrock-api-key-123") {
            converse_reply()
        } else {
            Reply::json(403, json!({"message": "denied for AKIAABCDEFGHIJKLMNOP"}))
        }
    });
    let target = Target::new(
        ProviderId::parse("aws").unwrap(),
        "amazon.nova-pro-v1:0",
        Some(&url),
    );
    let provider = build(&target, "bedrock-api-key-123").unwrap();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    provider.complete(request(), tx).await.unwrap();
    assert!(seen.lock().unwrap()[0].header("x-amz-date").is_none());

    let provider = build(&target, "wrong").unwrap();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let err = provider
        .complete(request(), tx)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("403"), "{err}");
    assert!(!err.contains("AKIAABCDEFGHIJKLMNOP"), "{err}");
}

#[tokio::test]
async fn bedrock_lists_on_demand_models_and_inference_profiles() {
    let (url, seen) = serve(|req| match req.path() {
        "/foundation-models" => Reply::json(
            200,
            json!({"modelSummaries": [
                {"modelId": "amazon.nova-pro-v1:0", "inferenceTypesSupported": ["ON_DEMAND"]},
                {"modelId": "anthropic.claude-sonnet-4-6", "inferenceTypesSupported": ["INFERENCE_PROFILE"]}
            ]}),
        ),
        "/inference-profiles" => Reply::json(
            200,
            json!({"inferenceProfileSummaries": [{"inferenceProfileId": "us.anthropic.claude-sonnet-4-6"}]}),
        ),
        _ => Reply::json(404, json!({})),
    });
    let creds = AwsCredentials::new("AKIDTESTKEY", "s", None, "us-east-1");
    let ids = list_models(&url, &BedrockAuth::SigV4(creds)).await.unwrap();
    assert_eq!(
        ids,
        ["amazon.nova-pro-v1:0", "us.anthropic.claude-sonnet-4-6"]
    );
    let first = seen.lock().unwrap()[0].clone();
    assert_eq!(first.query()["byOutputModality"], "TEXT");
    assert!(
        first
            .header("authorization")
            .unwrap()
            .contains("/us-east-1/bedrock/")
    );
}

#[test]
fn aws_credentials_come_from_the_environment_or_a_profile() {
    let dir = common::TempDir::new("aws");
    let aws = dir.0.join(".aws");
    std::fs::create_dir_all(&aws).unwrap();
    std::fs::write(
        aws.join("credentials"),
        "[default]\naws_access_key_id = AKIDDEFAULT\naws_secret_access_key = s1\n\n[work]\naws_access_key_id = AKIDWORK\naws_secret_access_key = s2\naws_session_token = t2\n",
    )
    .unwrap();
    std::fs::write(aws.join("config"), "[profile work]\nregion = ap-south-1\n").unwrap();
    let home = dir.0.display().to_string();
    let env = |pairs: Vec<(&'static str, String)>| {
        move |k: &str| {
            pairs
                .iter()
                .find(|(name, _)| *name == k)
                .map(|(_, v)| v.clone())
        }
    };
    let from_env = AwsCredentials::resolve(
        &env(vec![
            ("AWS_ACCESS_KEY_ID", "AKIDENV".into()),
            ("AWS_SECRET_ACCESS_KEY", "s0".into()),
            ("HOME", home.clone()),
        ]),
        "us-east-1",
    )
    .unwrap();
    assert_eq!(from_env.access_key, "AKIDENV");
    let default = AwsCredentials::resolve(&env(vec![("HOME", home.clone())]), "us-east-1").unwrap();
    assert_eq!(default.access_key, "AKIDDEFAULT");
    let work_env = env(vec![("HOME", home.clone()), ("AWS_PROFILE", "work".into())]);
    let work = AwsCredentials::resolve(&work_env, "x").unwrap();
    assert_eq!(work.access_key, "AKIDWORK");
    assert_eq!(casper_providers::bedrock::region(&work_env), "ap-south-1");
    let none = AwsCredentials::resolve(&env(vec![("HOME", "/nonexistent".into())]), "us-east-1");
    assert!(none.err().unwrap().contains("AWS_BEARER_TOKEN_BEDROCK"));
}

#[tokio::test]
async fn vertex_signs_a_service_account_jwt_and_uses_the_token() {
    let (url, seen) = serve(|req| match req.path() {
        "/token" => {
            let form = req.form();
            assert_eq!(
                form["grant_type"],
                "urn:ietf:params:oauth:grant-type:jwt-bearer"
            );
            Reply::json(
                200,
                json!({"access_token": "ya29.vertex-token", "expires_in": 3599}),
            )
        }
        _ if req.header("authorization") == Some("Bearer ya29.vertex-token") => chat_ok("gemini"),
        _ => Reply::json(401, json!({})),
    });
    let sa = json!({
        "type": "service_account", "project_id": "my-proj",
        "client_email": "casper@my-proj.iam.gserviceaccount.com",
        "private_key": TEST_KEY, "token_uri": format!("{url}/token"),
    });
    let auth = GoogleAuth::from_json(&sa, "sa.json").unwrap();
    assert_eq!(auth.project, "my-proj");
    assert_eq!(
        auth.endpoint(),
        "https://aiplatform.googleapis.com/v1beta1/projects/my-proj/locations/global/endpoints/openapi"
    );
    assert_eq!(
        vertex::endpoint("p", "us-central1"),
        "https://us-central1-aiplatform.googleapis.com/v1beta1/projects/p/locations/us-central1/endpoints/openapi"
    );
    let auth = Arc::new(auth);
    let target = Target::new(
        ProviderId::parse("vertex").unwrap(),
        "google/gemini-3.6-flash",
        Some(&url),
    );
    let provider = build_with(&target, Credential::Token(auth.clone())).unwrap();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let done = provider
        .complete(
            CompletionRequest::new("google/gemini-3.6-flash", vec![Message::user("hi")]),
            tx,
        )
        .await
        .unwrap();
    assert_eq!(done.message.content, "gemini");
    // The token is cached until shortly before it expires.
    auth.token(false).await.unwrap();
    let log = seen.lock().unwrap().clone();
    assert_eq!(log.iter().filter(|r| r.path() == "/token").count(), 1);

    // The assertion is an RS256 JWT for the account, verifiable with its
    // public key.
    let assertion = log[0].form()["assertion"].clone();
    let parts: Vec<&str> = assertion.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    assert_eq!(header["alg"], "RS256");
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(claims["iss"], "casper@my-proj.iam.gserviceaccount.com");
    assert_eq!(claims["aud"], format!("{url}/token"));
    assert_eq!(
        claims["scope"],
        "https://www.googleapis.com/auth/cloud-platform"
    );
    let der: String = TEST_KEY
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(der)
        .unwrap();
    let pair = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&der).unwrap();
    let public = aws_lc_rs::signature::UnparsedPublicKey::new(
        &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
        aws_lc_rs::signature::KeyPair::public_key(&pair)
            .as_ref()
            .to_vec(),
    );
    public
        .verify(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &URL_SAFE_NO_PAD.decode(parts[2]).unwrap(),
        )
        .expect("signature verifies");
}

#[tokio::test]
async fn vertex_application_default_credentials_use_the_refresh_token() {
    let (url, seen) = serve(|req| {
        let form = req.form();
        if form.get("grant_type").map(String::as_str) == Some("refresh_token")
            && form["refresh_token"] == "adc-refresh"
            && form["client_secret"] == "adc-secret"
        {
            Reply::json(200, json!({"access_token": "ya29.adc", "expires_in": 3600}))
        } else {
            Reply::json(400, json!({"error": "invalid_grant"}))
        }
    });
    let dir = common::TempDir::new("adc");
    let gcloud = dir.0.join(".config").join("gcloud");
    std::fs::create_dir_all(&gcloud).unwrap();
    std::fs::write(
        gcloud.join("application_default_credentials.json"),
        json!({"type": "authorized_user", "client_id": "cid", "client_secret": "adc-secret",
               "refresh_token": "adc-refresh", "quota_project_id": "quota-proj",
               "token_uri": format!("{url}/token")})
        .to_string(),
    )
    .unwrap();
    let home = dir.0.display().to_string();
    let env = move |k: &str| match k {
        "HOME" => Some(home.clone()),
        "VERTEX_REGION" => Some("europe-west4".into()),
        _ => None,
    };
    let auth = GoogleAuth::resolve(&env).unwrap();
    assert_eq!(auth.project, "quota-proj");
    assert_eq!(auth.region, "europe-west4");
    assert_eq!(auth.token(false).await.unwrap().expose(), "ya29.adc");
    assert_eq!(seen.lock().unwrap().len(), 1);

    let missing = GoogleAuth::resolve(&|k| (k == "HOME").then(|| "/nonexistent".to_string()));
    assert!(
        missing
            .err()
            .unwrap()
            .contains("gcloud auth application-default login")
    );
}
