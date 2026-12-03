//! Post-quantum TLS for every Casper client: the key exchange is the
//! X25519MLKEM768 hybrid whenever the server offers it, older servers still
//! work, and a private CA that signs with ML-DSA is trusted through a
//! `ca_bundle` like any other.
//!
//! The ML-DSA-65 CA and server certificate in `fixtures/` and the key below
//! were made for these tests only (OpenSSL 3.5, valid until 2126); the key
//! protects nothing.

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls;
use tokio_rustls::rustls::NamedGroup;

const CA: &str = include_str!("fixtures/mldsa-test-ca.pem");
const SERVER_CERT: &str = include_str!("fixtures/mldsa-test-server.pem");
const SERVER_KEY: &str = concat!(
    "-----BEGIN ",
    "PRIVATE KEY-----\n",
    "MDQCAQAwCwYJYIZIAWUDBAMSBCKAIEFcU5QSSAZdh6oZVqsy3n6sRieK2zRUQgXt\n",
    "rbsWjvr0\n",
    "-----END ",
    "PRIVATE KEY-----\n",
);

type Seen = Arc<Mutex<Vec<Option<NamedGroup>>>>;

/// An HTTPS server on 127.0.0.1 offering only `groups`, answering `ok` and
/// noting the key exchange each connection used.
async fn serve(
    groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
) -> (std::net::SocketAddr, Seen) {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(SERVER_CERT.as_bytes())
            .collect::<Result<_, _>>()
            .expect("server certificate");
    let key = PrivateKeyDer::from_pem_slice(SERVER_KEY.as_bytes()).expect("server key");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups.to_vec();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("protocols")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    let seen: Seen = Arc::default();
    let noted = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, noted) = (acceptor.clone(), noted.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let group = tls
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .map(|g| g.name());
                noted.lock().unwrap().push(group);
                let mut seen = Vec::new();
                let mut buf = [0u8; 1024];
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (addr, seen)
}

fn bundle() -> (casper_testkit::TempDir, std::path::PathBuf) {
    let dir = casper_testkit::TempDir::new("casper-net-pq");
    let path = dir.path().join("mldsa-ca.pem");
    std::fs::write(&path, CA).unwrap();
    (dir, path)
}

async fn get(client: reqwest::Client, addr: std::net::SocketAddr) -> Result<String, String> {
    let response = client
        .get(format!("https://{addr}/"))
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| format!("{e:?}"))?;
    response.text().await.map_err(|e| e.to_string())
}

#[test]
fn the_hybrid_is_offered_first() {
    let groups = casper_net::key_exchange_groups();
    assert_eq!(
        groups.first().map(String::as_str),
        Some("X25519MLKEM768"),
        "{groups:?}"
    );
}

#[tokio::test]
async fn clients_use_the_hybrid_with_an_ml_dsa_private_ca() {
    let (_dir, ca) = bundle();
    let (addr, seen) = serve(rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS).await;

    // Without the bundle the ML-DSA chain is unknown, and refused.
    let refused = get(casper_net::builder().build().unwrap(), addr).await;
    assert!(refused.is_err(), "{refused:?}");

    let client = casper_net::builder_with(Some(&ca)).build().unwrap();
    assert_eq!(get(client, addr).await.as_deref(), Ok("ok"));
    assert_eq!(
        seen.lock().unwrap().last(),
        Some(&Some(NamedGroup::X25519MLKEM768))
    );
}

#[tokio::test]
async fn a_server_without_the_hybrid_still_works() {
    let (_dir, ca) = bundle();
    let (addr, seen) = serve(&[rustls::crypto::aws_lc_rs::kx_group::X25519]).await;
    let client = casper_net::builder_with(Some(&ca)).build().unwrap();
    assert_eq!(get(client, addr).await.as_deref(), Ok("ok"));
    assert_eq!(seen.lock().unwrap().last(), Some(&Some(NamedGroup::X25519)));
}

#[tokio::test]
async fn websocket_connections_use_the_hybrid_too() {
    let (addr, seen) = serve(rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS).await;
    let mut roots = casper_net::root_store();
    roots.add_parsable_certificates(
        CertificateDer::pem_slice_iter(CA.as_bytes()).map(|c| c.expect("CA certificate")),
    );
    // The websocket client builds its TLS configuration from the process
    // default provider, as tokio-tungstenite does.
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls_pki_types::ServerName::IpAddress(addr.ip().into());
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await;
    assert!(tls.is_ok(), "{:?}", tls.err());
    let mut tls = tls.unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut reply = String::new();
    let _ = tls.read_to_string(&mut reply).await;
    assert!(reply.ends_with("ok"), "{reply}");
    assert_eq!(
        seen.lock().unwrap().last(),
        Some(&Some(NamedGroup::X25519MLKEM768))
    );
}

/// Which of the services Casper talks to agree to the hybrid when it is the
/// only key exchange offered. Needs the network:
/// `cargo test -p casper-net --test post_quantum -- --ignored --nocapture`
#[tokio::test]
#[ignore = "needs the network"]
async fn live_endpoints_offering_the_hybrid() {
    let hosts = std::env::var("CASPER_PQ_HOSTS").unwrap_or_else(|_| {
        "www.cloudflare.com openrouter.ai api.anthropic.com api.openai.com slack.com \
         wss-primary.slack.com hooks.slack.com bedrock-runtime.us-east-1.amazonaws.com \
         oauth2.googleapis.com us-central1-aiplatform.googleapis.com models.dev \
         console.anthropic.com claude.ai github.com"
            .into()
    });
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    let config = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(casper_net::root_store())
            .with_no_client_auth(),
    );
    let mut cloudflare = false;
    for host in hosts.split_whitespace() {
        let outcome = async {
            let tcp = tokio::net::TcpStream::connect((host, 443))
                .await
                .map_err(|e| e.to_string())?;
            let name = rustls_pki_types::ServerName::try_from(host.to_string())
                .map_err(|e| e.to_string())?;
            let tls = tokio_rustls::TlsConnector::from(config.clone())
                .connect(name, tcp)
                .await
                .map_err(|e| e.to_string())?;
            Ok::<_, String>(format!(
                "{:?}",
                tls.get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .map(|g| g.name())
            ))
        };
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), outcome)
            .await
            .unwrap_or_else(|_| Err("timed out".into()));
        if host == "www.cloudflare.com" {
            cloudflare = outcome.is_ok();
        }
        println!("{host}: {outcome:?}");
    }
    assert!(cloudflare, "the reference host should accept the hybrid");
}
