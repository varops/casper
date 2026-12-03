//! A local HTTPS server with a certificate from a private CA: refused by a
//! client with the usual roots, accepted once that CA's bundle is trusted
//! (per client, or for every client through `ca_bundle`).
//!
//! The CA, the server certificate and its key below were made for this test
//! only (`openssl req -x509 …`, valid until 2126); the key protects nothing.

use casper_testkit::TempDir;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TEST_CA: &str = "-----BEGIN CERTIFICATE-----
MIIBljCCAT2gAwIBAgIUWMueFQqQ0BzdNtMJ95zzBROXQN0wCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNT3NjYXIgVGVzdCBDQTAgFw0yNjExMjMyMjMyMTZaGA8yMTI2
MTAzMDIyMzIxNlowGDEWMBQGA1UEAwwNT3NjYXIgVGVzdCBDQTBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABOMC8koOMkDyvhUKo7bCUKHfmnri6sjCYdVQhAkKpdG6
7NFvkVBkcIQe9lLrvKhe0h9N0a22+UJ7twOzmsh8ReyjYzBhMB0GA1UdDgQWBBRs
uY0aQnX2wdBov6LhOxTRpYUIozAfBgNVHSMEGDAWgBRsuY0aQnX2wdBov6LhOxTR
pYUIozAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQD
AgNHADBEAiB3nURsOsUiZOdbllS/QRWoXQsd3FS6xyyfM6TGxZYrLAIgG7B23iZk
PAtFkh2GlzlWZ48aMFrr8+Wie1T5DUVYTJY=
-----END CERTIFICATE-----
";

const SERVER_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBwDCCAWagAwIBAgIUIWHf8+kGzqQck94sY4ksQXpGLvIwCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNT3NjYXIgVGVzdCBDQTAgFw0yNjExMjMyMjMyMTZaGA8yMTI2
MTAzMDIyMzIxNlowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEoJq5A8zKNql8M3wXt3jo6exLTQ4mSlmh/rLOGbEu3arUzU1i
2WBAeimBx15hwmk+t5soZyxKudY6DtEKmEF73KOBjzCBjDAaBgNVHREEEzARggls
b2NhbGhvc3SHBH8AAAEwCQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0l
BAwwCgYIKwYBBQUHAwEwHQYDVR0OBBYEFCW86tIJuYR7nKLut/xHkkUkE8OHMB8G
A1UdIwQYMBaAFGy5jRpCdfbB0Gi/ouE7FNGlhQijMAoGCCqGSM49BAMCA0gAMEUC
IFrG/P3tPCO0b4BLLddk+bE17+5mru6m3XHEYuIF772kAiEA2tRFYewrFQte7A8r
za1sYu9MBk6Ca/RySbn/XCXwDyQ=
-----END CERTIFICATE-----
";

const SERVER_KEY: &str = concat!(
    "-----BEGIN ",
    "PRIVATE KEY-----\n",
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQghRa6lpZ2NCll8+ub\n",
    "RAV8qc6xmiDcwFO2xCbTl2JkeEahRANCAASgmrkDzMo2qXwzfBe3eOjp7EtNDiZK\n",
    "WaH+ss4ZsS7dqtTNTWLZYEB6KYHHXmHCaT63myhnLEq51joO0QqYQXvc\n",
    "-----END ",
    "PRIVATE KEY-----\n",
);

/// An HTTPS server on 127.0.0.1 answering `ok` to every request.
async fn serve() -> std::net::SocketAddr {
    use tokio_rustls::rustls;
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(SERVER_CERT.as_bytes())
            .collect::<Result<_, _>>()
            .expect("server certificate");
    let key = PrivateKeyDer::from_pem_slice(SERVER_KEY.as_bytes()).expect("server key");
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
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
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // A client that refuses the certificate ends the handshake.
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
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
    addr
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

// One test: `set_ca_bundle` is process-wide, so the order matters.
#[tokio::test]
async fn a_private_ca_is_trusted_only_once_its_bundle_is() {
    let dir = TempDir::new("casper-net-trust");
    let bundle = dir.path().join("corp-ca.pem");
    std::fs::write(&bundle, TEST_CA).unwrap();
    let addr = serve().await;

    // The usual roots (bundled and system) do not know the private CA.
    let refused = get(casper_net::builder().build().unwrap(), addr).await;
    assert!(refused.is_err(), "{refused:?}");

    // One client trusting the bundle (a custom provider's `ca_bundle`).
    let own = casper_net::builder_with(Some(&bundle)).build().unwrap();
    assert_eq!(get(own, addr).await.as_deref(), Ok("ok"));

    // Every client, once `ca_bundle` is configured.
    casper_net::set_ca_bundle(Some(bundle.clone()));
    assert_eq!(casper_net::ca_bundle().as_deref(), Some(bundle.as_path()));
    assert_eq!(get(casper_net::client(), addr).await.as_deref(), Ok("ok"));
    let report = casper_net::report();
    assert_eq!(report.ca_bundle, Some((bundle.clone(), 1)));
    assert!(report.bundled > 50, "{report:?}");
    let lines = report.lines().join("\n");
    assert!(lines.contains("corp-ca.pem (1 certificates)"), "{lines}");
    // Websockets get the same roots.
    let store = casper_net::root_store();
    assert!(store.len() > report.bundled, "{} roots", store.len());

    // A websocket-style connection with that store reaches the server.
    let config = tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(store)
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls_pki_types::ServerName::IpAddress(addr.ip().into());
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await;
    assert!(tls.is_ok(), "{:?}", tls.err());

    // A bundle that is gone adds nothing and breaks nothing: the client
    // still builds, and still refuses the unknown CA.
    let missing = dir.path().join("gone.pem");
    casper_net::set_ca_bundle(Some(missing.clone()));
    let still_refused = get(casper_net::client(), addr).await;
    assert!(still_refused.is_err(), "{still_refused:?}");
    let report = casper_net::report();
    assert!(
        report.problems.iter().any(|p| p.contains("gone.pem")),
        "{report:?}"
    );
    casper_net::set_ca_bundle(None);
}

#[test]
fn a_bundle_is_checked_before_it_is_used() {
    let dir = TempDir::new("casper-net-check");
    let good = dir.path().join("ca.pem");
    std::fs::write(&good, TEST_CA).unwrap();
    assert_eq!(casper_net::check_bundle(&good), Ok(1));

    let two = dir.path().join("two.pem");
    std::fs::write(&two, format!("{TEST_CA}{SERVER_CERT}")).unwrap();
    assert_eq!(casper_net::check_bundle(&two), Ok(2));

    let missing = casper_net::check_bundle(&dir.path().join("nope.pem")).unwrap_err();
    assert!(missing.contains("no such file"), "{missing}");

    let junk = dir.path().join("junk.pem");
    std::fs::write(&junk, "not a certificate\n").unwrap();
    let junk = casper_net::check_bundle(&junk).unwrap_err();
    assert!(junk.contains("no certificates"), "{junk}");

    let folder = casper_net::check_bundle(dir.path()).unwrap_err();
    assert!(folder.contains("not a file"), "{folder}");
}
