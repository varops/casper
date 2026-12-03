# Transport security

Casper makes outbound HTTPS and websocket connections to AI providers, Slack,
webhook endpoints and dependency checks. This page covers how those
connections are protected, and what to check on the hosts around Casper.

## Key exchange

Every outbound TLS connection uses rustls with the AWS-LC cryptography
library. Casper offers these key exchange groups, in order:

1. `X25519MLKEM768`, the hybrid of X25519 and the ML-KEM-768 post-quantum
   key encapsulation mechanism
2. `X25519`
3. `secp256r1` (P-256)
4. `secp384r1` (P-384)

A server that supports the hybrid uses it. A server that does not falls back
to the first classical group it supports, so its connection is protected only
by elliptic-curve key exchange. `casper doctor` lists the groups in
`tls_key_exchange`.

On 2026-12-03, these services accepted a connection that offered only
`X25519MLKEM768`: OpenRouter, the Anthropic and OpenAI APIs, the Slack
websocket endpoint (`wss-primary.slack.com`), Google OAuth and Vertex AI, and
models.dev. These refused it and fell back to classical key exchange:
`slack.com` (the Slack Web API, which Casper uses to post notifications),
`hooks.slack.com`, and Amazon Bedrock (`bedrock-runtime.us-east-1.amazonaws.com`).
Your own webhook receivers and dependency endpoints negotiate whatever their
TLS stack supports. To check endpoints from a development checkout:

```sh
CASPER_PQ_HOSTS="example.com other.example.com" \
  cargo test -p casper-net --test post_quantum -- --ignored --nocapture
```

## Server authentication

Casper verifies server certificates against the bundled Mozilla roots, the
system store, `SSL_CERT_FILE` / `SSL_CERT_DIR`, and the configured
`ca_bundle`. Public CAs currently issue RSA and ECDSA certificates, so public
endpoints are authenticated with those algorithms.

A private CA can sign with ML-DSA (ML-DSA-44, -65 or -87). Add its root
certificate to `ca_bundle`, and Casper verifies ML-DSA chains and server
signatures like any other. RSA (2048 to 8192 bits) and ECDSA (P-256, P-384,
P-521) chains remain accepted, because public and existing private PKI still
depend on them.

## Credentials that use public-key cryptography

- **Vertex AI service accounts.** Casper signs the token request with the
  service account's RSA key (RS256). Google issues these keys as RSA-2048
  and does not offer another algorithm. Application-default credentials
  (a refresh token) avoid holding a private key on the host.
- **Webhook signatures** use HMAC-SHA256 with a shared secret. That is
  symmetric cryptography, which these concerns do not affect; keep the
  secret at least 32 random bytes.
- **Provider API keys, Slack tokens and the dashboard token** are bearer
  secrets. They are protected in transit by the TLS connection described
  above.

## The dashboard and SSH

The dashboard serves plain HTTP on loopback. Reach it through SSH
forwarding, and make sure both ends of the SSH connection negotiate a
post-quantum key exchange: OpenSSH 10.0 and later use
`mlkem768x25519-sha256` by default, and OpenSSH 9.0 to 9.9 use
`sntrup761x25519-sha512` by default. Older versions fall back to
elliptic-curve key exchange. If you bind the dashboard to a non-loopback address, put it behind
a TLS proxy that offers `X25519MLKEM768`; a bearer token sent over plain HTTP
is readable on the network.

SSH host and user keys are authentication keys. OpenSSH 10.5 supports the
`ssh-mldsa44-ed25519@openssh.com` hybrid key type. Until both ends support
it, prefer RSA keys of at least 3072 bits for new SSH keys.
