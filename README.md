# Casper

**The friendly ghost in the machine. Install an SRE, not another monitoring tool.**

Casper is a standalone resident SRE agent for Linux. Monitoring is deterministic;
AI investigates significant events. Healthy operation is quiet.

This repository is under active development, not a production-ready release.
The monitoring foundation includes persisted incidents, systemd service checks,
bounded journal ingestion, and a CLI. AI investigation, Docker/network checks,
communication, and interactive execution remain in progress.

## Safety model

- Unattended monitoring and investigation are read-only and recommendation-only.
- Explicit user requests may initiate a general-shell agent session. This is a
  separate capability, with authenticated access, approvals, and auditing.
- The first milestone has **no model-accessible shell or mutation tools**.
- The Docker runtime uses an unprivileged account and has no Docker socket access.
- Recovery requires observed healthy samples; a successful command is not proof.

## Development

```sh
cargo test -p casper
cargo run -p casper -- --config config.example.yaml --state ./state start --once
cargo run -p casper -- --config config.example.yaml --state ./state status --json
docker build --target test -t casper-test .
docker build --target baseline -t casper-baseline .
docker build -t casper .
docker run --rm --cap-drop=ALL --security-opt=no-new-privileges casper start --once
```

Native runtime targets are Linux ARM64 and x86-64. Docker tests use the engine's
architecture. Containers cannot validate host systemd, host disappearance, or
the host's full resource view. See [the implementation plan](docs/implementation-plan.md).
The native `start` command requires Linux; other CLI and unit checks run on macOS.
See [operational collectors](docs/operational-collectors.md) for journal access,
collection limits, redaction caveats, and the disposable-VM validation harness.

## Requirements and provenance

- [Original uploaded PRD](docs/product-requirements-original.md), preserved verbatim.
- [Confirmed decisions](docs/decisions.md), which supersede conflicting proposals.
- [Progress checklist](docs/progress.md).
- [Oscar source provenance](vendor/oscar/SOURCE.md).

Oscar's selected Rust crates are an independently maintained starting point,
not a runtime dependency on an upstream checkout or service. Required notices
remain in `vendor/oscar/`.

## License

Casper is licensed under the [Apache License 2.0](LICENSE). Code adopted from
Oscar keeps its MIT license; see [NOTICE](NOTICE) and `vendor/oscar/`.
