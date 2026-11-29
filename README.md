# Casper

**The friendly ghost in the machine. Install an SRE, not another monitoring tool.**

Casper is a standalone resident SRE agent for Linux. Monitoring is deterministic;
AI investigates significant events. Healthy operation is quiet.

This repository is under active development, not a production-ready release.
The monitoring foundation includes persisted incidents, systemd service checks,
bounded journal and opt-in application-file ingestion, network checks, and bounded AI investigation.
Docker checks, communication, and interactive execution remain in progress.

## Safety model

- Unattended monitoring and investigation are read-only and recommendation-only.
- Explicit user requests may initiate a general-shell agent session. This is a
  separate capability, with authenticated access, approvals, and auditing.
- Investigations have **no model-accessible shell or mutation tools**.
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

## Investigation

Configure an optional `ai` section using a tool-capable model and an
OpenAI-compatible or Anthropic endpoint. No inference runs without it.
See [AI investigation](docs/ai-investigation.md) for configuration, evidence
privacy, budgets, retry behavior, and limitations.

```sh
casper ask "Why did the service restart?"
casper investigate inc_ID
casper ask "Review recent errors" --queue
casper investigations
casper investigations inv_ID
casper retry-investigations
```

Use the same `--config` and `--state` as the monitor. New and reopened incidents
queue automatically when AI is configured. Diagnoses are recommendations,
not live recovery verification.

## Requirements and provenance

- [Original uploaded PRD](docs/product-requirements-original.md), preserved verbatim.
- [Confirmed decisions](docs/decisions.md), which supersede conflicting proposals.
- [Progress checklist](docs/progress.md).

The `casper-*` harness crates began as an MIT-licensed open-source agent
harness. They are maintained independently here, not tracked from upstream.

## License

Casper is licensed under the [Apache License 2.0](LICENSE), copyright VarOps
LLC. The derived harness crates keep their MIT license; see [NOTICE](NOTICE)
and [LICENSE-MIT](LICENSE-MIT).
