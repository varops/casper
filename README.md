<p align="center">
  <img src="banner.webp" width="100%" alt="An SRE Agent. Not another monitoring tool.">
</p>

# Casper

**The friendly ghost in the machine. Install an SRE, not another monitoring tool.**

Casper is a standalone resident SRE agent for Linux. Monitoring is deterministic;
AI investigates significant events. Healthy operation is quiet.

This repository is under active development, not a production-ready release.
The monitoring foundation includes persisted incidents, systemd service checks,
bounded journal and opt-in application-file ingestion/discovery, passive dependency
inference, evidence-backed symptom correlation, and bounded AI investigation with
fresh read-only probes. Communication and interactive execution remain in progress.

## Safety model

- Unattended monitoring and investigation are read-only and recommendation-only.
- Explicit user requests may initiate a general-shell agent session. This is a
  separate capability, with authenticated access, approvals, and auditing.
- Investigations have **no model-accessible shell or mutation tools**.
- The Docker runtime uses an unprivileged account and has no Docker socket access; Docker monitoring is opt-in through a read-only proxy.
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

## Webhooks

Configure an optional `webhook` section to receive signed, versioned JSON
events for incident transitions and finished investigations. Deliveries
persist in SQLite, retry with backoff, and never block monitoring.
See [webhooks](docs/webhooks.md) for the event schema, HMAC verification,
and queue operations.

```sh
casper webhooks
casper webhooks --retry-failed
```

## Approval-gated shell

`casper run` / `approve` / `reject` (and the same commands in Slack) run
operator-requested commands once per explicit, expiring approval,
unprivileged, with timeouts, bounded output, and a full audit trail. See
[approval-gated shell](docs/shell.md).

## Slack

Casper can post incident notifications to a Slack channel (threaded per
incident) with just a bot token, and, with an app-level token for Socket
Mode, answer bounded questions from authorized users.
See [Slack](docs/slack.md).

## Local MCP

`casper mcp` serves read-only Model Context Protocol tools over stdio:
status, inventory, incidents, history, logs, and investigations for MCP
clients on the same host. See [local MCP](docs/mcp.md).

## Status dashboard

Enable the optional `dashboard` section for a minimal read-only status page
on loopback: vitals, incidents, and recent activity, plus JSON endpoints.
See [status dashboard](docs/dashboard.md).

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

## Linux service

The local installer provisions a dedicated unprivileged systemd service.
It preserves configuration and incident data on upgrade and uninstall:

```sh
sudo sh scripts/install.sh /absolute/path/to/linux/casper
```

Review configuration before starting. Journal access and immediate startup are
explicit flags. See [Linux installation](docs/linux-installation.md) for
protected provider credentials, CLI access, upgrades, and VM validation.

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
