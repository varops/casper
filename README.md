<p align="center">
  <img src="banner.webp" width="100%" alt="An SRE Agent. Not another monitoring tool.">
</p>

# Casper

**The friendly ghost in the machine. Install an SRE, not another monitoring tool.**

Casper is a standalone resident SRE agent for Linux servers, with basic macOS
support. Monitoring is deterministic;
AI investigates significant events. Healthy operation is quiet.

Casper lives on the host, learns what is running, and retains the evidence needed
to explain what changed. It detects incidents without an AI provider, investigates
them when you configure one, and stays out of the way when nothing needs attention.

## What Casper does

- **Watches the host.** CPU, memory, disk, inodes, systemd services, network,
  journal errors, and opt-in application logs, dependencies, and Docker monitoring.
- **Tracks incidents, not every sample.** Sustained thresholds, correlated
  symptoms, persisted history, and recovery confirmed by healthy observations.
- **Investigates with evidence.** Bounded AI diagnoses separate observed facts,
  hypotheses, uncertainty, and recommendations. Supports OpenAI-compatible
  endpoints and Anthropic.
- **Meets you where you work.** Threaded Slack notifications, signed webhooks,
  a local status dashboard, a read-only MCP server, and a scriptable JSON CLI.
- **Keeps you in control.** Optional shell execution requires an explicit,
  expiring, single-use approval for the exact command.

No cloud control plane is required. AI and outbound integrations are opt-in.
Casper is not a replacement for centralized metrics, tracing, or paging.

## Install on Linux

Linux x86-64 and ARM64 are supported. Build natively from this checkout:

```sh
cargo build --locked --release -p casper
sudo sh scripts/install.sh "$PWD/target/release/casper" --journal-access
```

The installer creates a dedicated unprivileged account and preserves configuration
and state on upgrades. `--journal-access` explicitly grants read access to the
system journal; omit it if you do not want that access. Installation does not
start a new service.

Review `/etc/casper/config.yaml`, then start monitoring:

```sh
sudo systemctl enable --now casper.service
sudo systemctl status casper.service
```

CI also produces architecture-specific binaries and SHA-256 checksums as
[workflow artifacts](https://github.com/varops/casper/actions/workflows/ci.yml).
See [Linux installation](docs/linux-installation.md) for credential handling,
CLI access to installed state, upgrades, and uninstall.

## Quick start from source

On Linux, use isolated local state to try a single monitoring pass:

```sh
cargo run -p casper -- --config config.example.yaml --state ./state start --once
cargo run -p casper -- --config config.example.yaml --state ./state status
cargo run -p casper -- --config config.example.yaml --state ./state incidents --json
```

On macOS the same commands watch CPU, memory, disk, dependencies, and Docker.
Services, the journal, and network state need Linux and are switched off there.
There is no macOS installer yet. See [embedding](docs/embedding.md) to run Casper
inside another program.

Use the same identity, configuration, and state directory for every command.
Remove `--once` to keep monitoring. Missing collector permissions appear as
coverage warnings, not healthy results.

## Safety model

- Unattended monitoring and investigation are read-only and recommendation-only.
- Investigations have **no model-accessible shell or mutation tools**.
- Shell execution is a separate, disabled-by-default capability with explicit
  approvals, timeouts, bounded output, and an audit trail. Its command deny-list
  is heuristic, not a security sandbox.
- The installed service runs unprivileged. Docker monitoring uses an opt-in
  read-only proxy, never membership in the privileged `docker` group.
- Recovery requires observed healthy samples; a successful command is not proof.
- Evidence redaction is best-effort. Review logs and provider data policies
  before enabling AI or sending events outside the host.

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

Native runtime targets are Linux and macOS, on ARM64 and x86-64. Docker tests use the engine's
architecture. Containers cannot validate host systemd, host disappearance, or
the host's full resource view.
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

Enable the optional `dashboard` section for an internal, read-only status page
on loopback. Bundled Oat styling, real observation history, charts, and linked
incident timelines show the same agent updates sent to Slack. Settings choose
a light, dark or system theme, the refresh interval and the clock format for
each browser, with no JavaScript.
See [status dashboard](docs/dashboard.md).

<p align="center">
  <img src="docs/images/dashboard-themes.webp" width="720" alt="The Casper status overview, split diagonally between the light and dark themes">
</p>
<p align="center">
  <img src="docs/images/dashboard-incident-settings.webp" width="100%" alt="An incident's agent timeline in the dark theme beside the settings page in the light theme">
</p>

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

## Documentation

Start with the [documentation index](docs/README.md) for setup, configuration,
integration guides, and operational limits. The [validation report](docs/benchmark.md)
records tested scenarios and the limits of that evidence.

## License

Casper is licensed under the [Apache License 2.0](LICENSE), copyright VarOps
LLC. The `casper-*` harness crates were derived from the MIT-licensed ArkHost
harness and are maintained independently here. They keep their MIT license;
see [NOTICE](NOTICE), [LICENSE-MIT](LICENSE-MIT), and
[third-party notices](THIRD_PARTY_NOTICES.md).
