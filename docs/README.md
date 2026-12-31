# Casper documentation

Casper by VarOps is a resident SRE agent for Linux, with basic macOS support. Deterministic monitoring runs
without AI; configured providers investigate incidents with bounded, read-only
evidence. Unattended operation never executes remediation.

## Get started

1. [Install on Linux](linux-installation.md), including service permissions,
   protected credentials, upgrades, and uninstall.
2. Review the [example configuration](../config.example.yaml) and
   [collector guide](operational-collectors.md) for coverage and resource limits.
3. Optionally enable [AI investigation](ai-investigation.md) and choose where
   incident updates should go.

## Guides

| Guide | Covers |
| --- | --- |
| [Operational collectors](operational-collectors.md) | Services, journal and application logs, network, Docker, dependencies, correlation, and coverage limits |
| [AI investigation](ai-investigation.md) | Providers, evidence privacy, read-only tools, budgets, queues, and diagnoses |
| [Slack](slack.md) | Bot-token notifications, incident threads, and optional authorized conversations |
| [Webhooks](webhooks.md) | Event schema, HMAC verification, retries, and queue operations |
| [Status dashboard](dashboard.md) | Loopback status page, SSH forwarding, and read-only JSON endpoints |
| [Embedding](embedding.md) | Running Casper as a child of another program, on Linux and macOS |
| [Transport security](transport-security.md) | Post-quantum TLS key exchange, certificate trust, ML-DSA private CAs, and SSH |
| [Local MCP](mcp.md) | Stdio tools for clients reading retained state on the same host |
| [Approval-gated shell](shell.md) | Explicit command approval, expiry, execution limits, and auditing |
| [Validation report](benchmark.md) | Scenario coverage, measured results, and validation limits |

## Operational principles

- Use the monitor's identity, configuration, and state directory for CLI and MCP
  access. Installed-state examples are in the installation guide.
- Missing permissions or unavailable collectors mean incomplete coverage.
  Absence of an incident alone does not establish host health.
- AI diagnoses are recommendations, not proof of recovery. Healthy observations
  control incident closure.
- Logs and evidence may contain sensitive data despite best-effort redaction.
  Treat configured providers and notification endpoints as part of your trust boundary.
- Optional shell execution is separate from AI investigation and disabled by
  default. Approve only commands you understand.

For build and test commands, see the [project README](../README.md#development).
