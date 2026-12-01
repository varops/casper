# Casper implementation plan

## Architecture

One native Rust binary. Keep deterministic discovery, monitoring, incident
state, and authorization independent of the adopted agent harness.
SQLite owns inventory, bounded diagnostic samples, incident lifecycle, meaningful
activity, and eventually investigations, conversations, delivery queues, and audit.
No inference during healthy monitoring, no public listener by default.

Adopt the harness's core, providers, approval support, HTTPS trust, and test
helpers as the `casper-*` crates. Do not import its dashboard, TUI, personal
assistant skills, Matrix/Telegram/Discord transports, or auto-review features.
This is an independent source snapshot, not a Git submodule or Git dependency.
The inherited textual shell policy is not a production authorization boundary.

## Milestone 1: deterministic vertical slice

- Strict YAML configuration, safe environment substitution, validated intervals,
  thresholds, retention, and sample limits. No credentials printed.
- Linux OS, hostname, CPU, memory, filesystem, and bounded process inventory.
- CPU utilization from counter deltas, memory availability, root filesystem
  capacity and inode utilization. Missing readings stay unknown.
- Sustained violations, deduplication, evidence, persisted counters, reopening,
  and recovery after consecutive healthy observations. Missing observations
  never resolve an incident.
- SQLite transactions, private state, bounded diagnostic storage, restart
  restoration, and activity only for significant transitions.
- `init`, foreground `start`, `status`, `health`, `inventory`, `incidents`,
  `incident`, `history`, `config validate`, `doctor`, `version`; JSON output.
- Non-root Docker runtime, integration tests through the real CLI, fmt/clippy,
  source-baseline tests, and measured default monitoring resource consumption.

Exit: reproducible Docker tests demonstrate healthy silence, sustained detection,
deduplication, transient filtering, verified recovery, reopening, bounded storage,
and restart restoration. Report rather than conceal unsupported host checks.

## Milestone 2: operational discovery and evidence (implemented)

Read-only systemd adapters; Docker inventory and logs only through an explicitly
configured read-only proxy, never unrestricted socket membership; journald and
bounded application tails with rotation/truncation and persisted cursors.
Network/DNS/service/container health, OOM/kernel events, redaction, similarity
grouping, error-frequency detection, and evidence correlation.
Dependencies: configured inventory, corroborated inferences, rate-limited status
adapters, local connectivity evidence, and local verification after remote recovery.

Implemented core: systemd lifecycle, resumable journald evidence, kernel-event
signatures, per-source rolling error frequency, interface/listener discovery,
opt-in host resolver probes, same-unit symptom association, and compact latest
operational snapshots. Opt-in application-file tails now persist cursors, drain
rename rotations, detect truncation, expose bounded redacted evidence, and raise
coverage-aware per-file error-rate incidents. Docker monitoring uses a read-only
proxy. Automatic application-log discovery/timestamps, configured dependency
checks, passive endpoint inference, and evidence-backed cross-source correlation
are implemented. See
[operational collectors](operational-collectors.md) for coverage and limits.

## Milestone 3: bounded investigation (implemented)

Integrate adopted OpenAI-compatible and Anthropic adapters. Read-only typed tools
over current/history evidence; strict time, tool-call, model-call, and token
budgets. Structured diagnoses distinguish facts, hypotheses, and uncertainty.
Queue/retry on provider outage while monitoring continues. No background titles,
learning reviews, or other healthy inference. Mock API contract tests precede live
provider testing with user-configured credentials.

Implemented as described in [AI investigation](ai-investigation.md). OpenRouter
and Anthropic have passed live provider tests. Fresh read-only probes use
the same configured bounded collectors without changing monitoring state.

## Milestone 4: communication and interactive execution

Persistent versioned outbound webhook queue with HMAC, bounded exponential retries,
and at-least-once delivery. Slack Socket Mode, configured user authorization,
incident threads, conversations, and local MCP. No remote listener by default.

An explicit authenticated user request can open a general-shell session. Do not
attach shell/write tools to unattended investigations. Execute as the invoking
identity, without granting the daemon root or unrestricted sudo. Require approval
for exact mutating commands, fail closed without an approver, protect secrets and
policy/state, bound output/duration, terminate descendants, audit execution, and
verify requested recovery. Logs and model-generated text cannot authorize commands.
Remote mutation waits for the same authenticated approval mechanism.

## Milestone 6: status dashboard (operator-requested)

A minimal read-only status page, not a metrics platform. Loopback-only HTTP
by default, started alongside monitoring; optional bearer token; serves
latest vitals, active incidents, and recent significant activity. No mutation,
no log bodies, no remote listener unless explicitly configured.

## Milestone 5: Linux delivery and validation

Dedicated unprivileged systemd account; installation, uninstall/data preservation,
checksums, ARM64/x86-64 native builds, documentation, and CI. No automatic updates.
Run PRD incident benchmarks in disposable environments. On the Linux VM validate
systemd, host metrics, journald permissions, restart/shutdown, interruption,
resource pressure, and the interactive authorization boundary. Run the 24-hour
healthy test before claiming its acceptance gate.

## Remaining decisions and risks

- Retain the inherited MIT notice (LICENSE-MIT) in every distribution.
- Live provider tests cover the two configured models, not every endpoint/model.
- Docker results are not host/systemd/security-audit results.
- The harness source is a very early release. Its tests are a useful baseline, not
  an audited safety guarantee. Resource targets must be measured after integration.
- The PRD's weekend estimate is not a promise of complete production readiness.
