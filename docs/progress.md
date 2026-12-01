# Casper progress

High-level steps toward the v1 MVP. Checked items are done and verified;
details live in [the implementation plan](implementation-plan.md) and
[confirmed decisions](decisions.md). Update this file as work lands.

## 0. Project setup

- [x] Review the PRD and confirm open decisions (name, harness, scope, remediation, providers, licence)
- [x] Create the private repository `varops/casper`
- [x] Store the original PRD, decisions, and implementation plan in `docs/`
- [x] Make the initial commit and push
- [x] Choose Casper's own licence: Apache-2.0 (derived harness crates keep their MIT notice in LICENSE-MIT); copyright VarOps LLC

## 1. Adopt an existing agent harness as the starting point

- [x] Review the harness source, licence, and fit
- [x] Copy its core, providers, approval, net, and testkit crates (MIT notice kept)
- [x] Run the harness's own test suite in Docker (551 tests pass on Debian trixie)
- [x] Rename the adopted crates to `casper-*` under `crates/` and remove the upstream name everywhere (decision 14)
- [x] Decide which harness features to keep (see decisions 8–11)
- [x] Remove `moa`, `side`, `verify`, `memory_provider`, `vision`, and project-file loading (512 remaining harness tests pass on Debian trixie)
- [x] Remove the leftover `vision_analyze` approval gate and alias
- [x] Bring in the harness's state, gateway, cron, and tools crates (Linux ARM64 and amd64 harness suites: 893 passed, 8 ignored each)
- [x] Generate Casper's own third-party notices for the shipped binary (148 crates, both Linux targets; enforced in the Docker test stage)

## 2. Monitoring foundation (milestone 1)

- [x] Strict YAML configuration with environment substitution and validation
- [x] Discovery: hostname, OS, architecture, CPUs, memory, processes
- [x] CPU, memory, disk, and inode sampling; missing readings stay unknown
- [x] Private SQLite state with bounded diagnostic retention
- [x] Incidents: sustained detection, deduplication, verified recovery, reopening, restart restoration
- [x] Quiet history while healthy
- [x] CLI: `init`, `start`, `status`, `health`, `inventory`, `incidents`, `incident`, `history`, `config validate`, `doctor`, `version`, with JSON output
- [x] Non-root Docker runtime and Linux test stage
- [x] Measure idle memory and CPU against the PRD targets (latest VM checks, 1 vCPU: 0.41–0.73% CPU, 8.25–11.56 MiB RSS at the default 30s interval; 24-hour run still pending)

## 3. Operational discovery and evidence (milestone 2)

- [x] systemd services: discovery, failures, restarts (validated on the Ubuntu 24.04 VM)
- [x] Docker containers through a read-only proxy: health, exit codes, restarts, redacted failure logs (real Docker 29 + docker-socket-proxy on the VM; Casper as `nobody` without socket access)
- [x] Listening ports, interface carrier/error counters, and opt-in host resolver probes (real veth/link and resolver failures validated on the VM; error-counter increments covered by fixtures)
- [x] journald logs with persisted cursors, invalid-cursor recovery, and bounded backlog
- [x] Kernel event signatures: OOM, block I/O, filesystem, and hardware errors (real cgroup OOM on VM; other signatures covered by fixtures)
- [x] Opt-in application log files with persisted cursors, rotation draining, truncation detection, and bounded redacted evidence (Linux CLI and VM validated)
- [x] Automatic application-log discovery and event timestamp parsers (Linux CLI and VM: process-held/recent logs, exclusions, parsed times, restart cursors; 32-source maximum: 0.58% idle CPU / 10.81 MiB RSS)
- [x] File error-rate incidents with independent, coverage-aware recovery (initial backlog not counted; VM validated)
- [x] Error grouping and best-effort redaction of retained journal and application-file messages
- [x] Per-source journal error-frequency incidents with coverage-aware recovery and reopening
- [x] Compact latest operational snapshots; migrate schemas 1/2 without losing incidents or journal evidence (VM: 10,000 samples with 172 services, 299.7 MB → 2.05 MB retained sample JSON; 278-byte maximum sample)
- [x] External dependencies: configured TCP/HTTP connectivity and status-page checks (real firewall failure and recovery on the VM)
- [x] Inferred external dependencies (passive listeners/connections/config endpoints; Linux CLI and VM verify no automatic probes; maximum inventory/files: 0.41% idle CPU / 8.37 MiB RSS)
- [x] Group service failures and journal bursts from the same unit under one primary, preserving individual IDs and recovery
- [x] Broader causal correlation across kernel, network, dependencies, and services (evidence-backed hypotheses, not confirmed causes; OOM/DNS fixtures and real VM service/journal/dependency links with independent recovery)

Kernel incidents remain open for review; there is not yet a manual-resolution command.

## 4. AI investigation (milestone 3)

- [x] Wire in the OpenAI-compatible and Anthropic providers (mock HTTP contracts and live endpoints verified)
- [x] Read-only diagnostic tools over retained current and historical evidence
- [x] Time, token, model-call, and tool-call budgets
- [x] Structured diagnoses separating facts, hypotheses, and uncertainty, with checked evidence references
- [x] Queue and retry investigations during provider outages, persisted across restarts
- [x] `casper ask`, `investigate`, `investigations`, and `retry-investigations` commands
- [x] Live provider testing with user-supplied credentials (OpenRouter `google/gemini-4-neon` and Anthropic `claude-haiku-5-5`: ask, automatic incident investigation, failed-unit detection; all six pass with default budgets)
- [x] Fresh read-only probes during an investigation (five bounded probes over configured collectors; VM verifies retained monitoring state is unchanged)

Latest code validation: 69 Casper library tests plus six Linux CLI suites
(24 tests) on Linux; notices, fmt and clippy pass.

Webhook validation exposed and fixed a real SQLite corruption path: opening
the database through a raw descriptor (the old privacy check) released the
process's POSIX locks on every open, which could tear the WAL during
concurrent checkpoints. The database file is now created only while absent
and otherwise inspected by metadata alone; the migration batch runs only for
older schemas instead of dirtying page 1 on every open. Twenty SIGKILL rounds
with concurrent writers confirm integrity.

Final-revision disposable-VM validation: all six harnesses pass (operational,
detection, investigation including fresh probes, application-file, Docker,
dependencies). Idle measurements at the default interval: 0.03–0.84% CPU,
8.00–14.15 MiB RSS (Docker: nine containers, 0.03% CPU / 9.59 MiB; 16
dependency checks: 0.17% CPU / 10.21 MiB).

Two adopted harness tests failed only under amd64 emulation and were fixed:
the redirect-burst test now uses a wider window, and the Docker sandbox
reports a missing `docker` program before spawning (qemu-user hides the
failed exec).

Remaining blockers in this scope:

- Committing remains blocked by Droid-Shield's finding in the Docker validation
  fixture. Do not retry the commit or alter that blocked fixture without explicit
  approval.

## 5. Communication and user-requested execution (milestone 4)

- [x] Outbound webhooks: versioned events, HMAC-SHA256, persistent queue, retries (unit + Linux CLI + VM: signature verification, stable delivery IDs across retries, queue survives SIGKILL restart mid-outage, dead-letter requeue; idle 8.12 MiB RSS / 0.03% CPU)
- [x] Slack: notifications and incident threads with just a bot token (validated live in the VarOps workspace: detection posted, resolution threaded); Socket Mode conversations for authorized users with an optional app-level token (mock-validated; live pending an xapp- token)
  (unit + Linux CLI against a mock Socket Mode peer: notification/threading,
  bearer tokens, envelope acks, authorized replies, unauthorized silence;
  live workspace validation pending real tokens)
- [x] Local MCP server (stdio JSON-RPC, six read-only tools over retained
  state; unit + CLI protocol tests on macOS and Linux)
- [x] User-requested general shell sessions with approvals, auditing, and timeouts
  (immutable requests, expiring single-use approvals bound to command+identity,
  MVP exclusion policy, scrubbed env/process-group kill, audit trail; unit +
  Linux CLI: pending never runs, approval executes once, timeout tree-kill,
  policy refusal, rejection)

## 6. Status dashboard (milestone 6)

- [x] Minimal read-only status page: loopback-only HTTP, vitals, active
  incidents, recent activity; optional bearer token; no mutation, no assets
  (unit + Linux CLI + VM: token enforcement, read-only policy, live incident,
  idle 8.12 MiB RSS / 0.044% CPU)

## 7. Delivery and validation (milestone 5)

- [x] Dedicated unprivileged systemd service and install/uninstall script (VM: install refusals, protected EnvironmentFile, opt-in journal access, no capabilities, crash restart, live upgrade, data-preserving uninstall/reinstall; installed idle 0.47% CPU / 9.44 MiB RSS)
- [x] Linux x86-64 and ARM64 builds with checksums; CI (stripped release binaries for both architectures with SHA-256 checksums; GitHub Actions workflow runs notices/fmt/clippy/tests and both release builds)
- [x] Validate on the Linux VM: systemd, host metrics, journald, restarts, core detection
- [x] Run the PRD incident benchmark scenarios (scripts/benchmark-vm.py on the disposable VM: CPU saturation at 100%, memory growth, disk exhaustion with no inode false positive, inode exhaustion distinguished from capacity, transient spike ignored, 12-error burst correlated into one incident, idle 0.00% CPU / 8.00 MiB RSS; full scenario-to-evidence map in docs/benchmark.md)
- [ ] 24-hour healthy-silence test (running on the VM since 2026-11-30 20:57 UTC: default thresholds, real services/journal/network, loopback webhook receiver; pass = zero deliveries and zero incidents at 2026-12-01 20:57 UTC. An earlier attempt starting 19:45 UTC was invalidated: it legitimately detected the benchmark's own error burst, so it was relaunched on the idle VM with a 10s journal lookback)
