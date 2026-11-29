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
- [ ] Bring in the harness's state, gateway, cron, and tools crates
- [ ] Generate Casper's own third-party notices for the shipped binary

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
- [ ] Docker containers through a read-only proxy: health, exit codes, logs
- [x] Listening ports, interface carrier/error counters, and opt-in host resolver probes (real veth/link and resolver failures validated on the VM; error-counter increments covered by fixtures)
- [x] journald logs with persisted cursors, invalid-cursor recovery, and bounded backlog
- [x] Kernel event signatures: OOM, block I/O, filesystem, and hardware errors (real cgroup OOM on VM; other signatures covered by fixtures)
- [x] Opt-in application log files with persisted cursors, rotation draining, truncation detection, and bounded redacted evidence (Linux CLI and VM validated)
- [ ] Automatic application-log discovery and event timestamp parsers
- [x] File error-rate incidents with independent, coverage-aware recovery (initial backlog not counted; VM validated)
- [x] Error grouping and best-effort redaction of retained journal and application-file messages
- [x] Per-source journal error-frequency incidents with coverage-aware recovery and reopening
- [x] Compact latest operational snapshots; migrate schemas 1/2 without losing incidents or journal evidence (VM: 10,000 samples with 172 services, 299.7 MB → 2.05 MB retained sample JSON; 278-byte maximum sample)
- [ ] External dependencies: configured, inferred, status pages, connectivity checks
- [x] Group service failures and journal bursts from the same unit under one primary, preserving individual IDs and recovery
- [ ] Broader causal correlation across kernel, network, dependencies, and services

Kernel incidents remain open for review; there is not yet a manual-resolution command.

## 4. AI investigation (milestone 3)

- [x] Wire in the OpenAI-compatible and Anthropic providers (mock HTTP contracts; live endpoints untested)
- [x] Read-only diagnostic tools over retained current and historical evidence
- [x] Time, token, model-call, and tool-call budgets
- [x] Structured diagnoses separating facts, hypotheses, and uncertainty, with checked evidence references
- [x] Queue and retry investigations during provider outages, persisted across restarts
- [x] `casper ask`, `investigate`, `investigations`, and `retry-investigations` commands
- [ ] Live provider testing with user-supplied credentials
- [ ] Fresh read-only probes during an investigation (currently retained evidence only)

Latest validation: 51 Casper tests on macOS, 58 on Linux plus 161 provider tests,
fmt/clippy clean. All four disposable-VM harnesses pass; the application-file
harness was rerun on the final binary after reusing the existing SHA-256 dependency.
With 16 configured files, final idle use is 0.45% CPU / 8.50 MiB RSS at the default
30s interval. Fresh maximum-budget polls take 0.23s / 10.22 MiB RSS (1 MiB byte
budget) and 0.35s / 10.60 MiB RSS (5,000-line budget, 4,992 after equal division).
The operational, detection, and investigation regression harnesses also pass,
including zero healthy inference, provider-outage restart retries, and responsive
monitoring/shutdown during a slow provider call.

## 5. Communication and user-requested execution (milestone 4)

- [ ] Outbound webhooks: versioned events, HMAC, persistent queue, retries
- [ ] Slack Socket Mode: notifications, incident threads, conversations, authorized users
- [ ] Local MCP server
- [ ] User-requested general shell sessions with approvals, auditing, and timeouts

## 6. Delivery and validation (milestone 5)

- [ ] Dedicated unprivileged systemd service and install/uninstall script
- [ ] Linux x86-64 and ARM64 builds with checksums; CI
- [x] Validate on the Linux VM: systemd, host metrics, journald, restarts, core detection
- [ ] Run the PRD incident benchmark scenarios
- [ ] 24-hour healthy-silence test
