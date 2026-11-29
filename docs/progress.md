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
- [x] Measure idle memory and CPU against the PRD targets (VM, 1 vCPU: 0.39% CPU, 7.5 MiB RSS at the default 30s interval; 24-hour run still pending)

## 3. Operational discovery and evidence (milestone 2)

- [x] systemd services: discovery, failures, restarts (validated on the Ubuntu 24.04 VM)
- [ ] Docker containers through a read-only proxy: health, exit codes, logs
- [ ] Listening ports, interfaces, network, and DNS checks
- [x] journald logs with persisted cursors, invalid-cursor recovery, and bounded backlog
- [ ] Kernel events and application log files with rotation handling
- [x] Error grouping and best-effort redaction of retained journal messages
- [ ] Error-frequency detection
- [ ] External dependencies: configured, inferred, status pages, connectivity checks
- [ ] Correlate related symptoms into one incident

## 4. AI investigation (milestone 3)

- [ ] Wire in the OpenAI-compatible and Anthropic providers
- [ ] Read-only diagnostic tools over current and historical evidence
- [ ] Time, token, model-call, and tool-call budgets
- [ ] Structured diagnoses separating facts, hypotheses, and uncertainty
- [ ] Queue and retry investigations during provider outages
- [ ] `casper ask` and `casper investigate` commands

## 5. Communication and user-requested execution (milestone 4)

- [ ] Outbound webhooks: versioned events, HMAC, persistent queue, retries
- [ ] Slack Socket Mode: notifications, incident threads, conversations, authorized users
- [ ] Local MCP server
- [ ] User-requested general shell sessions with approvals, auditing, and timeouts

## 6. Delivery and validation (milestone 5)

- [ ] Dedicated unprivileged systemd service and install/uninstall script
- [ ] Linux x86-64 and ARM64 builds with checksums; CI
- [ ] Validate on the Linux VM: systemd, host metrics, journald, restarts
- [ ] Run the PRD incident benchmark scenarios
- [ ] 24-hour healthy-silence test
