# Casper progress

High-level steps toward the v1 MVP. Checked items are done and verified;
details live in [the implementation plan](implementation-plan.md) and
[confirmed decisions](decisions.md). Update this file as work lands.

## 0. Project setup

- [x] Review the PRD and confirm open decisions (name, harness, scope, remediation, providers, licence)
- [x] Create the private repository `varops/casper`
- [x] Store the original PRD, decisions, and implementation plan in `docs/`
- [x] Make the initial commit and push
- [x] Choose Casper's own licence: Apache-2.0 (inherited Oscar code keeps its MIT notice)

## 1. Adopt Oscar as the starting point

- [x] Review Oscar's source, licence, and fit
- [x] Copy Oscar 0.1.31's core, providers, approval, net, and testkit crates into `vendor/oscar/` (pinned revision, MIT notices kept)
- [x] Run Oscar's own test suite in Docker (551 tests pass on Debian trixie)
- [ ] Rename the adopted crates from `oscar-*` to `casper-*`
- [x] Decide which Oscar features to keep (see decisions 8–11)
- [x] Remove `moa`, `side`, `verify`, `memory_provider`, `vision`, and project-file loading (517 remaining Oscar tests pass on Debian trixie)
- [ ] Bring in `oscar-state`, `oscar-gateway`, `oscar-cron`, and `oscar-tools`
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
- [ ] Measure idle memory and CPU against the PRD targets

## 3. Operational discovery and evidence (milestone 2)

- [ ] systemd services: discovery, failures, restarts
- [ ] Docker containers through a read-only proxy: health, exit codes, logs
- [ ] Listening ports, interfaces, network, and DNS checks
- [ ] journald, kernel, and application logs with persisted cursors and rotation handling
- [ ] Error grouping, error-frequency detection, and redaction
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
