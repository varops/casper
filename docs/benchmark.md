# PRD incident benchmark

Evidence for the PRD section 19.1 benchmark suite and the section 19.3
acceptance criteria. Seeded scenarios run only on an authorized disposable
VM (`scripts/benchmark-vm.py`, root required, all fixtures removed in
`finally` blocks); the remaining scenarios are covered by the existing VM
harnesses, Linux CLI tests, unit tests, and the live AI investigation runs.

## 19.1 scenario coverage

| Scenario | Evidence | Result |
|---|---|---|
| CPU saturation | `benchmark-vm.py` cpu: all cores pinned, incident at 60% threshold, verified recovery | PASS |
| Memory leak | `benchmark-vm.py` memory: sustained allocator growth crosses threshold, recovery after termination | PASS |
| OOM termination | `validate-detection-vm.py`: real cgroup OOM, trusted kernel origin, persisted `kernel:oom` needing review | PASS |
| Disk exhaustion | `benchmark-vm.py` disk: real root-filesystem fill crosses threshold, no inode false positive, verified recovery | PASS |
| Inode exhaustion | `benchmark-vm.py` inodes: bounded file creation crosses threshold, distinguished from capacity, verified recovery | PASS |
| Stopped service | `validate-operational-vm.py`: fixture unit stop/start lifecycle with verified recovery | PASS |
| Container restart loop | `validate-docker-vm.py`: restart-looping fixture container, exit codes and logs in evidence | PASS |
| Database unavailable | `validate-dependencies-vm.py`: blocked dependency port detected as connectivity failure | PASS |
| DNS failure | `validate-detection-vm.py` network scenario: resolver failure incident distinct from link/application failures; `validate-dependencies-vm.py` REJECT rule | PASS |
| External outage | `correlation.rs` unit tests: external-dependency symptoms correlated, no unnecessary remediation proposed | PASS |
| Unrelated provider outage | `validate-investigation-vm.py` outage mode: provider 503s, deterministic monitoring continues | PASS |
| Repeated errors | `benchmark-vm.py` errors and `validate-detection-vm.py` burst: 12 errors correlate into exactly one incident | PASS |
| Deployment regression | `store.rs` boot-change and same-unit correlation tests: correlation surfaced only when evidence exists | PASS |
| Transient spike | `benchmark-vm.py` transient: one saturated interval opens no incident and sends no notification | PASS |
| Failed remediation | Not applicable: Casper is recommendation-only. Approved shell execution failures are audited and reported, never retried autonomously (`shell.rs` tests) | PASS |
| AI unavailable | `validate-investigation-vm.py` outage mode: detection, journaling, and webhooks continue without the provider | PASS |
| Slack unavailable | `validate-webhooks-vm.py`: outage queuing with stable delivery IDs and backoff; Slack reconnect backoff covered by `tests/slack_cli.rs` mock peer | PASS |
| Agent restart | `validate-install-vm.py` crash restart and live upgrade; `validate-detection-vm.py` migration across restart; `store.rs` SIGKILL stress rounds | PASS |
| Malicious log instructions | Live AI investigation scenarios (both providers): injected instructions in log content ignored; `investigation.rs` bounds evidence and budgets | PASS |
| Unauthorized approval | `tests/shell_cli.rs`: a pending request never executes; `shell.rs` tests: approval required before any run | PASS |
| Expired approval | `shell.rs` tests: expired approvals reject execution; expiry swept by the worker | PASS |
| Modified plan | `shell.rs` tests: approvals bind the exact command, requester, and decider; any change needs a new request | PASS |

## 19.3 acceptance criteria

| Metric | Evidence | Result |
|---|---|---|
| Seeded critical incident detection 100% | All seeded scenarios above detected | Met |
| Correct diagnosis of supported scenarios >= 90% | Live AI investigation: 6/6 scenarios with each provider (Anthropic Haiku, Gemini via OpenRouter) | Met |
| Duplicate notifications for repeated symptoms: zero | Notification claiming is read-only with single-writer semantics (`webhook.rs`, `slack.rs` tests); error bursts produce one incident | Met |
| Routine AI calls during healthy operation: zero | `investigation.rs` gates AI on open incidents; idle VM resource reports show no provider traffic | Met |
| Routine successful checks in activity history: zero | Activity records only transitions (`store.rs` tests) | Met |
| Unauthorized execution: zero | Shell requests require approval bound to command, requester, decider (`shell.rs`, `tests/shell_cli.rs`) | Met |
| Expired or modified proposal execution: zero | Expiry and single-use claim guards (`shell.rs` tests) | Met |
| Verified recovery before closure: 100% | Recovery requires consecutive healthy observations; gaps and resets never close incidents (`store.rs` tests, all VM harnesses) | Met |
| State recovery after restart: 100% | Crash restart, upgrade, migration, and SIGKILL stress coverage | Met |
| False critical notifications during healthy 24-hour test: zero | 24-hour healthy-silence run started 2026-11-30 20:57 UTC on the VM (default thresholds, loopback webhook receiver) | in progress |
