# Approval-gated shell execution

Casper can run operator-requested shell commands, but only through an
explicit approval flow. It is off by default:

```yaml
shell:
  enabled: true
  timeout: 60s            # per request; at most 300s
  max_output: 65536       # captured stdout+stderr cap; at most 1 MiB
  approval_expiry: 30m    # requests and approvals die after this
  max_pending: 16         # open (pending or approved) requests
```

## The contract

- **Immutable requests.** `casper run <command>` (or `run <command>` in
  Slack) records the exact command line with the requesting identity. The
  record never changes afterwards; a changed plan is a new request.
- **Explicit, expiring approval.** `casper approve <id>` or
  `approve <id>` binds the decision to the stored command and the deciding
  identity. Pending and approved requests expire after `approval_expiry`;
  expiry is re-checked at decision time and again at execution time, so a
  stale approval can never fire.
- **Single execution.** Claiming an approval moves it to running; it can
  never execute twice. Execution runs as the daemon's own unprivileged
  identity with a scrubbed environment (PATH and LANG only), its own
  process group, the configured timeout (the whole tree is killed), and
  bounded captured output.
- **Policy exclusions, validated outside any model.** Destructive operations
  (`rm`, `mkfs`, `dd`, `shred`), authentication changes (`passwd`,
  `useradd`, `/etc/passwd`, `/etc/shadow`, `authorized_keys`, …), firewall
  or security-control changes (`iptables`, `nft`, `ufw`, `setenforce`),
  reboots, persistence (`crontab`), piping into interpreters
  (`curl … | sh`), and unit stop/disable/mask are refused at request time
  with "run it manually". `systemctl` is limited to status and
  start/restart/reload-style remediation verbs. This is a heuristic
  deny-list; the approval requirement is the real control.
- **Audit.** Every step (`shell.requested`, `shell.approved`,
  `shell.rejected`, `shell.started`, `shell.completed`, `shell.failed`,
  `shell.timeout`, `shell.expired`)
  lands in the activity log with identities, and the full record —
  command, decider, timestamps, exit code, captured output — persists in
  the `shell_requests` table.

## CLI

```sh
casper run uptime                 # → req_… (pending)
casper run --incident inc_ID systemctl restart worker.service
casper approvals                  # open requests
casper approvals --all            # full audit trail
casper approve req_…              # executes once, shortly
casper reject req_…
```

## Slack

Authorized users get the same flow in chat: `run <command>` creates a
request and posts it to the channel (opening a thread), `approve <id>` /
`reject <id>` decide it, `requests` lists open ones, and the outcome
arrives as a threaded reply. Unauthorized users are ignored as always.
When `run` is sent inside an incident's Slack thread, the request and all
execution updates stay in that incident's thread and appear on its
[dashboard timeline](dashboard.md). The CLI's `--incident` flag provides
the same association; the incident must already exist.

## Failure semantics

After a daemon restart, `running` requests are never blindly replayed:
they were claimed and their outcome is unknown, so they stay in `running`
in the audit trail. New work requires new approvals. Execution failure or
timeout stops there, is reported, and never retries by itself.
Successful execution reports the command and exit code. It does not claim
the incident is fixed; recovery still requires observed healthy samples.

## Validation

Unit tests cover the policy exclusions, the approval binding (identity,
expiry, single use, no double decision), open-request bounds, and executor
behavior (output capture, truncation, timeout tree-kill, environment
scrubbing). The Linux CLI test drives the real daemon and CLI: pending
requests never execute, approvals execute exactly once with captured
output, timeouts kill process trees, policy refusals create no request,
and rejections stick.
