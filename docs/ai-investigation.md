# AI investigation

Milestone 3 adds recommendation-only investigations using the adopted
OpenAI-compatible Chat Completions and Anthropic Messages adapters. There are
no shell, filesystem, network-probe, write, approval, or delegation tools in
this flow. Interactive execution remains a separate future capability.

## Configuration and privacy

AI is opt-in. Deterministic monitoring works without it. Configuring AI allows
incident evidence and explicit questions to be sent to the configured endpoint.
Evidence receives best-effort redaction, not a guarantee that all sensitive
content is removed. Review your provider's data policy and the host's logs
before enabling this on a production machine.

```yaml
ai:
  provider: openai-compatible
  model: your-tool-capable-model
  base_url: https://api.openai.com/v1
  api_key: ${CASPER_API_KEY}
  budgets:
    timeout: 60s
    model_calls: 4
    tool_calls: 8
    tokens: 32000
    output_tokens: 2048
    attempts: 5
```

Anthropic uses `provider: anthropic` and defaults to
`https://api.anthropic.com` (do not append `/v1`).
OpenAI-compatible bases include the API prefix, normally `/v1`.
An explicit model is required. Anthropic requires a key; OpenAI-compatible
local servers can omit it. HTTPS is required except HTTP on loopback.
URL credentials, query strings, and fragments are rejected. No model catalogue,
provider fallback, OAuth, or other external calls happen during configuration.
Compatibility with real endpoints still needs user-configured live testing.

Credentials are not stored in investigation rows or printed in failures.
Provider error bodies, which may echo input, are replaced with safe summaries.
Known credential shapes and the configured literal key are redacted from
questions, retained evidence, and structured output before storage/serialization.
State stays private to the invoking identity, with a 0700 directory and 0600
files. Run all commands as the same identity as monitoring.

## Commands

```sh
casper --config /etc/casper/config.yaml ask "Why did the service restart?"
casper investigate inc_ID
casper ask "Review recent errors" --queue
casper investigations
casper investigations inv_ID
casper retry-investigations --limit 1
```

`ask` and `investigate` persist a job, then try it immediately unless `--queue`
is set or another investigation owns the state-directory lock. `investigate`
accepts a retained incident ID, not a service name. `--json` emits machine-readable
output. A command that successfully persists an investigation exits successfully
even if its returned status is `queued` or `failed`; inspect that status.
Questions must contain 1–4096 bytes. Unknown incident IDs are rejected.

`start` queues each new/reopened incident in the same transaction as detection.
Repeated observations of an open incident do not create duplicate jobs. Explicit
questions always create separate jobs. Recovery remains entirely deterministic:
an AI diagnosis cannot close or change an incident.

## Evidence and diagnoses

Eight typed tools read only retained SQLite data:

| Tool | Evidence |
| --- | --- |
| `snapshot` | Latest metrics, timestamp, coverage warnings |
| `inventory` | Last host discovery, bounded process names/PIDs |
| `incident` | Retained incident and its lifecycle/evidence, exact `id` required |
| `metrics` | Historical compact samples, newest first |
| `history` | Significant operational transitions |
| `logs` | Retained redacted journal entries |
| `services` | Latest services, optional exact `unit` filter |
| `network` | Latest retained network snapshot |

Arguments deny unknown fields. `limit` defaults to 16 and is capped at 32.
IDs/unit names are capped at 256 bytes. Each tool result is capped at 16 KiB;
larger evidence returns an explicit truncation envelope with no data, not
silently cut JSON. Request a narrower read or smaller limit. Evidence can be
stale or missing. This milestone does not execute fresh probes during inference.

The compiled-in Casper by VarOps persona requests structured JSON separating
facts, hypotheses (low/medium/high confidence), uncertainty, and recommendations.
Facts require references to successful evidence reads; hypotheses cannot cite
nonexistent reads. The result retains the exact redacted evidence envelopes,
tool names/arguments, and IDs used, plus provider/model, reported usage, and
budget accounting. Invalid JSON, missing fields, invalid references, and
truncated replies fail rather than becoming fabricated fallback diagnoses.
Reference validation checks provenance, not semantic truth or root-cause accuracy.
Logs, questions, and model output never authorize mutation.

## Budgets and scheduling

Budgets apply to each attempt. Defaults are 60 seconds, 4 model requests,
8 tool calls, 32,000 admitted tokens, and 2,048 output tokens per request.
Configuration ceilings are 300 seconds, 8 model requests, 32 tool calls,
128,000 admitted tokens, 8,192 output tokens, and 10 attempts.

Before each model request, admission conservatively reserves one token per
serialized input byte plus the entire requested output cap. The larger of this
reservation and reported total usage is charged. This works even when a
compatible server omits usage, but it is not model-specific tokenization or a
billing guarantee for a server that ignores caps. Reported overages stop the run.
Opaque reasoning is counted in serialized input. The adapter's implicit replay
retry is disabled, so it cannot make an unbudgeted second model request.
Provider replies over 64 KiB are rejected after receipt; provider transports
still rely on the endpoint respecting output caps while streaming.

One investigation at a time runs per state directory, across the daemon and
CLI processes. Monitoring uses a separate thread and lock. The worker creates
its async runtime and provider client only when work exists. Healthy monitoring
makes no model calls and produces no successful-check activity.
Shutdown cancels in-flight inference. An interrupted attempt retains a lease
until its timeout plus 10 seconds, then becomes eligible for retry.

Transport failures, timeouts, temporary overload, and retryable HTTP failures
leave the job queued. Retry delay starts at 60 seconds, doubles to a one-hour
ceiling, and honors longer provider `Retry-After` values up to one day.
The default attempt ceiling is five. Authentication, quota/billing, invalid
requests, invalid diagnoses, and exhausted budgets fail without automatic retry.
Each retry rereads evidence and starts a new bounded attempt. The daemon checks
the queue every five seconds. Without a daemon, use `retry-investigations`;
it only processes jobs whose delay/lease has expired.

The queue holds at most 1,000 rows. Enqueueing can prune older terminal rows
outside the newest 500 rows; pending jobs are never evicted. A full queue
rejects explicit requests and records `investigation.skipped` for automatic
requests without blocking incident detection. Terminal result retention is
count-based, separate from diagnostic sample/journal retention.

## Validation

Mock HTTP contracts exercise both adapters through the real CLI, including
streamed tool calls and evidence replay. Unit tests cover budgets, redaction,
invalid references/tools, queue limits, leases, restart retries, and timeouts.
Linux CLI tests verify healthy silence and continued polling/shutdown during
a slow provider. Run the disposable VM harness with:

```sh
python3 scripts/validate-investigation-vm.py /path/to/linux/casper
```

It uses only a loopback mock, creates isolated temporary state, verifies automatic
incident/outage/restart behavior, and measures fresh-process idle resources
with AI disabled and configured. Resource checks retain default 30-second polling
with real host, systemd, and network discovery; journal collection is disabled
to avoid unrelated host errors during the healthy scenario.
The full PRD incident accuracy benchmark and 24-hour healthy run remain pending.
