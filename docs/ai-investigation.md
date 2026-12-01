# AI investigation

Casper provides recommendation-only investigations using the
OpenAI-compatible Chat Completions and Anthropic Messages adapters. There are
no model-accessible shell, arbitrary filesystem, mutation, approval, or
delegation tools in this flow. Bounded read-only probes are available.
Operator-requested [shell execution](shell.md) is a separate approval-gated
capability, never a tool available to investigations.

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
    timeout: 120s
    model_calls: 4
    tool_calls: 8
    tokens: 64000
    output_tokens: 8192
    attempts: 5
```

Anthropic uses `provider: anthropic` and defaults to
`https://api.anthropic.com` (do not append `/v1`).
OpenAI-compatible bases include the API prefix, normally `/v1`.
An explicit model is required. Anthropic requires a key; OpenAI-compatible
local servers can omit it. HTTPS is required except HTTP on loopback.
URL credentials, query strings, and fragments are rejected. No model catalogue,
provider fallback, OAuth, or other external calls happen during configuration.
Both adapters are validated live: OpenRouter (`https://openrouter.ai/api/v1`)
as an OpenAI-compatible endpoint with `google/gemini-4-neon`, and Anthropic with
`claude-haiku-5-5`.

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

Ten typed tools read retained SQLite data:

| Tool | Evidence |
| --- | --- |
| `snapshot` | Latest metrics, timestamp, coverage warnings |
| `inventory` | Last host discovery, bounded process names/PIDs |
| `incident` | Retained incident, lifecycle/evidence and association group, exact `id` required |
| `metrics` | Historical compact samples, newest first |
| `history` | Significant operational transitions |
| `logs` | Retained redacted journal entries |
| `services` | Latest services, optional exact `unit` filter |
| `network` | Latest retained network snapshot |
| `containers` | Latest Docker proxy snapshot, optional exact `id` filter |
| `dependencies` | Configured checks and passive inferred endpoints |

Five additional tools read current state: `probe_host`, `probe_services`,
`probe_network`, `probe_containers`, and `probe_dependencies`. These use the
same bounded collectors and configuration as monitoring, not model-supplied
commands or destinations. Disabled collectors report unavailable coverage.
Host CPU sampling takes about one second. Network probes include only
operator-configured DNS names; dependency probes check only configured targets.
Passive inferred endpoints are never automatically probed. Probes carry a
fresh observation time and do not write samples or change incident status.

Arguments deny unknown fields. `limit` defaults to 16 and is capped at 32.
Service reads list failed units first, then units of unknown state, and report
`total` and `failed` counts, so a limited read never hides a failure.
When a reply requests more tools than the remaining tool-call budget, Casper
runs those that fit and answers the rest with a "not run" result; the model
then has to answer from the evidence it already read.
IDs/unit names are capped at 256 bytes. Each tool result is capped at 16 KiB;
larger evidence returns an explicit truncation envelope with no data, not
silently cut JSON. Request a narrower read or smaller limit. Evidence can be
stale or missing. Live reads also remain subject to coverage limits and
investigation deadlines; a successful probe does not establish recovery.

The compiled-in Casper by VarOps persona requests structured JSON separating
facts, hypotheses (low/medium/high confidence), uncertainty, and recommendations.
Facts require references to successful evidence reads; hypotheses cannot cite
nonexistent reads. Each successful read carries a short `evidence_id`
(`ev-1`, `ev-2`, …) to cite; provider call IDs are also accepted. Some APIs
(Gemini through OpenRouter) never show the model its call IDs, and models
garble long ones. Diagnosis JSON wrapped in a Markdown fence or a sentence is
extracted, and a single string is accepted where a list is expected; every
field is still validated, and failures name the invalid field or reference. The result retains the exact redacted evidence envelopes,
tool names/arguments, and IDs used, plus provider/model, reported usage, and
budget accounting. Invalid JSON, missing fields, invalid references, and
truncated replies fail rather than becoming fabricated fallback diagnoses.
Reference validation checks provenance, not semantic truth or root-cause accuracy.
Logs, questions, and model output never authorize mutation.

## Budgets and scheduling

Budgets apply to each attempt. Defaults are 120 seconds, 4 model requests,
8 tool calls, 64,000 admitted tokens, and 8,192 output tokens per request.
Reasoning models count hidden reasoning as output, so lower output caps can
truncate their final diagnosis.
Configuration ceilings are 300 seconds, 8 model requests, 32 tool calls,
128,000 admitted tokens, 8,192 output tokens, and 10 attempts.

Before each model request, admission reserves one token per three serialized
input bytes (common tokenizers average 3.5–4 bytes per token for JSON and
English) plus the entire requested output cap. The larger of this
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
incident/outage/restart behavior and fresh read-only host probes without changing
retained monitoring state, and measures fresh-process idle resources
with AI disabled and configured. Resource checks retain default 30-second polling
with real host, systemd, and network discovery; journal collection is disabled
to avoid unrelated host errors during the healthy scenario.
Live validation on the disposable VM used default budgets and three scenarios
per model: `ask` about host health (live and retained evidence), an automatic
investigation of a deliberate 0% memory-threshold incident, and `ask` about
failing services with one failed unit late in 176. All six completed.

| Model | Scenario | Reads | Model calls | Tokens (in / out) | Seconds |
| --- | --- | --- | --- | --- | --- |
| `claude-haiku-5-5` | Host health | 6 | 2 | 8,787 / 2,182 | 12 |
| `claude-haiku-5-5` | Incident | 4 | 3 | 12,241 / 1,525 | n/a (daemon) |
| `claude-haiku-5-5` | Failed unit | 1 | 2 | 7,379 / 1,061 | 6 |
| `google/gemini-4-neon` | Host health | 8 | 3 | 9,285 / 4,627 | 49 |
| `google/gemini-4-neon` | Incident | 7 | 4 | 14,495 / 3,735 | n/a (daemon) |
| `google/gemini-4-neon` | Failed unit | 2 | 3 | 7,518 / 1,211 | 22 |

Both models identified the 0% threshold as the incident cause, left the
incident open, and named the failed unit. Live runs exposed six defects, all
fixed: an over-budget batch of tool calls failed the whole attempt; the
1-token-per-byte estimate and 2,048-token output cap failed reasoning models;
Gemini could not see call IDs to cite; service reads hid failures past the
first 16 units by name; Haiku wrote one-item lists as strings; and Haiku merged
two long call IDs into one reference.
These six live runs validate the tested cases, not a general diagnosis-accuracy
rate. See the [validation report](benchmark.md) for scenario coverage and
healthy-run evidence.
