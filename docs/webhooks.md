# Webhooks

Casper can POST versioned JSON events to an HTTPS endpoint you operate.
Delivery is at-least-once: events persist in the private SQLite state before
first delivery, survive restarts, and retry with exponential backoff. Healthy
monitoring sends nothing and keeps no HTTP client around; the delivery thread
only exists while monitoring runs with a webhook configured.

## Configuration

```yaml
webhook:
  url: https://example.com/casper-events
  secret: ${CASPER_WEBHOOK_SECRET}
  timeout: 5s            # connect and total, at most 10s
  retry_interval: 30s    # first retry delay; doubles to a one-hour ceiling
  max_pending: 1024      # undelivered events kept before claiming pauses
```

The URL must be HTTPS (HTTP is accepted only on loopback for development)
with no credentials, query string, or fragment. The secret is required,
16–256 bytes, and is never printed or sent; keep it in
`/etc/casper/casper.env`. An undeliverable webhook never blocks monitoring,
incident detection, or investigations. If the pending queue fills, claiming
pauses and resumes when deliveries free capacity; nothing already queued is
evicted.

## Events

Only significant transitions become events: `incident.detected`,
`incident.reopened`, `incident.resolved`, `service.restarted`,
`container.restarted`, and terminal `investigation.completed` /
`investigation.failed`. Internal bookkeeping (inventory refreshes, journal
cursor resets) never leaves the host.

```json
{
  "version": 1,
  "id": "evt_9f0c2c1f6f6a4f2f9b6d0f0d2f2a1c3e",
  "type": "incident.detected",
  "timestamp": 1733000000,
  "host": "casper-lon1",
  "incident_id": "inc_0aa1b2c3d4e5f60718293a4b5c6d7e8f",
  "details": { "metric": "memory", "value_percent": 97.2, "...": "..." }
}
```

`details` carries the same structured evidence the CLI shows for the
transition; `incident_id` and `host` are present when known. Incident
evidence is deterministic collector output, not raw logs. Investigation
events carry the investigation ID and final status only; read the diagnosis
with `casper investigations <id>`.

## Verification

Every delivery includes:

| Header | Meaning |
| --- | --- |
| `X-Casper-Event` | Event type, e.g. `incident.detected` |
| `X-Casper-Delivery` | Stable event ID; deduplicate on this |
| `X-Casper-Timestamp` | Unix seconds when the attempt was sent |
| `X-Casper-Signature` | `sha256=<hex HMAC-SHA256(secret, "{timestamp}.{body}")>` |

Verify the signature over the exact raw request body and reject stale
timestamps. The receiver must deduplicate on `X-Casper-Delivery`: the same ID
is reused across every retry of one event. Redirects are not followed.
Any 2xx status acknowledges delivery; other statuses, transport, TLS, and
timeout failures are retried after `retry_interval` doubling to one hour.
After eight failed attempts the event dead-letters with its last error and is
kept for inspection.

## Operations

```sh
casper webhooks                  # recent queue rows: status, attempts, last error
casper webhooks --retry-failed   # requeue dead-lettered events
```

The same endpoint outage behavior applies on restart: pending events are
claimed from the persisted queue and delivered when the receiver recovers.
Queue rows share the daemon's private state directory (0700/0600); event
payloads are not additionally redacted beyond the evidence redaction already
applied at collection time, so treat the endpoint as part of your trust
boundary.

## Validation

Unit tests cover claiming, cursor advancement, capacity, backoff, and
dead-lettering. Linux CLI tests run a loopback receiver through the real CLI
and verify the signature, delivery-ID stability across retries, requeueing,
and queue output. Run the disposable VM harness with:

```sh
python3 scripts/validate-webhooks-vm.py /path/to/linux/casper
```

It restarts the daemon mid-outage to prove at-least-once delivery across a
restart and measures idle resources with a webhook configured.
