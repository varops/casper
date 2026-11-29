# Operational collectors

Casper polls systemd services and the local journal on every monitoring interval.
Both collectors are enabled by default. Disable them explicitly when running in
a container without host systemd or journal access:

```yaml
services:
  enabled: false
journal:
  enabled: false
```

## systemd

`systemctl list-units` discovers loaded service units (including inactive and
failed units). `systemctl show` reads the result, exit status, main PID,
unit-file state, and automatic restart count of every unit that is not inactive.
Inactive units are not queried, which keeps idle CPU low (each property read is
a D-Bus round trip); their detail fields are `null`. systemd reports an
unsuccessful result as `failed`, not `inactive`, so they count as healthy. This is not an inventory of every
installed unit file. Casper does not start, stop, or modify services.

Failed units and failed automatic-restart states follow the configured sustained
and recovery sample counts. Only a loaded active/inactive unit with a successful
result establishes recovery. An inactive successful oneshot service is normal;
missing, transitional, or unavailable observations never resolve an incident.
Automatic restart counter increases produce `service.restarted` activity, with
persisted baselines scoped to the host boot. Manual restarts are not counted by
systemd's `NRestarts` property.

Commands have a five-second deadline each, a 1 MiB stdout cap, and a 16 KiB stderr
cap. Service inventory defaults to 256 units. Exceeding a cap marks service
coverage unavailable rather than silently omitting units.

## journald

The first poll reads the preceding five minutes. Later polls resume after the
SQLite cursor. All priorities advance the cursor; `logs --errors` selects
priorities 0–3, not arbitrary keyword matches.

```sh
casper logs --errors --limit 100
casper logs --groups
```

Each poll consumes at most 500 complete records and 1 MiB of command output.
A backlog resumes at the last consumed cursor on the next poll. An individual
record larger than the output cap marks coverage unavailable. Journal entries
and the consumed cursor commit together. Retention shares
`storage.diagnostic_retention`; `journal.max_entries` defaults to 10,000.

An invalid or vacuumed cursor triggers replay from the last consumed timestamp.
Cursor uniqueness deduplicates retained entries. `journal.cursor_reset` activity
reports a possible evidence gap, since already-vacuumed records cannot be
recovered. Empty reads preserve the cursor.

Journal access generally requires membership in `systemd-journal` or `adm`.
Missing permissions, command failures, and undrained backlogs appear in sample
warnings. `health` returns nonzero for incomplete configured coverage.

Messages are limited to 2,048 characters **after** basic credential redaction.
Labels such as password/token/API key, bearer/basic authorization, common token
shapes, credentialed URLs, and private-key blocks are masked. Other journal
fields, environment variables, and command lines are not retained. This is
best-effort masking, not a guarantee that arbitrary secrets or personal data can
be recognized. Disable journal ingestion for logs that require stronger controls.
Error groups combine the source unit and normalized redacted text, replacing
decimal numbers and hexadecimal addresses. Groups/counts are evidence, not
automatic frequency incidents or cross-source correlation.

## Disposable-VM validation

`scripts/validate-operational-vm.py /path/to/linux/casper` requires root on an
explicitly authorized disposable VM with systemd, Python 3, `logger`,
`systemd-cat`, and GNU `time`. It creates and removes one uniquely named service,
tests failure/recovery/reopening, automatic restarts, journal cursor recovery and
permissions, and samples default-interval resources while draining a >1 MiB
backlog (reported) and while idle (must stay under 1% CPU and 50 MB RSS).
Test state remains in the printed temporary directory. Never run this harness
on a production machine.

Docker and network discovery, application-file rotation, frequency incidents,
and symptom correlation remain later milestone-2 work.
