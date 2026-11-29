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
Sources distinguish trusted kernel transport, systemd service units, bounded
syslog identifiers, and otherwise `host`. Error groups combine that source and
normalized redacted text, replacing decimal numbers and hexadecimal addresses.
Old schema-2 records keep their original groups; their source is the retained
unit or `host`, since their transport was not retained.

## Kernel events and error frequency

Kernel-transport messages with known OOM, block I/O failure, filesystem
error/corruption/read-only remount, or hardware-error signatures create one
incident per category (`kernel:oom`, `kernel:disk_io`, `kernel:filesystem`,
`kernel:hardware`). A user-space message or syslog tag named `kernel` does not
establish kernel origin. Detection is signature-based, not a complete kernel
fault parser. Kernel incidents remain `needs_review`: log silence cannot prove
that the underlying fault recovered. There is no manual resolution command yet.

Priorities 0–3 also count toward per-source rolling error-rate incidents.
Defaults are ten errors in five minutes:

```yaml
journal:
  error_window: 5m
  errors_per_window: 10
```

Counts combine different message groups from the same source. Independent
records crossing the count threshold establish failure immediately, without
waiting for sustained metric samples. Counts use journal timestamps in
`(now - window, now]`. Recovery requires a complete observed window plus
`monitoring.recovery_samples` interval-separated polls below the count threshold.
Collection failures, disabling ingestion, cursor resets, undrained backlogs,
entry eviction within the active window, and policy changes break recovery
evidence. Missing records may undercount errors but never prove recovery.
Repeated polls do not manufacture recovery. Reopening reuses the incident ID.

## Network

`/proc/net/dev` and `/sys/class/net` provide interface flags, carrier state, and
receive/transmit error counters. An administratively enabled interface without
carrier establishes link failure; administratively disabled interfaces remain
unknown, not failed or recovered. Error incidents require consecutive positive
counter deltas, scoped to a boot and continuous samples. Counter resets and
missing observations break evidence. State and sample limits prevent silent
partial inventories.

`/proc/net/tcp{,6}` lists TCP listeners; `/proc/net/udp{,6}` lists unconnected UDP
bindings (not a claim that UDP applications are healthy). Addresses are scoped
to Casper's network namespace. There is no process-owner mapping or automatic
incident for a disappeared port yet. Defaults cap inventory at 256 interfaces
and 1,024 listening endpoints, with a 128 KiB cap per diagnostic file.

Optional `network.dns_names` (at most eight names) use `getent ahosts` through
the host's NSS resolver, which includes hosts-file resolution. No external
names are probed by default. Each name has a `network.dns_timeout` deadline
(default two seconds, maximum five). Missing results and timeouts establish
name-resolution failure; missing tools or unreadable output remain unknown.
DNS and interface failures use the usual sustained/recovery sample counts.
Removing a probe never proves recovery of its existing incident.

## Symptom association

`incidents` groups a service failure and journal error-rate incident from the
same exact systemd unit when their latest observations are within 60 seconds.
One primary includes `related_incidents`. An active symptom takes precedence
over a resolved one, then service failure takes precedence over log frequency.
Status counts active primary incidents. Individual IDs and audit transitions
remain intact, and `incident <id>` still retrieves the individual record.
This is conservative association, not a root-cause claim or a permanent merge;
kernel, DNS, and cross-service correlation remain future work.

## Storage

Schema 3 stores service and network inventory once, alongside the latest metric sample,
instead of duplicating it in every historical sample. Status and inventory still
include current services; a failed latest collection returns `null`, not stale
services. Migration from schemas 1 and 2 preserves incident and journal data,
keeps the latest service snapshot, and removes repeated historical service lists.
Freed SQLite pages are reused; migration does not automatically shrink the
database file. Read-only commands can inspect schema-2 state without migrating it.

## Disposable-VM validation

`scripts/validate-operational-vm.py /path/to/linux/casper` requires root on an
explicitly authorized disposable VM with systemd, Python 3, `logger`,
`systemd-cat`, and GNU `time`. It creates and removes one uniquely named service,
tests failure/recovery/reopening, automatic restarts, journal cursor recovery and
permissions, and samples default-interval resources while draining a >1 MiB
backlog (reported) and while idle (must stay under 1% CPU and 50 MB RSS).
Test state remains in the printed temporary directory. Never run this harness
on a production machine.

`scripts/validate-detection-vm.py /path/to/linux/casper` additionally induces a
real cgroup OOM in one transient unit capped at 32 MiB (swap disabled), exercises
journal bursts/recovery/reopening, a disposable veth link pair, a loopback TCP
listener, and host resolver probes, migrates 10,000 full schema-2 samples, and
measures a fresh default-interval monitor against the same idle resource gates.
It requires the same disposable-root environment, `systemd-run`, `getent`, and `ip`. Never run
either harness on a production machine.

Docker discovery, application-file rotation, dependencies, and broader symptom
correlation remain later milestone-2 work.
