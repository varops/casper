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

## Application log files

Application files are opt-in. Configure at most 16 named absolute paths,
or enable bounded automatic discovery:

```yaml
application_logs:
  max_bytes_per_poll: 131072
  max_lines_per_poll: 500
  discover: false
  discovery_roots: [/var/log]
  max_discovered: 8
  sources:
    - name: worker
      path: /var/log/worker/application.log
      format: json
      timestamp: auto
    - name: proxy
      path: /var/log/proxy/error.log
      format: text
      error_pattern: '(?i)\b(error|fatal)\b'
```

Budgets are totals shared evenly across configured sources, not per-file limits.
Maximum totals are 1 MiB and 5,000 lines. Each source must receive at least 1 KiB
and one line. Collection starts at byte zero on first configuration, drains a
bounded backlog, and then follows append operations. Timestamps default to
ingestion time. Set `timestamp` to `auto`, `rfc3339`, `clf`, `syslog`, or `unix`
to parse event times. Auto recognizes ISO/RFC3339 (including Python logging's
comma milliseconds), common-log brackets, syslog, and Unix seconds/milliseconds.
Times without a zone use the host's local zone. Syslog infers this or the previous
year. Missing/unparseable times, times outside retention, and clock skew over five
minutes into the future fall back to ingestion time.
Backlogs and unterminated records produce
coverage warnings; they do not establish current application health.

Only regular files are accepted. Leaf symlinks, devices, directories, and FIFOs
are rejected. Nonblocking opens prevent FIFO substitution from hanging collection.
The configured parent directory is trusted; this is not a filesystem sandbox.
Give the daemon read access to the selected files, not arbitrary root access.

JSON Lines require a string `message` or `msg`. A string `level` or `severity` recognizes fatal/critical,
error, warn/warning, info, debug/trace. Unrecognized or missing levels remain
unknown. With timestamps enabled, JSON reads `timestamp`, `@timestamp`, `time`,
`ts`, or `t` (string or numeric Unix time). No other JSON fields are retained.
Text files keep severity unknown
unless their optional bounded regular expression matches, in which case they
appear in `logs --errors` and `logs --groups`. This is a configured heuristic,
not an automatic severity parser.

Messages use the same best-effort redaction and 2,048-character cap as journal
messages. Malformed JSON and non-UTF-8 lines become placeholders with coverage
warnings, never raw fallback messages. Partial raw records are not persisted.
The record byte limit is the smaller of 64 KiB and that source's share of the
byte budget, including the newline. Oversized records are discarded in bounded
chunks until the next newline, so one huge record cannot stall all later evidence.

Schema 5 stores device/inode, byte offset, a generation ID, and a SHA-256 digest
of the preceding 64 bytes. Positions and redacted entries commit together.
Restarts do not duplicate already consumed records. Changing a source's path,
format, error expression, or timestamp parser resets its cursor and reports a possible gap.
Removed sources lose their cursors.

On rename rotation, Casper searches at most 128 entries in the same directory
for the old inode, drains it before switching to the replacement, and reports
discarded unterminated suffixes. A missing/unreadable replacement stays
unavailable. Missing old inodes, copytruncate, and changed offset anchors report
possible gaps. This includes detectable truncate-and-regrow between polls.
There is no guarantee for overwrites that preserve the sampled anchor, inode
reuse with identical anchors, multiple rotations between polls, compressed or
moved-away rotations, or writes to an old inode after it was drained.

File entries have sources `file:<name>` and share the journal entry cap and
diagnostic retention. They are available through `logs`, `logs --errors`,
`logs --groups`, and investigation evidence tools. File traffic that evicts
journal-window evidence resets journal recovery coverage. Journal polls never
establish file error-rate coverage.

### File error-rate incidents

Records marked as errors (a matching `error_pattern`, or JSON level
fatal/critical/error) count toward a per-source incident `file:<name>`, using
`journal.error_window` and `journal.errors_per_window`. Counts are kept per
source and event second (ingestion second when no time is parsed), outside the
shared evidence table, so evidence eviction cannot hide them.
The backlog read before a
source first catches up (initial configuration, truncation, or a missing
rotated inode) is **not** counted as a burst. After catching up, records count
even when a backlog builds, so a sustained flood is still detected.

Recovery needs complete coverage for a full window followed by
`monitoring.recovery_samples` interval-separated healthy polls. Backlogs,
gaps, rotation switches, unavailable files, policy changes, and polls more than
two intervals apart restart coverage. Removing a source keeps its open incident
open. Late records outside the active window and future-dated records do not
count as current errors. Counts expire at event time, not arrival time.

### Automatic discovery

Set `application_logs.discover: true`. Casper refreshes at startup and every
`monitoring.discovery_interval`. It prefers nonempty regular `*.log` files held
open by visible processes, then files modified within the last day under
`discovery_roots` (at most eight roots, one folder level below each). A pass
inspects at most 8,192 process/directory entries. Security logs, audit/private
folders, journal duplicates, symlink entries, rotated suffixes, and configured
paths are excluded. Explicit roots/parent folders remain trusted, not sandboxed.
No extra privileges are granted.

At most `max_discovered` additional sources (default eight, maximum sixteen)
share the total byte/line budgets with configured sources. Stable `auto-` names
preserve cursors across restarts and cannot be used by configured sources.
Discovered JSON uses explicit levels; discovered text uses a bounded error-word
heuristic. Both use `timestamp: auto`. Discovery changes produce
`application_log.discovered` activity. Removing or losing a discovered source
does not resolve its open incident. Inaccessible files may be undiscoverable;
automatic discovery is not proof of complete application coverage.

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
Additional rules associate a recent kernel OOM with an explicitly OOM-failed
service/container, a failed DNS name with a matching dependency resolution
failure, and a dependency failure with a service's recent error log naming the
same exact host and a connection/resolution error. Each edge needs observations
within 60 seconds; kernel links use event time, not backlog ingestion time.
Service-log links inspect at most 32 recent error records per unit and retain
up to four evidence cursors. Missing evidence means no link.

Related records include `correlation` (rule, certainty, possible cause ID,
evidence cursors). Cross-source causes are **hypotheses**, not confirmed root
causes. A common time alone, a generic service exit, or an unrelated DNS target
does not justify grouping. Active records take priority, then kernel, network,
dependency, and service records. Associations may chain through evidence-backed
edges. Grouping never mutates status, IDs, audit history, or recovery criteria.

## Storage

Schema 3 stores service and network inventory once, alongside the latest metric sample,
instead of duplicating it in every historical sample. Status and inventory still
include current services; a failed latest collection returns `null`, not stale
services. Migration from schemas 1 and 2 preserves incident and journal data,
keeps the latest service snapshot, and removes repeated historical service lists.
Freed SQLite pages are reused; migration does not automatically shrink the
database file. Read-only commands can inspect schema-2 state without migrating it.

## Docker containers

Docker monitoring is off by default. Casper never opens the Docker socket and
should never join the `docker` group, which is equivalent to root. Instead, set
`docker.read_only_proxy_url` to a proxy that allows only container `GET` reads,
for example [docker-socket-proxy](https://github.com/Tecnativa/docker-socket-proxy)
with `CONTAINERS=1` and `POST=0`, bound to loopback:

```yaml
docker:
  read_only_proxy_url: http://127.0.0.1:2375  # HTTPS required off loopback
  timeout: 5s               # whole poll, at most 10s and below the interval
  max_containers: 64        # at most 256; more marks coverage unavailable
  max_bytes_per_poll: 1048576
  max_log_containers: 4     # failing containers whose logs are read per poll
```

Each poll lists containers, inspects each one (Docker API v1.44, Engine 25+), and
reads the last 50 log lines of up to four failing containers. Casper retains only
ID, name, image, state, health, exit code, OOM flag, restart count, and redacted
failure logs; it never keeps environment variables, labels, mounts, or commands.
The URL may not carry credentials, a path, a query, or a fragment, and redirects
and environment proxies are ignored.

A container is failing when it is `dead` or `restarting`, exited with a non-zero
code, or running with an `unhealthy` health check. A container that is running
(healthy or without a health check) or exited with code 0 counts as healthy.
`created`, `paused`, `removing`, and health `starting` are unknown. Increases in
Docker's restart count produce `container.restarted` activity and a separate
sustained-restart incident. Both use the configured sustained and recovery
sample counts. An unavailable proxy, a failed inspection, or a removed container
breaks consecutive evidence and never proves recovery. The latest container
snapshot is kept with the operational snapshot (schema 6), and investigations
can read it through the `containers` tool.
## External dependencies

At most 16 configured checks run in parallel each poll, sharing one timeout (default 3s, at most
5s, and shorter than the monitoring interval):

```yaml
dependencies:
  timeout: 3s
  checks:
    - {name: db, kind: tcp, target: 'db.internal:5432'}
    - {name: api, kind: http, target: 'https://api.example.com/health', expect_status: 200}
    - {name: github, kind: statuspage, target: 'https://www.githubstatus.com/api/v2/status.json'}
```

- `tcp` connects to `host:port`. A refused connection, a resolution failure, or a
  timeout is a failure.
- `http` sends a `GET` and expects `expect_status`, or any 2xx/3xx when unset.
  Connection errors and timeouts are failures.
- `statuspage` reads a Statuspage-style `status.indicator` (body at most 64 KiB).
  `none` is healthy; `minor`, `major`, and `critical` are failures. An unreachable
  page or an unknown indicator is unknown, not a provider failure.

Targets may not contain credentials, queries, or fragments. Redirects and
environment proxies are not followed. Results keep only name, kind, target,
outcome, latency, status code, indicator, and an error class. Each check becomes a
`dependency:<name>` incident with the usual sustained and recovery sample counts.
Unknown results, gaps, and removed checks never prove recovery.

### Passive inference

Enable `dependencies.infer: true` with network collection enabled.
`dependencies.config_paths` selects at most eight readable regular files
(128 KiB each, no leaf symlinks or special files). Endpoint inference reads TCP
listeners, established/SYN-sent connections, configured checks, recognized URL
schemes, and endpoint/server directives in those files. It does not inspect
process environments. URL credentials, paths, queries, fragments, configuration
bodies, and secret/password directives are not retained.

The latest network snapshot includes `inferred_dependencies`: endpoint, source,
and role (`local_listener`, `connection_candidate`, `configured_check`,
`config_endpoint`). Known accepted connections on listening ports are excluded.
Connection direction and service ownership remain uncertain; an endpoint is not
proof of a required dependency or its health. Default inventory cap is 64,
maximum 128. Truncation and unreadable configured files report coverage warnings.
Inference is passive: **no inferred target is automatically connected to or
requested**. Configure an explicit check to monitor a candidate.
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

`scripts/validate-application-logs-vm.py /path/to/linux/casper` exercises real
file tails across process restarts, rename rotation with undrained backlog,
copytruncate/regrowth, unavailable paths, FIFO/symlink rejection, oversized-record
draining, redaction, and grouping. It measures fresh processes at the maximum
byte budget, maximum line count, and default-interval idle with 16 sources.
The same memory gate applies to all three; the idle CPU gate is below 1%.
Fixtures remain in the printed temporary directory. Run only on the authorized
disposable Linux VM.

The harness also checks that an initial error backlog creates no incident, that
newly appended errors do, and that recovery is verified.

`scripts/validate-docker-vm.py /path/to/linux/casper` needs Docker and a
read-only `docker-socket-proxy` on `127.0.0.1:2375` that rejects `POST`. It runs
Casper as `nobody` without socket access, and checks unhealthy, non-zero-exit,
and restart-loop containers, that environment, label, and log secrets are not
retained, that a proxy outage proves no recovery, that a fixed health check
recovers while removed containers stay open, and default-interval idle use
with nine containers.

`scripts/validate-dependencies-vm.py /path/to/linux/casper` runs real TCP, HTTPS,
and status-page checks as `nobody`, confirms that an unroutable target times out
within budget, inserts and always removes one iptables REJECT rule to cause a
real connection failure and verified recovery, and measures default-interval idle
use with 16 checks.

`scripts/validate-discovery-vm.py /path/to/linux/casper` exercises automatic log
discovery and timestamps, real TCP connection inference, config redaction,
cross-source correlation through a real failed service and error journal, and
fresh-process worst-case/default-interval resource gates. Run only on the
authorized disposable Linux VM.
