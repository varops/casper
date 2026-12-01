# Status dashboard

Casper can serve a minimal read-only status page next to monitoring. It is a
status page, not a metrics platform: latest vitals, incidents, and recent
significant activity, rendered server-side with no JavaScript and no external
assets. The page refreshes itself every 30 seconds.

## Configuration

```yaml
dashboard:
  enabled: true
  listen: 127.0.0.1:7676      # loopback by default
  token: ${CASPER_DASHBOARD_TOKEN}   # optional on loopback
```

The dashboard is off by default. The default bind is loopback only, reachable
from the host itself or through your own SSH forwarding:

```sh
ssh -L 7676:127.0.0.1:7676 server.example.com
```

Binding a non-loopback address is an explicit operator choice and requires a
bearer token (16–256 bytes). When a token is configured, every request must
send `Authorization: Bearer <token>`; tokens are compared in constant time.

## What it serves

| Path | Content |
| --- | --- |
| `GET /` | HTML status page: health banner, vitals, coverage warnings, incidents, recent activity |
| `GET /api/status` | JSON: `healthy`, host, active incident count, latest sample |
| `GET /api/incidents` | JSON: incident list as shown by `casper incidents` |
| `GET /api/activity` | JSON: last ten significant transitions |

The dashboard is strictly read-only. Only `GET` and `HEAD` are answered;
everything else is refused. It exposes no log bodies, no investigation
diagnoses, and no mutation — it shows the same evidence the read-only CLI
commands show, read from the same private SQLite state. Requests are bounded
(8 KiB headers, 5-second timeouts, at most 8 concurrent connections).

A bind failure never blocks monitoring: the daemon logs a warning and
continues without the dashboard. The page derives its health banner from the
same rules as `casper status`: fresh sample, no active incidents, complete
coverage.

## Validation

Unit tests cover token comparison, HTML escaping, request bounds, and the
empty-state page. Linux CLI tests run the real daemon and verify the healthy
banner, JSON endpoints, token enforcement, read-only method policy, and that
a new incident appears without a restart. The disposable-VM harness measures
idle resources with the dashboard enabled:

```sh
python3 scripts/validate-dashboard-vm.py /path/to/linux/casper
```
