# Status dashboard

Casper serves an internal, read-only status page next to monitoring. It uses
bundled [Oat](https://oat.ink) CSS, rendered server-side with no JavaScript,
CDN, or public control plane. Desktop and mobile layouts show a health
banner, monitored components, actual observation history, CPU and memory
charts, vitals, and active and past incidents.

The overview refreshes every 30 seconds by default. **Pause refresh** stops it
for that visit (`/?refresh=off`). Incident details never refresh
automatically, so the page does not interrupt reading; **Refresh now**
fetches new updates.

## Settings

**Settings** (`/settings`) holds display preferences for the browser you
use. Changing one affects nobody else:

| Setting | Options | Default |
| --- | --- | --- |
| Theme | System, Light, Dark | System |
| Auto-refresh | Off, 30s, 1 min, 5 min (overview only) | 30s |
| Clock | 24-hour, 12-hour (always UTC) | 24-hour |

The sun and moon button in the header switches between light and dark from
any page. System follows the operating system through CSS, so it also switches
when the operating system does.

Each option is a plain link such as `/settings?theme=dark`. The dashboard
answers with a `303` redirect and a `casper_prefs` cookie
(`Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly`); no JavaScript is
involved. Unknown or edited cookie values fall back to the defaults field by
field. The optional `back` parameter only returns to `/`, `/settings` or an
incident page, so it cannot redirect elsewhere. If the browser refuses the
cookie, the settings page says so instead of reporting it saved. The cookie
has no `Secure` flag because the dashboard serves plain HTTP on loopback.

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
This includes CSS, incident details, and APIs. A normal browser does not
automatically add bearer headers; use your internal authenticated proxy or
browser setup. Keep the dashboard private, not exposed as a public status page.

## What it serves

| Path | Content |
| --- | --- |
| `GET /` | HTML status overview, charts, history, and incident links |
| `GET /incidents/<id>` | Incident details and chronological agent timeline |
| `GET /settings` | Display preferences; option links set the preference cookie |
| `GET /api/status` | JSON: `healthy`, host, active incident count, latest sample with memory and disk sizes in bytes |
| `GET /api/history` | JSON: five-minute peaks of the last 24 hours per metric, `null` where evidence is missing |
| `GET /api/incidents` | JSON: incident list as shown by `casper incidents` |
| `GET /api/incidents/<id>` | Incident summary, semantic updates, and `older_before` cursor |
| `GET /api/activity` | JSON: last ten significant transitions |
| `GET /assets/oat.min.css`, `/assets/status.css` | Locally embedded styles |

The dashboard is strictly read-only. Only `GET` and `HEAD` are answered;
everything else is refused. It exposes no raw log bodies, full tool evidence,
or mutation; the preference cookie is the only thing it writes, and only to
the viewer's browser. Incident timelines include best-effort redacted AI diagnoses,
which may contain sensitive observations; restrict access accordingly.
Responses are private/no-store, noindex, and protected by a restrictive
Content Security Policy. Requests are bounded
(8 KiB headers, 5-second timeouts, at most 8 concurrent connections).

A bind failure never blocks monitoring: the daemon logs a warning and
continues without the dashboard. The page derives its health banner from the
same rules as `casper status`: fresh sample, no active incidents, complete
coverage.

## Observation history

The last 24 hours use retained samples, not fabricated uptime. Each bar
represents a half-hour: green means complete below-threshold observations,
orange means a threshold was observed, and gray means missing or partial
coverage. A threshold observation is not itself a sustained incident.
Charts use five-minute peaks and leave gaps where evidence is missing.
Reads are bounded to 10,000 retained samples; faster polling or shorter
retention may leave part of the window gray. Missing, stale, future-dated,
or incomplete current evidence cannot produce an operational banner. If the
state database exists but cannot be read, the banner says so instead of
reporting that no data exists yet.

## Agent timeline

Click an incident to see timestamped updates, oldest first in UTC:
detection or reopening, investigation queued and started, analysis with
facts, possible causes and confidence, uncertainty, and recommended remedy.
The timeline and Slack use the same stored events and wording.

Approved commands associated with the incident add request, approval,
execution, and outcome updates. A zero exit code says **command completed**,
not **incident fixed**. **Recovery verified** appears only when configured
healthy observations establish recovery. Failed investigations or commands
never invent a remedy or recovery.

Each page contains up to 100 retained updates. **Older updates** uses
`?before=<activity-id>`; the API accepts the same cursor. Completed diagnoses
remain in the activity timeline even if the investigation job is pruned.
History still follows configured retention limits.

## Validation

Tests cover authentication including assets and details, true HEAD behavior,
settings cookies and redirect targets, escaping, stale and incomplete health, missing history, chart gaps,
chronological pagination, and command completion versus verified recovery.
Linux CLI tests drive the real daemon; a mock AI and Slack integration checks
that stored timeline sections and incident-thread updates agree in both Slack
modes. The disposable-VM harness measures
idle resources with the dashboard enabled:

```sh
python3 scripts/validate-dashboard-vm.py /path/to/linux/casper
```
