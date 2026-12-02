# Slack notifications and conversations

Casper posts curated events to one Slack channel and threads updates per
incident. That needs only a bot token (`xoxb-`, `chat:write` scope) and a
channel the bot has been invited to:

```yaml
slack:
  enabled: true
  bot_token: ${SLACK_BOT_TOKEN}
  channel: C012345678          # channel ID preferred; #name also accepted
```

To also talk to Casper from Slack, add an app-level token (`xapp-`,
`connections:write` scope) and the users allowed to give commands. Casper
then connects over Socket Mode, which needs no public URL on the host. The
app needs Socket Mode enabled and subscriptions to the `message.channels` /
`app_mention` bot events. `authorized_users` requires `app_token`.

```yaml
slack:
  enabled: true
  bot_token: ${SLACK_BOT_TOKEN}
  channel: C012345678
  app_token: ${SLACK_APP_TOKEN}
  authorized_users: [U012345678]
```

Keep the tokens in `/etc/casper/casper.env` (installed `0600 root:root`),
never in the config file itself.

## What it does

- **Notifications.** Curated operational transitions
  (incidents detected/reopened/resolved, service and container restarts) are
  posted to the channel. A detected incident opens a thread; its resolution
  and reopenings arrive as replies in that thread. When AI is configured,
  queued and started investigations announce their progress, then
  completed investigations post the analysis and recommended remedy in the
  incident's thread, with observed facts, possible causes and confidence,
  and uncertainty kept separate. Remedies are recommendations, not executed
  fixes; incident recovery still requires healthy observations. Failed
  investigations report that analysis is unavailable, without inventing a
  remedy. Terminal investigations are announced once. Internal bookkeeping
  activity never leaves the host.
  The internal [dashboard incident timeline](dashboard.md) uses the same
  persisted lifecycle updates and diagnosis sections. Associated approved
  commands announce approval, execution, and outcome in the incident thread;
  command completion is never a claim of verified recovery.
- **Conversations** (with `app_token`). Authorized users (Slack user IDs in
  `authorized_users`) can mention or message the bot:

  | Command | Effect |
  | --- | --- |
  | `status` | Vitals, active incident count, coverage warnings |
  | `incidents` | Active incidents |
  | `incident <id>` | One incident's status and summary |
  | `history [n]` | Recent significant activity (n ≤ 20) |
  | `job <id>` | Investigation status and result |
  | `investigate <incident-id>` | Enqueue a bounded AI investigation |
  | `ask <question>` | Enqueue a bounded AI question |
  | `run <command>` | Create an approval-gated shell request |
  | `approve <id>` / `reject <id>` | Decide a pending shell request |
  | `requests` | List open shell requests |

  `run` requires [shell execution](shell.md) to be enabled. Requests post
  to the channel and thread; outcomes arrive as threaded replies.
  Inside an incident thread, `run` automatically associates the command
  with that incident instead of opening a separate command thread.

  Replies are posted in the message thread. Users outside
  `authorized_users` are ignored entirely (no reply, no error). `investigate`
  and `ask` require `ai:` to be configured and only enqueue work; execution
  is the same bounded, recommendation-only pipeline as `casper investigate`.

## Delivery guarantees

Diagnosis messages include only the stored, best-effort redacted diagnosis,
not raw tool evidence, logs, or provider metadata. This sends more diagnostic
content to your configured Slack channel than a status-only notification;
review channel access and evidence privacy before enabling AI. Messages are
bounded to 3,500 bytes, with separate section budgets so a long analysis
cannot crowd out the remedy. Truncation is marked; use
`casper investigations <id>` for the full retained result. The `job <id>`
chat command uses the same readable format.

Events are claimed from the activity log with a durable cursor that advances
only after a successful post, so a crash or Slack outage replays the batch
(at-least-once; duplicates are possible, losses are not). A dropped socket
or API outage reconnects with backoff doubling from `reconnect_interval`
(default 5s) to one hour. Monitoring, detection, and webhooks are unaffected
by Slack outages. `timeout` (default 10s) bounds each API request.

## Validation

Unit tests cover event claiming/replay/marking, thread bookkeeping,
investigation announcements, readable diagnosis formatting, Unicode bounds,
Slack mention escaping, and command dispatch. The Linux CLI
test runs the real daemon against a mock Socket Mode peer: notification and
threading, bearer tokens, envelope acknowledgement, an authorized
conversation, and silent treatment of unauthorized users; a second run
without an app-level token checks that notifications-only mode posts with
the bot token and never opens a socket. Live notifications-only validation
in a real workspace confirmed that detection opens a thread and resolution
replies in that thread. A mock AI provider also drives an automatic investigation
through the real daemon in both Slack modes, verifying that analysis and remedy
arrive in the incident thread and are not announced again on later polls.
Socket Mode conversations are mock-validated;
they have not been validated against a live workspace.
