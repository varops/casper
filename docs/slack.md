# Slack (Socket Mode)

Casper can connect to Slack over Socket Mode: it posts curated events to one
channel, threads updates per incident, and answers bounded questions from
authorized users. It uses two tokens: an app-level token (`xapp-`, Socket
Mode connection) and a bot token (`xoxb-`, Web API posts). The app needs the
`connections:write` app-level scope, the `chat:write` bot scope, Socket Mode
enabled, and subscriptions to `message.channels` / `app_mention` bot events.

```yaml
slack:
  enabled: true
  app_token: ${SLACK_APP_TOKEN}
  bot_token: ${SLACK_BOT_TOKEN}
  channel: C012345678          # channel ID preferred; #name also accepted
  authorized_users: [U012345678]
```

Keep the tokens in `/etc/casper/casper.env` (installed `0600 root:root`),
never in the config file itself.

## What it does

- **Notifications.** The same curated transitions the webhook queue selects
  (incidents detected/reopened/resolved, service and container restarts) are
  posted to the channel. A detected incident opens a thread; its resolution
  and reopenings arrive as replies in that thread. Terminal investigations
  are announced once. Internal bookkeeping activity never leaves the host.
- **Conversations.** Authorized users (Slack user IDs in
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

  Replies are posted in the message thread. Users outside
  `authorized_users` are ignored entirely (no reply, no error). `investigate`
  and `ask` require `ai:` to be configured and only enqueue work; execution
  is the same bounded, recommendation-only pipeline as `casper investigate`.

## Delivery guarantees

Events are claimed from the activity log with a durable cursor that advances
only after a successful post, so a crash or Slack outage replays the batch
(at-least-once; duplicates are possible, losses are not). A dropped socket
or API outage reconnects with backoff doubling from `reconnect_interval`
(default 5s) to one hour. Monitoring, detection, and webhooks are unaffected
by Slack outages. `timeout` (default 10s) bounds each API request.

## Validation

Unit tests cover event claiming/replay/marking, thread bookkeeping,
investigation announcements, command dispatch, and bounds. The Linux CLI
test runs the real daemon against a mock Socket Mode peer: notification and
threading, bearer tokens, envelope acknowledgement, an authorized
conversation, and silent treatment of unauthorized users. Live validation
against a real workspace additionally needs tokens with the scopes above.
