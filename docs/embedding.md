# Embedding

A program can ship the Casper binary and run it as its own child, instead of
asking people to install a service.

```sh
casper --config /path/config.yaml --state /path/state start --stop-on-stdin-close
```

- **Lifetime.** With `--stop-on-stdin-close`, Casper stops when its standard input
  closes. Give it a pipe and keep the other end open: the system closes it when
  the parent exits, also after a crash.
- **Reading.** Enable the [status dashboard](dashboard.md) on a free loopback port
  with a random token, then read `/api/status`, `/api/history`, and
  `/api/incidents`. The sample carries percentages and sizes in bytes.
- **Permissions.** Casper has the parent's permissions, not those of the
  dedicated account the [Linux installer](linux-installation.md) creates. On Linux
  the system journal may be unreadable, which shows as a coverage warning.
- **One per state directory.** A second monitor on the same state refuses to start.
  A Casper installed as a service has its own state and keeps running.

## macOS

Casper watches CPU, memory, and disk, and external dependencies or Docker if you
configure them. Services, the journal, network state, and log discovery read
Linux interfaces, so they are switched off and named once at startup.

Memory in use is app memory, wired memory, and the compressor, as Activity Monitor
counts it. Files macOS keeps cached count as available.
