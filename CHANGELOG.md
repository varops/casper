# Changelog

Notable changes to Casper. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.1] - 2027-01-01

- The Linux programs run on glibc 2.31 and newer, such as Debian 11 and 12 and
  Ubuntu 20.04 and 22.04. Those of 0.1.0 needed glibc 2.39 and did not start there.

## [0.1.0] - 2027-01-01

The first release of Casper, a resident SRE agent for Linux servers, with basic
macOS support. Monitoring is deterministic and needs no AI provider.

### Monitoring

- Watches CPU, memory, disk, inodes, systemd services, the system journal, and
  the network on Linux.
- Watches CPU, memory, and disk on macOS. Services, the journal, and network
  state need Linux and are switched off there.
- Optionally watches application log files, external dependencies, and Docker
  containers through a read-only proxy.
- Opens an incident when a problem lasts, groups related symptoms, and closes it
  only after healthy readings.
- Reports missing permissions as incomplete coverage, never as healthy.

### Investigation

- Optionally investigates incidents with your own model, through an
  OpenAI-compatible or Anthropic endpoint. Investigations are read-only and have
  budgets for time, model calls, and tokens.
- Answers questions about the server with `casper ask`.

### Notifications and access

- Slack notifications, with one thread per incident, and optional conversations
  with the users you allow.
- Signed webhooks for incidents and finished investigations, with retries.
- A read-only status dashboard with charts, incident timelines, and light and
  dark themes. It is off by default. Opening it beyond the server itself needs
  a token.
- Dashboard JSON for other programs: the current status with memory and disk
  sizes, the last 24 hours, and incidents.
- A local, read-only MCP server, and `--json` output for the command line.
- Outgoing HTTPS connections offer post-quantum key exchange first.

### Shell commands

- Runs a command only after you approve that exact command, once, with an expiry,
  a timeout, and an audit trail. Off by default.

### Installation

- Binaries for Linux and macOS, on ARM64 and x86-64, with SHA-256 checksums. The
  macOS binaries are not notarized by Apple.
- A Linux installer that sets up an unprivileged systemd service. There is no
  macOS installer yet.
- `casper start --stop-on-stdin-close`, for programs that run Casper as a child.
  It stops when its parent does, also after a crash.

[0.1.0]: https://github.com/varops/casper/releases/tag/v0.1.0
[0.1.1]: https://github.com/varops/casper/releases/tag/v0.1.1
