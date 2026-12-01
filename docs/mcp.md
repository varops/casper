# Local MCP server

Casper can serve the Model Context Protocol over stdio, so MCP clients on the
same host (Claude Desktop, Factory Droid, other agents) can read its retained
operational state. It is local only: no network listener, no SSE, no remote
access. The client launches `casper mcp` as a subprocess with the invoking
user's permissions.

```sh
casper --config /etc/casper/config.yaml --state /var/lib/casper mcp
```

The server speaks newline-delimited JSON-RPC 2.0 (protocol version
`2025-06-18`) and answers `initialize`, `ping`, `tools/list`, `tools/call`,
`resources/list`, and `prompts/list`. Messages are capped at 64 KiB. All
tools are strictly read-only (`readOnlyHint`, no destructive or open-world
behavior); there are no write tools, no shell, and no way to change
monitoring or incident state through MCP. The server holds a read-only view
of the private SQLite state and exits when the client closes stdin.

## Tools

| Tool | Returns |
| --- | --- |
| `casper_status` | Latest sample, active incident count, open incidents |
| `casper_inventory` | Latest host discovery (OS, CPU, memory, processes, services, containers, network) |
| `casper_incidents` | Incidents with lifecycle status and evidence; optional exact `id` |
| `casper_history` | Recent significant transitions (newest first, `limit` 1–1000) |
| `casper_logs` | Retained, best-effort redacted journal and application-file evidence (`limit`, `errors_only`) |
| `casper_investigations` | Investigation jobs and structured diagnoses; optional exact `id` |

Reads reflect what monitoring has retained; missing coverage appears as
warnings in the status sample, never as fabricated healthy data. Use the same
`--config` and `--state` as the monitor. With the systemd installation, run
it as the `casper` identity (see
[Linux installation](linux-installation.md#cli-with-installed-state)).

Example client configuration (Claude Desktop style):

```json
{
  "mcpServers": {
    "casper": {
      "command": "/usr/local/bin/casper",
      "args": ["--config", "/etc/casper/config.yaml", "--state", "/var/lib/casper", "mcp"]
    }
  }
}
```

## Validation

Unit tests cover the handshake, tool listing, notifications, argument
validation, and reads over retained state. CLI tests drive the real binary
through stdio: handshake, six read-only tools, notification silence, JSON-RPC
error codes, message size limits, and live incident evidence on Linux.
