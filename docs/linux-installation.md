# Linux installation

Casper runs as a dedicated `casper` account, not root. The installer uses a
locally supplied Linux binary and the accompanying repository/distribution files.
It does not download or update anything. Linux x86-64 and ARM64 are runtime
targets. [CI workflow artifacts](https://github.com/varops/casper/actions/workflows/ci.yml)
include binaries and SHA-256 checksums for both architectures. These are build
artifacts, not published release archives; the installer still needs the
accompanying checkout files.

## Install

Build a Linux binary using the Docker build stage, or build natively on Linux:

```sh
cargo build --locked --release -p casper
sudo sh scripts/install.sh "$PWD/target/release/casper"
```

The installer requires Linux with systemd, the standard account-management
utilities (`useradd`, `groupadd`, `runuser`), and root for installation only.
Run it from a distribution containing `scripts/`, `packaging/`,
`config.example.yaml`, and the four license/notice files.

Installation without flags does **not** start or enable a new service. Review:

| Path | Ownership and mode | Purpose |
| --- | --- | --- |
| `/etc/casper/config.yaml` | `root:casper`, 0640 | Configuration, read-only to Casper |
| `/etc/casper/casper.env` | `root:root`, 0600 | Credentials read by systemd |
| `/var/lib/casper` | `casper:casper`, 0700 | Private SQLite state |
| `/usr/local/bin/casper` | `root:root`, 0755 | Native binary |
| `/etc/systemd/system/casper.service` | `root:root`, 0644 | Service definition |
| `/usr/share/doc/casper` | `root:root`, 0755 | Apache/MIT licenses and notices |

The unit fixes its state path to `/var/lib/casper`. It validates configuration
before starting monitoring, restarts after crashes, and terminates its entire
control group on shutdown. It has no capabilities, cannot acquire privileges,
and can write only its state directory through its read-only system sandbox.
Host `/proc`, network, and readable log files remain visible. Missing read
permissions are reported as incomplete coverage, not healthy checks.

### Journal access

System journal access is an explicit read-only grant:

```sh
sudo sh scripts/install.sh "$PWD/target/release/casper" --journal-access
```

This adds only the `systemd-journal` supplementary group. Without it, default
journal collection reports missing access. The group can read sensitive logs,
so grant it deliberately. Do not add Casper to `docker`, `sudo`, or other
privileged groups. The installer refuses an existing login/root account or
unexpected supplementary groups. Docker monitoring requires a configured
read-only proxy, never socket membership.

Application files must be readable by the Casper identity. Grant access only
to the intended logs using narrowly scoped permissions or ACLs. Do not grant
access to unrelated credentials or configuration files.

### Provider environment

Configure the optional provider in `config.yaml` using `${CASPER_API_KEY}`.
Edit `casper.env` using systemd `EnvironmentFile` syntax:

```ini
CASPER_API_KEY=your-provider-key
```

Do not use `export`, shell substitutions, or shell commands. The installer
never sources the file, prints its contents, or copies credentials from an
invoking shell. The service manager reads the root-only file before changing
identity. Casper receives configured values in its process environment; root
and processes running under the same identity can still access those values.
Do not share this account with other programs.

After reviewing configuration:

```sh
sudo systemctl enable --now casper.service
sudo systemctl status casper.service
sudo journalctl -u casper.service
```

For deliberate non-interactive provisioning, `install.sh ... --start` enables
and starts the service. Existing configuration and credential contents are
preserved. A pre-start configuration error prevents monitoring from starting.

## CLI with installed state

Use the same identity, configuration, state, and environment as the service.
Running `sudo casper ...` uses a different identity and is not supported for
the daemon's private state. A transient systemd unit can load the protected
environment file without exposing its values:

```sh
sudo systemd-run --quiet --pipe --wait --collect \
  --uid=casper --gid=casper \
  --property=EnvironmentFile=/etc/casper/casper.env \
  /usr/local/bin/casper --config /etc/casper/config.yaml \
  --state /var/lib/casper --json status
```

Replace `status` with `incidents`, `history`, `ask "your question"`, or other
CLI commands. Do not start a second monitor against the same state directory.

## Upgrade and uninstall

```sh
sudo sh scripts/install.sh /absolute/path/to/new/casper
sudo sh scripts/uninstall.sh
```

Upgrades atomically replace the binary after checking it under the Casper
identity. They replace the packaged unit and notices, preserve configuration,
credentials, and data, and restart an already active service. No updates run
automatically. Root ownership and private configuration modes are enforced.
Install/uninstall refuse symlink targets and unmanaged program installations.

Uninstall stops/disables the service and removes only the binary, unit, and
packaged notices. It **preserves** `/etc/casper`, `/var/lib/casper`, the service
account, and any operator-added documentation. This preserves incident history
and UID ownership for reinstall. Account/data deletion is a separate manual
operation; the scripts intentionally provide no purge flag.

## Validation

Run only on an authorized disposable VM without an existing installation:

```sh
sudo python3 scripts/validate-install-vm.py /absolute/path/to/linux/casper
```

The harness tests actual installation, `EnvironmentFile`, journal access,
sandbox identity/capabilities, incident detection, crash restart, live upgrade,
verified recovery, graceful shutdown, uninstall preservation, and installed
default-interval idle resources. It uninstalls in `finally`, retaining
test configuration/state/account to exercise the preservation contract.
It is not a complete security audit or the 24-hour silence acceptance test.
