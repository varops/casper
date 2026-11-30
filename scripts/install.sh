#!/bin/sh
# Install a locally supplied binary. No downloads or automatic updates.
set -eu
usage() {
    echo "Usage: sh scripts/install.sh /absolute/path/to/casper [--start] [--journal-access]" >&2
    exit 2
}
fail() { echo "Casper install: $*" >&2; exit 1; }
[ "$#" -ge 1 ] || usage
binary=$1
shift
start=false
journal=false
for arg in "$@"; do
    case "$arg" in
        --start) start=true ;;
        --journal-access) journal=true ;;
        *) usage ;;
    esac
done
[ "$(uname -s)" = Linux ] || fail "Linux is required"
[ "$(id -u)" = 0 ] || fail "run as root"
case "$binary" in /*) ;; *) fail "binary path must be absolute" ;; esac
[ -f "$binary" ] && [ -x "$binary" ] || fail "binary must be an executable regular file"
base=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
for cmd in systemctl getent install useradd groupadd runuser mktemp; do
    command -v "$cmd" >/dev/null || fail "missing required command: $cmd"
done
$journal && ! getent group systemd-journal >/dev/null && fail "systemd-journal group is unavailable"
for file in packaging/casper.service config.example.yaml LICENSE LICENSE-MIT NOTICE THIRD_PARTY_NOTICES.md; do
    [ -f "$base/$file" ] || fail "missing distribution file: $file"
done
# Reject redirected install targets, including dangling symlinks.
for path in /usr/local/bin/casper /etc/casper /etc/casper/config.yaml /etc/casper/casper.env \
    /var/lib/casper /etc/systemd/system/casper.service /usr/share/doc/casper \
    /usr/share/doc/casper/.installed /usr/share/doc/casper/LICENSE \
    /usr/share/doc/casper/LICENSE-MIT /usr/share/doc/casper/NOTICE \
    /usr/share/doc/casper/THIRD_PARTY_NOTICES.md; do
    [ ! -L "$path" ] || fail "refusing symlink install target: $path"
done
marker=/usr/share/doc/casper/.installed
if [ ! -f "$marker" ]; then
    for path in /usr/local/bin/casper /etc/systemd/system/casper.service \
        /usr/share/doc/casper/LICENSE /usr/share/doc/casper/LICENSE-MIT \
        /usr/share/doc/casper/NOTICE /usr/share/doc/casper/THIRD_PARTY_NOTICES.md; do
        [ ! -e "$path" ] || fail "unmanaged installation exists: $path"
    done
fi
if getent passwd casper >/dev/null; then
    # Never repurpose an existing login or privileged account.
    getent passwd casper | awk -F: '$3 != 0 && $4 != 0 && $6 == "/var/lib/casper" && ($7 == "/usr/sbin/nologin" || $7 == "/sbin/nologin") {ok=1} END {exit !ok}' \
        || fail "existing casper account is not a dedicated service account"
else
    if ! getent group casper >/dev/null; then
        groupadd --system casper
    fi
    getent group casper | awk -F: '$3 != 0 {ok=1} END {exit !ok}' \
        || fail "casper group must not be privileged"
    useradd --system --gid casper --home-dir /var/lib/casper --no-create-home \
        --shell /usr/sbin/nologin casper
fi
[ "$(id -gn casper)" = casper ] || fail "casper must use its dedicated primary group"
for group in $(id -nG casper); do
    case "$group" in
        casper|systemd-journal) ;;
        *) fail "unexpected supplementary group on casper account: $group" ;;
    esac
done
for path in /etc/casper /var/lib/casper; do
    if [ -e "$path" ]; then
        [ -d "$path" ] || fail "expected directory: $path"
        owner=$(stat -c %u "$path")
        [ "$owner" = 0 ] || [ "$owner" = "$(id -u casper)" ] || fail "unexpected directory owner: $path"
    fi
done
install -d -o root -g casper -m 0750 /etc/casper
install -d -o casper -g casper -m 0700 /var/lib/casper
if [ ! -e /etc/casper/config.yaml ]; then
    install -o root -g casper -m 0640 "$base/config.example.yaml" /etc/casper/config.yaml
fi
if [ ! -e /etc/casper/casper.env ]; then
    # systemd reads this as root before changing identity. Never source it here.
    (umask 077; printf '%s\n' '# Provider credentials: NAME=value (systemd EnvironmentFile syntax).' \
        '# Do not use export or shell commands.' > /etc/casper/casper.env)
fi
for path in /etc/casper/config.yaml /etc/casper/casper.env; do
    [ -f "$path" ] || fail "expected regular file: $path"
    [ "$(stat -c %u "$path")" = 0 ] || fail "configuration must be root-owned: $path"
done
chown root:casper /etc/casper/config.yaml
chmod 0640 /etc/casper/config.yaml
chown root:root /etc/casper/casper.env
chmod 0600 /etc/casper/casper.env
if $journal; then
    command -v usermod >/dev/null || fail "missing usermod"
    usermod --append --groups systemd-journal casper
fi
temp=$(mktemp /usr/local/bin/.casper-install.XXXXXX)
trap 'rm -f -- "$temp"' EXIT
trap 'exit 1' HUP INT TERM
install -o root -g root -m 0755 "$binary" "$temp"
# Do not execute the supplied binary as root, even for its version check.
runuser -u casper -- "$temp" version >/dev/null || fail "binary does not run on this host"
mv -f -- "$temp" /usr/local/bin/casper
install -o root -g root -m 0644 "$base/packaging/casper.service" /etc/systemd/system/casper.service
install -d -o root -g root -m 0755 /usr/share/doc/casper
for file in LICENSE LICENSE-MIT NOTICE THIRD_PARTY_NOTICES.md; do
    install -o root -g root -m 0644 "$base/$file" "/usr/share/doc/casper/$file"
done
(umask 022; printf '%s\n' 'Managed by Casper scripts/install.sh' > "$marker")
systemctl daemon-reload
if $start; then
    systemctl enable casper.service
    systemctl restart casper.service
elif systemctl is-active --quiet casper.service; then
    systemctl restart casper.service
fi
echo "Casper installed. Configuration, credentials, state, and account are preserved on upgrades."
echo "Review /etc/casper/config.yaml and /etc/casper/casper.env, then: systemctl enable --now casper.service"
if ! id -nG casper | tr ' ' '\n' | grep -qx systemd-journal; then
    echo "Journal access not granted. Use --journal-access to explicitly allow reading the system journal."
fi
