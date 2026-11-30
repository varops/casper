#!/bin/sh
# Remove installed program files only. Never delete configuration or state.
set -eu
fail() { echo "Casper uninstall: $*" >&2; exit 1; }
[ "$#" = 0 ] || fail "usage: sh scripts/uninstall.sh"
[ "$(uname -s)" = Linux ] || fail "Linux is required"
[ "$(id -u)" = 0 ] || fail "run as root"
for path in /usr/local/bin/casper /etc/systemd/system/casper.service \
    /usr/share/doc/casper /usr/share/doc/casper/.installed \
    /usr/share/doc/casper/LICENSE /usr/share/doc/casper/LICENSE-MIT \
    /usr/share/doc/casper/NOTICE /usr/share/doc/casper/THIRD_PARTY_NOTICES.md; do
    [ ! -L "$path" ] || fail "refusing symlink install target: $path"
done
[ -f /usr/share/doc/casper/.installed ] || fail "no managed installation found; nothing removed"
systemctl disable --now casper.service
rm -f -- /usr/local/bin/casper /etc/systemd/system/casper.service
for file in LICENSE LICENSE-MIT NOTICE THIRD_PARTY_NOTICES.md .installed; do
    rm -f -- "/usr/share/doc/casper/$file"
done
# Leave any user-added documentation alone.
rmdir /usr/share/doc/casper 2>/dev/null || true
systemctl daemon-reload
systemctl reset-failed casper.service 2>/dev/null || true
echo "Casper uninstalled. /etc/casper, /var/lib/casper, and the casper account remain."
echo "No configuration, credentials, incidents, or other retained data were deleted."
