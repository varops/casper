#!/bin/sh
# Checks THIRD_PARTY_NOTICES.md against the crates compiled into the release
# binary: every crate `cargo tree -e normal -p casper` lists for the
# release targets needs a row in the table between the `crates:start` and
# `crates:end` markers, with the license cargo reports for it, and every
# license must be one this project has reviewed. Fails (exit 1) on a missing
# crate, a changed license or an unreviewed license; a row for a crate that
# is no longer in the binary is only a warning.
#
#   scripts/notices-check.sh            check
#   scripts/notices-check.sh --print    print the table as it should be
#   scripts/notices-check.sh --update   write that table into the file
#
# Set CARGO_NET_OFFLINE=true to work from the local crate cache only.
set -eu

targets=${NOTICES_TARGETS:-"x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-apple-darwin aarch64-apple-darwin"}
mode=check
case "${1:-}" in
    "") ;;
    --print) mode=print ;;
    --update) mode=update ;;
    -h|--help)
        sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *) echo "notices-check.sh: unknown argument: $1" >&2; exit 2 ;;
esac

cd "$(dirname "$0")/.."
command -v cargo >/dev/null 2>&1 || PATH="$HOME/.cargo/bin:$PATH"
notices=THIRD_PARTY_NOTICES.md

# Licenses reviewed as compatible with shipping the binary under the
# Apache License 2.0 (SPDX identifiers; `+` and `WITH LLVM-exception` are allowed).
# MPL-2.0 is file-level copyleft: fine for unmodified crates whose source
# is published (see the notices). Anything else needs a review first.
reviewed="MIT MIT-0 Apache-2.0 LLVM-exception BSD-2-Clause BSD-3-Clause ISC
Zlib Unlicense Unicode-3.0 Unicode-DFS-2016 BSL-1.0 CC0-1.0 0BSD
CDLA-Permissive-2.0 MPL-2.0"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM

: > "$tmp/tree"
for t in $targets; do
    if ! cargo tree --locked --color never -e normal -p casper --target "$t" \
        --prefix none -f '{p}|{l}' >> "$tmp/tree" 2> "$tmp/err"; then
        cat "$tmp/err" >&2
        echo "notices-check.sh: cargo tree failed for $t" >&2
        exit 1
    fi
done

# One row per crate name: `name` | license (several versions with different
# licenses are joined with " / "). Workspace crates (a path in brackets) are
# Casper's own code and are left out.
awk -F'|' '
    NF < 2 { next }
    {
        sub(/ \(\*\)$/, "")
        left = $1; lic = $2
        if (left ~ / \(\//) next
        split(left, w, " ")
        name = w[1]
        if (lic == "") lic = "(none given)"
        key = name SUBSEP lic
        if (!(key in seen)) {
            seen[key] = 1
            if (name in all) lic = all[name] " / " lic
            all[name] = lic
        }
    }
    END { for (n in all) printf "%s | `%s` | %s |\n", n, n, all[n] }
' "$tmp/tree" | LC_ALL=C sort -k1,1 | cut -d' ' -f2- > "$tmp/want"

if [ "$mode" = print ]; then
    echo "| Crate | License |"
    echo "|---|---|"
    cat "$tmp/want"
    exit 0
fi

if [ "$mode" = update ]; then
    if ! grep -q '^<!-- crates:start -->$' "$notices" || ! grep -q '^<!-- crates:end -->$' "$notices"; then
        echo "notices-check.sh: $notices has no crates:start / crates:end markers" >&2
        exit 1
    fi
    {
        echo "| Crate | License |"
        echo "|---|---|"
        cat "$tmp/want"
    } > "$tmp/table"
    awk -v table="$tmp/table" '
        /^<!-- crates:start -->$/ { print; while ((getline line < table) > 0) print line; skip = 1; next }
        /^<!-- crates:end -->$/ { skip = 0 }
        !skip { print }
    ' "$notices" > "$tmp/new"
    cat "$tmp/new" > "$notices"
    echo "notices-check.sh: wrote $(wc -l < "$tmp/want" | tr -d ' ') crates into $notices; describe new ones in its sections too"
    exit 0
fi

# The rows in the file.
awk '
    /^<!-- crates:start -->$/ { on = 1; next }
    /^<!-- crates:end -->$/ { on = 0 }
    on && /^\| `/ { print }
' "$notices" | LC_ALL=C sort > "$tmp/have"

if [ ! -s "$tmp/have" ]; then
    echo "notices-check.sh: no crate table between the crates:start / crates:end markers in $notices" >&2
    exit 1
fi

status=0
cut -d'`' -f2 "$tmp/want" | LC_ALL=C sort > "$tmp/want-names"
cut -d'`' -f2 "$tmp/have" | LC_ALL=C sort > "$tmp/have-names"

missing=$(LC_ALL=C comm -23 "$tmp/want-names" "$tmp/have-names")
if [ -n "$missing" ]; then
    echo "Crates in the binary that $notices does not list:" >&2
    for n in $missing; do
        grep -F "| \`$n\` |" "$tmp/want" | sed 's/^/  /' >&2
    done
    status=1
fi

LC_ALL=C sort "$tmp/want" > "$tmp/want-sorted"
changed=$(LC_ALL=C comm -13 "$tmp/have" "$tmp/want-sorted" | cut -d'`' -f2 | LC_ALL=C sort \
    | LC_ALL=C comm -12 - "$tmp/have-names")
if [ -n "$changed" ]; then
    echo "Crates whose license differs from $notices:" >&2
    for n in $changed; do
        echo "  $n: listed as '$(grep -F "| \`$n\` |" "$tmp/have" | cut -d'|' -f3 | sed 's/^ //; s/ $//')'," \
            "cargo says '$(grep -F "| \`$n\` |" "$tmp/want" | cut -d'|' -f3 | sed 's/^ //; s/ $//')'" >&2
    done
    status=1
fi

stale=$(LC_ALL=C comm -13 "$tmp/want-names" "$tmp/have-names")
if [ -n "$stale" ]; then
    echo "warning: listed in $notices but no longer in the binary:" $stale >&2
fi

# Every license identifier must be a reviewed one.
cut -d'|' -f2,3 "$tmp/want" | tr -d '`' | while IFS='|' read -r name lic; do
    name=$(echo $name)
    lic=$(echo $lic)
    for id in $(printf '%s\n' "$lic" | tr '()/' '   '); do
        case "$id" in OR|AND|WITH|-) continue ;; esac
        id=${id%+}
        case " $(echo $reviewed) " in
            *" $id "*) ;;
            *) echo "unreviewed license $id: $name ($lic)" ;;
        esac
    done
done > "$tmp/unreviewed"
if [ -s "$tmp/unreviewed" ]; then
    echo "Licenses nobody has reviewed for the binary (check compatibility with the Apache License 2.0 first):" >&2
    sed 's/^/  /' "$tmp/unreviewed" >&2
    status=1
fi

if [ "$status" = 0 ]; then
    echo "notices-check.sh: $(wc -l < "$tmp/want" | tr -d ' ') crates in the binary ($targets), all listed with reviewed licenses"
else
    echo "Fix: scripts/notices-check.sh --update rewrites the table; describe new crates in $notices's sections too." >&2
fi
exit "$status"
