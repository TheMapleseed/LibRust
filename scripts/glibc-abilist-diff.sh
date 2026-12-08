#!/bin/sh
# Lists every symbol glibc exports that libpurelibc_c.a does not define.
#
# Usage: scripts/glibc-abilist-diff.sh GLIBC_SRC ARCHIVE [GLIBC_BUILD]
#
# The symbol set is glibc's per-architecture *.abilist files. With GLIBC_BUILD
# (a built glibc tree for the same architecture) it is narrowed to the symbols
# glibc's own static archives define, which is the set a statically linked
# program can reference; compatibility-only symbols drop out.
#
# Output lines: <library> <symbol> <F|D> <first glibc version>
set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "usage: $0 GLIBC_SRC ARCHIVE [GLIBC_BUILD]" >&2
    exit 2
fi
GLIBC_SRC="$1"
ARCHIVE="$2"
GLIBC_BUILD="${3:-}"

case "$(uname -m)" in
    x86_64|amd64)
        LISTS="$GLIBC_SRC/sysdeps/unix/sysv/linux/x86_64/64 $GLIBC_SRC/sysdeps/unix/sysv/linux/x86_64"
        ;;
    aarch64|arm64) LISTS="$GLIBC_SRC/sysdeps/unix/sysv/linux/aarch64" ;;
    *)
        echo "FAIL: unsupported architecture $(uname -m)" >&2
        exit 1
        ;;
esac

TMP="$(mktemp -d /tmp/purelibc-abilist.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT INT TERM

defined_globals() {
    nm -g --defined-only "$@" 2>/dev/null | awk 'NF >= 3 { print $3 }' | sed 's/@.*//' | sort -u
}

defined_globals "$ARCHIVE" > "$TMP/have"
if [ ! -s "$TMP/have" ]; then
    echo "FAIL: no symbols read from $ARCHIVE (wrong architecture or missing archive)" >&2
    exit 1
fi

for dir in $LISTS; do
    for list in "$dir"/*.abilist; do
        [ -f "$list" ] || continue
        lib="$(basename "$list" .abilist)"
        awk -v lib="$lib" 'NF >= 3 && $2 !~ /^GLIBC_/ { print lib, $2, $3, $1 }' "$list"
    done
done | sort -k2,2 -u > "$TMP/want"
if [ ! -s "$TMP/want" ]; then
    echo "FAIL: no abilist entries under $LISTS" >&2
    exit 1
fi

if [ -n "$GLIBC_BUILD" ]; then
    find "$GLIBC_BUILD" -name 'lib*.a' ! -name '*_pic.a' ! -name 'libsupport*' \
        ! -name 'lib*-nonshared.a' ! -name '*_nonshared.a' -print > "$TMP/static-archives"
    if [ ! -s "$TMP/static-archives" ]; then
        echo "FAIL: no static archives under $GLIBC_BUILD" >&2
        exit 1
    fi
    # shellcheck disable=SC2046
    defined_globals $(cat "$TMP/static-archives") > "$TMP/static"
    if [ ! -s "$TMP/static" ]; then
        echo "FAIL: no symbols read from the static archives under $GLIBC_BUILD" >&2
        exit 1
    fi
    awk 'NR == FNR { s[$1] = 1; next } ($2 in s)' "$TMP/static" "$TMP/want" > "$TMP/want.static"
    mv "$TMP/want.static" "$TMP/want"
fi

awk 'NR == FNR { have[$1] = 1; next } !($2 in have)' "$TMP/have" "$TMP/want" | sort
