#!/bin/sh
# Audits libpurelibc_c.a against the Linux libc drop-in symbol contract in
# abi/drop-in-required.kdl, and verifies key Linux ABI struct layouts.
#
# This check only proves that listed symbols exist in the archive (plus a few
# struct sizes). It does not prove behavioral correctness or that the KDL is a
# complete inventory of every Linux libc API. Excludes `_IO_*` / RPC / NSS.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
ARCHIVE="${1:-$TARGET_DIR/release/libpurelibc_c.a}"
REQUIRED_KDL="$ROOT/abi/drop-in-required.kdl"

if [ ! -f "$ARCHIVE" ]; then
    echo "FAIL: missing archive $ARCHIVE (build purelibc-archive --release first)" >&2
    exit 1
fi
if [ ! -f "$REQUIRED_KDL" ]; then
    echo "FAIL: missing $REQUIRED_KDL" >&2
    exit 1
fi

TMP="$(mktemp -d /tmp/purelibc-abi-audit.XXXXXX)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT INT TERM

# Defined C ABI symbols, including weak aliases (malloc family).
nm -g --defined-only "$ARCHIVE" \
    | awk '/ [TDBRWV] / { print $3 }' \
    | sed 's/@.*//' \
    | grep -Ev '^(_R|anon\.)' \
    | sort -u > "$TMP/have.txt"

grep -E 'symbol[[:space:]]+"[^"]+"' "$REQUIRED_KDL" \
    | sed -E 's/.*symbol[[:space:]]+"([^"]+)".*/\1/' \
    | sort -u > "$TMP/need.txt"

missing=0
while IFS= read -r sym; do
    [ -n "$sym" ] || continue
    if ! grep -qx "$sym" "$TMP/have.txt"; then
        echo "MISS symbol: $sym" >&2
        missing=$((missing + 1))
    fi
done < "$TMP/need.txt"

need_n="$(wc -l < "$TMP/need.txt" | tr -d ' ')"
have_n="$(wc -l < "$TMP/have.txt" | tr -d ' ')"
ok_n=$((need_n - missing))
echo "drop-in symbols: $ok_n/$need_n required present (archive exports $have_n C-visible names)"

if [ "$missing" -ne 0 ]; then
    echo "FAIL: $missing required drop-in symbol(s) missing from $ARCHIVE" >&2
    exit 1
fi

# Layout probe: compile against purelibc headers and check Linux glibc layouts.
PURELIBC_CC="$ROOT/scripts/purelibc-cc"
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) EXPECT_STAT=144; EXPECT_TIMESPEC=16; EXPECT_EPOLL=12 ;;
    aarch64|arm64) EXPECT_STAT=128; EXPECT_TIMESPEC=16; EXPECT_EPOLL=16 ;;
    *)
        echo "ok: skip layout probe on unsupported host arch $ARCH"
        echo "ok: Linux libc drop-in ABI audit passed"
        exit 0
        ;;
esac

cat > "$TMP/layout.c" << 'EOF'
#include <stddef.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <time.h>

int main(void) {
    printf("stat=%zu timespec=%zu epoll_event=%zu\n",
        sizeof(struct stat),
        sizeof(struct timespec),
        sizeof(struct epoll_event));
    return 0;
}
EOF

"$PURELIBC_CC" -o "$TMP/layout" "$TMP/layout.c"
out="$("$TMP/layout")"
echo "layout: $out (expect stat=$EXPECT_STAT timespec=$EXPECT_TIMESPEC epoll_event=$EXPECT_EPOLL)"
case "$out" in
    "stat=$EXPECT_STAT timespec=$EXPECT_TIMESPEC epoll_event=$EXPECT_EPOLL") ;;
    *)
        echo "FAIL: struct layout does not match Linux libc ABI on $ARCH" >&2
        exit 1
        ;;
esac

echo "ok: Linux libc drop-in ABI audit passed"
