#!/bin/sh
# Regenerates include/ from glibc's installed headers.
#
# purelibc is a drop-in replacement for glibc, so its public headers are
# glibc's own installed headers (`make install-headers`) for every supported
# architecture, plus:
#   headers/owned/       headers glibc does not ship that purelibc provides
#                        (crypt.h, sys/capability.h), and gnu/stubs.h, which
#                        glibc generates only from a complete library build
#   headers/purelibc.patch
#                        purelibc identity macros and extension declarations
#
# Headers identical on all architectures go to include/; the rest go to
# include/arch/<arch>/, which scripts/purelibc-cc searches first.
#
# Usage:
#   scripts/sync-glibc-headers.sh AARCH64_INCLUDE X86_64_INCLUDE
# where each argument is the usr/include directory produced by
#   make install-headers install_root=DIR
# in a glibc build tree configured for that architecture.
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 AARCH64_INCLUDE X86_64_INCLUDE" >&2
    exit 2
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
A64="$(cd "$1" && pwd)"
X64="$(cd "$2" && pwd)"
for d in "$A64" "$X64"; do
    if [ ! -f "$d/features.h" ] || [ ! -f "$d/gnu/lib-names.h" ]; then
        echo "FAIL: $d is not an installed glibc include directory" >&2
        exit 1
    fi
done

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/purelibc-headers.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT INT TERM
OUT="$STAGE/include"
mkdir -p "$OUT"

place() {
    src="$1"
    dst="$2"
    mkdir -p "$(dirname "$dst")"
    cp "$src" "$dst"
}

(cd "$A64" && find . -type f | LC_ALL=C sort) > "$STAGE/a64.list"
(cd "$X64" && find . -type f | LC_ALL=C sort) > "$STAGE/x64.list"

while IFS= read -r f; do
    rel="${f#./}"
    if [ -f "$X64/$rel" ] && cmp -s "$A64/$rel" "$X64/$rel"; then
        place "$A64/$rel" "$OUT/$rel"
    else
        place "$A64/$rel" "$OUT/arch/aarch64/$rel"
    fi
done < "$STAGE/a64.list"

while IFS= read -r f; do
    rel="${f#./}"
    if [ ! -f "$A64/$rel" ] || ! cmp -s "$A64/$rel" "$X64/$rel"; then
        place "$X64/$rel" "$OUT/arch/x86_64/$rel"
    fi
done < "$STAGE/x64.list"

(cd "$ROOT/headers/owned" && find . -type f) | while IFS= read -r f; do
    rel="${f#./}"
    if [ -e "$OUT/$rel" ]; then
        echo "FAIL: headers/owned/$rel collides with a glibc header" >&2
        exit 1
    fi
    place "$ROOT/headers/owned/$rel" "$OUT/$rel"
done

if [ -s "$ROOT/headers/purelibc.patch" ]; then
    patch -s -p1 -d "$OUT" --no-backup-if-mismatch < "$ROOT/headers/purelibc.patch"
fi

rm -rf "$ROOT/include"
mv "$OUT" "$ROOT/include"
echo "ok: include/ regenerated ($(find "$ROOT/include" -type f | wc -l | tr -d ' ') headers)"
