#!/bin/sh
# Runs upstream libc-test against purelibc with an environment that matches
# what the suite assumes:
#   - non-root (so RLIMIT_NPROC is enforced)
#   - `/` is a tmpfs with a real inode count (overlayfs reports f_files=0)
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
TEST_DIR="${LIBC_TEST_DIR:-$TARGET_DIR/libc-test}"
CC="$ROOT/scripts/purelibc-cc"
# Host C compiler used by purelibc-cc (gcc or clang). Propagated into the
# pivot_root environment so make's CC=purelibc-cc sees the same choice.
PURELIBC_CC_HOST="${PURELIBC_CC_HOST:-}"

# Production archive (no harness-hooks).
PURELIBC_HARNESS_HOOKS=0 PURELIBC_REBUILD="${PURELIBC_REBUILD:-0}" \
    cargo build --manifest-path "$ROOT/Cargo.toml" -p purelibc-archive --release
# Keep stamp in sync with purelibc-cc's feature gate.
printf 'default\n' >"$TARGET_DIR/release/.purelibc-archive.features"

if [ ! -d "$TEST_DIR/.git" ]; then
    git clone --depth=1 https://repo.or.cz/libc-test.git "$TEST_DIR"
fi
cp -n "$TEST_DIR/config.mak.def" "$TEST_DIR/config.mak" 2>/dev/null || true

# Rebuild DSOs/executables against the current purelibc.
find "$TEST_DIR/src" \( -name '*.err' -o -name '*.exe' -o -name '*.o' -o -name '*.so' -o -name '*.lo' \) -delete 2>/dev/null || true

WORK="$TARGET_DIR/libc-test-run"
rm -rf "$WORK"
mkdir -p "$WORK/root" "$WORK/old"

# New mount namespace + tmpfs root so satvfs("/") sees nonzero f_files.
# Paths are passed only via fixed env names into libc-test-inner.sh (no
# embedding of caller paths into an `sh -c` string).
if ! command -v unshare >/dev/null 2>&1; then
    echo "FAIL: unshare is required to run libc-test with a proper rootfs" >&2
    exit 1
fi

export LIBC_TEST_WORK="$WORK"
export LIBC_TEST_DIR="$TEST_DIR"
export LIBC_TEST_ROOT="$ROOT"
export LIBC_TEST_TARGET_DIR="$TARGET_DIR"
export LIBC_TEST_CC="$CC"
export PURELIBC_CC_HOST
export PURELIBC_HARNESS_HOOKS=0

unshare -m -- "$ROOT/scripts/libc-test-inner.sh"
