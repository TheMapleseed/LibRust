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

cargo build --manifest-path "$ROOT/Cargo.toml" -p purelibc-archive --release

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
if command -v unshare >/dev/null 2>&1; then
    # shellcheck disable=SC2016
    unshare -m -- sh -c '
        set -eu
        WORK="'"$WORK"'"
        TEST_DIR="'"$TEST_DIR"'"
        ROOT="'"$ROOT"'"
        TARGET_DIR="'"$TARGET_DIR"'"
        CC="'"$CC"'"
        export PURELIBC_CC_HOST="'"$PURELIBC_CC_HOST"'"
        mount -t tmpfs -o nr_inodes=1000000,size=512m tmpfs "$WORK/root"
        mkdir -p "$WORK/root/proc" "$WORK/root/sys" "$WORK/root/dev" \
            "$WORK/root/tmp" "$WORK/root/work" "$WORK/root/cargo-target" \
            "$WORK/root/usr" "$WORK/root/bin" "$WORK/root/lib" "$WORK/root/lib64" \
            "$WORK/root/etc" "$WORK/root/old"
        for d in proc sys dev usr bin lib lib64 etc; do
            if [ -d "/$d" ]; then
                mount --rbind "/$d" "$WORK/root/$d" 2>/dev/null || mount --bind "/$d" "$WORK/root/$d"
            fi
        done
        mount --bind "$ROOT" "$WORK/root/work"
        mount --bind "$TARGET_DIR" "$WORK/root/cargo-target"
        mkdir -p "$WORK/root/cargo-target/libc-test"
        # Prefer bind of the live tree so edits are visible.
        mount --bind "$TEST_DIR" "$WORK/root/cargo-target/libc-test"

        # Drop root so RLIMIT_NPROC works.
        if ! id -u libertest >/dev/null 2>&1; then
            useradd -M -u 4242 libertest 2>/dev/null || adduser --system --no-create-home --uid 4242 libertest 2>/dev/null || true
        fi
        chown -R 4242:4242 "$WORK/root/tmp" "$WORK/root/cargo-target/libc-test" 2>/dev/null || true

        pivot_root "$WORK/root" "$WORK/root/old"
        cd /cargo-target/libc-test
        umount -l /old 2>/dev/null || true

        if command -v setpriv >/dev/null 2>&1; then
            setpriv --reuid=4242 --regid=4242 --clear-groups -- \
                make -j"$(nproc)" CC=/work/scripts/purelibc-cc
        else
            su -s /bin/sh libertest -c "cd /cargo-target/libc-test && make -j$(nproc) CC=/work/scripts/purelibc-cc"
        fi

        echo "===== REPORT ====="
        if [ -f src/REPORT ]; then
            if grep -q "^FAIL" src/REPORT; then
                grep "^FAIL" src/REPORT
                echo "FAIL: $(grep -c "^FAIL" src/REPORT) libc-test failures" >&2
                exit 1
            fi
            echo "ok: libc-test has zero FAIL lines"
        else
            echo "FAIL: missing src/REPORT" >&2
            exit 1
        fi
    '
else
    echo "FAIL: unshare is required to run libc-test with a proper rootfs" >&2
    exit 1
fi
