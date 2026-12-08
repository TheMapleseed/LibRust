#!/bin/sh
# Inner half of run-libc-test.sh: runs inside `unshare -m`. All paths come from
# fixed environment variable names (no shell interpolation of caller paths).
set -eu

: "${LIBC_TEST_WORK:?}"
: "${LIBC_TEST_DIR:?}"
: "${LIBC_TEST_ROOT:?}"
: "${LIBC_TEST_TARGET_DIR:?}"
: "${LIBC_TEST_CC:?}"

WORK="$LIBC_TEST_WORK"
TEST_DIR="$LIBC_TEST_DIR"
ROOT="$LIBC_TEST_ROOT"
TARGET_DIR="$LIBC_TEST_TARGET_DIR"
CC="$LIBC_TEST_CC"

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
mount --bind "$TEST_DIR" "$WORK/root/cargo-target/libc-test"

if ! id -u libertest >/dev/null 2>&1; then
    useradd -M -u 4242 libertest 2>/dev/null \
        || adduser --system --no-create-home --uid 4242 libertest 2>/dev/null \
        || true
fi
chown -R 4242:4242 "$WORK/root/tmp" "$WORK/root/cargo-target/libc-test" 2>/dev/null || true

pivot_root "$WORK/root" "$WORK/root/old"
cd /cargo-target/libc-test
umount -l /old 2>/dev/null || true

if command -v setpriv >/dev/null 2>&1; then
    setpriv --reuid=4242 --regid=4242 --clear-groups -- \
        make -j"$(nproc)" CC=/work/scripts/purelibc-cc
else
    # Fixed command string — paths are literals inside the pivot root.
    nj="$(nproc)"
    su -s /bin/sh libertest -c "cd /cargo-target/libc-test && make -j${nj} CC=/work/scripts/purelibc-cc"
fi

echo "===== REPORT ====="
if [ -f src/REPORT ]; then
    if grep -q "^FAIL" src/REPORT; then
        grep "^FAIL" src/REPORT
        echo "FAIL: $(grep -c "^FAIL" src/REPORT) libc-test failures" >&2
        exit 1
    fi
    cat src/REPORT
else
    echo "FAIL: missing src/REPORT" >&2
    exit 1
fi
