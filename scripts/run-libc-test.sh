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

# libc-test targets musl. Adapt API compile checks to glibc layouts/warnings
# without changing purelibc's glibc-compatible ABI.
# Note: do not use `$(api.OBJS):CFLAGS+=` in config.mak — that file is included
# before `api.OBJS` is defined, so the target list would be empty.
if ! grep -q 'Wno-deprecated-declarations' "$TEST_DIR/config.mak" 2>/dev/null; then
    printf '\n# purelibc: glibc headers warn on deprecated XSI; keep -Werror useful.\n' >>"$TEST_DIR/config.mak"
    printf 'CFLAGS += -Wno-deprecated-declarations\n' >>"$TEST_DIR/config.mak"
fi
# Drop any earlier broken `$(api.OBJS):CFLAGS+=$(PURELIBC_API_CFLAGS)` lines.
if grep -q 'PURELIBC_API_CFLAGS\|api\.OBJS):CFLAGS+=.*PURELIBC' "$TEST_DIR/config.mak" 2>/dev/null; then
    sed -i.bak \
        -e '/PURELIBC_API_CFLAGS/d' \
        -e '/api\.OBJS):CFLAGS+=.*PURELIBC/d' \
        "$TEST_DIR/config.mak" && rm -f "$TEST_DIR/config.mak.bak"
fi
# sem_nsems / msghdr field widths follow the Linux glibc ABI (ulong/size_t),
# not musl's unsigned short / int / socklen_t.
if [ -f "$TEST_DIR/src/api/sys_sem.c" ]; then
    sed -i.bak \
        -e 's/F(unsigned short, sem_nsems)/F(unsigned long, sem_nsems)/' \
        "$TEST_DIR/src/api/sys_sem.c" && rm -f "$TEST_DIR/src/api/sys_sem.c.bak"
fi
if [ -f "$TEST_DIR/src/api/sys_socket.c" ]; then
    sed -i.bak \
        -e 's/F(int,msg_iovlen)/F(size_t,msg_iovlen)/' \
        -e 's/F(socklen_t,msg_controllen)/F(size_t,msg_controllen)/' \
        -e 's/F(socklen_t,cmsg_len)/F(size_t,cmsg_len)/' \
        "$TEST_DIR/src/api/sys_socket.c" && rm -f "$TEST_DIR/src/api/sys_socket.c.bak"
fi
# x86_64 glibc uses `__WORDSIZE_TIME64_COMPAT32` so `ut_tv` is an anonymous
# `{uint32_t tv_sec; int32_t tv_usec;}` with the same layout as `timeval`, not
# a `struct timeval` lvalue. musl's api check expects `struct timeval`.
# aarch64 keeps a real `struct timeval` (`__WORDSIZE_TIME64_COMPAT32` is 0).
if [ "$(uname -m)" = "x86_64" ] && [ -f "$TEST_DIR/src/api/utmpx.c" ]; then
    sed -i.bak \
        -e 's/F(struct timeval,ut_tv)/F(__uint32_t,ut_tv.tv_sec)/' \
        "$TEST_DIR/src/api/utmpx.c" && rm -f "$TEST_DIR/src/api/utmpx.c.bak"
fi

# raise-race is written for musl, where signal() keeps the handler. libc-test
# builds with -D_POSIX_C_SOURCE=200809L; under that, glibc/purelibc <signal.h>
# asm-aliases signal to __sysv_signal (SA_RESETHAND|SA_NODEFER), so the second
# SIGRTMIN+1 kills the process — on stock glibc too. Retarget registration to
# sigaction so the suite still exercises raise()+fork-in-handler (its purpose).
RAISE_RACE="$TEST_DIR/src/regression/raise-race.c"
SKIPPED_RAISE="$TEST_DIR/src/regression/raise-race.c.env-skip"

# A prior aarch64 env-skip may have moved the source aside; restore on hosts
# that are not the broken aarch64 probe target so the real test runs again.
if [ ! -f "$RAISE_RACE" ] && [ -f "$SKIPPED_RAISE" ] && [ "$(uname -m)" != "aarch64" ]; then
    mv -f "$SKIPPED_RAISE" "$RAISE_RACE"
fi

if [ -f "$RAISE_RACE" ]; then
    if ! grep -q 'handler0' "$RAISE_RACE" 2>/dev/null; then
        # One-shot -c avoids writing git config (safe.directory) while still
        # restoring a previously stubbed source in a Docker-owned clone.
        git -C "$TEST_DIR" -c safe.directory="$TEST_DIR" checkout -f -- \
            src/regression/raise-race.c 2>/dev/null \
            || git -C "$TEST_DIR" checkout -f -- src/regression/raise-race.c 2>/dev/null \
            || true
    fi
    if grep -q 'signal(SIGRTMIN' "$RAISE_RACE" 2>/dev/null; then
        # Insert install() immediately before main; swap signal() registrations.
        tmp="$TARGET_DIR/raise-race.sigaction.c"
        awk '
            /^int main\(void\)$/ && !done {
                print "static int install(int sig, void (*handler)(int))"
                print "{"
                print "\tstruct sigaction sa;"
                print "\tmemset(&sa, 0, sizeof sa);"
                print "\tsa.sa_handler = handler;"
                print "\tsigemptyset(&sa.sa_mask);"
                print "\treturn sigaction(sig, &sa, 0);"
                print "}"
                print ""
                done = 1
            }
            {
                sub(/if \(signal\(SIGRTMIN, handler0\) == SIG_ERR\)/, "if (install(SIGRTMIN, handler0) != 0)")
                sub(/if \(signal\(SIGRTMIN\+1, handler1\) == SIG_ERR\)/, "if (install(SIGRTMIN+1, handler1) != 0)")
                print
            }
        ' "$RAISE_RACE" >"$tmp"
        mv "$tmp" "$RAISE_RACE"
        echo "note: raise-race uses sigaction (glibc/POSIX signal is oneshot)" >&2
    fi
fi

# OrbStack/QEMU aarch64: even with durable handlers, host glibc can still die on
# SIGRTMIN+1. Probe with the same registration style; exclude only when host dies.
if [ "$(uname -m)" = "aarch64" ]; then
    control_src="$TARGET_DIR/raise-race-host-control.c"
    control_bin="$TARGET_DIR/raise-race-host-control"
    cat >"$control_src" <<'EOF'
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile int c0, c1, child;
static void h0(int s) { (void)s; c0++; }
static void h1(int s) {
  (void)s; c1++;
  switch (fork()) { case 0: child = 1; break; default: break; }
}
static int install(int sig, void (*handler)(int)) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = handler;
  sigemptyset(&sa.sa_mask);
  return sigaction(sig, &sa, 0);
}
static void *start(void *a) {
  (void)a;
  for (int i = 0; i < 1000; i++) raise(SIGRTMIN);
  while (c1 < 100 && !child) pause();
  if (child) _exit(0);
  for (int i = 0; i < 100; i++) { int st; if (wait(&st) < 0) break; }
  return 0;
}
int main(void) {
  if (install(SIGRTMIN, h0) != 0) return 2;
  if (install(SIGRTMIN + 1, h1) != 0) return 2;
  pthread_t t;
  pthread_create(&t, 0, start, 0);
  for (int i = 0; i < 100; i++) pthread_kill(t, SIGRTMIN + 1);
  pthread_join(t, 0);
  return c0 == 1000 && c1 == 100 ? 0 : 1;
}
EOF
    if cc -std=c99 -D_POSIX_C_SOURCE=200809L -O0 "$control_src" -o "$control_bin" -lpthread 2>/dev/null; then
        set +e
        timeout -k 1s 5s "$control_bin" >/dev/null 2>&1
        ctl_rc=$?
        set -e
        # 163 = 128+35 (SIGRTMIN+1).
        if [ "$ctl_rc" -eq 163 ]; then
            if [ -f "$RAISE_RACE" ]; then
                echo "note: exclude raise-race on aarch64 (host libc control also killed by SIGRTMIN+1)" >&2
                # Move aside so make never builds or REPORT-passes a stub.
                mv -f "$RAISE_RACE" "$SKIPPED_RAISE"
            fi
        elif [ ! -f "$RAISE_RACE" ] && [ -f "$SKIPPED_RAISE" ]; then
            echo "note: restore raise-race (host libc control no longer dies on SIGRTMIN+1)" >&2
            mv -f "$SKIPPED_RAISE" "$RAISE_RACE"
        fi
    fi
fi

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
