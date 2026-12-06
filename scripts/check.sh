#!/bin/sh
# Runs every verification step for purelibc on Linux.
#
# Requires: cargo, rustfmt, clippy, gcc/clang, readelf and nm (binutils). Use
# scripts/in-docker.sh on a non-Linux host.
#
# Every step runs with warnings denied, because warnings are not acceptable here.
set -eu

cd "$(dirname "$0")/.."
ROOT="$PWD"
# Env RUSTFLAGS replaces `.cargo/config.toml` rustflags entirely — keep
# force-frame-pointers so x86_64 `dlsym(RTLD_NEXT)` caller capture stays valid.
export RUSTFLAGS="-D warnings -C force-frame-pointers=yes"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"

step() {
    printf '\n==> %s\n' "$1"
}

audit_static_elf() {
    bin="$1"
    if readelf -d "$bin" | grep -q '(NEEDED)'; then
        readelf -d "$bin" | grep '(NEEDED)' >&2
        echo "FAIL: binary links shared libraries: $bin" >&2
        exit 1
    fi
    if readelf -l "$bin" | grep -q 'INTERP'; then
        echo "FAIL: binary requests a dynamic loader: $bin" >&2
        exit 1
    fi
    if strings "$bin" | grep -E 'GLIBC_[0-9]|libc\.so\.[0-9]|ld-linux|ld-musl|__libc_start_main' >&2; then
        echo "FAIL: binary references a C library: $bin" >&2
        exit 1
    fi
    undefined="$(nm "$bin" | grep ' U ' || true)"
    if [ -n "$undefined" ]; then
        printf '%s\n' "$undefined" >&2
        echo "FAIL: unresolved symbols in $bin" >&2
        exit 1
    fi
    echo "ok: static ELF clean ($bin)"
}

step "verify pure-Rust repo (no C or Python implementation files)"
# Libc product stays pure Rust. The only allowed `.c` tree is the glibc
# testsuite harness under scripts/glibc-test/ (compiles upstream glibc tests).
FOREIGN_SRCS="$(find . \
    \( -path './target' -o -path './.git' -o -path './scripts/glibc-test' \) -prune -o \
    \( -name '*.c' -o -name '*.py' \) -print)"
if [ -n "$FOREIGN_SRCS" ]; then
    printf '%s\n' "$FOREIGN_SRCS" >&2
    echo "FAIL: unexpected C or Python source files in repository" >&2
    exit 1
fi
echo "ok: zero product .c/.py files (glibc-test harness excluded)"

step "rustfmt"
cargo fmt --all -- --check

step "clippy: all workspace library crates (all targets)"
cargo clippy -p pure-syscall -p purelibc-core -p purelibc-alloc -p purelibc-arch -p purelibc -p libc --all-targets -- -D warnings

step "clippy: static C archive crate"
cargo clippy -p purelibc-archive --lib -- -D warnings

step "clippy: freestanding example"
cargo clippy -p freestanding-hello --bin freestanding-hello -- -D warnings

step "unit tests across all workspace library crates"
timeout -k 2s 30s cargo test -p pure-syscall -p purelibc-core -p purelibc-alloc -p purelibc-arch -p purelibc -p libc

step "build freestanding example (release)"
cargo build -p freestanding-hello --release

BIN="$TARGET_DIR/release/freestanding-hello"

step "no libc crate anywhere in freestanding-hello dependency graph"
if cargo tree -p freestanding-hello -e normal --prefix none | sort -u | grep -E '^libc( |$)'; then
    echo "FAIL: the libc crate is a dependency" >&2
    exit 1
fi
echo "ok: libc crate absent"

step "audit freestanding-hello ELF"
audit_static_elf "$BIN"

step "run freestanding-hello"
timeout -k 1s 10s "$BIN" alpha "beta gamma"
echo "ok: freestanding-hello exit status 0"

step "build and audit static C archive (libpurelibc_c.a)"
cargo build -p purelibc-archive --release
ARCHIVE="$TARGET_DIR/release/libpurelibc_c.a"
if [ ! -f "$ARCHIVE" ]; then
    echo "FAIL: missing $ARCHIVE" >&2
    exit 1
fi
if strings "$ARCHIVE" | grep -E 'GLIBC_[0-9]|libc\.so\.[0-9]|ld-linux|ld-musl|__libc_start_main' >&2; then
    echo "FAIL: archive references glibc or musl" >&2
    exit 1
fi
echo "ok: $ARCHIVE built and free of glibc/musl references"

step "Linux libc drop-in ABI audit"
sh "$ROOT/scripts/glibc-abi-audit.sh" "$ARCHIVE"

C_TMP=""
CARGO_TMP=""
cleanup_tmp() {
    if [ -n "$C_TMP" ] && [ -d "$C_TMP" ]; then
        rm -rf "$C_TMP"
    fi
    if [ -n "$CARGO_TMP" ] && [ -d "$CARGO_TMP" ]; then
        rm -rf "$CARGO_TMP"
    fi
}
trap cleanup_tmp EXIT INT TERM

step "compile, link, audit, and run multi-file C11 project via scripts/purelibc-cc"
C_TMP="$(mktemp -d /tmp/purelibc-c-check.XXXXXX)"

cat > "$C_TMP/mod.c" << 'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fenv.h>
#include <math.h>
#include <search.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int cmp_int(const void *a, const void *b) {
    int va = *(const int *)a;
    int vb = *(const int *)b;
    return (va > vb) - (va < vb);
}

static jmp_buf jump_env;

static void trigger_longjmp(int val) {
    longjmp(jump_env, val);
}

int test_c_module_helpers(void) {
    /* Stack buffer exercises -fstack-protector-strong (__stack_chk_guard / __stack_chk_fail). */
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "val=%d:%.2f", 42, 3.25);
    if (n <= 0 || strcmp(buf, "val=42:3.25") != 0) {
        return 10;
    }

    int parsed = 0;
    double parsed_f = 0.0;
    if (sscanf("99 1.5", "%d %lf", &parsed, &parsed_f) != 2 || parsed != 99 || parsed_f != 1.5) {
        return 11;
    }

    if (fabs(sqrt(16.0) - 4.0) > 1e-12 || fabs(cos(0.0) - 1.0) > 1e-12) {
        return 12;
    }
    if (fesetround(FE_TOWARDZERO) != 0 || fegetround() != FE_TOWARDZERO) {
        return 13;
    }
    (void)fesetround(FE_TONEAREST);

    int arr[5] = {5, 1, 4, 2, 3};
    qsort(arr, 5, sizeof(int), cmp_int);
    int key = 4;
    int *found = bsearch(&key, arr, 5, sizeof(int), cmp_int);
    if (!found || *found != 4 || arr[0] != 1 || arr[4] != 5) {
        return 14;
    }

    int jumped = setjmp(jump_env);
    if (jumped == 0) {
        trigger_longjmp(77);
        return 15;
    }
    if (jumped != 77) {
        return 16;
    }

    struct hsearch_data htab;
    memset(&htab, 0, sizeof(htab));
    if (hcreate_r(16, &htab) == 0) {
        return 17;
    }
    ENTRY item = { .key = "alpha", .data = (void *)(uintptr_t)123 };
    ENTRY *ret = NULL;
    if (hsearch_r(item, ENTER, &ret, &htab) == 0 || !ret || (uintptr_t)ret->data != 123) {
        return 18;
    }
    ENTRY query = { .key = "alpha", .data = NULL };
    ret = NULL;
    if (hsearch_r(query, FIND, &ret, &htab) == 0 || !ret || (uintptr_t)ret->data != 123) {
        return 19;
    }
    hdestroy_r(&htab);
    return 0;
}
EOF

cat > "$C_TMP/main.c" << 'EOF'
#define _GNU_SOURCE
#include <alloca.h>
#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fenv.h>
#include <float.h>
#include <fnmatch.h>
#include <glob.h>
#include <grp.h>
#include <inttypes.h>
#include <langinfo.h>
#include <libgen.h>
#include <limits.h>
#include <link.h>
#include <locale.h>
#include <math.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <regex.h>
#include <sched.h>
#include <search.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/auxv.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sendfile.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <syscall.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>
#include <wchar.h>
#include <wctype.h>

/* ABI layout assertions verified against Linux kernel/Rust definitions. */
#if defined(__x86_64__)
_Static_assert(sizeof(struct stat) == 144, "x86_64 struct stat size");
_Static_assert(sizeof(struct epoll_event) == 12, "x86_64 packed struct epoll_event size");
_Static_assert(sizeof(jmp_buf) == 200, "x86_64 jmp_buf size");
_Static_assert(sizeof(pthread_attr_t) == 56, "x86_64 pthread_attr_t size");
_Static_assert(sizeof(pthread_mutex_t) == 40, "x86_64 pthread_mutex_t size");
_Static_assert(sizeof(pthread_mutexattr_t) == 4, "x86_64 pthread_mutexattr_t size");
_Static_assert(sizeof(pthread_condattr_t) == 4, "x86_64 pthread_condattr_t size");
_Static_assert(sizeof(pthread_barrierattr_t) == 4, "x86_64 pthread_barrierattr_t size");
#elif defined(__aarch64__)
_Static_assert(sizeof(struct stat) == 128, "aarch64 struct stat size");
_Static_assert(sizeof(struct epoll_event) == 16, "aarch64 struct epoll_event size");
_Static_assert(sizeof(jmp_buf) == 312, "aarch64 jmp_buf size");
_Static_assert(sizeof(pthread_attr_t) == 64, "aarch64 pthread_attr_t size");
_Static_assert(sizeof(pthread_mutex_t) == 48, "aarch64 pthread_mutex_t size");
_Static_assert(sizeof(pthread_mutexattr_t) == 8, "aarch64 pthread_mutexattr_t size");
_Static_assert(sizeof(pthread_condattr_t) == 8, "aarch64 pthread_condattr_t size");
_Static_assert(sizeof(pthread_barrierattr_t) == 8, "aarch64 pthread_barrierattr_t size");
#else
#error "unsupported architecture"
#endif

_Static_assert(sizeof(pthread_t) == sizeof(unsigned long), "pthread_t size");
_Static_assert(sizeof(pthread_cond_t) == 48, "pthread_cond_t size");
_Static_assert(sizeof(pthread_rwlock_t) == 56, "pthread_rwlock_t size");
_Static_assert(sizeof(pthread_rwlockattr_t) == 8, "pthread_rwlockattr_t size");
_Static_assert(sizeof(pthread_barrier_t) == 32, "pthread_barrier_t size");
_Static_assert(sizeof(struct statfs) == 120, "struct statfs size");
_Static_assert(sizeof(struct statvfs) == 112, "struct statvfs size");
_Static_assert(sizeof(struct utsname) == 390, "struct utsname size");
_Static_assert(sizeof(struct msghdr) == 56, "struct msghdr size");
_Static_assert(sizeof(struct cmsghdr) == 16, "struct cmsghdr size");
_Static_assert(sizeof(struct sigaction) == 152, "struct sigaction size");
_Static_assert(sizeof(siginfo_t) == 128, "siginfo_t size");

extern int test_c_module_helpers(void);

struct worker_state {
    pthread_mutex_t mu;
    int value;
};

static void *worker_fn(void *arg) {
    struct worker_state *st = (struct worker_state *)arg;
    char stack_buf[32];
    int n = snprintf(stack_buf, sizeof(stack_buf), "tid=%d", 21);
    if (n <= 0 || strcmp(stack_buf, "tid=21") != 0) {
        return NULL;
    }
    pthread_mutex_lock(&st->mu);
    st->value += 21;
    pthread_mutex_unlock(&st->mu);
    return (void *)(uintptr_t)st->value;
}

int main(void) {
    if (test_c_module_helpers() != 0) {
        return 1;
    }

    char *p = (char *)calloc(16, 4);
    if (!p || p[0] != 0 || p[63] != 0) {
        return 2;
    }
    memcpy(p, "purelibc", 9);
    p = (char *)realloc(p, 128);
    if (!p || strcmp(p, "purelibc") != 0) {
        return 3;
    }
    free(p);

    pid_t pid = getpid();
    long sys_pid = syscall(SYS_getpid);
    if (pid <= 0 || pid != (pid_t)sys_pid) {
        return 4;
    }

    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    if (uname(&uts) != 0 || strcmp(uts.sysname, "Linux") != 0) {
        return 5;
    }

    uint8_t rnd[16];
    if (getrandom(rnd, sizeof(rnd), 0) != (ssize_t)sizeof(rnd)) {
        return 6;
    }

    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (efd < 0 || ep < 0) {
        return 7;
    }
    uint64_t inc = 5;
    if (write(efd, &inc, sizeof(inc)) != (ssize_t)sizeof(inc)) {
        return 8;
    }
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.u64 = 0x1234ULL;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, efd, &ev) != 0) {
        return 9;
    }
    struct epoll_event out;
    memset(&out, 0, sizeof(out));
    if (epoll_wait(ep, &out, 1, 100) != 1 || out.data.u64 != 0x1234ULL) {
        return 10;
    }
    fd_set rset;
    FD_ZERO(&rset);
    FD_SET(efd, &rset);
    struct timeval tv = { .tv_sec = 0, .tv_usec = 0 };
    if (select(efd + 1, &rset, NULL, NULL, &tv) != 1 || !FD_ISSET(efd, &rset)) {
        return 11;
    }
    close(ep);
    close(efd);

    struct worker_state st;
    pthread_mutex_init(&st.mu, NULL);
    st.value = 21;
    pthread_t th = 0;
    void *ret = NULL;
    if (pthread_create(&th, NULL, worker_fn, &st) != 0) {
        return 12;
    }
    if (pthread_join(th, &ret) != 0 || (uintptr_t)ret != 42 || st.value != 42) {
        return 13;
    }
    pthread_mutex_destroy(&st.mu);

    regex_t rx;
    if (regcomp(&rx, "^pure[a-z]+$", REG_EXTENDED) != 0) {
        return 14;
    }
    if (regexec(&rx, "purelibc", 0, NULL, 0) != 0) {
        return 15;
    }
    regfree(&rx);

    if (fnmatch("*.rs", "main.rs", 0) != 0) {
        return 16;
    }

    int sv[2] = {-1, -1};
    int pfd[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0 || pipe(pfd) != 0) {
        return 17;
    }
    char cmsg_buf[CMSG_SPACE(sizeof(int))];
    memset(cmsg_buf, 0, sizeof(cmsg_buf));
    char payload = 'X';
    struct iovec iov = { .iov_base = &payload, .iov_len = 1 };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf;
    msg.msg_controllen = sizeof(cmsg_buf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg) {
        return 18;
    }
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &pfd[1], sizeof(int));
    if (sendmsg(sv[0], &msg, 0) != 1 || CMSG_NXTHDR(&msg, cmsg) != NULL) {
        return 19;
    }
    char rx_payload = 0;
    char rx_cmsg[CMSG_SPACE(sizeof(int))];
    memset(rx_cmsg, 0, sizeof(rx_cmsg));
    struct iovec riov = { .iov_base = &rx_payload, .iov_len = 1 };
    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov = &riov;
    rmsg.msg_iovlen = 1;
    rmsg.msg_control = rx_cmsg;
    rmsg.msg_controllen = sizeof(rx_cmsg);
    if (recvmsg(sv[1], &rmsg, 0) != 1 || rx_payload != 'X') {
        return 20;
    }
    struct cmsghdr *rcmsg = CMSG_FIRSTHDR(&rmsg);
    if (!rcmsg || rcmsg->cmsg_level != SOL_SOCKET || rcmsg->cmsg_type != SCM_RIGHTS) {
        return 21;
    }
    int recv_fd = -1;
    memcpy(&recv_fd, CMSG_DATA(rcmsg), sizeof(int));
    if (recv_fd < 0) {
        return 22;
    }
    if (write(recv_fd, "OK", 2) != 2) {
        return 23;
    }
    char pipe_in[2] = {0, 0};
    if (read(pfd[0], pipe_in, 2) != 2 || pipe_in[0] != 'O' || pipe_in[1] != 'K') {
        return 24;
    }
    close(recv_fd);
    close(pfd[0]);
    close(pfd[1]);
    close(sv[0]);
    close(sv[1]);

    printf("C11 integration ok (pid=%d, arch=%s)\n", (int)pid, uts.machine);
    return 0;
}
EOF

"$ROOT/scripts/purelibc-cc" -std=c11 -Wall -Wextra -Werror -O2 -fstack-protector-strong -c "$C_TMP/mod.c" -o "$C_TMP/mod.o"
"$ROOT/scripts/purelibc-cc" -std=c11 -Wall -Wextra -Werror -O2 -fstack-protector-strong -c "$C_TMP/main.c" -o "$C_TMP/main.o"
"$ROOT/scripts/purelibc-cc" -O2 -fstack-protector-strong "$C_TMP/main.o" "$C_TMP/mod.o" -lm -lpthread -ldl -lrt -lc -o "$C_TMP/c_probe"

audit_static_elf "$C_TMP/c_probe"
timeout -k 1s 10s "$C_TMP/c_probe"

step "build, audit, and run Cargo [patch.crates-io] libc consumer"
CARGO_TMP="$(mktemp -d /tmp/purelibc-cargo-check.XXXXXX)"

cat > "$CARGO_TMP/Cargo.toml" << EOF
[package]
name = "cargo-patch-probe"
version = "0.1.0"
edition = "2024"

[dependencies]
libc = { version = "0.2", default-features = false, features = ["export-symbols", "crt"] }
purelibc = { path = "$ROOT/crates/purelibc", features = ["export-symbols", "crt"] }

[patch.crates-io]
libc = { path = "$ROOT/crates/libc-pure" }

[profile.dev]
panic = "abort"

[profile.release]
panic = "abort"
EOF

cat > "$CARGO_TMP/build.rs" << 'EOF'
fn main() {
    println!("cargo::rustc-link-arg-bins=-nostdlib");
    println!("cargo::rustc-link-arg-bins=-static");
    println!("cargo::rustc-link-arg-bins=-no-pie");
}
EOF

mkdir -p "$CARGO_TMP/src"
cat > "$CARGO_TMP/src/main.rs" << 'EOF'
#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[global_allocator]
static ALLOCATOR: purelibc::malloc::Malloc = purelibc::malloc::Malloc;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    libc::abort()
}

#[unsafe(no_mangle)]
pub extern "C" fn main(_argc: libc::c_int, _argv: *mut *mut libc::c_char) -> libc::c_int {
    let pid = libc::getpid();
    let ptr = libc::calloc(8, 8).cast::<u8>();
    if ptr.is_null() {
        return 1;
    }
    libc::srand(123);
    let _r = libc::rand();
    // SAFETY: `ptr` is a 64-byte zeroed allocation from `calloc`, and `uts` is stack-allocated.
    unsafe {
        let sys_pid = libc::syscall(libc::SYS_getpid) as libc::pid_t;
        if pid != sys_pid || *ptr.add(7) != 0 {
            return 2;
        }
        if libc::atoi(c"42".as_ptr()) != 42 {
            return 3;
        }
        libc::free(ptr.cast());
        let mut uts: libc::utsname = core::mem::zeroed();
        if libc::uname(&mut uts) != 0 {
            return 4;
        }
        let msg = b"Cargo [patch.crates-io] libc integration ok\n";
        let _ = libc::write(libc::STDOUT_FILENO, msg.as_ptr().cast(), msg.len());
    }
    0
}
EOF

cargo build --offline --manifest-path "$CARGO_TMP/Cargo.toml" --release --target-dir "$CARGO_TMP/target"
CARGO_BIN="$CARGO_TMP/target/release/cargo-patch-probe"
audit_static_elf "$CARGO_BIN"
timeout -k 1s 10s "$CARGO_BIN"

