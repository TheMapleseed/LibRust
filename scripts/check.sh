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
    # purelibc defines `__libc_start_main` itself (for glibc's crt1.o); a
    # reference to another C library's copy is caught as unresolved below.
    if strings "$bin" | grep -E 'GLIBC_[0-9]' >&2; then
        echo "FAIL: binary references a C library: $bin" >&2
        exit 1
    fi
    # Strong global references only: the linker resolves a local undefined entry
    # (such as a hidden weak `_DYNAMIC` in a non-PIE static link) to 0 itself.
    undefined="$(readelf -sW "$bin" | awk '$7 == "UND" && $5 == "GLOBAL" { print $8 }')"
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

step "PURELIBC_* runtime hooks must not use plain getenv"
# Harness env overrides belong behind secure_getenv (+ harness-hooks). Plain
# getenv(c"PURELIBC_…") would survive AT_SECURE for anything that reads env
# before scrub, and bypasses the house rule in docs/security-policy.kdl.
if grep -R --include='*.rs' -n 'getenv(c"PURELIBC_' crates \
    | grep -v '/tests' \
    | grep -v '#\[cfg(test)\]' \
    | grep -v 'secure_getenv' \
    | grep -q .; then
    grep -R --include='*.rs' -n 'getenv(c"PURELIBC_' crates >&2 || true
    echo "FAIL: product code must not call getenv(c\"PURELIBC_…\")" >&2
    exit 1
fi
echo "ok: no plain getenv(PURELIBC_*) in product crates"

step "rustfmt"
cargo fmt --all -- --check

step "clippy: all workspace library crates (all targets)"
cargo clippy -p pure-syscall -p purelibc-core -p purelibc-alloc -p purelibc-arch -p purelibc -p libc --all-targets -- -D warnings

step "clippy: static C archive crate"
cargo clippy -p purelibc-archive --lib -- -D warnings

step "clippy: freestanding example"
cargo clippy -p freestanding-hello --bin freestanding-hello -- -D warnings

step "clippy: whole workspace, all targets and features"
cargo clippy --workspace --all-targets --all-features -- -D warnings

step "unit tests across all workspace library crates"
# Build first so the time limit bounds only the tests (a hung test), not compilation.
cargo test --no-run -p pure-syscall -p purelibc-core -p purelibc-alloc -p purelibc-arch -p purelibc -p libc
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
# Force a production (no harness-hooks) archive and stamp it so purelibc-cc
# cannot reuse a prior glibc-test harness build by accident.
PURELIBC_HARNESS_HOOKS=0 PURELIBC_REBUILD=1 \
    cargo build -p purelibc-archive --release
printf 'default\n' >"$TARGET_DIR/release/.purelibc-archive.features"
ARCHIVE="$TARGET_DIR/release/libpurelibc_c.a"
if [ ! -f "$ARCHIVE" ]; then
    echo "FAIL: missing $ARCHIVE" >&2
    exit 1
fi
if strings "$ARCHIVE" | grep -F 'PURELIBC_SELF_EXE' >/dev/null; then
    echo "FAIL: $ARCHIVE contains PURELIBC_SELF_EXE (harness-hooks leaked into production archive)" >&2
    exit 1
fi
echo "ok: production archive has no harness-hooks"
if strings "$ARCHIVE" | grep -E 'GLIBC_[0-9]' >&2; then
    echo "FAIL: archive references glibc symbol versions" >&2
    exit 1
fi
# glibc's crt1.o enters through `__libc_start_main`, which purelibc provides.
if ! nm "$ARCHIVE" 2>/dev/null | grep -q ' T __libc_start_main$'; then
    echo "FAIL: archive does not define __libc_start_main" >&2
    exit 1
fi
# Every symbol the archive leaves undefined must come from Rust core, the
# compiler runtime, the linker, or the program itself; never a host C library.
ARCHIVE_DEFS="$(mktemp /tmp/purelibc-archive-defs.XXXXXX)"
nm -g --defined-only "$ARCHIVE" 2>/dev/null | awk 'NF >= 3 { print $3 }' | sort -u > "$ARCHIVE_DEFS"
ARCHIVE_EXTERNAL="$(nm -g --undefined-only "$ARCHIVE" 2>/dev/null | awk '$1 == "U" { print $2 }' \
    | sort -u | comm -23 - "$ARCHIVE_DEFS" \
    | grep -Ev '^(_R[0-9A-Za-z_]+|__(preinit|init|fini)_array_(start|end)|main|__(u?divti3|u?modti3|multi3|udivmodti4))$' \
    || true)"
rm -f "$ARCHIVE_DEFS"
if [ -n "$ARCHIVE_EXTERNAL" ]; then
    printf '%s\n' "$ARCHIVE_EXTERNAL" >&2
    echo "FAIL: archive depends on symbols outside purelibc, Rust core and the toolchain" >&2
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
#include <ctype.h>
#include <errno.h>
#include <fenv.h>
#include <locale.h>
#include <math.h>
#include <search.h>
#include <setjmp.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <limits.h>
#include <obstack.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wchar.h>

#define obstack_chunk_alloc malloc
#define obstack_chunk_free free

extern int _obstack_allocated_p(struct obstack *, void *);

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

/* glibc's <ctype.h> macros index the tables behind __ctype_b_loc,
   __ctype_tolower_loc, __ctype_toupper_loc and locale_t's head directly. */
int test_c_module_ctype(void) {
    if (!isalpha('a') || isalpha('1') || !isdigit('7') || !isxdigit('F') || !isspace('\v')
        || isprint('\n') || !ispunct('!') || !isupper('Q') || !islower('q')
        || !isblank('\t') || !iscntrl(0x7f) || !isgraph('~') || !isalnum('z')) {
        return 30;
    }
    if (isalpha(EOF) || tolower(EOF) != EOF || toupper(EOF) != EOF) {
        return 31;
    }
    if (toupper('m') != 'M' || tolower('M') != 'm' || toupper(0xe4) != 0xe4) {
        return 32;
    }
    signed char high = (signed char)0xe4;
    if (isalpha(high) || toupper(high) != 0xe4) {
        return 33;
    }
    locale_t latin1 = newlocale(LC_CTYPE_MASK, "de_DE.ISO-8859-1", (locale_t)0);
    if (latin1 == (locale_t)0) {
        return 34;
    }
    if (!isalpha_l(0xe4, latin1) || !islower_l(0xe4, latin1) || toupper_l(0xe4, latin1) != 0xc4
        || isalpha(0xe4)) {
        return 35;
    }
    locale_t prev = uselocale(latin1);
    int ok = isalpha(0xe4) && toupper(0xe4) == 0xc4 && tolower(0xc4) == 0xe4
             && isalpha(high) && toupper(high) == 0xc4 && toupper('a') == 'A';
    uselocale(prev);
    freelocale(latin1);
    if (!ok) {
        return 36;
    }
    if (isalpha(0xe4) || toupper(0xe4) != 0xe4) {
        return 37;
    }
    return 0;
}

/* Under _FORTIFY_SOURCE the headers route calls whose destination size is
   known but whose length is not through the __*_chk entry points; each must
   behave exactly like the unchecked function when the call fits. */
static volatile size_t fortify_len = 3;
static volatile int fortify_oflag = O_RDONLY;

int test_c_module_fortify(void) {
    char buf[32];
    int cnt = 0;
    if (snprintf(buf, sizeof(buf), "ab%ncd", &cnt) != 4 || cnt != 2 || strcmp(buf, "abcd") != 0) {
        return 40;
    }
    if (sprintf(buf, "%2$s-%1$s", "x", "y") != 3 || strcmp(buf, "y-x") != 0) {
        return 41;
    }
    char text[] = "first\nsecond\n";
    char line[8];
    FILE *f = fmemopen(text, sizeof(text) - 1, "r");
    if (!f || !fgets(line, sizeof(line), f) || strcmp(line, "first\n") != 0) {
        return 42;
    }
    size_t got = fread(line, 1, fortify_len, f);
    fclose(f);
    if (got != 3 || memcmp(line, "sec", 3) != 0) {
        return 43;
    }
    wchar_t wbuf[8];
    wcsncpy(wbuf, L"wide", fortify_len + 5);
    if (wcscmp(wbuf, L"wide") != 0) {
        return 44;
    }
    char mb[MB_LEN_MAX];
    mbstate_t st;
    memset(&st, 0, sizeof(st));
    if (wcrtomb(mb, L'q', &st) != 1 || mb[0] != 'q') {
        return 45;
    }
    unsigned char addr[4];
    if (inet_pton(AF_INET, "10.1.2.3", addr) != 1 || addr[0] != 10 || addr[3] != 3) {
        return 46;
    }
    char host[256];
    if (gethostname(host, fortify_len + 200) != 0) {
        return 47;
    }
    int fd = open("/dev/null", fortify_oflag);
    if (fd < 0) {
        return 48;
    }
    char rb[4];
    ssize_t rd = read(fd, rb, fortify_len);
    close(fd);
    if (rd != 0) {
        return 49;
    }

    struct obstack ob;
    obstack_init(&ob);
    obstack_grow(&ob, "id=", 3);
    if (obstack_printf(&ob, "%d/%s", 42, "ok") != 5) {
        return 50;
    }
    for (int i = 0; i < 2000; i++) {
        obstack_1grow(&ob, 'z');
    }
    obstack_1grow(&ob, '\0');
    char *joined = obstack_finish(&ob);
    if (strncmp(joined, "id=42/ok", 8) != 0 || strlen(joined) != 2008 || joined[2007] != 'z'
        || !_obstack_allocated_p(&ob, joined)) {
        return 51;
    }
    obstack_free(&ob, NULL);
    return 0;
}
EOF

cat > "$C_TMP/fortify_die.c" << 'EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>

/* A fortified call that overflows at run time must end the process with
   glibc's diagnostic and SIGABRT; a %n directive in a writable format must
   be refused the same way. */
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "percent-n") == 0) {
        char fmt[8];
        int cnt = 0;
        strcpy(fmt, "%n");
        printf(fmt, &cnt);
        return 0;
    }
    char buf[8];
    size_t len = strlen(argv[0]) + sizeof(buf);
    memcpy(buf, argv[0], len);
    puts(buf);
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
#include <stdbit.h>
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
#include <sys/fanotify.h>
#include <sys/fsuid.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/ioprio.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/personality.h>
#include <sys/pidfd.h>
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
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/timex.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/vlimit.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <syscall.h>
#include <termios.h>
#include <threads.h>
#include <time.h>
#include <ttyent.h>
#include <ulimit.h>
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
extern int test_c_module_ctype(void);
extern int test_c_module_fortify(void);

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

/* Process globals published under several names, as glibc does. */
extern char **environ;
extern char **__environ;
extern char **_environ;
extern char *__progname;
extern char *__progname_full;
extern char *program_invocation_name;
extern char *program_invocation_short_name;
extern void *__libc_stack_end;

static int exit_handler_ran;

static void probe_exit_handler(void) {
    exit_handler_ran = 1;
}

/* glibc runs atexit handlers, then destructors, then flushes stdio: buffered
   output written here must still reach the file. */
__attribute__((destructor)) static void probe_destructor(void) {
    printf(exit_handler_ran ? "exit order ok\n" : "exit order wrong\n");
}

static int test_startup_globals(void) {
    int local = 0;
    if (&__environ != &environ || &_environ != &environ || environ == NULL) {
        return 57;
    }
    if (&__progname != &program_invocation_short_name
        || &__progname_full != &program_invocation_name
        || strcmp(__progname, "c_probe") != 0
        || strstr(__progname_full, "/c_probe") == NULL) {
        return 58;
    }
    if (__libc_stack_end == NULL || (char *)__libc_stack_end <= (char *)&local) {
        return 59;
    }
    if (atexit(probe_exit_handler) != 0) {
        return 60;
    }
    return 0;
}

#define XID_THREADS 8
#define XID_ID 65534

static pthread_barrier_t xid_changed;

/* Raw system calls: Linux credentials are per thread, so these show whether
   the broadcast reached this thread rather than what libc remembers. */
static void *xid_reader(void *arg) {
    (void)arg;
    pthread_barrier_wait(&xid_changed);
    long ok = syscall(SYS_geteuid) == XID_ID && syscall(SYS_getegid) == XID_ID;
    return (void *)ok;
}

/* POSIX credentials are per process: every thread must see a set*id made by
   any one of them. Runs in a child so the probe keeps its own credentials. */
static int test_setxid_broadcast(void) {
    if (SIGRTMIN != 34 || SIGRTMAX != 64) {
        return 52;
    }
    sigset_t set;
    sigemptyset(&set);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    if (sigaddset(&set, 32) != -1 || errno != EINVAL || sigaddset(&set, 33) != -1
        || sigaction(33, &sa, NULL) != -1 || errno != EINVAL || sigaddset(&set, 34) != 0) {
        return 53;
    }
    if (geteuid() != 0) {
        fputs("setxid probe must run as root\n", stderr);
        return 54;
    }
    pid_t child = fork();
    if (child < 0) {
        return 55;
    }
    if (child == 0) {
        pthread_t th[XID_THREADS];
        if (pthread_barrier_init(&xid_changed, NULL, XID_THREADS + 1) != 0) {
            _exit(1);
        }
        for (int i = 0; i < XID_THREADS; i++) {
            if (pthread_create(&th[i], NULL, xid_reader, NULL) != 0) {
                _exit(2);
            }
        }
        if (setegid(XID_ID) != 0 || seteuid(XID_ID) != 0) {
            _exit(3);
        }
        if (syscall(SYS_geteuid) != XID_ID || syscall(SYS_getegid) != XID_ID) {
            _exit(4);
        }
        pthread_barrier_wait(&xid_changed);
        for (int i = 0; i < XID_THREADS; i++) {
            void *ok = NULL;
            if (pthread_join(th[i], &ok) != 0 || ok != (void *)1) {
                _exit(5);
            }
        }
        _exit(0);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 56;
    }
    return 0;
}

/* The parenthesised names bypass <stdbit.h>'s inline macros and reach the
   exported functions. */
static int test_stdbit(void) {
    if ((stdc_leading_zeros_uc)(1) != 7 || (stdc_leading_ones_us)(0xff00) != 8
        || (stdc_trailing_zeros_ui)(0) != 32 || (stdc_trailing_ones_ul)(7) != 3
        || (stdc_first_leading_zero_ull)(~0ULL) != 0 || (stdc_first_leading_one_ui)(1) != 32
        || (stdc_first_trailing_zero_uc)(0x0f) != 5 || (stdc_first_trailing_one_ul)(8) != 4
        || (stdc_count_zeros_us)(0) != 16 || (stdc_count_ones_ull)(~0ULL) != 64
        || !(stdc_has_single_bit_ui)(1U << 31) || (stdc_has_single_bit_uc)(0)
        || (stdc_bit_width_ul)(255) != 8) {
        return 61;
    }
    if ((stdc_bit_floor_ui)(1000) != 512 || (stdc_bit_floor_uc)(0) != 0
        || (stdc_bit_ceil_uc)(129) != 0 || (stdc_bit_ceil_us)(0) != 1
        || (stdc_bit_ceil_ull)(5) != 8 || (stdc_bit_ceil_ul)(~0UL) != 0) {
        return 62;
    }
    return 0;
}

static mtx_t c11_mu;
static cnd_t c11_cv;
static tss_t c11_key;
static once_flag c11_once = ONCE_FLAG_INIT;
static int c11_once_runs;
static int c11_shared;
static int c11_dtor_runs;

static void c11_once_fn(void) {
    c11_once_runs++;
}

static void c11_tss_dtor(void *value) {
    if (value == &c11_shared) {
        __atomic_fetch_add(&c11_dtor_runs, 1, __ATOMIC_SEQ_CST);
    }
}

static int c11_worker(void *arg) {
    call_once(&c11_once, c11_once_fn);
    if (tss_get(c11_key) != NULL || tss_set(c11_key, &c11_shared) != thrd_success) {
        return -1;
    }
    mtx_lock(&c11_mu);
    c11_shared += (int)(intptr_t)arg;
    cnd_signal(&c11_cv);
    mtx_unlock(&c11_mu);
    /* A negative result must survive the int -> void * -> int round trip. */
    thrd_exit(-(int)(intptr_t)arg);
}

static int test_c11_threads(void) {
    if (mtx_init(&c11_mu, mtx_plain | mtx_recursive) != thrd_success
        || cnd_init(&c11_cv) != thrd_success || tss_create(&c11_key, c11_tss_dtor) != thrd_success) {
        return 63;
    }
    if (mtx_lock(&c11_mu) != thrd_success || mtx_trylock(&c11_mu) != thrd_success
        || mtx_unlock(&c11_mu) != thrd_success) {
        return 63;
    }
    /* Still held once: the workers wait for the cnd_wait below to release it. */
    thrd_t th[4];
    for (int i = 0; i < 4; i++) {
        if (thrd_create(&th[i], c11_worker, (void *)(intptr_t)(i + 1)) != thrd_success) {
            return 64;
        }
    }
    while (c11_shared != 10) {
        if (cnd_wait(&c11_cv, &c11_mu) != thrd_success) {
            return 64;
        }
    }
    mtx_unlock(&c11_mu);
    for (int i = 0; i < 4; i++) {
        int res = 0;
        if (thrd_join(th[i], &res) != thrd_success || res != -(i + 1)) {
            return 64;
        }
    }
    struct timespec now, deadline = { 0, 0 };
    timespec_get(&now, TIME_UTC);
    if (c11_once_runs != 1 || c11_dtor_runs != 4 || thrd_equal(thrd_current(), thrd_current()) == 0
        || mtx_timedlock(&c11_mu, &deadline) != thrd_success
        || cnd_timedwait(&c11_cv, &c11_mu, &deadline) != thrd_timedout
        || mtx_unlock(&c11_mu) != thrd_success
        || thrd_sleep(&(struct timespec){ 0, 1000 }, NULL) != 0 || now.tv_sec == 0) {
        return 64;
    }
    tss_delete(c11_key);
    cnd_destroy(&c11_cv);
    mtx_destroy(&c11_mu);
    return 0;
}

static volatile sig_atomic_t legacy_hits;

static void legacy_handler(int sig) {
    (void)sig;
    legacy_hits++;
}

/* GNU set algebra and the BSD / System V interfaces glibc still exports. */
static int test_legacy_signals(void) {
    sigset_t a, b, c;
    /* The library rejects a null destination with EINVAL; reach it through a
       volatile so the compile-time nonnull diagnostic does not apply. */
    sigset_t *volatile null_set = NULL;
    sigemptyset(&a);
    sigemptyset(&b);
    sigaddset(&a, SIGUSR1);
    sigaddset(&a, SIGUSR2);
    sigaddset(&b, SIGUSR2);
    if (sigisemptyset(&b) != 0 || sigandset(&c, &a, &b) != 0 || sigismember(&c, SIGUSR1) != 0
        || sigismember(&c, SIGUSR2) != 1 || sigorset(&c, &a, &b) != 0
        || sigismember(&c, SIGUSR1) != 1 || sigandset(null_set, &a, &b) != -1 || errno != EINVAL) {
        return 65;
    }
    sigemptyset(&c);
    if (sigisemptyset(&c) != 1 || sigfillset(&c) != 0 || sigisemptyset(&c) != 0) {
        return 65;
    }
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    /* glibc's sigmask(sig) is (1 << (sig - 1)); the macro itself warns. */
    const int usr1_bit = 1 << (SIGUSR1 - 1);
    int old = sigblock(usr1_bit);
    if (old == -1 || (siggetmask() & usr1_bit) == 0 || sigsetmask(old) == -1
        || (siggetmask() & usr1_bit) != 0) {
        return 66;
    }
#pragma GCC diagnostic pop
    /* sysv_signal handlers are one-shot and non-restarting. The reset itself is
       done by the kernel (x86-64 emulators such as Rosetta skip it), so check
       the flags the library installs. */
    struct sigaction sa;
    if (sysv_signal(SIGUSR1, legacy_handler) == SIG_ERR || sigaction(SIGUSR1, NULL, &sa) != 0
        || sa.sa_handler != legacy_handler
        || (sa.sa_flags & (SA_RESETHAND | SA_NODEFER | SA_RESTART)) != (SA_RESETHAND | SA_NODEFER)
        || gsignal(SIGUSR1) != 0 || legacy_hits != 1
        || sysv_signal(0, legacy_handler) != SIG_ERR || errno != EINVAL) {
        return 67;
    }
    signal(SIGUSR1, SIG_DFL);
    /* ssignal is bsd_signal: persistent and restarting. */
    if (ssignal(SIGUSR2, legacy_handler) == SIG_ERR || gsignal(SIGUSR2) != 0 || legacy_hits != 2
        || sigaction(SIGUSR2, NULL, &sa) != 0 || sa.sa_handler != legacy_handler
        || (sa.sa_flags & SA_RESTART) == 0) {
        return 68;
    }
    signal(SIGUSR1, SIG_DFL);
    signal(SIGUSR2, SIG_DFL);
    return 0;
}

/* Runs FN in a child process (so it may close descriptors, exec, or change
   stdio state) and reports whether the child exited with status 0. */
static int in_child(int (*fn)(void)) {
    pid_t pid = fork();
    if (pid == 0) {
        _exit(fn());
    }
    int status = 0;
    struct rusage ru;
    return pid > 0 && wait3(&status, 0, &ru) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int child_closefrom(void) {
    int fd = open("/dev/null", O_RDONLY);
    if (fd < 3 || dup2(fd, 40) != 40) {
        return 1;
    }
    closefrom(3);
    return fcntl(fd, F_GETFD) != -1 || errno != EBADF || fcntl(40, F_GETFD) != -1 || fcntl(2, F_GETFD) == -1;
}

static int child_execveat(void) {
    char *argv[] = { "true", NULL };
    execveat(AT_FDCWD, "/bin/true", argv, environ, 0);
    return 1;
}

static int child_fcloseall(void) {
    FILE *f = fopen("/dev/null", "w");
    return f == NULL || fputs("x", f) < 0 || fcloseall() != 0 || fputs("y", f) < 0;
}

/* POSIX / BSD / GNU odds and ends, each against glibc's documented result. */
static int test_misc_functions(void) {
    if ((gnu_dev_major)((gnu_dev_makedev)(0x12345, 0x6789a)) != 0x12345
        || (gnu_dev_minor)((gnu_dev_makedev)(0x12345, 0x6789a)) != 0x6789a
        || (gnu_dev_makedev)(8, 1) != 0x801 || dysize(2000) != 366 || dysize(1900) != 365) {
        return 69;
    }
    char frob[] = "purelibc";
    memfrob(memfrob(frob, sizeof frob), sizeof frob);
    wchar_t hay[] = L"needle in haystack";
    if (strcmp(frob, "purelibc") != 0 || wcswcs(hay, L"hay") != hay + 10
        || rpmatch("yes") != 1 || rpmatch("No") != 0 || rpmatch("maybe") != -1) {
        return 70;
    }
    char tmpl[] = "/tmp/misc-XXXXXX.dat";
    int fd = mkstemps64(tmpl, 4);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "w+");
    char fbuf[64];
    if (f == NULL) {
        return 71;
    }
    setbuffer(f, fbuf, sizeof fbuf);
    if (putw(-559038737, f) != 0 || putw(7, f) != 0 || fseek(f, 0, SEEK_SET) != 0
        || getw(f) != -559038737 || getw(f) != 7 || getw(f) != EOF || !feof(f)) {
        return 71;
    }
    struct timeval tv[2] = { { 1000000000, 250000 }, { 1000000001, 500000 } };
    struct stat st;
    if (futimes(fileno(f), tv) != 0 || fstat(fileno(f), &st) != 0
        || st.st_atim.tv_sec != 1000000000 || st.st_atim.tv_nsec != 250000000
        || st.st_mtim.tv_nsec != 500000000 || lutimes(tmpl, NULL) != 0
        || futimesat(AT_FDCWD, tmpl, tv) != 0 || posix_fadvise64(fileno(f), 0, 0, POSIX_FADV_NORMAL) != 0) {
        return 72;
    }
    fclose(f);
    unlink(tmpl);
    int pipefd[2];
    if (pipe(pipefd) != 0 || isfdtype(pipefd[0], S_IFIFO) != 1 || isfdtype(pipefd[0], S_IFREG) != 0) {
        return 73;
    }
    close(pipefd[0]);
    close(pipefd[1]);
    if (isfdtype(pipefd[0], S_IFIFO) != -1 || euidaccess("/", R_OK | X_OK) != 0 || eaccess("/", F_OK) != 0
        || euidaccess("/nonexistent", F_OK) != -1 || getdtablesize() <= 0) {
        return 74;
    }
    char *cwd = get_current_dir_name();
    char cwd2[4096];
    if (cwd == NULL || getcwd(cwd2, sizeof cwd2) == NULL || strcmp(cwd, cwd2) != 0) {
        return 75;
    }
    free_sized(cwd, strlen(cwd) + 1);
    unsigned cpu = ~0U, node = ~0U;
    struct rlimit fsize;
    if (getcpu(&cpu, &node) != 0 || cpu == ~0U || node == ~0U || getrlimit(RLIMIT_FSIZE, &fsize) != 0
        || ulimit(UL_GETFSIZE) != (fsize.rlim_cur == RLIM_INFINITY ? LONG_MAX : (long)(fsize.rlim_cur / 512))
        || ulimit(99) != -1 || errno != EINVAL) {
        return 76;
    }
    if (ualarm(900000, 0) != 0) {
        return 77;
    }
    useconds_t left = ualarm(0, 0);
    if (left == 0 || left > 900000) {
        return 77;
    }
    char who[L_cuserid];
    struct passwd *pw = getpwuid(geteuid());
    if (pw == NULL || strncmp(cuserid(who), pw->pw_name, L_cuserid - 1) != 0
        || cuserid(NULL) == NULL || tmpnam_r(NULL) != NULL) {
        return 78;
    }
    int dfd = open(".", O_RDONLY | O_DIRECTORY);
    char dents[1024];
    off_t base = -1;
    if (dfd < 0 || getdents64(dfd, dents, sizeof dents) <= 0 || lseek(dfd, 0, SEEK_SET) != 0
        || getdirentries(dfd, dents, sizeof dents, &base) <= 0 || base != 0) {
        return 79;
    }
    close(dfd);
    int pt = getpt();
    if (pt < 0 || grantpt(pt) != 0) {
        return 80;
    }
    close(pt);
    if (!in_child(child_closefrom) || !in_child(child_execveat) || !in_child(child_fcloseall)) {
        return 81;
    }
    return 0;
}

static int child_getpass(void) {
    int fds[2];
    int null_fd = open("/dev/null", O_WRONLY);
    if (pipe(fds) != 0 || null_fd < 0 || write(fds[1], "s3cret\nrest\n", 12) != 12
        || dup2(fds[0], 0) != 0 || dup2(null_fd, 2) != 2) {
        return 1;
    }
    close(fds[1]);
    char *pw = getpass("password: ");
    return pw == NULL || strcmp(pw, "s3cret") != 0;
}

/* /etc/ttys, /etc/shells and getpass. */
static int test_legacy_databases(void) {
    int have_ttys = access("/etc/ttys", R_OK) == 0;
    if (setttyent() != have_ttys || (!have_ttys && getttyent() != NULL) || endttyent() != 1
        || (!have_ttys && getttynam("console") != NULL) || (!have_ttys && ttyslot() != 0)) {
        return 88;
    }
    char first[256] = "";
    int count = 0;
    for (char *sh; (sh = getusershell()) != NULL; count++) {
        if (sh[0] != '/' || strchr(sh, ' ') != NULL || strchr(sh, '#') != NULL) {
            return 89;
        }
        if (count == 0) {
            snprintf(first, sizeof first, "%s", sh);
        }
    }
    setusershell();
    char *again = getusershell();
    endusershell();
    if (count == 0 || again == NULL || strcmp(again, first) != 0) {
        return 89;
    }
    if (!in_child(child_getpass)) {
        return 90;
    }
    return 0;
}

/* ecvt / fcvt / gcvt and the long double q forms, against glibc's
   misc/tst-efgcvt vectors; the q calls cross the long double argument ABI. */
static int test_efgcvt(void) {
    int decpt = 0, sign = 0;
    char buf[64];
    char *p = ecvt(-12.0, 5, &decpt, &sign);
    if (strcmp(p, "12000") != 0 || decpt != 2 || sign != 1) {
        return 82;
    }
    p = fcvt(0.02, 4, &decpt, &sign);
    if (strcmp(p, "200") != 0 || decpt != -1 || sign != 0) {
        return 82;
    }
    p = ecvt(0x1p-1074, 3, &decpt, &sign);
    if (strcmp(p, "494") != 0 || decpt != -323 || strcmp(gcvt(0.1, 30, buf), "0.10000000000000001") != 0) {
        return 83;
    }
    if (ecvt_r(123.456, 10, &decpt, &sign, buf, 1) != -1 || fcvt_r(100.0, -2, &decpt, &sign, buf, 3) != -1
        || fcvt_r(100.0, -2, &decpt, &sign, buf, 4) != 0 || strcmp(buf, "100") != 0 || decpt != 3) {
        return 84;
    }
    p = qecvt(-12.0L, 5, &decpt, &sign);
    if (strcmp(p, "12000") != 0 || decpt != 2 || sign != 1) {
        return 85;
    }
    p = qfcvt(322.5L, 16, &decpt, &sign);
    if (strcmp(p, "3225000000000000000") != 0 || decpt != 3 || sign != 0
        || strcmp(qgcvt(-1234.5L, 30, buf), "-1234.5") != 0) {
        return 86;
    }
    if (qecvt_r(0.01L, 2, &decpt, &sign, buf, sizeof buf) != 0 || strcmp(buf, "10") != 0 || decpt != -1
        || qfcvt_r(126.71L, -4, &decpt, &sign, buf, sizeof buf) != 0 || strcmp(buf, "100") != 0
        || decpt != 3 || qecvt_r(123.456L, 10, &decpt, &sign, buf, 1) != -1) {
        return 87;
    }
    return 0;
}

/* Compatibility-only symbols that current headers no longer declare. */
extern int stime(const time_t *);
extern int sysctl(int *, int, void *, size_t *, void *, size_t);
extern void *sstk(int);
extern int isastream(int);
extern int getmsg(int, void *, void *, int *);
extern int bdflush(int, long);
struct vtimes {
    int vm_utime, vm_stime;
    unsigned int vm_idsrss, vm_ixrss;
    int vm_maxrss, vm_majflt, vm_minflt, vm_nswap, vm_inblk, vm_oublk;
};
extern int vtimes(struct vtimes *, struct vtimes *);

/* A system call the sandbox may refuse or an older kernel may lack. */
static int unavailable(int err) {
    return err == ENOSYS || err == EPERM || err == EACCES || err == EOPNOTSUPP;
}

/* Linux system call wrappers: pidfd, memory, vector I/O, scheduling and the
   obsolete interfaces glibc still exports. */
static int test_linux_interfaces(void) {
    int pidfd = pidfd_open(getpid(), 0);
    if (pidfd >= 0) {
        if (pidfd_getpid(pidfd) != getpid() || pidfd_send_signal(pidfd, 0, NULL, 0) != 0) {
            return 91;
        }
        int dupfd = pidfd_getfd(pidfd, 2, 0);
        if (dupfd >= 0) {
            close(dupfd);
        } else if (!unavailable(errno)) {
            return 91;
        }
        close(pidfd);
    } else if (!unavailable(errno)) {
        return 91;
    }
    if (pidfd_getpid(-1) != -1 || errno != EBADF) {
        return 91;
    }

    char src[16] = "process_vm_read", dst[16] = { 0 };
    struct iovec local = { dst, sizeof dst }, remote = { src, sizeof src };
    ssize_t copied = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
    if (copied >= 0 ? (copied != 16 || memcmp(dst, src, 16) != 0) : !unavailable(errno)) {
        return 92;
    }

    char path[] = "/tmp/purelibc-v2-XXXXXX";
    int fd = mkstemp(path);
    char a[3] = "abc", b[3] = { 0 };
    struct iovec wv = { a, 3 }, rv = { b, 3 };
    if (fd < 0 || pwritev2(fd, &wv, 1, -1, 0) != 3 || lseek(fd, 0, SEEK_CUR) != 3
        || preadv2(fd, &rv, 1, 0, 0) != 3 || memcmp(a, b, 3) != 0 || lseek(fd, 0, SEEK_CUR) != 3
        || preadv64v2(fd, &rv, 1, 0, -1) != -1) {
        return 93;
    }

    long page = sysconf(_SC_PAGESIZE);
    unsigned char *mem = mmap(NULL, (size_t) page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned char vec = 0;
    if (mem == MAP_FAILED) {
        return 94;
    }
    mem[0] = 1;
    if (mincore(mem, (size_t) page, &vec) != 0 || (vec & 1) == 0) {
        return 94;
    }
    if (mlock2(mem, (size_t) page, 0) == 0) {
        munlock(mem, (size_t) page);
    } else if (errno != ENOMEM && !unavailable(errno)) {
        return 94;
    }
    if (pkey_get(-1) != -1 || errno != EINVAL || pkey_set(16, 0) != -1 || errno != EINVAL
        || pkey_mprotect(mem, (size_t) page, PROT_READ | PROT_WRITE, -1) != 0) {
        return 95;
    }
    int key = pkey_alloc(0, 0);
    if (key >= 0) {
        if (pkey_get(key) != 0 || pkey_set(key, PKEY_DISABLE_WRITE) != 0 || pkey_get(key) != PKEY_DISABLE_WRITE
            || pkey_set(key, 0) != 0 || pkey_mprotect(mem, (size_t) page, PROT_READ | PROT_WRITE, key) != 0
            || pkey_free(key) != 0) {
            return 95;
        }
    }
    munmap(mem, (size_t) page);

    struct sched_attr attr;
    memset(&attr, 0, sizeof attr);
    if (sched_getattr(0, &attr, sizeof attr, 0) == 0) {
        if (attr.size == 0 || attr.sched_policy != SCHED_OTHER) {
            return 96;
        }
        attr.sched_flags = 0;
        if (sched_setattr(0, &attr, 0) != 0 && !unavailable(errno)) {
            return 96;
        }
    } else if (!unavailable(errno)) {
        return 96;
    }

    if (personality(0xffffffff) < 0 || setfsuid((uid_t) -1) != (int) geteuid()
        || setfsgid((gid_t) -1) != (int) getegid() || ioprio_get(IOPRIO_WHO_PROCESS, 0) < 0) {
        return 97;
    }
    if (isastream(fd) != 0 || isastream(-1) != -1 || errno != EBADF || getmsg(fd, NULL, NULL, NULL) != -1
        || errno != ENOSYS || sstk(1) != (void *) -1 || errno != ENOSYS || bdflush(0, 0) != -1
        || errno != ENOSYS || sysctl(NULL, 0, NULL, NULL, NULL, 0) != -1 || errno != ENOSYS) {
        return 97;
    }

    void *cur = sbrk(0);
    if (cur == (void *) -1 || sbrk(4096) != cur || sbrk(0) != (char *) cur + 4096 || brk(cur) != 0
        || sbrk(0) != cur) {
        return 98;
    }

    struct open_how how = { .flags = O_RDONLY | O_DIRECTORY, .resolve = RESOLVE_NO_SYMLINKS };
    int rootfd = openat2(AT_FDCWD, "/", &how, sizeof how);
    if (rootfd >= 0) {
        close(rootfd);
    } else if (!unavailable(errno)) {
        return 99;
    }
    struct file_handle fh = { .handle_bytes = 0 };
    int mount_id = 0;
    if (name_to_handle_at(AT_FDCWD, "/", &fh, &mount_id, 0) != -1
        || (errno != EOVERFLOW && !unavailable(errno))) {
        return 99;
    }
    if (removexattrat(AT_FDCWD, path, 0, "user.purelibc-none") != -1
        || (errno != ENODATA && !unavailable(errno))) {
        return 99;
    }
    if (fsmount(-1, 0, 0) != -1 || move_mount(-1, "", -1, "", 0) != -1 || fanotify_mark(-1, 0, 0, AT_FDCWD, "/") != -1) {
        return 99;
    }
    close(fd);
    unlink(path);

    struct rlimit core;
    struct vtimes now;
    if (vlimit(0, 1) != -1 || errno != EINVAL || vlimit(LIM_CORE, 0) != 0 || getrlimit(RLIMIT_CORE, &core) != 0
        || core.rlim_cur != 0 || vtimes(&now, NULL) != 0 || now.vm_utime < 0) {
        return 100;
    }

    struct ntptimeval ntv;
    struct timex tx;
    memset(&tx, 0, sizeof tx);
    /* A negative time is rejected before the privilege check, so this never
       changes the clock even in a privileged container. */
    time_t when = -1;
    if (ntp_gettime(&ntv) < 0 || ntv.time.tv_sec < 1600000000 || ntp_adjtime(&tx) < 0
        || stime(&when) != -1 || errno != EINVAL) {
        return 101;
    }
    return 0;
}

/* Internal process-creation entry points glibc exports without a declaration. */
extern pid_t __fork(void);
extern pid_t __vfork(void) __attribute__((returns_twice));
extern int __register_atfork(void (*)(void), void (*)(void), void (*)(void), void *);

static volatile int atfork_prepared;
static void count_prepare(void) {
    atfork_prepared++;
}

static int exit_code_of(pid_t pid) {
    int status;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Process creation: the clone-based spawn and its file actions, pidfd_spawn,
   _Fork, and the internal fork/atfork/vfork entry points. */
static int test_process_creation(void) {
    char *script[] = { (char *) "sh", (char *) "-c", (char *) "[ \"$(pwd)\" = / ] && exit 7", NULL };
    posix_spawn_file_actions_t fa;
    pid_t pid;
    if (posix_spawn_file_actions_init(&fa) != 0
        || posix_spawn_file_actions_addchdir(&fa, "/") != 0
        || posix_spawn_file_actions_addclosefrom_np(&fa, 3) != 0
        || posix_spawn_file_actions_addtcsetpgrp_np(&fa, -1) != EBADF
        || posix_spawn(&pid, "/bin/sh", &fa, NULL, script, environ) != 0 || exit_code_of(pid) != 7) {
        return 102;
    }
    posix_spawn_file_actions_destroy(&fa);

    /* A failed exec is reported by the spawn call itself. */
    char *missing[] = { (char *) "purelibc-missing-program", NULL };
    errno = 0;
    if (posix_spawnp(&pid, "purelibc-missing-program", NULL, NULL, missing, environ) != ENOENT
        || errno != ENOENT) {
        return 103;
    }

    posix_spawnattr_t attr;
    int cgroup = -1;
    if (posix_spawnattr_init(&attr) != 0 || posix_spawnattr_setcgroup_np(&attr, 5) != 0
        || posix_spawnattr_getcgroup_np(&attr, &cgroup) != 0 || cgroup != 5
        || posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETCGROUP) != 0) {
        return 104;
    }
    posix_spawnattr_destroy(&attr);

    int pidfd = -1;
    char *truth[] = { (char *) "true", NULL };
    int rc = pidfd_spawnp(&pidfd, "true", NULL, NULL, truth, environ);
    if (rc == 0) {
        siginfo_t info;
        memset(&info, 0, sizeof info);
        if (waitid(P_PIDFD, pidfd, &info, WEXITED) != 0 || info.si_pid <= 0 || info.si_status != 0) {
            return 105;
        }
        close(pidfd);
    } else if (rc != ENOSYS) {
        return 105;
    }

    pid = _Fork();
    if (pid == 0) {
        _exit(8);
    }
    if (pid < 0 || exit_code_of(pid) != 8) {
        return 106;
    }
    if (__register_atfork(count_prepare, NULL, NULL, NULL) != 0) {
        return 107;
    }
    pid = __fork();
    if (pid == 0) {
        _exit(9);
    }
    if (pid < 0 || exit_code_of(pid) != 9 || atfork_prepared != 1) {
        return 107;
    }
    /* _Fork runs no atfork handlers. */
    pid = _Fork();
    if (pid == 0) {
        _exit(0);
    }
    if (pid < 0 || exit_code_of(pid) != 0 || atfork_prepared != 1) {
        return 108;
    }
    pid = __vfork();
    if (pid == 0) {
        _exit(10);
    }
    if (pid < 0 || exit_code_of(pid) != 10) {
        return 109;
    }
    return 0;
}

int main(void) {
    if (test_c_module_helpers() != 0) {
        return 1;
    }
    int startup_rc = test_startup_globals();
    if (startup_rc != 0) {
        return startup_rc;
    }
    int stdbit_rc = test_stdbit();
    if (stdbit_rc != 0) {
        return stdbit_rc;
    }
    int c11_rc = test_c11_threads();
    if (c11_rc != 0) {
        return c11_rc;
    }
    int legacy_rc = test_legacy_signals();
    if (legacy_rc != 0) {
        return legacy_rc;
    }
    int misc_rc = test_misc_functions();
    if (misc_rc != 0) {
        return misc_rc;
    }
    int cvt_rc = test_efgcvt();
    if (cvt_rc != 0) {
        return cvt_rc;
    }
    int db_rc = test_legacy_databases();
    if (db_rc != 0) {
        return db_rc;
    }
    int linux_rc = test_linux_interfaces();
    if (linux_rc != 0) {
        return linux_rc;
    }
    int process_rc = test_process_creation();
    if (process_rc != 0) {
        return process_rc;
    }
    int setxid_rc = test_setxid_broadcast();
    if (setxid_rc != 0) {
        return setxid_rc;
    }
    int ctype_rc = test_c_module_ctype();
    if (ctype_rc != 0) {
        return ctype_rc;
    }
    int fortify_rc = test_c_module_fortify();
    if (fortify_rc != 0) {
        return fortify_rc;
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

HARDEN_CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=3"
"$ROOT/scripts/purelibc-cc" -std=c11 -Wall -Wextra -Werror $HARDEN_CFLAGS -c "$C_TMP/mod.c" -o "$C_TMP/mod.o"
"$ROOT/scripts/purelibc-cc" -std=c11 -Wall -Wextra -Werror $HARDEN_CFLAGS -c "$C_TMP/main.c" -o "$C_TMP/main.o"
"$ROOT/scripts/purelibc-cc" $HARDEN_CFLAGS "$C_TMP/main.o" "$C_TMP/mod.o" -lm -lpthread -ldl -lrt -lc -o "$C_TMP/c_probe"

audit_static_elf "$C_TMP/c_probe"
timeout -k 1s 10s "$C_TMP/c_probe" > "$C_TMP/c_probe.out"
cat "$C_TMP/c_probe.out"
if [ "$(tail -n 1 "$C_TMP/c_probe.out")" != "exit order ok" ]; then
    echo "FAIL: destructor output lost or ran before atexit handlers" >&2
    exit 1
fi

step "glibc's startup objects (crt1.o / rcrt1.o, crti.o, crtn.o) start a purelibc program"
# Objects built for glibc enter through glibc's crt1.o, which calls
# `__libc_start_main`; constructors, `_init`, destructors, `_fini` and exit
# order must behave exactly as under glibc, in both static layouts.
HOST_CC="$(command -v gcc || command -v cc)"
LIBGCC="$("$HOST_CC" -print-libgcc-file-name)"
cat > "$C_TMP/glibc_crt.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void *__libc_stack_end;
static int ctor_ran;

__attribute__((constructor)) static void probe_ctor(void) {
    ctor_ran = 1;
}

__attribute__((destructor)) static void probe_dtor(void) {
    printf("destructor ok\n");
}

int main(int argc, char **argv) {
    if (!ctor_ran) {
        return 1;
    }
    if (argc != 2 || strcmp(argv[1], "arg") != 0 || getenv("PATH") == NULL) {
        return 2;
    }
    if (__libc_stack_end == NULL || (char *)__libc_stack_end <= (char *)&argc) {
        return 3;
    }
    printf("main ok\n");
    return 0;
}
EOF
for layout in no-pie static-pie; do
    if [ "$layout" = "no-pie" ]; then
        start=crt1.o begin=crtbeginT.o end=crtend.o pic=-fno-pie ldlayout="-static -no-pie"
    else
        start=rcrt1.o begin=crtbeginS.o end=crtendS.o pic=-fPIE ldlayout="-static-pie"
    fi
    for obj in "$start" crti.o "$begin" "$end" crtn.o; do
        if [ ! -f "$("$HOST_CC" -print-file-name="$obj")" ]; then
            echo "FAIL: host toolchain has no $obj" >&2
            exit 1
        fi
    done
    "$ROOT/scripts/purelibc-cc" -std=c11 -Wall -Wextra -Werror $HARDEN_CFLAGS $pic \
        -c "$C_TMP/glibc_crt.c" -o "$C_TMP/glibc_crt.o"
    # shellcheck disable=SC2086
    "$HOST_CC" -nostdlib $ldlayout -Wl,-z,relro -Wl,-z,now \
        "$("$HOST_CC" -print-file-name="$start")" "$("$HOST_CC" -print-file-name=crti.o)" \
        "$("$HOST_CC" -print-file-name="$begin")" "$C_TMP/glibc_crt.o" \
        -Wl,--start-group "$ARCHIVE" "$LIBGCC" -Wl,--end-group \
        "$("$HOST_CC" -print-file-name="$end")" "$("$HOST_CC" -print-file-name=crtn.o)" \
        -o "$C_TMP/glibc_crt_$layout"
    audit_static_elf "$C_TMP/glibc_crt_$layout"
    out="$(timeout -k 1s 10s "$C_TMP/glibc_crt_$layout" arg)"
    if [ "$out" != "$(printf 'main ok\ndestructor ok')" ]; then
        printf '%s\n' "$out" >&2
        echo "FAIL: glibc crt1 startup ($layout)" >&2
        exit 1
    fi
    echo "ok: glibc startup objects ($layout)"
done

step "fortified overflows abort with glibc's diagnostics"
"$ROOT/scripts/purelibc-cc" -std=c11 -Wall -Wextra -Werror $HARDEN_CFLAGS "$C_TMP/fortify_die.c" -o "$C_TMP/fortify_die"
expect_fortify_abort() {
    expected="$1"
    shift
    rc=0
    timeout -k 1s 10s "$C_TMP/fortify_die" "$@" > /dev/null 2> "$C_TMP/fortify_die.err" || rc=$?
    # The shell may append its own "Aborted" notice after the library's line.
    if [ "$rc" -ne 134 ] || [ "$(head -n 1 "$C_TMP/fortify_die.err")" != "$expected" ]; then
        echo "FAIL: fortify_die $* exited $rc with stderr:" >&2
        cat "$C_TMP/fortify_die.err" >&2
        exit 1
    fi
}
expect_fortify_abort "*** buffer overflow detected ***: terminated"
expect_fortify_abort "*** %n in writable segments detected ***" percent-n

step "Rust C ABI layouts match the glibc headers in include/"
PURELIBC_ABI_LAYOUT_OUT="$C_TMP/abi_layout.c" \
    timeout -k 2s 60s cargo test -q -p purelibc --lib abi_layout::
"$ROOT/scripts/purelibc-cc" -Wall -Wextra -Werror -O2 "$C_TMP/abi_layout.c" -o "$C_TMP/abi_layout"
timeout -k 1s 10s "$C_TMP/abi_layout"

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

