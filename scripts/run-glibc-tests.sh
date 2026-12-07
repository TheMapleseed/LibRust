#!/bin/sh
# Runs the official GNU C Library testsuite sources against purelibc.
#
# This is the formal glibc compliance driver (not check.sh, not musl libc-test).
# Tests are compiled from an upstream glibc checkout with purelibc-cc and a
# small support shim that replaces glibc's in-tree support/ driver.
#
# Results:
#   PASS / FAIL / UNSUPPORTED / BUILD-FAIL
# written to $CARGO_TARGET_DIR/glibc-test-run/REPORT
#
# There is no SKIP. Non-program sources (skeletons, shared headers pulled in by
# name) are not selected. Everything selected must build and pass.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
GLIBC_DIR="${GLIBC_SRC:-$TARGET_DIR/glibc}"
SHIM="$ROOT/scripts/glibc-test/shim"
CC="$ROOT/scripts/purelibc-cc"
OUT="$TARGET_DIR/glibc-test-run"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}"

# Default suites: public ISO C / POSIX-facing glibc tests that do not require
# building glibc itself. Expand over time.
SUITES="${GLIBC_TEST_SUITES:-stdlib string ctype setjmp time wcsmbs}"

cargo build --manifest-path "$ROOT/Cargo.toml" -p purelibc-archive --release

if [ ! -d "$GLIBC_DIR/.git" ]; then
    echo "==> cloning glibc into $GLIBC_DIR"
    git clone --depth=1 https://sourceware.org/git/glibc.git "$GLIBC_DIR"
fi

rm -rf "$OUT"
mkdir -p "$OUT/bin" "$OUT/obj" "$OUT/logs" "$OUT/src" "$OUT/tmp"

# Expose only glibc's support/ directory as `<support/...>`. The glibc checkout root
# has its own bits/ and sys/ trees, which would shadow purelibc's headers if put on -I.
# Shim support headers come first; names the shim does not provide resolve to upstream.
UPSTREAM_INC="$OUT/upstream-include"
mkdir -p "$UPSTREAM_INC"
ln -sfn "$GLIBC_DIR/support" "$UPSTREAM_INC/support"

# Time-setting tests only run with GLIBC_TEST_ALLOW_TIME_SETTING set, and that is
# never exported globally: the container shares the kernel clock with the Docker VM,
# and tst-settimeofday moves the clock to a far-future date. Only tst-clock_settime*
# (which sets the clock to the current time, a no-op) gets the opt-in, per test in
# run_one. Inside the container in-docker.sh grants CAP_SYS_TIME for harness runs.

# No shim support objects: the whole support/ library, the test driver
# (support_test_main.c) included, comes from upstream glibc.
SHIM_OBJS=""

# Upstream glibc support/ library: every support/*.c that builds unmodified
# against the purelibc headers goes into one archive. The linker only
# pulls members a test actually references, so shim definitions win. Sources
# that do not build are recorded in logs/support-build.log and their dependent
# tests fail to build (reported as BUILD-FAIL, never skipped).
SUPPORT_LIB="$OUT/obj/libglibc-support.a"
SUPPORT_OBJS=""
: >"$OUT/logs/support-build.log"
# Fragments that another support source #includes (e.g. support_quote_blob_main.c,
# pulled in by support_quote_blob.c with per-variant CHAR defines) are not
# standalone library objects; they are compiled as part of their includer.
SUPPORT_FRAGMENTS=" $(sed -n 's/^#include "\([^"/]*\.c\)"$/\1/p' "$GLIBC_DIR"/support/*.c \
    | sort -u | tr '\n' ' ') "
for src in "$GLIBC_DIR"/support/*.c; do
    base="$(basename "$src" .c)"
    case "$base" in
        tst-*|test-*|*skeleton*|*-driver) continue ;;
    esac
    case "$SUPPORT_FRAGMENTS" in
        *" $base.c "*) continue ;;
    esac
    # Standalone programs (glibc style: `main` at line start) are not library code.
    if grep -Eq '^main[[:space:]]*\(' "$src"; then
        continue
    fi
    obj="$OUT/obj/glibc-support-$base.o"
    # Upstream support headers take precedence over the shim, so the archive is
    # compiled against the real declarations. Do not add -idirafter $GLIBC_DIR
    # here: GCC then drops the -I entry and the shim wins.
    # `-include limits.h`: upstream support/support_record_failure.c uses UINT_MAX
    # without including <limits.h>, which glibc's own build environment provides.
    if "$CC" -c "$src" \
        -I"$UPSTREAM_INC" -I"$GLIBC_DIR/support" -I"$SHIM" -I"$SHIM/support" -I"$ROOT/include" \
        -idirafter "$GLIBC_DIR/include" \
        -include limits.h \
        -Werror=implicit-function-declaration \
        -DSRCDIR_PATH="\"$GLIBC_DIR\"" \
        -DOBJDIR_PATH="\"$OUT/run\"" \
        -DOBJDIR_ELF_LDSO_PATH="\"$OUT/no-ld.so\"" \
        -DINSTDIR_PATH="\"/usr\"" \
        -DLIBDIR_PATH="\"/usr/lib\"" \
        -DSLIBDIR_PATH="\"/lib\"" \
        -DSYSCONFDIR_PATH="\"/etc\"" \
        -DBINDIR_PATH="\"/usr/bin\"" \
        -DSBINDIR_PATH="\"/usr/sbin\"" \
        -DROOTSBINDIR_PATH="\"/sbin\"" \
        -DCOMPLOCALEDIR_PATH="\"/usr/share/locale\"" \
        -DTIMEOUTFACTOR=1 \
        -DHARDCODED_PATHS_IN_TEST=false \
        -D_GNU_SOURCE -O2 -o "$obj" >>"$OUT/logs/support-build.log" 2>&1; then
        SUPPORT_OBJS="$SUPPORT_OBJS $obj"
    else
        echo "support source did not build: $base" >>"$OUT/logs/support-build.log"
    fi
done
rm -f "$SUPPORT_LIB"
# shellcheck disable=SC2086
ar rcs "$SUPPORT_LIB" $SUPPORT_OBJS
SHIM_OBJS="$SHIM_OBJS $SUPPORT_LIB"

# glibc's `tests-container` programs run in a private mount namespace where /bin/sh,
# /bin/echo and /bin/true are the support helpers below (support/*-container.c).
# They are built once here and bind-mounted per test (see run_one).
for h in shell echo true; do
    if ! "$CC" "$GLIBC_DIR/support/$h-container.c" \
        -I"$UPSTREAM_INC" -I"$GLIBC_DIR/support" -I"$SHIM" -I"$SHIM/support" \
        -idirafter "$GLIBC_DIR/include" \
        -include support/support.h \
        -D_GNU_SOURCE -O2 -o "$OUT/bin/$h-container" "$SUPPORT_LIB" \
        >>"$OUT/logs/container-build.log" 2>&1; then
        echo "error: container helper did not build: $h-container (see $OUT/logs/container-build.log)" >&2
        exit 1
    fi
done

# Standalone program sources only (not include-only skeletons / common fragments).
is_program_source() {
    case "$1" in
        *-skeleton.c|*common.c|*hugetlb*.c|*mallocnap*.c) return 1 ;;
        */test-string.h|*/test-skeleton.c|*/tst-stack-align.h) return 1 ;;
        # Companion DSO / include-only fragments — not standalone tests.
        */tst-putenvmod.c|*-main.c) return 1 ;;
        */tst-strtod.h|*/tst-strfrom.h) return 1 ;;
    esac
    return 0
}

# True when the suite Makefile at $2 lists the program named by source $1 as a
# whole token (`tests`, `xtests`, `tests-internal`, `tests-container`, ...).
is_listed_in_makefile() {
    base="$(basename "$1" .c)"
    awk -v name="$base" '
        { gsub(/\\/, " "); for (i = 1; i <= NF; i++) if ($i == name) found = 1 }
        END { exit !found }
    ' "$2/Makefile"
}

# IFUNC multi-IMPL string/wcsmbs tests: rewrite to use our single-IMPL harness
# and drop the in-tree second implementation include block. Preserve relative
# paths under $OUT/src so wcsmbs wrappers that #include ../string/… still work.
prepare_source() {
    src="$1"
    rel="$2"
    case "$rel" in
        string/test-*.c|wcsmbs/test-*.c|string/test-*-support.h)
            filtered="$OUT/src/$rel"
            mkdir -p "$(dirname "$filtered")"
            sed \
                -e 's|# *include "test-string.h"|#include <purelibc-test-string.h>|' \
                -e 's|#include "../string/test-string.h"|#include <purelibc-test-string.h>|' \
                -e '/Also check the generic implementation\./d' \
                -e 's|# *include "string/[^"]*\.c"|/* purelibc: skipped in-tree impl */|' \
                -e 's|# *include "wcsmbs/[^"]*\.c"|/* purelibc: skipped in-tree impl */|' \
                -e 's|# *include "sysdeps/[^"]*\.c"|/* purelibc: skipped in-tree impl */|' \
                -e '/^IMPL *( *[A-Za-z0-9_]*_DEFAULT *, *[0-9]* *)$/d' \
                -e 's/IMPL *( *__\([A-Za-z0-9_]*\)_default *,/IMPL (\1,/' \
                -e 's/IMPL *( *\([A-Za-z0-9_]*\)_DEFAULT *,/IMPL (\1,/' \
                -e 's/^\(#[[:space:]]*define[[:space:]][[:space:]]*[A-Za-z0-9_]*[[:space:]][[:space:]]*\)__\([a-z0-9_]*\)_default[[:space:]]*$/\1\2/' \
                "$src" >"$filtered"
            printf '%s\n' "$filtered"
            ;;
        *)
            printf '%s\n' "$src"
            ;;
    esac
}

run_one() {
    src="$1"
    rel="${src#$GLIBC_DIR/}"
    suite="${rel%%/*}"
    name="$(echo "$rel" | tr '/' '-')"
    name="${name%.c}"
    log="$OUT/logs/$name.log"
    bin="$OUT/bin/$name"

    compile_src="$(prepare_source "$src" "$rel")"

    EXTRA_SRC=""
    # tst-putenv requires the companion constructor object (glibc builds it as
    # a DSO; we link it in statically so the constructor still runs).
    EXTRA_INCLUDE=""
    case "$rel" in
        stdlib/tst-putenv.c)
            EXTRA_SRC="$GLIBC_DIR/stdlib/tst-putenvmod.c"
            ;;
        # TZDEFRULES names the posixrules zone file (time/Makefile:152).
        time/tst-tzname.c)
            EXTRA_INCLUDE="-include $SHIM/tzdefrules.h"
            ;;
    esac

    # Per-test language standard, as upstream's `CFLAGS-<test>.c += -std=...` in the
    # suite Makefile (the C11/GNU89 variants depend on it for the scanf/strtol ABI).
    base="$(basename "$rel" .c)"
    STD_FLAG="$(sed -n "s/^CFLAGS-$base\.c[[:space:]]*+=.*\(-std=[A-Za-z0-9]*\).*/\1/p" \
        "$GLIBC_DIR/$suite/Makefile" | head -n 1)"
    # Pre-C23 variants (`#define TEST_C23 0`) are built without the global
    # _GNU_SOURCE, which would turn on the C23 strtol/scanf redirects (`0b` in `%i`)
    # the variant must not see. C23 variants keep it.
    GNU_SOURCE_DEF="-D_GNU_SOURCE"
    if grep -q '^#define TEST_C23 0' "$src"; then
        GNU_SOURCE_DEF=""
    fi

    # Per-test fortify level, as upstream's `CPPFLAGS-<test> += -D_FORTIFY_SOURCE=2`.
    FORTIFY_DEF=""
    case "$rel" in
        wcsmbs/tst-wchar-posix2024-fortify.c)
            FORTIFY_DEF="-D_FORTIFY_SOURCE=2"
            ;;
    esac

    # Include order matters. Never put $GLIBC_DIR/$suite on -I: for stdlib/
    # that directory contains glibc's own stdlib.h, and -I beats purelibc-cc's
    # -isystem include/ (GCC ignores -I for dirs already given with -isystem).
    # Suite-local and glibc-tree includes use -idirafter so public headers stay ours.
    if ! "$CC" "$compile_src" $EXTRA_SRC $SHIM_OBJS $STD_FLAG $EXTRA_INCLUDE \
        -I"$SHIM" -I"$SHIM/support" -I"$UPSTREAM_INC" \
        -I"$OUT/src" -I"$OUT/src/string" \
        -iquote "$GLIBC_DIR/$suite" \
        -idirafter "$GLIBC_DIR/$suite" \
        -idirafter "$GLIBC_DIR" \
        -idirafter "$GLIBC_DIR/include" \
        -idirafter "$GLIBC_DIR/sysdeps/generic" \
        $GNU_SOURCE_DEF -DOBJPFX="\"$OUT/tmp\"" $FORTIFY_DEF -O2 -o "$bin" >"$log" 2>&1; then
        echo "BUILD-FAIL $rel" | tee -a "$log"
        echo "BUILD-FAIL $rel" >>"$OUT/REPORT"
        return 0
    fi

    # Run from a scratch directory named after the suite, as upstream runs tests
    # from the suite's objdir: tests refer to siblings as `../<suite>/...`, and
    # test artifacts (symlinks, temp files) must not land in the workspace.
    rundir="$OUT/run/$suite"
    mkdir -p "$rundir"
    base="$(basename "$src" .c)"
    # Per-test time-setting opt-in: only the clock_settime variants (see top of file).
    TIME_SET_ENV=""
    case "$rel" in
        time/tst-clock_settime*.c) TIME_SET_ENV="GLIBC_TEST_ALLOW_TIME_SETTING=1" ;;
    esac
    set +e
    case " $CONTAINER_TESTS " in
    *" $base "*)
        # tests-container: run inside a private mount namespace whose /bin/sh,
        # /bin/echo and /bin/true are per-test copies of the helpers. The copies
        # keep the test's own chmod/restore of the shell from touching the helper.
        cdir="$rundir/container-$base"
        rm -rf "$cdir"
        mkdir -p "$cdir"
        cp "$OUT/bin/shell-container" "$cdir/sh"
        cp "$OUT/bin/echo-container" "$cdir/echo"
        cp "$OUT/bin/true-container" "$cdir/true"
        (cd "$rundir" && env $TIME_SET_ENV timeout -k 5s "${GLIBC_TEST_TIMEOUT:-600}s" unshare -m sh -c '
            set -e
            mount --make-rprivate /
            mount --bind "$1/sh" /bin/sh
            mount --bind "$1/echo" /bin/echo
            mount --bind "$1/true" /bin/true
            shift
            exec "$@"' container-setup "$cdir" "$bin" --direct) >"$log.out" 2>&1
        ;;
    *)
        (cd "$rundir" && env $TIME_SET_ENV timeout -k 5s "${GLIBC_TEST_TIMEOUT:-600}s" "$bin" --direct) >"$log.out" 2>&1
        ;;
    esac
    rc=$?
    set -e
    cat "$log.out" >>"$log" || true

    if [ "$rc" -eq 77 ]; then
        echo "UNSUPPORTED $rel" | tee -a "$log"
        echo "UNSUPPORTED $rel" >>"$OUT/REPORT"
    elif [ "$rc" -eq 0 ]; then
        echo "PASS $rel" | tee -a "$log"
        echo "PASS $rel" >>"$OUT/REPORT"
    else
        echo "FAIL $rel (exit $rc)" | tee -a "$log"
        echo "FAIL $rel" >>"$OUT/REPORT"
    fi
}

: >"$OUT/REPORT"

# Pre-filter string IFUNC sources so wcsmbs wrappers can #include ../string/…
if [ -d "$GLIBC_DIR/string" ]; then
    for src in "$GLIBC_DIR"/string/test-*.c; do
        [ -f "$src" ] || continue
        rel="${src#$GLIBC_DIR/}"
        prepare_source "$src" "$rel" >/dev/null
    done
fi

echo "==> glibc testsuite via purelibc (suites: $SUITES)"
for suite in $SUITES; do
    dir="$GLIBC_DIR/$suite"
    if [ ! -d "$dir" ]; then
        echo "warn: missing suite dir $dir" >&2
        continue
    fi
    # Programs upstream lists in the suite's `tests-container` variable.
    CONTAINER_TESTS="$(awk '
        /^tests-container[[:space:]]*:=/ { inblock = 1; next }
        inblock && /^[[:space:]]*#/ { inblock = 0 }
        inblock { gsub(/\\/, ""); for (i = 1; i <= NF; i++) if ($i !~ /^#/) print $i }
    ' "$dir/Makefile" | tr '\n' ' ')"
    # shellcheck disable=SC2045
    for src in "$dir"/tst-*.c "$dir"/test-*.c; do
        [ -f "$src" ] || continue
        is_program_source "$src" || continue
        # Upstream's suite Makefile names every standalone test program. A source
        # it never names is an include-only fragment (e.g. string/test-Xncmp-nonarray.c,
        # a skeleton instantiated by other tests), so it is not a program.
        is_listed_in_makefile "$src" "$dir" || continue
        # Optional developer filter: GLIBC_TEST_FILTER is a space-separated list
        # of shell globs matched against the source path
        # (e.g. '*/wcsmbs/test-wcschr.c */wcsmbs/tst-const.c').
        if [ -n "${GLIBC_TEST_FILTER:-}" ]; then
            keep=0
            set -f
            for pat in $GLIBC_TEST_FILTER; do
                # shellcheck disable=SC2254
                case "$src" in
                $pat) keep=1; break ;;
                esac
            done
            set +f
            [ "$keep" -eq 1 ] || continue
        fi
        run_one "$src"
    done
done

pass="$(grep -c '^PASS ' "$OUT/REPORT" || true)"
fail="$(grep -c '^FAIL ' "$OUT/REPORT" || true)"
buildfail="$(grep -c '^BUILD-FAIL ' "$OUT/REPORT" || true)"
unsup="$(grep -c '^UNSUPPORTED ' "$OUT/REPORT" || true)"
skip="$(grep -c '^SKIP ' "$OUT/REPORT" || true)"
total=$((pass + fail + buildfail + unsup + skip))

echo "===== GLIBC TESTSUITE REPORT ====="
echo "total=$total PASS=$pass FAIL=$fail BUILD-FAIL=$buildfail UNSUPPORTED=$unsup SKIP=$skip"
echo "full report: $OUT/REPORT"

if [ "$skip" -ne 0 ]; then
    echo "FAIL: harness emitted $skip SKIP line(s); SKIP is not allowed" >&2
    exit 1
fi

if [ "$fail" -ne 0 ]; then
    echo "FAIL: $fail glibc testsuite runtime failure(s)" >&2
    grep '^FAIL ' "$OUT/REPORT" | head -n 50 >&2 || true
    exit 1
fi

if [ "$buildfail" -ne 0 ]; then
    echo "FAIL: $buildfail glibc testsuite BUILD-FAIL(s); everything must build" >&2
    grep '^BUILD-FAIL ' "$OUT/REPORT" | head -n 80 >&2 || true
    exit 1
fi

echo "ok: glibc testsuite run complete (0 runtime FAIL, 0 BUILD-FAIL, 0 SKIP)"
