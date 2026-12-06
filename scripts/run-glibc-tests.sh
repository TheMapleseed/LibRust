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
mkdir -p "$OUT/bin" "$OUT/obj" "$OUT/logs" "$OUT/src"

# Build support shim once.
SHIM_OBJS=""
for src in support_check.c support_test_main.c support_xmalloc.c support_extra.c; do
    obj="$OUT/obj/${src%.c}.o"
    "$CC" -c "$SHIM/support/$src" \
        -I"$SHIM" -I"$SHIM/support" -I"$ROOT/include" \
        -D_GNU_SOURCE -O2 -o "$obj"
    SHIM_OBJS="$SHIM_OBJS $obj"
done

# Upstream glibc support/ library: every support/*.c that builds unmodified
# against the shim and purelibc headers goes into one archive. The linker only
# pulls members a test actually references, so shim definitions win. Sources
# that do not build are recorded in logs/support-build.log and their dependent
# tests fail to build (reported as BUILD-FAIL, never skipped).
SUPPORT_LIB="$OUT/obj/libglibc-support.a"
SUPPORT_OBJS=""
: >"$OUT/logs/support-build.log"
for src in "$GLIBC_DIR"/support/*.c; do
    base="$(basename "$src" .c)"
    case "$base" in
        tst-*|test-*|*-main|*_main|*skeleton*|*-driver) continue ;;
    esac
    obj="$OUT/obj/glibc-support-$base.o"
    if "$CC" -c "$src" \
        -I"$SHIM" -I"$SHIM/support" -I"$ROOT/include" \
        -idirafter "$GLIBC_DIR" \
        -Werror=implicit-function-declaration \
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
    case "$rel" in
        stdlib/tst-putenv.c)
            EXTRA_SRC="$GLIBC_DIR/stdlib/tst-putenvmod.c"
            ;;
    esac

    # Include order matters. Never put $GLIBC_DIR/$suite on -I: for stdlib/
    # that directory contains glibc's own stdlib.h, and -I beats purelibc-cc's
    # -isystem include/ (GCC ignores -I for dirs already given with -isystem).
    # Suite-local and glibc-tree includes use -idirafter so public headers stay ours.
    if ! "$CC" "$compile_src" $EXTRA_SRC $SHIM_OBJS \
        -I"$SHIM" -I"$SHIM/support" \
        -I"$OUT/src" -I"$OUT/src/string" \
        -iquote "$GLIBC_DIR/$suite" \
        -idirafter "$GLIBC_DIR/$suite" \
        -idirafter "$GLIBC_DIR" \
        -D_GNU_SOURCE -O2 -o "$bin" >"$log" 2>&1; then
        echo "BUILD-FAIL $rel" | tee -a "$log"
        echo "BUILD-FAIL $rel" >>"$OUT/REPORT"
        return 0
    fi

    set +e
    timeout -k 5s "${GLIBC_TEST_TIMEOUT:-600}s" "$bin" --direct >"$log.out" 2>&1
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
    # shellcheck disable=SC2045
    for src in "$dir"/tst-*.c "$dir"/test-*.c; do
        [ -f "$src" ] || continue
        is_program_source "$src" || continue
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
