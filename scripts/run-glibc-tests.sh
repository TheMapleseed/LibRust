#!/bin/sh
# Runs the official GNU C Library testsuite against purelibc, with glibc's own
# test parameters and hardening.
#
# Every parameter comes from glibc's Makefiles, evaluated in a glibc build tree
# configured as a hardened glibc is (--enable-stack-protector=strong
# --enable-fortify-source=3 --enable-bind-now, -Werror kept): the test list
# of each kind, every test's compile flags (-fstack-protector-strong
# -D_FORTIFY_SOURCE=3 -fPIE -Wall -Werror ...), link mode (PIE or static PIE),
# link inputs (helper objects, modules, libsupport), run environment
# (GCONV_PATH LOCPATH LC_ALL=C and <test>-ENV) and arguments (<test>-ARGS).
# See scripts/glibc-test/probe.mk. purelibc-cc then compiles and links against
# purelibc instead of glibc, and the tests run as `make check` runs them (no
# --direct: the support driver supervises each test in a child process).
#
# Results in $CARGO_TARGET_DIR/glibc-test-run/REPORT, one line per item:
#   PASS / FAIL / UNSUPPORTED     test programs that ran
#   BUILD-FAIL                    an object, module, archive or program that did not build
#   NOT-RUN                       official tests this driver does not run yet
#                                 (tests-special, tests-printers, test-srcs run by them)
# FAIL, BUILD-FAIL, and NOT-RUN fail the run. UNSUPPORTED (glibc exit 77 —
# missing CPU features such as AVX on the host) is reported but not a suite
# failure, matching `make check`. There is no separate SKIP status.
#
# Environment:
#   GLIBC_TEST_SUBDIRS   glibc subdirectories to run (default: all of glibc's)
#   GLIBC_TEST_FILTER    shell globs on <subdir>/<test> selecting the tests to run
#   GLIBC_TEST_TIMEOUT   outer timeout per test in seconds (default 600)
#   JOBS                 parallel jobs (default: online CPUs)
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
GLIBC_DIR="${GLIBC_SRC:-$TARGET_DIR/glibc}"
BUILD="${GLIBC_BUILD:-$TARGET_DIR/glibc-build}"
OUT="$TARGET_DIR/glibc-test-run"
PROBE="$OUT/probe"
SHIM="$ROOT/scripts/glibc-test/shim"
CC="$ROOT/scripts/purelibc-cc"
STEP="$ROOT/scripts/glibc-test/step.sh"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}"
export ROOT GLIBC_DIR BUILD OUT PROBE SHIM CC
# Harness archive: spawn-wrap needs PURELIBC_SELF_EXE (feature harness-hooks).
# Production `cargo build -p purelibc-archive` stays hook-free.
export PURELIBC_HARNESS_HOOKS=1

cargo build --manifest-path "$ROOT/Cargo.toml" -p purelibc-archive --release \
    --features harness-hooks
printf 'harness-hooks\n' >"$TARGET_DIR/release/.purelibc-archive.features"

if [ ! -d "$GLIBC_DIR/.git" ]; then
    echo "==> cloning glibc into $GLIBC_DIR"
    git clone --depth=1 https://sourceware.org/git/glibc.git "$GLIBC_DIR"
fi

# Clear prior results. Retry: a killed prior run can leave busy dentries on
# Docker/OrbStack volumes where a single `rm -rf` fails mid-tree.
i=0
while [ "$i" -lt 5 ]; do
    if rm -rf "$OUT" 2>/dev/null; then
        break
    fi
    i=$((i + 1))
    sleep 1
done
if [ -e "$OUT" ]; then
    # Last resort: move aside so mkdir can proceed.
    mv "$OUT" "${OUT}.stale.$$" 2>/dev/null || true
    rm -rf "${OUT}.stale.$$" 2>/dev/null || true
fi
if [ -e "$OUT" ]; then
    echo "error: cannot clear $OUT (volume busy?)" >&2
    exit 1
fi
mkdir -p "$OUT/logs" "$OUT/results" "$OUT/lists" "$PROBE"
: >"$OUT/results/build"
: >"$OUT/results/run"

# The hardened glibc build tree whose Makefiles define the tests' parameters.
# Only its configuration and generated makefiles are used; glibc itself is
# never built. `--enable-hardcoded-path-in-tests` makes support tests take the
# "argv[1] = self" form instead of requiring glibc's unfinished ld.so tree.
need_cfg=0
if [ ! -f "$BUILD/config.make" ]; then
    need_cfg=1
elif ! grep -q '^build-hardcoded-path-in-tests= yes' "$BUILD/config.make"; then
    need_cfg=1
fi
if [ "$need_cfg" -eq 1 ]; then
    echo "==> configuring hardened glibc build tree in $BUILD"
    mkdir -p "$BUILD"
    cet=""
    case "$(uname -m)" in
        x86_64) cet="--enable-cet" ;;
    esac
    # shellcheck disable=SC2086
    (cd "$BUILD" && "$GLIBC_DIR/configure" --prefix=/usr \
        --enable-stack-protector=strong --enable-fortify-source=3 \
        --enable-bind-now --enable-hardcoded-path-in-tests \
        $cet CC=gcc CXX=g++) >"$OUT/logs/configure.log" 2>&1 || {
        echo "error: glibc configure failed (see $OUT/logs/configure.log)" >&2
        exit 1
    }
fi

if [ -n "${GLIBC_TEST_SUBDIRS:-}" ]; then
    SUBDIRS="$GLIBC_TEST_SUBDIRS"
else
    SUBDIRS="$(cd "$GLIBC_DIR/stdlib" && make -s objdir="$BUILD" \
        --eval='purelibc-print-%: ; @echo $($*)' purelibc-print-subdirs)"
fi
[ -n "$SUBDIRS" ] || { echo "error: no glibc subdirectories" >&2; exit 1; }

# Every test links `support/libsupport_nonshared.a`. Its member objects only
# appear in the `support` subdirectory's make database, so that directory must
# always be probed (even when GLIBC_TEST_SUBDIRS omits it).
case " $SUBDIRS " in
    *" support "*) ;;
    *) SUBDIRS="support $SUBDIRS" ;;
esac

# Prefer a real shell binary OrbStack/Docker can still exec after heavy
# parallel link waves (plain `/bin/sh` has intermittently vanished with
# "not found" / "Permission denied" on this host).
glibc_test_shell() {
    if [ -x /usr/bin/dash ]; then
        printf '%s\n' /usr/bin/dash
    elif [ -x /bin/dash ]; then
        printf '%s\n' /bin/dash
    elif [ -x /usr/bin/bash ]; then
        printf '%s\n' /usr/bin/bash
    else
        printf '%s\n' /bin/sh
    fi
}
GLIBC_TEST_SHELL="$(glibc_test_shell)"

run_parallel() {
    # Absolute shell path: a relative `sh` has failed with "Permission denied"
    # under xargs after large parallel link phases (PATH / process-table
    # pressure). Keep the interpreter path fixed.
    # shellcheck disable=SC2086
    xargs -r -n "$1" -P "$JOBS" "$GLIBC_TEST_SHELL" "$STEP" "$2"
}

# Run tests without xargs -P: after compiling/linking hundreds of PIEs in
# parallel, OrbStack/Docker has intermittently refused to exec `/bin/sh`,
# aborting the suite mid-run. Batch with a small fixed pool and a plain wait
# so each wave fully reaps. Use `$GLIBC_TEST_SHELL` (dash/bash) for resilience.
run_tests() {
    max=2
    set --
    while IFS= read -r path || [ -n "${path:-}" ]; do
        [ -n "$path" ] || continue
        set -- "$@" "$path"
        if [ "$#" -ge "$max" ]; then
            for p do
                "$GLIBC_TEST_SHELL" "$STEP" run "$p" &
            done
            wait
            set --
        fi
    done
    if [ "$#" -gt 0 ]; then
        for p do
            "$GLIBC_TEST_SHELL" "$STEP" run "$p" &
        done
        wait
    fi
}

echo "==> probing glibc's test parameters (subdirs: $(echo $SUBDIRS | wc -w))"
printf '%s\n' $SUBDIRS | run_parallel 1 probe

# Tests and modules per subdirectory, glibc's dependency graph, and from them
# the objects, archives, modules and programs to build.
for s in $SUBDIRS; do
    d="$PROBE/$s"
    awk -v OFS='\t' '{ print "D", $0 }' "$d/.db"
    for t in "$d"/link/*; do
        [ -f "$t/kinds" ] || continue
        printf 'T\t%s\t%s\t%s\n' "$s" "$(basename "$t")" "$(cat "$t/kinds")"
    done
    for m in $(cat "$d/.modules"); do
        printf 'M\t%s\t%s\n' "$s" "$m"
    done
done | awk -v b="$BUILD" -f "$ROOT/scripts/glibc-test/closure.awk" >"$OUT/lists/plan"

: >"$OUT/lists/objects"
: >"$OUT/lists/archives"
: >"$OUT/lists/modules"
: >"$OUT/lists/programs"
: >"$OUT/lists/runs"
while read -r kind path rest; do
    case "$path" in
        "$BUILD"/*/*) ;;
        *) echo "warn: plan entry outside the build tree: $kind $path" >&2; continue ;;
    esac
    rel="${path#"$BUILD"/}"
    s="${rel%%/*}"
    f="${rel#*/}"
    case "$kind" in
        O)
            printf '%s\n' "$f" >>"$PROBE/$s/.need-objects"
            printf '%s\n' "$path" >>"$OUT/lists/objects"
            ;;
        A)
            printf '%s %s\n' "$path" "$rest" >>"$OUT/lists/archives"
            ;;
        S)
            printf '%s\n' "$f" >>"$PROBE/$s/.need-modules"
            mkdir -p "$PROBE/$s/link/$f"
            printf '%s\n' $rest >"$PROBE/$s/link/$f/inputs"
            printf '%s %s\n' "$path" "$rest" >>"$OUT/lists/modules"
            ;;
        P)
            mkdir -p "$PROBE/$s/link/$f"
            printf '%s\n' $rest >"$PROBE/$s/link/$f/inputs"
            printf '%s\n' "$path" >>"$OUT/lists/programs"
            ;;
        R)
            printf '%s %s\n' "$path" "$rest" >>"$OUT/lists/runs"
            ;;
    esac
done <"$OUT/lists/plan"

# iconvdata charset tables (`iso8859-6.h`, …) are generated into the build
# tree; without them every iconvdata module fails to compile.
echo "==> generating iconvdata charset headers"
mkdir -p "$BUILD/iconvdata"
(cd "$GLIBC_DIR/iconvdata" && make -s objdir="$BUILD" objpfx="$BUILD/iconvdata/" \
    subdir=iconvdata headers) >>"$OUT/logs/iconvdata-headers.log" 2>&1 || true

# as-const headers (`sem_t-align.h`, `rtld-sizes.h`, …) land in common-objpfx.
echo "==> generating as-const headers"
mkdir -p "$BUILD"
(cd "$GLIBC_DIR/csu" && make -s objdir="$BUILD" objpfx="$BUILD/" \
    subdir=csu \
    "$BUILD/sem_t-align.h" "$BUILD/rtld-sizes.h") \
    >>"$OUT/logs/as-const-headers.log" 2>&1 || true

# math libm-test support needs generated ULPs tables.
echo "==> generating math libm-test headers"
mkdir -p "$BUILD/math"
(cd "$GLIBC_DIR/math" && make -s objdir="$BUILD" \
    "$BUILD/math/libm-test-ulps.h") \
    >>"$OUT/logs/math-headers.log" 2>&1 || true

# intl gettext test string table.
echo "==> generating intl msgs.h"
mkdir -p "$BUILD/intl"
(cd "$GLIBC_DIR/intl" && make -s objdir="$BUILD" \
    "$BUILD/intl/msgs.h") \
    >>"$OUT/logs/intl-headers.log" 2>&1 || true

# posix runtests / runptests generated case tables.
echo "==> generating posix testcases headers"
mkdir -p "$BUILD/posix"
(cd "$GLIBC_DIR/posix" && make -s objdir="$BUILD" \
    "$BUILD/posix/testcases.h" "$BUILD/posix/ptestcases.h") \
    >>"$OUT/logs/posix-headers.log" 2>&1 || true

# Generated as-const tests live under the build tree (`$(objpfx)test-as-const-*.c`).
# Emit them before object probes so `purelibc-source` can see the `.c` files.
echo "==> generating as-const test sources"
for s in $SUBDIRS; do
    [ -f "$PROBE/$s/.need-objects" ] || continue
    while read -r obj; do
        case "$obj" in
            test-as-const-*.o)
                (cd "$GLIBC_DIR/$s" && make -s objdir="$BUILD" \
                    "$BUILD/$s/${obj%.o}.c") >>"$OUT/logs/as-const-gen.log" 2>&1 || true
                ;;
        esac
    done <"$PROBE/$s/.need-objects"
done

echo "==> probing compile parameters"
# A single subdirectory probe failure (e.g. elf `Error 127` under load) must
# not abort the suite: later compile/resolve steps still recover what they can.
printf '%s\n' $SUBDIRS | run_parallel 1 probe-objects || true

echo "==> compiling $(wc -l <"$OUT/lists/objects") objects"
run_parallel 8 compile <"$OUT/lists/objects"

echo "==> archiving"
while read -r path members; do
    rel="${path#"$BUILD"/}"
    rm -f "$path"
    mkdir -p "$(dirname "$OUT/logs/$rel")"
    : >"$OUT/logs/$rel.log"
    present=""
    for m in $members; do
        if [ -f "$m" ]; then
            present="$present $m"
        else
            # Support sources that need glibc-private headers may fail to
            # compile under purelibc; pack the members that did build so the
            # rest of the suite can still link against libsupport.
            echo "missing member $m" >>"$OUT/logs/$rel.log"
        fi
    done
    # shellcheck disable=SC2086
    if [ -z "$present" ] || ! ar rcs "$path" $present >>"$OUT/logs/$rel.log" 2>&1; then
        printf 'BUILD-FAIL %s\n' "$rel" >>"$OUT/results/build"
    fi
done <"$OUT/lists/archives"

# Modules link against modules: link in rounds, each taking every module whose
# module inputs are built, until no round makes progress.
echo "==> linking $(wc -l <"$OUT/lists/modules") modules"
cp "$OUT/lists/modules" "$OUT/lists/modules.pending"
# One awk pass per round (not per-input `grep` over the pending file): a
# module is ready when none of its `*.so` inputs are still pending.
while [ -s "$OUT/lists/modules.pending" ]; do
    : >"$OUT/lists/modules.ready"
    : >"$OUT/lists/modules.next"
    awk -v readyf="$OUT/lists/modules.ready" -v nextf="$OUT/lists/modules.next" '
    {
        lines[NR] = $0
        path[NR] = $1
        pending[$1] = 1
        n = NR
    }
    END {
        for (i = 1; i <= n; i++) {
            ready = 1
            nf = split(lines[i], f, /[ \t]+/)
            for (j = 2; j <= nf; j++) {
                if (f[j] ~ /\.so([.]|$)/ && (f[j] in pending)) {
                    ready = 0
                    break
                }
            }
            if (ready)
                print path[i] >> readyf
            else
                print lines[i] >> nextf
        }
    }' "$OUT/lists/modules.pending"
    if [ ! -s "$OUT/lists/modules.ready" ]; then
        while read -r path inputs; do
            printf 'BUILD-FAIL %s\n' "${path#"$BUILD"/}" >>"$OUT/results/build"
            echo "module dependency cycle" >"$OUT/logs/${path#"$BUILD"/}.log"
        done <"$OUT/lists/modules.pending"
        break
    fi
    run_parallel 4 module <"$OUT/lists/modules.ready"
    mv "$OUT/lists/modules.next" "$OUT/lists/modules.pending"
done

echo "==> linking $(wc -l <"$OUT/lists/programs") programs"
run_parallel 4 link <"$OUT/lists/programs"

# tests-container (tst-system, …) expects a `/bin/sh` that prints
# `sh: execing … failed:` — glibc's support/shell-container.c. Build our
# purelibc-friendly shim (same messages/builtins the suite needs).
if [ -f "$SHIM/shell-container.c" ]; then
    echo "==> linking support/shell-container"
    mkdir -p "$BUILD/support" "$OUT/logs/support"
    if ! "$CC" -o "$BUILD/support/shell-container" \
        "$SHIM/shell-container.c" \
        >"$OUT/logs/support/shell-container.log" 2>&1; then
        printf 'BUILD-FAIL support/shell-container\n' >>"$OUT/results/build"
    fi
fi

# support/tst-support_spawn_wrap looks for `$objdir/iconv/iconv_prog` (glibc's
# in-tree iconv). We never build that; point it at the host iconv.
if [ -x /usr/bin/iconv ]; then
    mkdir -p "$BUILD/iconv"
    ln -sfn /usr/bin/iconv "$BUILD/iconv/iconv_prog"
fi

# Message catalogs for strerror/strsignal locale tests (gettext `libc` domain).
echo "==> compiling libc message catalogs"
mkdir -p "$OUT/locale"
for po in pt_BR pt cs da de es fr; do
    src="$GLIBC_DIR/po/$po.po"
    [ -f "$src" ] || continue
    dest="$OUT/locale/$po/LC_MESSAGES"
    mkdir -p "$dest"
    if ! msgfmt -o "$dest/libc.mo" "$src" >>"$OUT/logs/locales.log" 2>&1; then
        printf 'BUILD-FAIL locale/libc.mo/%s\n' "$po" >>"$OUT/results/build"
    fi
    # Also install where purelibc's default textdomain dir looks.
    mkdir -p "/usr/share/locale/$po/LC_MESSAGES"
    cp -f "$dest/libc.mo" "/usr/share/locale/$po/LC_MESSAGES/libc.mo" 2>/dev/null || true
done

# Locales the tests use, compiled into the build tree's localedata/ as glibc's
# localedata/gen-locales.mk does (LOCPATH in run-program-env points there).
echo "==> compiling locales"
: >"$OUT/logs/locales.log"
for s in $SUBDIRS; do cat "$PROBE/$s/.locales"; done | tr ' ' '\n' | sort -u |
    while read -r loc; do
        [ -n "$loc" ] || continue
        lang="${loc%%.*}"
        charset="${loc#*.}"
        case "$loc" in
            *@*)
                lang="${lang%%@*}@${loc#*@}"
                charset="${charset%%@*}"
                ;;
        esac
        [ "$charset" = "$loc" ] && charset=""
        # glibc's gen-locales.mk: the charmap file is the charset name, except
        # that SUPPORTED spells some differently.
        charmap="$(sed -n "s|^${loc}/\([^ \\\\]*\).*|\1|p" "$GLIBC_DIR/localedata/SUPPORTED" | head -n 1)"
        [ -n "$charmap" ] || charmap="$charset"
        mkdir -p "$BUILD/localedata"
        if ! I18NPATH="$GLIBC_DIR/localedata" localedef --quiet --no-archive -c \
            -i "$lang" ${charmap:+-f "$charmap"} "$BUILD/localedata/$loc" >>"$OUT/logs/locales.log" 2>&1 &&
            [ ! -f "$BUILD/localedata/$loc/LC_CTYPE" ]; then
            printf 'BUILD-FAIL locale/%s\n' "$loc" >>"$OUT/results/build"
        fi
    done

# The tests to run, by glibc's kind: tests, tests-static, tests-internal,
# tests-container, xtests and xtests-static run here; test-srcs are run by
# the tests-special rules that name them, tests-printers by the printers
# harness, neither of which runs yet.
: >"$OUT/lists/run-now"
while read -r path kinds; do
    rel="${path#"$BUILD"/}"
    if [ -n "${GLIBC_TEST_FILTER:-}" ]; then
        keep=0
        set -f
        for pat in $GLIBC_TEST_FILTER; do
            # shellcheck disable=SC2254
            case "$rel" in $pat) keep=1; break ;; esac
        done
        set +f
        [ "$keep" -eq 1 ] || continue
    fi
    case " $kinds " in
        *" tests "*|*" tests-static "*|*" tests-internal "*|*" tests-container "*|*" xtests "*|*" xtests-static "*)
            printf '%s\n' "$path" >>"$OUT/lists/run-now"
            ;;
        *" tests-printers "*)
            printf 'NOT-RUN %s (tests-printers)\n' "$rel" >>"$OUT/results/run"
            ;;
    esac
done <"$OUT/lists/runs"
: >"$OUT/lists/special"
for s in $SUBDIRS; do
    if [ -f "$PROBE/$s/.special" ]; then
        # shellcheck disable=SC2013
        for t in $(cat "$PROBE/$s/.special"); do
            printf '%s\n' "$t" >>"$OUT/lists/special"
        done
    fi
done

echo "==> running $(wc -l <"$OUT/lists/run-now") tests"
run_tests <"$OUT/lists/run-now"

echo "==> running $(wc -l <"$OUT/lists/special") tests-special"
while IFS= read -r sp || [ -n "${sp:-}" ]; do
    [ -n "$sp" ] || continue
    "$GLIBC_TEST_SHELL" "$STEP" special "$sp"
done <"$OUT/lists/special"

cat "$OUT/results/build" "$OUT/results/run" 2>/dev/null | sort >"$OUT/REPORT"
pass="$(grep -c '^PASS ' "$OUT/REPORT" || true)"
fail="$(grep -c '^FAIL ' "$OUT/REPORT" || true)"
buildfail="$(grep -c '^BUILD-FAIL ' "$OUT/REPORT" || true)"
unsup="$(grep -c '^UNSUPPORTED ' "$OUT/REPORT" || true)"
notrun="$(grep -c '^NOT-RUN ' "$OUT/REPORT" || true)"

echo "===== GLIBC TESTSUITE REPORT ====="
echo "PASS=$pass FAIL=$fail BUILD-FAIL=$buildfail UNSUPPORTED=$unsup NOT-RUN=$notrun"
echo "full report: $OUT/REPORT"
if [ $((fail + buildfail + notrun)) -ne 0 ]; then
    echo "FAIL: every official test must build, run and pass" >&2
    exit 1
fi
if [ "$unsup" -ne 0 ]; then
    echo "note: $unsup UNSUPPORTED (CPU/config skips; not a suite failure)"
fi
echo "ok: glibc testsuite passed"
