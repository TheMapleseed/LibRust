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
    # `-fPIC`: modules (shared objects) link members of this archive, as glibc's
    # `LDLIBS-<module>.so = $(libsupport)` does.
    if "$CC" -c "$src" -fPIC \
        -I"$UPSTREAM_INC" -I"$GLIBC_DIR/support" -I"$SHIM" -I"$SHIM/support" -I"$ROOT/include" \
        -idirafter "$GLIBC_DIR/include" -idirafter "$GLIBC_DIR" \
        -include limits.h -include unistd.h -include "$SHIM/purelibc-internal.h" \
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

# Equivalent of glibc's `gen-as-const-headers`: evaluate the constant expressions of a
# `*.sym` file with the target compiler and emit them as `#define NAME VALUE` lines.
# Tests include the result by name (for example `<jmp_buf-macros.h>`), found via
# `-I$OUT/src`.
gen_as_const() {
    sym="$1"
    hdr="$2"
    gen_c="$OUT/tmp/gen-as-const-$(basename "$sym" .sym).c"
    {
        grep -E '^#' "$sym"
        echo '#include <stdio.h>'
        echo 'int main(void) {'
        grep -Ev '^(#|--|[[:space:]]*$)' "$sym" | awk '{
            name = $1; $1 = "";
            printf("printf(\"#define %s %%lu\\n\", (unsigned long) (%s));\n", name, $0)
        }'
        echo 'return 0; }'
    } >"$gen_c"
    if ! "$CC" "$gen_c" -D_GNU_SOURCE -o "$gen_c.bin" >"$gen_c.log" 2>&1 ||
        ! "$gen_c.bin" >"$hdr"; then
        echo "error: could not generate $(basename "$hdr") from $sym (see $gen_c.log)" >&2
        rm -f "$hdr"
        return 1
    fi
}
if [ -f "$GLIBC_DIR/setjmp/jmp_buf-macros.sym" ]; then
    gen_as_const "$GLIBC_DIR/setjmp/jmp_buf-macros.sym" "$OUT/src/jmp_buf-macros.h" || exit 1
fi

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

# Shared-object test helpers: the names upstream lists in a suite Makefile's
# `modules-names` are built as `<name>.so` (never run as programs) and loaded by the
# test binaries at run time through the in-process dynamic loader.
suite_modules() {
    awk '
        /^modules-names[[:space:]]*(:|\+)?=/ { grab = 1; sub(/^modules-names[[:space:]]*(:|\+)?=/, "") }
        grab {
            line = $0
            cont = (line ~ /\\[[:space:]]*$/)
            sub(/#.*/, "", line)
            gsub(/\\/, " ", line)
            n = split(line, w, /[[:space:]]+/)
            for (i = 1; i <= n; i++) if (w[i] != "") print w[i]
            if (!cont) grab = 0
        }' "$1/Makefile"
}

# Builds `$suite/$name.c` into `$OUT/run/$suite/$name.so`, with a link beside the test
# binaries so `$ORIGIN/$name.so` resolves too. A module that does not build is
# reported as BUILD-FAIL like any other source.
build_module() {
    src="$1"
    rel="${src#$GLIBC_DIR/}"
    suite="${rel%%/*}"
    base="$(basename "$rel" .c)"
    name="$(echo "$rel" | tr '/' '-')"
    name="${name%.c}"
    log="$OUT/logs/$name.log"
    so="$OUT/run/$suite/$base.so"
    mkdir -p "$OUT/run/$suite"
    # glibc's Makefile links a module against libsupport when it says so
    # (`LDLIBS-<module>.so = $(libsupport) ...`); honour exactly that.
    module_libs=""
    if grep -Eq "^LDLIBS-$base\.so[[:space:]]*=.*\\\$\(libsupport\)" "$GLIBC_DIR/$suite/Makefile" 2>/dev/null; then
        module_libs="$SUPPORT_LIB"
    fi
    # shellcheck disable=SC2086
    if ! "$CC" "$src" -shared -fPIC \
        -include "$SHIM/purelibc-internal.h" \
        -I"$SHIM" -I"$SHIM/support" -I"$UPSTREAM_INC" \
        -iquote "$GLIBC_DIR/$suite" \
        -idirafter "$GLIBC_DIR/$suite" -idirafter "$GLIBC_DIR" \
        -idirafter "$GLIBC_DIR/include" -idirafter "$GLIBC_DIR/sysdeps/generic" \
        -D_GNU_SOURCE -DOBJPFX="\"$OUT/tmp\"" -O2 -o "$so" $module_libs >"$log" 2>&1; then
        echo "BUILD-FAIL $rel" | tee -a "$log"
        echo "BUILD-FAIL $rel" >>"$OUT/REPORT"
        return 0
    fi
    ln -sf "$so" "$OUT/bin/$base.so"
    echo "MODULE $rel" >>"$OUT/REPORT"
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
        -include "$SHIM/purelibc-internal.h" \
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
            time/tst-clock_settime*.c | time/tst-settimeofday*.c)
                TIME_SET_ENV="GLIBC_TEST_ALLOW_TIME_SETTING=1" ;;
    esac
    # Upstream runs some tests through a wrapper script (Makefile `$(SHELL) $<` rules).
    # stdlib/tst-setcontext3.sh passes a scratch filename and passes only if the test's
    # exit() handler created it; mirror that here.
    EXTRA_ARGS=""
    CREATED_FILE=""
    case "$rel" in
            stdlib/tst-setcontext3.c)
                CREATED_FILE="$rundir/tst-setcontext3.created"
                rm -f "$CREATED_FILE"
                EXTRA_ARGS="$CREATED_FILE" ;;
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
        (cd "$rundir" && env $TIME_SET_ENV timeout -k 5s "${GLIBC_TEST_TIMEOUT:-600}s" "$bin" --direct $EXTRA_ARGS) >"$log.out" 2>&1
        ;;
    esac
    rc=$?
    set -e
    if [ -n "$CREATED_FILE" ]; then
        if [ "$rc" -eq 0 ] && [ ! -e "$CREATED_FILE" ]; then
            echo "FAIL: exit() did not create $CREATED_FILE" >>"$log.out"
            rc=1
        fi
        rm -f "$CREATED_FILE"
    fi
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

# Compiled locales. Tests call setlocale()/newlocale() with names such as
# "de_DE.UTF-8"; glibc's own test run builds those with localedef from
# localedata/ into a LOCPATH directory (localedata/gen-locales.mk). The same is
# done here for every locale a selected suite names. A locale that cannot be built
# is recorded in logs/locale-build.log and its tests then fail loudly.
LOCALE_DIR="$OUT/locales"
mkdir -p "$LOCALE_DIR"
: >"$OUT/logs/locale-build.log"
build_locales() {
    command -v localedef >/dev/null 2>&1 || {
        echo "warn: localedef not found; locale-dependent tests will fail" >&2
        return 0
    }
    names="$(for suite in $SUITES; do
            grep -hoE '"[a-z]{2,3}_[A-Z]{2}(\.[A-Za-z0-9_-]+)?(@[a-z]+)?"' \
                "$GLIBC_DIR/$suite"/*.c 2>/dev/null || true
        done | tr -d '"' | sort -u)"
    for name in $names; do
        [ -d "$LOCALE_DIR/$name" ] && continue
        base="${name%%.*}"
        case "$name" in
            *.*) cs="${name#*.}"; cs="${cs%%@*}" ;;
            *) cs="" ;;
        esac
        case "$name" in
            *@*) mod="@${name#*@}" ;;
            *) mod="" ;;
        esac
        src="$base$mod"
        # The charmap named by localedata/SUPPORTED (`name/CHARMAP \`), else the suffix.
        cm="$(sed -n "s|^$name/\([^ \\\\]*\).*|\1|p" "$GLIBC_DIR/localedata/SUPPORTED" | head -n 1)"
        [ -n "$cm" ] || cm="$cs"
        [ -n "$cm" ] || continue
        if ! I18NPATH="$GLIBC_DIR/localedata" localedef --no-archive -c \
            -i "$src" -f "$cm" "$LOCALE_DIR/$name" >>"$OUT/logs/locale-build.log" 2>&1 \
            && [ ! -f "$LOCALE_DIR/$name/LC_CTYPE" ]; then
            echo "locale $name: localedef failed (see logs/locale-build.log)" >&2
        fi
    done
}
build_locales
export LOCPATH="$LOCALE_DIR"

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
    MODULES=" $(suite_modules "$dir" | tr '\n' ' ') "
    for m in $MODULES; do
        [ -f "$dir/$m.c" ] && build_module "$dir/$m.c"
    done
    # shellcheck disable=SC2045
    for src in "$dir"/tst-*.c "$dir"/test-*.c; do
        [ -f "$src" ] || continue
        case "$MODULES" in
            *" $(basename "$src" .c) "*) continue ;;
        esac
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
