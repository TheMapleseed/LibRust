#!/bin/sh
# One step of the glibc testsuite run (see scripts/run-glibc-tests.sh), run in
# parallel by the driver through `xargs -P`:
#
#   step.sh probe <subdir>              glibc's parameters and dependency graph
#   step.sh probe-objects <subdir>      compile/link parameters of the needed objects
#   step.sh compile <object>            one object, with glibc's flags
#   step.sh module <module.so>          one test module (shared object)
#   step.sh link <program>              one test program
#   step.sh run <program>               one test, as glibc's `make check` runs it
#
# Paths are absolute paths in the glibc build tree ($BUILD/<subdir>/<file>).
# The driver exports ROOT GLIBC_DIR BUILD OUT PROBE SHIM CC.
set -eu

: "${ROOT:?}" "${GLIBC_DIR:?}" "${BUILD:?}" "${OUT:?}" "${PROBE:?}" "${SHIM:?}" "${CC:?}"

PROBE_MK="$ROOT/scripts/glibc-test/probe.mk"
SHLEX_WORDS="$ROOT/scripts/glibc-test/shlex_words.py"
RECORD_CC="$ROOT/scripts/glibc-test/record-cc.sh"

# Host driver for `-print-file-name` (`$CC` is purelibc-cc, not a GCC driver).
libgcc_host_cc() {
    if [ -n "${PURELIBC_CC_HOST:-}" ]; then
        printf '%s\n' "$PURELIBC_CC_HOST"
        return 0
    fi
    if command -v gcc >/dev/null 2>&1; then
        printf 'gcc\n'
        return 0
    fi
    if command -v clang >/dev/null 2>&1; then
        printf 'clang\n'
        return 0
    fi
    return 1
}

# Static unwind archive for purelibc-cc's `-static` / `-static-pie` links.
# Shared `libgcc_s.so` cannot be pulled into a static link.
libgcc_eh_path() {
    host=$(libgcc_host_cc) || return 1
    f=$("$host" -print-file-name=libgcc_eh.a 2>/dev/null || true)
    if [ -n "$f" ] && [ -f "$f" ]; then
        printf '%s\n' "$f"
        return 0
    fi
    return 1
}

# `<subdir> <file>` of a build-tree path.
split_path() {
    rel="${1#"$BUILD"/}"
    sub="${rel%%/*}"
    file="${rel#*/}"
}

# Split file $1 into shell words on stdout (one per line) without `eval`.
shlex_to_lines() {
    if ! command -v python3 >/dev/null 2>&1; then
        echo "step.sh: python3 required to parse probe words safely" >&2
        return 1
    fi
    python3 "$SHLEX_WORDS" <"$1"
}

# Append each non-empty line of file $1 to the caller's positional params.
# Must be inlined via `.` / direct loop — a function cannot alter caller's `$@`.
# Helper only validates the file exists.
require_lines_file() {
    if [ ! -f "$1" ]; then
        echo "step.sh: missing lines file $1" >&2
        return 1
    fi
}

# Writes the shell words of the text in file $1 to file $2, one per line,
# rewritten for purelibc by the filter function $3. Never `eval`s probe text.
# Optional $4: directory for expanding allowlisted `` `cd …; pwd` `` /
# `` `gcc --print-file-name=crt*.o` `` fragments (glibc
# embeds those relative to the subdirectory make would have used).
words_to_lines() {
    w_in="$1"
    w_out="$2"
    w_filter="$3"
    w_cwd="${4:-.}"
    mkdir -p "$OUT/tmp"
    w_words="$(mktemp "$OUT/tmp/words.XXXXXX")"
    : >"$w_out"
    if ! (cd "$w_cwd" && shlex_to_lines "$w_in" >"$w_words"); then
        rm -f "$w_words"
        return 1
    fi
    set --
    while IFS= read -r w || [ -n "$w" ]; do
        [ -n "$w" ] || continue
        set -- "$@" "$w"
    done <"$w_words"
    rm -f "$w_words"
    while [ "$#" -gt 0 ]; do
        if ! "$w_filter" "$w_out" "$@"; then
            rm -f "$w_words"
            return 1
        fi
        shift "$consumed"
    done
}

# glibc compile flags with the include path rebuilt for purelibc. glibc's own
# -I list (build tree, glibc's internal headers, sysdeps, the subdirectory)
# stays, in order, but after purelibc's public headers (-idirafter): a public
# header always comes from purelibc, never from glibc's tree, while glibc's
# internal headers the tests use (libc-symbols.h, config.h, support/, ...)
# still resolve exactly as in glibc's build. `-nostdinc`/`-isystem` of glibc's
# compiler setup are replaced by purelibc-cc's.
filter_cflag() {
    out="$1"
    shift
    consumed=1
    case "$1" in
        # Refuse compile-time code-load / driver-hijack flags from probe text.
        -fplugin|-specs|-wrapper|-load|-B)
            echo "step.sh: refused dangerous probe cflag: $1" >&2
            return 1
            ;;
        -fplugin=*|-fplugin-arg-*|-specs=*|@*|-load=*|-B*| \
        -fmodules-cache-path=*|-fmodule-map-file=*|-fmodule-file=*| \
        -fprebuilt-module-path=*)
            echo "step.sh: refused dangerous probe cflag: $1" >&2
            return 1
            ;;
        -I)
            printf '%s\n%s\n' -idirafter "$2" >>"$out"
            consumed=2
            ;;
        -I*)
            printf '%s\n%s\n' -idirafter "${1#-I}" >>"$out"
            ;;
        -isystem)
            consumed=2
            ;;
        -isystem*|-nostdinc)
            ;;
        -include|-iquote|-idirafter|-imacros)
            printf '%s\n%s\n' "$1" "$2" >>"$out"
            consumed=2
            ;;
        *)
            printf '%s\n' "$1" >>"$out"
            ;;
    esac
}

# glibc link-mode flags for purelibc-cc: the layout (-pie, -static, static-pie
# linker options) and linker options stay; glibc's startup files, its
# dynamic-linker path and rpath-link (purelibc-cc supplies the C runtime) go.
filter_ldflag() {
    out="$1"
    shift
    consumed=1
    case "$1" in
        -Wl,-dynamic-linker=*|-Wl,--dynamic-linker=*|-Wl,-rpath-link=*|-nostartfiles)
            ;;
        -B)
            consumed=2
            ;;
        -B*)
            ;;
        *.o|*.cc|*.cpp|*.cxx|*.C)
            # Objects come from `inputs`; C++ sources must not be fed to ld.
            ;;
        *)
            printf '%s\n' "$1" >>"$out"
            ;;
    esac
}

record() {
    printf '%s %s\n' "$1" "$2" >>"$OUT/results/$3"
}

step_probe() {
    s="$1"
    d="$PROBE/$s"
    rm -rf "$d"
    mkdir -p "$d"
    (
        cd "$GLIBC_DIR/$s"
        make -s -f Makefile -f "$PROBE_MK" objdir="$BUILD" purelibc-probe-dir="$d" \
            purelibc-probe >"$d/.probe.log" 2>&1
        # glibc's dependency graph: every explicit rule for a build-tree file,
        # prerequisites before any order-only `|`.
        make -p -q -f Makefile objdir="$BUILD" purelibc-nothing 2>/dev/null |
            awk -v b="$BUILD/" '
                /^# Not a target:/ { skip = 1; next }
                skip { skip = 0; next }
                index($0, b) != 1 || /^[^:]*%/ { next }
                {
                    line = $0
                    n = index(line, ":")
                    if (n == 0 || substr(line, n + 1, 1) == "=") next
                    target = substr(line, 1, n - 1)
                    rest = substr(line, n + 1)
                    sub(/^:/, "", rest)
                    sub(/\|.*/, "", rest)
                    print target "\t" rest
                }' >"$d/.db"
    ) || {
        echo "probe failed in $s (see $d/.probe.log)" >&2
        return 1
    }
}

step_probe_objects() {
    s="$1"
    d="$PROBE/$s"
    objs=""
    links=""
    [ -f "$d/.need-objects" ] && objs="$(tr '\n' ' ' <"$d/.need-objects")"
    [ -f "$d/.need-modules" ] && links="$(tr '\n' ' ' <"$d/.need-modules")"
    [ -n "$objs$links" ] || return 0
    (
        cd "$GLIBC_DIR/$s"
        make -s -f Makefile -f "$PROBE_MK" objdir="$BUILD" purelibc-probe-dir="$d" \
            purelibc-objects="$objs" purelibc-links="$links" purelibc-probe \
            >"$d/.probe-objects.log" 2>&1
    ) || {
        echo "object probe failed in $s (see $d/.probe-objects.log)" >&2
        return 1
    }
}

# When probe.mk's wildcard cannot see a pattern-rule or generated source
# (libmarkermod%.os, math/test-double-*.c, …), drive glibc's Makefile with a
# recording compiler so generation recipes run and the real compile argv is
# captured into the probe directory.
resolve_generated_object() {
    obj="$1"
    d="$2"
    sub="$3"
    # make treats `NAME=value` and leading `-` as options/assignments, and
    # expands `$(shell …)` / backticks in goals — only accept a plain path
    # under the build tree.
    case "$obj" in
        *[=]*|[-]*|*\$*|*\`*|*$'\n'*|*:*)
            echo "resolve_generated_object: refused unsafe make target: $obj" >&2
            return 1
            ;;
        "")
            echo "resolve_generated_object: refused empty make target" >&2
            return 1
            ;;
    esac
    build_real="$(cd "$BUILD" 2>/dev/null && pwd -P)" || return 1
    obj_dir="$(cd "$(dirname "$obj")" 2>/dev/null && pwd -P)" || return 1
    case "$obj_dir" in
        "$build_real"|"$build_real"/*) ;;
        *)
            echo "resolve_generated_object: target outside BUILD: $obj" >&2
            return 1
            ;;
    esac
    mkdir -p "$d"
    rm -f "$obj" "$d/source"
    : >"$d/cflags"
    : >"$d/asflags"
    if [ ! -x "$RECORD_CC" ]; then
        chmod +x "$RECORD_CC" 2>/dev/null || true
    fi
    (
        cd "$GLIBC_DIR/$sub"
        PURELIBC_RECORD_DIR="$d" PURELIBC_REAL_CC="${PURELIBC_REAL_CC:-gcc}" \
            make -s objdir="$BUILD" \
            CC="$RECORD_CC" CXX="$RECORD_CC" \
            "$obj"
    ) >"$d/resolve.log" 2>&1 || {
        echo "resolve_generated_object: make failed for $obj" >>"$d/resolve.log"
        return 1
    }
    # Discard the empty placeholder object; step_compile builds for real.
    rm -f "$obj"
    [ -s "$d/source" ] || return 1
    return 0
}

step_compile() {
    obj="$1"
    split_path "$obj"
    d="$PROBE/$sub/obj/$file.d"
    log="$OUT/logs/$sub/$file.log"
    mkdir -p "$(dirname "$log")" "$(dirname "$obj")"
    src=""
    [ -f "$d/source" ] && src="$(cat "$d/source")"
    if [ -z "$src" ]; then
        if ! resolve_generated_object "$obj" "$d" "$sub"; then
            echo "no source for $sub/$file" >"$log"
            if [ -f "$d/resolve.log" ]; then
                cat "$d/resolve.log" >>"$log"
            fi
            record BUILD-FAIL "$sub/$file" build
            return 0
        fi
        src="$(cat "$d/source")"
    fi
    if [ -z "$src" ] || [ ! -f "$src" ]; then
        echo "no source for $sub/$file (missing file: ${src:-unset})" >"$log"
        record BUILD-FAIL "$sub/$file" build
        return 0
    fi
    # Static-pie + system ld.so cannot satisfy running_via_ldso(); use our
    # wrap that exports PURELIBC_SELF_EXE for /proc/self/exe.
    case "$src" in
        */support/support_spawn_wrap.c)
            if [ -f "$SHIM/support_spawn_wrap.c" ]; then
                src="$SHIM/support_spawn_wrap.c"
            fi
            ;;
    esac
    case "$src" in
        *.S|*.s) flags="$d/asflags" ;;
        *) flags="$d/cflags" ;;
    esac
    # Expand `` `cd …; pwd` `` fragments with cwd = glibc subdir (make's cwd).
    # record-cc writes one argv per line into cflags/asflags and touches
    # `resolved`. probe.mk may later overwrite those files with space-separated
    # Make text while leaving a stale marker — detect that and shlex anyway.
    use_resolved=0
    if [ -f "$d/resolved" ]; then
        # Trust the marker only when flags look like one-argv-per-line
        # (no multi-flag single line such as `-std=gnu11 -O2 …`).
        nlines="$(grep -c . "$flags" 2>/dev/null || true)"
        if [ "${nlines:-0}" -gt 1 ] || ! grep -q ' -' "$flags" 2>/dev/null; then
            use_resolved=1
        fi
    fi
    if [ "$use_resolved" -eq 1 ]; then
        : >"$d/args"
        set --
        while IFS= read -r w || [ -n "$w" ]; do
            [ -n "$w" ] || continue
            set -- "$@" "$w"
        done <"$flags"
        while [ "$#" -gt 0 ]; do
            if ! filter_cflag "$d/args" "$@"; then
                echo "bad resolved cflag for $sub/$file" >"$log"
                record BUILD-FAIL "$sub/$file" build
                return 0
            fi
            shift "$consumed"
        done
    else
        words_to_lines "$flags" "$d/args" filter_cflag "$GLIBC_DIR/$sub"
    fi
    # Prefer a path relative to the subdirectory cwd so `__FILE__` is the
    # basename glibc's support macros expect (`tst-foo.c`). Generated sources
    # under $BUILD stay absolute; `-fmacro-prefix-map` still rewrites them.
    src_arg="$src"
    case "$src" in
        "$GLIBC_DIR/$sub/"*) src_arg="${src#"$GLIBC_DIR/$sub/"}" ;;
        "$SHIM/"*) src_arg="$src" ;;
    esac
    set -- -c "$src_arg" -o "$obj" -I"$SHIM" \
        "-fmacro-prefix-map=$GLIBC_DIR/$sub/=" \
        "-fmacro-prefix-map=$BUILD/$sub/="
    # C++ `#include <math.h>` resolves to libstdc++'s wrapper (which adds
    # overloads and breaks `(void)acosh`-style addressability tests) unless
    # purelibc's public headers win the search path.
    case "$src" in
        *.cc|*.cpp|*.cxx|*.C)
            set -- "$@" -I"$ROOT/include"
            ;;
    esac
    require_lines_file "$d/args"
    while IFS= read -r a || [ -n "$a" ]; do
        [ -n "$a" ] || continue
        set -- "$@" "$a"
    done <"$d/args"
    # glibc's internal headers are forced in by glibc's own flags; this adds
    # the few glibc-internal macros purelibc's public headers do not carry.
    # Assembler sources must not see the C declarations in the force-include.
    case "$src" in
        *.S|*.s) ;;
        *)
            set -- "$@" -include "$SHIM/purelibc-internal.h"
            ;;
    esac
    # Support sources often rely on transitive <limits.h>/<unistd.h> includes
    # and a few glibc-private time64/resolv decls that purelibc's public
    # headers do not provide. Keep them off the global force-include so C23
    # tests can `#undef _GNU_SOURCE` before features.h.
    if [ "$sub" = support ]; then
        case "$src" in
            *.S|*.s) ;;
            *)
                set -- "$@" -include limits.h -include unistd.h \
                    -include "$SHIM/support-extra.h"
                ;;
        esac
    fi
    # Some nptl tests use UINT_MAX / PATH_MAX without including <limits.h>.
    if [ "$sub" = nptl ]; then
        case "$src" in
            *.S|*.s) ;;
            *.c|*.cc|*.cpp|*.cxx|*.C)
                set -- "$@" -include limits.h
                ;;
        esac
    fi
    # glibc's support_paths / spawn_wrap bake in the *build-tree* ld.so path
    # (`$BUILD/elf/ld-*.so`), which this harness never builds. Point them at
    # the system dynamic linker so wrap tests (iconv, check-ld.so) can run.
    sys_ldso=""
    case "$(uname -m)" in
        aarch64|arm64) sys_ldso=/lib/ld-linux-aarch64.so.1 ;;
        x86_64) sys_ldso=/lib64/ld-linux-x86-64.so.2 ;;
    esac
    if [ -n "$sys_ldso" ]; then
        : >"$d/args.final"
        for a in "$@"; do
            case "$a" in
                *OBJDIR_ELF_LDSO_PATH=*)
                    a="-DOBJDIR_ELF_LDSO_PATH=\"$sys_ldso\""
                    ;;
                *RTLD_PREFIX=*)
                    a="-DRTLD_PREFIX=ELEMENT (\"$sys_ldso\")"
                    ;;
            esac
            # One argv word per line; `%b` is not portable — use printf %s.
            printf '%s\n' "$a" >>"$d/args.final"
        done
        set --
        while IFS= read -r a || [ -n "$a" ]; do
            set -- "$@" "$a"
        done <"$d/args.final"
    fi
    if ! (cd "$GLIBC_DIR/$sub" && "$CC" "$@") >"$log" 2>&1; then
        rm -f "$obj"
        record BUILD-FAIL "$sub/$file" build
    fi
}

step_module() {
    so="$1"
    split_path "$so"
    d="$PROBE/$sub/link/$file"
    log="$OUT/logs/$sub/$file.log"
    mkdir -p "$(dirname "$log")" "$(dirname "$so")"
    set --
    require_lines_file "$d/inputs"
    while IFS= read -r f || [ -n "$f" ]; do
        [ -n "$f" ] || continue
        set -- "$@" "$f"
    done <"$d/inputs"
    for f in "$@"; do
        if [ ! -e "$f" ]; then
            echo "missing input $f" >"$log"
            # Drop any stale `$so` so a later dlopen cannot load a leftover module.
            rm -f "$so"
            record BUILD-FAIL "$sub/$file" build
            return 0
        fi
    done
    # Versioned soname install names (libnss_*.so.2, …) are often probed as
    # link slots with a single `.so` input and no `ldflags` — install a
    # symlink instead of aborting the whole suite on a missing probe file.
    if [ ! -f "$d/ldflags" ]; then
        case "$file" in
            *.so.[0-9]|*.so.[0-9].*|*.so.[0-9][0-9]|*.so.[0-9][0-9].*)
                if [ "$#" -eq 1 ]; then
                    tgt="$1"
                    # Prefer a same-directory relative name when possible.
                    if [ "$(dirname "$tgt")" = "$(dirname "$so")" ]; then
                        tgt="$(basename "$tgt")"
                    fi
                    ln -sfn "$tgt" "$so"
                    echo "soname symlink -> $tgt" >"$log"
                    return 0
                fi
                ;;
        esac
        echo "missing ldflags for module" >"$log"
        rm -f "$so"
        record BUILD-FAIL "$sub/$file" build
        return 0
    fi
    if [ ! -f "$d/ldlibs" ]; then
        : >"$d/ldlibs"
    fi
    words_to_lines "$d/ldflags" "$d/ldflags.args" filter_ldflag
    words_to_lines "$d/ldlibs" "$d/ldlibs.args" filter_ldflag
    set -- -shared -o "$so"
    while IFS= read -r a || [ -n "$a" ]; do
        [ -n "$a" ] || continue
        set -- "$@" "$a"
    done <"$d/ldflags.args"
    while IFS= read -r a || [ -n "$a" ]; do
        [ -n "$a" ] || continue
        set -- "$@" "$a"
    done <"$d/inputs"
    while IFS= read -r a || [ -n "$a" ]; do
        [ -n "$a" ] || continue
        set -- "$@" "$a"
    done <"$d/ldlibs.args"
    if ! (cd "$GLIBC_DIR/$sub" && "$CC" "$@") >"$log" 2>&1; then
        rm -f "$so"
        record BUILD-FAIL "$sub/$file" build
    fi
}

step_link() {
    prog="$1"
    split_path "$prog"
    d="$PROBE/$sub/link/$file"
    log="$OUT/logs/$sub/$file.log"
    mkdir -p "$(dirname "$log")" "$(dirname "$prog")"
    set --
    require_lines_file "$d/inputs"
    while IFS= read -r f || [ -n "$f" ]; do
        [ -n "$f" ] || continue
        set -- "$@" "$f"
    done <"$d/inputs"
    for f in "$@"; do
        if [ ! -e "$f" ]; then
            echo "missing input $f" >"$log"
            # Drop any stale `$prog` so step_run cannot execute a leftover binary.
            rm -f "$prog"
            record BUILD-FAIL "$sub/$file" build
            return 0
        fi
    done
    words_to_lines "$d/ldlink" "$d/ldlink.args" filter_ldflag
    set -- -o "$prog"
    while IFS= read -r a || [ -n "$a" ]; do
        [ -n "$a" ] || continue
        set -- "$@" "$a"
    done <"$d/ldlink.args"
    need_cxx=0
    need_gcc_s=0
    while IFS= read -r a || [ -n "$a" ]; do
        [ -n "$a" ] || continue
        case "$a" in
            *.cc.o|*.cpp.o|*.cxx.o|*.C.o) need_cxx=1 ;;
            *.o)
                # glibc names C++ objects without a `.cc` suffix (`tst-cancel24.o`).
                base=$(basename "$a" .o)
                for ext in cc cpp cxx C; do
                    if [ -f "$GLIBC_DIR/$sub/$base.$ext" ] \
                        || [ -f "$BUILD/$sub/$base.$ext" ]; then
                        need_cxx=1
                        break
                    fi
                done
                # Fortify/C++ tests embed `cc` in the stem (`tst-fortify-cc-…`).
                case "$base" in
                    *-cc-*|*-cc|*.cc) need_cxx=1 ;;
                esac
                # Undefined C++ ABI refs are definitive.
                if [ "$need_cxx" -eq 0 ] && command -v nm >/dev/null 2>&1; then
                    if nm -u "$a" 2>/dev/null \
                        | grep -qE '__gxx_personality|_Unwind_Resume|__cxa_|operator (new|delete)'; then
                        need_cxx=1
                    fi
                fi
                # Plain C tests that call the unwinder still need libgcc_s.
                if [ "$need_gcc_s" -eq 0 ] && command -v nm >/dev/null 2>&1; then
                    if nm -u "$a" 2>/dev/null \
                        | grep -qE '_Unwind_Backtrace|_Unwind_GetIP|_Unwind_FindEnclosingFunction'; then
                        need_gcc_s=1
                    fi
                fi
                ;;
        esac
        set -- "$@" "$a"
    done <"$d/inputs"
    # C++ tests need the Itanium ABI personality / operator new/delete.
    if [ "$need_cxx" -eq 1 ]; then
        set -- "$@" -lstdc++
        need_gcc_s=1
    fi
    if [ "$need_gcc_s" -eq 1 ]; then
        if gcc_eh=$(libgcc_eh_path); then
            set -- "$@" "$gcc_eh"
        else
            # Last resort: may still fail under `-static` / `-static-pie`.
            set -- "$@" -lgcc_eh
        fi
    fi
    if ! (cd "$GLIBC_DIR/$sub" && "$CC" "$@") >"$log" 2>&1; then
        rm -f "$prog"
        record BUILD-FAIL "$sub/$file" build
    fi
}

# Drop LD_PRELOAD entries that point into the glibc *build* tree (e.g.
# libc_malloc_debug.so). Those DSOs are incomplete under this harness and
# only exist to mtrace glibc's own malloc.
# Reads probe env text from stdin; writes KEY=VALUE lines to stdout (no eval).
filter_run_env() {
    mkdir -p "$OUT/tmp"
    env_words="$(mktemp "$OUT/tmp/env.XXXXXX")"
    if ! shlex_to_lines /dev/stdin >"$env_words"; then
        rm -f "$env_words"
        return 1
    fi
    while IFS= read -r w || [ -n "$w" ]; do
        [ -n "$w" ] || continue
        case "$w" in
            LD_PRELOAD=*)
                val="${w#LD_PRELOAD=}"
                keep=
                oldifs=$IFS
                IFS=:
                # shellcheck disable=SC2086
                for p in $val; do
                    case "$p" in
                        "$BUILD"/*) ;;
                        "") ;;
                        *)
                            if [ -n "$keep" ]; then
                                keep="$keep:$p"
                            else
                                keep="$p"
                            fi
                            ;;
                    esac
                done
                IFS=$oldifs
                if [ -n "$keep" ]; then
                    printf '%s\n' "LD_PRELOAD=$keep"
                fi
                ;;
            *=*)
                key="${w%%=*}"
                case "$key" in
                    ""|*[!A-Za-z0-9_]*) ;;
                    *) printf '%s\n' "$w" ;;
                esac
                ;;
        esac
    done <"$env_words"
    rm -f "$env_words"
}

step_run() {
    prog="$1"
    split_path "$prog"
    d="$PROBE/$sub/link/$file"
    log="$OUT/logs/$sub/$file.out"
    mkdir -p "$(dirname "$log")"
    if [ ! -x "$prog" ]; then
        echo "missing or non-executable $prog" >"$log"
        record BUILD-FAIL "$sub/$file" build
        return 0
    fi
    kinds=""
    [ -f "$d/kinds" ] && kinds="$(cat "$d/kinds")"
    use_shell_container=0
    if [ -x "$BUILD/support/shell-container" ]; then
        case " $kinds " in
            *" tests-container "*) use_shell_container=1 ;;
        esac
    fi
    mkdir -p "$BUILD/$sub" "$OUT/tmp"
    env_file="$(mktemp "$BUILD/$sub/$file.run-env.XXXXXX")"
    args_file="$(mktemp "$BUILD/$sub/$file.run-args.XXXXXX")"
    : >"$env_file"
    : >"$args_file"
    if [ -f "$d/env" ] && [ -s "$d/env" ]; then
        if ! filter_run_env <"$d/env" >"$env_file"; then
            echo "failed to parse probe env" >"$log"
            record FAIL "$sub/$file" run
            rm -f "$env_file" "$args_file"
            return 0
        fi
    fi
    # Probe args → one argv per line (shlex), never `eval`.
    if [ -f "$d/args" ] && [ -s "$d/args" ]; then
        if ! shlex_to_lines "$d/args" >"$args_file"; then
            echo "failed to parse probe args" >"$log"
            record FAIL "$sub/$file" run
            rm -f "$env_file" "$args_file"
            return 0
        fi
    fi
    # With --enable-hardcoded-path-in-tests, support re-exec tests take a
    # single argv[1] = application path. glibc's probed ARGS still list the
    # ld.so wrapper (or a bare `--`); replace that with the program itself.
    replace_args_with_prog=0
    case "$file" in
        tst-support_capture_subprocess|tst-support_spawn_wrap)
            replace_args_with_prog=1
            ;;
        *)
            if grep -qE 'ld-linux|ld\.so|ld64\.so' "$args_file" 2>/dev/null; then
                replace_args_with_prog=1
            fi
            ;;
    esac
    if [ "$replace_args_with_prog" -eq 1 ]; then
        printf '%s\n' "$prog" >"$args_file"
    fi
    # `tst-arc4random-thread` forks continuously while tens of worker threads
    # draw entropy; purelibc's getrandom-backed arc4random is correct but the
    # default 20s support timeout is tight on busy CI hosts (glibc's own
    # TIMEOUTFACTOR handles the same class of machine variance).
    case "$file" in
        tst-arc4random-thread)
            if [ -z "${TIMEOUTFACTOR:-}" ]; then
                printf '%s\n' "TIMEOUTFACTOR=40" >>"$env_file"
            fi
            ;;
        tst-clock_settime|tst-settimeofday)
            # Upstream gates these behind an explicit opt-in (they mutate the
            # kernel CLOCK_REALTIME). glibc docker profile adds CAP_SYS_TIME.
            printf '%s\n' "GLIBC_TEST_ALLOW_TIME_SETTING=1" >>"$env_file"
            ;;
        tst-support_fuse)
            # Prefer image/--device /dev/fuse from in-docker.sh. If still
            # missing, create a root-only node (never world-writable).
            if [ ! -e /dev/fuse ]; then
                mknod /dev/fuse c 10 229 2>/dev/null || true
                chmod 600 /dev/fuse 2>/dev/null || true
            fi
            ;;
    esac
    # glibc runs tst-setcontext3 via tst-setcontext3.sh, which supplies a
    # temporary path argument; the binary itself requires argv[1].
    tmp_arg=""
    if [ ! -s "$args_file" ] && [ "$file" = "tst-setcontext3" ]; then
        tmp_arg="$(mktemp "$BUILD/$sub/tst-setcontext3.XXXXXX")"
        printf '%s\n' "$tmp_arg" >"$args_file"
    fi
    # glibc Rules: `$(objpfx)%.out: %.input $(objpfx)%` runs the program with
    # stdin redirected from `$*.input` when that file exists (vpath-searched).
    input_file=""
    if [ -f "$GLIBC_DIR/$sub/$file.input" ]; then
        input_file="$GLIBC_DIR/$sub/$file.input"
    else
        # Match Makerules `vpath %.input $(sysdirs)` for sysdeps overlays.
        input_file="$(
            find "$GLIBC_DIR/sysdeps" -type f \( \
                -path "*/$sub/$file.input" -o -name "$file.input" \
            \) 2>/dev/null | head -n 1
        )"
    fi
    set +e
    (
        # Put `env` *inside* `timeout`: glibc's run-program-env often sets
        # LD_LIBRARY_PATH to the incomplete build tree, which would make the
        # host `timeout` binary pick up a stub libc.so.6 and die before the
        # test starts.
        cd "$GLIBC_DIR/$sub" || exit 1
        # Build `timeout … env KEY=VAL… prog args…` as an argv vector — no eval.
        set -- timeout -k 5s "${GLIBC_TEST_TIMEOUT:-600}s" env
        while IFS= read -r line || [ -n "$line" ]; do
            [ -n "$line" ] || continue
            set -- "$@" "$line"
        done <"$env_file"
        set -- "$@" "$prog"
        while IFS= read -r line || [ -n "$line" ]; do
            [ -n "$line" ] || continue
            set -- "$@" "$line"
        done <"$args_file"
        # tests-container: fixed shim reads paths from env (no path interpolation
        # into generated shell source).
        if [ "$use_shell_container" -eq 1 ]; then
            if [ -n "$input_file" ]; then
                env \
                    PURELIBC_SHELL_CONTAINER="$BUILD/support/shell-container" \
                    PURELIBC_RUN_ENV_FILE="$env_file" \
                    PURELIBC_RUN_ARGS_FILE="$args_file" \
                    PURELIBC_RUN_PROG="$prog" \
                    PURELIBC_RUN_TIMEOUT="${GLIBC_TEST_TIMEOUT:-600}" \
                    unshare -m --propagation private \
                    "$SHIM/container-run.sh" <"$input_file"
            else
                env \
                    PURELIBC_SHELL_CONTAINER="$BUILD/support/shell-container" \
                    PURELIBC_RUN_ENV_FILE="$env_file" \
                    PURELIBC_RUN_ARGS_FILE="$args_file" \
                    PURELIBC_RUN_PROG="$prog" \
                    PURELIBC_RUN_TIMEOUT="${GLIBC_TEST_TIMEOUT:-600}" \
                    unshare -m --propagation private \
                    "$SHIM/container-run.sh"
            fi
            exit $?
        fi
        if [ -n "$input_file" ]; then
            exec "$@" <"$input_file"
        else
            exec "$@"
        fi
    ) >"$log" 2>&1
    rc=$?
    set -e
    rm -f "$env_file" "$args_file"
    [ -n "$tmp_arg" ] && rm -f "$tmp_arg"
    case "$rc" in
        0) record PASS "$sub/$file" run ;;
        77) record UNSUPPORTED "$sub/$file" run ;;
        *) printf 'exit status %s\n' "$rc" >>"$log"; record FAIL "$sub/$file" run ;;
    esac
}

# shellcheck disable=SC1091
. "$ROOT/scripts/glibc-test/special.sh"

cmd="$1"
shift
for arg in "$@"; do
    case "$cmd" in
        probe) step_probe "$arg" ;;
        probe-objects) step_probe_objects "$arg" ;;
        compile) step_compile "$arg" ;;
        module) step_module "$arg" ;;
        link) step_link "$arg" ;;
        run) step_run "$arg" ;;
        special) step_special "$arg" ;;
        *) echo "step.sh: unknown step $cmd" >&2; exit 2 ;;
    esac
done
