# Run one glibc `tests-special` target against purelibc.
# Invoked as: step.sh special <absolute path of expected .out in $BUILD>
#
# shellcheck shell=sh

# Record a special-test result using the full build-relative path.
special_record() {
    status="$1"
    printf '%s\n' "$2" >>"$log"
    case "$status" in
        BUILD-FAIL) record BUILD-FAIL "$rel" build ;;
        *) record "$status" "$rel" run ;;
    esac
}

# Run mtrace analysis for a `*-mem` special against its parent `.mtrace`.
special_mtrace_mem() {
    parent="${name%-mem}"
    # Parent may be recorded as `$sub/$parent` (normal run) or with a trailing
    # `.out` when the parent was itself a special.
    if ! grep -q "^PASS $sub/$parent\$" "$OUT/results/run" 2>/dev/null \
        && ! grep -q "^PASS $sub/$parent\$" "$OUT/REPORT" 2>/dev/null \
        && ! grep -q "^PASS $sub/$parent\.out\$" "$OUT/results/run" 2>/dev/null \
        && ! grep -q "^PASS $sub/$parent\.out\$" "$OUT/REPORT" 2>/dev/null; then
        echo "parent $sub/$parent did not PASS" >>"$log"
        special_record FAIL "parent missing"
        return 0
    fi
    trace="$BUILD/$sub/$parent.mtrace"
    if [ ! -f "$trace" ]; then
        # printf-format mem tests exit 77 when the trace was never created.
        case "$name" in
            tst-printf-format-*-mem)
                special_record UNSUPPORTED "missing mtrace log $trace"
                return 0
                ;;
        esac
        echo "missing mtrace log $trace" >>"$log"
        special_record FAIL "missing mtrace"
        return 0
    fi
    if python3 "$ROOT/scripts/glibc-test/mtrace_check.py" "$trace" \
        >"$out" 2>>"$log"; then
        special_record PASS "No memory leaks."
    else
        special_record FAIL "mtrace leaks"
    fi
}

# Run a compiled test program with optional stdin redirect / env.
special_run_prog() {
    prog="$1"
    input="${2:-}"
    if [ ! -x "$prog" ]; then
        echo "missing $prog" >>"$log"
        special_record BUILD-FAIL "missing program"
        return 0
    fi
    set +e
    if [ -n "$input" ] && [ -f "$input" ]; then
        (cd "$GLIBC_DIR/$sub" && timeout -k 5s "${GLIBC_TEST_TIMEOUT:-600}s" \
            env MALLOC_TRACE="${out%.out}.mtrace" "$prog") \
            <"$input" >"$out" 2>>"$log"
    else
        (cd "$GLIBC_DIR/$sub" && timeout -k 5s "${GLIBC_TEST_TIMEOUT:-600}s" \
            env MALLOC_TRACE="${out%.out}.mtrace" "$prog") \
            >"$out" 2>>"$log"
    fi
    rc=$?
    set -e
    case "$rc" in
        0) special_record PASS "exit 0" ;;
        77) special_record UNSUPPORTED "exit 77" ;;
        *)
            printf 'exit status %s\n' "$rc" >>"$log"
            special_record FAIL "exit $rc"
            ;;
    esac
}

step_special() {
    out="$1"
    rel="${out#"$BUILD"/}"
    sub="${rel%%/*}"
    base="$(basename "$out")"
    # Strip a trailing `.out` when present; some specials (symlist-*) have none.
    case "$base" in
        *.out) name="${base%.out}" ;;
        *) name="$base" ;;
    esac
    log="$OUT/logs/$sub/special-$base"
    mkdir -p "$(dirname "$log")" "$(dirname "$out")"
    : >"$log"

    # Nested conform paths keep standard/header components after `$sub/`.
    # e.g. conform/POSIX/stdio.h/conform.out → rest=POSIX/stdio.h/conform.out
    rest="${rel#*/}"

    case "$name" in
        isomac)
            src="$GLIBC_DIR/stdlib/isomac.c"
            bin="$BUILD/stdlib/isomac"
            if ! "$CC" -O -o "$bin" "$src" >>"$log" 2>&1; then
                special_record BUILD-FAIL "isomac build"
                return 0
            fi
            if "$bin" gcc "-I$ROOT/include" >"$out" 2>>"$log"; then
                special_record PASS "isomac ok"
            else
                cat "$out" >>"$log" 2>/dev/null || true
                special_record FAIL "isomac"
            fi
            ;;
        tst-fmtmsg)
            sh="$GLIBC_DIR/stdlib/tst-fmtmsg.sh"
            prog="$BUILD/stdlib/tst-fmtmsg"
            if [ ! -x "$prog" ]; then
                echo "missing $prog" >>"$log"
                special_record BUILD-FAIL "missing tst-fmtmsg"
                return 0
            fi
            if (cd "$GLIBC_DIR/stdlib" && \
                /bin/sh "$sh" "$BUILD/" "" "env" "" "$BUILD/stdlib/") >"$log" 2>&1; then
                special_record PASS "tst-fmtmsg"
            else
                special_record FAIL "tst-fmtmsg"
            fi
            ;;
        tst-svc-cmp)
            expect="$GLIBC_DIR/string/tst-svc.expect"
            got="$OUT/logs/string/tst-svc.out"
            if [ ! -f "$got" ]; then
                echo "missing $got (run string/tst-svc first)" >>"$log"
                special_record FAIL "missing tst-svc.out"
                return 0
            fi
            if cmp "$expect" "$got" >"$out" 2>>"$log"; then
                special_record PASS "tst-svc-cmp"
            else
                {
                    echo "cmp failed:"
                    diff -u "$expect" "$got" || true
                } >>"$log"
                special_record FAIL "tst-svc-cmp"
            fi
            ;;
        tst-support_record_failure-2)
            sh="$GLIBC_DIR/support/tst-support_record_failure-2.sh"
            prog="$BUILD/support/tst-support_record_failure"
            if [ ! -x "$prog" ]; then
                echo "missing $prog" >>"$log"
                special_record BUILD-FAIL "missing support_record_failure"
                return 0
            fi
            if (cd "$GLIBC_DIR/support" && \
                run_program=env /bin/sh "$sh" "$BUILD/" "" "env" "") >"$out" 2>>"$log"; then
                special_record PASS "record_failure-2"
            else
                cat "$out" >>"$log" 2>/dev/null || true
                special_record FAIL "record_failure-2"
            fi
            ;;
        tst-glibcpp)
            py="$GLIBC_DIR/support/tst-glibcpp.py"
            if ! command -v python3 >/dev/null 2>&1; then
                echo "python3 required for tst-glibcpp" >>"$log"
                special_record FAIL "no python3"
                return 0
            fi
            if PYTHONPATH="$GLIBC_DIR/scripts" python3 "$py" >"$out" 2>>"$log"; then
                special_record PASS "tst-glibcpp"
            else
                cat "$out" >>"$log"
                special_record FAIL "tst-glibcpp"
            fi
            ;;
        *-mem)
            special_mtrace_mem
            ;;
        header-list-*)
            std="${name#header-list-}"
            script="$GLIBC_DIR/conform/check-header-lists.sh"
            expected="$(
                awk -v std="$std" '
                    $0 ~ "^conformtest-headers-" std " :=" {grab=1; next}
                    grab && /^[^[:space:]#]/ {grab=0}
                    grab {
                        gsub(/\$\([^)]*\)/, "");
                        gsub(/\\/, "");
                        for (i=1;i<=NF;i++) if ($i !~ /=/ && $i !~ /^#/) print $i
                    }
                ' "$GLIBC_DIR/conform/Makefile" | tr '\n' ' '
            )"
            data_files="$(
                cd "$GLIBC_DIR/conform" && ls data/*.h-data data/*/*.h-data 2>/dev/null | tr '\n' ' '
            )"
            if [ ! -f "$script" ]; then
                echo "missing $script" >>"$log"
                special_record FAIL "no check-header-lists"
                return 0
            fi
            if sh "$script" "$std" "$CC" "$expected" "$data_files" \
                >"$out" 2>>"$log"; then
                special_record PASS "header-list-$std"
            else
                special_record FAIL "header-list-$std"
            fi
            ;;
        conform)
            # rel: conform/<STD>/<header>/conform.out
            std_hdr="${rest%/conform.out}"
            std="${std_hdr%%/*}"
            hdr="${std_hdr#*/}"
            py="$GLIBC_DIR/conform/conformtest.py"
            if [ ! -f "$py" ] || [ -z "$std" ] || [ -z "$hdr" ] || [ "$std" = "$std_hdr" ]; then
                echo "bad conform path $rel" >>"$log"
                special_record FAIL "bad conform path"
                return 0
            fi
            mkdir -p "$(dirname "$out")"
            set +e
            (cd "$GLIBC_DIR/conform" && python3 "$py" \
                --cc="$CC" \
                --flags="-I$ROOT/include -I$SHIM -I$GLIBC_DIR -I$GLIBC_DIR/include" \
                --ldflags="" \
                --libs="" \
                --run-program-prefix="" \
                --standard="$std" --header="$hdr") >"$out" 2>>"$log"
            rc=$?
            set -e
            if [ "$rc" -eq 0 ]; then
                special_record PASS "conform $std/$hdr"
            else
                special_record FAIL "conform $std/$hdr"
            fi
            ;;
        linknamespace)
            std_hdr="${rest%/linknamespace.out}"
            std="${std_hdr%%/*}"
            hdr="${std_hdr#*/}"
            py="$GLIBC_DIR/conform/linknamespace.py"
            symlist="$BUILD/conform/symlist-$std"
            libsyms="$BUILD/conform/symlist-stdlibs-$std"
            if [ ! -f "$py" ] || [ -z "$std" ] || [ -z "$hdr" ]; then
                echo "bad linknamespace path $rel" >>"$log"
                special_record FAIL "bad linknamespace path"
                return 0
            fi
            if [ ! -f "$symlist" ] || [ ! -f "$libsyms" ]; then
                echo "missing symlist deps for $std" >>"$log"
                special_record FAIL "missing symlist"
                return 0
            fi
            mkdir -p "$(dirname "$out")"
            set +e
            (cd "$GLIBC_DIR/conform" && python3 "$py" \
                --cc="$CC" \
                --flags="-I$ROOT/include -I$SHIM -I$GLIBC_DIR -I$GLIBC_DIR/include" \
                --standard="$std" --stdsyms="$symlist" \
                --header="$hdr" --libsyms="$libsyms" \
                --readelf="$(command -v readelf)") >"$out" 2>>"$log"
            rc=$?
            set -e
            if [ "$rc" -eq 0 ]; then
                special_record PASS "linknamespace $std/$hdr"
            else
                special_record FAIL "linknamespace $std/$hdr"
            fi
            ;;
        symlist-stdlibs-*)
            std="${name#symlist-stdlibs-}"
            # Purelibc ships a single archive; emit its public symbols.
            archive="$ROOT/target/release/libpurelibc_c.a"
            if [ ! -f "$archive" ]; then
                archive="$(ls "$ROOT"/target/*/release/libpurelibc_c.a 2>/dev/null | head -n1 || true)"
            fi
            # Docker batteries use /cargo-target.
            if [ ! -f "$archive" ] && [ -f /cargo-target/release/libpurelibc_c.a ]; then
                archive=/cargo-target/release/libpurelibc_c.a
            fi
            if [ ! -f "$archive" ]; then
                echo "missing libpurelibc_c.a for symlist-stdlibs" >>"$log"
                special_record FAIL "no archive"
                return 0
            fi
            if ! LC_ALL=C readelf -W -s "$archive" >"$out" 2>>"$log"; then
                special_record FAIL "symlist-stdlibs-$std"
                return 0
            fi
            # Require a real symbol table — an empty/corrupt dump must not PASS.
            if ! grep -qE '[[:space:]](FUNC|OBJECT)[[:space:]]' "$out"; then
                echo "no FUNC/OBJECT symbols in $archive" >>"$log"
                special_record FAIL "symlist-stdlibs empty"
                return 0
            fi
            special_record PASS "symlist-stdlibs-$std"
            ;;
        symlist-*)
            std="${name#symlist-}"
            py="$GLIBC_DIR/conform/list-header-symbols.py"
            # shellcheck disable=SC2046
            headers="$(
                awk -v std="$std" '
                    $0 ~ "^conformtest-headers-" std " :=" {grab=1; next}
                    grab && /^[^[:space:]#]/ {grab=0}
                    grab {
                        gsub(/\$\([^)]*\)/, "");
                        gsub(/\\/, "");
                        for (i=1;i<=NF;i++) if ($i !~ /=/ && $i !~ /^#/) printf "%s ", $i
                    }
                ' "$GLIBC_DIR/conform/Makefile"
            )"
            if [ ! -f "$py" ]; then
                echo "missing $py" >>"$log"
                special_record FAIL "no list-header-symbols"
                return 0
            fi
            if python3 "$py" --cc="$CC" \
                --flags="-I$ROOT/include -I$SHIM" \
                --standard="$std" --headers="$headers" \
                >"$out" 2>>"$log"; then
                special_record PASS "symlist-$std"
            else
                special_record FAIL "symlist-$std"
            fi
            ;;
        check-installed-headers-c|check-installed-headers-cxx)
            lang="c"
            [ "$name" = "check-installed-headers-cxx" ] && lang="c++"
            script="$GLIBC_DIR/scripts/check-installed-headers.sh"
            hdrs_file="$PROBE/$sub/.headers"
            if [ ! -f "$hdrs_file" ] || [ ! -s "$hdrs_file" ]; then
                echo "empty header probe list; scanning \$ROOT/include" >>"$log"
                # shellcheck disable=SC2046
                set -- $(find "$ROOT/include" -type f -name '*.h' | sort)
                if [ "$#" -eq 0 ]; then
                    echo "no purelibc headers found" >>"$log"
                    special_record FAIL "no headers"
                    return 0
                fi
                mkdir -p "$OUT/tmp"
                hdrs_file="$(mktemp "$OUT/tmp/headers.XXXXXX")"
                printf '%s\n' "$@" | sed "s|^$ROOT/include/||" >"$hdrs_file"
            fi
            compiler="gcc"
            [ "$lang" = "c++" ] && compiler="g++"
            if ! command -v "$compiler" >/dev/null 2>&1; then
                echo "missing $compiler" >>"$log"
                special_record FAIL "missing compiler"
                return 0
            fi
            # Match purelibc-cc: arch-specific bits/ must precede the shared
            # include tree, otherwise the host <bits/fenv.h> is mixed with
            # purelibc's <fenv.h> and C23 types like femode_t go missing.
            machine="$("$compiler" -dumpmachine 2>/dev/null || true)"
            case "$machine" in
                aarch64*|arm64*) arch_inc="$ROOT/include/arch/aarch64" ;;
                x86_64*|amd64*) arch_inc="$ROOT/include/arch/x86_64" ;;
                *)
                    echo "unsupported target '$machine' for header check" >>"$log"
                    special_record FAIL "unsupported arch"
                    return 0
                    ;;
            esac
            cc_flags="$compiler -isystem $arch_inc -isystem $ROOT/include -D_ISOMAC"
            ok=1
            : >"$out"
            # shellcheck disable=SC2046
            set -- $(cat "$hdrs_file")
            for h in "$@"; do
                [ -n "$h" ] || continue
                iout="$BUILD/$sub/$name/$h.iout"
                mkdir -p "$(dirname "$iout")"
                if sh "$script" "$lang" "" \
                    "$cc_flags" "$h" \
                    >"$iout" 2>>"$log"; then
                    echo 0 >"$iout-ret"
                else
                    echo 1 >"$iout-ret"
                    ok=0
                fi
                cat "$iout" >>"$out"
            done
            if [ "$ok" -eq 1 ]; then
                special_record PASS "$name"
            else
                special_record FAIL "$name"
            fi
            ;;
        check-wrapper-headers|check-obsolete-constructs|check-cxx-linkage)
            script="$GLIBC_DIR/scripts/${name}.py"
            hdrs_file="$PROBE/$sub/.headers"
            if [ ! -f "$script" ]; then
                echo "missing $script" >>"$log"
                special_record FAIL "missing script"
                return 0
            fi
            if ! command -v python3 >/dev/null 2>&1; then
                echo "python3 required for $name" >>"$log"
                special_record FAIL "no python3"
                return 0
            fi
            set --
            if [ -f "$hdrs_file" ] && [ -s "$hdrs_file" ]; then
                # shellcheck disable=SC2046
                set -- $(cat "$hdrs_file")
            fi
            case "$name" in
                check-wrapper-headers)
                    if python3 "$script" --root="$GLIBC_DIR/" --subdir="$sub" "$@" \
                        >"$out" 2>>"$log"; then
                        special_record PASS "$name"
                    else
                        special_record FAIL "$name"
                    fi
                    ;;
                check-obsolete-constructs)
                    set --
                    if [ -f "$hdrs_file" ] && [ -s "$hdrs_file" ]; then
                        while IFS= read -r h || [ -n "$h" ]; do
                            [ -n "$h" ] || continue
                            if [ -f "$ROOT/include/$h" ]; then
                                set -- "$@" "$ROOT/include/$h"
                            fi
                        done <"$hdrs_file"
                    fi
                    if [ "$#" -eq 0 ]; then
                        # shellcheck disable=SC2046
                        set -- $(find "$ROOT/include" -type f -name '*.h' | sort)
                    fi
                    if [ "$#" -eq 0 ]; then
                        echo "no purelibc headers to scan" >>"$log"
                        special_record FAIL "no headers"
                        return 0
                    fi
                    if PYTHONPATH="$GLIBC_DIR/scripts" python3 "$script" "$@" \
                        >"$out" 2>>"$log"; then
                        special_record PASS "$name"
                    else
                        special_record FAIL "$name"
                    fi
                    ;;
                check-cxx-linkage)
                    if [ "$#" -eq 0 ]; then
                        : >"$out"
                        special_record PASS "$name"
                        return 0
                    fi
                    if command -v g++ >/dev/null 2>&1 \
                        && python3 "$script" \
                            --cxx "g++ -I$ROOT/include -D_ISOMAC" "$@" \
                            >"$out" 2>>"$log"; then
                        special_record PASS "$name"
                    else
                        special_record FAIL "$name"
                    fi
                    ;;
            esac
            ;;
        tst-scanf-format-*)
            # out: tst-scanf-format-$p-$c-$f  →  prog: tst-scanf-format-$p-$c
            # input: tst-scanf-format-$c-$f.input
            prog=""
            fmt=""
            cand="$name"
            while [ "$cand" != "${cand%-*}" ]; do
                fmt_try="${cand##*-}"
                cand="${cand%-*}"
                if [ -x "$BUILD/$sub/$cand" ]; then
                    prog="$BUILD/$sub/$cand"
                    fmt="$fmt_try"
                    break
                fi
            done
            if [ -z "$prog" ]; then
                echo "no binary for $name" >>"$log"
                special_record BUILD-FAIL "no scanf-format binary"
                return 0
            fi
            # binary: tst-scanf-format-$p-$c → type is $c after the func token.
            stem="${prog##*/}"
            stem="${stem#tst-scanf-format-}"
            case "$stem" in
                ss-*|vf-*|vs-*) type="${stem#*-}" ;;
                s-*|f-*|v-*) type="${stem#*-}" ;;
                *) type="${stem#*-}" ;;
            esac
            input="$GLIBC_DIR/$sub/tst-scanf-format-${type}-${fmt}.input"
            if [ ! -f "$input" ]; then
                echo "missing input $input" >>"$log"
                special_record FAIL "missing scanf input"
                return 0
            fi
            special_run_prog "$prog" "$input"
            ;;
        tst-printf-format-*)
            sh="$GLIBC_DIR/stdio-common/tst-printf-format.sh"
            if [ ! -f "$sh" ]; then
                echo "missing $sh" >>"$log"
                special_record FAIL "no printf-format.sh"
                return 0
            fi
            set +e
            (cd "$GLIBC_DIR/stdio-common" && \
                PYTHON="$(command -v python3)" BASH="$(command -v bash)" \
                bash "$sh" "$out" "$BUILD/" \
                    "env MALLOC_TRACE=${out%.out}.mtrace") >"$out" 2>>"$log"
            rc=$?
            set -e
            case "$rc" in
                0) special_record PASS "printf-format" ;;
                77) special_record UNSUPPORTED "printf-format" ;;
                *) special_record FAIL "printf-format" ;;
            esac
            ;;
        tst-errno-manual)
            py="$GLIBC_DIR/stdio-common/tst-errno-manual.py"
            errlist="$GLIBC_DIR/sysdeps/gnu/errlist.h"
            [ -f "$errlist" ] || errlist="$GLIBC_DIR/stdio-common/errlist.h"
            manual="$GLIBC_DIR/manual/errno.texi"
            if [ ! -f "$py" ]; then
                echo "missing $py" >>"$log"
                special_record FAIL "no errno-manual"
                return 0
            fi
            if python3 "$py" -m "$manual" -e "$errlist" >"$out" 2>>"$log"; then
                special_record PASS "errno-manual"
            else
                special_record FAIL "errno-manual"
            fi
            ;;
        test-tgmath3-macro-list)
            # Makefile sync check: gen-tgmath-tests.py macros == tgmath3-macros.
            # Make expands $(tgmath3-narrow-macros) = foreach type × libm-narrow-fns;
            # scrape and expand that cartesian product here (no configured build tree).
            gen="$GLIBC_DIR/math/gen-tgmath-tests.py"
            mk="$GLIBC_DIR/math/Makefile"
            if [ ! -f "$gen" ] || [ ! -f "$mk" ]; then
                echo "missing gen-tgmath-tests.py or math/Makefile" >>"$log"
                special_record FAIL "missing tgmath sources"
                return 0
            fi
            if ! command -v python3 >/dev/null 2>&1; then
                echo "python3 required for $name" >>"$log"
                special_record FAIL "no python3"
                return 0
            fi
            # Parse a Make list var: NAME = a b \n c \n # NAME
            make_list() {
                _var="$1"
                awk -v var="$_var" '
                    BEGIN { inlist=0; pat="^" var "[[:space:]]*=" }
                    $0 ~ pat { inlist=1; sub(/^[^=]*=[[:space:]]*/, ""); }
                    inlist && $0 ~ ("^[[:space:]]*#[[:space:]]*" var) { exit }
                    inlist {
                        line=$0
                        sub(/#.*/, "", line)
                        gsub(/\\[[:space:]]*$/, "", line)
                        n=split(line, a, /[[:space:]]+/)
                        for (i=1;i<=n;i++) if (a[i] != "") printf "%s ", a[i]
                        if (inlist==1) inlist=2
                    }
                ' "$mk"
            }
            narrow_types="$(make_list tgmath3-narrow-types)"
            narrow_fns="$(make_list libm-narrow-fns)"
            narrow_macros=""
            for _t in $narrow_types; do
                for _f in $narrow_fns; do
                    narrow_macros="$narrow_macros ${_t}${_f}"
                done
            done
            base_macros="$(make_list tgmath3-macros | tr ' ' '\n' | while read -r tok; do
                [ -z "$tok" ] && continue
                # Drop the unexpanded Make reference; we inject the product above.
                [ "$tok" = '$(tgmath3-narrow-macros)' ] && continue
                printf '%s ' "$tok"
            done)"
            macros="$narrow_macros $base_macros"
            # shellcheck disable=SC2086
            if (cd "$GLIBC_DIR/math" && python3 "$gen" check-list $macros) >"$out" 2>>"$log"; then
                special_record PASS "tgmath3-macro-list"
            else
                echo "macro count: $(echo $macros | wc -w)" >>"$log"
                special_record FAIL "tgmath3-macro-list"
            fi
            ;;
        check-abi-libm|check-abi-libc)
            # Compare purelibc archive globals to glibc's per-arch *.abilist.
            # Empty miss list → PASS. Otherwise require misses ⊆ the reviewed
            # allowlist in `testdata/abimiss-<arch>.txt` (never a gitignored
            # build dir / Docker volume, which could mask ABI regressions).
            lib="${name#check-abi-}"
            # Prefer the harness build dir (`CARGO_TARGET_DIR`, e.g. the Docker
            # volume) over `$ROOT/target/…`: a host-side stale archive mounted
            # into the container can otherwise win and invent ABI regressions.
            archive=""
            for cand in \
                "${CARGO_TARGET_DIR:+$CARGO_TARGET_DIR/release/libpurelibc_c.a}" \
                "$BUILD/libpurelibc_c.a" \
                "$ROOT/target/${PURELIBC_TARGET:-}/release/libpurelibc_c.a" \
                "$ROOT/target/release/libpurelibc_c.a"
            do
                if [ -n "$cand" ] && [ -f "$cand" ]; then
                    archive="$cand"
                    break
                fi
            done
            if [ -z "$archive" ]; then
                echo "missing libpurelibc_c.a for $name" >>"$log"
                special_record FAIL "missing archive"
                return 0
            fi
            diff_sh="$ROOT/scripts/glibc-abilist-diff.sh"
            if [ ! -f "$diff_sh" ]; then
                echo "missing $diff_sh" >>"$log"
                special_record FAIL "missing abilist diff"
                return 0
            fi
            set +e
            miss="$(sh "$diff_sh" "$GLIBC_DIR" "$archive" 2>>"$log")"
            rc=$?
            set -e
            if [ "$rc" -ne 0 ]; then
                printf '%s\n' "$miss" >"$out"
                special_record FAIL "$name diff-script"
                return 0
            fi
            filtered="$(printf '%s\n' "$miss" | awk -v lib="$lib" '$1 == lib { print }' | sort)"
            printf '%s\n' "$filtered" >"$out"
            if [ -z "$filtered" ]; then
                special_record PASS "$name"
                return 0
            fi
            machine="$(uname -m 2>/dev/null || true)"
            case "$machine" in
                aarch64|arm64) base_name="abimiss-arm64.txt" ;;
                x86_64|amd64) base_name="abimiss-amd64.txt" ;;
                *) base_name="" ;;
            esac
            base=""
            if [ -n "$base_name" ]; then
                # Prefer committed testdata/ only — ignore target/ and volume copies.
                cand="$ROOT/testdata/$base_name"
                if [ -f "$cand" ] && [ -s "$cand" ] \
                    && awk '
                        NF == 0 { next }
                        !/^[a-zA-Z0-9_.+-]+ [A-Za-z0-9_]+ [FD] GLIBC_[0-9.]+$/ { bad=1; exit }
                        { ok=1 }
                        END { exit !(ok && !bad) }
                    ' "$cand"
                then
                    base="$cand"
                fi
            fi
            if [ -z "$base" ]; then
                echo "no ABI miss baseline for '$machine' ($base_name); listing misses" >>"$log"
                echo "$filtered" >>"$log"
                special_record FAIL "$name missing symbols (no baseline)"
                return 0
            fi
            # New misses = current − baseline (exact line match).
            new_miss="$(printf '%s\n' "$filtered" | awk 'NR==FNR { b[$0]=1; next } !($0 in b)' "$base" -)"
            if [ -n "$new_miss" ]; then
                echo "ABI regressions vs $base:" >>"$log"
                echo "$new_miss" >>"$log"
                special_record FAIL "$name ABI regression"
            else
                echo "misses ⊆ baseline $(basename "$base") ($(printf '%s\n' "$filtered" | grep -c . || true) symbols)" >>"$log"
                special_record PASS "$name"
            fi
            ;;
        *)
            # Generic: if a same-named program exists, run it (with .input if any).
            prog="$BUILD/$sub/$name"
            if [ -x "$prog" ]; then
                input=""
                if [ -f "$GLIBC_DIR/$sub/$name.input" ]; then
                    input="$GLIBC_DIR/$sub/$name.input"
                fi
                special_run_prog "$prog" "$input"
                return 0
            fi
            # Script siblings: name.sh driving a nearby binary.
            if [ -f "$GLIBC_DIR/$sub/$name.sh" ]; then
                set +e
                (cd "$GLIBC_DIR/$sub" && sh "$name.sh" "$BUILD/" "env" "$out") \
                    >"$out" 2>>"$log"
                rc=$?
                set -e
                case "$rc" in
                    0) special_record PASS "$name.sh" ;;
                    77) special_record UNSUPPORTED "$name.sh" ;;
                    *) special_record FAIL "$name.sh" ;;
                esac
                return 0
            fi
            echo "no purelibc runner for tests-special $rel" >>"$log"
            special_record FAIL "no runner"
            ;;
    esac
}
