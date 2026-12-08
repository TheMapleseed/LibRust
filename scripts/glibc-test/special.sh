# Run one glibc `tests-special` target against purelibc.
# Invoked as: step.sh special <absolute path of expected .out in $BUILD>
#
# shellcheck shell=sh

step_special() {
    out="$1"
    rel="${out#"$BUILD"/}"
    sub="${rel%%/*}"
    base="$(basename "$out")"
    name="${base%.out}"
    log="$OUT/logs/$sub/special-$base"
    mkdir -p "$(dirname "$log")" "$(dirname "$out")"
    : >"$log"

    case "$name" in
        isomac)
            # Native helper that greps ISO C macro pollution in public headers.
            src="$GLIBC_DIR/stdlib/isomac.c"
            bin="$BUILD/stdlib/isomac"
            if ! "$CC" -O -o "$bin" "$src" >>"$log" 2>&1; then
                record BUILD-FAIL "$sub/$base" build
                return 0
            fi
            # Only purelibc's public headers — never glibc's tree.
            if "$bin" gcc "-I$ROOT/include" >"$out" 2>>"$log"; then
                record PASS "$sub/$base" run
            else
                cat "$out" >>"$log" 2>/dev/null || true
                record FAIL "$sub/$base" run
            fi
            ;;
        tst-fmtmsg)
            sh="$GLIBC_DIR/stdlib/tst-fmtmsg.sh"
            prog="$BUILD/stdlib/tst-fmtmsg"
            if [ ! -x "$prog" ]; then
                echo "missing $prog" >>"$log"
                record BUILD-FAIL "$sub/$base" build
                return 0
            fi
            # Args: common_objpfx before_env run_env after_env objpfx/
            # `run_env` must be `env` so `$test_pre MSGVERB=… $test` is a valid
            # invocation when the before/after prefixes are empty.
            if (cd "$GLIBC_DIR/stdlib" && \
                /bin/sh "$sh" "$BUILD/" "" "env" "" "$BUILD/stdlib/") >"$log" 2>&1; then
                record PASS "$sub/$base" run
            else
                record FAIL "$sub/$base" run
            fi
            ;;
        tst-svc-cmp)
            # Makefile: cmp tst-svc.expect $(objpfx)tst-svc.out
            expect="$GLIBC_DIR/string/tst-svc.expect"
            got="$OUT/logs/string/tst-svc.out"
            if [ ! -f "$got" ]; then
                echo "missing $got (run string/tst-svc first)" >>"$log"
                record FAIL "$sub/$base" run
                return 0
            fi
            if cmp "$expect" "$got" >"$out" 2>>"$log"; then
                record PASS "$sub/$base" run
            else
                {
                    echo "cmp failed:"
                    diff -u "$expect" "$got" || true
                } >>"$log"
                record FAIL "$sub/$base" run
            fi
            ;;
        tst-support_record_failure-2)
            sh="$GLIBC_DIR/support/tst-support_record_failure-2.sh"
            prog="$BUILD/support/tst-support_record_failure"
            if [ ! -x "$prog" ]; then
                echo "missing $prog" >>"$log"
                record BUILD-FAIL "$sub/$base" build
                return 0
            fi
            # Script expands `$run_program` (legacy name) between the prefixes.
            if (cd "$GLIBC_DIR/support" && \
                run_program=env /bin/sh "$sh" "$BUILD/" "" "env" "") >"$out" 2>>"$log"; then
                record PASS "$sub/$base" run
            else
                cat "$out" >>"$log" 2>/dev/null || true
                record FAIL "$sub/$base" run
            fi
            ;;
        tst-glibcpp)
            py="$GLIBC_DIR/support/tst-glibcpp.py"
            if ! command -v python3 >/dev/null 2>&1; then
                echo "python3 required for tst-glibcpp" >>"$log"
                record FAIL "$sub/$base" run
                return 0
            fi
            if PYTHONPATH="$GLIBC_DIR/scripts" python3 "$py" >"$out" 2>>"$log"; then
                record PASS "$sub/$base" run
            else
                cat "$out" >>"$log"
                record FAIL "$sub/$base" run
            fi
            ;;
        tst-qsort7-mem|tst-qsortx7-mem)
            # Real mtrace analysis (glibc malloc/mtrace.pl semantics) on the
            # parent's MALLOC_TRACE file. Parent must PASS and leave a log.
            parent="${name%-mem}"
            if ! grep -q "^PASS $sub/$parent\$" "$OUT/results/run" 2>/dev/null \
                && ! grep -q "^PASS $sub/$parent\$" "$OUT/REPORT" 2>/dev/null; then
                echo "parent $sub/$parent did not PASS" >>"$log"
                record FAIL "$sub/$base" run
                return 0
            fi
            trace="$BUILD/$sub/$parent.mtrace"
            if [ ! -f "$trace" ]; then
                echo "missing mtrace log $trace" >>"$log"
                record FAIL "$sub/$base" run
                return 0
            fi
            if python3 "$ROOT/scripts/glibc-test/mtrace_check.py" "$trace" \
                >"$out" 2>>"$log"; then
                record PASS "$sub/$base" run
            else
                record FAIL "$sub/$base" run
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
                    record FAIL "$sub/$base" run
                    return 0
                fi
                # Fall through with explicit header paths via a temp list.
                mkdir -p "$OUT/tmp"
                hdrs_file="$(mktemp "$OUT/tmp/headers.XXXXXX")"
                printf '%s\n' "$@" | sed "s|^$ROOT/include/||" >"$hdrs_file"
            fi
            compiler="gcc"
            [ "$lang" = "c++" ] && compiler="g++"
            if ! command -v "$compiler" >/dev/null 2>&1; then
                echo "missing $compiler" >>"$log"
                record FAIL "$sub/$base" run
                return 0
            fi
            ok=1
            : >"$out"
            # shellcheck disable=SC2046
            set -- $(cat "$hdrs_file")
            for h in "$@"; do
                [ -n "$h" ] || continue
                iout="$BUILD/$sub/$name/$h.iout"
                mkdir -p "$(dirname "$iout")"
                if /bin/sh "$script" "$lang" "" \
                    "$compiler -I$ROOT/include -D_ISOMAC" "$h" \
                    >"$iout" 2>>"$log"; then
                    echo 0 >"$iout-ret"
                else
                    echo 1 >"$iout-ret"
                    ok=0
                fi
                cat "$iout" >>"$out"
            done
            if [ "$ok" -eq 1 ]; then
                record PASS "$sub/$base" run
            else
                record FAIL "$sub/$base" run
            fi
            ;;
        check-wrapper-headers|check-obsolete-constructs|check-cxx-linkage)
            script="$GLIBC_DIR/scripts/${name}.py"
            hdrs_file="$PROBE/$sub/.headers"
            if [ ! -f "$script" ]; then
                echo "missing $script" >>"$log"
                record FAIL "$sub/$base" run
                return 0
            fi
            if ! command -v python3 >/dev/null 2>&1; then
                echo "python3 required for $name" >>"$log"
                record FAIL "$sub/$base" run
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
                        record PASS "$sub/$base" run
                    else
                        record FAIL "$sub/$base" run
                    fi
                    ;;
                check-obsolete-constructs)
                    # Scan purelibc's public headers (not glibc's tree).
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
                        # No probe list: walk the public include tree.
                        # shellcheck disable=SC2046
                        set -- $(find "$ROOT/include" -type f -name '*.h' | sort)
                    fi
                    if [ "$#" -eq 0 ]; then
                        echo "no purelibc headers to scan" >>"$log"
                        record FAIL "$sub/$base" run
                        return 0
                    fi
                    if PYTHONPATH="$GLIBC_DIR/scripts" python3 "$script" "$@" \
                        >"$out" 2>>"$log"; then
                        record PASS "$sub/$base" run
                    else
                        record FAIL "$sub/$base" run
                    fi
                    ;;
                check-cxx-linkage)
                    if [ "$#" -eq 0 ]; then
                        : >"$out"
                        record PASS "$sub/$base" run
                        return 0
                    fi
                    if command -v g++ >/dev/null 2>&1 \
                        && python3 "$script" \
                            --cxx "g++ -I$ROOT/include -D_ISOMAC" "$@" \
                            >"$out" 2>>"$log"; then
                        record PASS "$sub/$base" run
                    else
                        record FAIL "$sub/$base" run
                    fi
                    ;;
            esac
            ;;
        *)
            echo "no purelibc runner for tests-special $rel" >>"$log"
            record FAIL "$sub/$base" run
            ;;
    esac
}
