#!/bin/sh
# Fake compiler for probe fallback: when glibc's Makefile builds an object
# from a pattern rule or generated source, `make` with this as CC/CXX/AS
# materializes generation steps and records the real compile argv without
# producing a usable object. step.sh then recompiles with purelibc-cc.
#
# glibc's compile-command.c emits either `cc -c source … -o out` or
# `cc source -c … -o out`; both forms are accepted.
#
# Environment:
#   PURELIBC_RECORD_DIR   probe obj/<file>.d directory (required)
#   PURELIBC_REAL_AS      assembler for non-`-c` invocations (default: as)
#   PURELIBC_REAL_CC      fallback for non-`-c` (default: gcc)
set -eu

: "${PURELIBC_RECORD_DIR:?record-cc: PURELIBC_RECORD_DIR is required}"

has_c=0
out=""
prev=""
src=""
src_fallback=""
for a in "$@"; do
    case "$prev" in
        -o)
            out="$a"
            prev=""
            continue
            ;;
        -MF|-MT|-MQ|-include|-isystem|-idirafter|-iquote|-imacros|-I|-B|-x|-specs)
            prev=""
            continue
            ;;
    esac
    case "$a" in
        -c)
            has_c=1
            prev=""
            continue
            ;;
        -o)
            prev=-o
            continue
            ;;
        -MF|-MT|-MQ|-include|-isystem|-idirafter|-iquote|-imacros|-I|-B|-x|-specs)
            prev="$a"
            continue
            ;;
        -MF*|-MT*|-MQ*|-include*|-isystem*|-idirafter*|-I*|-B*|-x*|-specs*)
            prev=""
            continue
            ;;
        -*)
            prev=""
            continue
            ;;
        *)
            # Positional: prefer a translation-unit looking name; keep first
            # positional as fallback (glibc puts `source -c`, not `-c source`).
            if [ -z "$src_fallback" ]; then
                src_fallback="$a"
            fi
            case "$a" in
                *.c|*.cc|*.C|*.cpp|*.cxx|*.S|*.s|*.i|*.ii)
                    if [ -z "$src" ]; then
                        src="$a"
                    fi
                    ;;
            esac
            prev=""
            ;;
    esac
done
if [ -z "$src" ]; then
    src="$src_fallback"
fi

if [ "$has_c" -eq 1 ] && [ -n "$src" ]; then
    mkdir -p "$PURELIBC_RECORD_DIR"
    case "$src" in
        /*) abs="$src" ;;
        *)
            if [ -f "$src" ]; then
                abs="$(pwd)/$src"
            else
                abs="$src"
            fi
            ;;
    esac
    printf '%s\n' "$abs" >"$PURELIBC_RECORD_DIR/source"
    : >"$PURELIBC_RECORD_DIR/cflags"
    : >"$PURELIBC_RECORD_DIR/asflags"
    : >"$PURELIBC_RECORD_DIR/resolved"
    case "$abs" in
        *.S|*.s) flags_file="$PURELIBC_RECORD_DIR/asflags" ;;
        *) flags_file="$PURELIBC_RECORD_DIR/cflags" ;;
    esac
    prev=""
    for a in "$@"; do
        case "$prev" in
            -o)
                prev=""
                continue
                ;;
            -MF|-MT|-MQ)
                prev=""
                continue
                ;;
        esac
        case "$a" in
            -c)
                continue
                ;;
            -o|-MF|-MT|-MQ)
                prev="$a"
                continue
                ;;
            -MD|-MP|-MMD)
                continue
                ;;
            -MF*|-MT*|-MQ*)
                continue
                ;;
        esac
        if [ "$a" = "$src" ]; then
            continue
        fi
        printf '%s\n' "$a" >>"$flags_file"
        prev=""
    done
    if [ -n "$out" ]; then
        mkdir -p "$(dirname "$out")"
        : >"$out"
    fi
    exit 0
fi

real_as="${PURELIBC_REAL_AS:-as}"
case "$0" in
    *record-as.sh)
        exec "$real_as" "$@"
        ;;
esac
exec "${PURELIBC_REAL_CC:-gcc}" "$@"
