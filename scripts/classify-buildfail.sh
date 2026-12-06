#!/bin/sh
# Classify glibc-test-run BUILD-FAIL / FAIL logs (no Python).
set -eu
ROOT="${1:-/cargo-target/glibc-test-run}"
REPORT="$ROOT/REPORT"
LOGS="$ROOT/logs"

echo "=== REPORT summary ==="
grep -c '^PASS ' "$REPORT" || true
grep -c '^FAIL ' "$REPORT" || true
grep -c '^BUILD-FAIL ' "$REPORT" || true
echo
echo "=== FAIL list ==="
grep '^FAIL ' "$REPORT" || true
echo
echo "=== BUILD-FAIL categories (first error line) ==="
tmp="$(mktemp)"
while IFS= read -r line; do
    rel="${line#BUILD-FAIL }"
    name="$(printf '%s' "$rel" | tr '/' '-')"
    name="${name%.c}.log"
    log="$LOGS/$name"
    if [ ! -f "$log" ]; then
        echo "missing-log|$rel"
        continue
    fi
    key="$(grep -E 'undefined reference|fatal error:|error:' "$log" | head -n1 | sed 's/^[[:space:]]*//')"
    if [ -z "$key" ]; then
        key="other"
    fi
    # shorten
    key="$(printf '%s' "$key" | cut -c1-140)"
    printf '%s\t%s\n' "$key" "$rel"
done <"$(grep '^BUILD-FAIL ' "$REPORT" || true)" >"$tmp" 2>/dev/null || true

# redo without process substitution portability issues
: >"$tmp"
grep '^BUILD-FAIL ' "$REPORT" | while IFS= read -r line; do
    rel="${line#BUILD-FAIL }"
    name="$(printf '%s' "$rel" | tr '/' '-')"
    name="${name%.c}.log"
    log="$LOGS/$name"
    if [ ! -f "$log" ]; then
        echo "missing-log	$rel" >>"$tmp"
        continue
    fi
    key="$(grep -E 'undefined reference|fatal error:|: error:' "$log" | head -n1 | sed 's/^[[:space:]]*//' | cut -c1-140)"
    [ -n "$key" ] || key="other"
    printf '%s\t%s\n' "$key" "$rel" >>"$tmp"
done

cut -f1 "$tmp" | sort | uniq -c | sort -rn | head -n 40
echo
echo "=== sample top category logs ==="
top="$(cut -f1 "$tmp" | sort | uniq -c | sort -rn | head -n1 | sed 's/^ *[0-9]* //')"
grep -F "$top" "$tmp" | head -n3 | while IFS= read -r row; do
    rel="${row#*$'\t'}"
    rel="$(printf '%s' "$row" | cut -f2)"
    name="$(printf '%s' "$rel" | tr '/' '-')"
    echo "---- $rel ----"
    head -n 25 "$LOGS/${name%.c}.log" 2>/dev/null || head -n 25 "$LOGS/$name"
done
rm -f "$tmp"
