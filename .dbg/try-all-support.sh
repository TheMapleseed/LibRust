#!/bin/sh
# Scratch: measure how many upstream glibc support/*.c library files compile.
ROOT=/work
CC=$ROOT/scripts/purelibc-cc
G=/cargo-target/glibc
OUT=/tmp/supp-all
rm -rf $OUT; mkdir -p $OUT
ok=0; bad=0
for f in $G/support/*.c; do
  b=$(basename "$f" .c)
  case "$b" in
    tst-*|test-*|*-main|*_main|*skeleton*) continue ;;
  esac
  if $CC -c "$f" -I"$G/support" -I"$G" -iquote "$G/support" -iquote "$G" -D_GNU_SOURCE -O2 -o "$OUT/$b.o" >"$OUT/$b.log" 2>&1; then
    ok=$((ok+1)); echo "OK   $b"
  else
    bad=$((bad+1)); echo "BAD  $b :: $(grep -m1 -E 'error|fatal' "$OUT/$b.log" | sed "s#$G/##" | cut -c1-160)"
  fi
done
echo "ok=$ok bad=$bad"
