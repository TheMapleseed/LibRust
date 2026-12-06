#!/bin/sh
# Scratch: try compiling upstream glibc support/*.c files against purelibc shim headers.
ROOT=/work
CC=$ROOT/scripts/purelibc-cc
SHIM=$ROOT/scripts/glibc-test/shim
G=/cargo-target/glibc
OUT=/tmp/supp
mkdir -p $OUT
for f in xwaitpid xraise xwrite xsetlocale xnewlocale support_record_failure support_capture_subprocess support_set_small_thread_stack_size xpthread_attr_setstacksize temp_file support_openpty blob_repeat support_isolate_in_subprocess xmmap; do
  echo "== $f"
  $CC -c "$G/support/$f.c" -I"$SHIM" -I"$SHIM/support" -I"$G/support" -I"$G" -iquote "$G/support" -D_GNU_SOURCE -O2 -o "$OUT/$f.o" 2>&1 | grep -E "error" | head -3
done
