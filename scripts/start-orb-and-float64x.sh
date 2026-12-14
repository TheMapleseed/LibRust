#!/bin/sh
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
LOG="$ROOT/.librust-matrix-logs/float64x-round13-terminal.log"
{
  echo "==> $(date) starting OrbStack"
  orbctl start -a || orbctl start || true
  i=0
  while [ "$i" -lt 36 ]; do
    if docker info >/dev/null 2>&1; then
      echo "==> docker ready"
      break
    fi
    i=$((i + 1))
    sleep 5
  done
  docker info >/dev/null
  export PLATFORM=linux/arm64
  export GLIBC_TEST_SUBDIRS=math
  export GLIBC_TEST_FILTER='math/test-float64x-c* math/test-float64x-j* math/test-float64x-y* math/test-float64x-lgamma math/test-float64x-tgamma math/check-abi-libm.out math/test-tgmath3-macro-list.out'
  export JOBS="${JOBS:-4}"
  scripts/in-docker.sh sh -c 'scripts/run-glibc-tests.sh'
  echo "DONE_EXIT:$?"
} 2>&1 | tee "$LOG"
