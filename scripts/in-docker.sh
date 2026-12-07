#!/bin/sh
# Runs scripts/check.sh (or another command) inside the Linux dev image.
#
# Usage:
#   scripts/in-docker.sh                       # full check, linux/arm64
#   PLATFORM=linux/amd64 scripts/in-docker.sh  # full check, x86_64
#   scripts/in-docker.sh cargo test -p purelibc
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PLATFORM="${PLATFORM:-linux/arm64}"
ARCH_TAG="$(printf '%s' "$PLATFORM" | tr '/' '-')"
IMAGE="purelibc-dev:$ARCH_TAG"

docker build --platform "$PLATFORM" -t "$IMAGE" "$ROOT/docker" >/dev/null

if [ "$#" -eq 0 ]; then
    set -- sh scripts/check.sh
fi

# CAP_SYS_ADMIN is required for `scripts/run-libc-test.sh` (mount namespaces /
# pivot_root). Keep the rest of the default Docker capability set.
# CAP_SYS_TIME is granted only to glibc harness runs: upstream tst-clock_settime
# calls clock_settime(CLOCK_REALTIME). The kernel clock is shared with the host.
EXTRA_CAPS=""
case "$*" in
    *run-glibc-tests*) EXTRA_CAPS="--cap-add=SYS_TIME" ;;
esac
# shellcheck disable=SC2086
exec docker run --rm --platform "$PLATFORM" --cap-add=SYS_ADMIN $EXTRA_CAPS --security-opt=seccomp=unconfined \
    -v "$ROOT":/work \
    -v purelibc-cargo-home:/usr/local/cargo/registry \
    -v "purelibc-target-$ARCH_TAG":/cargo-target \
    -e CARGO_TARGET_DIR=/cargo-target \
    -w /work \
    "$IMAGE" "$@"
