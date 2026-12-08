#!/bin/sh
# Runs scripts/check.sh (or another command) inside the Linux dev image.
#
# Usage:
#   scripts/in-docker.sh                       # full check, linux/arm64
#   PLATFORM=linux/amd64 scripts/in-docker.sh  # full check, x86_64
#   scripts/in-docker.sh cargo test -p purelibc
#
# PURELIBC_DOCKER_PROFILE selects the privilege tier (see docs/security-policy.kdl):
#   default      SYS_ADMIN only (check.sh, cargo test, libc-test namespaces)
#   glibc        SYS_ADMIN + SYS_TIME + /dev/fuse device (run-glibc-tests.sh)
#   privileged   full --privileged last resort when the fuse device cgroup EPERMs
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PLATFORM="${PLATFORM:-linux/arm64}"
ARCH_TAG="$(printf '%s' "$PLATFORM" | tr '/' '-')"
IMAGE="purelibc-dev:$ARCH_TAG"
docker build --platform "$PLATFORM" -t "$IMAGE" "$ROOT/docker" >/dev/null

if [ "$#" -eq 0 ]; then
    set -- sh scripts/check.sh
fi

# Default profile: glibc suite needs SYS_TIME + fuse; everything else stays lean.
if [ -n "${PURELIBC_DOCKER_PROFILE:-}" ]; then
    PROFILE="$PURELIBC_DOCKER_PROFILE"
else
    case " $* " in
        *"run-glibc-tests.sh"*) PROFILE=glibc ;;
        *) PROFILE=default ;;
    esac
fi

# CAP_SYS_ADMIN: mount namespaces / pivot_root (libc-test, container tests).
# CAP_SYS_TIME: glibc tst-clock_settime / tst-settimeofday (host CLOCK_REALTIME).
# /dev/fuse: support/tst-support_fuse; prefer --device over --privileged.
# seccomp=unconfined: retained until a profile proves default seccomp is safe
# for the sandbox / obscure-syscall coverage in check.sh.
DOCKER_OPTS=
case "$PROFILE" in
    default)
        DOCKER_OPTS="--cap-add=SYS_ADMIN --security-opt=seccomp=unconfined"
        ;;
    glibc)
        # Prefer least privilege + host fuse device. OrbStack/macOS hosts often
        # have no `/dev/fuse`; a container-local mknod still gets EPERM on open
        # without the fuse device cgroup, so fall back to --privileged only then.
        if [ -e /dev/fuse ]; then
            DOCKER_OPTS="--cap-add=SYS_ADMIN --cap-add=SYS_TIME --device=/dev/fuse --security-opt=seccomp=unconfined"
        else
            echo "in-docker.sh: no host /dev/fuse; using --privileged for glibc fuse tests" >&2
            DOCKER_OPTS="--privileged --security-opt=seccomp=unconfined"
        fi
        ;;
    privileged|fuse)
        DOCKER_OPTS="--privileged --security-opt=seccomp=unconfined"
        ;;
    *)
        echo "in-docker.sh: unknown PURELIBC_DOCKER_PROFILE='$PROFILE' (default|glibc|privileged)" >&2
        exit 2
        ;;
esac

# shellcheck disable=SC2086
exec docker run --rm --platform "$PLATFORM" $DOCKER_OPTS \
    -v "$ROOT":/work \
    -v purelibc-cargo-home:/usr/local/cargo/registry \
    -v "purelibc-target-$ARCH_TAG":/cargo-target \
    -e CARGO_TARGET_DIR=/cargo-target \
    -w /work \
    "$IMAGE" "$@"
