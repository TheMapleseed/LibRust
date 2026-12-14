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
#   glibc        SYS_ADMIN + SYS_TIME + fuse device cgroup (no --privileged)
#   privileged   explicit full --privileged (opt-in only)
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
# fuse cgroup rule: allow mknod/open of /dev/fuse (10:229) without --privileged.
# seccomp=unconfined: retained until a profile proves default seccomp is safe
# for the sandbox / obscure-syscall coverage in check.sh.
case "$PROFILE" in
    default)
        exec docker run --rm --platform "$PLATFORM" \
            --cap-add=SYS_ADMIN \
            --security-opt=seccomp=unconfined \
            -v "$ROOT":/work \
            -v purelibc-cargo-home:/usr/local/cargo/registry \
            -v "purelibc-target-$ARCH_TAG":/cargo-target \
            -e CARGO_TARGET_DIR=/cargo-target \
            -e PURELIBC_HARNESS_HOOKS \
            -e GLIBC_TEST_SUBDIRS \
            -e GLIBC_TEST_FILTER \
            -e GLIBC_TEST_TIMEOUT \
            -e JOBS \
            -w /work \
            "$IMAGE" "$@"
        ;;
    glibc)
        # Least privilege + fuse chardev cgroup (10:229). Host --device when present.
        if [ -e /dev/fuse ]; then
            exec docker run --rm --platform "$PLATFORM" \
                --cap-add=SYS_ADMIN \
                --cap-add=SYS_TIME \
                --device-cgroup-rule="c 10:229 rwm" \
                --device=/dev/fuse \
                --security-opt=seccomp=unconfined \
                -v "$ROOT":/work \
                -v purelibc-cargo-home:/usr/local/cargo/registry \
                -v "purelibc-target-$ARCH_TAG":/cargo-target \
                -e CARGO_TARGET_DIR=/cargo-target \
                -e PURELIBC_HARNESS_HOOKS \
                -e GLIBC_TEST_SUBDIRS \
                -e GLIBC_TEST_FILTER \
                -e GLIBC_TEST_TIMEOUT \
                -e JOBS \
                -w /work \
                "$IMAGE" "$@"
        else
            exec docker run --rm --platform "$PLATFORM" \
                --cap-add=SYS_ADMIN \
                --cap-add=SYS_TIME \
                --device-cgroup-rule="c 10:229 rwm" \
                --security-opt=seccomp=unconfined \
                -v "$ROOT":/work \
                -v purelibc-cargo-home:/usr/local/cargo/registry \
                -v "purelibc-target-$ARCH_TAG":/cargo-target \
                -e CARGO_TARGET_DIR=/cargo-target \
                -e PURELIBC_HARNESS_HOOKS \
                -e GLIBC_TEST_SUBDIRS \
                -e GLIBC_TEST_FILTER \
                -e GLIBC_TEST_TIMEOUT \
                -e JOBS \
                -w /work \
                "$IMAGE" "$@"
        fi
        ;;
    privileged)
        exec docker run --rm --platform "$PLATFORM" \
            --privileged \
            --security-opt=seccomp=unconfined \
            -v "$ROOT":/work \
            -v purelibc-cargo-home:/usr/local/cargo/registry \
            -v "purelibc-target-$ARCH_TAG":/cargo-target \
            -e CARGO_TARGET_DIR=/cargo-target \
            -e PURELIBC_HARNESS_HOOKS \
            -e GLIBC_TEST_SUBDIRS \
            -e GLIBC_TEST_FILTER \
            -e GLIBC_TEST_TIMEOUT \
            -e JOBS \
            -w /work \
            "$IMAGE" "$@"
        ;;
    *)
        echo "in-docker.sh: unknown PURELIBC_DOCKER_PROFILE='$PROFILE' (default|glibc|privileged)" >&2
        exit 2
        ;;
esac
