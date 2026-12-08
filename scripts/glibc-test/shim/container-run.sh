#!/bin/sh
# Fixed tests-container runner: paths come only from the environment (set via
# `env KEY=val` argv by step.sh). Never interpolate caller paths into script text.
set -eu

: "${PURELIBC_SHELL_CONTAINER:?}"
: "${PURELIBC_RUN_ENV_FILE:?}"
: "${PURELIBC_RUN_ARGS_FILE:?}"
: "${PURELIBC_RUN_PROG:?}"
: "${PURELIBC_RUN_TIMEOUT:?}"

mount --bind "$PURELIBC_SHELL_CONTAINER" /bin/sh

set -- timeout -k 5s "${PURELIBC_RUN_TIMEOUT}s" env
while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    set -- "$@" "$line"
done <"$PURELIBC_RUN_ENV_FILE"
set -- "$@" "$PURELIBC_RUN_PROG"
while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    set -- "$@" "$line"
done <"$PURELIBC_RUN_ARGS_FILE"
exec "$@"
