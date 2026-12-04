#!/bin/sh
# Runs every verification step for purelibc on Linux.
#
# Requires: cargo, rustfmt, clippy, readelf and nm (binutils). Use
# scripts/in-docker.sh on a non-Linux host.
#
# Every step runs with warnings denied, because warnings are not acceptable here.
set -eu

cd "$(dirname "$0")/.."
export RUSTFLAGS="-D warnings"
TARGET_DIR="${CARGO_TARGET_DIR:-target}"

step() {
    printf '\n==> %s\n' "$1"
}

step "rustfmt"
cargo fmt --all -- --check

step "clippy: library crates (all targets)"
cargo clippy -p pure-syscall -p purelibc --all-targets -- -D warnings

step "clippy: freestanding example"
cargo clippy -p freestanding-hello --bin freestanding-hello -- -D warnings

step "unit tests"
cargo test -p pure-syscall -p purelibc

step "build freestanding example (release)"
cargo build -p freestanding-hello --release

BIN="$TARGET_DIR/release/freestanding-hello"

step "no libc crate anywhere in the dependency graph"
if cargo tree -p freestanding-hello -e normal --prefix none | sort -u | grep -E '^libc( |$)'; then
    echo "FAIL: the libc crate is a dependency" >&2
    exit 1
fi
echo "ok: libc crate absent"

step "binary has no dynamic dependencies and no interpreter"
if readelf -d "$BIN" | grep -q '(NEEDED)'; then
    readelf -d "$BIN" | grep '(NEEDED)' >&2
    echo "FAIL: binary links shared libraries" >&2
    exit 1
fi
if readelf -l "$BIN" | grep -q 'INTERP'; then
    echo "FAIL: binary requests a dynamic loader" >&2
    exit 1
fi
echo "ok: static, no NEEDED entries, no PT_INTERP"

step "binary carries no glibc or musl identity"
if strings "$BIN" | grep -E 'GLIBC_[0-9]|libc\.so\.[0-9]|ld-linux|ld-musl|__libc_start_main' >&2; then
    echo "FAIL: binary references a C library" >&2
    exit 1
fi
echo "ok: no glibc or musl strings"

step "binary has no unresolved symbols"
UNDEFINED="$(nm "$BIN" | grep ' U ' || true)"
if [ -n "$UNDEFINED" ]; then
    printf '%s\n' "$UNDEFINED" >&2
    echo "FAIL: unresolved symbols" >&2
    exit 1
fi
echo "ok: none"

step "binary runs and reports success"
"$BIN" alpha "beta gamma"
echo "ok: exit status 0"
