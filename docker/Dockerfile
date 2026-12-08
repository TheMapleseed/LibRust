# Linux build and verification image for purelibc.
#
# The host is macOS, which has no stable syscall ABI, so every build and test of
# purelibc runs inside this Linux image. Build it for a specific platform with:
#   docker build --platform linux/arm64 -t purelibc-dev:linux-arm64 docker/
FROM rust:1-bookworm

RUN rustup component add clippy rustfmt \
    && apt-get update \
    && apt-get install -y --no-install-recommends binutils bison clang gawk gettext \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
