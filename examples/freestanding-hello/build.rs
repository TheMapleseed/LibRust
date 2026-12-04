//! Link without any C runtime on Linux.
//!
//! Normally `cc` adds `crt1.o`, `libc.so`, `libgcc_s`, and a dynamic loader. We
//! want none of them. `purelibc` supplies `_start`, `memcpy`, `write`, and the rest,
//! so the link must use only `purelibc` and `compiler_builtins`.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    // No default libraries and no start files: `_start` comes from purelibc.
    println!("cargo::rustc-link-arg-bins=-nostdlib");
    // A statically linked executable has no dynamic loader.
    println!("cargo::rustc-link-arg-bins=-static");
    // Position-dependent code. Without a dynamic loader, nothing would apply the
    // relative relocations a PIE needs.
    println!("cargo::rustc-link-arg-bins=-no-pie");
}
