//! `purelibc`: a C standard library implemented in Rust.
//!
//! Every function is built on raw Linux system calls from `pure-syscall`. Nothing
//! here links against glibc, musl, or the `libc` crate. Modules follow the POSIX
//! header they replace, so `purelibc::unistd::write` is the Rust form of
//! `write(2)` from `<unistd.h>`.
//!
//! # Features
//!
//! * `export-symbols`: export the C ABI under its real names, so C code and
//!   Rust `#![no_std]` binaries link against this crate for `write`, `malloc`,
//!   `memcpy`, and so on.
//! * `crt`: provide `_start`, which sets up `argc`, `argv`, `envp`, and calls `main`.
//!
//! # Status
//!
//! Linux only, on x86_64 and aarch64. Threads are not yet supported. `errno` and
//! the heap lock are process-wide, which is correct for single-threaded programs.

#![no_std]

#[cfg(test)]
#[macro_use]
extern crate std;

#[cfg(not(target_os = "linux"))]
compile_error!(
    "purelibc supports Linux only. Darwin and Windows have no stable syscall ABI and \
     require their system C runtime, so a libc-free build is not possible there."
);

#[cfg(feature = "crt")]
pub mod crt;
pub mod errno;
pub mod fcntl;
pub mod malloc;
pub mod signal;
pub mod stdlib;
pub mod string;
pub mod sys;
pub mod time;
pub mod types;
pub mod unistd;

mod sync;

use pure_syscall::decode;
use types::{c_int, ssize_t};

/// Serializes tests that make failing calls and read `errno`.
///
/// `errno` is process-wide, and the test harness runs tests on several threads. Without
/// this guard, one test's failure can overwrite the value another test is checking.
#[cfg(test)]
pub(crate) fn errno_test_guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Converts a raw system-call result into a C `int` return.
///
/// On failure, stores the error in `errno` and returns `-1`, as C callers expect.
pub(crate) fn ret_c_int(raw: isize) -> c_int {
    match decode(raw) {
        Ok(value) => value as c_int,
        Err(error) => {
            errno::set_errno(error.0);
            -1
        }
    }
}

/// Converts a raw system-call result into a C `ssize_t` return.
///
/// On failure, stores the error in `errno` and returns `-1`.
pub(crate) fn ret_ssize(raw: isize) -> ssize_t {
    match decode(raw) {
        Ok(value) => value as ssize_t,
        Err(error) => {
            errno::set_errno(error.0);
            -1
        }
    }
}
