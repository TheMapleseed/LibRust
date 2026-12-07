//! `purelibc`: a C standard library implemented in pure Rust.
//!
//! Every function is built on raw Linux system calls from `pure-syscall`, safe
//! `#![forbid(unsafe_code)]` core logic in `purelibc-core`, isolated allocator state
//! in `purelibc-alloc`, and isolated architecture assembly in `purelibc-arch`. Nothing
//! here links against glibc, musl, or the `libc` crate. Modules follow the POSIX
//! header they replace, so `purelibc::unistd::write` is the Rust form of `write(2)`.
//!
//! # Features
//!
//! * `export-symbols`: export the C ABI under its real names, so C code and
//!   Rust `#![no_std]` binaries link against this crate for `write`, `malloc`,
//!   `memcpy`, `printf`, and so on.
//! * `crt`: provide `_start`, which sets up `argc`, `argv`, `envp`, `auxv`,
//!   `__stack_chk_guard`, and runs `.init_array` / `main` / `.fini_array`.

#![no_std]

#[cfg(test)]
#[macro_use]
extern crate std;

#[cfg(not(target_os = "linux"))]
compile_error!(
    "purelibc supports Linux only. Darwin and Windows have no stable syscall ABI and \
     require their system C runtime, so a libc-free build is not possible there."
);

pub mod aio;
pub mod allocate_once;
pub mod arpa;
pub mod complex;
#[cfg(feature = "crt")]
pub mod crt;
pub mod ctype;
pub mod dirent;
pub mod dlfcn;
pub mod dynarray;
pub mod err;
pub mod errno;
pub mod fcntl;
pub mod fenv;
pub(crate) mod ffi;
pub mod fmtmsg;
pub mod fnmatch;
pub mod ftw;
pub mod glob;
pub mod grp;
pub mod iconv;
pub(crate) mod interpose;
pub mod link;
pub mod locale;
pub mod malloc;
pub mod math;
pub mod mntent;
pub mod monetary;
pub mod mqueue;
pub mod net;
pub mod netdb;
pub mod netinet;
pub mod nl_types;
pub(crate) mod nss;
pub(crate) mod owned;
pub mod poll;
pub mod pthread;
pub mod pty;
pub mod pwd;
pub mod regex;
pub mod resolv;
pub mod sched;
pub mod search;
pub(crate) mod secure;
pub mod semaphore;
pub mod setjmp;
pub mod shadow;
pub mod signal;
pub mod spawn;
pub mod stdio;
pub mod stdlib;
pub mod string;
pub use purelibc_alloc::sync;
pub mod sys;
pub mod syslog;
pub mod termios;
pub mod time;
pub mod types;
pub mod uchar;
pub mod ucontext;
pub mod unistd;
pub mod utmp;
pub mod utmpx;
pub mod wchar;
pub mod wctype;
pub mod wordexp;

use pure_syscall::decode;
use types::{c_int, ssize_t};

/// Serializes tests that make failing calls and read `errno`.
///
/// `errno` is currently process-wide, and the test harness runs tests on several threads.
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
