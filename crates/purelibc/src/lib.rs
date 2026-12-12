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

#[macro_use]
mod c_object;

#[cfg(test)]
mod abi_layout;
pub mod aio;
pub mod aliases;
pub mod alloc_buffer;
pub mod allocate_once;
pub mod argp;
pub mod argz;
pub mod arpa;
pub mod complex;
#[cfg(feature = "crt")]
pub mod crt;
pub mod ctype;
mod ctype_table;
pub mod deadline;
pub mod dirent;
pub mod dlfcn;
pub mod dynarray;
pub mod envz;
pub mod err;
pub mod errno;
pub mod error;
pub mod execinfo;
pub mod fcntl;
pub mod fd_to_filename;
pub mod fenv;
pub(crate) mod ffi;
pub mod file_change_detection;
pub mod fmtmsg;
pub mod fnmatch;
pub mod fortify;
pub mod fstab;
pub mod fts;
pub mod ftw;
pub mod gconv;
pub mod getpass;
pub mod glob;
pub mod grp;
pub mod gshadow;
pub mod iconv;
pub mod idna;
pub(crate) mod interpose;
pub mod intl;
pub mod link;
pub mod locale;
pub mod malloc;
pub mod math;
pub mod math_c23;
pub mod math_extra;
pub mod math_f128;
pub mod math_vec;
pub mod mcheck;
pub mod mntent;
pub mod monetary;
pub mod mpn;
pub mod mqueue;
pub mod net;
pub mod netdb;
pub mod netgroup;
pub mod netinet;
pub mod nl_types;
pub mod nsl;
pub mod nss;
pub mod obstack;
pub(crate) mod owned;
pub mod poll;
pub mod printf_ext;
pub mod profil;
pub mod pthread;
pub mod pty;
pub mod pwd;
pub mod rcmd;
pub mod regex;
pub mod resolv;
pub mod rpc;
pub mod sched;
pub mod search;
pub(crate) mod secure;
pub mod semaphore;
pub mod setjmp;
pub mod shadow;
pub mod signal;
pub mod sourcefilter;
pub mod spawn;
pub mod stdbit;
pub mod stdio;
pub mod stdlib;
pub mod string;
pub mod stropts;
pub mod stubs;
pub use purelibc_alloc::sync;
pub mod sys;
pub mod syslog;
pub mod termios;
pub mod thread_db;
pub mod threads;
pub mod time;
pub mod ttyent;
pub mod tunables;
pub mod types;
pub mod uchar;
pub mod ucontext;
pub mod unistd;
pub mod usershell;
pub mod utmp;
pub mod utmpx;
pub mod version_placeholders;
pub mod wchar;
pub mod wctype;
pub mod wordexp;
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub mod x86_features;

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
