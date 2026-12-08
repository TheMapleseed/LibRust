//! A Rust program that runs with no C runtime.
//!
//! It is `#![no_std]` and `#![no_main]`, and it links with `-nostdlib`. `purelibc`
//! provides `_start`, the C ABI for I/O, `getenv`, and the heap. This program checks
//! I/O, argument handling, the global allocator, over-aligned allocation, and
//! environment lookup, then exits with `0` only if every check passes.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::{c_char, c_int};
use purelibc::malloc::Malloc;
use purelibc::stdlib::getenv;
use purelibc::string::strlen;
use purelibc::unistd::{STDERR_FILENO, STDOUT_FILENO, write};

/// Routes every Rust heap allocation through `purelibc`'s allocator.
#[global_allocator]
static ALLOCATOR: Malloc = Malloc;

/// A type whose alignment exceeds the 16-byte natural alignment of `malloc`.
#[repr(align(256))]
struct OverAligned([u8; 256]);

/// Writes `bytes` to `fd`, ignoring errors. A failed diagnostic must not change the
/// program's exit status.
fn put(fd: c_int, bytes: &[u8]) {
    // SAFETY: `bytes` is a valid slice, so its pointer is readable for `len` bytes.
    let _ = unsafe { write(fd, bytes.as_ptr().cast(), bytes.len()) };
}

/// Writes `value` in decimal to `fd`.
fn put_number(fd: c_int, mut value: usize) {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    put(fd, &digits[at..]);
}

/// C entry point, called by `purelibc`'s `_start`.
///
/// # Safety
///
/// Called only by the C runtime, with `argv` holding `argc` argument pointers followed
/// by a NULL pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn main(
    argc: c_int,
    argv: *const *mut c_char,
    _envp: *const *mut c_char,
) -> c_int {
    let mut ok = true;

    put(
        STDOUT_FILENO,
        b"hello from purelibc: no glibc, no musl, no libc crate\n",
    );

    let count = argc.max(0) as usize;
    put(STDOUT_FILENO, b"argc=");
    put_number(STDOUT_FILENO, count);
    put(STDOUT_FILENO, b"\n");

    for i in 0..count {
        // SAFETY: `_start` guarantees `argv` holds `argc` pointers followed by NULL.
        let arg = unsafe { *argv.add(i) };
        if arg.is_null() {
            ok = false;
            break;
        }
        // SAFETY: each argument is a NUL-terminated string from the kernel.
        let bytes = unsafe { core::slice::from_raw_parts(arg.cast::<u8>(), strlen(arg)) };
        put(STDOUT_FILENO, b"  arg: ");
        put(STDOUT_FILENO, bytes);
        put(STDOUT_FILENO, b"\n");
    }

    // Heap growth across several arenas, then a checksum.
    let mut values: Vec<u64> = Vec::new();
    for i in 0..10_000u64 {
        values.push(i);
    }
    let sum: u64 = values.iter().sum();
    ok &= sum == 49_995_000;

    // Over-aligned heap allocation through the forwarding-header path.
    let aligned = Box::new(OverAligned([7; 256]));
    let addr = core::ptr::from_ref(&*aligned).addr();
    ok &= addr.is_multiple_of(256) && aligned.0[255] == 7;

    // Environment lookup. The variable may be absent, so only the call itself is checked.
    // SAFETY: the literal is NUL-terminated.
    let path = unsafe { getenv(c"PATH".as_ptr()) };
    if path.is_null() {
        put(STDOUT_FILENO, b"PATH is not set\n");
    } else {
        // SAFETY: `getenv` returns a pointer to a NUL-terminated value.
        let len = unsafe { strlen(path) };
        put(STDOUT_FILENO, b"PATH length=");
        put_number(STDOUT_FILENO, len);
        put(STDOUT_FILENO, b"\n");
    }

    if ok {
        put(STDOUT_FILENO, b"all checks passed\n");
        0
    } else {
        put(STDERR_FILENO, b"a check failed\n");
        1
    }
}

/// Reports a panic and aborts. Rust requires a panic handler in `no_std` binaries.
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    put(STDERR_FILENO, b"panic: aborting\n");
    purelibc::stdlib::abort()
}
