//! Process entry point (`_start`) and start-up sequence.
//!
//! The kernel enters `_start` with the stack laid out as: `argc`, then `argc`
//! pointers to arguments, a NULL pointer, the environment pointers, a NULL pointer,
//! the auxiliary vector, and finally the strings themselves.
//!
//! `_start` aligns the stack and passes the original stack pointer to `start_main`.
//! `start_main` publishes the environment and auxiliary vector, runs the
//! `.init_array` constructors, calls the program's C `main`, and then calls `exit`.
//! This replaces `crt1.o`, `crti.o`, and `__libc_start_main` from glibc or musl.

use core::arch::global_asm;
use core::ffi::{c_char, c_int, c_ulong};

use crate::stdlib::{exit, fatal};
use crate::sys::auxv;
use crate::unistd::environ;

unsafe extern "C" {
    /// The program's entry function, `int main(int argc, char **argv, char **envp)`.
    fn main(argc: c_int, argv: *const *mut c_char, envp: *const *mut c_char) -> c_int;
}

/// Signature of an `.init_array` constructor. The C runtime passes the same arguments
/// as `main`. Rust constructors ignore them, which is safe under the C calling convention.
type InitFn = extern "C" fn(c_int, *const *mut c_char, *const *mut c_char);

unsafe extern "C" {
    // Provided by the default linker script. They bound the constructor table.
    #[link_name = "__init_array_start"]
    static INIT_ARRAY_START: [InitFn; 0];
    #[link_name = "__init_array_end"]
    static INIT_ARRAY_END: [InitFn; 0];
}

#[cfg(target_arch = "x86_64")]
global_asm!(
    ".text",
    ".globl _start",
    ".type _start,@function",
    "_start:",
    // Clear the frame pointer so backtraces end here.
    "xor ebp, ebp",
    // The kernel's stack pointer becomes the argument to `start_main`.
    "mov rdi, rsp",
    // The System V ABI needs 16-byte alignment before a call.
    "and rsp, -16",
    "call {entry}",
    // `start_main` never returns. Trap if it somehow does.
    "hlt",
    entry = sym start_main,
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    ".text",
    ".globl _start",
    ".type _start,%function",
    "_start:",
    "mov x29, #0",
    "mov x30, #0",
    // The kernel's stack pointer becomes the argument to `start_main`.
    "mov x0, sp",
    // AAPCS64 needs 16-byte alignment, so align into a scratch register first.
    "and x1, x0, #-16",
    "mov sp, x1",
    "bl {entry}",
    // `start_main` never returns. Trap if it somehow does.
    "brk #0",
    entry = sym start_main,
);

/// Personality routine that precompiled `core` and `alloc` reference.
///
/// It is never called: this runtime builds with `panic = "abort"`, so no unwinding
/// occurs. Programs that want unwinding must provide a real personality routine.
#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

/// Reads the initial stack, publishes the environment and auxiliary vector, runs the
/// constructors, and calls `main`.
///
/// # Safety
///
/// Must be called exactly once, from `_start`, with `sp` as the kernel's initial
/// stack pointer.
unsafe extern "C" fn start_main(sp: *const usize) -> ! {
    // SAFETY: the kernel places `argc` at the initial stack pointer, so this read is valid.
    let argc = unsafe { sp.read() };
    // SAFETY: `argv` begins one word after `argc`. It is valid for `argc + 1` entries,
    // including the NULL terminator.
    let argv = unsafe { sp.add(1) }.cast::<*mut c_char>();
    let Some(after_argv) = argc.checked_add(1) else {
        fatal(b"purelibc: argument count overflow\n");
    };
    // SAFETY: `envp` follows the NULL terminator of `argv`, which is `argc + 1`
    // pointers in. The kernel lays out the environment array there.
    let envp = unsafe { argv.add(after_argv) }.cast_mut();
    // SAFETY: called once, before `main`, so nothing else reads or writes `environ` yet.
    unsafe { environ = envp };

    // SAFETY: `envp` is NULL-terminated, and the auxiliary vector follows that NULL.
    let auxv_start = unsafe { after_environment(envp) };
    // SAFETY: `auxv_start` is the kernel's auxiliary vector, valid for the process lifetime.
    unsafe { auxv::install(auxv_start) };

    let Ok(argc_c) = c_int::try_from(argc) else {
        fatal(b"purelibc: too many arguments\n");
    };
    // SAFETY: the table bounds come from the linker and describe valid constructor pointers.
    unsafe { run_init_array(argc_c, argv, envp) };

    // SAFETY: `main` is the C entry function the program defines. It receives the
    // argument block the kernel set up, which is valid for the duration of the call.
    let status = unsafe { main(argc_c, argv, envp) };
    exit(status)
}

/// Returns the address just past the NULL that ends the environment array.
///
/// # Safety
///
/// `envp` must point to a NULL-terminated array of pointers.
unsafe fn after_environment(envp: *const *mut c_char) -> *const c_ulong {
    let mut cursor = envp;
    // SAFETY: the array is NULL-terminated, so the scan stops within it.
    while !unsafe { *cursor }.is_null() {
        // SAFETY: the scan has not yet reached the terminator, so the next entry is in the array.
        cursor = unsafe { cursor.add(1) };
    }
    // SAFETY: the entry after the terminator is the first auxiliary-vector word, which
    // the kernel places there.
    unsafe { cursor.add(1) }.cast()
}

/// Calls every constructor in `.init_array`, in order.
///
/// # Safety
///
/// The linker must provide `__init_array_start` and `__init_array_end`, and every entry
/// between them must be a valid function pointer.
unsafe fn run_init_array(argc: c_int, argv: *const *mut c_char, envp: *const *mut c_char) {
    // Taking the address of the linker-provided bounds reads nothing, so it needs no `unsafe`.
    let mut cursor = (&raw const INIT_ARRAY_START).cast::<InitFn>();
    let end = (&raw const INIT_ARRAY_END).cast::<InitFn>();
    while cursor < end {
        // SAFETY: `cursor` lies inside the constructor table, per the contract above.
        let constructor = unsafe { *cursor };
        constructor(argc, argv, envp);
        // SAFETY: `cursor < end`, so the next entry is still within the table.
        cursor = unsafe { cursor.add(1) };
    }
}
