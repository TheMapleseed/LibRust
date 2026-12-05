//! Process entry point (`_start`), stack canary, and ELF init/fini array execution.

use core::arch::global_asm;
use core::ffi::{c_char, c_int, c_ulong};

use pure_syscall::{nr, syscall0, syscall1, syscall3};
use purelibc_core::signal::SIGABRT;

/// Stack-smashing canary used by C compilers with `-fstack-protector*`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut __stack_chk_guard: usize = 0x0000_0aff_0a0d_5a00;

/// DSO handle marker expected by `__cxa_atexit` / C++ ABI.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static __dso_handle: usize = 0;

/// Called by compiler-inserted stack protector checks when stack corruption is detected.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __stack_chk_fail() -> ! {
    let msg = b"*** stack smashing detected ***: terminated\n";
    // SAFETY: `msg` is a static byte slice written via Linux syscalls before aborting.
    unsafe {
        let _ = syscall3(nr::WRITE, 2, msg.as_ptr() as usize, msg.len());
        let pid = syscall0(nr::GETPID) as usize;
        let tid = syscall0(nr::GETTID) as usize;
        let _ = syscall3(nr::TGKILL, pid, tid, SIGABRT as usize);
        loop {
            syscall1(nr::EXIT_GROUP, 127);
        }
    }
}

/// Reports compatible glibc version string (`gnu_get_libc_version`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gnu_get_libc_version() -> *const c_char {
    c"2.36".as_ptr()
}

/// Rust's unwinding personality symbol. With `panic = "abort"`, unwinding never runs.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rust_eh_personality() {}

#[cfg(target_arch = "x86_64")]
global_asm!(
    ".text",
    ".globl _start",
    ".type _start,@function",
    "_start:",
    "xor ebp, ebp",
    "mov rdi, rsp",
    "and rsp, -16",
    "call {start_main}",
    "ud2",
    start_main = sym start_main,
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    ".text",
    ".globl _start",
    ".type _start,%function",
    "_start:",
    "mov x29, #0",
    "mov x30, #0",
    "mov x0, sp",
    "and sp, x0, #-16",
    "bl {start_main}",
    "brk #0",
    start_main = sym start_main,
);

/// Invokes `.fini_array` destructors in reverse order at process exit.
///
/// # Safety
///
/// Must be called at most once during orderly `exit()` shutdown.
pub unsafe fn run_fini_array() {
    unsafe extern "C" {
        static __fini_array_start: extern "C" fn();
        static __fini_array_end: extern "C" fn();
    }
    let fini_start = (&raw const __fini_array_start).cast::<extern "C" fn()>();
    let fini_end = (&raw const __fini_array_end).cast::<extern "C" fn()>();
    let mut cur = fini_end;
    while cur > fini_start {
        // SAFETY: `cur` steps down inside `[__fini_array_start, __fini_array_end)`.
        unsafe {
            cur = cur.sub(1);
            (*cur)();
        }
    }
}

/// Parses the kernel's initial stack, invokes runtime setup, runs `.init_array`,
/// calls `main`, and exits with its return code.
///
/// # Safety
///
/// `sp` must be the initial stack pointer provided by the Linux kernel at `_start`.
unsafe extern "C" fn start_main(sp: *const usize) -> ! {
    unsafe extern "C" {
        fn main(argc: c_int, argv: *mut *mut c_char, envp: *mut *mut c_char) -> c_int;
        fn purelibc_crt_init(
            argc: c_int,
            argv: *mut *mut c_char,
            envp: *mut *mut c_char,
            auxv: *const c_ulong,
        ) -> usize;
        fn purelibc_crt_exit(status: c_int) -> !;
        static __init_array_start: extern "C" fn();
        static __init_array_end: extern "C" fn();
    }

    // SAFETY: Linux ELF startup places `argc`, `argv[0..argc]`, NULL, `envp[...]`,
    // NULL, `auxv[...]`, `(AT_NULL, 0)` contiguously at `sp`.
    unsafe {
        let argc = *sp as c_int;
        let argv = sp.add(1).cast::<*mut c_char>().cast_mut();
        let envp = argv.add((argc as usize) + 1);

        let mut env_end = envp;
        while !(*env_end).is_null() {
            env_end = env_end.add(1);
        }
        let aux_ptr = env_end.add(1).cast::<c_ulong>();

        let canary = purelibc_crt_init(argc, argv, envp, aux_ptr);
        // Always overwrite the published compile-time sentinel.
        __stack_chk_guard = if canary != 0 { canary } else { 0x0100 };
        crate::tls::init_main_tls(aux_ptr, __stack_chk_guard);

        let init_start = (&raw const __init_array_start).cast::<extern "C" fn()>();
        let init_end = (&raw const __init_array_end).cast::<extern "C" fn()>();
        let mut cur = init_start;
        while cur < init_end {
            (*cur)();
            cur = cur.add(1);
        }

        let status = main(argc, argv, envp);
        purelibc_crt_exit(status);
    }
}

unsafe extern "C" {
    fn _start() -> !;
}

#[used]
static KEEP_START: crate::KeepSym = crate::KeepSym(_start as *const ());
