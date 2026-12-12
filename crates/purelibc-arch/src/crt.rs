//! Process entry point (`_start`), stack canary, and ELF init/fini array execution.

use core::arch::global_asm;
use core::ffi::{c_char, c_int, c_ulong, c_void};

use pure_syscall::{nr, syscall0, syscall1, syscall3, syscall4};
use purelibc_core::signal::SIGABRT;

/// Stack-smashing canary used by C compilers with `-fstack-protector*`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[allow(
    non_upper_case_globals,
    reason = "C ABI symbol name read by compiler-generated stack protector code"
)]
pub static mut __stack_chk_guard: usize = 0x0000_0aff_0a0d_5a00;

/// Pointer-mangling guard used by glibc's `PTR_MANGLE` (`__pointer_chk_guard`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[allow(
    non_upper_case_globals,
    reason = "C ABI symbol name for glibc pointer guard"
)]
pub static mut __pointer_chk_guard: usize = 0x0000_0aff_0a0d_5a00;

/// Hidden local alias of the pointer guard (`__pointer_chk_guard_local`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[allow(
    non_upper_case_globals,
    reason = "C ABI symbol name for glibc local pointer guard"
)]
pub static mut __pointer_chk_guard_local: usize = 0x0000_0aff_0a0d_5a00;

/// Called by compiler-inserted stack protector checks when stack corruption is detected.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __stack_chk_fail() -> ! {
    let msg = b"*** stack smashing detected ***: terminated\n";
    // SAFETY: `msg` is a static byte slice written to stderr.
    let _ = unsafe { syscall3(nr::WRITE, 2, msg.as_ptr() as usize, msg.len()) };
    abort_raw()
}

// Hidden local alias of `__stack_chk_fail` for `-fstack-protector` PIC objects
// that reference `__stack_chk_fail_local` with hidden visibility. Include the
// CET / BTI landing pad so the failure path is never an indirect-branch gadget.
#[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
global_asm!(
    ".globl __stack_chk_fail_local",
    ".hidden __stack_chk_fail_local",
    ".type __stack_chk_fail_local, @function",
    "__stack_chk_fail_local:",
    "endbr64",
    "jmp __stack_chk_fail",
    ".size __stack_chk_fail_local, .-__stack_chk_fail_local",
);

#[cfg(all(feature = "export-symbols", target_arch = "aarch64"))]
global_asm!(
    ".globl __stack_chk_fail_local",
    ".hidden __stack_chk_fail_local",
    ".type __stack_chk_fail_local, %function",
    "__stack_chk_fail_local:",
    "bti c",
    "b __stack_chk_fail",
    ".size __stack_chk_fail_local, .-__stack_chk_fail_local",
);

/// Kernel `struct sigaction` as taken by `rt_sigaction` on x86_64 and aarch64.
#[repr(C)]
struct KernelSigaction {
    handler: usize,
    flags: c_ulong,
    restorer: usize,
    mask: u64,
}

/// Sends `SIGABRT` to the calling thread.
fn raise_abrt() {
    // SAFETY: `getpid`/`gettid`/`tgkill` take no pointers.
    unsafe {
        let pid = syscall0(nr::GETPID) as usize;
        let tid = syscall0(nr::GETTID) as usize;
        let _ = syscall3(nr::TGKILL, pid, tid, SIGABRT as usize);
    }
}

/// glibc's `abort` sequence on raw system calls, usable while the stack or the
/// C library state may be corrupt: raise `SIGABRT`; if that returns, block all
/// signals, reset `SIGABRT` to its default action, raise it again and unblock
/// it alone; then trap, and finally exit with status 127.
pub fn abort_raw() -> ! {
    raise_abrt();
    let all: u64 = !0;
    let dfl = KernelSigaction {
        handler: 0,
        flags: 0,
        restorer: 0,
        mask: all,
    };
    let abrt: u64 = 1 << (SIGABRT - 1);
    // SAFETY: the masks and action are live locals of the kernel's layout and
    // size; no old values are requested.
    unsafe {
        let _ = syscall4(nr::RT_SIGPROCMASK, 0, (&raw const all) as usize, 0, 8);
        let _ = syscall4(
            nr::RT_SIGACTION,
            SIGABRT as usize,
            (&raw const dfl) as usize,
            0,
            8,
        );
    }
    raise_abrt();
    // SAFETY: as above; `1` is `SIG_UNBLOCK`.
    let _ = unsafe { syscall4(nr::RT_SIGPROCMASK, 1, (&raw const abrt) as usize, 0, 8) };
    // SAFETY: the trap only raises a synchronous fault in this thread.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("hlt", options(nomem, nostack));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("brk #1000", options(nomem, nostack));
    }
    loop {
        // SAFETY: `exit_group` takes no pointers and does not return.
        unsafe { syscall1(nr::EXIT_GROUP, 127) };
    }
}

/// Reports compatible glibc version string (`gnu_get_libc_version`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gnu_get_libc_version() -> *const c_char {
    c"2.44".as_ptr()
}

/// Reports the release status of the C library (`gnu_get_libc_release`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gnu_get_libc_release() -> *const c_char {
    c"stable".as_ptr()
}

/// Rust's unwinding personality symbol. With `panic = "abort"`, unwinding never runs.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rust_eh_personality() {}

// `_start` is weak so that a program linked with glibc's `crt1.o` keeps that
// entry point, which reaches the same startup through `__libc_start_main`.
// The ELF ABI passes the dynamic linker's `rtld_fini` in `rdx` / `x0`.
#[cfg(target_arch = "x86_64")]
global_asm!(
    ".text",
    ".weak _start",
    ".type _start,@function",
    "_start:",
    "xor ebp, ebp",
    "mov rsi, rdx",
    "mov rdi, rsp",
    "and rsp, -16",
    "call {start_main}",
    "ud2",
    start_main = sym start_main,
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    ".text",
    ".weak _start",
    ".type _start,%function",
    "_start:",
    "mov x29, #0",
    "mov x30, #0",
    "mov x1, x0",
    "mov x0, sp",
    "and sp, x0, #-16",
    "bl {start_main}",
    "brk #0",
    start_main = sym start_main,
);

// Empty weak `_init` / `_fini` for programs linked without `crti.o` /
// `crtn.o`; a program's own (from those objects) replaces them. Definitions
// rather than weak references: a static PIE turns an undefined weak address
// into a base-relative relocation, so it would not read as null.
#[cfg(target_arch = "x86_64")]
global_asm!(
    ".pushsection .text._init,\"ax\",@progbits",
    ".weak _init",
    ".type _init,@function",
    "_init:",
    "endbr64",
    "ret",
    ".size _init,.-_init",
    ".popsection",
    ".pushsection .text._fini,\"ax\",@progbits",
    ".weak _fini",
    ".type _fini,@function",
    "_fini:",
    "endbr64",
    "ret",
    ".size _fini,.-_fini",
    ".popsection",
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    ".pushsection .text._init,\"ax\",%progbits",
    ".weak _init",
    ".type _init,%function",
    "_init:",
    "hint #34",
    "ret",
    ".size _init,.-_init",
    ".popsection",
    ".pushsection .text._fini,\"ax\",%progbits",
    ".weak _fini",
    ".type _fini,%function",
    "_fini:",
    "hint #34",
    "ret",
    ".size _fini,.-_fini",
    ".popsection",
);

unsafe extern "C" {
    /// The program's `.init` section entry (`crti.o` + `crtn.o`), or the empty default.
    fn _init();
    /// The program's `.fini` section entry (`crti.o` + `crtn.o`), or the empty default.
    fn _fini();
}

// `__dso_handle` identifies the executable to `__cxa_atexit`. GCC's
// `crtbegin*.o` defines it when the program is linked with them; this weak
// definition serves programs linked without.
#[cfg(target_arch = "x86_64")]
global_asm!(
    ".pushsection .rodata.__dso_handle,\"a\",@progbits",
    ".balign 8",
    ".weak __dso_handle",
    ".hidden __dso_handle",
    ".type __dso_handle,@object",
    ".size __dso_handle,8",
    "__dso_handle:",
    ".quad 0",
    ".popsection",
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    ".pushsection .rodata.__dso_handle,\"a\",%progbits",
    ".balign 8",
    ".weak __dso_handle",
    ".hidden __dso_handle",
    ".type __dso_handle,%object",
    ".size __dso_handle,8",
    "__dso_handle:",
    ".xword 0",
    ".popsection",
);

/// Lowest address of the initial process stack (`__libc_stack_end`), recorded
/// before any constructor runs.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[allow(
    non_upper_case_globals,
    reason = "C ABI symbol name read by the C runtime and debuggers"
)]
pub static mut __libc_stack_end: *mut c_void = core::ptr::null_mut();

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

/// An `.preinit_array`/`.init_array` entry; the executable's constructors
/// receive `main`'s arguments, as with glibc.
type InitFn = unsafe extern "C" fn(c_int, *mut *mut c_char, *mut *mut c_char);

/// Runs the constructors in `[start, end)` in order.
///
/// # Safety
///
/// `start..end` must be a linker-provided init array of this executable.
unsafe fn run_init_array(
    start: *const InitFn,
    end: *const InitFn,
    argc: c_int,
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
) {
    let mut cur = start;
    while cur < end {
        // SAFETY: `cur` steps through the array; each entry is a constructor.
        unsafe {
            (*cur)(argc, argv, envp);
            cur = cur.add(1);
        }
    }
}

/// The program's `main`.
type MainFn = unsafe extern "C" fn(c_int, *mut *mut c_char, *mut *mut c_char) -> c_int;

/// Runs `.fini_array` in reverse, then `_fini` (glibc `call_fini`), as the
/// first exit handler registered, so it runs after the program's own.
unsafe extern "C" fn call_fini(_unused: *mut c_void) {
    // SAFETY: registered once at startup and run once by `exit`.
    unsafe {
        run_fini_array();
        _fini();
    }
}

/// Process startup shared by `_start` and `__libc_start_main`, in the order of
/// glibc's static `__libc_start_main`: relocation, TLS and canary, exit
/// handlers, `.preinit_array`, `_init`, `.init_array`, then `main` and `exit`.
///
/// `main` is `None` for this program's own `main`, whose address is taken
/// only after relocation (it may be loaded from the GOT).
///
/// # Safety
///
/// `argv` must be the kernel's argument vector (followed by the environment
/// and auxiliary vector) and nothing may have touched relocated data yet.
unsafe fn start_program(
    main: Option<MainFn>,
    argc: c_int,
    argv: *mut *mut c_char,
    rtld_fini: Option<unsafe extern "C" fn()>,
    stack_end: *mut c_void,
) -> ! {
    unsafe extern "C" {
        fn purelibc_crt_init(
            argc: c_int,
            argv: *mut *mut c_char,
            envp: *mut *mut c_char,
            auxv: *const c_ulong,
        ) -> usize;
        fn purelibc_crt_prepare(
            rtld_fini: Option<unsafe extern "C" fn()>,
            call_fini: unsafe extern "C" fn(*mut c_void),
        );
        fn purelibc_crt_environ() -> *mut *mut c_char;
        fn purelibc_crt_exit(status: c_int) -> !;
        #[link_name = "main"]
        fn program_main(argc: c_int, argv: *mut *mut c_char, envp: *mut *mut c_char) -> c_int;
        static __preinit_array_start: InitFn;
        static __preinit_array_end: InitFn;
        static __init_array_start: InitFn;
        static __init_array_end: InitFn;
    }

    // SAFETY: Linux ELF startup places `argc`, `argv[0..argc]`, NULL, `envp[...]`,
    // NULL, `auxv[...]`, `(AT_NULL, 0)` contiguously. Until `relocate_early`
    // returns, only locals and the stack may be touched.
    unsafe {
        let envp = argv.wrapping_add((argc as usize).wrapping_add(1));
        let mut env_end = envp;
        while !(*env_end).is_null() {
            env_end = env_end.wrapping_add(1);
        }
        let aux_ptr = env_end.wrapping_add(1).cast::<c_ulong>();
        crate::selfreloc::relocate_early(aux_ptr);
        __libc_stack_end = stack_end;

        let canary = purelibc_crt_init(argc, argv, envp, aux_ptr);
        // `purelibc_crt_init` fail-closes on entropy failure; a zero return is
        // unreachable and must not fall back to a known canary.
        if canary == 0 {
            loop {
                core::hint::spin_loop();
            }
        }
        __stack_chk_guard = canary;
        crate::tls::init_main_tls(aux_ptr, __stack_chk_guard);
        // Pointer mangling must not share the stack canary (independent AT_RANDOM word).
        let pointer_guard = crate::tls::pointer_guard_value();
        __pointer_chk_guard = pointer_guard;
        __pointer_chk_guard_local = pointer_guard;
        crate::selfreloc::relocate_late(aux_ptr);

        purelibc_crt_prepare(rtld_fini, call_fini);

        let env = purelibc_crt_environ();
        run_init_array(
            (&raw const __preinit_array_start).cast::<InitFn>(),
            (&raw const __preinit_array_end).cast::<InitFn>(),
            argc,
            argv,
            env,
        );
        _init();
        run_init_array(
            (&raw const __init_array_start).cast::<InitFn>(),
            (&raw const __init_array_end).cast::<InitFn>(),
            argc,
            argv,
            env,
        );

        let main: MainFn = main.unwrap_or(program_main);
        let status = main(argc, argv, purelibc_crt_environ());
        purelibc_crt_exit(status);
    }
}

/// Entry from this library's own `_start`.
///
/// # Safety
///
/// `sp` must be the initial stack pointer provided by the Linux kernel at `_start`.
unsafe extern "C" fn start_main(sp: *const usize, rtld_fini: Option<unsafe extern "C" fn()>) -> ! {
    // SAFETY: the kernel's initial stack starts with `argc` followed by `argv`.
    unsafe {
        let argc = *sp as c_int;
        let argv = sp.wrapping_add(1).cast::<*mut c_char>().cast_mut();
        start_program(None, argc, argv, rtld_fini, sp.cast_mut().cast())
    }
}

/// Program startup called by glibc's `crt1.o` / `Scrt1.o` / `rcrt1.o`
/// (`__libc_start_main`). As in glibc's static library, `init` and `fini` are
/// ignored: constructors and destructors come from the ELF arrays.
///
/// # Safety
///
/// Must be called once, from the process entry point, with the kernel's
/// `argc`/`argv` and before anything touches relocated data.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_start_main(
    main: Option<MainFn>,
    argc: c_int,
    argv: *mut *mut c_char,
    _init: Option<InitFn>,
    _fini: Option<unsafe extern "C" fn()>,
    rtld_fini: Option<unsafe extern "C" fn()>,
    stack_end: *mut c_void,
) -> ! {
    if main.is_none() {
        abort_raw();
    }
    // SAFETY: forwarded from the entry point per this function's contract.
    unsafe { start_program(main, argc, argv, rtld_fini, stack_end) }
}

unsafe extern "C" {
    fn _start() -> !;
}

#[used]
static KEEP_START: crate::KeepSym = crate::KeepSym(_start as *const ());
#[used]
static KEEP_LIBC_START_MAIN: crate::KeepSym = crate::KeepSym(__libc_start_main as *const ());
