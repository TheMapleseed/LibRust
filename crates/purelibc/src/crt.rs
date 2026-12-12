//! Process entry point delegation (`_start`), runtime setup, and assertion/abort hooks.

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use core::ptr::{null, null_mut};

pub use purelibc_arch::crt::{
    __libc_stack_end, __libc_start_main, __pointer_chk_guard, __pointer_chk_guard_local,
    __stack_chk_fail, __stack_chk_guard, gnu_get_libc_release, gnu_get_libc_version,
    run_fini_array, rust_eh_personality,
};

use crate::errno::{program_invocation_name, program_invocation_short_name};
use crate::stdlib::exit;
use crate::sys::auxv;
use crate::unistd::environ;

/// Assertion failure handler invoked by C `<assert.h>` (`__assert_fail`).
///
/// # Safety
///
/// `assertion`, `file`, and `function` must be valid NUL-terminated strings (or null).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __assert_fail(
    assertion: *const c_char,
    file: *const c_char,
    line: c_uint,
    function: *const c_char,
) -> ! {
    // SAFETY: `stderr` is valid; string arguments are NUL-terminated per `<assert.h>` ABI.
    unsafe {
        let _ = crate::stdio::printf::fprintf(
            crate::stdio::stderr,
            c"%s:%u: %s: Assertion `%s' failed.\n".as_ptr(),
            if file.is_null() { c"?".as_ptr() } else { file },
            line,
            if function.is_null() {
                c"?".as_ptr()
            } else {
                function
            },
            if assertion.is_null() {
                c"?".as_ptr()
            } else {
                assertion
            },
        );
        let _ = crate::stdio::fflush(crate::stdio::stderr);
    }
    crate::stdlib::abort()
}

/// Internal glibc assert entry used by in-tree tests (`__libc_assert_fail`).
///
/// # Safety
///
/// Same contract as [`__assert_fail`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_assert_fail(
    assertion: *const c_char,
    file: *const c_char,
    line: c_uint,
    function: *const c_char,
) -> ! {
    // SAFETY: forwarded to `__assert_fail` under the same pointer contract.
    unsafe { __assert_fail(assertion, file, line, function) }
}

/// Legacy assertion failure without a function name (`__assert`).
///
/// # Safety
///
/// See [`__assert_fail`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __assert(assertion: *const c_char, file: *const c_char, line: c_int) -> ! {
    // SAFETY: forwarded without a function name.
    unsafe { __assert_fail(assertion, file, line as c_uint, null()) }
}

/// Assertion failure that also prints `strerror(errnum)` (`__assert_perror_fail`).
///
/// # Safety
///
/// `file` and `function` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __assert_perror_fail(
    errnum: c_int,
    file: *const c_char,
    line: c_uint,
    function: *const c_char,
) -> ! {
    // SAFETY: stderr + strerror for the reported errno.
    unsafe {
        let _ = crate::stdio::printf::fprintf(
            crate::stdio::stderr,
            c"%s:%u: %s: Unexpected error: %s.\n".as_ptr(),
            if file.is_null() { c"?".as_ptr() } else { file },
            line,
            if function.is_null() {
                c"?".as_ptr()
            } else {
                function
            },
            crate::string::strerror(errnum),
        );
        let _ = crate::stdio::fflush(crate::stdio::stderr);
    }
    crate::stdlib::abort()
}

/// Initializes `purelibc` process globals (`environ`, `program_invocation_*`, `auxv`)
/// and returns a randomized stack canary (never the published compile-time sentinel).
///
/// Called by `purelibc_arch::crt::start_main` prior to `.init_array` and `main`.
///
/// # Safety
///
/// `argv`, `envp`, and `auxv_ptr` must be valid kernel-supplied pointers from `_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn purelibc_crt_init(
    argc: c_int,
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
    auxv_ptr: *const c_ulong,
) -> usize {
    // SAFETY: Linux ELF startup guarantees valid `argv`, `envp`, and `auxv_ptr`.
    unsafe {
        environ = envp;

        if argc > 0 && !(*argv).is_null() {
            let arg0 = *argv;
            program_invocation_name = arg0;
            let slash = crate::string::strrchr(arg0, c_int::from(b'/'));
            program_invocation_short_name = if slash.is_null() { arg0 } else { slash.add(1) };
        }

        auxv::install(auxv_ptr);
        // Publish `AT_SECURE` / setuid latch for in-tree consumers of the
        // `__libc_enable_secure` data object, then drop attacker-controlled
        // loader/locale/tmpdir vars before constructors or `main` run.
        crate::secure::sync_libc_enable_secure();
        crate::secure::scrub_environ_if_secure();

        let rnd = auxv::getauxval(auxv::AT_RANDOM) as *const usize;
        if !rnd.is_null() {
            // Keep one NUL byte in the low byte to block C string over-reads into the canary.
            let c = (*rnd) & !0xffusize;
            if c != 0 {
                return c;
            }
        }
        // `AT_RANDOM` absent/zero: reseed via `getrandom(2)`. Retry a few times;
        // if entropy is unavailable, fail closed — a known canary is worse than abort.
        for _ in 0..8 {
            let mut buf = 0usize;
            let n = pure_syscall::syscall3(
                pure_syscall::nr::GETRANDOM,
                (&raw mut buf) as usize,
                core::mem::size_of::<usize>(),
                0,
            );
            if n == core::mem::size_of::<usize>() as isize {
                let c = buf & !0xffusize;
                if c != 0 {
                    return c;
                }
            }
        }
        let msg = b"*** purelibc: cannot obtain stack canary entropy ***\n";
        let _ =
            pure_syscall::syscall3(pure_syscall::nr::WRITE, 2, msg.as_ptr() as usize, msg.len());
        loop {
            let _ = pure_syscall::syscall1(pure_syscall::nr::EXIT_GROUP, 127);
        }
    }
}

/// Registers the process exit work of glibc's `__libc_start_main` (the
/// dynamic linker's `rtld_fini`, then the program's destructors), and makes a
/// secure-execution program's standard descriptors safe before constructors run.
///
/// # Safety
///
/// Called once by `purelibc_arch::crt` startup, after relocation and TLS
/// setup; `rtld_fini` and `call_fini` must stay callable until exit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn purelibc_crt_prepare(
    rtld_fini: Option<unsafe extern "C" fn()>,
    call_fini: unsafe extern "C" fn(*mut c_void),
) {
    if let Some(f) = rtld_fini {
        crate::stdlib::atexit_unchecked(f);
    }
    // SAFETY: `call_fini` ignores its argument and stays mapped until exit.
    let _ = unsafe { crate::stdlib::__cxa_atexit(Some(call_fini), null_mut(), null_mut()) };
    if crate::secure::is_secure_execution() {
        crate::secure::check_standard_fds();
    }
}

/// The current `environ`, which constructors may have replaced, for the
/// `envp` argument of constructors and `main`.
#[unsafe(no_mangle)]
pub extern "C" fn purelibc_crt_environ() -> *mut *mut c_char {
    // SAFETY: startup is single-threaded; this reads the pointer value only.
    unsafe { environ }
}

/// Terminates the process cleanly through [`exit`] when `main` returns.
///
/// # Safety
///
/// Must only be invoked by `purelibc_arch::crt::start_main` at process termination.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn purelibc_crt_exit(status: c_int) -> ! {
    // SAFETY: invoked at process termination; `exit` runs registered `atexit` handlers.
    unsafe { exit(status) }
}

/// Historical glibc startup hook (`__libc_init_first`); a no-op under purelibc.
///
/// # Safety
///
/// Retained only for ABI completeness; arguments are ignored.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_init_first(
    _argc: c_int,
    _argv: *mut *mut c_char,
    _envp: *mut *mut c_char,
) {
}
