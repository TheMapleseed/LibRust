//! aarch64 Linux system-call entry, using `svc #0`.
//!
//! Register convention: number in `x8`, arguments in `x0..x5`, result in `x0`.

use core::arch::asm;

/// System-call numbers for aarch64 Linux (`include/uapi/asm-generic/unistd.h`).
///
/// aarch64 uses the generic table, which differs from x86_64. For example, `openat`
/// is 56 here and 257 on x86_64.
pub mod nr {
    /// `close(2)`.
    pub const CLOSE: usize = 57;
    /// `read(2)`.
    pub const READ: usize = 63;
    /// `write(2)`.
    pub const WRITE: usize = 64;
    /// `lseek(2)`.
    pub const LSEEK: usize = 62;
    /// `fstat(2)`.
    pub const FSTAT: usize = 80;
    /// `exit(2)`: terminates the calling thread only.
    pub const EXIT: usize = 93;
    /// `exit_group(2)`: terminates every thread in the process.
    pub const EXIT_GROUP: usize = 94;
    /// `nanosleep(2)`.
    pub const NANOSLEEP: usize = 101;
    /// `clock_gettime(2)`.
    pub const CLOCK_GETTIME: usize = 113;
    /// `kill(2)`.
    pub const KILL: usize = 129;
    /// `getpid(2)`.
    pub const GETPID: usize = 172;
    /// `openat(2)`.
    pub const OPENAT: usize = 56;
    /// `munmap(2)`.
    pub const MUNMAP: usize = 215;
    /// `mmap(2)`.
    pub const MMAP: usize = 222;
    /// `mprotect(2)`.
    pub const MPROTECT: usize = 226;
    /// `getrandom(2)`.
    pub const GETRANDOM: usize = 278;
}

/// Issues a system call with up to six arguments and returns the raw result.
///
/// # Safety
///
/// `number` must be a system-call number whose semantics are acceptable for the
/// supplied arguments. Pointer arguments must be valid for whatever access the
/// kernel performs on them, or the caller must rely on the kernel to reject them
/// (it returns `EFAULT` for bad user pointers).
#[inline(always)]
pub unsafe fn syscall6(
    number: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> isize {
    let ret: usize;
    // SAFETY: the operands follow the aarch64 kernel ABI. Every argument register is
    // declared as clobbered, which is conservative. The asm does not set `nomem`
    // because the kernel may read or write memory behind the pointer arguments.
    unsafe {
        asm!(
            "svc 0",
            inlateout("x0") a1 => ret,
            inlateout("x1") a2 => _,
            inlateout("x2") a3 => _,
            inlateout("x3") a4 => _,
            inlateout("x4") a5 => _,
            inlateout("x5") a6 => _,
            inlateout("x8") number => _,
            options(nostack),
        );
    }
    ret as isize
}
