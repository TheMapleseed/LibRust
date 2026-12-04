//! x86_64 Linux system-call entry, using the `syscall` instruction.
//!
//! Register convention: number in `rax`, arguments in `rdi, rsi, rdx, r10, r8, r9`,
//! result in `rax`. The `syscall` instruction itself overwrites `rcx` and `r11`.

use core::arch::asm;

/// System-call numbers for x86_64 Linux (`arch/x86/entry/syscalls/syscall_64.tbl`).
pub mod nr {
    /// `read(2)`.
    pub const READ: usize = 0;
    /// `write(2)`.
    pub const WRITE: usize = 1;
    /// `close(2)`.
    pub const CLOSE: usize = 3;
    /// `fstat(2)`.
    pub const FSTAT: usize = 5;
    /// `lseek(2)`.
    pub const LSEEK: usize = 8;
    /// `mmap(2)`.
    pub const MMAP: usize = 9;
    /// `mprotect(2)`.
    pub const MPROTECT: usize = 10;
    /// `munmap(2)`.
    pub const MUNMAP: usize = 11;
    /// `nanosleep(2)`.
    pub const NANOSLEEP: usize = 35;
    /// `getpid(2)`.
    pub const GETPID: usize = 39;
    /// `exit(2)`: terminates the calling thread only.
    pub const EXIT: usize = 60;
    /// `kill(2)`.
    pub const KILL: usize = 62;
    /// `clock_gettime(2)`.
    pub const CLOCK_GETTIME: usize = 228;
    /// `exit_group(2)`: terminates every thread in the process.
    pub const EXIT_GROUP: usize = 231;
    /// `openat(2)`.
    pub const OPENAT: usize = 257;
    /// `getrandom(2)`.
    pub const GETRANDOM: usize = 318;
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
    // SAFETY: the operands follow the x86_64 kernel ABI. Every argument register is
    // declared as clobbered, which is conservative. The asm does not set `nomem`
    // because the kernel may read or write memory behind the pointer arguments.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            inlateout("rdi") a1 => _,
            inlateout("rsi") a2 => _,
            inlateout("rdx") a3 => _,
            inlateout("r10") a4 => _,
            inlateout("r8") a5 => _,
            inlateout("r9") a6 => _,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret as isize
}
