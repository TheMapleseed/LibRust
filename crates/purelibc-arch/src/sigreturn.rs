//! Signal restorer (`sa_restorer`) trampoline for Linux `rt_sigaction`.

use core::arch::global_asm;

#[cfg(target_arch = "x86_64")]
global_asm!(
    ".text",
    ".globl purelibc_restore_rt",
    ".type purelibc_restore_rt,@function",
    "purelibc_restore_rt:",
    "mov eax, 15", // __NR_rt_sigreturn on x86_64
    "syscall",
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    ".text",
    ".globl purelibc_restore_rt",
    ".type purelibc_restore_rt,%function",
    "purelibc_restore_rt:",
    "mov x8, #139", // __NR_rt_sigreturn on aarch64
    "svc #0",
);

unsafe extern "C" {
    /// Kernel signal-return trampoline installed as `sa_restorer` for `rt_sigaction`.
    pub fn purelibc_restore_rt();
}
