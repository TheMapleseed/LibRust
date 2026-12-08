//! Raw assembly `vfork` and generic variadic `syscall(2)` dispatchers.

use core::arch::global_asm;
use core::ffi::{c_int, c_long};

use pure_syscall::{nr, syscall0};
use purelibc_core::errno::set_errno_for;
use purelibc_core::types::pid_t;

/// Returns `-1` after storing `err` in the calling thread's `errno`. Called by
/// `purelibc_vfork` and `purelibc_syscall`.
#[unsafe(no_mangle)]
pub extern "C" fn purelibc_set_errno_neg1(err: c_int) -> c_long {
    // SAFETY: `gettid` takes no arguments and cannot fail.
    let tid = unsafe { syscall0(nr::GETTID) } as pid_t;
    set_errno_for(tid, err);
    -1
}

#[cfg(target_arch = "x86_64")]
global_asm!(
    ".text",
    ".globl purelibc_vfork",
    ".type purelibc_vfork,@function",
    "purelibc_vfork:",
    "pop rdx",
    "mov eax, 58", // __NR_vfork
    "syscall",
    "push rdx",
    "cmp rax, -4095",
    "jae 1f",
    "ret",
    "1:",
    "neg eax",
    "mov edi, eax",
    "jmp {set_errno}",

    ".globl purelibc_syscall",
    ".type purelibc_syscall,@function",
    "purelibc_syscall:",
    "mov rax, rdi",
    "mov rdi, rsi",
    "mov rsi, rdx",
    "mov rdx, rcx",
    "mov r10, r8",
    "mov r8, r9",
    "mov r9, [rsp + 8]",
    "syscall",
    "cmp rax, -4095",
    "jae 2f",
    "ret",
    "2:",
    "neg eax",
    "mov edi, eax",
    "jmp {set_errno}",
    set_errno = sym purelibc_set_errno_neg1,
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    ".text",
    ".globl purelibc_vfork",
    ".type purelibc_vfork,%function",
    "purelibc_vfork:",
    "mov x0, #0x4111", // CLONE_VM | CLONE_VFORK | SIGCHLD
    "mov x1, #0",
    "mov x2, #0",
    "mov x3, #0",
    "mov x4, #0",
    "mov x8, #220", // __NR_clone
    "svc #0",
    "cmn x0, #4095",
    "b.hs 1f",
    "ret",
    "1:",
    "neg x0, x0",
    "b {set_errno}",

    ".globl purelibc_syscall",
    ".type purelibc_syscall,%function",
    "purelibc_syscall:",
    "mov x8, x0",
    "mov x0, x1",
    "mov x1, x2",
    "mov x2, x3",
    "mov x3, x4",
    "mov x4, x5",
    "mov x5, x6",
    "svc #0",
    "cmn x0, #4095",
    "b.hs 2f",
    "ret",
    "2:",
    "neg x0, x0",
    "b {set_errno}",
    set_errno = sym purelibc_set_errno_neg1,
);

#[cfg(feature = "export-symbols")]
global_asm!(
    ".globl vfork",
    ".globl __vfork",
    ".globl syscall",
    ".set vfork, purelibc_vfork",
    ".set __vfork, purelibc_vfork",
    ".set syscall, purelibc_syscall",
);

unsafe extern "C" {
    /// Raw `vfork(2)` entry implemented in assembly so stack return addresses survive.
    pub fn purelibc_vfork() -> pid_t;
    /// Generic C variadic `syscall(2)` dispatcher implemented in assembly.
    pub fn purelibc_syscall(number: c_long, ...) -> c_long;
}

#[cfg(feature = "export-symbols")]
#[used]
static KEEP_SYSCALL_ASM: [crate::KeepSym; 2] = [
    crate::KeepSym(purelibc_vfork as *const ()),
    crate::KeepSym(purelibc_syscall as *const ()),
];
