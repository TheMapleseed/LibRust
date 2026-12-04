//! Architecture-specific thread creation trampoline (`clone(2)`).
//!
//! After `clone` succeeds, the child thread immediately runs on `child_stack` with
//! no parent stack access and invokes `entry(arg) -> !`.

use core::arch::global_asm;
use core::ffi::c_void;

#[cfg(target_arch = "x86_64")]
global_asm!(
    ".text",
    ".globl purelibc_clone_thread",
    ".type purelibc_clone_thread,@function",
    "purelibc_clone_thread:",
    "test rsi, rsi",
    "jz 3f",
    "mov rax, qword ptr [rsp + 8]",
    "and rsi, -16",
    "sub rsi, 16",
    "mov qword ptr [rsi], r9",
    "mov qword ptr [rsi + 8], rax",
    "mov r10, rcx",
    "mov eax, {nr_clone}",
    "syscall",
    "test rax, rax",
    "jnz 2f",
    "xor ebp, ebp",
    "mov rax, qword ptr [rsp]",
    "mov rdi, qword ptr [rsp + 8]",
    "add rsp, 16",
    "call rax",
    "ud2",
    "2:",
    "ret",
    "3:",
    "mov rax, -22",
    "ret",
    nr_clone = const pure_syscall::nr::CLONE,
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    ".text",
    ".globl purelibc_clone_thread",
    ".type purelibc_clone_thread,%function",
    "purelibc_clone_thread:",
    "cbz x1, 3f",
    "and x1, x1, #-16",
    "sub x1, x1, #16",
    "stp x5, x6, [x1]",
    "mov x9, x3",
    "mov x3, x4",
    "mov x4, x9",
    "mov x8, #{nr_clone}",
    "svc #0",
    "cbz x0, 1f",
    "ret",
    "1:",
    "ldp x9, x0, [sp], #16",
    "mov x29, #0",
    "mov x30, #0",
    "blr x9",
    "brk #0",
    "3:",
    "mov x0, #-22",
    "ret",
    nr_clone = const pure_syscall::nr::CLONE,
);

unsafe extern "C" {
    /// Creates an OS thread via Linux `clone(2)` and executes `entry(arg)` on `child_stack`.
    ///
    /// # Safety
    ///
    /// `child_stack` must point to the high address of a writable, 16-byte-aligned stack
    /// buffer with at least 64 bytes available below it. `ptid` and `ctid` must be null or
    /// valid writable pointers; `entry` must never return.
    pub fn purelibc_clone_thread(
        flags: usize,
        child_stack: *mut c_void,
        ptid: *mut i32,
        ctid: *mut i32,
        tls: usize,
        entry: unsafe extern "C" fn(*mut c_void) -> !,
        arg: *mut c_void,
    ) -> isize;
}
