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

    // glibc-style `clone(fn, stack, flags, arg, parent_tid, tls, child_tid)`: the child
    // runs `fn(arg)` on `stack`, then leaves with `exit(2)` carrying the return value.
    ".globl purelibc_clone_fn",
    ".type purelibc_clone_fn,@function",
    "purelibc_clone_fn:",
    "test rdi, rdi",
    "jz 3f",
    "test rsi, rsi",
    "jz 3f",
    "and rsi, -16",
    "sub rsi, 16",
    "mov qword ptr [rsi], rdi",
    "mov qword ptr [rsi + 8], rcx",
    "mov edi, edx",
    "mov rdx, r8",
    "mov r10, qword ptr [rsp + 8]",
    "mov r8, r9",
    "mov eax, {nr_clone}",
    "syscall",
    "test rax, rax",
    "jnz 2f",
    "xor ebp, ebp",
    "mov rax, qword ptr [rsp]",
    "mov rdi, qword ptr [rsp + 8]",
    "add rsp, 16",
    "call rax",
    "mov edi, eax",
    "mov eax, {nr_exit}",
    "syscall",
    "ud2",
    "2:",
    "ret",
    "3:",
    "mov rax, -22",
    "ret",

    ".globl purelibc_syscall_cp_asm",
    ".globl __purelibc_cp_begin",
    ".globl __purelibc_cp_after",
    ".globl __purelibc_cp_cancel",
    ".type purelibc_syscall_cp_asm,@function",
    "purelibc_syscall_cp_asm:",
    "__purelibc_cp_begin:",
    "mov eax, dword ptr [rdi]",
    "test eax, eax",
    "jnz __purelibc_cp_cancel",
    "mov rax, rsi",
    "mov rdi, rdx",
    "mov rsi, rcx",
    "mov rdx, r8",
    "mov r10, r9",
    "mov r8, qword ptr [rsp + 8]",
    "mov r9, qword ptr [rsp + 16]",
    "syscall",
    "__purelibc_cp_after:",
    "ret",
    "__purelibc_cp_cancel:",
    "mov rax, -125",
    "ret",
    nr_clone = const pure_syscall::nr::CLONE,
    nr_exit = const pure_syscall::nr::EXIT,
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

    // glibc-style `clone(fn, stack, flags, arg, parent_tid, tls, child_tid)`: the child
    // runs `fn(arg)` on `stack`, then leaves with `exit(2)` carrying the return value.
    ".globl purelibc_clone_fn",
    ".type purelibc_clone_fn,%function",
    "purelibc_clone_fn:",
    "cbz x0, 3f",
    "cbz x1, 3f",
    "and x1, x1, #-16",
    "sub x1, x1, #16",
    "stp x0, x3, [x1]",
    "mov w0, w2",
    "mov x2, x4",
    "mov x3, x5",
    "mov x4, x6",
    "mov x8, #{nr_clone}",
    "svc #0",
    "cbz x0, 1f",
    "ret",
    "1:",
    "ldp x9, x0, [sp], #16",
    "mov x29, #0",
    "mov x30, #0",
    "blr x9",
    "mov x8, #{nr_exit}",
    "svc #0",
    "brk #0",
    "3:",
    "mov x0, #-22",
    "ret",

    ".globl purelibc_syscall_cp_asm",
    ".globl __purelibc_cp_begin",
    ".globl __purelibc_cp_after",
    ".globl __purelibc_cp_cancel",
    ".type purelibc_syscall_cp_asm,%function",
    "purelibc_syscall_cp_asm:",
    "__purelibc_cp_begin:",
    "ldr w9, [x0]",
    "cbnz w9, __purelibc_cp_cancel",
    "mov x8, x1",
    "mov x0, x2",
    "mov x1, x3",
    "mov x2, x4",
    "mov x3, x5",
    "mov x4, x6",
    "mov x5, x7",
    "svc #0",
    "__purelibc_cp_after:",
    "ret",
    "__purelibc_cp_cancel:",
    "mov x0, #-125",
    "ret",
    nr_clone = const pure_syscall::nr::CLONE,
    nr_exit = const pure_syscall::nr::EXIT,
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

    /// Raw `clone(2)` in glibc's calling convention: the child runs `entry(arg)` on
    /// `child_stack` and exits (via `exit(2)`) with its return value. Returns the child's
    /// id, or a negated errno (`-EINVAL` for a null `entry`/`child_stack`).
    ///
    /// # Safety
    ///
    /// `child_stack` must be the high end of a writable stack that stays valid for the
    /// child; the pointer arguments must satisfy `clone(2)` for the given `flags`.
    pub fn purelibc_clone_fn(
        entry: unsafe extern "C" fn(*mut c_void) -> i32,
        child_stack: *mut c_void,
        flags: i32,
        arg: *mut c_void,
        ptid: *mut i32,
        tls: *mut c_void,
        ctid: *mut i32,
    ) -> isize;

    /// Executes a Linux syscall with race-free thread cancellation check at `[__purelibc_cp_begin, __purelibc_cp_after]`.
    ///
    /// # Safety
    ///
    /// `cancel` must point to a readable 4-byte cancellation flag; syscall arguments `a0..a5` must satisfy syscall `nr`.
    pub fn purelibc_syscall_cp_asm(
        cancel: *const i32,
        nr: usize,
        a0: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
        a5: usize,
    ) -> isize;

    /// Start address of the cancelable syscall sequence.
    pub fn __purelibc_cp_begin();
    /// Address immediately following the `syscall`/`svc` instruction.
    pub fn __purelibc_cp_after();
    /// Cancellation landing pad returning `-ECANCELED` (`-125`).
    pub fn __purelibc_cp_cancel();
}
