//! User-space context switching (`<ucontext.h>`): getcontext, setcontext, swapcontext.
//!
//! Layout constants (LP64 Linux):
//!
//! **x86-64 `ucontext_t`**
//! ```text
//! 0:    uc_flags  (8)
//! 8:    uc_link   (8)
//! 16:   uc_stack  (24: ss_sp/ss_flags/ss_size)
//! 40:   uc_mcontext (256: gregs[23] + fpregs + reserved)
//!       gregs[n] = offset 40 + n*8
//!       REG_R8=0 R9=1 R10=2 R11=3 R12=4 R13=5 R14=6 R15=7
//!       REG_RDI=8 RSI=9 RBP=10 RBX=11 RDX=12 RAX=13 RCX=14
//!       REG_RSP=15 RIP=16 EFL=17 CSGSFS=18
//! 224:  uc_mcontext.fpregs (8)
//! 296:  uc_sigmask (128)
//! 424:  __fpregs_mem (512; `fnstenv` image at +0, mxcsr at +24 = 448)
//! 936:  __ssp (32)
//! ```
//!
//! **aarch64 `ucontext_t`**
//! ```text
//! 0:    uc_flags (8)
//! 8:    uc_link  (8)
//! 16:   uc_stack (24)
//! 40:   uc_sigmask (128)
//! 176:  uc_mcontext (16-byte aligned)
//!       fault_address at +0 (8)
//!       regs[n] at +8 + n*8  (n=0..30)
//!       sp at +256
//!       pc at +264
//! 464:  uc_mcontext.__reserved: fpsimd_context
//!       magic 0x46508001 at +0, size 528 at +4, fpsr at +8, fpcr at +12,
//!       vregs[n] at +16 + n*16 (q8..q15 at 608..736)
//! 992:  terminating null context header
//! ```
//!
//! `makecontext` lives in `purelibc/src/ucontext.rs` (needs VaList).

#![allow(non_camel_case_types)]

use core::arch::global_asm;

use pure_syscall::{decode, nr, syscall4};
use purelibc_core::signal::{SIG_SETMASK, mask_for_procmask};
use purelibc_core::types::sigset_t;

// ─── x86-64 offset constants ────────────────────────────────────────────────
#[cfg(target_arch = "x86_64")]
/// Byte offsets and `gregs` indices within `ucontext_t` for x86-64.
pub mod offsets {
    /// Byte offset of `uc_mcontext.gregs[0]` within `ucontext_t`.
    pub const GREGS_BASE: usize = 40;
    /// Byte offset of `uc_sigmask` within `ucontext_t`.
    pub const SIGMASK: usize = 296;
    /// `gregs` index for R8.
    pub const REG_R8: usize = 0;
    /// `gregs` index for R9.
    pub const REG_R9: usize = 1;
    /// `gregs` index for R10.
    pub const REG_R10: usize = 2;
    /// `gregs` index for R11.
    pub const REG_R11: usize = 3;
    /// `gregs` index for R12.
    pub const REG_R12: usize = 4;
    /// `gregs` index for R13.
    pub const REG_R13: usize = 5;
    /// `gregs` index for R14.
    pub const REG_R14: usize = 6;
    /// `gregs` index for R15.
    pub const REG_R15: usize = 7;
    /// `gregs` index for RDI.
    pub const REG_RDI: usize = 8;
    /// `gregs` index for RSI.
    pub const REG_RSI: usize = 9;
    /// `gregs` index for RBP.
    pub const REG_RBP: usize = 10;
    /// `gregs` index for RBX.
    pub const REG_RBX: usize = 11;
    /// `gregs` index for RDX.
    pub const REG_RDX: usize = 12;
    /// `gregs` index for RAX.
    pub const REG_RAX: usize = 13;
    /// `gregs` index for RCX.
    pub const REG_RCX: usize = 14;
    /// `gregs` index for RSP.
    pub const REG_RSP: usize = 15;
    /// `gregs` index for RIP.
    pub const REG_RIP: usize = 16;
    /// `gregs` index for EFLAGS.
    pub const REG_EFL: usize = 17;
}

// ─── aarch64 offset constants ────────────────────────────────────────────────
#[cfg(target_arch = "aarch64")]
/// Byte offsets within `ucontext_t` for aarch64.
pub mod offsets {
    /// Byte offset of `uc_sigmask` within `ucontext_t`.
    pub const SIGMASK: usize = 40;
}

// ─── Shared signal-mask helpers ──────────────────────────────────────────────

/// Saves the caller's signal mask into `ucp->uc_sigmask`.
///
/// Called from assembly; the calling convention is the standard C `extern "C"`.
///
/// # Safety
///
/// `ucp` must point to at least `SIGMASK + 128` writable bytes.
pub unsafe extern "C" fn purelibc_getcontext_save_mask(ucp: *mut u8) {
    // SAFETY: `ucp` is valid per caller contract; `SIGMASK` is in-bounds.
    let sigmask_ptr = unsafe { ucp.add(offsets::SIGMASK).cast::<sigset_t>() };
    let mut kold: u64 = 0;
    // rt_sigprocmask(SIG_BLOCK, NULL, &kold, 8) — with NULL set, this is a pure read.
    // SAFETY: `kold` is a local stack variable.
    let raw = unsafe { syscall4(nr::RT_SIGPROCMASK, 0, 0, (&raw mut kold) as usize, 8) };
    if decode(raw).is_ok() {
        // SAFETY: `sigmask_ptr` is writable per caller contract.
        unsafe {
            let mut m = sigset_t::default();
            m.__val[0] = kold;
            core::ptr::write(sigmask_ptr, m);
        }
    }
}

/// Restores the signal mask from `ucp->uc_sigmask`.
///
/// # Safety
///
/// `ucp` must point to a valid `ucontext_t` whose `uc_sigmask` was initialised by
/// `getcontext` or `makecontext`.
pub unsafe extern "C" fn purelibc_setcontext_restore_mask(ucp: *const u8) {
    // SAFETY: `ucp` is valid and readable; `SIGMASK` is in-bounds.
    let sigmask_ptr = unsafe { ucp.add(offsets::SIGMASK).cast::<sigset_t>() };
    // SAFETY: `sigmask_ptr` was written by `purelibc_getcontext_save_mask`.
    let mask = unsafe { core::ptr::read(sigmask_ptr) };
    let kset: u64 = mask_for_procmask(SIG_SETMASK, mask.__val[0]);
    // rt_sigprocmask(SIG_SETMASK, &kset, NULL, 8)
    // SAFETY: `kset` is a local stack variable.
    let _ = unsafe {
        syscall4(
            nr::RT_SIGPROCMASK,
            SIG_SETMASK as usize,
            (&raw const kset) as usize,
            0,
            8,
        )
    };
}

// ─── x86-64 assembly ─────────────────────────────────────────────────────────
#[cfg(target_arch = "x86_64")]
global_asm!(
    ".text",

    // ── getcontext ──────────────────────────────────────────────────────────
    ".globl getcontext",
    ".type getcontext,@function",
    "getcontext:",
    // Save all general-purpose registers into uc_mcontext.gregs.
    // rdi = pointer to ucontext_t.
    "mov  [rdi+40+0*8],  r8",
    "mov  [rdi+40+1*8],  r9",
    "mov  [rdi+40+2*8],  r10",
    "mov  [rdi+40+3*8],  r11",
    "mov  [rdi+40+4*8],  r12",
    "mov  [rdi+40+5*8],  r13",
    "mov  [rdi+40+6*8],  r14",
    "mov  [rdi+40+7*8],  r15",
    "mov  [rdi+40+8*8],  rdi",   // REG_RDI — save rdi itself
    "mov  [rdi+40+9*8],  rsi",
    "mov  [rdi+40+10*8], rbp",
    "mov  [rdi+40+11*8], rbx",
    "mov  [rdi+40+12*8], rdx",
    "mov  qword ptr [rdi+40+13*8], 0",  // REG_RAX = 0 (return value on resume)
    "mov  [rdi+40+14*8], rcx",
    // RSP: caller's stack pointer is rsp+8 (after the return address was pushed).
    "lea  rax, [rsp+8]",
    "mov  [rdi+40+15*8], rax",
    // RIP: return address sitting at [rsp].
    "mov  rax, [rsp]",
    "mov  [rdi+40+16*8], rax",
    // EFLAGS.
    "pushfq",
    "pop  qword ptr [rdi+40+17*8]",
    // Floating-point environment into __fpregs_mem, as glibc does. `fnstenv`
    // masks all x87 exceptions, so `fldenv` puts the live environment back.
    "lea  rcx, [rdi+424]",
    "mov  [rdi+224], rcx",
    "fnstenv [rcx]",
    "fldenv  [rcx]",
    "stmxcsr [rdi+448]",
    // Save signal mask (clobbers rdi: preserve it in rbx).
    "push rbx",
    "mov  rbx, rdi",
    "call {save_mask}",
    "pop  rbx",
    "xor  eax, eax",
    "ret",

    // ── setcontext ──────────────────────────────────────────────────────────
    ".globl setcontext",
    ".type setcontext,@function",
    "setcontext:",
    // rdi = pointer to ucontext_t.
    // Restore signal mask first (before we clobber rsp/rip).
    "push rbx",
    "mov  rbx, rdi",
    "call {restore_mask}",
    "mov  rdi, rbx",
    "pop  rbx",
    // Floating-point environment; a context without `fpregs` keeps the live one.
    "mov  rcx, [rdi+224]",
    "test rcx, rcx",
    "jz   2f",
    "fldenv  [rcx]",
    "ldmxcsr [rdi+448]",
    "2:",
    // Restore registers.
    "mov  r8,  [rdi+40+0*8]",
    "mov  r9,  [rdi+40+1*8]",
    "mov  r10, [rdi+40+2*8]",
    "mov  r11, [rdi+40+3*8]",
    "mov  r12, [rdi+40+4*8]",
    "mov  r13, [rdi+40+5*8]",
    "mov  r14, [rdi+40+6*8]",
    "mov  r15, [rdi+40+7*8]",
    // Restore RSI, RBP, RBX, RDX, RCX (not RAX / RDI yet).
    "mov  rsi, [rdi+40+9*8]",
    "mov  rbp, [rdi+40+10*8]",
    "mov  rbx, [rdi+40+11*8]",
    "mov  rdx, [rdi+40+12*8]",
    "mov  rcx, [rdi+40+14*8]",
    // Restore flags.
    "push qword ptr [rdi+40+17*8]",
    "popfq",
    // Switch stack.
    "mov  rsp, [rdi+40+15*8]",
    // Push RIP as the target for the final `ret`.
    "push qword ptr [rdi+40+16*8]",
    // Restore RAX (setcontext returns 0 on the resumed side).
    "mov  rax, [rdi+40+13*8]",
    // Restore RDI last.
    "mov  rdi, [rdi+40+8*8]",
    "ret",

    // ── swapcontext ─────────────────────────────────────────────────────────
    ".globl swapcontext",
    ".type swapcontext,@function",
    "swapcontext:",
    // rdi = oucp, rsi = ucp.
    // Save current context into *oucp (identical to getcontext body).
    "mov  [rdi+40+0*8],  r8",
    "mov  [rdi+40+1*8],  r9",
    "mov  [rdi+40+2*8],  r10",
    "mov  [rdi+40+3*8],  r11",
    "mov  [rdi+40+4*8],  r12",
    "mov  [rdi+40+5*8],  r13",
    "mov  [rdi+40+6*8],  r14",
    "mov  [rdi+40+7*8],  r15",
    "mov  [rdi+40+8*8],  rdi",
    "mov  [rdi+40+9*8],  rsi",
    "mov  [rdi+40+10*8], rbp",
    "mov  [rdi+40+11*8], rbx",
    "mov  [rdi+40+12*8], rdx",
    "mov  qword ptr [rdi+40+13*8], 0",
    "mov  [rdi+40+14*8], rcx",
    "lea  rax, [rsp+8]",
    "mov  [rdi+40+15*8], rax",
    "mov  rax, [rsp]",
    "mov  [rdi+40+16*8], rax",
    "pushfq",
    "pop  qword ptr [rdi+40+17*8]",
    "lea  rcx, [rdi+424]",
    "mov  [rdi+224], rcx",
    "fnstenv [rcx]",
    "fldenv  [rcx]",
    "stmxcsr [rdi+448]",
    // Save signal mask for oucp.
    "push r12",
    "push r13",
    "mov  r12, rdi",   // preserve oucp
    "mov  r13, rsi",   // preserve ucp
    "mov  rdi, r12",
    "call {save_mask}",
    // Now restore from ucp (r13).
    "mov  rdi, r13",
    "call {restore_mask}",
    "mov  rdi, r13",   // rdi = ucp for restore
    "pop  r13",
    "pop  r12",
    "mov  rcx, [rdi+224]",
    "test rcx, rcx",
    "jz   3f",
    "fldenv  [rcx]",
    "ldmxcsr [rdi+448]",
    "3:",
    // Restore registers from ucp (now in rdi).
    "mov  r8,  [rdi+40+0*8]",
    "mov  r9,  [rdi+40+1*8]",
    "mov  r10, [rdi+40+2*8]",
    "mov  r11, [rdi+40+3*8]",
    "mov  r12, [rdi+40+4*8]",
    "mov  r13, [rdi+40+5*8]",
    "mov  r14, [rdi+40+6*8]",
    "mov  r15, [rdi+40+7*8]",
    "mov  rsi, [rdi+40+9*8]",
    "mov  rbp, [rdi+40+10*8]",
    "mov  rbx, [rdi+40+11*8]",
    "mov  rdx, [rdi+40+12*8]",
    "mov  rcx, [rdi+40+14*8]",
    "push qword ptr [rdi+40+17*8]",
    "popfq",
    "mov  rsp, [rdi+40+15*8]",
    "push qword ptr [rdi+40+16*8]",
    "mov  rax, [rdi+40+13*8]",
    "mov  rdi, [rdi+40+8*8]",
    "ret",

    save_mask    = sym purelibc_getcontext_save_mask,
    restore_mask = sym purelibc_setcontext_restore_mask,
);

// ─── aarch64 assembly ────────────────────────────────────────────────────────
#[cfg(target_arch = "aarch64")]
global_asm!(
    ".text",

    // ── getcontext ──────────────────────────────────────────────────────────
    ".globl getcontext",
    ".type getcontext,%function",
    "getcontext:",
    // x0 = pointer to ucontext_t.
    // Save all general-purpose registers into uc_mcontext.regs[n].
    // uc_mcontext starts at offset 176 (16-byte aligned after the 128-byte sigset);
    // fault_address is at 176, so regs[n] is at 184 + n*8, sp at 432, pc at 440.
    // regs[0] holds 0: a resumed context sees getcontext() return 0 (as glibc does).
    "stp xzr, x1,  [x0, #184]",    // regs[0] = 0 (return value on resume), regs[1]
    "stp x2,  x3,  [x0, #200]",
    "stp x4,  x5,  [x0, #216]",
    "stp x6,  x7,  [x0, #232]",
    "stp x8,  x9,  [x0, #248]",
    "stp x10, x11, [x0, #264]",
    "stp x12, x13, [x0, #280]",
    "stp x14, x15, [x0, #296]",
    "stp x16, x17, [x0, #312]",
    "stp x18, x19, [x0, #328]",
    "stp x20, x21, [x0, #344]",
    "stp x22, x23, [x0, #360]",
    "stp x24, x25, [x0, #376]",
    "stp x26, x27, [x0, #392]",
    "stp x28, x29, [x0, #408]",
    // x30 (LR) = return address; store into regs[30].
    "str x30, [x0, #424]",
    // SP: use x1 as scratch.
    "mov x1, sp",
    "str x1, [x0, #432]",   // uc_mcontext.sp
    // PC = LR (what will be executed after getcontext returns).
    "str x30, [x0, #440]",  // uc_mcontext.pc
    // FP/SIMD state as glibc's fpsimd_context: the callee-saved q8..q15, fpsr
    // and fpcr, followed by a terminating null context header.
    "movz w2, #0x8001",
    "movk w2, #0x4650, lsl #16",
    "str  w2, [x0, #464]",
    "mov  w2, #528",
    "str  w2, [x0, #468]",
    "stp  q8,  q9,  [x0, #608]",
    "stp  q10, q11, [x0, #640]",
    "stp  q12, q13, [x0, #672]",
    "stp  q14, q15, [x0, #704]",
    "mrs  x2, fpsr",
    "str  w2, [x0, #472]",
    "mrs  x2, fpcr",
    "str  w2, [x0, #476]",
    "str  xzr, [x0, #992]",
    // Save signal mask: preserve ucontext pointer in x19 (callee-saved) across the call.
    // regs[18] and regs[19] were already stored by the stp above at [x0, #328]/[x0, #336].
    // The `bl` below overwrites LR (x30), so the caller's return address must be
    // preserved on the stack across the call (16-byte aligned push).
    "stp x30, xzr, [sp, #-16]!",
    "mov x19, x0",
    "bl  {save_mask}",
    "mov x0, x19",
    // Reload x19 from the value we saved into regs[19] before the call.
    "ldr x19, [x0, #336]",
    "ldp x30, xzr, [sp], #16",
    // Return 0 to the original caller (LR restored above).
    "mov x0, #0",
    "ret",

    // ── setcontext ──────────────────────────────────────────────────────────
    ".globl setcontext",
    ".type setcontext,%function",
    "setcontext:",
    // x0 = pointer to ucontext_t.
    "mov x19, x0",
    "bl  {restore_mask}",
    "mov x0, x19",
    // FP/SIMD state, when the first extension record is getcontext's fpsimd_context.
    "ldr  w2, [x0, #464]",
    "movz w3, #0x8001",
    "movk w3, #0x4650, lsl #16",
    "cmp  w2, w3",
    "b.ne 2f",
    "ldp  q8,  q9,  [x0, #608]",
    "ldp  q10, q11, [x0, #640]",
    "ldp  q12, q13, [x0, #672]",
    "ldp  q14, q15, [x0, #704]",
    "ldr  w2, [x0, #472]",
    "msr  fpsr, x2",
    "ldr  w2, [x0, #476]",
    "msr  fpcr, x2",
    "2:",
    // Restore registers.
    "ldp x2,  x3,  [x0, #200]",
    "ldp x4,  x5,  [x0, #216]",
    "ldp x6,  x7,  [x0, #232]",
    "ldp x8,  x9,  [x0, #248]",
    "ldp x10, x11, [x0, #264]",
    "ldp x12, x13, [x0, #280]",
    "ldp x14, x15, [x0, #296]",
    "ldp x16, x17, [x0, #312]",
    "ldp x18, x19, [x0, #328]",
    "ldp x20, x21, [x0, #344]",
    "ldp x22, x23, [x0, #360]",
    "ldp x24, x25, [x0, #376]",
    "ldp x26, x27, [x0, #392]",
    "ldp x28, x29, [x0, #408]",
    // Restore LR (x30 = regs[30], the return address for the new context).
    "ldr x30, [x0, #424]",
    // Restore sp.
    "ldr x1, [x0, #432]",
    "mov sp, x1",
    // Load pc into the intra-procedure-call scratch register x16, as glibc does:
    // `br x16` is accepted by a `bti c` landing pad, and x30 (LR) keeps regs[30]
    // (e.g. __purelibc_makecontext_ret).
    "ldr x16, [x0, #440]",
    // Restore x0, x1 last (x0 was the ucontext_t pointer — keep it valid above).
    "ldp x0, x1, [x0, #184]",
    // Branch to the saved PC; x30 retains the saved LR (trampoline or return addr).
    "br  x16",

    // ── swapcontext ─────────────────────────────────────────────────────────
    ".globl swapcontext",
    ".type swapcontext,%function",
    "swapcontext:",
    // x0 = oucp, x1 = ucp.
    // Save into oucp; regs[0] = 0 so the resumed context's swapcontext returns 0.
    "stp xzr, x1,  [x0, #184]",
    "stp x2,  x3,  [x0, #200]",
    "stp x4,  x5,  [x0, #216]",
    "stp x6,  x7,  [x0, #232]",
    "stp x8,  x9,  [x0, #248]",
    "stp x10, x11, [x0, #264]",
    "stp x12, x13, [x0, #280]",
    "stp x14, x15, [x0, #296]",
    "stp x16, x17, [x0, #312]",
    "stp x18, x19, [x0, #328]",
    "stp x20, x21, [x0, #344]",
    "stp x22, x23, [x0, #360]",
    "stp x24, x25, [x0, #376]",
    "stp x26, x27, [x0, #392]",
    "stp x28, x29, [x0, #408]",
    "str x30, [x0, #424]",
    "mov x2, sp",
    "str x2, [x0, #432]",
    "str x30, [x0, #440]",
    "movz w2, #0x8001",
    "movk w2, #0x4650, lsl #16",
    "str  w2, [x0, #464]",
    "mov  w2, #528",
    "str  w2, [x0, #468]",
    "stp  q8,  q9,  [x0, #608]",
    "stp  q10, q11, [x0, #640]",
    "stp  q12, q13, [x0, #672]",
    "stp  q14, q15, [x0, #704]",
    "mrs  x2, fpsr",
    "str  w2, [x0, #472]",
    "mrs  x2, fpcr",
    "str  w2, [x0, #476]",
    "str  xzr, [x0, #992]",
    // Preserve oucp(x0) and ucp(x1) in callee-saved regs.
    "mov x19, x0",
    "mov x20, x1",
    // Save signal mask for oucp.
    "bl  {save_mask}",
    // Restore from ucp.
    "mov x0, x20",
    "bl  {restore_mask}",
    "mov x0, x20",
    "ldr  w2, [x0, #464]",
    "movz w3, #0x8001",
    "movk w3, #0x4650, lsl #16",
    "cmp  w2, w3",
    "b.ne 3f",
    "ldp  q8,  q9,  [x0, #608]",
    "ldp  q10, q11, [x0, #640]",
    "ldp  q12, q13, [x0, #672]",
    "ldp  q14, q15, [x0, #704]",
    "ldr  w2, [x0, #472]",
    "msr  fpsr, x2",
    "ldr  w2, [x0, #476]",
    "msr  fpcr, x2",
    "3:",
    // Restore registers from ucp.
    "ldp x2,  x3,  [x0, #200]",
    "ldp x4,  x5,  [x0, #216]",
    "ldp x6,  x7,  [x0, #232]",
    "ldp x8,  x9,  [x0, #248]",
    "ldp x10, x11, [x0, #264]",
    "ldp x12, x13, [x0, #280]",
    "ldp x14, x15, [x0, #296]",
    "ldp x16, x17, [x0, #312]",
    "ldp x18, x19, [x0, #328]",
    "ldp x20, x21, [x0, #344]",
    "ldp x22, x23, [x0, #360]",
    "ldp x24, x25, [x0, #376]",
    "ldp x26, x27, [x0, #392]",
    "ldp x28, x29, [x0, #408]",
    // Restore LR (x30 = regs[30]).
    "ldr x30, [x0, #424]",
    "ldr x1, [x0, #432]",
    "mov sp, x1",
    // Load pc into x16 to keep the restored LR and satisfy `bti c` landing pads.
    "ldr x16, [x0, #440]",
    "ldp x0, x1, [x0, #184]",
    "br  x16",

    save_mask    = sym purelibc_getcontext_save_mask,
    restore_mask = sym purelibc_setcontext_restore_mask,
);

#[cfg(any(feature = "export-symbols", feature = "crt"))]
#[used]
static KEEP_UCONTEXT_ASM: [crate::KeepSym; 2] = [
    crate::KeepSym(purelibc_getcontext_save_mask as *const ()),
    crate::KeepSym(purelibc_setcontext_restore_mask as *const ()),
];
