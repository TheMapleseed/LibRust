//! User-space context switching (`<ucontext.h>`): `makecontext`.
//!
//! `getcontext`, `setcontext`, and `swapcontext` are implemented as pure
//! assembly in `purelibc_arch::ucontext`; `makecontext` requires VaList
//! and therefore lives here.

use core::arch::global_asm;
use core::ffi::c_int;

use crate::signal::ucontext_t;

// Re-export the arch-level helpers so they are linked when this module is used.
pub use purelibc_arch::ucontext::{
    purelibc_getcontext_save_mask, purelibc_setcontext_restore_mask,
};

// ─── Trampoline (called when makecontext function returns) ───────────────────
// Called when the function set up by `makecontext` returns.
// If `uc_link` is non-null, switches to that context; otherwise calls `exit(0)`.
#[cfg(target_arch = "x86_64")]
global_asm!(
    ".text",
    ".globl __purelibc_makecontext_ret",
    ".type  __purelibc_makecontext_ret,@function",
    // rbx holds the uc_link pointer (set by makecontext).
    "__purelibc_makecontext_ret:",
    "test rbx, rbx",
    "jz   1f",
    "mov  rdi, rbx",
    "call setcontext",
    // If setcontext fails, fall through to exit.
    "1:",
    "xor  edi, edi",
    "call exit",
    // Should not be reached.
    "ud2",
);

#[cfg(target_arch = "aarch64")]
// glibc `__startcontext`: PC lands here; x20 = func, x19 = uc_link.
// `cfi_undefined(x30)` marks the outermost frame so `_Unwind_Backtrace` stops
// (BZ 18508 / tst-makecontext). Use a single raw asm string so the assembler
// emits a real `.eh_frame` FDE (split `global_asm!` args dropped the CFI).
global_asm!(
    r#"
    .text
    .globl __purelibc_startcontext
    .type  __purelibc_startcontext,%function
    .cfi_startproc
__purelibc_startcontext:
    .cfi_undefined x30
    blr  x20
    mov  x0, x19
    cbnz x0, 1f
    mov  x0, #0
    b    exit
1:
    b    setcontext
    .cfi_endproc
"#
);

#[cfg(target_arch = "aarch64")]
unsafe extern "C" {
    fn __purelibc_startcontext();
}

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    fn __purelibc_makecontext_ret();
}

// ─── makecontext ─────────────────────────────────────────────────────────────

/// Sets up `ucp` to invoke `func(arg0, arg1, …)` with `argc` integer arguments
/// when activated by `setcontext` or `swapcontext` (`makecontext(3)`).
///
/// `ucp` must have been previously initialised by `getcontext` and must have
/// `uc_stack.ss_sp` and `uc_stack.ss_size` populated with a valid stack region.
/// When `func` returns, execution resumes at `uc_link` (or the process exits if
/// `uc_link` is null).
///
/// # Safety
///
/// * `ucp` must be a valid pointer to an initialised `ucontext_t`.
/// * The variadic arguments must be integers or pointers. Each is taken as a full
///   64-bit register value, as glibc does, so pointer arguments arrive intact.
/// * The stack region pointed to by `uc_stack` must be large enough for the
///   function call and must remain valid until the context is no longer active.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn makecontext(
    ucp: *mut ucontext_t,
    func: unsafe extern "C" fn(),
    argc: c_int,
    ap: ...
) {
    if ucp.is_null() {
        return;
    }

    // SAFETY: `ucp` is non-null per pre-condition.
    let uc = unsafe { &mut *ucp };

    // Compute a 16-byte-aligned top-of-stack from the supplied stack region.
    let stack_top = (uc.uc_stack.ss_sp as usize).wrapping_add(uc.uc_stack.ss_size);

    #[cfg(target_arch = "x86_64")]
    {
        use purelibc_arch::ucontext::offsets::{
            REG_R8, REG_R9, REG_RAX, REG_RBX, REG_RCX, REG_RDI, REG_RDX, REG_RIP, REG_RSI, REG_RSP,
        };
        type Reg = core::ffi::c_ulong;
        let gregs = &mut uc.uc_mcontext.gregs;

        // Variadic `int` arguments are streamed below (no fixed-size buffer, so any
        // `argc` is honoured).
        let nargs = argc.max(0) as usize;
        let mut ap = ap;

        // x86-64 integer ABI: first 6 args in RDI, RSI, RDX, RCX, R8, R9;
        // additional args on the stack in left-to-right order.
        const ARG_REGS: [usize; 6] = [REG_RDI, REG_RSI, REG_RDX, REG_RCX, REG_R8, REG_R9];

        // Number of stack slots needed (args beyond the first 6, plus
        // the return address, plus alignment padding).
        let stack_args = nargs.saturating_sub(6);
        // stack layout (downward): return_address | stack_arg[0] | stack_arg[1] | ...
        // We need 1 slot for the trampoline return address + stack_args slots,
        // aligned to 16 bytes (so the stack is 16-byte aligned when `func` starts).
        let total_slots = stack_args + 1; // +1 for return address
        let total_bytes = total_slots * 8;
        // Align: stack pointer must be 16-byte aligned *before* the call, meaning
        // it must be 16n+8 at the point just before `func` runs (since `call`
        // pushes 8 more bytes).  We therefore want (sp % 16) == 8.
        let aligned_sp = {
            let sp = stack_top.wrapping_sub(total_bytes);
            let aligned = sp & !15; // round down to 16-byte boundary
            // If sp is already 16-byte aligned, subtract 8 so the final push of
            // the return address leaves it 16-byte aligned inside func.
            if aligned % 16 == 0 {
                aligned.wrapping_sub(8)
            } else {
                aligned
            }
        };

        // Write stack arguments at positions above the return address.
        // Stack grows downward; slot 0 is the return address (lowest address in
        // our allocation), slot 1 is the first stack argument, etc.
        //
        // We place: [ return_addr | arg6 | arg7 | ... ] starting at aligned_sp.
        let stack_ptr = aligned_sp as *mut usize;
        // SAFETY: `aligned_sp` is within the caller-provided stack region.
        // Slot 0 is the return address: our trampoline.
        unsafe { *stack_ptr = __purelibc_makecontext_ret as *const () as usize };

        // Stream each argument into its register or its stack slot (1-based,
        // after the return address).
        for i in 0..nargs {
            // SAFETY: caller guarantees `argc` register-sized variadic arguments follow.
            let v = unsafe { ap.next_arg::<u64>() } as usize;
            if i < 6 {
                gregs[ARG_REGS[i]] = v as Reg;
            } else {
                // SAFETY: slot `i - 6 + 1` lies within the region sized above.
                unsafe { *stack_ptr.add(i - 6 + 1) = v };
            }
        }

        // Set RIP to `func`, RSP to our prepared stack, RBX to `uc_link`.
        gregs[REG_RIP] = func as *const () as usize as Reg;
        gregs[REG_RSP] = aligned_sp as Reg;
        gregs[REG_RBX] = uc.uc_link as *const () as usize as Reg;
        // RAX = 0 (clean return value inside the new context).
        gregs[REG_RAX] = 0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        // Layout matches glibc `sysdeps/unix/sysv/linux/aarch64/makecontext.c`:
        // PC = `__startcontext`, x20 = func, x19 = uc_link, x29 = x30 = 0.
        let mctx = &mut uc.uc_mcontext;

        let nargs = argc.max(0) as usize;
        let mut ap = ap;

        // AArch64 integer ABI: first 8 args in x0..x7; additional args on stack.
        let stack_args = nargs.saturating_sub(8);
        let aligned_sp = (stack_top.wrapping_sub(stack_args * 8)) & !15;
        let stack_ptr = aligned_sp as *mut usize;

        for (i, reg) in mctx.regs.iter_mut().take(8).enumerate() {
            if i >= nargs {
                break;
            }
            // SAFETY: caller guarantees `argc` register-sized variadic arguments follow.
            *reg = unsafe { ap.next_arg::<u64>() };
        }
        for i in 8..nargs {
            // SAFETY: caller guarantees `argc` register-sized variadic arguments follow.
            let v = unsafe { ap.next_arg::<u64>() } as usize;
            // SAFETY: slot `i - 8` lies within `[aligned_sp, stack_top)`.
            unsafe { *stack_ptr.add(i - 8) = v };
        }

        mctx.pc = __purelibc_startcontext as *const () as usize as u64;
        mctx.sp = aligned_sp as u64;
        mctx.regs[19] = uc.uc_link as *const () as usize as u64;
        mctx.regs[20] = func as *const () as usize as u64;
        mctx.regs[29] = 0;
        mctx.regs[30] = 0;
    }
}
