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
global_asm!(
    ".text",
    ".globl __purelibc_makecontext_ret",
    ".type  __purelibc_makecontext_ret,%function",
    // x19 holds the uc_link pointer (set by makecontext).
    "__purelibc_makecontext_ret:",
    "cbz  x19, 1f",
    "mov  x0, x19",
    "bl   setcontext",
    // If setcontext fails, fall through.
    "1:",
    "mov  x0, #0",
    "bl   exit",
    // Should not be reached.
    "brk  #0",
);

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
/// * The variadic arguments must all be `int`-width integers.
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
            // SAFETY: caller guarantees `argc` `int`-width variadic arguments follow.
            let v = unsafe { ap.next_arg::<c_int>() } as usize;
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
        let mctx = &mut uc.uc_mcontext;

        let nargs = argc.max(0) as usize;
        let mut ap = ap;

        // AArch64 integer ABI: first 8 args in x0..x7; additional args on stack.
        let stack_args = nargs.saturating_sub(8);
        // 16-byte-aligned SP (AArch64 ABI requires 16-byte alignment).
        let stack_bytes_aligned = (stack_args * 8).next_multiple_of(16);
        let aligned_sp = (stack_top.wrapping_sub(stack_bytes_aligned)) & !15;
        let stack_ptr = aligned_sp as *mut usize;

        // Stream the variadic arguments straight into x0..x7 or the stack slots
        // computed above. No intermediate buffer, so any `argc` is honoured.
        for i in 0..nargs {
            // SAFETY: caller guarantees `argc` `int`-width variadic arguments follow.
            let v = unsafe { ap.next_arg::<c_int>() } as usize;
            if i < 8 {
                mctx.regs[i] = v as u64;
            } else {
                // SAFETY: slot `i - 8` lies within `[aligned_sp, stack_top)`.
                unsafe { *stack_ptr.add(i - 8) = v };
            }
        }

        // PC = func, SP = prepared stack, LR (x30/regs[30]) = trampoline,
        // x19 (regs[19]) = uc_link.
        mctx.pc = func as *const () as usize as u64;
        mctx.sp = aligned_sp as u64;
        mctx.regs[30] = __purelibc_makecontext_ret as *const () as usize as u64;
        mctx.regs[19] = uc.uc_link as *const () as usize as u64;
    }
}
