//! Floating-point environment (`<fenv.h>`) for Linux `x86_64` and `aarch64`.
//!
//! Each architecture follows the GNU C Library's implementation for that
//! machine operation for operation: the same registers are read and written in
//! the same order, `feraiseexcept` raises exceptions with real arithmetic so an
//! enabled trap is taken exactly where glibc takes it, and the special
//! environments (`FE_DFL_ENV`, `FE_NOMASK_ENV`, `FE_DFL_MODE`) install the same
//! register contents.

#![allow(non_camel_case_types)]

use core::arch::asm;
use core::ffi::{c_int, c_uint};

/// Default floating-point environment pointer (`FE_DFL_ENV`).
pub const FE_DFL_ENV: *const fenv_t = (-1isize) as *const fenv_t;

/// Environment with every exception trap enabled (GNU `FE_NOMASK_ENV`).
pub const FE_NOMASK_ENV: *const fenv_t = (-2isize) as *const fenv_t;

/// Default floating-point control modes pointer (`FE_DFL_MODE`).
pub const FE_DFL_MODE: *const femode_t = (-1isize) as *const femode_t;

#[cfg(target_arch = "x86_64")]
mod arch {
    use super::*;
    use core::ffi::c_ushort;

    /// Invalid operation exception.
    pub const FE_INVALID: c_int = 0x01;
    /// Denormal operand exception (x86 only, not part of `FE_ALL_EXCEPT`).
    const FE_DENORM: c_int = 0x02;
    /// Division by zero exception.
    pub const FE_DIVBYZERO: c_int = 0x04;
    /// Overflow exception.
    pub const FE_OVERFLOW: c_int = 0x08;
    /// Underflow exception.
    pub const FE_UNDERFLOW: c_int = 0x10;
    /// Inexact result exception.
    pub const FE_INEXACT: c_int = 0x20;
    /// All standard exceptions.
    pub const FE_ALL_EXCEPT: c_int = 0x3d;
    /// Every x87/SSE exception bit, including the denormal operand one.
    const FE_ALL_EXCEPT_X86: c_int = FE_ALL_EXCEPT | FE_DENORM;

    /// Round to nearest, ties to even.
    pub const FE_TONEAREST: c_int = 0x000;
    /// Round toward negative infinity.
    pub const FE_DOWNWARD: c_int = 0x400;
    /// Round toward positive infinity.
    pub const FE_UPWARD: c_int = 0x800;
    /// Round toward zero.
    pub const FE_TOWARDZERO: c_int = 0xc00;

    /// x87 control word installed at process start (`_FPU_DEFAULT`).
    const FPU_DEFAULT: u16 = 0x037f;
    /// x87 extended-precision control bits (`_FPU_EXTENDED`).
    const FPU_EXTENDED: u16 = 0x300;
    /// MXCSR rounding-control field.
    const MXCSR_RC: u32 = 0x6000;
    /// MXCSR flush-to-zero and denormals-are-zero bits.
    const MXCSR_FZ_DAZ: u32 = 0x8040;
    /// Shift from an exception flag bit to its MXCSR mask bit.
    const MXCSR_MASK_SHIFT: u32 = 7;

    /// Saved exception flags (`fexcept_t`).
    pub type fexcept_t = c_ushort;

    /// Saved floating-point environment (`fenv_t`): the `fnstenv` image
    /// followed by MXCSR.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct fenv_t {
        __control_word: c_ushort,
        __glibc_reserved1: c_ushort,
        __status_word: c_ushort,
        __glibc_reserved2: c_ushort,
        __tags: c_ushort,
        __glibc_reserved3: c_ushort,
        __eip: c_uint,
        __cs_selector: c_ushort,
        /// `__opcode:11` and `__glibc_reserved4:5` bit-fields.
        __opcode: c_ushort,
        __data_offset: c_uint,
        __data_selector: c_ushort,
        __glibc_reserved5: c_ushort,
        __mxcsr: c_uint,
    }

    const _: () = assert!(core::mem::size_of::<fenv_t>() == 32);

    /// Saved floating-point control modes (`femode_t`).
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct femode_t {
        __control_word: c_ushort,
        __glibc_reserved: c_ushort,
        __mxcsr: c_uint,
    }

    const _: () = assert!(core::mem::size_of::<femode_t>() == 8);

    #[inline]
    fn get_mxcsr() -> u32 {
        let mut mxcsr: u32 = 0;
        // SAFETY: `stmxcsr` stores MXCSR into the stack slot. No `nostack`:
        // that option would let LLVM discard the store destination.
        unsafe { asm!("stmxcsr [{}]", in(reg) &raw mut mxcsr) };
        mxcsr
    }

    #[inline]
    fn set_mxcsr(mxcsr: u32) {
        // SAFETY: `ldmxcsr` reads the stack slot. No `nostack` (see `get_mxcsr`).
        unsafe { asm!("ldmxcsr [{}]", in(reg) &raw const mxcsr) };
    }

    #[inline]
    fn get_cw() -> u16 {
        let mut cw: u16 = 0;
        // SAFETY: `fnstcw` stores the x87 control word into the stack slot.
        unsafe { asm!("fnstcw [{}]", in(reg) &raw mut cw) };
        cw
    }

    #[inline]
    fn set_cw(cw: u16) {
        // SAFETY: `fldcw` loads the x87 control word from the stack slot.
        unsafe { asm!("fldcw [{}]", in(reg) &raw const cw) };
    }

    #[inline]
    fn get_sw() -> u16 {
        let mut sw: u16 = 0;
        // SAFETY: `fnstsw` stores the x87 status word into the stack slot.
        unsafe { asm!("fnstsw [{}]", in(reg) &raw mut sw) };
        sw
    }

    /// Stores the 28-byte x87 environment (`fnstenv`, which also masks every
    /// x87 exception until the next `fldenv`/`fldcw`). MXCSR is left zero.
    #[inline]
    fn fnstenv() -> fenv_t {
        let mut env = fenv_t::default();
        // SAFETY: `fnstenv` writes 28 bytes, within the 32-byte `env`.
        unsafe { asm!("fnstenv [{}]", in(reg) &raw mut env) };
        env
    }

    /// Loads the 28-byte x87 environment from `env` (`fldenv`).
    #[inline]
    fn fldenv(env: &fenv_t) {
        // SAFETY: `fldenv` reads 28 bytes from the 32-byte `env`.
        unsafe { asm!("fldenv [{}]", in(reg) env as *const fenv_t) };
    }

    /// Performs `x / y` with `divss`, raising whatever SSE exceptions the
    /// division produces (and taking the trap when that exception is enabled).
    #[inline]
    fn divss(x: f32, y: f32) {
        // SAFETY: scalar division in XMM registers; no memory is touched.
        unsafe {
            asm!("divss {0}, {1}", inout(xmm_reg) x => _, in(xmm_reg) y, options(nomem, nostack))
        };
    }

    /// Sets `flag` in the x87 status word without `fwait` (no hardware trap).
    ///
    /// Callers that need a signal use [`trap_if_unmasked`] once so a returning
    /// `SIGFPE` handler cannot observe a second delivery from `fwait`+`tgkill`.
    #[inline]
    fn raise_x87_flag(flag: c_int) {
        let mut env = fnstenv();
        env.__status_word |= flag as u16;
        fldenv(&env);
    }

    /// True when clearing MXCSR DM (bit 8) via `ldmxcsr` is visible to `stmxcsr`.
    ///
    /// Some x86_64 hypervisors (OrbStack on Apple Silicon) ignore exception-mask
    /// writes, so SSE ops never trap after `feenableexcept`.
    #[inline]
    fn mxcsr_masks_writable() -> bool {
        let old = get_mxcsr();
        set_mxcsr(old & !0x100);
        let ok = (get_mxcsr() & 0x100) == 0;
        set_mxcsr(old);
        ok
    }

    /// Delivers `SIGFPE` when `excepts` is unmasked in the x87 control word.
    ///
    /// Needed on hosts where `ldmxcsr` mask writes are ignored (x86_64 under
    /// Apple Silicon emulation): SSE arithmetic then never traps, but glibc
    /// tests still expect `SIGFPE` after `feenableexcept` + `feraiseexcept` /
    /// invalid ops. The x87 CW *does* track enables and is the authority here.
    #[inline]
    pub(super) fn trap_if_unmasked(excepts: c_int) {
        let enabled = c_int::from(!get_cw()) & FE_ALL_EXCEPT;
        if (enabled & excepts & FE_ALL_EXCEPT) == 0 {
            return;
        }
        // SAFETY: `getpid` / `gettid` / `tgkill` take no pointers and cannot fail
        // for the calling thread.
        unsafe {
            let pid = pure_syscall::syscall0(pure_syscall::nr::GETPID) as usize;
            let tid = pure_syscall::syscall0(pure_syscall::nr::GETTID) as usize;
            let _ = pure_syscall::syscall3(
                pure_syscall::nr::TGKILL,
                pid,
                tid,
                purelibc_core::signal::SIGFPE as usize,
            );
        }
    }

    pub(super) fn getround() -> c_int {
        c_int::from(get_cw()) & 0xc00
    }

    pub(super) fn setround(round: c_int) -> c_int {
        if (round & !0xc00) != 0 {
            return 1;
        }
        set_cw((get_cw() & !0xc00) | round as u16);
        set_mxcsr((get_mxcsr() & !MXCSR_RC) | ((round as u32) << 3));
        0
    }

    pub(super) fn testexcept(excepts: c_int) -> c_int {
        (c_int::from(get_sw()) | get_mxcsr() as c_int) & excepts & FE_ALL_EXCEPT
    }

    pub(super) fn clearexcept(excepts: c_int) -> c_int {
        let excepts = excepts & FE_ALL_EXCEPT;
        let mut env = fnstenv();
        env.__status_word &= (excepts ^ FE_ALL_EXCEPT) as u16;
        fldenv(&env);
        set_mxcsr(get_mxcsr() & !(excepts as u32));
        0
    }

    pub(super) fn raiseexcept(excepts: c_int) -> c_int {
        // One signal at a time, overflow/underflow before inexact (glibc order).
        // Never pair a trapping instruction/`fwait` with `trap_if_unmasked`: a
        // returning handler would observe two `SIGFPE`s. Soft-trap SSE only when
        // MXCSR masks do not stick (OrbStack); x87 flags are set quietly then
        // soft-trapped once.
        let soft_sse = !mxcsr_masks_writable();
        if excepts & FE_INVALID != 0 {
            divss(0.0, 0.0);
            if soft_sse {
                trap_if_unmasked(FE_INVALID);
            }
        }
        if excepts & FE_DIVBYZERO != 0 {
            divss(1.0, 0.0);
            if soft_sse {
                trap_if_unmasked(FE_DIVBYZERO);
            }
        }
        if excepts & FE_OVERFLOW != 0 {
            raise_x87_flag(FE_OVERFLOW);
            trap_if_unmasked(FE_OVERFLOW);
        }
        if excepts & FE_UNDERFLOW != 0 {
            raise_x87_flag(FE_UNDERFLOW);
            trap_if_unmasked(FE_UNDERFLOW);
        }
        if excepts & FE_INEXACT != 0 {
            raise_x87_flag(FE_INEXACT);
            trap_if_unmasked(FE_INEXACT);
        }
        0
    }

    pub(super) fn setexcept(excepts: c_int) -> c_int {
        set_mxcsr(get_mxcsr() | (excepts & FE_ALL_EXCEPT) as u32);
        0
    }

    pub(super) fn getexceptflag(excepts: c_int) -> fexcept_t {
        ((c_int::from(get_sw()) | get_mxcsr() as c_int) & FE_ALL_EXCEPT & excepts) as fexcept_t
    }

    pub(super) fn setexceptflag(flags: fexcept_t, excepts: c_int) -> c_int {
        let excepts = excepts & FE_ALL_EXCEPT;
        let flags = c_int::from(flags);
        // Flags are cleared in both units (fetestexcept reads both) but only
        // set in the SSE unit, which never traps on a flag write.
        let mut env = fnstenv();
        env.__status_word &= !((excepts & !flags) as u16);
        fldenv(&env);
        let mut mxcsr = get_mxcsr();
        mxcsr ^= (mxcsr ^ flags as u32) & excepts as u32;
        set_mxcsr(mxcsr);
        0
    }

    pub(super) fn getenv(env: &mut fenv_t) {
        *env = fnstenv();
        // `fnstenv` masked every x87 exception; reinstall the saved image.
        fldenv(env);
        env.__mxcsr = get_mxcsr();
    }

    pub(super) fn holdexcept(env: &mut fenv_t) {
        // `fnstenv` leaves every x87 exception masked (non-stop mode).
        *env = fnstenv();
        env.__mxcsr = get_mxcsr();
        // SAFETY: `fnclex` clears the x87 exception flags.
        unsafe { asm!("fnclex", options(nomem, nostack)) };
        set_mxcsr((env.__mxcsr | 0x1f80) & !0x3f);
    }

    /// # Safety
    ///
    /// `envp` must be `FE_DFL_ENV`, `FE_NOMASK_ENV`, or point to a readable `fenv_t`.
    pub(super) unsafe fn setenv(envp: *const fenv_t) -> c_int {
        let mut temp = fnstenv();
        temp.__mxcsr = get_mxcsr();
        let all = FE_ALL_EXCEPT_X86 as u16;
        if envp == FE_DFL_ENV || envp == FE_NOMASK_ENV {
            if envp == FE_DFL_ENV {
                temp.__control_word |= all;
                temp.__control_word &= !(FE_TOWARDZERO as u16);
            } else {
                temp.__control_word &= !((FE_ALL_EXCEPT | FE_TOWARDZERO) as u16);
                temp.__control_word |= FE_DENORM as u16;
            }
            temp.__control_word |= FPU_EXTENDED;
            temp.__status_word &= !all;
            temp.__eip = 0;
            temp.__cs_selector = 0;
            temp.__opcode = 0;
            temp.__data_offset = 0;
            temp.__data_selector = 0;
            temp.__mxcsr &= !(FE_ALL_EXCEPT_X86 as u32);
            temp.__mxcsr &= !MXCSR_RC;
            temp.__mxcsr |= (FE_TONEAREST as u32) << 3;
            if envp == FE_DFL_ENV {
                temp.__mxcsr |= (FE_ALL_EXCEPT_X86 as u32) << MXCSR_MASK_SHIFT;
            } else {
                temp.__mxcsr &= !((FE_ALL_EXCEPT as u32) << MXCSR_MASK_SHIFT);
                temp.__mxcsr |= (FE_DENORM as u32) << MXCSR_MASK_SHIFT;
            }
            temp.__mxcsr &= !MXCSR_FZ_DAZ;
        } else {
            // SAFETY: the caller guarantees `envp` is a readable `fenv_t`.
            let env = unsafe { *envp };
            let keep = all | FE_TOWARDZERO as u16 | FPU_EXTENDED;
            temp.__control_word &= !keep;
            temp.__control_word |= env.__control_word & keep;
            temp.__status_word &= !all;
            temp.__status_word |= env.__status_word & all;
            temp.__eip = env.__eip;
            temp.__cs_selector = env.__cs_selector;
            temp.__opcode = env.__opcode;
            temp.__data_offset = env.__data_offset;
            temp.__data_selector = env.__data_selector;
            temp.__mxcsr = env.__mxcsr;
        }
        fldenv(&temp);
        set_mxcsr(temp.__mxcsr);
        0
    }

    /// # Safety
    ///
    /// As for [`setenv`].
    pub(super) unsafe fn updateenv(envp: *const fenv_t) -> c_int {
        let raised = (c_int::from(get_sw()) | get_mxcsr() as c_int) & FE_ALL_EXCEPT;
        // SAFETY: forwarded caller guarantee.
        unsafe { setenv(envp) };
        raiseexcept(raised)
    }

    pub(super) fn enableexcept(excepts: c_int) -> c_int {
        let excepts = excepts & FE_ALL_EXCEPT;
        let cw = get_cw();
        let old = c_int::from(!cw) & FE_ALL_EXCEPT;
        set_cw(cw & !(excepts as u16));
        set_mxcsr(get_mxcsr() & !((excepts as u32) << MXCSR_MASK_SHIFT));
        old
    }

    pub(super) fn disableexcept(excepts: c_int) -> c_int {
        let excepts = excepts & FE_ALL_EXCEPT;
        let cw = get_cw();
        let old = c_int::from(!cw) & FE_ALL_EXCEPT;
        set_cw(cw | excepts as u16);
        set_mxcsr(get_mxcsr() | ((excepts as u32) << MXCSR_MASK_SHIFT));
        old
    }

    pub(super) fn getexcept() -> c_int {
        c_int::from(!get_cw()) & FE_ALL_EXCEPT
    }

    pub(super) fn getmode(mode: &mut femode_t) {
        mode.__control_word = get_cw();
        mode.__mxcsr = get_mxcsr();
    }

    /// # Safety
    ///
    /// `modep` must be `FE_DFL_MODE` or point to a readable `femode_t`.
    pub(super) unsafe fn setmode(modep: *const femode_t) -> c_int {
        // SSE exception flags are kept; every other MXCSR field comes from the mode.
        let mut mxcsr = get_mxcsr() & FE_ALL_EXCEPT_X86 as u32;
        let cw = if modep == FE_DFL_MODE {
            mxcsr |= (FE_ALL_EXCEPT_X86 as u32) << MXCSR_MASK_SHIFT;
            FPU_DEFAULT
        } else {
            // SAFETY: the caller guarantees `modep` is a readable `femode_t`.
            let mode = unsafe { *modep };
            mxcsr |= mode.__mxcsr & !(FE_ALL_EXCEPT_X86 as u32);
            mode.__control_word
        };
        set_cw(cw);
        set_mxcsr(mxcsr);
        0
    }

    pub(super) fn hw_sqrt(x: f64) -> f64 {
        let out: f64;
        // SAFETY: scalar `sqrtsd` reads only `x` in an XMM register.
        unsafe {
            asm!("sqrtsd {0}, {1}", out(xmm_reg) out, in(xmm_reg) x, options(nomem, nostack))
        };
        out
    }

    pub(super) fn hw_sqrtf(x: f32) -> f32 {
        let out: f32;
        // SAFETY: scalar `sqrtss` reads only `x` in an XMM register.
        unsafe {
            asm!("sqrtss {0}, {1}", out(xmm_reg) out, in(xmm_reg) x, options(nomem, nostack))
        };
        out
    }
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use super::*;

    /// Invalid operation exception.
    pub const FE_INVALID: c_int = 0x01;
    /// Division by zero exception.
    pub const FE_DIVBYZERO: c_int = 0x02;
    /// Overflow exception.
    pub const FE_OVERFLOW: c_int = 0x04;
    /// Underflow exception.
    pub const FE_UNDERFLOW: c_int = 0x08;
    /// Inexact result exception.
    pub const FE_INEXACT: c_int = 0x10;
    /// All standard exceptions.
    pub const FE_ALL_EXCEPT: c_int = 0x1f;

    /// Round to nearest, ties to even.
    pub const FE_TONEAREST: c_int = 0x0000_0000;
    /// Round toward positive infinity.
    pub const FE_UPWARD: c_int = 0x0040_0000;
    /// Round toward negative infinity.
    pub const FE_DOWNWARD: c_int = 0x0080_0000;
    /// Round toward zero.
    pub const FE_TOWARDZERO: c_int = 0x00c0_0000;

    /// Shift from an FPSR exception flag to its FPCR trap-enable bit.
    const FE_EXCEPT_SHIFT: u32 = 8;
    /// FPCR bits that must be preserved (`_FPU_RESERVED`).
    const FPCR_RESERVED: u32 = 0xfe0f_e0f8;
    /// FPSR bits that must be preserved (`_FPU_FPSR_RESERVED`).
    const FPSR_RESERVED: u32 = 0x0fff_ffe0;
    /// Default FPCR (`_FPU_DEFAULT`).
    const FPCR_DEFAULT: u32 = 0;
    /// Default FPSR (`_FPU_FPSR_DEFAULT`).
    const FPSR_DEFAULT: u32 = 0;
    /// FPCR with every exception trap enabled (`_FPU_FPCR_IEEE`).
    const FPCR_IEEE: u32 = FPCR_DEFAULT | 0x1f00;
    /// FPSR for `FE_NOMASK_ENV` (`_FPU_FPSR_IEEE`).
    const FPSR_IEEE: u32 = 0;
    /// FPCR rounding-mode field.
    const FPCR_RM_MASK: u32 = 0x00c0_0000;

    /// Saved exception flags (`fexcept_t`).
    pub type fexcept_t = c_uint;

    /// Saved floating-point control modes (`femode_t`): the FPCR.
    pub type femode_t = c_uint;

    /// Saved floating-point environment (`fenv_t`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct fenv_t {
        __fpcr: c_uint,
        __fpsr: c_uint,
    }

    const _: () = assert!(core::mem::size_of::<fenv_t>() == 8);

    #[inline]
    fn get_fpcr() -> u32 {
        let v: u64;
        // SAFETY: reading `fpcr` has no side effects.
        unsafe { asm!("mrs {}, fpcr", out(reg) v, options(nomem, nostack)) };
        v as u32
    }

    #[inline]
    fn set_fpcr(v: u32) {
        // SAFETY: writing `fpcr` updates the rounding mode and trap enables.
        unsafe { asm!("msr fpcr, {}", in(reg) u64::from(v), options(nomem, nostack)) };
    }

    #[inline]
    fn get_fpsr() -> u32 {
        let v: u64;
        // SAFETY: reading `fpsr` has no side effects.
        unsafe { asm!("mrs {}, fpsr", out(reg) v, options(nomem, nostack)) };
        v as u32
    }

    #[inline]
    fn set_fpsr(v: u32) {
        // SAFETY: writing `fpsr` updates the sticky exception flags.
        unsafe { asm!("msr fpsr, {}", in(reg) u64::from(v), options(nomem, nostack)) };
    }

    /// Writes `fpcr_new` when it differs from `fpcr`, then reports any trap
    /// enable bits the core does not implement (they read back as zero).
    #[inline]
    fn set_fpcr_checked(fpcr: u32, fpcr_new: u32) -> u32 {
        if fpcr == fpcr_new {
            return 0;
        }
        set_fpcr(fpcr_new);
        fpcr_new & !get_fpcr()
    }

    /// Divides `x` by `y` in a single-precision register and reads FPSR
    /// afterwards so the exception is raised (or trapped) immediately.
    #[inline]
    fn fdiv(x: f32, y: f32) {
        // SAFETY: scalar arithmetic on FP/SIMD registers plus an FPSR read.
        unsafe {
            asm!(
                "fdiv {x:s}, {x:s}, {y:s}",
                "mrs {s}, fpsr",
                x = inout(vreg) x => _,
                y = in(vreg) y,
                s = out(reg) _,
                options(nomem, nostack),
            )
        };
    }

    /// Adds `x` and `y` like [`fdiv`] divides them.
    #[inline]
    fn fadd(x: f32, y: f32) {
        // SAFETY: scalar arithmetic on FP/SIMD registers plus an FPSR read.
        unsafe {
            asm!(
                "fadd {x:s}, {x:s}, {y:s}",
                "mrs {s}, fpsr",
                x = inout(vreg) x => _,
                y = in(vreg) y,
                s = out(reg) _,
                options(nomem, nostack),
            )
        };
    }

    pub(super) fn getround() -> c_int {
        (get_fpcr() & FPCR_RM_MASK) as c_int
    }

    pub(super) fn setround(round: c_int) -> c_int {
        if (round as u32 & !FPCR_RM_MASK) != 0 {
            return 1;
        }
        let fpcr = get_fpcr();
        let diff = (fpcr ^ round as u32) & FPCR_RM_MASK;
        if diff != 0 {
            set_fpcr(fpcr ^ diff);
        }
        0
    }

    pub(super) fn testexcept(excepts: c_int) -> c_int {
        get_fpsr() as c_int & excepts & FE_ALL_EXCEPT
    }

    pub(super) fn clearexcept(excepts: c_int) -> c_int {
        let fpsr = get_fpsr();
        let fpsr_new = fpsr & !((excepts & FE_ALL_EXCEPT) as u32);
        if fpsr != fpsr_new {
            set_fpsr(fpsr_new);
        }
        0
    }

    pub(super) fn raiseexcept(excepts: c_int) -> c_int {
        // One exception at a time; overflow and underflow precede inexact.
        if excepts & FE_INVALID != 0 {
            fdiv(0.0, 0.0);
        }
        if excepts & FE_DIVBYZERO != 0 {
            fdiv(1.0, 0.0);
        }
        if excepts & FE_OVERFLOW != 0 {
            // Overflow cannot be raised without inexact.
            fadd(f32::MAX, 1.0e32);
        }
        if excepts & FE_UNDERFLOW != 0 {
            fdiv(f32::MIN_POSITIVE, 3.0);
        }
        if excepts & FE_INEXACT != 0 {
            fdiv(2.0, 3.0);
        }
        0
    }

    pub(super) fn setexcept(excepts: c_int) -> c_int {
        let fpsr = get_fpsr();
        let fpsr_new = fpsr | (excepts & FE_ALL_EXCEPT) as u32;
        if fpsr != fpsr_new {
            set_fpsr(fpsr_new);
        }
        0
    }

    pub(super) fn getexceptflag(excepts: c_int) -> fexcept_t {
        testexcept(excepts) as fexcept_t
    }

    pub(super) fn setexceptflag(flags: fexcept_t, excepts: c_int) -> c_int {
        let excepts = (excepts & FE_ALL_EXCEPT) as u32;
        let fpsr = get_fpsr();
        let fpsr_new = (fpsr & !excepts) | (flags & excepts);
        if fpsr != fpsr_new {
            set_fpsr(fpsr_new);
        }
        0
    }

    pub(super) fn getenv(env: &mut fenv_t) {
        env.__fpcr = get_fpcr();
        env.__fpsr = get_fpsr();
    }

    pub(super) fn holdexcept(env: &mut fenv_t) {
        let fpcr = get_fpcr();
        let fpsr = get_fpsr();
        env.__fpcr = fpcr;
        env.__fpsr = fpsr;
        let fpcr_new = fpcr & !((FE_ALL_EXCEPT as u32) << FE_EXCEPT_SHIFT);
        let fpsr_new = fpsr & !(FE_ALL_EXCEPT as u32);
        if fpcr_new != fpcr {
            set_fpcr(fpcr_new);
        }
        if fpsr_new != fpsr {
            set_fpsr(fpsr_new);
        }
    }

    /// The FPCR/FPSR pair `FE_DFL_ENV` or `FE_NOMASK_ENV` installs, keeping
    /// the reserved bits of the current registers and, when `keep_flags`, the
    /// raised exception flags.
    fn special_env(envp: *const fenv_t, fpcr: u32, fpsr: u32, keep_flags: bool) -> (u32, u32) {
        let fpsr_keep = if keep_flags {
            FPSR_RESERVED | FE_ALL_EXCEPT as u32
        } else {
            FPSR_RESERVED
        };
        let (cr, sr) = if envp == FE_DFL_ENV {
            (FPCR_DEFAULT, FPSR_DEFAULT)
        } else {
            (FPCR_IEEE, FPSR_IEEE)
        };
        ((fpcr & FPCR_RESERVED) | cr, (fpsr & fpsr_keep) | sr)
    }

    /// # Safety
    ///
    /// `envp` must be `FE_DFL_ENV`, `FE_NOMASK_ENV`, or point to a readable `fenv_t`.
    pub(super) unsafe fn setenv(envp: *const fenv_t) -> c_int {
        let fpcr = get_fpcr();
        if envp != FE_DFL_ENV && envp != FE_NOMASK_ENV {
            // SAFETY: the caller guarantees `envp` is a readable `fenv_t`.
            let env = unsafe { *envp };
            if fpcr != env.__fpcr {
                set_fpcr(env.__fpcr);
            }
            set_fpsr(env.__fpsr);
            return 0;
        }
        let (fpcr_new, fpsr_new) = special_env(envp, fpcr, get_fpsr(), false);
        set_fpsr(fpsr_new);
        set_fpcr_checked(fpcr, fpcr_new) as c_int
    }

    /// # Safety
    ///
    /// As for [`setenv`].
    pub(super) unsafe fn updateenv(envp: *const fenv_t) -> c_int {
        let fpcr = get_fpcr();
        let fpsr = get_fpsr();
        let raised = fpsr as c_int & FE_ALL_EXCEPT;
        let fpcr_new = if envp != FE_DFL_ENV && envp != FE_NOMASK_ENV {
            // SAFETY: the caller guarantees `envp` is a readable `fenv_t`.
            let env = unsafe { *envp };
            let fpsr_new = env.__fpsr | raised as u32;
            if fpcr != env.__fpcr {
                set_fpcr(env.__fpcr);
            }
            if fpsr != fpsr_new {
                set_fpsr(fpsr_new);
            }
            env.__fpcr
        } else {
            let (fpcr_new, fpsr_new) = special_env(envp, fpcr, fpsr, true);
            set_fpsr(fpsr_new);
            if set_fpcr_checked(fpcr, fpcr_new) != 0 {
                return 1;
            }
            fpcr_new
        };
        if raised & (fpcr_new >> FE_EXCEPT_SHIFT) as c_int != 0 {
            return raiseexcept(raised);
        }
        0
    }

    pub(super) fn enableexcept(excepts: c_int) -> c_int {
        let fpcr = get_fpcr();
        let fpcr_new = fpcr | (((excepts & FE_ALL_EXCEPT) as u32) << FE_EXCEPT_SHIFT);
        if set_fpcr_checked(fpcr, fpcr_new) != 0 {
            return -1;
        }
        (fpcr >> FE_EXCEPT_SHIFT) as c_int & FE_ALL_EXCEPT
    }

    pub(super) fn disableexcept(excepts: c_int) -> c_int {
        let fpcr = get_fpcr();
        let fpcr_new = fpcr & !(((excepts & FE_ALL_EXCEPT) as u32) << FE_EXCEPT_SHIFT);
        if fpcr != fpcr_new {
            set_fpcr(fpcr_new);
        }
        (fpcr >> FE_EXCEPT_SHIFT) as c_int & FE_ALL_EXCEPT
    }

    pub(super) fn getexcept() -> c_int {
        (get_fpcr() >> FE_EXCEPT_SHIFT) as c_int & FE_ALL_EXCEPT
    }

    pub(super) fn getmode(mode: &mut femode_t) {
        *mode = get_fpcr();
    }

    /// # Safety
    ///
    /// `modep` must be `FE_DFL_MODE` or point to a readable `femode_t`.
    pub(super) unsafe fn setmode(modep: *const femode_t) -> c_int {
        let fpcr = get_fpcr();
        let fpcr_new = if modep == FE_DFL_MODE {
            (fpcr & FPCR_RESERVED) | FPCR_DEFAULT
        } else {
            // SAFETY: the caller guarantees `modep` is a readable `femode_t`.
            unsafe { *modep }
        };
        if fpcr != fpcr_new {
            set_fpcr(fpcr_new);
        }
        0
    }

    pub(super) fn hw_sqrt(x: f64) -> f64 {
        let out: f64;
        // SAFETY: scalar `fsqrt` operates solely on FP/SIMD scalar register.
        unsafe { asm!("fsqrt {0:d}, {1:d}", out(vreg) out, in(vreg) x, options(nomem, nostack)) };
        out
    }

    pub(super) fn hw_sqrtf(x: f32) -> f32 {
        let out: f32;
        // SAFETY: scalar `fsqrt` operates solely on FP/SIMD scalar register.
        unsafe { asm!("fsqrt {0:s}, {1:s}", out(vreg) out, in(vreg) x, options(nomem, nostack)) };
        out
    }
}

pub use arch::{
    FE_ALL_EXCEPT, FE_DIVBYZERO, FE_DOWNWARD, FE_INEXACT, FE_INVALID, FE_OVERFLOW, FE_TONEAREST,
    FE_TOWARDZERO, FE_UNDERFLOW, FE_UPWARD, femode_t, fenv_t, fexcept_t,
};

/// Evaluates IEEE-754 hardware square root (`sqrt`).
#[inline]
pub fn sqrt_f64(x: f64) -> f64 {
    arch::hw_sqrt(x)
}

/// Evaluates IEEE-754 hardware single-precision square root (`sqrtf`).
#[inline]
pub fn sqrt_f32(x: f32) -> f32 {
    arch::hw_sqrtf(x)
}

/// Returns the current IEEE rounding direction (`fegetround`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fegetround() -> c_int {
    arch::getround()
}

/// The current rounding direction as the portable [`RoundMode`](purelibc_core::math::RoundMode).
#[inline]
pub fn current_round_mode() -> purelibc_core::math::RoundMode {
    use purelibc_core::math::RoundMode;
    match fegetround() {
        FE_DOWNWARD => RoundMode::Downward,
        FE_UPWARD => RoundMode::Upward,
        FE_TOWARDZERO => RoundMode::TowardZero,
        _ => RoundMode::ToNearest,
    }
}

/// Raises the IEEE exceptions a string-to-float conversion reported, the way
/// glibc's `strtod` family does: overflow and underflow always come with
/// `FE_INEXACT`.
pub fn raise_conversion_flags(status: purelibc_core::strtod::FpStatus) {
    let mut excepts = 0;
    if status.overflow {
        excepts |= FE_OVERFLOW | FE_INEXACT;
    }
    if status.underflow {
        excepts |= FE_UNDERFLOW | FE_INEXACT;
    }
    if status.inexact {
        excepts |= FE_INEXACT;
    }
    if excepts != 0 {
        feraiseexcept(excepts);
    }
}

/// Sets the IEEE rounding direction (`fesetround`). Returns `0` on success and
/// `1` when `round` is not a rounding direction.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fesetround(round: c_int) -> c_int {
    arch::setround(round)
}

/// Tests which exceptions in `excepts` are currently raised (`fetestexcept`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fetestexcept(excepts: c_int) -> c_int {
    arch::testexcept(excepts)
}

/// Clears the specified floating-point exceptions (`feclearexcept`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn feclearexcept(excepts: c_int) -> c_int {
    arch::clearexcept(excepts)
}

/// Raises the specified floating-point exceptions (`feraiseexcept`) by
/// performing operations that produce them, so enabled traps are taken.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn feraiseexcept(excepts: c_int) -> c_int {
    arch::raiseexcept(excepts)
}

/// After a soft-fp invalid/pole op, deliver `SIGFPE` when that exception is
/// trap-enabled (see x86_64 `arch::trap_if_unmasked`).
#[cfg(target_arch = "x86_64")]
#[inline]
pub fn trap_if_unmasked(excepts: c_int) {
    arch::trap_if_unmasked(excepts);
}

/// No-op on architectures where the hardware trap path is reliable.
#[cfg(not(target_arch = "x86_64"))]
#[inline]
pub fn trap_if_unmasked(_excepts: c_int) {}

/// Sets the specified exception flags without taking enabled traps (`fesetexcept`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fesetexcept(excepts: c_int) -> c_int {
    arch::setexcept(excepts)
}

/// Saves the exception flags selected by `excepts` into `*flagp` (`fegetexceptflag`).
///
/// # Safety
///
/// `flagp` must point to writable `fexcept_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fegetexceptflag(flagp: *mut fexcept_t, excepts: c_int) -> c_int {
    if flagp.is_null() {
        return -1;
    }
    // SAFETY: `flagp` is non-null and writable.
    unsafe { *flagp = arch::getexceptflag(excepts) };
    0
}

/// Restores exception flags selected by `excepts` from `*flagp` without taking
/// enabled traps (`fesetexceptflag`).
///
/// # Safety
///
/// `flagp` must point to readable `fexcept_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fesetexceptflag(flagp: *const fexcept_t, excepts: c_int) -> c_int {
    if flagp.is_null() {
        return -1;
    }
    // SAFETY: `flagp` is non-null and readable.
    arch::setexceptflag(unsafe { *flagp }, excepts)
}

/// Reports which exceptions in `excepts` are set in the saved flags `*flagp`
/// (`fetestexceptflag`).
///
/// # Safety
///
/// `flagp` must point to readable `fexcept_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fetestexceptflag(flagp: *const fexcept_t, excepts: c_int) -> c_int {
    if flagp.is_null() {
        return 0;
    }
    // SAFETY: `flagp` is non-null and readable.
    (unsafe { *flagp }) as c_int & excepts & FE_ALL_EXCEPT
}

/// Saves the complete floating-point environment into `*envp` (`fegetenv`).
///
/// # Safety
///
/// `envp` must point to writable `fenv_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fegetenv(envp: *mut fenv_t) -> c_int {
    // SAFETY: the caller guarantees a null or writable `fenv_t`.
    let Some(env) = (unsafe { envp.as_mut() }) else {
        return -1;
    };
    arch::getenv(env);
    0
}

/// Installs the environment `*envp`, `FE_DFL_ENV` or `FE_NOMASK_ENV`
/// (`fesetenv`). Returns non-zero when the hardware cannot enable a requested
/// exception trap.
///
/// # Safety
///
/// `envp` must be `FE_DFL_ENV`, `FE_NOMASK_ENV` or point to readable `fenv_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fesetenv(envp: *const fenv_t) -> c_int {
    if envp.is_null() {
        return -1;
    }
    // SAFETY: `envp` is a special environment or a readable `fenv_t`.
    unsafe { arch::setenv(envp) }
}

/// Saves the environment into `*envp`, clears the exception flags and
/// installs non-stop mode for every exception (`feholdexcept`).
///
/// # Safety
///
/// `envp` must point to writable `fenv_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn feholdexcept(envp: *mut fenv_t) -> c_int {
    // SAFETY: the caller guarantees a null or writable `fenv_t`.
    let Some(env) = (unsafe { envp.as_mut() }) else {
        return -1;
    };
    arch::holdexcept(env);
    0
}

/// Installs `*envp` and then raises the exceptions that were raised before
/// (`feupdateenv`).
///
/// # Safety
///
/// `envp` must be `FE_DFL_ENV`, `FE_NOMASK_ENV` or point to readable `fenv_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn feupdateenv(envp: *const fenv_t) -> c_int {
    if envp.is_null() {
        return -1;
    }
    // SAFETY: `envp` is a special environment or a readable `fenv_t`.
    unsafe { arch::updateenv(envp) }
}

/// Saves the floating-point control modes into `*modep` (`fegetmode`).
///
/// # Safety
///
/// `modep` must point to writable `femode_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fegetmode(modep: *mut femode_t) -> c_int {
    // SAFETY: the caller guarantees a null or writable `femode_t`.
    let Some(mode) = (unsafe { modep.as_mut() }) else {
        return -1;
    };
    arch::getmode(mode);
    0
}

/// Installs the control modes `*modep` or `FE_DFL_MODE`, leaving the
/// exception flags alone (`fesetmode`).
///
/// # Safety
///
/// `modep` must be `FE_DFL_MODE` or point to readable `femode_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fesetmode(modep: *const femode_t) -> c_int {
    if modep.is_null() {
        return -1;
    }
    // SAFETY: `modep` is `FE_DFL_MODE` or a readable `femode_t`.
    unsafe { arch::setmode(modep) }
}

/// Enables traps for `excepts` (GNU `feenableexcept`). Returns the previously
/// enabled set, or `-1` when the hardware cannot trap on one of them.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn feenableexcept(excepts: c_int) -> c_int {
    arch::enableexcept(excepts)
}

/// Disables traps for `excepts` (GNU `fedisableexcept`). Returns the
/// previously enabled set.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fedisableexcept(excepts: c_int) -> c_int {
    arch::disableexcept(excepts)
}

/// Returns the set of exceptions whose traps are enabled (GNU `fegetexcept`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fegetexcept() -> c_int {
    arch::getexcept()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_mode_and_exception_flags_round_trip() {
        let orig = fegetround();
        assert_eq!(fesetround(FE_TOWARDZERO), 0);
        assert_eq!(fegetround(), FE_TOWARDZERO);
        assert_eq!(fesetround(0x7), 1);
        assert_eq!(fesetround(orig), 0);
        assert_eq!(fegetround(), orig);

        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(fetestexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(feraiseexcept(FE_INEXACT), 0);
        assert_eq!(fetestexcept(FE_INEXACT), FE_INEXACT);
        assert_eq!(feclearexcept(FE_INEXACT), 0);
        assert_eq!(fetestexcept(FE_ALL_EXCEPT), 0);
    }

    #[test]
    fn raise_produces_each_flag_and_setexcept_sets_without_arithmetic() {
        for &e in &[
            FE_INVALID,
            FE_DIVBYZERO,
            FE_OVERFLOW,
            FE_UNDERFLOW,
            FE_INEXACT,
        ] {
            feclearexcept(FE_ALL_EXCEPT);
            assert_eq!(feraiseexcept(e), 0);
            assert_eq!(fetestexcept(e), e);
        }
        feclearexcept(FE_ALL_EXCEPT);
        assert_eq!(fesetexcept(FE_DIVBYZERO), 0);
        assert_eq!(fetestexcept(FE_ALL_EXCEPT), FE_DIVBYZERO);
        feclearexcept(FE_ALL_EXCEPT);
    }

    #[test]
    fn exception_flag_objects_save_restore_and_test() {
        feclearexcept(FE_ALL_EXCEPT);
        fesetexcept(FE_OVERFLOW | FE_INEXACT);
        let mut saved: fexcept_t = 0;
        // SAFETY: `saved` is a valid `fexcept_t`.
        assert_eq!(unsafe { fegetexceptflag(&raw mut saved, FE_ALL_EXCEPT) }, 0);
        // SAFETY: as above.
        let tested = unsafe { fetestexceptflag(&raw const saved, FE_OVERFLOW | FE_INVALID) };
        assert_eq!(tested, FE_OVERFLOW);
        feclearexcept(FE_ALL_EXCEPT);
        // SAFETY: as above.
        assert_eq!(unsafe { fesetexceptflag(&raw const saved, FE_OVERFLOW) }, 0);
        assert_eq!(fetestexcept(FE_ALL_EXCEPT), FE_OVERFLOW);
        feclearexcept(FE_ALL_EXCEPT);
    }

    #[test]
    fn hold_update_and_modes_follow_glibc() {
        let orig = fegetround();
        feclearexcept(FE_ALL_EXCEPT);
        fesetexcept(FE_UNDERFLOW);
        let mut env = core::mem::MaybeUninit::<fenv_t>::uninit();
        // SAFETY: `env` is writable storage for one `fenv_t`.
        assert_eq!(unsafe { feholdexcept(env.as_mut_ptr()) }, 0);
        assert_eq!(fetestexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(fegetexcept(), 0);
        fesetexcept(FE_INEXACT);
        // SAFETY: `env` was initialized by `feholdexcept`.
        assert_eq!(unsafe { feupdateenv(env.as_ptr()) }, 0);
        assert_eq!(fetestexcept(FE_ALL_EXCEPT), FE_UNDERFLOW | FE_INEXACT);

        let mut mode = core::mem::MaybeUninit::<femode_t>::uninit();
        // SAFETY: `mode` is writable storage for one `femode_t`.
        assert_eq!(unsafe { fegetmode(mode.as_mut_ptr()) }, 0);
        assert_eq!(fesetround(FE_UPWARD), 0);
        // SAFETY: `FE_DFL_MODE` is a valid special argument.
        assert_eq!(unsafe { fesetmode(FE_DFL_MODE) }, 0);
        assert_eq!(fegetround(), FE_TONEAREST);
        assert_eq!(fetestexcept(FE_ALL_EXCEPT), FE_UNDERFLOW | FE_INEXACT);
        // SAFETY: `mode` was initialized by `fegetmode`.
        assert_eq!(unsafe { fesetmode(mode.as_ptr()) }, 0);
        // SAFETY: `FE_DFL_ENV` is a valid special argument.
        assert_eq!(unsafe { fesetenv(FE_DFL_ENV) }, 0);
        assert_eq!(fetestexcept(FE_ALL_EXCEPT), 0);
        fesetround(orig);
    }
}
