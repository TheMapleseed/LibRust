//! Floating-point environment (`<fenv.h>`) for Linux `x86_64` and `aarch64`.

#![allow(non_camel_case_types)]

use core::arch::asm;
use core::ffi::{c_int, c_uint};

/// Default floating-point environment pointer (`FE_DFL_ENV`).
pub const FE_DFL_ENV: *const fenv_t = (-1isize) as *const fenv_t;

#[cfg(target_arch = "x86_64")]
mod arch {
    use super::*;
    use core::ffi::c_ushort;

    /// Invalid operation exception.
    pub const FE_INVALID: c_int = 0x01;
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

    /// Round to nearest, ties to even.
    pub const FE_TONEAREST: c_int = 0x000;
    /// Round toward negative infinity.
    pub const FE_DOWNWARD: c_int = 0x400;
    /// Round toward positive infinity.
    pub const FE_UPWARD: c_int = 0x800;
    /// Round toward zero.
    pub const FE_TOWARDZERO: c_int = 0xc00;

    /// Saved exception flags (`fexcept_t`).
    pub type fexcept_t = c_ushort;

    /// Saved floating-point environment (`fenv_t`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct fenv_t {
        __control_word: c_ushort,
        __glibc_reserved1: c_ushort,
        __status_word: c_ushort,
        __glibc_reserved2: c_ushort,
        __tags: c_ushort,
        __glibc_reserved3: c_ushort,
        __eip: c_uint,
        __cs_selector: c_ushort,
        __opcode: c_ushort,
        __data_offset: c_uint,
        __data_selector: c_ushort,
        __glibc_reserved5: c_ushort,
        __mxcsr: c_uint,
    }

    const _: () = assert!(core::mem::size_of::<fenv_t>() == 32);

    #[inline]
    fn get_mxcsr() -> u32 {
        let mut mxcsr: u32 = 0;
        // SAFETY: `stmxcsr` stores the SSE control/status register into `mxcsr`.
        unsafe { asm!("stmxcsr [{}]", in(reg) &raw mut mxcsr, options(nostack)) };
        mxcsr
    }

    #[inline]
    fn set_mxcsr(mxcsr: u32) {
        // SAFETY: `ldmxcsr` loads the SSE control/status register from `mxcsr`.
        unsafe { asm!("ldmxcsr [{}]", in(reg) &raw const mxcsr, options(nostack)) };
    }

    #[inline]
    fn get_cw() -> u16 {
        let mut cw: u16 = 0;
        // SAFETY: `fnstcw` reads the x87 control word.
        unsafe { asm!("fnstcw [{}]", in(reg) &raw mut cw, options(nostack)) };
        cw
    }

    #[inline]
    fn set_cw(cw: u16) {
        // SAFETY: `fldcw` writes the x87 control word.
        unsafe { asm!("fldcw [{}]", in(reg) &raw const cw, options(nostack)) };
    }

    #[inline]
    fn get_sw() -> u16 {
        let mut sw: u16 = 0;
        // SAFETY: `fnstsw` reads the x87 status word.
        unsafe { asm!("fnstsw [{}]", in(reg) &raw mut sw, options(nostack)) };
        sw
    }

    pub(super) fn hw_getround() -> c_int {
        ((get_mxcsr() >> 3) & 0xc00) as c_int
    }

    pub(super) fn hw_setround(round: c_int) -> c_int {
        if (round & !0xc00) != 0 {
            return -1;
        }
        let cw = (get_cw() & !0xc00) | (round as u16);
        set_cw(cw);
        let mxcsr = (get_mxcsr() & !0x6000) | ((round as u32) << 3);
        set_mxcsr(mxcsr);
        0
    }

    pub(super) fn hw_testexcept(excepts: c_int) -> c_int {
        let mask = excepts & FE_ALL_EXCEPT;
        let combined = (c_int::from(get_sw()) | (get_mxcsr() as c_int)) & FE_ALL_EXCEPT;
        combined & mask
    }

    pub(super) fn hw_clearexcept(excepts: c_int) -> c_int {
        let mask = (excepts & FE_ALL_EXCEPT) as u32;
        if mask != 0 {
            let mxcsr = get_mxcsr() & !mask;
            set_mxcsr(mxcsr);
            let mut env = [0u8; 28];
            // SAFETY: `fnstenv` stores x87 env to 28-byte buffer and `fldenv` restores it.
            unsafe {
                asm!("fnstenv [{}]", in(reg) env.as_mut_ptr(), options(nostack));
                let sw = u16::from_le_bytes([env[4], env[5]]) & !(mask as u16);
                let bytes = sw.to_le_bytes();
                env[4] = bytes[0];
                env[5] = bytes[1];
                asm!("fldenv [{}]", in(reg) env.as_ptr(), options(nostack));
            }
        }
        0
    }

    pub(super) fn hw_raiseexcept(excepts: c_int) -> c_int {
        let mask = (excepts & FE_ALL_EXCEPT) as u32;
        if mask != 0 {
            let mxcsr = get_mxcsr() | mask;
            set_mxcsr(mxcsr);
        }
        0
    }

    /// Saves x87/SSE environment into `envp`.
    ///
    /// # Safety
    ///
    /// `envp` must point to 32 writable bytes (`fenv_t`).
    pub(super) unsafe fn hw_getenv(envp: *mut fenv_t) -> c_int {
        // SAFETY: `envp` points to 32 writable bytes (`28` x87 env + `4` mxcsr).
        unsafe {
            asm!("fnstenv [{}]", in(reg) envp, options(nostack));
            // `fnstenv` masks all x87 exceptions; restore original control word.
            asm!("fldcw [{}]", in(reg) envp, options(nostack));
            (*envp).__mxcsr = get_mxcsr();
        }
        0
    }

    /// Restores x87/SSE environment from `envp`.
    ///
    /// # Safety
    ///
    /// `envp` must be `FE_DFL_ENV` or point to readable `fenv_t`.
    pub(super) unsafe fn hw_setenv(envp: *const fenv_t) -> c_int {
        if envp == FE_DFL_ENV {
            let cw: u16 = 0x037f;
            set_cw(cw);
            set_mxcsr(0x1f80);
            // SAFETY: `fnclex` clears x87 exception flags.
            unsafe { asm!("fnclex", options(nostack, nomem)) };
            return 0;
        }
        // SAFETY: `envp` points to valid `fenv_t`.
        unsafe {
            asm!("fldenv [{}]", in(reg) envp, options(nostack));
            set_mxcsr((*envp).__mxcsr);
        }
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

    /// Saved exception flags (`fexcept_t`).
    pub type fexcept_t = c_uint;

    /// Saved floating-point environment (`fenv_t`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct fenv_t {
        __fpcr: c_uint,
        __fpsr: c_uint,
    }

    const _: () = assert!(core::mem::size_of::<fenv_t>() == 8);

    #[inline]
    fn get_fpcr() -> u64 {
        let v: u64;
        // SAFETY: reading `fpcr` has no side effects.
        unsafe { asm!("mrs {}, fpcr", out(reg) v, options(nomem, nostack)) };
        v
    }

    #[inline]
    fn set_fpcr(v: u64) {
        // SAFETY: writing `fpcr` updates rounding/control bits.
        unsafe { asm!("msr fpcr, {}", in(reg) v, options(nomem, nostack)) };
    }

    #[inline]
    fn get_fpsr() -> u64 {
        let v: u64;
        // SAFETY: reading `fpsr` has no side effects.
        unsafe { asm!("mrs {}, fpsr", out(reg) v, options(nomem, nostack)) };
        v
    }

    #[inline]
    fn set_fpsr(v: u64) {
        // SAFETY: writing `fpsr` updates sticky exception flags.
        unsafe { asm!("msr fpsr, {}", in(reg) v, options(nomem, nostack)) };
    }

    pub(super) fn hw_getround() -> c_int {
        (get_fpcr() & 0x00c0_0000) as c_int
    }

    pub(super) fn hw_setround(round: c_int) -> c_int {
        if (round & !0x00c0_0000) != 0 {
            return -1;
        }
        let fpcr = (get_fpcr() & !0x00c0_0000) | (round as u32 as u64);
        set_fpcr(fpcr);
        0
    }

    pub(super) fn hw_testexcept(excepts: c_int) -> c_int {
        (get_fpsr() as c_int) & excepts & FE_ALL_EXCEPT
    }

    pub(super) fn hw_clearexcept(excepts: c_int) -> c_int {
        let mask = (excepts & FE_ALL_EXCEPT) as u64;
        set_fpsr(get_fpsr() & !mask);
        0
    }

    pub(super) fn hw_raiseexcept(excepts: c_int) -> c_int {
        let mask = (excepts & FE_ALL_EXCEPT) as u64;
        set_fpsr(get_fpsr() | mask);
        0
    }

    /// Saves FPCR/FPSR into `envp`.
    ///
    /// # Safety
    ///
    /// `envp` must be valid for writing `fenv_t`.
    pub(super) unsafe fn hw_getenv(envp: *mut fenv_t) -> c_int {
        // SAFETY: `envp` is valid for writing `fenv_t`.
        unsafe {
            *envp = fenv_t {
                __fpcr: get_fpcr() as c_uint,
                __fpsr: get_fpsr() as c_uint,
            };
        }
        0
    }

    /// Restores FPCR/FPSR from `envp`.
    ///
    /// # Safety
    ///
    /// `envp` must be `FE_DFL_ENV` or valid for reading `fenv_t`.
    pub(super) unsafe fn hw_setenv(envp: *const fenv_t) -> c_int {
        if envp == FE_DFL_ENV {
            set_fpcr(0);
            set_fpsr(0);
            return 0;
        }
        // SAFETY: `envp` is valid for reading `fenv_t`.
        unsafe {
            set_fpcr(u64::from((*envp).__fpcr));
            set_fpsr(u64::from((*envp).__fpsr));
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
    FE_TOWARDZERO, FE_UNDERFLOW, FE_UPWARD, fenv_t, fexcept_t,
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
    arch::hw_getround()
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

/// Sets the IEEE rounding direction (`fesetround`). Returns `0` on success, non-zero otherwise.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fesetround(round: c_int) -> c_int {
    arch::hw_setround(round)
}

/// Tests which exceptions in `excepts` are currently raised (`fetestexcept`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fetestexcept(excepts: c_int) -> c_int {
    arch::hw_testexcept(excepts)
}

/// Clears the specified floating-point exceptions (`feclearexcept`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn feclearexcept(excepts: c_int) -> c_int {
    arch::hw_clearexcept(excepts)
}

/// Raises the specified floating-point exceptions (`feraiseexcept`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn feraiseexcept(excepts: c_int) -> c_int {
    arch::hw_raiseexcept(excepts)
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
    unsafe { *flagp = fetestexcept(excepts) as fexcept_t };
    0
}

/// Restores exception flags selected by `excepts` from `*flagp` (`fesetexceptflag`).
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
    let val = unsafe { *flagp } as c_int;
    let _ = feclearexcept(excepts & !val);
    let _ = feraiseexcept(excepts & val);
    0
}

/// Saves the complete floating-point environment into `*envp` (`fegetenv`).
///
/// # Safety
///
/// `envp` must point to writable `fenv_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fegetenv(envp: *mut fenv_t) -> c_int {
    if envp.is_null() {
        return -1;
    }
    // SAFETY: `envp` is non-null and writable.
    unsafe { arch::hw_getenv(envp) }
}

/// Restores the complete floating-point environment from `*envp` (`fesetenv`).
///
/// # Safety
///
/// `envp` must be `FE_DFL_ENV` or point to readable `fenv_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fesetenv(envp: *const fenv_t) -> c_int {
    if envp.is_null() {
        return -1;
    }
    // SAFETY: `envp` is `FE_DFL_ENV` or valid `fenv_t`.
    unsafe { arch::hw_setenv(envp) }
}

/// Saves current environment into `*envp` and clears exceptions (`feholdexcept`).
///
/// # Safety
///
/// `envp` must point to writable `fenv_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn feholdexcept(envp: *mut fenv_t) -> c_int {
    // SAFETY: `envp` forwarded to `fegetenv`.
    if unsafe { fegetenv(envp) } != 0 {
        return -1;
    }
    feclearexcept(FE_ALL_EXCEPT)
}

/// Restores saved environment `*envp` while preserving currently raised exceptions (`feupdateenv`).
///
/// # Safety
///
/// `envp` must be `FE_DFL_ENV` or point to readable `fenv_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn feupdateenv(envp: *const fenv_t) -> c_int {
    let saved = fetestexcept(FE_ALL_EXCEPT);
    // SAFETY: `envp` forwarded to `fesetenv`.
    if unsafe { fesetenv(envp) } != 0 {
        return -1;
    }
    feraiseexcept(saved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_mode_and_exception_flags_round_trip() {
        let orig = fegetround();
        assert_eq!(fesetround(FE_TOWARDZERO), 0);
        assert_eq!(fegetround(), FE_TOWARDZERO);
        assert_eq!(fesetround(orig), 0);
        assert_eq!(fegetround(), orig);

        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(fetestexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(feraiseexcept(FE_INEXACT), 0);
        assert_eq!(fetestexcept(FE_INEXACT), FE_INEXACT);
        assert_eq!(feclearexcept(FE_INEXACT), 0);
        assert_eq!(fetestexcept(FE_ALL_EXCEPT), 0);
    }
}
