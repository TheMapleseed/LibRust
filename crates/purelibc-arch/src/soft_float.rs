//! Soft-float overrides for IEEE binary128 (`long double` on aarch64 / `__float128`).
//!
//! Rust's `compiler_builtins` extend helpers preserve the signaling bit, and its
//! arithmetic / narrow helpers ignore the current rounding mode and do not raise
//! `FE_OVERFLOW` / `FE_INEXACT`. glibc's `basic-test` / `test-misc` require quiet
//! NaNs, mode-aware narrowing, and sticky overflow flags. Linked with
//! `--allow-multiple-definition` so these win over `compiler_builtins`.

#[cfg(all(
    feature = "export-symbols",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
mod symbols {
    use purelibc_core::math::RoundMode;
    use purelibc_core::mathl::Fp128;

    #[cfg(target_arch = "aarch64")]
    mod abi {
        use core::arch::aarch64::uint64x2_t;

        pub type F128 = uint64x2_t;

        #[inline]
        pub fn to_bits(v: F128) -> u128 {
            // SAFETY: `uint64x2_t` and `[u64; 2]` share a 16-byte layout on aarch64.
            let lanes: [u64; 2] = unsafe { core::mem::transmute(v) };
            u128::from(lanes[0]) | (u128::from(lanes[1]) << 64)
        }

        #[inline]
        pub fn from_bits(bits: u128) -> F128 {
            let lanes = [bits as u64, (bits >> 64) as u64];
            // SAFETY: `[u64; 2]` and `uint64x2_t` share a 16-byte layout on aarch64.
            unsafe { core::mem::transmute(lanes) }
        }
    }

    #[cfg(target_arch = "x86_64")]
    mod abi {
        use core::arch::x86_64::__m128i;

        pub type F128 = __m128i;

        #[inline]
        pub fn to_bits(v: F128) -> u128 {
            // SAFETY: `__m128i` and `u128` are both 16 bytes of plain data.
            unsafe { core::mem::transmute::<F128, u128>(v) }
        }

        #[inline]
        pub fn from_bits(bits: u128) -> F128 {
            // SAFETY: `u128` and `__m128i` are both 16 bytes of plain data.
            unsafe { core::mem::transmute(bits) }
        }
    }

    #[inline]
    fn mode() -> RoundMode {
        crate::fenv::current_round_mode()
    }

    /// Quiet an f32 sNaN in-place (set the binary32 quiet bit) and raise invalid.
    #[inline]
    fn quiet_f32_bits(bits: u32) -> u32 {
        let exp = (bits >> 23) & 0xff;
        let frac = bits & 0x7f_ffff;
        if exp == 0xff && frac != 0 && (frac & 0x40_0000) == 0 {
            let _ = purelibc_core::math::fp_invalid_f64(1.0);
            return bits | 0x40_0000;
        }
        bits
    }

    /// Quiet an f64 sNaN in-place and raise invalid.
    #[inline]
    fn quiet_f64_bits(bits: u64) -> u64 {
        let exp = (bits >> 52) & 0x7ff;
        let frac = bits & ((1u64 << 52) - 1);
        if exp == 0x7ff && frac != 0 && (frac & (1u64 << 51)) == 0 {
            let _ = purelibc_core::math::fp_invalid_f64(1.0);
            return bits | (1u64 << 51);
        }
        bits
    }

    /// Decode a binary128 operand, raising `FE_INVALID` on sNaN.
    #[inline]
    fn load_f128(bits: u128) -> Fp128 {
        Fp128::signal_snan_f128(bits);
        Fp128::from_binary128(bits)
    }

    /// Extend IEEE binary32 → binary128, quieting sNaN and raising `FE_INVALID`.
    fn extend_f32(a: f32) -> u128 {
        let q = f32::from_bits(quiet_f32_bits(a.to_bits()));
        // Widen via `f64` then into the `Fp128` engine (exact for normals / qNaN).
        Fp128::from_f64(f64::from(q)).to_binary128(RoundMode::ToNearest)
    }

    /// Extend IEEE binary64 → binary128, quieting sNaN and raising `FE_INVALID`.
    fn extend_f64(a: f64) -> u128 {
        let q = f64::from_bits(quiet_f64_bits(a.to_bits()));
        Fp128::from_f64(q).to_binary128(RoundMode::ToNearest)
    }

    #[allow(improper_ctypes_definitions)]
    #[unsafe(no_mangle)]
    pub extern "C" fn __extendsftf2(a: f32) -> abi::F128 {
        abi::from_bits(extend_f32(a))
    }

    #[allow(improper_ctypes_definitions)]
    #[unsafe(no_mangle)]
    pub extern "C" fn __extenddftf2(a: f64) -> abi::F128 {
        abi::from_bits(extend_f64(a))
    }

    /// Narrow binary128 → binary64 under the current rounding mode.
    ///
    /// glibc `test-misc` directed-rounding casts of tiny `long double` values
    /// require this; `compiler_builtins` always rounds nearest-even.
    #[allow(improper_ctypes_definitions)]
    #[unsafe(no_mangle)]
    pub extern "C" fn __trunctfdf2(a: abi::F128) -> f64 {
        let f = load_f128(abi::to_bits(a));
        purelibc_core::math::fp128_narrow_f64_mode(f, false, mode())
    }

    /// Narrow binary128 → binary32 under the current rounding mode.
    #[allow(improper_ctypes_definitions)]
    #[unsafe(no_mangle)]
    pub extern "C" fn __trunctfsf2(a: abi::F128) -> f32 {
        let f = load_f128(abi::to_bits(a));
        purelibc_core::math::fp128_narrow_f32_mode(f, false, mode())
    }

    /// Soft-float binary128 add with sticky overflow / inexact flags.
    #[allow(improper_ctypes_definitions)]
    #[unsafe(no_mangle)]
    pub extern "C" fn __addtf3(a: abi::F128, b: abi::F128) -> abi::F128 {
        let x = load_f128(abi::to_bits(a));
        let y = load_f128(abi::to_bits(b));
        abi::from_bits(purelibc_core::mathl::add_binary128(x, y, mode()))
    }

    /// Soft-float binary128 subtract with sticky exception flags.
    #[allow(improper_ctypes_definitions)]
    #[unsafe(no_mangle)]
    pub extern "C" fn __subtf3(a: abi::F128, b: abi::F128) -> abi::F128 {
        let x = load_f128(abi::to_bits(a));
        let y = load_f128(abi::to_bits(b));
        abi::from_bits(purelibc_core::mathl::sub_binary128(x, y, mode()))
    }

    /// Soft-float binary128 multiply with sticky exception flags.
    #[allow(improper_ctypes_definitions)]
    #[unsafe(no_mangle)]
    pub extern "C" fn __multf3(a: abi::F128, b: abi::F128) -> abi::F128 {
        let x = load_f128(abi::to_bits(a));
        let y = load_f128(abi::to_bits(b));
        abi::from_bits(purelibc_core::mathl::mul_binary128(x, y, mode()))
    }

    /// Soft-float binary128 divide with sticky exception flags.
    #[allow(improper_ctypes_definitions)]
    #[unsafe(no_mangle)]
    pub extern "C" fn __divtf3(a: abi::F128, b: abi::F128) -> abi::F128 {
        let x = load_f128(abi::to_bits(a));
        let y = load_f128(abi::to_bits(b));
        abi::from_bits(purelibc_core::mathl::div_binary128(x, y, mode()))
    }
}
