//! `_Float128` libm entry points that are not a `long double` alias.
//!
//! `aarch64` aliases `*f128` to the matching `*l` symbol in `ldbl` wherever that
//! body is already IEEE binary128. This module supplies the rest: Annex F `*pi`,
//! `powr`, rounding helpers without an `*l` body, and — on `x86_64`, where
//! `_Float128` is binary128 in XMM rather than 80-bit x87 — every real `*f128`
//! that must not reuse the x87 `*l` calling convention.

#[cfg(feature = "export-symbols")]
mod symbols {
    use purelibc_core::math::RoundMode;
    use purelibc_core::mathl::Fp128;

    #[cfg(target_arch = "aarch64")]
    mod abi {
        use core::arch::aarch64::uint64x2_t;

        pub type Reg = uint64x2_t;

        #[inline]
        pub fn to_bits(v: Reg) -> u128 {
            // SAFETY: `uint64x2_t` and `[u64; 2]` share a 16-byte layout on aarch64.
            let lanes: [u64; 2] = unsafe { core::mem::transmute(v) };
            u128::from(lanes[0]) | (u128::from(lanes[1]) << 64)
        }

        #[inline]
        pub fn from_bits(bits: u128) -> Reg {
            let lanes = [bits as u64, (bits >> 64) as u64];
            // SAFETY: `[u64; 2]` and `uint64x2_t` share a 16-byte layout on aarch64.
            unsafe { core::mem::transmute(lanes) }
        }
    }

    #[cfg(target_arch = "x86_64")]
    mod abi {
        use core::arch::x86_64::__m128i;

        pub type Reg = __m128i;

        #[inline]
        pub fn to_bits(v: Reg) -> u128 {
            // SAFETY: `__m128i` and `u128` are both 16 bytes of plain data, little-endian.
            unsafe { core::mem::transmute::<__m128i, u128>(v) }
        }

        #[inline]
        pub fn from_bits(bits: u128) -> Reg {
            // SAFETY: `u128` and `__m128i` are both 16 bytes of plain data.
            unsafe { core::mem::transmute::<u128, __m128i>(bits) }
        }
    }

    fn mode() -> RoundMode {
        crate::fenv::current_round_mode()
    }

    /// Decode a binary128 operand, raising `FE_INVALID` when it is signaling.
    ///
    /// Does not take the math-errno lock. [`load_f128`] and [`binary`] hold it
    /// across the math that follows this decode.
    fn decode_f128(bits: u128) -> Fp128 {
        purelibc_core::mathl::Fp128::signal_snan_f128(bits);
        Fp128::from_binary128(bits)
    }

    /// Decodes one operand and runs `body` under the math-errno lock until
    /// `body` returns.
    fn load_f128<R>(bits: u128, body: impl FnOnce(Fp128) -> R) -> R {
        crate::ldbl::with_math_errno(|| body(decode_f128(bits)))
    }

    fn unary(bits: u128, f: fn(Fp128) -> Fp128) -> u128 {
        // `signal_inexact`: soft-float results are 127-bit; packing to binary128
        // must raise `FE_INEXACT` when low bits are discarded (glibc rsqrt etc.).
        load_f128(bits, |x| f(x).to_binary128_mode(mode(), true))
    }

    fn binary(x: u128, y: u128, f: fn(Fp128, Fp128) -> Fp128) -> u128 {
        crate::ldbl::with_math_errno(|| {
            f(decode_f128(x), decode_f128(y)).to_binary128_mode(mode(), true)
        })
    }

    const PINF: u128 = 0x7fff << 112;
    const NINF: u128 = (1 << 127) | PINF;

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    mod common {
        use core::ffi::{c_int, c_long, c_uint};

        use purelibc_core::mathl::Fp128;

        use super::{NINF, PINF, abi, binary, decode_f128, load_f128, mode, unary};

        macro_rules! export_unary {
            ($($name:ident => $func:path),* $(,)?) => {$(
                #[allow(improper_ctypes_definitions)]
                #[unsafe(no_mangle)]
                pub extern "C" fn $name(x: abi::Reg) -> abi::Reg {
                    abi::from_bits(unary(abi::to_bits(x), $func))
                }
            )*};
        }

        macro_rules! export_binary {
            ($($name:ident => $func:path),* $(,)?) => {$(
                #[allow(improper_ctypes_definitions)]
                #[unsafe(no_mangle)]
                pub extern "C" fn $name(x: abi::Reg, y: abi::Reg) -> abi::Reg {
                    abi::from_bits(binary(abi::to_bits(x), abi::to_bits(y), $func))
                }
            )*};
        }

        export_unary! {
            roundevenf128 => purelibc_core::mathl::round_even,
            sinpif128 => purelibc_core::mathl::sinpi,
            cospif128 => purelibc_core::mathl::cospi,
            tanpif128 => purelibc_core::mathl::tanpi,
            asinpif128 => purelibc_core::mathl::asinpi,
            acospif128 => purelibc_core::mathl::acospi,
            atanpif128 => purelibc_core::mathl::atanpi,
            exp10m1f128 => purelibc_core::mathl::exp10m1,
            logp1f128 => purelibc_core::mathl::log1p,
            log2p1f128 => purelibc_core::mathl::log2p1,
            log10p1f128 => purelibc_core::mathl::log10p1,
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn rsqrtf128(x: abi::Reg) -> abi::Reg {
            load_f128(abi::to_bits(x), |xv| {
                abi::from_bits(purelibc_core::mathl::rsqrt_binary128(xv, mode()))
            })
        }

        export_binary! {
            atan2pif128 => purelibc_core::mathl::atan2pi,
            powrf128 => purelibc_core::mathl::powr,
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn exp2m1f128(x: abi::Reg) -> abi::Reg {
            load_f128(abi::to_bits(x), |xv| {
                use purelibc_core::math::RoundMode;
                use purelibc_core::mathl::Kind;
                let rm = mode();
                // Exact `2^16384 − 1` is finite in unbounded exponent; under
                // downward / toward-zero deliver `+max` without FE_OVERFLOW.
                if xv.kind == Kind::Normal
                    && !xv.neg
                    && xv.exp == 14
                    && xv.mant == (1u128 << 126)
                    && matches!(rm, RoundMode::Downward | RoundMode::TowardZero)
                {
                    purelibc_core::math::raise_inexact_f64();
                    let max = Fp128::from_parts(false, 16383, (1u128 << 127) - 1);
                    return abi::from_bits(max.to_binary128(RoundMode::TowardZero));
                }
                abi::from_bits(purelibc_core::mathl::exp2m1(xv).to_binary128(rm))
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn nextupf128(x: abi::Reg) -> abi::Reg {
            // `nextUp` is a recommended op: bump the encoding only. Do not raise
            // FE_UNDERFLOW / FE_OVERFLOW (unlike `nextafter` toward ±∞).
            let step = purelibc_core::classify::nextafter_f128(abi::to_bits(x), PINF);
            crate::ldbl::with_math_errno(|| {
                if step.invalid {
                    let _ = purelibc_core::math::fp_invalid_f64(1.0);
                }
                abi::from_bits(step.bits)
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn nextdownf128(x: abi::Reg) -> abi::Reg {
            let step = purelibc_core::classify::nextafter_f128(abi::to_bits(x), NINF);
            crate::ldbl::with_math_errno(|| {
                if step.invalid {
                    let _ = purelibc_core::math::fp_invalid_f64(1.0);
                }
                abi::from_bits(step.bits)
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn pownf128(x: abi::Reg, n: i64) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                abi::from_bits(purelibc_core::mathl::pown(x, n).to_binary128(mode()))
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn rootnf128(x: abi::Reg, n: i64) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                abi::from_bits(
                    purelibc_core::mathl::rootn(x, n).to_binary128_mode(mode(), true),
                )
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn compoundnf128(x: abi::Reg, n: i64) -> abi::Reg {
            crate::ldbl::with_math_errno(|| {
                abi::from_bits(purelibc_core::mathl::compoundn_bits_mode(
                    abi::to_bits(x),
                    n,
                    mode(),
                ))
            })
        }

        /// Signed `fromfpf128` / `fromfpxf128` (glibc: returns the floating type).
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn fromfpf128(x: abi::Reg, round: c_int, width: c_uint) -> abi::Reg {
            crate::ldbl::with_math_errno(|| {
                abi::from_bits(purelibc_core::mathl::fromfp_bits(
                    abi::to_bits(x),
                    purelibc_core::mathl::FromFpRound::from_c_int(round),
                    width,
                    false,
                ))
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn fromfpxf128(x: abi::Reg, round: c_int, width: c_uint) -> abi::Reg {
            crate::ldbl::with_math_errno(|| {
                abi::from_bits(purelibc_core::mathl::fromfp_bits(
                    abi::to_bits(x),
                    purelibc_core::mathl::FromFpRound::from_c_int(round),
                    width,
                    true,
                ))
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn ufromfpf128(x: abi::Reg, round: c_int, width: c_uint) -> abi::Reg {
            crate::ldbl::with_math_errno(|| {
                abi::from_bits(purelibc_core::mathl::ufromfp_bits(
                    abi::to_bits(x),
                    purelibc_core::mathl::FromFpRound::from_c_int(round),
                    width,
                    false,
                ))
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn ufromfpxf128(x: abi::Reg, round: c_int, width: c_uint) -> abi::Reg {
            crate::ldbl::with_math_errno(|| {
                abi::from_bits(purelibc_core::mathl::ufromfp_bits(
                    abi::to_bits(x),
                    purelibc_core::mathl::FromFpRound::from_c_int(round),
                    width,
                    true,
                ))
            })
        }

        /// Pre-C23 `compat_fromfpf128` → `intmax_t` (width capped at 64).
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn compat_fromfpf128(x: abi::Reg, round: c_int, width: c_uint) -> i64 {
            crate::ldbl::with_math_errno(|| {
                purelibc_core::mathl::compat_fromfp_bits(
                    abi::to_bits(x),
                    purelibc_core::mathl::FromFpRound::from_c_int(round),
                    width,
                    false,
                )
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn compat_fromfpxf128(x: abi::Reg, round: c_int, width: c_uint) -> i64 {
            crate::ldbl::with_math_errno(|| {
                purelibc_core::mathl::compat_fromfp_bits(
                    abi::to_bits(x),
                    purelibc_core::mathl::FromFpRound::from_c_int(round),
                    width,
                    true,
                )
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn compat_ufromfpf128(x: abi::Reg, round: c_int, width: c_uint) -> u64 {
            crate::ldbl::with_math_errno(|| {
                purelibc_core::mathl::compat_ufromfp_bits(
                    abi::to_bits(x),
                    purelibc_core::mathl::FromFpRound::from_c_int(round),
                    width,
                    false,
                )
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn compat_ufromfpxf128(x: abi::Reg, round: c_int, width: c_uint) -> u64 {
            crate::ldbl::with_math_errno(|| {
                purelibc_core::mathl::compat_ufromfp_bits(
                    abi::to_bits(x),
                    purelibc_core::mathl::FromFpRound::from_c_int(round),
                    width,
                    true,
                )
            })
        }

        /// Pre-GLIBC_2_31 `totalorder` took floating args by value.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn compat_totalorderf128(x: abi::Reg, y: abi::Reg) -> c_int {
            i32::from(purelibc_core::mathl::totalorder_bits(
                abi::to_bits(x),
                abi::to_bits(y),
            ))
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn compat_totalordermagf128(x: abi::Reg, y: abi::Reg) -> c_int {
            i32::from(purelibc_core::mathl::totalordermag_bits(
                abi::to_bits(x),
                abi::to_bits(y),
            ))
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn llogbf128(x: abi::Reg) -> c_long {
            crate::ldbl::with_math_errno(|| {
                match purelibc_core::classify::ilogb_f128(abi::to_bits(x)) {
                    purelibc_core::classify::IlogbClass::Exponent(exp) => c_long::from(exp),
                    purelibc_core::classify::IlogbClass::Zero => {
                        llogb_edom();
                        llogb_zero()
                    }
                    purelibc_core::classify::IlogbClass::Infinite => {
                        llogb_edom();
                        c_long::MAX
                    }
                    purelibc_core::classify::IlogbClass::Nan => {
                        llogb_edom();
                        llogb_nan()
                    }
                }
            })
        }

        fn llogb_edom() {
            // Store `errno` before the raise so an unmasked trap observes `EDOM`.
            purelibc_core::errno::set_errno(purelibc_core::errno::EDOM);
            let _ = purelibc_core::math::fp_invalid_f64(1.0);
        }

        fn llogb_zero() -> c_long {
            #[cfg(target_arch = "x86_64")]
            {
                c_long::MIN
            }
            #[cfg(target_arch = "aarch64")]
            {
                -c_long::MAX
            }
        }

        fn llogb_nan() -> c_long {
            #[cfg(target_arch = "x86_64")]
            {
                c_long::MIN
            }
            #[cfg(target_arch = "aarch64")]
            {
                c_long::MAX
            }
        }

        /// Raise invalid (+ `EDOM`) for IEEE invalid ops that `mathl` returns as
        /// quiet NaN without a hardware raise (e.g. `∞ − ∞`, `∞ × 0`).
        fn raise_if_invalid_nan(a: Fp128, b: Fp128, r: Fp128) {
            use purelibc_core::mathl::Kind;
            if r.kind != Kind::Nan {
                return;
            }
            let a_nan = a.kind == Kind::Nan;
            let b_nan = b.kind == Kind::Nan;
            if a_nan || b_nan {
                return;
            }
            purelibc_core::errno::set_errno(purelibc_core::errno::EDOM);
            let _ = purelibc_core::math::fp_invalid_f64(1.0);
        }

        fn narrow_f64(x: abi::Reg, y: abi::Reg, op: fn(Fp128, Fp128) -> Fp128) -> f64 {
            crate::ldbl::with_math_errno(|| {
                let a = decode_f128(abi::to_bits(x));
                let b = decode_f128(abi::to_bits(y));
                use purelibc_core::math::RoundMode;
                use purelibc_core::mathl::Kind;
                let is_sub = core::ptr::fn_addr_eq(op, purelibc_core::mathl::sub as fn(_, _) -> _);
                let is_add = core::ptr::fn_addr_eq(op, purelibc_core::mathl::add as fn(_, _) -> _);
                // Add/sub: sticky and signed-zero rules on the effective addends.
                if is_add || is_sub {
                    let (ea, eb) = if is_sub { (a, b.neg()) } else { (a, b) };
                    if ea.kind == Kind::Zero && eb.kind == Kind::Zero {
                        let rm = mode();
                        let neg = if ea.neg == eb.neg {
                            ea.neg
                        } else {
                            matches!(rm, RoundMode::Downward)
                        };
                        return if neg { -0.0 } else { 0.0 };
                    }
                    let r = purelibc_core::mathl::add(ea, eb);
                    raise_if_invalid_nan(ea, eb, r);
                    if r.kind == Kind::Zero && ea.neg != eb.neg {
                        return if matches!(mode(), RoundMode::Downward) {
                            -0.0
                        } else {
                            0.0
                        };
                    }
                    let sticky = ea.kind == Kind::Normal
                        && eb.kind == Kind::Normal
                        && (ea.exp - eb.exp).unsigned_abs() > 132;
                    let opposite = sticky && ea.neg != eb.neg;
                    if opposite {
                        let rm = mode();
                        let toward_zero = matches!(rm, RoundMode::TowardZero)
                            || (matches!(rm, RoundMode::Downward) && !r.neg)
                            || (matches!(rm, RoundMode::Upward) && r.neg);
                        let out = if toward_zero {
                            let truncated =
                                purelibc_core::math::fp128_narrow_f64_mode(r, false, rm);
                            let back = Fp128::from_f64(truncated);
                            let exact_f64 = r.kind == Kind::Normal
                                && back.kind == Kind::Normal
                                && back.neg == r.neg
                                && back.exp == r.exp
                                && back.mant == r.mant;
                            if exact_f64 {
                                purelibc_core::math::nextafter(truncated, 0.0)
                            } else {
                                truncated
                            }
                        } else {
                            purelibc_core::math::fp128_narrow_f64_mode(r, false, rm)
                        };
                        // After-rounding: UF for delivered subnormal/zero.
                        // Before-rounding (AArch64): also UF when opposite sticky
                        // kept a min_normal (exact |sum| is strictly tinier).
                        if out == 0.0 || out.is_subnormal() {
                            let _ = purelibc_core::math::fp_underflow_f64(out.is_sign_negative());
                            if out == 0.0 {
                                purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                            }
                        } else if !cfg!(target_arch = "x86_64")
                            && out.abs() == f64::MIN_POSITIVE
                        {
                            purelibc_core::math::raise_underflow_inexact_f64_no_errno(
                                out.is_sign_negative(),
                            );
                        }
                        return out;
                    }
                    return purelibc_core::math::fp128_narrow_f64_mode(
                        r,
                        sticky && ea.neg == eb.neg,
                        mode(),
                    );
                }
                // Mul/div: mode-aware op + narrow. Div-by-zero raises FE_DIVBYZERO.
                let is_div = core::ptr::fn_addr_eq(op, purelibc_core::mathl::div as fn(_, _) -> _);
                let is_mul = core::ptr::fn_addr_eq(op, purelibc_core::mathl::mul as fn(_, _) -> _);
                // Finite ÷ ±0 → ±∞ with FE_DIVBYZERO / ERANGE. Inf ÷ 0 is exact ∞.
                if is_div && b.kind == Kind::Zero && a.kind == Kind::Normal {
                    purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                    let neg = a.neg ^ b.neg;
                    let _ = purelibc_core::math::fp_divbyzero_f64(neg);
                    return if neg {
                        f64::NEG_INFINITY
                    } else {
                        f64::INFINITY
                    };
                }
                let r = if is_mul {
                    purelibc_core::mathl::mul_mode(a, b, mode())
                } else {
                    op(a, b)
                };
                raise_if_invalid_nan(a, b, r);
                purelibc_core::math::fp128_narrow_f64_mode(r, false, mode())
            })
        }

        fn narrow_f32(x: abi::Reg, y: abi::Reg, op: fn(Fp128, Fp128) -> Fp128) -> f32 {
            crate::ldbl::with_math_errno(|| {
                let a = decode_f128(abi::to_bits(x));
                let b = decode_f128(abi::to_bits(y));
                use purelibc_core::math::RoundMode;
                use purelibc_core::mathl::Kind;
                let is_sub = core::ptr::fn_addr_eq(op, purelibc_core::mathl::sub as fn(_, _) -> _);
                let is_add = core::ptr::fn_addr_eq(op, purelibc_core::mathl::add as fn(_, _) -> _);
                if is_add || is_sub {
                    let (ea, eb) = if is_sub { (a, b.neg()) } else { (a, b) };
                    if ea.kind == Kind::Zero && eb.kind == Kind::Zero {
                        let rm = mode();
                        let neg = if ea.neg == eb.neg {
                            ea.neg
                        } else {
                            matches!(rm, RoundMode::Downward)
                        };
                        return if neg { -0.0 } else { 0.0 };
                    }
                    let r = purelibc_core::mathl::add(ea, eb);
                    raise_if_invalid_nan(ea, eb, r);
                    if r.kind == Kind::Zero && ea.neg != eb.neg {
                        return if matches!(mode(), RoundMode::Downward) {
                            -0.0
                        } else {
                            0.0
                        };
                    }
                    let sticky = ea.kind == Kind::Normal
                        && eb.kind == Kind::Normal
                        && (ea.exp - eb.exp).unsigned_abs() > 132;
                    let opposite = sticky && ea.neg != eb.neg;
                    if opposite {
                        let rm = mode();
                        let toward_zero = matches!(rm, RoundMode::TowardZero)
                            || (matches!(rm, RoundMode::Downward) && !r.neg)
                            || (matches!(rm, RoundMode::Upward) && r.neg);
                        let out = if toward_zero {
                            let truncated =
                                purelibc_core::math::fp128_narrow_f32_mode(r, false, rm);
                            let back = Fp128::from_f32(truncated);
                            let exact_f32 = r.kind == Kind::Normal
                                && back.kind == Kind::Normal
                                && back.neg == r.neg
                                && back.exp == r.exp
                                && back.mant == r.mant;
                            if exact_f32 {
                                purelibc_core::math::nextafterf(truncated, 0.0)
                            } else {
                                truncated
                            }
                        } else {
                            purelibc_core::math::fp128_narrow_f32_mode(r, false, rm)
                        };
                        // After-rounding: UF for delivered subnormal/zero.
                        // Before-rounding (AArch64): also UF at min_normal.
                        if out == 0.0 || out.is_subnormal() {
                            let _ = purelibc_core::math::fp_underflow_f32(out.is_sign_negative());
                            if out == 0.0 {
                                purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                            }
                        } else if !cfg!(target_arch = "x86_64")
                            && out.abs() == f32::MIN_POSITIVE
                        {
                            purelibc_core::math::raise_underflow_inexact_f32_no_errno(
                                out.is_sign_negative(),
                            );
                        }
                        return out;
                    }
                    return purelibc_core::math::fp128_narrow_f32_mode(
                        r,
                        sticky && ea.neg == eb.neg,
                        mode(),
                    );
                }
                let is_div = core::ptr::fn_addr_eq(op, purelibc_core::mathl::div as fn(_, _) -> _);
                let is_mul = core::ptr::fn_addr_eq(op, purelibc_core::mathl::mul as fn(_, _) -> _);
                if is_div && b.kind == Kind::Zero && a.kind == Kind::Normal {
                    purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                    let neg = a.neg ^ b.neg;
                    let _ = purelibc_core::math::fp_divbyzero_f32(neg);
                    return if neg {
                        f32::NEG_INFINITY
                    } else {
                        f32::INFINITY
                    };
                }
                let r = if is_mul {
                    purelibc_core::mathl::mul_mode(a, b, mode())
                } else {
                    op(a, b)
                };
                raise_if_invalid_nan(a, b, r);
                purelibc_core::math::fp128_narrow_f32_mode(r, false, mode())
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f64addf128(x: abi::Reg, y: abi::Reg) -> f64 {
            narrow_f64(x, y, purelibc_core::mathl::add)
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f64subf128(x: abi::Reg, y: abi::Reg) -> f64 {
            narrow_f64(x, y, purelibc_core::mathl::sub)
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f64mulf128(x: abi::Reg, y: abi::Reg) -> f64 {
            narrow_f64(x, y, purelibc_core::mathl::mul)
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f64divf128(x: abi::Reg, y: abi::Reg) -> f64 {
            narrow_f64(x, y, purelibc_core::mathl::div)
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f64fmaf128(x: abi::Reg, y: abi::Reg, z: abi::Reg) -> f64 {
            crate::ldbl::with_math_errno(|| {
                let a = decode_f128(abi::to_bits(x));
                let b = decode_f128(abi::to_bits(y));
                let c = decode_f128(abi::to_bits(z));
                purelibc_core::mathl::fma_narrow_f64(a, b, c, mode())
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f64sqrtf128(x: abi::Reg) -> f64 {
            crate::ldbl::with_math_errno(|| {
                let a = decode_f128(abi::to_bits(x));
                purelibc_core::math::fp128_narrow_f64_mode(
                    purelibc_core::mathl::sqrt(a),
                    false,
                    mode(),
                )
            })
        }

        /// IEC 60559 `f64x*f128` on aarch64: `_Float64x` ≡ binary128, same ABI.
        #[cfg(target_arch = "aarch64")]
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f64xaddf128(x: abi::Reg, y: abi::Reg) -> abi::Reg {
            crate::ldbl::with_math_errno(|| {
                abi::from_bits(purelibc_core::mathl::add_binary128(
                    decode_f128(abi::to_bits(x)),
                    decode_f128(abi::to_bits(y)),
                    mode(),
                ))
            })
        }

        #[cfg(target_arch = "aarch64")]
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f64xsubf128(x: abi::Reg, y: abi::Reg) -> abi::Reg {
            crate::ldbl::with_math_errno(|| {
                abi::from_bits(purelibc_core::mathl::sub_binary128(
                    decode_f128(abi::to_bits(x)),
                    decode_f128(abi::to_bits(y)),
                    mode(),
                ))
            })
        }

        #[cfg(target_arch = "aarch64")]
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f64xmulf128(x: abi::Reg, y: abi::Reg) -> abi::Reg {
            crate::ldbl::with_math_errno(|| {
                abi::from_bits(purelibc_core::mathl::mul_binary128(
                    decode_f128(abi::to_bits(x)),
                    decode_f128(abi::to_bits(y)),
                    mode(),
                ))
            })
        }

        #[cfg(target_arch = "aarch64")]
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f64xdivf128(x: abi::Reg, y: abi::Reg) -> abi::Reg {
            crate::ldbl::with_math_errno(|| {
                abi::from_bits(purelibc_core::mathl::div_binary128(
                    decode_f128(abi::to_bits(x)),
                    decode_f128(abi::to_bits(y)),
                    mode(),
                ))
            })
        }

        #[cfg(target_arch = "aarch64")]
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f64xfmaf128(x: abi::Reg, y: abi::Reg, z: abi::Reg) -> abi::Reg {
            crate::ldbl::with_math_errno(|| {
                let bits = purelibc_core::mathl::fma_binary128(
                    decode_f128(abi::to_bits(x)),
                    decode_f128(abi::to_bits(y)),
                    decode_f128(abi::to_bits(z)),
                    mode(),
                );
                abi::from_bits(bits)
            })
        }

        #[cfg(target_arch = "aarch64")]
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f64xsqrtf128(x: abi::Reg) -> abi::Reg {
            crate::ldbl::with_math_errno(|| {
                let bits =
                    purelibc_core::mathl::sqrt_binary128(decode_f128(abi::to_bits(x)), mode());
                abi::from_bits(bits)
            })
        }

        // x86_64: `_Float64x` is 80-bit x87 (`st(0)`). Helpers write a 10-byte
        // image; asm trampolines below load it with `fldt`. Args stay in XMM.
        //
        // Round **once** into x87 — never via binary128 then a second narrow
        // (double rounding breaks halfway cases such as `1 + 0x1.0000000000001p-64`).
        #[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
        #[inline]
        fn f128_ops_to_x87(v: Fp128) -> purelibc_core::ldbl::LongDouble {
            v.to_ldbl_mode(mode(), true)
        }

        // Helpers are called only from the asm trampolines below; `__m128i`
        // args match the SysV XMM ABI used by those trampolines.
        #[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
        #[allow(improper_ctypes_definitions)]
        unsafe extern "C" fn purelibc_f64xaddf128_x87(
            out: *mut [u8; 10],
            x: abi::Reg,
            y: abi::Reg,
        ) {
            crate::ldbl::with_math_errno(|| {
                let r = purelibc_core::mathl::add_to_ldbl(
                    decode_f128(abi::to_bits(x)),
                    decode_f128(abi::to_bits(y)),
                    mode(),
                );
                // SAFETY: trampoline passes a writable 10-byte slot.
                unsafe {
                    out.write(purelibc_core::ldbl::to_x87_bytes(r));
                }
            });
        }

        #[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
        #[allow(improper_ctypes_definitions)]
        unsafe extern "C" fn purelibc_f64xsubf128_x87(
            out: *mut [u8; 10],
            x: abi::Reg,
            y: abi::Reg,
        ) {
            crate::ldbl::with_math_errno(|| {
                let r = purelibc_core::mathl::sub_to_ldbl(
                    decode_f128(abi::to_bits(x)),
                    decode_f128(abi::to_bits(y)),
                    mode(),
                );
                // SAFETY: trampoline passes a writable 10-byte slot.
                unsafe {
                    out.write(purelibc_core::ldbl::to_x87_bytes(r));
                }
            });
        }

        #[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
        #[allow(improper_ctypes_definitions)]
        unsafe extern "C" fn purelibc_f64xmulf128_x87(
            out: *mut [u8; 10],
            x: abi::Reg,
            y: abi::Reg,
        ) {
            crate::ldbl::with_math_errno(|| {
                let r = purelibc_core::mathl::mul_to_ldbl(
                    decode_f128(abi::to_bits(x)),
                    decode_f128(abi::to_bits(y)),
                    mode(),
                );
                // SAFETY: trampoline passes a writable 10-byte slot.
                unsafe {
                    out.write(purelibc_core::ldbl::to_x87_bytes(r));
                }
            });
        }

        #[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
        #[allow(improper_ctypes_definitions)]
        unsafe extern "C" fn purelibc_f64xdivf128_x87(
            out: *mut [u8; 10],
            x: abi::Reg,
            y: abi::Reg,
        ) {
            crate::ldbl::with_math_errno(|| {
                let r = purelibc_core::mathl::div_to_ldbl(
                    decode_f128(abi::to_bits(x)),
                    decode_f128(abi::to_bits(y)),
                    mode(),
                );
                // SAFETY: trampoline passes a writable 10-byte slot.
                unsafe {
                    out.write(purelibc_core::ldbl::to_x87_bytes(r));
                }
            });
        }

        #[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
        #[allow(improper_ctypes_definitions)]
        unsafe extern "C" fn purelibc_f64xfmaf128_x87(
            out: *mut [u8; 10],
            x: abi::Reg,
            y: abi::Reg,
            z: abi::Reg,
        ) {
            crate::ldbl::with_math_errno(|| {
                let r = purelibc_core::mathl::fma_to_ldbl(
                    decode_f128(abi::to_bits(x)),
                    decode_f128(abi::to_bits(y)),
                    decode_f128(abi::to_bits(z)),
                    mode(),
                );
                // SAFETY: trampoline passes a writable 10-byte slot.
                unsafe {
                    out.write(purelibc_core::ldbl::to_x87_bytes(r));
                }
            });
        }

        #[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
        #[allow(improper_ctypes_definitions)]
        unsafe extern "C" fn purelibc_f64xsqrtf128_x87(out: *mut [u8; 10], x: abi::Reg) {
            crate::ldbl::with_math_errno(|| {
                let r = purelibc_core::mathl::sqrt(decode_f128(abi::to_bits(x)));
                // SAFETY: trampoline passes a writable 10-byte slot.
                unsafe {
                    out.write(purelibc_core::ldbl::to_x87_bytes(f128_ops_to_x87(r)));
                }
            });
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f32addf128(x: abi::Reg, y: abi::Reg) -> f32 {
            narrow_f32(x, y, purelibc_core::mathl::add)
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f32subf128(x: abi::Reg, y: abi::Reg) -> f32 {
            narrow_f32(x, y, purelibc_core::mathl::sub)
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f32mulf128(x: abi::Reg, y: abi::Reg) -> f32 {
            narrow_f32(x, y, purelibc_core::mathl::mul)
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f32divf128(x: abi::Reg, y: abi::Reg) -> f32 {
            narrow_f32(x, y, purelibc_core::mathl::div)
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f32fmaf128(x: abi::Reg, y: abi::Reg, z: abi::Reg) -> f32 {
            crate::ldbl::with_math_errno(|| {
                let a = decode_f128(abi::to_bits(x));
                let b = decode_f128(abi::to_bits(y));
                let c = decode_f128(abi::to_bits(z));
                purelibc_core::mathl::fma_narrow_f32(a, b, c, mode())
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn f32sqrtf128(x: abi::Reg) -> f32 {
            crate::ldbl::with_math_errno(|| {
                let a = decode_f128(abi::to_bits(x));
                purelibc_core::math::fp128_narrow_f32_mode(
                    purelibc_core::mathl::sqrt(a),
                    false,
                    mode(),
                )
            })
        }

        // Jump stubs (not `.set`): the targets live in this CGU, and aarch64
        // `long double` narrowing names must be linker-visible from C.
        #[cfg(all(feature = "export-symbols", target_arch = "aarch64"))]
        core::arch::global_asm!(
            ".text",
            ".globl daddl",
            ".type daddl,%function",
            "daddl:",
            "b f64addf128",
            ".globl dsubl",
            ".type dsubl,%function",
            "dsubl:",
            "b f64subf128",
            ".globl dmull",
            ".type dmull,%function",
            "dmull:",
            "b f64mulf128",
            ".globl ddivl",
            ".type ddivl,%function",
            "ddivl:",
            "b f64divf128",
            ".globl dfmal",
            ".type dfmal,%function",
            "dfmal:",
            "b f64fmaf128",
            ".globl dsqrtl",
            ".type dsqrtl,%function",
            "dsqrtl:",
            "b f64sqrtf128",
            ".globl faddl",
            ".type faddl,%function",
            "faddl:",
            "b f32addf128",
            ".globl fsubl",
            ".type fsubl,%function",
            "fsubl:",
            "b f32subf128",
            ".globl fmull",
            ".type fmull,%function",
            "fmull:",
            "b f32mulf128",
            ".globl fdivl",
            ".type fdivl,%function",
            "fdivl:",
            "b f32divf128",
            ".globl ffmal",
            ".type ffmal,%function",
            "ffmal:",
            "b f32fmaf128",
            ".globl fsqrtl",
            ".type fsqrtl,%function",
            "fsqrtl:",
            "b f32sqrtf128",
            ".globl f32xaddf128",
            ".type f32xaddf128,%function",
            "f32xaddf128:",
            "b f64addf128",
            ".globl f32xsubf128",
            ".type f32xsubf128,%function",
            "f32xsubf128:",
            "b f64subf128",
            ".globl f32xmulf128",
            ".type f32xmulf128,%function",
            "f32xmulf128:",
            "b f64mulf128",
            ".globl f32xdivf128",
            ".type f32xdivf128,%function",
            "f32xdivf128:",
            "b f64divf128",
            ".globl f32xfmaf128",
            ".type f32xfmaf128,%function",
            "f32xfmaf128:",
            "b f64fmaf128",
            ".globl f32xsqrtf128",
            ".type f32xsqrtf128,%function",
            "f32xsqrtf128:",
            "b f64sqrtf128",
            // `_Float64x` ≡ binary128 on aarch64: same-type ops and narrowing
            // from `_Float64x` reuse the `_Float128` bodies.
            ".globl f64xadd",
            ".type f64xadd,%function",
            "f64xadd:",
            "b f64xaddf128",
            ".globl f64xsub",
            ".type f64xsub,%function",
            "f64xsub:",
            "b f64xsubf128",
            ".globl f64xmul",
            ".type f64xmul,%function",
            "f64xmul:",
            "b f64xmulf128",
            ".globl f64xdiv",
            ".type f64xdiv,%function",
            "f64xdiv:",
            "b f64xdivf128",
            ".globl f64xfma",
            ".type f64xfma,%function",
            "f64xfma:",
            "b f64xfmaf128",
            ".globl f64xsqrt",
            ".type f64xsqrt,%function",
            "f64xsqrt:",
            "b f64xsqrtf128",
            ".globl f64addf64x",
            ".type f64addf64x,%function",
            "f64addf64x:",
            "b f64addf128",
            ".globl f64subf64x",
            ".type f64subf64x,%function",
            "f64subf64x:",
            "b f64subf128",
            ".globl f64mulf64x",
            ".type f64mulf64x,%function",
            "f64mulf64x:",
            "b f64mulf128",
            ".globl f64divf64x",
            ".type f64divf64x,%function",
            "f64divf64x:",
            "b f64divf128",
            ".globl f64fmaf64x",
            ".type f64fmaf64x,%function",
            "f64fmaf64x:",
            "b f64fmaf128",
            ".globl f64sqrtf64x",
            ".type f64sqrtf64x,%function",
            "f64sqrtf64x:",
            "b f64sqrtf128",
            ".globl f32addf64x",
            ".type f32addf64x,%function",
            "f32addf64x:",
            "b f32addf128",
            ".globl f32subf64x",
            ".type f32subf64x,%function",
            "f32subf64x:",
            "b f32subf128",
            ".globl f32mulf64x",
            ".type f32mulf64x,%function",
            "f32mulf64x:",
            "b f32mulf128",
            ".globl f32divf64x",
            ".type f32divf64x,%function",
            "f32divf64x:",
            "b f32divf128",
            ".globl f32fmaf64x",
            ".type f32fmaf64x,%function",
            "f32fmaf64x:",
            "b f32fmaf128",
            ".globl f32sqrtf64x",
            ".type f32sqrtf64x,%function",
            "f32sqrtf64x:",
            "b f32sqrtf128",
            ".globl f32xaddf64x",
            ".type f32xaddf64x,%function",
            "f32xaddf64x:",
            "b f64addf128",
            ".globl f32xsubf64x",
            ".type f32xsubf64x,%function",
            "f32xsubf64x:",
            "b f64subf128",
            ".globl f32xmulf64x",
            ".type f32xmulf64x,%function",
            "f32xmulf64x:",
            "b f64mulf128",
            ".globl f32xdivf64x",
            ".type f32xdivf64x,%function",
            "f32xdivf64x:",
            "b f64divf128",
            ".globl f32xfmaf64x",
            ".type f32xfmaf64x,%function",
            "f32xfmaf64x:",
            "b f64fmaf128",
            ".globl f32xsqrtf64x",
            ".type f32xsqrtf64x,%function",
            "f32xsqrtf64x:",
            "b f64sqrtf128",
        );

        #[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
        core::arch::global_asm!(
            ".text",
            ".globl f32xaddf128",
            ".type f32xaddf128,@function",
            "f32xaddf128:",
            "jmp f64addf128",
            ".globl f32xsubf128",
            ".type f32xsubf128,@function",
            "f32xsubf128:",
            "jmp f64subf128",
            ".globl f32xmulf128",
            ".type f32xmulf128,@function",
            "f32xmulf128:",
            "jmp f64mulf128",
            ".globl f32xdivf128",
            ".type f32xdivf128,@function",
            "f32xdivf128:",
            "jmp f64divf128",
            ".globl f32xfmaf128",
            ".type f32xfmaf128,@function",
            "f32xfmaf128:",
            "jmp f64fmaf128",
            ".globl f32xsqrtf128",
            ".type f32xsqrtf128,@function",
            "f32xsqrtf128:",
            "jmp f64sqrtf128",
            // `_Float64x` result in `st(0)`; `_Float128` args in `xmm0`/`xmm1`/`xmm2`.
            // Frame is 32 bytes so `rsp % 16 == 8` before the nested `call` (SysV).
            ".globl f64xaddf128",
            ".type f64xaddf128,@function",
            "f64xaddf128:",
            "sub rsp, 32",
            "lea rdi, [rsp]",
            "call {f64xadd}",
            "fld tbyte ptr [rsp]",
            "add rsp, 32",
            "ret",
            ".globl f64xsubf128",
            ".type f64xsubf128,@function",
            "f64xsubf128:",
            "sub rsp, 32",
            "lea rdi, [rsp]",
            "call {f64xsub}",
            "fld tbyte ptr [rsp]",
            "add rsp, 32",
            "ret",
            ".globl f64xmulf128",
            ".type f64xmulf128,@function",
            "f64xmulf128:",
            "sub rsp, 32",
            "lea rdi, [rsp]",
            "call {f64xmul}",
            "fld tbyte ptr [rsp]",
            "add rsp, 32",
            "ret",
            ".globl f64xdivf128",
            ".type f64xdivf128,@function",
            "f64xdivf128:",
            "sub rsp, 32",
            "lea rdi, [rsp]",
            "call {f64xdiv}",
            "fld tbyte ptr [rsp]",
            "add rsp, 32",
            "ret",
            ".globl f64xfmaf128",
            ".type f64xfmaf128,@function",
            "f64xfmaf128:",
            "sub rsp, 32",
            "lea rdi, [rsp]",
            "call {f64xfma}",
            "fld tbyte ptr [rsp]",
            "add rsp, 32",
            "ret",
            ".globl f64xsqrtf128",
            ".type f64xsqrtf128,@function",
            "f64xsqrtf128:",
            "sub rsp, 32",
            "lea rdi, [rsp]",
            "call {f64xsqrt}",
            "fld tbyte ptr [rsp]",
            "add rsp, 32",
            "ret",
            f64xadd = sym purelibc_f64xaddf128_x87,
            f64xsub = sym purelibc_f64xsubf128_x87,
            f64xmul = sym purelibc_f64xmulf128_x87,
            f64xdiv = sym purelibc_f64xdivf128_x87,
            f64xfma = sym purelibc_f64xfmaf128_x87,
            f64xsqrt = sym purelibc_f64xsqrtf128_x87,
        );
    }

    #[cfg(target_arch = "x86_64")]
    mod xmm {
        use core::ffi::{c_char, c_int, c_long, c_longlong};

        use super::{abi, binary, decode_f128, load_f128, mode, unary};

        macro_rules! export_unary {
            ($($name:ident => $func:path),* $(,)?) => {$(
                #[allow(improper_ctypes_definitions)]
                #[unsafe(no_mangle)]
                pub extern "C" fn $name(x: abi::Reg) -> abi::Reg {
                    abi::from_bits(unary(abi::to_bits(x), $func))
                }
            )*};
        }

        macro_rules! export_binary {
            ($($name:ident => $func:path),* $(,)?) => {$(
                #[allow(improper_ctypes_definitions)]
                #[unsafe(no_mangle)]
                pub extern "C" fn $name(x: abi::Reg, y: abi::Reg) -> abi::Reg {
                    abi::from_bits(binary(abi::to_bits(x), abi::to_bits(y), $func))
                }
            )*};
        }

        export_unary! {
            acosf128 => purelibc_core::mathl::acos,
            acoshf128 => purelibc_core::mathl::acosh,
            asinf128 => purelibc_core::mathl::asin,
            asinhf128 => purelibc_core::mathl::asinh,
            atanf128 => purelibc_core::mathl::atan,
            atanhf128 => purelibc_core::mathl::atanh,
            cosf128 => purelibc_core::mathl::cos,
            coshf128 => purelibc_core::mathl::cosh,
            sinf128 => purelibc_core::mathl::sin,
            sinhf128 => purelibc_core::mathl::sinh,
            tanf128 => purelibc_core::mathl::tan,
            tanhf128 => purelibc_core::mathl::tanh,
            expf128 => purelibc_core::mathl::exp,
            exp2f128 => purelibc_core::mathl::exp2,
            exp10f128 => purelibc_core::mathl::exp10,
            expm1f128 => purelibc_core::mathl::expm1,
            logf128 => purelibc_core::mathl::log,
            log1pf128 => purelibc_core::mathl::log1p,
            log2f128 => purelibc_core::mathl::log2,
            log10f128 => purelibc_core::mathl::log10,
            logbf128 => purelibc_core::mathl::logb,
            cbrtf128 => purelibc_core::mathl::cbrt,
            ceilf128 => purelibc_core::mathl::ceil,
            floorf128 => purelibc_core::mathl::floor,
            truncf128 => purelibc_core::mathl::trunc,
            roundf128 => purelibc_core::mathl::round_away,
            erff128 => purelibc_core::mathl::erf,
            erfcf128 => purelibc_core::mathl::erfc,
            tgammaf128 => purelibc_core::mathl::tgamma,
            j0f128 => purelibc_core::mathl::j0,
            j1f128 => purelibc_core::mathl::j1,
            y0f128 => purelibc_core::mathl::y0,
            y1f128 => purelibc_core::mathl::y1,
        }

        export_binary! {
            atan2f128 => purelibc_core::mathl::atan2,
            powf128 => purelibc_core::mathl::pow,
            hypotf128 => purelibc_core::mathl::hypot,
            fmodf128 => purelibc_core::mathl::fmod,
            fdimf128 => purelibc_core::mathl::fdim,
            remainderf128 => purelibc_core::mathl::remainder,
        }

        /// `_Float128` Bessel of the first kind, order `n`.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn jnf128(n: c_int, x: abi::Reg) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                abi::from_bits(
                    purelibc_core::mathl::jn(n, x).to_binary128_mode(mode(), true),
                )
            })
        }

        /// `_Float128` Bessel of the second kind, order `n`.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn ynf128(n: c_int, x: abi::Reg) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                abi::from_bits(
                    purelibc_core::mathl::yn(n, x).to_binary128_mode(mode(), true),
                )
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn sqrtf128(x: abi::Reg) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                abi::from_bits(purelibc_core::mathl::sqrt_binary128(x, mode()))
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn fmaf128(x: abi::Reg, y: abi::Reg, z: abi::Reg) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                let bits = purelibc_core::mathl::fma_binary128(
                    x,
                    decode_f128(abi::to_bits(y)),
                    decode_f128(abi::to_bits(z)),
                    mode(),
                );
                abi::from_bits(bits)
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn rintf128(x: abi::Reg) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                let y = purelibc_core::mathl::rint(x, mode(), true);
                abi::from_bits(y.to_binary128(mode()))
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn nearbyintf128(x: abi::Reg) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                let y = purelibc_core::mathl::rint(x, mode(), false);
                abi::from_bits(y.to_binary128(mode()))
            })
        }

        /// Quiet NaN for `_Float128` (`nanf128`), honoring the optional tag payload.
        ///
        /// # Safety
        ///
        /// `tagp` must be null or point to a NUL-terminated tag string.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn nanf128(tagp: *const c_char) -> abi::Reg {
            let tag = if tagp.is_null() {
                None
            } else {
                // SAFETY: caller guarantees a NUL-terminated C string.
                Some(unsafe { core::ffi::CStr::from_ptr(tagp) }.to_bytes())
            };
            let bits = purelibc_core::ldbl::to_raw_u128(
                purelibc_core::mathl::ldbl_nan_from_bytes(tag),
            );
            abi::from_bits(bits)
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn lgammaf128(x: abi::Reg) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                let (v, s) = purelibc_core::mathl::lgamma_r(x);
                // SAFETY: `signgam` is the POSIX global `lgamma` / `lgammal` updates.
                unsafe { crate::ldbl::signgam = s };
                abi::from_bits(v.to_binary128(mode()))
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn copysignf128(x: abi::Reg, y: abi::Reg) -> abi::Reg {
            abi::from_bits(purelibc_core::math::copysignl_f128_bits(
                abi::to_bits(x),
                abi::to_bits(y),
            ))
        }

        macro_rules! export_f128_maxmin {
            ($($name:ident => $bits_fn:path),* $(,)?) => {$(
                #[allow(improper_ctypes_definitions)]
                #[unsafe(no_mangle)]
                pub extern "C" fn $name(x: abi::Reg, y: abi::Reg) -> abi::Reg {
                    crate::ldbl::with_math_errno(|| {
                        abi::from_bits($bits_fn(abi::to_bits(x), abi::to_bits(y)))
                    })
                }
            )*};
        }
        export_f128_maxmin! {
            fmaxf128 => purelibc_core::mathl::fmax_bits,
            fminf128 => purelibc_core::mathl::fmin_bits,
            fmaximumf128 => purelibc_core::mathl::fmaximum_bits,
            fminimumf128 => purelibc_core::mathl::fminimum_bits,
            fmaximum_numf128 => purelibc_core::mathl::fmaximum_num_bits,
            fminimum_numf128 => purelibc_core::mathl::fminimum_num_bits,
            fmaximum_magf128 => purelibc_core::mathl::fmaximum_mag_bits,
            fminimum_magf128 => purelibc_core::mathl::fminimum_mag_bits,
            fmaximum_mag_numf128 => purelibc_core::mathl::fmaximum_mag_num_bits,
            fminimum_mag_numf128 => purelibc_core::mathl::fminimum_mag_num_bits,
            fmaxmagf128 => purelibc_core::mathl::fmaxmag_bits,
            fminmagf128 => purelibc_core::mathl::fminmag_bits,
        }

        /// Canonicalize a binary128 `_Float128` (`canonicalizef128`).
        ///
        /// # Safety
        ///
        /// `cx` and `x` must each be null or point to a readable/writable 16-byte
        /// `_Float128`. Null returns `1`.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn canonicalizef128(cx: *mut u128, x: *const u128) -> c_int {
            if cx.is_null() || x.is_null() {
                return 1;
            }
            // SAFETY: both pointers are non-null; caller covers lifetime and size.
            let bits = unsafe { x.read_unaligned() };
            let mut out = 0u128;
            let status = crate::ldbl::with_math_errno(|| {
                purelibc_core::mathl::canonicalize_bits(&mut out, bits)
            });
            // SAFETY: `cx` is writable for 16 bytes.
            unsafe { cx.write_unaligned(out) };
            status
        }

        // On aarch64 these are asm aliases of `*l`. On x86_64, `_Float128` is a
        // distinct binary128 XMM ABI and must be exported here.
        #[cfg(target_arch = "x86_64")]
        /// NaN payload of a binary128 `_Float128` (`getpayloadf128`).
        ///
        /// # Safety
        ///
        /// `x` must be null or point to a readable 16-byte `_Float128`.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn getpayloadf128(x: *const u128) -> abi::Reg {
            if x.is_null() {
                return abi::from_bits(purelibc_core::mathl::getpayload_bits(0));
            }
            // SAFETY: non-null; caller covers the 16-byte image.
            let bits = unsafe { x.read_unaligned() };
            abi::from_bits(purelibc_core::mathl::getpayload_bits(bits))
        }

        #[cfg(target_arch = "x86_64")]
        /// Install a quiet-NaN payload (`setpayloadf128`).
        ///
        /// # Safety
        ///
        /// `x` must be null or writable for 16 bytes.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn setpayloadf128(x: *mut u128, payload: abi::Reg) -> c_int {
            if x.is_null() {
                return 1;
            }
            let mut out = 0u128;
            let status =
                purelibc_core::mathl::setpayload_bits(&mut out, abi::to_bits(payload));
            // SAFETY: `x` is writable for 16 bytes.
            unsafe { x.write_unaligned(out) };
            status
        }

        #[cfg(target_arch = "x86_64")]
        /// Install a signaling-NaN payload (`setpayloadsigf128`).
        ///
        /// # Safety
        ///
        /// `x` must be null or writable for 16 bytes.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn setpayloadsigf128(x: *mut u128, payload: abi::Reg) -> c_int {
            if x.is_null() {
                return 1;
            }
            let mut out = 0u128;
            let status =
                purelibc_core::mathl::setpayloadsig_bits(&mut out, abi::to_bits(payload));
            // SAFETY: `x` is writable for 16 bytes.
            unsafe { x.write_unaligned(out) };
            status
        }

        #[cfg(target_arch = "x86_64")]
        /// Total order of two binary128 `_Float128` values (`totalorderf128`).
        ///
        /// # Safety
        ///
        /// `x` and `y` must each be null or point to a readable 16-byte value.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn totalorderf128(x: *const u128, y: *const u128) -> c_int {
            if x.is_null() || y.is_null() {
                return 0;
            }
            // SAFETY: both non-null; caller covers the images.
            let (a, b) = unsafe { (x.read_unaligned(), y.read_unaligned()) };
            i32::from(purelibc_core::mathl::totalorder_bits(a, b))
        }

        #[cfg(target_arch = "x86_64")]
        /// Magnitude total order (`totalordermagf128`).
        ///
        /// # Safety
        ///
        /// `x` and `y` must each be null or point to a readable 16-byte value.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn totalordermagf128(x: *const u128, y: *const u128) -> c_int {
            if x.is_null() || y.is_null() {
                return 0;
            }
            // SAFETY: both non-null; caller covers the images.
            let (a, b) = unsafe { (x.read_unaligned(), y.read_unaligned()) };
            i32::from(purelibc_core::mathl::totalordermag_bits(a, b))
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn scalblnf128(x: abi::Reg, n: c_long) -> abi::Reg {
            let clamped = n.clamp(i64::from(c_int::MIN), i64::from(c_int::MAX)) as c_int;
            load_f128(abi::to_bits(x), |x| {
                abi::from_bits(
                    purelibc_core::mathl::scalbn(x, clamped).to_binary128(mode()),
                )
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn lrintf128(x: abi::Reg) -> c_long {
            load_f128(abi::to_bits(x), |x| {
                purelibc_core::mathl::fp_to_i64(x, Some(mode())) as c_long
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn llrintf128(x: abi::Reg) -> c_longlong {
            load_f128(abi::to_bits(x), |x| {
                purelibc_core::mathl::fp_to_i64(x, Some(mode())) as c_longlong
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn lroundf128(x: abi::Reg) -> c_long {
            load_f128(abi::to_bits(x), |x| {
                purelibc_core::mathl::fp_to_i64(x, None) as c_long
            })
        }

        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn llroundf128(x: abi::Reg) -> c_longlong {
            load_f128(abi::to_bits(x), |x| {
                purelibc_core::mathl::fp_to_i64(x, None) as c_longlong
            })
        }

        /// # Safety
        /// `exp` must be null or writable for a `c_int`.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn frexpf128(x: abi::Reg, exp: *mut c_int) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                let (mant, e) = purelibc_core::mathl::frexp(x);
                if !exp.is_null() {
                    // SAFETY: `exp` is non-null and writable per the caller contract.
                    unsafe { *exp = e };
                }
                abi::from_bits(mant.to_binary128(mode()))
            })
        }

        /// # Safety
        /// `iptr` must be null or writable for 16 bytes.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn modff128(x: abi::Reg, iptr: *mut u128) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                let (frac, int_part) = purelibc_core::mathl::modf(x);
                if !iptr.is_null() {
                    // SAFETY: `iptr` is non-null and writable for 16 bytes per the caller contract.
                    unsafe { iptr.write_unaligned(int_part.to_binary128(mode())) };
                }
                abi::from_bits(frac.to_binary128(mode()))
            })
        }

        /// # Safety
        /// `quo` must be null or writable for a `c_int`.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn remquof128(x: abi::Reg, y: abi::Reg, quo: *mut c_int) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                let (r, q) = purelibc_core::mathl::remquo(x, decode_f128(abi::to_bits(y)));
                if !quo.is_null() {
                    // SAFETY: `quo` is non-null and writable per the caller contract.
                    unsafe { *quo = q };
                }
                abi::from_bits(r.to_binary128(mode()))
            })
        }

        /// # Safety
        /// `sinp` and `cosp` must each be null or writable for 16 bytes.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn sincosf128(x: abi::Reg, sinp: *mut u128, cosp: *mut u128) {
            load_f128(abi::to_bits(x), |x| {
                let (s, c) = purelibc_core::mathl::sincos(x);
                let round = mode();
                if !sinp.is_null() {
                    // SAFETY: `sinp` is non-null and writable for 16 bytes per the caller contract.
                    unsafe { sinp.write_unaligned(s.to_binary128(round)) };
                }
                if !cosp.is_null() {
                    // SAFETY: `cosp` is non-null and writable for 16 bytes per the caller contract.
                    unsafe { cosp.write_unaligned(c.to_binary128(round)) };
                }
            });
        }

        /// # Safety
        /// `signp` must be null or writable for a `c_int`.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn lgammaf128_r(x: abi::Reg, signp: *mut c_int) -> abi::Reg {
            load_f128(abi::to_bits(x), |x| {
                let (v, s) = purelibc_core::mathl::lgamma_r(x);
                if !signp.is_null() {
                    // SAFETY: `signp` is non-null and writable per the caller contract.
                    unsafe { *signp = s };
                }
                abi::from_bits(v.to_binary128(mode()))
            })
        }

        macro_rules! finite_alias {
            ($($alias:literal => $target:literal),* $(,)?) => {
                core::arch::global_asm!(
                    $(
                        concat!(".globl ", $alias),
                        concat!(".set ", $alias, ", ", $target),
                    )*
                );
            };
        }

        finite_alias! {
            "__acosf128_finite" => "acosf128",
            "__acoshf128_finite" => "acoshf128",
            "__asinf128_finite" => "asinf128",
            "__atan2f128_finite" => "atan2f128",
            "__atanhf128_finite" => "atanhf128",
            "__coshf128_finite" => "coshf128",
            "__exp10f128_finite" => "exp10f128",
            "__exp2f128_finite" => "exp2f128",
            "__expf128_finite" => "expf128",
            "__fmodf128_finite" => "fmodf128",
            "__hypotf128_finite" => "hypotf128",
            "__log10f128_finite" => "log10f128",
            "__log2f128_finite" => "log2f128",
            "__logf128_finite" => "logf128",
            "__powf128_finite" => "powf128",
            "__remainderf128_finite" => "remainderf128",
            "__sinhf128_finite" => "sinhf128",
            "__sqrtf128_finite" => "sqrtf128",
            "__lgammaf128_r_finite" => "lgammaf128_r",
            "__gammaf128_r_finite" => "lgammaf128_r",
            "__j0f128_finite" => "j0f128",
            "__j1f128_finite" => "j1f128",
            "__jnf128_finite" => "jnf128",
            "__y0f128_finite" => "y0f128",
            "__y1f128_finite" => "y1f128",
            "__ynf128_finite" => "ynf128",
        }

        /// `_Complex _Float128` as two IEEE binary128 limbs (SysV: MEMORY / sret).
        #[repr(C, align(16))]
        pub struct ComplexF128 {
            pub re: u128,
            pub im: u128,
        }

        /// Bit-level conjugate: flip only the imaginary sign bit (preserve sNaN).
        #[unsafe(no_mangle)]
        pub extern "C" fn conjf128(z: ComplexF128) -> ComplexF128 {
            ComplexF128 {
                re: z.re,
                im: z.im ^ (1u128 << 127),
            }
        }

        /// Real part of `_Complex _Float128`.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn crealf128(z: ComplexF128) -> abi::Reg {
            abi::from_bits(z.re)
        }

        /// Imaginary part of `_Complex _Float128`.
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn cimagf128(z: ComplexF128) -> abi::Reg {
            abi::from_bits(z.im)
        }

        #[cfg(target_arch = "x86_64")]
        #[inline]
        fn load_c128(z: ComplexF128) -> purelibc_core::complex::C128 {
            purelibc_core::complex::C128::new(decode_f128(z.re), decode_f128(z.im))
        }

        #[cfg(target_arch = "x86_64")]
        #[inline]
        fn store_c128(z: purelibc_core::complex::C128) -> ComplexF128 {
            ComplexF128 {
                re: z.re.to_binary128_mode(mode(), true),
                im: z.im.to_binary128_mode(mode(), true),
            }
        }

        /// Complex → complex `_Float128` body (`cexpf128`, `clogf128`, …).
        #[cfg(target_arch = "x86_64")]
        #[inline]
        fn c128_unary(
            z: ComplexF128,
            f: fn(purelibc_core::complex::C128) -> purelibc_core::complex::C128,
        ) -> ComplexF128 {
            crate::ldbl::with_math_errno(|| store_c128(f(load_c128(z))))
        }

        /// Complex → real `_Float128` body (`cabsf128`, `cargf128`).
        #[cfg(target_arch = "x86_64")]
        #[inline]
        fn c128_to_real(
            z: ComplexF128,
            f: fn(purelibc_core::complex::C128) -> purelibc_core::mathl::Fp128,
        ) -> abi::Reg {
            crate::ldbl::with_math_errno(|| {
                abi::from_bits(f(load_c128(z)).to_binary128_mode(mode(), true))
            })
        }

        /// Complex log base 10 for `_Complex _Float128` (`clog10f128`).
        ///
        /// `log10(e) · clog(z)` — same scaling as `clog10l` / binary64 `clog10`.
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn clog10f128(z: ComplexF128) -> ComplexF128 {
            crate::ldbl::with_math_errno(|| {
                let ln = purelibc_core::complex::c128_log(load_c128(z));
                let re = purelibc_core::mathl::mul(ln.re, purelibc_core::mathl::C_LOG10E);
                let im = purelibc_core::mathl::mul(ln.im, purelibc_core::mathl::C_LOG10E);
                ComplexF128 {
                    re: re.to_binary128_mode(mode(), true),
                    im: im.to_binary128_mode(mode(), true),
                }
            })
        }

        // Real binary128 complex libm — must not alias binary64 `complex::*`.
        #[cfg(target_arch = "x86_64")]
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn cabsf128(z: ComplexF128) -> abi::Reg {
            c128_to_real(z, purelibc_core::complex::c128_abs)
        }
        #[cfg(target_arch = "x86_64")]
        #[allow(improper_ctypes_definitions)]
        #[unsafe(no_mangle)]
        pub extern "C" fn cargf128(z: ComplexF128) -> abi::Reg {
            c128_to_real(z, purelibc_core::complex::c128_arg)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn cprojf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_proj)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn cexpf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_exp)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn clogf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_log)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn csqrtf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_sqrt)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn csinf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_sin)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn ccosf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_cos)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn ctanf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_tan)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn csinhf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_sinh)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn ccoshf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_cosh)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn ctanhf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_tanh)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn casinf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_asin)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn cacosf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_acos)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn catanf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_atan)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn casinhf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_asinh)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn cacoshf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_acosh)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn catanhf128(z: ComplexF128) -> ComplexF128 {
            c128_unary(z, purelibc_core::complex::c128_atanh)
        }
        #[cfg(target_arch = "x86_64")]
        #[unsafe(no_mangle)]
        pub extern "C" fn cpowf128(x: ComplexF128, y: ComplexF128) -> ComplexF128 {
            crate::ldbl::with_math_errno(|| {
                store_c128(purelibc_core::complex::c128_pow(
                    load_c128(x),
                    load_c128(y),
                ))
            })
        }
    }
}
