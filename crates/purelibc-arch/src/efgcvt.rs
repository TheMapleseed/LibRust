//! C entry points of the legacy `ecvt` / `fcvt` / `gcvt` family and their
//! `long double` (`q`) forms. The conversions live in
//! [`purelibc_core::efgcvt`]; this module supplies the static result buffers,
//! the caller's rounding mode and numeric locale, and the `long double` ABI.

use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int};
use core::sync::atomic::{AtomicBool, Ordering};

use purelibc_core::efgcvt::{self, CvtFloat, CvtOutput};
use purelibc_core::errno::EINVAL;
use purelibc_core::ldbl::LongDouble;

use crate::fenv::current_round_mode;
use crate::numfmt::current_numeric_format;

/// Static result buffer of a non-reentrant conversion.
struct StaticBuf<const N: usize>(UnsafeCell<[u8; N]>);

// SAFETY: as in glibc, `ecvt`/`fcvt`/`qecvt`/`qfcvt` return a buffer shared by
// every caller and are documented MT-Unsafe (`race:ecvt`, `race:fcvt`); the
// cell is only reached through raw pointers handed to C.
unsafe impl<const N: usize> Sync for StaticBuf<N> {}

impl<const N: usize> StaticBuf<N> {
    const fn new() -> Self {
        Self(UnsafeCell::new([0; N]))
    }

    fn raw(&self) -> (*mut u8, usize) {
        (self.0.get().cast::<u8>(), N)
    }
}

/// The static buffers glibc keeps per floating type.
struct Buffers<const SMALL: usize, const BIG: usize> {
    /// `ECVT_BUFFER`.
    ecvt: StaticBuf<SMALL>,
    /// `FCVT_BUFFER`.
    fcvt: StaticBuf<SMALL>,
    /// The `FCVT_MAXDIG` buffer `fcvt` switches to, for good, once a result
    /// does not fit `fcvt` (glibc allocates it on first use).
    fcvt_big: StaticBuf<BIG>,
    /// Whether `fcvt_big` is in use.
    fcvt_big_used: AtomicBool,
}

impl<const SMALL: usize, const BIG: usize> Buffers<SMALL, BIG> {
    const fn new() -> Self {
        Self {
            ecvt: StaticBuf::new(),
            fcvt: StaticBuf::new(),
            fcvt_big: StaticBuf::new(),
            fcvt_big_used: AtomicBool::new(false),
        }
    }
}

static DOUBLE_BUFFERS: Buffers<{ <f64 as CvtFloat>::MAXDIG }, { <f64 as CvtFloat>::FCVT_MAXDIG }> =
    Buffers::new();
static LDBL_BUFFERS: Buffers<
    { <LongDouble as CvtFloat>::MAXDIG },
    { <LongDouble as CvtFloat>::FCVT_MAXDIG },
> = Buffers::new();

/// Stores the outputs the conversion produced through the caller's pointers.
///
/// # Safety
///
/// `decpt` and `sign` must each be null or writable.
unsafe fn store(out: &CvtOutput, decpt: *mut c_int, sign: *mut c_int) {
    if let Some(v) = out.sign
        && !sign.is_null()
    {
        // SAFETY: non-null and writable per the contract.
        unsafe { sign.write(v) };
    }
    if let Some(v) = out.decpt
        && !decpt.is_null()
    {
        // SAFETY: non-null and writable per the contract.
        unsafe { decpt.write(v) };
    }
}

/// Views the caller's `len`-byte buffer.
///
/// # Safety
///
/// `buf` must be non-null and writable for `len` bytes.
unsafe fn caller_buf<'a>(buf: *mut u8, len: usize) -> &'a mut [u8] {
    // SAFETY: per the contract; a slice cannot exceed `isize::MAX` bytes, and
    // no real buffer can either.
    unsafe { core::slice::from_raw_parts_mut(buf, len.min(isize::MAX as usize)) }
}

type Conv<T> = fn(
    T,
    c_int,
    &mut [u8],
    purelibc_core::math::RoundMode,
    purelibc_core::strtod::NumFormat<'static>,
) -> CvtOutput;

/// Shared body of `ecvt_r`/`fcvt_r`/`qecvt_r`/`qfcvt_r`.
///
/// # Safety
///
/// `buf` must be null or writable for `len` bytes; `decpt`/`sign` null or writable.
unsafe fn conv_r<T: CvtFloat>(
    conv: Conv<T>,
    value: T,
    ndigit: c_int,
    decpt: *mut c_int,
    sign: *mut c_int,
    buf: *mut c_char,
    len: usize,
) -> c_int {
    if buf.is_null() {
        crate::ldbl::set_calling_errno(EINVAL);
        return -1;
    }
    // SAFETY: `buf` is non-null and writable for `len` bytes per the contract.
    let dst = unsafe { caller_buf(buf.cast(), len) };
    let out = conv(
        value,
        ndigit,
        dst,
        current_round_mode(),
        current_numeric_format(),
    );
    // SAFETY: forwarded contract.
    unsafe { store(&out, decpt, sign) };
    out.status
}

/// Shared body of `ecvt`/`qecvt`.
///
/// # Safety
///
/// `decpt`/`sign` must be null or writable.
unsafe fn ecvt_static<T: CvtFloat, const S: usize, const B: usize>(
    bufs: &'static Buffers<S, B>,
    value: T,
    ndigit: c_int,
    decpt: *mut c_int,
    sign: *mut c_int,
) -> *mut c_char {
    let (ptr, len) = bufs.ecvt.raw();
    // SAFETY: the static buffer is writable for `len` bytes; the call is
    // MT-Unsafe by contract, as in glibc.
    let _ = unsafe {
        conv_r(
            efgcvt::ecvt_r::<T>,
            value,
            ndigit,
            decpt,
            sign,
            ptr.cast(),
            len,
        )
    };
    ptr.cast()
}

/// Shared body of `fcvt`/`qfcvt`.
///
/// # Safety
///
/// `decpt`/`sign` must be null or writable.
unsafe fn fcvt_static<T: CvtFloat, const S: usize, const B: usize>(
    bufs: &'static Buffers<S, B>,
    value: T,
    ndigit: c_int,
    decpt: *mut c_int,
    sign: *mut c_int,
) -> *mut c_char {
    if !bufs.fcvt_big_used.load(Ordering::Acquire) {
        let (ptr, len) = bufs.fcvt.raw();
        // SAFETY: the static buffer is writable for `len` bytes.
        if unsafe {
            conv_r(
                efgcvt::fcvt_r::<T>,
                value,
                ndigit,
                decpt,
                sign,
                ptr.cast(),
                len,
            )
        } != -1
        {
            return ptr.cast();
        }
        bufs.fcvt_big_used.store(true, Ordering::Release);
    }
    let (ptr, len) = bufs.fcvt_big.raw();
    // SAFETY: the static buffer is writable for `len` bytes.
    let _ = unsafe {
        conv_r(
            efgcvt::fcvt_r::<T>,
            value,
            ndigit,
            decpt,
            sign,
            ptr.cast(),
            len,
        )
    };
    ptr.cast()
}

/// Shared body of `gcvt`/`qgcvt`: `sprintf (buf, "%.*g", ...)`.
///
/// # Safety
///
/// `buf` must be null or large enough for the formatted value and its NUL.
unsafe fn gcvt_into<T: CvtFloat>(value: T, ndigit: c_int, buf: *mut c_char) -> *mut c_char {
    if buf.is_null() {
        return buf;
    }
    let nf = current_numeric_format();
    let needed = efgcvt::gcvt(value, ndigit, &mut [], nf);
    // SAFETY: the caller sized `buf` for the result, which is `needed` bytes
    // plus the NUL, as `sprintf` requires.
    let dst = unsafe { caller_buf(buf.cast(), needed + 1) };
    let _ = efgcvt::gcvt(value, ndigit, dst, nf);
    buf
}

/// Converts `value` to `ndigit` significant digits (`ecvt(3)`), returning a
/// static buffer and storing the decimal point position and sign.
///
/// # Safety
///
/// `decpt` and `sign` must be writable. The result is overwritten by the next call.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ecvt(
    value: f64,
    ndigit: c_int,
    decpt: *mut c_int,
    sign: *mut c_int,
) -> *mut c_char {
    // SAFETY: forwarded contract.
    unsafe { ecvt_static(&DOUBLE_BUFFERS, value, ndigit, decpt, sign) }
}

/// Converts `value` with `ndigit` digits after the decimal point (`fcvt(3)`),
/// returning a static buffer and storing the decimal point position and sign.
///
/// # Safety
///
/// `decpt` and `sign` must be writable. The result is overwritten by the next call.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fcvt(
    value: f64,
    ndigit: c_int,
    decpt: *mut c_int,
    sign: *mut c_int,
) -> *mut c_char {
    // SAFETY: forwarded contract.
    unsafe { fcvt_static(&DOUBLE_BUFFERS, value, ndigit, decpt, sign) }
}

/// Formats `value` like `%.*g` with `ndigit` significant digits into `buf` (`gcvt(3)`).
///
/// # Safety
///
/// `buf` must be large enough for the result and its terminating NUL.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gcvt(value: f64, ndigit: c_int, buf: *mut c_char) -> *mut c_char {
    // SAFETY: forwarded contract.
    unsafe { gcvt_into(value, ndigit, buf) }
}

/// Reentrant [`ecvt`] into the caller's `len`-byte `buf`; 0 on success, -1 if
/// it does not fit (`ecvt_r(3)`).
///
/// # Safety
///
/// `buf` must be writable for `len` bytes; `decpt` and `sign` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ecvt_r(
    value: f64,
    ndigit: c_int,
    decpt: *mut c_int,
    sign: *mut c_int,
    buf: *mut c_char,
    len: usize,
) -> c_int {
    // SAFETY: forwarded contract.
    unsafe { conv_r(efgcvt::ecvt_r::<f64>, value, ndigit, decpt, sign, buf, len) }
}

/// Reentrant [`fcvt`] into the caller's `len`-byte `buf`; 0 on success, -1 if
/// it does not fit (`fcvt_r(3)`).
///
/// # Safety
///
/// `buf` must be writable for `len` bytes; `decpt` and `sign` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fcvt_r(
    value: f64,
    ndigit: c_int,
    decpt: *mut c_int,
    sign: *mut c_int,
    buf: *mut c_char,
    len: usize,
) -> c_int {
    // SAFETY: forwarded contract.
    unsafe { conv_r(efgcvt::fcvt_r::<f64>, value, ndigit, decpt, sign, buf, len) }
}

/// `long double` bodies shared by both architectures' `q*` entry points.
mod ldbl_bodies {
    use super::*;

    /// `qecvt` body.
    ///
    /// # Safety
    ///
    /// As [`super::ecvt`].
    pub(super) unsafe fn qecvt(
        value: LongDouble,
        ndigit: c_int,
        decpt: *mut c_int,
        sign: *mut c_int,
    ) -> *mut c_char {
        // SAFETY: forwarded contract.
        unsafe { ecvt_static(&LDBL_BUFFERS, value, ndigit, decpt, sign) }
    }

    /// `qfcvt` body.
    ///
    /// # Safety
    ///
    /// As [`super::fcvt`].
    pub(super) unsafe fn qfcvt(
        value: LongDouble,
        ndigit: c_int,
        decpt: *mut c_int,
        sign: *mut c_int,
    ) -> *mut c_char {
        // SAFETY: forwarded contract.
        unsafe { fcvt_static(&LDBL_BUFFERS, value, ndigit, decpt, sign) }
    }

    /// `qgcvt` body.
    ///
    /// # Safety
    ///
    /// As [`super::gcvt`].
    pub(super) unsafe fn qgcvt(value: LongDouble, ndigit: c_int, buf: *mut c_char) -> *mut c_char {
        // SAFETY: forwarded contract.
        unsafe { gcvt_into(value, ndigit, buf) }
    }

    /// `qecvt_r` body.
    ///
    /// # Safety
    ///
    /// As [`super::ecvt_r`].
    pub(super) unsafe fn qecvt_r(
        value: LongDouble,
        ndigit: c_int,
        decpt: *mut c_int,
        sign: *mut c_int,
        buf: *mut c_char,
        len: usize,
    ) -> c_int {
        // SAFETY: forwarded contract.
        unsafe {
            conv_r(
                efgcvt::ecvt_r::<LongDouble>,
                value,
                ndigit,
                decpt,
                sign,
                buf,
                len,
            )
        }
    }

    /// `qfcvt_r` body.
    ///
    /// # Safety
    ///
    /// As [`super::fcvt_r`].
    pub(super) unsafe fn qfcvt_r(
        value: LongDouble,
        ndigit: c_int,
        decpt: *mut c_int,
        sign: *mut c_int,
        buf: *mut c_char,
        len: usize,
    ) -> c_int {
        // SAFETY: forwarded contract.
        unsafe {
            conv_r(
                efgcvt::fcvt_r::<LongDouble>,
                value,
                ndigit,
                decpt,
                sign,
                buf,
                len,
            )
        }
    }
}

/// `aarch64`: the binary128 `long double` argument arrives in `q0`, independent
/// of the integer and pointer arguments in `x0`..`x4`.
#[cfg(target_arch = "aarch64")]
mod arch {
    use super::*;
    use core::arch::aarch64::uint64x2_t;

    fn to_ld(v: uint64x2_t) -> LongDouble {
        // SAFETY: `uint64x2_t` and `[u64; 2]` have identical 16-byte layout on aarch64.
        let lanes: [u64; 2] = unsafe { core::mem::transmute(v) };
        purelibc_core::ldbl::from_raw_u128(u128::from(lanes[0]) | (u128::from(lanes[1]) << 64))
    }

    /// `long double` [`super::ecvt`] (`qecvt(3)`).
    ///
    /// # Safety
    ///
    /// As [`super::ecvt`].
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn qecvt(
        value: uint64x2_t,
        ndigit: c_int,
        decpt: *mut c_int,
        sign: *mut c_int,
    ) -> *mut c_char {
        // SAFETY: forwarded contract.
        unsafe { ldbl_bodies::qecvt(to_ld(value), ndigit, decpt, sign) }
    }

    /// `long double` [`super::fcvt`] (`qfcvt(3)`).
    ///
    /// # Safety
    ///
    /// As [`super::fcvt`].
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn qfcvt(
        value: uint64x2_t,
        ndigit: c_int,
        decpt: *mut c_int,
        sign: *mut c_int,
    ) -> *mut c_char {
        // SAFETY: forwarded contract.
        unsafe { ldbl_bodies::qfcvt(to_ld(value), ndigit, decpt, sign) }
    }

    /// `long double` [`super::gcvt`] (`qgcvt(3)`).
    ///
    /// # Safety
    ///
    /// As [`super::gcvt`].
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn qgcvt(
        value: uint64x2_t,
        ndigit: c_int,
        buf: *mut c_char,
    ) -> *mut c_char {
        // SAFETY: forwarded contract.
        unsafe { ldbl_bodies::qgcvt(to_ld(value), ndigit, buf) }
    }

    /// `long double` [`super::ecvt_r`] (`qecvt_r(3)`).
    ///
    /// # Safety
    ///
    /// As [`super::ecvt_r`].
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn qecvt_r(
        value: uint64x2_t,
        ndigit: c_int,
        decpt: *mut c_int,
        sign: *mut c_int,
        buf: *mut c_char,
        len: usize,
    ) -> c_int {
        // SAFETY: forwarded contract.
        unsafe { ldbl_bodies::qecvt_r(to_ld(value), ndigit, decpt, sign, buf, len) }
    }

    /// `long double` [`super::fcvt_r`] (`qfcvt_r(3)`).
    ///
    /// # Safety
    ///
    /// As [`super::fcvt_r`].
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn qfcvt_r(
        value: uint64x2_t,
        ndigit: c_int,
        decpt: *mut c_int,
        sign: *mut c_int,
        buf: *mut c_char,
        len: usize,
    ) -> c_int {
        // SAFETY: forwarded contract.
        unsafe { ldbl_bodies::qfcvt_r(to_ld(value), ndigit, decpt, sign, buf, len) }
    }
}

/// `x86_64`: the 80-bit `long double` is passed in memory at `[rsp + 8]` on
/// entry while the other arguments use the integer registers in order, so each
/// entry stub passes the slot's address in the next free integer register and
/// tail-jumps to its body with the stack unchanged.
#[cfg(target_arch = "x86_64")]
mod arch {
    use super::*;
    use core::arch::global_asm;
    use purelibc_core::ldbl::from_x87_bytes;

    /// Reads the caller's x87 `long double` argument slot.
    ///
    /// # Safety
    ///
    /// `fp` must address the 16-byte `long double` argument slot.
    unsafe fn read_slot(fp: *const u8) -> LongDouble {
        // SAFETY: per the contract; the first 10 bytes are the x87 image.
        from_x87_bytes(unsafe { fp.cast::<[u8; 10]>().read() })
    }

    /// `qecvt(value, ndigit, decpt, sign)` body; `fp` addresses `value`.
    unsafe extern "C" fn qecvt_body(
        ndigit: c_int,
        decpt: *mut c_int,
        sign: *mut c_int,
        fp: *const u8,
    ) -> *mut c_char {
        // SAFETY: the stub passes the argument slot; the rest is forwarded.
        unsafe { ldbl_bodies::qecvt(read_slot(fp), ndigit, decpt, sign) }
    }

    /// `qfcvt(value, ndigit, decpt, sign)` body; `fp` addresses `value`.
    unsafe extern "C" fn qfcvt_body(
        ndigit: c_int,
        decpt: *mut c_int,
        sign: *mut c_int,
        fp: *const u8,
    ) -> *mut c_char {
        // SAFETY: the stub passes the argument slot; the rest is forwarded.
        unsafe { ldbl_bodies::qfcvt(read_slot(fp), ndigit, decpt, sign) }
    }

    /// `qgcvt(value, ndigit, buf)` body; `fp` addresses `value`.
    unsafe extern "C" fn qgcvt_body(ndigit: c_int, buf: *mut c_char, fp: *const u8) -> *mut c_char {
        // SAFETY: the stub passes the argument slot; the rest is forwarded.
        unsafe { ldbl_bodies::qgcvt(read_slot(fp), ndigit, buf) }
    }

    /// `qecvt_r(value, ndigit, decpt, sign, buf, len)` body; `fp` addresses `value`.
    unsafe extern "C" fn qecvt_r_body(
        ndigit: c_int,
        decpt: *mut c_int,
        sign: *mut c_int,
        buf: *mut c_char,
        len: usize,
        fp: *const u8,
    ) -> c_int {
        // SAFETY: the stub passes the argument slot; the rest is forwarded.
        unsafe { ldbl_bodies::qecvt_r(read_slot(fp), ndigit, decpt, sign, buf, len) }
    }

    /// `qfcvt_r(value, ndigit, decpt, sign, buf, len)` body; `fp` addresses `value`.
    unsafe extern "C" fn qfcvt_r_body(
        ndigit: c_int,
        decpt: *mut c_int,
        sign: *mut c_int,
        buf: *mut c_char,
        len: usize,
        fp: *const u8,
    ) -> c_int {
        // SAFETY: the stub passes the argument slot; the rest is forwarded.
        unsafe { ldbl_bodies::qfcvt_r(read_slot(fp), ndigit, decpt, sign, buf, len) }
    }

    global_asm!(
        ".text",
        ".globl purelibc_qecvt",
        ".type purelibc_qecvt,@function",
        "purelibc_qecvt:",
        "lea rcx, [rsp + 8]",
        "jmp {qecvt}",
        ".size purelibc_qecvt, . - purelibc_qecvt",
        ".globl purelibc_qfcvt",
        ".type purelibc_qfcvt,@function",
        "purelibc_qfcvt:",
        "lea rcx, [rsp + 8]",
        "jmp {qfcvt}",
        ".size purelibc_qfcvt, . - purelibc_qfcvt",
        ".globl purelibc_qgcvt",
        ".type purelibc_qgcvt,@function",
        "purelibc_qgcvt:",
        "lea rdx, [rsp + 8]",
        "jmp {qgcvt}",
        ".size purelibc_qgcvt, . - purelibc_qgcvt",
        ".globl purelibc_qecvt_r",
        ".type purelibc_qecvt_r,@function",
        "purelibc_qecvt_r:",
        "lea r9, [rsp + 8]",
        "jmp {qecvt_r}",
        ".size purelibc_qecvt_r, . - purelibc_qecvt_r",
        ".globl purelibc_qfcvt_r",
        ".type purelibc_qfcvt_r,@function",
        "purelibc_qfcvt_r:",
        "lea r9, [rsp + 8]",
        "jmp {qfcvt_r}",
        ".size purelibc_qfcvt_r, . - purelibc_qfcvt_r",
        qecvt = sym qecvt_body,
        qfcvt = sym qfcvt_body,
        qgcvt = sym qgcvt_body,
        qecvt_r = sym qecvt_r_body,
        qfcvt_r = sym qfcvt_r_body,
    );

    #[cfg(feature = "export-symbols")]
    global_asm!(
        ".globl qecvt",
        ".globl qfcvt",
        ".globl qgcvt",
        ".globl qecvt_r",
        ".globl qfcvt_r",
        ".set qecvt, purelibc_qecvt",
        ".set qfcvt, purelibc_qfcvt",
        ".set qgcvt, purelibc_qgcvt",
        ".set qecvt_r, purelibc_qecvt_r",
        ".set qfcvt_r, purelibc_qfcvt_r",
    );

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" {
        fn purelibc_qecvt();
        fn purelibc_qfcvt();
        fn purelibc_qgcvt();
        fn purelibc_qecvt_r();
        fn purelibc_qfcvt_r();
    }

    /// Keeps the assembly entry points (referenced only by the aliases) linked.
    #[cfg(feature = "export-symbols")]
    #[used]
    static KEEP_QCVT_ASM: [crate::KeepSym; 5] = [
        crate::KeepSym(purelibc_qecvt as *const ()),
        crate::KeepSym(purelibc_qfcvt as *const ()),
        crate::KeepSym(purelibc_qgcvt as *const ()),
        crate::KeepSym(purelibc_qecvt_r as *const ()),
        crate::KeepSym(purelibc_qfcvt_r as *const ()),
    ];
}

#[cfg(target_arch = "aarch64")]
pub use arch::{qecvt, qecvt_r, qfcvt, qfcvt_r, qgcvt};

#[cfg(test)]
mod tests {
    use super::*;

    fn digits(p: *const c_char) -> std::vec::Vec<u8> {
        // SAFETY: the conversions leave a NUL-terminated string at `p`.
        unsafe { core::ffi::CStr::from_ptr(p) }.to_bytes().to_vec()
    }

    #[test]
    fn static_and_reentrant_forms_agree() {
        let (mut decpt, mut sign) = (0, 0);
        // SAFETY: locals are writable.
        let p = unsafe { ecvt(-123.456, 5, &mut decpt, &mut sign) };
        assert_eq!((digits(p).as_slice(), decpt, sign), (&b"12346"[..], 3, 1));
        // SAFETY: as above.
        let p = unsafe { fcvt(0.02, 4, &mut decpt, &mut sign) };
        assert_eq!((digits(p).as_slice(), decpt, sign), (&b"200"[..], -1, 0));
        // `1e300` with 10 decimals needs the `FCVT_MAXDIG` buffer.
        // SAFETY: as above.
        let p = unsafe { fcvt(1e300, 10, &mut decpt, &mut sign) };
        assert_eq!((digits(p).len(), decpt), (311, 301));
        let mut buf = [0 as c_char; 32];
        // SAFETY: `buf` is writable for its length.
        let rc = unsafe { fcvt_r(5.5, 1, &mut decpt, &mut sign, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(
            (rc, digits(buf.as_ptr()).as_slice(), decpt),
            (0, &b"55"[..], 1)
        );
        // SAFETY: as above.
        let rc = unsafe { ecvt_r(1.0, 3, &mut decpt, &mut sign, core::ptr::null_mut(), 8) };
        assert_eq!(rc, -1);
        // SAFETY: `buf` is large enough for the result.
        let p = unsafe { gcvt(0.1, 30, buf.as_mut_ptr()) };
        assert_eq!(digits(p), b"0.10000000000000001");
    }
}
