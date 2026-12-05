//! Character set conversion (`<iconv.h>`).

use core::ffi::{CStr, c_char, c_int, c_void};

use purelibc_alloc::{free, malloc};
use purelibc_core::iconv::{IconvDescriptor, iconv_convert};

use crate::errno::{EBADF, EINVAL, ENOMEM, set_errno};
use crate::types::size_t;

/// Opaque conversion descriptor handle (`iconv_t`).
#[allow(non_camel_case_types)]
pub type iconv_t = *mut c_void;

/// Error sentinel returned by `iconv_open`.
const ICONV_ERR: iconv_t = (-1isize) as iconv_t;

/// Allocates a character-set conversion descriptor (`iconv_open(3)`).
///
/// # Safety
///
/// `tocode` and `fromcode` must be valid NUL-terminated character encoding names.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iconv_open(tocode: *const c_char, fromcode: *const c_char) -> iconv_t {
    if tocode.is_null() || fromcode.is_null() {
        set_errno(EINVAL);
        return ICONV_ERR;
    }
    // SAFETY: `tocode` and `fromcode` are NUL-terminated.
    let to_bytes = unsafe { CStr::from_ptr(tocode) }.to_bytes();
    // SAFETY: see above.
    let from_bytes = unsafe { CStr::from_ptr(fromcode) }.to_bytes();

    let Some(desc) = IconvDescriptor::open(to_bytes, from_bytes) else {
        set_errno(EINVAL);
        return ICONV_ERR;
    };
    let ptr = malloc(core::mem::size_of::<IconvDescriptor>()).cast::<IconvDescriptor>();
    if ptr.is_null() {
        set_errno(ENOMEM);
        return ICONV_ERR;
    }
    // SAFETY: `ptr` is freshly allocated and aligned for `IconvDescriptor`.
    unsafe { *ptr = desc };
    ptr.cast()
}

/// Converts characters from `inbuf` to `outbuf` (`iconv(3)`).
///
/// # Safety
///
/// `cd` must be a valid descriptor returned by `iconv_open`; pointers when non-null must match C ABI contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iconv(
    cd: iconv_t,
    inbuf: *mut *mut c_char,
    inbytesleft: *mut size_t,
    outbuf: *mut *mut c_char,
    outbytesleft: *mut size_t,
) -> size_t {
    if cd.is_null() || cd == ICONV_ERR {
        set_errno(EBADF);
        return (-1isize) as size_t;
    }
    // SAFETY: `cd` points to live `IconvDescriptor`.
    let desc = unsafe { &mut *cd.cast::<IconvDescriptor>() };

    // SAFETY: `inbuf` dereference only when non-null.
    if inbuf.is_null() || unsafe { (*inbuf).is_null() } {
        desc.bom_state = 0;
        return 0;
    }
    if inbytesleft.is_null() || outbuf.is_null() || outbytesleft.is_null() {
        set_errno(EINVAL);
        return (-1isize) as size_t;
    }
    // SAFETY: `outbuf` is non-null and valid per caller contract.
    if unsafe { (*outbuf).is_null() } {
        set_errno(EINVAL);
        return (-1isize) as size_t;
    }

    // SAFETY: caller guarantees `*inbuf` has `*inbytesleft` readable bytes and `*outbuf` has `*outbytesleft` writable bytes.
    let in_len = unsafe { *inbytesleft };
    // SAFETY: see above.
    let out_len = unsafe { *outbytesleft };
    // SAFETY: see above.
    let inp = unsafe { core::slice::from_raw_parts((*inbuf).cast::<u8>(), in_len) };
    // SAFETY: see above.
    let out = unsafe { core::slice::from_raw_parts_mut((*outbuf).cast::<u8>(), out_len) };

    let (consumed, written, non_rev, err) = iconv_convert(desc, inp, out);

    // SAFETY: `consumed <= in_len` and `written <= out_len`.
    unsafe {
        *inbuf = (*inbuf).add(consumed);
        *inbytesleft = in_len - consumed;
        *outbuf = (*outbuf).add(written);
        *outbytesleft = out_len - written;
    }

    if let Some(e) = err {
        set_errno(e);
        return (-1isize) as size_t;
    }
    non_rev
}

/// Frees a conversion descriptor allocated by `iconv_open` (`iconv_close(3)`).
///
/// # Safety
///
/// `cd` must be a valid descriptor returned by `iconv_open`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iconv_close(cd: iconv_t) -> c_int {
    if cd.is_null() || cd == ICONV_ERR {
        set_errno(EBADF);
        return -1;
    }
    // SAFETY: `cd` was allocated with `malloc` in `iconv_open`.
    unsafe { free(cd) };
    0
}
