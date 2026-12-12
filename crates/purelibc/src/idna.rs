//! IDNA name classification (`__idna_name_classify`).

use core::ffi::{c_char, c_int};
use core::ptr;

use crate::errno::{EILSEQ, ENOMEM, get_errno};
use crate::string::{memset, strlen};
use crate::types::{mbstate_t, size_t, wchar_t};
use crate::wchar::mbrtowc;

/// Result of [`__idna_name_classify`] (`enum idna_name_classification`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdnaNameClassification {
    /// ASCII-only name.
    Ascii = 0,
    /// Non-ASCII, no backslash.
    Nonascii = 1,
    /// Non-ASCII with a backslash code unit.
    NonasciiBackslash = 2,
    /// Multibyte decoding error.
    EncodingError = 3,
    /// Allocator failure during decode.
    MemoryError = 4,
    /// Other decode error; check `errno`.
    Error = 5,
}

/// Classify a domain name for IDNA (`__idna_name_classify`).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __idna_name_classify(name: *const c_char) -> c_int {
    let mut mbs = mbstate_t::default();
    // SAFETY: `mbs` is a live stack state object.
    unsafe {
        memset(
            ptr::addr_of_mut!(mbs).cast(),
            0,
            core::mem::size_of::<mbstate_t>(),
        );
    }
    let mut p = name;
    // SAFETY: `name` is a C string.
    let end = unsafe { name.add(strlen(name) + 1) };
    let mut nonascii = false;
    let mut backslash = false;
    loop {
        let mut wc: wchar_t = 0;
        // SAFETY: `p` and `end` are derived from the same C string.
        let avail = unsafe { end.offset_from(p) } as size_t;
        // SAFETY: `p`/`avail` are within `name`..NUL+1; `mbs`/`wc` are live.
        let result = unsafe { mbrtowc(&mut wc, p, avail, &mut mbs) };
        if result == 0 {
            break;
        } else if result == size_t::MAX.wrapping_sub(1) {
            return IdnaNameClassification::EncodingError as c_int;
        } else if result == size_t::MAX {
            let err = get_errno();
            return if err == EILSEQ {
                IdnaNameClassification::EncodingError as c_int
            } else if err == ENOMEM {
                IdnaNameClassification::MemoryError as c_int
            } else {
                IdnaNameClassification::Error as c_int
            };
        } else {
            // SAFETY: `result` bytes were consumed from within `name`.
            p = unsafe { p.add(result) };
            if wc == (b'\\' as wchar_t) {
                backslash = true;
            } else if wc > 127 {
                nonascii = true;
            }
        }
    }
    if nonascii {
        if backslash {
            IdnaNameClassification::NonasciiBackslash as c_int
        } else {
            IdnaNameClassification::Nonascii as c_int
        }
    } else {
        IdnaNameClassification::Ascii as c_int
    }
}
