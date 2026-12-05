//! POSIX regular expressions (`<regex.h>`).

use core::ffi::{c_char, c_int, c_ulong};
use core::ptr::null_mut;

use purelibc_alloc::{free, malloc};
use purelibc_core::pattern::{
    CharBitmap, MAX_REGEX_CLASSES, MAX_REGEX_INSTS, PikeThread, RegInst, RegexMeta, RegexScratch,
    compile_regex_locale, exec_regex, regerror_bytes,
};
pub use purelibc_core::pattern::{
    REG_BADBR, REG_BADPAT, REG_BADRPT, REG_EBRACE, REG_EBRACK, REG_ECOLLATE, REG_ECTYPE,
    REG_EESCAPE, REG_EPAREN, REG_ERANGE, REG_ESPACE, REG_ESUBREG, REG_EXTENDED, REG_ICASE,
    REG_NEWLINE, REG_NOERROR, REG_NOMATCH, REG_NOSUB, REG_NOTBOL, REG_NOTEOL, regex_t, regmatch_t,
    regoff_t,
};

use crate::ffi::cstr;
use crate::types::size_t;

#[repr(C)]
struct CompiledRegex {
    meta: RegexMeta,
    insts: [RegInst; MAX_REGEX_INSTS],
    classes: [CharBitmap; MAX_REGEX_CLASSES],
}

/// Compiles POSIX regular expression `pattern` into `preg` (`regcomp(3)`).
///
/// # Safety
///
/// `preg` must be writable; `pattern` must be a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn regcomp(
    preg: *mut regex_t,
    pattern: *const c_char,
    cflags: c_int,
) -> c_int {
    if preg.is_null() {
        return REG_BADPAT;
    }
    // SAFETY: `pattern` is null or NUL-terminated per caller contract.
    let Some(pat) = (unsafe { cstr(pattern) }) else {
        return REG_BADPAT;
    };

    let compiled = malloc(core::mem::size_of::<CompiledRegex>()).cast::<CompiledRegex>();
    if compiled.is_null() {
        return REG_ESPACE;
    }
    // SAFETY: zero-initializing `CompiledRegex` is valid (all fields integer/enum POD, wait: initialize cleanly!).
    unsafe {
        (*compiled).insts = [RegInst::Match; MAX_REGEX_INSTS];
        (*compiled).classes = [CharBitmap::default(); MAX_REGEX_CLASSES];
    }
    // SAFETY: `compiled` is uniquely owned and writable.
    let meta = match unsafe {
        compile_regex_locale(
            pat,
            cflags,
            crate::locale::is_utf8_locale(),
            &mut (*compiled).insts,
            &mut (*compiled).classes,
        )
    } {
        Ok(m) => m,
        Err(err) => {
            // SAFETY: `compiled` came from `malloc`.
            unsafe { free(compiled.cast()) };
            return err;
        }
    };
    // SAFETY: writing `meta` into `compiled` and populating `preg`.
    unsafe {
        (*compiled).meta = meta;
        *preg = regex_t {
            __buffer: compiled.cast(),
            __allocated: core::mem::size_of::<CompiledRegex>(),
            __used: meta.inst_len,
            __syntax: cflags as c_ulong,
            __fastmap: null_mut(),
            __translate: null_mut(),
            re_nsub: meta.nsub,
            __flags: 0,
        };
    }
    REG_NOERROR
}

/// Executes compiled regular expression `preg` against `string` (`regexec(3)`).
///
/// # Safety
///
/// `preg` must be compiled by [`regcomp`]; `string` must be NUL-terminated; `pmatch` must be
/// writable for `nmatch` elements when `nmatch > 0` and `REG_NOSUB` is not set.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn regexec(
    preg: *const regex_t,
    string: *const c_char,
    nmatch: size_t,
    pmatch: *mut regmatch_t,
    eflags: c_int,
) -> c_int {
    if preg.is_null() {
        return REG_NOMATCH;
    }
    // SAFETY: `preg` is non-null and readable.
    let compiled = unsafe { (*preg).__buffer }.cast::<CompiledRegex>();
    if compiled.is_null() {
        return REG_NOMATCH;
    }
    // SAFETY: `string` is null or NUL-terminated per caller contract.
    let Some(text) = (unsafe { cstr(string) }) else {
        return REG_NOMATCH;
    };

    let scratch = malloc(core::mem::size_of::<RegexScratch>()).cast::<RegexScratch>();
    if scratch.is_null() {
        return REG_ESPACE;
    }
    // SAFETY: initializing `RegexScratch` fields cleanly.
    unsafe {
        core::ptr::write_bytes(scratch, 0, 1);
        for t in (*scratch).curr.iter_mut() {
            *t = PikeThread::default();
        }
        for t in (*scratch).next.iter_mut() {
            *t = PikeThread::default();
        }
    }

    let mut local_pmatch = [regmatch_t {
        rm_so: -1,
        rm_eo: -1,
    }; 16];
    let pmatch_slice: &mut [regmatch_t] = if !pmatch.is_null() && nmatch > 0 {
        // SAFETY: `pmatch` spans `nmatch` writable entries per caller contract.
        unsafe { core::slice::from_raw_parts_mut(pmatch, nmatch) }
    } else {
        &mut local_pmatch[..0]
    };

    // SAFETY: `compiled` and `scratch` are valid uniquely accessed buffers.
    let matched = unsafe {
        exec_regex(
            &(*compiled).insts,
            &(*compiled).classes,
            (*compiled).meta,
            text,
            eflags,
            pmatch_slice,
            &mut *scratch,
        )
    };
    // SAFETY: `scratch` came from `malloc`.
    unsafe { free(scratch.cast()) };
    if matched { REG_NOERROR } else { REG_NOMATCH }
}

/// Formats a regex error code into `errbuf` (`regerror(3)`).
///
/// # Safety
///
/// `errbuf` must be writable for `errbuf_size` bytes when `errbuf_size > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn regerror(
    errcode: c_int,
    _preg: *const regex_t,
    errbuf: *mut c_char,
    errbuf_size: size_t,
) -> size_t {
    let msg = regerror_bytes(errcode);
    if !errbuf.is_null() && errbuf_size > 0 {
        let copy_len = (msg.len() - 1).min(errbuf_size - 1);
        // SAFETY: `errbuf` has `errbuf_size >= copy_len + 1` writable bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(msg.as_ptr(), errbuf.cast::<u8>(), copy_len);
            *errbuf.add(copy_len) = 0;
        }
    }
    msg.len()
}

/// Frees resources allocated by [`regcomp`] (`regfree(3)`).
///
/// # Safety
///
/// `preg` must be null or initialized by [`regcomp`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn regfree(preg: *mut regex_t) {
    if preg.is_null() {
        return;
    }
    // SAFETY: `preg` is writable.
    let buf = unsafe { (*preg).__buffer };
    if !buf.is_null() {
        // SAFETY: `buf` came from `malloc`.
        unsafe { free(buf) };
        // SAFETY: clearing dangling pointer.
        unsafe { (*preg).__buffer = null_mut() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regcomp_regexec_and_regfree_work_on_bre_and_ere() {
        let mut re = regex_t::default();
        // SAFETY: `re` and pattern literal are valid.
        let comp_rc = unsafe { regcomp(&mut re, c"([a-z]+)=([0-9]+)".as_ptr(), REG_EXTENDED) };
        assert_eq!(comp_rc, 0);
        assert_eq!(re.re_nsub, 2);

        let mut pm = [regmatch_t::default(); 3];
        // SAFETY: `pm` holds 3 slots and target string is NUL-terminated.
        let exec_rc = unsafe { regexec(&re, c"key=12345!".as_ptr(), 3, pm.as_mut_ptr(), 0) };
        assert_eq!(exec_rc, 0);
        assert_eq!((pm[0].rm_so, pm[0].rm_eo), (0, 9));
        assert_eq!((pm[1].rm_so, pm[1].rm_eo), (0, 3));
        assert_eq!((pm[2].rm_so, pm[2].rm_eo), (4, 9));

        // SAFETY: `re` was initialized by `regcomp`.
        unsafe { regfree(&mut re) };
    }
}
