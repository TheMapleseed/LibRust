//! POSIX regular expressions (`<regex.h>`).

use core::ffi::{c_char, c_int, c_uint, c_ulong};
use core::ptr::null_mut;

use crate::ffi::SyncCell;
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

/// GNU regex match registers (`struct re_registers`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct re_registers {
    /// Number of allocated register slots.
    pub num_regs: c_uint,
    /// Match start offsets.
    pub start: *mut regoff_t,
    /// Match end offsets.
    pub end: *mut regoff_t,
}

c_data_object! {
    /// Active GNU regex syntax bits (`re_syntax_options`).
    #[allow(non_upper_case_globals)]
    pub static mut re_syntax_options: c_ulong = zeroed(0);
    strong = "re_syntax_options";
    weak = [];
}

c_data_object! {
    /// Obsolete max-failures knob (`re_max_failures`).
    #[allow(non_upper_case_globals)]
    pub static mut re_max_failures: c_int = data(2000) [".long 2000"];
    strong = "re_max_failures";
    weak = [];
}

/// Sets the GNU regex syntax and returns the previous value (`re_set_syntax`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn re_set_syntax(syntax: c_ulong) -> c_ulong {
    // SAFETY: process-global syntax word.
    unsafe {
        let prev = re_syntax_options;
        re_syntax_options = syntax;
        prev
    }
}

/// Compiles `pattern[0..length]` into `buffer` (`re_compile_pattern`).
///
/// # Safety
///
/// `pattern` readable for `length` bytes; `buffer` writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn re_compile_pattern(
    pattern: *const c_char,
    length: size_t,
    buffer: *mut regex_t,
) -> *const c_char {
    if pattern.is_null() || buffer.is_null() {
        return c"Invalid regular expression".as_ptr();
    }
    let owned = malloc(length + 1).cast::<c_char>();
    if owned.is_null() {
        return c"Memory exhausted".as_ptr();
    }
    // SAFETY: copy pattern and NUL-terminate for `regcomp`.
    unsafe {
        core::ptr::copy_nonoverlapping(pattern, owned, length);
        *owned.add(length) = 0;
    }
    // Map a few common GNU syntax bits onto POSIX cflags.
    // SAFETY: read current syntax options.
    let syntax = unsafe { re_syntax_options };
    let mut cflags = 0;
    if syntax & 1 != 0 {
        cflags |= REG_EXTENDED;
    }
    if syntax & 2 != 0 {
        cflags |= REG_ICASE;
    }
    // SAFETY: `owned` is a fresh C string; `buffer` is writable.
    let rc = unsafe { regcomp(buffer, owned, cflags) };
    // SAFETY: free temporary pattern copy.
    unsafe { free(owned.cast()) };
    if rc == REG_NOERROR {
        null_mut()
    } else {
        c"Invalid regular expression".as_ptr()
    }
}

static RE_COMP_BUF: SyncCell<regex_t> = SyncCell::new(regex_t {
    __buffer: null_mut(),
    __allocated: 0,
    __used: 0,
    __syntax: 0,
    __fastmap: null_mut(),
    __translate: null_mut(),
    re_nsub: 0,
    __flags: 0,
});

/// Obsolete BSD compile into a static buffer (`re_comp`).
///
/// # Safety
///
/// `pattern` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn re_comp(pattern: *const c_char) -> *const c_char {
    // SAFETY: static buffer exclusive to this API.
    let buf = unsafe { &mut *RE_COMP_BUF.as_ptr() };
    if !buf.__buffer.is_null() {
        // SAFETY: previous compile owned the buffer.
        unsafe { regfree(buf) };
    }
    if pattern.is_null() {
        return null_mut();
    }
    // SAFETY: `pattern` is NUL-terminated.
    let len = unsafe { crate::string::strlen(pattern) };
    // SAFETY: compile into the static buffer.
    unsafe { re_compile_pattern(pattern, len, buf) }
}

/// Obsolete BSD execute against the last `re_comp` pattern (`re_exec`).
///
/// # Safety
///
/// `string` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn re_exec(string: *const c_char) -> c_int {
    // SAFETY: shared static with `re_comp`.
    let buf = unsafe { &*RE_COMP_BUF.as_ptr() };
    if buf.__buffer.is_null() || string.is_null() {
        return -1;
    }
    // SAFETY: POSIX execute against the compiled buffer.
    match unsafe { regexec(buf, string, 0, null_mut(), 0) } {
        REG_NOERROR => 1,
        REG_NOMATCH => 0,
        _ => -1,
    }
}

fn fill_registers(regs: *mut re_registers, pmatch: &[regmatch_t]) {
    if regs.is_null() {
        return;
    }
    // SAFETY: write register counts/pointers when provided by the caller.
    unsafe {
        if (*regs).start.is_null() || (*regs).end.is_null() {
            return;
        }
        let n = ((*regs).num_regs as usize).min(pmatch.len());
        for (i, m) in pmatch.iter().enumerate().take(n) {
            *(*regs).start.add(i) = m.rm_so;
            *(*regs).end.add(i) = m.rm_eo;
        }
    }
}

/// Searches `string[0..length]` for `buffer` (`re_search`).
///
/// # Safety
///
/// `buffer` compiled; `string` readable for `length` bytes; `regs` optional.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn re_search(
    buffer: *mut regex_t,
    string: *const c_char,
    length: c_int,
    start: c_int,
    range: c_int,
    regs: *mut re_registers,
) -> c_int {
    // SAFETY: forwarded to the 2-string form with an empty second string.
    unsafe {
        re_search_2(
            buffer,
            string,
            length,
            null_mut(),
            0,
            start,
            range,
            regs,
            length,
        )
    }
}

/// Two-string search (`re_search_2`).
///
/// # Safety
///
/// Compiled `buffer`; string pieces readable for their lengths.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn re_search_2(
    buffer: *mut regex_t,
    string1: *const c_char,
    length1: c_int,
    string2: *const c_char,
    length2: c_int,
    start: c_int,
    range: c_int,
    regs: *mut re_registers,
    stop: c_int,
) -> c_int {
    if buffer.is_null() || length1 < 0 || length2 < 0 || start < 0 {
        return -2;
    }
    let total = length1.saturating_add(length2);
    let stop = stop.clamp(0, total);
    let end = (start + range).clamp(0, stop);
    let (lo, hi) = if start <= end {
        (start, end)
    } else {
        (end, start)
    };
    let joined = malloc((total as usize) + 1).cast::<c_char>();
    if joined.is_null() {
        return -2;
    }
    // SAFETY: assemble the logical string.
    unsafe {
        if length1 > 0 && !string1.is_null() {
            core::ptr::copy_nonoverlapping(string1, joined, length1 as usize);
        }
        if length2 > 0 && !string2.is_null() {
            core::ptr::copy_nonoverlapping(string2, joined.add(length1 as usize), length2 as usize);
        }
        *joined.add(total as usize) = 0;
    }
    let mut best = -1;
    let mut pmatch = [regmatch_t {
        rm_so: -1,
        rm_eo: -1,
    }; 32];
    for pos in lo..=hi {
        let eflags = if pos == 0 { 0 } else { REG_NOTBOL };
        // SAFETY: `pos <= total`; execute against the suffix starting at `pos`.
        let slice = unsafe { joined.add(pos as usize) };
        // SAFETY: `buffer` is compiled; `slice` is NUL-terminated within `joined`.
        let rc = unsafe { regexec(buffer, slice, pmatch.len(), pmatch.as_mut_ptr(), eflags) };
        if rc == REG_NOERROR {
            // Adjust offsets back to the full string.
            for m in &mut pmatch {
                if m.rm_so >= 0 {
                    m.rm_so += pos;
                    m.rm_eo += pos;
                }
            }
            if pmatch[0].rm_eo <= stop {
                best = pmatch[0].rm_so;
                fill_registers(regs, &pmatch);
                break;
            }
        }
    }
    // SAFETY: free temporary join buffer.
    unsafe { free(joined.cast()) };
    best
}

/// Match at a fixed position (`re_match`).
///
/// # Safety
///
/// See [`re_search`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn re_match(
    buffer: *mut regex_t,
    string: *const c_char,
    length: c_int,
    start: c_int,
    regs: *mut re_registers,
) -> c_int {
    // SAFETY: zero-range search is a fixed-position match.
    let pos = unsafe { re_search(buffer, string, length, start, 0, regs) };
    if pos < 0 {
        pos
    } else if !regs.is_null() {
        // SAFETY: first register holds the match span.
        unsafe {
            if (*regs).start.is_null() || (*regs).end.is_null() || (*regs).num_regs == 0 {
                0
            } else {
                *(*regs).end - *(*regs).start
            }
        }
    } else {
        0
    }
}

/// Two-string fixed match (`re_match_2`).
///
/// # Safety
///
/// See [`re_search_2`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn re_match_2(
    buffer: *mut regex_t,
    string1: *const c_char,
    length1: c_int,
    string2: *const c_char,
    length2: c_int,
    start: c_int,
    regs: *mut re_registers,
    stop: c_int,
) -> c_int {
    // SAFETY: forwarded with zero range.
    let pos = unsafe {
        re_search_2(
            buffer, string1, length1, string2, length2, start, 0, regs, stop,
        )
    };
    if pos < 0 {
        pos
    } else if !regs.is_null() {
        // SAFETY: first register holds the match span.
        unsafe {
            if (*regs).start.is_null() || (*regs).end.is_null() || (*regs).num_regs == 0 {
                0
            } else {
                *(*regs).end - *(*regs).start
            }
        }
    } else {
        0
    }
}

/// Fastmap compile stub (`re_compile_fastmap`); always succeeds.
///
/// # Safety
///
/// `buffer` must be a compiled pattern when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn re_compile_fastmap(_buffer: *mut regex_t) -> c_int {
    0
}

/// Installs caller-provided register arrays (`re_set_registers`).
///
/// # Safety
///
/// `buffer`/`regs`/`starts`/`ends` follow the GNU regex contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn re_set_registers(
    _buffer: *mut regex_t,
    regs: *mut re_registers,
    num_regs: c_uint,
    starts: *mut regoff_t,
    ends: *mut regoff_t,
) {
    if regs.is_null() {
        return;
    }
    // SAFETY: caller owns the register storage.
    unsafe {
        (*regs).num_regs = num_regs;
        (*regs).start = starts;
        (*regs).end = ends;
    }
}

/// Obsolete regex step stub (`step`).
///
/// # Safety
///
/// Pointers follow the historic GNU regex internals contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn step(_p: *const c_char, _pe: *const c_char) -> *const c_char {
    null_mut()
}

/// Obsolete regex advance stub (`advance`).
///
/// # Safety
///
/// Pointers follow the historic GNU regex internals contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn advance(_p: *const c_char, _pe: *const c_char) -> *const c_char {
    null_mut()
}

/// Obsolete regex breakpoint stub (`tr_break`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tr_break() {}

c_data_object! {
    /// Obsolete regex internals (`loc1`).
    #[allow(non_upper_case_globals)]
    pub static mut loc1: *mut c_char = zeroed(null_mut());
    strong = "loc1";
    weak = [];
}

c_data_object! {
    /// Obsolete regex internals (`loc2`).
    #[allow(non_upper_case_globals)]
    pub static mut loc2: *mut c_char = zeroed(null_mut());
    strong = "loc2";
    weak = [];
}

c_data_object! {
    /// Obsolete regex internals (`locs`).
    #[allow(non_upper_case_globals)]
    pub static mut locs: *mut c_char = zeroed(null_mut());
    strong = "locs";
    weak = [];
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
