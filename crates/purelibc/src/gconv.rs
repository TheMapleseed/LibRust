//! Conversion-step records of the locale charsets, in glibc's `gconv` shape.
//!
//! For each locale's `LC_CTYPE` glibc keeps the pair of conversion steps between
//! the locale charset and the internal UCS-4 form (`struct gconv_fcts`), reached
//! through the category's private data. purelibc's converters are compiled in,
//! but the records keep glibc's field order so code written against glibc's
//! internal headers can inspect them:
//!
//! - charsets glibc ships as loadable gconv modules (ISO-8859-x, EUC-JP, EUC-TW,
//!   BIG5-HKSCS) have a module record behind `__shlib_handle`; the ones built
//!   into glibc (ASCII, UTF-8) have none, as in glibc;
//! - each step's `__counter` counts the locale data records using it. Those
//!   records are never released, so the counters only grow, and no conversion
//!   (`mbrtowc`, the wide stdio streams, ...) changes them.

use core::ffi::{CStr, c_char, c_int};
use core::ptr::null;
use core::sync::atomic::{AtomicI32, Ordering};

use purelibc_core::locale::Codeset;

/// A compiled-in conversion module (glibc's `struct __gconv_loaded_object`).
#[repr(C)]
pub struct GconvModule {
    name: *const c_char,
    counter: AtomicI32,
}

/// One conversion step (the leading fields of glibc's `struct __gconv_step`
/// without its function pointers, which purelibc's converters do not use).
#[repr(C)]
pub struct GconvStep {
    shlib_handle: *const GconvModule,
    modname: *const c_char,
    counter: AtomicI32,
    from_name: *const c_char,
    to_name: *const c_char,
    min_needed_from: c_int,
    max_needed_from: c_int,
    min_needed_to: c_int,
    max_needed_to: c_int,
    stateful: c_int,
}

/// The steps between a charset and UCS-4 (glibc's `struct gconv_fcts`).
#[repr(C)]
pub struct GconvFcts {
    towc: *const GconvStep,
    towc_nsteps: usize,
    tomb: *const GconvStep,
    tomb_nsteps: usize,
}

/// `LC_CTYPE` private data (glibc's `struct lc_ctype_data`).
///
/// Layout must match `scripts/glibc-test/shim/locale/localeinfo.h` and stay
/// sized for any reader that casts `locale_data.private` to this type.
#[repr(C)]
pub struct CtypeData {
    fcts: *const GconvFcts,
    /// Non-zero when outdigit maps are not plain ASCII `"0"`..`"9"`.
    outdigit_translation_needed: bool,
    /// Multi-byte length of each outdigit string (ASCII digits → all `1`).
    outdigit_bytes: [u8; 10],
    /// Shared length when every `outdigit_bytes` entry matches; else `0`.
    outdigit_bytes_all_equal: u8,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::offset_of!(GconvStep, counter) == 16);
    assert!(core::mem::offset_of!(GconvStep, from_name) == 24);
    assert!(core::mem::offset_of!(GconvStep, stateful) == 56);
    assert!(core::mem::offset_of!(GconvFcts, tomb) == 16);
    assert!(core::mem::offset_of!(GconvModule, counter) == 8);
};

/// Every record of one charset; the records point into each other.
#[repr(C)]
struct CharsetRecords {
    module: GconvModule,
    towc: GconvStep,
    tomb: GconvStep,
    fcts: GconvFcts,
    ctype: CtypeData,
}

// SAFETY: the records are immutable apart from their atomic counters, and every
// pointer in them refers to `'static` string literals or to other records.
unsafe impl Sync for CharsetRecords {}

const INTERNAL: &CStr = c"INTERNAL";

/// What the two steps of one charset share.
#[derive(Clone, Copy)]
struct StepSpec {
    shlib_handle: *const GconvModule,
    modname: *const c_char,
    users: i32,
    stateful: c_int,
}

impl StepSpec {
    /// The step from `from` to `to`; `[min, max]` bytes per character on each side.
    const fn build(
        self,
        from: &'static CStr,
        to: &'static CStr,
        from_len: [c_int; 2],
        to_len: [c_int; 2],
    ) -> GconvStep {
        GconvStep {
            shlib_handle: self.shlib_handle,
            modname: self.modname,
            counter: AtomicI32::new(self.users),
            from_name: from.as_ptr(),
            to_name: to.as_ptr(),
            min_needed_from: from_len[0],
            max_needed_from: from_len[1],
            min_needed_to: to_len[0],
            max_needed_to: to_len[1],
            stateful: self.stateful,
        }
    }
}

/// Builds the records of one charset. `this` is the static being defined;
/// `module` names the gconv module glibc loads for it (`None` for built-ins).
const fn records(
    this: *const CharsetRecords,
    module: Option<&'static CStr>,
    name: &'static CStr,
    mb_max: c_int,
    stateful: bool,
    users: i32,
) -> CharsetRecords {
    // SAFETY: `this` is the address of a static, so field projections stay in bounds.
    let (module_ptr, towc, tomb) = unsafe {
        (
            &raw const (*this).module,
            &raw const (*this).towc,
            &raw const (*this).tomb,
        )
    };
    let (shlib_handle, modname, module_name) = match module {
        Some(m) => (module_ptr, m.as_ptr(), m.as_ptr()),
        None => (null(), null(), null()),
    };
    let step = StepSpec {
        shlib_handle,
        modname,
        users,
        stateful: stateful as c_int,
    };
    CharsetRecords {
        module: GconvModule {
            name: module_name,
            counter: AtomicI32::new(users),
        },
        towc: step.build(name, INTERNAL, [1, mb_max], [4, 4]),
        tomb: step.build(INTERNAL, name, [4, 4], [1, mb_max]),
        fcts: GconvFcts {
            towc,
            towc_nsteps: 1,
            tomb,
            tomb_nsteps: 1,
        },
        ctype: CtypeData {
            fcts: {
                // SAFETY: as above.
                unsafe { &raw const (*this).fcts }
            },
            outdigit_translation_needed: false,
            outdigit_bytes: [1; 10],
            outdigit_bytes_all_equal: 1,
        },
    }
}

/// The `"C"` locale's static `LC_CTYPE` record is the one built-in user.
static ASCII: CharsetRecords = records(&raw const ASCII, None, c"ANSI_X3.4-1968//", 1, false, 1);
static UTF8: CharsetRecords = records(&raw const UTF8, None, c"ISO-10646/UTF8/", 4, false, 0);
static ISO8859_1: CharsetRecords = records(
    &raw const ISO8859_1,
    Some(c"ISO8859-1"),
    c"ISO-8859-1//",
    1,
    false,
    0,
);
static ISO8859_2: CharsetRecords = records(
    &raw const ISO8859_2,
    Some(c"ISO8859-2"),
    c"ISO-8859-2//",
    1,
    false,
    0,
);
static ISO8859_9: CharsetRecords = records(
    &raw const ISO8859_9,
    Some(c"ISO8859-9"),
    c"ISO-8859-9//",
    1,
    false,
    0,
);
static EUC_JP: CharsetRecords =
    records(&raw const EUC_JP, Some(c"EUC-JP"), c"EUC-JP//", 3, false, 0);
static EUC_TW: CharsetRecords =
    records(&raw const EUC_TW, Some(c"EUC-TW"), c"EUC-TW//", 4, false, 0);
static BIG5HKSCS: CharsetRecords = records(
    &raw const BIG5HKSCS,
    Some(c"BIG5HKSCS"),
    c"BIG5-HKSCS//",
    2,
    true,
    0,
);

const fn records_of(codeset: Codeset) -> &'static CharsetRecords {
    match codeset {
        Codeset::Ascii => &ASCII,
        Codeset::Utf8 => &UTF8,
        Codeset::Iso8859_1 => &ISO8859_1,
        Codeset::Iso8859_2 => &ISO8859_2,
        Codeset::Iso8859_9 => &ISO8859_9,
        Codeset::EucJp => &EUC_JP,
        Codeset::EucTw => &EUC_TW,
        Codeset::Big5Hkscs => &BIG5HKSCS,
    }
}

/// The `LC_CTYPE` private data of locales using `codeset`.
pub(crate) const fn ctype_data(codeset: Codeset) -> &'static CtypeData {
    &records_of(codeset).ctype
}

/// Records one more (never released) locale data record using `codeset`.
pub(crate) fn acquire(codeset: Codeset) {
    let r = records_of(codeset);
    r.towc.counter.fetch_add(1, Ordering::Relaxed);
    r.tomb.counter.fetch_add(1, Ordering::Relaxed);
    if !r.towc.shlib_handle.is_null() {
        r.module.counter.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_link_up() {
        let r = records_of(Codeset::Iso8859_1);
        // SAFETY: the pointers refer to the static records checked here.
        let fcts = unsafe { &*ctype_data(Codeset::Iso8859_1).fcts };
        assert!(core::ptr::eq(fcts.towc, &r.towc));
        assert!(core::ptr::eq(fcts.tomb, &r.tomb));
        assert!(core::ptr::eq(r.towc.shlib_handle, &r.module));
        assert!(records_of(Codeset::Utf8).towc.shlib_handle.is_null());
        let before = r.towc.counter.load(Ordering::Relaxed);
        acquire(Codeset::Iso8859_1);
        assert_eq!(r.towc.counter.load(Ordering::Relaxed), before + 1);
    }
}
