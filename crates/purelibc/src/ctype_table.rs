//! `LC_CTYPE` byte tables in glibc's format: the class bitmask table and the
//! `toupper`/`tolower` maps that `<ctype.h>` macros index directly through
//! `__ctype_b_loc()`, `__ctype_toupper_loc()`, `__ctype_tolower_loc()` and the
//! `__ctype_b`/`__ctype_toupper`/`__ctype_tolower` members of `locale_t`.
//!
//! Every table spans indices -128..=255 around its published pointer: entries
//! -128..=-2 mirror bytes 128..=254 (for callers that pass a signed `char`),
//! entry -1 is `EOF` (class 0, maps to `EOF`). Tables are never freed once
//! published, because C code may keep the pointers for the life of the process.

use core::ffi::c_int;
use core::sync::atomic::{AtomicPtr, Ordering};

use purelibc_core::locale::{Codeset, LangId, LocaleSpec};
use purelibc_core::locfile::{LocFile, ctype_item};
use purelibc_core::wchar::{
    decode_iso8859_1_byte, decode_iso8859_2_byte, decode_iso8859_9_byte, iswalpha_cp, iswcntrl_cp,
    iswgraph_cp, iswlower_cp, iswprint_cp, iswpunct_cp, iswspace_cp, iswupper_cp,
};

use crate::malloc::{free, malloc};

/// glibc's `_ISbit(bit)` on a little-endian target.
#[cfg(target_endian = "little")]
const fn isbit(bit: u32) -> u16 {
    if bit < 8 {
        (1u16 << bit) << 8
    } else {
        (1u16 << bit) >> 8
    }
}

/// glibc's `_ISbit(bit)` on a big-endian target.
#[cfg(target_endian = "big")]
const fn isbit(bit: u32) -> u16 {
    1u16 << bit
}

/// `_ISupper`.
pub(crate) const IS_UPPER: u16 = isbit(0);
/// `_ISlower`.
pub(crate) const IS_LOWER: u16 = isbit(1);
/// `_ISalpha`.
pub(crate) const IS_ALPHA: u16 = isbit(2);
/// `_ISdigit`.
pub(crate) const IS_DIGIT: u16 = isbit(3);
/// `_ISxdigit`.
pub(crate) const IS_XDIGIT: u16 = isbit(4);
/// `_ISspace`.
pub(crate) const IS_SPACE: u16 = isbit(5);
/// `_ISprint`.
pub(crate) const IS_PRINT: u16 = isbit(6);
/// `_ISgraph`.
pub(crate) const IS_GRAPH: u16 = isbit(7);
/// `_ISblank`.
pub(crate) const IS_BLANK: u16 = isbit(8);
/// `_IScntrl`.
pub(crate) const IS_CNTRL: u16 = isbit(9);
/// `_ISpunct`.
pub(crate) const IS_PUNCT: u16 = isbit(10);
/// `_ISalnum`.
pub(crate) const IS_ALNUM: u16 = isbit(11);

/// Entries per table: indices -128..=255.
const ENTRIES: usize = 384;
/// Position of index 0 inside a table.
const ZERO: usize = 128;

/// One locale's byte tables.
#[repr(C)]
pub(crate) struct CtypeTables {
    class: [u16; ENTRIES],
    toupper: [i32; ENTRIES],
    tolower: [i32; ENTRIES],
}

/// Published pointers to a locale's tables, each addressing index 0.
#[derive(Clone, Copy)]
pub(crate) struct CtypePtrs {
    pub(crate) class: *const u16,
    pub(crate) toupper: *const i32,
    pub(crate) tolower: *const i32,
}

impl CtypeTables {
    const fn ptrs(&'static self) -> CtypePtrs {
        CtypePtrs {
            class: self.class.as_ptr().wrapping_add(ZERO),
            toupper: self.toupper.as_ptr().wrapping_add(ZERO),
            tolower: self.tolower.as_ptr().wrapping_add(ZERO),
        }
    }

    /// Copies bytes 128..=254 below index 0 and makes index -1 `EOF`, as glibc's
    /// `localedef` does.
    const fn mirror(&mut self) {
        let mut i = 0;
        while i < ZERO - 1 {
            self.class[i] = self.class[i + 256];
            self.toupper[i] = self.toupper[i + 256];
            self.tolower[i] = self.tolower[i + 256];
            i += 1;
        }
        self.class[ZERO - 1] = 0;
        self.toupper[ZERO - 1] = -1;
        self.tolower[ZERO - 1] = -1;
    }
}

/// Class bits of ASCII byte `b` in every glibc locale.
const fn ascii_class(b: u8) -> u16 {
    let mut m = 0;
    if b < 0x20 || b == 0x7f {
        m |= IS_CNTRL;
    }
    if b == b' ' || (b >= b'\t' && b <= b'\r') {
        m |= IS_SPACE;
    }
    if b == b' ' || b == b'\t' {
        m |= IS_BLANK;
    }
    if b >= 0x20 && b < 0x7f {
        m |= IS_PRINT;
    }
    if b > 0x20 && b < 0x7f {
        m |= IS_GRAPH;
    }
    if b.is_ascii_uppercase() {
        m |= IS_UPPER | IS_ALPHA | IS_ALNUM;
    } else if b.is_ascii_lowercase() {
        m |= IS_LOWER | IS_ALPHA | IS_ALNUM;
    } else if b.is_ascii_digit() {
        m |= IS_DIGIT | IS_ALNUM;
    } else if b > 0x20 && b < 0x7f {
        m |= IS_PUNCT;
    }
    if b.is_ascii_hexdigit() {
        m |= IS_XDIGIT;
    }
    m
}

const fn build_c() -> CtypeTables {
    let mut t = CtypeTables {
        class: [0; ENTRIES],
        toupper: [0; ENTRIES],
        tolower: [0; ENTRIES],
    };
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        t.class[ZERO + i] = if b.is_ascii() { ascii_class(b) } else { 0 };
        t.toupper[ZERO + i] = b.to_ascii_uppercase() as i32;
        t.tolower[ZERO + i] = b.to_ascii_lowercase() as i32;
        i += 1;
    }
    t.mirror();
    t
}

/// The `"C"`/`"POSIX"` locale's tables (glibc's `_nl_C_LC_CTYPE_*`).
///
/// Named so the exported `__ctype_b` / `__ctype_toupper` / `__ctype_tolower`
/// compatibility pointers can address the mid-table (index 0) slots via asm.
#[used]
pub(crate) static C_TABLES: CtypeTables = build_c();

const _: () = {
    assert!(ZERO * core::mem::size_of::<u16>() == 256);
    assert!(core::mem::size_of::<[u16; ENTRIES]>() + ZERO * core::mem::size_of::<i32>() == 1280);
    assert!(
        core::mem::size_of::<[u16; ENTRIES]>()
            + core::mem::size_of::<[i32; ENTRIES]>()
            + ZERO * core::mem::size_of::<i32>()
            == 2816
    );
};

/// Pointers to the `"C"` locale's tables.
pub(crate) const fn c_ptrs() -> CtypePtrs {
    C_TABLES.ptrs()
}

/// Single-byte decoder of `codeset`, or `None` when bytes 0x80..=0xFF are not
/// complete characters (multibyte encodings and 7-bit ASCII).
fn single_byte_decoder(codeset: Codeset) -> Option<fn(u8) -> u32> {
    match codeset {
        Codeset::Iso8859_1 => Some(decode_iso8859_1_byte),
        Codeset::Iso8859_2 => Some(decode_iso8859_2_byte),
        Codeset::Iso8859_9 => Some(decode_iso8859_9_byte),
        _ => None,
    }
}

/// Builds the tables of a locale without a compiled `LC_CTYPE` file from its
/// built-in charset: ASCII as in every glibc locale, bytes 0x80..=0xFF by the
/// Unicode classes and case pairs of the character they encode, keeping only
/// case pairs that stay single bytes (as `localedef` does).
fn build_for(spec: LocaleSpec, out: &mut CtypeTables) {
    *out = build_c();
    let turkish = spec.lang == LangId::Tr;
    let Some(decode) = single_byte_decoder(spec.codeset) else {
        return;
    };
    let to_byte = |wc: u32| -> Option<u8> {
        if wc < 0x80 {
            u8::try_from(wc).ok()
        } else {
            (0x80..=0xffu8).find(|&b| decode(b) == wc)
        }
    };
    for b in 0x80..=0xffu8 {
        let wc = decode(b);
        let mut m = 0;
        if iswupper_cp(wc) {
            m |= IS_UPPER;
        }
        if iswlower_cp(wc) {
            m |= IS_LOWER;
        }
        if iswalpha_cp(wc) {
            m |= IS_ALPHA | IS_ALNUM;
        }
        if iswspace_cp(wc) {
            m |= IS_SPACE;
        }
        if iswprint_cp(wc) {
            m |= IS_PRINT;
        }
        if iswgraph_cp(wc) {
            m |= IS_GRAPH;
        }
        if iswcntrl_cp(wc) {
            m |= IS_CNTRL;
        }
        if iswpunct_cp(wc) {
            m |= IS_PUNCT;
        }
        let idx = ZERO + usize::from(b);
        out.class[idx] = m;
        let up = purelibc_core::wchar::towupper_cp(wc);
        let low = purelibc_core::wchar::towlower_cp(wc);
        out.toupper[idx] = i32::from(to_byte(up).unwrap_or(b));
        out.tolower[idx] = i32::from(to_byte(low).unwrap_or(b));
    }
    if turkish {
        // tr_TR: toupper (<U0069>,<U0130>) and tolower (<U0049>,<U0131>).
        if let Some(dotted_upper_i) = to_byte(0x130) {
            out.toupper[ZERO + usize::from(b'i')] = i32::from(dotted_upper_i);
        }
        if let Some(dotless_lower_i) = to_byte(0x131) {
            out.tolower[ZERO + usize::from(b'I')] = i32::from(dotless_lower_i);
        }
    }
    out.mirror();
}

/// Generated tables, one per (charset, Turkish case rules) pair.
static GENERATED: [AtomicPtr<CtypeTables>; 16] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; 16];

fn generated_slot(spec: LocaleSpec) -> usize {
    let codeset = match spec.codeset {
        Codeset::Ascii => 0,
        Codeset::Utf8 => 1,
        Codeset::Iso8859_1 => 2,
        Codeset::Iso8859_2 => 3,
        Codeset::Iso8859_9 => 4,
        Codeset::EucJp => 5,
        Codeset::EucTw => 6,
        Codeset::Big5Hkscs => 7,
    };
    codeset * 2 + usize::from(spec.lang == LangId::Tr)
}

/// Tables of a locale without a compiled `LC_CTYPE` file; `None` only when the
/// allocation for a not-yet-built table fails.
fn generated_ptrs(spec: LocaleSpec) -> Option<CtypePtrs> {
    if single_byte_decoder(spec.codeset).is_none() {
        return Some(c_ptrs());
    }
    let slot = &GENERATED[generated_slot(spec)];
    let existing = slot.load(Ordering::Acquire);
    if !existing.is_null() {
        // SAFETY: published tables are fully built and never freed.
        return Some(unsafe { &*existing }.ptrs());
    }
    let fresh = malloc(core::mem::size_of::<CtypeTables>()).cast::<CtypeTables>();
    if fresh.is_null() {
        return None;
    }
    // SAFETY: `fresh` is a new allocation sized and aligned for `CtypeTables`
    // (malloc alignment exceeds 4); it is fully written before use.
    unsafe {
        fresh.write(build_c());
        build_for(spec, &mut *fresh);
    }
    match slot.compare_exchange(
        core::ptr::null_mut(),
        fresh,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        // SAFETY: `fresh` is now published and never freed.
        Ok(_) => Some(unsafe { &*fresh }.ptrs()),
        Err(winner) => {
            // SAFETY: `fresh` was never published.
            unsafe { free(fresh.cast()) };
            // SAFETY: `winner` is a published, never-freed table.
            Some(unsafe { &*winner }.ptrs())
        }
    }
}

/// The 384-entry table of `T` at item `index` of `file`, as a pointer to its
/// index 0, if the item exists, is long enough and is aligned for `T`.
fn file_table<T>(file: &'static LocFile, index: usize) -> Option<*const T> {
    let bytes = file.tail(index)?;
    let ptr = bytes.as_ptr();
    (bytes.len() >= ENTRIES * core::mem::size_of::<T>()
        && ptr.addr() % core::mem::align_of::<T>() == 0)
        .then(|| ptr.cast::<T>().wrapping_add(ZERO))
}

/// Tables of a compiled `LC_CTYPE` file, straight from its mapped image (as
/// glibc's `__ctype_init` uses them).
fn file_ptrs(file: &'static LocFile) -> Option<CtypePtrs> {
    Some(CtypePtrs {
        class: file_table::<u16>(file, ctype_item::CLASS)?,
        toupper: file_table::<i32>(file, ctype_item::TOUPPER)?,
        tolower: file_table::<i32>(file, ctype_item::TOLOWER)?,
    })
}

/// Tables of an `LC_CTYPE` category: the compiled file when it carries them,
/// otherwise generated from the built-in charset. `None` on allocation failure.
pub(crate) fn ptrs_for(file: Option<&'static LocFile>, spec: LocaleSpec) -> Option<CtypePtrs> {
    file.and_then(file_ptrs).or_else(|| generated_ptrs(spec))
}

/// Class bits of `c` in `class` (0 outside -128..=255, where glibc would read out
/// of bounds).
#[inline]
pub(crate) fn class_at(class: *const u16, c: c_int) -> c_int {
    if (-128..=255).contains(&c) {
        // SAFETY: every published class table spans indices -128..=255.
        c_int::from(unsafe { *class.offset(c as isize) })
    } else {
        0
    }
}

/// `map[c]` for a `toupper`/`tolower` table (`c` itself outside -128..=255).
#[inline]
pub(crate) fn map_at(map: *const i32, c: c_int) -> c_int {
    if (-128..=255).contains(&c) {
        // SAFETY: every published map spans indices -128..=255.
        unsafe { *map.offset(c as isize) }
    } else {
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_tables_match_the_scalar_classifiers() {
        let p = c_ptrs();
        for c in -128..=255 {
            let b = class_at(p.class, c);
            let core = |f: fn(c_int) -> c_int, bit: u16| {
                let expect = if c >= 0 { f(c) != 0 } else { false };
                assert_eq!(b & c_int::from(bit) != 0, expect, "c={c} bit={bit:#x}");
            };
            if c < 0 {
                assert_eq!(b, 0, "negative index {c} of the C locale");
                continue;
            }
            core(purelibc_core::ctype::isalpha, IS_ALPHA);
            core(purelibc_core::ctype::isdigit, IS_DIGIT);
            core(purelibc_core::ctype::isxdigit, IS_XDIGIT);
            core(purelibc_core::ctype::isspace, IS_SPACE);
            core(purelibc_core::ctype::isprint, IS_PRINT);
            core(purelibc_core::ctype::isgraph, IS_GRAPH);
            core(purelibc_core::ctype::isblank, IS_BLANK);
            core(purelibc_core::ctype::iscntrl, IS_CNTRL);
            core(purelibc_core::ctype::ispunct, IS_PUNCT);
            core(purelibc_core::ctype::isalnum, IS_ALNUM);
            core(purelibc_core::ctype::isupper, IS_UPPER);
            core(purelibc_core::ctype::islower, IS_LOWER);
        }
        assert_eq!(map_at(p.toupper, -1), -1);
        assert_eq!(map_at(p.tolower, -1), -1);
        assert_eq!(map_at(p.toupper, c_int::from(b'q')), c_int::from(b'Q'));
        assert_eq!(map_at(p.tolower, -128), 128);
        assert_eq!(map_at(p.toupper, 1000), 1000);
    }

    #[test]
    fn glibc_bit_values() {
        assert_eq!(IS_UPPER, 0x0100);
        assert_eq!(IS_ALPHA, 0x0400);
        assert_eq!(IS_GRAPH, 0x8000);
        assert_eq!(IS_BLANK, 0x0001);
        assert_eq!(IS_ALNUM, 0x0008);
    }

    #[test]
    fn latin1_and_turkish_tables() {
        let latin1 = generated_ptrs(LocaleSpec {
            codeset: Codeset::Iso8859_1,
            lang: LangId::De,
        })
        .expect("table");
        assert_ne!(class_at(latin1.class, 0xe4) & c_int::from(IS_ALPHA), 0);
        assert_eq!(map_at(latin1.toupper, 0xe4), 0xc4);
        assert_eq!(class_at(latin1.class, -28), class_at(latin1.class, 0xe4));
        assert_eq!(map_at(latin1.toupper, -1), -1);
        let turkish = generated_ptrs(LocaleSpec {
            codeset: Codeset::Iso8859_9,
            lang: LangId::Tr,
        })
        .expect("table");
        assert_eq!(map_at(turkish.toupper, c_int::from(b'i')), 0xdd);
        assert_eq!(map_at(turkish.tolower, c_int::from(b'I')), 0xfd);
    }
}
