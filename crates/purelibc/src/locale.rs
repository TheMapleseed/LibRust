//! Locale and language-information routines (`<locale.h>`, `<langinfo.h>`).
//!
//! Locales are real: `setlocale`/`newlocale` resolve a name to compiled glibc locale
//! files (`<dir>/<name>/LC_CTYPE`, ...) found through `LOCPATH` and `/usr/lib/locale`,
//! map them read-only, and answer `nl_langinfo`/`localeconv` straight from them.
//! The `"C"`/`"POSIX"` locale and `"C.UTF-8"` are built in, and a name with a
//! built-in charset table but no files keeps working from that table.

#![allow(non_camel_case_types)]

use core::ffi::{CStr, c_char, c_int, c_uint};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, Ordering};

pub use purelibc_core::locale::{
    ABDAY_1, ABDAY_2, ABDAY_3, ABDAY_4, ABDAY_5, ABDAY_6, ABDAY_7, ABMON_1, ABMON_2, ABMON_3,
    ABMON_4, ABMON_5, ABMON_6, ABMON_7, ABMON_8, ABMON_9, ABMON_10, ABMON_11, ABMON_12, ALT_DIGITS,
    AM_STR, CODESET, CRNCYSTR, D_FMT, D_T_FMT, DAY_1, DAY_2, DAY_3, DAY_4, DAY_5, DAY_6, DAY_7,
    ERA, ERA_D_FMT, ERA_D_T_FMT, ERA_T_FMT, LC_ADDRESS, LC_ALL, LC_ALL_MASK, LC_COLLATE,
    LC_COLLATE_MASK, LC_CTYPE, LC_CTYPE_MASK, LC_IDENTIFICATION, LC_MEASUREMENT, LC_MESSAGES,
    LC_MESSAGES_MASK, LC_MONETARY, LC_MONETARY_MASK, LC_NAME, LC_NUMERIC, LC_NUMERIC_MASK,
    LC_PAPER, LC_TELEPHONE, LC_TIME, LC_TIME_MASK, MON_1, MON_2, MON_3, MON_4, MON_5, MON_6, MON_7,
    MON_8, MON_9, MON_10, MON_11, MON_12, NOEXPR, PM_STR, RADIXCHAR, T_FMT, T_FMT_AMPM, THOUSEP,
    YESEXPR, lconv, nl_item,
};
use purelibc_core::locale::{
    Codeset, LangId, LocaleSpec, codeset_from_name, lang_from_locale_name, langinfo_cstr_spec,
    parse_locale_spec,
};
use purelibc_core::locfile::{LocFile, normalize_codeset, split_locale_name};
use purelibc_core::scanf::LocaleDigits;
use purelibc_core::strtod::NumFormat;
use purelibc_core::timefmt::{CaseMap, TimeLocale};
use purelibc_core::wchar::{
    decode_iso8859_1_byte, decode_iso8859_2_byte, decode_iso8859_9_byte, towlower_cp, towupper_cp,
    wcrtomb_slice_codeset,
};

use crate::ctype_table::CtypePtrs;
use crate::errno::{EINVAL, ENOENT, ENOMEM, set_errno};
use crate::ffi::cstr;
use crate::malloc::{free, malloc};
use crate::sync::SpinLock;

/// Sentinel returned by `uselocale` for the process-global locale.
pub const LC_GLOBAL_LOCALE: locale_t = (-1isize) as locale_t;

/// Opaque locale handle (`locale_t`).
pub type locale_t = *mut LocaleObject;

/// Number of locale category slots (`LC_CTYPE` .. `LC_IDENTIFICATION`, with `LC_ALL`
/// occupying an unused slot so category numbers index the array directly).
const NCAT: usize = 13;

/// Locale file name of each category (`LC_ALL` has none).
const CATEGORY_NAMES: [&str; NCAT] = [
    "LC_CTYPE",
    "LC_NUMERIC",
    "LC_TIME",
    "LC_COLLATE",
    "LC_MONETARY",
    "LC_MESSAGES",
    "LC_ALL",
    "LC_PAPER",
    "LC_NAME",
    "LC_ADDRESS",
    "LC_TELEPHONE",
    "LC_MEASUREMENT",
    "LC_IDENTIFICATION",
];

/// Directory name of locale category `category` (`"LC_MESSAGES"`, ...), or `None`
/// for `LC_ALL` and out-of-range values.
pub(crate) fn category_dir_name(category: c_int) -> Option<&'static str> {
    let index = usize::try_from(category).ok()?;
    (index < NCAT && category != LC_ALL).then(|| CATEGORY_NAMES[index])
}

/// Index of the `CODESET` item inside `LC_CTYPE`.
const CTYPE_CODESET_INDEX: usize = 14;
/// Default directory searched for locale directories.
const DEFAULT_LOCALE_DIR: &[u8] = b"/usr/lib/locale";
/// Longest path the loader will build.
const PATH_MAX_LOCALE: usize = 4096;

/// `LocaleData::alloc` values (glibc's `ld_malloced`, `ld_mapped`).
const LD_BUILTIN: c_int = 0;
const LD_MAPPED: c_int = 1;
/// `LocaleData::usage_count` of records that are never released.
const UNDELETABLE: c_uint = c_uint::MAX;

/// Data of one locale category, laid out like glibc's `struct __locale_data`
/// (without its trailing item array): what glibc's internal headers expect to
/// find behind `locale_t->__locales[category]`.
#[repr(C)]
pub struct LocaleData {
    name: *const c_char,
    filedata: *const u8,
    filesize: i64,
    alloc: c_int,
    /// `LC_CTYPE`: the charset's [`crate::gconv::CtypeData`]; null otherwise.
    private: *const crate::gconv::CtypeData,
    usage_count: c_uint,
    use_translit: c_int,
    nstrings: c_uint,
}

// SAFETY: records are immutable once published and only point to `'static`
// data (interned names, mapped files, static charset records).
unsafe impl Sync for LocaleData {}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::offset_of!(LocaleData, filesize) == 16);
    assert!(core::mem::offset_of!(LocaleData, private) == 32);
    assert!(core::mem::offset_of!(LocaleData, nstrings) == 48);
    assert!(core::mem::offset_of!(LocaleObject, head) == 0);
};

impl LocaleData {
    const fn new(
        category: usize,
        name: &'static CStr,
        file: Option<&'static LocFile>,
        codeset: Codeset,
    ) -> Self {
        let (filedata, filesize, alloc, nstrings) = match file {
            Some(f) => (
                f.image().as_ptr(),
                f.image().len() as i64,
                LD_MAPPED,
                f.len() as c_uint,
            ),
            None => (core::ptr::null(), 0, LD_BUILTIN, 0),
        };
        LocaleData {
            name: name.as_ptr(),
            filedata,
            filesize,
            alloc,
            private: if category == LC_CTYPE as usize {
                crate::gconv::ctype_data(codeset)
            } else {
                core::ptr::null()
            },
            usage_count: UNDELETABLE,
            // glibc's built-in "C" locale transliterates; loaded locales do not.
            use_translit: file.is_none() as c_int,
            nstrings,
        }
    }
}

/// The `"C"` locale's records (`LC_ALL` has none).
static C_DATA: [LocaleData; NCAT] = {
    let mut i = 0;
    let mut data = [const { LocaleData::new(0, c"C", None, Codeset::Ascii) }; NCAT];
    while i < NCAT {
        data[i] = LocaleData::new(i, c"C", None, Codeset::Ascii);
        i += 1;
    }
    data
};

/// One category of a locale: its name, compiled data if any, the built-in
/// charset/language fallback used when there is no data file, and its
/// glibc-shaped data record (`None` only for the `LC_ALL` slot).
#[derive(Clone, Copy)]
struct CatData {
    name: &'static CStr,
    file: Option<&'static LocFile>,
    spec: LocaleSpec,
    data: Option<&'static LocaleData>,
}

/// The `"C"` locale's category `category`.
const fn c_cat(category: usize) -> CatData {
    CatData {
        name: c"C",
        file: None,
        spec: LocaleSpec::c(),
        data: if category == LC_ALL as usize {
            None
        } else {
            Some(&C_DATA[category])
        },
    }
}

const C_CATS: [CatData; NCAT] = {
    let mut i = 0;
    let mut cats = [c_cat(0); NCAT];
    while i < NCAT {
        cats[i] = c_cat(i);
        i += 1;
    }
    cats
};

/// glibc's public `struct __locale_struct`: the head of every `locale_t`, read
/// directly by `<ctype.h>` macros such as `isalpha_l`.
#[repr(C)]
pub struct LocaleHead {
    /// Per-category data records (`__locales`).
    pub(crate) locales: [Option<&'static LocaleData>; NCAT],
    /// `LC_CTYPE` class table, indexable from -128 to 255 (`__ctype_b`).
    pub(crate) ctype_b: *const u16,
    /// `LC_CTYPE` lower-case map, indexable from -128 to 255 (`__ctype_tolower`).
    pub(crate) ctype_tolower: *const i32,
    /// `LC_CTYPE` upper-case map, indexable from -128 to 255 (`__ctype_toupper`).
    pub(crate) ctype_toupper: *const i32,
    /// Category names (`__names`).
    pub(crate) names: [*const c_char; NCAT],
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<LocaleHead>() == 232);
    assert!(core::mem::offset_of!(LocaleHead, ctype_b) == 104);
    assert!(core::mem::offset_of!(LocaleHead, names) == 128);
};

impl LocaleHead {
    const fn new(cats: &[CatData; NCAT], ctype: CtypePtrs) -> Self {
        let mut locales = [None; NCAT];
        let mut names = [core::ptr::null(); NCAT];
        let mut i = 0;
        while i < NCAT {
            locales[i] = cats[i].data;
            names[i] = cats[i].name.as_ptr();
            i += 1;
        }
        Self {
            locales,
            ctype_b: ctype.class,
            ctype_tolower: ctype.tolower,
            ctype_toupper: ctype.toupper,
            names,
        }
    }
}

/// Internal locale representation backing `locale_t`.
///
/// Immutable once built: every pointer inside refers to `'static` data (interned
/// names, mapped locale files, string literals, never-freed ctype tables).
#[repr(C)]
pub struct LocaleObject {
    /// glibc's public part, first so a `locale_t` is a `struct __locale_struct *`.
    head: LocaleHead,
    cats: [CatData; NCAT],
    spec: LocaleSpec,
    conv: lconv,
    managed: bool,
    /// Link in the list of interned (`setlocale`) objects; null otherwise.
    next: *mut LocaleObject,
}

// SAFETY: a `LocaleObject` is never mutated after construction (the intern link is
// written once under the registry lock before the object is published), and all
// pointers it holds are to immutable `'static` data.
unsafe impl Sync for LocaleObject {}
// SAFETY: see the `Sync` justification; the object owns no thread-bound state.
unsafe impl Send for LocaleObject {}

impl LocaleObject {
    /// Returns the codeset of this locale.
    #[inline]
    pub fn codeset(&self) -> Codeset {
        self.spec.codeset
    }

    /// Returns the language identifier of this locale.
    #[inline]
    pub fn lang(&self) -> LangId {
        self.spec.lang
    }

    /// Returns `true` if this locale uses UTF-8 encoding.
    #[inline]
    pub fn is_utf8(&self) -> bool {
        self.spec.is_utf8()
    }

    /// Built-in fallback spec (charset and language) of `category`.
    #[inline]
    pub(crate) fn category_spec(&self, category: c_int) -> LocaleSpec {
        self.cats[category as usize].spec
    }

    /// Name of the locale selected for `category` (what `setlocale(category, NULL)`
    /// reports for a single category).
    #[inline]
    pub(crate) fn category_name(&self, category: c_int) -> &'static CStr {
        self.cats[category as usize].name
    }

    /// `nl_langinfo(CODESET)` of this locale.
    pub(crate) fn codeset_name(&self) -> &'static CStr {
        // SAFETY: `langinfo` returns a NUL-terminated string in a literal or in
        // mapped locale data, both of which live for the rest of the process.
        unsafe { CStr::from_ptr(self.langinfo(CODESET)) }
    }

    /// This locale's `LC_CTYPE` byte tables (`__ctype_b`, `__ctype_toupper`,
    /// `__ctype_tolower`), each pointing at index 0 of a -128..=255 table.
    #[inline]
    pub(crate) fn ctype_tables(&self) -> CtypePtrs {
        CtypePtrs {
            class: self.head.ctype_b,
            toupper: self.head.ctype_toupper,
            tolower: self.head.ctype_tolower,
        }
    }

    /// Compiled data of `category`, if the locale has any.
    #[inline]
    pub(crate) fn file(&self, category: c_int) -> Option<&'static LocFile> {
        self.cats[category as usize].file
    }

    /// Number syntax of `LC_NUMERIC` (radix, thousands separator, grouping).
    pub(crate) fn numeric_format(&self) -> NumFormat<'static> {
        match self.file(LC_NUMERIC) {
            Some(f) => NumFormat {
                radix: f.string(0).unwrap_or(b"."),
                thousands: f.string(1).unwrap_or(b""),
                grouping: f.string(2).unwrap_or(b""),
            },
            None => NumFormat::C,
        }
    }

    /// `LC_NUMERIC`'s wide radix and thousands separator
    /// (`_NL_NUMERIC_DECIMAL_POINT_WC`, `_NL_NUMERIC_THOUSANDS_SEP_WC`); the
    /// separator is 0 when the locale has none.
    pub(crate) fn numeric_wide(&self) -> (u32, u32) {
        match self.file(LC_NUMERIC) {
            Some(f) => (f.word(3).unwrap_or(u32::from(b'.')), f.word(4).unwrap_or(0)),
            None => (u32::from(b'.'), 0),
        }
    }

    /// `LC_TIME` data of this locale for `strftime`/`strptime`.
    pub(crate) fn time_locale(&self) -> TimeLocale {
        TimeLocale::with_file(
            self.file(LC_TIME).copied(),
            self.category_spec(LC_TIME).lang,
        )
    }

    /// Case folding of this locale's `LC_CTYPE` for narrow or wide characters.
    pub(crate) fn case_map(&self, wide: bool) -> LocaleCase {
        LocaleCase {
            codeset: self.category_spec(LC_CTYPE).codeset,
            wide,
        }
    }

    /// Digit representations the `scanf` `I` flag accepts in this locale: the
    /// `LC_CTYPE` `indigits` levels, then the `to_inpunct` image of `0`-`9`.
    ///
    /// `wide` selects the wide-character tables, encoded as UTF-8 to match the
    /// transcoded input of the wide `scanf` family; otherwise the multibyte tables
    /// of the locale's own charset are used.
    pub(crate) fn scan_digits(&self, wide: bool) -> LocaleDigits {
        let Some(file) = self.file(LC_CTYPE) else {
            return LocaleDigits::ascii();
        };
        let mut digits = LocaleDigits::empty();
        let mut enc = [[0u8; 4]; 10];
        let mut lens = [0usize; 10];
        let push = |digits: &mut LocaleDigits, enc: &[[u8; 4]; 10], lens: &[usize; 10]| {
            let level: [&[u8]; 10] = core::array::from_fn(|n| &enc[n][..lens[n]]);
            digits.push_level(&level)
        };
        let utf8 = |wc: u32, out: &mut [u8; 4]| -> Option<usize> {
            Some(char::from_u32(wc)?.encode_utf8(out).len())
        };
        if wide {
            'levels: for level in 0..file.indigits_wc_len() {
                for n in 0..10 {
                    let Some(len) = file
                        .indigit_wc(n, level)
                        .and_then(|wc| utf8(wc, &mut enc[n]))
                    else {
                        break 'levels;
                    };
                    lens[n] = len;
                }
                if !push(&mut digits, &enc, &lens) {
                    break;
                }
            }
        } else {
            'levels: for level in 0..file.indigits_mb_len() {
                let mut level_digits: [&[u8]; 10] = [b""; 10];
                for (n, slot) in level_digits.iter_mut().enumerate() {
                    let Some(d) = file.indigit_mb(n, level) else {
                        break 'levels;
                    };
                    *slot = d;
                }
                if !digits.push_level(&level_digits) {
                    break;
                }
            }
        }
        if let Some(map) = file.ctype_map_item(b"to_inpunct") {
            let codeset = self.category_spec(LC_CTYPE).codeset;
            let mut complete = true;
            for n in 0..10 {
                let wc = file.ctype_map_apply(map, u32::from(b'0') + n as u32);
                let len = if wide {
                    utf8(wc, &mut enc[n])
                } else {
                    wcrtomb_slice_codeset(wc, codeset, &mut enc[n])
                };
                match len {
                    Some(len) => lens[n] = len,
                    None => {
                        complete = false;
                        break;
                    }
                }
            }
            if complete {
                let _ = push(&mut digits, &enc, &lens);
            }
        }
        if digits.levels() == 0 {
            return LocaleDigits::ascii();
        }
        digits
    }

    /// `nl_langinfo` value of `item` in this locale.
    fn langinfo(&self, item: nl_item) -> *mut c_char {
        let category = item >> 16;
        let index = (item & 0xffff) as usize;
        if !(0..NCAT as c_int).contains(&category) || category == LC_ALL {
            return c"".as_ptr().cast_mut();
        }
        let cat = &self.cats[category as usize];
        if let Some(p) = cat.file.and_then(|f| f.item_ptr(index)) {
            return p.cast::<c_char>().cast_mut();
        }
        langinfo_cstr_spec(item, cat.spec).as_ptr().cast_mut()
    }
}

const CHAR_MAX_VAL: c_char = c_char::MAX;

const C_LCONV: lconv = lconv {
    decimal_point: c".".as_ptr().cast_mut(),
    thousands_sep: c"".as_ptr().cast_mut(),
    grouping: c"".as_ptr().cast_mut(),
    int_curr_symbol: c"".as_ptr().cast_mut(),
    currency_symbol: c"".as_ptr().cast_mut(),
    mon_decimal_point: c"".as_ptr().cast_mut(),
    mon_thousands_sep: c"".as_ptr().cast_mut(),
    mon_grouping: c"".as_ptr().cast_mut(),
    positive_sign: c"".as_ptr().cast_mut(),
    negative_sign: c"".as_ptr().cast_mut(),
    int_frac_digits: CHAR_MAX_VAL,
    frac_digits: CHAR_MAX_VAL,
    p_cs_precedes: CHAR_MAX_VAL,
    p_sep_by_space: CHAR_MAX_VAL,
    n_cs_precedes: CHAR_MAX_VAL,
    n_sep_by_space: CHAR_MAX_VAL,
    p_sign_posn: CHAR_MAX_VAL,
    n_sign_posn: CHAR_MAX_VAL,
    int_p_cs_precedes: CHAR_MAX_VAL,
    int_p_sep_by_space: CHAR_MAX_VAL,
    int_n_cs_precedes: CHAR_MAX_VAL,
    int_n_sep_by_space: CHAR_MAX_VAL,
    int_p_sign_posn: CHAR_MAX_VAL,
    int_n_sign_posn: CHAR_MAX_VAL,
};

/// The built-in `"C"` locale.
static C_OBJ: LocaleObject = LocaleObject {
    head: LocaleHead::new(&C_CATS, crate::ctype_table::c_ptrs()),
    cats: C_CATS,
    spec: LocaleSpec::c(),
    conv: C_LCONV,
    managed: false,
    next: null_mut(),
};

/// The process-global locale (`setlocale`); null means [`C_OBJ`].
static GLOBAL_OBJ: AtomicPtr<LocaleObject> = AtomicPtr::new(null_mut());

// ── Registry of interned names, mapped files and global locale objects ──────

/// Interned NUL-terminated name; the bytes follow the header.
#[repr(C)]
struct NameNode {
    next: *mut NameNode,
    len: usize,
}

/// Cached mapped locale file; the path key bytes follow the header.
#[repr(C)]
struct FileNode {
    next: *mut FileNode,
    category: c_int,
    key_len: usize,
    file: LocFile,
}

/// Cached data record of one category of a named locale.
#[repr(C)]
struct DataNode {
    next: *mut DataNode,
    category: c_int,
    file: *const LocFile,
    data: LocaleData,
}

struct Registry {
    names: *mut NameNode,
    files: *mut FileNode,
    data: *mut DataNode,
    objects: *mut LocaleObject,
}

// SAFETY: the registry only holds pointers to leaked, immutable nodes and is
// accessed exclusively under its `SpinLock`.
unsafe impl Send for Registry {}

static REGISTRY: SpinLock<Registry> = SpinLock::new(Registry {
    names: null_mut(),
    files: null_mut(),
    data: null_mut(),
    objects: null_mut(),
});

/// Returns the shared data record of `category` for the interned locale `name`,
/// creating it on first use.
fn intern_data(
    category: c_int,
    name: &'static CStr,
    file: Option<&'static LocFile>,
    codeset: Codeset,
) -> Option<&'static LocaleData> {
    let file_ptr = file.map_or(core::ptr::null(), core::ptr::from_ref);
    let mut reg = REGISTRY.lock();
    let mut node = reg.data;
    while !node.is_null() {
        // SAFETY: data nodes are leaked and immutable.
        let n = unsafe { &*node };
        if n.category == category && n.file == file_ptr && n.data.name == name.as_ptr() {
            return Some(&n.data);
        }
        node = n.next;
    }
    let raw = malloc(core::mem::size_of::<DataNode>()).cast::<DataNode>();
    if raw.is_null() {
        return None;
    }
    if category == LC_CTYPE {
        crate::gconv::acquire(codeset);
    }
    // SAFETY: `raw` is a fresh, suitably sized and aligned allocation.
    unsafe {
        raw.write(DataNode {
            next: reg.data,
            category,
            file: file_ptr,
            data: LocaleData::new(category as usize, name, file, codeset),
        });
    }
    reg.data = raw;
    // SAFETY: leaked and immutable from here on.
    Some(unsafe { &(*raw).data })
}

/// Interns `bytes` (which must not contain NUL) as a `'static` C string.
fn intern_name(bytes: &[u8]) -> Option<&'static CStr> {
    if bytes.contains(&0) {
        return None;
    }
    if bytes == b"C" {
        return Some(c"C");
    }
    let mut reg = REGISTRY.lock();
    let mut node = reg.names;
    while !node.is_null() {
        // SAFETY: nodes are leaked allocations that stay valid for the process lifetime.
        let n = unsafe { &*node };
        // SAFETY: `len + 1` bytes (including NUL) follow the header.
        let data = unsafe { core::slice::from_raw_parts(node.add(1).cast::<u8>(), n.len) };
        if data == bytes {
            // SAFETY: the stored bytes end with a NUL right after `len`.
            return Some(unsafe { CStr::from_ptr(node.add(1).cast::<c_char>()) });
        }
        node = n.next;
    }
    let size = core::mem::size_of::<NameNode>() + bytes.len() + 1;
    let raw = malloc(size).cast::<NameNode>();
    if raw.is_null() {
        return None;
    }
    // SAFETY: `raw` is a fresh allocation of `size` bytes, aligned for `NameNode`.
    unsafe {
        raw.write(NameNode {
            next: reg.names,
            len: bytes.len(),
        });
        let dst = raw.add(1).cast::<u8>();
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        dst.add(bytes.len()).write(0);
    }
    reg.names = raw;
    // SAFETY: the NUL was just written; the allocation is never freed.
    Some(unsafe { CStr::from_ptr(raw.add(1).cast::<c_char>()) })
}

/// Fixed-capacity path builder (no allocation).
struct PathBuf {
    buf: [u8; PATH_MAX_LOCALE],
    len: usize,
}

impl PathBuf {
    fn new() -> Self {
        Self {
            buf: [0; PATH_MAX_LOCALE],
            len: 0,
        }
    }

    /// Appends `s`; `false` if it does not fit (leaving room for a NUL).
    fn push(&mut self, s: &[u8]) -> bool {
        if self.len + s.len() + 1 > self.buf.len() {
            return false;
        }
        self.buf[self.len..self.len + s.len()].copy_from_slice(s);
        self.len += s.len();
        true
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// NUL-terminates in place and returns a C pointer.
    fn as_cptr(&mut self) -> *const c_char {
        self.buf[self.len] = 0;
        self.buf.as_ptr().cast()
    }
}

/// Maps the locale file at `path`, or returns the cached mapping.
fn load_file(path: &mut PathBuf, category: c_int) -> Option<&'static LocFile> {
    use crate::fcntl::{O_CLOEXEC, O_RDONLY, open};
    use crate::sys::mman::{MAP_FAILED, MAP_PRIVATE, PROT_READ, mmap, munmap};
    use crate::sys::stat::fstat;
    use crate::types::stat;
    use crate::unistd::close;

    let mut reg = REGISTRY.lock();
    let key = path.as_bytes();
    let mut node = reg.files;
    while !node.is_null() {
        // SAFETY: leaked, immutable node.
        let n = unsafe { &*node };
        if n.category == category {
            // SAFETY: `key_len` bytes follow the header.
            let k = unsafe { core::slice::from_raw_parts(node.add(1).cast::<u8>(), n.key_len) };
            if k == key {
                return Some(&n.file);
            }
        }
        node = n.next;
    }
    let cpath = path.as_cptr();
    // SAFETY: `cpath` is a NUL-terminated path in `path`'s buffer.
    let fd = unsafe { open(cpath, O_RDONLY | O_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    let mut st = stat::default();
    // SAFETY: `fd` is open and `st` is writable.
    if unsafe { fstat(fd, &mut st) } < 0 || st.st_size < 8 {
        // SAFETY: `fd` is open.
        unsafe { close(fd) };
        return None;
    }
    let size = st.st_size as usize;
    // SAFETY: `fd` is a readable regular file of `size` bytes.
    let map = unsafe { mmap(null_mut(), size, PROT_READ, MAP_PRIVATE, fd, 0) };
    // SAFETY: `fd` is open.
    unsafe { close(fd) };
    if map == MAP_FAILED {
        return None;
    }
    // SAFETY: the mapping is `size` readable bytes and is never unmapped on success.
    let data: &'static [u8] = unsafe { core::slice::from_raw_parts(map.cast::<u8>(), size) };
    let Some(file) = LocFile::parse(data, category) else {
        // SAFETY: `map` was mapped with `size` bytes just above.
        unsafe { munmap(map, size) };
        return None;
    };
    let key = path.as_bytes();
    let alloc = core::mem::size_of::<FileNode>() + key.len();
    let raw = malloc(alloc).cast::<FileNode>();
    if raw.is_null() {
        // SAFETY: `map` was mapped with `size` bytes just above.
        unsafe { munmap(map, size) };
        return None;
    }
    // SAFETY: `raw` is a fresh allocation large enough for the node plus the key.
    unsafe {
        raw.write(FileNode {
            next: reg.files,
            category,
            key_len: key.len(),
            file,
        });
        core::ptr::copy_nonoverlapping(key.as_ptr(), raw.add(1).cast::<u8>(), key.len());
    }
    reg.files = raw;
    // SAFETY: the node is leaked and immutable from here on.
    Some(unsafe { &(*raw).file })
}

/// Path of a category's file inside its locale directory (`LC_MESSAGES` keeps its
/// data in `LC_MESSAGES/SYS_LC_MESSAGES`).
fn category_file(category: c_int) -> &'static [u8] {
    if category == LC_MESSAGES {
        b"LC_MESSAGES/SYS_LC_MESSAGES"
    } else {
        CATEGORY_NAMES[category as usize].as_bytes()
    }
}

/// Tries `<dir>/<variant>/<LC_xxx>` for every spelling of `name`.
fn try_dir(dir: &[u8], name: &[u8], category: c_int) -> Option<&'static LocFile> {
    let file_name = category_file(category);
    let parts = split_locale_name(name);
    let mut path = PathBuf::new();
    if path.push(dir)
        && path.push(b"/")
        && path.push(name)
        && path.push(b"/")
        && path.push(file_name)
        && let Some(f) = load_file(&mut path, category)
    {
        return Some(f);
    }
    if parts.codeset.is_empty() {
        return None;
    }
    // glibc spells the codeset in directory names normalized: `de_DE.utf8`.
    let mut norm = [0u8; 64];
    let n = normalize_codeset(parts.codeset, &mut norm);
    let mut path = PathBuf::new();
    let ok = path.push(dir)
        && path.push(b"/")
        && path.push(parts.language)
        && path.push(b".")
        && path.push(&norm[..n])
        && (parts.modifier.is_empty() || (path.push(b"@") && path.push(parts.modifier)))
        && path.push(b"/")
        && path.push(file_name);
    if ok {
        load_file(&mut path, category)
    } else {
        None
    }
}

/// Finds the compiled file of `category` for locale `name`.
fn find_locale_file(category: c_int, name: &[u8]) -> Option<&'static LocFile> {
    if name.is_empty() || name.starts_with(b".") {
        return None;
    }
    let secure = crate::secure::is_secure_execution();
    if name.contains(&b'/') {
        // A name with a slash is a directory (never honoured for set-user-ID programs).
        if secure {
            return None;
        }
        let file_name = category_file(category);
        let mut path = PathBuf::new();
        if path.push(name) && path.push(b"/") && path.push(file_name) {
            return load_file(&mut path, category);
        }
        return None;
    }
    if !secure {
        // SAFETY: static NUL-terminated key.
        let locpath = unsafe { crate::stdlib::getenv(c"LOCPATH".as_ptr()) };
        // SAFETY: `getenv` returns null or a NUL-terminated value.
        if let Some(paths) = unsafe { cstr(locpath) } {
            for dir in paths.split(|&b| b == b':') {
                if !dir.is_empty()
                    && let Some(f) = try_dir(dir, name, category)
                {
                    return Some(f);
                }
            }
        }
    }
    try_dir(DEFAULT_LOCALE_DIR, name, category)
}

/// Maps the byte `c` (a character of `codeset`) to its upper/lower-case counterpart in
/// the same charset, as `toupper`/`tolower` do in an 8-bit locale.
///
/// ASCII is mapped everywhere; bytes `0x80..=0xFF` only in the ISO-8859 charsets whose
/// code points are known; multibyte charsets leave them unchanged.
pub(crate) fn narrow_case(c: u32, upper: bool, codeset: Codeset) -> u32 {
    if c < 0x80 {
        return match (upper, u8::try_from(c)) {
            (true, Ok(b)) => u32::from(b.to_ascii_uppercase()),
            (false, Ok(b)) => u32::from(b.to_ascii_lowercase()),
            _ => c,
        };
    }
    let decode: fn(u8) -> u32 = match codeset {
        Codeset::Iso8859_1 => decode_iso8859_1_byte,
        Codeset::Iso8859_2 => decode_iso8859_2_byte,
        Codeset::Iso8859_9 => decode_iso8859_9_byte,
        _ => return c,
    };
    let Ok(byte) = u8::try_from(c) else {
        return c;
    };
    let wc = decode(byte);
    let mapped = if upper {
        towupper_cp(wc)
    } else {
        towlower_cp(wc)
    };
    if mapped == wc {
        return c;
    }
    (0x80u8..=0xff)
        .find(|&b| decode(b) == mapped)
        .map_or(c, u32::from)
}

/// `LC_CTYPE` case folding handed to the time formatting code.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LocaleCase {
    codeset: Codeset,
    wide: bool,
}

impl LocaleCase {
    fn map(&self, c: u32, upper: bool) -> u32 {
        if self.wide {
            // `wchar_t` holds Unicode: fold it whenever the charset is not plain ASCII.
            if c < 0x80 || self.codeset != Codeset::Ascii {
                return if upper {
                    towupper_cp(c)
                } else {
                    towlower_cp(c)
                };
            }
            return c;
        }
        narrow_case(c, upper, self.codeset)
    }
}

impl CaseMap for LocaleCase {
    fn upper(&self, c: u32) -> u32 {
        self.map(c, true)
    }

    fn lower(&self, c: u32) -> u32 {
        self.map(c, false)
    }
}

// ── Name resolution ──────────────────────────────────────────────────────────

/// Locale named by the environment for `category` (`LC_ALL`, `LC_xxx`, `LANG`).
fn environment_name(category: c_int) -> Option<&'static CStr> {
    if crate::secure::is_secure_execution() {
        return Some(c"C");
    }
    let specific = CATEGORY_NAMES[category as usize];
    let mut key = [0u8; 24];
    for var in ["LC_ALL", specific, "LANG"] {
        key[..var.len()].copy_from_slice(var.as_bytes());
        key[var.len()] = 0;
        // SAFETY: `key` is NUL-terminated.
        let val = unsafe { crate::stdlib::getenv(key.as_ptr().cast()) };
        // SAFETY: `getenv` returns null or a NUL-terminated value.
        if let Some(s) = unsafe { cstr(val) }
            && !s.is_empty()
        {
            return intern_name(s);
        }
    }
    Some(c"C")
}

/// Resolves `name` for one category.
fn resolve_category(category: c_int, name: &[u8]) -> Result<CatData, c_int> {
    let name = if name == b"POSIX" { b"C" } else { name };
    if name == b"C" {
        return Ok(c_cat(category as usize));
    }
    let file = find_locale_file(category, name);
    let builtin = parse_locale_spec(name);
    let mut spec = builtin.unwrap_or(LocaleSpec {
        codeset: Codeset::Ascii,
        lang: lang_from_locale_name(name),
    });
    if file.is_none() && builtin.is_none() {
        return Err(ENOENT);
    }
    if category == LC_CTYPE
        && let Some(f) = file
    {
        // The charset the files were compiled for decides the encoding.
        let codeset = f.string(CTYPE_CODESET_INDEX).and_then(codeset_from_name);
        spec.codeset = codeset.ok_or(ENOENT)?;
    }
    let name = intern_name(name).ok_or(ENOMEM)?;
    let data = if category == LC_ALL {
        None
    } else {
        Some(intern_data(category, name, file, spec.codeset).ok_or(ENOMEM)?)
    };
    Ok(CatData {
        name,
        file,
        spec,
        data,
    })
}

/// Builds the `lconv` of a locale from its `LC_NUMERIC` and `LC_MONETARY` files.
fn build_lconv(cats: &[CatData; NCAT]) -> lconv {
    let mut c = C_LCONV;
    let string = |f: &LocFile, i: usize, slot: &mut *mut c_char| {
        if let Some(p) = f.item_ptr(i) {
            *slot = p.cast::<c_char>().cast_mut();
        }
    };
    let byte = |f: &LocFile, i: usize, slot: &mut c_char| {
        if let Some(b) = f.byte(i) {
            *slot = b as c_char;
        }
    };
    if let Some(f) = cats[LC_NUMERIC as usize].file {
        string(f, 0, &mut c.decimal_point);
        string(f, 1, &mut c.thousands_sep);
        string(f, 2, &mut c.grouping);
    }
    if let Some(f) = cats[LC_MONETARY as usize].file {
        string(f, 0, &mut c.int_curr_symbol);
        string(f, 1, &mut c.currency_symbol);
        string(f, 2, &mut c.mon_decimal_point);
        string(f, 3, &mut c.mon_thousands_sep);
        string(f, 4, &mut c.mon_grouping);
        string(f, 5, &mut c.positive_sign);
        string(f, 6, &mut c.negative_sign);
        byte(f, 7, &mut c.int_frac_digits);
        byte(f, 8, &mut c.frac_digits);
        byte(f, 9, &mut c.p_cs_precedes);
        byte(f, 10, &mut c.p_sep_by_space);
        byte(f, 11, &mut c.n_cs_precedes);
        byte(f, 12, &mut c.n_sep_by_space);
        byte(f, 13, &mut c.p_sign_posn);
        byte(f, 14, &mut c.n_sign_posn);
        byte(f, 16, &mut c.int_p_cs_precedes);
        byte(f, 17, &mut c.int_p_sep_by_space);
        byte(f, 18, &mut c.int_n_cs_precedes);
        byte(f, 19, &mut c.int_n_sep_by_space);
        byte(f, 20, &mut c.int_p_sign_posn);
        byte(f, 21, &mut c.int_n_sign_posn);
    }
    c
}

/// Assembles a locale object from its categories; `None` when its `LC_CTYPE`
/// tables cannot be allocated.
fn make_object(cats: [CatData; NCAT], managed: bool) -> Option<LocaleObject> {
    let ctype = &cats[LC_CTYPE as usize];
    let tables = crate::ctype_table::ptrs_for(ctype.file, ctype.spec)?;
    Some(LocaleObject {
        head: LocaleHead::new(&cats, tables),
        cats,
        spec: ctype.spec,
        conv: build_lconv(&cats),
        managed,
        next: null_mut(),
    })
}

/// Places a new `managed` locale object for `cats` on the heap, or sets `errno`
/// to `ENOMEM` and returns null.
fn alloc_object(cats: [CatData; NCAT]) -> locale_t {
    let Some(value) = make_object(cats, true) else {
        set_errno(ENOMEM);
        return null_mut();
    };
    let obj = malloc(core::mem::size_of::<LocaleObject>()).cast::<LocaleObject>();
    if obj.is_null() {
        set_errno(ENOMEM);
        return null_mut();
    }
    // SAFETY: `obj` is a fresh allocation sized and aligned for `LocaleObject`.
    unsafe { obj.write(value) };
    obj
}

fn same_categories(a: &[CatData; NCAT], b: &[CatData; NCAT]) -> bool {
    a.iter().zip(b).all(|(x, y)| {
        x.name == y.name && x.file.map(core::ptr::from_ref) == y.file.map(core::ptr::from_ref)
    })
}

/// Returns the shared object for `cats`, creating it on first use.
fn intern_object(cats: [CatData; NCAT]) -> Option<&'static LocaleObject> {
    if same_categories(&cats, &C_OBJ.cats) {
        return Some(&C_OBJ);
    }
    let mut reg = REGISTRY.lock();
    let mut node = reg.objects;
    while !node.is_null() {
        // SAFETY: interned objects are leaked and immutable.
        let o = unsafe { &*node };
        if same_categories(&o.cats, &cats) {
            return Some(o);
        }
        node = o.next;
    }
    let mut obj = make_object(cats, false)?;
    let raw = malloc(core::mem::size_of::<LocaleObject>()).cast::<LocaleObject>();
    if raw.is_null() {
        return None;
    }
    obj.next = reg.objects;
    // SAFETY: `raw` is a fresh, suitably sized and aligned allocation.
    unsafe { raw.write(obj) };
    reg.objects = raw;
    // SAFETY: leaked and immutable from here on.
    Some(unsafe { &*raw })
}

// ── Active locale access ─────────────────────────────────────────────────────

#[inline]
fn global() -> &'static LocaleObject {
    let p = GLOBAL_OBJ.load(Ordering::Acquire);
    if p.is_null() {
        &C_OBJ
    } else {
        // SAFETY: only interned (leaked) objects are ever stored.
        unsafe { &*p }
    }
}

/// The locale of the calling thread (`uselocale`) or else the global one.
#[inline]
pub(crate) fn active() -> &'static LocaleObject {
    let raw =
        core::ptr::with_exposed_provenance::<LocaleObject>(crate::pthread::get_thread_locale_raw());
    if raw.is_null() || raw == LC_GLOBAL_LOCALE.cast_const() {
        global()
    } else {
        // SAFETY: `raw` is a live object installed via `uselocale`.
        unsafe { &*raw }
    }
}

/// Resolves a `locale_t` argument (`LC_GLOBAL_LOCALE` and null mean the global locale).
///
/// # Safety
///
/// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[inline]
pub(crate) unsafe fn object_of<'a>(loc: locale_t) -> &'a LocaleObject {
    if loc.is_null() || loc == LC_GLOBAL_LOCALE {
        global()
    } else {
        // SAFETY: `loc` is valid per the caller's contract.
        unsafe { &*loc }
    }
}

/// Returns the active locale spec (thread `uselocale` or global `setlocale`): the
/// built-in spec of its `LC_CTYPE`, which governs the charset.
#[inline]
pub(crate) fn get_locale_spec() -> LocaleSpec {
    active_category_spec(LC_CTYPE)
}

/// Built-in spec of `category` in the active locale.
#[inline]
pub(crate) fn active_category_spec(category: c_int) -> LocaleSpec {
    active().category_spec(category)
}

/// Built-in spec of `category` in the explicit locale handle `loc`.
///
/// # Safety
///
/// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[inline]
pub(crate) unsafe fn category_spec_of(loc: locale_t, category: c_int) -> LocaleSpec {
    // SAFETY: forwarded caller contract.
    unsafe { object_of(loc) }.category_spec(category)
}

/// Returns the codeset of the active locale.
#[inline]
pub(crate) fn get_locale_codeset() -> Codeset {
    get_locale_spec().codeset
}

/// Returns `true` if the active locale (thread `uselocale` or global `setlocale`) uses UTF-8.
#[inline]
pub(crate) fn is_utf8_locale() -> bool {
    get_locale_spec().is_utf8()
}

/// Returns the locale spec of an explicit locale handle.
///
/// # Safety
///
/// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[inline]
pub(crate) unsafe fn locale_spec(loc: locale_t) -> LocaleSpec {
    // SAFETY: forwarded caller contract.
    unsafe { object_of(loc) }.spec
}

/// Returns `true` if explicit locale handle `loc` uses UTF-8.
///
/// # Safety
///
/// See [`locale_spec`].
#[inline]
pub(crate) unsafe fn locale_is_utf8(loc: locale_t) -> bool {
    // SAFETY: forwarded to `locale_spec` which has the same safety contract.
    unsafe { locale_spec(loc) }.is_utf8()
}

/// Returns `MB_CUR_MAX` for the active locale's codeset (UTF-8 and EUC-TW 4,
/// EUC-JP 3, BIG5-HKSCS 2, single-byte charsets 1).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __ctype_get_mb_cur_max() -> crate::types::size_t {
    get_locale_codeset().mb_cur_max()
}

// ── setlocale / newlocale family ─────────────────────────────────────────────

/// Number syntax of the active locale, for the float parsers in `purelibc-core`.
fn active_numeric_format() -> NumFormat<'static> {
    active().numeric_format()
}

/// Lets the number parsers see locale radix and grouping; idempotent and cheap.
#[inline]
fn install_numeric_provider() {
    purelibc_arch::numfmt::set_numeric_provider(active_numeric_format);
}

/// The name `setlocale(category, NULL)` reports for `obj`.
fn name_of(obj: &LocaleObject, category: c_int) -> *mut c_char {
    if category != LC_ALL {
        return obj.cats[category as usize].name.as_ptr().cast_mut();
    }
    let first = obj.cats[LC_CTYPE as usize].name;
    let uniform = (0..NCAT)
        .filter(|&c| c != LC_ALL as usize)
        .all(|c| obj.cats[c].name == first);
    if uniform {
        return first.as_ptr().cast_mut();
    }
    // Categories differ: `LC_CTYPE=a;LC_NUMERIC=b;...` (glibc's composite name).
    let mut buf = [0u8; 12 * 64];
    let mut len = 0usize;
    for c in (0..NCAT).filter(|&c| c != LC_ALL as usize) {
        for part in [
            CATEGORY_NAMES[c].as_bytes(),
            b"=",
            obj.cats[c].name.to_bytes(),
            b";",
        ] {
            let end = (len + part.len()).min(buf.len());
            buf[len..end].copy_from_slice(&part[..end - len]);
            len = end;
        }
    }
    let composite = &buf[..len.saturating_sub(1)];
    intern_name(composite).map_or(null_mut(), |s| s.as_ptr().cast_mut())
}

/// Resolves the value passed for `category` (empty means the environment).
fn resolve_named(category: c_int, name: &[u8]) -> Result<CatData, c_int> {
    if name.is_empty() {
        let env = environment_name(category).ok_or(ENOMEM)?;
        resolve_category(category, env.to_bytes())
    } else {
        resolve_category(category, name)
    }
}

/// Applies a glibc composite name (`LC_CTYPE=a;LC_TIME=b;...`) to `cats`.
fn apply_composite(cats: &mut [CatData; NCAT], name: &[u8]) -> Result<(), c_int> {
    for part in name.split(|&b| b == b';') {
        if part.is_empty() {
            continue;
        }
        let eq = part.iter().position(|&b| b == b'=').ok_or(EINVAL)?;
        let (key, value) = (&part[..eq], &part[eq + 1..]);
        let category = (0..NCAT)
            .find(|&c| c != LC_ALL as usize && CATEGORY_NAMES[c].as_bytes() == key)
            .ok_or(EINVAL)?;
        cats[category] = resolve_named(category as c_int, value)?;
    }
    Ok(())
}

/// Sets or queries the process locale (`setlocale`).
///
/// # Safety
///
/// `locale` must be null or point to a valid NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setlocale(category: c_int, locale: *const c_char) -> *mut c_char {
    install_numeric_provider();
    if !(0..NCAT as c_int).contains(&category) {
        set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `locale` is null or NUL-terminated per caller contract.
    let Some(bytes) = (unsafe { cstr(locale) }) else {
        return name_of(global(), category);
    };
    let mut cats = global().cats;
    let result = if category == LC_ALL {
        if bytes.contains(&b';') || bytes.starts_with(b"LC_") && bytes.contains(&b'=') {
            apply_composite(&mut cats, bytes)
        } else {
            (0..NCAT)
                .filter(|&c| c != LC_ALL as usize)
                .try_for_each(|c| {
                    cats[c] = resolve_named(c as c_int, bytes)?;
                    Ok(())
                })
        }
    } else {
        resolve_named(category, bytes).map(|d| cats[category as usize] = d)
    };
    if let Err(e) = result {
        set_errno(e);
        return null_mut();
    }
    let Some(obj) = intern_object(cats) else {
        set_errno(ENOMEM);
        return null_mut();
    };
    GLOBAL_OBJ.store(core::ptr::from_ref(obj).cast_mut(), Ordering::Release);
    crate::ctype::refresh_thread_tables();
    name_of(obj, category)
}

/// Returns numeric and monetary formatting conventions for the current locale.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn localeconv() -> *mut lconv {
    core::ptr::from_ref(&active().conv).cast_mut()
}

/// Queries locale string attributes (`nl_langinfo`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nl_langinfo(item: nl_item) -> *mut c_char {
    active().langinfo(item)
}

/// Queries locale string attributes using explicit locale handle `loc` (`nl_langinfo_l`).
///
/// # Safety
///
/// `loc` must be a valid `locale_t` handle.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nl_langinfo_l(item: nl_item, loc: locale_t) -> *mut c_char {
    // SAFETY: `object_of` has the same safety requirement.
    unsafe { object_of(loc) }.langinfo(item)
}

/// Creates or modifies a locale object (`newlocale`).
///
/// # Safety
///
/// `locale` must be null or NUL-terminated; `base` must be null or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn newlocale(
    category_mask: c_int,
    locale: *const c_char,
    base: locale_t,
) -> locale_t {
    install_numeric_provider();
    if (category_mask & !LC_ALL_MASK) != 0 {
        set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `locale` is null or NUL-terminated per caller contract.
    let Some(bytes) = (unsafe { cstr(locale) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    // SAFETY: `object_of` has the same safety requirement as this function.
    let mut cats = unsafe { object_of(base) }.cats;
    for category in (0..NCAT as c_int).filter(|&c| c != LC_ALL) {
        if category_mask & (1 << category) == 0 {
            continue;
        }
        match resolve_named(category, bytes) {
            Ok(d) => cats[category as usize] = d,
            Err(e) => {
                set_errno(e);
                return null_mut();
            }
        }
    }
    // Never mutate `base` in place: allocate a fresh object. On success a managed
    // `base` is consumed so `loc = newlocale(mask, name, loc)` does not leak.
    let obj = alloc_object(cats);
    if obj.is_null() {
        return null_mut();
    }
    if !base.is_null() && base != LC_GLOBAL_LOCALE && base != obj {
        // SAFETY: managed heap locale from a prior `newlocale`/`duplocale`.
        unsafe { freelocale(base) };
    }
    obj
}

/// Duplicates an existing locale object (`duplocale`).
///
/// # Safety
///
/// `loc` must be `LC_GLOBAL_LOCALE` or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn duplocale(loc: locale_t) -> locale_t {
    // SAFETY: `object_of` has the same safety requirement.
    let cats = unsafe { object_of(loc) }.cats;
    alloc_object(cats)
}

/// Releases a locale object allocated by `newlocale` or `duplocale` (`freelocale`).
///
/// # Safety
///
/// `loc` must be valid and not used after freeing.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn freelocale(loc: locale_t) {
    if loc.is_null() || loc == LC_GLOBAL_LOCALE {
        return;
    }
    // SAFETY: `loc` is valid; only free heap-allocated `managed` objects.
    if unsafe { (*loc).managed } {
        // SAFETY: `loc` was allocated by `malloc`.
        unsafe { free(loc.cast()) };
    }
}

/// Installs `newloc` as the active locale (or queries without changing if `newloc == NULL`).
///
/// # Safety
///
/// `newloc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn uselocale(newloc: locale_t) -> locale_t {
    install_numeric_provider();
    if newloc.is_null() {
        let cur = core::ptr::with_exposed_provenance_mut::<LocaleObject>(
            crate::pthread::get_thread_locale_raw(),
        );
        return if cur.is_null() { LC_GLOBAL_LOCALE } else { cur };
    }
    let next_raw = if newloc == LC_GLOBAL_LOCALE {
        0
    } else {
        newloc.expose_provenance()
    };
    let prev_raw = crate::pthread::set_thread_locale_raw(next_raw);
    crate::ctype::refresh_thread_tables();
    if prev_raw == 0 {
        LC_GLOBAL_LOCALE
    } else {
        core::ptr::with_exposed_provenance_mut(prev_raw)
    }
}

/// Evaluates a gettext plural expression `s` for count `n` (`__pleval`).
///
/// # Safety
///
/// `s` must point to a valid NUL-terminated expression string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __pleval(s: *const c_char, n: core::ffi::c_ulong) -> core::ffi::c_ulong {
    if s.is_null() {
        return core::ffi::c_ulong::MAX;
    }
    // SAFETY: `s` is NUL-terminated per caller contract.
    let bytes = unsafe { core::ffi::CStr::from_ptr(s) }.to_bytes();
    purelibc_core::pleval::eval_plural(bytes, n)
}

const _: c_uint = 0;

c_function_alias! {
    "__duplocale" => duplocale,
    "__freelocale" => freelocale,
    "__newlocale" => newlocale,
    "__nl_langinfo_l" => nl_langinfo_l,
    "__uselocale" => uselocale,
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    #[test]
    fn locale_and_langinfo_round_trip() {
        let _serial = crate::errno_test_guard();
        // SAFETY: passing static NUL-terminated locale strings.
        unsafe {
            assert_eq!(
                CStr::from_ptr(setlocale(LC_ALL, c"C".as_ptr())).to_bytes(),
                b"C"
            );
            assert_eq!(
                CStr::from_ptr(nl_langinfo(CODESET)).to_bytes(),
                b"ANSI_X3.4-1968"
            );
            assert_eq!(
                CStr::from_ptr(setlocale(LC_CTYPE, c"C.UTF-8".as_ptr())).to_bytes(),
                b"C.UTF-8"
            );
            assert_eq!(CStr::from_ptr(nl_langinfo(CODESET)).to_bytes(), b"UTF-8");

            let loc = newlocale(LC_ALL_MASK, c"C".as_ptr(), core::ptr::null_mut());
            assert!(!loc.is_null());
            let prev = uselocale(loc);
            assert_eq!(prev, LC_GLOBAL_LOCALE);
            assert_eq!(
                CStr::from_ptr(nl_langinfo(CODESET)).to_bytes(),
                b"ANSI_X3.4-1968"
            );
            assert_eq!(uselocale(prev), loc);
            freelocale(loc);
            assert_eq!(
                CStr::from_ptr(setlocale(LC_ALL, c"C".as_ptr())).to_bytes(),
                b"C"
            );

            // `newlocale` allocates a fresh object (never mutates `base` in place)
            // and consumes a managed `base` on success (glibc idiom).
            let base = newlocale(LC_ALL_MASK, c"C".as_ptr(), core::ptr::null_mut());
            assert!(!base.is_null());
            let base_ptr = base;
            let derived = newlocale(LC_ALL_MASK, c"C.UTF-8".as_ptr(), base);
            assert!(!derived.is_null());
            assert_ne!(base_ptr, derived);
            assert!((*derived).is_utf8());
            freelocale(derived);
            // `base` was freed by the successful `newlocale` above.
        }
    }

    #[test]
    fn composite_names_round_trip() {
        let _serial = crate::errno_test_guard();
        // SAFETY: passing static NUL-terminated locale strings.
        unsafe {
            setlocale(LC_ALL, c"C".as_ptr());
            assert!(!setlocale(LC_CTYPE, c"C.UTF-8".as_ptr()).is_null());
            let all = CStr::from_ptr(setlocale(LC_ALL, core::ptr::null::<c_char>())).to_bytes();
            assert!(all.starts_with(b"LC_CTYPE=C.UTF-8;LC_NUMERIC=C;"));
            let comp = c"LC_CTYPE=C;LC_TIME=C.UTF-8";
            assert!(!setlocale(LC_ALL, comp.as_ptr()).is_null());
            assert_eq!(
                CStr::from_ptr(setlocale(LC_TIME, core::ptr::null())).to_bytes(),
                b"C.UTF-8"
            );
            assert!(setlocale(LC_ALL, c"zz_ZZ.nonexistent".as_ptr()).is_null());
            setlocale(LC_ALL, c"C".as_ptr());
        }
    }
}
