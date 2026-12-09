//! Message translation (`<libintl.h>`): `gettext` and its relatives, which glibc
//! builds into libc itself and uses for its own messages (`strerror`, `strsignal`).
//!
//! A catalog is the GNU `.mo` file `<dir>/<locale>/<LC_category>/<domain>.mo`. `<dir>`
//! is the domain's `bindtextdomain` directory (default `/usr/share/locale`);
//! `<locale>` walks glibc's fallback list for the category's locale name, or for
//! each entry of `LANGUAGE` (ignored in the `C` locale), after `locale.alias`
//! expansion. Catalogs are mapped read-only and parsed by
//! [`purelibc_core::intl`]; translations are converted to the output charset
//! (`bind_textdomain_codeset`, `OUTPUT_CHARSET`, else the locale's `CODESET`).
//!
//! Nothing is ever unloaded or freed, so every string handed out stays valid for
//! the life of the process. All state sits behind one lock, and `errno` is
//! preserved across every lookup.

use core::ffi::{CStr, c_char, c_int, c_ulong, c_void};
use core::mem::size_of;
use core::ptr::{self, null_mut};
use core::sync::atomic::{AtomicI32, Ordering};

use purelibc_core::iconv::{IconvDescriptor, iconv_convert};
use purelibc_core::intl::{MoCatalog, MoHeader, MoMatch, explode_name, find_alias, plural_offset};
use purelibc_core::locfile::normalize_codeset;

use crate::errno::{ENOMEM, get_errno, set_errno};
use crate::ffi::cstr;
use crate::locale::{LC_MESSAGES, LocaleObject, active, category_dir_name};
use crate::malloc::malloc;
use crate::sync::SpinLock;

/// Directory searched for the catalogs of a domain without a binding.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static _nl_default_dirname: [u8; 18] = *b"/usr/share/locale\0";

/// Incremented whenever the default domain, a binding or the set of loaded
/// catalogs changes, so that callers caching translations look them up again.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static _nl_msg_cat_cntr: AtomicI32 = AtomicI32::new(0);

c_data_object! {
    /// Default libc text-domain name (`_libc_intl_domainname`).
    #[allow(non_upper_case_globals)]
    pub static mut _libc_intl_domainname: [u8; 5] = data(*b"libc\0") [
        ".byte 'l','i','b','c',0"
    ];
    strong = "_libc_intl_domainname";
    weak = [];
}

c_data_object! {
    /// Head of the domain-binding list (`_nl_domain_bindings`); always null.
    #[allow(non_upper_case_globals)]
    pub static mut _nl_domain_bindings: *mut c_void = zeroed(core::ptr::null_mut());
    strong = "_nl_domain_bindings";
    weak = [];
}

/// Default text domain.
const DEFAULT_DOMAIN: &CStr = c"messages";
/// Text domain of libc's own messages.
const LIBC_DOMAIN: &CStr = c"libc";
/// Locale alias table (glibc `LOCALE_ALIAS_PATH`/locale.alias).
const ALIAS_FILE: &CStr = c"/usr/share/locale/locale.alias";
/// Longest catalog path built.
const PATH_MAX: usize = 4096;
/// Longest `bind_textdomain_codeset`/locale charset name used for a conversion.
const CHARSET_MAX: usize = 64;

/// `_nl_default_dirname` as a C string.
fn default_dirname() -> &'static CStr {
    CStr::from_bytes_with_nul(&_nl_default_dirname).unwrap_or(c"/usr/share/locale")
}

/// A translation: `len` bytes (plural variants separated by NUL) followed by a NUL,
/// in a mapped catalog or a leaked allocation. A null `ptr` marks an empty slot.
#[derive(Clone, Copy)]
struct Text {
    ptr: *const u8,
    len: usize,
}

impl Text {
    const EMPTY: Self = Self {
        ptr: ptr::null(),
        len: 0,
    };

    fn from_slice(s: &'static [u8]) -> Self {
        Self {
            ptr: s.as_ptr(),
            len: s.len(),
        }
    }

    /// The bytes including the final NUL.
    fn with_nul(&self) -> &'static [u8] {
        // SAFETY: every non-empty `Text` points at `len + 1` readable bytes that are
        // never unmapped or freed (see the type documentation).
        unsafe { core::slice::from_raw_parts(self.ptr, self.len + 1) }
    }
}

/// How translations of one catalog reach one output charset.
#[derive(Clone, Copy)]
enum ConvKind {
    /// Same charset (or the catalog does not name one): use the bytes as they are.
    Identity,
    /// Convert with transliteration.
    Convert(IconvDescriptor),
    /// No converter exists: glibc then does not use the catalog's translations.
    Unusable,
}

/// Converted translations of one catalog for one output charset.
struct Conversion {
    next: *mut Conversion,
    encoding: &'static CStr,
    kind: ConvKind,
    /// `entry_count` slots, allocated on first conversion.
    table: *mut Text,
}

/// A loaded catalog.
struct Catalog {
    mo: MoCatalog<'static>,
    header: MoHeader<'static>,
    /// Built system-dependent translations, `entry_count` slots, allocated on demand.
    sysdep: *mut Text,
    conversions: *mut Conversion,
}

/// Cached result of trying one catalog path; `catalog` is null when it is missing
/// or invalid (glibc never retries a path once decided).
struct FileNode {
    next: *mut FileNode,
    path: &'static CStr,
    catalog: *mut Catalog,
}

/// Interned NUL-terminated string; the bytes follow the header.
#[repr(C)]
struct NameNode {
    next: *mut NameNode,
    len: usize,
}

/// `bindtextdomain`/`bind_textdomain_codeset` settings of one domain.
struct Binding {
    next: *mut Binding,
    domain: &'static CStr,
    dirname: &'static CStr,
    codeset: Option<&'static CStr>,
}

struct State {
    domain: &'static CStr,
    bindings: *mut Binding,
    files: *mut FileNode,
    names: *mut NameNode,
    /// `locale.alias` contents; `None` until first needed.
    alias: Option<Option<&'static [u8]>>,
    /// `OUTPUT_CHARSET`, read once like glibc; `None` until first needed.
    output_charset: Option<Option<&'static CStr>>,
}

// SAFETY: the state only holds pointers to leaked nodes and mapped files, and is
// accessed exclusively under its `SpinLock`.
unsafe impl Send for State {}

static STATE: SpinLock<State> = SpinLock::new(State {
    domain: DEFAULT_DOMAIN,
    bindings: null_mut(),
    files: null_mut(),
    names: null_mut(),
    alias: None,
    output_charset: None,
});

/// Moves `value` into a leaked allocation.
fn leak<T>(value: T) -> Option<*mut T> {
    let raw = malloc(size_of::<T>()).cast::<T>();
    if raw.is_null() {
        return None;
    }
    // SAFETY: `raw` is a fresh allocation of `size_of::<T>()` bytes, and `malloc`
    // returns memory aligned for any object type.
    unsafe { raw.write(value) };
    Some(raw)
}

/// A leaked table of `n` empty [`Text`] slots.
fn leak_texts(n: u32) -> Option<*mut Text> {
    let n = usize::try_from(n).ok()?.max(1);
    let raw = malloc(n.checked_mul(size_of::<Text>())?).cast::<Text>();
    if raw.is_null() {
        return None;
    }
    for i in 0..n {
        // SAFETY: `raw` holds `n` slots, aligned for `Text`.
        unsafe { raw.add(i).write(Text::EMPTY) };
    }
    Some(raw)
}

/// Copies `len` bytes produced by `fill` into a leaked NUL-terminated block.
fn leak_bytes(len: usize, fill: impl FnOnce(&mut [u8])) -> Option<Text> {
    let raw = malloc(len.checked_add(1)?).cast::<u8>();
    if raw.is_null() {
        return None;
    }
    // SAFETY: `raw` is a fresh allocation of `len + 1` bytes; it is zeroed before
    // being viewed as a slice, and never freed.
    let buf = unsafe {
        ptr::write_bytes(raw, 0, len + 1);
        core::slice::from_raw_parts_mut(raw, len + 1)
    };
    fill(&mut buf[..len]);
    Some(Text { ptr: raw, len })
}

impl State {
    /// Interns `bytes` (which must not contain NUL) as a `'static` C string.
    fn intern(&mut self, bytes: &[u8]) -> Option<&'static CStr> {
        if bytes.contains(&0) {
            return None;
        }
        let mut node = self.names;
        while !node.is_null() {
            // SAFETY: nodes are leaked, immutable, and followed by `len + 1` bytes.
            let (n, data) = unsafe {
                let n = &*node;
                (
                    n,
                    core::slice::from_raw_parts(node.add(1).cast::<u8>(), n.len),
                )
            };
            if data == bytes {
                // SAFETY: the stored bytes are followed by their NUL.
                return Some(unsafe { CStr::from_ptr(node.add(1).cast::<c_char>()) });
            }
            node = n.next;
        }
        let size = size_of::<NameNode>()
            .checked_add(bytes.len())?
            .checked_add(1)?;
        let raw = malloc(size).cast::<NameNode>();
        if raw.is_null() {
            return None;
        }
        // SAFETY: `raw` is a fresh allocation of `size` bytes, aligned for `NameNode`.
        unsafe {
            raw.write(NameNode {
                next: self.names,
                len: bytes.len(),
            });
            let dst = raw.add(1).cast::<u8>();
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
            dst.add(bytes.len()).write(0);
        }
        self.names = raw;
        // SAFETY: the NUL was just written and the node is never freed.
        Some(unsafe { CStr::from_ptr(raw.add(1).cast::<c_char>()) })
    }

    fn find_binding(&self, domain: &[u8]) -> Option<*mut Binding> {
        let mut b = self.bindings;
        while !b.is_null() {
            // SAFETY: bindings are leaked nodes only touched under the lock.
            let r = unsafe { &*b };
            if r.domain.to_bytes() == domain {
                return Some(b);
            }
            b = r.next;
        }
        None
    }

    /// `locale.alias` contents, mapped on first use.
    fn alias_file(&mut self) -> Option<&'static [u8]> {
        *self.alias.get_or_insert_with(|| map_file(ALIAS_FILE))
    }

    /// `OUTPUT_CHARSET`, read once.
    fn output_charset(&mut self) -> Option<&'static CStr> {
        if let Some(v) = self.output_charset {
            return v;
        }
        // Prefer `secure_getenv`: under AT_SECURE an attacker-controlled
        // `OUTPUT_CHARSET` must not redirect catalog encoding.
        // SAFETY: static NUL-terminated key.
        let value = unsafe { cstr(crate::secure::secure_getenv(c"OUTPUT_CHARSET".as_ptr())) }
            .filter(|v| !v.is_empty())
            .and_then(|v| self.intern(v));
        self.output_charset = Some(value);
        value
    }

    /// The catalog at `path`, loading it on first use.
    fn load(&mut self, path: &[u8]) -> Option<*mut Catalog> {
        let mut node = self.files;
        while !node.is_null() {
            // SAFETY: file nodes are leaked and only touched under the lock.
            let n = unsafe { &*node };
            if n.path.to_bytes() == path {
                return (!n.catalog.is_null()).then_some(n.catalog);
            }
            node = n.next;
        }
        let key = self.intern(path)?;
        let catalog = map_file(key).and_then(|data| match MoCatalog::parse(data) {
            Some(mo) => leak(Catalog {
                mo,
                header: mo.header(),
                sysdep: null_mut(),
                conversions: null_mut(),
            }),
            None => {
                unmap(data);
                None
            }
        });
        let catalog = catalog.unwrap_or(null_mut());
        let file = leak(FileNode {
            next: self.files,
            path: key,
            catalog,
        })?;
        self.files = file;
        if !catalog.is_null() {
            _nl_msg_cat_cntr.fetch_add(1, Ordering::Relaxed);
        }
        (!catalog.is_null()).then_some(catalog)
    }
}

/// Maps the regular file at `path` read-only for the rest of the process.
fn map_file(path: &CStr) -> Option<&'static [u8]> {
    use crate::fcntl::{O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, open};
    use crate::sys::mman::{MAP_FAILED, MAP_PRIVATE, PROT_READ, mmap};
    use crate::sys::stat::{S_IFMT, S_IFREG, fstat};
    use crate::types::stat;
    use crate::unistd::close;

    // O_NOFOLLOW blocks symlink swap; O_NONBLOCK keeps a FIFO from blocking.
    // SAFETY: `path` is a NUL-terminated string.
    let fd = unsafe {
        open(
            path.as_ptr(),
            O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut st = stat::default();
    const CAT_MAX: i64 = 16 * 1024 * 1024;
    // SAFETY: `fd` is open and `st` is writable.
    let ok = unsafe { fstat(fd, &mut st) } == 0
        && st.st_mode & S_IFMT == S_IFREG
        && st.st_size > 0
        && st.st_size <= CAT_MAX;
    let size = usize::try_from(st.st_size).ok().filter(|_| ok);
    let map = size.map(|size| {
        // SAFETY: `fd` is a readable regular file of `size` bytes.
        unsafe { mmap(null_mut(), size, PROT_READ, MAP_PRIVATE, fd, 0) }
    });
    // SAFETY: `fd` is open and no longer needed once mapped.
    unsafe { close(fd) };
    match (map, size) {
        (Some(m), Some(size)) if m != MAP_FAILED => {
            // SAFETY: the mapping is `size` readable bytes, unmapped only by `unmap`
            // when nothing refers to it.
            Some(unsafe { core::slice::from_raw_parts(m.cast::<u8>(), size) })
        }
        _ => None,
    }
}

/// Releases a mapping from [`map_file`] that nothing refers to.
fn unmap(data: &'static [u8]) {
    // SAFETY: `data` is exactly a mapping created by `map_file` and is not used again.
    unsafe { crate::sys::mman::munmap(data.as_ptr().cast_mut().cast(), data.len()) };
}

impl Catalog {
    /// The translation found as `m` at entry `index`, before charset conversion.
    fn raw_text(&mut self, index: u32, m: MoMatch<'static>) -> Option<Text> {
        let i = match m {
            MoMatch::Static(s) => return Some(Text::from_slice(s)),
            MoMatch::Sysdep(i) => i,
        };
        if self.sysdep.is_null() {
            self.sysdep = leak_texts(self.mo.entry_count())?;
        }
        // SAFETY: `index < entry_count`, the size of the table.
        let slot = unsafe { &mut *self.sysdep.add(index as usize) };
        if !slot.ptr.is_null() {
            return Some(*slot);
        }
        let mut total = 0usize;
        self.mo.sysdep_pieces(i, false, |p| {
            total += p.len();
            true
        })?;
        let mo = self.mo;
        let text = leak_bytes(total, |buf| {
            let mut at = 0usize;
            let _ = mo.sysdep_pieces(i, false, |p| {
                buf[at..at + p.len()].copy_from_slice(p);
                at += p.len();
                true
            });
        })?;
        // The expansion ends with the string's own NUL; `Text` adds its own.
        let len = if text.with_nul()[..text.len].last() == Some(&0) {
            text.len - 1
        } else {
            text.len
        };
        *slot = Text { ptr: text.ptr, len };
        Some(*slot)
    }

    /// Converter of this catalog to `encoding`, created on first use.
    fn conversion(&mut self, encoding: &'static CStr) -> Option<&mut Conversion> {
        let mut c = self.conversions;
        while !c.is_null() {
            // SAFETY: conversion nodes are leaked and only touched under the lock.
            let conv = unsafe { &mut *c };
            if conv.encoding.to_bytes() == encoding.to_bytes() {
                return Some(conv);
            }
            c = conv.next;
        }
        let kind = match self.header.charset {
            None => ConvKind::Identity,
            Some(charset) => converter(encoding.to_bytes(), charset),
        };
        let node = leak(Conversion {
            next: self.conversions,
            encoding,
            kind,
            table: null_mut(),
        })?;
        self.conversions = node;
        // SAFETY: just leaked; only touched under the lock.
        Some(unsafe { &mut *node })
    }
}

/// Converter from catalog charset `from` to output charset `to`, transliterating.
fn converter(to: &[u8], from: &[u8]) -> ConvKind {
    let mut spec = [0u8; CHARSET_MAX + 10];
    let mut n = 0usize;
    for part in [
        to,
        if to.contains(&b'/') {
            b""
        } else {
            b"//TRANSLIT"
        },
    ] {
        let Some(dst) = spec.get_mut(n..n + part.len()) else {
            return ConvKind::Unusable;
        };
        dst.copy_from_slice(part);
        n += part.len();
    }
    match IconvDescriptor::open(&spec[..n], from) {
        Some(d) if d.to == d.from => ConvKind::Identity,
        Some(d) => ConvKind::Convert(d),
        None => {
            // Charsets this iconv lacks still need no conversion when they agree.
            let mut a = [0u8; CHARSET_MAX];
            let mut b = [0u8; CHARSET_MAX];
            let (la, lb) = (
                normalize_codeset(to, &mut a),
                normalize_codeset(from, &mut b),
            );
            if a[..la] == b[..lb] {
                ConvKind::Identity
            } else {
                ConvKind::Unusable
            }
        }
    }
}

impl Conversion {
    /// `raw` (entry `index`) in this conversion's charset.
    fn convert(&mut self, index: u32, raw: Text, entries: u32) -> Option<Text> {
        let desc = match self.kind {
            ConvKind::Identity => return Some(raw),
            ConvKind::Unusable => return None,
            ConvKind::Convert(d) => d,
        };
        if self.table.is_null() {
            self.table = leak_texts(entries)?;
        }
        // SAFETY: `index < entries`, the size of the table.
        let slot = unsafe { &mut *self.table.add(index as usize) };
        if !slot.ptr.is_null() {
            return Some(*slot);
        }
        // Plural variants are converted together, NULs included.
        let input = raw.with_nul();
        let cap = input.len().checked_mul(4)?.checked_add(4)?;
        let mut failed = false;
        let mut written = 0usize;
        let text = leak_bytes(cap, |out| {
            let mut d = desc;
            let (consumed, n, _, err) = iconv_convert(&mut d, input, out);
            failed = err.is_some() || consumed != input.len();
            written = n;
        })?;
        if failed {
            // SAFETY: `text` was just allocated by `leak_bytes` and is referenced
            // nowhere else.
            unsafe { crate::malloc::free(text.ptr.cast_mut().cast()) };
            // glibc does not use a translation that cannot be converted.
            return None;
        }
        let bytes = &text.with_nul()[..written];
        let len = if bytes.last() == Some(&0) {
            written - 1
        } else {
            written
        };
        *slot = Text { ptr: text.ptr, len };
        Some(*slot)
    }
}

/// `true` for the `C`/`C.<charset>`/`POSIX` locale names, which never translate.
fn is_c_locale(name: &[u8]) -> bool {
    (name.first() == Some(&b'C') && matches!(name.get(1), None | Some(b'.'))) || name == b"POSIX"
}

/// Fixed-capacity byte builder for catalog paths.
struct PathBuf {
    buf: [u8; PATH_MAX],
    len: usize,
}

impl PathBuf {
    fn push(&mut self, s: &[u8]) -> bool {
        match self.buf.get_mut(self.len..self.len + s.len()) {
            Some(dst) if self.len + s.len() < PATH_MAX => {
                dst.copy_from_slice(s);
                self.len += s.len();
                true
            }
            _ => false,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// What one lookup needs besides the message id.
struct Query<'q> {
    domain: &'q [u8],
    dirname: &'q [u8],
    category: &'q str,
    encoding: &'static CStr,
}

/// Searches the catalogs of one `LANGUAGE`/locale entry, most specific first.
fn search_locale(
    st: &mut State,
    q: &Query<'_>,
    element: &[u8],
    msgid: &[u8],
) -> Option<(Text, *mut Catalog)> {
    // An alias replaces the name; the original is not tried (glibc `_nl_find_domain`).
    let name = st
        .alias_file()
        .and_then(|file| find_alias(file, element))
        .unwrap_or(element);
    // Re-validate after alias expansion so a poisoned locale.alias cannot
    // walk out of the catalog directory with `/` or `..` (including values
    // like `.._US` whose language-only variant is `..`).
    if name.contains(&b'/')
        || name == b".."
        || name.starts_with(b"../")
        || name.starts_with(b".._")
        || name.starts_with(b"..@")
        || name.starts_with(b"...")
    {
        return None;
    }
    let exploded = explode_name(name);
    if exploded.language == b".."
        || exploded.language.contains(&b'/')
        || exploded.territory.contains(&b'/')
        || exploded.territory == b".."
        || exploded.modifier.contains(&b'/')
        || exploded.modifier.contains(&b'.')
    {
        return None;
    }
    for variant in exploded.variant_masks() {
        let mut locale = [0u8; 256];
        let Some(n) = exploded.write_variant(variant, &mut locale) else {
            continue;
        };
        if locale[..n].contains(&b'/') || &locale[..n] == b".." || locale[..n].starts_with(b"../")
        {
            continue;
        }
        let mut path = PathBuf {
            buf: [0; PATH_MAX],
            len: 0,
        };
        let built = path.push(q.dirname)
            && path.push(b"/")
            && path.push(&locale[..n])
            && path.push(b"/")
            && path.push(q.category.as_bytes())
            && path.push(b"/")
            && path.push(q.domain)
            && path.push(b".mo");
        if !built {
            continue;
        }
        let Some(catalog) = st.load(path.as_bytes()) else {
            continue;
        };
        // SAFETY: catalogs are leaked and only touched under the lock, which the
        // caller holds through `st`.
        let cat = unsafe { &mut *catalog };
        let Some((index, found)) = cat.mo.find(msgid) else {
            continue;
        };
        let entries = cat.mo.entry_count();
        let text = cat.raw_text(index, found).and_then(|raw| {
            cat.conversion(q.encoding)
                .and_then(|conv| conv.convert(index, raw, entries))
        });
        if let Some(text) = text {
            return Some((text, catalog));
        }
    }
    None
}

/// glibc `DCIGETTEXT`: the translation of `msgid1` (plural form for `n` when
/// `plural`) in `domainname` (null: the default domain) for `category` of `loc`,
/// or the untranslated `msgid1`/`msgid2` (Germanic plural rule).
///
/// # Safety
///
/// `domainname` must be null or NUL-terminated; `msgid1` must be null or
/// NUL-terminated; when `plural`, `msgid2` must be NUL-terminated.
unsafe fn dcigettext(
    domainname: *const c_char,
    msgid1: *const c_char,
    msgid2: *const c_char,
    plural: bool,
    n: c_ulong,
    category: c_int,
    loc: &LocaleObject,
) -> *mut c_char {
    if msgid1.is_null() {
        return null_mut();
    }
    let untranslated = if !plural || n == 1 { msgid1 } else { msgid2 }.cast_mut();
    let Some(category_name) = category_dir_name(category) else {
        return untranslated;
    };
    let locale = loc.category_name(category).to_bytes();
    // The C locale ignores LANGUAGE and never loads a catalog.
    if is_c_locale(locale) {
        return untranslated;
    }
    let saved_errno = get_errno();
    // SAFETY: NUL-terminated per the caller's contract.
    let msgid = unsafe { CStr::from_ptr(msgid1) }.to_bytes();
    // SAFETY: null or NUL-terminated per the caller's contract.
    let domain_arg = unsafe { cstr(domainname) };
    let found = {
        let mut st = STATE.lock();
        lookup(&mut st, domain_arg, msgid, category_name, locale, loc)
    };
    set_errno(saved_errno);
    match found {
        Some((text, catalog)) => {
            #[allow(
                clippy::useless_conversion,
                reason = "c_ulong is 32-bit on ILP32 targets"
            )]
            let offset = if plural {
                // SAFETY: catalogs are leaked; `header` is never written after loading.
                let header = unsafe { &(*catalog).header };
                plural_offset(header, &text.with_nul()[..text.len], u64::from(n))
            } else {
                0
            };
            // SAFETY: `offset <= text.len`, inside the NUL-terminated translation.
            unsafe { text.ptr.add(offset) }.cast::<c_char>().cast_mut()
        }
        None => untranslated,
    }
}

/// The search of [`dcigettext`] under the state lock.
fn lookup(
    st: &mut State,
    domain_arg: Option<&[u8]>,
    msgid: &[u8],
    category: &str,
    locale: &[u8],
    loc: &LocaleObject,
) -> Option<(Text, *mut Catalog)> {
    let domain: &[u8] = match domain_arg {
        Some(d) => d,
        None => st.domain.to_bytes(),
    };
    let binding = st.find_binding(domain).map(|b| {
        // SAFETY: bindings are leaked and only touched under the lock held here.
        let b = unsafe { &*b };
        (b.dirname, b.codeset)
    });
    let (dirname, codeset) = binding.unwrap_or((default_dirname(), None));
    // A relative binding is resolved against the current directory at lookup time.
    let mut absolute = PathBuf {
        buf: [0; PATH_MAX],
        len: 0,
    };
    let dirname: &[u8] = if dirname.to_bytes().starts_with(b"/") {
        dirname.to_bytes()
    } else if crate::secure::is_secure_execution() {
        // Relative bindings resolve against cwd; under AT_SECURE that is
        // attacker-influenced. Require an absolute catalog directory.
        return None;
    } else {
        let mut cwd = [0u8; PATH_MAX];
        // SAFETY: `cwd` is writable for `PATH_MAX` bytes.
        let got = unsafe { crate::unistd::getcwd(cwd.as_mut_ptr().cast(), PATH_MAX) };
        // SAFETY: on success `getcwd` wrote a NUL-terminated path into `cwd`.
        let cwd = unsafe { cstr(got) }?;
        if !(absolute.push(cwd) && absolute.push(b"/") && absolute.push(dirname.to_bytes())) {
            return None;
        }
        absolute.as_bytes()
    };
    let encoding = match codeset.or_else(|| st.output_charset()) {
        Some(e) => e,
        None => st.intern(loc.codeset_name().to_bytes())?,
    };
    // Prefer `secure_getenv`: under AT_SECURE do not honor attacker `LANGUAGE`.
    // SAFETY: static NUL-terminated key.
    let language = unsafe { cstr(crate::secure::secure_getenv(c"LANGUAGE".as_ptr())) };
    let value = language.filter(|l| !l.is_empty()).unwrap_or(locale);
    let query = Query {
        domain,
        dirname,
        category,
        encoding,
    };
    for element in value.split(|&b| b == b':').filter(|e| !e.is_empty()) {
        // Never leave the catalog directory.
        if element.contains(&b'/') || element == b".." {
            continue;
        }
        if is_c_locale(element) {
            return None;
        }
        if let Some(found) = search_locale(st, &query, element, msgid) {
            return Some(found);
        }
    }
    None
}

/// glibc's `_()`: `msg` translated in the `libc` domain for `loc`'s `LC_MESSAGES`.
pub(crate) fn libc_gettext(msg: &'static CStr, loc: &LocaleObject) -> &'static CStr {
    // SAFETY: the domain and message are NUL-terminated literals.
    let p = unsafe {
        dcigettext(
            LIBC_DOMAIN.as_ptr(),
            msg.as_ptr(),
            ptr::null(),
            false,
            0,
            LC_MESSAGES,
            loc,
        )
    };
    // SAFETY: `dcigettext` returns `msg` itself or a NUL-terminated translation
    // that is never freed.
    unsafe { CStr::from_ptr(p) }
}

/// `libc_gettext` for the calling thread's locale.
pub(crate) fn libc_gettext_active(msg: &'static CStr) -> &'static CStr {
    libc_gettext(msg, active())
}

/// Translates `msgid` in the default domain for `LC_MESSAGES` (`gettext`).
///
/// # Safety
///
/// `msgid` must be null or a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gettext(msgid: *const c_char) -> *mut c_char {
    // SAFETY: forwarded caller contract.
    unsafe { dcgettext(ptr::null(), msgid, LC_MESSAGES) }
}

/// Translates `msgid` in `domainname` for `LC_MESSAGES` (`dgettext`).
///
/// # Safety
///
/// `domainname` and `msgid` must each be null or a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dgettext(domainname: *const c_char, msgid: *const c_char) -> *mut c_char {
    // SAFETY: forwarded caller contract.
    unsafe { dcgettext(domainname, msgid, LC_MESSAGES) }
}

/// Internal alias of [`dgettext`].
///
/// # Safety
///
/// See [`dgettext`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __dgettext(
    domainname: *const c_char,
    msgid: *const c_char,
) -> *mut c_char {
    // SAFETY: forwarded caller contract.
    unsafe { dcgettext(domainname, msgid, LC_MESSAGES) }
}

/// Translates `msgid` in `domainname` for locale category `category` (`dcgettext`).
///
/// # Safety
///
/// `domainname` and `msgid` must each be null or a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dcgettext(
    domainname: *const c_char,
    msgid: *const c_char,
    category: c_int,
) -> *mut c_char {
    // SAFETY: forwarded caller contract; `msgid2` is unused without `plural`.
    unsafe { dcigettext(domainname, msgid, ptr::null(), false, 0, category, active()) }
}

/// Internal alias of [`dcgettext`].
///
/// # Safety
///
/// See [`dcgettext`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __dcgettext(
    domainname: *const c_char,
    msgid: *const c_char,
    category: c_int,
) -> *mut c_char {
    // SAFETY: forwarded caller contract.
    unsafe { dcgettext(domainname, msgid, category) }
}

/// Plural-aware [`gettext`] (`ngettext`).
///
/// # Safety
///
/// `msgid1` must be null or NUL-terminated; `msgid2` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ngettext(
    msgid1: *const c_char,
    msgid2: *const c_char,
    n: c_ulong,
) -> *mut c_char {
    // SAFETY: forwarded caller contract.
    unsafe { dcngettext(ptr::null(), msgid1, msgid2, n, LC_MESSAGES) }
}

/// Plural-aware [`dgettext`] (`dngettext`).
///
/// # Safety
///
/// See [`ngettext`]; `domainname` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dngettext(
    domainname: *const c_char,
    msgid1: *const c_char,
    msgid2: *const c_char,
    n: c_ulong,
) -> *mut c_char {
    // SAFETY: forwarded caller contract.
    unsafe { dcngettext(domainname, msgid1, msgid2, n, LC_MESSAGES) }
}

/// Plural-aware [`dcgettext`] (`dcngettext`).
///
/// # Safety
///
/// See [`dngettext`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dcngettext(
    domainname: *const c_char,
    msgid1: *const c_char,
    msgid2: *const c_char,
    n: c_ulong,
    category: c_int,
) -> *mut c_char {
    // SAFETY: forwarded caller contract.
    unsafe { dcigettext(domainname, msgid1, msgid2, true, n, category, active()) }
}

/// Sets (or with null, queries) the default text domain (`textdomain`). `""` and
/// `"messages"` select the default `"messages"`.
///
/// # Safety
///
/// `domainname` must be null or a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn textdomain(domainname: *const c_char) -> *mut c_char {
    let mut st = STATE.lock();
    // SAFETY: null or NUL-terminated per the caller's contract.
    let Some(name) = (unsafe { cstr(domainname) }) else {
        return st.domain.as_ptr().cast_mut();
    };
    let new = if name.is_empty() || name == DEFAULT_DOMAIN.to_bytes() {
        DEFAULT_DOMAIN
    } else if name == st.domain.to_bytes() {
        st.domain
    } else {
        match st.intern(name) {
            Some(d) => d,
            None => {
                drop(st);
                set_errno(ENOMEM);
                return null_mut();
            }
        }
    };
    st.domain = new;
    _nl_msg_cat_cntr.fetch_add(1, Ordering::Relaxed);
    new.as_ptr().cast_mut()
}

/// Which attribute of a binding a call sets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Dirname,
    Codeset,
}

/// glibc `set_binding_values` for one attribute: null `value` queries it.
///
/// # Safety
///
/// `domainname` and `value` must each be null or NUL-terminated.
unsafe fn set_binding(
    domainname: *const c_char,
    value: *const c_char,
    field: Field,
) -> *mut c_char {
    // SAFETY: null or NUL-terminated per the caller's contract.
    let Some(domain) = (unsafe { cstr(domainname) }).filter(|d| !d.is_empty()) else {
        return null_mut();
    };
    // SAFETY: as above.
    let value = unsafe { cstr(value) };
    let as_ptr = |s: Option<&'static CStr>| s.map_or(null_mut(), |s| s.as_ptr().cast_mut());
    let mut st = STATE.lock();
    let intern_value = |st: &mut State, v: &[u8]| -> Option<&'static CStr> {
        if field == Field::Dirname && v == default_dirname().to_bytes() {
            Some(default_dirname())
        } else {
            st.intern(v)
        }
    };
    if let Some(b) = st.find_binding(domain) {
        // SAFETY: bindings are leaked and only touched under the lock held here.
        let binding = unsafe { &mut *b };
        let current = match field {
            Field::Dirname => Some(binding.dirname),
            Field::Codeset => binding.codeset,
        };
        let Some(v) = value else {
            return as_ptr(current);
        };
        if current.map(CStr::to_bytes) == Some(v) {
            return as_ptr(current);
        }
        let Some(new) = intern_value(&mut st, v) else {
            drop(st);
            set_errno(ENOMEM);
            return null_mut();
        };
        match field {
            Field::Dirname => binding.dirname = new,
            Field::Codeset => binding.codeset = Some(new),
        }
        _nl_msg_cat_cntr.fetch_add(1, Ordering::Relaxed);
        return as_ptr(Some(new));
    }
    let Some(v) = value else {
        // Unbound domain queried: the defaults.
        return match field {
            Field::Dirname => as_ptr(Some(default_dirname())),
            Field::Codeset => null_mut(),
        };
    };
    let created = (|| {
        let new = intern_value(&mut st, v)?;
        let domain = st.intern(domain)?;
        let (dirname, codeset) = match field {
            Field::Dirname => (new, None),
            Field::Codeset => (default_dirname(), Some(new)),
        };
        let node = leak(Binding {
            next: st.bindings,
            domain,
            dirname,
            codeset,
        })?;
        st.bindings = node;
        Some(new)
    })();
    match created {
        Some(new) => {
            _nl_msg_cat_cntr.fetch_add(1, Ordering::Relaxed);
            as_ptr(Some(new))
        }
        None => {
            drop(st);
            set_errno(ENOMEM);
            null_mut()
        }
    }
}

/// Sets (or with null `dirname`, queries) the catalog directory of `domainname`
/// (`bindtextdomain`).
///
/// # Safety
///
/// `domainname` and `dirname` must each be null or a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn bindtextdomain(
    domainname: *const c_char,
    dirname: *const c_char,
) -> *mut c_char {
    // SAFETY: forwarded caller contract.
    unsafe { set_binding(domainname, dirname, Field::Dirname) }
}

/// Sets (or with null `codeset`, queries) the charset translations of
/// `domainname` are returned in (`bind_textdomain_codeset`).
///
/// # Safety
///
/// `domainname` and `codeset` must each be null or a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn bind_textdomain_codeset(
    domainname: *const c_char,
    codeset: *const c_char,
) -> *mut c_char {
    // SAFETY: forwarded caller contract.
    unsafe { set_binding(domainname, codeset, Field::Codeset) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_locale_returns_message_ids() {
        // SAFETY: literals are NUL-terminated.
        unsafe {
            let id = c"Invalid argument".as_ptr();
            assert_eq!(gettext(id).cast_const(), id);
            let (one, many) = (c"file".as_ptr(), c"files".as_ptr());
            assert_eq!(ngettext(one, many, 1).cast_const(), one);
            assert_eq!(ngettext(one, many, 2).cast_const(), many);
            assert!(gettext(ptr::null()).is_null());
            assert_eq!(
                dcgettext(ptr::null(), id, crate::locale::LC_ALL).cast_const(),
                id
            );
        }
    }

    #[test]
    fn domains_and_bindings_follow_glibc() {
        // SAFETY: literals are NUL-terminated.
        unsafe {
            let d = CStr::from_ptr(textdomain(c"purelibc-test".as_ptr()));
            assert_eq!(d.to_bytes(), b"purelibc-test");
            assert_eq!(
                CStr::from_ptr(textdomain(ptr::null())).to_bytes(),
                b"purelibc-test"
            );
            assert_eq!(
                CStr::from_ptr(textdomain(c"".as_ptr())).to_bytes(),
                b"messages"
            );

            assert!(bindtextdomain(ptr::null(), c"/x".as_ptr()).is_null());
            assert!(bindtextdomain(c"".as_ptr(), c"/x".as_ptr()).is_null());
            let q = CStr::from_ptr(bindtextdomain(c"pl-unbound".as_ptr(), ptr::null()));
            assert_eq!(q.to_bytes(), b"/usr/share/locale");
            assert!(bind_textdomain_codeset(c"pl-unbound".as_ptr(), ptr::null()).is_null());

            let set = CStr::from_ptr(bindtextdomain(c"pl-dom".as_ptr(), c"/opt/msgs".as_ptr()));
            assert_eq!(set.to_bytes(), b"/opt/msgs");
            let got = CStr::from_ptr(bindtextdomain(c"pl-dom".as_ptr(), ptr::null()));
            assert_eq!(got.to_bytes(), b"/opt/msgs");
            assert!(bind_textdomain_codeset(c"pl-dom".as_ptr(), ptr::null()).is_null());
            let cs = CStr::from_ptr(bind_textdomain_codeset(
                c"pl-dom".as_ptr(),
                c"ISO-8859-1".as_ptr(),
            ));
            assert_eq!(cs.to_bytes(), b"ISO-8859-1");
            let dir = CStr::from_ptr(bindtextdomain(c"pl-dom".as_ptr(), ptr::null()));
            assert_eq!(dir.to_bytes(), b"/opt/msgs");
        }
    }

    #[test]
    fn c_locale_names() {
        assert!(is_c_locale(b"C"));
        assert!(is_c_locale(b"C.UTF-8"));
        assert!(is_c_locale(b"POSIX"));
        assert!(!is_c_locale(b"Ca_ES"));
        assert!(!is_c_locale(b"pt_BR.UTF-8"));
    }
}
