//! Native Language Support message catalogs (`<nl_types.h>`).

use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr;

use purelibc_alloc::{free, malloc};

use crate::errno::{EBADF, EINVAL, ENOENT, ENOMEM, set_errno};
use crate::fcntl::{O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, open};
use crate::secure::secure_getenv;
use crate::sys::mman::{MAP_FAILED, MAP_PRIVATE, PROT_READ, mmap, munmap};
use crate::sys::stat::fstat;
use crate::types::stat;
use crate::unistd::close;

/// Default set identifier (`NL_SETD`).
pub const NL_SETD: c_int = 1;
/// Use `LC_MESSAGES` instead of `LANG` (`NL_CAT_LOCALE`).
pub const NL_CAT_LOCALE: c_int = 1;

/// Numeric locale item index (`nl_item`).
pub use crate::locale::nl_item;
/// Message catalog descriptor (`nl_catd`).
#[allow(non_camel_case_types)]
pub type nl_catd = *mut c_void;

const CAT_MAGIC_BE: u32 = 0xff88_ff89;
const DEFAULT_NLSPATH: &[u8] = b"/usr/share/nls/%N:/usr/local/share/nls/%N";

#[repr(C)]
struct Catalog {
    mapped: *mut u8,
    size: usize,
    nsets: u32,
}

fn read_be_u32(slice: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = slice.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

unsafe fn open_catalog_path(path: *const c_char) -> nl_catd {
    // SAFETY: `path` is NUL-terminated. `O_NOFOLLOW` blocks symlink swap;
    // `O_NONBLOCK` avoids blocking forever on a FIFO before the type check.
    let fd = unsafe { open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0) };
    if fd < 0 {
        return (-1isize) as nl_catd;
    }
    let mut st = stat::default();
    // SAFETY: `fd` is open and `st` is writable.
    if unsafe { fstat(fd, &mut st) } < 0
        || (st.st_mode & crate::sys::stat::S_IFMT) != crate::sys::stat::S_IFREG
        || st.st_size < 12
    {
        // SAFETY: `fd` is open.
        unsafe { close(fd) };
        set_errno(EINVAL);
        return (-1isize) as nl_catd;
    }
    // Cap catalog maps to avoid unbounded mmap of a huge/special file.
    const CAT_MAX: i64 = 16 * 1024 * 1024;
    if st.st_size > CAT_MAX {
        // SAFETY: `fd` is open.
        unsafe { close(fd) };
        set_errno(ENOMEM);
        return (-1isize) as nl_catd;
    }
    let sz = st.st_size as usize;
    // SAFETY: `fd` is open and readable.
    let map = unsafe { mmap(ptr::null_mut(), sz, PROT_READ, MAP_PRIVATE, fd, 0) };
    // SAFETY: `fd` is open.
    unsafe { close(fd) };
    if map == MAP_FAILED {
        return (-1isize) as nl_catd;
    }
    // SAFETY: `map` is valid for `sz` bytes.
    let view = unsafe { core::slice::from_raw_parts(map.cast::<u8>(), sz) };
    let magic = read_be_u32(view, 0).unwrap_or(0);
    let nsets = read_be_u32(view, 4).unwrap_or(0);
    if magic != CAT_MAGIC_BE {
        // SAFETY: `map` was mapped for `sz` bytes.
        unsafe { munmap(map, sz) };
        set_errno(EINVAL);
        return (-1isize) as nl_catd;
    }
    let cat = malloc(core::mem::size_of::<Catalog>()).cast::<Catalog>();
    if cat.is_null() {
        // SAFETY: `map` was mapped for `sz` bytes.
        unsafe { munmap(map, sz) };
        set_errno(ENOMEM);
        return (-1isize) as nl_catd;
    }
    // SAFETY: `cat` is freshly allocated.
    unsafe {
        *cat = Catalog {
            mapped: map.cast(),
            size: sz,
            nsets,
        };
    }
    cat.cast()
}

struct LocaleParts<'a> {
    full: &'a [u8],
    lang: &'a [u8],
    territory: &'a [u8],
    codeset: &'a [u8],
}

fn split_locale(raw: &[u8]) -> LocaleParts<'_> {
    // Forms: lang[_TERRITORY][.codeset][@modifier]
    let full = raw;
    let no_mod = raw.split(|&b| b == b'@').next().unwrap_or(raw);
    let (base, codeset) = match no_mod.iter().position(|&b| b == b'.') {
        Some(i) => (&no_mod[..i], &no_mod[i + 1..]),
        None => (no_mod, &b""[..]),
    };
    let (lang, territory) = match base.iter().position(|&b| b == b'_') {
        Some(i) => (&base[..i], &base[i + 1..]),
        None => (base, &b""[..]),
    };
    LocaleParts {
        full,
        lang,
        territory,
        codeset,
    }
}

/// Copies the active locale name into `buf` (NUL-terminated). Returns byte length without NUL.
unsafe fn copy_locale_for_catopen(flag: c_int, buf: &mut [u8]) -> usize {
    // POSIX: NL_CAT_LOCALE uses LC_MESSAGES; otherwise LANG. Always via secure_getenv.
    let primary = if flag == NL_CAT_LOCALE {
        c"LC_MESSAGES"
    } else {
        c"LANG"
    };
    // SAFETY: secure_getenv contract.
    let mut p = unsafe { secure_getenv(primary.as_ptr()) };
    if p.is_null() {
        // SAFETY: fallback LANG.
        p = unsafe { secure_getenv(c"LANG".as_ptr()) };
    }
    if p.is_null() {
        // SAFETY: fallback LC_ALL.
        p = unsafe { secure_getenv(c"LC_ALL".as_ptr()) };
    }
    let bytes: &[u8] = if p.is_null() {
        b"C"
    } else {
        // SAFETY: non-null environ C string.
        unsafe { CStr::from_ptr(p) }.to_bytes()
    };
    let n = bytes.len().min(buf.len().saturating_sub(1));
    buf[..n].copy_from_slice(&bytes[..n]);
    buf[n] = 0;
    n
}

fn expand_nlspath_template(
    template: &[u8],
    name: &[u8],
    loc: &LocaleParts<'_>,
    out: &mut [u8],
) -> Option<usize> {
    let mut oi = 0usize;
    let mut i = 0usize;
    while i < template.len() {
        if template[i] == b'%' && i + 1 < template.len() {
            let rep: &[u8] = match template[i + 1] {
                b'N' => name,
                b'L' => loc.full,
                b'l' => loc.lang,
                b't' => loc.territory,
                b'c' => loc.codeset,
                other => {
                    if oi + 2 > out.len() {
                        return None;
                    }
                    out[oi] = b'%';
                    out[oi + 1] = other;
                    oi += 2;
                    i += 2;
                    continue;
                }
            };
            if oi + rep.len() > out.len() {
                return None;
            }
            out[oi..oi + rep.len()].copy_from_slice(rep);
            oi += rep.len();
            i += 2;
            continue;
        }
        if oi >= out.len() {
            return None;
        }
        out[oi] = template[i];
        oi += 1;
        i += 1;
    }
    if oi >= out.len() {
        return None;
    }
    out[oi] = 0;
    Some(oi)
}

unsafe fn catopen_via_nlspath(name: &[u8], flag: c_int) -> nl_catd {
    // Under AT_SECURE / setuid, ignore attacker-controlled NLSPATH (use system default).
    // SAFETY: `secure_getenv` returns null or a NUL-terminated environ entry.
    let env = unsafe { secure_getenv(c"NLSPATH".as_ptr()) };
    let path_bytes: &[u8] = if env.is_null() {
        DEFAULT_NLSPATH
    } else {
        // SAFETY: non-null return is a NUL-terminated string.
        unsafe { CStr::from_ptr(env) }.to_bytes()
    };

    let mut loc_buf = [0u8; 128];
    // SAFETY: locale copied into stack buffer for the search.
    let loc_len = unsafe { copy_locale_for_catopen(flag, &mut loc_buf) };
    let loc = split_locale(&loc_buf[..loc_len]);

    let mut component = [0u8; 512];
    for part in path_bytes.split(|&b| b == b':') {
        if part.is_empty() {
            continue;
        }
        let Some(_n) = expand_nlspath_template(part, name, &loc, &mut component) else {
            continue;
        };
        // SAFETY: `component` is NUL-terminated by expand.
        let cat = unsafe { open_catalog_path(component.as_ptr().cast()) };
        if cat != (-1isize) as nl_catd {
            return cat;
        }
    }
    set_errno(ENOENT);
    (-1isize) as nl_catd
}

/// Opens a message catalog (`catopen(3)`).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated catalog name or pathname.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn catopen(name: *const c_char, flag: c_int) -> nl_catd {
    if name.is_null() {
        set_errno(EINVAL);
        return (-1isize) as nl_catd;
    }
    // SAFETY: `name` is NUL-terminated.
    let bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
    if bytes.is_empty() {
        set_errno(ENOENT);
        return (-1isize) as nl_catd;
    }

    // Direct pathname when `name` contains '/' (POSIX rule).
    if bytes.contains(&b'/') {
        // SAFETY: `name` is a NUL-terminated pathname.
        return unsafe { open_catalog_path(name) };
    }

    // SAFETY: `bytes` is the catalog basename from a NUL-terminated C string.
    unsafe { catopen_via_nlspath(bytes, flag) }
}

/// Retrieves message `msg_id` from set `set_id` in `catalog` (`catgets(3)`).
///
/// # Safety
///
/// `catalog` must be valid (or `(nl_catd)-1`); `s` must be a valid NUL-terminated fallback string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn catgets(
    catalog: nl_catd,
    set_id: c_int,
    msg_id: c_int,
    s: *const c_char,
) -> *mut c_char {
    if catalog.is_null() || catalog == (-1isize) as nl_catd || set_id < 0 || msg_id < 0 {
        set_errno(EBADF);
        return s.cast_mut();
    }
    // SAFETY: `catalog` came from `catopen`.
    let cat = unsafe { &*catalog.cast::<Catalog>() };
    // SAFETY: `cat.mapped` is mapped for `cat.size` bytes.
    let data = unsafe { core::slice::from_raw_parts(cat.mapped, cat.size) };
    let nsets = cat.nsets as usize;
    let header_end = 12usize;
    let set_table_bytes = nsets.saturating_mul(12);
    let Some(sets_end) = header_end.checked_add(set_table_bytes) else {
        return s.cast_mut();
    };
    if sets_end > data.len() {
        return s.cast_mut();
    }
    let set_hdr_size = read_be_u32(data, 8).unwrap_or(0) as usize;
    let Some(msg_base) = header_end.checked_add(set_hdr_size) else {
        return s.cast_mut();
    };

    for i in 0..nsets {
        let off = header_end + i * 12;
        if read_be_u32(data, off) == Some(set_id as u32) {
            let nmsgs = read_be_u32(data, off + 4).unwrap_or(0) as usize;
            let idx = read_be_u32(data, off + 8).unwrap_or(0) as usize;
            let str_base = msg_base.saturating_add(set_hdr_size);
            for j in 0..nmsgs {
                let moff = msg_base.saturating_add((idx + j).saturating_mul(12));
                if moff + 12 > data.len() {
                    break;
                }
                if read_be_u32(data, moff) == Some(msg_id as u32) {
                    let soff =
                        str_base.saturating_add(read_be_u32(data, moff + 8).unwrap_or(0) as usize);
                    if soff < data.len() && data[soff..].contains(&0) {
                        // SAFETY: `soff < cat.size` and NUL-terminated inside mapping.
                        return unsafe { cat.mapped.add(soff).cast() };
                    }
                }
            }
            break;
        }
    }
    s.cast_mut()
}

/// Closes a message catalog descriptor (`catclose(3)`).
///
/// # Safety
///
/// `catalog` must have been returned by `catopen`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn catclose(catalog: nl_catd) -> c_int {
    if catalog.is_null() || catalog == (-1isize) as nl_catd {
        set_errno(EBADF);
        return -1;
    }
    // SAFETY: `catalog` came from `catopen`.
    let cat = unsafe { &*catalog.cast::<Catalog>() };
    // SAFETY: `cat.mapped` was mapped for `cat.size` bytes.
    unsafe { munmap(cat.mapped.cast(), cat.size) };
    // SAFETY: `catalog` came from `malloc`.
    unsafe { free(catalog) };
    0
}
