//! Native Language Support message catalogs (`<nl_types.h>`).

use core::ffi::{CStr, c_char, c_int, c_void};

use purelibc_alloc::{free, malloc};

use crate::errno::{EBADF, EINVAL, ENOENT, ENOMEM, set_errno};
use crate::fcntl::{O_RDONLY, open};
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

/// Opens a message catalog (`catopen(3)`).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated catalog name or pathname.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn catopen(name: *const c_char, _flag: c_int) -> nl_catd {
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

    // Only attempt direct path open when `name` contains '/' (POSIX rule).
    if bytes.contains(&b'/') {
        // SAFETY: `name` is NUL-terminated.
        let fd = unsafe { open(name, O_RDONLY, 0) };
        if fd < 0 {
            return (-1isize) as nl_catd;
        }
        let mut st = stat::default();
        // SAFETY: `fd` is open and `st` is writable.
        if unsafe { fstat(fd, &mut st) } < 0 || st.st_size < 12 {
            // SAFETY: `fd` is open.
            unsafe { close(fd) };
            set_errno(EINVAL);
            return (-1isize) as nl_catd;
        }
        let sz = st.st_size as usize;
        // SAFETY: `fd` is open and readable.
        let map = unsafe { mmap(core::ptr::null_mut(), sz, PROT_READ, MAP_PRIVATE, fd, 0) };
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
        return cat.cast();
    }

    set_errno(ENOENT);
    (-1isize) as nl_catd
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
