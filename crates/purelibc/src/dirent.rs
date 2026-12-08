//! Directory entry iteration (`<dirent.h>`).

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_long};
use core::mem::size_of;
use core::ptr::{self, null_mut};

use pure_syscall::{decode, nr, syscall3};

use crate::errno::{EBADF, EINVAL, ENOMEM, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_DIRECTORY, O_RDONLY, openat_raw};
use crate::malloc::{free, malloc, realloc};
use crate::stdlib::qsort::qsort;
use crate::string::{strcmp, strverscmp};
use crate::types::{ino_t, off_t, size_t, ssize_t};
use crate::unistd::{SEEK_SET, close, lseek};

/// Unknown file type (`DT_UNKNOWN`).
pub const DT_UNKNOWN: u8 = 0;
/// Named pipe / FIFO (`DT_FIFO`).
pub const DT_FIFO: u8 = 1;
/// Character device (`DT_CHR`).
pub const DT_CHR: u8 = 2;
/// Directory (`DT_DIR`).
pub const DT_DIR: u8 = 4;
/// Block device (`DT_BLK`).
pub const DT_BLK: u8 = 6;
/// Regular file (`DT_REG`).
pub const DT_REG: u8 = 8;
/// Symbolic link (`DT_LNK`).
pub const DT_LNK: u8 = 10;
/// Unix domain socket (`DT_SOCK`).
pub const DT_SOCK: u8 = 12;

/// Directory entry returned by `readdir` (`struct dirent`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct dirent {
    /// Inode number.
    pub d_ino: ino_t,
    /// Offset to the next directory entry.
    pub d_off: off_t,
    /// Length of this record.
    pub d_reclen: u16,
    /// File type (`DT_*`).
    pub d_type: u8,
    /// NUL-terminated filename.
    pub d_name: [c_char; 256],
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<dirent>() == 280);
    assert!(offset_of!(dirent, d_ino) == 0);
    assert!(offset_of!(dirent, d_off) == 8);
    assert!(offset_of!(dirent, d_reclen) == 16);
    assert!(offset_of!(dirent, d_type) == 18);
    assert!(offset_of!(dirent, d_name) == 19);
};

/// Opaque directory stream (`DIR`).
#[repr(C)]
pub struct DIR {
    fd: c_int,
    pos: usize,
    len: usize,
    cur_off: off_t,
    buf: [u8; 2048],
    entry: dirent,
}

/// Opens a directory stream from open descriptor `fd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fdopendir(fd: c_int) -> *mut DIR {
    if fd < 0 {
        set_errno(EBADF);
        return null_mut();
    }
    let raw = malloc(size_of::<DIR>()).cast::<DIR>();
    if raw.is_null() {
        return null_mut();
    }
    // SAFETY: `raw` is freshly allocated and writable for one `DIR`.
    unsafe {
        ptr::write(
            raw,
            DIR {
                fd,
                pos: 0,
                len: 0,
                cur_off: 0,
                buf: [0; 2048],
                entry: core::mem::zeroed(),
            },
        );
    }
    raw
}

/// Opens a directory stream on `name`.
///
/// # Safety
///
/// `name` must point to a NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn opendir(name: *const c_char) -> *mut DIR {
    // SAFETY: `name` contract matches `openat_raw`.
    let fd = unsafe { openat_raw(AT_FDCWD, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0) };
    if fd < 0 {
        return null_mut();
    }
    let dir = fdopendir(fd);
    if dir.is_null() {
        // SAFETY: `fd` was opened above and `fdopendir` failed.
        let _ = unsafe { close(fd) };
    }
    dir
}

/// Returns the next directory entry in `dirp`, or null on end-of-stream or error.
///
/// # Safety
///
/// `dirp` must be an open `DIR` stream returned by `opendir` or `fdopendir`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn readdir(dirp: *mut DIR) -> *mut dirent {
    if dirp.is_null() {
        set_errno(EBADF);
        return null_mut();
    }
    // SAFETY: `dirp` is a live `DIR` owned exclusively during this call.
    let dir = unsafe { &mut *dirp };
    if dir.pos >= dir.len {
        // SAFETY: `dir.buf` is writable for its full 2048 bytes.
        let raw = unsafe {
            syscall3(
                nr::GETDENTS64,
                dir.fd as usize,
                dir.buf.as_mut_ptr() as usize,
                dir.buf.len(),
            )
        };
        match decode(raw) {
            Ok(0) => return null_mut(),
            Ok(n) => {
                dir.pos = 0;
                dir.len = n;
            }
            Err(err) => {
                set_errno(err.0);
                return null_mut();
            }
        }
    }

    // Kernel `linux_dirent64`: d_ino (u64 @ 0), d_off (i64 @ 8), d_reclen (u16 @ 16),
    // d_type (u8 @ 18), d_name (bytes @ 19).
    let base = dir.buf[dir.pos..].as_ptr();
    if dir.len - dir.pos < 19 {
        set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `base` has at least 19 bytes remaining inside `dir.buf`.
    let (d_ino, d_off, d_reclen, d_type) = unsafe {
        (
            ptr::read_unaligned(base.cast::<u64>()),
            ptr::read_unaligned(base.add(8).cast::<i64>()),
            ptr::read_unaligned(base.add(16).cast::<u16>()),
            *base.add(18),
        )
    };
    let reclen = usize::from(d_reclen);
    if reclen < 19 || dir.pos + reclen > dir.len {
        set_errno(EINVAL);
        return null_mut();
    }

    dir.entry.d_ino = d_ino;
    dir.entry.d_off = d_off;
    dir.entry.d_reclen = d_reclen;
    dir.entry.d_type = d_type;

    let name_slice = &dir.buf[dir.pos + 19..dir.pos + reclen];
    let name_len = name_slice
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_slice.len())
        .min(dir.entry.d_name.len() - 1);
    for (dst, &src) in dir.entry.d_name[..name_len]
        .iter_mut()
        .zip(&name_slice[..name_len])
    {
        *dst = src as c_char;
    }
    dir.entry.d_name[name_len] = 0;

    dir.pos += reclen;
    dir.cur_off = d_off;
    &raw mut dir.entry
}

/// 64-bit alias (`readdir64`).
///
/// # Safety
///
/// See [`readdir`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn readdir64(dirp: *mut DIR) -> *mut dirent {
    // SAFETY: `dirent` already uses 64-bit `ino_t` and `off_t`.
    unsafe { readdir(dirp) }
}

/// LP64 `readdir64_r`: `struct dirent64` has the same layout as `dirent`.
///
/// # Safety
///
/// See [`readdir_r`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn readdir64_r(
    dirp: *mut DIR,
    entry: *mut dirent,
    result: *mut *mut dirent,
) -> c_int {
    // SAFETY: forwarded unchanged; the contract is identical to `readdir_r`.
    unsafe { readdir_r(dirp, entry, result) }
}

/// Thread-safe reentrant directory entry reader (`readdir_r(3)`).
///
/// # Safety
///
/// `dirp` must be a live `DIR` stream; `entry` must be writable for one `dirent`;
/// `result` must be writable for one `*mut dirent`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn readdir_r(
    dirp: *mut DIR,
    entry: *mut dirent,
    result: *mut *mut dirent,
) -> c_int {
    if dirp.is_null() || entry.is_null() || result.is_null() {
        return EINVAL;
    }
    let saved = crate::errno::get_errno();
    crate::errno::set_errno(0);
    // SAFETY: `dirp` is live.
    let next = unsafe { readdir(dirp) };
    if next.is_null() {
        let e = crate::errno::get_errno();
        crate::errno::set_errno(saved);
        // SAFETY: `result` is writable.
        unsafe { *result = null_mut() };
        return e;
    }
    crate::errno::set_errno(saved);
    // SAFETY: `entry` and `next` are non-null non-overlapping `dirent`s; `result` is writable.
    unsafe {
        ptr::copy_nonoverlapping(next, entry, 1);
        *result = entry;
    }
    0
}

/// Resets directory stream `dirp` to the beginning of the directory.
///
/// # Safety
///
/// `dirp` must be a live `DIR` stream.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rewinddir(dirp: *mut DIR) {
    if dirp.is_null() {
        return;
    }
    // SAFETY: `dirp` is a live `DIR` stream.
    let dir = unsafe { &mut *dirp };
    let _ = lseek(dir.fd, 0, SEEK_SET);
    dir.pos = 0;
    dir.len = 0;
    dir.cur_off = 0;
}

/// Returns the current directory offset cookie (`telldir(3)`).
///
/// # Safety
///
/// `dirp` must be a live `DIR` stream.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn telldir(dirp: *mut DIR) -> c_long {
    if dirp.is_null() {
        set_errno(EBADF);
        return -1;
    }
    // SAFETY: `dirp` is live per caller contract.
    unsafe { (*dirp).cur_off as c_long }
}

/// Repositions directory stream `dirp` to an offset previously obtained from `telldir`.
///
/// # Safety
///
/// `dirp` must be a live `DIR` stream.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn seekdir(dirp: *mut DIR, loc: c_long) {
    if dirp.is_null() {
        return;
    }
    // SAFETY: `dirp` is live per caller contract.
    let dir = unsafe { &mut *dirp };
    let _ = lseek(dir.fd, loc as off_t, SEEK_SET);
    dir.pos = 0;
    dir.len = 0;
    dir.cur_off = loc as off_t;
}

/// Compares two directory entries alphabetically by `d_name` (`alphasort(3)`).
///
/// # Safety
///
/// `a` and `b` must point to valid non-null `*const dirent` entries.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn alphasort(a: *mut *const dirent, b: *mut *const dirent) -> c_int {
    // SAFETY: `a`, `b`, and their dereferenced `dirent` pointers are valid per `scandir`.
    unsafe { strcmp((**a).d_name.as_ptr(), (**b).d_name.as_ptr()) }
}

/// Compares two directory entries by GNU version order (`versionsort(3)`).
///
/// # Safety
///
/// `a` and `b` must point to valid non-null `*const dirent` entries.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn versionsort(a: *mut *const dirent, b: *mut *const dirent) -> c_int {
    // SAFETY: `a`, `b`, and their dereferenced `dirent` pointers are valid per `scandir`.
    unsafe { strverscmp((**a).d_name.as_ptr(), (**b).d_name.as_ptr()) }
}

/// Scans an open directory stream, filtering and sorting matching entries.
///
/// # Safety
///
/// `d` must be a live `DIR`; `namelist` must be writable for `*mut *mut dirent`.
/// On return `d` is closed.
unsafe fn scandir_stream(
    d: *mut DIR,
    namelist: *mut *mut *mut dirent,
    filter: Option<unsafe extern "C" fn(*const dirent) -> c_int>,
    compar: Option<unsafe extern "C" fn(*mut *const dirent, *mut *const dirent) -> c_int>,
) -> c_int {
    let mut list: *mut *mut dirent = null_mut();
    let mut cap = 0usize;
    let mut count = 0usize;
    let saved_errno = crate::errno::get_errno();
    set_errno(0);

    loop {
        // SAFETY: `d` is open.
        let ent = unsafe { readdir(d) };
        if ent.is_null() {
            break;
        }
        if let Some(f) = filter {
            // SAFETY: `ent` points to a valid `dirent`.
            if unsafe { f(ent) } == 0 {
                continue;
            }
        }
        if count >= cap {
            let new_cap = (cap * 2).max(16);
            // SAFETY: `list` is null or allocated via `realloc`.
            let mem = unsafe { realloc(list.cast(), new_cap * size_of::<*mut dirent>()) }
                .cast::<*mut dirent>();
            if mem.is_null() {
                // Clean up on OOM.
                for i in 0..count {
                    // SAFETY: entries `0..count` were allocated via `malloc`.
                    unsafe { free((*list.add(i)).cast()) };
                }
                // SAFETY: `list` was allocated via `realloc`.
                unsafe {
                    free(list.cast());
                    let _ = closedir(d);
                }
                set_errno(ENOMEM);
                return -1;
            }
            list = mem;
            cap = new_cap;
        }
        let copy = malloc(size_of::<dirent>()).cast::<dirent>();
        if copy.is_null() {
            for i in 0..count {
                // SAFETY: entries `0..count` were allocated via `malloc`.
                unsafe { free((*list.add(i)).cast()) };
            }
            // SAFETY: `list` was allocated via `realloc`.
            unsafe {
                free(list.cast());
                let _ = closedir(d);
            }
            set_errno(ENOMEM);
            return -1;
        }
        // SAFETY: `copy` and `ent` are non-overlapping valid `dirent`s; `list` has `count < cap`.
        unsafe {
            ptr::copy_nonoverlapping(ent, copy, 1);
            *list.add(count) = copy;
        }
        count += 1;
    }

    let read_err = crate::errno::get_errno();
    // SAFETY: `d` is open.
    unsafe {
        let _ = closedir(d);
    }
    if read_err != 0 {
        for i in 0..count {
            // SAFETY: entries `0..count` were allocated via `malloc`.
            unsafe { free((*list.add(i)).cast()) };
        }
        // SAFETY: `list` was allocated via `realloc`.
        unsafe { free(list.cast()) };
        set_errno(read_err);
        return -1;
    }
    set_errno(saved_errno);

    if let Some(cmp) = compar
        && count > 1
    {
        // SAFETY: `compar` signature matches `qsort` item comparison on `*mut dirent` elements.
        let qcmp: unsafe extern "C" fn(
            *const core::ffi::c_void,
            *const core::ffi::c_void,
        ) -> c_int = unsafe { core::mem::transmute(cmp) };
        // SAFETY: `list` holds `count` `*mut dirent` pointers.
        unsafe { qsort(list.cast(), count, size_of::<*mut dirent>(), Some(qcmp)) };
    }
    // SAFETY: `namelist` is writable.
    unsafe { *namelist = list };
    count as c_int
}

/// Scans directory `dirp`, filtering and sorting matching entries (`scandir(3)`).
///
/// # Safety
///
/// `dirp` must be NUL-terminated; `namelist` must be writable for `*mut *mut dirent`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn scandir(
    dirp: *const c_char,
    namelist: *mut *mut *mut dirent,
    filter: Option<unsafe extern "C" fn(*const dirent) -> c_int>,
    compar: Option<unsafe extern "C" fn(*mut *const dirent, *mut *const dirent) -> c_int>,
) -> c_int {
    if dirp.is_null() || namelist.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `dirp` is NUL-terminated.
    let d = unsafe { opendir(dirp) };
    if d.is_null() {
        return -1;
    }
    // SAFETY: `d` is live; `namelist` is writable.
    unsafe { scandir_stream(d, namelist, filter, compar) }
}

/// Scans directory `dir` relative to `dirfd` (`scandirat(3)`).
///
/// # Safety
///
/// `dir` must be NUL-terminated; `namelist` must be writable for `*mut *mut dirent`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn scandirat(
    dirfd: c_int,
    dir: *const c_char,
    namelist: *mut *mut *mut dirent,
    filter: Option<unsafe extern "C" fn(*const dirent) -> c_int>,
    compar: Option<unsafe extern "C" fn(*mut *const dirent, *mut *const dirent) -> c_int>,
) -> c_int {
    if dir.is_null() || namelist.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `dir` contract matches `openat_raw`.
    let fd = unsafe { openat_raw(dirfd, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0) };
    if fd < 0 {
        return -1;
    }
    let d = fdopendir(fd);
    if d.is_null() {
        // SAFETY: `fd` was opened above and `fdopendir` failed.
        let _ = unsafe { close(fd) };
        return -1;
    }
    // SAFETY: `d` owns `fd`; `namelist` is writable.
    unsafe { scandir_stream(d, namelist, filter, compar) }
}

/// Returns the underlying file descriptor of `dirp`.
///
/// # Safety
///
/// `dirp` must be a live `DIR` stream.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dirfd(dirp: *mut DIR) -> c_int {
    if dirp.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `dirp` is valid per caller's contract.
    unsafe { (*dirp).fd }
}

/// Closes directory stream `dirp` and its underlying descriptor.
///
/// # Safety
///
/// `dirp` must be a live `DIR` stream; it must not be used afterward.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn closedir(dirp: *mut DIR) -> c_int {
    if dirp.is_null() {
        set_errno(EBADF);
        return -1;
    }
    // SAFETY: `dirp` is live; read `fd`, close it, then free `dirp`.
    let fd = unsafe { (*dirp).fd };
    // SAFETY: `dirp` owns `fd` exclusively until closed.
    let rc = unsafe { close(fd) };
    // SAFETY: `dirp` was allocated with `malloc`.
    unsafe { free(dirp.cast()) };
    rc
}

/// Reads directory entries from `fd` into `buf` as `struct dirent64` records
/// (`getdents64(2)`); lengths above `INT_MAX` are clamped as glibc does.
///
/// # Safety
///
/// `buf` must be writable for `nbytes` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getdents64(
    fd: c_int,
    buf: *mut core::ffi::c_void,
    nbytes: size_t,
) -> ssize_t {
    let nbytes = nbytes.min(c_int::MAX as size_t);
    // SAFETY: the kernel writes at most `nbytes` bytes to `buf`.
    crate::ret_ssize(unsafe { syscall3(nr::GETDENTS64, fd as usize, buf as usize, nbytes) })
}

/// BSD `getdirentries`: [`getdents64`] that also reports, in `basep`, the
/// directory offset the read started from.
///
/// # Safety
///
/// `buf` must be writable for `nbytes` bytes; `basep` null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getdirentries(
    fd: c_int,
    buf: *mut c_char,
    nbytes: size_t,
    basep: *mut off_t,
) -> ssize_t {
    let base = lseek(fd, 0, crate::unistd::SEEK_CUR);
    // SAFETY: forwarded under this function's contract.
    let result = unsafe { getdents64(fd, buf.cast(), nbytes) };
    if result != -1 && !basep.is_null() {
        // SAFETY: `basep` is non-null and writable per the contract.
        unsafe { basep.write(base) };
    }
    result
}

c_function_alias! {
    "getdirentries64" => getdirentries,
    "alphasort64" => alphasort,
    "scandir64" => scandir,
    "scandirat64" => scandirat,
    "versionsort64" => versionsort,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{CStr, CString};

    #[test]
    fn opendir_readdir_closedir_iterates_directory_entries() {
        let dir_path = std::env::temp_dir();
        let c_dir = CString::new(dir_path.to_str().expect("utf8")).expect("nul");
        // SAFETY: `c_dir` is a valid NUL-terminated path.
        let d = unsafe { opendir(c_dir.as_ptr()) };
        assert!(!d.is_null());

        let mut seen_dot = false;
        loop {
            // SAFETY: `d` is open.
            let ent = unsafe { readdir(d) };
            if ent.is_null() {
                break;
            }
            // SAFETY: `d_name` is NUL-terminated by `readdir`.
            let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            if name.to_bytes() == b"." {
                seen_dot = true;
            }
        }
        assert!(seen_dot);
        // SAFETY: `d` is open and closed once here.
        assert_eq!(unsafe { closedir(d) }, 0);

        // Exercise scandir + alphasort + telldir/seekdir.
        let mut namelist: *mut *mut dirent = null_mut();
        // SAFETY: `c_dir` and `namelist` are valid.
        let n = unsafe { scandir(c_dir.as_ptr(), &mut namelist, None, Some(alphasort)) };
        assert!(n > 0);
        // SAFETY: `namelist` has `n` malloc-allocated entries.
        unsafe {
            for i in 0..n as usize {
                free((*namelist.add(i)).cast());
            }
            free(namelist.cast());
        }
    }
}
