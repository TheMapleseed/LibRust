//! BSD filesystem table (`<fstab.h>`), layered on `/etc/fstab` via `mntent`.

use core::ffi::{c_char, c_int};
use core::ptr::null_mut;

use crate::ffi::SyncCell;
use crate::mntent::{endmntent, getmntent_r, setmntent};
use crate::stdio::FILE;
use crate::string::strcmp;
use crate::sync::SpinLock;

/// Parsed fstab entry (`struct fstab`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct fstab {
    /// Block special device name.
    pub fs_spec: *mut c_char,
    /// Mount-point path.
    pub fs_file: *mut c_char,
    /// Filesystem type string.
    pub fs_vfstype: *mut c_char,
    /// Mount options string.
    pub fs_mntops: *mut c_char,
    /// Derived type keyword (`rw`/`ro`/`sw`/`xx`/`rq`).
    pub fs_type: *const c_char,
    /// Dump frequency.
    pub fs_freq: c_int,
    /// fsck pass number.
    pub fs_passno: c_int,
}

static FS_LOCK: SpinLock<()> = SpinLock::new(());
static FS_STREAM: SyncCell<*mut FILE> = SyncCell::new(null_mut());
static FS_ENT: SyncCell<fstab> = SyncCell::new(fstab {
    fs_spec: null_mut(),
    fs_file: null_mut(),
    fs_vfstype: null_mut(),
    fs_mntops: null_mut(),
    fs_type: core::ptr::null(),
    fs_freq: 0,
    fs_passno: 0,
});
static FS_BUF: SyncCell<[u8; 4096]> = SyncCell::new([0; 4096]);

fn has_opt_token(opts: &[u8], token: &[u8]) -> bool {
    let mut rest = opts;
    while !rest.is_empty() {
        let (piece, next) = match rest.iter().position(|&b| b == b',') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => (rest, [].as_slice()),
        };
        let mut p = piece;
        while p.first().is_some_and(|b| b.is_ascii_whitespace()) {
            p = &p[1..];
        }
        while p.last().is_some_and(|b| b.is_ascii_whitespace()) {
            p = &p[..p.len() - 1];
        }
        if p == token {
            return true;
        }
        rest = next;
    }
    false
}

fn classify_type(opts: *mut c_char) -> *const c_char {
    if opts.is_null() {
        return c"rw".as_ptr();
    }
    // SAFETY: `opts` is a NUL-terminated mount-options string from `getmntent_r`.
    let bytes = unsafe { core::ffi::CStr::from_ptr(opts) }.to_bytes();
    if has_opt_token(bytes, b"xx") || has_opt_token(bytes, b"ignore") {
        return c"xx".as_ptr();
    }
    if has_opt_token(bytes, b"sw") || has_opt_token(bytes, b"swap") {
        return c"sw".as_ptr();
    }
    if has_opt_token(bytes, b"rq") {
        return c"rq".as_ptr();
    }
    if has_opt_token(bytes, b"ro") {
        return c"ro".as_ptr();
    }
    c"rw".as_ptr()
}

fn fill_from_mnt(ent: &mut fstab, mnt: &crate::mntent::mntent) {
    ent.fs_spec = mnt.mnt_fsname;
    ent.fs_file = mnt.mnt_dir;
    ent.fs_vfstype = mnt.mnt_type;
    ent.fs_mntops = mnt.mnt_opts;
    ent.fs_type = classify_type(mnt.mnt_opts);
    ent.fs_freq = mnt.mnt_freq;
    ent.fs_passno = mnt.mnt_passno;
}

/// Caller must hold `FS_LOCK`.
fn setfsent_locked() -> c_int {
    // SAFETY: guarded by `FS_LOCK`.
    let cur = unsafe { *FS_STREAM.as_ptr() };
    if !cur.is_null() {
        // SAFETY: stream opened by a prior `setfsent`.
        unsafe { endmntent(cur) };
    }
    // SAFETY: static path / mode literals.
    let fp = unsafe { setmntent(c"/etc/fstab".as_ptr(), c"r".as_ptr()) };
    // SAFETY: guarded by `FS_LOCK`.
    unsafe { *FS_STREAM.as_ptr() = fp };
    i32::from(!fp.is_null())
}

/// Caller must hold `FS_LOCK`.
fn endfsent_locked() {
    // SAFETY: guarded by `FS_LOCK`.
    let cur = unsafe { *FS_STREAM.as_ptr() };
    if !cur.is_null() {
        // SAFETY: stream opened by `setfsent`.
        unsafe { endmntent(cur) };
    }
    // SAFETY: guarded by `FS_LOCK`.
    unsafe { *FS_STREAM.as_ptr() = null_mut() };
}

/// Caller must hold `FS_LOCK`.
fn next_entry() -> *mut fstab {
    // SAFETY: caller holds `FS_LOCK`.
    let mut fp = unsafe { *FS_STREAM.as_ptr() };
    if fp.is_null() {
        // SAFETY: static path / mode literals.
        fp = unsafe { setmntent(c"/etc/fstab".as_ptr(), c"r".as_ptr()) };
        // SAFETY: guarded by lock.
        unsafe { *FS_STREAM.as_ptr() = fp };
        if fp.is_null() {
            return null_mut();
        }
    }
    let mut mnt = crate::mntent::mntent::default();
    // SAFETY: static buffers under `FS_LOCK`; `fp` is a live fstab stream.
    let got = unsafe { getmntent_r(fp, &mut mnt, FS_BUF.as_ptr().cast(), 4096) };
    if got.is_null() {
        return null_mut();
    }
    // SAFETY: guarded by `FS_LOCK`.
    let ent = unsafe { &mut *FS_ENT.as_ptr() };
    fill_from_mnt(ent, &mnt);
    ent
}

/// Opens/rewinds `/etc/fstab` (`setfsent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setfsent() -> c_int {
    let _g = FS_LOCK.lock();
    setfsent_locked()
}

/// Closes the fstab stream (`endfsent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endfsent() {
    let _g = FS_LOCK.lock();
    endfsent_locked();
}

/// Reads the next `/etc/fstab` entry (`getfsent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getfsent() -> *mut fstab {
    let _g = FS_LOCK.lock();
    next_entry()
}

/// Finds an fstab entry by device name (`getfsspec(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getfsspec(name: *const c_char) -> *mut fstab {
    if name.is_null() {
        return null_mut();
    }
    let _g = FS_LOCK.lock();
    let _ = setfsent_locked();
    loop {
        let ent = next_entry();
        if ent.is_null() {
            return null_mut();
        }
        // SAFETY: `ent` points at static `FS_ENT`; `name` is NUL-terminated.
        if unsafe { strcmp((*ent).fs_spec, name) } == 0 {
            return ent;
        }
    }
}

/// Finds an fstab entry by mount point (`getfsfile(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getfsfile(name: *const c_char) -> *mut fstab {
    if name.is_null() {
        return null_mut();
    }
    let _g = FS_LOCK.lock();
    let _ = setfsent_locked();
    loop {
        let ent = next_entry();
        if ent.is_null() {
            return null_mut();
        }
        // SAFETY: `ent` points at static `FS_ENT`; `name` is NUL-terminated.
        if unsafe { strcmp((*ent).fs_file, name) } == 0 {
            return ent;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    #[test]
    fn classify_recognizes_swap_and_ro() {
        let mut opts = *b"defaults,ro\0";
        // SAFETY: `opts` is a mutable NUL-terminated literal.
        let ro = unsafe { CStr::from_ptr(classify_type(opts.as_mut_ptr().cast())) };
        assert_eq!(ro.to_bytes(), b"ro");
        let mut swap = *b"sw\0";
        // SAFETY: `swap` is a mutable NUL-terminated literal.
        let sw = unsafe { CStr::from_ptr(classify_type(swap.as_mut_ptr().cast())) };
        assert_eq!(sw.to_bytes(), b"sw");
    }
}
