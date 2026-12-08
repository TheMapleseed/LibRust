//! File tree walk (`<ftw.h>`).

use core::ffi::{CStr, c_char, c_int};
use core::ptr::null_mut;

use purelibc_alloc::{free, malloc, realloc};

use crate::dirent::{closedir, opendir, readdir};
use crate::errno::{EINVAL, ENAMETOOLONG, ENOMEM, set_errno};
use crate::sys::stat::{S_IFDIR, S_IFLNK, S_IFMT, lstat, stat};
use crate::types::{dev_t, ino_t, stat as Stat};

/// Regular file or non-directory.
pub const FTW_F: c_int = 1;
/// Directory.
pub const FTW_D: c_int = 2;
/// Unreadable directory.
pub const FTW_DNR: c_int = 3;
/// Unstatable file.
pub const FTW_NS: c_int = 4;
/// Symbolic link (when `FTW_PHYS`).
pub const FTW_SL: c_int = 5;
/// Directory visited post-order (`FTW_DEPTH`).
pub const FTW_DP: c_int = 6;
/// Broken symbolic link (not `FTW_PHYS`).
pub const FTW_SLN: c_int = 7;

/// Do not follow symbolic links.
pub const FTW_PHYS: c_int = 1;
/// Do not cross filesystem mount points.
pub const FTW_MOUNT: c_int = 2;
/// Change working directory into each directory before visiting entries.
pub const FTW_CHDIR: c_int = 4;
/// Post-order directory traversal.
pub const FTW_DEPTH: c_int = 8;

/// Continue walking.
pub const FTW_CONTINUE: c_int = 0;
/// Stop walking and return `0`.
pub const FTW_STOP: c_int = 1;
/// Skip entries in this directory.
pub const FTW_SKIP_SUBTREE: c_int = 2;
/// Skip remaining siblings in current directory.
pub const FTW_SKIP_SIBLINGS: c_int = 3;

/// Per-entry traversal context passed to `nftw` callbacks (`struct FTW`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FTW {
    /// Byte offset of filename component within `path`.
    pub base: c_int,
    /// Depth relative to starting `path`.
    pub level: c_int,
}

type FtwCallback = Option<unsafe extern "C" fn(*const c_char, *const Stat, c_int) -> c_int>;
type NftwCallback =
    Option<unsafe extern "C" fn(*const c_char, *const Stat, c_int, *mut FTW) -> c_int>;

struct PathBuf {
    ptr: *mut u8,
    len: usize,
    cap: usize,
}

impl PathBuf {
    fn new(initial: &[u8]) -> Result<Self, ()> {
        let cap = (initial.len() + 64).max(256);
        let ptr = malloc(cap).cast::<u8>();
        if ptr.is_null() {
            return Err(());
        }
        // SAFETY: `ptr` has `cap >= initial.len() + 1` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(initial.as_ptr(), ptr, initial.len());
            *ptr.add(initial.len()) = 0;
        }
        Ok(Self {
            ptr,
            len: initial.len(),
            cap,
        })
    }

    fn ensure(&mut self, extra: usize) -> Result<(), ()> {
        let need = self.len + extra + 2;
        if need <= self.cap {
            return Ok(());
        }
        let new_cap = (self.cap * 2).max(need);
        // SAFETY: `self.ptr` came from `malloc`/`realloc`.
        let next = unsafe { realloc(self.ptr.cast(), new_cap) }.cast::<u8>();
        if next.is_null() {
            return Err(());
        }
        self.ptr = next;
        self.cap = new_cap;
        Ok(())
    }

    fn push_component(&mut self, name: &[u8]) -> Result<(usize, usize), ()> {
        let prev_len = self.len;
        // SAFETY: `prev_len > 0` guarantees `prev_len - 1 < self.len`, within allocated buffer.
        let need_slash = prev_len > 0 && unsafe { *self.ptr.add(prev_len - 1) } != b'/';
        self.ensure(name.len() + usize::from(need_slash))?;
        let base_off = if need_slash {
            // SAFETY: `prev_len + 1 < self.cap`.
            unsafe { *self.ptr.add(prev_len) = b'/' };
            prev_len + 1
        } else {
            prev_len
        };
        // SAFETY: `base_off + name.len() + 1 <= self.cap`.
        unsafe {
            core::ptr::copy_nonoverlapping(name.as_ptr(), self.ptr.add(base_off), name.len());
            *self.ptr.add(base_off + name.len()) = 0;
        }
        self.len = base_off + name.len();
        Ok((prev_len, base_off))
    }

    fn truncate(&mut self, len: usize) {
        self.len = len;
        // SAFETY: `len < self.cap`.
        unsafe { *self.ptr.add(len) = 0 };
    }
}

impl Drop for PathBuf {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` came from `malloc`/`realloc`.
            unsafe { free(self.ptr.cast()) };
        }
    }
}

struct Ancestor {
    dev: dev_t,
    ino: ino_t,
    prev: *const Ancestor,
}

fn has_ancestor(mut cur: *const Ancestor, dev: dev_t, ino: ino_t) -> bool {
    while !cur.is_null() {
        // SAFETY: `cur` points to stack-pinned `Ancestor` node.
        let a = unsafe { &*cur };
        if a.dev == dev && a.ino == ino {
            return true;
        }
        cur = a.prev;
    }
    false
}

struct NameList {
    buf: *mut u8,
    len: usize,
    cap: usize,
}

impl NameList {
    fn new() -> Self {
        Self {
            buf: null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn push_cstr(&mut self, bytes: &[u8]) -> Result<(), ()> {
        let need = self.len + bytes.len() + 1;
        if need > self.cap {
            let new_cap = (self.cap * 2).max(need).max(256);
            let next = if self.buf.is_null() {
                malloc(new_cap).cast::<u8>()
            } else {
                // SAFETY: `self.buf` came from `malloc`/`realloc`.
                unsafe { realloc(self.buf.cast(), new_cap) }.cast::<u8>()
            };
            if next.is_null() {
                return Err(());
            }
            self.buf = next;
            self.cap = new_cap;
        }
        // SAFETY: `self.len + bytes.len() + 1 <= self.cap`.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.buf.add(self.len), bytes.len());
            *self.buf.add(self.len + bytes.len()) = 0;
        }
        self.len += bytes.len() + 1;
        Ok(())
    }
}

impl Drop for NameList {
    fn drop(&mut self) {
        if !self.buf.is_null() {
            // SAFETY: `self.buf` came from `malloc`/`realloc`.
            unsafe { free(self.buf.cast()) };
        }
    }
}

struct WalkCtx {
    nftw_fn: NftwCallback,
    ftw_fn: FtwCallback,
    flags: c_int,
    root_dev: dev_t,
}

fn invoke_cb(
    ctx: &WalkCtx,
    path: *const c_char,
    st: *const Stat,
    kind: c_int,
    base: usize,
    level: c_int,
) -> c_int {
    if let Some(cb) = ctx.nftw_fn {
        let mut ftw_info = FTW {
            base: base as c_int,
            level,
        };
        // SAFETY: caller supplied valid callback `cb`.
        unsafe { cb(path, st, kind, &mut ftw_info) }
    } else if let Some(cb) = ctx.ftw_fn {
        // SAFETY: caller supplied valid callback `cb`.
        unsafe { cb(path, st, kind) }
    } else {
        0
    }
}

fn walk(
    ctx: &WalkCtx,
    path: &mut PathBuf,
    base: usize,
    level: c_int,
    anc: *const Ancestor,
) -> Result<c_int, c_int> {
    let mut st = Stat::default();
    let phys = ctx.flags & FTW_PHYS != 0;
    let stat_rc = if phys {
        // SAFETY: `path.ptr` is NUL-terminated.
        unsafe { lstat(path.ptr.cast(), &mut st) }
    } else {
        // SAFETY: `path.ptr` is NUL-terminated.
        unsafe { stat(path.ptr.cast(), &mut st) }
    };

    let mut kind = if stat_rc == 0 {
        match st.st_mode & S_IFMT {
            S_IFDIR => FTW_D,
            S_IFLNK => FTW_SL,
            _ => FTW_F,
        }
    } else if !phys {
        let mut lst = Stat::default();
        // SAFETY: `path.ptr` is NUL-terminated.
        if unsafe { lstat(path.ptr.cast(), &mut lst) } == 0 && (lst.st_mode & S_IFMT) == S_IFLNK {
            st = lst;
            FTW_SLN
        } else {
            FTW_NS
        }
    } else {
        FTW_NS
    };

    if ctx.flags & FTW_MOUNT != 0 && level > 0 && st.st_dev != ctx.root_dev && kind != FTW_NS {
        return Ok(0);
    }

    if kind == FTW_D && has_ancestor(anc, st.st_dev, st.st_ino) {
        return Ok(0);
    }

    // Collect children eagerly if directory, closing `DIR *` before recursing so `fd_limit` is never exceeded.
    let mut children = NameList::new();
    if kind == FTW_D {
        // SAFETY: `path.ptr` is NUL-terminated.
        let dir = unsafe { opendir(path.ptr.cast()) };
        if dir.is_null() {
            kind = FTW_DNR;
        } else {
            loop {
                // SAFETY: `dir` is open.
                let ent = unsafe { readdir(dir) };
                if ent.is_null() {
                    break;
                }
                // SAFETY: `ent` has NUL-terminated `d_name`.
                let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                if children.push_cstr(name).is_err() {
                    // SAFETY: `dir` is open.
                    unsafe { closedir(dir) };
                    set_errno(ENOMEM);
                    return Err(-1);
                }
            }
            // SAFETY: `dir` is open.
            unsafe { closedir(dir) };
        }
    }

    if ctx.flags & FTW_DEPTH == 0 {
        let r = invoke_cb(ctx, path.ptr.cast(), &st, kind, base, level);
        if r != 0 {
            if ctx.nftw_fn.is_some() {
                if r == FTW_SKIP_SUBTREE {
                    return Ok(0);
                }
                if r == FTW_SKIP_SIBLINGS {
                    return Ok(FTW_SKIP_SIBLINGS);
                }
            }
            return Ok(r);
        }
    }

    if kind == FTW_D {
        let node = Ancestor {
            dev: st.st_dev,
            ino: st.st_ino,
            prev: anc,
        };
        let mut off = 0usize;
        while off < children.len {
            // SAFETY: `off < children.len` and every entry is NUL-terminated.
            let slice =
                unsafe { core::slice::from_raw_parts(children.buf.add(off), children.len - off) };
            let nlen = slice.iter().position(|&b| b == 0).unwrap_or(0);
            let cname = &slice[..nlen];
            off += nlen + 1;

            let Ok((prev_len, next_base)) = path.push_component(cname) else {
                set_errno(ENOMEM);
                return Err(-1);
            };
            let sub = walk(ctx, path, next_base, level + 1, &node);
            path.truncate(prev_len);
            match sub {
                Ok(0) => {}
                Ok(FTW_SKIP_SIBLINGS) => break,
                Ok(other) => return Ok(other),
                Err(e) => return Err(e),
            }
        }
    }

    if ctx.flags & FTW_DEPTH != 0 {
        let post_kind = if kind == FTW_D { FTW_DP } else { kind };
        let r = invoke_cb(ctx, path.ptr.cast(), &st, post_kind, base, level);
        if r != 0 {
            return Ok(r);
        }
    }

    Ok(0)
}

/// Traverses directory hierarchy with extended options (`nftw(3)`).
///
/// # Safety
///
/// `path` must be a valid NUL-terminated pathname; `fn_` must be a valid callback pointer.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nftw(
    path: *const c_char,
    fn_: NftwCallback,
    fd_limit: c_int,
    flags: c_int,
) -> c_int {
    if path.is_null() || fn_.is_none() || fd_limit <= 0 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `path` is NUL-terminated.
    let raw = unsafe { CStr::from_ptr(path) }.to_bytes();
    if raw.is_empty() {
        set_errno(crate::errno::ENOENT);
        return -1;
    }
    if raw.len() > 4096 {
        set_errno(ENAMETOOLONG);
        return -1;
    }
    let trimmed = if raw.len() > 1 {
        let mut e = raw.len();
        while e > 1 && raw[e - 1] == b'/' {
            e -= 1;
        }
        &raw[..e]
    } else {
        raw
    };
    let Ok(mut pbuf) = PathBuf::new(trimmed) else {
        set_errno(ENOMEM);
        return -1;
    };
    let base = trimmed
        .iter()
        .rposition(|&b| b == b'/')
        .map_or(0, |idx| idx + 1);

    let mut root_st = Stat::default();
    if flags & FTW_MOUNT != 0 {
        let rc = if flags & FTW_PHYS != 0 {
            // SAFETY: `pbuf.ptr` is NUL-terminated.
            unsafe { lstat(pbuf.ptr.cast(), &mut root_st) }
        } else {
            // SAFETY: `pbuf.ptr` is NUL-terminated.
            unsafe { stat(pbuf.ptr.cast(), &mut root_st) }
        };
        let _ = rc;
    }

    let ctx = WalkCtx {
        nftw_fn: fn_,
        ftw_fn: None,
        flags,
        root_dev: root_st.st_dev,
    };

    match walk(&ctx, &mut pbuf, base, 0, core::ptr::null()) {
        Ok(FTW_STOP) => 1,
        Ok(other) => other,
        Err(e) => e,
    }
}

/// Traverses directory hierarchy (`ftw(3)`).
///
/// # Safety
///
/// `path` must be a valid NUL-terminated pathname; `fn_` must be a valid callback pointer.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ftw(path: *const c_char, fn_: FtwCallback, fd_limit: c_int) -> c_int {
    if path.is_null() || fn_.is_none() || fd_limit <= 0 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `path` is NUL-terminated.
    let raw = unsafe { CStr::from_ptr(path) }.to_bytes();
    if raw.is_empty() {
        set_errno(crate::errno::ENOENT);
        return -1;
    }
    let Ok(mut pbuf) = PathBuf::new(raw) else {
        set_errno(ENOMEM);
        return -1;
    };
    let base = raw
        .iter()
        .rposition(|&b| b == b'/')
        .map_or(0, |idx| idx + 1);
    let ctx = WalkCtx {
        nftw_fn: None,
        ftw_fn: fn_,
        flags: 0,
        root_dev: 0,
    };
    match walk(&ctx, &mut pbuf, base, 0, core::ptr::null()) {
        Ok(other) => other,
        Err(e) => e,
    }
}

c_function_alias! {
    "ftw64" => ftw,
    "nftw64" => nftw,
}
