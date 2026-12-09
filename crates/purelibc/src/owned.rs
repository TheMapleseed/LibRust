//! Audited heap-owned byte buffers.
//!
//! All open/read/realloc/free for “slurp this file into memory” paths in the
//! libc go through here so the rest of the tree can stay in safe Rust once
//! it holds an [`OwnedBytes`]. Syscall and allocator calls remain the only
//! `unsafe` in this module.

use core::ffi::{CStr, c_int};
use core::ptr::null_mut;

use purelibc_alloc::{free, malloc, realloc};

use crate::errno::{EINTR, ENOMEM, get_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_RDONLY, openat_raw};
use crate::sys::stat::fstat;
use crate::types::stat;
use crate::unistd::{close, read};

/// Growable heap buffer with a single allocation and RAII free.
pub(crate) struct OwnedBytes {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: `OwnedBytes` uniquely owns its allocation; moving transfers ownership.
unsafe impl Send for OwnedBytes {}

impl OwnedBytes {
    /// Empty buffer (no allocation).
    pub(crate) const fn empty() -> Self {
        Self {
            ptr: null_mut(),
            len: 0,
        }
    }

    /// Reads the entire file at `path` into a new buffer, growing as needed.
    ///
    /// Caps growth at `max_cap` bytes. Returns `ENOMEM` if the file would
    /// exceed that (no silent truncation).
    pub(crate) fn read_path(
        path: &CStr,
        initial_cap: usize,
        max_cap: usize,
    ) -> Result<Self, c_int> {
        Self::read_path_mtime(path, initial_cap, max_cap).map(|(bytes, _)| bytes)
    }

    /// Like [`read_path`], but also returns the open file's `st_mtim` from
    /// `fstat` on the same descriptor (content and mtime are consistent).
    pub(crate) fn read_path_mtime(
        path: &CStr,
        initial_cap: usize,
        max_cap: usize,
    ) -> Result<(Self, (i64, i64)), c_int> {
        // SAFETY: `path` is a NUL-terminated C string.
        let fd = unsafe { openat_raw(AT_FDCWD, path.as_ptr(), O_RDONLY | O_CLOEXEC, 0) };
        if fd < 0 {
            return Err(get_errno());
        }
        let mut st = stat::default();
        // SAFETY: `fd` open; `st` writable.
        if unsafe { fstat(fd, &mut st) } != 0 {
            let err = get_errno();
            // SAFETY: `fd` opened above.
            let _ = unsafe { close(fd) };
            return Err(err);
        }
        let mtime = (st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
        let mut cap = initial_cap.max(64);
        if cap > max_cap {
            cap = max_cap;
        }
        let mut ptr = malloc(cap).cast::<u8>();
        if ptr.is_null() {
            // SAFETY: `fd` opened above.
            let _ = unsafe { close(fd) };
            return Err(ENOMEM);
        }
        let mut total = 0usize;
        loop {
            while total < cap {
                // SAFETY: `ptr[total..cap]` is writable; `fd` is open.
                let n = unsafe { read(fd, ptr.add(total).cast(), cap - total) };
                if n < 0 {
                    let err = get_errno();
                    if err == EINTR {
                        continue;
                    }
                    // SAFETY: `fd` opened above.
                    let _ = unsafe { close(fd) };
                    // SAFETY: `ptr` from malloc above.
                    unsafe { free(ptr.cast()) };
                    return Err(err);
                }
                if n == 0 {
                    // SAFETY: finished reading.
                    let _ = unsafe { close(fd) };
                    return Ok((Self { ptr, len: total }, mtime));
                }
                total += n as usize;
            }
            if cap >= max_cap {
                // SAFETY: `fd` opened above.
                let _ = unsafe { close(fd) };
                // SAFETY: `ptr` from malloc above.
                unsafe { free(ptr.cast()) };
                return Err(ENOMEM);
            }
            let new_cap = (cap.saturating_mul(2)).min(max_cap);
            // SAFETY: grow unique allocation.
            let grown = unsafe { realloc(ptr.cast(), new_cap) }.cast::<u8>();
            if grown.is_null() {
                // SAFETY: `fd` opened above.
                let _ = unsafe { close(fd) };
                // SAFETY: `ptr` from malloc above.
                unsafe { free(ptr.cast()) };
                return Err(ENOMEM);
            }
            ptr = grown;
            cap = new_cap;
        }
    }

    /// Reads up to `max_bytes`, growing from a modest start. Maps errors to `None`.
    pub(crate) fn read_path_opt(path: &CStr, max_bytes: usize) -> Option<Self> {
        Self::read_path(path, 4096.min(max_bytes).max(64), max_bytes).ok()
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            return &[];
        }
        // SAFETY: unique ownership of `len` initialized bytes.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// Transfers ownership of the allocation to the caller. Pair with [`from_raw`].
    pub(crate) fn into_raw(self) -> (*mut u8, usize) {
        let ptr = self.ptr;
        let len = self.len;
        core::mem::forget(self);
        (ptr, len)
    }

    /// Reclaims an allocation previously produced by [`into_raw`].
    ///
    /// # Safety
    ///
    /// `ptr` must be null or a pointer from [`into_raw`] / this type's allocator path,
    /// with `len` matching the initialized byte count.
    pub(crate) unsafe fn from_raw(ptr: *mut u8, len: usize) -> Self {
        Self { ptr, len }
    }
}

impl Drop for OwnedBytes {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: allocation from `malloc`/`realloc` in this type.
            unsafe { free(self.ptr.cast()) };
            self.ptr = null_mut();
            self.len = 0;
        }
    }
}

impl Default for OwnedBytes {
    fn default() -> Self {
        Self::empty()
    }
}
