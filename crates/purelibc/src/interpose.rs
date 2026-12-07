//! Allocator entry points resolved through the linker.
//!
//! A program may provide its own `malloc`/`realloc`/`free` and expects every
//! allocation the C library hands back to it to come from, and go back to, that
//! allocator (glibc supports this "malloc interposition"). Library code that
//! returns memory the caller later releases with `free`, or that must release
//! memory the caller allocated, therefore calls these symbols rather than the
//! crate-internal allocator functions, which a program definition cannot replace.

use core::ffi::c_void;

use crate::types::size_t;

unsafe extern "C" {
    /// Linker-resolved `malloc`.
    pub(crate) fn malloc(size: size_t) -> *mut c_void;
    /// Linker-resolved `realloc`.
    pub(crate) fn realloc(ptr: *mut c_void, size: size_t) -> *mut c_void;
    /// Linker-resolved `free`.
    pub(crate) fn free(ptr: *mut c_void);
}
