//! Namespace file system queries (`<sys/nsfs.h>`).

use core::ffi::c_uint;

use pure_syscall::{nr, syscall4};

use crate::types::{size_t, ssize_t};

/// Namespace listing request for `listns` (`struct ns_id_req`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ns_id_req {
    /// Size of the request structure.
    pub size: u32,
    /// Reserved, must be zero.
    pub spare: u32,
    /// Namespace ID to continue listing after (`0` to start).
    pub ns_id: u64,
    /// `CLONE_NEW*` namespace type filter (`0` for all).
    pub ns_type: u32,
    /// Reserved, must be zero.
    pub spare2: u32,
    /// Owning user namespace ID filter.
    pub user_ns_id: u64,
}

/// Lists namespace IDs matching `req` into `ns_ids` (`listns(2)`).
///
/// # Safety
///
/// `req` must point to `req->size` readable bytes and `ns_ids` to
/// `nr_ns_ids` writable `u64` slots.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn listns(
    req: *const ns_id_req,
    ns_ids: *mut u64,
    nr_ns_ids: size_t,
    flags: c_uint,
) -> ssize_t {
    // SAFETY: kernel validates the sized request and writes at most `nr_ns_ids` IDs.
    crate::ret_ssize(unsafe {
        syscall4(
            nr::LISTNS,
            req as usize,
            ns_ids as usize,
            nr_ns_ids,
            flags as usize,
        )
    })
}
