//! Per-library version placeholder symbols and related linker ABI knobs.

use core::ffi::{c_int, c_void};
use core::ptr::null_mut;

/// `libdl` version placeholder.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __libdl_version_placeholder() {}

/// `libpthread` version placeholder.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __libpthread_version_placeholder() {}

/// `librt` version placeholder.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __librt_version_placeholder() {}

/// `libutil` version placeholder.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __libutil_version_placeholder() {}

/// `libanl` version placeholder.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __libanl_version_placeholder() {}

/// Dynamic linker version placeholder.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __rtld_version_placeholder() {}

c_data_object! {
    /// Restartable-sequence registration size (`__rseq_size`).
    #[allow(non_upper_case_globals)]
    pub static mut __rseq_size: c_int = zeroed(0);
    strong = "__rseq_size";
    weak = [];
}

c_data_object! {
    /// Restartable-sequence TLS offset (`__rseq_offset`).
    #[allow(non_upper_case_globals)]
    pub static mut __rseq_offset: c_int = zeroed(0);
    strong = "__rseq_offset";
    weak = [];
}

c_data_object! {
    /// Restartable-sequence flags (`__rseq_flags`).
    #[allow(non_upper_case_globals)]
    pub static mut __rseq_flags: c_int = zeroed(0);
    strong = "__rseq_flags";
    weak = [];
}

/// Dynamic-linker profiling entry (`_dl_mcount`).
///
/// # Safety
///
/// `frompc` / `selfpc` are return addresses observed by the dynamic linker.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _dl_mcount(_frompc: *mut c_void, _selfpc: *mut c_void) {}

/// Saves allocator state (`malloc_get_state`); not supported.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn malloc_get_state() -> *mut c_void {
    null_mut()
}

/// Restores allocator state (`malloc_set_state`); not supported.
///
/// # Safety
///
/// `ptr` must be null or a pointer previously returned by `malloc_get_state`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn malloc_set_state(_ptr: *mut c_void) -> c_int {
    -1
}
