//! glibc tunable query ABI (`__tunable_*`).
//!
//! Purelibc does not interpret `GLIBC_TUNABLES`; queries report "unset" so
//! callers keep their compiled-in defaults.

use core::ffi::c_void;

/// Tunable identifier (`tunable_id_t`).
pub type TunableId = u64;

/// Optional post-get callback (`tunable_callback_t`).
pub type TunableCallback = Option<unsafe extern "C" fn(*mut c_void)>;

/// Whether tunable `id` was explicitly initialized (`__tunable_is_initialized`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __tunable_is_initialized(_id: TunableId) -> bool {
    false
}

/// Copy the current value of tunable `id` (`__tunable_get_val`).
///
/// With no tunables configured, this is a no-op: `*valp` is left unchanged and
/// `callback` is not invoked.
///
/// # Safety
///
/// `valp` may be null (ignored) or point to a writable value slot matching the
/// tunable's type when a real value is written.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __tunable_get_val(
    _id: TunableId,
    _valp: *mut c_void,
    _callback: TunableCallback,
) {
}
