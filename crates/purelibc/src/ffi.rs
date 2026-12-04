//! Audited FFI boundary helpers converting raw C pointers into checked Rust slices,
//! plus `SyncCell` for C-mandated static buffers without `static mut`.

use core::cell::UnsafeCell;
use core::ffi::{CStr, c_char};

/// Synchronized static storage cell used to avoid `static mut` for legacy C buffers
/// (`FILE`, `gmtime` static `tm`, `asctime`, `strerror`, `strsignal`, `lconv`).
#[repr(transparent)]
pub(crate) struct SyncCell<T>(UnsafeCell<T>);

// SAFETY: Callers serialize access with locks (e.g. `FILE::lock`, `SpinLock`) or uphold
// the POSIX non-reentrancy contract for legacy C89 functions returning static buffers.
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    /// Wraps `value` in a `Sync` static storage cell.
    pub(crate) const fn new(value: T) -> Self {
        Self(UnsafeCell::new(value))
    }

    /// Returns a raw mutable pointer to the underlying storage.
    #[inline]
    pub(crate) const fn as_ptr(&self) -> *mut T {
        self.0.get()
    }
}

/// Reads a NUL-terminated C string as a byte slice without the trailing NUL.
/// Returns `None` if `ptr` is null.
///
/// # Safety
///
/// If non-null, `ptr` must point to a readable NUL-terminated string within one allocation.
#[inline]
pub(crate) unsafe fn cstr<'a>(ptr: *const c_char) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: caller guarantees `ptr` is a readable NUL-terminated string.
    Some(unsafe { CStr::from_ptr(ptr) }.to_bytes())
}

/// Reads a mutable NUL-terminated C string as `&mut [u8]` excluding the trailing NUL.
/// Returns `None` if `ptr` is null.
///
/// # Safety
///
/// If non-null, `ptr` must point to an exclusively accessible, mutable NUL-terminated string.
#[inline]
pub(crate) unsafe fn cstr_mut<'a>(ptr: *mut c_char) -> Option<&'a mut [u8]> {
    // SAFETY: caller guarantees `ptr` is a valid mutable NUL-terminated string.
    let len = unsafe { cstr(ptr)? }.len();
    // SAFETY: `ptr` has `len` mutable bytes before the NUL terminator.
    Some(unsafe { core::slice::from_raw_parts_mut(ptr.cast::<u8>(), len) })
}

/// Converts `(ptr, len)` to a shared slice `&[T]`, accepting `len == 0` with any pointer
/// and rejecting null `ptr` when `len > 0`.
///
/// # Safety
///
/// If `len > 0` and `!ptr.is_null()`, `ptr` must be valid for `len` initialized `T` reads.
#[inline]
pub(crate) unsafe fn slice_from<'a, T>(ptr: *const T, len: usize) -> Option<&'a [T]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: caller guarantees `ptr` spans `len` valid aligned `T` values.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// Converts `(ptr, len)` to a mutable slice `&mut [T]`, accepting `len == 0` with any pointer
/// and rejecting null `ptr` when `len > 0`.
///
/// # Safety
///
/// If `len > 0` and `!ptr.is_null()`, `ptr` must be valid for `len` exclusive `T` writes/reads.
#[inline]
pub(crate) unsafe fn slice_mut<'a, T>(ptr: *mut T, len: usize) -> Option<&'a mut [T]> {
    if len == 0 {
        return Some(&mut []);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: caller guarantees `ptr` spans `len` valid aligned exclusive `T` values.
    Some(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
}

/// Writes `value` into `ptr` if `ptr` is non-null.
///
/// # Safety
///
/// If non-null, `ptr` must be valid and aligned for writing one `T`.
#[inline]
pub(crate) unsafe fn write_out<T>(ptr: *mut T, value: T) {
    if !ptr.is_null() {
        // SAFETY: caller guarantees `ptr` is writable and aligned.
        unsafe { ptr.write(value) };
    }
}
