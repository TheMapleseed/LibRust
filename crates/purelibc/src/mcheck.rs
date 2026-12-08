//! Heap consistency checking stubs (`<mcheck.h>`).
//!
//! purelibc's allocator already has its own hardening; these entry points exist
//! for ABI compatibility and record the abort callback without instrumenting
//! every allocation when checking is "enabled".

use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use crate::stdio::printf::fprintf;
use crate::stdio::stderr;
use crate::stdlib::abort;

/// Consistency-check status codes (`enum mcheck_status`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum mcheck_status {
    /// Checking is not turned on.
    MCHECK_DISABLED = -1,
    /// Block is fine.
    MCHECK_OK = 0,
    /// Block freed twice.
    MCHECK_FREE = 1,
    /// Memory before the block was clobbered.
    MCHECK_HEAD = 2,
    /// Memory after the block was clobbered.
    MCHECK_TAIL = 3,
}

type AbortFn = unsafe extern "C" fn(mcheck_status);

static ENABLED: AtomicBool = AtomicBool::new(false);
static PEDANTIC: AtomicBool = AtomicBool::new(false);
static ABORTFUNC: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

fn store_abort(abortfunc: Option<AbortFn>) {
    let p = abortfunc.map_or(core::ptr::null_mut(), |f| f as *mut c_void);
    ABORTFUNC.store(p, Ordering::Release);
}

fn load_abort() -> Option<AbortFn> {
    let p = ABORTFUNC.load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: only values stored by [`store_abort`] are function pointers.
        Some(unsafe { core::mem::transmute::<*mut c_void, AbortFn>(p) })
    }
}

/// Default abort handler used when the caller passes a null callback.
unsafe extern "C" fn default_abort(status: mcheck_status) {
    // SAFETY: stderr is the live standard error stream.
    let _ = unsafe {
        fprintf(
            stderr,
            c"mcheck: memory check failure, status %d\n".as_ptr(),
            status as c_int,
        )
    };
    abort();
}

/// Activates standard malloc debugging hooks (`mcheck(3)`).
///
/// # Safety
///
/// `abortfunc` must be null or a valid callback for the process lifetime.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mcheck(abortfunc: Option<AbortFn>) -> c_int {
    if ENABLED.swap(true, Ordering::AcqRel) {
        return -1;
    }
    store_abort(Some(abortfunc.unwrap_or(default_abort)));
    0
}

/// Like [`mcheck`] but checks every heap call (`mcheck_pedantic(3)`).
///
/// # Safety
///
/// See [`mcheck`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mcheck_pedantic(abortfunc: Option<AbortFn>) -> c_int {
    PEDANTIC.store(true, Ordering::Release);
    // SAFETY: forwarded.
    unsafe { mcheck(abortfunc) }
}

/// Forces a check of all blocks now (`mcheck_check_all(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn mcheck_check_all() {
    let _ = PEDANTIC.load(Ordering::Acquire);
    // No per-block instrumentation is installed; nothing to scan.
}

/// Checks one malloc'd block (`mprobe(3)`).
///
/// # Safety
///
/// `ptr` must be null or a pointer previously returned by this allocator.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mprobe(_ptr: *mut c_void) -> mcheck_status {
    if !ENABLED.load(Ordering::Acquire) {
        return mcheck_status::MCHECK_DISABLED;
    }
    mcheck_status::MCHECK_OK
}

/// Invokes the registered mcheck abort callback (for allocator hooks).
#[allow(dead_code)]
pub(crate) fn report(status: mcheck_status) {
    if let Some(f) = load_abort() {
        // SAFETY: callback registered by `mcheck` / `mcheck_pedantic`.
        unsafe { f(status) };
    }
}
