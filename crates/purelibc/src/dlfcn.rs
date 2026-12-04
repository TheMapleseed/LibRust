//! Dynamic linking interface (`<dlfcn.h>`).

use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr::{null, null_mut};

use crate::ffi::{SyncCell, cstr};
use crate::link::main_load_bias_and_execfn;
use crate::sync::SpinLock;

/// Lazy function binding (`RTLD_LAZY`).
pub const RTLD_LAZY: c_int = 0x00001;
/// Immediate symbol resolution (`RTLD_NOW`).
pub const RTLD_NOW: c_int = 0x00002;
/// Local symbol visibility (`RTLD_LOCAL`).
pub const RTLD_LOCAL: c_int = 0x00000;
/// Global symbol visibility (`RTLD_GLOBAL`).
pub const RTLD_GLOBAL: c_int = 0x00100;
/// Search next object (`RTLD_NEXT`).
pub const RTLD_NEXT: *mut c_void = (-1isize) as *mut c_void;
/// Search global scope (`RTLD_DEFAULT`).
pub const RTLD_DEFAULT: *mut c_void = core::ptr::null_mut();

/// Address resolution metadata (`Dl_info`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Dl_info {
    /// Pathname of shared object containing address.
    pub dli_fname: *const c_char,
    /// Load base address of that shared object.
    pub dli_fbase: *mut c_void,
    /// Nearest symbol name, or null.
    pub dli_sname: *const c_char,
    /// Exact address of `dli_sname`, or null.
    pub dli_saddr: *mut c_void,
}

impl Default for Dl_info {
    fn default() -> Self {
        Self {
            dli_fname: null(),
            dli_fbase: null_mut(),
            dli_sname: null(),
            dli_saddr: null_mut(),
        }
    }
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<Dl_info>() == 32);
    assert!(offset_of!(Dl_info, dli_saddr) == 24);
};

static DL_LOCK: SpinLock<()> = SpinLock::new(());
static DL_LAST_ERR: SyncCell<*const c_char> = SyncCell::new(null());
static SELF_HANDLE: usize = 0x5055_5245usize;

fn set_dlerror(msg: Option<&'static CStr>) {
    let _g = DL_LOCK.lock();
    // SAFETY: protected by `DL_LOCK`.
    unsafe { *DL_LAST_ERR.as_ptr() = msg.map_or(null(), CStr::as_ptr) };
}

/// Opens dynamic object (`dlopen(3)`): supports `NULL` (main static program handle);
/// external `.so` loading reports descriptive diagnostic in [`dlerror`].
///
/// # Safety
///
/// `filename` must be null or a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dlopen(filename: *const c_char, _flags: c_int) -> *mut c_void {
    if filename.is_null() {
        set_dlerror(None);
        return SELF_HANDLE as *mut c_void;
    }
    // SAFETY: `filename` is non-null and NUL-terminated per caller contract.
    if unsafe { cstr(filename) }.is_none() {
        set_dlerror(Some(c"dlopen: invalid filename"));
        return null_mut();
    }
    set_dlerror(Some(
        c"purelibc: dynamic loading of shared objects is unsupported in static builds",
    ));
    null_mut()
}

/// Closes a dynamic object handle (`dlclose(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn dlclose(handle: *mut c_void) -> c_int {
    if handle as usize == SELF_HANDLE {
        set_dlerror(None);
        0
    } else {
        set_dlerror(Some(c"dlclose: invalid handle"));
        -1
    }
}

/// Looks up symbol `symbol` (`dlsym(3)`).
///
/// # Safety
///
/// `symbol` must be a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dlsym(_handle: *mut c_void, symbol: *const c_char) -> *mut c_void {
    // SAFETY: `symbol` is null or NUL-terminated per caller contract.
    let _ = unsafe { cstr(symbol) };
    set_dlerror(Some(c"dlsym: symbol not found in static image"));
    null_mut()
}

/// Returns and clears the last dynamic linker error string (`dlerror(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn dlerror() -> *mut c_char {
    let _g = DL_LOCK.lock();
    // SAFETY: protected by `DL_LOCK`.
    let prev = unsafe { *DL_LAST_ERR.as_ptr() };
    // SAFETY: cleared on read per POSIX.
    unsafe { *DL_LAST_ERR.as_ptr() = null() };
    prev.cast_mut()
}

/// Resolves executable object information for code address `addr` (`dladdr(3)`).
///
/// # Safety
///
/// `info` must be a valid writable `Dl_info` pointer.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dladdr(addr: *const c_void, info: *mut Dl_info) -> c_int {
    if addr.is_null() || info.is_null() {
        return 0;
    }
    let (load_bias, name_ptr) = main_load_bias_and_execfn();
    // SAFETY: `info` is non-null and writable per caller contract.
    unsafe {
        *info = Dl_info {
            dli_fname: name_ptr,
            dli_fbase: load_bias as *mut c_void,
            dli_sname: null(),
            dli_saddr: null_mut(),
        };
    }
    1
}
