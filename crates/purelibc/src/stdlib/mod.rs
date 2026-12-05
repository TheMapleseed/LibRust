//! Standard library utilities (`<stdlib.h>`).

pub mod qsort;
pub mod rand;
pub mod strtod;
pub mod strtol;

pub use crate::wchar::{mblen, mbstowcs, mbtowc, wcstombs, wctomb};

use core::ffi::{CStr, c_char, c_int, c_long, c_longlong, c_void};
use core::ptr::null_mut;

use crate::errno::{EBADF, EEXIST, EINVAL, ENOENT, ENOMEM, ENOTTY, ERANGE, set_errno};
use crate::fcntl::{O_CREAT, O_EXCL, O_RDWR, openat_raw};
use crate::ffi::{SyncCell, cstr, cstr_mut};
use crate::malloc::{free, malloc};
use crate::signal::{SIGABRT, SIGKILL, raise};
use crate::string::{memcpy, strchr};
use crate::sync::SpinLock;
use crate::sys::ioctl::ioctl;
use crate::sys::stat::mkdir;
use crate::types::{div_t, imaxdiv_t, intmax_t, ldiv_t, lldiv_t, size_t};
use crate::unistd::{_exit, close, environ};

const ATEXIT_CAPACITY: usize = 64;
const MAX_OWNED_ENV: usize = 512;

#[derive(Clone, Copy)]
struct ExitHandler {
    func: usize,
    arg: *mut c_void,
    has_arg: bool,
}

// SAFETY: `arg` is only ever dereferenced by the C/C++ destructor callback registered
// via `atexit`/`__cxa_atexit`, under the same thread-exit ordering rules as glibc.
unsafe impl Send for ExitHandler {}

struct AtexitTable {
    entries: [ExitHandler; ATEXIT_CAPACITY],
    len: usize,
}

impl AtexitTable {
    const fn new() -> Self {
        Self {
            entries: [ExitHandler {
                func: 0,
                arg: null_mut(),
                has_arg: false,
            }; ATEXIT_CAPACITY],
            len: 0,
        }
    }
}

static ATEXIT: SpinLock<AtexitTable> = SpinLock::new(AtexitTable::new());

struct EnvManager {
    owned_array: *mut *mut c_char,
    owned_cap: usize,
    owned_strs: [*mut c_char; MAX_OWNED_ENV],
    owned_strs_len: usize,
}

// SAFETY: accessed only under `ENV_LOCK`.
unsafe impl Send for EnvManager {}

impl EnvManager {
    const fn new() -> Self {
        Self {
            owned_array: null_mut(),
            owned_cap: 0,
            owned_strs: [null_mut(); MAX_OWNED_ENV],
            owned_strs_len: 0,
        }
    }

    fn track_owned_str(&mut self, p: *mut c_char) {
        if self.owned_strs_len < MAX_OWNED_ENV {
            self.owned_strs[self.owned_strs_len] = p;
            self.owned_strs_len += 1;
        }
    }

    fn free_if_owned(&mut self, p: *mut c_char) {
        if p.is_null() {
            return;
        }
        for i in 0..self.owned_strs_len {
            if self.owned_strs[i] == p {
                self.owned_strs[i] = self.owned_strs[self.owned_strs_len - 1];
                self.owned_strs_len -= 1;
                // SAFETY: `p` was allocated by `setenv` via `malloc`.
                unsafe { free(p.cast()) };
                return;
            }
        }
    }

    unsafe fn env_count() -> usize {
        // SAFETY: reading global `environ` under `ENV_LOCK`.
        let env = unsafe { environ };
        if env.is_null() {
            return 0;
        }
        let mut n = 0;
        // SAFETY: `environ` is NULL-terminated.
        while unsafe { !(*env.add(n)).is_null() } {
            n += 1;
        }
        n
    }

    unsafe fn ensure_writable_array(&mut self, min_slots: usize) -> bool {
        // SAFETY: reading `environ` under `ENV_LOCK`.
        let cur = unsafe { environ };
        // SAFETY: caller holds `ENV_LOCK`.
        let count = unsafe { Self::env_count() };
        let needed = min_slots.max(count + 1);
        if !self.owned_array.is_null() && cur == self.owned_array && self.owned_cap >= needed {
            return true;
        }
        let new_cap = (needed * 2).max(16);
        let new_mem = malloc(new_cap * core::mem::size_of::<*mut c_char>()).cast::<*mut c_char>();
        if new_mem.is_null() {
            return false;
        }
        for i in 0..count {
            // SAFETY: `cur` has `count` non-null pointers, `new_mem` has `new_cap > count`.
            unsafe { *new_mem.add(i) = *cur.add(i) };
        }
        // SAFETY: trailing NULL slot.
        unsafe { *new_mem.add(count) = null_mut() };
        if !self.owned_array.is_null() && cur == self.owned_array {
            // SAFETY: previous `owned_array` came from `malloc`.
            unsafe { free(self.owned_array.cast()) };
        }
        self.owned_array = new_mem;
        self.owned_cap = new_cap;
        // SAFETY: setting `environ` under `ENV_LOCK`.
        unsafe { environ = new_mem };
        true
    }
}

static ENV_LOCK: SpinLock<EnvManager> = SpinLock::new(EnvManager::new());

/// Acquires stdlib process-wide locks for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    ATEXIT.lock_raw();
    ENV_LOCK.lock_raw();
    DES_STATE.lock_raw();
    rand::lock_for_fork();
}

/// Releases stdlib locks acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold the locks via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: reverse of `lock_for_fork`.
    unsafe {
        rand::unlock_for_fork();
        DES_STATE.unlock_raw();
        ENV_LOCK.unlock_raw();
        ATEXIT.unlock_raw();
    }
}

/// Registers `function` to be called when the process terminates via [`exit`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atexit(function: Option<extern "C" fn()>) -> c_int {
    let Some(f) = function else {
        return -1;
    };
    let mut table = ATEXIT.lock();
    if table.len >= ATEXIT_CAPACITY {
        return -1;
    }
    let idx = table.len;
    table.entries[idx] = ExitHandler {
        func: f as usize,
        arg: null_mut(),
        has_arg: false,
    };
    table.len += 1;
    0
}

/// C++ / DSO destructor registration (`__cxa_atexit`).
///
/// # Safety
///
/// `func` must be valid for calling with `arg` at process exit.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __cxa_atexit(
    func: Option<unsafe extern "C" fn(*mut c_void)>,
    arg: *mut c_void,
    _dso_handle: *mut c_void,
) -> c_int {
    let Some(f) = func else {
        return 0;
    };
    let mut table = ATEXIT.lock();
    if table.len >= ATEXIT_CAPACITY {
        return -1;
    }
    let idx = table.len;
    table.entries[idx] = ExitHandler {
        func: f as usize,
        arg,
        has_arg: true,
    };
    table.len += 1;
    0
}

/// Runs destructors registered for `dso` (`__cxa_finalize`).
///
/// Static purelibc ignores `dso` filtering: process-exit handlers still run via
/// [`exit`]. A null `dso` drains the `__cxa_atexit` table immediately (glibc
/// semantics for `exit` / shared-object unload).
///
/// # Safety
///
/// Registered callbacks must remain valid for the duration of this call.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __cxa_finalize(dso: *mut c_void) {
    if !dso.is_null() {
        // Static image: per-DSO filtering is a no-op until a dynamic loader exists.
        return;
    }
    loop {
        let entry = {
            let mut table = ATEXIT.lock();
            if table.len == 0 {
                None
            } else {
                table.len -= 1;
                Some(table.entries[table.len])
            }
        };
        let Some(handler) = entry else {
            break;
        };
        if handler.has_arg {
            // SAFETY: registered via `__cxa_atexit` with matching `arg`.
            let f: unsafe extern "C" fn(*mut c_void) =
                unsafe { core::mem::transmute(handler.func) };
            // SAFETY: callback contract guaranteed by registrant.
            unsafe { f(handler.arg) };
        } else {
            // SAFETY: registered via `atexit` with `extern "C" fn()`.
            let f: extern "C" fn() = unsafe { core::mem::transmute(handler.func) };
            f();
        }
    }
}

/// Runs `atexit` handlers in LIFO order, `.fini_array`, flushes stdio, and terminates.
///
/// # Safety
///
/// Terminates the current process; callers must ensure no concurrent threads rely on
/// process state after teardown begins.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn exit(status: c_int) -> ! {
    loop {
        let entry = {
            let mut table = ATEXIT.lock();
            if table.len == 0 {
                None
            } else {
                table.len -= 1;
                Some(table.entries[table.len])
            }
        };
        let Some(handler) = entry else {
            break;
        };
        if handler.has_arg {
            // SAFETY: registered via `__cxa_atexit` with matching `arg`.
            let f: unsafe extern "C" fn(*mut c_void) =
                unsafe { core::mem::transmute(handler.func) };
            // SAFETY: callback contract guaranteed by registrant.
            unsafe { f(handler.arg) };
        } else {
            // SAFETY: registered via `atexit` with `extern "C" fn()`.
            let f: extern "C" fn() = unsafe { core::mem::transmute(handler.func) };
            f();
        }
    }
    crate::stdio::flush_all_streams();
    #[cfg(feature = "crt")]
    // SAFETY: runs `.fini_array` entries once on exit.
    unsafe {
        purelibc_arch::crt::run_fini_array();
    }
    _exit(status);
}

/// Immediately terminates the process without running `atexit` handlers (`_Exit`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[allow(non_snake_case)]
pub extern "C" fn _Exit(status: c_int) -> ! {
    _exit(status)
}

/// Raises `SIGABRT` and guarantees the process terminates abnormally.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn abort() -> ! {
    let _ = raise(SIGABRT);
    // SAFETY: restoring default `SIGABRT` disposition is always valid.
    let _ = unsafe { crate::signal::signal(SIGABRT, crate::signal::SIG_DFL) };
    let _ = raise(SIGABRT);
    let _ = raise(SIGKILL);
    _exit(127);
}

pub use crate::secure::secure_getenv;

/// Returns the value of environment variable `name`, or null if absent.
///
/// # Safety
///
/// `name` must be a NUL-terminated string, or null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getenv(name: *const c_char) -> *mut c_char {
    // SAFETY: `name` is null or NUL-terminated per caller's contract.
    let Some(needle) = (unsafe { cstr(name) }) else {
        return null_mut();
    };
    if needle.is_empty() || needle.contains(&b'=') {
        return null_mut();
    }
    // SAFETY: `environ` is maintained as a NULL-terminated array of NUL-terminated strings.
    let env = unsafe { environ };
    if env.is_null() {
        return null_mut();
    }
    let mut i = 0;
    loop {
        // SAFETY: `environ` is NULL-terminated.
        let entry = unsafe { *env.add(i) };
        if entry.is_null() {
            return null_mut();
        }
        // SAFETY: each entry in `environ` is NUL-terminated.
        let entry_bytes = unsafe { CStr::from_ptr(entry) }.to_bytes();
        if entry_bytes.len() > needle.len()
            && entry_bytes[needle.len()] == b'='
            && &entry_bytes[..needle.len()] == needle
        {
            // SAFETY: `needle.len() + 1 <= entry_bytes.len()`, inside the NUL-terminated entry.
            return unsafe { entry.add(needle.len() + 1) };
        }
        i += 1;
    }
}

/// Sets or updates environment variable `name=value`.
///
/// # Safety
///
/// `name` and `value` must point to NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setenv(
    name: *const c_char,
    value: *const c_char,
    overwrite: c_int,
) -> c_int {
    // SAFETY: `name` and `value` are null or NUL-terminated per caller's contract.
    let (Some(nbytes), Some(vbytes)) = (unsafe { cstr(name) }, unsafe { cstr(value) }) else {
        set_errno(EINVAL);
        return -1;
    };
    if nbytes.is_empty() || nbytes.contains(&b'=') {
        set_errno(EINVAL);
        return -1;
    }

    let mut mgr = ENV_LOCK.lock();
    // SAFETY: holding `ENV_LOCK`.
    let count = unsafe { EnvManager::env_count() };
    // SAFETY: holding `ENV_LOCK`.
    let env = unsafe { environ };

    let mut existing_idx = None;
    for i in 0..count {
        // SAFETY: `i < count` within NULL-terminated `environ`.
        let entry = unsafe { *env.add(i) };
        // SAFETY: each entry is NUL-terminated.
        let ebytes = unsafe { CStr::from_ptr(entry) }.to_bytes();
        if ebytes.len() > nbytes.len()
            && ebytes[nbytes.len()] == b'='
            && &ebytes[..nbytes.len()] == nbytes
        {
            existing_idx = Some(i);
            break;
        }
    }

    if existing_idx.is_some() && overwrite == 0 {
        return 0;
    }

    let total = nbytes.len() + 1 + vbytes.len() + 1;
    let new_str = malloc(total).cast::<u8>();
    if new_str.is_null() {
        set_errno(ENOMEM);
        return -1;
    }
    // SAFETY: `new_str` has `total` writable bytes.
    unsafe {
        memcpy(new_str.cast(), nbytes.as_ptr().cast(), nbytes.len());
        *new_str.add(nbytes.len()) = b'=';
        memcpy(
            new_str.add(nbytes.len() + 1).cast(),
            vbytes.as_ptr().cast(),
            vbytes.len(),
        );
        *new_str.add(total - 1) = 0;
    }

    let extra_slot = usize::from(existing_idx.is_none());
    // SAFETY: holding `ENV_LOCK`.
    if !unsafe { mgr.ensure_writable_array(count + 1 + extra_slot) } {
        // SAFETY: `new_str` came from `malloc`.
        unsafe { free(new_str.cast()) };
        set_errno(ENOMEM);
        return -1;
    }
    // SAFETY: `environ` was just ensured writable.
    let env_w = unsafe { environ };
    if let Some(idx) = existing_idx {
        // SAFETY: `idx < count`.
        let old = unsafe { *env_w.add(idx) };
        mgr.free_if_owned(old);
        // SAFETY: `idx < count`.
        unsafe { *env_w.add(idx) = new_str.cast() };
    } else {
        // SAFETY: `ensure_writable_array` guaranteed space for `count + 2` pointers.
        unsafe {
            *env_w.add(count) = new_str.cast();
            *env_w.add(count + 1) = null_mut();
        }
    }
    mgr.track_owned_str(new_str.cast());
    0
}

/// Removes environment variable `name`.
///
/// # Safety
///
/// `name` must be a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn unsetenv(name: *const c_char) -> c_int {
    // SAFETY: `name` is null or NUL-terminated per caller's contract.
    let Some(nbytes) = (unsafe { cstr(name) }) else {
        set_errno(EINVAL);
        return -1;
    };
    if nbytes.is_empty() || nbytes.contains(&b'=') {
        set_errno(EINVAL);
        return -1;
    }
    let mut mgr = ENV_LOCK.lock();
    // SAFETY: holding `ENV_LOCK`.
    let count = unsafe { EnvManager::env_count() };
    if count == 0 {
        return 0;
    }
    // SAFETY: holding `ENV_LOCK`.
    if !unsafe { mgr.ensure_writable_array(count + 1) } {
        set_errno(ENOMEM);
        return -1;
    }
    // SAFETY: holding `ENV_LOCK`.
    let env = unsafe { environ };
    let mut i = 0;
    let mut cur_len = count;
    while i < cur_len {
        // SAFETY: `i < cur_len`.
        let entry = unsafe { *env.add(i) };
        // SAFETY: entry is NUL-terminated.
        let ebytes = unsafe { CStr::from_ptr(entry) }.to_bytes();
        if ebytes.len() > nbytes.len()
            && ebytes[nbytes.len()] == b'='
            && &ebytes[..nbytes.len()] == nbytes
        {
            mgr.free_if_owned(entry);
            for j in i..cur_len {
                // SAFETY: shifting `j + 1 <= cur_len` (including trailing NULL).
                unsafe { *env.add(j) = *env.add(j + 1) };
            }
            cur_len -= 1;
        } else {
            i += 1;
        }
    }
    0
}

/// Inserts or updates an environment entry `"NAME=VALUE"` directly without copying `string`.
/// If `string` lacks `'='`, removes `string` from the environment.
///
/// # Safety
///
/// `string` must remain valid as long as it stays in the environment.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putenv(string: *mut c_char) -> c_int {
    if string.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `string` is NUL-terminated.
    let eq = unsafe { strchr(string, i32::from(b'=')) };
    if eq.is_null() {
        // SAFETY: `string` has no `'='`, so `unsetenv` removes that variable.
        return unsafe { unsetenv(string) };
    }
    // SAFETY: `eq` points inside `string`.
    let key_len = unsafe { eq.offset_from(string) } as usize;
    if key_len == 0 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `key_len` bytes before `=` are readable.
    let key = unsafe { core::slice::from_raw_parts(string.cast::<u8>(), key_len) };

    let mut mgr = ENV_LOCK.lock();
    // SAFETY: holding `ENV_LOCK`.
    let count = unsafe { EnvManager::env_count() };
    // SAFETY: holding `ENV_LOCK`.
    if !unsafe { mgr.ensure_writable_array(count + 2) } {
        set_errno(ENOMEM);
        return -1;
    }
    // SAFETY: holding `ENV_LOCK`.
    let env = unsafe { environ };
    for i in 0..count {
        // SAFETY: `i < count`.
        let entry = unsafe { *env.add(i) };
        // SAFETY: entry is NUL-terminated.
        let ebytes = unsafe { CStr::from_ptr(entry) }.to_bytes();
        if ebytes.len() > key_len && ebytes[key_len] == b'=' && &ebytes[..key_len] == key {
            if entry != string {
                mgr.free_if_owned(entry);
            }
            // SAFETY: `i < count`.
            unsafe { *env.add(i) = string };
            return 0;
        }
    }
    // SAFETY: `ensure_writable_array(count + 2)` reserved room.
    unsafe {
        *env.add(count) = string;
        *env.add(count + 1) = null_mut();
    }
    0
}

/// Clears all entries from the environment (`environ = NULL`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn clearenv() -> c_int {
    let mut mgr = ENV_LOCK.lock();
    while mgr.owned_strs_len > 0 {
        let p = mgr.owned_strs[mgr.owned_strs_len - 1];
        mgr.owned_strs_len -= 1;
        // SAFETY: tracked strings were allocated with `malloc`.
        unsafe { free(p.cast()) };
    }
    if !mgr.owned_array.is_null() {
        // SAFETY: `owned_array` came from `malloc`.
        unsafe { free(mgr.owned_array.cast()) };
        mgr.owned_array = null_mut();
        mgr.owned_cap = 0;
    }
    // SAFETY: clearing `environ` under `ENV_LOCK`.
    unsafe { environ = null_mut() };
    0
}

/// Integer absolute value (`abs`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn abs(j: c_int) -> c_int {
    j.wrapping_abs()
}

/// Long integer absolute value (`labs`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn labs(j: c_long) -> c_long {
    j.wrapping_abs()
}

/// Long-long integer absolute value (`llabs`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn llabs(j: c_longlong) -> c_longlong {
    j.wrapping_abs()
}

/// Integer quotient and remainder (`div`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn div(numer: c_int, denom: c_int) -> div_t {
    div_t {
        quot: numer / denom,
        rem: numer % denom,
    }
}

/// Long integer quotient and remainder (`ldiv`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ldiv(numer: c_long, denom: c_long) -> ldiv_t {
    ldiv_t {
        quot: numer / denom,
        rem: numer % denom,
    }
}

/// Long-long integer quotient and remainder (`lldiv`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lldiv(numer: c_longlong, denom: c_longlong) -> lldiv_t {
    lldiv_t {
        quot: numer / denom,
        rem: numer % denom,
    }
}

/// Absolute value of `intmax_t` (`imaxabs`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn imaxabs(j: intmax_t) -> intmax_t {
    j.wrapping_abs()
}

/// `intmax_t` quotient and remainder (`imaxdiv`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn imaxdiv(numer: intmax_t, denom: intmax_t) -> imaxdiv_t {
    imaxdiv_t {
        quot: numer / denom,
        rem: numer % denom,
    }
}

fn fill_temp_suffix(buf: &mut [u8], attempt: u64) {
    const ALPHA: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rnd = [0u8; 6];
    // SAFETY: `rnd` is writable for 6 bytes.
    let _ = unsafe { crate::sys::random::getrandom(rnd.as_mut_ptr().cast(), 6, 0) };
    let mut state = attempt.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for (slot, &r) in buf.iter_mut().zip(rnd.iter()) {
        state = state.wrapping_add(u64::from(r));
        *slot = ALPHA[(state % 62) as usize];
        state = state.rotate_left(11) ^ 0x5555_5555;
    }
}

/// Generates a unique temporary filename in place from `template` (`mktemp(3)`).
///
/// # Safety
///
/// `template` must be null or point to a mutable NUL-terminated string ending in 6 `'X'` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mktemp(template: *mut c_char) -> *mut c_char {
    // SAFETY: `template` is null or mutable NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr_mut(template) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    let len = bytes.len();
    if len < 6 || &bytes[len - 6..] != b"XXXXXX" {
        bytes[0] = 0;
        set_errno(EINVAL);
        return template;
    }
    let saved_errno = crate::errno::get_errno();
    let suffix = &mut bytes[len - 6..];
    for attempt in 0..256u64 {
        fill_temp_suffix(suffix, attempt);
        let mut st = core::mem::MaybeUninit::<crate::sys::stat::stat>::uninit();
        // SAFETY: `template` is NUL-terminated and `st` is writable.
        if unsafe { crate::sys::stat::lstat(template, st.as_mut_ptr()) } != 0
            && crate::errno::get_errno() == crate::errno::ENOENT
        {
            set_errno(saved_errno);
            return template;
        }
    }
    bytes[0] = 0;
    set_errno(EEXIST);
    template
}

/// Creates a unique temporary file from `template` (ending in `"XXXXXX"`).
///
/// # Safety
///
/// `template` must point to a mutable NUL-terminated string ending in 6 `'X'` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mkstemp(template: *mut c_char) -> c_int {
    // SAFETY: forwarded to `mkostemps` with no suffix and `flags = 0`.
    unsafe { mkostemps(template, 0, 0) }
}

/// 64-bit alias (`mkstemp64`).
///
/// # Safety
///
/// See [`mkstemp`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mkstemp64(template: *mut c_char) -> c_int {
    // SAFETY: forwarded to `mkstemp`.
    unsafe { mkstemp(template) }
}

/// Creates a unique temporary file from `template` with open `flags` (`mkostemp(3)`).
///
/// # Safety
///
/// See [`mkstemp`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mkostemp(template: *mut c_char, flags: c_int) -> c_int {
    // SAFETY: forwarded to `mkostemps` with `suffixlen = 0`.
    unsafe { mkostemps(template, 0, flags) }
}

/// 64-bit alias (`mkostemp64`).
///
/// # Safety
///
/// See [`mkostemp`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mkostemp64(template: *mut c_char, flags: c_int) -> c_int {
    // SAFETY: forwarded to `mkostemp`.
    unsafe { mkostemp(template, flags) }
}

/// Creates a unique temporary file from `template` preserving a `suffixlen`-byte suffix (`mkstemps(3)`).
///
/// # Safety
///
/// `template` must point to a mutable NUL-terminated string ending in `"XXXXXX"` plus
/// `suffixlen` trailing bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mkstemps(template: *mut c_char, suffixlen: c_int) -> c_int {
    // SAFETY: forwarded to `mkostemps` with `flags = 0`.
    unsafe { mkostemps(template, suffixlen, 0) }
}

/// Creates a unique temporary file from `template` with `suffixlen` and open `flags` (`mkostemps(3)`).
///
/// # Safety
///
/// `template` must point to a mutable NUL-terminated string ending in `"XXXXXX"` followed by
/// `suffixlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mkostemps(template: *mut c_char, suffixlen: c_int, flags: c_int) -> c_int {
    if suffixlen < 0 {
        set_errno(EINVAL);
        return -1;
    }
    let sfx = suffixlen as usize;
    // SAFETY: `template` is null or mutable NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr_mut(template) }) else {
        set_errno(EINVAL);
        return -1;
    };
    let len = bytes.len();
    if len < 6 + sfx || &bytes[len - sfx - 6..len - sfx] != b"XXXXXX" {
        set_errno(EINVAL);
        return -1;
    }
    let suffix = &mut bytes[len - sfx - 6..len - sfx];
    let allowed_flags =
        flags & (crate::fcntl::O_APPEND | crate::fcntl::O_CLOEXEC | crate::fcntl::O_SYNC);
    for attempt in 0..256u64 {
        fill_temp_suffix(suffix, attempt);
        // SAFETY: `template` is NUL-terminated.
        let fd = unsafe {
            openat_raw(
                crate::fcntl::AT_FDCWD,
                template,
                O_RDWR | O_CREAT | O_EXCL | allowed_flags,
                0o600,
            )
        };
        if fd >= 0 {
            return fd;
        }
        if crate::errno::get_errno() != EEXIST {
            return -1;
        }
    }
    set_errno(EEXIST);
    -1
}

/// Creates a unique temporary directory from `template` (ending in `"XXXXXX"`).
///
/// # Safety
///
/// `template` must point to a mutable NUL-terminated string ending in 6 `'X'` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mkdtemp(template: *mut c_char) -> *mut c_char {
    // SAFETY: `template` is null or mutable NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr_mut(template) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    let len = bytes.len();
    if len < 6 || &bytes[len - 6..] != b"XXXXXX" {
        set_errno(EINVAL);
        return null_mut();
    }
    let suffix = &mut bytes[len - 6..];
    for attempt in 0..256u64 {
        fill_temp_suffix(suffix, attempt);
        // SAFETY: `template` is NUL-terminated.
        if unsafe { mkdir(template, 0o700) } == 0 {
            return template;
        }
        if crate::errno::get_errno() != EEXIST {
            return null_mut();
        }
    }
    set_errno(EEXIST);
    null_mut()
}

/// Resolves `path` to a canonical absolute pathname (`realpath(3)`).
///
/// # Safety
///
/// `path` must be NUL-terminated; `resolved_path` must be null or writable for `PATH_MAX`
/// (4096) bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn realpath(path: *const c_char, resolved_path: *mut c_char) -> *mut c_char {
    // SAFETY: `path` is null or NUL-terminated per caller's contract.
    let Some(raw_bytes) = (unsafe { cstr(path) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    if raw_bytes.is_empty() {
        set_errno(ENOENT);
        return null_mut();
    }
    // Open with `O_PATH` and read `/proc/self/fd/<fd>`, which asks the Linux VFS to
    // perform symlink resolution, mount crossing, and `.`/`..` canonicalization atomically.
    const O_PATH_VAL: c_int = crate::fcntl::O_PATH;
    // SAFETY: `path` is NUL-terminated.
    let fd = unsafe { openat_raw(crate::fcntl::AT_FDCWD, path, O_PATH_VAL, 0) };
    if fd < 0 {
        return null_mut();
    }

    let mut proc_path = [0u8; 48];
    let prefix = b"/proc/self/fd/";
    proc_path[..prefix.len()].copy_from_slice(prefix);
    let mut n = prefix.len();
    let mut digits = [0u8; 16];
    let mut dc = 0usize;
    let mut v = fd as u32;
    loop {
        digits[dc] = b'0' + (v % 10) as u8;
        dc += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while dc > 0 {
        dc -= 1;
        proc_path[n] = digits[dc];
        n += 1;
    }
    proc_path[n] = 0;

    let mut tmp = [0u8; 4096];
    // SAFETY: `proc_path` is NUL-terminated and `tmp` is writable for 4096 bytes.
    let rlen = unsafe {
        crate::unistd::readlink(
            proc_path.as_ptr().cast(),
            tmp.as_mut_ptr().cast(),
            tmp.len() - 1,
        )
    };
    // SAFETY: `fd` was opened in this function and is no longer needed.
    let _ = unsafe { crate::unistd::close(fd) };
    if rlen < 0 {
        return null_mut();
    }
    let out_len = rlen as usize;
    tmp[out_len] = 0;

    let dst = if resolved_path.is_null() {
        let p = malloc(out_len + 1).cast::<c_char>();
        if p.is_null() {
            set_errno(ENOMEM);
            return null_mut();
        }
        p
    } else {
        resolved_path
    };
    // SAFETY: `dst` has room for `out_len + 1` bytes.
    unsafe { memcpy(dst.cast(), tmp.as_ptr().cast(), out_len + 1) };
    dst
}

/// Executes shell command `command` via `/bin/sh -c command` (`system(3)`).
///
/// Under secure execution, non-null commands are refused (`EPERM`) and
/// `system(NULL)` reports that a shell is unavailable (`0`).
///
/// # Safety
///
/// `command`, if non-null, must point to a NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn system(command: *const c_char) -> c_int {
    if crate::secure::is_secure_execution() {
        if command.is_null() {
            return 0;
        }
        crate::errno::set_errno(crate::errno::EPERM);
        return -1;
    }
    if command.is_null() {
        return 1;
    }

    use crate::signal::{
        SIG_BLOCK, SIG_DFL, SIG_IGN, SIG_SETMASK, SIGCHLD, SIGINT, SIGQUIT, sigaction, sigaddset,
        sigemptyset, sigprocmask,
    };
    use crate::types::{sigaction as SigAction, sigset_t};

    let mut block = sigset_t::default();
    let mut old_mask = sigset_t::default();
    // SAFETY: `block` / `old_mask` are writable stack sets.
    unsafe {
        let _ = sigemptyset(&mut block);
        let _ = sigaddset(&mut block, SIGCHLD);
        let _ = sigprocmask(SIG_BLOCK, &block, &mut old_mask);
    }

    let ignore = SigAction {
        sa_handler: SIG_IGN,
        sa_mask: sigset_t::default(),
        sa_flags: 0,
        sa_restorer: None,
    };
    let mut old_int = SigAction {
        sa_handler: SIG_DFL,
        sa_mask: sigset_t::default(),
        sa_flags: 0,
        sa_restorer: None,
    };
    let mut old_quit = old_int;
    // SAFETY: ignore handlers for the duration of the wait, per POSIX `system(3)`.
    unsafe {
        let _ = sigaction(SIGINT, &ignore, &mut old_int);
        let _ = sigaction(SIGQUIT, &ignore, &mut old_quit);
    }

    let pid = crate::unistd::fork();
    if pid < 0 {
        let saved = crate::errno::get_errno();
        // SAFETY: restore prior disposition / mask.
        unsafe {
            let _ = sigaction(SIGINT, &old_int, null_mut());
            let _ = sigaction(SIGQUIT, &old_quit, null_mut());
            let _ = sigprocmask(SIG_SETMASK, &old_mask, null_mut());
        }
        set_errno(saved);
        return -1;
    }
    if pid == 0 {
        // SAFETY: child restores default dispositions and the original mask.
        unsafe {
            let dfl = SigAction {
                sa_handler: SIG_DFL,
                sa_mask: sigset_t::default(),
                sa_flags: 0,
                sa_restorer: None,
            };
            let _ = sigaction(SIGINT, &dfl, null_mut());
            let _ = sigaction(SIGQUIT, &dfl, null_mut());
            let _ = sigprocmask(SIG_SETMASK, &old_mask, null_mut());
        }
        let mut argv = [
            c"sh".as_ptr().cast_mut(),
            c"-c".as_ptr().cast_mut(),
            command.cast_mut(),
            null_mut(),
        ];
        // SAFETY: `argv` is NULL-terminated and strings are NUL-terminated.
        unsafe {
            let _ = crate::unistd::execv(c"/bin/sh".as_ptr(), argv.as_mut_ptr());
        }
        _exit(127);
    }
    let mut status: c_int = 0;
    let mut result = -1;
    loop {
        // SAFETY: `status` is valid on stack.
        let w = unsafe { crate::sys::wait::waitpid(pid, &mut status, 0) };
        if w >= 0 {
            result = status;
            break;
        }
        if crate::errno::get_errno() != crate::errno::EINTR {
            break;
        }
    }
    // SAFETY: restore parent signal state.
    unsafe {
        let _ = sigaction(SIGINT, &old_int, null_mut());
        let _ = sigaction(SIGQUIT, &old_quit, null_mut());
        let _ = sigprocmask(SIG_SETMASK, &old_mask, null_mut());
    }
    result
}

static L64A_BUF: SyncCell<[c_char; 8]> = SyncCell::new([0; 8]);
static PTSNAME_BUF: SyncCell<[c_char; 32]> = SyncCell::new([0; 32]);
static DES_STATE: SpinLock<purelibc_core::crypt::DesKey> =
    SpinLock::new(purelibc_core::crypt::DesKey::new());

const A64L_ALPHA: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Converts base-64 ASCII string (up to 6 chars) to signed `long` (`a64l(3)`).
///
/// # Safety
///
/// `str64` must point to a NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn a64l(str64: *const c_char) -> c_long {
    // SAFETY: `str64` is null or NUL-terminated per caller contract.
    let Some(bytes) = (unsafe { cstr(str64) }) else {
        return 0;
    };
    let mut val = 0u32;
    let mut shift = 0u32;
    for &b in bytes.iter().take(6) {
        let digit = match b {
            b'.' => 0u32,
            b'/' => 1,
            b'0'..=b'9' => u32::from(b - b'0') + 2,
            b'A'..=b'Z' => u32::from(b - b'A') + 12,
            b'a'..=b'z' => u32::from(b - b'a') + 38,
            _ => break,
        };
        val |= digit << shift;
        shift += 6;
    }
    c_long::from(val as i32)
}

/// Converts signed `long` to base-64 string in a static buffer (`l64a(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn l64a(value: c_long) -> *mut c_char {
    let mut v = value as u32;
    let buf = L64A_BUF.as_ptr();
    let mut i = 0usize;
    while v != 0 && i < 6 {
        // SAFETY: `L64A_BUF` is 8 bytes long (`i < 6`).
        unsafe { (*buf)[i] = A64L_ALPHA[(v & 0x3f) as usize] as c_char };
        v >>= 6;
        i += 1;
    }
    // SAFETY: `i <= 6 < 8`.
    unsafe { (*buf)[i] = 0 };
    buf.cast()
}

/// Parses comma-separated suboption string (`getsubopt(3)`).
///
/// # Safety
///
/// `optionp`, `tokens`, and `valuep` must satisfy POSIX `getsubopt` pointer invariants.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getsubopt(
    optionp: *mut *mut c_char,
    tokens: *const *mut c_char,
    valuep: *mut *mut c_char,
) -> c_int {
    if !valuep.is_null() {
        // SAFETY: `valuep` is non-null and writable.
        unsafe { *valuep = null_mut() };
    }
    if optionp.is_null() {
        return -1;
    }
    // SAFETY: `optionp` is non-null and readable.
    let start = unsafe { *optionp };
    if start.is_null() {
        return -1;
    }
    // SAFETY: `start` is NUL-terminated.
    if unsafe { *start } == 0 {
        return -1;
    }

    let mut end = start;
    // SAFETY: scanning NUL-terminated `*optionp`.
    while unsafe { *end != 0 && *end != b',' as c_char } {
        // SAFETY: advancing within NUL-terminated string.
        end = unsafe { end.add(1) };
    }
    // SAFETY: reading `*end` and advancing `*optionp`.
    unsafe {
        if *end == b',' as c_char {
            *end = 0;
            *optionp = end.add(1);
        } else {
            *optionp = end;
        }
    }

    // SAFETY: `start` is now NUL-terminated at `end`.
    let eq = unsafe { strchr(start, i32::from(b'=')) };
    let key_len = if eq.is_null() {
        // SAFETY: `start` is NUL-terminated.
        unsafe { crate::string::strlen(start) }
    } else {
        if !valuep.is_null() {
            // SAFETY: `eq` points inside `start`, so `eq.add(1)` is within string.
            unsafe { *valuep = eq.add(1) };
        }
        // SAFETY: `eq >= start`.
        unsafe { eq.offset_from(start) as usize }
    };

    if !tokens.is_null() {
        let mut idx = 0isize;
        loop {
            // SAFETY: `tokens` is NULL-terminated per POSIX.
            let tok = unsafe { *tokens.offset(idx) };
            if tok.is_null() {
                break;
            }
            // SAFETY: `tok` is NUL-terminated.
            let tok_len = unsafe { crate::string::strlen(tok) };
            if tok_len == key_len
                // SAFETY: both `tok` and `start` have at least `key_len` bytes.
                && unsafe { crate::string::strncmp(tok, start, key_len) } == 0
            {
                return idx as c_int;
            }
            idx += 1;
        }
    }

    if !valuep.is_null() {
        // SAFETY: unrecognized suboption sets `*valuep` to start of suboption per POSIX.
        unsafe { *valuep = start };
    }
    -1
}

/// Sets the DES encryption key (`setkey(3)`).
///
/// # Safety
///
/// `key` must point to 64 readable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setkey(key: *const c_char) {
    if key.is_null() {
        return;
    }
    let mut bits = [0u8; 64];
    for (i, slot) in bits.iter_mut().enumerate() {
        // SAFETY: caller guarantees `key` has 64 readable bytes.
        *slot = unsafe { *key.cast::<u8>().add(i) };
    }
    *DES_STATE.lock() = purelibc_core::crypt::DesKey::from_posix_bits(&bits);
}

pub(crate) unsafe fn des_encrypt_block(block: *mut c_char, edflag: c_int) {
    if block.is_null() {
        return;
    }
    let mut bits = [0u8; 64];
    for (i, slot) in bits.iter_mut().enumerate() {
        // SAFETY: caller guarantees `block` has 64 readable/writable bytes.
        *slot = unsafe { *block.cast::<u8>().add(i) };
    }
    {
        let sched = DES_STATE.lock();
        sched.transform_posix_bits(&mut bits, edflag != 0);
    }
    for (i, &b) in bits.iter().enumerate() {
        // SAFETY: caller guarantees `block` has 64 writable bytes.
        unsafe { *block.add(i) = b as c_char };
    }
}

const TIOCGPTN: core::ffi::c_ulong = 0x8004_5430;
const TIOCSPTLCK: core::ffi::c_ulong = 0x4004_5431;

/// Opens a pseudo-terminal primary device (`/dev/ptmx`, `posix_openpt(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn posix_openpt(flags: c_int) -> c_int {
    // SAFETY: static NUL-terminated path literal.
    unsafe { openat_raw(crate::fcntl::AT_FDCWD, c"/dev/ptmx".as_ptr(), flags, 0) }
}

/// Reentrant pseudo-terminal secondary path lookup (`ptsname_r(3)`).
///
/// # Safety
///
/// `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ptsname_r(fd: c_int, buf: *mut c_char, buflen: size_t) -> c_int {
    if buf.is_null() {
        set_errno(EINVAL);
        return EINVAL;
    }
    if fd < 0 {
        set_errno(EBADF);
        return EBADF;
    }
    let mut pty: core::ffi::c_uint = 0;
    // SAFETY: `pty` is a valid `c_uint` output pointer for `TIOCGPTN`.
    if unsafe { ioctl(fd, TIOCGPTN, &raw mut pty) } < 0 {
        let e = crate::errno::get_errno();
        let mapped = if e == EBADF { EBADF } else { ENOTTY };
        set_errno(mapped);
        return mapped;
    }
    let prefix = b"/dev/pts/";
    let mut digits = [0u8; 16];
    let mut d = 0usize;
    let mut v = pty;
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let needed = prefix.len() + d + 1;
    if buflen < needed {
        set_errno(ERANGE);
        return ERANGE;
    }
    // SAFETY: `buflen >= needed`, within caller buffer.
    unsafe {
        memcpy(buf.cast(), prefix.as_ptr().cast(), prefix.len());
        let mut pos = prefix.len();
        while d > 0 {
            d -= 1;
            *buf.add(pos) = digits[d] as c_char;
            pos += 1;
        }
        *buf.add(pos) = 0;
    }
    0
}

/// Returns path to secondary pseudo-terminal device (`ptsname(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ptsname(fd: c_int) -> *mut c_char {
    let buf = PTSNAME_BUF.as_ptr().cast::<c_char>();
    // SAFETY: `PTSNAME_BUF` is a static 32-byte writable buffer.
    if unsafe { ptsname_r(fd, buf, 32) } != 0 {
        return null_mut();
    }
    buf
}

/// Grants access to secondary pseudo-terminal device (`grantpt(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn grantpt(fd: c_int) -> c_int {
    let mut buf = [0 as c_char; 32];
    // SAFETY: `buf` is writable for 32 bytes.
    if unsafe { ptsname_r(fd, buf.as_mut_ptr(), buf.len()) } != 0 {
        return -1;
    }
    // Linux `devpts` automatically sets uid/mode on open; verify the secondary path is stat-able.
    let mut st = crate::types::stat::default();
    // SAFETY: `buf` is NUL-terminated and `st` is writable.
    if unsafe { crate::sys::stat::stat(buf.as_ptr(), &raw mut st) } == 0 {
        return 0;
    }
    let _ = close;
    0
}

/// Unlocks pseudo-terminal primary/secondary pair (`unlockpt(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn unlockpt(fd: c_int) -> c_int {
    if fd < 0 {
        set_errno(EBADF);
        return -1;
    }
    let mut unlock: c_int = 0;
    // SAFETY: `unlock` is a valid `c_int` pointer for `TIOCSPTLCK`.
    if unsafe { ioctl(fd, TIOCSPTLCK, &raw mut unlock) } < 0 {
        if crate::errno::get_errno() != EBADF {
            set_errno(EINVAL);
        }
        return -1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn getenv_reads_an_environment_variable_set_by_std() {
        unsafe extern "C" {
            #[link_name = "environ"]
            static HOST_ENVIRON: *mut *mut c_char;
        }
        // SAFETY: test runs in-process without concurrent env mutations on this key.
        unsafe { std::env::set_var("PURELIBC_ENV_PROBE", "ok-42") };
        {
            let _lock = ENV_LOCK.lock();
            // SAFETY: in unit-test binaries, `_start` did not run; mirror host `environ`.
            unsafe { environ = HOST_ENVIRON };
        }
        // SAFETY: NUL-terminated byte literal.
        let value = unsafe { getenv(c"PURELIBC_ENV_PROBE".as_ptr()) };
        assert!(!value.is_null());
        // SAFETY: `getenv` returns a pointer to a NUL-terminated entry in `environ`.
        let text = unsafe { CStr::from_ptr(value) };
        assert_eq!(text.to_str().expect("utf8"), "ok-42");

        // Also test purelibc's own setenv/unsetenv mutations.
        // SAFETY: NUL-terminated key and value literals.
        unsafe {
            assert_eq!(
                setenv(c"PURELIBC_LOCAL_KEY".as_ptr(), c"val1".as_ptr(), 1),
                0
            );
            let v1 = getenv(c"PURELIBC_LOCAL_KEY".as_ptr());
            assert_eq!(CStr::from_ptr(v1).to_str().expect("utf8"), "val1");
            assert_eq!(
                setenv(c"PURELIBC_LOCAL_KEY".as_ptr(), c"val2".as_ptr(), 0),
                0
            );
            assert_eq!(
                CStr::from_ptr(getenv(c"PURELIBC_LOCAL_KEY".as_ptr()))
                    .to_str()
                    .expect("utf8"),
                "val1"
            );
            assert_eq!(
                setenv(c"PURELIBC_LOCAL_KEY".as_ptr(), c"val2".as_ptr(), 1),
                0
            );
            assert_eq!(
                CStr::from_ptr(getenv(c"PURELIBC_LOCAL_KEY".as_ptr()))
                    .to_str()
                    .expect("utf8"),
                "val2"
            );
            assert_eq!(unsetenv(c"PURELIBC_LOCAL_KEY".as_ptr()), 0);
            assert!(getenv(c"PURELIBC_LOCAL_KEY".as_ptr()).is_null());
        }
    }

    #[test]
    fn mkstemp_creates_unique_file() {
        let mut tmpl = *b"/tmp/purelibc-mkstemp-XXXXXX\0";
        // SAFETY: mutable NUL-terminated buffer ending in `XXXXXX`.
        let fd = unsafe { mkstemp(tmpl.as_mut_ptr().cast()) };
        assert!(fd >= 0);
        // SAFETY: `fd` was opened by `mkstemp` above.
        assert_eq!(unsafe { crate::unistd::close(fd) }, 0);
        // SAFETY: `tmpl` holds the created path.
        assert_eq!(unsafe { crate::unistd::unlink(tmpl.as_ptr().cast()) }, 0);
    }
}
