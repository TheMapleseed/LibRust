//! Standard library utilities (`<stdlib.h>`).

pub mod qsort;
pub mod rand;
pub mod strtod;
pub mod strtol;

pub use crate::wchar::{mblen, mbstowcs, mbtowc, wcstombs, wctomb};

use core::ffi::{CStr, c_char, c_double, c_int, c_long, c_longlong, c_void};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering as AtomicOrd};

use crate::errno::{
    EACCES, EAGAIN, EBADF, EEXIST, EINVAL, EIO, ELOOP, ENAMETOOLONG, ENOENT, ENOMEM, ENOTDIR,
    ENOTTY, EPERM, ERANGE, set_errno,
};
use crate::fcntl::{
    AT_FDCWD, O_CLOEXEC, O_CREAT, O_EXCL, O_NOCTTY, O_NOFOLLOW, O_RDONLY, O_RDWR, openat_raw,
};
use crate::ffi::{SyncCell, cstr, cstr_mut};
use crate::malloc::{free, malloc, realloc};
use crate::signal::{SIG_BLOCK, SIG_SETMASK, SIGABRT, SIGKILL, raise, sigfillset, sigprocmask};
use crate::string::{memcpy, strchr};
use crate::sync::SpinLock;
use crate::sys::ioctl::ioctl;
use crate::sys::stat::mkdir;
use crate::types::{div_t, imaxdiv_t, intmax_t, ldiv_t, lldiv_t, sigset_t, size_t};
use crate::unistd::{_exit, environ};

const MAX_OWNED_ENV: usize = 512;
/// Initial capacity of the exit-handler stacks; they grow on demand like glibc's lists.
const EXIT_STACK_INITIAL_CAPACITY: usize = 32;

/// Returns `true` when `name` (the key portion of an env entry, without `=`)
/// is `TZ` or `TZDIR`.  Mutations of these variables must invalidate the
/// timezone state cache by bumping [`crate::time::TZ_ENV_GEN`].
#[inline(always)]
fn is_tz_key(name: &[u8]) -> bool {
    name == b"TZ" || name == b"TZDIR"
}

/// Bumps the timezone environment generation counter so that the next
/// `tzset()` call knows it must re-read TZ/TZDIR from the environment.
#[inline(always)]
fn bump_tz_gen() {
    crate::time::TZ_ENV_GEN.fetch_add(1, AtomicOrd::Release);
}

/// Discriminant for the three kinds of exit handler we store in the shared table.
const HANDLER_KIND_PLAIN: u8 = 0; // fn()           — atexit
const HANDLER_KIND_CXA: u8 = 1; // fn(*mut c_void) — __cxa_atexit
const HANDLER_KIND_ON_EXIT: u8 = 2; // fn(c_int, *mut c_void) — on_exit

/// Discriminant for quick-exit handler kinds.
const QE_KIND_PLAIN: u8 = 0; // fn()
const QE_KIND_CXA: u8 = 1; // fn(*mut c_void)

#[derive(Clone, Copy)]
struct ExitHandler {
    func: usize,
    arg: *mut c_void,
    /// `__dso_handle` of the registering object (`0` = the program / unknown).
    dso: usize,
    /// One of `HANDLER_KIND_*` above.
    kind: u8,
}

// SAFETY: `arg` is only ever dereferenced by the C/C++ destructor callback registered
// via `atexit`/`__cxa_atexit`, under the same thread-exit ordering rules as glibc.
unsafe impl Send for ExitHandler {}

#[derive(Clone, Copy)]
struct QuickExitHandler {
    func: usize,
    arg: *mut c_void,
    kind: u8,
}

// SAFETY: same reasoning as ExitHandler.
unsafe impl Send for QuickExitHandler {}

/// Growable LIFO of exit handlers, backed by `malloc`/`realloc`.
///
/// glibc keeps an unbounded list of registrations, so there is no fixed limit here
/// either; only allocation failure makes a registration fail.
struct HandlerStack<T: Copy> {
    entries: *mut T,
    cap: usize,
    len: usize,
}

// SAFETY: the stack is only accessed while holding the `SpinLock` that owns it.
unsafe impl<T: Copy + Send> Send for HandlerStack<T> {}

impl<T: Copy> HandlerStack<T> {
    const fn new() -> Self {
        Self {
            entries: null_mut(),
            cap: 0,
            len: 0,
        }
    }

    /// Pushes `item`; returns `false` when the storage cannot grow, or once
    /// `exit`/`quick_exit` has run every handler (glibc's `__exit_funcs_done`).
    fn push(&mut self, item: T) -> bool {
        if EXIT_FUNCS_DONE.load(AtomicOrd::Acquire) {
            return false;
        }
        if self.len == self.cap {
            let new_cap = match self.cap {
                0 => EXIT_STACK_INITIAL_CAPACITY,
                c => match c.checked_mul(2) {
                    Some(v) => v,
                    None => return false,
                },
            };
            let Some(bytes) = new_cap.checked_mul(core::mem::size_of::<T>()) else {
                return false;
            };
            // SAFETY: `entries` is null or a block previously returned by `malloc`/`realloc`.
            let grown = unsafe { realloc(self.entries.cast(), bytes) }.cast::<T>();
            if grown.is_null() {
                return false;
            }
            self.entries = grown;
            self.cap = new_cap;
        }
        // SAFETY: `len < cap` after the growth step, so slot `len` lies inside the block.
        unsafe { self.entries.add(self.len).write(item) };
        self.len += 1;
        true
    }

    /// Removes and returns the most recently pushed item satisfying `pred`.
    fn take_last_where(&mut self, pred: impl Fn(&T) -> bool) -> Option<T> {
        let mut idx = self.len;
        while idx > 0 {
            idx -= 1;
            // SAFETY: `idx < len`, so the slot was initialized by `push`.
            let item = unsafe { self.entries.add(idx).read() };
            if pred(&item) {
                // SAFETY: shifts the initialized tail `idx+1..len` down one slot.
                unsafe {
                    core::ptr::copy(
                        self.entries.add(idx + 1),
                        self.entries.add(idx),
                        self.len - idx - 1,
                    );
                }
                self.len -= 1;
                return Some(item);
            }
        }
        None
    }

    /// Removes and returns the most recently pushed item.
    fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        // SAFETY: slot `len` (now in range) was initialized by `push`.
        Some(unsafe { self.entries.add(self.len).read() })
    }
}

static QUICK_EXIT_TABLE: SpinLock<HandlerStack<QuickExitHandler>> =
    SpinLock::new(HandlerStack::new());

static ATEXIT: SpinLock<HandlerStack<ExitHandler>> = SpinLock::new(HandlerStack::new());

/// Set once `exit` or `quick_exit` has drained its handler list; later
/// registrations fail, as in glibc.
static EXIT_FUNCS_DONE: AtomicBool = AtomicBool::new(false);

/// Kernel thread ID of the thread running `exit`/`quick_exit` (0: none).
static EXIT_OWNER: AtomicI32 = AtomicI32::new(0);

/// glibc's recursive `__exit_lock`, never released: the first thread to call
/// `exit` or `quick_exit` runs the handlers, other threads calling either block
/// until the process ends, and the owner may call them again from a handler
/// (processing then resumes at the next handler).
fn lock_exit() {
    let me = crate::unistd::gettid();
    loop {
        match EXIT_OWNER.compare_exchange(0, me, AtomicOrd::Acquire, AtomicOrd::Acquire) {
            Ok(_) => return,
            Err(owner) if owner == me => return,
            Err(owner) => {
                // Returns on a spurious wake-up or signal; the owner never releases.
                let _ = crate::pthread::futex_wait(&EXIT_OWNER, owner, None);
            }
        }
    }
}

/// Pops the next handler of `table`, marking registration closed once it is empty.
fn next_exit_handler<T: Copy>(table: &SpinLock<HandlerStack<T>>) -> Option<T> {
    let mut stack = table.lock();
    let entry = stack.pop();
    if entry.is_none() {
        EXIT_FUNCS_DONE.store(true, AtomicOrd::Release);
    }
    entry
}

/// Reports a NULL handler registration the way glibc's assertion does, then aborts.
fn abort_null_handler() -> ! {
    const MSG: &[u8] = b"assertion failed: func != NULL\n";
    // SAFETY: `MSG` is a valid readable buffer for the given length; fd 2 is stderr.
    let _ = unsafe { crate::unistd::write(2, MSG.as_ptr().cast(), MSG.len()) };
    abort();
}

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

        // Once purelibc owns an environ array, subsequent setenv/putenv/unsetenv
        // calls ALWAYS use that owned array — even if the caller has replaced
        // `environ` with a different pointer.  This matches glibc behaviour:
        // "Early setenv results in reuse of the heap-allocated environ array."
        //
        // Case 1: owned array exists and has sufficient capacity.
        //   Copy the entries from the *current* `environ` (which may be a
        //   user-supplied replacement) into our owned array and re-point
        //   `environ` at it.
        if !self.owned_array.is_null() && self.owned_cap >= needed {
            if cur != self.owned_array {
                // User has replaced `environ` with their own pointer.
                // Synchronise our owned array with the user's current content
                // then point `environ` back to us.
                for i in 0..count {
                    // SAFETY: `cur` is the current non-null NULL-terminated environ.
                    unsafe { *self.owned_array.add(i) = *cur.add(i) };
                }
                // SAFETY: null-terminate at the new count.
                unsafe { *self.owned_array.add(count) = null_mut() };
                // SAFETY: re-establish `environ` → owned array.
                unsafe { environ = self.owned_array };
            }
            return true;
        }

        // Case 2: no owned array or capacity is insufficient — allocate.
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

/// Blocks all signals so an AS-safe handler cannot re-enter `ENV_LOCK`.
fn block_all_signals() -> sigset_t {
    let mut full = sigset_t::default();
    let mut old = sigset_t::default();
    // SAFETY: stack `sigset_t` values are writable.
    unsafe {
        let _ = sigfillset(&mut full);
        let _ = sigprocmask(SIG_BLOCK, &full, &mut old);
    }
    old
}

fn restore_signals(old: &sigset_t) {
    // SAFETY: `old` was captured by `block_all_signals` / `sigprocmask`.
    unsafe {
        let _ = sigprocmask(SIG_SETMASK, old, null_mut());
    }
}

/// Acquires stdlib process-wide locks for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    ATEXIT.lock_raw();
    ENV_LOCK.lock_raw();
    DES_STATE.lock_raw();
    L64A_PTS_LOCK.lock_raw();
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
        L64A_PTS_LOCK.unlock_raw();
        DES_STATE.unlock_raw();
        ENV_LOCK.unlock_raw();
        ATEXIT.unlock_raw();
    }
}

/// Registers `function` to be called when the process terminates via [`exit`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atexit(function: Option<extern "C" fn()>) -> c_int {
    let Some(f) = function else {
        abort_null_handler();
    };
    let mut table = ATEXIT.lock();
    let handler = ExitHandler {
        func: f as usize,
        arg: null_mut(),
        dso: 0,
        kind: HANDLER_KIND_PLAIN,
    };
    if table.push(handler) { 0 } else { -1 }
}

/// Registers a no-argument exit handler supplied as an `unsafe` function, such
/// as the dynamic linker's `rtld_fini`, exactly like [`atexit`].
#[cfg(feature = "crt")]
pub(crate) fn atexit_unchecked(function: unsafe extern "C" fn()) -> c_int {
    let mut table = ATEXIT.lock();
    let handler = ExitHandler {
        func: function as usize,
        arg: null_mut(),
        dso: 0,
        kind: HANDLER_KIND_PLAIN,
    };
    if table.push(handler) { 0 } else { -1 }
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
    dso_handle: *mut c_void,
) -> c_int {
    let Some(f) = func else {
        abort_null_handler();
    };
    let mut table = ATEXIT.lock();
    let handler = ExitHandler {
        func: f as usize,
        arg,
        dso: dso_handle.expose_provenance(),
        kind: HANDLER_KIND_CXA,
    };
    if table.push(handler) { 0 } else { -1 }
}

/// Runs and removes, newest first, every `__cxa_atexit` handler registered with
/// a `dso_handle` inside `[base, base + len)` (the mapping of an object being
/// unloaded). Each handler is taken out of the table before it runs, so a
/// concurrent `exit` never runs it a second time.
///
/// # Safety
///
/// The registered callbacks must still be mapped and valid to call.
pub(crate) unsafe fn cxa_finalize_range(base: usize, len: usize) {
    let end = base.saturating_add(len);
    loop {
        let entry = ATEXIT
            .lock()
            .take_last_where(|h| h.dso != 0 && h.dso >= base && h.dso < end);
        let Some(handler) = entry else {
            break;
        };
        // SAFETY: only `HANDLER_KIND_CXA` entries carry a non-zero `dso`.
        let f: unsafe extern "C" fn(*mut c_void) = unsafe { core::mem::transmute(handler.func) };
        // SAFETY: callback contract guaranteed by the registrant.
        unsafe { f(handler.arg) };
    }
}

/// Runs destructors registered for `dso` (`__cxa_finalize`).
///
/// A non-null `dso` runs and removes only the `__cxa_atexit` handlers registered
/// with that `dso_handle`, newest first, then drops the `__register_atfork`
/// handlers of that object. A null `dso` drains the whole table
/// (glibc semantics for `exit`).
///
/// # Safety
///
/// Registered callbacks must remain valid for the duration of this call.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __cxa_finalize(dso: *mut c_void) {
    if !dso.is_null() {
        let key = dso.expose_provenance();
        loop {
            let entry = ATEXIT
                .lock()
                .take_last_where(|h| h.kind == HANDLER_KIND_CXA && h.dso == key);
            let Some(handler) = entry else {
                break;
            };
            // SAFETY: registered via `__cxa_atexit` with matching `arg`.
            let f: unsafe extern "C" fn(*mut c_void) =
                unsafe { core::mem::transmute(handler.func) };
            // SAFETY: callback contract guaranteed by the registrant.
            unsafe { f(handler.arg) };
        }
        crate::pthread::unregister_atfork(key);
        return;
    }
    loop {
        let entry = ATEXIT.lock().pop();
        let Some(handler) = entry else {
            break;
        };
        match handler.kind {
            HANDLER_KIND_CXA | HANDLER_KIND_ON_EXIT => {
                // __cxa_finalize drains __cxa_atexit and on_exit handlers;
                // for on_exit, pass 0 as the status (consistent with glibc behaviour
                // when the handler is called outside a live `exit` path).
                // SAFETY: registered via `__cxa_atexit` / `on_exit` with matching `arg`.
                let f: unsafe extern "C" fn(*mut c_void) =
                    unsafe { core::mem::transmute(handler.func) };
                // SAFETY: callback contract guaranteed by registrant.
                unsafe { f(handler.arg) };
            }
            _ => {
                // SAFETY: registered via `atexit` with `extern "C" fn()`.
                let f: extern "C" fn() = unsafe { core::mem::transmute(handler.func) };
                f();
            }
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
    lock_exit();
    // Thread-local destructors of the exiting thread run before `atexit` handlers.
    crate::pthread::run_current_thread_tls_dtors();
    // Handlers registered by a running handler are popped on the next pass (LIFO).
    loop {
        let entry = next_exit_handler(&ATEXIT);
        let Some(handler) = entry else {
            break;
        };
        match handler.kind {
            HANDLER_KIND_CXA => {
                // SAFETY: registered via `__cxa_atexit` with matching `arg`.
                let f: unsafe extern "C" fn(*mut c_void) =
                    unsafe { core::mem::transmute(handler.func) };
                // SAFETY: callback contract guaranteed by registrant.
                unsafe { f(handler.arg) };
            }
            HANDLER_KIND_ON_EXIT => {
                // SAFETY: registered via `on_exit` with matching `arg`.
                let f: unsafe extern "C" fn(c_int, *mut c_void) =
                    unsafe { core::mem::transmute(handler.func) };
                // SAFETY: callback contract guaranteed by registrant; `status` is valid.
                unsafe { f(status, handler.arg) };
            }
            _ => {
                // SAFETY: registered via `atexit` with `extern "C" fn()`.
                let f: extern "C" fn() = unsafe { core::mem::transmute(handler.func) };
                f();
            }
        }
    }
    // `.fini_array` and `_fini` already ran as the startup-registered handler,
    // before streams are flushed, as in glibc.
    crate::stdio::flush_all_streams();
    _exit(status);
}

/// Immediately terminates the process without running `atexit` handlers (`_Exit`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[allow(non_snake_case)]
pub extern "C" fn _Exit(status: c_int) -> ! {
    _exit(status)
}

/// Raises `SIGABRT` and guarantees the process terminates abnormally.
///
/// As in glibc: if a handler returns, or the signal is blocked or ignored, all
/// signals are blocked, the default disposition is installed with a full mask,
/// `SIGABRT` is raised again and then unblocked alone, so it is delivered with
/// the default action. An architecture trap and `_exit(127)` follow in case
/// the signal still could not end the process.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn abort() -> ! {
    let _ = raise(SIGABRT);

    let mut all = sigset_t::default();
    let mut act = crate::types::sigaction {
        sa_handler: crate::signal::SIG_DFL,
        sa_mask: sigset_t::default(),
        sa_flags: 0,
        sa_restorer: None,
    };
    let mut abrt = sigset_t::default();
    // SAFETY: every set and action is a local, valid object.
    unsafe {
        let _ = sigfillset(&mut all);
        let _ = sigprocmask(SIG_BLOCK, &all, null_mut());
        let _ = sigfillset(&mut act.sa_mask);
        let _ = crate::signal::sigaction(SIGABRT, &act, null_mut());
    }
    let _ = raise(SIGABRT);
    // SAFETY: as above.
    unsafe {
        let _ = crate::signal::sigaddset(&mut abrt, SIGABRT);
        let _ = sigprocmask(crate::signal::SIG_UNBLOCK, &abrt, null_mut());
    }
    abort_instruction();
    let _ = raise(SIGKILL);
    _exit(127);
}

/// glibc's `ABORT_INSTRUCTION`: a trapping instruction that ends the process
/// even when `SIGABRT` cannot.
#[inline(always)]
pub(crate) fn abort_instruction() {
    // SAFETY: the instruction only raises a synchronous fault in this thread.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("hlt", options(nomem, nostack));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("brk #1000", options(nomem, nostack));
    }
}

/// Registers `function` to be called by [`quick_exit`] (C11 §7.22.4.3).
///
/// Does **not** share the `atexit` handler list; `quick_exit` calls only handlers
/// registered here.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn at_quick_exit(function: Option<extern "C" fn()>) -> c_int {
    let Some(f) = function else {
        abort_null_handler();
    };
    let mut table = QUICK_EXIT_TABLE.lock();
    let handler = QuickExitHandler {
        func: f as usize,
        arg: null_mut(),
        kind: QE_KIND_PLAIN,
    };
    if table.push(handler) { 0 } else { -1 }
}

/// C++ DSO variant of [`at_quick_exit`] (`__cxa_at_quick_exit`).
///
/// # Safety
///
/// `func` must be valid for calling with `arg` at process quick-exit.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __cxa_at_quick_exit(
    func: Option<unsafe extern "C" fn(*mut c_void)>,
    arg: *mut c_void,
    _dso_handle: *mut c_void,
) -> c_int {
    let Some(f) = func else {
        abort_null_handler();
    };
    let mut table = QUICK_EXIT_TABLE.lock();
    let handler = QuickExitHandler {
        func: f as usize,
        arg,
        kind: QE_KIND_CXA,
    };
    if table.push(handler) { 0 } else { -1 }
}

/// Calls `at_quick_exit` handlers in LIFO order, then immediately terminates the process
/// without running `atexit` handlers or flushing stdio (C11 §7.22.4.7).
///
/// # Safety
///
/// Terminates the current process.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn quick_exit(status: c_int) -> ! {
    lock_exit();
    loop {
        let entry = next_exit_handler(&QUICK_EXIT_TABLE);
        let Some(handler) = entry else {
            break;
        };
        match handler.kind {
            QE_KIND_CXA => {
                // SAFETY: `handler.func` was registered as `unsafe extern "C" fn(*mut c_void)` via
                // `__cxa_at_quick_exit`; reinterpreting the stored pointer to that type is valid.
                let f: unsafe extern "C" fn(*mut c_void) =
                    unsafe { core::mem::transmute(handler.func) };
                // SAFETY: `handler.arg` is the matching argument supplied at registration time.
                unsafe { f(handler.arg) };
            }
            _ => {
                // SAFETY: `handler.func` was registered as `extern "C" fn()` via `at_quick_exit`.
                let f: extern "C" fn() = unsafe { core::mem::transmute(handler.func) };
                f();
            }
        }
    }
    _exit(status);
}

/// Registers `function` to be called with `(status, arg)` when the process terminates
/// via [`exit`] (glibc/BSD extension, `on_exit(3)`).
///
/// # Safety
///
/// `func` must be valid for calling with the exit status and `arg` at process exit.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn on_exit(
    func: Option<unsafe extern "C" fn(c_int, *mut c_void)>,
    arg: *mut c_void,
) -> c_int {
    let Some(f) = func else {
        abort_null_handler();
    };
    let mut table = ATEXIT.lock();
    let handler = ExitHandler {
        func: f as usize,
        arg,
        dso: 0,
        kind: HANDLER_KIND_ON_EXIT,
    };
    if table.push(handler) { 0 } else { -1 }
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
    // Serialize with `setenv`/`unsetenv` so we never walk an array mid-free.
    // Mask signals while holding `ENV_LOCK` so an async signal handler cannot
    // re-enter getenv/setenv and self-deadlock (POSIX AS-safety expectation).
    // The returned pointer remains process-global (POSIX); callers must not race
    // a later `setenv` that replaces that entry.
    let old_mask = block_all_signals();
    let found = {
        let _guard = ENV_LOCK.lock();
        // SAFETY: `environ` is maintained as a NULL-terminated array of NUL-terminated strings.
        let env = unsafe { environ };
        if env.is_null() {
            None
        } else {
            let mut i = 0;
            let mut hit = None;
            loop {
                // SAFETY: `environ` is NULL-terminated.
                let entry = unsafe { *env.add(i) };
                if entry.is_null() {
                    break;
                }
                // SAFETY: each entry in `environ` is NUL-terminated.
                let entry_bytes = unsafe { CStr::from_ptr(entry) }.to_bytes();
                if entry_bytes.len() > needle.len()
                    && entry_bytes[needle.len()] == b'='
                    && &entry_bytes[..needle.len()] == needle
                {
                    // SAFETY: `needle.len() + 1 <= entry_bytes.len()`, inside the NUL-terminated entry.
                    hit = Some(unsafe { entry.add(needle.len() + 1) });
                    break;
                }
                i += 1;
            }
            hit
        }
    };
    restore_signals(&old_mask);
    found.unwrap_or(null_mut())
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

    let old_mask = block_all_signals();
    let rc = {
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
            0
        } else {
            let total = nbytes.len() + 1 + vbytes.len() + 1;
            let new_str = malloc(total).cast::<u8>();
            if new_str.is_null() {
                set_errno(ENOMEM);
                -1
            } else {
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
                    -1
                } else {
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
            }
        }
    };
    // Invalidate the tzset cache whenever TZ or TZDIR is successfully written.
    if rc == 0 && is_tz_key(nbytes) {
        bump_tz_gen();
    }
    restore_signals(&old_mask);
    rc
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
    let old_mask = block_all_signals();
    let rc = {
        let mut mgr = ENV_LOCK.lock();
        // SAFETY: holding `ENV_LOCK`.
        let count = unsafe { EnvManager::env_count() };
        if count == 0 {
            0
        // SAFETY: holding `ENV_LOCK`.
        } else if !unsafe { mgr.ensure_writable_array(count + 1) } {
            set_errno(ENOMEM);
            -1
        } else {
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
    };
    // Invalidate the tzset cache whenever TZ or TZDIR is successfully removed.
    if rc == 0 && is_tz_key(nbytes) {
        bump_tz_gen();
    }
    restore_signals(&old_mask);
    rc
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

    let old_mask = block_all_signals();
    let rc = {
        let mut mgr = ENV_LOCK.lock();
        // SAFETY: holding `ENV_LOCK`.
        let count = unsafe { EnvManager::env_count() };
        // SAFETY: holding `ENV_LOCK`.
        if !unsafe { mgr.ensure_writable_array(count + 2) } {
            set_errno(ENOMEM);
            -1
        } else {
            // SAFETY: holding `ENV_LOCK`.
            let env = unsafe { environ };
            let mut done = false;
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
                    done = true;
                    break;
                }
            }
            if !done {
                // SAFETY: `ensure_writable_array(count + 2)` reserved room.
                unsafe {
                    *env.add(count) = string;
                    *env.add(count + 1) = null_mut();
                }
            }
            0
        }
    };
    // Invalidate the tzset cache whenever TZ or TZDIR is successfully written
    // via putenv.
    if rc == 0 && is_tz_key(key) {
        bump_tz_gen();
    }
    restore_signals(&old_mask);
    rc
}

/// Clears all entries from the environment (`environ = NULL`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn clearenv() -> c_int {
    let old_mask = block_all_signals();
    {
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
    }
    // Any TZ/TZDIR that may have existed is gone: invalidate tzset cache.
    bump_tz_gen();
    restore_signals(&old_mask);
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

/// Absolute value of `intmax_t` as `uintmax_t` (`uimaxabs`, glibc 2.42).
///
/// Unlike `imaxabs`, the result is exact for `INTMAX_MIN`, whose magnitude
/// is `INTMAX_MAX + 1` and is representable only as an unsigned value.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn uimaxabs(j: intmax_t) -> u64 {
    j.unsigned_abs()
}

/// `intmax_t` quotient and remainder (`imaxdiv`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn imaxdiv(numer: intmax_t, denom: intmax_t) -> imaxdiv_t {
    imaxdiv_t {
        quot: numer / denom,
        rem: numer % denom,
    }
}

/// Unsigned absolute value of `int` (`uabs` — GNU extension).
///
/// Returns the absolute value of `j` as an `unsigned int`, avoiding overflow for
/// `INT_MIN` (which cannot be represented as a positive signed `int`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn uabs(j: c_int) -> core::ffi::c_uint {
    j.unsigned_abs()
}

/// Unsigned absolute value of `long` (`ulabs` — GNU extension).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ulabs(j: c_long) -> core::ffi::c_ulong {
    j.unsigned_abs()
}

/// Unsigned absolute value of `long long` (`ullabs` — GNU extension).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ullabs(j: c_longlong) -> core::ffi::c_ulonglong {
    j.unsigned_abs()
}

/// Unsigned absolute value of `intmax_t` (`umaxabs` — GNU extension).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn umaxabs(j: intmax_t) -> crate::types::uintmax_t {
    j.unsigned_abs()
}

// ─── BSD aliases: strtoq / strtouq ──────────────────────────────────────────

/// BSD/glibc alias for `strtoll` (`strtoq(3)`).
///
/// # Safety
///
/// `nptr` must be null or a NUL-terminated string; `endptr` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtoq(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> c_longlong {
    // SAFETY: same contract as strtoll.
    unsafe { strtol::strtoll(nptr, endptr, base) }
}

/// BSD/glibc alias for `strtoull` (`strtouq(3)`).
///
/// # Safety
///
/// `nptr` must be null or a NUL-terminated string; `endptr` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtouq(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> core::ffi::c_ulonglong {
    // SAFETY: same contract as strtoull.
    unsafe { strtol::strtoull(nptr, endptr, base) }
}

// ─── C23 strfromX ────────────────────────────────────────────────────────────

/// Formats `fp` (double) into `s` using the printf `format` string (`strfromd`).
///
/// Returns the number of characters that would have been written (C23 §7.24.1.1).
///
/// # Safety
///
/// `s` must be writable for `n` bytes (or null if `n == 0`); `format` must be a
/// NUL-terminated string containing at most one `%` conversion specifier for `double`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strfromd(
    s: *mut c_char,
    n: size_t,
    format: *const c_char,
    fp: c_double,
) -> c_int {
    // SAFETY: forwarded; caller meets buffer/format contract.
    unsafe { strfrom_impl(s, n, format, fp) }
}

/// Formats `fp` (float) into `s` (`strfromf`).
///
/// # Safety
///
/// `s` must be writable for `n` bytes (or null if `n == 0`); `format` must be a
/// NUL-terminated string containing at most one `%` conversion specifier for `float`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strfromf(
    s: *mut c_char,
    n: size_t,
    format: *const c_char,
    fp: f32,
) -> c_int {
    // Promote float → double for formatting (matches glibc behaviour).
    // SAFETY: forwarded; caller meets buffer/format contract.
    unsafe { strfrom_impl(s, n, format, fp as c_double) }
}

/// `strfromf32` (TS 18661-3 / C23): same as [`strfromf`] for binary32.
///
/// # Safety
///
/// See [`strfromf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strfromf32(
    s: *mut c_char,
    n: size_t,
    format: *const c_char,
    fp: f32,
) -> c_int {
    // SAFETY: forwarded with the caller's contract.
    unsafe { strfromf(s, n, format, fp) }
}

/// `strfromf64` / `strfromf32x` (TS 18661-3 / C23): same as [`strfromd`] for binary64.
///
/// # Safety
///
/// See [`strfromd`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strfromf64(
    s: *mut c_char,
    n: size_t,
    format: *const c_char,
    fp: c_double,
) -> c_int {
    // SAFETY: forwarded with the caller's contract.
    unsafe { strfromd(s, n, format, fp) }
}

/// `strfromf32x` (TS 18661-3 / C23): same as [`strfromd`].
///
/// # Safety
///
/// See [`strfromd`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strfromf32x(
    s: *mut c_char,
    n: size_t,
    format: *const c_char,
    fp: c_double,
) -> c_int {
    // SAFETY: forwarded with the caller's contract.
    unsafe { strfromd(s, n, format, fp) }
}

/// Shared implementation: formats `fp` (double) using `format` into `s[0..n]` (`strfromX`).
///
/// Returns the untruncated byte count (like `snprintf`).  NUL-terminates `s` when `n > 0`.
///
/// # Safety
///
/// `s` must be writable for `n` bytes when `n > 0` (may be null when `n == 0`).
/// `format` must be a valid NUL-terminated C string.
unsafe fn strfrom_impl(s: *mut c_char, n: size_t, format: *const c_char, fp: c_double) -> c_int {
    use purelibc_core::ldbl::LongDouble;
    use purelibc_core::printf::{ErrnoMsgVisitor, LenMod, PrintArgs, PrintSink, printf_core};

    // --- Sink: writes directly into the caller's buffer, counts all bytes -----
    struct BufSink {
        dst: *mut u8,
        cap: usize,   // writable capacity (n - 1 for NUL slot)
        pos: usize,   // current write position
        total: usize, // total bytes that would be written
    }
    impl PrintSink for BufSink {
        fn numeric(&self) -> purelibc_core::strtod::NumFormat<'static> {
            purelibc_arch::numfmt::current_numeric_format()
        }

        fn write_bytes(&mut self, bytes: &[u8]) {
            let write = bytes.len().min(self.cap.saturating_sub(self.pos));
            if write > 0 && !self.dst.is_null() {
                // SAFETY: `dst + pos` is within `dst[0..cap]` per construction.
                unsafe {
                    core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.dst.add(self.pos), write);
                }
                self.pos += write;
            }
            self.total += bytes.len();
        }
        fn written(&self) -> usize {
            self.total
        }
    }

    // --- Args: yields `fp` for `%f`/`%g`/`%e`/`%a` (double, not long double) --
    struct FpArgs(f64);
    impl PrintArgs for FpArgs {
        fn next_cint(&mut self) -> c_int {
            0
        }
        fn next_i64(&mut self, _: LenMod) -> i64 {
            0
        }
        fn next_u64(&mut self, _: LenMod) -> u64 {
            0
        }
        fn next_ptr_addr(&mut self) -> usize {
            0
        }
        fn next_f64(&mut self) -> f64 {
            self.0
        }
        // `next_ldbl` is only called for `%Lf`; strfromd doesn't use that, but
        // we must implement it.  Convert via bit-pattern (f64 as IEEE binary64).
        fn next_ldbl(&mut self) -> LongDouble {
            LongDouble::zero(false) // placeholder; never reached for valid strfrom formats
        }
        fn with_next_cstr(&mut self, _: Option<usize>, f: &mut dyn FnMut(&[u8])) {
            f(b"");
        }
        fn write_count(&mut self, _: LenMod, _: usize) {}
    }

    // Decide format bytes.
    let fmt_bytes: &[u8] = if format.is_null() {
        b"%g"
    } else {
        // SAFETY: caller guarantees `format` is NUL-terminated.
        unsafe { core::ffi::CStr::from_ptr(format) }.to_bytes()
    };

    // Build sink: cap = n-1 so we always have room for the NUL terminator.
    let write_cap = if n > 0 { n - 1 } else { 0 };
    let dst_ptr: *mut u8 = if !s.is_null() && n > 0 {
        s.cast::<u8>()
    } else {
        core::ptr::null_mut()
    };
    let mut sink = BufSink {
        dst: dst_ptr,
        cap: write_cap,
        pos: 0,
        total: 0,
    };
    let mut args = FpArgs(fp);

    // ErrnoMsgVisitor: strfromX does not support `%m`; supply a no-op closure.
    let noop: ErrnoMsgVisitor<'_> = &mut |_| {};
    let _ = printf_core(&mut sink, fmt_bytes, &mut args, noop);

    // NUL-terminate.
    if !s.is_null() && n > 0 {
        let nul_pos = sink.pos.min(write_cap);
        // SAFETY: `nul_pos < n` ≤ caller's writable buffer.
        unsafe { *s.add(nul_pos) = 0 };
    }
    sink.total as c_int
}

// Note: `strfroml` / `strfromf128` / `strfromf64x` live in `purelibc-arch`
// (binary128 on aarch64; x86_64 wires them through the long-double path).

// ─── arc4random family (OpenBSD / glibc 2.36+) ──────────────────────────────
//
// Per-thread userspace buffer refilled with `getrandom(2)`. A global lock plus
// a syscall per word made `tst-arc4random-thread` (millions of concurrent draws)
// time out under the suite limit.

const ARC4_BUF_LEN: usize = 256;

struct Arc4State {
    buf: [u8; ARC4_BUF_LEN],
    off: usize,
    /// `getpid` when the buffer was last filled; mismatch forces a refill after fork.
    pid: i32,
}

impl Arc4State {
    const fn exhausted() -> Self {
        Self {
            buf: [0; ARC4_BUF_LEN],
            off: ARC4_BUF_LEN,
            pid: 0,
        }
    }

    fn refill(&mut self) {
        // CSPRNG: never serve a partially filled / zero-padded buffer.
        crate::sys::random::fill_exact_or_abort(&mut self.buf);
        self.off = 0;
        self.pid = crate::unistd::getpid();
    }

    fn draw(&mut self, out: &mut [u8]) {
        let mut done = 0usize;
        while done < out.len() {
            if self.off >= ARC4_BUF_LEN || self.pid != crate::unistd::getpid() {
                self.refill();
            }
            let n = (out.len() - done).min(ARC4_BUF_LEN - self.off);
            out[done..done + n].copy_from_slice(&self.buf[self.off..self.off + n]);
            self.off += n;
            done += n;
        }
    }
}

static ARC4_KEY: AtomicI32 = AtomicI32::new(-1);
static ARC4_KEY_INIT: SpinLock<()> = SpinLock::new(());

fn arc4_key() -> Option<purelibc_core::pthread::pthread_key_t> {
    let existing = ARC4_KEY.load(AtomicOrd::Acquire);
    if existing >= 0 {
        return Some(existing as purelibc_core::pthread::pthread_key_t);
    }
    let _g = ARC4_KEY_INIT.lock();
    let existing = ARC4_KEY.load(AtomicOrd::Acquire);
    if existing >= 0 {
        return Some(existing as purelibc_core::pthread::pthread_key_t);
    }
    let mut key: purelibc_core::pthread::pthread_key_t = 0;
    // SAFETY: key slot is writable; destructor frees the heap `Arc4State`.
    let rc = unsafe { crate::pthread::pthread_key_create(&raw mut key, Some(arc4_key_dtor)) };
    if rc != 0 {
        return None;
    }
    ARC4_KEY.store(key as i32, AtomicOrd::Release);
    Some(key)
}

/// # Safety
///
/// `ptr` is the value stored by [`arc4_state`] (a `Box`-equivalent heap block).
unsafe extern "C" fn arc4_key_dtor(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: allocated by `arc4_state` with matching layout.
    unsafe {
        core::ptr::drop_in_place(ptr.cast::<Arc4State>());
        free(ptr);
    }
}

fn arc4_state() -> Option<&'static mut Arc4State> {
    let key = arc4_key()?;
    let existing = crate::pthread::pthread_getspecific(key);
    if !existing.is_null() {
        // SAFETY: live heap state for this thread under `key`.
        return Some(unsafe { &mut *existing.cast::<Arc4State>() });
    }
    let mem = malloc(core::mem::size_of::<Arc4State>()).cast::<Arc4State>();
    if mem.is_null() {
        return None;
    }
    // SAFETY: freshly allocated, uninit memory for `Arc4State`.
    unsafe { core::ptr::write(mem, Arc4State::exhausted()) };
    if crate::pthread::pthread_setspecific(key, mem.cast()) != 0 {
        // SAFETY: `mem` was allocated above and not yet published to TLS.
        unsafe { free(mem.cast()) };
        return None;
    }
    // SAFETY: just installed as this thread's key value.
    Some(unsafe { &mut *mem })
}

fn arc4_draw(out: &mut [u8]) {
    if out.is_empty() {
        return;
    }
    if let Some(st) = arc4_state() {
        st.draw(out);
        return;
    }
    // Fallback without TLS: still fail-closed (never zero-fill).
    crate::sys::random::fill_exact_or_abort(out);
}

/// Returns a cryptographically random 32-bit unsigned integer (`arc4random(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn arc4random() -> u32 {
    let mut val = [0u8; 4];
    arc4_draw(&mut val);
    u32::from_ne_bytes(val)
}

/// Fills `buf` with `nbytes` of cryptographically random data (`arc4random_buf(3)`).
///
/// # Safety
///
/// `buf` must be writable for `nbytes` bytes, or null/zero-length.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn arc4random_buf(buf: *mut core::ffi::c_void, nbytes: size_t) {
    if buf.is_null() || nbytes == 0 {
        return;
    }
    // SAFETY: caller guarantees `buf` is writable for `nbytes`.
    let out = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), nbytes) };
    arc4_draw(out);
}

/// Returns a uniformly random value in `[0, upper_bound)` (`arc4random_uniform(3)`).
///
/// If `upper_bound` is 0, returns 0.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn arc4random_uniform(upper_bound: u32) -> u32 {
    if upper_bound < 2 {
        return 0;
    }
    // Compute minimum value that avoids modulo bias:
    //   min = (2^32 - upper_bound) % upper_bound
    let min = u32::MAX.wrapping_sub(upper_bound).wrapping_add(1) % upper_bound;
    loop {
        let r = arc4random();
        if r >= min {
            return r % upper_bound;
        }
    }
}

// ─── memalignment ────────────────────────────────────────────────────────────

/// Returns the alignment of the allocation at `ptr` (`memalignment(3)` — glibc 2.40+).
///
/// Returns the largest power-of-2 alignment guaranteed for `ptr`.  For a null pointer,
/// or one not from `malloc`/`aligned_alloc`, the alignment of a `uintptr_t` is returned.
///
/// # Safety
///
/// `ptr` must be null, or a valid pointer with known alignment.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memalignment(ptr: *const core::ffi::c_void) -> size_t {
    if ptr.is_null() {
        // glibc: memalignment(NULL) == 0
        return 0;
    }
    let addr = ptr as usize;
    if addr == 0 {
        return 0;
    }
    // Largest power of 2 that divides the address.
    let trailing = addr.trailing_zeros() as usize;
    1usize << trailing.min(usize::BITS as usize - 1)
}

fn fill_temp_suffix(buf: &mut [u8], attempt: u64) -> bool {
    const ALPHA: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rnd = [0u8; 6];
    if !crate::sys::random::fill_exact(&mut rnd) {
        // Fail closed: do not derive a predictable suffix from `attempt` alone.
        return false;
    }
    let mut state = attempt.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for (slot, &r) in buf.iter_mut().zip(rnd.iter()) {
        state = state.wrapping_add(u64::from(r));
        *slot = ALPHA[(state % 62) as usize];
        state = state.rotate_left(11) ^ 0x5555_5555;
    }
    true
}

/// Generates a unique temporary filename in place from `template` (`mktemp(3)`).
///
/// # Safety
///
/// `template` must be null or point to a mutable NUL-terminated string ending in 6 `'X'` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mktemp(template: *mut c_char) -> *mut c_char {
    // Predictable path guessing is unsafe under AT_SECURE / setuid.
    if crate::secure::is_secure_execution() {
        if !template.is_null() {
            // SAFETY: `template` is null or mutable NUL-terminated per caller contract.
            if let Some(bytes) = (unsafe { cstr_mut(template) })
                && !bytes.is_empty()
            {
                bytes[0] = 0;
            }
        }
        set_errno(EPERM);
        return template;
    }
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
        if !fill_temp_suffix(suffix, attempt) {
            bytes[0] = 0;
            set_errno(EAGAIN);
            return template;
        }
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
        if !fill_temp_suffix(suffix, attempt) {
            set_errno(EAGAIN);
            return -1;
        }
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
        if !fill_temp_suffix(suffix, attempt) {
            set_errno(EAGAIN);
            return null_mut();
        }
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

/// Buffer size for a canonical path including its NUL (`PATH_MAX`).
const PATH_MAX_LEN: usize = 4096;
/// Longest single path component accepted (`NAME_MAX`).
const NAME_MAX_LEN: usize = 255;
/// Symlinks followed while resolving one path before `ELOOP` (glibc `MAXSYMLINKS`).
const MAX_SYMLINKS: usize = 40;
/// `st_mode` file-type mask and the values compared against it (Linux).
const S_IFMT_BITS: u32 = 0o170_000;
const S_IFDIR_BITS: u32 = 0o040_000;
const S_IFLNK_BITS: u32 = 0o120_000;

/// `lstat(2)` the NUL-terminated `path`, returning its file-type-and-permission
/// `st_mode`, or the failing `errno`.
///
/// # Safety
///
/// `path` must be a valid NUL-terminated C string.
unsafe fn lstat_mode(path: *const c_char) -> Result<u32, c_int> {
    // SAFETY: `stat` is plain old data; it is fully overwritten by `lstat` on success.
    let mut st: crate::sys::stat::stat = unsafe { core::mem::zeroed() };
    // SAFETY: `path` is NUL-terminated and `st` is writable.
    if unsafe { crate::sys::stat::lstat(path, &raw mut st) } < 0 {
        return Err(crate::errno::get_errno());
    }
    Ok(st.st_mode as u32)
}

/// Canonicalizes `path` into `out` with glibc `realpath(3)` semantics.
///
/// Resolution is component by component against the directory reached so far.
/// Symlinks are followed (relative targets resolve from the current directory),
/// `.` is dropped, and `..` removes the last resolved component. Every component
/// must exist, including the last one; a path ending in `/` must name a directory.
///
/// Returns `(len, status)`. `out[..len]` always holds the path resolved up to the
/// point of failure, NUL-terminated, because glibc also reports that partial name
/// through the caller's buffer on error.
///
/// # Safety
///
/// The `unsafe` is for the `getcwd`, `lstat`, and `readlink` calls; each receives a
/// NUL-terminated buffer owned by this function.
unsafe fn canonicalize_into(
    path: &[u8],
    out: &mut [u8; PATH_MAX_LEN],
) -> (usize, Result<(), c_int>) {
    if path.is_empty() {
        out[0] = 0;
        return (0, Err(ENOENT));
    }
    if path.len() >= PATH_MAX_LEN {
        out[0] = 0;
        return (0, Err(ENAMETOOLONG));
    }
    // The unresolved remainder lives in `work[start..]`. Symlink targets are
    // spliced in front of it, so the buffer is filled from the back.
    let mut work = [0u8; 2 * PATH_MAX_LEN];
    let end = work.len();
    let mut start = end - path.len();
    work[start..].copy_from_slice(path);
    let trailing_slash = path[path.len() - 1] == b'/';

    let mut len = if path[0] == b'/' {
        out[0] = b'/';
        1
    } else {
        // SAFETY: `out` is writable for `PATH_MAX_LEN` bytes.
        let p = unsafe { crate::unistd::getcwd(out.as_mut_ptr().cast(), PATH_MAX_LEN) };
        if p.is_null() {
            out[0] = 0;
            return (0, Err(crate::errno::get_errno()));
        }
        out.iter().position(|&b| b == 0).unwrap_or(0)
    };
    out[len] = 0;

    let mut links = 0usize;
    loop {
        while start < end && work[start] == b'/' {
            start += 1;
        }
        if start == end {
            break;
        }
        let name_start = start;
        while start < end && work[start] != b'/' {
            start += 1;
        }
        let name_len = start - name_start;
        if name_len > NAME_MAX_LEN {
            return (len, Err(ENAMETOOLONG));
        }
        let mut name = [0u8; NAME_MAX_LEN];
        name[..name_len].copy_from_slice(&work[name_start..start]);
        let name = &name[..name_len];
        let has_more = work[start..end].iter().any(|&b| b != b'/');
        let is_last = !has_more;

        if name == b"." {
            continue;
        }
        if name == b".." {
            let mut i = len - 1;
            while i > 0 && out[i] != b'/' {
                i -= 1;
            }
            len = if i == 0 { 1 } else { i };
            out[len] = 0;
            continue;
        }

        // Append "/" (unless at root) and the component, keeping `out` NUL-terminated.
        let base = len;
        if len > 1 {
            out[len] = b'/';
            len += 1;
        }
        if len + name_len >= PATH_MAX_LEN {
            return (base, Err(ENAMETOOLONG));
        }
        out[len..len + name_len].copy_from_slice(name);
        len += name_len;
        out[len] = 0;

        let must_be_dir = is_last && trailing_slash;
        // SAFETY: `out[..=len]` is NUL-terminated.
        let mode = match unsafe { lstat_mode(out.as_ptr().cast()) } {
            Ok(mode) => mode,
            Err(e) => return (len, Err(e)),
        };
        let kind = mode & S_IFMT_BITS;
        if kind == S_IFLNK_BITS {
            links += 1;
            if links > MAX_SYMLINKS {
                return (len, Err(ELOOP));
            }
            let mut target = [0u8; PATH_MAX_LEN];
            // SAFETY: `out` is NUL-terminated; `target` is writable for `PATH_MAX_LEN - 1`.
            let n = unsafe {
                crate::unistd::readlink(
                    out.as_ptr().cast(),
                    target.as_mut_ptr().cast(),
                    PATH_MAX_LEN - 1,
                )
            };
            if n < 0 {
                return (len, Err(crate::errno::get_errno()));
            }
            let n = n as usize;
            if n >= PATH_MAX_LEN - 1 {
                return (len, Err(ENAMETOOLONG));
            }
            // Drop the link itself; an absolute target restarts from root.
            len = base;
            out[len] = 0;
            if target[0] == b'/' {
                len = 1;
                out[0] = b'/';
                out[1] = 0;
            }
            // Splice the target, with a separator when more of the path follows.
            let sep = usize::from(has_more);
            let pre = n + sep;
            if pre > start {
                return (len, Err(ENAMETOOLONG));
            }
            start -= pre;
            work[start..start + n].copy_from_slice(&target[..n]);
            if sep == 1 {
                work[start + n] = b'/';
            }
            continue;
        }
        if (must_be_dir || !is_last) && kind != S_IFDIR_BITS {
            return (len, Err(ENOTDIR));
        }
    }
    (len, Ok(()))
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
    // Harness-only: static-pie children started via `ld.so` are re-exec'd so
    // `/proc/self/exe` is the program. Spawn-wrap sets `PURELIBC_SELF_EXE` to
    // the ld.so path. Gated by `harness-hooks` and `secure_getenv` (ignored /
    // scrubbed under AT_SECURE).
    #[cfg(feature = "harness-hooks")]
    if raw_bytes == b"/proc/self/exe" {
        // SAFETY: literal key; `secure_getenv` returns null under secure exec.
        let override_ptr = unsafe { crate::secure::secure_getenv(c"PURELIBC_SELF_EXE".as_ptr()) };
        if !override_ptr.is_null() {
            // SAFETY: environ values are NUL-terminated.
            let fake = unsafe { CStr::from_ptr(override_ptr) }.to_bytes();
            let out_len = fake.len();
            if out_len + 1 > PATH_MAX_LEN {
                set_errno(ENAMETOOLONG);
                return null_mut();
            }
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
            unsafe {
                memcpy(dst.cast(), fake.as_ptr().cast(), out_len);
                *dst.add(out_len) = 0;
            }
            return dst;
        }
    }
    let mut tmp = [0u8; PATH_MAX_LEN];
    // SAFETY: `raw_bytes` is the caller's path (without its NUL) and `tmp` is writable
    // for `PATH_MAX_LEN` bytes.
    let (out_len, status) = unsafe { canonicalize_into(raw_bytes, &mut tmp) };
    if let Err(e) = status {
        // glibc also leaves the partially resolved name in the caller's buffer.
        if !resolved_path.is_null() {
            // SAFETY: `resolved_path` is writable for `PATH_MAX` bytes (caller contract);
            // `tmp[..=out_len]` is NUL-terminated and within `PATH_MAX_LEN`.
            unsafe { memcpy(resolved_path.cast(), tmp.as_ptr().cast(), out_len + 1) };
        }
        set_errno(e);
        return null_mut();
    }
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

/// `canonicalize_file_name(3)` (GNU): `realpath(name, NULL)`, with the result
/// allocated by `malloc`. The caller frees it.
///
/// # Safety
///
/// `name` must be null or point to a NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn canonicalize_file_name(name: *const c_char) -> *mut c_char {
    // SAFETY: forwarded caller contract; a null `resolved_path` asks `realpath` to allocate.
    unsafe { realpath(name, null_mut()) }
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
        sigemptyset, sigfillset, sigprocmask,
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
        // Block all signals while installing DFL dispositions so a handler
        // cannot run against locks held by threads that vanished at fork.
        // SAFETY: child-only; stack sets are local.
        unsafe {
            let mut all = sigset_t::default();
            let _ = sigfillset(&mut all);
            let _ = sigprocmask(SIG_SETMASK, &all, null_mut());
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
        // Always `_PATH_BSHELL` (`/bin/sh`); tests-container bind-mounts
        // glibc's shell-container over that path in a mount namespace.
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
/// Serializes writes to the POSIX process-static `l64a` / `ptsname` buffers.
/// Concurrent callers can still race on the returned pointer after unlock — that
/// is inherent to these APIs; the lock only prevents torn buffer updates.
static L64A_PTS_LOCK: SpinLock<()> = SpinLock::new(());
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
    // glibc returns the 32-bit accumulator zero-extended, not sign-extended.
    c_long::from(val)
}

/// Converts signed `long` to base-64 string in a static buffer (`l64a(3)`).
///
/// Not async-signal-safe; not reentrant. Concurrent calls are serialized for
/// the buffer write; the returned pointer remains process-static per POSIX.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn l64a(value: c_long) -> *mut c_char {
    let _guard = L64A_PTS_LOCK.lock();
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
///
/// Not reentrant. Concurrent calls are serialized for the buffer write; prefer
/// [`ptsname_r`] when thread safety matters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ptsname(fd: c_int) -> *mut c_char {
    let _guard = L64A_PTS_LOCK.lock();
    let buf = PTSNAME_BUF.as_ptr().cast::<c_char>();
    // SAFETY: `PTSNAME_BUF` is a static 32-byte writable buffer.
    if unsafe { ptsname_r(fd, buf, 32) } != 0 {
        return null_mut();
    }
    buf
}

/// Fills `loadavg` with up to `nelem` load-average samples (`getloadavg(3)`).
///
/// # Safety
///
/// `loadavg` must be writable for `nelem` `double`s when `nelem > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getloadavg(loadavg: *mut c_double, nelem: c_int) -> c_int {
    if nelem < 0 {
        set_errno(EINVAL);
        return -1;
    }
    if nelem == 0 {
        return 0;
    }
    if loadavg.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    let mut info = core::mem::MaybeUninit::<crate::sys::sysinfo::sysinfo>::uninit();
    // SAFETY: stack `sysinfo`.
    if unsafe { crate::sys::sysinfo::sysinfo(info.as_mut_ptr()) } != 0 {
        return -1;
    }
    // SAFETY: `sysinfo` succeeded.
    let info = unsafe { info.assume_init() };
    let n = (nelem as usize).min(3);
    // Linux `sysinfo.loads[]` are fixed-point with scale 1/65536.
    const SCALE: f64 = 65536.0;
    for (i, &load) in info.loads.iter().take(n).enumerate() {
        // SAFETY: `loadavg` has `nelem >= n` writable doubles.
        unsafe { *loadavg.add(i) = load as f64 / SCALE };
    }
    n as c_int
}

/// Grants access to secondary pseudo-terminal device (`grantpt(3)`).
///
/// POSIX order is `grantpt` then `unlockpt` then open the slave. Opening a
/// still-locked unix98 slave fails with `EIO` on Linux; in that case the
/// kernel's `devpts` allocation already applied the calling uid and mode
/// `0620`, so success is returned after `ptsname_r` validates the master.
/// When the slave is already unlocked, ownership/mode are enforced on an
/// `O_NOFOLLOW` fd (same-inode chown/chmod, no path TOCTOU).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn grantpt(fd: c_int) -> c_int {
    let mut buf = [0 as c_char; 32];
    // SAFETY: `buf` is writable for 32 bytes.
    if unsafe { ptsname_r(fd, buf.as_mut_ptr(), buf.len()) } != 0 {
        return -1;
    }
    // Open the slave once (`O_NOFOLLOW`) and grant via that fd so chown/chmod/
    // recheck all target the same inode (no path TOCTOU between steps).
    // SAFETY: `buf` is the NUL-terminated pts path from `ptsname_r`.
    let slave = unsafe {
        openat_raw(
            AT_FDCWD,
            buf.as_ptr(),
            O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY,
            0,
        )
    };
    if slave < 0 {
        // Locked unix98 slave (normal before `unlockpt`): kernel ownership stands.
        let err = crate::errno::get_errno();
        if err == EIO || err == EACCES || err == EPERM {
            return 0;
        }
        return -1;
    }
    let mut st = crate::types::stat::default();
    // SAFETY: `slave` is open; `st` is writable.
    if unsafe { crate::sys::stat::fstat(slave, &raw mut st) } != 0 {
        // SAFETY: `slave` was opened above.
        let _ = unsafe { crate::unistd::close(slave) };
        return -1;
    }
    // Refuse non-character nodes (path/mount substitution of a regular file).
    if (st.st_mode & crate::sys::stat::S_IFMT) != crate::sys::stat::S_IFCHR {
        // SAFETY: `slave` was opened above.
        let _ = unsafe { crate::unistd::close(slave) };
        set_errno(EINVAL);
        return -1;
    }
    let uid = crate::unistd::getuid();
    // POSIX: change ownership to the real uid when needed. Linux `devpts`
    // usually already did this; still fail closed if we cannot make it so.
    if st.st_uid != uid {
        // SAFETY: `slave` is the pts fd opened above.
        if crate::unistd::fchown(slave, uid, st.st_gid as _) != 0 {
            // SAFETY: `slave` was opened above.
            let _ = unsafe { crate::unistd::close(slave) };
            return -1;
        }
    }
    // Always require final mode `0620` on the same fd (even when the first
    // fstat already reported it — a raced replace cannot slip past recheck).
    if (st.st_mode & 0o777) != 0o620 {
        // SAFETY: `slave` is open for `fchmod`.
        let _ = crate::sys::stat::fchmod(slave, 0o620);
    }
    // SAFETY: re-fstat the same fd after optional fchown/fchmod.
    if unsafe { crate::sys::stat::fstat(slave, &raw mut st) } != 0 {
        // SAFETY: `slave` was opened above.
        let _ = unsafe { crate::unistd::close(slave) };
        return -1;
    }
    // SAFETY: `slave` was opened above.
    let _ = unsafe { crate::unistd::close(slave) };
    if (st.st_mode & crate::sys::stat::S_IFMT) != crate::sys::stat::S_IFCHR
        || st.st_uid != uid
        || (st.st_mode & 0o777) != 0o620
    {
        set_errno(EPERM);
        return -1;
    }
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

/// Opens a pseudo-terminal primary device read-write (`getpt`), exactly as
/// glibc's `posix_openpt(O_RDWR)`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpt() -> c_int {
    posix_openpt(O_RDWR)
}

/// Matches `response` against the locale's `YESEXPR` / `NOEXPR` extended
/// regular expressions, as glibc's `try` helper does.
///
/// # Safety
///
/// `response` must be a NUL-terminated string.
unsafe fn rpmatch_try(
    response: *const c_char,
    item: crate::locale::nl_item,
    matched: c_int,
    unmatched: c_int,
) -> c_int {
    use purelibc_core::pattern::{REG_EXTENDED, REG_NOMATCH, regex_t};
    let pattern = crate::locale::nl_langinfo(item);
    let mut re = core::mem::MaybeUninit::<regex_t>::zeroed();
    // SAFETY: `re` is writable local storage; `pattern` is the locale's
    // NUL-terminated expression.
    if unsafe { crate::regex::regcomp(re.as_mut_ptr(), pattern, REG_EXTENDED) } != 0 {
        return -1;
    }
    // SAFETY: `re` was compiled above; `response` is NUL-terminated per the
    // caller's contract; no match offsets are requested.
    let rc = unsafe { crate::regex::regexec(re.as_ptr(), response, 0, null_mut(), 0) };
    // SAFETY: `re` was compiled above and is released once.
    unsafe { crate::regex::regfree(re.as_mut_ptr()) };
    match rc {
        0 => matched,
        REG_NOMATCH => unmatched,
        _ => -1,
    }
}

/// Classifies a yes/no answer in the current locale: 1 for yes, 0 for no,
/// -1 when it is neither.
///
/// # Safety
///
/// `response` must be a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rpmatch(response: *const c_char) -> c_int {
    // SAFETY: `response` is NUL-terminated per this function's contract.
    unsafe {
        match rpmatch_try(response, crate::locale::YESEXPR, 1, 0) {
            0 => rpmatch_try(response, crate::locale::NOEXPR, 0, -1),
            r => r,
        }
    }
}

c_function_alias! {
    "mkostemps64" => mkostemps,
    "mkstemps64" => mkstemps,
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
        unsafe { std::env::set_var("LIBC_UNITTEST_ENV_PROBE", "ok-42") };
        {
            let _lock = ENV_LOCK.lock();
            // SAFETY: in unit-test binaries, `_start` did not run; mirror host `environ`.
            unsafe { environ = HOST_ENVIRON };
        }
        // SAFETY: NUL-terminated byte literal.
        let value = unsafe { getenv(c"LIBC_UNITTEST_ENV_PROBE".as_ptr()) };
        assert!(!value.is_null());
        // SAFETY: `getenv` returns a pointer to a NUL-terminated entry in `environ`.
        let text = unsafe { CStr::from_ptr(value) };
        assert_eq!(text.to_str().expect("utf8"), "ok-42");

        // Also test purelibc's own setenv/unsetenv mutations.
        // SAFETY: NUL-terminated key and value literals.
        unsafe {
            assert_eq!(
                setenv(c"LIBC_UNITTEST_LOCAL_KEY".as_ptr(), c"val1".as_ptr(), 1),
                0
            );
            let v1 = getenv(c"LIBC_UNITTEST_LOCAL_KEY".as_ptr());
            assert_eq!(CStr::from_ptr(v1).to_str().expect("utf8"), "val1");
            assert_eq!(
                setenv(c"LIBC_UNITTEST_LOCAL_KEY".as_ptr(), c"val2".as_ptr(), 0),
                0
            );
            assert_eq!(
                CStr::from_ptr(getenv(c"LIBC_UNITTEST_LOCAL_KEY".as_ptr()))
                    .to_str()
                    .expect("utf8"),
                "val1"
            );
            assert_eq!(
                setenv(c"LIBC_UNITTEST_LOCAL_KEY".as_ptr(), c"val2".as_ptr(), 1),
                0
            );
            assert_eq!(
                CStr::from_ptr(getenv(c"LIBC_UNITTEST_LOCAL_KEY".as_ptr()))
                    .to_str()
                    .expect("utf8"),
                "val2"
            );
            assert_eq!(unsetenv(c"LIBC_UNITTEST_LOCAL_KEY".as_ptr()), 0);
            assert!(getenv(c"LIBC_UNITTEST_LOCAL_KEY".as_ptr()).is_null());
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
