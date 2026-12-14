//! POSIX threads, mutexes, condition variables, rwlocks, barriers, spinlocks,
//! one-time initialization, and thread-specific keys (`<pthread.h>`).

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use core::ptr::{self, null_mut};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};

use pure_syscall::{decode, nr, syscall1, syscall2, syscall3, syscall4, syscall6};
use purelibc_arch::sigreturn::purelibc_restore_rt;
use purelibc_arch::thread::{
    __purelibc_cp_after, __purelibc_cp_begin, __purelibc_cp_cancel, purelibc_clone_thread,
    purelibc_syscall_cp_asm,
};
use purelibc_core::pthread::{
    AttrExtension, BarrierRepr, CLONE_CHILD_CLEARTID, CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID,
    CLONE_SETTLS, CLONE_SIGHAND, CLONE_SYSVSEM, CLONE_THREAD, CLONE_VM, CondRepr,
    FUTEX_BITSET_MATCH_ANY, FUTEX_CLOCK_REALTIME, FUTEX_LOCK_PI, FUTEX_OWNER_DIED,
    FUTEX_PRIVATE_FLAG, FUTEX_TRYLOCK_PI, FUTEX_UNLOCK_PI, FUTEX_WAIT, FUTEX_WAIT_BITSET,
    FUTEX_WAITERS, FUTEX_WAKE, KEY_REGISTRY, MutexAttr, MutexRepr, RobustListHead, RwlockRepr,
    SCHED_BATCH, SCHED_FIFO, SCHED_IDLE, SCHED_OTHER, SCHED_RR, ThreadAttr, alloc_key, free_key,
    key_active_gen, pack_attr, pack_mutex_attr, unpack_attr, unpack_mutex_attr,
};
pub use purelibc_core::pthread::{
    PTHREAD_BARRIER_SERIAL_THREAD, PTHREAD_CANCEL_ASYNCHRONOUS, PTHREAD_CANCEL_DEFERRED,
    PTHREAD_CANCEL_DISABLE, PTHREAD_CANCEL_ENABLE, PTHREAD_CANCELED, PTHREAD_COND_INITIALIZER,
    PTHREAD_CREATE_DETACHED, PTHREAD_CREATE_JOINABLE, PTHREAD_DESTRUCTOR_ITERATIONS,
    PTHREAD_EXPLICIT_SCHED, PTHREAD_INHERIT_SCHED, PTHREAD_KEYS_MAX, PTHREAD_MUTEX_DEFAULT,
    PTHREAD_MUTEX_ERRORCHECK, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_NORMAL,
    PTHREAD_MUTEX_RECURSIVE, PTHREAD_MUTEX_ROBUST, PTHREAD_MUTEX_STALLED, PTHREAD_ONCE_INIT,
    PTHREAD_PRIO_INHERIT, PTHREAD_PRIO_NONE, PTHREAD_PRIO_PROTECT, PTHREAD_PROCESS_PRIVATE,
    PTHREAD_PROCESS_SHARED, PTHREAD_RWLOCK_INITIALIZER, PTHREAD_SCOPE_PROCESS,
    PTHREAD_SCOPE_SYSTEM, PTHREAD_STACK_MIN, pthread_attr_t, pthread_barrier_t,
    pthread_barrierattr_t, pthread_cond_t, pthread_condattr_t, pthread_key_t, pthread_mutex_t,
    pthread_mutexattr_t, pthread_once_t, pthread_rwlock_t, pthread_rwlockattr_t,
    pthread_spinlock_t, pthread_t, sched_param,
};

c_data_object! {
    /// Nonzero while the process is known to be single-threaded (`__libc_single_threaded`).
    #[allow(non_upper_case_globals)]
    pub static mut __libc_single_threaded: c_char = data(1) [".byte 1"];
    strong = "__libc_single_threaded";
    weak = [];
}

/// Clears [`__libc_single_threaded`] when another thread is created.
fn mark_multithreaded() {
    // SAFETY: published C ABI object; stores are idempotent.
    unsafe {
        __libc_single_threaded = 0;
    }
}

use crate::errno::{
    EAGAIN, EBUSY, ECANCELED, EDEADLK, EINTR, EINVAL, ENOMEM, ENOSYS, ENOTRECOVERABLE, ENOTSUP,
    EOWNERDEAD, EPERM, ERANGE, ESRCH, ETIMEDOUT,
};
use crate::ffi::SyncCell;
use crate::malloc::{free, malloc};
use crate::signal::{SA_RESTART, SA_RESTORER, SA_SIGINFO, ucontext_t};
use crate::sync::SpinLock;
use crate::sys::mman::{MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_NONE, PROT_READ, PROT_WRITE};
use crate::time::{CLOCK_MONOTONIC, CLOCK_REALTIME};
use crate::types::{clockid_t, pid_t, siginfo_t, size_t, timespec};
use purelibc_core::signal::{INTERNAL_SIG_MASK, SI_TKILL, SIGCANCEL, SIGSETXID};

const JOINABLE: i32 = 0;
const DETACHED: i32 = 1;
const EXITED_JOINABLE: i32 = 2;
const JOINED: i32 = 3;

const MF_ROBUST: u32 = 1 << 0;
const MF_PSHARED: u32 = 1 << 1;
const MF_PI: u32 = 1 << 2;
const MF_PP: u32 = 1 << 3;
const MF_DEAD: u32 = 1 << 4;
const MF_UNRECOVERABLE: u32 = 1 << 5;

const MAX_TRACKED_THREADS: usize = 4096;

/// Cleanup handler node pushed by `pthread_cleanup_push` / `_pthread_cleanup_push`.
///
/// Layout matches glibc's `struct _pthread_cleanup_buffer`.
#[repr(C)]
pub struct CleanupNode {
    routine: Option<unsafe extern "C" fn(*mut c_void)>,
    arg: *mut c_void,
    /// Saved cancellation type for the defer/restore variants.
    canceltype: c_int,
    prev: *mut CleanupNode,
}

impl CleanupNode {
    pub(crate) const fn new() -> Self {
        Self {
            routine: None,
            arg: core::ptr::null_mut(),
            canceltype: 0,
            prev: core::ptr::null_mut(),
        }
    }
}

/// glibc `struct __pthread_cleanup_frame` used by the GCC `__cleanup__` macros.
#[repr(C)]
pub struct pthread_cleanup_frame {
    /// Handler to run when the frame leaves scope with `__do_it != 0`.
    pub cancel_routine: Option<unsafe extern "C" fn(*mut c_void)>,
    /// Argument for [`Self::cancel_routine`].
    pub cancel_arg: *mut c_void,
    /// Non-zero when the handler should run.
    pub do_it: c_int,
    /// Saved cancellation type for defer/restore.
    pub cancel_type: c_int,
}

/// Marks a live `ThreadRecord` so TCB-cached pointers can be validated without
/// trusting foreign (host) TLS layouts during unit tests / mixed runtimes.
const RECORD_MAGIC: usize = 0x5055_5245_4C49_4252; // "PURELIBR"

#[repr(C)]
struct ThreadRecord {
    /// Must be [`RECORD_MAGIC`] while the record is live; cleared before `free`.
    self_magic: usize,
    tid_futex: AtomicI32,
    join_state: AtomicI32,
    retval: AtomicUsize,
    start_routine: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    arg: *mut c_void,
    map_base: *mut c_void,
    map_size: size_t,
    tls_base: *mut c_void,
    tls_len: size_t,
    is_main: bool,
    has_exited: AtomicBool,
    start_gate: AtomicI32,
    active_locale: AtomicUsize,
    /// Targets of `__ctype_b_loc`, `__ctype_toupper_loc` and `__ctype_tolower_loc`.
    ctype: crate::ctype::CtypeSlots,
    cancel_req: AtomicI32,
    cancel_disable: AtomicI32,
    cancel_async: AtomicI32,
    cancel_active: AtomicI32,
    cleanup_head: AtomicUsize,
    /// [`XID_MARKED`] while a `set*id` broadcast owes this thread a `SIGSETXID`,
    /// [`XID_EXITING`] once the thread is past the point of taking one.
    xid_state: AtomicI32,
    /// Head of this thread's `__cxa_thread_atexit_impl` list (`*mut TlsDtorNode`,
    /// most recently registered first). Only the owning thread touches it.
    tls_dtors: AtomicUsize,
    robust_registered: AtomicBool,
    robust_head: RobustListHead,
    /// Signal mask to install once the start gate opens (`pthread_attr_setsigmask_np`).
    start_sigmask: [u64; 16],
    /// Whether [`Self::start_sigmask`] should be installed.
    start_sigmask_set: bool,
    /// Parent mask captured around `clone` (all signals blocked in the child
    /// until the trampoline finishes registry setup — prevents fork-in-handler
    /// deadlocking on `REGISTRY`).
    start_inherited_mask: u64,
    specific: [AtomicUsize; PTHREAD_KEYS_MAX],
    specific_gen: [AtomicU32; PTHREAD_KEYS_MAX],
}

/// One thread-local destructor registered through `__cxa_thread_atexit_impl`.
struct TlsDtorNode {
    func: unsafe extern "C" fn(*mut c_void),
    obj: *mut c_void,
    /// Loader reference that keeps the defining DSO mapped until `func` ran
    /// (null when the registrant is the main program or a static object).
    module: *mut c_void,
    next: *mut TlsDtorNode,
}

impl ThreadRecord {
    const fn new_static() -> Self {
        Self {
            self_magic: RECORD_MAGIC,
            tid_futex: AtomicI32::new(0),
            join_state: AtomicI32::new(DETACHED),
            retval: AtomicUsize::new(0),
            start_routine: None,
            arg: null_mut(),
            map_base: null_mut(),
            map_size: 0,
            tls_base: null_mut(),
            tls_len: 0,
            is_main: true,
            has_exited: AtomicBool::new(false),
            start_gate: AtomicI32::new(0),
            active_locale: AtomicUsize::new(0),
            ctype: crate::ctype::CtypeSlots::new(),
            cancel_req: AtomicI32::new(0),
            cancel_disable: AtomicI32::new(PTHREAD_CANCEL_ENABLE),
            cancel_async: AtomicI32::new(PTHREAD_CANCEL_DEFERRED),
            cancel_active: AtomicI32::new(0),
            cleanup_head: AtomicUsize::new(0),
            xid_state: AtomicI32::new(0),
            tls_dtors: AtomicUsize::new(0),
            robust_registered: AtomicBool::new(false),
            start_sigmask: [0; 16],
            start_sigmask_set: false,
            start_inherited_mask: 0,
            robust_head: RobustListHead {
                list: purelibc_core::pthread::RobustListNode {
                    next: AtomicUsize::new(0),
                },
                futex_offset: -(core::mem::offset_of!(MutexRepr, robust_next) as isize),
                list_op_pending: AtomicUsize::new(0),
            },
            specific: [const { AtomicUsize::new(0) }; PTHREAD_KEYS_MAX],
            specific_gen: [const { AtomicU32::new(0) }; PTHREAD_KEYS_MAX],
        }
    }

    #[inline]
    fn refresh_cancel_active(&self) {
        let active = i32::from(
            self.cancel_req.load(Ordering::Acquire) != 0
                && self.cancel_disable.load(Ordering::Acquire) == PTHREAD_CANCEL_ENABLE,
        );
        self.cancel_active.store(active, Ordering::Release);
    }

    #[inline]
    fn is_cancel_enabled(&self) -> bool {
        self.cancel_req.load(Ordering::Acquire) != 0
            && self.cancel_disable.load(Ordering::Acquire) == PTHREAD_CANCEL_ENABLE
    }
}

struct Registry {
    active: [usize; MAX_TRACKED_THREADS],
    active_tids: [(c_int, usize); MAX_TRACKED_THREADS],
    retired: [usize; MAX_TRACKED_THREADS],
}

impl Registry {
    const fn new() -> Self {
        Self {
            active: [0; MAX_TRACKED_THREADS],
            active_tids: [(0, 0); MAX_TRACKED_THREADS],
            retired: [0; MAX_TRACKED_THREADS],
        }
    }

    fn reset(&mut self) {
        self.active.fill(0);
        self.active_tids.fill((0, 0));
        self.retired.fill(0);
    }

    fn insert_active(&mut self, ptr: usize) -> bool {
        for slot in &mut self.active {
            if *slot == 0 {
                *slot = ptr;
                return true;
            }
        }
        false
    }

    fn contains_active(&self, ptr: usize) -> bool {
        ptr != 0 && self.active.contains(&ptr)
    }

    fn remove_active(&mut self, ptr: usize) {
        for slot in &mut self.active {
            if *slot == ptr {
                *slot = 0;
                return;
            }
        }
    }

    /// Registers `tid → ptr`. Returns `false` when the table is full (caller
    /// must treat the sibling as untracked for `set*id`).
    fn register_tid(&mut self, tid: c_int, ptr: usize) -> bool {
        for slot in &mut self.active_tids {
            if slot.0 == tid {
                slot.1 = ptr;
                return true;
            }
        }
        for slot in &mut self.active_tids {
            if slot.0 == 0 {
                *slot = (tid, ptr);
                return true;
            }
        }
        false
    }

    fn lookup_tid(&self, tid: c_int) -> usize {
        for &(t, p) in &self.active_tids {
            if t == tid {
                return p;
            }
        }
        0
    }

    fn remove_tid(&mut self, tid: c_int) {
        for slot in &mut self.active_tids {
            if slot.0 == tid {
                *slot = (0, 0);
                return;
            }
        }
    }

    fn push_retired(&mut self, ptr: usize) {
        for slot in &mut self.retired {
            if *slot == 0 {
                *slot = ptr;
                return;
            }
        }
    }
}

static REGISTRY: SpinLock<Registry> = SpinLock::new(Registry::new());
static MAIN_RECORD: SyncCell<ThreadRecord> = SyncCell::new(ThreadRecord::new_static());
static ACTIVE_THREAD_COUNT: AtomicUsize = AtomicUsize::new(1);
/// Set when a sibling task could not be entered into the setxid registry
/// (OOM or full table). `set*id` must then fail closed rather than leaving
/// that task on the old credentials.
static UNTRACKED_SIBLING_THREADS: AtomicBool = AtomicBool::new(false);

pub(crate) const MAX_ATFORK_HANDLERS: usize = 64;

#[derive(Clone, Copy)]
pub(crate) struct AtforkEntry {
    pub(crate) prepare: Option<unsafe extern "C" fn()>,
    pub(crate) parent: Option<unsafe extern "C" fn()>,
    pub(crate) child: Option<unsafe extern "C" fn()>,
    /// The registering object's `__dso_handle` (0 for the main program).
    dso: usize,
}

impl AtforkEntry {
    pub(crate) const EMPTY: Self = Self {
        prepare: None,
        parent: None,
        child: None,
        dso: 0,
    };
}

struct AtforkTable {
    entries: [AtforkEntry; MAX_ATFORK_HANDLERS],
    len: usize,
}

impl AtforkTable {
    const fn new() -> Self {
        Self {
            entries: [AtforkEntry::EMPTY; MAX_ATFORK_HANDLERS],
            len: 0,
        }
    }
}

static ATFORK_HANDLERS: SpinLock<AtforkTable> = SpinLock::new(AtforkTable::new());

/// Registers `prepare`, `parent`, and `child` callbacks invoked around `fork(2)`
/// on behalf of the object `dso_handle` (`__register_atfork`); `__cxa_finalize`
/// of that object drops them again. Returns 0 or `ENOMEM`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __register_atfork(
    prepare: Option<unsafe extern "C" fn()>,
    parent: Option<unsafe extern "C" fn()>,
    child: Option<unsafe extern "C" fn()>,
    dso_handle: *mut c_void,
) -> c_int {
    let mut guard = ATFORK_HANDLERS.lock();
    if guard.len >= MAX_ATFORK_HANDLERS {
        return ENOMEM;
    }
    let idx = guard.len;
    guard.entries[idx] = AtforkEntry {
        prepare,
        parent,
        child,
        dso: dso_handle.expose_provenance(),
    };
    guard.len += 1;
    0
}

/// Registers `prepare`, `parent`, and `child` callbacks invoked around `fork(2)` (`pthread_atfork`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_atfork(
    prepare: Option<unsafe extern "C" fn()>,
    parent: Option<unsafe extern "C" fn()>,
    child: Option<unsafe extern "C" fn()>,
) -> c_int {
    __register_atfork(prepare, parent, child, null_mut())
}

/// Drops every atfork handler registered for `dso` (glibc `__unregister_atfork`),
/// keeping the others in registration order.
pub(crate) fn unregister_atfork(dso: usize) {
    let mut guard = ATFORK_HANDLERS.lock();
    let table = &mut *guard;
    let mut kept = 0;
    for i in 0..table.len {
        if table.entries[i].dso != dso {
            table.entries[kept] = table.entries[i];
            kept += 1;
        }
    }
    table.entries[kept..table.len].fill(AtforkEntry::EMPTY);
    table.len = kept;
}

/// Copies registered atfork handlers under `ATFORK_HANDLERS` (released before return).
pub(crate) fn snapshot_atfork(out: &mut [AtforkEntry; MAX_ATFORK_HANDLERS]) -> usize {
    let guard = ATFORK_HANDLERS.lock();
    let n = guard.len;
    out[..n].copy_from_slice(&guard.entries[..n]);
    n
}

/// Acquires `ATFORK_HANDLERS` for `fork` lock bundling (held across `clone`).
pub(crate) fn lock_atfork_for_fork() {
    ATFORK_HANDLERS.lock_raw();
}

/// Releases `ATFORK_HANDLERS` acquired by [`lock_atfork_for_fork`].
///
/// # Safety
///
/// Caller must hold the lock via [`lock_atfork_for_fork`].
pub(crate) unsafe fn unlock_atfork_for_fork() {
    // SAFETY: caller holds `ATFORK_HANDLERS`.
    unsafe { ATFORK_HANDLERS.unlock_raw() };
}

pub(crate) struct ForkRegistryGuard(purelibc_alloc::sync::SpinGuard<'static, Registry>);

impl ForkRegistryGuard {
    #[inline(never)]
    pub(crate) fn reset_child(&mut self) {
        let main = MAIN_RECORD.as_ptr();
        // Preserve the forking thread's TSD / locale into `MAIN_RECORD` when
        // `fork` was called from a non-main thread (POSIX: child is that thread).
        let caller = purelibc_arch::tls::get_pthread_self() as *mut ThreadRecord;
        if !caller.is_null() && !core::ptr::eq(caller, main) && record_ptr_valid(caller) {
            // SAFETY: `caller` validated; `main` is the static main record.
            unsafe {
                let src = &*caller;
                let dst = &*main;
                for i in 0..PTHREAD_KEYS_MAX {
                    dst.specific[i]
                        .store(src.specific[i].load(Ordering::Relaxed), Ordering::Relaxed);
                    dst.specific_gen[i].store(
                        src.specific_gen[i].load(Ordering::Relaxed),
                        Ordering::Relaxed,
                    );
                }
                dst.active_locale
                    .store(src.active_locale.load(Ordering::Relaxed), Ordering::Relaxed);
                dst.ctype.copy_from(&src.ctype);
                // Carry cancel enable/type; clear any pending cancel in the child.
                dst.cancel_disable.store(
                    src.cancel_disable.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
                dst.cancel_async
                    .store(src.cancel_async.load(Ordering::Relaxed), Ordering::Relaxed);
                dst.cancel_req.store(0, Ordering::Relaxed);
                dst.refresh_cancel_active();
                // Preserve the forker's `pthread_cleanup_push` chain (POSIX: the
                // child is that thread). Nodes live on the surviving stack.
                dst.cleanup_head
                    .store(src.cleanup_head.load(Ordering::Relaxed), Ordering::Relaxed);
            }
        }
        ACTIVE_THREAD_COUNT.store(1, Ordering::Release);
        UNTRACKED_SIBLING_THREADS.store(false, Ordering::Release);
        // A `pthread_create` or `set*id` of a vanished parent thread may have
        // held the gate across `clone`.
        CREATE_GATE.store(0, Ordering::Release);
        self.0.reset();
        let tid = crate::unistd::gettid();
        let _ = self.0.register_tid(tid, main as usize);
        // SAFETY: after `fork` only this single thread runs on `MAIN_RECORD`.
        unsafe {
            let main_rec = &*main;
            main_rec.xid_state.store(0, Ordering::Release);
            main_rec.robust_registered.store(false, Ordering::Release);
            main_rec.robust_head.list.next.store(0, Ordering::Release);
            main_rec
                .robust_head
                .list_op_pending
                .store(0, Ordering::Release);
        }
        bind_self_record(main);
    }
}

/// Forgets the calling thread's robust mutexes in a `_Fork` child: the kernel
/// dropped the registration and the child owns none of the parent's mutexes.
/// Async-signal-safe; the list is registered again on the next robust lock.
pub(crate) fn reset_robust_list_after_fork() {
    let rec = current_thread_record_signal_safe();
    if rec.is_null() {
        return;
    }
    // SAFETY: `rec` is the calling thread's live record, and this thread is
    // the only one in the child.
    let rec = unsafe { &*rec };
    rec.robust_registered.store(false, Ordering::Release);
    rec.robust_head.list.next.store(0, Ordering::Release);
    rec.robust_head.list_op_pending.store(0, Ordering::Release);
}

#[inline(never)]
pub(crate) fn lock_registry_for_fork() -> ForkRegistryGuard {
    ForkRegistryGuard(REGISTRY.lock())
}

pub(crate) fn get_thread_locale_raw() -> usize {
    // SAFETY: `current_thread_record` returns a live `ThreadRecord`.
    unsafe {
        (*current_thread_record())
            .active_locale
            .load(Ordering::Acquire)
    }
}

/// Runs `f` on the calling thread's `<ctype.h>` table slots. The slots live as
/// long as the thread, so their addresses may be handed to C code of that thread.
pub(crate) fn with_ctype_slots<R>(f: impl FnOnce(&crate::ctype::CtypeSlots) -> R) -> R {
    // SAFETY: `current_thread_record` returns the calling thread's live record,
    // which outlives this call.
    f(unsafe { &(*current_thread_record()).ctype })
}

pub(crate) fn set_thread_locale_raw(new_val: usize) -> usize {
    // SAFETY: `current_thread_record` returns a live `ThreadRecord`.
    unsafe {
        (*current_thread_record())
            .active_locale
            .swap(new_val, Ordering::AcqRel)
    }
}

/// Temporarily disables POSIX cancellation; restores the prior state on drop.
///
/// Use around process-wide `SpinLock` / `FILE` critical sections that reach
/// cancellation points so a cancel cannot orphan the lock (Rust `Drop` does not
/// run when `pthread_exit` terminates the thread).
pub(crate) struct CancelDisableGuard {
    prev: c_int,
}

impl CancelDisableGuard {
    /// Disables cancellation for the calling thread.
    pub(crate) fn enter() -> Self {
        Self {
            prev: cancel_disable_swap(),
        }
    }
}

impl Drop for CancelDisableGuard {
    fn drop(&mut self) {
        cancel_restore(self.prev);
    }
}

/// Disables cancellation and returns the previous cancel-state value.
pub(crate) fn cancel_disable_swap() -> c_int {
    // SAFETY: `current_thread_record` returns this thread's live record.
    let rec = unsafe { &*current_thread_record() };
    let prev = rec
        .cancel_disable
        .swap(PTHREAD_CANCEL_DISABLE, Ordering::AcqRel);
    rec.refresh_cancel_active();
    prev
}

/// Restores cancellation state previously returned by [`cancel_disable_swap`].
pub(crate) fn cancel_restore(prev: c_int) {
    // SAFETY: same thread; record remains live.
    let rec = unsafe { &*current_thread_record() };
    rec.cancel_disable.store(prev, Ordering::Release);
    rec.refresh_cancel_active();
}

/// Acquires `lock` with cancellation disabled for the hold duration.
pub(crate) fn cancel_safe_lock<T>(
    lock: &SpinLock<T>,
) -> (CancelDisableGuard, crate::sync::SpinGuard<'_, T>) {
    // Disable first so cancel cannot fire between lock acquire and disable.
    let cancel = CancelDisableGuard::enter();
    let guard = lock.lock();
    (cancel, guard)
}

/// Executes a syscall as a POSIX cancellation point, unwinding with `PTHREAD_CANCELED` if canceled.
pub(crate) unsafe fn syscall_cp(
    num: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> isize {
    let rec_ptr = current_thread_record();
    // SAFETY: `rec_ptr` points to this thread's live `ThreadRecord`.
    let rec = unsafe { &*rec_ptr };
    if rec.is_cancel_enabled() {
        pthread_exit(core::ptr::without_provenance_mut(PTHREAD_CANCELED));
    }
    // SAFETY: `rec.cancel_active` is a live 4-byte `AtomicI32`; caller upholds syscall `num` args.
    let raw =
        unsafe { purelibc_syscall_cp_asm(rec.cancel_active.as_ptr(), num, a0, a1, a2, a3, a4, a5) };
    if raw == -(ECANCELED as isize) && rec.is_cancel_enabled() {
        pthread_exit(core::ptr::without_provenance_mut(PTHREAD_CANCELED));
    }
    raw
}

static CANCEL_HANDLER_INIT: AtomicI32 = AtomicI32::new(0);

#[repr(C)]
struct CancelKernelSigAction {
    handler: usize,
    flags: c_ulong,
    restorer: unsafe extern "C" fn(),
    mask: u64,
}

/// Runs `pthread_exit` after `sigreturn`, not inside the `SIGCANCEL` handler.
///
/// Async cancellation must not call `pthread_exit` from signal context: cleanup
/// handlers and TLS destructors may re-enter SpinLocks held by the interrupted
/// critical section. Redirecting PC so exit runs post-`sigreturn` matches the
/// deferred cancellation-point path.
unsafe extern "C" fn async_cancel_trampoline() -> ! {
    pthread_exit(core::ptr::without_provenance_mut(PTHREAD_CANCELED));
}

/// Whether `info` describes `sig` sent by this process with `tgkill`, the only
/// way libc raises its internal signals; anything else (another process, or a
/// timer expiry sharing `SIGCANCEL`) is ignored, as in glibc.
fn internal_signal_from_self(sig: c_int, info: *const siginfo_t, expected: c_int) -> bool {
    if sig != expected || info.is_null() {
        return false;
    }
    // SAFETY: the kernel passes a valid `siginfo_t` to an `SA_SIGINFO` handler.
    let info = unsafe { &*info };
    info.si_code == SI_TKILL && info.si_pid() == crate::unistd::getpid()
}

unsafe extern "C" fn sigcancel_handler(sig: c_int, info: *mut siginfo_t, uctx: *mut c_void) {
    if !internal_signal_from_self(sig, info, SIGCANCEL) {
        return;
    }
    // Never take `REGISTRY` in signal context (would livelock if it is already held).
    let rec_ptr = current_thread_record_signal_safe();
    if rec_ptr.is_null() {
        return;
    }
    // SAFETY: TLS-cached / main `ThreadRecord` is live for this thread.
    let rec = unsafe { &*rec_ptr };
    if !rec.is_cancel_enabled() {
        return;
    }
    if uctx.is_null() {
        return;
    }
    // The kernel's signal frame is shorter than glibc's `ucontext_t` (no `__fpregs_mem`
    // or `__ssp`), so only `uc_mcontext`, which both lay out identically, is borrowed.
    // SAFETY: the kernel passes a valid signal-frame `ucontext *` to an `SA_SIGINFO`
    // handler, and its `uc_mcontext` has the `mcontext_t` layout.
    let mc = unsafe { &mut (*uctx.cast::<ucontext_t>()).uc_mcontext };
    if rec.cancel_async.load(Ordering::Acquire) == PTHREAD_CANCEL_ASYNCHRONOUS {
        let entry = (async_cancel_trampoline as *const ()).addr();
        #[cfg(target_arch = "x86_64")]
        {
            mc.gregs[16] = entry as c_ulong;
        }
        #[cfg(target_arch = "aarch64")]
        {
            mc.pc = entry as u64;
        }
        return;
    }
    let cp_begin = (__purelibc_cp_begin as *const ()).addr();
    let cp_after = (__purelibc_cp_after as *const ()).addr();
    let cp_cancel = (__purelibc_cp_cancel as *const ()).addr();
    #[cfg(target_arch = "x86_64")]
    {
        let pc = mc.gregs[16] as usize;
        let ret = mc.gregs[13] as isize;
        if (pc >= cp_begin && pc < cp_after) || (pc == cp_after && ret < 0) {
            mc.gregs[16] = cp_cancel as c_ulong;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let pc = mc.pc as usize;
        let ret = mc.regs[0] as isize;
        if (pc >= cp_begin && pc < cp_after) || (pc == cp_after && ret < 0) {
            mc.pc = cp_cancel as u64;
        }
    }
}

fn ensure_cancel_handler() {
    // States: 0 = unset, 1 = install in progress, 2 = armed.
    // Waiters must not spin forever on `!= 2`: an install failure returns to 0
    // so another thread (or this one) can retry the CAS.
    loop {
        match CANCEL_HANDLER_INIT.load(Ordering::Acquire) {
            2 => return,
            0 if CANCEL_HANDLER_INIT
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok() =>
            {
                let kact = CancelKernelSigAction {
                    handler: sigcancel_handler as *const () as usize,
                    flags: (SA_SIGINFO | SA_RESTORER) as c_uint as c_ulong,
                    restorer: purelibc_restore_rt,
                    mask: 0,
                };
                // SAFETY: `kact` is a valid 32-byte kernel `rt_sigaction` descriptor for internal `SIGCANCEL`.
                let raw = unsafe {
                    syscall4(
                        nr::RT_SIGACTION,
                        SIGCANCEL as usize,
                        (&raw const kact) as usize,
                        0,
                        core::mem::size_of::<u64>(),
                    )
                };
                if decode(raw).is_ok() {
                    CANCEL_HANDLER_INIT.store(2, Ordering::Release);
                } else {
                    // Leave unset so later callers can retry; do not claim
                    // cancellation is armed when the handler install failed.
                    CANCEL_HANDLER_INIT.store(0, Ordering::Release);
                }
                return;
            }
            1 => {
                // Another thread is installing; wait until it leaves "in progress".
                while CANCEL_HANDLER_INIT.load(Ordering::Acquire) == 1 {
                    core::hint::spin_loop();
                }
                // Loop: either 2 (done) or 0 (failed — retry CAS).
            }
            _ => core::hint::spin_loop(),
        }
    }
}

// ---------------------------------------------------------------------------
// `set*id` broadcast (glibc `__nptl_setxid`)
// ---------------------------------------------------------------------------
//
// Linux credentials are per thread, while POSIX makes them per process. A
// credential change therefore runs the same system call on every other thread
// (from a `SIGSETXID` handler) before the caller runs it itself.

/// A broadcast owes the thread a `SIGSETXID`.
const XID_MARKED: i32 = 1;
/// The thread is exiting and must not be chosen by a broadcast.
const XID_EXITING: i32 = 2;
/// The broadcast already delivered this thread its `SIGSETXID`.
const XID_SIGNALLED: i32 = 4;

/// `pthread_create` calls in flight (`>= 0`), or `-1` while a broadcast runs,
/// so that every thread a broadcast sees is fully registered and cloned.
static CREATE_GATE: AtomicI32 = AtomicI32::new(0);

static SETXID_HANDLER_INIT: AtomicI32 = AtomicI32::new(0);

/// The command every thread runs from its `SIGSETXID` handler.
struct XidCommand {
    nr: AtomicUsize,
    ids: [AtomicUsize; 3],
    /// Handlers still running; the broadcaster waits for zero.
    pending: AtomicI32,
    /// First outcome (`0` or an errno), `-1` before any thread reported.
    error: AtomicI32,
    /// Even = stable command words; odd = teardown in progress (handlers must
    /// not apply a torn `nr`/`ids` snapshot).
    seq: AtomicUsize,
}

static XID_COMMAND: XidCommand = XidCommand {
    nr: AtomicUsize::new(0),
    ids: [const { AtomicUsize::new(0) }; 3],
    pending: AtomicI32::new(0),
    error: AtomicI32::new(-1),
    seq: AtomicUsize::new(0),
};

/// Per-tid orphan `SIGSETXID` tickets. A process-wide counter was stealable by
/// any TCB-less delivery; only the signaled tid may claim its own slot.
const ORPHAN_TICKET_SLOTS: usize = 512;
static ORPHAN_TICKETS: [AtomicI32; ORPHAN_TICKET_SLOTS] =
    [const { AtomicI32::new(0) }; ORPHAN_TICKET_SLOTS];

fn orphan_ticket_issue(tid: c_int) -> bool {
    if tid <= 0 {
        return false;
    }
    for slot in &ORPHAN_TICKETS {
        if slot
            .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return true;
        }
    }
    false
}

fn orphan_ticket_claim(tid: c_int) -> bool {
    if tid <= 0 {
        return false;
    }
    for slot in &ORPHAN_TICKETS {
        if slot
            .compare_exchange(tid, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return true;
        }
    }
    false
}

fn orphan_tickets_clear() {
    for slot in &ORPHAN_TICKETS {
        slot.store(0, Ordering::Release);
    }
}

/// Shares [`CREATE_GATE`] for the lifetime of one `pthread_create`.
struct CreateGateShared;

impl CreateGateShared {
    fn enter() -> Self {
        loop {
            let n = CREATE_GATE.load(Ordering::Acquire);
            if n >= 0
                && CREATE_GATE
                    .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                return Self;
            }
            let _ = crate::sched::sched_yield();
        }
    }
}

impl Drop for CreateGateShared {
    fn drop(&mut self) {
        CREATE_GATE.fetch_sub(1, Ordering::Release);
    }
}

/// Holds [`CREATE_GATE`] exclusively for one broadcast.
struct CreateGateExclusive;

impl CreateGateExclusive {
    fn enter() -> Self {
        while CREATE_GATE
            .compare_exchange_weak(0, -1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            let _ = crate::sched::sched_yield();
        }
        Self
    }
}

impl Drop for CreateGateExclusive {
    fn drop(&mut self) {
        CREATE_GATE.store(0, Ordering::Release);
    }
}

/// Records the outcome of one thread's credential change; all threads must
/// agree, since a process with mixed credentials is a security hole.
fn setxid_record_error(err: i32) {
    match XID_COMMAND
        .error
        .compare_exchange(-1, err, Ordering::AcqRel, Ordering::Acquire)
    {
        Ok(_) => (),
        Err(prev) if prev == err => (),
        Err(_) => crate::stdlib::abort(),
    }
}

fn run_xid_command() -> Option<i32> {
    // Snapshot under an even `seq` so teardown cannot tear `nr`/`ids` into
    // something like `setuid(0)` after a successful privilege drop.
    let seq = XID_COMMAND.seq.load(Ordering::Acquire);
    if seq & 1 != 0 {
        return None;
    }
    let ids = &XID_COMMAND.ids;
    let nr = XID_COMMAND.nr.load(Ordering::Acquire);
    if nr == 0 {
        return None;
    }
    let a = ids[0].load(Ordering::Acquire);
    let b = ids[1].load(Ordering::Acquire);
    let c = ids[2].load(Ordering::Acquire);
    if XID_COMMAND.seq.load(Ordering::Acquire) != seq
        || XID_COMMAND.nr.load(Ordering::Acquire) != nr
    {
        return None;
    }
    // SAFETY: the broadcaster stored a credential syscall number and its
    // integer arguments; none of them is a pointer except for `setgroups`,
    // whose list the broadcaster keeps alive until every handler finished.
    let raw = unsafe { syscall3(nr, a, b, c) };
    Some(match decode(raw) {
        Ok(_) => 0,
        Err(e) => e.0,
    })
}

fn setxid_ack_pending() {
    if XID_COMMAND.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
        futex_wake(&XID_COMMAND.pending, 1);
    }
}

unsafe extern "C" fn sigsetxid_handler(sig: c_int, info: *mut siginfo_t, _uctx: *mut c_void) {
    if !internal_signal_from_self(sig, info, SIGSETXID) {
        return;
    }
    // Idle / cleared broadcast: ignore rogue same-process `tgkill` of signal 33.
    if XID_COMMAND.nr.load(Ordering::Acquire) == 0 {
        return;
    }
    let rec_ptr = current_thread_record_signal_safe();
    if !rec_ptr.is_null() {
        // SAFETY: the calling thread's record outlives its own handler.
        let rec = unsafe { &*rec_ptr };
        let prev = rec.xid_state.fetch_and(!XID_MARKED, Ordering::AcqRel);
        if prev & XID_MARKED == 0 {
            // Not marked for this broadcast (duplicate / rogue delivery).
            return;
        }
        futex_wake(&rec.xid_state, 1);
    } else {
        // Foreign / raw-`clone` task: claim *this* tid's ticket only.
        let tid = crate::unistd::gettid();
        if !orphan_ticket_claim(tid) {
            return;
        }
    }
    if let Some(err) = run_xid_command() {
        setxid_record_error(err);
    }
    setxid_ack_pending();
}

fn ensure_setxid_handler() {
    // Mirror [`ensure_cancel_handler`]: waiters must not spin forever on `!= 2`,
    // and a failed install must not latch as armed (default terminate on SIGSETXID).
    loop {
        match SETXID_HANDLER_INIT.load(Ordering::Acquire) {
            2 => return,
            0 if SETXID_HANDLER_INIT
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok() =>
            {
                let kact = CancelKernelSigAction {
                    handler: sigsetxid_handler as *const () as usize,
                    flags: (SA_SIGINFO | SA_RESTORER | SA_RESTART) as c_uint as c_ulong,
                    restorer: purelibc_restore_rt,
                    mask: 0,
                };
                // SAFETY: `kact` is a valid kernel `rt_sigaction` descriptor for internal `SIGSETXID`.
                let raw = unsafe {
                    syscall4(
                        nr::RT_SIGACTION,
                        SIGSETXID as usize,
                        (&raw const kact) as usize,
                        0,
                        core::mem::size_of::<u64>(),
                    )
                };
                if decode(raw).is_ok() {
                    SETXID_HANDLER_INIT.store(2, Ordering::Release);
                } else {
                    SETXID_HANDLER_INIT.store(0, Ordering::Release);
                }
                return;
            }
            1 => {
                while SETXID_HANDLER_INIT.load(Ordering::Acquire) == 1 {
                    core::hint::spin_loop();
                }
            }
            _ => core::hint::spin_loop(),
        }
    }
}

/// Keeps an exiting thread out of later broadcasts, first serving one that
/// already chose it so the broadcaster never waits on a dead thread.
fn setxid_exit_barrier(rec: &ThreadRecord) {
    loop {
        let state = rec.xid_state.load(Ordering::Acquire);
        if state & XID_MARKED != 0 {
            let _ = futex_wait(&rec.xid_state, state, None);
            continue;
        }
        if rec
            .xid_state
            .compare_exchange(
                state,
                state | XID_EXITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            return;
        }
    }
}

/// Thread id of a registered record that can still run a handler, or `None`.
fn setxid_target_tid(rec: &ThreadRecord) -> Option<c_int> {
    let tid = if rec.is_main {
        crate::unistd::getpid()
    } else {
        rec.tid_futex.load(Ordering::Acquire)
    };
    // `tid > 0`: allow PID 1's main thread (`tid == 1`). Rejecting `<= 1`
    // would skip credential changes on init while still returning success.
    (tid > 0).then_some(tid)
}

/// Calls `f` for every record of a live thread other than the caller.
fn for_each_other_thread(reg: &Registry, me: *mut ThreadRecord, mut f: impl FnMut(&ThreadRecord)) {
    let main = MAIN_RECORD.as_ptr();
    if !core::ptr::eq(me, main) {
        // SAFETY: the static main record is always valid.
        f(unsafe { &*main });
    }
    for &slot in &reg.active {
        let ptr = slot as *mut ThreadRecord;
        if slot != 0 && !core::ptr::eq(ptr, me) && !core::ptr::eq(ptr, main) {
            // SAFETY: records in `active` stay allocated while `REGISTRY` is held.
            f(unsafe { &*ptr });
        }
    }
    // Foreign / lazily registered threads live in `active_tids` even when an
    // earlier path failed to park them in `active`.
    for &(tid, ptr) in &reg.active_tids {
        if tid == 0 || ptr == 0 {
            continue;
        }
        let p = ptr as *mut ThreadRecord;
        if core::ptr::eq(p, me) || core::ptr::eq(p, main) || reg.contains_active(ptr) {
            continue;
        }
        // SAFETY: `register_tid` keeps the record alive while the registry is held.
        f(unsafe { &*p });
    }
}

/// Sends `SIGSETXID` to `rec` if it is still owed one; `Err(())` asks the
/// caller to retry later because the kernel's signal queue was full.
fn setxid_signal_thread(rec: &ThreadRecord, pid: c_int) -> Result<bool, ()> {
    if rec.xid_state.load(Ordering::Acquire) & (XID_MARKED | XID_SIGNALLED) != XID_MARKED {
        return Ok(false);
    }
    let Some(tid) = setxid_target_tid(rec) else {
        return Ok(false);
    };
    XID_COMMAND.pending.fetch_add(1, Ordering::AcqRel);
    // SAFETY: `tgkill` takes no pointer arguments.
    let raw = unsafe { syscall3(nr::TGKILL, pid as usize, tid as usize, SIGSETXID as usize) };
    match decode(raw) {
        Ok(_) => {
            rec.xid_state.fetch_or(XID_SIGNALLED, Ordering::AcqRel);
            Ok(true)
        }
        Err(e) => {
            if XID_COMMAND.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
                futex_wake(&XID_COMMAND.pending, 1);
            }
            if e.0 == EAGAIN {
                Err(())
            } else if e.0 == ESRCH {
                Ok(false)
            } else {
                // Live registered sibling rejected the signal (e.g. EPERM) —
                // continuing would leave mixed credentials after `direct()`.
                crate::stdlib::abort();
            }
        }
    }
}

/// Signals a kernel task that is not in the pthread registry (raw `clone` /
/// foreign runtime). The shared `SIGSETXID` handler still runs the credential
/// syscall; `pending` plus a per-tid orphan ticket account for the reply.
fn setxid_signal_orphan(pid: c_int, tid: c_int) -> Result<bool, ()> {
    if !orphan_ticket_issue(tid) {
        // Ticket table exhausted — fail closed rather than signal without a claim.
        crate::stdlib::abort();
    }
    XID_COMMAND.pending.fetch_add(1, Ordering::AcqRel);
    // SAFETY: `tgkill` takes no pointer arguments.
    let raw = unsafe { syscall3(nr::TGKILL, pid as usize, tid as usize, SIGSETXID as usize) };
    match decode(raw) {
        Ok(_) => Ok(true),
        Err(e) => {
            let _ = orphan_ticket_claim(tid);
            if XID_COMMAND.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
                futex_wake(&XID_COMMAND.pending, 1);
            }
            if e.0 == EAGAIN { Err(()) } else { Ok(false) }
        }
    }
}

fn parse_decimal_tid(name: &[u8]) -> Option<c_int> {
    if name.is_empty() || name.len() > 10 {
        return None;
    }
    let mut n: u32 = 0;
    for &b in name {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    c_int::try_from(n).ok().filter(|&t| t > 0)
}

/// Returns whether `tid` appears under `/proc/self/task`.
///
/// `None` means the listing could not be opened (caller must not treat the
/// task as dead). `Some(false)` is positive evidence the tid is gone.
pub(crate) fn kernel_tid_present(tid: c_int) -> Option<bool> {
    if tid <= 0 {
        return Some(false);
    }
    let mut found = false;
    if !for_each_kernel_tid(|t| {
        if t == tid {
            found = true;
        }
    }) {
        return None;
    }
    Some(found)
}

/// Invokes `f` for every tid under `/proc/self/task`. Returns `false` when the
/// listing cannot be opened (caller must fail closed if siblings may exist).
fn for_each_kernel_tid(mut f: impl FnMut(c_int)) -> bool {
    // SAFETY: literal path; raw open avoids errno TLS while setxid holds locks.
    let dirfd = match decode(unsafe {
        syscall4(
            nr::OPENAT,
            crate::fcntl::AT_FDCWD as usize,
            c"/proc/self/task".as_ptr() as usize,
            (crate::fcntl::O_RDONLY | crate::fcntl::O_DIRECTORY | crate::fcntl::O_CLOEXEC) as usize,
            0,
        )
    }) {
        Ok(fd) => fd as c_int,
        Err(_) => return false,
    };
    let mut buf = [0u8; 1024];
    loop {
        // SAFETY: `buf` is writable for its full length.
        let n = match decode(unsafe {
            syscall3(
                nr::GETDENTS64,
                dirfd as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
            )
        }) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => {
                // SAFETY: `dirfd` was opened above for this listing.
                let _ = unsafe { syscall1(nr::CLOSE, dirfd as usize) };
                return false;
            }
        };
        let mut off = 0usize;
        while off + 19 < n {
            let reclen = usize::from(u16::from_ne_bytes([buf[off + 16], buf[off + 17]]));
            if reclen == 0 || off + reclen > n {
                // Truncated/corrupt dent — refuse to claim a complete task list.
                // SAFETY: `dirfd` was opened above for this listing.
                let _ = unsafe { syscall1(nr::CLOSE, dirfd as usize) };
                return false;
            }
            let name_start = off + 19;
            let name_end = off + reclen;
            let raw_name = &buf[name_start..name_end];
            let name_len = raw_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_name.len());
            let name = &raw_name[..name_len];
            if name != b"."
                && name != b".."
                && let Some(tid) = parse_decimal_tid(name)
            {
                f(tid);
            }
            off += reclen;
        }
    }
    // SAFETY: `dirfd` was opened above for this listing.
    let _ = unsafe { syscall1(nr::CLOSE, dirfd as usize) };
    true
}

/// Waits for `XID_COMMAND.pending` to reach zero. Returns `false` on timeout
/// so the broadcaster can fail closed instead of hanging under the create gate.
fn setxid_wait_pending() -> bool {
    let mut waited_ns: i64 = 0;
    // Five seconds is generous for every sibling to run the handler once.
    const LIMIT_NS: i64 = 5_000_000_000;
    const SLICE: timespec = timespec {
        tv_sec: 0,
        tv_nsec: 100_000_000,
    };
    loop {
        let left = XID_COMMAND.pending.load(Ordering::Acquire);
        if left == 0 {
            return true;
        }
        let _ = futex_wait(&XID_COMMAND.pending, left, Some(&SLICE));
        waited_ns = waited_ns.saturating_add(SLICE.tv_nsec);
        if waited_ns >= LIMIT_NS && XID_COMMAND.pending.load(Ordering::Acquire) != 0 {
            return false;
        }
    }
}

/// True when `tid` belongs to a record `for_each_other_thread` would visit
/// (or is the caller).
fn setxid_tid_known(reg: &Registry, me: *mut ThreadRecord, tid: c_int) -> bool {
    if tid == crate::unistd::gettid() {
        return true;
    }
    let mut known = false;
    for_each_other_thread(reg, me, |rec| {
        if setxid_target_tid(rec) == Some(tid) {
            known = true;
        }
    });
    known
}

/// Identity cookie for a live task: `/proc/self/task/<tid>` inode. Survives
/// tid-number reuse after exit+`clone` (same tid, new task_struct → new ino).
pub(crate) fn task_cookie(tid: c_int) -> Option<u64> {
    setxid_task_cookie(tid)
}

/// Identity cookie for a live task: `/proc/self/task/<tid>` inode. Survives
/// tid-number reuse after exit+`clone` (same tid, new task_struct → new ino).
fn setxid_task_cookie(tid: c_int) -> Option<u64> {
    let mut path = [0u8; 64];
    let prefix = b"/proc/self/task/";
    path[..prefix.len()].copy_from_slice(prefix);
    let mut n = tid as u32;
    let mut digits = [0u8; 10];
    let mut d = 0usize;
    loop {
        digits[d] = b'0' + (n % 10) as u8;
        d += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if prefix.len() + d >= path.len() {
        return None;
    }
    let mut pos = prefix.len();
    while d > 0 {
        d -= 1;
        path[pos] = digits[d];
        pos += 1;
    }
    path[pos] = 0;
    // SAFETY: `path` is a NUL-terminated `/proc/self/task/<tid>`.
    let fd = match decode(unsafe {
        syscall4(
            nr::OPENAT,
            crate::fcntl::AT_FDCWD as usize,
            path.as_ptr() as usize,
            (crate::fcntl::O_RDONLY | crate::fcntl::O_DIRECTORY | crate::fcntl::O_CLOEXEC) as usize,
            0,
        )
    }) {
        Ok(fd) => fd as c_int,
        Err(_) => return None,
    };
    let mut st = crate::types::stat::default();
    // SAFETY: `fd` open; `st` writable.
    let rc = unsafe { crate::sys::stat::fstat(fd, &raw mut st) };
    // SAFETY: `fd` opened above.
    let _ = unsafe { syscall1(nr::CLOSE, fd as usize) };
    if rc != 0 {
        return None;
    }
    Some(st.st_ino)
}

fn setxid_orphan_tracked(signaled: &[(c_int, u64)], tid: c_int, cookie: u64) -> bool {
    signaled.iter().any(|&(t, c)| t == tid && c == cookie)
}

fn setxid_orphan_remember(
    signaled: &mut [(c_int, u64)],
    len: &mut usize,
    tid: c_int,
    cookie: u64,
) -> bool {
    if setxid_orphan_tracked(&signaled[..*len], tid, cookie) {
        return true;
    }
    if *len >= signaled.len() {
        return false;
    }
    signaled[*len] = (tid, cookie);
    *len += 1;
    true
}

/// Runs credential system call `nr` with `ids` on every thread of the process
/// (`set*id(2)` with POSIX per-process semantics). Returns the C result and
/// sets `errno` on failure.
pub(crate) fn setxid(nr: usize, ids: [usize; 3]) -> c_int {
    // SAFETY: credential system calls take integer ids (or, for `setgroups`,
    // a list the caller keeps alive across this call).
    let direct = || unsafe { syscall3(nr, ids[0], ids[1], ids[2]) };
    // Take the create gate before sampling the thread count so `pthread_create`
    // cannot clone a sibling that still holds the old credentials after a
    // single-thread fast-path `set*id`.
    let _gate = CreateGateExclusive::enter();
    // A sibling that could not be registered must never be left on old creds.
    if UNTRACKED_SIBLING_THREADS.load(Ordering::Acquire) {
        crate::errno::set_errno(EAGAIN);
        return -1;
    }
    // Resolved before `REGISTRY` is held: an uncached lookup takes that lock.
    let me = current_thread_record();
    // Fast path only when every known task is this one *and* `/proc` agrees
    // (raw `clone` siblings are invisible to the registry alone).
    {
        let reg = REGISTRY.lock();
        let only_me = ACTIVE_THREAD_COUNT.load(Ordering::Acquire) <= 1
            && !reg
                .active
                .iter()
                .any(|&p| p != 0 && !core::ptr::eq(p as *mut ThreadRecord, me))
            && !reg
                .active_tids
                .iter()
                .any(|&(tid, p)| tid != 0 && p != 0 && !core::ptr::eq(p as *mut ThreadRecord, me));
        if only_me {
            let me_tid = crate::unistd::gettid();
            let mut kernel_tasks = 0usize;
            let mut saw_me = false;
            let listed = for_each_kernel_tid(|tid| {
                kernel_tasks += 1;
                if tid == me_tid {
                    saw_me = true;
                }
            });
            if listed && kernel_tasks == 1 && saw_me {
                // Confirm scan: a raw `clone` may have landed between the first
                // count and `direct()`. Require exactly this tid again.
                let mut confirm = 0usize;
                let mut confirm_me = false;
                let listed2 = for_each_kernel_tid(|tid| {
                    confirm += 1;
                    if tid == me_tid {
                        confirm_me = true;
                    }
                });
                if listed2 && confirm == 1 && confirm_me {
                    // Last-chance scan immediately before `direct()`.
                    let mut last = 0usize;
                    let mut last_me = false;
                    let listed3 = for_each_kernel_tid(|tid| {
                        last += 1;
                        if tid == me_tid {
                            last_me = true;
                        }
                    });
                    if listed3 && last == 1 && last_me {
                        // Block signals so a handler on this thread cannot
                        // `clone` between the final census and `direct()`.
                        let oldmask = crate::signal::block_all_signals_raw();
                        let mut last2 = 0usize;
                        let mut last2_me = false;
                        let listed4 = for_each_kernel_tid(|tid| {
                            last2 += 1;
                            if tid == me_tid {
                                last2_me = true;
                            }
                        });
                        if listed4 && last2 == 1 && last2_me {
                            let raw = direct();
                            // Post-`direct()`: a raw `clone` in the last gap
                            // would keep old credentials — abort.
                            let mut post = 0usize;
                            let mut post_me = false;
                            let listed5 = for_each_kernel_tid(|tid| {
                                post += 1;
                                if tid == me_tid {
                                    post_me = true;
                                }
                            });
                            crate::signal::set_signal_mask_raw(oldmask);
                            if !listed5 || post != 1 || !post_me {
                                crate::stdlib::abort();
                            }
                            return crate::ret_c_int(raw);
                        }
                        crate::signal::set_signal_mask_raw(oldmask);
                        if !listed4 || last2 == 0 {
                            crate::errno::set_errno(EAGAIN);
                            return -1;
                        }
                        // Sibling under the blocked window — fall through to broadcast.
                    }
                    if !listed3 || last == 0 {
                        crate::errno::set_errno(EAGAIN);
                        return -1;
                    }
                    // Sibling appeared — fall through to the broadcast path.
                }
                if !listed2 {
                    crate::errno::set_errno(EAGAIN);
                    return -1;
                }
                // Empty listing, wrong tid, or sibling — fall through / retry.
                if confirm == 0 {
                    crate::errno::set_errno(EAGAIN);
                    return -1;
                }
                // Sibling appeared — fall through to the broadcast path.
            } else if listed && kernel_tasks > 1 {
                // Fall through to the broadcast path for foreign siblings.
            } else if listed && (kernel_tasks == 0 || !saw_me) {
                // Empty or foreign-only listing cannot prove single-threaded.
                crate::errno::set_errno(EAGAIN);
                return -1;
            } else if !listed {
                // No `/proc`: cannot prove absence of raw-`clone` siblings.
                // Same fail-closed policy as the multi-thread preflight below.
                crate::errno::set_errno(EAGAIN);
                return -1;
            }
        }
    }
    ensure_setxid_handler();
    // Fail closed: signalling SIGSETXID without a handler terminates the process.
    if SETXID_HANDLER_INIT.load(Ordering::Acquire) != 2 {
        crate::errno::set_errno(EAGAIN);
        return -1;
    }
    // Prove we can enumerate kernel tasks *before* any thread's credentials
    // change. Without `/proc/self/task`, foreign raw-`clone` siblings would be
    // invisible after a registry-only broadcast.
    if !for_each_kernel_tid(|_| {}) {
        crate::errno::set_errno(EAGAIN);
        return -1;
    }
    let reg = REGISTRY.lock();
    let pid = crate::unistd::getpid();

    // Publish a stable (even-seq) command before any sibling is signaled.
    if XID_COMMAND.seq.load(Ordering::Acquire) & 1 != 0 {
        XID_COMMAND.seq.fetch_add(1, Ordering::Release);
    }
    for (slot, id) in XID_COMMAND.ids.iter().zip(ids) {
        slot.store(id, Ordering::Release);
    }
    XID_COMMAND.error.store(-1, Ordering::Release);
    XID_COMMAND.pending.store(0, Ordering::Release);
    orphan_tickets_clear();
    XID_COMMAND.nr.store(nr, Ordering::Release);

    for_each_other_thread(&reg, me, |rec| {
        let mut state = rec.xid_state.load(Ordering::Acquire);
        while state & XID_EXITING == 0 {
            match rec.xid_state.compare_exchange_weak(
                state,
                state | XID_MARKED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(now) => state = now,
            }
        }
    });

    let mut backoff_ns: core::ffi::c_long = 1_000;
    loop {
        let mut signalled = false;
        let mut retry = false;
        for_each_other_thread(&reg, me, |rec| match setxid_signal_thread(rec, pid) {
            Ok(sent) => signalled |= sent,
            Err(()) => retry = true,
        });
        if !setxid_wait_pending() {
            // A marked sibling never ran the handler — mixed credentials risk.
            crate::stdlib::abort();
        }
        if retry {
            let delay = timespec {
                tv_sec: 0,
                tv_nsec: backoff_ns,
            };
            // SAFETY: `delay` is a valid relative `timespec`; no remainder is requested.
            let _ = unsafe {
                syscall4(
                    nr::CLOCK_NANOSLEEP,
                    CLOCK_MONOTONIC as usize,
                    0,
                    (&raw const delay) as usize,
                    0,
                )
            };
            if backoff_ns < 65_536_000 {
                backoff_ns *= 2;
            }
            signalled = true;
        }
        if !signalled {
            break;
        }
    }

    // Cover raw-`clone` / foreign siblings. Track (tid, task-inode) so a tid
    // reused by a new clone after exit is re-signaled (same number, new cookie).
    let mut signaled_orphans = [(0i32, 0u64); 512];
    let mut signaled_orphan_len = 0usize;
    let mut orphan_rounds = 0u8;
    loop {
        let mut signalled = false;
        let mut retry = false;
        let mut saw_new_unknown = false;
        let listed = for_each_kernel_tid(|tid| {
            if setxid_tid_known(&reg, me, tid) {
                return;
            }
            let Some(cookie) = setxid_task_cookie(tid) else {
                // Live in the listing but cookie unreadable — fail closed next.
                saw_new_unknown = true;
                retry = true;
                return;
            };
            if setxid_orphan_tracked(&signaled_orphans[..signaled_orphan_len], tid, cookie) {
                return;
            }
            saw_new_unknown = true;
            match setxid_signal_orphan(pid, tid) {
                Ok(true) => {
                    signalled = true;
                    if !setxid_orphan_remember(
                        &mut signaled_orphans,
                        &mut signaled_orphan_len,
                        tid,
                        cookie,
                    ) {
                        crate::stdlib::abort();
                    }
                }
                Ok(false) => {
                    // ESRCH (exited between list and tgkill) is fine. A live
                    // task that rejected the signal (EPERM, …) is not.
                    if setxid_task_cookie(tid).is_some() {
                        crate::stdlib::abort();
                    }
                }
                Err(()) => retry = true,
            }
        });
        if !listed {
            crate::stdlib::abort();
        }
        if !setxid_wait_pending() {
            crate::stdlib::abort();
        }
        if retry {
            signalled = true;
        }
        orphan_rounds = orphan_rounds.saturating_add(1);
        if !signalled && !saw_new_unknown {
            // Final `/proc` rescan: a raw-`clone` birth between the last signal
            // and `direct()` must not keep old credentials.
            let mut born = false;
            let confirm = for_each_kernel_tid(|tid| {
                if setxid_tid_known(&reg, me, tid) {
                    return;
                }
                let Some(cookie) = setxid_task_cookie(tid) else {
                    born = true;
                    return;
                };
                if !setxid_orphan_tracked(&signaled_orphans[..signaled_orphan_len], tid, cookie) {
                    born = true;
                }
            });
            if !confirm {
                crate::stdlib::abort();
            }
            if !born {
                break;
            }
            // New sibling appeared — keep sweeping.
        }
        if orphan_rounds >= 64 {
            crate::stdlib::abort();
        }
    }

    for_each_other_thread(&reg, me, |rec| {
        let before = rec
            .xid_state
            .fetch_and(!(XID_MARKED | XID_SIGNALLED), Ordering::AcqRel);
        if before & XID_MARKED != 0 {
            futex_wake(&rec.xid_state, 1);
        }
    });

    // Pre-`direct()` census under a full signal block (handler on this thread
    // cannot `clone`), then an immediate second census, then `direct()`, then a
    // post-`direct()` census. A raw-`clone` sibling that slips the window keeps
    // old credentials — abort rather than continue with mixed uids/gids.
    // Tracked orphans that already ran the handler are accounted, not "born".
    let oldmask = crate::signal::block_all_signals_raw();
    let orphans = &signaled_orphans[..signaled_orphan_len];
    let census_ok = |orphans: &[(c_int, u64)]| {
        let mut born = false;
        let confirm = for_each_kernel_tid(|tid| {
            if setxid_tid_known(&reg, me, tid) {
                return;
            }
            let Some(cookie) = setxid_task_cookie(tid) else {
                born = true;
                return;
            };
            if !setxid_orphan_tracked(orphans, tid, cookie) {
                born = true;
            }
        });
        confirm && !born
    };
    if !census_ok(orphans) || !census_ok(orphans) {
        crate::signal::set_signal_mask_raw(oldmask);
        crate::stdlib::abort();
    }

    let raw = direct();
    if !census_ok(orphans) {
        crate::signal::set_signal_mask_raw(oldmask);
        crate::stdlib::abort();
    }
    crate::signal::set_signal_mask_raw(oldmask);
    let err = match decode(raw) {
        Ok(_) => 0,
        Err(e) => e.0,
    };
    setxid_record_error(err);
    // Odd seq → handlers must not apply a torn snapshot; then scrub words.
    XID_COMMAND.seq.fetch_add(1, Ordering::Release);
    XID_COMMAND.nr.store(0, Ordering::Release);
    for slot in &XID_COMMAND.ids {
        slot.store(0, Ordering::Release);
    }
    orphan_tickets_clear();
    XID_COMMAND.seq.fetch_add(1, Ordering::Release);
    drop(reg);
    crate::ret_c_int(raw)
}

fn ensure_robust_list(rec: &ThreadRecord) {
    if rec.robust_registered.load(Ordering::Acquire) {
        return;
    }
    let head_addr = (&raw const rec.robust_head.list) as usize;
    rec.robust_head
        .list
        .next
        .store(head_addr, Ordering::Release);
    rec.robust_head.list_op_pending.store(0, Ordering::Release);
    // SAFETY: `rec.robust_head` stays live for the lifetime of this thread.
    let raw = unsafe {
        syscall2(
            nr::SET_ROBUST_LIST,
            (&raw const rec.robust_head) as usize,
            core::mem::size_of::<RobustListHead>(),
        )
    };
    if decode(raw).is_ok() {
        rec.robust_registered.store(true, Ordering::Release);
    }
}

fn robust_list_push(rec: &ThreadRecord, m: &MutexRepr) {
    let head_node = (&raw const rec.robust_head.list) as usize;
    let node_addr = (&raw const m.robust_next) as usize;
    let first = rec.robust_head.list.next.load(Ordering::Acquire);
    let first = if first == 0 { head_node } else { first };
    m.robust_next.store(first, Ordering::Release);
    m.robust_prev.store(head_node, Ordering::Release);
    if first != head_node {
        // SAFETY: `first` points to `MutexRepr::robust_next`; `robust_prev` sits 8 bytes later.
        let first_prev =
            unsafe { &*((first + core::mem::size_of::<usize>()) as *const AtomicUsize) };
        first_prev.store(node_addr, Ordering::Release);
    }
    rec.robust_head
        .list
        .next
        .store(node_addr, Ordering::Release);
}

fn robust_list_remove(rec: &ThreadRecord, m: &MutexRepr) {
    let head_node = (&raw const rec.robust_head.list) as usize;
    let next = m.robust_next.load(Ordering::Acquire);
    let prev = m.robust_prev.load(Ordering::Acquire);
    if prev != 0 {
        // SAFETY: `prev` points to either `RobustListHead::list.next` or `MutexRepr::robust_next`.
        let prev_next = unsafe { &*(prev as *const AtomicUsize) };
        prev_next.store(next, Ordering::Release);
    }
    if next != 0 && next != head_node {
        // SAFETY: `next` points to `MutexRepr::robust_next`; `robust_prev` sits 8 bytes later.
        let next_prev = unsafe { &*((next + core::mem::size_of::<usize>()) as *const AtomicUsize) };
        next_prev.store(prev, Ordering::Release);
    }
    m.robust_next.store(0, Ordering::Release);
    m.robust_prev.store(0, Ordering::Release);
}

fn run_cleanup_handlers(rec: &ThreadRecord) {
    loop {
        let ptr = rec.cleanup_head.load(Ordering::Acquire) as *mut CleanupNode;
        if ptr.is_null() {
            break;
        }
        // SAFETY: `ptr` points to caller stack `CleanupNode` pushed via `__purelibc_cleanup_push`.
        let (routine, arg, prev) = unsafe { ((*ptr).routine, (*ptr).arg, (*ptr).prev) };
        rec.cleanup_head.store(prev as usize, Ordering::Release);
        if let Some(f) = routine {
            // SAFETY: caller supplied cleanup callback and argument.
            unsafe { f(arg) };
        }
    }
}

#[inline]
fn page_size() -> usize {
    4096
}

#[inline]
fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

/// Resources detached from `REGISTRY` that must be released **without** holding
/// `REGISTRY` (avoids HEAP↔REGISTRY ABBA with `fork`).
#[derive(Clone, Copy)]
struct RetiredReclaim {
    map_base: *mut c_void,
    map_size: size_t,
    tls_base: *mut c_void,
    tls_len: size_t,
    rec_ptr: usize,
}

/// Detaches finished retired threads from `reg` into `out` (registry bookkeeping only).
///
/// # Safety
///
/// Caller holds `REGISTRY`. Returned reclaim entries must be passed to
/// [`reclaim_retired_outside_registry`] after the lock is dropped.
unsafe fn drain_retired_locked(reg: &mut Registry, out: &mut [RetiredReclaim]) -> usize {
    let mut n = 0usize;
    for idx in 0..reg.retired.len() {
        if n >= out.len() {
            break;
        }
        let ptr = reg.retired[idx];
        if ptr == 0 {
            continue;
        }
        // SAFETY: `ptr` is a retired `ThreadRecord` awaiting kernel `CLONE_CHILD_CLEARTID`.
        let rec = unsafe { &*(ptr as *const ThreadRecord) };
        if rec.tid_futex.load(Ordering::Acquire) == 0 {
            reg.retired[idx] = 0;
            reg.remove_active(ptr);
            out[n] = RetiredReclaim {
                map_base: rec.map_base,
                map_size: rec.map_size,
                tls_base: rec.tls_base,
                tls_len: rec.tls_len,
                rec_ptr: ptr,
            };
            n += 1;
        }
    }
    n
}

/// Frees stacks/TLS/`ThreadRecord`s collected by [`drain_retired_locked`].
///
/// # Safety
///
/// Must not be called while holding `REGISTRY`. Each entry was detached under the lock.
unsafe fn reclaim_retired_outside_registry(items: &[RetiredReclaim]) {
    for it in items {
        if !it.map_base.is_null() && it.map_size > 0 {
            // SAFETY: thread has terminated (`tid_futex == 0`), so its stack is unused.
            let _ = unsafe { crate::sys::mman::munmap(it.map_base, it.map_size) };
        }
        // SAFETY: thread has terminated; TLS block is unused.
        unsafe { purelibc_arch::tls::free_thread_tls(it.tls_base, it.tls_len) };
        // SAFETY: clear magic before free so stale TCB caches fail validation.
        unsafe {
            let rec = it.rec_ptr as *mut ThreadRecord;
            (*rec).self_magic = 0;
            free(it.rec_ptr as *mut c_void);
        };
    }
}

fn drain_and_reclaim_retired() {
    let mut batch = [RetiredReclaim {
        map_base: null_mut(),
        map_size: 0,
        tls_base: null_mut(),
        tls_len: 0,
        rec_ptr: 0,
    }; 16];
    let n = {
        let mut reg = REGISTRY.lock();
        // SAFETY: caller does not hold HEAP; reclaim runs after unlock.
        unsafe { drain_retired_locked(&mut reg, &mut batch) }
    };
    // SAFETY: entries detached under `REGISTRY`; lock released before HEAP ops.
    unsafe { reclaim_retired_outside_registry(&batch[..n]) };
}

fn bind_self_record(rec: *mut ThreadRecord) {
    purelibc_arch::tls::set_pthread_self(rec as usize);
}

fn record_ptr_valid(p: *mut ThreadRecord) -> bool {
    if p.is_null() || (p as usize) & (core::mem::align_of::<ThreadRecord>() - 1) != 0 {
        return false;
    }
    // SAFETY: alignment checked; `self_magic` is the first field. Hostile/host TLS
    // values almost never match `RECORD_MAGIC`.
    unsafe { (*p).self_magic == RECORD_MAGIC }
}

fn current_thread_record() -> *mut ThreadRecord {
    let cached = purelibc_arch::tls::get_pthread_self();
    if cached != 0 {
        let p = cached as *mut ThreadRecord;
        if record_ptr_valid(p) {
            return p;
        }
    }
    let tid = crate::unistd::gettid();
    let pid = crate::unistd::getpid();
    if tid == pid {
        let main = MAIN_RECORD.as_ptr();
        bind_self_record(main);
        return main;
    }

    let existing = REGISTRY.lock().lookup_tid(tid);
    if existing != 0 {
        let p = existing as *mut ThreadRecord;
        bind_self_record(p);
        return p;
    }

    // Lazily track threads created outside `pthread_create` (e.g. host `std::thread`)
    // so `set*id` can broadcast to them. Fail closed if we cannot track them.
    let mem = malloc(core::mem::size_of::<ThreadRecord>()).cast::<ThreadRecord>();
    if mem.is_null() {
        UNTRACKED_SIBLING_THREADS.store(true, Ordering::Release);
        let main = MAIN_RECORD.as_ptr();
        bind_self_record(main);
        return main;
    }
    // SAFETY: `mem` is valid and writable for `ThreadRecord`.
    unsafe {
        ptr::write(mem, ThreadRecord::new_static());
        (*mem).is_main = false;
        // Live tid so `setxid_target_tid` can `tgkill` this task.
        (*mem).tid_futex.store(tid, Ordering::Release);
    }
    {
        let mut reg = REGISTRY.lock();
        if !reg.insert_active(mem as usize) {
            drop(reg);
            // SAFETY: rollback; table full — cannot advertise setxid coverage.
            unsafe { free(mem.cast()) };
            UNTRACKED_SIBLING_THREADS.store(true, Ordering::Release);
            let main = MAIN_RECORD.as_ptr();
            bind_self_record(main);
            return main;
        }
        if !reg.register_tid(tid, mem as usize) {
            reg.remove_active(mem as usize);
            drop(reg);
            // SAFETY: rollback; tid table full.
            unsafe { free(mem.cast()) };
            UNTRACKED_SIBLING_THREADS.store(true, Ordering::Release);
            let main = MAIN_RECORD.as_ptr();
            bind_self_record(main);
            return main;
        }
    }
    ACTIVE_THREAD_COUNT.fetch_add(1, Ordering::AcqRel);
    mark_multithreaded();
    bind_self_record(mem);
    mem
}

/// Signal-safe lookup: TCB cache or main record only — never takes `REGISTRY`.
fn current_thread_record_signal_safe() -> *mut ThreadRecord {
    let cached = purelibc_arch::tls::get_pthread_self();
    if cached != 0 {
        let p = cached as *mut ThreadRecord;
        if record_ptr_valid(p) {
            return p;
        }
    }
    let tid = crate::unistd::gettid();
    let pid = crate::unistd::getpid();
    if tid == pid {
        MAIN_RECORD.as_ptr()
    } else {
        // Non-main without a validated TCB bind: cannot safely take `REGISTRY`.
        null_mut()
    }
}

/// Itanium C++ ABI spelling of [`__cxa_thread_atexit_impl`] (used by
/// `thread_local` destructors in C++ translation units).
///
/// # Safety
///
/// Same contract as [`__cxa_thread_atexit_impl`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __cxa_thread_atexit(
    func: Option<unsafe extern "C" fn(*mut c_void)>,
    obj: *mut c_void,
    dso_handle: *mut c_void,
) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe { __cxa_thread_atexit_impl(func, obj, dso_handle) }
}

/// Registers `func(obj)` to run when the calling thread exits (or, for the main
/// thread, when the process calls `exit`), in reverse registration order.
///
/// `dso_handle` identifies the registering object; its DSO is pinned in the
/// loader until the destructor has run, so `dlclose` cannot unmap `func`.
/// Returns 0 on success, -1 when out of memory.
///
/// # Safety
///
/// `func` must be safe to call with `obj` at thread exit; `dso_handle` is the
/// address of the caller object's `__dso_handle`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __cxa_thread_atexit_impl(
    func: Option<unsafe extern "C" fn(*mut c_void)>,
    obj: *mut c_void,
    dso_handle: *mut c_void,
) -> c_int {
    let Some(func) = func else {
        return -1;
    };
    let node = malloc(core::mem::size_of::<TlsDtorNode>()).cast::<TlsDtorNode>();
    if node.is_null() {
        return -1;
    }
    let module = crate::dlfcn::module_pin_for_addr(dso_handle.cast_const());
    let rec_ptr = current_thread_record();
    // SAFETY: `rec_ptr` is this thread's live record; `node` is a fresh, writable
    // allocation; only this thread mutates its own list.
    unsafe {
        let rec = &*rec_ptr;
        ptr::write(
            node,
            TlsDtorNode {
                func,
                obj,
                module,
                next: ptr::with_exposed_provenance_mut(rec.tls_dtors.load(Ordering::Acquire)),
            },
        );
        rec.tls_dtors
            .store(node.expose_provenance(), Ordering::Release);
    }
    0
}

/// Runs and drops the calling thread's registered TLS destructors, newest
/// first. Destructors registered while this runs are executed as well.
fn run_tls_dtors(rec: &ThreadRecord) {
    loop {
        let head = rec.tls_dtors.load(Ordering::Acquire);
        if head == 0 {
            break;
        }
        let node: *mut TlsDtorNode = ptr::with_exposed_provenance_mut(head);
        // SAFETY: `node` was written by `__cxa_thread_atexit_impl` on this thread
        // and is unlinked before it is freed.
        let (func, obj, module, next) =
            unsafe { ((*node).func, (*node).obj, (*node).module, (*node).next) };
        rec.tls_dtors
            .store(next.expose_provenance(), Ordering::Release);
        // SAFETY: registrant guaranteed `func(obj)` is valid at thread exit; the
        // DSO owning `func` is still pinned.
        unsafe { func(obj) };
        crate::dlfcn::module_unpin(module);
        // SAFETY: `node` came from `malloc` in `__cxa_thread_atexit_impl` and is unlinked.
        unsafe { free(node.cast()) };
    }
}

/// Runs the calling thread's `__cxa_thread_atexit_impl` destructors (used by `exit`).
pub(crate) fn run_current_thread_tls_dtors() {
    let rec_ptr = current_thread_record_signal_safe();
    if !rec_ptr.is_null() {
        // SAFETY: live record of the calling thread.
        run_tls_dtors(unsafe { &*rec_ptr });
    }
}

fn run_key_destructors(rec: &ThreadRecord) {
    for _pass in 0..PTHREAD_DESTRUCTOR_ITERATIONS {
        let mut called_any = false;
        for idx in 0..PTHREAD_KEYS_MAX {
            let val = rec.specific[idx].load(Ordering::Acquire);
            if val == 0 {
                continue;
            }
            let expected_gen = rec.specific_gen[idx].load(Ordering::Acquire);
            let cur_gen = KEY_REGISTRY[idx].generation.load(Ordering::Acquire);
            if cur_gen.is_multiple_of(2) || cur_gen != expected_gen {
                rec.specific[idx].store(0, Ordering::Release);
                continue;
            }
            let dtor = KEY_REGISTRY[idx].destructor.load(Ordering::Acquire);
            if dtor != 0 {
                rec.specific[idx].store(0, Ordering::Release);
                called_any = true;
                // SAFETY: `dtor` is an `unsafe extern "C" fn(*mut c_void)` passed to `pthread_key_create`.
                let func: unsafe extern "C" fn(*mut c_void) = unsafe { core::mem::transmute(dtor) };
                // SAFETY: POSIX passes the thread-specific value to the key destructor.
                unsafe { func(val as *mut c_void) };
            }
        }
        if !called_any {
            break;
        }
    }
}

unsafe extern "C" fn thread_trampoline(arg: *mut c_void) -> ! {
    let rec_ptr = arg.cast::<ThreadRecord>();
    bind_self_record(rec_ptr);
    // Unblock libc-internal signals before any lock the setxid broadcaster may
    // hold. `setxid` waits for `SIGSETXID` handlers while holding `REGISTRY`;
    // if this trampoline kept a full block until after `register_tid`, the
    // broadcaster and the new thread deadlock (pending never drains → abort).
    // Application signals stay blocked so a user handler cannot `fork` while
    // we still hold `REGISTRY` below.
    // All application signals blocked; `SIGCANCEL`/`SIGSETXID` clear in the mask.
    crate::signal::set_signal_mask_raw(!INTERNAL_SIG_MASK);
    let tid = crate::unistd::gettid();
    {
        let mut reg = REGISTRY.lock();
        if !reg.register_tid(tid, rec_ptr as usize) {
            // Still in `active` from the parent; setxid must not fast-path.
            UNTRACKED_SIBLING_THREADS.store(true, Ordering::Release);
        }
    }
    // SAFETY: `rec_ptr` stays live until `pthread_join` or retired drain after exit.
    let rec = unsafe { &*rec_ptr };
    loop {
        let gate = rec.start_gate.load(Ordering::Acquire);
        if gate == 0 {
            break;
        }
        if gate < 0 {
            let mut reg = REGISTRY.lock();
            reg.remove_tid(tid);
            drop(reg);
            // SAFETY: parent failed `sched_setscheduler` and handles cleanup after `tid_futex` clears.
            unsafe {
                loop {
                    let _ = syscall1(nr::EXIT, 0);
                }
            }
        }
        let _ = futex_wait(&rec.start_gate, 1, None);
    }
    // Restore the application mask only after registry/TLS setup. Always keep
    // `SIGCANCEL`/`SIGSETXID` unblocked — a verbatim inherited mask must not
    // re-arm the create-time full block for internals.
    if rec.start_sigmask_set {
        // Linux `rt_sigprocmask` uses `sizeof(kernel_sigset_t)` (== 8), so only
        // the first word of the userspace `[u64; 16]` attr mask is applied.
        crate::signal::set_signal_mask_raw(rec.start_sigmask[0] & !INTERNAL_SIG_MASK);
    } else {
        crate::signal::set_signal_mask_raw(rec.start_inherited_mask & !INTERNAL_SIG_MASK);
    }
    let (func, user_arg) = (rec.start_routine, rec.arg);
    let ret = match func {
        Some(f) => {
            // SAFETY: caller supplied valid entry routine and argument in `pthread_create`.
            unsafe { f(user_arg) }
        }
        None => null_mut(),
    };
    // SAFETY: `rec_ptr` belongs to the calling thread.
    unsafe { pthread_exit_with_record(rec_ptr, ret as usize, tid) };
}

#[inline]
fn futex_wait_shared(addr: &AtomicI32, expected: i32, timeout: Option<&timespec>) -> c_int {
    let tptr = timeout.map_or(0, |t| core::ptr::from_ref(t) as usize);
    // SAFETY: `addr` is a valid 4-byte aligned `AtomicI32`; `tptr` is null or readable `timespec`.
    // Must match the kernel's non-private `CLONE_CHILD_CLEARTID` / `exit_robust_list` wake queue.
    let raw = unsafe {
        syscall6(
            nr::FUTEX,
            addr.as_ptr() as usize,
            FUTEX_WAIT as usize,
            expected as u32 as usize,
            tptr,
            0,
            0,
        )
    };
    match decode(raw) {
        Ok(_) => 0,
        Err(e) => -e.0,
    }
}

#[inline]
fn futex_wait_bitset_shared(
    addr: &AtomicI32,
    expected: i32,
    abs_timeout: &timespec,
    clock_id: clockid_t,
) -> c_int {
    let mut op = FUTEX_WAIT_BITSET;
    if clock_id == CLOCK_REALTIME {
        op |= FUTEX_CLOCK_REALTIME;
    }
    // SAFETY: `addr` and `abs_timeout` are valid and properly aligned.
    let raw = unsafe {
        syscall6(
            nr::FUTEX,
            addr.as_ptr() as usize,
            op as usize,
            expected as u32 as usize,
            core::ptr::from_ref(abs_timeout) as usize,
            0,
            FUTEX_BITSET_MATCH_ANY as usize,
        )
    };
    match decode(raw) {
        Ok(_) => 0,
        Err(e) => -e.0,
    }
}

#[inline]
fn futex_wake_shared(addr: &AtomicI32, count: i32) {
    // SAFETY: `addr` is a valid 4-byte aligned `AtomicI32`.
    let _ = unsafe {
        syscall4(
            nr::FUTEX,
            addr.as_ptr() as usize,
            FUTEX_WAKE as usize,
            count as usize,
            0,
        )
    };
}

#[inline]
pub(crate) fn futex_wait(addr: &AtomicI32, expected: i32, timeout: Option<&timespec>) -> c_int {
    let tptr = timeout.map_or(0, |t| core::ptr::from_ref(t) as usize);
    // SAFETY: `addr` is a valid 4-byte aligned `AtomicI32`; `tptr` is null or readable `timespec`.
    let raw = unsafe {
        syscall6(
            nr::FUTEX,
            addr.as_ptr() as usize,
            (FUTEX_WAIT | FUTEX_PRIVATE_FLAG) as usize,
            expected as u32 as usize,
            tptr,
            0,
            0,
        )
    };
    match decode(raw) {
        Ok(_) => 0,
        Err(e) => -e.0,
    }
}

/// glibc private low-level lock wait (`__lll_lock_wait_private`).
///
/// Spins exchanging `*futex` to `2` until the previous value was `0`, waiting
/// on the futex while the lock is held (`*futex == 2`).
///
/// # Safety
///
/// `futex` must point to a live aligned `i32` used as a private process futex.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __lll_lock_wait_private(futex: *mut c_int) {
    if futex.is_null() {
        return;
    }
    // SAFETY: caller owns a process-private futex word.
    let cell = unsafe { &*(futex as *const AtomicI32) };
    if cell.load(Ordering::Relaxed) == 2 {
        loop {
            let _ = futex_wait(cell, 2, None);
            if cell.swap(2, Ordering::Acquire) == 0 {
                return;
            }
        }
    }
    while cell.swap(2, Ordering::Acquire) != 0 {
        let _ = futex_wait(cell, 2, None);
    }
}

/// glibc private low-level lock wake (`__lll_lock_wake_private`).
///
/// # Safety
///
/// `futex` must point to a live aligned `i32` used as a private process futex.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __lll_lock_wake_private(futex: *mut c_int) {
    if futex.is_null() {
        return;
    }
    // SAFETY: caller owns a process-private futex word.
    let cell = unsafe { &*(futex as *const AtomicI32) };
    futex_wake(cell, 1);
}

#[inline]
fn futex_wake_mode(addr: &AtomicI32, count: i32, shared: bool) {
    if shared {
        futex_wake_shared(addr, count);
    } else {
        futex_wake(addr, count);
    }
}

#[inline]
fn futex_wait_mode(
    addr: &AtomicI32,
    expected: i32,
    timeout: Option<&timespec>,
    shared: bool,
) -> c_int {
    if shared {
        futex_wait_shared(addr, expected, timeout)
    } else {
        futex_wait(addr, expected, timeout)
    }
}

/// Pushes a cleanup handler node onto the calling thread's cleanup stack (`pthread_cleanup_push`).
///
/// # Safety
///
/// `node` must remain valid on the caller's stack until popped by `__purelibc_cleanup_pop`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __purelibc_cleanup_push(
    node: *mut CleanupNode,
    routine: Option<unsafe extern "C" fn(*mut c_void)>,
    arg: *mut c_void,
) {
    if node.is_null() {
        return;
    }
    // SAFETY: `current_thread_record` returns this thread's live `ThreadRecord`.
    let rec = unsafe { &*current_thread_record() };
    let prev = rec.cleanup_head.load(Ordering::Acquire) as *mut CleanupNode;
    // SAFETY: `node` is non-null and writable per macro contract.
    unsafe {
        (*node).routine = routine;
        (*node).arg = arg;
        (*node).prev = prev;
    }
    rec.cleanup_head.store(node as usize, Ordering::Release);
}

/// Pops a cleanup handler node from the calling thread's cleanup stack (`pthread_cleanup_pop`).
///
/// # Safety
///
/// `node` must be the top node previously passed to `__purelibc_cleanup_push`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __purelibc_cleanup_pop(node: *mut CleanupNode, execute: c_int) {
    if node.is_null() {
        return;
    }
    // SAFETY: `current_thread_record` returns this thread's live `ThreadRecord`.
    let rec = unsafe { &*current_thread_record() };
    // SAFETY: `node` is readable per caller contract.
    let (routine, arg, prev) = unsafe { ((*node).routine, (*node).arg, (*node).prev) };
    rec.cleanup_head.store(prev as usize, Ordering::Release);
    if execute != 0
        && let Some(f) = routine
    {
        // SAFETY: caller requested cleanup execution.
        unsafe { f(arg) };
    }
}

/// Runs the GCC `__cleanup__` frame handler (`__pthread_cleanup_routine`).
///
/// # Safety
///
/// `frame` must be null or point to a live [`pthread_cleanup_frame`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __pthread_cleanup_routine(frame: *mut pthread_cleanup_frame) {
    if frame.is_null() {
        return;
    }
    // SAFETY: `frame` is readable per the cleanup-attribute contract.
    let (do_it, routine, arg) =
        unsafe { ((*frame).do_it, (*frame).cancel_routine, (*frame).cancel_arg) };
    if do_it != 0
        && let Some(f) = routine
    {
        // SAFETY: the matching `pthread_cleanup_push` installed a valid handler.
        unsafe { f(arg) };
    }
}

/// Installs a cleanup buffer (`_pthread_cleanup_push`).
///
/// # Safety
///
/// `buffer` must remain valid until the matching `_pthread_cleanup_pop`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _pthread_cleanup_push(
    buffer: *mut CleanupNode,
    routine: Option<unsafe extern "C" fn(*mut c_void)>,
    arg: *mut c_void,
) {
    // SAFETY: same contract as `__purelibc_cleanup_push`.
    unsafe { __purelibc_cleanup_push(buffer, routine, arg) };
}

/// Removes a cleanup buffer (`_pthread_cleanup_pop`).
///
/// # Safety
///
/// See [`_pthread_cleanup_push`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _pthread_cleanup_pop(buffer: *mut CleanupNode, execute: c_int) {
    // SAFETY: same contract as `__purelibc_cleanup_pop`.
    unsafe { __purelibc_cleanup_pop(buffer, execute) };
}

/// Like [`_pthread_cleanup_push`] but forces deferred cancellation
/// (`_pthread_cleanup_push_defer`).
///
/// # Safety
///
/// See [`_pthread_cleanup_push`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _pthread_cleanup_push_defer(
    buffer: *mut CleanupNode,
    routine: Option<unsafe extern "C" fn(*mut c_void)>,
    arg: *mut c_void,
) {
    let mut old_type = 0;
    // SAFETY: `old_type` is a writable stack `c_int`.
    let _ = unsafe { pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, &raw mut old_type) };
    if !buffer.is_null() {
        // SAFETY: `buffer` is writable for one cleanup node.
        unsafe { (*buffer).canceltype = old_type };
    }
    // SAFETY: same contract as `__purelibc_cleanup_push`.
    unsafe { __purelibc_cleanup_push(buffer, routine, arg) };
}

/// Like [`_pthread_cleanup_pop`] but restores the prior cancellation type
/// (`_pthread_cleanup_pop_restore`).
///
/// # Safety
///
/// See [`_pthread_cleanup_push_defer`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _pthread_cleanup_pop_restore(buffer: *mut CleanupNode, execute: c_int) {
    let saved = if buffer.is_null() {
        PTHREAD_CANCEL_DEFERRED
    } else {
        // SAFETY: `buffer` was filled by `_pthread_cleanup_push_defer`.
        unsafe { (*buffer).canceltype }
    };
    // SAFETY: same contract as `__purelibc_cleanup_pop`.
    unsafe { __purelibc_cleanup_pop(buffer, execute) };
    // SAFETY: restoring the prior cancellation type; null `oldtype` is allowed.
    let _ = unsafe { pthread_setcanceltype(saved, core::ptr::null_mut()) };
}

/// Cancellation unwind buffer (`__pthread_unwind_buf_t` / jmp_buf wrapper).
#[repr(C)]
pub struct pthread_unwind_buf {
    /// Saved cleanup chain head at registration time.
    pub priv_cleanup: usize,
    /// Padding to match glibc's larger unwind buffer object.
    pub pad: [usize; 7],
}

/// Registers a cancellation unwind buffer (`__pthread_register_cancel`).
///
/// # Safety
///
/// `buf` must remain valid until [`__pthread_unregister_cancel`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __pthread_register_cancel(buf: *mut pthread_unwind_buf) {
    if buf.is_null() {
        return;
    }
    // SAFETY: `current_thread_record` returns this thread's live record.
    let rec = unsafe { &*current_thread_record() };
    let head = rec.cleanup_head.load(Ordering::Acquire);
    // SAFETY: `buf` is writable per the cleanup-macro contract.
    unsafe { (*buf).priv_cleanup = head };
}

/// Like [`__pthread_register_cancel`] with deferred cancellation
/// (`__pthread_register_cancel_defer`).
///
/// # Safety
///
/// See [`__pthread_register_cancel`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __pthread_register_cancel_defer(buf: *mut pthread_unwind_buf) {
    let mut old_type = 0;
    // SAFETY: `old_type` is a writable stack `c_int`.
    let _ = unsafe { pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, &raw mut old_type) };
    if !buf.is_null() {
        // SAFETY: stash the prior type in unused pad space.
        unsafe { (*buf).pad[0] = old_type as usize };
    }
    // SAFETY: forwarded under this function's contract.
    unsafe { __pthread_register_cancel(buf) };
}

/// Unregisters a cancellation unwind buffer (`__pthread_unregister_cancel`).
///
/// # Safety
///
/// `buf` must have been registered by [`__pthread_register_cancel`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __pthread_unregister_cancel(buf: *mut pthread_unwind_buf) {
    if buf.is_null() {
        return;
    }
    // SAFETY: `current_thread_record` returns this thread's live record.
    let rec = unsafe { &*current_thread_record() };
    // SAFETY: restore the cleanup head saved at registration.
    let head = unsafe { (*buf).priv_cleanup };
    rec.cleanup_head.store(head, Ordering::Release);
}

/// Unregisters and restores cancellation type (`__pthread_unregister_cancel_restore`).
///
/// # Safety
///
/// See [`__pthread_register_cancel_defer`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __pthread_unregister_cancel_restore(buf: *mut pthread_unwind_buf) {
    let saved = if buf.is_null() {
        PTHREAD_CANCEL_DEFERRED
    } else {
        // SAFETY: pad[0] was filled by `__pthread_register_cancel_defer`.
        unsafe { (*buf).pad[0] as c_int }
    };
    // SAFETY: forwarded under this function's contract.
    unsafe { __pthread_unregister_cancel(buf) };
    // SAFETY: restoring the prior cancellation type; null `oldtype` is allowed.
    let _ = unsafe { pthread_setcanceltype(saved, core::ptr::null_mut()) };
}

/// Continues forced unwinding after a cleanup handler (`__pthread_unwind_next`).
///
/// # Safety
///
/// `buf` must be the current unwind buffer; this does not return on cancel paths.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __pthread_unwind_next(_buf: *mut pthread_unwind_buf) -> ! {
    // Without full DWARF/forced-unwind machinery, finish like `pthread_exit(PTHREAD_CANCELED)`.
    pthread_exit(core::ptr::without_provenance_mut(PTHREAD_CANCELED))
}

#[inline]
fn futex_wait_bitset(
    addr: &AtomicI32,
    expected: i32,
    abs_timeout: &timespec,
    clock_id: clockid_t,
) -> c_int {
    let mut op = FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG;
    if clock_id == CLOCK_REALTIME {
        op |= FUTEX_CLOCK_REALTIME;
    }
    // SAFETY: `addr` and `abs_timeout` are valid and properly aligned.
    let raw = unsafe {
        syscall6(
            nr::FUTEX,
            addr.as_ptr() as usize,
            op as usize,
            expected as u32 as usize,
            core::ptr::from_ref(abs_timeout) as usize,
            0,
            FUTEX_BITSET_MATCH_ANY as usize,
        )
    };
    match decode(raw) {
        Ok(_) => 0,
        Err(e) => -e.0,
    }
}

#[inline]
fn futex_wake(addr: &AtomicI32, count: i32) {
    // SAFETY: `addr` is a valid 4-byte aligned `AtomicI32`.
    let _ = unsafe {
        syscall4(
            nr::FUTEX,
            addr.as_ptr() as usize,
            (FUTEX_WAKE | FUTEX_PRIVATE_FLAG) as usize,
            count as usize,
            0,
        )
    };
}

// ---------------------------------------------------------------------------
// Thread attributes
// ---------------------------------------------------------------------------

/// Initializes thread attributes `attr` with default values.
///
/// # Safety
///
/// `attr` must be valid for writes of one `pthread_attr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_init(attr: *mut pthread_attr_t) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    let mut out = pthread_attr_t::default();
    pack_attr(&mut out, ThreadAttr::default());
    // SAFETY: `attr` is non-null and writable.
    unsafe { *attr = out };
    0
}

/// Destroys thread attributes `attr`.
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_attr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_destroy(attr: *mut pthread_attr_t) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid per the caller contract.
    let ref_attr = unsafe { &mut *attr };
    let mut cfg = unpack_attr(ref_attr);
    free_attr_owned(&mut cfg);
    pack_attr(ref_attr, cfg);
    0
}

/// Releases the heap affinity mask and extension owned by `cfg`.
fn free_attr_owned(cfg: &mut ThreadAttr) {
    if cfg.cpuset != 0 {
        // SAFETY: the mask was allocated by `pthread_attr_setaffinity_np`.
        unsafe { crate::interpose::free(core::ptr::with_exposed_provenance_mut(cfg.cpuset)) };
        cfg.cpuset = 0;
        cfg.cpusetsize = 0;
    }
    if cfg.extension != 0 {
        // SAFETY: the extension was allocated by `ensure_attr_extension`.
        unsafe { crate::interpose::free(core::ptr::with_exposed_provenance_mut(cfg.extension)) };
        cfg.extension = 0;
    }
}

/// Affinity size of `cfg`, reading through the extension when word 6 was borrowed.
fn attr_cpusetsize(cfg: &ThreadAttr) -> usize {
    if cfg.extension != 0 {
        // SAFETY: `extension` is a live `AttrExtension` owned by the attribute.
        unsafe { (*core::ptr::with_exposed_provenance::<AttrExtension>(cfg.extension)).cpusetsize }
    } else {
        cfg.cpusetsize
    }
}

/// Ensures `cfg.extension` points at a live [`AttrExtension`], mirroring `cpusetsize`.
fn ensure_attr_extension(cfg: &mut ThreadAttr) -> Result<*mut AttrExtension, c_int> {
    if cfg.extension != 0 {
        // SAFETY: existing extension owned by the attribute.
        return Ok(core::ptr::with_exposed_provenance_mut(cfg.extension));
    }
    // SAFETY: plain heap allocation of one `AttrExtension`.
    let ext = unsafe {
        crate::interpose::malloc(core::mem::size_of::<AttrExtension>()).cast::<AttrExtension>()
    };
    if ext.is_null() {
        return Err(ENOMEM);
    }
    // SAFETY: freshly allocated, writable for one `AttrExtension`.
    unsafe {
        ptr::write(
            ext,
            AttrExtension {
                cpusetsize: cfg.cpusetsize,
                ..AttrExtension::default()
            },
        );
    }
    cfg.extension = ext.expose_provenance();
    Ok(ext)
}

/// Sets the CPU affinity mask new threads created with `attr` start with
/// (`pthread_attr_setaffinity_np`, GNU). A null mask or zero size clears it.
///
/// # Safety
///
/// `attr` must be an initialised attribute object; `cpuset` must be readable for
/// `cpusetsize` bytes when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_setaffinity_np(
    attr: *mut pthread_attr_t,
    cpusetsize: size_t,
    cpuset: *const c_void,
) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid per the caller contract.
    let ref_attr = unsafe { &mut *attr };
    let mut cfg = unpack_attr(ref_attr);
    if cpuset.is_null() || cpusetsize == 0 {
        if cfg.cpuset != 0 {
            // SAFETY: owned allocation from an earlier call.
            unsafe { crate::interpose::free(core::ptr::with_exposed_provenance_mut(cfg.cpuset)) };
        }
        cfg.cpuset = 0;
        cfg.cpusetsize = 0;
        if cfg.extension != 0 {
            // SAFETY: live extension owned by the attribute.
            unsafe {
                (*core::ptr::with_exposed_provenance_mut::<AttrExtension>(cfg.extension))
                    .cpusetsize = 0;
            }
        }
        pack_attr(ref_attr, cfg);
        return 0;
    }
    // SAFETY: plain allocation (a reallocation when resizing); failure is handled below.
    let copy = unsafe {
        crate::interpose::realloc(
            core::ptr::with_exposed_provenance_mut(cfg.cpuset),
            cpusetsize,
        )
    };
    if copy.is_null() {
        return ENOMEM;
    }
    // SAFETY: `copy` holds `cpusetsize` bytes and `cpuset` is readable for as many.
    unsafe { core::ptr::copy_nonoverlapping(cpuset.cast::<u8>(), copy.cast::<u8>(), cpusetsize) };
    cfg.cpuset = copy.expose_provenance();
    cfg.cpusetsize = cpusetsize;
    if cfg.extension != 0 {
        // SAFETY: live extension owned by the attribute.
        unsafe {
            (*core::ptr::with_exposed_provenance_mut::<AttrExtension>(cfg.extension)).cpusetsize =
                cpusetsize;
        }
    }
    pack_attr(ref_attr, cfg);
    0
}

/// Reads the CPU affinity mask stored in `attr` (`pthread_attr_getaffinity_np`, GNU).
/// Without a stored mask every CPU is reported.
///
/// # Safety
///
/// `attr` must be an initialised attribute object; `cpuset` must be writable for
/// `cpusetsize` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_getaffinity_np(
    attr: *const pthread_attr_t,
    cpusetsize: size_t,
    cpuset: *mut c_void,
) -> c_int {
    if attr.is_null() || cpuset.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid per the caller contract.
    let cfg = unpack_attr(unsafe { &*attr });
    let stored = attr_cpusetsize(&cfg);
    // SAFETY: `cpuset` is writable for `cpusetsize` bytes per the caller contract.
    unsafe {
        if cfg.cpuset == 0 {
            core::ptr::write_bytes(cpuset.cast::<u8>(), 0xff, cpusetsize);
        } else {
            if cpusetsize < stored {
                return EINVAL;
            }
            core::ptr::copy_nonoverlapping(
                core::ptr::with_exposed_provenance::<u8>(cfg.cpuset),
                cpuset.cast::<u8>(),
                stored,
            );
            core::ptr::write_bytes(cpuset.cast::<u8>().add(stored), 0, cpusetsize - stored);
        }
    }
    0
}

/// Sets detach state (`PTHREAD_CREATE_JOINABLE` or `PTHREAD_CREATE_DETACHED`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_attr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_setdetachstate(
    attr: *mut pthread_attr_t,
    detachstate: c_int,
) -> c_int {
    if attr.is_null()
        || (detachstate != PTHREAD_CREATE_JOINABLE && detachstate != PTHREAD_CREATE_DETACHED)
    {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid.
    let ref_attr = unsafe { &mut *attr };
    let mut cfg = unpack_attr(ref_attr);
    cfg.detachstate = detachstate;
    pack_attr(ref_attr, cfg);
    0
}

/// Retrieves detach state from `attr`.
///
/// # Safety
///
/// `attr` and `detachstate` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_getdetachstate(
    attr: *const pthread_attr_t,
    detachstate: *mut c_int,
) -> c_int {
    if attr.is_null() || detachstate.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid.
    let cfg = unpack_attr(unsafe { &*attr });
    // SAFETY: `detachstate` is writable.
    unsafe { *detachstate = cfg.detachstate };
    0
}

/// Sets stack size in `attr`.
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_attr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_setstacksize(
    attr: *mut pthread_attr_t,
    stacksize: size_t,
) -> c_int {
    if attr.is_null() || stacksize < PTHREAD_STACK_MIN {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid.
    let ref_attr = unsafe { &mut *attr };
    let mut cfg = unpack_attr(ref_attr);
    cfg.stacksize = stacksize;
    pack_attr(ref_attr, cfg);
    0
}

/// Retrieves stack size from `attr`.
///
/// # Safety
///
/// `attr` and `stacksize` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_getstacksize(
    attr: *const pthread_attr_t,
    stacksize: *mut size_t,
) -> c_int {
    if attr.is_null() || stacksize.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid.
    let cfg = unpack_attr(unsafe { &*attr });
    // SAFETY: `stacksize` is writable.
    unsafe { *stacksize = cfg.stacksize };
    0
}

/// Sets guard size in `attr`.
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_attr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_setguardsize(
    attr: *mut pthread_attr_t,
    guardsize: size_t,
) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid.
    let ref_attr = unsafe { &mut *attr };
    let mut cfg = unpack_attr(ref_attr);
    cfg.guardsize = guardsize;
    pack_attr(ref_attr, cfg);
    0
}

/// Retrieves guard size from `attr`.
///
/// # Safety
///
/// `attr` and `guardsize` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_getguardsize(
    attr: *const pthread_attr_t,
    guardsize: *mut size_t,
) -> c_int {
    if attr.is_null() || guardsize.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid.
    let cfg = unpack_attr(unsafe { &*attr });
    // SAFETY: `guardsize` is writable.
    unsafe { *guardsize = cfg.guardsize };
    0
}

/// Sets explicit stack base address and size in `attr` (`pthread_attr_setstack`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_attr_t`; `stackaddr` must span `stacksize` writable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_setstack(
    attr: *mut pthread_attr_t,
    stackaddr: *mut c_void,
    stacksize: size_t,
) -> c_int {
    if attr.is_null() || stackaddr.is_null() || stacksize < PTHREAD_STACK_MIN {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid.
    let ref_attr = unsafe { &mut *attr };
    let mut cfg = unpack_attr(ref_attr);
    cfg.stackaddr = stackaddr as usize;
    cfg.stacksize = stacksize;
    pack_attr(ref_attr, cfg);
    0
}

/// Retrieves stack address and size from `attr` (`pthread_attr_getstack`).
///
/// # Safety
///
/// `attr`, `stackaddr`, and `stacksize` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_getstack(
    attr: *const pthread_attr_t,
    stackaddr: *mut *mut c_void,
    stacksize: *mut size_t,
) -> c_int {
    if attr.is_null() || stackaddr.is_null() || stacksize.is_null() {
        return EINVAL;
    }
    // SAFETY: pointers are valid per caller contract.
    let cfg = unpack_attr(unsafe { &*attr });
    // SAFETY: outputs are non-null and writable.
    unsafe {
        *stackaddr = core::ptr::without_provenance_mut(cfg.stackaddr);
        *stacksize = cfg.stacksize;
    }
    0
}

/// Sets scheduler inheritance attribute (`pthread_attr_setinheritsched`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_attr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_setinheritsched(
    attr: *mut pthread_attr_t,
    inheritsched: c_int,
) -> c_int {
    if attr.is_null()
        || (inheritsched != PTHREAD_INHERIT_SCHED && inheritsched != PTHREAD_EXPLICIT_SCHED)
    {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid.
    let ref_attr = unsafe { &mut *attr };
    let mut cfg = unpack_attr(ref_attr);
    cfg.inheritsched = inheritsched;
    pack_attr(ref_attr, cfg);
    0
}

/// Retrieves scheduler inheritance attribute (`pthread_attr_getinheritsched`).
///
/// # Safety
///
/// `attr` and `inheritsched` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_getinheritsched(
    attr: *const pthread_attr_t,
    inheritsched: *mut c_int,
) -> c_int {
    if attr.is_null() || inheritsched.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    let cfg = unpack_attr(unsafe { &*attr });
    // SAFETY: `inheritsched` is writable.
    unsafe { *inheritsched = cfg.inheritsched };
    0
}

/// Sets scheduling policy in `attr` (`pthread_attr_setschedpolicy`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_attr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_setschedpolicy(
    attr: *mut pthread_attr_t,
    policy: c_int,
) -> c_int {
    if attr.is_null()
        || !matches!(
            policy,
            SCHED_OTHER | SCHED_FIFO | SCHED_RR | SCHED_BATCH | SCHED_IDLE
        )
    {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid.
    let ref_attr = unsafe { &mut *attr };
    let mut cfg = unpack_attr(ref_attr);
    cfg.schedpolicy = policy;
    pack_attr(ref_attr, cfg);
    0
}

/// Retrieves scheduling policy from `attr` (`pthread_attr_getschedpolicy`).
///
/// # Safety
///
/// `attr` and `policy` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_getschedpolicy(
    attr: *const pthread_attr_t,
    policy: *mut c_int,
) -> c_int {
    if attr.is_null() || policy.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    let cfg = unpack_attr(unsafe { &*attr });
    // SAFETY: `policy` is writable.
    unsafe { *policy = cfg.schedpolicy };
    0
}

/// Sets scheduling parameters in `attr` (`pthread_attr_setschedparam`).
///
/// # Safety
///
/// `attr` and `param` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_setschedparam(
    attr: *mut pthread_attr_t,
    param: *const sched_param,
) -> c_int {
    if attr.is_null() || param.is_null() {
        return EINVAL;
    }
    // SAFETY: `param` is readable and `attr` is writable.
    let p = unsafe { *param };
    if p.sched_priority < 0 || p.sched_priority > 99 {
        return EINVAL;
    }
    // SAFETY: `attr` is valid.
    let ref_attr = unsafe { &mut *attr };
    let mut cfg = unpack_attr(ref_attr);
    cfg.schedparam = p;
    pack_attr(ref_attr, cfg);
    0
}

/// Retrieves scheduling parameters from `attr` (`pthread_attr_getschedparam`).
///
/// # Safety
///
/// `attr` and `param` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_getschedparam(
    attr: *const pthread_attr_t,
    param: *mut sched_param,
) -> c_int {
    if attr.is_null() || param.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    let cfg = unpack_attr(unsafe { &*attr });
    // SAFETY: `param` is writable.
    unsafe { *param = cfg.schedparam };
    0
}

/// Sets contention scope in `attr` (`pthread_attr_setscope`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_attr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_setscope(attr: *mut pthread_attr_t, scope: c_int) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    if scope == PTHREAD_SCOPE_PROCESS {
        return ENOTSUP;
    }
    if scope != PTHREAD_SCOPE_SYSTEM {
        return EINVAL;
    }
    // SAFETY: `attr` is valid.
    let ref_attr = unsafe { &mut *attr };
    let mut cfg = unpack_attr(ref_attr);
    cfg.scope = scope;
    pack_attr(ref_attr, cfg);
    0
}

/// Retrieves contention scope from `attr` (`pthread_attr_getscope`).
///
/// # Safety
///
/// `attr` and `scope` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_getscope(
    attr: *const pthread_attr_t,
    scope: *mut c_int,
) -> c_int {
    if attr.is_null() || scope.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    let cfg = unpack_attr(unsafe { &*attr });
    // SAFETY: `scope` is writable.
    unsafe { *scope = cfg.scope };
    0
}

// ---------------------------------------------------------------------------
// Thread creation, join, detach, identity, signal mask
// ---------------------------------------------------------------------------

/// Creates a new POSIX thread executing `start_routine(arg)`.
///
/// # Safety
///
/// `thread` must be valid for writes; `attr` must be null or valid; `start_routine`
/// must be a safe entry point for the new thread with `arg`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_create(
    thread: *mut pthread_t,
    attr: *const pthread_attr_t,
    start_routine: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    arg: *mut c_void,
) -> c_int {
    let Some(entry_fn) = start_routine else {
        return EINVAL;
    };
    if thread.is_null() {
        return EINVAL;
    }

    mark_multithreaded();

    let cfg = if attr.is_null() {
        ThreadAttr::default()
    } else {
        // SAFETY: `attr` is non-null and readable.
        unpack_attr(unsafe { &*attr })
    };

    // Reap previously exited detached threads before allocating a new stack.
    drain_and_reclaim_retired();

    let (map_base, total, stack_top): (*mut c_void, usize, *mut c_void) = if cfg.stackaddr != 0 {
        let end = cfg.stackaddr.checked_add(cfg.stacksize).ok_or(EINVAL);
        let Ok(top) = end else {
            return EINVAL;
        };
        (null_mut(), 0, core::ptr::without_provenance_mut(top))
    } else {
        let page = page_size();
        let guard = if cfg.guardsize == 0 {
            0
        } else {
            align_up(cfg.guardsize, page)
        };
        let stack = align_up(cfg.stacksize.max(PTHREAD_STACK_MIN), page);
        let Some(total) = guard.checked_add(stack) else {
            return EINVAL;
        };
        // SAFETY: fresh anonymous private mapping for thread stack + optional guard page.
        let mb = unsafe {
            crate::sys::mman::mmap(
                null_mut(),
                total,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mb == MAP_FAILED {
            return EAGAIN;
        }
        if guard > 0 {
            // SAFETY: `mb` is page-aligned and spans at least `guard` bytes.
            let mp = unsafe { crate::sys::mman::mprotect(mb, guard, PROT_NONE) };
            if mp != 0 {
                // Fail closed: an R/W "guard" is not a guard.
                // SAFETY: rollback the fresh stack mapping.
                let _ = unsafe { crate::sys::mman::munmap(mb, total) };
                return EAGAIN;
            }
        }
        // SAFETY: `mb + total` is the high end of the writable stack mapping.
        let top = unsafe { mb.cast::<u8>().add(total).cast::<c_void>() };
        (mb, total, top)
    };

    let Some(tls) = purelibc_arch::tls::alloc_thread_tls(purelibc_arch::tls::current_stack_guard())
    else {
        if !map_base.is_null() && total > 0 {
            // SAFETY: rollback stack mapping if TLS allocation fails.
            let _ = unsafe { crate::sys::mman::munmap(map_base, total) };
        }
        return EAGAIN;
    };

    let rec = malloc(core::mem::size_of::<ThreadRecord>()).cast::<ThreadRecord>();
    if rec.is_null() {
        // SAFETY: rollback stack and TLS mappings on OOM.
        unsafe {
            purelibc_arch::tls::free_thread_tls(tls.mmap_base, tls.mmap_len);
            if !map_base.is_null() && total > 0 {
                let _ = crate::sys::mman::munmap(map_base, total);
            }
        }
        return ENOMEM;
    }
    // The new thread waits on `start_gate` until the parent has applied the requested
    // scheduling parameters and CPU affinity (so it never runs on the wrong CPUs).
    let needs_sched = cfg.inheritsched == PTHREAD_EXPLICIT_SCHED || cfg.cpuset != 0;
    // SAFETY: `rec` is freshly allocated and writable.
    unsafe {
        ptr::write(rec, ThreadRecord::new_static());
        (*rec).join_state.store(
            if cfg.detachstate == PTHREAD_CREATE_DETACHED {
                DETACHED
            } else {
                JOINABLE
            },
            Ordering::Release,
        );
        (*rec).start_routine = Some(entry_fn);
        (*rec).arg = arg;
        (*rec).map_base = map_base;
        (*rec).map_size = total;
        (*rec).tls_base = tls.mmap_base;
        (*rec).tls_len = tls.mmap_len;
        (*rec).is_main = false;
        (*rec)
            .start_gate
            .store(i32::from(needs_sched), Ordering::Release);
        // Creating sentinel must not equal a live tid. `1` collides with PID 1's
        // main thread; `-1` is never a Linux tid, and `tid > 0` checks in
        // kill/cancel treat it as not yet live until `CLONE_PARENT_SETTID`.
        (*rec).tid_futex.store(-1, Ordering::Release);
        if cfg.extension != 0 {
            // SAFETY: extension is a live `AttrExtension` owned by the attribute.
            let ext = &*core::ptr::with_exposed_provenance::<AttrExtension>(cfg.extension);
            if ext.sigmask_set {
                (*rec).start_sigmask = ext.sigmask;
                (*rec).start_sigmask_set = true;
            }
        }
    }

    // Held until the new thread is cloned and released (or reaped), so a
    // `set*id` broadcast never meets a half-created thread.
    let _create_gate = CreateGateShared::enter();
    {
        let mut reg = REGISTRY.lock();
        if !reg.insert_active(rec as usize) {
            drop(reg);
            // SAFETY: rollback allocations if thread table is full.
            unsafe {
                free(rec.cast());
                purelibc_arch::tls::free_thread_tls(tls.mmap_base, tls.mmap_len);
                if !map_base.is_null() && total > 0 {
                    let _ = crate::sys::mman::munmap(map_base, total);
                }
            }
            return EAGAIN;
        }
    }

    let flags = CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_THREAD
        | CLONE_SYSVSEM
        | CLONE_PARENT_SETTID
        | CLONE_CHILD_CLEARTID
        | if tls.tp != 0 { CLONE_SETTLS } else { 0 };

    // SAFETY: `rec` stays alive until joined/retired.
    let tid_ptr = unsafe { (*rec).tid_futex.as_ptr() };
    ACTIVE_THREAD_COUNT.fetch_add(1, Ordering::AcqRel);
    // Block every signal across `clone` (glibc). The child inherits the full
    // block so application RT signals cannot interrupt trampoline registry
    // work; the parent restores immediately after `clone` returns.
    let parent_mask = crate::signal::block_all_signals_raw();
    // SAFETY: `rec` stays alive until joined/retired.
    unsafe {
        (*rec).start_inherited_mask = parent_mask;
    }
    // SAFETY: `stack_top` has writable bytes; `tid_ptr` stays valid until exit; `thread_trampoline` never returns.
    // The child receives `rec` via the trampoline argument (not `*thread`).
    let raw = unsafe {
        purelibc_clone_thread(
            flags,
            stack_top,
            tid_ptr,
            tid_ptr,
            tls.tp,
            thread_trampoline,
            rec.cast(),
        )
    };
    crate::signal::set_signal_mask_raw(parent_mask);
    match decode(raw) {
        Ok(child_tid) => {
            if needs_sched {
                let sp = cfg.schedparam;
                let mut setup = decode(0);
                if cfg.inheritsched == PTHREAD_EXPLICIT_SCHED {
                    // SAFETY: `child_tid` is a live thread waiting on `start_gate`.
                    let sraw = unsafe {
                        syscall3(
                            nr::SCHED_SETSCHEDULER,
                            child_tid,
                            cfg.schedpolicy as usize,
                            (&raw const sp) as usize,
                        )
                    };
                    setup = decode(sraw);
                }
                if setup.is_ok() && cfg.cpuset != 0 {
                    // SAFETY: `child_tid` is a live thread waiting on `start_gate`; the
                    // attribute owns a `cpusetsize`-byte mask at `cpuset`.
                    let araw = unsafe {
                        syscall3(
                            nr::SCHED_SETAFFINITY,
                            child_tid,
                            attr_cpusetsize(&cfg),
                            cfg.cpuset,
                        )
                    };
                    setup = decode(araw);
                }
                if let Err(serr) = setup {
                    // SAFETY: `rec` stays live until child exits after seeing `start_gate == -1`.
                    unsafe {
                        let r = &*rec;
                        r.start_gate.store(-1, Ordering::Release);
                        futex_wake(&r.start_gate, 1);
                        loop {
                            let tv = r.tid_futex.load(Ordering::Acquire);
                            if tv == 0 {
                                break;
                            }
                            let _ = futex_wait_shared(&r.tid_futex, tv, None);
                        }
                        ACTIVE_THREAD_COUNT.fetch_sub(1, Ordering::AcqRel);
                        REGISTRY.lock().remove_active(rec as usize);
                        free(rec.cast());
                        purelibc_arch::tls::free_thread_tls(tls.mmap_base, tls.mmap_len);
                        if !map_base.is_null() && total > 0 {
                            let _ = crate::sys::mman::munmap(map_base, total);
                        }
                    }
                    return serr.0;
                }
                // SAFETY: `rec` is live and waiting on `start_gate`.
                unsafe {
                    (*rec).start_gate.store(0, Ordering::Release);
                    futex_wake(&(*rec).start_gate, 1);
                }
            }
            // Publish only after the thread is fully created (and any sched
            // setup succeeded). The trampoline receives `rec` as an argument.
            // SAFETY: `thread` is non-null and writable.
            unsafe { *thread = rec as pthread_t };
            0
        }
        Err(err) => {
            ACTIVE_THREAD_COUNT.fetch_sub(1, Ordering::AcqRel);
            REGISTRY.lock().remove_active(rec as usize);
            // SAFETY: clone failed; no child thread exists.
            unsafe {
                free(rec.cast());
                purelibc_arch::tls::free_thread_tls(tls.mmap_base, tls.mmap_len);
                if !map_base.is_null() && total > 0 {
                    let _ = crate::sys::mman::munmap(map_base, total);
                }
            }
            err.0
        }
    }
}

/// Waits for `thread` to terminate and optionally stores its return value in `*retval`.
///
/// # Safety
///
/// `retval`, if non-null, must point to a writable `*mut c_void`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_join(thread: pthread_t, retval: *mut *mut c_void) -> c_int {
    pthread_testcancel();
    if thread == pthread_self() {
        return EDEADLK;
    }
    let ptr = thread as usize;
    {
        let reg = REGISTRY.lock();
        if !reg.contains_active(ptr) {
            return ESRCH;
        }
        // SAFETY: `ptr` is verified active in `REGISTRY`.
        let rec = unsafe { &*(ptr as *const ThreadRecord) };
        loop {
            let st = rec.join_state.load(Ordering::Acquire);
            if st == JOINABLE || st == EXITED_JOINABLE {
                if rec
                    .join_state
                    .compare_exchange(st, JOINED, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break;
                }
            } else {
                return EINVAL;
            }
        }
    }

    // SAFETY: `rec` cannot be freed because we transitioned `join_state` to `JOINED`.
    let rec = unsafe { &*(ptr as *const ThreadRecord) };
    // SAFETY: `current_thread_record` returns this thread's live `ThreadRecord`.
    let self_rec = unsafe { &*current_thread_record() };
    loop {
        let tid_val = rec.tid_futex.load(Ordering::Acquire);
        if tid_val == 0 {
            break;
        }
        // SAFETY: `rec.tid_futex` stays valid until this join completes or restores state.
        let rc = unsafe {
            purelibc_syscall_cp_asm(
                self_rec.cancel_active.as_ptr(),
                nr::FUTEX,
                rec.tid_futex.as_ptr() as usize,
                FUTEX_WAIT as usize,
                tid_val as u32 as usize,
                0,
                0,
                0,
            )
        };
        if rc == -(ECANCELED as isize) && self_rec.is_cancel_enabled() {
            let _reg = REGISTRY.lock();
            let restored = if rec.has_exited.load(Ordering::Acquire) {
                EXITED_JOINABLE
            } else {
                JOINABLE
            };
            rec.join_state.store(restored, Ordering::Release);
            drop(_reg);
            pthread_exit(core::ptr::without_provenance_mut(PTHREAD_CANCELED));
        }
    }

    if !retval.is_null() {
        // SAFETY: `retval` is non-null and writable per caller contract.
        unsafe { *retval = rec.retval.load(Ordering::Acquire) as *mut c_void };
    }

    let map_base = rec.map_base;
    let map_size = rec.map_size;
    let tls_base = rec.tls_base;
    let tls_len = rec.tls_len;
    {
        let mut reg = REGISTRY.lock();
        reg.remove_active(ptr);
    }
    // Reclaim other retired threads without holding `REGISTRY` across HEAP ops.
    drain_and_reclaim_retired();
    if !map_base.is_null() && map_size > 0 {
        // SAFETY: target thread has exited (`tid_futex == 0`).
        let _ = unsafe { crate::sys::mman::munmap(map_base, map_size) };
    }
    // SAFETY: target thread has exited (`tid_futex == 0`).
    unsafe { purelibc_arch::tls::free_thread_tls(tls_base, tls_len) };
    // SAFETY: `ptr` was allocated with `malloc`.
    unsafe { free(ptr as *mut c_void) };
    0
}

/// Marks `thread` as detached so its resources are reclaimed automatically on exit.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_detach(thread: pthread_t) -> c_int {
    let ptr = thread as usize;
    let mut reg = REGISTRY.lock();
    if !reg.contains_active(ptr) {
        return ESRCH;
    }
    // SAFETY: `ptr` is active in `REGISTRY`.
    let rec = unsafe { &*(ptr as *const ThreadRecord) };
    loop {
        let st = rec.join_state.load(Ordering::Acquire);
        if st == JOINABLE {
            if rec
                .join_state
                .compare_exchange(JOINABLE, DETACHED, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return 0;
            }
        } else if st == EXITED_JOINABLE {
            if rec
                .join_state
                .compare_exchange(
                    EXITED_JOINABLE,
                    DETACHED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                reg.push_retired(ptr);
                drop(reg);
                drain_and_reclaim_retired();
                return 0;
            }
        } else {
            return EINVAL;
        }
    }
}

/// Terminates the calling thread and makes `retval` available to any joiner.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_exit(retval: *mut c_void) -> ! {
    let tid = crate::unistd::gettid();
    let rec_ptr = current_thread_record();
    // SAFETY: `rec_ptr` points to this thread's live `ThreadRecord`.
    unsafe { pthread_exit_with_record(rec_ptr, retval as usize, tid) }
}

unsafe fn pthread_exit_with_record(
    rec_ptr: *mut ThreadRecord,
    retval_addr: usize,
    tid: c_int,
) -> ! {
    // SAFETY: `rec_ptr` points to this thread's live `ThreadRecord`.
    let rec = unsafe { &*rec_ptr };
    rec.cancel_disable
        .store(PTHREAD_CANCEL_DISABLE, Ordering::Release);
    rec.refresh_cancel_active();
    run_cleanup_handlers(rec);
    run_tls_dtors(rec);
    run_key_destructors(rec);
    // Drop sticky `__res_state` before tid reuse can hand it to another thread.
    crate::resolv::sticky_res_on_thread_exit(tid);
    crate::errno::release_thread_errno(tid);
    setxid_exit_barrier(rec);

    if !rec.is_main {
        rec.retval.store(retval_addr, Ordering::Release);
        rec.has_exited.store(true, Ordering::Release);
        let mut reg = REGISTRY.lock();
        reg.remove_tid(tid);
        loop {
            let st = rec.join_state.load(Ordering::Acquire);
            if st == JOINABLE {
                if rec
                    .join_state
                    .compare_exchange(
                        JOINABLE,
                        EXITED_JOINABLE,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    break;
                }
            } else if st == DETACHED {
                reg.push_retired(rec_ptr as usize);
                break;
            } else {
                break;
            }
        }
    }

    if ACTIVE_THREAD_COUNT.fetch_sub(1, Ordering::AcqRel) == 1 {
        // SAFETY: last remaining thread in the process exited via `pthread_exit`;
        // POSIX specifies calling `exit(0)` to run `atexit` handlers and flush stdio.
        unsafe { crate::stdlib::exit(0) };
    }

    // SAFETY: terminates only the calling thread; `CLONE_CHILD_CLEARTID` clears
    // `tid_futex` and wakes any `pthread_join` waiter.
    unsafe {
        loop {
            let _ = syscall1(nr::EXIT, 0);
        }
    }
}

/// Returns the handle of the calling thread.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_self() -> pthread_t {
    current_thread_record() as pthread_t
}

/// Compares two thread identifiers, returning non-zero if equal.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_equal(t1: pthread_t, t2: pthread_t) -> c_int {
    c_int::from(t1 == t2)
}

/// Examines or changes the signal mask of the calling thread (`pthread_sigmask`).
///
/// # Safety
///
/// `set` and `oldset` must each be null or valid pointers to `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_sigmask(
    how: c_int,
    set: *const crate::types::sigset_t,
    oldset: *mut crate::types::sigset_t,
) -> c_int {
    let saved = crate::errno::get_errno();
    // SAFETY: `set`/`oldset` contracts match `sigprocmask`.
    let rc = unsafe { crate::signal::sigprocmask(how, set, oldset) };
    let ret = if rc == 0 {
        0
    } else {
        crate::errno::get_errno()
    };
    crate::errno::set_errno(saved);
    ret
}

/// Sends signal `sig` to `thread`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_kill(thread: pthread_t, sig: c_int) -> c_int {
    // Signal 0 is the POSIX existence check. Reject libc-internal signals
    // (SIGCANCEL / SIGSETXID) so apps cannot drive the setxid barrier.
    if sig != 0 && !purelibc_core::signal::valid_user_signal(sig) {
        return EINVAL;
    }
    if thread == pthread_self() {
        return crate::signal::raise_direct(sig);
    }
    let ptr = thread as usize;
    let tid = if ptr == MAIN_RECORD.as_ptr() as usize {
        crate::unistd::getpid()
    } else {
        let reg = REGISTRY.lock();
        if !reg.contains_active(ptr) {
            return ESRCH;
        }
        // SAFETY: `ptr` is active in `REGISTRY`.
        unsafe {
            (*(ptr as *const ThreadRecord))
                .tid_futex
                .load(Ordering::Acquire)
        }
    };
    if tid <= 0 {
        return ESRCH;
    }
    let pid = crate::unistd::getpid();
    // SAFETY: `tgkill` takes no pointer arguments.
    let raw = unsafe { syscall3(nr::TGKILL, pid as usize, tid as usize, sig as usize) };
    match decode(raw) {
        Ok(_) => 0,
        Err(e) => e.0,
    }
}

/// Sets the thread name for `thread` (`pthread_setname_np`).
///
/// # Safety
///
/// `name` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_setname_np(thread: pthread_t, name: *const c_char) -> c_int {
    if name.is_null() {
        return EINVAL;
    }
    if thread == pthread_self() {
        // PR_SET_NAME = 15
        // SAFETY: `name` is a valid NUL-terminated string.
        let raw = unsafe { pure_syscall::syscall2(nr::PRCTL, 15, name as usize) };
        return match decode(raw) {
            Ok(_) => 0,
            Err(e) => e.0,
        };
    }
    let tid = match thread_tid_of(thread) {
        Ok(t) => t,
        Err(e) => return e,
    };
    // Other threads: write `/proc/self/task/<tid>/comm` (glibc).
    let mut path = [0u8; 64];
    let prefix = b"/proc/self/task/";
    path[..prefix.len()].copy_from_slice(prefix);
    let mut n = tid as u32;
    let mut tmp = [0u8; 10];
    let mut i = 0;
    loop {
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        i += 1;
        if n == 0 {
            break;
        }
    }
    let mut p = prefix.len();
    while i > 0 {
        i -= 1;
        path[p] = tmp[i];
        p += 1;
    }
    let suffix = b"/comm";
    path[p..p + suffix.len()].copy_from_slice(suffix);
    path[p + suffix.len()] = 0;
    // SAFETY: `name` is NUL-terminated; length capped like `PR_SET_NAME` (15 + NUL).
    let name_bytes = unsafe { crate::ffi::cstr(name) }.unwrap_or(&[]);
    let write_len = name_bytes.len().min(15);
    // SAFETY: path is NUL-terminated.
    let fd = unsafe {
        crate::fcntl::openat_raw(
            crate::fcntl::AT_FDCWD,
            path.as_ptr().cast(),
            crate::fcntl::O_WRONLY | crate::fcntl::O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return crate::errno::get_errno();
    }
    // SAFETY: `fd` open; `name` readable for `write_len`.
    let w = unsafe { crate::unistd::write(fd, name.cast(), write_len) };
    let err = if w < 0 { crate::errno::get_errno() } else { 0 };
    // SAFETY: `fd` was opened above and is not otherwise closed.
    let _ = unsafe { crate::unistd::close(fd) };
    err
}

fn thread_tid_of(thread: pthread_t) -> Result<c_int, c_int> {
    let ptr = thread as usize;
    if ptr == MAIN_RECORD.as_ptr() as usize {
        return Ok(crate::unistd::getpid());
    }
    let reg = REGISTRY.lock();
    if !reg.contains_active(ptr) {
        return Err(ESRCH);
    }
    // SAFETY: `ptr` is verified active in `REGISTRY`.
    let tid = unsafe {
        (*(ptr as *const ThreadRecord))
            .tid_futex
            .load(Ordering::Acquire)
    };
    if tid <= 0 { Err(ESRCH) } else { Ok(tid) }
}

/// Requests cancellation of `thread` (`pthread_cancel`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_cancel(thread: pthread_t) -> c_int {
    ensure_cancel_handler();
    // Fail closed: signalling SIGCANCEL without a handler terminates the process.
    if CANCEL_HANDLER_INIT.load(Ordering::Acquire) != 2 {
        return EAGAIN;
    }
    let ptr = thread as usize;
    let tid = if ptr == MAIN_RECORD.as_ptr() as usize {
        // SAFETY: `MAIN_RECORD` lives statically for the lifetime of the process.
        let rec = unsafe { &*MAIN_RECORD.as_ptr() };
        rec.cancel_req.store(1, Ordering::Release);
        rec.refresh_cancel_active();
        crate::unistd::getpid()
    } else {
        let reg = REGISTRY.lock();
        if !reg.contains_active(ptr) {
            return ESRCH;
        }
        // SAFETY: `ptr` is active in `REGISTRY`.
        let rec = unsafe { &*(ptr as *const ThreadRecord) };
        rec.cancel_req.store(1, Ordering::Release);
        rec.refresh_cancel_active();
        let tid = rec.tid_futex.load(Ordering::Acquire);
        if tid <= 0 {
            return 0;
        }
        tid
    };
    let pid = crate::unistd::getpid();
    // SAFETY: sends internal `SIGCANCEL` to `tid`.
    let _ = unsafe { syscall3(nr::TGKILL, pid as usize, tid as usize, SIGCANCEL as usize) };
    0
}

/// Sets the calling thread's cancellation state (`PTHREAD_CANCEL_ENABLE` / `DISABLE`).
///
/// # Safety
///
/// `oldstate`, if non-null, must point to a writable `c_int`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_setcancelstate(state: c_int, oldstate: *mut c_int) -> c_int {
    if state != PTHREAD_CANCEL_ENABLE && state != PTHREAD_CANCEL_DISABLE {
        return EINVAL;
    }
    // SAFETY: `current_thread_record` returns this thread's live `ThreadRecord`.
    let rec = unsafe { &*current_thread_record() };
    let prev = rec.cancel_disable.swap(state, Ordering::AcqRel);
    rec.refresh_cancel_active();
    if !oldstate.is_null() {
        // SAFETY: `oldstate` is non-null and writable.
        unsafe { *oldstate = prev };
    }
    if rec.is_cancel_enabled()
        && rec.cancel_async.load(Ordering::Acquire) == PTHREAD_CANCEL_ASYNCHRONOUS
    {
        pthread_exit(core::ptr::without_provenance_mut(PTHREAD_CANCELED));
    }
    0
}

/// Sets the calling thread's cancellation type (`PTHREAD_CANCEL_DEFERRED` / `ASYNCHRONOUS`).
///
/// # Safety
///
/// `oldtype`, if non-null, must point to a writable `c_int`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_setcanceltype(kind: c_int, oldtype: *mut c_int) -> c_int {
    if kind != PTHREAD_CANCEL_DEFERRED && kind != PTHREAD_CANCEL_ASYNCHRONOUS {
        return EINVAL;
    }
    // SAFETY: `current_thread_record` returns this thread's live `ThreadRecord`.
    let rec = unsafe { &*current_thread_record() };
    let prev = rec.cancel_async.swap(kind, Ordering::AcqRel);
    if !oldtype.is_null() {
        // SAFETY: `oldtype` is non-null and writable.
        unsafe { *oldtype = prev };
    }
    if rec.is_cancel_enabled() && kind == PTHREAD_CANCEL_ASYNCHRONOUS {
        pthread_exit(core::ptr::without_provenance_mut(PTHREAD_CANCELED));
    }
    0
}

/// Creates a cancellation point in the calling thread (`pthread_testcancel`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_testcancel() {
    // SAFETY: `current_thread_record` returns this thread's live `ThreadRecord`.
    let rec = unsafe { &*current_thread_record() };
    if rec.is_cancel_enabled() {
        pthread_exit(core::ptr::without_provenance_mut(PTHREAD_CANCELED));
    }
}

/// Retrieves scheduling policy and parameters of `thread` (`pthread_getschedparam`).
///
/// # Safety
///
/// `policy` and `param` must point to writable storage.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_getschedparam(
    thread: pthread_t,
    policy: *mut c_int,
    param: *mut sched_param,
) -> c_int {
    if policy.is_null() || param.is_null() {
        return EINVAL;
    }
    let tid = match thread_tid_of(thread) {
        Ok(t) => t,
        Err(e) => return e,
    };
    // SAFETY: `SCHED_GETSCHEDULER` takes no pointer arguments.
    let pol_raw = unsafe { syscall1(nr::SCHED_GETSCHEDULER, tid as usize) };
    let pol = match decode(pol_raw) {
        Ok(v) => v as c_int,
        Err(e) => return e.0,
    };
    let mut sp = sched_param::default();
    // SAFETY: `sp` is writable.
    let par_raw = unsafe { syscall2(nr::SCHED_GETPARAM, tid as usize, (&raw mut sp) as usize) };
    if let Err(e) = decode(par_raw) {
        return e.0;
    }
    // SAFETY: `policy` and `param` are non-null and writable.
    unsafe {
        *policy = pol;
        *param = sp;
    }
    0
}

/// Sets scheduling policy and parameters of `thread` (`pthread_setschedparam`).
///
/// # Safety
///
/// `param` must point to a readable `struct sched_param`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_setschedparam(
    thread: pthread_t,
    policy: c_int,
    param: *const sched_param,
) -> c_int {
    if param.is_null() {
        return EINVAL;
    }
    let tid = match thread_tid_of(thread) {
        Ok(t) => t,
        Err(e) => return e,
    };
    // SAFETY: `param` is non-null and readable.
    let raw = unsafe {
        syscall3(
            nr::SCHED_SETSCHEDULER,
            tid as usize,
            policy as usize,
            param as usize,
        )
    };
    match decode(raw) {
        Ok(_) => 0,
        Err(e) => e.0,
    }
}

/// Sets scheduling priority of `thread` (`pthread_setschedprio`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_setschedprio(thread: pthread_t, prio: c_int) -> c_int {
    let tid = match thread_tid_of(thread) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let sp = sched_param {
        sched_priority: prio,
    };
    // SAFETY: `sp` is a live readable stack `sched_param`.
    let raw = unsafe { syscall2(nr::SCHED_SETPARAM, tid as usize, (&raw const sp) as usize) };
    match decode(raw) {
        Ok(_) => 0,
        Err(e) => e.0,
    }
}

/// Retrieves CPU-time clock ID for `thread` (`pthread_getcpuclockid`).
///
/// # Safety
///
/// `clock_id` must be valid for writing one `clockid_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_getcpuclockid(
    thread: pthread_t,
    clock_id: *mut clockid_t,
) -> c_int {
    if clock_id.is_null() {
        return EINVAL;
    }
    let tid = match thread_tid_of(thread) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let id = (!tid).wrapping_shl(3) | 6;
    let mut ts = timespec::default();
    // SAFETY: `ts` is a live stack `timespec`.
    let raw = unsafe { syscall2(nr::CLOCK_GETRES, id as usize, (&raw mut ts) as usize) };
    match decode(raw) {
        Ok(_) => {
            // SAFETY: `clock_id` is non-null and writable.
            unsafe { *clock_id = id };
            0
        }
        Err(e) => e.0,
    }
}

// ---------------------------------------------------------------------------
// Mutexes
// ---------------------------------------------------------------------------

/// Initializes mutex attributes `attr`.
///
/// # Safety
///
/// `attr` must be valid for writes of one `pthread_mutexattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_init(attr: *mut pthread_mutexattr_t) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and writable.
    unsafe { *attr = pthread_mutexattr_t::default() };
    0
}

/// Destroys mutex attributes `attr`.
///
/// # Safety
///
/// `attr` must point to a valid `pthread_mutexattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_destroy(attr: *mut pthread_mutexattr_t) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    0
}

/// Sets mutex type (`PTHREAD_MUTEX_NORMAL`, `RECURSIVE`, `ERRORCHECK`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_mutexattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_settype(
    attr: *mut pthread_mutexattr_t,
    kind: c_int,
) -> c_int {
    if attr.is_null()
        || (kind != PTHREAD_MUTEX_NORMAL
            && kind != PTHREAD_MUTEX_RECURSIVE
            && kind != PTHREAD_MUTEX_ERRORCHECK)
    {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid for 4-byte read/write.
    let raw = unsafe { &mut *attr.cast::<u32>() };
    let mut cfg = unpack_mutex_attr(*raw);
    cfg.kind = kind;
    *raw = pack_mutex_attr(cfg);
    0
}

/// Gets mutex type from `attr`.
///
/// # Safety
///
/// `attr` and `kind` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_gettype(
    attr: *const pthread_mutexattr_t,
    kind: *mut c_int,
) -> c_int {
    if attr.is_null() || kind.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid.
    let cfg = unpack_mutex_attr(unsafe { *attr.cast::<u32>() });
    // SAFETY: `kind` is writable.
    unsafe { *kind = cfg.kind };
    0
}

/// Sets process-shared attribute on `attr` (`pthread_mutexattr_setpshared`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_mutexattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_setpshared(
    attr: *mut pthread_mutexattr_t,
    pshared: c_int,
) -> c_int {
    if attr.is_null() || (pshared != PTHREAD_PROCESS_PRIVATE && pshared != PTHREAD_PROCESS_SHARED) {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid.
    let raw = unsafe { &mut *attr.cast::<u32>() };
    let mut cfg = unpack_mutex_attr(*raw);
    cfg.pshared = pshared;
    *raw = pack_mutex_attr(cfg);
    0
}

/// Gets process-shared attribute from `attr` (`pthread_mutexattr_getpshared`).
///
/// # Safety
///
/// `attr` and `pshared` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_getpshared(
    attr: *const pthread_mutexattr_t,
    pshared: *mut c_int,
) -> c_int {
    if attr.is_null() || pshared.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid.
    let cfg = unpack_mutex_attr(unsafe { *attr.cast::<u32>() });
    // SAFETY: `pshared` is writable.
    unsafe { *pshared = cfg.pshared };
    0
}

/// Sets robustness attribute on `attr` (`PTHREAD_MUTEX_STALLED` or `PTHREAD_MUTEX_ROBUST`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_mutexattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_setrobust(
    attr: *mut pthread_mutexattr_t,
    robust: c_int,
) -> c_int {
    if attr.is_null() || (robust != PTHREAD_MUTEX_STALLED && robust != PTHREAD_MUTEX_ROBUST) {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid.
    let raw = unsafe { &mut *attr.cast::<u32>() };
    let mut cfg = unpack_mutex_attr(*raw);
    cfg.robust = robust;
    *raw = pack_mutex_attr(cfg);
    0
}

/// Gets robustness attribute from `attr` (`pthread_mutexattr_getrobust`).
///
/// # Safety
///
/// `attr` and `robust` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_getrobust(
    attr: *const pthread_mutexattr_t,
    robust: *mut c_int,
) -> c_int {
    if attr.is_null() || robust.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid.
    let cfg = unpack_mutex_attr(unsafe { *attr.cast::<u32>() });
    // SAFETY: `robust` is writable.
    unsafe { *robust = cfg.robust };
    0
}

/// Sets locking protocol on `attr` (`PTHREAD_PRIO_NONE` or `PTHREAD_PRIO_INHERIT`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_mutexattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_setprotocol(
    attr: *mut pthread_mutexattr_t,
    protocol: c_int,
) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    if protocol != PTHREAD_PRIO_NONE
        && protocol != PTHREAD_PRIO_INHERIT
        && protocol != PTHREAD_PRIO_PROTECT
    {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid.
    let raw = unsafe { &mut *attr.cast::<u32>() };
    let mut cfg = unpack_mutex_attr(*raw);
    cfg.protocol = protocol;
    *raw = pack_mutex_attr(cfg);
    0
}

/// Gets locking protocol from `attr` (`pthread_mutexattr_getprotocol`).
///
/// # Safety
///
/// `attr` and `protocol` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_getprotocol(
    attr: *const pthread_mutexattr_t,
    protocol: *mut c_int,
) -> c_int {
    if attr.is_null() || protocol.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid.
    let cfg = unpack_mutex_attr(unsafe { *attr.cast::<u32>() });
    // SAFETY: `protocol` is writable.
    unsafe { *protocol = cfg.protocol };
    0
}

/// Initializes `mutex` using optional `attr`.
///
/// # Safety
///
/// `mutex` must be valid for writes of one `pthread_mutex_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_init(
    mutex: *mut pthread_mutex_t,
    attr: *const pthread_mutexattr_t,
) -> c_int {
    if mutex.is_null() {
        return EINVAL;
    }
    let cfg = if attr.is_null() {
        MutexAttr::default()
    } else {
        // SAFETY: `attr` is non-null and readable.
        unpack_mutex_attr(unsafe { *attr.cast::<u32>() })
    };
    let mut flags = 0u32;
    if cfg.robust == PTHREAD_MUTEX_ROBUST {
        flags |= MF_ROBUST;
    }
    if cfg.pshared == PTHREAD_PROCESS_SHARED {
        flags |= MF_PSHARED;
    }
    if cfg.protocol == PTHREAD_PRIO_INHERIT {
        flags |= MF_PI;
    } else if cfg.protocol == PTHREAD_PRIO_PROTECT {
        flags |= MF_PP;
    }
    // SAFETY: `mutex` is aligned to 8 bytes and spans >= 40 bytes (`size_of::<MutexRepr>() == 40`).
    unsafe {
        *mutex = PTHREAD_MUTEX_INITIALIZER;
        let m = &*mutex.cast::<MutexRepr>();
        m.kind.store(cfg.kind, Ordering::Release);
        m.flags.store(flags, Ordering::Release);
        m.prioceiling.store(cfg.prioceiling, Ordering::Release);
    }
    0
}

/// Destroys `mutex`.
///
/// # Safety
///
/// `mutex` must point to an unlocked `pthread_mutex_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_destroy(mutex: *mut pthread_mutex_t) -> c_int {
    if mutex.is_null() {
        return EINVAL;
    }
    // SAFETY: `mutex` is non-null and properly aligned.
    let m = unsafe { &*mutex.cast::<MutexRepr>() };
    let flags = m.flags.load(Ordering::Acquire);
    let state = m.state.load(Ordering::Acquire);
    if state != 0 {
        if (flags & MF_ROBUST) != 0
            && (m.owner.load(Ordering::Acquire) == crate::unistd::gettid()
                || (state as u32 & FUTEX_OWNER_DIED) != 0)
        {
            if m.owner.load(Ordering::Acquire) == crate::unistd::gettid() {
                // SAFETY: `current_thread_record` returns this thread's live `ThreadRecord`.
                let rec = unsafe { &*current_thread_record() };
                robust_list_remove(rec, m);
            }
            m.owner.store(0, Ordering::Release);
            m.state.store(0, Ordering::Release);
            return 0;
        }
        return EBUSY;
    }
    0
}

unsafe fn robust_or_pi_lock(
    m: &MutexRepr,
    kind: c_int,
    tid: c_int,
    flags: u32,
    abstime: Option<&timespec>,
    trylock: bool,
) -> c_int {
    if (flags & MF_UNRECOVERABLE) != 0 {
        return ENOTRECOVERABLE;
    }
    let is_robust = (flags & MF_ROBUST) != 0;
    let is_pi = (flags & MF_PI) != 0;

    if kind != PTHREAD_MUTEX_NORMAL
        && m.state.load(Ordering::Acquire) != 0
        && m.owner.load(Ordering::Acquire) == tid
    {
        if kind == PTHREAD_MUTEX_ERRORCHECK {
            return if trylock { EBUSY } else { EDEADLK };
        }
        if kind == PTHREAD_MUTEX_RECURSIVE {
            let cur = m.count.load(Ordering::Relaxed);
            let Some(next) = cur.checked_add(1) else {
                return EAGAIN;
            };
            m.count.store(next, Ordering::Relaxed);
            return 0;
        }
    }

    // SAFETY: `current_thread_record` returns this thread's live `ThreadRecord`.
    let rec = unsafe { &*current_thread_record() };
    if is_robust {
        ensure_robust_list(rec);
    }
    let node_addr = (&raw const m.robust_next) as usize;
    if is_robust {
        rec.robust_head
            .list_op_pending
            .store(node_addr, Ordering::Release);
    }

    let mut owner_died = false;
    if is_pi {
        if kind == PTHREAD_MUTEX_NORMAL
            && m.state.load(Ordering::Acquire) != 0
            && m.owner.load(Ordering::Acquire) == tid
        {
            if trylock {
                if is_robust {
                    rec.robust_head.list_op_pending.store(0, Ordering::Release);
                }
                return EBUSY;
            }
            let never = AtomicI32::new(0);
            loop {
                let err = if let Some(ts) = abstime {
                    futex_wait_bitset_shared(&never, 0, ts, CLOCK_REALTIME)
                } else {
                    futex_wait_shared(&never, 0, None)
                };
                if err == -ETIMEDOUT {
                    if is_robust {
                        rec.robust_head.list_op_pending.store(0, Ordering::Release);
                    }
                    return ETIMEDOUT;
                }
            }
        }
        let mut acquired = m
            .state
            .compare_exchange(0, tid, Ordering::Acquire, Ordering::Relaxed)
            .is_ok();
        if !acquired {
            let mut pi_ok = true;
            loop {
                if (m.flags.load(Ordering::Acquire) & MF_UNRECOVERABLE) != 0 {
                    if is_robust {
                        rec.robust_head.list_op_pending.store(0, Ordering::Release);
                    }
                    return ENOTRECOVERABLE;
                }
                let op = if trylock {
                    FUTEX_TRYLOCK_PI
                } else {
                    FUTEX_LOCK_PI
                };
                let tptr = abstime.map_or(0, |t| core::ptr::from_ref(t) as usize);
                // SAFETY: `m.state` is a 4-byte aligned futex word; `tptr` is null or readable `timespec`.
                let raw = unsafe {
                    syscall6(
                        nr::FUTEX,
                        m.state.as_ptr() as usize,
                        op as usize,
                        0,
                        tptr,
                        0,
                        0,
                    )
                };
                match decode(raw) {
                    Ok(_) => {
                        acquired = true;
                        if (m.state.load(Ordering::Acquire) as u32 & FUTEX_OWNER_DIED) != 0 {
                            owner_died = true;
                            let cur = m.state.load(Ordering::Acquire) as u32;
                            let cleaned = ((cur & !FUTEX_OWNER_DIED) | (tid as u32)) as i32;
                            m.state.store(cleaned, Ordering::Release);
                        }
                        break;
                    }
                    Err(e) if e.0 == EOWNERDEAD => {
                        acquired = true;
                        owner_died = true;
                        break;
                    }
                    Err(e) if e.0 == EINTR && !trylock => continue,
                    Err(e) if e.0 == EAGAIN && !trylock => continue,
                    Err(e) if e.0 == ENOSYS || e.0 == EPERM => {
                        pi_ok = false;
                        break;
                    }
                    Err(e) if e.0 == EDEADLK && kind == PTHREAD_MUTEX_NORMAL => {
                        if is_robust {
                            rec.robust_head.list_op_pending.store(0, Ordering::Release);
                        }
                        if trylock {
                            return EBUSY;
                        }
                        let never = AtomicI32::new(0);
                        loop {
                            let err = if let Some(ts) = abstime {
                                futex_wait_bitset_shared(&never, 0, ts, CLOCK_REALTIME)
                            } else {
                                futex_wait_shared(&never, 0, None)
                            };
                            if err == -ETIMEDOUT {
                                return ETIMEDOUT;
                            }
                        }
                    }
                    Err(e) => {
                        if is_robust {
                            rec.robust_head.list_op_pending.store(0, Ordering::Release);
                        }
                        return if trylock && (e.0 == EAGAIN || e.0 == EDEADLK) {
                            EBUSY
                        } else {
                            e.0
                        };
                    }
                }
            }
            if !pi_ok {
                // Kernel declined PI futex (`ENOSYS`/`EPERM`); fall back to robust shared futex.
                if is_robust {
                    rec.robust_head.list_op_pending.store(0, Ordering::Release);
                }
                return robust_shared_loop(m, rec, tid, is_robust, abstime, trylock);
            }
        }
        if acquired && (m.flags.load(Ordering::Acquire) & MF_UNRECOVERABLE) != 0 {
            let _ = m
                .state
                .compare_exchange(tid, 0, Ordering::AcqRel, Ordering::Relaxed);
            // SAFETY: fallback PI unlock on unrecoverable transition.
            let _ = unsafe {
                syscall4(
                    nr::FUTEX,
                    m.state.as_ptr() as usize,
                    FUTEX_UNLOCK_PI as usize,
                    0,
                    0,
                )
            };
            if is_robust {
                rec.robust_head.list_op_pending.store(0, Ordering::Release);
            }
            return ENOTRECOVERABLE;
        }
        m.owner.store(tid, Ordering::Release);
        m.count.store(1, Ordering::Relaxed);
        if is_robust {
            robust_list_push(rec, m);
            rec.robust_head.list_op_pending.store(0, Ordering::Release);
            if owner_died {
                m.flags.fetch_or(MF_DEAD, Ordering::AcqRel);
                return EOWNERDEAD;
            }
        }
        return 0;
    }

    robust_shared_loop(m, rec, tid, is_robust, abstime, trylock)
}

fn robust_shared_loop(
    m: &MutexRepr,
    rec: &ThreadRecord,
    tid: c_int,
    is_robust: bool,
    abstime: Option<&timespec>,
    trylock: bool,
) -> c_int {
    let node_addr = (&raw const m.robust_next) as usize;
    if is_robust {
        rec.robust_head
            .list_op_pending
            .store(node_addr, Ordering::Release);
    }
    loop {
        if (m.flags.load(Ordering::Acquire) & MF_UNRECOVERABLE) != 0 {
            if is_robust {
                rec.robust_head.list_op_pending.store(0, Ordering::Release);
            }
            return ENOTRECOVERABLE;
        }
        let st = m.state.load(Ordering::Acquire) as u32;
        if st == 0 || (st & FUTEX_OWNER_DIED) != 0 {
            let dead = (st & FUTEX_OWNER_DIED) != 0;
            let next = ((tid as u32) | (st & FUTEX_WAITERS)) as i32;
            if m.state
                .compare_exchange(st as i32, next, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                if (m.flags.load(Ordering::Acquire) & MF_UNRECOVERABLE) != 0 {
                    let _ = m
                        .state
                        .compare_exchange(next, 0, Ordering::AcqRel, Ordering::Relaxed);
                    futex_wake_shared(&m.state, i32::MAX);
                    if is_robust {
                        rec.robust_head.list_op_pending.store(0, Ordering::Release);
                    }
                    return ENOTRECOVERABLE;
                }
                m.owner.store(tid, Ordering::Release);
                m.count.store(1, Ordering::Relaxed);
                if is_robust {
                    robust_list_push(rec, m);
                    rec.robust_head.list_op_pending.store(0, Ordering::Release);
                }
                if dead {
                    m.flags.fetch_or(MF_DEAD, Ordering::AcqRel);
                    return EOWNERDEAD;
                }
                return 0;
            }
            continue;
        }
        if trylock {
            if is_robust {
                rec.robust_head.list_op_pending.store(0, Ordering::Release);
            }
            return EBUSY;
        }
        let wait_val = if (st & FUTEX_WAITERS) == 0 {
            let w = (st | FUTEX_WAITERS) as i32;
            if m.state
                .compare_exchange(st as i32, w, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            w
        } else {
            st as i32
        };
        let err = if let Some(ts) = abstime {
            futex_wait_bitset_shared(&m.state, wait_val, ts, CLOCK_REALTIME)
        } else {
            futex_wait_shared(&m.state, wait_val, None)
        };
        if err == -ETIMEDOUT {
            if is_robust {
                rec.robust_head.list_op_pending.store(0, Ordering::Release);
            }
            return ETIMEDOUT;
        }
    }
}

/// Marks a robust mutex whose previous owner died as consistent (`pthread_mutex_consistent`).
///
/// # Safety
///
/// `mutex` must point to a robust `pthread_mutex_t` currently owned by the calling thread.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_consistent(mutex: *mut pthread_mutex_t) -> c_int {
    if mutex.is_null() {
        return EINVAL;
    }
    // SAFETY: `mutex` is non-null and aligned.
    let m = unsafe { &*mutex.cast::<MutexRepr>() };
    let flags = m.flags.load(Ordering::Acquire);
    if (flags & MF_ROBUST) == 0 || (flags & MF_DEAD) == 0 {
        return EINVAL;
    }
    if m.owner.load(Ordering::Acquire) != crate::unistd::gettid() {
        return EPERM;
    }
    m.flags.fetch_and(!MF_DEAD, Ordering::AcqRel);
    0
}

/// Locks `mutex`, blocking until acquired.
///
/// # Safety
///
/// `mutex` must point to an initialized `pthread_mutex_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_lock(mutex: *mut pthread_mutex_t) -> c_int {
    if mutex.is_null() {
        return EINVAL;
    }
    // SAFETY: `mutex` is non-null, aligned to 8 bytes, and initialized.
    let m = unsafe { &*mutex.cast::<MutexRepr>() };
    let flags = m.flags.load(Ordering::Acquire);
    let kind = m.kind.load(Ordering::Relaxed);
    let tid = crate::unistd::gettid();

    if (flags & (MF_ROBUST | MF_PI)) != 0 {
        // SAFETY: `m` is a valid initialized `MutexRepr`.
        return unsafe { robust_or_pi_lock(m, kind, tid, flags, None, false) };
    }

    let shared = (flags & MF_PSHARED) != 0;
    if kind != PTHREAD_MUTEX_NORMAL
        && m.state.load(Ordering::Acquire) != 0
        && m.owner.load(Ordering::Acquire) == tid
    {
        if kind == PTHREAD_MUTEX_ERRORCHECK {
            return EDEADLK;
        }
        if kind == PTHREAD_MUTEX_RECURSIVE {
            let cur = m.count.load(Ordering::Relaxed);
            let Some(next) = cur.checked_add(1) else {
                return EAGAIN;
            };
            m.count.store(next, Ordering::Relaxed);
            return 0;
        }
    }

    if m.state
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        loop {
            let st = m.state.load(Ordering::Relaxed);
            if st == 2
                || (st == 1
                    && m.state
                        .compare_exchange(1, 2, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok())
            {
                let _ = futex_wait_mode(&m.state, 2, None, shared);
            }
            if m.state
                .compare_exchange(0, 2, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
        }
    }

    m.owner.store(tid, Ordering::Release);
    m.count.store(1, Ordering::Relaxed);
    0
}

/// Attempts to lock `mutex` without blocking.
///
/// # Safety
///
/// `mutex` must point to an initialized `pthread_mutex_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_trylock(mutex: *mut pthread_mutex_t) -> c_int {
    if mutex.is_null() {
        return EINVAL;
    }
    // SAFETY: `mutex` is non-null and initialized.
    let m = unsafe { &*mutex.cast::<MutexRepr>() };
    let flags = m.flags.load(Ordering::Acquire);
    let kind = m.kind.load(Ordering::Relaxed);
    let tid = crate::unistd::gettid();

    if (flags & (MF_ROBUST | MF_PI)) != 0 {
        // SAFETY: `m` is a valid initialized `MutexRepr`.
        return unsafe { robust_or_pi_lock(m, kind, tid, flags, None, true) };
    }

    if kind == PTHREAD_MUTEX_RECURSIVE
        && m.state.load(Ordering::Acquire) != 0
        && m.owner.load(Ordering::Acquire) == tid
    {
        let cur = m.count.load(Ordering::Relaxed);
        let Some(next) = cur.checked_add(1) else {
            return EAGAIN;
        };
        m.count.store(next, Ordering::Relaxed);
        return 0;
    }

    if m.state
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        m.owner.store(tid, Ordering::Release);
        m.count.store(1, Ordering::Relaxed);
        0
    } else {
        EBUSY
    }
}

/// Locks `mutex`, failing with `ETIMEDOUT` if not acquired before `abstime`.
///
/// # Safety
///
/// `mutex` and `abstime` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_timedlock(
    mutex: *mut pthread_mutex_t,
    abstime: *const timespec,
) -> c_int {
    if mutex.is_null() || abstime.is_null() {
        return EINVAL;
    }
    // SAFETY: `abstime` is non-null and readable.
    let ts = unsafe { *abstime };
    if ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return EINVAL;
    }
    // SAFETY: `mutex` is non-null and aligned.
    let m = unsafe { &*mutex.cast::<MutexRepr>() };
    let flags = m.flags.load(Ordering::Acquire);
    let kind = m.kind.load(Ordering::Relaxed);
    let tid = crate::unistd::gettid();

    if (flags & (MF_ROBUST | MF_PI)) != 0 {
        // SAFETY: `m` is a valid initialized `MutexRepr`.
        return unsafe { robust_or_pi_lock(m, kind, tid, flags, Some(&ts), false) };
    }

    // SAFETY: `mutex` is valid; attempt fast trylock first.
    if unsafe { pthread_mutex_trylock(mutex) } == 0 {
        return 0;
    }
    if kind == PTHREAD_MUTEX_ERRORCHECK && m.owner.load(Ordering::Acquire) == tid {
        return EDEADLK;
    }
    let shared = (flags & MF_PSHARED) != 0;

    loop {
        let st = m.state.load(Ordering::Relaxed);
        if st == 2
            || (st == 1
                && m.state
                    .compare_exchange(1, 2, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok())
        {
            let err = if shared {
                futex_wait_bitset_shared(&m.state, 2, &ts, CLOCK_REALTIME)
            } else {
                futex_wait_bitset(&m.state, 2, &ts, CLOCK_REALTIME)
            };
            if err == -ETIMEDOUT {
                return ETIMEDOUT;
            }
        }
        if m.state
            .compare_exchange(0, 2, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            m.owner.store(tid, Ordering::Release);
            m.count.store(1, Ordering::Relaxed);
            return 0;
        }
    }
}

/// Unlocks `mutex`.
///
/// # Safety
///
/// `mutex` must be locked by the calling thread.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_unlock(mutex: *mut pthread_mutex_t) -> c_int {
    if mutex.is_null() {
        return EINVAL;
    }
    // SAFETY: `mutex` is non-null and properly aligned.
    let m = unsafe { &*mutex.cast::<MutexRepr>() };
    let flags = m.flags.load(Ordering::Acquire);
    let kind = m.kind.load(Ordering::Relaxed);
    let tid = crate::unistd::gettid();

    if (flags & (MF_ROBUST | MF_PI)) != 0 {
        if m.state.load(Ordering::Acquire) == 0 || m.owner.load(Ordering::Acquire) != tid {
            return EPERM;
        }
        if kind == PTHREAD_MUTEX_RECURSIVE {
            let cur = m.count.load(Ordering::Relaxed);
            if cur > 1 {
                m.count.store(cur - 1, Ordering::Relaxed);
                return 0;
            }
        }
        let is_robust = (flags & MF_ROBUST) != 0;
        let is_pi = (flags & MF_PI) != 0;
        // SAFETY: `current_thread_record` returns this thread's live `ThreadRecord`.
        let rec = unsafe { &*current_thread_record() };
        let node_addr = (&raw const m.robust_next) as usize;
        if is_robust {
            rec.robust_head
                .list_op_pending
                .store(node_addr, Ordering::Release);
            robust_list_remove(rec, m);
        }
        m.owner.store(0, Ordering::Release);
        m.count.store(0, Ordering::Relaxed);
        let dead = (flags & MF_DEAD) != 0;
        if dead {
            m.flags
                .store((flags & !MF_DEAD) | MF_UNRECOVERABLE, Ordering::Release);
        }
        if is_pi {
            if m.state
                .compare_exchange(tid, 0, Ordering::Release, Ordering::Relaxed)
                .is_err()
            {
                // SAFETY: `m.state` is a live futex word held by `tid`.
                let _ = unsafe {
                    syscall4(
                        nr::FUTEX,
                        m.state.as_ptr() as usize,
                        FUTEX_UNLOCK_PI as usize,
                        0,
                        0,
                    )
                };
            }
            if dead {
                futex_wake_shared(&m.state, i32::MAX);
            }
        } else {
            let prev = m.state.swap(0, Ordering::Release) as u32;
            if dead {
                futex_wake_shared(&m.state, i32::MAX);
            } else if (prev & FUTEX_WAITERS) != 0 {
                futex_wake_shared(&m.state, 1);
            }
        }
        if is_robust {
            rec.robust_head.list_op_pending.store(0, Ordering::Release);
        }
        return 0;
    }

    let shared = (flags & MF_PSHARED) != 0;
    if kind != PTHREAD_MUTEX_NORMAL {
        if m.state.load(Ordering::Acquire) == 0 || m.owner.load(Ordering::Acquire) != tid {
            return EPERM;
        }
        if kind == PTHREAD_MUTEX_RECURSIVE {
            let cur = m.count.load(Ordering::Relaxed);
            if cur > 1 {
                m.count.store(cur - 1, Ordering::Relaxed);
                return 0;
            }
        }
    }

    m.owner.store(0, Ordering::Release);
    m.count.store(0, Ordering::Relaxed);
    if m.state.swap(0, Ordering::Release) == 2 {
        futex_wake_mode(&m.state, 1, shared);
    }
    0
}

// ---------------------------------------------------------------------------
// Condition variables
// ---------------------------------------------------------------------------

/// Initializes condition variable attributes `attr`.
///
/// # Safety
///
/// `attr` must be valid for writes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_condattr_init(attr: *mut pthread_condattr_t) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and writable.
    unsafe { *attr = pthread_condattr_t::default() };
    0
}

/// Destroys condition variable attributes `attr`.
///
/// # Safety
///
/// `attr` must point to a valid `pthread_condattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_condattr_destroy(attr: *mut pthread_condattr_t) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    0
}

/// Sets the clock used by `pthread_cond_timedwait` (`CLOCK_REALTIME` or `CLOCK_MONOTONIC`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_condattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_condattr_setclock(
    attr: *mut pthread_condattr_t,
    clock_id: clockid_t,
) -> c_int {
    if attr.is_null() || (clock_id != CLOCK_REALTIME && clock_id != CLOCK_MONOTONIC) {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and writable for at least 4 bytes.
    let raw = unsafe { &mut *attr.cast::<u32>() };
    *raw = (*raw & !0x7) | ((clock_id as u32) & 0x7);
    0
}

/// Gets the clock configured on `attr`.
///
/// # Safety
///
/// `attr` and `clock_id` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_condattr_getclock(
    attr: *const pthread_condattr_t,
    clock_id: *mut clockid_t,
) -> c_int {
    if attr.is_null() || clock_id.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid.
    unsafe { *clock_id = ((*attr.cast::<u32>()) & 0x7) as c_int };
    0
}

/// Sets process-shared attribute on `attr` (`pthread_condattr_setpshared`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_condattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_condattr_setpshared(
    attr: *mut pthread_condattr_t,
    pshared: c_int,
) -> c_int {
    if attr.is_null() || (pshared != PTHREAD_PROCESS_PRIVATE && pshared != PTHREAD_PROCESS_SHARED) {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and valid.
    let raw = unsafe { &mut *attr.cast::<u32>() };
    *raw = (*raw & !(1 << 4)) | (((pshared as u32) & 1) << 4);
    0
}

/// Gets process-shared attribute from `attr` (`pthread_condattr_getpshared`).
///
/// # Safety
///
/// `attr` and `pshared` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_condattr_getpshared(
    attr: *const pthread_condattr_t,
    pshared: *mut c_int,
) -> c_int {
    if attr.is_null() || pshared.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    unsafe { *pshared = (((*attr.cast::<u32>()) >> 4) & 1) as c_int };
    0
}

/// Initializes condition variable `cond` with optional `attr`.
///
/// # Safety
///
/// `cond` must be valid for writes of one `pthread_cond_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_cond_init(
    cond: *mut pthread_cond_t,
    attr: *const pthread_condattr_t,
) -> c_int {
    if cond.is_null() {
        return EINVAL;
    }
    let (clock_id, pshared) = if attr.is_null() {
        (CLOCK_REALTIME, PTHREAD_PROCESS_PRIVATE)
    } else {
        // SAFETY: `attr` is non-null and readable.
        let raw = unsafe { *attr.cast::<u32>() };
        ((raw & 0x7) as c_int, ((raw >> 4) & 1) as c_int)
    };
    // SAFETY: `cond` is aligned to 8 bytes and spans 48 bytes.
    unsafe {
        *cond = PTHREAD_COND_INITIALIZER;
        let c = &*cond.cast::<CondRepr>();
        c.clock_id.store(clock_id, Ordering::Release);
        c.pshared.store(pshared, Ordering::Release);
    }
    0
}

/// Destroys condition variable `cond`.
///
/// # Safety
///
/// `cond` must have no blocked waiters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_cond_destroy(cond: *mut pthread_cond_t) -> c_int {
    if cond.is_null() {
        return EINVAL;
    }
    // SAFETY: `cond` is non-null.
    let c = unsafe { &*cond.cast::<CondRepr>() };
    if c.waiters.load(Ordering::Acquire) > 0 {
        return EBUSY;
    }
    0
}

/// Atomically releases `mutex` and waits on `cond`, then reacquires `mutex`.
///
/// # Safety
///
/// `cond` and `mutex` must be initialized, and `mutex` must be locked by the caller.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_cond_wait(
    cond: *mut pthread_cond_t,
    mutex: *mut pthread_mutex_t,
) -> c_int {
    if cond.is_null() || mutex.is_null() {
        return EINVAL;
    }
    pthread_testcancel();
    // SAFETY: `cond` is non-null and aligned.
    let c = unsafe { &*cond.cast::<CondRepr>() };
    let shared = c.pshared.load(Ordering::Acquire) == PTHREAD_PROCESS_SHARED;
    let op = if shared {
        FUTEX_WAIT
    } else {
        FUTEX_WAIT | FUTEX_PRIVATE_FLAG
    };
    c.waiters.fetch_add(1, Ordering::SeqCst);
    let seq = c.seq.load(Ordering::SeqCst);

    // SAFETY: caller holds `mutex`.
    let unlock_err = unsafe { pthread_mutex_unlock(mutex) };
    if unlock_err != 0 {
        c.waiters.fetch_sub(1, Ordering::Relaxed);
        return unlock_err;
    }

    // SAFETY: `current_thread_record` returns this thread's live `ThreadRecord`.
    let self_rec = unsafe { &*current_thread_record() };
    let mut canceled = false;
    while c.seq.load(Ordering::Acquire) == seq {
        // SAFETY: `c.seq` and `self_rec.cancel_active` are valid 4-byte atomics.
        let rc = unsafe {
            purelibc_syscall_cp_asm(
                self_rec.cancel_active.as_ptr(),
                nr::FUTEX,
                c.seq.as_ptr() as usize,
                op as usize,
                seq as u32 as usize,
                0,
                0,
                0,
            )
        };
        if rc == -(ECANCELED as isize) && self_rec.is_cancel_enabled() {
            canceled = true;
            break;
        }
        if rc != 0 && rc != -(EINTR as isize) {
            break;
        }
    }
    c.waiters.fetch_sub(1, Ordering::Relaxed);

    // SAFETY: reacquire `mutex` before returning or unwinding cleanup handlers.
    let lock_err = unsafe { pthread_mutex_lock(mutex) };
    if canceled {
        pthread_exit(core::ptr::without_provenance_mut(PTHREAD_CANCELED));
    }
    lock_err
}

/// Atomically releases `mutex` and waits on `cond` until `abstime`, then reacquires `mutex`.
///
/// # Safety
///
/// `cond`, `mutex`, and `abstime` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_cond_timedwait(
    cond: *mut pthread_cond_t,
    mutex: *mut pthread_mutex_t,
    abstime: *const timespec,
) -> c_int {
    if cond.is_null() || mutex.is_null() || abstime.is_null() {
        return EINVAL;
    }
    pthread_testcancel();
    // SAFETY: `abstime` is readable.
    let ts = unsafe { *abstime };
    if ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return EINVAL;
    }

    // SAFETY: `cond` is non-null and aligned.
    let c = unsafe { &*cond.cast::<CondRepr>() };
    let clock = c.clock_id.load(Ordering::Acquire);
    let shared = c.pshared.load(Ordering::Acquire) == PTHREAD_PROCESS_SHARED;
    let mut op = FUTEX_WAIT_BITSET;
    if !shared {
        op |= FUTEX_PRIVATE_FLAG;
    }
    if clock == CLOCK_REALTIME {
        op |= FUTEX_CLOCK_REALTIME;
    }
    c.waiters.fetch_add(1, Ordering::SeqCst);
    let seq = c.seq.load(Ordering::SeqCst);

    // SAFETY: caller holds `mutex`.
    let unlock_err = unsafe { pthread_mutex_unlock(mutex) };
    if unlock_err != 0 {
        c.waiters.fetch_sub(1, Ordering::Relaxed);
        return unlock_err;
    }

    // SAFETY: `current_thread_record` returns this thread's live `ThreadRecord`.
    let self_rec = unsafe { &*current_thread_record() };
    let mut result = 0;
    let mut canceled = false;
    while c.seq.load(Ordering::Acquire) == seq {
        // SAFETY: `c.seq` and `ts` are valid stack/shared objects.
        let rc = unsafe {
            purelibc_syscall_cp_asm(
                self_rec.cancel_active.as_ptr(),
                nr::FUTEX,
                c.seq.as_ptr() as usize,
                op as usize,
                seq as u32 as usize,
                (&raw const ts) as usize,
                0,
                FUTEX_BITSET_MATCH_ANY as usize,
            )
        };
        if rc == -(ECANCELED as isize) && self_rec.is_cancel_enabled() {
            canceled = true;
            break;
        }
        if rc == -(ETIMEDOUT as isize) {
            result = ETIMEDOUT;
            break;
        }
        if rc != 0 && rc != -(EINTR as isize) {
            break;
        }
    }
    c.waiters.fetch_sub(1, Ordering::Relaxed);

    // SAFETY: reacquire `mutex` even on timeout or cancellation per POSIX.
    let lock_err = unsafe { pthread_mutex_lock(mutex) };
    if canceled {
        pthread_exit(core::ptr::without_provenance_mut(PTHREAD_CANCELED));
    }
    if lock_err != 0 { lock_err } else { result }
}

/// Wakes at least one waiter blocked on `cond`.
///
/// # Safety
///
/// `cond` must point to an initialized `pthread_cond_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_cond_signal(cond: *mut pthread_cond_t) -> c_int {
    if cond.is_null() {
        return EINVAL;
    }
    // SAFETY: `cond` is non-null and aligned.
    let c = unsafe { &*cond.cast::<CondRepr>() };
    let shared = c.pshared.load(Ordering::Acquire) == PTHREAD_PROCESS_SHARED;
    c.seq.fetch_add(1, Ordering::SeqCst);
    if c.waiters.load(Ordering::SeqCst) > 0 {
        futex_wake_mode(&c.seq, 1, shared);
    }
    0
}

/// Wakes all waiters currently blocked on `cond`.
///
/// # Safety
///
/// `cond` must point to an initialized `pthread_cond_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_cond_broadcast(cond: *mut pthread_cond_t) -> c_int {
    if cond.is_null() {
        return EINVAL;
    }
    // SAFETY: `cond` is non-null and aligned.
    let c = unsafe { &*cond.cast::<CondRepr>() };
    let shared = c.pshared.load(Ordering::Acquire) == PTHREAD_PROCESS_SHARED;
    c.seq.fetch_add(1, Ordering::SeqCst);
    if c.waiters.load(Ordering::SeqCst) > 0 {
        futex_wake_mode(&c.seq, i32::MAX, shared);
    }
    0
}

// ---------------------------------------------------------------------------
// Read-write locks
// ---------------------------------------------------------------------------

/// Initializes read-write lock attributes `attr`.
///
/// # Safety
///
/// `attr` must be valid for writes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlockattr_init(attr: *mut pthread_rwlockattr_t) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and writable.
    unsafe { *attr = pthread_rwlockattr_t::default() };
    0
}

/// Destroys read-write lock attributes `attr`.
///
/// # Safety
///
/// `attr` must point to a valid `pthread_rwlockattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlockattr_destroy(attr: *mut pthread_rwlockattr_t) -> c_int {
    if attr.is_null() { EINVAL } else { 0 }
}

/// Sets process-shared attribute on `attr` (`pthread_rwlockattr_setpshared`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_rwlockattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlockattr_setpshared(
    attr: *mut pthread_rwlockattr_t,
    pshared: c_int,
) -> c_int {
    if attr.is_null() || (pshared != PTHREAD_PROCESS_PRIVATE && pshared != PTHREAD_PROCESS_SHARED) {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and writable.
    unsafe { *attr.cast::<u32>() = pshared as u32 };
    0
}

/// Gets process-shared attribute from `attr` (`pthread_rwlockattr_getpshared`).
///
/// # Safety
///
/// `attr` and `pshared` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlockattr_getpshared(
    attr: *const pthread_rwlockattr_t,
    pshared: *mut c_int,
) -> c_int {
    if attr.is_null() || pshared.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid.
    unsafe { *pshared = *attr.cast::<u32>() as c_int };
    0
}

/// Readers are preferred: new readers join while readers hold the lock (default kind).
pub const PTHREAD_RWLOCK_PREFER_READER_NP: c_int = 0;
/// Writers preferred; as in glibc this behaves like `PTHREAD_RWLOCK_PREFER_READER_NP`
/// because recursive read locking would otherwise deadlock.
pub const PTHREAD_RWLOCK_PREFER_WRITER_NP: c_int = 1;
/// Writers preferred: new readers wait while a writer is queued (no recursive read locks).
pub const PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP: c_int = 2;

/// Sets the lock kind on `attr` (`pthread_rwlockattr_setkind_np`, GNU).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_rwlockattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlockattr_setkind_np(
    attr: *mut pthread_rwlockattr_t,
    pref: c_int,
) -> c_int {
    if attr.is_null()
        || !matches!(
            pref,
            PTHREAD_RWLOCK_PREFER_READER_NP
                | PTHREAD_RWLOCK_PREFER_WRITER_NP
                | PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP
        )
    {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and 8 bytes long; the kind occupies bytes 4..8.
    unsafe { *attr.cast::<u32>().add(1) = pref as u32 };
    0
}

/// Reads the lock kind from `attr` (`pthread_rwlockattr_getkind_np`, GNU).
///
/// # Safety
///
/// `attr` and `pref` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlockattr_getkind_np(
    attr: *const pthread_rwlockattr_t,
    pref: *mut c_int,
) -> c_int {
    if attr.is_null() || pref.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid; the kind occupies bytes 4..8.
    unsafe { *pref = *attr.cast::<u32>().add(1) as c_int };
    0
}

/// Initializes read-write lock `rwlock`.
///
/// # Safety
///
/// `rwlock` must be valid for writes of one `pthread_rwlock_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlock_init(
    rwlock: *mut pthread_rwlock_t,
    attr: *const pthread_rwlockattr_t,
) -> c_int {
    if rwlock.is_null() {
        return EINVAL;
    }
    let (pshared, kind) = if attr.is_null() {
        (PTHREAD_PROCESS_PRIVATE, PTHREAD_RWLOCK_PREFER_READER_NP)
    } else {
        // SAFETY: `attr` is non-null and readable (8 bytes: pshared, kind).
        unsafe {
            (
                *attr.cast::<u32>() as c_int,
                *attr.cast::<u32>().add(1) as c_int,
            )
        }
    };
    // SAFETY: `rwlock` is non-null and writable.
    unsafe {
        *rwlock = PTHREAD_RWLOCK_INITIALIZER;
        let rw = &*rwlock.cast::<RwlockRepr>();
        rw.pshared.store(pshared, Ordering::Release);
        rw.kind.store(kind, Ordering::Release);
    }
    0
}

/// True when a new reader must wait although the lock is not write-held:
/// the writer-preferring non-recursive kind holds readers back while a writer waits.
#[inline]
fn reader_held_back(rw: &RwlockRepr) -> bool {
    rw.kind.load(Ordering::Acquire) == PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP
        && rw.writers_waiting.load(Ordering::SeqCst) > 0
}

/// Registers the calling writer as waiting (writer-preferring kind only).
#[inline]
fn writer_wait_begin(rw: &RwlockRepr) -> bool {
    if rw.kind.load(Ordering::Acquire) == PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP {
        rw.writers_waiting.fetch_add(1, Ordering::SeqCst);
        true
    } else {
        false
    }
}

/// Unregisters a waiting writer. When the last one leaves without taking the lock
/// (timeout) readers it was holding back are woken.
#[inline]
fn writer_wait_end(rw: &RwlockRepr, registered: bool, shared: bool) {
    if registered
        && rw.writers_waiting.fetch_sub(1, Ordering::SeqCst) == 1
        && rw.waiters.load(Ordering::SeqCst) > 0
    {
        futex_wake_mode(&rw.state, i32::MAX, shared);
    }
}

/// Destroys read-write lock `rwlock`.
///
/// # Safety
///
/// `rwlock` must not be locked.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlock_destroy(rwlock: *mut pthread_rwlock_t) -> c_int {
    if rwlock.is_null() {
        return EINVAL;
    }
    // SAFETY: `rwlock` is non-null.
    let rw = unsafe { &*rwlock.cast::<RwlockRepr>() };
    if rw.state.load(Ordering::Acquire) != 0 {
        return EBUSY;
    }
    0
}

/// Acquires read lock on `rwlock`.
///
/// # Safety
///
/// `rwlock` must point to an initialized `pthread_rwlock_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlock_rdlock(rwlock: *mut pthread_rwlock_t) -> c_int {
    if rwlock.is_null() {
        return EINVAL;
    }
    // SAFETY: `rwlock` is non-null and aligned.
    let rw = unsafe { &*rwlock.cast::<RwlockRepr>() };
    let shared = rw.pshared.load(Ordering::Acquire) == PTHREAD_PROCESS_SHARED;
    loop {
        let st = rw.state.load(Ordering::Acquire);
        if st >= 0 && !reader_held_back(rw) {
            let Some(next) = st.checked_add(1) else {
                return EAGAIN;
            };
            if rw
                .state
                .compare_exchange(st, next, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return 0;
            }
        } else {
            rw.waiters.fetch_add(1, Ordering::SeqCst);
            if rw.state.load(Ordering::SeqCst) == st && (st < 0 || reader_held_back(rw)) {
                let _ = futex_wait_mode(&rw.state, st, None, shared);
            }
            rw.waiters.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Attempts to acquire read lock without blocking.
///
/// # Safety
///
/// `rwlock` must point to an initialized `pthread_rwlock_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlock_tryrdlock(rwlock: *mut pthread_rwlock_t) -> c_int {
    if rwlock.is_null() {
        return EINVAL;
    }
    // SAFETY: `rwlock` is non-null and aligned.
    let rw = unsafe { &*rwlock.cast::<RwlockRepr>() };
    loop {
        let st = rw.state.load(Ordering::Acquire);
        if st < 0 || reader_held_back(rw) {
            return EBUSY;
        }
        let Some(next) = st.checked_add(1) else {
            return EAGAIN;
        };
        if rw
            .state
            .compare_exchange(st, next, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return 0;
        }
    }
}

/// Acquires read lock on `rwlock`, failing with `ETIMEDOUT` past `abstime`.
///
/// # Safety
///
/// `rwlock` and `abstime` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlock_timedrdlock(
    rwlock: *mut pthread_rwlock_t,
    abstime: *const timespec,
) -> c_int {
    if rwlock.is_null() || abstime.is_null() {
        return EINVAL;
    }
    // SAFETY: `abstime` is non-null and readable.
    let ts = unsafe { *abstime };
    if ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return EINVAL;
    }
    // SAFETY: `rwlock` is non-null and aligned.
    let rw = unsafe { &*rwlock.cast::<RwlockRepr>() };
    let shared = rw.pshared.load(Ordering::Acquire) == PTHREAD_PROCESS_SHARED;
    loop {
        let st = rw.state.load(Ordering::Acquire);
        if st >= 0 && !reader_held_back(rw) {
            let Some(next) = st.checked_add(1) else {
                return EAGAIN;
            };
            if rw
                .state
                .compare_exchange(st, next, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return 0;
            }
        } else {
            rw.waiters.fetch_add(1, Ordering::SeqCst);
            let mut timed_out = false;
            if rw.state.load(Ordering::SeqCst) == st && (st < 0 || reader_held_back(rw)) {
                let err = if shared {
                    futex_wait_bitset_shared(&rw.state, st, &ts, CLOCK_REALTIME)
                } else {
                    futex_wait_bitset(&rw.state, st, &ts, CLOCK_REALTIME)
                };
                timed_out = err == -ETIMEDOUT;
            }
            rw.waiters.fetch_sub(1, Ordering::Relaxed);
            if timed_out {
                return ETIMEDOUT;
            }
        }
    }
}

/// Acquires exclusive write lock on `rwlock`.
///
/// # Safety
///
/// `rwlock` must point to an initialized `pthread_rwlock_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlock_wrlock(rwlock: *mut pthread_rwlock_t) -> c_int {
    if rwlock.is_null() {
        return EINVAL;
    }
    // SAFETY: `rwlock` is non-null and aligned.
    let rw = unsafe { &*rwlock.cast::<RwlockRepr>() };
    let shared = rw.pshared.load(Ordering::Acquire) == PTHREAD_PROCESS_SHARED;
    let tid = crate::unistd::gettid();
    if rw.state.load(Ordering::Acquire) == -1 && rw.writer.load(Ordering::Acquire) == tid {
        return EDEADLK;
    }
    let registered = writer_wait_begin(rw);
    loop {
        let st = rw.state.load(Ordering::Acquire);
        if st == 0 {
            if rw
                .state
                .compare_exchange(0, -1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                rw.writer.store(tid, Ordering::Release);
                writer_wait_end(rw, registered, shared);
                return 0;
            }
        } else {
            rw.waiters.fetch_add(1, Ordering::SeqCst);
            if rw.state.load(Ordering::SeqCst) == st {
                let _ = futex_wait_mode(&rw.state, st, None, shared);
            }
            rw.waiters.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Attempts to acquire exclusive write lock without blocking.
///
/// # Safety
///
/// `rwlock` must point to an initialized `pthread_rwlock_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlock_trywrlock(rwlock: *mut pthread_rwlock_t) -> c_int {
    if rwlock.is_null() {
        return EINVAL;
    }
    // SAFETY: `rwlock` is non-null and aligned.
    let rw = unsafe { &*rwlock.cast::<RwlockRepr>() };
    if rw
        .state
        .compare_exchange(0, -1, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        rw.writer.store(crate::unistd::gettid(), Ordering::Release);
        0
    } else {
        EBUSY
    }
}

/// Acquires exclusive write lock on `rwlock`, failing with `ETIMEDOUT` past `abstime`.
///
/// # Safety
///
/// `rwlock` and `abstime` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlock_timedwrlock(
    rwlock: *mut pthread_rwlock_t,
    abstime: *const timespec,
) -> c_int {
    if rwlock.is_null() || abstime.is_null() {
        return EINVAL;
    }
    // SAFETY: `abstime` is non-null and readable.
    let ts = unsafe { *abstime };
    if ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return EINVAL;
    }
    // SAFETY: `rwlock` is non-null and aligned.
    let rw = unsafe { &*rwlock.cast::<RwlockRepr>() };
    let shared = rw.pshared.load(Ordering::Acquire) == PTHREAD_PROCESS_SHARED;
    let tid = crate::unistd::gettid();
    if rw.state.load(Ordering::Acquire) == -1 && rw.writer.load(Ordering::Acquire) == tid {
        return EDEADLK;
    }
    let registered = writer_wait_begin(rw);
    loop {
        let st = rw.state.load(Ordering::Acquire);
        if st == 0 {
            if rw
                .state
                .compare_exchange(0, -1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                rw.writer.store(tid, Ordering::Release);
                writer_wait_end(rw, registered, shared);
                return 0;
            }
        } else {
            rw.waiters.fetch_add(1, Ordering::SeqCst);
            let mut timed_out = false;
            if rw.state.load(Ordering::SeqCst) == st {
                let err = if shared {
                    futex_wait_bitset_shared(&rw.state, st, &ts, CLOCK_REALTIME)
                } else {
                    futex_wait_bitset(&rw.state, st, &ts, CLOCK_REALTIME)
                };
                timed_out = err == -ETIMEDOUT;
            }
            rw.waiters.fetch_sub(1, Ordering::Relaxed);
            if timed_out {
                // Readers held back by this writer may proceed now.
                writer_wait_end(rw, registered, shared);
                return ETIMEDOUT;
            }
        }
    }
}

/// Releases either a read lock or the write lock held on `rwlock`.
///
/// # Safety
///
/// The calling thread must hold a lock on `rwlock`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlock_unlock(rwlock: *mut pthread_rwlock_t) -> c_int {
    if rwlock.is_null() {
        return EINVAL;
    }
    // SAFETY: `rwlock` is non-null and aligned.
    let rw = unsafe { &*rwlock.cast::<RwlockRepr>() };
    let shared = rw.pshared.load(Ordering::Acquire) == PTHREAD_PROCESS_SHARED;
    let st = rw.state.load(Ordering::Acquire);
    if st == -1 {
        rw.writer.store(0, Ordering::Release);
        rw.state.store(0, Ordering::SeqCst);
        if rw.waiters.load(Ordering::SeqCst) > 0 {
            futex_wake_mode(&rw.state, i32::MAX, shared);
        }
        return 0;
    }
    if st > 0 {
        let prev = rw.state.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && rw.waiters.load(Ordering::SeqCst) > 0 {
            futex_wake_mode(&rw.state, i32::MAX, shared);
        }
        return 0;
    }
    EPERM
}

// ---------------------------------------------------------------------------
// Once, Spinlock, Barrier, TLS keys
// ---------------------------------------------------------------------------

/// Executes `init_routine` exactly once across all callers sharing `once_control`.
///
/// # Safety
///
/// `once_control` must be valid; `init_routine`, when supplied, must be safe to call once.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_once(
    once_control: *mut pthread_once_t,
    init_routine: Option<unsafe extern "C" fn()>,
) -> c_int {
    if once_control.is_null() {
        return EINVAL;
    }
    // SAFETY: `pthread_once_t` is `c_int` (`i32`), matching `AtomicI32` layout.
    let state = unsafe { &*once_control.cast::<AtomicI32>() };
    loop {
        match state.load(Ordering::Acquire) {
            2 => return 0,
            0 => {
                if state
                    .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    // POSIX: if `init_routine` is cancelled, restore once-control
                    // so a later waiter can retry (otherwise state stays at 1 forever).
                    let mut cleanup = CleanupNode::new();
                    // SAFETY: `cleanup` lives on this stack until popped below;
                    // `state` outlives the once call.
                    unsafe {
                        __purelibc_cleanup_push(
                            &raw mut cleanup,
                            Some(pthread_once_cancel_restore),
                            once_control.cast(),
                        );
                    }
                    if let Some(func) = init_routine {
                        // SAFETY: caller guarantees `init_routine` is valid for one call.
                        unsafe { func() };
                    }
                    // Publish completion before popping cleanup so an async
                    // cancel in the pop window cannot leave state stuck at 1
                    // (cleanup only rolls back state `1` → `0`).
                    state.store(2, Ordering::Release);
                    futex_wake(state, i32::MAX);
                    // SAFETY: matches the push above; do not run the handler.
                    unsafe { __purelibc_cleanup_pop(&raw mut cleanup, 0) };
                    return 0;
                }
            }
            _ => {
                let _ = futex_wait(state, 1, None);
            }
        }
    }
}

/// Cleanup for [`pthread_once`]: reset once-control after cancel of `init_routine`.
///
/// # Safety
///
/// `arg` must point at the live `pthread_once_t` / `AtomicI32` once-control.
unsafe extern "C" fn pthread_once_cancel_restore(arg: *mut c_void) {
    if arg.is_null() {
        return;
    }
    // SAFETY: installed only with the once-control pointer from `pthread_once`.
    let state = unsafe { &*arg.cast::<AtomicI32>() };
    // Only roll back an in-progress init. If completion already published
    // state `2`, leave it alone (async-cancel race after successful init).
    if state
        .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        futex_wake(state, i32::MAX);
    }
}

/// Initializes a spinlock.
///
/// # Safety
///
/// `lock` must be valid for writes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_spin_init(
    lock: *mut pthread_spinlock_t,
    _pshared: c_int,
) -> c_int {
    if lock.is_null() {
        return EINVAL;
    }
    // SAFETY: `pthread_spinlock_t` has `AtomicI32` layout.
    unsafe { (*lock.cast::<AtomicI32>()).store(0, Ordering::Release) };
    0
}

/// Destroys a spinlock.
///
/// # Safety
///
/// `lock` must not be held.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_spin_destroy(lock: *mut pthread_spinlock_t) -> c_int {
    if lock.is_null() { EINVAL } else { 0 }
}

/// Acquires spinlock `lock`.
///
/// # Safety
///
/// `lock` must be initialized.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_spin_lock(lock: *mut pthread_spinlock_t) -> c_int {
    if lock.is_null() {
        return EINVAL;
    }
    // SAFETY: `lock` is valid and 4-byte aligned.
    let s = unsafe { &*lock.cast::<AtomicI32>() };
    while s
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    0
}

/// Attempts to acquire spinlock `lock` without spinning.
///
/// # Safety
///
/// `lock` must be initialized.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_spin_trylock(lock: *mut pthread_spinlock_t) -> c_int {
    if lock.is_null() {
        return EINVAL;
    }
    // SAFETY: `lock` is valid and 4-byte aligned.
    let s = unsafe { &*lock.cast::<AtomicI32>() };
    if s.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        0
    } else {
        EBUSY
    }
}

/// Releases spinlock `lock`.
///
/// # Safety
///
/// `lock` must be held by the calling thread.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_spin_unlock(lock: *mut pthread_spinlock_t) -> c_int {
    if lock.is_null() {
        return EINVAL;
    }
    // SAFETY: `lock` is valid and 4-byte aligned.
    unsafe { (*lock.cast::<AtomicI32>()).store(0, Ordering::Release) };
    0
}

/// Initializes barrier attributes `attr`.
///
/// # Safety
///
/// `attr` must be valid for writes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_barrierattr_init(attr: *mut pthread_barrierattr_t) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and writable.
    unsafe { *attr = pthread_barrierattr_t::default() };
    0
}

/// Destroys barrier attributes `attr`.
///
/// # Safety
///
/// `attr` must point to a valid `pthread_barrierattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_barrierattr_destroy(attr: *mut pthread_barrierattr_t) -> c_int {
    if attr.is_null() { EINVAL } else { 0 }
}

/// Sets process-shared attribute on `attr` (`pthread_barrierattr_setpshared`).
///
/// # Safety
///
/// `attr` must point to an initialized `pthread_barrierattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_barrierattr_setpshared(
    attr: *mut pthread_barrierattr_t,
    pshared: c_int,
) -> c_int {
    if attr.is_null() || (pshared != PTHREAD_PROCESS_PRIVATE && pshared != PTHREAD_PROCESS_SHARED) {
        return EINVAL;
    }
    // SAFETY: `attr` is non-null and writable.
    unsafe { *attr.cast::<u32>() = pshared as u32 };
    0
}

/// Gets process-shared attribute from `attr` (`pthread_barrierattr_getpshared`).
///
/// # Safety
///
/// `attr` and `pshared` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_barrierattr_getpshared(
    attr: *const pthread_barrierattr_t,
    pshared: *mut c_int,
) -> c_int {
    if attr.is_null() || pshared.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid.
    unsafe { *pshared = *attr.cast::<u32>() as c_int };
    0
}

/// Initializes barrier `barrier` for `count` participating threads.
///
/// # Safety
///
/// `barrier` must be valid for writes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_barrier_init(
    barrier: *mut pthread_barrier_t,
    attr: *const pthread_barrierattr_t,
    count: c_uint,
) -> c_int {
    if barrier.is_null() || count == 0 {
        return EINVAL;
    }
    let pshared = if attr.is_null() {
        PTHREAD_PROCESS_PRIVATE
    } else {
        // SAFETY: `attr` is non-null and readable.
        unsafe { *attr.cast::<u32>() as c_int }
    };
    // SAFETY: `barrier` is non-null and aligned to 8 bytes.
    unsafe {
        *barrier = pthread_barrier_t::default();
        let b = &*barrier.cast::<BarrierRepr>();
        b.count.store(count, Ordering::Release);
        b.remaining.store(count, Ordering::Release);
        b.pshared.store(pshared, Ordering::Release);
    }
    0
}

/// Destroys barrier `barrier`.
///
/// # Safety
///
/// No thread may be waiting at `barrier`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_barrier_destroy(barrier: *mut pthread_barrier_t) -> c_int {
    if barrier.is_null() { EINVAL } else { 0 }
}

/// Synchronizes the calling thread at `barrier`, returning [`PTHREAD_BARRIER_SERIAL_THREAD`]
/// to exactly one thread and `0` to the rest.
///
/// # Safety
///
/// `barrier` must point to an initialized `pthread_barrier_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_barrier_wait(barrier: *mut pthread_barrier_t) -> c_int {
    if barrier.is_null() {
        return EINVAL;
    }
    // SAFETY: `barrier` is non-null and aligned.
    let b = unsafe { &*barrier.cast::<BarrierRepr>() };
    let total = b.count.load(Ordering::Acquire);
    if total == 0 {
        return EINVAL;
    }
    let shared = b.pshared.load(Ordering::Acquire) == PTHREAD_PROCESS_SHARED;
    let barrier_gen = b.generation.load(Ordering::Acquire);
    if b.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
        b.remaining.store(total, Ordering::Release);
        b.generation.fetch_add(1, Ordering::Release);
        futex_wake_mode(&b.generation, i32::MAX, shared);
        return PTHREAD_BARRIER_SERIAL_THREAD;
    }
    while b.generation.load(Ordering::Acquire) == barrier_gen {
        let _ = futex_wait_mode(&b.generation, barrier_gen, None, shared);
    }
    0
}

/// Allocates a thread-specific data key with optional `destructor`.
///
/// # Safety
///
/// `key` must point to a writable `pthread_key_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_key_create(
    key: *mut pthread_key_t,
    destructor: Option<unsafe extern "C" fn(*mut c_void)>,
) -> c_int {
    if key.is_null() {
        return EINVAL;
    }
    let dtor = destructor.map_or(0, |f| f as usize);
    match alloc_key(dtor) {
        Ok(k) => {
            // SAFETY: `key` is non-null and writable.
            unsafe { *key = k };
            0
        }
        Err(e) => e,
    }
}

/// Deletes thread-specific data key `key`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_key_delete(key: pthread_key_t) -> c_int {
    free_key(key)
}

/// Associates `value` with `key` for the calling thread.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_setspecific(key: pthread_key_t, value: *const c_void) -> c_int {
    let Some(key_gen) = key_active_gen(key) else {
        return EINVAL;
    };
    let idx = key as usize;
    // SAFETY: `current_thread_record` returns a live `ThreadRecord` for this thread.
    let rec = unsafe { &*current_thread_record() };
    rec.specific_gen[idx].store(key_gen, Ordering::Release);
    rec.specific[idx].store(value as usize, Ordering::Release);
    0
}

/// Returns the calling thread's current value for `key`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_getspecific(key: pthread_key_t) -> *mut c_void {
    let Some(key_gen) = key_active_gen(key) else {
        return null_mut();
    };
    let idx = key as usize;
    // SAFETY: `current_thread_record` returns a live `ThreadRecord` for this thread.
    let rec = unsafe { &*current_thread_record() };
    if rec.specific_gen[idx].load(Ordering::Acquire) != key_gen {
        return null_mut();
    }
    rec.specific[idx].load(Ordering::Acquire) as *mut c_void
}

// ---------------------------------------------------------------------------
// GNU / NP pthread extensions
// ---------------------------------------------------------------------------

/// No signal mask is stored in the attribute (`pthread_attr_getsigmask_np`).
pub const PTHREAD_ATTR_NO_SIGMASK_NP: c_int = -1;

static CONCURRENCY_LEVEL: AtomicI32 = AtomicI32::new(0);
#[cfg(target_arch = "x86_64")]
static DEFAULT_ATTR: SyncCell<pthread_attr_t> = SyncCell::new(pthread_attr_t { __size: [0; 7] });
#[cfg(target_arch = "aarch64")]
static DEFAULT_ATTR: SyncCell<pthread_attr_t> = SyncCell::new(pthread_attr_t { __size: [0; 8] });
static DEFAULT_ATTR_READY: AtomicBool = AtomicBool::new(false);

fn default_attr_slot() -> &'static SyncCell<pthread_attr_t> {
    if !DEFAULT_ATTR_READY.load(Ordering::Acquire) {
        let mut attr = pthread_attr_t::default();
        pack_attr(&mut attr, ThreadAttr::default());
        // SAFETY: process-wide default; first writer wins, later ones overwrite the same value.
        unsafe { *DEFAULT_ATTR.as_ptr() = attr };
        DEFAULT_ATTR_READY.store(true, Ordering::Release);
    }
    &DEFAULT_ATTR
}

/// Sets the signal mask stored in `attr` (`pthread_attr_setsigmask_np`).
///
/// # Safety
///
/// `attr` must be initialised; `sigmask` must be null or a readable `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_setsigmask_np(
    attr: *mut pthread_attr_t,
    sigmask: *const crate::types::sigset_t,
) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is initialised per the caller contract.
    let ref_attr = unsafe { &mut *attr };
    let mut cfg = unpack_attr(ref_attr);
    if sigmask.is_null() {
        if cfg.extension != 0 {
            // SAFETY: live extension owned by the attribute.
            let ext = unsafe {
                &mut *core::ptr::with_exposed_provenance_mut::<AttrExtension>(cfg.extension)
            };
            ext.sigmask_set = false;
            // Drop the extension when it only existed for the mask.
            if cfg.cpuset == 0 && ext.cpusetsize == 0 {
                cfg.cpusetsize = 0;
                free_attr_owned(&mut cfg);
            }
        }
        pack_attr(ref_attr, cfg);
        return 0;
    }
    let ext = match ensure_attr_extension(&mut cfg) {
        Ok(p) => p,
        Err(e) => return e,
    };
    // SAFETY: `sigmask` is readable; `ext` is our extension.
    unsafe {
        (*ext).sigmask = (*sigmask).__val;
        // Filter the two glibc internal signals (SIGCANCEL / SIGSETXID).
        (*ext).sigmask[0] &= !purelibc_core::signal::INTERNAL_SIG_MASK;
        (*ext).sigmask_set = true;
    }
    pack_attr(ref_attr, cfg);
    0
}

/// Reads the signal mask stored in `attr` (`pthread_attr_getsigmask_np`).
///
/// # Safety
///
/// `attr` must be initialised; `sigmask` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_getsigmask_np(
    attr: *const pthread_attr_t,
    sigmask: *mut crate::types::sigset_t,
) -> c_int {
    if attr.is_null() || sigmask.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is initialised; `sigmask` is writable.
    let cfg = unpack_attr(unsafe { &*attr });
    if cfg.extension == 0 {
        // SAFETY: wipe the caller's set.
        unsafe { *sigmask = crate::types::sigset_t::default() };
        return PTHREAD_ATTR_NO_SIGMASK_NP;
    }
    // SAFETY: live extension.
    let ext = unsafe { &*core::ptr::with_exposed_provenance::<AttrExtension>(cfg.extension) };
    if !ext.sigmask_set {
        // SAFETY: `sigmask` is writable per the caller contract.
        unsafe { *sigmask = crate::types::sigset_t::default() };
        return PTHREAD_ATTR_NO_SIGMASK_NP;
    }
    // SAFETY: `sigmask` is writable; `ext.sigmask` is a full set.
    unsafe {
        (*sigmask).__val = ext.sigmask;
    }
    0
}

/// Deprecated stack-address setter (`pthread_attr_setstackaddr`).
///
/// # Safety
///
/// `attr` must be initialised; `stackaddr` must span the current stack size.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_setstackaddr(
    attr: *mut pthread_attr_t,
    stackaddr: *mut c_void,
) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is initialised.
    let ref_attr = unsafe { &mut *attr };
    let mut cfg = unpack_attr(ref_attr);
    cfg.stackaddr = stackaddr.expose_provenance();
    pack_attr(ref_attr, cfg);
    0
}

/// Deprecated stack-address getter (`pthread_attr_getstackaddr`).
///
/// # Safety
///
/// `attr` must be initialised; `stackaddr` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_attr_getstackaddr(
    attr: *const pthread_attr_t,
    stackaddr: *mut *mut c_void,
) -> c_int {
    if attr.is_null() || stackaddr.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    let cfg = unpack_attr(unsafe { &*attr });
    // SAFETY: `stackaddr` is writable per the caller contract.
    unsafe { *stackaddr = core::ptr::with_exposed_provenance_mut(cfg.stackaddr) };
    0
}

/// Sets the process-wide default attributes for `pthread_create` (`pthread_setattr_default_np`).
///
/// # Safety
///
/// `attr` must be an initialised attribute without a custom stack address.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_setattr_default_np(attr: *const pthread_attr_t) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is initialised.
    let cfg = unpack_attr(unsafe { &*attr });
    if cfg.stackaddr != 0 {
        return EINVAL;
    }
    let mut stored = pthread_attr_t::default();
    pack_attr(&mut stored, cfg);
    // SAFETY: process-wide default slot.
    unsafe { *default_attr_slot().as_ptr() = stored };
    0
}

/// Reads the process-wide default attributes (`pthread_getattr_default_np`).
///
/// # Safety
///
/// `attr` must be writable for one `pthread_attr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_getattr_default_np(attr: *mut pthread_attr_t) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: both sides are live `pthread_attr_t`s.
    unsafe { *attr = *default_attr_slot().as_ptr() };
    0
}

/// Fills `attr` with the attributes of the running `thread` (`pthread_getattr_np`).
///
/// # Safety
///
/// `attr` must be writable; `thread` must name a live thread.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_getattr_np(thread: pthread_t, attr: *mut pthread_attr_t) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    let ptr = thread as usize;
    let reg = REGISTRY.lock();
    let is_main = ptr == MAIN_RECORD.as_ptr() as usize;
    if !is_main && !reg.contains_active(ptr) {
        return ESRCH;
    }
    // SAFETY: `ptr` is the main record or an active thread.
    let rec = unsafe { &*(ptr as *const ThreadRecord) };
    let detach = match rec.join_state.load(Ordering::Acquire) {
        DETACHED => PTHREAD_CREATE_DETACHED,
        _ => PTHREAD_CREATE_JOINABLE,
    };
    let (stackaddr, stacksize) = if rec.map_base.is_null() || rec.map_size == 0 {
        (0usize, PTHREAD_STACK_MIN)
    } else {
        // Stacks grow down: the top is the end of the mapping.
        (
            rec.map_base.expose_provenance() + rec.map_size,
            rec.map_size,
        )
    };
    drop(reg);
    let cfg = ThreadAttr {
        detachstate: detach,
        stacksize,
        guardsize: 0,
        stackaddr,
        ..ThreadAttr::default()
    };
    // SAFETY: `attr` is writable.
    unsafe {
        *attr = pthread_attr_t::default();
        pack_attr(&mut *attr, cfg);
    }
    0
}

/// Joins `thread` without blocking (`pthread_tryjoin_np`).
///
/// # Safety
///
/// Same as [`pthread_join`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_tryjoin_np(thread: pthread_t, retval: *mut *mut c_void) -> c_int {
    let ptr = thread as usize;
    {
        let reg = REGISTRY.lock();
        if !reg.contains_active(ptr) {
            return ESRCH;
        }
        // SAFETY: active record.
        let rec = unsafe { &*(ptr as *const ThreadRecord) };
        if !rec.has_exited.load(Ordering::Acquire) || rec.tid_futex.load(Ordering::Acquire) != 0 {
            return EBUSY;
        }
    }
    // SAFETY: the thread has exited; join reclaims it.
    unsafe { pthread_join(thread, retval) }
}

/// Joins `thread` until `abstime` on `CLOCK_REALTIME` (`pthread_timedjoin_np`).
///
/// # Safety
///
/// Same as [`pthread_join`]; `abstime` may be null (then wait forever).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_timedjoin_np(
    thread: pthread_t,
    retval: *mut *mut c_void,
    abstime: *const timespec,
) -> c_int {
    // SAFETY: forwarded.
    unsafe { pthread_clockjoin_np(thread, retval, CLOCK_REALTIME, abstime) }
}

/// Joins `thread` until `abstime` on `clockid` (`pthread_clockjoin_np`).
///
/// # Safety
///
/// Same as [`pthread_join`]; `abstime` may be null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_clockjoin_np(
    thread: pthread_t,
    retval: *mut *mut c_void,
    clockid: clockid_t,
    abstime: *const timespec,
) -> c_int {
    if clockid != CLOCK_REALTIME && clockid != CLOCK_MONOTONIC {
        return EINVAL;
    }
    if abstime.is_null() {
        // SAFETY: unbounded join.
        return unsafe { pthread_join(thread, retval) };
    }
    // SAFETY: `abstime` is readable.
    let ts = unsafe { *abstime };
    if ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return EINVAL;
    }
    pthread_testcancel();
    if thread == pthread_self() {
        return EDEADLK;
    }
    let ptr = thread as usize;
    {
        let reg = REGISTRY.lock();
        if !reg.contains_active(ptr) {
            return ESRCH;
        }
        // SAFETY: active record.
        let rec = unsafe { &*(ptr as *const ThreadRecord) };
        loop {
            let st = rec.join_state.load(Ordering::Acquire);
            if st == JOINABLE || st == EXITED_JOINABLE {
                if rec
                    .join_state
                    .compare_exchange(st, JOINED, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break;
                }
            } else {
                return EINVAL;
            }
        }
    }
    // SAFETY: claimed for joining.
    let rec = unsafe { &*(ptr as *const ThreadRecord) };
    // SAFETY: returns this thread's live record.
    let self_rec = unsafe { &*current_thread_record() };
    loop {
        let tid_val = rec.tid_futex.load(Ordering::Acquire);
        if tid_val == 0 {
            break;
        }
        let err = futex_wait_bitset(&rec.tid_futex, tid_val, &ts, clockid);
        if err == -ETIMEDOUT {
            let _reg = REGISTRY.lock();
            let restored = if rec.has_exited.load(Ordering::Acquire) {
                EXITED_JOINABLE
            } else {
                JOINABLE
            };
            rec.join_state.store(restored, Ordering::Release);
            return ETIMEDOUT;
        }
        if err == -ECANCELED && self_rec.is_cancel_enabled() {
            let _reg = REGISTRY.lock();
            let restored = if rec.has_exited.load(Ordering::Acquire) {
                EXITED_JOINABLE
            } else {
                JOINABLE
            };
            rec.join_state.store(restored, Ordering::Release);
            drop(_reg);
            pthread_exit(core::ptr::without_provenance_mut(PTHREAD_CANCELED));
        }
    }
    // SAFETY: exited; finish like `pthread_join`.
    unsafe { finish_join(ptr, rec, retval) }
}

/// Completes a join after `tid_futex` has cleared.
///
/// # Safety
///
/// `rec` must be the record at `ptr`, already claimed with `JOINED`.
unsafe fn finish_join(ptr: usize, rec: &ThreadRecord, retval: *mut *mut c_void) -> c_int {
    if !retval.is_null() {
        // SAFETY: writable per caller.
        unsafe { *retval = rec.retval.load(Ordering::Acquire) as *mut c_void };
    }
    let map_base = rec.map_base;
    let map_size = rec.map_size;
    let tls_base = rec.tls_base;
    let tls_len = rec.tls_len;
    {
        let mut reg = REGISTRY.lock();
        reg.remove_active(ptr);
    }
    drain_and_reclaim_retired();
    if !map_base.is_null() && map_size > 0 {
        // SAFETY: target has exited.
        let _ = unsafe { crate::sys::mman::munmap(map_base, map_size) };
    }
    // SAFETY: target has exited.
    unsafe { purelibc_arch::tls::free_thread_tls(tls_base, tls_len) };
    // SAFETY: `ptr` was allocated with `malloc`.
    unsafe { free(ptr as *mut c_void) };
    0
}

/// Yields the processor (`pthread_yield`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_yield() -> c_int {
    crate::sched::sched_yield()
}

/// Returns the concurrency hint (`pthread_getconcurrency`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_getconcurrency() -> c_int {
    CONCURRENCY_LEVEL.load(Ordering::Relaxed)
}

/// Sets the concurrency hint (`pthread_setconcurrency`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_setconcurrency(level: c_int) -> c_int {
    if level < 0 {
        return EINVAL;
    }
    CONCURRENCY_LEVEL.store(level, Ordering::Relaxed);
    0
}

/// Returns the kernel TID of `thread` (`pthread_gettid_np`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_gettid_np(thread: pthread_t) -> pid_t {
    if thread == 0 || thread == pthread_self() {
        return crate::unistd::gettid();
    }
    thread_tid_of(thread).unwrap_or(-1)
}

/// Reads the thread name of `thread` (`pthread_getname_np`).
///
/// # Safety
///
/// `buf` must be writable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_getname_np(
    thread: pthread_t,
    buf: *mut c_char,
    len: size_t,
) -> c_int {
    if buf.is_null() || len < 16 {
        return ERANGE;
    }
    if thread == pthread_self() {
        // SAFETY: `buf` is writable for at least 16 bytes (`PR_GET_NAME`).
        let raw = unsafe { syscall2(nr::PRCTL, 16, buf as usize) };
        return match decode(raw) {
            Ok(_) => 0,
            Err(e) => e.0,
        };
    }
    let tid = match thread_tid_of(thread) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let mut path = [0u8; 64];
    let prefix = b"/proc/self/task/";
    path[..prefix.len()].copy_from_slice(prefix);
    let mut n = tid as u32;
    let mut tmp = [0u8; 10];
    let mut i = 0;
    loop {
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        i += 1;
        if n == 0 {
            break;
        }
    }
    let mut p = prefix.len();
    while i > 0 {
        i -= 1;
        path[p] = tmp[i];
        p += 1;
    }
    path[p] = b'/';
    path[p + 1] = b'c';
    path[p + 2] = b'o';
    path[p + 3] = b'm';
    path[p + 4] = b'm';
    path[p + 5] = 0;
    // SAFETY: path is a NUL-terminated stack buffer.
    let fd = unsafe {
        syscall3(
            nr::OPENAT,
            crate::fcntl::AT_FDCWD as usize,
            path.as_ptr() as usize,
            crate::fcntl::O_RDONLY as usize | crate::fcntl::O_CLOEXEC as usize,
        )
    };
    let fd = match decode(fd) {
        Ok(f) => f as c_int,
        Err(e) => return e.0,
    };
    // SAFETY: `buf` is writable for `len` bytes.
    let nread = unsafe { syscall3(nr::READ, fd as usize, buf as usize, len) };
    // SAFETY: `close` takes no pointer arguments.
    let _ = unsafe { syscall1(nr::CLOSE, fd as usize) };
    match decode(nread) {
        Ok(0) => EINVAL,
        Ok(n) => {
            // SAFETY: kernel wrote `n` bytes into `buf`.
            unsafe {
                if n > 0 && *buf.add(n - 1) == b'\n' as c_char {
                    *buf.add(n - 1) = 0;
                } else if n < len {
                    *buf.add(n) = 0;
                } else {
                    return ERANGE;
                }
            }
            0
        }
        Err(e) => e.0,
    }
}

/// Sets the CPU affinity of `thread` (`pthread_setaffinity_np`).
///
/// # Safety
///
/// `cpuset` must be readable for `cpusetsize` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_setaffinity_np(
    thread: pthread_t,
    cpusetsize: size_t,
    cpuset: *const c_void,
) -> c_int {
    if cpuset.is_null() || cpusetsize == 0 {
        return EINVAL;
    }
    let tid = match thread_tid_of(thread) {
        Ok(t) => t,
        Err(e) => return e,
    };
    // SAFETY: `cpuset` is readable for `cpusetsize` bytes.
    let raw = unsafe {
        syscall3(
            nr::SCHED_SETAFFINITY,
            tid as usize,
            cpusetsize,
            cpuset as usize,
        )
    };
    match decode(raw) {
        Ok(_) => 0,
        Err(e) => e.0,
    }
}

/// Reads the CPU affinity of `thread` (`pthread_getaffinity_np`).
///
/// # Safety
///
/// `cpuset` must be writable for `cpusetsize` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_getaffinity_np(
    thread: pthread_t,
    cpusetsize: size_t,
    cpuset: *mut c_void,
) -> c_int {
    if cpuset.is_null() || cpusetsize == 0 {
        return EINVAL;
    }
    let tid = match thread_tid_of(thread) {
        Ok(t) => t,
        Err(e) => return e,
    };
    // SAFETY: `cpuset` is writable for `cpusetsize` bytes.
    let raw = unsafe {
        syscall3(
            nr::SCHED_GETAFFINITY,
            tid as usize,
            cpusetsize,
            cpuset as usize,
        )
    };
    match decode(raw) {
        Ok(_) => 0,
        Err(e) => e.0,
    }
}

/// Queues a real-time signal with value to `thread` (`pthread_sigqueue`).
///
/// # Safety
///
/// `value` is passed through to the kernel as a `sigval`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_sigqueue(
    thread: pthread_t,
    sig: c_int,
    value: crate::types::sigval,
) -> c_int {
    // Reject libc-internal signals so callers cannot inject setxid/cancel.
    if sig != 0 && !purelibc_core::signal::valid_user_signal(sig) {
        return EINVAL;
    }
    let tid = match thread_tid_of(thread) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let pid = crate::unistd::getpid();
    let mut info = siginfo_t::default();
    info.si_signo = sig;
    info.si_code = crate::signal::SI_QUEUE;
    let sender_pid = pid as u32 as u64;
    let sender_uid = crate::unistd::getuid() as u32 as u64;
    info._fields[0] = sender_pid | (sender_uid << 32);
    // SAFETY: reading `sival_ptr` reads the full 8-byte union on 64-bit Linux.
    info._fields[1] = unsafe { value.sival_ptr as usize as u64 };
    // SAFETY: `info` is a live 128-byte `siginfo_t`.
    let raw = unsafe {
        syscall4(
            nr::RT_TGSIGQUEUEINFO,
            pid as usize,
            tid as usize,
            sig as usize,
            (&raw const info) as usize,
        )
    };
    // pthread APIs return `0` or a positive errno (same as `pthread_kill`).
    match decode(raw) {
        Ok(_) => 0,
        Err(e) => e.0,
    }
}

/// No-op (`pthread_kill_other_threads_np`); the kernel reaps threads.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pthread_kill_other_threads_np() {}

/// Alias of [`pthread_mutexattr_settype`] (`pthread_mutexattr_setkind_np`).
///
/// # Safety
///
/// See [`pthread_mutexattr_settype`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_setkind_np(
    attr: *mut pthread_mutexattr_t,
    kind: c_int,
) -> c_int {
    // SAFETY: forwarded.
    unsafe { pthread_mutexattr_settype(attr, kind) }
}

/// Alias of [`pthread_mutexattr_gettype`] (`pthread_mutexattr_getkind_np`).
///
/// # Safety
///
/// See [`pthread_mutexattr_gettype`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_getkind_np(
    attr: *const pthread_mutexattr_t,
    kind: *mut c_int,
) -> c_int {
    // SAFETY: forwarded.
    unsafe { pthread_mutexattr_gettype(attr, kind) }
}

/// Sets the priority ceiling on `attr` (`pthread_mutexattr_setprioceiling`).
///
/// # Safety
///
/// `attr` must be initialised.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_setprioceiling(
    attr: *mut pthread_mutexattr_t,
    prioceiling: c_int,
) -> c_int {
    if attr.is_null() || !(0..=99).contains(&prioceiling) {
        return EINVAL;
    }
    // SAFETY: `attr` is valid.
    let raw = unsafe { &mut *attr.cast::<u32>() };
    let mut cfg = unpack_mutex_attr(*raw);
    cfg.prioceiling = prioceiling;
    *raw = pack_mutex_attr(cfg);
    0
}

/// Reads the priority ceiling from `attr` (`pthread_mutexattr_getprioceiling`).
///
/// # Safety
///
/// `attr` and `prioceiling` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_getprioceiling(
    attr: *const pthread_mutexattr_t,
    prioceiling: *mut c_int,
) -> c_int {
    if attr.is_null() || prioceiling.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    let cfg = unpack_mutex_attr(unsafe { *attr.cast::<u32>() });
    // SAFETY: `prioceiling` is writable.
    unsafe { *prioceiling = cfg.prioceiling };
    0
}

/// Reads the priority ceiling of `mutex` (`pthread_mutex_getprioceiling`).
///
/// # Safety
///
/// `mutex` and `prioceiling` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_getprioceiling(
    mutex: *const pthread_mutex_t,
    prioceiling: *mut c_int,
) -> c_int {
    if mutex.is_null() || prioceiling.is_null() {
        return EINVAL;
    }
    // SAFETY: `mutex` is an initialised mutex.
    let m = unsafe { &*mutex.cast::<MutexRepr>() };
    if (m.flags.load(Ordering::Acquire) & MF_PP) == 0 {
        return EINVAL;
    }
    // SAFETY: `prioceiling` is writable.
    unsafe { *prioceiling = m.prioceiling.load(Ordering::Acquire) };
    0
}

/// Sets the priority ceiling of `mutex` (`pthread_mutex_setprioceiling`).
///
/// # Safety
///
/// `mutex` must be valid; `old_ceiling` may be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_setprioceiling(
    mutex: *mut pthread_mutex_t,
    prioceiling: c_int,
    old_ceiling: *mut c_int,
) -> c_int {
    if mutex.is_null() || !(0..=99).contains(&prioceiling) {
        return EINVAL;
    }
    // SAFETY: `mutex` is an initialised mutex.
    let m = unsafe { &*mutex.cast::<MutexRepr>() };
    if (m.flags.load(Ordering::Acquire) & MF_PP) == 0 {
        return EINVAL;
    }
    let prev = m.prioceiling.swap(prioceiling, Ordering::AcqRel);
    if !old_ceiling.is_null() {
        // SAFETY: writable.
        unsafe { *old_ceiling = prev };
    }
    0
}

/// Timed lock on `clockid` (`pthread_mutex_clocklock`).
///
/// # Safety
///
/// See [`pthread_mutex_timedlock`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_clocklock(
    mutex: *mut pthread_mutex_t,
    clockid: clockid_t,
    abstime: *const timespec,
) -> c_int {
    if clockid != CLOCK_REALTIME && clockid != CLOCK_MONOTONIC {
        return EINVAL;
    }
    if mutex.is_null() || abstime.is_null() {
        return EINVAL;
    }
    // SAFETY: `abstime` is readable.
    let ts = unsafe { *abstime };
    if ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return EINVAL;
    }
    // SAFETY: `mutex` is non-null and aligned.
    let m = unsafe { &*mutex.cast::<MutexRepr>() };
    let flags = m.flags.load(Ordering::Acquire);
    let kind = m.kind.load(Ordering::Relaxed);
    let tid = crate::unistd::gettid();
    if (flags & (MF_ROBUST | MF_PI)) != 0 {
        // SAFETY: robust/PI path with the requested clock.
        return unsafe { robust_or_pi_lock(m, kind, tid, flags, Some(&ts), false) };
    }
    // SAFETY: `mutex` is a live initialised mutex.
    if unsafe { pthread_mutex_trylock(mutex) } == 0 {
        return 0;
    }
    if kind == PTHREAD_MUTEX_ERRORCHECK && m.owner.load(Ordering::Acquire) == tid {
        return EDEADLK;
    }
    let shared = (flags & MF_PSHARED) != 0;
    loop {
        let st = m.state.load(Ordering::Relaxed);
        if st == 2
            || (st == 1
                && m.state
                    .compare_exchange(1, 2, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok())
        {
            let err = if shared {
                futex_wait_bitset_shared(&m.state, 2, &ts, clockid)
            } else {
                futex_wait_bitset(&m.state, 2, &ts, clockid)
            };
            if err == -ETIMEDOUT {
                return ETIMEDOUT;
            }
        }
        if m.state
            .compare_exchange(0, 2, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            m.owner.store(tid, Ordering::Release);
            m.count.store(1, Ordering::Relaxed);
            return 0;
        }
    }
}

/// Condition wait on an explicit clock (`pthread_cond_clockwait`).
///
/// # Safety
///
/// See [`pthread_cond_timedwait`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_cond_clockwait(
    cond: *mut pthread_cond_t,
    mutex: *mut pthread_mutex_t,
    clockid: clockid_t,
    abstime: *const timespec,
) -> c_int {
    if clockid != CLOCK_REALTIME && clockid != CLOCK_MONOTONIC {
        return EINVAL;
    }
    if cond.is_null() || mutex.is_null() || abstime.is_null() {
        return EINVAL;
    }
    // Temporarily override the cond's clock for this wait.
    // SAFETY: `cond` is initialised.
    let c = unsafe { &*cond.cast::<CondRepr>() };
    let prev = c.clock_id.swap(clockid, Ordering::AcqRel);
    // SAFETY: forwarded to the timed wait.
    let rc = unsafe { pthread_cond_timedwait(cond, mutex, abstime) };
    c.clock_id.store(prev, Ordering::Release);
    rc
}

/// Read-lock with an explicit clock (`pthread_rwlock_clockrdlock`).
///
/// # Safety
///
/// See [`pthread_rwlock_timedrdlock`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlock_clockrdlock(
    rwlock: *mut pthread_rwlock_t,
    clockid: clockid_t,
    abstime: *const timespec,
) -> c_int {
    if clockid != CLOCK_REALTIME && clockid != CLOCK_MONOTONIC {
        return EINVAL;
    }
    if rwlock.is_null() || abstime.is_null() {
        return EINVAL;
    }
    // SAFETY: `abstime` is readable.
    let ts = unsafe { *abstime };
    if ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return EINVAL;
    }
    // SAFETY: `rwlock` is initialised.
    let rw = unsafe { &*rwlock.cast::<RwlockRepr>() };
    let shared = rw.pshared.load(Ordering::Acquire) == PTHREAD_PROCESS_SHARED;
    loop {
        let st = rw.state.load(Ordering::Acquire);
        if st >= 0 && !reader_held_back(rw) {
            let Some(next) = st.checked_add(1) else {
                return EAGAIN;
            };
            if rw
                .state
                .compare_exchange(st, next, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return 0;
            }
        } else {
            rw.waiters.fetch_add(1, Ordering::SeqCst);
            let mut timed_out = false;
            if rw.state.load(Ordering::SeqCst) == st && (st < 0 || reader_held_back(rw)) {
                let err = if shared {
                    futex_wait_bitset_shared(&rw.state, st, &ts, clockid)
                } else {
                    futex_wait_bitset(&rw.state, st, &ts, clockid)
                };
                timed_out = err == -ETIMEDOUT;
            }
            rw.waiters.fetch_sub(1, Ordering::Relaxed);
            if timed_out {
                return ETIMEDOUT;
            }
        }
    }
}

/// Write-lock with an explicit clock (`pthread_rwlock_clockwrlock`).
///
/// # Safety
///
/// See [`pthread_rwlock_timedwrlock`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlock_clockwrlock(
    rwlock: *mut pthread_rwlock_t,
    clockid: clockid_t,
    abstime: *const timespec,
) -> c_int {
    if clockid != CLOCK_REALTIME && clockid != CLOCK_MONOTONIC {
        return EINVAL;
    }
    if rwlock.is_null() || abstime.is_null() {
        return EINVAL;
    }
    // SAFETY: `abstime` is readable.
    let ts = unsafe { *abstime };
    if ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return EINVAL;
    }
    // SAFETY: `rwlock` is initialised.
    let rw = unsafe { &*rwlock.cast::<RwlockRepr>() };
    let shared = rw.pshared.load(Ordering::Acquire) == PTHREAD_PROCESS_SHARED;
    let tid = crate::unistd::gettid();
    if rw.state.load(Ordering::Acquire) == -1 && rw.writer.load(Ordering::Acquire) == tid {
        return EDEADLK;
    }
    let registered = writer_wait_begin(rw);
    loop {
        let st = rw.state.load(Ordering::Acquire);
        if st == 0 {
            if rw
                .state
                .compare_exchange(0, -1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                rw.writer.store(tid, Ordering::Release);
                writer_wait_end(rw, registered, shared);
                return 0;
            }
        } else {
            rw.waiters.fetch_add(1, Ordering::SeqCst);
            let mut timed_out = false;
            if rw.state.load(Ordering::SeqCst) == st && st != 0 {
                let err = if shared {
                    futex_wait_bitset_shared(&rw.state, st, &ts, clockid)
                } else {
                    futex_wait_bitset(&rw.state, st, &ts, clockid)
                };
                timed_out = err == -ETIMEDOUT;
            }
            rw.waiters.fetch_sub(1, Ordering::Relaxed);
            if timed_out {
                writer_wait_end(rw, registered, shared);
                return ETIMEDOUT;
            }
        }
    }
}

c_function_alias! {
    "__pthread_mutexattr_destroy" => pthread_mutexattr_destroy,
    "__pthread_mutexattr_init" => pthread_mutexattr_init,
    "__pthread_mutexattr_settype" => pthread_mutexattr_settype,
    "__pthread_mutex_destroy" => pthread_mutex_destroy,
    "__pthread_mutex_init" => pthread_mutex_init,
    "__pthread_mutex_lock" => pthread_mutex_lock,
    "__pthread_mutex_trylock" => pthread_mutex_trylock,
    "__pthread_mutex_unlock" => pthread_mutex_unlock,
    "__pthread_rwlock_destroy" => pthread_rwlock_destroy,
    "__pthread_rwlock_init" => pthread_rwlock_init,
    "__pthread_rwlock_rdlock" => pthread_rwlock_rdlock,
    "__pthread_rwlock_tryrdlock" => pthread_rwlock_tryrdlock,
    "__pthread_rwlock_trywrlock" => pthread_rwlock_trywrlock,
    "__pthread_rwlock_unlock" => pthread_rwlock_unlock,
    "__pthread_rwlock_wrlock" => pthread_rwlock_wrlock,
    "__pthread_getspecific" => pthread_getspecific,
    "__pthread_setspecific" => pthread_setspecific,
    "__pthread_key_create" => pthread_key_create,
    "__pthread_once" => pthread_once,
    "pthread_mutexattr_setrobust_np" => pthread_mutexattr_setrobust,
    "pthread_mutexattr_getrobust_np" => pthread_mutexattr_getrobust,
    "pthread_mutex_consistent_np" => pthread_mutex_consistent,
    // GLIBC_2.0 compat name used by `tst-pthread_kill-exited`.
    "compat_pthread_kill" => pthread_kill,
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicBool;

    static ONCE_FLAG: AtomicI32 = AtomicI32::new(0);
    static DTOR_CALLED: AtomicBool = AtomicBool::new(false);

    struct ArgPair {
        mtx: pthread_mutex_t,
        cond: pthread_cond_t,
        ready: bool,
        counter: i32,
    }

    unsafe extern "C" fn worker_add(raw: *mut c_void) -> *mut c_void {
        // SAFETY: test passes valid `*mut ArgPair` whose lifetime spans `pthread_join`.
        let pair = unsafe { &mut *raw.cast::<ArgPair>() };
        // SAFETY: initialized mutex and cond.
        unsafe {
            assert_eq!(pthread_mutex_lock(&mut pair.mtx), 0);
            pair.counter += 21;
            pair.ready = true;
            assert_eq!(pthread_cond_signal(&mut pair.cond), 0);
            assert_eq!(pthread_mutex_unlock(&mut pair.mtx), 0);
        }
        core::ptr::without_provenance_mut(42)
    }

    unsafe extern "C" fn once_fn() {
        ONCE_FLAG.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C" fn tls_dtor(val: *mut c_void) {
        if val.addr() == 0xCAFE {
            DTOR_CALLED.store(true, Ordering::SeqCst);
        }
    }

    unsafe extern "C" fn tls_worker(raw: *mut c_void) -> *mut c_void {
        let key = raw.addr() as pthread_key_t;
        assert_eq!(
            pthread_setspecific(key, core::ptr::without_provenance(0xCAFE)),
            0
        );
        assert_eq!(pthread_getspecific(key).addr(), 0xCAFE);
        null_mut()
    }

    #[test]
    fn create_join_mutex_cond_and_tls_work() {
        let mut pair = ArgPair {
            mtx: PTHREAD_MUTEX_INITIALIZER,
            cond: PTHREAD_COND_INITIALIZER,
            ready: false,
            counter: 21,
        };
        let mut th: pthread_t = 0;
        // SAFETY: `pair` outlives `pthread_join`.
        unsafe {
            assert_eq!(
                pthread_create(
                    &mut th,
                    core::ptr::null(),
                    Some(worker_add),
                    (&raw mut pair).cast()
                ),
                0
            );
            assert_eq!(pthread_mutex_lock(&mut pair.mtx), 0);
            while !pair.ready {
                assert_eq!(pthread_cond_wait(&mut pair.cond, &mut pair.mtx), 0);
            }
            assert_eq!(pair.counter, 42);
            assert_eq!(pthread_mutex_unlock(&mut pair.mtx), 0);

            let mut ret: *mut c_void = null_mut();
            assert_eq!(pthread_join(th, &mut ret), 0);
            assert_eq!(ret.addr(), 42);
        }

        let mut once = PTHREAD_ONCE_INIT;
        ONCE_FLAG.store(0, Ordering::SeqCst);
        // SAFETY: valid `once` and `once_fn`.
        unsafe {
            assert_eq!(pthread_once(&mut once, Some(once_fn)), 0);
            assert_eq!(pthread_once(&mut once, Some(once_fn)), 0);
        }
        assert_eq!(ONCE_FLAG.load(Ordering::SeqCst), 1);

        let mut key: pthread_key_t = 0;
        DTOR_CALLED.store(false, Ordering::SeqCst);
        // SAFETY: valid `key` pointer.
        unsafe {
            assert_eq!(pthread_key_create(&mut key, Some(tls_dtor)), 0);
            let mut th2: pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut th2,
                    core::ptr::null(),
                    Some(tls_worker),
                    core::ptr::without_provenance_mut(key as usize)
                ),
                0
            );
            assert_eq!(pthread_join(th2, null_mut()), 0);
            assert_eq!(pthread_key_delete(key), 0);
        }
        assert!(DTOR_CALLED.load(Ordering::SeqCst));
    }

    #[test]
    fn recursive_mutex_and_rwlock_work() {
        let mut attr = pthread_mutexattr_t::default();
        let mut mtx = PTHREAD_MUTEX_INITIALIZER;
        // SAFETY: initialized structs.
        unsafe {
            assert_eq!(pthread_mutexattr_init(&mut attr), 0);
            assert_eq!(
                pthread_mutexattr_settype(&mut attr, PTHREAD_MUTEX_RECURSIVE),
                0
            );
            assert_eq!(pthread_mutex_init(&mut mtx, &attr), 0);
            assert_eq!(pthread_mutex_lock(&mut mtx), 0);
            assert_eq!(pthread_mutex_lock(&mut mtx), 0);
            assert_eq!(pthread_mutex_unlock(&mut mtx), 0);
            assert_eq!(pthread_mutex_unlock(&mut mtx), 0);
            assert_eq!(pthread_mutex_destroy(&mut mtx), 0);
            assert_eq!(pthread_mutexattr_destroy(&mut attr), 0);
        }

        let mut rw = PTHREAD_RWLOCK_INITIALIZER;
        // SAFETY: valid `rw`.
        unsafe {
            assert_eq!(pthread_rwlock_rdlock(&mut rw), 0);
            assert_eq!(pthread_rwlock_tryrdlock(&mut rw), 0);
            assert_eq!(pthread_rwlock_trywrlock(&mut rw), EBUSY);
            assert_eq!(pthread_rwlock_unlock(&mut rw), 0);
            assert_eq!(pthread_rwlock_unlock(&mut rw), 0);
            assert_eq!(pthread_rwlock_wrlock(&mut rw), 0);
            assert_eq!(pthread_rwlock_tryrdlock(&mut rw), EBUSY);
            assert_eq!(pthread_rwlock_unlock(&mut rw), 0);
            assert_eq!(pthread_rwlock_destroy(&mut rw), 0);
        }
    }
}
