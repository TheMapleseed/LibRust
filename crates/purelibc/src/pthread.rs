//! POSIX threads, mutexes, condition variables, rwlocks, barriers, spinlocks,
//! one-time initialization, and thread-specific keys (`<pthread.h>`).

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_uint, c_void};
use core::ptr::{self, null_mut};
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

use pure_syscall::{decode, nr, syscall1, syscall3, syscall4, syscall6};
use purelibc_arch::thread::purelibc_clone_thread;
use purelibc_core::pthread::{
    BarrierRepr, CLONE_CHILD_CLEARTID, CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID, CLONE_SIGHAND,
    CLONE_SYSVSEM, CLONE_THREAD, CLONE_VM, CondRepr, FUTEX_BITSET_MATCH_ANY, FUTEX_CLOCK_REALTIME,
    FUTEX_PRIVATE_FLAG, FUTEX_WAIT, FUTEX_WAIT_BITSET, FUTEX_WAKE, KEY_REGISTRY, MutexRepr,
    RwlockRepr, ThreadAttr, alloc_key, free_key, key_active_gen, pack_attr, unpack_attr,
};
pub use purelibc_core::pthread::{
    PTHREAD_BARRIER_SERIAL_THREAD, PTHREAD_CANCELED, PTHREAD_COND_INITIALIZER,
    PTHREAD_CREATE_DETACHED, PTHREAD_CREATE_JOINABLE, PTHREAD_DESTRUCTOR_ITERATIONS,
    PTHREAD_KEYS_MAX, PTHREAD_MUTEX_DEFAULT, PTHREAD_MUTEX_ERRORCHECK, PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_NORMAL, PTHREAD_MUTEX_RECURSIVE, PTHREAD_ONCE_INIT, PTHREAD_PROCESS_PRIVATE,
    PTHREAD_PROCESS_SHARED, PTHREAD_RWLOCK_INITIALIZER, PTHREAD_STACK_MIN, pthread_attr_t,
    pthread_barrier_t, pthread_barrierattr_t, pthread_cond_t, pthread_condattr_t, pthread_key_t,
    pthread_mutex_t, pthread_mutexattr_t, pthread_once_t, pthread_rwlock_t, pthread_rwlockattr_t,
    pthread_spinlock_t, pthread_t,
};

use crate::errno::{EAGAIN, EBUSY, EDEADLK, EINTR, EINVAL, ENOMEM, EPERM, ESRCH, ETIMEDOUT};
use crate::ffi::SyncCell;
use crate::malloc::{free, malloc};
use crate::sync::SpinLock;
use crate::sys::mman::{MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_NONE, PROT_READ, PROT_WRITE};
use crate::time::{CLOCK_MONOTONIC, CLOCK_REALTIME};
use crate::types::{clockid_t, size_t, timespec};

const JOINABLE: i32 = 0;
const DETACHED: i32 = 1;
const EXITED_JOINABLE: i32 = 2;
const JOINED: i32 = 3;

const MAX_TRACKED_THREADS: usize = 4096;

#[repr(C)]
struct ThreadRecord {
    tid_futex: AtomicI32,
    join_state: AtomicI32,
    retval: AtomicUsize,
    start_routine: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    arg: *mut c_void,
    map_base: *mut c_void,
    map_size: size_t,
    is_main: bool,
    specific: [AtomicUsize; PTHREAD_KEYS_MAX],
    specific_gen: [AtomicU32; PTHREAD_KEYS_MAX],
}

impl ThreadRecord {
    const fn new_static() -> Self {
        Self {
            tid_futex: AtomicI32::new(0),
            join_state: AtomicI32::new(DETACHED),
            retval: AtomicUsize::new(0),
            start_routine: None,
            arg: null_mut(),
            map_base: null_mut(),
            map_size: 0,
            is_main: true,
            specific: [const { AtomicUsize::new(0) }; PTHREAD_KEYS_MAX],
            specific_gen: [const { AtomicU32::new(0) }; PTHREAD_KEYS_MAX],
        }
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

    fn register_tid(&mut self, tid: c_int, ptr: usize) {
        for slot in &mut self.active_tids {
            if slot.0 == tid {
                slot.1 = ptr;
                return;
            }
        }
        for slot in &mut self.active_tids {
            if slot.0 == 0 {
                *slot = (tid, ptr);
                return;
            }
        }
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

#[inline]
fn page_size() -> usize {
    4096
}

#[inline]
fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

unsafe fn drain_retired_locked(reg: &mut Registry) {
    for idx in 0..reg.retired.len() {
        let ptr = reg.retired[idx];
        if ptr == 0 {
            continue;
        }
        // SAFETY: `ptr` is a retired `ThreadRecord` awaiting kernel `CLONE_CHILD_CLEARTID`.
        let rec = unsafe { &*(ptr as *const ThreadRecord) };
        if rec.tid_futex.load(Ordering::Acquire) == 0 {
            reg.retired[idx] = 0;
            reg.remove_active(ptr);
            let map_base = rec.map_base;
            let map_size = rec.map_size;
            if !map_base.is_null() && map_size > 0 {
                // SAFETY: thread has terminated (`tid_futex == 0`), so its stack is unused.
                let _ = unsafe { crate::sys::mman::munmap(map_base, map_size) };
            }
            // SAFETY: `ptr` was allocated via `malloc`.
            unsafe { free(ptr as *mut c_void) };
        }
    }
}

fn current_thread_record() -> *mut ThreadRecord {
    let tid = crate::unistd::gettid();
    let pid = crate::unistd::getpid();
    if tid == pid {
        return MAIN_RECORD.as_ptr();
    }

    let existing = REGISTRY.lock().lookup_tid(tid);
    if existing != 0 {
        return existing as *mut ThreadRecord;
    }

    // Lazily track threads created outside `pthread_create` (e.g. host `std::thread`).
    let mem = malloc(core::mem::size_of::<ThreadRecord>()).cast::<ThreadRecord>();
    if mem.is_null() {
        return MAIN_RECORD.as_ptr();
    }
    // SAFETY: `mem` is valid and writable for `ThreadRecord`.
    unsafe {
        ptr::write(mem, ThreadRecord::new_static());
        (*mem).is_main = true;
    }
    REGISTRY.lock().register_tid(tid, mem as usize);
    mem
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
    let tid = crate::unistd::gettid();
    {
        let mut reg = REGISTRY.lock();
        reg.register_tid(tid, rec_ptr as usize);
    }
    // SAFETY: `rec_ptr` stays live until `pthread_join` or retired drain after exit.
    let (func, user_arg) = unsafe { ((*rec_ptr).start_routine, (*rec_ptr).arg) };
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
    // Must match the kernel's non-private `CLONE_CHILD_CLEARTID` wake queue.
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
fn futex_wait(addr: &AtomicI32, expected: i32, timeout: Option<&timespec>) -> c_int {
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

    let cfg = if attr.is_null() {
        ThreadAttr::default()
    } else {
        // SAFETY: `attr` is non-null and readable.
        unpack_attr(unsafe { &*attr })
    };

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

    // Reap previously exited detached threads before allocating a new stack.
    {
        let mut reg = REGISTRY.lock();
        // SAFETY: retired list only holds exited `ThreadRecord` pointers.
        unsafe { drain_retired_locked(&mut reg) };
    }

    // SAFETY: fresh anonymous private mapping for thread stack + optional guard page.
    let map_base = unsafe {
        crate::sys::mman::mmap(
            null_mut(),
            total,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if map_base == MAP_FAILED {
        return EAGAIN;
    }
    if guard > 0 {
        // SAFETY: `map_base` is page-aligned and spans at least `guard` bytes.
        let _ = unsafe { crate::sys::mman::mprotect(map_base, guard, PROT_NONE) };
    }

    let rec = malloc(core::mem::size_of::<ThreadRecord>()).cast::<ThreadRecord>();
    if rec.is_null() {
        // SAFETY: rollback stack mapping on OOM.
        let _ = unsafe { crate::sys::mman::munmap(map_base, total) };
        return ENOMEM;
    }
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
        (*rec).is_main = false;
        // Initialize non-zero sentinel before clone in case child exits fast.
        (*rec).tid_futex.store(1, Ordering::Release);
    }

    {
        let mut reg = REGISTRY.lock();
        if !reg.insert_active(rec as usize) {
            drop(reg);
            // SAFETY: rollback allocations if thread table is full.
            unsafe {
                free(rec.cast());
                let _ = crate::sys::mman::munmap(map_base, total);
            }
            return EAGAIN;
        }
    }

    // SAFETY: `thread` is non-null and writable; set handle before clone so child
    // sees it immediately if shared.
    unsafe { *thread = rec as pthread_t };

    // SAFETY: `map_base + total` is the high end of the writable stack mapping.
    let stack_top = unsafe { map_base.cast::<u8>().add(total).cast::<c_void>() };
    let flags = CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_THREAD
        | CLONE_SYSVSEM
        | CLONE_PARENT_SETTID
        | CLONE_CHILD_CLEARTID;

    // SAFETY: `rec` stays alive until joined/retired.
    let tid_ptr = unsafe { (*rec).tid_futex.as_ptr() };
    // SAFETY: `stack_top` has `stack` writable bytes; `tid_ptr` stays valid until exit; `thread_trampoline` never returns.
    let raw = unsafe {
        purelibc_clone_thread(
            flags,
            stack_top,
            tid_ptr,
            tid_ptr,
            0,
            thread_trampoline,
            rec.cast(),
        )
    };
    match decode(raw) {
        Ok(_) => 0,
        Err(err) => {
            REGISTRY.lock().remove_active(rec as usize);
            // SAFETY: clone failed; no child thread exists.
            unsafe {
                free(rec.cast());
                let _ = crate::sys::mman::munmap(map_base, total);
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
    loop {
        let tid_val = rec.tid_futex.load(Ordering::Acquire);
        if tid_val == 0 {
            break;
        }
        let _ = futex_wait_shared(&rec.tid_futex, tid_val, None);
    }

    if !retval.is_null() {
        // SAFETY: `retval` is non-null and writable per caller contract.
        unsafe { *retval = rec.retval.load(Ordering::Acquire) as *mut c_void };
    }

    let map_base = rec.map_base;
    let map_size = rec.map_size;
    {
        let mut reg = REGISTRY.lock();
        reg.remove_active(ptr);
        // SAFETY: reap any retired detached stacks that also finished.
        unsafe { drain_retired_locked(&mut reg) };
    }
    if !map_base.is_null() && map_size > 0 {
        // SAFETY: target thread has exited (`tid_futex == 0`).
        let _ = unsafe { crate::sys::mman::munmap(map_base, map_size) };
    }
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
                // SAFETY: safe cleanup of exited threads.
                unsafe { drain_retired_locked(&mut reg) };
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
    run_key_destructors(rec);
    crate::errno::release_thread_errno(tid);

    if !rec.is_main {
        rec.retval.store(retval_addr, Ordering::Release);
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
    0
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
    // SAFETY: `attr` is non-null and writable for at least 4 bytes.
    unsafe { *attr.cast::<c_int>() = kind };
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
    unsafe { *kind = *attr.cast::<c_int>() };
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
    let kind = if attr.is_null() {
        PTHREAD_MUTEX_NORMAL
    } else {
        // SAFETY: `attr` is non-null and readable.
        unsafe { *attr.cast::<c_int>() }
    };
    // SAFETY: `mutex` is aligned to 8 bytes and spans >= 40 bytes (`size_of::<MutexRepr>() == 16`).
    unsafe {
        *mutex = PTHREAD_MUTEX_INITIALIZER;
        let m = &*mutex.cast::<MutexRepr>();
        m.kind.store(kind, Ordering::Release);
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
    if m.state.load(Ordering::Acquire) != 0 {
        return EBUSY;
    }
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
    let kind = m.kind.load(Ordering::Relaxed);
    let tid = crate::unistd::gettid();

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
                let _ = futex_wait(&m.state, 2, None);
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
    let kind = m.kind.load(Ordering::Relaxed);
    let tid = crate::unistd::gettid();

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
    // SAFETY: `mutex` is valid; attempt fast trylock first.
    if unsafe { pthread_mutex_trylock(mutex) } == 0 {
        return 0;
    }
    // SAFETY: `mutex` is non-null and aligned.
    let m = unsafe { &*mutex.cast::<MutexRepr>() };
    let kind = m.kind.load(Ordering::Relaxed);
    let tid = crate::unistd::gettid();
    if kind == PTHREAD_MUTEX_ERRORCHECK && m.owner.load(Ordering::Acquire) == tid {
        return EDEADLK;
    }

    loop {
        let st = m.state.load(Ordering::Relaxed);
        if st == 2
            || (st == 1
                && m.state
                    .compare_exchange(1, 2, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok())
        {
            let err = futex_wait_bitset(&m.state, 2, &ts, CLOCK_REALTIME);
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
    let kind = m.kind.load(Ordering::Relaxed);
    let tid = crate::unistd::gettid();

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
        futex_wake(&m.state, 1);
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
    unsafe { *attr.cast::<c_int>() = clock_id };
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
    unsafe { *clock_id = *attr.cast::<c_int>() };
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
    let clock_id = if attr.is_null() {
        CLOCK_REALTIME
    } else {
        // SAFETY: `attr` is non-null and readable.
        unsafe { *attr.cast::<c_int>() }
    };
    // SAFETY: `cond` is aligned to 8 bytes and spans 48 bytes.
    unsafe {
        *cond = PTHREAD_COND_INITIALIZER;
        (*cond.cast::<CondRepr>())
            .clock_id
            .store(clock_id, Ordering::Release);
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
    // SAFETY: `cond` is non-null and aligned.
    let c = unsafe { &*cond.cast::<CondRepr>() };
    c.waiters.fetch_add(1, Ordering::SeqCst);
    let seq = c.seq.load(Ordering::SeqCst);

    // SAFETY: caller holds `mutex`.
    let unlock_err = unsafe { pthread_mutex_unlock(mutex) };
    if unlock_err != 0 {
        c.waiters.fetch_sub(1, Ordering::Relaxed);
        return unlock_err;
    }

    while c.seq.load(Ordering::Acquire) == seq {
        let rc = futex_wait(&c.seq, seq, None);
        if rc != 0 && rc != -EINTR {
            break;
        }
    }
    c.waiters.fetch_sub(1, Ordering::Relaxed);

    // SAFETY: reacquire `mutex` before returning to caller.
    unsafe { pthread_mutex_lock(mutex) }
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
    // SAFETY: `abstime` is readable.
    let ts = unsafe { *abstime };
    if ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return EINVAL;
    }

    // SAFETY: `cond` is non-null and aligned.
    let c = unsafe { &*cond.cast::<CondRepr>() };
    let clock = c.clock_id.load(Ordering::Acquire);
    c.waiters.fetch_add(1, Ordering::SeqCst);
    let seq = c.seq.load(Ordering::SeqCst);

    // SAFETY: caller holds `mutex`.
    let unlock_err = unsafe { pthread_mutex_unlock(mutex) };
    if unlock_err != 0 {
        c.waiters.fetch_sub(1, Ordering::Relaxed);
        return unlock_err;
    }

    let mut result = 0;
    while c.seq.load(Ordering::Acquire) == seq {
        let rc = futex_wait_bitset(&c.seq, seq, &ts, clock);
        if rc == -ETIMEDOUT {
            result = ETIMEDOUT;
            break;
        }
        if rc != 0 && rc != -EINTR {
            break;
        }
    }
    c.waiters.fetch_sub(1, Ordering::Relaxed);

    // SAFETY: reacquire `mutex` even on timeout per POSIX.
    let lock_err = unsafe { pthread_mutex_lock(mutex) };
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
    c.seq.fetch_add(1, Ordering::SeqCst);
    if c.waiters.load(Ordering::SeqCst) > 0 {
        futex_wake(&c.seq, 1);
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
    c.seq.fetch_add(1, Ordering::SeqCst);
    if c.waiters.load(Ordering::SeqCst) > 0 {
        futex_wake(&c.seq, i32::MAX);
    }
    0
}

// ---------------------------------------------------------------------------
// Read-write locks
// ---------------------------------------------------------------------------

/// Initializes read-write lock `rwlock`.
///
/// # Safety
///
/// `rwlock` must be valid for writes of one `pthread_rwlock_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlock_init(
    rwlock: *mut pthread_rwlock_t,
    _attr: *const pthread_rwlockattr_t,
) -> c_int {
    if rwlock.is_null() {
        return EINVAL;
    }
    // SAFETY: `rwlock` is non-null and writable.
    unsafe { *rwlock = PTHREAD_RWLOCK_INITIALIZER };
    0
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
    loop {
        let st = rw.state.load(Ordering::Acquire);
        if st >= 0 {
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
            if rw.state.load(Ordering::SeqCst) == st {
                let _ = futex_wait(&rw.state, st, None);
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
        if st < 0 {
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
    let tid = crate::unistd::gettid();
    if rw.state.load(Ordering::Acquire) == -1 && rw.writer.load(Ordering::Acquire) == tid {
        return EDEADLK;
    }
    loop {
        let st = rw.state.load(Ordering::Acquire);
        if st == 0 {
            if rw
                .state
                .compare_exchange(0, -1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                rw.writer.store(tid, Ordering::Release);
                return 0;
            }
        } else {
            rw.waiters.fetch_add(1, Ordering::SeqCst);
            if rw.state.load(Ordering::SeqCst) == st {
                let _ = futex_wait(&rw.state, st, None);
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
    let st = rw.state.load(Ordering::Acquire);
    if st == -1 {
        rw.writer.store(0, Ordering::Release);
        rw.state.store(0, Ordering::SeqCst);
        if rw.waiters.load(Ordering::SeqCst) > 0 {
            futex_wake(&rw.state, i32::MAX);
        }
        return 0;
    }
    if st > 0 {
        let prev = rw.state.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && rw.waiters.load(Ordering::SeqCst) > 0 {
            futex_wake(&rw.state, i32::MAX);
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
                    if let Some(func) = init_routine {
                        // SAFETY: caller guarantees `init_routine` is valid for one call.
                        unsafe { func() };
                    }
                    state.store(2, Ordering::Release);
                    futex_wake(state, i32::MAX);
                    return 0;
                }
            }
            _ => {
                let _ = futex_wait(state, 1, None);
            }
        }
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

/// Initializes barrier `barrier` for `count` participating threads.
///
/// # Safety
///
/// `barrier` must be valid for writes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_barrier_init(
    barrier: *mut pthread_barrier_t,
    _attr: *const pthread_barrierattr_t,
    count: c_uint,
) -> c_int {
    if barrier.is_null() || count == 0 {
        return EINVAL;
    }
    // SAFETY: `barrier` is non-null and aligned to 8 bytes.
    unsafe {
        *barrier = pthread_barrier_t::default();
        let b = &*barrier.cast::<BarrierRepr>();
        b.count.store(count, Ordering::Release);
        b.remaining.store(count, Ordering::Release);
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
    let barrier_gen = b.generation.load(Ordering::Acquire);
    if b.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
        b.remaining.store(total, Ordering::Release);
        b.generation.fetch_add(1, Ordering::Release);
        futex_wake(&b.generation, i32::MAX);
        return PTHREAD_BARRIER_SERIAL_THREAD;
    }
    while b.generation.load(Ordering::Acquire) == barrier_gen {
        let _ = futex_wait(&b.generation, barrier_gen, None);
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
