//! POSIX semaphores (`<semaphore.h>`).

use core::ffi::{CStr, c_char, c_int, c_uint, c_void};
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use pure_syscall::{nr, syscall6};
use purelibc_alloc::sync::Mutex;

use crate::errno::{
    EAGAIN, EEXIST, EINVAL, ENAMETOOLONG, EOVERFLOW, ETIMEDOUT, get_errno, set_errno,
};
use crate::fcntl::{O_CLOEXEC, O_CREAT, O_EXCL, O_NOFOLLOW, O_RDWR, open};
use crate::pthread::{
    __purelibc_cleanup_pop, __purelibc_cleanup_push, CleanupNode, pthread_testcancel, syscall_cp,
};
use crate::sys::mman::{MAP_FAILED, MAP_SHARED, PROT_READ, PROT_WRITE, mmap, munmap};
use crate::sys::stat::{S_IFMT, S_IFREG, fstat};
use crate::types::{dev_t, ino_t, mode_t, off_t, stat, timespec};
use crate::unistd::{close, link, unlink, write};

/// Failed return sentinel for `sem_open`.
pub const SEM_FAILED: *mut sem_t = null_mut();

/// Maximum supported semaphore count.
const SEM_VALUE_MAX: c_uint = i32::MAX as c_uint;

/// Futex wait with bitset (`CLOCK_REALTIME` absolute timeout).
const FUTEX_WAIT_BITSET: usize = 9;
/// Futex wake operation.
const FUTEX_WAKE: usize = 1;
/// Process-private futex modifier.
const FUTEX_PRIVATE_FLAG: usize = 128;
/// Use `CLOCK_REALTIME` for `FUTEX_WAIT_BITSET`.
const FUTEX_CLOCK_REALTIME: usize = 256;
/// Match any bit in `FUTEX_WAIT_BITSET`.
const FUTEX_BITSET_MATCH_ANY: usize = 0xffff_ffff;

/// POSIX semaphore object (`sem_t`, aligned as glibc's `long int __align`).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub struct sem_t {
    /// Internal atomic words: `[0]` = count (sign bit indicates waiters), `[1]` = waiter count, `[2]` = private flag.
    pub __val: [c_int; 8],
}

#[inline]
fn atomic_word(slot: &c_int) -> &AtomicI32 {
    // SAFETY: `c_int` is `i32` with identical size and alignment as `AtomicI32`, and `__val`
    // is aligned and only accessed atomically after initialization.
    unsafe { &*(slot as *const c_int as *const AtomicI32) }
}

const MAX_NAMED_SEMS: usize = 256;

#[derive(Clone, Copy)]
struct NamedSemEntry {
    dev: dev_t,
    ino: ino_t,
    ptr: *mut sem_t,
    refcount: usize,
}

impl NamedSemEntry {
    const EMPTY: Self = Self {
        dev: 0,
        ino: 0,
        ptr: null_mut(),
        refcount: 0,
    };
}

// SAFETY: Access to `NamedSemTable` is serialized behind `NAMED_SEMS` mutex, and mapped `sem_t`
// addresses are process-wide shared memory mappings.
unsafe impl Send for NamedSemEntry {}

struct NamedSemTable {
    entries: [NamedSemEntry; MAX_NAMED_SEMS],
}

impl NamedSemTable {
    const fn new() -> Self {
        Self {
            entries: [NamedSemEntry::EMPTY; MAX_NAMED_SEMS],
        }
    }
}

static NAMED_SEMS: Mutex<NamedSemTable> = Mutex::new(NamedSemTable::new());
static TMP_SEM_SEQ: AtomicUsize = AtomicUsize::new(1);

/// Acquires named-semaphore state for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    NAMED_SEMS.lock_raw();
}

/// Releases the lock acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold `NAMED_SEMS` via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: caller holds `NAMED_SEMS`.
    unsafe { NAMED_SEMS.unlock_raw() };
}

unsafe extern "C" fn cancel_wait_cleanup(arg: *mut c_void) {
    if arg.is_null() {
        return;
    }
    // SAFETY: `arg` points to a valid `sem_t` registered before blocking.
    let sem = unsafe { &*(arg.cast::<sem_t>()) };
    atomic_word(&sem.__val[1]).fetch_sub(1, Ordering::SeqCst);
}

fn futex_wait_abs(
    word: &c_int,
    expected: i32,
    priv_flag: usize,
    abs_timeout: *const timespec,
    clock_realtime: bool,
) -> isize {
    let mut op = FUTEX_WAIT_BITSET | priv_flag;
    if clock_realtime {
        op |= FUTEX_CLOCK_REALTIME;
    }
    // SAFETY: `word` is valid aligned `i32`, `abs_timeout` is null or validated by kernel.
    unsafe {
        syscall_cp(
            nr::FUTEX,
            (word as *const c_int) as usize,
            op,
            expected as isize as usize,
            abs_timeout as usize,
            0,
            FUTEX_BITSET_MATCH_ANY,
        )
    }
}

fn futex_wake(word: &c_int, priv_flag: usize, count: i32) {
    // SAFETY: `word` is valid aligned `i32`.
    let _ = unsafe {
        syscall6(
            nr::FUTEX,
            (word as *const c_int) as usize,
            FUTEX_WAKE | priv_flag,
            count as isize as usize,
            0,
            0,
            0,
        )
    };
}

/// Initializes an unnamed semaphore at `sem` with initial `value` (`sem_init(3)`).
///
/// # Safety
///
/// `sem` must point to writable storage for one `sem_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sem_init(sem: *mut sem_t, pshared: c_int, value: c_uint) -> c_int {
    if sem.is_null() || value > SEM_VALUE_MAX {
        set_errno(EINVAL);
        return -1;
    }
    let priv_flag = if pshared != 0 {
        0
    } else {
        FUTEX_PRIVATE_FLAG as c_int
    };
    // SAFETY: `sem` is non-null and writable per caller contract.
    unsafe {
        (*sem).__val = [value as c_int, 0, priv_flag, 0, 0, 0, 0, 0];
    }
    0
}

/// Destroys an unnamed semaphore `sem` (`sem_destroy(3)`).
///
/// # Safety
///
/// `sem` must point to an initialized unnamed semaphore with no active waiters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sem_destroy(sem: *mut sem_t) -> c_int {
    if sem.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    0
}

/// Decrements semaphore `sem` if its value is greater than zero (`sem_trywait(3)`).
///
/// # Safety
///
/// `sem` must point to an initialized `sem_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sem_trywait(sem: *mut sem_t) -> c_int {
    if sem.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `sem` points to initialized `sem_t`.
    let s = unsafe { &*sem };
    let val_at = atomic_word(&s.__val[0]);
    let waiters_at = atomic_word(&s.__val[1]);
    loop {
        let v = val_at.load(Ordering::Acquire);
        let count = v & 0x7fff_ffff;
        if count <= 0 {
            set_errno(EAGAIN);
            return -1;
        }
        let waiters = waiters_at.load(Ordering::Acquire);
        let next = if count == 1 && waiters > 0 {
            i32::MIN
        } else {
            (v & i32::MIN) | (count - 1)
        };
        if val_at
            .compare_exchange_weak(v, next, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return 0;
        }
    }
}

/// Locks semaphore `sem` with an optional absolute deadline on `clock_realtime`.
///
/// # Safety
///
/// `sem` must point to an initialized `sem_t`; `abs_timeout` must be null or valid for reads.
unsafe fn sem_wait_abs(
    sem: *mut sem_t,
    abs_timeout: *const timespec,
    clock_realtime: bool,
) -> c_int {
    pthread_testcancel();
    if sem.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: forwarded to `sem_trywait`.
    if unsafe { sem_trywait(sem) } == 0 {
        return 0;
    }
    if !abs_timeout.is_null() {
        // SAFETY: `abs_timeout` is non-null per caller contract.
        let ts = unsafe { &*abs_timeout };
        if ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
            set_errno(EINVAL);
            return -1;
        }
    }
    // SAFETY: `sem` points to initialized `sem_t`.
    let s = unsafe { &*sem };
    let priv_flag = s.__val[2] as usize & FUTEX_PRIVATE_FLAG;
    let val_at = atomic_word(&s.__val[0]);
    let waiters_at = atomic_word(&s.__val[1]);

    waiters_at.fetch_add(1, Ordering::SeqCst);
    let mut cleanup = CleanupNode::new();
    // SAFETY: `cleanup` lives on the stack for the duration of this blocking loop.
    unsafe { __purelibc_cleanup_push(&mut cleanup, Some(cancel_wait_cleanup), sem.cast()) };

    let mut rc = 0;
    loop {
        let v = val_at.load(Ordering::SeqCst);
        let count = v & 0x7fff_ffff;
        if count > 0 {
            let waiters = waiters_at.load(Ordering::Acquire);
            let next = if waiters > 1 {
                (count - 1) | i32::MIN
            } else {
                count - 1
            };
            if val_at
                .compare_exchange_weak(v, next, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
            continue;
        }
        if v == 0
            && val_at
                .compare_exchange_weak(0, i32::MIN, Ordering::SeqCst, Ordering::Relaxed)
                .is_err()
        {
            continue;
        }
        let raw = futex_wait_abs(
            &s.__val[0],
            i32::MIN,
            priv_flag,
            abs_timeout,
            clock_realtime,
        );
        if raw < 0 {
            let err = -raw as c_int;
            if err == ETIMEDOUT || err == EINVAL {
                set_errno(err);
                rc = -1;
                break;
            }
        }
    }

    // SAFETY: matching pop for `__purelibc_cleanup_push`.
    unsafe { __purelibc_cleanup_pop(&mut cleanup, 0) };
    waiters_at.fetch_sub(1, Ordering::SeqCst);
    rc
}

/// Locks semaphore `sem` with optional absolute `CLOCK_REALTIME` deadline (`sem_timedwait(3)`).
///
/// # Safety
///
/// `sem` must point to an initialized `sem_t`; `abs_timeout` must be null or valid for reads.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sem_timedwait(sem: *mut sem_t, abs_timeout: *const timespec) -> c_int {
    // SAFETY: forwarded under this function's contract.
    unsafe { sem_wait_abs(sem, abs_timeout, true) }
}

/// Locks semaphore `sem` with an absolute deadline on `clock_id` (`sem_clockwait(3)`).
///
/// # Safety
///
/// `sem` must point to an initialized `sem_t`; `abstime` must be valid for reads.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sem_clockwait(
    sem: *mut sem_t,
    clock_id: crate::types::clockid_t,
    abstime: *const timespec,
) -> c_int {
    use crate::time::{CLOCK_MONOTONIC, CLOCK_REALTIME};
    if clock_id != CLOCK_REALTIME && clock_id != CLOCK_MONOTONIC {
        set_errno(EINVAL);
        return -1;
    }
    if abstime.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: forwarded under this function's contract.
    unsafe { sem_wait_abs(sem, abstime, clock_id == CLOCK_REALTIME) }
}

/// Locks semaphore `sem`, blocking until available (`sem_wait(3)`).
///
/// # Safety
///
/// `sem` must point to an initialized `sem_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sem_wait(sem: *mut sem_t) -> c_int {
    // SAFETY: null timeout blocks indefinitely until signaled or canceled.
    unsafe { sem_timedwait(sem, null()) }
}

/// Increments semaphore `sem` and wakes a waiter if present (`sem_post(3)`).
///
/// # Safety
///
/// `sem` must point to an initialized `sem_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sem_post(sem: *mut sem_t) -> c_int {
    if sem.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `sem` points to initialized `sem_t`.
    let s = unsafe { &*sem };
    let val_at = atomic_word(&s.__val[0]);
    let waiters_at = atomic_word(&s.__val[1]);
    let priv_flag = s.__val[2] as usize & FUTEX_PRIVATE_FLAG;

    loop {
        let v = val_at.load(Ordering::SeqCst);
        let waiters = waiters_at.load(Ordering::SeqCst);
        let count = v & 0x7fff_ffff;
        if count == i32::MAX {
            set_errno(EOVERFLOW);
            return -1;
        }
        let next = if waiters > 1 {
            (count + 1) | i32::MIN
        } else {
            count + 1
        };
        if val_at
            .compare_exchange_weak(v, next, Ordering::Release, Ordering::Relaxed)
            .is_ok()
        {
            if v < 0 || waiters > 0 {
                futex_wake(&s.__val[0], priv_flag, 1);
            }
            return 0;
        }
    }
}

/// Reads current value of semaphore `sem` into `*sval` (`sem_getvalue(3)`).
///
/// # Safety
///
/// `sem` and `sval` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sem_getvalue(sem: *const sem_t, sval: *mut c_int) -> c_int {
    if sem.is_null() || sval.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `sem` points to initialized `sem_t`; `sval` is writable.
    let v = unsafe { atomic_word(&(*sem).__val[0]).load(Ordering::SeqCst) };
    // SAFETY: `sval` is valid for writes.
    unsafe { *sval = v & 0x7fff_ffff };
    0
}

fn build_shm_path(name: *const c_char, buf: &mut [u8; 280]) -> Result<(), c_int> {
    if name.is_null() {
        return Err(EINVAL);
    }
    // SAFETY: `name` is NUL-terminated per C caller contract.
    let mut raw = unsafe { CStr::from_ptr(name) }.to_bytes();
    while let Some(rest) = raw.strip_prefix(b"/") {
        raw = rest;
    }
    if raw.is_empty() || raw == b"." || raw == b".." || raw.contains(&b'/') {
        return Err(EINVAL);
    }
    if raw.len() > 251 {
        return Err(ENAMETOOLONG);
    }
    let prefix = b"/dev/shm/sem.";
    buf[..prefix.len()].copy_from_slice(prefix);
    buf[prefix.len()..prefix.len() + raw.len()].copy_from_slice(raw);
    buf[prefix.len() + raw.len()] = 0;
    Ok(())
}

/// Opens or creates a named POSIX semaphore (`sem_open(3)`).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string. If `O_CREAT` is set in `oflag`, `mode` and `value` must follow.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sem_open(name: *const c_char, oflag: c_int, mut ap: ...) -> *mut sem_t {
    let mut path_buf = [0u8; 280];
    if let Err(err) = build_shm_path(name, &mut path_buf) {
        set_errno(err);
        return SEM_FAILED;
    }
    let path_ptr = path_buf.as_ptr().cast::<c_char>();

    let mut mode: mode_t = 0;
    let mut value: c_uint = 0;
    if oflag & O_CREAT != 0 {
        // SAFETY: `O_CREAT` guarantees `mode_t` and `c_uint` arguments were passed.
        mode = unsafe { ap.next_arg::<mode_t>() };
        // SAFETY: see above.
        value = unsafe { ap.next_arg::<c_uint>() };
        if value > SEM_VALUE_MAX {
            set_errno(EINVAL);
            return SEM_FAILED;
        }
    }

    let mut fd = -1;
    let mut retries = 0;
    while retries < 16 {
        retries += 1;
        // SAFETY: `path_ptr` is NUL-terminated.
        fd = unsafe { open(path_ptr, O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0) };
        if fd >= 0 {
            if oflag & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL) {
                // SAFETY: `fd` is an open descriptor.
                unsafe { close(fd) };
                set_errno(EEXIST);
                return SEM_FAILED;
            }
            break;
        }
        if get_errno() != crate::errno::ENOENT || (oflag & O_CREAT) == 0 {
            return SEM_FAILED;
        }
        // Atomically initialize in a temporary file before linking to `path_ptr`.
        let mut tmp = [0u8; 96];
        let seq = TMP_SEM_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut rnd = [0u8; 8];
        // Temp shm names must not collapse to `seq` alone on entropy failure.
        crate::sys::random::fill_exact_or_abort(&mut rnd);
        let ent = u64::from_ne_bytes(rnd) ^ (seq as u64);
        let written = purelibc_core::printf::format_to_slice(
            &mut tmp,
            format_args!("/dev/shm/sem.tmp.{ent:016x}\0"),
        );
        if written == 0 {
            set_errno(EINVAL);
            return SEM_FAILED;
        }
        let tmp_ptr = tmp.as_ptr().cast::<c_char>();
        // SAFETY: `tmp_ptr` is NUL-terminated.
        let tfd = unsafe { open(tmp_ptr, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, mode & 0o777) };
        if tfd < 0 {
            continue;
        }
        let mut init_sem = sem_t::default();
        // SAFETY: `init_sem` is valid stack storage.
        let _ = unsafe { sem_init(&mut init_sem, 1, value) };
        let bytes_ptr = (&init_sem as *const sem_t).cast::<c_void>();
        let bytes_len = core::mem::size_of::<sem_t>();
        // SAFETY: `bytes_ptr` is readable for `bytes_len`.
        let w = unsafe { write(tfd, bytes_ptr, bytes_len) };
        if w != bytes_len as isize {
            // SAFETY: `tfd` is valid; `tmp_ptr` is NUL-terminated.
            unsafe {
                close(tfd);
                unlink(tmp_ptr);
            }
            return SEM_FAILED;
        }
        // SAFETY: `tmp_ptr` and `path_ptr` are NUL-terminated.
        let lrc = unsafe { link(tmp_ptr, path_ptr) };
        let lerr = get_errno();
        // SAFETY: `tfd` is valid; `tmp_ptr` is NUL-terminated.
        unsafe {
            close(tfd);
            unlink(tmp_ptr);
        }
        if lrc == 0 {
            // SAFETY: `path_ptr` is NUL-terminated.
            fd = unsafe { open(path_ptr, O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0) };
            break;
        }
        if lerr != EEXIST {
            set_errno(lerr);
            return SEM_FAILED;
        }
        if oflag & O_EXCL != 0 {
            set_errno(EEXIST);
            return SEM_FAILED;
        }
    }
    if fd < 0 {
        return SEM_FAILED;
    }

    let mut st = stat::default();
    // SAFETY: `fd` is open and `st` is writable.
    if unsafe { fstat(fd, &mut st) } < 0 {
        // SAFETY: `fd` is open.
        unsafe { close(fd) };
        return SEM_FAILED;
    }
    // Refuse non-regular / truncated semaphore files before mmap so we never
    // map less than one `sem_t` and then touch past EOF (SIGBUS).
    if (st.st_mode & S_IFMT) != S_IFREG || st.st_size < core::mem::size_of::<sem_t>() as off_t {
        // SAFETY: `fd` is open.
        unsafe { close(fd) };
        set_errno(EINVAL);
        return SEM_FAILED;
    }

    let mut guard = NAMED_SEMS.lock();
    for entry in guard.entries.iter_mut() {
        if !entry.ptr.is_null() && entry.dev == st.st_dev && entry.ino == st.st_ino {
            entry.refcount += 1;
            let ptr = entry.ptr;
            drop(guard);
            // SAFETY: `fd` is open.
            unsafe { close(fd) };
            return ptr;
        }
    }

    // SAFETY: `fd` is open and mapped shared for one `sem_t`.
    let mapped = unsafe {
        mmap(
            null_mut(),
            core::mem::size_of::<sem_t>(),
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            fd,
            0,
        )
    };
    let map_err = get_errno();
    if mapped == MAP_FAILED {
        // SAFETY: `fd` is open.
        unsafe { close(fd) };
        set_errno(map_err);
        return SEM_FAILED;
    }
    // Re-check after map so a truncate between the first `fstat` and `mmap`
    // cannot leave a short object under a full-sized mapping.
    let mut st_after = stat::default();
    // SAFETY: `fd` still open; `st_after` is writable.
    let st_rc = unsafe { fstat(fd, &mut st_after) };
    // SAFETY: `fd` is open.
    unsafe { close(fd) };
    if st_rc < 0
        || (st_after.st_mode & S_IFMT) != S_IFREG
        || st_after.st_size < core::mem::size_of::<sem_t>() as off_t
    {
        // SAFETY: `mapped` was just created with `size_of::<sem_t>()`.
        unsafe { munmap(mapped, core::mem::size_of::<sem_t>()) };
        set_errno(EINVAL);
        return SEM_FAILED;
    }
    let sem_ptr = mapped.cast::<sem_t>();
    if let Some(slot) = guard.entries.iter_mut().find(|e| e.ptr.is_null()) {
        *slot = NamedSemEntry {
            dev: st.st_dev,
            ino: st.st_ino,
            ptr: sem_ptr,
            refcount: 1,
        };
        sem_ptr
    } else {
        // SAFETY: `sem_ptr` was just mapped with `size_of::<sem_t>()`.
        unsafe { munmap(mapped, core::mem::size_of::<sem_t>()) };
        set_errno(crate::errno::ENOMEM);
        SEM_FAILED
    }
}

/// Closes a named semaphore handle opened via `sem_open` (`sem_close(3)`).
///
/// # Safety
///
/// `sem` must be a valid pointer returned by `sem_open`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sem_close(sem: *mut sem_t) -> c_int {
    if sem.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    let mut guard = NAMED_SEMS.lock();
    for entry in guard.entries.iter_mut() {
        if entry.ptr == sem {
            if entry.refcount > 1 {
                entry.refcount -= 1;
                return 0;
            }
            *entry = NamedSemEntry::EMPTY;
            drop(guard);
            // SAFETY: `sem` was mapped by `sem_open` with `size_of::<sem_t>()`.
            return unsafe { munmap(sem.cast(), core::mem::size_of::<sem_t>()) };
        }
    }
    set_errno(EINVAL);
    -1
}

/// Removes a named semaphore from `/dev/shm` (`sem_unlink(3)`).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sem_unlink(name: *const c_char) -> c_int {
    let mut path_buf = [0u8; 280];
    if let Err(err) = build_shm_path(name, &mut path_buf) {
        set_errno(err);
        return -1;
    }
    // SAFETY: `path_buf` is NUL-terminated.
    unsafe { unlink(path_buf.as_ptr().cast()) }
}
