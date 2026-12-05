//! Asynchronous I/O (`<aio.h>`).

use core::ffi::{c_int, c_void};
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicI32, Ordering};

use pure_syscall::{nr, syscall6};

use crate::errno::{EAGAIN, ECANCELED, EINPROGRESS, EINVAL, ENOSYS, ESPIPE, get_errno, set_errno};
use crate::fcntl::{O_DSYNC, O_SYNC};
use crate::pthread::{
    PTHREAD_CREATE_DETACHED, pthread_attr_destroy, pthread_attr_init, pthread_attr_setdetachstate,
    pthread_attr_t, pthread_create, pthread_t,
};
use crate::signal::kill;
use crate::types::{off_t, sigevent, size_t, ssize_t, timespec};
use crate::unistd::{fdatasync, fsync, getpid, pread, pwrite, read, write};

/// Request was canceled.
pub const AIO_CANCELED: c_int = 0;
/// Request could not be canceled.
pub const AIO_NOTCANCELED: c_int = 1;
/// All requests had already completed.
pub const AIO_ALLDONE: c_int = 2;

/// Wait for all `lio_listio` requests to complete.
pub const LIO_WAIT: c_int = 0;
/// Return immediately from `lio_listio`.
pub const LIO_NOWAIT: c_int = 1;

/// `aio_lio_opcode`: read operation.
pub const LIO_READ: c_int = 0;
/// `aio_lio_opcode`: write operation.
pub const LIO_WRITE: c_int = 1;
/// `aio_lio_opcode`: no-op.
pub const LIO_NOP: c_int = 2;

const SIGEV_SIGNAL: c_int = 0;
const SIGEV_THREAD: c_int = 2;

const FUTEX_WAIT: usize = 0;
const FUTEX_WAKE: usize = 1;
const FUTEX_PRIVATE_FLAG: usize = 128;

static AIO_EPOCH: AtomicI32 = AtomicI32::new(0);

/// Asynchronous I/O control block (`struct aiocb`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct aiocb {
    /// File descriptor.
    pub aio_fildes: c_int,
    /// Operation code (`LIO_READ`, `LIO_WRITE`, `LIO_NOP`).
    pub aio_lio_opcode: c_int,
    /// Request priority offset.
    pub aio_reqprio: c_int,
    /// Data buffer pointer.
    pub aio_buf: *mut c_void,
    /// Transfer length in bytes.
    pub aio_nbytes: size_t,
    /// Completion notification descriptor.
    pub aio_sigevent: sigevent,
    /// Internal priority queue link.
    pub __next_prio: *mut aiocb,
    /// Internal absolute priority.
    pub __abs_prio: c_int,
    /// Internal scheduling policy.
    pub __policy: c_int,
    /// Internal status / errno (`EINPROGRESS` while running).
    pub __error_code: c_int,
    /// Internal transfer byte count / `-1` on error.
    pub __return_value: ssize_t,
    /// File offset for `aio_read`/`aio_write`.
    pub aio_offset: off_t,
    /// ABI padding.
    pub __pad: [u8; 24],
}

#[derive(Clone, Copy)]
#[repr(C)]
struct AioTask {
    cb: *mut aiocb,
    op: c_int, // 0=read, 1=write, 2=fsync, 3=fdatasync
}

fn deliver_sigevent(sev: &sigevent) {
    if sev.sigev_notify == SIGEV_SIGNAL && sev.sigev_signo > 0 {
        let _ = kill(getpid(), sev.sigev_signo);
    } else if sev.sigev_notify == SIGEV_THREAD {
        // SAFETY: `sigev_notify == SIGEV_THREAD` activates `_sigev_thread` union field.
        let func = unsafe { sev._sigev_un._sigev_thread._function };
        if let Some(f) = func {
            // SAFETY: caller configured valid callback and `sigev_value`.
            unsafe { f(sev.sigev_value) };
        }
    }
}

unsafe extern "C" fn aio_worker(arg: *mut c_void) -> *mut c_void {
    let task_ptr = arg.cast::<AioTask>();
    // SAFETY: `task_ptr` was allocated with `malloc` in `submit_task`.
    let task = unsafe { *task_ptr };
    // SAFETY: freeing heap task box.
    unsafe { purelibc_alloc::free(arg) };

    let cb = task.cb;
    if cb.is_null() {
        return null_mut();
    }
    // SAFETY: caller keeps `aiocb` alive until `aio_error`/`aio_return`.
    let (fd, buf, len, off, sev) = unsafe {
        (
            (*cb).aio_fildes,
            (*cb).aio_buf,
            (*cb).aio_nbytes,
            (*cb).aio_offset,
            (*cb).aio_sigevent,
        )
    };

    let (ret, err) = match task.op {
        0 => {
            // SAFETY: `buf` is valid for `len` bytes per `aio_read` contract.
            let mut r = unsafe { pread(fd, buf, len, off) };
            if r < 0 && get_errno() == ESPIPE {
                // SAFETY: non-seekable fd fallback.
                r = unsafe { read(fd, buf, len) };
            }
            if r < 0 { (-1, get_errno()) } else { (r, 0) }
        }
        1 => {
            // SAFETY: `buf` is valid for `len` bytes per `aio_write` contract.
            let mut r = unsafe { pwrite(fd, buf, len, off) };
            if r < 0 && get_errno() == ESPIPE {
                // SAFETY: non-seekable fd fallback.
                r = unsafe { write(fd, buf, len) };
            }
            if r < 0 { (-1, get_errno()) } else { (r, 0) }
        }
        2 => {
            let r = fsync(fd);
            if r < 0 { (-1, get_errno()) } else { (0, 0) }
        }
        _ => {
            let r = fdatasync(fd);
            if r < 0 { (-1, get_errno()) } else { (0, 0) }
        }
    };

    // SAFETY: `cb` remains valid until caller retrieves completion via `aio_return`.
    unsafe {
        (*cb).__return_value = ret;
        let ec_atomic = &*((&(*cb).__error_code) as *const c_int as *const AtomicI32);
        ec_atomic.store(err, Ordering::Release);
    }
    AIO_EPOCH.fetch_add(1, Ordering::Release);
    // SAFETY: `AIO_EPOCH` is a static aligned `AtomicI32`.
    let _ = unsafe {
        syscall6(
            nr::FUTEX,
            (&AIO_EPOCH as *const AtomicI32) as usize,
            FUTEX_WAKE | FUTEX_PRIVATE_FLAG,
            i32::MAX as usize,
            0,
            0,
            0,
        )
    };
    deliver_sigevent(&sev);
    null_mut()
}

unsafe fn submit_task(aiocbp: *mut aiocb, op: c_int) -> c_int {
    if aiocbp.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `aiocbp` is non-null and writable.
    let cb = unsafe { &mut *aiocbp };
    if cb.aio_fildes < 0 || cb.aio_reqprio < 0 {
        set_errno(EINVAL);
        return -1;
    }
    cb.__return_value = 0;
    // SAFETY: `&cb.__error_code` is aligned `i32`.
    let ec_atomic = unsafe { &*((&cb.__error_code) as *const c_int as *const AtomicI32) };
    ec_atomic.store(EINPROGRESS, Ordering::Release);

    let box_ptr = purelibc_alloc::malloc(core::mem::size_of::<AioTask>()).cast::<AioTask>();
    if box_ptr.is_null() {
        ec_atomic.store(EAGAIN, Ordering::Release);
        set_errno(EAGAIN);
        return -1;
    }
    // SAFETY: `box_ptr` was just allocated.
    unsafe { *box_ptr = AioTask { cb: aiocbp, op } };

    let mut attr = pthread_attr_t::default();
    // SAFETY: `attr` is stack-allocated.
    unsafe {
        pthread_attr_init(&mut attr);
        pthread_attr_setdetachstate(&mut attr, PTHREAD_CREATE_DETACHED);
    }
    let mut tid: pthread_t = 0;
    // SAFETY: `tid`, `attr`, `aio_worker`, and `box_ptr` are valid.
    let rc = unsafe { pthread_create(&mut tid, &attr, Some(aio_worker), box_ptr.cast()) };
    // SAFETY: `attr` was initialized above.
    unsafe { pthread_attr_destroy(&mut attr) };

    if rc != 0 {
        // SAFETY: `box_ptr` was not passed to a running thread.
        unsafe { purelibc_alloc::free(box_ptr.cast()) };
        ec_atomic.store(EAGAIN, Ordering::Release);
        set_errno(EAGAIN);
        return -1;
    }
    0
}

/// Queues an asynchronous read operation (`aio_read(3)`).
///
/// # Safety
///
/// `aiocbp` and `aiocbp->aio_buf` must remain valid until the operation completes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn aio_read(aiocbp: *mut aiocb) -> c_int {
    // SAFETY: caller upholds `aiocb` lifetime contract.
    unsafe { submit_task(aiocbp, 0) }
}

/// Queues an asynchronous write operation (`aio_write(3)`).
///
/// # Safety
///
/// `aiocbp` and `aiocbp->aio_buf` must remain valid until the operation completes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn aio_write(aiocbp: *mut aiocb) -> c_int {
    // SAFETY: caller upholds `aiocb` lifetime contract.
    unsafe { submit_task(aiocbp, 1) }
}

/// Queues an asynchronous file synchronization (`aio_fsync(3)`).
///
/// # Safety
///
/// `aiocbp` must remain valid until completion.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn aio_fsync(op: c_int, aiocbp: *mut aiocb) -> c_int {
    let task_op = if op == O_SYNC {
        2
    } else if op == O_DSYNC {
        3
    } else {
        set_errno(EINVAL);
        return -1;
    };
    // SAFETY: caller upholds `aiocb` lifetime contract.
    unsafe { submit_task(aiocbp, task_op) }
}

/// Retrieves error status for an asynchronous I/O request (`aio_error(3)`).
///
/// # Safety
///
/// `aiocbp` must point to a valid `aiocb`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn aio_error(aiocbp: *const aiocb) -> c_int {
    if aiocbp.is_null() {
        return EINVAL;
    }
    // SAFETY: `aiocbp` is non-null and `__error_code` is aligned `i32`.
    unsafe {
        let ec = &*((&(*aiocbp).__error_code) as *const c_int as *const AtomicI32);
        ec.load(Ordering::Acquire)
    }
}

/// Retrieves return status for a completed asynchronous I/O request (`aio_return(3)`).
///
/// # Safety
///
/// `aiocbp` must point to a completed `aiocb`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn aio_return(aiocbp: *mut aiocb) -> ssize_t {
    if aiocbp.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `aiocbp` is readable.
    let err = unsafe { aio_error(aiocbp) };
    if err == EINPROGRESS {
        set_errno(EINVAL);
        return -1;
    }
    if err != 0 {
        set_errno(err);
        return -1;
    }
    // SAFETY: `aiocbp` is readable after completion.
    unsafe { (*aiocbp).__return_value }
}

/// Attempts to cancel pending asynchronous I/O requests (`aio_cancel(3)`).
///
/// # Safety
///
/// `aiocbp` must be null or point to a valid `aiocb`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn aio_cancel(_fd: c_int, aiocbp: *mut aiocb) -> c_int {
    if !aiocbp.is_null() {
        // SAFETY: `aiocbp` is readable.
        if unsafe { aio_error(aiocbp) } == EINPROGRESS {
            return AIO_NOTCANCELED;
        }
    }
    AIO_ALLDONE
}

/// Suspends the calling thread until at least one request in `list` completes (`aio_suspend(3)`).
///
/// # Safety
///
/// `list` must point to `nent` pointers to valid `aiocb`s (or nulls); `timeout` must be null or readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn aio_suspend(
    list: *const *const aiocb,
    nent: c_int,
    timeout: *const timespec,
) -> c_int {
    if nent < 0 || (nent > 0 && list.is_null()) {
        set_errno(EINVAL);
        return -1;
    }
    if !timeout.is_null() {
        // SAFETY: `timeout` is non-null.
        let ts = unsafe { &*timeout };
        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
            set_errno(EINVAL);
            return -1;
        }
    }
    loop {
        let epoch = AIO_EPOCH.load(Ordering::Acquire);
        let mut has_pending = false;
        for i in 0..(nent as usize) {
            // SAFETY: `i < nent`.
            let p = unsafe { *list.add(i) };
            if p.is_null() {
                continue;
            }
            // SAFETY: `p` is a valid `aiocb` pointer.
            if unsafe { aio_error(p) } != EINPROGRESS {
                return 0;
            }
            has_pending = true;
        }
        if !has_pending {
            return 0;
        }
        // SAFETY: `AIO_EPOCH` is a valid static `AtomicI32`; `timeout` is relative duration or null.
        let raw = unsafe {
            crate::pthread::syscall_cp(
                nr::FUTEX,
                (&AIO_EPOCH as *const AtomicI32) as usize,
                FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
                epoch as isize as usize,
                timeout as usize,
                0,
                0,
            )
        };
        if raw < 0 {
            let err = -raw as c_int;
            if err == crate::errno::ETIMEDOUT {
                set_errno(EAGAIN);
                return -1;
            }
            if err == crate::errno::EINTR {
                set_errno(crate::errno::EINTR);
                return -1;
            }
        }
    }
}

/// Submits a batch of asynchronous I/O requests (`lio_listio(3)`).
///
/// # Safety
///
/// `list` must hold `nent` valid/null `aiocb` pointers; `sig` must be null or valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lio_listio(
    mode: c_int,
    list: *const *mut aiocb,
    nent: c_int,
    sig: *mut sigevent,
) -> c_int {
    if (mode != LIO_WAIT && mode != LIO_NOWAIT) || nent < 0 || (nent > 0 && list.is_null()) {
        set_errno(EINVAL);
        return -1;
    }
    let mut err_count = 0usize;
    for i in 0..(nent as usize) {
        // SAFETY: `i < nent`.
        let p = unsafe { *list.add(i) };
        if p.is_null() {
            continue;
        }
        // SAFETY: `p` points to valid `aiocb`.
        let op = unsafe { (*p).aio_lio_opcode };
        let rc = match op {
            LIO_READ => {
                // SAFETY: `p` is valid.
                unsafe { aio_read(p) }
            }
            LIO_WRITE => {
                // SAFETY: `p` is valid.
                unsafe { aio_write(p) }
            }
            LIO_NOP => 0,
            _ => {
                set_errno(EINVAL);
                -1
            }
        };
        if rc < 0 {
            err_count += 1;
        }
    }
    if mode == LIO_WAIT {
        for i in 0..(nent as usize) {
            // SAFETY: `i < nent`.
            let p = unsafe { *list.add(i) };
            if p.is_null() {
                continue;
            }
            // SAFETY: `p` is valid.
            while unsafe { aio_error(p) } == EINPROGRESS {
                let single: [*const aiocb; 1] = [p];
                // SAFETY: single-item stack array.
                if unsafe { aio_suspend(single.as_ptr(), 1, null()) } < 0
                    && get_errno() == crate::errno::EINTR
                {
                    return -1;
                }
            }
        }
    } else if !sig.is_null() {
        // SAFETY: `sig` is valid `sigevent`.
        deliver_sigevent(unsafe { &*sig });
    }
    if err_count > 0 {
        set_errno(crate::errno::EIO);
        return -1;
    }
    let _ = (ECANCELED, ENOSYS);
    0
}

const _: () = {
    assert!(core::mem::size_of::<aiocb>() == 160);
};
