//! Linux error number constants (`<errno.h>`), atomic `errno` storage, and message lookup.

use core::ffi::{CStr, c_int};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, Ordering};

const ERRNO_SLOTS: usize = 4096;
const ERRNO_MASK: usize = ERRNO_SLOTS - 1;
const TOMBSTONE_TID: c_int = -1;

/// Per-thread storage: the `errno` value plus one opaque auxiliary pointer that
/// the C library uses for lazily allocated per-thread buffers (for example the
/// `strerror` text of an unknown error number).
struct ThreadCell {
    err: AtomicI32,
    aux: AtomicPtr<u8>,
}

impl ThreadCell {
    const fn new() -> Self {
        Self {
            err: AtomicI32::new(0),
            aux: AtomicPtr::new(core::ptr::null_mut()),
        }
    }
}

struct ErrnoSlot {
    tid: AtomicI32,
    cell: ThreadCell,
}

impl ErrnoSlot {
    const fn new() -> Self {
        Self {
            tid: AtomicI32::new(0),
            cell: ThreadCell::new(),
        }
    }
}

static MAIN_TID: AtomicI32 = AtomicI32::new(0);
static MAIN_CELL: ThreadCell = ThreadCell::new();
static FALLBACK_CELL: ThreadCell = ThreadCell::new();
static ERRNO_TABLE: [ErrnoSlot; ERRNO_SLOTS] = [const { ErrnoSlot::new() }; ERRNO_SLOTS];
/// Last tid bound by the C ABI / arch layer for safe-core helpers that cannot
/// call `gettid` themselves (`mathl` domain/pole/overflow). Zero selects the
/// main cell via [`slot_for_tid`].
///
/// Writers take [`lock_math_errno`] for the whole `long double` / `_Float128`
/// call, then [`bind_errno_tid`], so a second thread cannot replace this tid
/// before [`set_errno`] runs.
static BOUND_TID: AtomicI32 = AtomicI32::new(0);
/// Process-global spinlock for [`BOUND_TID`]. `purelibc-core` is
/// `forbid(unsafe_code)`, so this is an [`AtomicBool`] plus [`core::hint::spin_loop`]
/// rather than `std::sync::Mutex`.
static MATH_ERRNO_LOCK: AtomicBool = AtomicBool::new(false);

#[inline]
fn slot_for_tid(tid: c_int) -> &'static ThreadCell {
    if tid <= 0 {
        return &MAIN_CELL;
    }
    let main = MAIN_TID.load(Ordering::Acquire);
    if main == tid {
        return &MAIN_CELL;
    }
    if main == 0
        && MAIN_TID
            .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        return &MAIN_CELL;
    }

    let start = ((tid as u32).wrapping_mul(2_654_435_761) as usize) & ERRNO_MASK;
    let mut first_reusable: Option<usize> = None;

    for step in 0..ERRNO_SLOTS {
        let idx = (start + step) & ERRNO_MASK;
        let cur = ERRNO_TABLE[idx].tid.load(Ordering::Acquire);
        if cur == tid {
            return &ERRNO_TABLE[idx].cell;
        }
        if cur == TOMBSTONE_TID && first_reusable.is_none() {
            first_reusable = Some(idx);
        } else if cur == 0 {
            let target = first_reusable.unwrap_or(idx);
            let expected = if first_reusable.is_some() {
                TOMBSTONE_TID
            } else {
                0
            };
            if ERRNO_TABLE[target]
                .tid
                .compare_exchange(expected, tid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                ERRNO_TABLE[target].cell.err.store(0, Ordering::Release);
                return &ERRNO_TABLE[target].cell;
            }
            return claim_after_race(tid, start);
        }
    }

    if let Some(idx) = first_reusable
        && ERRNO_TABLE[idx]
            .tid
            .compare_exchange(TOMBSTONE_TID, tid, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        ERRNO_TABLE[idx].cell.err.store(0, Ordering::Release);
        return &ERRNO_TABLE[idx].cell;
    }

    &FALLBACK_CELL
}

fn claim_after_race(tid: c_int, start: usize) -> &'static ThreadCell {
    for step in 0..ERRNO_SLOTS {
        let idx = (start + step) & ERRNO_MASK;
        let cur = ERRNO_TABLE[idx].tid.load(Ordering::Acquire);
        if cur == tid {
            return &ERRNO_TABLE[idx].cell;
        }
        if (cur == 0 || cur == TOMBSTONE_TID)
            && ERRNO_TABLE[idx]
                .tid
                .compare_exchange(cur, tid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            ERRNO_TABLE[idx].cell.err.store(0, Ordering::Release);
            return &ERRNO_TABLE[idx].cell;
        }
    }
    &FALLBACK_CELL
}

/// Releases the thread-local `errno` slot owned by `tid` upon thread exit.
pub fn release_errno_for(tid: c_int) {
    if tid <= 0 || MAIN_TID.load(Ordering::Acquire) == tid {
        return;
    }
    let start = ((tid as u32).wrapping_mul(2_654_435_761) as usize) & ERRNO_MASK;
    for step in 0..ERRNO_SLOTS {
        let idx = (start + step) & ERRNO_MASK;
        let cur = ERRNO_TABLE[idx].tid.load(Ordering::Acquire);
        if cur == 0 {
            return;
        }
        if cur == tid {
            ERRNO_TABLE[idx].cell.err.store(0, Ordering::Release);
            ERRNO_TABLE[idx]
                .cell
                .aux
                .store(core::ptr::null_mut(), Ordering::Release);
            let next = (idx + 1) & ERRNO_MASK;
            let replacement = if ERRNO_TABLE[next].tid.load(Ordering::Acquire) == 0 {
                0
            } else {
                TOMBSTONE_TID
            };
            ERRNO_TABLE[idx].tid.store(replacement, Ordering::Release);
            return;
        }
    }
}

/// Atomically replaces thread `tid`'s auxiliary buffer pointer and returns the
/// previous one (null when none). The caller owns the returned allocation.
#[inline]
pub fn swap_thread_aux(tid: c_int, new: *mut u8) -> *mut u8 {
    slot_for_tid(tid).aux.swap(new, Ordering::AcqRel)
}

/// Stores `value` as the error number for thread `tid`.
#[inline]
pub fn set_errno_for(tid: c_int, value: c_int) {
    slot_for_tid(tid).err.store(value, Ordering::Relaxed);
}

/// Reads the current error number for thread `tid`.
#[inline]
pub fn get_errno_for(tid: c_int) -> c_int {
    slot_for_tid(tid).err.load(Ordering::Relaxed)
}

/// Returns the mutable pointer to thread `tid`'s `errno` storage (`__errno_location`).
#[inline]
pub fn errno_ptr_for(tid: c_int) -> *mut c_int {
    slot_for_tid(tid).err.as_ptr()
}

/// Records the calling thread's tid so [`set_errno`] / [`get_errno`] hit that
/// thread's slot (used around `long double` / `_Float128` math entry).
///
/// Hold [`MathErrnoGuard`] from before this store until the math entry returns.
/// [`set_errno`] reads the same cell, and another thread's bind would otherwise
/// point a domain, pole, or overflow error at the wrong slot.
#[inline]
pub fn bind_errno_tid(tid: c_int) {
    BOUND_TID.store(tid, Ordering::Release);
}

/// Releases [`lock_math_errno`].
///
/// [`MathErrnoGuard`] calls this on drop. A second unlock while another thread
/// has acquired the lock would clear that thread's hold, so drop the guard
/// instead of calling this beside a live guard.
#[inline]
pub fn unlock_math_errno() {
    MATH_ERRNO_LOCK.store(false, Ordering::Release);
}

/// Acquires the process-global math-errno spinlock.
///
/// The guard releases the lock when it goes out of scope and restores
/// [`BOUND_TID`] to the value observed at acquire time, so a finished math
/// entry does not leave another thread's tid bound for unbound
/// [`get_errno`] / [`set_errno`] callers.
/// `long double` and `_Float128` entries bind their tid only while this guard
/// is alive, and they keep it alive through the return that may call
/// [`crate::mathl::domain_error`], [`crate::mathl::pole_error`], or
/// [`crate::mathl::overflow_error`].
#[inline]
#[must_use = "the math-errno spinlock unlocks when this guard drops"]
pub fn lock_math_errno() -> MathErrnoGuard {
    while MATH_ERRNO_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        while MATH_ERRNO_LOCK.load(Ordering::Relaxed) {
            core::hint::spin_loop();
        }
    }
    MathErrnoGuard {
        armed: true,
        prev_tid: BOUND_TID.load(Ordering::Acquire),
    }
}

/// RAII owner of the process-global math-errno spinlock.
pub struct MathErrnoGuard {
    armed: bool,
    prev_tid: c_int,
}

impl MathErrnoGuard {
    fn release(&mut self) {
        if self.armed {
            self.armed = false;
            BOUND_TID.store(self.prev_tid, Ordering::Release);
            unlock_math_errno();
        }
    }
}

impl Drop for MathErrnoGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// Stores `value` as the current error number for the bound tid (or main).
#[inline]
pub fn set_errno(value: c_int) {
    set_errno_for(BOUND_TID.load(Ordering::Acquire), value);
}

/// Reads the current error number for the bound tid (or main).
#[inline]
pub fn get_errno() -> c_int {
    get_errno_for(BOUND_TID.load(Ordering::Acquire))
}

/// Returns the mutable pointer to the main `errno` storage.
#[inline]
pub fn errno_ptr() -> *mut c_int {
    MAIN_CELL.err.as_ptr()
}

/// Operation not permitted.
pub const EPERM: c_int = 1;
/// No such file or directory.
pub const ENOENT: c_int = 2;
/// No such process.
pub const ESRCH: c_int = 3;
/// Interrupted system call.
pub const EINTR: c_int = 4;
/// Input/output error.
pub const EIO: c_int = 5;
/// No such device or address.
pub const ENXIO: c_int = 6;
/// Argument list too long.
pub const E2BIG: c_int = 7;
/// Exec format error.
pub const ENOEXEC: c_int = 8;
/// Bad file descriptor.
pub const EBADF: c_int = 9;
/// No child processes.
pub const ECHILD: c_int = 10;
/// Resource temporarily unavailable.
pub const EAGAIN: c_int = 11;
/// Operation would block (alias of `EAGAIN` on Linux).
pub const EWOULDBLOCK: c_int = EAGAIN;
/// Cannot allocate memory.
pub const ENOMEM: c_int = 12;
/// Permission denied.
pub const EACCES: c_int = 13;
/// Bad address.
pub const EFAULT: c_int = 14;
/// Block device required.
pub const ENOTBLK: c_int = 15;
/// Device or resource busy.
pub const EBUSY: c_int = 16;
/// File exists.
pub const EEXIST: c_int = 17;
/// Cross-device link.
pub const EXDEV: c_int = 18;
/// No such device.
pub const ENODEV: c_int = 19;
/// Not a directory.
pub const ENOTDIR: c_int = 20;
/// Is a directory.
pub const EISDIR: c_int = 21;
/// Invalid argument.
pub const EINVAL: c_int = 22;
/// Too many open files in system.
pub const ENFILE: c_int = 23;
/// Too many open files.
pub const EMFILE: c_int = 24;
/// Inappropriate ioctl for device.
pub const ENOTTY: c_int = 25;
/// Text file busy.
pub const ETXTBSY: c_int = 26;
/// File too large.
pub const EFBIG: c_int = 27;
/// No space left on device.
pub const ENOSPC: c_int = 28;
/// Illegal seek.
pub const ESPIPE: c_int = 29;
/// Read-only file system.
pub const EROFS: c_int = 30;
/// Too many links.
pub const EMLINK: c_int = 31;
/// Broken pipe.
pub const EPIPE: c_int = 32;
/// Numerical argument out of domain.
pub const EDOM: c_int = 33;
/// Numerical result out of range.
pub const ERANGE: c_int = 34;
/// Resource deadlock avoided.
pub const EDEADLK: c_int = 35;
/// File name too long.
pub const ENAMETOOLONG: c_int = 36;
/// No locks available.
pub const ENOLCK: c_int = 37;
/// Function not implemented.
pub const ENOSYS: c_int = 38;
/// Directory not empty.
pub const ENOTEMPTY: c_int = 39;
/// Too many levels of symbolic links.
pub const ELOOP: c_int = 40;
/// No message of desired type.
pub const ENOMSG: c_int = 42;
/// Identifier removed.
pub const EIDRM: c_int = 43;
/// Channel number out of range.
pub const ECHRNG: c_int = 44;
/// Level 2 not synchronized.
pub const EL2NSYNC: c_int = 45;
/// Level 3 halted.
pub const EL3HLT: c_int = 46;
/// Level 3 reset.
pub const EL3RST: c_int = 47;
/// Link number out of range.
pub const ELNRNG: c_int = 48;
/// Protocol driver not attached.
pub const EUNATCH: c_int = 49;
/// No CSI structure available.
pub const ENOCSI: c_int = 50;
/// Level 2 halted.
pub const EL2HLT: c_int = 51;
/// Invalid exchange.
pub const EBADE: c_int = 52;
/// Invalid request descriptor.
pub const EBADR: c_int = 53;
/// Exchange full.
pub const EXFULL: c_int = 54;
/// No anode.
pub const ENOANO: c_int = 55;
/// Invalid request code.
pub const EBADRQC: c_int = 56;
/// Invalid slot.
pub const EBADSLT: c_int = 57;
/// Deadlock (alias of `EDEADLK`).
pub const EDEADLOCK: c_int = EDEADLK;
/// Bad font file format.
pub const EBFONT: c_int = 59;
/// Device not a stream.
pub const ENOSTR: c_int = 60;
/// No data available.
pub const ENODATA: c_int = 61;
/// Timer expired.
pub const ETIME: c_int = 62;
/// Out of streams resources.
pub const ENOSR: c_int = 63;
/// Machine is not on the network.
pub const ENONET: c_int = 64;
/// Package not installed.
pub const ENOPKG: c_int = 65;
/// Object is remote.
pub const EREMOTE: c_int = 66;
/// Link has been severed.
pub const ENOLINK: c_int = 67;
/// Advertise error.
pub const EADV: c_int = 68;
/// Srmount error.
pub const ESRMNT: c_int = 69;
/// Communication error on send.
pub const ECOMM: c_int = 70;
/// Protocol error.
pub const EPROTO: c_int = 71;
/// Multihop attempted.
pub const EMULTIHOP: c_int = 72;
/// RFS specific error.
pub const EDOTDOT: c_int = 73;
/// Bad message.
pub const EBADMSG: c_int = 74;
/// Value too large for defined data type.
pub const EOVERFLOW: c_int = 75;
/// Name not unique on network.
pub const ENOTUNIQ: c_int = 76;
/// File descriptor in bad state.
pub const EBADFD: c_int = 77;
/// Remote address changed.
pub const EREMCHG: c_int = 78;
/// Can not access a needed shared library.
pub const ELIBACC: c_int = 79;
/// Accessing a corrupted shared library.
pub const ELIBBAD: c_int = 80;
/// .lib section in a.out corrupted.
pub const ELIBSCN: c_int = 81;
/// Attempting to link in too many shared libraries.
pub const ELIBMAX: c_int = 82;
/// Cannot exec a shared library directly.
pub const ELIBEXEC: c_int = 83;
/// Illegal byte sequence.
pub const EILSEQ: c_int = 84;
/// Interrupted system call should be restarted.
pub const ERESTART: c_int = 85;
/// Streams pipe error.
pub const ESTRPIPE: c_int = 86;
/// Too many users.
pub const EUSERS: c_int = 87;
/// Socket operation on non-socket.
pub const ENOTSOCK: c_int = 88;
/// Destination address required.
pub const EDESTADDRREQ: c_int = 89;
/// Message too long.
pub const EMSGSIZE: c_int = 90;
/// Protocol wrong type for socket.
pub const EPROTOTYPE: c_int = 91;
/// Protocol not available.
pub const ENOPROTOOPT: c_int = 92;
/// Protocol not supported.
pub const EPROTONOSUPPORT: c_int = 93;
/// Socket type not supported.
pub const ESOCKTNOSUPPORT: c_int = 94;
/// Operation not supported.
pub const EOPNOTSUPP: c_int = 95;
/// Operation not supported (alias of `EOPNOTSUPP`).
pub const ENOTSUP: c_int = EOPNOTSUPP;
/// Protocol family not supported.
pub const EPFNOSUPPORT: c_int = 96;
/// Address family not supported by protocol.
pub const EAFNOSUPPORT: c_int = 97;
/// Address already in use.
pub const EADDRINUSE: c_int = 98;
/// Cannot assign requested address.
pub const EADDRNOTAVAIL: c_int = 99;
/// Network is down.
pub const ENETDOWN: c_int = 100;
/// Network is unreachable.
pub const ENETUNREACH: c_int = 101;
/// Network dropped connection on reset.
pub const ENETRESET: c_int = 102;
/// Software caused connection abort.
pub const ECONNABORTED: c_int = 103;
/// Connection reset by peer.
pub const ECONNRESET: c_int = 104;
/// No buffer space available.
pub const ENOBUFS: c_int = 105;
/// Transport endpoint is already connected.
pub const EISCONN: c_int = 106;
/// Transport endpoint is not connected.
pub const ENOTCONN: c_int = 107;
/// Cannot send after transport endpoint shutdown.
pub const ESHUTDOWN: c_int = 108;
/// Too many references: cannot splice.
pub const ETOOMANYREFS: c_int = 109;
/// Connection timed out.
pub const ETIMEDOUT: c_int = 110;
/// Connection refused.
pub const ECONNREFUSED: c_int = 111;
/// Host is down.
pub const EHOSTDOWN: c_int = 112;
/// No route to host.
pub const EHOSTUNREACH: c_int = 113;
/// Operation already in progress.
pub const EALREADY: c_int = 114;
/// Operation now in progress.
pub const EINPROGRESS: c_int = 115;
/// Stale file handle.
pub const ESTALE: c_int = 116;
/// Structure needs cleaning.
pub const EUCLEAN: c_int = 117;
/// Not a XENIX named type file.
pub const ENOTNAM: c_int = 118;
/// No XENIX semaphores available.
pub const ENAVAIL: c_int = 119;
/// Is a named type file.
pub const EISNAM: c_int = 120;
/// Remote I/O error.
pub const EREMOTEIO: c_int = 121;
/// Disk quota exceeded.
pub const EDQUOT: c_int = 122;
/// No medium found.
pub const ENOMEDIUM: c_int = 123;
/// Wrong medium type.
pub const EMEDIUMTYPE: c_int = 124;
/// Operation canceled.
pub const ECANCELED: c_int = 125;
/// Required key not available.
pub const ENOKEY: c_int = 126;
/// Key has expired.
pub const EKEYEXPIRED: c_int = 127;
/// Key has been revoked.
pub const EKEYREVOKED: c_int = 128;
/// Key was rejected by service.
pub const EKEYREJECTED: c_int = 129;
/// Owner died.
pub const EOWNERDEAD: c_int = 130;
/// State not recoverable.
pub const ENOTRECOVERABLE: c_int = 131;
/// Operation not possible due to RF-kill.
pub const ERFKILL: c_int = 132;
/// Memory page has hardware error.
pub const EHWPOISON: c_int = 133;

/// Returns the symbolic name of `errnum` (for example `EINVAL`) as a NUL-terminated
/// byte string, or `None` when `errnum` is not a known errno value.
///
/// The names are generated from the constants above, so they cannot drift from the
/// numeric values.
pub fn error_name(errnum: c_int) -> Option<&'static [u8]> {
    macro_rules! names {
        ($($c:ident),* $(,)?) => {
            match errnum {
                $( $c => Some(concat!(stringify!($c), "\0").as_bytes()), )*
                _ => None,
            }
        };
    }
    names!(
        EPERM,
        ENOENT,
        ESRCH,
        EINTR,
        EIO,
        ENXIO,
        E2BIG,
        ENOEXEC,
        EBADF,
        ECHILD,
        EAGAIN,
        ENOMEM,
        EACCES,
        EFAULT,
        ENOTBLK,
        EBUSY,
        EEXIST,
        EXDEV,
        ENODEV,
        ENOTDIR,
        EISDIR,
        EINVAL,
        ENFILE,
        EMFILE,
        ENOTTY,
        ETXTBSY,
        EFBIG,
        ENOSPC,
        ESPIPE,
        EROFS,
        EMLINK,
        EPIPE,
        EDOM,
        ERANGE,
        EDEADLK,
        ENAMETOOLONG,
        ENOLCK,
        ENOSYS,
        ENOTEMPTY,
        ELOOP,
        ENOMSG,
        EIDRM,
        ECHRNG,
        EL2NSYNC,
        EL3HLT,
        EL3RST,
        ELNRNG,
        EUNATCH,
        ENOCSI,
        EL2HLT,
        EBADE,
        EBADR,
        EXFULL,
        ENOANO,
        EBADRQC,
        EBADSLT,
        EBFONT,
        ENOSTR,
        ENODATA,
        ETIME,
        ENOSR,
        ENONET,
        ENOPKG,
        EREMOTE,
        ENOLINK,
        EADV,
        ESRMNT,
        ECOMM,
        EPROTO,
        EMULTIHOP,
        EDOTDOT,
        EBADMSG,
        EOVERFLOW,
        ENOTUNIQ,
        EBADFD,
        EREMCHG,
        ELIBACC,
        ELIBBAD,
        ELIBSCN,
        ELIBMAX,
        ELIBEXEC,
        EILSEQ,
        ERESTART,
        ESTRPIPE,
        EUSERS,
        ENOTSOCK,
        EDESTADDRREQ,
        EMSGSIZE,
        EPROTOTYPE,
        ENOPROTOOPT,
        EPROTONOSUPPORT,
        ESOCKTNOSUPPORT,
        EOPNOTSUPP,
        EPFNOSUPPORT,
        EAFNOSUPPORT,
        EADDRINUSE,
        EADDRNOTAVAIL,
        ENETDOWN,
        ENETUNREACH,
        ENETRESET,
        ECONNABORTED,
        ECONNRESET,
        ENOBUFS,
        EISCONN,
        ENOTCONN,
        ESHUTDOWN,
        ETOOMANYREFS,
        ETIMEDOUT,
        ECONNREFUSED,
        EHOSTDOWN,
        EHOSTUNREACH,
        EALREADY,
        EINPROGRESS,
        ESTALE,
        EUCLEAN,
        ENOTNAM,
        ENAVAIL,
        EISNAM,
        EREMOTEIO,
        EDQUOT,
        ENOMEDIUM,
        EMEDIUMTYPE,
        ECANCELED,
        ENOKEY,
        EKEYEXPIRED,
        EKEYREVOKED,
        EKEYREJECTED,
        EOWNERDEAD,
        ENOTRECOVERABLE,
        ERFKILL,
        EHWPOISON,
    )
}

/// Returns the human-readable description for `errnum` as a static C string
/// (NUL-terminated, as `strerror(3)` hands it out), or `None` when unknown.
pub fn error_message(errnum: c_int) -> Option<&'static CStr> {
    let msg: &'static CStr = match errnum {
        0 => c"Success",
        EPERM => c"Operation not permitted",
        ENOENT => c"No such file or directory",
        ESRCH => c"No such process",
        EINTR => c"Interrupted system call",
        EIO => c"Input/output error",
        ENXIO => c"No such device or address",
        E2BIG => c"Argument list too long",
        ENOEXEC => c"Exec format error",
        EBADF => c"Bad file descriptor",
        ECHILD => c"No child processes",
        EDEADLK => c"Resource deadlock avoided",
        ENOMEM => c"Cannot allocate memory",
        EACCES => c"Permission denied",
        EFAULT => c"Bad address",
        ENOTBLK => c"Block device required",
        EBUSY => c"Device or resource busy",
        EEXIST => c"File exists",
        EXDEV => c"Invalid cross-device link",
        ENODEV => c"No such device",
        ENOTDIR => c"Not a directory",
        EISDIR => c"Is a directory",
        EINVAL => c"Invalid argument",
        EMFILE => c"Too many open files",
        ENFILE => c"Too many open files in system",
        ENOTTY => c"Inappropriate ioctl for device",
        ETXTBSY => c"Text file busy",
        EFBIG => c"File too large",
        ENOSPC => c"No space left on device",
        ESPIPE => c"Illegal seek",
        EROFS => c"Read-only file system",
        EMLINK => c"Too many links",
        EPIPE => c"Broken pipe",
        EDOM => c"Numerical argument out of domain",
        ERANGE => c"Numerical result out of range",
        EAGAIN => c"Resource temporarily unavailable",
        EINPROGRESS => c"Operation now in progress",
        EALREADY => c"Operation already in progress",
        ENOTSOCK => c"Socket operation on non-socket",
        EMSGSIZE => c"Message too long",
        EPROTOTYPE => c"Protocol wrong type for socket",
        ENOPROTOOPT => c"Protocol not available",
        EPROTONOSUPPORT => c"Protocol not supported",
        ESOCKTNOSUPPORT => c"Socket type not supported",
        EOPNOTSUPP => c"Operation not supported",
        EPFNOSUPPORT => c"Protocol family not supported",
        EAFNOSUPPORT => c"Address family not supported by protocol",
        EADDRINUSE => c"Address already in use",
        EADDRNOTAVAIL => c"Cannot assign requested address",
        ENETDOWN => c"Network is down",
        ENETUNREACH => c"Network is unreachable",
        ENETRESET => c"Network dropped connection on reset",
        ECONNABORTED => c"Software caused connection abort",
        ECONNRESET => c"Connection reset by peer",
        ENOBUFS => c"No buffer space available",
        EISCONN => c"Transport endpoint is already connected",
        ENOTCONN => c"Transport endpoint is not connected",
        EDESTADDRREQ => c"Destination address required",
        ESHUTDOWN => c"Cannot send after transport endpoint shutdown",
        ETOOMANYREFS => c"Too many references: cannot splice",
        ETIMEDOUT => c"Connection timed out",
        ECONNREFUSED => c"Connection refused",
        ELOOP => c"Too many levels of symbolic links",
        ENAMETOOLONG => c"File name too long",
        EHOSTDOWN => c"Host is down",
        EHOSTUNREACH => c"No route to host",
        ENOTEMPTY => c"Directory not empty",
        EUSERS => c"Too many users",
        EDQUOT => c"Disk quota exceeded",
        ESTALE => c"Stale file handle",
        EREMOTE => c"Object is remote",
        ENOLCK => c"No locks available",
        ENOSYS => c"Function not implemented",
        EILSEQ => c"Invalid or incomplete multibyte or wide character",
        EBADMSG => c"Bad message",
        EIDRM => c"Identifier removed",
        EMULTIHOP => c"Multihop attempted",
        ENODATA => c"No data available",
        ENOLINK => c"Link has been severed",
        ENOMSG => c"No message of desired type",
        ENOSR => c"Out of streams resources",
        ENOSTR => c"Device not a stream",
        EOVERFLOW => c"Value too large for defined data type",
        EPROTO => c"Protocol error",
        ETIME => c"Timer expired",
        ECANCELED => c"Operation canceled",
        EOWNERDEAD => c"Owner died",
        ENOTRECOVERABLE => c"State not recoverable",
        ERESTART => c"Interrupted system call should be restarted",
        ECHRNG => c"Channel number out of range",
        EL2NSYNC => c"Level 2 not synchronized",
        EL3HLT => c"Level 3 halted",
        EL3RST => c"Level 3 reset",
        ELNRNG => c"Link number out of range",
        EUNATCH => c"Protocol driver not attached",
        ENOCSI => c"No CSI structure available",
        EL2HLT => c"Level 2 halted",
        EBADE => c"Invalid exchange",
        EBADR => c"Invalid request descriptor",
        EXFULL => c"Exchange full",
        ENOANO => c"No anode",
        EBADRQC => c"Invalid request code",
        EBADSLT => c"Invalid slot",
        EBFONT => c"Bad font file format",
        ENONET => c"Machine is not on the network",
        ENOPKG => c"Package not installed",
        EADV => c"Advertise error",
        ESRMNT => c"Srmount error",
        ECOMM => c"Communication error on send",
        EDOTDOT => c"RFS specific error",
        ENOTUNIQ => c"Name not unique on network",
        EBADFD => c"File descriptor in bad state",
        EREMCHG => c"Remote address changed",
        ELIBACC => c"Can not access a needed shared library",
        ELIBBAD => c"Accessing a corrupted shared library",
        ELIBSCN => c".lib section in a.out corrupted",
        ELIBMAX => c"Attempting to link in too many shared libraries",
        ELIBEXEC => c"Cannot exec a shared library directly",
        ESTRPIPE => c"Streams pipe error",
        EUCLEAN => c"Structure needs cleaning",
        ENOTNAM => c"Not a XENIX named type file",
        ENAVAIL => c"No XENIX semaphores available",
        EISNAM => c"Is a named type file",
        EREMOTEIO => c"Remote I/O error",
        ENOMEDIUM => c"No medium found",
        EMEDIUMTYPE => c"Wrong medium type",
        ENOKEY => c"Required key not available",
        EKEYEXPIRED => c"Key has expired",
        EKEYREVOKED => c"Key has been revoked",
        EKEYREJECTED => c"Key was rejected by service",
        ERFKILL => c"Operation not possible due to RF-kill",
        EHWPOISON => c"Memory page has hardware error",
        _ => return None,
    };
    Some(msg)
}

#[cfg(test)]
mod tests {
    use super::{EDOM, ERANGE, bind_errno_tid, get_errno, lock_math_errno, set_errno};
    use core::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn math_errno_lock_is_exclusive_and_drop_releases() {
        let _serial = crate::mathl::lock_errno();
        {
            let guard = lock_math_errno();
            bind_errno_tid(0);
            set_errno(EDOM);
            assert_eq!(get_errno(), EDOM);
            drop(guard);
        }
        {
            let _guard = lock_math_errno();
            set_errno(ERANGE);
            assert_eq!(get_errno(), ERANGE);
        }

        let inside = AtomicU32::new(0);
        let overlaps = AtomicU32::new(0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..64 {
                        let _guard = lock_math_errno();
                        let prev = inside.fetch_add(1, Ordering::AcqRel);
                        if prev != 0 {
                            overlaps.fetch_add(1, Ordering::Relaxed);
                        }
                        bind_errno_tid(0);
                        set_errno(EDOM);
                        assert_eq!(get_errno(), EDOM);
                        core::hint::spin_loop();
                        inside.fetch_sub(1, Ordering::AcqRel);
                    }
                });
            }
        });
        assert_eq!(overlaps.load(Ordering::Relaxed), 0);
        set_errno(0);
    }
}
