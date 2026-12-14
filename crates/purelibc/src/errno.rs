//! Error numbers (`<errno.h>`) and per-thread `errno` storage.

use core::ffi::{c_char, c_int};

pub use purelibc_core::errno::{
    E2BIG, EACCES, EADDRINUSE, EADDRNOTAVAIL, EADV, EAFNOSUPPORT, EAGAIN, EALREADY, EBADE, EBADF,
    EBADFD, EBADMSG, EBADR, EBADRQC, EBADSLT, EBFONT, EBUSY, ECANCELED, ECHILD, ECHRNG, ECOMM,
    ECONNABORTED, ECONNREFUSED, ECONNRESET, EDEADLK, EDEADLOCK, EDESTADDRREQ, EDOM, EDOTDOT,
    EDQUOT, EEXIST, EFAULT, EFBIG, EHOSTDOWN, EHOSTUNREACH, EHWPOISON, EIDRM, EILSEQ, EINPROGRESS,
    EINTR, EINVAL, EIO, EISCONN, EISDIR, EISNAM, EKEYEXPIRED, EKEYREJECTED, EKEYREVOKED, EL2HLT,
    EL2NSYNC, EL3HLT, EL3RST, ELIBACC, ELIBBAD, ELIBEXEC, ELIBMAX, ELIBSCN, ELNRNG, ELOOP,
    EMEDIUMTYPE, EMFILE, EMLINK, EMSGSIZE, EMULTIHOP, ENAMETOOLONG, ENAVAIL, ENETDOWN, ENETRESET,
    ENETUNREACH, ENFILE, ENOANO, ENOBUFS, ENOCSI, ENODATA, ENODEV, ENOENT, ENOEXEC, ENOKEY, ENOLCK,
    ENOLINK, ENOMEDIUM, ENOMEM, ENOMSG, ENONET, ENOPKG, ENOPROTOOPT, ENOSPC, ENOSR, ENOSTR, ENOSYS,
    ENOTBLK, ENOTCONN, ENOTDIR, ENOTEMPTY, ENOTNAM, ENOTRECOVERABLE, ENOTSOCK, ENOTSUP, ENOTTY,
    ENOTUNIQ, ENXIO, EOPNOTSUPP, EOVERFLOW, EOWNERDEAD, EPERM, EPFNOSUPPORT, EPIPE, EPROTO,
    EPROTONOSUPPORT, EPROTOTYPE, ERANGE, EREMCHG, EREMOTE, EREMOTEIO, ERESTART, ERFKILL, EROFS,
    ESHUTDOWN, ESOCKTNOSUPPORT, ESPIPE, ESRCH, ESRMNT, ESTALE, ESTRPIPE, ETIME, ETIMEDOUT,
    ETOOMANYREFS, ETXTBSY, EUCLEAN, EUNATCH, EUSERS, EWOULDBLOCK, EXDEV, EXFULL,
};

#[inline]
pub(crate) fn get_errno() -> c_int {
    purelibc_core::errno::get_errno_for(crate::unistd::gettid())
}

#[inline]
pub(crate) fn set_errno(value: c_int) {
    purelibc_core::errno::set_errno_for(crate::unistd::gettid(), value);
}

#[inline]
pub(crate) fn release_thread_errno(tid: c_int) {
    crate::string::release_thread_strerror(tid);
    purelibc_core::errno::release_errno_for(tid);
}

c_data_object! {
    /// GNU extension: full `argv[0]`, populated by startup code (`""` before
    /// then). Exported as `__progname_full` and `program_invocation_name`.
    #[allow(non_upper_case_globals)]
    pub static mut program_invocation_name: *mut c_char =
        data(crate::c_object::EMPTY_C_STRING.as_ptr().cast::<c_char>().cast_mut())
            [".quad {empty}"], empty = sym crate::c_object::EMPTY_C_STRING;
    strong = "__progname_full";
    weak = ["program_invocation_name"];
}

c_data_object! {
    /// GNU extension: basename of `argv[0]`, populated by startup code (`""`
    /// before then). Exported as `__progname` and
    /// `program_invocation_short_name`.
    #[allow(non_upper_case_globals)]
    pub static mut program_invocation_short_name: *mut c_char =
        data(crate::c_object::EMPTY_C_STRING.as_ptr().cast::<c_char>().cast_mut())
            [".quad {empty}"], empty = sym crate::c_object::EMPTY_C_STRING;
    strong = "__progname";
    weak = ["program_invocation_short_name"];
}

/// Returns the thread-local address of `errno`, as `__errno_location(3)` does.
///
/// The C macro `errno` expands to `(*__errno_location())`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __errno_location() -> *mut c_int {
    // Never take `MATH_ERRNO_LOCK` here: `domain_error` may raise `FE_INVALID`
    // while that lock is held, and a trap/`errno` read must not deadlock.
    purelibc_core::errno::errno_ptr_for(crate::unistd::gettid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errno_location_reads_and_writes_per_thread_cell() {
        let _serial = crate::errno_test_guard();
        set_errno(EINVAL);
        // SAFETY: `__errno_location` returns a pointer to this thread's live `AtomicI32`.
        let value = unsafe { *__errno_location() };
        assert_eq!(value, EINVAL);
        // SAFETY: as above.
        unsafe { *__errno_location() = ENOENT };
        assert_eq!(get_errno(), ENOENT);
        set_errno(0);
    }

    #[test]
    fn errno_is_isolated_across_threads() {
        set_errno(EPERM);
        let child = std::thread::spawn(|| {
            set_errno(EACCES);
            assert_eq!(get_errno(), EACCES);
            // SAFETY: `__errno_location` returns this thread's live `AtomicI32`.
            unsafe { assert_eq!(*__errno_location(), EACCES) };
        });
        child.join().expect("thread join");
        assert_eq!(get_errno(), EPERM);
        set_errno(0);
    }
}
