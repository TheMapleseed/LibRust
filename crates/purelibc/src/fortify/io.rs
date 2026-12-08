//! Checked system interfaces (glibc's `debug/*_chk.c`): each fails when the
//! request exceeds the compiler-known size of the destination object, then
//! defers to the unchecked function.

use core::ffi::{c_char, c_int, c_long, c_void};

use purelibc_core::net::{AF_INET, AF_INET6, sockaddr};
use purelibc_core::signal::SS_ONSTACK;

use super::{check_len, chk_fail, fortify_fail};
use crate::errno::{EINVAL, ERANGE, get_errno, set_errno};
use crate::fcntl::needs_mode;
use crate::poll::{nfds_t, pollfd};
use crate::setjmp::{current_sp, jmp_buf, jmp_buf_sp, purelibc_siglongjmp};
use crate::types::{gid_t, off_t, sigset_t, size_t, socklen_t, ssize_t, stack_t, timespec};

/// `PATH_MAX` from `<linux/limits.h>`.
const PATH_MAX: size_t = 4096;
/// `FD_SETSIZE` from `<sys/select.h>`.
const FD_SETSIZE: c_long = 1024;
/// Bits per `fd_set` word (`__NFDBITS`).
const NFDBITS: c_long = c_long::BITS as c_long;

/// Checked `read` (`__read_chk`).
///
/// # Safety
///
/// `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __read_chk(
    fd: c_int,
    buf: *mut c_void,
    nbytes: size_t,
    buflen: size_t,
) -> ssize_t {
    check_len(nbytes, buflen);
    // SAFETY: `nbytes` fits the caller's object.
    unsafe { crate::unistd::read(fd, buf, nbytes) }
}

/// Checked `pread` (`__pread_chk`).
///
/// # Safety
///
/// `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __pread_chk(
    fd: c_int,
    buf: *mut c_void,
    nbytes: size_t,
    offset: off_t,
    buflen: size_t,
) -> ssize_t {
    check_len(nbytes, buflen);
    // SAFETY: `nbytes` fits the caller's object.
    unsafe { crate::unistd::pread(fd, buf, nbytes, offset) }
}

/// Checked `pread64` (`__pread64_chk`).
///
/// # Safety
///
/// `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __pread64_chk(
    fd: c_int,
    buf: *mut c_void,
    nbytes: size_t,
    offset: off_t,
    buflen: size_t,
) -> ssize_t {
    check_len(nbytes, buflen);
    // SAFETY: `nbytes` fits the caller's object.
    unsafe { crate::unistd::pread64(fd, buf, nbytes, offset) }
}

/// Checked `readlink` (`__readlink_chk`).
///
/// # Safety
///
/// `path` is NUL-terminated; `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __readlink_chk(
    path: *const c_char,
    buf: *mut c_char,
    len: size_t,
    buflen: size_t,
) -> ssize_t {
    check_len(len, buflen);
    // SAFETY: `len` fits the caller's object.
    unsafe { crate::unistd::readlink(path, buf, len) }
}

/// Checked `readlinkat` (`__readlinkat_chk`).
///
/// # Safety
///
/// `path` is NUL-terminated; `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __readlinkat_chk(
    fd: c_int,
    path: *const c_char,
    buf: *mut c_char,
    len: size_t,
    buflen: size_t,
) -> ssize_t {
    check_len(len, buflen);
    // SAFETY: `len` fits the caller's object.
    unsafe { crate::unistd::readlinkat(fd, path, buf, len) }
}

/// Checked `recv` (`__recv_chk`).
///
/// # Safety
///
/// `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __recv_chk(
    fd: c_int,
    buf: *mut c_void,
    len: size_t,
    buflen: size_t,
    flags: c_int,
) -> ssize_t {
    check_len(len, buflen);
    // SAFETY: `len` fits the caller's object.
    unsafe { crate::sys::socket::recv(fd, buf, len, flags) }
}

/// Checked `recvfrom` (`__recvfrom_chk`).
///
/// # Safety
///
/// `buf` must be writable for `buflen` bytes; the address outputs follow `recvfrom`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __recvfrom_chk(
    fd: c_int,
    buf: *mut c_void,
    len: size_t,
    buflen: size_t,
    flags: c_int,
    addr: *mut sockaddr,
    addrlen: *mut socklen_t,
) -> ssize_t {
    check_len(len, buflen);
    // SAFETY: `len` fits the caller's object.
    unsafe { crate::sys::socket::recvfrom(fd, buf, len, flags, addr, addrlen) }
}

/// Checked `getcwd` (`__getcwd_chk`).
///
/// # Safety
///
/// `buf` must be null or writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __getcwd_chk(
    buf: *mut c_char,
    size: size_t,
    buflen: size_t,
) -> *mut c_char {
    check_len(size, buflen);
    // SAFETY: `size` fits the caller's object.
    unsafe { crate::unistd::getcwd(buf, size) }
}

/// Checked `getwd` (`__getwd_chk`): the directory is read with the real object
/// size, and a directory that does not fit is fatal.
///
/// # Safety
///
/// `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __getwd_chk(buf: *mut c_char, buflen: size_t) -> *mut c_char {
    // SAFETY: `buf` holds `buflen` bytes.
    let res = unsafe { crate::unistd::getcwd(buf, buflen) };
    if res.is_null() && get_errno() == ERANGE {
        chk_fail();
    }
    res
}

/// Checked `getgroups` (`__getgroups_chk`).
///
/// # Safety
///
/// `list` must be writable for `listlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __getgroups_chk(size: c_int, list: *mut gid_t, listlen: size_t) -> c_int {
    let Ok(count) = usize::try_from(size) else {
        set_errno(EINVAL);
        return -1;
    };
    check_len(count.saturating_mul(size_of::<gid_t>()), listlen);
    // SAFETY: `size` entries fit the caller's object.
    unsafe { crate::unistd::getgroups(size, list) }
}

/// Checked `ttyname_r` (`__ttyname_r_chk`).
///
/// # Safety
///
/// `buf` must be writable for `nreal` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __ttyname_r_chk(
    fd: c_int,
    buf: *mut c_char,
    buflen: size_t,
    nreal: size_t,
) -> c_int {
    check_len(buflen, nreal);
    // SAFETY: `buflen` fits the caller's object.
    unsafe { crate::unistd::ttyname_r(fd, buf, buflen) }
}

/// Checked `ptsname_r` (`__ptsname_r_chk`).
///
/// # Safety
///
/// `buf` must be writable for `nreal` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __ptsname_r_chk(
    fd: c_int,
    buf: *mut c_char,
    buflen: size_t,
    nreal: size_t,
) -> c_int {
    check_len(buflen, nreal);
    // SAFETY: `buflen` fits the caller's object.
    unsafe { crate::stdlib::ptsname_r(fd, buf, buflen) }
}

/// Checked `getlogin_r` (`__getlogin_r_chk`).
///
/// # Safety
///
/// `buf` must be writable for `nreal` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __getlogin_r_chk(
    buf: *mut c_char,
    buflen: size_t,
    nreal: size_t,
) -> c_int {
    check_len(buflen, nreal);
    // SAFETY: `buflen` fits the caller's object.
    unsafe { crate::unistd::getlogin_r(buf, buflen) }
}

/// Checked `gethostname` (`__gethostname_chk`).
///
/// # Safety
///
/// `buf` must be writable for `nreal` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __gethostname_chk(
    buf: *mut c_char,
    buflen: size_t,
    nreal: size_t,
) -> c_int {
    check_len(buflen, nreal);
    // SAFETY: `buflen` fits the caller's object.
    unsafe { crate::unistd::gethostname(buf, buflen) }
}

/// Checked `getdomainname` (`__getdomainname_chk`).
///
/// # Safety
///
/// `buf` must be writable for `nreal` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __getdomainname_chk(
    buf: *mut c_char,
    buflen: size_t,
    nreal: size_t,
) -> c_int {
    check_len(buflen, nreal);
    // SAFETY: `buflen` fits the caller's object.
    unsafe { crate::unistd::getdomainname(buf, buflen) }
}

/// Checked `confstr` (`__confstr_chk`).
///
/// # Safety
///
/// `buf` must be null or writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __confstr_chk(
    name: c_int,
    buf: *mut c_char,
    len: size_t,
    buflen: size_t,
) -> size_t {
    check_len(len, buflen);
    // SAFETY: `len` fits the caller's object.
    unsafe { crate::unistd::confstr(name, buf, len) }
}

/// Checked `realpath` (`__realpath_chk`): the destination must hold `PATH_MAX` bytes.
///
/// # Safety
///
/// `path` is NUL-terminated; `resolved` must be null or writable for `resolvedlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __realpath_chk(
    path: *const c_char,
    resolved: *mut c_char,
    resolvedlen: size_t,
) -> *mut c_char {
    check_len(PATH_MAX, resolvedlen);
    // SAFETY: `resolved` holds `PATH_MAX` bytes.
    unsafe { crate::stdlib::realpath(path, resolved) }
}

/// Fails unless `nfds` descriptors fit an array of `fdslen` bytes.
fn check_pollfds(nfds: nfds_t, fdslen: size_t) {
    let capacity = fdslen / size_of::<pollfd>();
    if usize::try_from(nfds).map_or(true, |n| n > capacity) {
        chk_fail();
    }
}

/// Checked `poll` (`__poll_chk`).
///
/// # Safety
///
/// `fds` must be valid for `fdslen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __poll_chk(
    fds: *mut pollfd,
    nfds: nfds_t,
    timeout: c_int,
    fdslen: size_t,
) -> c_int {
    check_pollfds(nfds, fdslen);
    // SAFETY: `nfds` entries fit the caller's array.
    unsafe { crate::poll::poll(fds, nfds, timeout) }
}

/// Checked `ppoll` (`__ppoll_chk`).
///
/// # Safety
///
/// `fds` must be valid for `fdslen` bytes; `timeout`/`ss` are null or valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __ppoll_chk(
    fds: *mut pollfd,
    nfds: nfds_t,
    timeout: *const timespec,
    ss: *const sigset_t,
    fdslen: size_t,
) -> c_int {
    check_pollfds(nfds, fdslen);
    // SAFETY: `nfds` entries fit the caller's array.
    unsafe { crate::poll::ppoll(fds, nfds, timeout, ss) }
}

/// `FD_SET`/`FD_CLR`/`FD_ISSET` index check (`__fdelt_chk`): returns the word
/// index of descriptor `d`, failing when it lies outside an `fd_set`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __fdelt_chk(d: c_long) -> c_long {
    if !(0..FD_SETSIZE).contains(&d) {
        fortify_fail(b"bit out of range 0 - FD_SETSIZE on fd_set");
    }
    d / NFDBITS
}

/// Alias of [`__fdelt_chk`] used when the descriptor is a compile-time constant
/// (`__fdelt_warn`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __fdelt_warn(d: c_long) -> c_long {
    __fdelt_chk(d)
}

/// Checked `inet_ntop` (`__inet_ntop_chk`).
///
/// # Safety
///
/// As `inet_ntop`, and `dst` must be writable for `dst_size` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __inet_ntop_chk(
    af: c_int,
    src: *const c_void,
    dst: *mut c_char,
    size: socklen_t,
    dst_size: size_t,
) -> *const c_char {
    check_len(size as usize, dst_size);
    // SAFETY: `size` fits the caller's object.
    unsafe { crate::arpa::inet::inet_ntop(af, src, dst, size) }
}

/// Checked `inet_pton` (`__inet_pton_chk`): the destination must hold the
/// address size of `af`.
///
/// # Safety
///
/// As `inet_pton`, and `dst` must be writable for `dst_size` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __inet_pton_chk(
    af: c_int,
    src: *const c_char,
    dst: *mut c_void,
    dst_size: size_t,
) -> c_int {
    if (af == AF_INET && dst_size < 4) || (af == AF_INET6 && dst_size < 16) {
        chk_fail();
    }
    // SAFETY: the address fits the caller's object.
    unsafe { crate::arpa::inet::inet_pton(af, src, dst) }
}

/// Fails when an `open` call that creates a file was compiled without its mode
/// argument (glibc's `__fortify_fail` for `__open_2` and friends).
fn check_open_flags(oflag: c_int) {
    if needs_mode(oflag) {
        fortify_fail(b"invalid open call: O_CREAT or O_TMPFILE without mode");
    }
}

/// `open` without a mode argument (`__open_2`).
///
/// # Safety
///
/// `file` must be a NUL-terminated path.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __open_2(file: *const c_char, oflag: c_int) -> c_int {
    check_open_flags(oflag);
    // SAFETY: no mode is read because the flags cannot create a file.
    unsafe { crate::fcntl::open(file, oflag) }
}

/// `open64` without a mode argument (`__open64_2`).
///
/// # Safety
///
/// `file` must be a NUL-terminated path.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __open64_2(file: *const c_char, oflag: c_int) -> c_int {
    check_open_flags(oflag);
    // SAFETY: no mode is read because the flags cannot create a file.
    unsafe { crate::fcntl::open64(file, oflag) }
}

/// `openat` without a mode argument (`__openat_2`).
///
/// # Safety
///
/// `file` must be a NUL-terminated path.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __openat_2(fd: c_int, file: *const c_char, oflag: c_int) -> c_int {
    check_open_flags(oflag);
    // SAFETY: no mode is read because the flags cannot create a file.
    unsafe { crate::fcntl::openat(fd, file, oflag) }
}

/// `openat64` without a mode argument (`__openat64_2`).
///
/// # Safety
///
/// `file` must be a NUL-terminated path.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __openat64_2(fd: c_int, file: *const c_char, oflag: c_int) -> c_int {
    check_open_flags(oflag);
    // SAFETY: no mode is read because the flags cannot create a file.
    unsafe { crate::fcntl::openat64(fd, file, oflag) }
}

/// `mq_open` without mode and attributes (`__mq_open_2`).
///
/// # Safety
///
/// `name` must be a NUL-terminated queue name.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mq_open_2(name: *const c_char, oflag: c_int) -> crate::mqueue::mqd_t {
    if oflag & crate::fcntl::O_CREAT != 0 {
        fortify_fail(b"invalid mq_open call: O_CREAT without mode and attr");
    }
    // SAFETY: no mode or attributes are read without `O_CREAT`.
    unsafe { crate::mqueue::mq_open(name, oflag) }
}

/// Whether `longjmp` from stack pointer `here` to a context saved at stack
/// pointer `target` resumes a live frame. Jumping into a deeper frame is only
/// allowed in connection with the alternate signal stack, by the same rule as
/// glibc's `____longjmp_chk` for the architecture.
fn longjmp_target_live(here: usize, target: usize) -> bool {
    #[cfg(target_arch = "x86_64")]
    if here <= target {
        return true;
    }
    #[cfg(not(target_arch = "x86_64"))]
    if here < target {
        return true;
    }
    let mut ss = stack_t {
        ss_sp: core::ptr::null_mut(),
        ss_flags: 0,
        ss_size: 0,
    };
    // SAFETY: `ss` is a writable `stack_t`; no new stack is installed.
    if unsafe { crate::signal::sigaltstack(core::ptr::null(), &mut ss) } != 0 {
        return true;
    }
    let base = ss.ss_sp.addr();
    #[cfg(target_arch = "x86_64")]
    {
        // Leaving the alternate stack is allowed; a deeper frame on it is not.
        ss.ss_flags & SS_ONSTACK != 0
            && base.wrapping_add(ss.ss_size).wrapping_sub(target) >= ss.ss_size
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        ss.ss_flags == SS_ONSTACK && here >= base && here < base.wrapping_add(ss.ss_size)
    }
}

/// `longjmp` with a check that `env` belongs to a frame still on the stack
/// (`__longjmp_chk`, used by fortified `longjmp`/`siglongjmp`).
///
/// # Safety
///
/// `env` must have been filled by `setjmp`/`sigsetjmp`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __longjmp_chk(env: *const jmp_buf, val: c_int) -> ! {
    let here = current_sp();
    // SAFETY: `env` is a filled jump buffer per the contract.
    let target = jmp_buf_sp(unsafe { &*env });
    if !longjmp_target_live(here, target) {
        fortify_fail(b"longjmp causes uninitialized stack frame");
    }
    // SAFETY: `env` was filled by `setjmp`/`sigsetjmp` and its frame is live.
    unsafe { purelibc_siglongjmp(env, val) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fdelt_indexes_words() {
        assert_eq!(__fdelt_chk(0), 0);
        assert_eq!(__fdelt_chk(NFDBITS), 1);
        assert_eq!(__fdelt_warn(FD_SETSIZE - 1), (FD_SETSIZE - 1) / NFDBITS);
    }

    #[test]
    fn longjmp_to_caller_frame_is_live() {
        let here = current_sp();
        assert!(longjmp_target_live(here, here + 64));
    }
}
