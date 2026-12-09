//! BSD/GNU pseudo-terminal helpers (`<pty.h>`).

use core::ffi::{c_char, c_int};
use core::ptr::null_mut;

use crate::errno::{EINVAL, set_errno};
use crate::fcntl::{O_CLOEXEC, O_NOCTTY, O_NOFOLLOW, O_RDWR, open};
use crate::stdlib::{grantpt, posix_openpt, ptsname_r, unlockpt};
use crate::sys::ioctl::{TIOCSCTTY, TIOCSWINSZ, ioctl};
use crate::termios::{TCSANOW, cfmakeraw, tcgetattr, tcsetattr, termios, winsize};
use crate::types::pid_t;
use crate::unistd::{STDIN_FILENO, close, dup2, fork, setsid};

/// Opens a pseudo-terminal pair (`openpty(3)`).
///
/// # Safety
///
/// `amaster`/`aslave` must be writable; optional `name`/`termp`/`winp` must be valid when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn openpty(
    amaster: *mut c_int,
    aslave: *mut c_int,
    name: *mut c_char,
    termp: *const termios,
    winp: *const winsize,
) -> c_int {
    if amaster.is_null() || aslave.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    let master = posix_openpt(O_RDWR | O_NOCTTY);
    if master < 0 {
        return -1;
    }
    if grantpt(master) != 0 || unlockpt(master) != 0 {
        // SAFETY: `master` is open.
        let _ = unsafe { close(master) };
        return -1;
    }
    let mut path = [0 as c_char; 64];
    // SAFETY: stack buffer for pts path.
    if unsafe { ptsname_r(master, path.as_mut_ptr(), path.len()) } != 0 {
        // SAFETY: `master` is open.
        let _ = unsafe { close(master) };
        return -1;
    }
    // SAFETY: `path` is NUL-terminated. `O_NOFOLLOW` blocks path swap to a
    // symlink; `O_CLOEXEC` keeps the slave out of unintended exec.
    let slave = unsafe { open(path.as_ptr(), O_RDWR | O_NOCTTY | O_CLOEXEC | O_NOFOLLOW) };
    if slave < 0 {
        // SAFETY: `master` is open.
        let _ = unsafe { close(master) };
        return -1;
    }
    // Recheck on this fd: grantpt used a different open; refuse a non-char swap.
    let mut st = crate::types::stat::default();
    // SAFETY: `slave` is open; `st` is writable.
    if unsafe { crate::sys::stat::fstat(slave, &raw mut st) } != 0
        || (st.st_mode & crate::sys::stat::S_IFMT) != crate::sys::stat::S_IFCHR
    {
        // SAFETY: `slave` was opened above.
        let _ = unsafe { close(slave) };
        // SAFETY: `master` was opened above.
        let _ = unsafe { close(master) };
        set_errno(EINVAL);
        return -1;
    }
    if !termp.is_null() {
        // SAFETY: caller-provided termios.
        let _ = unsafe { tcsetattr(slave, TCSANOW, termp) };
    } else {
        let mut t = termios::default();
        // SAFETY: local termios buffer.
        if unsafe { tcgetattr(slave, &raw mut t) } == 0 {
            // SAFETY: local termios buffer.
            unsafe { cfmakeraw(&raw mut t) };
            // SAFETY: local termios buffer.
            let _ = unsafe { tcsetattr(slave, TCSANOW, &raw const t) };
        }
    }
    if !winp.is_null() {
        // SAFETY: optional winsize from caller.
        let _ = unsafe { ioctl(slave, TIOCSWINSZ, winp.cast_mut()) };
    }
    if !name.is_null() {
        // Caller must provide at least `TTY_NAME_MAX` bytes (POSIX); never write more.
        const TTY_NAME_MAX: usize = 32;
        let mut i = 0usize;
        while i + 1 < TTY_NAME_MAX && i < path.len() && path[i] != 0 {
            // SAFETY: destination sized for TTY_NAME_MAX per openpty contract.
            unsafe {
                *name.add(i) = path[i];
            }
            i += 1;
        }
        // SAFETY: write terminator within TTY_NAME_MAX.
        unsafe {
            *name.add(i) = 0;
        }
    }
    // SAFETY: out-params are writable.
    unsafe {
        *amaster = master;
        *aslave = slave;
    }
    0
}

/// Makes the calling process a session leader controlling `fd` (`login_tty(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn login_tty(fd: c_int) -> c_int {
    if setsid() < 0 {
        // Already a session leader is OK for login_tty in some cases; continue.
    }
    // SAFETY: `TIOCSCTTY` takes a zero arg.
    if unsafe { ioctl(fd, TIOCSCTTY, null_mut::<c_int>()) } < 0 {
        return -1;
    }
    if dup2(fd, STDIN_FILENO) < 0 || dup2(fd, 1) < 0 || dup2(fd, 2) < 0 {
        return -1;
    }
    if fd > 2 {
        // SAFETY: `fd` is open and not a standard stream.
        let _ = unsafe { close(fd) };
    }
    0
}

/// Forks with a new controlling pseudo-terminal (`forkpty(3)`).
///
/// # Safety
///
/// `amaster` must be writable; optional `name`/`termp`/`winp` must be valid when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn forkpty(
    amaster: *mut c_int,
    name: *mut c_char,
    termp: *const termios,
    winp: *const winsize,
) -> pid_t {
    let mut master = -1;
    let mut slave = -1;
    // SAFETY: local out-params.
    if unsafe { openpty(&raw mut master, &raw mut slave, name, termp, winp) } != 0 {
        return -1;
    }
    let pid = fork();
    if pid < 0 {
        // SAFETY: master end open from `openpty`.
        let _ = unsafe { close(master) };
        // SAFETY: slave end open from `openpty`.
        let _ = unsafe { close(slave) };
        return -1;
    }
    if pid == 0 {
        // SAFETY: parent keeps master; child drops it.
        let _ = unsafe { close(master) };
        if login_tty(slave) != 0 {
            crate::unistd::_exit(127);
        }
        return 0;
    }
    // SAFETY: parent does not need the slave end.
    let _ = unsafe { close(slave) };
    if !amaster.is_null() {
        // SAFETY: caller out-param.
        unsafe {
            *amaster = master;
        }
    } else {
        // SAFETY: no out-param; drop master.
        let _ = unsafe { close(master) };
    }
    pid
}
