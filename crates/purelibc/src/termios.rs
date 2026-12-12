//! POSIX terminal I/O control (`<termios.h>`).

use core::ffi::{c_int, c_ulong};

use pure_syscall::{nr, syscall3};
pub use purelibc_core::io_events::{
    B0, B50, B75, B110, B134, B150, B200, B300, B600, B1200, B1800, B2400, B4800, B9600, B19200,
    B38400, B57600, B115200, B230400, B460800, B500000, B576000, B921600, B1000000, B1152000,
    B1500000, B2000000, B2500000, B3000000, B3500000, B4000000, BRKINT, CBAUD, CBAUDEX, CLOCAL,
    CREAD, CRTSCTS, CS5, CS6, CS7, CS8, CSIZE, CSTOPB, ECHO, ECHOCTL, ECHOE, ECHOK, ECHOKE, ECHONL,
    ECHOPRT, FLUSHO, HUPCL, ICANON, ICRNL, IEXTEN, IGNBRK, IGNCR, IGNPAR, IMAXBEL, INLCR, INPCK,
    ISIG, ISTRIP, IUCLC, IUTF8, IXANY, IXOFF, IXON, NCCS, NOFLSH, OCRNL, OFDEL, OFILL, OLCUC,
    ONLCR, ONLRET, ONOCR, OPOST, PARENB, PARMRK, PARODD, PENDIN, TCIFLUSH, TCIOFF, TCIOFLUSH,
    TCION, TCOFLUSH, TCOOFF, TCOON, TCSADRAIN, TCSAFLUSH, TCSANOW, TOSTOP, VDISCARD, VEOF, VEOL,
    VEOL2, VERASE, VINTR, VKILL, VLNEXT, VMIN, VQUIT, VREPRINT, VSTART, VSTOP, VSUSP, VSWTC, VTIME,
    VWERASE, XCASE, cc_t, speed_t, tcflag_t, termios, winsize,
};
use purelibc_core::io_events::{
    cfgetispeed_safe, cfgetospeed_safe, cfmakeraw_safe, cfsetispeed_safe, cfsetospeed_safe,
};

use crate::errno::{EFAULT, EINVAL, set_errno};
use crate::sys::ioctl::{TCFLSH, TCGETS, TCSBRK, TCSETS, TCSETSF, TCSETSW, TCXONC, TIOCGSID};
use crate::types::pid_t;

/// Retrieves terminal parameters for `fd` (`tcgetattr(3)`).
///
/// # Safety
///
/// `termios_p` must be valid for writes of one `termios`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn tcgetattr(fd: c_int, termios_p: *mut termios) -> c_int {
    if termios_p.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: `TCGETS` writes one `struct termios` to `termios_p`.
    let raw = unsafe { syscall3(nr::IOCTL, fd as usize, TCGETS as usize, termios_p as usize) };
    crate::ret_c_int(raw)
}

/// Applies terminal parameters `termios_p` to `fd` (`tcsetattr(3)`).
///
/// # Safety
///
/// `termios_p` must point to a valid initialized `termios`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn tcsetattr(
    fd: c_int,
    optional_actions: c_int,
    termios_p: *const termios,
) -> c_int {
    if termios_p.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    let req: c_ulong = match optional_actions {
        TCSANOW => TCSETS,
        TCSADRAIN => TCSETSW,
        TCSAFLUSH => TCSETSF,
        _ => {
            set_errno(EINVAL);
            return -1;
        }
    };
    // SAFETY: `req` reads one `struct termios` from `termios_p`.
    let raw = unsafe { syscall3(nr::IOCTL, fd as usize, req as usize, termios_p as usize) };
    crate::ret_c_int(raw)
}

/// Transmits a break condition on `fd` (`tcsendbreak(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tcsendbreak(fd: c_int, _duration: c_int) -> c_int {
    // SAFETY: `TCSBRK` with arg `0` sends a standard break.
    crate::ret_c_int(unsafe { syscall3(nr::IOCTL, fd as usize, TCSBRK as usize, 0) })
}

/// Waits until all written output on `fd` has been transmitted (`tcdrain(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tcdrain(fd: c_int) -> c_int {
    // SAFETY: `TCSBRK` with arg `1` drains output without sending break.
    crate::ret_c_int(unsafe { syscall3(nr::IOCTL, fd as usize, TCSBRK as usize, 1) })
}

/// Discards buffered input/output data on `fd` (`tcflush(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tcflush(fd: c_int, queue_selector: c_int) -> c_int {
    // SAFETY: `TCFLSH` takes integer queue selector directly.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::IOCTL,
            fd as usize,
            TCFLSH as usize,
            queue_selector as usize,
        )
    })
}

/// Controls input/output flow on `fd` (`tcflow(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tcflow(fd: c_int, action: c_int) -> c_int {
    // SAFETY: `TCXONC` takes integer action directly.
    crate::ret_c_int(unsafe { syscall3(nr::IOCTL, fd as usize, TCXONC as usize, action as usize) })
}

/// Returns the session ID of the controlling terminal `fd` (`tcgetsid(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tcgetsid(fd: c_int) -> pid_t {
    let mut sid: pid_t = 0;
    // SAFETY: `TIOCGSID` writes one `pid_t` into `sid`.
    let raw = unsafe {
        syscall3(
            nr::IOCTL,
            fd as usize,
            TIOCGSID as usize,
            (&raw mut sid) as usize,
        )
    };
    if crate::ret_c_int(raw) < 0 { -1 } else { sid }
}

/// Extracts output baud rate from `termios_p`.
///
/// # Safety
///
/// `termios_p` must point to a valid `termios`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cfgetospeed(termios_p: *const termios) -> speed_t {
    if termios_p.is_null() {
        return B0;
    }
    // SAFETY: `termios_p` is non-null and readable.
    cfgetospeed_safe(unsafe { &*termios_p })
}

/// Extracts input baud rate from `termios_p`.
///
/// # Safety
///
/// `termios_p` must point to a valid `termios`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cfgetispeed(termios_p: *const termios) -> speed_t {
    if termios_p.is_null() {
        return B0;
    }
    // SAFETY: `termios_p` is non-null and readable.
    cfgetispeed_safe(unsafe { &*termios_p })
}

/// Stores output baud rate `speed` into `termios_p`.
///
/// # Safety
///
/// `termios_p` must point to a writable `termios`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cfsetospeed(termios_p: *mut termios, speed: speed_t) -> c_int {
    if termios_p.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `termios_p` is non-null and writable.
    match cfsetospeed_safe(unsafe { &mut *termios_p }, speed) {
        Ok(()) => 0,
        Err(e) => {
            set_errno(e);
            -1
        }
    }
}

/// Stores input baud rate `speed` into `termios_p`.
///
/// # Safety
///
/// `termios_p` must point to a writable `termios`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cfsetispeed(termios_p: *mut termios, speed: speed_t) -> c_int {
    if termios_p.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `termios_p` is non-null and writable.
    match cfsetispeed_safe(unsafe { &mut *termios_p }, speed) {
        Ok(()) => 0,
        Err(e) => {
            set_errno(e);
            -1
        }
    }
}

/// Sets both input and output baud rates in `termios_p`.
///
/// # Safety
///
/// `termios_p` must point to a writable `termios`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cfsetspeed(termios_p: *mut termios, speed: speed_t) -> c_int {
    // SAFETY: forwarded to `cfsetospeed` and `cfsetispeed`.
    unsafe {
        if cfsetospeed(termios_p, speed) != 0 {
            return -1;
        }
        cfsetispeed(termios_p, speed)
    }
}

/// Configures `termios_p` for raw non-canonical mode (`cfmakeraw(3)`).
///
/// # Safety
///
/// `termios_p` must point to a writable `termios`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cfmakeraw(termios_p: *mut termios) {
    if !termios_p.is_null() {
        // SAFETY: `termios_p` is non-null and writable.
        cfmakeraw_safe(unsafe { &mut *termios_p });
    }
}

c_function_alias! {
    "cfgetibaud" => cfgetispeed,
    "cfgetobaud" => cfgetospeed,
    "cfsetibaud" => cfsetispeed,
    "cfsetobaud" => cfsetospeed,
    "cfsetbaud" => cfsetspeed,
    // GLIBC_2.0 compat names referenced by in-tree termios tests.
    "__old_tcgetattr" => tcgetattr,
    "__old_tcsetattr" => tcsetattr,
    "__old_cfgetispeed" => cfgetispeed,
    "__old_cfgetospeed" => cfgetospeed,
    "__old_cfsetispeed" => cfsetispeed,
    "__old_cfsetospeed" => cfsetospeed,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errno::ENOTTY;
    use crate::unistd::{close, pipe};

    #[test]
    fn tcgetattr_rejects_pipe_with_enotty() {
        let _serial = crate::errno_test_guard();
        let mut fds = [0 as c_int; 2];
        // SAFETY: `fds` holds 2 integers.
        assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
        let mut t = termios::default();
        // SAFETY: `t` is writable.
        assert_eq!(unsafe { tcgetattr(fds[0], &mut t) }, -1);
        assert_eq!(crate::errno::get_errno(), ENOTTY);
        // SAFETY: descriptors were opened above.
        unsafe {
            assert_eq!(close(fds[0]), 0);
            assert_eq!(close(fds[1]), 0);
        }
    }
}
