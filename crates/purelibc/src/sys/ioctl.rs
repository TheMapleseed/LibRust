//! Device control (`<sys/ioctl.h>`).

use core::ffi::{c_int, c_ulong, c_void};

use pure_syscall::{nr, syscall3};

/// Terminal attribute query (`TCGETS`).
pub const TCGETS: c_ulong = 0x5401;
/// Immediate terminal attribute set (`TCSETS`).
pub const TCSETS: c_ulong = 0x5402;
/// Terminal attribute set after draining output (`TCSETSW`).
pub const TCSETSW: c_ulong = 0x5403;
/// Terminal attribute set after draining output and flushing input (`TCSETSF`).
pub const TCSETSF: c_ulong = 0x5404;
/// Terminal break / drain control (`TCSBRK`).
pub const TCSBRK: c_ulong = 0x5409;
/// Terminal flow control (`TCXONC`).
pub const TCXONC: c_ulong = 0x540a;
/// Terminal queue flush (`TCFLSH`).
pub const TCFLSH: c_ulong = 0x540b;
/// Foreground process group query (`TIOCGPGRP`).
pub const TIOCGPGRP: c_ulong = 0x540f;
/// Foreground process group set (`TIOCSPGRP`).
pub const TIOCSPGRP: c_ulong = 0x5410;
/// Window size query (`TIOCGWINSZ`).
pub const TIOCGWINSZ: c_ulong = 0x5413;
/// Window size set (`TIOCSWINSZ`).
pub const TIOCSWINSZ: c_ulong = 0x5414;
/// Make this the controlling terminal (`TIOCSCTTY`).
pub const TIOCSCTTY: c_ulong = 0x540e;
/// Readable bytes query (`FIONREAD`).
pub const FIONREAD: c_ulong = 0x541b;
/// Non-blocking I/O mode toggle (`FIONBIO`).
pub const FIONBIO: c_ulong = 0x5421;
/// Controlling terminal session ID query (`TIOCGSID`).
pub const TIOCGSID: c_ulong = 0x5429;

/// Performs device-specific control operation `request` on `fd`.
///
/// # Safety
///
/// If `request` expects an argument, it must be supplied and valid for the operation.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ioctl(fd: c_int, request: c_ulong, mut ap: ...) -> c_int {
    // SAFETY: Linux ioctls take at most one word/pointer argument; requests that take
    // no argument ignore arg3 in the kernel.
    let arg = unsafe { ap.next_arg::<*mut c_void>() };
    // SAFETY: kernel validates `fd`, `request`, and `arg`.
    let raw = unsafe { syscall3(nr::IOCTL, fd as usize, request as usize, arg as usize) };
    crate::ret_c_int(raw)
}
