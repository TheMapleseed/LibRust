//! System V STREAMS (`<stropts.h>`), kept for binaries linked against old
//! glibc releases. Linux has no STREAMS implementation, so, exactly as glibc's
//! compatibility symbols do, every operation fails with `ENOSYS` and
//! `isastream` reports that no descriptor is a stream.

use core::ffi::{c_char, c_int};

use pure_syscall::{nr, syscall2};

use crate::errno::{ENOSYS, set_errno};
use crate::fcntl::F_GETFD;

/// STREAMS message buffer (`struct strbuf`).
#[repr(C)]
#[derive(Debug)]
pub struct strbuf {
    /// Buffer capacity.
    pub maxlen: c_int,
    /// Bytes of data in the buffer.
    pub len: c_int,
    /// Data.
    pub buf: *mut c_char,
}

fn enosys() -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Attaches a STREAMS descriptor to a path (`fattach(3)`); always `ENOSYS`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fattach(_fildes: c_int, _path: *const c_char) -> c_int {
    enosys()
}

/// Detaches a STREAMS descriptor from a path (`fdetach(3)`); always `ENOSYS`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fdetach(_path: *const c_char) -> c_int {
    enosys()
}

/// Receives a STREAMS message (`getmsg(3)`); always `ENOSYS`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getmsg(
    _fildes: c_int,
    _ctlptr: *mut strbuf,
    _dataptr: *mut strbuf,
    _flagsp: *mut c_int,
) -> c_int {
    enosys()
}

/// Receives a STREAMS message with priority band (`getpmsg(3)`); always `ENOSYS`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpmsg(
    _fildes: c_int,
    _ctlptr: *mut strbuf,
    _dataptr: *mut strbuf,
    _bandp: *mut c_int,
    _flagsp: *mut c_int,
) -> c_int {
    enosys()
}

/// Sends a STREAMS message (`putmsg(3)`); always `ENOSYS`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn putmsg(
    _fildes: c_int,
    _ctlptr: *const strbuf,
    _dataptr: *const strbuf,
    _flags: c_int,
) -> c_int {
    enosys()
}

/// Sends a STREAMS message with priority band (`putpmsg(3)`); always `ENOSYS`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn putpmsg(
    _fildes: c_int,
    _ctlptr: *const strbuf,
    _dataptr: *const strbuf,
    _band: c_int,
    _flags: c_int,
) -> c_int {
    enosys()
}

/// Reports whether `fildes` is a STREAMS descriptor (`isastream(3)`): `0`
/// for any open descriptor, `-1` with `errno` set for an invalid one.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isastream(fildes: c_int) -> c_int {
    // SAFETY: `F_GETFD` takes no pointer argument.
    let raw = unsafe { syscall2(nr::FCNTL, fildes as usize, F_GETFD as usize) };
    if crate::ret_c_int(raw) < 0 { -1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isastream_validates_descriptors() {
        assert_eq!(isastream(2), 0);
        assert_eq!(isastream(-1), -1);
        assert_eq!(crate::errno::get_errno(), crate::errno::EBADF);
        assert_eq!(fattach(0, core::ptr::null()), -1);
        assert_eq!(crate::errno::get_errno(), ENOSYS);
    }
}
