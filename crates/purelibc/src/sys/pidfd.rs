//! Process file descriptors (`<sys/pidfd.h>`).

use core::ffi::{c_int, c_uint};

use pure_syscall::{decode, nr, syscall1, syscall2, syscall3, syscall4};
use purelibc_core::fcntl::FdFilename;
use purelibc_core::pidfd::{FdinfoPid, parse_fdinfo_line};
use purelibc_core::procutils::{ReadResult, read_lines};

use crate::errno::{EBADF, EINTR, EINVAL, ENOTTY, EREMOTE, ESRCH, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_RDONLY};
use crate::types::{pid_t, siginfo_t};

/// Request the PID of the process (`PIDFD_INFO_PID`).
pub const PIDFD_INFO_PID: u64 = 1 << 0;

/// Kernel `struct pidfd_info` (`PIDFD_INFO_SIZE_VER3`, 88 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pidfd_info {
    /// Requested / returned `PIDFD_INFO_*` fields.
    pub mask: u64,
    /// Cgroup ID.
    pub cgroupid: u64,
    /// PID in the caller's PID namespace.
    pub pid: u32,
    /// Thread group ID.
    pub tgid: u32,
    /// Parent PID.
    pub ppid: u32,
    /// Real user ID.
    pub ruid: u32,
    /// Real group ID.
    pub rgid: u32,
    /// Effective user ID.
    pub euid: u32,
    /// Effective group ID.
    pub egid: u32,
    /// Saved user ID.
    pub suid: u32,
    /// Saved group ID.
    pub sgid: u32,
    /// Filesystem user ID.
    pub fsuid: u32,
    /// Filesystem group ID.
    pub fsgid: u32,
    /// Exit status (`PIDFD_INFO_EXIT`).
    pub exit_code: i32,
    /// `PIDFD_COREDUMP*` bits.
    pub coredump_mask: u32,
    /// Signal that caused the core dump.
    pub coredump_signal: u32,
    /// Core dump code.
    pub coredump_code: u32,
    /// Reserved padding.
    pub coredump_pad: u32,
    /// `PIDFD_INFO_*` bits the kernel supports.
    pub supported_mask: u64,
}

const _: () = assert!(core::mem::size_of::<pidfd_info>() == 88);

/// `PIDFD_GET_INFO`: `_IOWR(PIDFS_IOCTL_MAGIC, 11, struct pidfd_info)`.
const PIDFD_GET_INFO: usize =
    (3 << 30) | (core::mem::size_of::<pidfd_info>() << 16) | (0xFF << 8) | 11;

/// Bytes per fdinfo line, as in glibc (`FDINFO_MAX_LINE_LEN`).
const FDINFO_MAX_LINE_LEN: usize = 256;

/// Opens a file descriptor referring to process `pid` (`pidfd_open(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pidfd_open(pid: pid_t, flags: c_uint) -> c_int {
    // SAFETY: `pidfd_open` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::PIDFD_OPEN, pid as usize, flags as usize) })
}

/// Duplicates descriptor `targetfd` of the process behind `pidfd` (`pidfd_getfd(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pidfd_getfd(pidfd: c_int, targetfd: c_int, flags: c_uint) -> c_int {
    // SAFETY: `pidfd_getfd` takes no pointer arguments.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::PIDFD_GETFD,
            pidfd as usize,
            targetfd as usize,
            flags as usize,
        )
    })
}

/// Sends `sig` to the process behind `pidfd` (`pidfd_send_signal(2)`).
///
/// # Safety
///
/// `info` must be null or point to a readable `siginfo_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pidfd_send_signal(
    pidfd: c_int,
    sig: c_int,
    info: *mut siginfo_t,
    flags: c_uint,
) -> c_int {
    // SAFETY: the kernel validates the optional `info` pointer.
    crate::ret_c_int(unsafe {
        syscall4(
            nr::PIDFD_SEND_SIGNAL,
            pidfd as usize,
            sig as usize,
            info as usize,
            flags as usize,
        )
    })
}

fn fail(err: c_int) -> pid_t {
    set_errno(err);
    -1
}

/// Scans `/proc/self/fdinfo/<fd>` for the `Pid:` field (kernels before 6.13).
fn getpid_fdinfo(fd: c_int) -> pid_t {
    let name = FdFilename::info(fd as u32);
    let open = loop {
        // SAFETY: `name` is a NUL-terminated path; no other pointers are passed.
        let raw = unsafe {
            syscall3(
                nr::OPENAT,
                AT_FDCWD as usize,
                name.as_c_str().as_ptr() as usize,
                (O_RDONLY | O_CLOEXEC) as usize,
            )
        };
        match decode(raw) {
            Err(e) if e.0 == EINTR => continue,
            other => break other,
        }
    };
    let Ok(info_fd) = open else {
        return fail(EBADF);
    };
    let mut buffer = [0u8; FDINFO_MAX_LINE_LEN];
    let mut fdinfo = FdinfoPid {
        found: false,
        pid: -1,
    };
    let result = read_lines(
        &mut buffer,
        |dst| loop {
            // SAFETY: `dst` is a writable slice of `dst.len()` bytes.
            let raw = unsafe { syscall3(nr::READ, info_fd, dst.as_mut_ptr() as usize, dst.len()) };
            match decode(raw) {
                Ok(n) => return Ok(n),
                Err(e) if e.0 == EINTR => continue,
                Err(e) => return Err(e),
            }
        },
        |line| parse_fdinfo_line(line, &mut fdinfo),
    );
    // SAFETY: `info_fd` was opened above and is closed exactly once.
    let _ = unsafe { syscall1(nr::CLOSE, info_fd) };
    if result == ReadResult::Error || !fdinfo.found {
        return fail(EBADF);
    }
    match fdinfo.pid {
        0 => fail(EREMOTE),
        pid if pid < 0 => fail(ESRCH),
        pid => pid,
    }
}

/// Returns the PID of the process behind pidfd `fd` (`pidfd_getpid(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pidfd_getpid(fd: c_int) -> pid_t {
    if fd < 0 {
        return fail(EBADF);
    }
    let mut info = pidfd_info {
        mask: PIDFD_INFO_PID,
        ..pidfd_info::default()
    };
    // SAFETY: `info` is a writable `struct pidfd_info` matching the encoded size.
    let raw = unsafe {
        syscall3(
            nr::IOCTL,
            fd as usize,
            PIDFD_GET_INFO,
            (&raw mut info) as usize,
        )
    };
    match decode(raw) {
        Ok(_) => info.pid as pid_t,
        Err(e) if e.0 == ENOTTY || e.0 == EINVAL => getpid_fdinfo(fd),
        Err(e) => fail(e.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pidfd_getpid_resolves_self() {
        let me = crate::unistd::getpid();
        let fd = pidfd_open(me, 0);
        assert!(fd >= 0, "pidfd_open failed: {}", crate::errno::get_errno());
        assert_eq!(pidfd_getpid(fd), me);
        assert_eq!(getpid_fdinfo(fd), me);
        // SAFETY: `fd` was opened above.
        let _ = unsafe { syscall1(nr::CLOSE, fd as usize) };
        assert_eq!(pidfd_getpid(-1), -1);
        assert_eq!(crate::errno::get_errno(), EBADF);
    }
}
