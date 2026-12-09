//! Safe (`#![forbid(unsafe_code)]`) ABI definitions and helpers for I/O event
//! multiplexing, filesystem statistics, advisory locks, splice/memfd, terminal I/O,
//! process control (`prctl`), and `posix_spawn`.

#![allow(non_camel_case_types)]

use core::ffi::{c_int, c_long, c_short, c_uint, c_ulong, c_void};

use crate::errno::EINVAL;
use crate::pthread::sched_param;
use crate::types::{pid_t, sigset_t};

// ---------------------------------------------------------------------------
// <poll.h>
// ---------------------------------------------------------------------------

/// Number of descriptors (`nfds_t`).
pub type nfds_t = c_ulong;

/// There is data to read (`POLLIN`).
pub const POLLIN: c_short = 0x001;
/// There is urgent data to read (`POLLPRI`).
pub const POLLPRI: c_short = 0x002;
/// Writing now will not block (`POLLOUT`).
pub const POLLOUT: c_short = 0x004;
/// Error condition (`POLLERR`, revents only).
pub const POLLERR: c_short = 0x008;
/// Hung up (`POLLHUP`, revents only).
pub const POLLHUP: c_short = 0x010;
/// Invalid request: fd not open (`POLLNVAL`, revents only).
pub const POLLNVAL: c_short = 0x020;
/// Normal data may be read (`POLLRDNORM`).
pub const POLLRDNORM: c_short = 0x040;
/// Priority data may be read (`POLLRDBAND`).
pub const POLLRDBAND: c_short = 0x080;
/// Normal data may be written (`POLLWRNORM`).
pub const POLLWRNORM: c_short = 0x100;
/// Priority data may be written (`POLLWRBAND`).
pub const POLLWRBAND: c_short = 0x200;
/// Unused Linux message bit (`POLLMSG`).
pub const POLLMSG: c_short = 0x400;
/// Stream socket peer closed connection or shut down writing (`POLLRDHUP`).
pub const POLLRDHUP: c_short = 0x2000;

/// Descriptor polling specification (`struct pollfd`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct pollfd {
    /// File descriptor.
    pub fd: c_int,
    /// Requested events bitmask.
    pub events: c_short,
    /// Returned events bitmask.
    pub revents: c_short,
}

// ---------------------------------------------------------------------------
// <sys/select.h>
// ---------------------------------------------------------------------------

/// Maximum number of descriptors tracked by `fd_set` (`FD_SETSIZE`).
pub const FD_SETSIZE: usize = 1024;

const NFDBITS: usize = 8 * core::mem::size_of::<c_ulong>();

/// Bitset of file descriptors for `select`/`pselect` (`fd_set`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct fd_set {
    /// Raw bitmask words (1024 bits total = 16 `c_ulong`s on 64-bit Linux).
    pub fds_bits: [c_ulong; FD_SETSIZE / NFDBITS],
}

impl Default for fd_set {
    fn default() -> Self {
        Self {
            fds_bits: [0; FD_SETSIZE / NFDBITS],
        }
    }
}

/// Clears every descriptor bit in `set`.
pub fn fd_zero(set: &mut fd_set) {
    set.fds_bits.fill(0);
}

/// Marks `fd` in `set` if `0 <= fd < FD_SETSIZE`.
pub fn fd_set_bit(fd: c_int, set: &mut fd_set) {
    if let Ok(idx) = usize::try_from(fd)
        && idx < FD_SETSIZE
    {
        set.fds_bits[idx / NFDBITS] |= 1 << (idx % NFDBITS);
    }
}

/// Clears `fd` in `set` if `0 <= fd < FD_SETSIZE`.
pub fn fd_clr_bit(fd: c_int, set: &mut fd_set) {
    if let Ok(idx) = usize::try_from(fd)
        && idx < FD_SETSIZE
    {
        set.fds_bits[idx / NFDBITS] &= !(1 << (idx % NFDBITS));
    }
}

/// Returns `true` if `fd` is in `0..FD_SETSIZE` and set in `set`.
#[must_use]
pub fn fd_isset_bit(fd: c_int, set: &fd_set) -> bool {
    if let Ok(idx) = usize::try_from(fd)
        && idx < FD_SETSIZE
    {
        (set.fds_bits[idx / NFDBITS] & (1 << (idx % NFDBITS))) != 0
    } else {
        false
    }
}

// ---------------------------------------------------------------------------
// <sys/epoll.h>
// ---------------------------------------------------------------------------

/// Set close-on-exec flag on new epoll fd (`EPOLL_CLOEXEC`).
pub const EPOLL_CLOEXEC: c_int = 0x80000;
/// Register target fd (`EPOLL_CTL_ADD`).
pub const EPOLL_CTL_ADD: c_int = 1;
/// Remove target fd (`EPOLL_CTL_DEL`).
pub const EPOLL_CTL_DEL: c_int = 2;
/// Change event mask for target fd (`EPOLL_CTL_MOD`).
pub const EPOLL_CTL_MOD: c_int = 3;

/// Available for read (`EPOLLIN`).
pub const EPOLLIN: c_int = 0x001;
/// Urgent data for read (`EPOLLPRI`).
pub const EPOLLPRI: c_int = 0x002;
/// Available for write (`EPOLLOUT`).
pub const EPOLLOUT: c_int = 0x004;
/// Error condition (`EPOLLERR`).
pub const EPOLLERR: c_int = 0x008;
/// Hang up (`EPOLLHUP`).
pub const EPOLLHUP: c_int = 0x010;
/// Normal data readable (`EPOLLRDNORM`).
pub const EPOLLRDNORM: c_int = 0x040;
/// Priority data readable (`EPOLLRDBAND`).
pub const EPOLLRDBAND: c_int = 0x080;
/// Normal data writable (`EPOLLWRNORM`).
pub const EPOLLWRNORM: c_int = 0x100;
/// Priority data writable (`EPOLLWRBAND`).
pub const EPOLLWRBAND: c_int = 0x200;
/// Message (`EPOLLMSG`).
pub const EPOLLMSG: c_int = 0x400;
/// Stream peer closed / shutdown write (`EPOLLRDHUP`).
pub const EPOLLRDHUP: c_int = 0x2000;
/// Exclusive wakeup mode (`EPOLLEXCLUSIVE`).
pub const EPOLLEXCLUSIVE: c_int = 0x1000_0000;
/// Prevent suspend while event pending (`EPOLLWAKEUP`).
pub const EPOLLWAKEUP: c_int = 0x2000_0000;
/// Disable after one event (`EPOLLONESHOT`).
pub const EPOLLONESHOT: c_int = 0x4000_0000;
/// Edge-triggered notification (`EPOLLET`).
pub const EPOLLET: c_int = -0x8000_0000_i32;

/// Epoll event record (`struct epoll_event`).
///
/// Matches Linux ABI (`__attribute__((__packed__))` on `x86_64` = 12 bytes; natural
/// alignment on `aarch64` = 16 bytes).
#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct epoll_event {
    /// Event bitmask (`EPOLLIN`, `EPOLLOUT`, ...).
    pub events: u32,
    /// User data payload (`epoll_data_t`).
    pub u64: u64,
}

/// Epoll event record (`struct epoll_event`).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct epoll_event {
    /// Event bitmask (`EPOLLIN`, `EPOLLOUT`, ...).
    pub events: u32,
    /// User data payload (`epoll_data_t`).
    pub u64: u64,
}

/// Union type corresponding to C `epoll_data_t`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union epoll_data_t {
    /// User pointer.
    pub ptr: *mut c_void,
    /// Associated file descriptor.
    pub fd: c_int,
    /// Unsigned 32-bit value.
    pub u32: u32,
    /// Unsigned 64-bit value.
    pub u64: u64,
}

// ---------------------------------------------------------------------------
// <sys/eventfd.h>, <sys/timerfd.h>, <sys/signalfd.h>, <sys/inotify.h>
// ---------------------------------------------------------------------------

/// Counter value type for `eventfd_read` / `eventfd_write` (`eventfd_t`).
pub type eventfd_t = u64;

/// Semaphore-like decrement-by-1 reads (`EFD_SEMAPHORE`).
pub const EFD_SEMAPHORE: c_int = 0x1;
/// Set close-on-exec (`EFD_CLOEXEC`).
pub const EFD_CLOEXEC: c_int = 0x80000;
/// Set non-blocking (`EFD_NONBLOCK`).
pub const EFD_NONBLOCK: c_int = 0x800;

/// Set close-on-exec (`TFD_CLOEXEC`).
pub const TFD_CLOEXEC: c_int = 0x80000;
/// Set non-blocking (`TFD_NONBLOCK`).
pub const TFD_NONBLOCK: c_int = 0x800;
/// Interpret timer value as absolute (`TFD_TIMER_ABSTIME`).
pub const TFD_TIMER_ABSTIME: c_int = 1;
/// Cancel timer on discontinuous clock jump (`TFD_TIMER_CANCEL_ON_SET`).
pub const TFD_TIMER_CANCEL_ON_SET: c_int = 2;

/// Set close-on-exec (`SFD_CLOEXEC`).
pub const SFD_CLOEXEC: c_int = 0x80000;
/// Set non-blocking (`SFD_NONBLOCK`).
pub const SFD_NONBLOCK: c_int = 0x800;

/// Signal payload returned when reading a `signalfd` (`struct signalfd_siginfo`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct signalfd_siginfo {
    /// Signal number.
    pub ssi_signo: u32,
    /// Error number.
    pub ssi_errno: i32,
    /// Signal code.
    pub ssi_code: i32,
    /// Sender PID.
    pub ssi_pid: u32,
    /// Sender real UID.
    pub ssi_uid: u32,
    /// File descriptor (`SIGIO`).
    pub ssi_fd: i32,
    /// Kernel timer ID.
    pub ssi_tid: u32,
    /// Band event (`SIGIO`).
    pub ssi_band: u32,
    /// POSIX timer overrun count.
    pub ssi_overrun: u32,
    /// Trap number.
    pub ssi_trapno: u32,
    /// Exit status or signal (`SIGCHLD`).
    pub ssi_status: i32,
    /// Integer from `sigqueue`.
    pub ssi_int: i32,
    /// Pointer from `sigqueue`.
    pub ssi_ptr: u64,
    /// User CPU time consumed.
    pub ssi_utime: u64,
    /// System CPU time consumed.
    pub ssi_stime: u64,
    /// Faulting address.
    pub ssi_addr: u64,
    /// Least significant bit of faulting address.
    pub ssi_addr_lsb: u16,
    __pad2: u16,
    /// System call number (`SIGSYS`).
    pub ssi_syscall: i32,
    /// Address of faulting instruction (`SIGSYS`).
    pub ssi_call_addr: u64,
    /// Architecture (`SIGSYS`).
    pub ssi_arch: u32,
    __pad: [u8; 28],
}

/// Set close-on-exec (`IN_CLOEXEC`).
pub const IN_CLOEXEC: c_int = 0x80000;
/// Set non-blocking (`IN_NONBLOCK`).
pub const IN_NONBLOCK: c_int = 0x800;

/// File was accessed (`IN_ACCESS`).
pub const IN_ACCESS: u32 = 0x0000_0001;
/// File was modified (`IN_MODIFY`).
pub const IN_MODIFY: u32 = 0x0000_0002;
/// Metadata changed (`IN_ATTRIB`).
pub const IN_ATTRIB: u32 = 0x0000_0004;
/// Writable file closed (`IN_CLOSE_WRITE`).
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
/// Unwritable file closed (`IN_CLOSE_NOWRITE`).
pub const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
/// File closed (`IN_CLOSE`).
pub const IN_CLOSE: u32 = IN_CLOSE_WRITE | IN_CLOSE_NOWRITE;
/// File opened (`IN_OPEN`).
pub const IN_OPEN: u32 = 0x0000_0020;
/// File moved from X (`IN_MOVED_FROM`).
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
/// File moved to Y (`IN_MOVED_TO`).
pub const IN_MOVED_TO: u32 = 0x0000_0080;
/// File moved (`IN_MOVE`).
pub const IN_MOVE: u32 = IN_MOVED_FROM | IN_MOVED_TO;
/// Subfile created (`IN_CREATE`).
pub const IN_CREATE: u32 = 0x0000_0100;
/// Subfile deleted (`IN_DELETE`).
pub const IN_DELETE: u32 = 0x0000_0200;
/// Self deleted (`IN_DELETE_SELF`).
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
/// Self moved (`IN_MOVE_SELF`).
pub const IN_MOVE_SELF: u32 = 0x0000_0800;
/// Backing fs unmounted (`IN_UNMOUNT`).
pub const IN_UNMOUNT: u32 = 0x0000_2000;
/// Event queue overflowed (`IN_Q_OVERFLOW`).
pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
/// Watch removed (`IN_IGNORED`).
pub const IN_IGNORED: u32 = 0x0000_8000;
/// Watch only if directory (`IN_ONLYDIR`).
pub const IN_ONLYDIR: u32 = 0x0100_0000;
/// Do not follow symlinks (`IN_DONT_FOLLOW`).
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
/// Exclude unlinked children (`IN_EXCL_UNLINK`).
pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
/// Fail if watch already exists (`IN_MASK_CREATE`).
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
/// Add to existing watch mask (`IN_MASK_ADD`).
pub const IN_MASK_ADD: u32 = 0x2000_0000;
/// Subject is a directory (`IN_ISDIR`).
pub const IN_ISDIR: u32 = 0x4000_0000;
/// Watch only once (`IN_ONESHOT`).
pub const IN_ONESHOT: u32 = 0x8000_0000;
/// All standard watchable events (`IN_ALL_EVENTS`).
pub const IN_ALL_EVENTS: u32 = IN_ACCESS
    | IN_MODIFY
    | IN_ATTRIB
    | IN_CLOSE
    | IN_OPEN
    | IN_MOVE
    | IN_CREATE
    | IN_DELETE
    | IN_DELETE_SELF
    | IN_MOVE_SELF;

/// Inotify event header (`struct inotify_event`, followed in stream by `len` name bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct inotify_event {
    /// Watch descriptor.
    pub wd: c_int,
    /// Mask of events.
    pub mask: u32,
    /// Rename pairing cookie.
    pub cookie: u32,
    /// Optional filename length (including trailing NUL padding).
    pub len: u32,
}

// ---------------------------------------------------------------------------
// <sys/file.h>, <sys/statfs.h>, <sys/statvfs.h>, memfd / splice
// ---------------------------------------------------------------------------

/// Shared advisory lock (`LOCK_SH`).
pub const LOCK_SH: c_int = 1;
/// Exclusive advisory lock (`LOCK_EX`).
pub const LOCK_EX: c_int = 2;
/// Non-blocking lock flag (`LOCK_NB`).
pub const LOCK_NB: c_int = 4;
/// Unlock advisory lock (`LOCK_UN`).
pub const LOCK_UN: c_int = 8;

/// Set close-on-exec (`MFD_CLOEXEC`).
pub const MFD_CLOEXEC: c_uint = 0x0001;
/// Allow file sealing operations (`MFD_ALLOW_SEALING`).
pub const MFD_ALLOW_SEALING: c_uint = 0x0002;
/// Back mapping with hugetlbfs (`MFD_HUGETLB`).
pub const MFD_HUGETLB: c_uint = 0x0004;

/// Hint to move pages rather than copy (`SPLICE_F_MOVE`).
pub const SPLICE_F_MOVE: c_uint = 1;
/// Do not block on I/O (`SPLICE_F_NONBLOCK`).
pub const SPLICE_F_NONBLOCK: c_uint = 2;
/// More data will follow (`SPLICE_F_MORE`).
pub const SPLICE_F_MORE: c_uint = 4;
/// Gift pages (`SPLICE_F_GIFT`).
pub const SPLICE_F_GIFT: c_uint = 8;

/// Filesystem ID (`fsid_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct fsid_t {
    /// Opaque 64-bit filesystem identifier pair.
    pub __val: [c_int; 2],
}

/// Linux filesystem statistics (`struct statfs`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct statfs {
    /// Filesystem type magic number.
    pub f_type: c_long,
    /// Optimal transfer block size.
    pub f_bsize: c_long,
    /// Total data blocks in filesystem.
    pub f_blocks: u64,
    /// Free blocks in filesystem.
    pub f_bfree: u64,
    /// Free blocks available to unprivileged user.
    pub f_bavail: u64,
    /// Total file nodes in filesystem.
    pub f_files: u64,
    /// Free file nodes in filesystem.
    pub f_ffree: u64,
    /// Filesystem ID.
    pub f_fsid: fsid_t,
    /// Maximum length of filenames.
    pub f_namelen: c_long,
    /// Fragment size.
    pub f_frsize: c_long,
    /// Mount flags.
    pub f_flags: c_long,
    /// Spare bytes reserved by Linux.
    pub f_spare: [c_long; 4],
}

/// POSIX filesystem statistics (`struct statvfs`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct statvfs {
    /// Filesystem block size.
    pub f_bsize: c_ulong,
    /// Fundamental filesystem block size.
    pub f_frsize: c_ulong,
    /// Total blocks in units of `f_frsize`.
    pub f_blocks: u64,
    /// Free blocks.
    pub f_bfree: u64,
    /// Free blocks available to unprivileged user.
    pub f_bavail: u64,
    /// Total file nodes.
    pub f_files: u64,
    /// Free file nodes.
    pub f_ffree: u64,
    /// Free file nodes available to unprivileged user.
    pub f_favail: u64,
    /// Filesystem ID.
    pub f_fsid: c_ulong,
    /// Mount flags (`ST_*`).
    pub f_flag: c_ulong,
    /// Maximum filename length.
    pub f_namemax: c_ulong,
    /// Reserved padding.
    pub __f_spare: [c_int; 6],
}

/// Read-only filesystem (`ST_RDONLY`).
pub const ST_RDONLY: c_ulong = 1;
/// Setuid/setgid bits ignored (`ST_NOSUID`).
pub const ST_NOSUID: c_ulong = 2;
/// Device special files disallowed (`ST_NODEV`).
pub const ST_NODEV: c_ulong = 4;
/// Program execution disallowed (`ST_NOEXEC`).
pub const ST_NOEXEC: c_ulong = 8;
/// Synchronous writes (`ST_SYNCHRONOUS`).
pub const ST_SYNCHRONOUS: c_ulong = 16;
/// Mandatory locking allowed (`ST_MANDLOCK`).
pub const ST_MANDLOCK: c_ulong = 64;
/// Do not update access times (`ST_NOATIME`).
pub const ST_NOATIME: c_ulong = 1024;
/// Do not update directory access times (`ST_NODIRATIME`).
pub const ST_NODIRATIME: c_ulong = 2048;
/// Update atime relative to mtime/ctime (`ST_RELATIME`).
pub const ST_RELATIME: c_ulong = 4096;

/// Converts a kernel [`statfs`] structure into a POSIX [`statvfs`] structure.
#[must_use]
pub fn statfs_to_statvfs(src: &statfs) -> statvfs {
    let fsid =
        (u64::from(src.f_fsid.__val[0] as u32)) | (u64::from(src.f_fsid.__val[1] as u32) << 32);
    let frsize = if src.f_frsize > 0 {
        src.f_frsize as c_ulong
    } else {
        src.f_bsize as c_ulong
    };
    statvfs {
        f_bsize: src.f_bsize as c_ulong,
        f_frsize: frsize,
        f_blocks: src.f_blocks,
        f_bfree: src.f_bfree,
        f_bavail: src.f_bavail,
        f_files: src.f_files,
        f_ffree: src.f_ffree,
        f_favail: src.f_ffree,
        f_fsid: fsid as c_ulong,
        f_flag: src.f_flags as c_ulong,
        f_namemax: src.f_namelen as c_ulong,
        __f_spare: [0; 6],
    }
}

// ---------------------------------------------------------------------------
// <sys/prctl.h>
// ---------------------------------------------------------------------------

/// Set parent-death signal (`PR_SET_PDEATHSIG`).
pub const PR_SET_PDEATHSIG: c_int = 1;
/// Get parent-death signal (`PR_GET_PDEATHSIG`).
pub const PR_GET_PDEATHSIG: c_int = 2;
/// Get dumpable flag (`PR_GET_DUMPABLE`).
pub const PR_GET_DUMPABLE: c_int = 3;
/// Set dumpable flag (`PR_SET_DUMPABLE`).
pub const PR_SET_DUMPABLE: c_int = 4;
/// Set calling thread name (`PR_SET_NAME`).
pub const PR_SET_NAME: c_int = 15;
/// Get calling thread name (`PR_GET_NAME`).
pub const PR_GET_NAME: c_int = 16;
/// Read capability bounding set (`PR_CAPBSET_READ`).
pub const PR_CAPBSET_READ: c_int = 23;
/// Drop capability from bounding set (`PR_CAPBSET_DROP`).
pub const PR_CAPBSET_DROP: c_int = 24;
/// Set child subreaper attribute (`PR_SET_CHILD_SUBREAPER`).
pub const PR_SET_CHILD_SUBREAPER: c_int = 36;
/// Get child subreaper attribute (`PR_GET_CHILD_SUBREAPER`).
pub const PR_GET_CHILD_SUBREAPER: c_int = 37;
/// Set `no_new_privs` attribute (`PR_SET_NO_NEW_PRIVS`).
pub const PR_SET_NO_NEW_PRIVS: c_int = 38;
/// Get `no_new_privs` attribute (`PR_GET_NO_NEW_PRIVS`).
pub const PR_GET_NO_NEW_PRIVS: c_int = 39;

// ---------------------------------------------------------------------------
// <termios.h> and terminal ioctls
// ---------------------------------------------------------------------------

/// Terminal control flag bitmask (`tcflag_t`).
pub type tcflag_t = c_uint;
/// Terminal control character (`cc_t`).
pub type cc_t = u8;
/// Terminal baud rate (`speed_t`).
pub type speed_t = c_uint;

/// Number of control characters (`NCCS`).
pub const NCCS: usize = 32;

/// Terminal I/O configuration (`struct termios`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct termios {
    /// Input mode flags.
    pub c_iflag: tcflag_t,
    /// Output mode flags.
    pub c_oflag: tcflag_t,
    /// Control mode flags.
    pub c_cflag: tcflag_t,
    /// Local mode flags.
    pub c_lflag: tcflag_t,
    /// Line discipline.
    pub c_line: cc_t,
    /// Control characters.
    pub c_cc: [cc_t; NCCS],
    /// Input speed.
    pub c_ispeed: speed_t,
    /// Output speed.
    pub c_ospeed: speed_t,
}

impl Default for termios {
    fn default() -> Self {
        Self {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0,
            c_line: 0,
            c_cc: [0; NCCS],
            c_ispeed: 0,
            c_ospeed: 0,
        }
    }
}

/// Terminal window dimensions (`struct winsize`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct winsize {
    /// Rows in characters.
    pub ws_row: u16,
    /// Columns in characters.
    pub ws_col: u16,
    /// Horizontal size in pixels.
    pub ws_xpixel: u16,
    /// Vertical size in pixels.
    pub ws_ypixel: u16,
}

/// Immediate attribute change (`TCSANOW`).
pub const TCSANOW: c_int = 0;
/// Change after draining output (`TCSADRAIN`).
pub const TCSADRAIN: c_int = 1;
/// Change after draining output and discarding input (`TCSAFLUSH`).
pub const TCSAFLUSH: c_int = 2;

/// Discard unread input (`TCIFLUSH`).
pub const TCIFLUSH: c_int = 0;
/// Discard unwritten output (`TCOFLUSH`).
pub const TCOFLUSH: c_int = 1;
/// Discard both unread input and unwritten output (`TCIOFLUSH`).
pub const TCIOFLUSH: c_int = 2;

/// Suspend output (`TCOOFF`).
pub const TCOOFF: c_int = 0;
/// Restart suspended output (`TCOON`).
pub const TCOON: c_int = 1;
/// Transmit STOP character (`TCIOFF`).
pub const TCIOFF: c_int = 2;
/// Transmit START character (`TCION`).
pub const TCION: c_int = 3;

/// Control character index (`VINTR`, interrupt).
pub const VINTR: usize = 0;
/// Control character index (`VQUIT`, quit).
pub const VQUIT: usize = 1;
/// Control character index (`VERASE`, erase).
pub const VERASE: usize = 2;
/// Control character index (`VKILL`, kill line).
pub const VKILL: usize = 3;
/// Control character index (`VEOF`, end of file).
pub const VEOF: usize = 4;
/// Control character index (`VTIME`, read timeout).
pub const VTIME: usize = 5;
/// Control character index (`VMIN`, minimum read bytes).
pub const VMIN: usize = 6;
/// Control character index (`VSWTC`, switch character).
pub const VSWTC: usize = 7;
/// Control character index (`VSTART`, start output).
pub const VSTART: usize = 8;
/// Control character index (`VSTOP`, stop output).
pub const VSTOP: usize = 9;
/// Control character index (`VSUSP`, suspend).
pub const VSUSP: usize = 10;
/// Control character index (`VEOL`, end of line).
pub const VEOL: usize = 11;
/// Control character index (`VREPRINT`, reprint line).
pub const VREPRINT: usize = 12;
/// Control character index (`VDISCARD`, discard output).
pub const VDISCARD: usize = 13;
/// Control character index (`VWERASE`, erase word).
pub const VWERASE: usize = 14;
/// Control character index (`VLNEXT`, literal next).
pub const VLNEXT: usize = 15;
/// Control character index (`VEOL2`, alternate end of line).
pub const VEOL2: usize = 16;

/// Ignore break condition (`IGNBRK`).
pub const IGNBRK: tcflag_t = 0x0001;
/// Signal interrupt on break (`BRKINT`).
pub const BRKINT: tcflag_t = 0x0002;
/// Ignore characters with parity errors (`IGNPAR`).
pub const IGNPAR: tcflag_t = 0x0004;
/// Mark parity errors (`PARMRK`).
pub const PARMRK: tcflag_t = 0x0008;
/// Enable input parity check (`INPCK`).
pub const INPCK: tcflag_t = 0x0010;
/// Strip 8th bit off characters (`ISTRIP`).
pub const ISTRIP: tcflag_t = 0x0020;
/// Map NL to CR on input (`INLCR`).
pub const INLCR: tcflag_t = 0x0040;
/// Ignore CR on input (`IGNCR`).
pub const IGNCR: tcflag_t = 0x0080;
/// Map CR to NL on input (`ICRNL`).
pub const ICRNL: tcflag_t = 0x0100;
/// Map uppercase to lowercase on input (`IUCLC`).
pub const IUCLC: tcflag_t = 0x0200;
/// Enable XON/XOFF flow control on output (`IXON`).
pub const IXON: tcflag_t = 0x0400;
/// Any character restarts output (`IXANY`).
pub const IXANY: tcflag_t = 0x0800;
/// Enable XON/XOFF flow control on input (`IXOFF`).
pub const IXOFF: tcflag_t = 0x1000;
/// Ring bell when input queue is full (`IMAXBEL`).
pub const IMAXBEL: tcflag_t = 0x2000;
/// Input is UTF-8 (`IUTF8`).
pub const IUTF8: tcflag_t = 0x4000;

/// Enable implementation-defined output processing (`OPOST`).
pub const OPOST: tcflag_t = 0x0001;
/// Map lowercase to uppercase on output (`OLCUC`).
pub const OLCUC: tcflag_t = 0x0002;
/// Map NL to CR-NL on output (`ONLCR`).
pub const ONLCR: tcflag_t = 0x0004;
/// Map CR to NL on output (`OCRNL`).
pub const OCRNL: tcflag_t = 0x0008;
/// Do not output CR at column 0 (`ONOCR`).
pub const ONOCR: tcflag_t = 0x0010;
/// NL performs CR function (`ONLRET`).
pub const ONLRET: tcflag_t = 0x0020;
/// Use fill characters for delay (`OFILL`).
pub const OFILL: tcflag_t = 0x0040;
/// Fill character is DEL (`OFDEL`).
pub const OFDEL: tcflag_t = 0x0080;

/// Baud rate bitmask (`CBAUD`).
pub const CBAUD: tcflag_t = 0x100f;
/// Extended baud rate bit (`CBAUDEX`).
pub const CBAUDEX: tcflag_t = 0x1000;
/// Character size mask (`CSIZE`).
pub const CSIZE: tcflag_t = 0x0030;
/// 5 bits per byte (`CS5`).
pub const CS5: tcflag_t = 0x0000;
/// 6 bits per byte (`CS6`).
pub const CS6: tcflag_t = 0x0010;
/// 7 bits per byte (`CS7`).
pub const CS7: tcflag_t = 0x0020;
/// 8 bits per byte (`CS8`).
pub const CS8: tcflag_t = 0x0030;
/// Two stop bits (`CSTOPB`).
pub const CSTOPB: tcflag_t = 0x0040;
/// Enable receiver (`CREAD`).
pub const CREAD: tcflag_t = 0x0080;
/// Enable parity generation and checking (`PARENB`).
pub const PARENB: tcflag_t = 0x0100;
/// Odd parity (`PARODD`).
pub const PARODD: tcflag_t = 0x0200;
/// Lower modem control lines on last close (`HUPCL`).
pub const HUPCL: tcflag_t = 0x0400;
/// Ignore modem control lines (`CLOCAL`).
pub const CLOCAL: tcflag_t = 0x0800;
/// Hardware RTS/CTS flow control (`CRTSCTS`).
pub const CRTSCTS: tcflag_t = 0x8000_0000;

/// Enable signals (`ISIG`).
pub const ISIG: tcflag_t = 0x0001;
/// Canonical input mode (`ICANON`).
pub const ICANON: tcflag_t = 0x0002;
/// Canonical upper/lower presentation (`XCASE`).
pub const XCASE: tcflag_t = 0x0004;
/// Echo input characters (`ECHO`).
pub const ECHO: tcflag_t = 0x0008;
/// Echo erase character as BS-SP-BS (`ECHOE`).
pub const ECHOE: tcflag_t = 0x0010;
/// Echo NL after kill (`ECHOK`).
pub const ECHOK: tcflag_t = 0x0020;
/// Echo NL even if `ECHO` is unset (`ECHONL`).
pub const ECHONL: tcflag_t = 0x0040;
/// Disable flush after interrupt or quit (`NOFLSH`).
pub const NOFLSH: tcflag_t = 0x0080;
/// Send `SIGTTOU` for background output (`TOSTOP`).
pub const TOSTOP: tcflag_t = 0x0100;
/// Echo control characters as `^X` (`ECHOCTL`).
pub const ECHOCTL: tcflag_t = 0x0200;
/// Print erased characters (`ECHOPRT`).
pub const ECHOPRT: tcflag_t = 0x0400;
/// Visual erase for kill (`ECHOKE`).
pub const ECHOKE: tcflag_t = 0x0800;
/// Output is being flushed (`FLUSHO`).
pub const FLUSHO: tcflag_t = 0x1000;
/// Retype pending input (`PENDIN`).
pub const PENDIN: tcflag_t = 0x4000;
/// Enable extended input processing (`IEXTEN`).
pub const IEXTEN: tcflag_t = 0x8000;

/// Hang up baud rate (`B0`).
pub const B0: speed_t = 0x0000;
/// 50 baud (`B50`).
pub const B50: speed_t = 0x0001;
/// 75 baud (`B75`).
pub const B75: speed_t = 0x0002;
/// 110 baud (`B110`).
pub const B110: speed_t = 0x0003;
/// 134 baud (`B134`).
pub const B134: speed_t = 0x0004;
/// 150 baud (`B150`).
pub const B150: speed_t = 0x0005;
/// 200 baud (`B200`).
pub const B200: speed_t = 0x0006;
/// 300 baud (`B300`).
pub const B300: speed_t = 0x0007;
/// 600 baud (`B600`).
pub const B600: speed_t = 0x0008;
/// 1200 baud (`B1200`).
pub const B1200: speed_t = 0x0009;
/// 1800 baud (`B1800`).
pub const B1800: speed_t = 0x000a;
/// 2400 baud (`B2400`).
pub const B2400: speed_t = 0x000b;
/// 4800 baud (`B4800`).
pub const B4800: speed_t = 0x000c;
/// 9600 baud (`B9600`).
pub const B9600: speed_t = 0x000d;
/// 19200 baud (`B19200`).
pub const B19200: speed_t = 0x000e;
/// 38400 baud (`B38400`).
pub const B38400: speed_t = 0x000f;
/// 57600 baud (`B57600`).
pub const B57600: speed_t = 0x1001;
/// 115200 baud (`B115200`).
pub const B115200: speed_t = 0x1002;
/// 230400 baud (`B230400`).
pub const B230400: speed_t = 0x1003;
/// 460800 baud (`B460800`).
pub const B460800: speed_t = 0x1004;
/// 500000 baud (`B500000`).
pub const B500000: speed_t = 0x1005;
/// 576000 baud (`B576000`).
pub const B576000: speed_t = 0x1006;
/// 921600 baud (`B921600`).
pub const B921600: speed_t = 0x1007;
/// 1000000 baud (`B1000000`).
pub const B1000000: speed_t = 0x1008;
/// 1152000 baud (`B1152000`).
pub const B1152000: speed_t = 0x1009;
/// 1500000 baud (`B1500000`).
pub const B1500000: speed_t = 0x100a;
/// 2000000 baud (`B2000000`).
pub const B2000000: speed_t = 0x100b;
/// 2500000 baud (`B2500000`).
pub const B2500000: speed_t = 0x100c;
/// 3000000 baud (`B3000000`).
pub const B3000000: speed_t = 0x100d;
/// 3500000 baud (`B3500000`).
pub const B3500000: speed_t = 0x100e;
/// 4000000 baud (`B4000000`).
pub const B4000000: speed_t = 0x100f;

fn is_valid_baud(speed: speed_t) -> bool {
    (speed & !CBAUD) == 0 && (speed & !CBAUDEX) <= B38400
}

/// Safe `cfgetospeed`.
#[must_use]
pub const fn cfgetospeed_safe(termios_p: &termios) -> speed_t {
    termios_p.c_cflag & CBAUD
}

/// Safe `cfgetispeed`.
#[must_use]
pub const fn cfgetispeed_safe(termios_p: &termios) -> speed_t {
    termios_p.c_cflag & CBAUD
}

/// Safe `cfsetospeed`. Returns `Err(EINVAL)` for invalid baud codes.
pub fn cfsetospeed_safe(termios_p: &mut termios, speed: speed_t) -> Result<(), c_int> {
    if !is_valid_baud(speed) {
        return Err(EINVAL);
    }
    termios_p.c_ospeed = speed;
    termios_p.c_cflag = (termios_p.c_cflag & !CBAUD) | speed;
    Ok(())
}

/// Safe `cfsetispeed` (in Linux, `0` selects output speed).
pub fn cfsetispeed_safe(termios_p: &mut termios, speed: speed_t) -> Result<(), c_int> {
    if speed == 0 {
        return Ok(());
    }
    if !is_valid_baud(speed) {
        return Err(EINVAL);
    }
    termios_p.c_ispeed = speed;
    termios_p.c_cflag = (termios_p.c_cflag & !CBAUD) | speed;
    Ok(())
}

/// Safe `cfmakeraw`.
pub fn cfmakeraw_safe(termios_p: &mut termios) {
    termios_p.c_iflag &= !(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    termios_p.c_oflag &= !OPOST;
    termios_p.c_lflag &= !(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    termios_p.c_cflag &= !(CSIZE | PARENB);
    termios_p.c_cflag |= CS8;
    termios_p.c_cc[VMIN] = 1;
    termios_p.c_cc[VTIME] = 0;
}

// ---------------------------------------------------------------------------
// <spawn.h>
// ---------------------------------------------------------------------------

/// Reset effective UID/GID to real UID/GID (`POSIX_SPAWN_RESETIDS`).
pub const POSIX_SPAWN_RESETIDS: c_short = 0x01;
/// Set child process group (`POSIX_SPAWN_SETPGROUP`).
pub const POSIX_SPAWN_SETPGROUP: c_short = 0x02;
/// Reset specified signals to `SIG_DFL` (`POSIX_SPAWN_SETSIGDEF`).
pub const POSIX_SPAWN_SETSIGDEF: c_short = 0x04;
/// Set child signal mask (`POSIX_SPAWN_SETSIGMASK`).
pub const POSIX_SPAWN_SETSIGMASK: c_short = 0x08;
/// Set scheduler parameters (`POSIX_SPAWN_SETSCHEDPARAM`).
pub const POSIX_SPAWN_SETSCHEDPARAM: c_short = 0x10;
/// Set scheduler policy (`POSIX_SPAWN_SETSCHEDULER`).
pub const POSIX_SPAWN_SETSCHEDULER: c_short = 0x20;
/// Prefer `vfork` (`POSIX_SPAWN_USEVFORK`).
pub const POSIX_SPAWN_USEVFORK: c_short = 0x40;
/// Create a new session (`POSIX_SPAWN_SETSID`).
pub const POSIX_SPAWN_SETSID: c_short = 0x80;
/// Start the child in the cgroup `__cgroup` refers to (`POSIX_SPAWN_SETCGROUP`).
pub const POSIX_SPAWN_SETCGROUP: c_short = 0x100;
/// Treat every FD as close-on-exec by default (`POSIX_SPAWN_CLOEXEC_DEFAULT`).
/// File actions that intentionally clear `FD_CLOEXEC` (e.g. `dup2`) still win.
pub const POSIX_SPAWN_CLOEXEC_DEFAULT: c_short = 0x400;

/// Spawn attributes (`posix_spawnattr_t`, ABI size = 336 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct posix_spawnattr_t {
    /// Option flags (`POSIX_SPAWN_*`).
    pub __flags: c_short,
    /// Target process group when `POSIX_SPAWN_SETPGROUP` is set.
    pub __pgrp: pid_t,
    /// Signals reset to default when `POSIX_SPAWN_SETSIGDEF` is set.
    pub __sd: sigset_t,
    /// Signal mask applied when `POSIX_SPAWN_SETSIGMASK` is set.
    pub __ss: sigset_t,
    /// Scheduler parameters.
    pub __sp: sched_param,
    /// Scheduler policy.
    pub __policy: c_int,
    /// Target cgroup descriptor when `POSIX_SPAWN_SETCGROUP` is set.
    pub __cgroup: c_int,
    /// Reserved padding matching glibc's 336-byte ABI layout.
    pub __pad: [c_int; 15],
}

/// File actions list (`posix_spawn_file_actions_t`, ABI size = 80 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct posix_spawn_file_actions_t {
    /// Number of allocated action slots.
    pub __allocated: c_int,
    /// Number of populated action slots.
    pub __used: c_int,
    /// Heap-allocated array of internal `SpawnAction` records.
    pub __actions: *mut c_void,
    /// Reserved padding matching glibc's 80-byte ABI layout.
    pub __pad: [c_int; 16],
}

impl Default for posix_spawn_file_actions_t {
    fn default() -> Self {
        Self {
            __allocated: 0,
            __used: 0,
            __actions: core::ptr::null_mut(),
            __pad: [0; 16],
        }
    }
}

// ABI compile-time checks matching glibc on x86_64 and aarch64.
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<pollfd>() == 8);
    assert!(size_of::<fd_set>() == 128);
    assert!(size_of::<signalfd_siginfo>() == 128);
    assert!(size_of::<inotify_event>() == 16);
    assert!(size_of::<statfs>() == 120);
    assert!(offset_of!(statfs, f_flags) == 80);
    assert!(size_of::<statvfs>() == 112);
    assert!(offset_of!(statvfs, f_namemax) == 80);
    assert!(size_of::<termios>() == 60);
    assert!(offset_of!(termios, c_cc) == 17);
    assert!(offset_of!(termios, c_ispeed) == 52);
    assert!(offset_of!(termios, c_ospeed) == 56);
    assert!(size_of::<winsize>() == 8);
    assert!(size_of::<posix_spawnattr_t>() == 336);
    assert!(size_of::<posix_spawn_file_actions_t>() == 80);
};

#[cfg(target_arch = "x86_64")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<epoll_event>() == 12);
    assert!(offset_of!(epoll_event, u64) == 4);
};

#[cfg(target_arch = "aarch64")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<epoll_event>() == 16);
    assert!(offset_of!(epoll_event, u64) == 8);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_set_bit_operations_work() {
        let mut set = fd_set::default();
        fd_set_bit(0, &mut set);
        fd_set_bit(65, &mut set);
        fd_set_bit(1023, &mut set);
        fd_set_bit(2048, &mut set);
        assert!(fd_isset_bit(0, &set));
        assert!(fd_isset_bit(65, &set));
        assert!(fd_isset_bit(1023, &set));
        assert!(!fd_isset_bit(64, &set));
        assert!(!fd_isset_bit(2048, &set));
        fd_clr_bit(65, &mut set);
        assert!(!fd_isset_bit(65, &set));
        fd_zero(&mut set);
        assert!(!fd_isset_bit(0, &set));
    }

    #[test]
    fn statfs_to_statvfs_maps_fields() {
        let sfs = statfs {
            f_type: 0x0102_1994,
            f_bsize: 4096,
            f_blocks: 1000,
            f_bfree: 500,
            f_bavail: 400,
            f_files: 100,
            f_ffree: 90,
            f_fsid: fsid_t {
                __val: [0x11, 0x22],
            },
            f_namelen: 255,
            f_frsize: 4096,
            f_flags: (ST_NOSUID | ST_RELATIME) as c_long,
            f_spare: [0; 4],
        };
        let svfs = statfs_to_statvfs(&sfs);
        assert_eq!(svfs.f_bsize, 4096);
        assert_eq!(svfs.f_frsize, 4096);
        assert_eq!(svfs.f_bavail, 400);
        assert_eq!(svfs.f_favail, 90);
        assert_eq!(svfs.f_namemax, 255);
        assert_eq!(svfs.f_flag, ST_NOSUID | ST_RELATIME);
    }

    #[test]
    fn termios_helpers_round_trip() {
        let mut t = termios::default();
        assert!(cfsetospeed_safe(&mut t, B115200).is_ok());
        assert_eq!(cfgetospeed_safe(&t), B115200);
        assert!(cfsetispeed_safe(&mut t, 0).is_ok());
        assert!(cfsetispeed_safe(&mut t, 0xDEAD).is_err());
        t.c_iflag = ICRNL | IXON;
        t.c_oflag = OPOST;
        t.c_lflag = ECHO | ICANON | ISIG;
        cfmakeraw_safe(&mut t);
        assert_eq!(t.c_iflag & (ICRNL | IXON), 0);
        assert_eq!(t.c_oflag & OPOST, 0);
        assert_eq!(t.c_lflag & (ECHO | ICANON | ISIG), 0);
        assert_eq!(t.c_cflag & CSIZE, CS8);
    }
}
