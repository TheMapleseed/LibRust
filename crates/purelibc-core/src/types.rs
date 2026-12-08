//! C scalar and structure types for Linux on 64-bit targets (`<sys/types.h>`,
//! `<stdint.h>`, `<time.h>`, `<stddef.h>`, `<signal.h>`, `<sys/resource.h>`, `<sys/stat.h>`).
//!
//! Field types and layouts match the kernel ABI for each supported architecture.

#![allow(non_camel_case_types)]

pub use core::ffi::{
    c_char, c_double, c_float, c_int, c_long, c_longlong, c_schar, c_short, c_uchar, c_uint,
    c_ulong, c_ulonglong, c_ushort, c_void,
};

/// Unsigned size of an object (`size_t`).
pub type size_t = usize;
/// Signed size, or an error indicator (`ssize_t`).
pub type ssize_t = isize;
/// Signed pointer difference (`ptrdiff_t`).
pub type ptrdiff_t = isize;
/// File offset (`off_t`), 64-bit on every supported target.
pub type off_t = i64;
/// Process identifier (`pid_t`).
pub type pid_t = i32;
/// User identifier (`uid_t`).
pub type uid_t = u32;
/// Group identifier (`gid_t`).
pub type gid_t = u32;
/// File mode bits (`mode_t`).
pub type mode_t = u32;
/// Device identifier (`dev_t`).
pub type dev_t = u64;
/// Inode number (`ino_t`).
pub type ino_t = u64;
/// Seconds since the epoch (`time_t`).
pub type time_t = i64;
/// Microseconds (`suseconds_t`).
pub type suseconds_t = c_long;
/// Clock identifier (`clockid_t`).
pub type clockid_t = c_int;
/// Processor time ticks (`clock_t`).
pub type clock_t = c_long;
/// Count of 512-byte blocks (`blkcnt_t`).
pub type blkcnt_t = i64;
/// Resource limit value (`rlim_t`).
pub type rlim_t = u64;
/// Socket / message length type (`socklen_t`).
pub type socklen_t = u32;
/// Signal-atomic integer (`sig_atomic_t`).
pub type sig_atomic_t = c_int;
/// Pointer-sized signed integer (`intptr_t`).
pub type intptr_t = isize;
/// Pointer-sized unsigned integer (`uintptr_t`).
pub type uintptr_t = usize;
/// Widest signed integer (`intmax_t`).
pub type intmax_t = i64;
/// Widest unsigned integer (`uintmax_t`).
pub type uintmax_t = u64;
/// General identifier (`id_t`), matching Linux `unsigned int`.
pub type id_t = u32;
/// SysV IPC key (`key_t`).
pub type key_t = i32;
/// Per-process POSIX timer handle (`timer_t`).
pub type timer_t = *mut c_void;
/// Filesystem block count (`fsblkcnt_t`).
pub type fsblkcnt_t = u64;
/// Filesystem file/inode count (`fsfilcnt_t`).
pub type fsfilcnt_t = u64;
/// Message queue count (`msgqnum_t`).
pub type msgqnum_t = c_ulong;
/// Message queue length (`msglen_t`).
pub type msglen_t = c_ulong;
/// Shared memory attach count (`shmatt_t`).
pub type shmatt_t = c_ulong;

/// Hard-link count (`nlink_t`): `unsigned long` on x86_64, `unsigned int` on aarch64.
#[cfg(target_arch = "x86_64")]
pub type nlink_t = u64;
/// Hard-link count (`nlink_t`): `unsigned long` on x86_64, `unsigned int` on aarch64.
#[cfg(target_arch = "aarch64")]
pub type nlink_t = u32;

/// Preferred I/O block size (`blksize_t`): `long` on x86_64, `int` on aarch64.
#[cfg(target_arch = "x86_64")]
pub type blksize_t = i64;
/// Preferred I/O block size (`blksize_t`): `long` on x86_64, `int` on aarch64.
#[cfg(target_arch = "aarch64")]
pub type blksize_t = i32;

/// A point in time with nanosecond precision (`struct timespec`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct timespec {
    /// Whole seconds.
    pub tv_sec: time_t,
    /// Nanoseconds in `0..1_000_000_000`.
    pub tv_nsec: c_long,
}

/// Interval timer specification (`struct itimerspec`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct itimerspec {
    /// Timer period.
    pub it_interval: timespec,
    /// Initial expiration.
    pub it_value: timespec,
}

/// A point in time with microsecond precision (`struct timeval`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct timeval {
    /// Whole seconds.
    pub tv_sec: time_t,
    /// Microseconds in `0..1_000_000`.
    pub tv_usec: suseconds_t,
}

/// Obsolete `ftime(3)` result (`struct timeb`, glibc layout).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct timeb {
    /// Seconds since the Epoch.
    pub time: time_t,
    /// Milliseconds within the second.
    pub millitm: u16,
    /// Minutes west of Greenwich.
    pub timezone: i16,
    /// Non-zero when daylight saving time applies.
    pub dstflag: i16,
}

/// Interval timer value (`struct itimerval`): reload interval and time to expiry.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct itimerval {
    /// Interval for periodic timer.
    pub it_interval: timeval,
    /// Time until next expiration.
    pub it_value: timeval,
}

/// Broken-down calendar time (`struct tm`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct tm {
    /// Seconds (`0..=60`).
    pub tm_sec: c_int,
    /// Minutes (`0..=59`).
    pub tm_min: c_int,
    /// Hours (`0..=23`).
    pub tm_hour: c_int,
    /// Day of month (`1..=31`).
    pub tm_mday: c_int,
    /// Month (`0..=11`).
    pub tm_mon: c_int,
    /// Years since 1900.
    pub tm_year: c_int,
    /// Day of week (`0..=6`, Sunday is 0).
    pub tm_wday: c_int,
    /// Day of year (`0..=365`).
    pub tm_yday: c_int,
    /// Daylight saving flag.
    pub tm_isdst: c_int,
    /// Seconds east of UTC.
    pub tm_gmtoff: c_long,
    /// Timezone abbreviation.
    pub tm_zone: *const c_char,
}

impl Default for tm {
    fn default() -> Self {
        Self {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            tm_gmtoff: 0,
            tm_zone: core::ptr::null(),
        }
    }
}

/// Signal mask (`sigset_t`), matching the 128-byte glibc/musl ABI size.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct sigset_t {
    /// Linux uses the low 64-bit word (`__val[0]`) for signals 1..=64.
    pub __val: [c_ulong; 16],
}

/// Alternate signal stack (`stack_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct stack_t {
    /// Base address of stack.
    pub ss_sp: *mut c_void,
    /// Flags (`SS_DISABLE`, `SS_ONSTACK`).
    pub ss_flags: c_int,
    /// Number of bytes in stack.
    pub ss_size: size_t,
}

/// Signal delivery metadata (`siginfo_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct siginfo_t {
    /// Signal number.
    pub si_signo: c_int,
    /// Associated errno, if any.
    pub si_errno: c_int,
    /// Signal code (`SI_USER`, `CLD_EXITED`, etc.).
    pub si_code: c_int,
    _pad0: c_int,
    /// Union payload (`_kill`, `_sigchld`, `_sigfault`, etc.).
    pub _fields: [u64; 14],
}

impl siginfo_t {
    /// Sending process of a `kill`/`tgkill`/`sigqueue`/`SIGCHLD` signal (`si_pid`).
    pub const fn si_pid(&self) -> c_int {
        self._fields[0] as u32 as c_int
    }
}

/// Signal notification value (`union sigval`).
#[repr(C)]
#[derive(Clone, Copy)]
pub union sigval {
    /// Integer payload.
    pub sival_int: c_int,
    /// Pointer payload.
    pub sival_ptr: *mut c_void,
}

impl Default for sigval {
    fn default() -> Self {
        Self {
            sival_ptr: core::ptr::null_mut(),
        }
    }
}

/// Thread-notification parameters inside `struct sigevent`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SigevThread {
    /// Callback invoked on `SIGEV_THREAD` delivery.
    pub _function: Option<unsafe extern "C" fn(sigval)>,
    /// Optional thread attributes pointer.
    pub _attribute: *mut crate::pthread::pthread_attr_t,
}

/// Union payload inside `struct sigevent`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union SigevUn {
    /// Kernel padding to 64 bytes total.
    pub _pad: [c_int; 12],
    /// `SIGEV_THREAD` parameters.
    pub _sigev_thread: SigevThread,
}

impl Default for SigevUn {
    fn default() -> Self {
        Self { _pad: [0; 12] }
    }
}

/// Asynchronous event notification descriptor (`struct sigevent`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct sigevent {
    /// User-supplied notification value.
    pub sigev_value: sigval,
    /// Signal number (for `SIGEV_SIGNAL`).
    pub sigev_signo: c_int,
    /// Notification method (`SIGEV_NONE`, `SIGEV_SIGNAL`, `SIGEV_THREAD`).
    pub sigev_notify: c_int,
    /// Notification-specific parameters.
    pub _sigev_un: SigevUn,
}

/// Signal handler specification (`struct sigaction`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sigaction {
    /// Handler function pointer (`SIG_DFL`, `SIG_IGN`, or function / sigaction).
    pub sa_handler: usize,
    /// Signals blocked while the handler runs.
    pub sa_mask: sigset_t,
    /// Signal disposition flags (`SA_SIGINFO`, `SA_RESTART`, etc.).
    pub sa_flags: c_int,
    /// Kernel trampoline, populated internally on architectures that need it.
    pub sa_restorer: Option<unsafe extern "C" fn()>,
}

/// Resource limits (`struct rlimit`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct rlimit {
    /// Soft limit.
    pub rlim_cur: rlim_t,
    /// Hard limit (ceiling for `rlim_cur`).
    pub rlim_max: rlim_t,
}

/// Resource usage statistics (`struct rusage`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct rusage {
    /// User CPU time used.
    pub ru_utime: timeval,
    /// System CPU time used.
    pub ru_stime: timeval,
    /// Maximum resident set size (KiB).
    pub ru_maxrss: c_long,
    /// Integral shared memory size.
    pub ru_ixrss: c_long,
    /// Integral unshared data size.
    pub ru_idrss: c_long,
    /// Integral unshared stack size.
    pub ru_isrss: c_long,
    /// Page reclaims (soft page faults).
    pub ru_minflt: c_long,
    /// Page faults (hard page faults).
    pub ru_majflt: c_long,
    /// Swaps.
    pub ru_nswap: c_long,
    /// Block input operations.
    pub ru_inblock: c_long,
    /// Block output operations.
    pub ru_oublock: c_long,
    /// IPC messages sent.
    pub ru_msgsnd: c_long,
    /// IPC messages received.
    pub ru_msgrcv: c_long,
    /// Signals received.
    pub ru_nsignals: c_long,
    /// Voluntary context switches.
    pub ru_nvcsw: c_long,
    /// Involuntary context switches.
    pub ru_nivcsw: c_long,
}

/// Scatter/gather I/O vector (`struct iovec`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct iovec {
    /// Buffer address.
    pub iov_base: *mut c_void,
    /// Buffer length in bytes.
    pub iov_len: size_t,
}

/// Advisory file lock specification (`struct flock`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct flock {
    /// Lock type (`F_RDLCK`, `F_WRLCK`, `F_UNLCK`).
    pub l_type: c_short,
    /// Origin (`SEEK_SET`, `SEEK_CUR`, `SEEK_END`).
    pub l_whence: c_short,
    /// Starting offset.
    pub l_start: off_t,
    /// Number of bytes (`0` means to EOF).
    pub l_len: off_t,
    /// Process ID holding blocking lock (returned by `F_GETLK`).
    pub l_pid: pid_t,
}

/// Legacy `<utime.h>` timestamp pair (`struct utimbuf`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct utimbuf {
    /// Access time.
    pub actime: time_t,
    /// Modification time.
    pub modtime: time_t,
}

/// File status buffer, laid out exactly as the kernel writes it (`struct stat`).
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct stat {
    /// Device containing the file.
    pub st_dev: dev_t,
    /// Inode number.
    pub st_ino: ino_t,
    /// Number of hard links.
    pub st_nlink: nlink_t,
    /// File type and mode bits.
    pub st_mode: mode_t,
    /// Owner user id.
    pub st_uid: uid_t,
    /// Owner group id.
    pub st_gid: gid_t,
    __pad0: c_int,
    /// Device id, for character and block devices.
    pub st_rdev: dev_t,
    /// Total size in bytes.
    pub st_size: off_t,
    /// Preferred block size for I/O.
    pub st_blksize: blksize_t,
    /// Number of 512-byte blocks allocated.
    pub st_blocks: blkcnt_t,
    /// Last access time.
    pub st_atim: timespec,
    /// Last data modification time.
    pub st_mtim: timespec,
    /// Last status change time.
    pub st_ctim: timespec,
    __unused: [c_long; 3],
}

/// File status buffer, laid out exactly as the kernel writes it (`struct stat`).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct stat {
    /// Device containing the file.
    pub st_dev: dev_t,
    /// Inode number.
    pub st_ino: ino_t,
    /// File type and mode bits.
    pub st_mode: mode_t,
    /// Number of hard links.
    pub st_nlink: nlink_t,
    /// Owner user id.
    pub st_uid: uid_t,
    /// Owner group id.
    pub st_gid: gid_t,
    /// Device id, for character and block devices.
    pub st_rdev: dev_t,
    __pad1: u64,
    /// Total size in bytes.
    pub st_size: off_t,
    /// Preferred block size for I/O.
    pub st_blksize: blksize_t,
    __pad2: c_int,
    /// Number of 512-byte blocks allocated.
    pub st_blocks: blkcnt_t,
    /// Last access time.
    pub st_atim: timespec,
    /// Last data modification time.
    pub st_mtim: timespec,
    /// Last status change time.
    pub st_ctim: timespec,
    __unused: [c_uint; 2],
}

/// Kernel-provided system identification (`struct utsname`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct utsname {
    /// Operating system name (e.g., `"Linux"`).
    pub sysname: [c_char; 65],
    /// Host / node name.
    pub nodename: [c_char; 65],
    /// Kernel release.
    pub release: [c_char; 65],
    /// Kernel version.
    pub version: [c_char; 65],
    /// Hardware architecture identifier.
    pub machine: [c_char; 65],
    /// NIS / YP domain name.
    pub domainname: [c_char; 65],
}

impl Default for utsname {
    fn default() -> Self {
        Self {
            sysname: [0; 65],
            nodename: [0; 65],
            release: [0; 65],
            version: [0; 65],
            machine: [0; 65],
            domainname: [0; 65],
        }
    }
}

/// Quotient and remainder of `div` (`div_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct div_t {
    /// Quotient.
    pub quot: c_int,
    /// Remainder.
    pub rem: c_int,
}

/// Quotient and remainder of `ldiv` (`ldiv_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ldiv_t {
    /// Quotient.
    pub quot: c_long,
    /// Remainder.
    pub rem: c_long,
}

/// Quotient and remainder of `lldiv` (`lldiv_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct lldiv_t {
    /// Quotient.
    pub quot: c_longlong,
    /// Remainder.
    pub rem: c_longlong,
}

/// Quotient and remainder of `imaxdiv` (`imaxdiv_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct imaxdiv_t {
    /// Quotient.
    pub quot: intmax_t,
    /// Remainder.
    pub rem: intmax_t,
}

/// Wide character type (`wchar_t`): signed 32-bit on `x86_64`, unsigned 32-bit on `aarch64`.
#[cfg(target_arch = "x86_64")]
pub type wchar_t = i32;
/// Wide character type (`wchar_t`): signed 32-bit on `x86_64`, unsigned 32-bit on `aarch64`.
#[cfg(target_arch = "aarch64")]
pub type wchar_t = u32;

/// Wide character or `WEOF` (`wint_t`).
pub type wint_t = u32;
/// Wide character class descriptor (`wctype_t`).
pub type wctype_t = c_ulong;
/// Wide character case mapping descriptor (`wctrans_t`).
pub type wctrans_t = *const i32;

/// End-of-file sentinel for wide character streams (`WEOF`).
pub const WEOF: wint_t = 0xffff_ffff;
/// Minimum value representable in `wchar_t` (`WCHAR_MIN`).
#[cfg(target_arch = "x86_64")]
pub const WCHAR_MIN: wchar_t = i32::MIN;
/// Minimum value representable in `wchar_t` (`WCHAR_MIN`).
#[cfg(target_arch = "aarch64")]
pub const WCHAR_MIN: wchar_t = 0;
/// Maximum value representable in `wchar_t` (`WCHAR_MAX`).
#[cfg(target_arch = "x86_64")]
pub const WCHAR_MAX: wchar_t = i32::MAX;
/// Maximum value representable in `wchar_t` (`WCHAR_MAX`).
#[cfg(target_arch = "aarch64")]
pub const WCHAR_MAX: wchar_t = u32::MAX;

/// Multibyte conversion state (`mbstate_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct mbstate_t {
    /// Pending byte count / packed expected+received count.
    pub __count: c_int,
    /// Partially accumulated codepoint value.
    pub __value: u32,
}

// Compile-time checks that layouts match Linux x86_64 / aarch64 ABI.
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<wchar_t>() == 4);
    assert!(size_of::<wint_t>() == 4);
    assert!(size_of::<mbstate_t>() == 8);
    assert!(size_of::<timespec>() == 16);
    assert!(size_of::<itimerspec>() == 32);
    assert!(size_of::<timeval>() == 16);
    assert!(size_of::<tm>() == 56);
    assert!(offset_of!(tm, tm_gmtoff) == 40);
    assert!(offset_of!(tm, tm_zone) == 48);
    assert!(size_of::<sigset_t>() == 128);
    assert!(size_of::<stack_t>() == 24);
    assert!(size_of::<siginfo_t>() == 128);
    assert!(size_of::<sigval>() == 8);
    assert!(size_of::<sigevent>() == 64);
    assert!(size_of::<sigaction>() == 152);
    assert!(offset_of!(sigaction, sa_mask) == 8);
    assert!(offset_of!(sigaction, sa_flags) == 136);
    assert!(offset_of!(sigaction, sa_restorer) == 144);
    assert!(size_of::<rlimit>() == 16);
    assert!(size_of::<rusage>() == 144);
    assert!(size_of::<flock>() == 32);
    assert!(offset_of!(flock, l_start) == 8);
    assert!(offset_of!(flock, l_len) == 16);
    assert!(offset_of!(flock, l_pid) == 24);
    assert!(size_of::<utsname>() == 390);
    assert!(size_of::<c_long>() == 8);
    assert!(size_of::<c_uint>() == 4);
};

#[cfg(target_arch = "x86_64")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<stat>() == 144);
    assert!(offset_of!(stat, st_mode) == 24);
    assert!(offset_of!(stat, st_size) == 48);
    assert!(offset_of!(stat, st_atim) == 72);
};

#[cfg(target_arch = "aarch64")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<stat>() == 128);
    assert!(offset_of!(stat, st_mode) == 16);
    assert!(offset_of!(stat, st_size) == 48);
    assert!(offset_of!(stat, st_atim) == 72);
};
