//! POSIX operating-system API (`<unistd.h>`).

use core::ffi::{CStr, VaList, c_char, c_int, c_long, c_uint, c_void};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

use pure_syscall::{decode, nr, syscall0, syscall1, syscall2, syscall3, syscall4};
pub use purelibc_arch::syscall_asm::{purelibc_set_errno_neg1, purelibc_syscall, purelibc_vfork};

use crate::errno::{
    EACCES, EAGAIN, EFAULT, EINVAL, ENAMETOOLONG, ENOENT, ENOMEM, ENOSYS, ENOTTY, ERANGE,
    get_errno, set_errno,
};
use crate::fcntl::{
    AT_EACCESS, AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW, F_GETFD, F_GETLK,
    F_SETFD, F_SETLK, F_SETLKW, F_UNLCK, F_WRLCK, FD_CLOEXEC, O_CLOEXEC, O_NOFOLLOW, O_PATH, fcntl,
};
use crate::ffi::{SyncCell, cstr};
use crate::signal::SIGCHLD;
use crate::sys::auxv::{AT_MINSIGSTKSZ, AT_PAGESZ, getauxval};
use crate::sys::ioctl::{TCGETS, TIOCGPGRP, TIOCSPGRP, ioctl};
use crate::sys::stat::stat;
use crate::sys::statfs::{fstatfs, statfs};
use crate::types::{flock, gid_t, off_t, pid_t, size_t, ssize_t, timespec, uid_t};

/// Standard input.
pub const STDIN_FILENO: c_int = 0;
/// Standard output.
pub const STDOUT_FILENO: c_int = 1;
/// Standard error.
pub const STDERR_FILENO: c_int = 2;

/// Set the offset to `offset` bytes from the start of the file.
pub const SEEK_SET: c_int = 0;
/// Set the offset relative to the current position.
pub const SEEK_CUR: c_int = 1;
/// Set the offset relative to the end of the file.
pub const SEEK_END: c_int = 2;

/// Test for existence (`access`).
pub const F_OK: c_int = 0;
/// Test for execute permission (`access`).
pub const X_OK: c_int = 1;
/// Test for write permission (`access`).
pub const W_OK: c_int = 2;
/// Test for read permission (`access`).
pub const R_OK: c_int = 4;

/// `lockf`: unlock locked section.
pub const F_ULOCK: c_int = 0;
/// `lockf`: lock section for exclusive use (blocking).
pub const F_LOCK: c_int = 1;
/// `lockf`: test and lock section for exclusive use (non-blocking).
pub const F_TLOCK: c_int = 2;
/// `lockf`: test section for locks by other processes.
pub const F_TEST: c_int = 3;

/// `confstr`: default `PATH` string.
pub const _CS_PATH: c_int = 0;
/// `confstr`: C library name and version (`glibc 2.44`).
pub const _CS_GNU_LIBC_VERSION: c_int = 2;
/// `confstr`: threads implementation name and version (`NPTL 2.44`).
pub const _CS_GNU_LIBPTHREAD_VERSION: c_int = 3;
/// `confstr`: 32-bit off32 cflags.
pub const _CS_POSIX_V7_ILP32_OFF32_CFLAGS: c_int = 1116;
/// `confstr`: 32-bit off32 ldflags.
pub const _CS_POSIX_V7_ILP32_OFF32_LDFLAGS: c_int = 1117;
/// `confstr`: 32-bit off32 libs.
pub const _CS_POSIX_V7_ILP32_OFF32_LIBS: c_int = 1118;
/// `confstr`: 32-bit off64 cflags.
pub const _CS_POSIX_V7_ILP32_OFFBIG_CFLAGS: c_int = 1120;
/// `confstr`: 32-bit off64 ldflags.
pub const _CS_POSIX_V7_ILP32_OFFBIG_LDFLAGS: c_int = 1121;
/// `confstr`: 32-bit off64 libs.
pub const _CS_POSIX_V7_ILP32_OFFBIG_LIBS: c_int = 1122;
/// `confstr`: 64-bit off64 cflags.
pub const _CS_POSIX_V7_LP64_OFF64_CFLAGS: c_int = 1124;
/// `confstr`: 64-bit off64 ldflags.
pub const _CS_POSIX_V7_LP64_OFF64_LDFLAGS: c_int = 1125;
/// `confstr`: 64-bit off64 libs.
pub const _CS_POSIX_V7_LP64_OFF64_LIBS: c_int = 1126;
/// `confstr`: big-int 64-bit cflags.
pub const _CS_POSIX_V7_LPBIG_OFFBIG_CFLAGS: c_int = 1128;
/// `confstr`: big-int 64-bit ldflags.
pub const _CS_POSIX_V7_LPBIG_OFFBIG_LDFLAGS: c_int = 1129;
/// `confstr`: big-int 64-bit libs.
pub const _CS_POSIX_V7_LPBIG_OFFBIG_LIBS: c_int = 1130;
/// `confstr`: threads cflags.
pub const _CS_POSIX_V7_THREADS_CFLAGS: c_int = 1132;
/// `confstr`: threads ldflags.
pub const _CS_POSIX_V7_THREADS_LDFLAGS: c_int = 1133;
/// `confstr`: width-restricted environments.
pub const _CS_POSIX_V7_WIDTH_RESTRICTED_ENVS: c_int = 1134;
/// `confstr`: V7 standard environment name.
pub const _CS_V7_ENV: c_int = 1135;

/// `pathconf`: max file link count.
pub const _PC_LINK_MAX: c_int = 0;
/// `pathconf`: max canonical terminal line length.
pub const _PC_MAX_CANON: c_int = 1;
/// `pathconf`: max terminal input queue length.
pub const _PC_MAX_INPUT: c_int = 2;
/// `pathconf`: max filename component length.
pub const _PC_NAME_MAX: c_int = 3;
/// `pathconf`: max pathname length.
pub const _PC_PATH_MAX: c_int = 4;
/// `pathconf`: atomic pipe write size.
pub const _PC_PIPE_BUF: c_int = 5;
/// `pathconf`: `chown` restricted flag.
pub const _PC_CHOWN_RESTRICTED: c_int = 6;
/// `pathconf`: path truncation disabled flag.
pub const _PC_NO_TRUNC: c_int = 7;
/// `pathconf`: special terminal character disable byte.
pub const _PC_VDISABLE: c_int = 8;
/// `pathconf`: synchronized I/O supported.
pub const _PC_SYNC_IO: c_int = 9;
/// `pathconf`: async I/O supported.
pub const _PC_ASYNC_IO: c_int = 10;
/// `pathconf`: prioritized I/O supported.
pub const _PC_PRIO_IO: c_int = 11;
/// `pathconf`: file size offset bits.
pub const _PC_FILESIZEBITS: c_int = 13;
/// `pathconf`: recommended increment transfer size.
pub const _PC_REC_INCR_XFER_SIZE: c_int = 14;
/// `pathconf`: recommended max transfer size.
pub const _PC_REC_MAX_XFER_SIZE: c_int = 15;
/// `pathconf`: recommended min transfer size.
pub const _PC_REC_MIN_XFER_SIZE: c_int = 16;
/// `pathconf`: recommended transfer alignment.
pub const _PC_REC_XFER_ALIGN: c_int = 17;
/// `pathconf`: minimum allocation size.
pub const _PC_ALLOC_SIZE_MIN: c_int = 18;
/// `pathconf`: max symlinks followed.
pub const _PC_SYMLINK_MAX: c_int = 19;
/// `pathconf`: 2-symlink support flag.
pub const _PC_2_SYMLINKS: c_int = 20;
/// `pathconf`: timestamp resolution in nanoseconds.
pub const _PC_TIMESTAMP_RESOLUTION: c_int = 21;

/// `sysconf`: max argument bytes to `exec`.
pub const _SC_ARG_MAX: c_int = 0;
/// `sysconf`: max processes per real UID.
pub const _SC_CHILD_MAX: c_int = 1;
/// `sysconf`: clock ticks per second.
pub const _SC_CLK_TCK: c_int = 2;
/// `sysconf`: max supplementary groups.
pub const _SC_NGROUPS_MAX: c_int = 3;
/// `sysconf`: max open files per process.
pub const _SC_OPEN_MAX: c_int = 4;
/// `sysconf`: max open stdio streams.
pub const _SC_STREAM_MAX: c_int = 5;
/// `sysconf`: max timezone name length.
pub const _SC_TZNAME_MAX: c_int = 6;
/// `sysconf`: job control support.
pub const _SC_JOB_CONTROL: c_int = 7;
/// `sysconf`: saved IDs support.
pub const _SC_SAVED_IDS: c_int = 8;
/// `sysconf`: realtime signals support.
pub const _SC_REALTIME_SIGNALS: c_int = 9;
/// `sysconf`: priority scheduling support.
pub const _SC_PRIORITY_SCHEDULING: c_int = 10;
/// `sysconf`: timers support.
pub const _SC_TIMERS: c_int = 11;
/// `sysconf`: async I/O support.
pub const _SC_ASYNCHRONOUS_IO: c_int = 12;
/// `sysconf`: prioritized I/O support.
pub const _SC_PRIORITIZED_IO: c_int = 13;
/// `sysconf`: synchronized I/O support.
pub const _SC_SYNCHRONIZED_IO: c_int = 14;
/// `sysconf`: `fsync` support.
pub const _SC_FSYNC: c_int = 15;
/// `sysconf`: memory-mapped files support.
pub const _SC_MAPPED_FILES: c_int = 16;
/// `sysconf`: `mlockall` support.
pub const _SC_MEMLOCK: c_int = 17;
/// `sysconf`: `mlock` support.
pub const _SC_MEMLOCK_RANGE: c_int = 18;
/// `sysconf`: memory protection support.
pub const _SC_MEMORY_PROTECTION: c_int = 19;
/// `sysconf`: message queues support.
pub const _SC_MESSAGE_PASSING: c_int = 20;
/// `sysconf`: semaphores support.
pub const _SC_SEMAPHORES: c_int = 21;
/// `sysconf`: shared memory objects support.
pub const _SC_SHARED_MEMORY_OBJECTS: c_int = 22;
/// `sysconf`: max AIO operations in `lio_listio`.
pub const _SC_AIO_LISTIO_MAX: c_int = 23;
/// `sysconf`: max concurrent AIO operations.
pub const _SC_AIO_MAX: c_int = 24;
/// `sysconf`: max AIO priority delta.
pub const _SC_AIO_PRIO_DELTA_MAX: c_int = 25;
/// `sysconf`: max timer overrun count.
pub const _SC_DELAYTIMER_MAX: c_int = 26;
/// `sysconf`: max open message queues.
pub const _SC_MQ_OPEN_MAX: c_int = 27;
/// `sysconf`: max message queue priority.
pub const _SC_MQ_PRIO_MAX: c_int = 28;
/// `sysconf`: POSIX version.
pub const _SC_VERSION: c_int = 29;
/// `sysconf`: memory page size in bytes.
pub const _SC_PAGESIZE: c_int = 30;
/// `sysconf`: alias of `_SC_PAGESIZE`.
pub const _SC_PAGE_SIZE: c_int = 30;
/// `sysconf`: realtime signal count.
pub const _SC_RTSIG_MAX: c_int = 31;
/// `sysconf`: max semaphores per process.
pub const _SC_SEM_NSEMS_MAX: c_int = 32;
/// `sysconf`: max semaphore value.
pub const _SC_SEM_VALUE_MAX: c_int = 33;
/// `sysconf`: max queued signals.
pub const _SC_SIGQUEUE_MAX: c_int = 34;
/// `sysconf`: max timers per process.
pub const _SC_TIMER_MAX: c_int = 35;
/// `sysconf`: `bc` base max.
pub const _SC_BC_BASE_MAX: c_int = 36;
/// `sysconf`: `bc` dim max.
pub const _SC_BC_DIM_MAX: c_int = 37;
/// `sysconf`: `bc` scale max.
pub const _SC_BC_SCALE_MAX: c_int = 38;
/// `sysconf`: `bc` string max.
pub const _SC_BC_STRING_MAX: c_int = 39;
/// `sysconf`: collation weights max.
pub const _SC_COLL_WEIGHTS_MAX: c_int = 40;
/// `sysconf`: `expr` nesting max.
pub const _SC_EXPR_NEST_MAX: c_int = 42;
/// `sysconf`: max input line length.
pub const _SC_LINE_MAX: c_int = 43;
/// `sysconf`: regex duplicate max.
pub const _SC_RE_DUP_MAX: c_int = 44;
/// `sysconf`: POSIX.2 version.
pub const _SC_2_VERSION: c_int = 46;
/// `sysconf`: POSIX.2 C bind.
pub const _SC_2_C_BIND: c_int = 47;
/// `sysconf`: POSIX.2 C dev.
pub const _SC_2_C_DEV: c_int = 48;
/// `sysconf`: POSIX.2 Fortran dev.
pub const _SC_2_FORT_DEV: c_int = 49;
/// `sysconf`: POSIX.2 Fortran run.
pub const _SC_2_FORT_RUN: c_int = 50;
/// `sysconf`: POSIX.2 SW dev.
pub const _SC_2_SW_DEV: c_int = 51;
/// `sysconf`: POSIX.2 localedef.
pub const _SC_2_LOCALEDEF: c_int = 52;
/// `sysconf`: max `iovec` entries.
pub const _SC_IOV_MAX: c_int = 60;
/// `sysconf`: POSIX threads.
pub const _SC_THREADS: c_int = 67;
/// `sysconf`: thread-safe functions.
pub const _SC_THREAD_SAFE_FUNCTIONS: c_int = 68;
/// `sysconf`: `getgrgid_r` buffer hint.
pub const _SC_GETGR_R_SIZE_MAX: c_int = 69;
/// `sysconf`: `getpwuid_r` buffer hint.
pub const _SC_GETPW_R_SIZE_MAX: c_int = 70;
/// `sysconf`: max login name length.
pub const _SC_LOGIN_NAME_MAX: c_int = 71;
/// `sysconf`: max tty name length.
pub const _SC_TTY_NAME_MAX: c_int = 72;
/// `sysconf`: TLS key destructor iterations.
pub const _SC_THREAD_DESTRUCTOR_ITERATIONS: c_int = 73;
/// `sysconf`: max TLS keys.
pub const _SC_THREAD_KEYS_MAX: c_int = 74;
/// `sysconf`: minimum thread stack size.
pub const _SC_THREAD_STACK_MIN: c_int = 75;
/// `sysconf`: max threads.
pub const _SC_THREAD_THREADS_MAX: c_int = 76;
/// `sysconf`: thread stack address attr.
pub const _SC_THREAD_ATTR_STACKADDR: c_int = 77;
/// `sysconf`: thread stack size attr.
pub const _SC_THREAD_ATTR_STACKSIZE: c_int = 78;
/// `sysconf`: thread priority scheduling.
pub const _SC_THREAD_PRIORITY_SCHEDULING: c_int = 79;
/// `sysconf`: thread prio inherit.
pub const _SC_THREAD_PRIO_INHERIT: c_int = 80;
/// `sysconf`: thread prio protect.
pub const _SC_THREAD_PRIO_PROTECT: c_int = 81;
/// `sysconf`: thread process shared.
pub const _SC_THREAD_PROCESS_SHARED: c_int = 82;
/// `sysconf`: configured CPU count.
pub const _SC_NPROCESSORS_CONF: c_int = 83;
/// `sysconf`: online CPU count.
pub const _SC_NPROCESSORS_ONLN: c_int = 84;
/// `sysconf`: minimum alternate signal stack size (glibc `bits/confname.h`).
pub const _SC_MINSIGSTKSZ: c_int = 249;
/// `sysconf`: recommended alternate signal stack size (glibc `bits/confname.h`).
pub const _SC_SIGSTKSZ: c_int = 250;
/// `sysconf`: X/Open UUCP utilities (appended after `_SC_SIGSTKSZ`; not in older glibc).
pub const _SC_XOPEN_UUCP: c_int = 251;
/// `sysconf`: max `atexit` callbacks.
pub const _SC_ATEXIT_MAX: c_int = 87;
/// `sysconf`: X/Open version.
pub const _SC_XOPEN_VERSION: c_int = 89;
/// `sysconf`: X/Open UNIX option.
pub const _SC_XOPEN_UNIX: c_int = 91;
/// `sysconf`: X/Open crypt option.
pub const _SC_XOPEN_CRYPT: c_int = 92;
/// `sysconf`: X/Open enhanced i18n.
pub const _SC_XOPEN_ENH_I18N: c_int = 93;
/// `sysconf`: POSIX.2 char term.
pub const _SC_2_CHAR_TERM: c_int = 95;
/// `sysconf`: POSIX.2 UPE.
pub const _SC_2_UPE: c_int = 97;
/// `sysconf`: X/Open shared memory.
pub const _SC_XOPEN_SHM: c_int = 94;
/// `sysconf`: X/Open streams.
pub const _SC_XOPEN_STREAMS: c_int = 246;
/// `sysconf`: X/Open realtime.
pub const _SC_XOPEN_REALTIME: c_int = 130;
/// `sysconf`: X/Open realtime threads.
pub const _SC_XOPEN_REALTIME_THREADS: c_int = 131;
/// `sysconf`: advisory info.
pub const _SC_ADVISORY_INFO: c_int = 132;
/// `sysconf`: barriers.
pub const _SC_BARRIERS: c_int = 133;
/// `sysconf`: clock selection.
pub const _SC_CLOCK_SELECTION: c_int = 137;
/// `sysconf`: CPU time clocks.
pub const _SC_CPUTIME: c_int = 138;
/// `sysconf`: thread CPU time clocks.
pub const _SC_THREAD_CPUTIME: c_int = 139;
/// `sysconf`: monotonic clock.
pub const _SC_MONOTONIC_CLOCK: c_int = 149;
/// `sysconf`: rwlocks.
pub const _SC_READER_WRITER_LOCKS: c_int = 153;
/// `sysconf`: spinlocks.
pub const _SC_SPIN_LOCKS: c_int = 154;
/// `sysconf`: POSIX regexp.
pub const _SC_REGEXP: c_int = 155;
/// `sysconf`: POSIX shell.
pub const _SC_SHELL: c_int = 157;
/// `sysconf`: `posix_spawn`.
pub const _SC_SPAWN: c_int = 159;
/// `sysconf`: sporadic server.
pub const _SC_SPORADIC_SERVER: c_int = 160;
/// `sysconf`: thread sporadic server.
pub const _SC_THREAD_SPORADIC_SERVER: c_int = 161;
/// `sysconf`: timeouts.
pub const _SC_TIMEOUTS: c_int = 164;
/// `sysconf`: typed memory objects.
pub const _SC_TYPED_MEMORY_OBJECTS: c_int = 165;
/// `sysconf`: POSIX.2 PBS.
pub const _SC_2_PBS: c_int = 168;
/// `sysconf`: PBS accounting.
pub const _SC_2_PBS_ACCOUNTING: c_int = 169;
/// `sysconf`: PBS locate.
pub const _SC_2_PBS_LOCATE: c_int = 170;
/// `sysconf`: PBS message.
pub const _SC_2_PBS_MESSAGE: c_int = 171;
/// `sysconf`: PBS track.
pub const _SC_2_PBS_TRACK: c_int = 172;
/// `sysconf`: max symlink loops.
pub const _SC_SYMLOOP_MAX: c_int = 173;
/// `sysconf`: PBS checkpoint.
pub const _SC_2_PBS_CHECKPOINT: c_int = 175;
/// `sysconf`: host name max length.
pub const _SC_HOST_NAME_MAX: c_int = 180;
/// `sysconf`: trace.
pub const _SC_TRACE: c_int = 181;
/// `sysconf`: trace event filter.
pub const _SC_TRACE_EVENT_FILTER: c_int = 182;
/// `sysconf`: trace inherit.
pub const _SC_TRACE_INHERIT: c_int = 183;
/// `sysconf`: trace log.
pub const _SC_TRACE_LOG: c_int = 184;
/// `sysconf`: IPv6 support.
pub const _SC_IPV6: c_int = 235;
/// `sysconf`: raw sockets support.
pub const _SC_RAW_SOCKETS: c_int = 236;
/// `sysconf`: V7 ILP32 off32.
pub const _SC_V7_ILP32_OFF32: c_int = 237;
/// `sysconf`: V7 ILP32 offbig.
pub const _SC_V7_ILP32_OFFBIG: c_int = 238;
/// `sysconf`: V7 LP64 off64.
pub const _SC_V7_LP64_OFF64: c_int = 239;
/// `sysconf`: V7 LPBIG offbig.
pub const _SC_V7_LPBIG_OFFBIG: c_int = 240;
/// `sysconf`: sporadic server replenish max.
pub const _SC_SS_REPL_MAX: c_int = 241;
/// `sysconf`: trace event name max.
pub const _SC_TRACE_EVENT_NAME_MAX: c_int = 242;
/// `sysconf`: trace name max.
pub const _SC_TRACE_NAME_MAX: c_int = 243;
/// `sysconf`: trace sys max.
pub const _SC_TRACE_SYS_MAX: c_int = 244;
/// `sysconf`: trace user event max.
pub const _SC_TRACE_USER_EVENT_MAX: c_int = 245;
/// `sysconf`: thread robust prio inherit.
pub const _SC_THREAD_ROBUST_PRIO_INHERIT: c_int = 247;
/// `sysconf`: thread robust prio protect.
pub const _SC_THREAD_ROBUST_PRIO_PROTECT: c_int = 248;

c_data_object! {
    /// Process-wide environment (`environ`).
    ///
    /// The C runtime sets this before `main` runs. Environment mutators (`setenv`, `putenv`,
    /// `unsetenv`, `clearenv`) maintain it on the heap once modified.
    ///
    /// Exported as `__environ`, with `environ` and `_environ` naming the same object.
    #[allow(non_upper_case_globals)]
    pub static mut environ: *mut *mut c_char = zeroed(null_mut());
    strong = "__environ";
    weak = ["environ", "_environ"];
}

/// `getopt`: current option argument.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut optarg: *mut c_char = null_mut();

/// `getopt`: index of next `argv` element to process.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut optind: c_int = 1;

/// `getopt`: nonzero to print diagnostic errors.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut opterr: c_int = 1;

/// `getopt`: last unrecognized option character.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut optopt: c_int = 0;

static OPTPOS: AtomicUsize = AtomicUsize::new(1);

/// Returns the process ID of the calling process.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpid() -> pid_t {
    // SAFETY: `getpid` takes no arguments and cannot fail.
    let raw = unsafe { syscall0(nr::GETPID) };
    raw as pid_t
}

/// Returns the parent process ID.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getppid() -> pid_t {
    // SAFETY: `getppid` takes no arguments.
    unsafe { syscall0(nr::GETPPID) as pid_t }
}

/// Returns the calling thread ID (`gettid(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gettid() -> pid_t {
    // SAFETY: `gettid` takes no arguments.
    unsafe { syscall0(nr::GETTID) as pid_t }
}

/// Returns the real user ID.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getuid() -> uid_t {
    // SAFETY: `getuid` takes no arguments.
    unsafe { syscall0(nr::GETUID) as uid_t }
}

/// Returns the effective user ID.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn geteuid() -> uid_t {
    // SAFETY: `geteuid` takes no arguments.
    unsafe { syscall0(nr::GETEUID) as uid_t }
}

/// Returns the real group ID.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getgid() -> gid_t {
    // SAFETY: `getgid` takes no arguments.
    unsafe { syscall0(nr::GETGID) as gid_t }
}

/// Returns the effective group ID.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getegid() -> gid_t {
    // SAFETY: `getegid` takes no arguments.
    unsafe { syscall0(nr::GETEGID) as gid_t }
}

pub use crate::secure::issetugid;

/// Sets the user ID of the calling process.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setuid(uid: uid_t) -> c_int {
    crate::pthread::setxid(nr::SETUID, [uid as usize, 0, 0])
}

/// Sets the group ID of the calling process.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setgid(gid: gid_t) -> c_int {
    crate::pthread::setxid(nr::SETGID, [gid as usize, 0, 0])
}

/// Sets the effective user ID of the calling process (`seteuid(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn seteuid(uid: uid_t) -> c_int {
    if uid == u32::MAX {
        set_errno(EINVAL);
        return -1;
    }
    crate::pthread::setxid(
        nr::SETRESUID,
        [u32::MAX as usize, uid as usize, u32::MAX as usize],
    )
}

/// Sets the effective group ID of the calling process (`setegid(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setegid(gid: gid_t) -> c_int {
    if gid == u32::MAX {
        set_errno(EINVAL);
        return -1;
    }
    crate::pthread::setxid(
        nr::SETRESGID,
        [u32::MAX as usize, gid as usize, u32::MAX as usize],
    )
}

/// Sets real, effective, and saved user IDs (`setresuid(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setresuid(ruid: uid_t, euid: uid_t, suid: uid_t) -> c_int {
    crate::pthread::setxid(nr::SETRESUID, [ruid as usize, euid as usize, suid as usize])
}

/// Sets real, effective, and saved group IDs (`setresgid(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setresgid(rgid: gid_t, egid: gid_t, sgid: gid_t) -> c_int {
    crate::pthread::setxid(nr::SETRESGID, [rgid as usize, egid as usize, sgid as usize])
}

/// Gets real, effective, and saved user IDs (`getresuid(2)`).
///
/// # Safety
///
/// Non-null pointers must be writable `uid_t` locations.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getresuid(ruid: *mut uid_t, euid: *mut uid_t, suid: *mut uid_t) -> c_int {
    // SAFETY: kernel writes through the three optional out-pointers.
    crate::ret_c_int(unsafe {
        syscall3(nr::GETRESUID, ruid as usize, euid as usize, suid as usize)
    })
}

/// Gets real, effective, and saved group IDs (`getresgid(2)`).
///
/// # Safety
///
/// Non-null pointers must be writable `gid_t` locations.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getresgid(rgid: *mut gid_t, egid: *mut gid_t, sgid: *mut gid_t) -> c_int {
    // SAFETY: kernel writes through the three optional out-pointers.
    crate::ret_c_int(unsafe {
        syscall3(nr::GETRESGID, rgid as usize, egid as usize, sgid as usize)
    })
}

/// Disassociates parts of the process execution context (`unshare(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn unshare(flags: c_int) -> c_int {
    // SAFETY: kernel validates `flags`.
    crate::ret_c_int(unsafe { syscall1(nr::UNSHARE, flags as usize) })
}

/// Reassociates the calling thread with a namespace (`setns(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setns(fd: c_int, nstype: c_int) -> c_int {
    // SAFETY: kernel validates `fd` and `nstype`.
    crate::ret_c_int(unsafe { syscall2(nr::SETNS, fd as usize, nstype as usize) })
}

/// Sets real and effective user IDs (`setreuid(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setreuid(ruid: uid_t, euid: uid_t) -> c_int {
    crate::pthread::setxid(nr::SETREUID, [ruid as usize, euid as usize, 0])
}

/// Sets real and effective group IDs (`setregid(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setregid(rgid: gid_t, egid: gid_t) -> c_int {
    crate::pthread::setxid(nr::SETREGID, [rgid as usize, egid as usize, 0])
}

/// Returns the process group ID of `pid` (`0` for caller).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpgid(pid: pid_t) -> pid_t {
    // SAFETY: `getpgid` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::GETPGID, pid as usize) })
}

/// Sets the process group ID of `pid`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setpgid(pid: pid_t, pgid: pid_t) -> c_int {
    // SAFETY: `setpgid` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::SETPGID, pid as usize, pgid as usize) })
}

/// BSD `getpgrp` synonym that takes a pid argument (`__bsd_getpgrp`).
///
/// On Linux this ignores `pid` and returns the calling process group, matching
/// glibc's compatibility stub for the old BSD ABI.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __bsd_getpgrp(_pid: pid_t) -> pid_t {
    getpgrp()
}

/// Returns the process group ID of the calling process.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpgrp() -> pid_t {
    getpgid(0)
}

/// Creates a new session and returns its ID.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setsid() -> pid_t {
    // SAFETY: `setsid` takes no arguments.
    crate::ret_c_int(unsafe { syscall0(nr::SETSID) })
}

/// Returns the session ID of `pid` (`0` for caller).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getsid(pid: pid_t) -> pid_t {
    // SAFETY: `getsid` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::GETSID, pid as usize) })
}

/// Closes a file descriptor. Returns `0`, or `-1` with `errno` set.
///
/// # Safety
///
/// `fd` must not be owned concurrently by another caller assuming it remains open.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn close(fd: c_int) -> c_int {
    // SAFETY: `close` takes no pointer arguments and is a cancellation point.
    crate::ret_c_int(unsafe { crate::pthread::syscall_cp(nr::CLOSE, fd as usize, 0, 0, 0, 0, 0) })
}

/// Repositions the file offset. Returns the new offset, or `-1` with `errno` set.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lseek(fd: c_int, offset: off_t, whence: c_int) -> off_t {
    // SAFETY: `lseek` takes no pointer arguments.
    let raw = unsafe { syscall3(nr::LSEEK, fd as usize, offset as usize, whence as usize) };
    match decode(raw) {
        Ok(position) => position as off_t,
        Err(error) => {
            set_errno(error.0);
            -1
        }
    }
}

/// 64-bit alias (`lseek64`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lseek64(fd: c_int, offset: off_t, whence: c_int) -> off_t {
    lseek(fd, offset, whence)
}

/// Reads up to `count` bytes from `fd` into `buf`.
///
/// # Safety
///
/// `buf` must be valid for writes of `count` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn read(fd: c_int, buf: *mut c_void, count: size_t) -> ssize_t {
    if count > isize::MAX as usize {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: caller guarantees `buf` is writable for `count` bytes.
    let raw =
        unsafe { crate::pthread::syscall_cp(nr::READ, fd as usize, buf as usize, count, 0, 0, 0) };
    crate::ret_ssize(raw)
}

/// Writes up to `count` bytes from `buf` to `fd`.
///
/// # Safety
///
/// `buf` must be valid for reads of `count` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn write(fd: c_int, buf: *const c_void, count: size_t) -> ssize_t {
    if count > isize::MAX as usize {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: caller guarantees `buf` is readable for `count` bytes.
    let raw =
        unsafe { crate::pthread::syscall_cp(nr::WRITE, fd as usize, buf as usize, count, 0, 0, 0) };
    crate::ret_ssize(raw)
}

/// Reads from `fd` at `offset` without changing the file offset.
///
/// # Safety
///
/// `buf` must be valid for writes of `count` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pread(
    fd: c_int,
    buf: *mut c_void,
    count: size_t,
    offset: off_t,
) -> ssize_t {
    if count > isize::MAX as usize {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: caller guarantees `buf` is writable for `count` bytes.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::PREAD64,
            fd as usize,
            buf as usize,
            count,
            offset as usize,
            0,
            0,
        )
    };
    crate::ret_ssize(raw)
}

/// 64-bit alias (`pread64`).
///
/// # Safety
///
/// See [`pread`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pread64(
    fd: c_int,
    buf: *mut c_void,
    count: size_t,
    offset: off_t,
) -> ssize_t {
    // SAFETY: forwarded to `pread`.
    unsafe { pread(fd, buf, count, offset) }
}

/// Writes to `fd` at `offset` without changing the file offset.
///
/// # Safety
///
/// `buf` must be valid for reads of `count` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pwrite(
    fd: c_int,
    buf: *const c_void,
    count: size_t,
    offset: off_t,
) -> ssize_t {
    if count > isize::MAX as usize {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: caller guarantees `buf` is readable for `count` bytes.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::PWRITE64,
            fd as usize,
            buf as usize,
            count,
            offset as usize,
            0,
            0,
        )
    };
    crate::ret_ssize(raw)
}

/// 64-bit alias (`pwrite64`).
///
/// # Safety
///
/// See [`pwrite`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pwrite64(
    fd: c_int,
    buf: *const c_void,
    count: size_t,
    offset: off_t,
) -> ssize_t {
    // SAFETY: forwarded to `pwrite`.
    unsafe { pwrite(fd, buf, count, offset) }
}

/// Duplicates open file descriptor `oldfd` to the lowest unused descriptor.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn dup(oldfd: c_int) -> c_int {
    // SAFETY: `dup` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::DUP, oldfd as usize) })
}

/// Duplicates `oldfd` onto `newfd` with `flags` (`O_CLOEXEC`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn dup3(oldfd: c_int, newfd: c_int, flags: c_int) -> c_int {
    // SAFETY: `dup3` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall3(nr::DUP3, oldfd as usize, newfd as usize, flags as usize) })
}

/// Duplicates `oldfd` onto `newfd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn dup2(oldfd: c_int, newfd: c_int) -> c_int {
    if oldfd == newfd {
        // Linux: `dup2(fd, fd)` is a validity check that leaves `FD_CLOEXEC`
        // alone. Clearing it here would make a close-on-exec descriptor
        // inheritable from a mere probe.
        // SAFETY: `F_GETFD` takes no variadic arguments.
        if unsafe { fcntl(oldfd, crate::fcntl::F_GETFD) } < 0 {
            return -1;
        }
        return newfd;
    }
    dup3(oldfd, newfd, 0)
}

/// Creates a pipe with flags (`O_CLOEXEC`, `O_NONBLOCK`).
///
/// # Safety
///
/// `pipefd` must be valid for writing two `c_int` values.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pipe2(pipefd: *mut c_int, flags: c_int) -> c_int {
    if pipefd.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: `pipefd` is non-null and writable for 2 `c_int`s.
    let raw = unsafe { syscall2(nr::PIPE2, pipefd as usize, flags as usize) };
    crate::ret_c_int(raw)
}

/// Creates a unidirectional pipe (`pipe2(pipefd, 0)`).
///
/// # Safety
///
/// `pipefd` must be valid for writing two `c_int` values.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pipe(pipefd: *mut c_int) -> c_int {
    // SAFETY: forwarded to `pipe2`.
    unsafe { pipe2(pipefd, 0) }
}

/// Tests whether `fd` refers to a terminal.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isatty(fd: c_int) -> c_int {
    let mut termios_buf = [0u8; 64];
    let saved = crate::errno::get_errno();
    // SAFETY: `termios_buf` is large enough for Linux `struct termios` / `termios2`.
    let rc = unsafe { ioctl(fd, TCGETS, termios_buf.as_mut_ptr()) };
    if rc == 0 {
        1
    } else {
        set_errno(saved);
        0
    }
}

/// Writes the current working directory into `buf` (up to `size` bytes).
///
/// # Safety
///
/// If `buf` is non-null, it must be writable for `size` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getcwd(buf: *mut c_char, size: size_t) -> *mut c_char {
    if buf.is_null() {
        let cap = if size == 0 { 4096 } else { size };
        let mem = crate::malloc::malloc(cap).cast::<c_char>();
        if mem.is_null() {
            return null_mut();
        }
        // SAFETY: `mem` is writable for `cap` bytes.
        let raw = unsafe { syscall2(nr::GETCWD, mem as usize, cap) };
        return match decode(raw) {
            Ok(_) => mem,
            Err(err) => {
                // SAFETY: `mem` came from `malloc`.
                unsafe { crate::malloc::free(mem.cast()) };
                set_errno(err.0);
                null_mut()
            }
        };
    }
    if size == 0 {
        set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `buf` is non-null and writable for `size` bytes.
    let raw = unsafe { syscall2(nr::GETCWD, buf as usize, size) };
    match decode(raw) {
        Ok(_) => buf,
        Err(err) => {
            set_errno(err.0);
            null_mut()
        }
    }
}

/// `PATH_MAX` from `<linux/limits.h>`.
const PATH_MAX: usize = 4096;

/// Legacy BSD `getwd`: the working directory is copied to `buf`, which must hold
/// `PATH_MAX` bytes; on failure an error message (at most 1024 bytes, as in
/// glibc) is left in `buf` and NULL is returned.
///
/// # Safety
///
/// `buf` must be null or writable for `PATH_MAX` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getwd(buf: *mut c_char) -> *mut c_char {
    if buf.is_null() {
        set_errno(EINVAL);
        return null_mut();
    }
    let mut tmp = [0 as c_char; PATH_MAX];
    // SAFETY: `tmp` is writable for `PATH_MAX` bytes.
    if unsafe { getcwd(tmp.as_mut_ptr(), PATH_MAX) }.is_null() {
        let err = get_errno();
        // SAFETY: `buf` holds `PATH_MAX >= 1024` bytes per the contract.
        unsafe { crate::string::__xpg_strerror_r(err, buf, 1024) };
        set_errno(err);
        return null_mut();
    }
    // SAFETY: the kernel NUL-terminated `tmp` within `PATH_MAX` bytes, which `buf` holds.
    unsafe { crate::string::strcpy(buf, tmp.as_ptr()) }
}

/// Changes the current working directory to `path`.
///
/// # Safety
///
/// `path` must point to a readable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn chdir(path: *const c_char) -> c_int {
    // SAFETY: kernel validates `path`.
    crate::ret_c_int(unsafe { syscall1(nr::CHDIR, path as usize) })
}

/// Changes the current working directory to open directory descriptor `fd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fchdir(fd: c_int) -> c_int {
    // SAFETY: `fchdir` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::FCHDIR, fd as usize) })
}

/// Removes directory entry `pathname` relative to `dirfd`.
///
/// # Safety
///
/// `pathname` must point to a readable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int {
    // SAFETY: kernel validates `pathname`.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::UNLINKAT,
            dirfd as usize,
            pathname as usize,
            flags as usize,
        )
    })
}

/// Unlinks `pathname`.
///
/// # Safety
///
/// `pathname` must point to a readable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn unlink(pathname: *const c_char) -> c_int {
    // SAFETY: forwarded to `unlinkat`.
    unsafe { unlinkat(AT_FDCWD, pathname, 0) }
}

/// Removes an empty directory `pathname`.
///
/// # Safety
///
/// `pathname` must point to a readable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rmdir(pathname: *const c_char) -> c_int {
    // SAFETY: forwarded to `unlinkat` with `AT_REMOVEDIR`.
    unsafe { unlinkat(AT_FDCWD, pathname, AT_REMOVEDIR) }
}

/// Creates a hard link relative to directory descriptors.
///
/// # Safety
///
/// `oldpath` and `newpath` must point to readable NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn linkat(
    olddirfd: c_int,
    oldpath: *const c_char,
    newdirfd: c_int,
    newpath: *const c_char,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel validates pointers.
    let raw = unsafe {
        pure_syscall::syscall5(
            nr::LINKAT,
            olddirfd as usize,
            oldpath as usize,
            newdirfd as usize,
            newpath as usize,
            flags as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Creates a hard link `newpath` to `oldpath`.
///
/// # Safety
///
/// `oldpath` and `newpath` must point to readable NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn link(oldpath: *const c_char, newpath: *const c_char) -> c_int {
    // SAFETY: forwarded to `linkat`.
    unsafe { linkat(AT_FDCWD, oldpath, AT_FDCWD, newpath, 0) }
}

/// Creates a symbolic link relative to `newdirfd`.
///
/// # Safety
///
/// `target` and `linkpath` must point to readable NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn symlinkat(
    target: *const c_char,
    newdirfd: c_int,
    linkpath: *const c_char,
) -> c_int {
    // SAFETY: kernel validates pointers.
    let raw = unsafe {
        syscall3(
            nr::SYMLINKAT,
            target as usize,
            newdirfd as usize,
            linkpath as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Creates a symbolic link `linkpath` pointing to `target`.
///
/// # Safety
///
/// `target` and `linkpath` must point to readable NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn symlink(target: *const c_char, linkpath: *const c_char) -> c_int {
    // SAFETY: forwarded to `symlinkat`.
    unsafe { symlinkat(target, AT_FDCWD, linkpath) }
}

/// Reads the target of symbolic link `pathname` relative to `dirfd`.
///
/// # Safety
///
/// `pathname` must be NUL-terminated; `buf` must be writable for `bufsiz` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn readlinkat(
    dirfd: c_int,
    pathname: *const c_char,
    buf: *mut c_char,
    bufsiz: size_t,
) -> ssize_t {
    // SAFETY: kernel checks pointers and writes at most `bufsiz` bytes.
    let raw = unsafe {
        syscall4(
            nr::READLINKAT,
            dirfd as usize,
            pathname as usize,
            buf as usize,
            bufsiz,
        )
    };
    crate::ret_ssize(raw)
}

/// Reads the target of symbolic link `pathname`.
///
/// # Safety
///
/// `pathname` must be NUL-terminated; `buf` must be writable for `bufsiz` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn readlink(
    pathname: *const c_char,
    buf: *mut c_char,
    bufsiz: size_t,
) -> ssize_t {
    // SAFETY: forwarded to `readlinkat`.
    unsafe { readlinkat(AT_FDCWD, pathname, buf, bufsiz) }
}

/// Flags that `faccessat(3)` / `faccessat2(2)` accept on Linux.
const FACCESSAT_FLAGS: c_int = AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH;

/// Checks file accessibility relative to `dirfd`.
///
/// Uses `faccessat2(2)` so `AT_EACCESS` / `AT_SYMLINK_NOFOLLOW` / `AT_EMPTY_PATH`
/// are honoured. On kernels without that syscall, falls back carefully: plain
/// checks use `faccessat(2)`; `AT_SYMLINK_NOFOLLOW` is emulated with
/// `O_PATH|O_NOFOLLOW`; remaining flag-only cases keep the historical
/// `faccessat(2)` path (which ignores flags) rather than inventing new
/// credential switching.
///
/// # Safety
///
/// `pathname` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn faccessat(
    dirfd: c_int,
    pathname: *const c_char,
    mode: c_int,
    flags: c_int,
) -> c_int {
    if flags & !FACCESSAT_FLAGS != 0 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: kernel validates `pathname`.
    let raw = unsafe {
        syscall4(
            nr::FACCESSAT2,
            dirfd as usize,
            pathname as usize,
            mode as usize,
            flags as usize,
        )
    };
    if raw != -(ENOSYS as isize) {
        return crate::ret_c_int(raw);
    }
    if flags == 0 {
        // SAFETY: kernel validates `pathname`; flags ignored by design here.
        let raw = unsafe {
            syscall4(
                nr::FACCESSAT,
                dirfd as usize,
                pathname as usize,
                mode as usize,
                0,
            )
        };
        return crate::ret_c_int(raw);
    }
    // SAFETY: same caller contract on `pathname`.
    unsafe { faccessat_fallback(dirfd, pathname, mode, flags) }
}

/// Emulate flagged `faccessat` on kernels that lack `faccessat2`.
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string.
unsafe fn faccessat_fallback(
    dirfd: c_int,
    pathname: *const c_char,
    mode: c_int,
    flags: c_int,
) -> c_int {
    let empty_path = flags & AT_EMPTY_PATH != 0
        && !pathname.is_null()
        // SAFETY: `pathname` is NUL-terminated per caller contract.
        && unsafe { *pathname } == 0;
    if empty_path {
        if dirfd < 0 {
            set_errno(EINVAL);
            return -1;
        }
        // Mode-bit checks ignore ACLs / file capabilities. Prefer fail-closed
        // `ENOSYS` over a forged allow when `faccessat2` is unavailable —
        // unless euid/egid already equal ruid/rgid (`AT_EACCESS` is then a no-op).
        if flags & AT_EACCESS != 0 && (geteuid() != getuid() || getegid() != getgid()) {
            set_errno(ENOSYS);
            return -1;
        }
        // `/proc/self/fd/N` + plain `faccessat` follows the proc symlink, so
        // `AT_SYMLINK_NOFOLLOW` would check the target. `fstat` the fd itself
        // instead (honours an `O_PATH|O_NOFOLLOW` open). Mode bits ignore
        // ACLs — fail closed for R/W/X (same as the non-empty NOFOLLOW path).
        if flags & AT_SYMLINK_NOFOLLOW != 0 {
            if (mode & 0o7) != 0 {
                set_errno(ENOSYS);
                return -1;
            }
            let mut st = crate::sys::stat::stat::default();
            // SAFETY: `dirfd` is open; `st` is a local buffer.
            if unsafe { crate::sys::stat::fstat(dirfd, &mut st) } != 0 {
                return -1;
            }
            return access_mode_against_stat(&st, mode, getuid(), getgid());
        }
        let name = purelibc_core::fcntl::FdFilename::new(dirfd as u32);
        // SAFETY: `name` is a NUL-terminated `/proc/self/fd/<dirfd>` path.
        let raw = unsafe {
            syscall4(
                nr::FACCESSAT,
                AT_FDCWD as usize,
                name.as_c_str().as_ptr() as usize,
                mode as usize,
                0,
            )
        };
        return crate::ret_c_int(raw);
    }

    if flags & AT_SYMLINK_NOFOLLOW != 0 {
        // Do not re-check via `/proc/self/fd/N` with flags 0: that follows the
        // proc symlink and can test the target instead of the final component.
        // Open the final component without following, then permission-check the
        // inode we actually opened.
        // SAFETY: open the final component without following a trailing symlink.
        let pathfd = unsafe {
            crate::fcntl::openat_raw(dirfd, pathname, O_PATH | O_NOFOLLOW | O_CLOEXEC, 0)
        };
        if pathfd < 0 {
            return -1;
        }
        let mut st = crate::sys::stat::stat::default();
        // SAFETY: empty path + `AT_EMPTY_PATH` stats `pathfd` itself.
        let st_rc =
            unsafe { crate::sys::stat::fstatat(pathfd, c"".as_ptr(), &mut st, AT_EMPTY_PATH) };
        // SAFETY: `pathfd` was opened above; keep access/`fstatat` errno.
        let _ = unsafe { syscall1(nr::CLOSE, pathfd as usize) };
        if st_rc != 0 {
            return -1;
        }
        // Mode bits ignore ACLs/capabilities. Without `faccessat2`, any R/W/X
        // check can forge allow under a denying ACL — fail closed. `F_OK`
        // (existence) is still answered from the inode we opened. When
        // euid/egid == ruid/rgid, `AT_EACCESS` does not change the check.
        let eaccess_mismatch =
            flags & AT_EACCESS != 0 && (geteuid() != getuid() || getegid() != getgid());
        if eaccess_mismatch || (mode & 0o7) != 0 {
            set_errno(ENOSYS);
            return -1;
        }
        return access_mode_against_stat(&st, mode, getuid(), getgid());
    }

    // Old `faccessat` ignores `AT_EACCESS` and checks the real uid/gid. After
    // `seteuid(nobody)` with real uid 0 that wrongly allows access. Prefer
    // fail-closed `ENOSYS` over a forged allow (do not invent setuid dances).
    // When effective IDs already equal real IDs, `AT_EACCESS` is a no-op
    // relative to the historical check — safe to use plain `faccessat`
    // (covers Docker/root and qemu guests without `faccessat2`).
    let flags = if flags & AT_EACCESS != 0 {
        if geteuid() != getuid() || getegid() != getgid() {
            set_errno(ENOSYS);
            return -1;
        }
        flags & !AT_EACCESS
    } else {
        flags
    };
    if flags != 0 {
        // Remaining flags (e.g. `AT_SYMLINK_NOFOLLOW`) need their own paths.
        // SAFETY: same caller contract; `AT_EACCESS` already stripped.
        return unsafe { faccessat_fallback(dirfd, pathname, mode, flags) };
    }
    // Residual: historical real-uid check (equivalent to euid when equal).
    // SAFETY: kernel validates `pathname`.
    let raw = unsafe {
        syscall4(
            nr::FACCESSAT,
            dirfd as usize,
            pathname as usize,
            mode as usize,
            0,
        )
    };
    crate::ret_c_int(raw)
}

/// Permission check against an already-stat'd inode (F_OK / R_OK / W_OK / X_OK).
fn access_mode_against_stat(
    st: &crate::sys::stat::stat,
    mode: c_int,
    uid: uid_t,
    gid: gid_t,
) -> c_int {
    const R_W_X: c_int = 0o7;
    let need = mode & R_W_X;
    if need == 0 {
        return 0;
    }
    let st_mode = st.st_mode as c_int;
    if uid == 0 && (need & 0o1 == 0 || st_mode & 0o111 != 0) {
        return 0;
    }
    let granted = if uid == st.st_uid {
        (st_mode & (need << 6)) >> 6
    } else if gid == st.st_gid {
        (st_mode & (need << 3)) >> 3
    } else {
        // Fail closed when supplementary groups cannot be read: falling through
        // to "other" can forge allow if other is broader than group.
        match group_member_checked(st.st_gid) {
            Some(true) => (st_mode & (need << 3)) >> 3,
            Some(false) => st_mode & need,
            None => {
                set_errno(EACCES);
                return -1;
            }
        }
    };
    if granted == need {
        return 0;
    }
    set_errno(EACCES);
    -1
}

/// Checks accessibility of `pathname` using real UID/GID.
///
/// # Safety
///
/// `pathname` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn access(pathname: *const c_char, mode: c_int) -> c_int {
    // SAFETY: forwarded to `faccessat`.
    unsafe { faccessat(AT_FDCWD, pathname, mode, 0) }
}

/// Changes ownership of `pathname` relative to `dirfd`.
///
/// # Safety
///
/// `pathname` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fchownat(
    dirfd: c_int,
    pathname: *const c_char,
    owner: uid_t,
    group: gid_t,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel validates `pathname`.
    let raw = unsafe {
        pure_syscall::syscall5(
            nr::FCHOWNAT,
            dirfd as usize,
            pathname as usize,
            owner as usize,
            group as usize,
            flags as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Changes ownership of `pathname`, following symlinks.
///
/// # Safety
///
/// `pathname` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn chown(pathname: *const c_char, owner: uid_t, group: gid_t) -> c_int {
    // SAFETY: forwarded to `fchownat`.
    unsafe { fchownat(AT_FDCWD, pathname, owner, group, 0) }
}

/// Changes ownership of `pathname`, without following symlinks.
///
/// # Safety
///
/// `pathname` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lchown(pathname: *const c_char, owner: uid_t, group: gid_t) -> c_int {
    // SAFETY: forwarded to `fchownat` with `AT_SYMLINK_NOFOLLOW`.
    unsafe {
        fchownat(
            AT_FDCWD,
            pathname,
            owner,
            group,
            crate::fcntl::AT_SYMLINK_NOFOLLOW,
        )
    }
}

/// Changes ownership of open descriptor `fd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fchown(fd: c_int, owner: uid_t, group: gid_t) -> c_int {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `fchown` takes no pointer arguments.
        crate::ret_c_int(unsafe {
            syscall3(nr::FCHOWN, fd as usize, owner as usize, group as usize)
        })
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: empty NUL string with `AT_EMPTY_PATH` operates directly on `fd`.
        unsafe { fchownat(fd, c"".as_ptr(), owner, group, crate::fcntl::AT_EMPTY_PATH) }
    }
}

/// Truncates `path` to `length` bytes.
///
/// # Safety
///
/// `path` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn truncate(path: *const c_char, length: off_t) -> c_int {
    // SAFETY: kernel validates `path`.
    crate::ret_c_int(unsafe { syscall2(nr::TRUNCATE, path as usize, length as usize) })
}

/// 64-bit alias (`truncate64`).
///
/// # Safety
///
/// See [`truncate`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn truncate64(path: *const c_char, length: off_t) -> c_int {
    // SAFETY: forwarded to `truncate`.
    unsafe { truncate(path, length) }
}

/// Truncates open file `fd` to `length` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ftruncate(fd: c_int, length: off_t) -> c_int {
    // SAFETY: `ftruncate` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::FTRUNCATE, fd as usize, length as usize) })
}

/// 64-bit alias (`ftruncate64`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ftruncate64(fd: c_int, length: off_t) -> c_int {
    ftruncate(fd, length)
}

/// Flushes file data and metadata to disk.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fsync(fd: c_int) -> c_int {
    // SAFETY: `fsync` takes no pointer arguments and is a cancellation point.
    crate::ret_c_int(unsafe { crate::pthread::syscall_cp(nr::FSYNC, fd as usize, 0, 0, 0, 0, 0) })
}

/// Flushes file data to disk.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fdatasync(fd: c_int) -> c_int {
    // SAFETY: `fdatasync` takes no pointer arguments and is a cancellation point.
    crate::ret_c_int(unsafe {
        crate::pthread::syscall_cp(nr::FDATASYNC, fd as usize, 0, 0, 0, 0, 0)
    })
}

/// Acquires process-wide libc locks **except** pthread `REGISTRY` (and `DL_LOCK`,
/// which the caller already holds).
///
/// Full fork order (load-bearing):
/// 1. block signals
/// 2. `DL_LOCK`
/// 3. `REGISTRY` (before HEAP: `drain_retired` / pthread paths nest REGISTRY→HEAP)
/// 4. module locks that nest `module → HEAP` (`ENV_LOCK`, `TZ_STATE`, netdb, …)
/// 5. `HEAP` last — it is a leaf lock; acquiring it earlier ABBA-deadlocks against
///    `setenv`/`tzset`/`getpwent`/… that allocate while holding their module lock
// Cancel state saved for the forking thread across the library-lock bundle.
static FORK_BUNDLE_CANCEL_PREV: core::sync::atomic::AtomicI32 =
    core::sync::atomic::AtomicI32::new(0);

fn acquire_library_locks_after_registry() {
    // Disable async cancel for the whole bundle so a cancel cannot orphan any
    // module `lock_raw` (pwd/grp/shadow/netdb/nss/…).
    let prev = crate::pthread::cancel_disable_swap();
    FORK_BUNDLE_CANCEL_PREV.store(prev, core::sync::atomic::Ordering::Release);
    crate::stdio::lock_for_fork();
    crate::stdlib::lock_for_fork();
    crate::netdb::lock_for_fork();
    crate::pwd::lock_for_fork();
    crate::grp::lock_for_fork();
    crate::shadow::lock_for_fork();
    crate::nss::lock_for_fork();
    crate::search::lock_for_fork();
    crate::semaphore::lock_for_fork();
    crate::syslog::lock_for_fork();
    crate::mntent::lock_for_fork();
    crate::utmpx::lock_for_fork();
    crate::time::lock_for_fork();
    // Innermost: every path that nests `module → HEAP` must precede this.
    purelibc_alloc::lock_heap_for_fork();
}

/// Releases locks acquired by [`acquire_library_locks_after_registry`] (not REGISTRY/DL).
///
/// # Safety
///
/// Caller must hold those locks.
unsafe fn release_library_locks_before_registry() {
    // SAFETY: reverse of `acquire_library_locks_after_registry` (HEAP first).
    unsafe {
        purelibc_alloc::unlock_heap_for_fork();
        crate::time::unlock_for_fork();
        crate::utmpx::unlock_for_fork();
        crate::mntent::unlock_for_fork();
        crate::syslog::unlock_for_fork();
        crate::semaphore::unlock_for_fork();
        crate::search::unlock_for_fork();
        crate::nss::unlock_for_fork();
        crate::shadow::unlock_for_fork();
        crate::grp::unlock_for_fork();
        crate::pwd::unlock_for_fork();
        crate::netdb::unlock_for_fork();
        crate::stdlib::unlock_for_fork();
        crate::stdio::unlock_for_fork();
    }
    crate::pthread::cancel_restore(
        FORK_BUNDLE_CANCEL_PREV.load(core::sync::atomic::Ordering::Acquire),
    );
}

/// Creates the child process (`clone(SIGCHLD)`); returns the raw result.
/// Callers block every signal first so no handler sees the half-initialised child.
fn clone_process() -> isize {
    // SAFETY: creating a child process via `clone(SIGCHLD)` shares no user pointers.
    unsafe { pure_syscall::syscall5(nr::CLONE, SIGCHLD as usize, 0, 0, 0, 0) }
}

/// Forks without running `pthread_atfork` handlers or resetting library
/// locks (`_Fork`, async-signal-safe). The child starts with no robust
/// mutexes, as the kernel cleared its robust list.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[allow(non_snake_case)]
pub extern "C" fn _Fork() -> pid_t {
    let old_mask = crate::signal::block_all_signals_raw();
    let raw = clone_process();
    if raw == 0 {
        crate::pthread::reset_robust_list_after_fork();
    }
    crate::signal::set_signal_mask_raw(old_mask);
    crate::ret_c_int(raw)
}

#[inline(never)]
fn fork_with_atfork() -> pid_t {
    let mut handlers = [crate::pthread::AtforkEntry::EMPTY; crate::pthread::MAX_ATFORK_HANDLERS];
    let n = crate::pthread::snapshot_atfork(&mut handlers);
    for entry in handlers[..n].iter().rev() {
        if let Some(prepare) = entry.prepare {
            // SAFETY: registered `pthread_atfork` prepare callback is a valid C function pointer.
            unsafe { prepare() };
        }
    }
    let old_mask = crate::signal::block_all_signals_raw();
    // Hold `ATFORK_HANDLERS` across `clone` so the child never inherits it locked
    // from a concurrent `pthread_atfork` (same bundling rule as every other libc lock).
    crate::pthread::lock_atfork_for_fork();
    // Order: DL_LOCK → REGISTRY → module locks → HEAP (HEAP last / leaf).
    crate::dlfcn::lock_for_fork();
    let mut reg_guard = crate::pthread::lock_registry_for_fork();
    acquire_library_locks_after_registry();
    let raw = clone_process();
    if raw == 0 {
        reg_guard.reset_child();
        // Unlock reverse of acquire: HEAP → modules → REGISTRY → DL_LOCK → ATFORK.
        // SAFETY: locks acquired above.
        unsafe { release_library_locks_before_registry() };
        drop(reg_guard);
        // SAFETY: `DL_LOCK` still held.
        unsafe { crate::dlfcn::unlock_for_fork() };
        // SAFETY: `ATFORK_HANDLERS` still held.
        unsafe { crate::pthread::unlock_atfork_for_fork() };
        // Sole thread in the child: clear inherited per-FILE lock owners and any
        // stuck `MAIN_MODULE_GATE` mid-init from a vanished parent thread.
        crate::stdio::reset_file_locks_after_fork();
        crate::dlfcn::reset_after_fork_child();
        // Drop sticky `__res_state` slots that belonged to vanished parent threads.
        crate::resolv::sticky_res_reset_after_fork_child();
        // Run child handlers under the fork-blocked mask (glibc/musl), then restore.
        for entry in &handlers[..n] {
            if let Some(child) = entry.child {
                // SAFETY: registered `pthread_atfork` child callback is a valid C function pointer.
                unsafe { child() };
            }
        }
        crate::signal::set_signal_mask_raw(old_mask);
        return 0;
    }
    // SAFETY: locks acquired above.
    unsafe { release_library_locks_before_registry() };
    drop(reg_guard);
    // SAFETY: `DL_LOCK` still held.
    unsafe { crate::dlfcn::unlock_for_fork() };
    // SAFETY: `ATFORK_HANDLERS` still held.
    unsafe { crate::pthread::unlock_atfork_for_fork() };
    // Parent handlers run on success *and* on `clone` failure so user locks
    // taken in prepare are always released (glibc/musl behavior). Keep the
    // fork-blocked mask until after these handlers complete.
    for entry in &handlers[..n] {
        if let Some(parent) = entry.parent {
            // SAFETY: registered `pthread_atfork` parent callback is a valid C function pointer.
            unsafe { parent() };
        }
    }
    crate::signal::set_signal_mask_raw(old_mask);
    if raw < 0 {
        return crate::ret_c_int(raw);
    }
    raw as pid_t
}

/// Forks the calling process (`fork(2)`), running registered `pthread_atfork` handlers.
///
/// Always snapshots the atfork table under its lock (even when empty) so a
/// `pthread_atfork` that races with a stale `ATFORK_LEN == 0` check cannot be
/// skipped entirely. Handlers registered after the snapshot remain a POSIX-
/// acknowledged race.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fork() -> pid_t {
    fork_with_atfork()
}

c_function_alias! {
    "__fork" => fork,
}

/// Replaces the current process image (`execve(2)`).
///
/// # Safety
///
/// `pathname`, `argv`, and `envp` must be valid NUL-terminated / NULL-terminated arrays.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execve(
    pathname: *const c_char,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    // SAFETY: kernel reads `pathname`, `argv`, and `envp` per caller's contract.
    let raw = unsafe { syscall3(nr::EXECVE, pathname as usize, argv as usize, envp as usize) };
    crate::ret_c_int(raw)
}

/// Executes the program referred to by file descriptor `fd` (`fexecve(3)`).
///
/// # Safety
///
/// `argv` and `envp` must be valid NULL-terminated pointer arrays.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fexecve(
    fd: c_int,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    // SAFETY: `c""` is a valid empty NUL-terminated string; kernel reads `argv` and `envp`.
    let raw = unsafe {
        pure_syscall::syscall5(
            nr::EXECVEAT,
            fd as usize,
            c"".as_ptr() as usize,
            argv as usize,
            envp as usize,
            crate::fcntl::AT_EMPTY_PATH as usize,
        )
    };
    // No `/proc/self/fd/<fd>` fallback: that path is a classic FD/path TOCTOU
    // against `execveat(AT_EMPTY_PATH)`. Kernels without `execveat` get ENOSYS.
    if let Err(err) = decode(raw) {
        set_errno(err.0);
    }
    -1
}

/// Executes `pathname` with `argv` and the current `environ`.
///
/// # Safety
///
/// `pathname` and `argv` must be valid C string / NULL-terminated pointer array.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execv(pathname: *const c_char, argv: *const *mut c_char) -> c_int {
    // SAFETY: `environ` is NULL-terminated; `pathname`/`argv` validated by caller.
    unsafe { execve(pathname, argv, environ) }
}

/// Executes `file` (searching `PATH` if it contains no `'/'`) with `argv` and `envp`.
///
/// # Safety
///
/// `file`, `argv`, and `envp` must be valid C string / NULL-terminated pointer arrays.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execvpe(
    file: *const c_char,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    if file.is_null() || argv.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: nothing replaces `PATH` while this thread searches it, and the
    // remaining pointers are valid per the caller's contract.
    if let Some(err) = unsafe { execvpe_raw(file, argv, envp, exec_search_path(), true) } {
        set_errno(err);
    }
    -1
}

/// The `PATH` search list for `execvp`-style calls: `$PATH`, or `_CS_PATH` when
/// it is unset. Under secure execution (setuid, `AT_SECURE`) the caller's
/// `PATH` is ignored in favour of `_CS_PATH`.
///
/// # Safety
///
/// `PATH` must not be replaced (`setenv`, `putenv`, `unsetenv`, `clearenv`)
/// while the returned slice is in use.
pub(crate) unsafe fn exec_search_path<'a>() -> &'a [u8] {
    if crate::secure::is_secure_execution() {
        return purelibc_core::exec::CS_PATH;
    }
    // SAFETY: the literal is NUL-terminated.
    let path = unsafe { crate::stdlib::getenv(c"PATH".as_ptr()) };
    if path.is_null() {
        purelibc_core::exec::CS_PATH
    } else {
        // SAFETY: `getenv` returns a NUL-terminated value that stays live per
        // this function's contract.
        unsafe { CStr::from_ptr(path) }.to_bytes()
    }
}

/// Raw `execve(2)`: returns the error it failed with and never touches `errno`.
///
/// # Safety
///
/// As for [`execve`].
pub(crate) unsafe fn execve_raw(
    path: *const c_char,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    // SAFETY: the kernel reads `path`, `argv`, and `envp` per the caller's contract.
    let raw = unsafe { syscall3(nr::EXECVE, path as usize, argv as usize, envp as usize) };
    decode(raw).map_or_else(|e| e.0, |_| 0)
}

/// glibc's `maybe_script_execute`: runs `file` with `_PATH_BSHELL`, handing it
/// `argv[1..]`. Returns the error the shell's `execve` failed with, or `E2BIG`
/// for an argument count of `INT_MAX - 1` or more. Never touches `errno`.
///
/// # Safety
///
/// `file` must be NUL-terminated and `argv`/`envp` valid for `execve`.
unsafe fn script_execute_raw(
    file: *const c_char,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    const LOCAL_SLOTS: usize = 256;
    let mut argc = 0usize;
    // SAFETY: `argv` is NULL-terminated.
    while !unsafe { *argv.add(argc) }.is_null() {
        if argc == c_int::MAX as usize - 1 {
            return crate::errno::E2BIG;
        }
        argc += 1;
    }
    let len = if argc > 1 { argc + 2 } else { 3 };
    let mut local = [null_mut::<c_char>(); LOCAL_SLOTS];
    let bytes = len * core::mem::size_of::<*mut c_char>();
    let (slots, mapped) = if len <= LOCAL_SLOTS {
        (local.as_mut_ptr(), false)
    } else {
        // SAFETY: anonymous private mapping; no user pointers are passed.
        let raw = unsafe {
            pure_syscall::syscall6(
                nr::MMAP,
                0,
                bytes,
                (crate::sys::mman::PROT_READ | crate::sys::mman::PROT_WRITE) as usize,
                (crate::sys::mman::MAP_PRIVATE | crate::sys::mman::MAP_ANONYMOUS) as usize,
                usize::MAX,
                0,
            )
        };
        match decode(raw) {
            Ok(addr) => (core::ptr::with_exposed_provenance_mut(addr), true),
            Err(e) => return e.0,
        }
    };
    // SAFETY: `slots` is writable for `len` pointers and nothing else aliases it.
    let new_argv = unsafe { core::slice::from_raw_parts_mut(slots, len) };
    new_argv[0] = c"/bin/sh".as_ptr().cast_mut();
    new_argv[1] = file.cast_mut();
    if argc > 1 {
        for (i, slot) in new_argv[2..].iter_mut().enumerate() {
            // SAFETY: `argv[1..=argc]` is readable (its last entry is the NULL).
            *slot = unsafe { *argv.add(i + 1) };
        }
    } else {
        new_argv[2] = null_mut();
    }
    // SAFETY: `new_argv` is NULL-terminated; `envp` per the caller's contract.
    let err = unsafe { execve_raw(new_argv[0], new_argv.as_ptr(), envp) };
    if mapped {
        // SAFETY: unmaps exactly the mapping created above, no longer referenced.
        let _ = unsafe { syscall2(nr::MUNMAP, slots as usize, bytes) };
    }
    err
}

/// glibc's `__execvpe_common` without `errno`: runs `file` directly when it
/// contains a `/`, otherwise searches `path` for it; with `exec_script`, a
/// candidate the kernel rejects with `ENOEXEC` is run as a shell script.
/// Returns the error to report, or `None` when nothing could be tried.
///
/// # Safety
///
/// `file` must be NUL-terminated and `argv`/`envp` valid for `execve`.
pub(crate) unsafe fn execvpe_raw(
    file: *const c_char,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
    path: &[u8],
    exec_script: bool,
) -> Option<c_int> {
    // SAFETY: `file` is NUL-terminated.
    let name = unsafe { CStr::from_ptr(file) }.to_bytes();
    if name.is_empty() {
        return Some(ENOENT);
    }
    let try_exec = |candidate: *const c_char| {
        // SAFETY: `candidate` is NUL-terminated; `argv`/`envp` per the caller.
        let err = unsafe { execve_raw(candidate, argv, envp) };
        if err == crate::errno::ENOEXEC && exec_script {
            // SAFETY: as above.
            unsafe { script_execute_raw(candidate, argv, envp) }
        } else {
            err
        }
    };
    if name.contains(&b'/') {
        return Some(try_exec(file));
    }
    let mut buf = [0u8; purelibc_core::exec::SEARCH_BUFFER_LEN];
    purelibc_core::exec::search_path(name, path, &mut buf, |candidate| {
        try_exec(candidate.as_ptr().cast())
    })
}

/// Executes `file` (searching `PATH`) with `argv` and `environ`.
///
/// # Safety
///
/// `file` and `argv` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execvp(file: *const c_char, argv: *const *mut c_char) -> c_int {
    // SAFETY: `environ` is maintained as NULL-terminated.
    unsafe { execvpe(file, argv, environ) }
}

unsafe fn collect_and_exec(
    path: *const c_char,
    arg0: *const c_char,
    mut ap: VaList<'_>,
    has_envp: bool,
    search_path: bool,
) -> c_int {
    const MAX_STACK_ARGS: usize = 256;
    let mut stack_argv: [*mut c_char; MAX_STACK_ARGS] = [null_mut(); MAX_STACK_ARGS];
    stack_argv[0] = arg0.cast_mut();
    let mut count = 1usize;
    while !arg0.is_null() {
        // SAFETY: caller passes `char *` args terminated by a NULL pointer.
        let next = unsafe { ap.next_arg::<*mut c_char>() };
        if count >= MAX_STACK_ARGS {
            set_errno(crate::errno::E2BIG);
            return -1;
        }
        stack_argv[count] = next;
        count += 1;
        if next.is_null() {
            break;
        }
    }
    let envp = if has_envp {
        // SAFETY: `execle` passes `char *const envp[]` immediately after the terminating NULL.
        unsafe { ap.next_arg::<*const *mut c_char>() }
    } else {
        // SAFETY: `environ` is global NULL-terminated array.
        unsafe { environ }
    };
    if search_path {
        // SAFETY: `stack_argv` is NULL-terminated; `path`/`envp` per caller's contract.
        unsafe { execvpe(path, stack_argv.as_ptr(), envp) }
    } else {
        // SAFETY: `stack_argv` is NULL-terminated; `path`/`envp` per caller's contract.
        unsafe { execve(path, stack_argv.as_ptr(), envp) }
    }
}

/// Variadic `execl(path, arg0, ..., NULL)`.
///
/// # Safety
///
/// Arguments must be `const char *` strings terminated by `(char *)NULL`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execl(path: *const c_char, arg0: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded to `collect_and_exec`.
    unsafe { collect_and_exec(path, arg0, ap, false, false) }
}

/// Variadic `execlp(file, arg0, ..., NULL)`.
///
/// # Safety
///
/// Arguments must be `const char *` strings terminated by `(char *)NULL`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execlp(file: *const c_char, arg0: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded to `collect_and_exec`.
    unsafe { collect_and_exec(file, arg0, ap, false, true) }
}

/// Variadic `execle(path, arg0, ..., NULL, envp)`.
///
/// # Safety
///
/// Arguments must be `const char *` strings terminated by `(char *)NULL` followed by `envp`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execle(path: *const c_char, arg0: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded to `collect_and_exec`.
    unsafe { collect_and_exec(path, arg0, ap, true, false) }
}

/// Terminates every thread in the process with `status`. Never returns.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _exit(status: c_int) -> ! {
    loop {
        // SAFETY: `exit_group` takes no pointer arguments and does not return.
        unsafe { syscall1(nr::EXIT_GROUP, status as usize) };
    }
}

/// Sleeps for `seconds` seconds; returns unslept seconds if interrupted by a signal.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sleep(seconds: c_uint) -> c_uint {
    let req = timespec {
        tv_sec: i64::from(seconds),
        tv_nsec: 0,
    };
    let mut rem = timespec::default();
    // SAFETY: `req` and `rem` are valid stack structs.
    if unsafe { crate::time::nanosleep(&req, &mut rem) } == 0 {
        0
    } else {
        rem.tv_sec.max(0) as c_uint
    }
}

/// Sleeps for `usec` microseconds.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn usleep(usec: c_uint) -> c_int {
    let req = timespec {
        tv_sec: i64::from(usec / 1_000_000),
        tv_nsec: i64::from(usec % 1_000_000) * 1_000,
    };
    // SAFETY: `req` is valid; `rem` may be null.
    unsafe { crate::time::nanosleep(&req, null_mut()) }
}

/// Suspends the calling thread until a signal arrives (`pause(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pause() -> c_int {
    let mut mask = crate::types::sigset_t::default();
    // SAFETY: query current mask then `sigsuspend` with it.
    unsafe {
        let _ =
            crate::signal::sigprocmask(crate::signal::SIG_SETMASK, core::ptr::null(), &mut mask);
        crate::signal::sigsuspend(&mask)
    }
}

/// Schedules `SIGALRM` delivery in `seconds` seconds (`alarm(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn alarm(seconds: c_uint) -> c_uint {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `alarm` syscall takes no pointer arguments and cannot fail.
        unsafe { syscall1(nr::ALARM, seconds as usize) as c_uint }
    }
    #[cfg(target_arch = "aarch64")]
    {
        #[repr(C)]
        #[derive(Default)]
        struct Itimerval {
            it_interval: crate::types::timeval,
            it_value: crate::types::timeval,
        }
        const ITIMER_REAL: usize = 0;
        let new_it = Itimerval {
            it_interval: crate::types::timeval::default(),
            it_value: crate::types::timeval {
                tv_sec: i64::from(seconds),
                tv_usec: 0,
            },
        };
        let mut old_it = Itimerval::default();
        // SAFETY: `new_it` and `old_it` are valid stack structs.
        let _ = unsafe {
            syscall3(
                nr::SETITIMER,
                ITIMER_REAL,
                (&raw const new_it) as usize,
                (&raw mut old_it) as usize,
            )
        };
        if old_it.it_value.tv_sec <= 0 {
            if old_it.it_value.tv_usec > 0 { 1 } else { 0 }
        } else {
            let mut secs = old_it.it_value.tv_sec;
            if old_it.it_value.tv_usec > 500_000 || (secs == 0 && old_it.it_value.tv_usec > 0) {
                secs = secs.saturating_add(1);
            }
            secs as c_uint
        }
    }
}

/// Adjusts the scheduling niceness of the calling process (`nice(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nice(inc: c_int) -> c_int {
    let saved = get_errno();
    set_errno(0);
    let cur = crate::sys::resource::getpriority(crate::sys::resource::PRIO_PROCESS, 0);
    if cur == -1 && get_errno() != 0 {
        return -1;
    }
    let next = cur.saturating_add(inc).clamp(-20, 19);
    if crate::sys::resource::setpriority(crate::sys::resource::PRIO_PROCESS, 0, next) < 0 {
        return -1;
    }
    set_errno(saved);
    next
}

/// Applies or tests an advisory record lock on open descriptor `fd` (`lockf(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lockf(fd: c_int, cmd: c_int, len: off_t) -> c_int {
    let mut fl = flock {
        l_type: F_WRLCK as i16,
        l_whence: SEEK_CUR as i16,
        l_start: 0,
        l_len: len,
        l_pid: 0,
    };
    if len < 0 {
        let cur = lseek(fd, 0, SEEK_CUR);
        if cur < 0 {
            return -1;
        }
        if cur + len < 0 {
            set_errno(EINVAL);
            return -1;
        }
        fl.l_start = len;
        fl.l_len = -len;
    }
    match cmd {
        F_ULOCK => {
            fl.l_type = F_UNLCK as i16;
            // SAFETY: `F_SETLK` reads `struct flock`.
            unsafe { fcntl(fd, F_SETLK, &raw mut fl) }
        }
        F_LOCK => {
            // SAFETY: `F_SETLKW` reads `struct flock`.
            unsafe { fcntl(fd, F_SETLKW, &raw mut fl) }
        }
        F_TLOCK => {
            // SAFETY: `F_SETLK` reads `struct flock`.
            let rc = unsafe { fcntl(fd, F_SETLK, &raw mut fl) };
            if rc < 0 && get_errno() == EACCES {
                set_errno(EAGAIN);
            }
            rc
        }
        F_TEST => {
            // SAFETY: `F_GETLK` reads and writes `struct flock`.
            if unsafe { fcntl(fd, F_GETLK, &raw mut fl) } < 0 {
                return -1;
            }
            if fl.l_type == F_UNLCK as i16 {
                0
            } else {
                set_errno(EACCES);
                -1
            }
        }
        _ => {
            set_errno(EINVAL);
            -1
        }
    }
}

/// Returns the system page size in bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpagesize() -> c_int {
    let saved = crate::errno::get_errno();
    let val = getauxval(AT_PAGESZ);
    set_errno(saved);
    if val != 0 { val as c_int } else { 4096 }
}

/// Minimum alternate signal stack size: the kernel's `AT_MINSIGSTKSZ` when it is
/// provided, otherwise the compile-time `MINSIGSTKSZ` (glibc's default).
fn min_sigstack_size() -> c_long {
    match getauxval(AT_MINSIGSTKSZ) {
        0 => purelibc_core::signal::MINSIGSTKSZ as c_long,
        kernel => c_long::try_from(kernel).unwrap_or(c_long::MAX),
    }
}

/// Recommended alternate signal stack size, as glibc's `sysconf_sigstksz`: four
/// times the minimum, and never less than `SIGSTKSZ`.
fn sigstack_size() -> c_long {
    let min = min_sigstack_size().max(purelibc_core::signal::MINSIGSTKSZ as c_long);
    min.saturating_mul(4)
        .max(purelibc_core::signal::SIGSTKSZ as c_long)
}

/// Queries system configuration parameters (`sysconf(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sysconf(name: c_int) -> c_long {
    match name {
        _SC_ARG_MAX => 131_072,
        _SC_CHILD_MAX => 4096,
        _SC_CLK_TCK => 100,
        _SC_NGROUPS_MAX => 32,
        _SC_OPEN_MAX => {
            let mut rl = crate::types::rlimit::default();
            // SAFETY: `rl` is a valid stack `rlimit`.
            if unsafe {
                crate::sys::resource::getrlimit(crate::sys::resource::RLIMIT_NOFILE, &mut rl)
            } == 0
            {
                rl.rlim_cur as c_long
            } else {
                1024
            }
        }
        _SC_STREAM_MAX => 1024,
        _SC_TZNAME_MAX => 6,
        _SC_JOB_CONTROL
        | _SC_SAVED_IDS
        | _SC_2_CHAR_TERM
        | _SC_2_UPE
        | _SC_XOPEN_UNIX
        | _SC_XOPEN_CRYPT
        | _SC_XOPEN_ENH_I18N
        | _SC_XOPEN_SHM
        | _SC_XOPEN_REALTIME
        | _SC_XOPEN_REALTIME_THREADS
        | _SC_REGEXP
        | _SC_SHELL
        | _SC_V7_LP64_OFF64 => 1,
        _SC_XOPEN_VERSION => 700,
        _SC_VERSION
        | _SC_2_VERSION
        | _SC_2_C_BIND
        | _SC_2_C_DEV
        | _SC_2_SW_DEV
        | _SC_2_LOCALEDEF
        | _SC_REALTIME_SIGNALS
        | _SC_PRIORITY_SCHEDULING
        | _SC_TIMERS
        | _SC_ASYNCHRONOUS_IO
        | _SC_SYNCHRONIZED_IO
        | _SC_FSYNC
        | _SC_MAPPED_FILES
        | _SC_MEMLOCK
        | _SC_MEMLOCK_RANGE
        | _SC_MEMORY_PROTECTION
        | _SC_MESSAGE_PASSING
        | _SC_SEMAPHORES
        | _SC_SHARED_MEMORY_OBJECTS
        | _SC_THREADS
        | _SC_THREAD_SAFE_FUNCTIONS
        | _SC_THREAD_ATTR_STACKADDR
        | _SC_THREAD_ATTR_STACKSIZE
        | _SC_THREAD_PRIORITY_SCHEDULING
        | _SC_THREAD_PRIO_INHERIT
        | _SC_THREAD_PROCESS_SHARED
        | _SC_THREAD_ROBUST_PRIO_INHERIT
        | _SC_ADVISORY_INFO
        | _SC_BARRIERS
        | _SC_CLOCK_SELECTION
        | _SC_CPUTIME
        | _SC_THREAD_CPUTIME
        | _SC_MONOTONIC_CLOCK
        | _SC_READER_WRITER_LOCKS
        | _SC_SPIN_LOCKS
        | _SC_SPAWN
        | _SC_TIMEOUTS
        | _SC_IPV6
        | _SC_RAW_SOCKETS => 200809,
        _SC_PRIORITIZED_IO
        | _SC_THREAD_PRIO_PROTECT
        | _SC_THREAD_ROBUST_PRIO_PROTECT
        | _SC_2_FORT_DEV
        | _SC_2_FORT_RUN
        | _SC_SPORADIC_SERVER
        | _SC_THREAD_SPORADIC_SERVER
        | _SC_TYPED_MEMORY_OBJECTS
        | _SC_2_PBS
        | _SC_2_PBS_ACCOUNTING
        | _SC_2_PBS_LOCATE
        | _SC_2_PBS_MESSAGE
        | _SC_2_PBS_TRACK
        | _SC_2_PBS_CHECKPOINT
        | _SC_TRACE
        | _SC_TRACE_EVENT_FILTER
        | _SC_TRACE_INHERIT
        | _SC_TRACE_LOG
        | _SC_XOPEN_STREAMS
        | _SC_XOPEN_UUCP
        | _SC_V7_ILP32_OFF32
        | _SC_V7_ILP32_OFFBIG
        | _SC_V7_LPBIG_OFFBIG
        | _SC_AIO_PRIO_DELTA_MAX
        | _SC_SS_REPL_MAX
        | _SC_TRACE_EVENT_NAME_MAX
        | _SC_TRACE_NAME_MAX
        | _SC_TRACE_SYS_MAX
        | _SC_TRACE_USER_EVENT_MAX => -1,
        _SC_AIO_LISTIO_MAX => 2,
        _SC_AIO_MAX => 64,
        _SC_DELAYTIMER_MAX => 0x7fff_ffff,
        _SC_MQ_OPEN_MAX => 1024,
        _SC_MQ_PRIO_MAX => 32768,
        _SC_PAGESIZE => c_long::from(getpagesize()),
        _SC_MINSIGSTKSZ => min_sigstack_size(),
        _SC_SIGSTKSZ => sigstack_size(),
        _SC_RTSIG_MAX => (crate::signal::SIGRTMAX - crate::signal::SIGRTMIN + 1) as c_long,
        _SC_SEM_NSEMS_MAX => 256,
        _SC_SEM_VALUE_MAX => 0x7fff_ffff,
        _SC_SIGQUEUE_MAX => 1024,
        _SC_TIMER_MAX => -1,
        _SC_BC_BASE_MAX => 99,
        _SC_BC_DIM_MAX => 2048,
        _SC_BC_SCALE_MAX => 99,
        _SC_BC_STRING_MAX => 1000,
        _SC_COLL_WEIGHTS_MAX => 255,
        _SC_EXPR_NEST_MAX => 32,
        _SC_LINE_MAX => 4096,
        _SC_RE_DUP_MAX => 255,
        _SC_IOV_MAX => 1024,
        _SC_GETGR_R_SIZE_MAX | _SC_GETPW_R_SIZE_MAX => 1024,
        _SC_LOGIN_NAME_MAX | _SC_TTY_NAME_MAX => 32,
        _SC_THREAD_DESTRUCTOR_ITERATIONS => crate::pthread::PTHREAD_DESTRUCTOR_ITERATIONS as c_long,
        _SC_THREAD_KEYS_MAX => crate::pthread::PTHREAD_KEYS_MAX as c_long,
        _SC_THREAD_STACK_MIN => crate::pthread::PTHREAD_STACK_MIN as c_long,
        _SC_THREAD_THREADS_MAX => -1,
        _SC_NPROCESSORS_ONLN | _SC_NPROCESSORS_CONF => {
            let mut set = crate::sched::cpu_set_t::default();
            // SAFETY: `set` is writable for `size_of::<cpu_set_t>()` bytes.
            if unsafe {
                crate::sched::sched_getaffinity(
                    0,
                    core::mem::size_of::<crate::sched::cpu_set_t>(),
                    &mut set,
                )
            } == 0
            {
                let count: u32 = set.__bits.iter().map(|w| w.count_ones()).sum();
                c_long::from(count.max(1))
            } else {
                1
            }
        }
        // Registrations are unbounded (heap-backed), as in glibc: report `INT_MAX`.
        _SC_ATEXIT_MAX => 2_147_483_647,
        _SC_SYMLOOP_MAX => 40,
        _SC_HOST_NAME_MAX => 64,
        _ => {
            set_errno(EINVAL);
            -1
        }
    }
}

fn eval_pathconf(name: c_int, sfs: &crate::sys::statfs::statfs) -> c_long {
    match name {
        _PC_LINK_MAX => 127,
        _PC_MAX_CANON | _PC_MAX_INPUT => 255,
        _PC_NAME_MAX => {
            if sfs.f_namelen > 0 {
                sfs.f_namelen
            } else {
                255
            }
        }
        _PC_PATH_MAX | _PC_PIPE_BUF => 4096,
        _PC_CHOWN_RESTRICTED | _PC_NO_TRUNC | _PC_2_SYMLINKS | _PC_SYNC_IO => 1,
        _PC_VDISABLE => 0,
        _PC_ASYNC_IO | _PC_PRIO_IO => -1,
        _PC_FILESIZEBITS => 64,
        _PC_REC_INCR_XFER_SIZE
        | _PC_REC_MIN_XFER_SIZE
        | _PC_REC_XFER_ALIGN
        | _PC_ALLOC_SIZE_MIN => {
            if sfs.f_bsize > 0 {
                sfs.f_bsize
            } else {
                4096
            }
        }
        _PC_REC_MAX_XFER_SIZE => 65536,
        _PC_SYMLINK_MAX => 40,
        _PC_TIMESTAMP_RESOLUTION => 1,
        _ => {
            set_errno(EINVAL);
            -1
        }
    }
}

/// Queries configurable filesystem limits for `path` (`pathconf(3)`).
///
/// # Safety
///
/// `path` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pathconf(path: *const c_char, name: c_int) -> c_long {
    let mut sfs = crate::sys::statfs::statfs::default();
    // SAFETY: `path` is NUL-terminated per caller contract; `sfs` is writable.
    if unsafe { statfs(path, &raw mut sfs) } < 0 {
        return -1;
    }
    eval_pathconf(name, &sfs)
}

/// Queries configurable filesystem limits for open descriptor `fd` (`fpathconf(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fpathconf(fd: c_int, name: c_int) -> c_long {
    let mut sfs = crate::sys::statfs::statfs::default();
    // SAFETY: `sfs` is a live writable `statfs`.
    if unsafe { fstatfs(fd, &raw mut sfs) } < 0 {
        return -1;
    }
    eval_pathconf(name, &sfs)
}

/// Queries configurable string values (`confstr(3)`).
///
/// # Safety
///
/// When `len > 0`, `buf` must be writable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn confstr(name: c_int, buf: *mut c_char, len: size_t) -> size_t {
    let val: &[u8] = match name {
        _CS_PATH => b"/bin:/usr/bin",
        _CS_GNU_LIBC_VERSION => b"glibc 2.44",
        _CS_GNU_LIBPTHREAD_VERSION => b"NPTL 2.44",
        _CS_V7_ENV => b"POSIXLY_CORRECT=1",
        _CS_POSIX_V7_ILP32_OFF32_CFLAGS
        | _CS_POSIX_V7_ILP32_OFF32_LDFLAGS
        | _CS_POSIX_V7_ILP32_OFF32_LIBS
        | _CS_POSIX_V7_ILP32_OFFBIG_CFLAGS
        | _CS_POSIX_V7_ILP32_OFFBIG_LDFLAGS
        | _CS_POSIX_V7_ILP32_OFFBIG_LIBS
        | _CS_POSIX_V7_LP64_OFF64_CFLAGS
        | _CS_POSIX_V7_LP64_OFF64_LDFLAGS
        | _CS_POSIX_V7_LP64_OFF64_LIBS
        | _CS_POSIX_V7_LPBIG_OFFBIG_CFLAGS
        | _CS_POSIX_V7_LPBIG_OFFBIG_LDFLAGS
        | _CS_POSIX_V7_LPBIG_OFFBIG_LIBS
        | _CS_POSIX_V7_THREADS_CFLAGS
        | _CS_POSIX_V7_THREADS_LDFLAGS
        | _CS_POSIX_V7_WIDTH_RESTRICTED_ENVS => b"",
        _ => {
            set_errno(EINVAL);
            return 0;
        }
    };
    let total = val.len() + 1;
    if !buf.is_null() && len > 0 {
        let copy = val.len().min(len - 1);
        // SAFETY: `buf` is writable for `len >= copy + 1` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(val.as_ptr().cast::<c_char>(), buf, copy);
            *buf.add(copy) = 0;
        }
    }
    total
}

/// Flushes all modified cached filesystem data (`sync(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sync() {
    // SAFETY: `sync` takes no arguments.
    let _ = unsafe { syscall0(nr::SYNC) };
}

/// Flushes all modified filesystem data on the mount containing `fd` (`syncfs(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn syncfs(fd: c_int) -> c_int {
    // SAFETY: `syncfs` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::SYNCFS, fd as usize) })
}

/// Linux `reboot(2)` magic1 (`LINUX_REBOOT_MAGIC1`).
pub const LINUX_REBOOT_MAGIC1: c_int = 0xfee1_dead_u32 as c_int;
/// Linux `reboot(2)` magic2 (`LINUX_REBOOT_MAGIC2`).
pub const LINUX_REBOOT_MAGIC2: c_int = 672_274_793;

/// Reboots the system or enables/disables Ctrl-Alt-Del (`reboot(2)` / musl/glibc ABI).
///
/// Matches the libc wrapper `int reboot(int cmd)` (not the raw 4-argument syscall).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn reboot(cmd: c_int) -> c_int {
    // SAFETY: fixed magics; `cmd` is an integer command; arg unused for standard cmds.
    crate::ret_c_int(unsafe {
        syscall4(
            nr::REBOOT,
            LINUX_REBOOT_MAGIC1 as usize,
            LINUX_REBOOT_MAGIC2 as usize,
            cmd as usize,
            0,
        )
    })
}

/// Controls the kernel ring buffer (`klogctl(3)` / `syslog(2)`).
///
/// # Safety
///
/// `bufp` must be null or point to a writable buffer of at least `len` bytes when
/// required by `typ`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn klogctl(typ: c_int, bufp: *mut c_char, len: c_int) -> c_int {
    // SAFETY: kernel validates `bufp`/`len` for the given `typ`.
    crate::ret_c_int(unsafe { syscall3(nr::SYSLOG, typ as usize, bufp as usize, len as usize) })
}

/// Changes the root directory of the calling process (`chroot(2)`).
///
/// # Safety
///
/// `path` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn chroot(path: *const c_char) -> c_int {
    // SAFETY: kernel validates `path`.
    crate::ret_c_int(unsafe { syscall1(nr::CHROOT, path as usize) })
}

/// Sets the system hostname (`sethostname(2)`).
///
/// # Safety
///
/// `name` must be readable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sethostname(name: *const c_char, len: size_t) -> c_int {
    // SAFETY: kernel validates `name` and `len`.
    crate::ret_c_int(unsafe { syscall2(nr::SETHOSTNAME, name as usize, len) })
}

/// Returns the foreground process group ID of terminal `fd` (`tcgetpgrp(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tcgetpgrp(fd: c_int) -> pid_t {
    let mut pgrp: pid_t = 0;
    // SAFETY: `TIOCGPGRP` writes one `pid_t`.
    if unsafe { ioctl(fd, TIOCGPGRP, &raw mut pgrp) } < 0 {
        -1
    } else {
        pgrp
    }
}

/// Sets the foreground process group ID of terminal `fd` (`tcsetpgrp(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tcsetpgrp(fd: c_int, pgrp: pid_t) -> c_int {
    let p = pgrp;
    // SAFETY: `TIOCSPGRP` reads one `pid_t`.
    unsafe { ioctl(fd, TIOCSPGRP, &raw const p) }
}

/// Writes the pathname of terminal `fd` into `buf` (`ttyname_r(3)`).
///
/// # Safety
///
/// `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ttyname_r(fd: c_int, buf: *mut c_char, buflen: size_t) -> c_int {
    if buf.is_null() {
        return EFAULT;
    }
    if isatty(fd) == 0 {
        return crate::errno::get_errno();
    }
    let proc_path = purelibc_core::fcntl::FdFilename::new(fd as u32);

    let mut tmp = [0u8; 4096];
    let saved = crate::errno::get_errno();
    // SAFETY: `proc_path` is NUL-terminated and `tmp` has 4096 bytes.
    let rlen = unsafe {
        readlink(
            proc_path.as_c_str().as_ptr(),
            tmp.as_mut_ptr().cast(),
            tmp.len() - 1,
        )
    };
    if rlen < 0 {
        let e = crate::errno::get_errno();
        set_errno(saved);
        return if e == ENOENT { ENOTTY } else { e };
    }
    set_errno(saved);
    let out_len = rlen as usize;
    if out_len + 1 > buflen {
        return ERANGE;
    }
    tmp[out_len] = 0;
    // SAFETY: `buf` is writable for `buflen >= out_len + 1` bytes.
    unsafe { core::ptr::copy_nonoverlapping(tmp.as_ptr().cast::<c_char>(), buf, out_len + 1) };
    0
}

/// Returns a static string containing the terminal pathname of `fd` (`ttyname(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ttyname(fd: c_int) -> *mut c_char {
    static TTY_BUF: crate::ffi::SyncCell<[c_char; 512]> = crate::ffi::SyncCell::new([0; 512]);
    // SAFETY: `TTY_BUF` has 512 writable bytes per POSIX static-buffer semantics.
    let err = unsafe { ttyname_r(fd, TTY_BUF.as_ptr().cast(), 512) };
    if err != 0 {
        set_errno(err);
        null_mut()
    } else {
        TTY_BUF.as_ptr().cast()
    }
}

/// Sets supplementary group IDs (`setgroups(2)`).
///
/// # Safety
///
/// `list` must be readable for `size` `gid_t` entries when `size > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setgroups(size: size_t, list: *const gid_t) -> c_int {
    // Every thread reads `list` while this call is in progress, so the
    // caller's guarantee covers each of them.
    crate::pthread::setxid(nr::SETGROUPS, [size, list as usize, 0])
}

/// Gets supplementary group IDs (`getgroups(2)`).
///
/// # Safety
///
/// `list` must be writable for `size` `gid_t` entries when `size > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getgroups(size: c_int, list: *mut gid_t) -> c_int {
    if size < 0 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: kernel writes up to `size` `gid_t` entries into `list`.
    crate::ret_c_int(unsafe { syscall2(nr::GETGROUPS, size as usize, list as usize) })
}

/// Copies the system hostname into `name` (up to `len` bytes).
///
/// # Safety
///
/// `name` must be writable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gethostname(name: *mut c_char, len: size_t) -> c_int {
    if name.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: zeroed `utsname` is valid.
    let mut uts: crate::sys::utsname::utsname = unsafe { core::mem::zeroed() };
    // SAFETY: `uts` is live and writable.
    if unsafe { crate::sys::utsname::uname(&mut uts) } < 0 {
        return -1;
    }
    // SAFETY: `uname` NUL-terminates `nodename`.
    let node = unsafe { CStr::from_ptr(uts.nodename.as_ptr()) }.to_bytes_with_nul();
    if node.len() > len {
        set_errno(ENAMETOOLONG);
        return -1;
    }
    // SAFETY: `name` is writable for `len >= node.len()` bytes.
    unsafe { core::ptr::copy_nonoverlapping(node.as_ptr().cast::<c_char>(), name, node.len()) };
    0
}

/// Copies the NIS domain name into `name` (`getdomainname(2)`).
///
/// # Safety
///
/// `name` must be writable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getdomainname(name: *mut c_char, len: size_t) -> c_int {
    if name.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: zeroed `utsname` is valid.
    let mut uts: crate::sys::utsname::utsname = unsafe { core::mem::zeroed() };
    // SAFETY: `uts` is live and writable.
    if unsafe { crate::sys::utsname::uname(&mut uts) } < 0 {
        return -1;
    }
    // SAFETY: `uname` NUL-terminates `domainname`.
    let dom = unsafe { CStr::from_ptr(uts.domainname.as_ptr()) }.to_bytes_with_nul();
    if dom.len() > len {
        set_errno(ENAMETOOLONG);
        return -1;
    }
    // SAFETY: `name` writable for `dom.len()` bytes.
    unsafe { core::ptr::copy_nonoverlapping(dom.as_ptr().cast::<c_char>(), name, dom.len()) };
    0
}

/// Sets the NIS domain name (`setdomainname(2)`).
///
/// # Safety
///
/// `name` must point to `len` readable bytes (need not be NUL-terminated).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setdomainname(name: *const c_char, len: size_t) -> c_int {
    if name.is_null() && len != 0 {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: kernel reads `len` bytes from `name`.
    crate::ret_c_int(unsafe { syscall2(nr::SETDOMAINNAME, name as usize, len) })
}

/// Returns a unique 32-bit identifier for the current host (`gethostid(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gethostid() -> c_long {
    let saved = get_errno();
    // SAFETY: `c"/etc/hostid"` is NUL-terminated.
    let fd = unsafe {
        crate::fcntl::openat_raw(
            AT_FDCWD,
            c"/etc/hostid".as_ptr(),
            crate::fcntl::O_RDONLY | crate::fcntl::O_CLOEXEC,
            0,
        )
    };
    if fd >= 0 {
        let mut raw = [0u8; 4];
        // SAFETY: `raw` has 4 writable bytes.
        let n = unsafe { read(fd, raw.as_mut_ptr().cast(), 4) };
        // SAFETY: `fd` opened above.
        let _ = unsafe { close(fd) };
        set_errno(saved);
        if n == 4 {
            return c_long::from(i32::from_ne_bytes(raw));
        }
    }
    set_errno(saved);
    0x7f01_0001
}

/// Sets the host identifier (`sethostid(3)`).
///
/// Purelibc accepts the call when privileged enough to open `/etc/hostid` for write.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sethostid(hostid: c_long) -> c_int {
    let raw = (hostid as i32).to_ne_bytes();
    // SAFETY: path is a static C string.
    let fd = unsafe {
        crate::fcntl::openat_raw(
            AT_FDCWD,
            c"/etc/hostid".as_ptr(),
            crate::fcntl::O_WRONLY
                | crate::fcntl::O_CREAT
                | crate::fcntl::O_TRUNC
                | crate::fcntl::O_CLOEXEC,
            0o644,
        )
    };
    if fd < 0 {
        return -1;
    }
    // SAFETY: write 4 hostid bytes.
    let n = unsafe { write(fd, raw.as_ptr().cast(), 4) };
    // SAFETY: `fd` opened above.
    let _ = unsafe { close(fd) };
    if n == 4 { 0 } else { -1 }
}

/// Stores the login name of the calling user in `buf` (`getlogin_r(3)`).
///
/// # Safety
///
/// `buf` must be writable for `bufsize` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getlogin_r(buf: *mut c_char, bufsize: size_t) -> c_int {
    if buf.is_null() {
        return EFAULT;
    }
    if bufsize == 0 {
        return ERANGE;
    }
    // Never trust `LOGNAME`/`USER`: they are attacker-controlled in the
    // caller's environment. Resolve via controlling tty owner (else real uid)
    // and the passwd database — glibc/`utmp` spirit without env forgery.

    let mut uid = getuid();
    // Prefer the controlling terminal (`/dev/tty`), not stdin — a redirected
    // stdin tty must not select a different login name.
    // SAFETY: static NUL-terminated path; close-on-exec for the probe window.
    let tty_fd = unsafe {
        crate::fcntl::openat_raw(
            crate::fcntl::AT_FDCWD,
            c"/dev/tty".as_ptr(),
            crate::fcntl::O_RDONLY | crate::fcntl::O_CLOEXEC,
            0,
        )
    };
    if tty_fd >= 0 {
        let mut st = stat::default();
        // SAFETY: `tty_fd` is open; `st` is writable.
        if unsafe { crate::sys::stat::fstat(tty_fd, &mut st) } == 0 {
            uid = st.st_uid;
        }
        // SAFETY: `tty_fd` opened above.
        let _ = unsafe { close(tty_fd) };
    }

    let mut pw = crate::pwd::passwd {
        pw_name: null_mut(),
        pw_passwd: null_mut(),
        pw_uid: 0,
        pw_gid: 0,
        pw_gecos: null_mut(),
        pw_dir: null_mut(),
        pw_shell: null_mut(),
    };
    let mut pwbuf = [0 as c_char; 1024];
    let mut res: *mut crate::pwd::passwd = null_mut();
    // SAFETY: valid stack buffers.
    let rc = unsafe {
        crate::pwd::getpwuid_r(
            uid,
            &raw mut pw,
            pwbuf.as_mut_ptr(),
            pwbuf.len(),
            &raw mut res,
        )
    };
    if rc != 0 {
        return rc;
    }
    if res.is_null() || pw.pw_name.is_null() {
        return ENOENT;
    }
    // SAFETY: `pw.pw_name` is NUL-terminated inside `pwbuf`.
    let name = unsafe { CStr::from_ptr(pw.pw_name) }.to_bytes_with_nul();
    if name.len() > bufsize {
        return ERANGE;
    }
    // SAFETY: `buf` is writable for `bufsize >= name.len()`.
    unsafe { core::ptr::copy_nonoverlapping(name.as_ptr().cast::<c_char>(), buf, name.len()) };
    0
}

/// Returns a static pointer to the calling user's login name (`getlogin(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getlogin() -> *mut c_char {
    static LOGIN_BUF: SyncCell<[c_char; 256]> = SyncCell::new([0; 256]);
    // SAFETY: `LOGIN_BUF` has 256 writable bytes.
    let err = unsafe { getlogin_r(LOGIN_BUF.as_ptr().cast(), 256) };
    if err != 0 {
        set_errno(err);
        null_mut()
    } else {
        LOGIN_BUF.as_ptr().cast()
    }
}

/// Copies `n` bytes from `from` to `to`, swapping each pair of adjacent bytes (`swab(3)`).
///
/// # Safety
///
/// `from` and `to` must be readable/writable for `n` bytes when `n > 1`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn swab(from: *const c_void, to: *mut c_void, n: ssize_t) {
    if n <= 1 || from.is_null() || to.is_null() {
        return;
    }
    let pairs = (n as usize) & !1usize;
    let src = from.cast::<u8>();
    let dst = to.cast::<u8>();
    let mut i = 0usize;
    while i < pairs {
        // SAFETY: `i + 1 < pairs <= n` within caller-provided buffers.
        unsafe {
            let a = *src.add(i);
            let b = *src.add(i + 1);
            *dst.add(i) = b;
            *dst.add(i + 1) = a;
        }
        i += 2;
    }
}

/// Hashes password `key` with `salt` (`crypt(3)`), supporting DES, MD5 (`$1$`), SHA-256 (`$5$`), and SHA-512 (`$6$`).
///
/// # Safety
///
/// `key` and `salt` must point to NUL-terminated C strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn crypt(key: *const c_char, salt: *const c_char) -> *mut c_char {
    static CRYPT_BUF: SyncCell<[u8; 128]> = SyncCell::new([0; 128]);
    // SAFETY: `key` and `salt` are null or NUL-terminated per caller contract.
    let (Some(k), Some(s)) = (unsafe { cstr(key) }, unsafe { cstr(salt) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    // SAFETY: `CRYPT_BUF` is the POSIX static return buffer for `crypt(3)`.
    let out = unsafe { &mut *CRYPT_BUF.as_ptr() };
    let Some(len) = purelibc_core::crypt::crypt_hash(k, s, out) else {
        set_errno(EINVAL);
        return null_mut();
    };
    out[len.min(127)] = 0;
    out.as_mut_ptr().cast()
}

/// Reentrant password hashing (`crypt_r(3)`).
///
/// # Safety
///
/// `key` and `salt` must point to NUL-terminated C strings; `data` must point to a writable `crypt_data` struct (`int initialized; char __buf[256]`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn crypt_r(
    key: *const c_char,
    salt: *const c_char,
    data: *mut c_void,
) -> *mut c_char {
    if data.is_null() {
        set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `key` and `salt` are null or NUL-terminated per caller contract.
    let (Some(k), Some(s)) = (unsafe { cstr(key) }, unsafe { cstr(salt) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    // SAFETY: `struct crypt_data` has `c_int initialized` (4 bytes) followed immediately by `char __buf[256]`.
    let out = unsafe {
        let base = data.cast::<u8>().add(core::mem::size_of::<c_int>());
        core::slice::from_raw_parts_mut(base, 256)
    };
    let Ok(out_buf): Result<&mut [u8; 128], _> = (&mut out[..128]).try_into() else {
        set_errno(EINVAL);
        return null_mut();
    };
    let Some(len) = purelibc_core::crypt::crypt_hash(k, s, out_buf) else {
        set_errno(EINVAL);
        return null_mut();
    };
    out[len.min(255)] = 0;
    out.as_mut_ptr().cast()
}

/// Encrypts or decrypts a 64-bit unpacked block in place using the key set by `setkey(3)` (`encrypt(3)`).
///
/// # Safety
///
/// `block` must point to at least 64 bytes (`0` or `1` per bit).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn encrypt(block: *mut c_char, edflag: c_int) {
    // SAFETY: forwarded to `stdlib::des_encrypt_block`.
    unsafe { crate::stdlib::des_encrypt_block(block, edflag) };
}

/// Parses POSIX command-line option characters (`getopt(3)`).
///
/// # Safety
///
/// `argv` must hold `argc` valid NUL-terminated strings; `optstring` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getopt(
    argc: c_int,
    argv: *const *mut c_char,
    optstring: *const c_char,
) -> c_int {
    // SAFETY: accesses to `optind`, `optarg`, `optopt`, `opterr` follow the single-threaded
    // POSIX `getopt` global protocol.
    unsafe {
        optarg = null_mut();
        if optind == 0 {
            optind = 1;
            OPTPOS.store(1, Ordering::Relaxed);
        }
        if optind >= argc || argv.is_null() || optstring.is_null() {
            return -1;
        }
        let arg = *argv.add(optind as usize);
        if arg.is_null() {
            return -1;
        }
        let arg_bytes = CStr::from_ptr(arg).to_bytes();
        if arg_bytes == b"--" {
            optind += 1;
            OPTPOS.store(1, Ordering::Relaxed);
            return -1;
        }
        if arg_bytes.len() < 2 || arg_bytes[0] != b'-' {
            return -1;
        }

        let spec = CStr::from_ptr(optstring).to_bytes();
        let mut optpos = OPTPOS.load(Ordering::Relaxed);
        let ch = arg_bytes[optpos];
        optpos += 1;
        if optpos >= arg_bytes.len() {
            optind += 1;
            optpos = 1;
        }
        OPTPOS.store(optpos, Ordering::Relaxed);

        let spec_body = if spec.first() == Some(&b':') {
            &spec[1..]
        } else {
            spec
        };
        let Some(pos) = spec_body.iter().position(|&b| b == ch && b != b':') else {
            optopt = c_int::from(ch);
            return c_int::from(b'?');
        };
        if spec_body.get(pos + 1) == Some(&b':') {
            if optpos > 1 {
                optarg = arg.add(optpos);
                optind += 1;
                OPTPOS.store(1, Ordering::Relaxed);
            } else if optind < argc {
                optarg = *argv.add(optind as usize);
                optind += 1;
            } else {
                optopt = c_int::from(ch);
                return if spec.first() == Some(&b':') {
                    c_int::from(b':')
                } else {
                    c_int::from(b'?')
                };
            }
        }
        c_int::from(ch)
    }
}

/// GNU `struct option` for [`getopt_long`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct option {
    /// Long option name (NUL-terminated), or null sentinel.
    pub name: *const c_char,
    /// `no_argument` / `required_argument` / `optional_argument`.
    pub has_arg: c_int,
    /// If non-null, store `val` here and return 0.
    pub flag: *mut c_int,
    /// Value returned (or stored in `flag`).
    pub val: c_int,
}

/// `getopt_long`: option takes no argument.
#[allow(non_upper_case_globals)]
pub const no_argument: c_int = 0;
/// `getopt_long`: option requires an argument.
#[allow(non_upper_case_globals)]
pub const required_argument: c_int = 1;
/// `getopt_long`: option may take an argument.
#[allow(non_upper_case_globals)]
pub const optional_argument: c_int = 2;

unsafe fn getopt_long_inner(
    argc: c_int,
    argv: *const *mut c_char,
    optstring: *const c_char,
    longopts: *const option,
    longindex: *mut c_int,
    long_only: bool,
) -> c_int {
    use purelibc_core::getopt::{LongArgKind, LongMatch, LongOpt, match_long_argv};

    // SAFETY: POSIX/GNU getopt globals + caller argv/longopts contracts.
    unsafe {
        optarg = null_mut();
        if optind == 0 {
            optind = 1;
            OPTPOS.store(1, Ordering::Relaxed);
        }
        if optind >= argc || argv.is_null() {
            return -1;
        }
        let arg = *argv.add(optind as usize);
        if arg.is_null() {
            return -1;
        }
        let arg_bytes = CStr::from_ptr(arg).to_bytes();
        if arg_bytes == b"--" {
            optind += 1;
            OPTPOS.store(1, Ordering::Relaxed);
            return -1;
        }

        if !longopts.is_null()
            && purelibc_core::getopt::split_long_argv(arg_bytes, long_only).is_some()
        {
            // Materialize longopts into safe descriptors (cap 64 — typical CLI tables).
            let mut table: [LongOpt<'_>; 64] = [LongOpt {
                name: b"",
                arg: LongArgKind::None,
                val: 0,
                has_flag: false,
            }; 64];
            let mut n = 0usize;
            let mut flags: [*mut c_int; 64] = [null_mut(); 64];
            let mut vals = [0i32; 64];
            while n < 64 {
                let opt = *longopts.add(n);
                if opt.name.is_null() {
                    break;
                }
                table[n] = LongOpt {
                    name: CStr::from_ptr(opt.name).to_bytes(),
                    arg: if opt.has_arg == required_argument {
                        LongArgKind::Required
                    } else if opt.has_arg == optional_argument {
                        LongArgKind::Optional
                    } else {
                        LongArgKind::None
                    },
                    val: opt.val,
                    has_flag: !opt.flag.is_null(),
                };
                flags[n] = opt.flag;
                vals[n] = opt.val;
                n += 1;
            }
            match match_long_argv(arg_bytes, &table[..n], long_only) {
                LongMatch::Ambiguous | LongMatch::None => {
                    optopt = 0;
                    optind += 1;
                    OPTPOS.store(1, Ordering::Relaxed);
                    return c_int::from(b'?');
                }
                LongMatch::Hit {
                    index,
                    has_eq,
                    eq_off,
                } => {
                    if !longindex.is_null() {
                        *longindex = index as c_int;
                    }
                    optind += 1;
                    OPTPOS.store(1, Ordering::Relaxed);
                    let kind = table[index].arg;
                    if kind == LongArgKind::Required {
                        if has_eq {
                            optarg = arg.add(eq_off + 1);
                        } else if optind < argc {
                            optarg = *argv.add(optind as usize);
                            optind += 1;
                        } else {
                            return if !optstring.is_null()
                                && CStr::from_ptr(optstring).to_bytes().first() == Some(&b':')
                            {
                                c_int::from(b':')
                            } else {
                                c_int::from(b'?')
                            };
                        }
                    } else if kind == LongArgKind::Optional && has_eq {
                        optarg = arg.add(eq_off + 1);
                    }
                    if table[index].has_flag {
                        *flags[index] = vals[index];
                        return 0;
                    }
                    return vals[index];
                }
            }
        }

        if optstring.is_null() {
            return -1;
        }
        getopt(argc, argv, optstring)
    }
}

/// Parses short and long command-line options (`getopt_long(3)`).
///
/// # Safety
///
/// `argv` holds `argc` NUL-terminated strings; `optstring` and each `longopts[].name`
/// must be NUL-terminated; `longopts` is terminated by a null `name`; `longindex` may be null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getopt_long(
    argc: c_int,
    argv: *const *mut c_char,
    optstring: *const c_char,
    longopts: *const option,
    longindex: *mut c_int,
) -> c_int {
    // SAFETY: forwarded with caller contracts.
    unsafe { getopt_long_inner(argc, argv, optstring, longopts, longindex, false) }
}

/// Like [`getopt_long`] but a single `-` may introduce a long option (`getopt_long_only(3)`).
///
/// # Safety
///
/// See [`getopt_long`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getopt_long_only(
    argc: c_int,
    argv: *const *mut c_char,
    optstring: *const c_char,
    longopts: *const option,
    longindex: *mut c_int,
) -> c_int {
    // SAFETY: forwarded with caller contracts.
    unsafe { getopt_long_inner(argc, argv, optstring, longopts, longindex, true) }
}

/// Detaches the calling process into the background (`daemon(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn daemon(nochdir: c_int, noclose: c_int) -> c_int {
    let devnull = if noclose == 0 {
        // SAFETY: `c"/dev/null"` is a static NUL-terminated path; opened before `fork` so fd
        // exhaustion (`EMFILE`/`ENFILE`) fails in the parent without spawning an orphan.
        // `O_CLOEXEC` closes the window where a concurrent `exec` would inherit it.
        let fd = unsafe {
            crate::fcntl::openat_raw(
                crate::fcntl::AT_FDCWD,
                c"/dev/null".as_ptr(),
                crate::fcntl::O_RDWR | crate::fcntl::O_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return -1;
        }
        fd
    } else {
        -1
    };

    let pid = fork();
    if pid < 0 {
        if devnull >= 0 {
            let saved = crate::errno::get_errno();
            // SAFETY: `devnull` was opened above and is not shared across threads.
            let _ = unsafe { close(devnull) };
            set_errno(saved);
        }
        return -1;
    }
    if pid > 0 {
        _exit(0);
    }

    if setsid() < 0 {
        if devnull >= 0 {
            let saved = crate::errno::get_errno();
            // SAFETY: `devnull` was opened before `fork` and inherited exclusively by child.
            let _ = unsafe { close(devnull) };
            set_errno(saved);
        }
        return -1;
    }
    if nochdir == 0 {
        // SAFETY: `c"/"` is a static NUL-terminated path.
        if unsafe { chdir(c"/".as_ptr()) } < 0 {
            if devnull >= 0 {
                let saved = crate::errno::get_errno();
                // SAFETY: `devnull` is an open fd owned by this child process.
                let _ = unsafe { close(devnull) };
                set_errno(saved);
            }
            return -1;
        }
    }
    if devnull >= 0 {
        // Fail closed: a session leader whose stdio still points at the
        // original terminal is not a successful daemonize.
        if dup2(devnull, 0) < 0 || dup2(devnull, 1) < 0 || dup2(devnull, 2) < 0 {
            let saved = crate::errno::get_errno();
            // SAFETY: `devnull` is still owned by this child.
            let _ = unsafe { close(devnull) };
            set_errno(saved);
            return -1;
        }
        // Linux `dup2(fd, fd)` is a no-op that leaves `FD_CLOEXEC` set. Clear
        // it on 0..=2 so a later `exec` does not drop the daemon's stdio
        // (same policy as `popen`'s child path).
        for stdfd in [0, 1, 2] {
            // SAFETY: `F_GETFD` takes no extra args.
            let fdflags = unsafe { fcntl(stdfd, F_GETFD) };
            if fdflags < 0 {
                let saved = crate::errno::get_errno();
                if devnull > 2 {
                    // SAFETY: spare `/dev/null` fd still open.
                    let _ = unsafe { close(devnull) };
                }
                set_errno(saved);
                return -1;
            }
            if (fdflags & FD_CLOEXEC) != 0 {
                // SAFETY: `F_SETFD` takes one `c_int`.
                if unsafe { fcntl(stdfd, F_SETFD, fdflags & !FD_CLOEXEC) } < 0 {
                    let saved = crate::errno::get_errno();
                    if devnull > 2 {
                        // SAFETY: spare `/dev/null` fd still open.
                        let _ = unsafe { close(devnull) };
                    }
                    set_errno(saved);
                    return -1;
                }
            }
        }
        if devnull > 2 {
            // SAFETY: `devnull` has been duplicated onto descriptors 0..=2.
            let _ = unsafe { close(devnull) };
        }
    }
    0
}

/// Returns `Some(true/false)` when the supplementary group list is readable,
/// or `None` when `getgroups`/`malloc` fails (caller should fail closed).
fn group_member_checked(gid: gid_t) -> Option<bool> {
    let mut small = [0 as gid_t; 64];
    loop {
        // SAFETY: a zero size asks only for the count.
        let count = unsafe { getgroups(0, null_mut()) };
        let Ok(len) = usize::try_from(count) else {
            return None;
        };
        let (buf, heap) = if len <= small.len() {
            (small.as_mut_ptr(), false)
        } else {
            let p = crate::malloc::malloc(len * size_of::<gid_t>()).cast::<gid_t>();
            if p.is_null() {
                return None;
            }
            (p, true)
        };
        let capacity = if heap { count } else { small.len() as c_int };
        // SAFETY: `buf` holds `capacity` group IDs.
        let got = unsafe { getgroups(capacity, buf) };
        let found = usize::try_from(got).ok().map(|n| {
            // SAFETY: the kernel filled the first `n` entries.
            unsafe { core::slice::from_raw_parts(buf, n) }.contains(&gid)
        });
        if heap {
            // SAFETY: `buf` came from `malloc` above.
            unsafe { crate::malloc::free(buf.cast()) };
        }
        // The group list can grow between the two calls; retry on EINVAL.
        if got >= 0 {
            return found;
        }
        if get_errno() != EINVAL {
            return None;
        }
    }
}

/// Returns 1 if `gid` is among the caller's supplementary groups, else 0.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn group_member(gid: gid_t) -> c_int {
    // POSIX has no error channel; map undetermined → 0 (not a member).
    // Callers that must not forge allow use [`group_member_checked`].
    c_int::from(group_member_checked(gid) == Some(true))
}

/// Makes the caller the leader of a new process group (`setpgid(0, 0)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setpgrp() -> c_int {
    setpgid(0, 0)
}

/// Simulates a hangup on the controlling terminal.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn vhangup() -> c_int {
    // SAFETY: `vhangup` takes no arguments.
    crate::ret_c_int(unsafe { syscall0(nr::VHANGUP) })
}

/// The soft `RLIMIT_NOFILE` limit, or 256 when it cannot be read.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getdtablesize() -> c_int {
    let mut limit = crate::types::rlimit::default();
    // SAFETY: `limit` is a writable local.
    if unsafe { crate::sys::resource::getrlimit(crate::sys::resource::RLIMIT_NOFILE, &mut limit) }
        < 0
    {
        return 256;
    }
    limit.rlim_cur as c_int
}

/// Checks `mode` access to `path` with the effective rather than the real
/// user and group IDs (glibc's POSIX `euidaccess`).
///
/// # Safety
///
/// `path` must be a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn euidaccess(path: *const c_char, mode: c_int) -> c_int {
    // Prefer the kernel `AT_EACCESS` path (ACLs / capabilities). When
    // `faccessat2` is absent this fails closed with `ENOSYS` rather than a
    // mode-bit forge that can disagree with the kernel.
    // SAFETY: `path` is NUL-terminated per the contract.
    unsafe { faccessat(AT_FDCWD, path, mode, AT_EACCESS) }
}

/// The current directory as a `malloc`ed string, preferring `$PWD` when it
/// names the same directory as `.`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn get_current_dir_name() -> *mut c_char {
    // Under AT_SECURE ignore attacker-controlled `PWD` (not in the scrub list
    // because non-secure code legitimately prefers it).
    let pwd = if crate::secure::is_secure_execution() {
        core::ptr::null_mut()
    } else {
        // SAFETY: the name is a NUL-terminated literal.
        unsafe { crate::stdlib::getenv(c"PWD".as_ptr()) }
    };
    if !pwd.is_null() {
        // SAFETY: `pwd` is a NUL-terminated environ entry.
        let pwd_bytes = unsafe { CStr::from_ptr(pwd) }.to_bytes();
        // glibc: only absolute `PWD` values are eligible.
        if pwd_bytes.starts_with(b"/") {
            let mut dot = crate::sys::stat::stat::default();
            let mut named = crate::sys::stat::stat::default();
            // SAFETY: both paths are NUL-terminated; both buffers are locals.
            let same = unsafe { stat(c".".as_ptr(), &mut dot) == 0 && stat(pwd, &mut named) == 0 }
                && dot.st_dev == named.st_dev
                && dot.st_ino == named.st_ino;
            if same {
                // SAFETY: `pwd` is a NUL-terminated environment string.
                return unsafe { crate::string::strdup(pwd) };
            }
        }
    }
    // SAFETY: a null buffer asks `getcwd` to allocate.
    unsafe { getcwd(null_mut(), 0) }
}

/// Executes the program named by `path` relative to `dirfd` (`execveat(2)`).
///
/// # Safety
///
/// `path` must be NUL-terminated; `argv` and `envp` must be null-terminated
/// arrays of NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execveat(
    dirfd: c_int,
    path: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
    flags: c_int,
) -> c_int {
    // SAFETY: the kernel validates every pointer and returns on failure only.
    crate::ret_c_int(unsafe {
        pure_syscall::syscall5(
            nr::EXECVEAT,
            dirfd as usize,
            path as usize,
            argv as usize,
            envp as usize,
            flags as usize,
        )
    })
}

/// Closes (or with `CLOSE_RANGE_CLOEXEC` marks) descriptors `first..=last`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn close_range(first: c_uint, last: c_uint, flags: c_int) -> c_int {
    // SAFETY: `close_range` takes no pointer arguments.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::CLOSE_RANGE,
            first as usize,
            last as usize,
            flags as usize,
        )
    })
}

/// Closes every descriptor from `lowfd` up. Aborts, as glibc does, when some
/// descriptor cannot be closed.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn closefrom(lowfd: c_int) {
    let from = lowfd.max(0);
    if close_range(from as c_uint, c_uint::MAX, 0) == 0 {
        return;
    }
    if closefrom_fallback(from, true).is_err() {
        crate::fortify::fortify_fail(b"closefrom failed to close a file descriptor");
    }
}

/// glibc's `__closefrom_fallback`: closes every descriptor at or above `from`
/// listed in `/proc/self/fd`. With `dirfd_fallback`, a listing that cannot be
/// opened for lack of descriptors frees one by closing upward from `from` and
/// is tried again.
///
/// Uses only raw, non-cancellable system calls and never touches `errno`, so
/// a `CLONE_VM` spawn child may call it; returns the error that stopped it.
pub(crate) fn closefrom_fallback(from: c_int, dirfd_fallback: bool) -> Result<(), c_int> {
    use crate::fcntl::{O_CLOEXEC, O_DIRECTORY, O_RDONLY};
    let open_listing = || {
        // SAFETY: the path is a NUL-terminated literal.
        decode(unsafe {
            syscall4(
                nr::OPENAT,
                AT_FDCWD as usize,
                c"/proc/self/fd/".as_ptr() as usize,
                (O_RDONLY | O_DIRECTORY | O_CLOEXEC) as usize,
                0,
            )
        })
        .map(|fd| fd as c_int)
        .map_err(|e| e.0)
    };
    let close_raw = |fd: c_int| {
        // SAFETY: `close` takes no pointer arguments.
        decode(unsafe { syscall1(nr::CLOSE, fd as usize) })
    };
    let dirfd = match open_listing() {
        Ok(fd) => fd,
        Err(err) => {
            if (err != crate::errno::EMFILE
                && err != crate::errno::ENFILE
                && err != crate::errno::ENOMEM)
                || !dirfd_fallback
            {
                return Err(err);
            }
            for fd in from..c_int::MAX {
                match close_raw(fd) {
                    Err(e) if e.0 == crate::errno::EBADF => continue,
                    _ => break,
                }
            }
            open_listing()?
        }
    };
    let mut buf = [0u8; 1024];
    let result = loop {
        // SAFETY: `buf` is writable for its full length.
        let n = match decode(unsafe {
            syscall3(
                nr::GETDENTS64,
                dirfd as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
            )
        }) {
            Ok(0) => break Ok(()),
            Ok(n) => n,
            Err(e) => break Err(e.0),
        };
        let mut closed = false;
        let mut off = 0;
        let mut close_err: Option<c_int> = None;
        while off + 19 < n {
            let reclen = usize::from(u16::from_ne_bytes([buf[off + 16], buf[off + 17]]));
            if reclen == 0 || off + reclen > n {
                // Corrupt/truncated dent — same fail-closed policy as spawn's
                // `mark_cloexec_via_procfd` (do not claim every FD was closed).
                close_err = Some(crate::errno::EINVAL);
                break;
            }
            let name = &buf[off + 19..off + reclen];
            off += reclen;
            if name.first() == Some(&b'.') {
                continue;
            }
            let fd = name
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .fold(0i64, |acc, b| {
                    (acc * 10 + i64::from(b - b'0')).min(i64::from(c_int::MAX))
                });
            let fd = fd as c_int;
            if fd == dirfd || fd < from {
                continue;
            }
            // Fail closed on unexpected `close` errors so spawn/closefrom
            // cannot claim every descriptor above `from` was dropped.
            match close_raw(fd) {
                Ok(_) => closed = true,
                Err(e) if e.0 == crate::errno::EBADF => {}
                Err(e) => {
                    close_err = Some(e.0);
                    break;
                }
            }
        }
        if let Some(e) = close_err {
            break Err(e);
        }
        if closed {
            // SAFETY: `lseek` takes no pointer arguments.
            let raw = unsafe { syscall3(nr::LSEEK, dirfd as usize, 0, SEEK_SET as usize) };
            if let Err(e) = decode(raw) {
                break Err(e.0);
            }
        }
    };
    let _ = close_raw(dirfd);
    result
}

/// The current program break as last reported by the kernel (`__curbrk`).
/// Null until the first `brk`/`sbrk` call.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut __curbrk: *mut c_void = null_mut();

fn curbrk() -> &'static core::sync::atomic::AtomicPtr<c_void> {
    // SAFETY: `__curbrk` is a static, suitably aligned pointer that is only
    // accessed atomically here; `AtomicPtr<T>` has the layout of `*mut T`.
    unsafe { core::sync::atomic::AtomicPtr::from_ptr(&raw mut __curbrk) }
}

/// Sets the program break to `addr` (`brk(2)`).
///
/// # Safety
///
/// Shrinking the break invalidates memory beyond the new end; nothing may
/// still use it.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn brk(addr: *mut c_void) -> c_int {
    // SAFETY: the kernel never fails `brk`; it returns the resulting break.
    let current = unsafe { syscall1(nr::BRK, addr as usize) } as usize;
    curbrk().store(
        core::ptr::with_exposed_provenance_mut(current),
        Ordering::Relaxed,
    );
    if current < addr as usize {
        set_errno(ENOMEM);
        return -1;
    }
    0
}

/// Moves the program break by `increment` bytes and returns the previous
/// break, or `(void *) -1` with `errno` set (`sbrk(2)`).
///
/// # Safety
///
/// A negative `increment` invalidates memory beyond the new end; nothing may
/// still use it.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sbrk(increment: isize) -> *mut c_void {
    let failed = core::ptr::without_provenance_mut(usize::MAX);
    // SAFETY: querying the break with a null address never moves it.
    if curbrk().load(Ordering::Relaxed).is_null() && unsafe { brk(null_mut()) } < 0 {
        return failed;
    }
    let old = curbrk().load(Ordering::Relaxed);
    if increment == 0 {
        return old;
    }
    let old_addr = old as usize;
    let overflow = if increment > 0 {
        old_addr.checked_add(increment.unsigned_abs()).is_none()
    } else {
        old_addr < increment.unsigned_abs()
    };
    if overflow {
        set_errno(ENOMEM);
        return failed;
    }
    // SAFETY: forwarded under the caller's contract.
    if unsafe { brk(old.wrapping_byte_offset(increment)) } < 0 {
        return failed;
    }
    old
}

/// Obsolete BSD stack-growth call; always fails with `ENOSYS` (`sstk`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sstk(_increment: c_int) -> *mut c_void {
    set_errno(ENOSYS);
    core::ptr::without_provenance_mut(usize::MAX)
}

/// Enables process accounting into `filename`, or disables it when null (`acct(2)`).
///
/// # Safety
///
/// `filename` must be null or a NUL-terminated path.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn acct(filename: *const c_char) -> c_int {
    // SAFETY: kernel validates the optional path.
    crate::ret_c_int(unsafe { syscall1(nr::ACCT, filename as usize) })
}

/// Changes the root directory to the directory open on `fd` (`fchroot(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fchroot(fd: c_int, flags: c_uint) -> c_int {
    // SAFETY: `fchroot` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::FCHROOT, fd as usize, flags as usize) })
}

c_function_alias! {
    "__sbrk" => sbrk,
    "eaccess" => euidaccess,
    "__close" => close,
    "__dup2" => dup2,
    "__getpagesize" => getpagesize,
    "__getpgid" => getpgid,
    "__getpid" => getpid,
    "__lseek" => lseek,
    "__pipe" => pipe,
    "__pread64" => pread64,
    "__pwrite64" => pwrite64,
    "__read" => read,
    "__write" => write,
    "__posix_getopt" => getopt,
    "__setpgid" => setpgid,
    "__sysconf" => sysconf,
    "llseek" => lseek,
    "lockf64" => lockf,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fcntl::O_CLOEXEC;

    #[test]
    fn getpid_matches_the_standard_library() {
        assert_eq!(getpid() as u32, std::process::id());
    }

    #[test]
    fn write_read_seek_and_close_round_trip_through_a_file() {
        let path = std::env::temp_dir().join(format!("purelibc-unistd-{}", std::process::id()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .expect("create temp file");
        use std::os::fd::AsRawFd;
        let fd = file.as_raw_fd();

        let payload = b"purelibc round trip";
        // SAFETY: `payload` is readable for its full length.
        let written = unsafe { write(fd, payload.as_ptr().cast(), payload.len()) };
        assert_eq!(written, payload.len() as ssize_t);

        assert_eq!(lseek(fd, 0, SEEK_SET), 0);

        let mut back = [0u8; 32];
        // SAFETY: `back` is writable for its full length.
        let read_bytes = unsafe { read(fd, back.as_mut_ptr().cast(), back.len()) };
        assert_eq!(read_bytes, payload.len() as ssize_t);
        assert_eq!(&back[..payload.len()], payload);

        // SAFETY: `fd` was opened above and is not closed elsewhere.
        assert_eq!(unsafe { close(fd) }, 0);
        core::mem::forget(file);
        std::fs::remove_file(&path).expect("remove temp file");
    }

    #[test]
    fn pipe_and_dup2_transfer_bytes() {
        let mut fds = [-1 as c_int; 2];
        // SAFETY: `fds` is valid for 2 ints.
        assert_eq!(unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) }, 0);
        let msg = b"pipe-ok";
        // SAFETY: `msg` is readable.
        assert_eq!(unsafe { write(fds[1], msg.as_ptr().cast(), msg.len()) }, 7);
        let mut out = [0u8; 7];
        // SAFETY: `out` is writable.
        assert_eq!(unsafe { read(fds[0], out.as_mut_ptr().cast(), 7) }, 7);
        assert_eq!(&out, msg);
        // SAFETY: both pipe fds were opened by `pipe2`.
        assert_eq!(unsafe { close(fds[0]) }, 0);
        // SAFETY: `fds[1]` was opened by `pipe2`.
        assert_eq!(unsafe { close(fds[1]) }, 0);
    }

    #[test]
    fn read_rejects_counts_above_isize_max_with_einval() {
        let _serial = crate::errno_test_guard();
        crate::errno::set_errno(0);
        let mut byte = 0u8;
        // SAFETY: the length check fails before the kernel is entered, so `buf` is
        // never accessed.
        let rc = unsafe { read(0, (&mut byte as *mut u8).cast(), usize::MAX) };
        assert_eq!(rc, -1);
        // SAFETY: `__errno_location` returns the address of the live errno cell.
        let errno_now = unsafe { *crate::errno::__errno_location() };
        assert_eq!(errno_now, crate::errno::EINVAL);
    }
}
