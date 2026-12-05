//! Drop-in replacement for the `libc` crate backed by [`purelibc`] instead of host C FFI.
//!
//! Downstream crates can override `libc` via `[patch.crates-io]` so all `libc::*` types,
//! constants, and functions resolve to pure-Rust Linux syscalls in [`purelibc`].

#![no_std]
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

pub use core::ffi::{c_double, c_float, c_schar, c_uchar};

/// Signed 8-bit integer (`int8_t`).
pub type int8_t = i8;
/// Signed 16-bit integer (`int16_t`).
pub type int16_t = i16;
/// Signed 32-bit integer (`int32_t`).
pub type int32_t = i32;
/// Signed 64-bit integer (`int64_t`).
pub type int64_t = i64;
/// Unsigned 8-bit integer (`uint8_t`).
pub type uint8_t = u8;
/// Unsigned 16-bit integer (`uint16_t`).
pub type uint16_t = u16;
/// Unsigned 32-bit integer (`uint32_t`).
pub type uint32_t = u32;
/// Unsigned 64-bit integer (`uint64_t`).
pub type uint64_t = u64;
/// Signal handler pointer (`sighandler_t`).
pub type sighandler_t = usize;

pub use purelibc::unistd::{purelibc_syscall as syscall, purelibc_vfork as vfork};

pub use purelibc::aio::*;
pub use purelibc::arpa::inet::*;
pub use purelibc::complex::*;
pub use purelibc::ctype::*;
pub use purelibc::dirent::*;
pub use purelibc::dlfcn::*;
pub use purelibc::errno::*;
pub use purelibc::fcntl::*;
pub use purelibc::fenv::*;
pub use purelibc::fnmatch::*;
pub use purelibc::ftw::*;
pub use purelibc::glob::*;
pub use purelibc::grp::*;
pub use purelibc::iconv::*;
pub use purelibc::link::*;
pub use purelibc::locale::*;
pub use purelibc::malloc::{
    aligned_alloc, calloc, free, malloc, memalign, posix_memalign, realloc, reallocarray,
};
pub use purelibc::math::*;
pub use purelibc::mntent::*;
pub use purelibc::monetary::*;
pub use purelibc::mqueue::*;
pub use purelibc::net::if_::*;
pub use purelibc::netdb::*;
pub use purelibc::netinet::in_::*;
pub use purelibc::netinet::tcp::*;
pub use purelibc::nl_types::*;
pub use purelibc::poll::*;
pub use purelibc::pthread::*;
pub use purelibc::pwd::*;
pub use purelibc::regex::*;
pub use purelibc::resolv::*;
pub use purelibc::sched::*;
pub use purelibc::search::*;
pub use purelibc::semaphore::*;
pub use purelibc::setjmp::*;
pub use purelibc::signal::*;
pub use purelibc::spawn::*;
pub use purelibc::stdio::printf::*;
pub use purelibc::stdio::scanf::*;
pub use purelibc::stdio::*;
pub use purelibc::stdlib::qsort::*;
pub use purelibc::stdlib::rand::*;
pub use purelibc::stdlib::strtod::*;
pub use purelibc::stdlib::strtol::*;
pub use purelibc::stdlib::*;
pub use purelibc::string::*;
pub use purelibc::sys::auxv::*;
pub use purelibc::sys::epoll::*;
pub use purelibc::sys::eventfd::*;
pub use purelibc::sys::file::*;
pub use purelibc::sys::inotify::*;
pub use purelibc::sys::ioctl::*;
pub use purelibc::sys::ipc::*;
pub use purelibc::sys::mman::*;
pub use purelibc::sys::msg::*;
pub use purelibc::sys::prctl::*;
pub use purelibc::sys::random::*;
pub use purelibc::sys::resource::*;
pub use purelibc::sys::select::*;
pub use purelibc::sys::sem::*;
pub use purelibc::sys::sendfile::*;
pub use purelibc::sys::shm::*;
pub use purelibc::sys::signalfd::*;
pub use purelibc::sys::socket::*;
pub use purelibc::sys::stat::*;
pub use purelibc::sys::statfs::*;
pub use purelibc::sys::statvfs::*;
pub use purelibc::sys::timerfd::*;
pub use purelibc::sys::times::*;
pub use purelibc::sys::uio::*;
pub use purelibc::sys::un::*;
pub use purelibc::sys::utsname::*;
pub use purelibc::sys::wait::*;
pub use purelibc::syslog::*;
pub use purelibc::termios::*;
pub use purelibc::time::*;
pub use purelibc::types::*;
pub use purelibc::unistd::*;
pub use purelibc::utmpx::*;
pub use purelibc::wchar::*;
pub use purelibc::wctype::*;
pub use purelibc::wordexp::*;

// ---------------------------------------------------------------------------
// Linux syscall numbers (`SYS_*`) sourced from `pure_syscall::nr`
// ---------------------------------------------------------------------------

use pure_syscall::nr;

/// `read(2)` syscall number.
pub const SYS_read: purelibc::types::c_long = nr::READ as purelibc::types::c_long;
/// `write(2)` syscall number.
pub const SYS_write: purelibc::types::c_long = nr::WRITE as purelibc::types::c_long;
/// `close(2)` syscall number.
pub const SYS_close: purelibc::types::c_long = nr::CLOSE as purelibc::types::c_long;
/// `fstat(2)` syscall number.
pub const SYS_fstat: purelibc::types::c_long = nr::FSTAT as purelibc::types::c_long;
/// `lseek(2)` syscall number.
pub const SYS_lseek: purelibc::types::c_long = nr::LSEEK as purelibc::types::c_long;
/// `mmap(2)` syscall number.
pub const SYS_mmap: purelibc::types::c_long = nr::MMAP as purelibc::types::c_long;
/// `mprotect(2)` syscall number.
pub const SYS_mprotect: purelibc::types::c_long = nr::MPROTECT as purelibc::types::c_long;
/// `munmap(2)` syscall number.
pub const SYS_munmap: purelibc::types::c_long = nr::MUNMAP as purelibc::types::c_long;
/// `rt_sigaction(2)` syscall number.
pub const SYS_rt_sigaction: purelibc::types::c_long = nr::RT_SIGACTION as purelibc::types::c_long;
/// `rt_sigprocmask(2)` syscall number.
pub const SYS_rt_sigprocmask: purelibc::types::c_long =
    nr::RT_SIGPROCMASK as purelibc::types::c_long;
/// `rt_sigreturn(2)` syscall number.
pub const SYS_rt_sigreturn: purelibc::types::c_long = nr::RT_SIGRETURN as purelibc::types::c_long;
/// `ioctl(2)` syscall number.
pub const SYS_ioctl: purelibc::types::c_long = nr::IOCTL as purelibc::types::c_long;
/// `pread64(2)` syscall number.
pub const SYS_pread64: purelibc::types::c_long = nr::PREAD64 as purelibc::types::c_long;
/// `pwrite64(2)` syscall number.
pub const SYS_pwrite64: purelibc::types::c_long = nr::PWRITE64 as purelibc::types::c_long;
/// `readv(2)` syscall number.
pub const SYS_readv: purelibc::types::c_long = nr::READV as purelibc::types::c_long;
/// `writev(2)` syscall number.
pub const SYS_writev: purelibc::types::c_long = nr::WRITEV as purelibc::types::c_long;
/// `sched_yield(2)` syscall number.
pub const SYS_sched_yield: purelibc::types::c_long = nr::SCHED_YIELD as purelibc::types::c_long;
/// `mremap(2)` syscall number.
pub const SYS_mremap: purelibc::types::c_long = nr::MREMAP as purelibc::types::c_long;
/// `msync(2)` syscall number.
pub const SYS_msync: purelibc::types::c_long = nr::MSYNC as purelibc::types::c_long;
/// `madvise(2)` syscall number.
pub const SYS_madvise: purelibc::types::c_long = nr::MADVISE as purelibc::types::c_long;
/// `dup(2)` syscall number.
pub const SYS_dup: purelibc::types::c_long = nr::DUP as purelibc::types::c_long;
/// `dup3(2)` syscall number.
pub const SYS_dup3: purelibc::types::c_long = nr::DUP3 as purelibc::types::c_long;
/// `nanosleep(2)` syscall number.
pub const SYS_nanosleep: purelibc::types::c_long = nr::NANOSLEEP as purelibc::types::c_long;
/// `getpid(2)` syscall number.
pub const SYS_getpid: purelibc::types::c_long = nr::GETPID as purelibc::types::c_long;
/// `sendfile(2)` syscall number.
pub const SYS_sendfile: purelibc::types::c_long = nr::SENDFILE as purelibc::types::c_long;
/// `socket(2)` syscall number.
pub const SYS_socket: purelibc::types::c_long = nr::SOCKET as purelibc::types::c_long;
/// `connect(2)` syscall number.
pub const SYS_connect: purelibc::types::c_long = nr::CONNECT as purelibc::types::c_long;
/// `accept(2)` syscall number.
pub const SYS_accept: purelibc::types::c_long = nr::ACCEPT as purelibc::types::c_long;
/// `sendto(2)` syscall number.
pub const SYS_sendto: purelibc::types::c_long = nr::SENDTO as purelibc::types::c_long;
/// `recvfrom(2)` syscall number.
pub const SYS_recvfrom: purelibc::types::c_long = nr::RECVFROM as purelibc::types::c_long;
/// `sendmsg(2)` syscall number.
pub const SYS_sendmsg: purelibc::types::c_long = nr::SENDMSG as purelibc::types::c_long;
/// `recvmsg(2)` syscall number.
pub const SYS_recvmsg: purelibc::types::c_long = nr::RECVMSG as purelibc::types::c_long;
/// `shutdown(2)` syscall number.
pub const SYS_shutdown: purelibc::types::c_long = nr::SHUTDOWN as purelibc::types::c_long;
/// `bind(2)` syscall number.
pub const SYS_bind: purelibc::types::c_long = nr::BIND as purelibc::types::c_long;
/// `listen(2)` syscall number.
pub const SYS_listen: purelibc::types::c_long = nr::LISTEN as purelibc::types::c_long;
/// `getsockname(2)` syscall number.
pub const SYS_getsockname: purelibc::types::c_long = nr::GETSOCKNAME as purelibc::types::c_long;
/// `getpeername(2)` syscall number.
pub const SYS_getpeername: purelibc::types::c_long = nr::GETPEERNAME as purelibc::types::c_long;
/// `socketpair(2)` syscall number.
pub const SYS_socketpair: purelibc::types::c_long = nr::SOCKETPAIR as purelibc::types::c_long;
/// `setsockopt(2)` syscall number.
pub const SYS_setsockopt: purelibc::types::c_long = nr::SETSOCKOPT as purelibc::types::c_long;
/// `getsockopt(2)` syscall number.
pub const SYS_getsockopt: purelibc::types::c_long = nr::GETSOCKOPT as purelibc::types::c_long;
/// `clone(2)` syscall number.
pub const SYS_clone: purelibc::types::c_long = nr::CLONE as purelibc::types::c_long;
/// `execve(2)` syscall number.
pub const SYS_execve: purelibc::types::c_long = nr::EXECVE as purelibc::types::c_long;
/// `exit(2)` syscall number.
pub const SYS_exit: purelibc::types::c_long = nr::EXIT as purelibc::types::c_long;
/// `wait4(2)` syscall number.
pub const SYS_wait4: purelibc::types::c_long = nr::WAIT4 as purelibc::types::c_long;
/// `kill(2)` syscall number.
pub const SYS_kill: purelibc::types::c_long = nr::KILL as purelibc::types::c_long;
/// `uname(2)` syscall number.
pub const SYS_uname: purelibc::types::c_long = nr::UNAME as purelibc::types::c_long;
/// `fcntl(2)` syscall number.
pub const SYS_fcntl: purelibc::types::c_long = nr::FCNTL as purelibc::types::c_long;
/// `flock(2)` syscall number.
pub const SYS_flock: purelibc::types::c_long = nr::FLOCK as purelibc::types::c_long;
/// `fsync(2)` syscall number.
pub const SYS_fsync: purelibc::types::c_long = nr::FSYNC as purelibc::types::c_long;
/// `fdatasync(2)` syscall number.
pub const SYS_fdatasync: purelibc::types::c_long = nr::FDATASYNC as purelibc::types::c_long;
/// `truncate(2)` syscall number.
pub const SYS_truncate: purelibc::types::c_long = nr::TRUNCATE as purelibc::types::c_long;
/// `ftruncate(2)` syscall number.
pub const SYS_ftruncate: purelibc::types::c_long = nr::FTRUNCATE as purelibc::types::c_long;
/// `getcwd(2)` syscall number.
pub const SYS_getcwd: purelibc::types::c_long = nr::GETCWD as purelibc::types::c_long;
/// `chdir(2)` syscall number.
pub const SYS_chdir: purelibc::types::c_long = nr::CHDIR as purelibc::types::c_long;
/// `fchdir(2)` syscall number.
pub const SYS_fchdir: purelibc::types::c_long = nr::FCHDIR as purelibc::types::c_long;
/// `fchmod(2)` syscall number.
pub const SYS_fchmod: purelibc::types::c_long = nr::FCHMOD as purelibc::types::c_long;
/// `umask(2)` syscall number.
pub const SYS_umask: purelibc::types::c_long = nr::UMASK as purelibc::types::c_long;
/// `gettimeofday(2)` syscall number.
pub const SYS_gettimeofday: purelibc::types::c_long = nr::GETTIMEOFDAY as purelibc::types::c_long;
/// `getrusage(2)` syscall number.
pub const SYS_getrusage: purelibc::types::c_long = nr::GETRUSAGE as purelibc::types::c_long;
/// `getuid(2)` syscall number.
pub const SYS_getuid: purelibc::types::c_long = nr::GETUID as purelibc::types::c_long;
/// `getgid(2)` syscall number.
pub const SYS_getgid: purelibc::types::c_long = nr::GETGID as purelibc::types::c_long;
/// `setuid(2)` syscall number.
pub const SYS_setuid: purelibc::types::c_long = nr::SETUID as purelibc::types::c_long;
/// `setgid(2)` syscall number.
pub const SYS_setgid: purelibc::types::c_long = nr::SETGID as purelibc::types::c_long;
/// `geteuid(2)` syscall number.
pub const SYS_geteuid: purelibc::types::c_long = nr::GETEUID as purelibc::types::c_long;
/// `getegid(2)` syscall number.
pub const SYS_getegid: purelibc::types::c_long = nr::GETEGID as purelibc::types::c_long;
/// `setpgid(2)` syscall number.
pub const SYS_setpgid: purelibc::types::c_long = nr::SETPGID as purelibc::types::c_long;
/// `getppid(2)` syscall number.
pub const SYS_getppid: purelibc::types::c_long = nr::GETPPID as purelibc::types::c_long;
/// `setsid(2)` syscall number.
pub const SYS_setsid: purelibc::types::c_long = nr::SETSID as purelibc::types::c_long;
/// `getgroups(2)` syscall number.
pub const SYS_getgroups: purelibc::types::c_long = nr::GETGROUPS as purelibc::types::c_long;
/// `setgroups(2)` syscall number.
pub const SYS_setgroups: purelibc::types::c_long = nr::SETGROUPS as purelibc::types::c_long;
/// `getpgid(2)` syscall number.
pub const SYS_getpgid: purelibc::types::c_long = nr::GETPGID as purelibc::types::c_long;
/// `getsid(2)` syscall number.
pub const SYS_getsid: purelibc::types::c_long = nr::GETSID as purelibc::types::c_long;
/// `rt_sigpending(2)` syscall number.
pub const SYS_rt_sigpending: purelibc::types::c_long = nr::RT_SIGPENDING as purelibc::types::c_long;
/// `rt_sigtimedwait(2)` syscall number.
pub const SYS_rt_sigtimedwait: purelibc::types::c_long =
    nr::RT_SIGTIMEDWAIT as purelibc::types::c_long;
/// `rt_sigsuspend(2)` syscall number.
pub const SYS_rt_sigsuspend: purelibc::types::c_long = nr::RT_SIGSUSPEND as purelibc::types::c_long;
/// `sigaltstack(2)` syscall number.
pub const SYS_sigaltstack: purelibc::types::c_long = nr::SIGALTSTACK as purelibc::types::c_long;
/// `statfs(2)` syscall number.
pub const SYS_statfs: purelibc::types::c_long = nr::STATFS as purelibc::types::c_long;
/// `fstatfs(2)` syscall number.
pub const SYS_fstatfs: purelibc::types::c_long = nr::FSTATFS as purelibc::types::c_long;
/// `sched_setscheduler(2)` syscall number.
pub const SYS_sched_setscheduler: purelibc::types::c_long =
    nr::SCHED_SETSCHEDULER as purelibc::types::c_long;
/// `sched_getscheduler(2)` syscall number.
pub const SYS_sched_getscheduler: purelibc::types::c_long =
    nr::SCHED_GETSCHEDULER as purelibc::types::c_long;
/// `sched_get_priority_max(2)` syscall number.
pub const SYS_sched_get_priority_max: purelibc::types::c_long =
    nr::SCHED_GET_PRIORITY_MAX as purelibc::types::c_long;
/// `sched_get_priority_min(2)` syscall number.
pub const SYS_sched_get_priority_min: purelibc::types::c_long =
    nr::SCHED_GET_PRIORITY_MIN as purelibc::types::c_long;
/// `prctl(2)` syscall number.
pub const SYS_prctl: purelibc::types::c_long = nr::PRCTL as purelibc::types::c_long;
/// `chroot(2)` syscall number.
pub const SYS_chroot: purelibc::types::c_long = nr::CHROOT as purelibc::types::c_long;
/// `sync(2)` syscall number.
pub const SYS_sync: purelibc::types::c_long = nr::SYNC as purelibc::types::c_long;
/// `sethostname(2)` syscall number.
pub const SYS_sethostname: purelibc::types::c_long = nr::SETHOSTNAME as purelibc::types::c_long;
/// `gettid(2)` syscall number.
pub const SYS_gettid: purelibc::types::c_long = nr::GETTID as purelibc::types::c_long;
/// `tkill(2)` syscall number.
pub const SYS_tkill: purelibc::types::c_long = nr::TKILL as purelibc::types::c_long;
/// `futex(2)` syscall number.
pub const SYS_futex: purelibc::types::c_long = nr::FUTEX as purelibc::types::c_long;
/// `sched_setaffinity(2)` syscall number.
pub const SYS_sched_setaffinity: purelibc::types::c_long =
    nr::SCHED_SETAFFINITY as purelibc::types::c_long;
/// `sched_getaffinity(2)` syscall number.
pub const SYS_sched_getaffinity: purelibc::types::c_long =
    nr::SCHED_GETAFFINITY as purelibc::types::c_long;
/// `getdents64(2)` syscall number.
pub const SYS_getdents64: purelibc::types::c_long = nr::GETDENTS64 as purelibc::types::c_long;
/// `set_tid_address(2)` syscall number.
pub const SYS_set_tid_address: purelibc::types::c_long =
    nr::SET_TID_ADDRESS as purelibc::types::c_long;
/// `clock_gettime(2)` syscall number.
pub const SYS_clock_gettime: purelibc::types::c_long = nr::CLOCK_GETTIME as purelibc::types::c_long;
/// `clock_getres(2)` syscall number.
pub const SYS_clock_getres: purelibc::types::c_long = nr::CLOCK_GETRES as purelibc::types::c_long;
/// `clock_nanosleep(2)` syscall number.
pub const SYS_clock_nanosleep: purelibc::types::c_long =
    nr::CLOCK_NANOSLEEP as purelibc::types::c_long;
/// `exit_group(2)` syscall number.
pub const SYS_exit_group: purelibc::types::c_long = nr::EXIT_GROUP as purelibc::types::c_long;
/// `epoll_ctl(2)` syscall number.
pub const SYS_epoll_ctl: purelibc::types::c_long = nr::EPOLL_CTL as purelibc::types::c_long;
/// `tgkill(2)` syscall number.
pub const SYS_tgkill: purelibc::types::c_long = nr::TGKILL as purelibc::types::c_long;
/// `waitid(2)` syscall number.
pub const SYS_waitid: purelibc::types::c_long = nr::WAITID as purelibc::types::c_long;
/// `inotify_add_watch(2)` syscall number.
pub const SYS_inotify_add_watch: purelibc::types::c_long =
    nr::INOTIFY_ADD_WATCH as purelibc::types::c_long;
/// `inotify_rm_watch(2)` syscall number.
pub const SYS_inotify_rm_watch: purelibc::types::c_long =
    nr::INOTIFY_RM_WATCH as purelibc::types::c_long;
/// `openat(2)` syscall number.
pub const SYS_openat: purelibc::types::c_long = nr::OPENAT as purelibc::types::c_long;
/// `mkdirat(2)` syscall number.
pub const SYS_mkdirat: purelibc::types::c_long = nr::MKDIRAT as purelibc::types::c_long;
/// `fchownat(2)` syscall number.
pub const SYS_fchownat: purelibc::types::c_long = nr::FCHOWNAT as purelibc::types::c_long;
/// `newfstatat(2)` syscall number.
pub const SYS_newfstatat: purelibc::types::c_long = nr::NEWFSTATAT as purelibc::types::c_long;
/// `unlinkat(2)` syscall number.
pub const SYS_unlinkat: purelibc::types::c_long = nr::UNLINKAT as purelibc::types::c_long;
/// `renameat(2)` syscall number.
pub const SYS_renameat: purelibc::types::c_long = nr::RENAMEAT as purelibc::types::c_long;
/// `linkat(2)` syscall number.
pub const SYS_linkat: purelibc::types::c_long = nr::LINKAT as purelibc::types::c_long;
/// `symlinkat(2)` syscall number.
pub const SYS_symlinkat: purelibc::types::c_long = nr::SYMLINKAT as purelibc::types::c_long;
/// `readlinkat(2)` syscall number.
pub const SYS_readlinkat: purelibc::types::c_long = nr::READLINKAT as purelibc::types::c_long;
/// `fchmodat(2)` syscall number.
pub const SYS_fchmodat: purelibc::types::c_long = nr::FCHMODAT as purelibc::types::c_long;
/// `faccessat(2)` syscall number.
pub const SYS_faccessat: purelibc::types::c_long = nr::FACCESSAT as purelibc::types::c_long;
/// `pselect6(2)` syscall number.
pub const SYS_pselect6: purelibc::types::c_long = nr::PSELECT6 as purelibc::types::c_long;
/// `ppoll(2)` syscall number.
pub const SYS_ppoll: purelibc::types::c_long = nr::PPOLL as purelibc::types::c_long;
/// `splice(2)` syscall number.
pub const SYS_splice: purelibc::types::c_long = nr::SPLICE as purelibc::types::c_long;
/// `utimensat(2)` syscall number.
pub const SYS_utimensat: purelibc::types::c_long = nr::UTIMENSAT as purelibc::types::c_long;
/// `epoll_pwait(2)` syscall number.
pub const SYS_epoll_pwait: purelibc::types::c_long = nr::EPOLL_PWAIT as purelibc::types::c_long;
/// `timerfd_create(2)` syscall number.
pub const SYS_timerfd_create: purelibc::types::c_long =
    nr::TIMERFD_CREATE as purelibc::types::c_long;
/// `timerfd_settime(2)` syscall number.
pub const SYS_timerfd_settime: purelibc::types::c_long =
    nr::TIMERFD_SETTIME as purelibc::types::c_long;
/// `timerfd_gettime(2)` syscall number.
pub const SYS_timerfd_gettime: purelibc::types::c_long =
    nr::TIMERFD_GETTIME as purelibc::types::c_long;
/// `accept4(2)` syscall number.
pub const SYS_accept4: purelibc::types::c_long = nr::ACCEPT4 as purelibc::types::c_long;
/// `signalfd4(2)` syscall number.
pub const SYS_signalfd4: purelibc::types::c_long = nr::SIGNALFD4 as purelibc::types::c_long;
/// `eventfd2(2)` syscall number.
pub const SYS_eventfd2: purelibc::types::c_long = nr::EVENTFD2 as purelibc::types::c_long;
/// `epoll_create1(2)` syscall number.
pub const SYS_epoll_create1: purelibc::types::c_long = nr::EPOLL_CREATE1 as purelibc::types::c_long;
/// `pipe2(2)` syscall number.
pub const SYS_pipe2: purelibc::types::c_long = nr::PIPE2 as purelibc::types::c_long;
/// `inotify_init1(2)` syscall number.
pub const SYS_inotify_init1: purelibc::types::c_long = nr::INOTIFY_INIT1 as purelibc::types::c_long;
/// `preadv(2)` syscall number.
pub const SYS_preadv: purelibc::types::c_long = nr::PREADV as purelibc::types::c_long;
/// `pwritev(2)` syscall number.
pub const SYS_pwritev: purelibc::types::c_long = nr::PWRITEV as purelibc::types::c_long;
/// `prlimit64(2)` syscall number.
pub const SYS_prlimit64: purelibc::types::c_long = nr::PRLIMIT64 as purelibc::types::c_long;
/// `syncfs(2)` syscall number.
pub const SYS_syncfs: purelibc::types::c_long = nr::SYNCFS as purelibc::types::c_long;
/// `getcpu(2)` syscall number.
pub const SYS_getcpu: purelibc::types::c_long = nr::GETCPU as purelibc::types::c_long;
/// `renameat2(2)` syscall number.
pub const SYS_renameat2: purelibc::types::c_long = nr::RENAMEAT2 as purelibc::types::c_long;
/// `getrandom(2)` syscall number.
pub const SYS_getrandom: purelibc::types::c_long = nr::GETRANDOM as purelibc::types::c_long;
/// `memfd_create(2)` syscall number.
pub const SYS_memfd_create: purelibc::types::c_long = nr::MEMFD_CREATE as purelibc::types::c_long;
/// `copy_file_range(2)` syscall number.
pub const SYS_copy_file_range: purelibc::types::c_long =
    nr::COPY_FILE_RANGE as purelibc::types::c_long;
/// `statx(2)` syscall number.
pub const SYS_statx: purelibc::types::c_long = nr::STATX as purelibc::types::c_long;

/// `poll(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_poll: purelibc::types::c_long = nr::POLL as purelibc::types::c_long;
/// `select(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_select: purelibc::types::c_long = nr::SELECT as purelibc::types::c_long;
/// `dup2(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_dup2: purelibc::types::c_long = nr::DUP2 as purelibc::types::c_long;
/// `pause(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_pause: purelibc::types::c_long = nr::PAUSE as purelibc::types::c_long;
/// `fork(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_fork: purelibc::types::c_long = nr::FORK as purelibc::types::c_long;
/// `vfork(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_vfork: purelibc::types::c_long = nr::VFORK as purelibc::types::c_long;
/// `fchown(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_fchown: purelibc::types::c_long = nr::FCHOWN as purelibc::types::c_long;
/// `arch_prctl(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_arch_prctl: purelibc::types::c_long = nr::ARCH_PRCTL as purelibc::types::c_long;
/// `epoll_create(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_epoll_create: purelibc::types::c_long = nr::EPOLL_CREATE as purelibc::types::c_long;
/// `epoll_wait(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_epoll_wait: purelibc::types::c_long = nr::EPOLL_WAIT as purelibc::types::c_long;
/// `inotify_init(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_inotify_init: purelibc::types::c_long = nr::INOTIFY_INIT as purelibc::types::c_long;
/// `signalfd(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_signalfd: purelibc::types::c_long = nr::SIGNALFD as purelibc::types::c_long;
/// `eventfd(2)` syscall number (`x86_64` only).
#[cfg(target_arch = "x86_64")]
pub const SYS_eventfd: purelibc::types::c_long = nr::EVENTFD as purelibc::types::c_long;
