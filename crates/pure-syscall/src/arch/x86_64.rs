//! x86_64 Linux system-call entry, using the `syscall` instruction.
//!
//! Register convention: number in `rax`, arguments in `rdi, rsi, rdx, r10, r8, r9`,
//! result in `rax`. The `syscall` instruction itself overwrites `rcx` and `r11`.

use core::arch::asm;

/// System-call numbers for x86_64 Linux (`arch/x86/entry/syscalls/syscall_64.tbl`).
pub mod nr {
    /// `read(2)`.
    pub const READ: usize = 0;
    /// `write(2)`.
    pub const WRITE: usize = 1;
    /// `close(2)`.
    pub const CLOSE: usize = 3;
    /// `fstat(2)`.
    pub const FSTAT: usize = 5;
    /// `lseek(2)`.
    pub const LSEEK: usize = 8;
    /// `mmap(2)`.
    pub const MMAP: usize = 9;
    /// `mprotect(2)`.
    pub const MPROTECT: usize = 10;
    /// `munmap(2)`.
    pub const MUNMAP: usize = 11;
    /// `rt_sigaction(2)`.
    pub const RT_SIGACTION: usize = 13;
    /// `rt_sigprocmask(2)`.
    pub const RT_SIGPROCMASK: usize = 14;
    /// `rt_sigreturn(2)`.
    pub const RT_SIGRETURN: usize = 15;
    /// `ioctl(2)`.
    pub const IOCTL: usize = 16;
    /// `pread64(2)`.
    pub const PREAD64: usize = 17;
    /// `pwrite64(2)`.
    pub const PWRITE64: usize = 18;
    /// `readv(2)`.
    pub const READV: usize = 19;
    /// `writev(2)`.
    pub const WRITEV: usize = 20;
    /// `select(2)`.
    pub const SELECT: usize = 23;
    /// `sched_yield(2)`.
    pub const SCHED_YIELD: usize = 24;
    /// `mremap(2)`.
    pub const MREMAP: usize = 25;
    /// `msync(2)`.
    pub const MSYNC: usize = 26;
    /// `madvise(2)`.
    pub const MADVISE: usize = 28;
    /// `dup(2)`.
    pub const DUP: usize = 32;
    /// `dup2(2)`.
    pub const DUP2: usize = 33;
    /// `pause(2)`.
    pub const PAUSE: usize = 34;
    /// `nanosleep(2)`.
    pub const NANOSLEEP: usize = 35;
    /// `getpid(2)`.
    pub const GETPID: usize = 39;
    /// `sendfile(2)`.
    pub const SENDFILE: usize = 40;
    /// `socket(2)`.
    pub const SOCKET: usize = 41;
    /// `connect(2)`.
    pub const CONNECT: usize = 42;
    /// `accept(2)`.
    pub const ACCEPT: usize = 43;
    /// `sendto(2)`.
    pub const SENDTO: usize = 44;
    /// `recvfrom(2)`.
    pub const RECVFROM: usize = 45;
    /// `sendmsg(2)`.
    pub const SENDMSG: usize = 46;
    /// `recvmsg(2)`.
    pub const RECVMSG: usize = 47;
    /// `shutdown(2)`.
    pub const SHUTDOWN: usize = 48;
    /// `bind(2)`.
    pub const BIND: usize = 49;
    /// `listen(2)`.
    pub const LISTEN: usize = 50;
    /// `getsockname(2)`.
    pub const GETSOCKNAME: usize = 51;
    /// `getpeername(2)`.
    pub const GETPEERNAME: usize = 52;
    /// `socketpair(2)`.
    pub const SOCKETPAIR: usize = 53;
    /// `setsockopt(2)`.
    pub const SETSOCKOPT: usize = 54;
    /// `getsockopt(2)`.
    pub const GETSOCKOPT: usize = 55;
    /// `clone(2)`.
    pub const CLONE: usize = 56;
    /// `fork(2)`.
    pub const FORK: usize = 57;
    /// `vfork(2)`.
    pub const VFORK: usize = 58;
    /// `execve(2)`.
    pub const EXECVE: usize = 59;
    /// `exit(2)`: terminates the calling thread only.
    pub const EXIT: usize = 60;
    /// `wait4(2)`.
    pub const WAIT4: usize = 61;
    /// `kill(2)`.
    pub const KILL: usize = 62;
    /// `uname(2)`.
    pub const UNAME: usize = 63;
    /// `fcntl(2)`.
    pub const FCNTL: usize = 72;
    /// `flock(2)`.
    pub const FLOCK: usize = 73;
    /// `fsync(2)`.
    pub const FSYNC: usize = 74;
    /// `fdatasync(2)`.
    pub const FDATASYNC: usize = 75;
    /// `truncate(2)`.
    pub const TRUNCATE: usize = 76;
    /// `ftruncate(2)`.
    pub const FTRUNCATE: usize = 77;
    /// `getcwd(2)`.
    pub const GETCWD: usize = 79;
    /// `chdir(2)`.
    pub const CHDIR: usize = 80;
    /// `fchdir(2)`.
    pub const FCHDIR: usize = 81;
    /// `fchmod(2)`.
    pub const FCHMOD: usize = 91;
    /// `fchown(2)`.
    pub const FCHOWN: usize = 93;
    /// `umask(2)`.
    pub const UMASK: usize = 95;
    /// `gettimeofday(2)`.
    pub const GETTIMEOFDAY: usize = 96;
    /// `getrusage(2)`.
    pub const GETRUSAGE: usize = 98;
    /// `getuid(2)`.
    pub const GETUID: usize = 102;
    /// `getgid(2)`.
    pub const GETGID: usize = 104;
    /// `setuid(2)`.
    pub const SETUID: usize = 105;
    /// `setgid(2)`.
    pub const SETGID: usize = 106;
    /// `geteuid(2)`.
    pub const GETEUID: usize = 107;
    /// `getegid(2)`.
    pub const GETEGID: usize = 108;
    /// `setpgid(2)`.
    pub const SETPGID: usize = 109;
    /// `getppid(2)`.
    pub const GETPPID: usize = 110;
    /// `setsid(2)`.
    pub const SETSID: usize = 112;
    /// `getgroups(2)`.
    pub const GETGROUPS: usize = 115;
    /// `setgroups(2)`.
    pub const SETGROUPS: usize = 116;
    /// `getpgid(2)`.
    pub const GETPGID: usize = 121;
    /// `getsid(2)`.
    pub const GETSID: usize = 124;
    /// `rt_sigpending(2)`.
    pub const RT_SIGPENDING: usize = 127;
    /// `rt_sigtimedwait(2)`.
    pub const RT_SIGTIMEDWAIT: usize = 128;
    /// `rt_sigsuspend(2)`.
    pub const RT_SIGSUSPEND: usize = 130;
    /// `sigaltstack(2)`.
    pub const SIGALTSTACK: usize = 131;
    /// `statfs(2)`.
    pub const STATFS: usize = 137;
    /// `fstatfs(2)`.
    pub const FSTATFS: usize = 138;
    /// `sched_setscheduler(2)`.
    pub const SCHED_SETSCHEDULER: usize = 144;
    /// `sched_getscheduler(2)`.
    pub const SCHED_GETSCHEDULER: usize = 145;
    /// `sched_get_priority_max(2)`.
    pub const SCHED_GET_PRIORITY_MAX: usize = 146;
    /// `sched_get_priority_min(2)`.
    pub const SCHED_GET_PRIORITY_MIN: usize = 147;
    /// `prctl(2)`.
    pub const PRCTL: usize = 157;
    /// `arch_prctl(2)`.
    pub const ARCH_PRCTL: usize = 158;
    /// `chroot(2)`.
    pub const CHROOT: usize = 161;
    /// `sync(2)`.
    pub const SYNC: usize = 162;
    /// `sethostname(2)`.
    pub const SETHOSTNAME: usize = 170;
    /// `gettid(2)`.
    pub const GETTID: usize = 186;
    /// `tkill(2)`.
    pub const TKILL: usize = 200;
    /// `futex(2)`.
    pub const FUTEX: usize = 202;
    /// `sched_setaffinity(2)`.
    pub const SCHED_SETAFFINITY: usize = 203;
    /// `sched_getaffinity(2)`.
    pub const SCHED_GETAFFINITY: usize = 204;
    /// `epoll_create(2)`.
    pub const EPOLL_CREATE: usize = 213;
    /// `getdents64(2)`.
    pub const GETDENTS64: usize = 217;
    /// `set_tid_address(2)`.
    pub const SET_TID_ADDRESS: usize = 218;
    /// `clock_gettime(2)`.
    pub const CLOCK_GETTIME: usize = 228;
    /// `clock_getres(2)`.
    pub const CLOCK_GETRES: usize = 229;
    /// `clock_nanosleep(2)`.
    pub const CLOCK_NANOSLEEP: usize = 230;
    /// `exit_group(2)`: terminates every thread in the process.
    pub const EXIT_GROUP: usize = 231;
    /// `epoll_wait(2)`.
    pub const EPOLL_WAIT: usize = 232;
    /// `epoll_ctl(2)`.
    pub const EPOLL_CTL: usize = 233;
    /// `tgkill(2)`.
    pub const TGKILL: usize = 234;
    /// `waitid(2)`.
    pub const WAITID: usize = 247;
    /// `inotify_init(2)`.
    pub const INOTIFY_INIT: usize = 253;
    /// `inotify_add_watch(2)`.
    pub const INOTIFY_ADD_WATCH: usize = 254;
    /// `inotify_rm_watch(2)`.
    pub const INOTIFY_RM_WATCH: usize = 255;
    /// `openat(2)`.
    pub const OPENAT: usize = 257;
    /// `mkdirat(2)`.
    pub const MKDIRAT: usize = 258;
    /// `fchownat(2)`.
    pub const FCHOWNAT: usize = 260;
    /// `newfstatat(2)`.
    pub const NEWFSTATAT: usize = 262;
    /// `unlinkat(2)`.
    pub const UNLINKAT: usize = 263;
    /// `renameat(2)`.
    pub const RENAMEAT: usize = 264;
    /// `linkat(2)`.
    pub const LINKAT: usize = 265;
    /// `symlinkat(2)`.
    pub const SYMLINKAT: usize = 266;
    /// `readlinkat(2)`.
    pub const READLINKAT: usize = 267;
    /// `fchmodat(2)`.
    pub const FCHMODAT: usize = 268;
    /// `faccessat(2)`.
    pub const FACCESSAT: usize = 269;
    /// `pselect6(2)`.
    pub const PSELECT6: usize = 270;
    /// `ppoll(2)`.
    pub const PPOLL: usize = 271;
    /// `splice(2)`.
    pub const SPLICE: usize = 275;
    /// `utimensat(2)`.
    pub const UTIMENSAT: usize = 280;
    /// `epoll_pwait(2)`.
    pub const EPOLL_PWAIT: usize = 281;
    /// `signalfd(2)`.
    pub const SIGNALFD: usize = 282;
    /// `timerfd_create(2)`.
    pub const TIMERFD_CREATE: usize = 283;
    /// `eventfd(2)`.
    pub const EVENTFD: usize = 284;
    /// `timerfd_settime(2)`.
    pub const TIMERFD_SETTIME: usize = 286;
    /// `timerfd_gettime(2)`.
    pub const TIMERFD_GETTIME: usize = 287;
    /// `accept4(2)`.
    pub const ACCEPT4: usize = 288;
    /// `signalfd4(2)`.
    pub const SIGNALFD4: usize = 289;
    /// `eventfd2(2)`.
    pub const EVENTFD2: usize = 290;
    /// `epoll_create1(2)`.
    pub const EPOLL_CREATE1: usize = 291;
    /// `dup3(2)`.
    pub const DUP3: usize = 292;
    /// `pipe2(2)`.
    pub const PIPE2: usize = 293;
    /// `inotify_init1(2)`.
    pub const INOTIFY_INIT1: usize = 294;
    /// `preadv(2)`.
    pub const PREADV: usize = 295;
    /// `pwritev(2)`.
    pub const PWRITEV: usize = 296;
    /// `prlimit64(2)`.
    pub const PRLIMIT64: usize = 302;
    /// `syncfs(2)`.
    pub const SYNCFS: usize = 306;
    /// `getcpu(2)`.
    pub const GETCPU: usize = 309;
    /// `renameat2(2)`.
    pub const RENAMEAT2: usize = 316;
    /// `getrandom(2)`.
    pub const GETRANDOM: usize = 318;
    /// `memfd_create(2)`.
    pub const MEMFD_CREATE: usize = 319;
    /// `copy_file_range(2)`.
    pub const COPY_FILE_RANGE: usize = 326;
    /// `statx(2)`.
    pub const STATX: usize = 332;
    /// `poll(2)`.
    pub const POLL: usize = 7;
}

/// Issues a system call with up to six arguments and returns the raw result.
///
/// # Safety
///
/// `number` must be a system-call number whose semantics are acceptable for the
/// supplied arguments. Pointer arguments must be valid for whatever access the
/// kernel performs on them, or the caller must rely on the kernel to reject them
/// (it returns `EFAULT` for bad user pointers).
#[inline(always)]
pub unsafe fn syscall6(
    number: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> isize {
    let ret: usize;
    // SAFETY: the operands follow the x86_64 kernel ABI. Every argument register is
    // declared as clobbered, which is conservative. The asm does not set `nomem`
    // because the kernel may read or write memory behind the pointer arguments.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            inlateout("rdi") a1 => _,
            inlateout("rsi") a2 => _,
            inlateout("rdx") a3 => _,
            inlateout("r10") a4 => _,
            inlateout("r8") a5 => _,
            inlateout("r9") a6 => _,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret as isize
}
