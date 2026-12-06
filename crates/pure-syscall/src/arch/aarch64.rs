//! aarch64 Linux system-call entry, using `svc #0`.
//!
//! Register convention: number in `x8`, arguments in `x0..x5`, result in `x0`.

use core::arch::asm;

/// System-call numbers for aarch64 Linux (`include/uapi/asm-generic/unistd.h`).
///
/// aarch64 uses the generic table, which differs from x86_64. For example, `openat`
/// is 56 here and 257 on x86_64.
pub mod nr {
    /// `setxattr(2)`.
    pub const SETXATTR: usize = 5;
    /// `lsetxattr(2)`.
    pub const LSETXATTR: usize = 6;
    /// `fsetxattr(2)`.
    pub const FSETXATTR: usize = 7;
    /// `getxattr(2)`.
    pub const GETXATTR: usize = 8;
    /// `lgetxattr(2)`.
    pub const LGETXATTR: usize = 9;
    /// `fgetxattr(2)`.
    pub const FGETXATTR: usize = 10;
    /// `listxattr(2)`.
    pub const LISTXATTR: usize = 11;
    /// `llistxattr(2)`.
    pub const LLISTXATTR: usize = 12;
    /// `flistxattr(2)`.
    pub const FLISTXATTR: usize = 13;
    /// `removexattr(2)`.
    pub const REMOVEXATTR: usize = 14;
    /// `lremovexattr(2)`.
    pub const LREMOVEXATTR: usize = 15;
    /// `fremovexattr(2)`.
    pub const FREMOVEXATTR: usize = 16;
    /// `getcwd(2)`.
    pub const GETCWD: usize = 17;
    /// `eventfd2(2)`.
    pub const EVENTFD2: usize = 19;
    /// `epoll_create1(2)`.
    pub const EPOLL_CREATE1: usize = 20;
    /// `epoll_ctl(2)`.
    pub const EPOLL_CTL: usize = 21;
    /// `epoll_pwait(2)`.
    pub const EPOLL_PWAIT: usize = 22;
    /// `dup(2)`.
    pub const DUP: usize = 23;
    /// `dup3(2)`.
    pub const DUP3: usize = 24;
    /// `fcntl(2)`.
    pub const FCNTL: usize = 25;
    /// `inotify_init1(2)`.
    pub const INOTIFY_INIT1: usize = 26;
    /// `inotify_add_watch(2)`.
    pub const INOTIFY_ADD_WATCH: usize = 27;
    /// `inotify_rm_watch(2)`.
    pub const INOTIFY_RM_WATCH: usize = 28;
    /// `ioctl(2)`.
    pub const IOCTL: usize = 29;
    /// `flock(2)`.
    pub const FLOCK: usize = 32;
    /// `mknodat(2)`.
    pub const MKNODAT: usize = 33;
    /// `mkdirat(2)`.
    pub const MKDIRAT: usize = 34;
    /// `unlinkat(2)`.
    pub const UNLINKAT: usize = 35;
    /// `symlinkat(2)`.
    pub const SYMLINKAT: usize = 36;
    /// `linkat(2)`.
    pub const LINKAT: usize = 37;
    /// `renameat(2)`.
    pub const RENAMEAT: usize = 38;
    /// `statfs(2)`.
    pub const STATFS: usize = 43;
    /// `fstatfs(2)`.
    pub const FSTATFS: usize = 44;
    /// `truncate(2)`.
    pub const TRUNCATE: usize = 45;
    /// `umount2(2)`.
    pub const UMOUNT2: usize = 39;
    /// `mount(2)`.
    pub const MOUNT: usize = 40;
    /// `pivot_root(2)`.
    pub const PIVOT_ROOT: usize = 41;
    /// `ftruncate(2)`.
    pub const FTRUNCATE: usize = 46;
    /// `fallocate(2)`.
    pub const FALLOCATE: usize = 47;
    /// `faccessat(2)`.
    pub const FACCESSAT: usize = 48;
    /// `chdir(2)`.
    pub const CHDIR: usize = 49;
    /// `fchdir(2)`.
    pub const FCHDIR: usize = 50;
    /// `chroot(2)`.
    pub const CHROOT: usize = 51;
    /// `fchmod(2)`.
    pub const FCHMOD: usize = 52;
    /// `fchmodat(2)`.
    pub const FCHMODAT: usize = 53;
    /// `fchownat(2)`.
    pub const FCHOWNAT: usize = 54;
    /// `openat(2)`.
    pub const OPENAT: usize = 56;
    /// `close(2)`.
    pub const CLOSE: usize = 57;
    /// `pipe2(2)`.
    pub const PIPE2: usize = 59;
    /// `getdents64(2)`.
    pub const GETDENTS64: usize = 61;
    /// `lseek(2)`.
    pub const LSEEK: usize = 62;
    /// `read(2)`.
    pub const READ: usize = 63;
    /// `write(2)`.
    pub const WRITE: usize = 64;
    /// `readv(2)`.
    pub const READV: usize = 65;
    /// `writev(2)`.
    pub const WRITEV: usize = 66;
    /// `pread64(2)`.
    pub const PREAD64: usize = 67;
    /// `pwrite64(2)`.
    pub const PWRITE64: usize = 68;
    /// `preadv(2)`.
    pub const PREADV: usize = 69;
    /// `pwritev(2)`.
    pub const PWRITEV: usize = 70;
    /// `sendfile(2)`.
    pub const SENDFILE: usize = 71;
    /// `pselect6(2)`.
    pub const PSELECT6: usize = 72;
    /// `ppoll(2)`.
    pub const PPOLL: usize = 73;
    /// `signalfd4(2)`.
    pub const SIGNALFD4: usize = 74;
    /// `vmsplice(2)`.
    pub const VMSPLICE: usize = 75;
    /// `splice(2)`.
    pub const SPLICE: usize = 76;
    /// `tee(2)`.
    pub const TEE: usize = 77;
    /// `readlinkat(2)`.
    pub const READLINKAT: usize = 78;
    /// `newfstatat(2)`.
    pub const NEWFSTATAT: usize = 79;
    /// `fstat(2)`.
    pub const FSTAT: usize = 80;
    /// `sync(2)`.
    pub const SYNC: usize = 81;
    /// `fsync(2)`.
    pub const FSYNC: usize = 82;
    /// `fdatasync(2)`.
    pub const FDATASYNC: usize = 83;
    /// `sync_file_range(2)`.
    pub const SYNC_FILE_RANGE: usize = 84;
    /// `timerfd_create(2)`.
    pub const TIMERFD_CREATE: usize = 85;
    /// `timerfd_settime(2)`.
    pub const TIMERFD_SETTIME: usize = 86;
    /// `timerfd_gettime(2)`.
    pub const TIMERFD_GETTIME: usize = 87;
    /// `utimensat(2)`.
    pub const UTIMENSAT: usize = 88;
    /// `exit(2)`: terminates the calling thread only.
    pub const EXIT: usize = 93;
    /// `exit_group(2)`: terminates every thread in the process.
    pub const EXIT_GROUP: usize = 94;
    /// `waitid(2)`.
    pub const WAITID: usize = 95;
    /// `capget(2)`.
    pub const CAPGET: usize = 90;
    /// `capset(2)`.
    pub const CAPSET: usize = 91;
    /// `set_tid_address(2)`.
    pub const SET_TID_ADDRESS: usize = 96;
    /// `unshare(2)`.
    pub const UNSHARE: usize = 97;
    /// `futex(2)`.
    pub const FUTEX: usize = 98;
    /// `set_robust_list(2)`.
    pub const SET_ROBUST_LIST: usize = 99;
    /// `get_robust_list(2)`.
    pub const GET_ROBUST_LIST: usize = 100;
    /// `nanosleep(2)`.
    pub const NANOSLEEP: usize = 101;
    /// `getitimer(2)`.
    pub const GETITIMER: usize = 102;
    /// `setitimer(2)`.
    pub const SETITIMER: usize = 103;
    /// `timer_create(2)`.
    pub const TIMER_CREATE: usize = 107;
    /// `timer_gettime(2)`.
    pub const TIMER_GETTIME: usize = 108;
    /// `timer_getoverrun(2)`.
    pub const TIMER_GETOVERRUN: usize = 109;
    /// `timer_settime(2)`.
    pub const TIMER_SETTIME: usize = 110;
    /// `timer_delete(2)`.
    pub const TIMER_DELETE: usize = 111;
    /// `clock_settime(2)`.
    pub const CLOCK_SETTIME: usize = 112;
    /// `clock_gettime(2)`.
    pub const CLOCK_GETTIME: usize = 113;
    /// `clock_getres(2)`.
    pub const CLOCK_GETRES: usize = 114;
    /// `clock_nanosleep(2)`.
    pub const CLOCK_NANOSLEEP: usize = 115;
    /// `syslog` / `klogctl(3)`.
    pub const SYSLOG: usize = 116;
    /// `sched_setparam(2)`.
    pub const SCHED_SETPARAM: usize = 118;
    /// `sched_setscheduler(2)`.
    pub const SCHED_SETSCHEDULER: usize = 119;
    /// `sched_getscheduler(2)`.
    pub const SCHED_GETSCHEDULER: usize = 120;
    /// `sched_getparam(2)`.
    pub const SCHED_GETPARAM: usize = 121;
    /// `sched_setaffinity(2)`.
    pub const SCHED_SETAFFINITY: usize = 122;
    /// `sched_getaffinity(2)`.
    pub const SCHED_GETAFFINITY: usize = 123;
    /// `sched_yield(2)`.
    pub const SCHED_YIELD: usize = 124;
    /// `sched_get_priority_max(2)`.
    pub const SCHED_GET_PRIORITY_MAX: usize = 125;
    /// `sched_get_priority_min(2)`.
    pub const SCHED_GET_PRIORITY_MIN: usize = 126;
    /// `sched_rr_get_interval(2)`.
    pub const SCHED_RR_GET_INTERVAL: usize = 127;
    /// `kill(2)`.
    pub const KILL: usize = 129;
    /// `tkill(2)`.
    pub const TKILL: usize = 130;
    /// `tgkill(2)`.
    pub const TGKILL: usize = 131;
    /// `sigaltstack(2)`.
    pub const SIGALTSTACK: usize = 132;
    /// `rt_sigsuspend(2)`.
    pub const RT_SIGSUSPEND: usize = 133;
    /// `rt_sigaction(2)`.
    pub const RT_SIGACTION: usize = 134;
    /// `rt_sigprocmask(2)`.
    pub const RT_SIGPROCMASK: usize = 135;
    /// `rt_sigpending(2)`.
    pub const RT_SIGPENDING: usize = 136;
    /// `rt_sigtimedwait(2)`.
    pub const RT_SIGTIMEDWAIT: usize = 137;
    /// `rt_sigqueueinfo(2)`.
    pub const RT_SIGQUEUEINFO: usize = 138;
    /// `rt_sigreturn(2)`.
    pub const RT_SIGRETURN: usize = 139;
    /// `setpriority(2)`.
    pub const SETPRIORITY: usize = 140;
    /// `getpriority(2)`.
    pub const GETPRIORITY: usize = 141;
    /// `reboot(2)`.
    pub const REBOOT: usize = 142;
    /// `setregid(2)`.
    pub const SETREGID: usize = 143;
    /// `setgid(2)`.
    pub const SETGID: usize = 144;
    /// `setreuid(2)`.
    pub const SETREUID: usize = 145;
    /// `setuid(2)`.
    pub const SETUID: usize = 146;
    /// `setresuid(2)`.
    pub const SETRESUID: usize = 147;
    /// `getresuid(2)`.
    pub const GETRESUID: usize = 148;
    /// `setresgid(2)`.
    pub const SETRESGID: usize = 149;
    /// `getresgid(2)`.
    pub const GETRESGID: usize = 150;
    /// `times(2)`.
    pub const TIMES: usize = 153;
    /// `setpgid(2)`.
    pub const SETPGID: usize = 154;
    /// `getpgid(2)`.
    pub const GETPGID: usize = 155;
    /// `getsid(2)`.
    pub const GETSID: usize = 156;
    /// `setsid(2)`.
    pub const SETSID: usize = 157;
    /// `getgroups(2)`.
    pub const GETGROUPS: usize = 158;
    /// `setgroups(2)`.
    pub const SETGROUPS: usize = 159;
    /// `uname(2)`.
    pub const UNAME: usize = 160;
    /// `sethostname(2)`.
    pub const SETHOSTNAME: usize = 161;
    /// `setdomainname(2)`.
    pub const SETDOMAINNAME: usize = 162;
    /// `getrusage(2)`.
    pub const GETRUSAGE: usize = 165;
    /// `umask(2)`.
    pub const UMASK: usize = 166;
    /// `prctl(2)`.
    pub const PRCTL: usize = 167;
    /// `getcpu(2)`.
    pub const GETCPU: usize = 168;
    /// `gettimeofday(2)`.
    pub const GETTIMEOFDAY: usize = 169;
    /// `settimeofday(2)`.
    pub const SETTIMEOFDAY: usize = 170;
    /// `adjtimex(2)`.
    pub const ADJTIMEX: usize = 171;
    /// `getpid(2)`.
    pub const GETPID: usize = 172;
    /// `getppid(2)`.
    pub const GETPPID: usize = 173;
    /// `getuid(2)`.
    pub const GETUID: usize = 174;
    /// `geteuid(2)`.
    pub const GETEUID: usize = 175;
    /// `getgid(2)`.
    pub const GETGID: usize = 176;
    /// `getegid(2)`.
    pub const GETEGID: usize = 177;
    /// `gettid(2)`.
    pub const GETTID: usize = 178;
    /// `sysinfo(2)`.
    pub const SYSINFO: usize = 179;
    /// `mq_open(2)`.
    pub const MQ_OPEN: usize = 180;
    /// `mq_unlink(2)`.
    pub const MQ_UNLINK: usize = 181;
    /// `mq_timedsend(2)`.
    pub const MQ_TIMEDSEND: usize = 182;
    /// `mq_timedreceive(2)`.
    pub const MQ_TIMEDRECEIVE: usize = 183;
    /// `mq_notify(2)`.
    pub const MQ_NOTIFY: usize = 184;
    /// `mq_getsetattr(2)`.
    pub const MQ_GETSETATTR: usize = 185;
    /// `msgget(2)`.
    pub const MSGGET: usize = 186;
    /// `msgctl(2)`.
    pub const MSGCTL: usize = 187;
    /// `msgrcv(2)`.
    pub const MSGRCV: usize = 188;
    /// `msgsnd(2)`.
    pub const MSGSND: usize = 189;
    /// `semget(2)`.
    pub const SEMGET: usize = 190;
    /// `semctl(2)`.
    pub const SEMCTL: usize = 191;
    /// `semtimedop(2)`.
    pub const SEMTIMEDOP: usize = 192;
    /// `semop(2)`.
    pub const SEMOP: usize = 193;
    /// `shmget(2)`.
    pub const SHMGET: usize = 194;
    /// `shmctl(2)`.
    pub const SHMCTL: usize = 195;
    /// `shmat(2)`.
    pub const SHMAT: usize = 196;
    /// `shmdt(2)`.
    pub const SHMDT: usize = 197;
    /// `socket(2)`.
    pub const SOCKET: usize = 198;
    /// `socketpair(2)`.
    pub const SOCKETPAIR: usize = 199;
    /// `bind(2)`.
    pub const BIND: usize = 200;
    /// `listen(2)`.
    pub const LISTEN: usize = 201;
    /// `accept(2)`.
    pub const ACCEPT: usize = 202;
    /// `connect(2)`.
    pub const CONNECT: usize = 203;
    /// `getsockname(2)`.
    pub const GETSOCKNAME: usize = 204;
    /// `getpeername(2)`.
    pub const GETPEERNAME: usize = 205;
    /// `sendto(2)`.
    pub const SENDTO: usize = 206;
    /// `recvfrom(2)`.
    pub const RECVFROM: usize = 207;
    /// `setsockopt(2)`.
    pub const SETSOCKOPT: usize = 208;
    /// `getsockopt(2)`.
    pub const GETSOCKOPT: usize = 209;
    /// `shutdown(2)`.
    pub const SHUTDOWN: usize = 210;
    /// `sendmsg(2)`.
    pub const SENDMSG: usize = 211;
    /// `recvmsg(2)`.
    pub const RECVMSG: usize = 212;
    /// `readahead(2)`.
    pub const READAHEAD: usize = 213;
    /// `munmap(2)`.
    pub const MUNMAP: usize = 215;
    /// `mremap(2)`.
    pub const MREMAP: usize = 216;
    /// `clone(2)`.
    pub const CLONE: usize = 220;
    /// `execve(2)`.
    pub const EXECVE: usize = 221;
    /// `mmap(2)`.
    pub const MMAP: usize = 222;
    /// `fadvise64(2)`.
    pub const FADVISE64: usize = 223;
    /// `swapon(2)`.
    pub const SWAPON: usize = 224;
    /// `swapoff(2)`.
    pub const SWAPOFF: usize = 225;
    /// `mprotect(2)`.
    pub const MPROTECT: usize = 226;
    /// `msync(2)`.
    pub const MSYNC: usize = 227;
    /// `mlock(2)`.
    pub const MLOCK: usize = 228;
    /// `munlock(2)`.
    pub const MUNLOCK: usize = 229;
    /// `mlockall(2)`.
    pub const MLOCKALL: usize = 230;
    /// `munlockall(2)`.
    pub const MUNLOCKALL: usize = 231;
    /// `madvise(2)`.
    pub const MADVISE: usize = 233;
    /// `recvmmsg(2)`.
    pub const RECVMMSG: usize = 243;
    /// `accept4(2)`.
    pub const ACCEPT4: usize = 242;
    /// `wait4(2)`.
    pub const WAIT4: usize = 260;
    /// `prlimit64(2)`.
    pub const PRLIMIT64: usize = 261;
    /// `clock_adjtime(2)`.
    pub const CLOCK_ADJTIME: usize = 266;
    /// `syncfs(2)`.
    pub const SYNCFS: usize = 267;
    /// `setns(2)`.
    pub const SETNS: usize = 268;
    /// `sendmmsg(2)`.
    pub const SENDMMSG: usize = 269;
    /// `renameat2(2)`.
    pub const RENAMEAT2: usize = 276;
    /// `getrandom(2)`.
    pub const GETRANDOM: usize = 278;
    /// `memfd_create(2)`.
    pub const MEMFD_CREATE: usize = 279;
    /// `execveat(2)`.
    pub const EXECVEAT: usize = 281;
    /// `mlock2(2)`.
    pub const MLOCK2: usize = 284;
    /// `copy_file_range(2)`.
    pub const COPY_FILE_RANGE: usize = 285;
    /// `statx(2)`.
    pub const STATX: usize = 291;
    /// `epoll_pwait2(2)`.
    pub const EPOLL_PWAIT2: usize = 441;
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
    // SAFETY: the operands follow the aarch64 kernel ABI. Every argument register is
    // declared as clobbered, which is conservative. The asm does not set `nomem`
    // because the kernel may read or write memory behind the pointer arguments.
    unsafe {
        asm!(
            "svc 0",
            inlateout("x0") a1 => ret,
            inlateout("x1") a2 => _,
            inlateout("x2") a3 => _,
            inlateout("x3") a4 => _,
            inlateout("x4") a5 => _,
            inlateout("x5") a6 => _,
            inlateout("x8") number => _,
            options(nostack),
        );
    }
    ret as isize
}
