//! Safe (`#![forbid(unsafe_code)]`) POSIX thread and synchronization constants,
//! ABI-matched `#[repr(C)]` descriptors, and key registry.

#![allow(non_camel_case_types)]

use core::ffi::{c_int, c_uint, c_ulong};
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

use crate::errno::{EAGAIN, EINVAL};

/// Thread identifier (`pthread_t`).
pub type pthread_t = c_ulong;
/// Thread-specific data key (`pthread_key_t`).
pub type pthread_key_t = c_uint;
/// One-time initialization control (`pthread_once_t`).
pub type pthread_once_t = c_int;
/// Spinlock (`pthread_spinlock_t`).
pub type pthread_spinlock_t = c_int;

/// `clone(2)`: share virtual memory.
pub const CLONE_VM: usize = 0x0000_0100;
/// `clone(2)`: share filesystem info.
pub const CLONE_FS: usize = 0x0000_0200;
/// `clone(2)`: share file descriptor table.
pub const CLONE_FILES: usize = 0x0000_0400;
/// `clone(2)`: share signal handlers.
pub const CLONE_SIGHAND: usize = 0x0000_0800;
/// `clone(2)`: same thread group (POSIX thread).
pub const CLONE_THREAD: usize = 0x0001_0000;
/// `clone(2)`: share SysV semaphore undo.
pub const CLONE_SYSVSEM: usize = 0x0004_0000;
/// `clone(2)`: set TLS descriptor.
pub const CLONE_SETTLS: usize = 0x0008_0000;
/// `clone(2)`: write child TID into parent pointer.
pub const CLONE_PARENT_SETTID: usize = 0x0010_0000;
/// `clone(2)`: clear child TID and futex-wake on exit.
pub const CLONE_CHILD_CLEARTID: usize = 0x0020_0000;
/// `clone(2)`: write child TID into child pointer.
pub const CLONE_CHILD_SETTID: usize = 0x0100_0000;
/// `clone(2)`: return a pidfd for the child.
pub const CLONE_PIDFD: usize = 0x0000_1000;
/// `clone(2)`: suspend the parent until the child execs or exits.
pub const CLONE_VFORK: usize = 0x0000_4000;
/// `clone3(2)`: reset every handled signal to `SIG_DFL` in the child.
pub const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
/// `clone3(2)`: start the child in the cgroup `clone_args.cgroup` refers to.
pub const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// Futex: wait if `*addr == val`.
pub const FUTEX_WAIT: c_int = 0;
/// Futex: wake up to `val` waiters.
pub const FUTEX_WAKE: c_int = 1;
/// Futex: wait with bitset / absolute timeout.
pub const FUTEX_WAIT_BITSET: c_int = 9;
/// Futex: wake with bitset.
pub const FUTEX_WAKE_BITSET: c_int = 10;
/// Futex: process-private optimization flag.
pub const FUTEX_PRIVATE_FLAG: c_int = 128;
/// Futex: interpret timeout against `CLOCK_REALTIME`.
pub const FUTEX_CLOCK_REALTIME: c_int = 256;
/// Futex bitmask matching any bit.
pub const FUTEX_BITSET_MATCH_ANY: u32 = u32::MAX;

/// Joinable thread detach state.
pub const PTHREAD_CREATE_JOINABLE: c_int = 0;
/// Detached thread detach state.
pub const PTHREAD_CREATE_DETACHED: c_int = 1;

/// Normal non-recursive mutex.
pub const PTHREAD_MUTEX_NORMAL: c_int = 0;
/// Recursive mutex (per-thread lock depth).
pub const PTHREAD_MUTEX_RECURSIVE: c_int = 1;
/// Error-checking mutex (detects self-deadlock and non-owner unlock).
pub const PTHREAD_MUTEX_ERRORCHECK: c_int = 2;
/// Default mutex type (`PTHREAD_MUTEX_NORMAL`).
pub const PTHREAD_MUTEX_DEFAULT: c_int = PTHREAD_MUTEX_NORMAL;

/// Process-private synchronization primitive.
pub const PTHREAD_PROCESS_PRIVATE: c_int = 0;
/// Process-shared synchronization primitive.
pub const PTHREAD_PROCESS_SHARED: c_int = 1;

/// Inherit scheduling policy/params from creating thread.
pub const PTHREAD_INHERIT_SCHED: c_int = 0;
/// Use explicit scheduling policy/params from `pthread_attr_t`.
pub const PTHREAD_EXPLICIT_SCHED: c_int = 1;

/// System-wide contention scope.
pub const PTHREAD_SCOPE_SYSTEM: c_int = 0;
/// Process-local contention scope.
pub const PTHREAD_SCOPE_PROCESS: c_int = 1;

/// Enable thread cancellation.
pub const PTHREAD_CANCEL_ENABLE: c_int = 0;
/// Disable thread cancellation.
pub const PTHREAD_CANCEL_DISABLE: c_int = 1;
/// Defer cancellation until a cancellation point.
pub const PTHREAD_CANCEL_DEFERRED: c_int = 0;
/// Deliver cancellation asynchronously.
pub const PTHREAD_CANCEL_ASYNCHRONOUS: c_int = 1;

/// Non-robust mutex (owner exit leaves mutex locked).
pub const PTHREAD_MUTEX_STALLED: c_int = 0;
/// Robust mutex (owner exit yields `EOWNERDEAD`).
pub const PTHREAD_MUTEX_ROBUST: c_int = 1;

/// No priority inheritance protocol.
pub const PTHREAD_PRIO_NONE: c_int = 0;
/// Priority inheritance protocol.
pub const PTHREAD_PRIO_INHERIT: c_int = 1;
/// Priority ceiling protect protocol.
pub const PTHREAD_PRIO_PROTECT: c_int = 2;

/// Futex `LOCK_PI` command.
pub const FUTEX_LOCK_PI: c_int = 6;
/// Futex `UNLOCK_PI` command.
pub const FUTEX_UNLOCK_PI: c_int = 7;
/// Futex `TRYLOCK_PI` command.
pub const FUTEX_TRYLOCK_PI: c_int = 8;
/// Robust futex waiter bit (`0x8000_0000`).
pub const FUTEX_WAITERS: u32 = 0x8000_0000;
/// Robust futex dead-owner bit (`0x4000_0000`).
pub const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
/// Robust futex TID mask (`0x3fff_ffff`).
pub const FUTEX_TID_MASK: u32 = 0x3fff_ffff;

/// Initial value for `pthread_once_t`.
pub const PTHREAD_ONCE_INIT: pthread_once_t = 0;
/// Returned by `pthread_barrier_wait` to one designated thread.
pub const PTHREAD_BARRIER_SERIAL_THREAD: c_int = -1;
/// Special return pointer for canceled threads (`(void *)-1`).
pub const PTHREAD_CANCELED: usize = usize::MAX;
/// Minimum thread stack size in bytes.
pub const PTHREAD_STACK_MIN: usize = 16 * 1024;
/// Default thread stack size (2 MiB).
pub const PTHREAD_DEFAULT_STACK: usize = 2 * 1024 * 1024;
/// Default thread guard page size (one 4 KiB page).
pub const PTHREAD_DEFAULT_GUARD: usize = 4096;
/// Maximum number of `pthread_key_t` keys.
pub const PTHREAD_KEYS_MAX: usize = 128;
/// Number of destructor passes on thread exit.
pub const PTHREAD_DESTRUCTOR_ITERATIONS: usize = 4;

/// Standard time-sharing scheduling policy.
pub const SCHED_OTHER: c_int = 0;
/// First-in first-out real-time policy.
pub const SCHED_FIFO: c_int = 1;
/// Round-robin real-time policy.
pub const SCHED_RR: c_int = 2;
/// Batch scheduling policy.
pub const SCHED_BATCH: c_int = 3;
/// Very low priority idle policy.
pub const SCHED_IDLE: c_int = 5;

/// Scheduling parameters (`struct sched_param`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct sched_param {
    /// Scheduling priority.
    pub sched_priority: c_int,
}

/// CPU affinity bitset (`cpu_set_t`, 1024 CPUs).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct cpu_set_t {
    /// Bitmask words.
    pub __bits: [c_ulong; 16],
}

/// Thread attributes (`pthread_attr_t`).
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_attr_t {
    /// Opaque storage matching Linux x86_64 ABI (56 bytes).
    pub __size: [u64; 7],
}

/// Thread attributes (`pthread_attr_t`).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_attr_t {
    /// Opaque storage matching Linux aarch64 ABI (64 bytes).
    pub __size: [u64; 8],
}

/// POSIX mutex (`pthread_mutex_t`).
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_mutex_t {
    /// Opaque storage matching Linux x86_64 ABI (40 bytes).
    pub __size: [u64; 5],
}

/// POSIX mutex (`pthread_mutex_t`).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_mutex_t {
    /// Opaque storage matching Linux aarch64 ABI (48 bytes).
    pub __size: [u64; 6],
}

/// Mutex attributes (`pthread_mutexattr_t`).
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_mutexattr_t {
    /// Opaque storage matching Linux x86_64 ABI (4 bytes).
    pub __size: [u32; 1],
}

/// Mutex attributes (`pthread_mutexattr_t`).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_mutexattr_t {
    /// Opaque storage matching Linux aarch64 ABI (8 bytes).
    pub __size: [u32; 2],
}

/// POSIX condition variable (`pthread_cond_t`, 48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_cond_t {
    /// Opaque storage matching Linux ABI (48 bytes).
    pub __size: [u64; 6],
}

/// Condition variable attributes (`pthread_condattr_t`).
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_condattr_t {
    /// Opaque storage matching Linux x86_64 ABI (4 bytes).
    pub __size: [u32; 1],
}

/// Condition variable attributes (`pthread_condattr_t`).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_condattr_t {
    /// Opaque storage matching Linux aarch64 ABI (8 bytes).
    pub __size: [u32; 2],
}

/// POSIX read-write lock (`pthread_rwlock_t`, 56 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_rwlock_t {
    /// Opaque storage matching Linux ABI (56 bytes).
    pub __size: [u64; 7],
}

/// Read-write lock attributes (`pthread_rwlockattr_t`, 8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_rwlockattr_t {
    /// Opaque storage matching Linux ABI (8 bytes).
    pub __size: [u64; 1],
}

/// POSIX barrier (`pthread_barrier_t`, 32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_barrier_t {
    /// Opaque storage matching Linux ABI (32 bytes).
    pub __size: [u64; 4],
}

/// Barrier attributes (`pthread_barrierattr_t`).
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_barrierattr_t {
    /// Opaque storage matching Linux x86_64 ABI (4 bytes).
    pub __size: [u32; 1],
}

/// Barrier attributes (`pthread_barrierattr_t`).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct pthread_barrierattr_t {
    /// Opaque storage matching Linux aarch64 ABI (8 bytes).
    pub __size: [u32; 2],
}

/// Constant static initializer for `pthread_mutex_t`.
pub const PTHREAD_MUTEX_INITIALIZER: pthread_mutex_t = pthread_mutex_t {
    #[cfg(target_arch = "x86_64")]
    __size: [0; 5],
    #[cfg(target_arch = "aarch64")]
    __size: [0; 6],
};

/// Constant static initializer for `pthread_cond_t`.
pub const PTHREAD_COND_INITIALIZER: pthread_cond_t = pthread_cond_t { __size: [0; 6] };

/// Constant static initializer for `pthread_rwlock_t`.
pub const PTHREAD_RWLOCK_INITIALIZER: pthread_rwlock_t = pthread_rwlock_t { __size: [0; 7] };

/// Unpacked attribute values stored inside `pthread_attr_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadAttr {
    /// `PTHREAD_CREATE_JOINABLE` or `PTHREAD_CREATE_DETACHED`.
    pub detachstate: c_int,
    /// Requested stack size in bytes.
    pub stacksize: usize,
    /// Requested guard size in bytes.
    pub guardsize: usize,
    /// Caller-provided stack base address (`0` when library-allocated).
    pub stackaddr: usize,
    /// Scheduling policy (`SCHED_OTHER`, `SCHED_FIFO`, `SCHED_RR`, ...).
    pub schedpolicy: c_int,
    /// Scheduling priority parameters.
    pub schedparam: sched_param,
    /// `PTHREAD_INHERIT_SCHED` or `PTHREAD_EXPLICIT_SCHED`.
    pub inheritsched: c_int,
    /// `PTHREAD_SCOPE_SYSTEM` or `PTHREAD_SCOPE_PROCESS`.
    pub scope: c_int,
    /// Heap copy of the CPU affinity mask (`pthread_attr_setaffinity_np`), `0` when unset.
    /// Owned by the attribute object and released by `pthread_attr_destroy`.
    pub cpuset: usize,
    /// Size in bytes of the mask at `cpuset`.
    pub cpusetsize: usize,
    /// Heap [`AttrExtension`] pointer (`0` when unset). Owned by the attribute
    /// and released by `pthread_attr_destroy`.
    pub extension: usize,
}

/// Optional attribute payload for the signal mask (glibc's `pthread_attr` extension).
///
/// On the 56-byte x86_64 `pthread_attr_t` the affinity size word is borrowed for
/// this pointer, so the true `cpusetsize` is mirrored here whenever the
/// extension is live.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AttrExtension {
    /// Affinity mask size mirrored out of word 6 when this extension is live.
    pub cpusetsize: usize,
    /// Full `sigset_t` (128 bytes).
    pub sigmask: [u64; 16],
    /// Whether [`Self::sigmask`] was set by `pthread_attr_setsigmask_np`.
    pub sigmask_set: bool,
}

impl Default for ThreadAttr {
    fn default() -> Self {
        Self {
            detachstate: PTHREAD_CREATE_JOINABLE,
            stacksize: PTHREAD_DEFAULT_STACK,
            guardsize: PTHREAD_DEFAULT_GUARD,
            stackaddr: 0,
            schedpolicy: SCHED_OTHER,
            schedparam: sched_param { sched_priority: 0 },
            inheritsched: PTHREAD_INHERIT_SCHED,
            scope: PTHREAD_SCOPE_SYSTEM,
            cpuset: 0,
            cpusetsize: 0,
            extension: 0,
        }
    }
}

/// Magic stored in word 3 of an initialised `pthread_attr_t`.
const ATTR_MAGIC: u64 = 0x5054_4154;
/// Word-0 flag: word 6 holds an [`AttrExtension`] pointer (x86_64 only).
#[cfg(not(target_arch = "aarch64"))]
const ATTR_FLAG_EXTENSION: u64 = 1 << 40;

/// Encodes `ThreadAttr` into `pthread_attr_t.__size`.
///
/// Word layout: `0` = detach/inherit/scope/policy bytes, 32-bit priority, and
/// (on x86_64) the extension flag; `1` stack size; `2` guard size; `3` magic;
/// `4` stack address; `5` affinity mask pointer; `6` affinity size, or the
/// extension pointer when the flag is set; `7` (aarch64) extension pointer.
pub fn pack_attr(attr: &mut pthread_attr_t, cfg: ThreadAttr) {
    let w0 = u64::from(cfg.detachstate as u8)
        | (u64::from(cfg.inheritsched as u8) << 8)
        | (u64::from(cfg.scope as u8) << 16)
        | (u64::from(cfg.schedpolicy as u8) << 24)
        | (u64::from(cfg.schedparam.sched_priority as u32) << 32);
    attr.__size[1] = cfg.stacksize as u64;
    attr.__size[2] = cfg.guardsize as u64;
    attr.__size[3] = ATTR_MAGIC;
    attr.__size[4] = cfg.stackaddr as u64;
    attr.__size[5] = cfg.cpuset as u64;
    #[cfg(target_arch = "aarch64")]
    {
        attr.__size[6] = cfg.cpusetsize as u64;
        attr.__size[7] = cfg.extension as u64;
        attr.__size[0] = w0;
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut w0 = w0;
        if cfg.extension != 0 {
            w0 |= ATTR_FLAG_EXTENSION;
            attr.__size[6] = cfg.extension as u64;
        } else {
            attr.__size[6] = cfg.cpusetsize as u64;
        }
        attr.__size[0] = w0;
    }
}

/// Decodes `ThreadAttr` from `pthread_attr_t.__size`, applying defaults if uninitialized.
pub fn unpack_attr(attr: &pthread_attr_t) -> ThreadAttr {
    if attr.__size[3] != ATTR_MAGIC {
        return ThreadAttr::default();
    }
    #[cfg(target_arch = "aarch64")]
    let (cpusetsize, extension) = (attr.__size[6] as usize, attr.__size[7] as usize);
    #[cfg(not(target_arch = "aarch64"))]
    let (cpusetsize, extension) = if (attr.__size[0] & ATTR_FLAG_EXTENSION) != 0 {
        // The real size lives in the extension; callers that need it must read
        // it from there. `cpusetsize` here is only a fallback of 0.
        (0, attr.__size[6] as usize)
    } else {
        (attr.__size[6] as usize, 0)
    };
    ThreadAttr {
        detachstate: c_int::from((attr.__size[0] & 0xff) as u8),
        stacksize: (attr.__size[1] as usize).max(PTHREAD_STACK_MIN),
        guardsize: attr.__size[2] as usize,
        stackaddr: attr.__size[4] as usize,
        schedpolicy: c_int::from(((attr.__size[0] >> 24) & 0xff) as u8),
        schedparam: sched_param {
            sched_priority: (attr.__size[0] >> 32) as u32 as c_int,
        },
        inheritsched: c_int::from(((attr.__size[0] >> 8) & 0xff) as u8),
        scope: c_int::from(((attr.__size[0] >> 16) & 0xff) as u8),
        cpuset: attr.__size[5] as usize,
        cpusetsize,
        extension,
    }
}

/// Unpacked mutex attribute values stored in `pthread_mutexattr_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MutexAttr {
    /// `PTHREAD_MUTEX_NORMAL`, `RECURSIVE`, or `ERRORCHECK`.
    pub kind: c_int,
    /// `PTHREAD_PROCESS_PRIVATE` or `PTHREAD_PROCESS_SHARED`.
    pub pshared: c_int,
    /// `PTHREAD_MUTEX_STALLED` or `PTHREAD_MUTEX_ROBUST`.
    pub robust: c_int,
    /// `PTHREAD_PRIO_NONE`, `INHERIT`, or `PROTECT`.
    pub protocol: c_int,
    /// Priority ceiling for `PTHREAD_PRIO_PROTECT` (0..=99).
    pub prioceiling: c_int,
}

impl Default for MutexAttr {
    fn default() -> Self {
        Self {
            kind: PTHREAD_MUTEX_NORMAL,
            pshared: PTHREAD_PROCESS_PRIVATE,
            robust: PTHREAD_MUTEX_STALLED,
            protocol: PTHREAD_PRIO_NONE,
            prioceiling: 0,
        }
    }
}

/// Encodes `MutexAttr` into a `u32` bitmask.
#[must_use]
pub const fn pack_mutex_attr(cfg: MutexAttr) -> u32 {
    ((cfg.kind as u32) & 0x3)
        | (((cfg.pshared as u32) & 0x1) << 4)
        | (((cfg.robust as u32) & 0x1) << 5)
        | (((cfg.protocol as u32) & 0x3) << 6)
        | (((cfg.prioceiling as u32) & 0xff) << 8)
}

/// Decodes `MutexAttr` from a `u32` bitmask.
#[must_use]
pub const fn unpack_mutex_attr(raw: u32) -> MutexAttr {
    MutexAttr {
        kind: (raw & 0x3) as c_int,
        pshared: ((raw >> 4) & 0x1) as c_int,
        robust: ((raw >> 5) & 0x1) as c_int,
        protocol: ((raw >> 6) & 0x3) as c_int,
        prioceiling: ((raw >> 8) & 0xff) as c_int,
    }
}

/// Safe atomic state layout overlaid on `pthread_mutex_t` (40 bytes <= 40 bytes on x86_64, <= 48 on aarch64).
#[repr(C)]
pub struct MutexRepr {
    /// Futex lock word: `0` = unlocked, `1`/`2` or `tid` (`| FUTEX_WAITERS | FUTEX_OWNER_DIED`).
    pub state: AtomicI32,
    /// Owning thread TID (`0` when unlocked).
    pub owner: AtomicI32,
    /// Recursion count (for `PTHREAD_MUTEX_RECURSIVE`).
    pub count: AtomicU32,
    /// `PTHREAD_MUTEX_NORMAL` / `RECURSIVE` / `ERRORCHECK`.
    pub kind: AtomicI32,
    /// Intrusive kernel `robust_list.next` pointer (offset 16, `futex_offset = -16`).
    pub robust_next: AtomicUsize,
    /// Intrusive doubly-linked previous node pointer for O(1) robust list unlink.
    pub robust_prev: AtomicUsize,
    /// Packed mutex runtime flags (robust/pshared/protocol/inconsistent/unrecoverable).
    pub flags: AtomicU32,
    /// Priority ceiling / reserved padding.
    pub prioceiling: AtomicI32,
}

/// Linux kernel `struct robust_list` intrusive node.
#[repr(C)]
pub struct RobustListNode {
    /// Next entry in circular robust list (`&head.list` at tail).
    pub next: AtomicUsize,
}

/// Linux kernel `struct robust_list_head` passed to `set_robust_list(2)`.
#[repr(C)]
pub struct RobustListHead {
    /// List sentinel node (`list.next` points to first owned robust node or `&list`).
    pub list: RobustListNode,
    /// Signed offset from `robust_list` node to the `u32` futex word (`-16`).
    pub futex_offset: isize,
    /// Pending lock/unlock node address during critical section.
    pub list_op_pending: AtomicUsize,
}

/// Safe atomic state layout overlaid on `pthread_cond_t` (16 bytes <= 48 bytes).
#[repr(C)]
pub struct CondRepr {
    /// Sequence counter incremented on signal/broadcast.
    pub seq: AtomicI32,
    /// Approximate count of threads waiting.
    pub waiters: AtomicI32,
    /// Clock ID (`CLOCK_REALTIME` = 0 or `CLOCK_MONOTONIC` = 1).
    pub clock_id: AtomicI32,
    /// `PTHREAD_PROCESS_PRIVATE` (0) or `PTHREAD_PROCESS_SHARED` (1).
    pub pshared: AtomicI32,
}

/// Safe atomic state layout overlaid on `pthread_rwlock_t` (16 bytes <= 56 bytes).
#[repr(C)]
pub struct RwlockRepr {
    /// `0` = free, `> 0` = reader count, `-1` = writer locked.
    pub state: AtomicI32,
    /// Waiter flag / count.
    pub waiters: AtomicI32,
    /// Writer TID (`0` when not write-locked).
    pub writer: AtomicI32,
    /// `PTHREAD_PROCESS_PRIVATE` (0) or `PTHREAD_PROCESS_SHARED` (1).
    pub pshared: AtomicI32,
    /// Lock kind: `PTHREAD_RWLOCK_PREFER_READER_NP` (0), `PTHREAD_RWLOCK_PREFER_WRITER_NP` (1)
    /// or `PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP` (2). Zero (a static initializer) is
    /// the default kind.
    pub kind: AtomicI32,
    /// Writers blocked in `pthread_rwlock_wrlock`/`timedwrlock`; maintained only for the
    /// writer-preferring non-recursive kind, where it holds back new readers.
    pub writers_waiting: AtomicI32,
}

/// Safe atomic state layout overlaid on `pthread_barrier_t` (16 bytes <= 32 bytes).
#[repr(C)]
pub struct BarrierRepr {
    /// Total threshold (`0` if uninitialized).
    pub count: AtomicU32,
    /// Remaining threads needed in current generation.
    pub remaining: AtomicU32,
    /// Barrier generation counter.
    pub generation: AtomicI32,
    /// `PTHREAD_PROCESS_PRIVATE` (0) or `PTHREAD_PROCESS_SHARED` (1).
    pub pshared: AtomicI32,
}

/// Metadata entry for a single `pthread_key_t` slot.
pub struct KeySlot {
    /// Generation tag (`odd` = active, `even` = free).
    pub generation: AtomicU32,
    /// Optional destructor address (`unsafe extern "C" fn(*mut c_void)`).
    pub destructor: AtomicUsize,
}

impl KeySlot {
    const fn new() -> Self {
        Self {
            generation: AtomicU32::new(0),
            destructor: AtomicUsize::new(0),
        }
    }
}

/// Global registry of POSIX thread-specific keys (`PTHREAD_KEYS_MAX` = 128).
pub static KEY_REGISTRY: [KeySlot; PTHREAD_KEYS_MAX] = [const { KeySlot::new() }; PTHREAD_KEYS_MAX];

/// Allocates a POSIX TLS key and stores optional destructor address.
pub fn alloc_key(destructor: usize) -> Result<pthread_key_t, c_int> {
    for (idx, slot) in KEY_REGISTRY.iter().enumerate() {
        let cur = slot.generation.load(Ordering::Acquire);
        if cur.is_multiple_of(2)
            && slot
                .generation
                .compare_exchange(
                    cur,
                    cur.wrapping_add(1),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            slot.destructor.store(destructor, Ordering::Release);
            return Ok(idx as pthread_key_t);
        }
    }
    Err(EAGAIN)
}

/// Deletes an active POSIX TLS key.
pub fn free_key(key: pthread_key_t) -> c_int {
    let Some(slot) = KEY_REGISTRY.get(key as usize) else {
        return EINVAL;
    };
    let cur = slot.generation.load(Ordering::Acquire);
    if cur.is_multiple_of(2) {
        return EINVAL;
    }
    slot.destructor.store(0, Ordering::Release);
    let _ = slot.generation.compare_exchange(
        cur,
        cur.wrapping_add(1),
        Ordering::AcqRel,
        Ordering::Acquire,
    );
    0
}

/// Returns the active generation tag for `key`, or `None` if deleted/invalid.
#[inline]
pub fn key_active_gen(key: pthread_key_t) -> Option<u32> {
    let slot = KEY_REGISTRY.get(key as usize)?;
    let g = slot.generation.load(Ordering::Acquire);
    if g % 2 == 1 { Some(g) } else { None }
}

// Compile-time checks matching Linux ABI struct sizes.
const _: () = {
    use core::mem::size_of;
    #[cfg(target_arch = "x86_64")]
    {
        assert!(size_of::<pthread_attr_t>() == 56);
        assert!(size_of::<pthread_mutex_t>() == 40);
        assert!(size_of::<pthread_mutexattr_t>() == 4);
        assert!(size_of::<pthread_condattr_t>() == 4);
        assert!(size_of::<pthread_barrierattr_t>() == 4);
    }
    #[cfg(target_arch = "aarch64")]
    {
        assert!(size_of::<pthread_attr_t>() == 64);
        assert!(size_of::<pthread_mutex_t>() == 48);
        assert!(size_of::<pthread_mutexattr_t>() == 8);
        assert!(size_of::<pthread_condattr_t>() == 8);
        assert!(size_of::<pthread_barrierattr_t>() == 8);
    }
    assert!(size_of::<pthread_cond_t>() == 48);
    assert!(size_of::<pthread_rwlock_t>() == 56);
    assert!(size_of::<pthread_rwlockattr_t>() == 8);
    assert!(size_of::<pthread_barrier_t>() == 32);
    assert!(size_of::<MutexRepr>() <= size_of::<pthread_mutex_t>());
    assert!(core::mem::offset_of!(MutexRepr, state) == 0);
    assert!(core::mem::offset_of!(MutexRepr, robust_next) == 16);
    assert!(size_of::<CondRepr>() <= size_of::<pthread_cond_t>());
    assert!(size_of::<RwlockRepr>() <= size_of::<pthread_rwlock_t>());
    assert!(size_of::<BarrierRepr>() <= size_of::<pthread_barrier_t>());
    assert!(size_of::<cpu_set_t>() == 128);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attr_pack_round_trips() {
        let mut raw = pthread_attr_t::default();
        assert_eq!(unpack_attr(&raw), ThreadAttr::default());
        let custom = ThreadAttr {
            detachstate: PTHREAD_CREATE_DETACHED,
            stacksize: 1024 * 1024,
            guardsize: 8192,
            stackaddr: 0x1000_0000,
            schedpolicy: SCHED_RR,
            schedparam: sched_param { sched_priority: 12 },
            inheritsched: PTHREAD_EXPLICIT_SCHED,
            scope: PTHREAD_SCOPE_PROCESS,
            cpuset: 0x2000_0000,
            cpusetsize: 128,
            extension: 0,
        };
        pack_attr(&mut raw, custom);
        assert_eq!(unpack_attr(&raw), custom);
    }

    #[test]
    fn key_alloc_and_free_advance_generation() {
        let k = alloc_key(0x1234).expect("alloc key");
        let g1 = key_active_gen(k).expect("active");
        assert_eq!(free_key(k), 0);
        assert!(key_active_gen(k).is_none());
        let k2 = alloc_key(0).expect("realloc");
        if k2 == k {
            assert_ne!(key_active_gen(k2), Some(g1));
        }
        let _ = free_key(k2);
    }
}
