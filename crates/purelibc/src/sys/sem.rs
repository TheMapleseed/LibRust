//! System V semaphores (`<sys/sem.h>`).

use core::ffi::{c_int, c_short, c_uint, c_ulong, c_ushort};

use pure_syscall::{nr, syscall2, syscall3, syscall4};

use crate::sys::ipc::{IPC_INFO, IPC_SET, IPC_STAT, ipc_perm};
use crate::types::{key_t, size_t, time_t, timespec};

/// Set up adjustment on exit entry.
pub const SEM_UNDO: c_int = 0x1000;

/// Get PID of last `semop`.
pub const GETPID: c_int = 11;
/// Get `semval`.
pub const GETVAL: c_int = 12;
/// Get all `semval`s.
pub const GETALL: c_int = 13;
/// Get `semncnt`.
pub const GETNCNT: c_int = 14;
/// Get `semzcnt`.
pub const GETZCNT: c_int = 15;
/// Set `semval`.
pub const SETVAL: c_int = 16;
/// Set all `semval`s.
pub const SETALL: c_int = 17;

/// Kernel `SEM_STAT` command.
const SEM_STAT: c_int = 18;
/// Kernel `SEM_INFO` command.
const SEM_INFO: c_int = 19;
/// Kernel `SEM_STAT_ANY` command.
const SEM_STAT_ANY: c_int = 20;

/// Semaphore operation specification (`struct sembuf`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct sembuf {
    /// Semaphore index.
    pub sem_num: c_ushort,
    /// Semaphore operation.
    pub sem_op: c_short,
    /// Operation flags (`IPC_NOWAIT`, `SEM_UNDO`).
    pub sem_flg: c_short,
}

/// Semaphore set descriptor (`struct semid_ds`), matching kernel `struct semid64_ds`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct semid_ds {
    /// Ownership and permissions.
    pub sem_perm: ipc_perm,
    /// Last `semop` time.
    pub sem_otime: time_t,
    /// x86_64 kernel ABI padding after `sem_otime`.
    #[cfg(target_arch = "x86_64")]
    pub __sem_otime_high: c_ulong,
    /// Last change time.
    pub sem_ctime: time_t,
    /// x86_64 kernel ABI padding after `sem_ctime`.
    #[cfg(target_arch = "x86_64")]
    pub __sem_ctime_high: c_ulong,
    /// Number of semaphores in set.
    pub sem_nsems: c_ushort,
    /// Padding.
    pub __pad1: c_ushort,
    /// Padding.
    pub __pad2: c_uint,
    /// Reserved.
    pub __unused3: c_ulong,
    /// Reserved.
    pub __unused4: c_ulong,
}

/// Gets or creates a System V semaphore set (`semget(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn semget(key: key_t, nsems: c_int, semflg: c_int) -> c_int {
    // SAFETY: `semget` takes scalar arguments only.
    let raw = unsafe {
        syscall3(
            nr::SEMGET,
            key as isize as usize,
            nsems as isize as usize,
            semflg as isize as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Performs operations on a System V semaphore set (`semop(2)`).
///
/// # Safety
///
/// `sops` must point to `nsops` readable `sembuf` elements.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn semop(semid: c_int, sops: *mut sembuf, nsops: size_t) -> c_int {
    // SAFETY: kernel validates `sops` and `nsops`.
    let raw = unsafe { syscall3(nr::SEMOP, semid as isize as usize, sops as usize, nsops) };
    crate::ret_c_int(raw)
}

/// Performs timed operations on a System V semaphore set (`semtimedop(2)`).
///
/// # Safety
///
/// `sops` must point to `nsops` elements; `timeout` must be null or valid for reads.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn semtimedop(
    semid: c_int,
    sops: *mut sembuf,
    nsops: size_t,
    timeout: *const timespec,
) -> c_int {
    // SAFETY: kernel validates `sops` and `timeout`.
    let raw = unsafe {
        syscall4(
            nr::SEMTIMEDOP,
            semid as isize as usize,
            sops as usize,
            nsops,
            timeout as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Performs control operations on a System V semaphore set (`semctl(2)`).
///
/// # Safety
///
/// When `cmd` expects a fourth `union semun` argument, it must be passed and valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn semctl(semid: c_int, semnum: c_int, cmd: c_int, mut ap: ...) -> c_int {
    let base = cmd & 0xff;
    let arg = match base {
        SETVAL | GETALL | SETALL | IPC_STAT | IPC_SET | IPC_INFO | SEM_STAT | SEM_INFO
        | SEM_STAT_ANY => {
            // SAFETY: commands listed above accept a fourth argument matching `union semun`.
            unsafe { ap.next_arg::<usize>() }
        }
        _ => 0,
    };
    // SAFETY: kernel validates `arg` when used by `cmd`.
    let raw = unsafe {
        syscall4(
            nr::SEMCTL,
            semid as isize as usize,
            semnum as isize as usize,
            cmd as isize as usize,
            arg,
        )
    };
    let _ = syscall2;
    crate::ret_c_int(raw)
}

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(core::mem::size_of::<semid_ds>() == 104);
};

#[cfg(target_arch = "aarch64")]
const _: () = {
    assert!(core::mem::size_of::<semid_ds>() == 88);
};
