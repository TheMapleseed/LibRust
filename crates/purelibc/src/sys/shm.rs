//! System V shared memory (`<sys/shm.h>`).

use core::ffi::{c_int, c_ulong, c_void};

use pure_syscall::{decode, nr, syscall1, syscall3};

use crate::errno::set_errno;
use crate::sys::ipc::ipc_perm;
use crate::types::{key_t, pid_t, shmatt_t, size_t, time_t};

/// Attach read-only.
pub const SHM_RDONLY: c_int = 0o10000;
/// Round attach address to `SHMLBA`.
pub const SHM_RND: c_int = 0o20000;
/// Take-over region on attach.
pub const SHM_REMAP: c_int = 0o40000;
/// Allow execution of attached segment.
pub const SHM_EXEC: c_int = 0o100000;

/// Lock segment in memory.
pub const SHM_LOCK: c_int = 11;
/// Unlock segment.
pub const SHM_UNLOCK: c_int = 12;

/// Low-boundary address alignment multiple.
pub const SHMLBA: usize = 4096;

/// Shared memory segment descriptor (`struct shmid_ds`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct shmid_ds {
    /// Ownership and permissions.
    pub shm_perm: ipc_perm,
    /// Size of segment in bytes.
    pub shm_segsz: size_t,
    /// Last attach time.
    pub shm_atime: time_t,
    /// Last detach time.
    pub shm_dtime: time_t,
    /// Last change time.
    pub shm_ctime: time_t,
    /// Creator PID.
    pub shm_cpid: pid_t,
    /// Last operator PID.
    pub shm_lpid: pid_t,
    /// Current attach count.
    pub shm_nattch: shmatt_t,
    /// Reserved.
    pub __unused5: c_ulong,
    /// Reserved.
    pub __unused6: c_ulong,
}

/// Gets or creates a System V shared memory segment (`shmget(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn shmget(key: key_t, size: size_t, shmflg: c_int) -> c_int {
    // SAFETY: `shmget` takes scalar key, size, and flags.
    let raw = unsafe {
        syscall3(
            nr::SHMGET,
            key as isize as usize,
            size,
            shmflg as isize as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Attaches System V shared memory segment `shmid` (`shmat(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn shmat(shmid: c_int, shmaddr: *const c_void, shmflg: c_int) -> *mut c_void {
    // SAFETY: kernel validates `shmaddr` and `shmflg`.
    let raw = unsafe {
        syscall3(
            nr::SHMAT,
            shmid as isize as usize,
            shmaddr as usize,
            shmflg as isize as usize,
        )
    };
    match decode(raw) {
        Ok(addr) => addr as *mut c_void,
        Err(err) => {
            set_errno(err.0);
            (-1isize) as *mut c_void
        }
    }
}

/// Detaches System V shared memory segment at `shmaddr` (`shmdt(2)`).
///
/// # Safety
///
/// `shmaddr` must be an address previously returned by `shmat`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn shmdt(shmaddr: *const c_void) -> c_int {
    // SAFETY: kernel validates `shmaddr`.
    let raw = unsafe { syscall1(nr::SHMDT, shmaddr as usize) };
    crate::ret_c_int(raw)
}

/// Performs control operations on a System V shared memory segment (`shmctl(2)`).
///
/// # Safety
///
/// When `cmd` accesses `buf`, `buf` must point to valid `shmid_ds` storage.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn shmctl(shmid: c_int, cmd: c_int, buf: *mut shmid_ds) -> c_int {
    // SAFETY: kernel validates `buf` when accessed by `cmd`.
    let raw = unsafe {
        syscall3(
            nr::SHMCTL,
            shmid as isize as usize,
            cmd as isize as usize,
            buf as usize,
        )
    };
    crate::ret_c_int(raw)
}

const _: () = {
    assert!(core::mem::size_of::<shmid_ds>() == 112);
};
