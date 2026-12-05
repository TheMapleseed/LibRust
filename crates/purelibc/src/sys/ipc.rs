//! System V IPC keys and permissions (`<sys/ipc.h>`).

use core::ffi::{c_char, c_int, c_ulong, c_ushort};

use crate::types::{gid_t, key_t, mode_t, stat, uid_t};

/// Create IPC object if key doesn't exist.
pub const IPC_CREAT: c_int = 0o1000;
/// Fail if key exists (with `IPC_CREAT`).
pub const IPC_EXCL: c_int = 0o2000;
/// Return error instead of blocking.
pub const IPC_NOWAIT: c_int = 0o4000;

/// Remove identifier.
pub const IPC_RMID: c_int = 0;
/// Set options.
pub const IPC_SET: c_int = 1;
/// Get options.
pub const IPC_STAT: c_int = 2;
/// Query system-wide IPC limits.
pub const IPC_INFO: c_int = 3;

/// Private IPC key.
pub const IPC_PRIVATE: key_t = 0;

/// Common permission structure (`struct ipc_perm`), matching kernel `struct ipc64_perm`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ipc_perm {
    /// IPC key.
    pub __key: key_t,
    /// Current owner user ID.
    pub uid: uid_t,
    /// Current owner group ID.
    pub gid: gid_t,
    /// Creator user ID.
    pub cuid: uid_t,
    /// Creator group ID.
    pub cgid: gid_t,
    /// Access permissions.
    pub mode: mode_t,
    /// Sequence number.
    pub __seq: c_ushort,
    /// Padding.
    pub __pad2: c_ushort,
    /// Reserved.
    pub __unused1: c_ulong,
    /// Reserved.
    pub __unused2: c_ulong,
}

/// Derives a System V IPC key from pathname `path` and project identifier `id` (`ftok(3)`).
///
/// # Safety
///
/// `path` must point to a NUL-terminated pathname string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ftok(path: *const c_char, id: c_int) -> key_t {
    let mut st = stat::default();
    // SAFETY: `path` is forwarded to `stat`; `st` is stack-allocated.
    if unsafe { crate::sys::stat::stat(path, &mut st) } < 0 {
        return -1;
    }
    let key =
        (st.st_ino & 0xffff) | ((st.st_dev & 0xff) << 16) | ((u64::from(id as u32) & 0xff) << 24);
    key as i32
}

const _: () = {
    assert!(core::mem::size_of::<ipc_perm>() == 48);
};
