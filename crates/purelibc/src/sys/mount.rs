//! Filesystem mount operations (`<sys/mount.h>`).

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};

use pure_syscall::{nr, syscall2, syscall3, syscall5};

use crate::types::size_t;

/// Mount read-only (`MS_RDONLY`).
pub const MS_RDONLY: c_ulong = 1;
/// Ignore suid/sgid bits (`MS_NOSUID`).
pub const MS_NOSUID: c_ulong = 2;
/// Disallow access to device special files (`MS_NODEV`).
pub const MS_NODEV: c_ulong = 4;
/// Disallow program execution (`MS_NOEXEC`).
pub const MS_NOEXEC: c_ulong = 8;
/// Writes are synced immediately (`MS_SYNCHRONOUS`).
pub const MS_SYNCHRONOUS: c_ulong = 16;
/// Alter flags of an existing mount (`MS_REMOUNT`).
pub const MS_REMOUNT: c_ulong = 32;
/// Allow mandatory locking on the filesystem (`MS_MANDLOCK`).
pub const MS_MANDLOCK: c_ulong = 64;
/// Directory changes are synchronous (`MS_DIRSYNC`).
pub const MS_DIRSYNC: c_ulong = 128;
/// Do not update access times (`MS_NOATIME`).
pub const MS_NOATIME: c_ulong = 1024;
/// Do not update directory access times (`MS_NODIRATIME`).
pub const MS_NODIRATIME: c_ulong = 2048;
/// Bind mount (`MS_BIND`).
pub const MS_BIND: c_ulong = 4096;
/// Atomically move an existing mount (`MS_MOVE`).
pub const MS_MOVE: c_ulong = 8192;
/// Recursive mount (`MS_REC`).
pub const MS_REC: c_ulong = 16384;
/// Suppress warning messages (`MS_SILENT`).
pub const MS_SILENT: c_ulong = 32768;
/// VFS does not apply umask (`MS_POSIXACL`).
pub const MS_POSIXACL: c_ulong = 1 << 16;
/// Make mount unbindable (`MS_UNBINDABLE`).
pub const MS_UNBINDABLE: c_ulong = 1 << 17;
/// Make mount private (`MS_PRIVATE`).
pub const MS_PRIVATE: c_ulong = 1 << 18;
/// Make mount slave (`MS_SLAVE`).
pub const MS_SLAVE: c_ulong = 1 << 19;
/// Make mount shared (`MS_SHARED`).
pub const MS_SHARED: c_ulong = 1 << 20;
/// Update atime relative to mtime/ctime (`MS_RELATIME`).
pub const MS_RELATIME: c_ulong = 1 << 21;
/// This is a magically mounted filesystem (`MS_KERNMOUNT`).
pub const MS_KERNMOUNT: c_ulong = 1 << 22;
/// Update inode version on writes (`MS_I_VERSION`).
pub const MS_I_VERSION: c_ulong = 1 << 23;
/// Always update atime (`MS_STRICTATIME`).
pub const MS_STRICTATIME: c_ulong = 1 << 24;
/// Lazytime support (`MS_LAZYTIME`).
pub const MS_LAZYTIME: c_ulong = 1 << 25;

/// Force unmount even if busy (`MNT_FORCE`).
pub const MNT_FORCE: c_int = 1;
/// Perform a lazy unmount (`MNT_DETACH`).
pub const MNT_DETACH: c_int = 2;
/// Mark for expiry (`MNT_EXPIRE`).
pub const MNT_EXPIRE: c_int = 4;
/// Do not follow trailing symlink on umount (`UMOUNT_NOFOLLOW`).
pub const UMOUNT_NOFOLLOW: c_int = 8;

/// Mounts a filesystem (`mount(2)`).
///
/// # Safety
///
/// Non-null string pointers must be NUL-terminated; `data` must match the filesystem.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mount(
    source: *const c_char,
    target: *const c_char,
    filesystemtype: *const c_char,
    mountflags: c_ulong,
    data: *const c_void,
) -> c_int {
    // SAFETY: kernel validates optional C strings and `data`.
    let raw = unsafe {
        syscall5(
            nr::MOUNT,
            source as usize,
            target as usize,
            filesystemtype as usize,
            mountflags as usize,
            data as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Unmounts a filesystem (`umount(2)` / `umount2` with flags 0).
///
/// # Safety
///
/// `target` must be a NUL-terminated path.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn umount(target: *const c_char) -> c_int {
    // SAFETY: same contract as `umount2`.
    unsafe { umount2(target, 0) }
}

/// Unmounts a filesystem with flags (`umount2(2)`).
///
/// # Safety
///
/// `target` must be a NUL-terminated path.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn umount2(target: *const c_char, flags: c_int) -> c_int {
    // SAFETY: kernel validates path and flags.
    crate::ret_c_int(unsafe { syscall2(nr::UMOUNT2, target as usize, flags as usize) })
}

/// Changes the root filesystem (`pivot_root(2)`).
///
/// # Safety
///
/// Both paths must be NUL-terminated and satisfy kernel `pivot_root` constraints.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pivot_root(new_root: *const c_char, put_old: *const c_char) -> c_int {
    // SAFETY: kernel validates both directory paths.
    crate::ret_c_int(unsafe { syscall2(nr::PIVOT_ROOT, new_root as usize, put_old as usize) })
}

/// Mount attribute change set for `mount_setattr` / `open_tree_attr` (`struct mount_attr`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct mount_attr {
    /// `MOUNT_ATTR_*` bits to set.
    pub attr_set: u64,
    /// `MOUNT_ATTR_*` bits to clear.
    pub attr_clr: u64,
    /// Mount propagation type (`MS_SHARED`, `MS_SLAVE`, ...).
    pub propagation: u64,
    /// User namespace file descriptor for `MOUNT_ATTR_IDMAP`.
    pub userns_fd: u64,
}

/// Opens a filesystem context for the new mount API (`fsopen(2)`).
///
/// # Safety
///
/// `fs_name` must be a NUL-terminated filesystem type name.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fsopen(fs_name: *const c_char, flags: c_uint) -> c_int {
    // SAFETY: kernel validates the C string and flags.
    crate::ret_c_int(unsafe { syscall2(nr::FSOPEN, fs_name as usize, flags as usize) })
}

/// Creates a detached mount from a configured filesystem context (`fsmount(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fsmount(fd: c_int, flags: c_uint, ms_flags: c_uint) -> c_int {
    // SAFETY: `fsmount` takes no pointer arguments.
    crate::ret_c_int(unsafe {
        syscall3(nr::FSMOUNT, fd as usize, flags as usize, ms_flags as usize)
    })
}

/// Moves a mount between locations (`move_mount(2)`).
///
/// # Safety
///
/// Both paths must be NUL-terminated (possibly empty with `MOVE_MOUNT_*_EMPTY_PATH`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn move_mount(
    from_dfd: c_int,
    from_pathname: *const c_char,
    to_dfd: c_int,
    to_pathname: *const c_char,
    flags: c_uint,
) -> c_int {
    // SAFETY: kernel validates both C strings and flags.
    crate::ret_c_int(unsafe {
        syscall5(
            nr::MOVE_MOUNT,
            from_dfd as usize,
            from_pathname as usize,
            to_dfd as usize,
            to_pathname as usize,
            flags as usize,
        )
    })
}

/// Configures a filesystem context created by `fsopen`/`fspick` (`fsconfig(2)`).
///
/// # Safety
///
/// `key` and `value` must satisfy the contract of the selected `FSCONFIG_*` command.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fsconfig(
    fd: c_int,
    cmd: c_uint,
    key: *const c_char,
    value: *const c_void,
    aux: c_int,
) -> c_int {
    // SAFETY: kernel validates pointers against `cmd`.
    crate::ret_c_int(unsafe {
        syscall5(
            nr::FSCONFIG,
            fd as usize,
            cmd as usize,
            key as usize,
            value as usize,
            aux as usize,
        )
    })
}

/// Opens a filesystem context for an existing mount (`fspick(2)`).
///
/// # Safety
///
/// `path` must be a NUL-terminated path.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fspick(dfd: c_int, path: *const c_char, flags: c_uint) -> c_int {
    // SAFETY: kernel validates the path and flags.
    crate::ret_c_int(unsafe { syscall3(nr::FSPICK, dfd as usize, path as usize, flags as usize) })
}

/// Opens a mount or clones a mount tree (`open_tree(2)`).
///
/// # Safety
///
/// `filename` must be a NUL-terminated path.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn open_tree(dfd: c_int, filename: *const c_char, flags: c_uint) -> c_int {
    // SAFETY: kernel validates the path and flags.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::OPEN_TREE,
            dfd as usize,
            filename as usize,
            flags as usize,
        )
    })
}

/// Changes mount properties of a mount or mount tree (`mount_setattr(2)`).
///
/// # Safety
///
/// `path` must be NUL-terminated; `uattr` must point to `attr_size` readable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mount_setattr(
    dfd: c_int,
    path: *const c_char,
    flags: c_uint,
    uattr: *mut mount_attr,
    attr_size: size_t,
) -> c_int {
    // SAFETY: kernel validates the path and the sized attribute buffer.
    crate::ret_c_int(unsafe {
        syscall5(
            nr::MOUNT_SETATTR,
            dfd as usize,
            path as usize,
            flags as usize,
            uattr as usize,
            attr_size,
        )
    })
}

/// Opens or clones a mount tree and applies mount attributes (`open_tree_attr(2)`).
///
/// # Safety
///
/// `filename` must be NUL-terminated; a non-null `uattr` must point to `attr_size` readable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn open_tree_attr(
    dfd: c_int,
    filename: *const c_char,
    flags: c_uint,
    uattr: *mut mount_attr,
    attr_size: size_t,
) -> c_int {
    // SAFETY: kernel validates the path and the sized attribute buffer.
    crate::ret_c_int(unsafe {
        syscall5(
            nr::OPEN_TREE_ATTR,
            dfd as usize,
            filename as usize,
            flags as usize,
            uattr as usize,
            attr_size,
        )
    })
}
