//! Obsolete Linux interfaces that glibc still exports for old binaries.
//!
//! Each call is issued to the kernel when the architecture defines it (modern
//! kernels answer `ENOSYS`) and fails with `ENOSYS` otherwise, exactly like
//! glibc's generated compatibility wrappers.

use core::ffi::{c_char, c_int, c_long, c_void};

use crate::errno::{ENOSYS, set_errno};
use crate::types::{dev_t, size_t};

fn enosys() -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Creates a loadable module entry (`create_module(2)`, removed in Linux 2.6).
///
/// # Safety
///
/// `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn create_module(name: *const c_char, size: size_t) -> c_long {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: kernel validates the name.
        let raw =
            unsafe { pure_syscall::syscall2(pure_syscall::nr::CREATE_MODULE, name as usize, size) };
        crate::ret_ssize(raw) as c_long
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (name, size);
        c_long::from(enosys())
    }
}

/// Queries the kernel about loaded modules (`query_module(2)`, removed in Linux 2.6).
///
/// # Safety
///
/// Pointers must satisfy the historic kernel contract for `which`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn query_module(
    name: *const c_char,
    which: c_int,
    buf: *mut c_void,
    bufsize: size_t,
    ret: *mut size_t,
) -> c_int {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: kernel validates every pointer.
        crate::ret_c_int(unsafe {
            pure_syscall::syscall5(
                pure_syscall::nr::QUERY_MODULE,
                name as usize,
                which as usize,
                buf as usize,
                bufsize,
                ret as usize,
            )
        })
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (name, which, buf, bufsize, ret);
        enosys()
    }
}

/// Retrieves exported kernel symbols (`get_kernel_syms(2)`, removed in Linux 2.6).
///
/// # Safety
///
/// `table` must be null or large enough for the kernel's symbol table.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn get_kernel_syms(table: *mut c_void) -> c_int {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: kernel validates the table pointer.
        crate::ret_c_int(unsafe {
            pure_syscall::syscall1(pure_syscall::nr::GET_KERNEL_SYMS, table as usize)
        })
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = table;
        enosys()
    }
}

/// Loads a shared library through the kernel (`uselib(2)`).
///
/// # Safety
///
/// `library` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn uselib(library: *const c_char) -> c_int {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: kernel validates the path.
        crate::ret_c_int(unsafe {
            pure_syscall::syscall1(pure_syscall::nr::USELIB, library as usize)
        })
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = library;
        enosys()
    }
}

/// Controls the NFS server (`nfsservctl(2)`, removed in Linux 3.1).
///
/// # Safety
///
/// `argp` and `resp` must satisfy the historic kernel contract for `cmd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nfsservctl(cmd: c_int, argp: *mut c_void, resp: *mut c_void) -> c_int {
    // SAFETY: kernel validates both pointers (current kernels reject the call).
    crate::ret_c_int(unsafe {
        pure_syscall::syscall3(
            pure_syscall::nr::NFSSERVCTL,
            cmd as usize,
            argp as usize,
            resp as usize,
        )
    })
}

/// Controls the buffer-flush daemon (`bdflush(2)`); no supported architecture
/// has the system call, so it always fails with `ENOSYS`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn bdflush(_func: c_int, _data: c_long) -> c_int {
    enosys()
}

/// Historic `struct ustat`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ustat {
    /// Number of free blocks.
    pub f_tfree: c_int,
    /// Number of free inodes.
    pub f_tinode: u64,
    /// File system name.
    pub f_fname: [c_char; 6],
    /// File system pack name.
    pub f_fpack: [c_char; 6],
}

/// Reports file system statistics for device `dev` (`ustat(2)`); devices
/// that do not fit the kernel's 32-bit device number fail with `EINVAL`.
///
/// # Safety
///
/// `ubuf` must point to a writable `struct ustat`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ustat(dev: dev_t, ubuf: *mut ustat) -> c_int {
    #[cfg(target_arch = "x86_64")]
    {
        let Ok(kdev) = u32::try_from(dev) else {
            set_errno(crate::errno::EINVAL);
            return -1;
        };
        // SAFETY: kernel writes one `struct ustat` through `ubuf`.
        crate::ret_c_int(unsafe {
            pure_syscall::syscall2(pure_syscall::nr::USTAT, kdev as usize, ubuf as usize)
        })
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (dev, ubuf);
        enosys()
    }
}

/// Reads or writes kernel parameters through the removed binary `sysctl`
/// interface; always fails with `ENOSYS`, as in glibc.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sysctl(
    _name: *mut c_int,
    _nlen: c_int,
    _oldval: *mut c_void,
    _oldlenp: *mut size_t,
    _newval: *mut c_void,
    _newlen: size_t,
) -> c_int {
    enosys()
}

#[cfg(target_arch = "x86_64")]
c_function_alias! {
    "__sysctl" => sysctl,
}
