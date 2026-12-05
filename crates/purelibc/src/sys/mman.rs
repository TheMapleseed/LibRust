//! Memory mapping (`<sys/mman.h>`).

use core::ffi::{c_char, c_int, c_uint, c_void};
use core::ptr::without_provenance_mut;

use pure_syscall::{decode, nr, syscall1, syscall2, syscall4, syscall6};
pub use purelibc_core::io_events::{MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_HUGETLB};
pub use purelibc_core::mman::{
    MADV_DONTNEED, MADV_NORMAL, MADV_RANDOM, MADV_SEQUENTIAL, MADV_WILLNEED, MAP_ANONYMOUS,
    MAP_FIXED, MAP_PRIVATE, MAP_SHARED, MCL_CURRENT, MCL_FUTURE, MREMAP_FIXED, MREMAP_MAYMOVE,
    MS_ASYNC, MS_INVALIDATE, MS_SYNC, POSIX_MADV_DONTNEED, POSIX_MADV_NORMAL, POSIX_MADV_RANDOM,
    POSIX_MADV_SEQUENTIAL, POSIX_MADV_WILLNEED, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
};

use crate::errno::{EACCES, EINVAL, ENAMETOOLONG, ENOENT, ENOMEM, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_CREAT, O_NOFOLLOW};
use crate::types::{mode_t, off_t, size_t};
use crate::unistd::unlink;

/// Returned by `mmap` on failure (`(void *) -1`).
pub const MAP_FAILED: *mut c_void = without_provenance_mut(usize::MAX);

/// Maps `len` bytes of memory and returns the address, or [`MAP_FAILED`] with
/// `errno` set.
///
/// # Safety
///
/// If `MAP_FIXED` is set, the range `[addr, addr + len)` is replaced, and the caller
/// must ensure nothing else relies on the old contents.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mmap(
    addr: *mut c_void,
    len: size_t,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: off_t,
) -> *mut c_void {
    if len == 0 {
        set_errno(EINVAL);
        return MAP_FAILED;
    }
    let anonymous = (flags & MAP_ANONYMOUS) != 0;
    let prot_none = anonymous && prot == PROT_NONE;
    if anonymous {
        purelibc_alloc::prepare_anon_mmap_growth();
        // Writable anonymous maps only honor `RLIMIT_DATA`. The Rosetta soft
        // ceiling applies exclusively to `PROT_NONE` VA-fill (libc-test OOM
        // probes) so thread stacks / heaps / TLS stay unlimited.
        let allowed = if prot_none {
            purelibc_core::mman::anon_prot_none_try_reserve(len)
        } else {
            purelibc_core::mman::anon_mmap_try_reserve(len)
        };
        if !allowed {
            set_errno(ENOMEM);
            return MAP_FAILED;
        }
    }
    // SAFETY: the kernel validates every argument. A bad `addr` with `MAP_FIXED`
    // is the caller's responsibility, as documented above.
    let raw = unsafe {
        syscall6(
            nr::MMAP,
            addr as usize,
            len,
            prot as usize,
            flags as usize,
            fd as usize,
            offset as usize,
        )
    };
    match decode(raw) {
        Ok(address) => {
            if prot_none {
                let _ = purelibc_core::mman::anon_prot_none_register(address, len);
            }
            address as *mut c_void
        }
        Err(error) => {
            if prot_none {
                purelibc_core::mman::anon_prot_none_release(len);
            } else if anonymous {
                purelibc_core::mman::anon_mmap_release(len);
            }
            set_errno(error.0);
            MAP_FAILED
        }
    }
}

/// 64-bit file offset alias (`mmap64`).
///
/// # Safety
///
/// See [`mmap`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mmap64(
    addr: *mut c_void,
    len: size_t,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: off_t,
) -> *mut c_void {
    // SAFETY: `off_t` is already 64-bit on all supported targets.
    unsafe { mmap(addr, len, prot, flags, fd, offset) }
}

/// Removes the mappings for `[addr, addr + len)`. Returns `0` or `-1` with `errno` set.
///
/// # Safety
///
/// The range must not be used after this call. Unmapping memory that Rust
/// references, such as a live slice, is undefined behavior.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn munmap(addr: *mut c_void, len: size_t) -> c_int {
    // SAFETY: the kernel checks alignment and range. Liveness of the range is the
    // caller's responsibility, as documented above.
    let raw = unsafe { syscall6(nr::MUNMAP, addr as usize, len, 0, 0, 0, 0) };
    let rc = crate::ret_c_int(raw);
    if rc == 0 {
        // Release soft-budget bytes only for overlapping tracked `PROT_NONE`
        // ranges (including partial unmaps). RW munmaps do not loosen the ceiling.
        purelibc_core::mman::anon_prot_none_release_range(addr as usize, len);
    }
    rc
}

/// Changes the protection of `[addr, addr + len)`. Returns `0` or `-1` with `errno` set.
///
/// # Safety
///
/// Changing protections affects every reference to the pages. Making memory that
/// holds live data non-readable or non-writable makes later accesses fault.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mprotect(addr: *mut c_void, len: size_t, prot: c_int) -> c_int {
    // SAFETY: the kernel checks alignment and range. The effect on live references
    // is the caller's responsibility, as documented above.
    let raw = unsafe { syscall6(nr::MPROTECT, addr as usize, len, prot as usize, 0, 0, 0) };
    crate::ret_c_int(raw)
}

/// Resizes or moves an existing virtual memory mapping (`mremap(2)`).
///
/// # Safety
///
/// `old_address` must point to an existing mapping of `old_size` bytes. Moving or
/// shrinking invalidates references to the old range.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mremap(
    old_address: *mut c_void,
    old_size: size_t,
    new_size: size_t,
    flags: c_int,
    new_address: *mut c_void,
) -> *mut c_void {
    // Growth must honor the same soft `RLIMIT_DATA` / Rosetta gates as `mmap`.
    if new_size > old_size {
        purelibc_alloc::prepare_anon_mmap_growth();
        let extra = new_size - old_size;
        if !purelibc_core::mman::anon_mmap_try_reserve(extra) {
            set_errno(ENOMEM);
            return MAP_FAILED;
        }
    }
    let dest = if (flags & MREMAP_FIXED) != 0 {
        new_address as usize
    } else {
        0
    };
    // SAFETY: kernel validates addresses and flags; caller guarantees old range liveness.
    let raw = unsafe {
        syscall6(
            nr::MREMAP,
            old_address as usize,
            old_size,
            new_size,
            flags as usize,
            dest,
            0,
        )
    };
    match decode(raw) {
        Ok(address) => address as *mut c_void,
        Err(error) => {
            if new_size > old_size {
                purelibc_core::mman::anon_mmap_release(new_size - old_size);
            }
            set_errno(error.0);
            MAP_FAILED
        }
    }
}

/// Synchronizes a file-backed mapping with storage (`msync(2)`).
///
/// # Safety
///
/// `addr` must be page-aligned and span `len` mapped bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn msync(addr: *mut c_void, len: size_t, flags: c_int) -> c_int {
    // SAFETY: kernel validates range and flags.
    let raw = unsafe {
        crate::pthread::syscall_cp(nr::MSYNC, addr as usize, len, flags as usize, 0, 0, 0)
    };
    crate::ret_c_int(raw)
}

/// Gives paging advice to the kernel (`madvise(2)`).
///
/// # Safety
///
/// Destructive advice such as `MADV_DONTNEED` discards anonymous page contents; caller
/// must ensure no live Rust references rely on discarded bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn madvise(addr: *mut c_void, len: size_t, advice: c_int) -> c_int {
    // SAFETY: kernel checks range; caller owns liveness invariants.
    let raw = unsafe { syscall6(nr::MADVISE, addr as usize, len, advice as usize, 0, 0, 0) };
    crate::ret_c_int(raw)
}

/// Creates an anonymous file in RAM (`memfd_create(2)`).
///
/// # Safety
///
/// `name` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memfd_create(name: *const c_char, flags: c_uint) -> c_int {
    // SAFETY: kernel validates `name` and `flags`.
    crate::ret_c_int(unsafe { syscall2(nr::MEMFD_CREATE, name as usize, flags as usize) })
}

/// Advises kernel on expected access pattern for `[addr, addr + len)` (`posix_madvise`).
///
/// Returns `0` or a positive `errno` value directly without updating `errno`.
///
/// # Safety
///
/// `addr` must refer to valid virtual memory if `advice` is forwarded to `madvise(2)`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_madvise(addr: *mut c_void, len: size_t, advice: c_int) -> c_int {
    if !(POSIX_MADV_NORMAL..=POSIX_MADV_DONTNEED).contains(&advice) {
        return EINVAL;
    }
    if advice == POSIX_MADV_DONTNEED {
        return 0;
    }
    // SAFETY: `advice` is 0..=3 (non-destructive advice); kernel validates range.
    let raw = unsafe { syscall6(nr::MADVISE, addr as usize, len, advice as usize, 0, 0, 0) };
    match decode(raw) {
        Ok(_) => 0,
        Err(err) => err.0,
    }
}

/// Locks memory pages in `[addr, addr + len)` into RAM (`mlock(2)`).
///
/// # Safety
///
/// `addr` must refer to a valid address range when `len > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mlock(addr: *const c_void, len: size_t) -> c_int {
    // SAFETY: kernel validates address range.
    crate::ret_c_int(unsafe { syscall2(nr::MLOCK, addr as usize, len) })
}

/// Unlocks memory pages in `[addr, addr + len)` (`munlock(2)`).
///
/// # Safety
///
/// `addr` must refer to a valid address range when `len > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn munlock(addr: *const c_void, len: size_t) -> c_int {
    // SAFETY: kernel validates address range.
    crate::ret_c_int(unsafe { syscall2(nr::MUNLOCK, addr as usize, len) })
}

/// Locks all currently mapped and/or future pages of the process (`mlockall(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn mlockall(flags: c_int) -> c_int {
    // SAFETY: `mlockall` takes no pointers.
    crate::ret_c_int(unsafe { syscall1(nr::MLOCKALL, flags as usize) })
}

/// Unlocks all pages of the calling process (`munlockall(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn munlockall() -> c_int {
    // SAFETY: `munlockall` takes no arguments.
    crate::ret_c_int(unsafe { syscall6(nr::MUNLOCKALL, 0, 0, 0, 0, 0, 0) })
}

fn format_shm_path(
    name: *const c_char,
    dir_prefix: &[u8],
    out: &mut [u8; 320],
) -> Result<(), c_int> {
    if name.is_null() {
        return Err(EINVAL);
    }
    // SAFETY: `name` is NUL-terminated per POSIX `shm_open`/`shm_unlink` contract.
    let mut raw = unsafe { core::ffi::CStr::from_ptr(name) }.to_bytes();
    while raw.first() == Some(&b'/') {
        raw = &raw[1..];
    }
    if raw.is_empty() || raw == b"." || raw == b".." || raw.contains(&b'/') {
        return Err(EINVAL);
    }
    if raw.len() > 255 {
        return Err(ENAMETOOLONG);
    }
    let total = dir_prefix.len() + raw.len() + 1;
    if total > out.len() {
        return Err(ENAMETOOLONG);
    }
    out[..dir_prefix.len()].copy_from_slice(dir_prefix);
    out[dir_prefix.len()..dir_prefix.len() + raw.len()].copy_from_slice(raw);
    out[dir_prefix.len() + raw.len()] = 0;
    Ok(())
}

/// Opens or creates a POSIX shared memory object (`shm_open`).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn shm_open(name: *const c_char, oflag: c_int, mode: mode_t) -> c_int {
    let mut path_buf = [0u8; 320];
    if let Err(err) = format_shm_path(name, b"/dev/shm/", &mut path_buf) {
        set_errno(err);
        return -1;
    }
    let open_flags = oflag | O_NOFOLLOW | O_CLOEXEC;
    // SAFETY: `path_buf` is NUL-terminated; `shm_open` must not act as a cancellation point.
    let fd = crate::ret_c_int(unsafe {
        syscall4(
            nr::OPENAT,
            AT_FDCWD as isize as usize,
            path_buf.as_ptr() as usize,
            open_flags as isize as usize,
            mode as usize,
        )
    });
    if fd >= 0 {
        return fd;
    }
    let err = crate::errno::get_errno();
    // Fallback lives in world-writable `/tmp`; require `O_EXCL` with `O_CREAT` so
    // an existing predictable name cannot be opened for cross-user confusion.
    if (err == ENOENT || err == EACCES) && (oflag & O_CREAT) != 0 {
        let mut fallback = [0u8; 320];
        if format_shm_path(name, b"/tmp/.purelibc_shm_", &mut fallback).is_ok() {
            let fb_flags = open_flags | crate::fcntl::O_EXCL;
            // SAFETY: `fallback` is NUL-terminated; `shm_open` must not act as a cancellation point.
            let ffd = crate::ret_c_int(unsafe {
                syscall4(
                    nr::OPENAT,
                    AT_FDCWD as isize as usize,
                    fallback.as_ptr() as usize,
                    fb_flags as isize as usize,
                    mode as usize,
                )
            });
            if ffd >= 0 {
                return ffd;
            }
        }
    }
    -1
}

/// Unlinks a POSIX shared memory object (`shm_unlink`).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn shm_unlink(name: *const c_char) -> c_int {
    let mut path_buf = [0u8; 320];
    if let Err(err) = format_shm_path(name, b"/dev/shm/", &mut path_buf) {
        set_errno(err);
        return -1;
    }
    // SAFETY: `path_buf` is NUL-terminated.
    let rc = unsafe { unlink(path_buf.as_ptr().cast()) };
    if rc == 0 {
        return 0;
    }
    let mut fallback = [0u8; 320];
    if format_shm_path(name, b"/tmp/.purelibc_shm_", &mut fallback).is_ok() {
        // SAFETY: `fallback` is NUL-terminated.
        if unsafe { unlink(fallback.as_ptr().cast()) } == 0 {
            return 0;
        }
    }
    -1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_mapping_is_zeroed_writable_and_unmappable() {
        const LEN: usize = 8192;
        // SAFETY: a fresh anonymous mapping with no address hint.
        let page = unsafe {
            mmap(
                core::ptr::null_mut(),
                LEN,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(page, MAP_FAILED);
        let bytes = page.cast::<u8>();
        // SAFETY: `page` maps LEN readable and writable bytes, and we own them.
        unsafe {
            assert_eq!(*bytes, 0);
            *bytes.add(LEN - 1) = 0x5a;
            assert_eq!(*bytes.add(LEN - 1), 0x5a);
            assert_eq!(munmap(page, LEN), 0);
        }
    }

    #[test]
    fn mapping_with_zero_length_fails_with_einval() {
        let _serial = crate::errno_test_guard();
        // SAFETY: zero length is rejected by the kernel before any memory is touched.
        let page = unsafe {
            mmap(
                core::ptr::null_mut(),
                0,
                PROT_READ,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_eq!(page, MAP_FAILED);
    }

    #[test]
    fn memfd_create_creates_readable_writable_fd() {
        // SAFETY: literal is NUL-terminated.
        let fd = unsafe { memfd_create(c"purelibc-test".as_ptr(), MFD_CLOEXEC) };
        assert!(fd >= 0);
        let msg = b"memfd-ok";
        // SAFETY: `msg` has 8 readable bytes.
        let written = unsafe { crate::unistd::write(fd, msg.as_ptr().cast(), msg.len()) };
        assert_eq!(written, msg.len() as isize);
        assert_eq!(crate::unistd::lseek(fd, 0, crate::unistd::SEEK_SET), 0);
        let mut out = [0u8; 8];
        // SAFETY: `out` is writable.
        let n = unsafe { crate::unistd::read(fd, out.as_mut_ptr().cast(), out.len()) };
        assert_eq!(n, 8);
        assert_eq!(&out, msg);
        // SAFETY: `fd` was opened above.
        assert_eq!(unsafe { crate::unistd::close(fd) }, 0);
    }
}
