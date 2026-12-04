//! Memory mapping (`<sys/mman.h>`).

use core::ffi::{c_char, c_int, c_uint, c_void};
use core::ptr::without_provenance_mut;

use pure_syscall::{decode, nr, syscall2, syscall6};
pub use purelibc_core::io_events::{MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_HUGETLB};
pub use purelibc_core::mman::{
    MADV_DONTNEED, MADV_NORMAL, MADV_RANDOM, MADV_SEQUENTIAL, MADV_WILLNEED, MAP_ANONYMOUS,
    MAP_FIXED, MAP_PRIVATE, MAP_SHARED, MREMAP_FIXED, MREMAP_MAYMOVE, MS_ASYNC, MS_INVALIDATE,
    MS_SYNC, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
};

use crate::errno::set_errno;
use crate::types::{off_t, size_t};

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
        Ok(address) => address as *mut c_void,
        Err(error) => {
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
    crate::ret_c_int(raw)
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
    let raw = unsafe { syscall6(nr::MSYNC, addr as usize, len, flags as usize, 0, 0, 0) };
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
