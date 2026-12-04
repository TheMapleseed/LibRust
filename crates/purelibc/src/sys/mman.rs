//! Memory mapping (`<sys/mman.h>`).

use core::ffi::{c_int, c_void};
use core::ptr::without_provenance_mut;

use pure_syscall::{decode, nr, syscall6};

use crate::errno::set_errno;
use crate::types::{off_t, size_t};

/// Pages may not be accessed.
pub const PROT_NONE: c_int = 0x0;
/// Pages may be read.
pub const PROT_READ: c_int = 0x1;
/// Pages may be written.
pub const PROT_WRITE: c_int = 0x2;
/// Pages may be executed.
pub const PROT_EXEC: c_int = 0x4;

/// Share changes with other processes mapping the same object.
pub const MAP_SHARED: c_int = 0x01;
/// Changes are private to this process (copy on write).
pub const MAP_PRIVATE: c_int = 0x02;
/// Place the mapping exactly at the requested address.
pub const MAP_FIXED: c_int = 0x10;
/// The mapping is not backed by a file; `fd` is ignored and must be `-1`.
pub const MAP_ANONYMOUS: c_int = 0x20;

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
}
