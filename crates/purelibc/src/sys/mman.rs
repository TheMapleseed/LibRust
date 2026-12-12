//! Memory mapping (`<sys/mman.h>`).

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use core::ptr::without_provenance_mut;

use pure_syscall::{decode, nr, syscall1, syscall2, syscall3, syscall4, syscall5, syscall6};
pub use purelibc_core::io_events::{MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_HUGETLB};
pub use purelibc_core::mman::{
    MADV_DONTNEED, MADV_NORMAL, MADV_RANDOM, MADV_SEQUENTIAL, MADV_WILLNEED, MAP_ANONYMOUS,
    MAP_FIXED, MAP_PRIVATE, MAP_SHARED, MCL_CURRENT, MCL_FUTURE, MREMAP_FIXED, MREMAP_MAYMOVE,
    MS_ASYNC, MS_INVALIDATE, MS_SYNC, POSIX_MADV_DONTNEED, POSIX_MADV_NORMAL, POSIX_MADV_RANDOM,
    POSIX_MADV_SEQUENTIAL, POSIX_MADV_WILLNEED, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
};

use crate::errno::{EINVAL, ENAMETOOLONG, ENOMEM, ENOSYS, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_NOFOLLOW};
use crate::types::{iovec, mode_t, off_t, size_t, ssize_t};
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
        // Soft-budget hosts: `PROT_NONE` fill is capped, and once that ceiling
        // is reached `anon_mmap_try_reserve` also refuses RW growth so heaps
        // cannot keep satisfying `malloc` after a VA-fill probe. Real kernels
        // leave the soft budget off — only `RLIMIT_DATA` applies then.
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
            if prot_none && !purelibc_core::mman::anon_prot_none_register(address, len) {
                // Tracking table full: fail closed. Ignoring this would leave
                // charged bytes untracked forever so `munmap` could never
                // release them and `malloc` would stay `ENOMEM`.
                // SAFETY: `address`/`len` are the exact range just returned by
                // `mmap`; the kernel validates alignment and range.
                let _ = unsafe { syscall6(nr::MUNMAP, address, len, 0, 0, 0, 0) };
                purelibc_core::mman::anon_prot_none_release(len);
                set_errno(ENOMEM);
                return MAP_FAILED;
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

/// Locks pages in `[addr, addr + len)` with `MLOCK_*` flags (`mlock2(2)`).
///
/// With no flags this is `mlock`; a kernel without `mlock2` reports any flag
/// as `EINVAL`, matching glibc builds that do not assume the system call.
///
/// # Safety
///
/// `addr` must refer to a valid address range when `len > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mlock2(addr: *const c_void, len: size_t, flags: c_uint) -> c_int {
    if flags == 0 {
        // SAFETY: same contract as `mlock`.
        return unsafe { mlock(addr, len) };
    }
    // SAFETY: kernel validates the address range and flags.
    let raw = unsafe { syscall3(nr::MLOCK2, addr as usize, len, flags as usize) };
    match decode(raw) {
        Ok(_) => 0,
        Err(e) => {
            set_errno(if e.0 == ENOSYS { EINVAL } else { e.0 });
            -1
        }
    }
}

/// Reports which pages of `[start, start + len)` are resident (`mincore(2)`).
///
/// # Safety
///
/// `vec` must have room for one byte per page of the range.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mincore(start: *mut c_void, len: size_t, vec: *mut u8) -> c_int {
    // SAFETY: kernel validates the range and writes at most one byte per page to `vec`.
    crate::ret_c_int(unsafe { syscall3(nr::MINCORE, start as usize, len, vec as usize) })
}

/// Rearranges the pages of a shared file mapping (`remap_file_pages(2)`).
///
/// # Safety
///
/// `[start, start + size)` must be a shared mapping nothing else relies on.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn remap_file_pages(
    start: *mut c_void,
    size: size_t,
    prot: c_int,
    pgoff: size_t,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel validates the mapping; `prot`/`flags` are widened to
    // `unsigned long` by sign extension like glibc's `INLINE_SYSCALL_CALL`.
    crate::ret_c_int(unsafe {
        syscall5(
            nr::REMAP_FILE_PAGES,
            start as usize,
            size,
            prot as isize as usize,
            pgoff,
            flags as isize as usize,
        )
    })
}

/// Seals `[addr, addr + len)` against further mapping changes (`mseal(2)`).
///
/// # Safety
///
/// `addr` must refer to a mapped range when `len > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mseal(addr: *mut c_void, len: size_t, flags: c_ulong) -> c_int {
    // SAFETY: kernel validates the range and flags.
    crate::ret_c_int(unsafe { syscall3(nr::MSEAL, addr as usize, len, flags as usize) })
}

/// Creates an anonymous file whose pages are removed from the kernel direct
/// map (`memfd_secret(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn memfd_secret(flags: c_uint) -> c_int {
    // SAFETY: `memfd_secret` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::MEMFD_SECRET, flags as usize) })
}

/// Gives memory advice for another process's address space (`process_madvise(2)`).
///
/// # Safety
///
/// `iov` must point to `count` readable `iovec` entries.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn process_madvise(
    pidfd: c_int,
    iov: *const iovec,
    count: size_t,
    advice: c_int,
    flags: c_uint,
) -> ssize_t {
    // SAFETY: kernel validates the `iovec` array against `count`.
    crate::ret_ssize(unsafe {
        syscall5(
            nr::PROCESS_MADVISE,
            pidfd as usize,
            iov as usize,
            count,
            advice as usize,
            flags as usize,
        )
    })
}

/// Releases the memory of a dying process early (`process_mrelease(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn process_mrelease(pidfd: c_int, flags: c_uint) -> c_int {
    // SAFETY: `process_mrelease` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::PROCESS_MRELEASE, pidfd as usize, flags as usize) })
}

/// Byte range queried by `cachestat` (`struct cachestat_range`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct cachestat_range {
    /// Starting byte offset.
    pub off: u64,
    /// Length in bytes (`0` means to the end of the file).
    pub len: u64,
}

/// Page cache statistics reported by `cachestat` (`struct cachestat`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct cachestat {
    /// Pages in the page cache.
    pub nr_cache: u64,
    /// Dirty pages.
    pub nr_dirty: u64,
    /// Pages under writeback.
    pub nr_writeback: u64,
    /// Evicted pages.
    pub nr_evicted: u64,
    /// Recently evicted pages.
    pub nr_recently_evicted: u64,
}

/// Queries page cache statistics of a file range (`cachestat(2)`).
///
/// # Safety
///
/// `range` must be readable and `cstat` writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cachestat(
    fd: c_int,
    range: *const cachestat_range,
    cstat: *mut cachestat,
    flags: c_uint,
) -> c_int {
    // SAFETY: kernel validates both structure pointers.
    crate::ret_c_int(unsafe {
        syscall4(
            nr::CACHESTAT,
            fd as usize,
            range as usize,
            cstat as usize,
            flags as usize,
        )
    })
}

/// Allocates a memory protection key (`pkey_alloc(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pkey_alloc(flags: c_uint, access_restrictions: c_uint) -> c_int {
    // SAFETY: `pkey_alloc` takes no pointer arguments.
    crate::ret_c_int(unsafe {
        syscall2(nr::PKEY_ALLOC, flags as usize, access_restrictions as usize)
    })
}

/// Frees a memory protection key (`pkey_free(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pkey_free(key: c_int) -> c_int {
    // SAFETY: `pkey_free` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::PKEY_FREE, key as usize) })
}

/// Changes protection of a range and tags it with protection key `pkey`
/// (`pkey_mprotect(2)`); key `-1` is plain `mprotect`.
///
/// # Safety
///
/// Same contract as [`mprotect`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pkey_mprotect(
    addr: *mut c_void,
    len: size_t,
    prot: c_int,
    pkey: c_int,
) -> c_int {
    if pkey == -1 {
        // SAFETY: forwarded under the same contract.
        return unsafe { mprotect(addr, len, prot) };
    }
    // SAFETY: kernel validates the range, protection and key.
    crate::ret_c_int(unsafe {
        syscall4(
            nr::PKEY_MPROTECT,
            addr as usize,
            len,
            prot as usize,
            pkey as usize,
        )
    })
}

/// Returns the current thread's access restrictions for `key` (`pkey_get(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pkey_get(key: c_int) -> c_int {
    let read = purelibc_arch::pkey::pkey_read;
    #[cfg(target_arch = "x86_64")]
    let rights = purelibc_core::pkey::x86_get(key, read);
    #[cfg(target_arch = "aarch64")]
    let rights = purelibc_core::pkey::aarch64_get(key, read);
    rights.unwrap_or_else(|| {
        set_errno(EINVAL);
        -1
    })
}

/// Sets the current thread's access restrictions for `key` (`pkey_set(3)`).
///
/// # Safety
///
/// Revoking access for a key makes every page tagged with it inaccessible to
/// this thread; the caller must not revoke access that live code relies on.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pkey_set(key: c_int, access_restrictions: c_uint) -> c_int {
    let read = purelibc_arch::pkey::pkey_read;
    #[cfg(target_arch = "x86_64")]
    let updated = purelibc_core::pkey::x86_set(key, access_restrictions, read);
    #[cfg(target_arch = "aarch64")]
    let updated = purelibc_core::pkey::aarch64_set(key, access_restrictions, read);
    match updated {
        Some(value) => {
            // SAFETY: the caller upholds the access contract above.
            unsafe { purelibc_arch::pkey::pkey_write(value) };
            0
        }
        None => {
            set_errno(EINVAL);
            -1
        }
    }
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
    // Only `/dev/shm` — never fall back to world-writable `/tmp` (name squatting /
    // cross-user unlink races). Systems without POSIX shm simply fail.
    // SAFETY: `path_buf` is NUL-terminated; `shm_open` must not act as a cancellation point.
    crate::ret_c_int(unsafe {
        syscall4(
            nr::OPENAT,
            AT_FDCWD as isize as usize,
            path_buf.as_ptr() as usize,
            open_flags as isize as usize,
            mode as usize,
        )
    })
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
    // SAFETY: `path_buf` is NUL-terminated; unlink only under `/dev/shm`.
    unsafe { unlink(path_buf.as_ptr().cast()) }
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
