//! Raw Linux system-call interface.
//!
//! `pure-syscall` enters the kernel directly with the `syscall` instruction on
//! x86_64 and `svc #0` on aarch64. It is `#![no_std]` and has no dependency on
//! any C library or on the `libc` crate.
//!
//! The kernel reports failure by returning a value in `-4095..=-1`, which is the
//! negated error number. [`decode`] turns such raw values into a [`Result`].

#![no_std]

#[cfg(test)]
extern crate std;

#[cfg(not(target_os = "linux"))]
compile_error!(
    "pure-syscall supports Linux only: other kernels do not publish a stable system-call ABI"
);

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
compile_error!("pure-syscall: unsupported CPU architecture (supported: x86_64, aarch64)");

mod arch;

pub use arch::{nr, syscall6};

/// Largest magnitude of an error value returned by the kernel (`MAX_ERRNO`).
pub const MAX_ERRNO: usize = 4095;

/// A Linux error number, such as `2` for `ENOENT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct Errno(pub i32);

/// Interprets a raw system-call return value.
///
/// Values in `-4095..=-1` become `Err(Errno(-raw))`. Every other value is `Ok`.
#[inline]
pub fn decode(raw: isize) -> Result<usize, Errno> {
    let magnitude = raw.unsigned_abs();
    if raw < 0 && magnitude <= MAX_ERRNO {
        // `magnitude` is at most 4095, so the conversion cannot truncate.
        Err(Errno(magnitude as i32))
    } else {
        Ok(raw as usize)
    }
}

/// Performs a system call with no arguments.
///
/// # Safety
///
/// See [`syscall6`].
#[inline(always)]
pub unsafe fn syscall0(number: usize) -> isize {
    // SAFETY: forwarded to `syscall6`; the caller upholds its contract.
    unsafe { syscall6(number, 0, 0, 0, 0, 0, 0) }
}

/// Performs a system call with one argument.
///
/// # Safety
///
/// See [`syscall6`].
#[inline(always)]
pub unsafe fn syscall1(number: usize, a1: usize) -> isize {
    // SAFETY: forwarded to `syscall6`; the caller upholds its contract.
    unsafe { syscall6(number, a1, 0, 0, 0, 0, 0) }
}

/// Performs a system call with two arguments.
///
/// # Safety
///
/// See [`syscall6`].
#[inline(always)]
pub unsafe fn syscall2(number: usize, a1: usize, a2: usize) -> isize {
    // SAFETY: forwarded to `syscall6`; the caller upholds its contract.
    unsafe { syscall6(number, a1, a2, 0, 0, 0, 0) }
}

/// Performs a system call with three arguments.
///
/// # Safety
///
/// See [`syscall6`].
#[inline(always)]
pub unsafe fn syscall3(number: usize, a1: usize, a2: usize, a3: usize) -> isize {
    // SAFETY: forwarded to `syscall6`; the caller upholds its contract.
    unsafe { syscall6(number, a1, a2, a3, 0, 0, 0) }
}

/// Performs a system call with four arguments.
///
/// # Safety
///
/// See [`syscall6`].
#[inline(always)]
pub unsafe fn syscall4(number: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    // SAFETY: forwarded to `syscall6`; the caller upholds its contract.
    unsafe { syscall6(number, a1, a2, a3, a4, 0, 0) }
}

/// Performs a system call with five arguments.
///
/// # Safety
///
/// See [`syscall6`].
#[inline(always)]
pub unsafe fn syscall5(
    number: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> isize {
    // SAFETY: forwarded to `syscall6`; the caller upholds its contract.
    unsafe { syscall6(number, a1, a2, a3, a4, a5, 0) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_maps_kernel_error_range_to_errno() {
        assert_eq!(decode(-2), Err(Errno(2)));
        assert_eq!(decode(-4095), Err(Errno(4095)));
    }

    #[test]
    fn decode_passes_success_and_out_of_range_values_through() {
        assert_eq!(decode(0), Ok(0));
        assert_eq!(decode(42), Ok(42));
        // Just outside the error window: a valid address-like value, not an error.
        assert_eq!(decode(-4096), Ok(-4096_isize as usize));
    }

    #[test]
    fn getpid_matches_the_host_process_id() {
        // SAFETY: getpid takes no pointer arguments.
        let pid = unsafe { syscall0(nr::GETPID) };
        let pid = decode(pid).expect("getpid cannot fail");
        assert_eq!(pid as u32, std::process::id());
    }

    #[test]
    fn invalid_syscall_number_reports_enosys() {
        // SAFETY: an unknown number is rejected by the kernel before any argument is used.
        let raw = unsafe { syscall0(usize::MAX - 1) };
        assert_eq!(decode(raw), Err(Errno(38)));
    }
}
