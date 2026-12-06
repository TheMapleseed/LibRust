//! Swap device control (`<sys/swap.h>`).

use core::ffi::{c_char, c_int};

use pure_syscall::{nr, syscall1, syscall2};

/// Prefer this swap device (`SWAP_FLAG_PREFER`).
pub const SWAP_FLAG_PREFER: c_int = 0x8000;
/// Priority field mask (`SWAP_FLAG_PRIO_MASK`).
pub const SWAP_FLAG_PRIO_MASK: c_int = 0x7fff;
/// Discard swap pages after use (`SWAP_FLAG_DISCARD`).
pub const SWAP_FLAG_DISCARD: c_int = 0x1_0000;

/// Enables swapping on `path` (`swapon(2)`).
///
/// # Safety
///
/// `path` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn swapon(path: *const c_char, swapflags: c_int) -> c_int {
    // SAFETY: kernel validates `path` and flags.
    crate::ret_c_int(unsafe { syscall2(nr::SWAPON, path as usize, swapflags as usize) })
}

/// Disables swapping on `path` (`swapoff(2)`).
///
/// # Safety
///
/// `path` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn swapoff(path: *const c_char) -> c_int {
    // SAFETY: kernel validates `path`.
    crate::ret_c_int(unsafe { syscall1(nr::SWAPOFF, path as usize) })
}
