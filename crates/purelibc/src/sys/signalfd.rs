//! Kernel signal descriptors (`<sys/signalfd.h>`).

use core::ffi::c_int;

use pure_syscall::{nr, syscall4};
pub use purelibc_core::io_events::{SFD_CLOEXEC, SFD_NONBLOCK, signalfd_siginfo};

use crate::types::sigset_t;

/// Creates or updates a signal file descriptor for signals in `mask` (`signalfd(2)`).
///
/// # Safety
///
/// `mask` must point to a readable `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn signalfd(fd: c_int, mask: *const sigset_t, flags: c_int) -> c_int {
    // SAFETY: Linux `signalfd4(2)` expects kernel `sigset_t` byte length (8).
    let raw = unsafe {
        syscall4(
            nr::SIGNALFD4,
            fd as usize,
            mask as usize,
            core::mem::size_of::<u64>(),
            flags as usize,
        )
    };
    crate::ret_c_int(raw)
}
