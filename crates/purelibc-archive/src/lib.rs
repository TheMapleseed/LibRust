//! Static C library archive entry crate for linking pure C and freestanding binaries
//! against [`purelibc`] with zero glibc or musl dependencies.

#![no_std]

pub use purelibc::*;

/// Provides the required `#![no_std]` panic handler for static C archive targets.
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    let msg = b"purelibc: unexpected panic in C runtime\n";
    // SAFETY: `msg` is a valid static byte slice.
    let _ = unsafe {
        purelibc::unistd::write(
            purelibc::unistd::STDERR_FILENO,
            msg.as_ptr().cast(),
            msg.len(),
        )
    };
    purelibc::stdlib::abort()
}
