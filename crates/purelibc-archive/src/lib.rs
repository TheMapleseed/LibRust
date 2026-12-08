//! Static C library archive entry crate for linking pure C and freestanding binaries
//! against [`purelibc`] with zero glibc or musl dependencies.

#![no_std]

pub use purelibc::*;

/// Provides the required `#![no_std]` panic handler for static C archive targets.
#[cfg(not(test))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    write_stderr(b"purelibc: unexpected panic in C runtime");
    if let Some(loc) = info.location() {
        write_stderr(b" at ");
        write_stderr(loc.file().as_bytes());
        write_stderr(b":");
        let mut digits = [0u8; 10];
        let mut n = loc.line();
        let mut i = digits.len();
        loop {
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        write_stderr(&digits[i..]);
    }
    write_stderr(b"\n");
    purelibc::stdlib::abort()
}

/// Writes `msg` to standard error, ignoring failures (we are already aborting).
#[cfg(not(test))]
fn write_stderr(msg: &[u8]) {
    // SAFETY: `msg` is a valid readable byte slice for its own length.
    let _ = unsafe {
        purelibc::unistd::write(
            purelibc::unistd::STDERR_FILENO,
            msg.as_ptr().cast(),
            msg.len(),
        )
    };
}
