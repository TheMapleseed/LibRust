//! Architecture selection for the system-call entry sequence.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::{nr, syscall6};
#[cfg(target_arch = "x86_64")]
pub use x86_64::{nr, syscall6};
