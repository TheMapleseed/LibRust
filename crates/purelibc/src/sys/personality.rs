//! Process execution domain (`<sys/personality.h>`).

use core::ffi::{c_int, c_ulong};

use pure_syscall::{nr, syscall1};

/// Sets the process execution domain and returns the previous persona
/// (`personality(2)`); `0xffffffff` only queries it.
///
/// The system call cannot fail on 64-bit kernels, so, as in glibc, a value
/// in the error range is returned as is (negated errno) and `errno` is left
/// untouched.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn personality(persona: c_ulong) -> c_int {
    // SAFETY: `personality` takes no pointer arguments.
    let raw = unsafe { syscall1(nr::PERSONALITY, persona as usize) };
    raw as c_int
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_does_not_change_persona() {
        let current = personality(0xffff_ffff);
        assert!(current >= 0);
        assert_eq!(personality(0xffff_ffff), current);
    }
}
