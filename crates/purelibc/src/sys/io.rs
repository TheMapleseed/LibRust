//! Port I/O permissions (`<sys/io.h>`, `x86_64` only).

use core::ffi::{c_int, c_ulong};

use pure_syscall::{nr, syscall1, syscall3};

/// Sets the I/O port permission bits for `num` ports from `from` (`ioperm(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ioperm(from: c_ulong, num: c_ulong, turn_on: c_int) -> c_int {
    // SAFETY: `ioperm` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall3(nr::IOPERM, from as usize, num as usize, turn_on as usize) })
}

/// Changes the I/O privilege level of the calling thread (`iopl(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iopl(level: c_int) -> c_int {
    // SAFETY: `iopl` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::IOPL, level as usize) })
}
