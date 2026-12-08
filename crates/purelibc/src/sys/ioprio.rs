//! I/O scheduling class and priority (`<sys/ioprio.h>`).

use core::ffi::c_int;

use pure_syscall::{nr, syscall2, syscall3};

/// Returns the I/O priority of the target selected by `which`/`who` (`ioprio_get(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ioprio_get(which: c_int, who: c_int) -> c_int {
    // SAFETY: `ioprio_get` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::IOPRIO_GET, which as usize, who as usize) })
}

/// Sets the I/O priority of the target selected by `which`/`who` (`ioprio_set(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ioprio_set(which: c_int, who: c_int, ioprio: c_int) -> c_int {
    // SAFETY: `ioprio_set` takes no pointer arguments.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::IOPRIO_SET,
            which as usize,
            who as usize,
            ioprio as usize,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_priority_round_trips() {
        const IOPRIO_WHO_PROCESS: c_int = 1;
        let prio = ioprio_get(IOPRIO_WHO_PROCESS, 0);
        assert!(prio >= 0);
        assert_eq!(ioprio_set(IOPRIO_WHO_PROCESS, 0, prio), 0);
    }
}
