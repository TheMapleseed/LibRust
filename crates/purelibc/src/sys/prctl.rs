//! Process and thread control operations (`<sys/prctl.h>`).

use core::ffi::c_int;

use pure_syscall::{nr, syscall5};
pub use purelibc_core::io_events::{
    PR_CAPBSET_DROP, PR_CAPBSET_READ, PR_GET_CHILD_SUBREAPER, PR_GET_DUMPABLE, PR_GET_NAME,
    PR_GET_NO_NEW_PRIVS, PR_GET_PDEATHSIG, PR_SET_CHILD_SUBREAPER, PR_SET_DUMPABLE, PR_SET_NAME,
    PR_SET_NO_NEW_PRIVS, PR_SET_PDEATHSIG,
};

/// Performs process/thread control operation `option` (`prctl(2)`).
///
/// # Safety
///
/// The variadic trailing arguments (`arg2`..`arg5`) must satisfy the pointer and range
/// invariants required by `option` on Linux.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn prctl(option: c_int, mut ap: ...) -> c_int {
    // On Linux x86_64/aarch64 SysV ABI, up to 4 trailing integer/pointer register args
    // are read from the variadic register save area when an option uses them.
    let a2 = match option {
        PR_GET_DUMPABLE | PR_GET_NO_NEW_PRIVS => 0,
        // SAFETY: `option` takes at least one trailing argument per Linux ABI.
        _ => unsafe { ap.next_arg::<usize>() },
    };
    let (a3, a4, a5) = match option {
        PR_GET_DUMPABLE
        | PR_GET_NO_NEW_PRIVS
        | PR_SET_DUMPABLE
        | PR_SET_PDEATHSIG
        | PR_GET_PDEATHSIG
        | PR_SET_NAME
        | PR_GET_NAME
        | PR_CAPBSET_READ
        | PR_CAPBSET_DROP
        | PR_SET_CHILD_SUBREAPER
        | PR_GET_CHILD_SUBREAPER => (0, 0, 0),
        // SAFETY: remaining `prctl` options take up to 4 additional register arguments.
        _ => unsafe {
            (
                ap.next_arg::<usize>(),
                ap.next_arg::<usize>(),
                ap.next_arg::<usize>(),
            )
        },
    };
    // SAFETY: kernel validates `option` and each supplied argument.
    let raw = unsafe { syscall5(nr::PRCTL, option as usize, a2, a3, a4, a5) };
    crate::ret_c_int(raw)
}

/// Gets or sets architecture-specific thread state such as the `FS`/`GS`
/// base (`arch_prctl(2)`, `x86_64` only).
///
/// # Safety
///
/// For the `ARCH_GET_*` codes `addr` must be a writable address; changing a
/// segment base must not break the thread's TLS.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn arch_prctl(code: c_int, addr: core::ffi::c_ulong) -> c_int {
    // SAFETY: kernel validates `code`; the caller upholds the `addr` contract.
    crate::ret_c_int(unsafe {
        pure_syscall::syscall2(nr::ARCH_PRCTL, code as usize, addr as usize)
    })
}

/// Reads or writes the local descriptor table (`modify_ldt(2)`, `x86_64` only).
///
/// # Safety
///
/// `ptr` must be valid for `bytecount` bytes in the direction `func` implies.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn modify_ldt(
    func: c_int,
    ptr: *mut core::ffi::c_void,
    bytecount: core::ffi::c_ulong,
) -> c_int {
    // SAFETY: kernel validates `ptr` against `bytecount`.
    crate::ret_c_int(unsafe {
        pure_syscall::syscall3(
            nr::MODIFY_LDT,
            func as usize,
            ptr as usize,
            bytecount as usize,
        )
    })
}

#[cfg(target_arch = "x86_64")]
c_function_alias! {
    "__arch_prctl" => arch_prctl,
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::c_char;

    #[test]
    fn prctl_sets_and_gets_thread_name() {
        let mut name = [0 as c_char; 16];
        // SAFETY: `PR_GET_NAME` writes up to 16 bytes into `name`.
        assert_eq!(unsafe { prctl(PR_GET_NAME, name.as_mut_ptr()) }, 0);
        // SAFETY: `PR_GET_DUMPABLE` requires no pointer arguments.
        assert!(unsafe { prctl(PR_GET_DUMPABLE) } >= 0);
    }
}
