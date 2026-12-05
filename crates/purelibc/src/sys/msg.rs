//! System V message queues (`<sys/msg.h>`).

use core::ffi::{c_int, c_long, c_ulong, c_void};

use pure_syscall::{nr, syscall2, syscall3, syscall4, syscall5};

use crate::sys::ipc::ipc_perm;
use crate::types::{key_t, msglen_t, msgqnum_t, pid_t, size_t, ssize_t, time_t};

/// Truncate message if longer than `msgsz`.
pub const MSG_NOERROR: c_int = 0o10000;
/// Receive any message except of specified type.
pub const MSG_EXCEPT: c_int = 0o20000;
/// Non-destructive copy.
pub const MSG_COPY: c_int = 0o40000;

/// Message queue descriptor structure (`struct msqid_ds`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct msqid_ds {
    /// Queue ownership and permissions.
    pub msg_perm: ipc_perm,
    /// Time of last `msgsnd`.
    pub msg_stime: time_t,
    /// Time of last `msgrcv`.
    pub msg_rtime: time_t,
    /// Time of last change.
    pub msg_ctime: time_t,
    /// Current bytes on queue.
    pub __msg_cbytes: c_ulong,
    /// Current number of messages.
    pub msg_qnum: msgqnum_t,
    /// Maximum bytes allowed on queue.
    pub msg_qbytes: msglen_t,
    /// PID of last `msgsnd`.
    pub msg_lspid: pid_t,
    /// PID of last `msgrcv`.
    pub msg_lrpid: pid_t,
    /// Reserved.
    pub __unused1: c_ulong,
    /// Reserved.
    pub __unused2: c_ulong,
}

/// Gets or creates a System V message queue (`msgget(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn msgget(key: key_t, msgflg: c_int) -> c_int {
    // SAFETY: `msgget` takes scalar key and flags.
    let raw = unsafe { syscall2(nr::MSGGET, key as isize as usize, msgflg as isize as usize) };
    crate::ret_c_int(raw)
}

/// Sends a message to a System V message queue (`msgsnd(2)`).
///
/// # Safety
///
/// `msgp` must be readable for `sizeof(long) + msgsz` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn msgsnd(
    msqid: c_int,
    msgp: *const c_void,
    msgsz: size_t,
    msgflg: c_int,
) -> c_int {
    // SAFETY: kernel validates `msgp` and `msgsz`.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::MSGSND,
            msqid as isize as usize,
            msgp as usize,
            msgsz,
            msgflg as isize as usize,
            0,
            0,
        )
    };
    crate::ret_c_int(raw as usize as isize)
}

/// Receives a message from a System V message queue (`msgrcv(2)`).
///
/// # Safety
///
/// `msgp` must be writable for `sizeof(long) + msgsz` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn msgrcv(
    msqid: c_int,
    msgp: *mut c_void,
    msgsz: size_t,
    msgtyp: c_long,
    msgflg: c_int,
) -> ssize_t {
    // SAFETY: kernel validates `msgp` and `msgsz`.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::MSGRCV,
            msqid as isize as usize,
            msgp as usize,
            msgsz,
            msgtyp as isize as usize,
            msgflg as isize as usize,
            0,
        )
    };
    crate::ret_ssize(raw as usize as isize)
}

/// Performs control operations on a System V message queue (`msgctl(2)`).
///
/// # Safety
///
/// When `cmd` reads or writes `buf`, `buf` must be a valid pointer to `msqid_ds`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn msgctl(msqid: c_int, cmd: c_int, buf: *mut msqid_ds) -> c_int {
    // SAFETY: kernel validates `buf` when used by `cmd`.
    let raw = unsafe {
        syscall3(
            nr::MSGCTL,
            msqid as isize as usize,
            cmd as isize as usize,
            buf as usize,
        )
    };
    let _ = (syscall4, syscall5);
    crate::ret_c_int(raw)
}

const _: () = {
    assert!(core::mem::size_of::<msqid_ds>() == 120);
};
