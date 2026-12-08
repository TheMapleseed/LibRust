//! System logging (`<syslog.h>`).

use core::ffi::{CStr, VaList, c_char, c_int, c_void};
use core::ptr::null_mut;

use purelibc_alloc::sync::Mutex;

use crate::errno::{get_errno, set_errno};
use crate::fcntl::{O_CLOEXEC, O_NOCTTY, O_WRONLY, open};
use crate::stdio::printf::vsnprintf_mode;
use crate::sys::socket::{AF_UNIX, MSG_NOSIGNAL, SOCK_CLOEXEC, SOCK_DGRAM, connect, send, socket};
use crate::sys::un::sockaddr_un;
use crate::types::{socklen_t, time_t, tm};
use crate::unistd::{close, getpid, write};

/// System is unusable.
pub const LOG_EMERG: c_int = 0;
/// Action must be taken immediately.
pub const LOG_ALERT: c_int = 1;
/// Critical conditions.
pub const LOG_CRIT: c_int = 2;
/// Error conditions.
pub const LOG_ERR: c_int = 3;
/// Warning conditions.
pub const LOG_WARNING: c_int = 4;
/// Normal, but significant, condition.
pub const LOG_NOTICE: c_int = 5;
/// Informational message.
pub const LOG_INFO: c_int = 6;
/// Debug-level message.
pub const LOG_DEBUG: c_int = 7;

/// Log the PID with each message.
pub const LOG_PID: c_int = 0x01;
/// Write to system console if error sending to syslogd.
pub const LOG_CONS: c_int = 0x02;
/// Delay open until `syslog()` is called.
pub const LOG_ODELAY: c_int = 0x04;
/// Open connection immediately.
pub const LOG_NDELAY: c_int = 0x08;
/// Do not wait for child processes.
pub const LOG_NOWAIT: c_int = 0x10;
/// Also write to `stderr`.
pub const LOG_PERROR: c_int = 0x20;

/// Default user facility.
pub const LOG_USER: c_int = 1 << 3;

const LOG_PRIMASK: c_int = 0x07;
const LOG_FACMASK: c_int = 0x03f8;

struct SyslogState {
    fd: c_int,
    ident: *const c_char,
    option: c_int,
    facility: c_int,
    mask: c_int,
}

// SAFETY: Access to `SyslogState` is serialized by `SYSLOG_STATE` mutex; `ident` pointer lifetime
// is guaranteed by POSIX `openlog(3)` contract until `closelog(3)`.
unsafe impl Send for SyslogState {}

static SYSLOG_STATE: Mutex<SyslogState> = Mutex::new(SyslogState {
    fd: -1,
    ident: core::ptr::null(),
    option: 0,
    facility: LOG_USER,
    mask: 0xff,
});

/// Acquires syslog state for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    SYSLOG_STATE.lock_raw();
}

/// Releases the lock acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold `SYSLOG_STATE` via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: caller holds `SYSLOG_STATE`.
    unsafe { SYSLOG_STATE.unlock_raw() };
}

const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

fn connect_dev_log(state: &mut SyslogState) {
    if state.fd >= 0 {
        return;
    }
    let fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if fd < 0 {
        return;
    }
    let mut addr = sockaddr_un {
        sun_family: AF_UNIX as u16,
        ..Default::default()
    };
    let path = b"/dev/log\0";
    for (i, &b) in path.iter().enumerate() {
        addr.sun_path[i] = b as c_char;
    }
    let len = (core::mem::offset_of!(sockaddr_un, sun_path) + path.len()) as socklen_t;
    // SAFETY: `addr` is initialized for `len` bytes.
    if unsafe { connect(fd, (&addr as *const sockaddr_un).cast(), len) } == 0 {
        state.fd = fd;
    } else {
        // SAFETY: `fd` was opened above.
        unsafe { close(fd) };
    }
}

/// Opens a connection to the system logger (`openlog(3)`).
///
/// # Safety
///
/// `ident`, if non-null, must point to a NUL-terminated string valid until `closelog()`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn openlog(ident: *const c_char, option: c_int, facility: c_int) {
    let mut st = SYSLOG_STATE.lock();
    st.ident = ident;
    st.option = option;
    st.facility = if facility == 0 {
        LOG_USER
    } else {
        facility & LOG_FACMASK
    };
    if option & LOG_NDELAY != 0 {
        connect_dev_log(&mut st);
    }
}

/// Closes the system logger descriptor (`closelog(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn closelog() {
    let mut st = SYSLOG_STATE.lock();
    if st.fd >= 0 {
        // SAFETY: `st.fd` is an open socket descriptor.
        unsafe { close(st.fd) };
        st.fd = -1;
    }
    st.ident = core::ptr::null();
    st.facility = LOG_USER;
}

/// Sets the priority log mask and returns the previous mask (`setlogmask(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setlogmask(mask: c_int) -> c_int {
    let mut st = SYSLOG_STATE.lock();
    let prev = st.mask;
    if mask != 0 {
        st.mask = mask;
    }
    prev
}

/// Logs a formatted message using a `va_list` (`vsyslog(3)`).
///
/// # Safety
///
/// `format` must be a valid NUL-terminated format string matching `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vsyslog(priority: c_int, format: *const c_char, ap: VaList<'_>) {
    // SAFETY: forwarded caller contract.
    unsafe { vsyslog_mode(priority, format, ap, false) }
}

/// [`vsyslog`] with glibc's `PRINTF_FORTIFY` checks on `format` when `fortify`
/// is set (`__vsyslog_chk`).
///
/// # Safety
///
/// See [`vsyslog`].
pub(crate) unsafe fn vsyslog_mode(
    priority: c_int,
    format: *const c_char,
    ap: VaList<'_>,
    fortify: bool,
) {
    if format.is_null() {
        return;
    }
    let saved_errno = get_errno();
    let pri_level = priority & LOG_PRIMASK;

    // Format timestamp *before* taking `SYSLOG_STATE` so we never nest
    // SYSLOG → ENV/TZ (fork acquires ENV before SYSLOG — ABBA otherwise).
    let mut now: time_t = 0;
    // SAFETY: `now` is stack-allocated.
    unsafe { crate::time::time(&mut now) };
    let mut tm_val = tm::default();
    // SAFETY: `now` and `tm_val` are stack-allocated.
    unsafe { crate::time::localtime_r(&now, &mut tm_val) };
    let mon = MONTHS
        .get(tm_val.tm_mon.clamp(0, 11) as usize)
        .copied()
        .unwrap_or(b"Jan");
    let mon_str = core::str::from_utf8(mon).unwrap_or("Jan");

    let mut msg_buf = [0u8; 768];
    // SAFETY: `format` is NUL-terminated and matches `ap`.
    let mlen_raw = unsafe {
        vsnprintf_mode(
            msg_buf.as_mut_ptr().cast(),
            msg_buf.len(),
            format,
            ap,
            fortify,
        )
    };
    let mlen = if mlen_raw < 0 {
        0
    } else {
        (mlen_raw as usize).min(msg_buf.len() - 1)
    };
    let msg_text = core::str::from_utf8(&msg_buf[..mlen]).unwrap_or("");

    let mut st = SYSLOG_STATE.lock();
    if (st.mask & (1 << pri_level)) == 0 {
        return;
    }
    let fac = if (priority & LOG_FACMASK) != 0 {
        priority & LOG_FACMASK
    } else {
        st.facility
    };
    let pri = fac | pri_level;

    let ident_str = if !st.ident.is_null() {
        // SAFETY: POSIX guarantees `ident` validity until `closelog`.
        unsafe { CStr::from_ptr(st.ident) }
            .to_str()
            .unwrap_or("syslog")
    } else {
        ""
    };

    let mut line = [0u8; 1024];
    let pid = getpid();
    let total = if st.option & LOG_PID != 0 && !ident_str.is_empty() {
        purelibc_core::printf::format_to_slice(
            &mut line,
            format_args!(
                "<{pri}>{mon_str} {:2} {:02}:{:02}:{:02} {ident_str}[{pid}]: {msg_text}\n",
                tm_val.tm_mday, tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec
            ),
        )
    } else if !ident_str.is_empty() {
        purelibc_core::printf::format_to_slice(
            &mut line,
            format_args!(
                "<{pri}>{mon_str} {:2} {:02}:{:02}:{:02} {ident_str}: {msg_text}\n",
                tm_val.tm_mday, tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec
            ),
        )
    } else if st.option & LOG_PID != 0 {
        purelibc_core::printf::format_to_slice(
            &mut line,
            format_args!(
                "<{pri}>{mon_str} {:2} {:02}:{:02}:{:02} [{pid}]: {msg_text}\n",
                tm_val.tm_mday, tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec
            ),
        )
    } else {
        purelibc_core::printf::format_to_slice(
            &mut line,
            format_args!(
                "<{pri}>{mon_str} {:2} {:02}:{:02}:{:02} {msg_text}\n",
                tm_val.tm_mday, tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec
            ),
        )
    };

    if st.option & LOG_PERROR != 0 && total > 0 {
        let header_end = line[..total]
            .iter()
            .position(|&b| b == b'>')
            .map_or(0, |p| p + 1);
        let payload = &line[header_end..total];
        // SAFETY: `payload` is valid readable memory.
        let _ = unsafe { write(2, payload.as_ptr().cast::<c_void>(), payload.len()) };
    }

    if st.fd < 0 {
        connect_dev_log(&mut st);
    }

    let mut sent = false;
    if st.fd >= 0 && total > 0 {
        // SAFETY: `line` is valid for `total` bytes.
        let r = unsafe { send(st.fd, line.as_ptr().cast(), total, MSG_NOSIGNAL) };
        if r >= 0 {
            sent = true;
        } else {
            // SAFETY: `st.fd` is an open socket descriptor.
            unsafe { close(st.fd) };
            st.fd = -1;
        }
    }

    if !sent && (st.option & LOG_CONS != 0) && total > 0 {
        // SAFETY: `/dev/console` literal is NUL-terminated.
        let cfd = unsafe { open(c"/dev/console".as_ptr(), O_WRONLY | O_NOCTTY | O_CLOEXEC, 0) };
        if cfd >= 0 {
            // SAFETY: `line` is valid for `total` bytes.
            let _ = unsafe { write(cfd, line.as_ptr().cast::<c_void>(), total) };
            // SAFETY: `cfd` was just opened.
            unsafe { close(cfd) };
        }
    }

    let _ = null_mut::<c_char>;
    set_errno(saved_errno);
}

/// Logs a formatted message (`syslog(3)`).
///
/// # Safety
///
/// `format` must be a valid NUL-terminated format string matching the variadic arguments.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn syslog(priority: c_int, format: *const c_char, ap: ...) {
    // SAFETY: forwarded to `vsyslog`.
    unsafe { vsyslog(priority, format, ap) };
}
