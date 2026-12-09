//! User accounting database (`<utmpx.h>`).

#[cfg(not(target_arch = "x86_64"))]
use core::ffi::c_long;
use core::ffi::{CStr, c_char, c_int, c_short, c_uint};
use core::ptr::null_mut;

use purelibc_alloc::sync::Mutex;

use crate::errno::EINVAL;
use crate::fcntl::{O_CLOEXEC, O_CREAT, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, O_RDWR, open};
use crate::types::{pid_t, timeval};
use crate::unistd::{SEEK_CUR, SEEK_SET, close, lseek, read, write};

/// Empty slot.
pub const EMPTY: c_short = 0;
/// Runlevel change.
pub const RUN_LVL: c_short = 1;
/// Boot timestamp.
pub const BOOT_TIME: c_short = 2;
/// New system time.
pub const NEW_TIME: c_short = 3;
/// Old system time.
pub const OLD_TIME: c_short = 4;
/// Process spawned by init.
pub const INIT_PROCESS: c_short = 5;
/// Login process.
pub const LOGIN_PROCESS: c_short = 6;
/// Normal user process.
pub const USER_PROCESS: c_short = 7;
/// Terminated process.
pub const DEAD_PROCESS: c_short = 8;

/// Child exit status stored inside `utmpx`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct __exit_status {
    /// Termination status.
    pub __e_termination: c_short,
    /// Exit status.
    pub __e_exit: c_short,
}

/// Record timestamp (`ut_tv`). x86_64 sets `__WORDSIZE_TIME64_COMPAT32`, so glibc
/// keeps it two 32-bit words there, letting 32- and 64-bit programs share one
/// record format.
#[cfg(target_arch = "x86_64")]
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ut_timeval {
    /// Seconds since the epoch.
    pub tv_sec: u32,
    /// Microseconds.
    pub tv_usec: i32,
}

/// Record timestamp (`ut_tv`): a `struct timeval`.
#[cfg(not(target_arch = "x86_64"))]
#[allow(non_camel_case_types)]
pub type ut_timeval = timeval;

/// Session ID type (`ut_session`): `int32_t` with `__WORDSIZE_TIME64_COMPAT32`.
#[cfg(target_arch = "x86_64")]
#[allow(non_camel_case_types)]
pub type ut_session_t = i32;

/// Session ID type (`ut_session`): `long int`.
#[cfg(not(target_arch = "x86_64"))]
#[allow(non_camel_case_types)]
pub type ut_session_t = c_long;

/// Converts a `struct timeval` to the record's 32-bit `ut_tv`, truncating as
/// glibc's assignment does.
#[cfg(target_arch = "x86_64")]
pub(crate) const fn ut_timeval_from(tv: timeval) -> ut_timeval {
    ut_timeval {
        tv_sec: tv.tv_sec as u32,
        tv_usec: tv.tv_usec as i32,
    }
}

/// Converts a `struct timeval` to the record's `ut_tv`.
#[cfg(not(target_arch = "x86_64"))]
pub(crate) const fn ut_timeval_from(tv: timeval) -> ut_timeval {
    tv
}

/// User accounting record (`struct utmpx`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct utmpx {
    /// Entry type.
    pub ut_type: c_short,
    /// Padding.
    pub __ut_pad1: c_short,
    /// Process ID.
    pub ut_pid: pid_t,
    /// Device name.
    pub ut_line: [c_char; 32],
    /// Inittab ID.
    pub ut_id: [c_char; 4],
    /// Username.
    pub ut_user: [c_char; 32],
    /// Remote hostname.
    pub ut_host: [c_char; 256],
    /// Exit status.
    pub ut_exit: __exit_status,
    /// Session ID.
    pub ut_session: ut_session_t,
    /// Time the entry was made.
    pub ut_tv: ut_timeval,
    /// IPv6 address words.
    pub ut_addr_v6: [c_uint; 4],
    /// Reserved (`__glibc_reserved`).
    pub __unused: [c_char; 20],
}

impl utmpx {
    pub(crate) const fn zeroed() -> Self {
        Self {
            ut_type: 0,
            __ut_pad1: 0,
            ut_pid: 0,
            ut_line: [0; 32],
            ut_id: [0; 4],
            ut_user: [0; 32],
            ut_host: [0; 256],
            ut_exit: __exit_status {
                __e_termination: 0,
                __e_exit: 0,
            },
            ut_session: 0,
            ut_tv: ut_timeval_from(timeval {
                tv_sec: 0,
                tv_usec: 0,
            }),
            ut_addr_v6: [0; 4],
            __unused: [0; 20],
        }
    }
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(offset_of!(utmpx, ut_session) == 336);
    #[cfg(target_arch = "x86_64")]
    {
        assert!(size_of::<utmpx>() == 384);
        assert!(align_of::<utmpx>() == 4);
        assert!(offset_of!(utmpx, ut_tv) == 340);
        assert!(offset_of!(utmpx, ut_addr_v6) == 348);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        assert!(size_of::<utmpx>() == 400);
        assert!(align_of::<utmpx>() == 8);
        assert!(offset_of!(utmpx, ut_tv) == 344);
        assert!(offset_of!(utmpx, ut_addr_v6) == 360);
    }
};

struct UtmpxState {
    fd: c_int,
    path: [u8; 256],
    path_len: usize,
    cur: utmpx,
}

static UTMPX_LOCK: Mutex<UtmpxState> = Mutex::new(UtmpxState {
    fd: -1,
    path: {
        let mut p = [0u8; 256];
        let def = b"/var/run/utmp\0";
        let mut i = 0;
        while i < def.len() {
            p[i] = def[i];
            i += 1;
        }
        p
    },
    path_len: 13,
    cur: utmpx::zeroed(),
});

/// Acquires utmpx state for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    UTMPX_LOCK.lock_raw();
}

/// Releases the lock acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold `UTMPX_LOCK` via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: caller holds `UTMPX_LOCK`.
    unsafe { UTMPX_LOCK.unlock_raw() };
}

static mut STATIC_UTMPX: utmpx = utmpx::zeroed();

fn ensure_open(st: &mut UtmpxState, writable: bool) -> bool {
    if st.fd >= 0 {
        return true;
    }
    let ptr = st.path.as_ptr().cast::<c_char>();
    let flags = if writable {
        O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
    } else {
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
    };
    // SAFETY: `st.path` is NUL-terminated.
    let fd = unsafe { open(ptr, flags, 0o644) };
    if fd < 0 {
        return false;
    }
    let mut st_buf = crate::types::stat::default();
    // SAFETY: `fd` is open; `st_buf` is writable.
    if unsafe { crate::sys::stat::fstat(fd, &raw mut st_buf) } != 0
        || (st_buf.st_mode & crate::sys::stat::S_IFMT) != crate::sys::stat::S_IFREG
    {
        // SAFETY: `fd` opened above.
        let _ = unsafe { crate::unistd::close(fd) };
        return false;
    }
    st.fd = fd;
    true
}

/// Resets the user accounting database stream to the beginning (`setutxent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setutxent() {
    let st = UTMPX_LOCK.lock();
    if st.fd >= 0 {
        let _ = lseek(st.fd, 0, SEEK_SET);
    }
}

/// Closes the user accounting database stream (`endutxent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endutxent() {
    let mut st = UTMPX_LOCK.lock();
    if st.fd >= 0 {
        // SAFETY: `st.fd` is an open descriptor.
        unsafe { close(st.fd) };
        st.fd = -1;
    }
}

fn read_next_locked(st: &mut UtmpxState) -> *mut utmpx {
    if !ensure_open(st, false) {
        return null_mut();
    }
    let rec_sz = core::mem::size_of::<utmpx>();
    let mut tmp = utmpx::zeroed();
    // SAFETY: `tmp` has size `rec_sz`.
    let n = unsafe { read(st.fd, (&mut tmp as *mut utmpx).cast(), rec_sz) };
    if n == rec_sz as isize {
        st.cur = tmp;
        // SAFETY: serialized under `UTMPX_LOCK`.
        unsafe {
            STATIC_UTMPX = tmp;
            core::ptr::addr_of_mut!(STATIC_UTMPX)
        }
    } else {
        null_mut()
    }
}

/// Reads the next entry from the user accounting database (`getutxent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getutxent() -> *mut utmpx {
    let mut st = UTMPX_LOCK.lock();
    read_next_locked(&mut st)
}

/// Searches from current position for an entry matching `id` (`getutxid(3)`).
///
/// # Safety
///
/// `id` must point to a readable `struct utmpx`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getutxid(id: *const utmpx) -> *mut utmpx {
    if id.is_null() {
        crate::errno::set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `id` is readable.
    let key = unsafe { &*id };
    let mut st = UTMPX_LOCK.lock();
    loop {
        let p = read_next_locked(&mut st);
        if p.is_null() {
            return null_mut();
        }
        let matches = match key.ut_type {
            RUN_LVL | BOOT_TIME | NEW_TIME | OLD_TIME => st.cur.ut_type == key.ut_type,
            INIT_PROCESS | LOGIN_PROCESS | USER_PROCESS | DEAD_PROCESS => {
                st.cur.ut_type == key.ut_type && st.cur.ut_id == key.ut_id
            }
            _ => false,
        };
        if matches {
            return p;
        }
    }
}

/// Searches from current position for a `LOGIN_PROCESS` or `USER_PROCESS` entry matching `line->ut_line` (`getutxline(3)`).
///
/// # Safety
///
/// `line` must point to a readable `struct utmpx`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getutxline(line: *const utmpx) -> *mut utmpx {
    if line.is_null() {
        crate::errno::set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `line` is readable.
    let key = unsafe { &*line };
    let mut st = UTMPX_LOCK.lock();
    loop {
        let p = read_next_locked(&mut st);
        if p.is_null() {
            return null_mut();
        }
        if (st.cur.ut_type == LOGIN_PROCESS || st.cur.ut_type == USER_PROCESS)
            && st.cur.ut_line == key.ut_line
        {
            return p;
        }
    }
}

/// Writes or appends a `utmpx` record to the database (`pututxline(3)`).
///
/// # Safety
///
/// `utmpx_ptr` must point to a readable `struct utmpx`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pututxline(utmpx_ptr: *const utmpx) -> *mut utmpx {
    if utmpx_ptr.is_null() {
        crate::errno::set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `utmpx_ptr` is readable.
    let entry = unsafe { *utmpx_ptr };
    let mut st = UTMPX_LOCK.lock();
    if st.fd >= 0 {
        // SAFETY: `st.fd` is open.
        unsafe { close(st.fd) };
        st.fd = -1;
    }
    if !ensure_open(&mut st, true) {
        return null_mut();
    }
    let rec_sz = core::mem::size_of::<utmpx>();
    let mut tmp = utmpx::zeroed();
    let mut found = false;
    let _ = lseek(st.fd, 0, SEEK_SET);
    loop {
        // SAFETY: `tmp` has size `rec_sz`.
        let n = unsafe { read(st.fd, (&mut tmp as *mut utmpx).cast(), rec_sz) };
        if n != rec_sz as isize {
            break;
        }
        if tmp.ut_type == entry.ut_type && tmp.ut_id == entry.ut_id {
            let _ = lseek(st.fd, -(rec_sz as i64), SEEK_CUR);
            found = true;
            break;
        }
    }
    let _ = found;
    // SAFETY: `entry` has size `rec_sz`.
    let w = unsafe { write(st.fd, (&entry as *const utmpx).cast(), rec_sz) };
    if w != rec_sz as isize {
        return null_mut();
    }
    st.cur = entry;
    // SAFETY: serialized under `UTMPX_LOCK`.
    unsafe {
        STATIC_UTMPX = entry;
        core::ptr::addr_of_mut!(STATIC_UTMPX)
    }
}

/// Appends `ut` to the wtmpx database (`updwtmpx(3)`).
///
/// # Safety
///
/// `wtmpx_file` must be null or a NUL-terminated path; `ut` must be readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn updwtmpx(wtmpx_file: *const c_char, ut: *const utmpx) {
    if ut.is_null() {
        return;
    }
    let path = if wtmpx_file.is_null() {
        c"/var/log/wtmp".as_ptr()
    } else {
        wtmpx_file
    };
    // SAFETY: path is NUL-terminated; open for append.
    let fd = unsafe {
        crate::fcntl::open(
            path,
            crate::fcntl::O_WRONLY
                | crate::fcntl::O_APPEND
                | crate::fcntl::O_CLOEXEC
                | crate::fcntl::O_NOFOLLOW
                | crate::fcntl::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return;
    }
    let mut st = crate::types::stat::default();
    // SAFETY: `fd` is open; `st` is writable.
    if unsafe { crate::sys::stat::fstat(fd, &raw mut st) } != 0
        || (st.st_mode & crate::sys::stat::S_IFMT) != crate::sys::stat::S_IFREG
    {
        // SAFETY: `fd` opened above.
        let _ = unsafe { close(fd) };
        return;
    }
    let rec_sz = core::mem::size_of::<utmpx>();
    // SAFETY: write one `utmpx` record from `ut`.
    let _ = unsafe { write(fd, ut.cast(), rec_sz) };
    // SAFETY: `fd` opened above.
    let _ = unsafe { close(fd) };
}

/// Changes the database filename used by `utmpx` routines (`utmpxname(3)`).
///
/// # Safety
///
/// `file` must be a valid NUL-terminated pathname.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn utmpxname(file: *const c_char) -> c_int {
    if file.is_null() {
        return -1;
    }
    // SAFETY: `file` is NUL-terminated.
    let bytes = unsafe { CStr::from_ptr(file) }.to_bytes();
    if bytes.is_empty() || bytes.len() >= 256 {
        return -1;
    }
    let mut st = UTMPX_LOCK.lock();
    if st.fd >= 0 {
        // SAFETY: `st.fd` is open.
        unsafe { close(st.fd) };
        st.fd = -1;
    }
    st.path[..bytes.len()].copy_from_slice(bytes);
    st.path[bytes.len()] = 0;
    st.path_len = bytes.len();
    0
}
