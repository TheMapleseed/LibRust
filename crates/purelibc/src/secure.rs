//! Secure-execution helpers (`AT_SECURE` / setuid-aware policy).
//!
//! Mirrors the glibc/musl policy of treating elevated or kernel-flagged
//! processes as untrustworthy with respect to attacker-controlled environment
//! and loader search paths.

#[cfg(feature = "crt")]
use core::ffi::CStr;
use core::ffi::{c_char, c_int};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicU8, Ordering};

use crate::sys::auxv::{AT_SECURE, getauxval};
#[cfg(feature = "crt")]
use crate::unistd::environ;
use crate::unistd::{getegid, geteuid, getgid, getuid};

c_data_object! {
    /// glibc `AT_SECURE` latch exported for in-tree tests (`__libc_enable_secure`).
    ///
    /// Updated from [`sync_libc_enable_secure`] during CRT startup; readers that
    /// only inspect the symbol (without going through [`is_secure_execution`])
    /// still see the kernel auxv bit once CRT has run.
    #[allow(non_upper_case_globals)]
    pub static mut __libc_enable_secure: c_int = zeroed(0);
    strong = "__libc_enable_secure";
    weak = [];
}

/// Publish `secure` into the exported [`__libc_enable_secure`] data object.
fn publish_libc_enable_secure(secure: bool) {
    // SAFETY: writers are CRT startup or the latch path; readers treat the
    // value as a process-wide sticky bit matching glibc.
    unsafe {
        __libc_enable_secure = c_int::from(secure);
    }
}

/// Publish the current secure-execution bit into [`__libc_enable_secure`].
#[cfg(feature = "crt")]
pub(crate) fn sync_libc_enable_secure() {
    publish_libc_enable_secure(is_secure_execution());
}

/// Latched `AT_SECURE` from the auxiliary vector: `0` unknown, `1` clear, `2` set.
/// Sticky for the process lifetime (kernel bit does not change after exec).
static AT_SECURE_LATCH: AtomicU8 = AtomicU8::new(0);

fn at_secure_latched() -> bool {
    match AT_SECURE_LATCH.load(Ordering::Acquire) {
        2 => true,
        1 => false,
        _ => {
            // `getauxval` returns 0 while the CRT has not installed the vector.
            // CRT builds: fail closed in that window (and do not latch) so
            // file-capability / LSM `AT_SECURE` with matching ruid/euid is not
            // treated as ordinary before the vector is readable.
            // Non-CRT builds (unit tests / embeds without our `_start`) never
            // install auxv — treating that as permanently secure would refuse
            // `popen` and other policy gates for the process lifetime.
            if !crate::sys::auxv::is_installed() {
                return cfg!(feature = "crt");
            }
            let set = getauxval(AT_SECURE) != 0;
            AT_SECURE_LATCH.store(if set { 2 } else { 1 }, Ordering::Release);
            set
        }
    }
}

/// Returns `true` when the process must ignore attacker-influenced environment /
/// search paths.
///
/// `AT_SECURE` is latched at first probe (sticky). Real/effective uid/gid
/// mismatch is re-checked live so `issetugid` tracks `seteuid`/`setegid`
/// transitions (BSD-aligned), while a process that started under `AT_SECURE`
/// remains secure forever.
#[must_use]
pub(crate) fn is_secure_execution() -> bool {
    let secure = at_secure_latched() || getuid() != geteuid() || getgid() != getegid();
    publish_libc_enable_secure(secure);
    secure
}

/// Names that must be removed from `environ` under secure execution (glibc/musl-aligned).
///
/// All `PURELIBC_*` names are untrusted: harness hooks must never survive
/// `AT_SECURE` / setuid scrubbing (see `docs/security-policy.kdl`).
#[cfg(feature = "crt")]
fn env_name_is_untrusted(name: &[u8]) -> bool {
    if name.starts_with(b"LD_") || name.starts_with(b"MALLOC_") || name.starts_with(b"PURELIBC_") {
        return true;
    }
    matches!(
        name,
        b"GCONV_PATH"
            | b"GETCONF_DIR"
            | b"HOSTALIASES"
            | b"LOCALDOMAIN"
            | b"LOCPATH"
            | b"MALLOC_TRACE"
            | b"NIS_PATH"
            | b"NLSPATH"
            | b"RESOLV_HOST_CONF"
            | b"RES_OPTIONS"
            | b"TMPDIR"
            | b"TZDIR"
            | b"DATEMSK"
            | b"IFS"
            | b"ENV"
            | b"BASH_ENV"
            | b"CDPATH"
            | b"ORIGIN"
            | b"TESSDATA_PREFIX"
            | b"ARGP_HELP_FMT"
    )
}

/// Compacts `environ` in place, dropping untrusted names when secure.
///
/// # Safety
///
/// `environ` must be a writable NULL-terminated array of NUL-terminated strings
/// (as installed by the CRT from the kernel stack).
#[cfg(feature = "crt")]
pub(crate) unsafe fn scrub_environ_if_secure() {
    if !is_secure_execution() {
        return;
    }
    // SAFETY: caller guarantees `environ` layout; may be null before CRT init.
    let env = unsafe { environ };
    if env.is_null() {
        return;
    }
    let mut write = 0usize;
    let mut read = 0usize;
    loop {
        // SAFETY: `environ` is NULL-terminated; indices stay within the live prefix.
        let entry = unsafe { *env.add(read) };
        if entry.is_null() {
            // SAFETY: terminating the compacted prefix of the same array.
            unsafe { *env.add(write) = null_mut() };
            break;
        }
        // SAFETY: each entry is a NUL-terminated C string from the kernel/`putenv`.
        let bytes = unsafe { CStr::from_ptr(entry) }.to_bytes();
        let name_end = bytes.iter().position(|&b| b == b'=').unwrap_or(bytes.len());
        let name = &bytes[..name_end];
        if !env_name_is_untrusted(name) {
            if write != read {
                // SAFETY: both indices address live slots of the same `environ` array.
                unsafe { *env.add(write) = entry };
            }
            write += 1;
        }
        read += 1;
    }
}

/// Reopens a closed standard descriptor of a secure-execution process on
/// `/dev/full` (stdin) or `/dev/null`, so a file the program opens later can
/// never become its stdin, stdout or stderr (glibc
/// `__libc_check_standard_fds`).
///
/// Modes intentionally match current glibc `csu/check_fds.c`: stdin is opened
/// write-only on `/dev/full`, and stdout/stderr read-only on `/dev/null`, so
/// the common read/write operations fail rather than silently succeeding on a
/// substituted descriptor. If the device is not exactly the expected one the
/// process stops: no diagnostic can be written safely at this point.
#[cfg(feature = "crt")]
pub(crate) fn check_standard_fds() {
    use purelibc_core::fcntl::{O_NOFOLLOW, O_RDONLY, O_WRONLY};
    check_one_fd(0, O_WRONLY | O_NOFOLLOW);
    check_one_fd(1, O_RDONLY | O_NOFOLLOW);
    check_one_fd(2, O_RDONLY | O_NOFOLLOW);
}

#[cfg(feature = "crt")]
fn check_one_fd(fd: c_int, mode: c_int) {
    use crate::sys::stat::{S_IFCHR, S_IFMT};
    use pure_syscall::{decode, nr, syscall2, syscall3, syscall4};
    use purelibc_core::fcntl::{AT_FDCWD, F_GETFD, O_ACCMODE, O_WRONLY};

    /// `makedev(1, 7)` and `makedev(1, 3)`.
    const DEV_FULL: u64 = 0x107;
    const DEV_NULL: u64 = 0x103;

    // SAFETY: `F_GETFD` takes no pointer argument.
    let probe = unsafe { syscall3(nr::FCNTL, fd as usize, F_GETFD as usize, 0) };
    if decode(probe).err().map(|e| e.0) != Some(crate::errno::EBADF) {
        return;
    }
    let (name, rdev) = if mode & O_ACCMODE == O_WRONLY {
        (c"/dev/full", DEV_FULL)
    } else {
        (c"/dev/null", DEV_NULL)
    };
    // SAFETY: `name` is a NUL-terminated path literal.
    let opened = unsafe {
        syscall4(
            nr::OPENAT,
            AT_FDCWD as isize as usize,
            name.as_ptr() as usize,
            mode as usize,
            0,
        )
    };
    let mut st = crate::types::stat::default();
    // SAFETY: `st` is a writable `struct stat`.
    let stat_rc = unsafe { syscall2(nr::FSTAT, fd as usize, (&raw mut st) as usize) };
    let is_device = opened == fd as isize
        && stat_rc == 0
        && st.st_mode & S_IFMT == S_IFCHR
        && st.st_rdev == rdev;
    if !is_device {
        loop {
            crate::stdlib::abort_instruction();
        }
    }
}

/// `issetugid(3)`: non-zero when the process should not trust the environment.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn issetugid() -> c_int {
    c_int::from(is_secure_execution())
}

/// `secure_getenv(3)`: like `getenv`, but returns null under secure execution.
///
/// # Safety
///
/// `name` must be null or a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn secure_getenv(name: *const c_char) -> *mut c_char {
    if is_secure_execution() {
        return null_mut();
    }
    // SAFETY: same contract as `getenv`.
    unsafe { crate::stdlib::getenv(name) }
}

c_function_alias! {
    "__secure_getenv" => secure_getenv,
}

#[cfg(all(test, feature = "crt"))]
mod trust_tests {
    use super::env_name_is_untrusted;

    #[test]
    fn purelibc_env_names_are_untrusted() {
        assert!(env_name_is_untrusted(b"PURELIBC_SELF_EXE"));
        assert!(env_name_is_untrusted(b"PURELIBC_ANYTHING"));
        assert!(!env_name_is_untrusted(b"PATH"));
        assert!(!env_name_is_untrusted(b"HOME"));
    }
}
