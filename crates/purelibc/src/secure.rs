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

/// Latched `AT_SECURE` from the auxiliary vector: `0` unknown, `1` clear, `2` set.
/// Sticky for the process lifetime (kernel bit does not change after exec).
static AT_SECURE_LATCH: AtomicU8 = AtomicU8::new(0);

fn at_secure_latched() -> bool {
    match AT_SECURE_LATCH.load(Ordering::Acquire) {
        2 => true,
        1 => false,
        _ => {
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
    at_secure_latched() || getuid() != geteuid() || getgid() != getegid()
}

/// Names that must be removed from `environ` under secure execution (glibc/musl-aligned).
#[cfg(feature = "crt")]
fn env_name_is_untrusted(name: &[u8]) -> bool {
    if name.starts_with(b"LD_") || name.starts_with(b"MALLOC_") {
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
