//! Optional `MALLOC_TRACE` allocation log (glibc `mtrace` format).
//!
//! Format lines (see glibc `malloc/mtrace-impl.c`):
//! - `= Start` / `= End`
//! - `+ <ptr> <hex_size>`
//! - `- <ptr>`
//! - `! <ptr> <hex_size>` (realloc in place)
//! - `< <old>` / `> <new> <hex_size>` (realloc move)
//!
//! Logging uses only stack buffers and raw `write(2)` so it never re-enters the
//! heap while the allocator lock is held.

use core::ffi::{c_char, c_int};
use core::sync::atomic::{AtomicI32, Ordering};

use pure_syscall::{nr, syscall1, syscall3, syscall4};
use purelibc_core::fcntl::{AT_FDCWD, O_CLOEXEC, O_CREAT, O_NOFOLLOW, O_TRUNC, O_WRONLY};

static TRACE_FD: AtomicI32 = AtomicI32::new(-1);

fn write_all(fd: c_int, bytes: &[u8]) {
    let mut off = 0usize;
    while off < bytes.len() {
        // SAFETY: `bytes[off..]` is a readable stack/static buffer.
        let n = unsafe {
            syscall3(
                nr::WRITE,
                fd as usize,
                bytes.as_ptr().add(off) as usize,
                bytes.len() - off,
            )
        };
        if n <= 0 {
            return;
        }
        off += n as usize;
    }
}

/// Formats `0x…` hex into `out`; returns bytes written (glibc `%p` / `%#lx`).
fn hex_usize(mut v: usize, out: &mut [u8]) -> usize {
    out[0] = b'0';
    out[1] = b'x';
    if v == 0 {
        out[2] = b'0';
        return 3;
    }
    let mut tmp = [0u8; 16];
    let mut n = 0usize;
    while v != 0 {
        let d = (v & 0xf) as u8;
        tmp[n] = if d < 10 { b'0' + d } else { b'a' + (d - 10) };
        n += 1;
        v >>= 4;
    }
    for i in 0..n {
        out[2 + i] = tmp[n - 1 - i];
    }
    2 + n
}

/// Opens `path` for a fresh mtrace log and writes `= Start`.
///
/// # Safety
///
/// `path` must be a NUL-terminated filesystem path.
pub unsafe fn start(path: *const c_char) -> bool {
    stop();
    // SAFETY: caller provides a NUL-terminated path; `openat(AT_FDCWD, …)`.
    // `O_NOFOLLOW` refuses symlink clobber of an existing path component;
    // `O_CLOEXEC` keeps the trace fd out of accidental exec inheritance.
    let fd = unsafe {
        syscall4(
            nr::OPENAT,
            AT_FDCWD as isize as usize,
            path as usize,
            (O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC) as usize,
            // Owner-only: trace lines include raw heap pointers.
            0o600,
        )
    };
    if fd < 0 {
        return false;
    }
    let fd = fd as c_int;
    write_all(fd, b"= Start\n");
    TRACE_FD.store(fd, Ordering::Release);
    true
}

/// Writes `= End` and closes the trace file.
pub fn stop() {
    let fd = TRACE_FD.swap(-1, Ordering::AcqRel);
    if fd >= 0 {
        write_all(fd, b"= End\n");
        // SAFETY: `fd` was opened by [`start`].
        let _ = unsafe { syscall1(nr::CLOSE, fd as usize) };
    }
}

#[inline]
fn active_fd() -> Option<c_int> {
    let fd = TRACE_FD.load(Ordering::Acquire);
    if fd >= 0 { Some(fd) } else { None }
}

/// Records a successful allocation (`+`).
pub fn on_alloc(ptr: *mut core::ffi::c_void, size: usize) {
    let Some(fd) = active_fd() else {
        return;
    };
    if ptr.is_null() {
        return;
    }
    let mut buf = [0u8; 64];
    let mut i = 0usize;
    buf[i] = b'+';
    i += 1;
    buf[i] = b' ';
    i += 1;
    i += hex_usize(ptr as usize, &mut buf[i..]);
    buf[i] = b' ';
    i += 1;
    i += hex_usize(size, &mut buf[i..]);
    buf[i] = b'\n';
    i += 1;
    write_all(fd, &buf[..i]);
}

/// Records a free (`-`).
pub fn on_free(ptr: *mut core::ffi::c_void) {
    let Some(fd) = active_fd() else {
        return;
    };
    if ptr.is_null() {
        return;
    }
    let mut buf = [0u8; 48];
    let mut i = 0usize;
    buf[i] = b'-';
    i += 1;
    buf[i] = b' ';
    i += 1;
    i += hex_usize(ptr as usize, &mut buf[i..]);
    buf[i] = b'\n';
    i += 1;
    write_all(fd, &buf[..i]);
}

/// Records a realloc that moved (`<` old, `>` new).
pub fn on_realloc_move(old: *mut core::ffi::c_void, new: *mut core::ffi::c_void, size: usize) {
    let Some(fd) = active_fd() else {
        return;
    };
    if !old.is_null() {
        let mut buf = [0u8; 48];
        let mut i = 0usize;
        buf[i] = b'<';
        i += 1;
        buf[i] = b' ';
        i += 1;
        i += hex_usize(old as usize, &mut buf[i..]);
        buf[i] = b'\n';
        i += 1;
        write_all(fd, &buf[..i]);
    }
    if !new.is_null() {
        let mut buf = [0u8; 64];
        let mut i = 0usize;
        buf[i] = b'>';
        i += 1;
        buf[i] = b' ';
        i += 1;
        i += hex_usize(new as usize, &mut buf[i..]);
        buf[i] = b' ';
        i += 1;
        i += hex_usize(size, &mut buf[i..]);
        buf[i] = b'\n';
        i += 1;
        write_all(fd, &buf[..i]);
    }
}

/// Records an in-place realloc (`!`).
pub fn on_realloc_inplace(ptr: *mut core::ffi::c_void, size: usize) {
    let Some(fd) = active_fd() else {
        return;
    };
    if ptr.is_null() {
        return;
    }
    let mut buf = [0u8; 64];
    let mut i = 0usize;
    buf[i] = b'!';
    i += 1;
    buf[i] = b' ';
    i += 1;
    i += hex_usize(ptr as usize, &mut buf[i..]);
    buf[i] = b' ';
    i += 1;
    i += hex_usize(size, &mut buf[i..]);
    buf[i] = b'\n';
    i += 1;
    write_all(fd, &buf[..i]);
}
