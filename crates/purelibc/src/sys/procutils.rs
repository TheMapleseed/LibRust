//! Line-oriented `/proc`/`sysfs` readers (glibc `procutils`).

use core::ffi::{c_char, c_int, c_void};

use pure_syscall::{decode, nr, syscall1, syscall3};
use purelibc_core::procutils::{ReadResult, read_lines};

use crate::errno::{EINTR, get_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_RDONLY};
use crate::ffi::cstr;
use crate::types::size_t;

/// Closure result codes matching glibc `enum procutils_read_result_t`.
pub const PROCUTILS_READ_STOP: c_int = 0;
/// End of file without an early stop.
pub const PROCUTILS_READ_EOF: c_int = 1;
/// Open or read failure (`errno` set).
pub const PROCUTILS_READ_ERROR: c_int = 2;

/// Opens `filename` and feeds each line (NUL-terminated, without `'\n'`) to
/// `closure` via the caller-provided scratch `buffer`.
///
/// # Safety
///
/// `filename` must be a NUL-terminated path; `buffer` must be writable for
/// `buffer_size` bytes; `closure` must be safe to call with a NUL-terminated
/// line pointer derived from `buffer`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_procutils_read_file(
    filename: *const c_char,
    buffer: *mut c_char,
    buffer_size: size_t,
    closure: Option<unsafe extern "C" fn(*const c_char, *mut c_void) -> bool>,
    arg: *mut c_void,
) -> c_int {
    let Some(closure) = closure else {
        return PROCUTILS_READ_ERROR;
    };
    if filename.is_null() || buffer.is_null() || buffer_size < 2 {
        return PROCUTILS_READ_ERROR;
    }
    // SAFETY: caller owns a readable NUL-terminated path.
    let Some(_path) = (unsafe { cstr(filename) }) else {
        return PROCUTILS_READ_ERROR;
    };
    let open = loop {
        // SAFETY: `filename` is a valid path pointer.
        let raw = unsafe {
            syscall3(
                nr::OPENAT,
                AT_FDCWD as usize,
                filename as usize,
                (O_RDONLY | O_CLOEXEC) as usize,
            )
        };
        match decode(raw) {
            Err(e) if e.0 == EINTR => continue,
            other => break other,
        }
    };
    let Ok(fd) = open else {
        return PROCUTILS_READ_ERROR;
    };
    // SAFETY: `buffer` is writable for `buffer_size` bytes.
    let buf = unsafe { core::slice::from_raw_parts_mut(buffer.cast::<u8>(), buffer_size) };
    let mut stopped = false;
    let result = read_lines(
        buf,
        |dst| loop {
            // SAFETY: `dst` is a writable slice; `fd` is open.
            let raw = unsafe { syscall3(nr::READ, fd, dst.as_mut_ptr() as usize, dst.len()) };
            match decode(raw) {
                Ok(n) => return Ok(n),
                Err(e) if e.0 == EINTR => continue,
                Err(e) => return Err(e),
            }
        },
        |line| {
            // Overwrite the trailing `'\n'` (or the reserved terminator byte for
            // the last/truncated line) with NUL so the closure sees a C string.
            // SAFETY: `read_lines` keeps `line` inside `buffer[..buffer_size-1]`.
            unsafe {
                *(line.as_ptr().add(line.len()) as *mut u8) = 0;
            }
            // SAFETY: line is now a NUL-terminated C string inside `buffer`.
            let stop = unsafe { closure(line.as_ptr().cast(), arg) };
            if stop {
                stopped = true;
            }
            stop
        },
    );
    // SAFETY: `fd` was opened above and is closed exactly once.
    let _ = unsafe { syscall1(nr::CLOSE, fd) };
    match result {
        ReadResult::Stop => PROCUTILS_READ_STOP,
        ReadResult::Eof => {
            if stopped {
                PROCUTILS_READ_STOP
            } else {
                PROCUTILS_READ_EOF
            }
        }
        ReadResult::Error => {
            let _ = get_errno();
            PROCUTILS_READ_ERROR
        }
    }
}
