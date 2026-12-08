//! `getpass`: prompt for and read a password with echo disabled, following
//! glibc `misc/getpass.c`.

use core::ffi::{c_char, c_void};
use core::ptr::null_mut;

use crate::ffi::SyncCell;
use crate::pthread::{__purelibc_cleanup_pop, __purelibc_cleanup_push, CleanupNode};
use crate::stdio::ext::{__fsetlocking, FSETLOCKING_BYCALLER};
use crate::stdio::printf::fprintf;
use crate::stdio::{FILE, fclose, fflush_unlocked, fileno, flockfile, fopen, funlockfile, getline};
use crate::termios::{ECHO, ISIG, TCSAFLUSH, tcgetattr, tcsetattr, termios};
use crate::types::size_t;

/// glibc's static `buf` / `bufsize`: the line buffer `getline` grows and
/// `getpass` returns. It is reused by every call (MT-Unsafe `race:getpass`).
static LINE: SyncCell<(*mut c_char, size_t)> = SyncCell::new((null_mut(), 0));

/// Cancellation cleanup: closes the terminal stream `getpass` opened.
unsafe extern "C" fn call_fclose(arg: *mut c_void) {
    if !arg.is_null() {
        // SAFETY: `arg` is the stream `getpass` opened and has not closed.
        let _ = unsafe { fclose(arg.cast()) };
    }
}

/// Writes `prompt` to the terminal (or standard error), reads a line from the
/// terminal (or standard input) with echo and signal characters disabled, and
/// returns it without its newline (`getpass(3)`).
///
/// # Safety
///
/// `prompt` must be null or NUL-terminated. The result is overwritten by the
/// next call.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getpass(prompt: *const c_char) -> *mut c_char {
    // Use the terminal if it can be opened, else standard error and input.
    // SAFETY: both strings are NUL-terminated literals.
    let tty = unsafe { fopen(c"/dev/tty".as_ptr(), c"w+ce".as_ptr()) };
    let (input, out): (*mut FILE, *mut FILE) = if tty.is_null() {
        // SAFETY: the standard stream pointers are set once at startup.
        unsafe { (crate::stdio::stdin, crate::stdio::stderr) }
    } else {
        // We do the locking ourselves.
        // SAFETY: `tty` is open.
        let _ = unsafe { __fsetlocking(tty, FSETLOCKING_BYCALLER) };
        (tty, tty)
    };

    // Close the stream we opened even if the thread is cancelled.
    let mut cleanup = CleanupNode::new();
    // SAFETY: `cleanup` stays on this stack frame until it is popped below.
    unsafe {
        __purelibc_cleanup_push(
            &raw mut cleanup,
            Some(call_fclose),
            if input == out {
                input.cast()
            } else {
                null_mut()
            },
        );
        flockfile(out);
    }

    // Turn echoing off if it is on now.
    // SAFETY: `input` is open.
    let fd = unsafe { fileno(input) };
    let mut saved = termios::default();
    let mut tty_changed = false;
    // SAFETY: `saved` is a writable local.
    if unsafe { tcgetattr(fd, &raw mut saved) } == 0 {
        let mut quiet = saved;
        quiet.c_lflag &= !(ECHO | ISIG);
        // SAFETY: as above.
        let rc = unsafe { tcsetattr(fd, TCSAFLUSH, &raw const quiet) };
        tty_changed = rc == 0;
    }

    // SAFETY: `out` is open and locked by this thread (the lock is recursive);
    // `%s` prints "(null)" for a null `prompt`, as glibc does.
    unsafe {
        let _ = fprintf(out, c"%s".as_ptr(), prompt);
        let _ = fflush_unlocked(out);
    }

    // Read the password.
    // SAFETY: `race:getpass` contract: the line buffer is not aliased.
    let line = unsafe { &mut *LINE.as_ptr() };
    // SAFETY: `line` holds `getline`'s buffer and size; `input` is open.
    let nread = unsafe { getline(&raw mut line.0, &raw mut line.1, input) };
    let buf = line.0;
    if !buf.is_null() {
        if nread < 0 {
            // SAFETY: `getline` allocated at least one byte.
            unsafe { buf.write(0) };
        } else {
            // SAFETY: `getline` returned `nread >= 1` bytes in `buf`.
            let last = unsafe { buf.add(nread as usize - 1) };
            // SAFETY: as above.
            if unsafe { last.read() } == b'\n' as c_char {
                // Remove the newline, and echo it if echo was off.
                // SAFETY: as above; `out` is open.
                unsafe {
                    last.write(0);
                    if tty_changed {
                        let _ = fprintf(out, c"\n".as_ptr());
                    }
                }
            }
        }
    }

    // Restore the original setting.
    if tty_changed {
        // SAFETY: `fd` is open; `saved` was filled by `tcgetattr`.
        let _ = unsafe { tcsetattr(fd, TCSAFLUSH, &raw const saved) };
    }
    // SAFETY: locked and pushed above.
    unsafe {
        funlockfile(out);
        __purelibc_cleanup_pop(&raw mut cleanup, 0);
    }
    if !tty.is_null() {
        // We opened the terminal; now close it.
        // SAFETY: `tty` is open and closed once.
        let _ = unsafe { fclose(tty) };
    }
    buf
}
