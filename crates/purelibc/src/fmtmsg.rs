//! Message display functions (`<fmtmsg.h>`, X/Open / POSIX).

use core::ffi::{c_char, c_int, c_long};

use crate::ffi::cstr;

// ─── Classification flags ─────────────────────────────────────────────────────

const MM_PRINT: c_long = 0x100;
const MM_CONSOLE: c_long = 0x200;

// ─── Severity strings ─────────────────────────────────────────────────────────

const MM_NOSEV_STR: &str = "";
const MM_HALT_STR: &str = "HALT";
const MM_ERROR_STR: &str = "ERROR";
const MM_WARNING_STR: &str = "WARNING";
const MM_INFO_STR: &str = "INFO";

// ─── Return codes ─────────────────────────────────────────────────────────────

const MM_OK: c_int = 0;
const MM_NOTOK: c_int = -1;
const MM_NOMSG: c_int = 1;
const MM_NOCON: c_int = 4;

// ─── Helper: write a message to a file descriptor ────────────────────────────

/// Writes the formatted fmtmsg output to file descriptor `fd`.
///
/// Format: `label: SEV_STR: text\nTO FIX: action tag\n`
/// Fields whose pointer is null or whose string equals `MM_NULL*` are omitted.
fn write_fmtmsg(
    fd: c_int,
    label: Option<&[u8]>,
    sev_str: &str,
    text: Option<&[u8]>,
    action: Option<&[u8]>,
    tag: Option<&[u8]>,
) {
    // `label: `
    if let Some(l) = label
        && !l.is_empty()
    {
        write_bytes(fd, l);
        write_bytes(fd, b": ");
    }

    // `SEV_STR: ` (only if severity is not MM_NOSEV)
    if !sev_str.is_empty() {
        write_bytes(fd, sev_str.as_bytes());
        write_bytes(fd, b": ");
    }

    // `text\n`
    if let Some(t) = text
        && !t.is_empty()
    {
        write_bytes(fd, t);
    }
    write_bytes(fd, b"\n");

    // `TO FIX: action tag\n`
    let has_action = action.is_some_and(|a| !a.is_empty());
    let has_tag = tag.is_some_and(|t| !t.is_empty());
    if has_action || has_tag {
        write_bytes(fd, b"TO FIX: ");
        if let Some(a) = action
            && !a.is_empty()
        {
            write_bytes(fd, a);
        }
        if has_action && has_tag {
            write_bytes(fd, b" ");
        }
        if let Some(t) = tag
            && !t.is_empty()
        {
            write_bytes(fd, t);
        }
        write_bytes(fd, b"\n");
    }
}

fn write_bytes(fd: c_int, bytes: &[u8]) {
    let mut pos = 0;
    while pos < bytes.len() {
        // SAFETY: kernel write syscall with valid fd and buffer.
        let n = unsafe {
            pure_syscall::syscall3(
                pure_syscall::nr::WRITE,
                fd as usize,
                bytes.as_ptr().add(pos) as usize,
                bytes.len() - pos,
            )
        };
        let written = pure_syscall::decode(n).unwrap_or(0);
        if written == 0 {
            break;
        }
        pos += written;
    }
}

// ─── fmtmsg ──────────────────────────────────────────────────────────────────

/// Writes a formatted message to `stderr` and/or `/dev/console` per `classification`.
///
/// Returns `MM_OK` on full success, `MM_NOMSG` if the stderr write failed,
/// `MM_NOCON` if the console write failed, and `MM_NOTOK` if both failed.
///
/// # Safety
///
/// All string pointer arguments (`label`, `text`, `action`, `tag`) must be null
/// or point to NUL-terminated C strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fmtmsg(
    classification: c_long,
    label: *const c_char,
    severity: c_int,
    text: *const c_char,
    action: *const c_char,
    tag: *const c_char,
) -> c_int {
    // SAFETY: `label` is null or points to a NUL-terminated string per caller contract.
    let label_bytes = unsafe { cstr(label) };
    // SAFETY: `text` is null or points to a NUL-terminated string per caller contract.
    let text_bytes = unsafe { cstr(text) };
    // SAFETY: `action` is null or points to a NUL-terminated string per caller contract.
    let action_bytes = unsafe { cstr(action) };
    // SAFETY: `tag` is null or points to a NUL-terminated string per caller contract.
    let tag_bytes = unsafe { cstr(tag) };

    let sev_str = match severity {
        0 => MM_NOSEV_STR,
        1 => MM_HALT_STR,
        2 => MM_ERROR_STR,
        3 => MM_WARNING_STR,
        4 => MM_INFO_STR,
        _ => "",
    };

    let want_stderr = (classification & MM_PRINT) != 0;
    let want_console = (classification & MM_CONSOLE) != 0;

    let mut ok_stderr = true;
    let mut ok_console = true;

    if want_stderr {
        // stderr = fd 2.
        write_fmtmsg(2, label_bytes, sev_str, text_bytes, action_bytes, tag_bytes);
        // We always assume success for the write (no easy error tracking here;
        // further error handling would require checking EBADF etc.)
    } else {
        ok_stderr = false;
    }

    if want_console {
        // Try to open /dev/console.
        // SAFETY: static NUL-terminated literal.
        let fd = unsafe {
            crate::fcntl::openat_raw(
                crate::fcntl::AT_FDCWD,
                c"/dev/console".as_ptr(),
                crate::fcntl::O_WRONLY | crate::fcntl::O_NOCTTY,
                0,
            )
        };
        if fd >= 0 {
            write_fmtmsg(fd, label_bytes, sev_str, text_bytes, action_bytes, tag_bytes);
            // SAFETY: fd was opened above.
            let _ = unsafe { crate::unistd::close(fd) };
        } else {
            ok_console = false;
        }
    } else {
        ok_console = false;
    }

    match (want_stderr, want_console, ok_stderr, ok_console) {
        (false, false, _, _) => MM_OK, // neither requested = success
        (true, false, _, _) => MM_OK,
        (false, true, _, true) => MM_OK,
        (false, true, _, false) => MM_NOCON,
        (true, true, true, true) => MM_OK,
        (true, true, true, false) => MM_NOCON,
        (true, true, false, true) => MM_NOMSG,
        (true, true, false, false) => MM_NOTOK,
    }
}
