//! Message display functions (`fmtmsg(3)`, `addseverity(3)`), following glibc `stdlib/fmtmsg.c`.
//!
//! Output goes to `stderr` (`MM_PRINT`) and to the system log (`MM_CONSOLE`). Which fields are
//! printed is controlled by the `MSGVERB` environment variable, and extra severity levels can be
//! read from `SEV_LEVEL` or added with [`addseverity`].

use core::ffi::{CStr, c_char, c_int, c_long, c_void};
use core::ptr::null_mut;

use crate::ffi::cstr;
use crate::malloc::{free, malloc};
use crate::sync::SpinLock;
use crate::syslog::{LOG_ERR, syslog};

// ─── Classification and return codes (`<fmtmsg.h>`) ──────────────────────────

const MM_PRINT: c_long = 0x100;
const MM_CONSOLE: c_long = 0x200;

const MM_NOSEV: c_int = 0;
const MM_HALT: c_int = 1;
const MM_ERROR: c_int = 2;
const MM_WARNING: c_int = 3;
const MM_INFO: c_int = 4;

const MM_OK: c_int = 0;
const MM_NOTOK: c_int = -1;
const MM_NOMSG: c_int = 1;

// ─── Print mask (glibc `label_mask` .. `all_mask`) ───────────────────────────

const LABEL_MASK: c_int = 0x01;
const SEVERITY_MASK: c_int = 0x02;
const TEXT_MASK: c_int = 0x04;
const ACTION_MASK: c_int = 0x08;
const TAG_MASK: c_int = 0x10;
const ALL_MASK: c_int = LABEL_MASK | SEVERITY_MASK | TEXT_MASK | ACTION_MASK | TAG_MASK;

/// `MSGVERB` keywords, in the bit order used by [`ALL_MASK`]: `(name, length)`.
const KEYWORDS: [(&[u8], c_int); 5] = [
    (b"label", LABEL_MASK),
    (b"severity", SEVERITY_MASK),
    (b"text", TEXT_MASK),
    (b"action", ACTION_MASK),
    (b"tag", TAG_MASK),
];

// ─── Severity levels ──────────────────────────────────────────────────────────

/// A user-defined severity level (`addseverity(3)`). Levels `0..=MM_INFO` are built in.
#[repr(C)]
struct SeverityInfo {
    severity: c_int,
    string: *const c_char,
    next: *mut SeverityInfo,
}

struct FmtState {
    /// Fields selected by `MSGVERB`.
    print: c_int,
    /// Head of the user-defined severity list.
    list: *mut SeverityInfo,
    /// Set once `MSGVERB`/`SEV_LEVEL` have been read.
    initialized: bool,
}

// SAFETY: `list` is only dereferenced while `STATE` is locked.
unsafe impl Send for FmtState {}

static STATE: SpinLock<FmtState> = SpinLock::new(FmtState {
    print: ALL_MASK,
    list: null_mut(),
    initialized: false,
});

/// Built-in severity string for `severity`, or `None` when it is not a built-in level.
fn builtin_severity(severity: c_int) -> Option<&'static [u8]> {
    match severity {
        MM_NOSEV => Some(b""),
        MM_HALT => Some(b"HALT"),
        MM_ERROR => Some(b"ERROR"),
        MM_WARNING => Some(b"WARNING"),
        MM_INFO => Some(b"INFO"),
        _ => None,
    }
}

/// Looks up the string for `severity` among built-in and user-defined levels.
///
/// # Safety
///
/// Must be called with `STATE` locked; list nodes are only freed under that lock.
unsafe fn lookup_severity(state: &FmtState, severity: c_int) -> Option<*const c_char> {
    let mut cur = state.list;
    while !cur.is_null() {
        // SAFETY: every list node is a live allocation owned by `STATE`.
        let node = unsafe { &*cur };
        if node.severity == severity {
            return Some(node.string);
        }
        cur = node.next;
    }
    None
}

/// Adds, changes or removes a user-defined severity level (glibc `internal_addseverity`).
///
/// # Safety
///
/// Must be called with `STATE` locked. `string` is stored by pointer, not copied, unless the
/// caller allocated it (as the `SEV_LEVEL` path does).
unsafe fn internal_addseverity(
    state: &mut FmtState,
    severity: c_int,
    string: *const c_char,
) -> c_int {
    let mut prev: *mut SeverityInfo = null_mut();
    let mut cur = state.list;
    while !cur.is_null() {
        // SAFETY: list node owned by `STATE`, locked by the caller.
        if unsafe { (*cur).severity } == severity {
            break;
        }
        prev = cur;
        // SAFETY: as above.
        cur = unsafe { (*cur).next };
    }

    if !cur.is_null() {
        if !string.is_null() {
            // SAFETY: `cur` is a live node.
            unsafe { (*cur).string = string };
        } else {
            // SAFETY: `cur` is a live node; unlink then release it.
            let next = unsafe { (*cur).next };
            if prev.is_null() {
                state.list = next;
            } else {
                // SAFETY: `prev` is a live node.
                unsafe { (*prev).next = next };
            }
            // SAFETY: `cur` was allocated by `malloc` below and is no longer linked.
            unsafe { free(cur.cast::<c_void>()) };
        }
        MM_OK
    } else if !string.is_null() {
        let node = malloc(core::mem::size_of::<SeverityInfo>()).cast::<SeverityInfo>();
        if node.is_null() {
            return MM_NOTOK;
        }
        // SAFETY: `node` is a fresh allocation of the right size.
        unsafe {
            node.write(SeverityInfo {
                severity,
                string,
                next: state.list,
            });
        }
        state.list = node;
        MM_OK
    } else {
        // Removing a level that does not exist.
        MM_NOTOK
    }
}

/// Reads `MSGVERB` and `SEV_LEVEL` once (glibc `init`). Must be called with `STATE` locked.
///
/// # Safety
///
/// Reads NUL-terminated environment strings returned by `getenv`.
unsafe fn init_locked(state: &mut FmtState) {
    if state.initialized {
        return;
    }
    state.initialized = true;

    // SAFETY: NUL-terminated literal names.
    let msgverb = unsafe { crate::stdlib::getenv(c"MSGVERB".as_ptr()) };
    if !msgverb.is_null() {
        // SAFETY: `getenv` returns a NUL-terminated string.
        let mut rest: &[u8] = unsafe { CStr::from_ptr(msgverb) }.to_bytes();
        if !rest.is_empty() {
            state.print = 0;
            loop {
                let found = KEYWORDS.iter().find(|&&(name, _)| {
                    rest.starts_with(name) && matches!(rest.get(name.len()), Some(b':') | None)
                });
                match found {
                    Some(&(name, bit)) => {
                        state.print |= bit;
                        rest = &rest[name.len()..];
                        if let Some((&b':', tail)) = rest.split_first() {
                            rest = tail;
                        }
                    }
                    None => {
                        // Unknown keyword: glibc prints every field.
                        state.print = ALL_MASK;
                        break;
                    }
                }
                if rest.is_empty() {
                    break;
                }
            }
        } else {
            state.print = ALL_MASK;
        }
    } else {
        state.print = ALL_MASK;
    }

    // SAFETY: NUL-terminated literal name.
    let sevlevel = unsafe { crate::stdlib::getenv(c"SEV_LEVEL".as_ptr()) };
    if sevlevel.is_null() {
        return;
    }
    // SAFETY: `getenv` returns a NUL-terminated string that outlives this call.
    let base = sevlevel.cast_const().cast::<u8>();
    // SAFETY: as above; the slice ends at the terminating NUL.
    let text: &[u8] = unsafe { CStr::from_ptr(sevlevel) }.to_bytes();

    // Entries are `keyword,level,string` separated by ':'.
    let mut pos = 0usize;
    while pos < text.len() {
        let end = text[pos..]
            .iter()
            .position(|&b| b == b':')
            .map_or(text.len(), |off| pos + off);

        // First field (keyword) is ignored but must be followed by a comma.
        let mut field = pos;
        while field < end {
            let b = text[field];
            field += 1;
            if b == b',' {
                break;
            }
        }

        if field < end {
            // Second field: severity level (strtol, base 0, as glibc does).
            let mut cp: *mut c_char = null_mut();
            // SAFETY: `base + field` lies inside the NUL-terminated env string.
            let level = unsafe {
                crate::stdlib::strtol::strtol(base.add(field).cast::<c_char>(), &raw mut cp, 0)
            };
            let cp_idx = (cp as usize).wrapping_sub(base as usize);
            let start = base as usize + field;
            if cp as usize != start
                && cp_idx < end
                && text.get(cp_idx) == Some(&b',')
                && level > MM_INFO as c_long
            {
                let str_idx = cp_idx + 1;
                // SAFETY: `str_idx <= end` lies inside the env string.
                let new_string = unsafe {
                    crate::string::strndup(base.add(str_idx).cast::<c_char>(), end - str_idx)
                };
                if !new_string.is_null() {
                    let level = level as c_int;
                    // SAFETY: lock held by the caller.
                    if unsafe { internal_addseverity(state, level, new_string) } != MM_OK {
                        // SAFETY: `new_string` came from `strndup` and was not kept.
                        unsafe { free(new_string.cast::<c_void>()) };
                    }
                }
            }
        }

        pos = end + usize::from(text.get(end) == Some(&b':'));
    }
}

// ─── Message formatting ──────────────────────────────────────────────────────

/// Emits the message pieces in glibc's order to `sink`.
///
/// Each argument is `Some` only when that field is printed (pointer present and selected by the
/// print mask). Separators follow glibc's `need_colon` rules exactly.
fn for_each_piece(
    label: Option<&[u8]>,
    severity: Option<&[u8]>,
    text: Option<&[u8]>,
    action: Option<&[u8]>,
    tag: Option<&[u8]>,
    mut sink: impl FnMut(&[u8]),
) {
    let need_colon = label.is_some()
        && (severity.is_some() || text.is_some() || action.is_some() || tag.is_some());
    if let Some(l) = label {
        sink(l);
    }
    if need_colon {
        sink(b": ");
    }
    if let Some(s) = severity {
        sink(s);
    }
    if severity.is_some() && (text.is_some() || action.is_some() || tag.is_some()) {
        sink(b": ");
    }
    if let Some(t) = text {
        sink(t);
    }
    if text.is_some() && (action.is_some() || tag.is_some()) {
        sink(b"\n");
    }
    if let Some(a) = action {
        sink(b"TO FIX: ");
        sink(a);
    }
    if action.is_some() && tag.is_some() {
        sink(b"  ");
    }
    if let Some(t) = tag {
        sink(t);
    }
    sink(b"\n");
}

/// Returns `value` when the field's bit is set in `print`, otherwise `None`.
fn selected(print: c_int, mask: c_int, value: Option<&[u8]>) -> Option<&[u8]> {
    if print & mask != 0 { value } else { None }
}

/// Writes all of `bytes` to `fd`. Returns `false` if the write failed.
fn write_all(fd: c_int, bytes: &[u8]) -> bool {
    let mut pos = 0;
    while pos < bytes.len() {
        // SAFETY: kernel write with a valid buffer slice.
        let n = unsafe {
            pure_syscall::syscall3(
                pure_syscall::nr::WRITE,
                fd as usize,
                bytes.as_ptr().add(pos) as usize,
                bytes.len() - pos,
            )
        };
        match pure_syscall::decode(n) {
            Ok(written) if written > 0 => pos += written,
            _ => return false,
        }
    }
    true
}

/// Sends the message to the system log (`MM_CONSOLE`).
fn log_console(
    label: Option<&[u8]>,
    severity: Option<&[u8]>,
    text: Option<&[u8]>,
    action: Option<&[u8]>,
    tag: Option<&[u8]>,
) {
    let mut total = 0usize;
    for_each_piece(label, severity, text, action, tag, |p| total += p.len());
    let mut buf: alloc_free::Buffer = alloc_free::Buffer::with_capacity(total + 1);
    for_each_piece(label, severity, text, action, tag, |p| buf.push(p));
    buf.finish_nul();
    // SAFETY: `buf` is NUL-terminated and lives across the call; "%s" consumes it.
    unsafe { syslog(LOG_ERR, c"%s".as_ptr(), buf.as_ptr()) };
}

/// Minimal heap buffer for the console message; freed on drop.
mod alloc_free {
    use core::ffi::{c_char, c_void};

    use crate::malloc::{free, malloc};

    pub(super) struct Buffer {
        ptr: *mut u8,
        len: usize,
        cap: usize,
    }

    impl Buffer {
        pub(super) fn with_capacity(cap: usize) -> Self {
            let ptr = malloc(cap).cast::<u8>();
            Self { ptr, len: 0, cap }
        }

        pub(super) fn push(&mut self, bytes: &[u8]) {
            let room = self.cap.saturating_sub(self.len);
            let n = bytes.len().min(room);
            if n == 0 || self.ptr.is_null() {
                return;
            }
            // SAFETY: `ptr` has `cap` bytes and `len + n <= cap`.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr.add(self.len), n) };
            self.len += n;
        }

        pub(super) fn finish_nul(&mut self) {
            if !self.ptr.is_null() && self.len < self.cap {
                // SAFETY: `len < cap`.
                unsafe { self.ptr.add(self.len).write(0) };
            }
        }

        pub(super) fn as_ptr(&self) -> *const c_char {
            if self.ptr.is_null() {
                c"".as_ptr()
            } else {
                self.ptr.cast::<c_char>()
            }
        }
    }

    impl Drop for Buffer {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `ptr` came from `malloc` and is released exactly once.
                unsafe { free(self.ptr.cast::<c_void>()) };
            }
        }
    }
}

// ─── Public interface ────────────────────────────────────────────────────────

/// Displays a formatted message on `stderr` and/or the system log (`fmtmsg(3)`).
///
/// `label` must contain a `:`, its first field at most 10 bytes and its second at most 14 bytes.
/// Returns `MM_OK` on success, `MM_NOTOK` for invalid input or an unknown severity, `MM_NOMSG`
/// if the `stderr` write failed.
///
/// # Safety
///
/// Each non-null pointer argument must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fmtmsg(
    classification: c_long,
    label: *const c_char,
    severity: c_int,
    text: *const c_char,
    action: *const c_char,
    tag: *const c_char,
) -> c_int {
    // SAFETY: each pointer is null or NUL-terminated per caller contract.
    let label_bytes = unsafe { cstr(label) };
    // SAFETY: as above.
    let text_bytes = unsafe { cstr(text) };
    // SAFETY: as above.
    let action_bytes = unsafe { cstr(action) };
    // SAFETY: as above.
    let tag_bytes = unsafe { cstr(tag) };

    if let Some(l) = label_bytes {
        // Must be two fields separated by a colon.
        let Some(colon) = l.iter().position(|&b| b == b':') else {
            return MM_NOTOK;
        };
        if colon > 10 || l.len() - colon - 1 > 14 {
            return MM_NOTOK;
        }
    }

    let mut state = STATE.lock();
    // SAFETY: `STATE` is locked for the rest of this function.
    unsafe { init_locked(&mut state) };

    // Built-in levels are byte slices; user levels hold a NUL-terminated string that stays
    // registered for as long as the lock is held.
    let sev_bytes: &[u8] = match builtin_severity(severity) {
        Some(s) => s,
        None => {
            // SAFETY: lock held; the list node and its string are live.
            match unsafe { lookup_severity(&state, severity) } {
                // SAFETY: registered strings are NUL-terminated per `addseverity`'s contract.
                Some(p) => unsafe { CStr::from_ptr(p) }.to_bytes(),
                None => return MM_NOTOK,
            }
        }
    };

    let print = state.print;
    let mut result = MM_OK;

    let label_sel = selected(print, LABEL_MASK, label_bytes);
    let sev_sel = if print & SEVERITY_MASK != 0 && severity != MM_NOSEV {
        Some(sev_bytes)
    } else {
        None
    };
    let text_sel = selected(print, TEXT_MASK, text_bytes);
    let action_sel = selected(print, ACTION_MASK, action_bytes);
    let tag_sel = selected(print, TAG_MASK, tag_bytes);

    if classification & MM_PRINT != 0 {
        // Use `fileno(stderr)` so `fclose(stderr); stderr = stdout;` (see
        // glibc `bug-fmtmsg1`) redirects fmtmsg with the FILE* identity,
        // not the original fd 2.
        // SAFETY: `stderr` is the process stdio stream; fileno is defined on it.
        let fd = unsafe { crate::stdio::fileno(crate::stdio::stderr) };
        let mut ok = fd >= 0;
        if ok {
            for_each_piece(label_sel, sev_sel, text_sel, action_sel, tag_sel, |p| {
                ok &= write_all(fd, p);
            });
        }
        if !ok {
            result = MM_NOMSG;
        }
    }

    if classification & MM_CONSOLE != 0 {
        // Console output is not filtered by `MSGVERB`, matching glibc.
        let sev_console = if severity != MM_NOSEV {
            Some(sev_bytes)
        } else {
            None
        };
        log_console(
            label_bytes,
            sev_console,
            text_bytes,
            action_bytes,
            tag_bytes,
        );
    }

    result
}

/// Adds, replaces or removes a severity level used by `fmtmsg(3)` (`addseverity(3)`).
///
/// Levels up to `MM_INFO` are fixed and rejected. Passing `NULL` as `string` removes an
/// existing level. Returns `MM_OK`, or `MM_NOTOK` on failure.
///
/// # Safety
///
/// `string`, if non-null, must be NUL-terminated and remain valid while the level is in use.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn addseverity(severity: c_int, string: *const c_char) -> c_int {
    if severity <= MM_INFO {
        return MM_NOTOK;
    }
    let mut state = STATE.lock();
    // SAFETY: lock held.
    unsafe { internal_addseverity(&mut state, severity, string) }
}
