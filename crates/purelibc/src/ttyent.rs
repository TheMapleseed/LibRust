//! `<ttyent.h>`: the BSD `/etc/ttys` database (`getttyent`, `getttynam`,
//! `setttyent`, `endttyent`) and `ttyslot`, following glibc `misc/getttyent.c`
//! and `misc/ttyslot.c`.
//!
//! As in glibc these functions share one static stream, line and entry and are
//! MT-Unsafe (`race:ttyent`).

use core::ffi::{c_char, c_int};
use core::ptr::null_mut;

use purelibc_core::ctype::isspace;

use crate::ffi::SyncCell;
use crate::stdio::{
    EOF, FILE, fclose, fgets_unlocked, flockfile, fopen, funlockfile, getc_unlocked, rewind,
};

/// `_PATH_TTYS`.
const PATH_TTYS: &[u8] = b"/etc/ttys\0";
/// Logins are enabled on the line (`TTY_ON`).
pub const TTY_ON: c_int = 0x01;
/// Root may log in on the line (`TTY_SECURE`).
pub const TTY_SECURE: c_int = 0x02;
/// glibc's `MAXLINELENGTH`: longer lines are skipped.
const MAXLINELENGTH: usize = 100;

/// One `/etc/ttys` entry (`struct ttyent`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ttyent {
    /// Terminal device name.
    pub ty_name: *mut c_char,
    /// Command to execute, usually `getty`.
    pub ty_getty: *mut c_char,
    /// Terminal type for termcap.
    pub ty_type: *mut c_char,
    /// `TTY_ON` / `TTY_SECURE` flags.
    pub ty_status: c_int,
    /// Command to start up a window manager.
    pub ty_window: *mut c_char,
    /// Comment field.
    pub ty_comment: *mut c_char,
}

/// The shared state of glibc's `getttyent.c`.
struct TtyState {
    /// `tf`: the open `/etc/ttys` stream.
    tf: *mut FILE,
    /// `zapchar`: the delimiter the last field ended on.
    zapchar: u8,
    /// `line`: the current entry's text, split in place.
    line: [u8; MAXLINELENGTH],
    /// `tty`: the entry returned to the caller, pointing into `line`.
    tty: ttyent,
}

static STATE: SyncCell<TtyState> = SyncCell::new(TtyState {
    tf: null_mut(),
    zapchar: 0,
    line: [0; MAXLINELENGTH],
    tty: ttyent {
        ty_name: null_mut(),
        ty_getty: null_mut(),
        ty_type: null_mut(),
        ty_status: 0,
        ty_window: null_mut(),
        ty_comment: null_mut(),
    },
});

/// The shared state.
///
/// # Safety
///
/// The caller accepts glibc's `race:ttyent` contract: no concurrent calls.
unsafe fn state() -> &'static mut TtyState {
    // SAFETY: per the contract the state is not aliased.
    unsafe { &mut *STATE.as_ptr() }
}

/// Byte at `i`, or NUL past the end of the line.
fn at(line: &[u8], i: usize) -> u8 {
    line.get(i).copied().unwrap_or(0)
}

/// glibc `skip`: moves past the field at `p`, removing quotes in place, and
/// returns the start of the next field.
fn skip(line: &mut [u8], zapchar: &mut u8, mut p: usize) -> usize {
    let mut quoted = false;
    let mut t = p;
    loop {
        let c = at(line, p);
        if c == 0 {
            break;
        }
        if c == b'"' {
            quoted = !quoted;
            p += 1;
            continue;
        }
        if quoted && c == b'\\' && at(line, p + 1) == b'"' {
            p += 1;
        }
        line[t] = line[p];
        t += 1;
        if quoted {
            p += 1;
            continue;
        }
        if c == b'#' {
            *zapchar = c;
            line[p] = 0;
            break;
        }
        if matches!(c, b'\t' | b' ' | b'\n') {
            *zapchar = c;
            line[p] = 0;
            p += 1;
            while matches!(at(line, p), b'\t' | b' ' | b'\n') {
                p += 1;
            }
            break;
        }
        p += 1;
    }
    if let Some(end) = t.checked_sub(1) {
        line[end] = 0;
    }
    p
}

/// Whether the field at `p` is the keyword `word` followed by whitespace
/// (glibc `scmp`).
fn keyword(line: &[u8], p: usize, word: &[u8]) -> bool {
    line.get(p..p + word.len()) == Some(word) && isspace(c_int::from(at(line, p + word.len()))) != 0
}

/// Whether the field at `p` is `word=` (glibc `vcmp`).
fn assignment(line: &[u8], p: usize, word: &[u8]) -> bool {
    line.get(p..p + word.len()) == Some(word) && at(line, p + word.len()) == b'='
}

/// Length of the NUL-terminated string at `p`.
fn str_len(line: &[u8], p: usize) -> usize {
    line[p..]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(line.len() - p)
}

/// Opens or rewinds the database (`setttyent(3)`): 1 on success, 0 on failure.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setttyent() -> c_int {
    // SAFETY: `race:ttyent` contract.
    let st = unsafe { state() };
    if !st.tf.is_null() {
        // SAFETY: `tf` is the stream opened below.
        unsafe { rewind(st.tf) };
        return 1;
    }
    // SAFETY: both strings are NUL-terminated literals.
    st.tf = unsafe { fopen(PATH_TTYS.as_ptr().cast(), c"rce".as_ptr()) };
    c_int::from(!st.tf.is_null())
}

/// Closes the database (`endttyent(3)`): 1 on success, 0 if closing failed.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endttyent() -> c_int {
    // SAFETY: `race:ttyent` contract.
    let st = unsafe { state() };
    if st.tf.is_null() {
        return 1;
    }
    // SAFETY: `tf` is the stream `setttyent` opened; it is forgotten below.
    let rval = c_int::from(unsafe { fclose(st.tf) } != EOF);
    st.tf = null_mut();
    rval
}

/// Reads the next entry (`getttyent(3)`), or null at the end or on error.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getttyent() -> *mut ttyent {
    // SAFETY: `race:ttyent` contract.
    let st = unsafe { state() };
    if st.tf.is_null() && setttyent() == 0 {
        return null_mut();
    }
    let tf = st.tf;
    // SAFETY: `tf` is open; the lock is released on every path below.
    unsafe { flockfile(tf) };
    let mut p;
    loop {
        // SAFETY: `line` is writable for its length, which fits `c_int`.
        let got =
            unsafe { fgets_unlocked(st.line.as_mut_ptr().cast(), MAXLINELENGTH as c_int, tf) };
        if got.is_null() {
            // SAFETY: locked above.
            unsafe { funlockfile(tf) };
            return null_mut();
        }
        let len = str_len(&st.line, 0);
        // Skip lines that are too long.
        if !st.line[..len].contains(&b'\n') {
            loop {
                // SAFETY: `tf` is open and locked.
                let c = unsafe { getc_unlocked(tf) };
                if c == c_int::from(b'\n') || c == EOF {
                    break;
                }
            }
            continue;
        }
        p = 0;
        while isspace(c_int::from(at(&st.line, p))) != 0 {
            p += 1;
        }
        if at(&st.line, p) != 0 && at(&st.line, p) != b'#' {
            break;
        }
    }

    let line = &mut st.line;
    let zap = &mut st.zapchar;
    *zap = 0;
    let name = p;
    p = skip(line, zap, p);
    let mut getty = Some(p);
    let mut ty_type = None;
    if at(line, p) == 0 {
        getty = None;
    } else {
        p = skip(line, zap, p);
        if at(line, p) != 0 {
            ty_type = Some(p);
            p = skip(line, zap, p);
        }
    }
    let mut status: c_int = 0;
    let mut window = None;
    while at(line, p) != 0 {
        if keyword(line, p, b"off") {
            status &= !TTY_ON;
        } else if keyword(line, p, b"on") {
            status |= TTY_ON;
        } else if keyword(line, p, b"secure") {
            status |= TTY_SECURE;
        } else if assignment(line, p, b"window") {
            window = line[p..p + str_len(line, p)]
                .iter()
                .position(|&b| b == b'=')
                .map(|eq| p + eq + 1);
        } else {
            break;
        }
        p = skip(line, zap, p);
    }
    // The lock is released only here because `zapchar` is shared.
    // SAFETY: locked above.
    unsafe { funlockfile(tf) };

    if *zap == b'#' || at(line, p) == b'#' {
        loop {
            p += 1;
            if !matches!(at(line, p), b' ' | b'\t') {
                break;
            }
        }
    }
    let comment = (at(line, p) != 0).then_some(p);
    if let Some(nl) = line[p..p + str_len(line, p)]
        .iter()
        .position(|&b| b == b'\n')
    {
        line[p + nl] = 0;
    }

    let base = line.as_mut_ptr().cast::<c_char>();
    let field = |i: Option<usize>| i.map_or(null_mut(), |i| base.wrapping_add(i));
    st.tty = ttyent {
        ty_name: field(Some(name)),
        ty_getty: field(getty),
        ty_type: field(ty_type),
        ty_status: status,
        ty_window: field(window),
        ty_comment: field(comment),
    };
    &raw mut st.tty
}

/// Finds the entry for terminal `tty` (`getttynam(3)`), rewinding first and
/// closing the database afterwards.
///
/// # Safety
///
/// `tty` must be a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getttynam(tty: *const c_char) -> *mut ttyent {
    let _ = setttyent();
    let mut t;
    loop {
        t = getttyent();
        if t.is_null() {
            break;
        }
        // SAFETY: `ty_name` points into the NUL-terminated static line; `tty`
        // is NUL-terminated per the contract.
        if unsafe { crate::string::strcmp(tty, (*t).ty_name) } == 0 {
            break;
        }
    }
    let _ = endttyent();
    t
}

/// Returns the `/etc/ttys` index (from 1) of the terminal on standard input,
/// output or error, or 0 (`ttyslot(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ttyslot() -> c_int {
    let mut buflen = (crate::unistd::sysconf(crate::unistd::_SC_TTY_NAME_MAX) + 1) as usize;
    if buflen == 0 {
        // Enough if no fixed value is given.
        buflen = 32;
    }
    let mut name = [0 as c_char; 4096];
    let buflen = buflen.min(name.len());

    let _ = setttyent();
    for fd in 0..3 {
        // SAFETY: `name` is writable for `buflen` bytes.
        if unsafe { crate::unistd::ttyname_r(fd, name.as_mut_ptr(), buflen) } != 0 {
            continue;
        }
        // SAFETY: `ttyname_r` NUL-terminated `name`.
        let slash = unsafe { crate::string::strrchr(name.as_ptr(), c_int::from(b'/')) };
        let base = if slash.is_null() {
            name.as_ptr()
        } else {
            slash.wrapping_add(1).cast_const()
        };
        let mut slot = 1;
        loop {
            let entry = getttyent();
            if entry.is_null() {
                break;
            }
            // SAFETY: both are NUL-terminated.
            if unsafe { crate::string::strcmp((*entry).ty_name, base) } == 0 {
                let _ = endttyent();
                return slot;
            }
            slot += 1;
        }
        break;
    }
    let _ = endttyent();
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &[u8]) -> ([u8; MAXLINELENGTH], u8, usize, usize) {
        let mut line = [0u8; MAXLINELENGTH];
        line[..text.len()].copy_from_slice(text);
        let mut zap = 0;
        let next = skip(&mut line, &mut zap, 0);
        let second = skip(&mut line, &mut zap, next);
        (line, zap, next, second)
    }

    #[test]
    fn skip_splits_fields_and_strips_quotes() {
        let (line, zap, next, second) = parse(b"console \"/sbin/getty \\\"x\\\"\" vt100 on\n");
        assert_eq!(&line[..8], b"console\0");
        assert_eq!(next, 8);
        assert_eq!(&line[next..next + 16], b"/sbin/getty \"x\"\0");
        assert_eq!(&line[second..second + 5], b"vt100");
        assert_eq!(zap, b' ');
    }

    #[test]
    fn keyword_needs_trailing_space_and_assignment_needs_equals() {
        let line = *b"on secure window=/bin/wm off\n\0";
        assert!(keyword(&line, 0, b"on"));
        assert!(keyword(&line, 3, b"secure"));
        assert!(!keyword(&line, 3, b"sec"));
        assert!(assignment(&line, 10, b"window"));
        assert!(keyword(&line, 25, b"off"));
    }
}
