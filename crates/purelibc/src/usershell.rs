//! `getusershell`, `setusershell` and `endusershell`: iterate over the login
//! shells in `/etc/shells`, following glibc `misc/getusershell.c`.
//!
//! As in glibc the iteration state is shared and the functions are MT-Unsafe
//! (`race:getusershell`).

use core::ffi::c_char;
use core::ptr::null_mut;

use crate::ffi::SyncCell;
use crate::malloc::{free, malloc};
use crate::stdio::{fclose, fileno, fopen, fread, setbuf};

/// `_PATH_SHELLS`.
const PATH_SHELLS: &[u8] = b"/etc/shells\0";
/// `DEFAULT_SHELLS`: `_PATH_BSHELL "\0" _PATH_CSHELL`, used when the file is
/// missing, unreadable or lists no shell.
static DEFAULT_SHELLS: [u8; 17] = *b"/bin/sh\0/bin/csh\0";

/// glibc's `shellbuf` / `shellend` / `nextshell`.
struct Shells {
    /// `shellbuf`: the `malloc`ed copy of the file, or null.
    buf: *mut u8,
    /// Start of the shell list (`buf` or [`DEFAULT_SHELLS`]); null until
    /// initialised (glibc's `shellend == NULL`).
    region: *const u8,
    /// Length of `region`.
    len: usize,
    /// `nextshell`, as an offset into `region`.
    next: Option<usize>,
}

static SHELLS: SyncCell<Shells> = SyncCell::new(Shells {
    buf: null_mut(),
    region: core::ptr::null(),
    len: 0,
    next: None,
});

/// The shared state.
///
/// # Safety
///
/// The caller accepts glibc's `race:getusershell` contract: no concurrent calls.
unsafe fn shells() -> &'static mut Shells {
    // SAFETY: per the contract the state is not aliased.
    unsafe { &mut *SHELLS.as_ptr() }
}

impl Shells {
    /// The shell list as bytes.
    fn bytes(&self) -> &[u8] {
        if self.region.is_null() {
            return &[];
        }
        // SAFETY: `region` is `buf` (allocated for `len` bytes and owned until
        // `endusershell` or re-initialisation) or the static default list.
        unsafe { core::slice::from_raw_parts(self.region, self.len) }
    }

    /// Releases `buf` and forgets the list.
    fn reset(&mut self) {
        // SAFETY: `buf` is null or came from `malloc` and is dropped exactly once.
        unsafe { free(self.buf.cast()) };
        self.buf = null_mut();
        self.region = core::ptr::null();
        self.len = 0;
        self.next = None;
    }

    /// Falls back to the built-in list.
    fn use_defaults(&mut self) {
        self.region = DEFAULT_SHELLS.as_ptr();
        self.len = DEFAULT_SHELLS.len();
        self.next = Some(0);
    }

    /// glibc `init_shells`: reads `/etc/shells`, keeping only the shell names
    /// and zeroing every other byte.
    fn init(&mut self) {
        self.reset();
        // SAFETY: both strings are NUL-terminated literals.
        let fp = unsafe { fopen(PATH_SHELLS.as_ptr().cast(), c"rce".as_ptr()) };
        if fp.is_null() {
            self.use_defaults();
            return;
        }
        if let Some((buf, buflen)) = load(fp) {
            // SAFETY: `load` allocated `buflen` bytes at `buf`.
            let bytes = unsafe { core::slice::from_raw_parts_mut(buf, buflen) };
            keep_shell_names(bytes);
            if let Some(first) = bytes.iter().position(|&b| b == b'/') {
                self.buf = buf;
                self.region = buf;
                self.len = buflen;
                self.next = Some(first);
                // SAFETY: `fp` is open and closed once.
                let _ = unsafe { fclose(fp) };
                return;
            }
            // SAFETY: `buf` came from `malloc` in `load`.
            unsafe { free(buf.cast()) };
        }
        // SAFETY: `fp` is open and closed once.
        let _ = unsafe { fclose(fp) };
        self.use_defaults();
    }

    /// glibc `address_next_shell`.
    fn advance(&mut self) -> *mut c_char {
        let Some(cur) = self.next else {
            return null_mut();
        };
        let bytes = self.bytes();
        // `init` guarantees a NUL after every name.
        let next0 = cur
            + bytes[cur..]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(bytes.len() - cur);
        self.next = bytes[next0..]
            .iter()
            .position(|&b| b == b'/')
            .map(|i| next0 + i);
        self.region.wrapping_add(cur).cast_mut().cast()
    }
}

/// Reads all of `fp` into a new `malloc`ed buffer one byte longer than the
/// file, ending in `'\n'`. `None` if the size is unusable or a step fails.
fn load(fp: *mut crate::stdio::FILE) -> Option<(*mut u8, usize)> {
    let mut st = crate::sys::stat::stat::default();
    // SAFETY: `fp` is open; `st` is a writable local.
    if unsafe { crate::sys::stat::fstat(fileno(fp), &mut st) } == -1 {
        return None;
    }
    let size = usize::try_from(st.st_size).ok()?;
    if size < 2 || size > isize::MAX as usize - 1 {
        return None;
    }
    // One byte for the '\n' that ends the last line.
    let buflen = size + 1;
    let buf = malloc(buflen).cast::<u8>();
    if buf.is_null() {
        return None;
    }
    // SAFETY: `buf` is writable for `buflen` bytes; `fp` is open.
    let cnt = unsafe {
        buf.add(buflen - 1).write(b'\n');
        setbuf(fp, null_mut());
        fread(buf.cast(), 1, size, fp)
    };
    if cnt != size {
        // SAFETY: allocated above.
        unsafe { free(buf.cast()) };
        return None;
    }
    Some((buf, buflen))
}

/// The C locale's `isspace`.
fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// Zeroes everything on each line except the shell path: lines without a
/// `'/'` vanish, as do text before the `'/'`, comments and whatever follows
/// the first blank after the path.
fn keep_shell_names(bytes: &mut [u8]) {
    let top = bytes.len();
    let mut line_start = 0;
    while let Some(rel) = bytes[line_start..top].iter().position(|&b| b == b'\n') {
        let line_end = line_start + rel + 1;
        let line = &bytes[line_start..line_end];
        let discard = match line.iter().position(|&b| b == b'/') {
            None => line_start,
            Some(slash) => match line.iter().position(|&b| b == b'#') {
                Some(hash) if hash < slash => line_start + hash,
                _ => {
                    let slash = line_start + slash;
                    bytes[line_start..slash].fill(0);
                    let mut d = slash;
                    while d < line_end && bytes[d] != b'#' && !is_c_space(bytes[d]) {
                        d += 1;
                    }
                    d
                }
            },
        };
        bytes[discard..line_end].fill(0);
        line_start = line_end;
    }
}

/// Returns the next login shell, or null after the last (`getusershell(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getusershell() -> *mut c_char {
    // SAFETY: `race:getusershell` contract.
    let st = unsafe { shells() };
    if st.region.is_null() {
        st.init();
    }
    st.advance()
}

/// Rewinds the shell list (`setusershell(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setusershell() {
    // SAFETY: `race:getusershell` contract.
    let st = unsafe { shells() };
    if st.region.is_null() {
        st.init();
    } else if !st.buf.is_null() {
        st.next = st.bytes().iter().position(|&b| b == b'/');
    } else {
        st.next = Some(0);
    }
}

/// Releases the shell list (`endusershell(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endusershell() {
    // SAFETY: `race:getusershell` contract.
    unsafe { shells() }.reset();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_shell_paths() {
        let mut text = *b"# comment /bin/no\n  /bin/bash  # login\nfoo\n/bin/zsh\tx\nab#/bin/q\n";
        keep_shell_names(&mut text);
        let names: std::vec::Vec<&[u8]> = text
            .split(|&b| b == 0)
            .filter(|s| s.first() == Some(&b'/'))
            .collect();
        assert_eq!(names, [&b"/bin/bash"[..], &b"/bin/zsh"[..]]);
        // glibc wipes from the '#' only, leaving earlier non-path text behind.
        assert!(text.windows(2).any(|w| w == b"ab"));
    }
}
