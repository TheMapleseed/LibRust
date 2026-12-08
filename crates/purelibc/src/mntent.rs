//! Mount-table file parsing (`<mntent.h>`).

use core::ffi::{CStr, c_char, c_int};
use core::ptr::{null, null_mut};

use purelibc_alloc::sync::Mutex;

use crate::errno::{EINVAL, ERANGE, set_errno};
use crate::ffi::SyncCell;
use crate::stdio::{EOF, FILE, fclose, fgets, fopen, fputs};
use crate::string::strstr;

/// Default filesystem table path.
pub const MNTTAB: *const c_char = c"/etc/fstab".as_ptr();
/// Default mounted filesystems table path.
pub const MOUNTED: *const c_char = c"/etc/mtab".as_ptr();

/// Parsed mount table entry (`struct mntent`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct mntent {
    /// Device / filesystem name.
    pub mnt_fsname: *mut c_char,
    /// Mount point directory.
    pub mnt_dir: *mut c_char,
    /// Filesystem type.
    pub mnt_type: *mut c_char,
    /// Mount options string.
    pub mnt_opts: *mut c_char,
    /// Dump frequency.
    pub mnt_freq: c_int,
    /// Pass number on parallel fsck.
    pub mnt_passno: c_int,
}

impl Default for mntent {
    fn default() -> Self {
        Self {
            mnt_fsname: null_mut(),
            mnt_dir: null_mut(),
            mnt_type: null_mut(),
            mnt_opts: null_mut(),
            mnt_freq: 0,
            mnt_passno: 0,
        }
    }
}

static GETMNTENT_LOCK: Mutex<()> = Mutex::new(());

/// Acquires getmntent state for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    GETMNTENT_LOCK.lock_raw();
}

/// Releases the lock acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold `GETMNTENT_LOCK` via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: caller holds `GETMNTENT_LOCK`.
    unsafe { GETMNTENT_LOCK.unlock_raw() };
}
static GETMNTENT_STRUCT: SyncCell<mntent> = SyncCell::new(mntent {
    mnt_fsname: null_mut(),
    mnt_dir: null_mut(),
    mnt_type: null_mut(),
    mnt_opts: null_mut(),
    mnt_freq: 0,
    mnt_passno: 0,
});
static GETMNTENT_BUF: SyncCell<[u8; 4096]> = SyncCell::new([0; 4096]);

/// Opens a mount description file (`setmntent(3)`).
///
/// # Safety
///
/// `filename` and `type_` must be valid NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setmntent(filename: *const c_char, type_: *const c_char) -> *mut FILE {
    // SAFETY: forwarded to `fopen`.
    unsafe { fopen(filename, type_) }
}

/// Closes a mount description stream (`endmntent(3)`).
///
/// # Safety
///
/// `streamp` must be a valid `FILE *` opened via `setmntent`, or null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn endmntent(streamp: *mut FILE) -> c_int {
    if !streamp.is_null() {
        // SAFETY: `streamp` is a live `FILE *`.
        unsafe { fclose(streamp) };
    }
    1
}

fn unescape_mnt_in_place(buf: &mut [u8], len: usize) -> usize {
    let mut r = 0usize;
    let mut w = 0usize;
    while r < len {
        if buf[r] == b'\\'
            && r + 3 < len
            && (b'0'..=b'3').contains(&buf[r + 1])
            && (b'0'..=b'7').contains(&buf[r + 2])
            && (b'0'..=b'7').contains(&buf[r + 3])
        {
            let v = ((buf[r + 1] - b'0') << 6) | ((buf[r + 2] - b'0') << 3) | (buf[r + 3] - b'0');
            buf[w] = v;
            w += 1;
            r += 4;
        } else {
            buf[w] = buf[r];
            w += 1;
            r += 1;
        }
    }
    w
}

fn parse_int_field(s: &[u8]) -> c_int {
    let mut acc: i64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            break;
        }
        acc = acc.saturating_mul(10).saturating_add(i64::from(b - b'0'));
    }
    acc as c_int
}

/// Reentrant mount entry reader (`getmntent_r(3)`).
///
/// # Safety
///
/// `streamp` must be a valid `FILE *`; `mntbuf` must be writable; `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getmntent_r(
    streamp: *mut FILE,
    mntbuf: *mut mntent,
    buf: *mut c_char,
    buflen: c_int,
) -> *mut mntent {
    if streamp.is_null() || mntbuf.is_null() || buf.is_null() || buflen <= 0 {
        set_errno(EINVAL);
        return null_mut();
    }
    let cap = buflen as usize;

    loop {
        // SAFETY: `buf` is writable for `cap` bytes and `streamp` is a valid `FILE *`.
        if unsafe { fgets(buf, buflen, streamp) }.is_null() {
            return null_mut();
        }
        // SAFETY: `fgets` wrote a NUL-terminated line inside `buf[..cap]`.
        let raw_line = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), cap) };
        let line_len = raw_line.iter().position(|&b| b == 0).unwrap_or(cap);
        if line_len == cap - 1 && line_len > 0 && raw_line[line_len - 1] != b'\n' {
            // Line truncated; check if buffer was too small.
            set_errno(ERANGE);
            return null_mut();
        }

        // Skip leading whitespace; ignore blank or comment lines.
        let mut idx = 0usize;
        while idx < line_len && matches!(raw_line[idx], b' ' | b'\t' | b'\r' | b'\n') {
            idx += 1;
        }
        if idx >= line_len || raw_line[idx] == b'#' {
            continue;
        }

        let mut fields = [(0usize, 0usize); 6];
        let mut nfields = 0usize;
        while nfields < 6 && idx < line_len {
            while idx < line_len && matches!(raw_line[idx], b' ' | b'\t' | b'\r' | b'\n') {
                idx += 1;
            }
            if idx >= line_len || raw_line[idx] == b'#' {
                break;
            }
            let start = idx;
            while idx < line_len && !matches!(raw_line[idx], b' ' | b'\t' | b'\r' | b'\n') {
                idx += 1;
            }
            fields[nfields] = (start, idx);
            nfields += 1;
        }

        if nfields == 0 {
            continue;
        }

        // NUL-terminate and unescape up to 4 string fields in-place inside `buf`.
        let mut ptrs: [*mut c_char; 4] = [null_mut(); 4];
        let mut empty_off = line_len;
        if empty_off >= cap {
            empty_off = cap - 1;
        }
        raw_line[empty_off] = 0;

        for fi in 0..4 {
            if fi < nfields {
                let (s, e) = fields[fi];
                let new_len = unescape_mnt_in_place(&mut raw_line[s..e], e - s);
                raw_line[s + new_len] = 0;
                // SAFETY: `s < cap`.
                ptrs[fi] = unsafe { buf.add(s) };
            } else {
                // SAFETY: `empty_off < cap`.
                ptrs[fi] = unsafe { buf.add(empty_off) };
            }
        }

        let freq = if nfields > 4 {
            let (s, e) = fields[4];
            parse_int_field(&raw_line[s..e])
        } else {
            0
        };
        let passno = if nfields > 5 {
            let (s, e) = fields[5];
            parse_int_field(&raw_line[s..e])
        } else {
            0
        };

        // SAFETY: `mntbuf` is writable.
        unsafe {
            *mntbuf = mntent {
                mnt_fsname: ptrs[0],
                mnt_dir: ptrs[1],
                mnt_type: ptrs[2],
                mnt_opts: ptrs[3],
                mnt_freq: freq,
                mnt_passno: passno,
            };
        }
        return mntbuf;
    }
}

/// Reads the next mount entry into static storage (`getmntent(3)`).
///
/// # Safety
///
/// `streamp` must be a valid `FILE *` opened with `setmntent`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getmntent(streamp: *mut FILE) -> *mut mntent {
    let _guard = GETMNTENT_LOCK.lock();
    let buf_ptr = GETMNTENT_BUF.as_ptr().cast::<c_char>();
    let st_ptr = GETMNTENT_STRUCT.as_ptr();
    // SAFETY: `streamp` forwarded; `st_ptr` and `buf_ptr` are valid and guarded by `GETMNTENT_LOCK`.
    unsafe { getmntent_r(streamp, st_ptr, buf_ptr, 4096) }
}

fn write_escaped_mnt(streamp: *mut FILE, s: *const c_char) -> bool {
    let mut out = [0u8; 512];
    let mut pos = 0usize;
    let bytes = if s.is_null() {
        b"".as_slice()
    } else {
        // SAFETY: caller guarantees valid C string.
        unsafe { CStr::from_ptr(s) }.to_bytes()
    };
    for &b in bytes {
        let esc: &[u8] = match b {
            b' ' => b"\\040",
            b'\t' => b"\\011",
            b'\n' => b"\\012",
            b'\\' => b"\\134",
            _ => {
                if pos + 1 >= out.len() {
                    out[pos] = 0;
                    // SAFETY: `out` is NUL-terminated.
                    if unsafe { fputs(out.as_ptr().cast(), streamp) } == EOF {
                        return false;
                    }
                    pos = 0;
                }
                out[pos] = b;
                pos += 1;
                continue;
            }
        };
        if pos + esc.len() >= out.len() {
            out[pos] = 0;
            // SAFETY: `out` is NUL-terminated.
            if unsafe { fputs(out.as_ptr().cast(), streamp) } == EOF {
                return false;
            }
            pos = 0;
        }
        out[pos..pos + esc.len()].copy_from_slice(esc);
        pos += esc.len();
    }
    if pos > 0 {
        out[pos] = 0;
        // SAFETY: `out` is NUL-terminated.
        if unsafe { fputs(out.as_ptr().cast(), streamp) } == EOF {
            return false;
        }
    }
    true
}

/// Appends a mount entry `mnt` to `streamp` (`addmntent(3)`).
///
/// # Safety
///
/// `streamp` must be a writable `FILE *`; `mnt` and its string fields must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn addmntent(streamp: *mut FILE, mnt: *const mntent) -> c_int {
    if streamp.is_null() || mnt.is_null() {
        return 1;
    }
    // SAFETY: `mnt` is non-null and readable.
    let m = unsafe { &*mnt };
    // SAFETY: `streamp` is a valid `FILE *`.
    if unsafe { crate::stdio::fseek(streamp, 0, crate::unistd::SEEK_END) } != 0 {
        return 1;
    }
    if !write_escaped_mnt(streamp, m.mnt_fsname) {
        return 1;
    }
    // SAFETY: static string `" "` and `streamp` valid.
    if unsafe { fputs(c" ".as_ptr(), streamp) } == EOF {
        return 1;
    }
    if !write_escaped_mnt(streamp, m.mnt_dir) {
        return 1;
    }
    // SAFETY: static string `" "` and `streamp` valid.
    if unsafe { fputs(c" ".as_ptr(), streamp) } == EOF {
        return 1;
    }
    if !write_escaped_mnt(streamp, m.mnt_type) {
        return 1;
    }
    // SAFETY: static string `" "` and `streamp` valid.
    if unsafe { fputs(c" ".as_ptr(), streamp) } == EOF {
        return 1;
    }
    if !write_escaped_mnt(streamp, m.mnt_opts) {
        return 1;
    }
    let mut tail = [0u8; 48];
    let n = purelibc_core::printf::format_to_slice(
        &mut tail,
        format_args!(" {} {}\n\0", m.mnt_freq, m.mnt_passno),
    );
    if n == 0 {
        return 1;
    }
    // SAFETY: `tail` is NUL-terminated.
    if unsafe { fputs(tail.as_ptr().cast(), streamp) } == EOF {
        return 1;
    }
    0
}

/// Checks whether mount options string contains option `opt` (`hasmntopt(3)`).
///
/// # Safety
///
/// `mnt` and `opt` must be valid pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn hasmntopt(mnt: *const mntent, opt: *const c_char) -> *mut c_char {
    if mnt.is_null() || opt.is_null() {
        return null_mut();
    }
    // SAFETY: `mnt` is readable; `mnt_opts` and `opt` are NUL-terminated.
    let opts = unsafe { (*mnt).mnt_opts };
    if opts.is_null() {
        return null_mut();
    }
    // SAFETY: `opt` is NUL-terminated.
    let opt_bytes = unsafe { CStr::from_ptr(opt) }.to_bytes();
    if opt_bytes.is_empty() {
        return opts;
    }
    let mut p = opts;
    loop {
        // SAFETY: `p` and `opt` are NUL-terminated.
        let hit = unsafe { strstr(p, opt) };
        if hit.is_null() {
            return null_mut();
        }
        // SAFETY: `hit >= opts` within the same NUL-terminated string.
        let at_start = hit == opts || unsafe { *hit.cast::<u8>().sub(1) } == b',';
        // SAFETY: `hit + opt_bytes.len()` points within or to NUL of `opts`.
        let next = unsafe { *hit.cast::<u8>().add(opt_bytes.len()) };
        let at_end = matches!(next, 0 | b',' | b'=');
        if at_start && at_end {
            return hit;
        }
        // SAFETY: `*hit != 0`.
        p = unsafe { hit.add(1) };
    }
}

const _: () = {
    let _ = null::<c_char>;
};

c_function_alias! {
    "__endmntent" => endmntent,
    "__getmntent_r" => getmntent_r,
    "__setmntent" => setmntent,
}
