//! glibc libio ABI surface (`_IO_*`) not covered by the public stdio aliases.

use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;

use crate::errno::{EINVAL, set_errno};
use crate::types::{off_t, size_t, ssize_t};

use super::{
    EOF, FILE, fflush, fgetc, fgetc_unlocked_inner, fputc, fseeko, ftello, pclose, popen, ungetc,
};
use crate::unistd::{SEEK_CUR, SEEK_END, SEEK_SET};

c_data_object! {
    /// Head of glibc's `_IO_list_all` chain; unused by purelibc (registry is private).
    #[allow(non_upper_case_globals)]
    pub static mut _IO_list_all: *mut FILE = zeroed(null_mut());
    strong = "_IO_list_all";
    weak = [];
}

c_data_object! {
    /// Placeholder file-jump table object (`_IO_file_jumps`).
    #[allow(non_upper_case_globals)]
    pub static mut _IO_file_jumps: [usize; 32] = zeroed([0usize; 32]);
    strong = "_IO_file_jumps";
    weak = [];
}

c_data_object! {
    /// Placeholder wide file-jump table object (`_IO_wfile_jumps`).
    #[allow(non_upper_case_globals)]
    pub static mut _IO_wfile_jumps: [usize; 32] = zeroed([0usize; 32]);
    strong = "_IO_wfile_jumps";
    weak = [];
}

/// Writes `n` copies of byte `c` to `fp` (`_IO_padn`).
///
/// # Safety
///
/// `fp` must be a valid open `FILE`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_padn(fp: *mut FILE, c: c_int, n: ssize_t) -> ssize_t {
    if fp.is_null() || n < 0 {
        return -1;
    }
    let mut written = 0isize;
    while written < n {
        // SAFETY: `fp` is valid per caller's contract.
        if unsafe { fputc(c, fp) } == EOF {
            break;
        }
        written += 1;
    }
    written
}

/// Reads up to `n` bytes from `fp` into `data` (`_IO_sgetn`).
///
/// # Safety
///
/// `fp` must be open; `data` must be writable for `n` bytes.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_sgetn(fp: *mut FILE, data: *mut c_void, n: size_t) -> size_t {
    if fp.is_null() || data.is_null() || n == 0 {
        return 0;
    }
    let mut got = 0usize;
    while got < n {
        // SAFETY: `fp` is valid; `data` has `n` writable bytes.
        let ch = unsafe { fgetc(fp) };
        if ch == EOF {
            break;
        }
        // SAFETY: `got < n`.
        unsafe {
            *data.cast::<u8>().add(got) = ch as u8;
        }
        got += 1;
    }
    got
}

/// Seeks on `fp` (`_IO_seekoff`). `mode` is ignored (glibc input/output hint).
///
/// # Safety
///
/// `fp` must be a valid open `FILE`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_seekoff(
    fp: *mut FILE,
    offset: off_t,
    dir: c_int,
    _mode: c_int,
) -> off_t {
    if fp.is_null() || !matches!(dir, SEEK_SET | SEEK_CUR | SEEK_END) {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: forwarded to `fseeko` / `ftello`.
    unsafe {
        if fseeko(fp, offset, dir) != 0 {
            return -1;
        }
        ftello(fp)
    }
}

/// Absolute seek on `fp` (`_IO_seekpos`).
///
/// # Safety
///
/// `fp` must be a valid open `FILE`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_seekpos(fp: *mut FILE, pos: off_t, mode: c_int) -> off_t {
    // SAFETY: absolute seek via `_IO_seekoff`.
    unsafe { _IO_seekoff(fp, pos, SEEK_SET, mode) }
}

/// Pushes `c` back onto `fp` (`_IO_sputbackc`).
///
/// # Safety
///
/// `fp` must be a valid open `FILE`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_sputbackc(fp: *mut FILE, c: c_int) -> c_int {
    // SAFETY: forwarded to `ungetc`.
    unsafe { ungetc(c, fp) }
}

/// Undoes the last get on `fp` when possible (`_IO_sungetc`).
///
/// # Safety
///
/// `fp` must be a valid open `FILE`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_sungetc(fp: *mut FILE) -> c_int {
    if fp.is_null() {
        return EOF;
    }
    // SAFETY: exclusive stream access under the FILE lock.
    unsafe {
        (*fp).lock();
        let f = &mut *fp;
        if f.rpos > 0 {
            f.rpos -= 1;
            // SAFETY: `f.rpos < f.rlen` after rewind into the read window.
            let ch = c_int::from(*f.buf.add(f.rpos));
            f.unlock();
            ch
        } else {
            f.unlock();
            EOF
        }
    }
}

/// Wide sputback stub (`_IO_sputbackwc`); returns `WEOF` (`0xffff_ffff`).
///
/// # Safety
///
/// `fp` must be a valid open `FILE` when non-null.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_sputbackwc(_fp: *mut FILE, _wc: u32) -> u32 {
    !0
}

/// Wide sungetc stub (`_IO_sungetwc`).
///
/// # Safety
///
/// `fp` must be a valid open `FILE` when non-null.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_sungetwc(_fp: *mut FILE) -> u32 {
    !0
}

/// Line reader used by glibc (`_IO_getline`).
///
/// # Safety
///
/// `fp` must be open; `buf` must be writable for `n` bytes.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_getline(
    fp: *mut FILE,
    buf: *mut c_char,
    n: size_t,
    delim: c_int,
    extract_delim: c_int,
) -> size_t {
    // SAFETY: forwarded to `_IO_getline_info`.
    unsafe { _IO_getline_info(fp, buf, n, delim, extract_delim, null_mut()) }
}

/// Line reader with EOF/error detail (`_IO_getline_info`).
///
/// # Safety
///
/// `fp` must be open; `buf` must be writable for `n` bytes; `eof` may be null.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_getline_info(
    fp: *mut FILE,
    buf: *mut c_char,
    n: size_t,
    delim: c_int,
    extract_delim: c_int,
    eof: *mut c_int,
) -> size_t {
    if fp.is_null() || buf.is_null() || n == 0 {
        return 0;
    }
    // SAFETY: lock and read under caller contract.
    unsafe {
        (*fp).lock();
        let f = &mut *fp;
        let keep = extract_delim != 0;
        let mut count = 0usize;
        let mut saw_eof = false;
        while count < n {
            let ch = fgetc_unlocked_inner(f);
            if ch == EOF {
                saw_eof = true;
                break;
            }
            if ch == delim {
                if keep {
                    *buf.add(count) = ch as c_char;
                    count += 1;
                }
                break;
            }
            *buf.add(count) = ch as c_char;
            count += 1;
        }
        (*fp).unlock();
        if !eof.is_null() {
            *eof = c_int::from(saw_eof);
        }
        count
    }
}

/// Opens a pipe stream (`_IO_proc_open`).
///
/// # Safety
///
/// See [`popen`].
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_proc_open(command: *const c_char, mode: *const c_char) -> *mut FILE {
    // SAFETY: forwarded to `popen`.
    unsafe { popen(command, mode) }
}

/// Closes a pipe stream (`_IO_proc_close`).
///
/// # Safety
///
/// See [`pclose`].
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_proc_close(fp: *mut FILE) -> c_int {
    // SAFETY: forwarded to `pclose`.
    unsafe { pclose(fp) }
}

/// No-op backup-area free (`_IO_free_backup_area`).
///
/// # Safety
///
/// `fp` must be a valid `FILE` when non-null.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_free_backup_area(_fp: *mut FILE) {}

/// No-op wide backup-area free (`_IO_free_wbackup_area`).
///
/// # Safety
///
/// `fp` must be a valid `FILE` when non-null.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_free_wbackup_area(_fp: *mut FILE) {}

/// Flushes `fp` then returns the next character (`_IO_default_uflow`).
///
/// # Safety
///
/// `fp` must be a valid open `FILE`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_default_uflow(fp: *mut FILE) -> c_int {
    // SAFETY: forwarded to `fgetc`.
    unsafe { fgetc(fp) }
}

/// Bulk read default (`_IO_default_xsgetn`).
///
/// # Safety
///
/// See [`_IO_sgetn`].
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_default_xsgetn(fp: *mut FILE, data: *mut c_void, n: size_t) -> size_t {
    // SAFETY: forwarded to `_IO_sgetn`.
    unsafe { _IO_sgetn(fp, data, n) }
}

/// Bulk write default (`_IO_default_xsputn`).
///
/// # Safety
///
/// `fp` must be open; `data` must be readable for `n` bytes.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_default_xsputn(
    fp: *mut FILE,
    data: *const c_void,
    n: size_t,
) -> size_t {
    if fp.is_null() || data.is_null() || n == 0 {
        return 0;
    }
    let mut put = 0usize;
    while put < n {
        // SAFETY: `data` has `n` readable bytes.
        let b = unsafe { *data.cast::<u8>().add(put) };
        // SAFETY: `fp` is valid.
        if unsafe { fputc(c_int::from(b), fp) } == EOF {
            break;
        }
        put += 1;
    }
    put
}

/// Default putback failure (`_IO_default_pbackfail`).
///
/// # Safety
///
/// `fp` must be a valid open `FILE`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_default_pbackfail(fp: *mut FILE, c: c_int) -> c_int {
    // SAFETY: forwarded to `ungetc`.
    unsafe { ungetc(c, fp) }
}

/// Default finish/cleanup (`_IO_default_finish`); flushes the stream.
///
/// # Safety
///
/// `fp` must be a valid open `FILE`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_default_finish(fp: *mut FILE, _dummy: c_int) {
    if !fp.is_null() {
        // SAFETY: flush under caller contract.
        let _ = unsafe { fflush(fp) };
    }
}

/// Default buffer allocate (`_IO_default_doallocate`); returns 1.
///
/// # Safety
///
/// `fp` must be a valid open `FILE`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_default_doallocate(_fp: *mut FILE) -> c_int {
    1
}

macro_rules! io_stub_void {
    ($($name:ident),+ $(,)?) => {
        $(
            /// Legacy libio stub.
            ///
            /// # Safety
            ///
            /// Pointer arguments follow the corresponding glibc libio contract.
            #[allow(non_snake_case)]
            #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
            pub unsafe extern "C" fn $name(_fp: *mut FILE) {}
        )+
    };
}

macro_rules! io_stub_int {
    ($($name:ident),+ $(,)?) => {
        $(
            /// Legacy libio stub returning `-1`.
            ///
            /// # Safety
            ///
            /// Pointer arguments follow the corresponding glibc libio contract.
            #[allow(non_snake_case)]
            #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
            pub unsafe extern "C" fn $name(_fp: *mut FILE) -> c_int {
                -1
            }
        )+
    };
}

io_stub_void! {
    _IO_unsave_markers,
    _IO_unsave_wmarkers,
    _IO_remove_marker,
    _IO_switch_to_get_mode,
    _IO_switch_to_wget_mode,
    _IO_switch_to_main_wget_area,
    _IO_switch_to_wbackup_area,
    _IO_link_in,
    _IO_un_link,
    _IO_doallocbuf,
    _IO_wdoallocbuf,
    _IO_file_init,
    _IO_file_finish,
    _IO_str_init_readonly,
    _IO_str_init_static,
    _IO_init_marker,
    _IO_init_wmarker,
    _IO_list_lock,
    _IO_list_unlock,
    _IO_list_resetlock,
}

io_stub_int! {
    _IO_adjust_column,
    _IO_adjust_wcolumn,
    _IO_do_write,
    _IO_wdo_write,
    _IO_file_attach,
    _IO_file_close,
    _IO_file_close_it,
    _IO_file_doallocate,
    _IO_file_fopen,
    _IO_file_open,
    _IO_file_overflow,
    _IO_file_read,
    _IO_file_seek,
    _IO_file_seekoff,
    _IO_file_setbuf,
    _IO_file_stat,
    _IO_file_sync,
    _IO_file_underflow,
    _IO_file_write,
    _IO_file_xsputn,
    _IO_str_overflow,
    _IO_str_pbackfail,
    _IO_str_seekoff,
    _IO_str_underflow,
    _IO_wdefault_doallocate,
    _IO_wdefault_finish,
    _IO_wdefault_pbackfail,
    _IO_wdefault_uflow,
    _IO_wdefault_xsgetn,
    _IO_wdefault_xsputn,
    _IO_wfile_overflow,
    _IO_wfile_seekoff,
    _IO_wfile_sync,
    _IO_wfile_underflow,
    _IO_wfile_xsputn,
    _IO_marker_delta,
    _IO_marker_difference,
    _IO_wmarker_delta,
    _IO_least_wmarker,
    _IO_seekmark,
    _IO_seekwmark,
    _IO_setb,
    _IO_wsetb,
    _IO_init,
}

/// Iterator begin over the open-file list (`_IO_iter_begin`); always null.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _IO_iter_begin() -> *mut FILE {
    null_mut()
}

/// Iterator end sentinel (`_IO_iter_end`).
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _IO_iter_end() -> *mut FILE {
    null_mut()
}

/// Next iterator step (`_IO_iter_next`); always null.
///
/// # Safety
///
/// `fp` is unused; provided for ABI compatibility.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_iter_next(_fp: *mut FILE) -> *mut FILE {
    null_mut()
}

/// Iterator file accessor (`_IO_iter_file`); returns `fp`.
///
/// # Safety
///
/// `fp` is returned unchanged.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_iter_file(fp: *mut FILE) -> *mut FILE {
    fp
}
