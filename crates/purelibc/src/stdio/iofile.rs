//! glibc 2.44 public stream layout (`struct _IO_FILE`, `bits/types/struct_FILE.h`).
//!
//! C programs compiled against glibc's headers read and write these fields
//! directly: with optimisation enabled `getc_unlocked`, `putc_unlocked`,
//! `feof_unlocked` and `ferror_unlocked` expand to inline code that moves
//! `_IO_read_ptr` / `_IO_write_ptr` inside the published window and calls
//! `__uflow` / `__overflow` only when the window is exhausted. gnulib and other
//! portable code also inspect the buffer pointers and set the `_IO_EOF_SEEN` /
//! `_IO_ERR_SEEN` bits.
//!
//! Everything in this struct is therefore untrusted input to purelibc. The
//! stream's authoritative state lives in the private part of [`super::FILE`];
//! the public pointers are only read back after they have been checked against
//! the private bounds of the window that purelibc itself published. The layout
//! carries no function pointers, so overwriting it cannot redirect control
//! flow.

use core::ffi::{c_int, c_long, c_void};
use core::ptr::null_mut;

/// Magic number in the high half of `_flags` (`_IO_MAGIC`).
pub(crate) const IO_MAGIC: u32 = 0xFBAD_0000;
/// Buffer is owned by the caller (`_IO_USER_BUF`).
pub(crate) const IO_USER_BUF: u32 = 0x0001;
/// Stream is unbuffered (`_IO_UNBUFFERED`).
pub(crate) const IO_UNBUFFERED: u32 = 0x0002;
/// Reading is not allowed (`_IO_NO_READS`).
pub(crate) const IO_NO_READS: u32 = 0x0004;
/// Writing is not allowed (`_IO_NO_WRITES`).
pub(crate) const IO_NO_WRITES: u32 = 0x0008;
/// End-of-file indicator (`_IO_EOF_SEEN`).
pub(crate) const IO_EOF_SEEN: u32 = 0x0010;
/// Error indicator (`_IO_ERR_SEEN`).
pub(crate) const IO_ERR_SEEN: u32 = 0x0020;
/// Stream is on the list of open streams (`_IO_LINKED`).
pub(crate) const IO_LINKED: u32 = 0x0080;
/// Pushed-back characters are being read (`_IO_IN_BACKUP`).
pub(crate) const IO_IN_BACKUP: u32 = 0x0100;
/// Stream is line buffered (`_IO_LINE_BUF`).
pub(crate) const IO_LINE_BUF: u32 = 0x0200;
/// Stream is in write mode (`_IO_CURRENTLY_PUTTING`).
pub(crate) const IO_CURRENTLY_PUTTING: u32 = 0x0800;
/// Writes append (`_IO_IS_APPENDING`).
pub(crate) const IO_IS_APPENDING: u32 = 0x1000;
/// Stream is backed by a file descriptor (`_IO_IS_FILEBUF`).
pub(crate) const IO_IS_FILEBUF: u32 = 0x2000;

/// Unknown file offset (`_IO_pos_BAD`).
const IO_POS_BAD: i64 = -1;

/// glibc's `struct _IO_FILE` (LP64 layout, 216 bytes).
///
/// Field names follow glibc minus the `_IO_` / `_` prefixes. `_flags2:24`
/// and `_short_backupbuf[1]` share the `flags2` word.
#[repr(C)]
pub struct IoFile {
    pub(crate) flags: c_int,
    pub(crate) read_ptr: *mut u8,
    pub(crate) read_end: *mut u8,
    pub(crate) read_base: *mut u8,
    pub(crate) write_base: *mut u8,
    pub(crate) write_ptr: *mut u8,
    pub(crate) write_end: *mut u8,
    pub(crate) buf_base: *mut u8,
    pub(crate) buf_end: *mut u8,
    pub(crate) save_base: *mut u8,
    pub(crate) backup_base: *mut u8,
    pub(crate) save_end: *mut u8,
    pub(crate) markers: *mut c_void,
    pub(crate) chain: *mut c_void,
    pub(crate) fileno: c_int,
    pub(crate) flags2: c_int,
    pub(crate) old_offset: c_long,
    pub(crate) cur_column: u16,
    pub(crate) vtable_offset: i8,
    pub(crate) shortbuf: [u8; 1],
    pub(crate) lock: *mut c_void,
    pub(crate) offset: i64,
    pub(crate) codecvt: *mut c_void,
    pub(crate) wide_data: *mut c_void,
    pub(crate) freeres_list: *mut c_void,
    pub(crate) freeres_buf: *mut c_void,
    pub(crate) prevchain: *mut c_void,
    pub(crate) mode: c_int,
    pub(crate) unused3: c_int,
    pub(crate) total_written: u64,
    pub(crate) unused2: [u8; 12 * 4 - 5 * 8],
}

#[cfg(not(target_pointer_width = "64"))]
compile_error!("purelibc implements glibc's LP64 `struct _IO_FILE` layout only");

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<IoFile>() == 216);
    assert!(offset_of!(IoFile, flags) == 0);
    assert!(offset_of!(IoFile, read_ptr) == 8);
    assert!(offset_of!(IoFile, read_end) == 16);
    assert!(offset_of!(IoFile, read_base) == 24);
    assert!(offset_of!(IoFile, write_base) == 32);
    assert!(offset_of!(IoFile, write_ptr) == 40);
    assert!(offset_of!(IoFile, write_end) == 48);
    assert!(offset_of!(IoFile, buf_base) == 56);
    assert!(offset_of!(IoFile, buf_end) == 64);
    assert!(offset_of!(IoFile, save_base) == 72);
    assert!(offset_of!(IoFile, backup_base) == 80);
    assert!(offset_of!(IoFile, save_end) == 88);
    assert!(offset_of!(IoFile, markers) == 96);
    assert!(offset_of!(IoFile, chain) == 104);
    assert!(offset_of!(IoFile, fileno) == 112);
    assert!(offset_of!(IoFile, flags2) == 116);
    assert!(offset_of!(IoFile, old_offset) == 120);
    assert!(offset_of!(IoFile, cur_column) == 128);
    assert!(offset_of!(IoFile, vtable_offset) == 130);
    assert!(offset_of!(IoFile, shortbuf) == 131);
    assert!(offset_of!(IoFile, lock) == 136);
    assert!(offset_of!(IoFile, offset) == 144);
    assert!(offset_of!(IoFile, codecvt) == 152);
    assert!(offset_of!(IoFile, wide_data) == 160);
    assert!(offset_of!(IoFile, freeres_list) == 168);
    assert!(offset_of!(IoFile, freeres_buf) == 176);
    assert!(offset_of!(IoFile, prevchain) == 184);
    assert!(offset_of!(IoFile, mode) == 192);
    assert!(offset_of!(IoFile, unused3) == 196);
    assert!(offset_of!(IoFile, total_written) == 200);
    assert!(offset_of!(IoFile, unused2) == 208);
};

impl IoFile {
    /// A stream with no published buffer window: every inline access falls
    /// through to `__uflow` / `__overflow`.
    pub(crate) const fn new(fileno: c_int, flags: u32) -> Self {
        Self {
            flags: flags as c_int,
            read_ptr: null_mut(),
            read_end: null_mut(),
            read_base: null_mut(),
            write_base: null_mut(),
            write_ptr: null_mut(),
            write_end: null_mut(),
            buf_base: null_mut(),
            buf_end: null_mut(),
            save_base: null_mut(),
            backup_base: null_mut(),
            save_end: null_mut(),
            markers: null_mut(),
            chain: null_mut(),
            fileno,
            flags2: 0,
            old_offset: IO_POS_BAD as c_long,
            cur_column: 0,
            vtable_offset: 0,
            shortbuf: [0],
            lock: null_mut(),
            offset: IO_POS_BAD,
            codecvt: null_mut(),
            wide_data: null_mut(),
            freeres_list: null_mut(),
            freeres_buf: null_mut(),
            prevchain: null_mut(),
            mode: 0,
            unused3: 0,
            total_written: 0,
            unused2: [0; 12 * 4 - 5 * 8],
        }
    }

    /// Publishes an empty read window and an empty write window at `at`.
    pub(crate) fn close_windows(&mut self, at: *mut u8) {
        self.read_base = at;
        self.read_ptr = at;
        self.read_end = at;
        self.write_base = at;
        self.write_ptr = at;
        self.write_end = at;
    }
}

/// Terminates the process after the public part of a stream was found to
/// point outside the window purelibc published for it.
#[cold]
pub(crate) fn stream_corrupted() -> ! {
    const MSG: &[u8] = b"*** stdio stream corruption detected ***: terminated\n";
    // SAFETY: `MSG` is a valid readable buffer; the result is irrelevant on the
    // way to `abort`.
    let _ = unsafe {
        pure_syscall::syscall3(pure_syscall::nr::WRITE, 2, MSG.as_ptr() as usize, MSG.len())
    };
    crate::stdlib::abort()
}
