//! Standard buffered I/O (`<stdio.h>`).

pub mod ext;
pub(crate) mod fx;
pub mod iofile;
pub mod libio;
pub mod printf;
pub mod scanf;

use core::ffi::{CStr, c_char, c_int, c_long, c_uint, c_void};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use pure_syscall::{nr, syscall4, syscall5};
use purelibc_core::fcntl::{F_APPEND, F_READ, F_WRITE, parse_fopen_mode};

use crate::errno::{EBADF, EINVAL, EISDIR, ENOMEM, EOVERFLOW, ESPIPE, get_errno, set_errno};
use crate::fcntl::{
    AT_FDCWD, F_GETFD, F_GETFL, F_SETFD, F_SETFL, FD_CLOEXEC, O_APPEND, O_CLOEXEC, O_CREAT, O_EXCL,
    O_RDWR, O_TRUNC, fcntl, openat_raw,
};
use crate::ffi::{SyncCell, cstr};
use crate::malloc::{free, malloc, realloc};
use crate::string::memcpy;
use crate::sync::SpinLock;
use crate::types::{mbstate_t, off_t, size_t, ssize_t};
use crate::unistd::{
    SEEK_CUR, SEEK_END, SEEK_SET, close, gettid, lseek, read, rmdir, unlink, write,
};
use iofile::{
    IO_CURRENTLY_PUTTING, IO_EOF_SEEN, IO_ERR_SEEN, IO_IN_BACKUP, IO_IS_APPENDING, IO_IS_FILEBUF,
    IO_LINE_BUF, IO_LINKED, IO_MAGIC, IO_NO_READS, IO_NO_WRITES, IO_UNBUFFERED, IO_USER_BUF,
    IoFile,
};

/// End-of-file sentinel (`EOF`).
pub const EOF: c_int = -1;
/// Default stream buffer size (`BUFSIZ`).
pub const BUFSIZ: usize = 4096;
/// Fully buffered mode (`_IOFBF`).
pub const _IOFBF: c_int = 0;
/// Line buffered mode (`_IOLBF`).
pub const _IOLBF: c_int = 1;
/// Unbuffered mode (`_IONBF`).
pub const _IONBF: c_int = 2;

const F_EOF: u32 = 0x0010;
const F_ERR: u32 = 0x0020;
const F_PERM: u32 = 0x0040;
const F_OWNED_BUF: u32 = 0x0080;
const F_MEM: u32 = 0x0100;
const F_MEM_GROW: u32 = 0x0200;
const F_WMEM: u32 = 0x0400;
const F_COOKIE: u32 = 0x0800;
/// `fmemopen(NULL, …)` owns `mem_buf` until `fclose`. Distinct from
/// [`F_OWNED_BUF`] (stdio bounce buffer) so `setvbuf` cannot free content.
const F_MEM_OWNED: u32 = 0x1000;

/// Cookie I/O callbacks (`cookie_io_functions_t` / `_IO_cookie_io_functions_t`).
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct cookie_io_functions_t {
    /// Read up to `nbytes` into `buf`; return bytes read.
    pub read: Option<
        unsafe extern "C" fn(cookie: *mut c_void, buf: *mut c_char, nbytes: size_t) -> ssize_t,
    >,
    /// Write `nbytes` from `buf`; return bytes written (0 on error).
    pub write: Option<
        unsafe extern "C" fn(cookie: *mut c_void, buf: *const c_char, nbytes: size_t) -> ssize_t,
    >,
    /// Seek/tell via `*pos` and `whence`; return 0 on success.
    pub seek:
        Option<unsafe extern "C" fn(cookie: *mut c_void, pos: *mut off_t, whence: c_int) -> c_int>,
    /// Close the cookie; return 0 on success.
    pub close: Option<unsafe extern "C" fn(cookie: *mut c_void) -> c_int>,
}

impl cookie_io_functions_t {
    const fn empty() -> Self {
        Self {
            read: None,
            write: None,
            seek: None,
            close: None,
        }
    }
}

/// Stream position (`fpos_t` / `fpos64_t`, glibc `struct _G_fpos_t`).
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct fpos_t {
    /// File offset.
    pub __pos: off_t,
    /// Multibyte conversion state of a wide-oriented stream.
    pub __state: mbstate_t,
}

/// Must cover `FileScan` multi-byte unget (float/`inf`/`nan` rewind).
const UNGET_CAP: usize = 64;
const MAX_OPEN_FILES: usize = 256;

/// Buffered I/O stream (`FILE`).
///
/// Starts with glibc's public `struct _IO_FILE` ([`IoFile`]); the rest is
/// private to purelibc and is the authoritative stream state.
#[repr(C)]
pub struct FILE {
    io: IoFile,
    fd: c_int,
    flags: u32,
    buf_mode: c_int,
    last_op: u8, // 0 = none, 1 = read, 2 = write
    orient: i8,  // 0 = unbound, -1 = byte, 1 = wide
    unget_len: u8,
    unget: [u8; UNGET_CAP],
    buf: *mut u8,
    buf_cap: usize,
    rpos: usize,
    rlen: usize,
    wpos: usize,
    mem_buf: *mut u8,
    mem_len: usize,
    mem_cap: usize,
    mem_pos: usize,
    mem_user_bufp: *mut *mut c_char,
    mem_user_sizep: *mut size_t,
    cookie: *mut c_void,
    cookie_io: cookie_io_functions_t,
    lock_owner: AtomicI32,
    lock_depth: AtomicU32,
    /// Saved `pthread` cancel state while this thread owns the lock (depth 1).
    lock_cancel_prev: AtomicI32,
    /// Nesting depth of purelibc stdio operations on this stream. The public
    /// window is read back when it rises from 0 and republished when it
    /// returns to 0.
    op_depth: u32,
    /// Read window `[rpos, rlen)` is published in `io` starting at `pub_rpos`.
    pub_read: bool,
    /// Write window `[wpos, buf_cap)` is published in `io` starting at `pub_wpos`.
    pub_write: bool,
    pub_rpos: usize,
    pub_wpos: usize,
}

// SAFETY: `FILE` fields are synchronized via `flockfile`/`funlockfile` reentrant locks.
unsafe impl Sync for FILE {}

/// glibc `_flags` value describing a stream with private `flags`.
const fn public_flags(flags: u32, buf_mode: c_int, last_op: u8, user_buf: bool) -> u32 {
    let mut v = IO_MAGIC | IO_LINKED;
    if user_buf {
        v |= IO_USER_BUF;
    }
    if buf_mode == _IONBF {
        v |= IO_UNBUFFERED;
    } else if buf_mode == _IOLBF {
        v |= IO_LINE_BUF;
    }
    if (flags & F_READ) == 0 {
        v |= IO_NO_READS;
    }
    if (flags & F_WRITE) == 0 {
        v |= IO_NO_WRITES;
    }
    if (flags & F_EOF) != 0 {
        v |= IO_EOF_SEEN;
    }
    if (flags & F_ERR) != 0 {
        v |= IO_ERR_SEEN;
    }
    if last_op == 2 {
        v |= IO_CURRENTLY_PUTTING;
    }
    if (flags & F_APPEND) != 0 {
        v |= IO_IS_APPENDING;
    }
    if (flags & F_MEM) == 0 && (flags & F_COOKIE) == 0 {
        v |= IO_IS_FILEBUF;
    }
    v
}

impl FILE {
    const fn new_std(fd: c_int, flags: u32, buf_mode: c_int, buf: *mut u8, cap: usize) -> Self {
        Self {
            io: IoFile::new(fd, public_flags(flags, buf_mode, 0, false)),
            fd,
            flags: flags | F_PERM,
            buf_mode,
            last_op: 0,
            orient: 0,
            unget_len: 0,
            unget: [0; UNGET_CAP],
            buf,
            buf_cap: cap,
            rpos: 0,
            rlen: 0,
            wpos: 0,
            mem_buf: null_mut(),
            mem_len: 0,
            mem_cap: 0,
            mem_pos: 0,
            mem_user_bufp: null_mut(),
            mem_user_sizep: null_mut(),
            cookie: null_mut(),
            cookie_io: cookie_io_functions_t::empty(),
            lock_owner: AtomicI32::new(0),
            lock_depth: AtomicU32::new(0),
            lock_cancel_prev: AtomicI32::new(0),
            op_depth: 0,
            pub_read: false,
            pub_write: false,
            pub_rpos: 0,
            pub_wpos: 0,
        }
    }

    /// Begins a purelibc operation: takes back the window positions and
    /// indicator bits that inline C code may have changed.
    pub(crate) fn enter(&mut self) {
        if self.op_depth == 0 {
            self.absorb();
        }
        self.op_depth += 1;
    }

    /// Ends a purelibc operation: republishes the window for inline C code.
    pub(crate) fn leave(&mut self) {
        self.op_depth = self.op_depth.saturating_sub(1);
        if self.op_depth == 0 {
            self.publish();
        }
    }

    fn absorb(&mut self) {
        let base = self.buf.addr();
        if self.pub_read {
            let p = self.io.read_ptr.addr();
            if p < base + self.pub_rpos || p > base + self.rlen {
                iofile::stream_corrupted();
            }
            self.rpos = p - base;
        }
        if self.pub_write {
            let p = self.io.write_ptr.addr();
            if p < base + self.pub_wpos || p > base + self.buf_cap {
                iofile::stream_corrupted();
            }
            self.wpos = p - base;
        }
        let ind = (self.io.flags as u32) & (IO_EOF_SEEN | IO_ERR_SEEN);
        self.flags = (self.flags & !(F_EOF | F_ERR))
            | if ind & IO_EOF_SEEN != 0 { F_EOF } else { 0 }
            | if ind & IO_ERR_SEEN != 0 { F_ERR } else { 0 };
    }

    /// Writes the public view of the private state. Only byte-oriented,
    /// descriptor-backed buffered streams get non-empty windows; everything
    /// else is served through `__uflow` / `__overflow`.
    fn publish(&mut self) {
        let mem = (self.flags & F_MEM) != 0;
        let buffered = !mem && !self.buf.is_null() && self.buf_mode != _IONBF;
        let bytes = self.orient <= 0;
        self.io.flags = public_flags(
            self.flags,
            self.buf_mode,
            self.last_op,
            !(mem || self.buf.is_null() || (self.flags & F_OWNED_BUF) != 0),
        ) as c_int;
        self.io.fileno = self.fd;
        if self.unget_len > 0 {
            self.io.flags |= IO_IN_BACKUP as c_int;
        }
        self.io.mode = c_int::from(self.orient);
        self.io.lock = (&raw const self.lock_owner).cast_mut().cast();
        if !buffered {
            self.io.buf_base = null_mut();
            self.io.buf_end = null_mut();
            self.io.close_windows(null_mut());
            self.pub_read = false;
            self.pub_write = false;
            return;
        }
        let buf = self.buf;
        self.io.buf_base = buf;
        self.io.buf_end = buf.wrapping_add(self.buf_cap);
        self.io.close_windows(buf);
        self.pub_read = bytes
            && self.last_op == 1
            && self.unget_len == 0
            && (self.flags & (F_READ | F_EOF)) == F_READ
            && self.rpos <= self.rlen
            && self.rlen <= self.buf_cap;
        if self.pub_read {
            self.io.read_ptr = buf.wrapping_add(self.rpos);
            self.io.read_end = buf.wrapping_add(self.rlen);
            self.pub_rpos = self.rpos;
        }
        if self.last_op == 2 && self.wpos <= self.buf_cap {
            self.io.write_ptr = buf.wrapping_add(self.wpos);
            self.io.write_end = self.io.write_ptr;
        }
        self.pub_write = bytes
            && self.last_op == 2
            && self.buf_mode == _IOFBF
            && (self.flags & F_WRITE) != 0
            && self.wpos <= self.buf_cap;
        if self.pub_write {
            self.io.write_end = buf.wrapping_add(self.buf_cap);
            self.pub_wpos = self.wpos;
        }
    }

    /// Forgets any published window (fork child, where the operation that
    /// owned it no longer exists).
    fn reset_public(&mut self) {
        self.op_depth = 0;
        self.publish();
    }

    /// Locks the stream and begins an operation on it.
    pub(crate) fn lock(&mut self) {
        self.lock_raw();
        self.enter();
    }

    /// Ends an operation and unlocks the stream.
    pub(crate) fn unlock(&mut self) {
        self.leave();
        self.unlock_raw();
    }

    /// Whether the error indicator is set.
    pub(crate) fn has_error(&self) -> bool {
        (self.flags & F_ERR) != 0
    }

    /// Clears the error indicator and reports whether it was set, so a reader
    /// can tell a new error from an old one (glibc's `old_error` idiom).
    pub(crate) fn take_error(&mut self) -> bool {
        let old = self.has_error();
        self.flags &= !F_ERR;
        old
    }

    /// Sets the error indicator again if `old` (from [`FILE::take_error`]) was set.
    pub(crate) fn merge_error(&mut self, old: bool) {
        if old {
            self.flags |= F_ERR;
        }
    }

    /// Forces the error indicator on (glibc `fseterr_unlocked`).
    pub(crate) fn mark_error(&mut self) {
        self.flags |= F_ERR;
    }

    fn try_lock(&mut self) -> bool {
        if self.try_lock_raw() {
            self.enter();
            true
        } else {
            false
        }
    }

    fn lock_raw(&self) {
        let tid = gettid().max(1);
        if self.lock_owner.load(Ordering::Relaxed) == tid {
            self.lock_depth.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Keep the previous cancel state in a local until we own the lock.
        // Publishing into `lock_cancel_prev` while spinning would let a waiter
        // overwrite the owner's restore value (and a failed try_lock restore
        // the wrong thread's state).
        let prev = crate::pthread::cancel_disable_swap();
        while self
            .lock_owner
            .compare_exchange_weak(0, tid, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        self.lock_cancel_prev.store(prev, Ordering::Relaxed);
        self.lock_depth.store(1, Ordering::Relaxed);
    }

    fn try_lock_raw(&self) -> bool {
        let tid = gettid().max(1);
        if self.lock_owner.load(Ordering::Relaxed) == tid {
            self.lock_depth.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let prev = crate::pthread::cancel_disable_swap();
        if self
            .lock_owner
            .compare_exchange(0, tid, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            self.lock_cancel_prev.store(prev, Ordering::Relaxed);
            self.lock_depth.store(1, Ordering::Relaxed);
            true
        } else {
            crate::pthread::cancel_restore(prev);
            false
        }
    }

    fn unlock_raw(&self) {
        let depth = self.lock_depth.load(Ordering::Relaxed);
        if depth > 1 {
            self.lock_depth.store(depth - 1, Ordering::Relaxed);
            return;
        }
        // Capture cancel restore before releasing ownership so a waiter cannot
        // overwrite `lock_cancel_prev` first.
        let prev = self.lock_cancel_prev.load(Ordering::Relaxed);
        self.lock_depth.store(0, Ordering::Release);
        self.lock_owner.store(0, Ordering::Release);
        crate::pthread::cancel_restore(prev);
    }

    pub(crate) fn push_unget_byte(&mut self, b: u8) {
        if usize::from(self.unget_len) < UNGET_CAP {
            self.unget[usize::from(self.unget_len)] = b;
            self.unget_len += 1;
            self.last_op = 1;
        }
    }

    #[inline]
    pub(crate) fn ensure_byte_orient(&mut self) {
        if self.orient == 0 {
            self.orient = -1;
        }
    }

    #[inline]
    pub(crate) fn ensure_wide_orient(&mut self) {
        if self.orient == 0 {
            self.orient = 1;
        }
    }

    #[inline]
    pub(crate) fn set_orient(&mut self, mode: c_int) -> c_int {
        if self.orient == 0 && mode != 0 {
            self.orient = if mode > 0 { 1 } else { -1 };
        }
        c_int::from(self.orient)
    }

    #[inline]
    pub(crate) fn is_wmem(&self) -> bool {
        (self.flags & F_WMEM) != 0
    }
}

pub(crate) unsafe fn unget_wide_bytes_file(stream: *mut FILE, bytes: &[u8]) -> bool {
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        let f = &mut *stream;
        f.ensure_wide_orient();
        if usize::from(f.unget_len) + bytes.len() > UNGET_CAP {
            f.unlock();
            return false;
        }
        if f.last_op == 2 && flush_unlocked(f) != 0 {
            f.unlock();
            return false;
        }
        let mut i = bytes.len();
        while i > 0 {
            i -= 1;
            f.unget[usize::from(f.unget_len)] = bytes[i];
            f.unget_len += 1;
        }
        f.flags &= !F_EOF;
        f.last_op = 1;
        f.unlock();
        true
    }
}

static STDIN_BUF: SyncCell<[u8; BUFSIZ]> = SyncCell::new([0; BUFSIZ]);
static STDOUT_BUF: SyncCell<[u8; BUFSIZ]> = SyncCell::new([0; BUFSIZ]);

static STDIN_FILE: SyncCell<FILE> = SyncCell::new(FILE::new_std(
    0,
    F_READ,
    _IOFBF,
    STDIN_BUF.as_ptr().cast(),
    BUFSIZ,
));
static STDOUT_FILE: SyncCell<FILE> = SyncCell::new(FILE::new_std(
    1,
    F_WRITE,
    _IOLBF,
    STDOUT_BUF.as_ptr().cast(),
    BUFSIZ,
));
static STDERR_FILE: SyncCell<FILE> =
    SyncCell::new(FILE::new_std(2, F_WRITE, _IONBF, null_mut(), 0));

/// Standard input stream (`stdin`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut stdin: *mut FILE = STDIN_FILE.as_ptr();

/// Standard output stream (`stdout`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut stdout: *mut FILE = STDOUT_FILE.as_ptr();

/// Standard error stream (`stderr`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut stderr: *mut FILE = STDERR_FILE.as_ptr();

// glibc's `_IO_2_1_std{in,out,err}_` are the FILE objects themselves (not pointers).
// Legacy GLIBC_2.0 also exported `_IO_std{in,out,err}_` as the same objects.
#[cfg(feature = "export-symbols")]
core::arch::global_asm!(
    ".globl _IO_2_1_stdin_",
    ".set _IO_2_1_stdin_, {}",
    ".globl _IO_2_1_stdout_",
    ".set _IO_2_1_stdout_, {}",
    ".globl _IO_2_1_stderr_",
    ".set _IO_2_1_stderr_, {}",
    ".globl _IO_stdin_",
    ".set _IO_stdin_, {}",
    ".globl _IO_stdout_",
    ".set _IO_stdout_, {}",
    ".globl _IO_stderr_",
    ".set _IO_stderr_, {}",
    sym STDIN_FILE,
    sym STDOUT_FILE,
    sym STDERR_FILE,
    sym STDIN_FILE,
    sym STDOUT_FILE,
    sym STDERR_FILE,
);

struct StreamRegistry {
    slots: [usize; MAX_OPEN_FILES],
    len: usize,
}

impl StreamRegistry {
    const fn new() -> Self {
        Self {
            slots: [0; MAX_OPEN_FILES],
            len: 0,
        }
    }

    /// Registers `f`. Returns `false` when the table is full (caller must
    /// fail the open with `ENOMEM` rather than returning an untracked stream).
    fn try_register(&mut self, f: *mut FILE) -> bool {
        if self.len < MAX_OPEN_FILES {
            self.slots[self.len] = f as usize;
            self.len += 1;
            true
        } else {
            false
        }
    }

    fn unregister(&mut self, f: *mut FILE) {
        let addr = f as usize;
        for i in 0..self.len {
            if self.slots[i] == addr {
                self.slots[i] = self.slots[self.len - 1];
                self.len -= 1;
                return;
            }
        }
    }
}

static STREAMS: SpinLock<StreamRegistry> = SpinLock::new(StreamRegistry::new());

/// Acquires stdio process-wide locks for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    STREAMS.lock_raw();
    POPEN_PROCS.lock_raw();
}

/// Releases stdio locks acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold both locks via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: caller holds locks acquired by `lock_for_fork` (reverse order).
    unsafe {
        POPEN_PROCS.unlock_raw();
        STREAMS.unlock_raw();
    }
}

fn reset_file_lock(f: &mut FILE) {
    f.lock_depth.store(0, Ordering::Release);
    f.lock_owner.store(0, Ordering::Release);
    f.reset_public();
}

/// Clears inherited per-`FILE` lock ownership in the fork child (sole thread).
///
/// A stream locked by another thread at `fork` time would otherwise stay locked
/// by a tid that does not exist in the child (glibc resets these similarly).
pub(crate) fn reset_file_locks_after_fork() {
    // SAFETY: standard streams are never freed.
    unsafe {
        reset_file_lock(&mut *STDIN_FILE.as_ptr());
        reset_file_lock(&mut *STDOUT_FILE.as_ptr());
        reset_file_lock(&mut *STDERR_FILE.as_ptr());
    }
    let reg = STREAMS.lock();
    for &addr in reg.slots.iter().take(reg.len) {
        if addr == 0 {
            continue;
        }
        let f = core::ptr::with_exposed_provenance_mut::<FILE>(addr);
        // SAFETY: entry remains registered while `STREAMS` is held; child is sole thread.
        unsafe { reset_file_lock(&mut *f) };
    }
}

/// Flushes all open writable streams. Called by `fflush(NULL)` and `exit`.
///
/// Snapshots registered streams under `STREAMS`, then flushes **outside** that
/// spinlock so a blocking `write` on a pipe/socket cannot pin other threads in
/// a busy-spin on `fopen`/`fclose`. Each candidate is re-validated under
/// `STREAMS` held across a non-blocking `try_lock` on the `FILE`
/// (so `fclose`, which takes the `FILE` lock first, cannot free under us).
/// Multiple passes let mid-`fclose` / mid-I/O holders finish.
pub(crate) fn flush_all_streams() -> c_int {
    let mut rc = 0;
    // SAFETY: standard streams are always valid `FILE` objects (never freed).
    unsafe {
        if fflush(stdout) != 0 {
            rc = EOF;
        }
        if fflush(stderr) != 0 {
            rc = EOF;
        }
    }
    const MAX_PASSES: usize = 8;
    for pass in 0..MAX_PASSES {
        let mut snap = [0usize; MAX_OPEN_FILES];
        let mut snap_len = 0usize;
        {
            let reg = STREAMS.lock();
            for &addr in reg.slots.iter().take(reg.len) {
                if addr == 0 || snap_len >= MAX_OPEN_FILES {
                    continue;
                }
                let f = core::ptr::with_exposed_provenance_mut::<FILE>(addr);
                // SAFETY: entry remains registered while `STREAMS` is held.
                if unsafe { ((*f).flags & F_WRITE) == 0 } {
                    continue;
                }
                snap[snap_len] = addr;
                snap_len += 1;
            }
        }
        let mut missed = false;
        for &addr in snap[..snap_len].iter() {
            let f = {
                // Hold `STREAMS` across `try_lock` so `fclose` cannot unregister
                // and free between the membership check and the lock. `try_lock`
                // (never a blocking `lock`) avoids ABBA: `fclose` takes the
                // `FILE` lock first, then `STREAMS`.
                let reg = STREAMS.lock();
                let still = reg.slots.iter().take(reg.len).any(|&a| a == addr);
                if !still {
                    continue;
                }
                let f = core::ptr::with_exposed_provenance_mut::<FILE>(addr);
                // SAFETY: still registered under `STREAMS`; `try_lock` is non-blocking.
                if unsafe { !(*f).try_lock() } {
                    missed = true;
                    continue;
                }
                f
            };
            // `STREAMS` released; we hold the per-`FILE` lock so `fclose` cannot
            // free until we unlock (it unregisters only while holding this lock).
            // SAFETY: `f` locked above and still alive until we unlock.
            unsafe {
                if flush_unlocked(&mut *f) != 0 {
                    rc = EOF;
                }
                (*f).unlock();
            }
        }
        if !missed {
            break;
        }
        if pass + 1 < MAX_PASSES {
            let _ = crate::sched::sched_yield();
        }
    }
    rc
}

/// glibc's `_IO_unbuffer_all` step for one locked stream: a stream that has
/// been used (has an orientation) loses its buffer, and every stream is
/// fixed to byte orientation so the wide functions can no longer claim it.
fn unbuffer_locked(f: &mut FILE) {
    if f.buf_mode != _IONBF && f.orient != 0 {
        // Never free `mem_buf` here — memory-stream content is separate from
        // the stdio bounce buffer (`F_OWNED_BUF`).
        if (f.flags & F_OWNED_BUF) != 0 && !f.buf.is_null() && f.buf != f.mem_buf {
            // SAFETY: an owned bounce buffer came from `malloc`.
            unsafe { free(f.buf.cast()) };
            f.flags &= !F_OWNED_BUF;
        }
        f.buf = null_mut();
        f.buf_cap = 0;
        f.buf_mode = _IONBF;
        f.rpos = 0;
        f.rlen = 0;
        f.wpos = 0;
    }
    f.orient = -1;
}

/// Applies [`unbuffer_locked`] to the standard streams and every registered
/// stream, with the same lock discipline as [`flush_all_streams`].
fn unbuffer_all_streams() {
    // SAFETY: the standard stream pointers are set once at startup.
    for std_stream in unsafe { [stdin, stdout, stderr] } {
        // SAFETY: the standard streams are never freed.
        unsafe {
            (*std_stream).lock();
            unbuffer_locked(&mut *std_stream);
            (*std_stream).unlock();
        }
    }
    // Same retry discipline as [`flush_all_streams`]: a busy lock must not leave
    // a stream buffered across `fcloseall` / exit cleanup.
    loop {
        let mut snap = [0usize; MAX_OPEN_FILES];
        let mut snap_len = 0usize;
        {
            let reg = STREAMS.lock();
            for &addr in reg.slots.iter().take(reg.len) {
                if addr != 0 && snap_len < MAX_OPEN_FILES {
                    snap[snap_len] = addr;
                    snap_len += 1;
                }
            }
        }
        let mut missed = false;
        for &addr in &snap[..snap_len] {
            let f = {
                let reg = STREAMS.lock();
                if !reg.slots.iter().take(reg.len).any(|&a| a == addr) {
                    continue;
                }
                let f = core::ptr::with_exposed_provenance_mut::<FILE>(addr);
                // SAFETY: still registered under `STREAMS`; `try_lock` is non-blocking.
                if unsafe { !(*f).try_lock() } {
                    missed = true;
                    continue;
                }
                f
            };
            // SAFETY: `f` is locked above; `fclose` cannot free it until we unlock.
            unsafe {
                unbuffer_locked(&mut *f);
                (*f).unlock();
            }
        }
        if !missed {
            break;
        }
        let _ = crate::sched::sched_yield();
    }
}

/// GNU `fcloseall`: like glibc's `_IO_cleanup`, flushes every stream and then
/// unbuffers them (it does not close them). Returns 0, or `EOF` when a flush
/// failed.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fcloseall() -> c_int {
    let rc = flush_all_streams();
    unbuffer_all_streams();
    rc
}

/// Parses fopen mode string -> `(stream_flags, open_flags)`.
unsafe fn parse_mode(mode: *const c_char) -> Option<(u32, c_int)> {
    // SAFETY: `mode` is null or NUL-terminated per caller's contract.
    let m = unsafe { cstr(mode) }?;
    let parsed = parse_fopen_mode(m)?;
    Some((parsed.sflags, parsed.oflags))
}

unsafe fn write_all_fd(fd: c_int, mut buf: *const u8, mut len: usize) -> bool {
    while len > 0 {
        // SAFETY: `buf` has `len` readable bytes.
        let n = unsafe { write(fd, buf.cast(), len) };
        if n < 0 {
            if get_errno() == crate::errno::EINTR {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        // SAFETY: `0 < n <= len`.
        buf = unsafe { buf.add(n as usize) };
        len -= n as usize;
    }
    true
}

unsafe fn write_all_cookie(f: &FILE, mut buf: *const u8, mut len: usize) -> bool {
    let Some(write_fn) = f.cookie_io.write else {
        return false;
    };
    while len > 0 {
        // SAFETY: cookie write contract; `buf` has `len` readable bytes.
        let n = unsafe { write_fn(f.cookie, buf.cast(), len) };
        if n <= 0 {
            return false;
        }
        let n = n as usize;
        if n > len {
            return false;
        }
        // SAFETY: `0 < n <= len`.
        buf = unsafe { buf.add(n) };
        len -= n;
    }
    true
}

unsafe fn flush_unlocked(f: &mut FILE) -> c_int {
    if (f.flags & F_MEM) != 0 {
        if (f.flags & F_MEM_GROW) != 0 && !f.mem_user_bufp.is_null() {
            // `open_memstream` / `open_wmemstream`: publish current pointer and size.
            // High-water `mem_len` is the published size: seeking back and writing
            // must not shrink or NUL-clobber bytes still within the stream
            // (libc-test `memstream` expects "eq" after seek-to-0 + overwrite).
            // Seek past end may leave `mem_pos` beyond `mem_cap`; grow and
            // zero-fill **before** advancing `mem_len` / writing the terminator
            // so a failed realloc never leaves `mem_len > mem_cap`.
            // SAFETY: caller pointers from `open_[w]memstream` remain valid until close.
            unsafe {
                if (f.flags & F_WMEM) != 0 {
                    let publish = f.mem_len.max(f.mem_pos);
                    let need = publish.saturating_add(4);
                    if !mem_ensure_cap(f, need) {
                        return EOF;
                    }
                    if f.mem_pos > f.mem_len {
                        crate::string::memset(
                            f.mem_buf.add(f.mem_len).cast(),
                            0,
                            f.mem_pos - f.mem_len,
                        );
                    }
                    f.mem_len = publish;
                    core::ptr::copy_nonoverlapping([0u8; 4].as_ptr(), f.mem_buf.add(f.mem_len), 4);
                    *f.mem_user_bufp = f.mem_buf.cast();
                    if !f.mem_user_sizep.is_null() {
                        *f.mem_user_sizep = f.mem_len / 4;
                    }
                } else {
                    let publish = f.mem_len.max(f.mem_pos);
                    let need = publish.saturating_add(1);
                    if !mem_ensure_cap(f, need) {
                        return EOF;
                    }
                    if f.mem_pos > f.mem_len {
                        crate::string::memset(
                            f.mem_buf.add(f.mem_len).cast(),
                            0,
                            f.mem_pos - f.mem_len,
                        );
                    }
                    f.mem_len = publish;
                    // NUL immediately after the high-water mark.
                    *f.mem_buf.add(f.mem_len) = 0;
                    *f.mem_user_bufp = f.mem_buf.cast();
                    if !f.mem_user_sizep.is_null() {
                        *f.mem_user_sizep = f.mem_len;
                    }
                }
            }
        }
        f.wpos = 0;
        return 0;
    }

    if f.last_op == 2 && f.wpos > 0 {
        // SAFETY: `f.buf` has `f.wpos` valid buffered bytes for cookie or fd write.
        let ok = unsafe {
            if (f.flags & F_COOKIE) != 0 {
                write_all_cookie(f, f.buf, f.wpos)
            } else {
                write_all_fd(f.fd, f.buf, f.wpos)
            }
        };
        f.wpos = 0;
        if !ok {
            f.flags |= F_ERR;
            return EOF;
        }
    } else if f.last_op == 1 {
        let unread = f.rlen - f.rpos + usize::from(f.unget_len);
        if unread > 0 {
            // Prefer rewinding so a later reader of the same fd sees unread
            // bytes. On non-seekable fds (pipes/sockets) Linux/`fflush(3)`
            // discards the buffered input — failing with `ESPIPE` would break
            // `pclose` after `fgets` left a newline in the buffer.
            if (f.flags & F_COOKIE) != 0 {
                if let Some(seek_fn) = f.cookie_io.seek {
                    let mut pos = -(unread as off_t);
                    // SAFETY: cookie seek with relative rewind of unread bytes.
                    if unsafe { seek_fn(f.cookie, &raw mut pos, SEEK_CUR) } != 0 {
                        let err = get_errno();
                        if err != ESPIPE && err != EINVAL {
                            f.flags |= F_ERR;
                            return EOF;
                        }
                    }
                }
            } else if f.fd >= 0 && lseek(f.fd, -(unread as off_t), SEEK_CUR) < 0 {
                let err = get_errno();
                if err != ESPIPE && err != EINVAL {
                    f.flags |= F_ERR;
                    return EOF;
                }
            }
        }
        f.rpos = 0;
        f.rlen = 0;
        f.unget_len = 0;
    }
    0
}

unsafe fn ensure_buf(f: &mut FILE) {
    if f.buf.is_null() && f.buf_mode != _IONBF && (f.flags & F_MEM) == 0 {
        let p = malloc(BUFSIZ).cast::<u8>();
        if !p.is_null() {
            f.buf = p;
            f.buf_cap = BUFSIZ;
            f.flags |= F_OWNED_BUF;
        } else {
            f.buf_mode = _IONBF;
        }
    }
}

unsafe fn mem_ensure_cap(f: &mut FILE, need: usize) -> bool {
    if need <= f.mem_cap {
        return true;
    }
    if (f.flags & F_MEM_GROW) == 0 {
        return false;
    }
    let new_cap = (f.mem_cap * 2).max(need + 1).max(64);
    // SAFETY: `f.mem_buf` is null or allocated via `malloc`/`realloc`.
    let new_p = unsafe { realloc(f.mem_buf.cast(), new_cap) }.cast::<u8>();
    if new_p.is_null() {
        f.flags |= F_ERR;
        return false;
    }
    // Zero-fill newly exposed capacity so gaps from `fseek` stay NUL-padded per POSIX.
    let zero_len = new_cap - f.mem_cap;
    // SAFETY: `new_p.add(f.mem_cap)` has `zero_len` writable bytes.
    unsafe {
        crate::string::memset(new_p.add(f.mem_cap).cast(), 0, zero_len);
    }
    f.mem_buf = new_p;
    f.mem_cap = new_cap;
    true
}

/// Reads a single byte from locked `f` (`fgetc_unlocked`).
pub(crate) unsafe fn fgetc_unlocked_inner(f: &mut FILE) -> c_int {
    if (f.flags & F_READ) == 0 {
        f.flags |= F_ERR;
        set_errno(EBADF);
        return EOF;
    }
    if f.unget_len > 0 {
        f.unget_len -= 1;
        f.flags &= !F_EOF;
        f.last_op = 1;
        return c_int::from(f.unget[usize::from(f.unget_len)]);
    }
    // EOF is sticky until `clearerr`, `fseek`, `rewind` or `ungetc` clears the indicator
    // (glibc 2.28+). Do not touch the descriptor again while it is set, otherwise bytes that
    // arrive later are consumed and lost before the caller has cleared the indicator.
    if (f.flags & F_EOF) != 0 {
        return EOF;
    }
    if (f.flags & F_MEM) != 0 {
        if f.mem_pos >= f.mem_len {
            f.flags |= F_EOF;
            return EOF;
        }
        // SAFETY: `f.mem_pos < f.mem_len <= f.mem_cap`.
        let b = unsafe { *f.mem_buf.add(f.mem_pos) };
        f.mem_pos += 1;
        f.last_op = 1;
        return c_int::from(b);
    }
    // SAFETY: `f` is locked; flushes pending write buffer before switching to read.
    if f.last_op == 2 && unsafe { flush_unlocked(f) } != 0 {
        return EOF;
    }
    f.last_op = 1;
    // SAFETY: `f` is locked and not memory-backed.
    unsafe { ensure_buf(f) };
    if f.rpos < f.rlen {
        // SAFETY: `f.rpos < f.rlen <= f.buf_cap`.
        let b = unsafe { *f.buf.add(f.rpos) };
        f.rpos += 1;
        return c_int::from(b);
    }
    if f.buf_mode == _IONBF || f.buf.is_null() {
        let mut byte = 0u8;
        loop {
            let n = if (f.flags & F_COOKIE) != 0 {
                let Some(read_fn) = f.cookie_io.read else {
                    f.flags |= F_ERR;
                    set_errno(EBADF);
                    return EOF;
                };
                // SAFETY: cookie read into one stack byte.
                unsafe { read_fn(f.cookie, (&raw mut byte).cast(), 1) }
            } else {
                // SAFETY: `byte` is 1 writable byte.
                unsafe { read(f.fd, (&raw mut byte).cast(), 1) }
            };
            if n < 0 {
                if (f.flags & F_COOKIE) == 0 && get_errno() == crate::errno::EINTR {
                    continue;
                }
                f.flags |= F_ERR;
                return EOF;
            }
            if n == 0 {
                f.flags |= F_EOF;
                return EOF;
            }
            return c_int::from(byte);
        }
    }
    loop {
        let n = if (f.flags & F_COOKIE) != 0 {
            let Some(read_fn) = f.cookie_io.read else {
                f.flags |= F_ERR;
                set_errno(EBADF);
                return EOF;
            };
            // SAFETY: cookie read into the stream buffer.
            unsafe { read_fn(f.cookie, f.buf.cast(), f.buf_cap) }
        } else {
            // SAFETY: `f.buf` is writable for `f.buf_cap` bytes.
            unsafe { read(f.fd, f.buf.cast(), f.buf_cap) }
        };
        if n < 0 {
            if (f.flags & F_COOKIE) == 0 && get_errno() == crate::errno::EINTR {
                continue;
            }
            f.flags |= F_ERR;
            return EOF;
        }
        if n == 0 {
            f.rpos = 0;
            f.rlen = 0;
            f.flags |= F_EOF;
            return EOF;
        }
        // Cookie callbacks can lie; never publish a length past the buffer.
        if (n as usize) > f.buf_cap {
            f.flags |= F_ERR;
            set_errno(EINVAL);
            return EOF;
        }
        f.rpos = 1;
        f.rlen = n as usize;
        // SAFETY: `n >= 1`, so byte 0 is valid.
        return c_int::from(unsafe { *f.buf });
    }
}

/// Writes a single byte to locked `f` (`fputc_unlocked`).
pub(crate) unsafe fn fputc_unlocked_inner(f: &mut FILE, c: c_int) -> c_int {
    let byte = c as u8;
    if (f.flags & F_WRITE) == 0 {
        f.flags |= F_ERR;
        set_errno(EBADF);
        return EOF;
    }
    if (f.flags & F_MEM) != 0 {
        if (f.flags & F_APPEND) != 0 {
            f.mem_pos = f.mem_len;
        }
        let pos = f.mem_pos;
        if (f.flags & F_MEM_GROW) != 0 {
            // Need room for the byte and a trailing NUL (open_memstream contract).
            // SAFETY: `f` is a growable memory stream.
            if !unsafe { mem_ensure_cap(f, pos + 2) } {
                return EOF;
            }
            if pos > f.mem_len {
                // Zero the seek gap before writing.
                // SAFETY: `mem_len..pos` is inside the grown buffer.
                unsafe {
                    crate::string::memset(f.mem_buf.add(f.mem_len).cast(), 0, pos - f.mem_len);
                }
            }
            // SAFETY: `pos + 1 < f.mem_cap` after ensure.
            unsafe { *f.mem_buf.add(pos) = byte };
            f.mem_pos = pos + 1;
            if f.mem_pos > f.mem_len {
                f.mem_len = f.mem_pos;
            }
            // SAFETY: spare byte reserved above.
            unsafe { *f.mem_buf.add(f.mem_len) = 0 };
            return c_int::from(byte);
        } else {
            if pos >= f.mem_cap {
                f.flags |= F_ERR;
                set_errno(crate::errno::ENOSPC);
                return EOF;
            }
            // SAFETY: `pos < f.mem_cap`.
            unsafe { *f.mem_buf.add(pos) = byte };
            f.mem_pos = pos + 1;
            if f.mem_pos > f.mem_len {
                f.mem_len = f.mem_pos;
            }
            if f.mem_pos < f.mem_cap {
                // SAFETY: NUL-terminate when room exists.
                unsafe { *f.mem_buf.add(f.mem_pos) = 0 };
            }
            return c_int::from(byte);
        }
    }

    if f.last_op == 1 {
        // SAFETY: `f` is locked; discards/resyncs unread buffer on mode switch.
        let _ = unsafe { flush_unlocked(f) };
    }
    f.last_op = 2;
    // SAFETY: `f` is locked and non-memory-backed.
    unsafe { ensure_buf(f) };

    if f.buf_mode == _IONBF || f.buf.is_null() {
        let ok = if (f.flags & F_COOKIE) != 0 {
            // SAFETY: cookie write of one buffered byte.
            unsafe { write_all_cookie(f, &byte, 1) }
        } else {
            // SAFETY: `byte` is 1 readable stack byte.
            unsafe { write_all_fd(f.fd, &byte, 1) }
        };
        if !ok {
            f.flags |= F_ERR;
            return EOF;
        }
        return c_int::from(byte);
    }

    // SAFETY: `f` is locked; flushes full buffer before appending `byte`.
    if f.wpos >= f.buf_cap && unsafe { flush_unlocked(f) } != 0 {
        return EOF;
    }
    // SAFETY: `f.wpos < f.buf_cap`.
    unsafe { *f.buf.add(f.wpos) = byte };
    f.wpos += 1;

    if f.wpos == f.buf_cap || (f.buf_mode == _IOLBF && byte == b'\n') {
        // SAFETY: `f` is locked; flushes when full or line-buffered on newline.
        let flush_err = unsafe { flush_unlocked(f) };
        if flush_err != 0 {
            return EOF;
        }
    }
    c_int::from(byte)
}

/// Acquires the recursive lock on `stream` (`flockfile`).
///
/// # Safety
///
/// `stream` must point to a valid open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn flockfile(stream: *mut FILE) {
    if !stream.is_null() {
        // SAFETY: `stream` is valid per caller's contract.
        unsafe { (*stream).lock_raw() };
    }
}

/// Tries to acquire the recursive lock on `stream` (`ftrylockfile`). Returns `0` on success.
///
/// # Safety
///
/// `stream` must point to a valid open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ftrylockfile(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return -1;
    }
    // SAFETY: `stream` is valid per caller's contract.
    if unsafe { (*stream).try_lock_raw() } {
        0
    } else {
        -1
    }
}

/// Releases the recursive lock on `stream` (`funlockfile`).
///
/// # Safety
///
/// `stream` must be locked by the calling thread.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn funlockfile(stream: *mut FILE) {
    if !stream.is_null() {
        // SAFETY: `stream` is locked by caller.
        unsafe { (*stream).unlock_raw() };
    }
}

/// Wraps an already-open descriptor `fd` in a `FILE` stream (`fdopen(3)`).
///
/// # Safety
///
/// `mode` must be a valid NUL-terminated mode string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fdopen(fd: c_int, mode: *const c_char) -> *mut FILE {
    if fd < 0 {
        set_errno(EBADF);
        return null_mut();
    }
    // SAFETY: `mode` is NUL-terminated.
    let Some((sflags, oflags)) = (unsafe { parse_mode(mode) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    if (sflags & F_APPEND) != 0 {
        // SAFETY: `F_GETFL` takes no extra args.
        let fl = unsafe { fcntl(fd, F_GETFL) };
        if fl < 0 {
            return null_mut();
        }
        if (fl & O_APPEND) == 0 {
            // Fail closed: do not advertise append mode the FD does not have.
            // SAFETY: `F_SETFL` takes one `c_int`.
            if unsafe { fcntl(fd, F_SETFL, fl | O_APPEND) } < 0 {
                return null_mut();
            }
        }
    }
    // Mode `e` means close-on-exec; `fdopen` must honor it the same as `fopen`.
    if (oflags & O_CLOEXEC) != 0 {
        // SAFETY: `F_SETFD` takes one `c_int`.
        if unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } < 0 {
            return null_mut();
        }
    }
    let mem = malloc(core::mem::size_of::<FILE>()).cast::<FILE>();
    if mem.is_null() {
        set_errno(ENOMEM);
        return null_mut();
    }
    // SAFETY: `mem` is writable for one `FILE`.
    unsafe {
        core::ptr::write(
            mem,
            FILE::new_std(fd, sflags & !F_PERM, _IOFBF, null_mut(), 0),
        );
        (*mem).flags &= !F_PERM;
    }
    if !STREAMS.lock().try_register(mem) {
        // SAFETY: `fd` stays with the caller on `fdopen` failure (POSIX); free
        // only the unused `FILE` allocation.
        // SAFETY: `mem` is the unused `malloc` block from above.
        unsafe { free(mem.cast()) };
        set_errno(ENOMEM);
        return null_mut();
    }
    mem
}

/// Opens file `pathname` with `mode` (`fopen(3)`).
///
/// # Safety
///
/// `pathname` and `mode` must point to NUL-terminated C strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fopen(pathname: *const c_char, mode: *const c_char) -> *mut FILE {
    if pathname.is_null() || mode.is_null() {
        set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `mode` is NUL-terminated.
    let Some((sflags, oflags)) = (unsafe { parse_mode(mode) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    // SAFETY: `pathname` is NUL-terminated.
    let fd = unsafe { openat_raw(AT_FDCWD, pathname, oflags, 0o666) };
    if fd < 0 {
        return null_mut();
    }
    let mem = malloc(core::mem::size_of::<FILE>()).cast::<FILE>();
    if mem.is_null() {
        // SAFETY: `fd` was opened above and failed to wrap in a stream.
        let _ = unsafe { close(fd) };
        set_errno(ENOMEM);
        return null_mut();
    }
    // SAFETY: `mem` is freshly allocated and writable.
    unsafe {
        core::ptr::write(
            mem,
            FILE::new_std(fd, sflags & !F_PERM, _IOFBF, null_mut(), 0),
        );
        (*mem).flags &= !F_PERM;
    }
    if !STREAMS.lock().try_register(mem) {
        // SAFETY: `fd` opened above; stream never published.
        let _ = unsafe { close(fd) };
        // SAFETY: `mem` is the unused `malloc` block from above.
        unsafe { free(mem.cast()) };
        set_errno(ENOMEM);
        return null_mut();
    }
    mem
}

/// 64-bit alias (`fopen64`).
///
/// # Safety
///
/// See [`fopen`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fopen64(pathname: *const c_char, mode: *const c_char) -> *mut FILE {
    // SAFETY: forwarded to `fopen`.
    unsafe { fopen(pathname, mode) }
}

/// Reopens `stream` on `pathname` with `mode` (`freopen(3)`).
///
/// # Safety
///
/// `mode` must be NUL-terminated; `stream` must be a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn freopen(
    pathname: *const c_char,
    mode: *const c_char,
    stream: *mut FILE,
) -> *mut FILE {
    if stream.is_null() || mode.is_null() {
        set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `mode` is NUL-terminated.
    let Some((sflags, oflags)) = (unsafe { parse_mode(mode) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    // SAFETY: `stream` is valid per caller's contract.
    unsafe { (*stream).lock() };
    // SAFETY: stream locked.
    let f = unsafe { &mut *stream };
    // SAFETY: `f` is locked; flushes pending writes before reopening.
    let _ = unsafe { flush_unlocked(f) };
    f.unget_len = 0;
    f.rpos = 0;
    f.rlen = 0;
    f.last_op = 0;
    // Open / attribute updates first. Cookie and memory teardown run only after
    // success so a failed `freopen` leaves the prior association usable.
    if !pathname.is_null() {
        // Keep the stream on its original descriptor number (glibc/musl):
        // close-then-open can move stdout/stderr off 1/2 and leave the old
        // slot free for a later open. Open first, then relocate onto `old_fd`.
        let old_fd = f.fd;
        // SAFETY: `pathname` is NUL-terminated.
        let new_fd = unsafe { openat_raw(AT_FDCWD, pathname, oflags, 0o666) };
        if new_fd < 0 {
            f.unlock();
            return null_mut();
        }
        if old_fd >= 0 {
            if new_fd != old_fd {
                // `dup2` clears `FD_CLOEXEC`; use `dup3` so mode `e` keeps it.
                let dup_flags = if (oflags & O_CLOEXEC) != 0 {
                    O_CLOEXEC
                } else {
                    0
                };
                if crate::unistd::dup3(new_fd, old_fd, dup_flags) < 0 {
                    // SAFETY: `new_fd` was opened above and is not the stream fd.
                    let _ = unsafe { close(new_fd) };
                    f.unlock();
                    return null_mut();
                }
                // SAFETY: spare descriptor from `open`.
                let _ = unsafe { close(new_fd) };
            }
            f.fd = old_fd;
        } else {
            f.fd = new_fd;
        }
    } else if f.fd >= 0 {
        // Null pathname: same descriptor, update open-file status to match mode.
        // Fail closed on attribute errors so the stream does not advertise a mode
        // the descriptor does not actually have.
        // SAFETY: `F_GETFL` takes no extra args.
        let fl = unsafe { fcntl(f.fd, F_GETFL) };
        if fl < 0 {
            f.unlock();
            return null_mut();
        }
        let mut nfl = fl;
        if (oflags & O_APPEND) != 0 {
            nfl |= O_APPEND;
        } else {
            nfl &= !O_APPEND;
        }
        if nfl != fl {
            // SAFETY: `F_SETFL` takes one `c_int`.
            if unsafe { fcntl(f.fd, F_SETFL, nfl) } < 0 {
                f.unlock();
                return null_mut();
            }
        }
        // SAFETY: `F_GETFD` takes no extra args.
        let fdflags = unsafe { fcntl(f.fd, F_GETFD) };
        if fdflags < 0 {
            f.unlock();
            return null_mut();
        }
        let want_cloexec = (oflags & O_CLOEXEC) != 0;
        let have_cloexec = (fdflags & FD_CLOEXEC) != 0;
        if want_cloexec != have_cloexec {
            let new_fdflags = if want_cloexec {
                fdflags | FD_CLOEXEC
            } else {
                fdflags & !FD_CLOEXEC
            };
            // SAFETY: `F_SETFD` takes one `c_int`.
            if unsafe { fcntl(f.fd, F_SETFD, new_fdflags) } < 0 {
                f.unlock();
                return null_mut();
            }
        }
        if (oflags & O_TRUNC) != 0 {
            // `"w"` / `"w+"` truncate the existing open file (glibc/musl).
            if crate::unistd::ftruncate(f.fd, 0) != 0 {
                f.unlock();
                return null_mut();
            }
        }
    }
    // Success path: tear down prior cookie / memory associations.
    if (f.flags & F_COOKIE) != 0 {
        if let Some(close_fn) = f.cookie_io.close {
            // SAFETY: cookie close under stream lock before dissociation.
            let _ = unsafe { close_fn(f.cookie) };
        }
        f.cookie = null_mut();
        f.cookie_io = cookie_io_functions_t::empty();
    }
    if (f.flags & F_MEM_OWNED) != 0 && !f.mem_buf.is_null() {
        // SAFETY: `fmemopen(NULL)` buffer owned until dissociation.
        unsafe { free(f.mem_buf.cast()) };
        f.mem_buf = null_mut();
    } else if (f.flags & F_MEM_GROW) != 0 {
        // `open_[w]memstream`: buffer already published to the caller; drop our
        // pointers without freeing.
        f.mem_buf = null_mut();
        f.mem_user_bufp = null_mut();
        f.mem_user_sizep = null_mut();
    } else if (f.flags & F_MEM) != 0 {
        // Caller-supplied `fmemopen` buffer; just forget the association.
        f.mem_buf = null_mut();
    }
    f.mem_len = 0;
    f.mem_cap = 0;
    f.mem_pos = 0;
    let perm = f.flags & F_PERM;
    let owned = f.flags & F_OWNED_BUF;
    // Drop MEM/COOKIE/MEM_OWNED/MEM_GROW/WMEM; keep permanent + bounce ownership.
    f.flags = sflags | perm | owned;
    f.orient = 0;
    f.unlock();
    stream
}

/// 64-bit alias (`freopen64`).
///
/// # Safety
///
/// See [`freopen`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn freopen64(
    pathname: *const c_char,
    mode: *const c_char,
    stream: *mut FILE,
) -> *mut FILE {
    // SAFETY: forwarded to `freopen`.
    unsafe { freopen(pathname, mode, stream) }
}

/// Flushes buffered output on `stream` (or all streams if `stream == NULL`).
///
/// # Safety
///
/// `stream`, if non-null, must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fflush(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return flush_all_streams();
    }
    // SAFETY: `stream` is non-null and open.
    unsafe {
        (*stream).lock();
        let rc = flush_unlocked(&mut *stream);
        (*stream).unlock();
        rc
    }
}

/// Unlocked `fflush` (`fflush_unlocked(3)`).
///
/// # Safety
///
/// Caller must hold the stream lock (when `stream` is non-null) or otherwise exclude
/// concurrent use. A null `stream` flushes all streams.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fflush_unlocked(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return flush_all_streams();
    }
    // SAFETY: caller guarantees exclusive access to `stream`.
    unsafe { unlocked_op(stream, |f| flush_unlocked(f)) }
}

/// Runs `op` as one stdio operation on `stream` without taking its lock
/// (the `*_unlocked` entry points).
///
/// # Safety
///
/// `stream` must be a valid open `FILE` that no other thread uses concurrently.
unsafe fn unlocked_op<R>(stream: *mut FILE, op: impl FnOnce(&mut FILE) -> R) -> R {
    // SAFETY: caller guarantees validity and exclusive access.
    let f = unsafe { &mut *stream };
    f.enter();
    let r = op(f);
    f.leave();
    r
}

/// Flushes and closes `stream` (`fclose(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`, and must not be used after `fclose`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fclose(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        set_errno(EBADF);
        return EOF;
    }
    // SAFETY: `stream` is open and caller guarantees exclusive close ownership.
    unsafe {
        (*stream).lock();
        let f = &mut *stream;
        let mut rc = flush_unlocked(f);
        if (f.flags & F_COOKIE) != 0 {
            if let Some(close_fn) = f.cookie_io.close {
                // SAFETY: cookie close under stream lock before unregister.
                if close_fn(f.cookie) != 0 {
                    rc = EOF;
                }
            }
            f.cookie = null_mut();
            f.cookie_io = cookie_io_functions_t::empty();
        } else if (f.flags & F_MEM) == 0 && f.fd >= 0 {
            if close(f.fd) < 0 {
                rc = EOF;
            }
            // Permanent streams survive `fclose`; poison the descriptor so a
            // later `open` reclaiming 0/1/2 cannot be written via printf/fwrite,
            // and a second `fclose` cannot close an unrelated fd.
            f.fd = -1;
            f.flags &= !(F_READ | F_WRITE);
        }
        // `fmemopen(NULL)` content lives in `mem_buf` (`F_MEM_OWNED`). Do not
        // free it via `F_OWNED_BUF`/`buf` — that aliasing caused UAF with setvbuf.
        if (f.flags & F_MEM_OWNED) != 0 && !f.mem_buf.is_null() {
            free(f.mem_buf.cast());
            f.mem_buf = null_mut();
        }
        if (f.flags & F_OWNED_BUF) != 0 && !f.buf.is_null() && f.buf != f.mem_buf {
            free(f.buf.cast());
            f.buf = null_mut();
        }
        let is_perm = (f.flags & F_PERM) != 0;
        // Unregister while still holding the `FILE` lock so
        // [`flush_all_streams`] / [`unbuffer_all_streams`] cannot observe a
        // registered address, then race a free after we unlock.
        if !is_perm {
            STREAMS.lock().unregister(stream);
        }
        f.unlock();
        if !is_perm {
            free(stream.cast());
        }
        rc
    }
}

/// Sets buffering mode and optional caller-supplied buffer (`setvbuf(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`; `buf`, if non-null, must live as long as the
/// stream and have size `>= size`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setvbuf(
    stream: *mut FILE,
    buf: *mut c_char,
    mode: c_int,
    size: size_t,
) -> c_int {
    if stream.is_null() || !matches!(mode, _IOFBF | _IOLBF | _IONBF) {
        return -1;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        let f = &mut *stream;
        // POSIX: a failed `setvbuf` must leave buffering unchanged. Allocate
        // (when needed) before releasing the old owned buffer.
        let (new_buf, new_cap, new_owned) = if mode == _IONBF {
            (null_mut(), 0usize, false)
        } else if !buf.is_null() && size > 0 {
            (buf.cast::<u8>(), size, false)
        } else {
            let cap = if size > 0 { size } else { BUFSIZ };
            let mem = malloc(cap).cast::<u8>();
            if mem.is_null() {
                f.unlock();
                return -1;
            }
            (mem, cap, true)
        };
        // Never free `mem_buf` here: memory-stream I/O uses it, and for
        // `fmemopen(NULL)` it is owned via `F_MEM_OWNED` until `fclose`.
        if (f.flags & F_OWNED_BUF) != 0 && !f.buf.is_null() && f.buf != f.mem_buf {
            free(f.buf.cast());
        }
        f.flags &= !F_OWNED_BUF;
        if new_owned {
            f.flags |= F_OWNED_BUF;
        }
        f.buf = new_buf;
        f.buf_cap = new_cap;
        f.buf_mode = mode;
        f.rpos = 0;
        f.rlen = 0;
        f.wpos = 0;
        f.unlock();
    }
    0
}

/// Sets buffering mode using default `BUFSIZ` buffer or unbuffered (`setbuf(3)`).
///
/// # Safety
///
/// `buf` must be null or writable for `BUFSIZ` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setbuf(stream: *mut FILE, buf: *mut c_char) {
    // SAFETY: forwarded to `setvbuf`.
    unsafe {
        let mode = if buf.is_null() { _IONBF } else { _IOFBF };
        let _ = setvbuf(stream, buf, mode, BUFSIZ);
    }
}

/// Sets line-buffered mode (`setlinebuf(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setlinebuf(stream: *mut FILE) {
    // SAFETY: forwarded to `setvbuf`.
    unsafe {
        let _ = setvbuf(stream, null_mut(), _IOLBF, 0);
    }
}

/// BSD `setbuffer`: fully buffered through `buf` of `size` bytes, or
/// unbuffered when `buf` is null.
///
/// # Safety
///
/// `stream` must point to an open `FILE`; `buf` must be null or writable for
/// `size` bytes for as long as the stream uses it.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setbuffer(stream: *mut FILE, buf: *mut c_char, size: size_t) {
    let mode = if buf.is_null() { _IONBF } else { _IOFBF };
    // SAFETY: forwarded under this function's contract.
    unsafe {
        let _ = setvbuf(stream, buf, mode, size);
    }
}

/// Writes the `int` `w` to `stream` in native byte order; 0 or `EOF`.
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putw(w: c_int, stream: *mut FILE) -> c_int {
    // SAFETY: `w` is a local of the size written.
    let n = unsafe { fwrite((&raw const w).cast(), size_of::<c_int>(), 1, stream) };
    if n == 1 { 0 } else { EOF }
}

/// Reads an `int` written by [`putw`]; `EOF` on end of file or error (use
/// `feof`/`ferror` to tell an `EOF`-valued word apart).
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getw(stream: *mut FILE) -> c_int {
    let mut w: c_int = 0;
    // SAFETY: `w` is a writable local of the size read.
    let n = unsafe { fread((&raw mut w).cast(), 1, size_of::<c_int>(), stream) };
    if n == size_of::<c_int>() { w } else { EOF }
}

unsafe fn fread_unlocked_inner(
    ptr: *mut c_void,
    size: size_t,
    nmemb: size_t,
    stream: *mut FILE,
) -> size_t {
    if size == 0 || nmemb == 0 || ptr.is_null() || stream.is_null() {
        return 0;
    }
    let Some(total) = size.checked_mul(nmemb) else {
        set_errno(EOVERFLOW);
        return 0;
    };
    let dst = ptr.cast::<u8>();
    // SAFETY: caller holds exclusive access; `stream`/`ptr` are valid.
    unsafe {
        let f = &mut *stream;
        f.ensure_byte_orient();
        let mut got = 0usize;
        while got < total {
            if f.unget_len == 0 && (f.flags & F_MEM) == 0 && f.rpos < f.rlen {
                let avail = (f.rlen - f.rpos).min(total - got);
                memcpy(dst.add(got).cast(), f.buf.add(f.rpos).cast(), avail);
                f.rpos += avail;
                got += avail;
                continue;
            }
            let ch = fgetc_unlocked_inner(f);
            if ch == EOF {
                break;
            }
            *dst.add(got) = ch as u8;
            got += 1;
        }
        got / size
    }
}

/// Reads `nmemb` elements of `size` bytes from `stream` into `ptr`.
///
/// # Safety
///
/// `ptr` must be writable for `size * nmemb` bytes; `stream` must be an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fread(
    ptr: *mut c_void,
    size: size_t,
    nmemb: size_t,
    stream: *mut FILE,
) -> size_t {
    if stream.is_null() {
        return 0;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        let n = fread_unlocked_inner(ptr, size, nmemb, stream);
        (*stream).unlock();
        n
    }
}

/// Unlocked `fread` (`fread_unlocked(3)`).
///
/// # Safety
///
/// Caller must hold the stream lock; see [`fread`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fread_unlocked(
    ptr: *mut c_void,
    size: size_t,
    nmemb: size_t,
    stream: *mut FILE,
) -> size_t {
    if stream.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees exclusive access.
    unsafe {
        (*stream).enter();
        let n = fread_unlocked_inner(ptr, size, nmemb, stream);
        (*stream).leave();
        n
    }
}

unsafe fn fwrite_unlocked_inner(
    ptr: *const c_void,
    size: size_t,
    nmemb: size_t,
    stream: *mut FILE,
) -> size_t {
    if size == 0 || nmemb == 0 || ptr.is_null() || stream.is_null() {
        return 0;
    }
    let Some(total) = size.checked_mul(nmemb) else {
        set_errno(EOVERFLOW);
        return 0;
    };
    let src = ptr.cast::<u8>();
    // SAFETY: caller holds exclusive access; `stream`/`ptr` are valid.
    unsafe {
        let f = &mut *stream;
        f.ensure_byte_orient();
        let mut put = 0usize;
        while put < total {
            if fputc_unlocked_inner(f, c_int::from(*src.add(put))) == EOF {
                break;
            }
            put += 1;
        }
        put / size
    }
}

/// Writes `nmemb` elements of `size` bytes from `ptr` to `stream`.
///
/// # Safety
///
/// `ptr` must be readable for `size * nmemb` bytes; `stream` must be an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fwrite(
    ptr: *const c_void,
    size: size_t,
    nmemb: size_t,
    stream: *mut FILE,
) -> size_t {
    if stream.is_null() {
        return 0;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        let n = fwrite_unlocked_inner(ptr, size, nmemb, stream);
        (*stream).unlock();
        n
    }
}

/// Unlocked `fwrite` (`fwrite_unlocked(3)`).
///
/// # Safety
///
/// Caller must hold the stream lock; see [`fwrite`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fwrite_unlocked(
    ptr: *const c_void,
    size: size_t,
    nmemb: size_t,
    stream: *mut FILE,
) -> size_t {
    if stream.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees exclusive access.
    unsafe {
        (*stream).enter();
        let n = fwrite_unlocked_inner(ptr, size, nmemb, stream);
        (*stream).leave();
        n
    }
}

/// Reads the next byte from `stream` (`fgetc` / `getc`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetc(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return EOF;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        let f = &mut *stream;
        f.ensure_byte_orient();
        let ch = fgetc_unlocked_inner(f);
        f.unlock();
        ch
    }
}

/// Alias of [`fgetc`].
///
/// # Safety
///
/// See [`fgetc`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getc(stream: *mut FILE) -> c_int {
    // SAFETY: forwarded to `fgetc`.
    unsafe { fgetc(stream) }
}

/// Reads the next byte from `stream` without locking (`fgetc_unlocked(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE` and caller must synchronize concurrent access.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetc_unlocked(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return EOF;
    }
    // SAFETY: caller holds exclusive/locked access to `stream`.
    unsafe {
        unlocked_op(stream, |f| {
            f.ensure_byte_orient();
            fgetc_unlocked_inner(f)
        })
    }
}

/// Alias of [`fgetc_unlocked`] (`getc_unlocked(3)`).
///
/// # Safety
///
/// See [`fgetc_unlocked`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getc_unlocked(stream: *mut FILE) -> c_int {
    // SAFETY: forwarded to `fgetc_unlocked`.
    unsafe { fgetc_unlocked(stream) }
}

/// Reads one character from `stdin`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getchar() -> c_int {
    // SAFETY: `stdin` is static live stream.
    unsafe { fgetc(stdin) }
}

/// Reads one character from `stdin` without locking (`getchar_unlocked`).
///
/// # Safety
///
/// Caller must synchronize concurrent access to `stdin`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getchar_unlocked() -> c_int {
    // SAFETY: `stdin` is static live stream; caller owns locking discipline.
    unsafe { getc_unlocked(stdin) }
}

/// Writes byte `c` to `stream` (`fputc` / `putc`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fputc(c: c_int, stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return EOF;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        let f = &mut *stream;
        f.ensure_byte_orient();
        let r = fputc_unlocked_inner(f, c);
        f.unlock();
        r
    }
}

/// Alias of [`fputc`].
///
/// # Safety
///
/// See [`fputc`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putc(c: c_int, stream: *mut FILE) -> c_int {
    // SAFETY: forwarded to `fputc`.
    unsafe { fputc(c, stream) }
}

/// Writes byte `c` to `stream` without locking (`fputc_unlocked(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE` and caller must synchronize concurrent access.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fputc_unlocked(c: c_int, stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return EOF;
    }
    // SAFETY: caller holds exclusive/locked access to `stream`.
    unsafe {
        unlocked_op(stream, |f| {
            f.ensure_byte_orient();
            fputc_unlocked_inner(f, c)
        })
    }
}

/// Alias of [`fputc_unlocked`] (`putc_unlocked(3)`).
///
/// # Safety
///
/// See [`fputc_unlocked`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putc_unlocked(c: c_int, stream: *mut FILE) -> c_int {
    // SAFETY: forwarded to `fputc_unlocked`.
    unsafe { fputc_unlocked(c, stream) }
}

/// Writes byte `c` to `stdout`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn putchar(c: c_int) -> c_int {
    // SAFETY: `stdout` is static live stream.
    unsafe { fputc(c, stdout) }
}

/// Writes byte `c` to `stdout` without locking (`putchar_unlocked`).
///
/// # Safety
///
/// Caller must synchronize concurrent access to `stdout`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putchar_unlocked(c: c_int) -> c_int {
    // SAFETY: `stdout` is static live stream; caller owns locking discipline.
    unsafe { putc_unlocked(c, stdout) }
}

/// Returns the next byte of locked `f` without consuming it.
unsafe fn peek_unlocked(f: &mut FILE) -> c_int {
    if f.unget_len > 0 && (f.flags & F_READ) != 0 {
        f.flags &= !F_EOF;
        return c_int::from(f.unget[usize::from(f.unget_len) - 1]);
    }
    // SAFETY: caller holds the stream.
    let c = unsafe { fgetc_unlocked_inner(f) };
    if c == EOF {
        return EOF;
    }
    if (f.flags & F_MEM) != 0 {
        f.mem_pos -= 1;
    } else if !f.buf.is_null() && f.buf_mode != _IONBF && f.rpos > 0 && f.rpos <= f.rlen {
        f.rpos -= 1;
    } else {
        f.push_unget_byte(c as u8);
    }
    c
}

/// Refills the read window and returns the next byte without consuming it
/// (`__underflow`, the slow path of glibc's inline peek).
///
/// # Safety
///
/// `stream` must be an open `FILE` that the caller has locked or otherwise
/// owns exclusively.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __underflow(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return EOF;
    }
    // SAFETY: caller guarantees exclusive access.
    unsafe {
        unlocked_op(stream, |f| {
            f.ensure_byte_orient();
            peek_unlocked(f)
        })
    }
}

/// Refills the read window and consumes the next byte (`__uflow`, the slow
/// path of glibc's inline `getc_unlocked`).
///
/// # Safety
///
/// See [`__underflow`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __uflow(stream: *mut FILE) -> c_int {
    // SAFETY: forwarded.
    unsafe { fgetc_unlocked(stream) }
}

/// Writes `ch`, or flushes pending output when `ch` is `EOF` (`__overflow`,
/// the slow path of glibc's inline `putc_unlocked`).
///
/// # Safety
///
/// See [`__underflow`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __overflow(stream: *mut FILE, ch: c_int) -> c_int {
    if stream.is_null() {
        return EOF;
    }
    // SAFETY: caller guarantees exclusive access.
    unsafe {
        unlocked_op(stream, |f| {
            f.ensure_byte_orient();
            if ch != EOF {
                return fputc_unlocked_inner(f, ch);
            }
            if (f.flags & F_WRITE) == 0 {
                f.flags |= F_ERR;
                set_errno(EBADF);
                return EOF;
            }
            if f.last_op == 2 { flush_unlocked(f) } else { 0 }
        })
    }
}

/// Locked peek at the next byte (`_IO_peekc_locked`).
///
/// # Safety
///
/// `stream` must be an open `FILE`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_peekc_locked(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return EOF;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        let f = &mut *stream;
        f.ensure_byte_orient();
        let c = peek_unlocked(f);
        f.unlock();
        c
    }
}

/// Legacy libio name of [`fgetc`] (`_IO_getc`).
///
/// # Safety
///
/// See [`fgetc`].
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_getc(stream: *mut FILE) -> c_int {
    // SAFETY: forwarded.
    unsafe { fgetc(stream) }
}

/// Legacy libio name of [`fputc`] (`_IO_putc`).
///
/// # Safety
///
/// See [`fputc`].
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_putc(c: c_int, stream: *mut FILE) -> c_int {
    // SAFETY: forwarded.
    unsafe { fputc(c, stream) }
}

/// Legacy libio name of [`feof`] (`_IO_feof`).
///
/// # Safety
///
/// See [`feof`].
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_feof(stream: *mut FILE) -> c_int {
    // SAFETY: forwarded.
    unsafe { feof(stream) }
}

/// Legacy libio name of [`ferror`] (`_IO_ferror`).
///
/// # Safety
///
/// See [`ferror`].
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_ferror(stream: *mut FILE) -> c_int {
    // SAFETY: forwarded.
    unsafe { ferror(stream) }
}

/// Legacy libio name of [`flockfile`] (`_IO_flockfile`).
///
/// # Safety
///
/// See [`flockfile`].
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_flockfile(stream: *mut FILE) {
    // SAFETY: forwarded.
    unsafe { flockfile(stream) }
}

/// Legacy libio name of [`funlockfile`] (`_IO_funlockfile`).
///
/// # Safety
///
/// See [`funlockfile`].
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_funlockfile(stream: *mut FILE) {
    // SAFETY: forwarded.
    unsafe { funlockfile(stream) }
}

/// Legacy libio name of [`ftrylockfile`] (`_IO_ftrylockfile`).
///
/// # Safety
///
/// See [`ftrylockfile`].
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_ftrylockfile(stream: *mut FILE) -> c_int {
    // SAFETY: forwarded.
    unsafe { ftrylockfile(stream) }
}

/// Pushes byte `c` back onto `stream`'s input buffer (`ungetc(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ungetc(c: c_int, stream: *mut FILE) -> c_int {
    if c == EOF || stream.is_null() {
        return EOF;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        let f = &mut *stream;
        f.ensure_byte_orient();
        if usize::from(f.unget_len) >= UNGET_CAP {
            f.unlock();
            return EOF;
        }
        if f.last_op == 2 && flush_unlocked(f) != 0 {
            f.unlock();
            return EOF;
        }
        f.unget[usize::from(f.unget_len)] = c as u8;
        f.unget_len += 1;
        f.flags &= !F_EOF;
        f.last_op = 1;
        f.unlock();
        c_int::from(c as u8)
    }
}

unsafe fn fgets_unlocked_inner(s: *mut c_char, size: c_int, stream: *mut FILE) -> *mut c_char {
    if s.is_null() || size <= 0 || stream.is_null() {
        return null_mut();
    }
    let max_chars = (size - 1) as usize;
    // SAFETY: caller holds exclusive access; `stream`/`s` are valid.
    unsafe {
        let f = &mut *stream;
        f.ensure_byte_orient();
        let mut i = 0usize;
        while i < max_chars {
            let ch = fgetc_unlocked_inner(f);
            if ch == EOF {
                break;
            }
            *s.add(i) = ch as u8 as c_char;
            i += 1;
            if ch == c_int::from(b'\n') {
                break;
            }
        }
        if i == 0 {
            null_mut()
        } else {
            *s.add(i) = 0;
            s
        }
    }
}

/// glibc's `_IO_getline(f, s, max, '\n', extract)`: reads up to `max` bytes
/// into `s`, stopping at a newline, which is stored when `keep_newline` and
/// consumed but dropped otherwise. Returns the number stored; no terminator
/// is written.
///
/// # Safety
///
/// `s` is writable for `max` bytes; the caller holds the stream lock or owns `f`.
pub(crate) unsafe fn getline_bytes(
    f: &mut FILE,
    s: *mut u8,
    max: usize,
    keep_newline: bool,
) -> usize {
    f.ensure_byte_orient();
    let mut count = 0usize;
    while count < max {
        // SAFETY: forwarded caller contract.
        let ch = unsafe { fgetc_unlocked_inner(f) };
        if ch == EOF {
            break;
        }
        if ch == c_int::from(b'\n') && !keep_newline {
            break;
        }
        // SAFETY: `count < max`.
        unsafe { *s.add(count) = ch as u8 };
        count += 1;
        if ch == c_int::from(b'\n') {
            break;
        }
    }
    count
}

/// Reads at most `size - 1` characters from `stream` into `s` until `'\n'` or EOF.
///
/// # Safety
///
/// `s` must be writable for `size` bytes; `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgets(s: *mut c_char, size: c_int, stream: *mut FILE) -> *mut c_char {
    if stream.is_null() {
        return null_mut();
    }
    // SAFETY: `stream` and `s` are valid per caller's contract.
    unsafe {
        (*stream).lock();
        let res = fgets_unlocked_inner(s, size, stream);
        (*stream).unlock();
        res
    }
}

/// Unlocked `fgets` (`fgets_unlocked(3)`).
///
/// # Safety
///
/// Caller must hold the stream lock; see [`fgets`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgets_unlocked(
    s: *mut c_char,
    size: c_int,
    stream: *mut FILE,
) -> *mut c_char {
    if stream.is_null() {
        return null_mut();
    }
    // SAFETY: caller guarantees exclusive access.
    unsafe {
        (*stream).enter();
        let r = fgets_unlocked_inner(s, size, stream);
        (*stream).leave();
        r
    }
}

/// Linker warning for the inherently unsafe `gets` ABI (glibc/musl-compatible).
#[cfg(feature = "link-warnings")]
#[used]
#[unsafe(link_section = ".gnu.warning.gets")]
static GNU_WARNING_GETS: [u8; 57] = *b"the `gets' function is dangerous and should not be used.\0";

/// Legacy POSIX `gets(3)`: reads line from `stdin` (without trailing newline) into `s`.
///
/// Prefer [`fgets`]. This API cannot bound the write and is refused under secure execution.
///
/// # Safety
///
/// `s` must point to a buffer large enough for the input line plus NUL terminator.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gets(s: *mut c_char) -> *mut c_char {
    if s.is_null() {
        return null_mut();
    }
    // Refuse the unbounded-write API under secure execution (setuid / `AT_SECURE`).
    if crate::secure::is_secure_execution() {
        set_errno(crate::errno::EPERM);
        return null_mut();
    }
    // SAFETY: `stdin` is live static stream; `s` is valid per caller's contract.
    unsafe {
        (*stdin).lock();
        let f = &mut *stdin;
        f.ensure_byte_orient();
        let mut i = 0usize;
        loop {
            let ch = fgetc_unlocked_inner(f);
            if ch == EOF {
                let res = if i == 0 || (f.flags & F_ERR) != 0 {
                    null_mut()
                } else {
                    *s.add(i) = 0;
                    s
                };
                f.unlock();
                return res;
            }
            if ch == c_int::from(b'\n') {
                *s.add(i) = 0;
                f.unlock();
                return s;
            }
            *s.add(i) = ch as u8 as c_char;
            i += 1;
        }
    }
}

/// Writes NUL-terminated `s` (without trailing newline) to `stream`.
///
/// # Safety
///
/// `s` must be NUL-terminated; `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fputs(s: *const c_char, stream: *mut FILE) -> c_int {
    if s.is_null() || stream.is_null() {
        return EOF;
    }
    // SAFETY: `s` is NUL-terminated per caller's contract.
    let bytes = unsafe { CStr::from_ptr(s) }.to_bytes();
    // SAFETY: `bytes` is readable and `stream` is open.
    let wrote = unsafe { fwrite(bytes.as_ptr().cast(), 1, bytes.len(), stream) };
    if wrote < bytes.len() { EOF } else { 0 }
}

/// Unlocked `fputs` (`fputs_unlocked(3)`).
///
/// # Safety
///
/// Caller must hold the stream lock; see [`fputs`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fputs_unlocked(s: *const c_char, stream: *mut FILE) -> c_int {
    if s.is_null() || stream.is_null() {
        return EOF;
    }
    // SAFETY: `s` is NUL-terminated; caller holds the stream lock.
    let bytes = unsafe { CStr::from_ptr(s) }.to_bytes();
    // SAFETY: exclusive stream access; `bytes` is readable.
    let wrote = unsafe { fwrite_unlocked(bytes.as_ptr().cast(), 1, bytes.len(), stream) };
    if wrote < bytes.len() { EOF } else { 0 }
}

/// Writes NUL-terminated `s` followed by `'\n'` to `stdout`.
///
/// # Safety
///
/// `s` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn puts(s: *const c_char) -> c_int {
    // SAFETY: `s` is NUL-terminated; `stdout` is static live stream.
    unsafe {
        (*stdout).lock();
        let bytes = CStr::from_ptr(s).to_bytes();
        let f = &mut *stdout;
        f.ensure_byte_orient();
        for &b in bytes {
            if fputc_unlocked_inner(f, c_int::from(b)) == EOF {
                f.unlock();
                return EOF;
            }
        }
        let rc = if fputc_unlocked_inner(f, c_int::from(b'\n')) == EOF {
            EOF
        } else {
            0
        };
        f.unlock();
        rc
    }
}

/// Repositions stream `stream` (`fseeko(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fseeko(stream: *mut FILE, offset: off_t, whence: c_int) -> c_int {
    if stream.is_null() || !matches!(whence, SEEK_SET | SEEK_CUR | SEEK_END) {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        let f = &mut *stream;
        if (f.flags & F_MEM) != 0 {
            let unit = if (f.flags & F_WMEM) != 0 { 4i64 } else { 1i64 };
            let Some(scaled) = offset.checked_mul(unit) else {
                set_errno(EINVAL);
                f.unlock();
                return -1;
            };
            let base: i64 = match whence {
                SEEK_SET => 0,
                SEEK_CUR => f.mem_pos as i64 - i64::from(f.unget_len) * unit,
                SEEK_END => f.mem_len as i64,
                _ => {
                    f.unlock();
                    return -1;
                }
            };
            let target = base.checked_add(scaled);
            let Some(new_pos) = target
                .filter(|&p| p >= 0 && ((f.flags & F_MEM_GROW) != 0 || p as usize <= f.mem_cap))
            else {
                set_errno(EINVAL);
                f.unlock();
                return -1;
            };
            f.mem_pos = new_pos as usize;
            f.unget_len = 0;
            f.flags &= !F_EOF;
            f.last_op = 0;
            f.unlock();
            return 0;
        }
        let mut adj = offset;
        if whence == SEEK_CUR && f.last_op == 1 {
            adj -= (f.rlen - f.rpos + usize::from(f.unget_len)) as off_t;
        }
        if f.last_op == 2 && flush_unlocked(f) != 0 {
            f.unlock();
            return -1;
        }
        f.rpos = 0;
        f.rlen = 0;
        f.unget_len = 0;
        f.last_op = 0;
        if (f.flags & F_COOKIE) != 0 {
            let Some(seek_fn) = f.cookie_io.seek else {
                set_errno(ESPIPE);
                f.unlock();
                return -1;
            };
            let mut pos = adj;
            // SAFETY: cookie seek with adjusted offset.
            if seek_fn(f.cookie, &raw mut pos, whence) != 0 {
                f.unlock();
                return -1;
            }
        } else {
            let rc = lseek(f.fd, adj, whence);
            if rc < 0 {
                f.unlock();
                return -1;
            }
        }
        f.flags &= !F_EOF;
        f.unlock();
        0
    }
}

/// Repositions stream `stream` (`fseek(3)`).
///
/// # Safety
///
/// See [`fseeko`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fseek(stream: *mut FILE, offset: c_long, whence: c_int) -> c_int {
    // SAFETY: forwarded to `fseeko`.
    unsafe { fseeko(stream, offset, whence) }
}

/// 64-bit alias (`fseeko64`).
///
/// # Safety
///
/// See [`fseeko`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fseeko64(stream: *mut FILE, offset: off_t, whence: c_int) -> c_int {
    // SAFETY: forwarded to `fseeko`.
    unsafe { fseeko(stream, offset, whence) }
}

/// Returns the current file position of `stream` (`ftello(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ftello(stream: *mut FILE) -> off_t {
    if stream.is_null() {
        set_errno(EBADF);
        return -1;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        let f = &mut *stream;
        if (f.flags & F_MEM) != 0 {
            let pos = if (f.flags & F_WMEM) != 0 {
                (f.mem_pos as off_t) / 4 - off_t::from(f.unget_len)
            } else {
                (f.mem_pos as off_t) - off_t::from(f.unget_len)
            };
            f.unlock();
            return pos;
        }
        if (f.flags & F_APPEND) != 0 && f.wpos > 0 && flush_unlocked(f) != 0 {
            f.unlock();
            return -1;
        }
        let base = if (f.flags & F_COOKIE) != 0 {
            let Some(seek_fn) = f.cookie_io.seek else {
                set_errno(ESPIPE);
                f.unlock();
                return -1;
            };
            let mut pos = 0;
            // SAFETY: cookie tell via SEEK_CUR.
            if seek_fn(f.cookie, &raw mut pos, SEEK_CUR) != 0 {
                f.unlock();
                return -1;
            }
            pos
        } else {
            let base = lseek(f.fd, 0, SEEK_CUR);
            if base < 0 {
                f.unlock();
                return -1;
            }
            base
        };
        let pos = match f.last_op {
            1 => base - ((f.rlen - f.rpos + usize::from(f.unget_len)) as off_t),
            2 => base + (f.wpos as off_t),
            _ => base - off_t::from(f.unget_len),
        };
        f.unlock();
        pos
    }
}

/// Returns the current file position (`ftell(3)`).
///
/// # Safety
///
/// See [`ftello`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ftell(stream: *mut FILE) -> c_long {
    // SAFETY: forwarded to `ftello`.
    unsafe { ftello(stream) }
}

/// 64-bit alias (`ftello64`).
///
/// # Safety
///
/// See [`ftello`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ftello64(stream: *mut FILE) -> off_t {
    // SAFETY: forwarded to `ftello`.
    unsafe { ftello(stream) }
}

/// Rewinds `stream` to offset 0 and clears error & EOF indicators (`rewind(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rewind(stream: *mut FILE) {
    if stream.is_null() {
        return;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        let _ = fseeko(stream, 0, SEEK_SET);
        (*stream).lock();
        (*stream).flags &= !(F_ERR | F_EOF);
        (*stream).unlock();
    }
}

/// Stores the current file position into `pos` (`fgetpos(3)`).
///
/// # Safety
///
/// `pos` must be writable and `stream` must be an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetpos(stream: *mut FILE, pos: *mut fpos_t) -> c_int {
    if pos.is_null() || stream.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `stream` is open.
    let off = unsafe { ftello(stream) };
    if off < 0 {
        return -1;
    }
    // SAFETY: `pos` is non-null and writable; `stream` is open. As in glibc,
    // the conversion state is recorded only for wide-oriented streams, whose
    // conversions purelibc completes within each call.
    unsafe {
        (*pos).__pos = off;
        if (*stream).orient > 0 {
            (*pos).__state = mbstate_t::default();
        }
    }
    0
}

/// 64-bit alias (`fgetpos64`).
///
/// # Safety
///
/// See [`fgetpos`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetpos64(stream: *mut FILE, pos: *mut fpos_t) -> c_int {
    // SAFETY: forwarded to `fgetpos`.
    unsafe { fgetpos(stream, pos) }
}

/// Sets the file position from `pos` (`fsetpos(3)`).
///
/// # Safety
///
/// `pos` must be readable and `stream` must be an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fsetpos(stream: *mut FILE, pos: *const fpos_t) -> c_int {
    if pos.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `pos` is non-null and readable; `stream` is open.
    unsafe { fseeko(stream, (*pos).__pos, SEEK_SET) }
}

/// 64-bit alias (`fsetpos64`).
///
/// # Safety
///
/// See [`fsetpos`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fsetpos64(stream: *mut FILE, pos: *const fpos_t) -> c_int {
    // SAFETY: forwarded to `fsetpos`.
    unsafe { fsetpos(stream, pos) }
}

/// Tests the end-of-file indicator (`feof(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn feof(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return 0;
    }
    // SAFETY: `stream` is open.
    unsafe {
        (*stream).lock();
        let v = c_int::from(((*stream).flags & F_EOF) != 0);
        (*stream).unlock();
        v
    }
}

/// Unlocked `feof` (`feof_unlocked(3)`).
///
/// # Safety
///
/// Caller must hold the stream lock or otherwise exclude concurrent use.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn feof_unlocked(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees exclusive access to `stream`.
    unsafe { unlocked_op(stream, |f| c_int::from((f.flags & F_EOF) != 0)) }
}

/// Tests the error indicator (`ferror(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ferror(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return 0;
    }
    // SAFETY: `stream` is open.
    unsafe {
        (*stream).lock();
        let v = c_int::from(((*stream).flags & F_ERR) != 0);
        (*stream).unlock();
        v
    }
}

/// Unlocked `ferror` (`ferror_unlocked(3)`).
///
/// # Safety
///
/// Caller must hold the stream lock or otherwise exclude concurrent use.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ferror_unlocked(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees exclusive access to `stream`.
    unsafe { unlocked_op(stream, |f| c_int::from((f.flags & F_ERR) != 0)) }
}

/// Clears EOF and error indicators (`clearerr(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clearerr(stream: *mut FILE) {
    if !stream.is_null() {
        // SAFETY: `stream` is open.
        unsafe {
            (*stream).lock();
            (*stream).flags &= !(F_EOF | F_ERR);
            (*stream).unlock();
        }
    }
}

/// Unlocked `clearerr` (`clearerr_unlocked(3)`).
///
/// # Safety
///
/// Caller must hold the stream lock or otherwise exclude concurrent use.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clearerr_unlocked(stream: *mut FILE) {
    if !stream.is_null() {
        // SAFETY: caller guarantees exclusive access to `stream`.
        unsafe { unlocked_op(stream, |f| f.flags &= !(F_EOF | F_ERR)) }
    }
}

/// Returns the underlying file descriptor for `stream` (`fileno(3)`).
///
/// # Safety
///
/// `stream` must point to an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fileno(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        set_errno(EBADF);
        return -1;
    }
    // SAFETY: `stream` is open.
    let fd = unsafe { (*stream).fd };
    if fd < 0 {
        set_errno(EBADF);
        return -1;
    }
    fd
}

/// Unlocked [`fileno`] (`fileno_unlocked`).
///
/// # Safety
///
/// See [`fileno`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fileno_unlocked(stream: *mut FILE) -> c_int {
    // SAFETY: forwarded.
    unsafe { fileno(stream) }
}

/// Prints `s` (if non-empty) followed by `": "` and `strerror(errno)` to `stderr`.
///
/// # Safety
///
/// `s`, if non-null, must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn perror(s: *const c_char) {
    let err = get_errno();
    // SAFETY: `stderr` is live static stream; `s` is NUL-terminated if non-null.
    unsafe {
        if !s.is_null() && *s != 0 {
            let _ = fputs(s, stderr);
            let _ = fputs(c": ".as_ptr(), stderr);
        }
        let _ = fputs(crate::string::strerror(err), stderr);
        let _ = fputc(c_int::from(b'\n'), stderr);
    }
}

/// Removes a file or empty directory (`remove(3)`).
///
/// # Safety
///
/// `pathname` must be a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn remove(pathname: *const c_char) -> c_int {
    // SAFETY: `pathname` is NUL-terminated.
    let rc = unsafe { unlink(pathname) };
    if rc < 0 && get_errno() == EISDIR {
        // SAFETY: `pathname` is NUL-terminated.
        return unsafe { rmdir(pathname) };
    }
    rc
}

/// Renames `oldpath` to `newpath` relative to directory descriptors (`renameat(2)`).
///
/// # Safety
///
/// `oldpath` and `newpath` must point to NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn renameat(
    olddirfd: c_int,
    oldpath: *const c_char,
    newdirfd: c_int,
    newpath: *const c_char,
) -> c_int {
    // SAFETY: kernel validates pointers.
    let raw = unsafe {
        syscall4(
            nr::RENAMEAT,
            olddirfd as usize,
            oldpath as usize,
            newdirfd as usize,
            newpath as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Renames with flags (`renameat2(2)`).
///
/// # Safety
///
/// `oldpath` and `newpath` must point to NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn renameat2(
    olddirfd: c_int,
    oldpath: *const c_char,
    newdirfd: c_int,
    newpath: *const c_char,
    flags: c_uint,
) -> c_int {
    // SAFETY: kernel validates pointers and flags.
    let raw = unsafe {
        syscall5(
            nr::RENAMEAT2,
            olddirfd as usize,
            oldpath as usize,
            newdirfd as usize,
            newpath as usize,
            flags as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Renames `oldpath` to `newpath` (`rename(2)`).
///
/// # Safety
///
/// `oldpath` and `newpath` must point to NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rename(oldpath: *const c_char, newpath: *const c_char) -> c_int {
    // SAFETY: forwarded to `renameat`.
    unsafe { renameat(AT_FDCWD, oldpath, AT_FDCWD, newpath) }
}

/// Creates and opens an anonymous temporary file automatically unlinked (`tmpfile(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tmpfile() -> *mut FILE {
    let mut tmpl = *b"/tmp/purelibc-tmpfile-XXXXXX\0";
    // POSIX requires the `tmpfile` descriptor to be close-on-exec.
    // SAFETY: `tmpl` is a valid mutable template.
    let fd = unsafe { crate::stdlib::mkostemp(tmpl.as_mut_ptr().cast(), O_CLOEXEC) };
    if fd < 0 {
        return null_mut();
    }
    // SAFETY: `tmpl` is NUL-terminated.
    let _ = unsafe { unlink(tmpl.as_ptr().cast()) };
    // SAFETY: valid `"w+e"` mode literal (`e` is idempotent with `O_CLOEXEC`).
    let f = unsafe { fdopen(fd, c"w+e".as_ptr()) };
    if f.is_null() {
        // SAFETY: `fd` was opened by `mkostemp` above and `fdopen` failed.
        let _ = unsafe { close(fd) };
    }
    f
}

/// 64-bit alias (`tmpfile64`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tmpfile64() -> *mut FILE {
    tmpfile()
}

/// Opens a memory buffer as a `FILE` stream (`fmemopen(3)`).
///
/// # Safety
///
/// `buf` must be null or writable for `size` bytes and outlive the stream; `mode` must
/// be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fmemopen(
    buf: *mut c_void,
    size: size_t,
    mode: *const c_char,
) -> *mut FILE {
    // SAFETY: `mode` is NUL-terminated.
    let Some((sflags, _)) = (unsafe { parse_mode(mode) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    let mut owned = 0u32;
    let mem_ptr = if buf.is_null() {
        let alloc_sz = size.max(1);
        let p = malloc(alloc_sz).cast::<u8>();
        if p.is_null() {
            set_errno(ENOMEM);
            return null_mut();
        }
        // SAFETY: `p` is freshly allocated for `alloc_sz` bytes.
        unsafe { crate::string::memset(p.cast(), 0, alloc_sz) };
        owned = F_MEM_OWNED;
        p
    } else {
        buf.cast::<u8>()
    };
    let mut initial_len = 0usize;
    if (sflags & (F_READ | F_APPEND)) != 0 && (sflags & F_WRITE) == 0 || (sflags & F_APPEND) != 0 {
        initial_len = size;
        for i in 0..size {
            // SAFETY: `i < size` within caller's `buf` (or zero-filled malloc buffer).
            if unsafe { *mem_ptr.add(i) } == 0 {
                initial_len = i;
                break;
            }
        }
    } else if (sflags & F_READ) != 0 && (sflags & F_WRITE) != 0 {
        // SAFETY: `mode` is non-null.
        if unsafe { *mode } == b'r' as c_char {
            initial_len = size;
        }
    }
    let f = malloc(core::mem::size_of::<FILE>()).cast::<FILE>();
    if f.is_null() {
        if owned != 0 {
            // SAFETY: `mem_ptr` came from `malloc`.
            unsafe { free(mem_ptr.cast()) };
        }
        set_errno(ENOMEM);
        return null_mut();
    }
    let start_pos = if (sflags & F_APPEND) != 0 {
        initial_len
    } else {
        0
    };
    // SAFETY: `f` is writable for one `FILE`.
    unsafe {
        let mut st = FILE::new_std(-1, sflags | F_MEM, _IONBF, null_mut(), 0);
        st.flags &= !F_PERM;
        st.mem_buf = mem_ptr;
        // Own via `F_MEM_OWNED`, not `F_OWNED_BUF`/`buf`, so `setvbuf` cannot
        // free the content buffer while mem I/O still references `mem_buf`.
        if owned != 0 {
            st.flags |= F_MEM_OWNED;
        }
        st.mem_len = initial_len;
        st.mem_cap = size;
        st.mem_pos = start_pos;
        core::ptr::write(f, st);
    }
    if !STREAMS.lock().try_register(f) {
        if owned != 0 {
            // SAFETY: `mem_ptr` came from `malloc`.
            unsafe { free(mem_ptr.cast()) };
        }
        // SAFETY: `f` came from `malloc` above.
        unsafe { free(f.cast()) };
        set_errno(ENOMEM);
        return null_mut();
    }
    f
}

/// Opens a custom stream backed by cookie callbacks (`fopencookie(3)`).
///
/// # Safety
///
/// `mode` must be NUL-terminated. Cookie callbacks and `cookie` must remain valid
/// until `fclose` returns.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fopencookie(
    cookie: *mut c_void,
    mode: *const c_char,
    io_funcs: cookie_io_functions_t,
) -> *mut FILE {
    // SAFETY: `mode` is NUL-terminated.
    let Some((sflags, _)) = (unsafe { parse_mode(mode) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    if (sflags & F_READ) != 0 && io_funcs.read.is_none() {
        set_errno(EINVAL);
        return null_mut();
    }
    if (sflags & F_WRITE) != 0 && io_funcs.write.is_none() {
        set_errno(EINVAL);
        return null_mut();
    }
    let f = malloc(core::mem::size_of::<FILE>()).cast::<FILE>();
    if f.is_null() {
        set_errno(ENOMEM);
        return null_mut();
    }
    // SAFETY: `f` is writable for one `FILE`.
    unsafe {
        let mut st = FILE::new_std(-1, sflags | F_COOKIE, _IOFBF, null_mut(), 0);
        st.flags &= !F_PERM;
        st.cookie = cookie;
        st.cookie_io = io_funcs;
        core::ptr::write(f, st);
    }
    if !STREAMS.lock().try_register(f) {
        // SAFETY: `f` came from `malloc`; cookie ownership returns to the caller.
        unsafe { free(f.cast()) };
        set_errno(ENOMEM);
        return null_mut();
    }
    f
}

/// Opens a dynamically growing memory stream (`open_memstream(3)`).
///
/// # Safety
///
/// `ptr` and `sizeloc` must remain valid until `fclose` is called on the returned stream.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn open_memstream(ptr: *mut *mut c_char, sizeloc: *mut size_t) -> *mut FILE {
    if ptr.is_null() || sizeloc.is_null() {
        set_errno(EINVAL);
        return null_mut();
    }
    let init_cap = 64usize;
    let buf = malloc(init_cap).cast::<u8>();
    if buf.is_null() {
        set_errno(ENOMEM);
        return null_mut();
    }
    // SAFETY: `buf` has `init_cap` writable bytes; `ptr` and `sizeloc` are writable.
    unsafe {
        crate::string::memset(buf.cast(), 0, init_cap);
        *ptr = buf.cast();
        *sizeloc = 0;
    }
    let f = malloc(core::mem::size_of::<FILE>()).cast::<FILE>();
    if f.is_null() {
        // SAFETY: `buf` came from `malloc`.
        unsafe { free(buf.cast()) };
        set_errno(ENOMEM);
        return null_mut();
    }
    // SAFETY: `f` is writable for one `FILE`.
    unsafe {
        let mut st = FILE::new_std(-1, F_WRITE | F_MEM | F_MEM_GROW, _IONBF, null_mut(), 0);
        st.flags &= !F_PERM;
        st.mem_buf = buf;
        st.mem_cap = init_cap;
        st.mem_len = 0;
        st.mem_pos = 0;
        st.mem_user_bufp = ptr;
        st.mem_user_sizep = sizeloc;
        core::ptr::write(f, st);
    }
    if !STREAMS.lock().try_register(f) {
        // SAFETY: `buf` and `f` came from `malloc`; clear published pointer.
        unsafe {
            *ptr = null_mut();
            free(buf.cast());
            free(f.cast());
        }
        set_errno(ENOMEM);
        return null_mut();
    }
    f
}

pub(crate) unsafe fn open_wmemstream_file(
    ptr: *mut *mut c_char,
    sizeloc: *mut size_t,
) -> *mut FILE {
    if ptr.is_null() || sizeloc.is_null() {
        set_errno(EINVAL);
        return null_mut();
    }
    let init_cap = 256usize;
    let buf = malloc(init_cap).cast::<u8>();
    if buf.is_null() {
        set_errno(ENOMEM);
        return null_mut();
    }
    // SAFETY: `buf` has `init_cap` writable bytes; `ptr` and `sizeloc` are writable.
    unsafe {
        crate::string::memset(buf.cast(), 0, init_cap);
        *ptr = buf.cast();
        *sizeloc = 0;
    }
    let f = malloc(core::mem::size_of::<FILE>()).cast::<FILE>();
    if f.is_null() {
        // SAFETY: `buf` came from `malloc`.
        unsafe { free(buf.cast()) };
        set_errno(ENOMEM);
        return null_mut();
    }
    // SAFETY: `f` is writable for one `FILE`.
    unsafe {
        let mut st = FILE::new_std(
            -1,
            F_WRITE | F_MEM | F_MEM_GROW | F_WMEM,
            _IONBF,
            null_mut(),
            0,
        );
        st.flags &= !F_PERM;
        st.orient = 1;
        st.mem_buf = buf;
        st.mem_cap = init_cap;
        st.mem_len = 0;
        st.mem_pos = 0;
        st.mem_user_bufp = ptr;
        st.mem_user_sizep = sizeloc;
        core::ptr::write(f, st);
    }
    if !STREAMS.lock().try_register(f) {
        // SAFETY: `buf` and `f` came from `malloc`; clear published pointer.
        unsafe {
            *ptr = null_mut();
            free(buf.cast());
            free(f.cast());
        }
        set_errno(ENOMEM);
        return null_mut();
    }
    f
}

pub(crate) unsafe fn fputwc_wmem_unlocked(f: &mut FILE, wc: u32) -> bool {
    if (f.flags & F_WRITE) == 0 {
        f.flags |= F_ERR;
        set_errno(EBADF);
        return false;
    }
    if (f.flags & F_APPEND) != 0 {
        f.mem_pos = f.mem_len;
    }
    let pos = f.mem_pos;
    // SAFETY: `f` is a growable `open_wmemstream` stream.
    if !unsafe { mem_ensure_cap(f, pos + 8) } {
        return false;
    }
    let bytes = wc.to_ne_bytes();
    // SAFETY: `pos + 8 <= f.mem_cap`.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), f.mem_buf.add(pos), 4);
    }
    f.mem_pos = pos + 4;
    if f.mem_pos > f.mem_len {
        f.mem_len = f.mem_pos;
    }
    // SAFETY: `f.mem_len + 4 <= f.mem_cap` ensured above.
    unsafe {
        core::ptr::copy_nonoverlapping([0u8; 4].as_ptr(), f.mem_buf.add(f.mem_len), 4);
    }
    true
}

pub(crate) unsafe fn fgetwc_wmem_unlocked(f: &mut FILE) -> Option<u32> {
    if (f.flags & F_READ) == 0 {
        f.flags |= F_ERR;
        set_errno(EBADF);
        return None;
    }
    if f.mem_pos + 4 > f.mem_len {
        f.flags |= F_EOF;
        return None;
    }
    let mut bytes = [0u8; 4];
    // SAFETY: `f.mem_pos + 4 <= f.mem_len <= f.mem_cap`.
    unsafe {
        core::ptr::copy_nonoverlapping(f.mem_buf.add(f.mem_pos), bytes.as_mut_ptr(), 4);
    }
    f.mem_pos += 4;
    Some(u32::from_ne_bytes(bytes))
}

static CTERMID_PATH: SyncCell<[c_char; 20]> = SyncCell::new({
    let mut arr = [0 as c_char; 20];
    let src = b"/dev/tty";
    let mut i = 0;
    while i < src.len() {
        arr[i] = src[i] as c_char;
        i += 1;
    }
    arr
});

static TMPNAM_BUF: SyncCell<[c_char; 20]> = SyncCell::new([0; 20]);
static TMPNAM_SEQ: AtomicU32 = AtomicU32::new(0);

/// Returns path of the controlling terminal (`ctermid(3)`).
///
/// # Safety
///
/// `s`, if non-null, must point to a writable buffer of at least `L_ctermid` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ctermid(s: *mut c_char) -> *mut c_char {
    let bytes = b"/dev/tty\0";
    if s.is_null() {
        return CTERMID_PATH.as_ptr().cast();
    }
    // SAFETY: `s` has at least `L_ctermid` (20) writable bytes per caller contract.
    unsafe { memcpy(s.cast(), bytes.as_ptr().cast(), bytes.len()) };
    s
}

fn format_tmp_name(dir: &[u8], pfx: &[u8], entropy: u64, dst: &mut [u8]) -> usize {
    let mut pos = 0usize;
    let copy_dir = dir.len().min(dst.len().saturating_sub(1));
    dst[..copy_dir].copy_from_slice(&dir[..copy_dir]);
    pos += copy_dir;
    if (pos == 0 || dst[pos - 1] != b'/') && pos + 1 < dst.len() {
        dst[pos] = b'/';
        pos += 1;
    }
    let copy_pfx = pfx.len().min(5).min(dst.len().saturating_sub(pos + 1));
    dst[pos..pos + copy_pfx].copy_from_slice(&pfx[..copy_pfx]);
    pos += copy_pfx;
    const ALPH: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut v = entropy;
    for _ in 0..6 {
        if pos + 1 >= dst.len() {
            break;
        }
        dst[pos] = ALPH[(v as usize) % ALPH.len()];
        v /= ALPH.len() as u64;
        pos += 1;
    }
    if pos < dst.len() {
        dst[pos] = 0;
    } else if !dst.is_empty() {
        dst[dst.len() - 1] = 0;
    }
    pos
}

/// Mixes kernel entropy with a local sequence for unpredictable temp names.
fn tmp_name_entropy() -> Option<u64> {
    let mut rnd = [0u8; 8];
    let seq = u64::from(TMPNAM_SEQ.fetch_add(1, Ordering::Relaxed));
    if crate::sys::random::fill_exact(&mut rnd) {
        Some(u64::from_ne_bytes(rnd) ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15))
    } else {
        // Fail closed: predictable names worsen the inherent `tmpnam` TOCTOU race.
        None
    }
}

/// Linker warning for the TOCTOU-prone `tmpnam` ABI.
#[cfg(feature = "link-warnings")]
#[used]
#[unsafe(link_section = ".gnu.warning.tmpnam")]
static GNU_WARNING_TMPNAM: [u8; 59] =
    *b"the `tmpnam' function is dangerous; use `mkstemp' instead.\0";

/// Linker warning for the TOCTOU-prone `tempnam` ABI.
#[cfg(feature = "link-warnings")]
#[used]
#[unsafe(link_section = ".gnu.warning.tempnam")]
static GNU_WARNING_TEMPNAM: [u8; 60] =
    *b"the `tempnam' function is dangerous; use `mkstemp' instead.\0";

/// Generates a unique temporary filename (`tmpnam(3)`).
///
/// Prefer [`crate::stdlib::mkstemp`]. Refused under secure execution.
///
/// # Safety
///
/// `s`, if non-null, must point to a writable buffer of at least `L_tmpnam` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn tmpnam(s: *mut c_char) -> *mut c_char {
    if crate::secure::is_secure_execution() {
        set_errno(crate::errno::EPERM);
        return null_mut();
    }
    let out = if s.is_null() {
        TMPNAM_BUF.as_ptr().cast::<c_char>()
    } else {
        s
    };
    let mut buf = [0u8; 20];
    for _ in 0..1024 {
        let Some(ent) = tmp_name_entropy() else {
            set_errno(crate::errno::EAGAIN);
            return null_mut();
        };
        let len = format_tmp_name(b"/tmp", b"t", ent, &mut buf);
        // Probe with exclusive create so a concurrent create loses the race here,
        // then unlink so the returned name is free for the caller (POSIX TOCTOU
        // after return remains inherent to this ABI).
        // SAFETY: `buf` is NUL-terminated.
        let fd = unsafe {
            openat_raw(
                AT_FDCWD,
                buf.as_ptr().cast(),
                O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC,
                0o600,
            )
        };
        if fd >= 0 {
            // SAFETY: `fd` was just opened; `buf` is the path we created.
            unsafe {
                let _ = close(fd);
                let _ = unlink(buf.as_ptr().cast());
                memcpy(out.cast(), buf.as_ptr().cast(), len + 1);
            }
            return out;
        }
    }
    null_mut()
}

/// Reentrant [`tmpnam`]: writes the name into `s`, or returns null when `s`
/// is null.
///
/// # Safety
///
/// `s` must be null or writable for `L_tmpnam` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn tmpnam_r(s: *mut c_char) -> *mut c_char {
    if s.is_null() {
        return null_mut();
    }
    // SAFETY: `s` is non-null and large enough per the contract.
    unsafe { tmpnam(s) }
}

/// Generates a dynamically allocated temporary filename (`tempnam(3)`).
///
/// Prefer [`crate::stdlib::mkstemp`]. Refused under secure execution.
///
/// # Safety
///
/// `dir` and `pfx`, if non-null, must point to NUL-terminated C strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn tempnam(dir: *const c_char, pfx: *const c_char) -> *mut c_char {
    if crate::secure::is_secure_execution() {
        set_errno(crate::errno::EPERM);
        return null_mut();
    }
    // SAFETY: static `"TMPDIR"` literal.
    let env_dir = unsafe { crate::stdlib::getenv(c"TMPDIR".as_ptr()) };
    // SAFETY: `env_dir` and `dir` are null or NUL-terminated per contract.
    let chosen_dir = if let Some(ed) = unsafe { cstr(env_dir) }
        && !ed.is_empty()
        && unsafe { crate::unistd::access(env_dir, crate::unistd::W_OK | crate::unistd::X_OK) } == 0
    {
        ed
    } else if let Some(d) = unsafe { cstr(dir) }
        && !d.is_empty()
        && unsafe { crate::unistd::access(dir, crate::unistd::W_OK | crate::unistd::X_OK) } == 0
    {
        d
    } else {
        b"/tmp"
    };
    // SAFETY: `pfx` is null or NUL-terminated.
    let prefix = unsafe { cstr(pfx) }.unwrap_or(b"file");
    let cap = chosen_dir.len() + 32;
    let out = malloc(cap).cast::<u8>();
    if out.is_null() {
        set_errno(ENOMEM);
        return null_mut();
    }
    // SAFETY: `out` is writable for `cap` bytes.
    let slice = unsafe { core::slice::from_raw_parts_mut(out, cap) };
    for _ in 0..1024 {
        let Some(ent) = tmp_name_entropy() else {
            // SAFETY: `out` came from `malloc`.
            unsafe { free(out.cast()) };
            set_errno(crate::errno::EAGAIN);
            return null_mut();
        };
        let _ = format_tmp_name(chosen_dir, prefix, ent, slice);
        // Exclusive create narrows the existence race; unlink restores a free name.
        // SAFETY: `out` is NUL-terminated.
        let fd = unsafe {
            openat_raw(
                AT_FDCWD,
                out.cast(),
                O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC,
                0o600,
            )
        };
        if fd >= 0 {
            // SAFETY: exclusive create succeeded for this path.
            unsafe {
                let _ = close(fd);
                let _ = unlink(out.cast());
            }
            return out.cast();
        }
    }
    // SAFETY: `out` came from `malloc`.
    unsafe { free(out.cast()) };
    null_mut()
}

/// Reads delimited record from `stream` into dynamically allocated `*lineptr` (`getdelim(3)`).
///
/// # Safety
///
/// `lineptr` and `n` must be valid writable pointers; `stream` must be an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getdelim(
    lineptr: *mut *mut c_char,
    n: *mut size_t,
    delim: c_int,
    stream: *mut FILE,
) -> isize {
    if lineptr.is_null() || n.is_null() || stream.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `lineptr`, `n`, and `stream` are valid per caller's contract.
    unsafe {
        (*stream).lock();
        let f = &mut *stream;
        f.ensure_byte_orient();
        let mut len = 0usize;
        if (*lineptr).is_null() || *n == 0 {
            let cap = 128usize;
            let p = malloc(cap).cast::<c_char>();
            if p.is_null() {
                f.unlock();
                set_errno(ENOMEM);
                return -1;
            }
            *lineptr = p;
            *n = cap;
        }
        loop {
            let ch = fgetc_unlocked_inner(f);
            if ch == EOF {
                break;
            }
            if len + 2 > *n {
                let Some(new_cap) = (*n).checked_mul(2) else {
                    f.unlock();
                    set_errno(EOVERFLOW);
                    return -1;
                };
                if new_cap < len + 2 {
                    f.unlock();
                    set_errno(EOVERFLOW);
                    return -1;
                }
                let np = realloc((*lineptr).cast(), new_cap).cast::<c_char>();
                if np.is_null() {
                    f.unlock();
                    set_errno(ENOMEM);
                    return -1;
                }
                *lineptr = np;
                *n = new_cap;
            }
            *(*lineptr).add(len) = ch as u8 as c_char;
            len += 1;
            if ch == delim {
                break;
            }
        }
        if len == 0 {
            f.unlock();
            return -1;
        }
        *(*lineptr).add(len) = 0;
        f.unlock();
        len as isize
    }
}

/// Reads a line terminated by `'\n'` from `stream` (`getline(3)`).
///
/// # Safety
///
/// See [`getdelim`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getline(
    lineptr: *mut *mut c_char,
    n: *mut size_t,
    stream: *mut FILE,
) -> isize {
    // SAFETY: forwarded to `getdelim`.
    unsafe { getdelim(lineptr, n, c_int::from(b'\n'), stream) }
}

const MAX_POPEN_PROCS: usize = 64;

struct PopenRegistry {
    entries: [(usize, crate::types::pid_t); MAX_POPEN_PROCS],
}

impl PopenRegistry {
    const fn new() -> Self {
        Self {
            entries: [(0, 0); MAX_POPEN_PROCS],
        }
    }

    fn insert(&mut self, stream: *mut FILE, pid: crate::types::pid_t) -> bool {
        let addr = stream as usize;
        for slot in &mut self.entries {
            if slot.0 == 0 {
                *slot = (addr, pid);
                return true;
            }
        }
        false
    }

    fn take(&mut self, stream: *mut FILE) -> Option<crate::types::pid_t> {
        let addr = stream as usize;
        for slot in &mut self.entries {
            if slot.0 == addr {
                let pid = slot.1;
                *slot = (0, 0);
                return Some(pid);
            }
        }
        None
    }
}

static POPEN_PROCS: SpinLock<PopenRegistry> = SpinLock::new(PopenRegistry::new());

/// Opens a pipe to a shell process executing `command` (`popen(3)`).
///
/// Refused under secure execution (`AT_SECURE` / setuid): spawning a shell from a
/// privileged process is an anti-pattern even after environ scrubbing.
///
/// # Safety
///
/// `command` and `type_mode` must point to NUL-terminated C strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn popen(command: *const c_char, type_mode: *const c_char) -> *mut FILE {
    if crate::secure::is_secure_execution() {
        set_errno(crate::errno::EPERM);
        return null_mut();
    }
    // SAFETY: `command` and `type_mode` are NUL-terminated per caller contract.
    let (Some(_cmd), Some(mode)) = (unsafe { cstr(command) }, unsafe { cstr(type_mode) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    let (is_read, want_cloexec) = match mode {
        b"r" => (true, false),
        b"re" => (true, true),
        b"w" => (false, false),
        b"we" => (false, true),
        _ => {
            set_errno(EINVAL);
            return null_mut();
        }
    };

    let mut fds = [0 as c_int; 2];
    // SAFETY: `fds` has space for 2 descriptors. Always CLOEXEC across `fork`
    // so the child's unused end cannot leak into `exec`; the parent end is
    // adjusted below when the mode lacks `e`.
    if unsafe { crate::unistd::pipe2(fds.as_mut_ptr(), crate::fcntl::O_CLOEXEC) } < 0 {
        return null_mut();
    }

    // POSIX: flush stdio before fork so the child does not duplicate pending output.
    let _ = flush_all_streams();

    let pid = crate::unistd::fork();
    if pid < 0 {
        // SAFETY: descriptors were opened above.
        unsafe {
            let _ = close(fds[0]);
            let _ = close(fds[1]);
        }
        return null_mut();
    }

    if pid == 0 {
        let (keep_fd, drop_fd, target_fd) = if is_read {
            (fds[1], fds[0], crate::unistd::STDOUT_FILENO)
        } else {
            (fds[0], fds[1], crate::unistd::STDIN_FILENO)
        };
        // SAFETY: closing unused end and duplicating active end onto stdio fd in child.
        unsafe {
            if close(drop_fd) < 0 {
                crate::unistd::_exit(127);
            }
            if keep_fd != target_fd {
                if crate::unistd::dup2(keep_fd, target_fd) < 0 {
                    crate::unistd::_exit(127);
                }
                let _ = close(keep_fd);
            } else if fcntl(target_fd, F_SETFD, 0) < 0 {
                crate::unistd::_exit(127);
            }
            let mut argv = [
                c"sh".as_ptr().cast_mut(),
                c"-c".as_ptr().cast_mut(),
                command.cast_mut(),
                null_mut(),
            ];
            let _ = crate::unistd::execv(c"/bin/sh".as_ptr(), argv.as_mut_ptr());
        }
        crate::unistd::_exit(127);
    }

    let (parent_fd, child_fd, clean_mode) = if is_read {
        (fds[0], fds[1], c"r".as_ptr())
    } else {
        (fds[1], fds[0], c"w".as_ptr())
    };
    // SAFETY: `child_fd` belongs to the child process now.
    let _ = unsafe { close(child_fd) };
    // SAFETY: `parent_fd` is valid and `clean_mode` is a static C string.
    let stream = unsafe { fdopen(parent_fd, clean_mode) };
    if stream.is_null() {
        // SAFETY: clean up `parent_fd` and wait for child on allocation failure.
        unsafe {
            let _ = close(parent_fd);
            let mut st: c_int = 0;
            let _ = crate::sys::wait::waitpid(pid, &mut st, 0);
        }
        return null_mut();
    }
    // glibc: modes without `e` leave the pipe end inheritable across `exec`.
    if !want_cloexec {
        // SAFETY: `parent_fd` is the live stream descriptor.
        if unsafe { fcntl(parent_fd, F_SETFD, 0) } < 0 {
            // SAFETY: roll back stream + child on attribute failure.
            unsafe {
                let _ = fclose(stream);
                let mut st: c_int = 0;
                let _ = crate::sys::wait::waitpid(pid, &mut st, 0);
            }
            return null_mut();
        }
    }
    if !POPEN_PROCS.lock().insert(stream, pid) {
        // SAFETY: registry full; close stream and reap child.
        unsafe {
            let _ = fclose(stream);
            let mut st: c_int = 0;
            let _ = crate::sys::wait::waitpid(pid, &mut st, 0);
        }
        set_errno(ENOMEM);
        return null_mut();
    }
    stream
}

/// Closes a stream opened by `popen` and waits for the child process (`pclose(3)`).
///
/// # Safety
///
/// `stream` must have been returned by [`popen`] and not yet closed.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pclose(stream: *mut FILE) -> c_int {
    if stream.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    let Some(pid) = POPEN_PROCS.lock().take(stream) else {
        set_errno(EINVAL);
        return -1;
    };
    // SAFETY: `stream` is open and registered.
    let close_rc = unsafe { fclose(stream) };
    let mut status: c_int = 0;
    loop {
        // SAFETY: `status` is writable on stack.
        let w = unsafe { crate::sys::wait::waitpid(pid, &mut status, 0) };
        if w >= 0 {
            return if close_rc != 0 { -1 } else { status };
        }
        if get_errno() != crate::errno::EINTR {
            return -1;
        }
    }
}

/// Flushes every open stream (`_IO_flush_all`).
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _IO_flush_all() -> c_int {
    flush_all_streams()
}

/// Flushes every line-buffered open stream (`_IO_flush_all_linebuffered`).
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _IO_flush_all_linebuffered() {
    let _ = flush_all_streams();
}

c_function_alias! {
    "__getdelim" => getdelim,
    "_IO_fclose" => fclose,
    "_IO_fdopen" => fdopen,
    "_IO_fflush" => fflush,
    "_IO_fgetpos" => fgetpos,
    "_IO_fgetpos64" => fgetpos64,
    "_IO_fgets" => fgets,
    "_IO_fopen" => fopen,
    "_IO_fputs" => fputs,
    "_IO_fread" => fread,
    "_IO_fsetpos" => fsetpos,
    "_IO_fsetpos64" => fsetpos64,
    "_IO_ftell" => ftell,
    "_IO_fwrite" => fwrite,
    "_IO_popen" => popen,
    "_IO_puts" => puts,
    "_IO_setbuffer" => setbuffer,
    "_IO_setvbuf" => setvbuf,
    "_IO_ungetc" => ungetc,
    "_IO_gets" => gets,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popen_reads_shell_output_and_reaps_child() {
        // SAFETY: NUL-terminated command and mode strings.
        let f = unsafe { popen(c"printf purelibc-popen".as_ptr(), c"r".as_ptr()) };
        assert!(!f.is_null());
        let mut buf = [0u8; 32];
        // SAFETY: `buf` is writable for 32 bytes.
        let n = unsafe { fread(buf.as_mut_ptr().cast(), 1, buf.len(), f) };
        assert_eq!(&buf[..n], b"purelibc-popen");
        // SAFETY: `f` was opened by `popen`.
        assert_eq!(unsafe { pclose(f) }, 0);
    }
}
