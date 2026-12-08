//! File-tree traversal (`<fts.h>`).
//!
//! The walker always uses path strings and never changes the process working
//! directory, which is the `FTS_NOCHDIR` access mode. `FTS`/`FTSENT` and
//! `FTS64`/`FTSENT64` share one layout because `off_t` and `ino_t` are 64-bit.
//! Directory cycles are detected by walking the active parent chain. The
//! `hash_table` / `cycle_check_state` pointers and [`__I_ring`] stay null or
//! zero; they are part of the ABI and are not consulted.

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_long, c_short, c_uint, c_ushort, c_void};
use core::mem::{align_of, offset_of, size_of};
use core::ptr::{self, null_mut};

use crate::dirent::{
    DT_BLK, DT_CHR, DT_DIR, DT_FIFO, DT_LNK, DT_REG, DT_SOCK, DT_UNKNOWN, closedir,
    dirent as Dirent, opendir, readdir,
};
use crate::errno::{EINVAL, ENAMETOOLONG, ENOENT, ENOMEM, get_errno, set_errno};
use crate::fcntl::AT_FDCWD;
use crate::malloc::{free, malloc, realloc};
use crate::stdlib::qsort::qsort;
use crate::string::{strcmp, strlen, strrchr};
use crate::sys::stat::{S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK};
use crate::types::{dev_t, ino_t, mode_t, nlink_t, stat as Stat};

/// Follow command-line symbolic links (`FTS_COMFOLLOW`).
pub const FTS_COMFOLLOW: c_int = 0x0001;
/// Logical walk: follow symbolic links (`FTS_LOGICAL`).
pub const FTS_LOGICAL: c_int = 0x0002;
/// Do not change the process working directory (`FTS_NOCHDIR`).
pub const FTS_NOCHDIR: c_int = 0x0004;
/// Skip `stat` when the directory entry type is already known (`FTS_NOSTAT`).
pub const FTS_NOSTAT: c_int = 0x0008;
/// Physical walk: do not follow symbolic links (`FTS_PHYSICAL`).
pub const FTS_PHYSICAL: c_int = 0x0010;
/// Return `.` and `..` entries (`FTS_SEEDOT`).
pub const FTS_SEEDOT: c_int = 0x0020;
/// Do not descend into a directory on a different device (`FTS_XDEV`).
pub const FTS_XDEV: c_int = 0x0040;
/// Return whiteout entries (`FTS_WHITEOUT`).
pub const FTS_WHITEOUT: c_int = 0x0080;
/// `fts_children` returns names only (`FTS_NAMEONLY`).
pub const FTS_NAMEONLY: c_int = 0x0100;
/// Unrecoverable error; further reads return null (`FTS_STOP`).
pub const FTS_STOP: c_int = 0x0200;
/// Detect cycles with an active-directory set (`FTS_TIGHT_CYCLE_CHECK`).
pub const FTS_TIGHT_CYCLE_CHECK: c_int = 0x0400;
/// Maintain a virtual cwd file descriptor instead of calling `chdir` (`FTS_CWDFD`).
pub const FTS_CWDFD: c_int = 0x0800;
/// Defer `stat` until an entry is visited (`FTS_DEFER_STAT`).
pub const FTS_DEFER_STAT: c_int = 0x1000;
/// Do not strip trailing slashes from the paths passed to `fts_open` (`FTS_VERBATIM`).
pub const FTS_VERBATIM: c_int = 0x2000;
/// Do not descend into a directory on a different device (`FTS_MOUNT`).
pub const FTS_MOUNT: c_int = 0x4000;
/// Bits a caller may set in `fts_open` (`FTS_OPTIONMASK`).
pub const FTS_OPTIONMASK: c_int = 0x7fff;

/// Level of the synthetic parent of the command-line roots (`FTS_ROOTPARENTLEVEL`).
pub const FTS_ROOTPARENTLEVEL: c_short = -1;
/// Level of a command-line root (`FTS_ROOTLEVEL`).
pub const FTS_ROOTLEVEL: c_short = 0;

/// Directory, pre-order (`FTS_D`).
pub const FTS_D: c_int = 1;
/// Directory that would close a cycle (`FTS_DC`).
pub const FTS_DC: c_int = 2;
/// Not a regular file, directory, or symlink (`FTS_DEFAULT`).
pub const FTS_DEFAULT: c_int = 3;
/// Directory that could not be opened (`FTS_DNR`).
pub const FTS_DNR: c_int = 4;
/// `.` or `..` (`FTS_DOT`).
pub const FTS_DOT: c_int = 5;
/// Directory, post-order (`FTS_DP`).
pub const FTS_DP: c_int = 6;
/// Error, with `fts_errno` set (`FTS_ERR`).
pub const FTS_ERR: c_int = 7;
/// Regular file (`FTS_F`).
pub const FTS_F: c_int = 8;
/// Synthetic starting node, not returned to the caller (`FTS_INIT`).
pub const FTS_INIT: c_int = 9;
/// `stat` failed (`FTS_NS`).
pub const FTS_NS: c_int = 10;
/// No `stat` was requested (`FTS_NSOK`).
pub const FTS_NSOK: c_int = 11;
/// Symbolic link (`FTS_SL`).
pub const FTS_SL: c_int = 12;
/// Symbolic link whose target does not exist (`FTS_SLNONE`).
pub const FTS_SLNONE: c_int = 13;
/// Whiteout (`FTS_W`).
pub const FTS_W: c_int = 14;

/// Do not `chdir` back to the parent (`FTS_DONTCHDIR`).
pub const FTS_DONTCHDIR: c_int = 0x01;
/// This entry was reached by following a symbolic link (`FTS_SYMFOLLOW`).
pub const FTS_SYMFOLLOW: c_int = 0x02;
/// `fts_set` requested `FTS_FOLLOW` and the link was followed (`FTS_FOLLOWED`).
pub const FTS_FOLLOWED: c_int = 0x04;

/// Revisit the current entry (`FTS_AGAIN`).
pub const FTS_AGAIN: c_int = 1;
/// Follow a symbolic link (`FTS_FOLLOW`).
pub const FTS_FOLLOW: c_int = 2;
/// No `fts_set` instruction (`FTS_NOINSTR`).
pub const FTS_NOINSTR: c_int = 3;
/// Do not visit this entry, or do not descend if it is a directory (`FTS_SKIP`).
pub const FTS_SKIP: c_int = 4;

/// Comparator passed to `fts_open` (`int (*)(const FTSENT **, const FTSENT **)`).
pub type FtsCompar =
    Option<unsafe extern "C" fn(*const *const FTSENT, *const *const FTSENT) -> c_int>;

type QsortCompar = unsafe extern "C" fn(*const c_void, *const c_void) -> c_int;

/// Longest path stored in `FTSENT.fts_pathlen` (`unsigned short`).
const PATH_LEN_MAX: usize = u16::MAX as usize;
/// Buffer capacity for that path plus its terminating NUL.
const PATH_CAP_MAX: usize = PATH_LEN_MAX + 1;

/// Build a child list for `fts_read`.
const BUILD_READ: u8 = 0;
/// Build a child list for `fts_children`.
const BUILD_CHILD: u8 = 1;
/// Build a names-only child list.
const BUILD_NAMES: u8 = 2;

/// File-descriptor ring kept on `FTS` (`struct __I_ring`).
///
/// This walker does not push descriptors onto the ring. Every field stays zero.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct __I_ring {
    /// Ring slots. Unused entries are the default value.
    pub ir_data: [c_int; 4],
    /// Value stored in unused slots.
    pub ir_default_val: c_int,
    /// Index of the front element.
    pub ir_front: c_uint,
    /// Index of the back element.
    pub ir_back: c_uint,
    /// True when the ring holds no descriptors.
    pub ir_empty: bool,
}

/// Opaque cycle-detection pointer stored in [`FTS::fts_cycle`].
///
/// Both members are null in this walker. The active parent chain is enough to
/// report [`FTS_DC`].
#[repr(C)]
pub union fts_cycle {
    /// Active directory set used with `FTS_TIGHT_CYCLE_CHECK`.
    pub ht: *mut c_void,
    /// Lazy cycle-check state.
    pub state: *mut c_void,
}

/// File-tree stream (`FTS` / `FTS64`).
#[repr(C)]
pub struct FTS {
    /// Entry most recently returned by `fts_read`, or the synthetic start node.
    pub fts_cur: *mut FTSENT,
    /// Linked list from the latest `fts_children` call.
    pub fts_child: *mut FTSENT,
    /// Scratch array used when a comparison function sorts siblings.
    pub fts_array: *mut *mut FTSENT,
    /// Device of the command-line root currently being walked.
    pub fts_dev: dev_t,
    /// Buffer holding the path of the current entry.
    pub fts_path: *mut c_char,
    /// Descriptor for the directory where `fts_open` was called, or `-1` when unused.
    pub fts_rfd: c_int,
    /// Allocated size of [`Self::fts_path`], in bytes.
    pub fts_pathlen: c_int,
    /// Capacity of [`Self::fts_array`], in entries.
    pub fts_nitems: c_int,
    /// Sibling comparison function, or null to keep directory order.
    pub fts_compar: Option<QsortCompar>,
    /// Option bits from `fts_open`, plus private state such as `FTS_STOP`.
    pub fts_options: c_int,
    /// Virtual working-directory descriptor, or `AT_FDCWD`.
    pub fts_cwd_fd: c_int,
    /// Per-device leaf-optimization cache. Always null here.
    pub fts_leaf_optimization_works_ht: *mut c_void,
    /// Cycle-detection table. Always null here.
    pub fts_cycle: fts_cycle,
    /// Parent-directory descriptor ring. Left zeroed.
    pub fts_fd_ring: __I_ring,
}

/// 64-bit stream. Identical to [`FTS`] on this libc.
pub type FTS64 = FTS;

/// One file in a traversal (`FTSENT` / `FTSENT64`).
///
/// `fts_name` is a flexible array. The entry and its `struct stat` buffer are
/// one allocation; free the entry only with `fts_close` or by letting the
/// walker discard it.
#[repr(C)]
pub struct FTSENT {
    /// Other entry that makes this directory a cycle, or null.
    pub fts_cycle: *mut FTSENT,
    /// Parent directory, or the synthetic root parent.
    pub fts_parent: *mut FTSENT,
    /// Next entry in the same directory.
    pub fts_link: *mut FTSENT,
    /// Application-defined integer. The walker does not interpret it.
    pub fts_number: c_long,
    /// Application-defined pointer. The walker does not interpret it.
    pub fts_pointer: *mut c_void,
    /// Path that can be passed to `stat` or `open` for this entry.
    pub fts_accpath: *mut c_char,
    /// Path of this entry relative to the root of the walk.
    pub fts_path: *mut c_char,
    /// `errno` for [`FTS_DNR`], [`FTS_ERR`], or [`FTS_NS`].
    pub fts_errno: c_int,
    /// Descriptor opened while following a symlink, or `-1`.
    pub fts_symfd: c_int,
    /// Length of the path in [`Self::fts_path`], not counting the NUL.
    pub fts_pathlen: c_ushort,
    /// Length of [`Self::fts_name`], not counting the NUL.
    pub fts_namelen: c_ushort,
    /// Inode number from the last successful `stat`.
    pub fts_ino: ino_t,
    /// Device number from the last successful `stat`.
    pub fts_dev: dev_t,
    /// Link count from the last successful `stat`.
    pub fts_nlink: nlink_t,
    /// Depth, from [`FTS_ROOTPARENTLEVEL`] up.
    pub fts_level: c_short,
    /// Kind of entry (`FTS_D`, `FTS_F`, and the other `FTS_*` info values).
    pub fts_info: c_ushort,
    /// Private flags (`FTS_SYMFOLLOW` and the other flag bits).
    pub fts_flags: c_ushort,
    /// Instruction stored by `fts_set`.
    pub fts_instr: c_ushort,
    /// `stat` buffer for this entry. Null only if allocation of the entry failed.
    pub fts_statp: *mut Stat,
    /// File name. Bytes after the first live in the same allocation.
    pub fts_name: [c_char; 1],
}

/// 64-bit entry. Identical to [`FTSENT`] on this libc.
pub type FTSENT64 = FTSENT;

const _: () = {
    assert!(size_of::<__I_ring>() == 32);
    assert!(align_of::<__I_ring>() == 4);
    assert!(offset_of!(__I_ring, ir_data) == 0);
    assert!(offset_of!(__I_ring, ir_default_val) == 16);
    assert!(offset_of!(__I_ring, ir_front) == 20);
    assert!(offset_of!(__I_ring, ir_back) == 24);
    assert!(offset_of!(__I_ring, ir_empty) == 28);

    assert!(size_of::<FTS>() == 120);
    assert!(align_of::<FTS>() == 8);
    assert!(offset_of!(FTS, fts_cur) == 0);
    assert!(offset_of!(FTS, fts_child) == 8);
    assert!(offset_of!(FTS, fts_array) == 16);
    assert!(offset_of!(FTS, fts_dev) == 24);
    assert!(offset_of!(FTS, fts_path) == 32);
    assert!(offset_of!(FTS, fts_rfd) == 40);
    assert!(offset_of!(FTS, fts_pathlen) == 44);
    assert!(offset_of!(FTS, fts_nitems) == 48);
    assert!(offset_of!(FTS, fts_compar) == 56);
    assert!(offset_of!(FTS, fts_options) == 64);
    assert!(offset_of!(FTS, fts_cwd_fd) == 68);
    assert!(offset_of!(FTS, fts_leaf_optimization_works_ht) == 72);
    assert!(offset_of!(FTS, fts_cycle) == 80);
    assert!(offset_of!(FTS, fts_fd_ring) == 88);
    assert!(size_of::<Option<QsortCompar>>() == size_of::<*const c_void>());

    assert!(offset_of!(FTSENT, fts_cycle) == 0);
    assert!(offset_of!(FTSENT, fts_parent) == 8);
    assert!(offset_of!(FTSENT, fts_link) == 16);
    assert!(offset_of!(FTSENT, fts_number) == 24);
    assert!(offset_of!(FTSENT, fts_pointer) == 32);
    assert!(offset_of!(FTSENT, fts_accpath) == 40);
    assert!(offset_of!(FTSENT, fts_path) == 48);
    assert!(offset_of!(FTSENT, fts_errno) == 56);
    assert!(offset_of!(FTSENT, fts_symfd) == 60);
    assert!(offset_of!(FTSENT, fts_pathlen) == 64);
    assert!(offset_of!(FTSENT, fts_namelen) == 66);
    assert!(offset_of!(FTSENT, fts_ino) == 72);
    assert!(offset_of!(FTSENT, fts_dev) == 80);
    assert!(offset_of!(FTSENT, fts_nlink) == 88);
    assert!(offset_of!(FTSENT, fts_statp) == 104);
    assert!(offset_of!(FTSENT, fts_name) == 112);
    assert!(size_of::<FTSENT>() == 120);
    assert!(align_of::<FTSENT>() == 8);
};

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(offset_of!(FTSENT, fts_level) == 96);
    assert!(offset_of!(FTSENT, fts_info) == 98);
    assert!(offset_of!(FTSENT, fts_flags) == 100);
    assert!(offset_of!(FTSENT, fts_instr) == 102);
};

#[cfg(target_arch = "aarch64")]
const _: () = {
    assert!(offset_of!(FTSENT, fts_level) == 92);
    assert!(offset_of!(FTSENT, fts_info) == 94);
    assert!(offset_of!(FTSENT, fts_flags) == 96);
    assert!(offset_of!(FTSENT, fts_instr) == 98);
};

struct ArgScan {
    count: usize,
    max_len: usize,
}

struct ChildList {
    head: *mut FTSENT,
    tail: *mut FTSENT,
    nitems: usize,
    wrote: bool,
}

fn has_opt(sp: &FTS, flag: c_int) -> bool {
    sp.fts_options & flag != 0
}

fn info_u(kind: c_int) -> c_ushort {
    kind as c_ushort
}

fn compar_for_qsort(compar: FtsCompar) -> Option<QsortCompar> {
    let compar = compar?;
    // SAFETY: both are `extern "C"` functions of two pointer arguments returning
    // `c_int`. `qsort` passes pointers to `FTSENT *` elements (`const FTSENT **`).
    Some(unsafe {
        core::mem::transmute::<
            unsafe extern "C" fn(*const *const FTSENT, *const *const FTSENT) -> c_int,
            QsortCompar,
        >(compar)
    })
}

fn level_of(ent: *const FTSENT) -> c_short {
    // SAFETY: `ent` is a live entry owned by the stream.
    unsafe { (*ent).fts_level }
}

fn info_of_ent(ent: *const FTSENT) -> c_ushort {
    // SAFETY: `ent` is a live entry owned by the stream.
    unsafe { (*ent).fts_info }
}

fn instr_of(ent: *const FTSENT) -> c_int {
    // SAFETY: `ent` is a live entry owned by the stream.
    unsafe { c_int::from((*ent).fts_instr) }
}

fn errno_of(ent: *const FTSENT) -> c_int {
    // SAFETY: `ent` is a live entry owned by the stream.
    unsafe { (*ent).fts_errno }
}

fn pathlen_of(ent: *const FTSENT) -> usize {
    // SAFETY: `ent` is a live entry owned by the stream.
    unsafe { usize::from((*ent).fts_pathlen) }
}

fn namelen_of(ent: *const FTSENT) -> usize {
    // SAFETY: `ent` is a live entry owned by the stream.
    unsafe { usize::from((*ent).fts_namelen) }
}

fn name_ptr(ent: *const FTSENT) -> *const c_char {
    // SAFETY: `ent` is a live entry and `fts_name` is NUL-terminated.
    unsafe { (*ent).fts_name.as_ptr() }
}

fn name_ptr_mut(ent: *mut FTSENT) -> *mut c_char {
    // SAFETY: `ent` is a live entry and `fts_name` is NUL-terminated.
    unsafe { (*ent).fts_name.as_mut_ptr() }
}

fn parent_of(ent: *const FTSENT) -> *mut FTSENT {
    // SAFETY: `ent` is a live entry owned by the stream.
    unsafe { (*ent).fts_parent }
}

fn link_of(ent: *const FTSENT) -> *mut FTSENT {
    // SAFETY: `ent` is a live entry owned by the stream.
    unsafe { (*ent).fts_link }
}

fn dev_of(ent: *const FTSENT) -> dev_t {
    // SAFETY: `ent` is a live entry owned by the stream.
    unsafe { (*ent).fts_dev }
}

fn accpath_of(ent: *const FTSENT) -> *mut c_char {
    // SAFETY: `ent` is a live entry owned by the stream.
    unsafe { (*ent).fts_accpath }
}

fn validate_options(options: c_int) -> Result<(), c_int> {
    if options & !FTS_OPTIONMASK != 0 || options & (FTS_NAMEONLY | FTS_STOP) != 0 {
        return Err(EINVAL);
    }
    if options & FTS_NOCHDIR != 0 && options & FTS_CWDFD != 0 {
        return Err(EINVAL);
    }
    Ok(())
}

fn trimmed_root_len(bytes: &[u8], verbatim: bool) -> usize {
    if verbatim || bytes.len() <= 1 || bytes == b"//" {
        return bytes.len();
    }
    let mut n = bytes.len();
    while n > 1 && bytes[n - 1] == b'/' {
        n -= 1;
    }
    n
}

fn scan_argv(argv: *const *mut c_char, verbatim: bool) -> Result<ArgScan, c_int> {
    if argv.is_null() {
        return Err(EINVAL);
    }
    let mut count = 0usize;
    let mut max_len = 0usize;
    loop {
        // SAFETY: `argv` is a NULL-terminated array and `count` has not passed the terminator.
        let arg = unsafe { *argv.add(count) };
        if arg.is_null() {
            break;
        }
        if count == c_int::MAX as usize {
            return Err(EINVAL);
        }
        // SAFETY: `arg` is a NUL-terminated path from the caller.
        let len = unsafe { strlen(arg) };
        if len == 0 {
            return Err(ENOENT);
        }
        // SAFETY: `strlen` reported `len` initialized bytes before the NUL.
        let bytes = unsafe { core::slice::from_raw_parts(arg.cast::<u8>(), len) };
        let nlen = trimmed_root_len(bytes, verbatim);
        if nlen > PATH_LEN_MAX {
            return Err(ENAMETOOLONG);
        }
        max_len = max_len.max(nlen);
        count += 1;
    }
    if count == 0 {
        return Err(EINVAL);
    }
    Ok(ArgScan { count, max_len })
}

fn stat_offset(namelen: usize) -> usize {
    let name_end = offset_of!(FTSENT, fts_name) + namelen + 1;
    name_end.div_ceil(align_of::<Stat>()) * align_of::<Stat>()
}

fn entry_size(namelen: usize) -> Option<usize> {
    stat_offset(namelen).checked_add(size_of::<Stat>())
}

fn alloc_entry(path: *mut c_char, name: *const c_char, namelen: usize) -> *mut FTSENT {
    let Some(total) = entry_size(namelen) else {
        set_errno(ENOMEM);
        return null_mut();
    };
    let raw = malloc(total).cast::<u8>();
    if raw.is_null() {
        return null_mut();
    }
    // SAFETY: `raw` is `total` writable bytes. `name` has `namelen` bytes, and
    // `stat_offset` places the stat buffer after the NUL inside `total`.
    unsafe {
        ptr::write_bytes(raw, 0, total);
        let ent = raw.cast::<FTSENT>();
        let name_dst = (*ent).fts_name.as_mut_ptr();
        if namelen > 0 {
            ptr::copy_nonoverlapping(name, name_dst, namelen);
        }
        *name_dst.add(namelen) = 0;
        (*ent).fts_statp = raw.add(stat_offset(namelen)).cast::<Stat>();
        (*ent).fts_namelen = namelen as c_ushort;
        (*ent).fts_path = path;
        (*ent).fts_accpath = name_dst;
        (*ent).fts_instr = info_u(FTS_NOINSTR);
        (*ent).fts_symfd = -1;
        ent
    }
}

fn free_entry(ent: *mut FTSENT) {
    if !ent.is_null() {
        // SAFETY: `ent` was allocated by `alloc_entry` and has not been freed.
        unsafe { free(ent.cast()) };
    }
}

fn fts_lfree(mut head: *mut FTSENT) {
    while !head.is_null() {
        // SAFETY: `head` is a walker-owned linked entry.
        let next = unsafe { (*head).fts_link };
        free_entry(head);
        head = next;
    }
}

fn free_tree(mut ent: *mut FTSENT) {
    if ent.is_null() {
        return;
    }
    // SAFETY: `ent` starts a walker-owned chain of siblings and parents.
    unsafe {
        while (*ent).fts_level >= FTS_ROOTLEVEL {
            let link = (*ent).fts_link;
            let parent = (*ent).fts_parent;
            let next = if !link.is_null() { link } else { parent };
            free_entry(ent);
            if next.is_null() {
                return;
            }
            ent = next;
        }
        free_entry(ent);
    }
}

fn fail_open(sp: *mut FTS, parent: *mut FTSENT, root: *mut FTSENT) -> *mut FTS {
    let err = get_errno();
    fts_lfree(root);
    free_entry(parent);
    if !sp.is_null() {
        // SAFETY: `sp` was allocated in `fts_open` and still owns its buffers.
        unsafe {
            free((*sp).fts_path.cast());
            free((*sp).fts_array.cast());
            free(sp.cast());
        }
    }
    set_errno(if err == 0 { ENOMEM } else { err });
    null_mut()
}

fn adjust_entry(ent: *mut FTSENT, old: *mut c_char, new: *mut c_char, old_cap: usize) {
    // SAFETY: `ent` is a live entry whose `fts_path` is either `old` or already `new`.
    unsafe {
        let node = &mut *ent;
        if node.fts_path != old {
            return;
        }
        let name = node.fts_name.as_mut_ptr();
        if node.fts_accpath != name {
            let off = node.fts_accpath.offset_from(old);
            if let Ok(off_us) = usize::try_from(off)
                && off_us < old_cap
            {
                node.fts_accpath = new.add(off_us);
            }
        }
        node.fts_path = new;
    }
}

fn adjust_chain(mut ent: *mut FTSENT, old: *mut c_char, new: *mut c_char, old_cap: usize) {
    while !ent.is_null() {
        let level = level_of(ent);
        let link = link_of(ent);
        let parent = parent_of(ent);
        adjust_entry(ent, old, new, old_cap);
        if level <= FTS_ROOTPARENTLEVEL {
            break;
        }
        ent = if !link.is_null() { link } else { parent };
    }
}

fn grow_path(sp: &mut FTS, min_cap: usize, extra: *mut FTSENT) -> Result<(), c_int> {
    if min_cap > PATH_CAP_MAX {
        set_errno(ENAMETOOLONG);
        return Err(ENAMETOOLONG);
    }
    let cur = usize::try_from(sp.fts_pathlen).unwrap_or(0);
    if !sp.fts_path.is_null() && cur >= min_cap {
        return Ok(());
    }
    let new_len = min_cap.saturating_add(256).min(PATH_CAP_MAX).max(min_cap);
    let Ok(pathlen) = c_int::try_from(new_len) else {
        set_errno(ENAMETOOLONG);
        return Err(ENAMETOOLONG);
    };
    let old = sp.fts_path;
    let fresh = if old.is_null() {
        malloc(new_len).cast::<c_char>()
    } else {
        // SAFETY: `old` came from `malloc` or `realloc` and `new_len` is non-zero.
        unsafe { realloc(old.cast(), new_len) }.cast::<c_char>()
    };
    if fresh.is_null() {
        return Err(ENOMEM);
    }
    if old.is_null() {
        // SAFETY: `fresh` has at least one writable byte.
        unsafe { *fresh = 0 };
    }
    sp.fts_path = fresh;
    sp.fts_pathlen = pathlen;
    if !old.is_null() && old != fresh {
        adjust_chain(sp.fts_cur, old, fresh, cur);
        adjust_chain(sp.fts_child, old, fresh, cur);
        adjust_chain(extra, old, fresh, cur);
    }
    Ok(())
}

fn restore_parent(sp: &FTS, parent_len: usize) {
    let cap = usize::try_from(sp.fts_pathlen).unwrap_or(0);
    if sp.fts_path.is_null() || parent_len >= cap {
        return;
    }
    // SAFETY: `parent_len < cap` and `fts_path` has `cap` bytes.
    unsafe { *sp.fts_path.add(parent_len) = 0 };
}

fn name_index(sp: &FTS, parent_len: usize) -> usize {
    if parent_len == 0 || sp.fts_path.is_null() {
        return 0;
    }
    // SAFETY: `parent_len` is the current path length, so index `parent_len - 1` is inside it.
    let slash = unsafe { *sp.fts_path.add(parent_len - 1) } == b'/' as c_char;
    if slash { parent_len } else { parent_len + 1 }
}

fn ensure_child_path(
    sp: &mut FTS,
    parent_len: usize,
    namelen: usize,
    extra: *mut FTSENT,
) -> Result<usize, c_int> {
    let name_at = name_index(sp, parent_len);
    let Some(full) = name_at.checked_add(namelen) else {
        set_errno(ENAMETOOLONG);
        return Err(ENAMETOOLONG);
    };
    if full > PATH_LEN_MAX {
        set_errno(ENAMETOOLONG);
        return Err(ENAMETOOLONG);
    }
    grow_path(sp, full + 1, extra)?;
    Ok(name_index(sp, parent_len))
}

fn write_child_name(sp: &FTS, name_at: usize, name: *const c_char, namelen: usize) {
    // SAFETY: `ensure_child_path` reserved `name_at + namelen + 1` bytes, and `name` has `namelen` bytes.
    unsafe {
        if name_at > 0 {
            *sp.fts_path.add(name_at - 1) = b'/' as c_char;
        }
        if namelen > 0 {
            ptr::copy_nonoverlapping(name, sp.fts_path.add(name_at), namelen);
        }
        *sp.fts_path.add(name_at + namelen) = 0;
    }
}

fn is_dot(name: *const c_char) -> bool {
    if name.is_null() {
        return false;
    }
    // SAFETY: `name` is NUL-terminated, as are the two literals.
    unsafe { strcmp(name, c".".as_ptr()) == 0 || strcmp(name, c"..".as_ptr()) == 0 }
}

fn find_cycle(ent: *mut FTSENT) -> *mut FTSENT {
    // SAFETY: `ent` is a live entry; parents form a finite chain ending at the root parent.
    unsafe {
        let dev = (*ent).fts_dev;
        let ino = (*ent).fts_ino;
        let mut parent = (*ent).fts_parent;
        while !parent.is_null() && (*parent).fts_level >= FTS_ROOTLEVEL {
            if (*parent).fts_dev == dev && (*parent).fts_ino == ino {
                return parent;
            }
            parent = (*parent).fts_parent;
        }
    }
    null_mut()
}

fn fts_stat(sp: &FTS, ent: *mut FTSENT, follow_arg: bool) -> c_ushort {
    // SAFETY: `ent` is a live entry with a NUL-terminated access path when non-null.
    let (level, sbp, acc) = unsafe { ((*ent).fts_level, (*ent).fts_statp, (*ent).fts_accpath) };
    if sbp.is_null() || acc.is_null() {
        // SAFETY: `ent` is the live entry whose stat buffer or path is missing.
        unsafe { (*ent).fts_errno = if sbp.is_null() { EINVAL } else { ENOENT } };
        return info_u(FTS_NS);
    }
    let follow = follow_arg
        || has_opt(sp, FTS_LOGICAL)
        || (has_opt(sp, FTS_COMFOLLOW) && level == FTS_ROOTLEVEL);
    // SAFETY: `ent` is the live entry being classified.
    unsafe { (*ent).fts_cycle = null_mut() };
    let rc = if follow {
        // SAFETY: `acc` is NUL-terminated and `sbp` points at this entry's stat buffer.
        unsafe { crate::sys::stat::stat(acc, sbp) }
    } else {
        // SAFETY: `acc` is NUL-terminated and `sbp` points at this entry's stat buffer.
        unsafe { crate::sys::stat::lstat(acc, sbp) }
    };
    if rc != 0 {
        let err = get_errno();
        if follow {
            // SAFETY: same path and buffer as the failed `stat`.
            let link_rc = unsafe { crate::sys::stat::lstat(acc, sbp) };
            if link_rc == 0 {
                set_errno(0);
                return info_u(FTS_SLNONE);
            }
        }
        // SAFETY: `sbp` points at one `Stat` inside the entry allocation.
        unsafe {
            ptr::write_bytes(sbp, 0, 1);
            (*ent).fts_errno = err;
        }
        return info_u(FTS_NS);
    }
    // SAFETY: `stat`/`lstat` filled `sbp`, and `ent` is the same live entry.
    unsafe {
        (*ent).fts_dev = (*sbp).st_dev;
        (*ent).fts_ino = (*sbp).st_ino;
        (*ent).fts_nlink = (*sbp).st_nlink;
        (*ent).fts_errno = 0;
        let mode = (*sbp).st_mode & S_IFMT;
        if mode == S_IFDIR {
            if is_dot((*ent).fts_name.as_ptr()) {
                return info_u(if level == FTS_ROOTLEVEL {
                    FTS_D
                } else {
                    FTS_DOT
                });
            }
            let cycle = find_cycle(ent);
            if !cycle.is_null() {
                (*ent).fts_cycle = cycle;
                return info_u(FTS_DC);
            }
            return info_u(FTS_D);
        }
        if mode == S_IFLNK {
            return info_u(FTS_SL);
        }
        if mode == S_IFREG {
            return info_u(FTS_F);
        }
        info_u(FTS_DEFAULT)
    }
}

fn link_tail(list: &mut ChildList, ent: *mut FTSENT) {
    // SAFETY: `ent` is a fresh entry and `list.tail` is the previous sibling when the list is non-empty.
    unsafe { (*ent).fts_link = null_mut() };
    if list.head.is_null() {
        list.head = ent;
        list.tail = ent;
    } else {
        // SAFETY: `list.tail` was set the last time an entry was linked.
        unsafe { (*list.tail).fts_link = ent };
        list.tail = ent;
    }
    list.nitems += 1;
}

fn dtype_mode(dtype: u8) -> mode_t {
    match dtype {
        DT_FIFO => S_IFIFO,
        DT_CHR => S_IFCHR,
        DT_DIR => S_IFDIR,
        DT_BLK => S_IFBLK,
        DT_REG => S_IFREG,
        DT_LNK => S_IFLNK,
        DT_SOCK => S_IFSOCK,
        _ => 0,
    }
}

fn should_stat(sp: &FTS, kind: u8, dtype: u8) -> bool {
    if kind == BUILD_NAMES {
        return false;
    }
    if has_opt(sp, FTS_NOSTAT) && has_opt(sp, FTS_PHYSICAL) && !has_opt(sp, FTS_LOGICAL) {
        return dtype == DT_UNKNOWN || dtype == DT_DIR;
    }
    true
}

fn push_dirent(
    sp: &mut FTS,
    cur: *mut FTSENT,
    dp: *mut Dirent,
    child_level: c_short,
    parent_len: usize,
    list: &mut ChildList,
    kind: u8,
) -> Result<(), c_int> {
    // SAFETY: `dp` is the current `readdir` entry; its name is NUL-terminated.
    let (name, dtype) = unsafe { ((*dp).d_name.as_ptr(), (*dp).d_type) };
    // SAFETY: `readdir` NUL-terminates `d_name`.
    let namelen = unsafe { strlen(name) };
    if namelen == 0 || (namelen > PATH_LEN_MAX) {
        if namelen == 0 {
            return Ok(());
        }
        return Err(ENAMETOOLONG);
    }
    if !has_opt(sp, FTS_SEEDOT) && is_dot(name) {
        return Ok(());
    }
    let stat_it = should_stat(sp, kind, dtype);
    let name_at = if stat_it {
        ensure_child_path(sp, parent_len, namelen, list.head)?
    } else {
        name_index(sp, parent_len)
    };
    let Some(full) = name_at.checked_add(namelen) else {
        return Err(ENAMETOOLONG);
    };
    if full > PATH_LEN_MAX {
        return Err(ENAMETOOLONG);
    }
    let ent = alloc_entry(sp.fts_path, name, namelen);
    if ent.is_null() {
        return Err(ENOMEM);
    }
    // Depth and parent are inputs to classification. `fts_stat` uses the depth
    // to keep `.` and `..` as `FTS_DOT`, and walks parents to report a directory
    // cycle as `FTS_DC`. Both have to be visible before that call.
    // SAFETY: `ent` is the fresh entry and `cur` is the directory being read.
    unsafe {
        (*ent).fts_pathlen = full as c_ushort;
        (*ent).fts_level = child_level;
        (*ent).fts_parent = cur;
    }
    if stat_it {
        write_child_name(sp, name_at, name, namelen);
        list.wrote = true;
        // SAFETY: `ent` was just allocated and its access path is the stream buffer.
        unsafe {
            (*ent).fts_path = sp.fts_path;
            (*ent).fts_accpath = sp.fts_path;
            (*ent).fts_info = fts_stat(sp, ent, false);
        }
    } else {
        let mode = dtype_mode(dtype);
        // SAFETY: `ent` was just allocated; `fts_statp` sits inside that allocation.
        unsafe {
            (*ent).fts_info = info_u(FTS_NSOK);
            if mode != 0 && !(*ent).fts_statp.is_null() {
                (*(*ent).fts_statp).st_mode = mode;
            }
        }
    }
    link_tail(list, ent);
    Ok(())
}

fn mark_stop(sp: &mut FTS, cur: *mut FTSENT, err: c_int) {
    sp.fts_options |= FTS_STOP;
    if !cur.is_null() {
        // SAFETY: `cur` is the directory whose child list failed.
        unsafe {
            (*cur).fts_info = info_u(FTS_ERR);
            (*cur).fts_errno = err;
        }
    }
    set_errno(err);
}

fn read_entries(
    sp: &mut FTS,
    cur: *mut FTSENT,
    dirp: *mut crate::dirent::DIR,
    kind: u8,
) -> *mut FTSENT {
    // SAFETY: `cur` is the live directory entry being expanded.
    let parent_len = pathlen_of(cur);
    let level = level_of(cur);
    if level == c_short::MAX {
        mark_stop(sp, cur, ENAMETOOLONG);
        return null_mut();
    }
    let child_level = level + 1;
    let mut list = ChildList {
        head: null_mut(),
        tail: null_mut(),
        nitems: 0,
        wrote: false,
    };
    let mut failure: Option<c_int> = None;
    loop {
        set_errno(0);
        // SAFETY: `dirp` is the open stream for this build.
        let dp = unsafe { readdir(dirp) };
        if dp.is_null() {
            let err = get_errno();
            if err != 0 {
                failure = Some(err);
            }
            break;
        }
        match push_dirent(sp, cur, dp, child_level, parent_len, &mut list, kind) {
            Ok(()) => {}
            Err(err) => {
                failure = Some(err);
                break;
            }
        }
    }
    if list.wrote {
        restore_parent(sp, parent_len);
    }
    if let Some(err) = failure {
        fts_lfree(list.head);
        mark_stop(sp, cur, err);
        return null_mut();
    }
    if list.nitems == 0 {
        return null_mut();
    }
    if sp.fts_compar.is_some() {
        list.head = fts_sort(sp, list.head, list.nitems);
    }
    list.head
}

fn fts_build(sp: &mut FTS, kind: u8) -> *mut FTSENT {
    let cur = sp.fts_cur;
    if cur.is_null() {
        return null_mut();
    }
    // SAFETY: `cur` is the stream's current entry.
    let acc = accpath_of(cur);
    if acc.is_null() {
        if kind == BUILD_READ {
            // SAFETY: `cur` is the directory that has no access path.
            unsafe {
                (*cur).fts_info = info_u(FTS_DNR);
                (*cur).fts_errno = ENOENT;
            }
            set_errno(ENOENT);
        }
        return null_mut();
    }
    // SAFETY: `acc` is the NUL-terminated path of the current directory.
    let dirp = unsafe { opendir(acc) };
    if dirp.is_null() {
        if kind == BUILD_READ {
            // SAFETY: `cur` is the directory `opendir` just failed to open.
            unsafe {
                (*cur).fts_errno = get_errno();
                (*cur).fts_info = info_u(FTS_DNR);
            }
        }
        return null_mut();
    }
    let head = read_entries(sp, cur, dirp, kind);
    let saved = get_errno();
    let stopped = has_opt(sp, FTS_STOP);
    // SAFETY: `dirp` was opened above and is closed exactly once.
    let _ = unsafe { closedir(dirp) };
    if stopped {
        set_errno(if saved == 0 { ENOMEM } else { saved });
        return null_mut();
    }
    if head.is_null() {
        set_errno(0);
        if kind == BUILD_READ {
            // SAFETY: `cur` is still the directory passed to `opendir`.
            unsafe { (*cur).fts_info = info_u(FTS_DP) };
        }
    }
    head
}

fn fts_sort(sp: &mut FTS, head: *mut FTSENT, nitems: usize) -> *mut FTSENT {
    let Some(compar) = sp.fts_compar else {
        return head;
    };
    if nitems < 2 || head.is_null() {
        return head;
    }
    let cap = usize::try_from(sp.fts_nitems).unwrap_or(0);
    if nitems > cap {
        let new_n = nitems.saturating_add(40);
        let Ok(new_n_i) = c_int::try_from(new_n) else {
            return head;
        };
        let Some(bytes) = new_n.checked_mul(size_of::<*mut FTSENT>()) else {
            return head;
        };
        let old = sp.fts_array;
        let fresh = if old.is_null() {
            malloc(bytes)
        } else {
            // SAFETY: `old` came from `malloc` or `realloc`.
            unsafe { realloc(old.cast(), bytes) }
        };
        if fresh.is_null() {
            if !old.is_null() {
                // SAFETY: `old` came from `malloc` or `realloc`.
                unsafe { free(old.cast()) };
            }
            sp.fts_array = null_mut();
            sp.fts_nitems = 0;
            return head;
        }
        sp.fts_array = fresh.cast();
        sp.fts_nitems = new_n_i;
    }
    let array = sp.fts_array;
    let mut actual = 0usize;
    let mut ent = head;
    while actual < nitems && !ent.is_null() {
        // SAFETY: `actual` is inside the sort array and `ent` is a linked entry.
        unsafe {
            *array.add(actual) = ent;
            ent = (*ent).fts_link;
        }
        actual += 1;
    }
    if actual < 2 {
        return head;
    }
    // SAFETY: `array` holds `actual` pointers and `compar` matches `qsort`'s callback.
    unsafe { qsort(array.cast(), actual, size_of::<*mut FTSENT>(), Some(compar)) };
    // SAFETY: `qsort` permuted those same `actual` pointers.
    unsafe {
        let new_head = *array;
        let mut i = 0usize;
        while i + 1 < actual {
            let cur = *array.add(i);
            (*cur).fts_link = *array.add(i + 1);
            i += 1;
        }
        (*(*array.add(actual - 1))).fts_link = null_mut();
        new_head
    }
}

fn fts_load(sp: &mut FTS, ent: *mut FTSENT) {
    let namelen = namelen_of(ent);
    let name = name_ptr_mut(ent);
    if grow_path(sp, namelen + 1, null_mut()).is_err() {
        sp.fts_options |= FTS_STOP;
        return;
    }
    // SAFETY: the path buffer holds `namelen + 1` bytes and `name` is NUL-terminated.
    unsafe {
        ptr::copy_nonoverlapping(name, sp.fts_path, namelen + 1);
        (*ent).fts_pathlen = namelen as c_ushort;
        let slash = strrchr(name, c_int::from(b'/'));
        if !slash.is_null() && (slash != name || *slash.add(1) != 0) {
            let base = slash.add(1);
            let blen = strlen(base);
            if blen > 0 && blen <= PATH_LEN_MAX {
                ptr::copy(base, name, blen + 1);
                (*ent).fts_namelen = blen as c_ushort;
            }
        }
        (*ent).fts_path = sp.fts_path;
        (*ent).fts_accpath = sp.fts_path;
        sp.fts_dev = (*ent).fts_dev;
    }
}

fn install_child(sp: &mut FTS, ent: *mut FTSENT) -> Result<(), c_int> {
    let parent = parent_of(ent);
    if parent.is_null() {
        return Ok(());
    }
    let parent_len = pathlen_of(parent);
    let name = name_ptr(ent);
    let namelen = namelen_of(ent);
    let name_at = ensure_child_path(sp, parent_len, namelen, null_mut())?;
    write_child_name(sp, name_at, name, namelen);
    let full = name_at + namelen;
    // SAFETY: `ent` is the child just placed in the shared path buffer.
    unsafe {
        (*ent).fts_pathlen = full as c_ushort;
        (*ent).fts_path = sp.fts_path;
        (*ent).fts_accpath = sp.fts_path;
    }
    Ok(())
}

fn note_followed(ent: *mut FTSENT, info: c_ushort) {
    if info != info_u(FTS_NS) && info != info_u(FTS_SLNONE) && info != info_u(FTS_SL) {
        // SAFETY: `ent` is the entry `fts_set` asked to follow.
        unsafe { (*ent).fts_flags |= info_u(FTS_FOLLOWED) };
    }
}

fn enter_dir(sp: &mut FTS, ent: *mut FTSENT, instr: c_int) -> *mut FTSENT {
    let dev = dev_of(ent);
    let cross = has_opt(sp, FTS_XDEV | FTS_MOUNT) && dev != sp.fts_dev;
    if instr == FTS_SKIP || cross {
        fts_lfree(sp.fts_child);
        sp.fts_child = null_mut();
        // SAFETY: `ent` is returned as the post-order directory.
        unsafe { (*ent).fts_info = info_u(FTS_DP) };
        return ent;
    }
    if !sp.fts_child.is_null() && has_opt(sp, FTS_NAMEONLY) {
        sp.fts_options &= !FTS_NAMEONLY;
        fts_lfree(sp.fts_child);
        sp.fts_child = null_mut();
    }
    if sp.fts_child.is_null() {
        sp.fts_child = fts_build(sp, BUILD_READ);
        if sp.fts_child.is_null() {
            if has_opt(sp, FTS_STOP) {
                return null_mut();
            }
            return ent;
        }
    }
    let child = sp.fts_child;
    sp.fts_child = null_mut();
    sp.fts_cur = child;
    if install_child(sp, child).is_err() {
        sp.fts_options |= FTS_STOP;
        return null_mut();
    }
    child
}

fn advance(sp: &mut FTS, mut ent: *mut FTSENT) -> *mut FTSENT {
    loop {
        let next = link_of(ent);
        if !next.is_null() {
            let prev = ent;
            ent = next;
            sp.fts_cur = ent;
            free_entry(prev);
            if level_of(ent) == FTS_ROOTLEVEL {
                fts_load(sp, ent);
                if has_opt(sp, FTS_STOP) {
                    return null_mut();
                }
                return ent;
            }
            let instr = instr_of(ent);
            if instr == FTS_SKIP {
                continue;
            }
            if instr == FTS_FOLLOW {
                let info = fts_stat(sp, ent, true);
                // SAFETY: `ent` is the sibling just selected and is still allocated.
                unsafe {
                    (*ent).fts_info = info;
                    (*ent).fts_instr = info_u(FTS_NOINSTR);
                }
                note_followed(ent, info);
            }
            if install_child(sp, ent).is_err() {
                sp.fts_options |= FTS_STOP;
                return null_mut();
            }
            return ent;
        }
        let parent = parent_of(ent);
        sp.fts_cur = parent;
        free_entry(ent);
        if parent.is_null() || level_of(parent) == FTS_ROOTPARENTLEVEL {
            free_entry(parent);
            set_errno(0);
            sp.fts_cur = null_mut();
            return null_mut();
        }
        ent = parent;
        let plen = pathlen_of(ent);
        restore_parent(sp, plen);
        let errno = errno_of(ent);
        // SAFETY: `ent` is the directory being returned in post-order.
        unsafe {
            (*ent).fts_path = sp.fts_path;
            (*ent).fts_accpath = sp.fts_path;
            (*ent).fts_info = info_u(if errno != 0 { FTS_ERR } else { FTS_DP });
        }
        return ent;
    }
}

fn open_roots(
    sp: *mut FTS,
    argv: *const *mut c_char,
    count: usize,
    verbatim: bool,
) -> Result<*mut FTSENT, ()> {
    let mut head: *mut FTSENT = null_mut();
    let mut tail: *mut FTSENT = null_mut();
    for i in 0..count {
        // SAFETY: `scan_argv` accepted this index, `argv[i]` is a non-empty C string, and `sp` owns its path buffer.
        let (arg, nlen, path) = unsafe {
            let arg = *argv.add(i);
            let len = strlen(arg);
            let bytes = core::slice::from_raw_parts(arg.cast::<u8>(), len);
            (arg, trimmed_root_len(bytes, verbatim), (*sp).fts_path)
        };
        let ent = alloc_entry(path, arg, nlen);
        if ent.is_null() {
            fts_lfree(head);
            return Err(());
        }
        // SAFETY: `ent` is a fresh root and `sp` is the stream being built.
        unsafe {
            (*ent).fts_level = FTS_ROOTLEVEL;
            (*ent).fts_link = null_mut();
            (*ent).fts_info = fts_stat(&*sp, ent, false);
        }
        if head.is_null() {
            head = ent;
            tail = ent;
        } else {
            // SAFETY: `tail` is the previous root.
            unsafe { (*tail).fts_link = ent };
            tail = ent;
        }
    }
    // SAFETY: `sp` is the stream under construction and `head` is the root list.
    unsafe {
        if (*sp).fts_compar.is_some() && count > 1 {
            head = fts_sort(&mut *sp, head, count);
        }
    }
    Ok(head)
}

/// Starts a file-tree walk (`fts_open`).
///
/// A null `argv`, an empty list, bits outside [`FTS_OPTIONMASK`], the private
/// bits [`FTS_NAMEONLY`] and [`FTS_STOP`], or [`FTS_NOCHDIR`] together with
/// [`FTS_CWDFD`] fail with `EINVAL`. An empty path fails with `ENOENT`. If
/// neither [`FTS_LOGICAL`] nor [`FTS_PHYSICAL`] is set, the walk is physical.
/// Trailing slashes are removed unless [`FTS_VERBATIM`] is set; `"//"` is kept,
/// and `"///"` becomes `"/"`.
///
/// The first `fts_read` returns the first root. Directory roots are then
/// visited pre-order ([`FTS_D`]) and later post-order ([`FTS_DP`]).
///
/// # Safety
///
/// `argv` must be null or a NULL-terminated array of NUL-terminated paths.
/// `compar`, when non-null, must be safe to call with two pointers to `FTSENT *`
/// for the lifetime of the stream.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fts_open(
    argv: *const *mut c_char,
    options: c_int,
    compar: FtsCompar,
) -> *mut FTS {
    if let Err(err) = validate_options(options) {
        set_errno(err);
        return null_mut();
    }
    let verbatim = options & FTS_VERBATIM != 0;
    let scanned = match scan_argv(argv, verbatim) {
        Ok(scanned) => scanned,
        Err(err) => {
            set_errno(err);
            return null_mut();
        }
    };
    let mut options = options;
    if options & (FTS_LOGICAL | FTS_PHYSICAL) == 0 {
        options |= FTS_PHYSICAL;
    }
    if options & FTS_LOGICAL != 0 {
        options |= FTS_NOCHDIR;
        options &= !FTS_CWDFD;
    }
    let sp = malloc(size_of::<FTS>()).cast::<FTS>();
    if sp.is_null() {
        return null_mut();
    }
    // SAFETY: `sp` is a fresh allocation for one `FTS`.
    unsafe {
        ptr::write(
            sp,
            FTS {
                fts_cur: null_mut(),
                fts_child: null_mut(),
                fts_array: null_mut(),
                fts_dev: 0,
                fts_path: null_mut(),
                fts_rfd: -1,
                fts_pathlen: 0,
                fts_nitems: 0,
                fts_compar: compar_for_qsort(compar),
                fts_options: options,
                fts_cwd_fd: AT_FDCWD,
                fts_leaf_optimization_works_ht: null_mut(),
                fts_cycle: fts_cycle { ht: null_mut() },
                fts_fd_ring: __I_ring {
                    ir_data: [0; 4],
                    ir_default_val: 0,
                    ir_front: 0,
                    ir_back: 0,
                    ir_empty: false,
                },
            },
        );
    }
    let initial = (scanned.max_len + 1).max(1024);
    // SAFETY: `sp` was initialized above and is not aliased.
    if unsafe { grow_path(&mut *sp, initial, null_mut()) }.is_err() {
        return fail_open(sp, null_mut(), null_mut());
    }
    // SAFETY: the path buffer was allocated and `sp` is still owned by this call.
    let path = unsafe { (*sp).fts_path };
    let parent = alloc_entry(path, c"".as_ptr(), 0);
    if parent.is_null() {
        return fail_open(sp, null_mut(), null_mut());
    }
    // SAFETY: `parent` is the fresh synthetic parent.
    unsafe { (*parent).fts_level = FTS_ROOTPARENTLEVEL };
    let root = match open_roots(sp, argv, scanned.count, verbatim) {
        Ok(root) => root,
        Err(()) => return fail_open(sp, parent, null_mut()),
    };
    let mut ent = root;
    while !ent.is_null() {
        // SAFETY: `ent` walks the root list just built.
        unsafe {
            (*ent).fts_parent = parent;
            ent = (*ent).fts_link;
        }
    }
    let dummy = alloc_entry(path, c"".as_ptr(), 0);
    if dummy.is_null() {
        return fail_open(sp, parent, root);
    }
    // SAFETY: `dummy` and `sp` belong to this unfinished stream.
    unsafe {
        (*dummy).fts_link = root;
        (*dummy).fts_parent = parent;
        (*dummy).fts_info = info_u(FTS_INIT);
        (*dummy).fts_level = 1;
        (*sp).fts_cur = dummy;
    }
    sp
}

/// Releases a stream from `fts_open` (`fts_close`).
///
/// Returns `0` after freeing every entry, the path buffer, the sort array, and
/// the stream. A null stream returns `-1` and sets `EINVAL`.
///
/// # Safety
///
/// `sp` must be null or a stream returned by `fts_open` that has not been closed.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fts_close(sp: *mut FTS) -> c_int {
    if sp.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `sp` is a live stream owned by the caller.
    unsafe {
        let cur = (*sp).fts_cur;
        let child = (*sp).fts_child;
        let array = (*sp).fts_array;
        let path = (*sp).fts_path;
        free_tree(cur);
        fts_lfree(child);
        free(array.cast());
        free(path.cast());
        free(sp.cast());
    }
    0
}

/// Returns the next entry (`fts_read`).
///
/// Directories are returned as [`FTS_D`] and later as [`FTS_DP`]. Files are
/// [`FTS_F`]. A physical walk reports symlinks as [`FTS_SL`]; a logical walk
/// follows them. A dangling followed link is [`FTS_SLNONE`]. `stat` failure is
/// [`FTS_NS`]. An unreadable directory is [`FTS_DNR`]. [`FTS_SKIP`] drops an
/// unvisited sibling or skips descent. [`FTS_AGAIN`] restats the current entry.
/// [`FTS_FOLLOW`] follows a symlink. [`FTS_XDEV`] and [`FTS_MOUNT`] do not
/// descend across devices. A null return with `errno == 0` is the end of the walk.
///
/// # Safety
///
/// `sp` must be null or a live stream from `fts_open`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fts_read(sp: *mut FTS) -> *mut FTSENT {
    if sp.is_null() {
        set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `sp` is a live stream. The current entry, when non-null, is owned by it.
    let sp = unsafe { &mut *sp };
    if sp.fts_cur.is_null() || has_opt(sp, FTS_STOP) {
        return null_mut();
    }
    let ent = sp.fts_cur;
    let instr = instr_of(ent);
    // SAFETY: `ent` is the current entry and this instruction is consumed.
    unsafe { (*ent).fts_instr = info_u(FTS_NOINSTR) };
    if instr == FTS_AGAIN {
        let info = fts_stat(sp, ent, false);
        // SAFETY: `ent` is restatted in place.
        unsafe { (*ent).fts_info = info };
        return ent;
    }
    let cur_info = info_of_ent(ent);
    if instr == FTS_FOLLOW && (cur_info == info_u(FTS_SL) || cur_info == info_u(FTS_SLNONE)) {
        let info = fts_stat(sp, ent, true);
        // SAFETY: `ent` is restatted after `FTS_FOLLOW`.
        unsafe { (*ent).fts_info = info };
        note_followed(ent, info);
        return ent;
    }
    if cur_info == info_u(FTS_D) {
        return enter_dir(sp, ent, instr);
    }
    advance(sp, ent)
}

/// Stores a walk instruction on `ent` (`fts_set`).
///
/// `instr` must be `0`, [`FTS_AGAIN`], [`FTS_FOLLOW`], [`FTS_NOINSTR`], or
/// [`FTS_SKIP`]. Success returns `0`. An invalid instruction returns `1` and
/// sets `EINVAL`, matching glibc.
///
/// # Safety
///
/// `sp` must be a live stream and `ent` an entry belonging to it. Either pointer
/// may be null, which is rejected.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fts_set(sp: *mut FTS, ent: *mut FTSENT, instr: c_int) -> c_int {
    if sp.is_null() || ent.is_null() {
        set_errno(EINVAL);
        return 1;
    }
    if instr != 0
        && instr != FTS_AGAIN
        && instr != FTS_FOLLOW
        && instr != FTS_NOINSTR
        && instr != FTS_SKIP
    {
        set_errno(EINVAL);
        return 1;
    }
    // SAFETY: `ent` belongs to `sp` and is still allocated.
    unsafe { (*ent).fts_instr = instr as c_ushort };
    0
}

/// Lists the children of the current directory entry (`fts_children`).
///
/// `instr` is `0` or [`FTS_NAMEONLY`]. On the synthetic start node this returns
/// the command-line roots. For a pre-order directory it returns that directory's
/// entries. Otherwise it returns null. An empty directory returns null and sets
/// `errno` to `0`.
///
/// # Safety
///
/// `sp` must be null or a live stream from `fts_open`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fts_children(sp: *mut FTS, instr: c_int) -> *mut FTSENT {
    if sp.is_null() {
        set_errno(EINVAL);
        return null_mut();
    }
    if instr != 0 && instr != FTS_NAMEONLY {
        set_errno(EINVAL);
        return null_mut();
    }
    set_errno(0);
    // SAFETY: `sp` is a live stream.
    let sp = unsafe { &mut *sp };
    if has_opt(sp, FTS_STOP) || sp.fts_cur.is_null() {
        return null_mut();
    }
    let cur = sp.fts_cur;
    let info = info_of_ent(cur);
    if info == info_u(FTS_INIT) {
        return link_of(cur);
    }
    if info != info_u(FTS_D) {
        return null_mut();
    }
    fts_lfree(sp.fts_child);
    sp.fts_child = null_mut();
    if instr == FTS_NAMEONLY {
        sp.fts_options |= FTS_NAMEONLY;
        sp.fts_child = fts_build(sp, BUILD_NAMES);
    } else {
        sp.fts_options &= !FTS_NAMEONLY;
        sp.fts_child = fts_build(sp, BUILD_CHILD);
    }
    sp.fts_child
}

/// 64-bit `fts_open`. Same walker as [`fts_open`].
///
/// # Safety
///
/// See [`fts_open`].
pub unsafe extern "C" fn fts64_open(
    argv: *const *mut c_char,
    options: c_int,
    compar: FtsCompar,
) -> *mut FTS64 {
    // SAFETY: `FTS64` is `FTS`; the caller's contract matches `fts_open`.
    unsafe { fts_open(argv, options, compar) }
}

/// 64-bit `fts_read`. Same walker as [`fts_read`].
///
/// # Safety
///
/// See [`fts_read`].
pub unsafe extern "C" fn fts64_read(sp: *mut FTS64) -> *mut FTSENT64 {
    // SAFETY: `FTS64`/`FTSENT64` are the 32-bit types on this libc.
    unsafe { fts_read(sp) }
}

/// 64-bit `fts_close`. Same walker as [`fts_close`].
///
/// # Safety
///
/// See [`fts_close`].
pub unsafe extern "C" fn fts64_close(sp: *mut FTS64) -> c_int {
    // SAFETY: forwarded to `fts_close`.
    unsafe { fts_close(sp) }
}

/// 64-bit `fts_set`. Same walker as [`fts_set`].
///
/// # Safety
///
/// See [`fts_set`].
pub unsafe extern "C" fn fts64_set(sp: *mut FTS64, ent: *mut FTSENT64, instr: c_int) -> c_int {
    // SAFETY: forwarded to `fts_set`.
    unsafe { fts_set(sp, ent, instr) }
}

/// 64-bit `fts_children`. Same walker as [`fts_children`].
///
/// # Safety
///
/// See [`fts_children`].
pub unsafe extern "C" fn fts64_children(sp: *mut FTS64, instr: c_int) -> *mut FTSENT64 {
    // SAFETY: forwarded to `fts_children`.
    unsafe { fts_children(sp, instr) }
}

c_function_alias! {
    "fts64_open" => fts_open,
    "fts64_read" => fts_read,
    "fts64_close" => fts_close,
    "fts64_set" => fts_set,
    "fts64_children" => fts_children,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::path::{Path, PathBuf};
    use std::string::String;
    use std::vec::Vec;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "purelibc-fts-{label}-{}-{nanos}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("mkdir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Seen {
        path: String,
        name: String,
        info: c_ushort,
    }

    fn open_at(path: &Path, options: c_int, compar: FtsCompar) -> *mut FTS {
        let text = CString::new(path.to_str().expect("utf8")).expect("cstr");
        let argv = [text.as_ptr().cast_mut(), null_mut()];
        // SAFETY: `argv` is NULL-terminated for this call, and the name is copied before return.
        unsafe { fts_open(argv.as_ptr(), options, compar) }
    }

    fn walk(path: &Path, options: c_int) -> Vec<Seen> {
        let sp = open_at(path, options, None);
        assert!(!sp.is_null());
        let mut out = Vec::new();
        for _ in 0..1000 {
            // SAFETY: `sp` is the open stream.
            let ent = unsafe { fts_read(sp) };
            if ent.is_null() {
                break;
            }
            // SAFETY: `fts_read` returned a live entry; copy its paths before the next read.
            let (path, name, info) = unsafe {
                (
                    CStr::from_ptr((*ent).fts_path)
                        .to_string_lossy()
                        .into_owned(),
                    CStr::from_ptr((*ent).fts_name.as_ptr())
                        .to_string_lossy()
                        .into_owned(),
                    (*ent).fts_info,
                )
            };
            out.push(Seen { path, name, info });
        }
        // SAFETY: `sp` is still open.
        assert_eq!(unsafe { fts_close(sp) }, 0);
        assert!(out.len() < 1000, "walk did not finish");
        out
    }

    #[test]
    fn open_rejects_bad_arguments_and_defaults_to_physical() {
        set_errno(0);
        // SAFETY: null argv is the rejected input.
        assert!(unsafe { fts_open(null_mut(), FTS_PHYSICAL, None) }.is_null());
        assert_eq!(get_errno(), EINVAL);

        let mut empty_argv = [null_mut()];
        set_errno(0);
        // SAFETY: the array is NULL-terminated and empty.
        assert!(unsafe { fts_open(empty_argv.as_mut_ptr(), 0, None) }.is_null());
        assert_eq!(get_errno(), EINVAL);

        let blank = CString::new("").expect("empty");
        let mut blank_argv = [blank.as_ptr().cast_mut(), null_mut()];
        set_errno(0);
        // SAFETY: `blank_argv` is a terminated list containing one empty path.
        assert!(unsafe { fts_open(blank_argv.as_mut_ptr(), FTS_PHYSICAL, None) }.is_null());
        assert_eq!(get_errno(), ENOENT);

        let dir = Scratch::new("opts");
        set_errno(0);
        assert!(open_at(dir.path(), FTS_NOCHDIR | FTS_CWDFD, None).is_null());
        assert_eq!(get_errno(), EINVAL);
        assert!(open_at(dir.path(), FTS_STOP, None).is_null());
        assert!(open_at(dir.path(), 1 << 16, None).is_null());

        let sp = open_at(dir.path(), FTS_NOCHDIR, None);
        assert!(!sp.is_null());
        // SAFETY: `sp` is open and these calls only read or close it.
        unsafe {
            assert_ne!((*sp).fts_options & FTS_PHYSICAL, 0);
            assert_ne!((*sp).fts_options & FTS_NOCHDIR, 0);
            assert_eq!(fts_set(sp, null_mut(), FTS_SKIP), 1);
            assert_eq!(get_errno(), EINVAL);
            assert_eq!(fts_close(sp), 0);
        }

        let logical = open_at(dir.path(), FTS_LOGICAL | FTS_CWDFD, None);
        assert!(!logical.is_null());
        // SAFETY: `logical` is open.
        unsafe {
            assert_ne!((*logical).fts_options & FTS_LOGICAL, 0);
            assert_ne!((*logical).fts_options & FTS_NOCHDIR, 0);
            assert_eq!((*logical).fts_options & FTS_CWDFD, 0);
            assert_eq!(fts64_close(logical), 0);
        }
        // SAFETY: null pointers are the rejected inputs.
        unsafe {
            assert_eq!(fts64_close(null_mut()), -1);
            assert!(fts64_open(null_mut(), 0, None).is_null());
            assert!(fts64_read(null_mut()).is_null());
            assert!(fts64_children(null_mut(), 0).is_null());
            assert_eq!(fts64_set(null_mut(), null_mut(), 0), 1);
        }
    }

    #[test]
    fn walks_files_directories_and_instructions() {
        let dir = Scratch::new("walk");
        std::fs::write(dir.path().join("b.txt"), b"b").expect("b");
        std::fs::write(dir.path().join("a.txt"), b"a").expect("a");
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).expect("sub");
        std::fs::write(sub.join("inner.txt"), b"i").expect("inner");
        std::os::unix::fs::symlink("a.txt", dir.path().join("link")).expect("link");
        std::os::unix::fs::symlink("missing", dir.path().join("dangling")).expect("dangling");
        std::os::unix::fs::symlink(".", dir.path().join("cycle")).expect("cycle");

        let seen = walk(dir.path(), FTS_PHYSICAL | FTS_NOCHDIR);
        assert_eq!(seen[0].info, info_u(FTS_D));
        assert_eq!(seen.last().expect("last").info, info_u(FTS_DP));
        assert!(seen.iter().any(|s| {
            s.name == "a.txt" && s.info == info_u(FTS_F) && s.path.ends_with("a.txt")
        }));
        assert!(
            seen.iter()
                .any(|s| s.name == "link" && s.info == info_u(FTS_SL))
        );
        assert!(
            seen.iter()
                .any(|s| s.name == "dangling" && s.info == info_u(FTS_SL))
        );
        assert!(
            seen.iter()
                .any(|s| s.name == "inner.txt" && s.info == info_u(FTS_F))
        );
        assert!(
            seen.iter()
                .any(|s| s.name == "sub" && s.info == info_u(FTS_D))
        );
        assert!(
            seen.iter()
                .any(|s| s.name == "sub" && s.info == info_u(FTS_DP))
        );
        assert!(seen.iter().all(|s| s.name != "." && s.name != ".."));
        let sub_d = seen
            .iter()
            .position(|s| s.name == "sub" && s.info == info_u(FTS_D))
            .expect("sub");
        let inner = seen
            .iter()
            .position(|s| s.name == "inner.txt")
            .expect("inner");
        let sub_dp = seen
            .iter()
            .position(|s| s.name == "sub" && s.info == info_u(FTS_DP))
            .expect("sub dp");
        assert!(sub_d < inner && inner < sub_dp);

        let dotted = walk(dir.path(), FTS_PHYSICAL | FTS_SEEDOT);
        assert!(
            dotted
                .iter()
                .any(|s| s.name == "." && s.info == info_u(FTS_DOT))
        );
        assert!(
            dotted
                .iter()
                .any(|s| s.name == ".." && s.info == info_u(FTS_DOT))
        );

        let logical = walk(dir.path(), FTS_LOGICAL);
        assert!(
            logical
                .iter()
                .any(|s| s.name == "link" && s.info == info_u(FTS_F))
        );
        assert!(
            logical
                .iter()
                .any(|s| s.name == "dangling" && s.info == info_u(FTS_SLNONE))
        );
        assert!(
            logical
                .iter()
                .any(|s| s.name == "cycle" && s.info == info_u(FTS_DC))
        );

        let missing = dir.path().join("no-such");
        let missing_seen = walk(&missing, FTS_PHYSICAL);
        assert_eq!(missing_seen.len(), 1);
        assert_eq!(missing_seen[0].info, info_u(FTS_NS));
    }

    #[test]
    fn honors_skip_again_follow_children_and_sort() {
        let dir = Scratch::new("instr");
        std::fs::write(dir.path().join("c.txt"), b"c").expect("c");
        std::fs::write(dir.path().join("a.txt"), b"a").expect("a");
        std::fs::write(dir.path().join("b.txt"), b"b").expect("b");
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).expect("sub");
        std::fs::write(sub.join("inner.txt"), b"i").expect("inner");
        std::os::unix::fs::symlink("a.txt", dir.path().join("link")).expect("link");

        let sp = open_at(dir.path(), FTS_PHYSICAL, None);
        assert!(!sp.is_null());
        let mut names = Vec::new();
        let mut saw_link_file = false;
        let mut again = false;
        for _ in 0..1000 {
            // SAFETY: `sp` is open.
            let ent = unsafe { fts_read(sp) };
            if ent.is_null() {
                break;
            }
            // SAFETY: `ent` is the current live entry.
            let (name, info) = unsafe {
                (
                    CStr::from_ptr((*ent).fts_name.as_ptr())
                        .to_string_lossy()
                        .into_owned(),
                    (*ent).fts_info,
                )
            };
            if name == "sub" && info == info_u(FTS_D) {
                // SAFETY: `ent` belongs to `sp`.
                assert_eq!(unsafe { fts_set(sp, ent, FTS_SKIP) }, 0);
            }
            if name == "a.txt" && !again {
                // SAFETY: `ent` belongs to `sp`.
                assert_eq!(unsafe { fts_set(sp, ent, FTS_AGAIN) }, 0);
                again = true;
            }
            if name == "link" && info == info_u(FTS_SL) {
                // SAFETY: `ent` belongs to `sp`.
                assert_eq!(unsafe { fts_set(sp, ent, FTS_FOLLOW) }, 0);
            }
            if name == "link" && info == info_u(FTS_F) {
                saw_link_file = true;
            }
            names.push(name);
        }
        // SAFETY: `sp` is still open.
        assert_eq!(unsafe { fts_close(sp) }, 0);
        assert!(saw_link_file);
        assert_eq!(names.iter().filter(|n| n.as_str() == "a.txt").count(), 2);
        assert!(!names.iter().any(|n| n == "inner.txt"));
        assert!(names.iter().any(|n| n == "sub"));

        let sp = open_at(dir.path(), FTS_PHYSICAL | FTS_SEEDOT, None);
        // SAFETY: `sp` is open. The first read is the root directory.
        let root = unsafe { fts_read(sp) };
        assert!(!root.is_null());
        // SAFETY: `root` is the current directory, so children are well-defined.
        let mut child = unsafe { fts_children(sp, FTS_NAMEONLY) };
        let mut child_names = Vec::new();
        while !child.is_null() {
            // SAFETY: `child` is a linked entry from `fts_children`.
            unsafe {
                child_names.push(
                    CStr::from_ptr((*child).fts_name.as_ptr())
                        .to_string_lossy()
                        .into_owned(),
                );
                assert_eq!((*child).fts_info, info_u(FTS_NSOK));
                child = (*child).fts_link;
            }
        }
        assert!(child_names.iter().any(|n| n == "."));
        assert!(child_names.iter().any(|n| n == "a.txt"));
        let mut files = 0;
        for _ in 0..1000 {
            // SAFETY: `sp` is open; this read rebuilds the names-only child list.
            let ent = unsafe { fts_read(sp) };
            if ent.is_null() {
                break;
            }
            // SAFETY: `ent` is the entry just returned.
            let (name, info) = unsafe {
                (
                    CStr::from_ptr((*ent).fts_name.as_ptr())
                        .to_string_lossy()
                        .into_owned(),
                    (*ent).fts_info,
                )
            };
            if name == "a.txt" {
                assert_eq!(info, info_u(FTS_F));
                files += 1;
            }
        }
        assert_eq!(files, 1);
        // SAFETY: `sp` is still open.
        assert_eq!(unsafe { fts_close(sp) }, 0);

        unsafe extern "C" fn by_name(a: *const *const FTSENT, b: *const *const FTSENT) -> c_int {
            // SAFETY: `qsort` passes pointers to live `FTSENT` pointers.
            unsafe { strcmp((*(*a)).fts_name.as_ptr(), (*(*b)).fts_name.as_ptr()) }
        }
        let sp = open_at(dir.path(), FTS_PHYSICAL | FTS_NOCHDIR, Some(by_name));
        let mut ordered = Vec::new();
        for _ in 0..100 {
            // SAFETY: `sp` is open.
            let ent = unsafe { fts_read(sp) };
            if ent.is_null() {
                break;
            }
            // SAFETY: `ent` is the current entry.
            let (name, info, level) = unsafe {
                (
                    CStr::from_ptr((*ent).fts_name.as_ptr())
                        .to_string_lossy()
                        .into_owned(),
                    (*ent).fts_info,
                    (*ent).fts_level,
                )
            };
            if level == 1 && info == info_u(FTS_F) {
                ordered.push(name);
            }
        }
        // SAFETY: `sp` is still open.
        assert_eq!(unsafe { fts_close(sp) }, 0);
        assert_eq!(ordered, ["a.txt", "b.txt", "c.txt"]);
    }
}
