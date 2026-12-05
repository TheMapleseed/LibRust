//! Group database access (`<grp.h>`).

use core::ffi::{c_char, c_int};
use core::ptr::null_mut;

use purelibc_alloc::{free, malloc};
pub use purelibc_core::pwd_grp::group;
use purelibc_core::pwd_grp::{
    GroupEntry, collect_group_members, group_has_member, pack_cstr_into, parse_group_line,
};

use crate::errno::{EINVAL, ERANGE, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_RDONLY, openat_raw};
use crate::ffi::{SyncCell, cstr};
use crate::sync::SpinLock;
use crate::types::{gid_t, size_t};
use crate::unistd::{close, read, setgroups};

const GROUP_PATH: &core::ffi::CStr = c"/etc/group";
const MAX_GROUP_MEM: usize = 256;

static GR_LOCK: SpinLock<()> = SpinLock::new(());

/// Acquires the group lock for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    GR_LOCK.lock_raw();
}

/// Releases the group lock acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold `GR_LOCK` via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: caller holds `GR_LOCK`.
    unsafe { GR_LOCK.unlock_raw() };
}
static GR_ENT_OFFSET: SyncCell<usize> = SyncCell::new(0);
static GR_STATIC: SyncCell<group> = SyncCell::new(group {
    gr_name: null_mut(),
    gr_passwd: null_mut(),
    gr_gid: 0,
    gr_mem: null_mut(),
});
static GR_STATIC_BUF: SyncCell<[u8; 4096]> = SyncCell::new([0; 4096]);

struct FileBuf {
    ptr: *mut u8,
    len: usize,
}

impl FileBuf {
    fn read_etc_group() -> Option<Self> {
        // SAFETY: `GROUP_PATH` is NUL-terminated.
        let fd = unsafe { openat_raw(AT_FDCWD, GROUP_PATH.as_ptr(), O_RDONLY | O_CLOEXEC, 0) };
        if fd < 0 {
            return None;
        }
        let cap = 256 * 1024;
        let ptr = malloc(cap).cast::<u8>();
        if ptr.is_null() {
            // SAFETY: `fd` opened above.
            let _ = unsafe { close(fd) };
            return None;
        }
        let mut total = 0usize;
        while total < cap {
            // SAFETY: `ptr.add(total)` has `cap - total` writable bytes.
            let n = unsafe { read(fd, ptr.add(total).cast(), cap - total) };
            if n <= 0 {
                break;
            }
            total += n as usize;
        }
        // SAFETY: `fd` opened above.
        let _ = unsafe { close(fd) };
        Some(Self { ptr, len: total })
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` holds `len` bytes while `self` is alive.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for FileBuf {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` came from `malloc`.
            unsafe { free(self.ptr.cast()) };
        }
    }
}

fn fill_group_buf(entry: &GroupEntry<'_>, grp: &mut group, buf: &mut [u8]) -> Result<(), c_int> {
    let mut mem_slices = [b"".as_slice(); MAX_GROUP_MEM];
    let mcount = collect_group_members(entry.members_raw, &mut mem_slices);

    let base_addr = buf.as_ptr() as usize;
    let ptr_size = core::mem::size_of::<*mut c_char>();
    let align_pad = (ptr_size - (base_addr % ptr_size)) % ptr_size;
    let ptrs_bytes = (mcount + 1) * ptr_size;
    if align_pad + ptrs_bytes > buf.len() {
        return Err(ERANGE);
    }

    let mut off = align_pad + ptrs_bytes;
    let name_off = pack_cstr_into(buf, &mut off, entry.name)?;
    let pw_off = pack_cstr_into(buf, &mut off, entry.passwd)?;
    let mut mem_offs = [0usize; MAX_GROUP_MEM];
    for i in 0..mcount {
        mem_offs[i] = pack_cstr_into(buf, &mut off, mem_slices[i])?;
    }

    let base = buf.as_mut_ptr();
    // SAFETY: `align_pad` aligns `gr_mem_ptr` for `*mut c_char`, with `(mcount + 1)` slots inside `buf`.
    let gr_mem_ptr = unsafe { base.add(align_pad) }.cast::<*mut c_char>();
    for (i, &mem_off) in mem_offs.iter().enumerate().take(mcount) {
        // SAFETY: `mem_off` is inside `buf`.
        let p = unsafe { base.add(mem_off) }.cast::<c_char>();
        // SAFETY: `i < mcount`.
        unsafe { *gr_mem_ptr.add(i) = p };
    }
    // SAFETY: terminating NULL at `mcount`.
    unsafe { *gr_mem_ptr.add(mcount) = null_mut() };

    // SAFETY: offsets are inside `buf`.
    unsafe {
        grp.gr_name = base.add(name_off).cast();
        grp.gr_passwd = base.add(pw_off).cast();
        grp.gr_gid = entry.gid;
        grp.gr_mem = gr_mem_ptr;
    }
    Ok(())
}

unsafe fn lookup_group_r(
    pred: impl Fn(&GroupEntry<'_>) -> bool,
    grp: *mut group,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut group,
) -> c_int {
    if grp.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: `result` is writable.
    unsafe { *result = null_mut() };
    let Some(file) = FileBuf::read_etc_group() else {
        return 0;
    };
    for raw_line in file.as_slice().split(|&b| b == b'\n') {
        let Some(entry) = parse_group_line(raw_line) else {
            continue;
        };
        if pred(&entry) {
            // SAFETY: `buf` is writable for `buflen` bytes.
            let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
            // SAFETY: `grp` is writable.
            let grp_ref = unsafe { &mut *grp };
            if let Err(err) = fill_group_buf(&entry, grp_ref, slice) {
                return err;
            }
            // SAFETY: `result` is writable.
            unsafe { *result = grp };
            return 0;
        }
    }
    0
}

/// Reentrant lookup of group database entry by name (`getgrnam_r(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated; `grp`, `buf` (`buflen` bytes), and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getgrnam_r(
    name: *const c_char,
    grp: *mut group,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut group,
) -> c_int {
    // SAFETY: `name` is null or NUL-terminated per caller contract.
    let Some(target) = (unsafe { cstr(name) }) else {
        if !result.is_null() {
            // SAFETY: `result` is writable.
            unsafe { *result = null_mut() };
        }
        return EINVAL;
    };
    // SAFETY: forwarded with caller validity guarantees.
    unsafe { lookup_group_r(|e| e.name == target, grp, buf, buflen, result) }
}

/// Reentrant lookup of group database entry by GID (`getgrgid_r(3)`).
///
/// # Safety
///
/// `grp`, `buf` (`buflen` bytes), and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getgrgid_r(
    gid: gid_t,
    grp: *mut group,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut group,
) -> c_int {
    // SAFETY: forwarded with caller validity guarantees.
    unsafe { lookup_group_r(|e| e.gid == gid, grp, buf, buflen, result) }
}

/// Non-reentrant lookup of group database entry by name (`getgrnam(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getgrnam(name: *const c_char) -> *mut group {
    let _guard = GR_LOCK.lock();
    let mut res: *mut group = null_mut();
    // SAFETY: guarded by `GR_LOCK`; static buffers remain valid until next call.
    let rc = unsafe {
        getgrnam_r(
            name,
            GR_STATIC.as_ptr(),
            GR_STATIC_BUF.as_ptr().cast(),
            4096,
            &mut res,
        )
    };
    if rc != 0 {
        set_errno(rc);
    }
    res
}

/// Non-reentrant lookup of group database entry by GID (`getgrgid(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getgrgid(gid: gid_t) -> *mut group {
    let _guard = GR_LOCK.lock();
    let mut res: *mut group = null_mut();
    // SAFETY: guarded by `GR_LOCK`; static buffers remain valid until next call.
    let rc = unsafe {
        getgrgid_r(
            gid,
            GR_STATIC.as_ptr(),
            GR_STATIC_BUF.as_ptr().cast(),
            4096,
            &mut res,
        )
    };
    if rc != 0 {
        set_errno(rc);
    }
    res
}

/// Rewinds `/etc/group` enumeration cursor (`setgrent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setgrent() {
    let _guard = GR_LOCK.lock();
    // SAFETY: guarded by `GR_LOCK`.
    unsafe { *GR_ENT_OFFSET.as_ptr() = 0 };
}

/// Closes `/etc/group` enumeration cursor (`endgrent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endgrent() {
    setgrent();
}

/// Reads next valid entry from `/etc/group` (`getgrent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getgrent() -> *mut group {
    let _guard = GR_LOCK.lock();
    let Some(file) = FileBuf::read_etc_group() else {
        return null_mut();
    };
    let data = file.as_slice();
    // SAFETY: guarded by `GR_LOCK`.
    let mut off = unsafe { *GR_ENT_OFFSET.as_ptr() };
    while off < data.len() {
        let rest = &data[off..];
        let line_len = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let next_off = off + line_len + usize::from(off + line_len < data.len());
        let line = &rest[..line_len];
        off = next_off;
        let Some(entry) = parse_group_line(line) else {
            continue;
        };
        // SAFETY: guarded by `GR_LOCK`.
        unsafe { *GR_ENT_OFFSET.as_ptr() = off };
        // SAFETY: guarded by `GR_LOCK`.
        let (grp_ref, buf) = unsafe { (&mut *GR_STATIC.as_ptr(), &mut *GR_STATIC_BUF.as_ptr()) };
        if let Err(err) = fill_group_buf(&entry, grp_ref, buf) {
            set_errno(err);
            return null_mut();
        }
        return GR_STATIC.as_ptr();
    }
    // SAFETY: guarded by `GR_LOCK`.
    unsafe { *GR_ENT_OFFSET.as_ptr() = data.len() };
    null_mut()
}

/// Computes list of groups to which `user` belongs, always including `group` (`getgrouplist(3)`).
///
/// # Safety
///
/// `user` must be NUL-terminated; `ngroups` must be writable; `groups` must be writable for
/// `*ngroups` `gid_t` entries.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getgrouplist(
    user: *const c_char,
    group: gid_t,
    groups: *mut gid_t,
    ngroups: *mut c_int,
) -> c_int {
    if ngroups.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `user` is null or NUL-terminated per caller contract.
    let Some(uname) = (unsafe { cstr(user) }) else {
        set_errno(EINVAL);
        return -1;
    };
    // SAFETY: `ngroups` is non-null and readable.
    let cap = unsafe { *ngroups }.max(0) as usize;
    let mut found = 0usize;

    let mut push_gid = |g: gid_t| {
        if !groups.is_null() && found < cap {
            // SAFETY: checking previously written `found` elements inside `groups`.
            let dup = (0..found).any(|i| unsafe { *groups.add(i) } == g);
            if dup {
                return;
            }
            // SAFETY: `found < cap`.
            unsafe { *groups.add(found) = g };
        }
        found += 1;
    };

    push_gid(group);
    if let Some(file) = FileBuf::read_etc_group() {
        for raw_line in file.as_slice().split(|&b| b == b'\n') {
            if let Some(entry) = parse_group_line(raw_line)
                && entry.gid != group
                && group_has_member(entry.members_raw, uname)
            {
                push_gid(entry.gid);
            }
        }
    }

    // SAFETY: `ngroups` is writable.
    unsafe { *ngroups = found as c_int };
    if found <= cap { found as c_int } else { -1 }
}

/// Initializes supplementary group access list for `user` (`initgroups(3)`).
///
/// # Safety
///
/// `user` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn initgroups(user: *const c_char, group: gid_t) -> c_int {
    let mut gids = [0 as gid_t; 64];
    let mut n: c_int = 64;
    // SAFETY: `user`, `gids`, and `n` are valid.
    let rc = unsafe { getgrouplist(user, group, gids.as_mut_ptr(), &mut n) };
    let count = if rc < 0 { 64 } else { rc as usize };
    // SAFETY: `gids` holds `count` `gid_t` values.
    unsafe { setgroups(count, gids.as_ptr()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    #[test]
    fn getgrgid_r_finds_root_group() {
        let mut gr = group {
            gr_name: null_mut(),
            gr_passwd: null_mut(),
            gr_gid: 999,
            gr_mem: null_mut(),
        };
        let mut buf = [0 as c_char; 512];
        let mut res: *mut group = null_mut();
        // SAFETY: `gr`, `buf`, and `res` are valid stack targets.
        let rc = unsafe { getgrgid_r(0, &mut gr, buf.as_mut_ptr(), buf.len(), &mut res) };
        assert_eq!(rc, 0);
        if !res.is_null() {
            // SAFETY: `gr_name` is NUL-terminated inside `buf`.
            let name = unsafe { CStr::from_ptr(gr.gr_name) }
                .to_str()
                .expect("utf8");
            assert_eq!(name, "root");
        }
    }
}
