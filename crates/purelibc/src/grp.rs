//! Group database access (`<grp.h>`).

use core::ffi::{c_char, c_int};
use core::ptr::null_mut;

use purelibc_alloc::{free, malloc, realloc};
pub use purelibc_core::pwd_grp::group;
use purelibc_core::pwd_grp::{
    GroupEntry, collect_group_members, group_has_member, pack_cstr_into, parse_group_line,
};

use crate::errno::{EINVAL, ENOMEM, ENOSYS, ERANGE, get_errno, set_errno};
use crate::ffi::{SyncCell, cstr};
use crate::owned::OwnedBytes;
use crate::stdio::printf::fprintf;
use crate::stdio::{FILE, fgets, fputc};
use crate::sync::SpinLock;
use crate::types::{gid_t, size_t};
use crate::unistd::setgroups;

const GROUP_PATH: &core::ffi::CStr = c"/etc/group";
const GROUP_MAX: usize = 32 * 1024 * 1024;
const MAX_GROUP_MEM: usize = 1024;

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

fn read_group_db() -> Result<OwnedBytes, c_int> {
    OwnedBytes::read_path(GROUP_PATH, 256 * 1024, GROUP_MAX)
}

fn fill_group_buf(entry: &GroupEntry<'_>, grp: &mut group, buf: &mut [u8]) -> Result<(), c_int> {
    let listed = entry
        .members_raw
        .split(|&b| b == b',')
        .filter(|m| !m.is_empty())
        .count();
    if listed > MAX_GROUP_MEM {
        // Refuse silent truncation of membership (would hide users from access checks).
        return Err(ERANGE);
    }
    let mut mem_slices = [b"".as_slice(); MAX_GROUP_MEM];
    let mcount = collect_group_members(entry.members_raw, &mut mem_slices);

    let base_addr = buf.as_ptr() as usize;
    let ptr_size = core::mem::size_of::<*mut c_char>();
    let align_pad = (ptr_size - (base_addr % ptr_size)) % ptr_size;
    let ptrs_bytes = (mcount + 1) * ptr_size;
    let mut str_need = entry.name.len().saturating_add(1);
    str_need = str_need
        .saturating_add(entry.passwd.len())
        .saturating_add(1);
    for member in mem_slices.iter().take(mcount) {
        str_need = str_need.saturating_add(member.len()).saturating_add(1);
    }
    let need = align_pad
        .saturating_add(ptrs_bytes)
        .saturating_add(str_need);
    // Preflight so ERANGE cannot partially overwrite a prior SUCCESS hit.
    if need > buf.len() {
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

fn lookup_group_in_files(
    pred: &impl Fn(&GroupEntry<'_>) -> bool,
    grp: &mut group,
    slice: &mut [u8],
) -> Result<bool, c_int> {
    let file = read_group_db()?;
    for raw_line in file.as_slice().split(|&b| b == b'\n') {
        let Some(entry) = parse_group_line(raw_line) else {
            continue;
        };
        if pred(&entry) {
            fill_group_buf(&entry, grp, slice)?;
            return Ok(true);
        }
    }
    Ok(false)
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
    // SAFETY: `buf` / `grp` writable.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
    // SAFETY: `grp` is non-null and writable.
    let grp_ref = unsafe { &mut *grp };

    let mut sources = [purelibc_core::nsswitch::NssEntry {
        source: purelibc_core::nsswitch::NssSource::Files,
        stop_on_unavail: false,
        stop_on_notfound: false,
        stop_on_tryagain: false,
        continue_on_success: false,
    }; purelibc_core::nsswitch::MAX_NSS_SOURCES];
    let nsrc = crate::nss::group_sources(&mut sources);
    // Empty / aborted nsswitch line is UNAVAIL, not a forged not-found.
    if nsrc == 0 {
        return ENOSYS;
    }
    let mut last_unavail = 0;
    let mut saw_notfound = false;
    let mut found = false;
    let mut continue_on_success = false;
    for entry in sources.iter().take(nsrc) {
        if found && !continue_on_success {
            break;
        }
        continue_on_success = false;
        match entry.source {
            purelibc_core::nsswitch::NssSource::Files
            | purelibc_core::nsswitch::NssSource::Compat => {
                match lookup_group_in_files(&pred, grp_ref, slice) {
                    Ok(true) => {
                        // SAFETY: `result` writable.
                        unsafe { *result = grp };
                        found = true;
                        if entry.continue_on_success {
                            continue_on_success = true;
                            continue;
                        }
                        return 0;
                    }
                    Ok(false) => {
                        saw_notfound = true;
                        if entry.stop_on_notfound {
                            return 0;
                        }
                    }
                    Err(err) => {
                        // Buffer too small: surface immediately unless a prior
                        // source already stored a hit under `[SUCCESS=continue]`.
                        if err == ERANGE {
                            if found {
                                break;
                            }
                            return ERANGE;
                        }
                        last_unavail = err;
                        if err == crate::errno::EAGAIN && entry.stop_on_tryagain {
                            if found {
                                break;
                            }
                            return err;
                        }
                        // After a prior hit with `[SUCCESS=continue]`, keep it.
                        if entry.stop_on_unavail {
                            if found {
                                break;
                            }
                            return err;
                        }
                    }
                }
            }
            purelibc_core::nsswitch::NssSource::Dns
            | purelibc_core::nsswitch::NssSource::Unsupported => {
                last_unavail = ENOSYS;
                if entry.stop_on_unavail {
                    if found {
                        break;
                    }
                    return ENOSYS;
                }
            }
        }
    }
    if found {
        return 0;
    }
    if !saw_notfound && last_unavail != 0 {
        last_unavail
    } else {
        0
    }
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
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&GR_LOCK);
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
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&GR_LOCK);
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
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&GR_LOCK);
    // SAFETY: guarded by `GR_LOCK`.
    unsafe { *GR_ENT_OFFSET.as_ptr() = 0 };
}

/// Closes `/etc/group` enumeration cursor (`endgrent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endgrent() {
    setgrent();
}

fn group_files_configured() -> Result<bool, c_int> {
    let mut sources = [purelibc_core::nsswitch::NssEntry {
        source: purelibc_core::nsswitch::NssSource::Files,
        stop_on_unavail: false,
        stop_on_notfound: false,
        stop_on_tryagain: false,
        continue_on_success: false,
    }; purelibc_core::nsswitch::MAX_NSS_SOURCES];
    let nsrc = crate::nss::group_sources(&mut sources);
    if nsrc == 0 {
        return Err(ENOSYS);
    }
    Ok(sources.iter().take(nsrc).any(|e| {
        matches!(
            e.source,
            purelibc_core::nsswitch::NssSource::Files | purelibc_core::nsswitch::NssSource::Compat
        )
    }))
}

/// Reads next valid entry from `/etc/group` (`getgrent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getgrent() -> *mut group {
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&GR_LOCK);
    match group_files_configured() {
        Ok(true) => {}
        Ok(false) => return null_mut(),
        Err(err) => {
            set_errno(err);
            return null_mut();
        }
    }
    let file = match read_group_db() {
        Ok(f) => f,
        Err(err) => {
            set_errno(err);
            return null_mut();
        }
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
    // Distinct-gid accumulator (grows) so the required count stays correct even
    // when the caller buffer is full or `groups` is null.
    let mut seen_cap = cap.clamp(16, 1024);
    let mut seen = malloc(seen_cap * core::mem::size_of::<gid_t>()).cast::<gid_t>();
    if seen.is_null() {
        set_errno(ENOMEM);
        return -1;
    }
    let mut found = 0usize;
    let mut oom = false;

    let mut consider = |g: gid_t| {
        if oom {
            return;
        }
        // SAFETY: `seen[0..found]` holds distinct gids already counted.
        let dup = (0..found).any(|i| unsafe { *seen.add(i) } == g);
        if dup {
            return;
        }
        if found >= seen_cap {
            let new_cap = seen_cap.saturating_mul(2).max(seen_cap + 16);
            // SAFETY: `seen` was allocated/`realloc`ed for `seen_cap` entries.
            let grown = unsafe { realloc(seen.cast(), new_cap * core::mem::size_of::<gid_t>()) }
                .cast::<gid_t>();
            if grown.is_null() {
                oom = true;
                return;
            }
            seen = grown;
            seen_cap = new_cap;
        }
        // SAFETY: room for one more after the grow check.
        unsafe { *seen.add(found) = g };
        if !groups.is_null() && found < cap {
            // SAFETY: `found < cap`.
            unsafe { *groups.add(found) = g };
        }
        found += 1;
    };

    consider(group);
    // Honor nsswitch `group:` sources (do not always read `/etc/group`).
    let mut sources = [purelibc_core::nsswitch::NssEntry {
        source: purelibc_core::nsswitch::NssSource::Files,
        stop_on_unavail: false,
        stop_on_notfound: false,
        stop_on_tryagain: false,
        continue_on_success: false,
    }; purelibc_core::nsswitch::MAX_NSS_SOURCES];
    let nsrc = crate::nss::group_sources(&mut sources);
    // Empty `group:` in nsswitch yields zero sources (not the files default).
    // Succeeding with only the primary gid would be the same `initgroups`
    // privilege-drop hole as an all-remote config.
    if nsrc == 0 {
        // SAFETY: `seen` was allocated above.
        unsafe { free(seen.cast()) };
        set_errno(ENOSYS);
        return -1;
    }
    // Track whether any source successfully contributed membership data, and
    // whether a soft UNAVAIL left us without a readable database. Returning
    // success with only the primary gid after an unreadable `/etc/group` would
    // let `initgroups` install an incomplete set (privilege-drop hole).
    let mut any_db_ok = false;
    let mut soft_unavail: Option<c_int> = None;
    for entry in sources.iter().take(nsrc) {
        match entry.source {
            purelibc_core::nsswitch::NssSource::Files
            | purelibc_core::nsswitch::NssSource::Compat => {
                match read_group_db() {
                    Ok(file) => {
                        any_db_ok = true;
                        soft_unavail = None;
                        for raw_line in file.as_slice().split(|&b| b == b'\n') {
                            if let Some(gentry) = parse_group_line(raw_line)
                                && gentry.gid != group
                                && group_has_member(gentry.members_raw, uname)
                            {
                                consider(gentry.gid);
                            }
                        }
                    }
                    Err(err) => {
                        if entry.stop_on_unavail {
                            if any_db_ok {
                                // Prior source succeeded; UNAVAIL=return stops
                                // further sources without discarding results.
                                break;
                            }
                            // SAFETY: `seen` was allocated above.
                            unsafe { free(seen.cast()) };
                            set_errno(err);
                            return -1;
                        }
                        soft_unavail = Some(err);
                    }
                }
            }
            purelibc_core::nsswitch::NssSource::Dns
            | purelibc_core::nsswitch::NssSource::Unsupported => {
                // No in-process plugin loader — treat as UNAVAIL (`ENOSYS`),
                // matching `getpw*_r` / `getspnam_r`. Soft-continue still
                // records the error so an all-remote config cannot succeed
                // with a primary-only list for `initgroups`.
                if entry.stop_on_unavail {
                    if any_db_ok {
                        // Keep groups already found; stop walking sources.
                        break;
                    }
                    // SAFETY: `seen` was allocated above.
                    unsafe { free(seen.cast()) };
                    set_errno(ENOSYS);
                    return -1;
                }
                if !any_db_ok {
                    soft_unavail = Some(ENOSYS);
                }
            }
        }
    }

    // SAFETY: `seen` was allocated above.
    unsafe { free(seen.cast()) };
    if oom {
        set_errno(ENOMEM);
        return -1;
    }
    if !any_db_ok && let Some(err) = soft_unavail {
        // No source yielded a readable database — fail closed rather than
        // reporting a primary-only membership list.
        set_errno(err);
        return -1;
    }
    // SAFETY: `ngroups` is writable.
    unsafe { *ngroups = found as c_int };
    if found <= cap {
        found as c_int
    } else {
        // POSIX: buffer too small — `*ngroups` holds the needed count.
        set_errno(ERANGE);
        -1
    }
}

/// Initializes supplementary group access list for `user` (`initgroups(3)`).
///
/// # Safety
///
/// `user` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn initgroups(user: *const c_char, group: gid_t) -> c_int {
    let gid_sz = core::mem::size_of::<gid_t>();
    let mut cap = 64usize;
    let mut n = cap as c_int;
    let mut gids = malloc(cap * gid_sz).cast::<gid_t>();
    if gids.is_null() {
        set_errno(ENOMEM);
        return -1;
    }
    loop {
        // SAFETY: `user` NUL-terminated; `gids` holds `cap` entries; `n` is writable.
        let rc = unsafe { getgrouplist(user, group, gids, &mut n) };
        if rc >= 0 {
            // SAFETY: `getgrouplist` wrote `rc` distinct gids into `gids`.
            let r = unsafe { setgroups(rc as usize, gids) };
            // SAFETY: `gids` was allocated above.
            unsafe { free(gids.cast()) };
            return r;
        }
        if get_errno() == ENOMEM {
            // SAFETY: `gids` was allocated above.
            unsafe { free(gids.cast()) };
            return -1;
        }
        // Buffer too small: `n` holds the required count.
        let need = n;
        if need <= 0 || (need as usize) <= cap {
            // SAFETY: `gids` was allocated above.
            unsafe { free(gids.cast()) };
            return -1;
        }
        let new_cap = need as usize;
        // SAFETY: `gids` is a live `malloc`/`realloc` block of `cap * gid_sz` bytes.
        let resized = unsafe { realloc(gids.cast(), new_cap * gid_sz) }.cast::<gid_t>();
        if resized.is_null() {
            // SAFETY: original block still owned on realloc failure.
            unsafe { free(gids.cast()) };
            set_errno(ENOMEM);
            return -1;
        }
        gids = resized;
        cap = new_cap;
        n = need;
    }
}

/// Reentrant `/etc/group` enumeration (`getgrent_r(3)`).
///
/// # Safety
///
/// `grp`, `buf` (`buflen` bytes), and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getgrent_r(
    grp: *mut group,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut group,
) -> c_int {
    if grp.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: `result` writable.
    unsafe { *result = null_mut() };
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&GR_LOCK);
    match group_files_configured() {
        Ok(true) => {}
        Ok(false) => return 0,
        Err(err) => return err,
    }
    let file = match read_group_db() {
        Ok(f) => f,
        Err(err) => return err,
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
        // SAFETY: caller buffer writable.
        let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
        // SAFETY: `grp` writable.
        let grp_ref = unsafe { &mut *grp };
        return match fill_group_buf(&entry, grp_ref, slice) {
            Ok(()) => {
                // SAFETY: `result` writable.
                unsafe { *result = grp };
                0
            }
            Err(err) => err,
        };
    }
    // SAFETY: guarded by `GR_LOCK`.
    unsafe { *GR_ENT_OFFSET.as_ptr() = data.len() };
    0
}

/// Reads the next group entry from an open stream (`fgetgrent_r(3)`).
///
/// # Safety
///
/// `stream` must be a live `FILE *`; `grp`, `buf`, and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetgrent_r(
    stream: *mut FILE,
    grp: *mut group,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut group,
) -> c_int {
    if stream.is_null() || grp.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: `result` writable.
    unsafe { *result = null_mut() };
    let mut line = [0 as c_char; 2048];
    loop {
        // SAFETY: `stream` live; `line` writable.
        let got = unsafe { fgets(line.as_mut_ptr(), line.len() as c_int, stream) };
        if got.is_null() {
            return 0;
        }
        // SAFETY: `fgets` wrote a NUL-terminated string into `line`.
        let bytes = unsafe { core::ffi::CStr::from_ptr(line.as_ptr()) }.to_bytes();
        let Some(entry) = parse_group_line(bytes) else {
            continue;
        };
        // SAFETY: caller buffer writable.
        let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
        // SAFETY: `grp` writable.
        let grp_ref = unsafe { &mut *grp };
        return match fill_group_buf(&entry, grp_ref, slice) {
            Ok(()) => {
                // SAFETY: `result` writable.
                unsafe { *result = grp };
                0
            }
            Err(err) => err,
        };
    }
}

/// Reads the next group entry from an open stream (`fgetgrent(3)`).
///
/// # Safety
///
/// `stream` must be a live `FILE *`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetgrent(stream: *mut FILE) -> *mut group {
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&GR_LOCK);
    let mut res: *mut group = null_mut();
    // SAFETY: static buffers under `GR_LOCK`; `stream` per caller.
    let rc = unsafe {
        fgetgrent_r(
            stream,
            GR_STATIC.as_ptr(),
            GR_STATIC_BUF.as_ptr().cast(),
            4096,
            &mut res,
        )
    };
    if rc != 0 {
        set_errno(rc);
        return null_mut();
    }
    res
}

/// Writes a group entry as a traditional `/etc/group` line (`putgrent(3)`).
///
/// # Safety
///
/// `p` must point to a readable entry with NUL-terminated fields; `stream` is a live `FILE *`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putgrent(p: *const group, stream: *mut FILE) -> c_int {
    if p.is_null() || stream.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `p` readable.
    let gr = unsafe { &*p };
    if gr.gr_name.is_null() || gr.gr_passwd.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: format and field pointers NUL-terminated; `stream` live.
    let n = unsafe {
        fprintf(
            stream,
            c"%s:%s:%u:".as_ptr(),
            gr.gr_name,
            gr.gr_passwd,
            gr.gr_gid as core::ffi::c_uint,
        )
    };
    if n < 0 {
        return -1;
    }
    if !gr.gr_mem.is_null() {
        let mut i = 0isize;
        loop {
            // SAFETY: `gr_mem` is a NULL-terminated pointer array.
            let mem = unsafe { *gr.gr_mem.offset(i) };
            if mem.is_null() {
                break;
            }
            if i > 0 {
                // SAFETY: `stream` live.
                if unsafe { fputc(b',' as c_int, stream) } == crate::stdio::EOF {
                    return -1;
                }
            }
            // SAFETY: member is NUL-terminated; `stream` live.
            if unsafe { fprintf(stream, c"%s".as_ptr(), mem) } < 0 {
                return -1;
            }
            i += 1;
        }
    }
    // SAFETY: `stream` live.
    if unsafe { fputc(b'\n' as c_int, stream) } == crate::stdio::EOF {
        return -1;
    }
    0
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
