//! Pathname pattern expansion (`<glob.h>`).

use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr::{null, null_mut};

use purelibc_alloc::{free, malloc, realloc};
use purelibc_core::pattern::{FNM_NOESCAPE, FNM_PERIOD, fnmatch_slice};
pub use purelibc_core::pattern::{
    GLOB_ABORTED, GLOB_APPEND, GLOB_DOOFFS, GLOB_ERR, GLOB_MARK, GLOB_NOCHECK, GLOB_NOESCAPE,
    GLOB_NOMATCH, GLOB_NOSORT, GLOB_NOSPACE, GLOB_NOSYS, GLOB_ONLYDIR, GLOB_PERIOD, GLOB_TILDE,
    glob_t,
};

use crate::dirent::{DT_DIR, DT_UNKNOWN, closedir, opendir, readdir};
use crate::errno::{EACCES, get_errno};
use crate::ffi::cstr;
use crate::stdlib::getenv;
use crate::stdlib::qsort::qsort;
use crate::string::strcmp;
use crate::sys::stat::{S_IFDIR, S_IFMT, lstat, stat};

const MAX_GLOB_DEPTH: usize = 64;

struct PathList {
    items: *mut *mut c_char,
    len: usize,
    cap: usize,
}

impl PathList {
    fn new() -> Self {
        Self {
            items: null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn push(&mut self, path: &[u8]) -> Result<(), c_int> {
        if self.len == self.cap {
            let new_cap = if self.cap == 0 { 16 } else { self.cap * 2 };
            let bytes = new_cap
                .checked_mul(core::mem::size_of::<*mut c_char>())
                .ok_or(GLOB_NOSPACE)?;
            let next = if self.items.is_null() {
                malloc(bytes).cast::<*mut c_char>()
            } else {
                // SAFETY: `self.items` came from `malloc`/`realloc`.
                unsafe { realloc(self.items.cast(), bytes) }.cast::<*mut c_char>()
            };
            if next.is_null() {
                return Err(GLOB_NOSPACE);
            }
            self.items = next;
            self.cap = new_cap;
        }
        let s = malloc(path.len() + 1).cast::<u8>();
        if s.is_null() {
            return Err(GLOB_NOSPACE);
        }
        // SAFETY: `s` has `path.len() + 1` writable bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(path.as_ptr(), s, path.len());
            *s.add(path.len()) = 0;
            *self.items.add(self.len) = s.cast();
        }
        self.len += 1;
        Ok(())
    }

    fn free_all(&mut self) {
        if !self.items.is_null() {
            for i in 0..self.len {
                // SAFETY: `i < self.len`, each string came from `malloc`.
                let p = unsafe { *self.items.add(i) };
                if !p.is_null() {
                    // SAFETY: `p` came from `malloc`.
                    unsafe { free(p.cast()) };
                }
            }
            // SAFETY: `self.items` came from `malloc`/`realloc`.
            unsafe { free(self.items.cast()) };
            self.items = null_mut();
            self.len = 0;
            self.cap = 0;
        }
    }
}

fn has_glob_meta(seg: &[u8], noescape: bool) -> bool {
    let mut i = 0usize;
    while i < seg.len() {
        let b = seg[i];
        if !noescape && b == b'\\' {
            i += 2;
            continue;
        }
        if b == b'*' || b == b'?' || b == b'[' {
            return true;
        }
        i += 1;
    }
    false
}

unsafe fn check_dir_entry(path_cstr: &[u8], must_dir: bool) -> (bool, bool) {
    let mut st = stat::default();
    // SAFETY: `path_cstr` is NUL-terminated and `st` is writable.
    if unsafe { stat(path_cstr.as_ptr().cast(), &mut st) } != 0 {
        let mut lst = stat::default();
        // SAFETY: fallback to `lstat` for broken symlinks.
        if unsafe { lstat(path_cstr.as_ptr().cast(), &mut lst) } != 0 {
            return (false, false);
        }
        let is_dir = (lst.st_mode & S_IFMT) == S_IFDIR;
        return (!must_dir || is_dir, is_dir);
    }
    let is_dir = (st.st_mode & S_IFMT) == S_IFDIR;
    (!must_dir || is_dir, is_dir)
}

#[allow(clippy::too_many_arguments)]
fn walk_segments(
    prefix: &[u8],
    segments: &[&[u8]],
    depth: usize,
    flags: c_int,
    errfunc: Option<unsafe extern "C" fn(*const c_char, c_int) -> c_int>,
    out: &mut PathList,
) -> Result<(), c_int> {
    if depth >= MAX_GLOB_DEPTH {
        return Ok(());
    }
    if segments.is_empty() {
        let mut probe = [0u8; 4096];
        if prefix.is_empty() || prefix.len() + 2 > probe.len() {
            return Ok(());
        }
        probe[..prefix.len()].copy_from_slice(prefix);
        probe[prefix.len()] = 0;
        let must_dir = (flags & GLOB_ONLYDIR) != 0;
        // SAFETY: `probe` is NUL-terminated.
        let (exists, is_dir) = unsafe { check_dir_entry(&probe[..=prefix.len()], must_dir) };
        if !exists {
            return Ok(());
        }
        if (flags & GLOB_MARK) != 0 && is_dir && !prefix.ends_with(b"/") {
            probe[prefix.len()] = b'/';
            return out.push(&probe[..prefix.len() + 1]);
        }
        return out.push(prefix);
    }

    let seg = segments[0];
    let rest = &segments[1..];
    let noescape = (flags & GLOB_NOESCAPE) != 0;

    if seg.is_empty() {
        // Trailing or empty slash segment
        return walk_segments(prefix, rest, depth + 1, flags, errfunc, out);
    }

    if !has_glob_meta(seg, noescape) {
        let mut next_buf = [0u8; 4096];
        let next_len = if prefix.is_empty() {
            if seg.len() >= next_buf.len() {
                return Ok(());
            }
            next_buf[..seg.len()].copy_from_slice(seg);
            seg.len()
        } else if prefix == b"/" {
            if 1 + seg.len() >= next_buf.len() {
                return Ok(());
            }
            next_buf[0] = b'/';
            next_buf[1..1 + seg.len()].copy_from_slice(seg);
            1 + seg.len()
        } else {
            let need = prefix.len() + 1 + seg.len();
            if need >= next_buf.len() {
                return Ok(());
            }
            next_buf[..prefix.len()].copy_from_slice(prefix);
            next_buf[prefix.len()] = b'/';
            next_buf[prefix.len() + 1..need].copy_from_slice(seg);
            need
        };
        return walk_segments(&next_buf[..next_len], rest, depth + 1, flags, errfunc, out);
    }

    let dir_c: &[u8] = if prefix.is_empty() { b".\0" } else { prefix };
    let mut dir_buf = [0u8; 4096];
    let dir_arg = if dir_c.ends_with(b"\0") {
        dir_c
    } else {
        if dir_c.len() + 1 > dir_buf.len() {
            return Ok(());
        }
        dir_buf[..dir_c.len()].copy_from_slice(dir_c);
        dir_buf[dir_c.len()] = 0;
        &dir_buf[..=dir_c.len()]
    };

    // SAFETY: `dir_arg` is NUL-terminated.
    let d = unsafe { opendir(dir_arg.as_ptr().cast()) };
    if d.is_null() {
        let e = get_errno();
        if let Some(cb) = errfunc {
            // SAFETY: invoking caller error callback with valid NUL-terminated dir path.
            if unsafe { cb(dir_arg.as_ptr().cast(), e) } != 0 {
                return Err(GLOB_ABORTED);
            }
        }
        if (flags & GLOB_ERR) != 0 && e != 0 {
            return Err(GLOB_ABORTED);
        }
        return Ok(());
    }

    let mut fnm_flags = if (flags & GLOB_PERIOD) != 0 {
        0
    } else {
        FNM_PERIOD
    };
    if noescape {
        fnm_flags |= FNM_NOESCAPE;
    }

    let mut result = Ok(());
    loop {
        // SAFETY: `d` is valid open `DIR*`.
        let ent = unsafe { readdir(d) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `d_name` inside `ent` is NUL-terminated.
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
        if (name == b"." || name == b"..") && seg != b"." && seg != b".." {
            continue;
        }
        if !fnmatch_slice(seg, name, fnm_flags) {
            continue;
        }
        // SAFETY: reading `d_type` from valid `dirent`.
        let dtype = unsafe { (*ent).d_type };
        if !rest.is_empty() && dtype != DT_UNKNOWN && dtype != DT_DIR {
            // Symlinks (DT_LNK) can point to directories; only reject strictly non-dir/non-lnk?
            // Check dtype != DT_DIR && dtype != DT_LNK (10).
            if dtype != crate::dirent::DT_LNK {
                continue;
            }
        }

        let mut next_buf = [0u8; 4096];
        let next_len = if prefix.is_empty() {
            if name.len() >= next_buf.len() {
                continue;
            }
            next_buf[..name.len()].copy_from_slice(name);
            name.len()
        } else if prefix == b"/" {
            if 1 + name.len() >= next_buf.len() {
                continue;
            }
            next_buf[0] = b'/';
            next_buf[1..1 + name.len()].copy_from_slice(name);
            1 + name.len()
        } else {
            let need = prefix.len() + 1 + name.len();
            if need >= next_buf.len() {
                continue;
            }
            next_buf[..prefix.len()].copy_from_slice(prefix);
            next_buf[prefix.len()] = b'/';
            next_buf[prefix.len() + 1..need].copy_from_slice(name);
            need
        };
        if let Err(e) = walk_segments(&next_buf[..next_len], rest, depth + 1, flags, errfunc, out) {
            result = Err(e);
            break;
        }
    }
    // SAFETY: `d` was opened above.
    let _ = unsafe { closedir(d) };
    result
}

unsafe extern "C" fn cmp_str_ptrs(a: *const c_void, b: *const c_void) -> c_int {
    // SAFETY: `a` and `b` point to `*mut c_char` elements inside `gl_pathv`.
    let sa = unsafe { *a.cast::<*const c_char>() };
    // SAFETY: `b` points to `*mut c_char`.
    let sb = unsafe { *b.cast::<*const c_char>() };
    // SAFETY: both strings are valid NUL-terminated strings.
    unsafe { strcmp(sa, sb) }
}

/// Expands shell pathname wildcard `pattern` (`glob(3)`).
///
/// # Safety
///
/// `pattern` must be a NUL-terminated string; `pglob` must be a valid writable `glob_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn glob(
    pattern: *const c_char,
    flags: c_int,
    errfunc: Option<unsafe extern "C" fn(*const c_char, c_int) -> c_int>,
    pglob: *mut glob_t,
) -> c_int {
    if pglob.is_null() {
        return GLOB_ABORTED;
    }
    // SAFETY: `pattern` is null or NUL-terminated per caller contract.
    let Some(raw_pat) = (unsafe { cstr(pattern) }) else {
        return GLOB_NOMATCH;
    };

    // SAFETY: `pglob` is writable.
    let g = unsafe { &mut *pglob };
    let do_offs = (flags & GLOB_DOOFFS) != 0;
    let append = (flags & GLOB_APPEND) != 0;
    let offs = if do_offs { g.gl_offs } else { 0 };
    if !append {
        g.gl_pathc = 0;
        g.gl_pathv = null_mut();
        if !do_offs {
            g.gl_offs = 0;
        }
    }

    let mut tilde_buf = [0u8; 4096];
    let pat: &[u8] = if (flags & GLOB_TILDE) != 0
        && raw_pat.starts_with(b"~")
        && (raw_pat.len() == 1 || raw_pat[1] == b'/')
    {
        // Ignore attacker-controlled `HOME` under secure execution.
        let home_ptr = if crate::secure::is_secure_execution() {
            core::ptr::null()
        } else {
            // SAFETY: reading `HOME` environment variable.
            unsafe { getenv(c"HOME".as_ptr()) }
        };
        // SAFETY: `home_ptr` returned by `getenv` is null or NUL-terminated.
        if let Some(home) = unsafe { cstr(home_ptr) }
            && home.len() + raw_pat.len() <= tilde_buf.len()
        {
            tilde_buf[..home.len()].copy_from_slice(home);
            tilde_buf[home.len()..home.len() + raw_pat.len() - 1].copy_from_slice(&raw_pat[1..]);
            &tilde_buf[..home.len() + raw_pat.len() - 1]
        } else {
            raw_pat
        }
    } else {
        raw_pat
    };

    let mut list = PathList::new();
    let (prefix, rest_pat): (&[u8], &[u8]) = if let Some(stripped) = pat.strip_prefix(b"/") {
        (b"/", stripped)
    } else {
        (b"", pat)
    };
    let mut segs = [b"".as_slice(); MAX_GLOB_DEPTH];
    let mut seg_cnt = 0usize;
    for s in rest_pat.split(|&b| b == b'/') {
        if seg_cnt >= segs.len() {
            list.free_all();
            return GLOB_NOSPACE;
        }
        segs[seg_cnt] = s;
        seg_cnt += 1;
    }

    let walk_res = if pat.is_empty() {
        Ok(())
    } else {
        walk_segments(prefix, &segs[..seg_cnt], 0, flags, errfunc, &mut list)
    };
    if let Err(e) = walk_res {
        list.free_all();
        return e;
    }

    if list.len == 0 {
        if (flags & GLOB_NOCHECK) != 0 {
            if let Err(e) = list.push(pat) {
                list.free_all();
                return e;
            }
        } else {
            list.free_all();
            let _ = EACCES;
            return GLOB_NOMATCH;
        }
    }

    if (flags & GLOB_NOSORT) == 0 && list.len > 1 {
        // SAFETY: `list.items` spans `list.len` valid `*mut c_char` pointers.
        unsafe {
            qsort(
                list.items.cast(),
                list.len,
                core::mem::size_of::<*mut c_char>(),
                Some(cmp_str_ptrs),
            );
        }
    }

    let prev_count = if append { g.gl_pathc } else { 0 };
    let total_slots = offs + prev_count + list.len + 1;
    let total_bytes = total_slots * core::mem::size_of::<*mut c_char>();
    let arr = if append && !g.gl_pathv.is_null() {
        // SAFETY: `g.gl_pathv` was allocated by `glob` via `malloc`/`realloc`.
        unsafe { realloc(g.gl_pathv.cast(), total_bytes) }.cast::<*mut c_char>()
    } else {
        let p = malloc(total_bytes).cast::<*mut c_char>();
        if !p.is_null() {
            for i in 0..offs {
                // SAFETY: zeroing `gl_offs` leading slots.
                unsafe { *p.add(i) = null_mut() };
            }
        }
        p
    };
    if arr.is_null() {
        list.free_all();
        return GLOB_NOSPACE;
    }

    for i in 0..list.len {
        // SAFETY: transferring string ownership from `list.items` into `arr`.
        unsafe { *arr.add(offs + prev_count + i) = *list.items.add(i) };
    }
    // SAFETY: trailing NULL pointer terminator.
    unsafe { *arr.add(offs + prev_count + list.len) = null_mut() };
    if !list.items.is_null() {
        // SAFETY: freeing outer array only; string pointers now live in `arr`.
        unsafe { free(list.items.cast()) };
    }

    g.gl_pathv = arr;
    g.gl_pathc = prev_count + list.len;
    g.gl_flags = flags;
    0
}

/// Frees memory allocated in `pglob` by [`glob`] (`globfree(3)`).
///
/// # Safety
///
/// `pglob` must be null or point to a `glob_t` initialized by [`glob`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn globfree(pglob: *mut glob_t) {
    if pglob.is_null() {
        return;
    }
    // SAFETY: `pglob` is non-null and writable per caller contract.
    let g = unsafe { &mut *pglob };
    if !g.gl_pathv.is_null() {
        let offs = if (g.gl_flags & GLOB_DOOFFS) != 0 {
            g.gl_offs
        } else {
            0
        };
        for i in offs..(offs + g.gl_pathc) {
            // SAFETY: each element in `[offs .. offs + gl_pathc]` came from `malloc`.
            let s = unsafe { *g.gl_pathv.add(i) };
            if !s.is_null() {
                // SAFETY: `s` came from `malloc`.
                unsafe { free(s.cast()) };
            }
        }
        // SAFETY: `g.gl_pathv` came from `malloc`/`realloc`.
        unsafe { free(g.gl_pathv.cast()) };
        g.gl_pathv = null_mut();
        g.gl_pathc = 0;
    }
    let _ = null::<c_void>();
}

/// Returns nonzero when `pattern` contains unquoted glob metacharacters
/// (`glob_pattern_p(3)`).
///
/// # Safety
///
/// `pattern` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn glob_pattern_p(pattern: *const c_char, quote: c_int) -> c_int {
    // SAFETY: `pattern` is a NUL-terminated C string.
    let Some(bytes) = (unsafe { cstr(pattern) }) else {
        return 0;
    };
    let quote = quote != 0;
    let mut bracket = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'?' | b'*' => return 1,
            b'\\' if quote => {
                if i + 1 < bytes.len() {
                    i += 1;
                }
            }
            b'[' => bracket = true,
            b']' if bracket => return 1,
            _ => {}
        }
        i += 1;
    }
    0
}

c_function_alias! {
    "glob64" => glob,
    "globfree64" => globfree,
    "__glob_pattern_p" => glob_pattern_p,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn glob_matches_temp_files_and_frees_cleanly() {
        let dir = std::env::temp_dir().join(format!("purelibc-glob-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("alpha.txt"), b"a").expect("w1");
        std::fs::write(dir.join("beta.txt"), b"b").expect("w2");
        std::fs::write(dir.join("skip.log"), b"c").expect("w3");

        let pat = CString::new(format!("{}/*.txt", dir.display())).expect("cstr");
        let mut g = glob_t::default();
        // SAFETY: `pat` and `g` are valid.
        let rc = unsafe { glob(pat.as_ptr(), 0, None, &mut g) };
        assert_eq!(rc, 0);
        assert_eq!(g.gl_pathc, 2);
        // SAFETY: `g` was populated by `glob`.
        unsafe {
            let s0 = CStr::from_ptr(*g.gl_pathv.add(0)).to_str().expect("utf8");
            let s1 = CStr::from_ptr(*g.gl_pathv.add(1)).to_str().expect("utf8");
            assert!(s0.ends_with("/alpha.txt"));
            assert!(s1.ends_with("/beta.txt"));
            globfree(&mut g);
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
