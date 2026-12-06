//! POSIX shell-like word expansion (`<wordexp.h>`).

use core::cell::RefCell;
use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr::{null, null_mut};

use purelibc_alloc::{free, malloc, realloc};
pub use purelibc_core::wordexp::{
    WRDE_APPEND, WRDE_BADCHAR, WRDE_BADVAL, WRDE_CMDSUB, WRDE_DOOFFS, WRDE_NOCMD, WRDE_NOSPACE,
    WRDE_NOSYS, WRDE_REUSE, WRDE_SHOWERR, WRDE_SYNTAX, WRDE_UNDEF, wordexp_t,
};
use purelibc_core::wordexp::{eval_arith, is_valid_ident, strip_prefix_glob, strip_suffix_glob};

use crate::fcntl::{O_CLOEXEC, O_WRONLY, open};
use crate::glob::{GLOB_NOCHECK, glob, glob_t, globfree};
use crate::stdlib::getenv;
use crate::sys::wait::{WEXITSTATUS, WIFEXITED, waitpid};
use crate::unistd::{_exit, close, dup2, environ, execve, fork, pipe2, read, write};

const Q_QUOTED: u8 = 1;
const Q_LITERAL: u8 = 2;

struct ByteBuf {
    ptr: *mut u8,
    len: usize,
    cap: usize,
}

impl ByteBuf {
    fn new() -> Self {
        Self {
            ptr: null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            // SAFETY: `self.ptr` has `self.len` initialized bytes.
            unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
        }
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    fn reserve(&mut self, extra: usize) -> Result<(), c_int> {
        let need = self.len.checked_add(extra + 1).ok_or(WRDE_NOSPACE)?;
        if need <= self.cap {
            return Ok(());
        }
        let new_cap = (self.cap * 2).max(need).max(64);
        let next = if self.ptr.is_null() {
            malloc(new_cap).cast::<u8>()
        } else {
            // SAFETY: `self.ptr` came from `malloc`/`realloc`.
            unsafe { realloc(self.ptr.cast(), new_cap) }.cast::<u8>()
        };
        if next.is_null() {
            return Err(WRDE_NOSPACE);
        }
        self.ptr = next;
        self.cap = new_cap;
        Ok(())
    }

    fn push(&mut self, b: u8) -> Result<(), c_int> {
        self.reserve(1)?;
        // SAFETY: `self.len < self.cap`.
        unsafe {
            *self.ptr.add(self.len) = b;
            *self.ptr.add(self.len + 1) = 0;
        }
        self.len += 1;
        Ok(())
    }

    fn extend(&mut self, bytes: &[u8]) -> Result<(), c_int> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.reserve(bytes.len())?;
        // SAFETY: `self.len + bytes.len() < self.cap`.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr.add(self.len), bytes.len());
            *self.ptr.add(self.len + bytes.len()) = 0;
        }
        self.len += bytes.len();
        Ok(())
    }
}

impl Drop for ByteBuf {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` came from `malloc`/`realloc`.
            unsafe { free(self.ptr.cast()) };
        }
    }
}

struct WordVec {
    items: *mut *mut c_char,
    len: usize,
    cap: usize,
    offs: usize,
}

impl WordVec {
    fn new(offs: usize) -> Result<Self, c_int> {
        let cap = (offs + 16).max(16);
        let bytes = cap
            .checked_mul(core::mem::size_of::<*mut c_char>())
            .ok_or(WRDE_NOSPACE)?;
        let items = malloc(bytes).cast::<*mut c_char>();
        if items.is_null() {
            return Err(WRDE_NOSPACE);
        }
        // SAFETY: `items` has `cap` pointer slots.
        unsafe {
            for i in 0..=offs {
                *items.add(i) = null_mut();
            }
        }
        Ok(Self {
            items,
            len: 0,
            cap,
            offs,
        })
    }

    fn from_existing(p: &wordexp_t, offs: usize) -> Result<Self, c_int> {
        if p.we_wordv.is_null() {
            return Self::new(offs);
        }
        let total = offs + p.we_wordc;
        let cap = (total + 16).max(16);
        let bytes = cap
            .checked_mul(core::mem::size_of::<*mut c_char>())
            .ok_or(WRDE_NOSPACE)?;
        let items = malloc(bytes).cast::<*mut c_char>();
        if items.is_null() {
            return Err(WRDE_NOSPACE);
        }
        // SAFETY: copying existing `offs + p.we_wordc` pointers into larger array.
        unsafe {
            for i in 0..offs {
                *items.add(i) = null_mut();
            }
            for i in 0..p.we_wordc {
                *items.add(offs + i) = *p.we_wordv.add(offs + i);
            }
            *items.add(total) = null_mut();
        }
        Ok(Self {
            items,
            len: p.we_wordc,
            cap,
            offs,
        })
    }

    fn push_bytes(&mut self, s: &[u8]) -> Result<(), c_int> {
        let idx = self.offs + self.len;
        if idx + 1 >= self.cap {
            let new_cap = (self.cap * 2).max(idx + 16);
            let bytes = new_cap
                .checked_mul(core::mem::size_of::<*mut c_char>())
                .ok_or(WRDE_NOSPACE)?;
            // SAFETY: `self.items` came from `malloc`/`realloc`.
            let next = unsafe { realloc(self.items.cast(), bytes) }.cast::<*mut c_char>();
            if next.is_null() {
                return Err(WRDE_NOSPACE);
            }
            self.items = next;
            self.cap = new_cap;
        }
        let cstr_buf = malloc(s.len() + 1).cast::<u8>();
        if cstr_buf.is_null() {
            return Err(WRDE_NOSPACE);
        }
        // SAFETY: `cstr_buf` has `s.len() + 1` writable bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(s.as_ptr(), cstr_buf, s.len());
            *cstr_buf.add(s.len()) = 0;
            *self.items.add(idx) = cstr_buf.cast();
            *self.items.add(idx + 1) = null_mut();
        }
        self.len += 1;
        Ok(())
    }

    fn as_slice_at(&self, index: usize) -> &[u8] {
        if self.items.is_null() || index >= self.len {
            return &[];
        }
        // SAFETY: slot `offs + index` was initialized in `push_bytes`.
        let p = unsafe { *self.items.add(self.offs + index) };
        if p.is_null() {
            return &[];
        }
        // SAFETY: strings pushed into `WordVec` are NUL-terminated.
        unsafe { CStr::from_ptr(p) }.to_bytes()
    }

    fn into_raw(self) -> (*mut *mut c_char, usize) {
        let ptr = self.items;
        let len = self.len;
        core::mem::forget(self);
        (ptr, len)
    }

    fn abort_appended_only(self, initial_len: usize) {
        if !self.items.is_null() {
            for i in initial_len..self.len {
                // SAFETY: newly allocated strings from `initial_len..self.len`.
                let p = unsafe { *self.items.add(self.offs + i) };
                if !p.is_null() {
                    // SAFETY: allocated by `push_bytes`.
                    unsafe { free(p.cast()) };
                }
            }
            // SAFETY: `self.items` allocated in `new`/`from_existing`.
            unsafe { free(self.items.cast()) };
        }
        core::mem::forget(self);
    }
}

impl Drop for WordVec {
    fn drop(&mut self) {
        if !self.items.is_null() {
            for i in 0..self.len {
                // SAFETY: owned word pointers.
                let p = unsafe { *self.items.add(self.offs + i) };
                if !p.is_null() {
                    // SAFETY: allocated with `malloc`.
                    unsafe { free(p.cast()) };
                }
            }
            // SAFETY: `self.items` allocated with `malloc`/`realloc`.
            unsafe { free(self.items.cast()) };
        }
    }
}

fn preprocess_line_continuations(src: &[u8]) -> Result<ByteBuf, c_int> {
    let mut out = ByteBuf::new();
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_ansi_sq = false;
    while i < src.len() {
        let b = src[i];
        if in_sq {
            out.push(b)?;
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
        } else if in_ansi_sq {
            if b == b'\\' && i + 1 < src.len() {
                out.push(b)?;
                out.push(src[i + 1])?;
                i += 2;
            } else {
                out.push(b)?;
                if b == b'\'' {
                    in_ansi_sq = false;
                }
                i += 1;
            }
        } else if b == b'\\' && i + 1 < src.len() && src[i + 1] == b'\n' {
            i += 2;
        } else if b == b'\\' && i + 1 < src.len() {
            out.push(b)?;
            out.push(src[i + 1])?;
            i += 2;
        } else if !in_dq && b == b'$' && i + 1 < src.len() && src[i + 1] == b'\'' {
            out.push(b'$')?;
            out.push(b'\'')?;
            in_ansi_sq = true;
            i += 2;
        } else if !in_dq && b == b'\'' {
            out.push(b)?;
            in_sq = true;
            i += 1;
        } else if b == b'"' {
            out.push(b)?;
            in_dq = !in_dq;
            i += 1;
        } else {
            out.push(b)?;
            i += 1;
        }
    }
    Ok(out)
}

struct Expander {
    flags: c_int,
    env_overlay: RefCell<Option<(WordVec, WordVec)>>,
}

impl Expander {
    fn new(flags: c_int) -> Self {
        Self {
            flags,
            env_overlay: RefCell::new(None),
        }
    }

    fn nocmd(&self) -> bool {
        (self.flags & WRDE_NOCMD) != 0
    }

    fn undef(&self) -> bool {
        (self.flags & WRDE_UNDEF) != 0
    }

    fn showerr(&self) -> bool {
        (self.flags & WRDE_SHOWERR) != 0
    }

    fn env_lookup(&self, name: &[u8]) -> Option<ByteBuf> {
        if let Some((keys, vals)) = self.env_overlay.borrow().as_ref() {
            let mut idx = keys.len;
            while idx > 0 {
                idx -= 1;
                if keys.as_slice_at(idx) == name {
                    let mut out = ByteBuf::new();
                    if out.extend(vals.as_slice_at(idx)).is_err() {
                        return None;
                    }
                    return Some(out);
                }
            }
        }
        // Under AT_SECURE / setuid, never expand attacker-controlled environ
        // (overlay assignments from the expansion itself remain allowed).
        if crate::secure::is_secure_execution() {
            return None;
        }
        let mut key = ByteBuf::new();
        if key.extend(name).is_err() {
            return None;
        }
        // SAFETY: `key.ptr` is NUL-terminated.
        let val_ptr = unsafe { getenv(key.ptr.cast()) };
        if val_ptr.is_null() {
            return None;
        }
        // SAFETY: `getenv` returns NUL-terminated string.
        let bytes = unsafe { CStr::from_ptr(val_ptr) }.to_bytes();
        let mut out = ByteBuf::new();
        if out.extend(bytes).is_err() {
            return None;
        }
        Some(out)
    }

    fn env_set(&self, name: &[u8], val: &[u8]) -> Result<(), c_int> {
        let mut slot = self.env_overlay.borrow_mut();
        if slot.is_none() {
            *slot = Some((WordVec::new(0)?, WordVec::new(0)?));
        }
        if let Some((keys, vals)) = slot.as_mut() {
            keys.push_bytes(name)?;
            vals.push_bytes(val)?;
        }
        Ok(())
    }

    fn run_cmd_sub(&self, cmd: &[u8]) -> Result<ByteBuf, c_int> {
        if self.nocmd() {
            return Err(WRDE_CMDSUB);
        }
        let mut fds = [0 as c_int; 2];
        // SAFETY: `fds` has 2 ints.
        if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) } < 0 {
            return Err(WRDE_NOSPACE);
        }
        let mut cmd_z = ByteBuf::new();
        cmd_z.extend(cmd)?;
        let pid = fork();
        if pid < 0 {
            // SAFETY: closing pipe fds.
            unsafe {
                close(fds[0]);
                close(fds[1]);
            }
            return Err(WRDE_NOSPACE);
        }
        if pid == 0 {
            // Child.
            // SAFETY: pipe fds are valid.
            unsafe {
                close(fds[0]);
                dup2(fds[1], 1);
                close(fds[1]);
                if !self.showerr() {
                    let devnull = open(c"/dev/null".as_ptr(), O_WRONLY, 0);
                    if devnull >= 0 {
                        dup2(devnull, 2);
                        if devnull != 2 {
                            close(devnull);
                        }
                    }
                }
            }
            let sh = c"/bin/sh".as_ptr();
            let flag_u = c"-u".as_ptr();
            let flag_c = c"-c".as_ptr();
            let argv_normal: [*const c_char; 4] = [sh, flag_c, cmd_z.ptr.cast(), null()];
            let argv_undef: [*const c_char; 5] = [sh, flag_u, flag_c, cmd_z.ptr.cast(), null()];
            let argv = if self.undef() {
                argv_undef.as_ptr().cast()
            } else {
                argv_normal.as_ptr().cast()
            };
            // SAFETY: valid argv and global `environ`.
            unsafe {
                execve(sh, argv, environ.cast());
            }
            _exit(127);
        }
        // Parent.
        // SAFETY: `fds[1]` is open.
        unsafe { close(fds[1]) };
        let mut out = ByteBuf::new();
        let mut tmp = [0u8; 512];
        loop {
            // SAFETY: `tmp` is writable.
            let n = unsafe { read(fds[0], tmp.as_mut_ptr().cast(), tmp.len()) };
            if n <= 0 {
                break;
            }
            if out.extend(&tmp[..n as usize]).is_err() {
                // SAFETY: `fds[0]` is open.
                unsafe { close(fds[0]) };
                let mut st: c_int = 0;
                // SAFETY: `st` is stack-allocated.
                unsafe { waitpid(pid, &mut st, 0) };
                return Err(WRDE_NOSPACE);
            }
        }
        // SAFETY: `fds[0]` is open.
        unsafe { close(fds[0]) };
        let mut st: c_int = 0;
        // SAFETY: `st` is stack-allocated.
        unsafe { waitpid(pid, &mut st, 0) };
        if self.undef() && (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            return Err(WRDE_BADVAL);
        }
        while out.len > 0 && out.as_slice()[out.len - 1] == b'\n' {
            out.len -= 1;
        }
        Ok(out)
    }

    fn validate_only(&self, src: &[u8]) -> Result<(), c_int> {
        let mut i = 0usize;
        let mut word_start = true;
        while i < src.len() {
            let b = src[i];
            if matches!(b, b' ' | b'\t') {
                word_start = true;
                i += 1;
                continue;
            }
            if b == b'\n' {
                return Err(WRDE_BADCHAR);
            }
            if b == b'#' && word_start {
                while i < src.len() && src[i] != b'\n' {
                    i += 1;
                }
                word_start = true;
                continue;
            }
            word_start = false;
            match b {
                b'|' | b'&' | b';' | b'<' | b'>' => return Err(WRDE_BADCHAR),
                b'(' | b')' => {
                    return Err(if self.nocmd() {
                        WRDE_BADCHAR
                    } else {
                        WRDE_SYNTAX
                    });
                }
                b'{' | b'}' => {
                    if self.nocmd() {
                        return Err(WRDE_BADCHAR);
                    }
                    i += 1;
                }
                b'\\' => {
                    if i + 1 < src.len() {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                b'\'' => {
                    i += 1;
                    while i < src.len() && src[i] != b'\'' {
                        i += 1;
                    }
                    if i >= src.len() {
                        return Err(WRDE_SYNTAX);
                    }
                    i += 1;
                }
                b'"' => {
                    i = self.scan_dquote(src, i + 1)?;
                }
                b'`' => {
                    if self.nocmd() {
                        return Err(WRDE_CMDSUB);
                    }
                    i = self.scan_backtick(src, i + 1)?;
                }
                b'$' => {
                    i = self.scan_dollar(src, i + 1, false)?;
                }
                _ => {
                    i += 1;
                }
            }
        }
        Ok(())
    }

    fn scan_dquote(&self, src: &[u8], mut i: usize) -> Result<usize, c_int> {
        while i < src.len() {
            match src[i] {
                b'"' => return Ok(i + 1),
                b'\\' => {
                    if i + 1 >= src.len() {
                        return Err(WRDE_SYNTAX);
                    }
                    i += 2;
                }
                b'`' => {
                    if self.nocmd() {
                        return Err(WRDE_CMDSUB);
                    }
                    i = self.scan_backtick(src, i + 1)?;
                }
                b'$' => {
                    i = self.scan_dollar(src, i + 1, true)?;
                }
                _ => i += 1,
            }
        }
        Err(WRDE_SYNTAX)
    }

    fn scan_ansi_sq(&self, src: &[u8], mut i: usize) -> Result<usize, c_int> {
        while i < src.len() {
            match src[i] {
                b'\'' => return Ok(i + 1),
                b'\\' => {
                    if i + 1 >= src.len() {
                        return Err(WRDE_SYNTAX);
                    }
                    i += 2;
                }
                _ => i += 1,
            }
        }
        Err(WRDE_SYNTAX)
    }

    fn scan_backtick(&self, src: &[u8], mut i: usize) -> Result<usize, c_int> {
        while i < src.len() {
            match src[i] {
                b'`' => return Ok(i + 1),
                b'\\' => {
                    if i + 1 >= src.len() {
                        return Err(WRDE_SYNTAX);
                    }
                    i += 2;
                }
                _ => i += 1,
            }
        }
        Err(WRDE_SYNTAX)
    }

    fn scan_cmdsub(&self, src: &[u8], mut i: usize) -> Result<usize, c_int> {
        if self.nocmd() {
            return Err(WRDE_CMDSUB);
        }
        let mut depth = 1usize;
        let mut word_start = true;
        let mut in_case_pat = false;
        let mut case_depth = 0usize;
        while i < src.len() {
            let b = src[i];
            if matches!(b, b' ' | b'\t' | b'\n') {
                word_start = true;
                i += 1;
                continue;
            }
            if b == b'#' && word_start {
                while i < src.len() && src[i] != b'\n' {
                    i += 1;
                }
                word_start = true;
                continue;
            }
            if word_start {
                if src[i..].starts_with(b"case")
                    && src
                        .get(i + 4)
                        .is_none_or(|c| matches!(c, b' ' | b'\t' | b'\n'))
                {
                    case_depth += 1;
                    in_case_pat = false;
                    i += 4;
                    word_start = false;
                    continue;
                }
                if case_depth > 0
                    && src[i..].starts_with(b"in")
                    && src
                        .get(i + 2)
                        .is_none_or(|c| matches!(c, b' ' | b'\t' | b'\n'))
                {
                    in_case_pat = true;
                    i += 2;
                    word_start = false;
                    continue;
                }
                if case_depth > 0
                    && src[i..].starts_with(b"esac")
                    && src
                        .get(i + 4)
                        .is_none_or(|c| matches!(c, b' ' | b'\t' | b'\n' | b';' | b')'))
                {
                    case_depth -= 1;
                    in_case_pat = false;
                    i += 4;
                    word_start = false;
                    continue;
                }
            }
            if case_depth > 0 && src[i..].starts_with(b";;") {
                in_case_pat = true;
                i += 2;
                word_start = true;
                continue;
            }
            word_start = matches!(b, b';' | b'&' | b'|' | b'(');
            match b {
                b'\\' => {
                    if i + 1 >= src.len() {
                        return Err(WRDE_SYNTAX);
                    }
                    i += 2;
                }
                b'\'' => {
                    i += 1;
                    while i < src.len() && src[i] != b'\'' {
                        i += 1;
                    }
                    if i >= src.len() {
                        return Err(WRDE_SYNTAX);
                    }
                    i += 1;
                }
                b'"' => {
                    i = self.scan_dquote(src, i + 1)?;
                }
                b'`' => {
                    i = self.scan_backtick(src, i + 1)?;
                }
                b'$' => {
                    if i + 1 < src.len() && src[i + 1] == b'\'' {
                        i = self.scan_ansi_sq(src, i + 2)?;
                    } else {
                        i = self.scan_dollar(src, i + 1, false)?;
                    }
                }
                b'(' => {
                    if !in_case_pat {
                        depth += 1;
                    }
                    i += 1;
                }
                b')' => {
                    if in_case_pat {
                        in_case_pat = false;
                        i += 1;
                    } else {
                        depth -= 1;
                        i += 1;
                        if depth == 0 {
                            return Ok(i);
                        }
                    }
                }
                _ => i += 1,
            }
        }
        Err(WRDE_SYNTAX)
    }

    fn scan_arith(&self, src: &[u8], start_after_dbl_paren: usize) -> Result<usize, c_int> {
        let mut i = start_after_dbl_paren;
        let mut paren_depth = 0usize;
        while i < src.len() {
            match src[i] {
                b'\\' => {
                    if i + 1 >= src.len() {
                        return Err(WRDE_SYNTAX);
                    }
                    i += 2;
                }
                b'"' => {
                    if self.nocmd() {
                        // Look for `))` vs unbalanced command sub; quotes directly in $((...)) are syntax errors.
                        return Err(WRDE_SYNTAX);
                    }
                    i = self.scan_dquote(src, i + 1)?;
                }
                b'\'' => {
                    return Err(WRDE_SYNTAX);
                }
                b'#' => {
                    // Comment inside $((...)) is invalid arithmetic / subshell.
                    return Err(WRDE_SYNTAX);
                }
                b'$' => {
                    if i + 1 < src.len() && src[i + 1] == b'\'' {
                        return Err(WRDE_SYNTAX);
                    }
                    i = self.scan_dollar(src, i + 1, true)?;
                }
                b'(' => {
                    paren_depth += 1;
                    i += 1;
                }
                b')' => {
                    if paren_depth > 0 {
                        paren_depth -= 1;
                        i += 1;
                    } else if i + 1 < src.len() && src[i + 1] == b')' {
                        return Ok(i + 2);
                    } else {
                        // Unbalanced single ')': this was `$( (...) )` command substitution!
                        return Err(if self.nocmd() {
                            WRDE_CMDSUB
                        } else {
                            WRDE_SYNTAX
                        });
                    }
                }
                b';' | b'|' | b'&' => {
                    // Look ahead: could `&&` / `||` / `&` / `|` be arithmetic vs `;`?
                    if src[i] == b';' {
                        return Err(if self.nocmd() {
                            WRDE_CMDSUB
                        } else {
                            WRDE_SYNTAX
                        });
                    }
                    i += 1;
                }
                _ => i += 1,
            }
        }
        Err(WRDE_SYNTAX)
    }

    fn scan_dollar(&self, src: &[u8], i: usize, in_dq: bool) -> Result<usize, c_int> {
        self.scan_dollar_with_sq(src, i, in_dq, !in_dq)
    }

    fn scan_dollar_with_sq(
        &self,
        src: &[u8],
        i: usize,
        in_dq: bool,
        allow_sq: bool,
    ) -> Result<usize, c_int> {
        if i >= src.len() {
            return Ok(i);
        }
        match src[i] {
            b'\'' if !in_dq => self.scan_ansi_sq(src, i + 1),
            b'(' => {
                if i + 1 < src.len() && src[i + 1] == b'(' {
                    match self.scan_arith(src, i + 2) {
                        Ok(end) => Ok(end),
                        Err(e) => {
                            if e == WRDE_CMDSUB && !self.nocmd() {
                                self.scan_cmdsub(src, i + 1)
                            } else {
                                Err(e)
                            }
                        }
                    }
                } else {
                    self.scan_cmdsub(src, i + 1)
                }
            }
            b'{' => self.scan_brace_with_sq(src, i + 1, in_dq, allow_sq),
            b')' | b'}' if !in_dq => Err(if self.nocmd() {
                WRDE_BADCHAR
            } else {
                WRDE_SYNTAX
            }),
            b'*' | b'@' | b'#' | b'?' | b'-' | b'$' | b'!' | b'0'..=b'9' => Ok(i + 1),
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let mut j = i + 1;
                while j < src.len() && (src[j].is_ascii_alphanumeric() || src[j] == b'_') {
                    j += 1;
                }
                Ok(j)
            }
            _ => Ok(i),
        }
    }

    fn scan_brace_with_sq(
        &self,
        src: &[u8],
        mut i: usize,
        in_dq: bool,
        allow_sq: bool,
    ) -> Result<usize, c_int> {
        if i >= src.len() {
            return Err(WRDE_SYNTAX);
        }
        if src[i] == b'#' {
            i += 1;
        }
        let name_start = i;
        if i < src.len()
            && matches!(
                src[i],
                b'*' | b'@' | b'#' | b'?' | b'-' | b'$' | b'!' | b'0'..=b'9'
            )
        {
            i += 1;
        } else if i < src.len() && (src[i].is_ascii_alphabetic() || src[i] == b'_') {
            i += 1;
            while i < src.len() && (src[i].is_ascii_alphanumeric() || src[i] == b'_') {
                i += 1;
            }
        } else {
            return Err(WRDE_SYNTAX);
        }
        if name_start == i {
            return Err(WRDE_SYNTAX);
        }
        if i >= src.len() {
            return Err(WRDE_SYNTAX);
        }
        if src[i] == b'}' {
            return Ok(i + 1);
        }
        let mut inner_allow_sq = allow_sq || !in_dq;
        // Validate operator.
        match src[i] {
            b':' => {
                i += 1;
                if i >= src.len() || !matches!(src[i], b'-' | b'=' | b'+' | b'?') {
                    return Err(WRDE_SYNTAX);
                }
                i += 1;
            }
            b'-' | b'=' | b'+' | b'?' => i += 1,
            b'#' | b'%' => {
                inner_allow_sq = true;
                let op = src[i];
                i += 1;
                if i < src.len() && src[i] == op {
                    i += 1;
                }
            }
            _ => return Err(WRDE_SYNTAX),
        }

        while i < src.len() {
            match src[i] {
                b'}' => return Ok(i + 1),
                b'\\' => {
                    if i + 1 >= src.len() {
                        return Err(WRDE_SYNTAX);
                    }
                    i += 2;
                }
                b'\'' => {
                    if !inner_allow_sq {
                        let rest = &src[i + 1..];
                        let has_sq_pair = rest
                            .iter()
                            .take_while(|&&c| c != b'"' && c != b'}')
                            .any(|&c| c == b'\'');
                        if has_sq_pair {
                            return Err(WRDE_SYNTAX);
                        }
                        i += 1;
                    } else {
                        i += 1;
                        while i < src.len() && src[i] != b'\'' {
                            i += 1;
                        }
                        if i >= src.len() {
                            return Err(WRDE_SYNTAX);
                        }
                        i += 1;
                    }
                }
                b'"' => {
                    i = self.scan_dquote(src, i + 1)?;
                }
                b'`' => {
                    if self.nocmd() {
                        return Err(WRDE_CMDSUB);
                    }
                    i = self.scan_backtick(src, i + 1)?;
                }
                b'$' => {
                    if src.get(i + 1) == Some(&b'\'') {
                        return Err(WRDE_SYNTAX);
                    }
                    i = self.scan_dollar_with_sq(src, i + 1, in_dq, inner_allow_sq)?;
                }
                _ => i += 1,
            }
        }
        Err(WRDE_SYNTAX)
    }

    fn expand_all(&self, src: &[u8], out_words: &mut WordVec) -> Result<(), c_int> {
        let mut i = 0usize;
        let mut cur_ch = ByteBuf::new();
        let mut cur_fl = ByteBuf::new();
        let mut has_word = false;

        let flush_word = |cur_ch: &mut ByteBuf,
                          cur_fl: &mut ByteBuf,
                          has_word: &mut bool,
                          out_words: &mut WordVec|
         -> Result<(), c_int> {
            if !*has_word {
                cur_ch.clear();
                cur_fl.clear();
                return Ok(());
            }
            self.emit_split_and_glob(cur_ch.as_slice(), cur_fl.as_slice(), *has_word, out_words)?;
            cur_ch.clear();
            cur_fl.clear();
            *has_word = false;
            Ok(())
        };

        while i < src.len() {
            let b = src[i];
            if matches!(b, b' ' | b'\t') {
                flush_word(&mut cur_ch, &mut cur_fl, &mut has_word, out_words)?;
                i += 1;
                continue;
            }
            if b == b'#' && !has_word {
                while i < src.len() && src[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            match b {
                b'\\' => {
                    if i + 1 < src.len() {
                        cur_ch.push(src[i + 1])?;
                        cur_fl.push(Q_QUOTED)?;
                        has_word = true;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                b'\'' => {
                    i += 1;
                    has_word = true;
                    while i < src.len() && src[i] != b'\'' {
                        cur_ch.push(src[i])?;
                        cur_fl.push(Q_QUOTED)?;
                        i += 1;
                    }
                    if i >= src.len() {
                        return Err(WRDE_SYNTAX);
                    }
                    i += 1;
                }
                b'"' => {
                    has_word = true;
                    i = self.expand_dquote(src, i + 1, &mut cur_ch, &mut cur_fl)?;
                }
                b'`' => {
                    let end = self.scan_backtick(src, i + 1)?;
                    let sub_src = &src[i + 1..end - 1];
                    let out = self.run_cmd_sub(sub_src)?;
                    for &ch in out.as_slice() {
                        cur_ch.push(ch)?;
                        cur_fl.push(0)?;
                    }
                    if out.len > 0 {
                        has_word = true;
                    }
                    i = end;
                }
                b'$' => {
                    if i + 1 < src.len() && src[i + 1] == b'\'' {
                        has_word = true;
                        i = self.expand_ansi_sq(src, i + 2, &mut cur_ch, &mut cur_fl)?;
                    } else {
                        let prev_len = cur_ch.len;
                        let (next_i, non_empty_quote) =
                            self.expand_dollar(src, i + 1, false, &mut cur_ch, &mut cur_fl)?;
                        if cur_ch.len > prev_len || non_empty_quote {
                            has_word = true;
                        }
                        i = next_i;
                    }
                }
                b'~' if !has_word => {
                    let slash_or_end = src[i + 1..]
                        .iter()
                        .position(|&c| matches!(c, b'/' | b' ' | b'\t' | b'\n'))
                        .map_or(src.len(), |p| i + 1 + p);
                    if (slash_or_end == i + 1 || src.get(slash_or_end) == Some(&b'/'))
                        && let Some(home) = self.env_lookup(b"HOME")
                    {
                        for &ch in home.as_slice() {
                            cur_ch.push(ch)?;
                            cur_fl.push(Q_QUOTED)?;
                        }
                        has_word = true;
                        i += 1;
                        continue;
                    }
                    cur_ch.push(b'~')?;
                    cur_fl.push(Q_LITERAL)?;
                    has_word = true;
                    i += 1;
                }
                _ => {
                    cur_ch.push(b)?;
                    cur_fl.push(Q_LITERAL)?;
                    has_word = true;
                    i += 1;
                }
            }
        }
        flush_word(&mut cur_ch, &mut cur_fl, &mut has_word, out_words)?;
        Ok(())
    }

    fn expand_ansi_sq(
        &self,
        src: &[u8],
        mut i: usize,
        out_ch: &mut ByteBuf,
        out_fl: &mut ByteBuf,
    ) -> Result<usize, c_int> {
        while i < src.len() {
            match src[i] {
                b'\'' => return Ok(i + 1),
                b'\\' => {
                    if i + 1 >= src.len() {
                        return Err(WRDE_SYNTAX);
                    }
                    let esc = match src[i + 1] {
                        b'a' => 7,
                        b'b' => 8,
                        b'e' | b'E' => 27,
                        b'f' => 12,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'v' => 11,
                        other => other,
                    };
                    out_ch.push(esc)?;
                    out_fl.push(Q_QUOTED)?;
                    i += 2;
                }
                b => {
                    out_ch.push(b)?;
                    out_fl.push(Q_QUOTED)?;
                    i += 1;
                }
            }
        }
        Err(WRDE_SYNTAX)
    }

    fn expand_dquote(
        &self,
        src: &[u8],
        mut i: usize,
        out_ch: &mut ByteBuf,
        out_fl: &mut ByteBuf,
    ) -> Result<usize, c_int> {
        while i < src.len() {
            match src[i] {
                b'"' => return Ok(i + 1),
                b'\\' => {
                    if i + 1 >= src.len() {
                        return Err(WRDE_SYNTAX);
                    }
                    let nxt = src[i + 1];
                    if matches!(nxt, b'$' | b'`' | b'"' | b'\\') {
                        out_ch.push(nxt)?;
                        out_fl.push(Q_QUOTED)?;
                    } else {
                        out_ch.push(b'\\')?;
                        out_fl.push(Q_QUOTED)?;
                        out_ch.push(nxt)?;
                        out_fl.push(Q_QUOTED)?;
                    }
                    i += 2;
                }
                b'`' => {
                    let end = self.scan_backtick(src, i + 1)?;
                    let out = self.run_cmd_sub(&src[i + 1..end - 1])?;
                    for &ch in out.as_slice() {
                        out_ch.push(ch)?;
                        out_fl.push(Q_QUOTED)?;
                    }
                    i = end;
                }
                b'$' => {
                    let (next_i, _) = self.expand_dollar(src, i + 1, true, out_ch, out_fl)?;
                    i = next_i;
                }
                b => {
                    out_ch.push(b)?;
                    out_fl.push(Q_QUOTED)?;
                    i += 1;
                }
            }
        }
        Err(WRDE_SYNTAX)
    }

    fn expand_dollar(
        &self,
        src: &[u8],
        i: usize,
        in_dq: bool,
        out_ch: &mut ByteBuf,
        out_fl: &mut ByteBuf,
    ) -> Result<(usize, bool), c_int> {
        self.expand_dollar_with_sq(src, i, in_dq, !in_dq, out_ch, out_fl)
    }

    fn expand_dollar_with_sq(
        &self,
        src: &[u8],
        i: usize,
        in_dq: bool,
        allow_sq: bool,
        out_ch: &mut ByteBuf,
        out_fl: &mut ByteBuf,
    ) -> Result<(usize, bool), c_int> {
        if i >= src.len() {
            out_ch.push(b'$')?;
            out_fl.push(if in_dq { Q_QUOTED } else { Q_LITERAL })?;
            return Ok((i, true));
        }
        match src[i] {
            b'(' => {
                if i + 1 < src.len() && src[i + 1] == b'(' {
                    match self.scan_arith(src, i + 2) {
                        Ok(end) => {
                            let inner = &src[i + 2..end - 2];
                            let mut exp_ch = ByteBuf::new();
                            let mut exp_fl = ByteBuf::new();
                            self.expand_arith_body(inner, &mut exp_ch, &mut exp_fl)?;
                            let mut resolver = |name: &[u8]| -> Result<i64, c_int> {
                                if let Some(v) = self.env_lookup(name) {
                                    let trimmed = trim_ascii(v.as_slice());
                                    if trimmed.is_empty() {
                                        return Ok(0);
                                    }
                                    return parse_signed_i64(trimmed);
                                }
                                if self.undef() {
                                    return Err(WRDE_BADVAL);
                                }
                                Ok(0)
                            };
                            let val = eval_arith(exp_ch.as_slice(), &mut resolver)?;
                            let mut num = [0u8; 32];
                            let n = purelibc_core::printf::format_to_slice(
                                &mut num,
                                format_args!("{val}"),
                            );
                            let flag = if in_dq { Q_QUOTED } else { Q_LITERAL };
                            for &ch in &num[..n] {
                                out_ch.push(ch)?;
                                out_fl.push(flag)?;
                            }
                            Ok((end, true))
                        }
                        Err(e) => {
                            if e == WRDE_CMDSUB && !self.nocmd() {
                                let end = self.scan_cmdsub(src, i + 1)?;
                                let out = self.run_cmd_sub(&src[i + 1..end - 1])?;
                                let flag = if in_dq { Q_QUOTED } else { 0 };
                                for &ch in out.as_slice() {
                                    out_ch.push(ch)?;
                                    out_fl.push(flag)?;
                                }
                                Ok((end, !out.as_slice().is_empty()))
                            } else {
                                Err(e)
                            }
                        }
                    }
                } else {
                    let end = self.scan_cmdsub(src, i + 1)?;
                    let out = self.run_cmd_sub(&src[i + 1..end - 1])?;
                    let flag = if in_dq { Q_QUOTED } else { 0 };
                    for &ch in out.as_slice() {
                        out_ch.push(ch)?;
                        out_fl.push(flag)?;
                    }
                    Ok((end, !out.as_slice().is_empty()))
                }
            }
            b'{' => {
                let (end, forced_nonempty) =
                    self.expand_brace_with_sq(src, i + 1, in_dq, allow_sq, out_ch, out_fl)?;
                Ok((end, forced_nonempty))
            }
            b'#' => {
                out_ch.push(b'0')?;
                out_fl.push(if in_dq { Q_QUOTED } else { Q_LITERAL })?;
                Ok((i + 1, true))
            }
            b'*' | b'@' => Ok((i + 1, false)),
            b'0'..=b'9' => {
                if self.undef() && src[i] != b'0' {
                    return Err(WRDE_BADVAL);
                }
                Ok((i + 1, false))
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let mut j = i + 1;
                while j < src.len() && (src[j].is_ascii_alphanumeric() || src[j] == b'_') {
                    j += 1;
                }
                let name = &src[i..j];
                if let Some(val) = self.env_lookup(name) {
                    let flag = if in_dq { Q_QUOTED } else { 0 };
                    for &ch in val.as_slice() {
                        out_ch.push(ch)?;
                        out_fl.push(flag)?;
                    }
                    Ok((j, !val.as_slice().is_empty()))
                } else if self.undef() {
                    Err(WRDE_BADVAL)
                } else {
                    Ok((j, false))
                }
            }
            _ => {
                out_ch.push(b'$')?;
                out_fl.push(if in_dq { Q_QUOTED } else { Q_LITERAL })?;
                Ok((i, true))
            }
        }
    }

    fn expand_arith_body(
        &self,
        src: &[u8],
        out_ch: &mut ByteBuf,
        out_fl: &mut ByteBuf,
    ) -> Result<(), c_int> {
        let mut i = 0usize;
        while i < src.len() {
            match src[i] {
                b'\\' if i + 1 < src.len() => {
                    out_ch.push(src[i + 1])?;
                    out_fl.push(Q_QUOTED)?;
                    i += 2;
                }
                b'$' => {
                    let (next_i, _) = self.expand_dollar(src, i + 1, false, out_ch, out_fl)?;
                    i = next_i;
                }
                b'"' | b'\'' => return Err(WRDE_SYNTAX),
                b => {
                    out_ch.push(b)?;
                    out_fl.push(Q_LITERAL)?;
                    i += 1;
                }
            }
        }
        Ok(())
    }

    fn expand_brace_with_sq(
        &self,
        src: &[u8],
        mut i: usize,
        in_dq: bool,
        allow_sq: bool,
        out_ch: &mut ByteBuf,
        out_fl: &mut ByteBuf,
    ) -> Result<(usize, bool), c_int> {
        if i >= src.len() {
            return Err(WRDE_SYNTAX);
        }
        let len_op = src[i] == b'#';
        if len_op {
            i += 1;
        }
        let name_start = i;
        if i < src.len()
            && matches!(
                src[i],
                b'*' | b'@' | b'#' | b'?' | b'-' | b'$' | b'!' | b'0'..=b'9'
            )
        {
            i += 1;
        } else if i < src.len() && (src[i].is_ascii_alphabetic() || src[i] == b'_') {
            i += 1;
            while i < src.len() && (src[i].is_ascii_alphanumeric() || src[i] == b'_') {
                i += 1;
            }
        } else {
            return Err(WRDE_SYNTAX);
        }
        let name = &src[name_start..i];
        if i >= src.len() {
            return Err(WRDE_SYNTAX);
        }

        let end =
            self.scan_brace_with_sq(src, name_start - usize::from(len_op), in_dq, allow_sq)?;
        let val_opt = if name == b"#" {
            let mut b = ByteBuf::new();
            b.extend(b"0")?;
            Some(b)
        } else if is_valid_ident(name) {
            self.env_lookup(name)
        } else {
            None
        };

        if src[i] == b'}' {
            if len_op {
                let len = val_opt.as_ref().map_or(0, |v| v.len);
                if val_opt.is_none() && self.undef() {
                    return Err(WRDE_BADVAL);
                }
                let mut num = [0u8; 32];
                let n = purelibc_core::printf::format_to_slice(&mut num, format_args!("{len}"));
                let flag = if in_dq { Q_QUOTED } else { Q_LITERAL };
                for &ch in &num[..n] {
                    out_ch.push(ch)?;
                    out_fl.push(flag)?;
                }
                return Ok((end, true));
            }
            return if let Some(v) = val_opt {
                let flag = if in_dq { Q_QUOTED } else { 0 };
                for &ch in v.as_slice() {
                    out_ch.push(ch)?;
                    out_fl.push(flag)?;
                }
                Ok((end, !v.as_slice().is_empty()))
            } else if self.undef() {
                Err(WRDE_BADVAL)
            } else {
                Ok((end, false))
            };
        }

        if len_op {
            return Err(WRDE_SYNTAX);
        }

        let colon = src[i] == b':';
        let op_idx = if colon { i + 1 } else { i };
        let op = src[op_idx];
        let inner_allow_sq = allow_sq || !in_dq || matches!(op, b'#' | b'%');
        let mut word_start = op_idx + 1;
        let mut double_op = false;
        if matches!(op, b'#' | b'%') && src.get(word_start) == Some(&op) {
            double_op = true;
            word_start += 1;
        }
        let word_slice = &src[word_start..end - 1];

        if matches!(op, b'#' | b'%') {
            let Some(val) = val_opt else {
                return if self.undef() {
                    Err(WRDE_BADVAL)
                } else {
                    Ok((end, false))
                };
            };
            let mut pat_ch = ByteBuf::new();
            let mut pat_fl = ByteBuf::new();
            self.expand_brace_word(word_slice, in_dq, inner_allow_sq, &mut pat_ch, &mut pat_fl)?;
            let pat = build_glob_pattern(pat_ch.as_slice(), pat_fl.as_slice())?;
            let result = if op == b'#' {
                strip_prefix_glob(val.as_slice(), pat.as_slice(), double_op)
            } else {
                strip_suffix_glob(val.as_slice(), pat.as_slice(), double_op)
            };
            let flag = if in_dq { Q_QUOTED } else { 0 };
            for &ch in result {
                out_ch.push(ch)?;
                out_fl.push(flag)?;
            }
            return Ok((end, !result.is_empty()));
        }

        let is_set = val_opt.is_some();
        let is_nonnull = val_opt.as_ref().is_some_and(|v| !v.as_slice().is_empty());
        let has_val = if colon { is_nonnull } else { is_set };

        match op {
            b'-' | b'=' | b'?' => {
                if has_val {
                    if let Some(v) = val_opt {
                        let flag = if in_dq { Q_QUOTED } else { 0 };
                        for &ch in v.as_slice() {
                            out_ch.push(ch)?;
                            out_fl.push(flag)?;
                        }
                        return Ok((end, !v.as_slice().is_empty()));
                    }
                    return Ok((end, false));
                }
                if op == b'?' {
                    let mut msg_ch = ByteBuf::new();
                    let mut msg_fl = ByteBuf::new();
                    let _ = self.expand_brace_word(
                        word_slice,
                        in_dq,
                        inner_allow_sq,
                        &mut msg_ch,
                        &mut msg_fl,
                    )?;
                    if self.showerr() {
                        // SAFETY: `name` and static literals are valid readable buffers.
                        unsafe {
                            let _ = write(2, name.as_ptr().cast::<c_void>(), name.len());
                            let _ = write(2, b": ".as_ptr().cast::<c_void>(), 2);
                            let txt = if msg_ch.as_slice().is_empty() {
                                b"parameter null or not set".as_slice()
                            } else {
                                msg_ch.as_slice()
                            };
                            let _ = write(2, txt.as_ptr().cast::<c_void>(), txt.len());
                            let _ = write(2, b"\n".as_ptr().cast::<c_void>(), 1);
                        }
                    }
                    return Err(WRDE_SYNTAX);
                }
                let prev = out_ch.len;
                let had_q =
                    self.expand_brace_word(word_slice, in_dq, inner_allow_sq, out_ch, out_fl)?;
                if op == b'=' && is_valid_ident(name) {
                    let assigned = &out_ch.as_slice()[prev..];
                    self.env_set(name, assigned)?;
                }
                Ok((end, had_q || out_ch.len > prev))
            }
            b'+' => {
                if has_val {
                    let prev = out_ch.len;
                    let had_q =
                        self.expand_brace_word(word_slice, in_dq, inner_allow_sq, out_ch, out_fl)?;
                    Ok((end, had_q || out_ch.len > prev))
                } else {
                    Ok((end, false))
                }
            }
            _ => Err(WRDE_SYNTAX),
        }
    }

    fn expand_brace_word(
        &self,
        src: &[u8],
        in_dq: bool,
        allow_sq: bool,
        out_ch: &mut ByteBuf,
        out_fl: &mut ByteBuf,
    ) -> Result<bool, c_int> {
        let mut i = 0usize;
        let mut had_quotes = false;
        while i < src.len() {
            let b = src[i];
            match b {
                b'\\' => {
                    if i + 1 >= src.len() {
                        return Err(WRDE_SYNTAX);
                    }
                    let nxt = src[i + 1];
                    if in_dq && !matches!(nxt, b'$' | b'`' | b'"' | b'\\' | b'}') {
                        out_ch.push(b'\\')?;
                        out_fl.push(Q_QUOTED)?;
                        out_ch.push(nxt)?;
                        out_fl.push(Q_QUOTED)?;
                    } else {
                        out_ch.push(nxt)?;
                        out_fl.push(Q_QUOTED)?;
                    }
                    had_quotes = true;
                    i += 2;
                }
                b'\'' => {
                    if !allow_sq {
                        out_ch.push(b'\'')?;
                        out_fl.push(if in_dq { Q_QUOTED } else { 0 })?;
                        i += 1;
                    } else {
                        had_quotes = true;
                        i += 1;
                        while i < src.len() && src[i] != b'\'' {
                            out_ch.push(src[i])?;
                            out_fl.push(Q_QUOTED)?;
                            i += 1;
                        }
                        if i >= src.len() {
                            return Err(WRDE_SYNTAX);
                        }
                        i += 1;
                    }
                }
                b'"' => {
                    had_quotes = true;
                    i = self.expand_dquote(src, i + 1, out_ch, out_fl)?;
                }
                b'`' => {
                    let end = self.scan_backtick(src, i + 1)?;
                    let out = self.run_cmd_sub(&src[i + 1..end - 1])?;
                    let flag = if in_dq { Q_QUOTED } else { 0 };
                    for &ch in out.as_slice() {
                        out_ch.push(ch)?;
                        out_fl.push(flag)?;
                    }
                    i = end;
                }
                b'$' => {
                    if src.get(i + 1) == Some(&b'\'') {
                        return Err(WRDE_SYNTAX);
                    }
                    let (next_i, non_empty_q) =
                        self.expand_dollar_with_sq(src, i + 1, in_dq, allow_sq, out_ch, out_fl)?;
                    if non_empty_q && in_dq {
                        had_quotes = true;
                    }
                    i = next_i;
                }
                b'~' if i == 0 && !in_dq => {
                    let slash_or_end = src[1..]
                        .iter()
                        .position(|&c| c == b'/')
                        .map_or(src.len(), |p| 1 + p);
                    if (slash_or_end == 1 || src.get(slash_or_end) == Some(&b'/'))
                        && let Some(home) = self.env_lookup(b"HOME")
                    {
                        for &ch in home.as_slice() {
                            out_ch.push(ch)?;
                            out_fl.push(Q_QUOTED)?;
                        }
                        i += 1;
                        continue;
                    }
                    out_ch.push(b'~')?;
                    out_fl.push(0)?;
                    i += 1;
                }
                _ => {
                    out_ch.push(b)?;
                    out_fl.push(if in_dq { Q_QUOTED } else { 0 })?;
                    i += 1;
                }
            }
        }
        Ok(had_quotes)
    }

    fn emit_split_and_glob(
        &self,
        chars: &[u8],
        flags: &[u8],
        has_word: bool,
        out_words: &mut WordVec,
    ) -> Result<(), c_int> {
        if chars.is_empty() {
            if has_word {
                out_words.push_bytes(&[])?;
            }
            return Ok(());
        }

        let ifs_buf = self.env_lookup(b"IFS");
        let ifs = ifs_buf
            .as_ref()
            .map_or(b" \t\n".as_slice(), |b| b.as_slice());

        // Split on unquoted expanded (`flag == 0`) IFS characters.
        let mut cur_w = ByteBuf::new();
        let mut cur_f = ByteBuf::new();
        let mut in_token = false;

        let mut idx = 0usize;
        while idx < chars.len() {
            let ch = chars[idx];
            let fl = flags[idx];
            if fl == 0 && ifs.contains(&ch) {
                if in_token {
                    self.glob_and_push(cur_w.as_slice(), cur_f.as_slice(), out_words)?;
                    cur_w.clear();
                    cur_f.clear();
                    in_token = false;
                }
                if !matches!(ch, b' ' | b'\t' | b'\n') {
                    // Non-whitespace IFS delimiter can terminate an empty field if followed by another.
                }
                idx += 1;
            } else {
                cur_w.push(ch)?;
                cur_f.push(fl)?;
                in_token = true;
                idx += 1;
            }
        }
        if in_token || (cur_w.len == 0 && flags.iter().any(|&f| (f & Q_QUOTED) != 0)) {
            self.glob_and_push(cur_w.as_slice(), cur_f.as_slice(), out_words)?;
        }
        Ok(())
    }

    fn glob_and_push(
        &self,
        word: &[u8],
        flags: &[u8],
        out_words: &mut WordVec,
    ) -> Result<(), c_int> {
        let has_meta = word
            .iter()
            .zip(flags.iter())
            .any(|(&b, &f)| (f & Q_QUOTED) == 0 && matches!(b, b'*' | b'?' | b'['));
        if !has_meta {
            return out_words.push_bytes(word);
        }
        let pat = build_glob_pattern(word, flags)?;
        let mut gl = glob_t::default();
        // SAFETY: `pat.ptr` is NUL-terminated and `gl` is writable.
        let rc = unsafe { glob(pat.ptr.cast(), GLOB_NOCHECK, None, &mut gl) };
        if rc != 0 {
            // SAFETY: `gl` was initialized by `glob`.
            unsafe { globfree(&mut gl) };
            return out_words.push_bytes(word);
        }
        for i in 0..gl.gl_pathc {
            // SAFETY: `i < gl.gl_pathc`.
            let p = unsafe { *gl.gl_pathv.add(i) };
            if !p.is_null() {
                // SAFETY: `p` is NUL-terminated.
                let s = unsafe { CStr::from_ptr(p) }.to_bytes();
                if let Err(e) = out_words.push_bytes(s) {
                    // SAFETY: `gl` cleanup on failure.
                    unsafe { globfree(&mut gl) };
                    return Err(e);
                }
            }
        }
        // SAFETY: `gl` cleanup.
        unsafe { globfree(&mut gl) };
        Ok(())
    }
}

fn build_glob_pattern(chars: &[u8], flags: &[u8]) -> Result<ByteBuf, c_int> {
    let mut pat = ByteBuf::new();
    for (&b, &f) in chars.iter().zip(flags.iter()) {
        if (f & Q_QUOTED) != 0 && matches!(b, b'*' | b'?' | b'[' | b']' | b'\\') {
            pat.push(b'\\')?;
        }
        pat.push(b)?;
    }
    if pat.len == 0 {
        let _ = pat.reserve(0);
    }
    Ok(pat)
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn parse_signed_i64(s: &[u8]) -> Result<i64, c_int> {
    let (neg, digits) = if let Some(rest) = s.strip_prefix(b"-") {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix(b"+") {
        (false, rest)
    } else {
        (false, s)
    };
    if digits.is_empty() {
        return Err(WRDE_SYNTAX);
    }
    let mut acc = 0i64;
    for &b in digits {
        if !b.is_ascii_digit() {
            return Err(WRDE_SYNTAX);
        }
        acc = acc.wrapping_mul(10).wrapping_add(i64::from(b - b'0'));
    }
    Ok(if neg { acc.wrapping_neg() } else { acc })
}

fn report_showerr(flags: c_int, code: c_int) {
    if (flags & WRDE_SHOWERR) != 0 && code != 0 {
        let msg = b"wordexp: expansion error\n";
        // SAFETY: `msg` is static byte slice.
        let _ = unsafe { write(2, msg.as_ptr().cast::<c_void>(), msg.len()) };
    }
}

/// Performs POSIX shell-like word expansion on `words` (`wordexp(3)`).
///
/// Command substitution (`$()` / backticks) runs `/bin/sh -c` unless `WRDE_NOCMD`
/// is set. Under secure execution, `WRDE_NOCMD` is forced so untrusted input cannot
/// spawn a shell from a privileged process.
///
/// # Safety
///
/// `words` must point to a valid NUL-terminated string; `p` must point to a valid `wordexp_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wordexp(words: *const c_char, p: *mut wordexp_t, flags: c_int) -> c_int {
    if words.is_null() || p.is_null() {
        report_showerr(flags, WRDE_SYNTAX);
        return WRDE_SYNTAX;
    }
    let flags = if crate::secure::is_secure_execution() {
        flags | WRDE_NOCMD
    } else {
        flags
    };
    if flags & WRDE_REUSE != 0 {
        // SAFETY: `p` is valid per caller contract.
        unsafe { wordfree(p) };
    }
    // SAFETY: `words` is NUL-terminated.
    let raw = unsafe { CStr::from_ptr(words) }.to_bytes();
    let preprocessed = match preprocess_line_continuations(raw) {
        Ok(b) => b,
        Err(e) => {
            report_showerr(flags, e);
            return e;
        }
    };
    let expander = Expander::new(flags);
    if let Err(e) = expander.validate_only(preprocessed.as_slice()) {
        report_showerr(flags, e);
        return e;
    }

    // SAFETY: `p` is valid and readable.
    let p_ref = unsafe { &mut *p };
    let offs = if flags & WRDE_DOOFFS != 0 {
        p_ref.we_offs
    } else {
        0
    };
    let append = (flags & WRDE_APPEND) != 0 && !p_ref.we_wordv.is_null();
    let initial_len = if append { p_ref.we_wordc } else { 0 };
    let mut vec = if append {
        match WordVec::from_existing(p_ref, offs) {
            Ok(v) => v,
            Err(e) => {
                report_showerr(flags, e);
                return e;
            }
        }
    } else {
        match WordVec::new(offs) {
            Ok(v) => v,
            Err(e) => {
                report_showerr(flags, e);
                return e;
            }
        }
    };

    if let Err(e) = expander.expand_all(preprocessed.as_slice(), &mut vec) {
        if append {
            vec.abort_appended_only(initial_len);
        }
        report_showerr(flags, e);
        return e;
    }

    if append && !p_ref.we_wordv.is_null() {
        // Free only old pointer array (strings are now owned by `vec`).
        // SAFETY: old `p_ref.we_wordv` was allocated by `WordVec`.
        unsafe { free(p_ref.we_wordv.cast()) };
    }
    let (ptr, len) = vec.into_raw();
    p_ref.we_wordv = ptr;
    p_ref.we_wordc = len;
    if flags & WRDE_DOOFFS == 0 {
        p_ref.we_offs = 0;
    }
    0
}

/// Frees memory allocated by `wordexp` (`wordfree(3)`).
///
/// # Safety
///
/// `p` must be null or point to a `wordexp_t` populated by `wordexp`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wordfree(p: *mut wordexp_t) {
    if p.is_null() {
        return;
    }
    // SAFETY: `p` is valid per caller contract.
    let p_ref = unsafe { &mut *p };
    if !p_ref.we_wordv.is_null() {
        let mut i = p_ref.we_offs;
        loop {
            // SAFETY: `we_wordv` is NULL-terminated after `we_offs + we_wordc`.
            let ptr = unsafe { *p_ref.we_wordv.add(i) };
            if ptr.is_null() && i >= p_ref.we_offs + p_ref.we_wordc {
                break;
            }
            if !ptr.is_null() {
                // SAFETY: string was allocated with `malloc`.
                unsafe { free(ptr.cast()) };
            }
            i += 1;
        }
        // SAFETY: `we_wordv` was allocated with `malloc`/`realloc`.
        unsafe { free(p_ref.we_wordv.cast()) };
    }
    p_ref.we_wordc = 0;
    p_ref.we_wordv = null_mut();
}
