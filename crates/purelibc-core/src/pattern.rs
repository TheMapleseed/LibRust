//! Pure-Rust `#![forbid(unsafe_code)]` pattern matching (`<fnmatch.h>`, `<glob.h>`, `<regex.h>`).

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_uchar, c_ulong, c_void};

use crate::types::size_t;

// ---------------------------------------------------------------------------
// <fnmatch.h> constants & engine
// ---------------------------------------------------------------------------

/// Slash cannot be matched by `*` or `?` (`FNM_PATHNAME`).
pub const FNM_PATHNAME: c_int = 1 << 0;
/// Backslash does not escape special characters (`FNM_NOESCAPE`).
pub const FNM_NOESCAPE: c_int = 1 << 1;
/// Leading `.` must be matched explicitly (`FNM_PERIOD`).
pub const FNM_PERIOD: c_int = 1 << 2;
/// Case-insensitive ASCII matching (`FNM_CASEFOLD`).
pub const FNM_CASEFOLD: c_int = 1 << 4;
/// Match failure return code (`FNM_NOMATCH`).
pub const FNM_NOMATCH: c_int = 1;

// ---------------------------------------------------------------------------
// <glob.h> constants & layout
// ---------------------------------------------------------------------------

/// Return on read error (`GLOB_ERR`).
pub const GLOB_ERR: c_int = 1 << 0;
/// Append `'/'` to matched directories (`GLOB_MARK`).
pub const GLOB_MARK: c_int = 1 << 1;
/// Do not sort matched paths (`GLOB_NOSORT`).
pub const GLOB_NOSORT: c_int = 1 << 2;
/// Reserve `gl_offs` leading NULL slots (`GLOB_DOOFFS`).
pub const GLOB_DOOFFS: c_int = 1 << 3;
/// Return literal pattern if no matches found (`GLOB_NOCHECK`).
pub const GLOB_NOCHECK: c_int = 1 << 4;
/// Append new matches to `pglob` (`GLOB_APPEND`).
pub const GLOB_APPEND: c_int = 1 << 5;
/// Disable backslash escaping (`GLOB_NOESCAPE`).
pub const GLOB_NOESCAPE: c_int = 1 << 6;
/// Match leading `'.'` with wildcards (`GLOB_PERIOD`).
pub const GLOB_PERIOD: c_int = 1 << 7;
/// Expand `~` prefix from `HOME` (`GLOB_TILDE`).
pub const GLOB_TILDE: c_int = 1 << 12;
/// Match directories only (`GLOB_ONLYDIR`).
pub const GLOB_ONLYDIR: c_int = 1 << 13;

/// Out of memory (`GLOB_NOSPACE`).
pub const GLOB_NOSPACE: c_int = 1;
/// Directory read aborted (`GLOB_ABORTED`).
pub const GLOB_ABORTED: c_int = 2;
/// No pathnames matched (`GLOB_NOMATCH`).
pub const GLOB_NOMATCH: c_int = 3;
/// Function not supported (`GLOB_NOSYS`).
pub const GLOB_NOSYS: c_int = 4;

/// Pathname expansion results (`glob_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct glob_t {
    /// Count of matched paths (excluding `gl_offs`).
    pub gl_pathc: size_t,
    /// NULL-terminated array of matched path pointers.
    pub gl_pathv: *mut *mut c_char,
    /// Number of initial NULL slots in `gl_pathv`.
    pub gl_offs: size_t,
    /// Glob flags.
    pub gl_flags: c_int,
    /// Optional custom `closedir`.
    pub gl_closedir: *mut c_void,
    /// Optional custom `readdir`.
    pub gl_readdir: *mut c_void,
    /// Optional custom `opendir`.
    pub gl_opendir: *mut c_void,
    /// Optional custom `lstat`.
    pub gl_lstat: *mut c_void,
    /// Optional custom `stat`.
    pub gl_stat: *mut c_void,
}

impl Default for glob_t {
    fn default() -> Self {
        Self {
            gl_pathc: 0,
            gl_pathv: core::ptr::null_mut(),
            gl_offs: 0,
            gl_flags: 0,
            gl_closedir: core::ptr::null_mut(),
            gl_readdir: core::ptr::null_mut(),
            gl_opendir: core::ptr::null_mut(),
            gl_lstat: core::ptr::null_mut(),
            gl_stat: core::ptr::null_mut(),
        }
    }
}

// ---------------------------------------------------------------------------
// <regex.h> constants & ABI types
// ---------------------------------------------------------------------------

/// Offset type for subexpression matches (`regoff_t`).
pub type regoff_t = c_int;

/// Subexpression match byte offsets (`regmatch_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct regmatch_t {
    /// Start byte offset (or `-1` if unmatched).
    pub rm_so: regoff_t,
    /// End byte offset (or `-1` if unmatched).
    pub rm_eo: regoff_t,
}

/// Compiled POSIX regular expression (`regex_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct regex_t {
    /// Internal compiled bytecode allocation pointer.
    pub __buffer: *mut c_void,
    /// Allocated byte capacity.
    pub __allocated: size_t,
    /// Used byte count.
    pub __used: size_t,
    /// Syntax / compile flags.
    pub __syntax: c_ulong,
    /// Unused fastmap pointer.
    pub __fastmap: *mut c_char,
    /// Unused translation table pointer.
    pub __translate: *mut c_uchar,
    /// Number of parenthesized subexpressions.
    pub re_nsub: size_t,
    /// Internal execution flags / padding.
    pub __flags: u64,
}

impl Default for regex_t {
    fn default() -> Self {
        Self {
            __buffer: core::ptr::null_mut(),
            __allocated: 0,
            __used: 0,
            __syntax: 0,
            __fastmap: core::ptr::null_mut(),
            __translate: core::ptr::null_mut(),
            re_nsub: 0,
            __flags: 0,
        }
    }
}

/// Use POSIX Extended Regular Expressions (`REG_EXTENDED`).
pub const REG_EXTENDED: c_int = 1;
/// Case-insensitive matching (`REG_ICASE`).
pub const REG_ICASE: c_int = 2;
/// Match newlines specially (`REG_NEWLINE`).
pub const REG_NEWLINE: c_int = 4;
/// Report only match/nomatch (`REG_NOSUB`).
pub const REG_NOSUB: c_int = 8;

/// Beginning of buffer does not match `^` (`REG_NOTBOL`).
pub const REG_NOTBOL: c_int = 1;
/// End of buffer does not match `$` (`REG_NOTEOL`).
pub const REG_NOTEOL: c_int = 2;

/// Success (`REG_NOERROR`).
pub const REG_NOERROR: c_int = 0;
/// Failed to match (`REG_NOMATCH`).
pub const REG_NOMATCH: c_int = 1;
/// Invalid regular expression (`REG_BADPAT`).
pub const REG_BADPAT: c_int = 2;
/// Invalid collating element (`REG_ECOLLATE`).
pub const REG_ECOLLATE: c_int = 3;
/// Invalid character class name (`REG_ECTYPE`).
pub const REG_ECTYPE: c_int = 4;
/// Trailing backslash (`REG_EESCAPE`).
pub const REG_EESCAPE: c_int = 5;
/// Invalid backreference (`REG_ESUBREG`).
pub const REG_ESUBREG: c_int = 6;
/// Unmatched `[` (`REG_EBRACK`).
pub const REG_EBRACK: c_int = 7;
/// Unmatched `(` (`REG_EPAREN`).
pub const REG_EPAREN: c_int = 8;
/// Unmatched `{` (`REG_EBRACE`).
pub const REG_EBRACE: c_int = 9;
/// Invalid `{m,n}` contents (`REG_BADBR`).
pub const REG_BADBR: c_int = 10;
/// Invalid range endpoint (`REG_ERANGE`).
pub const REG_ERANGE: c_int = 11;
/// Out of memory (`REG_ESPACE`).
pub const REG_ESPACE: c_int = 12;
/// Invalid repetition target (`REG_BADRPT`).
pub const REG_BADRPT: c_int = 13;

/// Maps a `REG_*` status code to a static human-readable message.
#[must_use]
pub const fn regerror_bytes(errcode: c_int) -> &'static [u8] {
    match errcode {
        REG_NOERROR => b"Success\0",
        REG_NOMATCH => b"No match\0",
        REG_BADPAT => b"Invalid regular expression\0",
        REG_ECOLLATE => b"Invalid collation character\0",
        REG_ECTYPE => b"Invalid character class name\0",
        REG_EESCAPE => b"Trailing backslash\0",
        REG_ESUBREG => b"Invalid back reference\0",
        REG_EBRACK => b"Unmatched [ or [^\0",
        REG_EPAREN => b"Unmatched ( or \\(\0",
        REG_EBRACE => b"Unmatched \\{\0",
        REG_BADBR => b"Invalid content of \\{\\}\0",
        REG_ERANGE => b"Invalid range end\0",
        REG_ESPACE => b"Memory exhausted\0",
        REG_BADRPT => b"Invalid preceding regular expression\0",
        _ => b"Unknown regex error\0",
    }
}

// ---------------------------------------------------------------------------
// Shared POSIX bracket / character class matching
// ---------------------------------------------------------------------------

#[inline]
fn utf8_char_len(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let b0 = bytes[0];
    if b0 < 0x80 {
        return Some(1);
    }
    let exp = if (0xc2..=0xdf).contains(&b0) {
        2
    } else if (0xe0..=0xef).contains(&b0) {
        3
    } else if (0xf0..=0xf4).contains(&b0) {
        4
    } else {
        return None;
    };
    if bytes.len() < exp {
        return None;
    }
    core::str::from_utf8(&bytes[..exp]).ok().map(|_| exp)
}

#[inline]
fn fold_byte(b: u8, icase: bool) -> u8 {
    if icase { b.to_ascii_lowercase() } else { b }
}

fn match_posix_class(name: &[u8], b: u8, icase: bool) -> Option<bool> {
    if icase && (name == b"lower" || name == b"upper") {
        return Some(b.is_ascii_alphabetic());
    }
    let ch = b;
    let res = match name {
        b"alnum" => ch.is_ascii_alphanumeric(),
        b"alpha" => ch.is_ascii_alphabetic(),
        b"blank" => ch == b' ' || ch == b'\t',
        b"cntrl" => ch.is_ascii_control(),
        b"digit" => ch.is_ascii_digit(),
        b"graph" => ch.is_ascii_graphic(),
        b"lower" => ch.is_ascii_lowercase(),
        b"print" => ch == b' ' || ch.is_ascii_graphic(),
        b"punct" => ch.is_ascii_punctuation(),
        b"space" => ch.is_ascii_whitespace(),
        b"upper" => ch.is_ascii_uppercase(),
        b"xdigit" => ch.is_ascii_hexdigit(),
        _ => return None,
    };
    Some(res)
}

/// Evaluates bracket expression starting *after* opening `'['` (`slice`), returning
/// `Ok((matched, end_index_after_closing_bracket))` or `Err(REG_*)` if unclosed/malformed.
fn eval_bracket(
    slice: &[u8],
    ch: u8,
    noescape: bool,
    icase: bool,
    regex_mode: bool,
) -> Result<(bool, usize), c_int> {
    let _ = (noescape, regex_mode);
    if slice.is_empty() {
        return Err(REG_EBRACK);
    }
    let mut i = 0usize;
    let negate = if slice[0] == b'^' || (!regex_mode && slice[0] == b'!') {
        i += 1;
        true
    } else {
        false
    };
    let mut matched = false;
    let mut first = true;
    let fch = fold_byte(ch, icase);

    while i < slice.len() {
        if slice[i] == b']' && !first {
            return Ok((if negate { !matched } else { matched }, i + 1));
        }
        first = false;

        // Check `[:class:]`
        if i + 2 < slice.len() && slice[i] == b'[' && slice[i + 1] == b':' {
            if let Some(rel_end) = slice[i + 2..].windows(2).position(|w| w == b":]") {
                let cname = &slice[i + 2..i + 2 + rel_end];
                match match_posix_class(cname, ch, icase) {
                    Some(hit) => matched |= hit,
                    None => return Err(REG_ECTYPE),
                }
                i = i + 2 + rel_end + 2;
                continue;
            }
            return Err(REG_EBRACK);
        }

        let start_b = {
            let b = slice[i];
            i += 1;
            b
        };

        // Check range `start_b - end_b`
        if i + 1 < slice.len() && slice[i] == b'-' && slice[i + 1] != b']' {
            i += 1; // skip '-'
            let end_b = {
                let b = slice[i];
                i += 1;
                b
            };
            if start_b > end_b {
                return Err(REG_ERANGE);
            }
            let a = fold_byte(start_b, icase);
            let b = fold_byte(end_b, icase);
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            if fch >= lo && fch <= hi {
                matched = true;
            }
            if ch >= start_b && ch <= end_b && !icase {
                matched = true;
            }
        } else if fch == fold_byte(start_b, icase) {
            matched = true;
        }
    }
    Err(REG_EBRACK)
}

// ---------------------------------------------------------------------------
// Iterative O(P * T) `fnmatch`
// ---------------------------------------------------------------------------

#[inline]
fn is_leading_period(text: &[u8], ti: usize, flags: c_int) -> bool {
    if (flags & FNM_PERIOD) == 0 || ti >= text.len() || text[ti] != b'.' {
        return false;
    }
    ti == 0 || ((flags & FNM_PATHNAME) != 0 && text[ti - 1] == b'/')
}

/// Safe `fnmatch(3)` matcher over byte slices.
#[must_use]
pub fn fnmatch_slice(pattern: &[u8], text: &[u8], flags: c_int) -> bool {
    let pathname = (flags & FNM_PATHNAME) != 0;
    let noescape = (flags & FNM_NOESCAPE) != 0;
    let icase = (flags & FNM_CASEFOLD) != 0;

    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    loop {
        if pi < pattern.len() {
            match pattern[pi] {
                b'*' => {
                    while pi < pattern.len() && pattern[pi] == b'*' {
                        pi += 1;
                    }
                    star_pi = Some(pi);
                    star_ti = ti;
                    if is_leading_period(text, ti, flags) {
                        return false;
                    }
                    continue;
                }
                b'?' => {
                    if ti < text.len()
                        && !(pathname && text[ti] == b'/')
                        && !is_leading_period(text, ti, flags)
                    {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                b'[' => {
                    if ti < text.len()
                        && !(pathname && text[ti] == b'/')
                        && !is_leading_period(text, ti, flags)
                        && let Ok((ok, adv)) =
                            eval_bracket(&pattern[pi + 1..], text[ti], noescape, icase, false)
                    {
                        if ok {
                            pi += 1 + adv;
                            ti += 1;
                            continue;
                        }
                    } else if ti < text.len()
                        && !(pathname && text[ti] == b'/')
                        && !is_leading_period(text, ti, flags)
                        && eval_bracket(&pattern[pi + 1..], 0, noescape, icase, false).is_err()
                        && text[ti] == b'['
                    {
                        // Malformed `[` falls back to literal `'['` per glibc/POSIX.
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                b'\\' if !noescape => {
                    if pi + 1 < pattern.len() {
                        if ti < text.len()
                            && fold_byte(pattern[pi + 1], icase) == fold_byte(text[ti], icase)
                        {
                            pi += 2;
                            ti += 1;
                            continue;
                        }
                    } else if ti < text.len() && text[ti] == b'\\' {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                lit => {
                    if ti < text.len() && fold_byte(lit, icase) == fold_byte(text[ti], icase) {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
            }
        } else if ti == text.len() {
            return true;
        }

        // Backtrack to last `*` if available and valid.
        if let Some(sp) = star_pi
            && star_ti < text.len()
        {
            if pathname && text[star_ti] == b'/' {
                return false;
            }
            star_ti += 1;
            ti = star_ti;
            pi = sp;
            continue;
        }
        return false;
    }
}

// ---------------------------------------------------------------------------
// Bounded POSIX BRE / ERE PikeVM Regex Engine
// ---------------------------------------------------------------------------

/// Maximum compiled instructions per regex.
pub const MAX_REGEX_INSTS: usize = 2048;
/// Maximum bracket classes stored per compiled regex.
pub const MAX_REGEX_CLASSES: usize = 128;
/// Maximum capture groups tracked (group 0 = whole match, groups 1..15 = submatches).
pub const MAX_REGEX_CAPS: usize = 16;

/// Compiled POSIX bracket range stored by offset in pattern or flattened bitmap.
#[derive(Clone, Copy, Debug, Default)]
pub struct CharBitmap {
    /// 256-bit ASCII/byte lookup bitmap (`4 * 64 = 256`).
    pub bits: [u64; 4],
}

impl CharBitmap {
    #[inline]
    fn set(&mut self, b: u8) {
        self.bits[(b >> 6) as usize] |= 1u64 << (b & 63);
    }

    /// Returns `true` if byte `b` is present in this character class bitmap.
    #[inline]
    #[must_use]
    pub fn contains(&self, b: u8) -> bool {
        (self.bits[(b >> 6) as usize] & (1u64 << (b & 63))) != 0
    }
}

/// PikeVM bytecode instruction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RegInst {
    /// Match exact byte (case-folded at runtime if `REG_ICASE`).
    Byte(u8),
    /// Match any byte (except `'\n'` when `REG_NEWLINE`).
    Any,
    /// Match byte present in `classes[idx]`.
    Class(u16),
    /// Beginning of string / after `'\n'` when `REG_NEWLINE`.
    Bol,
    /// End of string / before `'\n'` when `REG_NEWLINE`.
    Eol,
    /// Save current offset into capture slot `slot`.
    Save(u8),
    /// Match previously captured group `1..=9` (`\1`..`\9`).
    Backref(u8),
    /// Unconditional jump to `pc`.
    Jump(u16),
    /// Non-deterministic split prioritizing `a` then `b`.
    Split(u16, u16),
    /// Accept state.
    #[default]
    Match,
}

/// Metadata for a compiled regex bytecode buffer.
#[derive(Clone, Copy, Debug)]
pub struct RegexMeta {
    /// Number of instructions populated.
    pub inst_len: usize,
    /// Number of bracket classes populated.
    pub class_len: usize,
    /// Number of capture groups `1..=re_nsub`.
    pub nsub: usize,
    /// Compilation flags.
    pub cflags: c_int,
    /// Whether the compiled regex contains BRE backreferences (`\1`..`\9`).
    pub has_backref: bool,
    /// Whether UTF-8 character-mode matching/validation was requested (`C.UTF-8`).
    pub utf8: bool,
}

#[derive(Clone, Copy)]
struct Frag {
    start: usize,
    end: usize, // index of patchable Jump(0) or Split, or usize::MAX if resolved via end_next
}

struct Parser<'a, 'b> {
    pat: &'a [u8],
    pos: usize,
    ere: bool,
    icase: bool,
    utf8: bool,
    has_backref: bool,
    closed_caps: u32,
    insts: &'b mut [RegInst],
    inst_len: usize,
    classes: &'b mut [CharBitmap],
    class_len: usize,
    nsub: usize,
}

impl<'a, 'b> Parser<'a, 'b> {
    fn emit(&mut self, inst: RegInst) -> Result<usize, c_int> {
        if self.inst_len >= self.insts.len() {
            return Err(REG_ESPACE);
        }
        let idx = self.inst_len;
        self.insts[idx] = inst;
        self.inst_len += 1;
        Ok(idx)
    }

    fn copy_insts(&mut self, from: usize, to: usize) -> Result<(usize, usize), c_int> {
        let count = to - from;
        if self.inst_len + count > self.insts.len() {
            return Err(REG_ESPACE);
        }
        let new_start = self.inst_len;
        let delta = new_start as isize - from as isize;
        for i in 0..count {
            let inst = match self.insts[from + i] {
                RegInst::Jump(t) => RegInst::Jump((t as isize + delta) as u16),
                RegInst::Split(a, b) => {
                    RegInst::Split((a as isize + delta) as u16, (b as isize + delta) as u16)
                }
                other => other,
            };
            self.insts[self.inst_len] = inst;
            self.inst_len += 1;
        }
        Ok((new_start, self.inst_len))
    }

    fn parse_uint_until(&mut self, stop_esc: bool) -> Result<usize, c_int> {
        let mut val: Option<usize> = None;
        while self.pos < self.pat.len() {
            let b = self.pat[self.pos];
            if b.is_ascii_digit() {
                let d = usize::from(b - b'0');
                let next = val.unwrap_or(0).saturating_mul(10).saturating_add(d);
                if next > 255 {
                    return Err(REG_BADBR);
                }
                val = Some(next);
                self.pos += 1;
            } else {
                break;
            }
        }
        let _ = stop_esc;
        val.ok_or(REG_BADBR)
    }

    fn compile_alt(&mut self, depth: usize, in_group: bool) -> Result<Frag, c_int> {
        if depth > 32 {
            return Err(REG_ESPACE);
        }
        let first = self.compile_concat(depth, in_group)?;
        let cur_start = first.start;
        let mut cur_end = first.end;

        while self.pos < self.pat.len() {
            let is_alt = if self.ere {
                if self.pat[self.pos] == b'|' {
                    self.pos += 1;
                    true
                } else {
                    false
                }
            } else if self.pos + 1 < self.pat.len()
                && self.pat[self.pos] == b'\\'
                && self.pat[self.pos + 1] == b'|'
            {
                self.pos += 2;
                true
            } else {
                false
            };
            if !is_alt {
                break;
            }

            let split_pc = self.emit(RegInst::Split(0, 0))?;
            let rhs = self.compile_concat(depth, in_group)?;
            // `cur_start..cur_end` ended at `split_pc`; move/patch:
            // Layout clean alternative: shift-free construction by jumping `cur_end` over `rhs`!
            // Actually simplest: reserve Split BEFORE branch, or re-route!
            // Since we emit linearly: insert Split? Let's shift `[cur_start..split_pc]` right by 1!
            if self.inst_len >= self.insts.len() {
                return Err(REG_ESPACE);
            }
            // Shift `[cur_start..self.inst_len - 1]`? Even cleaner:
            // Shift only if we emit `Jump(after)` after branch A, and `Split(cur_start, rhs_start)` at front!
            // Wait: `rhs` was emitted AFTER `split_pc`! Let's jump `split_pc` -> `rhs_end`, and place a new `Split(cur_start, split_pc + 1)`?
            // No: if `Split` is at `cur_start`, shifting `[cur_start..rhs_end]` by +1 is O(M) for small M <= 2048!
            let total_after = self.inst_len;
            // Wait: `split_pc` sits right between lhs (`cur_start..split_pc`) and rhs (`split_pc+1..total_after`).
            // Turn `split_pc` into `Jump(total_after)` (end of rhs)!
            // Shift `[cur_start..total_after]` right by 1 to make room at `cur_start` for `Split`!
            let mut k = total_after;
            while k > cur_start {
                let prev = self.insts[k - 1];
                let shifted = match prev {
                    RegInst::Jump(t) => RegInst::Jump(t + 1),
                    RegInst::Split(a, b) => RegInst::Split(a + 1, b + 1),
                    other => other,
                };
                self.insts[k] = shifted;
                k -= 1;
            }
            self.inst_len += 1;
            let shifted_jump_idx = split_pc + 1;
            let shifted_rhs_start = shifted_jump_idx + 1;
            let after_all = self.inst_len;
            self.insts[cur_start] =
                RegInst::Split((cur_start + 1) as u16, shifted_rhs_start as u16);
            self.insts[shifted_jump_idx] = RegInst::Jump(after_all as u16);
            cur_end = after_all;
            let _ = rhs;
        }
        Ok(Frag {
            start: cur_start,
            end: cur_end,
        })
    }

    fn is_branch_terminator(&self, in_group: bool) -> bool {
        if self.pos >= self.pat.len() {
            return true;
        }
        if self.ere {
            if self.pat[self.pos] == b'|' {
                return true;
            }
            if in_group && self.pat[self.pos] == b')' {
                return true;
            }
        } else if self.pos + 1 < self.pat.len() && self.pat[self.pos] == b'\\' {
            let next = self.pat[self.pos + 1];
            if next == b'|' || (in_group && next == b')') {
                return true;
            }
        }
        false
    }

    fn compile_concat(&mut self, depth: usize, in_group: bool) -> Result<Frag, c_int> {
        let start = self.inst_len;
        while !self.is_branch_terminator(in_group) {
            self.compile_quantified(depth)?;
        }
        Ok(Frag {
            start,
            end: self.inst_len,
        })
    }

    fn compile_quantified(&mut self, depth: usize) -> Result<(), c_int> {
        let atom_start = self.inst_len;
        let is_anchor = self.compile_atom(depth)?;
        let atom_end = self.inst_len;

        loop {
            if self.pos >= self.pat.len() {
                break;
            }
            let b = self.pat[self.pos];
            if b == b'*' {
                if is_anchor && !self.ere {
                    return Err(REG_BADRPT);
                }
                self.pos += 1;
                self.wrap_star(atom_start, atom_end)?;
            } else if self.ere && b == b'+' {
                if is_anchor {
                    return Err(REG_BADRPT);
                }
                self.pos += 1;
                self.wrap_plus(atom_start, atom_end)?;
            } else if self.ere && b == b'?' {
                if is_anchor {
                    return Err(REG_BADRPT);
                }
                self.pos += 1;
                self.wrap_opt(atom_start, atom_end)?;
            } else if self.ere && b == b'{' {
                if is_anchor {
                    return Err(REG_BADRPT);
                }
                self.pos += 1;
                self.wrap_bound(atom_start, atom_end, false)?;
            } else if !self.ere && b == b'\\' && self.pos + 1 < self.pat.len() {
                match self.pat[self.pos + 1] {
                    b'{' => {
                        if is_anchor {
                            return Err(REG_BADRPT);
                        }
                        self.pos += 2;
                        self.wrap_bound(atom_start, atom_end, true)?;
                    }
                    b'+' => {
                        if is_anchor {
                            return Err(REG_BADRPT);
                        }
                        self.pos += 2;
                        self.wrap_plus(atom_start, atom_end)?;
                    }
                    b'?' => {
                        if is_anchor {
                            return Err(REG_BADRPT);
                        }
                        self.pos += 2;
                        self.wrap_opt(atom_start, atom_end)?;
                    }
                    _ => break,
                }
            } else {
                break;
            }
            if !self.ere {
                break;
            }
        }
        Ok(())
    }

    fn shift_right_one(&mut self, from: usize) -> Result<(), c_int> {
        if self.inst_len >= self.insts.len() {
            return Err(REG_ESPACE);
        }
        let mut k = self.inst_len;
        while k > from {
            let prev = self.insts[k - 1];
            self.insts[k] = match prev {
                RegInst::Jump(t) => RegInst::Jump(t + 1),
                RegInst::Split(a, b) => RegInst::Split(a + 1, b + 1),
                other => other,
            };
            k -= 1;
        }
        self.inst_len += 1;
        Ok(())
    }

    fn wrap_star(&mut self, atom_start: usize, _atom_end: usize) -> Result<(), c_int> {
        self.shift_right_one(atom_start)?;
        let jump_idx = self.emit(RegInst::Jump(atom_start as u16))?;
        self.insts[atom_start] = RegInst::Split((atom_start + 1) as u16, (jump_idx + 1) as u16);
        Ok(())
    }

    fn wrap_plus(&mut self, atom_start: usize, _atom_end: usize) -> Result<(), c_int> {
        let split_pc = self.inst_len;
        self.emit(RegInst::Split(atom_start as u16, (split_pc + 1) as u16))?;
        Ok(())
    }

    fn wrap_opt(&mut self, atom_start: usize, _atom_end: usize) -> Result<(), c_int> {
        self.shift_right_one(atom_start)?;
        self.insts[atom_start] = RegInst::Split((atom_start + 1) as u16, self.inst_len as u16);
        Ok(())
    }

    fn wrap_bound(
        &mut self,
        atom_start: usize,
        atom_end: usize,
        escaped: bool,
    ) -> Result<(), c_int> {
        let min = self.parse_uint_until(escaped)?;
        let mut max = Some(min);
        if self.pos < self.pat.len() && self.pat[self.pos] == b',' {
            self.pos += 1;
            let at_close = if escaped {
                self.pos + 1 < self.pat.len()
                    && self.pat[self.pos] == b'\\'
                    && self.pat[self.pos + 1] == b'}'
            } else {
                self.pos < self.pat.len() && self.pat[self.pos] == b'}'
            };
            max = if at_close {
                None
            } else {
                Some(self.parse_uint_until(escaped)?)
            };
        }
        if escaped {
            if self.pos + 1 >= self.pat.len()
                || self.pat[self.pos] != b'\\'
                || self.pat[self.pos + 1] != b'}'
            {
                return Err(REG_EBRACE);
            }
            self.pos += 2;
        } else {
            if self.pos >= self.pat.len() || self.pat[self.pos] != b'}' {
                return Err(REG_EBRACE);
            }
            self.pos += 1;
        }
        if let Some(mx) = max
            && mx < min
        {
            return Err(REG_BADBR);
        }
        // Snapshot single atom length, rewind `inst_len` if `min == 0`!
        let atom_len = atom_end - atom_start;
        if min == 0 {
            if max == Some(0) {
                self.inst_len = atom_start;
                return Ok(());
            }
            if max.is_none() {
                return self.wrap_star(atom_start, atom_end);
            }
            // Optional `(1..=mx)` copies
            let mx = max.unwrap_or(0);
            for idx in 0..mx {
                if idx == 0 {
                    self.wrap_opt(atom_start, atom_end)?;
                } else {
                    let (ns, ne) = self.copy_insts(atom_start + 1, atom_start + 1 + atom_len)?;
                    self.wrap_opt(ns, ne)?;
                }
            }
            return Ok(());
        }

        // Emit `min - 1` required extra copies after the existing atom
        for _ in 1..min {
            let _ = self.copy_insts(atom_start, atom_end)?;
        }
        let last_start = atom_start + (min - 1) * atom_len;
        let last_end = last_start + atom_len;
        match max {
            None => {
                // Infinite tail `*`
                let (ns, ne) = self.copy_insts(atom_start, atom_end)?;
                self.wrap_star(ns, ne)?;
            }
            Some(mx) => {
                for _ in min..mx {
                    let (ns, ne) = self.copy_insts(last_start, last_end)?;
                    self.wrap_opt(ns, ne)?;
                }
            }
        }
        Ok(())
    }

    fn compile_atom(&mut self, depth: usize) -> Result<bool, c_int> {
        let b = self.pat[self.pos];
        match b {
            b'^' if self.ere || self.pos == 0 || self.is_after_bre_open() => {
                self.pos += 1;
                self.emit(RegInst::Bol)?;
                Ok(true)
            }
            b'$' if self.ere || self.pos + 1 == self.pat.len() || self.is_before_bre_close() => {
                self.pos += 1;
                self.emit(RegInst::Eol)?;
                Ok(true)
            }
            b'.' => {
                self.pos += 1;
                self.emit(RegInst::Any)?;
                Ok(false)
            }
            b'*' | b'+' | b'?' if self.ere => Err(REG_BADRPT),
            b'*' if !self.ere && (self.pos == 0 || self.is_after_bre_open()) => {
                self.pos += 1;
                self.emit(RegInst::Byte(b'*'))?;
                Ok(false)
            }
            b'(' if self.ere => {
                self.pos += 1;
                self.compile_group(depth, true)?;
                Ok(false)
            }
            b')' if self.ere => Err(REG_EPAREN),
            b'[' => {
                self.pos += 1;
                let mut bm = CharBitmap::default();
                let mut idx_found: Option<usize> = None;
                for ch in 0..=255u8 {
                    match eval_bracket(&self.pat[self.pos..], ch, true, self.icase, true) {
                        Ok((hit, adv)) => {
                            if hit {
                                bm.set(ch);
                            }
                            idx_found = Some(adv);
                        }
                        Err(e) => return Err(e),
                    }
                }
                let adv = idx_found.ok_or(REG_EBRACK)?;
                self.pos += adv;
                if self.class_len >= self.classes.len() {
                    return Err(REG_ESPACE);
                }
                let cidx = self.class_len;
                self.classes[cidx] = bm;
                self.class_len += 1;
                self.emit(RegInst::Class(cidx as u16))?;
                Ok(false)
            }
            b'\\' => {
                if self.pos + 1 >= self.pat.len() {
                    return Err(REG_EESCAPE);
                }
                let next = self.pat[self.pos + 1];
                if !self.ere && next == b'(' {
                    self.pos += 2;
                    self.compile_group(depth, false)?;
                    return Ok(false);
                }
                if !self.ere && next == b')' {
                    return Err(REG_EPAREN);
                }
                if !self.ere && next == b'|' {
                    return Err(REG_BADPAT);
                }
                if !self.ere && matches!(next, b'1'..=b'9') {
                    let g = usize::from(next - b'0');
                    if g > self.nsub || (self.closed_caps & (1u32 << g)) == 0 {
                        return Err(REG_ESUBREG);
                    }
                    self.pos += 2;
                    self.has_backref = true;
                    self.emit(RegInst::Backref(g as u8))?;
                    return Ok(false);
                }
                if self.utf8 && next >= 0x80 {
                    let Some(len) = utf8_char_len(&self.pat[self.pos + 1..]) else {
                        return Err(REG_BADPAT);
                    };
                    self.pos += 1;
                    for _ in 0..len {
                        let ch = self.pat[self.pos];
                        self.pos += 1;
                        self.emit(RegInst::Byte(ch))?;
                    }
                    return Ok(false);
                }
                self.pos += 2;
                self.emit(RegInst::Byte(next))?;
                Ok(false)
            }
            other => {
                if self.utf8 && other >= 0x80 {
                    let Some(len) = utf8_char_len(&self.pat[self.pos..]) else {
                        return Err(REG_BADPAT);
                    };
                    for _ in 0..len {
                        let ch = self.pat[self.pos];
                        self.pos += 1;
                        self.emit(RegInst::Byte(ch))?;
                    }
                    return Ok(false);
                }
                self.pos += 1;
                self.emit(RegInst::Byte(other))?;
                Ok(false)
            }
        }
    }

    fn is_after_bre_open(&self) -> bool {
        self.pos >= 2
            && self.pat[self.pos - 2] == b'\\'
            && (self.pat[self.pos - 1] == b'(' || self.pat[self.pos - 1] == b'|')
    }

    fn is_before_bre_close(&self) -> bool {
        self.pos + 2 < self.pat.len()
            && self.pat[self.pos + 1] == b'\\'
            && (self.pat[self.pos + 2] == b')' || self.pat[self.pos + 2] == b'|')
    }

    fn compile_group(&mut self, depth: usize, expect_ere: bool) -> Result<(), c_int> {
        self.nsub += 1;
        let cap_idx = self.nsub;
        if cap_idx < MAX_REGEX_CAPS {
            self.emit(RegInst::Save((cap_idx * 2) as u8))?;
        }
        let _ = self.compile_alt(depth + 1, true)?;
        if expect_ere {
            if self.pos >= self.pat.len() || self.pat[self.pos] != b')' {
                return Err(REG_EPAREN);
            }
            self.pos += 1;
        } else {
            if self.pos + 1 >= self.pat.len()
                || self.pat[self.pos] != b'\\'
                || self.pat[self.pos + 1] != b')'
            {
                return Err(REG_EPAREN);
            }
            self.pos += 2;
        }
        if cap_idx < 32 {
            self.closed_caps |= 1u32 << cap_idx;
        }
        if cap_idx < MAX_REGEX_CAPS {
            self.emit(RegInst::Save((cap_idx * 2 + 1) as u8))?;
        }
        Ok(())
    }
}

/// Compiles POSIX BRE or ERE `pattern` with explicit locale `utf8` flag.
pub fn compile_regex_locale(
    pattern: &[u8],
    cflags: c_int,
    utf8: bool,
    insts: &mut [RegInst],
    classes: &mut [CharBitmap],
) -> Result<RegexMeta, c_int> {
    let mut parser = Parser {
        pat: pattern,
        pos: 0,
        ere: (cflags & REG_EXTENDED) != 0,
        icase: (cflags & REG_ICASE) != 0,
        utf8,
        has_backref: false,
        closed_caps: 0,
        insts,
        inst_len: 0,
        classes,
        class_len: 0,
        nsub: 0,
    };
    parser.emit(RegInst::Save(0))?;
    let _ = parser.compile_alt(0, false)?;
    if parser.pos < parser.pat.len() {
        return Err(REG_BADPAT);
    }
    parser.emit(RegInst::Save(1))?;
    parser.emit(RegInst::Match)?;
    Ok(RegexMeta {
        inst_len: parser.inst_len,
        class_len: parser.class_len,
        nsub: parser.nsub,
        cflags,
        has_backref: parser.has_backref,
        utf8,
    })
}

/// Compiles POSIX BRE or ERE `pattern` into caller-supplied instruction and class slices.
pub fn compile_regex(
    pattern: &[u8],
    cflags: c_int,
    insts: &mut [RegInst],
    classes: &mut [CharBitmap],
) -> Result<RegexMeta, c_int> {
    compile_regex_locale(pattern, cflags, false, insts, classes)
}

/// Per-thread capture state used during PikeVM execution.
#[derive(Clone, Copy)]
pub struct PikeThread {
    pc: u16,
    caps: [regoff_t; MAX_REGEX_CAPS * 2],
}

impl Default for PikeThread {
    fn default() -> Self {
        Self {
            pc: 0,
            caps: [-1; MAX_REGEX_CAPS * 2],
        }
    }
}

/// Scratch workspace required by [`exec_regex`] (`2 * MAX_REGEX_INSTS` threads + generation tags).
pub struct RegexScratch {
    /// Current active NFA threads.
    pub curr: [PikeThread; MAX_REGEX_INSTS],
    /// Next-step NFA threads.
    pub next: [PikeThread; MAX_REGEX_INSTS],
    /// Generation stamp per PC to prevent duplicate epsilon paths.
    pub visited: [u32; MAX_REGEX_INSTS],
}

impl RegexScratch {
    /// Zeroed scratch allocation.
    pub fn reset(&mut self) {
        self.visited.fill(0);
    }
}

#[allow(clippy::too_many_arguments)]
fn add_thread(
    insts: &[RegInst],
    text: &[u8],
    pos: usize,
    eflags: c_int,
    newline: bool,
    list: &mut [PikeThread],
    list_len: &mut usize,
    visited: &mut [u32],
    gen_id: u32,
    mut thread: PikeThread,
) {
    let mut stack = [PikeThread::default(); 128];
    let mut sp = 1usize;
    stack[0] = thread;

    while sp > 0 {
        sp -= 1;
        thread = stack[sp];
        let pc = thread.pc as usize;
        if pc >= insts.len() || visited[pc] == gen_id {
            continue;
        }
        visited[pc] = gen_id;

        match insts[pc] {
            RegInst::Jump(target) => {
                if sp < stack.len() {
                    thread.pc = target;
                    stack[sp] = thread;
                    sp += 1;
                }
            }
            RegInst::Split(a, b) => {
                // Push `b` first so `a` pops first (greedy leftmost priority!).
                if sp + 2 <= stack.len() {
                    let mut tb = thread;
                    tb.pc = b;
                    stack[sp] = tb;
                    sp += 1;
                    let mut ta = thread;
                    ta.pc = a;
                    stack[sp] = ta;
                    sp += 1;
                }
            }
            RegInst::Save(slot) => {
                if (slot as usize) < thread.caps.len() {
                    thread.caps[slot as usize] = pos as regoff_t;
                }
                if sp < stack.len() {
                    thread.pc = (pc + 1) as u16;
                    stack[sp] = thread;
                    sp += 1;
                }
            }
            RegInst::Bol => {
                let at_bol = if pos == 0 {
                    (eflags & REG_NOTBOL) == 0
                } else {
                    newline && text[pos - 1] == b'\n'
                };
                if at_bol && sp < stack.len() {
                    thread.pc = (pc + 1) as u16;
                    stack[sp] = thread;
                    sp += 1;
                }
            }
            RegInst::Eol => {
                let at_eol = if pos == text.len() {
                    (eflags & REG_NOTEOL) == 0
                } else {
                    newline && text[pos] == b'\n'
                };
                if at_eol && sp < stack.len() {
                    thread.pc = (pc + 1) as u16;
                    stack[sp] = thread;
                    sp += 1;
                }
            }
            _ => {
                if *list_len < list.len() {
                    list[*list_len] = thread;
                    *list_len += 1;
                }
            }
        }
    }
}

fn store_pmatch(pmatch: &mut [regmatch_t], nosub: bool, caps: [regoff_t; MAX_REGEX_CAPS * 2]) {
    if nosub {
        return;
    }
    for (g, slot) in pmatch.iter_mut().enumerate() {
        if g < MAX_REGEX_CAPS {
            slot.rm_so = caps[g * 2];
            slot.rm_eo = caps[g * 2 + 1];
        } else {
            slot.rm_so = -1;
            slot.rm_eo = -1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn exec_regex_bt(
    prog: &[RegInst],
    classes: &[CharBitmap],
    meta: RegexMeta,
    text: &[u8],
    eflags: c_int,
    pmatch: &mut [regmatch_t],
    scratch: &mut RegexScratch,
) -> bool {
    let icase = (meta.cflags & REG_ICASE) != 0;
    let newline = (meta.cflags & REG_NEWLINE) != 0;
    let nosub = (meta.cflags & REG_NOSUB) != 0;
    let mut pos_stack = [0usize; MAX_REGEX_INSTS];
    let mut zero_pos_stack = [usize::MAX; MAX_REGEX_INSTS];
    let mut zero_depth_stack = [0u8; MAX_REGEX_INSTS];
    let mut step_budget = 2_000_000usize;

    let mut start = 0usize;
    while start <= text.len() {
        let mut sp = 1usize;
        scratch.curr[0] = PikeThread::default();
        pos_stack[0] = start;
        zero_pos_stack[0] = start;
        zero_depth_stack[0] = 0;

        while sp > 0 && step_budget > 0 {
            sp -= 1;
            let mut th = scratch.curr[sp];
            let mut pos = pos_stack[sp];
            let mut zero_pos = zero_pos_stack[sp];
            let mut zero_depth = zero_depth_stack[sp];

            loop {
                if step_budget == 0 {
                    break;
                }
                step_budget -= 1;
                let pc = th.pc as usize;
                if pc >= prog.len() {
                    break;
                }
                match prog[pc] {
                    RegInst::Match => {
                        store_pmatch(pmatch, nosub, th.caps);
                        return true;
                    }
                    RegInst::Jump(target) => {
                        th.pc = target;
                    }
                    RegInst::Split(a, b) => {
                        if zero_pos == pos && zero_depth >= 16 {
                            th.pc = b;
                            continue;
                        }
                        if sp < MAX_REGEX_INSTS {
                            let mut alt = th;
                            alt.pc = b;
                            scratch.curr[sp] = alt;
                            pos_stack[sp] = pos;
                            zero_pos_stack[sp] = zero_pos;
                            zero_depth_stack[sp] = zero_depth;
                            sp += 1;
                        }
                        if zero_pos == pos {
                            zero_depth = zero_depth.saturating_add(1);
                        } else {
                            zero_pos = pos;
                            zero_depth = 1;
                        }
                        th.pc = a;
                    }
                    RegInst::Save(slot) => {
                        if (slot as usize) < th.caps.len() {
                            th.caps[slot as usize] = pos as regoff_t;
                        }
                        th.pc = (pc + 1) as u16;
                    }
                    RegInst::Bol => {
                        let at_bol = if pos == 0 {
                            (eflags & REG_NOTBOL) == 0
                        } else {
                            newline && text[pos - 1] == b'\n'
                        };
                        if !at_bol {
                            break;
                        }
                        th.pc = (pc + 1) as u16;
                    }
                    RegInst::Eol => {
                        let at_eol = if pos == text.len() {
                            (eflags & REG_NOTEOL) == 0
                        } else {
                            newline && text[pos] == b'\n'
                        };
                        if !at_eol {
                            break;
                        }
                        th.pc = (pc + 1) as u16;
                    }
                    RegInst::Byte(expected) => {
                        if pos < text.len()
                            && fold_byte(text[pos], icase) == fold_byte(expected, icase)
                        {
                            pos += 1;
                            zero_depth = 0;
                            th.pc = (pc + 1) as u16;
                        } else {
                            break;
                        }
                    }
                    RegInst::Any => {
                        if pos >= text.len() || (newline && text[pos] == b'\n') {
                            break;
                        }
                        let step = if meta.utf8 {
                            let Some(clen) = utf8_char_len(&text[pos..]) else {
                                break;
                            };
                            clen
                        } else {
                            1
                        };
                        pos += step;
                        zero_depth = 0;
                        th.pc = (pc + 1) as u16;
                    }
                    RegInst::Class(cidx) => {
                        if pos >= text.len() || !classes[cidx as usize].contains(text[pos]) {
                            break;
                        }
                        let step = if meta.utf8 && text[pos] >= 0x80 {
                            let Some(clen) = utf8_char_len(&text[pos..]) else {
                                break;
                            };
                            clen
                        } else {
                            1
                        };
                        pos += step;
                        zero_depth = 0;
                        th.pc = (pc + 1) as u16;
                    }
                    RegInst::Backref(group) => {
                        let g = usize::from(group);
                        if g >= MAX_REGEX_CAPS {
                            break;
                        }
                        let so = th.caps[g * 2];
                        let eo = th.caps[g * 2 + 1];
                        if so < 0 || eo < so {
                            break;
                        }
                        let cap_slice = &text[so as usize..eo as usize];
                        if pos + cap_slice.len() > text.len() {
                            break;
                        }
                        let mut ok = true;
                        for (i, &cb) in cap_slice.iter().enumerate() {
                            if fold_byte(text[pos + i], icase) != fold_byte(cb, icase) {
                                ok = false;
                                break;
                            }
                        }
                        if !ok {
                            break;
                        }
                        pos += cap_slice.len();
                        if !cap_slice.is_empty() {
                            zero_depth = 0;
                        }
                        th.pc = (pc + 1) as u16;
                    }
                }
            }
        }

        if meta.utf8 && start < text.len() {
            let adv = utf8_char_len(&text[start..]).unwrap_or(1);
            start += adv;
        } else {
            start += 1;
        }
    }
    false
}

/// Executes compiled regex against `text` using linear-time PikeVM (or backtracking NFA when
/// backreferences or UTF-8 atom matching are active), returning `true` on match.
pub fn exec_regex(
    insts: &[RegInst],
    classes: &[CharBitmap],
    meta: RegexMeta,
    text: &[u8],
    eflags: c_int,
    pmatch: &mut [regmatch_t],
    scratch: &mut RegexScratch,
) -> bool {
    let prog = &insts[..meta.inst_len];
    if meta.has_backref || meta.utf8 {
        return exec_regex_bt(prog, classes, meta, text, eflags, pmatch, scratch);
    }
    let icase = (meta.cflags & REG_ICASE) != 0;
    let newline = (meta.cflags & REG_NEWLINE) != 0;
    let nosub = (meta.cflags & REG_NOSUB) != 0;

    scratch.reset();
    let mut gen_id = 1u32;
    let mut step_budget = 10_000_000usize;

    for start in 0..=text.len() {
        let mut curr_len = 0usize;
        let mut best_match: Option<[regoff_t; MAX_REGEX_CAPS * 2]> = None;

        gen_id = gen_id.wrapping_add(1);
        if gen_id == 0 {
            scratch.reset();
            gen_id = 1;
        }
        add_thread(
            prog,
            text,
            start,
            eflags,
            newline,
            &mut scratch.curr,
            &mut curr_len,
            &mut scratch.visited,
            gen_id,
            PikeThread::default(),
        );

        let mut pos = start;
        loop {
            if curr_len == 0 || step_budget == 0 {
                break;
            }
            let mut next_len = 0usize;
            let mut matched_here = false;
            gen_id = gen_id.wrapping_add(1);
            if gen_id == 0 {
                scratch.reset();
                gen_id = 1;
            }
            for ti in 0..curr_len {
                if step_budget == 0 {
                    break;
                }
                step_budget -= 1;
                let th = scratch.curr[ti];
                let pc = th.pc as usize;
                match prog[pc] {
                    RegInst::Match => {
                        if !matched_here {
                            best_match = Some(th.caps);
                            matched_here = true;
                        }
                    }
                    RegInst::Byte(expected) => {
                        if pos < text.len()
                            && fold_byte(text[pos], icase) == fold_byte(expected, icase)
                        {
                            let mut nt = th;
                            nt.pc = (pc + 1) as u16;
                            add_thread(
                                prog,
                                text,
                                pos + 1,
                                eflags,
                                newline,
                                &mut scratch.next,
                                &mut next_len,
                                &mut scratch.visited,
                                gen_id,
                                nt,
                            );
                        }
                    }
                    RegInst::Any => {
                        if pos < text.len() && !(newline && text[pos] == b'\n') {
                            let mut nt = th;
                            nt.pc = (pc + 1) as u16;
                            add_thread(
                                prog,
                                text,
                                pos + 1,
                                eflags,
                                newline,
                                &mut scratch.next,
                                &mut next_len,
                                &mut scratch.visited,
                                gen_id,
                                nt,
                            );
                        }
                    }
                    RegInst::Class(cidx)
                        if pos < text.len() && classes[cidx as usize].contains(text[pos]) =>
                    {
                        let mut nt = th;
                        nt.pc = (pc + 1) as u16;
                        add_thread(
                            prog,
                            text,
                            pos + 1,
                            eflags,
                            newline,
                            &mut scratch.next,
                            &mut next_len,
                            &mut scratch.visited,
                            gen_id,
                            nt,
                        );
                    }
                    _ => {}
                }
            }
            if pos == text.len() || next_len == 0 {
                break;
            }
            scratch.curr[..next_len].copy_from_slice(&scratch.next[..next_len]);
            curr_len = next_len;
            pos += 1;
        }

        if let Some(caps) = best_match {
            if !nosub {
                for (g, slot) in pmatch.iter_mut().enumerate() {
                    if g < MAX_REGEX_CAPS {
                        slot.rm_so = caps[g * 2];
                        slot.rm_eo = caps[g * 2 + 1];
                    } else {
                        slot.rm_so = -1;
                        slot.rm_eo = -1;
                    }
                }
            }
            return true;
        }
    }
    false
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<glob_t>() == 72);
    assert!(offset_of!(glob_t, gl_pathv) == 8);
    assert!(offset_of!(glob_t, gl_flags) == 24);
    assert!(offset_of!(glob_t, gl_closedir) == 32);
    assert!(size_of::<regmatch_t>() == 8);
    assert!(size_of::<regex_t>() == 64);
    assert!(offset_of!(regex_t, re_nsub) == 48);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnmatch_handles_wildcards_classes_and_pathname_flags() {
        assert!(fnmatch_slice(b"*.rs", b"foo.rs", 0));
        assert!(!fnmatch_slice(b"*.rs", b"dir/foo.rs", FNM_PATHNAME));
        assert!(fnmatch_slice(b"*/*.rs", b"dir/foo.rs", FNM_PATHNAME));
        assert!(!fnmatch_slice(b"*", b".hidden", FNM_PERIOD));
        assert!(fnmatch_slice(b".*", b".hidden", FNM_PERIOD));
        assert!(fnmatch_slice(
            b"[[:alpha:]][0-9].TXT",
            b"a7.txt",
            FNM_CASEFOLD
        ));
        assert!(!fnmatch_slice(b"[!a-z]", b"k", 0));
    }

    #[test]
    fn pikevm_regex_compiles_and_matches_captures() {
        let mut insts = [RegInst::default(); MAX_REGEX_INSTS];
        let mut classes = [CharBitmap::default(); MAX_REGEX_CLASSES];
        let meta = compile_regex(
            b"^([[:alpha:]]+)-([0-9]{2,4})$",
            REG_EXTENDED,
            &mut insts,
            &mut classes,
        )
        .expect("compile");
        assert_eq!(meta.nsub, 2);

        let mut scratch = RegexScratch {
            curr: [PikeThread::default(); MAX_REGEX_INSTS],
            next: [PikeThread::default(); MAX_REGEX_INSTS],
            visited: [0; MAX_REGEX_INSTS],
        };
        let mut pmatch = [regmatch_t::default(); 4];
        assert!(exec_regex(
            &insts,
            &classes,
            meta,
            b"item-2026",
            0,
            &mut pmatch,
            &mut scratch
        ));
        assert_eq!((pmatch[0].rm_so, pmatch[0].rm_eo), (0, 9));
        assert_eq!((pmatch[1].rm_so, pmatch[1].rm_eo), (0, 4));
        assert_eq!((pmatch[2].rm_so, pmatch[2].rm_eo), (5, 9));
        assert!(!exec_regex(
            &insts,
            &classes,
            meta,
            b"item-1",
            0,
            &mut pmatch,
            &mut scratch
        ));
    }
}
