//! Pure-Rust `#![forbid(unsafe_code)]` message-catalog logic of glibc's `intl/`
//! (gettext): the GNU `.mo` file reader (hash-table and binary-search lookup,
//! system-dependent strings), the catalog header (charset and plural forms),
//! plural selection, locale-name explosion with its fallback order, and
//! `locale.alias` lookup.
//!
//! Every offset read from a catalog is bounds-checked; a malformed file is
//! rejected as a whole or, for a single entry, treated as "not found".

use crate::locfile::normalize_codeset;
use crate::pleval::{eval_plural, is_valid_plural};

/// Magic number of a `.mo` file in its own byte order.
const MAGIC: u32 = 0x9504_12de;
/// The magic as read from a file of the opposite byte order.
const MAGIC_SWAPPED: u32 = 0xde12_0495;
/// `sysdepref` value ending the segment list of a system-dependent string.
const SEGMENTS_END: u32 = u32::MAX;
/// Size of the revision-0 header.
const HEADER_LEN: usize = 28;
/// Size of the header with the system-dependent string fields (minor revision >= 1).
const HEADER_SYSDEP_LEN: usize = 48;

/// Plural rule used when a catalog has none (or an unparsable one): singular only for 1.
const GERMANIC_PLURAL: &[u8] = b"n != 1";

/// A validated GNU message catalog over its raw bytes.
#[derive(Clone, Copy, Debug)]
pub struct MoCatalog<'a> {
    data: &'a [u8],
    big_endian: bool,
    nstrings: u32,
    orig_tab: usize,
    trans_tab: usize,
    /// Size of the hash table; `0` when the file has none (glibc ignores sizes <= 2).
    hash_size: u32,
    hash_tab: usize,
    n_segments: u32,
    segments_tab: usize,
    n_sysdep: u32,
    orig_sysdep_tab: usize,
    trans_sysdep_tab: usize,
}

/// Where the translation of a message id was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoMatch<'a> {
    /// A translation stored verbatim in the file: all plural variants separated by
    /// NUL, without the final NUL (which the file is checked to contain right after).
    Static(&'a [u8]),
    /// System-dependent string number `n`; build it with [`MoCatalog::sysdep_pieces`].
    Sysdep(u32),
}

/// Charset and plural rule from a catalog's header entry (the translation of `""`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MoHeader<'a> {
    /// Value of `charset=` up to the next blank, if present.
    pub charset: Option<&'a [u8]>,
    /// The plural expression (terminated by `;` or the end of the slice).
    pub plural: &'a [u8],
    /// Number of plural forms.
    pub nplurals: u64,
}

impl Default for MoHeader<'_> {
    fn default() -> Self {
        Self {
            charset: None,
            plural: GERMANIC_PLURAL,
            nplurals: 2,
        }
    }
}

/// `true` when `[off, off + len)` lies inside `data`.
fn in_bounds(data: &[u8], off: usize, len: usize) -> bool {
    off.checked_add(len).is_some_and(|end| end <= data.len())
}

impl<'a> MoCatalog<'a> {
    /// Reads the 32-bit word at byte offset `off` in the file's byte order.
    fn word(&self, off: usize) -> Option<u32> {
        let bytes: [u8; 4] = self.data.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    /// Reads the 32-bit word at `off` as an offset.
    fn offset(&self, off: usize) -> Option<usize> {
        self.word(off).and_then(|w| usize::try_from(w).ok())
    }

    /// Validates `data` as a `.mo` file of major revision 0 or 1.
    #[must_use]
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let magic = u32::from_le_bytes(data.get(0..4)?.try_into().ok()?);
        let big_endian = match magic {
            MAGIC => false,
            MAGIC_SWAPPED => true,
            _ => return None,
        };
        if data.len() < HEADER_LEN {
            return None;
        }
        let mut cat = Self {
            data,
            big_endian,
            nstrings: 0,
            orig_tab: 0,
            trans_tab: 0,
            hash_size: 0,
            hash_tab: 0,
            n_segments: 0,
            segments_tab: 0,
            n_sysdep: 0,
            orig_sysdep_tab: 0,
            trans_sysdep_tab: 0,
        };
        let revision = cat.word(4)?;
        if revision >> 16 > 1 {
            return None;
        }
        cat.nstrings = cat.word(8)?;
        cat.orig_tab = cat.offset(12)?;
        cat.trans_tab = cat.offset(16)?;
        let table_len = usize::try_from(cat.nstrings).ok()?.checked_mul(8)?;
        if !in_bounds(data, cat.orig_tab, table_len) || !in_bounds(data, cat.trans_tab, table_len) {
            return None;
        }
        let hash_size = cat.word(20)?;
        if hash_size > 2 {
            cat.hash_tab = cat.offset(24)?;
            let len = usize::try_from(hash_size).ok()?.checked_mul(4)?;
            if !in_bounds(data, cat.hash_tab, len) {
                return None;
            }
            cat.hash_size = hash_size;
        }
        if revision & 0xffff != 0 {
            // These minor revisions need a hash table.
            if cat.hash_size == 0 || data.len() < HEADER_SYSDEP_LEN {
                return None;
            }
            let n_sysdep = cat.word(36)?;
            if n_sysdep > 0 {
                cat.load_sysdep(n_sysdep)?;
            }
        }
        Some(cat)
    }

    /// Validates the system-dependent segment and string tables.
    fn load_sysdep(&mut self, n_sysdep: u32) -> Option<()> {
        self.n_segments = self.word(28)?;
        self.segments_tab = self.offset(32)?;
        let seg_len = usize::try_from(self.n_segments).ok()?.checked_mul(8)?;
        if !in_bounds(self.data, self.segments_tab, seg_len) {
            return None;
        }
        for i in 0..self.n_segments {
            self.segment_name(i)?;
        }
        self.orig_sysdep_tab = self.offset(40)?;
        self.trans_sysdep_tab = self.offset(44)?;
        let tab_len = usize::try_from(n_sysdep).ok()?.checked_mul(4)?;
        if !in_bounds(self.data, self.orig_sysdep_tab, tab_len)
            || !in_bounds(self.data, self.trans_sysdep_tab, tab_len)
        {
            return None;
        }
        self.n_sysdep = n_sysdep;
        for i in 0..n_sysdep {
            for orig in [true, false] {
                self.check_sysdep_string(i, orig)?;
            }
        }
        Some(())
    }

    /// Name of system-dependent segment `i` (without its NUL).
    fn segment_name(&self, i: u32) -> Option<&'a [u8]> {
        let entry = self.segments_tab + usize::try_from(i).ok()? * 8;
        let len = self.offset(entry)?;
        let off = self.offset(entry + 4)?;
        if len == 0 || !in_bounds(self.data, off, len) || self.data[off + len - 1] != 0 {
            return None;
        }
        Some(&self.data[off..off + len - 1])
    }

    /// Offset of the `sysdep_string` record of system-dependent string `i`.
    fn sysdep_record(&self, i: u32, orig: bool) -> Option<usize> {
        let tab = if orig {
            self.orig_sysdep_tab
        } else {
            self.trans_sysdep_tab
        };
        self.offset(tab + usize::try_from(i).ok()? * 4)
    }

    /// Structural check of one system-dependent string: every segment reference is
    /// in range and every static segment lies inside the file.
    fn check_sysdep_string(&self, i: u32, orig: bool) -> Option<()> {
        let rec = self.sysdep_record(i, orig)?;
        let mut static_end = self.offset(rec)?;
        let mut pair = rec.checked_add(4)?;
        loop {
            let segsize = self.offset(pair)?;
            let sysdepref = self.word(pair + 4)?;
            static_end = static_end.checked_add(segsize)?;
            if static_end > self.data.len() {
                return None;
            }
            if sysdepref == SEGMENTS_END {
                return Some(());
            }
            if sysdepref >= self.n_segments {
                return None;
            }
            pair = pair.checked_add(8)?;
        }
    }

    /// Feeds the pieces of system-dependent string `i` (the original when `orig`,
    /// else the translation) to `sink` in order; the final piece ends with the NUL.
    /// Stops early when `sink` returns `false`. `None` when the string pair uses a
    /// segment this system does not define (glibc then drops the pair).
    pub fn sysdep_pieces(
        &self,
        i: u32,
        orig: bool,
        mut sink: impl FnMut(&'a [u8]) -> bool,
    ) -> Option<()> {
        if i >= self.n_sysdep || !self.sysdep_pair_valid(i) {
            return None;
        }
        let rec = self.sysdep_record(i, orig)?;
        let mut static_off = self.offset(rec)?;
        let mut pair = rec + 4;
        loop {
            let segsize = self.offset(pair)?;
            let sysdepref = self.word(pair + 4)?;
            let piece = self
                .data
                .get(static_off..static_off.checked_add(segsize)?)?;
            static_off += segsize;
            if !piece.is_empty() && !sink(piece) {
                return Some(());
            }
            if sysdepref == SEGMENTS_END {
                return Some(());
            }
            let value = sysdep_segment_value(self.segment_name(sysdepref)?)?;
            if !sink(value) {
                return Some(());
            }
            pair += 8;
        }
    }

    /// `true` when both halves of system-dependent string pair `i` only use
    /// segments defined on this system.
    fn sysdep_pair_valid(&self, i: u32) -> bool {
        [true, false].into_iter().all(|orig| {
            let Some(rec) = self.sysdep_record(i, orig) else {
                return false;
            };
            let mut pair = rec + 4;
            loop {
                match self.word(pair + 4) {
                    Some(SEGMENTS_END) => return true,
                    Some(r) => {
                        if self
                            .segment_name(r)
                            .and_then(sysdep_segment_value)
                            .is_none()
                        {
                            return false;
                        }
                    }
                    None => return false,
                }
                pair += 8;
            }
        })
    }

    /// `true` when the expansion of system-dependent original `i` is `msgid`.
    fn sysdep_matches(&self, i: u32, msgid: &[u8]) -> bool {
        let mut pos = 0usize;
        let mut result = None;
        let done = self.sysdep_pieces(i, true, |piece| {
            for &b in piece {
                if b == 0 {
                    result = Some(pos == msgid.len());
                    return false;
                }
                if msgid.get(pos) != Some(&b) {
                    result = Some(false);
                    return false;
                }
                pos += 1;
            }
            true
        });
        done.is_some() && result.unwrap_or(pos == msgid.len())
    }

    /// String `n` of the string table at `tab`: `(bytes without the final NUL)`,
    /// provided the entry lies inside the file and is NUL-terminated.
    fn table_string(&self, tab: usize, n: u32) -> Option<&'a [u8]> {
        let entry = tab + usize::try_from(n).ok()? * 8;
        let len = self.offset(entry)?;
        let off = self.offset(entry + 4)?;
        if !in_bounds(self.data, off, len.checked_add(1)?) || self.data[off + len] != 0 {
            return None;
        }
        Some(&self.data[off..off + len])
    }

    /// Original string `n` up to its first NUL (what `strcmp` sees).
    fn orig_key(&self, n: u32) -> Option<&'a [u8]> {
        let s = self.table_string(self.orig_tab, n)?;
        Some(s.iter().position(|&b| b == 0).map_or(s, |p| &s[..p]))
    }

    /// Number of entries an index returned by [`find`](Self::find) can address:
    /// the static strings followed by the system-dependent ones.
    #[must_use]
    pub fn entry_count(&self) -> u32 {
        self.nstrings.saturating_add(self.n_sysdep)
    }

    /// Looks up the translation of `msgid` (a key without NUL bytes). Returns the
    /// entry index (below [`entry_count`](Self::entry_count)) and the translation.
    #[must_use]
    pub fn find(&self, msgid: &[u8]) -> Option<(u32, MoMatch<'a>)> {
        if self.hash_size > 2 {
            let size = self.hash_size;
            let hash = hash_string(msgid);
            let mut idx = hash % size;
            let incr = 1 + hash % (size - 2);
            for _ in 0..size {
                let nstr = self.word(self.hash_tab + idx as usize * 4)?;
                if nstr == 0 {
                    break;
                }
                let nstr = nstr - 1;
                if nstr < self.nstrings && self.orig_key(nstr) == Some(msgid) {
                    return self
                        .table_string(self.trans_tab, nstr)
                        .map(|t| (nstr, MoMatch::Static(t)));
                }
                if idx >= size - incr {
                    idx -= size - incr;
                } else {
                    idx += incr;
                }
            }
            // glibc files its system-dependent strings into the free slots of the
            // hash table, which a probe only reaches after every static candidate.
            return (0..self.n_sysdep)
                .find(|&i| self.sysdep_matches(i, msgid))
                .map(|i| (self.nstrings + i, MoMatch::Sysdep(i)));
        }
        let (mut bottom, mut top) = (0u32, self.nstrings);
        while bottom < top {
            let act = bottom + (top - bottom) / 2;
            match msgid.cmp(self.orig_key(act)?) {
                core::cmp::Ordering::Less => top = act,
                core::cmp::Ordering::Greater => bottom = act + 1,
                core::cmp::Ordering::Equal => {
                    return self
                        .table_string(self.trans_tab, act)
                        .map(|t| (act, MoMatch::Static(t)));
                }
            }
        }
        None
    }

    /// Charset and plural rule from the header entry, with glibc's defaults.
    #[must_use]
    pub fn header(&self) -> MoHeader<'a> {
        match self.find(b"") {
            Some((_, MoMatch::Static(h))) => parse_header(h.split(|&b| b == 0).next().unwrap_or(h)),
            _ => MoHeader::default(),
        }
    }
}

/// glibc's `__hash_string` (hashpjw) over `s` up to its first NUL, computed in
/// `unsigned long` like the C original and truncated to 32 bits.
#[must_use]
pub fn hash_string(s: &[u8]) -> u32 {
    let mut hval: usize = 0;
    for &b in s.iter().take_while(|&&b| b != 0) {
        hval = (hval << 4).wrapping_add(usize::from(b));
        let g = hval & (!0usize << 28);
        if g != 0 {
            hval ^= g >> 24;
            hval ^= g;
        }
    }
    hval as u32
}

/// `isspace` in the C locale.
fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Finds `needle` in `hay` (`strstr`).
fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Extracts the charset and plural rule from header text `h` exactly as glibc's
/// `_nl_find_msg` and `EXTRACT_PLURAL_EXPRESSION` do.
#[must_use]
pub fn parse_header(h: &[u8]) -> MoHeader<'_> {
    let mut out = MoHeader::default();
    if let Some(p) = find_sub(h, b"charset=") {
        let rest = &h[p + 8..];
        let len = rest
            .iter()
            .position(|&b| matches!(b, b' ' | b'\t' | b'\n'))
            .unwrap_or(rest.len());
        out.charset = Some(&rest[..len]);
    }
    let (Some(plural), Some(nplurals)) = (find_sub(h, b"plural="), find_sub(h, b"nplurals="))
    else {
        return out;
    };
    let mut rest = &h[nplurals + 9..];
    while let [b, tail @ ..] = rest
        && is_c_space(*b)
    {
        rest = tail;
    }
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return out;
    }
    let n = rest[..digits].iter().fold(0u64, |acc, &d| {
        acc.checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(d - b'0')))
            .unwrap_or(u64::MAX)
    });
    let expr = &h[plural + 7..];
    if !is_valid_plural(expr) {
        return out;
    }
    out.plural = expr;
    out.nplurals = n;
    out
}

/// Byte offset inside `translation` (plural variants separated by NUL, without
/// the final NUL) of the variant `header`'s rule selects for `n`.
#[must_use]
pub fn plural_offset(header: &MoHeader<'_>, translation: &[u8], n: u64) -> usize {
    let value = eval_plural(header.plural, n);
    let mut index = if value >= header.nplurals { 0 } else { value };
    let mut p = 0usize;
    while index > 0 {
        match translation[p..].iter().position(|&b| b == 0) {
            Some(nul) => p += nul + 1,
            // More variants requested than present: glibc returns the first.
            None => return 0,
        }
        index -= 1;
    }
    p
}

/// Value of a system-dependent segment named `name` (`get_sysdep_segment_value`):
/// the length modifier and conversion of an ISO C `<inttypes.h>` `PRI*` macro, or
/// the glibc `I` flag. `None` for names this system does not define.
#[must_use]
pub fn sysdep_segment_value(name: &[u8]) -> Option<&'static [u8]> {
    let lp64 = cfg!(target_pointer_width = "64");
    if name == b"I" {
        return Some(b"I");
    }
    let rest = name.strip_prefix(b"PRI")?;
    let (&conv, width) = rest.split_first()?;
    if !matches!(conv, b'd' | b'i' | b'o' | b'u' | b'x' | b'X') {
        return None;
    }
    // Length modifier of each width as in glibc's <inttypes.h>.
    let prefix: &[u8] = match width {
        b"8" | b"16" | b"32" | b"LEAST8" | b"LEAST16" | b"LEAST32" | b"FAST8" => b"",
        b"64" | b"LEAST64" | b"FAST64" | b"MAX" => {
            if lp64 {
                b"l"
            } else {
                b"ll"
            }
        }
        b"FAST16" | b"FAST32" | b"PTR" => {
            if lp64 {
                b"l"
            } else {
                b""
            }
        }
        _ => return None,
    };
    Some(match (prefix, conv) {
        (b"", b'd') => b"d",
        (b"", b'i') => b"i",
        (b"", b'o') => b"o",
        (b"", b'u') => b"u",
        (b"", b'x') => b"x",
        (b"", _) => b"X",
        (b"l", b'd') => b"ld",
        (b"l", b'i') => b"li",
        (b"l", b'o') => b"lo",
        (b"l", b'u') => b"lu",
        (b"l", b'x') => b"lx",
        (b"l", _) => b"lX",
        (_, b'd') => b"lld",
        (_, b'i') => b"lli",
        (_, b'o') => b"llo",
        (_, b'u') => b"llu",
        (_, b'x') => b"llx",
        (_, _) => b"llX",
    })
}

/// `XPG_NORM_CODESET`: the normalized codeset is part of a name variant.
pub const XPG_NORM_CODESET: u32 = 1;
/// `XPG_CODESET`: the codeset as spelled is part of a name variant.
pub const XPG_CODESET: u32 = 2;
/// `XPG_TERRITORY`: the territory is part of a name variant.
pub const XPG_TERRITORY: u32 = 4;
/// `XPG_MODIFIER`: the modifier is part of a name variant.
pub const XPG_MODIFIER: u32 = 8;

/// Longest normalized codeset kept (longer names are truncated, never overrun).
const NORM_CODESET_MAX: usize = 64;

/// A locale name split as `language[_territory][.codeset][@modifier]`
/// (glibc `_nl_explode_name`).
#[derive(Clone, Copy, Debug)]
pub struct ExplodedName<'a> {
    /// Language (the whole name when it has no recognisable language part).
    pub language: &'a [u8],
    /// Territory, if any.
    pub territory: &'a [u8],
    /// Codeset as spelled, if any.
    pub codeset: &'a [u8],
    /// Modifier, if any.
    pub modifier: &'a [u8],
    norm: [u8; NORM_CODESET_MAX],
    norm_len: usize,
    /// Which parts are present (`XPG_*` bits).
    pub mask: u32,
}

impl ExplodedName<'_> {
    /// Normalized codeset (`UTF-8` -> `utf8`), meaningful when `XPG_NORM_CODESET` is set.
    #[must_use]
    pub fn normalized_codeset(&self) -> &[u8] {
        &self.norm[..self.norm_len]
    }

    /// Variant masks in glibc's search order: the full name (unless it names both
    /// codeset spellings), then every sub-combination from most to least specific.
    pub fn variant_masks(&self) -> impl Iterator<Item = u32> + '_ {
        let mask = self.mask;
        let both = XPG_CODESET | XPG_NORM_CODESET;
        let head = (mask & both != both).then_some(mask);
        head.into_iter()
            .chain((0..mask).rev().filter(move |cnt| cnt & !mask == 0))
    }

    /// Writes the name variant selected by `variant` into `out`; returns its length,
    /// or `None` if `out` is too small.
    pub fn write_variant(&self, variant: u32, out: &mut [u8]) -> Option<usize> {
        let mut n = 0usize;
        let mut push = |s: &[u8]| -> Option<()> {
            out.get_mut(n..n + s.len())?.copy_from_slice(s);
            n += s.len();
            Some(())
        };
        push(self.language)?;
        if variant & XPG_TERRITORY != 0 {
            push(b"_")?;
            push(self.territory)?;
        }
        if variant & XPG_CODESET != 0 {
            push(b".")?;
            push(self.codeset)?;
        }
        if variant & XPG_NORM_CODESET != 0 {
            push(b".")?;
            push(self.normalized_codeset())?;
        }
        if variant & XPG_MODIFIER != 0 {
            push(b"@")?;
            push(self.modifier)?;
        }
        Some(n)
    }
}

/// Splits `name` like glibc's `_nl_explode_name`.
#[must_use]
pub fn explode_name(name: &[u8]) -> ExplodedName<'_> {
    let mut out = ExplodedName {
        language: name,
        territory: b"",
        codeset: b"",
        modifier: b"",
        norm: [0; NORM_CODESET_MAX],
        norm_len: 0,
        mask: 0,
    };
    let lang_end = name
        .iter()
        .position(|&b| matches!(b, b'_' | b'@' | b'.'))
        .unwrap_or(name.len());
    // A name without a language part is used as it is (perhaps it is an alias).
    if lang_end == 0 {
        return out;
    }
    out.language = &name[..lang_end];
    let mut cp = lang_end;
    if name.get(cp) == Some(&b'_') {
        let start = cp + 1;
        cp = start
            + name[start..]
                .iter()
                .position(|&b| matches!(b, b'.' | b'@'))
                .unwrap_or(name.len() - start);
        out.territory = &name[start..cp];
        out.mask |= XPG_TERRITORY;
    }
    if name.get(cp) == Some(&b'.') {
        let start = cp + 1;
        cp = start
            + name[start..]
                .iter()
                .position(|&b| b == b'@')
                .unwrap_or(name.len() - start);
        out.codeset = &name[start..cp];
        out.mask |= XPG_CODESET;
        if !out.codeset.is_empty() {
            out.norm_len = normalize_codeset(out.codeset, &mut out.norm);
            if out.normalized_codeset() != out.codeset {
                out.mask |= XPG_NORM_CODESET;
            }
        }
    }
    if name.get(cp) == Some(&b'@') {
        out.modifier = &name[cp + 1..];
        if !out.modifier.is_empty() {
            out.mask |= XPG_MODIFIER;
        }
    }
    if out.territory.is_empty() {
        out.mask &= !XPG_TERRITORY;
    }
    if out.codeset.is_empty() {
        out.mask &= !XPG_CODESET;
    }
    out
}

/// Longest `locale.alias` line glibc reads at once (`char buf[400]` with `fgets`);
/// the rest of a longer line is ignored.
const ALIAS_LINE_MAX: usize = 399;

/// Looks `name` up (ASCII case-insensitively) in the text of a `locale.alias`
/// file: lines of `alias value`, `#` comments. Returns the first definition.
#[must_use]
pub fn find_alias<'f>(file: &'f [u8], name: &[u8]) -> Option<&'f [u8]> {
    for line in file.split(|&b| b == b'\n') {
        let line = &line[..line.len().min(ALIAS_LINE_MAX)];
        let line = line.split(|&b| b == 0).next().unwrap_or(line);
        let mut cp = line
            .iter()
            .position(|&b| !is_c_space(b))
            .unwrap_or(line.len());
        if cp == line.len() || line[cp] == b'#' {
            continue;
        }
        let alias_start = cp;
        while cp < line.len() && !is_c_space(line[cp]) {
            cp += 1;
        }
        let alias = &line[alias_start..cp];
        while cp < line.len() && is_c_space(line[cp]) {
            cp += 1;
        }
        let value_start = cp;
        while cp < line.len() && !is_c_space(line[cp]) {
            cp += 1;
        }
        let value = &line[value_start..cp];
        if !value.is_empty() && alias.eq_ignore_ascii_case(name) {
            return Some(value);
        }
    }
    None
}

/// Expands a translated message format that takes one `int` (glibc formats such
/// strings with `asprintf`): each `%d` or `%i` becomes `value`, `%%` becomes `%`,
/// and any other `%` sequence is copied verbatim, so a hostile catalog cannot make
/// the caller read arguments it never passed. Returns the length written to `out`,
/// or `None` if `out` is too small.
#[must_use]
pub fn format_int_message(fmt: &[u8], value: i32, out: &mut [u8]) -> Option<usize> {
    let mut n = 0usize;
    let mut i = 0usize;
    while i < fmt.len() {
        let b = fmt[i];
        if b == b'%' {
            match fmt.get(i + 1) {
                Some(b'd' | b'i') => {
                    let mut digits = [0u8; 12];
                    let len = format_i32(value, &mut digits);
                    out.get_mut(n..n + len)?.copy_from_slice(&digits[..len]);
                    n += len;
                    i += 2;
                    continue;
                }
                Some(b'%') => {
                    *out.get_mut(n)? = b'%';
                    n += 1;
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        *out.get_mut(n)? = b;
        n += 1;
        i += 1;
    }
    Some(n)
}

/// Decimal text of `v`; returns the length written.
fn format_i32(v: i32, out: &mut [u8; 12]) -> usize {
    let mut tmp = [0u8; 12];
    let mut t = 0usize;
    let mut m = v.unsigned_abs();
    loop {
        tmp[t] = b'0' + (m % 10) as u8;
        t += 1;
        m /= 10;
        if m == 0 {
            break;
        }
    }
    let mut n = 0usize;
    if v < 0 {
        out[0] = b'-';
        n = 1;
    }
    for &d in tmp[..t].iter().rev() {
        out[n] = d;
        n += 1;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Builds a little-endian revision-0 catalog with sorted `pairs` and, when
    /// `hash` is set, a hash table built like msgfmt's.
    fn build(pairs: &[(&[u8], &[u8])], hash: bool) -> Vec<u8> {
        let n = pairs.len();
        let hash_size: u32 = if hash { 7 } else { 0 };
        let orig_tab = 28usize;
        let trans_tab = orig_tab + n * 8;
        let hash_tab = trans_tab + n * 8;
        let mut strings_off = hash_tab + hash_size as usize * 4;
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(n as u32).to_le_bytes());
        out.extend_from_slice(&(orig_tab as u32).to_le_bytes());
        out.extend_from_slice(&(trans_tab as u32).to_le_bytes());
        out.extend_from_slice(&hash_size.to_le_bytes());
        out.extend_from_slice(&(hash_tab as u32).to_le_bytes());
        let mut strings = Vec::new();
        let mut descs = Vec::new();
        for which in 0..2 {
            for (o, t) in pairs {
                let s = if which == 0 { *o } else { *t };
                descs.push((s.len() as u32, strings_off as u32));
                strings.extend_from_slice(s);
                strings.push(0);
                strings_off += s.len() + 1;
            }
        }
        for (len, off) in &descs {
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&off.to_le_bytes());
        }
        let mut table = vec![0u32; hash_size as usize];
        if hash {
            for (i, (o, _)) in pairs.iter().enumerate() {
                let h = hash_string(o);
                let mut idx = h % hash_size;
                let incr = 1 + h % (hash_size - 2);
                while table[idx as usize] != 0 {
                    idx = if idx >= hash_size - incr {
                        idx - (hash_size - incr)
                    } else {
                        idx + incr
                    };
                }
                table[idx as usize] = i as u32 + 1;
            }
        }
        for w in table {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.extend_from_slice(&strings);
        out
    }

    const PAIRS: &[(&[u8], &[u8])] = &[
        (
            b"",
            b"Content-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=2; plural=(n > 1);\n",
        ),
        (b"%d file\0%d files", b"%d arquivo\0%d arquivos"),
        (b"Invalid argument", b"Argumento inv\xc3\xa1lido"),
        (b"Unknown error ", b"Erro desconhecido "),
    ];

    #[test]
    fn finds_by_binary_search_and_hash() {
        for hash in [false, true] {
            let data = build(PAIRS, hash);
            let cat = MoCatalog::parse(&data).expect("valid catalog");
            assert_eq!(
                cat.find(b"Invalid argument").map(|(_, m)| m),
                Some(MoMatch::Static(b"Argumento inv\xc3\xa1lido".as_slice()))
            );
            assert_eq!(
                cat.find(b"%d file"),
                Some((1, MoMatch::Static(b"%d arquivo\0%d arquivos".as_slice())))
            );
            assert_eq!(cat.entry_count(), 4);
            assert_eq!(cat.find(b"Invalid"), None);
            assert_eq!(cat.find(b"zzz"), None);
            let h = cat.header();
            assert_eq!(h.charset, Some(b"UTF-8".as_slice()));
            assert_eq!(h.nplurals, 2);
            let t = b"%d arquivo\0%d arquivos";
            assert_eq!(plural_offset(&h, t, 1), 0);
            assert_eq!(plural_offset(&h, t, 0), 0);
            assert_eq!(plural_offset(&h, t, 2), 11);
        }
    }

    #[test]
    fn rejects_malformed_catalogs() {
        let mut data = build(PAIRS, true);
        assert!(MoCatalog::parse(&data[..20]).is_none());
        // Major revision 2.
        data[6] = 2;
        assert!(MoCatalog::parse(&data).is_none());
        data[6] = 0;
        // String table pointing past the end.
        let mut bad = data.clone();
        bad[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(MoCatalog::parse(&bad).is_none());
        // An entry whose string runs past the end is "not found", never a panic.
        let mut bad = data.clone();
        let entry = 28 + 2 * 8;
        bad[entry + 4..entry + 8].copy_from_slice(&(data.len() as u32).to_le_bytes());
        let cat = MoCatalog::parse(&bad).expect("tables are in range");
        assert_eq!(cat.find(b"Invalid argument"), None);
    }

    #[test]
    fn header_defaults_and_plural_edge_cases() {
        let h = parse_header(b"Content-Type: text/plain; charset=ISO-8859-1\n");
        assert_eq!(h.charset, Some(b"ISO-8859-1".as_slice()));
        assert_eq!((h.plural, h.nplurals), (GERMANIC_PLURAL, 2));
        let bad = parse_header(b"Plural-Forms: nplurals=3; plural=n n;\n");
        assert_eq!((bad.plural, bad.nplurals), (GERMANIC_PLURAL, 2));
        let three = parse_header(
            b"Plural-Forms: nplurals=3; plural=n%10==1 && n%100!=11 ? 0 : n != 0 ? 1 : 2;\n",
        );
        assert_eq!(three.nplurals, 3);
        let t = b"a\0b\0c";
        assert_eq!(plural_offset(&three, t, 21), 0);
        assert_eq!(plural_offset(&three, t, 5), 2);
        assert_eq!(plural_offset(&three, t, 0), 4);
        // Rule selecting a variant the translation lacks falls back to the first.
        assert_eq!(plural_offset(&three, b"a\0b", 0), 0);
    }

    #[test]
    fn explodes_names_in_glibc_order() {
        let e = explode_name(b"pt_BR.UTF-8");
        assert_eq!(e.mask, XPG_TERRITORY | XPG_CODESET | XPG_NORM_CODESET);
        let mut names = Vec::new();
        for v in e.variant_masks() {
            let mut buf = [0u8; 64];
            let n = e.write_variant(v, &mut buf).unwrap();
            names.push(std::string::String::from_utf8(buf[..n].to_vec()).unwrap());
        }
        assert_eq!(
            names,
            [
                "pt_BR.UTF-8",
                "pt_BR.utf8",
                "pt_BR",
                "pt.UTF-8.utf8",
                "pt.UTF-8",
                "pt.utf8",
                "pt"
            ]
        );
        let e = explode_name(b"de_DE.utf8@euro");
        assert_eq!(e.mask, XPG_TERRITORY | XPG_CODESET | XPG_MODIFIER);
        let first: Vec<u32> = e.variant_masks().take(2).collect();
        assert_eq!(
            first,
            [
                XPG_TERRITORY | XPG_CODESET | XPG_MODIFIER,
                XPG_TERRITORY | XPG_MODIFIER
            ]
        );
        let e = explode_name(b".odd");
        assert_eq!((e.language, e.mask), (b".odd".as_slice(), 0));
        assert_eq!(e.variant_masks().collect::<Vec<_>>(), [0]);
    }

    #[test]
    fn alias_lookup_and_message_format() {
        let file = b"# comment\n  portuguese\tpt_PT.ISO-8859-1\nbokmal no_NO.ISO-8859-1\nempty\n";
        assert_eq!(
            find_alias(file, b"PORTUGUESE"),
            Some(b"pt_PT.ISO-8859-1".as_slice())
        );
        assert_eq!(find_alias(file, b"empty"), None);
        assert_eq!(find_alias(file, b"comment"), None);
        let mut out = [0u8; 64];
        let n = format_int_message(b"Sinal desconhecido %d", -1, &mut out).unwrap();
        assert_eq!(&out[..n], b"Sinal desconhecido -1");
        let n = format_int_message(b"%s 100%% %d %n", 65, &mut out).unwrap();
        assert_eq!(&out[..n], b"%s 100% 65 %n");
        assert_eq!(format_int_message(b"%d", i32::MIN, &mut out[..4]), None);
    }

    #[test]
    fn sysdep_segment_values_match_inttypes() {
        assert_eq!(sysdep_segment_value(b"PRId8"), Some(b"d".as_slice()));
        assert_eq!(sysdep_segment_value(b"I"), Some(b"I".as_slice()));
        assert_eq!(sysdep_segment_value(b"PRIq64"), None);
        assert_eq!(sysdep_segment_value(b"<PRIu64>"), None);
        if cfg!(target_pointer_width = "64") {
            assert_eq!(sysdep_segment_value(b"PRIu64"), Some(b"lu".as_slice()));
            assert_eq!(sysdep_segment_value(b"PRIxPTR"), Some(b"lx".as_slice()));
            assert_eq!(sysdep_segment_value(b"PRIdFAST16"), Some(b"ld".as_slice()));
        }
    }
}
