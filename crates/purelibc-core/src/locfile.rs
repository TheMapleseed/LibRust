//! Reader for compiled glibc locale files (`LC_CTYPE`, `LC_TIME`, ... as written by
//! `localedef`).
//!
//! A locale file is `{ magic: u32, nstrings: u32, offsets: [u32; nstrings] }` followed by
//! the data the offsets point into. The magic is `0x20031115 ^ category`. Every
//! `nl_langinfo` item of the category is an index into `offsets`; the item's value
//! is whatever bytes the offset points at (a NUL-terminated string, a single byte,
//! or a 32-bit word).

/// Magic of the file of `category` (`LIMAGIC (category)` in glibc): `LC_CTYPE` and
/// `LC_COLLATE` have their own bases, every other category shares one.
const fn magic_of(category: i32) -> u32 {
    let base = match category {
        0 => 0x2009_0720,
        3 => 0x2005_1014,
        _ => 0x2003_1115,
    };
    base ^ (category as u32)
}

/// A validated, immutable locale file image.
#[derive(Clone, Copy, Debug)]
pub struct LocFile {
    data: &'static [u8],
    nstrings: usize,
}

#[inline]
fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_ne_bytes(b))
}

impl LocFile {
    /// Validates `data` as the locale file of `category`.
    ///
    /// Returns `None` when the magic is wrong, the header is truncated, or any
    /// offset points outside the image.
    pub fn parse(data: &'static [u8], category: i32) -> Option<Self> {
        let magic = read_u32(data, 0)?;
        if magic != magic_of(category) {
            return None;
        }
        let nstrings = read_u32(data, 4)? as usize;
        let table_end = nstrings.checked_mul(4)?.checked_add(8)?;
        if table_end > data.len() {
            return None;
        }
        for i in 0..nstrings {
            let off = read_u32(data, 8 + i * 4)? as usize;
            if off > data.len() {
                return None;
            }
        }
        Some(Self { data, nstrings })
    }

    /// Number of items in the file.
    #[inline]
    pub const fn len(&self) -> usize {
        self.nstrings
    }

    /// The whole file image.
    #[inline]
    pub const fn image(&self) -> &'static [u8] {
        self.data
    }

    /// Whether the file has no items.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nstrings == 0
    }

    /// Offset of item `index` inside the image.
    #[inline]
    fn offset(&self, index: usize) -> Option<usize> {
        if index >= self.nstrings {
            return None;
        }
        read_u32(self.data, 8 + index * 4).map(|v| v as usize)
    }

    /// The bytes from item `index` to the end of the image.
    #[inline]
    pub fn tail(&self, index: usize) -> Option<&'static [u8]> {
        self.data.get(self.offset(index)?..)
    }

    /// Item `index` as a NUL-terminated string (without the NUL).
    ///
    /// Returns `None` if the item does not exist or the string is not terminated
    /// inside the image.
    pub fn string(&self, index: usize) -> Option<&'static [u8]> {
        let tail = self.tail(index)?;
        let end = tail.iter().position(|&b| b == 0)?;
        Some(&tail[..end])
    }

    /// Item `index` as a wide string: the bytes of its native-endian 32-bit code units
    /// up to (excluding) the terminating zero unit.
    ///
    /// Returns `None` if the item does not exist or is not terminated inside the image.
    pub fn wstring(&self, index: usize) -> Option<&'static [u8]> {
        let tail = self.tail(index)?;
        let mut n = 0usize;
        while let Some(unit) = tail.get(n..n.checked_add(4)?) {
            if unit == [0u8; 4] {
                return Some(&tail[..n]);
            }
            n += 4;
        }
        None
    }

    /// Item `index` including its NUL terminator.
    pub fn cstr_bytes(&self, index: usize) -> Option<&'static [u8]> {
        let tail = self.tail(index)?;
        let end = tail.iter().position(|&b| b == 0)?;
        Some(&tail[..=end])
    }

    /// First byte of item `index` (the encoding of `char`-valued items).
    pub fn byte(&self, index: usize) -> Option<u8> {
        self.tail(index)?.first().copied()
    }

    /// Item `index` as a 32-bit word.
    pub fn word(&self, index: usize) -> Option<u32> {
        read_u32(self.data, self.offset(index)?)
    }

    /// Item `index` as a little-endian-agnostic native `u32` array of `count` words.
    pub fn words(&self, index: usize, count: usize) -> Option<&'static [u8]> {
        let off = self.offset(index)?;
        self.data.get(off..off.checked_add(count.checked_mul(4)?)?)
    }

    /// Pointer to the first byte of item `index`, valid for `'static`.
    pub fn item_ptr(&self, index: usize) -> Option<*const u8> {
        self.tail(index).map(<[u8]>::as_ptr)
    }

    /// Item index of the `LC_CTYPE` character map `name` (`wctrans`): the position of
    /// `name` in `_NL_CTYPE_MAP_NAMES` added to `_NL_CTYPE_MAP_OFFSET`.
    pub fn ctype_map_item(&self, name: &[u8]) -> Option<usize> {
        let names = self.tail(ctype_item::MAP_NAMES)?;
        let offset = self.word(ctype_item::MAP_OFFSET)? as usize;
        let mut rest = names;
        let mut cnt = 0usize;
        loop {
            let end = rest.iter().position(|&b| b == 0)?;
            if end == 0 {
                return None;
            }
            if &rest[..end] == name {
                let item = offset.checked_add(cnt)?;
                return (item < self.nstrings).then_some(item);
            }
            rest = &rest[end + 1..];
            cnt += 1;
        }
    }

    /// Applies the `LC_CTYPE` character map stored at item `item` to `wc`
    /// (`towctrans`); characters outside the table map to themselves.
    pub fn ctype_map_apply(&self, item: usize, wc: u32) -> u32 {
        match self.tail(item) {
            Some(table) => wctrans_table_lookup(table, wc),
            None => wc,
        }
    }

    /// `_NL_CTYPE_INDIGITS_MB_LEN`: number of multibyte representations per digit.
    pub fn indigits_mb_len(&self) -> usize {
        self.word(ctype_item::INDIGITS_MB_LEN).unwrap_or(0) as usize
    }

    /// Multibyte representation `level` of digit `digit` (`_NL_CTYPE_INDIGITS<d>_MB`).
    pub fn indigit_mb(&self, digit: usize, level: usize) -> Option<&'static [u8]> {
        if digit >= 10 {
            return None;
        }
        let mut rest = self.tail(ctype_item::INDIGITS0_MB + digit)?;
        for _ in 0..level {
            let end = rest.iter().position(|&b| b == 0)?;
            rest = &rest[end + 1..];
        }
        let end = rest.iter().position(|&b| b == 0)?;
        Some(&rest[..end])
    }

    /// `_NL_CTYPE_INDIGITS_WC_LEN`: number of wide representations per digit.
    pub fn indigits_wc_len(&self) -> usize {
        self.word(ctype_item::INDIGITS_WC_LEN).unwrap_or(0) as usize
    }

    /// Wide representation `level` of digit `digit` (`_NL_CTYPE_INDIGITS<d>_WC`).
    pub fn indigit_wc(&self, digit: usize, level: usize) -> Option<u32> {
        if digit >= 10 {
            return None;
        }
        let off = self.offset(ctype_item::INDIGITS0_WC + digit)?;
        read_u32(self.data, off.checked_add(level.checked_mul(4)?)?)
    }
}

/// `LC_CTYPE` item indices (`_NL_CTYPE_*` in glibc's `langinfo.h`).
pub mod ctype_item {
    /// `_NL_CTYPE_CLASS`: 384 `u16` class masks for bytes -128..=255.
    pub const CLASS: usize = 0;
    /// `_NL_CTYPE_TOUPPER`: 384 `i32` upper-case mappings for bytes -128..=255.
    pub const TOUPPER: usize = 1;
    /// `_NL_CTYPE_TOLOWER`: 384 `i32` lower-case mappings for bytes -128..=255.
    pub const TOLOWER: usize = 3;
    /// `_NL_CTYPE_MAP_NAMES`: NUL-separated names of the character maps.
    pub const MAP_NAMES: usize = 11;
    /// `_NL_CTYPE_MAP_OFFSET`: item index of the first character map.
    pub const MAP_OFFSET: usize = 18;
    /// `_NL_CTYPE_INDIGITS_MB_LEN`.
    pub const INDIGITS_MB_LEN: usize = 19;
    /// `_NL_CTYPE_INDIGITS0_MB`.
    pub const INDIGITS0_MB: usize = 20;
    /// `_NL_CTYPE_INDIGITS_WC_LEN`.
    pub const INDIGITS_WC_LEN: usize = 30;
    /// `_NL_CTYPE_INDIGITS0_WC`.
    pub const INDIGITS0_WC: usize = 31;
}

/// Looks `wc` up in a glibc three-level character map table
/// (`wctrans_table_lookup`); any lookup outside `table` leaves `wc` unchanged.
pub fn wctrans_table_lookup(table: &[u8], wc: u32) -> u32 {
    let at = |base: usize, index: u32| -> Option<u32> {
        read_u32(table, base.checked_add((index as usize).checked_mul(4)?)?)
    };
    let lookup = || -> Option<u32> {
        let shift1 = at(0, 0)?;
        let bound = at(0, 1)?;
        let index1 = wc.checked_shr(shift1).unwrap_or(0);
        if index1 >= bound {
            return None;
        }
        let lookup1 = at(20, index1)?;
        if lookup1 == 0 {
            return None;
        }
        let shift2 = at(0, 2)?;
        let mask2 = at(0, 3)?;
        let lookup2 = at(
            lookup1 as usize,
            wc.checked_shr(shift2).unwrap_or(0) & mask2,
        )?;
        if lookup2 == 0 {
            return None;
        }
        let mask3 = at(0, 4)?;
        let delta = at(lookup2 as usize, wc & mask3)?;
        Some(wc.wrapping_add(delta))
    };
    lookup().unwrap_or(wc)
}

/// Normalizes a codeset name the way glibc does for locale directory names:
/// alphanumerics only, lower case; an all-digit name gets an `iso` prefix.
///
/// Writes into `out` and returns the used length (truncating at `out.len()`).
pub fn normalize_codeset(codeset: &[u8], out: &mut [u8]) -> usize {
    let mut n = 0usize;
    let mut digits_only = true;
    let mut push = |b: u8, n: &mut usize| {
        if *n < out.len() {
            out[*n] = b;
            *n += 1;
        }
    };
    let mut tmp = [0u8; 64];
    let mut t = 0usize;
    for &b in codeset {
        if b.is_ascii_alphanumeric() && t < tmp.len() {
            if !b.is_ascii_digit() {
                digits_only = false;
            }
            tmp[t] = b.to_ascii_lowercase();
            t += 1;
        }
    }
    if digits_only {
        for &b in b"iso" {
            push(b, &mut n);
        }
    }
    for &b in &tmp[..t] {
        push(b, &mut n);
    }
    n
}

/// A locale name split into its glibc components.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocaleName<'a> {
    /// Language and territory (`de_DE`).
    pub language: &'a [u8],
    /// Codeset after `.` (`UTF-8`), empty if none.
    pub codeset: &'a [u8],
    /// Modifier after `@`, empty if none.
    pub modifier: &'a [u8],
}

/// Splits `lang_TERR[.codeset][@modifier]`.
pub fn split_locale_name(name: &[u8]) -> LocaleName<'_> {
    let (rest, modifier) = match name.iter().position(|&b| b == b'@') {
        Some(i) => (&name[..i], &name[i + 1..]),
        None => (name, &name[name.len()..]),
    };
    let (language, codeset) = match rest.iter().position(|&b| b == b'.') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, &rest[rest.len()..]),
    };
    LocaleName {
        language,
        codeset,
        modifier,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leak(v: std::vec::Vec<u8>) -> &'static [u8] {
        std::boxed::Box::leak(v.into_boxed_slice())
    }

    fn sample() -> &'static [u8] {
        // Two items: "," at 16 and the word 3 at 18 (padded).
        let mut v = std::vec::Vec::new();
        v.extend_from_slice(&magic_of(1).to_ne_bytes());
        v.extend_from_slice(&2u32.to_ne_bytes());
        v.extend_from_slice(&16u32.to_ne_bytes());
        v.extend_from_slice(&20u32.to_ne_bytes());
        v.extend_from_slice(b",\0\0\0");
        v.extend_from_slice(&3u32.to_ne_bytes());
        leak(v)
    }

    #[test]
    fn parses_strings_and_words() {
        let f = LocFile::parse(sample(), 1).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f.string(0), Some(&b","[..]));
        assert_eq!(f.word(1), Some(3));
        assert_eq!(f.byte(1), Some(3));
        assert!(f.string(2).is_none());
    }

    #[test]
    fn rejects_wrong_category_and_truncation() {
        assert!(LocFile::parse(sample(), 2).is_none());
        let d = sample();
        assert!(LocFile::parse(&d[..10], 1).is_none());
    }

    #[test]
    fn normalizes_codesets() {
        let mut out = [0u8; 32];
        let n = normalize_codeset(b"UTF-8", &mut out);
        assert_eq!(&out[..n], b"utf8");
        let n = normalize_codeset(b"ISO-8859-1", &mut out);
        assert_eq!(&out[..n], b"iso88591");
        let n = normalize_codeset(b"88591", &mut out);
        assert_eq!(&out[..n], b"iso88591");
    }

    #[test]
    fn three_level_map_lookup() {
        // shift1 = 7, bound = 1, shift2 = 3, mask2 = 0xf, mask3 = 0x7; one level-1
        // entry at word 5 -> level 2 at byte 24 -> level 3 at byte 88.
        let mut words = std::vec![0u32; 6 + 16 + 8];
        words[..5].copy_from_slice(&[7, 1, 3, 0xf, 0x7]);
        words[5] = 24;
        // '0' = 0x30: index2 = 6, index3 = 0; map it to U+06F0.
        words[6 + 6] = 88;
        words[22] = 0x06f0 - 0x30;
        let table: std::vec::Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
        assert_eq!(wctrans_table_lookup(&table, 0x30), 0x06f0);
        assert_eq!(wctrans_table_lookup(&table, 0x31), 0x31);
        assert_eq!(wctrans_table_lookup(&table, 0x41), 0x41);
        assert_eq!(wctrans_table_lookup(&table, 0x1_0000), 0x1_0000);
        // Truncated tables never read out of bounds.
        assert_eq!(wctrans_table_lookup(&table[..30], 0x30), 0x30);
        assert_eq!(wctrans_table_lookup(&[], 0x30), 0x30);
    }

    #[test]
    fn splits_names() {
        let n = split_locale_name(b"de_DE.UTF-8@euro");
        assert_eq!(n.language, b"de_DE");
        assert_eq!(n.codeset, b"UTF-8");
        assert_eq!(n.modifier, b"euro");
        let n = split_locale_name(b"C");
        assert_eq!(
            (n.language, n.codeset, n.modifier),
            (&b"C"[..], &b""[..], &b""[..])
        );
    }
}
