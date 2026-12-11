//! `LC_TIME`-driven `strftime`/`wcsftime`/`strptime`.
//!
//! These are faithful ports of glibc's `strftime_l.c` and `strptime_l.c`. Names,
//! formats, eras and alternative digits come from a compiled glibc `LC_TIME` locale
//! file ([`LocFile`]); a locale without a file falls back to the built-in tables of
//! [`crate::time`]. Everything here is pure: the FFI layer supplies the locale,
//! the `%Z` zone name, case mapping and the `localtime` used by `strptime`'s `%s`.

use core::ffi::c_long;

use crate::locale::LangId;
use crate::locfile::LocFile;
use crate::time::{
    LOCALE_TIME_EN, LocaleTimeData, MON_ABBR, MON_FULL, WDAY_ABBR, WDAY_FULL, get_locale_time_data,
    tm_to_epoch_i64,
};
use crate::types::tm;

// ── LC_TIME item indices (glibc `langinfo.h` order) ──────────────────────────

const I_ABDAY: usize = 0;
const I_DAY: usize = 7;
const I_ABMON: usize = 14;
const I_MON: usize = 26;
const I_AM: usize = 38;
const I_PM: usize = 39;
const I_D_T_FMT: usize = 40;
const I_D_FMT: usize = 41;
const I_T_FMT: usize = 42;
const I_T_FMT_AMPM: usize = 43;
const I_ERA_D_FMT: usize = 46;
const I_ALT_DIGITS: usize = 47;
const I_ERA_D_T_FMT: usize = 48;
const I_ERA_T_FMT: usize = 49;
const I_ERA_NUM: usize = 50;
const I_ERA_ENTRIES: usize = 51;
const I_WABDAY: usize = 52;
const I_WDAY: usize = 59;
const I_WABMON: usize = 66;
const I_WMON: usize = 78;
const I_WAM: usize = 90;
const I_WPM: usize = 91;
const I_WD_T_FMT: usize = 92;
const I_WD_FMT: usize = 93;
const I_WT_FMT: usize = 94;
const I_WT_FMT_AMPM: usize = 95;
const I_WERA_D_FMT: usize = 97;
const I_WALT_DIGITS: usize = 98;
const I_WERA_D_T_FMT: usize = 99;
const I_WERA_T_FMT: usize = 100;
const I_ALTMON: usize = 111;
const I_WALTMON: usize = 123;
const I_ABALTMON: usize = 135;
const I_WABALTMON: usize = 147;

/// Upper bound on the number of era entries read from a locale file.
const MAX_ERAS: usize = 1024;

const C_D_T_FMT: &[u8] = b"%a %b %e %H:%M:%S %Y";
const C_D_FMT: &[u8] = b"%m/%d/%y";
const C_T_FMT: &[u8] = b"%H:%M:%S";
const C_T_FMT_AMPM: &[u8] = b"%I:%M:%S %p";

// ── Strings in locale (narrow, wide) or caller (units) form ──────────────────

/// A read-only string of code units: narrow bytes, native-endian 32-bit words of a
/// locale file, or caller-provided `wchar_t` units.
#[derive(Clone, Copy, Debug)]
pub enum Str<'a> {
    /// Narrow (multibyte) bytes.
    Narrow(&'a [u8]),
    /// Native-endian 32-bit wide characters stored as bytes (locale-file form).
    Wide(&'a [u8]),
    /// Caller-owned wide characters.
    Units(&'a [i32]),
}

impl<'a> Str<'a> {
    /// Number of code units.
    pub fn len(self) -> usize {
        match self {
            Str::Narrow(b) => b.len(),
            Str::Wide(b) => b.len() / 4,
            Str::Units(u) => u.len(),
        }
    }

    /// Whether the string has no code units.
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// Code unit `i`, or `0` past the end (C NUL-terminator semantics).
    pub fn at(self, i: usize) -> u32 {
        match self {
            Str::Narrow(b) => b.get(i).map_or(0, |&v| u32::from(v)),
            Str::Wide(b) => i
                .checked_mul(4)
                .and_then(|o| b.get(o..o.checked_add(4)?))
                .and_then(|w| <[u8; 4]>::try_from(w).ok())
                .map_or(0, u32::from_ne_bytes),
            Str::Units(u) => u.get(i).map_or(0, |&v| v as u32),
        }
    }

    /// Units `a..b` (clamped to the string).
    pub fn sub(self, a: usize, b: usize) -> Str<'a> {
        let len = self.len();
        let b = b.min(len);
        let a = a.min(b);
        match self {
            Str::Narrow(s) => Str::Narrow(&s[a..b]),
            Str::Wide(s) => Str::Wide(&s[a * 4..b * 4]),
            Str::Units(s) => Str::Units(&s[a..b]),
        }
    }

    fn same(self, other: Str<'_>) -> bool {
        self.len() == other.len() && (0..self.len()).all(|i| self.at(i) == other.at(i))
    }
}

/// Case mapping supplied by the FFI layer (locale-dependent `toupper`/`towupper`).
pub trait CaseMap {
    /// Upper-cases one code unit.
    fn upper(&self, c: u32) -> u32;
    /// Lower-cases one code unit.
    fn lower(&self, c: u32) -> u32;
}

/// ASCII-only case mapping (the `C` locale).
#[derive(Clone, Copy, Debug, Default)]
pub struct AsciiCase;

impl CaseMap for AsciiCase {
    fn upper(&self, c: u32) -> u32 {
        if (u32::from(b'a')..=u32::from(b'z')).contains(&c) {
            c - 32
        } else {
            c
        }
    }

    fn lower(&self, c: u32) -> u32 {
        if (u32::from(b'A')..=u32::from(b'Z')).contains(&c) {
            c + 32
        } else {
            c
        }
    }
}

// ── The LC_TIME view ─────────────────────────────────────────────────────────

/// One era of an `LC_TIME` locale (`struct era_entry`).
#[derive(Clone, Copy, Debug)]
pub struct Era {
    /// `'+'` or `'-'` as a code point.
    pub direction: u32,
    /// Offset of the first year of the era.
    pub offset: i32,
    /// Start date (`tm_year`, `tm_mon`, `tm_mday`).
    pub start_date: [i32; 3],
    /// Stop date (`tm_year`, `tm_mon`, `tm_mday`).
    pub stop_date: [i32; 3],
    /// `+1` if years count up inside the era, `-1` if down.
    pub absolute_direction: i32,
    /// Era name (`%EC`).
    pub name: Str<'static>,
    /// Era year format (`%EY`).
    pub format: Str<'static>,
}

/// `LC_TIME` data of one locale: a compiled file, or the built-in fallback.
#[derive(Clone, Copy)]
pub struct TimeLocale {
    file: Option<LocFile>,
    data: &'static LocaleTimeData,
    lang: LangId,
}

impl core::fmt::Debug for TimeLocale {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TimeLocale")
            .field("has_file", &self.file.is_some())
            .field("lang", &self.lang)
            .finish()
    }
}

impl TimeLocale {
    /// The `C` locale.
    pub const C: TimeLocale = TimeLocale {
        file: None,
        data: &LOCALE_TIME_EN,
        lang: LangId::C,
    };

    /// The built-in tables of `lang` (used when a locale has no compiled file).
    pub fn builtin(lang: LangId) -> Self {
        Self {
            file: None,
            data: get_locale_time_data(lang),
            lang,
        }
    }

    /// A locale backed by a compiled `LC_TIME` file; `lang` selects the built-in
    /// tables for items a short file does not provide.
    pub fn with_file(file: Option<LocFile>, lang: LangId) -> Self {
        Self {
            file,
            data: get_locale_time_data(lang),
            lang,
        }
    }

    fn item(&self, narrow: usize, wide: usize, w: bool) -> Option<Str<'static>> {
        let f = self.file.as_ref()?;
        if w {
            f.wstring(wide).map(Str::Wide)
        } else {
            f.string(narrow).map(Str::Narrow)
        }
    }

    /// Abbreviated weekday `i` (`0..=6`).
    pub fn abday(&self, i: usize, w: bool) -> Str<'static> {
        self.item(I_ABDAY + i, I_WABDAY + i, w)
            .unwrap_or(Str::Narrow(self.data.abday[i]))
    }

    /// Full weekday `i`.
    pub fn day(&self, i: usize, w: bool) -> Str<'static> {
        self.item(I_DAY + i, I_WDAY + i, w)
            .unwrap_or(Str::Narrow(self.data.day[i]))
    }

    /// Abbreviated month `i` (`0..=11`).
    pub fn abmon(&self, i: usize, w: bool) -> Str<'static> {
        self.item(I_ABMON + i, I_WABMON + i, w)
            .unwrap_or(Str::Narrow(self.data.abmon[i]))
    }

    /// Full month `i`.
    pub fn mon(&self, i: usize, w: bool) -> Str<'static> {
        self.item(I_MON + i, I_WMON + i, w)
            .unwrap_or(Str::Narrow(self.data.mon[i]))
    }

    /// Stand-alone (`%OB`) full month `i`.
    pub fn altmon(&self, i: usize, w: bool) -> Str<'static> {
        self.item(I_ALTMON + i, I_WALTMON + i, w)
            .unwrap_or_else(|| {
                if self.file.is_some() {
                    self.mon(i, w)
                } else {
                    Str::Narrow(self.data.mon_nom.map_or(self.data.mon[i], |n| n[i]))
                }
            })
    }

    /// Stand-alone (`%Ob`) abbreviated month `i`.
    pub fn abaltmon(&self, i: usize, w: bool) -> Str<'static> {
        self.item(I_ABALTMON + i, I_WABALTMON + i, w)
            .unwrap_or_else(|| {
                if self.file.is_some() {
                    self.abmon(i, w)
                } else {
                    Str::Narrow(self.data.abmon_nom.map_or(self.data.abmon[i], |n| n[i]))
                }
            })
    }

    /// `AM`/`PM` string.
    pub fn ampm(&self, pm: bool, w: bool) -> Str<'static> {
        let (n, wi) = if pm { (I_PM, I_WPM) } else { (I_AM, I_WAM) };
        self.item(n, wi, w).unwrap_or(Str::Narrow(if pm {
            self.data.pm_str
        } else {
            self.data.am_str
        }))
    }

    /// `D_T_FMT`.
    pub fn d_t_fmt(&self, w: bool) -> Str<'static> {
        self.item(I_D_T_FMT, I_WD_T_FMT, w)
            .unwrap_or(Str::Narrow(C_D_T_FMT))
    }

    /// `D_FMT`.
    pub fn d_fmt(&self, w: bool) -> Str<'static> {
        self.item(I_D_FMT, I_WD_FMT, w)
            .unwrap_or(Str::Narrow(C_D_FMT))
    }

    /// `T_FMT`.
    pub fn t_fmt(&self, w: bool) -> Str<'static> {
        self.item(I_T_FMT, I_WT_FMT, w)
            .unwrap_or(Str::Narrow(C_T_FMT))
    }

    /// `T_FMT_AMPM` (empty when the locale has no 12-hour format).
    pub fn t_fmt_ampm(&self, w: bool) -> Str<'static> {
        self.item(I_T_FMT_AMPM, I_WT_FMT_AMPM, w)
            .unwrap_or(Str::Narrow(C_T_FMT_AMPM))
    }

    /// `ERA_D_T_FMT` (empty when absent).
    pub fn era_d_t_fmt(&self, w: bool) -> Str<'static> {
        self.item(I_ERA_D_T_FMT, I_WERA_D_T_FMT, w)
            .unwrap_or(Str::EMPTY)
    }

    /// `ERA_D_FMT` (empty when absent).
    pub fn era_d_fmt(&self, w: bool) -> Str<'static> {
        self.item(I_ERA_D_FMT, I_WERA_D_FMT, w)
            .unwrap_or(Str::EMPTY)
    }

    /// `ERA_T_FMT` (empty when absent).
    pub fn era_t_fmt(&self, w: bool) -> Str<'static> {
        self.item(I_ERA_T_FMT, I_WERA_T_FMT, w)
            .unwrap_or(Str::EMPTY)
    }

    /// Alternative digits string `number` (`0..=99`), if the locale defines one
    /// (`_nl_get_alt_digit`).
    pub fn alt_digit(&self, number: usize, w: bool) -> Option<Str<'static>> {
        if number >= 100 {
            return None;
        }
        let f = self.file.as_ref()?;
        if w {
            let blob = f.tail(I_WALT_DIGITS)?;
            if Str::Wide(blob).at(0) == 0 {
                return None;
            }
            let mut pos = 0usize;
            for _ in 0..number {
                pos += wide_len(blob.get(pos..)?)? + 4;
            }
            let rest = blob.get(pos..)?;
            let n = wide_len(rest)?;
            Some(Str::Wide(&rest[..n]))
        } else {
            let blob = f.tail(I_ALT_DIGITS)?;
            if *blob.first()? == 0 {
                return None;
            }
            let mut pos = 0usize;
            for _ in 0..number {
                pos += blob.get(pos..)?.iter().position(|&b| b == 0)? + 1;
            }
            let rest = blob.get(pos..)?;
            let n = rest.iter().position(|&b| b == 0)?;
            Some(Str::Narrow(&rest[..n]))
        }
    }

    /// Parses the longest alternative-digit string at the start of `input`
    /// (`_nl_parse_alt_digit`): `(value, consumed)`.
    pub fn parse_alt_digit(&self, input: &[u8]) -> Option<(usize, usize)> {
        let f = self.file.as_ref()?;
        let blob = f.tail(I_ALT_DIGITS)?;
        if *blob.first()? == 0 {
            return None;
        }
        let mut pos = 0usize;
        let mut best: Option<(usize, usize)> = None;
        for cnt in 0..100usize {
            let rest = blob.get(pos..)?;
            let len = rest.iter().position(|&b| b == 0)?;
            if len > best.map_or(0, |(_, l)| l) && input.starts_with(&rest[..len]) {
                best = Some((cnt, len));
            }
            pos += len + 1;
        }
        best
    }

    /// Number of era entries.
    pub fn num_eras(&self) -> usize {
        self.file
            .as_ref()
            .and_then(|f| f.word(I_ERA_NUM))
            .map_or(0, |n| (n as usize).min(MAX_ERAS))
    }

    /// Era entry `cnt` (narrow or wide strings per `w`).
    pub fn era(&self, cnt: usize, w: bool) -> Option<Era> {
        if cnt >= self.num_eras() {
            return None;
        }
        let blob = self.file.as_ref()?.tail(I_ERA_ENTRIES)?;
        let mut pos = 0usize;
        for k in 0..=cnt {
            let nums = blob.get(pos..pos.checked_add(32)?)?;
            let word = |n: usize| -> Option<u32> {
                Some(u32::from_ne_bytes(
                    nums.get(n * 4..n * 4 + 4)?.try_into().ok()?,
                ))
            };
            pos += 32;
            let nlen = blob.get(pos..)?.iter().position(|&b| b == 0)?;
            let name = &blob[pos..pos + nlen];
            pos += nlen + 1;
            let flen = blob.get(pos..)?.iter().position(|&b| b == 0)?;
            let format = &blob[pos..pos + flen];
            pos += flen + 1;
            pos = (pos + 3) & !3;
            let mut wn = 0usize;
            while Str::Wide(blob.get(pos + wn..)?).at(0) != 0 {
                wn += 4;
            }
            let wname = &blob[pos..pos + wn];
            pos += wn + 4;
            let mut wf = 0usize;
            while Str::Wide(blob.get(pos + wf..)?).at(0) != 0 {
                wf += 4;
            }
            let wformat = &blob[pos..pos + wf];
            pos += wf + 4;
            if k == cnt {
                let direction = word(0)?;
                let start_date = [word(2)? as i32, word(3)? as i32, word(4)? as i32];
                let stop_date = [word(5)? as i32, word(6)? as i32, word(7)? as i32];
                let ascending = era_date_le(start_date, stop_date);
                let plus = direction == u32::from(b'+');
                let absolute_direction = if ascending == plus { 1 } else { -1 };
                let (name, format) = if w {
                    (Str::Wide(wname), Str::Wide(wformat))
                } else {
                    (Str::Narrow(name), Str::Narrow(format))
                };
                return Some(Era {
                    direction,
                    offset: word(1)? as i32,
                    start_date,
                    stop_date,
                    absolute_direction,
                    name,
                    format,
                });
            }
        }
        None
    }

    /// The era containing `t`'s date (`_nl_get_era_entry`).
    pub fn era_for(&self, t: &tm, w: bool) -> Option<Era> {
        let tdate = [t.tm_year, t.tm_mon, t.tm_mday];
        (0..self.num_eras()).find_map(|cnt| {
            let e = self.era(cnt, w)?;
            let inside = (era_date_le(e.start_date, tdate) && era_date_le(tdate, e.stop_date))
                || (era_date_le(e.stop_date, tdate) && era_date_le(tdate, e.start_date));
            inside.then_some(e)
        })
    }

    /// Era-year text for locales without a compiled file (the built-in Japanese and
    /// Chinese calendars): `(era name bytes, year in era, "first year" form)`.
    fn builtin_era_year(&self, t: &tm) -> Option<(&'static [u8], i64, bool)> {
        let year = i64::from(t.tm_year) + 1900;
        let mon = i64::from(t.tm_mon) + 1;
        let day = i64::from(t.tm_mday);
        match self.lang {
            LangId::Ja => {
                let on_or_after = |y: i64, m: i64, d: i64| (year, mon, day) >= (y, m, d);
                let (name, era_year): (&'static [u8], i64) = if on_or_after(2019, 5, 1) {
                    (b"\xe4\xbb\xa4\xe5\x92\x8c", year - 2018)
                } else if on_or_after(1989, 1, 8) {
                    (b"\xe5\xb9\xb3\xe6\x88\x90", year - 1988)
                } else if on_or_after(1926, 12, 25) {
                    (b"\xe6\x98\xad\xe5\x92\x8c", year - 1925)
                } else if on_or_after(1912, 7, 30) {
                    (b"\xe5\xa4\xa7\xe6\xad\xa3", year - 1911)
                } else {
                    (b"\xe6\x98\x8e\xe6\xb2\xbb", year - 1867)
                };
                Some((name, era_year, era_year == 1))
            }
            LangId::Zh => {
                if year >= 1912 {
                    Some((b"\xe6\xb0\x91\xe5\x9c\x8b", year - 1911, year == 1912))
                } else {
                    Some((b"\xe6\xb0\x91\xe5\x89\x8d", 1912 - year, false))
                }
            }
            _ => None,
        }
    }
}

impl Str<'static> {
    /// The empty string.
    pub const EMPTY: Str<'static> = Str::Narrow(b"");
}

/// Byte length of the wide string at the start of `b` (up to its zero unit).
fn wide_len(b: &[u8]) -> Option<usize> {
    let mut n = 0usize;
    loop {
        if b.get(n..n.checked_add(4)?)? == [0u8; 4] {
            return Some(n);
        }
        n += 4;
    }
}

/// `ERA_DATE_CMP (a, b)`: `a <= b` in `(year, month, day)` order.
fn era_date_le(a: [i32; 3], b: [i32; 3]) -> bool {
    a[0] < b[0] || (a[0] == b[0] && (a[1] < b[1] || (a[1] == b[1] && a[2] <= b[2])))
}

// ── strftime ─────────────────────────────────────────────────────────────────

/// An output code unit (`char` for `strftime`, `wchar_t` for `wcsftime`).
pub trait Unit: Copy {
    /// Converts from a code point/unit value.
    fn from_u32(v: u32) -> Self;
    /// The code point/unit value.
    fn to_u32(self) -> u32;
}

impl Unit for u8 {
    fn from_u32(v: u32) -> Self {
        v as u8
    }

    fn to_u32(self) -> u32 {
        u32::from(self)
    }
}

impl Unit for i32 {
    fn from_u32(v: u32) -> Self {
        v as i32
    }

    fn to_u32(self) -> u32 {
        self as u32
    }
}

#[derive(Clone, Copy)]
struct Case {
    up: bool,
    low: bool,
}

struct Ctx<'a> {
    t: &'a tm,
    loc: &'a TimeLocale,
    zone: Option<Str<'a>>,
    case: &'a dyn CaseMap,
    wide: bool,
}

struct Out<'o, U: Unit> {
    buf: Option<&'o mut [U]>,
    i: usize,
    max: usize,
}

impl<U: Unit> Out<'_, U> {
    fn room(&self) -> usize {
        self.max.saturating_sub(self.i)
    }

    fn put(&mut self, at: usize, v: u32) {
        if let Some(b) = self.buf.as_deref_mut()
            && let Some(slot) = b.get_mut(at)
        {
            *slot = U::from_u32(v);
        }
    }

    fn fill(&mut self, n: usize, v: u32) {
        if self.buf.is_some() {
            for k in 0..n {
                self.put(self.i + k, v);
            }
        }
        self.i += n;
    }

    /// glibc's `add (n, ...)` for copying `s` with GNU width padding and case change.
    fn cpy(&mut self, cx: &Ctx<'_>, s: Str<'_>, width: i64, pad: u8, case: Case) -> Option<()> {
        let n = s.len();
        let delta = if width < 0 || (width as u64) < n as u64 {
            0
        } else {
            usize::try_from(width).ok()? - n
        };
        let incr = n.checked_add(delta)?;
        if incr >= self.room() {
            return None;
        }
        if self.buf.is_some() {
            let padc = if pad == b'0' { b'0' } else { b' ' };
            for k in 0..delta {
                self.put(self.i + k, u32::from(padc));
            }
            for k in 0..n {
                let mut c = s.at(k);
                if case.low {
                    c = cx.case.lower(c);
                } else if case.up {
                    c = cx.case.upper(c);
                }
                self.put(self.i + delta + k, c);
            }
        }
        self.i += incr;
        Some(())
    }

    fn cpy_ch(&mut self, cx: &Ctx<'_>, c: u8, width: i64, pad: u8, case: Case) -> Option<()> {
        let one = [c];
        self.cpy(cx, Str::Narrow(&one), width, pad, case)
    }

    /// `do_number_sign_and_padding` plus the final copy.
    ///
    /// `force_sign`: emit `+` for non-negative values (glibc `%+` / ISO year rules).
    #[allow(clippy::too_many_arguments)]
    fn emit_digits(
        &mut self,
        cx: &Ctx<'_>,
        negative: bool,
        force_sign: bool,
        digs: &[u8],
        digits: i64,
        pad: u8,
        mut width: i64,
        case: Case,
    ) -> Option<()> {
        let signed = negative || force_sign;
        let mut sign_pending = signed;
        let sign_byte = if negative { b'-' } else { b'+' };
        let total = digs.len() as i64 + i64::from(signed);
        let zero_pad = pad == b'0' || pad == b'+';
        if pad != b'-' {
            let padding = digits - total;
            if padding > 0 {
                let padding_u = usize::try_from(padding).ok()?;
                if pad == b'_' {
                    if padding_u >= self.room() {
                        return None;
                    }
                    self.fill(padding_u, u32::from(b' '));
                    width = if width > padding { width - padding } else { 0 };
                } else if zero_pad {
                    if usize::try_from(digits).ok()? >= self.room() {
                        return None;
                    }
                    if sign_pending {
                        self.put(self.i, u32::from(sign_byte));
                        self.i += 1;
                        sign_pending = false;
                    }
                    self.fill(padding_u, u32::from(b'0'));
                    width = 0;
                }
            }
        }
        let mut tmp = [0u8; 40];
        let mut n = 0usize;
        if sign_pending {
            tmp[n] = sign_byte;
            n += 1;
        }
        let take = digs.len().min(tmp.len() - n);
        tmp[n..n + take].copy_from_slice(&digs[..take]);
        n += take;
        self.cpy(cx, Str::Narrow(&tmp[..n]), width, pad, case)
    }

    /// `do_number_spacepad`/`do_number`: formats `value` with at least `digits` digits.
    #[allow(clippy::too_many_arguments)]
    fn number(
        &mut self,
        cx: &Ctx<'_>,
        modifier: u8,
        d: i64,
        value: i64,
        spacepad: bool,
        mut pad: u8,
        width: i64,
        case: Case,
    ) -> Option<()> {
        let digits = d.max(width);
        if spacepad && pad != b'0' && pad != b'-' && pad != b'+' {
            pad = b'_';
        } else if pad == 0 {
            // Numeric fields default to zero-pad (`%H` → `05`, not `5`).
            pad = b'0';
        }
        if modifier == b'O'
            && value >= 0
            && let Some(alt) = cx.loc.alt_digit(value as usize, cx.wide)
            && !alt.is_empty()
        {
            return self.cpy(cx, alt, width, pad, case);
        }
        let mut rev = [0u8; 24];
        let mut n = 0usize;
        let mut u = value.unsigned_abs();
        loop {
            rev[n] = b'0' + (u % 10) as u8;
            n += 1;
            u /= 10;
            if u == 0 {
                break;
            }
        }
        rev[..n].reverse();
        // `%+`: force `+` when the field width leaves room for a sign digit.
        let force_sign = pad == b'+' && value >= 0 && width > n as i64;
        self.emit_digits(
            cx,
            value < 0,
            force_sign,
            &rev[..n],
            digits,
            pad,
            width,
            case,
        )
    }

    /// glibc year/`%F` year field: default like `%+4Y` (min width 4; sign when
    /// year is outside `0..=9999`, or `%+N` width demands an explicit `+`).
    #[allow(clippy::too_many_arguments)]
    fn number_year(
        &mut self,
        cx: &Ctx<'_>,
        modifier: u8,
        value: i64,
        mut pad: u8,
        width: i64,
        case: Case,
    ) -> Option<()> {
        // Default `%Y` behaves like zero-padded width-4 with a sign only when
        // the year is outside `0..=9999`. Explicit `%+N` also signs when width
        // leaves room for `+`. An explicit `0`/`_`/`-` pad suppresses the
        // automatic out-of-range `+` (`%05Y` on year 10009 → `10009`).
        let explicit_plus = pad == b'+';
        let default_pad = pad == 0;
        if pad == 0 || pad == b'+' {
            pad = b'+';
        }
        // Explicit width replaces the default 4; do not force `.max(4)` so
        // `%02Y` can yield `00`.
        let effective_width = if width < 0 { 4 } else { width };
        let min_digits = effective_width;
        if modifier == b'O'
            && value >= 0
            && let Some(alt) = cx.loc.alt_digit(value as usize, cx.wide)
            && !alt.is_empty()
        {
            return self.cpy(cx, alt, effective_width, pad, case);
        }
        let mut rev = [0u8; 24];
        let mut n = 0usize;
        let mut u = value.unsigned_abs();
        loop {
            rev[n] = b'0' + (u % 10) as u8;
            n += 1;
            u /= 10;
            if u == 0 {
                break;
            }
        }
        rev[..n].reverse();
        let outside = !(0..=9999).contains(&value);
        let force_sign = value >= 0
            && ((outside && (default_pad || explicit_plus))
                || (explicit_plus && effective_width > n as i64));
        self.emit_digits(
            cx,
            value < 0,
            force_sign,
            &rev[..n],
            min_digits,
            pad,
            effective_width,
            case,
        )
    }

    /// `subformat:`.
    fn subformat(
        &mut self,
        cx: &Ctx<'_>,
        sub: Str<'_>,
        yr_spec: u8,
        width: i64,
        pad: u8,
        case: Case,
    ) -> Option<()> {
        let len = run::<U>(cx, sub, None, yr_spec)?;
        // glibc `%+N` on a composite field (`%F`): if width exceeds the body,
        // emit a leading `+` then zero-pad (ISO extended year style).
        let plus_pad = pad == b'+';
        let need_plus = plus_pad && width > len as i64;
        let body_with_sign = len + usize::from(need_plus);
        let delta = if width < 0 || (width as u64) < body_with_sign as u64 {
            0
        } else {
            usize::try_from(width).ok()? - body_with_sign
        };
        let incr = body_with_sign.checked_add(delta)?;
        if incr >= self.room() {
            return None;
        }
        let start = self.i;
        if self.buf.is_some() {
            if need_plus {
                self.put(self.i, u32::from(b'+'));
                self.i += 1;
            }
            let padc = if pad == b'0' || plus_pad { b'0' } else { b' ' };
            for k in 0..delta {
                self.put(self.i + k, u32::from(padc));
            }
        } else if need_plus {
            self.i += 1;
        }
        self.i += delta;
        if let Some(b) = self.buf.as_deref_mut() {
            let at = self.i;
            run::<U>(cx, sub, Some(&mut b[at..]), yr_spec)?;
        }
        self.i += len;
        if case.up
            && let Some(b) = self.buf.as_deref_mut()
        {
            for slot in b[start..self.i].iter_mut() {
                *slot = U::from_u32(cx.case.upper(slot.to_u32()));
            }
        }
        Some(())
    }
}

fn isleap(y: i32) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

/// `iso_week_days`.
fn iso_week_days(yday: i32, wday: i32) -> i32 {
    let big = (366 / 7 + 2) * 7;
    yday.wrapping_sub((yday.wrapping_sub(wday).wrapping_add(4 + big)) % 7)
        .wrapping_add(4 - 1)
}

/// The `__strftime_internal` body: formats `cx.t` per `fmt` into `buf` (when present;
/// otherwise only counts) and returns the number of units produced, or `None` when the
/// result does not fit (glibc returns `0`).
fn run<U: Unit>(
    cx: &Ctx<'_>,
    fmt: Str<'_>,
    buf: Option<&mut [U]>,
    yr_spec_in: u8,
) -> Option<usize> {
    let max = buf.as_ref().map_or(usize::MAX, |b| b.len());
    let mut out = Out { buf, i: 0, max };
    let t = cx.t;
    let w = cx.wide;
    let mut hour12 = t.tm_hour;
    if hour12 > 12 {
        hour12 -= 12;
    } else if hour12 == 0 {
        hour12 = 12;
    }
    let flen = fmt.len();
    let mut f = 0usize;
    while f < flen {
        let ch = fmt.at(f);
        if ch != u32::from(b'%') {
            let one = [ch as i32];
            out.cpy(
                cx,
                Str::Units(&one),
                -1,
                0,
                Case {
                    up: false,
                    low: false,
                },
            )?;
            f += 1;
            continue;
        }
        let pct = f;
        let mut pad = 0u8;
        let mut to_up = false;
        let mut to_low = false;
        let mut change_case = false;
        let mut yr_spec = yr_spec_in;
        loop {
            f += 1;
            match fmt.at(f) {
                c if c == u32::from(b'_')
                    || c == u32::from(b'-')
                    || c == u32::from(b'0')
                    || c == u32::from(b'+') =>
                {
                    pad = c as u8;
                }
                c if c == u32::from(b'^') => to_up = true,
                c if c == u32::from(b'#') => change_case = true,
                _ => break,
            }
        }
        let mut width: i64 = -1;
        let is_digit = |c: u32| (u32::from(b'0')..=u32::from(b'9')).contains(&c);
        if is_digit(fmt.at(f)) {
            width = 0;
            while is_digit(fmt.at(f)) {
                let d = i64::from(fmt.at(f) - u32::from(b'0'));
                width = if width > i64::from(i32::MAX) / 10
                    || (width == i64::from(i32::MAX) / 10 && d > i64::from(i32::MAX) % 10)
                {
                    i64::from(i32::MAX)
                } else {
                    width * 10 + d
                };
                f += 1;
            }
        }
        let mut modifier = 0u8;
        if fmt.at(f) == u32::from(b'E') || fmt.at(f) == u32::from(b'O') {
            modifier = fmt.at(f) as u8;
            f += 1;
        }
        let format_char = fmt.at(f);
        let fc = if format_char < 128 {
            format_char as u8
        } else {
            1
        };
        let at_end = f >= flen;
        macro_rules! cs {
            () => {
                Case {
                    up: to_up,
                    low: to_low,
                }
            };
        }
        macro_rules! number {
            ($d:expr, $v:expr) => {
                out.number(cx, modifier, $d, i64::from($v), false, pad, width, cs!())?
            };
        }
        macro_rules! number_sp {
            ($d:expr, $v:expr) => {
                out.number(cx, modifier, $d, i64::from($v), true, pad, width, cs!())?
            };
        }
        let mut bad = at_end;
        // Use wrapping i32 only for fields that stay in-range; `%Y` / `%F` /
        // `%G` / `%C` use the i64 year so `tm_year == INT_MAX` formats as
        // `INT_MAX + 1900` rather than wrapping to a negative value.
        let year_i32 = t.tm_year.wrapping_add(1900);
        let year_i64 = i64::from(t.tm_year) + 1900;
        if !at_end {
            match fc {
                b'%' => {
                    if modifier != 0 {
                        bad = true;
                    } else {
                        out.cpy_ch(cx, b'%', width, pad, cs!())?;
                    }
                }
                b'a' | b'A' => {
                    if modifier != 0 {
                        bad = true;
                    } else {
                        if change_case {
                            to_up = true;
                            to_low = false;
                        }
                        let s = if (0..=6).contains(&t.tm_wday) {
                            let i = t.tm_wday as usize;
                            if fc == b'a' {
                                cx.loc.abday(i, w)
                            } else {
                                cx.loc.day(i, w)
                            }
                        } else {
                            Str::Narrow(b"?")
                        };
                        out.cpy(cx, s, width, pad, cs!())?;
                    }
                }
                b'b' | b'h' | b'B' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        if change_case {
                            to_up = true;
                            to_low = false;
                        }
                        let s = if (0..=11).contains(&t.tm_mon) {
                            let i = t.tm_mon as usize;
                            match (fc == b'B', modifier == b'O') {
                                (false, false) => cx.loc.abmon(i, w),
                                (false, true) => cx.loc.abaltmon(i, w),
                                (true, false) => cx.loc.mon(i, w),
                                (true, true) => cx.loc.altmon(i, w),
                            }
                        } else {
                            Str::Narrow(b"?")
                        };
                        out.cpy(cx, s, width, pad, cs!())?;
                    }
                }
                b'c' => {
                    if modifier == b'O' {
                        bad = true;
                    } else {
                        let era = cx.loc.era_d_t_fmt(w);
                        let sub = if modifier == b'E' && !era.is_empty() {
                            era
                        } else {
                            cx.loc.d_t_fmt(w)
                        };
                        out.subformat(cx, sub, yr_spec, width, pad, cs!())?;
                    }
                }
                b'C' => {
                    if modifier == b'E'
                        && let Some(era) = cx.loc.era_for(t, w)
                    {
                        out.cpy(cx, era.name, width, pad, cs!())?;
                    } else if modifier == b'E'
                        && cx.loc.file.is_none()
                        && !w
                        && let Some((name, _, _)) = cx.loc.builtin_era_year(t)
                    {
                        out.cpy(cx, Str::Narrow(name), width, pad, cs!())?;
                    } else {
                        let c = year_i64 / 100 - i64::from(year_i64 % 100 < 0);
                        // Century defaults to width 2; an explicit width is
                        // honoured as-is (`%01C` → `0`, not `00`).
                        let wdig = if width < 0 { 2 } else { width };
                        let c_pad = if pad == 0 { b'0' } else { pad };
                        out.number(cx, modifier, wdig, c, false, c_pad, width, cs!())?;
                    }
                }
                b'x' => {
                    if modifier == b'O' {
                        bad = true;
                    } else {
                        let era = cx.loc.era_d_fmt(w);
                        let sub = if modifier == b'E' && !era.is_empty() {
                            era
                        } else {
                            cx.loc.d_fmt(w)
                        };
                        out.subformat(cx, sub, yr_spec, width, pad, cs!())?;
                    }
                }
                b'D' => {
                    if modifier != 0 {
                        bad = true;
                    } else {
                        out.subformat(cx, Str::Narrow(b"%m/%d/%y"), yr_spec, width, pad, cs!())?;
                    }
                }
                b'd' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number!(2, t.tm_mday);
                    }
                }
                b'e' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number_sp!(2, t.tm_mday);
                    }
                }
                b'F' => {
                    if modifier != 0 {
                        bad = true;
                    } else {
                        // `%F` ≡ `%Y-%m-%d`, but pad/width apply to the year
                        // only (glibc). Reserve 6 columns for `-MM-DD`.
                        let year_width = if width < 0 { -1 } else { (width - 6).max(1) };
                        out.number_year(cx, 0, year_i64, pad, year_width, cs!())?;
                        out.cpy(cx, Str::Narrow(b"-"), -1, 0, cs!())?;
                        out.number(
                            cx,
                            0,
                            2,
                            i64::from(t.tm_mon.wrapping_add(1)),
                            false,
                            b'0',
                            -1,
                            cs!(),
                        )?;
                        out.cpy(cx, Str::Narrow(b"-"), -1, 0, cs!())?;
                        out.number(cx, 0, 2, i64::from(t.tm_mday), false, b'0', -1, cs!())?;
                    }
                }
                b'H' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number!(2, t.tm_hour);
                    }
                }
                b'I' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number!(2, hour12);
                    }
                }
                b'k' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number_sp!(2, t.tm_hour);
                    }
                }
                b'l' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number_sp!(2, hour12);
                    }
                }
                b'j' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number!(3, t.tm_yday.wrapping_add(1));
                    }
                }
                b'M' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number!(2, t.tm_min);
                    }
                }
                b'm' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number!(2, t.tm_mon.wrapping_add(1));
                    }
                }
                b'n' => out.cpy_ch(cx, b'\n', width, pad, cs!())?,
                b'P' | b'p' => {
                    if fc == b'P' {
                        to_low = true;
                    }
                    if change_case {
                        to_up = false;
                        to_low = true;
                    }
                    out.cpy(cx, cx.loc.ampm(t.tm_hour > 11, w), width, pad, cs!())?;
                }
                b'R' => {
                    out.subformat(cx, Str::Narrow(b"%H:%M"), yr_spec, width, pad, cs!())?;
                }
                b'r' => {
                    let ampm = cx.loc.t_fmt_ampm(w);
                    let sub = if ampm.is_empty() {
                        Str::Narrow(b"%I:%M:%S %p")
                    } else {
                        ampm
                    };
                    out.subformat(cx, sub, yr_spec, width, pad, cs!())?;
                }
                b'S' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number!(2, t.tm_sec);
                    }
                }
                b's' => {
                    let mut copy = *t;
                    let epoch = tm_to_epoch_i64(&mut copy);
                    let mut rev = [0u8; 24];
                    let mut n = 0usize;
                    let mut u = epoch.unsigned_abs();
                    loop {
                        rev[n] = b'0' + (u % 10) as u8;
                        n += 1;
                        u /= 10;
                        if u == 0 {
                            break;
                        }
                    }
                    rev[..n].reverse();
                    out.emit_digits(cx, epoch < 0, false, &rev[..n], 1, pad, width, cs!())?;
                }
                b'X' => {
                    if modifier == b'O' {
                        bad = true;
                    } else {
                        let era = cx.loc.era_t_fmt(w);
                        let sub = if modifier == b'E' && !era.is_empty() {
                            era
                        } else {
                            cx.loc.t_fmt(w)
                        };
                        out.subformat(cx, sub, yr_spec, width, pad, cs!())?;
                    }
                }
                b'T' => {
                    out.subformat(cx, Str::Narrow(b"%H:%M:%S"), yr_spec, width, pad, cs!())?;
                }
                b't' => out.cpy_ch(cx, b'\t', width, pad, cs!())?,
                b'u' => number!(1, (t.tm_wday.wrapping_sub(1).wrapping_add(7)) % 7 + 1),
                b'U' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number!(2, t.tm_yday.wrapping_sub(t.tm_wday).wrapping_add(7) / 7);
                    }
                }
                b'V' | b'g' | b'G' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        let mut iso_year = year_i32;
                        let mut days = iso_week_days(t.tm_yday, t.tm_wday);
                        if days < 0 {
                            iso_year = iso_year.wrapping_sub(1);
                            days = iso_week_days(
                                t.tm_yday.wrapping_add(365 + i32::from(isleap(iso_year))),
                                t.tm_wday,
                            );
                        } else {
                            let d = iso_week_days(
                                t.tm_yday.wrapping_sub(365 + i32::from(isleap(iso_year))),
                                t.tm_wday,
                            );
                            if d >= 0 {
                                iso_year = iso_year.wrapping_add(1);
                                days = d;
                            }
                        }
                        match fc {
                            b'g' => number!(2, (iso_year % 100 + 100) % 100),
                            b'G' => {
                                out.number_year(
                                    cx,
                                    modifier,
                                    i64::from(iso_year),
                                    pad,
                                    width,
                                    cs!(),
                                )?;
                            }
                            _ => number!(2, days / 7 + 1),
                        }
                    }
                }
                b'W' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number!(
                            2,
                            t.tm_yday
                                .wrapping_sub(t.tm_wday.wrapping_sub(1).wrapping_add(7) % 7)
                                .wrapping_add(7)
                                / 7
                        );
                    }
                }
                b'w' => {
                    if modifier == b'E' {
                        bad = true;
                    } else {
                        number!(1, t.tm_wday);
                    }
                }
                b'Y' => {
                    if modifier == b'E' {
                        if let Some(era) = cx.loc.era_for(t, w) {
                            if pad != 0 {
                                yr_spec = pad;
                            }
                            out.subformat(cx, era.format, yr_spec, width, pad, cs!())?;
                            f += 1;
                            continue;
                        }
                        if cx.loc.file.is_none()
                            && !w
                            && let Some((name, era_year, first)) = cx.loc.builtin_era_year(t)
                        {
                            out.cpy(cx, Str::Narrow(name), -1, 0, cs!())?;
                            if first {
                                out.cpy(
                                    cx,
                                    Str::Narrow(b"\xe5\x85\x83\xe5\xb9\xb4"),
                                    -1,
                                    0,
                                    cs!(),
                                )?;
                            } else {
                                out.number(cx, 0, 2, era_year, false, pad, width, cs!())?;
                                out.cpy(cx, Str::Narrow(b"\xe5\xb9\xb4"), -1, 0, cs!())?;
                            }
                            f += 1;
                            continue;
                        }
                    }
                    if modifier == b'O' {
                        bad = true;
                    } else {
                        out.number_year(cx, modifier, year_i64, pad, width, cs!())?;
                    }
                }
                b'y' => {
                    if modifier == b'E'
                        && let Some(era) = cx.loc.era_for(t, w)
                    {
                        let delta = t.tm_year.wrapping_sub(era.start_date[0]);
                        if yr_spec != 0 {
                            pad = yr_spec;
                        }
                        number!(
                            2,
                            era.offset
                                .wrapping_add(delta.wrapping_mul(era.absolute_direction))
                        );
                    } else {
                        number!(2, (t.tm_year % 100 + 100) % 100);
                    }
                }
                b'Z' => {
                    if change_case {
                        to_up = false;
                        to_low = true;
                    }
                    let zone = match cx.zone {
                        Some(z) => z,
                        None if t.tm_isdst > 1 => Str::Narrow(b"?"),
                        None => Str::EMPTY,
                    };
                    if w {
                        let want = if pad == b'-' || width < 0 {
                            0
                        } else {
                            usize::try_from(width).unwrap_or(usize::MAX)
                        };
                        let len = zone.len();
                        let incr = len.max(want);
                        if incr >= out.room() {
                            return None;
                        }
                        if out.buf.is_some() {
                            let delta = want.saturating_sub(len);
                            let padc = if pad == b'0' { b'0' } else { b' ' };
                            for k in 0..delta {
                                out.put(out.i + k, u32::from(padc));
                            }
                            for k in 0..len {
                                let mut c = zone.at(k);
                                if to_low {
                                    c = cx.case.lower(c);
                                } else if to_up {
                                    c = cx.case.upper(c);
                                }
                                out.put(out.i + delta + k, c);
                            }
                        }
                        out.i += incr;
                    } else {
                        out.cpy(cx, zone, width, pad, cs!())?;
                    }
                }
                b'z' => {
                    if t.tm_isdst >= 0 {
                        // glibc stores the offset in an `int`.
                        let mut diff = t.tm_gmtoff as i32;
                        if diff < 0 {
                            out.cpy_ch(cx, b'-', width, pad, cs!())?;
                            diff = diff.wrapping_neg();
                        } else {
                            out.cpy_ch(cx, b'+', width, pad, cs!())?;
                        }
                        diff /= 60;
                        number!(4, (diff / 60) * 100 + diff % 60);
                    }
                }
                _ => bad = true,
            }
        }
        if bad {
            let end = (f + 1).min(flen);
            out.cpy(cx, fmt.sub(pct, end), width, pad, cs!())?;
        }
        f += 1;
    }
    if out.buf.is_some() && max != 0 {
        let at = out.i;
        out.put(at, 0);
    }
    Some(out.i)
}

/// Formats `t` as `strftime_l` does into the narrow buffer `dst`, returning the
/// number of bytes written (excluding the NUL) or `0` when the result does not fit.
///
/// `zone` is the `%Z` abbreviation (`None`: `"?"` for `tm_isdst > 1`, else empty).
pub fn strftime_narrow(
    dst: &mut [u8],
    fmt: &[u8],
    t: &tm,
    zone: Option<&[u8]>,
    loc: &TimeLocale,
    case: &dyn CaseMap,
) -> usize {
    let cx = Ctx {
        t,
        loc,
        zone: zone.map(Str::Narrow),
        case,
        wide: false,
    };
    run::<u8>(&cx, Str::Narrow(fmt), Some(dst), 0).unwrap_or(0)
}

/// Formats `t` as `wcsftime_l` does into the wide buffer `dst`, returning the number
/// of wide characters written (excluding the NUL) or `0` when the result does not fit.
pub fn strftime_wide(
    dst: &mut [i32],
    fmt: &[i32],
    t: &tm,
    zone: Option<&[i32]>,
    loc: &TimeLocale,
    case: &dyn CaseMap,
) -> usize {
    let cx = Ctx {
        t,
        loc,
        zone: zone.map(Str::Units),
        case,
        wide: true,
    };
    run::<i32>(&cx, Str::Units(fmt), Some(dst), 0).unwrap_or(0)
}

// ── strptime ─────────────────────────────────────────────────────────────────

/// Whether the locale-specific or the built-in (C) names are in use
/// (`enum ptime_locale_status`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Decided {
    Not,
    Loc,
    Raw,
}

/// `struct __strptime_state`.
#[derive(Clone, Copy)]
struct PState {
    have_i: bool,
    have_wday: bool,
    have_yday: bool,
    have_mon: bool,
    have_mday: bool,
    have_uweek: bool,
    have_wweek: bool,
    is_pm: bool,
    want_century: bool,
    want_era: bool,
    want_xday: bool,
    decided: Decided,
    week_no: i32,
    century: i32,
    era_cnt: i32,
}

impl PState {
    fn new() -> Self {
        Self {
            have_i: false,
            have_wday: false,
            have_yday: false,
            have_mon: false,
            have_mday: false,
            have_uweek: false,
            have_wweek: false,
            is_pm: false,
            want_century: false,
            want_era: false,
            want_xday: false,
            decided: Decided::Not,
            week_no: 0,
            century: -1,
            era_cnt: -1,
        }
    }
}

/// Everything `strptime` needs from its environment.
pub struct StrptimeEnv<'a> {
    /// The `LC_TIME` locale.
    pub loc: &'a TimeLocale,
    /// Locale case folding (for case-insensitive name matching).
    pub case: &'a dyn CaseMap,
    /// `localtime_r` for `%s`.
    pub localtime: &'a dyn Fn(i64) -> Option<tm>,
}

const MON_YDAY: [[i32; 13]; 2] = [
    [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365],
    [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335, 366],
];

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn mon_yday(year: i32, mon: i32) -> i32 {
    let leap = usize::from(isleap(year));
    usize::try_from(mon)
        .ok()
        .and_then(|m| MON_YDAY[leap].get(m).copied())
        .unwrap_or(0)
}

/// `day_of_the_week`.
fn day_of_the_week(t: &mut tm) {
    let corr_year = 1900i32
        .wrapping_add(t.tm_year)
        .wrapping_sub(i32::from(t.tm_mon < 2));
    let q = corr_year / 4;
    let wday = (-473i32)
        .wrapping_add(365i32.wrapping_mul(t.tm_year.wrapping_sub(70)))
        .wrapping_add(q)
        .wrapping_sub(q / 25)
        .wrapping_add(i32::from(q % 25 < 0))
        .wrapping_add((q / 25) / 4)
        .wrapping_add(MON_YDAY[0].get(t.tm_mon as usize).copied().unwrap_or(0))
        .wrapping_add(t.tm_mday)
        .wrapping_sub(1);
    t.tm_wday = ((wday % 7) + 7) % 7;
}

/// `day_of_the_year`.
fn day_of_the_year(t: &mut tm) {
    t.tm_yday = mon_yday(1900i32.wrapping_add(t.tm_year), t.tm_mon).wrapping_add(t.tm_mday - 1);
}

/// `a > b` where `None` is the null pointer (smaller than everything).
fn gt(a: usize, b: Option<usize>) -> bool {
    b.is_none_or(|b| a > b)
}

struct Sp<'a> {
    env: &'a StrptimeEnv<'a>,
    input: &'a [u8],
}

impl Sp<'_> {
    fn byte(&self, i: usize) -> u8 {
        self.input.get(i).copied().unwrap_or(0)
    }

    /// `match_string (cs1, s2)`: case-insensitive prefix match; the new position.
    fn match_string(&self, cs: Str<'_>, rp: usize) -> Option<usize> {
        let len = cs.len();
        for k in 0..len {
            let a = cs.at(k);
            let b = u32::from(self.byte(rp + k));
            if a != b && self.env.case.lower(a) != self.env.case.lower(b) {
                return None;
            }
            if b == 0 {
                return None;
            }
        }
        Some(rp + len)
    }

    /// `get_number (from, to, n)`.
    fn get_number(&self, rp: &mut usize, from: usize, to: usize, n: usize) -> Option<usize> {
        let mut left = n as isize;
        let mut val = 0usize;
        while is_space(self.byte(*rp)) {
            *rp += 1;
        }
        if !self.byte(*rp).is_ascii_digit() {
            return None;
        }
        loop {
            val = val
                .wrapping_mul(10)
                .wrapping_add(usize::from(self.byte(*rp) - b'0'));
            *rp += 1;
            left -= 1;
            if !(left > 0 && val.wrapping_mul(10) <= to && self.byte(*rp).is_ascii_digit()) {
                break;
            }
        }
        if val < from || val > to {
            return None;
        }
        Some(val)
    }

    /// `get_alt_number (from, to, n)`.
    fn get_alt_number(
        &self,
        s: &mut PState,
        rp: &mut usize,
        from: usize,
        to: usize,
        n: usize,
    ) -> Option<usize> {
        if s.decided != Decided::Raw {
            let parsed = self
                .env
                .loc
                .parse_alt_digit(self.input.get(*rp..).unwrap_or(&[]));
            match parsed {
                Some((val, len)) => {
                    *rp += len;
                    if val < from || val > to {
                        return None;
                    }
                    return Some(val);
                }
                None => {
                    if s.decided == Decided::Loc {
                        return None;
                    }
                    s.decided = Decided::Loc;
                }
            }
        }
        self.get_number(rp, from, to, n)
    }

    /// `__strptime_internal`.
    fn internal(
        &self,
        rp0: usize,
        fmt: Str<'_>,
        tmp: &mut tm,
        statep: Option<&mut PState>,
    ) -> Option<usize> {
        let nested = statep.is_some();
        let mut s = statep.as_deref().copied().unwrap_or_else(PState::new);
        let mut tmv = *tmp;
        let result = self.body(rp0, fmt, &mut tmv, &mut s, nested);
        if !nested {
            *tmp = tmv;
        } else if result.is_some() {
            *tmp = tmv;
            if let Some(st) = statep {
                *st = s;
            }
        }
        result
    }

    /// `recursive (new_fmt)`.
    fn recursive(&self, rp: &mut usize, new_fmt: Str<'_>, tm: &mut tm, s: &mut PState) -> bool {
        if new_fmt.is_empty() {
            return false;
        }
        match self.internal(*rp, new_fmt, tm, Some(s)) {
            Some(r) => {
                *rp = r;
                true
            }
            None => false,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn body(
        &self,
        rp0: usize,
        fmt: Str<'_>,
        tm: &mut tm,
        s: &mut PState,
        nested: bool,
    ) -> Option<usize> {
        let loc = self.env.loc;
        let mut rp = rp0;
        let mut f = 0usize;
        let flen = fmt.len();
        let here_d_t = Str::Narrow(C_D_T_FMT);
        let here_d = Str::Narrow(C_D_FMT);
        let here_t = Str::Narrow(C_T_FMT);
        let here_t_ampm = Str::Narrow(C_T_FMT_AMPM);
        while f < flen {
            let fch = fmt.at(f);
            if fch < 128 && is_space(fch as u8) {
                while is_space(self.byte(rp)) {
                    rp += 1;
                }
                f += 1;
                continue;
            }
            if fch != u32::from(b'%') {
                if fch != u32::from(self.byte(rp)) {
                    return None;
                }
                rp += 1;
                f += 1;
                continue;
            }
            f += 1;
            while matches!(fmt.at(f), c if c == u32::from(b'-') || c == u32::from(b'_')
                || c == u32::from(b'0') || c == u32::from(b'^') || c == u32::from(b'#'))
            {
                f += 1;
            }
            while (u32::from(b'0')..=u32::from(b'9')).contains(&fmt.at(f)) {
                f += 1;
            }
            // `start_over:` loop for modifiers that re-dispatch.
            'start_over: loop {
                let rp_backup = rp;
                let spec = fmt.at(f);
                f += 1;
                let spec = if spec < 128 { spec as u8 } else { 1 };
                match spec {
                    b'%' => {
                        if self.byte(rp) != b'%' {
                            return None;
                        }
                        rp += 1;
                    }
                    b'a' | b'A' => {
                        let mut rp_longest: Option<usize> = None;
                        let mut decided_longest = s.decided;
                        let mut cnt_longest = -1i32;
                        for cnt in 0..7usize {
                            if s.decided != Decided::Raw {
                                let d = loc.day(cnt, false);
                                if let Some(trp) = self.match_string(d, rp)
                                    && gt(trp, rp_longest)
                                {
                                    rp_longest = Some(trp);
                                    cnt_longest = cnt as i32;
                                    if s.decided == Decided::Not
                                        && !d.same(Str::Narrow(WDAY_FULL[cnt]))
                                    {
                                        decided_longest = Decided::Loc;
                                    }
                                }
                                let ab = loc.abday(cnt, false);
                                if let Some(trp) = self.match_string(ab, rp)
                                    && gt(trp, rp_longest)
                                {
                                    rp_longest = Some(trp);
                                    cnt_longest = cnt as i32;
                                    if s.decided == Decided::Not
                                        && !ab.same(Str::Narrow(WDAY_ABBR[cnt]))
                                    {
                                        decided_longest = Decided::Loc;
                                    }
                                }
                            }
                            if s.decided != Decided::Loc {
                                let full = self
                                    .match_string(Str::Narrow(WDAY_FULL[cnt]), rp)
                                    .filter(|&trp| gt(trp, rp_longest));
                                if let Some(trp) = full {
                                    rp_longest = Some(trp);
                                    cnt_longest = cnt as i32;
                                    decided_longest = Decided::Raw;
                                } else {
                                    // glibc advances `rp` itself on this branch.
                                    let trp = rp;
                                    if let Some(adv) =
                                        self.match_string(Str::Narrow(WDAY_ABBR[cnt]), rp)
                                    {
                                        rp = adv;
                                        if gt(trp, rp_longest) {
                                            rp_longest = Some(trp);
                                            cnt_longest = cnt as i32;
                                            decided_longest = Decided::Raw;
                                        }
                                    }
                                }
                            }
                        }
                        rp = rp_longest?;
                        s.decided = decided_longest;
                        tm.tm_wday = cnt_longest;
                        s.have_wday = true;
                    }
                    b'b' | b'B' | b'h' => {
                        let mut rp_longest: Option<usize> = None;
                        let mut decided_longest = s.decided;
                        let mut cnt_longest = -1i32;
                        for cnt in 0..12usize {
                            if s.decided != Decided::Raw {
                                let cands = [
                                    (loc.mon(cnt, false), MON_FULL[cnt]),
                                    (loc.abmon(cnt, false), MON_ABBR[cnt]),
                                    (loc.altmon(cnt, false), MON_FULL[cnt]),
                                    (loc.abaltmon(cnt, false), MON_ABBR[cnt]),
                                ];
                                for (cand, builtin) in cands {
                                    if let Some(trp) = self.match_string(cand, rp)
                                        && gt(trp, rp_longest)
                                    {
                                        rp_longest = Some(trp);
                                        cnt_longest = cnt as i32;
                                        if s.decided == Decided::Not
                                            && !cand.same(Str::Narrow(builtin))
                                        {
                                            decided_longest = Decided::Loc;
                                        }
                                    }
                                }
                            }
                            if s.decided != Decided::Loc {
                                for builtin in
                                    [MON_FULL[cnt], MON_ABBR[cnt], MON_FULL[cnt], MON_ABBR[cnt]]
                                {
                                    if let Some(trp) = self.match_string(Str::Narrow(builtin), rp)
                                        && gt(trp, rp_longest)
                                    {
                                        rp_longest = Some(trp);
                                        cnt_longest = cnt as i32;
                                        decided_longest = Decided::Raw;
                                        break;
                                    }
                                }
                            }
                        }
                        rp = rp_longest?;
                        s.decided = decided_longest;
                        tm.tm_mon = cnt_longest;
                        s.have_mon = true;
                        s.want_xday = true;
                    }
                    b'c' => {
                        if self.try_locale_format(
                            s,
                            &mut rp,
                            rp_backup,
                            loc.d_t_fmt(false),
                            here_d_t,
                            tm,
                        )? {
                            s.want_xday = true;
                        } else {
                            if !self.recursive(&mut rp, here_d_t, tm, s) {
                                return None;
                            }
                            s.want_xday = true;
                        }
                    }
                    b'C' => {
                        let v = self.get_number(&mut rp, 0, 99, 2)?;
                        s.century = v as i32;
                        s.want_xday = true;
                    }
                    b'd' | b'e' => {
                        let v = self.get_number(&mut rp, 1, 31, 2)?;
                        tm.tm_mday = v as i32;
                        s.have_mday = true;
                        s.want_xday = true;
                    }
                    b'F' => {
                        if !self.recursive(&mut rp, Str::Narrow(b"%Y-%m-%d"), tm, s) {
                            return None;
                        }
                        s.want_xday = true;
                    }
                    b'x' => {
                        if self.try_locale_format(
                            s,
                            &mut rp,
                            rp_backup,
                            loc.d_fmt(false),
                            here_d,
                            tm,
                        )? {
                            s.want_xday = true;
                        } else {
                            if !self.recursive(&mut rp, here_d, tm, s) {
                                return None;
                            }
                            s.want_xday = true;
                        }
                    }
                    b'D' => {
                        if !self.recursive(&mut rp, here_d, tm, s) {
                            return None;
                        }
                        s.want_xday = true;
                    }
                    b'k' | b'H' => {
                        let v = self.get_number(&mut rp, 0, 23, 2)?;
                        tm.tm_hour = v as i32;
                        s.have_i = false;
                    }
                    b'l' | b'I' => {
                        let v = self.get_number(&mut rp, 1, 12, 2)?;
                        tm.tm_hour = (v % 12) as i32;
                        s.have_i = true;
                    }
                    b'j' => {
                        let v = self.get_number(&mut rp, 1, 366, 3)?;
                        tm.tm_yday = v as i32 - 1;
                        s.have_yday = true;
                    }
                    b'm' => {
                        let v = self.get_number(&mut rp, 1, 12, 2)?;
                        tm.tm_mon = v as i32 - 1;
                        s.have_mon = true;
                        s.want_xday = true;
                    }
                    b'M' => {
                        let v = self.get_number(&mut rp, 0, 59, 2)?;
                        tm.tm_min = v as i32;
                    }
                    b'n' | b't' => {
                        while is_space(self.byte(rp)) {
                            rp += 1;
                        }
                    }
                    b'p' => {
                        let mut done = false;
                        if s.decided != Decided::Raw {
                            let am = loc.ampm(false, false);
                            let pm = loc.ampm(true, false);
                            if let Some(adv) = self.match_string(am, rp) {
                                rp = adv;
                                if !am.same(Str::Narrow(b"AM")) {
                                    s.decided = Decided::Loc;
                                }
                                s.is_pm = false;
                                done = true;
                            } else if let Some(adv) = self.match_string(pm, rp) {
                                rp = adv;
                                if !pm.same(Str::Narrow(b"PM")) {
                                    s.decided = Decided::Loc;
                                }
                                s.is_pm = true;
                                done = true;
                            } else {
                                s.decided = Decided::Raw;
                            }
                        }
                        if !done {
                            if let Some(adv) = self.match_string(Str::Narrow(b"AM"), rp) {
                                rp = adv;
                                s.is_pm = false;
                            } else {
                                rp = self.match_string(Str::Narrow(b"PM"), rp)?;
                                s.is_pm = true;
                            }
                        }
                    }
                    b'r' => {
                        if self.try_locale_format(
                            s,
                            &mut rp,
                            rp_backup,
                            loc.t_fmt_ampm(false),
                            here_t_ampm,
                            tm,
                        )? {
                        } else if !self.recursive(&mut rp, here_t_ampm, tm, s) {
                            return None;
                        }
                    }
                    b'R' => {
                        if !self.recursive(&mut rp, Str::Narrow(b"%H:%M"), tm, s) {
                            return None;
                        }
                    }
                    b's' => {
                        if !self.byte(rp).is_ascii_digit() {
                            return None;
                        }
                        let mut secs: i64 = 0;
                        while self.byte(rp).is_ascii_digit() {
                            secs = secs
                                .wrapping_mul(10)
                                .wrapping_add(i64::from(self.byte(rp) - b'0'));
                            rp += 1;
                        }
                        *tm = (self.env.localtime)(secs)?;
                    }
                    b'S' => {
                        let v = self.get_number(&mut rp, 0, 61, 2)?;
                        tm.tm_sec = v as i32;
                    }
                    b'X' => {
                        if self.try_locale_format(
                            s,
                            &mut rp,
                            rp_backup,
                            loc.t_fmt(false),
                            here_t,
                            tm,
                        )? {
                        } else if !self.recursive(&mut rp, here_t, tm, s) {
                            return None;
                        }
                    }
                    b'T' => {
                        if !self.recursive(&mut rp, here_t, tm, s) {
                            return None;
                        }
                    }
                    b'u' => {
                        let v = self.get_number(&mut rp, 1, 7, 1)?;
                        tm.tm_wday = (v % 7) as i32;
                        s.have_wday = true;
                    }
                    b'g' => {
                        self.get_number(&mut rp, 0, 99, 2)?;
                    }
                    b'G' => {
                        if !self.byte(rp).is_ascii_digit() {
                            return None;
                        }
                        while self.byte(rp).is_ascii_digit() {
                            rp += 1;
                        }
                    }
                    b'U' => {
                        let v = self.get_number(&mut rp, 0, 53, 2)?;
                        s.week_no = v as i32;
                        s.have_uweek = true;
                    }
                    b'W' => {
                        let v = self.get_number(&mut rp, 0, 53, 2)?;
                        s.week_no = v as i32;
                        s.have_wweek = true;
                    }
                    b'V' => {
                        self.get_number(&mut rp, 0, 53, 2)?;
                    }
                    b'w' => {
                        let v = self.get_number(&mut rp, 0, 6, 1)?;
                        tm.tm_wday = v as i32;
                        s.have_wday = true;
                    }
                    b'y' => {
                        let v = self.get_number(&mut rp, 0, 99, 2)? as i32;
                        tm.tm_year = if v >= 69 { v } else { v + 100 };
                        s.want_century = true;
                        s.want_xday = true;
                    }
                    b'Y' => {
                        let v = self.get_number(&mut rp, 0, 9999, 4)?;
                        tm.tm_year = v as i32 - 1900;
                        s.want_century = false;
                        s.want_xday = true;
                    }
                    b'Z' => {
                        while is_space(self.byte(rp)) {
                            rp += 1;
                        }
                        while !is_space(self.byte(rp)) && self.byte(rp) != 0 {
                            rp += 1;
                        }
                    }
                    b'z' => {
                        while is_space(self.byte(rp)) {
                            rp += 1;
                        }
                        if self.byte(rp) == b'Z' {
                            rp += 1;
                            tm.tm_gmtoff = 0;
                        } else {
                            if self.byte(rp) != b'+' && self.byte(rp) != b'-' {
                                return None;
                            }
                            let neg = self.byte(rp) == b'-';
                            rp += 1;
                            let mut val: c_long = 0;
                            let mut n = 0;
                            while n < 4 && self.byte(rp).is_ascii_digit() {
                                val = val * 10 + c_long::from(self.byte(rp) - b'0');
                                rp += 1;
                                n += 1;
                                if self.byte(rp) == b':'
                                    && n == 2
                                    && self.byte(rp + 1).is_ascii_digit()
                                {
                                    rp += 1;
                                }
                            }
                            if n == 2 {
                                val *= 100;
                            } else if n != 4 || val % 100 >= 60 {
                                return None;
                            }
                            let off = (val / 100) * 3600 + (val % 100) * 60;
                            tm.tm_gmtoff = if neg { -off } else { off };
                        }
                    }
                    b'E' => {
                        let m = fmt.at(f);
                        f += 1;
                        match if m < 128 { m as u8 } else { 1 } {
                            b'c' => {
                                let mut sub = loc.era_d_t_fmt(false);
                                if sub.is_empty() {
                                    sub = loc.d_t_fmt(false);
                                }
                                if self
                                    .try_locale_format(s, &mut rp, rp_backup, sub, here_d_t, tm)?
                                {
                                    s.want_xday = true;
                                } else {
                                    if !self.recursive(&mut rp, here_d_t, tm, s) {
                                        return None;
                                    }
                                    s.want_xday = true;
                                }
                            }
                            b'C' => {
                                if s.decided != Decided::Raw {
                                    if s.era_cnt >= 0 {
                                        let era = loc.era(s.era_cnt as usize, false);
                                        if let Some(era) = era
                                            && let Some(adv) = self.match_string(era.name, rp)
                                        {
                                            rp = adv;
                                            s.decided = Decided::Loc;
                                            break 'start_over;
                                        }
                                        return None;
                                    }
                                    let num_eras = loc.num_eras();
                                    s.era_cnt = 0;
                                    while (s.era_cnt as usize) < num_eras {
                                        if let Some(era) = loc.era(s.era_cnt as usize, false)
                                            && let Some(adv) = self.match_string(era.name, rp)
                                        {
                                            rp = adv;
                                            s.decided = Decided::Loc;
                                            break;
                                        }
                                        rp = rp_backup;
                                        s.era_cnt += 1;
                                    }
                                    if s.era_cnt as usize != num_eras {
                                        break 'start_over;
                                    }
                                    s.era_cnt = -1;
                                    if s.decided == Decided::Loc {
                                        return None;
                                    }
                                    s.decided = Decided::Raw;
                                }
                                let v = self.get_number(&mut rp, 0, 99, 2)?;
                                s.century = v as i32;
                                s.want_xday = true;
                            }
                            b'y' => {
                                let mut handled = false;
                                if s.decided != Decided::Raw {
                                    let v = self.get_number(&mut rp, 0, 9999, 4)?;
                                    tm.tm_year = v as i32;
                                    s.want_era = true;
                                    s.want_xday = true;
                                    s.want_century = true;
                                    if s.era_cnt >= 0 {
                                        let matched = loc
                                            .era(s.era_cnt as usize, false)
                                            .is_some_and(|e| era_year_matches(&e, tm.tm_year));
                                        if !matched {
                                            return None;
                                        }
                                        break 'start_over;
                                    }
                                    let num_eras = loc.num_eras();
                                    s.era_cnt = 0;
                                    while (s.era_cnt as usize) < num_eras {
                                        if let Some(e) = loc.era(s.era_cnt as usize, false)
                                            && era_year_matches(&e, tm.tm_year)
                                        {
                                            s.decided = Decided::Loc;
                                            break;
                                        }
                                        s.era_cnt += 1;
                                    }
                                    if s.era_cnt as usize != num_eras {
                                        break 'start_over;
                                    }
                                    s.era_cnt = -1;
                                    if s.decided == Decided::Loc {
                                        return None;
                                    }
                                    s.decided = Decided::Raw;
                                    handled = false;
                                }
                                if !handled {
                                    // `match_year_in_century`.
                                    let v = self.get_number(&mut rp, 0, 99, 2)? as i32;
                                    tm.tm_year = if v >= 69 { v } else { v + 100 };
                                    s.want_century = true;
                                    s.want_xday = true;
                                }
                            }
                            b'Y' => {
                                if s.decided != Decided::Raw {
                                    let num_eras = loc.num_eras();
                                    s.era_cnt = 0;
                                    while (s.era_cnt as usize) < num_eras {
                                        if let Some(e) = loc.era(s.era_cnt as usize, false)
                                            && self.recursive(&mut rp, e.format, tm, s)
                                        {
                                            break;
                                        }
                                        rp = rp_backup;
                                        s.era_cnt += 1;
                                    }
                                    if s.era_cnt as usize == num_eras {
                                        s.era_cnt = -1;
                                        if s.decided == Decided::Loc {
                                            return None;
                                        }
                                        rp = rp_backup;
                                    } else {
                                        s.decided = Decided::Loc;
                                        break 'start_over;
                                    }
                                    s.decided = Decided::Raw;
                                }
                                let v = self.get_number(&mut rp, 0, 9999, 4)?;
                                tm.tm_year = v as i32 - 1900;
                                s.want_century = false;
                                s.want_xday = true;
                            }
                            b'x' => {
                                let mut sub = loc.era_d_fmt(false);
                                if sub.is_empty() {
                                    sub = loc.d_fmt(false);
                                }
                                if !self
                                    .try_locale_format(s, &mut rp, rp_backup, sub, here_d, tm)?
                                    && !self.recursive(&mut rp, here_d, tm, s)
                                {
                                    return None;
                                }
                            }
                            b'X' => {
                                let mut sub = loc.era_t_fmt(false);
                                if sub.is_empty() {
                                    sub = loc.t_fmt(false);
                                }
                                if !self
                                    .try_locale_format(s, &mut rp, rp_backup, sub, here_t, tm)?
                                    && !self.recursive(&mut rp, here_t, tm, s)
                                {
                                    return None;
                                }
                            }
                            _ => return None,
                        }
                    }
                    b'O' => {
                        let m = fmt.at(f);
                        f += 1;
                        match if m < 128 { m as u8 } else { 1 } {
                            b'b' | b'B' | b'h' => {
                                f -= 1;
                                continue 'start_over;
                            }
                            b'd' | b'e' => {
                                let v = self.get_alt_number(s, &mut rp, 1, 31, 2)?;
                                tm.tm_mday = v as i32;
                                s.have_mday = true;
                                s.want_xday = true;
                            }
                            b'H' => {
                                let v = self.get_alt_number(s, &mut rp, 0, 23, 2)?;
                                tm.tm_hour = v as i32;
                                s.have_i = false;
                            }
                            b'I' => {
                                let v = self.get_alt_number(s, &mut rp, 1, 12, 2)?;
                                tm.tm_hour = (v % 12) as i32;
                                s.have_i = true;
                            }
                            b'm' => {
                                let v = self.get_alt_number(s, &mut rp, 1, 12, 2)?;
                                tm.tm_mon = v as i32 - 1;
                                s.have_mon = true;
                                s.want_xday = true;
                            }
                            b'M' => {
                                let v = self.get_alt_number(s, &mut rp, 0, 59, 2)?;
                                tm.tm_min = v as i32;
                            }
                            b'S' => {
                                let v = self.get_alt_number(s, &mut rp, 0, 61, 2)?;
                                tm.tm_sec = v as i32;
                            }
                            b'U' => {
                                let v = self.get_alt_number(s, &mut rp, 0, 53, 2)?;
                                s.week_no = v as i32;
                                s.have_uweek = true;
                            }
                            b'W' => {
                                let v = self.get_alt_number(s, &mut rp, 0, 53, 2)?;
                                s.week_no = v as i32;
                                s.have_wweek = true;
                            }
                            b'V' => {
                                self.get_alt_number(s, &mut rp, 0, 53, 2)?;
                            }
                            b'w' => {
                                let v = self.get_alt_number(s, &mut rp, 0, 6, 1)?;
                                tm.tm_wday = v as i32;
                                s.have_wday = true;
                            }
                            b'y' => {
                                let v = self.get_alt_number(s, &mut rp, 0, 99, 2)? as i32;
                                tm.tm_year = if v >= 69 { v } else { v + 100 };
                                s.want_xday = true;
                            }
                            _ => return None,
                        }
                    }
                    _ => return None,
                }
                break;
            }
        }

        if nested {
            return Some(rp);
        }
        self.finish(tm, s)?;
        Some(rp)
    }

    /// The `if (s.decided != raw) { recursive (locale format) ... }` pattern shared by
    /// `%c %x %X %r %Ec ...`. Returns `Some(true)` when the locale format matched,
    /// `Some(false)` when the caller must fall back to the C format, `None` on error.
    fn try_locale_format(
        &self,
        s: &mut PState,
        rp: &mut usize,
        rp_backup: usize,
        loc_fmt: Str<'_>,
        here: Str<'_>,
        tm: &mut tm,
    ) -> Option<bool> {
        if s.decided != Decided::Raw {
            if !self.recursive(rp, loc_fmt, tm, s) {
                if s.decided == Decided::Loc {
                    return None;
                }
                *rp = rp_backup;
            } else {
                if s.decided == Decided::Not && !loc_fmt.same(here) {
                    s.decided = Decided::Loc;
                }
                return Some(true);
            }
            s.decided = Decided::Raw;
        }
        Some(false)
    }

    /// The post-processing at the end of the outermost invocation.
    fn finish(&self, tm: &mut tm, s: &mut PState) -> Option<()> {
        let loc = self.env.loc;
        if s.have_i && s.is_pm {
            tm.tm_hour += 12;
        }
        if s.century != -1 {
            if s.want_century {
                tm.tm_year = tm.tm_year % 100 + (s.century - 19) * 100;
            } else {
                tm.tm_year = (s.century - 19) * 100;
            }
        }
        if s.era_cnt != -1 {
            let era = loc.era(usize::try_from(s.era_cnt).ok()?, false)?;
            if s.want_era {
                tm.tm_year = era.start_date[0].wrapping_add(
                    tm.tm_year
                        .wrapping_sub(era.offset)
                        .wrapping_mul(era.absolute_direction),
                );
            } else {
                tm.tm_year = era.start_date[0];
            }
        } else if s.want_era && s.want_century && s.century == -1 && tm.tm_year < 69 {
            tm.tm_year += 100;
        }

        if s.want_xday && !s.have_wday {
            if !(s.have_mon && s.have_mday) && s.have_yday {
                let leap = 1900i32.wrapping_add(tm.tm_year);
                let mut t_mon = 0usize;
                while t_mon < 12 && mon_yday(leap, t_mon as i32) <= tm.tm_yday {
                    t_mon += 1;
                }
                if !s.have_mon {
                    tm.tm_mon = t_mon as i32 - 1;
                }
                if !s.have_mday {
                    tm.tm_mday = tm
                        .tm_yday
                        .wrapping_sub(mon_yday(leap, t_mon as i32 - 1))
                        .wrapping_add(1);
                }
                s.have_mon = true;
                s.have_mday = true;
            }
            if s.have_mon || (0..=11).contains(&tm.tm_mon) {
                day_of_the_week(tm);
            }
        }

        if s.want_xday && !s.have_yday && (s.have_mon || (0..=11).contains(&tm.tm_mon)) {
            day_of_the_year(tm);
        }

        if (s.have_uweek || s.have_wweek) && s.have_wday {
            let save_wday = tm.tm_wday;
            let save_mday = tm.tm_mday;
            let save_mon = tm.tm_mon;
            let w_offset = i32::from(!s.have_uweek);

            tm.tm_mday = 1;
            tm.tm_mon = 0;
            day_of_the_week(tm);
            if s.have_mday {
                tm.tm_mday = save_mday;
            }
            if s.have_mon {
                tm.tm_mon = save_mon;
            }
            if !s.have_yday {
                tm.tm_yday = (7 - (tm.tm_wday - w_offset)) % 7
                    + (s.week_no - 1) * 7
                    + (save_wday - w_offset + 7) % 7;
            }
            if !s.have_mday || !s.have_mon {
                let leap = 1900i32.wrapping_add(tm.tm_year);
                let mut t_mon = 0usize;
                while t_mon < 12 && mon_yday(leap, t_mon as i32) <= tm.tm_yday {
                    t_mon += 1;
                }
                if !s.have_mon {
                    tm.tm_mon = t_mon as i32 - 1;
                }
                if !s.have_mday {
                    tm.tm_mday = tm
                        .tm_yday
                        .wrapping_sub(mon_yday(leap, t_mon as i32 - 1))
                        .wrapping_add(1);
                }
            }
            tm.tm_wday = save_wday;
        }
        Some(())
    }
}

/// The era-year range test of `%Ey`.
fn era_year_matches(era: &Era, tm_year: i32) -> bool {
    let delta = i64::from(tm_year.wrapping_sub(era.offset)) * i64::from(era.absolute_direction);
    let span = (i64::from(era.stop_date[0]) - i64::from(era.start_date[0]))
        * i64::from(era.absolute_direction)
        + 1;
    delta >= 0 && delta < span
}

/// Parses `input` into `t` as `strptime_l` does; returns the number of bytes consumed.
pub fn strptime(input: &[u8], fmt: &[u8], t: &mut tm, env: &StrptimeEnv<'_>) -> Option<usize> {
    let sp = Sp { env, input };
    sp.internal(0, Str::Narrow(fmt), t, None)
}

/// Returns `true` when `fmt` contains a `%Z` conversion (after any flags, width and
/// `E`/`O` modifiers). `%%` is skipped so a literal `Z` after it does not count.
pub fn format_uses_zone(fmt: Str<'_>) -> bool {
    let mut i = 0usize;
    let len = fmt.len();
    while i < len {
        let b = fmt.at(i);
        i += 1;
        if b != u32::from(b'%') {
            continue;
        }
        while i < len {
            let c = fmt.at(i);
            let flag = b"_-0^#EO".iter().any(|&f| c == u32::from(f))
                || (u32::from(b'1')..=u32::from(b'9')).contains(&c);
            if flag {
                i += 1;
            } else {
                break;
            }
        }
        if i >= len {
            return false;
        }
        if fmt.at(i) == u32::from(b'Z') {
            return true;
        }
        i += 1;
    }
    false
}
