//! Pure-Rust `#![forbid(unsafe_code)]` character-set conversion engine (`<iconv.h>`).

use crate::errno::{E2BIG, EILSEQ, EINVAL};

/// Supported character encodings for `iconv_open`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// UTF-8.
    Utf8,
    /// 7-bit US-ASCII.
    Ascii,
    /// ISO-8859-1 / Latin-1.
    Iso8859_1,
    /// ISO-8859-2 / Latin-2.
    Iso8859_2,
    /// ISO-8859-4 / Latin-4.
    Iso8859_4,
    /// ISO-8859-5 / Cyrillic.
    Iso8859_5,
    /// ISO-8859-9 / Latin-5.
    Iso8859_9,
    /// ISO-8859-10 / Latin-6.
    Iso8859_10,
    /// ISO-8859-13 / Latin-7.
    Iso8859_13,
    /// ISO-8859-14 / Latin-8.
    Iso8859_14,
    /// ISO-8859-15 / Latin-9.
    Iso8859_15,
    /// ISO-8859-16 / Latin-10.
    Iso8859_16,
    /// Windows-1252.
    Cp1252,
    /// UTF-16 (auto BOM on decode, host-endian on encode).
    Utf16,
    /// UTF-16 big-endian.
    Utf16Be,
    /// UTF-16 little-endian.
    Utf16Le,
    /// UTF-32 / UCS-4 (auto BOM on decode, host-endian on encode).
    Utf32,
    /// UTF-32 / UCS-4 big-endian.
    Utf32Be,
    /// UTF-32 / UCS-4 little-endian.
    Utf32Le,
}

/// Stateful conversion descriptor allocated by `iconv_open`.
#[derive(Clone, Copy, Debug)]
pub struct IconvDescriptor {
    /// Target encoding.
    pub to: Encoding,
    /// Source encoding.
    pub from: Encoding,
    /// Skip unconvertible characters (`//IGNORE`).
    pub ignore: bool,
    /// Replace unconvertible characters (`//TRANSLIT`).
    pub translit: bool,
    /// Detected endianness state for `UTF-16`/`UTF-32` BOM (`0` = undecided, `1` = BE, `2` = LE).
    pub bom_state: u8,
}

fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn parse_encoding_name(raw: &[u8]) -> Option<(Encoding, bool, bool)> {
    let mut name = raw;
    let mut ignore = false;
    let mut translit = false;
    while let Some(pos) = name.windows(2).rposition(|w| w == b"//") {
        let opt = &name[pos + 2..];
        if eq_ci(opt, b"IGNORE") {
            ignore = true;
        } else if eq_ci(opt, b"TRANSLIT") {
            translit = true;
        }
        name = &name[..pos];
    }
    if name.is_empty() {
        return Some((Encoding::Utf8, ignore, translit));
    }
    // Normalize by stripping '-', '_', and spaces up to 32 bytes.
    let mut norm = [0u8; 32];
    let mut n = 0usize;
    for &b in name {
        if matches!(b, b'-' | b'_' | b' ') {
            continue;
        }
        if n >= norm.len() {
            return None;
        }
        norm[n] = b.to_ascii_uppercase();
        n += 1;
    }
    let key = &norm[..n];
    let enc = match key {
        b"UTF8" => Encoding::Utf8,
        b"ASCII" | b"USASCII" | b"ANSIX341968" | b"ISO646US" => Encoding::Ascii,
        b"ISO88591" | b"LATIN1" | b"L1" => Encoding::Iso8859_1,
        b"ISO88592" | b"LATIN2" | b"L2" => Encoding::Iso8859_2,
        b"ISO88594" | b"LATIN4" | b"L4" => Encoding::Iso8859_4,
        b"ISO88595" | b"CYRILLIC" => Encoding::Iso8859_5,
        b"ISO88599" | b"LATIN5" | b"L5" => Encoding::Iso8859_9,
        b"ISO885910" | b"LATIN6" | b"L6" => Encoding::Iso8859_10,
        b"ISO885913" | b"LATIN7" | b"L7" => Encoding::Iso8859_13,
        b"ISO885914" | b"LATIN8" | b"L8" => Encoding::Iso8859_14,
        b"ISO885915" | b"LATIN9" | b"L9" => Encoding::Iso8859_15,
        b"ISO885916" | b"LATIN10" | b"L10" => Encoding::Iso8859_16,
        b"CP1252" | b"WINDOWS1252" => Encoding::Cp1252,
        b"UTF16" | b"UCS2" => Encoding::Utf16,
        b"UTF16BE" | b"UCS2BE" => Encoding::Utf16Be,
        b"UTF16LE" | b"UCS2LE" => Encoding::Utf16Le,
        b"UTF32" | b"UCS4" | b"WCHART" => Encoding::Utf32,
        b"UTF32BE" | b"UCS4BE" => Encoding::Utf32Be,
        b"UTF32LE" | b"UCS4LE" => Encoding::Utf32Le,
        // CJK encodings omitted until real mapping tables exist (no fabricated bridges).
        _ => return None,
    };
    Some((enc, ignore, translit))
}

impl IconvDescriptor {
    /// Parses `tocode` and `fromcode` names into an [`IconvDescriptor`].
    #[must_use]
    pub fn open(tocode: &[u8], fromcode: &[u8]) -> Option<Self> {
        let (to, ign1, tr1) = parse_encoding_name(tocode)?;
        let (from, ign2, tr2) = parse_encoding_name(fromcode)?;
        Some(Self {
            to,
            from,
            ignore: ign1 || ign2,
            translit: tr1 || tr2,
            bom_state: 0,
        })
    }
}

const ISO8859_2: [u16; 96] = [
    0x00A0, 0x0104, 0x02D8, 0x0141, 0x00A4, 0x013D, 0x015A, 0x00A7, 0x00A8, 0x0160, 0x015E, 0x0164,
    0x0179, 0x00AD, 0x017D, 0x017B, 0x00B0, 0x0105, 0x02DB, 0x0142, 0x00B4, 0x013E, 0x015B, 0x02C7,
    0x00B8, 0x0161, 0x015F, 0x0165, 0x017A, 0x02DD, 0x017E, 0x017C, 0x0154, 0x00C1, 0x00C2, 0x0102,
    0x00C4, 0x0139, 0x0106, 0x00C7, 0x010C, 0x00C9, 0x0118, 0x00CB, 0x011A, 0x00CD, 0x00CE, 0x010E,
    0x0110, 0x0143, 0x0147, 0x00D3, 0x00D4, 0x0150, 0x00D6, 0x00D7, 0x0158, 0x016E, 0x00DA, 0x0170,
    0x00DC, 0x00DD, 0x0162, 0x00DF, 0x0155, 0x00E1, 0x00E2, 0x0103, 0x00E4, 0x013A, 0x0107, 0x00E7,
    0x010D, 0x00E9, 0x0119, 0x00EB, 0x011B, 0x00ED, 0x00EE, 0x010F, 0x0111, 0x0144, 0x0148, 0x00F3,
    0x00F4, 0x0151, 0x00F6, 0x00F7, 0x0159, 0x016F, 0x00FA, 0x0171, 0x00FC, 0x00FD, 0x0163, 0x02D9,
];

const ISO8859_4: [u16; 96] = [
    0x00A0, 0x0104, 0x0138, 0x0156, 0x00A4, 0x0128, 0x013B, 0x00A7, 0x00A8, 0x0160, 0x0112, 0x0122,
    0x0166, 0x00AD, 0x017D, 0x00AF, 0x00B0, 0x0105, 0x02DB, 0x0157, 0x00B4, 0x0129, 0x013C, 0x02C7,
    0x00B8, 0x0161, 0x0113, 0x0123, 0x0167, 0x014A, 0x017E, 0x014B, 0x0100, 0x00C1, 0x00C2, 0x00C3,
    0x00C4, 0x00C5, 0x00C6, 0x012E, 0x010C, 0x00C9, 0x0118, 0x00CB, 0x0116, 0x00CD, 0x00CE, 0x012A,
    0x0110, 0x0145, 0x014C, 0x0136, 0x00D4, 0x00D5, 0x00D6, 0x00D7, 0x00D8, 0x0172, 0x00DA, 0x00DB,
    0x00DC, 0x0168, 0x016A, 0x00DF, 0x0101, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x012F,
    0x010D, 0x00E9, 0x0119, 0x00EB, 0x0117, 0x00ED, 0x00EE, 0x012B, 0x0111, 0x0146, 0x014D, 0x0137,
    0x00F4, 0x00F5, 0x00F6, 0x00F7, 0x00F8, 0x0173, 0x00FA, 0x00FB, 0x00FC, 0x0169, 0x016B, 0x02D9,
];

const ISO8859_5: [u16; 96] = [
    0x00A0, 0x0401, 0x0402, 0x0403, 0x0404, 0x0405, 0x0406, 0x0407, 0x0408, 0x0409, 0x040A, 0x040B,
    0x040C, 0x00AD, 0x040E, 0x040F, 0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417,
    0x0418, 0x0419, 0x041A, 0x041B, 0x041C, 0x041D, 0x041E, 0x041F, 0x0420, 0x0421, 0x0422, 0x0423,
    0x0424, 0x0425, 0x0426, 0x0427, 0x0428, 0x0429, 0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F,
    0x0430, 0x0431, 0x0432, 0x0433, 0x0434, 0x0435, 0x0436, 0x0437, 0x0438, 0x0439, 0x043A, 0x043B,
    0x043C, 0x043D, 0x043E, 0x043F, 0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447,
    0x0448, 0x0449, 0x044A, 0x044B, 0x044C, 0x044D, 0x044E, 0x044F, 0x2116, 0x0451, 0x0452, 0x0453,
    0x0454, 0x0455, 0x0456, 0x0457, 0x0458, 0x0459, 0x045A, 0x045B, 0x045C, 0x00A7, 0x045E, 0x045F,
];

const ISO8859_9: [u16; 96] = [
    0x00A0, 0x00A1, 0x00A2, 0x00A3, 0x00A4, 0x00A5, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x00AA, 0x00AB,
    0x00AC, 0x00AD, 0x00AE, 0x00AF, 0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7,
    0x00B8, 0x00B9, 0x00BA, 0x00BB, 0x00BC, 0x00BD, 0x00BE, 0x00BF, 0x00C0, 0x00C1, 0x00C2, 0x00C3,
    0x00C4, 0x00C5, 0x00C6, 0x00C7, 0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF,
    0x011E, 0x00D1, 0x00D2, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x00D7, 0x00D8, 0x00D9, 0x00DA, 0x00DB,
    0x00DC, 0x0130, 0x015E, 0x00DF, 0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x00E7,
    0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF, 0x011F, 0x00F1, 0x00F2, 0x00F3,
    0x00F4, 0x00F5, 0x00F6, 0x00F7, 0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x0131, 0x015F, 0x00FF,
];

const ISO8859_10: [u16; 96] = [
    0x00A0, 0x0104, 0x0112, 0x0122, 0x012A, 0x0128, 0x0136, 0x00A7, 0x013B, 0x0110, 0x0160, 0x0166,
    0x017D, 0x00AD, 0x016A, 0x014A, 0x00B0, 0x0105, 0x0113, 0x0123, 0x012B, 0x0129, 0x0137, 0x00B7,
    0x013C, 0x0111, 0x0161, 0x0167, 0x017E, 0x2015, 0x016B, 0x014B, 0x0100, 0x00C1, 0x00C2, 0x00C3,
    0x00C4, 0x00C5, 0x00C6, 0x012E, 0x010C, 0x00C9, 0x0118, 0x00CB, 0x0116, 0x00CD, 0x00CE, 0x00CF,
    0x00D0, 0x0145, 0x014C, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x0168, 0x00D8, 0x0172, 0x00DA, 0x00DB,
    0x00DC, 0x00DD, 0x00DE, 0x00DF, 0x0101, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x012F,
    0x010D, 0x00E9, 0x0119, 0x00EB, 0x0117, 0x00ED, 0x00EE, 0x00EF, 0x00F0, 0x0146, 0x014D, 0x00F3,
    0x00F4, 0x00F5, 0x00F6, 0x0169, 0x00F8, 0x0173, 0x00FA, 0x00FB, 0x00FC, 0x00FD, 0x00FE, 0x0138,
];

const ISO8859_13: [u16; 96] = [
    0x00A0, 0x201D, 0x00A2, 0x00A3, 0x00A4, 0x201E, 0x00A6, 0x00A7, 0x00D8, 0x00A9, 0x0156, 0x00AB,
    0x00AC, 0x00AD, 0x00AE, 0x00C6, 0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x201C, 0x00B5, 0x00B6, 0x00B7,
    0x00F8, 0x00B9, 0x0157, 0x00BB, 0x00BC, 0x00BD, 0x00BE, 0x00E6, 0x0104, 0x012E, 0x0100, 0x0106,
    0x00C4, 0x00C5, 0x0118, 0x0112, 0x010C, 0x00C9, 0x0179, 0x0116, 0x0122, 0x0136, 0x012A, 0x013B,
    0x0160, 0x0143, 0x0145, 0x00D3, 0x014C, 0x00D5, 0x00D6, 0x00D7, 0x0172, 0x0141, 0x015A, 0x016A,
    0x00DC, 0x017B, 0x017D, 0x00DF, 0x0105, 0x012F, 0x0101, 0x0107, 0x00E4, 0x00E5, 0x0119, 0x0113,
    0x010D, 0x00E9, 0x017A, 0x0117, 0x0123, 0x0137, 0x012B, 0x013C, 0x0161, 0x0144, 0x0146, 0x00F3,
    0x014D, 0x00F5, 0x00F6, 0x00F7, 0x0173, 0x0142, 0x015B, 0x016B, 0x00FC, 0x017C, 0x017E, 0x2019,
];

const ISO8859_14: [u16; 96] = [
    0x00A0, 0x1E02, 0x1E03, 0x00A3, 0x010A, 0x010B, 0x1E0A, 0x00A7, 0x1E80, 0x00A9, 0x1E82, 0x1E0B,
    0x1EF2, 0x00AD, 0x00AE, 0x0178, 0x1E1E, 0x1E1F, 0x0120, 0x0121, 0x1E40, 0x1E41, 0x00B6, 0x1E56,
    0x1E81, 0x1E57, 0x1E83, 0x1E60, 0x1EF3, 0x1E84, 0x1E85, 0x1E61, 0x00C0, 0x00C1, 0x00C2, 0x00C3,
    0x00C4, 0x00C5, 0x00C6, 0x00C7, 0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF,
    0x0174, 0x00D1, 0x00D2, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x1E6A, 0x00D8, 0x00D9, 0x00DA, 0x00DB,
    0x00DC, 0x00DD, 0x0176, 0x00DF, 0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x00E7,
    0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF, 0x0175, 0x00F1, 0x00F2, 0x00F3,
    0x00F4, 0x00F5, 0x00F6, 0x1E6B, 0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x00FD, 0x0177, 0x00FF,
];

const ISO8859_15: [u16; 96] = [
    0x00A0, 0x00A1, 0x00A2, 0x00A3, 0x20AC, 0x00A5, 0x0160, 0x00A7, 0x0161, 0x00A9, 0x00AA, 0x00AB,
    0x00AC, 0x00AD, 0x00AE, 0x00AF, 0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x017D, 0x00B5, 0x00B6, 0x00B7,
    0x017E, 0x00B9, 0x00BA, 0x00BB, 0x0152, 0x0153, 0x0178, 0x00BF, 0x00C0, 0x00C1, 0x00C2, 0x00C3,
    0x00C4, 0x00C5, 0x00C6, 0x00C7, 0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF,
    0x00D0, 0x00D1, 0x00D2, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x00D7, 0x00D8, 0x00D9, 0x00DA, 0x00DB,
    0x00DC, 0x00DD, 0x00DE, 0x00DF, 0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x00E7,
    0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF, 0x00F0, 0x00F1, 0x00F2, 0x00F3,
    0x00F4, 0x00F5, 0x00F6, 0x00F7, 0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x00FD, 0x00FE, 0x00FF,
];

const ISO8859_16: [u16; 96] = [
    0x00A0, 0x0104, 0x0105, 0x0141, 0x20AC, 0x201E, 0x0160, 0x00A7, 0x0161, 0x00A9, 0x0218, 0x00AB,
    0x0179, 0x00AD, 0x017A, 0x017B, 0x00B0, 0x00B1, 0x010C, 0x0142, 0x017D, 0x201D, 0x00B6, 0x00B7,
    0x017E, 0x010D, 0x0219, 0x00BB, 0x0152, 0x0153, 0x0178, 0x017C, 0x00C0, 0x00C1, 0x00C2, 0x0102,
    0x00C4, 0x0106, 0x00C6, 0x00C7, 0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF,
    0x0110, 0x0143, 0x00D2, 0x00D3, 0x00D4, 0x0150, 0x00D6, 0x015A, 0x0170, 0x00D9, 0x00DA, 0x00DB,
    0x00DC, 0x0118, 0x021A, 0x00DF, 0x00E0, 0x00E1, 0x00E2, 0x0103, 0x00E4, 0x0107, 0x00E6, 0x00E7,
    0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF, 0x0111, 0x0144, 0x00F2, 0x00F3,
    0x00F4, 0x0151, 0x00F6, 0x015B, 0x0171, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x0119, 0x021B, 0x00FF,
];

const CP1252_80_9F: [u16; 32] = [
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0xFFFD, 0x017D, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
];

fn table_for(enc: Encoding) -> Option<&'static [u16; 96]> {
    match enc {
        Encoding::Iso8859_2 => Some(&ISO8859_2),
        Encoding::Iso8859_4 => Some(&ISO8859_4),
        Encoding::Iso8859_5 => Some(&ISO8859_5),
        Encoding::Iso8859_9 => Some(&ISO8859_9),
        Encoding::Iso8859_10 => Some(&ISO8859_10),
        Encoding::Iso8859_13 => Some(&ISO8859_13),
        Encoding::Iso8859_14 => Some(&ISO8859_14),
        Encoding::Iso8859_15 => Some(&ISO8859_15),
        Encoding::Iso8859_16 => Some(&ISO8859_16),
        _ => None,
    }
}

/// Decodes a single byte `b` with the ISO-8859-2 (Latin-2) table.
/// Returns the Unicode code point.
#[inline]
pub fn iso8859_2_lookup(b: u8) -> u32 {
    if b < 0xA0 {
        u32::from(b)
    } else {
        u32::from(ISO8859_2[(b - 0xA0) as usize])
    }
}

/// Decodes a single byte `b` with the ISO-8859-9 (Latin-5 / Turkish) table.
/// Returns the Unicode code point.
#[inline]
pub fn iso8859_9_lookup(b: u8) -> u32 {
    if b < 0xA0 {
        u32::from(b)
    } else {
        u32::from(ISO8859_9[(b - 0xA0) as usize])
    }
}

fn decode_one(desc: &mut IconvDescriptor, inp: &[u8]) -> Result<(u32, usize), i32> {
    if inp.is_empty() {
        return Err(EINVAL);
    }
    match desc.from {
        Encoding::Ascii => {
            if inp[0] < 0x80 {
                Ok((u32::from(inp[0]), 1))
            } else {
                Err(EILSEQ)
            }
        }
        Encoding::Iso8859_1 => Ok((u32::from(inp[0]), 1)),
        Encoding::Cp1252 => {
            let b = inp[0];
            if (0x80..0xa0).contains(&b) {
                let cp = CP1252_80_9F[(b - 0x80) as usize];
                if cp == 0xfffd {
                    Err(EILSEQ)
                } else {
                    Ok((u32::from(cp), 1))
                }
            } else {
                Ok((u32::from(b), 1))
            }
        }
        enc if table_for(enc).is_some() => {
            let b = inp[0];
            if b < 0xa0 {
                Ok((u32::from(b), 1))
            } else {
                let tbl = table_for(enc).unwrap_or(&ISO8859_2);
                Ok((u32::from(tbl[(b - 0xa0) as usize]), 1))
            }
        }
        Encoding::Utf8 => decode_utf8(inp),
        Encoding::Utf16 | Encoding::Utf16Be | Encoding::Utf16Le => decode_utf16(desc, inp),
        Encoding::Utf32 | Encoding::Utf32Be | Encoding::Utf32Le => decode_utf32(desc, inp),
        _ => Err(EILSEQ),
    }
}

fn decode_utf8(inp: &[u8]) -> Result<(u32, usize), i32> {
    let b0 = inp[0];
    if b0 < 0x80 {
        return Ok((u32::from(b0), 1));
    }
    let (len, min_cp, mut cp) = if (0xc2..=0xdf).contains(&b0) {
        (2usize, 0x80u32, u32::from(b0 & 0x1f))
    } else if (0xe0..=0xef).contains(&b0) {
        (3usize, 0x800u32, u32::from(b0 & 0x0f))
    } else if (0xf0..=0xf4).contains(&b0) {
        (4usize, 0x1_0000u32, u32::from(b0 & 0x07))
    } else {
        return Err(EILSEQ);
    };
    if inp.len() < len {
        // Validate prefix continuation bytes first so invalid byte reports EILSEQ rather than EINVAL.
        for &b in &inp[1..] {
            if (b & 0xc0) != 0x80 {
                return Err(EILSEQ);
            }
        }
        return Err(EINVAL);
    }
    for &b in &inp[1..len] {
        if (b & 0xc0) != 0x80 {
            return Err(EILSEQ);
        }
        cp = (cp << 6) | u32::from(b & 0x3f);
    }
    if cp < min_cp || cp > 0x10_ffff || (0xd800..=0xdfff).contains(&cp) {
        return Err(EILSEQ);
    }
    Ok((cp, len))
}

fn decode_utf16(desc: &mut IconvDescriptor, inp: &[u8]) -> Result<(u32, usize), i32> {
    if inp.len() < 2 {
        return Err(EINVAL);
    }
    let mut off = 0usize;
    let be = match desc.from {
        Encoding::Utf16Be => true,
        Encoding::Utf16Le => false,
        Encoding::Utf16 => {
            if desc.bom_state == 0 {
                let first = u16::from_be_bytes([inp[0], inp[1]]);
                if first == 0xfeff {
                    desc.bom_state = 1;
                    off = 2;
                } else if first == 0xfffe {
                    desc.bom_state = 2;
                    off = 2;
                } else {
                    desc.bom_state = 1;
                }
            }
            desc.bom_state != 2
        }
        _ => true,
    };
    if inp.len() - off < 2 {
        return Err(EINVAL);
    }
    let u1 = if be {
        u16::from_be_bytes([inp[off], inp[off + 1]])
    } else {
        u16::from_le_bytes([inp[off], inp[off + 1]])
    };
    if (0xd800..=0xdbff).contains(&u1) {
        if inp.len() - off < 4 {
            return Err(EINVAL);
        }
        let u2 = if be {
            u16::from_be_bytes([inp[off + 2], inp[off + 3]])
        } else {
            u16::from_le_bytes([inp[off + 2], inp[off + 3]])
        };
        if !(0xdc00..=0xdfff).contains(&u2) {
            return Err(EILSEQ);
        }
        let cp = 0x1_0000 + ((u32::from(u1 - 0xd800) << 10) | u32::from(u2 - 0xdc00));
        Ok((cp, off + 4))
    } else if (0xdc00..=0xdfff).contains(&u1) {
        Err(EILSEQ)
    } else {
        Ok((u32::from(u1), off + 2))
    }
}

fn decode_utf32(desc: &mut IconvDescriptor, inp: &[u8]) -> Result<(u32, usize), i32> {
    if inp.len() < 4 {
        return Err(EINVAL);
    }
    let mut off = 0usize;
    let be = match desc.from {
        Encoding::Utf32Be => true,
        Encoding::Utf32Le => false,
        Encoding::Utf32 => {
            if desc.bom_state == 0 {
                let first = u32::from_be_bytes([inp[0], inp[1], inp[2], inp[3]]);
                if first == 0x0000_feff {
                    desc.bom_state = 1;
                    off = 4;
                } else if first == 0xfffe_0000 {
                    desc.bom_state = 2;
                    off = 4;
                } else {
                    desc.bom_state = 2;
                }
            }
            desc.bom_state == 1
        }
        _ => false,
    };
    if inp.len() - off < 4 {
        return Err(EINVAL);
    }
    let cp = if be {
        u32::from_be_bytes([inp[off], inp[off + 1], inp[off + 2], inp[off + 3]])
    } else {
        u32::from_le_bytes([inp[off], inp[off + 1], inp[off + 2], inp[off + 3]])
    };
    if cp > 0x10_ffff || (0xd800..=0xdfff).contains(&cp) {
        return Err(EILSEQ);
    }
    Ok((cp, off + 4))
}

fn encode_one(enc: Encoding, cp: u32, out: &mut [u8]) -> Result<usize, i32> {
    match enc {
        Encoding::Utf8 => {
            let need = if cp < 0x80 {
                1
            } else if cp < 0x800 {
                2
            } else if cp < 0x1_0000 {
                3
            } else {
                4
            };
            if out.len() < need {
                return Err(E2BIG);
            }
            match need {
                1 => out[0] = cp as u8,
                2 => {
                    out[0] = (0xc0 | (cp >> 6)) as u8;
                    out[1] = (0x80 | (cp & 0x3f)) as u8;
                }
                3 => {
                    out[0] = (0xe0 | (cp >> 12)) as u8;
                    out[1] = (0x80 | ((cp >> 6) & 0x3f)) as u8;
                    out[2] = (0x80 | (cp & 0x3f)) as u8;
                }
                _ => {
                    out[0] = (0xf0 | (cp >> 18)) as u8;
                    out[1] = (0x80 | ((cp >> 12) & 0x3f)) as u8;
                    out[2] = (0x80 | ((cp >> 6) & 0x3f)) as u8;
                    out[3] = (0x80 | (cp & 0x3f)) as u8;
                }
            }
            Ok(need)
        }
        Encoding::Ascii => {
            if cp >= 0x80 {
                return Err(EILSEQ);
            }
            if out.is_empty() {
                return Err(E2BIG);
            }
            out[0] = cp as u8;
            Ok(1)
        }
        Encoding::Iso8859_1 => {
            if cp > 0xff {
                return Err(EILSEQ);
            }
            if out.is_empty() {
                return Err(E2BIG);
            }
            out[0] = cp as u8;
            Ok(1)
        }
        Encoding::Cp1252 => {
            let b = if cp < 0x80 || (0xa0..=0xff).contains(&cp) {
                cp as u8
            } else if let Some(idx) = CP1252_80_9F.iter().position(|&v| u32::from(v) == cp) {
                (0x80 + idx) as u8
            } else {
                return Err(EILSEQ);
            };
            if out.is_empty() {
                return Err(E2BIG);
            }
            out[0] = b;
            Ok(1)
        }
        _ if table_for(enc).is_some() => {
            let b = if cp < 0xa0 {
                cp as u8
            } else {
                let tbl = table_for(enc).unwrap_or(&ISO8859_2);
                if let Some(idx) = tbl.iter().position(|&v| u32::from(v) == cp) {
                    (0xa0 + idx) as u8
                } else {
                    return Err(EILSEQ);
                }
            };
            if out.is_empty() {
                return Err(E2BIG);
            }
            out[0] = b;
            Ok(1)
        }
        Encoding::Utf16 | Encoding::Utf16Be | Encoding::Utf16Le => {
            let be = enc == Encoding::Utf16Be || enc == Encoding::Utf16;
            if cp < 0x1_0000 {
                if out.len() < 2 {
                    return Err(E2BIG);
                }
                let bytes = if be {
                    (cp as u16).to_be_bytes()
                } else {
                    (cp as u16).to_le_bytes()
                };
                out[0..2].copy_from_slice(&bytes);
                Ok(2)
            } else {
                if out.len() < 4 {
                    return Err(E2BIG);
                }
                let v = cp - 0x1_0000;
                let u1 = (0xd800 + (v >> 10)) as u16;
                let u2 = (0xdc00 + (v & 0x3ff)) as u16;
                if be {
                    out[0..2].copy_from_slice(&u1.to_be_bytes());
                    out[2..4].copy_from_slice(&u2.to_be_bytes());
                } else {
                    out[0..2].copy_from_slice(&u1.to_le_bytes());
                    out[2..4].copy_from_slice(&u2.to_le_bytes());
                }
                Ok(4)
            }
        }
        Encoding::Utf32 | Encoding::Utf32Be | Encoding::Utf32Le => {
            if out.len() < 4 {
                return Err(E2BIG);
            }
            let bytes = if enc == Encoding::Utf32Be {
                cp.to_be_bytes()
            } else {
                cp.to_le_bytes()
            };
            out[0..4].copy_from_slice(&bytes);
            Ok(4)
        }
        _ => Err(EILSEQ),
    }
}

/// Converts bytes from `inp` into `out` according to `desc`.
/// Returns `(in_consumed, out_written, non_reversible_count, optional_errno)`.
pub fn iconv_convert(
    desc: &mut IconvDescriptor,
    inp: &[u8],
    out: &mut [u8],
) -> (usize, usize, usize, Option<i32>) {
    let mut in_off = 0usize;
    let mut out_off = 0usize;
    let mut non_rev = 0usize;

    while in_off < inp.len() {
        let (cp, in_len) = match decode_one(desc, &inp[in_off..]) {
            Ok(pair) => pair,
            Err(err) => return (in_off, out_off, non_rev, Some(err)),
        };
        match encode_one(desc.to, cp, &mut out[out_off..]) {
            Ok(written) => {
                in_off += in_len;
                out_off += written;
            }
            Err(EILSEQ) if desc.ignore => {
                in_off += in_len;
                non_rev += 1;
            }
            Err(EILSEQ) if desc.translit => {
                match encode_one(desc.to, u32::from(b'?'), &mut out[out_off..]) {
                    Ok(written) => {
                        in_off += in_len;
                        out_off += written;
                        non_rev += 1;
                    }
                    Err(err) => return (in_off, out_off, non_rev, Some(err)),
                }
            }
            Err(err) => return (in_off, out_off, non_rev, Some(err)),
        }
    }
    (in_off, out_off, non_rev, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_8859_tables_roundtrip_all_256_bytes() {
        let charsets = [
            b"iso-8859-1".as_slice(),
            b"iso-8859-2",
            b"iso-8859-4",
            b"iso-8859-5",
            b"iso-8859-9",
            b"iso-8859-10",
            b"iso-8859-13",
            b"iso-8859-14",
            b"iso-8859-15",
            b"iso-8859-16",
        ];
        let mut all = [0u8; 256];
        for (i, slot) in all.iter_mut().enumerate() {
            *slot = (255 - i) as u8;
        }
        for &cs in &charsets {
            let mut to_u8 = IconvDescriptor::open(b"UTF-8", cs).expect("open to utf8");
            let mut back = IconvDescriptor::open(cs, b"UTF-8").expect("open back");
            let mut u8_buf = [0u8; 1024];
            let mut out_buf = [0u8; 256];
            let (c1, w1, nr1, e1) = iconv_convert(&mut to_u8, &all, &mut u8_buf);
            assert_eq!((c1, nr1, e1), (256, 0, None));
            let (c2, w2, nr2, e2) = iconv_convert(&mut back, &u8_buf[..w1], &mut out_buf);
            assert_eq!((c2, w2, nr2, e2), (w1, 256, 0, None));
            assert_eq!(out_buf, all);
        }
    }
}
