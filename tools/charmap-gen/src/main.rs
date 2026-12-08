//! Generates the `purelibc-core` charset mapping tables from glibc's
//! `localedata/charmaps` sources.
//!
//! Usage: `charmap-gen <charset> <charmap-file> <output.rs>`
//!
//! The charmap is the same data glibc's `localedef` and the `tst-tables` iconv
//! consistency test use, so the generated tables reproduce glibc's gconv
//! modules. Every structural assumption the decoder makes is checked here and
//! the generator fails loudly instead of emitting a table that would diverge.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::process::ExitCode;

/// One `CHARMAP` line mapping a single code point.
struct Entry {
    cp: u32,
    bytes: Vec<u8>,
    /// `false` for `%IRREVERSIBLE%` lines (decode direction only).
    reversible: bool,
}

/// A commented-out multi-code-point line (`%<U00CA><U0304> /x88/x62`).
struct Composed {
    cps: Vec<u32>,
    bytes: Vec<u8>,
}

struct Charmap {
    entries: Vec<Entry>,
    composed: Vec<Composed>,
}

fn parse_ucs_names(s: &str) -> Result<(Vec<u32>, &str), String> {
    let mut cps = Vec::new();
    let mut rest = s;
    while let Some(r) = rest.strip_prefix("<U") {
        let end = r.find('>').ok_or_else(|| format!("unterminated name in {s:?}"))?;
        let cp = u32::from_str_radix(&r[..end], 16).map_err(|e| format!("{s:?}: {e}"))?;
        cps.push(cp);
        rest = &r[end + 1..];
    }
    if cps.is_empty() {
        return Err(format!("no <U....> name in {s:?}"));
    }
    if rest.starts_with("..") {
        return Err(format!("ranges are not supported: {s:?}"));
    }
    Ok((cps, rest))
}

fn parse_bytes(s: &str, escape: char) -> Result<Vec<u8>, String> {
    let field = s.split_whitespace().next().ok_or_else(|| format!("missing bytes in {s:?}"))?;
    let prefix = format!("{escape}x");
    let mut out = Vec::new();
    let mut rest = field;
    while !rest.is_empty() {
        let r = rest
            .strip_prefix(prefix.as_str())
            .ok_or_else(|| format!("bad byte sequence {field:?}"))?;
        let hex = r.get(..2).ok_or_else(|| format!("bad byte sequence {field:?}"))?;
        out.push(u8::from_str_radix(hex, 16).map_err(|e| format!("{field:?}: {e}"))?);
        rest = &r[2..];
    }
    if out.is_empty() || out.len() > 4 {
        return Err(format!("unsupported byte sequence length {field:?}"));
    }
    Ok(out)
}

fn parse_charmap(text: &str) -> Result<Charmap, String> {
    let mut escape = '\\';
    let mut comment = '#';
    let mut in_map = false;
    let mut entries = Vec::new();
    let mut composed = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if !in_map {
            if let Some(v) = line.strip_prefix("<escape_char>") {
                escape = v.trim().chars().next().ok_or("empty <escape_char>")?;
            } else if let Some(v) = line.strip_prefix("<comment_char>") {
                comment = v.trim().chars().next().ok_or("empty <comment_char>")?;
            } else if line == "CHARMAP" {
                in_map = true;
            }
            continue;
        }
        if line == "END CHARMAP" {
            return Ok(Charmap { entries, composed });
        }
        if line.is_empty() {
            continue;
        }
        let irreversible = format!("{comment}IRREVERSIBLE{comment}");
        let (body, reversible) = if let Some(b) = line.strip_prefix(irreversible.as_str()) {
            (b, false)
        } else if let Some(b) = line.strip_prefix(comment) {
            if b.starts_with("<U") {
                let (cps, rest) = parse_ucs_names(b)?;
                if cps.len() > 1 {
                    composed.push(Composed { cps, bytes: parse_bytes(rest, escape)? });
                }
            }
            continue;
        } else {
            (line, true)
        };
        let (cps, rest) = parse_ucs_names(body)?;
        if cps.len() != 1 {
            return Err(format!("uncommented multi-character line {line:?}"));
        }
        entries.push(Entry { cp: cps[0], bytes: parse_bytes(rest, escape)?, reversible });
    }
    Err("missing END CHARMAP".into())
}

/// Writes `values` as a `#[rustfmt::skip]` static array, 12 per line.
fn emit_array<T: std::fmt::LowerHex>(out: &mut String, doc: &str, name: &str, ty: &str, values: &[T], width: usize) {
    writeln!(out, "/// {doc}").unwrap();
    writeln!(out, "#[rustfmt::skip]").unwrap();
    writeln!(out, "pub(super) static {name}: [{ty}; {}] = [", values.len()).unwrap();
    for chunk in values.chunks(12) {
        out.push_str("   ");
        for v in chunk {
            write!(out, " 0x{v:0width$x},").unwrap();
        }
        out.push('\n');
    }
    out.push_str("];\n\n");
}

/// BIG5-HKSCS, laid out like glibc's `iconvdata/big5hkscs.c`: bytes 0x00-0x80
/// are themselves, two-byte characters have lead 0x87-0xFE and trail 0x40-0xFE
/// (`(lead - 0x87) * 195 + trail - 0x40`), and four codes decode to a base
/// letter plus a combining mark.
fn gen_big5hkscs(map: &Charmap) -> Result<String, String> {
    const LEAD_MIN: u32 = 0x87;
    const TRAIL_MIN: u32 = 0x40;
    const TRAIL_SPAN: u32 = 195;
    const ROWS: u32 = 0xfe - LEAD_MIN + 1;
    let size = (ROWS * TRAIL_SPAN) as usize;
    let mut decode = vec![0u32; size];
    let mut encode: BTreeMap<u32, u16> = BTreeMap::new();
    for e in &map.entries {
        match e.bytes.as_slice() {
            &[b] => {
                if u32::from(b) != e.cp || b > 0x80 {
                    return Err(format!("single byte {b:#04x} maps to U+{:04X}", e.cp));
                }
            }
            &[b1, b2] => {
                let (b1, b2) = (u32::from(b1), u32::from(b2));
                if !(LEAD_MIN..=0xfe).contains(&b1) || !(TRAIL_MIN..=0xfe).contains(&b2) {
                    return Err(format!("code {b1:02x}{b2:02x} outside the glibc table"));
                }
                let idx = ((b1 - LEAD_MIN) * TRAIL_SPAN + b2 - TRAIL_MIN) as usize;
                if decode[idx] != 0 {
                    return Err(format!("duplicate code {b1:02x}{b2:02x}"));
                }
                if e.cp == 0 {
                    return Err(format!("code {b1:02x}{b2:02x} maps to U+0000"));
                }
                decode[idx] = e.cp;
                if e.reversible && encode.insert(e.cp, ((b1 << 8) | b2) as u16).is_some() {
                    return Err(format!("U+{:04X} has two reversible codes", e.cp));
                }
            }
            other => return Err(format!("unexpected sequence {other:02x?}")),
        }
    }
    for b in 0..=0x80u32 {
        if !map.entries.iter().any(|e| e.bytes == [b as u8] && e.cp == b) {
            return Err(format!("single byte {b:#04x} missing"));
        }
    }
    let expected: [(&[u32], [u8; 2]); 4] = [
        (&[0xca, 0x304], [0x88, 0x62]),
        (&[0xca, 0x30c], [0x88, 0x64]),
        (&[0xea, 0x304], [0x88, 0xa3]),
        (&[0xea, 0x30c], [0x88, 0xa5]),
    ];
    if map.composed.len() != expected.len()
        || !expected.iter().all(|(cps, bytes)| {
            map.composed.iter().any(|c| c.cps == *cps && c.bytes == bytes)
        })
    {
        return Err("composed sequences differ from glibc's four special cases".into());
    }
    for code in [0x8866u16, 0x88a7] {
        if !encode.values().any(|&c| c == code) {
            return Err(format!("combining base {code:04x} is not encodable"));
        }
    }

    // Code points are BMP or in plane 2; store the low 16 bits plus a plane bit.
    let mut low = Vec::with_capacity(size);
    let mut plane2 = vec![0u8; size.div_ceil(8)];
    for (i, &cp) in decode.iter().enumerate() {
        if cp != 0 && cp & 0xffff == 0 {
            return Err(format!("U+{cp:04X} would read as unmapped"));
        }
        match cp >> 16 {
            0 => {}
            2 => plane2[i / 8] |= 1 << (i % 8),
            _ => return Err(format!("U+{cp:04X} is outside the BMP and plane 2")),
        }
        low.push(cp as u16);
    }
    let (mut bmp_cp, mut bmp_code, mut sip_cp, mut sip_code) = (vec![], vec![], vec![], vec![]);
    for (&cp, &code) in &encode {
        match cp >> 16 {
            0 => {
                bmp_cp.push(cp as u16);
                bmp_code.push(code);
            }
            2 => {
                sip_cp.push(cp as u16);
                sip_code.push(code);
            }
            _ => return Err(format!("U+{cp:04X} is outside the BMP and plane 2")),
        }
    }

    let mut out = String::new();
    out.push_str(
        "//! BIG5-HKSCS (HKSCS-2008) mapping tables.\n\
         //!\n\
         //! Generated by `tools/charmap-gen` from glibc `localedata/charmaps/BIG5-HKSCS`.\n\
         //! Do not edit; regenerate instead.\n\n",
    );
    emit_array(
        &mut out,
        "Low 16 bits of the code point of each two-byte code, indexed by \
         `(lead - 0x87) * 195 + trail - 0x40`; 0 = unmapped.",
        "DECODE_LOW",
        "u16",
        &low,
        4,
    );
    emit_array(
        &mut out,
        "Bit `i` set: entry `i` of [`DECODE_LOW`] lies in plane 2 (U+2xxxx).",
        "DECODE_PLANE2",
        "u8",
        &plane2,
        2,
    );
    emit_array(&mut out, "Encodable BMP code points, ascending.", "ENCODE_BMP_CP", "u16", &bmp_cp, 4);
    emit_array(&mut out, "Codes of [`ENCODE_BMP_CP`].", "ENCODE_BMP_CODE", "u16", &bmp_code, 4);
    emit_array(
        &mut out,
        "Encodable plane-2 code points (low 16 bits), ascending.",
        "ENCODE_SIP_CP",
        "u16",
        &sip_cp,
        4,
    );
    emit_array(&mut out, "Codes of [`ENCODE_SIP_CP`].", "ENCODE_SIP_CODE", "u16", &sip_code, 4);
    out.truncate(out.trim_end().len());
    out.push('\n');
    Ok(out)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let [_, charset, input, output] = args.as_slice() else {
        return Err("usage: charmap-gen <charset> <charmap-file> <output.rs>".into());
    };
    let text = std::fs::read_to_string(input).map_err(|e| format!("{input}: {e}"))?;
    let map = parse_charmap(&text)?;
    let generated = match charset.as_str() {
        "BIG5-HKSCS" => gen_big5hkscs(&map)?,
        other => return Err(format!("unsupported charset {other}")),
    };
    std::fs::write(output, generated).map_err(|e| format!("{output}: {e}"))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("charmap-gen: {e}");
            ExitCode::FAILURE
        }
    }
}
