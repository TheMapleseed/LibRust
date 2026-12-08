//! BIG5-HKSCS (HKSCS-2008), converting exactly like glibc's
//! `iconvdata/big5hkscs.c`.
//!
//! Bytes 0x00-0x80 are themselves and 0xFF is invalid; every other byte leads a
//! two-byte character. Four codes stand for a base letter followed by a
//! combining mark and decode to two characters, and encoding U+00CA or U+00EA
//! is deferred until the next character shows whether they combine.
//!
//! State (`mbstate_t::__count`): bits 0-2 count buffered input bytes (the lead
//! byte, kept in `__value`); bits 3 and up hold the pending second character of
//! a decoded pair, or the pending code of a deferred base letter when encoding.

use super::big5hkscs_table as table;
use crate::types::mbstate_t;
use crate::wchar::MbDecode;

const LEAD_MIN: u8 = 0x87;
const TRAIL_MIN: u8 = 0x40;
const TRAIL_MAX: u8 = 0xfe;
const TRAIL_SPAN: usize = 195;
const PENDING_SHIFT: u32 = 3;
const BUFFERED_MASK: u32 = 0b111;

/// Codes that decode to a base letter and a combining mark.
const COMPOSED: [(u16, u32, u32); 4] = [
    (0x8862, 0x00ca, 0x0304),
    (0x8864, 0x00ca, 0x030c),
    (0x88a3, 0x00ea, 0x0304),
    (0x88a5, 0x00ea, 0x030c),
];

/// Base letters whose encoding waits for a combining mark, with their own codes.
const DEFERRED_BASES: [(u32, u16); 2] = [(0x00ca, 0x8866), (0x00ea, 0x88a7)];

/// The composed code for the deferred base `base_code` followed by `mark`.
fn combine(base_code: u16, mark: u32) -> Option<u16> {
    let &(base, _) = DEFERRED_BASES.iter().find(|&&(_, c)| c == base_code)?;
    COMPOSED
        .iter()
        .find(|&&(_, b, m)| b == base && m == mark)
        .map(|&(code, _, _)| code)
}

fn pending(state: &mbstate_t) -> u32 {
    (state.__count as u32) >> PENDING_SHIFT
}

fn set_pending(state: &mut mbstate_t, value: u32) {
    let buffered = (state.__count as u32) & BUFFERED_MASK;
    state.__count = ((value << PENDING_SHIFT) | buffered) as i32;
}

/// The character of the two-byte code `lead trail`, if it is mapped.
pub fn decode_pair(lead: u8, trail: u8) -> Option<u32> {
    if lead < LEAD_MIN || lead == 0xff || !(TRAIL_MIN..=TRAIL_MAX).contains(&trail) {
        return None;
    }
    let idx = usize::from(lead - LEAD_MIN) * TRAIL_SPAN + usize::from(trail - TRAIL_MIN);
    let low = *table::DECODE_LOW.get(idx)?;
    if low == 0 {
        return None;
    }
    let plane2 = table::DECODE_PLANE2.get(idx / 8)? & (1 << (idx % 8)) != 0;
    Some(u32::from(low) | if plane2 { 0x2_0000 } else { 0 })
}

/// The two-byte code of `wc` (above U+0080), if it is encodable.
pub fn encode(wc: u32) -> Option<[u8; 2]> {
    let (cps, codes) = match wc >> 16 {
        0 => (&table::ENCODE_BMP_CP[..], &table::ENCODE_BMP_CODE[..]),
        2 => (&table::ENCODE_SIP_CP[..], &table::ENCODE_SIP_CODE[..]),
        _ => return None,
    };
    let i = cps.binary_search(&(wc as u16)).ok()?;
    Some(codes.get(i)?.to_be_bytes())
}

/// One `mbrtowc` step over the new input `bytes`.
///
/// `MbDecode::Char(0, wc)` delivers the pending second character of a pair
/// without consuming input, as glibc does.
pub fn mbrtowc(state: &mut mbstate_t, bytes: &[u8]) -> MbDecode {
    let queued = pending(state);
    if queued != 0 {
        set_pending(state, 0);
        return MbDecode::Char(0, queued);
    }
    let buffered = (state.__count as u32) & BUFFERED_MASK;
    let (lead, mut used) = if buffered == 1 {
        (state.__value as u8, 0usize)
    } else {
        let Some(&b) = bytes.first() else {
            return MbDecode::Incomplete;
        };
        if b == 0 {
            return MbDecode::Nul;
        }
        if b <= 0x80 {
            return MbDecode::Char(1, u32::from(b));
        }
        if b == 0xff {
            return MbDecode::Invalid;
        }
        (b, 1usize)
    };
    let Some(&trail) = bytes.get(used) else {
        state.__count = 1;
        state.__value = u32::from(lead);
        return MbDecode::Incomplete;
    };
    used += 1;
    *state = mbstate_t::default();
    if let Some(wc) = decode_pair(lead, trail) {
        return MbDecode::Char(used, wc);
    }
    let code = u16::from_be_bytes([lead, trail]);
    match COMPOSED.iter().find(|&&(c, _, _)| c == code) {
        Some(&(_, base, mark)) => {
            set_pending(state, mark);
            MbDecode::Char(used, base)
        }
        None => MbDecode::Invalid,
    }
}

/// How many leading bytes of [`wcrtomb`]`(state, wc)` flush a deferred base
/// letter that `wc` does not combine with (0 if nothing is flushed).
pub fn flush_len(state: &mbstate_t, wc: u32) -> usize {
    let last = pending(state);
    if last == 0 || combine(last as u16, wc).is_some() {
        0
    } else {
        2
    }
}

/// One `wcrtomb` step: writes the bytes for `wc` (a NUL `wc` first flushes a
/// deferred base letter) into `out` and returns their count.
///
/// Unicode tag characters (U+E0000-U+E007F) produce no output, as in glibc;
/// `None` means `wc` is not representable (`EILSEQ`).
pub fn wcrtomb(state: &mut mbstate_t, wc: u32, out: &mut [u8; 8]) -> Option<usize> {
    let mut n = 0usize;
    let last = pending(state);
    if last != 0 {
        set_pending(state, 0);
        if let Some(code) = combine(last as u16, wc) {
            out[..2].copy_from_slice(&code.to_be_bytes());
            return Some(2);
        }
        out[..2].copy_from_slice(&(last as u16).to_be_bytes());
        n = 2;
    }
    if wc <= 0x80 {
        out[n] = wc as u8;
        return Some(n + 1);
    }
    if let Some(code) = encode(wc) {
        if DEFERRED_BASES.iter().any(|&(base, _)| base == wc) {
            set_pending(state, u32::from(u16::from_be_bytes(code)));
            return Some(n);
        }
        out[n..n + 2].copy_from_slice(&code);
        return Some(n + 2);
    }
    if wc >> 7 == 0xe_0000 >> 7 {
        return Some(n);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_all(input: &[u8]) -> std::vec::Vec<u32> {
        let mut st = mbstate_t::default();
        let mut out = std::vec::Vec::new();
        let mut pos = 0;
        loop {
            match mbrtowc(&mut st, &input[pos..]) {
                MbDecode::Char(used, wc) => {
                    out.push(wc);
                    pos += used;
                }
                MbDecode::Nul => return out,
                other => panic!("unexpected {other:?} at {pos}"),
            }
        }
    }

    #[test]
    fn decodes_ascii_pairs_and_composed_codes() {
        assert_eq!(decode_all(b"A\x80\x88\x66\0"), [0x41, 0x80, 0xca]);
        assert_eq!(decode_all(b"\x88\x62\0"), [0xca, 0x304]);
        assert_eq!(decode_all(b"\x88\xa5x\0"), [0xea, 0x30c, 0x78]);
    }

    #[test]
    fn decodes_plane2_characters() {
        // 0x8740 is U+43F0; the table holds plane-2 entries such as U+2A3A9.
        assert_eq!(decode_pair(0x87, 0x40), Some(0x43f0));
        let plane2 = table::DECODE_PLANE2.iter().position(|&b| b != 0).unwrap() * 8;
        let bit = table::DECODE_PLANE2[plane2 / 8].trailing_zeros() as usize;
        let idx = plane2 + bit;
        let (lead, trail) = (
            LEAD_MIN + (idx / TRAIL_SPAN) as u8,
            TRAIL_MIN + (idx % TRAIL_SPAN) as u8,
        );
        let wc = decode_pair(lead, trail).unwrap();
        assert_eq!(wc >> 16, 2);
        assert_eq!(encode(wc), Some([lead, trail]));
    }

    #[test]
    fn incomplete_and_invalid_input() {
        let mut st = mbstate_t::default();
        assert_eq!(mbrtowc(&mut st, b"\x88"), MbDecode::Incomplete);
        assert_eq!(mbrtowc(&mut st, b"\x62"), MbDecode::Char(1, 0xca));
        assert_eq!(mbrtowc(&mut st, b""), MbDecode::Char(0, 0x304));
        assert_eq!(st, mbstate_t::default());
        assert_eq!(mbrtowc(&mut st, b"\xff"), MbDecode::Invalid);
        assert_eq!(mbrtowc(&mut st, b"\x81\x40"), MbDecode::Invalid);
        assert_eq!(mbrtowc(&mut st, b"\x88\x3f"), MbDecode::Invalid);
    }

    #[test]
    fn encodes_with_deferred_bases() {
        let mut st = mbstate_t::default();
        let mut out = [0u8; 8];
        assert_eq!(wcrtomb(&mut st, 0xca, &mut out), Some(0));
        assert_eq!(wcrtomb(&mut st, 0x304, &mut out), Some(2));
        assert_eq!(&out[..2], b"\x88\x62");
        assert_eq!(st, mbstate_t::default());

        assert_eq!(wcrtomb(&mut st, 0xea, &mut out), Some(0));
        assert_eq!(wcrtomb(&mut st, 0x41, &mut out), Some(3));
        assert_eq!(&out[..3], b"\x88\xa7A");

        assert_eq!(wcrtomb(&mut st, 0xca, &mut out), Some(0));
        assert_eq!(wcrtomb(&mut st, 0, &mut out), Some(3));
        assert_eq!(&out[..3], b"\x88\x66\0");
        assert_eq!(st, mbstate_t::default());

        assert_eq!(wcrtomb(&mut st, 0x43f0, &mut out), Some(2));
        assert_eq!(&out[..2], b"\x87\x40");
        assert_eq!(wcrtomb(&mut st, 0xe0041, &mut out), Some(0));
        assert_eq!(wcrtomb(&mut st, 0x10ffff, &mut out), None);
    }

    #[test]
    fn every_reversible_entry_round_trips() {
        for (cps, codes, plane) in [
            (&table::ENCODE_BMP_CP[..], &table::ENCODE_BMP_CODE[..], 0u32),
            (
                &table::ENCODE_SIP_CP[..],
                &table::ENCODE_SIP_CODE[..],
                0x2_0000,
            ),
        ] {
            for (&cp, &code) in cps.iter().zip(codes) {
                let [lead, trail] = code.to_be_bytes();
                assert_eq!(decode_pair(lead, trail), Some(u32::from(cp) | plane));
            }
        }
    }
}
