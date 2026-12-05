//! Pure-Rust `#![forbid(unsafe_code)]` DNS wire compression/decompression helpers (`<resolv.h>`).

/// Skips a DNS compressed/uncompressed domain name starting at `ptr` within `[ptr, eom)`.
/// Returns the number of wire bytes consumed, or `None` on malformed name/bounds error.
#[must_use]
pub fn dn_skipname(wire: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < wire.len() {
        let len = wire[i];
        if len == 0 {
            return Some(i + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if i + 1 >= wire.len() {
                return None;
            }
            return Some(i + 2);
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let step = 1usize + usize::from(len);
        if i + step > wire.len() {
            return None;
        }
        i += step;
    }
    None
}

/// Expands a compressed DNS wire name starting at `start_off` within `packet` into `dst`.
/// Returns `(wire_bytes_consumed_from_start, expanded_str_len_without_nul)` on success.
pub fn dn_expand(packet: &[u8], start_off: usize, dst: &mut [u8]) -> Option<(usize, usize)> {
    if start_off >= packet.len() || dst.is_empty() {
        return None;
    }
    let mut i = start_off;
    let mut d = 0usize;
    let mut consumed: Option<usize> = None;
    let mut jumps = 0usize;
    let max_jumps = packet.len().min(256);

    loop {
        if i >= packet.len() {
            return None;
        }
        let len = packet[i];
        if len == 0 {
            let end_len = consumed.unwrap_or_else(|| (i + 1) - start_off);
            if d > 0 && dst[d - 1] == b'.' {
                d -= 1;
            }
            if d >= dst.len() {
                return None;
            }
            dst[d] = 0;
            return Some((end_len, d));
        }
        if (len & 0xc0) == 0xc0 {
            if i + 1 >= packet.len() {
                return None;
            }
            let ptr = (usize::from(len & 0x3f) << 8) | usize::from(packet[i + 1]);
            if ptr >= packet.len() {
                return None;
            }
            if consumed.is_none() {
                consumed = Some((i + 2) - start_off);
            }
            jumps += 1;
            if jumps > max_jumps {
                return None;
            }
            i = ptr;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let llen = usize::from(len);
        if i + 1 + llen > packet.len() {
            return None;
        }
        if d > 0 {
            if d >= dst.len() {
                return None;
            }
            dst[d] = b'.';
            d += 1;
        }
        if d + llen >= dst.len() {
            return None;
        }
        for &ch in &packet[i + 1..i + 1 + llen] {
            if ch == 0 {
                return None;
            }
            dst[d] = ch;
            d += 1;
        }
        if d >= 255 {
            return None;
        }
        i += 1 + llen;
    }
}

/// Encodes a dotted domain name `exp` into DNS label wire format in `dst`.
/// Returns number of bytes written to `dst` on success.
pub fn dn_comp_simple(exp: &[u8], dst: &mut [u8]) -> Option<usize> {
    if exp.is_empty() || exp == b"." {
        if dst.is_empty() {
            return None;
        }
        dst[0] = 0;
        return Some(1);
    }
    let trimmed = exp.strip_suffix(b".").unwrap_or(exp);
    let mut out = 0usize;
    for label in trimmed.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if out + 1 + label.len() > dst.len() || out + 1 + label.len() >= 255 {
            return None;
        }
        dst[out] = label.len() as u8;
        out += 1;
        dst[out..out + label.len()].copy_from_slice(label);
        out += label.len();
    }
    if out >= dst.len() {
        return None;
    }
    dst[out] = 0;
    Some(out + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dn_expand_empty_and_ptr_to_zero() {
        let mut out = [b'X'; 16];
        assert_eq!(dn_expand(b"\0", 0, &mut out[..1]), Some((1, 0)));
        assert_eq!(out[0], 0);

        let pkt = [2u8, b'p', b'q', 0xc0, 5, 0];
        assert_eq!(dn_expand(&pkt, 0, &mut out[..3]), Some((5, 2)));
        assert_eq!(&out[..3], b"pq\0");

        let pkt2 = [0xc0u8, 2, 0];
        assert_eq!(dn_expand(&pkt2, 0, &mut out[..1]), Some((2, 0)));
        assert_eq!(out[0], 0);
    }
}
