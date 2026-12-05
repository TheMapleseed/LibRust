//! Pure-Rust `#![forbid(unsafe_code)]` POSIX `crypt`, `encrypt`, and `setkey` primitives.
//!
//! Implements traditional 56-bit DES (`crypt`, `encrypt`, `setkey`), MD5 (`$1$`),
//! SHA-256 (`$5$`), and SHA-512 (`$6$`) password hashing algorithms.

const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

#[inline]
const fn atoi64(b: u8) -> Option<u8> {
    match b {
        b'.' => Some(0),
        b'/' => Some(1),
        b'0'..=b'9' => Some(b - b'0' + 2),
        b'A'..=b'Z' => Some(b - b'A' + 12),
        b'a'..=b'z' => Some(b - b'a' + 38),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// DES tables (1-based bit positions stored as 0..64 indices for direct shifts)
// ---------------------------------------------------------------------------

const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

const KEY_SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

const EXP: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

const PBOX: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

const SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

/// Precomputed DES 16-round subkey schedule.
#[derive(Clone, Copy)]
pub struct DesKey {
    subkeys: [u64; 16],
}

impl DesKey {
    /// Zeroed DES subkey schedule.
    #[must_use]
    pub const fn new() -> Self {
        Self { subkeys: [0; 16] }
    }

    /// Generates 16 48-bit round subkeys from a 64-bit DES key (`bit 0` = MSB bit 1).
    #[must_use]
    pub fn from_u64(key64: u64) -> Self {
        let mut perm = 0u64;
        for (dst_idx, &src_bit) in PC1.iter().enumerate() {
            let b = (key64 >> (64 - u32::from(src_bit))) & 1;
            perm |= b << (55 - dst_idx);
        }
        let mut c = ((perm >> 28) & 0x0fff_ffff) as u32;
        let mut d = (perm & 0x0fff_ffff) as u32;
        let mut subkeys = [0u64; 16];
        for (round, &shift) in KEY_SHIFTS.iter().enumerate() {
            c = ((c << shift) | (c >> (28 - shift))) & 0x0fff_ffff;
            d = ((d << shift) | (d >> (28 - shift))) & 0x0fff_ffff;
            let cd = (u64::from(c) << 28) | u64::from(d);
            let mut k48 = 0u64;
            for (dst_idx, &src_bit) in PC2.iter().enumerate() {
                let b = (cd >> (56 - u32::from(src_bit))) & 1;
                k48 |= b << (47 - dst_idx);
            }
            subkeys[round] = k48;
        }
        Self { subkeys }
    }

    /// Parses 64-byte POSIX `setkey(3)` bit vector (each byte's bit 0 is a key bit).
    #[must_use]
    pub fn from_posix_bits(bits: &[u8; 64]) -> Self {
        let mut key64 = 0u64;
        for (i, &b) in bits.iter().enumerate() {
            key64 |= u64::from(b & 1) << (63 - i);
        }
        Self::from_u64(key64)
    }

    /// Applies standard DES ECB encryption (`decrypt == false`) or decryption (`decrypt == true`)
    /// to a 64-byte POSIX bit array in place (`encrypt(3)`).
    pub fn transform_posix_bits(&self, block: &mut [u8; 64], decrypt: bool) {
        let mut blk = 0u64;
        for (i, &b) in block.iter().enumerate() {
            blk |= u64::from(b & 1) << (63 - i);
        }
        let out = self.des_core(blk, 0, decrypt);
        for (i, slot) in block.iter_mut().enumerate() {
            *slot = ((out >> (63 - i)) & 1) as u8;
        }
    }

    fn des_core(&self, input: u64, salt12: u16, decrypt: bool) -> u64 {
        let mut ip = 0u64;
        for (dst_idx, &src_bit) in IP.iter().enumerate() {
            let b = (input >> (64 - u32::from(src_bit))) & 1;
            ip |= b << (63 - dst_idx);
        }
        let mut l = (ip >> 32) as u32;
        let mut r = ip as u32;

        for round in 0..16 {
            let k = if decrypt {
                self.subkeys[15 - round]
            } else {
                self.subkeys[round]
            };
            let mut er = 0u64;
            for (dst_idx, &src_bit) in EXP.iter().enumerate() {
                let b = (u64::from(r) >> (32 - u32::from(src_bit))) & 1;
                er |= b << (47 - dst_idx);
            }
            // Apply 12-bit Unix crypt salt permutation (swaps bits `i` and `i + 24` in 48-bit space).
            if salt12 != 0 {
                let hi = (er >> 24) & 0xff_ffff;
                let lo = er & 0xff_ffff;
                let diff = (hi ^ lo) & u64::from(salt12);
                er ^= (diff << 24) | diff;
            }
            let x = er ^ k;
            let mut s_out = 0u32;
            for (box_idx, sbox) in SBOX.iter().enumerate() {
                let chunk = ((x >> (42 - box_idx * 6)) & 0x3f) as usize;
                let row = ((chunk & 0x20) >> 4) | (chunk & 1);
                let col = (chunk >> 1) & 0x0f;
                let val = sbox[row * 16 + col];
                s_out |= u32::from(val) << (28 - box_idx * 4);
            }
            let mut f = 0u32;
            for (dst_idx, &src_bit) in PBOX.iter().enumerate() {
                let b = (s_out >> (32 - u32::from(src_bit))) & 1;
                f |= b << (31 - dst_idx);
            }
            let next_r = l ^ f;
            l = r;
            r = next_r;
        }
        // Final 32-bit half swap before FP.
        let combined = (u64::from(r) << 32) | u64::from(l);
        let mut fp = 0u64;
        for (dst_idx, &src_bit) in FP.iter().enumerate() {
            let b = (combined >> (64 - u32::from(src_bit))) & 1;
            fp |= b << (63 - dst_idx);
        }
        fp
    }
}

impl Default for DesKey {
    fn default() -> Self {
        Self::new()
    }
}

fn crypt_des(pw: &[u8], salt: &[u8], out: &mut [u8; 128]) -> Option<usize> {
    if salt.len() < 2 {
        return None;
    }
    let s0 = atoi64(salt[0])?;
    let s1 = atoi64(salt[1])?;
    let salt12 = u16::from(s0) | (u16::from(s1) << 6);

    let mut key64 = 0u64;
    for i in 0..8 {
        let ch = pw.get(i).copied().unwrap_or(0);
        let b = (ch & 0x7f) << 1;
        key64 |= u64::from(b) << (56 - i * 8);
    }
    let sched = DesKey::from_u64(key64);
    let mut val = 0u64;
    for _ in 0..25 {
        val = sched.des_core(val, salt12, false);
    }
    out[0] = salt[0];
    out[1] = salt[1];
    // Encode 64 bits + 2 trailing zero bits as 11 6-bit base64 characters (MSB-first).
    let mut padded = val;
    for idx in 0..11 {
        let shift = 58usize.saturating_sub(idx * 6);
        let c = if idx == 10 {
            ((padded & 0x0f) << 2) as usize
        } else {
            ((padded >> shift) & 0x3f) as usize
        };
        out[2 + idx] = ITOA64[c];
        if idx == 10 {
            padded = 0;
        }
    }
    let _ = padded;
    out[13] = 0;
    Some(13)
}

// ---------------------------------------------------------------------------
// MD5 (`$1$`)
// ---------------------------------------------------------------------------

struct Md5 {
    state: [u32; 4],
    count: u64,
    buf: [u8; 64],
}

impl Md5 {
    fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            count: 0,
            buf: [0; 64],
        }
    }

    fn update(&mut self, data: &[u8]) {
        let mut idx = (self.count % 64) as usize;
        self.count += data.len() as u64;
        let mut off = 0usize;
        if idx > 0 {
            let take = (64 - idx).min(data.len());
            self.buf[idx..idx + take].copy_from_slice(&data[..take]);
            idx += take;
            off += take;
            if idx == 64 {
                let blk = self.buf;
                self.transform(&blk);
                idx = 0;
            }
        }
        while off + 64 <= data.len() {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[off..off + 64]);
            self.transform(&blk);
            off += 64;
        }
        if off < data.len() {
            let rem = data.len() - off;
            self.buf[idx..idx + rem].copy_from_slice(&data[off..]);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.count.wrapping_mul(8);
        self.update(&[0x80]);
        let idx = (self.count % 64) as usize;
        let pad_len = if idx <= 56 { 56 - idx } else { 120 - idx };
        let zeros = [0u8; 64];
        self.update(&zeros[..pad_len]);
        self.update(&bit_len.to_le_bytes());
        let mut out = [0u8; 16];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn transform(&mut self, block: &[u8; 64]) {
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        let mut m = [0u32; 16];
        for (i, slot) in m.iter_mut().enumerate() {
            *slot = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) =
            (self.state[0], self.state[1], self.state[2], self.state[3]);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = temp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

fn b64_from_24bit(b2: u8, b1: u8, b0: u8, n: usize, dst: &mut [u8], pos: &mut usize) {
    let mut w = (u32::from(b2) << 16) | (u32::from(b1) << 8) | u32::from(b0);
    for _ in 0..n {
        if *pos < dst.len() {
            dst[*pos] = ITOA64[(w & 0x3f) as usize];
            *pos += 1;
        }
        w >>= 6;
    }
}

fn crypt_md5(pw: &[u8], salt_field: &[u8], out: &mut [u8; 128]) -> Option<usize> {
    let mut salt_end = salt_field
        .iter()
        .position(|&b| b == b'$')
        .unwrap_or(salt_field.len());
    salt_end = salt_end.min(8);
    let salt = &salt_field[..salt_end];

    let mut ctx1 = Md5::new();
    ctx1.update(pw);
    ctx1.update(salt);
    ctx1.update(pw);
    let alt = ctx1.finalize();

    let mut ctx = Md5::new();
    ctx.update(pw);
    ctx.update(b"$1$");
    ctx.update(salt);

    let mut plen = pw.len();
    while plen > 16 {
        ctx.update(&alt);
        plen -= 16;
    }
    ctx.update(&alt[..plen]);

    let mut i = pw.len();
    while i > 0 {
        if (i & 1) != 0 {
            ctx.update(&[0]);
        } else {
            ctx.update(&pw[..1.min(pw.len())]);
        }
        i >>= 1;
    }
    let mut digest = ctx.finalize();

    for round in 0..1000u32 {
        let mut c = Md5::new();
        if (round & 1) != 0 {
            c.update(pw);
        } else {
            c.update(&digest);
        }
        if !round.is_multiple_of(3) {
            c.update(salt);
        }
        if !round.is_multiple_of(7) {
            c.update(pw);
        }
        if (round & 1) != 0 {
            c.update(&digest);
        } else {
            c.update(pw);
        }
        digest = c.finalize();
    }

    let mut pos = 0usize;
    out[pos..pos + 3].copy_from_slice(b"$1$");
    pos += 3;
    out[pos..pos + salt.len()].copy_from_slice(salt);
    pos += salt.len();
    out[pos] = b'$';
    pos += 1;

    b64_from_24bit(digest[0], digest[6], digest[12], 4, out, &mut pos);
    b64_from_24bit(digest[1], digest[7], digest[13], 4, out, &mut pos);
    b64_from_24bit(digest[2], digest[8], digest[14], 4, out, &mut pos);
    b64_from_24bit(digest[3], digest[9], digest[15], 4, out, &mut pos);
    b64_from_24bit(digest[4], digest[10], digest[5], 4, out, &mut pos);
    b64_from_24bit(0, 0, digest[11], 2, out, &mut pos);
    out[pos] = 0;
    Some(pos)
}

// ---------------------------------------------------------------------------
// SHA-256 (`$5$`) and SHA-512 (`$6$`)
// ---------------------------------------------------------------------------

struct Sha256 {
    state: [u32; 8],
    count: u64,
    buf: [u8; 64],
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            count: 0,
            buf: [0; 64],
        }
    }

    fn update(&mut self, data: &[u8]) {
        let mut idx = (self.count % 64) as usize;
        self.count += data.len() as u64;
        let mut off = 0usize;
        if idx > 0 {
            let take = (64 - idx).min(data.len());
            self.buf[idx..idx + take].copy_from_slice(&data[..take]);
            idx += take;
            off += take;
            if idx == 64 {
                let blk = self.buf;
                self.transform(&blk);
                idx = 0;
            }
        }
        while off + 64 <= data.len() {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[off..off + 64]);
            self.transform(&blk);
            off += 64;
        }
        if off < data.len() {
            let rem = data.len() - off;
            self.buf[idx..idx + rem].copy_from_slice(&data[off..]);
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.count.wrapping_mul(8);
        self.update(&[0x80]);
        let idx = (self.count % 64) as usize;
        let pad_len = if idx <= 56 { 56 - idx } else { 120 - idx };
        let zeros = [0u8; 64];
        self.update(&zeros[..pad_len]);
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn transform(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

struct Sha512 {
    state: [u64; 8],
    count_lo: u64,
    count_hi: u64,
    buf: [u8; 128],
}

impl Sha512 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09_e667_f3bc_c908,
                0xbb67_ae85_84ca_a73b,
                0x3c6e_f372_fe94_f82b,
                0xa54f_f53a_5f1d_36f1,
                0x510e_527f_ade6_82d1,
                0x9b05_688c_2b3e_6c1f,
                0x1f83_d9ab_fb41_bd6b,
                0x5be0_cd19_137e_2179,
            ],
            count_lo: 0,
            count_hi: 0,
            buf: [0; 128],
        }
    }

    fn update(&mut self, data: &[u8]) {
        let mut idx = (self.count_lo % 128) as usize;
        let (new_lo, carry) = self.count_lo.overflowing_add(data.len() as u64);
        self.count_lo = new_lo;
        if carry {
            self.count_hi = self.count_hi.wrapping_add(1);
        }
        let mut off = 0usize;
        if idx > 0 {
            let take = (128 - idx).min(data.len());
            self.buf[idx..idx + take].copy_from_slice(&data[..take]);
            idx += take;
            off += take;
            if idx == 128 {
                let blk = self.buf;
                self.transform(&blk);
                idx = 0;
            }
        }
        while off + 128 <= data.len() {
            let mut blk = [0u8; 128];
            blk.copy_from_slice(&data[off..off + 128]);
            self.transform(&blk);
            off += 128;
        }
        if off < data.len() {
            let rem = data.len() - off;
            self.buf[idx..idx + rem].copy_from_slice(&data[off..]);
        }
    }

    fn finalize(mut self) -> [u8; 64] {
        let bits_lo = self.count_lo.wrapping_mul(8);
        let bits_hi = self.count_hi.wrapping_mul(8) | (self.count_lo >> 61);
        self.update(&[0x80]);
        let idx = (self.count_lo % 128) as usize;
        let pad_len = if idx <= 112 { 112 - idx } else { 240 - idx };
        let zeros = [0u8; 128];
        if pad_len > 128 {
            self.update(&zeros);
            self.update(&zeros[..pad_len - 128]);
        } else {
            self.update(&zeros[..pad_len]);
        }
        self.update(&bits_hi.to_be_bytes());
        self.update(&bits_lo.to_be_bytes());
        let mut out = [0u8; 64];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn transform(&mut self, block: &[u8; 128]) {
        const K: [u64; 80] = [
            0x428a2f98d728ae22,
            0x7137449123ef65cd,
            0xb5c0fbcfec4d3b2f,
            0xe9b5dba58189dbbc,
            0x3956c25bf348b538,
            0x59f111f1b605d019,
            0x923f82a4af194f9b,
            0xab1c5ed5da6d8118,
            0xd807aa98a3030242,
            0x12835b0145706fbe,
            0x243185be4ee4b28c,
            0x550c7dc3d5ffb4e2,
            0x72be5d74f27b896f,
            0x80deb1fe3b1696b1,
            0x9bdc06a725c71235,
            0xc19bf174cf692694,
            0xe49b69c19ef14ad2,
            0xefbe4786384f25e3,
            0x0fc19dc68b8cd5b5,
            0x240ca1cc77ac9c65,
            0x2de92c6f592b0275,
            0x4a7484aa6ea6e483,
            0x5cb0a9dcbd41fbd4,
            0x76f988da831153b5,
            0x983e5152ee66dfab,
            0xa831c66d2db43210,
            0xb00327c898fb213f,
            0xbf597fc7beef0ee4,
            0xc6e00bf33da88fc2,
            0xd5a79147930aa725,
            0x06ca6351e003826f,
            0x142929670a0e6e70,
            0x27b70a8546d22ffc,
            0x2e1b21385c26c926,
            0x4d2c6dfc5ac42aed,
            0x53380d139d95b3df,
            0x650a73548baf63de,
            0x766a0abb3c77b2a8,
            0x81c2c92e47edaee6,
            0x92722c851482353b,
            0xa2bfe8a14cf10364,
            0xa81a664bbc423001,
            0xc24b8b70d0f89791,
            0xc76c51a30654be30,
            0xd192e819d6ef5218,
            0xd69906245565a910,
            0xf40e35855771202a,
            0x106aa07032bbd1b8,
            0x19a4c116b8d2d0c8,
            0x1e376c085141ab53,
            0x2748774cdf8eeb99,
            0x34b0bcb5e19b48a8,
            0x391c0cb3c5c95a63,
            0x4ed8aa4ae3418acb,
            0x5b9cca4f7763e373,
            0x682e6ff3d6b2b8a3,
            0x748f82ee5defb2fc,
            0x78a5636f43172f60,
            0x84c87814a1f0ab72,
            0x8cc702081a6439ec,
            0x90befffa23631e28,
            0xa4506cebde82bde9,
            0xbef9a3f7b2c67915,
            0xc67178f2e372532b,
            0xca273eceea26619c,
            0xd186b8c721c0c207,
            0xeada7dd6cde0eb1e,
            0xf57d4f7fee6ed178,
            0x06f067aa72176fba,
            0x0a637dc5a2c898a6,
            0x113f9804bef90dae,
            0x1b710b35131c471b,
            0x28db77f523047d84,
            0x32caab7b40c72493,
            0x3c9ebe0a15c9bebc,
            0x431d67c49c100d4c,
            0x4cc5d4becb3e42b6,
            0x597f299cfc657e2a,
            0x5fcb6fab3ad6faec,
            0x6c44198c4a475817,
        ];
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                block[i * 8],
                block[i * 8 + 1],
                block[i * 8 + 2],
                block[i * 8 + 3],
                block[i * 8 + 4],
                block[i * 8 + 5],
                block[i * 8 + 6],
                block[i * 8 + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

fn parse_sha_rounds(rest: &[u8]) -> (u32, bool, &[u8]) {
    if let Some(after_pfx) = rest.strip_prefix(b"rounds=")
        && let Some(dollar) = after_pfx.iter().position(|&b| b == b'$')
    {
        let num_slice = &after_pfx[..dollar];
        if !num_slice.is_empty() && num_slice.iter().all(|b| b.is_ascii_digit()) {
            let mut val = 0u64;
            for &d in num_slice {
                val = val.saturating_mul(10).saturating_add(u64::from(d - b'0'));
            }
            let clamped = val.clamp(1000, 999_999_999) as u32;
            return (clamped, true, &after_pfx[dollar + 1..]);
        }
    }
    (5000, false, rest)
}

fn write_rounds_header(
    out: &mut [u8],
    pos: &mut usize,
    prefix: &[u8],
    rounds: u32,
    custom: bool,
    salt: &[u8],
) {
    out[*pos..*pos + prefix.len()].copy_from_slice(prefix);
    *pos += prefix.len();
    if custom {
        out[*pos..*pos + 7].copy_from_slice(b"rounds=");
        *pos += 7;
        let mut digits = [0u8; 16];
        let mut d = 0usize;
        let mut r = rounds;
        loop {
            digits[d] = b'0' + (r % 10) as u8;
            d += 1;
            r /= 10;
            if r == 0 {
                break;
            }
        }
        while d > 0 {
            d -= 1;
            out[*pos] = digits[d];
            *pos += 1;
        }
        out[*pos] = b'$';
        *pos += 1;
    }
    out[*pos..*pos + salt.len()].copy_from_slice(salt);
    *pos += salt.len();
    out[*pos] = b'$';
    *pos += 1;
}

fn feed_repeated(feed: &mut dyn FnMut(&[u8]), src: &[u8], mut total: usize) {
    while total > src.len() && !src.is_empty() {
        feed(src);
        total -= src.len();
    }
    if total > 0 && !src.is_empty() {
        feed(&src[..total]);
    }
}

fn crypt_sha256(pw: &[u8], rest: &[u8], out: &mut [u8; 128]) -> Option<usize> {
    let (rounds, custom, salt_part) = parse_sha_rounds(rest);
    let salt_end = salt_part
        .iter()
        .position(|&b| b == b'$')
        .unwrap_or(salt_part.len())
        .min(16);
    let salt = &salt_part[..salt_end];

    let mut alt_ctx = Sha256::new();
    alt_ctx.update(pw);
    alt_ctx.update(salt);
    alt_ctx.update(pw);
    let alt = alt_ctx.finalize();

    let mut ctx = Sha256::new();
    ctx.update(pw);
    ctx.update(salt);
    feed_repeated(&mut |s| ctx.update(s), &alt, pw.len());

    let mut cnt = pw.len();
    while cnt > 0 {
        if (cnt & 1) != 0 {
            ctx.update(&alt);
        } else {
            ctx.update(pw);
        }
        cnt >>= 1;
    }
    let mut digest = ctx.finalize();

    // P-sequence
    let mut p_ctx = Sha256::new();
    for _ in 0..pw.len() {
        p_ctx.update(pw);
    }
    let p_hash = p_ctx.finalize();
    let mut p_buf = [0u8; 256];
    let p_len = pw.len().min(p_buf.len());
    let mut off = 0usize;
    while off < p_len {
        let take = (p_len - off).min(32);
        p_buf[off..off + take].copy_from_slice(&p_hash[..take]);
        off += take;
    }
    let p_bytes = &p_buf[..p_len];

    // S-sequence
    let mut s_ctx = Sha256::new();
    for _ in 0..(16 + usize::from(digest[0])) {
        s_ctx.update(salt);
    }
    let s_hash = s_ctx.finalize();
    let s_bytes = &s_hash[..salt.len()];

    for round in 0..rounds {
        let mut c = Sha256::new();
        if (round & 1) != 0 {
            c.update(p_bytes);
        } else {
            c.update(&digest);
        }
        if !round.is_multiple_of(3) {
            c.update(s_bytes);
        }
        if !round.is_multiple_of(7) {
            c.update(p_bytes);
        }
        if (round & 1) != 0 {
            c.update(&digest);
        } else {
            c.update(p_bytes);
        }
        digest = c.finalize();
    }

    let mut pos = 0usize;
    write_rounds_header(out, &mut pos, b"$5$", rounds, custom, salt);

    const PERM: [(usize, usize, usize); 10] = [
        (0, 10, 20),
        (21, 1, 11),
        (12, 22, 2),
        (3, 13, 23),
        (24, 4, 14),
        (15, 25, 5),
        (6, 16, 26),
        (27, 7, 17),
        (18, 28, 8),
        (9, 19, 29),
    ];
    for &(a, b, c) in &PERM {
        b64_from_24bit(digest[a], digest[b], digest[c], 4, out, &mut pos);
    }
    b64_from_24bit(0, digest[31], digest[30], 3, out, &mut pos);
    out[pos] = 0;
    Some(pos)
}

fn crypt_sha512(pw: &[u8], rest: &[u8], out: &mut [u8; 128]) -> Option<usize> {
    let (rounds, custom, salt_part) = parse_sha_rounds(rest);
    let salt_end = salt_part
        .iter()
        .position(|&b| b == b'$')
        .unwrap_or(salt_part.len())
        .min(16);
    let salt = &salt_part[..salt_end];

    let mut alt_ctx = Sha512::new();
    alt_ctx.update(pw);
    alt_ctx.update(salt);
    alt_ctx.update(pw);
    let alt = alt_ctx.finalize();

    let mut ctx = Sha512::new();
    ctx.update(pw);
    ctx.update(salt);
    feed_repeated(&mut |s| ctx.update(s), &alt, pw.len());

    let mut cnt = pw.len();
    while cnt > 0 {
        if (cnt & 1) != 0 {
            ctx.update(&alt);
        } else {
            ctx.update(pw);
        }
        cnt >>= 1;
    }
    let mut digest = ctx.finalize();

    let mut p_ctx = Sha512::new();
    for _ in 0..pw.len() {
        p_ctx.update(pw);
    }
    let p_hash = p_ctx.finalize();
    let mut p_buf = [0u8; 256];
    let p_len = pw.len().min(p_buf.len());
    let mut off = 0usize;
    while off < p_len {
        let take = (p_len - off).min(64);
        p_buf[off..off + take].copy_from_slice(&p_hash[..take]);
        off += take;
    }
    let p_bytes = &p_buf[..p_len];

    let mut s_ctx = Sha512::new();
    for _ in 0..(16 + usize::from(digest[0])) {
        s_ctx.update(salt);
    }
    let s_hash = s_ctx.finalize();
    let s_bytes = &s_hash[..salt.len()];

    for round in 0..rounds {
        let mut c = Sha512::new();
        if (round & 1) != 0 {
            c.update(p_bytes);
        } else {
            c.update(&digest);
        }
        if !round.is_multiple_of(3) {
            c.update(s_bytes);
        }
        if !round.is_multiple_of(7) {
            c.update(p_bytes);
        }
        if (round & 1) != 0 {
            c.update(&digest);
        } else {
            c.update(p_bytes);
        }
        digest = c.finalize();
    }

    let mut pos = 0usize;
    write_rounds_header(out, &mut pos, b"$6$", rounds, custom, salt);

    const PERM: [(usize, usize, usize); 21] = [
        (0, 21, 42),
        (22, 43, 1),
        (44, 2, 23),
        (3, 24, 45),
        (25, 46, 4),
        (47, 5, 26),
        (6, 27, 48),
        (28, 49, 7),
        (50, 8, 29),
        (9, 30, 51),
        (31, 52, 10),
        (53, 11, 32),
        (12, 33, 54),
        (34, 55, 13),
        (56, 14, 35),
        (15, 36, 57),
        (37, 58, 16),
        (59, 17, 38),
        (18, 39, 60),
        (40, 61, 19),
        (62, 20, 41),
    ];
    for &(a, b, c) in &PERM {
        b64_from_24bit(digest[a], digest[b], digest[c], 4, out, &mut pos);
    }
    b64_from_24bit(0, 0, digest[63], 2, out, &mut pos);
    out[pos] = 0;
    Some(pos)
}

/// Computes password hash `crypt_r(key, salt, output)` (`output` is NUL-terminated).
/// Returns length excluding NUL on success, or `None` on unsupported/invalid salt.
pub fn crypt_hash(key: &[u8], salt: &[u8], out: &mut [u8; 128]) -> Option<usize> {
    if let Some(rest) = salt.strip_prefix(b"$1$") {
        crypt_md5(key, rest, out)
    } else if salt.starts_with(b"$2a$")
        || salt.starts_with(b"$2b$")
        || salt.starts_with(b"$2x$")
        || salt.starts_with(b"$2y$")
    {
        crypt_bcrypt(key, salt, out)
    } else if let Some(rest) = salt.strip_prefix(b"$5$") {
        crypt_sha256(key, rest, out)
    } else if let Some(rest) = salt.strip_prefix(b"$6$") {
        crypt_sha512(key, rest, out)
    } else {
        crypt_des(key, salt, out)
    }
}

// ---------------------------------------------------------------------------
// Eksblowfish / bcrypt (`$2a$`, `$2b$`, `$2x$`, `$2y$`)
// ---------------------------------------------------------------------------

const BF_ITOA64: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

#[inline]
const fn bf_atoi64(b: u8) -> Option<u8> {
    match b {
        b'.' => Some(0),
        b'/' => Some(1),
        b'A'..=b'Z' => Some(b - b'A' + 2),
        b'a'..=b'z' => Some(b - b'a' + 28),
        b'0'..=b'9' => Some(b - b'0' + 54),
        _ => None,
    }
}

const BF_P_INIT: [u32; 18] = [
    0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0, 0x082efa98, 0xec4e6c89,
    0x452821e6, 0x38d01377, 0xbe5466cf, 0x34e90c6c, 0xc0ac29b7, 0xc97c50dd, 0x3f84d5b5, 0xb5470917,
    0x9216d5d9, 0x8979fb1b,
];

const BF_S_INIT: [[u32; 256]; 4] = [
    [
        0xd1310ba6, 0x98dfb5ac, 0x2ffd72db, 0xd01adfb7, 0xb8e1afed, 0x6a267e96, 0xba7c9045,
        0xf12c7f99, 0x24a19947, 0xb3916cf7, 0x0801f2e2, 0x858efc16, 0x636920d8, 0x71574e69,
        0xa458fea3, 0xf4933d7e, 0x0d95748f, 0x728eb658, 0x718bcd58, 0x82154aee, 0x7b54a41d,
        0xc25a59b5, 0x9c30d539, 0x2af26013, 0xc5d1b023, 0x286085f0, 0xca417918, 0xb8db38ef,
        0x8e79dcb0, 0x603a180e, 0x6c9e0e8b, 0xb01e8a3e, 0xd71577c1, 0xbd314b27, 0x78af2fda,
        0x55605c60, 0xe65525f3, 0xaa55ab94, 0x57489862, 0x63e81440, 0x55ca396a, 0x2aab10b6,
        0xb4cc5c34, 0x1141e8ce, 0xa15486af, 0x7c72e993, 0xb3ee1411, 0x636fbc2a, 0x2ba9c55d,
        0x741831f6, 0xce5c3e16, 0x9b87931e, 0xafd6ba33, 0x6c24cf5c, 0x7a325381, 0x28958677,
        0x3b8f4898, 0x6b4bb9af, 0xc4bfe81b, 0x66282193, 0x61d809cc, 0xfb21a991, 0x487cac60,
        0x5dec8032, 0xef845d5d, 0xe98575b1, 0xdc262302, 0xeb651b88, 0x23893e81, 0xd396acc5,
        0x0f6d6ff3, 0x83f44239, 0x2e0b4482, 0xa4842004, 0x69c8f04a, 0x9e1f9b5e, 0x21c66842,
        0xf6e96c9a, 0x670c9c61, 0xabd388f0, 0x6a51a0d2, 0xd8542f68, 0x960fa728, 0xab5133a3,
        0x6eef0b6c, 0x137a3be4, 0xba3bf050, 0x7efb2a98, 0xa1f1651d, 0x39af0176, 0x66ca593e,
        0x82430e88, 0x8cee8619, 0x456f9fb4, 0x7d84a5c3, 0x3b8b5ebe, 0xe06f75d8, 0x85c12073,
        0x401a449f, 0x56c16aa6, 0x4ed3aa62, 0x363f7706, 0x1bfedf72, 0x429b023d, 0x37d0d724,
        0xd00a1248, 0xdb0fead3, 0x49f1c09b, 0x075372c9, 0x80991b7b, 0x25d479d8, 0xf6e8def7,
        0xe3fe501a, 0xb6794c3b, 0x976ce0bd, 0x04c006ba, 0xc1a94fb6, 0x409f60c4, 0x5e5c9ec2,
        0x196a2463, 0x68fb6faf, 0x3e6c53b5, 0x1339b2eb, 0x3b52ec6f, 0x6dfc511f, 0x9b30952c,
        0xcc814544, 0xaf5ebd09, 0xbee3d004, 0xde334afd, 0x660f2807, 0x192e4bb3, 0xc0cba857,
        0x45c8740f, 0xd20b5f39, 0xb9d3fbdb, 0x5579c0bd, 0x1a60320a, 0xd6a100c6, 0x402c7279,
        0x679f25fe, 0xfb1fa3cc, 0x8ea5e9f8, 0xdb3222f8, 0x3c7516df, 0xfd616b15, 0x2f501ec8,
        0xad0552ab, 0x323db5fa, 0xfd238760, 0x53317b48, 0x3e00df82, 0x9e5c57bb, 0xca6f8ca0,
        0x1a87562e, 0xdf1769db, 0xd542a8f6, 0x287effc3, 0xac6732c6, 0x8c4f5573, 0x695b27b0,
        0xbbca58c8, 0xe1ffa35d, 0xb8f011a0, 0x10fa3d98, 0xfd2183b8, 0x4afcb56c, 0x2dd1d35b,
        0x9a53e479, 0xb6f84565, 0xd28e49bc, 0x4bfb9790, 0xe1ddf2da, 0xa4cb7e33, 0x62fb1341,
        0xcee4c6e8, 0xef20cada, 0x36774c01, 0xd07e9efe, 0x2bf11fb4, 0x95dbda4d, 0xae909198,
        0xeaad8e71, 0x6b93d5a0, 0xd08ed1d0, 0xafc725e0, 0x8e3c5b2f, 0x8e7594b7, 0x8ff6e2fb,
        0xf2122b64, 0x8888b812, 0x900df01c, 0x4fad5ea0, 0x688fc31c, 0xd1cff191, 0xb3a8c1ad,
        0x2f2f2218, 0xbe0e1777, 0xea752dfe, 0x8b021fa1, 0xe5a0cc0f, 0xb56f74e8, 0x18acf3d6,
        0xce89e299, 0xb4a84fe0, 0xfd13e0b7, 0x7cc43b81, 0xd2ada8d9, 0x165fa266, 0x80957705,
        0x93cc7314, 0x211a1477, 0xe6ad2065, 0x77b5fa86, 0xc75442f5, 0xfb9d35cf, 0xebcdaf0c,
        0x7b3e89a0, 0xd6411bd3, 0xae1e7e49, 0x00250e2d, 0x2071b35e, 0x226800bb, 0x57b8e0af,
        0x2464369b, 0xf009b91e, 0x5563911d, 0x59dfa6aa, 0x78c14389, 0xd95a537f, 0x207d5ba2,
        0x02e5b9c5, 0x83260376, 0x6295cfa9, 0x11c81968, 0x4e734a41, 0xb3472dca, 0x7b14a94a,
        0x1b510052, 0x9a532915, 0xd60f573f, 0xbc9bc6e4, 0x2b60a476, 0x81e67400, 0x08ba6fb5,
        0x571be91f, 0xf296ec6b, 0x2a0dd915, 0xb6636521, 0xe7b9f9b6, 0xff34052e, 0xc5855664,
        0x53b02d5d, 0xa99f8fa1, 0x08ba4799, 0x6e85076a,
    ],
    [
        0x4b7a70e9, 0xb5b32944, 0xdb75092e, 0xc4192623, 0xad6ea6b0, 0x49a7df7d, 0x9cee60b8,
        0x8fedb266, 0xecaa8c71, 0x699a17ff, 0x5664526c, 0xc2b19ee1, 0x193602a5, 0x75094c29,
        0xa0591340, 0xe4183a3e, 0x3f54989a, 0x5b429d65, 0x6b8fe4d6, 0x99f73fd6, 0xa1d29c07,
        0xefe830f5, 0x4d2d38e6, 0xf0255dc1, 0x4cdd2086, 0x8470eb26, 0x6382e9c6, 0x021ecc5e,
        0x09686b3f, 0x3ebaefc9, 0x3c971814, 0x6b6a70a1, 0x687f3584, 0x52a0e286, 0xb79c5305,
        0xaa500737, 0x3e07841c, 0x7fdeae5c, 0x8e7d44ec, 0x5716f2b8, 0xb03ada37, 0xf0500c0d,
        0xf01c1f04, 0x0200b3ff, 0xae0cf51a, 0x3cb574b2, 0x25837a58, 0xdc0921bd, 0xd19113f9,
        0x7ca92ff6, 0x94324773, 0x22f54701, 0x3ae5e581, 0x37c2dadc, 0xc8b57634, 0x9af3dda7,
        0xa9446146, 0x0fd0030e, 0xecc8c73e, 0xa4751e41, 0xe238cd99, 0x3bea0e2f, 0x3280bba1,
        0x183eb331, 0x4e548b38, 0x4f6db908, 0x6f420d03, 0xf60a04bf, 0x2cb81290, 0x24977c79,
        0x5679b072, 0xbcaf89af, 0xde9a771f, 0xd9930810, 0xb38bae12, 0xdccf3f2e, 0x5512721f,
        0x2e6b7124, 0x501adde6, 0x9f84cd87, 0x7a584718, 0x7408da17, 0xbc9f9abc, 0xe94b7d8c,
        0xec7aec3a, 0xdb851dfa, 0x63094366, 0xc464c3d2, 0xef1c1847, 0x3215d908, 0xdd433b37,
        0x24c2ba16, 0x12a14d43, 0x2a65c451, 0x50940002, 0x133ae4dd, 0x71dff89e, 0x10314e55,
        0x81ac77d6, 0x5f11199b, 0x043556f1, 0xd7a3c76b, 0x3c11183b, 0x5924a509, 0xf28fe6ed,
        0x97f1fbfa, 0x9ebabf2c, 0x1e153c6e, 0x86e34570, 0xeae96fb1, 0x860e5e0a, 0x5a3e2ab3,
        0x771fe71c, 0x4e3d06fa, 0x2965dcb9, 0x99e71d0f, 0x803e89d6, 0x5266c825, 0x2e4cc978,
        0x9c10b36a, 0xc6150eba, 0x94e2ea78, 0xa5fc3c53, 0x1e0a2df4, 0xf2f74ea7, 0x361d2b3d,
        0x1939260f, 0x19c27960, 0x5223a708, 0xf71312b6, 0xebadfe6e, 0xeac31f66, 0xe3bc4595,
        0xa67bc883, 0xb17f37d1, 0x018cff28, 0xc332ddef, 0xbe6c5aa5, 0x65582185, 0x68ab9802,
        0xeecea50f, 0xdb2f953b, 0x2aef7dad, 0x5b6e2f84, 0x1521b628, 0x29076170, 0xecdd4775,
        0x619f1510, 0x13cca830, 0xeb61bd96, 0x0334fe1e, 0xaa0363cf, 0xb5735c90, 0x4c70a239,
        0xd59e9e0b, 0xcbaade14, 0xeecc86bc, 0x60622ca7, 0x9cab5cab, 0xb2f3846e, 0x648b1eaf,
        0x19bdf0ca, 0xa02369b9, 0x655abb50, 0x40685a32, 0x3c2ab4b3, 0x319ee9d5, 0xc021b8f7,
        0x9b540b19, 0x875fa099, 0x95f7997e, 0x623d7da8, 0xf837889a, 0x97e32d77, 0x11ed935f,
        0x16681281, 0x0e358829, 0xc7e61fd6, 0x96dedfa1, 0x7858ba99, 0x57f584a5, 0x1b227263,
        0x9b83c3ff, 0x1ac24696, 0xcdb30aeb, 0x532e3054, 0x8fd948e4, 0x6dbc3128, 0x58ebf2ef,
        0x34c6ffea, 0xfe28ed61, 0xee7c3c73, 0x5d4a14d9, 0xe864b7e3, 0x42105d14, 0x203e13e0,
        0x45eee2b6, 0xa3aaabea, 0xdb6c4f15, 0xfacb4fd0, 0xc742f442, 0xef6abbb5, 0x654f3b1d,
        0x41cd2105, 0xd81e799e, 0x86854dc7, 0xe44b476a, 0x3d816250, 0xcf62a1f2, 0x5b8d2646,
        0xfc8883a0, 0xc1c7b6a3, 0x7f1524c3, 0x69cb7492, 0x47848a0b, 0x5692b285, 0x095bbf00,
        0xad19489d, 0x1462b174, 0x23820e00, 0x58428d2a, 0x0c55f5ea, 0x1dadf43e, 0x233f7061,
        0x3372f092, 0x8d937e41, 0xd65fecf1, 0x6c223bdb, 0x7cde3759, 0xcbee7460, 0x4085f2a7,
        0xce77326e, 0xa6078084, 0x19f8509e, 0xe8efd855, 0x61d99735, 0xa969a7aa, 0xc50c06c2,
        0x5a04abfc, 0x800bcadc, 0x9e447a2e, 0xc3453484, 0xfdd56705, 0x0e1e9ec9, 0xdb73dbd3,
        0x105588cd, 0x675fda79, 0xe3674340, 0xc5c43465, 0x713e38d8, 0x3d28f89e, 0xf16dff20,
        0x153e21e7, 0x8fb03d4a, 0xe6e39f2b, 0xdb83adf7,
    ],
    [
        0xe93d5a68, 0x948140f7, 0xf64c261c, 0x94692934, 0x411520f7, 0x7602d4f7, 0xbcf46b2e,
        0xd4a20068, 0xd4082471, 0x3320f46a, 0x43b7d4b7, 0x500061af, 0x1e39f62e, 0x97244546,
        0x14214f74, 0xbf8b8840, 0x4d95fc1d, 0x96b591af, 0x70f4ddd3, 0x66a02f45, 0xbfbc09ec,
        0x03bd9785, 0x7fac6dd0, 0x31cb8504, 0x96eb27b3, 0x55fd3941, 0xda2547e6, 0xabca0a9a,
        0x28507825, 0x530429f4, 0x0a2c86da, 0xe9b66dfb, 0x68dc1462, 0xd7486900, 0x680ec0a4,
        0x27a18dee, 0x4f3ffea2, 0xe887ad8c, 0xb58ce006, 0x7af4d6b6, 0xaace1e7c, 0xd3375fec,
        0xce78a399, 0x406b2a42, 0x20fe9e35, 0xd9f385b9, 0xee39d7ab, 0x3b124e8b, 0x1dc9faf7,
        0x4b6d1856, 0x26a36631, 0xeae397b2, 0x3a6efa74, 0xdd5b4332, 0x6841e7f7, 0xca7820fb,
        0xfb0af54e, 0xd8feb397, 0x454056ac, 0xba489527, 0x55533a3a, 0x20838d87, 0xfe6ba9b7,
        0xd096954b, 0x55a867bc, 0xa1159a58, 0xcca92963, 0x99e1db33, 0xa62a4a56, 0x3f3125f9,
        0x5ef47e1c, 0x9029317c, 0xfdf8e802, 0x04272f70, 0x80bb155c, 0x05282ce3, 0x95c11548,
        0xe4c66d22, 0x48c1133f, 0xc70f86dc, 0x07f9c9ee, 0x41041f0f, 0x404779a4, 0x5d886e17,
        0x325f51eb, 0xd59bc0d1, 0xf2bcc18f, 0x41113564, 0x257b7834, 0x602a9c60, 0xdff8e8a3,
        0x1f636c1b, 0x0e12b4c2, 0x02e1329e, 0xaf664fd1, 0xcad18115, 0x6b2395e0, 0x333e92e1,
        0x3b240b62, 0xeebeb922, 0x85b2a20e, 0xe6ba0d99, 0xde720c8c, 0x2da2f728, 0xd0127845,
        0x95b794fd, 0x647d0862, 0xe7ccf5f0, 0x5449a36f, 0x877d48fa, 0xc39dfd27, 0xf33e8d1e,
        0x0a476341, 0x992eff74, 0x3a6f6eab, 0xf4f8fd37, 0xa812dc60, 0xa1ebddf8, 0x991be14c,
        0xdb6e6b0d, 0xc67b5510, 0x6d672c37, 0x2765d43b, 0xdcd0e804, 0xf1290dc7, 0xcc00ffa3,
        0xb5390f92, 0x690fed0b, 0x667b9ffb, 0xcedb7d9c, 0xa091cf0b, 0xd9155ea3, 0xbb132f88,
        0x515bad24, 0x7b9479bf, 0x763bd6eb, 0x37392eb3, 0xcc115979, 0x8026e297, 0xf42e312d,
        0x6842ada7, 0xc66a2b3b, 0x12754ccc, 0x782ef11c, 0x6a124237, 0xb79251e7, 0x06a1bbe6,
        0x4bfb6350, 0x1a6b1018, 0x11caedfa, 0x3d25bdd8, 0xe2e1c3c9, 0x44421659, 0x0a121386,
        0xd90cec6e, 0xd5abea2a, 0x64af674e, 0xda86a85f, 0xbebfe988, 0x64e4c3fe, 0x9dbc8057,
        0xf0f7c086, 0x60787bf8, 0x6003604d, 0xd1fd8346, 0xf6381fb0, 0x7745ae04, 0xd736fccc,
        0x83426b33, 0xf01eab71, 0xb0804187, 0x3c005e5f, 0x77a057be, 0xbde8ae24, 0x55464299,
        0xbf582e61, 0x4e58f48f, 0xf2ddfda2, 0xf474ef38, 0x8789bdc2, 0x5366f9c3, 0xc8b38e74,
        0xb475f255, 0x46fcd9b9, 0x7aeb2661, 0x8b1ddf84, 0x846a0e79, 0x915f95e2, 0x466e598e,
        0x20b45770, 0x8cd55591, 0xc902de4c, 0xb90bace1, 0xbb8205d0, 0x11a86248, 0x7574a99e,
        0xb77f19b6, 0xe0a9dc09, 0x662d09a1, 0xc4324633, 0xe85a1f02, 0x09f0be8c, 0x4a99a025,
        0x1d6efe10, 0x1ab93d1d, 0x0ba5a4df, 0xa186f20f, 0x2868f169, 0xdcb7da83, 0x573906fe,
        0xa1e2ce9b, 0x4fcd7f52, 0x50115e01, 0xa70683fa, 0xa002b5c4, 0x0de6d027, 0x9af88c27,
        0x773f8641, 0xc3604c06, 0x61a806b5, 0xf0177a28, 0xc0f586e0, 0x006058aa, 0x30dc7d62,
        0x11e69ed7, 0x2338ea63, 0x53c2dd94, 0xc2c21634, 0xbbcbee56, 0x90bcb6de, 0xebfc7da1,
        0xce591d76, 0x6f05e409, 0x4b7c0188, 0x39720a3d, 0x7c927c24, 0x86e3725f, 0x724d9db9,
        0x1ac15bb4, 0xd39eb8fc, 0xed545578, 0x08fca5b5, 0xd83d7cd3, 0x4dad0fc4, 0x1e50ef5e,
        0xb161e6f8, 0xa28514d9, 0x6c51133c, 0x6fd5c7e7, 0x56e14ec4, 0x362abfce, 0xddc6c837,
        0xd79a3234, 0x92638212, 0x670efa8e, 0x406000e0,
    ],
    [
        0x3a39ce37, 0xd3faf5cf, 0xabc27737, 0x5ac52d1b, 0x5cb0679e, 0x4fa33742, 0xd3822740,
        0x99bc9bbe, 0xd5118e9d, 0xbf0f7315, 0xd62d1c7e, 0xc700c47b, 0xb78c1b6b, 0x21a19045,
        0xb26eb1be, 0x6a366eb4, 0x5748ab2f, 0xbc946e79, 0xc6a376d2, 0x6549c2c8, 0x530ff8ee,
        0x468dde7d, 0xd5730a1d, 0x4cd04dc6, 0x2939bbdb, 0xa9ba4650, 0xac9526e8, 0xbe5ee304,
        0xa1fad5f0, 0x6a2d519a, 0x63ef8ce2, 0x9a86ee22, 0xc089c2b8, 0x43242ef6, 0xa51e03aa,
        0x9cf2d0a4, 0x83c061ba, 0x9be96a4d, 0x8fe51550, 0xba645bd6, 0x2826a2f9, 0xa73a3ae1,
        0x4ba99586, 0xef5562e9, 0xc72fefd3, 0xf752f7da, 0x3f046f69, 0x77fa0a59, 0x80e4a915,
        0x87b08601, 0x9b09e6ad, 0x3b3ee593, 0xe990fd5a, 0x9e34d797, 0x2cf0b7d9, 0x022b8b51,
        0x96d5ac3a, 0x017da67d, 0xd1cf3ed6, 0x7c7d2d28, 0x1f9f25cf, 0xadf2b89b, 0x5ad6b472,
        0x5a88f54c, 0xe029ac71, 0xe019a5e6, 0x47b0acfd, 0xed93fa9b, 0xe8d3c48d, 0x283b57cc,
        0xf8d56629, 0x79132e28, 0x785f0191, 0xed756055, 0xf7960e44, 0xe3d35e8c, 0x15056dd4,
        0x88f46dba, 0x03a16125, 0x0564f0bd, 0xc3eb9e15, 0x3c9057a2, 0x97271aec, 0xa93a072a,
        0x1b3f6d9b, 0x1e6321f5, 0xf59c66fb, 0x26dcf319, 0x7533d928, 0xb155fdf5, 0x03563482,
        0x8aba3cbb, 0x28517711, 0xc20ad9f8, 0xabcc5167, 0xccad925f, 0x4de81751, 0x3830dc8e,
        0x379d5862, 0x9320f991, 0xea7a90c2, 0xfb3e7bce, 0x5121ce64, 0x774fbe32, 0xa8b6e37e,
        0xc3293d46, 0x48de5369, 0x6413e680, 0xa2ae0810, 0xdd6db224, 0x69852dfd, 0x09072166,
        0xb39a460a, 0x6445c0dd, 0x586cdecf, 0x1c20c8ae, 0x5bbef7dd, 0x1b588d40, 0xccd2017f,
        0x6bb4e3bb, 0xdda26a7e, 0x3a59ff45, 0x3e350a44, 0xbcb4cdd5, 0x72eacea8, 0xfa6484bb,
        0x8d6612ae, 0xbf3c6f47, 0xd29be463, 0x542f5d9e, 0xaec2771b, 0xf64e6370, 0x740e0d8d,
        0xe75b1357, 0xf8721671, 0xaf537d5d, 0x4040cb08, 0x4eb4e2cc, 0x34d2466a, 0x0115af84,
        0xe1b00428, 0x95983a1d, 0x06b89fb4, 0xce6ea048, 0x6f3f3b82, 0x3520ab82, 0x011a1d4b,
        0x277227f8, 0x611560b1, 0xe7933fdc, 0xbb3a792b, 0x344525bd, 0xa08839e1, 0x51ce794b,
        0x2f32c9b7, 0xa01fbac9, 0xe01cc87e, 0xbcc7d1f6, 0xcf0111c3, 0xa1e8aac7, 0x1a908749,
        0xd44fbd9a, 0xd0dadecb, 0xd50ada38, 0x0339c32a, 0xc6913667, 0x8df9317c, 0xe0b12b4f,
        0xf79e59b7, 0x43f5bb3a, 0xf2d519ff, 0x27d9459c, 0xbf97222c, 0x15e6fc2a, 0x0f91fc71,
        0x9b941525, 0xfae59361, 0xceb69ceb, 0xc2a86459, 0x12baa8d1, 0xb6c1075e, 0xe3056a0c,
        0x10d25065, 0xcb03a442, 0xe0ec6e0e, 0x1698db3b, 0x4c98a0be, 0x3278e964, 0x9f1f9532,
        0xe0d392df, 0xd3a0342b, 0x8971f21e, 0x1b0a7441, 0x4ba3348c, 0xc5be7120, 0xc37632d8,
        0xdf359f8d, 0x9b992f2e, 0xe60b6f47, 0x0fe3f11d, 0xe54cda54, 0x1edad891, 0xce6279cf,
        0xcd3e7e6f, 0x1618b166, 0xfd2c1d05, 0x848fd2c5, 0xf6fb2299, 0xf523f357, 0xa6327623,
        0x93a83531, 0x56cccd02, 0xacf08162, 0x5a75ebb5, 0x6e163697, 0x88d273cc, 0xde966292,
        0x81b949d0, 0x4c50901b, 0x71c65614, 0xe6c6c7bd, 0x327a140a, 0x45e1d006, 0xc3f27b9a,
        0xc9aa53fd, 0x62a80f00, 0xbb25bfe2, 0x35bdd2f6, 0x71126905, 0xb2040222, 0xb6cbcf7c,
        0xcd769c2b, 0x53113ec0, 0x1640e3d3, 0x38abbd60, 0x2547adf0, 0xba38209c, 0xf746ce76,
        0x77afa1c5, 0x20756060, 0x85cbfe4e, 0x8ae88dd8, 0x7aaaf9b0, 0x4cf9aa7e, 0x1948c25c,
        0x02fb8a8c, 0x01c36ae4, 0xd6ebe1f9, 0x90d4f869, 0xa65cdea0, 0x3f09252d, 0xc208e69f,
        0xb74e6132, 0xce77e25b, 0x578fdfe3, 0x3ac372e6,
    ],
];

struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Blowfish {
    fn new() -> Self {
        Self {
            p: BF_P_INIT,
            s: BF_S_INIT,
        }
    }

    #[inline]
    fn f(&self, x: u32) -> u32 {
        let a = ((x >> 24) & 0xff) as usize;
        let b = ((x >> 16) & 0xff) as usize;
        let c = ((x >> 8) & 0xff) as usize;
        let d = (x & 0xff) as usize;
        ((self.s[0][a].wrapping_add(self.s[1][b])) ^ self.s[2][c]).wrapping_add(self.s[3][d])
    }

    fn encipher(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for i in (0..16).step_by(2) {
            l ^= self.p[i];
            r ^= self.f(l);
            r ^= self.p[i + 1];
            l ^= self.f(r);
        }
        l ^= self.p[16];
        r ^= self.p[17];
        (r, l)
    }

    fn expand_key_words(&mut self, key_words: &[u32; 18], data: &[u32; 4], safety: u32) {
        for (p, &kw) in self.p.iter_mut().zip(key_words.iter()) {
            *p ^= kw;
        }
        self.p[0] ^= safety;
        let mut l = 0u32;
        let mut r = 0u32;
        let mut di = 0usize;
        for i in (0..18).step_by(2) {
            l ^= data[di];
            r ^= data[di + 1];
            di = (di + 2) & 3;
            (l, r) = self.encipher(l, r);
            self.p[i] = l;
            self.p[i + 1] = r;
        }
        for si in 0..4 {
            for i in (0..256).step_by(2) {
                l ^= data[di];
                r ^= data[di + 1];
                di = (di + 2) & 3;
                (l, r) = self.encipher(l, r);
                self.s[si][i] = l;
                self.s[si][i + 1] = r;
            }
        }
    }
}

fn bf_decode_salt(chars: &[u8]) -> Option<[u8; 16]> {
    if chars.len() < 22 {
        return None;
    }
    let mut salt = [0u8; 16];
    let mut cidx = 0usize;
    let mut sidx = 0usize;
    for _ in 0..5 {
        let c1 = bf_atoi64(chars[cidx])?;
        let c2 = bf_atoi64(chars[cidx + 1])?;
        let c3 = bf_atoi64(chars[cidx + 2])?;
        let c4 = bf_atoi64(chars[cidx + 3])?;
        cidx += 4;
        salt[sidx] = (c1 << 2) | (c2 >> 4);
        salt[sidx + 1] = (c2 << 4) | (c3 >> 2);
        salt[sidx + 2] = (c3 << 6) | c4;
        sidx += 3;
    }
    let c1 = bf_atoi64(chars[cidx])?;
    let c2 = bf_atoi64(chars[cidx + 1])?;
    salt[15] = (c1 << 2) | (c2 >> 4);
    Some(salt)
}

fn bf_encode(bytes: &[u8], out: &mut [u8], pos: &mut usize) {
    let mut i = 0usize;
    while i < bytes.len() {
        let c1 = bytes[i];
        i += 1;
        out[*pos] = BF_ITOA64[(c1 >> 2) as usize];
        *pos += 1;
        let mut c1_lo = (c1 & 0x03) << 4;
        if i >= bytes.len() {
            out[*pos] = BF_ITOA64[c1_lo as usize];
            *pos += 1;
            break;
        }
        let c2 = bytes[i];
        i += 1;
        c1_lo |= c2 >> 4;
        out[*pos] = BF_ITOA64[c1_lo as usize];
        *pos += 1;
        let mut c2_lo = (c2 & 0x0f) << 2;
        if i >= bytes.len() {
            out[*pos] = BF_ITOA64[c2_lo as usize];
            *pos += 1;
            break;
        }
        let c3 = bytes[i];
        i += 1;
        c2_lo |= c3 >> 6;
        out[*pos] = BF_ITOA64[c2_lo as usize];
        *pos += 1;
        out[*pos] = BF_ITOA64[(c3 & 0x3f) as usize];
        *pos += 1;
    }
}

fn crypt_bcrypt(key: &[u8], setting: &[u8], out: &mut [u8; 128]) -> Option<usize> {
    if setting.len() < 29 || setting[0] != b'$' || setting[1] != b'2' || setting[3] != b'$' {
        return None;
    }
    let ver = setting[2];
    if !matches!(ver, b'a' | b'b' | b'x' | b'y') {
        return None;
    }
    if !setting[4].is_ascii_digit() || !setting[5].is_ascii_digit() || setting[6] != b'$' {
        return None;
    }
    let cost = (setting[4] - b'0') * 10 + (setting[5] - b'0');
    if !(4..=31).contains(&cost) {
        return None;
    }
    let salt = bf_decode_salt(&setting[7..29])?;
    let mut salt_words = [0u32; 4];
    let (salt_chunks, _) = salt.as_chunks::<4>();
    for (i, chunk) in salt_chunks.iter().enumerate() {
        salt_words[i] = u32::from_be_bytes(*chunk);
    }

    let sign_bug = ver == b'x';
    let safety_check = ver == b'a';
    let pw = if key.len() > 72 { &key[..72] } else { key };
    let key_len = (pw.len() + 1).min(72);

    let mut pw_words = [0u32; 18];
    let mut idx = 0usize;
    let mut sign = 0u32;
    let mut diff = 0u32;
    for w in &mut pw_words {
        let mut tmp0 = 0u32;
        let mut tmp1 = 0u32;
        for _ in 0..4 {
            let b = if idx < pw.len() { pw[idx] } else { 0 };
            tmp0 = (tmp0 << 8) | u32::from(b);
            tmp1 = (tmp1 << 8) | ((b as i8) as i32 as u32);
            idx += 1;
            if idx >= key_len {
                idx = 0;
            }
        }
        diff |= tmp0 ^ tmp1;
        sign |= tmp1;
        *w = if sign_bug { tmp1 } else { tmp0 };
    }
    let safety = if safety_check && diff == 0 && (sign & 0x0080_8080) != 0 {
        0x10000
    } else {
        0
    };

    let mut salt_key_words = [0u32; 18];
    for (i, kw) in salt_key_words.iter_mut().enumerate() {
        *kw = salt_words[i & 3];
    }

    let mut bf = Blowfish::new();
    bf.expand_key_words(&pw_words, &salt_words, safety);
    let rounds = 1u32 << cost;
    let zero_salt = [0u32; 4];
    for _ in 0..rounds {
        bf.expand_key_words(&pw_words, &zero_salt, 0);
        bf.expand_key_words(&salt_key_words, &zero_salt, 0);
    }

    let mut cdata: [u32; 6] = [
        0x4f727068, 0x65616e42, 0x65686f6c, 0x64657253, 0x63727944, 0x6f756274,
    ];
    for _ in 0..64 {
        for pair in (0..6).step_by(2) {
            (cdata[pair], cdata[pair + 1]) = bf.encipher(cdata[pair], cdata[pair + 1]);
        }
    }
    let mut hash_bytes = [0u8; 23];
    let mut raw24 = [0u8; 24];
    for (i, &w) in cdata.iter().enumerate() {
        raw24[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    hash_bytes.copy_from_slice(&raw24[..23]);

    let mut pos = 0usize;
    out[pos..pos + 7].copy_from_slice(&setting[..7]);
    pos += 7;
    bf_encode(&salt, out, &mut pos);
    bf_encode(&hash_bytes, out, &mut pos);
    out[pos] = 0;
    Some(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn des_crypt_and_encrypt_round_trip() {
        let mut bits = [0u8; 64];
        bits[0] = 1;
        bits[7] = 1;
        bits[63] = 1;
        let key_bits = [0x01u8; 64];
        let dk = DesKey::from_posix_bits(&key_bits);
        let orig = bits;
        dk.transform_posix_bits(&mut bits, false);
        assert_ne!(bits, orig);
        dk.transform_posix_bits(&mut bits, true);
        assert_eq!(bits, orig);
    }

    #[test]
    fn crypt_vectors_match_standard() {
        let mut out = [0u8; 128];
        let n = crypt_hash(b"Hello world!", b"$1$saltstri", &mut out).expect("md5");
        assert_eq!(&out[..n], b"$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1");

        let n5 = crypt_hash(b"Hello world!", b"$5$saltstring", &mut out).expect("sha256");
        assert_eq!(
            &out[..n5],
            b"$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5"
        );

        let n6 = crypt_hash(b"Hello world!", b"$6$saltstring", &mut out).expect("sha512");
        assert_eq!(
            &out[..n6],
            b"$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        );

        assert!(crypt_hash(b"", b"$2a$00$0123456789012345678901", &mut out).is_none());
        assert!(crypt_hash(b"", b"$2a$08$01234567890123456789", &mut out).is_none());
        let nb1 = crypt_hash(b"", b"$2a$04$0123456789012345678901", &mut out).expect("2a empty");
        assert_eq!(
            &out[..nb1],
            b"$2a$04$012345678901234567890u8auMTJmy9uQv1pCMPSGmRjXec5nzCf6"
        );
        let nb2 = crypt_hash(
            b"\xff\xff\xff\xa3\x33\x01\x40",
            b"$2x$04$abcdefghijklmnopqrstuv",
            &mut out,
        )
        .expect("2x highbit");
        assert_eq!(
            &out[..nb2],
            b"$2x$04$abcdefghijklmnopqrstuubUAnPDiHn0JtKfNM4q6HN1ZsdaC1D8i"
        );
        let nb3 = crypt_hash(
            b"\xff\xff\xff\xa3\x33\x01\x40",
            b"$2y$04$abcdefghijklmnopqrstuv",
            &mut out,
        )
        .expect("2y highbit");
        assert_eq!(
            &out[..nb3],
            b"$2y$04$abcdefghijklmnopqrstuubUAnPDiHn0JtKfNM4q6HN1ZsdaC1D8i"
        );
        let nb4 = crypt_hash(
            b"\xff\xff\xff\xa3\x33\x01\x40",
            b"$2a$04$abcdefghijklmnopqrstuv",
            &mut out,
        )
        .expect("2a safety countermeasure");
        assert_eq!(
            &out[..nb4],
            b"$2a$04$abcdefghijklmnopqrstuuEgxSMhZgdHqm5w1Iw6ZfXSn4If4J406"
        );
        let nb5 = crypt_hash(
            b"\x80\x01\x01\x01\x33\x01\x40",
            b"$2a$04$abcdefghijklmnopqrstuv",
            &mut out,
        )
        .expect("2a top-byte only matches 2y");
        assert_eq!(
            &out[..nb5],
            b"$2a$04$abcdefghijklmnopqrstuuPMxfp4t7VUZGFZiJvNgunI/FHeUSRrC"
        );
        let k72_ff = [0xffu8; 72];
        let nb6 = crypt_hash(&k72_ff, b"$2a$04$abcdefghijklmnopqrstuv", &mut out)
            .expect("2a 72-byte 0xff");
        assert_eq!(
            &out[..nb6],
            b"$2a$04$abcdefghijklmnopqrstuuFqHjb/rDLNN/ZBWitRnJrogHVUGKnN."
        );
    }
}
