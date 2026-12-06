//! Safe pseudo-random number generators (`rand`, `random`, `initstate`, `lrand48`, ...).

use core::ffi::{c_int, c_long, c_ushort};

/// Upper bound of `rand()` (`RAND_MAX`).
pub const RAND_MAX: c_int = 0x7fff_ffff;

/// Reentrant linear congruential generator step (`rand_r(3)`).
#[inline]
pub const fn rand_r_step(seed: &mut u32) -> c_int {
    let s = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
    *seed = s;
    (s & 0x7fff_ffff) as c_int
}

/// 64-bit LCG step used by `rand()` / `srand()`.
#[inline]
pub const fn rand64_step(seed: &mut u64) -> c_int {
    *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    ((*seed >> 33) & 0x7fff_ffff) as c_int
}

/// Default type-3 lagged Fibonacci initial table.
pub const DEFAULT_RANDOM_TABLE: [u32; 31] = [
    0x9915_39b1,
    0x16a5_bce3,
    0x6774_a4cd,
    0x3e01_511e,
    0x4e50_8aaa,
    0x6104_8c05,
    0xf550_0617,
    0x846b_7115,
    0x6a19_892c,
    0x896a_97af,
    0xdb48_f936,
    0x1489_8454,
    0x37ff_d106,
    0xb58b_ff9c,
    0x59e1_7104,
    0xcf91_8a49,
    0x0937_8c83,
    0x52c7_a471,
    0x8d29_3ea9,
    0x1f4f_c301,
    0xc3db_71be,
    0x39b4_4e1c,
    0xf8a4_4ef9,
    0x4c8b_80b1,
    0x19ed_c328,
    0x87bf_4bdd,
    0xc9b2_40e5,
    0xe9ee_4b1b,
    0x4382_aee7,
    0x535b_6b41,
    0xf3be_c5da,
];

/// Metadata for a POSIX `random(3)` state buffer.
#[derive(Clone, Copy, Debug)]
pub struct RandomMeta {
    /// Degree of polynomial (`0`, `7`, `15`, `31`, `63`).
    pub n: usize,
    /// Lag separation.
    pub sep: usize,
    /// Front cursor index.
    pub i: usize,
    /// Rear cursor index.
    pub j: usize,
}

impl RandomMeta {
    /// Default degree-31 state metadata.
    pub const fn default_meta() -> Self {
        Self {
            n: 31,
            sep: 3,
            i: 3,
            j: 0,
        }
    }

    /// Chooses `(degree, separation)` from caller buffer length `nbytes`.
    pub const fn from_buf_len(nbytes: usize) -> Option<(usize, usize)> {
        if nbytes < 8 {
            return None;
        }
        Some(if nbytes < 32 {
            (0, 0)
        } else if nbytes < 64 {
            (7, 3)
        } else if nbytes < 128 {
            (15, 1)
        } else if nbytes < 256 {
            (31, 3)
        } else {
            (63, 1)
        })
    }

    /// Encodes header word into `state[0]`.
    pub fn save_header(&self, state: &mut [u32]) {
        if let Some(hdr) = state.first_mut() {
            *hdr = ((self.i as u32) << 16) | ((self.j as u32) << 8) | (self.n as u32);
        }
    }

    /// Decodes header word from `state[0]` for `setstate()`.
    pub fn from_header(hdr: u32) -> Option<Self> {
        let n = (hdr & 0xff) as usize;
        let j = ((hdr >> 8) & 0xff) as usize;
        let i = ((hdr >> 16) & 0xff) as usize;
        let sep = match n {
            0 => 0,
            7 => 3,
            15 => 1,
            31 => 3,
            63 => 1,
            _ => return None,
        };
        Some(Self {
            n,
            sep,
            i: if n == 0 { 0 } else { i % n },
            j: if n == 0 { 0 } else { j % n },
        })
    }

    /// Seeds `state[1..=n]` using Park-Miller LCG + warmup steps.
    pub fn seed(&mut self, state: &mut [u32], seed: u32) {
        if self.n == 0 {
            if state.len() > 1 {
                state[1] = seed;
            }
            return;
        }
        let mut s: i32 = if seed == 0 { 1 } else { seed as i32 };
        if state.len() > 1 {
            state[1] = s as u32;
        }
        for k in 1..self.n {
            let hi = s / 127_773;
            let lo = s % 127_773;
            s = 16_807i32
                .wrapping_mul(lo)
                .wrapping_sub(2836i32.wrapping_mul(hi));
            if s <= 0 {
                s = s.wrapping_add(0x7fff_ffff);
            }
            if 1 + k < state.len() {
                state[1 + k] = s as u32;
            }
        }
        self.i = self.sep;
        self.j = 0;
        for _ in 0..self.n * 10 {
            let _ = self.step(state);
        }
    }

    /// Advances `state` by one step and returns a 31-bit non-negative `c_long`.
    pub fn step(&mut self, state: &mut [u32]) -> c_long {
        if self.n == 0 {
            if state.len() <= 1 {
                return 0;
            }
            let x = state[1];
            let next = x.wrapping_mul(1_103_515_245).wrapping_add(12_345) & 0x7fff_ffff;
            state[1] = next;
            return next as c_long;
        }
        if state.len() <= self.n {
            return 0;
        }
        let xi = state[1 + self.i];
        let xj = state[1 + self.j];
        let sum = xi.wrapping_add(xj);
        state[1 + self.i] = sum;
        self.i += 1;
        if self.i == self.n {
            self.i = 0;
        }
        self.j += 1;
        if self.j == self.n {
            self.j = 0;
        }
        (sum >> 1) as c_long
    }
}

/// Constructs initial default 32-word state array for `random()`.
pub const fn new_default_random_buf() -> [u32; 32] {
    let mut buf = [0u32; 32];
    buf[0] = (31 << 8) | 3;
    let mut idx = 0;
    while idx < 31 {
        buf[idx + 1] = DEFAULT_RANDOM_TABLE[idx];
        idx += 1;
    }
    buf
}

const LCG48_A: u64 = 0x5_DEEC_E66D;
const LCG48_C: u64 = 0xB;
const MASK48: u64 = (1u64 << 48) - 1;

/// Advances a 48-bit LCG state by one step using explicit multiplier and addend (`lcong48`).
#[inline]
pub const fn step48_custom(state: &mut u64, mul: u64, add: u16) -> u64 {
    let next = (state.wrapping_mul(mul).wrapping_add(add as u64)) & MASK48;
    *state = next;
    next
}

/// Advances a 3-`c_ushort` buffer using explicit multiplier and addend (`lcong48`).
#[inline]
pub fn step48_words_custom(words: &mut [c_ushort; 3], mul: u64, add: u16) -> u64 {
    let mut s = u64::from(words[0]) | (u64::from(words[1]) << 16) | (u64::from(words[2]) << 32);
    let next = step48_custom(&mut s, mul, add);
    words[0] = next as c_ushort;
    words[1] = (next >> 16) as c_ushort;
    words[2] = (next >> 32) as c_ushort;
    next
}

/// Advances a 48-bit LCG state by one step (`*rand48`).
#[inline]
pub const fn step48(state: &mut u64) -> u64 {
    step48_custom(state, LCG48_A, LCG48_C as u16)
}

/// Advances a 3-`c_ushort` buffer (`nrand48`, `jrand48`, `erand48`).
#[inline]
pub fn step48_words(words: &mut [c_ushort; 3]) -> u64 {
    step48_words_custom(words, LCG48_A, LCG48_C as u16)
}

/// Packs `srand48(seedval)` into 48-bit state.
#[inline]
pub const fn seed48_from_long(seedval: c_long) -> u64 {
    (((seedval as u64) & 0xffff_ffff) << 16) | 0x330e
}

/// Extracts non-negative 31-bit integer from 48-bit state (`lrand48`/`nrand48`).
#[inline]
pub const fn to_lrand48(x: u64) -> c_long {
    ((x >> 17) as u32) as c_long
}

/// Extracts signed 32-bit integer from 48-bit state (`mrand48`/`jrand48`).
#[inline]
pub const fn to_mrand48(x: u64) -> c_long {
    ((x >> 16) as u32 as i32) as c_long
}

/// Converts 48-bit state to `f64` in `[0.0, 1.0)` (`drand48`/`erand48`).
#[inline]
pub fn to_drand48(x: u64) -> f64 {
    (x as f64) * (1.0 / ((1u64 << 48) as f64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lrand48_sequence_matches_posix_initial_zero_seed() {
        let mut s = 0u64;
        assert_eq!(to_lrand48(step48(&mut s)), 0);
        assert_eq!(to_lrand48(step48(&mut s)), 2_116_118);
        assert_eq!(to_lrand48(step48(&mut s)), 89_401_895);
    }

    #[test]
    fn random_type3_matches_glibc_default_and_seed_1009() {
        let mut buf = new_default_random_buf();
        let mut meta = RandomMeta::default_meta();
        let expected = [
            1_804_289_383_i64,
            846_930_886,
            1_681_692_777,
            1_714_636_915,
            1_957_747_793,
            424_238_335,
            719_885_386,
            1_649_760_492,
            596_516_649,
            1_189_641_421,
        ];
        for exp in expected {
            assert_eq!(meta.step(&mut buf), exp);
        }
        meta.seed(&mut buf, 1009);
        let expected2 = [
            176_208_083_i64,
            1_650_100_842,
            1_813_188_575,
            2_064_804_480,
            1_944_264_725,
            1_673_642_853,
            1_582_759_448,
            309_901_569,
            444_031_692,
            1_926_035_991,
        ];
        for exp in expected2 {
            assert_eq!(meta.step(&mut buf), exp);
        }
    }
}
