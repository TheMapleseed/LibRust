//! Linear-time substring search (Crochemore–Perrin *Two-Way* algorithm).
//!
//! Runs in `O(n + m)` element comparisons with `O(1)` extra space, the bound
//! that glibc guarantees for `strstr`, `memmem` and `wcsstr`. A naive
//! window scan is `O(n·m)` and is trivially defeated by periodic needles
//! (for example a million `A`s searched in a million `A`s).
//!
//! The algorithm only needs a total order on the element type, so the same
//! code serves bytes (`memmem`, `strstr`) and wide characters (`wcsstr`).

/// Maximal suffix of `x` under the chosen order (`greater` reverses it).
///
/// Returns `(start, period)`: `x[start..]` is the maximal suffix and `period`
/// is its period.
fn maximal_suffix<T: Ord + Copy>(x: &[T], greater: bool) -> (usize, usize) {
    let mut left = 0usize; // start of the candidate maximal suffix
    let mut right = 1usize; // position being compared against `left`
    let mut offset = 0usize; // length of the current repetition
    let mut period = 1usize;
    while right + offset < x.len() {
        let a = x[right + offset];
        let b = x[left + offset];
        if (a < b && !greater) || (a > b && greater) {
            // The suffix at `right` is smaller: the whole prefix is one period.
            right += offset + 1;
            offset = 0;
            period = right - left;
        } else if a == b {
            // Continue through the repetition of the current period.
            if offset + 1 == period {
                right += offset + 1;
                offset = 0;
            } else {
                offset += 1;
            }
        } else {
            // The suffix at `right` is larger: restart from there.
            left = right;
            right += 1;
            offset = 0;
            period = 1;
        }
    }
    (left, period)
}

/// Returns the index of the first occurrence of `ndl` in `hay`.
///
/// An empty needle matches at offset `0`, as `strstr` and `memmem` require.
/// Runs in linear time in `hay.len() + ndl.len()`.
pub fn find<T: Ord + Copy>(hay: &[T], ndl: &[T]) -> Option<usize> {
    let m = ndl.len();
    let n = hay.len();
    if m == 0 {
        return Some(0);
    }
    if m > n {
        return None;
    }

    // Critical factorisation: take the larger of the two maximal suffixes.
    let (ms_fwd, per_fwd) = maximal_suffix(ndl, false);
    let (ms_rev, per_rev) = maximal_suffix(ndl, true);
    let (ell, period) = if ms_fwd > ms_rev {
        (ms_fwd, per_fwd)
    } else {
        (ms_rev, per_rev)
    };

    // The needle is periodic when its left part repeats with `period`.
    let periodic = period + ell <= m && ndl[..ell] == ndl[period..period + ell];

    let mut pos = 0usize; // window start in `hay`
    if periodic {
        // `memory` counts the prefix of the window already known to match.
        let mut memory = 0usize;
        while pos + m <= n {
            let mut i = ell.max(memory);
            while i < m && ndl[i] == hay[pos + i] {
                i += 1;
            }
            if i < m {
                pos += i - ell + 1;
                memory = 0;
            } else {
                let mut j = ell;
                while j > memory && ndl[j - 1] == hay[pos + j - 1] {
                    j -= 1;
                }
                if j <= memory {
                    return Some(pos);
                }
                pos += period;
                memory = m - period;
            }
        }
    } else {
        // Non-periodic: a full match or mismatch always lets us skip this far.
        let shift = ell.max(m - ell) + 1;
        while pos + m <= n {
            let mut i = ell;
            while i < m && ndl[i] == hay[pos + i] {
                i += 1;
            }
            if i < m {
                pos += i - ell + 1;
            } else {
                let mut j = ell;
                while j > 0 && ndl[j - 1] == hay[pos + j - 1] {
                    j -= 1;
                }
                if j == 0 {
                    return Some(pos);
                }
                pos += shift;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::find;
    use std::vec::Vec;

    fn naive<T: PartialEq>(hay: &[T], ndl: &[T]) -> Option<usize> {
        if ndl.is_empty() {
            return Some(0);
        }
        if ndl.len() > hay.len() {
            return None;
        }
        (0..=hay.len() - ndl.len()).find(|&i| &hay[i..i + ndl.len()] == ndl)
    }

    /// Small deterministic PRNG so the exhaustive-ish test is reproducible.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }
    }

    #[test]
    fn matches_naive_on_small_alphabets() {
        let mut rng = Lcg(0x5eed_1234_abcd_ef01);
        for alphabet in [2u64, 3, 4] {
            for _ in 0..20_000 {
                let hlen = (rng.next() % 24) as usize;
                let nlen = (rng.next() % 9) as usize;
                let hay: Vec<u8> = (0..hlen).map(|_| (rng.next() % alphabet) as u8).collect();
                let ndl: Vec<u8> = (0..nlen).map(|_| (rng.next() % alphabet) as u8).collect();
                assert_eq!(
                    find(&hay, &ndl),
                    naive(&hay, &ndl),
                    "hay={hay:?} ndl={ndl:?}"
                );
            }
        }
    }

    #[test]
    fn matches_naive_on_periodic_needles() {
        // Periodic needles exercise the memory-carrying branch.
        for period in 1..6usize {
            for total in 1..30usize {
                let base: Vec<u8> = (0..period).map(|i| b'a' + (i % 2) as u8).collect();
                let ndl: Vec<u8> = base.iter().cycle().take(total).copied().collect();
                let mut hay: Vec<u8> = base.iter().cycle().take(64).copied().collect();
                hay.extend_from_slice(&ndl);
                hay.push(b'z');
                assert_eq!(find(&hay, &ndl), naive(&hay, &ndl));
                let mut tweak = ndl.clone();
                if let Some(last) = tweak.last_mut() {
                    *last = b'q';
                }
                assert_eq!(find(&hay, &tweak), naive(&hay, &tweak));
            }
        }
    }

    #[test]
    fn worst_case_is_linear() {
        // Quadratic for a naive scan: 1e6 'A's searched for in 2e6 'A's ending in 'B'.
        let m = 1_000_000usize;
        let mut hay = vec![b'A'; 2 * m];
        hay.push(b'B');
        let mut ndl = vec![b'A'; m];
        ndl.push(b'B');
        assert_eq!(find(&hay, &ndl), Some(m));
        assert_eq!(find(&hay, &[b'B', b'A']), None);
    }

    #[test]
    fn empty_and_oversized() {
        assert_eq!(find::<u8>(b"abc", b""), Some(0));
        assert_eq!(find::<u8>(b"", b""), Some(0));
        assert_eq!(find::<u8>(b"", b"a"), None);
        assert_eq!(find::<u8>(b"ab", b"abc"), None);
        assert_eq!(find::<u8>(b"xxabc", b"abc"), Some(2));
    }
}
