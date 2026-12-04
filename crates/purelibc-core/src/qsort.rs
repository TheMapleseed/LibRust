//! Safe slice sorting and binary search (`qsort`, `bsearch`, `#![forbid(unsafe_code)]`).

use core::ffi::c_int;

#[inline]
fn swap_elems(data: &mut [u8], i: usize, j: usize, size: usize) {
    if i == j {
        return;
    }
    let (lo, hi) = if i < j { (i, j) } else { (j, i) };
    let (left, right) = data.split_at_mut(hi * size);
    let a = &mut left[lo * size..lo * size + size];
    let b = &mut right[..size];
    a.swap_with_slice(b);
}

#[inline]
fn elem_at(data: &[u8], idx: usize, size: usize) -> &[u8] {
    &data[idx * size..(idx + 1) * size]
}

/// Deterministic in-place heapsort over a packed slice of `nmemb` elements of width `size`.
pub fn sort_bytes(
    data: &mut [u8],
    nmemb: usize,
    size: usize,
    cmp: &mut dyn FnMut(&[u8], &[u8]) -> c_int,
) {
    if nmemb < 2 || size == 0 || data.len() < nmemb.saturating_mul(size) {
        return;
    }

    let sift_down = |buf: &mut [u8],
                     mut root: usize,
                     end: usize,
                     cmp_fn: &mut dyn FnMut(&[u8], &[u8]) -> c_int| {
        loop {
            let left = 2 * root + 1;
            if left >= end {
                break;
            }
            let mut swap = root;
            if cmp_fn(elem_at(buf, swap, size), elem_at(buf, left, size)) < 0 {
                swap = left;
            }
            let right = left + 1;
            if right < end && cmp_fn(elem_at(buf, swap, size), elem_at(buf, right, size)) < 0 {
                swap = right;
            }
            if swap == root {
                break;
            }
            swap_elems(buf, root, swap, size);
            root = swap;
        }
    };

    let mut start = nmemb / 2;
    while start > 0 {
        start -= 1;
        sift_down(data, start, nmemb, cmp);
    }

    let mut end = nmemb;
    while end > 1 {
        end -= 1;
        swap_elems(data, 0, end, size);
        sift_down(data, 0, end, cmp);
    }
}

/// Binary search over a sorted slice of `nmemb` elements of width `size`.
/// Returns the matching element index if found.
pub fn bsearch_bytes(
    base: &[u8],
    nmemb: usize,
    size: usize,
    cmp_with_key: &mut dyn FnMut(&[u8]) -> c_int,
) -> Option<usize> {
    if nmemb == 0 || size == 0 || base.len() < nmemb.saturating_mul(size) {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = nmemb;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let ord = cmp_with_key(elem_at(base, mid, size));
        if ord < 0 {
            hi = mid;
        } else if ord > 0 {
            lo = mid + 1;
        } else {
            return Some(mid);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_and_bsearch_slices_match() {
        let vals = [8i32, 3, -5, 1, 9, 3];
        let bytes: &mut [u8] = &mut vals
            .iter()
            .flat_map(|v| v.to_ne_bytes())
            .collect::<std::vec::Vec<u8>>();
        sort_bytes(bytes, 6, 4, &mut |a, b| {
            let x = i32::from_ne_bytes([a[0], a[1], a[2], a[3]]);
            let y = i32::from_ne_bytes([b[0], b[1], b[2], b[3]]);
            x.cmp(&y) as c_int
        });
        let sorted: std::vec::Vec<i32> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| i32::from_ne_bytes(*c))
            .collect();
        assert_eq!(sorted, [-5, 1, 3, 3, 8, 9]);

        let key = 8i32;
        let hit = bsearch_bytes(bytes, 6, 4, &mut |elem| {
            let y = i32::from_ne_bytes([elem[0], elem[1], elem[2], elem[3]]);
            key.cmp(&y) as c_int
        });
        assert_eq!(hit, Some(4));
    }
}
