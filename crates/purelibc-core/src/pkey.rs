//! Protection key rights encoding (`pkey_get` / `pkey_set`).
//!
//! The rights register holds one field per key: two bits in `x86_64`'s `PKRU`,
//! four permission bits (`-WXR`) in `aarch64`'s `POR_EL0`. These functions
//! translate between that field and the `PKEY_DISABLE_*` flags exactly as
//! glibc's per-architecture `pkey_get.c` / `pkey_set.c` do.

use core::ffi::{c_int, c_uint};

/// No restrictions.
pub const PKEY_UNRESTRICTED: c_uint = 0x0;
/// Disable all data access.
pub const PKEY_DISABLE_ACCESS: c_uint = 0x1;
/// Disable writes.
pub const PKEY_DISABLE_WRITE: c_uint = 0x2;
/// Disable instruction fetch (`aarch64` only).
pub const PKEY_DISABLE_EXECUTE: c_uint = 0x4;
/// Disable reads (`aarch64` only).
pub const PKEY_DISABLE_READ: c_uint = 0x8;

/// Highest protection key number the rights register can describe.
const MAX_KEY: c_int = 15;

/// Rejects keys outside `0..=15`, which every architecture's getter and setter
/// report as `EINVAL`.
const fn key_index(key: c_int) -> Option<u32> {
    if key < 0 || key > MAX_KEY {
        None
    } else {
        Some(key as u32)
    }
}

// Every function below validates its arguments before calling `read`, so an
// invalid key reports `EINVAL` without executing the register access, which
// faults on CPUs without protection keys.

/// `x86_64`: the rights of `key` in `PKRU` (obtained from `read`), or `None`
/// (`EINVAL`) for a bad key.
pub fn x86_get(key: c_int, read: impl FnOnce() -> u64) -> Option<c_int> {
    let k = key_index(key)?;
    Some((((read() as u32) >> (2 * k)) & 3) as c_int)
}

/// `x86_64`: `PKRU` (obtained from `read`) with the rights of `key` replaced,
/// or `None` (`EINVAL`) for a bad key or rights wider than two bits.
pub fn x86_set(key: c_int, rights: c_uint, read: impl FnOnce() -> u64) -> Option<u64> {
    let k = key_index(key)?;
    if rights > 3 {
        return None;
    }
    let mask = 3u32 << (2 * k);
    let value = ((read() as u32) & !mask) | (rights << (2 * k));
    Some(u64::from(value))
}

const S1POE_PERM_NO_ACCESS: u64 = 0b0000;
const S1POE_PERM_R: u64 = 0b0001;
const S1POE_PERM_X: u64 = 0b0010;
const S1POE_PERM_RX: u64 = 0b0011;
const S1POE_PERM_W: u64 = 0b0100;
const S1POE_PERM_RW: u64 = 0b0101;
const S1POE_PERM_WX: u64 = 0b0110;
const S1POE_PERM_RWX: u64 = 0b0111;
const S1POE_PERM_MASK: u64 = 0b1111;
const S1POE_BITS_PER_POI: u32 = 4;

/// `aarch64`: the `PKEY_DISABLE_*` flags for `key` in `POR_EL0` (obtained
/// from `read`), or `None` (`EINVAL`) for a bad key.
pub fn aarch64_get(key: c_int, read: impl FnOnce() -> u64) -> Option<c_int> {
    let k = key_index(key)?;
    let perm = (read() >> (S1POE_BITS_PER_POI * k)) & S1POE_PERM_MASK;
    let flags = match perm {
        S1POE_PERM_NO_ACCESS => {
            PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE | PKEY_DISABLE_EXECUTE | PKEY_DISABLE_READ
        }
        S1POE_PERM_R => PKEY_DISABLE_WRITE | PKEY_DISABLE_EXECUTE,
        S1POE_PERM_X => PKEY_DISABLE_ACCESS | PKEY_DISABLE_READ | PKEY_DISABLE_WRITE,
        S1POE_PERM_RX => PKEY_DISABLE_WRITE,
        S1POE_PERM_W => PKEY_DISABLE_READ | PKEY_DISABLE_EXECUTE,
        S1POE_PERM_RW => PKEY_DISABLE_EXECUTE,
        S1POE_PERM_WX => PKEY_DISABLE_READ,
        S1POE_PERM_RWX => PKEY_UNRESTRICTED,
        _ => PKEY_DISABLE_ACCESS,
    };
    Some(flags as c_int)
}

/// `aarch64`: `POR_EL0` (obtained from `read`) with the permissions of `key`
/// replaced according to `restrictions`, or `None` (`EINVAL`) for a bad key
/// or flags outside the four `PKEY_DISABLE_*` bits.
pub fn aarch64_set(key: c_int, restrictions: c_uint, read: impl FnOnce() -> u64) -> Option<u64> {
    const A: c_uint = PKEY_DISABLE_ACCESS;
    const W: c_uint = PKEY_DISABLE_WRITE;
    const X: c_uint = PKEY_DISABLE_EXECUTE;
    const R: c_uint = PKEY_DISABLE_READ;
    const ARWX: c_uint = A | R | W | X;
    const AX: c_uint = A | X;
    const ARX: c_uint = A | R | X;
    const AWX: c_uint = A | W | X;
    const RWX: c_uint = R | W | X;
    const RX: c_uint = R | X;
    const AR: c_uint = A | R;
    const AW: c_uint = A | W;
    const ARW: c_uint = A | R | W;
    const RW: c_uint = R | W;
    const WX: c_uint = W | X;
    let k = key_index(key)?;
    let perm = match restrictions {
        ARWX | AX | ARX | AWX | RWX => S1POE_PERM_NO_ACCESS,
        RX => S1POE_PERM_W,
        AR | AW | ARW | RW | A => S1POE_PERM_X,
        R => S1POE_PERM_WX,
        WX => S1POE_PERM_R,
        X => S1POE_PERM_RW,
        W => S1POE_PERM_RX,
        PKEY_UNRESTRICTED => S1POE_PERM_RWX,
        _ => return None,
    };
    let shift = S1POE_BITS_PER_POI * k;
    let mask = S1POE_PERM_MASK << shift;
    Some((read() & !mask) | (perm << shift))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unreachable_read() -> u64 {
        panic!("register read before argument validation")
    }

    #[test]
    fn invalid_arguments_never_touch_the_register() {
        assert_eq!(x86_get(-1, unreachable_read), None);
        assert_eq!(x86_get(16, unreachable_read), None);
        assert_eq!(x86_set(3, 4, unreachable_read), None);
        assert_eq!(x86_set(16, 0, unreachable_read), None);
        assert_eq!(aarch64_get(-1, unreachable_read), None);
        assert_eq!(aarch64_set(0, 16, unreachable_read), None);
        assert_eq!(aarch64_set(16, 0, unreachable_read), None);
    }

    #[test]
    fn x86_round_trip() {
        let reg = x86_set(0, 3, || 0x5555_5554).unwrap();
        assert_eq!(reg, 0x5555_5557);
        assert_eq!(x86_get(0, || reg), Some(3));
        assert_eq!(x86_get(1, || reg), Some(1));
        let reg = x86_set(15, 2, || reg).unwrap();
        assert_eq!(x86_get(15, || reg), Some(2));
    }

    /// The `switch` in glibc's `sysdeps/unix/sysv/linux/aarch64/pkey_set.c`,
    /// indexed by the `PKEY_DISABLE_*` nibble (read, execute, write, access).
    const AARCH64_TABLE: [u64; 16] = [
        S1POE_PERM_RWX,       // none
        S1POE_PERM_X,         // A
        S1POE_PERM_RX,        // W
        S1POE_PERM_X,         // A|W
        S1POE_PERM_RW,        // X
        S1POE_PERM_NO_ACCESS, // A|X
        S1POE_PERM_R,         // W|X
        S1POE_PERM_NO_ACCESS, // A|W|X
        S1POE_PERM_WX,        // R
        S1POE_PERM_X,         // A|R
        S1POE_PERM_X,         // R|W
        S1POE_PERM_X,         // A|R|W
        S1POE_PERM_W,         // R|X
        S1POE_PERM_NO_ACCESS, // A|R|X
        S1POE_PERM_NO_ACCESS, // R|W|X
        S1POE_PERM_NO_ACCESS, // A|R|W|X
    ];

    #[test]
    fn aarch64_set_matches_glibc_table() {
        for (flags, expected) in AARCH64_TABLE.iter().enumerate() {
            for key in [0, 7, 15] {
                let got = aarch64_set(key, flags as c_uint, || u64::MAX);
                let shift = 4 * key as u32;
                let want = !(0xF << shift) | (expected << shift);
                assert_eq!(got, Some(want), "flags {flags:04b} key {key}");
            }
        }
    }

    #[test]
    fn aarch64_get_maps_every_permission() {
        let expect = [
            0xF, // NO_ACCESS
            0x6, // R
            0xB, // X
            0x2, // RX
            0xC, // W
            0x4, // RW
            0x8, // WX
            0x0, // RWX
        ];
        for (perm, flags) in expect.iter().enumerate() {
            assert_eq!(aarch64_get(2, || (perm as u64) << 8), Some(*flags));
        }
        assert_eq!(
            aarch64_get(2, || 0x8 << 8),
            Some(PKEY_DISABLE_ACCESS as c_int)
        );
    }
}
