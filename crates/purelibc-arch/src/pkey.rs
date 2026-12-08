//! Per-thread memory protection key rights register access.
//!
//! `x86_64` keeps the rights of the 16 protection keys in `PKRU` (two bits per
//! key, read with `rdpkru` and written with `wrpkru`); `aarch64` keeps them in
//! `POR_EL0` (four bits per key). Executing either instruction on a CPU or
//! kernel without protection key support raises `SIGILL`, exactly as glibc's
//! `pkey_get`/`pkey_set` do; callers are expected to have allocated a key with
//! `pkey_alloc` first.

/// Reads the current thread's protection key rights register.
#[cfg(target_arch = "x86_64")]
#[inline]
pub fn pkey_read() -> u64 {
    let pkru: u32;
    // SAFETY: `rdpkru` (encoded as bytes for assemblers without PKU support)
    // requires `ecx == 0`, writes `eax`/`edx` and touches no memory.
    unsafe {
        core::arch::asm!(
            ".byte 0x0f, 0x01, 0xee",
            in("ecx") 0u32,
            out("eax") pkru,
            out("edx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    u64::from(pkru)
}

/// Replaces the current thread's protection key rights register with `value`.
///
/// # Safety
///
/// Revoking rights for a key changes which memory the thread may touch; the
/// caller must not revoke access to memory that live code still relies on.
#[cfg(target_arch = "x86_64")]
#[inline]
pub unsafe fn pkey_write(value: u64) {
    // SAFETY: `wrpkru` requires `ecx == edx == 0` and loads `eax`; the caller
    // upholds the access contract. Not `nomem`: later accesses depend on it.
    unsafe {
        core::arch::asm!(
            ".byte 0x0f, 0x01, 0xef",
            in("eax") value as u32,
            in("ecx") 0u32,
            in("edx") 0u32,
            options(nostack, preserves_flags),
        );
    }
}

/// Reads the current thread's protection key rights register.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn pkey_read() -> u64 {
    let por: u64;
    // SAFETY: reads `POR_EL0` into a general register; touches no memory.
    unsafe {
        core::arch::asm!(
            "mrs {}, s3_3_c10_c2_4",
            out(reg) por,
            options(nomem, nostack, preserves_flags),
        );
    }
    por
}

/// Replaces the current thread's protection key rights register with `value`.
///
/// # Safety
///
/// Revoking rights for a key changes which memory the thread may touch; the
/// caller must not revoke access to memory that live code still relies on.
#[cfg(target_arch = "aarch64")]
#[inline]
pub unsafe fn pkey_write(value: u64) {
    // SAFETY: writes `POR_EL0` and synchronises with `isb`; the caller upholds
    // the access contract. Not `nomem`: later accesses depend on it.
    unsafe {
        core::arch::asm!(
            "msr s3_3_c10_c2_4, {}",
            "isb",
            in(reg) value,
            options(nostack, preserves_flags),
        );
    }
}
