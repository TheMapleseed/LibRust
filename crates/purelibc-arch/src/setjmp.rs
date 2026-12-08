//! Non-local jumps (`<setjmp.h>`).
//!
//! Layout of `jmp_buf` / `sigjmp_buf` matches the platform C ABI:
//! - `x86_64`: 200 bytes (`[rbx, rbp, r12, r13, r14, r15, rsp, rip]` + `mask_was_saved` + `sigset_t`)
//! - `aarch64`: 312 bytes (`x19..x30`, `sp`, `d8..d15`, pad, `mask_was_saved`, `sigset_t`)

#![allow(non_camel_case_types)]

use core::arch::global_asm;
use core::ffi::c_int;

use pure_syscall::{decode, nr, syscall4};
use purelibc_core::signal::{SIG_SETMASK, mask_for_procmask};
use purelibc_core::types::sigset_t;

/// Saved execution context for `setjmp`/`longjmp` on `x86_64`.
#[cfg(target_arch = "x86_64")]
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct jmp_buf {
    /// Callee-saved registers, stack pointer and return address (`__jmpbuf`).
    pub regs: [u64; 8],
    /// Nonzero when `saved_mask` holds the signal mask (`__mask_was_saved`).
    pub mask_was_saved: i32,
    _pad: i32,
    /// Signal mask saved by `sigsetjmp` (`__saved_mask`).
    pub saved_mask: sigset_t,
}

/// Saved execution context for `setjmp`/`longjmp` on `aarch64`.
#[cfg(target_arch = "aarch64")]
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct jmp_buf {
    /// Callee-saved registers, stack pointer and return address (`__jmpbuf`).
    pub regs: [u64; 22],
    /// Nonzero when `saved_mask` holds the signal mask (`__mask_was_saved`).
    pub mask_was_saved: i32,
    _pad: i32,
    /// Signal mask saved by `sigsetjmp` (`__saved_mask`).
    pub saved_mask: sigset_t,
}

/// Signal-preserving jump buffer (`sigjmp_buf`).
pub type sigjmp_buf = jmp_buf;

#[cfg(target_arch = "x86_64")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<jmp_buf>() == 200);
    assert!(offset_of!(jmp_buf, mask_was_saved) == 64);
    assert!(offset_of!(jmp_buf, saved_mask) == 72);
};

#[cfg(target_arch = "aarch64")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<jmp_buf>() == 312);
    assert!(offset_of!(jmp_buf, mask_was_saved) == 176);
    assert!(offset_of!(jmp_buf, saved_mask) == 184);
};

#[cfg(target_arch = "x86_64")]
global_asm!(
    ".text",
    ".globl purelibc_setjmp",
    ".type purelibc_setjmp,@function",
    "purelibc_setjmp:",
    "mov [rdi + 0], rbx",
    "mov [rdi + 8], rbp",
    "mov [rdi + 16], r12",
    "mov [rdi + 24], r13",
    "mov [rdi + 32], r14",
    "mov [rdi + 40], r15",
    // PTR_MANGLE SP/PC with `%fs:0x30` pointer_guard (glibc-compatible).
    "lea rdx, [rsp + 8]",
    "xor rdx, qword ptr fs:[0x30]",
    "rol rdx, 0x11",
    "mov [rdi + 48], rdx",
    "mov rdx, [rsp]",
    "xor rdx, qword ptr fs:[0x30]",
    "rol rdx, 0x11",
    "mov [rdi + 56], rdx",
    "mov dword ptr [rdi + 64], 0",
    "xor eax, eax",
    "ret",

    ".globl purelibc_sigsetjmp",
    ".type purelibc_sigsetjmp,@function",
    "purelibc_sigsetjmp:",
    "mov [rdi + 0], rbx",
    "mov [rdi + 8], rbp",
    "mov [rdi + 16], r12",
    "mov [rdi + 24], r13",
    "mov [rdi + 32], r14",
    "mov [rdi + 40], r15",
    "lea rdx, [rsp + 8]",
    "xor rdx, qword ptr fs:[0x30]",
    "rol rdx, 0x11",
    "mov [rdi + 48], rdx",
    "mov rdx, [rsp]",
    "xor rdx, qword ptr fs:[0x30]",
    "rol rdx, 0x11",
    "mov [rdi + 56], rdx",
    "test esi, esi",
    "jnz 1f",
    "mov dword ptr [rdi + 64], 0",
    "xor eax, eax",
    "ret",
    "1:",
    "mov rbx, rdi",
    "sub rsp, 8",
    "call {save_mask}",
    "add rsp, 16",
    "mov rdx, [rbx + 56]",
    "ror rdx, 0x11",
    "xor rdx, qword ptr fs:[0x30]",
    "mov rbx, [rbx + 0]",
    "xor eax, eax",
    "jmp rdx",

    ".globl purelibc_longjmp",
    ".type purelibc_longjmp,@function",
    "purelibc_longjmp:",
    "mov eax, esi",
    "test eax, eax",
    "jnz 2f",
    "inc eax",
    "2:",
    "mov rbx, [rdi + 0]",
    "mov rbp, [rdi + 8]",
    "mov r12, [rdi + 16]",
    "mov r13, [rdi + 24]",
    "mov r14, [rdi + 32]",
    "mov r15, [rdi + 40]",
    "mov rdx, [rdi + 48]",
    "ror rdx, 0x11",
    "xor rdx, qword ptr fs:[0x30]",
    "mov rsp, rdx",
    "mov rdx, [rdi + 56]",
    "ror rdx, 0x11",
    "xor rdx, qword ptr fs:[0x30]",
    "jmp rdx",

    ".globl purelibc_siglongjmp",
    ".type purelibc_siglongjmp,@function",
    "purelibc_siglongjmp:",
    "cmp dword ptr [rdi + 64], 0",
    "je purelibc_longjmp",
    "mov rbx, rdi",
    "mov r12d, esi",
    "sub rsp, 8",
    "call {restore_mask}",
    "add rsp, 8",
    "mov rdi, rbx",
    "mov esi, r12d",
    "jmp purelibc_longjmp",
    save_mask = sym sigsetjmp_save_mask,
    restore_mask = sym sigsetjmp_restore_mask,
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    ".text",
    ".globl purelibc_setjmp",
    ".type purelibc_setjmp,%function",
    "purelibc_setjmp:",
    "stp x19, x20, [x0, #0]",
    "stp x21, x22, [x0, #16]",
    "stp x23, x24, [x0, #32]",
    "stp x25, x26, [x0, #48]",
    "stp x27, x28, [x0, #64]",
    "stp x29, x30, [x0, #80]",
    // PTR_MANGLE SP and LR (x30) with process pointer_guard.
    "adrp x3, POINTER_GUARD",
    "ldr x3, [x3, :lo12:POINTER_GUARD]",
    "mov x2, sp",
    "eor x2, x2, x3",
    "ror x2, x2, #17",
    "str x2, [x0, #96]",
    "eor x2, x30, x3",
    "ror x2, x2, #17",
    "str x2, [x0, #88]",
    "stp d8, d9, [x0, #104]",
    "stp d10, d11, [x0, #120]",
    "stp d12, d13, [x0, #136]",
    "stp d14, d15, [x0, #152]",
    "str wzr, [x0, #176]",
    "mov x0, #0",
    "ret",

    ".globl purelibc_sigsetjmp",
    ".type purelibc_sigsetjmp,%function",
    "purelibc_sigsetjmp:",
    "stp x19, x20, [x0, #0]",
    "stp x21, x22, [x0, #16]",
    "stp x23, x24, [x0, #32]",
    "stp x25, x26, [x0, #48]",
    "stp x27, x28, [x0, #64]",
    "stp x29, x30, [x0, #80]",
    "adrp x3, POINTER_GUARD",
    "ldr x3, [x3, :lo12:POINTER_GUARD]",
    "mov x2, sp",
    "eor x2, x2, x3",
    "ror x2, x2, #17",
    "str x2, [x0, #96]",
    "eor x2, x30, x3",
    "ror x2, x2, #17",
    "str x2, [x0, #88]",
    "stp d8, d9, [x0, #104]",
    "stp d10, d11, [x0, #120]",
    "stp d12, d13, [x0, #136]",
    "stp d14, d15, [x0, #152]",
    "cbnz w1, 1f",
    "str wzr, [x0, #176]",
    "mov x0, #0",
    "ret",
    "1:",
    "mov x19, x0",
    "bl {save_mask}",
    "adrp x3, POINTER_GUARD",
    "ldr x3, [x3, :lo12:POINTER_GUARD]",
    "ldr x30, [x19, #88]",
    "ror x30, x30, #47",
    "eor x30, x30, x3",
    "ldr x19, [x19, #0]",
    "mov x0, #0",
    "ret",

    ".globl purelibc_longjmp",
    ".type purelibc_longjmp,%function",
    "purelibc_longjmp:",
    "adrp x3, POINTER_GUARD",
    "ldr x3, [x3, :lo12:POINTER_GUARD]",
    "ldp x19, x20, [x0, #0]",
    "ldp x21, x22, [x0, #16]",
    "ldp x23, x24, [x0, #32]",
    "ldp x25, x26, [x0, #48]",
    "ldp x27, x28, [x0, #64]",
    "ldr x29, [x0, #80]",
    "ldr x30, [x0, #88]",
    "ror x30, x30, #47",
    "eor x30, x30, x3",
    "ldr x2, [x0, #96]",
    "ror x2, x2, #47",
    "eor x2, x2, x3",
    "mov sp, x2",
    "ldp d8, d9, [x0, #104]",
    "ldp d10, d11, [x0, #120]",
    "ldp d12, d13, [x0, #136]",
    "ldp d14, d15, [x0, #152]",
    "cmp w1, #0",
    "csinc w0, w1, wzr, ne",
    "ret",

    ".globl purelibc_siglongjmp",
    ".type purelibc_siglongjmp,%function",
    "purelibc_siglongjmp:",
    "ldr w2, [x0, #176]",
    "cbz x2, purelibc_longjmp",
    "mov x19, x0",
    "mov w20, w1",
    "bl {restore_mask}",
    "mov x0, x19",
    "mov w1, w20",
    "b purelibc_longjmp",
    save_mask = sym sigsetjmp_save_mask,
    restore_mask = sym sigsetjmp_restore_mask,
);

/// Invokes `rt_sigprocmask` directly without touching unrelated libc subsystems.
///
/// # Safety
///
/// `set` and `oldset` must each be null or valid pointers to `sigset_t`.
unsafe fn raw_sigprocmask(how: c_int, set: *const sigset_t, oldset: *mut sigset_t) -> c_int {
    let kset: u64 = if set.is_null() {
        0
    } else {
        // SAFETY: `set` is non-null and readable.
        mask_for_procmask(how, unsafe { (*set).__val[0] })
    };
    let kset_ptr = if set.is_null() {
        0
    } else {
        (&raw const kset) as usize
    };
    let mut kold: u64 = 0;
    let kold_ptr = if oldset.is_null() {
        0
    } else {
        (&raw mut kold) as usize
    };
    // SAFETY: kernel accesses at most 8 bytes at non-null `kset_ptr`/`kold_ptr`.
    let raw = unsafe {
        syscall4(
            nr::RT_SIGPROCMASK,
            how as usize,
            kset_ptr,
            kold_ptr,
            core::mem::size_of::<u64>(),
        )
    };
    match decode(raw) {
        Ok(_) => {
            if !oldset.is_null() {
                let mut out = sigset_t::default();
                out.__val[0] = kold;
                // SAFETY: `oldset` is non-null and writable.
                unsafe { *oldset = out };
            }
            0
        }
        Err(_) => -1,
    }
}

/// Saves the caller's signal mask into `env`. Called only from `purelibc_sigsetjmp`.
///
/// # Safety
///
/// `env` must be valid for writing `jmp_buf`.
unsafe extern "C" fn sigsetjmp_save_mask(env: *mut jmp_buf) {
    // SAFETY: `env` is valid per `sigsetjmp`'s contract; writes `saved_mask` and sets flag.
    unsafe {
        (*env).mask_was_saved = 1;
        let _ = raw_sigprocmask(SIG_SETMASK, core::ptr::null(), &raw mut (*env).saved_mask);
    }
}

/// Restores the saved signal mask from `env`. Called only from `purelibc_siglongjmp`.
///
/// # Safety
///
/// `env` must be valid for reading `jmp_buf`.
unsafe extern "C" fn sigsetjmp_restore_mask(env: *const jmp_buf) {
    // SAFETY: `env` is valid and `mask_was_saved != 0`, so `saved_mask` was initialized.
    unsafe {
        let _ = raw_sigprocmask(
            SIG_SETMASK,
            &raw const (*env).saved_mask,
            core::ptr::null_mut(),
        );
    }
}

/// The stack pointer recorded in `env`, with glibc's `PTR_MANGLE` undone
/// (`JB_FRAME_ADDRESS`).
#[cfg(target_arch = "x86_64")]
pub fn jmp_buf_sp(env: &jmp_buf) -> usize {
    let guard: usize;
    // SAFETY: `%fs:0x30` is the thread's TCB pointer-guard word, the same value
    // `purelibc_setjmp` mangled with; the load has no other effect.
    unsafe {
        core::arch::asm!(
            "mov {}, qword ptr fs:[0x30]",
            out(reg) guard,
            options(nostack, readonly, preserves_flags)
        );
    }
    (env.regs[6] as usize).rotate_right(0x11) ^ guard
}

/// The stack pointer recorded in `env`, with glibc's `PTR_MANGLE` undone
/// (`JB_FRAME_ADDRESS`).
#[cfg(target_arch = "aarch64")]
pub fn jmp_buf_sp(env: &jmp_buf) -> usize {
    (env.regs[12] as usize).rotate_right(47) ^ crate::tls::pointer_guard()
}

/// The caller's current stack pointer.
#[inline(always)]
pub fn current_sp() -> usize {
    let sp: usize;
    // SAFETY: copying the stack pointer into a register has no side effects.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags));
    }
    sp
}

unsafe extern "C" {
    /// Saves non-local jump context (`setjmp`).
    pub fn purelibc_setjmp(env: *mut jmp_buf) -> c_int;
    /// Saves non-local jump context and optional signal mask (`sigsetjmp`).
    pub fn purelibc_sigsetjmp(env: *mut sigjmp_buf, savemask: c_int) -> c_int;
    /// Restores jump context saved by [`purelibc_setjmp`] (`longjmp`).
    pub fn purelibc_longjmp(env: *const jmp_buf, val: c_int) -> !;
    /// Restores jump context and optional signal mask (`siglongjmp`).
    pub fn purelibc_siglongjmp(env: *const sigjmp_buf, val: c_int) -> !;
}

#[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
global_asm!(
    ".globl setjmp",
    ".globl _setjmp",
    ".globl sigsetjmp",
    ".globl __sigsetjmp",
    ".globl longjmp",
    ".globl _longjmp",
    ".globl siglongjmp",
    ".set setjmp, purelibc_setjmp",
    ".set _setjmp, purelibc_setjmp",
    ".set sigsetjmp, purelibc_sigsetjmp",
    ".set __sigsetjmp, purelibc_sigsetjmp",
    ".set longjmp, purelibc_siglongjmp",
    ".set _longjmp, purelibc_siglongjmp",
    ".set siglongjmp, purelibc_siglongjmp",
);

#[cfg(all(feature = "export-symbols", target_arch = "aarch64"))]
global_asm!(
    ".globl setjmp",
    ".globl _setjmp",
    ".globl sigsetjmp",
    ".globl __sigsetjmp",
    ".globl longjmp",
    ".globl _longjmp",
    ".globl siglongjmp",
    ".set setjmp, purelibc_setjmp",
    ".set _setjmp, purelibc_setjmp",
    ".set sigsetjmp, purelibc_sigsetjmp",
    ".set __sigsetjmp, purelibc_sigsetjmp",
    ".set longjmp, purelibc_siglongjmp",
    ".set _longjmp, purelibc_siglongjmp",
    ".set siglongjmp, purelibc_siglongjmp",
);

#[cfg(feature = "export-symbols")]
#[used]
static KEEP_SETJMP_ASM: [crate::KeepSym; 4] = [
    crate::KeepSym(purelibc_setjmp as *const ()),
    crate::KeepSym(purelibc_sigsetjmp as *const ()),
    crate::KeepSym(purelibc_longjmp as *const ()),
    crate::KeepSym(purelibc_siglongjmp as *const ()),
];

#[cfg(test)]
mod tests {
    use super::*;
    use purelibc_core::signal::{SIG_BLOCK, SIGUSR2, sigaddset_safe, sigismember_safe};

    #[test]
    fn setjmp_and_longjmp_round_trip_and_map_zero_to_one() {
        // SAFETY: zeroed buffer is immediately initialized by `purelibc_setjmp`.
        let mut env: jmp_buf = unsafe { core::mem::zeroed() };
        // SAFETY: `env` lives on this stack frame for the entire jump.
        let code = unsafe { purelibc_setjmp(&mut env) };
        if code == 0 {
            // SAFETY: jumping back into the live frame above; `0` must arrive as `1`.
            unsafe { purelibc_longjmp(&env, 0) };
        }
        assert_eq!(code, 1);
    }

    #[test]
    fn sigsetjmp_saves_and_restores_signal_mask() {
        // SAFETY: zeroed buffer is immediately initialized by `purelibc_sigsetjmp`.
        let mut env: sigjmp_buf = unsafe { core::mem::zeroed() };
        let mut blk = sigset_t::default();
        assert!(sigaddset_safe(&mut blk, SIGUSR2).is_ok());

        // SAFETY: `env` lives on this frame; `savemask = 1` captures unblocked state.
        let code = unsafe { purelibc_sigsetjmp(&mut env, 1) };
        if code == 0 {
            // SAFETY: `blk` is valid and `oldset` is null.
            let rc = unsafe { raw_sigprocmask(SIG_BLOCK, &blk, core::ptr::null_mut()) };
            assert_eq!(rc, 0);
            // SAFETY: restores the saved mask and returns 42.
            unsafe { purelibc_siglongjmp(&env, 42) };
        }
        assert_eq!(code, 42);
        let mut now = sigset_t::default();
        // SAFETY: query current mask; SIGUSR2 must be unblocked again.
        unsafe {
            assert_eq!(raw_sigprocmask(SIG_SETMASK, core::ptr::null(), &mut now), 0);
        }
        assert_eq!(sigismember_safe(&now, SIGUSR2), Ok(false));
    }
}
