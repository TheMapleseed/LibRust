//! Isolated architecture-specific assembly and ABI primitives for Linux `x86_64` and `aarch64`.
//!
//! This crate isolates all inline/global assembly, FPU control registers (`<fenv.h>`),
//! `setjmp`/`longjmp`, architecture-specific `long double` ABI shims, `sigreturn`
//! trampolines, raw `vfork`/`syscall` shims, and optional CRT `_start` startup code.

#![no_std]

#[cfg(test)]
extern crate std;

#[cfg(feature = "crt")]
pub mod crt;
pub mod efgcvt;
pub mod f128_math;
pub mod fenv;
pub mod ldbl;
#[cfg(target_arch = "aarch64")]
pub mod math_advsimd;
#[cfg(target_arch = "aarch64")]
pub mod math_sve;
pub mod numfmt;
pub mod pkey;
#[cfg(feature = "crt")]
mod selfreloc;
pub mod setjmp;
pub mod sigreturn;
pub mod soft_float;
pub mod syscall_asm;
pub mod thread;
pub mod tls;
pub mod ucontext;

#[cfg(any(feature = "export-symbols", feature = "crt"))]
#[repr(transparent)]
pub(crate) struct KeepSym(pub(crate) *const ());

// SAFETY: only holds static function addresses (`Sync`) to preserve global_asm symbols.
#[cfg(any(feature = "export-symbols", feature = "crt"))]
unsafe impl Sync for KeepSym {}
