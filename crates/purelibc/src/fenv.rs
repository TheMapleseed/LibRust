//! Floating-point environment (`<fenv.h>`) implemented in [`purelibc_arch`].

pub use purelibc_arch::fenv::*;

#[cfg(target_arch = "x86_64")]
c_data_object! {
    /// Default FPU control word (`__fpu_control`); `_FPU_DEFAULT` / `_FPU_IEEE`.
    #[allow(non_upper_case_globals)]
    pub static mut __fpu_control: u16 = data(0x037f) [".value 0x037f"];
    strong = "__fpu_control";
    weak = [];
}

#[cfg(target_arch = "aarch64")]
c_data_object! {
    /// Default FPU control word (`__fpu_control`); `_FPU_DEFAULT` is zero on AArch64.
    #[allow(non_upper_case_globals)]
    pub static mut __fpu_control: u32 = data(0) [".word 0"];
    strong = "__fpu_control";
    weak = [];
}
