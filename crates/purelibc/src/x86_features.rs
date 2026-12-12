//! x86 CPU feature leaf query (`__x86_get_cpuid_feature_leaf`).

use core::ffi::{c_uint, c_void};

/// One CPUID feature leaf (`struct cpuid_feature`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct cpuid_feature {
    /// Present feature bits (eax/ebx/ecx/edx style words).
    pub cpuid_array: [c_uint; 4],
    /// Active feature bits.
    pub active_array: [c_uint; 4],
}

static ZERO_LEAF: cpuid_feature = cpuid_feature {
    cpuid_array: [0; 4],
    active_array: [0; 4],
};

/// Opaque storage large enough for glibc's `struct cpu_features`.
///
/// Fields start zeroed (`arch_kind_unknown`), so IFUNC resolvers that only
/// probe presence bits take the generic path.
#[repr(C, align(8))]
struct CpuFeaturesBlob([u8; 4096]);

static CPU_FEATURES: CpuFeaturesBlob = CpuFeaturesBlob([0; 4096]);

/// Returns the CPU feature structure for `leaf` (`__x86_get_cpuid_feature_leaf`).
///
/// Until a real CPUID probe is wired, every leaf is reported empty so feature
/// predicates safely return false.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __x86_get_cpuid_feature_leaf(_leaf: c_uint) -> *const cpuid_feature {
    &ZERO_LEAF
}

/// Returns the process-wide x86 CPU feature block (`_dl_x86_get_cpu_features`).
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _dl_x86_get_cpu_features() -> *const c_void {
    core::ptr::addr_of!(CPU_FEATURES).cast()
}
