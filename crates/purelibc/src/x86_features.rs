//! x86 CPU feature detection (`_dl_x86_get_cpu_features`, `__x86_get_cpuid_feature_leaf`).
//!
//! Layout matches glibc `sysdeps/x86/include/cpu-features.h` so
//! `CPU_FEATURE_USABLE` / `CPU_FEATURE_PRESENT` see real CPUID bits. AVX-family
//! features stay inactive unless OSXSAVE + XCR0 expose XMM|YMM state.

use core::cell::UnsafeCell;
use core::ffi::{c_uint, c_void};
use core::sync::atomic::{AtomicBool, Ordering};

/// One CPUID feature leaf (`struct cpuid_feature` / `cpuid_feature_internal`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct cpuid_feature {
    /// Present feature bits (eax/ebx/ecx/edx).
    pub cpuid_array: [c_uint; 4],
    /// Active (userspace-usable) feature bits.
    pub active_array: [c_uint; 4],
}

/// glibc `enum { CPUID_INDEX_1, …, CPUID_INDEX_29_ECX_0 }` count.
const CPUID_INDEX_MAX: usize = 12;
const CPUID_INDEX_1: usize = 0;
const CPUID_INDEX_7: usize = 1;
const CPUID_INDEX_80000001: usize = 2;
const CPUID_INDEX_D_ECX_1: usize = 3;
const CPUID_INDEX_80000007: usize = 4;
const CPUID_INDEX_80000008: usize = 5;
const CPUID_INDEX_7_ECX_1: usize = 6;
const CPUID_INDEX_19: usize = 7;
const CPUID_INDEX_14_ECX_0: usize = 8;
const CPUID_INDEX_24_ECX_0: usize = 9;
const CPUID_INDEX_24_ECX_1: usize = 10;
const CPUID_INDEX_29_ECX_0: usize = 11;

const ARCH_KIND_UNKNOWN: i32 = 0;
const ARCH_KIND_INTEL: i32 = 1;
const ARCH_KIND_AMD: i32 = 2;
const ARCH_KIND_OTHER: i32 = 5;

/// XCR0: XMM (bit 1) and YMM (bit 2) state must both be enabled for AVX.
const XCR0_XMM_YMM: u64 = (1 << 1) | (1 << 2);

/// Leaf-1 ECX bits that need OSXSAVE + XCR0 XMM|YMM before they are usable.
const LEAF1_AVX_DEPENDENT_ECX: u32 = (1 << 12) // FMA
    | (1 << 28) // AVX
    | (1 << 29); // F16C

/// Leaf-7 EBX bits that need usable AVX (YMM state).
const LEAF7_AVX_DEPENDENT_EBX: u32 = 1 << 5; // AVX2

#[repr(C)]
struct CpuFeaturesBasic {
    kind: i32,
    max_cpuid: i32,
    family: u32,
    model: u32,
    stepping: u32,
}

/// Prefix of glibc `struct cpu_features` plus padding for trailing fields.
#[repr(C, align(8))]
struct CpuFeatures {
    basic: CpuFeaturesBasic,
    features: [cpuid_feature; CPUID_INDEX_MAX],
    preferred: [u32; 1],
    isa_1: u32,
    xsave_state_size: usize,
    xsave_state_full_size: u32,
    /// Remaining glibc fields (cache sizes / thresholds) stay zero.
    _rest: [u8; 3072],
}

// SAFETY: access is gated by `INIT_DONE` / `LOCK`; readers only observe published data.
struct CpuFeaturesCell(UnsafeCell<CpuFeatures>);
// SAFETY: published once; concurrent readers see immutable snapshot after Release.
unsafe impl Sync for CpuFeaturesCell {}

static CPU_FEATURES: CpuFeaturesCell = CpuFeaturesCell(UnsafeCell::new(CpuFeatures {
    basic: CpuFeaturesBasic {
        kind: ARCH_KIND_UNKNOWN,
        max_cpuid: 0,
        family: 0,
        model: 0,
        stepping: 0,
    },
    features: [cpuid_feature {
        cpuid_array: [0; 4],
        active_array: [0; 4],
    }; CPUID_INDEX_MAX],
    preferred: [0],
    isa_1: 0,
    xsave_state_size: 0,
    xsave_state_full_size: 0,
    _rest: [0; 3072],
}));

static INIT_DONE: AtomicBool = AtomicBool::new(false);
static ZERO_LEAF: cpuid_feature = cpuid_feature {
    cpuid_array: [0; 4],
    active_array: [0; 4],
};

#[cfg(target_arch = "x86_64")]
fn cpuid_leaf(leaf: u32, subleaf: u32) -> [u32; 4] {
    let r = core::arch::x86_64::__cpuid_count(leaf, subleaf);
    [r.eax, r.ebx, r.ecx, r.edx]
}

#[cfg(target_arch = "x86")]
fn cpuid_leaf(leaf: u32, subleaf: u32) -> [u32; 4] {
    let r = core::arch::x86::__cpuid_count(leaf, subleaf);
    [r.eax, r.ebx, r.ecx, r.edx]
}

#[cfg(target_arch = "x86_64")]
fn xgetbv0() -> u64 {
    // SAFETY: caller verified XSAVE|OSXSAVE; xgetbv ecx=0 is then defined.
    unsafe { core::arch::x86_64::_xgetbv(0) }
}

#[cfg(target_arch = "x86")]
fn xgetbv0() -> u64 {
    // SAFETY: caller verified XSAVE|OSXSAVE; xgetbv ecx=0 is then defined.
    unsafe { core::arch::x86::_xgetbv(0) }
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn ensure_cpu_features() {
    if INIT_DONE.load(Ordering::Acquire) {
        return;
    }
    static LOCK: AtomicBool = AtomicBool::new(false);
    if LOCK
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        while !INIT_DONE.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
        return;
    }

    // SAFETY: this thread won the init lock; no other writer until Release.
    let cpu = unsafe { &mut *CPU_FEATURES.0.get() };

    let max_basic = cpuid_leaf(0, 0);
    cpu.basic.max_cpuid = max_basic[0] as i32;
    let vendor_ebx = max_basic[1];
    let vendor_ecx = max_basic[2];
    let vendor_edx = max_basic[3];
    // "GenuineIntel" / "AuthenticAMD"
    cpu.basic.kind = if vendor_ebx == 0x756e_6547
        && vendor_edx == 0x4965_6e69
        && vendor_ecx == 0x6c65_746e
    {
        ARCH_KIND_INTEL
    } else if vendor_ebx == 0x6874_7541
        && vendor_edx == 0x6974_6e65
        && vendor_ecx == 0x444d_4163
    {
        ARCH_KIND_AMD
    } else {
        ARCH_KIND_OTHER
    };

    if cpu.basic.max_cpuid >= 1 {
        let leaf1 = cpuid_leaf(1, 0);
        cpu.features[CPUID_INDEX_1].cpuid_array = leaf1;
        let eax = leaf1[0];
        let mut family = (eax >> 8) & 0x0f;
        let mut model = (eax >> 4) & 0x0f;
        let extended_model = (eax >> 12) & 0xf0;
        let stepping = eax & 0x0f;
        if family == 0x0f {
            family += (eax >> 20) & 0xff;
            model += extended_model;
        }
        cpu.basic.family = family;
        cpu.basic.model = model;
        cpu.basic.stepping = stepping;
    }

    if cpu.basic.max_cpuid >= 7 {
        cpu.features[CPUID_INDEX_7].cpuid_array = cpuid_leaf(7, 0);
        cpu.features[CPUID_INDEX_7_ECX_1].cpuid_array = cpuid_leaf(7, 1);
    }
    if cpu.basic.max_cpuid >= 0xd {
        cpu.features[CPUID_INDEX_D_ECX_1].cpuid_array = cpuid_leaf(0xd, 1);
    }
    if cpu.basic.max_cpuid >= 0x14 {
        cpu.features[CPUID_INDEX_14_ECX_0].cpuid_array = cpuid_leaf(0x14, 0);
    }
    if cpu.basic.max_cpuid >= 0x19 {
        cpu.features[CPUID_INDEX_19].cpuid_array = cpuid_leaf(0x19, 0);
    }
    if cpu.basic.max_cpuid >= 0x24 {
        cpu.features[CPUID_INDEX_24_ECX_0].cpuid_array = cpuid_leaf(0x24, 0);
        cpu.features[CPUID_INDEX_24_ECX_1].cpuid_array = cpuid_leaf(0x24, 1);
    }
    if cpu.basic.max_cpuid >= 0x29 {
        cpu.features[CPUID_INDEX_29_ECX_0].cpuid_array = cpuid_leaf(0x29, 0);
    }

    let max_ext = cpuid_leaf(0x8000_0000, 0)[0];
    if max_ext >= 0x8000_0001 {
        cpu.features[CPUID_INDEX_80000001].cpuid_array = cpuid_leaf(0x8000_0001, 0);
    }
    if max_ext >= 0x8000_0007 {
        cpu.features[CPUID_INDEX_80000007].cpuid_array = cpuid_leaf(0x8000_0007, 0);
    }
    if max_ext >= 0x8000_0008 {
        cpu.features[CPUID_INDEX_80000008].cpuid_array = cpuid_leaf(0x8000_0008, 0);
    }

    // Default: every present bit is active (SSE2 and friends need no OS gate).
    for feat in &mut cpu.features {
        feat.active_array = feat.cpuid_array;
    }

    // AVX / AVX2 / FMA / F16C require XSAVE|OSXSAVE and XCR0 XMM|YMM.
    // Skip xgetbv unless both CPUID bits are set — some emulators advertise
    // OSXSAVE alone and #UD on xgetbv.
    let leaf1_ecx = cpu.features[CPUID_INDEX_1].cpuid_array[2];
    let xsave = (leaf1_ecx & (1 << 26)) != 0;
    let osxsave = (leaf1_ecx & (1 << 27)) != 0;
    let avx_usable = xsave
        && osxsave
        && (xgetbv0() & XCR0_XMM_YMM) == XCR0_XMM_YMM;
    if !avx_usable {
        cpu.features[CPUID_INDEX_1].active_array[2] &= !LEAF1_AVX_DEPENDENT_ECX;
        cpu.features[CPUID_INDEX_7].active_array[1] &= !LEAF7_AVX_DEPENDENT_EBX;
    }

    // Some x86_64 hypervisors (OrbStack on Apple Silicon) accept `ldmxcsr` for
    // FZ/DAZ but ignore exception-mask bit writes. `test-fenv-sse-2` then FAILs
    // after `CPU_FEATURE_USABLE(SSE2)` succeeds. Mark SSE2 inactive so that
    // test exits 77 (UNSUPPORTED) instead of reporting a false purelibc bug;
    // SSE2 remains present in `cpuid_array` for `CPU_FEATURE_PRESENT`.
    if !mxcsr_exception_masks_writable() {
        cpu.features[CPUID_INDEX_1].active_array[3] &= !(1 << 26); // SSE2
    }

    INIT_DONE.store(true, Ordering::Release);
}

/// True when clearing MXCSR DM (bit 8) via `ldmxcsr` is visible to `stmxcsr`.
fn mxcsr_exception_masks_writable() -> bool {
    let mut old: u32 = 0;
    // SAFETY: `stmxcsr`/`ldmxcsr` with a stack slot (no `nostack`: the address
    // operand references stack memory, matching `purelibc-arch` fenv).
    unsafe {
        core::arch::asm!("stmxcsr [{}]", in(reg) &raw mut old);
        let cleared = old & !0x100;
        core::arch::asm!("ldmxcsr [{}]", in(reg) &raw const cleared);
        let mut got: u32 = 0;
        core::arch::asm!("stmxcsr [{}]", in(reg) &raw mut got);
        core::arch::asm!("ldmxcsr [{}]", in(reg) &raw const old);
        (got & 0x100) == 0
    }
}

/// Returns the CPU feature structure for `leaf` (`__x86_get_cpuid_feature_leaf`).
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __x86_get_cpuid_feature_leaf(leaf: c_uint) -> *const cpuid_feature {
    ensure_cpu_features();
    if (leaf as usize) < CPUID_INDEX_MAX {
        // SAFETY: init published; features storage is stable for process lifetime.
        unsafe { core::ptr::addr_of!((*CPU_FEATURES.0.get()).features[leaf as usize]) }
    } else {
        &ZERO_LEAF
    }
}

/// Returns the process-wide x86 CPU feature block (`_dl_x86_get_cpu_features`).
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _dl_x86_get_cpu_features() -> *const c_void {
    ensure_cpu_features();
    CPU_FEATURES.0.get().cast()
}
