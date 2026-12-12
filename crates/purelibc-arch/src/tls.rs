//! ELF `PT_TLS` template discovery and per-thread static TLS + TCB allocation.
//!
//! Supports both Linux ELF static TLS variants:
//! - `aarch64` (Variant I): 16-byte TCB at `tpidr_el0`, static TLS block above it at
//!   `align_up(16, align) + (p_vaddr & (align - 1))`.
//! - `x86_64` (Variant II): TCB (`X86TcbHead`, containing `%fs:0x28` stack canary) at
//!   `%fs:0`, static TLS block directly below `%fs:0` at
//!   `tp - align_up(memsz + misalign, align) + misalign`.

use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

use pure_syscall::{nr, syscall6};

#[cfg(feature = "crt")]
const AT_NULL: usize = 0;
#[cfg(feature = "crt")]
const AT_PHDR: usize = 3;
#[cfg(feature = "crt")]
const AT_PHENT: usize = 4;
#[cfg(feature = "crt")]
const AT_PHNUM: usize = 5;
#[cfg(feature = "crt")]
const AT_RANDOM: usize = 25;

#[cfg(feature = "crt")]
const PT_TLS: u32 = 7;

const PROT_READ: usize = 0x1;
const PROT_WRITE: usize = 0x2;
const MAP_PRIVATE: usize = 0x02;
const MAP_ANONYMOUS: usize = 0x20;
const PAGE_SIZE: usize = 4096;

#[cfg(all(feature = "crt", target_arch = "x86_64"))]
const ARCH_SET_FS: usize = 0x1002;

#[cfg(feature = "crt")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[cfg(feature = "crt")]
const _: () = {
    assert!(core::mem::size_of::<Elf64Phdr>() == 56);
};

/// Minimal `x86_64` Linux TCB header placed at `%fs:0` so compiler-generated
/// `-fstack-protector*` checks (`mov %fs:0x28, ...`) and TLS Variant II work cleanly.
#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
pub struct X86TcbHead {
    /// Pointer to self (`%fs:0`).
    pub tcb: usize,
    /// Dynamic thread vector pointer (unused in static TLS).
    pub dtv: usize,
    /// Self pointer (`%fs:0x10`).
    pub self_ptr: usize,
    /// Multiple threads flag.
    pub multiple_threads: i32,
    /// GScope flag.
    pub gscope_flag: i32,
    /// Sysinfo pointer.
    pub sysinfo: usize,
    /// Stack protector canary (`%fs:0x28`).
    pub stack_guard: usize,
    /// Pointer guard (`%fs:0x30`).
    pub pointer_guard: usize,
}

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(core::mem::offset_of!(X86TcbHead, stack_guard) == 0x28);
};

/// Result of allocating a thread's TLS + TCB region.
#[derive(Clone, Copy, Debug)]
pub struct ThreadTls {
    /// Thread pointer value passed to `CLONE_SETTLS` / `tpidr_el0` / `ARCH_SET_FS`.
    pub tp: usize,
    /// Base address of the `mmap` allocation to release with `munmap` (null if none).
    pub mmap_base: *mut c_void,
    /// Byte length of `mmap_base`.
    pub mmap_len: usize,
    /// Address of this thread's `.tdata` image start (or `0` if `PT_TLS` is absent).
    pub tls_data: usize,
}

static TLS_IMAGE: AtomicUsize = AtomicUsize::new(0);
static TLS_FILESZ: AtomicUsize = AtomicUsize::new(0);
static TLS_MEMSZ: AtomicUsize = AtomicUsize::new(0);
static TLS_ALIGN: AtomicUsize = AtomicUsize::new(1);
static TLS_MISALIGN: AtomicUsize = AtomicUsize::new(0);
static TLS_MAIN_DATA: AtomicUsize = AtomicUsize::new(0);
static STACK_GUARD: AtomicUsize = AtomicUsize::new(0x0000_0aff_0a0d_5a00);
/// Independent PTR_MANGLE secret (`%fs:0x30` / process-wide for aarch64 asm).
/// Never derived from the stack canary. `no_mangle` so setjmp asm can load it.
#[unsafe(no_mangle)]
static POINTER_GUARD: AtomicUsize = AtomicUsize::new(0);

/// The process `PTR_MANGLE` secret held in [`POINTER_GUARD`] (x86_64 reads
/// the per-thread copy at `%fs:0x30` instead).
#[cfg(target_arch = "aarch64")]
pub(crate) fn pointer_guard() -> usize {
    POINTER_GUARD.load(Ordering::Acquire)
}

/// Process-wide pointer-guard value after [`init_main_tls`] has seeded it.
#[cfg(feature = "crt")]
pub(crate) fn pointer_guard_value() -> usize {
    POINTER_GUARD.load(Ordering::Acquire)
}

#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
static mut FALLBACK_TCB: X86TcbHead = X86TcbHead {
    tcb: 0,
    dtv: 0,
    self_ptr: 0,
    multiple_threads: 0,
    gscope_flag: 0,
    sysinfo: 0,
    stack_guard: 0x0000_0aff_0a0d_5a00,
    pointer_guard: 0,
};

#[inline]
const fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

unsafe fn mmap_anon(len: usize) -> *mut c_void {
    // Honor the same soft `RLIMIT_DATA` / Rosetta budget gates as the libc `mmap`
    // wrapper so TLS allocation cannot bypass OOM probe behavior.
    purelibc_alloc::prepare_anon_mmap_growth();
    if !purelibc_core::mman::anon_mmap_try_reserve(len) {
        return null_mut();
    }
    // SAFETY: anonymous private RW mapping does not reference a file descriptor.
    let raw = unsafe {
        syscall6(
            nr::MMAP,
            0,
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            usize::MAX,
            0,
        )
    };
    if (-4095..0).contains(&raw) {
        purelibc_core::mman::anon_mmap_release(len);
        null_mut()
    } else {
        raw as *mut c_void
    }
}

/// Releases a previously allocated TLS `mmap` region (`munmap(2)`).
///
/// # Safety
///
/// `base` and `len` must match a prior [`ThreadTls`] returned by [`alloc_thread_tls`]
/// whose owning thread has completely exited and will never read TLS again.
pub unsafe fn free_thread_tls(base: *mut c_void, len: usize) {
    if !base.is_null() && len > 0 {
        // SAFETY: caller guarantees `base..base+len` is a dead thread's `mmap` TLS block.
        let raw = unsafe { pure_syscall::syscall2(nr::MUNMAP, base as usize, len) };
        if !(-4095..0).contains(&raw) {
            purelibc_core::mman::anon_mmap_release(len);
        }
    }
}

/// Stores the calling thread's `pthread` control block pointer in the TCB
/// (signal-safe self lookup without taking process locks).
pub fn set_pthread_self(ptr: usize) {
    let tp = current_thread_pointer();
    if tp == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // `X86TcbHead.sysinfo` at offset 0x20 — unused by purelibc otherwise.
        // SAFETY: `tp` points at a live TCB for this thread.
        unsafe {
            core::ptr::write((tp + 0x20) as *mut usize, ptr);
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // Second word of the 16-byte TCB (`tp+8`); first word holds the DTV pointer.
        // SAFETY: `tp` points at a live TCB for this thread.
        unsafe {
            core::ptr::write((tp + 8) as *mut usize, ptr);
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = ptr;
    }
}

/// Reads the TCB-cached `pthread` control block pointer (0 if unset / no TP).
pub fn get_pthread_self() -> usize {
    let tp = current_thread_pointer();
    if tp == 0 {
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `tp` points at a live TCB for this thread.
        unsafe { core::ptr::read((tp + 0x20) as *const usize) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `tp` points at a live TCB for this thread.
        unsafe { core::ptr::read((tp + 8) as *const usize) }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

/// Returns the active stack guard canary recorded during startup.
#[must_use]
pub fn current_stack_guard() -> usize {
    STACK_GUARD.load(Ordering::Acquire)
}

/// Returns `(dlpi_tls_modid, main_tls_data_ptr)` for `dl_iterate_phdr`.
#[must_use]
pub fn main_tls_info() -> (usize, *mut c_void) {
    let memsz = TLS_MEMSZ.load(Ordering::Acquire);
    if memsz == 0 {
        (0, null_mut())
    } else {
        (1, TLS_MAIN_DATA.load(Ordering::Acquire) as *mut c_void)
    }
}

/// Returns this thread's static TLS image base for ELF module id 1, or null if
/// the process has no `PT_TLS` / TP is unset.
///
/// Used by the dynamic loader so `__tls_get_addr` / TLSDESC for the main
/// executable alias the same block as compiler-generated initial-exec accesses.
#[must_use]
pub fn current_static_tls_data() -> *mut u8 {
    let memsz = TLS_MEMSZ.load(Ordering::Acquire);
    if memsz == 0 {
        return null_mut();
    }
    let tp = current_thread_pointer();
    if tp == 0 {
        return null_mut();
    }
    let raw_align = TLS_ALIGN.load(Ordering::Acquire).max(1);
    let misalign = TLS_MISALIGN.load(Ordering::Acquire);
    #[cfg(target_arch = "aarch64")]
    {
        let gap = align_up(16, raw_align) + misalign;
        (tp + gap) as *mut u8
    }
    #[cfg(target_arch = "x86_64")]
    {
        let tls_below_tp = align_up(memsz + misalign, raw_align);
        (tp - tls_below_tp + misalign) as *mut u8
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _ = (tp, raw_align, misalign);
        null_mut()
    }
}

/// Load bias of the main executable recorded by `_start`, or `usize::MAX`
/// when purelibc's startup code did not run.
static MAIN_LOAD_BIAS: AtomicUsize = AtomicUsize::new(usize::MAX);

/// The main executable's load bias (run-time minus link-time address) as
/// computed by purelibc's `_start`; `None` when another C runtime started the
/// process.
#[must_use]
pub fn main_load_bias() -> Option<usize> {
    match MAIN_LOAD_BIAS.load(Ordering::Acquire) {
        usize::MAX => None,
        bias => Some(bias),
    }
}

/// Offset from the thread pointer to the main executable's static TLS block
/// (the value `R_*_TPREL64`/`R_X86_64_TPOFF64` relocations add to a symbol's
/// offset in `PT_TLS`), or `None` when the executable has no `PT_TLS`.
#[must_use]
pub fn main_tls_tp_offset() -> Option<isize> {
    let memsz = TLS_MEMSZ.load(Ordering::Acquire);
    if memsz == 0 {
        return None;
    }
    let raw_align = TLS_ALIGN.load(Ordering::Acquire).max(1);
    let misalign = TLS_MISALIGN.load(Ordering::Acquire);
    #[cfg(target_arch = "aarch64")]
    {
        let _ = memsz;
        isize::try_from(align_up(16, raw_align) + misalign).ok()
    }
    #[cfg(target_arch = "x86_64")]
    {
        let below = isize::try_from(align_up(memsz + misalign, raw_align)).ok()?;
        Some(isize::try_from(misalign).ok()? - below)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _ = (raw_align, misalign);
        None
    }
}

#[inline]
fn current_thread_pointer() -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        let tp: usize;
        // SAFETY: reads `%fs:0` (self pointer) installed for this thread's TCB.
        unsafe {
            core::arch::asm!("mov {}, fs:0", out(reg) tp, options(nostack, preserves_flags));
        }
        tp
    }
    #[cfg(target_arch = "aarch64")]
    {
        let tp: usize;
        // SAFETY: reads `tpidr_el0` installed for this thread's TCB.
        unsafe {
            core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nostack, preserves_flags));
        }
        tp
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

/// Discovers `PT_TLS` from the auxiliary vector, records `stack_guard`, and installs
/// the initial thread's TLS + architecture thread pointer (`tpidr_el0` / `%fs`).
///
/// # Safety
///
/// `auxv` must point to the valid kernel-supplied auxiliary vector during single-threaded
/// process startup before `.init_array` or `main` run.
/// Seeds [`POINTER_GUARD`] from independent entropy (never a transform of the canary).
///
/// # Safety
///
/// `auxv` must be the kernel-supplied auxiliary vector (or null).
#[cfg(feature = "crt")]
unsafe fn seed_pointer_guard(auxv: *const core::ffi::c_ulong, stack_guard: usize) -> usize {
    if !auxv.is_null() {
        for idx in 0..256 {
            // SAFETY: kernel-supplied auxiliary vector terminates with `AT_NULL`.
            let (kind, val) =
                unsafe { (*auxv.add(2 * idx) as usize, *auxv.add(2 * idx + 1) as usize) };
            if kind == AT_NULL {
                break;
            }
            if kind == AT_RANDOM && val != 0 {
                // `AT_RANDOM` is 16 bytes; canary uses the first word, pointer
                // guard uses the second so the two secrets stay independent.
                // SAFETY: kernel guarantees 16 readable random bytes at `AT_RANDOM`.
                let pg = unsafe { *(val as *const usize).add(1) };
                if pg != 0 && pg != stack_guard {
                    return pg;
                }
            }
        }
    }
    for _ in 0..8 {
        let mut buf = 0usize;
        // SAFETY: stack buffer for `getrandom`.
        let n = unsafe {
            pure_syscall::syscall3(
                nr::GETRANDOM,
                (&raw mut buf) as usize,
                core::mem::size_of::<usize>(),
                0,
            )
        };
        if n == core::mem::size_of::<usize>() as isize && buf != 0 && buf != stack_guard {
            return buf;
        }
    }
    // Fail closed: a known pointer guard is worse than aborting at startup.
    let msg = b"*** purelibc: cannot obtain pointer guard entropy ***\n";
    // SAFETY: write diagnostic then terminate.
    unsafe {
        let _ = pure_syscall::syscall3(nr::WRITE, 2, msg.as_ptr() as usize, msg.len());
        loop {
            let _ = pure_syscall::syscall1(nr::EXIT_GROUP, 127);
        }
    }
}

#[cfg(feature = "crt")]
pub(crate) unsafe fn init_main_tls(auxv: *const core::ffi::c_ulong, stack_guard: usize) {
    STACK_GUARD.store(stack_guard, Ordering::Release);
    // SAFETY: `auxv` is the kernel-supplied vector at process startup.
    let pointer_guard = unsafe { seed_pointer_guard(auxv, stack_guard) };
    POINTER_GUARD.store(pointer_guard, Ordering::Release);

    let mut phdr_addr = 0usize;
    let mut phent = 0usize;
    let mut phnum = 0usize;
    if !auxv.is_null() {
        for idx in 0..256 {
            // SAFETY: kernel-supplied auxiliary vector terminates with `AT_NULL`.
            let (kind, val) =
                unsafe { (*auxv.add(2 * idx) as usize, *auxv.add(2 * idx + 1) as usize) };
            if kind == AT_NULL {
                break;
            }
            match kind {
                AT_PHDR => phdr_addr = val,
                AT_PHENT => phent = val,
                AT_PHNUM => phnum = val,
                _ => {}
            }
        }
    }

    if phdr_addr != 0 && phnum != 0 && phent == core::mem::size_of::<Elf64Phdr>() {
        let phdrs = phdr_addr as *const Elf64Phdr;
        // SAFETY: `auxv` is the kernel-supplied vector at process startup.
        let load_bias = unsafe { crate::selfreloc::load_bias(auxv) };
        MAIN_LOAD_BIAS.store(load_bias, Ordering::Release);
        for i in 0..phnum {
            // SAFETY: `phdrs` holds `phnum` readable entries mapped by the kernel.
            let ph = unsafe { *phdrs.add(i) };
            if ph.p_type == PT_TLS && ph.p_memsz > 0 {
                let raw_align = (ph.p_align as usize).max(1);
                let align = if raw_align.is_power_of_two() {
                    raw_align
                } else {
                    raw_align.next_power_of_two()
                };
                let vaddr = ph.p_vaddr as usize;
                let image = load_bias.wrapping_add(vaddr);
                TLS_IMAGE.store(image, Ordering::Release);
                TLS_FILESZ.store(ph.p_filesz as usize, Ordering::Release);
                TLS_MEMSZ.store(ph.p_memsz as usize, Ordering::Release);
                TLS_ALIGN.store(align, Ordering::Release);
                TLS_MISALIGN.store(vaddr & (align - 1), Ordering::Release);
                break;
            }
        }
    }

    let Some(tls) = alloc_thread_tls_inner(stack_guard, true) else {
        return;
    };
    TLS_MAIN_DATA.store(tls.tls_data, Ordering::Release);

    #[cfg(target_arch = "x86_64")]
    if tls.tp != 0 {
        // SAFETY: `tls.tp` points to an initialized `X86TcbHead` installed for main thread.
        unsafe {
            let _ = pure_syscall::syscall2(nr::ARCH_PRCTL, ARCH_SET_FS, tls.tp);
        }
    }

    #[cfg(target_arch = "aarch64")]
    if tls.tp != 0 {
        // SAFETY: `tls.tp` points to an initialized Variant I TCB + TLS block.
        unsafe {
            core::arch::asm!(
                "msr tpidr_el0, {tp}",
                tp = in(reg) tls.tp,
                options(nostack, preserves_flags),
            );
        }
    }
}

/// Allocates and initializes a TLS + TCB block for a newly created thread.
///
/// Returns `None` if anonymous `mmap` fails.
#[must_use]
pub fn alloc_thread_tls(stack_guard: usize) -> Option<ThreadTls> {
    alloc_thread_tls_inner(stack_guard, false)
}

fn alloc_thread_tls_inner(stack_guard: usize, is_main: bool) -> Option<ThreadTls> {
    let image = TLS_IMAGE.load(Ordering::Acquire);
    let filesz = TLS_FILESZ.load(Ordering::Acquire);
    let memsz = TLS_MEMSZ.load(Ordering::Acquire);
    let raw_align = TLS_ALIGN.load(Ordering::Acquire).max(1);
    let misalign = TLS_MISALIGN.load(Ordering::Acquire);

    #[cfg(target_arch = "aarch64")]
    {
        let _ = (stack_guard, is_main);
        // Always allocate a TCB so `tpidr_el0` is non-null and dynamic TLS (DTV at
        // `*tp`) works even when the main executable has no `PT_TLS`.
        let alloc_align = raw_align.max(16);
        let gap = align_up(16, raw_align) + misalign;
        let needed = gap + memsz;
        let extra = if alloc_align > PAGE_SIZE {
            alloc_align
        } else {
            0
        };
        let mmap_len = align_up(needed.max(16) + extra, PAGE_SIZE);
        // SAFETY: anonymous private mapping request.
        let mmap_base = unsafe { mmap_anon(mmap_len) };
        if mmap_base.is_null() {
            return None;
        }
        let tp = align_up(mmap_base as usize, alloc_align);
        let tls_data = if memsz > 0 { tp + gap } else { 0 };
        if memsz > 0 && filesz > 0 && image != 0 {
            // SAFETY: `image..image+filesz` is the ELF `.tdata` template; `tls_data..tls_data+filesz`
            // lies within `mmap_base..mmap_base+mmap_len`.
            unsafe {
                core::ptr::copy_nonoverlapping(image as *const u8, tls_data as *mut u8, filesz);
            }
        }
        Some(ThreadTls {
            tp,
            mmap_base,
            mmap_len,
            tls_data,
        })
    }

    #[cfg(target_arch = "x86_64")]
    {
        if memsz == 0 && is_main {
            let tcb_ptr = (&raw mut FALLBACK_TCB) as usize;
            // SAFETY: called once during single-threaded startup when no `PT_TLS` exists.
            unsafe {
                FALLBACK_TCB.tcb = tcb_ptr;
                FALLBACK_TCB.self_ptr = tcb_ptr;
                FALLBACK_TCB.stack_guard = stack_guard;
                FALLBACK_TCB.pointer_guard = POINTER_GUARD.load(Ordering::Acquire);
            }
            return Some(ThreadTls {
                tp: tcb_ptr,
                mmap_base: null_mut(),
                mmap_len: 0,
                tls_data: 0,
            });
        }

        let alloc_align = raw_align.max(16);
        let tcb_size = core::mem::size_of::<X86TcbHead>();
        let tls_below_tp = if memsz > 0 {
            align_up(memsz + misalign, raw_align)
        } else {
            0
        };
        let prefix = align_up(tls_below_tp, alloc_align);
        let extra = if alloc_align > PAGE_SIZE {
            alloc_align
        } else {
            0
        };
        let mmap_len = align_up(prefix + tcb_size + extra, PAGE_SIZE);
        // SAFETY: anonymous private mapping request.
        let mmap_base = unsafe { mmap_anon(mmap_len) };
        if mmap_base.is_null() {
            return None;
        }
        let base_aligned = align_up(mmap_base as usize, alloc_align);
        let tp = base_aligned + prefix;
        let tls_data = if memsz > 0 {
            tp - tls_below_tp + misalign
        } else {
            0
        };
        if memsz > 0 && filesz > 0 && image != 0 {
            // SAFETY: `image..image+filesz` is the ELF `.tdata` template and `tls_data..tls_data+filesz`
            // lies inside `[mmap_base .. mmap_base + mmap_len]`.
            unsafe {
                core::ptr::copy_nonoverlapping(image as *const u8, tls_data as *mut u8, filesz);
            }
        }
        // SAFETY: `tp` is 16-byte aligned within the newly mapped zeroed region.
        unsafe {
            let head = &mut *(tp as *mut X86TcbHead);
            head.tcb = tp;
            head.dtv = 0;
            head.self_ptr = tp;
            head.multiple_threads = if is_main { 0 } else { 1 };
            head.gscope_flag = 0;
            head.sysinfo = 0;
            head.stack_guard = stack_guard;
            head.pointer_guard = POINTER_GUARD.load(Ordering::Acquire);
        }
        Some(ThreadTls {
            tp,
            mmap_base,
            mmap_len,
            tls_data,
        })
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _ = (
            image,
            filesz,
            memsz,
            raw_align,
            misalign,
            stack_guard,
            is_main,
        );
        Some(ThreadTls {
            tp: 0,
            mmap_base: null_mut(),
            mmap_len: 0,
            tls_data: 0,
        })
    }
}
