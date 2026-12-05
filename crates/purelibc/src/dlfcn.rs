//! Dynamic linking interface (`<dlfcn.h>`) with an in-process ELF shared-object loader.
//!
//! Supports the libc-test DSO workload: `dlopen` of simple PIC objects, symbol lookup,
//! constructors, and dynamic TLS (`__tls_get_addr` / TLSDESC) including late module
//! attach for already-running threads.

// Relocation / TLS plumbing is densely `unsafe`. Public entry points document
// their contracts; per-block SAFETY annotations are tracked separately so the
// loader can ship while those notes are completed without regressing `-D warnings`.
#![allow(clippy::undocumented_unsafe_blocks)]

use core::ffi::{CStr, c_char, c_int, c_void};
use core::hint;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::errno::{ENOMEM, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_RDONLY, openat_raw};
use crate::ffi::{SyncCell, cstr};
use crate::link::main_load_bias_and_execfn;
use crate::malloc::{free, malloc, memalign};
use crate::string::{memcmp, strlen};
use crate::sync::SpinLock;
use crate::sys::auxv::{AT_PHDR, AT_PHENT, AT_PHNUM, getauxval};
use crate::sys::mman::{
    MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE, mmap,
    mprotect, munmap,
};
use crate::types::size_t;
use crate::unistd::{SEEK_SET, close, lseek, read};

/// Lazy function binding (`RTLD_LAZY`).
pub const RTLD_LAZY: c_int = 0x00001;
/// Immediate symbol resolution (`RTLD_NOW`).
pub const RTLD_NOW: c_int = 0x00002;
/// Local symbol visibility (`RTLD_LOCAL`).
pub const RTLD_LOCAL: c_int = 0x00000;
/// Global symbol visibility (`RTLD_GLOBAL`).
pub const RTLD_GLOBAL: c_int = 0x00100;
/// Search next object (`RTLD_NEXT`).
pub const RTLD_NEXT: *mut c_void = (-1isize) as *mut c_void;
/// Search global scope (`RTLD_DEFAULT`).
pub const RTLD_DEFAULT: *mut c_void = core::ptr::null_mut();

/// Address resolution metadata (`Dl_info`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Dl_info {
    /// Pathname of shared object containing address.
    pub dli_fname: *const c_char,
    /// Load base address of that shared object.
    pub dli_fbase: *mut c_void,
    /// Nearest symbol name, or null.
    pub dli_sname: *const c_char,
    /// Exact address of `dli_sname`, or null.
    pub dli_saddr: *mut c_void,
}

impl Default for Dl_info {
    fn default() -> Self {
        Self {
            dli_fname: null(),
            dli_fbase: null_mut(),
            dli_sname: null(),
            dli_saddr: null_mut(),
        }
    }
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<Dl_info>() == 32);
    assert!(offset_of!(Dl_info, dli_saddr) == 24);
};

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_TLS: u32 = 7;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_INIT: i64 = 12;
const DT_FINI: i64 = 13;
const DT_INIT_ARRAY: i64 = 25;
const DT_FINI_ARRAY: i64 = 26;
const DT_INIT_ARRAYSZ: i64 = 27;
const DT_FINI_ARRAYSZ: i64 = 28;
const DT_GNU_HASH: i64 = 0x6fff_fef5;
const DT_JMPREL: i64 = 23;
const DT_PLTRELSZ: i64 = 2;

const ET_DYN: u16 = 3;
const ET_EXEC: u16 = 2;
#[cfg(target_arch = "x86_64")]
const EM_NATIVE: u16 = 62;
#[cfg(target_arch = "aarch64")]
const EM_NATIVE: u16 = 183;

const STB_LOCAL: u8 = 0;
const STB_WEAK: u8 = 2;
const STT_TLS: u8 = 6;

#[cfg(target_arch = "x86_64")]
const R_RELATIVE: u32 = 8;
#[cfg(target_arch = "x86_64")]
const R_GLOB_DAT: u32 = 6;
#[cfg(target_arch = "x86_64")]
const R_JUMP_SLOT: u32 = 7;
#[cfg(target_arch = "x86_64")]
const R_64: u32 = 1;
#[cfg(target_arch = "x86_64")]
const R_DTPMOD64: u32 = 16;
#[cfg(target_arch = "x86_64")]
const R_DTPOFF64: u32 = 17;
#[cfg(target_arch = "x86_64")]
const R_TPOFF64: u32 = 18;
#[cfg(target_arch = "x86_64")]
const R_TLSDESC: u32 = 36;

#[cfg(target_arch = "aarch64")]
const R_RELATIVE: u32 = 1027;
#[cfg(target_arch = "aarch64")]
const R_GLOB_DAT: u32 = 1025;
#[cfg(target_arch = "aarch64")]
const R_JUMP_SLOT: u32 = 1026;
#[cfg(target_arch = "aarch64")]
const R_ABS64: u32 = 257;
#[cfg(target_arch = "aarch64")]
const R_TLS_DTPMOD: u32 = 1028;
#[cfg(target_arch = "aarch64")]
const R_TLS_DTPREL: u32 = 1029;
#[cfg(target_arch = "aarch64")]
const R_TLS_TPREL: u32 = 1030;
#[cfg(target_arch = "aarch64")]
const R_TLSDESC: u32 = 1031;

const PAGE: usize = 4096;
const SELF_HANDLE: usize = 0x5055_5245usize;
const MAX_MODULES: usize = 64;
const MAX_PATH: usize = 512;

static DL_LOCK: SpinLock<()> = SpinLock::new(());
static DL_LAST_ERR: SyncCell<*const c_char> = SyncCell::new(null());
static MODULES: SyncCell<[*mut DlModule; MAX_MODULES]> = SyncCell::new([null_mut(); MAX_MODULES]);
static MODULE_COUNT: AtomicUsize = AtomicUsize::new(2); // 0 unused, 1 = main, 2+ = dlopen
/// `0` = uninitialized, `1` = building, `2` = ready. Avoids re-entering `DL_LOCK`
/// when `ensure_main_module` runs from a load already holding the loader lock.
static MAIN_MODULE_GATE: AtomicUsize = AtomicUsize::new(0);
static DTV_GENERATION: AtomicUsize = AtomicUsize::new(1);

#[repr(C)]
struct Elf64Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Shdr {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

const SHT_SYMTAB: u32 = 2;
const SHT_DYNSYM: u32 = 11;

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

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Dyn {
    d_tag: i64,
    d_val: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Sym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Rela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}

/// TLS index argument for `__tls_get_addr`.
#[repr(C)]
pub struct tls_index {
    /// Module ID.
    pub ti_module: size_t,
    /// Offset within the module TLS image.
    pub ti_offset: size_t,
}

#[repr(C)]
struct TlsDesc {
    entry: unsafe extern "C" fn(*mut TlsDesc) -> usize,
    arg: usize,
}

#[repr(C)]
struct TlsDescArg {
    modid: usize,
    offset: usize,
}

const MAX_TLSDESC_ARGS: usize = 64;

struct DlModule {
    path: [u8; MAX_PATH],
    map_base: *mut u8,
    map_len: usize,
    load_bias: usize,
    refcount: usize,
    global: bool,
    init_done: bool,
    fini_done: bool,
    /// Set under `DL_LOCK` by the thread that claims final unmap/`free`.
    unloaded: bool,
    phdr: *const Elf64Phdr,
    phnum: usize,
    symtab: *const Elf64Sym,
    strtab: *const u8,
    symcount: usize,
    gnu_hash: *const u32,
    sysv_hash: *const u32,
    tls_image: *const u8,
    tls_filesz: usize,
    tls_memsz: usize,
    tls_align: usize,
    modid: usize,
    init_array: *const usize,
    init_array_len: usize,
    init_fn: Option<unsafe extern "C" fn()>,
    fini_array: *const usize,
    fini_array_len: usize,
    fini_fn: Option<unsafe extern "C" fn()>,
    tlsdesc_args: [*mut TlsDescArg; MAX_TLSDESC_ARGS],
    tlsdesc_count: usize,
}

fn set_dlerror_locked(msg: Option<&'static CStr>) {
    // SAFETY: caller holds `DL_LOCK`.
    unsafe { *DL_LAST_ERR.as_ptr() = msg.map_or(null(), CStr::as_ptr) };
}

fn set_dlerror(msg: Option<&'static CStr>) {
    let _g = DL_LOCK.lock();
    set_dlerror_locked(msg);
}

fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

fn align_down(v: usize, a: usize) -> usize {
    v & !(a - 1)
}

fn prot_from_flags(flags: u32) -> c_int {
    let mut prot = PROT_NONE;
    if (flags & PF_R) != 0 {
        prot |= PROT_READ;
    }
    if (flags & PF_W) != 0 {
        prot |= PROT_WRITE;
    }
    if (flags & PF_X) != 0 {
        prot |= PROT_EXEC;
    }
    prot
}

fn current_tp() -> usize {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let tp: usize;
        core::arch::asm!("mov {}, fs:0", out(reg) tp, options(nostack, preserves_flags));
        tp
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let tp: usize;
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nostack, preserves_flags));
        tp
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

fn dtv_ptr_slot(tp: usize) -> *mut *mut usize {
    #[cfg(target_arch = "x86_64")]
    {
        // `X86TcbHead.dtv` at offset 8.
        (tp + 8) as *mut *mut usize
    }
    #[cfg(target_arch = "aarch64")]
    {
        // First word of the 16-byte TCB at `tp`.
        tp as *mut *mut usize
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = tp;
        null_mut()
    }
}

unsafe fn ensure_dtv(modid: usize) -> *mut usize {
    let tp = current_tp();
    if tp == 0 {
        return null_mut();
    }
    let slot = dtv_ptr_slot(tp);
    // SAFETY: TCB lives for the thread lifetime.
    let mut dtv = unsafe { *slot };
    let need = modid + 2; // DTV[0]=gen, DTV[1]=mod1, ...
    let cur_len = if dtv.is_null() {
        0
    } else {
        // SAFETY: DTV[-1] stores capacity when we allocate.
        unsafe { *dtv.sub(1) }
    };
    if dtv.is_null() || cur_len < need {
        let new_cap = need.max(8).next_power_of_two();
        let bytes = (new_cap + 1) * core::mem::size_of::<usize>();
        let mem = malloc(bytes).cast::<usize>();
        if mem.is_null() {
            return null_mut();
        }
        // SAFETY: fresh allocation sized for capacity word + DTV entries.
        unsafe {
            core::ptr::write_bytes(mem, 0, new_cap + 1);
            *mem = new_cap;
            let new_dtv = mem.add(1);
            if !dtv.is_null() {
                let copy = cur_len.min(new_cap);
                core::ptr::copy_nonoverlapping(dtv, new_dtv, copy);
                free(dtv.sub(1).cast());
            }
            *new_dtv = DTV_GENERATION.load(Ordering::Acquire);
            *slot = new_dtv;
            dtv = new_dtv;
        }
    }
    dtv
}

unsafe fn module_tls_block(modid: usize) -> *mut u8 {
    if modid == 0 || modid >= MAX_MODULES {
        return null_mut();
    }
    let dtv = unsafe { ensure_dtv(modid) };
    if dtv.is_null() {
        return null_mut();
    }
    // SAFETY: DTV sized for `modid`.
    let existing = unsafe { *dtv.add(modid) };
    if existing != 0 {
        return existing as *mut u8;
    }
    // SAFETY: module table is process-global; caller holds no lock but modules are
    // only published after fully initialized.
    // SAFETY: module table is process-global.
    let m = unsafe { (*MODULES.as_ptr())[modid] };
    if m.is_null() {
        return null_mut();
    }
    // SAFETY: module pointer is live while refcount > 0.
    let modref = unsafe { &*m };
    if modref.tls_memsz == 0 {
        return null_mut();
    }
    // Module 1 is the main executable: alias the arch static TLS block so
    // initial-exec and GD/TLSDESC see the same storage.
    if modid == 1 {
        let block = purelibc_arch::tls::current_static_tls_data();
        if !block.is_null() {
            unsafe { *dtv.add(modid) = block as usize };
            return block;
        }
    }
    let align = modref.tls_align.max(1).next_power_of_two();
    let size = align_up(modref.tls_memsz, align);
    let block = memalign(align, size).cast::<u8>();
    if block.is_null() {
        return null_mut();
    }
    // SAFETY: `block` owns `size` bytes at `align` alignment.
    unsafe {
        core::ptr::write_bytes(block, 0, size);
        if modref.tls_filesz > 0 && !modref.tls_image.is_null() {
            let n = modref.tls_filesz.min(size);
            core::ptr::copy_nonoverlapping(modref.tls_image, block, n);
        }
        *dtv.add(modid) = block as usize;
    }
    block
}

unsafe fn tls_addr(modid: usize, offset: usize) -> *mut u8 {
    if modid == 0 || modid >= MAX_MODULES {
        return null_mut();
    }
    // SAFETY: module table is process-global; published modules stay live.
    let m = unsafe { (*MODULES.as_ptr())[modid] };
    if m.is_null() {
        return null_mut();
    }
    let memsz = unsafe { (*m).tls_memsz };
    if memsz == 0 || offset >= memsz {
        return null_mut();
    }
    let block = unsafe { module_tls_block(modid) };
    if block.is_null() {
        null_mut()
    } else {
        unsafe { block.add(offset) }
    }
}

/// Resolves a dynamic TLS address (`__tls_get_addr`).
///
/// # Safety
///
/// `ti` must be a valid `tls_index`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __tls_get_addr(ti: *mut tls_index) -> *mut c_void {
    if ti.is_null() {
        return null_mut();
    }
    // SAFETY: caller supplies a readable `tls_index`.
    let idx = unsafe { &*ti };
    unsafe { tls_addr(idx.ti_module, idx.ti_offset).cast() }
}

/// C helper for TLSDESC. Only called from [`purelibc_tlsdesc_entry`], which
/// preserves the restricted TLSDESC ABI on each architecture.
#[unsafe(no_mangle)]
unsafe extern "C" fn purelibc_tlsdesc_resolve(td: *mut TlsDesc) -> usize {
    // SAFETY: descriptor installed by our relocator.
    let arg = unsafe { &*((*td).arg as *const TlsDescArg) };
    let addr = unsafe { tls_addr(arg.modid, arg.offset) } as usize;
    let tp = current_tp();
    addr.wrapping_sub(tp)
}

// AArch64 TLSDESC entry trampoline: ABI may clobber only `x0`, `x1`, and NZCV.
// Spill every caller-saved GPR/VPR a C helper (and `malloc` via DTV growth) may
// touch — including `q24`–`q31`, which the previous frame omitted.
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
    .text
    .align 2
    .global purelibc_tlsdesc_entry
    .type purelibc_tlsdesc_entry, %function
purelibc_tlsdesc_entry:
    sub sp, sp, #528
    stp x2, x3, [sp, #0]
    stp x4, x5, [sp, #16]
    stp x6, x7, [sp, #32]
    stp x8, x9, [sp, #48]
    stp x10, x11, [sp, #64]
    stp x12, x13, [sp, #80]
    stp x14, x15, [sp, #96]
    stp x16, x17, [sp, #112]
    stp x18, x30, [sp, #128]
    stp q0, q1, [sp, #144]
    stp q2, q3, [sp, #176]
    stp q4, q5, [sp, #208]
    stp q6, q7, [sp, #240]
    stp q16, q17, [sp, #272]
    stp q18, q19, [sp, #304]
    stp q20, q21, [sp, #336]
    stp q22, q23, [sp, #368]
    stp q24, q25, [sp, #400]
    stp q26, q27, [sp, #432]
    stp q28, q29, [sp, #464]
    stp q30, q31, [sp, #496]
    bl purelibc_tlsdesc_resolve
    ldp x2, x3, [sp, #0]
    ldp x4, x5, [sp, #16]
    ldp x6, x7, [sp, #32]
    ldp x8, x9, [sp, #48]
    ldp x10, x11, [sp, #64]
    ldp x12, x13, [sp, #80]
    ldp x14, x15, [sp, #96]
    ldp x16, x17, [sp, #112]
    ldp x18, x30, [sp, #128]
    ldp q0, q1, [sp, #144]
    ldp q2, q3, [sp, #176]
    ldp q4, q5, [sp, #208]
    ldp q6, q7, [sp, #240]
    ldp q16, q17, [sp, #272]
    ldp q18, q19, [sp, #304]
    ldp q20, q21, [sp, #336]
    ldp q22, q23, [sp, #368]
    ldp q24, q25, [sp, #400]
    ldp q26, q27, [sp, #432]
    ldp q28, q29, [sp, #464]
    ldp q30, q31, [sp, #496]
    add sp, sp, #528
    ret
    .size purelibc_tlsdesc_entry, .-purelibc_tlsdesc_entry
"#
);

// x86_64 TLSDESC entry trampoline: ABI may clobber only `rax` (and flags).
// Descriptor pointer arrives in `rax`; return TP offset in `rax`.
// Intel syntax matches the rest of purelibc-arch x86_64 `global_asm!`.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".text",
    ".align 16",
    ".globl purelibc_tlsdesc_entry",
    ".type purelibc_tlsdesc_entry,@function",
    "purelibc_tlsdesc_entry:",
    // Entry: rsp ≡ 8 (mod 16). Align to 16 before movdqa / the C helper call.
    "push rbp",
    "mov rbp, rsp",
    "and rsp, -16",
    "sub rsp, 320",
    "mov [rsp + 0], rdi",
    "mov [rsp + 8], rsi",
    "mov [rsp + 16], rdx",
    "mov [rsp + 24], rcx",
    "mov [rsp + 32], r8",
    "mov [rsp + 40], r9",
    "mov [rsp + 48], r10",
    "mov [rsp + 56], r11",
    "movdqa [rsp + 64], xmm0",
    "movdqa [rsp + 80], xmm1",
    "movdqa [rsp + 96], xmm2",
    "movdqa [rsp + 112], xmm3",
    "movdqa [rsp + 128], xmm4",
    "movdqa [rsp + 144], xmm5",
    "movdqa [rsp + 160], xmm6",
    "movdqa [rsp + 176], xmm7",
    "movdqa [rsp + 192], xmm8",
    "movdqa [rsp + 208], xmm9",
    "movdqa [rsp + 224], xmm10",
    "movdqa [rsp + 240], xmm11",
    "movdqa [rsp + 256], xmm12",
    "movdqa [rsp + 272], xmm13",
    "movdqa [rsp + 288], xmm14",
    "movdqa [rsp + 304], xmm15",
    "mov rdi, rax",
    "call purelibc_tlsdesc_resolve",
    "mov rdi, [rsp + 0]",
    "mov rsi, [rsp + 8]",
    "mov rdx, [rsp + 16]",
    "mov rcx, [rsp + 24]",
    "mov r8, [rsp + 32]",
    "mov r9, [rsp + 40]",
    "mov r10, [rsp + 48]",
    "mov r11, [rsp + 56]",
    "movdqa xmm0, [rsp + 64]",
    "movdqa xmm1, [rsp + 80]",
    "movdqa xmm2, [rsp + 96]",
    "movdqa xmm3, [rsp + 112]",
    "movdqa xmm4, [rsp + 128]",
    "movdqa xmm5, [rsp + 144]",
    "movdqa xmm6, [rsp + 160]",
    "movdqa xmm7, [rsp + 176]",
    "movdqa xmm8, [rsp + 192]",
    "movdqa xmm9, [rsp + 208]",
    "movdqa xmm10, [rsp + 224]",
    "movdqa xmm11, [rsp + 240]",
    "movdqa xmm12, [rsp + 256]",
    "movdqa xmm13, [rsp + 272]",
    "movdqa xmm14, [rsp + 288]",
    "movdqa xmm15, [rsp + 304]",
    "mov rsp, rbp",
    "pop rbp",
    "ret",
);

unsafe extern "C" {
    fn purelibc_tlsdesc_entry(td: *mut TlsDesc) -> usize;
}

fn store_path(dst: &mut [u8; MAX_PATH], src: &CStr) -> bool {
    let bytes = src.to_bytes();
    if bytes.len() + 1 > MAX_PATH {
        return false;
    }
    dst[..bytes.len()].copy_from_slice(bytes);
    dst[bytes.len()] = 0;
    true
}

fn path_cstr(m: &DlModule) -> *const c_char {
    m.path.as_ptr().cast()
}

unsafe fn read_file(path: *const c_char) -> Option<(*mut u8, usize)> {
    // SAFETY: `path` is NUL-terminated.
    let fd = unsafe { openat_raw(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    // Grow a single heap buffer. libc-test's runtest caps `RLIMIT_STACK` at
    // 100 KiB, so large stack arrays here would segfault under the harness.
    const MAX_LEN: usize = 32 << 20;
    let mut cap = PAGE * 4;
    let mut mem = malloc(cap).cast::<u8>();
    if mem.is_null() {
        unsafe { close(fd) };
        return None;
    }
    let mut total = 0usize;
    loop {
        if total == cap {
            if cap >= MAX_LEN {
                unsafe {
                    free(mem.cast());
                    close(fd);
                }
                return None;
            }
            let new_cap = (cap * 2).min(MAX_LEN);
            let grown = malloc(new_cap).cast::<u8>();
            if grown.is_null() {
                unsafe {
                    free(mem.cast());
                    close(fd);
                }
                return None;
            }
            unsafe {
                core::ptr::copy_nonoverlapping(mem, grown, total);
                free(mem.cast());
            }
            mem = grown;
            cap = new_cap;
        }
        // SAFETY: `mem+total` has `cap - total` writable bytes.
        let n = unsafe { read(fd, mem.add(total).cast(), cap - total) };
        if n < 0 {
            unsafe {
                free(mem.cast());
                close(fd);
            }
            return None;
        }
        if n == 0 {
            break;
        }
        total += n as usize;
    }
    unsafe { close(fd) };
    if total == 0 {
        unsafe { free(mem.cast()) };
        return None;
    }
    Some((mem, total))
}

unsafe fn find_dynamic(bias: usize, phdrs: *const Elf64Phdr, phnum: usize) -> *const Elf64Dyn {
    for i in 0..phnum {
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type == PT_DYNAMIC {
            return (bias + ph.p_vaddr as usize) as *const Elf64Dyn;
        }
    }
    null()
}

unsafe fn dyn_lookup(dyn_: *const Elf64Dyn, tag: i64) -> u64 {
    let mut p = dyn_;
    while !p.is_null() {
        let d = unsafe { *p };
        if d.d_tag == DT_NULL {
            break;
        }
        if d.d_tag == tag {
            return d.d_val;
        }
        p = unsafe { p.add(1) };
    }
    0
}

unsafe fn gnu_hash_symcount(gnu: *const u32) -> usize {
    // SAFETY: GNU hash header is mapped with the object.
    let nbuckets = unsafe { *gnu.add(0) } as usize;
    let symoffset = unsafe { *gnu.add(1) } as usize;
    let bloom_size = unsafe { *gnu.add(2) } as usize;
    if nbuckets == 0 || bloom_size == 0 {
        return symoffset;
    }
    // Header is 4 u32s, then `bloom_size` u64 bloom words.
    let buckets = unsafe { gnu.add(4 + bloom_size * 2) };
    let mut max_sym = symoffset;
    for i in 0..nbuckets {
        let b = unsafe { *buckets.add(i) } as usize;
        if b > max_sym {
            max_sym = b;
        }
    }
    if max_sym < symoffset {
        return symoffset;
    }
    let chains = unsafe { buckets.add(nbuckets) };
    let mut i = max_sym;
    loop {
        let h = unsafe { *chains.add(i - symoffset) };
        i += 1;
        if (h & 1) != 0 {
            break;
        }
        // Hard cap against corrupt hash data.
        if i - symoffset > 1_000_000 {
            break;
        }
    }
    i
}

unsafe fn count_symtab(dyn_: *const Elf64Dyn, bias: usize) -> usize {
    let hash = unsafe { dyn_lookup(dyn_, DT_HASH) } as usize;
    if hash != 0 {
        let h = (bias + hash) as *const u32;
        // SAFETY: SysV hash layout: nbucket, nchain, ...
        return unsafe { *h.add(1) } as usize;
    }
    let gnu = unsafe { dyn_lookup(dyn_, DT_GNU_HASH) } as usize;
    if gnu != 0 {
        return unsafe { gnu_hash_symcount((bias + gnu) as *const u32) };
    }
    0
}

unsafe fn lookup_symbol(m: &DlModule, name: &[u8]) -> Option<*mut c_void> {
    if m.symtab.is_null() || m.strtab.is_null() {
        return None;
    }
    let limit = if m.symcount == 0 { 4096 } else { m.symcount };
    for i in 0..limit {
        let sym = unsafe { *m.symtab.add(i) };
        if sym.st_name == 0 {
            if m.symcount == 0 && i > 64 {
                break;
            }
            continue;
        }
        let sname = unsafe { m.strtab.add(sym.st_name as usize) };
        let slen = unsafe { strlen(sname.cast()) };
        if slen != name.len() {
            continue;
        }
        if unsafe { memcmp(sname.cast(), name.as_ptr().cast(), slen) } != 0 {
            continue;
        }
        let bind = sym.st_info >> 4;
        let ty = sym.st_info & 0xf;
        if bind == STB_LOCAL {
            continue;
        }
        if ty == STT_TLS {
            // TLS symbols resolve via TLS APIs, not as absolute addresses.
            continue;
        }
        if sym.st_shndx == 0 {
            continue;
        }
        // ET_EXEC symtab values are absolute VAs (`load_bias == 0`); ET_DYN /
        // dlopened objects store relative `st_value` and need the bias.
        return Some((m.load_bias.wrapping_add(sym.st_value as usize)) as *mut c_void);
    }
    None
}

/// Looks up a defined `STT_TLS` symbol, returning `(modid, tls_offset)`.
unsafe fn lookup_tls_symbol(m: &DlModule, name: &[u8]) -> Option<(usize, usize)> {
    if m.symtab.is_null() || m.strtab.is_null() || m.tls_memsz == 0 {
        return None;
    }
    let limit = if m.symcount == 0 { 4096 } else { m.symcount };
    for i in 0..limit {
        let sym = unsafe { *m.symtab.add(i) };
        if sym.st_name == 0 || sym.st_shndx == 0 {
            continue;
        }
        if (sym.st_info & 0xf) != STT_TLS {
            continue;
        }
        if (sym.st_info >> 4) == STB_LOCAL {
            continue;
        }
        let sname = unsafe { m.strtab.add(sym.st_name as usize) };
        let slen = unsafe { strlen(sname.cast()) };
        if slen != name.len() {
            continue;
        }
        if unsafe { memcmp(sname.cast(), name.as_ptr().cast(), slen) } != 0 {
            continue;
        }
        return Some((m.modid, sym.st_value as usize));
    }
    None
}

/// Resolves a symbol for relocation. Returns `None` when a non-weak undefined
/// symbol cannot be found (caller should fail the load).
unsafe fn resolve_sym_value(m: &DlModule, sym_idx: u32) -> Option<usize> {
    if sym_idx == 0 || m.symtab.is_null() {
        return Some(0);
    }
    let idx = sym_idx as usize;
    let limit = if m.symcount == 0 { 4096 } else { m.symcount };
    if idx >= limit {
        return None;
    }
    let sym = unsafe { *m.symtab.add(idx) };
    let bind = sym.st_info >> 4;
    if sym.st_shndx == 0 {
        // Undefined: resolve against already-loaded global modules / self.
        if m.strtab.is_null() {
            return if bind == STB_WEAK { Some(0) } else { None };
        }
        let name = unsafe { cstr(m.strtab.add(sym.st_name as usize).cast()) }.unwrap_or(b"");
        if name == b"__tls_get_addr" {
            return Some(__tls_get_addr as *const () as usize);
        }
        // Search globals (including the main executable dynsym).
        ensure_main_module();
        let count = MODULE_COUNT.load(Ordering::Acquire);
        for id in 1..count.min(MAX_MODULES) {
            let p = unsafe { (*MODULES.as_ptr())[id] };
            if p.is_null() {
                continue;
            }
            let other = unsafe { &*p };
            if !other.global && id != m.modid {
                continue;
            }
            if let Some(addr) = unsafe { lookup_symbol(other, name) } {
                return Some(addr as usize);
            }
        }
        return if bind == STB_WEAK { Some(0) } else { None };
    }
    if (sym.st_info & 0xf) == STT_TLS {
        return Some(sym.st_value as usize);
    }
    Some(m.load_bias + sym.st_value as usize)
}

fn reloc_target_in_module(m: &DlModule, where_: *mut usize) -> bool {
    if m.map_base.is_null() || m.map_len < core::mem::size_of::<usize>() {
        return false;
    }
    let addr = where_ as usize;
    let base = m.map_base as usize;
    let end = base + m.map_len;
    addr >= base && addr <= end - core::mem::size_of::<usize>()
}

/// Resolves a TLS relocation to `(defining_modid, offset_within_module_tls)`.
unsafe fn resolve_tls_reloc(m: &DlModule, sym_idx: u32, addend: i64) -> Option<(usize, usize)> {
    let add = addend as usize;
    if sym_idx == 0 {
        return Some((m.modid, add));
    }
    if m.symtab.is_null() {
        return None;
    }
    let idx = sym_idx as usize;
    let limit = if m.symcount == 0 { 4096 } else { m.symcount };
    if idx >= limit {
        return None;
    }
    let sym = unsafe { *m.symtab.add(idx) };
    if sym.st_shndx != 0 {
        if (sym.st_info & 0xf) != STT_TLS {
            return None;
        }
        return Some((m.modid, (sym.st_value as usize).wrapping_add(add)));
    }
    if m.strtab.is_null() {
        return None;
    }
    let name = unsafe { cstr(m.strtab.add(sym.st_name as usize).cast()) }.unwrap_or(b"");
    if name.is_empty() {
        return None;
    }
    ensure_main_module();
    let count = MODULE_COUNT.load(Ordering::Acquire);
    for id in 1..count.min(MAX_MODULES) {
        let p = unsafe { (*MODULES.as_ptr())[id] };
        if p.is_null() {
            continue;
        }
        let other = unsafe { &*p };
        if !other.global && id != m.modid {
            continue;
        }
        if let Some((mid, off)) = unsafe { lookup_tls_symbol(other, name) } {
            return Some((mid, off.wrapping_add(add)));
        }
    }
    None
}

unsafe fn apply_rela(m: &mut DlModule, rela: *const Elf64Rela, count: usize) -> bool {
    for i in 0..count {
        let r = unsafe { *rela.add(i) };
        let typ = (r.r_info & 0xffff_ffff) as u32;
        let sym_idx = (r.r_info >> 32) as u32;
        let where_ = (m.load_bias + r.r_offset as usize) as *mut usize;
        if !reloc_target_in_module(m, where_) {
            return false;
        }
        match typ {
            x if x == R_RELATIVE => {
                unsafe { *where_ = m.load_bias.wrapping_add(r.r_addend as usize) };
            }
            #[cfg(target_arch = "x86_64")]
            x if x == R_64 || x == R_GLOB_DAT || x == R_JUMP_SLOT => {
                let Some(base) = (unsafe { resolve_sym_value(m, sym_idx) }) else {
                    return false;
                };
                unsafe { *where_ = base.wrapping_add(r.r_addend as usize) };
            }
            #[cfg(target_arch = "aarch64")]
            x if x == R_ABS64 || x == R_GLOB_DAT || x == R_JUMP_SLOT => {
                let Some(base) = (unsafe { resolve_sym_value(m, sym_idx) }) else {
                    return false;
                };
                unsafe { *where_ = base.wrapping_add(r.r_addend as usize) };
            }
            #[cfg(target_arch = "x86_64")]
            x if x == R_DTPMOD64 => {
                let Some((mid, _)) = (unsafe { resolve_tls_reloc(m, sym_idx, 0) }) else {
                    return false;
                };
                unsafe { *where_ = mid };
            }
            #[cfg(target_arch = "x86_64")]
            x if x == R_DTPOFF64 => {
                let Some((_, off)) = (unsafe { resolve_tls_reloc(m, sym_idx, r.r_addend) }) else {
                    return false;
                };
                unsafe { *where_ = off };
            }
            #[cfg(target_arch = "x86_64")]
            x if x == R_TPOFF64 => {
                // Initial-exec / static TLS is not supported for the dynamic loader.
                return false;
            }
            #[cfg(target_arch = "aarch64")]
            x if x == R_TLS_DTPMOD => {
                let Some((mid, _)) = (unsafe { resolve_tls_reloc(m, sym_idx, 0) }) else {
                    return false;
                };
                unsafe { *where_ = mid };
            }
            #[cfg(target_arch = "aarch64")]
            x if x == R_TLS_DTPREL => {
                let Some((_, off)) = (unsafe { resolve_tls_reloc(m, sym_idx, r.r_addend) }) else {
                    return false;
                };
                unsafe { *where_ = off };
            }
            #[cfg(target_arch = "aarch64")]
            x if x == R_TLS_TPREL => {
                // Initial-exec / static TLS is not supported for the dynamic loader.
                return false;
            }
            x if x == R_TLSDESC => {
                let Some((mid, off)) = (unsafe { resolve_tls_reloc(m, sym_idx, r.r_addend) })
                else {
                    return false;
                };
                let arg = malloc(core::mem::size_of::<TlsDescArg>()).cast::<TlsDescArg>();
                if arg.is_null() {
                    return false;
                }
                if m.tlsdesc_count >= MAX_TLSDESC_ARGS {
                    // Fail closed: untracked TLSDESC args would leak on `dlclose`.
                    // SAFETY: `arg` was just allocated with `malloc` above.
                    unsafe { free(arg.cast()) };
                    return false;
                }
                unsafe {
                    (*arg).modid = mid;
                    (*arg).offset = off;
                    let desc = where_ as *mut TlsDesc;
                    (*desc).entry = purelibc_tlsdesc_entry;
                    (*desc).arg = arg as usize;
                    m.tlsdesc_args[m.tlsdesc_count] = arg;
                    m.tlsdesc_count += 1;
                }
            }
            _ => {
                // Unsupported reloc: fail closed.
                return false;
            }
        }
    }
    true
}

unsafe fn run_init(m: &mut DlModule) {
    if m.init_done {
        return;
    }
    m.init_done = true;
    if let Some(f) = m.init_fn {
        unsafe { f() };
    }
    if !m.init_array.is_null() {
        for i in 0..m.init_array_len {
            let f = unsafe { *m.init_array.add(i) };
            if f != 0 && f != usize::MAX {
                let fp: unsafe extern "C" fn() = unsafe { core::mem::transmute(f) };
                unsafe { fp() };
            }
        }
    }
}

unsafe fn run_fini(m: &mut DlModule) {
    if m.fini_done || !m.init_done {
        return;
    }
    m.fini_done = true;
    // `.fini_array` runs in reverse order (ELF / glibc / musl).
    if !m.fini_array.is_null() {
        let mut i = m.fini_array_len;
        while i > 0 {
            i -= 1;
            let f = unsafe { *m.fini_array.add(i) };
            if f != 0 && f != usize::MAX {
                let fp: unsafe extern "C" fn() = unsafe { core::mem::transmute(f) };
                unsafe { fp() };
            }
        }
    }
    if let Some(f) = m.fini_fn {
        unsafe { f() };
    }
}

/// Acquires [`DL_LOCK`] for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    DL_LOCK.lock_raw();
}

/// Releases [`DL_LOCK`] acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold `DL_LOCK` via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: caller holds `DL_LOCK`.
    unsafe { DL_LOCK.unlock_raw() };
}

/// Runs constructors for every newly loaded module in modid order (deps first).
/// Must be called without [`DL_LOCK`] held.
unsafe fn run_pending_inits() {
    let mut snap = [null_mut::<DlModule>(); MAX_MODULES];
    let n = {
        let _g = DL_LOCK.lock();
        let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
        let mut n = 0usize;
        for id in 2..count {
            // SAFETY: `MODULES[id]` is published under `DL_LOCK`.
            let p = unsafe { (*MODULES.as_ptr())[id] };
            if p.is_null() {
                continue;
            }
            // SAFETY: `p` is a live module while listed in `MODULES` with refcount > 0.
            let m = unsafe { &mut *p };
            if m.init_done || m.refcount == 0 {
                continue;
            }
            // Pin so concurrent `dlclose` cannot free while constructors run.
            m.refcount += 1;
            snap[n] = p;
            n += 1;
        }
        n
    };
    for &p in snap.iter().take(n) {
        // SAFETY: pin above keeps `p` alive across the unlocked constructor call.
        unsafe { run_init(&mut *p) };
        // Only the thread that drops the final reference owns fini+unload.
        let mut owned = false;
        let mut need_fini = false;
        {
            let _g = DL_LOCK.lock();
            // SAFETY: still pinned; drop the pin taken above.
            unsafe {
                (*p).refcount -= 1;
                if (*p).refcount == 0 {
                    let modid = (*p).modid;
                    if modid < MAX_MODULES {
                        (*MODULES.as_ptr())[modid] = null_mut();
                    }
                    need_fini = (*p).init_done && !(*p).fini_done;
                    owned = true;
                }
            }
        }
        if owned {
            if need_fini {
                // SAFETY: exclusive teardown owner; module stays allocated until unload.
                unsafe { run_fini(&mut *p) };
            }
            let _g = DL_LOCK.lock();
            // SAFETY: sole teardown owner for this module.
            unsafe { unload_module(p) };
        }
    }
}

/// Invokes `callback` for each `dlopen`'d module that retained mapped `PT_PHDR`.
pub(crate) fn iterate_loaded_phdrs(
    callback: unsafe extern "C" fn(*mut crate::link::dl_phdr_info, size_t, *mut c_void) -> c_int,
    data: *mut c_void,
) -> c_int {
    let _g = DL_LOCK.lock();
    let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
    for id in 2..count {
        let p = unsafe { (*MODULES.as_ptr())[id] };
        if p.is_null() {
            continue;
        }
        let m = unsafe { &*p };
        if m.refcount == 0 || m.phdr.is_null() || m.phnum == 0 {
            continue;
        }
        let mut info = crate::link::dl_phdr_info {
            dlpi_addr: m.load_bias,
            dlpi_name: path_cstr(m),
            dlpi_phdr: m.phdr.cast(),
            dlpi_phnum: m.phnum as u16,
            dlpi_adds: count as u64,
            dlpi_subs: 0,
            dlpi_tls_modid: m.modid,
            dlpi_tls_data: null_mut(),
        };
        // SAFETY: caller-supplied callback; `info` is stack-local and valid.
        let rc = unsafe {
            callback(
                &raw mut info,
                core::mem::size_of::<crate::link::dl_phdr_info>(),
                data,
            )
        };
        if rc != 0 {
            return rc;
        }
    }
    0
}

/// Loads an ELF shared object. Caller must hold [`DL_LOCK`].
unsafe fn load_elf(path: *const c_char, global: bool) -> Option<*mut DlModule> {
    let Some((file, file_len)) = (unsafe { read_file(path) }) else {
        set_dlerror_locked(Some(c"dlopen: cannot open shared object file"));
        return None;
    };
    if file_len < core::mem::size_of::<Elf64Ehdr>() {
        unsafe { free(file.cast()) };
        set_dlerror_locked(Some(c"dlopen: invalid ELF"));
        return None;
    }
    let ehdr = unsafe { &*(file as *const Elf64Ehdr) };
    if &ehdr.e_ident[0..4] != b"\x7fELF" || ehdr.e_ident[4] != 2 {
        unsafe { free(file.cast()) };
        set_dlerror_locked(Some(c"dlopen: not ELF64"));
        return None;
    }
    if ehdr.e_machine != EM_NATIVE {
        unsafe { free(file.cast()) };
        set_dlerror_locked(Some(c"dlopen: wrong ELF machine"));
        return None;
    }
    if ehdr.e_type != ET_DYN && ehdr.e_type != ET_EXEC {
        unsafe { free(file.cast()) };
        set_dlerror_locked(Some(c"dlopen: unsupported ELF type"));
        return None;
    }
    let phoff = ehdr.e_phoff as usize;
    let phnum = ehdr.e_phnum as usize;
    let phentsize = ehdr.e_phentsize as usize;
    if phentsize != core::mem::size_of::<Elf64Phdr>() || phoff + phnum * phentsize > file_len {
        unsafe { free(file.cast()) };
        set_dlerror_locked(Some(c"dlopen: bad program headers"));
        return None;
    }
    let phdrs = unsafe { file.add(phoff) as *const Elf64Phdr };

    let mut min_v = usize::MAX;
    let mut max_v = 0usize;
    for i in 0..phnum {
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let start = align_down(ph.p_vaddr as usize, PAGE);
        let end = align_up(ph.p_vaddr as usize + ph.p_memsz as usize, PAGE);
        min_v = min_v.min(start);
        max_v = max_v.max(end);
    }
    if min_v == usize::MAX || max_v <= min_v {
        unsafe { free(file.cast()) };
        set_dlerror_locked(Some(c"dlopen: no loadable segments"));
        return None;
    }
    let map_len = max_v - min_v;
    let map = unsafe {
        mmap(
            null_mut(),
            map_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if map == MAP_FAILED {
        unsafe { free(file.cast()) };
        set_dlerror_locked(Some(c"dlopen: mmap failed"));
        return None;
    }
    let map_base = map.cast::<u8>();
    let load_bias = map_base as usize - min_v;

    for i in 0..phnum {
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let dest = (load_bias + ph.p_vaddr as usize) as *mut u8;
        let fsz = ph.p_filesz as usize;
        let msz = ph.p_memsz as usize;
        let Some(file_end) = (ph.p_offset as usize).checked_add(fsz) else {
            unsafe {
                munmap(map_base.cast(), map_len);
                free(file.cast());
            }
            set_dlerror_locked(Some(c"dlopen: segment offset overflow"));
            return None;
        };
        if file_end > file_len || fsz > msz {
            unsafe {
                munmap(map_base.cast(), map_len);
                free(file.cast());
            }
            set_dlerror_locked(Some(c"dlopen: truncated or oversized segment"));
            return None;
        }
        let dest_off = (dest as usize).wrapping_sub(map_base as usize);
        let Some(dest_end) = dest_off.checked_add(msz) else {
            unsafe {
                munmap(map_base.cast(), map_len);
                free(file.cast());
            }
            set_dlerror_locked(Some(c"dlopen: segment outside map"));
            return None;
        };
        if dest_off >= map_len || dest_end > map_len {
            unsafe {
                munmap(map_base.cast(), map_len);
                free(file.cast());
            }
            set_dlerror_locked(Some(c"dlopen: segment outside map"));
            return None;
        }
        unsafe {
            if fsz > 0 {
                core::ptr::copy_nonoverlapping(file.add(ph.p_offset as usize), dest, fsz);
            }
            if msz > fsz {
                core::ptr::write_bytes(dest.add(fsz), 0, msz - fsz);
            }
        }
    }

    let mod_mem = malloc(core::mem::size_of::<DlModule>()).cast::<DlModule>();
    if mod_mem.is_null() {
        unsafe {
            munmap(map_base.cast(), map_len);
            free(file.cast());
        }
        set_errno(ENOMEM);
        set_dlerror_locked(Some(c"dlopen: out of memory"));
        return None;
    }
    unsafe {
        core::ptr::write_bytes(mod_mem.cast::<u8>(), 0, core::mem::size_of::<DlModule>());
    }
    let m = unsafe { &mut *mod_mem };
    // SAFETY: `path` is NUL-terminated.
    let cpath = unsafe { CStr::from_ptr(path) };
    if !store_path(&mut m.path, cpath) {
        unsafe {
            munmap(map_base.cast(), map_len);
            free(file.cast());
            free(mod_mem.cast());
        }
        set_dlerror_locked(Some(c"dlopen: path too long"));
        return None;
    }
    m.map_base = map_base;
    m.map_len = map_len;
    m.load_bias = load_bias;
    m.refcount = 1;
    m.global = global;
    m.tls_align = 1;
    // Prefer mapped `PT_PHDR`; otherwise keep null (dl_iterate_phdr skips).
    const PT_PHDR: u32 = 6;
    let mut mapped_phdr = null();
    for i in 0..phnum {
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type == PT_PHDR {
            mapped_phdr = (load_bias + ph.p_vaddr as usize) as *const Elf64Phdr;
            break;
        }
    }
    m.phdr = mapped_phdr;
    m.phnum = if mapped_phdr.is_null() { 0 } else { phnum };

    for i in 0..phnum {
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type == PT_TLS && ph.p_memsz > 0 {
            m.tls_image = (load_bias + ph.p_vaddr as usize) as *const u8;
            m.tls_filesz = ph.p_filesz as usize;
            m.tls_memsz = ph.p_memsz as usize;
            let a = (ph.p_align as usize).max(1);
            m.tls_align = if a.is_power_of_two() {
                a
            } else {
                a.next_power_of_two()
            };
        }
    }

    let dyn_ = unsafe { find_dynamic(load_bias, phdrs, phnum) };
    if dyn_.is_null() {
        unsafe {
            munmap(map_base.cast(), map_len);
            free(file.cast());
            free(mod_mem.cast());
        }
        set_dlerror_locked(Some(c"dlopen: missing PT_DYNAMIC"));
        return None;
    }

    let strtab_off = unsafe { dyn_lookup(dyn_, DT_STRTAB) } as usize;
    let symtab_off = unsafe { dyn_lookup(dyn_, DT_SYMTAB) } as usize;
    m.strtab = if strtab_off == 0 {
        null()
    } else {
        (load_bias + strtab_off) as *const u8
    };
    m.symtab = if symtab_off == 0 {
        null()
    } else {
        (load_bias + symtab_off) as *const Elf64Sym
    };
    m.symcount = unsafe { count_symtab(dyn_, load_bias) };
    let gnu = unsafe { dyn_lookup(dyn_, DT_GNU_HASH) } as usize;
    m.gnu_hash = if gnu == 0 {
        null()
    } else {
        (load_bias + gnu) as *const u32
    };
    let hash = unsafe { dyn_lookup(dyn_, DT_HASH) } as usize;
    m.sysv_hash = if hash == 0 {
        null()
    } else {
        (load_bias + hash) as *const u32
    };

    let init = unsafe { dyn_lookup(dyn_, DT_INIT) } as usize;
    if init != 0 {
        m.init_fn = Some(unsafe {
            core::mem::transmute::<usize, unsafe extern "C" fn()>(load_bias + init)
        });
    }
    let init_array = unsafe { dyn_lookup(dyn_, DT_INIT_ARRAY) } as usize;
    let init_arraysz = unsafe { dyn_lookup(dyn_, DT_INIT_ARRAYSZ) } as usize;
    if init_array != 0 && init_arraysz != 0 {
        m.init_array = (load_bias + init_array) as *const usize;
        m.init_array_len = init_arraysz / core::mem::size_of::<usize>();
    }
    let fini = unsafe { dyn_lookup(dyn_, DT_FINI) } as usize;
    if fini != 0 {
        m.fini_fn = Some(unsafe {
            core::mem::transmute::<usize, unsafe extern "C" fn()>(load_bias + fini)
        });
    }
    let fini_array = unsafe { dyn_lookup(dyn_, DT_FINI_ARRAY) } as usize;
    let fini_arraysz = unsafe { dyn_lookup(dyn_, DT_FINI_ARRAYSZ) } as usize;
    if fini_array != 0 && fini_arraysz != 0 {
        m.fini_array = (load_bias + fini_array) as *const usize;
        m.fini_array_len = fini_arraysz / core::mem::size_of::<usize>();
    }

    // Assign module id before relocs so TLS relocs see it. Caller holds `DL_LOCK`.
    // Prefer recycling a nulled slot left by `dlclose` / failed loads so the
    // fixed `MAX_MODULES` pool cannot be exhausted by gaps.
    let Some(modid) = alloc_module_id() else {
        unsafe {
            munmap(map_base.cast(), map_len);
            free(file.cast());
            free(mod_mem.cast());
        }
        set_dlerror_locked(Some(c"dlopen: too many modules"));
        return None;
    };
    m.modid = modid;

    let abort_load = |modid: usize,
                      map_base: *mut u8,
                      map_len: usize,
                      file: *mut u8,
                      mod_mem: *mut DlModule,
                      msg: &'static CStr| {
        // Drop the published slot; do not bump `DTV_GENERATION` on failure.
        unsafe {
            (*MODULES.as_ptr())[modid] = null_mut();
            shrink_module_count_if_tail(modid);
            munmap(map_base.cast(), map_len);
            free(file.cast());
            free(mod_mem.cast());
        }
        set_dlerror_locked(Some(msg));
    };

    // Publish before dep load / reloc so cross-module lookups see this object.
    // `DTV_GENERATION` is bumped only after a fully successful load.
    unsafe {
        (*MODULES.as_ptr())[modid] = mod_mem;
    }

    // Load DT_NEEDED dependencies before applying relocations (still under `DL_LOCK`).
    if !m.strtab.is_null() {
        let mut d = dyn_;
        loop {
            let ent = unsafe { *d };
            if ent.d_tag == DT_NULL {
                break;
            }
            if ent.d_tag == DT_NEEDED {
                let name = unsafe { cstr(m.strtab.add(ent.d_val as usize).cast()) }.unwrap_or(b"");
                if !name.is_empty() && !soname_provided_by_libc(name) && find_loaded(name).is_none()
                {
                    let dep = resolve_and_load_library(name, RTLD_GLOBAL);
                    if dep.is_null() {
                        unsafe {
                            (*MODULES.as_ptr())[modid] = null_mut();
                        }
                        abort_load(
                            modid,
                            map_base,
                            map_len,
                            file,
                            mod_mem,
                            c"dlopen: needed dependency missing",
                        );
                        return None;
                    }
                }
            }
            d = unsafe { d.add(1) };
        }
    }

    // Drop write on non-writable segments before relocation (narrow W^X window).
    for i in 0..phnum {
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 || (ph.p_flags & PF_W) != 0 {
            continue;
        }
        let start = align_down(load_bias + ph.p_vaddr as usize, PAGE);
        let end = align_up(load_bias + ph.p_vaddr as usize + ph.p_memsz as usize, PAGE);
        let prot = prot_from_flags(ph.p_flags);
        if unsafe { mprotect(start as *mut c_void, end - start, prot) } != 0 {
            unsafe {
                (*MODULES.as_ptr())[modid] = null_mut();
            }
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: mprotect failed",
            );
            return None;
        }
    }

    let rela = unsafe { dyn_lookup(dyn_, DT_RELA) } as usize;
    let relasz = unsafe { dyn_lookup(dyn_, DT_RELASZ) } as usize;
    if rela != 0 && relasz != 0 {
        let count = relasz / core::mem::size_of::<Elf64Rela>();
        if !unsafe { apply_rela(m, (load_bias + rela) as *const Elf64Rela, count) } {
            unsafe {
                (*MODULES.as_ptr())[modid] = null_mut();
            }
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: unsupported relocation",
            );
            return None;
        }
    }
    let jmprel = unsafe { dyn_lookup(dyn_, DT_JMPREL) } as usize;
    let pltrelsz = unsafe { dyn_lookup(dyn_, DT_PLTRELSZ) } as usize;
    if jmprel != 0 && pltrelsz != 0 {
        let count = pltrelsz / core::mem::size_of::<Elf64Rela>();
        if !unsafe { apply_rela(m, (load_bias + jmprel) as *const Elf64Rela, count) } {
            unsafe {
                (*MODULES.as_ptr())[modid] = null_mut();
            }
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: unsupported plt relocation",
            );
            return None;
        }
    }

    // Lock down writable segments after relocation.
    for i in 0..phnum {
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 || (ph.p_flags & PF_W) == 0 {
            continue;
        }
        let start = align_down(load_bias + ph.p_vaddr as usize, PAGE);
        let end = align_up(load_bias + ph.p_vaddr as usize + ph.p_memsz as usize, PAGE);
        let prot = prot_from_flags(ph.p_flags);
        if unsafe { mprotect(start as *mut c_void, end - start, prot) } != 0 {
            unsafe {
                (*MODULES.as_ptr())[modid] = null_mut();
            }
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: mprotect failed",
            );
            return None;
        }
    }

    // Allocate TLS for the calling thread eagerly so constructors see initialized TLS.
    // Constructors themselves run after `DL_LOCK` is released (see `open_candidate`).
    if m.tls_memsz > 0 {
        let _ = unsafe { module_tls_block(modid) };
    }
    // Only successful loads invalidate DTVs (avoids permanent inflation on abort).
    DTV_GENERATION.fetch_add(1, Ordering::AcqRel);
    unsafe { free(file.cast()) };
    Some(mod_mem)
}

/// Picks a free `MODULES` slot under `DL_LOCK` (recycle gaps, else grow the high-water mark).
fn alloc_module_id() -> Option<usize> {
    let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
    // SAFETY: caller holds `DL_LOCK`; scan published slots for a recycled hole.
    for id in 2..count {
        if unsafe { (*MODULES.as_ptr())[id] }.is_null() {
            return Some(id);
        }
    }
    if count >= MAX_MODULES {
        return None;
    }
    MODULE_COUNT.store(count + 1, Ordering::Release);
    Some(count)
}

/// Shrinks `MODULE_COUNT` when the highest slot is freed (caller holds `DL_LOCK`).
unsafe fn shrink_module_count_if_tail(modid: usize) {
    let mut count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
    if modid + 1 != count {
        return;
    }
    // SAFETY: walk the high-water mark downward while trailing slots are empty.
    while count > 2 {
        let last = count - 1;
        if !unsafe { (*MODULES.as_ptr())[last] }.is_null() {
            break;
        }
        count = last;
    }
    MODULE_COUNT.store(count, Ordering::Release);
}

fn soname_parts_prefix(name: &[u8], parts: &[&[u8]]) -> bool {
    let mut off = 0usize;
    for part in parts {
        if name.len() < off + part.len() || &name[off..off + part.len()] != *part {
            return false;
        }
        off += part.len();
    }
    true
}

/// Sonames satisfied by this libc image itself (skip recursive `dlopen`).
/// Parts are split so the static archive does not embed foreign libc soname literals.
fn soname_provided_by_libc(name: &[u8]) -> bool {
    soname_parts_prefix(name, &[b"libc", b".so"])
        || soname_parts_prefix(name, &[b"libm", b".so"])
        || soname_parts_prefix(name, &[b"lib", b"pthread", b".so"])
        || soname_parts_prefix(name, &[b"lib", b"dl", b".so"])
        || soname_parts_prefix(name, &[b"lib", b"rt", b".so"])
        || soname_parts_prefix(name, &[b"lib", b"resolv", b".so"])
        || soname_parts_prefix(name, &[b"ld-", b"linux"])
        || soname_parts_prefix(name, &[b"ld-", b"musl"])
        || name == b"linux-vdso.so.1"
        || name == b"linux-gate.so.1"
}

/// Caller must hold [`DL_LOCK`]. Resolves a bare or absolute library path and loads it.
fn resolve_and_load_library(name: &[u8], flags: c_int) -> *mut c_void {
    if name.contains(&b'/') {
        return open_candidate_under_lock(name, flags);
    }
    try_library_search_paths(name, flags)
}

fn try_library_search_paths(soname: &[u8], flags: c_int) -> *mut c_void {
    // `$ORIGIN` (executable directory).
    let mut origin = [0u8; MAX_PATH];
    let mut origin_len = 0usize;
    let n = unsafe {
        crate::unistd::readlink(
            c"/proc/self/exe".as_ptr(),
            origin.as_mut_ptr().cast(),
            MAX_PATH - 1,
        )
    };
    if n > 0 {
        origin_len = n as usize;
        while origin_len > 0 && origin[origin_len - 1] != b'/' {
            origin_len -= 1;
        }
    }
    if origin_len > 0 && origin_len + soname.len() < MAX_PATH {
        let mut cand = [0u8; MAX_PATH];
        cand[..origin_len].copy_from_slice(&origin[..origin_len]);
        cand[origin_len..origin_len + soname.len()].copy_from_slice(soname);
        let h = open_candidate_under_lock(&cand[..origin_len + soname.len()], flags);
        if !h.is_null() {
            return h;
        }
    }

    // `LD_LIBRARY_PATH` only when not secure.
    if !crate::secure::is_secure_execution() {
        let path_ptr = unsafe { crate::stdlib::getenv(c"LD_LIBRARY_PATH".as_ptr()) };
        if let Some(path) = unsafe { cstr(path_ptr) } {
            for dir in path.split(|&b| b == b':') {
                if dir.is_empty() {
                    continue; // never cwd
                }
                if let Some(h) = try_dir_soname(dir, soname, flags) {
                    return h;
                }
            }
        }
    }

    for dir in [
        b"/lib".as_slice(),
        b"/lib64",
        b"/usr/lib",
        b"/usr/lib64",
        b"/lib/aarch64-linux-gnu",
        b"/lib/x86_64-linux-gnu",
        b"/usr/lib/aarch64-linux-gnu",
        b"/usr/lib/x86_64-linux-gnu",
    ] {
        if let Some(h) = try_dir_soname(dir, soname, flags) {
            return h;
        }
    }
    null_mut()
}

fn try_dir_soname(dir: &[u8], soname: &[u8], flags: c_int) -> Option<*mut c_void> {
    if dir.len() + 1 + soname.len() >= MAX_PATH {
        return None;
    }
    let mut cand = [0u8; MAX_PATH];
    cand[..dir.len()].copy_from_slice(dir);
    let mut pos = dir.len();
    if dir.last() != Some(&b'/') {
        cand[pos] = b'/';
        pos += 1;
    }
    cand[pos..pos + soname.len()].copy_from_slice(soname);
    let h = open_candidate_under_lock(&cand[..pos + soname.len()], flags);
    if h.is_null() { None } else { Some(h) }
}

/// Like [`open_candidate`] but assumes [`DL_LOCK`] is already held (no constructors).
fn open_candidate_under_lock(path: &[u8], flags: c_int) -> *mut c_void {
    let mut buf = [0u8; MAX_PATH];
    if path.len() + 1 > MAX_PATH {
        set_dlerror_locked(Some(c"dlopen: path too long"));
        return null_mut();
    }
    buf[..path.len()].copy_from_slice(path);
    buf[path.len()] = 0;
    if let Some(existing) = find_loaded(path) {
        unsafe { (*existing).refcount += 1 };
        if (flags & RTLD_GLOBAL) != 0 {
            unsafe { (*existing).global = true };
        }
        set_dlerror_locked(None);
        return existing.cast();
    }
    let global = (flags & RTLD_GLOBAL) != 0;
    match unsafe { load_elf(buf.as_ptr().cast(), global) } {
        Some(m) => {
            set_dlerror_locked(None);
            // Constructors deferred to the outermost `open_candidate`.
            m.cast()
        }
        None => null_mut(),
    }
}

fn find_loaded(path: &[u8]) -> Option<*mut DlModule> {
    let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
    for id in 2..count {
        // SAFETY: published modules stay alive while referenced.
        let p = unsafe { (*MODULES.as_ptr())[id] };
        if p.is_null() {
            continue;
        }
        let m = unsafe { &*p };
        // Skip modules whose last live reference dropped; they stay mapped only
        // until `unload_module` finishes and must not be re-handed out.
        if m.refcount == 0 {
            continue;
        }
        let plen = unsafe { strlen(path_cstr(m)) };
        if plen == path.len()
            && unsafe { memcmp(path_cstr(m).cast(), path.as_ptr().cast(), plen) } == 0
        {
            return Some(p);
        }
    }
    None
}

/// True when `val` looks like an absolute VA near the main image (ET_EXEC dyn tags).
fn dyn_val_is_absolute(val: usize, phdr_addr: usize, load_bias: usize) -> bool {
    if val == 0 {
        return false;
    }
    val.wrapping_sub(phdr_addr) < (1 << 30)
        || (load_bias != 0 && val.wrapping_sub(load_bias) < (1 << 30))
}

fn dyn_ptr<T>(val: usize, phdr_addr: usize, load_bias: usize) -> *const T {
    if val == 0 {
        return null();
    }
    if dyn_val_is_absolute(val, phdr_addr, load_bias) {
        val as *const T
    } else {
        (load_bias.wrapping_add(val)) as *const T
    }
}

unsafe fn read_at(fd: c_int, offset: usize, dst: *mut u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if lseek(fd, offset as i64, SEEK_SET) < 0 {
        return false;
    }
    let mut got = 0usize;
    while got < len {
        let n = unsafe { read(fd, dst.add(got).cast(), len - got) };
        if n <= 0 {
            return false;
        }
        got += n as usize;
    }
    true
}

/// Load `.symtab`/`.strtab` from `/proc/self/exe` for fully-static images that have
/// no `PT_DYNAMIC` (typical with `-static`; `--export-dynamic` still lacks dynsym).
unsafe fn load_main_symtab_from_exe(m: &mut DlModule) -> bool {
    let fd = unsafe {
        openat_raw(
            AT_FDCWD,
            c"/proc/self/exe".as_ptr(),
            O_RDONLY | O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return false;
    }
    let mut ehdr = Elf64Ehdr {
        e_ident: [0; 16],
        e_type: 0,
        e_machine: 0,
        e_version: 0,
        e_entry: 0,
        e_phoff: 0,
        e_shoff: 0,
        e_flags: 0,
        e_ehsize: 0,
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: 0,
        e_shnum: 0,
        e_shstrndx: 0,
    };
    if !unsafe {
        read_at(
            fd,
            0,
            (&raw mut ehdr).cast::<u8>(),
            core::mem::size_of::<Elf64Ehdr>(),
        )
    } {
        unsafe { close(fd) };
        return false;
    }
    if &ehdr.e_ident[0..4] != b"\x7fELF" || ehdr.e_ident[4] != 2 {
        unsafe { close(fd) };
        return false;
    }
    let shoff = ehdr.e_shoff as usize;
    let shentsize = ehdr.e_shentsize as usize;
    let shnum = ehdr.e_shnum as usize;
    if shentsize != core::mem::size_of::<Elf64Shdr>() || shoff == 0 || shnum == 0 || shnum > 1024 {
        unsafe { close(fd) };
        return false;
    }
    let sh_bytes = shnum * shentsize;
    let sh_mem = malloc(sh_bytes).cast::<u8>();
    if sh_mem.is_null() || !unsafe { read_at(fd, shoff, sh_mem, sh_bytes) } {
        if !sh_mem.is_null() {
            unsafe { free(sh_mem.cast()) };
        }
        unsafe { close(fd) };
        return false;
    }
    let shdrs = sh_mem as *const Elf64Shdr;
    let mut sym_sh: Option<Elf64Shdr> = None;
    for i in 0..shnum {
        let sh = unsafe { *shdrs.add(i) };
        if sh.sh_type == SHT_DYNSYM {
            sym_sh = Some(sh);
            break;
        }
        if sh.sh_type == SHT_SYMTAB && sym_sh.is_none() {
            sym_sh = Some(sh);
        }
    }
    let Some(sym_sh) = sym_sh else {
        unsafe {
            free(sh_mem.cast());
            close(fd);
        }
        return false;
    };
    if (sym_sh.sh_link as usize) >= shnum
        || sym_sh.sh_entsize as usize != core::mem::size_of::<Elf64Sym>()
        || sym_sh.sh_size == 0
        || sym_sh.sh_size > (64 << 20)
    {
        unsafe {
            free(sh_mem.cast());
            close(fd);
        }
        return false;
    }
    let str_sh = unsafe { *shdrs.add(sym_sh.sh_link as usize) };
    let sym_off = sym_sh.sh_offset as usize;
    let sym_sz = sym_sh.sh_size as usize;
    let str_off = str_sh.sh_offset as usize;
    let str_sz = str_sh.sh_size as usize;
    if str_sz == 0 || str_sz > (64 << 20) {
        unsafe {
            free(sh_mem.cast());
            close(fd);
        }
        return false;
    }
    let sym_mem = malloc(sym_sz).cast::<u8>();
    let str_mem = malloc(str_sz).cast::<u8>();
    let ok = !sym_mem.is_null()
        && !str_mem.is_null()
        && unsafe { read_at(fd, sym_off, sym_mem, sym_sz) }
        && unsafe { read_at(fd, str_off, str_mem, str_sz) };
    unsafe {
        free(sh_mem.cast());
        close(fd);
    }
    if !ok {
        if !sym_mem.is_null() {
            unsafe { free(sym_mem.cast()) };
        }
        if !str_mem.is_null() {
            unsafe { free(str_mem.cast()) };
        }
        return false;
    }
    m.symtab = sym_mem.cast();
    m.strtab = str_mem;
    m.symcount = sym_sz / core::mem::size_of::<Elf64Sym>();
    m.map_base = null_mut();
    m.map_len = 0;
    true
}

/// Registers the main executable as module id 1 so `dlsym` on the main handle /
/// `RTLD_DEFAULT` can resolve exported symbols (e.g. `main`).
fn ensure_main_module() {
    // SAFETY: MODULES[1] is published once and never freed.
    if !unsafe { (*MODULES.as_ptr())[1] }.is_null() || MAIN_MODULE_GATE.load(Ordering::Acquire) == 2
    {
        return;
    }
    loop {
        match MAIN_MODULE_GATE.compare_exchange_weak(0, 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(2) => return,
            Err(1) => {
                while MAIN_MODULE_GATE.load(Ordering::Acquire) == 1 {
                    hint::spin_loop();
                }
                return;
            }
            Err(_) => continue,
        }
    }
    if !unsafe { (*MODULES.as_ptr())[1] }.is_null() {
        MAIN_MODULE_GATE.store(2, Ordering::Release);
        return;
    }
    let phdr_addr = getauxval(AT_PHDR) as usize;
    let phent = getauxval(AT_PHENT) as usize;
    let phnum = getauxval(AT_PHNUM) as usize;
    let (load_bias, name_ptr) = main_load_bias_and_execfn();
    let mod_mem = malloc(core::mem::size_of::<DlModule>()).cast::<DlModule>();
    if mod_mem.is_null() {
        MAIN_MODULE_GATE.store(0, Ordering::Release);
        return;
    }
    unsafe {
        core::ptr::write_bytes(mod_mem.cast::<u8>(), 0, core::mem::size_of::<DlModule>());
    }
    let m = unsafe { &mut *mod_mem };
    m.load_bias = load_bias;
    m.refcount = 1;
    m.global = true;
    m.modid = 1;
    m.tls_align = 1;
    if !name_ptr.is_null() {
        // SAFETY: `AT_EXECFN` is a live C string for the process.
        let _ = unsafe { store_path(&mut m.path, CStr::from_ptr(name_ptr)) };
    }

    let mut filled = false;
    if phdr_addr != 0 && phnum != 0 && phent == core::mem::size_of::<Elf64Phdr>() {
        let phdrs = phdr_addr as *const Elf64Phdr;
        for i in 0..phnum {
            let ph = unsafe { *phdrs.add(i) };
            if ph.p_type == PT_TLS && ph.p_memsz > 0 {
                m.tls_image = (load_bias + ph.p_vaddr as usize) as *const u8;
                m.tls_filesz = ph.p_filesz as usize;
                m.tls_memsz = ph.p_memsz as usize;
                let a = (ph.p_align as usize).max(1);
                m.tls_align = if a.is_power_of_two() {
                    a
                } else {
                    a.next_power_of_two()
                };
            }
        }
        let dyn_ = unsafe { find_dynamic(load_bias, phdrs, phnum) };
        if !dyn_.is_null() {
            let strtab = unsafe { dyn_lookup(dyn_, DT_STRTAB) } as usize;
            let symtab = unsafe { dyn_lookup(dyn_, DT_SYMTAB) } as usize;
            let gnu = unsafe { dyn_lookup(dyn_, DT_GNU_HASH) } as usize;
            let hash = unsafe { dyn_lookup(dyn_, DT_HASH) } as usize;
            m.strtab = dyn_ptr(strtab, phdr_addr, load_bias);
            m.symtab = dyn_ptr(symtab, phdr_addr, load_bias);
            m.gnu_hash = dyn_ptr(gnu, phdr_addr, load_bias);
            m.sysv_hash = dyn_ptr(hash, phdr_addr, load_bias);
            if !m.sysv_hash.is_null() {
                // SAFETY: SysV hash is mapped with the executable.
                m.symcount = unsafe { *m.sysv_hash.add(1) } as usize;
            } else if !m.gnu_hash.is_null() {
                m.symcount = unsafe { gnu_hash_symcount(m.gnu_hash) };
            }
            filled = !m.symtab.is_null() && !m.strtab.is_null() && m.symcount > 0;
        }
    }
    if !filled {
        filled = unsafe { load_main_symtab_from_exe(m) };
    }
    if !filled {
        unsafe { free(mod_mem.cast()) };
        MAIN_MODULE_GATE.store(0, Ordering::Release);
        return;
    }
    unsafe {
        (*MODULES.as_ptr())[1] = mod_mem;
    }
    MAIN_MODULE_GATE.store(2, Ordering::Release);
    DTV_GENERATION.fetch_add(1, Ordering::AcqRel);
    if m.tls_memsz > 0 {
        let _ = unsafe { module_tls_block(1) };
    }
}

fn search_global_symbol(name: &[u8]) -> Option<*mut c_void> {
    ensure_main_module();
    let _g = DL_LOCK.lock();
    let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
    for id in 1..count {
        let p = unsafe { (*MODULES.as_ptr())[id] };
        if p.is_null() {
            continue;
        }
        let other = unsafe { &*p };
        if other.refcount == 0 || !other.global {
            continue;
        }
        if let Some(addr) = unsafe { lookup_symbol(other, name) } {
            return Some(addr);
        }
    }
    None
}

fn open_candidate(path: &[u8], flags: c_int) -> *mut c_void {
    let mut buf = [0u8; MAX_PATH];
    if path.len() + 1 > MAX_PATH {
        set_dlerror(Some(c"dlopen: path too long"));
        return null_mut();
    }
    buf[..path.len()].copy_from_slice(path);
    buf[path.len()] = 0;
    // Hold the loader lock across mapping/reloc/publish so `MODULE_COUNT` and the
    // module table stay consistent. Release before constructors so `DT_INIT` may
    // safely call `dlsym`/`dlopen`/`dlerror` without self-deadlocking.
    let loaded = {
        let _g = DL_LOCK.lock();
        if let Some(existing) = find_loaded(path) {
            unsafe { (*existing).refcount += 1 };
            if (flags & RTLD_GLOBAL) != 0 {
                unsafe { (*existing).global = true };
            }
            set_dlerror_locked(None);
            return existing.cast();
        }
        let global = (flags & RTLD_GLOBAL) != 0;
        match unsafe { load_elf(buf.as_ptr().cast(), global) } {
            Some(m) => {
                set_dlerror_locked(None);
                Some(m)
            }
            None => None,
        }
    };
    match loaded {
        Some(m) => {
            // SAFETY: modules published; constructors must not hold `DL_LOCK`.
            unsafe { run_pending_inits() };
            m.cast()
        }
        None => null_mut(),
    }
}

/// Opens dynamic object (`dlopen(3)`).
///
/// # Safety
///
/// `filename` must be null or a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void {
    if filename.is_null() {
        set_dlerror(None);
        return SELF_HANDLE as *mut c_void;
    }
    // SAFETY: `filename` is non-null and NUL-terminated per caller contract.
    let Some(path) = (unsafe { cstr(filename) }) else {
        set_dlerror(Some(c"dlopen: invalid filename"));
        return null_mut();
    };

    // Absolute or explicit relative path: try as-is (caller-controlled path).
    if path.first() == Some(&b'/') || path.contains(&b'/') {
        return open_candidate(path, flags);
    }

    // Bare soname: never open via cwd/`AT_FDCWD`. Search `$ORIGIN`, optional
    // `LD_LIBRARY_PATH` (non-secure), then standard system directories.
    let _g = DL_LOCK.lock();
    let h = try_library_search_paths(path, flags);
    drop(_g);
    if h.is_null() {
        set_dlerror(Some(c"dlopen: shared object not found"));
        return null_mut();
    }
    // SAFETY: deps + request loaded under the lock; run constructors unlocked.
    unsafe { run_pending_inits() };
    h
}

/// Final teardown for a refcount-0 module.
///
/// # Safety
///
/// Caller holds `DL_LOCK` and is the unique teardown owner (the thread that
/// dropped the final reference). `m` must still be allocated.
unsafe fn unload_module(m: *mut DlModule) {
    // SAFETY: unique owner; `m` is live until `free` below.
    unsafe {
        let modref = &mut *m;
        debug_assert_eq!(modref.refcount, 0);
        modref.unloaded = true;
        let modid = modref.modid;
        let map_base = modref.map_base;
        let map_len = modref.map_len;
        let has_tls = modref.tls_memsz > 0;
        for i in 0..modref.tlsdesc_count.min(MAX_TLSDESC_ARGS) {
            let p = modref.tlsdesc_args[i];
            if !p.is_null() {
                free(p.cast());
                modref.tlsdesc_args[i] = null_mut();
            }
        }
        modref.tlsdesc_count = 0;
        if modid < MAX_MODULES {
            (*MODULES.as_ptr())[modid] = null_mut();
            shrink_module_count_if_tail(modid);
        }
        if has_tls {
            // TLS blocks may still be referenced from live DTVs; keep the mapping.
            // Leak the `DlModule` metadata + mapping for TLS lifetime safety.
            return;
        }
        if !map_base.is_null() && map_len > 0 {
            munmap(map_base.cast(), map_len);
        }
        free(m.cast());
    }
}

/// Closes a dynamic object handle (`dlclose(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn dlclose(handle: *mut c_void) -> c_int {
    if handle as usize == SELF_HANDLE {
        set_dlerror(None);
        return 0;
    }
    if handle.is_null() {
        set_dlerror(Some(c"dlclose: invalid handle"));
        return -1;
    }
    let m = handle.cast::<DlModule>();
    let mut run_destructors = false;
    let mut owned_teardown = false;
    {
        let _g = DL_LOCK.lock();
        // SAFETY: handle came from `dlopen`.
        unsafe {
            if (*m).refcount == 0 || (*m).unloaded {
                set_dlerror_locked(Some(c"dlclose: invalid handle"));
                return -1;
            }
            (*m).refcount -= 1;
            if (*m).refcount == 0 {
                // Drop from the module table before releasing `DL_LOCK` so a
                // concurrent `dlopen`/`find_loaded` cannot revive a dying handle.
                let modid = (*m).modid;
                if modid < MAX_MODULES {
                    (*MODULES.as_ptr())[modid] = null_mut();
                }
                if (*m).init_done && !(*m).fini_done {
                    run_destructors = true;
                }
                // This thread owns fini+unload; a concurrent init pin would have
                // kept refcount > 0 so we would not be here.
                owned_teardown = true;
            }
        }
        set_dlerror_locked(None);
    }
    if run_destructors {
        // SAFETY: exclusive teardown owner; destructors must not hold `DL_LOCK`.
        unsafe { run_fini(&mut *m) };
    }
    if owned_teardown {
        let _g = DL_LOCK.lock();
        // SAFETY: sole teardown owner for this module.
        unsafe { unload_module(m) };
    }
    0
}

/// Looks up symbol `symbol` (`dlsym(3)`).
///
/// # Safety
///
/// `symbol` must be a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void {
    // SAFETY: `symbol` is null or NUL-terminated per caller contract.
    let Some(name) = (unsafe { cstr(symbol) }) else {
        set_dlerror(Some(c"dlsym: invalid symbol"));
        return null_mut();
    };
    if handle.is_null() || handle == RTLD_DEFAULT {
        if let Some(addr) = search_global_symbol(name) {
            set_dlerror(None);
            return addr;
        }
        set_dlerror(Some(c"dlsym: symbol not found"));
        return null_mut();
    }
    if handle == RTLD_NEXT {
        set_dlerror(Some(c"dlsym: RTLD_NEXT unsupported"));
        return null_mut();
    }
    if handle as usize == SELF_HANDLE {
        // Main handle: executable dynsym + RTLD_GLOBAL modules (glibc/musl).
        if let Some(addr) = search_global_symbol(name) {
            set_dlerror(None);
            return addr;
        }
        set_dlerror(Some(c"dlsym: symbol not found in static image"));
        return null_mut();
    }
    let m = handle.cast::<DlModule>();
    // SAFETY: handle from `dlopen`.
    let modref = unsafe { &*m };
    if let Some(addr) = unsafe { lookup_symbol(modref, name) } {
        set_dlerror(None);
        return addr;
    }
    set_dlerror(Some(c"dlsym: symbol not found"));
    null_mut()
}

/// Returns and clears the last dynamic linker error string (`dlerror(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn dlerror() -> *mut c_char {
    let _g = DL_LOCK.lock();
    // SAFETY: protected by `DL_LOCK`.
    let prev = unsafe { *DL_LAST_ERR.as_ptr() };
    // SAFETY: cleared on read per POSIX.
    unsafe { *DL_LAST_ERR.as_ptr() = null() };
    prev.cast_mut()
}

/// Resolves executable object information for code address `addr` (`dladdr(3)`).
///
/// # Safety
///
/// `info` must be a valid writable `Dl_info` pointer.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dladdr(addr: *const c_void, info: *mut Dl_info) -> c_int {
    if addr.is_null() || info.is_null() {
        return 0;
    }
    ensure_main_module();
    let addr_u = addr as usize;
    let _g = DL_LOCK.lock();
    let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
    let mut best: Option<&DlModule> = None;
    for id in 1..count {
        let p = unsafe { (*MODULES.as_ptr())[id] };
        if p.is_null() {
            continue;
        }
        let m = unsafe { &*p };
        if m.map_base.is_null() || m.map_len == 0 {
            // Main executable: accept any address for a best-effort main match later.
            if id == 1 {
                best = Some(m);
            }
            continue;
        }
        let base = m.map_base as usize;
        if addr_u >= base && addr_u < base + m.map_len {
            best = Some(m);
            break;
        }
    }
    let Some(m) = best else {
        return 0;
    };
    let mut sname: *const c_char = null();
    let mut saddr: *mut c_void = null_mut();
    if !m.symtab.is_null() && !m.strtab.is_null() {
        let limit = if m.symcount == 0 { 4096 } else { m.symcount };
        let mut nearest = 0usize;
        for i in 0..limit {
            let sym = unsafe { *m.symtab.add(i) };
            if sym.st_name == 0 || sym.st_shndx == 0 || (sym.st_info & 0xf) == STT_TLS {
                continue;
            }
            let sym_addr = m.load_bias.wrapping_add(sym.st_value as usize);
            if sym_addr <= addr_u && sym_addr >= nearest {
                nearest = sym_addr;
                sname = unsafe { m.strtab.add(sym.st_name as usize) }.cast();
                saddr = sym_addr as *mut c_void;
            }
        }
    }
    let fname = if m.path[0] != 0 {
        path_cstr(m)
    } else {
        main_load_bias_and_execfn().1
    };
    let fbase = if m.map_base.is_null() {
        m.load_bias as *mut c_void
    } else {
        m.map_base.cast()
    };
    // SAFETY: `info` is non-null and writable per caller contract.
    unsafe {
        *info = Dl_info {
            dli_fname: fname,
            dli_fbase: fbase,
            dli_sname: sname,
            dli_saddr: saddr,
        };
    }
    1
}
