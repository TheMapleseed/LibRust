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
use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicUsize, Ordering};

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
use crate::unistd::{SEEK_END, SEEK_SET, close, lseek, read};

/// Lazy function binding (`RTLD_LAZY`).
pub const RTLD_LAZY: c_int = 0x00001;
/// Immediate symbol resolution (`RTLD_NOW`).
pub const RTLD_NOW: c_int = 0x00002;
/// Local symbol visibility (`RTLD_LOCAL`).
pub const RTLD_LOCAL: c_int = 0x00000;
/// Mask of the binding-time bits (`RTLD_BINDING_MASK`).
pub const RTLD_BINDING_MASK: c_int = 0x3;
/// Do not load the object; only return a handle if it is already loaded (`RTLD_NOLOAD`).
pub const RTLD_NOLOAD: c_int = 0x00004;
/// Resolve the object's own references from itself first (`RTLD_DEEPBIND`).
pub const RTLD_DEEPBIND: c_int = 0x00008;
/// Global symbol visibility (`RTLD_GLOBAL`).
pub const RTLD_GLOBAL: c_int = 0x00100;
/// Never unload the object, even when its last handle is closed (`RTLD_NODELETE`).
pub const RTLD_NODELETE: c_int = 0x01000;
/// Search next object (`RTLD_NEXT`).
pub const RTLD_NEXT: *mut c_void = (-1isize) as *mut c_void;
/// Search the caller's object (`RTLD_SELF`).
pub const RTLD_SELF: *mut c_void = (-100isize) as *mut c_void;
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
/// `PT_GNU_EH_FRAME` — eh_frame_hdr segment used by `_dl_find_object` / libgcc unwind.
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
/// `PT_GNU_RELRO` — make relocated read-only pages non-writable after reloc.
const PT_GNU_RELRO: u32 = 0x6474_e552;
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
/// `DT_RPATH`: library search path (ignored when `DT_RUNPATH` is present).
const DT_RPATH: i64 = 15;
const DT_INIT_ARRAY: i64 = 25;
const DT_FINI_ARRAY: i64 = 26;
const DT_INIT_ARRAYSZ: i64 = 27;
const DT_FINI_ARRAYSZ: i64 = 28;
/// `DT_RUNPATH`: library search path consulted after `LD_LIBRARY_PATH`.
const DT_RUNPATH: i64 = 29;
const DT_GNU_HASH: i64 = 0x6fff_fef5;
/// `DT_VERSYM`: per-symbol version index table (`u16` per `.dynsym` entry).
const DT_VERSYM: i64 = 0x6fff_fff0;
/// `DT_VERDEF`: version definition table.
const DT_VERDEF: i64 = 0x6fff_fffc;
/// `DT_VERDEFNUM`: number of `DT_VERDEF` entries.
const DT_VERDEFNUM: i64 = 0x6fff_fffd;
/// Size of `Elf64_Verdef`.
const VERDEF_SIZE: usize = 20;
/// Size of `Elf64_Verdaux`.
const VERDAUX_SIZE: usize = 8;
/// Maximum number of link-map namespaces (glibc `DL_NNS`).
const MAX_LMIDS: usize = 16;
/// Namespace that new loads (and their `DT_NEEDED` closure) are placed into.
/// Written only while holding `DL_LOCK`.
static CURRENT_LMID: AtomicUsize = AtomicUsize::new(0);
/// `dlopen` flags of the load in progress (`RTLD_NODELETE`, `RTLD_DEEPBIND`).
/// Written only while holding `DL_LOCK`.
static CURRENT_FLAGS: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);
/// Next namespace id handed out by `dlmopen(LM_ID_NEWLM, ...)`.
static NEXT_LMID: AtomicUsize = AtomicUsize::new(1);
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

/// `R_X86_64_NONE` / `R_AARCH64_NONE`: no-op relocation.
const R_NONE: u32 = 0;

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
/// Bounded DT_NEEDED edges retained for `dlclose` refcount release.
const MAX_NEEDED: usize = 32;

static DL_LOCK: SpinLock<()> = SpinLock::new(());
static DL_LAST_ERR: SyncCell<*const c_char> = SyncCell::new(null());
/// Scratch buffer for `dlerror` strings that include a path or symbol name.
/// Written only under [`DL_LOCK`]; [`dlerror`] readers see a stable C string
/// until the next failing call overwrites it (glibc's single-buffer contract).
static DL_ERR_BUF: SyncCell<[u8; 512]> = SyncCell::new([0; 512]);
static MODULES: [AtomicPtr<DlModule>; MAX_MODULES] =
    [const { AtomicPtr::new(null_mut()) }; MAX_MODULES];
static MODULE_COUNT: AtomicUsize = AtomicUsize::new(2); // 0 unused, 1 = main, 2+ = dlopen
/// `0` = uninitialized, `1` = building, `2` = ready. Avoids re-entering `DL_LOCK`
/// when `ensure_main_module` runs from a load already holding the loader lock.
static MAIN_MODULE_GATE: AtomicUsize = AtomicUsize::new(0);
/// Thread id currently running main-module initialisation (valid while the gate is 1).
static MAIN_MODULE_OWNER: AtomicI32 = AtomicI32::new(0);
/// Per-modid TLS epoch. Bumped when a slot is (re)claimed or unloaded so each
/// thread drops only that slot's DTV entry — not every live module's `__thread`
/// state (a global generation wipe caused silent TLS resets + leaks).
static MODULE_TLS_EPOCH: [AtomicUsize; MAX_MODULES] = [const { AtomicUsize::new(1) }; MAX_MODULES];
/// Nested `load_elf` depth while holding `DL_LOCK` (DT_NEEDED DFS). Capped at
/// `MAX_MODULES` — deeper trees cannot be published into the module table.
static LOAD_DEPTH: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn module_load(id: usize) -> *mut DlModule {
    MODULES[id].load(Ordering::Acquire)
}

#[inline]
fn module_store(id: usize, p: *mut DlModule) {
    MODULES[id].store(p, Ordering::Release)
}

struct LoadDepthGuard;

impl Drop for LoadDepthGuard {
    fn drop(&mut self) {
        LOAD_DEPTH.fetch_sub(1, Ordering::Relaxed);
    }
}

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
    /// `RTLD_NODELETE`: the object stays mapped after its last `dlclose`.
    nodelete: bool,
    /// `RTLD_DEEPBIND`: the object's own definitions satisfy its references first.
    deepbind: bool,
    /// This object's entry in the `_r_debug` link-map chain.
    link: LinkMap,
    /// `link` is currently chained into `_r_debug`.
    link_published: bool,
    /// Address of the object's dynamic section (reported as `l_ld`).
    dyn_addr: *const Elf64Dyn,
    /// Constructors have finished (or were never required).
    init_done: bool,
    /// This thread claimed constructor ownership under `DL_LOCK`.
    init_started: bool,
    fini_done: bool,
    /// Set under `DL_LOCK` by the thread that claims final unmap/`free`.
    unloaded: bool,
    phdr: *const Elf64Phdr,
    phnum: usize,
    /// Runtime address of `PT_GNU_EH_FRAME` (`eh_frame_hdr`), or null.
    eh_frame: *mut c_void,
    symtab: *const Elf64Sym,
    strtab: *const u8,
    /// Bound for heap-owned / unbound strtab walks (`0` = use map bounds only).
    strtab_len: usize,
    symcount: usize,
    gnu_hash: *const u32,
    sysv_hash: *const u32,
    /// `DT_VERSYM` table (null when the object carries no symbol versioning).
    versym: *const u16,
    /// `DT_VERDEF` table (null when the object defines no versions).
    verdef: *const u8,
    /// Number of `DT_VERDEF` entries.
    verdef_num: usize,
    /// Link-map namespace this module was loaded into (`0` = `LM_ID_BASE`).
    lmid: usize,
    tls_image: *const u8,
    /// Heap copy of `.tdata` (null for the main executable's static image).
    /// Owning this separately from `map_base` lets `dlclose` `munmap` the DSO
    /// while lock-free TLS init can still read the template.
    tls_image_owned: *mut u8,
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
    /// Direct `DT_NEEDED` dependencies this module holds a reference on.
    needed: [*mut DlModule; MAX_NEEDED],
    needed_count: usize,
    /// `DT_RPATH` string bytes in `strtab` (`rpath_len` when non-null).
    rpath: *const u8,
    rpath_len: usize,
    /// `DT_RUNPATH` string bytes in `strtab` (`runpath_len` when non-null).
    runpath: *const u8,
    runpath_len: usize,
}

fn set_dlerror_locked(msg: Option<&'static CStr>) {
    // SAFETY: caller holds `DL_LOCK`.
    unsafe { *DL_LAST_ERR.as_ptr() = msg.map_or(null(), CStr::as_ptr) };
}

/// Formats `bytes` into [`DL_ERR_BUF`] (NUL-terminated) and publishes it as the
/// current `dlerror` string. Caller holds [`DL_LOCK`].
fn set_dlerror_buf_locked(bytes: &[u8]) {
    // SAFETY: caller holds `DL_LOCK`; exclusive write of the error buffer.
    let buf = unsafe { &mut *DL_ERR_BUF.as_ptr() };
    let n = bytes.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&bytes[..n]);
    buf[n] = 0;
    unsafe { *DL_LAST_ERR.as_ptr() = buf.as_ptr().cast() };
}

fn set_dlerror(msg: Option<&'static CStr>) {
    let _g = DL_LOCK.lock();
    set_dlerror_locked(msg);
}

/// Copies the basename of a NUL-terminated `path` into `out`, returning the
/// number of bytes written (no trailing NUL).
fn path_basename_copy(path: *const c_char, out: &mut [u8]) -> usize {
    // SAFETY: `path` is a loader-owned NUL-terminated C string.
    let bytes = unsafe { cstr(path) }.unwrap_or(b"");
    let base = match bytes.rsplit(|&b| b == b'/').next() {
        Some(b) if !b.is_empty() => b,
        _ => bytes,
    };
    let n = base.len().min(out.len());
    out[..n].copy_from_slice(&base[..n]);
    n
}

fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

fn align_down(v: usize, a: usize) -> usize {
    v & !(a - 1)
}

unsafe fn free_module_tls_image(m: *mut DlModule) {
    // SAFETY: `tls_image_owned` is null or a `malloc` block installed at load.
    unsafe {
        let owned = (*m).tls_image_owned;
        if !owned.is_null() {
            free(owned.cast());
            (*m).tls_image_owned = null_mut();
            (*m).tls_image = null();
        }
    }
}

/// Snapshots and clears `m.needed`, returning the live dependency pointers.
///
/// # Safety
///
/// Caller holds `DL_LOCK`. `m` must be a live `DlModule`.
unsafe fn take_needed(m: *mut DlModule) -> ([*mut DlModule; MAX_NEEDED], usize) {
    let modref = unsafe { &mut *m };
    let count = modref.needed_count.min(MAX_NEEDED);
    let mut deps = [null_mut::<DlModule>(); MAX_NEEDED];
    deps[..count].copy_from_slice(&modref.needed[..count]);
    for slot in &mut modref.needed[..count] {
        *slot = null_mut();
    }
    modref.needed_count = 0;
    (deps, count)
}

/// Drops this module's `DT_NEEDED` references.
///
/// Deps whose refcount hits 0 are appended to `pending` (no fini/unload here —
/// those must run with `DL_LOCK` released, matching top-level `dlclose`).
///
/// # Safety
///
/// Caller holds `DL_LOCK`. `m` must be a live `DlModule` (not yet freed).
unsafe fn release_needed_refs(
    m: *mut DlModule,
    pending: &mut [*mut DlModule; MAX_MODULES],
    pending_len: &mut usize,
) {
    // SAFETY: caller holds `DL_LOCK`; `m` is allocated.
    unsafe {
        let (deps, count) = take_needed(m);
        for &dep in deps.iter().take(count) {
            if dep.is_null() || dep == m {
                continue;
            }
            if (*dep).unloaded || (*dep).refcount == 0 {
                continue;
            }
            (*dep).refcount -= 1;
            if (*dep).refcount != 0 {
                continue;
            }
            let modid = (*dep).modid;
            if modid < MAX_MODULES && module_load(modid) == dep {
                module_store(modid, null_mut());
            }
            if *pending_len < MAX_MODULES {
                pending[*pending_len] = dep;
                *pending_len += 1;
            }
        }
    }
}

/// Load-abort helper: drop needed refs and fully unload never-constructed deps.
///
/// # Safety
///
/// Caller holds `DL_LOCK`. Dependencies must not have completed constructors
/// (normal for a failed `load_elf` before `run_pending_inits`).
unsafe fn abort_release_needed(m: *mut DlModule) {
    unsafe {
        let (deps, count) = take_needed(m);
        for &dep in deps.iter().take(count) {
            if dep.is_null() || dep == m {
                continue;
            }
            if (*dep).unloaded || (*dep).refcount == 0 {
                continue;
            }
            (*dep).refcount -= 1;
            if (*dep).refcount != 0 {
                continue;
            }
            let modid = (*dep).modid;
            if modid < MAX_MODULES && module_load(modid) == dep {
                module_store(modid, null_mut());
            }
            // Never-inited: safe to tear down under the lock (no fini).
            if !(*dep).init_done {
                let mut nested = [null_mut::<DlModule>(); MAX_MODULES];
                let mut nested_n = 0usize;
                unload_module(dep, &mut nested, &mut nested_n);
                for &d2 in nested.iter().take(nested_n) {
                    if !d2.is_null() && !(*d2).init_done {
                        let mut n3 = [null_mut::<DlModule>(); MAX_MODULES];
                        let mut n3n = 0usize;
                        unload_module(d2, &mut n3, &mut n3n);
                    }
                }
            }
        }
    }
}

/// Runs destructors unlocked, then `unload_module` under `DL_LOCK`, cascading deps.
///
/// # Safety
///
/// Each entry in `pending[..n]` is an exclusive teardown owner (refcount 0, slot nulled).
unsafe fn teardown_modules_cascading(pending: &mut [*mut DlModule; MAX_MODULES], mut n: usize) {
    while n > 0 {
        let batch = n;
        for &m in pending.iter().take(batch) {
            if m.is_null() {
                continue;
            }
            // SAFETY: exclusive owner; fini must not hold `DL_LOCK`.
            unsafe {
                if (*m).init_done && !(*m).fini_done {
                    run_fini(&mut *m);
                }
            }
        }
        let mut next = [null_mut::<DlModule>(); MAX_MODULES];
        let mut next_n = 0usize;
        {
            let _g = DL_LOCK.lock();
            for &m in pending.iter().take(batch) {
                if m.is_null() {
                    continue;
                }
                // SAFETY: sole teardown owner under `DL_LOCK`.
                unsafe { unload_module(m, &mut next, &mut next_n) };
            }
        }
        *pending = next;
        n = next_n;
    }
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

/// DTV layout (words): `[-1]=cap`, `[0..cap)=module ptrs`, `[cap..2*cap)=per-slot epochs`.
unsafe fn ensure_dtv(modid: usize) -> *mut usize {
    let tp = current_tp();
    if tp == 0 {
        return null_mut();
    }
    let slot = dtv_ptr_slot(tp);
    // SAFETY: TCB lives for the thread lifetime.
    let mut dtv = unsafe { *slot };
    let need = modid + 2; // DTV[0] reserved, DTV[1]=mod1, ...
    let cur_cap = if dtv.is_null() {
        0
    } else {
        // SAFETY: DTV[-1] stores capacity when we allocate.
        unsafe { *dtv.sub(1) }
    };
    if dtv.is_null() || cur_cap < need {
        let new_cap = need.max(8).next_power_of_two();
        // Capacity word + pointer region + epoch region.
        let words = 1 + new_cap + new_cap;
        let bytes = words * core::mem::size_of::<usize>();
        let mem = malloc(bytes).cast::<usize>();
        if mem.is_null() {
            return null_mut();
        }
        // SAFETY: fresh allocation for capacity + ptrs + epochs.
        unsafe {
            core::ptr::write_bytes(mem, 0, words);
            *mem = new_cap;
            let new_dtv = mem.add(1);
            let new_epochs = new_dtv.add(new_cap);
            if !dtv.is_null() {
                let copy = cur_cap.min(new_cap);
                core::ptr::copy_nonoverlapping(dtv, new_dtv, copy);
                let old_epochs = dtv.add(cur_cap);
                core::ptr::copy_nonoverlapping(old_epochs, new_epochs, copy);
                free(dtv.sub(1).cast());
            }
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
    // SAFETY: DTV sized for `modid`; epoch lane sits at `dtv + cap`.
    let (existing, epoch_ok) = unsafe {
        let cap = *dtv.sub(1);
        let epochs = dtv.add(cap);
        let existing = *dtv.add(modid);
        let cached = *epochs.add(modid);
        let live = MODULE_TLS_EPOCH[modid].load(Ordering::Acquire);
        (existing, existing != 0 && cached == live)
    };
    if epoch_ok {
        return existing as *mut u8;
    }
    let live_epoch = MODULE_TLS_EPOCH[modid].load(Ordering::Acquire);
    // Drop this thread's stale heap TLS before rebuild/clear. Module 1 aliases
    // static TLS and must never be `free`d here.
    // SAFETY: `existing` was installed by a prior `memalign` in this function
    // for `modid != 1` (or is 0).
    unsafe {
        let cap = *dtv.sub(1);
        if existing != 0 && modid != 1 {
            free((existing as *mut u8).cast());
            *dtv.add(modid) = 0;
        }
        // SAFETY: module table is process-global; published modules stay allocated
        // (TLS modules retain `DlModule` after `dlclose` for lock-free readers).
        let m = module_load(modid);
        if m.is_null() {
            *dtv.add(cap).add(modid) = live_epoch;
            return null_mut();
        }
        // SAFETY: `m` is a live `DlModule` (active or TLS-retired).
        let modref = &*m;
        if modref.tls_memsz == 0 {
            *dtv.add(cap).add(modid) = live_epoch;
            return null_mut();
        }
        // Module 1 is the main executable: alias the arch static TLS block so
        // initial-exec and GD/TLSDESC see the same storage.
        if modid == 1 {
            let block = purelibc_arch::tls::current_static_tls_data();
            if !block.is_null() {
                *dtv.add(modid) = block as usize;
                *dtv.add(cap).add(modid) = live_epoch;
                return block;
            }
            *dtv.add(cap).add(modid) = live_epoch;
            return null_mut();
        }
        let align = modref.tls_align.max(1).next_power_of_two();
        let size = align_up(modref.tls_memsz, align);
        let block = memalign(align, size).cast::<u8>();
        if block.is_null() {
            *dtv.add(cap).add(modid) = live_epoch;
            return null_mut();
        }
        // SAFETY: `block` owns `size` bytes at `align` alignment.
        core::ptr::write_bytes(block, 0, size);
        if modref.tls_filesz > 0 && !modref.tls_image.is_null() {
            let n = modref.tls_filesz.min(size);
            core::ptr::copy_nonoverlapping(modref.tls_image, block, n);
        }
        *dtv.add(modid) = block as usize;
        *dtv.add(cap).add(modid) = live_epoch;
        block
    }
}

unsafe fn tls_addr(modid: usize, offset: usize) -> *mut u8 {
    if modid == 0 || modid >= MAX_MODULES {
        return null_mut();
    }
    // SAFETY: module table is process-global; published modules stay live.
    let m = module_load(modid);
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

unsafe fn find_dynamic(
    bias: usize,
    phdrs: *const Elf64Phdr,
    phnum: usize,
    map_base: usize,
    map_len: usize,
) -> *const Elf64Dyn {
    for i in 0..phnum {
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type == PT_DYNAMIC {
            let addr = bias.wrapping_add(ph.p_vaddr as usize);
            if !ptr_in_map(addr, map_base, map_len, core::mem::size_of::<Elf64Dyn>()) {
                return null();
            }
            return addr as *const Elf64Dyn;
        }
    }
    null()
}

unsafe fn dyn_lookup(dyn_: *const Elf64Dyn, tag: i64, map_base: usize, map_len: usize) -> u64 {
    let mut p = dyn_;
    // Cap against a corrupt/unterminated dynamic section; stay inside the mapping.
    for _ in 0..4096 {
        if p.is_null()
            || !ptr_in_map(
                p as usize,
                map_base,
                map_len,
                core::mem::size_of::<Elf64Dyn>(),
            )
        {
            break;
        }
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

fn ptr_in_map(addr: usize, map_base: usize, map_len: usize, need: usize) -> bool {
    if map_len == 0 || need == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(need) else {
        return false;
    };
    let Some(map_end) = map_base.checked_add(map_len) else {
        return false;
    };
    addr >= map_base && end <= map_end
}

unsafe fn gnu_hash_symcount(gnu: *const u32, map_base: usize, map_len: usize) -> usize {
    let gnu_addr = gnu as usize;
    // Header is 4×u32.
    if !ptr_in_map(gnu_addr, map_base, map_len, 16) {
        return 0;
    }
    // SAFETY: header bytes verified inside the mapping.
    let nbuckets = unsafe { *gnu.add(0) } as usize;
    let symoffset = unsafe { *gnu.add(1) } as usize;
    let bloom_size = unsafe { *gnu.add(2) } as usize;
    if nbuckets == 0 || bloom_size == 0 || nbuckets > map_len || bloom_size > map_len {
        return symoffset.min(map_len / core::mem::size_of::<Elf64Sym>().max(1));
    }
    // Header is 4 u32s, then `bloom_size` u64 bloom words, then `nbuckets` u32s.
    let bloom_bytes = bloom_size.saturating_mul(8);
    let header_and_bloom = 16usize.saturating_add(bloom_bytes);
    if !ptr_in_map(gnu_addr, map_base, map_len, header_and_bloom) {
        return 0;
    }
    let buckets = unsafe { gnu.add(4 + bloom_size * 2) };
    if !ptr_in_map(
        buckets as usize,
        map_base,
        map_len,
        nbuckets.saturating_mul(4),
    ) {
        return 0;
    }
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
    // Walk until the GNU hash chain terminator or the mapping ends — no
    // artificial `nbuckets*N` cap that can under-count dense last buckets.
    let mut i = max_sym;
    loop {
        let chain_addr = unsafe { chains.add(i - symoffset) } as usize;
        if !ptr_in_map(chain_addr, map_base, map_len, 4) {
            break;
        }
        let h = unsafe { *chains.add(i - symoffset) };
        i += 1;
        if (h & 1) != 0 {
            break;
        }
    }
    i
}

unsafe fn count_symtab(
    dyn_: *const Elf64Dyn,
    bias: usize,
    map_base: usize,
    map_len: usize,
) -> usize {
    let hash = unsafe { dyn_lookup(dyn_, DT_HASH, map_base, map_len) } as usize;
    if hash != 0 {
        let h_addr = bias.wrapping_add(hash);
        if !ptr_in_map(h_addr, map_base, map_len, 8) {
            return 0;
        }
        let h = h_addr as *const u32;
        // SAFETY: SysV hash header (nbucket, nchain) is inside the mapping.
        let nchain = unsafe { *h.add(1) } as usize;
        let max_syms = map_len / core::mem::size_of::<Elf64Sym>().max(1);
        return nchain.min(max_syms);
    }
    let gnu = unsafe { dyn_lookup(dyn_, DT_GNU_HASH, map_base, map_len) } as usize;
    if gnu != 0 {
        let g_addr = bias.wrapping_add(gnu);
        if !ptr_in_map(g_addr, map_base, map_len, 16) {
            return 0;
        }
        return unsafe { gnu_hash_symcount(g_addr as *const u32, map_base, map_len) };
    }
    0
}

unsafe fn sym_name_bytes(m: &DlModule, st_name: u32) -> Option<&[u8]> {
    if m.strtab.is_null() || st_name == 0 {
        return None;
    }
    let off = st_name as usize;
    let sname = unsafe { m.strtab.add(off) };
    if !m.map_base.is_null() && m.map_len > 0 {
        let start = sname as usize;
        let map_base = m.map_base as usize;
        let map_end = map_base.saturating_add(m.map_len);
        if start < map_base || start >= map_end {
            return None;
        }
        let max = map_end - start;
        let mut n = 0usize;
        while n < max {
            // SAFETY: `start + n` is within the mapped object.
            if unsafe { *sname.add(n) } == 0 {
                return Some(unsafe { core::slice::from_raw_parts(sname, n) });
            }
            n += 1;
        }
        return None;
    }
    // Heap-owned strtab (`load_main_symtab_from_exe`): exact `strtab_len` bound.
    // Auxv-backed main dynsym has no contiguous map — keep a hard cap.
    let max = if m.strtab_len > 0 {
        if off >= m.strtab_len {
            return None;
        }
        m.strtab_len - off
    } else {
        4096
    };
    let mut n = 0usize;
    while n < max {
        // SAFETY: walk stays within `max` of `sname`.
        if unsafe { *sname.add(n) } == 0 {
            return Some(unsafe { core::slice::from_raw_parts(sname, n) });
        }
        n += 1;
    }
    None
}

/// Reads little-endian `u16` at `addr` after checking it lies inside `m`'s mapping.
unsafe fn read_u16_in_map(m: &DlModule, addr: usize) -> Option<u16> {
    if !ptr_in_map(addr, m.map_base as usize, m.map_len, 2) {
        return None;
    }
    // SAFETY: bounds checked above; `read_unaligned` tolerates any alignment.
    Some(unsafe { core::ptr::read_unaligned(addr as *const u16) })
}

/// Reads little-endian `u32` at `addr` after checking it lies inside `m`'s mapping.
unsafe fn read_u32_in_map(m: &DlModule, addr: usize) -> Option<u32> {
    if !ptr_in_map(addr, m.map_base as usize, m.map_len, 4) {
        return None;
    }
    // SAFETY: bounds checked above; `read_unaligned` tolerates any alignment.
    Some(unsafe { core::ptr::read_unaligned(addr as *const u32) })
}

/// Name of the version definition with index `ndx` in `m`'s `DT_VERDEF` table.
///
/// Every header and auxiliary entry is bounds-checked against the mapping, and the walk is
/// limited to `verdef_num` entries, so a malformed table yields `None`.
unsafe fn verdef_name(m: &DlModule, ndx: u16) -> Option<&[u8]> {
    if m.verdef.is_null() {
        return None;
    }
    let mut cur = m.verdef as usize;
    for _ in 0..m.verdef_num {
        if !ptr_in_map(cur, m.map_base as usize, m.map_len, VERDEF_SIZE) {
            return None;
        }
        // Elf64_Verdef: vd_version u16, vd_flags u16, vd_ndx u16, vd_cnt u16,
        // vd_hash u32, vd_aux u32, vd_next u32.
        let vd_ndx = unsafe { read_u16_in_map(m, cur + 4) }?;
        let vd_cnt = unsafe { read_u16_in_map(m, cur + 6) }?;
        let vd_aux = unsafe { read_u32_in_map(m, cur + 12) }? as usize;
        let vd_next = unsafe { read_u32_in_map(m, cur + 16) }? as usize;
        if vd_ndx == ndx {
            if vd_cnt == 0 {
                return None;
            }
            let aux = cur.checked_add(vd_aux)?;
            if !ptr_in_map(aux, m.map_base as usize, m.map_len, VERDAUX_SIZE) {
                return None;
            }
            // Elf64_Verdaux: vda_name u32 (offset into .dynstr), vda_next u32.
            let vda_name = unsafe { read_u32_in_map(m, aux) }?;
            return unsafe { sym_name_bytes(m, vda_name) };
        }
        if vd_next == 0 {
            return None;
        }
        cur = cur.checked_add(vd_next)?;
    }
    None
}

/// Whether symbol `idx` of `m` is defined under version `version`.
///
/// An object without a `DT_VERSYM` table is accepted for any version, as in glibc.
unsafe fn symbol_has_version(m: &DlModule, idx: usize, version: &[u8]) -> bool {
    if m.versym.is_null() {
        return true;
    }
    let Some(raw) = (unsafe { read_u16_in_map(m, m.versym as usize + idx * 2) }) else {
        return false;
    };
    // Bit 15 marks a hidden (non-default) version; the index is the low 15 bits.
    match unsafe { verdef_name(m, raw & 0x7fff) } {
        Some(name) => name == version,
        None => false,
    }
}

unsafe fn lookup_symbol(m: &DlModule, name: &[u8]) -> Option<*mut c_void> {
    unsafe { lookup_symbol_versioned(m, name, None) }
}

/// Looks `name` up in `m`, requiring definition version `version` when given (`dlvsym`).
unsafe fn lookup_symbol_versioned(
    m: &DlModule,
    name: &[u8],
    version: Option<&[u8]>,
) -> Option<*mut c_void> {
    if m.symtab.is_null() || m.strtab.is_null() {
        return None;
    }
    for i in 0..m.symcount {
        let sym = unsafe { *m.symtab.add(i) };
        if sym.st_name == 0 {
            continue;
        }
        let Some(sbytes) = (unsafe { sym_name_bytes(m, sym.st_name) }) else {
            continue;
        };
        if sbytes.len() != name.len() {
            continue;
        }
        if sbytes != name {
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
        if let Some(v) = version
            && !unsafe { symbol_has_version(m, i, v) }
        {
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
    for i in 0..m.symcount {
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
        let Some(sbytes) = (unsafe { sym_name_bytes(m, sym.st_name) }) else {
            continue;
        };
        if sbytes != name {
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
    if idx >= m.symcount {
        return None;
    }
    let sym = unsafe { *m.symtab.add(idx) };
    let bind = sym.st_info >> 4;
    if sym.st_shndx == 0 {
        // Undefined: resolve against already-loaded global modules / self.
        if m.strtab.is_null() {
            return if bind == STB_WEAK { Some(0) } else { None };
        }
        let name = unsafe { sym_name_bytes(m, sym.st_name) }.unwrap_or(b"");
        if name == b"__tls_get_addr" {
            return Some(__tls_get_addr as *const () as usize);
        }
        if m.deepbind {
            // `RTLD_DEEPBIND`: the object's own definitions take precedence.
            if let Some(addr) = unsafe { lookup_symbol(m, name) } {
                return Some(addr as usize);
            }
        }
        // Direct `DT_NEEDED` tree first (BFS). Dependencies loaded without
        // `RTLD_GLOBAL` are still in this object's reloc scope — glibc does
        // the same; skipping them made `neededobj3.so` fail under `RTLD_LAZY`.
        {
            let mut queue = [null_mut::<DlModule>(); MAX_MODULES];
            let mut seen = [false; MAX_MODULES];
            let mut n = 0usize;
            for &dep in m.needed[..m.needed_count.min(MAX_NEEDED)].iter() {
                if dep.is_null() {
                    continue;
                }
                let id = unsafe { (*dep).modid };
                if id >= MAX_MODULES || seen[id] {
                    continue;
                }
                seen[id] = true;
                queue[n] = dep;
                n += 1;
            }
            let mut qi = 0usize;
            while qi < n {
                let dep = unsafe { &*queue[qi] };
                qi += 1;
                if let Some(addr) = unsafe { lookup_symbol(dep, name) } {
                    return Some(addr as usize);
                }
                for &d2 in dep.needed[..dep.needed_count.min(MAX_NEEDED)].iter() {
                    if d2.is_null() {
                        continue;
                    }
                    let id = unsafe { (*d2).modid };
                    if id >= MAX_MODULES || seen[id] || n >= MAX_MODULES {
                        continue;
                    }
                    seen[id] = true;
                    queue[n] = d2;
                    n += 1;
                }
            }
        }
        // Search globals (including the main executable dynsym) and `self`.
        ensure_main_module();
        let count = MODULE_COUNT.load(Ordering::Acquire);
        for id in 1..count.min(MAX_MODULES) {
            let p = module_load(id);
            if p.is_null() {
                continue;
            }
            let other = unsafe { &*p };
            if !other.global && id != m.modid {
                continue;
            }
            // A module sees only its own link-map namespace, plus the main program
            // (id 1), which provides libc itself in this static image.
            if other.lmid != m.lmid && id != 1 {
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

fn reloc_target_in_module(m: &DlModule, where_: *const u8, need: usize) -> bool {
    if m.map_base.is_null() || need == 0 || m.map_len < need {
        return false;
    }
    let addr = where_ as usize;
    let base = m.map_base as usize;
    let Some(end) = addr.checked_add(need) else {
        return false;
    };
    let Some(map_end) = base.checked_add(m.map_len) else {
        return false;
    };
    addr >= base && end <= map_end
}

fn addr_in_executable_load(m: &DlModule, addr: usize) -> bool {
    if m.phdr.is_null() || m.phnum == 0 {
        return ptr_in_map(addr, m.map_base as usize, m.map_len, 1);
    }
    for i in 0..m.phnum {
        // SAFETY: `phdr`/`phnum` describe the module's mapped program headers.
        let ph = unsafe { *m.phdr.add(i) };
        if ph.p_type != PT_LOAD || (ph.p_flags & PF_X) == 0 || ph.p_memsz == 0 {
            continue;
        }
        let start = m.load_bias.wrapping_add(ph.p_vaddr as usize);
        let Some(end) = start.checked_add(ph.p_memsz as usize) else {
            continue;
        };
        if addr >= start && addr < end {
            return true;
        }
    }
    false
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
    if idx >= m.symcount {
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
    let name = unsafe { sym_name_bytes(m, sym.st_name) }.unwrap_or(b"");
    if name.is_empty() {
        return None;
    }
    ensure_main_module();
    let count = MODULE_COUNT.load(Ordering::Acquire);
    for id in 1..count.min(MAX_MODULES) {
        let p = module_load(id);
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
        if typ == R_NONE {
            // Linker padding entry (`R_*_NONE`); its offset is meaningless.
            continue;
        }
        let where_ = m.load_bias.wrapping_add(r.r_offset as usize) as *mut u8;
        // `R_TLSDESC` stores a full `TlsDesc` (16 bytes); all other supported
        // relocs write a single pointer-sized word.
        let need = if typ == R_TLSDESC {
            core::mem::size_of::<TlsDesc>()
        } else {
            core::mem::size_of::<usize>()
        };
        if !reloc_target_in_module(m, where_, need) {
            return false;
        }
        if typ == R_TLSDESC && !(where_ as usize).is_multiple_of(core::mem::align_of::<TlsDesc>()) {
            return false;
        }
        let where_ = where_ as *mut usize;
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
    // Caller claimed `init_started` under `DL_LOCK`; do not set `init_done`
    // until constructors finish so concurrent `dlopen` can wait.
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
    // Run (and drop) the `__cxa_atexit` handlers this object registered, as
    // crtbeginS's `__cxa_finalize(__dso_handle)` does under glibc. Matching by
    // address makes it work for objects built without that startup code too.
    if !m.map_base.is_null() && m.map_len > 0 {
        // SAFETY: the mapping is still live; handlers were registered by this object.
        unsafe { crate::stdlib::cxa_finalize_range(m.map_base as usize, m.map_len) };
    }
}

/// Acquires [`DL_LOCK`] for `fork` lock bundling.
/// Clears a stuck `MAIN_MODULE_GATE` in the fork child if the parent was mid-init.
pub(crate) fn reset_after_fork_child() {
    if MAIN_MODULE_GATE.load(Ordering::Acquire) != 1 {
        return;
    }
    // SAFETY: child is sole thread; MODULES[1] is either published or still null.
    let main = module_load(1);
    if main.is_null() {
        MAIN_MODULE_GATE.store(0, Ordering::Release);
    } else {
        MAIN_MODULE_GATE.store(2, Ordering::Release);
    }
}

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
            let p = module_load(id);
            if p.is_null() {
                continue;
            }
            // SAFETY: `p` is a live module while listed in `MODULES` with refcount > 0.
            let m = unsafe { &mut *p };
            if m.init_done || m.init_started || m.refcount == 0 {
                continue;
            }
            // Claim constructors exclusively; pin against concurrent `dlclose`.
            m.init_started = true;
            m.refcount += 1;
            snap[n] = p;
            n += 1;
        }
        n
    };
    for &p in snap.iter().take(n) {
        // SAFETY: pin + `init_started` keep `p` alive across unlocked constructors.
        unsafe { run_init(&mut *p) };
        let mut owned = false;
        {
            let _g = DL_LOCK.lock();
            // SAFETY: still pinned; mark constructors complete, then drop the pin.
            unsafe {
                (*p).init_done = true;
                (*p).refcount -= 1;
                if (*p).refcount == 0 {
                    let modid = (*p).modid;
                    if modid < MAX_MODULES {
                        module_store(modid, null_mut());
                    }
                    owned = true;
                }
            }
        }
        if owned {
            let mut pending = [null_mut::<DlModule>(); MAX_MODULES];
            pending[0] = p;
            // SAFETY: exclusive teardown owner.
            unsafe { teardown_modules_cascading(&mut pending, 1) };
        }
    }
}

/// Blocks until `m`'s constructors have finished (or the module was torn down).
///
/// # Safety
///
/// `m` must remain a valid allocation for the duration (caller holds a refcount pin).
unsafe fn wait_module_init(m: *mut DlModule) {
    loop {
        {
            let _g = DL_LOCK.lock();
            // SAFETY: caller-pinned module pointer.
            unsafe {
                if (*m).init_done || (*m).unloaded || (*m).refcount == 0 {
                    return;
                }
                if !(*m).init_started {
                    break;
                }
            }
        }
        // Another thread owns constructors; yield until `init_done`.
        let _ = crate::sched::sched_yield();
    }
    // No owner yet — drive pending inits ourselves.
    // SAFETY: same as other unlocked init callers.
    unsafe { run_pending_inits() };
    // If still not done (nested claim race), spin-yield.
    loop {
        let _g = DL_LOCK.lock();
        // SAFETY: caller-pinned.
        unsafe {
            if (*m).init_done || (*m).unloaded || (*m).refcount == 0 {
                return;
            }
        }
        drop(_g);
        let _ = crate::sched::sched_yield();
        unsafe { run_pending_inits() };
    }
}

/// Invokes `callback` for each `dlopen`'d module that retained mapped `PT_PHDR`.
///
/// Pins modules under `DL_LOCK`, then releases the lock before each callback so
/// `dlopen`/`dlsym`/`dlclose` from the callback cannot self-deadlock.
pub(crate) fn iterate_loaded_phdrs(
    callback: unsafe extern "C" fn(*mut crate::link::dl_phdr_info, size_t, *mut c_void) -> c_int,
    data: *mut c_void,
) -> c_int {
    let mut pinned = [null_mut::<DlModule>(); MAX_MODULES];
    let mut n = 0usize;
    let adds;
    {
        let _g = DL_LOCK.lock();
        let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
        adds = count as u64;
        for id in 2..count {
            let p = module_load(id);
            if p.is_null() {
                continue;
            }
            // SAFETY: slot published under `DL_LOCK`.
            let m = unsafe { &mut *p };
            if m.refcount == 0 || m.phdr.is_null() || m.phnum == 0 || m.unloaded {
                continue;
            }
            m.refcount = m.refcount.saturating_add(1);
            if n < MAX_MODULES {
                pinned[n] = p;
                n += 1;
            }
        }
    }
    let mut early = 0;
    for &p in pinned.iter().take(n) {
        // SAFETY: pinned above; mapping remains until we drop the pin.
        let m = unsafe { &*p };
        let mut info = crate::link::dl_phdr_info {
            dlpi_addr: m.load_bias,
            dlpi_name: path_cstr(m),
            dlpi_phdr: m.phdr.cast(),
            dlpi_phnum: m.phnum as u16,
            dlpi_adds: adds,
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
            early = rc;
            break;
        }
    }
    let mut pending = [null_mut::<DlModule>(); MAX_MODULES];
    let mut pending_n = 0usize;
    {
        let _g = DL_LOCK.lock();
        for &q in pinned.iter().take(n) {
            if q.is_null() {
                continue;
            }
            // SAFETY: our pin under `DL_LOCK`.
            unsafe {
                if (*q).refcount > 0 {
                    (*q).refcount -= 1;
                    if (*q).refcount == 0 && !(*q).unloaded {
                        let modid = (*q).modid;
                        if modid < MAX_MODULES && module_load(modid) == q {
                            module_store(modid, null_mut());
                        }
                        if pending_n < MAX_MODULES {
                            pending[pending_n] = q;
                            pending_n += 1;
                        }
                    }
                }
            }
        }
    }
    if pending_n > 0 {
        // SAFETY: exclusive teardown owners collected above.
        unsafe { teardown_modules_cascading(&mut pending, pending_n) };
    }
    early
}

/// Loads an ELF shared object. Caller must hold [`DL_LOCK`].
unsafe fn load_elf(path: *const c_char, global: bool) -> Option<*mut DlModule> {
    let depth = LOAD_DEPTH.fetch_add(1, Ordering::Relaxed);
    if depth >= MAX_MODULES {
        LOAD_DEPTH.fetch_sub(1, Ordering::Relaxed);
        set_dlerror_locked(Some(c"dlopen: dependency recursion limit"));
        return None;
    }
    let _depth_guard = LoadDepthGuard;
    let Some((file, file_len)) = (unsafe { read_file(path) }) else {
        // Do not set `dlerror` here: library search tries many directories, and a
        // later miss must not overwrite a real load failure (bad reloc, …).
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
    let ph_bytes = phnum
        .checked_mul(phentsize)
        .and_then(|n| phoff.checked_add(n));
    if phentsize != core::mem::size_of::<Elf64Phdr>() || ph_bytes.is_none_or(|end| end > file_len) {
        unsafe { free(file.cast()) };
        set_dlerror_locked(Some(c"dlopen: bad program headers"));
        return None;
    }
    let phdrs = unsafe { file.add(phoff) as *const Elf64Phdr };

    let mut min_v = usize::MAX;
    let mut max_v = 0usize;
    let mut load_ranges = [(0usize, 0usize); 64];
    let mut load_n = 0usize;
    for i in 0..phnum {
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let Some(vend) = (ph.p_vaddr as usize).checked_add(ph.p_memsz as usize) else {
            unsafe { free(file.cast()) };
            set_dlerror_locked(Some(c"dlopen: PT_LOAD overflow"));
            return None;
        };
        let start = align_down(ph.p_vaddr as usize, PAGE);
        let end = align_up(vend, PAGE);
        if end <= start {
            unsafe { free(file.cast()) };
            set_dlerror_locked(Some(c"dlopen: empty PT_LOAD"));
            return None;
        }
        for &(a, b) in load_ranges.iter().take(load_n) {
            if start < b && a < end {
                unsafe { free(file.cast()) };
                set_dlerror_locked(Some(c"dlopen: overlapping PT_LOAD"));
                return None;
            }
        }
        if load_n >= load_ranges.len() {
            // Cannot track more ranges — fail closed rather than miss overlaps.
            unsafe { free(file.cast()) };
            set_dlerror_locked(Some(c"dlopen: too many PT_LOAD segments"));
            return None;
        }
        load_ranges[load_n] = (start, end);
        load_n += 1;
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
    // `0` is a valid static-TLS offset; unused maps must use `NO_TLS_OFFSET` (-1).
    m.link.l_tls_offset = -1;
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
    if depth == 0 {
        // `dlopen` flags that stay with the object itself (not its dependencies).
        let open_flags = CURRENT_FLAGS.load(Ordering::Acquire);
        m.nodelete = (open_flags & RTLD_NODELETE) != 0;
        m.deepbind = (open_flags & RTLD_DEEPBIND) != 0;
    }
    m.tls_align = 1;
    // Prefer mapped `PT_PHDR`. Shared objects often omit it (e.g. libgcc_s);
    // fall back to the ELF header's `e_phoff` when that file offset is mapped
    // inside a `PT_LOAD` (typical for offset 64 in a LOAD that starts at 0).
    const PT_PHDR: u32 = 6;
    let mut mapped_phdr = null();
    for i in 0..phnum {
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type == PT_PHDR {
            mapped_phdr = (load_bias + ph.p_vaddr as usize) as *const Elf64Phdr;
            break;
        }
        if ph.p_type == PT_GNU_EH_FRAME {
            m.eh_frame = (load_bias + ph.p_vaddr as usize) as *mut c_void;
        }
    }
    if mapped_phdr.is_null() {
        for i in 0..phnum {
            let ph = unsafe { *phdrs.add(i) };
            if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
                continue;
            }
            let off = ph.p_offset as usize;
            let fsz = ph.p_filesz as usize;
            if phoff >= off && phoff + phnum * core::mem::size_of::<Elf64Phdr>() <= off + fsz {
                mapped_phdr = (load_bias + ph.p_vaddr as usize + (phoff - off)) as *const Elf64Phdr;
                break;
            }
        }
    }
    m.phdr = mapped_phdr;
    m.phnum = if mapped_phdr.is_null() { 0 } else { phnum };

    let map_base_u = map_base as usize;
    for i in 0..phnum {
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type == PT_TLS && ph.p_memsz > 0 {
            let tls_addr = load_bias.wrapping_add(ph.p_vaddr as usize);
            let filesz = ph.p_filesz as usize;
            let memsz = ph.p_memsz as usize;
            // Reject TLS that lies outside the mapped image or claims filesz > memsz.
            if memsz < filesz
                || (filesz > 0 && !ptr_in_map(tls_addr, map_base_u, map_len, filesz))
                || (filesz == 0 && !ptr_in_map(tls_addr, map_base_u, map_len, 1) && memsz > 0)
            {
                unsafe {
                    munmap(map_base.cast(), map_len);
                    free(file.cast());
                    free(mod_mem.cast());
                }
                set_dlerror_locked(Some(c"dlopen: bad PT_TLS"));
                return None;
            }
            m.tls_image = tls_addr as *const u8;
            m.tls_filesz = filesz;
            m.tls_memsz = memsz;
            let a = (ph.p_align as usize).max(1);
            m.tls_align = if a.is_power_of_two() {
                a
            } else {
                a.next_power_of_two()
            };
        }
    }

    let dyn_ = unsafe { find_dynamic(load_bias, phdrs, phnum, map_base_u, map_len) };
    if dyn_.is_null() {
        unsafe {
            munmap(map_base.cast(), map_len);
            free(file.cast());
            free(mod_mem.cast());
        }
        set_dlerror_locked(Some(c"dlopen: missing PT_DYNAMIC"));
        return None;
    }
    m.dyn_addr = dyn_;

    let strtab_off = unsafe { dyn_lookup(dyn_, DT_STRTAB, map_base_u, map_len) } as usize;
    let symtab_off = unsafe { dyn_lookup(dyn_, DT_SYMTAB, map_base_u, map_len) } as usize;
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
    m.symcount = unsafe { count_symtab(dyn_, load_bias, map_base_u, map_len) };
    // Clamp symbol count so `symtab + i` stays inside the mapping.
    if !m.symtab.is_null() {
        let sym_sz = core::mem::size_of::<Elf64Sym>().max(1);
        let sym_addr = m.symtab as usize;
        let map_end = map_base_u.saturating_add(map_len);
        let max_from_end = map_end.saturating_sub(sym_addr) / sym_sz;
        if !ptr_in_map(sym_addr, map_base_u, map_len, sym_sz) {
            unsafe {
                munmap(map_base.cast(), map_len);
                free(file.cast());
                free(mod_mem.cast());
            }
            set_dlerror_locked(Some(c"dlopen: bad DT_SYMTAB"));
            return None;
        }
        // No hash table: iterate only symbols that fit in the mapping (replaces
        // the previous magic 4096 fallback that could read past the image).
        if m.symcount == 0 {
            m.symcount = max_from_end;
        } else {
            m.symcount = m.symcount.min(max_from_end);
        }
    }
    // Bound strtab walks to the mapped remainder (needed for DT_NEEDED names
    // even when DT_SYMTAB is absent).
    if !m.strtab.is_null() {
        let s = m.strtab as usize;
        if s >= map_base_u {
            m.strtab_len = map_base_u.saturating_add(map_len).saturating_sub(s);
        }
    }
    // `DT_RPATH` / `DT_RUNPATH` are strtab offsets (like `DT_NEEDED` names).
    let rpath_off = unsafe { dyn_lookup(dyn_, DT_RPATH, map_base_u, map_len) };
    if rpath_off > 0
        && rpath_off <= u32::MAX as u64
        && let Some(bytes) = unsafe { sym_name_bytes(m, rpath_off as u32) }
    {
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        m.rpath = ptr;
        m.rpath_len = len;
    }
    let runpath_off = unsafe { dyn_lookup(dyn_, DT_RUNPATH, map_base_u, map_len) };
    if runpath_off > 0
        && runpath_off <= u32::MAX as u64
        && let Some(bytes) = unsafe { sym_name_bytes(m, runpath_off as u32) }
    {
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        m.runpath = ptr;
        m.runpath_len = len;
    }
    let gnu = unsafe { dyn_lookup(dyn_, DT_GNU_HASH, map_base_u, map_len) } as usize;
    m.gnu_hash = if gnu == 0 {
        null()
    } else {
        (load_bias + gnu) as *const u32
    };
    let hash = unsafe { dyn_lookup(dyn_, DT_HASH, map_base_u, map_len) } as usize;
    m.sysv_hash = if hash == 0 {
        null()
    } else {
        (load_bias + hash) as *const u32
    };
    // Symbol versioning (optional). Tables outside the mapping are ignored, which makes
    // versioned lookups behave as for an unversioned object rather than reading out of bounds.
    let versym = unsafe { dyn_lookup(dyn_, DT_VERSYM, map_base_u, map_len) } as usize;
    if versym != 0
        && ptr_in_map(
            load_bias.wrapping_add(versym),
            map_base_u,
            map_len,
            m.symcount.saturating_mul(2),
        )
    {
        m.versym = load_bias.wrapping_add(versym) as *const u16;
    }
    let verdef = unsafe { dyn_lookup(dyn_, DT_VERDEF, map_base_u, map_len) } as usize;
    let verdef_num = unsafe { dyn_lookup(dyn_, DT_VERDEFNUM, map_base_u, map_len) } as usize;
    if verdef != 0
        && verdef_num != 0
        && ptr_in_map(
            load_bias.wrapping_add(verdef),
            map_base_u,
            map_len,
            VERDEF_SIZE,
        )
    {
        m.verdef = load_bias.wrapping_add(verdef) as *const u8;
        m.verdef_num = verdef_num;
    }
    m.lmid = CURRENT_LMID.load(Ordering::Acquire);

    let ptr_sz = core::mem::size_of::<usize>();
    let init = unsafe { dyn_lookup(dyn_, DT_INIT, map_base_u, map_len) } as usize;
    if init != 0 {
        let init_addr = load_bias.wrapping_add(init);
        if !addr_in_executable_load(m, init_addr) {
            unsafe {
                munmap(map_base.cast(), map_len);
                free(file.cast());
                free(mod_mem.cast());
            }
            set_dlerror_locked(Some(c"dlopen: bad DT_INIT"));
            return None;
        }
        m.init_fn =
            Some(unsafe { core::mem::transmute::<usize, unsafe extern "C" fn()>(init_addr) });
    }
    let init_array = unsafe { dyn_lookup(dyn_, DT_INIT_ARRAY, map_base_u, map_len) } as usize;
    let init_arraysz = unsafe { dyn_lookup(dyn_, DT_INIT_ARRAYSZ, map_base_u, map_len) } as usize;
    if init_array != 0 && init_arraysz != 0 {
        let Some(arr_base) = load_bias.checked_add(init_array) else {
            unsafe {
                munmap(map_base.cast(), map_len);
                free(file.cast());
                free(mod_mem.cast());
            }
            set_dlerror_locked(Some(c"dlopen: bad DT_INIT_ARRAY"));
            return None;
        };
        if !init_arraysz.is_multiple_of(ptr_sz)
            || !ptr_in_map(arr_base, map_base_u, map_len, init_arraysz)
        {
            unsafe {
                munmap(map_base.cast(), map_len);
                free(file.cast());
                free(mod_mem.cast());
            }
            set_dlerror_locked(Some(c"dlopen: bad DT_INIT_ARRAY"));
            return None;
        }
        m.init_array = arr_base as *const usize;
        m.init_array_len = init_arraysz / ptr_sz;
    }
    let fini = unsafe { dyn_lookup(dyn_, DT_FINI, map_base_u, map_len) } as usize;
    if fini != 0 {
        let fini_addr = load_bias.wrapping_add(fini);
        if !addr_in_executable_load(m, fini_addr) {
            unsafe {
                munmap(map_base.cast(), map_len);
                free(file.cast());
                free(mod_mem.cast());
            }
            set_dlerror_locked(Some(c"dlopen: bad DT_FINI"));
            return None;
        }
        m.fini_fn =
            Some(unsafe { core::mem::transmute::<usize, unsafe extern "C" fn()>(fini_addr) });
    }
    let fini_array = unsafe { dyn_lookup(dyn_, DT_FINI_ARRAY, map_base_u, map_len) } as usize;
    let fini_arraysz = unsafe { dyn_lookup(dyn_, DT_FINI_ARRAYSZ, map_base_u, map_len) } as usize;
    if fini_array != 0 && fini_arraysz != 0 {
        let Some(arr_base) = load_bias.checked_add(fini_array) else {
            unsafe {
                munmap(map_base.cast(), map_len);
                free(file.cast());
                free(mod_mem.cast());
            }
            set_dlerror_locked(Some(c"dlopen: bad DT_FINI_ARRAY"));
            return None;
        };
        if !fini_arraysz.is_multiple_of(ptr_sz)
            || !ptr_in_map(arr_base, map_base_u, map_len, fini_arraysz)
        {
            unsafe {
                munmap(map_base.cast(), map_len);
                free(file.cast());
                free(mod_mem.cast());
            }
            set_dlerror_locked(Some(c"dlopen: bad DT_FINI_ARRAY"));
            return None;
        }
        m.fini_array = arr_base as *const usize;
        m.fini_array_len = fini_arraysz / ptr_sz;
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
        // Drop the published slot; do not bump `MODULE_TLS_EPOCH` on failure.
        module_store(modid, null_mut());
        // SAFETY: failure path owns map/file/mod_mem allocations; shrink walks
        // the module table under the caller's `DL_LOCK`. Free any TLSDESC args
        // installed by a partially-applied reloc before releasing `mod_mem`.
        // Release DT_NEEDED refs first so orphaned deps are not leaked.
        unsafe {
            shrink_module_count_if_tail(modid);
            // Abort path: dependencies are not yet constructed, so unload them
            // under the lock without running fini (none have `init_done`).
            abort_release_needed(mod_mem);
            let modref = &mut *mod_mem;
            for i in 0..modref.tlsdesc_count.min(MAX_TLSDESC_ARGS) {
                let p = modref.tlsdesc_args[i];
                if !p.is_null() {
                    free(p.cast());
                    modref.tlsdesc_args[i] = null_mut();
                }
            }
            modref.tlsdesc_count = 0;
            free_module_tls_image(mod_mem);
            munmap(map_base.cast(), map_len);
            free(file.cast());
            free(mod_mem.cast());
        }
        set_dlerror_locked(Some(msg));
    };

    // Publish before dep load / reloc so cross-module lookups see this object.
    // `MODULE_TLS_EPOCH` is bumped only on a fully successful load.
    module_store(modid, mod_mem);

    // Load DT_NEEDED dependencies before applying relocations (still under `DL_LOCK`).
    // Mirror `dyn_lookup`: every entry must sit in-map; names use bounded strtab walks.
    if !m.strtab.is_null() {
        let mut d = dyn_;
        let mut saw_null = false;
        for _ in 0..4096 {
            if !ptr_in_map(
                d as usize,
                map_base_u,
                map_len,
                core::mem::size_of::<Elf64Dyn>(),
            ) {
                module_store(modid, null_mut());
                abort_load(
                    modid,
                    map_base,
                    map_len,
                    file,
                    mod_mem,
                    c"dlopen: bad DT_NEEDED dynamic section",
                );
                return None;
            }
            let ent = unsafe { *d };
            if ent.d_tag == DT_NULL {
                saw_null = true;
                break;
            }
            if ent.d_tag == DT_NEEDED {
                if ent.d_val > u32::MAX as u64 {
                    module_store(modid, null_mut());
                    abort_load(
                        modid,
                        map_base,
                        map_len,
                        file,
                        mod_mem,
                        c"dlopen: bad DT_NEEDED name",
                    );
                    return None;
                }
                let Some(name) = (unsafe { sym_name_bytes(m, ent.d_val as u32) }) else {
                    module_store(modid, null_mut());
                    abort_load(
                        modid,
                        map_base,
                        map_len,
                        file,
                        mod_mem,
                        c"dlopen: bad DT_NEEDED name",
                    );
                    return None;
                };
                if !name.is_empty() && !soname_provided_by_libc(name) {
                    let dep = if let Some(existing) = find_loaded(name) {
                        // SAFETY: `existing` is live under `DL_LOCK` with refcount > 0.
                        unsafe { (*existing).refcount += 1 };
                        existing.cast()
                    } else {
                        // Honor this object's DT_RPATH/DT_RUNPATH/$ORIGIN.
                        // Use `mod_mem` so `m`'s mutable borrow is not held across
                        // the recursive load (which may allocate new modules).
                        resolve_and_load_library_from(name, RTLD_GLOBAL, Some(mod_mem))
                    };
                    if dep.is_null() {
                        module_store(modid, null_mut());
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
                    let dep_m = dep.cast::<DlModule>();
                    if m.needed_count >= MAX_NEEDED {
                        // SAFETY: drop the reference we just took before aborting.
                        // Deps here are not yet constructed (inits run after load).
                        unsafe {
                            if (*dep_m).refcount > 0 {
                                (*dep_m).refcount -= 1;
                                if (*dep_m).refcount == 0 {
                                    let dep_id = (*dep_m).modid;
                                    if dep_id < MAX_MODULES && module_load(dep_id) == dep_m {
                                        module_store(dep_id, null_mut());
                                    }
                                    if !(*dep_m).init_done {
                                        let mut nested = [null_mut::<DlModule>(); MAX_MODULES];
                                        let mut nested_n = 0usize;
                                        unload_module(dep_m, &mut nested, &mut nested_n);
                                        for &d2 in nested.iter().take(nested_n) {
                                            if !d2.is_null() && !(*d2).init_done {
                                                let mut n3 = [null_mut::<DlModule>(); MAX_MODULES];
                                                let mut n3n = 0usize;
                                                unload_module(d2, &mut n3, &mut n3n);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        module_store(modid, null_mut());
                        abort_load(
                            modid,
                            map_base,
                            map_len,
                            file,
                            mod_mem,
                            c"dlopen: too many DT_NEEDED dependencies",
                        );
                        return None;
                    }
                    m.needed[m.needed_count] = dep_m;
                    m.needed_count += 1;
                }
            }
            d = unsafe { d.add(1) };
        }
        if !saw_null {
            module_store(modid, null_mut());
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: unterminated dynamic section",
            );
            return None;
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
            module_store(modid, null_mut());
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

    let rela_entsz = core::mem::size_of::<Elf64Rela>();
    let rela = unsafe { dyn_lookup(dyn_, DT_RELA, map_base_u, map_len) } as usize;
    let relasz = unsafe { dyn_lookup(dyn_, DT_RELASZ, map_base_u, map_len) } as usize;
    if rela != 0 && relasz != 0 {
        let Some(rela_base) = load_bias.checked_add(rela) else {
            module_store(modid, null_mut());
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: bad DT_RELA",
            );
            return None;
        };
        if !relasz.is_multiple_of(rela_entsz) || !ptr_in_map(rela_base, map_base_u, map_len, relasz)
        {
            module_store(modid, null_mut());
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: bad DT_RELA",
            );
            return None;
        }
        let count = relasz / rela_entsz;
        if !unsafe { apply_rela(m, rela_base as *const Elf64Rela, count) } {
            module_store(modid, null_mut());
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
    let jmprel = unsafe { dyn_lookup(dyn_, DT_JMPREL, map_base_u, map_len) } as usize;
    let pltrelsz = unsafe { dyn_lookup(dyn_, DT_PLTRELSZ, map_base_u, map_len) } as usize;
    if jmprel != 0 && pltrelsz != 0 {
        let Some(jmp_base) = load_bias.checked_add(jmprel) else {
            module_store(modid, null_mut());
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: bad DT_JMPREL",
            );
            return None;
        };
        if !pltrelsz.is_multiple_of(rela_entsz)
            || !ptr_in_map(jmp_base, map_base_u, map_len, pltrelsz)
        {
            module_store(modid, null_mut());
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: bad DT_JMPREL",
            );
            return None;
        }
        let count = pltrelsz / rela_entsz;
        if !unsafe { apply_rela(m, jmp_base as *const Elf64Rela, count) } {
            // Typically an undefined PLT symbol under `RTLD_NOW`; include the
            // object basename so tests like `errmsg1` can match the path.
            let mut msg = [0u8; 480];
            let mut n = path_basename_copy(path, &mut msg);
            let suffix = b": cannot load shared object";
            let s = suffix.len().min(msg.len().saturating_sub(n));
            msg[n..n + s].copy_from_slice(&suffix[..s]);
            n += s;
            module_store(modid, null_mut());
            // Free resources then publish the path-qualified error.
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: unsupported plt relocation",
            );
            set_dlerror_buf_locked(&msg[..n]);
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
            module_store(modid, null_mut());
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

    // Apply `PT_GNU_RELRO` (glibc `_dl_protect_relro`): start and end rounded
    // down so partial pages that still need write stay writable.
    for i in 0..phnum {
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type != PT_GNU_RELRO || ph.p_memsz == 0 {
            continue;
        }
        let start = align_down(load_bias + ph.p_vaddr as usize, PAGE);
        let end = align_down(load_bias + ph.p_vaddr as usize + ph.p_memsz as usize, PAGE);
        if end > start && unsafe { mprotect(start as *mut c_void, end - start, PROT_READ) } != 0 {
            module_store(modid, null_mut());
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: RELRO mprotect failed",
            );
            return None;
        }
    }

    // Snapshot relocated `.tdata` out of the DSO map so `dlclose` can `munmap`
    // while lock-free TLS init still has a stable, relocated template.
    if m.tls_filesz > 0 && !m.tls_image.is_null() {
        // Re-validate immediately before the copy (reloc may have run).
        if !ptr_in_map(m.tls_image as usize, map_base_u, map_len, m.tls_filesz) {
            module_store(modid, null_mut());
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: bad PT_TLS image",
            );
            return None;
        }
        let owned = malloc(m.tls_filesz).cast::<u8>();
        if owned.is_null() {
            module_store(modid, null_mut());
            abort_load(
                modid,
                map_base,
                map_len,
                file,
                mod_mem,
                c"dlopen: out of memory",
            );
            return None;
        }
        // SAFETY: TLS image is in-map and relocated; `owned` is a fresh `malloc`.
        unsafe {
            core::ptr::copy_nonoverlapping(m.tls_image, owned, m.tls_filesz);
        }
        m.tls_image_owned = owned;
        m.tls_image = owned;
    }

    // Invalidate this slot's per-thread TLS before eager alloc so a recycled
    // modid cannot keep a previous object's DTV block.
    MODULE_TLS_EPOCH[modid].fetch_add(1, Ordering::AcqRel);
    // Allocate TLS for the calling thread eagerly so constructors see initialized TLS.
    // Constructors themselves run after `DL_LOCK` is released (see `open_candidate`).
    if m.tls_memsz > 0 {
        let _ = unsafe { module_tls_block(modid) };
    }
    unsafe { free(file.cast()) };
    // SAFETY: `DL_LOCK` held; `mod_mem` is the fully loaded, not yet linked module.
    unsafe { link_map_append(mod_mem) };
    Some(mod_mem)
}

/// Picks a free `MODULES` slot under `DL_LOCK` (recycle gaps, else grow the high-water mark).
fn alloc_module_id() -> Option<usize> {
    let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
    // SAFETY: caller holds `DL_LOCK`; scan published slots for a recycled hole.
    for id in 2..count {
        if module_load(id).is_null() {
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
        if !module_load(last).is_null() {
            break;
        }
        count = last;
    }
    MODULE_COUNT.store(count, Ordering::Release);
}

/// Exact soname match for a libc-provided DSO: `prefix` or `prefix.` + version digits.
fn soname_is_libc_provided(name: &[u8], base: &[u8]) -> bool {
    if name == base {
        return true;
    }
    let Some(rest) = name.strip_prefix(base) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(b".") else {
        return false;
    };
    !rest.is_empty() && rest.iter().all(|b| b.is_ascii_digit() || *b == b'.')
}

fn ld_interpreter_soname(name: &[u8]) -> bool {
    let rest = if let Some(r) = name.strip_prefix(b"ld-linux") {
        r
    } else if let Some(r) = name.strip_prefix(b"ld-musl") {
        r
    } else {
        return false;
    };
    rest.iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

/// Sonames satisfied by this libc image itself (skip recursive `dlopen`).
/// Exact `libfoo.so` / `libfoo.so.<digits>` only — not prefix matches like `libc.so.evil`.
fn soname_provided_by_libc(name: &[u8]) -> bool {
    soname_is_libc_provided(name, b"libc.so")
        || soname_is_libc_provided(name, b"libm.so")
        || soname_is_libc_provided(name, b"libpthread.so")
        || soname_is_libc_provided(name, b"libdl.so")
        || soname_is_libc_provided(name, b"librt.so")
        || soname_is_libc_provided(name, b"libresolv.so")
        || soname_is_libc_provided(name, b"libutil.so")
        || soname_is_libc_provided(name, b"libanl.so")
        || soname_is_libc_provided(name, b"libcrypt.so")
        || soname_is_libc_provided(name, b"libBrokenLocale.so")
        || ld_interpreter_soname(name)
        || name == b"linux-vdso.so.1"
        || name == b"linux-gate.so.1"
}

/// Caller must hold [`DL_LOCK`]. Resolves a bare or absolute library path and
/// loads it, optionally consulting `parent`'s `DT_RPATH` / `DT_RUNPATH` and
/// resolving `$ORIGIN` relative to that object.
///
/// `parent` must be a live module under [`DL_LOCK`] when `Some`.
fn resolve_and_load_library_from(
    name: &[u8],
    flags: c_int,
    parent: Option<*const DlModule>,
) -> *mut c_void {
    if name.contains(&b'/') {
        // Absolute paths are fine under secure-exec; cwd-relative are not.
        if !name.starts_with(b"/") && crate::secure::is_secure_execution() {
            set_dlerror_locked(Some(
                c"dlopen: relative path refused under secure execution",
            ));
            return null_mut();
        }
        return open_candidate_under_lock(name, flags);
    }
    try_library_search_paths(name, flags, parent)
}

/// Writes the directory of the running executable (with a trailing `/`) into
/// `out` and returns its length, or `0` when it cannot be determined.
fn executable_dir(out: &mut [u8; MAX_PATH]) -> usize {
    // SAFETY: `out` has `MAX_PATH` writable bytes; one is reserved so the result
    // can never fill the buffer.
    let n = unsafe {
        crate::unistd::readlink(
            c"/proc/self/exe".as_ptr(),
            out.as_mut_ptr().cast(),
            MAX_PATH - 1,
        )
    };
    if n <= 0 {
        return 0;
    }
    let mut len = n as usize;
    while len > 0 && out[len - 1] != b'/' {
        len -= 1;
    }
    len
}

/// Expands a leading `$ORIGIN` / `${ORIGIN}` token of `path` into `out`, using
/// `origin_dir` (directory of the object that owns the tag, with trailing `/`)
/// when non-empty; otherwise the executable directory.
///
/// Returns `Ok(None)` when `path` has no such token (use it as given), or the
/// length of the expanded path in `out`. The token is refused under secure
/// execution, where object locations are not trusted (glibc behaviour).
fn expand_origin_with(
    path: &[u8],
    origin_dir: &[u8],
    out: &mut [u8; MAX_PATH],
) -> Result<Option<usize>, &'static CStr> {
    let rest = if let Some(r) = path.strip_prefix(b"$ORIGIN") {
        r
    } else if let Some(r) = path.strip_prefix(b"${ORIGIN}") {
        r
    } else {
        return Ok(None);
    };
    // Only a whole path component is the token (`$ORIGINAL/...` is a literal name).
    if !rest.is_empty() && rest[0] != b'/' {
        return Ok(None);
    }
    if crate::secure::is_secure_execution() {
        return Err(c"dlopen: $ORIGIN refused under secure execution");
    }
    let dir_len = if !origin_dir.is_empty() {
        let n = origin_dir.len().min(MAX_PATH);
        out[..n].copy_from_slice(&origin_dir[..n]);
        n
    } else {
        executable_dir(out)
    };
    if dir_len == 0 {
        return Err(c"dlopen: cannot determine $ORIGIN");
    }
    // Keep the root directory's own slash; otherwise `rest` supplies it.
    let base = if dir_len == 1 { 0 } else { dir_len - 1 };
    let total = base + rest.len();
    if total >= MAX_PATH {
        return Err(c"dlopen: path too long");
    }
    out[base..total].copy_from_slice(rest);
    out[total] = 0;
    // Refuse `..` components in the expansion (e.g. `$ORIGIN/../../../etc`).
    // Secure execution already rejects `$ORIGIN` entirely; this closes the
    // non-secure escape that would otherwise climb out of the object dir.
    if path_has_dotdot_component(&out[..total]) {
        return Err(c"dlopen: $ORIGIN path must not contain ..");
    }
    Ok(Some(total))
}

/// True when any `/`-separated component of `path` is `..`.
fn path_has_dotdot_component(path: &[u8]) -> bool {
    for comp in path.split(|&b| b == b'/') {
        if comp == b".." {
            return true;
        }
    }
    false
}

/// Expands `$ORIGIN` relative to the running executable (top-level `dlopen`).
fn expand_origin(path: &[u8], out: &mut [u8; MAX_PATH]) -> Result<Option<usize>, &'static CStr> {
    expand_origin_with(path, &[], out)
}

/// Directory portion of a module path, including a trailing `/` (or empty).
fn module_origin_dir(path: &[u8; MAX_PATH]) -> &[u8] {
    let mut end = 0usize;
    while end < MAX_PATH && path[end] != 0 {
        end += 1;
    }
    let bytes = &path[..end];
    let mut slash = end;
    while slash > 0 {
        slash -= 1;
        if bytes[slash] == b'/' {
            return &bytes[..=slash];
        }
    }
    &[]
}

/// Tries each colon-separated directory in `list`, expanding `$ORIGIN` with
/// `origin_dir`. Empty components are skipped (never cwd).
fn try_colon_search_paths(
    list: &[u8],
    origin_dir: &[u8],
    soname: &[u8],
    flags: c_int,
) -> *mut c_void {
    for dir in list.split(|&b| b == b':') {
        if dir.is_empty() {
            continue;
        }
        let mut expanded = [0u8; MAX_PATH];
        let dir_bytes = match expand_origin_with(dir, origin_dir, &mut expanded) {
            Ok(Some(n)) => &expanded[..n],
            Ok(None) => dir,
            Err(_) => continue,
        };
        // glibc: under AT_SECURE / setxid, only absolute rpath/runpath dirs
        // are searched — relative components (`.`, `lib`, …) would load from cwd.
        if crate::secure::is_secure_execution() && !dir_bytes.starts_with(b"/") {
            continue;
        }
        if let Some(h) = try_dir_soname(dir_bytes, soname, flags) {
            return h;
        }
    }
    null_mut()
}

fn try_library_search_paths(
    soname: &[u8],
    flags: c_int,
    parent: Option<*const DlModule>,
) -> *mut c_void {
    let (parent_rpath, parent_runpath, parent_origin) = if let Some(p) = parent {
        // SAFETY: `parent` is a live module under `DL_LOCK`.
        let m = unsafe { &*p };
        let rpath = if m.rpath.is_null() || m.rpath_len == 0 {
            &[][..]
        } else {
            // SAFETY: `rpath`/`rpath_len` were taken from this module's strtab.
            unsafe { core::slice::from_raw_parts(m.rpath, m.rpath_len) }
        };
        let runpath = if m.runpath.is_null() || m.runpath_len == 0 {
            &[][..]
        } else {
            // SAFETY: `runpath`/`runpath_len` were taken from this module's strtab.
            unsafe { core::slice::from_raw_parts(m.runpath, m.runpath_len) }
        };
        (rpath, runpath, module_origin_dir(&m.path))
    } else {
        (&[][..], &[][..], &[][..])
    };

    // glibc: DT_RPATH is used only when DT_RUNPATH is absent; both resolve
    // `$ORIGIN` relative to the object that carries the tag.
    if parent_runpath.is_empty() && !parent_rpath.is_empty() {
        let h = try_colon_search_paths(parent_rpath, parent_origin, soname, flags);
        if !h.is_null() {
            return h;
        }
    }

    // Top-level bare `dlopen` may search the executable directory (glibc
    // `$ORIGIN` of the main program). Do NOT search a DT_NEEDED parent's
    // directory unless `$ORIGIN` appears in that object's RPATH/RUNPATH
    // (already handled by `try_colon_search_paths`) — a writable plugin
    // directory must not supply `libcrypto.so.*` ahead of system paths.
    if parent.is_none() && !crate::secure::is_secure_execution() {
        let mut origin = [0u8; MAX_PATH];
        let origin_len = executable_dir(&mut origin);
        if origin_len > 0 && origin_len + soname.len() < MAX_PATH {
            let mut cand = [0u8; MAX_PATH];
            cand[..origin_len].copy_from_slice(&origin[..origin_len]);
            cand[origin_len..origin_len + soname.len()].copy_from_slice(soname);
            let h = open_candidate_under_lock(&cand[..origin_len + soname.len()], flags);
            if !h.is_null() {
                return h;
            }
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

    // DT_RUNPATH after LD_LIBRARY_PATH (glibc).
    if !parent_runpath.is_empty() {
        let h = try_colon_search_paths(parent_runpath, parent_origin, soname, flags);
        if !h.is_null() {
            return h;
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

/// Takes another reference on an already-loaded module and applies the
/// persistent flags of the new `dlopen` (`RTLD_GLOBAL` promotes, `RTLD_NODELETE`
/// pins; both are sticky exactly as in glibc).
///
/// # Safety
///
/// Caller holds `DL_LOCK`; `m` is a live module.
unsafe fn reopen_existing(m: *mut DlModule, flags: c_int) {
    // SAFETY: per the function contract.
    unsafe {
        (*m).refcount += 1;
        if (flags & RTLD_GLOBAL) != 0 {
            (*m).global = true;
        }
        if (flags & RTLD_NODELETE) != 0 {
            (*m).nodelete = true;
        }
    }
}

/// Runs [`load_elf`] with the object-local `dlopen` flags visible to it.
///
/// # Safety
///
/// Caller holds `DL_LOCK`; `path` is NUL-terminated.
unsafe fn load_elf_with_flags(path: *const c_char, flags: c_int) -> Option<*mut DlModule> {
    CURRENT_FLAGS.store(flags, Ordering::Release);
    // SAFETY: forwarded contract.
    let m = unsafe { load_elf(path, (flags & RTLD_GLOBAL) != 0) };
    CURRENT_FLAGS.store(0, Ordering::Release);
    m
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
        // SAFETY: `DL_LOCK` held by the caller; `existing` is a live module.
        unsafe { reopen_existing(existing, flags) };
        set_dlerror_locked(None);
        return existing.cast();
    }
    if (flags & RTLD_NOLOAD) != 0 {
        set_dlerror_locked(Some(c"dlopen: shared object not loaded"));
        return null_mut();
    }
    match unsafe { load_elf_with_flags(buf.as_ptr().cast(), flags) } {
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
        let p = module_load(id);
        if p.is_null() {
            continue;
        }
        let m = unsafe { &*p };
        // Skip modules whose last live reference dropped; they stay mapped only
        // until `unload_module` finishes and must not be re-handed out.
        if m.refcount == 0 {
            continue;
        }
        // Namespaces are independent: the same object loads once per link-map.
        if m.lmid != CURRENT_LMID.load(Ordering::Acquire) {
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
    m.strtab_len = str_sz;
    m.symcount = sym_sz / core::mem::size_of::<Elf64Sym>();
    m.map_base = null_mut();
    m.map_len = 0;
    true
}

/// Registers the main executable as module id 1 so `dlsym` on the main handle /
/// `RTLD_DEFAULT` can resolve exported symbols (e.g. `main`).
fn ensure_main_module() {
    // SAFETY: MODULES[1] is published once and never freed.
    if !module_load(1).is_null() || MAIN_MODULE_GATE.load(Ordering::Acquire) == 2 {
        return;
    }
    loop {
        match MAIN_MODULE_GATE.compare_exchange_weak(0, 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                MAIN_MODULE_OWNER.store(crate::unistd::gettid(), Ordering::Release);
                break;
            }
            Err(2) => return,
            Err(1) => {
                // Re-entry from the thread doing the initialisation (for example an
                // interposed `malloc` that calls `dlsym` while we allocate) must not spin
                // on a gate only it can open.
                if MAIN_MODULE_OWNER.load(Ordering::Acquire) == crate::unistd::gettid() {
                    return;
                }
                while MAIN_MODULE_GATE.load(Ordering::Acquire) == 1 {
                    hint::spin_loop();
                }
                return;
            }
            Err(_) => continue,
        }
    }
    if !module_load(1).is_null() {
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
    // `0` is a valid static-TLS offset; unused maps must use `NO_TLS_OFFSET` (-1).
    m.link.l_tls_offset = -1;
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
        m.phdr = phdrs;
        m.phnum = phnum;
        if let Some((map_start, map_end, eh)) = phdr_map_range_and_eh(load_bias, phdrs, phnum) {
            m.map_base = map_start as *mut u8;
            m.map_len = map_end.saturating_sub(map_start);
            m.eh_frame = eh;
        }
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
        // Main executable has no single contiguous map; use a wide window so
        // `dyn_lookup` still fails closed on pointer wrap rather than OOB walk.
        const MAIN_DYN_WINDOW: usize = usize::MAX / 4;
        let dyn_ = unsafe { find_dynamic(load_bias, phdrs, phnum, 0, MAIN_DYN_WINDOW) };
        if !dyn_.is_null() {
            let strtab = unsafe { dyn_lookup(dyn_, DT_STRTAB, 0, MAIN_DYN_WINDOW) } as usize;
            let symtab = unsafe { dyn_lookup(dyn_, DT_SYMTAB, 0, MAIN_DYN_WINDOW) } as usize;
            let gnu = unsafe { dyn_lookup(dyn_, DT_GNU_HASH, 0, MAIN_DYN_WINDOW) } as usize;
            let hash = unsafe { dyn_lookup(dyn_, DT_HASH, 0, MAIN_DYN_WINDOW) } as usize;
            m.strtab = dyn_ptr(strtab, phdr_addr, load_bias);
            m.symtab = dyn_ptr(symtab, phdr_addr, load_bias);
            m.gnu_hash = dyn_ptr(gnu, phdr_addr, load_bias);
            m.sysv_hash = dyn_ptr(hash, phdr_addr, load_bias);
            // Main image has no single contiguous `map_len`; cap by a large but
            // finite bound so corrupt hash metadata cannot force unbounded work.
            const MAIN_SYM_CAP: usize = 1 << 20;
            if !m.sysv_hash.is_null() {
                // SAFETY: SysV hash is mapped with the executable.
                m.symcount = (unsafe { *m.sysv_hash.add(1) } as usize).min(MAIN_SYM_CAP);
            } else if !m.gnu_hash.is_null() {
                // Use a synthetic window around the hash pointer for bounds checks.
                let base = m.gnu_hash as usize;
                m.symcount = unsafe { gnu_hash_symcount(m.gnu_hash, base, MAIN_SYM_CAP * 16) }
                    .min(MAIN_SYM_CAP);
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
    module_store(1, mod_mem);
    MAIN_MODULE_GATE.store(2, Ordering::Release);
    MODULE_TLS_EPOCH[1].fetch_add(1, Ordering::AcqRel);
    if m.tls_memsz > 0 {
        let _ = unsafe { module_tls_block(1) };
    }
}

/// Searches the global scope of namespace `lmid` (plus the main program) for `name`,
/// requiring definition version `version` when given.
fn search_global_symbol(name: &[u8], version: Option<&[u8]>, lmid: usize) -> Option<*mut c_void> {
    ensure_main_module();
    let _g = DL_LOCK.lock();
    let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
    for id in 1..count {
        let p = module_load(id);
        if p.is_null() {
            continue;
        }
        let other = unsafe { &*p };
        if other.refcount == 0 || !other.global {
            continue;
        }
        if other.lmid != lmid && id != 1 {
            continue;
        }
        if let Some(addr) = unsafe { lookup_symbol_versioned(other, name, version) } {
            return Some(addr);
        }
    }
    None
}

/// Link-map namespace of the object containing code address `addr` (`0` when unknown).
fn lmid_for_addr(addr: *const c_void) -> usize {
    let _g = DL_LOCK.lock();
    module_id_for_addr(addr).map_or(0, |id| {
        let p = module_load(id);
        if p.is_null() {
            0
        } else {
            // SAFETY: module slot is live while `DL_LOCK` is held.
            unsafe { (*p).lmid }
        }
    })
}

/// Locate the module id that contains `addr` (best-effort map range match).
/// Takes a loader reference on the module whose mapping contains `addr` and
/// returns its handle, or null when `addr` is not inside a dynamically loaded
/// object (main program, static image, unknown address).
///
/// Used by `__cxa_thread_atexit_impl` so `dlclose` cannot unmap code that a
/// pending thread-exit destructor still has to run. Release with
/// [`module_unpin`].
pub(crate) fn module_pin_for_addr(addr: *const c_void) -> *mut c_void {
    let _g = DL_LOCK.lock();
    let Some(id) = module_id_for_addr(addr) else {
        return null_mut();
    };
    let p = module_load(id);
    if p.is_null() {
        return null_mut();
    }
    // SAFETY: slot is live under `DL_LOCK`.
    unsafe {
        if (*p).refcount == 0 || (*p).unloaded {
            return null_mut();
        }
        (*p).refcount += 1;
    }
    p.cast()
}

/// Drops a reference taken by [`module_pin_for_addr`]; a null handle is a no-op.
/// When this was the last reference the module is finalised and unmapped.
pub(crate) fn module_unpin(handle: *mut c_void) {
    if !handle.is_null() {
        let _ = dlclose(handle);
    }
}

fn module_id_for_addr(addr: *const c_void) -> Option<usize> {
    let addr_u = addr as usize;
    let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
    for id in 1..count {
        let p = module_load(id);
        if p.is_null() {
            continue;
        }
        // SAFETY: module slot is live under `DL_LOCK` (caller must hold it).
        let m = unsafe { &*p };
        if m.map_base.is_null() || m.map_len == 0 {
            continue;
        }
        let base = m.map_base as usize;
        if addr_u >= base && addr_u < base + m.map_len {
            return Some(id);
        }
    }
    None
}

/// `RTLD_NEXT`: first global definition in a module loaded after the caller's object.
fn search_next_symbol(
    name: &[u8],
    version: Option<&[u8]>,
    caller: *const c_void,
) -> Option<*mut c_void> {
    ensure_main_module();
    let _g = DL_LOCK.lock();
    let after_id = module_id_for_addr(caller).unwrap_or(1);
    let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
    for id in (after_id + 1)..count {
        let p = module_load(id);
        if p.is_null() {
            continue;
        }
        let other = unsafe { &*p };
        if other.refcount == 0 || other.unloaded {
            continue;
        }
        if let Some(addr) = unsafe { lookup_symbol_versioned(other, name, version) } {
            return Some(addr);
        }
    }
    None
}

/// `RTLD_NEXT` inside a statically linked image.
///
/// A static executable has no `PT_DYNAMIC`, so the module table cannot see its symbols. The
/// linker's own view of them is the executable's `.symtab`, which is mapped read-only from
/// `/proc/self/exe` and scanned in link order. The next definition is the first defined
/// global or weak definition of `name` that does not lie inside the caller's own symbol, which
/// is the definition `RTLD_NEXT` selects for a dynamically linked object.
///
/// Allocation-free: interposed allocators call `dlsym` from inside `malloc`.
/// For an interposable allocator function, writes its libc-private name
/// (`__libc_<name>`) into `buf` and returns it.
fn libc_allocator_alias<'a>(name: &[u8], buf: &'a mut [u8; 32]) -> Option<&'a [u8]> {
    const PREFIX: &[u8] = b"__libc_";
    const NAMES: [&[u8]; 8] = [
        b"malloc",
        b"free",
        b"calloc",
        b"realloc",
        b"posix_memalign",
        b"aligned_alloc",
        b"reallocarray",
        b"memalign",
    ];
    if !NAMES.contains(&name) {
        return None;
    }
    let total = PREFIX.len() + name.len();
    if total > buf.len() {
        return None;
    }
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    buf[PREFIX.len()..total].copy_from_slice(name);
    Some(&buf[..total])
}

fn search_static_next(name: &[u8], caller: *const c_void) -> Option<*mut c_void> {
    let (bias, _) = main_load_bias_and_execfn();
    let caller_off = (caller as usize).wrapping_sub(bias);
    // SAFETY: NUL-terminated literal path.
    let fd = unsafe {
        openat_raw(
            AT_FDCWD,
            c"/proc/self/exe".as_ptr(),
            O_RDONLY | O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return None;
    }
    let size = lseek(fd, 0, SEEK_END);
    let Ok(size) = usize::try_from(size) else {
        // SAFETY: `fd` is open and owned here.
        unsafe { close(fd) };
        return None;
    };
    // SAFETY: read-only private mapping of the whole executable; unmapped below.
    let base = unsafe { mmap(null_mut(), size, PROT_READ, MAP_PRIVATE, fd, 0) };
    // SAFETY: the mapping stays valid after the descriptor is closed.
    unsafe { close(fd) };
    if base == MAP_FAILED || base.is_null() {
        return None;
    }
    // SAFETY: `base` maps `size` readable bytes until the `munmap` below.
    let found = unsafe { scan_static_symtab(base.cast::<u8>(), size, name, caller_off, bias) };
    // SAFETY: `base`/`size` are exactly the mapping created above.
    unsafe { munmap(base, size) };
    found
}

/// Scans the `.symtab` of the ELF image mapped at `base` (`size` bytes) for `name`.
///
/// # Safety
///
/// `base` must be readable for `size` bytes.
unsafe fn scan_static_symtab(
    base: *const u8,
    size: usize,
    name: &[u8],
    caller_off: usize,
    bias: usize,
) -> Option<*mut c_void> {
    const SHN_ABS: u16 = 0xfff1;
    const STB_GLOBAL: u8 = 1;
    const STB_WEAK: u8 = 2;
    const STT_NOTYPE: u8 = 0;
    const STT_FUNC: u8 = 2;
    const STT_OBJECT: u8 = 1;

    // Returns `true` when `[off, off + len)` lies inside the mapping.
    let in_bounds = |off: usize, len: usize| off.checked_add(len).is_some_and(|end| end <= size);
    if !in_bounds(0, core::mem::size_of::<Elf64Ehdr>()) {
        return None;
    }
    // SAFETY: bounds checked above; `read_unaligned` tolerates any alignment.
    let eh = unsafe { core::ptr::read_unaligned(base.cast::<Elf64Ehdr>()) };
    if eh.e_ident[..4] != *b"\x7fELF" || eh.e_ident[4] != 2 {
        return None;
    }
    let shent = usize::from(eh.e_shentsize);
    let shnum = usize::from(eh.e_shnum);
    let shoff = eh.e_shoff as usize;
    if shent != core::mem::size_of::<Elf64Shdr>() || shnum == 0 {
        return None;
    }
    let sh_len = shnum.checked_mul(shent)?;
    if !in_bounds(shoff, sh_len) {
        return None;
    }
    let shdr = |i: usize| -> Elf64Shdr {
        // SAFETY: `i < shnum` and the whole table was bounds checked above.
        unsafe { core::ptr::read_unaligned(base.add(shoff + i * shent).cast::<Elf64Shdr>()) }
    };
    let symtab = (0..shnum).map(shdr).find(|s| s.sh_type == SHT_SYMTAB)?;
    let str_idx = usize::try_from(symtab.sh_link)
        .ok()
        .filter(|&i| i < shnum)?;
    let strtab = shdr(str_idx);
    if symtab.sh_entsize as usize != core::mem::size_of::<Elf64Sym>() {
        return None;
    }
    let sym_off = usize::try_from(symtab.sh_offset).ok()?;
    let sym_len = usize::try_from(symtab.sh_size).ok()?;
    let str_off = usize::try_from(strtab.sh_offset).ok()?;
    let str_len = usize::try_from(strtab.sh_size).ok()?;
    if !in_bounds(sym_off, sym_len) || !in_bounds(str_off, str_len) {
        return None;
    }
    let count = sym_len / core::mem::size_of::<Elf64Sym>();
    for i in 0..count {
        let off = sym_off + i * core::mem::size_of::<Elf64Sym>();
        // SAFETY: `off + sizeof(Elf64Sym)` lies inside the symbol table bounds checked above.
        let sym = unsafe { core::ptr::read_unaligned(base.add(off).cast::<Elf64Sym>()) };
        if sym.st_name == 0 || sym.st_shndx == 0 {
            continue;
        }
        let bind = sym.st_info >> 4;
        let kind = sym.st_info & 0xf;
        if (bind != STB_GLOBAL && bind != STB_WEAK)
            || !matches!(kind, STT_NOTYPE | STT_OBJECT | STT_FUNC)
        {
            continue;
        }
        let Ok(nm_rel) = usize::try_from(sym.st_name) else {
            continue;
        };
        let Some(nm_start) = str_off.checked_add(nm_rel) else {
            continue;
        };
        if !in_bounds(nm_start, name.len() + 1) {
            continue;
        }
        let nm_end = str_off + str_len;
        // SAFETY: `nm_start + name.len() + 1 <= size` was checked above.
        let candidate = unsafe { core::slice::from_raw_parts(base.add(nm_start), name.len() + 1) };
        if candidate[name.len()] != 0 || candidate[..name.len()] != *name {
            continue;
        }
        if nm_start + name.len() >= nm_end {
            continue;
        }
        let v = sym.st_value as usize;
        let len = (sym.st_size as usize).max(1);
        if caller_off >= v && caller_off - v < len {
            // The caller's own definition is not the "next" one.
            continue;
        }
        let addr = if sym.st_shndx == SHN_ABS {
            v
        } else {
            bias.wrapping_add(v)
        };
        return Some(addr as *mut c_void);
    }
    None
}

/// Return address of the C caller of `dlsym`.
///
/// Must be `#[inline(always)]` and invoked as the first work in `dlsym` so that, once
/// inlined, the architecture register / frame still identifies the external caller
/// (before any `bl`/`call` into helpers such as `cstr`).
#[inline(always)]
fn caller_return_address() -> *const c_void {
    let mut ra: *const c_void = null();
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: before any call, `x30` still holds the link address into `dlsym`.
        unsafe {
            core::arch::asm!(
                "mov {}, x30",
                out(reg) ra,
                options(nostack, preserves_flags, readonly)
            );
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: System V frame pointer; return address at `[rbp+8]` after standard prologue.
        // Purelibc builds with frame pointers for this path to remain reliable.
        unsafe {
            core::arch::asm!(
                "mov {}, qword ptr [rbp + 8]",
                out(reg) ra,
                options(nostack, preserves_flags, readonly)
            );
        }
    }
    ra
}

fn open_candidate(path: &[u8], flags: c_int, lmid: usize) -> *mut c_void {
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
    enum OpenOutcome {
        Existing(*mut DlModule),
        Fresh(*mut DlModule),
        Fail,
    }
    let outcome = {
        let _g = DL_LOCK.lock();
        // New modules (and their DT_NEEDED closure) join `lmid`; restored below.
        CURRENT_LMID.store(lmid, Ordering::Release);
        let outcome = if let Some(existing) = find_loaded(path) {
            // SAFETY: `DL_LOCK` held; `existing` is a live module.
            unsafe { reopen_existing(existing, flags) };
            set_dlerror_locked(None);
            OpenOutcome::Existing(existing)
        } else if (flags & RTLD_NOLOAD) != 0 {
            set_dlerror_locked(Some(c"dlopen: shared object not loaded"));
            OpenOutcome::Fail
        } else {
            match unsafe { load_elf_with_flags(buf.as_ptr().cast(), flags) } {
                Some(m) => {
                    set_dlerror_locked(None);
                    OpenOutcome::Fresh(m)
                }
                None => OpenOutcome::Fail,
            }
        };
        CURRENT_LMID.store(0, Ordering::Release);
        outcome
    };
    match outcome {
        OpenOutcome::Existing(m) => {
            // SAFETY: refcount pin; wait until constructors complete.
            unsafe { wait_module_init(m) };
            m.cast()
        }
        OpenOutcome::Fresh(m) => {
            // SAFETY: modules published; constructors must not hold `DL_LOCK`.
            unsafe { run_pending_inits() };
            m.cast()
        }
        OpenOutcome::Fail => null_mut(),
    }
}

/// Opens dynamic object (`dlopen(3)`).
///
/// # Safety
///
/// `filename` must be null or a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void {
    // SAFETY: forwarded with the caller's contract; `0` is the base namespace.
    unsafe { dlopen_in(filename, flags, 0) }
}

/// Opens dynamic object `filename` in link-map namespace `lmid` (`0` = base).
///
/// # Safety
///
/// `filename` must be null or a NUL-terminated string.
unsafe fn dlopen_in(filename: *const c_char, flags: c_int, lmid: usize) -> *mut c_void {
    if filename.is_null() {
        set_dlerror(None);
        return SELF_HANDLE as *mut c_void;
    }
    // SAFETY: `filename` is non-null and NUL-terminated per caller contract.
    let Some(path) = (unsafe { cstr(filename) }) else {
        set_dlerror(Some(c"dlopen: invalid filename"));
        return null_mut();
    };

    // `$ORIGIN/...` names a file relative to the executable's directory.
    let mut origin_buf = [0u8; MAX_PATH];
    let path = match expand_origin(path, &mut origin_buf) {
        Ok(None) => path,
        Ok(Some(n)) => &origin_buf[..n],
        Err(msg) => {
            set_dlerror(Some(msg));
            return null_mut();
        }
    };

    // A bare libc soname (`libc.so.6`, `libm.so.6`, ...) names this very image:
    // libc, libm, libpthread, ... are all linked into the program. Only bare
    // names qualify, so an explicit path to a different file is never hijacked.
    if !path.contains(&b'/') && soname_provided_by_libc(path) {
        set_dlerror(None);
        return SELF_HANDLE as *mut c_void;
    }

    // Absolute path: try as-is. Relative paths with `/` are refused under
    // secure execution (cwd is attacker-controlled for setuid).
    if path.first() == Some(&b'/') {
        return open_candidate(path, flags, lmid);
    }
    if path.contains(&b'/') {
        if crate::secure::is_secure_execution() {
            set_dlerror(Some(
                c"dlopen: relative path refused under secure execution",
            ));
            return null_mut();
        }
        return open_candidate(path, flags, lmid);
    }

    // Bare soname: never open via cwd/`AT_FDCWD`. Search `$ORIGIN`, optional
    // `LD_LIBRARY_PATH` (non-secure), then standard system directories.
    let _g = DL_LOCK.lock();
    CURRENT_LMID.store(lmid, Ordering::Release);
    // Clear stale errors so a successful search start is unambiguous; a load
    // failure inside the search sets a fresh message we must keep.
    set_dlerror_locked(None);
    let h = try_library_search_paths(path, flags, None);
    CURRENT_LMID.store(0, Ordering::Release);
    // Preserve a more specific error from a failed load attempt (missing
    // dependency, bad reloc, …). Only claim "not found" when nothing was set.
    let prior_err = unsafe { *DL_LAST_ERR.as_ptr() };
    if h.is_null() && prior_err.is_null() {
        let mut msg = [0u8; 480];
        let take = path.len().min(200);
        msg[..take].copy_from_slice(&path[..take]);
        let mut n = take;
        let suffix = b": cannot open shared object file";
        let s = suffix.len().min(msg.len() - n);
        msg[n..n + s].copy_from_slice(&suffix[..s]);
        n += s;
        set_dlerror_buf_locked(&msg[..n]);
        drop(_g);
        return null_mut();
    }
    drop(_g);
    if h.is_null() {
        return null_mut();
    }
    // SAFETY: pin from load/find; wait for constructors then drain any fresh deps.
    unsafe {
        wait_module_init(h.cast());
        run_pending_inits();
    }
    h
}

/// Link-map entry type: the main program (`lt_executable`).
pub const LT_EXECUTABLE: c_int = 0;
/// Link-map entry type: a loader-provided library (`lt_library`).
pub const LT_LIBRARY: c_int = 1;
/// Link-map entry type: an object opened by `dlopen` (`lt_loaded`).
pub const LT_LOADED: c_int = 2;

/// `struct link_map`: the public glibc prefix (`l_addr` .. `l_prev`) followed by
/// the loader-private fields the glibc test-suite reads (must match
/// `include/link.h` under `_PURELIBC_LINK_MAP_INTERNAL`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct LinkMap {
    /// Difference between the addresses in the ELF file and in memory.
    pub l_addr: usize,
    /// Path the object was loaded from (NUL-terminated).
    pub l_name: *mut c_char,
    /// Address of the object's dynamic section.
    pub l_ld: *mut c_void,
    /// Next entry of the chain of loaded objects.
    pub l_next: *mut LinkMap,
    /// Previous entry of the chain of loaded objects.
    pub l_prev: *mut LinkMap,
    /// Entry kind (`LT_*`).
    pub l_type: c_int,
    /// `dlopen` / `dlclose` reference count.
    pub l_direct_opencount: u32,
    /// Start of the object's mapped VA range.
    pub l_map_start: usize,
    /// End of the object's mapped VA range.
    pub l_map_end: usize,
    /// TLS module identifier.
    pub l_tls_modid: usize,
    /// Static TLS offset (`NO_TLS_OFFSET` when unused).
    pub l_tls_offset: isize,
    /// Indexed `DT_*` dynamic entries (testsuite-visible subset).
    pub l_info: [*mut c_void; 80],
    /// Program header table in the loaded image.
    pub l_phdr: *const c_void,
    /// Number of program headers.
    pub l_phnum: u16,
    /// Non-zero when the dynamic section is mapped read-only.
    pub l_ld_readonly: u32,
    /// Non-zero when inter-segment holes are absent or protected.
    pub l_contiguous: u32,
    /// Non-zero after `_dl_find_object` has processed this map.
    pub l_find_object_processed: u32,
    /// Opaque profiling relocation cache.
    pub l_reloc_result: *mut c_void,
}

impl LinkMap {
    const fn empty() -> Self {
        Self {
            l_addr: 0,
            l_name: null_mut(),
            l_ld: null_mut(),
            l_next: null_mut(),
            l_prev: null_mut(),
            l_type: LT_LOADED,
            l_direct_opencount: 0,
            l_map_start: 0,
            l_map_end: 0,
            l_tls_modid: 0,
            l_tls_offset: -1,
            l_info: [null_mut(); 80],
            l_phdr: core::ptr::null(),
            l_phnum: 0,
            l_ld_readonly: 0,
            l_contiguous: 0,
            l_find_object_processed: 0,
            l_reloc_result: null_mut(),
        }
    }
}

/// `struct r_debug`: head of the link-map chain (`_r_debug`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RDebug {
    /// Protocol version (1).
    pub r_version: c_int,
    /// Head of the link-map chain (the main program).
    pub r_map: *mut LinkMap,
    /// Address of a debugger breakpoint hook (none here).
    pub r_brk: usize,
    /// Chain consistency state (`RT_CONSISTENT = 0`).
    pub r_state: c_int,
    /// Base address of the dynamic linker (none: the loader is part of libc).
    pub r_ldbase: usize,
}

/// Entry for the main program; its name is empty as with glibc.
static mut MAIN_LINK_MAP: LinkMap = LinkMap {
    l_name: c"".as_ptr().cast_mut(),
    l_type: LT_EXECUTABLE,
    ..LinkMap::empty()
};

/// The process's link-map chain, as read by debuggers and `dl_iterate_phdr`-style code.
///
/// Mutated only while holding `DL_LOCK`; readers observe it racily, exactly as
/// with glibc's `_r_debug`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[allow(non_upper_case_globals)]
pub static mut _r_debug: RDebug = RDebug {
    r_version: 1,
    r_map: &raw mut MAIN_LINK_MAP,
    r_brk: 0,
    r_state: 0,
    r_ldbase: 0,
};

/// Appends `m` to the base-namespace link-map chain.
///
/// # Safety
///
/// Caller holds `DL_LOCK`; `m` is a live, fully loaded module that is not yet linked.
unsafe fn link_map_append(m: *mut DlModule) {
    // SAFETY: per the function contract; the chain is only mutated under `DL_LOCK`.
    unsafe {
        if (*m).lmid != 0 {
            return;
        }
        let node = &raw mut (*m).link;
        (*node).l_addr = (*m).load_bias;
        (*node).l_name = (*m).path.as_mut_ptr().cast();
        (*node).l_ld = (*m).dyn_addr.cast_mut().cast();
        (*node).l_type = LT_LOADED;
        (*node).l_direct_opencount = (*m).refcount.min(u32::MAX as usize) as u32;
        let map_start = (*m).map_base as usize;
        (*node).l_map_start = map_start;
        (*node).l_map_end = map_start.wrapping_add((*m).map_len);
        (*node).l_tls_modid = (*m).modid;
        // Preserve `NO_TLS_OFFSET` until a real static-TLS slot is assigned.
        if (*node).l_tls_offset == 0 {
            (*node).l_tls_offset = -1;
        }
        (*node).l_phdr = (*m).phdr.cast();
        (*node).l_phnum = (*m).phnum.min(u16::MAX as usize) as u16;
        (*node).l_next = null_mut();
        let mut tail: *mut LinkMap = &raw mut MAIN_LINK_MAP;
        while !(*tail).l_next.is_null() {
            tail = (*tail).l_next;
        }
        (*node).l_prev = tail;
        (*tail).l_next = node;
        (*m).link_published = true;
    }
}

/// Removes `m` from the link-map chain if it was linked.
///
/// # Safety
///
/// Caller holds `DL_LOCK`; `m` is a live module.
unsafe fn link_map_remove(m: *mut DlModule) {
    // SAFETY: per the function contract.
    unsafe {
        if !(*m).link_published {
            return;
        }
        let node = &raw mut (*m).link;
        let prev = (*node).l_prev;
        let next = (*node).l_next;
        if !prev.is_null() {
            (*prev).l_next = next;
        }
        if !next.is_null() {
            (*next).l_prev = prev;
        }
        (*node).l_next = null_mut();
        (*node).l_prev = null_mut();
        (*m).link_published = false;
    }
}

/// Final teardown for a refcount-0 module.
///
/// # Safety
///
/// Caller holds `DL_LOCK` and is the unique teardown owner (the thread that
/// dropped the final reference). `m` must still be allocated.
unsafe fn unload_module(
    m: *mut DlModule,
    pending: &mut [*mut DlModule; MAX_MODULES],
    pending_len: &mut usize,
) {
    // SAFETY: unique owner; `m` is live until `free` below.
    unsafe {
        link_map_remove(m);
        // Drop DT_NEEDED refs; zero-ref deps go to `pending` (fini unlocked later).
        release_needed_refs(m, pending, pending_len);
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
        // Only clear / bump epoch if this teardown still owns the modid. A concurrent
        // `dlopen` may have recycled the id after our early null in `dlclose`; bumping
        // then would silently reset the *new* module's TLS for live threads.
        // Normal `dlclose` pre-nulls the slot, so both `*slot == m` and null mean we
        // still own invalidation; a non-null different pointer means recycle — skip.
        let bump_epoch = if modid < MAX_MODULES {
            let slot = module_load(modid);
            if slot == m {
                module_store(modid, null_mut());
                shrink_module_count_if_tail(modid);
                true
            } else if slot.is_null() {
                // Normal `dlclose` already nulled the slot; still own teardown.
                shrink_module_count_if_tail(modid);
                true
            } else {
                false
            }
        } else {
            false
        };
        if bump_epoch {
            MODULE_TLS_EPOCH[modid].fetch_add(1, Ordering::AcqRel);
        }
        if has_tls {
            // Reclaim the DSO mapping: `.tdata` lives in `tls_image_owned`, and
            // per-thread TLS blocks are heap copies freed on epoch mismatch in
            // `module_tls_block`. Keep `DlModule` + owned image so lock-free TLS
            // lookups that raced this unload never UAF the template.
            if !map_base.is_null() && map_len > 0 {
                munmap(map_base.cast(), map_len);
            }
            modref.map_base = null_mut();
            modref.map_len = 0;
            return;
        }
        if !map_base.is_null() && map_len > 0 {
            munmap(map_base.cast(), map_len);
        }
        free_module_tls_image(m);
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
            if (*m).refcount == 0 && (*m).nodelete {
                // `RTLD_NODELETE`: keep one permanent reference; the object (and
                // its constructed state) stays mapped for the process lifetime.
                (*m).refcount = 1;
            } else if (*m).refcount == 0 {
                // Drop from the module table before releasing `DL_LOCK` so a
                // concurrent `dlopen`/`find_loaded` cannot revive a dying handle.
                let modid = (*m).modid;
                if modid < MAX_MODULES {
                    module_store(modid, null_mut());
                }
                // This thread owns fini+unload; a concurrent init pin would have
                // kept refcount > 0 so we would not be here.
                owned_teardown = true;
            }
        }
        set_dlerror_locked(None);
    }
    if owned_teardown {
        let mut pending = [null_mut::<DlModule>(); MAX_MODULES];
        pending[0] = m;
        // SAFETY: exclusive teardown owner; cascade runs fini unlocked.
        unsafe { teardown_modules_cascading(&mut pending, 1) };
    }
    0
}

/// Looks up symbol `symbol` (`dlsym(3)`).
///
/// # Safety
///
/// `symbol` must be a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[inline(never)]
pub unsafe extern "C" fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void {
    // Capture before any other calls so `RTLD_NEXT` sees the real C caller frame.
    let caller = caller_return_address();
    // SAFETY: forwarded with the caller's contract; no version requirement.
    unsafe { dlsym_impl(handle, symbol, null(), caller) }
}

/// Looks up symbol `symbol` defined under version `version` (`dlvsym(3)`).
///
/// An object without symbol versioning matches any `version`, as in glibc.
///
/// # Safety
///
/// `symbol` and `version` must be NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[inline(never)]
pub unsafe extern "C" fn dlvsym(
    handle: *mut c_void,
    symbol: *const c_char,
    version: *const c_char,
) -> *mut c_void {
    let caller = caller_return_address();
    if version.is_null() {
        set_dlerror(Some(c"dlvsym: invalid version"));
        return null_mut();
    }
    // SAFETY: forwarded with the caller's contract.
    unsafe { dlsym_impl(handle, symbol, version, caller) }
}

/// Shared body of `dlsym`/`dlvsym`; a null `version` means "any version".
///
/// # Safety
///
/// `symbol` must be NUL-terminated; `version` must be null or NUL-terminated.
unsafe fn dlsym_impl(
    handle: *mut c_void,
    symbol: *const c_char,
    version: *const c_char,
    caller: *const c_void,
) -> *mut c_void {
    // SAFETY: `symbol` is null or NUL-terminated per caller contract.
    let Some(name) = (unsafe { cstr(symbol) }) else {
        set_dlerror(Some(c"dlsym: invalid symbol"));
        return null_mut();
    };
    // SAFETY: `version` is null or NUL-terminated per caller contract.
    let version = unsafe { cstr(version) };
    if handle.is_null() || handle == RTLD_DEFAULT {
        // The global scope searched is that of the calling object's namespace.
        if let Some(addr) = search_global_symbol(name, version, lmid_for_addr(caller)) {
            set_dlerror(None);
            return addr;
        }
        set_dlerror(Some(c"dlsym: symbol not found"));
        return null_mut();
    }
    if handle == RTLD_NEXT {
        let next = search_next_symbol(name, version, caller)
            .or_else(|| search_static_next(name, caller))
            .or_else(|| {
                // A program that defines its own allocator entry point replaces
                // libc's under that name; libc's original stays reachable as
                // `__libc_<name>`, which is what "next" means for interposers.
                let mut alias = [0u8; 32];
                let alias = libc_allocator_alias(name, &mut alias)?;
                search_static_next(alias, caller)
            });
        if let Some(addr) = next {
            set_dlerror(None);
            return addr;
        }
        set_dlerror(Some(c"dlsym: RTLD_NEXT symbol not found"));
        return null_mut();
    }
    if handle as usize == SELF_HANDLE {
        // Main handle: executable dynsym + RTLD_GLOBAL modules (glibc/musl).
        if let Some(addr) = search_global_symbol(name, version, 0) {
            set_dlerror(None);
            return addr;
        }
        set_dlerror(Some(c"dlsym: symbol not found in static image"));
        return null_mut();
    }
    let m = handle.cast::<DlModule>();
    let _g = DL_LOCK.lock();
    // SAFETY: handle from `dlopen`; `DL_LOCK` excludes concurrent `unload_module`.
    let addr = unsafe {
        if (*m).refcount == 0 || (*m).unloaded {
            set_dlerror_locked(Some(c"dlsym: invalid handle"));
            return null_mut();
        }
        // glibc: `dlsym(handle, …)` searches `handle` then its `DT_NEEDED` tree
        // (BFS), not only the object's own dynsym.
        if let Some(addr) = lookup_symbol_versioned(&*m, name, version) {
            Some(addr)
        } else {
            let mut queue = [null_mut::<DlModule>(); MAX_MODULES];
            let mut seen = [false; MAX_MODULES];
            let mut n = 0usize;
            let root = &*m;
            if root.modid < MAX_MODULES {
                seen[root.modid] = true;
            }
            for &dep in root.needed[..root.needed_count.min(MAX_NEEDED)].iter() {
                if dep.is_null() {
                    continue;
                }
                let id = (*dep).modid;
                if id >= MAX_MODULES || seen[id] {
                    continue;
                }
                seen[id] = true;
                queue[n] = dep;
                n += 1;
            }
            let mut found = None;
            let mut qi = 0usize;
            while qi < n && found.is_none() {
                let dep = &*queue[qi];
                qi += 1;
                found = lookup_symbol_versioned(dep, name, version);
                for &d2 in dep.needed[..dep.needed_count.min(MAX_NEEDED)].iter() {
                    if d2.is_null() {
                        continue;
                    }
                    let id = (*d2).modid;
                    if id >= MAX_MODULES || seen[id] || n >= MAX_MODULES {
                        continue;
                    }
                    seen[id] = true;
                    queue[n] = d2;
                    n += 1;
                }
            }
            found
        }
    };
    if let Some(addr) = addr {
        set_dlerror_locked(None);
        return addr;
    }
    set_dlerror_locked(Some(c"dlsym: symbol not found"));
    null_mut()
}

/// Link-map namespace identifier (`Lmid_t`).
#[allow(non_camel_case_types, reason = "glibc ABI type name")]
pub type Lmid_t = core::ffi::c_long;
/// Initial (base) link-map namespace.
pub const LM_ID_BASE: Lmid_t = 0;
/// Request a fresh link-map namespace from `dlmopen`.
pub const LM_ID_NEWLM: Lmid_t = -1;

/// Opens dynamic object `filename` in link-map namespace `lmid` (`dlmopen(3)`).
///
/// `LM_ID_NEWLM` creates a new namespace in which the object (and its `DT_NEEDED`
/// closure) is loaded independently of copies in other namespaces.
///
/// # Safety
///
/// `filename` must be a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dlmopen(
    lmid: Lmid_t,
    filename: *const c_char,
    flags: c_int,
) -> *mut c_void {
    if filename.is_null() {
        set_dlerror(Some(c"dlmopen: invalid filename"));
        return null_mut();
    }
    let mut fresh = false;
    let ns = match lmid {
        LM_ID_BASE => 0usize,
        LM_ID_NEWLM => {
            let ns = loop {
                let cur = NEXT_LMID.load(Ordering::Acquire);
                if cur >= MAX_LMIDS {
                    set_dlerror(Some(c"dlmopen: no more namespaces available"));
                    return null_mut();
                }
                if NEXT_LMID
                    .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break cur;
                }
            };
            fresh = true;
            ns
        }
        n => match usize::try_from(n) {
            Ok(ns) if ns < NEXT_LMID.load(Ordering::Acquire) => ns,
            _ => {
                set_dlerror(Some(c"dlmopen: invalid namespace"));
                return null_mut();
            }
        },
    };
    // SAFETY: `filename` is non-null and NUL-terminated per caller contract.
    let handle = unsafe { dlopen_in(filename, flags, ns) };
    if handle.is_null() && fresh {
        // Give the unused namespace id back if nobody allocated one after us.
        let _ = NEXT_LMID.compare_exchange(ns + 1, ns, Ordering::AcqRel, Ordering::Acquire);
    }
    handle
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
        let p = module_load(id);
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
        let mut nearest = 0usize;
        for i in 0..m.symcount {
            let sym = unsafe { *m.symtab.add(i) };
            if sym.st_name == 0 || sym.st_shndx == 0 || (sym.st_info & 0xf) == STT_TLS {
                continue;
            }
            let sym_addr = m.load_bias.wrapping_add(sym.st_value as usize);
            if sym_addr <= addr_u && sym_addr >= nearest {
                // Only publish `dli_sname` when the C string sits inside the
                // mapped / owned strtab (same bound as `sym_name_bytes`).
                if unsafe { sym_name_bytes(m, sym.st_name) }.is_some() {
                    nearest = sym_addr;
                    sname = unsafe { m.strtab.add(sym.st_name as usize) }.cast();
                    saddr = sym_addr as *mut c_void;
                }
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

/// `dladdr` plus optional extra info (`dladdr1(3)`).
///
/// # Safety
///
/// See [`dladdr`]; when `flags` is nonzero, `extra_info` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dladdr1(
    addr: *const c_void,
    info: *mut Dl_info,
    extra_info: *mut *mut c_void,
    flags: c_int,
) -> c_int {
    // SAFETY: same contract as `dladdr`.
    let ok = unsafe { dladdr(addr, info) };
    if ok == 0 {
        return 0;
    }
    if flags == 0 || extra_info.is_null() {
        return ok;
    }
    const RTLD_DL_SYMENT: c_int = 1;
    const RTLD_DL_LINKMAP: c_int = 2;
    match flags {
        RTLD_DL_SYMENT => {
            // SAFETY: publish null — full Elf_Sym lookup is not exported yet.
            unsafe {
                *extra_info = null_mut();
            }
        }
        RTLD_DL_LINKMAP => {
            ensure_main_module();
            let addr_u = addr as usize;
            let _g = DL_LOCK.lock();
            let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
            let mut map: *mut c_void = null_mut();
            for id in 1..count {
                let p = module_load(id);
                if p.is_null() {
                    continue;
                }
                // SAFETY: module slot is live under `DL_LOCK`.
                let m = unsafe { &*p };
                if m.map_base.is_null() || m.map_len == 0 {
                    if id == 1 {
                        map = core::ptr::from_ref(&m.link).cast_mut().cast();
                    }
                    continue;
                }
                let base = m.map_base as usize;
                if addr_u >= base && addr_u < base + m.map_len {
                    map = core::ptr::from_ref(&m.link).cast_mut().cast();
                    break;
                }
            }
            // SAFETY: `extra_info` is writable per caller contract.
            unsafe {
                *extra_info = map;
            }
        }
        _ => {
            // SAFETY: unknown flag — clear extra info.
            unsafe {
                *extra_info = null_mut();
            }
        }
    }
    ok
}

/// Queries dynamic-linker information for `handle` (`dlinfo(3)`).
///
/// # Safety
///
/// `handle` must be a valid `dlopen` handle or `RTLD_SELF`/`RTLD_DEFAULT`;
/// `arg` must match the `request` shape from `<dlfcn.h>`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dlinfo(handle: *mut c_void, request: c_int, arg: *mut c_void) -> c_int {
    if arg.is_null() {
        set_dlerror(Some(c"invalid dlinfo arguments"));
        return -1;
    }
    const RTLD_DI_LINKMAP: c_int = 2;
    const RTLD_DI_LMID: c_int = 1;
    const RTLD_DI_TLS_MODID: c_int = 9;
    match request {
        RTLD_DI_LMID => {
            // SAFETY: store the default namespace id.
            unsafe {
                *arg.cast::<isize>() = 0;
            }
            0
        }
        RTLD_DI_LINKMAP => {
            ensure_main_module();
            let _g = DL_LOCK.lock();
            let m = if handle.is_null() || handle == RTLD_DEFAULT || handle == RTLD_SELF {
                module_load(1)
            } else {
                handle.cast::<DlModule>()
            };
            if m.is_null() {
                set_dlerror(Some(c"invalid handle"));
                return -1;
            }
            // SAFETY: module is live under the lock; publish its link_map entry.
            unsafe {
                *arg.cast::<*mut LinkMap>() = core::ptr::addr_of_mut!((*m).link);
            }
            0
        }
        RTLD_DI_TLS_MODID => {
            // SAFETY: no per-module TLS id tracking yet.
            unsafe {
                *arg.cast::<size_t>() = 0;
            }
            0
        }
        _ => {
            set_dlerror(Some(c"unsupported dlinfo request"));
            -1
        }
    }
}

/// Result of `_dl_find_object` (`struct dl_find_object`).
#[repr(C)]
pub struct dl_find_object {
    /// Flags (`DLFO_FLAG_*`).
    pub dlfo_flags: u64,
    /// Start of the mapping containing the address.
    pub dlfo_map_start: *mut c_void,
    /// End of the mapping.
    pub dlfo_map_end: *mut c_void,
    /// Link map for the object.
    pub dlfo_link_map: *mut LinkMap,
    /// Exception-handling frame info.
    pub dlfo_eh_frame: *mut c_void,
    /// SFrame stack-trace data.
    pub dlfo_sframe: *mut c_void,
    /// Reserved.
    pub __dlfo_reserved: [u64; 6],
}

/// Lowest/highest `PT_LOAD` mapped range and optional `PT_GNU_EH_FRAME` address.
fn phdr_map_range_and_eh(
    load_bias: usize,
    phdrs: *const Elf64Phdr,
    phnum: usize,
) -> Option<(usize, usize, *mut c_void)> {
    if phdrs.is_null() || phnum == 0 {
        return None;
    }
    let mut map_start = usize::MAX;
    let mut map_end = 0usize;
    let mut eh: *mut c_void = null_mut();
    for i in 0..phnum {
        // SAFETY: `phdrs` has `phnum` live program headers.
        let ph = unsafe { *phdrs.add(i) };
        if ph.p_type == PT_LOAD && ph.p_memsz > 0 {
            let start = load_bias.wrapping_add(ph.p_vaddr as usize);
            let end = start.wrapping_add(ph.p_memsz as usize);
            if start < map_start {
                map_start = start;
            }
            if end > map_end {
                map_end = end;
            }
        } else if ph.p_type == PT_GNU_EH_FRAME {
            eh = load_bias.wrapping_add(ph.p_vaddr as usize) as *mut c_void;
        }
    }
    if map_start < map_end {
        Some((map_start, map_end, eh))
    } else {
        None
    }
}

/// Writes a successful `_dl_find_object` result.
///
/// # Safety
///
/// `result` must be writable; `link` must be a live `LinkMap` for the object.
unsafe fn fill_dl_find_object(
    result: *mut dl_find_object,
    map_start: usize,
    map_end: usize,
    link: *mut LinkMap,
    eh_frame: *mut c_void,
) {
    // SAFETY: caller guarantees `result` is writable.
    unsafe {
        *result = dl_find_object {
            dlfo_flags: 0,
            dlfo_map_start: map_start as *mut c_void,
            dlfo_map_end: map_end as *mut c_void,
            dlfo_link_map: link,
            dlfo_eh_frame: eh_frame,
            dlfo_sframe: null_mut(),
            __dlfo_reserved: [0; 6],
        };
    }
}

/// Locates the shared object containing `address` (`_dl_find_object`).
///
/// # Safety
///
/// `result` must be writable when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _dl_find_object(
    address: *mut c_void,
    result: *mut dl_find_object,
) -> c_int {
    if result.is_null() {
        return -1;
    }
    ensure_main_module();
    let addr_u = address as usize;

    // Main executable: no contiguous `map_base`; use auxv program headers.
    {
        let phdr_addr = getauxval(AT_PHDR) as usize;
        let phent = getauxval(AT_PHENT) as usize;
        let phnum = getauxval(AT_PHNUM) as usize;
        if phdr_addr != 0 && phnum != 0 && phent == core::mem::size_of::<Elf64Phdr>() {
            let (load_bias, _) = main_load_bias_and_execfn();
            let phdrs = phdr_addr as *const Elf64Phdr;
            if let Some((map_start, map_end, eh)) = phdr_map_range_and_eh(load_bias, phdrs, phnum)
                && addr_u >= map_start
                && addr_u < map_end
            {
                let link = {
                    let _g = DL_LOCK.lock();
                    let p = module_load(1);
                    if p.is_null() {
                        null_mut()
                    } else {
                        // SAFETY: main module published under the loader lock.
                        unsafe { core::ptr::addr_of_mut!((*p).link) }
                    }
                };
                // SAFETY: `result` writable; `link` is null or main's link map.
                unsafe { fill_dl_find_object(result, map_start, map_end, link, eh) };
                return 0;
            }
        }
    }

    let _g = DL_LOCK.lock();
    let count = MODULE_COUNT.load(Ordering::Acquire).min(MAX_MODULES);
    for id in 2..count {
        let p = module_load(id);
        if p.is_null() {
            continue;
        }
        // SAFETY: live module under `DL_LOCK`.
        let m = unsafe { &*p };
        if m.unloaded {
            continue;
        }
        let (map_start, map_end, eh) = if !m.phdr.is_null() && m.phnum > 0 {
            match phdr_map_range_and_eh(m.load_bias, m.phdr, m.phnum) {
                Some((s, e, eh_from_phdr)) => {
                    let eh = if !eh_from_phdr.is_null() {
                        eh_from_phdr
                    } else {
                        m.eh_frame
                    };
                    (s, e, eh)
                }
                None => continue,
            }
        } else if !m.map_base.is_null() && m.map_len > 0 {
            let base = m.map_base as usize;
            (base, base + m.map_len, m.eh_frame)
        } else {
            continue;
        };
        if addr_u >= map_start && addr_u < map_end {
            // SAFETY: `result` writable; link map lives with the module.
            unsafe {
                fill_dl_find_object(
                    result,
                    map_start,
                    map_end,
                    core::ptr::addr_of_mut!((*p).link),
                    eh,
                );
            }
            return 0;
        }
    }
    -1
}

/// Profiling wrapper around a PLT call (`_dl_mcount_wrapper`).
///
/// # Safety
///
/// `selfpc` is the return address observed by the dynamic linker.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _dl_mcount_wrapper(_selfpc: *mut c_void) {}

/// Checked profiling wrapper (`_dl_mcount_wrapper_check`).
///
/// # Safety
///
/// See [`_dl_mcount_wrapper`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _dl_mcount_wrapper_check(_selfpc: *mut c_void) {}

/// Dynamic-linker exception payload (`struct dl_exception`).
#[repr(C)]
pub struct DlException {
    /// Problematical object name (points into `message_buffer` or static).
    pub objname: *const c_char,
    /// Error description.
    pub errstring: *const c_char,
    /// Heap buffer owning both strings, or null when static.
    pub message_buffer: *mut c_char,
}

static DL_OOM: &[u8] = b"out of memory\0";

fn oom_exception(exception: &mut DlException) {
    exception.objname = c"".as_ptr();
    exception.errstring = DL_OOM.as_ptr().cast();
    exception.message_buffer = null_mut();
}

/// Create a dynamic-linker exception (`_dl_exception_create`).
///
/// # Safety
///
/// `exception` must be writable; `errstring` must be a valid C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _dl_exception_create(
    exception: *mut DlException,
    objname: *const c_char,
    errstring: *const c_char,
) {
    // SAFETY: caller owns `exception`; strings are NUL-terminated.
    unsafe {
        let ex = &mut *exception;
        let obj = if objname.is_null() {
            c"".as_ptr()
        } else {
            objname
        };
        let len_obj = strlen(obj) + 1;
        let len_err = strlen(errstring) + 1;
        let buf = malloc(len_obj + len_err).cast::<c_char>();
        if buf.is_null() {
            oom_exception(ex);
            return;
        }
        core::ptr::copy_nonoverlapping(errstring, buf, len_err);
        core::ptr::copy_nonoverlapping(obj, buf.add(len_err), len_obj);
        ex.errstring = buf;
        ex.objname = buf.add(len_err);
        ex.message_buffer = buf;
    }
}

/// Formatted dynamic-linker exception (`_dl_exception_create_format`).
///
/// # Safety
///
/// `exception` must be writable; `fmt` and varargs must match.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _dl_exception_create_format(
    exception: *mut DlException,
    objname: *const c_char,
    fmt: *const c_char,
    ap: ...
) {
    let mut tmp = [0 as c_char; 4096];
    // SAFETY: stack buffer is writable; `fmt`/`ap` match printf contract.
    let n = unsafe { crate::stdio::printf::vsnprintf(tmp.as_mut_ptr(), tmp.len(), fmt, ap) };
    if n < 0 {
        // SAFETY: `exception` is writable per the caller contract.
        oom_exception(unsafe { &mut *exception });
        return;
    }
    let _ = n;
    // SAFETY: formatted NUL-terminated string in `tmp`.
    unsafe {
        _dl_exception_create(exception, objname, tmp.as_ptr());
    }
}

/// Free a dynamic-linker exception (`_dl_exception_free`).
///
/// # Safety
///
/// `exception` must be a live exception previously created by the helpers above.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _dl_exception_free(exception: *mut DlException) {
    // SAFETY: `exception` is a live `DlException`; buffer was malloc'd or null.
    unsafe {
        let ex = &mut *exception;
        if !ex.message_buffer.is_null() {
            free(ex.message_buffer.cast());
        }
        ex.objname = null();
        ex.errstring = null();
        ex.message_buffer = null_mut();
    }
}

/// Dynamic-linker diagnostic printf (`_dl_dprintf`).
///
/// # Safety
///
/// `fmt` and varargs must form a valid printf call; `fd` must be open for write.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _dl_dprintf(fd: c_int, fmt: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded under the same printf/`fd` contract.
    unsafe { crate::stdio::printf::vdprintf(fd, fmt, ap) }
}
