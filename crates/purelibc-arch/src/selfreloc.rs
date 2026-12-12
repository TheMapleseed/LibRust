//! Self-relocation of static executables, as glibc's `_dl_relocate_static_pie`
//! and `apply_irel` do.
//!
//! A static PIE is mapped at a random address with no dynamic loader, so
//! `_start` relocates it before anything reads a global: [`relocate_early`]
//! applies `R_*_RELATIVE`, `DT_RELR` and the symbol relocations resolved inside
//! the executable. Relocations that need a running C library (ifunc resolvers
//! and TLS offsets) are applied by [`relocate_late`] once TLS is installed,
//! together with the `IRELATIVE` range (`__rela_iplt_start`..`__rela_iplt_end`)
//! of a non-PIE static executable.
//!
//! [`relocate_early`] runs while the executable is still unrelocated: it reads
//! no global (so no GOT entry), has no panic path, uses only wrapping
//! arithmetic and calls nothing but raw syscalls.

use core::arch::global_asm;
use core::ffi::c_ulong;

use pure_syscall::{nr, syscall1, syscall3};

const AT_NULL: usize = 0;
const AT_PHDR: usize = 3;
const AT_PHNUM: usize = 5;
const AT_PAGESZ: usize = 6;
#[cfg(target_arch = "aarch64")]
const AT_HWCAP: usize = 16;
#[cfg(target_arch = "aarch64")]
const AT_HWCAP2: usize = 26;
#[cfg(target_arch = "aarch64")]
const AT_HWCAP3: usize = 29;
#[cfg(target_arch = "aarch64")]
const AT_HWCAP4: usize = 30;

const PT_DYNAMIC: u32 = 2;
const PT_GNU_RELRO: u32 = 0x6474_e552;

const PROT_READ: usize = 0x1;

const DT_NULL: i64 = 0;
const DT_PLTRELSZ: i64 = 2;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const DT_SYMENT: i64 = 11;
const DT_JMPREL: i64 = 23;
const DT_RELRSZ: i64 = 35;
const DT_RELR: i64 = 36;
const DT_RELRENT: i64 = 37;

const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xfff1;
const STB_WEAK: u8 = 2;
const STT_GNU_IFUNC: u8 = 10;

#[cfg(target_arch = "x86_64")]
mod r {
    pub const NONE: u32 = 0;
    pub const ABS64: u32 = 1;
    pub const GLOB_DAT: u32 = 6;
    pub const JUMP_SLOT: u32 = 7;
    pub const RELATIVE: u32 = 8;
    pub const DTPMOD64: u32 = 16;
    pub const DTPOFF64: u32 = 17;
    pub const TPOFF64: u32 = 18;
    pub const IRELATIVE: u32 = 37;
    /// `GLOB_DAT`/`JUMP_SLOT` resolve to `S` (no addend) on `x86_64`.
    pub const SLOT_ADDEND: bool = false;
}

#[cfg(target_arch = "aarch64")]
mod r {
    pub const NONE: u32 = 0;
    pub const ABS64: u32 = 257;
    pub const GLOB_DAT: u32 = 1025;
    pub const JUMP_SLOT: u32 = 1026;
    pub const RELATIVE: u32 = 1027;
    pub const DTPMOD64: u32 = 1028;
    pub const DTPOFF64: u32 = 1029;
    pub const TPOFF64: u32 = 1030;
    pub const IRELATIVE: u32 = 1032;
    /// `GLOB_DAT`/`JUMP_SLOT` resolve to `S + A` on `aarch64`.
    pub const SLOT_ADDEND: bool = true;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Phdr {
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
struct Dyn {
    d_tag: i64,
    d_val: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Rela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Sym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}

const _: () = {
    assert!(core::mem::size_of::<Phdr>() == 56);
    assert!(core::mem::size_of::<Dyn>() == 16);
    assert!(core::mem::size_of::<Rela>() == 24);
    assert!(core::mem::size_of::<Sym>() == 24);
};

/// The executable's relocation tables, as absolute addresses.
#[derive(Clone, Copy)]
struct Image {
    base: usize,
    rela: usize,
    relasz: usize,
    relaent: usize,
    jmprel: usize,
    pltrelsz: usize,
    relr: usize,
    relrsz: usize,
    relrent: usize,
    symtab: usize,
    syment: usize,
}

/// Which relocations a pass applies.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    Early,
    Late,
}

/// Writes `msg` to stderr and terminates, as glibc's startup does on a
/// relocation it cannot apply.
#[inline(always)]
fn fatal(msg: &[u8]) -> ! {
    // SAFETY: `msg` is readable; the syscalls take no other memory.
    unsafe {
        let _ = syscall3(nr::WRITE, 2, msg.as_ptr() as usize, msg.len());
        loop {
            let _ = syscall1(nr::EXIT_GROUP, 127);
        }
    }
}

/// Value of auxiliary-vector entry `kind` (0 if absent).
///
/// # Safety
///
/// `auxv` must be the kernel-supplied auxiliary vector.
#[inline(always)]
unsafe fn auxv_get(auxv: *const c_ulong, kind: usize) -> usize {
    let mut p = auxv;
    loop {
        // SAFETY: the vector is a sequence of pairs ending with `AT_NULL`.
        let (k, v) = unsafe { (*p as usize, *p.wrapping_add(1) as usize) };
        if k == AT_NULL {
            return 0;
        }
        if k == kind {
            return v;
        }
        p = p.wrapping_add(2);
    }
}

// Provide a weak fallback `_DYNAMIC` — a full empty `Elf64_Dyn` / `Elf32_Dyn`
// `DT_NULL` terminator (tag + value) — so static links that pull in
// self-relocation still resolve the symbol. The real linker-defined
// `_DYNAMIC` wins in PIE/shared links (strong definition).
#[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
global_asm!(
    ".weak _DYNAMIC",
    ".hidden _DYNAMIC",
    ".type _DYNAMIC, @object",
    ".align 8",
    "_DYNAMIC:",
    ".quad 0",
    ".quad 0",
    ".size _DYNAMIC, 16",
);

#[cfg(all(feature = "export-symbols", target_arch = "aarch64"))]
global_asm!(
    ".weak _DYNAMIC",
    ".hidden _DYNAMIC",
    ".type _DYNAMIC, %object",
    ".align 8",
    "_DYNAMIC:",
    ".quad 0",
    ".quad 0",
    ".size _DYNAMIC, 16",
);

/// Run-time address of the executable's dynamic section (`_DYNAMIC`, defined
/// by the linker), computed PC-relatively so it needs no relocation; 0 when
/// the executable has none.
#[inline(always)]
fn dynamic_runtime() -> usize {
    let addr: usize;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: computes an address; reads no memory.
    unsafe {
        // The directives repeat in every object this is inlined into, so the
        // reference stays weak where the linker defines no `_DYNAMIC`.
        core::arch::asm!(
            ".weak _DYNAMIC",
            ".hidden _DYNAMIC",
            "lea {0}, [rip + _DYNAMIC]",
            out(reg) addr,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: computes an address; reads no memory.
    unsafe {
        core::arch::asm!(
            ".weak _DYNAMIC",
            ".hidden _DYNAMIC",
            "adrp {0}, _DYNAMIC",
            "add {0}, {0}, :lo12:_DYNAMIC",
            out(reg) addr,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    addr
}

/// Difference between the executable's run-time and link-time addresses:
/// 0 for an executable linked at its run-time address (non-PIE).
///
/// Derived, like glibc's `elf_machine_load_address`, from a linker-defined
/// symbol rather than `PT_PHDR`, which a static PIE need not have.
///
/// # Safety
///
/// `auxv` must be the kernel-supplied auxiliary vector.
#[inline(always)]
pub(crate) unsafe fn load_bias(auxv: *const c_ulong) -> usize {
    // SAFETY: forwarded.
    let phdr = unsafe { auxv_get(auxv, AT_PHDR) } as *const Phdr;
    // SAFETY: forwarded.
    let phnum = unsafe { auxv_get(auxv, AT_PHNUM) };
    let dynamic = dynamic_runtime();
    if phdr.is_null() || dynamic == 0 {
        return 0;
    }
    let mut i = 0usize;
    while i < phnum {
        let ph = phdr.wrapping_add(i);
        // SAFETY: the kernel maps `phnum` program headers at `AT_PHDR`.
        let (p_type, p_vaddr) = unsafe { ((*ph).p_type, (*ph).p_vaddr) };
        if p_type == PT_DYNAMIC {
            return dynamic.wrapping_sub(p_vaddr as usize);
        }
        i = i.wrapping_add(1);
    }
    0
}

/// Locates the executable's relocation tables. `None` for an executable
/// linked at its run-time address (non-PIE).
///
/// # Safety
///
/// `auxv` must be the kernel-supplied auxiliary vector.
#[inline(always)]
unsafe fn image(auxv: *const c_ulong) -> Option<Image> {
    // SAFETY: forwarded.
    let base = unsafe { load_bias(auxv) };
    if base == 0 {
        return None;
    }
    let dynamic = dynamic_runtime();
    let mut img = Image {
        base,
        rela: 0,
        relasz: 0,
        relaent: core::mem::size_of::<Rela>(),
        jmprel: 0,
        pltrelsz: 0,
        relr: 0,
        relrsz: 0,
        relrent: 8,
        symtab: 0,
        syment: core::mem::size_of::<Sym>(),
    };
    let mut d = dynamic as *const Dyn;
    loop {
        // SAFETY: `PT_DYNAMIC` is mapped and ends with `DT_NULL`.
        let e = unsafe { *d };
        let addr = base.wrapping_add(e.d_val as usize);
        let val = e.d_val as usize;
        match e.d_tag {
            DT_NULL => break,
            DT_RELA => img.rela = addr,
            DT_RELASZ => img.relasz = val,
            DT_RELAENT => img.relaent = val,
            DT_JMPREL => img.jmprel = addr,
            DT_PLTRELSZ => img.pltrelsz = val,
            DT_RELR => img.relr = addr,
            DT_RELRSZ => img.relrsz = val,
            DT_RELRENT => img.relrent = val,
            DT_SYMTAB => img.symtab = addr,
            DT_SYMENT => img.syment = val,
            _ => {}
        }
        d = d.wrapping_add(1);
    }
    if img.relaent != core::mem::size_of::<Rela>()
        || img.relrent != 8
        || img.syment != core::mem::size_of::<Sym>()
    {
        fatal(b"*** purelibc: unsupported relocation table layout ***\n");
    }
    Some(img)
}

/// Symbol `index` of the executable's dynamic symbol table.
///
/// # Safety
///
/// `img.symtab` must be the executable's mapped `DT_SYMTAB` and `index` valid.
#[inline(always)]
unsafe fn symbol(img: &Image, index: usize) -> Sym {
    if img.symtab == 0 {
        fatal(b"*** purelibc: symbol relocation without DT_SYMTAB ***\n");
    }
    // SAFETY: forwarded.
    unsafe {
        *(img
            .symtab
            .wrapping_add(index.wrapping_mul(core::mem::size_of::<Sym>())) as *const Sym)
    }
}

/// Address a symbol stands for in this image; `None` for an undefined weak
/// symbol (resolving to 0).
#[inline(always)]
fn symbol_address(img: &Image, sym: &Sym) -> Option<usize> {
    match sym.st_shndx {
        SHN_UNDEF if sym.st_info >> 4 == STB_WEAK => None,
        SHN_UNDEF => fatal(b"*** purelibc: undefined symbol in static executable ***\n"),
        SHN_ABS => Some(sym.st_value as usize),
        _ => Some(img.base.wrapping_add(sym.st_value as usize)),
    }
}

/// Runs the ifunc resolver at `resolver` with glibc's arguments.
///
/// # Safety
///
/// `resolver` must be an ifunc resolver of the executable.
#[inline(never)]
unsafe fn call_ifunc(resolver: usize, auxv: *const c_ulong) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        /// glibc's `__ifunc_arg_t`.
        #[repr(C)]
        struct IfuncArg {
            size: u64,
            hwcap: u64,
            hwcap2: u64,
            hwcap3: u64,
            hwcap4: u64,
        }
        const IFUNC_ARG_HWCAP: u64 = 1 << 62;
        // SAFETY: forwarded.
        let (hwcap, hwcap2, hwcap3, hwcap4) = unsafe {
            (
                auxv_get(auxv, AT_HWCAP) as u64,
                auxv_get(auxv, AT_HWCAP2) as u64,
                auxv_get(auxv, AT_HWCAP3) as u64,
                auxv_get(auxv, AT_HWCAP4) as u64,
            )
        };
        let arg = IfuncArg {
            size: core::mem::size_of::<IfuncArg>() as u64,
            hwcap,
            hwcap2,
            hwcap3,
            hwcap4,
        };
        // SAFETY: an aarch64 ifunc resolver takes `(hwcap, const __ifunc_arg_t *)`.
        let f: unsafe extern "C" fn(u64, *const IfuncArg) -> usize =
            unsafe { core::mem::transmute::<usize, _>(resolver) };
        // SAFETY: resolver contract per the caller.
        unsafe { f(hwcap | IFUNC_ARG_HWCAP, &raw const arg) }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let _ = auxv;
        // SAFETY: an x86_64 ifunc resolver takes no arguments.
        let f: unsafe extern "C" fn() -> usize =
            unsafe { core::mem::transmute::<usize, _>(resolver) };
        // SAFETY: resolver contract per the caller.
        unsafe { f() }
    }
}

/// Applies the relocations of `pass` in the RELA table at `table`.
///
/// # Safety
///
/// `img` must describe the running executable; `table..table+size` must be one
/// of its RELA tables.
#[inline(always)]
unsafe fn apply_rela(img: &Image, table: usize, size: usize, pass: Pass, auxv: *const c_ulong) {
    let count = size / core::mem::size_of::<Rela>();
    let mut i = 0usize;
    while i < count {
        // SAFETY: `i < count` entries of the mapped table.
        let rel = unsafe {
            *(table.wrapping_add(i.wrapping_mul(core::mem::size_of::<Rela>())) as *const Rela)
        };
        i = i.wrapping_add(1);
        let kind = rel.r_info as u32;
        let sym_index = (rel.r_info >> 32) as usize;
        let place = img.base.wrapping_add(rel.r_offset as usize) as *mut usize;
        let addend = rel.r_addend as usize;
        let value = match (kind, pass) {
            (r::NONE, _) => continue,
            (r::RELATIVE, Pass::Early) => img.base.wrapping_add(addend),
            (r::ABS64 | r::GLOB_DAT | r::JUMP_SLOT, _) => {
                // SAFETY: `sym_index` comes from the executable's own relocation.
                let sym = unsafe { symbol(img, sym_index) };
                let ifunc = sym.st_info & 0xf == STT_GNU_IFUNC;
                if ifunc != (pass == Pass::Late) {
                    continue;
                }
                let target = match symbol_address(img, &sym) {
                    // SAFETY: an ifunc symbol's value is its resolver.
                    Some(a) if ifunc => unsafe { call_ifunc(a, auxv) },
                    Some(a) => a,
                    None => 0,
                };
                if kind == r::ABS64 || r::SLOT_ADDEND {
                    target.wrapping_add(addend)
                } else {
                    target
                }
            }
            // SAFETY: an `IRELATIVE` addend is the resolver's offset.
            (r::IRELATIVE, Pass::Late) => unsafe {
                call_ifunc(img.base.wrapping_add(addend), auxv)
            },
            (r::DTPMOD64, Pass::Late) => 1,
            (r::DTPOFF64 | r::TPOFF64, Pass::Late) => {
                let offset = if sym_index == 0 {
                    0
                } else {
                    // SAFETY: `sym_index` comes from the executable's own relocation.
                    unsafe { symbol(img, sym_index) }.st_value as usize
                };
                let value = offset.wrapping_add(addend);
                if kind == r::DTPOFF64 {
                    value
                } else {
                    let Some(tp) = crate::tls::main_tls_tp_offset() else {
                        fatal(b"*** purelibc: TLS relocation without PT_TLS ***\n");
                    };
                    value.wrapping_add(tp as usize)
                }
            }
            (r::RELATIVE | r::IRELATIVE | r::DTPMOD64 | r::DTPOFF64 | r::TPOFF64, _) => continue,
            _ => fatal(b"*** purelibc: unexpected relocation type in static executable ***\n"),
        };
        // SAFETY: `place` lies in the executable's writable relocated data.
        unsafe { place.write(value) };
    }
}

/// Applies `DT_RELR` packed relative relocations.
///
/// # Safety
///
/// `img` must describe the running executable.
#[inline(always)]
unsafe fn apply_relr(img: &Image) {
    let count = img.relrsz / 8;
    let mut where_: *mut usize = core::ptr::null_mut();
    let mut i = 0usize;
    while i < count {
        // SAFETY: `i < count` entries of the mapped `DT_RELR` table.
        let entry = unsafe { *(img.relr.wrapping_add(i.wrapping_mul(8)) as *const usize) };
        i = i.wrapping_add(1);
        if entry & 1 == 0 {
            where_ = img.base.wrapping_add(entry) as *mut usize;
            // SAFETY: the entry names a relocated word of the image.
            unsafe { where_.write(where_.read().wrapping_add(img.base)) };
            where_ = where_.wrapping_add(1);
        } else {
            let mut bits = entry >> 1;
            let mut slot = where_;
            while bits != 0 {
                if bits & 1 != 0 {
                    // SAFETY: bitmap bits name words following the last address.
                    unsafe { slot.write(slot.read().wrapping_add(img.base)) };
                }
                bits >>= 1;
                slot = slot.wrapping_add(1);
            }
            where_ = where_.wrapping_add(63);
        }
    }
}

/// First relocation pass, run by `_start` before anything reads a global.
///
/// # Safety
///
/// Must be called once, first, with the kernel-supplied auxiliary vector.
#[inline(never)]
pub(crate) unsafe fn relocate_early(auxv: *const c_ulong) {
    // SAFETY: forwarded.
    let Some(img) = (unsafe { image(auxv) }) else {
        return;
    };
    // SAFETY: the tables belong to the running executable.
    unsafe {
        apply_relr(&img);
        apply_rela(&img, img.rela, img.relasz, Pass::Early, auxv);
        apply_rela(&img, img.jmprel, img.pltrelsz, Pass::Early, auxv);
    }
}

global_asm!(
    ".pushsection .data.rel.ro.purelibc_iplt,\"aw\"",
    ".balign 8",
    ".weak __rela_iplt_start",
    ".weak __rela_iplt_end",
    ".hidden purelibc_rela_iplt_bounds",
    "purelibc_rela_iplt_bounds:",
    ".quad __rela_iplt_start",
    ".quad __rela_iplt_end",
    ".popsection",
);

/// Second relocation pass, run once TLS is installed and before any
/// constructor: ifunc and TLS relocations, and the `IRELATIVE` range of a
/// non-PIE static executable.
///
/// # Safety
///
/// Must be called once, after [`relocate_early`] and TLS setup, with the
/// kernel-supplied auxiliary vector.
pub(crate) unsafe fn relocate_late(auxv: *const c_ulong) {
    // SAFETY: forwarded.
    unsafe {
        apply_late(auxv);
        protect_relro(auxv);
    }
}

/// Makes the executable's `PT_GNU_RELRO` region read-only once relocation is
/// complete, as glibc's `_dl_protect_relro` does (start rounded down, end
/// rounded down to the page size).
///
/// # Safety
///
/// `auxv` must be the kernel-supplied auxiliary vector; no relocation may be
/// pending.
unsafe fn protect_relro(auxv: *const c_ulong) {
    // SAFETY: forwarded.
    let phdr = unsafe { auxv_get(auxv, AT_PHDR) } as *const Phdr;
    // SAFETY: forwarded.
    let phnum = unsafe { auxv_get(auxv, AT_PHNUM) };
    // SAFETY: forwarded.
    let page = unsafe { auxv_get(auxv, AT_PAGESZ) };
    if phdr.is_null() || page == 0 || !page.is_power_of_two() {
        return;
    }
    // SAFETY: forwarded.
    let base = unsafe { load_bias(auxv) };
    for i in 0..phnum {
        // SAFETY: the kernel maps `phnum` program headers at `AT_PHDR`.
        let (p_type, p_vaddr, p_memsz) = unsafe {
            let ph = phdr.add(i);
            ((*ph).p_type, (*ph).p_vaddr as usize, (*ph).p_memsz as usize)
        };
        if p_type != PT_GNU_RELRO {
            continue;
        }
        let start = base.wrapping_add(p_vaddr) & !(page - 1);
        let end = base.wrapping_add(p_vaddr).wrapping_add(p_memsz) & !(page - 1);
        if end > start {
            // SAFETY: the range lies in the executable's own mapping.
            let rc = unsafe { syscall3(nr::MPROTECT, start, end - start, PROT_READ) };
            if rc < 0 {
                fatal(b"*** purelibc: cannot apply RELRO protection ***\n");
            }
        }
    }
}

/// The relocations of [`Pass::Late`].
///
/// # Safety
///
/// As for [`relocate_late`].
unsafe fn apply_late(auxv: *const c_ulong) {
    // SAFETY: forwarded.
    if let Some(img) = unsafe { image(auxv) } {
        // SAFETY: the tables belong to the running executable.
        unsafe {
            apply_rela(&img, img.rela, img.relasz, Pass::Late, auxv);
            apply_rela(&img, img.jmprel, img.pltrelsz, Pass::Late, auxv);
        }
        return;
    }
    unsafe extern "C" {
        static purelibc_rela_iplt_bounds: [usize; 2];
    }
    // SAFETY: the bounds are link-time constants (0 when the linker defines none).
    let [start, end] = unsafe { purelibc_rela_iplt_bounds };
    let img = Image {
        base: 0,
        rela: start,
        relasz: end.saturating_sub(start),
        relaent: core::mem::size_of::<Rela>(),
        jmprel: 0,
        pltrelsz: 0,
        relr: 0,
        relrsz: 0,
        relrent: 8,
        symtab: 0,
        syment: core::mem::size_of::<Sym>(),
    };
    // SAFETY: the linker's `__rela_iplt_*` range holds only `IRELATIVE` entries.
    unsafe { apply_rela(&img, img.rela, img.relasz, Pass::Late, auxv) };
}
