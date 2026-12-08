//! Dynamic linker / ELF program header iteration (`<link.h>`).

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_ulonglong, c_void};
use core::ptr::null;

use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_RDONLY, openat_raw};
use crate::sys::auxv::{AT_EXECFN, AT_NULL, AT_PHDR, AT_PHENT, AT_PHNUM, getauxval};
use crate::types::size_t;
use crate::unistd::{close, read};

/// ELF64 program header entry (`Elf64_Phdr`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Elf64_Phdr {
    /// Segment type (`PT_LOAD = 1`, `PT_PHDR = 6`, `PT_TLS = 7`, ...).
    pub p_type: u32,
    /// Segment flags.
    pub p_flags: u32,
    /// Segment file offset.
    pub p_offset: u64,
    /// Segment virtual address.
    pub p_vaddr: u64,
    /// Segment physical address.
    pub p_paddr: u64,
    /// Segment size in file.
    pub p_filesz: u64,
    /// Segment size in memory.
    pub p_memsz: u64,
    /// Segment alignment.
    pub p_align: u64,
}

/// Program header callback payload (`struct dl_phdr_info`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct dl_phdr_info {
    /// Base load address (ASLR slide) of the object.
    pub dlpi_addr: usize,
    /// Object name / path.
    pub dlpi_name: *const c_char,
    /// Array of ELF program headers.
    pub dlpi_phdr: *const Elf64_Phdr,
    /// Count of entries in `dlpi_phdr`.
    pub dlpi_phnum: u16,
    /// Shared objects added count.
    pub dlpi_adds: c_ulonglong,
    /// Shared objects removed count.
    pub dlpi_subs: c_ulonglong,
    /// TLS module ID (`PT_TLS`).
    pub dlpi_tls_modid: size_t,
    /// TLS image pointer.
    pub dlpi_tls_data: *mut c_void,
}

const PT_PHDR: u32 = 6;

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<Elf64_Phdr>() == 56);
    assert!(size_of::<dl_phdr_info>() == 64);
    assert!(offset_of!(dl_phdr_info, dlpi_phdr) == 16);
    assert!(offset_of!(dl_phdr_info, dlpi_phnum) == 24);
    assert!(offset_of!(dl_phdr_info, dlpi_adds) == 32);
};

fn read_proc_auxv() -> (usize, usize, usize, usize) {
    let mut phdr = getauxval(AT_PHDR) as usize;
    let mut phent = getauxval(AT_PHENT) as usize;
    let mut phnum = getauxval(AT_PHNUM) as usize;
    let mut execfn = getauxval(AT_EXECFN) as usize;
    if phdr != 0 && phnum != 0 {
        return (phdr, phent, phnum, execfn);
    }

    // Fallback when running under host glibc test harness where `purelibc::_start` did not run.
    // SAFETY: literal path is NUL-terminated.
    let fd = unsafe {
        openat_raw(
            AT_FDCWD,
            c"/proc/self/auxv".as_ptr(),
            O_RDONLY | O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return (0, 0, 0, 0);
    }
    let mut words = [0usize; 128];
    let byte_cap = core::mem::size_of_val(&words);
    // SAFETY: `words` spans `byte_cap` writable bytes.
    let n = unsafe { read(fd, words.as_mut_ptr().cast(), byte_cap) };
    // SAFETY: `fd` opened above.
    let _ = unsafe { close(fd) };
    if n <= 0 {
        return (0, 0, 0, 0);
    }
    let pair_count = (n as usize) / (2 * core::mem::size_of::<usize>());
    for i in 0..pair_count {
        let k = words[2 * i] as u64;
        let v = words[2 * i + 1];
        if k == AT_NULL {
            break;
        }
        match k {
            AT_PHDR => phdr = v,
            AT_PHENT => phent = v,
            AT_PHNUM => phnum = v,
            AT_EXECFN => execfn = v,
            _ => {}
        }
    }
    (phdr, phent, phnum, execfn)
}

pub(crate) fn main_load_bias_and_execfn() -> (usize, *const c_char) {
    let (phdr_addr, phent, phnum, execfn) = read_proc_auxv();
    if phdr_addr == 0 || phnum == 0 || phent != core::mem::size_of::<Elf64_Phdr>() {
        return (
            0,
            if execfn != 0 {
                execfn as *const c_char
            } else {
                null()
            },
        );
    }
    // A static PIE need not have `PT_PHDR`; purelibc's `_start` records the
    // bias it relocated the executable with.
    let load_bias = purelibc_arch::tls::main_load_bias().unwrap_or_else(|| {
        let phdrs = phdr_addr as *const Elf64_Phdr;
        (0..phnum)
            // SAFETY: kernel mapped `phnum` `Elf64_Phdr` entries starting at `AT_PHDR`.
            .map(|i| unsafe { *phdrs.add(i) })
            .find(|ph| ph.p_type == PT_PHDR)
            .map_or(0, |ph| phdr_addr.wrapping_sub(ph.p_vaddr as usize))
    });
    let name_ptr = if execfn != 0 {
        execfn as *const c_char
    } else {
        c"".as_ptr()
    };
    (load_bias, name_ptr)
}

/// Iterates over loaded ELF program headers (`dl_iterate_phdr(3)`).
///
/// # Safety
///
/// `callback`, if `Some`, must safely handle valid `dl_phdr_info` pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dl_iterate_phdr(
    callback: Option<unsafe extern "C" fn(*mut dl_phdr_info, size_t, *mut c_void) -> c_int>,
    data: *mut c_void,
) -> c_int {
    let Some(cb) = callback else {
        return 0;
    };
    let (phdr_addr, phent, phnum, execfn) = read_proc_auxv();
    if phdr_addr == 0 || phnum == 0 || phent != core::mem::size_of::<Elf64_Phdr>() {
        return 0;
    }
    let (load_bias, name_ptr) = main_load_bias_and_execfn();
    let (tls_modid, tls_data) = purelibc_arch::tls::main_tls_info();
    let _ = execfn;
    let mut info = dl_phdr_info {
        dlpi_addr: load_bias,
        dlpi_name: name_ptr,
        dlpi_phdr: phdr_addr as *const Elf64_Phdr,
        dlpi_phnum: phnum as u16,
        dlpi_adds: 1,
        dlpi_subs: 0,
        dlpi_tls_modid: tls_modid,
        dlpi_tls_data: tls_data,
    };
    // SAFETY: invoking caller callback with valid stack `dl_phdr_info`.
    let rc = unsafe { cb(&raw mut info, core::mem::size_of::<dl_phdr_info>(), data) };
    if rc != 0 {
        return rc;
    }
    // Also report in-process `dlopen` modules (best-effort; phdrs from map).
    crate::dlfcn::iterate_loaded_phdrs(cb, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn count_cb(
        info: *mut dl_phdr_info,
        size: size_t,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(size, core::mem::size_of::<dl_phdr_info>());
        // SAFETY: `info` and `data` are valid pointers.
        unsafe {
            assert!((*info).dlpi_phnum > 0);
            assert!(!(*info).dlpi_phdr.is_null());
            *data.cast::<c_int>() += 1;
        }
        0
    }

    #[test]
    fn dl_iterate_phdr_visits_executable_program_headers() {
        let mut seen: c_int = 0;
        // SAFETY: `count_cb` and `&mut seen` are valid.
        let rc = unsafe { dl_iterate_phdr(Some(count_cb), (&raw mut seen).cast()) };
        assert_eq!(rc, 0);
        assert!(seen >= 1);
    }
}
