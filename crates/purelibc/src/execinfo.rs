//! Stack backtrace helpers (`<execinfo.h>`).

use core::ffi::{c_char, c_int, c_void};
use core::ptr::{null, null_mut};

use crate::dlfcn::{Dl_info, dladdr};
use crate::malloc::malloc;
use crate::string::strlen;
use crate::unistd::write;

const SYM_BUF: usize = 256;

/// Walks the frame-pointer chain into `array` (`backtrace(3)`).
///
/// # Safety
///
/// `array` must be writable for `size` pointers when `size > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn backtrace(array: *mut *mut c_void, size: c_int) -> c_int {
    if array.is_null() || size <= 0 {
        return 0;
    }
    let mut count = 0i32;
    let mut fp = current_frame_pointer();
    while count < size {
        if !frame_ok(fp) {
            break;
        }
        // SAFETY: `fp` points at a saved frame record `[prev_fp, return_addr]`.
        let return_addr = unsafe { *fp.add(1) };
        if !code_addr_ok(return_addr) {
            break;
        }
        // SAFETY: write the collected return address.
        unsafe {
            *array.add(count as usize) = return_addr;
        }
        count += 1;
        // SAFETY: follow the previous frame pointer.
        let next = unsafe { *fp as *mut *mut c_void };
        if next.is_null() || (next as usize) <= (fp as usize) {
            break;
        }
        fp = next;
    }
    count
}

/// Formats `array` as malloc'd strings (`backtrace_symbols(3)`).
///
/// # Safety
///
/// `array` must be readable for `size` pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn backtrace_symbols(
    array: *const *mut c_void,
    size: c_int,
) -> *mut *mut c_char {
    if array.is_null() || size <= 0 {
        return null_mut();
    }
    let n = size as usize;
    let ptr_bytes = n.saturating_mul(core::mem::size_of::<*mut c_char>());
    let total = ptr_bytes.saturating_add(n.saturating_mul(SYM_BUF));
    let block = malloc(total.max(1)).cast::<u8>();
    if block.is_null() {
        return null_mut();
    }
    let strings = block.cast::<*mut c_char>();
    // SAFETY: string payloads follow the pointer table.
    let mut payload = unsafe { block.add(ptr_bytes) }.cast::<c_char>();
    for i in 0..n {
        // SAFETY: store pointer into the table.
        unsafe {
            *strings.add(i) = payload;
        }
        // SAFETY: read the caller's collected address.
        let addr = unsafe { *array.add(i) };
        format_frame(addr, payload, SYM_BUF);
        // SAFETY: advance to the next fixed-size slot.
        payload = unsafe { payload.add(SYM_BUF) };
    }
    strings
}

/// Writes formatted frames to `fd` (`backtrace_symbols_fd(3)`).
///
/// # Safety
///
/// `array` must be readable for `size` pointers; `fd` must be a writable descriptor.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn backtrace_symbols_fd(array: *const *mut c_void, size: c_int, fd: c_int) {
    if array.is_null() || size <= 0 || fd < 0 {
        return;
    }
    let mut buf = [0u8; SYM_BUF + 1];
    for i in 0..size as usize {
        // SAFETY: read the collected address.
        let addr = unsafe { *array.add(i) };
        format_frame(addr, buf.as_mut_ptr().cast(), SYM_BUF);
        // SAFETY: measure the formatted line.
        let len = unsafe { strlen(buf.as_ptr().cast()) };
        buf[len.min(SYM_BUF - 1)] = b'\n';
        let out_len = len.min(SYM_BUF - 1) + 1;
        // SAFETY: write the line to `fd`.
        let _ = unsafe { write(fd, buf.as_ptr().cast(), out_len) };
    }
}

fn format_frame(addr: *mut c_void, out: *mut c_char, out_len: usize) {
    if out.is_null() || out_len == 0 {
        return;
    }
    let mut info = Dl_info {
        dli_fname: null(),
        dli_fbase: null_mut(),
        dli_sname: null(),
        dli_saddr: null_mut(),
    };
    // SAFETY: resolve the address via the dynamic linker.
    let ok = unsafe { dladdr(addr, &raw mut info) } != 0;
    let mut tmp = [0u8; SYM_BUF];
    let written = if ok && !info.dli_sname.is_null() {
        // SAFETY: `dli_sname` is a NUL-terminated symbol name from the loader.
        let name = unsafe { cstr_bytes(info.dli_sname) };
        let off = (addr as usize).wrapping_sub(info.dli_saddr as usize);
        format_into(&mut tmp, name, addr as usize, off)
    } else if ok && !info.dli_fname.is_null() {
        // SAFETY: `dli_fname` is a NUL-terminated path from the loader.
        let name = unsafe { cstr_bytes(info.dli_fname) };
        let off = (addr as usize).wrapping_sub(info.dli_fbase as usize);
        format_into(&mut tmp, name, addr as usize, off)
    } else {
        format_addr_only(&mut tmp, addr as usize)
    };
    let copy = written.min(out_len.saturating_sub(1));
    // SAFETY: copy the formatted bytes and terminate.
    unsafe {
        if copy > 0 {
            core::ptr::copy_nonoverlapping(tmp.as_ptr().cast::<c_char>(), out, copy);
        }
        *out.add(copy) = 0;
    }
}

fn format_into(buf: &mut [u8], name: &[u8], addr: usize, off: usize) -> usize {
    // "name(addr+off)" style kept short for the fixed buffer.
    let mut i = 0usize;
    for &b in name.iter().take(buf.len().saturating_sub(32)) {
        buf[i] = b;
        i += 1;
    }
    i = push_str(buf, i, b" [0x");
    i = push_hex(buf, i, addr);
    i = push_str(buf, i, b"+0x");
    i = push_hex(buf, i, off);
    i = push_str(buf, i, b"]");
    if i < buf.len() {
        buf[i] = 0;
    }
    i
}

fn format_addr_only(buf: &mut [u8], addr: usize) -> usize {
    let mut i = push_str(buf, 0, b"[0x");
    i = push_hex(buf, i, addr);
    i = push_str(buf, i, b"]");
    if i < buf.len() {
        buf[i] = 0;
    }
    i
}

fn push_str(buf: &mut [u8], mut i: usize, s: &[u8]) -> usize {
    for &b in s {
        if i >= buf.len() {
            break;
        }
        buf[i] = b;
        i += 1;
    }
    i
}

fn push_hex(buf: &mut [u8], mut i: usize, mut v: usize) -> usize {
    let mut tmp = [0u8; 16];
    let mut n = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while v > 0 && n < tmp.len() {
            let d = (v & 0xf) as u8;
            tmp[n] = if d < 10 { b'0' + d } else { b'a' + (d - 10) };
            n += 1;
            v >>= 4;
        }
    }
    while n > 0 {
        n -= 1;
        if i >= buf.len() {
            break;
        }
        buf[i] = tmp[n];
        i += 1;
    }
    i
}

/// # Safety
///
/// `p` must be null or a valid NUL-terminated C string.
unsafe fn cstr_bytes(p: *const c_char) -> &'static [u8] {
    if p.is_null() {
        return b"";
    }
    // SAFETY: caller guarantees a C string.
    let len = unsafe { strlen(p) };
    // SAFETY: `p` is readable for `len` bytes.
    unsafe { core::slice::from_raw_parts(p.cast::<u8>(), len) }
}

fn current_frame_pointer() -> *mut *mut c_void {
    #[cfg(target_arch = "x86_64")]
    {
        let fp: *mut *mut c_void;
        // SAFETY: read the current frame pointer register.
        unsafe {
            core::arch::asm!("mov {}, rbp", out(reg) fp, options(nostack, nomem, preserves_flags));
        }
        fp
    }
    #[cfg(target_arch = "aarch64")]
    {
        let fp: *mut *mut c_void;
        // SAFETY: read the frame pointer (x29).
        unsafe {
            core::arch::asm!("mov {}, x29", out(reg) fp, options(nostack, nomem, preserves_flags));
        }
        fp
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        null_mut()
    }
}

fn frame_ok(fp: *mut *mut c_void) -> bool {
    let u = fp as usize;
    (0x1000..0x0000_8000_0000_0000).contains(&u)
        && u.is_multiple_of(core::mem::align_of::<*mut c_void>())
}

fn code_addr_ok(addr: *mut c_void) -> bool {
    let u = addr as usize;
    (0x1000..0x0000_8000_0000_0000).contains(&u)
}

c_function_alias! {
    "__backtrace" => backtrace,
    "__backtrace_symbols" => backtrace_symbols,
    "__backtrace_symbols_fd" => backtrace_symbols_fd,
}
