//! `_FORTIFY_SOURCE` runtime support (glibc's `debug/`): the fatal-error paths
//! (`__chk_fail`, `__fortify_fail`, `__libc_fatal`), the read-only-memory test
//! behind `%n` checking, and the checked (`__*_chk`) variants of the I/O,
//! wide-character and system interfaces.

pub mod io;
pub mod printf;
pub mod stdio;
pub mod wide;

use core::ffi::{c_char, c_int, c_void};

use crate::link::{Elf64_Phdr, dl_phdr_info};
use crate::sys::uio::writev_nocancel;
use crate::types::{iovec, size_t};

const PT_LOAD: u32 = 1;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

/// Writes `parts` to standard error in one `writev` and aborts, as glibc's
/// `__libc_message` does.
pub(crate) fn libc_message(parts: &[&[u8]]) -> ! {
    let mut iov = [iovec {
        iov_base: core::ptr::null_mut(),
        iov_len: 0,
    }; 4];
    let count = parts.len().min(iov.len());
    for (slot, part) in iov.iter_mut().zip(&parts[..count]) {
        slot.iov_base = part.as_ptr().cast_mut().cast::<c_void>();
        slot.iov_len = part.len();
    }
    // SAFETY: every `iovec` describes a live, readable byte slice.
    let _ = unsafe { writev_nocancel(2, iov.as_ptr(), count as c_int) };
    crate::stdlib::abort()
}

/// Reports `msg` as `*** <msg> ***: terminated` and aborts.
pub(crate) fn fortify_fail(msg: &[u8]) -> ! {
    libc_message(&[b"*** ", msg, b" ***: terminated\n"])
}

/// Reports a buffer overflow caught by a `__*_chk` function and aborts.
pub(crate) fn chk_fail() -> ! {
    fortify_fail(b"buffer overflow detected")
}

/// Writes `msg` verbatim to standard error and aborts (`__libc_fatal`).
pub(crate) fn libc_fatal(msg: &[u8]) -> ! {
    libc_message(&[msg])
}

/// Aborts with `*** buffer overflow detected ***: terminated` (`__chk_fail`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __chk_fail() -> ! {
    chk_fail()
}

/// Aborts with `*** <msg> ***: terminated` (`__fortify_fail`).
///
/// # Safety
///
/// `msg` must be null or a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fortify_fail(msg: *const c_char) -> ! {
    // SAFETY: `msg` is null or NUL-terminated per the caller contract.
    let text = unsafe { crate::ffi::cstr(msg) }.unwrap_or(b"");
    fortify_fail(text)
}

/// Writes `msg` to standard error and aborts (`__libc_fatal`).
///
/// # Safety
///
/// `msg` must be null or a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_fatal(msg: *const c_char) -> ! {
    // SAFETY: `msg` is null or NUL-terminated per the caller contract.
    let text = unsafe { crate::ffi::cstr(msg) }.unwrap_or(b"");
    libc_fatal(text)
}

/// Outcome of [`readonly_area`] (glibc's `enum readonly_error_type`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Readonly {
    /// The whole area is mapped read-only.
    Yes,
    /// Some part of the area is writable (or unmapped).
    Writable,
    /// `/proc/self/maps` is absent or not permitted; the area is unknown.
    ProcfsInaccessible,
    /// `/proc/self/maps` could not be opened for another reason.
    ProcfsOpenFail,
}

/// Result of looking the area up in the loaded ELF objects.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ObjectArea {
    Readonly,
    Writable,
    NotFound,
}

struct ObjectQuery {
    start: usize,
    end: usize,
    page: usize,
    result: ObjectArea,
}

fn align_down(v: usize, page: usize) -> usize {
    v & !(page - 1)
}

fn align_up(v: usize, page: usize) -> usize {
    v.saturating_add(page - 1) & !(page - 1)
}

/// glibc's `_dl_readonly_area` for one object: `None` when the object does not
/// contain the area, otherwise the verdict from its `PT_LOAD`/`PT_GNU_RELRO`.
fn object_verdict(bias: usize, phdrs: &[Elf64_Phdr], q: &ObjectQuery) -> Option<ObjectArea> {
    let segment = |ph: &Elf64_Phdr| {
        let from = bias.wrapping_add(align_down(ph.p_vaddr as usize, q.page));
        let to = bias.wrapping_add(align_up(
            (ph.p_vaddr as usize).wrapping_add(ph.p_filesz as usize),
            q.page,
        ));
        (from, to)
    };
    let contains = phdrs.iter().any(|ph| {
        let (from, to) = segment(ph);
        ph.p_type == PT_LOAD && from <= q.start && q.start < to
    });
    if !contains {
        return None;
    }
    let relro = phdrs.iter().find(|ph| ph.p_type == PT_GNU_RELRO);
    let mut size = q.end - q.start;
    for ph in phdrs.iter().filter(|ph| ph.p_type == PT_LOAD) {
        let (from, to) = segment(ph);
        if !(from < q.end && to > q.start) {
            continue;
        }
        if ph.p_flags & PF_W != 0 {
            let Some(r) = relro else {
                return Some(ObjectArea::Writable);
            };
            let rs = align_down(bias.wrapping_add(r.p_vaddr as usize), q.page);
            let re = align_down(
                bias.wrapping_add(r.p_vaddr as usize)
                    .wrapping_add(r.p_memsz as usize),
                q.page,
            );
            return Some(if rs <= q.start && q.end <= re {
                ObjectArea::Readonly
            } else {
                ObjectArea::Writable
            });
        }
        if ph.p_flags & PF_R == 0 {
            return Some(ObjectArea::Writable);
        }
        if from <= q.start && to >= q.end {
            return Some(ObjectArea::Readonly);
        }
        let covered = to.min(q.end) - from.max(q.start);
        size = size.saturating_sub(covered);
        if size == 0 {
            break;
        }
    }
    Some(if size == 0 {
        ObjectArea::Readonly
    } else {
        ObjectArea::NotFound
    })
}

unsafe extern "C" fn object_area_cb(
    info: *mut dl_phdr_info,
    _size: size_t,
    data: *mut c_void,
) -> c_int {
    // SAFETY: `dl_iterate_phdr` passes a valid record and our `ObjectQuery`.
    let (info, q) = unsafe { (&*info, &mut *data.cast::<ObjectQuery>()) };
    if info.dlpi_phdr.is_null() {
        return 0;
    }
    // SAFETY: `dlpi_phdr` points at `dlpi_phnum` program headers of a loaded object.
    let phdrs =
        unsafe { core::slice::from_raw_parts(info.dlpi_phdr, usize::from(info.dlpi_phnum)) };
    match object_verdict(info.dlpi_addr, phdrs, q) {
        Some(v) => {
            q.result = v;
            1
        }
        None => 0,
    }
}

/// Parses one `/proc/self/maps` line prefix: `from-to perms`.
fn parse_maps_line(line: &[u8]) -> Option<(usize, usize, &[u8])> {
    let dash = line.iter().position(|&b| b == b'-')?;
    let from = parse_hex(&line[..dash])?;
    let rest = &line[dash + 1..];
    let space = rest.iter().position(|&b| b == b' ')?;
    let to = parse_hex(&rest[..space])?;
    Some((from, to, &rest[space + 1..]))
}

fn parse_hex(digits: &[u8]) -> Option<usize> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0usize, |acc, &b| {
        let d = (b as char).to_digit(16)?;
        acc.checked_mul(16)?.checked_add(d as usize)
    })
}

/// glibc's `__readonly_area_fallback`: decides from `/proc/self/maps`.
fn maps_verdict(start: usize, end: usize) -> Readonly {
    // SAFETY: the path is a NUL-terminated literal.
    let fd = unsafe {
        crate::fcntl::openat_raw(
            crate::fcntl::AT_FDCWD,
            c"/proc/self/maps".as_ptr(),
            crate::fcntl::O_RDONLY | crate::fcntl::O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        let e = crate::errno::get_errno();
        // `ENOENT`: no procfs (match glibc fail-open). `EACCES`: procfs is
        // present but locked down — fail closed so writable formats cannot use `%n`.
        return if e == crate::errno::ENOENT {
            Readonly::ProcfsInaccessible
        } else {
            Readonly::ProcfsOpenFail
        };
    }
    let mut size = end - start;
    let mut chunk = [0u8; 4096];
    // Only the address range and permissions at the start of a line matter.
    let mut line = [0u8; 64];
    let mut line_len = 0usize;
    'read: loop {
        // SAFETY: `chunk` is writable for its length.
        let n = unsafe { crate::unistd::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n < 0 && crate::errno::get_errno() == crate::errno::EINTR {
            continue;
        }
        if n <= 0 {
            break;
        }
        for &b in &chunk[..n as usize] {
            if b != b'\n' {
                if line_len < line.len() {
                    line[line_len] = b;
                    line_len += 1;
                }
                continue;
            }
            let Some((from, to, perms)) = parse_maps_line(&line[..line_len]) else {
                break 'read;
            };
            line_len = 0;
            if from < end && to > start {
                if perms.first() != Some(&b'r') || perms.get(1) != Some(&b'-') {
                    break 'read;
                }
                if from <= start && to >= end {
                    size = 0;
                    break 'read;
                }
                let covered = to.min(end) - from.max(start);
                size = size.saturating_sub(covered);
                if size == 0 {
                    break 'read;
                }
            }
        }
    }
    // SAFETY: `fd` was opened above and is closed exactly once.
    let _ = unsafe { crate::unistd::close(fd) };
    if size == 0 {
        Readonly::Yes
    } else {
        Readonly::Writable
    }
}

/// Whether `[ptr, ptr + size)` is read-only memory (glibc's `__readonly_area`):
/// the loaded objects' segments decide first, `/proc/self/maps` otherwise.
pub(crate) fn readonly_area(ptr: *const u8, size: usize) -> Readonly {
    let start = ptr.addr();
    let end = start.saturating_add(size);
    let page = usize::try_from(crate::unistd::getpagesize())
        .ok()
        .filter(|p| p.is_power_of_two())
        .unwrap_or(4096);
    let mut q = ObjectQuery {
        start,
        end,
        page,
        result: ObjectArea::NotFound,
    };
    // SAFETY: the callback only reads the records and writes our query.
    let _ = unsafe {
        crate::link::dl_iterate_phdr(Some(object_area_cb), (&raw mut q).cast::<c_void>())
    };
    match q.result {
        // ELF/`RELRO` alone can go stale after `mprotect(PROT_WRITE)` — confirm
        // with `/proc/self/maps` before allowing `%n`.
        ObjectArea::Readonly => maps_verdict(start, end),
        ObjectArea::Writable => Readonly::Writable,
        ObjectArea::NotFound => maps_verdict(start, end),
    }
}

/// The `PRINTF_FORTIFY` check before a `%n` conversion stores its count: the
/// format (`size` bytes including its terminator) must be read-only memory.
pub(crate) fn check_percent_n_format(format: *const u8, size: usize) {
    match readonly_area(format, size) {
        Readonly::Writable => libc_fatal(b"*** %n in writable segments detected ***\n"),
        Readonly::ProcfsOpenFail => libc_fatal(b"*** procfs could not open ***\n"),
        // Fail closed when procfs is absent: we cannot prove the format is
        // read-only, so `%n` must not proceed.
        Readonly::ProcfsInaccessible => libc_fatal(b"*** procfs inaccessible for %n check ***\n"),
        Readonly::Yes => {}
    }
}

/// The `PRINTF_FORTIFY` check of a positional (`%N$`) format: every argument
/// up to the highest one referenced must be used by some conversion.
pub(crate) fn invalid_positional() -> ! {
    libc_fatal(b"*** invalid %N$ use detected ***\n")
}

/// Fails unless `len` units fit in an object of `objlen` units.
#[inline]
pub(crate) fn check_len(len: usize, objlen: usize) {
    if len > objlen {
        chk_fail();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_are_readonly_and_stack_is_writable() {
        let lit = b"readonly literal\0";
        assert_eq!(readonly_area(lit.as_ptr(), lit.len()), Readonly::Yes);
        let stack = [b'x'; 32];
        assert_eq!(
            readonly_area(stack.as_ptr(), stack.len()),
            Readonly::Writable
        );
    }

    #[test]
    fn maps_line_parsing() {
        let (from, to, perms) = parse_maps_line(b"7f00-7f10 r-xp 0 00:00 0").expect("line");
        assert_eq!((from, to), (0x7f00, 0x7f10));
        assert_eq!(&perms[..2], b"r-");
        assert!(parse_maps_line(b"garbage").is_none());
    }
}
