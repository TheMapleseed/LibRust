//! Zero-copy kernel file transfer (`<sys/sendfile.h>`).

use core::ffi::c_int;

use pure_syscall::{nr, syscall4};

use crate::types::{off_t, size_t, ssize_t};

/// Copies up to `count` bytes between `in_fd` and `out_fd` in kernel space (`sendfile(2)`).
///
/// # Safety
///
/// `offset`, if non-null, must point to a valid readable/writable `off_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sendfile(
    out_fd: c_int,
    in_fd: c_int,
    offset: *mut off_t,
    count: size_t,
) -> ssize_t {
    // SAFETY: kernel validates descriptors, optional `offset` pointer, and `count`.
    let raw = unsafe {
        syscall4(
            nr::SENDFILE,
            out_fd as usize,
            in_fd as usize,
            offset as usize,
            count,
        )
    };
    crate::ret_ssize(raw)
}

/// 64-bit alias (`sendfile64`).
///
/// # Safety
///
/// See [`sendfile`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sendfile64(
    out_fd: c_int,
    in_fd: c_int,
    offset: *mut off_t,
    count: size_t,
) -> ssize_t {
    // SAFETY: `off_t` is 64-bit on every supported target.
    unsafe { sendfile(out_fd, in_fd, offset, count) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stdlib::mkstemp;
    use crate::unistd::{SEEK_SET, close, lseek, read, unlink, write};

    #[test]
    fn sendfile_copies_between_descriptors() {
        let mut src_tmpl = *b"/tmp/purelibc-sf-src-XXXXXX\0";
        let mut dst_tmpl = *b"/tmp/purelibc-sf-dst-XXXXXX\0";
        // SAFETY: valid mutable `XXXXXX` templates.
        let src = unsafe { mkstemp(src_tmpl.as_mut_ptr().cast()) };
        // SAFETY: valid mutable `XXXXXX` template.
        let dst = unsafe { mkstemp(dst_tmpl.as_mut_ptr().cast()) };
        assert!(src >= 0 && dst >= 0);

        let payload = b"kernel-sendfile-ok";
        // SAFETY: `payload` is valid.
        let written = unsafe { write(src, payload.as_ptr().cast(), payload.len()) };
        assert_eq!(written, payload.len() as isize);
        let mut off: off_t = 0;
        // SAFETY: `off` is writable on stack.
        let sent = unsafe { sendfile(dst, src, &mut off, payload.len()) };
        assert_eq!(sent, payload.len() as isize);
        assert_eq!(off, payload.len() as off_t);

        assert_eq!(lseek(dst, 0, SEEK_SET), 0);
        let mut read_back = [0u8; 32];
        // SAFETY: `read_back` is writable.
        let n = unsafe { read(dst, read_back.as_mut_ptr().cast(), payload.len()) };
        assert_eq!(n, payload.len() as isize);
        assert_eq!(&read_back[..payload.len()], payload);

        // SAFETY: descriptors and files were created above.
        unsafe {
            assert_eq!(close(src), 0);
            assert_eq!(close(dst), 0);
            assert_eq!(unlink(src_tmpl.as_ptr().cast()), 0);
            assert_eq!(unlink(dst_tmpl.as_ptr().cast()), 0);
        }
    }
}
