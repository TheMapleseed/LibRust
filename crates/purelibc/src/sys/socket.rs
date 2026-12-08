//! Berkeley sockets API (`<sys/socket.h>`).

use core::ffi::{c_int, c_uint, c_void};
use core::ptr::null_mut;

use pure_syscall::{nr, syscall2, syscall3, syscall4, syscall5};
pub use purelibc_core::net::{
    AF_INET, AF_INET6, AF_LOCAL, AF_NETLINK, AF_PACKET, AF_UNIX, AF_UNSPEC, KernelMmsghdr,
    KernelMsghdr, MSG_CMSG_CLOEXEC, MSG_CTRUNC, MSG_DONTROUTE, MSG_DONTWAIT, MSG_EOR, MSG_NOSIGNAL,
    MSG_OOB, MSG_PEEK, MSG_TRUNC, MSG_WAITALL, PF_INET, PF_INET6, PF_LOCAL, PF_NETLINK, PF_PACKET,
    PF_UNIX, PF_UNSPEC, SCM_CREDENTIALS, SCM_RIGHTS, SHUT_RD, SHUT_RDWR, SHUT_WR, SIOCATMARK,
    SO_ACCEPTCONN, SO_BROADCAST, SO_DEBUG, SO_DONTROUTE, SO_ERROR, SO_KEEPALIVE, SO_LINGER,
    SO_OOBINLINE, SO_PEERCRED, SO_RCVBUF, SO_RCVLOWAT, SO_RCVTIMEO, SO_REUSEADDR, SO_REUSEPORT,
    SO_SNDBUF, SO_SNDLOWAT, SO_SNDTIMEO, SO_TYPE, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK,
    SOCK_RAW, SOCK_RDM, SOCK_SEQPACKET, SOCK_STREAM, SOL_SOCKET, SOMAXCONN, cmsghdr, linger,
    mmsghdr, msghdr, sa_family_t, sockaddr, sockaddr_storage, ucred,
};
pub use purelibc_core::net::{
    cmsg_align as CMSG_ALIGN, cmsg_len as CMSG_LEN, cmsg_space as CMSG_SPACE,
};

use crate::netinet::in_::{sockaddr_in, sockaddr_in6};
use crate::types::{size_t, socklen_t, ssize_t, timespec};

/// Returns the traditional sockaddr length for `af` (`__libc_sa_len`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __libc_sa_len(af: c_int) -> c_int {
    match af {
        AF_INET => core::mem::size_of::<sockaddr_in>() as c_int,
        AF_INET6 => core::mem::size_of::<sockaddr_in6>() as c_int,
        AF_UNIX => 110, // `sizeof(sockaddr_un)` on Linux (`AF_LOCAL` is the same value)
        AF_NETLINK => 12,
        AF_PACKET => 20,
        _ => 0,
    }
}

/// Returns the next ancillary header after `cmsg` (`__cmsg_nxthdr` / `CMSG_NXTHDR`).
///
/// # Safety
///
/// `mhdr` must describe a valid control buffer; `cmsg` must point inside it.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __cmsg_nxthdr(mhdr: *mut msghdr, cmsg: *mut cmsghdr) -> *mut cmsghdr {
    if mhdr.is_null() || cmsg.is_null() {
        return null_mut();
    }
    let hdr_size = core::mem::size_of::<cmsghdr>();
    // SAFETY: caller guarantees `cmsg` and `mhdr` are valid for these reads.
    let (len, ctrl, ctrl_len) = unsafe {
        (
            (*cmsg).cmsg_len as size_t,
            (*mhdr).msg_control.cast::<u8>(),
            (*mhdr).msg_controllen as size_t,
        )
    };
    if len < hdr_size || ctrl.is_null() {
        return null_mut();
    }
    let cmsg_u = cmsg as usize;
    let next_u = cmsg_u.wrapping_add(CMSG_ALIGN(len));
    let end_u = (ctrl as usize).wrapping_add(ctrl_len);
    if next_u < cmsg_u || next_u.wrapping_add(hdr_size) > end_u {
        return null_mut();
    }
    let next = next_u as *mut cmsghdr;
    // SAFETY: `next` fits a full `cmsghdr` inside the control buffer.
    let next_len = unsafe { (*next).cmsg_len as size_t };
    if next_u.wrapping_add(CMSG_ALIGN(next_len.max(hdr_size))) > end_u {
        return null_mut();
    }
    next
}

fn to_kernel_msghdr(m: &msghdr) -> KernelMsghdr {
    KernelMsghdr {
        msg_name: m.msg_name,
        msg_namelen: m.msg_namelen,
        msg_iov: m.msg_iov,
        msg_iovlen: m.msg_iovlen as size_t,
        msg_control: m.msg_control,
        msg_controllen: m.msg_controllen as size_t,
        msg_flags: m.msg_flags,
    }
}

fn from_kernel_msghdr(dst: &mut msghdr, src: &KernelMsghdr) {
    dst.msg_namelen = src.msg_namelen;
    dst.msg_controllen = src.msg_controllen as socklen_t;
    dst.msg_flags = src.msg_flags;
}

/// Creates a communication endpoint (`socket(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn socket(domain: c_int, socket_type: c_int, protocol: c_int) -> c_int {
    // SAFETY: `socket` takes no pointer arguments.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::SOCKET,
            domain as usize,
            socket_type as usize,
            protocol as usize,
        )
    })
}

/// Creates a pair of connected sockets (`socketpair(2)`).
///
/// # Safety
///
/// `sv` must be writable for two `c_int` values.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn socketpair(
    domain: c_int,
    socket_type: c_int,
    protocol: c_int,
    sv: *mut c_int,
) -> c_int {
    // SAFETY: kernel validates `sv` for writing two descriptors.
    let raw = unsafe {
        syscall4(
            nr::SOCKETPAIR,
            domain as usize,
            socket_type as usize,
            protocol as usize,
            sv as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Binds socket `sockfd` to `addr` (`bind(2)`).
///
/// # Safety
///
/// `addr` must be readable for `addrlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn bind(sockfd: c_int, addr: *const sockaddr, addrlen: socklen_t) -> c_int {
    // SAFETY: kernel validates `addr` over `addrlen` bytes.
    let raw = unsafe { syscall3(nr::BIND, sockfd as usize, addr as usize, addrlen as usize) };
    crate::ret_c_int(raw)
}

/// Marks socket `sockfd` as passive listener (`listen(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn listen(sockfd: c_int, backlog: c_int) -> c_int {
    // SAFETY: `listen` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::LISTEN, sockfd as usize, backlog as usize) })
}

/// Accepts a connection with socket flags (`accept4(2)`).
///
/// # Safety
///
/// When `addr` is non-null, `addrlen` must be non-null and hold the writable capacity of `addr`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn accept4(
    sockfd: c_int,
    addr: *mut sockaddr,
    addrlen: *mut socklen_t,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel validates `addr` and `addrlen` pointers.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::ACCEPT4,
            sockfd as usize,
            addr as usize,
            addrlen as usize,
            flags as usize,
            0,
            0,
        )
    };
    crate::ret_c_int(raw)
}

/// Accepts a connection on listening socket `sockfd` (`accept(2)`).
///
/// # Safety
///
/// See [`accept4`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn accept(
    sockfd: c_int,
    addr: *mut sockaddr,
    addrlen: *mut socklen_t,
) -> c_int {
    // SAFETY: `accept` forwards directly to `accept4` with `flags = 0`.
    unsafe { accept4(sockfd, addr, addrlen, 0) }
}

/// Initiates a connection on `sockfd` (`connect(2)`).
///
/// # Safety
///
/// `addr` must be readable for `addrlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn connect(
    sockfd: c_int,
    addr: *const sockaddr,
    addrlen: socklen_t,
) -> c_int {
    // SAFETY: kernel reads `addrlen` bytes from `addr`.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::CONNECT,
            sockfd as usize,
            addr as usize,
            addrlen as usize,
            0,
            0,
            0,
        )
    };
    crate::ret_c_int(raw)
}

/// Retrieves local bound address of `sockfd` (`getsockname(2)`).
///
/// # Safety
///
/// `addr` must be writable for `*addrlen` bytes; `addrlen` must be readable and writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getsockname(
    sockfd: c_int,
    addr: *mut sockaddr,
    addrlen: *mut socklen_t,
) -> c_int {
    // SAFETY: kernel validates `addr` and `addrlen`.
    let raw = unsafe {
        syscall3(
            nr::GETSOCKNAME,
            sockfd as usize,
            addr as usize,
            addrlen as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Retrieves connected peer address of `sockfd` (`getpeername(2)`).
///
/// # Safety
///
/// `addr` must be writable for `*addrlen` bytes; `addrlen` must be readable and writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getpeername(
    sockfd: c_int,
    addr: *mut sockaddr,
    addrlen: *mut socklen_t,
) -> c_int {
    // SAFETY: kernel validates `addr` and `addrlen`.
    let raw = unsafe {
        syscall3(
            nr::GETPEERNAME,
            sockfd as usize,
            addr as usize,
            addrlen as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Sends bytes on `sockfd` with optional destination address (`sendto(2)`).
///
/// # Safety
///
/// `buf` must be readable for `len` bytes; `dest_addr`, if non-null, must be readable for `addrlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sendto(
    sockfd: c_int,
    buf: *const c_void,
    len: size_t,
    flags: c_int,
    dest_addr: *const sockaddr,
    addrlen: socklen_t,
) -> ssize_t {
    // SAFETY: kernel reads `buf` up to `len` and optional `dest_addr`.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::SENDTO,
            sockfd as usize,
            buf as usize,
            len,
            flags as usize,
            dest_addr as usize,
            addrlen as usize,
        )
    };
    crate::ret_ssize(raw)
}

/// Sends bytes on connected socket `sockfd` (`send(2)`).
///
/// # Safety
///
/// `buf` must be readable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn send(
    sockfd: c_int,
    buf: *const c_void,
    len: size_t,
    flags: c_int,
) -> ssize_t {
    // SAFETY: forwarded to `sendto` with null destination.
    unsafe { sendto(sockfd, buf, len, flags, core::ptr::null(), 0) }
}

/// Receives bytes on `sockfd` with optional peer address output (`recvfrom(2)`).
///
/// # Safety
///
/// `buf` must be writable for `len` bytes; non-null `src_addr`/`addrlen` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn recvfrom(
    sockfd: c_int,
    buf: *mut c_void,
    len: size_t,
    flags: c_int,
    src_addr: *mut sockaddr,
    addrlen: *mut socklen_t,
) -> ssize_t {
    // SAFETY: kernel validates buffers and optional address outputs.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::RECVFROM,
            sockfd as usize,
            buf as usize,
            len,
            flags as usize,
            src_addr as usize,
            addrlen as usize,
        )
    };
    crate::ret_ssize(raw)
}

/// Receives bytes on connected socket `sockfd` (`recv(2)`).
///
/// # Safety
///
/// `buf` must be writable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn recv(
    sockfd: c_int,
    buf: *mut c_void,
    len: size_t,
    flags: c_int,
) -> ssize_t {
    // SAFETY: forwarded to `recvfrom` with null source address outputs.
    unsafe {
        recvfrom(
            sockfd,
            buf,
            len,
            flags,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// Sends a scatter/gather message with optional ancillary data (`sendmsg(2)`).
///
/// # Safety
///
/// `msg` and its nested pointers must remain valid across the call.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sendmsg(sockfd: c_int, msg: *const msghdr, flags: c_int) -> ssize_t {
    if msg.is_null() {
        crate::errno::set_errno(crate::errno::EFAULT);
        return -1;
    }
    // SAFETY: `msg` is non-null and readable.
    let m = unsafe { *msg };
    if m.msg_iovlen < 0 {
        crate::errno::set_errno(crate::errno::EINVAL);
        return -1;
    }

    let clen = m.msg_controllen as usize;
    let mut stack_ctrl = [0u8; 512];
    let mut heap_ctrl: *mut u8 = core::ptr::null_mut();
    let ctrl_ptr = if !m.msg_control.is_null() && clen >= core::mem::size_of::<cmsghdr>() {
        let buf_ptr = if clen <= stack_ctrl.len() {
            stack_ctrl.as_mut_ptr()
        } else {
            heap_ctrl = crate::malloc::malloc(clen).cast::<u8>();
            if heap_ctrl.is_null() {
                crate::errno::set_errno(crate::errno::ENOMEM);
                return -1;
            }
            heap_ctrl
        };
        // SAFETY: `m.msg_control` is readable for `clen` bytes; `buf_ptr` is writable for `clen`.
        unsafe {
            core::ptr::copy_nonoverlapping(m.msg_control.cast::<u8>(), buf_ptr, clen);
            let mut off = 0usize;
            while off + core::mem::size_of::<cmsghdr>() <= clen {
                let hdr = buf_ptr.add(off).cast::<cmsghdr>();
                let len = (*hdr).cmsg_len;
                if len < core::mem::size_of::<cmsghdr>() {
                    break;
                }
                let step = CMSG_ALIGN(len);
                if step == 0 {
                    break;
                }
                off = off.saturating_add(step);
            }
        }
        buf_ptr.cast::<c_void>()
    } else {
        m.msg_control
    };

    let kmsg = KernelMsghdr {
        msg_name: m.msg_name,
        msg_namelen: m.msg_namelen,
        msg_iov: m.msg_iov,
        msg_iovlen: m.msg_iovlen as size_t,
        msg_control: ctrl_ptr,
        msg_controllen: clen,
        msg_flags: m.msg_flags,
    };
    let mut cleanup_node = crate::pthread::CleanupNode::new();
    if !heap_ctrl.is_null() {
        // SAFETY: `cleanup_node` stays live on this stack frame until popped below; `heap_ctrl` came from `malloc`.
        unsafe {
            crate::pthread::__purelibc_cleanup_push(
                &raw mut cleanup_node,
                Some(crate::malloc::free),
                heap_ctrl.cast(),
            );
        }
    }
    // SAFETY: kernel validates `kmsg` and referenced buffers.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::SENDMSG,
            sockfd as usize,
            (&raw const kmsg) as usize,
            flags as usize,
            0,
            0,
            0,
        )
    };
    if !heap_ctrl.is_null() {
        // SAFETY: matches `__purelibc_cleanup_push` above and executes `free(heap_ctrl)`.
        unsafe { crate::pthread::__purelibc_cleanup_pop(&raw mut cleanup_node, 1) };
    }
    crate::ret_ssize(raw)
}

/// Receives a scatter/gather message with optional ancillary data (`recvmsg(2)`).
///
/// # Safety
///
/// `msg` and its nested writable buffers must remain valid across the call.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn recvmsg(sockfd: c_int, msg: *mut msghdr, flags: c_int) -> ssize_t {
    if msg.is_null() {
        crate::errno::set_errno(crate::errno::EFAULT);
        return -1;
    }
    // SAFETY: `msg` is non-null and readable/writable.
    let m = unsafe { *msg };
    if m.msg_iovlen < 0 {
        crate::errno::set_errno(crate::errno::EINVAL);
        return -1;
    }
    let mut kmsg = KernelMsghdr {
        msg_name: m.msg_name,
        msg_namelen: m.msg_namelen,
        msg_iov: m.msg_iov,
        msg_iovlen: m.msg_iovlen as size_t,
        msg_control: m.msg_control,
        msg_controllen: m.msg_controllen as size_t,
        msg_flags: m.msg_flags,
    };
    // SAFETY: kernel validates `kmsg` and referenced writable buffers.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::RECVMSG,
            sockfd as usize,
            (&raw mut kmsg) as usize,
            flags as usize,
            0,
            0,
            0,
        )
    };
    let res = crate::ret_ssize(raw);
    if res >= 0 {
        // SAFETY: `msg` is non-null and writable; update received lengths and flags.
        unsafe {
            from_kernel_msghdr(&mut *msg, &kmsg);
        }
    }
    res
}

/// Sends multiple messages on a socket (`sendmmsg(2)`).
///
/// # Safety
///
/// `msgvec` must point to `vlen` readable/writable `mmsghdr` entries.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sendmmsg(
    sockfd: c_int,
    msgvec: *mut mmsghdr,
    vlen: c_uint,
    flags: c_int,
) -> c_int {
    if vlen == 0 {
        return 0;
    }
    if msgvec.is_null() {
        crate::errno::set_errno(crate::errno::EFAULT);
        return -1;
    }
    let n = vlen as usize;
    // Prefer a stack buffer for the common small-batch case.
    let mut stack = [KernelMmsghdr {
        msg_hdr: KernelMsghdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: core::ptr::null_mut(),
            msg_iovlen: 0,
            msg_control: core::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        },
        msg_len: 0,
    }; 8];
    let heap = if n > stack.len() {
        let p = crate::malloc::malloc(n * core::mem::size_of::<KernelMmsghdr>())
            .cast::<KernelMmsghdr>();
        if p.is_null() {
            crate::errno::set_errno(crate::errno::ENOMEM);
            return -1;
        }
        p
    } else {
        core::ptr::null_mut()
    };
    let kvec = if heap.is_null() {
        stack.as_mut_ptr()
    } else {
        heap
    };
    // SAFETY: `msgvec` has `n` entries; `kvec` is writable for `n` kernel entries.
    unsafe {
        for i in 0..n {
            let m = &*msgvec.add(i);
            *kvec.add(i) = KernelMmsghdr {
                msg_hdr: to_kernel_msghdr(&m.msg_hdr),
                msg_len: 0,
            };
        }
    }
    let mut cleanup_node = crate::pthread::CleanupNode::new();
    if !heap.is_null() {
        // SAFETY: cleanup pops `free(heap)` if cancelled during the syscall.
        unsafe {
            crate::pthread::__purelibc_cleanup_push(
                &raw mut cleanup_node,
                Some(crate::malloc::free),
                heap.cast(),
            );
        }
    }
    // SAFETY: kernel validates `kvec` over `vlen` entries.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::SENDMMSG,
            sockfd as usize,
            kvec as usize,
            vlen as usize,
            flags as usize,
            0,
            0,
        )
    };
    let res = crate::ret_c_int(raw);
    if res > 0 {
        let sent = res as usize;
        // SAFETY: copy transferred lengths back into caller entries.
        unsafe {
            for i in 0..sent {
                (*msgvec.add(i)).msg_len = (*kvec.add(i)).msg_len;
            }
        }
    }
    if !heap.is_null() {
        // SAFETY: matches `__purelibc_cleanup_push` above.
        unsafe { crate::pthread::__purelibc_cleanup_pop(&raw mut cleanup_node, 1) };
    }
    res
}

/// Receives multiple messages on a socket (`recvmmsg(2)`).
///
/// # Safety
///
/// `msgvec` must point to `vlen` writable `mmsghdr` entries; `timeout`, if non-null, must
/// be readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn recvmmsg(
    sockfd: c_int,
    msgvec: *mut mmsghdr,
    vlen: c_uint,
    flags: c_int,
    timeout: *mut timespec,
) -> c_int {
    if vlen == 0 {
        return 0;
    }
    if msgvec.is_null() {
        crate::errno::set_errno(crate::errno::EFAULT);
        return -1;
    }
    let n = vlen as usize;
    let mut stack = [KernelMmsghdr {
        msg_hdr: KernelMsghdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: core::ptr::null_mut(),
            msg_iovlen: 0,
            msg_control: core::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        },
        msg_len: 0,
    }; 8];
    let heap = if n > stack.len() {
        let p = crate::malloc::malloc(n * core::mem::size_of::<KernelMmsghdr>())
            .cast::<KernelMmsghdr>();
        if p.is_null() {
            crate::errno::set_errno(crate::errno::ENOMEM);
            return -1;
        }
        p
    } else {
        core::ptr::null_mut()
    };
    let kvec = if heap.is_null() {
        stack.as_mut_ptr()
    } else {
        heap
    };
    // SAFETY: convert userspace msghdr layout to kernel layout.
    unsafe {
        for i in 0..n {
            let m = &*msgvec.add(i);
            *kvec.add(i) = KernelMmsghdr {
                msg_hdr: to_kernel_msghdr(&m.msg_hdr),
                msg_len: 0,
            };
        }
    }
    let mut cleanup_node = crate::pthread::CleanupNode::new();
    if !heap.is_null() {
        // SAFETY: cleanup pops `free(heap)` if cancelled during the syscall.
        unsafe {
            crate::pthread::__purelibc_cleanup_push(
                &raw mut cleanup_node,
                Some(crate::malloc::free),
                heap.cast(),
            );
        }
    }
    // SAFETY: kernel validates `kvec` and optional `timeout`.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::RECVMMSG,
            sockfd as usize,
            kvec as usize,
            vlen as usize,
            flags as usize,
            timeout as usize,
            0,
        )
    };
    let res = crate::ret_c_int(raw);
    if res > 0 {
        let got = res as usize;
        // SAFETY: copy lengths/flags back into caller entries.
        unsafe {
            for i in 0..got {
                let k = &*kvec.add(i);
                let m = &mut *msgvec.add(i);
                from_kernel_msghdr(&mut m.msg_hdr, &k.msg_hdr);
                m.msg_len = k.msg_len;
            }
        }
    }
    if !heap.is_null() {
        // SAFETY: matches `__purelibc_cleanup_push` above.
        unsafe { crate::pthread::__purelibc_cleanup_pop(&raw mut cleanup_node, 1) };
    }
    res
}

/// Shuts down part or all of a full-duplex connection (`shutdown(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn shutdown(sockfd: c_int, how: c_int) -> c_int {
    // SAFETY: `shutdown` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::SHUTDOWN, sockfd as usize, how as usize) })
}

/// Tests whether `sockfd` is currently pointing at out-of-band data mark (`sockatmark`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sockatmark(sockfd: c_int) -> c_int {
    let mut mark: c_int = 0;
    // SAFETY: `mark` is a live `c_int` writable by `SIOCATMARK`.
    let rc = unsafe { crate::sys::ioctl::ioctl(sockfd, SIOCATMARK, &raw mut mark) };
    if rc < 0 { -1 } else { c_int::from(mark != 0) }
}

/// Sets socket option (`setsockopt(2)`).
///
/// # Safety
///
/// `optval` must be readable for `optlen` bytes (when non-null).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setsockopt(
    sockfd: c_int,
    level: c_int,
    optname: c_int,
    optval: *const c_void,
    optlen: socklen_t,
) -> c_int {
    // SAFETY: kernel validates option buffer and length.
    let raw = unsafe {
        syscall5(
            nr::SETSOCKOPT,
            sockfd as usize,
            level as usize,
            optname as usize,
            optval as usize,
            optlen as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Gets socket option (`getsockopt(2)`).
///
/// # Safety
///
/// `optval` must be writable for `*optlen` bytes; `optlen` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getsockopt(
    sockfd: c_int,
    level: c_int,
    optname: c_int,
    optval: *mut c_void,
    optlen: *mut socklen_t,
) -> c_int {
    // SAFETY: kernel validates option output buffer and length pointer.
    let raw = unsafe {
        syscall5(
            nr::GETSOCKOPT,
            sockfd as usize,
            level as usize,
            optname as usize,
            optval as usize,
            optlen as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Returns 1 if `fd` is of file type `fdtype` (an `S_IF*` value), 0 if not,
/// or -1 when `fd` cannot be examined. `errno` is preserved.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isfdtype(fd: c_int, fdtype: c_int) -> c_int {
    let mut st = crate::sys::stat::stat::default();
    let saved = crate::errno::get_errno();
    // SAFETY: `st` is a writable local.
    let rc = unsafe { crate::sys::stat::fstat(fd, &mut st) };
    crate::errno::set_errno(saved);
    if rc != 0 {
        return rc;
    }
    c_int::from(st.st_mode & crate::sys::stat::S_IFMT == fdtype as crate::types::mode_t)
}

c_function_alias! {
    "__connect" => connect,
    "__send" => send,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netinet::in_::{in_addr, sockaddr_in};
    use crate::unistd::close;

    #[test]
    fn socketpair_transfers_unix_stream_bytes() {
        let mut sv = [-1 as c_int; 2];
        // SAFETY: `sv` holds 2 integers.
        let sp = unsafe { socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv.as_mut_ptr()) };
        assert_eq!(sp, 0);
        let msg = b"unix-pair";
        // SAFETY: `msg` has 9 readable bytes.
        let sn = unsafe { send(sv[0], msg.as_ptr().cast(), msg.len(), 0) };
        assert_eq!(sn, msg.len() as isize);
        let mut out = [0u8; 16];
        // SAFETY: `out` has 16 writable bytes.
        let rn = unsafe { recv(sv[1], out.as_mut_ptr().cast(), out.len(), 0) };
        assert_eq!(rn, msg.len() as isize);
        assert_eq!(&out[..msg.len()], msg);
        // SAFETY: descriptors opened above.
        unsafe {
            assert_eq!(close(sv[0]), 0);
            assert_eq!(close(sv[1]), 0);
        }
    }

    #[test]
    fn loopback_tcp_round_trip_works() {
        let srv = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        assert!(srv >= 0);

        let one: c_int = 1;
        // SAFETY: `one` is readable for 4 bytes.
        let sso = unsafe {
            setsockopt(
                srv,
                SOL_SOCKET,
                SO_REUSEADDR,
                (&raw const one).cast(),
                core::mem::size_of::<c_int>() as socklen_t,
            )
        };
        assert_eq!(sso, 0);

        let addr = sockaddr_in {
            sin_family: AF_INET as sa_family_t,
            sin_port: 0,
            sin_addr: in_addr {
                s_addr: crate::arpa::inet::htonl(0x7f00_0001),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: `addr` is readable for `size_of::<sockaddr_in>()`.
        let brc = unsafe {
            bind(
                srv,
                (&raw const addr).cast(),
                core::mem::size_of::<sockaddr_in>() as socklen_t,
            )
        };
        assert_eq!(brc, 0);
        assert_eq!(listen(srv, 4), 0);

        let mut bound = sockaddr_in::default();
        let mut blen = core::mem::size_of::<sockaddr_in>() as socklen_t;
        // SAFETY: `bound` and `blen` are writable.
        let gn = unsafe { getsockname(srv, (&raw mut bound).cast(), &mut blen) };
        assert_eq!(gn, 0);
        assert_ne!(bound.sin_port, 0);

        let cli = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        assert!(cli >= 0);
        // SAFETY: `bound` holds valid loopback server port.
        let crc = unsafe { connect(cli, (&raw const bound).cast(), blen) };
        assert_eq!(crc, 0);
        // SAFETY: accepting pending connection with null peer address.
        let acc = unsafe {
            accept4(
                srv,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                SOCK_CLOEXEC,
            )
        };
        assert!(acc >= 0);

        let ping = b"tcp-ok";
        // SAFETY: `ping` is readable.
        let sn = unsafe { send(cli, ping.as_ptr().cast(), ping.len(), 0) };
        assert_eq!(sn, ping.len() as isize);
        let mut pong = [0u8; 16];
        // SAFETY: `pong` is writable.
        let rn = unsafe { recv(acc, pong.as_mut_ptr().cast(), pong.len(), 0) };
        assert_eq!(rn, ping.len() as isize);
        assert_eq!(&pong[..ping.len()], ping);

        // SAFETY: sockets were created above.
        unsafe {
            assert_eq!(close(acc), 0);
            assert_eq!(close(cli), 0);
            assert_eq!(close(srv), 0);
        }
    }
}
