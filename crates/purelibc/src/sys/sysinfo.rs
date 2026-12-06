//! System statistics (`<sys/sysinfo.h>`).

use core::ffi::{c_int, c_long};

use pure_syscall::{decode, nr, syscall1, syscall3};

/// Kernel `struct sysinfo` layout used by `sysinfo(2)` on Linux LP64.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sysinfo {
    /// Seconds since boot.
    pub uptime: c_long,
    /// 1/5/15-minute load averages.
    pub loads: [usize; 3],
    /// Total usable main memory size.
    pub totalram: usize,
    /// Available memory size.
    pub freeram: usize,
    /// Amount of shared memory.
    pub sharedram: usize,
    /// Memory used by buffers.
    pub bufferram: usize,
    /// Total swap space size.
    pub totalswap: usize,
    /// Swap space still available.
    pub freeswap: usize,
    /// Number of current processes.
    pub procs: u16,
    /// Explicit padding for alignment.
    pub pad: u16,
    /// Total high memory size.
    pub totalhigh: usize,
    /// Available high memory size.
    pub freehigh: usize,
    /// Memory unit size in bytes.
    pub mem_unit: u32,
    /// Kernel ABI padding to 64-byte alignment.
    pub _f: [u8; 20 - 2 * core::mem::size_of::<usize>() - core::mem::size_of::<u32>()],
}

/// Fills `info` with kernel system statistics (`sysinfo(2)`).
///
/// # Safety
///
/// `info` must point to a writable `struct sysinfo`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sysinfo(info: *mut sysinfo) -> c_int {
    if info.is_null() {
        crate::errno::set_errno(crate::errno::EFAULT);
        return -1;
    }
    // SAFETY: caller provides a writable `sysinfo`.
    crate::ret_c_int(unsafe { syscall1(nr::SYSINFO, info as usize) })
}

fn count_cpu_list(buf: &[u8]) -> c_int {
    // Parse kernel lists like "0-7" / "0-3,5,8-10".
    let mut total = 0i32;
    for part in buf.split(|&b| b == b',' || b == b'\n') {
        if part.is_empty() {
            continue;
        }
        if let Some(dash) = part.iter().position(|&b| b == b'-') {
            let (a, b) = (&part[..dash], &part[dash + 1..]);
            let parse = |s: &[u8]| {
                let mut n = 0i32;
                for &c in s {
                    if !c.is_ascii_digit() {
                        return None;
                    }
                    n = n.saturating_mul(10).saturating_add(i32::from(c - b'0'));
                }
                Some(n)
            };
            if let (Some(lo), Some(hi)) = (parse(a), parse(b))
                && hi >= lo
            {
                total = total.saturating_add(hi - lo + 1);
            }
        } else {
            let mut n = 0i32;
            let mut ok = !part.is_empty();
            for &c in part {
                if !c.is_ascii_digit() {
                    ok = false;
                    break;
                }
                n = n.saturating_mul(10).saturating_add(i32::from(c - b'0'));
            }
            if ok {
                total = total.saturating_add(1);
                let _ = n;
            }
        }
    }
    total.max(1)
}

/// Returns the number of configured processors (`get_nprocs_conf(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn get_nprocs_conf() -> c_int {
    let path = c"/sys/devices/system/cpu/possible";
    // SAFETY: static C string path.
    let fd = unsafe { crate::fcntl::open(path.as_ptr(), crate::fcntl::O_RDONLY, 0) };
    if fd >= 0 {
        let mut buf = [0u8; 256];
        // SAFETY: stack buffer.
        // SAFETY: stack buffer for sysfs contents.
        let n = unsafe {
            crate::unistd::read(fd, buf.as_mut_ptr().cast(), buf.len().saturating_sub(1))
        };
        // SAFETY: `fd` opened above.
        let _ = unsafe { crate::unistd::close(fd) };
        if n > 0 {
            return count_cpu_list(&buf[..n as usize]);
        }
    }
    get_nprocs()
}

/// Returns the number of available processors (`get_nprocs(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn get_nprocs() -> c_int {
    // Prefer `/proc/cpuinfo` online count via `getcpu` affinity width when available;
    // fall back to 1.
    let mut set = [0u8; 128];
    // SAFETY: stack buffer for CPU affinity bits.
    let raw = unsafe {
        syscall3(
            nr::SCHED_GETAFFINITY,
            0,
            set.len(),
            set.as_mut_ptr() as usize,
        )
    };
    match decode(raw) {
        Ok(n) if n > 0 => {
            let bytes = n.min(set.len());
            let mut count = 0i32;
            for b in set.iter().take(bytes) {
                count += b.count_ones() as i32;
            }
            count.max(1)
        }
        _ => 1,
    }
}

/// Returns total physical pages (`get_phys_pages(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn get_phys_pages() -> c_long {
    let mut info = core::mem::MaybeUninit::<sysinfo>::uninit();
    // SAFETY: stack `sysinfo`.
    if unsafe { sysinfo(info.as_mut_ptr()) } != 0 {
        return -1;
    }
    // SAFETY: `sysinfo` succeeded.
    let info = unsafe { info.assume_init() };
    if info.mem_unit == 0 {
        return -1;
    }
    let page = crate::unistd::getpagesize().max(1) as usize;
    (info.totalram.saturating_mul(info.mem_unit as usize) / page) as c_long
}

/// Returns available physical pages (`get_avphys_pages(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn get_avphys_pages() -> c_long {
    let mut info = core::mem::MaybeUninit::<sysinfo>::uninit();
    // SAFETY: stack `sysinfo`.
    if unsafe { sysinfo(info.as_mut_ptr()) } != 0 {
        return -1;
    }
    // SAFETY: `sysinfo` succeeded.
    let info = unsafe { info.assume_init() };
    if info.mem_unit == 0 {
        return -1;
    }
    let page = crate::unistd::getpagesize().max(1) as usize;
    (info.freeram.saturating_mul(info.mem_unit as usize) / page) as c_long
}
