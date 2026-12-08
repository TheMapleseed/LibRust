//! Device number encoding (`<sys/sysmacros.h>`).
//!
//! glibc's 64-bit `dev_t` layout `MMMM Mmmm mmmM MMmm` (M: major hex digit,
//! m: minor hex digit), which extends the kernel's 32-bit `mmmM MMmm`.

use core::ffi::c_uint;

use crate::types::dev_t;

/// The major number of `dev`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gnu_dev_major(dev: dev_t) -> c_uint {
    (((dev & 0x0000_0000_000f_ff00) >> 8) | ((dev & 0xffff_f000_0000_0000) >> 32)) as c_uint
}

/// The minor number of `dev`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gnu_dev_minor(dev: dev_t) -> c_uint {
    ((dev & 0x0000_0000_0000_00ff) | ((dev & 0x0000_0fff_fff0_0000) >> 12)) as c_uint
}

/// The device number with major `major` and minor `minor`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gnu_dev_makedev(major: c_uint, minor: c_uint) -> dev_t {
    let (major, minor) = (dev_t::from(major), dev_t::from(minor));
    ((major & 0x0000_0fff) << 8)
        | ((major & 0xffff_f000) << 32)
        | (minor & 0x0000_00ff)
        | ((minor & 0xffff_ff00) << 12)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_field_width() {
        for (major, minor) in [
            (0, 0),
            (8, 1),
            (0xfff, 0xff),
            (0x1234_5678, 0x9abc_def0),
            (c_uint::MAX, c_uint::MAX),
        ] {
            let dev = gnu_dev_makedev(major, minor);
            assert_eq!((gnu_dev_major(dev), gnu_dev_minor(dev)), (major, minor));
        }
        assert_eq!(gnu_dev_makedev(8, 1), 0x801);
    }
}
