//! C23 bit and byte utilities (`<stdbit.h>`).
//!
//! The out-of-line definitions behind the header's type-generic macros; the
//! arithmetic lives in [`purelibc_core::stdbit`].

use core::ffi::{c_uchar, c_uint, c_ulong, c_ulonglong, c_ushort};

use purelibc_core::stdbit;

macro_rules! stdbit_exports {
    ($op:ident -> $ret:ty { $($name:ident: $t:ty),+ $(,)? }) => {$(
        #[doc = concat!("C23 `", stringify!($name), "`.")]
        #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
        pub extern "C" fn $name(x: $t) -> $ret {
            stdbit::$op(x)
        }
    )+};
}

macro_rules! stdbit_family {
    ($op:ident -> count, $uc:ident, $us:ident, $ui:ident, $ul:ident, $ull:ident) => {
        stdbit_exports!($op -> c_uint {
            $uc: c_uchar, $us: c_ushort, $ui: c_uint, $ul: c_ulong, $ull: c_ulonglong,
        });
    };
    ($op:ident -> bool, $uc:ident, $us:ident, $ui:ident, $ul:ident, $ull:ident) => {
        stdbit_exports!($op -> bool {
            $uc: c_uchar, $us: c_ushort, $ui: c_uint, $ul: c_ulong, $ull: c_ulonglong,
        });
    };
    ($op:ident -> same, $uc:ident, $us:ident, $ui:ident, $ul:ident, $ull:ident) => {
        stdbit_exports!($op -> c_uchar { $uc: c_uchar });
        stdbit_exports!($op -> c_ushort { $us: c_ushort });
        stdbit_exports!($op -> c_uint { $ui: c_uint });
        stdbit_exports!($op -> c_ulong { $ul: c_ulong });
        stdbit_exports!($op -> c_ulonglong { $ull: c_ulonglong });
    };
}

stdbit_family!(leading_zeros -> count, stdc_leading_zeros_uc, stdc_leading_zeros_us,
    stdc_leading_zeros_ui, stdc_leading_zeros_ul, stdc_leading_zeros_ull);
stdbit_family!(leading_ones -> count, stdc_leading_ones_uc, stdc_leading_ones_us,
    stdc_leading_ones_ui, stdc_leading_ones_ul, stdc_leading_ones_ull);
stdbit_family!(trailing_zeros -> count, stdc_trailing_zeros_uc, stdc_trailing_zeros_us,
    stdc_trailing_zeros_ui, stdc_trailing_zeros_ul, stdc_trailing_zeros_ull);
stdbit_family!(trailing_ones -> count, stdc_trailing_ones_uc, stdc_trailing_ones_us,
    stdc_trailing_ones_ui, stdc_trailing_ones_ul, stdc_trailing_ones_ull);
stdbit_family!(first_leading_zero -> count, stdc_first_leading_zero_uc,
    stdc_first_leading_zero_us, stdc_first_leading_zero_ui, stdc_first_leading_zero_ul,
    stdc_first_leading_zero_ull);
stdbit_family!(first_leading_one -> count, stdc_first_leading_one_uc,
    stdc_first_leading_one_us, stdc_first_leading_one_ui, stdc_first_leading_one_ul,
    stdc_first_leading_one_ull);
stdbit_family!(first_trailing_zero -> count, stdc_first_trailing_zero_uc,
    stdc_first_trailing_zero_us, stdc_first_trailing_zero_ui, stdc_first_trailing_zero_ul,
    stdc_first_trailing_zero_ull);
stdbit_family!(first_trailing_one -> count, stdc_first_trailing_one_uc,
    stdc_first_trailing_one_us, stdc_first_trailing_one_ui, stdc_first_trailing_one_ul,
    stdc_first_trailing_one_ull);
stdbit_family!(count_zeros -> count, stdc_count_zeros_uc, stdc_count_zeros_us,
    stdc_count_zeros_ui, stdc_count_zeros_ul, stdc_count_zeros_ull);
stdbit_family!(count_ones -> count, stdc_count_ones_uc, stdc_count_ones_us,
    stdc_count_ones_ui, stdc_count_ones_ul, stdc_count_ones_ull);
stdbit_family!(has_single_bit -> bool, stdc_has_single_bit_uc, stdc_has_single_bit_us,
    stdc_has_single_bit_ui, stdc_has_single_bit_ul, stdc_has_single_bit_ull);
stdbit_family!(bit_width -> count, stdc_bit_width_uc, stdc_bit_width_us, stdc_bit_width_ui,
    stdc_bit_width_ul, stdc_bit_width_ull);
stdbit_family!(bit_floor -> same, stdc_bit_floor_uc, stdc_bit_floor_us, stdc_bit_floor_ui,
    stdc_bit_floor_ul, stdc_bit_floor_ull);
stdbit_family!(bit_ceil -> same, stdc_bit_ceil_uc, stdc_bit_ceil_us, stdc_bit_ceil_ui,
    stdc_bit_ceil_ul, stdc_bit_ceil_ull);
