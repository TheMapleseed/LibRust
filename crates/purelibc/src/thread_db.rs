//! NPTL debugger interface stubs (`libthread_db`).

use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;

use crate::errno::{ENOSYS, set_errno};

fn enosys() -> c_int {
    set_errno(ENOSYS);
    -1
}

macro_rules! td_stub {
    ($($name:ident),+ $(,)?) => {
        $(
            /// `libthread_db` stub.
            ///
            /// # Safety
            ///
            /// Pointer arguments follow the `libthread_db` contract.
            #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
            pub unsafe extern "C" fn $name(_a: *mut c_void, _b: *mut c_void, _c: *mut c_void, _d: *mut c_void) -> c_int {
                enosys()
            }
        )+
    };
}

td_stub! {
    td_init,
    td_log,
    td_ta_clear_event,
    td_ta_delete,
    td_ta_enable_stats,
    td_ta_event_addr,
    td_ta_event_getmsg,
    td_ta_get_nthreads,
    td_ta_get_ph,
    td_ta_get_stats,
    td_ta_map_id2thr,
    td_ta_map_lwp2thr,
    td_ta_new,
    td_ta_reset_stats,
    td_ta_set_event,
    td_ta_setconcurrency,
    td_ta_thr_iter,
    td_ta_tsd_iter,
    td_thr_clear_event,
    td_thr_dbresume,
    td_thr_dbsuspend,
    td_thr_event_enable,
    td_thr_event_getmsg,
    td_thr_get_info,
    td_thr_getfpregs,
    td_thr_getgregs,
    td_thr_getxregs,
    td_thr_getxregsize,
    td_thr_set_event,
    td_thr_setfpregs,
    td_thr_setgregs,
    td_thr_setprio,
    td_thr_setsigpending,
    td_thr_setxregs,
    td_thr_sigsetmask,
    td_thr_tlsbase,
    td_thr_tls_get_addr,
    td_thr_tsd,
    td_thr_validate,
}

/// Returns the symbol list for `libthread_db` (`td_symbol_list`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn td_symbol_list() -> *mut *const c_char {
    null_mut()
}
