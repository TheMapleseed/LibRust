//! ONC RPC / XDR ABI stubs (`<rpc/*.h>`).
//!
//! Purelibc exports the historic glibc symbol set so static links resolve.
//! Calls that need a live RPC stack fail with `ENOSYS` / return null until a
//! full implementation lands.

use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;

use crate::errno::{ENOSYS, set_errno};
use crate::types::size_t;

c_data_object! {
    /// Null authentication handle (`_null_auth`).
    #[allow(non_upper_case_globals)]
    pub static mut _null_auth: *mut c_void = zeroed(null_mut());
    strong = "_null_auth";
    weak = [];
}

c_data_object! {
    /// Global RPC create-error state (`rpc_createerr`).
    #[allow(non_upper_case_globals)]
    pub static mut rpc_createerr: [u8; 32] = zeroed([0u8; 32]);
    strong = "rpc_createerr";
    weak = [];
}

c_data_object! {
    /// Server fd set (`svc_fdset`).
    #[allow(non_upper_case_globals)]
    pub static mut svc_fdset: [u8; 128] = zeroed([0u8; 128]);
    strong = "svc_fdset";
    weak = [];
}

c_data_object! {
    /// Server poll fd table (`svc_pollfd`).
    #[allow(non_upper_case_globals)]
    pub static mut svc_pollfd: *mut c_void = zeroed(null_mut());
    strong = "svc_pollfd";
    weak = [];
}

c_data_object! {
    /// Server poll fd count (`svc_max_pollfd`).
    #[allow(non_upper_case_globals)]
    pub static mut svc_max_pollfd: c_int = zeroed(0);
    strong = "svc_max_pollfd";
    weak = [];
}

c_data_object! {
    /// AUTH_DES statistics (`svcauthdes_stats`).
    #[allow(non_upper_case_globals)]
    pub static mut svcauthdes_stats: [u8; 64] = zeroed([0u8; 64]);
    strong = "svcauthdes_stats";
    weak = [];
}

fn enosys_int() -> c_int {
    set_errno(ENOSYS);
    -1
}

fn enosys_ptr() -> *mut c_void {
    set_errno(ENOSYS);
    null_mut()
}

macro_rules! rpc_null {
    ($($name:ident),+ $(,)?) => {
        $(
            /// RPC/XDR stub returning null / failing with `ENOSYS`.
            #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
            pub extern "C" fn $name() -> *mut c_void {
                enosys_ptr()
            }
        )+
    };
}

macro_rules! rpc_false {
    ($($name:ident),+ $(,)?) => {
        $(
            /// XDR codec stub; always returns false.
            ///
            /// # Safety
            ///
            /// Pointer arguments follow the corresponding ONC RPC contract.
            #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
            pub unsafe extern "C" fn $name(_xdrs: *mut c_void, _obj: *mut c_void) -> c_int {
                0
            }
        )+
    };
}

macro_rules! rpc_void {
    ($($name:ident),+ $(,)?) => {
        $(
            /// RPC stub with no effect.
            ///
            /// # Safety
            ///
            /// Pointer arguments follow the corresponding ONC RPC contract.
            #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
            pub unsafe extern "C" fn $name(_arg: *mut c_void) {}
        )+
    };
}

macro_rules! rpc_enosys {
    ($($name:ident),+ $(,)?) => {
        $(
            /// RPC stub failing with `ENOSYS`.
            ///
            /// # Safety
            ///
            /// Pointer arguments follow the corresponding ONC RPC contract.
            #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
            pub unsafe extern "C" fn $name(_arg: *mut c_void) -> c_int {
                enosys_int()
            }
        )+
    };
}

rpc_null! {
    authdes_create,
    authdes_pk_create,
    authnone_create,
    authunix_create,
    authunix_create_default,
    clnt_create,
    clntraw_create,
    clnttcp_create,
    clntudp_bufcreate,
    clntudp_create,
    clntunix_create,
    svcfd_create,
    svcraw_create,
    svctcp_create,
    svcudp_bufcreate,
    svcudp_create,
    svcunix_create,
    svcunixfd_create,
}

rpc_false! {
    xdr_accepted_reply,
    xdr_array,
    xdr_authdes_cred,
    xdr_authdes_verf,
    xdr_authunix_parms,
    xdr_bool,
    xdr_bytes,
    xdr_callhdr,
    xdr_callmsg,
    xdr_char,
    xdr_cryptkeyarg,
    xdr_cryptkeyarg2,
    xdr_cryptkeyres,
    xdr_des_block,
    xdr_double,
    xdr_enum,
    xdr_float,
    xdr_getcredres,
    xdr_hyper,
    xdr_int,
    xdr_int16_t,
    xdr_int32_t,
    xdr_int64_t,
    xdr_int8_t,
    xdr_key_netstarg,
    xdr_key_netstres,
    xdr_keybuf,
    xdr_keystatus,
    xdr_long,
    xdr_longlong_t,
    xdr_netnamestr,
    xdr_netobj,
    xdr_opaque,
    xdr_opaque_auth,
    xdr_pmap,
    xdr_pmaplist,
    xdr_pointer,
    xdr_quad_t,
    xdr_reference,
    xdr_rejected_reply,
    xdr_replymsg,
    xdr_rmtcall_args,
    xdr_rmtcallres,
    xdr_short,
    xdr_string,
    xdr_u_char,
    xdr_u_hyper,
    xdr_u_int,
    xdr_u_long,
    xdr_u_longlong_t,
    xdr_u_quad_t,
    xdr_u_short,
    xdr_uint16_t,
    xdr_uint32_t,
    xdr_uint64_t,
    xdr_uint8_t,
    xdr_union,
    xdr_unixcred,
    xdr_vector,
    xdr_void,
    xdr_wrapstring,
}

rpc_void! {
    svc_exit,
    svc_run,
    svcerr_auth,
    svcerr_decode,
    svcerr_noproc,
    svcerr_noprog,
    svcerr_progvers,
    svcerr_systemerr,
    svcerr_weakauth,
    xdrmem_create,
    xdrrec_create,
    xdrstdio_create,
    xprt_register,
    xprt_unregister,
}

rpc_enosys! {
    authdes_getucred,
    bindresvport,
    callrpc,
    clnt_broadcast,
    endrpcent,
    get_myaddress,
    getrpcbyname,
    getrpcbynumber,
    getrpcent,
    getrpcport,
    pmap_getmaps,
    pmap_getport,
    pmap_rmtcall,
    pmap_set,
    pmap_unset,
    registerrpc,
    setrpcent,
    svc_getreq,
    svc_getreq_common,
    svc_getreq_poll,
    svc_getreqset,
    svc_register,
    svc_sendreply,
    svc_unregister,
    svcudp_enablecache,
    xdrrec_endofrecord,
    xdrrec_eof,
    xdrrec_skiprecord,
    _authenticate,
    _rpc_dtablesize,
    _seterr_reply,
}

/// XDR free stub (`xdr_free`).
///
/// # Safety
///
/// `obj` must match the proc's expected layout when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_free(_proc: *mut c_void, _obj: *mut c_void) {}

/// XDR sizeof stub (`xdr_sizeof`); returns 0.
///
/// # Safety
///
/// Pointer arguments follow the ONC RPC contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_sizeof(_proc: *mut c_void, _obj: *mut c_void) -> size_t {
    0
}

/// Prints an RPC create error (`clnt_pcreateerror`).
///
/// # Safety
///
/// `s` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clnt_pcreateerror(_s: *const c_char) {}

/// Prints an RPC errno (`clnt_perrno`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn clnt_perrno(_num: c_int) {}

/// Prints an RPC client error (`clnt_perror`).
///
/// # Safety
///
/// `clnt`/`s` follow the ONC RPC contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clnt_perror(_clnt: *mut c_void, _s: *const c_char) {}

/// String form of create error (`clnt_spcreateerror`).
///
/// # Safety
///
/// `s` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clnt_spcreateerror(_s: *const c_char) -> *mut c_char {
    null_mut()
}

/// String form of RPC errno (`clnt_sperrno`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn clnt_sperrno(_num: c_int) -> *mut c_char {
    null_mut()
}

/// String form of client error (`clnt_sperror`).
///
/// # Safety
///
/// Pointer arguments follow the ONC RPC contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clnt_sperror(_clnt: *mut c_void, _s: *const c_char) -> *mut c_char {
    null_mut()
}

/// Reentrant RPC name lookup stub (`getrpcbyname_r`).
///
/// # Safety
///
/// Buffer arguments follow the NSS reentrant contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getrpcbyname_r(
    _name: *const c_char,
    _result_buf: *mut c_void,
    _buffer: *mut c_char,
    _buflen: size_t,
    _result: *mut *mut c_void,
) -> c_int {
    enosys_int()
}

/// Reentrant RPC number lookup stub (`getrpcbynumber_r`).
///
/// # Safety
///
/// Buffer arguments follow the NSS reentrant contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getrpcbynumber_r(
    _number: c_int,
    _result_buf: *mut c_void,
    _buffer: *mut c_char,
    _buflen: size_t,
    _result: *mut *mut c_void,
) -> c_int {
    enosys_int()
}

/// Reentrant RPC enumeration stub (`getrpcent_r`).
///
/// # Safety
///
/// Buffer arguments follow the NSS reentrant contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getrpcent_r(
    _result_buf: *mut c_void,
    _buffer: *mut c_char,
    _buflen: size_t,
    _result: *mut *mut c_void,
) -> c_int {
    enosys_int()
}

/// Thread-local RPC createerr (`__rpc_thread_createerr`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __rpc_thread_createerr() -> *mut c_void {
    core::ptr::addr_of_mut!(rpc_createerr).cast()
}

/// Thread-local svc fdset (`__rpc_thread_svc_fdset`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __rpc_thread_svc_fdset() -> *mut c_void {
    core::ptr::addr_of_mut!(svc_fdset).cast()
}

/// Thread-local svc_max_pollfd (`__rpc_thread_svc_max_pollfd`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __rpc_thread_svc_max_pollfd() -> *mut c_int {
    core::ptr::addr_of_mut!(svc_max_pollfd)
}

/// Thread-local svc_pollfd (`__rpc_thread_svc_pollfd`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __rpc_thread_svc_pollfd() -> *mut *mut c_void {
    core::ptr::addr_of_mut!(svc_pollfd)
}
