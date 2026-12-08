//! Remote command / rhosts / DES key ABI stubs (`rcmd(3)`, `rexec(3)`, `key_*`).

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};

use crate::errno::{EINVAL, ENOSYS, set_errno};

c_data_object! {
    /// Error string pointer for `rcmd` (`__rcmd_errstr`).
    #[allow(non_upper_case_globals)]
    pub static mut __rcmd_errstr: *const c_char = zeroed(core::ptr::null());
    strong = "__rcmd_errstr";
    weak = [];
}

c_data_object! {
    /// Whether `.rhosts` is consulted (`__check_rhosts_file`).
    #[allow(non_upper_case_globals)]
    pub static mut __check_rhosts_file: c_int = data(1) [".long 1"];
    strong = "__check_rhosts_file";
    weak = [];
}

c_data_object! {
    /// rexec option word (`rexecoptions`).
    #[allow(non_upper_case_globals)]
    pub static mut rexecoptions: c_int = zeroed(0);
    strong = "rexecoptions";
    weak = [];
}

c_data_object! {
    /// Local key-service hooks (always null).
    #[allow(non_upper_case_globals)]
    pub static mut __key_decryptsession_pk_LOCAL: *mut c_void = zeroed(core::ptr::null_mut());
    strong = "__key_decryptsession_pk_LOCAL";
    weak = [];
}

c_data_object! {
    /// Local key-service hooks (always null).
    #[allow(non_upper_case_globals)]
    pub static mut __key_encryptsession_pk_LOCAL: *mut c_void = zeroed(core::ptr::null_mut());
    strong = "__key_encryptsession_pk_LOCAL";
    weak = [];
}

c_data_object! {
    /// Local key-service hooks (always null).
    #[allow(non_upper_case_globals)]
    pub static mut __key_gendes_LOCAL: *mut c_void = zeroed(core::ptr::null_mut());
    strong = "__key_gendes_LOCAL";
    weak = [];
}

fn enosys() -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Opens a remote shell (`rcmd(3)`); not implemented.
///
/// # Safety
///
/// Pointer arguments follow the BSD `rcmd` contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rcmd(
    _ahost: *mut *mut c_char,
    _inport: c_uint,
    _locuser: *const c_char,
    _remuser: *const c_char,
    _cmd: *const c_char,
    _fd2p: *mut c_int,
) -> c_int {
    enosys()
}

/// Address-family aware `rcmd` (`rcmd_af(3)`).
///
/// # Safety
///
/// See [`rcmd`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rcmd_af(
    _ahost: *mut *mut c_char,
    _inport: c_uint,
    _locuser: *const c_char,
    _remuser: *const c_char,
    _cmd: *const c_char,
    _fd2p: *mut c_int,
    _af: c_int,
) -> c_int {
    enosys()
}

/// Remote execution helper (`rexec(3)`); not implemented.
///
/// # Safety
///
/// Pointer arguments follow the BSD `rexec` contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rexec(
    _ahost: *mut *mut c_char,
    _inport: c_int,
    _user: *const c_char,
    _passwd: *const c_char,
    _cmd: *const c_char,
    _fd2p: *mut c_int,
) -> c_int {
    enosys()
}

/// Address-family aware `rexec` (`rexec_af(3)`).
///
/// # Safety
///
/// See [`rexec`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rexec_af(
    _ahost: *mut *mut c_char,
    _inport: c_int,
    _user: *const c_char,
    _passwd: *const c_char,
    _cmd: *const c_char,
    _fd2p: *mut c_int,
    _af: c_int,
) -> c_int {
    enosys()
}

/// Allocates a reserved port (`rresvport(3)`); not implemented.
///
/// # Safety
///
/// `port` must be writable when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rresvport(port: *mut c_int) -> c_int {
    if port.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    enosys()
}

/// Address-family aware reserved port (`rresvport_af(3)`).
///
/// # Safety
///
/// `port` must be writable when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rresvport_af(port: *mut c_int, _af: c_int) -> c_int {
    // SAFETY: forwarded.
    unsafe { rresvport(port) }
}

/// Validates remote user access (`ruserok(3)`); always denies.
///
/// # Safety
///
/// Strings must be NUL-terminated when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ruserok(
    _rhost: *const c_char,
    _superuser: c_int,
    _ruser: *const c_char,
    _luser: *const c_char,
) -> c_int {
    -1
}

/// Address-family aware `ruserok` (`ruserok_af(3)`).
///
/// # Safety
///
/// See [`ruserok`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ruserok_af(
    _rhost: *const c_char,
    _superuser: c_int,
    _ruser: *const c_char,
    _luser: *const c_char,
    _af: c_int,
) -> c_int {
    -1
}

/// Address-based `ruserok` (`iruserok(3)`); always denies.
///
/// # Safety
///
/// Pointers follow the BSD contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iruserok(
    _raddr: c_uint,
    _superuser: c_int,
    _ruser: *const c_char,
    _luser: *const c_char,
) -> c_int {
    -1
}

/// Address-family aware `iruserok` (`iruserok_af(3)`).
///
/// # Safety
///
/// Pointers follow the BSD contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iruserok_af(
    _raddr: *const c_void,
    _superuser: c_int,
    _ruser: *const c_char,
    _luser: *const c_char,
    _af: c_int,
) -> c_int {
    -1
}

/// Validates a user in `.rhosts` (`__ivaliduser`); always denies.
///
/// # Safety
///
/// `host`/`luser`/`ruser` NUL-terminated when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __ivaliduser(
    _host: *const c_char,
    _raddr: c_ulong,
    _luser: *const c_char,
    _ruser: *const c_char,
) -> c_int {
    -1
}

/// Reads username/password for rexec (`ruserpass(3)`); not implemented.
///
/// # Safety
///
/// Pointers follow the BSD contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ruserpass(
    _host: *const c_char,
    _user: *mut *mut c_char,
    _passwd: *mut *mut c_char,
) -> c_int {
    enosys()
}

/// RPC timed request stub (`rtime(3)`).
///
/// # Safety
///
/// Pointers follow the BSD contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rtime(
    _addrp: *mut c_void,
    _timep: *mut c_void,
    _timeout: *mut c_void,
) -> c_int {
    enosys()
}

macro_rules! key_enosys {
    ($($name:ident),+ $(,)?) => {
        $(
            /// Secure RPC key stub; fails with `ENOSYS`.
            ///
            /// # Safety
            ///
            /// Pointers follow the historic `key_*.h` contract.
            #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
            pub unsafe extern "C" fn $name(_a: *mut c_void) -> c_int {
                enosys()
            }
        )+
    };
}

key_enosys! {
    key_decryptsession,
    key_decryptsession_pk,
    key_encryptsession,
    key_encryptsession_pk,
    key_gendes,
    key_get_conv,
    key_setnet,
    key_setsecret,
    getpublickey,
    getsecretkey,
    getnetname,
    host2netname,
    netname2host,
    netname2user,
    user2netname,
    passwd2des,
    xencrypt,
    xdecrypt,
}

/// Reports whether a secret key is set (`key_secretkey_is_set`); always 0.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn key_secretkey_is_set() -> c_int {
    0
}

/// DES CBC crypt stub (`cbc_crypt`); not implemented.
///
/// # Safety
///
/// Buffer pointers follow the SunRPC DES API.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cbc_crypt(
    _key: *mut c_char,
    _buf: *mut c_char,
    _len: c_uint,
    _mode: c_uint,
    _ivec: *mut c_char,
) -> c_int {
    enosys()
}

/// DES ECB crypt stub (`ecb_crypt`); not implemented.
///
/// # Safety
///
/// Buffer pointers follow the SunRPC DES API.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ecb_crypt(
    _key: *mut c_char,
    _buf: *mut c_char,
    _len: c_uint,
    _mode: c_uint,
) -> c_int {
    enosys()
}

/// DES parity helper (`des_setparity`).
///
/// # Safety
///
/// `key` must be writable for 8 bytes when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn des_setparity(_key: *mut c_char) {}
