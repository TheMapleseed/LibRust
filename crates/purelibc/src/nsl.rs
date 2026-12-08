//! ONC NIS / NSL ABI stubs (`libnsl`).

#![allow(non_snake_case)]

use core::ffi::{c_int, c_void};
use core::ptr::null_mut;

use crate::errno::{ENOSYS, set_errno};

fn enosys() -> c_int {
    set_errno(ENOSYS);
    -1
}

fn enosys_ptr() -> *mut c_void {
    set_errno(ENOSYS);
    null_mut()
}

/// NIS/NSL stub (`__free_fdresult`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __free_fdresult(_a: *mut c_void) {}

/// NIS/NSL stub (`__nis_default_access`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nis_default_access(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`__nis_default_group`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nis_default_group(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`__nis_default_owner`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nis_default_owner(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`__nis_default_ttl`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nis_default_ttl(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`__nis_finddirectory`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nis_finddirectory(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`__nis_hash`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nis_hash(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`__nisbind_connect`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nisbind_connect(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`__nisbind_create`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nisbind_create(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`__nisbind_destroy`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nisbind_destroy(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`__nisbind_next`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nisbind_next(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`__yp_check`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __yp_check(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_add`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_add(_a: *mut c_void, _b: *mut c_void, _c: *mut c_void) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_add_entry`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_add_entry(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_addmember`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_addmember(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_checkpoint`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_checkpoint(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_clone_directory`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_clone_directory(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_clone_object`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_clone_object(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_clone_result`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_clone_result(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_creategroup`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_creategroup(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_destroy_object`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_destroy_object(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_destroygroup`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_destroygroup(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_dir_cmp`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_dir_cmp(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_domain_of`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_domain_of(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_domain_of_r`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_domain_of_r(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_first_entry`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_first_entry(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_free_directory`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_free_directory(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_free_object`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_free_object(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_free_request`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_free_request(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_freenames`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_freenames(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_freeresult`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_freeresult(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_freeservlist`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_freeservlist(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_freetags`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_freetags(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_getnames`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_getnames(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_getservlist`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_getservlist(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_ismember`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_ismember(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_leaf_of`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_leaf_of(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_leaf_of_r`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_leaf_of_r(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_lerror`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_lerror(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_list`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_list(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_local_directory`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_local_directory(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_local_group`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_local_group(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_local_host`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_local_host(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_local_principal`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_local_principal(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_lookup`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_lookup(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_mkdir`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_mkdir(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_modify`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_modify(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_modify_entry`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_modify_entry(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_name_of`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_name_of(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_name_of_r`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_name_of_r(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_next_entry`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_next_entry(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_perror`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_perror(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_ping`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_ping(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_print_directory`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_print_directory(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_print_entry`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_print_entry(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_print_group`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_print_group(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_print_group_entry`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_print_group_entry(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_print_link`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_print_link(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_print_object`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_print_object(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_print_result`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_print_result(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_print_rights`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_print_rights(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_print_table`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_print_table(_a: *mut c_void) {}

/// NIS/NSL stub (`nis_read_obj`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_read_obj(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_remove`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_remove(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_remove_entry`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_remove_entry(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_removemember`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_removemember(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_rmdir`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_rmdir(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_servstate`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_servstate(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_sperrno`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_sperrno(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_sperror`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_sperror(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_sperror_r`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_sperror_r(_a: *const c_void, _b: *const c_void) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_stats`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_stats(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`nis_verifygroup`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_verifygroup(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`nis_write_obj`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nis_write_obj(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`readColdStartFile`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn readColdStartFile(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`writeColdStartFile`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn writeColdStartFile(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`xdr_cback_data`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_cback_data(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_domainname`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_domainname(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_keydat`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_keydat(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_mapname`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_mapname(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_obj_p`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_obj_p(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_peername`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_peername(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_valdat`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_valdat(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_yp_buf`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_yp_buf(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypall`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypall(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypbind_binding`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypbind_binding(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypbind_resp`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypbind_resp(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypbind_resptype`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypbind_resptype(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypbind_setdom`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypbind_setdom(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypdelete_args`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypdelete_args(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypmap_parms`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypmap_parms(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypmaplist`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypmaplist(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_yppush_status`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_yppush_status(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_yppushresp_xfr`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_yppushresp_xfr(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypreq_key`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypreq_key(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypreq_nokey`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypreq_nokey(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypreq_xfr`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypreq_xfr(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypresp_all`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypresp_all(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypresp_key_val`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypresp_key_val(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypresp_maplist`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypresp_maplist(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypresp_master`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypresp_master(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypresp_order`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypresp_order(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypresp_val`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypresp_val(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypresp_xfr`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypresp_xfr(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypstat`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypstat(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypupdate_args`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypupdate_args(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`xdr_ypxfrstat`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn xdr_ypxfrstat(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`yp_all`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn yp_all(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`yp_bind`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn yp_bind(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`yp_first`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn yp_first(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`yp_get_default_domain`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn yp_get_default_domain(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`yp_maplist`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn yp_maplist(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`yp_master`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn yp_master(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`yp_match`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn yp_match(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`yp_next`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn yp_next(_a: *mut c_void, _b: *mut c_void, _c: *mut c_void) -> *mut c_void {
    enosys_ptr()
}

/// NIS/NSL stub (`yp_order`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn yp_order(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`yp_unbind`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn yp_unbind(_a: *mut c_void) {}

/// NIS/NSL stub (`yp_update`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn yp_update(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`ypbinderr_string`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ypbinderr_string(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`yperr_string`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn yperr_string(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}

/// NIS/NSL stub (`ypprot_err`).
///
/// # Safety
///
/// Pointer arguments follow the historical libnsl contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ypprot_err(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    enosys()
}
