//! Searching tables, trees, and queues (`<search.h>`).

use core::cmp::Ordering;
use core::ffi::{CStr, c_char, c_int, c_uint, c_void};
use core::ptr::{null, null_mut};

use purelibc_alloc::{calloc, free, malloc, realloc};

use crate::errno::{EINVAL, ENOMEM, ESRCH, set_errno};
use crate::ffi::SyncCell;
use crate::string::strcmp;
use crate::sync::SpinLock;
use crate::types::size_t;

/// Hash table entry (`ENTRY`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ENTRY {
    /// NUL-terminated lookup key.
    pub key: *mut c_char,
    /// Associated opaque payload.
    pub data: *mut c_void,
}

/// Hash table lookup action (`ACTION`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ACTION {
    /// Search only (`FIND = 0`).
    FIND = 0,
    /// Insert if absent (`ENTER = 1`).
    ENTER = 1,
}

/// Tree traversal order passed to `twalk` callback (`VISIT`).
#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VISIT {
    /// First visit to internal node (`preorder = 0`).
    preorder = 0,
    /// In-order visit to internal node (`postorder = 1`).
    postorder = 1,
    /// Final visit to internal node (`endorder = 2`).
    endorder = 2,
    /// Leaf node visit (`leaf = 3`).
    leaf = 3,
}

/// Reentrant hash table state (`struct hsearch_data`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct hsearch_data {
    pub(crate) table: *mut c_void,
    pub(crate) size: c_uint,
    pub(crate) filled: c_uint,
}

impl Default for hsearch_data {
    fn default() -> Self {
        Self {
            table: null_mut(),
            size: 0,
            filled: 0,
        }
    }
}

#[repr(C)]
struct QElem {
    q_forw: *mut QElem,
    q_back: *mut QElem,
}

/// Inserts `elem` into doubly-linked list immediately after `prev` (`insque(3)`).
///
/// # Safety
///
/// `elem` and (if non-null) `prev` must point to structs starting with `(forward, backward)` pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn insque(elem: *mut c_void, prev: *mut c_void) {
    if elem.is_null() {
        return;
    }
    let e = elem.cast::<QElem>();
    if prev.is_null() {
        // SAFETY: `e` is writable.
        unsafe {
            (*e).q_forw = null_mut();
            (*e).q_back = null_mut();
        }
        return;
    }
    let p = prev.cast::<QElem>();
    // SAFETY: `p` and `e` point to valid queue links.
    unsafe {
        let next = (*p).q_forw;
        (*e).q_forw = next;
        (*e).q_back = p;
        (*p).q_forw = e;
        if !next.is_null() {
            (*next).q_back = e;
        }
    }
}

/// Removes `elem` from doubly-linked list (`remque(3)`).
///
/// # Safety
///
/// `elem` must point to a valid linked element.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn remque(elem: *mut c_void) {
    if elem.is_null() {
        return;
    }
    let e = elem.cast::<QElem>();
    // SAFETY: neighboring pointers belong to live list nodes when non-null.
    unsafe {
        let prev = (*e).q_back;
        let next = (*e).q_forw;
        if !prev.is_null() {
            (*prev).q_forw = next;
        }
        if !next.is_null() {
            (*next).q_back = prev;
        }
    }
}

/// Linear array search (`lfind(3)`).
///
/// # Safety
///
/// `base` must hold `*nelp` elements of `width` bytes; `compar` must compare keys validly.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lfind(
    key: *const c_void,
    base: *const c_void,
    nelp: *mut size_t,
    width: size_t,
    compar: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
) -> *mut c_void {
    let (Some(cmp), false) = (compar, base.is_null() || nelp.is_null()) else {
        return null_mut();
    };
    // SAFETY: `nelp` is non-null and readable.
    let count = unsafe { *nelp };
    for i in 0..count {
        // SAFETY: `i < count` within `base`.
        let elem = unsafe { base.cast::<u8>().add(i * width) }.cast::<c_void>();
        // SAFETY: invoking caller comparator on valid elements.
        if unsafe { cmp(key, elem) } == 0 {
            return elem.cast_mut();
        }
    }
    null_mut()
}

/// Linear search, appending `key` if absent (`lsearch(3)`).
///
/// # Safety
///
/// `base` must have capacity for `*nelp + 1` elements of `width` bytes when appending.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lsearch(
    key: *const c_void,
    base: *mut c_void,
    nelp: *mut size_t,
    width: size_t,
    compar: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
) -> *mut c_void {
    // SAFETY: forwarding to `lfind`.
    let found = unsafe { lfind(key, base, nelp, width, compar) };
    if !found.is_null() || base.is_null() || nelp.is_null() || key.is_null() {
        return found;
    }
    // SAFETY: `nelp` is readable/writable and caller reserves room for appended element.
    unsafe {
        let count = *nelp;
        let dst = base.cast::<u8>().add(count * width);
        core::ptr::copy_nonoverlapping(key.cast::<u8>(), dst, width);
        *nelp = count + 1;
        dst.cast()
    }
}

// ---------------------------------------------------------------------------
// Hash tables (`hcreate*` / `hdestroy*` / `hsearch*`)
// ---------------------------------------------------------------------------

#[repr(C)]
struct HashSlot {
    used: u8,
    entry: ENTRY,
}

static HTAB_LOCK: SpinLock<()> = SpinLock::new(());

/// Acquires the hsearch lock for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    HTAB_LOCK.lock_raw();
}

/// Releases the hsearch lock acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold `HTAB_LOCK` via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: caller holds `HTAB_LOCK`.
    unsafe { HTAB_LOCK.unlock_raw() };
}
static HTAB_GLOBAL: SyncCell<hsearch_data> = SyncCell::new(hsearch_data {
    table: null_mut(),
    size: 0,
    filled: 0,
});

fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Creates a reentrant hash table with room for at least `nel` elements (`hcreate_r(3)`).
///
/// # Safety
///
/// `htab` must point to a valid writable `hsearch_data`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn hcreate_r(nel: size_t, htab: *mut hsearch_data) -> c_int {
    if htab.is_null() {
        set_errno(EINVAL);
        return 0;
    }
    let Some(doubled) = nel.checked_mul(2).map(|v| v.max(16)) else {
        set_errno(ENOMEM);
        return 0;
    };
    let Some(cap) = doubled.checked_next_power_of_two() else {
        set_errno(ENOMEM);
        return 0;
    };
    if cap > u32::MAX as usize || cap.checked_mul(core::mem::size_of::<HashSlot>()).is_none() {
        set_errno(ENOMEM);
        return 0;
    }
    let ptr = calloc(cap, core::mem::size_of::<HashSlot>());
    if ptr.is_null() {
        set_errno(ENOMEM);
        return 0;
    }
    // SAFETY: `htab` is valid and writable.
    unsafe {
        (*htab).table = ptr;
        (*htab).size = cap as c_uint;
        (*htab).filled = 0;
    }
    1
}

/// Destroys a reentrant hash table (`hdestroy_r(3)`).
///
/// # Safety
///
/// `htab` must point to a valid `hsearch_data`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn hdestroy_r(htab: *mut hsearch_data) {
    if htab.is_null() {
        return;
    }
    // SAFETY: `htab` is valid.
    unsafe {
        if !(*htab).table.is_null() {
            free((*htab).table);
            (*htab).table = null_mut();
        }
        (*htab).size = 0;
        (*htab).filled = 0;
    }
}

/// Searches or inserts an `ENTRY` in reentrant hash table `htab` (`hsearch_r(3)`).
///
/// # Safety
///
/// `item.key` must be NUL-terminated; `retval` and `htab` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn hsearch_r(
    item: ENTRY,
    action: ACTION,
    retval: *mut *mut ENTRY,
    htab: *mut hsearch_data,
) -> c_int {
    if !retval.is_null() {
        // SAFETY: `retval` is writable.
        unsafe { *retval = null_mut() };
    }
    if htab.is_null() || item.key.is_null() || retval.is_null() {
        set_errno(EINVAL);
        return 0;
    }
    // SAFETY: `htab` is readable.
    let size = unsafe { (*htab).size } as usize;
    // SAFETY: `htab` is readable.
    let slots = unsafe { (*htab).table }.cast::<HashSlot>();
    if slots.is_null() || size == 0 {
        set_errno(EINVAL);
        return 0;
    }
    // SAFETY: `item.key` is NUL-terminated.
    let key_bytes = unsafe { CStr::from_ptr(item.key) }.to_bytes();
    let mask = size - 1;
    let mut idx = (fnv1a_bytes(key_bytes) as usize) & mask;

    for _ in 0..size {
        // SAFETY: `idx < size`.
        let slot = unsafe { &mut *slots.add(idx) };
        if slot.used == 0 {
            if action == ACTION::ENTER {
                // SAFETY: `htab` is writable.
                let filled = unsafe { (*htab).filled } as usize;
                if filled + 1 >= size {
                    set_errno(ENOMEM);
                    return 0;
                }
                slot.used = 1;
                slot.entry = item;
                // SAFETY: `htab` is writable.
                unsafe { (*htab).filled += 1 };
                // SAFETY: `retval` is writable.
                unsafe { *retval = &raw mut slot.entry };
                return 1;
            }
            set_errno(ESRCH);
            return 0;
        }
        // SAFETY: occupied `slot.entry.key` is NUL-terminated.
        if unsafe { strcmp(slot.entry.key, item.key) } == 0 {
            // SAFETY: `retval` is writable.
            unsafe { *retval = &raw mut slot.entry };
            return 1;
        }
        idx = (idx + 1) & mask;
    }
    set_errno(if action == ACTION::ENTER {
        ENOMEM
    } else {
        ESRCH
    });
    0
}

/// Creates global hash table (`hcreate(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn hcreate(nel: size_t) -> c_int {
    let _g = HTAB_LOCK.lock();
    // SAFETY: protected by `HTAB_LOCK`.
    unsafe {
        hdestroy_r(HTAB_GLOBAL.as_ptr());
        hcreate_r(nel, HTAB_GLOBAL.as_ptr())
    }
}

/// Destroys global hash table (`hdestroy(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn hdestroy() {
    let _g = HTAB_LOCK.lock();
    // SAFETY: protected by `HTAB_LOCK`.
    unsafe { hdestroy_r(HTAB_GLOBAL.as_ptr()) };
}

/// Searches or inserts into global hash table (`hsearch(3)`).
///
/// # Safety
///
/// `item.key` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn hsearch(item: ENTRY, action: ACTION) -> *mut ENTRY {
    let _g = HTAB_LOCK.lock();
    let mut out: *mut ENTRY = null_mut();
    // SAFETY: protected by `HTAB_LOCK`; caller guarantees `item.key`.
    let ok = unsafe { hsearch_r(item, action, &mut out, HTAB_GLOBAL.as_ptr()) };
    if ok != 0 { out } else { null_mut() }
}

// ---------------------------------------------------------------------------
// Binary search tree (`tsearch` / `tfind` / `tdelete` / `twalk` / `tdestroy`)
// ---------------------------------------------------------------------------

#[repr(C)]
struct TreeNode {
    key: *const c_void,
    left: *mut TreeNode,
    right: *mut TreeNode,
}

/// Searches binary tree at `*rootp`, inserting `key` if absent (`tsearch(3)`).
///
/// # Safety
///
/// `rootp` must point to a valid tree root pointer (`*mut c_void`); `compar` must define a strict
/// weak order on keys.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn tsearch(
    key: *const c_void,
    rootp: *mut *mut c_void,
    compar: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
) -> *mut c_void {
    let (Some(cmp), false) = (compar, rootp.is_null()) else {
        return null_mut();
    };
    let mut cur_ptr = rootp.cast::<*mut TreeNode>();
    loop {
        // SAFETY: `cur_ptr` points to valid root or child pointer slot.
        let cur = unsafe { *cur_ptr };
        if cur.is_null() {
            let node = malloc(core::mem::size_of::<TreeNode>()).cast::<TreeNode>();
            if node.is_null() {
                return null_mut();
            }
            // SAFETY: `node` is aligned and writable.
            unsafe {
                *node = TreeNode {
                    key,
                    left: null_mut(),
                    right: null_mut(),
                };
                *cur_ptr = node;
            }
            return node.cast();
        }
        // SAFETY: invoking caller comparator on valid keys.
        let r = unsafe { cmp(key, (*cur).key) };
        match r.cmp(&0) {
            Ordering::Equal => return cur.cast(),
            // SAFETY: taking address of `left`/`right` child slot on live node.
            Ordering::Less => cur_ptr = unsafe { &raw mut (*cur).left },
            // SAFETY: taking address of `right` child slot on live node.
            Ordering::Greater => cur_ptr = unsafe { &raw mut (*cur).right },
        }
    }
}

/// Searches binary tree at `*rootp` without inserting (`tfind(3)`).
///
/// # Safety
///
/// See [`tsearch`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn tfind(
    key: *const c_void,
    rootp: *const *mut c_void,
    compar: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
) -> *mut c_void {
    let (Some(cmp), false) = (compar, rootp.is_null()) else {
        return null_mut();
    };
    // SAFETY: `rootp` is readable.
    let mut cur = unsafe { (*rootp).cast::<TreeNode>() };
    while !cur.is_null() {
        // SAFETY: invoking caller comparator on valid keys.
        let r = unsafe { cmp(key, (*cur).key) };
        match r.cmp(&0) {
            Ordering::Equal => return cur.cast(),
            // SAFETY: `cur` is valid.
            Ordering::Less => cur = unsafe { (*cur).left },
            // SAFETY: `cur` is valid.
            Ordering::Greater => cur = unsafe { (*cur).right },
        }
    }
    null_mut()
}

/// Deletes node matching `key` from binary tree `*rootp`, returning parent pointer (`tdelete(3)`).
///
/// # Safety
///
/// See [`tsearch`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn tdelete(
    key: *const c_void,
    rootp: *mut *mut c_void,
    compar: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
) -> *mut c_void {
    let (Some(cmp), false) = (compar, rootp.is_null()) else {
        return null_mut();
    };
    let mut parent: *mut TreeNode = null_mut();
    let mut cur_ptr = rootp.cast::<*mut TreeNode>();
    loop {
        // SAFETY: `cur_ptr` points to root or child slot.
        let cur = unsafe { *cur_ptr };
        if cur.is_null() {
            return null_mut();
        }
        // SAFETY: invoking caller comparator.
        let r = unsafe { cmp(key, (*cur).key) };
        match r.cmp(&0) {
            Ordering::Equal => {
                // SAFETY: `cur` is live.
                let (left, right) = unsafe { ((*cur).left, (*cur).right) };
                if left.is_null() {
                    // SAFETY: replacing node with right subtree.
                    unsafe { *cur_ptr = right };
                } else if right.is_null() {
                    // SAFETY: replacing node with left subtree.
                    unsafe { *cur_ptr = left };
                } else {
                    // Find in-order successor (min of right subtree).
                    // SAFETY: `cur` is valid and non-null.
                    let mut succ_ptr = unsafe { &raw mut (*cur).right };
                    // SAFETY: walking left links of right subtree.
                    while !unsafe { (*(*succ_ptr)).left }.is_null() {
                        // SAFETY: advancing to child slot.
                        succ_ptr = unsafe { &raw mut (*(*succ_ptr)).left };
                    }
                    // SAFETY: unlinking successor and splicing at `cur`'s position.
                    unsafe {
                        let succ = *succ_ptr;
                        *succ_ptr = (*succ).right;
                        (*succ).left = left;
                        (*succ).right = (*cur).right;
                        *cur_ptr = succ;
                    }
                }
                // SAFETY: `cur` came from `malloc`.
                unsafe { free(cur.cast()) };
                return if parent.is_null() {
                    rootp.cast()
                } else {
                    parent.cast()
                };
            }
            Ordering::Less => {
                parent = cur;
                // SAFETY: `cur` is live.
                cur_ptr = unsafe { &raw mut (*cur).left };
            }
            Ordering::Greater => {
                parent = cur;
                // SAFETY: `cur` is live.
                cur_ptr = unsafe { &raw mut (*cur).right };
            }
        }
    }
}

/// Traverses binary tree with iterative stack (avoids C stack overflow, `twalk(3)`).
///
/// # Safety
///
/// `root` must be null or a valid tree created by [`tsearch`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn twalk(
    root: *const c_void,
    action: Option<unsafe extern "C" fn(*const c_void, VISIT, c_int)>,
) {
    let Some(act) = action else {
        return;
    };
    let mut ctx = act;
    // SAFETY: `ctx` lives for the walk; bridge only reads it.
    unsafe {
        twalk_r(root, Some(twalk_bridge), (&raw mut ctx).cast::<c_void>());
    }
}

unsafe extern "C" fn twalk_bridge(
    node: *const c_void,
    which: VISIT,
    depth: c_int,
    closure: *mut c_void,
) {
    // SAFETY: `closure` points at the stack `act` in [`twalk`].
    let act = unsafe { *closure.cast::<unsafe extern "C" fn(*const c_void, VISIT, c_int)>() };
    // SAFETY: invoking the original `twalk` callback.
    unsafe { act(node, which, depth) };
}

/// Traverses binary tree with a caller closure (`twalk_r(3)`).
///
/// # Safety
///
/// `root` must be null or a valid tree created by [`tsearch`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn twalk_r(
    root: *const c_void,
    action: Option<unsafe extern "C" fn(*const c_void, VISIT, c_int, *mut c_void)>,
    closure: *mut c_void,
) {
    let Some(act) = action else {
        return;
    };
    if root.is_null() {
        return;
    }
    // Iterative 3-phase traversal stack.
    let mut cap = 64usize;
    let mut stack = malloc(cap * core::mem::size_of::<(*const TreeNode, u8, c_int)>()).cast::<(
        *const TreeNode,
        u8,
        c_int,
    )>();
    if stack.is_null() {
        return;
    }
    let mut sp = 1usize;
    // SAFETY: stack has `cap` slots.
    unsafe { *stack = (root.cast::<TreeNode>(), 0u8, 0) };

    while sp > 0 {
        sp -= 1;
        // SAFETY: `sp < cap`.
        let (node, phase, depth) = unsafe { *stack.add(sp) };
        if node.is_null() {
            continue;
        }
        // SAFETY: `node` is live.
        let (left, right) = unsafe { ((*node).left, (*node).right) };
        if left.is_null() && right.is_null() {
            // SAFETY: invoking caller callback on leaf.
            unsafe { act(node.cast(), VISIT::leaf, depth, closure) };
            continue;
        }
        if sp + 3 > cap {
            let new_cap = cap * 2;
            // SAFETY: `stack` came from `malloc`/`realloc`.
            let next = unsafe {
                realloc(
                    stack.cast(),
                    new_cap * core::mem::size_of::<(*const TreeNode, u8, c_int)>(),
                )
            }
            .cast::<(*const TreeNode, u8, c_int)>();
            if next.is_null() {
                break;
            }
            stack = next;
            cap = new_cap;
        }
        match phase {
            0 => {
                // SAFETY: invoking callback in preorder.
                unsafe { act(node.cast(), VISIT::preorder, depth, closure) };
                // Push postorder + left child.
                // SAFETY: `sp + 2 <= cap`.
                unsafe {
                    *stack.add(sp) = (node, 1, depth);
                    sp += 1;
                    if !left.is_null() {
                        *stack.add(sp) = (left, 0, depth + 1);
                        sp += 1;
                    }
                }
            }
            1 => {
                // SAFETY: invoking callback in postorder (in-order).
                unsafe { act(node.cast(), VISIT::postorder, depth, closure) };
                // SAFETY: `sp + 2 <= cap`.
                unsafe {
                    *stack.add(sp) = (node, 2, depth);
                    sp += 1;
                    if !right.is_null() {
                        *stack.add(sp) = (right, 0, depth + 1);
                        sp += 1;
                    }
                }
            }
            _ => {
                // SAFETY: invoking callback in endorder.
                unsafe { act(node.cast(), VISIT::endorder, depth, closure) };
            }
        }
    }
    // SAFETY: `stack` came from `malloc`/`realloc`.
    unsafe { free(stack.cast()) };
}

/// Frees all nodes in tree `root`, calling `free_node` on each key (`tdestroy(3)`).
///
/// # Safety
///
/// `root` must be null or a valid tree created by [`tsearch`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn tdestroy(
    root: *mut c_void,
    free_node: Option<unsafe extern "C" fn(*mut c_void)>,
) {
    if root.is_null() {
        return;
    }
    let mut cap = 64usize;
    let mut stack = malloc(cap * core::mem::size_of::<*mut TreeNode>()).cast::<*mut TreeNode>();
    if stack.is_null() {
        return;
    }
    let mut sp = 1usize;
    // SAFETY: `stack` has capacity `cap`.
    unsafe { *stack = root.cast::<TreeNode>() };
    while sp > 0 {
        sp -= 1;
        // SAFETY: `sp < cap`.
        let node = unsafe { *stack.add(sp) };
        if node.is_null() {
            continue;
        }
        // SAFETY: `node` is live.
        let (left, right, key) = unsafe { ((*node).left, (*node).right, (*node).key) };
        if sp + 2 > cap {
            let new_cap = cap * 2;
            // SAFETY: `stack` came from `malloc`/`realloc`.
            let next = unsafe {
                realloc(
                    stack.cast(),
                    new_cap * core::mem::size_of::<*mut TreeNode>(),
                )
            }
            .cast::<*mut TreeNode>();
            if !next.is_null() {
                stack = next;
                cap = new_cap;
            }
        }
        if !left.is_null() && sp < cap {
            // SAFETY: `sp < cap`.
            unsafe { *stack.add(sp) = left };
            sp += 1;
        }
        if !right.is_null() && sp < cap {
            // SAFETY: `sp < cap`.
            unsafe { *stack.add(sp) = right };
            sp += 1;
        }
        if let Some(f) = free_node {
            // SAFETY: freeing key via caller callback.
            unsafe { f(key.cast_mut()) };
        }
        // SAFETY: `node` came from `malloc`.
        unsafe { free(node.cast()) };
    }
    // SAFETY: `stack` came from `malloc`/`realloc`.
    unsafe { free(stack.cast()) };
    let _ = null::<c_void>();
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn cmp_int(a: *const c_void, b: *const c_void) -> c_int {
        let va = a as usize;
        let vb = b as usize;
        if va < vb {
            -1
        } else if va > vb {
            1
        } else {
            0
        }
    }

    #[test]
    fn hsearch_and_tsearch_work() {
        assert_ne!(hcreate(8), 0);
        // SAFETY: static C string keys.
        unsafe {
            let e1 = hsearch(
                ENTRY {
                    key: c"alpha".as_ptr().cast_mut(),
                    data: 42usize as *mut c_void,
                },
                ACTION::ENTER,
            );
            assert!(!e1.is_null());
            let f1 = hsearch(
                ENTRY {
                    key: c"alpha".as_ptr().cast_mut(),
                    data: null_mut(),
                },
                ACTION::FIND,
            );
            assert!(!f1.is_null());
            assert_eq!((*f1).data as usize, 42);
            hdestroy();
        }

        let mut root: *mut c_void = null_mut();
        // SAFETY: integer pointer values compared by `cmp_int`.
        unsafe {
            let _ = tsearch(10usize as *const c_void, &mut root, Some(cmp_int));
            let _ = tsearch(5usize as *const c_void, &mut root, Some(cmp_int));
            let _ = tsearch(15usize as *const c_void, &mut root, Some(cmp_int));
            assert!(!tfind(5usize as *const c_void, &root, Some(cmp_int)).is_null());
            let _ = tdelete(10usize as *const c_void, &mut root, Some(cmp_int));
            assert!(tfind(10usize as *const c_void, &root, Some(cmp_int)).is_null());
            assert!(!tfind(15usize as *const c_void, &root, Some(cmp_int)).is_null());
            tdestroy(root, None);
        }
    }
}
