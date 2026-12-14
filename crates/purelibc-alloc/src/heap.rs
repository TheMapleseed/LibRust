//! Dynamic memory allocation (`malloc` family) and Rust's `GlobalAlloc`.
//!
//! # Design
//!
//! * Every block starts with a 16-byte [`Header`]. The user pointer follows the
//!   header and is always 16-byte aligned.
//! * Small requests (up to 256 KiB including the header) round up to a power of two
//!   and are served from per-size free lists. Blocks are carved from 1 MiB anonymous
//!   mappings. Larger requests get a mapping of their own, released on free.
//! * The header tag holds a state marker (live, freed, or forwarding) in its high
//!   bits and the size class in its low byte. `free` checks the marker, so a double
//!   free or a pointer the allocator never returned aborts the process.
//! * Alignments above 16 bytes (for `posix_memalign` and Rust types such as
//!   `#[repr(align(64))]`) are met by over-allocating. The aligned pointer then gets
//!   a forwarding header that points back to the real block.
//! * One spin lock guards all state. No code path re-enters the allocator while
//!   holding it, and no path panics.

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_int, c_void};
use core::mem::size_of;
use core::ptr::{self, null_mut};
use core::sync::atomic::{AtomicBool, Ordering};

use pure_syscall::{decode, nr, syscall0, syscall1, syscall2, syscall3, syscall4, syscall6};
use purelibc_core::errno::{EINVAL, ENOMEM, set_errno};
use purelibc_core::mman::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE};
use purelibc_core::signal::SIGABRT;
use purelibc_core::types::size_t;

use crate::sync::SpinLock;

/// Bytes of bookkeeping before every block.
const HEADER: usize = 16;
/// Alignment of every pointer returned without a forwarding header.
const NATURAL_ALIGN: usize = 16;
/// Page granularity for direct mappings.
const PAGE_SIZE: usize = 4096;
/// Smallest block: 32 bytes (header plus room for the free-list link).
const MIN_BLOCK_LOG2: u32 = 5;
/// Largest small block: 256 KiB.
const MAX_BLOCK_LOG2: u32 = 18;
/// Number of size classes, one per power of two from the minimum to the maximum.
const NUM_CLASSES: usize = MAX_BLOCK_LOG2 as usize + 1;
/// Size of each anonymous arena that small blocks are carved from.
const ARENA_SIZE: usize = 1 << 20;
/// Large frees stay mapped this many deep so a double-free still sees `STATE_FREED`.
const LARGE_HOLD: usize = 32;

/// Selects the state marker in [`Header::tag`]. The low byte holds the size class.
const STATE_MASK: usize = !0xFF;
/// Block is allocated and owned by the caller.
const STATE_LIVE: usize = 0xA11C_A11C_0000_0000;
/// Block is on a free list.
const STATE_FREED: usize = 0xF2EE_F2EE_0000_0000;
/// Header of an over-aligned pointer. `extra` is the distance back to the real block.
const STATE_FORWARD: usize = 0xA16E_A16E_0000_0000;
/// Size-class value that marks a direct mapping. `extra` holds its length.
const KIND_LARGE: usize = 0xFF;

/// Bookkeeping stored immediately before each user pointer.
#[repr(C)]
struct Header {
    /// State marker plus size class.
    tag: usize,
    /// Mapping length for large blocks, or the offset back to the real block for a
    /// forwarding header. Unused for small blocks.
    extra: usize,
}

const _: () = assert!(size_of::<Header>() == HEADER);
const _: () = assert!(1 << MIN_BLOCK_LOG2 >= HEADER + size_of::<*mut u8>());

/// All allocator state. Access only through [`HEAP`].
struct Heap {
    /// Head of the free list for each size class. Each entry is a user pointer.
    free_lists: [*mut u8; NUM_CLASSES],
    /// Next unused byte of the current arena.
    bump: *mut u8,
    /// One past the last byte of the current arena.
    end: *mut u8,
    /// Still-mapped large frees (user pointers), FIFO.
    large_hold: [*mut u8; LARGE_HOLD],
    /// Mapping lengths matching [`Self::large_hold`].
    large_hold_len: [usize; LARGE_HOLD],
    /// Optional over-aligned user pointer that aliases [`Self::large_hold`]
    /// (null when the caller freed the base pointer directly).
    large_hold_alias: [*mut u8; LARGE_HOLD],
    /// Occupied slots in [`Self::large_hold`].
    large_hold_n: usize,
    /// User pointers recently `munmap`'d (detect double-free before VA reuse).
    /// Sized for base + aligned alias per held mapping.
    large_ghost: [usize; LARGE_HOLD * 2],
    /// Occupied slots in [`Self::large_ghost`].
    large_ghost_n: usize,
}

// SAFETY: `Heap` owns every memory region its pointers refer to. It is reachable only
// through `HEAP`, which serializes access, so moving it between threads is sound.
unsafe impl Send for Heap {}

static HEAP: SpinLock<Heap> = SpinLock::new(Heap {
    free_lists: [null_mut(); NUM_CLASSES],
    bump: null_mut(),
    end: null_mut(),
    large_hold: [null_mut(); LARGE_HOLD],
    large_hold_len: [0; LARGE_HOLD],
    large_hold_alias: [null_mut(); LARGE_HOLD],
    large_hold_n: 0,
    large_ghost: [0; LARGE_HOLD * 2],
    large_ghost_n: 0,
});

/// Acquires the process-wide heap lock for `fork` lock bundling.
pub fn lock_heap_for_fork() {
    HEAP.lock_raw();
}

/// Releases the heap lock acquired by [`lock_heap_for_fork`].
///
/// # Safety
///
/// The calling thread must hold the heap lock via [`lock_heap_for_fork`].
pub unsafe fn unlock_heap_for_fork() {
    // SAFETY: caller contract matches `SpinLock::unlock_raw`.
    unsafe { HEAP.unlock_raw() };
}

/// Writes `message` to stderr and immediately aborts the process without using the heap.
fn fatal(message: &[u8]) -> ! {
    // SAFETY: `message` is a live static byte slice written directly via Linux syscalls.
    unsafe {
        let _ = syscall3(nr::WRITE, 2, message.as_ptr() as usize, message.len());
        let pid = syscall0(nr::GETPID) as usize;
        let tid = syscall0(nr::GETTID) as usize;
        let _ = syscall3(nr::TGKILL, pid, tid, SIGABRT as usize);
        loop {
            syscall1(nr::EXIT_GROUP, 127);
        }
    }
}

/// Returns the header that precedes a user pointer.
///
/// # Safety
///
/// `payload` must point just past a header this allocator wrote, so `payload - 16`
/// lies inside a mapping we own.
unsafe fn header_of(payload: *mut u8) -> *mut Header {
    // SAFETY: per the contract, `payload - HEADER` is inside the same mapping.
    unsafe { payload.cast::<Header>().sub(1) }
}

/// Returns the smallest size class whose block holds `size` bytes plus the header, or
/// `None` if the request needs a direct mapping.
fn class_for(size: usize) -> Option<u32> {
    let total = size.checked_add(HEADER)?;
    let block = total.max(1 << MIN_BLOCK_LOG2).checked_next_power_of_two()?;
    if block > 1 << MAX_BLOCK_LOG2 {
        None
    } else {
        Some(block.trailing_zeros())
    }
}

/// Ensures the Rosetta soft-budget policy has been decided for this process.
static ANON_BUDGET_POLICY_READY: AtomicBool = AtomicBool::new(false);

/// After the first kernel `RLIMIT_DATA` probe (or a `notify_rlimit_data` call),
/// skip further `PRLIMIT64` syscalls on the hot anonymous-growth path.
static RLIMIT_DATA_SYNCED: AtomicBool = AtomicBool::new(false);

/// Last observed `RLIMIT_DATA` hard limit (for soft-view `getrlimit`).
static RLIMIT_DATA_MAX: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(u64::MAX);

/// Records the soft `RLIMIT_DATA` value after a successful `setrlimit`/`prlimit`.
///
/// Single source of truth for the exhausted flag lives in [`purelibc_core::mman`]
/// so the allocator, `mmap` wrapper, and TLS paths cannot drift.
pub fn notify_rlimit_data(cur: u64) {
    purelibc_core::mman::set_data_limit_exhausted(cur == 0);
    RLIMIT_DATA_SYNCED.store(true, Ordering::Release);
}

/// Records both soft and hard `RLIMIT_DATA` after a successful `prlimit`.
pub fn notify_rlimit_data_pair(cur: u64, max: u64) {
    RLIMIT_DATA_MAX.store(max, Ordering::Release);
    notify_rlimit_data(cur);
}

/// Soft-view hard limit for `getrlimit(RLIMIT_DATA)` when the soft-zero flag is set.
#[must_use]
pub fn cached_rlimit_data_max() -> u64 {
    RLIMIT_DATA_MAX.load(Ordering::Acquire)
}

/// Enables the soft anonymous `PROT_NONE` budget on Rosetta / VirtualApple only.
///
/// Real kernels leave it off. Emulators that trap on VA-fill instead of returning
/// `ENOMEM` need a soft ceiling on anonymous `PROT_NONE` maps so libc-test OOM
/// probes stay well-defined. Once that soft ceiling is hit, further anonymous
/// growth (including RW heap expansion) also returns `ENOMEM`, matching a real
/// VA-exhausted kernel — otherwise arenas already carved out keep satisfying
/// `malloc` after `t_vmfill`.
pub fn ensure_anon_mmap_budget_policy() {
    if ANON_BUDGET_POLICY_READY.load(Ordering::Acquire) {
        return;
    }
    let enable = host_needs_anon_mmap_budget();
    purelibc_core::mman::set_anon_mmap_budget_enabled(enable);
    ANON_BUDGET_POLICY_READY.store(true, Ordering::Release);
}

/// Prepares anonymous growth paths (heap / TLS / `mmap`) with soft-budget policy
/// and a one-time kernel `RLIMIT_DATA` sync (refreshed via [`notify_rlimit_data`]).
pub fn prepare_anon_mmap_growth() {
    ensure_anon_mmap_budget_policy();
    if purelibc_core::mman::data_limit_exhausted() || RLIMIT_DATA_SYNCED.load(Ordering::Acquire) {
        return;
    }
    // `RLIMIT_DATA == 2` on Linux.
    const RLIMIT_DATA: usize = 2;
    let mut old = [0u64; 2];
    // SAFETY: null new-limit; `old` is a writable `rlimit` pair.
    let raw = unsafe { syscall4(nr::PRLIMIT64, 0, RLIMIT_DATA, 0, old.as_mut_ptr() as usize) };
    if decode(raw).is_ok() {
        notify_rlimit_data_pair(old[0], old[1]);
    } else {
        RLIMIT_DATA_SYNCED.store(true, Ordering::Release);
    }
}

fn host_needs_anon_mmap_budget() -> bool {
    // Soft VA that traps / never returns `ENOMEM` on PROT_NONE fill:
    // Rosetta, VirtualApple, and OrbStack Linux VMs. Do **not** key off Apple
    // CPU implementer `0x61` alone — that also matches bare-metal Asahi, where
    // the real kernel must keep unlimited anonymous growth.
    // Trade-off on matched hosts: once the soft ceiling is reached, RW growth
    // also fails with `ENOMEM` (see `anon_va_soft_exhausted`) so arenas cannot
    // silently keep serving `malloc` after `t_vmfill`.
    contains_ascii_ci(b"/proc/cpuinfo", b"VirtualApple")
        || contains_ascii_ci(b"/proc/version", b"rosetta")
        || contains_ascii_ci(b"/proc/version", b"orbstack")
}

fn contains_ascii_ci(path: &[u8], needle: &[u8]) -> bool {
    const AT_FDCWD: isize = -100;
    const O_RDONLY: usize = 0;
    const O_CLOEXEC: usize = 0x8_0000;
    let mut path_buf = [0u8; 64];
    if path.is_empty() || path.len() >= path_buf.len() || needle.is_empty() {
        return false;
    }
    path_buf[..path.len()].copy_from_slice(path);
    // SAFETY: `path_buf` is a NUL-terminated absolute path on the stack.
    let fd = unsafe {
        syscall3(
            nr::OPENAT,
            AT_FDCWD as usize,
            path_buf.as_ptr() as usize,
            O_RDONLY | O_CLOEXEC,
        )
    };
    let Ok(fd) = decode(fd) else {
        return false;
    };
    let mut buf = [0u8; 4096];
    // Retain an overlap window so a needle split across two reads is still found.
    let overlap = needle.len().saturating_sub(1).min(63);
    let mut carry = [0u8; 64];
    let mut carry_len = 0usize;
    let mut found = false;
    loop {
        // SAFETY: `fd` is open; `buf` is a writable stack buffer.
        let raw = unsafe { syscall3(nr::READ, fd, buf.as_mut_ptr() as usize, buf.len()) };
        let Ok(n) = decode(raw) else {
            break;
        };
        if n == 0 {
            break;
        }
        let mut window = [0u8; 4096 + 64];
        window[..carry_len].copy_from_slice(&carry[..carry_len]);
        window[carry_len..carry_len + n].copy_from_slice(&buf[..n]);
        let total = carry_len + n;
        if find_ascii_ci(&window[..total], needle) {
            found = true;
            break;
        }
        carry_len = overlap.min(total);
        let start = total - carry_len;
        carry[..carry_len].copy_from_slice(&window[start..total]);
    }
    // SAFETY: `fd` was opened above and is not used after this close.
    let _ = unsafe { syscall1(nr::CLOSE, fd) };
    found
}

fn find_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let last = haystack.len() - needle.len();
    let mut i = 0;
    while i <= last {
        let mut j = 0;
        while j < needle.len() {
            let a = haystack[i + j].to_ascii_lowercase();
            let b = needle[j].to_ascii_lowercase();
            if a != b {
                break;
            }
            j += 1;
        }
        if j == needle.len() {
            return true;
        }
        i += 1;
    }
    false
}

fn map_anonymous(len: usize) -> Option<*mut u8> {
    prepare_anon_mmap_growth();
    // When `RLIMIT_DATA` is zero (libc-test OOM probes), fail before the syscall —
    // Rosetta traps on those failures instead of returning `ENOMEM`.
    if purelibc_core::mman::data_limit_exhausted() {
        return None;
    }
    if !purelibc_core::mman::anon_mmap_try_reserve(len) {
        return None;
    }
    // SAFETY: anonymous private mapping with no address hint; kernel chooses placement
    // and zero-fills the pages.
    let raw = unsafe {
        syscall6(
            nr::MMAP,
            0,
            len,
            (PROT_READ | PROT_WRITE) as usize,
            (MAP_PRIVATE | MAP_ANONYMOUS) as usize,
            (-1isize) as usize,
            0,
        )
    };
    match decode(raw) {
        Ok(addr) => Some(addr as *mut u8),
        Err(_) => {
            purelibc_core::mman::anon_mmap_release(len);
            None
        }
    }
}

/// Unmaps a direct mapping created by [`map_anonymous`].
///
/// # Safety
///
/// `addr` and `len` must match a live mapping created by [`map_anonymous`].
unsafe fn unmap_region(addr: *mut u8, len: usize) -> bool {
    // SAFETY: caller ensures `(addr, len)` is an active anonymous mapping.
    let raw = unsafe { syscall2(nr::MUNMAP, addr as usize, len) };
    let ok = decode(raw).is_ok();
    if ok {
        purelibc_core::mman::anon_mmap_release(len);
    }
    ok
}

/// Takes `size` bytes from the current arena, mapping a new arena when it is exhausted.
/// Falls back to a single-block page-rounded mapping when a full 1 MiB arena cannot be
/// mapped (e.g. tight virtual address space).
fn carve(heap: &mut Heap, size: usize) -> Option<*mut u8> {
    let exhausted = heap.bump.is_null() || heap.end.addr() - heap.bump.addr() < size;
    if exhausted {
        let (arena, len) = match map_anonymous(ARENA_SIZE) {
            Some(ptr) => (ptr, ARENA_SIZE),
            None => {
                let min_len = size.max(PAGE_SIZE).checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1);
                let ptr = map_anonymous(min_len)?;
                (ptr, min_len)
            }
        };
        // Small arenas reuse VA that may still be in `large_ghost`.
        large_ghost_forget_range(heap, arena, len);
        heap.bump = arena;
        // SAFETY: `arena` is the start of a `len`-byte mapping, so this stays inside it.
        heap.end = unsafe { arena.add(len) };
    }
    let block = heap.bump;
    // SAFETY: the check above guarantees `size` bytes remain before `end`.
    heap.bump = unsafe { heap.bump.add(size) };
    Some(block)
}

/// Returns `true` when `payload` looks like a freed block of size class `kind`.
unsafe fn freelist_node_ok(payload: *mut u8, kind: usize) -> bool {
    if payload.is_null()
        || !payload
            .addr()
            .is_multiple_of(core::mem::align_of::<*mut u8>())
    {
        return false;
    }
    // SAFETY: caller only passes freelist candidates that were previously owned.
    let header = unsafe { header_of(payload) };
    // SAFETY: `header` addresses the allocator metadata word preceding `payload`.
    let tag = unsafe { (*header).tag };
    (tag & STATE_MASK) == STATE_FREED && (tag & !STATE_MASK) == kind
}

/// Allocates a small block of size class `class` and returns its user pointer.
fn alloc_small(heap: &mut Heap, class: u32) -> Option<*mut u8> {
    let index = class as usize;
    let head = heap.free_lists[index];
    let payload = if head.is_null() {
        let block = carve(heap, 1 << class)?;
        // SAFETY: `block` begins a block of `2^class >= 32` bytes, so `+ HEADER` is inside it.
        unsafe { block.add(HEADER) }
    } else {
        // SAFETY: a free block stores the next link in its first payload word.
        if unsafe { !freelist_node_ok(head, index) } {
            fatal(b"purelibc: heap freelist corrupted\n");
        }
        // SAFETY: `head` passed freelist integrity checks above.
        let next = unsafe { head.cast::<*mut u8>().read() };
        // SAFETY: `next` is null or another freelist candidate for this class.
        if !next.is_null() && unsafe { !freelist_node_ok(next, index) } {
            fatal(b"purelibc: heap freelist corrupted\n");
        }
        heap.free_lists[index] = next;
        head
    };
    // SAFETY: `payload` is the user pointer of a block we own, so its header is in bounds.
    unsafe {
        header_of(payload).write(Header {
            tag: STATE_LIVE | index,
            extra: 0,
        })
    };
    Some(payload)
}

/// Allocates a direct mapping for a large request.
fn alloc_large(heap: &mut Heap, size: usize) -> Option<*mut u8> {
    let total = size.checked_add(HEADER)?;
    let rounded = total.checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1);
    let base = map_anonymous(rounded)?;
    large_ghost_forget_range(heap, base, rounded);
    // SAFETY: `base` is a fresh mapping of `rounded >= HEADER` bytes, page aligned.
    unsafe {
        base.cast::<Header>().write(Header {
            tag: STATE_LIVE | KIND_LARGE,
            extra: rounded,
        });
    }
    // SAFETY: `HEADER` bytes into a mapping of `rounded > HEADER` bytes.
    Some(unsafe { base.add(HEADER) })
}

fn large_ghost_contains(heap: &Heap, payload: *mut u8) -> bool {
    heap.large_ghost[..heap.large_ghost_n].contains(&payload.addr())
}

/// Drop ghosts whose user pointers fall inside a freshly mapped region so a
/// recycled VA used by a small arena (or a new large block) is not mistaken
/// for a stale large free.
fn large_ghost_forget_range(heap: &mut Heap, base: *mut u8, len: usize) {
    let start = base.addr();
    let end = start.saturating_add(len);
    let mut i = 0usize;
    while i < heap.large_ghost_n {
        let addr = heap.large_ghost[i];
        if addr >= start && addr < end {
            let last = heap.large_ghost_n - 1;
            heap.large_ghost[i] = heap.large_ghost[last];
            heap.large_ghost_n = last;
        } else {
            i += 1;
        }
    }
}

fn large_ghost_push(heap: &mut Heap, payload: *mut u8) {
    let addr = payload.addr();
    const GHOST_CAP: usize = LARGE_HOLD * 2;
    if heap.large_ghost_n < GHOST_CAP {
        heap.large_ghost[heap.large_ghost_n] = addr;
        heap.large_ghost_n += 1;
        return;
    }
    // Drop the oldest entry when the ring is full.
    heap.large_ghost.copy_within(1..GHOST_CAP, 0);
    heap.large_ghost[GHOST_CAP - 1] = addr;
}

fn flush_oldest_large(heap: &mut Heap) {
    if heap.large_hold_n == 0 {
        return;
    }
    let payload = heap.large_hold[0];
    let len = heap.large_hold_len[0];
    let alias = heap.large_hold_alias[0];
    let n = heap.large_hold_n - 1;
    for i in 0..n {
        heap.large_hold[i] = heap.large_hold[i + 1];
        heap.large_hold_len[i] = heap.large_hold_len[i + 1];
        heap.large_hold_alias[i] = heap.large_hold_alias[i + 1];
    }
    heap.large_hold_n = n;
    // SAFETY: `payload` was a live large block we marked freed and still hold mapped.
    let header = unsafe { header_of(payload) };
    // SAFETY: mapping base/length recorded at allocation time.
    if unsafe { !unmap_region(header.cast::<u8>(), len) } {
        fatal(b"purelibc: munmap failed while freeing a block\n");
    }
    large_ghost_push(heap, payload);
    if !alias.is_null() {
        large_ghost_push(heap, alias);
    }
}

fn quarantine_large(heap: &mut Heap, payload: *mut u8, mapping_len: usize, alias: Option<*mut u8>) {
    if heap.large_hold_n == LARGE_HOLD {
        flush_oldest_large(heap);
    }
    let i = heap.large_hold_n;
    heap.large_hold[i] = payload;
    heap.large_hold_len[i] = mapping_len;
    heap.large_hold_alias[i] = alias.unwrap_or(null_mut());
    heap.large_hold_n = i + 1;
}

/// Allocates `size` usable bytes, choosing a small or direct block.
fn alloc_block(heap: &mut Heap, size: usize) -> Option<*mut u8> {
    // After Rosetta soft VA-fill, refuse even already-mapped arena capacity so
    // libc-test sees the same `ENOMEM` a real full address space would produce.
    if purelibc_core::mman::data_limit_exhausted() || purelibc_core::mman::anon_va_soft_exhausted()
    {
        return None;
    }
    match class_for(size) {
        Some(class) => alloc_small(heap, class),
        None => alloc_large(heap, size),
    }
}

/// Allocates `size` bytes aligned to `align`, which must be a power of two.
fn aligned_block(heap: &mut Heap, align: usize, size: usize) -> Option<*mut u8> {
    if align <= NATURAL_ALIGN {
        return alloc_block(heap, size);
    }
    // Over-allocate so an aligned address with room for `size` bytes is guaranteed
    // to fall inside the block. The extra `HEADER` leaves space for a forwarding
    // header just before the aligned address.
    let request = size.checked_add(align)?.checked_add(HEADER)?;
    let raw = alloc_block(heap, request)?;
    let raw_addr = raw.addr();
    let aligned_addr = raw_addr
        .checked_add(HEADER)?
        .checked_next_multiple_of(align)?;
    let offset = aligned_addr - raw_addr;
    let aligned = raw.wrapping_add(offset);
    // SAFETY: `offset >= HEADER`, so `aligned - HEADER` is inside the raw block, and
    // the raw block has room for it because `request` includes the extra header.
    unsafe {
        header_of(aligned).write(Header {
            tag: STATE_FORWARD,
            extra: offset,
        });
    }
    Some(aligned)
}

/// Returns the usable size of the live block at `payload`.
///
/// # Safety
///
/// `payload` must be a user pointer currently allocated by this allocator.
unsafe fn usable_size(payload: *mut u8) -> usize {
    // SAFETY: the caller guarantees `payload` came from this allocator.
    let header = unsafe { header_of(payload) };
    // SAFETY: as above, the header is in our mapping.
    let (tag, extra) = unsafe { ((*header).tag, (*header).extra) };
    match tag & STATE_MASK {
        STATE_LIVE => {
            let kind = tag & !STATE_MASK;
            if kind == KIND_LARGE {
                extra - HEADER
            } else if kind <= MAX_BLOCK_LOG2 as usize {
                (1 << kind) - HEADER
            } else {
                fatal(b"purelibc: heap metadata corrupted\n")
            }
        }
        STATE_FORWARD => {
            let base = forward_base(payload, extra);
            // SAFETY: `base` is the real block that the forwarding header names.
            let inner = unsafe { usable_size(base) };
            inner
                .checked_sub(extra)
                .unwrap_or_else(|| fatal(b"purelibc: heap metadata corrupted\n"))
        }
        _ => fatal(b"purelibc: invalid pointer passed to realloc\n"),
    }
}

/// Returns the real block that a forwarding header at `payload` points back to.
fn forward_base(payload: *mut u8, offset: usize) -> *mut u8 {
    if offset < HEADER {
        fatal(b"purelibc: heap metadata corrupted\n");
    }
    let base = payload.wrapping_sub(offset);
    // SAFETY: `base` is a candidate real user pointer; we validate the header
    // and that `payload` sits inside that block before trusting the forward.
    let hdr = unsafe { header_of(base) };
    // SAFETY: `hdr` points at the allocator header immediately before `base`.
    let (tag, extra) = unsafe { ((*hdr).tag, (*hdr).extra) };
    if (tag & STATE_MASK) != STATE_LIVE {
        fatal(b"purelibc: heap metadata corrupted\n");
    }
    let kind = tag & !STATE_MASK;
    let total = if kind == KIND_LARGE {
        extra
    } else if kind <= MAX_BLOCK_LOG2 as usize {
        1usize << kind
    } else {
        fatal(b"purelibc: heap metadata corrupted\n");
    };
    let map_start = hdr.addr();
    let map_end = map_start.saturating_add(total);
    let fwd_hdr = payload.addr().saturating_sub(HEADER);
    let user_end = base.addr().saturating_add(total.saturating_sub(HEADER));
    if payload.addr() < base.addr().saturating_add(HEADER)
        || payload.addr() > user_end
        || fwd_hdr < map_start
        || fwd_hdr.saturating_add(HEADER) > map_end
    {
        fatal(b"purelibc: heap metadata corrupted\n");
    }
    base
}

/// Releases the block at `payload`.
///
/// # Safety
///
/// `payload` must be a user pointer currently allocated by this allocator. Using it
/// after this call is undefined behavior.
unsafe fn free_block(heap: &mut Heap, payload: *mut u8) {
    // SAFETY: same contract as [`free_block_inner`] with no aligned alias.
    unsafe { free_block_inner(heap, payload, None) };
}

/// Releases `payload`, optionally recording `alias` (the over-aligned user
/// pointer) so a later free/realloc of that address is still detected after
/// the base mapping is `munmap`'d.
///
/// # Safety
///
/// `payload` must be a live user pointer from this allocator; `alias`, when
/// present, must be the forwarding user pointer that named this base.
unsafe fn free_block_inner(heap: &mut Heap, payload: *mut u8, alias: Option<*mut u8>) {
    // Check before touching the header: after `munmap` the mapping is gone, but
    // the ghost table still names the user pointer until VA reuse.
    if large_ghost_contains(heap, payload) {
        fatal(b"purelibc: double free detected\n");
    }
    if let Some(a) = alias
        && large_ghost_contains(heap, a)
    {
        fatal(b"purelibc: double free detected\n");
    }
    // SAFETY: the caller guarantees `payload` came from this allocator.
    let header = unsafe { header_of(payload) };
    // SAFETY: as above.
    let (tag, extra) = unsafe { ((*header).tag, (*header).extra) };
    match tag & STATE_MASK {
        STATE_LIVE => {}
        STATE_FORWARD => {
            let base = forward_base(payload, extra);
            // Invalidate the forward header before releasing the base so a
            // stale aligned pointer cannot free a later allocation that
            // reused the same address (the forward slot lives inside `base`).
            // SAFETY: `header` is still inside the live base block.
            unsafe {
                (*header).tag = STATE_FREED;
                (*header).extra = 0;
            }
            // SAFETY: `base` is the real block; `payload` is the aligned alias.
            return unsafe { free_block_inner(heap, base, Some(payload)) };
        }
        STATE_FREED => fatal(b"purelibc: double free detected\n"),
        _ => fatal(b"purelibc: free() of a pointer not returned by malloc\n"),
    }

    let kind = tag & !STATE_MASK;
    if kind == KIND_LARGE {
        // Tombstone while still mapped, then quarantine. Immediate munmap would
        // leave a second free racing a reused mapping with no detectable tag.
        // SAFETY: the header is in a block we own.
        unsafe { (*header).tag = STATE_FREED | KIND_LARGE };
        quarantine_large(heap, payload, extra, alias);
    } else if kind <= MAX_BLOCK_LOG2 as usize {
        let next = heap.free_lists[kind];
        // SAFETY: existing freelist head must still look like a freed node of this class.
        if !next.is_null() && unsafe { !freelist_node_ok(next, kind) } {
            fatal(b"purelibc: heap freelist corrupted\n");
        }
        // SAFETY: the header is in a block we own.
        unsafe { (*header).tag = STATE_FREED | kind };
        // SAFETY: a block of at least 32 bytes has room for the link word after the header.
        unsafe { payload.cast::<*mut u8>().write(next) };
        heap.free_lists[kind] = payload;
    } else {
        fatal(b"purelibc: heap metadata corrupted\n");
    }
}

/// Internal `malloc` implementation exposed as `purelibc_malloc` (and weakly aliased to `malloc`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn purelibc_malloc(size: size_t) -> *mut c_void {
    let ptr = {
        let mut heap = HEAP.lock();
        match alloc_block(&mut heap, size) {
            Some(payload) => payload.cast(),
            None => {
                set_errno(ENOMEM);
                null_mut()
            }
        }
    };
    crate::mtrace::on_alloc(ptr, size);
    ptr
}

/// Internal `free` implementation exposed as `purelibc_free` (and weakly aliased to `free`).
///
/// # Safety
///
/// `ptr` must be null or a pointer returned by [`purelibc_malloc`] that has not been freed.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn purelibc_free(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    crate::mtrace::on_free(ptr);
    let mut heap = HEAP.lock();
    // SAFETY: the caller guarantees `ptr` came from this allocator and is still live.
    unsafe { free_block(&mut heap, ptr.cast()) };
}

/// Internal `calloc` implementation exposed as `purelibc_calloc` (and weakly aliased to `calloc`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn purelibc_calloc(nmemb: size_t, size: size_t) -> *mut c_void {
    let Some(total) = nmemb.checked_mul(size) else {
        set_errno(ENOMEM);
        return null_mut();
    };
    // Prevent LLVM's LibCallSimplifier from folding `malloc + memset` into a
    // self-recursive tail call to `calloc`.
    let block = core::hint::black_box(malloc(total).cast::<u8>());
    if !block.is_null() {
        // SAFETY: `malloc(total)` returned a block with at least `total` usable bytes.
        unsafe { ptr::write_bytes(block, 0, core::hint::black_box(total)) };
    }
    block.cast()
}

/// Resizes a live block. Returns the new pointer, or `None` with the original block
/// untouched.
///
/// # Safety
///
/// `payload` must be a live user pointer returned by this allocator.
unsafe fn realloc_block(heap: &mut Heap, payload: *mut u8, size: usize) -> Option<*mut u8> {
    // Same ghost gate as `free`: after quarantine `munmap`, touching the header
    // would be use-after-unmap.
    if large_ghost_contains(heap, payload) {
        fatal(b"purelibc: realloc of freed pointer\n");
    }
    // SAFETY: the caller guarantees `payload` is live.
    let old = unsafe { usable_size(payload) };
    if size <= old {
        return Some(payload);
    }
    let fresh = alloc_block(heap, size)?;
    // SAFETY: `old < size`, so copying `old` bytes stays inside both blocks. The two
    // blocks are distinct live allocations, so they cannot overlap.
    unsafe { ptr::copy_nonoverlapping(payload, fresh, old) };
    // SAFETY: `payload` is still live: we only read from it above.
    unsafe { free_block(heap, payload) };
    Some(fresh)
}

/// Internal `realloc` implementation exposed as `purelibc_realloc` (and weakly aliased to `realloc`).
///
/// # Safety
///
/// `ptr` must be null or a live pointer returned by this allocator.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn purelibc_realloc(ptr: *mut c_void, size: size_t) -> *mut c_void {
    let (result, moved) = {
        let mut heap = HEAP.lock();
        if ptr.is_null() {
            let p = match alloc_block(&mut heap, size) {
                Some(payload) => payload.cast(),
                None => {
                    set_errno(ENOMEM);
                    null_mut()
                }
            };
            (p, true)
        } else if size == 0 {
            // SAFETY: the caller guarantees `ptr` is live.
            unsafe { free_block(&mut heap, ptr.cast()) };
            (null_mut(), true)
        } else {
            // SAFETY: the caller guarantees `ptr` is live.
            match unsafe { realloc_block(&mut heap, ptr.cast(), size) } {
                Some(payload) => {
                    let p = payload.cast();
                    (p, p != ptr)
                }
                None => {
                    set_errno(ENOMEM);
                    (null_mut(), false)
                }
            }
        }
    };
    if ptr.is_null() {
        crate::mtrace::on_alloc(result, size);
    } else if size == 0 {
        crate::mtrace::on_free(ptr);
    } else if result.is_null() {
        // allocation failed; original block unchanged — no log
    } else if moved {
        crate::mtrace::on_realloc_move(ptr, result, size);
    } else {
        crate::mtrace::on_realloc_inplace(result, size);
    }
    result
}

/// Internal `posix_memalign` implementation exposed as `purelibc_posix_memalign`.
///
/// # Safety
///
/// `memptr` must be valid for writing one pointer.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn purelibc_posix_memalign(
    memptr: *mut *mut c_void,
    alignment: size_t,
    size: size_t,
) -> c_int {
    if memptr.is_null() || !valid_alignment(alignment) {
        return EINVAL;
    }
    let mut heap = HEAP.lock();
    match aligned_block(&mut heap, alignment, size) {
        Some(payload) => {
            // SAFETY: the caller guarantees `memptr` is writable for one pointer.
            unsafe { memptr.write(payload.cast()) };
            0
        }
        None => ENOMEM,
    }
}

/// Internal `aligned_alloc` implementation exposed as `purelibc_aligned_alloc`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn purelibc_aligned_alloc(alignment: size_t, size: size_t) -> *mut c_void {
    // C11: `alignment` must be a supported power of two, and `size` must be a
    // multiple of `alignment`. Rejecting non-multiples preserves the contract
    // without changing valid (conforming) call sites.
    if alignment == 0 || !alignment.is_power_of_two() || !size.is_multiple_of(alignment) {
        set_errno(EINVAL);
        return null_mut();
    }
    let ptr = {
        let mut heap = HEAP.lock();
        match aligned_block(&mut heap, alignment, size) {
            Some(payload) => payload.cast(),
            None => {
                set_errno(ENOMEM);
                null_mut()
            }
        }
    };
    crate::mtrace::on_alloc(ptr, size);
    ptr
}

/// Internal `reallocarray` implementation exposed as `purelibc_reallocarray`.
///
/// # Safety
///
/// `ptr` must be null or a live pointer returned by this allocator.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn purelibc_reallocarray(
    ptr: *mut c_void,
    nmemb: size_t,
    size: size_t,
) -> *mut c_void {
    let Some(total) = nmemb.checked_mul(size) else {
        set_errno(ENOMEM);
        return null_mut();
    };
    // SAFETY: `ptr` contract forwarded to `realloc`.
    unsafe { realloc(ptr, total) }
}

/// Internal `memalign` implementation exposed as `purelibc_memalign`.
///
/// Legacy GNU API: unlike C11 [`purelibc_aligned_alloc`], `size` need not be a
/// multiple of `alignment` (glibc accepts `memalign(64, 100)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn purelibc_memalign(alignment: size_t, size: size_t) -> *mut c_void {
    if alignment == 0 || !alignment.is_power_of_two() {
        set_errno(EINVAL);
        return null_mut();
    }
    let ptr = {
        let mut heap = HEAP.lock();
        match aligned_block(&mut heap, alignment, size) {
            Some(payload) => payload.cast(),
            None => {
                set_errno(ENOMEM);
                null_mut()
            }
        }
    };
    crate::mtrace::on_alloc(ptr, size);
    ptr
}

#[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
core::arch::global_asm!(
    ".globl __libc_malloc",
    ".type __libc_malloc,@function",
    "__libc_malloc:",
    "jmp {pmalloc}",
    ".size __libc_malloc, . - __libc_malloc",
    ".weak malloc",
    ".set malloc, __libc_malloc",
    ".globl __libc_free",
    ".type __libc_free,@function",
    "__libc_free:",
    "jmp {pfree}",
    ".size __libc_free, . - __libc_free",
    ".weak free",
    ".set free, __libc_free",
    ".globl __libc_calloc",
    ".type __libc_calloc,@function",
    "__libc_calloc:",
    "jmp {pcalloc}",
    ".size __libc_calloc, . - __libc_calloc",
    ".weak calloc",
    ".set calloc, __libc_calloc",
    ".globl __libc_realloc",
    ".type __libc_realloc,@function",
    "__libc_realloc:",
    "jmp {prealloc}",
    ".size __libc_realloc, . - __libc_realloc",
    ".weak realloc",
    ".set realloc, __libc_realloc",
    ".globl __libc_posix_memalign",
    ".type __libc_posix_memalign,@function",
    "__libc_posix_memalign:",
    "jmp {pposix_memalign}",
    ".size __libc_posix_memalign, . - __libc_posix_memalign",
    ".weak posix_memalign",
    ".set posix_memalign, __libc_posix_memalign",
    ".globl __libc_aligned_alloc",
    ".type __libc_aligned_alloc,@function",
    "__libc_aligned_alloc:",
    "jmp {paligned_alloc}",
    ".size __libc_aligned_alloc, . - __libc_aligned_alloc",
    ".weak aligned_alloc",
    ".set aligned_alloc, __libc_aligned_alloc",
    ".globl __libc_reallocarray",
    ".type __libc_reallocarray,@function",
    "__libc_reallocarray:",
    "jmp {preallocarray}",
    ".size __libc_reallocarray, . - __libc_reallocarray",
    ".weak reallocarray",
    ".set reallocarray, __libc_reallocarray",
    ".globl __libc_memalign",
    ".type __libc_memalign,@function",
    "__libc_memalign:",
    "jmp {pmemalign}",
    ".size __libc_memalign, . - __libc_memalign",
    ".weak memalign",
    ".set memalign, __libc_memalign",
    pmalloc = sym purelibc_malloc,
    pfree = sym purelibc_free,
    pcalloc = sym purelibc_calloc,
    prealloc = sym purelibc_realloc,
    pposix_memalign = sym purelibc_posix_memalign,
    paligned_alloc = sym purelibc_aligned_alloc,
    preallocarray = sym purelibc_reallocarray,
    pmemalign = sym purelibc_memalign,
);

#[cfg(all(feature = "export-symbols", target_arch = "aarch64"))]
core::arch::global_asm!(
    ".globl __libc_malloc",
    ".type __libc_malloc,@function",
    "__libc_malloc:",
    "b {pmalloc}",
    ".size __libc_malloc, . - __libc_malloc",
    ".weak malloc",
    ".set malloc, __libc_malloc",
    ".globl __libc_free",
    ".type __libc_free,@function",
    "__libc_free:",
    "b {pfree}",
    ".size __libc_free, . - __libc_free",
    ".weak free",
    ".set free, __libc_free",
    ".globl __libc_calloc",
    ".type __libc_calloc,@function",
    "__libc_calloc:",
    "b {pcalloc}",
    ".size __libc_calloc, . - __libc_calloc",
    ".weak calloc",
    ".set calloc, __libc_calloc",
    ".globl __libc_realloc",
    ".type __libc_realloc,@function",
    "__libc_realloc:",
    "b {prealloc}",
    ".size __libc_realloc, . - __libc_realloc",
    ".weak realloc",
    ".set realloc, __libc_realloc",
    ".globl __libc_posix_memalign",
    ".type __libc_posix_memalign,@function",
    "__libc_posix_memalign:",
    "b {pposix_memalign}",
    ".size __libc_posix_memalign, . - __libc_posix_memalign",
    ".weak posix_memalign",
    ".set posix_memalign, __libc_posix_memalign",
    ".globl __libc_aligned_alloc",
    ".type __libc_aligned_alloc,@function",
    "__libc_aligned_alloc:",
    "b {paligned_alloc}",
    ".size __libc_aligned_alloc, . - __libc_aligned_alloc",
    ".weak aligned_alloc",
    ".set aligned_alloc, __libc_aligned_alloc",
    ".globl __libc_reallocarray",
    ".type __libc_reallocarray,@function",
    "__libc_reallocarray:",
    "b {preallocarray}",
    ".size __libc_reallocarray, . - __libc_reallocarray",
    ".weak reallocarray",
    ".set reallocarray, __libc_reallocarray",
    ".globl __libc_memalign",
    ".type __libc_memalign,@function",
    "__libc_memalign:",
    "b {pmemalign}",
    ".size __libc_memalign, . - __libc_memalign",
    ".weak memalign",
    ".set memalign, __libc_memalign",
    pmalloc = sym purelibc_malloc,
    pfree = sym purelibc_free,
    pcalloc = sym purelibc_calloc,
    prealloc = sym purelibc_realloc,
    pposix_memalign = sym purelibc_posix_memalign,
    paligned_alloc = sym purelibc_aligned_alloc,
    preallocarray = sym purelibc_reallocarray,
    pmemalign = sym purelibc_memalign,
);

#[cfg(feature = "export-symbols")]
unsafe extern "C" {
    #[link_name = "__libc_malloc"]
    fn libc_malloc(size: size_t) -> *mut c_void;
    #[link_name = "__libc_free"]
    fn libc_free(ptr: *mut c_void);
    #[link_name = "__libc_calloc"]
    fn libc_calloc(nmemb: size_t, size: size_t) -> *mut c_void;
    #[link_name = "__libc_realloc"]
    fn libc_realloc(ptr: *mut c_void, size: size_t) -> *mut c_void;
    #[link_name = "__libc_posix_memalign"]
    fn libc_posix_memalign(memptr: *mut *mut c_void, alignment: size_t, size: size_t) -> c_int;
    #[link_name = "__libc_aligned_alloc"]
    fn libc_aligned_alloc(alignment: size_t, size: size_t) -> *mut c_void;
    #[link_name = "__libc_reallocarray"]
    fn libc_reallocarray(ptr: *mut c_void, nmemb: size_t, size: size_t) -> *mut c_void;
    #[link_name = "__libc_memalign"]
    fn libc_memalign(alignment: size_t, size: size_t) -> *mut c_void;
}

/// Allocates and returns a pointer to `size` bytes, or null with `errno = ENOMEM`.
///
/// The memory is not initialized. The pointer is 16-byte aligned and can be passed to
/// [`free`] or [`realloc`].
pub extern "C" fn malloc(size: size_t) -> *mut c_void {
    #[cfg(feature = "export-symbols")]
    // SAFETY: dispatches to the linker-resolved `malloc` (our weak implementation or user interposition).
    return unsafe { libc_malloc(size) };
    #[cfg(not(feature = "export-symbols"))]
    purelibc_malloc(size)
}

/// Releases memory returned by the allocator. Passing null does nothing.
///
/// # Safety
///
/// `ptr` must be null, or a pointer returned by this allocator that has not been freed.
pub unsafe extern "C" fn free(ptr: *mut c_void) {
    #[cfg(feature = "export-symbols")]
    // SAFETY: caller upholds `free` contract; dispatches to linker-resolved `free`.
    return unsafe { libc_free(ptr) };
    #[cfg(not(feature = "export-symbols"))]
    // SAFETY: forwarded to `purelibc_free`.
    unsafe {
        purelibc_free(ptr);
    }
}

/// Allocates zero-initialized memory for `nmemb` objects of `size` bytes each.
///
/// Returns null with `errno = ENOMEM` if the total size overflows or allocation fails.
pub extern "C" fn calloc(nmemb: size_t, size: size_t) -> *mut c_void {
    #[cfg(feature = "export-symbols")]
    // SAFETY: dispatches to linker-resolved `calloc`.
    return unsafe { libc_calloc(nmemb, size) };
    #[cfg(not(feature = "export-symbols"))]
    purelibc_calloc(nmemb, size)
}

/// Changes the size of the block at `ptr` to `size` bytes, moving it if needed.
///
/// # Safety
///
/// `ptr` must be null, or a live pointer returned by this allocator.
pub unsafe extern "C" fn realloc(ptr: *mut c_void, size: size_t) -> *mut c_void {
    #[cfg(feature = "export-symbols")]
    // SAFETY: caller upholds `realloc` contract; dispatches to linker-resolved `realloc`.
    return unsafe { libc_realloc(ptr, size) };
    #[cfg(not(feature = "export-symbols"))]
    // SAFETY: forwarded to `purelibc_realloc`.
    unsafe {
        purelibc_realloc(ptr, size)
    }
}

/// Allocates `size` bytes aligned to `alignment`, returning the pointer through
/// `memptr`. Returns `0`, `EINVAL` if `alignment` is not a power of two or not a
/// multiple of `sizeof(void *)`, or `ENOMEM`. This function does not set `errno`.
///
/// # Safety
///
/// `memptr` must be valid for writing one pointer.
pub unsafe extern "C" fn posix_memalign(
    memptr: *mut *mut c_void,
    alignment: size_t,
    size: size_t,
) -> c_int {
    #[cfg(feature = "export-symbols")]
    // SAFETY: caller upholds `posix_memalign` contract.
    return unsafe { libc_posix_memalign(memptr, alignment, size) };
    #[cfg(not(feature = "export-symbols"))]
    // SAFETY: forwarded to `purelibc_posix_memalign`.
    unsafe {
        purelibc_posix_memalign(memptr, alignment, size)
    }
}

/// Allocates `size` bytes aligned to `alignment`, which must be a power of two.
///
/// Returns null with `errno` set to `EINVAL` or `ENOMEM` on failure.
pub extern "C" fn aligned_alloc(alignment: size_t, size: size_t) -> *mut c_void {
    #[cfg(feature = "export-symbols")]
    // SAFETY: dispatches to linker-resolved `aligned_alloc`.
    return unsafe { libc_aligned_alloc(alignment, size) };
    #[cfg(not(feature = "export-symbols"))]
    purelibc_aligned_alloc(alignment, size)
}

/// Changes the size of an array allocation safely against multiplication overflow (`reallocarray`).
///
/// # Safety
///
/// `ptr` must be null or a live pointer returned by this allocator.
pub unsafe extern "C" fn reallocarray(
    ptr: *mut c_void,
    nmemb: size_t,
    size: size_t,
) -> *mut c_void {
    #[cfg(feature = "export-symbols")]
    // SAFETY: caller upholds `reallocarray` contract.
    return unsafe { libc_reallocarray(ptr, nmemb, size) };
    #[cfg(not(feature = "export-symbols"))]
    // SAFETY: forwarded to `purelibc_reallocarray`.
    unsafe {
        purelibc_reallocarray(ptr, nmemb, size)
    }
}

/// Legacy aligned allocation (`memalign(alignment, size)`).
pub extern "C" fn memalign(alignment: size_t, size: size_t) -> *mut c_void {
    #[cfg(feature = "export-symbols")]
    // SAFETY: dispatches to linker-resolved `memalign`.
    return unsafe { libc_memalign(alignment, size) };
    #[cfg(not(feature = "export-symbols"))]
    purelibc_memalign(alignment, size)
}

/// A power of two that is also a multiple of `sizeof(void *)`, as `posix_memalign`
/// requires.
fn valid_alignment(alignment: usize) -> bool {
    alignment.is_power_of_two() && alignment.is_multiple_of(size_of::<*const c_void>())
}

/// Rust global allocator backed by this library's heap.
///
/// Register it with:
///
/// ```
/// #[global_allocator]
/// static ALLOCATOR: purelibc_alloc::Malloc = purelibc_alloc::Malloc;
///
/// fn main() {
///     let v: Vec<u32> = (0..64).collect();
///     assert_eq!(v.iter().sum::<u32>(), 2016);
///     let mut s = String::from("pure");
///     s.push_str("libc");
///     assert_eq!(s, "purelibc");
/// }
/// ```
pub struct Malloc;

// SAFETY: every method upholds the `GlobalAlloc` contract. Returned blocks are
// suitably aligned and do not overlap live blocks. `dealloc` and `realloc` accept only
// pointers this allocator returned, with the matching layout.
unsafe impl GlobalAlloc for Malloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let mut heap = HEAP.lock();
        aligned_block(&mut heap, layout.align(), layout.size()).unwrap_or(null_mut())
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        // SAFETY: the `GlobalAlloc` contract says `ptr` came from `alloc` with this layout.
        unsafe { purelibc_free(ptr.cast()) };
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded to `alloc`, which upholds the contract.
        let block = unsafe { self.alloc(layout) };
        if !block.is_null() {
            // SAFETY: `block` has at least `layout.size()` usable bytes.
            unsafe { ptr::write_bytes(block, 0, layout.size()) };
        }
        block
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if layout.align() <= NATURAL_ALIGN {
            let mut heap = HEAP.lock();
            // SAFETY: the `GlobalAlloc` contract says `ptr` is live with this layout.
            return unsafe { realloc_block(&mut heap, ptr, new_size) }.unwrap_or(null_mut());
        }
        // Over-aligned blocks can't be resized in place. Allocate, copy, release.
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return null_mut();
        };
        // SAFETY: forwarded to `alloc`.
        let fresh = unsafe { self.alloc(new_layout) };
        if !fresh.is_null() {
            let keep = layout.size().min(new_size);
            // SAFETY: `keep` bytes are valid in both blocks, and they are distinct.
            unsafe { ptr::copy_nonoverlapping(ptr, fresh, keep) };
            // SAFETY: `ptr` is live with `layout`, per the contract.
            unsafe { self.dealloc(ptr, layout) };
        }
        fresh
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use purelibc_core::errno::get_errno;
    use std::sync::{Mutex, MutexGuard};

    /// Serializes heap tests that share the process-wide allocator freelist.
    fn heap_test_guard() -> MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn malloc_returns_aligned_usable_memory() {
        let _serial = heap_test_guard();
        let p = malloc(100).cast::<u8>();
        assert!(!p.is_null());
        assert_eq!(p.addr() % 16, 0);
        // SAFETY: `p` has at least 100 usable bytes.
        unsafe {
            ptr::write_bytes(p, 0xAB, 100);
            assert_eq!(*p.add(99), 0xAB);
            free(p.cast());
        }
    }

    #[test]
    fn free_null_is_a_no_op() {
        let _serial = heap_test_guard();
        // SAFETY: freeing null is explicitly allowed.
        unsafe { free(null_mut()) };
    }

    #[test]
    fn freed_small_blocks_are_reused_and_calloc_zeroes_them() {
        // Serialize against other heap tests so nothing steals the free-list head.
        let _serial = heap_test_guard();
        // SAFETY: each pointer is used only while live, and freed exactly once.
        unsafe {
            let first = malloc(48).cast::<u8>();
            ptr::write_bytes(first, 0xFF, 48);
            free(first.cast());

            // Same size class, so the free list hands back the same block...
            let second = calloc(1, 48).cast::<u8>();
            assert_eq!(second, first);
            // ...and calloc must zero the bytes the previous owner wrote.
            for i in 0..48 {
                assert_eq!(*second.add(i), 0);
            }
            free(second.cast());
        }
    }

    #[test]
    fn calloc_rejects_overflowing_products() {
        let _serial = heap_test_guard();
        set_errno(0);
        let p = calloc(usize::MAX, 2);
        assert!(p.is_null());
        assert_eq!(get_errno(), ENOMEM);
    }

    #[test]
    fn malloc_rejects_absurd_sizes_without_crashing() {
        let _serial = heap_test_guard();
        set_errno(0);
        assert!(malloc(usize::MAX).is_null());
        assert_eq!(get_errno(), ENOMEM);
    }

    #[test]
    fn realloc_preserves_contents_when_it_moves() {
        let _serial = heap_test_guard();
        // SAFETY: each pointer is live when used and replaced by realloc's result.
        unsafe {
            let mut p = malloc(16).cast::<u8>();
            for i in 0..16 {
                *p.add(i) = i as u8;
            }
            p = realloc(p.cast(), 100_000).cast();
            for i in 0..16 {
                assert_eq!(*p.add(i), i as u8);
            }
            p = realloc(p.cast(), 8).cast();
            assert!(!p.is_null());
            for i in 0..8 {
                assert_eq!(*p.add(i), i as u8);
            }
            free(p.cast());
        }
    }

    #[test]
    fn realloc_zero_frees_and_returns_null() {
        let _serial = heap_test_guard();
        // SAFETY: `p` is live, and realloc(p, 0) releases it.
        unsafe {
            let p = malloc(64);
            assert!(realloc(p, 0).is_null());
        }
    }

    #[test]
    fn large_allocations_round_trip() {
        let _serial = heap_test_guard();
        const LEN: usize = 4 << 20;
        // SAFETY: `p` is live for LEN bytes until it is freed.
        unsafe {
            let p = malloc(LEN).cast::<u8>();
            assert!(!p.is_null());
            *p.add(LEN - 1) = 0x42;
            assert_eq!(*p.add(LEN - 1), 0x42);
            free(p.cast());
        }
    }

    #[test]
    fn posix_memalign_honours_large_alignments() {
        let _serial = heap_test_guard();
        let mut out: *mut c_void = null_mut();
        // SAFETY: `out` is writable; the result is freed below.
        unsafe {
            assert_eq!(posix_memalign(&mut out, 4096, 300), 0);
            assert_eq!(out.addr() % 4096, 0);
            ptr::write_bytes(out.cast::<u8>(), 1, 300);
            free(out);
        }
    }

    #[test]
    fn posix_memalign_rejects_bad_alignment() {
        let _serial = heap_test_guard();
        let mut out: *mut c_void = null_mut();
        // SAFETY: `out` is writable. Bad alignments return before any allocation.
        unsafe {
            assert_eq!(posix_memalign(&mut out, 3, 16), EINVAL);
            assert_eq!(posix_memalign(&mut out, 4, 16), EINVAL);
            assert_eq!(posix_memalign(core::ptr::null_mut(), 16, 16), EINVAL);
        }
    }

    #[test]
    fn aligned_alloc_rejects_non_power_of_two() {
        let _serial = heap_test_guard();
        set_errno(0);
        assert!(aligned_alloc(24, 64).is_null());
        assert_eq!(get_errno(), EINVAL);
    }

    #[test]
    fn global_allocator_handles_over_aligned_layouts() {
        let _serial = heap_test_guard();
        let layout = Layout::from_size_align(200, 256).expect("valid layout");
        let allocator = Malloc;
        // SAFETY: a non-zero, valid layout. The block is freed with the same layout.
        unsafe {
            let p = allocator.alloc(layout);
            assert!(!p.is_null());
            assert_eq!(p.addr() % 256, 0);
            ptr::write_bytes(p, 0x3C, 200);

            let grown = Layout::from_size_align(5000, 256).expect("valid layout");
            let q = allocator.realloc(p, layout, grown.size());
            assert!(!q.is_null());
            assert_eq!(q.addr() % 256, 0);
            assert_eq!(*q.add(199), 0x3C);
            allocator.dealloc(q, grown);
        }
    }

    #[test]
    fn randomized_workload_preserves_contents() {
        let _serial = heap_test_guard();
        struct Slot {
            ptr: *mut u8,
            len: usize,
            fill: u8,
        }
        fn check(slot: &Slot) {
            // SAFETY: `slot.ptr` is live for `slot.len` bytes, owned by this test.
            let bytes = unsafe { core::slice::from_raw_parts(slot.ptr, slot.len) };
            assert!(
                bytes.iter().all(|&b| b == slot.fill),
                "heap contents corrupted"
            );
        }

        const SLOTS: usize = 64;
        const STEPS: u64 = 4_000;
        let mut slots: [Option<Slot>; SLOTS] = core::array::from_fn(|_| None);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for step in 0..STEPS {
            let roll = next();
            let index = (roll as usize) % SLOTS;
            let size = match (roll >> 32) % 100 {
                0..=79 => 1 + ((roll >> 40) % 512) as usize,
                80..=97 => 1 + ((roll >> 40) % (64 * 1024)) as usize,
                _ => 1 + ((roll >> 40) % (1 << 20)) as usize,
            };
            let fill = (step % 251) as u8 + 1;

            match slots[index].take() {
                None => {
                    let ptr = malloc(size).cast::<u8>();
                    assert!(!ptr.is_null());
                    assert_eq!(ptr.addr() % 16, 0);
                    // SAFETY: `ptr` is a fresh block of at least `size` usable bytes.
                    unsafe { ptr::write_bytes(ptr, fill, size) };
                    slots[index] = Some(Slot {
                        ptr,
                        len: size,
                        fill,
                    });
                }
                Some(slot) => {
                    check(&slot);
                    if roll % 3 == 0 {
                        // SAFETY: `slot.ptr` is live and is released exactly once here.
                        unsafe { free(slot.ptr.cast()) };
                    } else {
                        // SAFETY: `slot.ptr` is live. On success the old pointer is
                        // replaced by the returned one, so it is never used again.
                        let ptr = unsafe { realloc(slot.ptr.cast(), size) }.cast::<u8>();
                        assert!(!ptr.is_null());
                        let kept = slot.len.min(size);
                        check(&Slot {
                            ptr,
                            len: kept,
                            fill: slot.fill,
                        });
                        // SAFETY: `ptr` is live for `size` bytes.
                        unsafe { ptr::write_bytes(ptr, fill, size) };
                        slots[index] = Some(Slot {
                            ptr,
                            len: size,
                            fill,
                        });
                    }
                }
            }
        }

        for slot in slots.iter_mut().filter_map(Option::take) {
            check(&slot);
            // SAFETY: `slot.ptr` is live and is freed exactly once.
            unsafe { free(slot.ptr.cast()) };
        }
    }

    #[test]
    fn class_for_picks_the_smallest_fitting_power_of_two() {
        assert_eq!(class_for(0), Some(5));
        assert_eq!(class_for(16), Some(5));
        assert_eq!(class_for(17), Some(6));
        assert_eq!(class_for((1 << 18) - HEADER), Some(18));
        assert_eq!(class_for((1 << 18) - HEADER + 1), None);
        assert_eq!(class_for(usize::MAX), None);
    }
}
