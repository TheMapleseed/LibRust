//! Pseudo-random number generators (`rand`, `random`, `initstate`, `lrand48`, ...),
//! delegating pure state-machine arithmetic to [`purelibc_core::rand`].

use core::ffi::{c_char, c_int, c_long, c_uint, c_ushort};

pub use purelibc_core::rand::RAND_MAX;
use purelibc_core::rand::{
    RandomMeta, new_default_random_buf, rand_r_step, seed48_from_long, step48_custom,
    step48_words_custom, to_drand48, to_lrand48, to_mrand48,
};

use crate::errno::{EINVAL, set_errno};
use crate::ffi::SyncCell;
use crate::sync::SpinLock;
use crate::types::size_t;

/// Acquires RNG locks for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    RANDOM_LOCK.lock_raw();
    SEED48.lock_raw();
}

/// Releases RNG locks acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold the locks via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: reverse of `lock_for_fork`.
    unsafe {
        SEED48.unlock_raw();
        RANDOM_LOCK.unlock_raw();
    }
}

/// Reentrant linear congruential generator (`rand_r(3)`).
///
/// # Safety
///
/// `seedp` must point to a valid writable `c_uint`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rand_r(seedp: *mut c_uint) -> c_int {
    if seedp.is_null() {
        return 0;
    }
    // SAFETY: `seedp` is non-null and valid for reads and writes.
    rand_r_step(unsafe { &mut *seedp })
}

/// Returns a pseudo-random integer in `0..=RAND_MAX`.
///
/// On Linux/glibc, `rand` is the same generator as [`random`] (TYPE_3).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rand() -> c_int {
    random() as c_int
}

/// Seeds [`rand`] (alias of [`srandom`], matching glibc).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn srand(seed: c_uint) {
    srandom(seed);
}

struct RandomState {
    default_buf: [u32; 32],
    state_ptr: *mut u32,
    meta: RandomMeta,
}

// SAFETY: accessed only under `RANDOM_LOCK`.
unsafe impl Send for RandomState {}

impl RandomState {
    const fn new() -> Self {
        Self {
            default_buf: new_default_random_buf(),
            state_ptr: core::ptr::null_mut(),
            meta: RandomMeta::default_meta(),
        }
    }

    fn ensure_init(&mut self) {
        if self.state_ptr.is_null() {
            self.state_ptr = self.default_buf.as_mut_ptr();
        }
    }

    fn active_words(&mut self) -> &mut [u32] {
        self.ensure_init();
        let len = (self.meta.n + 1).max(2);
        // SAFETY: `state_ptr` points to either `default_buf` (32 words) or a validated
        // caller buffer of at least `(meta.n + 1).max(2)` words.
        unsafe { core::slice::from_raw_parts_mut(self.state_ptr, len) }
    }

    fn save_header(&mut self) {
        let meta = self.meta;
        let words = self.active_words();
        meta.save_header(words);
    }

    fn seed_from(&mut self, seed: u32) {
        let mut meta = self.meta;
        let words = self.active_words();
        meta.seed(words, seed);
        self.meta = meta;
    }

    fn step(&mut self) -> c_long {
        let mut meta = self.meta;
        let words = self.active_words();
        let out = meta.step(words);
        self.meta = meta;
        out
    }
}

static RANDOM_LOCK: SpinLock<RandomState> = SpinLock::new(RandomState::new());

/// Non-linear additive feedback PRNG returning values in `0..=0x7fffffff` (`random(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn random() -> c_long {
    RANDOM_LOCK.lock().step()
}

/// Seeds [`random`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn srandom(seed: c_uint) {
    RANDOM_LOCK.lock().seed_from(seed);
}

/// Initializes a new caller-owned state array for [`random`] and returns the old one.
///
/// # Safety
///
/// `statebuf` must point to `n` writable bytes (`n >= 8`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn initstate(seed: c_uint, statebuf: *mut c_char, n: size_t) -> *mut c_char {
    let Some((deg, sep)) = (!statebuf.is_null())
        .then(|| RandomMeta::from_buf_len(n))
        .flatten()
    else {
        set_errno(EINVAL);
        return core::ptr::null_mut();
    };
    let mut st = RANDOM_LOCK.lock();
    st.save_header();
    let old = st.state_ptr.cast::<c_char>();

    let raw_addr = statebuf as usize;
    let aligned_addr = (raw_addr + 3) & !3;
    let aligned = core::ptr::with_exposed_provenance_mut::<u32>(aligned_addr);
    st.state_ptr = aligned;
    st.meta = RandomMeta {
        n: deg,
        sep,
        i: sep,
        j: 0,
    };
    st.seed_from(seed);
    old
}

/// Switches [`random`] to the state array `state`, returning the previous one.
///
/// # Safety
///
/// `state` must have been initialized by [`initstate`] or returned by a previous call.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setstate(state: *mut c_char) -> *mut c_char {
    if state.is_null() {
        set_errno(EINVAL);
        return core::ptr::null_mut();
    }
    let aligned_addr = (state as usize + 3) & !3;
    let aligned = core::ptr::with_exposed_provenance_mut::<u32>(aligned_addr);
    // SAFETY: `state` was previously initialized via `initstate` / `save_header`.
    let hdr = unsafe { *aligned };
    let Some(meta) = RandomMeta::from_header(hdr) else {
        set_errno(EINVAL);
        return core::ptr::null_mut();
    };

    let mut st = RANDOM_LOCK.lock();
    st.save_header();
    let old = st.state_ptr.cast::<c_char>();
    st.state_ptr = aligned;
    st.meta = meta;
    old
}

struct Lcg48State {
    x: u64,
    mul: u64,
    add: u16,
}

impl Lcg48State {
    const fn new() -> Self {
        Self {
            x: 0,
            mul: 0x5_DEEC_E66D,
            add: 0xB,
        }
    }

    fn step(&mut self) -> u64 {
        step48_custom(&mut self.x, self.mul, self.add)
    }
}

static SEED48: SpinLock<Lcg48State> = SpinLock::new(Lcg48State::new());
static SEED48_PREV: SyncCell<[c_ushort; 3]> = SyncCell::new([0; 3]);

#[inline]
unsafe fn step48_buf(xsubi: *mut c_ushort) -> u64 {
    let (mul, add) = {
        let s = SEED48.lock();
        (s.mul, s.add)
    };
    // SAFETY: `xsubi` points to 3 `c_ushort` words per POSIX contract.
    step48_words_custom(unsafe { &mut *xsubi.cast::<[c_ushort; 3]>() }, mul, add)
}

/// Seeds the global 48-bit LCG from `seedval` (`srand48(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn srand48(seedval: c_long) {
    let mut s = SEED48.lock();
    s.x = seed48_from_long(seedval);
    s.mul = 0x5_DEEC_E66D;
    s.add = 0xB;
}

/// Seeds the global 48-bit LCG with 48-bit `seed16v`, returning previous seed (`seed48(3)`).
///
/// # Safety
///
/// `seed16v` must point to 3 readable `unsigned short` words.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn seed48(seed16v: *mut c_ushort) -> *mut c_ushort {
    let mut s = SEED48.lock();
    let prev = s.x;
    let prev_words = [
        prev as c_ushort,
        (prev >> 16) as c_ushort,
        (prev >> 32) as c_ushort,
    ];
    // SAFETY: `SEED48_PREV` is a static 3-word buffer per POSIX `seed48` specification.
    unsafe { *SEED48_PREV.as_ptr() = prev_words };
    if !seed16v.is_null() {
        // SAFETY: `seed16v` points to 3 readable `c_ushort` words per caller contract.
        let words = unsafe { *seed16v.cast::<[c_ushort; 3]>() };
        s.x = u64::from(words[0]) | (u64::from(words[1]) << 16) | (u64::from(words[2]) << 32);
    }
    s.mul = 0x5_DEEC_E66D;
    s.add = 0xB;
    SEED48_PREV.as_ptr().cast()
}

/// Configures full 48-bit LCG state, multiplier, and addend (`lcong48(3)`).
///
/// # Safety
///
/// `param` must point to 7 readable `unsigned short` words.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lcong48(param: *mut c_ushort) {
    if param.is_null() {
        return;
    }
    // SAFETY: `param` points to 7 readable `c_ushort` words per caller contract.
    let p = unsafe { *param.cast::<[c_ushort; 7]>() };
    let mut s = SEED48.lock();
    s.x = u64::from(p[0]) | (u64::from(p[1]) << 16) | (u64::from(p[2]) << 32);
    s.mul = u64::from(p[3]) | (u64::from(p[4]) << 16) | (u64::from(p[5]) << 32);
    s.add = p[6];
}

/// Returns a non-negative 31-bit integer from the global 48-bit LCG (`lrand48(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lrand48() -> c_long {
    let mut s = SEED48.lock();
    to_lrand48(s.step())
}

/// Returns a non-negative 31-bit integer using caller-provided `xsubi` (`nrand48(3)`).
///
/// # Safety
///
/// `xsubi` must point to 3 writable `unsigned short` values.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nrand48(xsubi: *mut c_ushort) -> c_long {
    // SAFETY: forwarded with caller's invariants.
    to_lrand48(unsafe { step48_buf(xsubi) })
}

/// Returns a signed 32-bit integer (`mrand48(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn mrand48() -> c_long {
    let mut s = SEED48.lock();
    to_mrand48(s.step())
}

/// Returns a signed 32-bit integer using caller-provided `xsubi` (`jrand48(3)`).
///
/// # Safety
///
/// `xsubi` must point to 3 writable `unsigned short` values.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn jrand48(xsubi: *mut c_ushort) -> c_long {
    // SAFETY: forwarded with caller's invariants.
    to_mrand48(unsafe { step48_buf(xsubi) })
}

/// Returns a `double` in `[0.0, 1.0)` (`drand48(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn drand48() -> f64 {
    let mut s = SEED48.lock();
    to_drand48(s.step())
}

/// Returns a `double` in `[0.0, 1.0)` using caller-provided `xsubi` (`erand48(3)`).
///
/// # Safety
///
/// `xsubi` must point to 3 writable `unsigned short` values.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn erand48(xsubi: *mut c_ushort) -> f64 {
    // SAFETY: forwarded with caller's invariants.
    to_drand48(unsafe { step48_buf(xsubi) })
}

// ─── Reentrant generators (`*_r`), glibc-compatible state layouts ───────────

/// Per-generator state for the `random_r` family (`struct random_data`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct random_data {
    /// Front pointer into the state words (`fptr`).
    pub fptr: *mut i32,
    /// Rear pointer into the state words (`rptr`).
    pub rptr: *mut i32,
    /// First state word (`state`); the header word sits just before it.
    pub state: *mut i32,
    /// Generator type `0..=4` (`rand_type`).
    pub rand_type: c_int,
    /// Polynomial degree (`rand_deg`).
    pub rand_deg: c_int,
    /// Lag separation (`rand_sep`).
    pub rand_sep: c_int,
    /// One past the last state word (`end_ptr`).
    pub end_ptr: *mut i32,
}

/// Per-generator state for the `drand48_r` family (`struct drand48_data`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct drand48_data {
    /// Current 48-bit state as three 16-bit words (`__x`).
    pub x: [c_ushort; 3],
    /// State before the last `seed48_r` (`__old_x`).
    pub old_x: [c_ushort; 3],
    /// Additive constant (`__c`).
    pub c: c_ushort,
    /// Non-zero once `a` and `c` are set (`__init`).
    pub init: c_ushort,
    /// Multiplier (`__a`).
    pub a: u64,
}

const MAX_TYPES: c_int = 5;
/// Lag separation per generator type (glibc `random_r.c`).
const RANDOM_SEPS: [c_int; 5] = [0, 3, 1, 3, 1];
/// Polynomial degree per generator type (glibc `random_r.c`).
const RANDOM_DEGREES: [c_int; 5] = [0, 7, 15, 31, 63];
/// State-size thresholds in bytes choosing the generator type (glibc `random_r.c`).
const BREAK_0: usize = 8;
const BREAK_1: usize = 32;
const BREAK_2: usize = 64;
const BREAK_3: usize = 128;
const BREAK_4: usize = 256;
const DRAND48_A: u64 = 0x5_DEEC_E66D;
const DRAND48_C: c_ushort = 0xb;
const MASK48: u64 = (1u64 << 48) - 1;

/// Reads 32-bit word `idx` relative to `base`; tolerates any pointer alignment.
///
/// # Safety
///
/// `base + idx` words must be readable.
unsafe fn read_word(base: *const i32, idx: isize) -> i32 {
    // SAFETY: caller guarantees readability; `read_unaligned` accepts any alignment.
    unsafe { base.byte_offset(idx * 4).read_unaligned() }
}

/// Writes 32-bit word `idx` relative to `base`; tolerates any pointer alignment.
///
/// # Safety
///
/// `base + idx` words must be writable.
unsafe fn write_word(base: *mut i32, idx: isize, value: i32) {
    // SAFETY: caller guarantees writability; `write_unaligned` accepts any alignment.
    unsafe { base.byte_offset(idx * 4).write_unaligned(value) }
}

/// Number of 32-bit words from `from` to `to` (both inside one state array).
fn word_distance(from: *const i32, to: *const i32) -> isize {
    (to as isize - from as isize) / 4
}

/// Saves the current cursor position and type into the header word of `state`
/// (glibc `write_state (old_state, -1, ...)`).
///
/// # Safety
///
/// `state` must be a live state array whose header word (`state[-1]`) is writable.
unsafe fn save_header(b: &random_data) {
    if b.state.is_null() {
        return;
    }
    let hdr = if b.rand_type == 0 {
        0
    } else {
        MAX_TYPES * word_distance(b.state, b.rptr) as i32 + b.rand_type
    };
    // SAFETY: caller guarantees the header word is writable.
    unsafe { write_word(b.state, -1, hdr) };
}

/// Seeds a `random_data` state (`srandom_r(3)`).
///
/// # Safety
///
/// `buf` must be a `random_data` set up by [`initstate_r`] or [`setstate_r`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn srandom_r(seed: c_uint, buf: *mut random_data) -> c_int {
    if buf.is_null() {
        return -1;
    }
    // SAFETY: `buf` is non-null and valid per caller contract.
    unsafe {
        let b = &mut *buf;
        if !(0..MAX_TYPES).contains(&b.rand_type) {
            return -1;
        }
        let state = b.state;
        // The seed must not be zero; glibc takes 1 in that case.
        let seed = if seed == 0 { 1 } else { seed };
        write_word(state, 0, seed as i32);
        if b.rand_type == 0 {
            return 0;
        }
        let mut word = seed as i32;
        let mut dst = state;
        for _ in 1..b.rand_deg {
            // state[i] = (16807 * state[i - 1]) % 2147483647, without 31-bit overflow.
            let hi = word / 127_773;
            let lo = word % 127_773;
            word = 16_807i32
                .wrapping_mul(lo)
                .wrapping_sub(2_836i32.wrapping_mul(hi));
            if word < 0 {
                word = word.wrapping_add(2_147_483_647);
            }
            dst = dst.add(1);
            write_word(dst, 0, word);
        }
        b.fptr = state.add(b.rand_sep as usize);
        b.rptr = state;
        let mut discard = 0i32;
        for _ in 0..(b.rand_deg * 10) {
            random_r(buf, &raw mut discard);
        }
    }
    0
}

/// Sets up a `random_data` over the caller's buffer `arg_state` (`initstate_r(3)`).
///
/// # Safety
///
/// `arg_state` must have `n` writable bytes, aligned or not, and `buf` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn initstate_r(
    seed: c_uint,
    arg_state: *mut c_char,
    n: size_t,
    buf: *mut random_data,
) -> c_int {
    if buf.is_null() || arg_state.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `buf` is non-null and `arg_state` holds `n` writable bytes per caller contract.
    unsafe {
        let b = &mut *buf;
        save_header(b);
        let ty: c_int = if n >= BREAK_3 {
            if n < BREAK_4 { 3 } else { 4 }
        } else if n < BREAK_1 {
            if n < BREAK_0 {
                set_errno(EINVAL);
                return -1;
            }
            0
        } else if n < BREAK_2 {
            1
        } else {
            2
        };
        b.rand_type = ty;
        b.rand_sep = RANDOM_SEPS[ty as usize];
        b.rand_deg = RANDOM_DEGREES[ty as usize];
        let state = arg_state.cast::<i32>().add(1);
        b.end_ptr = state.add(b.rand_deg as usize);
        b.state = state;
        srandom_r(seed, buf);
        write_word(state, -1, 0);
        if ty != 0 {
            write_word(
                state,
                -1,
                word_distance(state, b.rptr) as i32 * MAX_TYPES + ty,
            );
        }
    }
    0
}

/// Switches a `random_data` to the state array `arg_state` (`setstate_r(3)`).
///
/// # Safety
///
/// `arg_state` must hold a state previously set up by [`initstate_r`] or [`setstate_r`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setstate_r(arg_state: *mut c_char, buf: *mut random_data) -> c_int {
    if arg_state.is_null() || buf.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: both pointers are non-null and valid per caller contract.
    unsafe {
        let b = &mut *buf;
        save_header(b);
        let new_state = arg_state.cast::<i32>().add(1);
        let hdr = read_word(new_state, -1);
        let ty = hdr % MAX_TYPES;
        if !(0..MAX_TYPES).contains(&ty) {
            set_errno(EINVAL);
            return -1;
        }
        let deg = RANDOM_DEGREES[ty as usize];
        let sep = RANDOM_SEPS[ty as usize];
        let rear = hdr / MAX_TYPES;
        if ty != 0 && !(0..deg).contains(&rear) {
            set_errno(EINVAL);
            return -1;
        }
        b.rand_deg = deg;
        b.rand_sep = sep;
        b.rand_type = ty;
        if ty != 0 {
            b.rptr = new_state.add(rear as usize);
            b.fptr = new_state.add(((rear + sep) % deg) as usize);
        }
        b.state = new_state;
        b.end_ptr = new_state.add(deg as usize);
    }
    0
}

/// Returns the next 31-bit value from `buf` (`random_r(3)`).
///
/// # Safety
///
/// `buf` must be an initialized `random_data`; `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn random_r(buf: *mut random_data, result: *mut i32) -> c_int {
    if buf.is_null() || result.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `buf` and `result` are non-null and valid per caller contract.
    unsafe {
        let b = &mut *buf;
        let state = b.state;
        if b.rand_type == 0 {
            let val = ((read_word(state, 0) as u32).wrapping_mul(1_103_515_245))
                .wrapping_add(12_345)
                & 0x7fff_ffff;
            write_word(state, 0, val as i32);
            *result = val as i32;
        } else {
            let mut fptr = b.fptr;
            let mut rptr = b.rptr;
            let end_ptr = b.end_ptr;
            let val = (read_word(fptr, 0) as u32).wrapping_add(read_word(rptr, 0) as u32);
            write_word(fptr, 0, val as i32);
            // Drop the least random bit.
            *result = (val >> 1) as i32;
            fptr = fptr.add(1);
            if fptr >= end_ptr {
                fptr = state;
                rptr = rptr.add(1);
            } else {
                rptr = rptr.add(1);
                if rptr >= end_ptr {
                    rptr = state;
                }
            }
            b.fptr = fptr;
            b.rptr = rptr;
        }
    }
    0
}

/// Advances the 48-bit state `xsubi` using the multiplier and addend in `buffer`,
/// initializing the defaults on first use (glibc `__drand48_iterate`).
fn drand48_iterate(xsubi: &mut [c_ushort; 3], buffer: &mut drand48_data) -> u64 {
    if buffer.init == 0 {
        buffer.a = DRAND48_A;
        buffer.c = DRAND48_C;
        buffer.init = 1;
    }
    let x = u64::from(xsubi[0]) | (u64::from(xsubi[1]) << 16) | (u64::from(xsubi[2]) << 32);
    let result = x.wrapping_mul(buffer.a).wrapping_add(u64::from(buffer.c));
    xsubi[0] = result as c_ushort;
    xsubi[1] = (result >> 16) as c_ushort;
    xsubi[2] = (result >> 32) as c_ushort;
    result & MASK48
}

/// Seeds `buffer` from the low 32 bits of `seedval` (`srand48_r(3)`).
///
/// # Safety
///
/// `buffer` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn srand48_r(seedval: c_long, buffer: *mut drand48_data) -> c_int {
    if buffer.is_null() {
        return -1;
    }
    let seed = (seedval as u64) & 0xffff_ffff;
    // SAFETY: `buffer` is non-null and writable per caller contract.
    unsafe {
        let b = &mut *buffer;
        b.x = [
            0x330e,
            (seed & 0xffff) as c_ushort,
            (seed >> 16) as c_ushort,
        ];
        b.a = DRAND48_A;
        b.c = DRAND48_C;
        b.init = 1;
    }
    0
}

/// Seeds `buffer` with the 48-bit state `seed16v`, keeping the previous state in `old_x`
/// (`seed48_r(3)`).
///
/// # Safety
///
/// `seed16v` must point to 3 readable words and `buffer` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn seed48_r(seed16v: *mut c_ushort, buffer: *mut drand48_data) -> c_int {
    if seed16v.is_null() || buffer.is_null() {
        return -1;
    }
    // SAFETY: both pointers are non-null and valid per caller contract.
    unsafe {
        let b = &mut *buffer;
        b.old_x = b.x;
        b.x = *seed16v.cast::<[c_ushort; 3]>();
        b.a = DRAND48_A;
        b.c = DRAND48_C;
        b.init = 1;
    }
    0
}

/// Installs the full 48-bit state, multiplier and addend from `param` (`lcong48_r(3)`).
///
/// # Safety
///
/// `param` must point to 7 readable words and `buffer` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lcong48_r(param: *mut c_ushort, buffer: *mut drand48_data) -> c_int {
    if param.is_null() || buffer.is_null() {
        return -1;
    }
    // SAFETY: both pointers are non-null and valid per caller contract.
    unsafe {
        let p = *param.cast::<[c_ushort; 7]>();
        let b = &mut *buffer;
        b.x = [p[0], p[1], p[2]];
        b.a = u64::from(p[3]) | (u64::from(p[4]) << 16) | (u64::from(p[5]) << 32);
        b.c = p[6];
        b.init = 1;
    }
    0
}

/// Returns a `double` in `[0.0, 1.0)` from the state in `buffer` (`drand48_r(3)`).
///
/// # Safety
///
/// `buffer` and `result` must be valid and writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn drand48_r(buffer: *mut drand48_data, result: *mut f64) -> c_int {
    if buffer.is_null() || result.is_null() {
        return -1;
    }
    // SAFETY: both pointers are non-null and valid per caller contract.
    unsafe {
        let b = &mut *buffer;
        let mut x = b.x;
        let v = drand48_iterate(&mut x, b);
        b.x = x;
        *result = to_drand48(v);
    }
    0
}

/// Returns a `double` in `[0.0, 1.0)` using caller-provided `xsubi` (`erand48_r(3)`).
///
/// # Safety
///
/// `xsubi` must point to 3 words; `buffer` and `result` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn erand48_r(
    xsubi: *mut c_ushort,
    buffer: *mut drand48_data,
    result: *mut f64,
) -> c_int {
    if xsubi.is_null() || buffer.is_null() || result.is_null() {
        return -1;
    }
    // SAFETY: all pointers are non-null and valid per caller contract.
    unsafe {
        let v = drand48_iterate(&mut *xsubi.cast::<[c_ushort; 3]>(), &mut *buffer);
        *result = to_drand48(v);
    }
    0
}

/// Returns a non-negative 31-bit integer from `buffer` (`lrand48_r(3)`).
///
/// # Safety
///
/// `buffer` and `result` must be valid and writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lrand48_r(buffer: *mut drand48_data, result: *mut c_long) -> c_int {
    if buffer.is_null() || result.is_null() {
        return -1;
    }
    // SAFETY: both pointers are non-null and valid per caller contract.
    unsafe {
        let b = &mut *buffer;
        let mut x = b.x;
        let v = drand48_iterate(&mut x, b);
        b.x = x;
        *result = to_lrand48(v);
    }
    0
}

/// Returns a non-negative 31-bit integer using caller-provided `xsubi` (`nrand48_r(3)`).
///
/// # Safety
///
/// `xsubi` must point to 3 words; `buffer` and `result` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nrand48_r(
    xsubi: *mut c_ushort,
    buffer: *mut drand48_data,
    result: *mut c_long,
) -> c_int {
    if xsubi.is_null() || buffer.is_null() || result.is_null() {
        return -1;
    }
    // SAFETY: all pointers are non-null and valid per caller contract.
    unsafe {
        let v = drand48_iterate(&mut *xsubi.cast::<[c_ushort; 3]>(), &mut *buffer);
        *result = to_lrand48(v);
    }
    0
}

/// Returns a signed 32-bit integer from `buffer` (`mrand48_r(3)`).
///
/// # Safety
///
/// `buffer` and `result` must be valid and writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mrand48_r(buffer: *mut drand48_data, result: *mut c_long) -> c_int {
    if buffer.is_null() || result.is_null() {
        return -1;
    }
    // SAFETY: both pointers are non-null and valid per caller contract.
    unsafe {
        let b = &mut *buffer;
        let mut x = b.x;
        let v = drand48_iterate(&mut x, b);
        b.x = x;
        *result = to_mrand48(v);
    }
    0
}

/// Returns a signed 32-bit integer using caller-provided `xsubi` (`jrand48_r(3)`).
///
/// # Safety
///
/// `xsubi` must point to 3 words; `buffer` and `result` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn jrand48_r(
    xsubi: *mut c_ushort,
    buffer: *mut drand48_data,
    result: *mut c_long,
) -> c_int {
    if xsubi.is_null() || buffer.is_null() || result.is_null() {
        return -1;
    }
    // SAFETY: all pointers are non-null and valid per caller contract.
    unsafe {
        let v = drand48_iterate(&mut *xsubi.cast::<[c_ushort; 3]>(), &mut *buffer);
        *result = to_mrand48(v);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lrand48_sequence_matches_posix_initial_zero_seed() {
        assert_eq!(lrand48(), 0);
        assert_eq!(lrand48(), 2_116_118);
        assert_eq!(lrand48(), 89_401_895);
    }
}
