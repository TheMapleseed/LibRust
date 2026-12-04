//! Pseudo-random number generators (`rand`, `random`, `initstate`, `lrand48`, ...),
//! delegating pure state-machine arithmetic to [`purelibc_core::rand`].

use core::ffi::{c_char, c_int, c_long, c_uint, c_ushort};

pub use purelibc_core::rand::RAND_MAX;
use purelibc_core::rand::{
    RandomMeta, new_default_random_buf, rand_r_step, rand64_step, seed48_from_long, step48,
    step48_words, to_drand48, to_lrand48, to_mrand48,
};

use crate::errno::{EINVAL, set_errno};
use crate::sync::SpinLock;
use crate::types::size_t;

static RAND_SEED: SpinLock<u64> = SpinLock::new(1);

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
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rand() -> c_int {
    let mut s = RAND_SEED.lock();
    rand64_step(&mut s)
}

/// Seeds [`rand`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn srand(seed: c_uint) {
    let mut s = RAND_SEED.lock();
    *s = u64::from(seed).wrapping_sub(1);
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

static SEED48: SpinLock<u64> = SpinLock::new(0);

#[inline]
unsafe fn step48_buf(xsubi: *mut c_ushort) -> u64 {
    // SAFETY: `xsubi` points to 3 `c_ushort` words per POSIX contract.
    step48_words(unsafe { &mut *xsubi.cast::<[c_ushort; 3]>() })
}

/// Seeds the global 48-bit LCG from `seedval` (`srand48(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn srand48(seedval: c_long) {
    let mut s = SEED48.lock();
    *s = seed48_from_long(seedval);
}

/// Returns a non-negative 31-bit integer from the global 48-bit LCG (`lrand48(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lrand48() -> c_long {
    let mut s = SEED48.lock();
    to_lrand48(step48(&mut s))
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
    to_mrand48(step48(&mut s))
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
    to_drand48(step48(&mut s))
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
