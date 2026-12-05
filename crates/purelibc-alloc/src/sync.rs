//! A spin lock for process-wide state (heap, `atexit` table, stdio streams).
//!
//! Critical sections here are short and never block or re-enter the lock, so a
//! spin lock fits. Once threads exist, the same lock protects the same data.

use core::cell::UnsafeCell;
use core::hint;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// Mutual exclusion over a value of type `T`.
pub struct SpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

/// Compatibility alias for [`SpinLock`].
pub type Mutex<T> = SpinLock<T>;

// SAFETY: `value` is only reachable through a `SpinGuard`, and a guard exists only
// while `locked` is held. So at most one thread can access `value` at a time.
// `T: Send` is required because the value may move between threads.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    /// Creates an unlocked lock around `value`.
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Spins until the lock is acquired and returns a guard that releases it on drop.
    pub fn lock(&self) -> SpinGuard<'_, T> {
        self.lock_raw();
        SpinGuard { lock: self }
    }

    /// Acquires the lock without a guard. Must be paired with [`Self::unlock_raw`].
    ///
    /// Used by `fork` to hold every process-wide lock across `clone` so the child
    /// never inherits a lock owned by a thread that does not exist there.
    pub fn lock_raw(&self) {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                hint::spin_loop();
            }
        }
    }

    /// Releases a lock acquired with [`Self::lock_raw`].
    ///
    /// # Safety
    ///
    /// The calling thread must currently hold this lock via `lock_raw` (or an
    /// equivalent acquire). Dropping a live [`SpinGuard`] for the same lock is UB.
    pub unsafe fn unlock_raw(&self) {
        self.locked.store(false, Ordering::Release);
    }
}

/// Exclusive access to the value inside a [`SpinLock`].
pub struct SpinGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: this guard holds the lock, so no other reference to `value` is live.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: this guard holds the lock, so this is the only live reference to `value`.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}
