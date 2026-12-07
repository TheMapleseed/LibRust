//! Process-wide hook that tells the float parsers which number syntax the active
//! locale uses (radix character, thousands separator, grouping).
//!
//! The locale layer installs a provider; until then every conversion uses `"C"`.

use core::sync::atomic::{AtomicPtr, Ordering};

use purelibc_core::strtod::NumFormat;

/// Signature of a provider of the active locale's number syntax.
pub type NumericProvider = fn() -> NumFormat<'static>;

static NUMERIC_PROVIDER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Installs the function that reports the active locale's [`NumFormat`].
pub fn set_numeric_provider(provider: NumericProvider) {
    NUMERIC_PROVIDER.store(provider as *mut (), Ordering::Release);
}

/// The active locale's number syntax (`"C"` when no provider is installed).
pub fn current_numeric_format() -> NumFormat<'static> {
    let p = NUMERIC_PROVIDER.load(Ordering::Acquire);
    if p.is_null() {
        return NumFormat::C;
    }
    // SAFETY: the only writer is `set_numeric_provider`, which stores a valid
    // `NumericProvider` converted to a data pointer, so `p` is such a function.
    let provider: NumericProvider = unsafe { core::mem::transmute::<*mut (), NumericProvider>(p) };
    provider()
}
