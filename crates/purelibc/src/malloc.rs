//! Dynamic memory allocation (`malloc` family) and Rust's [`Malloc`] `GlobalAlloc`,
//! implemented in [`purelibc_alloc`].

pub use purelibc_alloc::{
    Malloc, aligned_alloc, calloc, free, malloc, memalign, posix_memalign, purelibc_aligned_alloc,
    purelibc_calloc, purelibc_free, purelibc_malloc, purelibc_memalign, purelibc_posix_memalign,
    purelibc_realloc, purelibc_reallocarray, realloc, reallocarray,
};
