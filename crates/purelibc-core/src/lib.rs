//! Safe (`#![forbid(unsafe_code)]`) core logic for `purelibc`.
//!
//! All pure-Rust types, IEEE-754 math, numeric parsing, formatting (`printf`/`scanf`),
//! calendar arithmetic, character classification, sorting, PRNGs, and slice-based string
//! algorithms live here under compiler-enforced memory safety.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
#[macro_use]
extern crate std;

pub mod ctype;
pub mod errno;
pub mod fcntl;
pub mod io_events;
pub mod ldbl;
pub mod locale;
pub mod math;
pub mod mman;
pub mod net;
pub mod pattern;
pub mod printf;
pub mod pthread;
pub mod pwd_grp;
pub mod qsort;
pub mod rand;
pub mod scanf;
pub mod signal;
pub mod string;
pub mod strtod;
pub mod strtol;
pub mod time;
pub mod types;
pub mod wchar;
