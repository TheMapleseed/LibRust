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

pub mod charset;
pub mod classify;
pub mod complex;
pub mod crypt;
pub mod ctype;
pub mod efgcvt;
pub mod errno;
pub mod exec;
pub mod fcntl;
pub mod fpconv;
pub mod getopt;
pub mod iconv;
pub mod intl;
pub mod io_events;
pub mod ldbl;
pub mod locale;
pub mod locfile;
pub mod math;
pub mod mathl;
pub mod mman;
pub mod net;
pub mod nsswitch;
pub mod pattern;
pub mod pidfd;
pub mod pkey;
pub mod pleval;
pub mod printf;
pub mod procutils;
pub mod pthread;
pub mod pwd_grp;
pub mod qsort;
pub mod rand;
pub mod resolv;
pub mod scanf;
pub mod signal;
pub mod stdbit;
pub mod string;
pub mod strtod;
pub mod strtol;
pub mod time;
pub mod timefmt;
pub mod two_way;
pub mod types;
pub mod wchar;
pub mod wordexp;
pub mod zoneinfo;
