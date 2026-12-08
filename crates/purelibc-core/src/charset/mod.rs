//! Multibyte charsets whose conversions need mapping tables or more state than
//! the simple codecs in [`crate::wchar`], with glibc's gconv semantics.

pub mod big5hkscs;
mod big5hkscs_table;
