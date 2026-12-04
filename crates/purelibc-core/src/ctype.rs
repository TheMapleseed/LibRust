//! Character classification and conversion (`<ctype.h>`), for the `"C"` / POSIX locale.

use core::ffi::c_int;

#[inline]
const fn as_u8(c: c_int) -> Option<u8> {
    if c >= 0 && c <= 255 {
        Some(c as u8)
    } else {
        None
    }
}

/// Checks whether `c` is an alphanumeric character.
pub fn isalnum(c: c_int) -> c_int {
    c_int::from(as_u8(c).is_some_and(|b| b.is_ascii_alphanumeric()))
}

/// Checks whether `c` is an alphabetic character.
pub fn isalpha(c: c_int) -> c_int {
    c_int::from(as_u8(c).is_some_and(|b| b.is_ascii_alphabetic()))
}

/// Checks whether `c` is a 7-bit ASCII byte.
pub const fn isascii(c: c_int) -> c_int {
    if c >= 0 && c <= 127 { 1 } else { 0 }
}

/// Checks whether `c` is a blank character (`' '` or `'\t'`).
pub fn isblank(c: c_int) -> c_int {
    c_int::from(as_u8(c).is_some_and(|b| b == b' ' || b == b'\t'))
}

/// Checks whether `c` is a control character.
pub fn iscntrl(c: c_int) -> c_int {
    c_int::from(as_u8(c).is_some_and(|b| b.is_ascii_control()))
}

/// Checks whether `c` is a decimal digit (`0`..=`9`).
pub fn isdigit(c: c_int) -> c_int {
    c_int::from(as_u8(c).is_some_and(|b| b.is_ascii_digit()))
}

/// Checks whether `c` has a graphical representation (printable and not space).
pub fn isgraph(c: c_int) -> c_int {
    c_int::from(as_u8(c).is_some_and(|b| b.is_ascii_graphic()))
}

/// Checks whether `c` is a lowercase letter.
pub fn islower(c: c_int) -> c_int {
    c_int::from(as_u8(c).is_some_and(|b| b.is_ascii_lowercase()))
}

/// Checks whether `c` is a printable character (including space).
pub fn isprint(c: c_int) -> c_int {
    c_int::from(as_u8(c).is_some_and(|b| (0x20..=0x7e).contains(&b)))
}

/// Checks whether `c` is a punctuation character.
pub fn ispunct(c: c_int) -> c_int {
    c_int::from(as_u8(c).is_some_and(|b| b.is_ascii_punctuation()))
}

/// Checks whether `c` is whitespace (`' '`, `'\t'`, `'\n'`, `'\r'`, `'\x0b'`, `'\x0c'`).
pub fn isspace(c: c_int) -> c_int {
    c_int::from(as_u8(c).is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)))
}

/// Checks whether `c` is an uppercase letter.
pub fn isupper(c: c_int) -> c_int {
    c_int::from(as_u8(c).is_some_and(|b| b.is_ascii_uppercase()))
}

/// Checks whether `c` is a hexadecimal digit.
pub fn isxdigit(c: c_int) -> c_int {
    c_int::from(as_u8(c).is_some_and(|b| b.is_ascii_hexdigit()))
}

/// Masks `c` to a 7-bit ASCII value.
pub const fn toascii(c: c_int) -> c_int {
    c & 0x7f
}

/// Converts an uppercase ASCII letter to lowercase; returns `c` unchanged otherwise.
pub fn tolower(c: c_int) -> c_int {
    match as_u8(c) {
        Some(b) => c_int::from(b.to_ascii_lowercase()),
        None => c,
    }
}

/// Converts a lowercase ASCII letter to uppercase; returns `c` unchanged otherwise.
pub fn toupper(c: c_int) -> c_int {
    match as_u8(c) {
        Some(b) => c_int::from(b.to_ascii_uppercase()),
        None => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_and_case_conversion_handle_eof_and_ascii() {
        assert_eq!(isalpha(-1), 0);
        assert_eq!(isdigit(-1), 0);
        assert_eq!(tolower(-1), -1);
        assert_eq!(toupper(-1), -1);
        assert_ne!(isspace(0x0b), 0);
        assert_ne!(isblank(b'\t' as c_int), 0);
        assert_eq!(isblank(b'\n' as c_int), 0);
        assert_eq!(tolower(b'Z' as c_int), b'z' as c_int);
        assert_eq!(toupper(b'a' as c_int), b'A' as c_int);
    }
}
