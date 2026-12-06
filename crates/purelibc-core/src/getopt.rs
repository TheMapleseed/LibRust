//! Safe GNU `getopt_long` matching over byte slices (`#![forbid(unsafe_code)]`).

/// How a long option expects its argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LongArgKind {
    /// No argument.
    None,
    /// Argument required.
    Required,
    /// Argument optional (`--opt=value` form).
    Optional,
}

/// One long-option descriptor for matching (names are plain bytes, no pointers).
#[derive(Clone, Copy, Debug)]
pub struct LongOpt<'a> {
    /// Option name without leading dashes.
    pub name: &'a [u8],
    /// Argument policy.
    pub arg: LongArgKind,
    /// Value returned to the caller (or stored via a flag at the FFI layer).
    pub val: i32,
    /// When true, FFI stores `val` through a flag pointer and returns 0.
    pub has_flag: bool,
}

/// Result of matching one argv element against the long-option table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LongMatch {
    /// Exact or unique prefix match at table index.
    Hit {
        /// Index into the longopts table.
        index: usize,
        /// True when argv used `--name=value`.
        has_eq: bool,
        /// Byte offset of `=` in the argv element (only if `has_eq`).
        eq_off: usize,
    },
    /// More than one prefix match.
    Ambiguous,
    /// No match.
    None,
}

/// Splits an argv element that may be a long option.
///
/// Returns `(name, has_eq, eq_off)` where `name` is the option name bytes and
/// `eq_off` is the index of `=` in the full argv element when `has_eq`.
#[must_use]
pub fn split_long_argv(arg: &[u8], long_only: bool) -> Option<(&[u8], bool, usize)> {
    if arg == b"--" {
        return None;
    }
    if arg.len() >= 3 && arg.starts_with(b"--") {
        let rest = &arg[2..];
        if let Some(eq) = rest.iter().position(|&b| b == b'=') {
            return Some((&rest[..eq], true, 2 + eq));
        }
        return Some((rest, false, arg.len()));
    }
    if long_only && arg.len() >= 2 && arg[0] == b'-' && arg[1] != b'-' {
        let rest = &arg[1..];
        if let Some(eq) = rest.iter().position(|&b| b == b'=') {
            return Some((&rest[..eq], true, 1 + eq));
        }
        return Some((rest, false, arg.len()));
    }
    None
}

/// Finds the best match for `name` in `opts`.
#[must_use]
pub fn match_long_opt(name: &[u8], opts: &[LongOpt<'_>]) -> LongMatch {
    let mut hit: Option<usize> = None;
    let mut ambiguous = false;
    for (i, opt) in opts.iter().enumerate() {
        if opt.name == name {
            return LongMatch::Hit {
                index: i,
                has_eq: false,
                eq_off: 0,
            };
        }
        if opt.name.starts_with(name) && !name.is_empty() {
            if hit.is_some() {
                ambiguous = true;
            } else {
                hit = Some(i);
            }
        }
    }
    if ambiguous {
        LongMatch::Ambiguous
    } else if let Some(index) = hit {
        LongMatch::Hit {
            index,
            has_eq: false,
            eq_off: 0,
        }
    } else {
        LongMatch::None
    }
}

/// Full match including `=` metadata from the argv element.
#[must_use]
pub fn match_long_argv(arg: &[u8], opts: &[LongOpt<'_>], long_only: bool) -> LongMatch {
    let Some((name, has_eq, eq_off)) = split_long_argv(arg, long_only) else {
        return LongMatch::None;
    };
    match match_long_opt(name, opts) {
        LongMatch::Hit { index, .. } => LongMatch::Hit {
            index,
            has_eq,
            eq_off,
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_and_ambiguous_prefixes() {
        let opts = [
            LongOpt {
                name: b"verbose",
                arg: LongArgKind::None,
                val: 1,
                has_flag: false,
            },
            LongOpt {
                name: b"version",
                arg: LongArgKind::None,
                val: 2,
                has_flag: false,
            },
            LongOpt {
                name: b"file",
                arg: LongArgKind::Required,
                val: 3,
                has_flag: false,
            },
        ];
        assert!(matches!(
            match_long_argv(b"--verbose", &opts, false),
            LongMatch::Hit { index: 0, .. }
        ));
        assert_eq!(
            match_long_argv(b"--ver", &opts, false),
            LongMatch::Ambiguous
        );
        assert!(matches!(
            match_long_argv(b"--file=x", &opts, false),
            LongMatch::Hit {
                index: 2,
                has_eq: true,
                ..
            }
        ));
    }
}
