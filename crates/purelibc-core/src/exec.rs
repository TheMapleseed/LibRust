//! `PATH` search for `execvp`/`execvpe` and `posix_spawnp` (glibc `__execvpe_common`).

use core::ffi::c_int;

use crate::errno::{EACCES, ENAMETOOLONG, ENODEV, ENOENT, ENOTDIR, ESTALE, ETIMEDOUT};

/// `_CS_PATH`: the search list used when `PATH` is unset.
pub const CS_PATH: &[u8] = b"/bin:/usr/bin";

/// Longest file name searched for (`NAME_MAX`, excluding the NUL).
pub const NAME_MAX: usize = 255;

/// `PATH_MAX`: only the first `PATH_MAX - 1` bytes of `PATH` bound an entry.
pub const PATH_MAX: usize = 4096;

/// Room for the longest candidate: a `PATH_MAX - 1` byte entry, `/`, a
/// `NAME_MAX` byte name and the NUL, plus glibc's spare byte.
pub const SEARCH_BUFFER_LEN: usize = PATH_MAX + NAME_MAX + 2;

/// Searches `path` for `file` as glibc's `__execvpe_common` does.
///
/// `file` must be non-empty and contain no `/` (callers execute such names
/// directly). Each candidate is handed NUL-terminated to `exec`, which returns
/// the `errno` its execution failed with. A missing, inaccessible or
/// unreachable candidate moves on to the next entry; any other error ends the
/// search. An empty entry names the working directory, and an entry longer
/// than the first `PATH_MAX - 1` bytes of `path` is skipped, which, as in
/// glibc, is followed by a try in the working directory unless it is last.
///
/// Returns the `errno` to report: `EACCES` when some candidate was denied,
/// otherwise the last failure, or `None` when nothing was tried and `errno`
/// keeps its value.
pub fn search_path(
    file: &[u8],
    path: &[u8],
    buf: &mut [u8; SEARCH_BUFFER_LEN],
    mut exec: impl FnMut(&[u8]) -> c_int,
) -> Option<c_int> {
    if file.len() > NAME_MAX {
        return Some(ENAMETOOLONG);
    }
    let path_len = path.len().min(PATH_MAX - 1) + 1;
    let mut got_eacces = false;
    let mut last = None;
    let mut p = 0;
    loop {
        let subp = path[p..]
            .iter()
            .position(|&b| b == b':')
            .map_or(path.len(), |i| p + i);
        if subp - p >= path_len {
            if subp == path.len() {
                break;
            }
            p = subp;
            continue;
        }
        let entry = &path[p..subp];
        buf[..entry.len()].copy_from_slice(entry);
        let mut end = entry.len();
        if !entry.is_empty() {
            buf[end] = b'/';
            end += 1;
        }
        buf[end..end + file.len()].copy_from_slice(file);
        end += file.len();
        buf[end] = 0;
        let err = exec(&buf[..=end]);
        last = Some(err);
        match err {
            EACCES => got_eacces = true,
            ENOENT | ESTALE | ENOTDIR | ENAMETOOLONG | ENODEV | ETIMEDOUT => {}
            _ => return last,
        }
        if subp == path.len() {
            break;
        }
        p = subp + 1;
    }
    if got_eacces { Some(EACCES) } else { last }
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;
    use crate::errno::{EIO, ENOEXEC};

    fn run(file: &[u8], path: &[u8], errs: &[c_int]) -> (Option<c_int>, Vec<Vec<u8>>) {
        let mut buf = [0u8; SEARCH_BUFFER_LEN];
        let mut tried = Vec::new();
        let result = search_path(file, path, &mut buf, |cand| {
            assert_eq!(cand.last(), Some(&0));
            tried.push(cand[..cand.len() - 1].to_vec());
            errs.get(tried.len() - 1).copied().unwrap_or(ENOENT)
        });
        (result, tried)
    }

    #[test]
    fn tries_each_entry_and_reports_the_last_failure() {
        let (r, tried) = run(b"ls", b"/a:/b/c", &[ENOENT, ENOTDIR]);
        assert_eq!(r, Some(ENOTDIR));
        assert_eq!(tried, [b"/a/ls".to_vec(), b"/b/c/ls".to_vec()]);
    }

    #[test]
    fn empty_entries_name_the_working_directory() {
        let (_, tried) = run(b"ls", b":/a:", &[]);
        assert_eq!(tried, [b"ls".to_vec(), b"/a/ls".to_vec(), b"ls".to_vec()]);
    }

    #[test]
    fn eacces_wins_and_other_errors_stop_the_search() {
        assert_eq!(run(b"x", b"/a:/b", &[EACCES, ENOENT]).0, Some(EACCES));
        let (r, tried) = run(b"x", b"/a:/b", &[EIO, ENOENT]);
        assert_eq!(r, Some(EIO));
        assert_eq!(tried.len(), 1);
        assert_eq!(run(b"x", b"/a:/b", &[ENOEXEC]).0, Some(ENOEXEC));
    }

    #[test]
    fn overlong_names_and_entries_follow_glibc() {
        let long = [b'n'; NAME_MAX + 1];
        assert_eq!(run(&long, b"/a", &[]), (Some(ENAMETOOLONG), Vec::new()));
        assert_eq!(run(&long[..NAME_MAX], b"/a", &[]).1.len(), 1);

        let entry = [b'd'; PATH_MAX];
        let mut path = entry.to_vec();
        assert_eq!(run(b"x", &path, &[]), (None, Vec::new()));
        path.extend_from_slice(b":/b");
        let (r, tried) = run(b"x", &path, &[]);
        assert_eq!(r, Some(ENOENT));
        assert_eq!(tried, [b"x".to_vec(), b"/b/x".to_vec()]);
    }
}
