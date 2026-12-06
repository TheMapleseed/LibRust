//! Pure-Rust `#![forbid(unsafe_code)]` `/etc/passwd` and `/etc/group` structures and parsers.

use core::ffi::{c_char, c_int};

use crate::types::{gid_t, uid_t};

/// User database entry (`struct passwd`, `<pwd.h>`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct passwd {
    /// Username.
    pub pw_name: *mut c_char,
    /// Password placeholder / hash.
    pub pw_passwd: *mut c_char,
    /// User ID.
    pub pw_uid: uid_t,
    /// Primary group ID.
    pub pw_gid: gid_t,
    /// User information / full name.
    pub pw_gecos: *mut c_char,
    /// Home directory.
    pub pw_dir: *mut c_char,
    /// Login shell.
    pub pw_shell: *mut c_char,
}

/// Group database entry (`struct group`, `<grp.h>`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct group {
    /// Group name.
    pub gr_name: *mut c_char,
    /// Group password placeholder.
    pub gr_passwd: *mut c_char,
    /// Group ID.
    pub gr_gid: gid_t,
    /// NULL-terminated array of member usernames.
    pub gr_mem: *mut *mut c_char,
}

/// Borrowed slices parsed from a single `/etc/passwd` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswdEntry<'a> {
    /// Username.
    pub name: &'a [u8],
    /// Password placeholder.
    pub passwd: &'a [u8],
    /// Numeric UID.
    pub uid: uid_t,
    /// Numeric GID.
    pub gid: gid_t,
    /// GECOS field.
    pub gecos: &'a [u8],
    /// Home directory.
    pub dir: &'a [u8],
    /// Login shell.
    pub shell: &'a [u8],
}

/// Borrowed slices parsed from a single `/etc/group` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupEntry<'a> {
    /// Group name.
    pub name: &'a [u8],
    /// Group password.
    pub passwd: &'a [u8],
    /// Numeric GID.
    pub gid: gid_t,
    /// Raw comma-separated member list.
    pub members_raw: &'a [u8],
}

fn strip_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn parse_u32_decimal(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

/// Parses one colon-delimited `/etc/passwd` line (`name:pw:uid:gid:gecos:dir:shell`).
#[must_use]
pub fn parse_passwd_line(raw: &[u8]) -> Option<PasswdEntry<'_>> {
    let line = strip_cr(raw);
    if line.is_empty() || line[0] == b'#' {
        return None;
    }
    let mut fields = [b"".as_slice(); 7];
    let mut idx = 0usize;
    for part in line.split(|&b| b == b':') {
        if idx >= 7 {
            return None;
        }
        fields[idx] = part;
        idx += 1;
    }
    if idx != 7 || fields[0].is_empty() {
        return None;
    }
    let uid = parse_u32_decimal(fields[2])?;
    let gid = parse_u32_decimal(fields[3])?;
    Some(PasswdEntry {
        name: fields[0],
        passwd: fields[1],
        uid,
        gid,
        gecos: fields[4],
        dir: fields[5],
        shell: fields[6],
    })
}

/// Parses one colon-delimited `/etc/group` line (`name:pw:gid:mem1,mem2,...`).
#[must_use]
pub fn parse_group_line(raw: &[u8]) -> Option<GroupEntry<'_>> {
    let line = strip_cr(raw);
    if line.is_empty() || line[0] == b'#' {
        return None;
    }
    let mut fields = [b"".as_slice(); 4];
    let mut idx = 0usize;
    for part in line.split(|&b| b == b':') {
        if idx >= 4 {
            return None;
        }
        fields[idx] = part;
        idx += 1;
    }
    if idx != 4 || fields[0].is_empty() {
        return None;
    }
    let gid = parse_u32_decimal(fields[2])?;
    Some(GroupEntry {
        name: fields[0],
        passwd: fields[1],
        gid,
        members_raw: fields[3],
    })
}

/// Splits comma-separated member names into `out`, returning count.
pub fn collect_group_members<'a>(members_raw: &'a [u8], out: &mut [&'a [u8]]) -> usize {
    if members_raw.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    for m in members_raw.split(|&b| b == b',') {
        if m.is_empty() {
            continue;
        }
        if count >= out.len() {
            break;
        }
        out[count] = m;
        count += 1;
    }
    count
}

/// Checks whether `user` is listed inside `members_raw`.
#[must_use]
pub fn group_has_member(members_raw: &[u8], user: &[u8]) -> bool {
    if members_raw.is_empty() || user.is_empty() {
        return false;
    }
    members_raw.split(|&b| b == b',').any(|m| m == user)
}

/// Shadow password database entry (`struct spwd`, `<shadow.h>`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct spwd {
    /// Login name.
    pub sp_namp: *mut c_char,
    /// Encrypted password.
    pub sp_pwdp: *mut c_char,
    /// Days since 1970-01-01 of last password change.
    pub sp_lstchg: crate::types::c_long,
    /// Days before password may be changed.
    pub sp_min: crate::types::c_long,
    /// Days after which password must be changed.
    pub sp_max: crate::types::c_long,
    /// Days before password expiry to warn.
    pub sp_warn: crate::types::c_long,
    /// Days after expiry until account is disabled.
    pub sp_inact: crate::types::c_long,
    /// Days since 1970-01-01 when account expires.
    pub sp_expire: crate::types::c_long,
    /// Reserved flags.
    pub sp_flag: crate::types::c_ulong,
}

/// Borrowed slices parsed from a single `/etc/shadow` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowEntry<'a> {
    /// Login name.
    pub name: &'a [u8],
    /// Encrypted password.
    pub passwd: &'a [u8],
    /// Last change day.
    pub lstchg: crate::types::c_long,
    /// Minimum days.
    pub min: crate::types::c_long,
    /// Maximum days.
    pub max: crate::types::c_long,
    /// Warn days.
    pub warn: crate::types::c_long,
    /// Inactive days.
    pub inact: crate::types::c_long,
    /// Expire day.
    pub expire: crate::types::c_long,
    /// Flags.
    pub flag: crate::types::c_ulong,
}

fn parse_long_field(bytes: &[u8]) -> Option<crate::types::c_long> {
    if bytes.is_empty() {
        return Some(-1);
    }
    let mut val: crate::types::c_long = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val
            .checked_mul(10)?
            .checked_add(crate::types::c_long::from(b - b'0'))?;
    }
    Some(val)
}

fn parse_ulong_field(bytes: &[u8]) -> Option<crate::types::c_ulong> {
    if bytes.is_empty() {
        return Some(crate::types::c_ulong::MAX);
    }
    let mut val: crate::types::c_ulong = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val
            .checked_mul(10)?
            .checked_add(crate::types::c_ulong::from(b - b'0'))?;
    }
    Some(val)
}

/// Parses one colon-delimited `/etc/shadow` line.
#[must_use]
pub fn parse_shadow_line(raw: &[u8]) -> Option<ShadowEntry<'_>> {
    let line = strip_cr(raw);
    if line.is_empty() || line[0] == b'#' {
        return None;
    }
    let mut fields = [b"".as_slice(); 9];
    let mut idx = 0usize;
    for part in line.split(|&b| b == b':') {
        if idx >= fields.len() {
            return None;
        }
        fields[idx] = part;
        idx += 1;
    }
    if idx < 9 {
        // Trailing empty fields may be omitted; pad.
        while idx < 9 {
            fields[idx] = b"";
            idx += 1;
        }
    }
    if fields[0].is_empty() {
        return None;
    }
    Some(ShadowEntry {
        name: fields[0],
        passwd: fields[1],
        lstchg: parse_long_field(fields[2])?,
        min: parse_long_field(fields[3])?,
        max: parse_long_field(fields[4])?,
        warn: parse_long_field(fields[5])?,
        inact: parse_long_field(fields[6])?,
        expire: parse_long_field(fields[7])?,
        flag: parse_ulong_field(fields[8])?,
    })
}

/// Copies up to `out.len() - 1` bytes and NUL-terminates; returns `Err(())` if insufficient.
pub fn pack_cstr_into(buf: &mut [u8], offset: &mut usize, src: &[u8]) -> Result<usize, c_int> {
    let start = *offset;
    let need = src.len() + 1;
    if start + need > buf.len() {
        return Err(crate::errno::ERANGE);
    }
    buf[start..start + src.len()].copy_from_slice(src);
    buf[start + src.len()] = 0;
    *offset = start + need;
    Ok(start)
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<passwd>() == 48);
    assert!(offset_of!(passwd, pw_uid) == 16);
    assert!(offset_of!(passwd, pw_gid) == 20);
    assert!(offset_of!(passwd, pw_dir) == 32);
    assert!(size_of::<group>() == 32);
    assert!(offset_of!(group, gr_gid) == 16);
    assert!(offset_of!(group, gr_mem) == 24);
    assert!(size_of::<spwd>() == 72);
    assert!(offset_of!(spwd, sp_lstchg) == 16);
    assert!(offset_of!(spwd, sp_flag) == 64);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_passwd_and_group_lines() {
        let p = parse_passwd_line(b"root:x:0:0:root:/root:/bin/bash").expect("root");
        assert_eq!(p.name, b"root");
        assert_eq!(p.uid, 0);
        assert_eq!(p.gid, 0);
        assert_eq!(p.dir, b"/root");
        assert_eq!(p.shell, b"/bin/bash");
        assert!(parse_passwd_line(b"# comment").is_none());

        let g = parse_group_line(b"wheel:x:10:alice,bob").expect("wheel");
        assert_eq!(g.name, b"wheel");
        assert_eq!(g.gid, 10);
        assert!(group_has_member(g.members_raw, b"alice"));
        assert!(!group_has_member(g.members_raw, b"eve"));

        let s = parse_shadow_line(b"root:$6$hash:19000:0:99999:7:::").expect("root");
        assert_eq!(s.name, b"root");
        assert_eq!(s.passwd, b"$6$hash");
        assert_eq!(s.lstchg, 19000);
        assert_eq!(s.min, 0);
        assert_eq!(s.max, 99999);
        assert_eq!(s.warn, 7);
        assert_eq!(s.inact, -1);
        assert_eq!(s.expire, -1);
    }
}
