//! `/etc/nsswitch.conf` parsing (source order for libc databases).
//!
//! Plugin modules (`nss_ldap`, `nss_sss`, …) are not loaded here; only built-in
//! sources `files`, `dns`, and `compat` (alias of `files`) are recognized. Unknown
//! sources are reported so callers can treat them as unavailable and continue.

/// Maximum sources retained per database line.
pub const MAX_NSS_SOURCES: usize = 8;

/// Built-in NSS source names we can satisfy without loading `.so` plugins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NssSource {
    /// `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/hosts`, …
    Files,
    /// DNS resolution (hosts / networks).
    Dns,
    /// Same as [`Files`] (historical NIS-compat name).
    Compat,
    /// Named plugin we do not implement (`ldap`, `sss`, `mdns4_minimal`, …).
    Unsupported,
}

/// One configured source with a simplified action policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NssEntry {
    /// Source kind.
    pub source: NssSource,
    /// If true, stop the lookup chain when this source is unavailable.
    pub stop_on_unavail: bool,
    /// If true, stop when this source returns “not found”.
    pub stop_on_notfound: bool,
}

impl NssEntry {
    const fn files() -> Self {
        Self {
            source: NssSource::Files,
            stop_on_unavail: false,
            stop_on_notfound: false,
        }
    }

    const fn dns() -> Self {
        Self {
            source: NssSource::Dns,
            stop_on_unavail: false,
            stop_on_notfound: false,
        }
    }
}

fn map_source(name: &[u8]) -> NssSource {
    match name {
        b"files" => NssSource::Files,
        b"dns" => NssSource::Dns,
        b"compat" => NssSource::Compat,
        _ => NssSource::Unsupported,
    }
}

fn parse_actions(token: &[u8], entry: &mut NssEntry) {
    // Forms: `[!]STATUS=ACTION` inside `[...]`.
    let inner = token
        .strip_prefix(b"[")
        .and_then(|t| t.strip_suffix(b"]"))
        .unwrap_or(token);
    for part in inner.split(|&b| b == b' ' || b == b'\t') {
        if part.is_empty() {
            continue;
        }
        let (status, action) = match part.iter().position(|&b| b == b'=') {
            Some(i) => (&part[..i], &part[i + 1..]),
            None => continue,
        };
        let status = status.strip_prefix(b"!").unwrap_or(status);
        let stop = matches!(action, b"return" | b"RETURN");
        match status {
            b"UNAVAIL" | b"unavail" => entry.stop_on_unavail = stop,
            b"NOTFOUND" | b"notfound" => entry.stop_on_notfound = stop,
            _ => {}
        }
    }
}

fn push_entry(out: &mut [NssEntry; MAX_NSS_SOURCES], len: &mut usize, entry: NssEntry) {
    if *len < out.len() {
        out[*len] = entry;
        *len += 1;
    }
}

/// Parses sources for database `db` (`passwd`, `group`, `shadow`, `hosts`, …) from a
/// full `nsswitch.conf` file body. Returns the number of entries written to `out`.
///
/// When the database line is absent, writes the conventional default for that db.
#[must_use]
pub fn sources_for(file: &[u8], db: &[u8], out: &mut [NssEntry; MAX_NSS_SOURCES]) -> usize {
    let mut len = 0usize;
    for raw in file.split(|&b| b == b'\n') {
        let mut line = raw;
        if let Some(hash) = line.iter().position(|&b| b == b'#') {
            line = &line[..hash];
        }
        while let Some(rest) = line.strip_prefix(b" ").or_else(|| line.strip_prefix(b"\t")) {
            line = rest;
        }
        while let Some(rest) = line.strip_suffix(b" ").or_else(|| line.strip_suffix(b"\t")) {
            line = rest;
        }
        if line.is_empty() {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = &line[..colon];
        if name != db {
            continue;
        }
        let mut rest = &line[colon + 1..];
        while let Some(r) = rest.strip_prefix(b" ").or_else(|| rest.strip_prefix(b"\t")) {
            rest = r;
        }
        let mut pending: Option<NssEntry> = None;
        for tok in rest.split(|&b| b == b' ' || b == b'\t') {
            if tok.is_empty() {
                continue;
            }
            if tok.starts_with(b"[") {
                if let Some(ref mut e) = pending {
                    parse_actions(tok, e);
                }
                continue;
            }
            if let Some(e) = pending.take() {
                push_entry(out, &mut len, e);
            }
            pending = Some(NssEntry {
                source: map_source(tok),
                stop_on_unavail: false,
                stop_on_notfound: false,
            });
        }
        if let Some(e) = pending {
            push_entry(out, &mut len, e);
        }
        return len;
    }
    // Defaults matching common Linux / musl policy when nsswitch is absent.
    match db {
        b"hosts" | b"networks" => {
            out[0] = NssEntry::files();
            out[1] = NssEntry::dns();
            2
        }
        _ => {
            out[0] = NssEntry::files();
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_passwd_and_hosts_with_actions() {
        let conf = b"\
# comment
passwd:         files sss
group:          files
hosts:          files dns [!UNAVAIL=return] mdns4_minimal
shadow:         files
";
        let mut out = [NssEntry::files(); MAX_NSS_SOURCES];
        let n = sources_for(conf, b"passwd", &mut out);
        assert_eq!(n, 2);
        assert_eq!(out[0].source, NssSource::Files);
        assert_eq!(out[1].source, NssSource::Unsupported);

        let n = sources_for(conf, b"hosts", &mut out);
        assert_eq!(n, 3);
        assert_eq!(out[0].source, NssSource::Files);
        assert_eq!(out[1].source, NssSource::Dns);
        assert!(out[1].stop_on_unavail);
        assert_eq!(out[2].source, NssSource::Unsupported);

        let n = sources_for(b"", b"passwd", &mut out);
        assert_eq!(n, 1);
        assert_eq!(out[0].source, NssSource::Files);
    }
}
