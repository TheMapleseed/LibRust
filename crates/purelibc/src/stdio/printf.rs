//! Formatted output (`printf`, `fprintf`, `sprintf`, `snprintf`, `dprintf`, `asprintf`,
//! and `v*` counterparts), delegating core formatting to [`purelibc_core::printf`].

use core::ffi::{
    VaList, c_char, c_int, c_long, c_longlong, c_short, c_uint, c_ulong, c_ulonglong, c_void,
};
use core::ptr::null_mut;

use purelibc_arch::ldbl::va_arg_long_double;
use purelibc_core::ldbl::LongDouble;
use purelibc_core::printf::{ArgKind, LenMod, PrintArgs, PrintSink, printf_core};

use crate::errno::{get_errno, set_errno};
use crate::ffi::cstr;
use crate::malloc::{free, malloc, realloc};
use crate::stdio::{EOF, FILE, fputc_unlocked_inner, stderr, stdout};
use crate::string::strnlen;
use crate::types::size_t;
use crate::unistd::write;

struct BufSink {
    dst: *mut u8,
    cap: usize,
    total: usize,
}

impl PrintSink for BufSink {
    fn numeric(&self) -> purelibc_core::strtod::NumFormat<'static> {
        purelibc_arch::numfmt::current_numeric_format()
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        if !self.dst.is_null() && self.cap > 1 && self.total < self.cap - 1 {
            let avail = (self.cap - 1 - self.total).min(bytes.len());
            // SAFETY: `self.total + avail < self.cap`, within caller's buffer.
            unsafe {
                crate::string::memcpy(
                    self.dst.add(self.total).cast(),
                    bytes.as_ptr().cast(),
                    avail,
                );
            }
        }
        self.total = self.total.saturating_add(bytes.len());
    }

    fn written(&self) -> usize {
        self.total
    }
}

struct UnboundedBufSink {
    dst: *mut u8,
    total: usize,
}

impl PrintSink for UnboundedBufSink {
    fn numeric(&self) -> purelibc_core::strtod::NumFormat<'static> {
        purelibc_arch::numfmt::current_numeric_format()
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        // SAFETY: `sprintf` caller guarantees destination capacity.
        unsafe {
            crate::string::memcpy(
                self.dst.add(self.total).cast(),
                bytes.as_ptr().cast(),
                bytes.len(),
            );
        }
        self.total = self.total.saturating_add(bytes.len());
    }

    fn written(&self) -> usize {
        self.total
    }
}

struct FileSink<'a> {
    file: &'a mut FILE,
    total: usize,
    err: bool,
}

impl PrintSink for FileSink<'_> {
    fn numeric(&self) -> purelibc_core::strtod::NumFormat<'static> {
        purelibc_arch::numfmt::current_numeric_format()
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            // SAFETY: `self.file` is locked by caller.
            if unsafe { fputc_unlocked_inner(self.file, c_int::from(b)) } == EOF {
                self.err = true;
            }
            self.total = self.total.saturating_add(1);
        }
    }

    fn written(&self) -> usize {
        self.total
    }

    fn failed(&self) -> bool {
        self.err
    }
}

struct FdSink {
    fd: c_int,
    total: usize,
    err: bool,
}

impl PrintSink for FdSink {
    fn numeric(&self) -> purelibc_core::strtod::NumFormat<'static> {
        purelibc_arch::numfmt::current_numeric_format()
    }

    fn write_bytes(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            // SAFETY: `bytes` is readable.
            let n = unsafe { write(self.fd, bytes.as_ptr().cast(), bytes.len()) };
            if n < 0 {
                if get_errno() == crate::errno::EINTR {
                    continue;
                }
                self.err = true;
                break;
            }
            if n == 0 {
                self.err = true;
                break;
            }
            let u = n as usize;
            bytes = &bytes[u..];
            self.total = self.total.saturating_add(u);
        }
    }

    fn written(&self) -> usize {
        self.total
    }

    fn failed(&self) -> bool {
        self.err
    }
}

struct AllocSink {
    buf: *mut u8,
    cap: usize,
    len: usize,
    err: bool,
}

impl AllocSink {
    fn new() -> Self {
        let cap = 64usize;
        let buf = malloc(cap).cast::<u8>();
        Self {
            buf,
            cap: if buf.is_null() { 0 } else { cap },
            len: 0,
            err: buf.is_null(),
        }
    }
}

impl PrintSink for AllocSink {
    fn numeric(&self) -> purelibc_core::strtod::NumFormat<'static> {
        purelibc_arch::numfmt::current_numeric_format()
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        if self.err {
            return;
        }
        let need = self.len + bytes.len() + 1;
        if need > self.cap {
            let new_cap = (self.cap * 2).max(need);
            // SAFETY: `self.buf` came from `malloc`/`realloc`.
            let np = unsafe { realloc(self.buf.cast(), new_cap) }.cast::<u8>();
            if np.is_null() {
                self.err = true;
                return;
            }
            self.buf = np;
            self.cap = new_cap;
        }
        // SAFETY: `self.len + bytes.len() < self.cap`.
        unsafe {
            crate::string::memcpy(
                self.buf.add(self.len).cast(),
                bytes.as_ptr().cast(),
                bytes.len(),
            );
        }
        self.len += bytes.len();
    }

    fn written(&self) -> usize {
        self.len
    }

    fn failed(&self) -> bool {
        self.err
    }
}

pub(crate) struct VaPrintArgs<'v> {
    pub(crate) ap: VaList<'v>,
    /// Copy of the `va_list` as it was before any argument was read; positional
    /// (`N$`) conversions re-seek from here.
    pub(crate) orig: VaList<'v>,
    pub(crate) wide_target: bool,
}

impl PrintArgs for VaPrintArgs<'_> {
    fn wide_target(&self) -> bool {
        self.wide_target
    }

    fn select_arg(&mut self, index: usize, kinds: &[ArgKind]) -> bool {
        if index == 0 || index > kinds.len() {
            return false;
        }
        // Rewind to the start of the variadic list and skip arguments 1..index by kind.
        self.ap = self.orig.clone();
        for kind in &kinds[..index - 1] {
            match *kind {
                ArgKind::None => return false,
                ArgKind::CInt => {
                    let _ = self.next_cint();
                }
                ArgKind::Int { len, signed: true } => {
                    let _ = self.next_i64(len);
                }
                ArgKind::Int { len, signed: false } => {
                    let _ = self.next_u64(len);
                }
                ArgKind::Ptr => {
                    let _ = self.next_ptr_addr();
                }
                ArgKind::F64 => {
                    let _ = self.next_f64();
                }
                ArgKind::Ldbl => {
                    let _ = self.next_ldbl();
                }
                ArgKind::WInt => {
                    let _ = self.next_wint();
                }
            }
        }
        true
    }

    fn next_cint(&mut self) -> c_int {
        // SAFETY: caller supplies `c_int` matching format specifier.
        unsafe { self.ap.next_arg::<c_int>() }
    }

    fn next_i64(&mut self, len: LenMod) -> i64 {
        // SAFETY: caller supplies signed integer matching `len`.
        unsafe {
            match len {
                LenMod::Hh => i64::from(self.ap.next_arg::<c_int>() as i8),
                LenMod::H => i64::from(self.ap.next_arg::<c_int>() as c_short),
                LenMod::None => i64::from(self.ap.next_arg::<c_int>()),
                LenMod::L => self.ap.next_arg::<c_long>(),
                LenMod::Ll | LenMod::J | LenMod::CapL => self.ap.next_arg::<c_longlong>(),
                LenMod::Z | LenMod::T => self.ap.next_arg::<isize>() as i64,
            }
        }
    }

    fn next_u64(&mut self, len: LenMod) -> u64 {
        // SAFETY: caller supplies unsigned integer matching `len`.
        unsafe {
            match len {
                LenMod::Hh => u64::from(self.ap.next_arg::<c_uint>() as u8),
                LenMod::H => u64::from(self.ap.next_arg::<c_uint>() as u16),
                LenMod::None => u64::from(self.ap.next_arg::<c_uint>()),
                LenMod::L => self.ap.next_arg::<c_ulong>(),
                LenMod::Ll | LenMod::J | LenMod::CapL => self.ap.next_arg::<c_ulonglong>(),
                LenMod::Z | LenMod::T => self.ap.next_arg::<size_t>() as u64,
            }
        }
    }

    fn next_ptr_addr(&mut self) -> usize {
        // SAFETY: `%p` reads `*const c_void`.
        unsafe { self.ap.next_arg::<*const c_void>() as usize }
    }

    fn next_f64(&mut self) -> f64 {
        // SAFETY: C promotes `float` to `double` in variadic calls.
        unsafe { self.ap.next_arg::<f64>() }
    }

    fn next_ldbl(&mut self) -> LongDouble {
        // SAFETY: `%Lf`/`%Le`/`%Lg`/`%La` reads `long double` from `ap`.
        unsafe { va_arg_long_double(&mut self.ap) }
    }

    fn with_next_cstr(&mut self, max_len: Option<usize>, f: &mut dyn FnMut(&[u8])) {
        // SAFETY: `%s` reads `*const c_char` (or null).
        let s = unsafe { self.ap.next_arg::<*const c_char>() };
        let slice = if s.is_null() {
            let raw = b"(null)".as_slice();
            if let Some(p) = max_len
                && p < raw.len()
            {
                &b""[..]
            } else {
                raw
            }
        } else {
            let len = match max_len {
                Some(p) if self.wide_target => {
                    // For wide output (`swprintf`), `%.Ns` counts up to `N` multibyte characters.
                    let utf8 = crate::locale::is_utf8_locale();
                    // SAFETY: `s` is NUL-terminated per caller's contract.
                    let full = unsafe {
                        core::slice::from_raw_parts(s.cast::<u8>(), crate::string::strlen(s))
                    };
                    let mut off = 0usize;
                    let mut chars = 0usize;
                    let mut st = crate::types::mbstate_t::default();
                    while off < full.len() && chars < p {
                        let rem = (full.len() - off).min(4);
                        match purelibc_core::wchar::mbrtowc_slice_locale(
                            &mut st,
                            &full[off..off + rem],
                            utf8,
                        ) {
                            purelibc_core::wchar::MbDecode::Char(used, _) => {
                                off += used;
                                chars += 1;
                            }
                            purelibc_core::wchar::MbDecode::Nul => break,
                            _ => {
                                off += 1;
                                chars += 1;
                            }
                        }
                    }
                    off
                }
                // SAFETY: `strnlen` stops at `p` or NUL.
                Some(p) => unsafe { strnlen(s, p) },
                // SAFETY: `s` is NUL-terminated.
                None => unsafe { crate::string::strlen(s) },
            };
            if len == 0 {
                &[]
            } else {
                // SAFETY: `s` has `len` readable bytes.
                unsafe { core::slice::from_raw_parts(s.cast::<u8>(), len) }
            }
        };
        f(slice);
    }

    fn next_wint(&mut self) -> u32 {
        // SAFETY: `%lc` passes `wint_t` (promoted to at least `c_uint`).
        unsafe { self.ap.next_arg::<c_uint>() }
    }

    fn with_next_wstr_utf8(&mut self, max_bytes: Option<usize>, f: &mut dyn FnMut(&[u8])) {
        // SAFETY: `%ls` reads `*const wchar_t` (or null).
        let ws = unsafe { self.ap.next_arg::<*const crate::types::wchar_t>() };
        if ws.is_null() {
            let raw = b"(null)".as_slice();
            let slice = if let Some(p) = max_bytes
                && p < raw.len()
            {
                &b""[..]
            } else {
                raw
            };
            f(slice);
            return;
        }
        // Encode wide string into UTF-8 stack buffer or heap buffer if needed.
        let mut stack = [0u8; 512];
        let mut heap: *mut u8 = null_mut();
        let mut cap = stack.len();
        let mut len = 0usize;
        let mut i = 0usize;
        loop {
            // SAFETY: caller guarantees `ws` is NUL-terminated.
            let raw_wc = unsafe { *ws.add(i) };
            #[allow(
                clippy::unnecessary_cast,
                reason = "wchar_t is i32 on x86_64 and u32 on aarch64"
            )]
            let wc = raw_wc as u32;
            if wc == 0 {
                break;
            }
            let mut ch_buf = [0u8; 4];
            let Some(cn) = purelibc_core::wchar::wcrtomb_slice(wc, &mut ch_buf) else {
                break;
            };
            if let Some(limit) = max_bytes {
                if self.wide_target {
                    if i >= limit {
                        break;
                    }
                } else if len + cn > limit {
                    break;
                }
            }
            if len + cn > cap {
                let new_cap = cap * 2;
                let next_heap = if heap.is_null() {
                    let p = malloc(new_cap).cast::<u8>();
                    if !p.is_null() {
                        // SAFETY: copying `len` bytes from stack buffer to new heap buffer.
                        unsafe { core::ptr::copy_nonoverlapping(stack.as_ptr(), p, len) };
                    }
                    p
                } else {
                    // SAFETY: `heap` came from `malloc`/`realloc`.
                    unsafe { realloc(heap.cast(), new_cap) }.cast::<u8>()
                };
                if next_heap.is_null() {
                    break;
                }
                heap = next_heap;
                cap = new_cap;
            }
            if heap.is_null() {
                stack[len..len + cn].copy_from_slice(&ch_buf[..cn]);
            } else {
                // SAFETY: `len + cn <= cap` inside heap buffer.
                unsafe { core::ptr::copy_nonoverlapping(ch_buf.as_ptr(), heap.add(len), cn) };
            }
            len += cn;
            i += 1;
        }
        let slice = if heap.is_null() {
            &stack[..len]
        } else {
            // SAFETY: `heap` has `len` initialized bytes.
            unsafe { core::slice::from_raw_parts(heap, len) }
        };
        f(slice);
        if !heap.is_null() {
            // SAFETY: `heap` came from `malloc`/`realloc`.
            unsafe { free(heap.cast()) };
        }
    }

    fn write_count(&mut self, len: LenMod, count: usize) {
        // SAFETY: `%n` writes byte count into caller-supplied pointer matching `len`.
        unsafe {
            match len {
                LenMod::Hh => {
                    let p = self.ap.next_arg::<*mut i8>();
                    if !p.is_null() {
                        *p = count as i8;
                    }
                }
                LenMod::H => {
                    let p = self.ap.next_arg::<*mut c_short>();
                    if !p.is_null() {
                        *p = count as c_short;
                    }
                }
                LenMod::None => {
                    let p = self.ap.next_arg::<*mut c_int>();
                    if !p.is_null() {
                        *p = count as c_int;
                    }
                }
                LenMod::L => {
                    let p = self.ap.next_arg::<*mut c_long>();
                    if !p.is_null() {
                        *p = count as c_long;
                    }
                }
                LenMod::Ll | LenMod::J => {
                    let p = self.ap.next_arg::<*mut c_longlong>();
                    if !p.is_null() {
                        *p = count as c_longlong;
                    }
                }
                LenMod::Z | LenMod::T => {
                    let p = self.ap.next_arg::<*mut isize>();
                    if !p.is_null() {
                        *p = count as isize;
                    }
                }
                LenMod::CapL => {}
            }
        }
    }
}

unsafe fn run_printf(sink: &mut dyn PrintSink, format: *const c_char, ap: VaList<'_>) -> c_int {
    // SAFETY: `format` is null or NUL-terminated per caller's contract.
    let Some(fmt) = (unsafe { cstr(format) }) else {
        return -1;
    };
    let mut args = VaPrintArgs {
        orig: ap.clone(),
        ap,
        wide_target: false,
    };
    let res = printf_core(sink, fmt, &mut args, &mut |emit| {
        let err = get_errno();
        // SAFETY: `strerror` returns a static NUL-terminated buffer.
        let s = unsafe { cstr(crate::string::strerror(err)) }.unwrap_or(b"");
        emit(s);
    });
    match res {
        Ok(n) => n,
        Err(Some(err)) => {
            set_errno(err);
            -1
        }
        Err(None) => -1,
    }
}

/// Formats output into `s` of max size `n` (`vsnprintf`).
///
/// # Safety
///
/// `s` must be writable for `n` bytes when `n > 0`; `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vsnprintf(
    s: *mut c_char,
    n: size_t,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    let mut sink = BufSink {
        dst: s.cast::<u8>(),
        cap: n,
        total: 0,
    };
    // SAFETY: `format` is NUL-terminated.
    let rc = unsafe { run_printf(&mut sink, format, ap) };
    if !s.is_null() && n > 0 {
        let nul_pos = sink.total.min(n - 1);
        // SAFETY: `nul_pos < n`, within caller's buffer.
        unsafe { *s.add(nul_pos) = 0 };
    }
    rc
}

/// Formats output into `s` of max size `n` (`snprintf`).
///
/// # Safety
///
/// See [`vsnprintf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn snprintf(
    s: *mut c_char,
    n: size_t,
    format: *const c_char,
    ap: ...
) -> c_int {
    // SAFETY: forwarded to `vsnprintf`.
    unsafe { vsnprintf(s, n, format, ap) }
}

/// Unbounded string formatter (`vsprintf`).
///
/// # Safety
///
/// `s` must be large enough for the formatted output plus NUL.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vsprintf(s: *mut c_char, format: *const c_char, ap: VaList<'_>) -> c_int {
    let mut sink = UnboundedBufSink {
        dst: s.cast::<u8>(),
        total: 0,
    };
    // SAFETY: `format` is NUL-terminated; `s` has caller-guaranteed capacity.
    let rc = unsafe { run_printf(&mut sink, format, ap) };
    if !s.is_null() && rc >= 0 {
        // SAFETY: `sink.total` fits inside caller's buffer.
        unsafe { *s.add(sink.total) = 0 };
    }
    rc
}

/// Unbounded string formatter (`sprintf`).
///
/// # Safety
///
/// See [`vsprintf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sprintf(s: *mut c_char, format: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded to `vsprintf`.
    unsafe { vsprintf(s, format, ap) }
}

/// Formats output to `stream` (`vfprintf`).
///
/// # Safety
///
/// `stream` must be an open `FILE`; `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vfprintf(
    stream: *mut FILE,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    if stream.is_null() {
        return -1;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        (*stream).ensure_byte_orient();
        let mut sink = FileSink {
            file: &mut *stream,
            total: 0,
            err: false,
        };
        let rc = run_printf(&mut sink, format, ap);
        (*stream).unlock();
        rc
    }
}

/// Formats output to `stream` (`fprintf`).
///
/// # Safety
///
/// See [`vfprintf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fprintf(stream: *mut FILE, format: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded to `vfprintf`.
    unsafe { vfprintf(stream, format, ap) }
}

/// Formats output to `stdout` (`vprintf`).
///
/// # Safety
///
/// `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vprintf(format: *const c_char, ap: VaList<'_>) -> c_int {
    // SAFETY: `stdout` is static live stream.
    unsafe { vfprintf(stdout, format, ap) }
}

/// Formats output to `stdout` (`printf`).
///
/// # Safety
///
/// `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn printf(format: *const c_char, ap: ...) -> c_int {
    // SAFETY: `stdout` is static live stream.
    unsafe { vfprintf(stdout, format, ap) }
}

/// Formats output directly to file descriptor `fd` (`vdprintf`).
///
/// # Safety
///
/// `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vdprintf(fd: c_int, format: *const c_char, ap: VaList<'_>) -> c_int {
    let mut sink = FdSink {
        fd,
        total: 0,
        err: false,
    };
    // SAFETY: `format` is NUL-terminated.
    unsafe { run_printf(&mut sink, format, ap) }
}

/// Formats output directly to file descriptor `fd` (`dprintf`).
///
/// # Safety
///
/// `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dprintf(fd: c_int, format: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded to `vdprintf`.
    unsafe { vdprintf(fd, format, ap) }
}

/// Formats output into a newly `malloc`-ed string stored at `*strp` (`vasprintf`).
///
/// # Safety
///
/// `strp` must be writable and `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vasprintf(
    strp: *mut *mut c_char,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    if strp.is_null() {
        return -1;
    }
    let mut sink = AllocSink::new();
    // SAFETY: `format` is NUL-terminated.
    let rc = unsafe { run_printf(&mut sink, format, ap) };
    if rc < 0 || sink.err {
        if !sink.buf.is_null() {
            // SAFETY: `sink.buf` came from `malloc`/`realloc`.
            unsafe { free(sink.buf.cast()) };
        }
        // SAFETY: `strp` is non-null and writable.
        unsafe { *strp = null_mut() };
        return -1;
    }
    // SAFETY: `sink.len < sink.cap`; `strp` is writable.
    unsafe {
        *sink.buf.add(sink.len) = 0;
        *strp = sink.buf.cast();
    }
    rc
}

/// Formats output into a newly `malloc`-ed string stored at `*strp` (`asprintf`).
///
/// # Safety
///
/// See [`vasprintf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn asprintf(strp: *mut *mut c_char, format: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded to `vasprintf`.
    unsafe { vasprintf(strp, format, ap) }
}

pub(crate) fn format_has_percent_n(format: *const c_char) -> bool {
    // SAFETY: `format` is NUL-terminated for C printf callers.
    let Some(bytes) = (unsafe { crate::ffi::cstr(format) }) else {
        return false;
    };
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'%' {
                i += 1;
                continue;
            }
            while i < bytes.len()
                && matches!(
                    bytes[i],
                    b'0'..=b'9'
                        | b'-'
                        | b'+'
                        | b' '
                        | b'#'
                        | b'.'
                        | b'*'
                        | b'l'
                        | b'h'
                        | b'j'
                        | b'z'
                        | b't'
                        | b'L'
                )
            {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'n' {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn fortify_rejects_percent_n(flag: c_int, format: *const c_char) -> bool {
    // glibc `_FORTIFY_SOURCE`: level >= 1 rejects `%n` unconditionally.
    flag >= 1 && format_has_percent_n(format)
}

/// Fortify-aware `printf` (`__printf_chk`): rejects `%n` when `flag >= 1`.
///
/// # Safety
///
/// Same as [`printf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __printf_chk(flag: c_int, format: *const c_char, ap: ...) -> c_int {
    if fortify_rejects_percent_n(flag, format) {
        crate::errno::set_errno(crate::errno::EPERM);
        return -1;
    }
    // SAFETY: forwarded to `vprintf`.
    unsafe { vprintf(format, ap) }
}

/// Fortify-aware `vprintf` (`__vprintf_chk`).
///
/// # Safety
///
/// Same as [`vprintf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vprintf_chk(
    flag: c_int,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    if fortify_rejects_percent_n(flag, format) {
        crate::errno::set_errno(crate::errno::EPERM);
        return -1;
    }
    // SAFETY: forwarded to `vprintf`.
    unsafe { vprintf(format, ap) }
}

/// Fortify-aware `fprintf` (`__fprintf_chk`).
///
/// # Safety
///
/// Same as [`fprintf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fprintf_chk(
    stream: *mut FILE,
    flag: c_int,
    format: *const c_char,
    ap: ...
) -> c_int {
    if fortify_rejects_percent_n(flag, format) {
        crate::errno::set_errno(crate::errno::EPERM);
        return -1;
    }
    // SAFETY: forwarded to `vfprintf`.
    unsafe { vfprintf(stream, format, ap) }
}

/// Fortify-aware `vfprintf` (`__vfprintf_chk`).
///
/// # Safety
///
/// Same as [`vfprintf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vfprintf_chk(
    stream: *mut FILE,
    flag: c_int,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    if fortify_rejects_percent_n(flag, format) {
        crate::errno::set_errno(crate::errno::EPERM);
        return -1;
    }
    // SAFETY: forwarded to `vfprintf`.
    unsafe { vfprintf(stream, format, ap) }
}

/// Fortify-aware `sprintf` (`__sprintf_chk`).
///
/// # Safety
///
/// `s` must be writable for at least `slen` bytes; `format` NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __sprintf_chk(
    s: *mut c_char,
    flag: c_int,
    slen: size_t,
    format: *const c_char,
    ap: ...
) -> c_int {
    if fortify_rejects_percent_n(flag, format) {
        crate::errno::set_errno(crate::errno::EPERM);
        return -1;
    }
    if slen == 0 {
        crate::errno::set_errno(crate::errno::EINVAL);
        return -1;
    }
    // SAFETY: bounded via `vsnprintf`; abort if the untruncated length would not fit
    // (glibc fortify `__chk_fail` semantics — no silent truncation).
    let rc = unsafe { vsnprintf(s, slen, format, ap) };
    if rc < 0 || (rc as size_t) >= slen {
        crate::stdlib::abort();
    }
    rc
}

/// Fortify-aware `vsprintf` (`__vsprintf_chk`).
///
/// # Safety
///
/// `s` must be writable for at least `slen` bytes; `format` NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vsprintf_chk(
    s: *mut c_char,
    flag: c_int,
    slen: size_t,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    if fortify_rejects_percent_n(flag, format) {
        crate::errno::set_errno(crate::errno::EPERM);
        return -1;
    }
    if slen == 0 {
        crate::errno::set_errno(crate::errno::EINVAL);
        return -1;
    }
    // SAFETY: bounded via `vsnprintf`; abort on would-overflow (glibc fortify).
    let rc = unsafe { vsnprintf(s, slen, format, ap) };
    if rc < 0 || (rc as size_t) >= slen {
        crate::stdlib::abort();
    }
    rc
}

/// Fortify-aware `snprintf` (`__snprintf_chk`).
///
/// # Safety
///
/// `s` must be writable for `n` bytes when `n > 0`; `maxlen` is the declared object size.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __snprintf_chk(
    s: *mut c_char,
    n: size_t,
    flag: c_int,
    maxlen: size_t,
    format: *const c_char,
    ap: ...
) -> c_int {
    if fortify_rejects_percent_n(flag, format) {
        crate::errno::set_errno(crate::errno::EPERM);
        return -1;
    }
    if n > maxlen {
        crate::errno::set_errno(crate::errno::EINVAL);
        return -1;
    }
    // SAFETY: forwarded to `vsnprintf` with caller-bounded `n`.
    unsafe { vsnprintf(s, n, format, ap) }
}

/// Fortify-aware `vsnprintf` (`__vsnprintf_chk`).
///
/// # Safety
///
/// Same as [`__snprintf_chk`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vsnprintf_chk(
    s: *mut c_char,
    n: size_t,
    flag: c_int,
    maxlen: size_t,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    if fortify_rejects_percent_n(flag, format) {
        crate::errno::set_errno(crate::errno::EPERM);
        return -1;
    }
    if n > maxlen {
        crate::errno::set_errno(crate::errno::EINVAL);
        return -1;
    }
    // SAFETY: forwarded to `vsnprintf` with caller-bounded `n`.
    unsafe { vsnprintf(s, n, format, ap) }
}

const _: Option<*mut *mut FILE> = Some(&raw mut stderr);

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    #[test]
    fn snprintf_matches_c11_integers_and_g_midpoint_rounding() {
        let mut buf = [0 as c_char; 256];
        // SAFETY: `buf` is writable for 256 bytes and literals are NUL-terminated.
        unsafe {
            assert_eq!(
                snprintf(buf.as_mut_ptr(), buf.len(), c"%#.0o %+.0d".as_ptr(), 0, 0),
                3
            );
            assert_eq!(CStr::from_ptr(buf.as_ptr()).to_str().unwrap(), "0 +");

            snprintf(
                buf.as_mut_ptr(),
                buf.len(),
                c"%.12g".as_ptr(),
                1_000_000_000_005.0_f64,
            );
            assert_eq!(CStr::from_ptr(buf.as_ptr()).to_str().unwrap(), "1e+12");

            snprintf(
                buf.as_mut_ptr(),
                buf.len(),
                c"%.12g".as_ptr(),
                100_000_000_002_500.0_f64,
            );
            assert_eq!(
                CStr::from_ptr(buf.as_ptr()).to_str().unwrap(),
                "1.00000000002e+14"
            );

            snprintf(
                buf.as_mut_ptr(),
                buf.len(),
                c"%.50g".as_ptr(),
                100_000_000_000_000.5_f64,
            );
            assert_eq!(
                CStr::from_ptr(buf.as_ptr()).to_str().unwrap(),
                "100000000000000.5"
            );
        }
    }

    #[test]
    fn sprintf_percent_n_writes_exact_byte_count() {
        let mut buf = [0 as c_char; 512];
        let mut count: c_long = -1;
        // SAFETY: `buf` has ample room and `&mut count` is a valid `c_long` pointer.
        let r = unsafe {
            sprintf(
                buf.as_mut_ptr(),
                c"%256d%d%ln%d".as_ptr(),
                1,
                2,
                &raw mut count,
                3,
            )
        };
        assert_eq!(r, 258);
        assert_eq!(count, 257);
    }
}
