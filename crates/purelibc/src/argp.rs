//! Hierarchical argument parsing (`<argp.h>`), layered over `getopt_long`.

use core::ffi::{c_char, c_int, c_uint, c_void};
use core::ptr::{null, null_mut};

use crate::errno::{E2BIG, EINVAL, program_invocation_name, program_invocation_short_name};
use crate::stdio::printf::{fprintf, vfprintf};
use crate::stdio::{FILE, fputc, fputs, stderr, stdout};
use crate::stdlib::exit;
use crate::string::strchr;
use crate::unistd::{
    getopt_long, getopt_long_only, no_argument, optarg, optind, option, optional_argument,
    required_argument,
};

#[allow(non_camel_case_types)]
type error_t = c_int;

const EX_USAGE: error_t = 64;

const OPTION_ARG_OPTIONAL: c_int = 0x1;
const OPTION_HIDDEN: c_int = 0x2;
const OPTION_ALIAS: c_int = 0x4;
const OPTION_DOC: c_int = 0x8;

const ARGP_ERR_UNKNOWN: error_t = E2BIG;

const ARGP_KEY_ARG: c_int = 0;
const ARGP_KEY_END: c_int = 0x0100_0001;
const ARGP_KEY_NO_ARGS: c_int = 0x0100_0002;
const ARGP_KEY_INIT: c_int = 0x0100_0003;
const ARGP_KEY_SUCCESS: c_int = 0x0100_0004;
const ARGP_KEY_ERROR: c_int = 0x0100_0005;
const ARGP_KEY_ARGS: c_int = 0x0100_0006;
const ARGP_KEY_FINI: c_int = 0x0100_0007;

const ARGP_PARSE_ARGV0: c_uint = 0x01;
const ARGP_NO_ERRS: c_uint = 0x02;
const ARGP_NO_ARGS: c_uint = 0x04;
const ARGP_IN_ORDER: c_uint = 0x08;
const ARGP_NO_HELP: c_uint = 0x10;
const ARGP_NO_EXIT: c_uint = 0x20;
const ARGP_LONG_ONLY: c_uint = 0x40;

const ARGP_HELP_USAGE: c_uint = 0x01;
const ARGP_HELP_SHORT_USAGE: c_uint = 0x02;
const ARGP_HELP_SEE: c_uint = 0x04;
const ARGP_HELP_LONG: c_uint = 0x08;
const ARGP_HELP_PRE_DOC: c_uint = 0x10;
const ARGP_HELP_POST_DOC: c_uint = 0x20;
const ARGP_HELP_BUG_ADDR: c_uint = 0x40;
const ARGP_HELP_EXIT_ERR: c_uint = 0x100;
const ARGP_HELP_EXIT_OK: c_uint = 0x200;

const ARGP_HELP_STD_ERR: c_uint = ARGP_HELP_SEE | ARGP_HELP_EXIT_ERR;
const ARGP_HELP_STD_USAGE: c_uint = ARGP_HELP_SHORT_USAGE | ARGP_HELP_SEE | ARGP_HELP_EXIT_ERR;
const ARGP_HELP_STD_HELP: c_uint = ARGP_HELP_SHORT_USAGE
    | ARGP_HELP_LONG
    | ARGP_HELP_EXIT_OK
    | ARGP_HELP_PRE_DOC
    | ARGP_HELP_POST_DOC
    | ARGP_HELP_BUG_ADDR;

const MAX_LONGOPTS: usize = 256;
const MAX_SHORT: usize = 512;

/// One option declaration (`struct argp_option`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct argp_option {
    /// Long option name, or null.
    pub name: *const c_char,
    /// Option key / short option character.
    pub key: c_int,
    /// Argument name when the option takes a value.
    pub arg: *const c_char,
    /// `OPTION_*` flags.
    pub flags: c_int,
    /// Help text for this option.
    pub doc: *const c_char,
    /// Help grouping ordinal.
    pub group: c_int,
}

/// Parser callback (`argp_parser_t`).
#[allow(non_camel_case_types)]
pub type argp_parser_t =
    Option<unsafe extern "C" fn(key: c_int, arg: *mut c_char, state: *mut argp_state) -> error_t>;

/// Help filter callback.
#[allow(non_camel_case_types)]
pub type argp_help_filter_t = Option<
    unsafe extern "C" fn(key: c_int, text: *const c_char, input: *mut c_void) -> *mut c_char,
>;

/// Child parser descriptor (`struct argp_child`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct argp_child {
    /// Child argp, or null terminator.
    pub argp: *const argp,
    /// Child flags.
    pub flags: c_int,
    /// Optional help header before child options.
    pub header: *const c_char,
    /// Help grouping relative to the parent.
    pub group: c_int,
}

/// Argp definition (`struct argp`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct argp {
    /// Option table terminated by a zero name/key entry.
    pub options: *const argp_option,
    /// Option/argument parser callback.
    pub parser: argp_parser_t,
    /// Non-option argument usage fragment.
    pub args_doc: *const c_char,
    /// Extra help text (`\v` separates pre/post).
    pub doc: *const c_char,
    /// Child parsers, null-terminated.
    pub children: *const argp_child,
    /// Optional help-text filter.
    pub help_filter: argp_help_filter_t,
    /// gettext domain for library strings.
    pub argp_domain: *const c_char,
}

/// Parsing state (`struct argp_state`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct argp_state {
    /// Top-level argp being parsed.
    pub root_argp: *const argp,
    /// Argument count.
    pub argc: c_int,
    /// Argument vector.
    pub argv: *mut *mut c_char,
    /// Index of the next argument to parse.
    pub next: c_int,
    /// `ARGP_*` parse flags.
    pub flags: c_uint,
    /// Count of `ARGP_KEY_ARG` arguments seen.
    pub arg_num: c_uint,
    /// Index after a `--` separator, or 0.
    pub quoted: c_int,
    /// User input pointer from `argp_parse`.
    pub input: *mut c_void,
    /// Per-child input pointers.
    pub child_inputs: *mut *mut c_void,
    /// Parser-private hook storage.
    pub hook: *mut c_void,
    /// Program name used in messages.
    pub name: *mut c_char,
    /// Error output stream (usually stderr).
    pub err_stream: *mut FILE,
    /// Informational output stream (usually stdout).
    pub out_stream: *mut FILE,
    /// Argp-private state pointer.
    pub pstate: *mut c_void,
}

c_data_object! {
    /// Default `--version` text (`argp_program_version`).
    #[allow(non_upper_case_globals)]
    pub static mut argp_program_version: *const c_char = zeroed(null());
    strong = "argp_program_version";
    weak = [];
}

c_data_object! {
    /// Optional `--version` hook (`argp_program_version_hook`).
    #[allow(non_upper_case_globals)]
    pub static mut argp_program_version_hook: Option<
        unsafe extern "C" fn(stream: *mut FILE, state: *mut argp_state),
    > = zeroed(None);
    strong = "argp_program_version_hook";
    weak = [];
}

c_data_object! {
    /// Bug-report address (`argp_program_bug_address`).
    #[allow(non_upper_case_globals)]
    pub static mut argp_program_bug_address: *const c_char = zeroed(null());
    strong = "argp_program_bug_address";
    weak = [];
}

c_data_object! {
    /// Exit status for usage errors (`argp_err_exit_status`).
    #[allow(non_upper_case_globals)]
    pub static mut argp_err_exit_status: error_t = data(EX_USAGE) [".long 64"];
    strong = "argp_err_exit_status";
    weak = [];
}

/// Parses `argv` according to `argp` (`argp_parse(3)`).
///
/// # Safety
///
/// `argv` must be a valid argc-length vector; `argp` must describe valid option tables.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argp_parse(
    argp: *const argp,
    argc: c_int,
    argv: *mut *mut c_char,
    flags: c_uint,
    arg_index: *mut c_int,
    input: *mut c_void,
) -> error_t {
    if argp.is_null() || argv.is_null() || argc < 0 {
        return EINVAL;
    }
    let mut state = argp_state {
        root_argp: argp,
        argc,
        argv,
        next: 0,
        flags,
        arg_num: 0,
        quoted: 0,
        input,
        child_inputs: null_mut(),
        hook: null_mut(),
        name: null_mut(),
        // SAFETY: live standard streams.
        err_stream: unsafe { stderr },
        // SAFETY: C ABI pointer or call.
        out_stream: unsafe { stdout },
        pstate: null_mut(),
    };
    // SAFETY: program name from argv[0] or invocation globals.
    state.name = if argc > 0 {
        // SAFETY: C ABI pointer or call.
        unsafe { *argv }
    } else {
        // SAFETY: startup globals.
        unsafe { program_invocation_short_name }
    };
    if state.name.is_null() {
        // SAFETY: full invocation name fallback.
        state.name = unsafe { program_invocation_name };
    }

    // SAFETY: notify parsers of INIT.
    let _ = unsafe { call_parsers(argp, ARGP_KEY_INIT, null_mut(), &raw mut state) };

    let mut longopts = [option {
        name: null(),
        has_arg: 0,
        flag: null_mut(),
        val: 0,
    }; MAX_LONGOPTS];
    let mut shortbuf = [0 as c_char; MAX_SHORT];
    let mut nlong = 0usize;
    let mut nshort = 0usize;
    // SAFETY: collect options from the argp tree.
    unsafe {
        collect_options(
            argp,
            &mut longopts,
            &mut nlong,
            &mut shortbuf,
            &mut nshort,
            flags,
        );
    }
    if nlong + 1 >= MAX_LONGOPTS {
        return ENOMEM_LOCAL;
    }
    longopts[nlong] = option {
        name: null(),
        has_arg: 0,
        flag: null_mut(),
        val: 0,
    };

    // getopt starts at 1 unless ARGV0 is requested.
    // SAFETY: reset getopt cursor.
    unsafe {
        optind = if (flags & ARGP_PARSE_ARGV0) != 0 || (flags & ARGP_NO_ERRS) != 0 {
            0
        } else {
            1
        };
    }

    let long_only = (flags & ARGP_LONG_ONLY) != 0;
    let mut saw_arg = false;
    let mut err = 0;

    loop {
        // SAFETY: ask getopt for the next option.
        let c = if long_only {
            // SAFETY: C ABI pointer or call.
            unsafe {
                getopt_long_only(
                    argc,
                    argv.cast(),
                    shortbuf.as_ptr().cast(),
                    longopts.as_ptr(),
                    null_mut(),
                )
            }
        } else {
            // SAFETY: C ABI pointer or call.
            unsafe {
                getopt_long(
                    argc,
                    argv.cast(),
                    shortbuf.as_ptr().cast(),
                    longopts.as_ptr(),
                    null_mut(),
                )
            }
        };
        // SAFETY: sync state.next with getopt.
        unsafe {
            state.next = optind;
        }
        if c == -1 {
            break;
        }
        if c == b'?' as c_int {
            if (flags & ARGP_NO_ERRS) == 0 {
                // SAFETY: standard usage on unknown option.
                unsafe { argp_state_help(&raw const state, state.err_stream, ARGP_HELP_STD_USAGE) };
            }
            err = ARGP_ERR_UNKNOWN;
            break;
        }
        if c == b'h' as c_int && (flags & ARGP_NO_HELP) == 0 && is_builtin_help(argp) {
            // SAFETY: --help / -h.
            unsafe { argp_state_help(&raw const state, state.out_stream, ARGP_HELP_STD_HELP) };
            continue;
        }
        if c == b'V' as c_int && (flags & ARGP_NO_HELP) == 0 {
            // SAFETY: --version.
            unsafe { print_version(&raw mut state) };
            if (flags & ARGP_NO_EXIT) == 0 {
                // SAFETY: glibc exits after --version.
                unsafe { exit(0) };
            }
            continue;
        }
        // SAFETY: dispatch the option key.
        let arg = unsafe { optarg };
        // SAFETY: C ABI pointer or call.
        let rc = unsafe { call_parsers(argp, c, arg, &raw mut state) };
        if rc == ARGP_ERR_UNKNOWN {
            if (flags & ARGP_NO_ERRS) == 0 {
                // SAFETY: C ABI pointer or call.
                unsafe { argp_state_help(&raw const state, state.err_stream, ARGP_HELP_STD_ERR) };
            }
            err = ARGP_ERR_UNKNOWN;
            break;
        } else if rc != 0 {
            err = rc;
            break;
        }
    }

    if err == 0 && (flags & ARGP_NO_ARGS) == 0 {
        // SAFETY: current getopt index.
        let mut idx = unsafe { optind };
        while idx < argc {
            // SAFETY: next non-option argument.
            let a = unsafe { *argv.add(idx as usize) };
            state.next = idx;
            let before = state.next;
            // SAFETY: C ABI pointer or call.
            let rc = unsafe { call_parsers(argp, ARGP_KEY_ARG, a, &raw mut state) };
            if rc == ARGP_ERR_UNKNOWN {
                break;
            } else if rc != 0 {
                err = rc;
                break;
            }
            saw_arg = true;
            state.arg_num = state.arg_num.wrapping_add(1);
            if state.next == before {
                idx += 1;
            } else {
                idx = state.next;
            }
            // SAFETY: keep getopt index aligned.
            unsafe {
                optind = idx;
            }
        }
        state.next = idx;
        if err == 0 {
            if !saw_arg {
                // SAFETY: C ABI pointer or call.
                let _ = unsafe { call_parsers(argp, ARGP_KEY_NO_ARGS, null_mut(), &raw mut state) };
            }
            // SAFETY: C ABI pointer or call.
            let _ = unsafe { call_parsers(argp, ARGP_KEY_END, null_mut(), &raw mut state) };
            // SAFETY: C ABI pointer or call.
            let _ = unsafe { call_parsers(argp, ARGP_KEY_ARGS, null_mut(), &raw mut state) };
        }
    }

    if err != 0 {
        // SAFETY: C ABI pointer or call.
        let _ = unsafe { call_parsers(argp, ARGP_KEY_ERROR, null_mut(), &raw mut state) };
    } else {
        // SAFETY: C ABI pointer or call.
        let _ = unsafe { call_parsers(argp, ARGP_KEY_SUCCESS, null_mut(), &raw mut state) };
    }
    // SAFETY: C ABI pointer or call.
    let _ = unsafe { call_parsers(argp, ARGP_KEY_FINI, null_mut(), &raw mut state) };

    if !arg_index.is_null() {
        // SAFETY: publish first unparsed index.
        unsafe {
            *arg_index = state.next;
        }
    }
    err
}

const ENOMEM_LOCAL: error_t = 12;

fn is_builtin_help(_argp: *const argp) -> bool {
    true
}

/// # Safety
///
/// `argp`/`state` must be valid for the duration of parser callbacks.
unsafe fn call_parsers(
    argp: *const argp,
    key: c_int,
    arg: *mut c_char,
    state: *mut argp_state,
) -> error_t {
    if argp.is_null() {
        return ARGP_ERR_UNKNOWN;
    }
    // SAFETY: read the parser node.
    let node = unsafe { &*argp };
    if let Some(parser) = node.parser {
        // SAFETY: user parser with the documented contract.
        let rc = unsafe { parser(key, arg, state) };
        if rc != ARGP_ERR_UNKNOWN {
            return rc;
        }
    }
    if !node.children.is_null() {
        let mut i = 0usize;
        loop {
            // SAFETY: children are null-terminated by a zero `argp` field.
            let child = unsafe { *node.children.add(i) };
            if child.argp.is_null() {
                break;
            }
            // SAFETY: C ABI pointer or call.
            let rc = unsafe { call_parsers(child.argp, key, arg, state) };
            if rc != ARGP_ERR_UNKNOWN {
                return rc;
            }
            i += 1;
        }
    }
    ARGP_ERR_UNKNOWN
}

/// # Safety
///
/// `argp` option tables must be readable.
unsafe fn collect_options(
    argp: *const argp,
    longopts: &mut [option; MAX_LONGOPTS],
    nlong: &mut usize,
    shortbuf: &mut [c_char; MAX_SHORT],
    nshort: &mut usize,
    flags: c_uint,
) {
    if argp.is_null() {
        return;
    }
    // SAFETY: read node.
    let node = unsafe { &*argp };
    if !node.options.is_null() {
        let mut i = 0usize;
        loop {
            // SAFETY: options end at name==null && key==0.
            let opt = unsafe { *node.options.add(i) };
            if opt.name.is_null() && opt.key == 0 {
                break;
            }
            if (opt.flags & OPTION_DOC) != 0 || (opt.flags & OPTION_ALIAS) != 0 {
                i += 1;
                continue;
            }
            if (opt.flags & OPTION_HIDDEN) == 0 && !opt.name.is_null() && *nlong + 1 < MAX_LONGOPTS
            {
                let has_arg = if opt.arg.is_null() {
                    no_argument
                } else if (opt.flags & OPTION_ARG_OPTIONAL) != 0 {
                    optional_argument
                } else {
                    required_argument
                };
                longopts[*nlong] = option {
                    name: opt.name,
                    has_arg,
                    flag: null_mut(),
                    val: opt.key,
                };
                *nlong += 1;
            }
            if opt.key > 0
                && opt.key < 128
                && (opt.flags & OPTION_DOC) == 0
                && *nshort + 3 < MAX_SHORT
            {
                shortbuf[*nshort] = opt.key as c_char;
                *nshort += 1;
                if !opt.arg.is_null() {
                    shortbuf[*nshort] = b':' as c_char;
                    *nshort += 1;
                    if (opt.flags & OPTION_ARG_OPTIONAL) != 0 {
                        shortbuf[*nshort] = b':' as c_char;
                        *nshort += 1;
                    }
                }
            }
            i += 1;
        }
    }
    if (flags & ARGP_NO_HELP) == 0 {
        if *nlong + 2 < MAX_LONGOPTS {
            longopts[*nlong] = option {
                name: c"help".as_ptr(),
                has_arg: no_argument,
                flag: null_mut(),
                val: b'h' as c_int,
            };
            *nlong += 1;
            longopts[*nlong] = option {
                name: c"version".as_ptr(),
                has_arg: no_argument,
                flag: null_mut(),
                val: b'V' as c_int,
            };
            *nlong += 1;
        }
        if *nshort + 2 < MAX_SHORT {
            shortbuf[*nshort] = b'h' as c_char;
            *nshort += 1;
            shortbuf[*nshort] = b'V' as c_char;
            *nshort += 1;
        }
    }
    if (flags & ARGP_IN_ORDER) != 0 && *nshort + 1 < MAX_SHORT {
        // getopt `+` / `-` prefix: put `-` for in-order.
        // Shift existing short string right and insert `-`.
        let len = *nshort;
        if len + 1 < MAX_SHORT {
            for j in (0..len).rev() {
                shortbuf[j + 1] = shortbuf[j];
            }
            shortbuf[0] = b'-' as c_char;
            *nshort = len + 1;
        }
    }
    let term = (*nshort).min(MAX_SHORT - 1);
    shortbuf[term] = 0;

    if !node.children.is_null() {
        let mut i = 0usize;
        loop {
            // SAFETY: child list terminator.
            let child = unsafe { *node.children.add(i) };
            if child.argp.is_null() {
                break;
            }
            // SAFETY: C ABI pointer or call.
            unsafe {
                collect_options(child.argp, longopts, nlong, shortbuf, nshort, flags);
            }
            i += 1;
        }
    }
}

/// # Safety
///
/// `state` must be a live parse state.
unsafe fn print_version(state: *mut argp_state) {
    // SAFETY: read globals and streams.
    let hook = unsafe { argp_program_version_hook };
    let stream = if state.is_null() {
        // SAFETY: C ABI pointer or call.
        unsafe { stdout }
    } else {
        // SAFETY: C ABI pointer or call.
        unsafe { (*state).out_stream }
    };
    if let Some(hook) = hook {
        // SAFETY: user version hook.
        unsafe { hook(stream, state) };
        return;
    }
    // SAFETY: C ABI pointer or call.
    let ver = unsafe { argp_program_version };
    if !ver.is_null() {
        // SAFETY: print version string.
        unsafe {
            fputs(ver, stream);
            fputc(b'\n' as c_int, stream);
        }
    }
}

/// Writes help for `argp` (`argp_help(3)`).
///
/// # Safety
///
/// `stream` must be a valid FILE; `argp`/`name` contracts as in glibc.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argp_help(
    argp: *const argp,
    stream: *mut FILE,
    flags: c_uint,
    name: *mut c_char,
) {
    if stream.is_null() {
        return;
    }
    let state = argp_state {
        root_argp: argp,
        argc: 0,
        argv: null_mut(),
        next: 0,
        flags: 0,
        arg_num: 0,
        quoted: 0,
        input: null_mut(),
        child_inputs: null_mut(),
        hook: null_mut(),
        name,
        err_stream: stream,
        out_stream: stream,
        pstate: null_mut(),
    };
    // SAFETY: reuse state help printer.
    unsafe { argp_state_help(&raw const state, stream, flags) };
}

/// Writes help using parse `state` (`argp_state_help(3)`).
///
/// # Safety
///
/// `state`/`stream` must be valid for the duration of the call.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argp_state_help(
    state: *const argp_state,
    stream: *mut FILE,
    flags: c_uint,
) {
    if state.is_null() || stream.is_null() {
        return;
    }
    // SAFETY: read state fields.
    let st = unsafe { &*state };
    let name = if st.name.is_null() {
        c"program".as_ptr()
    } else {
        st.name.cast_const()
    };
    let argp = st.root_argp;

    if (flags & (ARGP_HELP_USAGE | ARGP_HELP_SHORT_USAGE)) != 0 {
        // SAFETY: Usage header.
        unsafe {
            fprintf(stream, c"Usage: %s".as_ptr(), name);
        }
        if !argp.is_null() {
            // SAFETY: optional args_doc.
            let args_doc = unsafe { (*argp).args_doc };
            if !args_doc.is_null() {
                // SAFETY: C ABI pointer or call.
                unsafe {
                    fprintf(stream, c" %s".as_ptr(), args_doc);
                }
            }
        }
        // SAFETY: C ABI pointer or call.
        unsafe {
            fputc(b'\n' as c_int, stream);
        }
    }

    if (flags & ARGP_HELP_SEE) != 0 {
        // SAFETY: C ABI pointer or call.
        unsafe {
            fprintf(
                stream,
                c"Try `%s --help' or `%s --usage' for more information.\n".as_ptr(),
                name,
                name,
            );
        }
    }

    if (flags & ARGP_HELP_LONG) != 0 && !argp.is_null() {
        if (flags & ARGP_HELP_PRE_DOC) != 0 {
            // SAFETY: print pre-doc portion of `doc` (before `\v`).
            unsafe { print_doc(argp, stream, true) };
        }
        // SAFETY: list options.
        unsafe { print_options(argp, stream) };
        if (flags & ARGP_HELP_POST_DOC) != 0 {
            // SAFETY: C ABI pointer or call.
            unsafe { print_doc(argp, stream, false) };
        }
    }

    if (flags & ARGP_HELP_BUG_ADDR) != 0 {
        // SAFETY: optional bug address.
        let addr = unsafe { argp_program_bug_address };
        if !addr.is_null() {
            // SAFETY: C ABI pointer or call.
            unsafe {
                fprintf(stream, c"\nReport bugs to %s.\n".as_ptr(), addr);
            }
        }
    }

    if (flags & ARGP_HELP_EXIT_ERR) != 0 && (st.flags & ARGP_NO_EXIT) == 0 {
        // SAFETY: usage-error exit.
        let status = unsafe { argp_err_exit_status };
        // SAFETY: C ABI pointer or call.
        unsafe { exit(if status != 0 { status } else { EX_USAGE }) };
    }
    if (flags & ARGP_HELP_EXIT_OK) != 0 && (st.flags & ARGP_NO_EXIT) == 0 {
        // SAFETY: C ABI pointer or call.
        unsafe { exit(0) };
    }
}

/// Standard usage to stderr (`argp_usage(3)`).
///
/// # Safety
///
/// `state` must be a valid parse state.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argp_usage(state: *const argp_state) {
    if state.is_null() {
        return;
    }
    // SAFETY: print standard usage to err_stream.
    let stream = unsafe { (*state).err_stream };
    // SAFETY: C ABI pointer or call.
    unsafe { argp_state_help(state, stream, ARGP_HELP_STD_USAGE) };
}

/// Prints a parse error (`argp_error(3)`).
///
/// # Safety
///
/// `state`/`fmt` form a valid printf call.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argp_error(state: *const argp_state, fmt: *const c_char, args: ...) {
    if state.is_null() || fmt.is_null() {
        return;
    }
    // SAFETY: read state.
    let st = unsafe { &*state };
    if (st.flags & ARGP_NO_ERRS) != 0 {
        return;
    }
    let stream = st.err_stream;
    let name = if st.name.is_null() {
        c"program".as_ptr()
    } else {
        st.name.cast_const()
    };
    // SAFETY: program name prefix + forwarded format.
    unsafe {
        fprintf(stream, c"%s: ".as_ptr(), name);
        vfprintf(stream, fmt, args);
        fputc(b'\n' as c_int, stream);
    }
    // SAFETY: C ABI pointer or call.
    unsafe { argp_state_help(state, stream, ARGP_HELP_STD_ERR) };
}

/// Prints a failure message (`argp_failure(3)`).
///
/// # Safety
///
/// `state`/`fmt` form a valid printf call when `fmt` is non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argp_failure(
    state: *const argp_state,
    status: c_int,
    errnum: c_int,
    fmt: *const c_char,
    args: ...
) {
    if state.is_null() {
        return;
    }
    // SAFETY: read state.
    let st = unsafe { &*state };
    if (st.flags & ARGP_NO_ERRS) == 0 {
        let stream = st.err_stream;
        let name = if st.name.is_null() {
            c"program".as_ptr()
        } else {
            st.name.cast_const()
        };
        // SAFETY: program name prefix.
        unsafe {
            fprintf(stream, c"%s: ".as_ptr(), name);
        }
        if !fmt.is_null() {
            // SAFETY: forwarded format.
            unsafe {
                vfprintf(stream, fmt, args);
            }
        }
        if errnum != 0 {
            // SAFETY: append strerror text.
            unsafe {
                fprintf(stream, c": %s".as_ptr(), crate::string::strerror(errnum));
            }
        }
        // SAFETY: terminate the line.
        unsafe {
            fputc(b'\n' as c_int, stream);
        }
    }
    if status != 0 && (st.flags & ARGP_NO_EXIT) == 0 {
        // SAFETY: exit with the requested status.
        unsafe { exit(status) };
    }
}

/// # Safety
///
/// `argp` must be readable; `stream` a valid FILE.
unsafe fn print_doc(argp: *const argp, stream: *mut FILE, pre: bool) {
    // SAFETY: optional doc string.
    let doc = unsafe { (*argp).doc };
    if doc.is_null() {
        return;
    }
    // SAFETY: find vertical-tab separator.
    let v = unsafe { strchr(doc, b'\x0b' as c_int) };
    if pre {
        if v.is_null() {
            // SAFETY: C ABI pointer or call.
            unsafe {
                fputs(doc, stream);
                fputc(b'\n' as c_int, stream);
            }
        } else {
            // SAFETY: print bytes before `\v`.
            let n = unsafe { v.offset_from(doc) as usize };
            for i in 0..n {
                // SAFETY: C ABI pointer or call.
                unsafe {
                    fputc(*doc.add(i) as c_int, stream);
                }
            }
            // SAFETY: C ABI pointer or call.
            unsafe {
                fputc(b'\n' as c_int, stream);
            }
        }
    } else if !v.is_null() {
        // SAFETY: print post-doc after `\v`.
        unsafe {
            fputs(v.add(1), stream);
            fputc(b'\n' as c_int, stream);
        }
    }
}

/// # Safety
///
/// `argp` option tables readable; `stream` valid.
unsafe fn print_options(argp: *const argp, stream: *mut FILE) {
    if argp.is_null() {
        return;
    }
    // SAFETY: walk this node's options.
    let node = unsafe { &*argp };
    if !node.options.is_null() {
        let mut i = 0usize;
        loop {
            // SAFETY: C ABI pointer or call.
            let opt = unsafe { *node.options.add(i) };
            if opt.name.is_null() && opt.key == 0 {
                break;
            }
            if (opt.flags & OPTION_HIDDEN) != 0 || (opt.flags & OPTION_ALIAS) != 0 {
                i += 1;
                continue;
            }
            if (opt.flags & OPTION_DOC) != 0 {
                if !opt.doc.is_null() {
                    // SAFETY: C ABI pointer or call.
                    unsafe {
                        fprintf(stream, c"\n%s\n".as_ptr(), opt.doc);
                    }
                }
                i += 1;
                continue;
            }
            // SAFETY: C ABI pointer or call.
            unsafe {
                fputs(c"  ".as_ptr(), stream);
            }
            if opt.key > 0 && opt.key < 128 {
                // SAFETY: C ABI pointer or call.
                unsafe {
                    fprintf(stream, c"-%c".as_ptr(), opt.key);
                }
                if !opt.name.is_null() {
                    // SAFETY: C ABI pointer or call.
                    unsafe {
                        fputs(c", ".as_ptr(), stream);
                    }
                }
            }
            if !opt.name.is_null() {
                // SAFETY: C ABI pointer or call.
                unsafe {
                    fprintf(stream, c"--%s".as_ptr(), opt.name);
                }
                if !opt.arg.is_null() {
                    if (opt.flags & OPTION_ARG_OPTIONAL) != 0 {
                        // SAFETY: C ABI pointer or call.
                        unsafe {
                            fprintf(stream, c"[=%s]".as_ptr(), opt.arg);
                        }
                    } else {
                        // SAFETY: C ABI pointer or call.
                        unsafe {
                            fprintf(stream, c"=%s".as_ptr(), opt.arg);
                        }
                    }
                }
            }
            if !opt.doc.is_null() {
                // SAFETY: C ABI pointer or call.
                unsafe {
                    fprintf(stream, c"\t%s".as_ptr(), opt.doc);
                }
            }
            // SAFETY: C ABI pointer or call.
            unsafe {
                fputc(b'\n' as c_int, stream);
            }
            i += 1;
        }
    }
    if !node.children.is_null() {
        let mut i = 0usize;
        loop {
            // SAFETY: C ABI pointer or call.
            let child = unsafe { *node.children.add(i) };
            if child.argp.is_null() {
                break;
            }
            if !child.header.is_null() {
                // SAFETY: C ABI pointer or call.
                unsafe {
                    fprintf(stream, c"\n%s\n".as_ptr(), child.header);
                }
            }
            // SAFETY: C ABI pointer or call.
            unsafe {
                print_options(child.argp, stream);
            }
            i += 1;
        }
    }
}

c_function_alias! {
    "__argp_parse" => argp_parse,
    "__argp_help" => argp_help,
    "__argp_state_help" => argp_state_help,
    "__argp_usage" => argp_usage,
    "__argp_error" => argp_error,
    "__argp_failure" => argp_failure,
}
