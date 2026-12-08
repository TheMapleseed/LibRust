//! Exported C symbols that carry several names.
//!
//! glibc publishes some process globals under more than one name, all naming
//! the same storage (`environ`, `_environ` and `__environ`; `__progname` and
//! `program_invocation_short_name`). A Rust `static` has exactly one symbol,
//! so with `export-symbols` the object and its aliases are emitted together in
//! one assembly block, where `.set` is guaranteed to resolve, and Rust refers
//! to the storage through its strong name. Without `export-symbols` (host
//! unit tests, where the system libc owns these names) it is a plain static.
//!
//! Function aliases (`__close` for `close`, ...) are entry points that jump
//! straight to the implementation, so they serve every signature, variadic
//! ones included, wherever the implementation lands in the link.

/// Publishes each `"alias" => function` as another C name of an exported
/// function, as glibc's `strong_alias` does.
///
/// The alias is a tail jump (with the CET / BTI landing pad that an indirect
/// call to it requires), so argument registers, the stack and the variadic
/// register count reach the implementation untouched.
macro_rules! c_function_alias {
    ($($alias:literal => $target:path),+ $(,)?) => {
        #[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
        core::arch::global_asm!(
            $(
                concat!(".pushsection .text.", $alias, ",\"ax\",@progbits"),
                concat!(".globl ", $alias),
                concat!(".type ", $alias, ",@function"),
                ".p2align 4",
                concat!($alias, ":"),
                "endbr64",
                "jmp {}",
                concat!(".size ", $alias, ",.-", $alias),
                ".popsection",
            )+
            $(sym $target,)+
        );

        #[cfg(all(feature = "export-symbols", target_arch = "aarch64"))]
        core::arch::global_asm!(
            $(
                concat!(".pushsection .text.", $alias, ",\"ax\",%progbits"),
                concat!(".globl ", $alias),
                concat!(".type ", $alias, ",%function"),
                ".p2align 2",
                concat!($alias, ":"),
                "hint #34",
                "b {}",
                concat!(".size ", $alias, ",.-", $alias),
                ".popsection",
            )+
            $(sym $target,)+
        );
    };
}

/// Defines a writable C object exported as `strong`, with each `weak` name a
/// weak alias of the same storage (glibc's `weak_alias`).
///
/// `= zeroed(rust)` places it in `.bss`; `= data(rust) [directives]` places
/// it in `.data`, initialised by assembler directives that may name `{op}`
/// operands given as `op = sym path`. `rust` is the value of the plain Rust
/// static built without `export-symbols`; both must describe the same value.
macro_rules! c_data_object {
    (
        $(#[$meta:meta])*
        $vis:vis static mut $name:ident: $ty:ty = zeroed($rust_init:expr);
        strong = $strong:literal;
        weak = [$($weak:literal),* $(,)?];
    ) => {
        #[cfg(feature = "export-symbols")]
        core::arch::global_asm!(
            concat!(".pushsection .bss.", $strong, ",\"aw\",@nobits"),
            ".balign {align}",
            concat!(".globl ", $strong),
            concat!(".type ", $strong, ",@object"),
            concat!(".size ", $strong, ",{size}"),
            concat!($strong, ":"),
            ".zero {size}",
            $(
                concat!(".weak ", $weak),
                concat!(".set ", $weak, ",", $strong),
            )*
            ".popsection",
            size = const core::mem::size_of::<$ty>(),
            align = const core::mem::align_of::<$ty>(),
        );

        c_data_object!(@extern $(#[$meta])* $vis static mut $name: $ty = $rust_init; $strong);
    };
    (
        $(#[$meta:meta])*
        $vis:vis static mut $name:ident: $ty:ty = data($rust_init:expr) [$($line:literal),+ $(,)?]
            $(, $op:ident = sym $op_path:path)*;
        strong = $strong:literal;
        weak = [$($weak:literal),* $(,)?];
    ) => {
        #[cfg(feature = "export-symbols")]
        core::arch::global_asm!(
            concat!(".pushsection .data.", $strong, ",\"aw\",@progbits"),
            ".balign {align}",
            concat!(".globl ", $strong),
            concat!(".type ", $strong, ",@object"),
            concat!(".size ", $strong, ",{size}"),
            concat!($strong, ":"),
            $($line,)+
            $(
                concat!(".weak ", $weak),
                concat!(".set ", $weak, ",", $strong),
            )*
            ".popsection",
            size = const core::mem::size_of::<$ty>(),
            align = const core::mem::align_of::<$ty>(),
            $($op = sym $op_path,)*
        );

        c_data_object!(@extern $(#[$meta])* $vis static mut $name: $ty = $rust_init; $strong);
    };
    (
        @extern $(#[$meta:meta])* $vis:vis static mut $name:ident: $ty:ty = $rust_init:expr;
        $strong:literal
    ) => {
        #[cfg(feature = "export-symbols")]
        unsafe extern "C" {
            $(#[$meta])*
            #[link_name = $strong]
            $vis static mut $name: $ty;
        }

        #[cfg(not(feature = "export-symbols"))]
        $(#[$meta])*
        $vis static mut $name: $ty = $rust_init;
    };
}

/// An empty C string, the initial value of glibc's `__progname` and
/// `__progname_full` before startup stores `argv[0]`.
pub(crate) static EMPTY_C_STRING: [u8; 1] = [0];
