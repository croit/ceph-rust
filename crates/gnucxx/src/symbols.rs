// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Itanium RTTI data symbols: typeinfo names, `__class_type_info` typeinfos
//! and vtables (doc/spec/rustyrbd/cxx-abi.md sections 2 and 10).
//!
//! The symbols are ordinary Rust `static`s with `export_name`, not
//! `global_asm!` symbols: a cdylib's linker version script only lists the
//! symbols rustc knows, so asm-defined globals would be localized. Every
//! symbol is `STB_GLOBAL` and `%object` with its size set; the relocations
//! are plain pointer-valued initializers. `_ZTVN10__cxxabiv117__class_type_infoE`
//! and `__cxa_pure_virtual` come from libstdc++.so.6.
//!
//! Usage:
//!
//! ```ignore
//! data_symbols! {
//!     (name PROGRESS_NAME "_ZTSN6librbd15ProgressContextE" "N6librbd15ProgressContextE")
//!     (info PROGRESS_INFO "_ZTIN6librbd15ProgressContextE" PROGRESS_NAME)
//!     (table PROGRESS_VTABLE "_ZTVN6librbd15ProgressContextE" PROGRESS_INFO
//!         [dtor_d1, dtor_d0, gnucxx::cxa_pure_virtual])
//! }
//! ```
use core::ffi::c_void;

/// One pointer-sized word of a data symbol. `Sync`: the symbols are immutable.
#[repr(transparent)]
#[derive(Debug)]
pub struct Word(pub *const c_void);

// SAFETY: a data symbol is never written after link time.
unsafe impl Sync for Word {}

#[cfg(target_os = "linux")]
#[link(name = "libstdc++.so.6", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    /// `vtable for __cxxabiv1::__class_type_info`: {offset-to-top, typeinfo,
    /// first virtual slot}; a typeinfo's vptr is the third word.
    #[link_name = "_ZTVN10__cxxabiv117__class_type_infoE"]
    static CLASS_TYPE_INFO_VTABLE: [Word; 3];
    /// The slot of a pure virtual function.
    #[link_name = "__cxa_pure_virtual"]
    pub fn cxa_pure_virtual();
}

/// The vptr value of a `__class_type_info` object.
#[doc(hidden)]
#[cfg(target_os = "linux")]
pub const fn __class_type_info_vptr() -> Word {
    Word(
        (&raw const CLASS_TYPE_INFO_VTABLE)
            .cast::<Word>()
            .wrapping_add(2)
            .cast(),
    )
}

/// `bytes` of `text` as an array (typeinfo names are NUL-terminated by the caller).
#[doc(hidden)]
pub const fn __symbol_bytes<const N: usize>(text: &str) -> [u8; N] {
    let source = text.as_bytes();
    assert!(source.len() == N);
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = source[i];
        i += 1;
    }
    out
}

#[doc(hidden)]
#[macro_export]
macro_rules! __symbol_one {
    ($($x:tt)*) => {
        1usize
    };
}

/// Emit Itanium RTTI data symbols as exported statics.
///
/// `(name IDENT SYM VALUE)` is a NUL-terminated typeinfo name string (`[u8]`);
/// `(info IDENT SYM NAME_IDENT)` is a `__class_type_info` typeinfo
/// `{vptr, &name}`; `(table IDENT SYM INFO_IDENT [SLOT, ...])` is a vtable
/// `{0, &typeinfo, SLOT...}` whose first two words are the offset-to-top (0)
/// and the typeinfo, followed by the virtual slots (function items or paths
/// such as `gnucxx::cxa_pure_virtual` for a pure virtual).
#[macro_export]
macro_rules! data_symbols {
    (
        $( (name $nid:ident $nsym:literal $value:literal) )*
        $( (info $iid:ident $isym:literal $iname:ident) )*
        $( (table $vid:ident $vsym:literal $vinfo:ident [ $($slot:expr),* $(,)? ]) )*
    ) => {
        $(
            #[unsafe(export_name = $nsym)]
            pub static $nid: [u8; concat!($value, "\0").len()] =
                $crate::__symbol_bytes(concat!($value, "\0"));
        )*
        $(
            #[unsafe(export_name = $isym)]
            pub static $iid: [$crate::Word; 2] = [
                $crate::__class_type_info_vptr(),
                $crate::Word((&raw const $iname).cast()),
            ];
        )*
        $(
            #[unsafe(export_name = $vsym)]
            pub static $vid: [$crate::Word; 2 + [$($crate::__symbol_one!($slot)),*].len()] = [
                $crate::Word(::core::ptr::null()),
                $crate::Word((&raw const $vinfo).cast()),
                $( $crate::Word($slot as *const ::core::ffi::c_void) ),*
            ];
        )*
    };
}
