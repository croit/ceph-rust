// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! One implementation exported under two symbols: the Itanium C1/C2
//! constructor and D1/D2 destructor pairs (doc/spec/rustyrbd/cxx-abi.md
//! section 2).
//!
//! Both symbols are Rust functions with `export_name` (a `global_asm!` alias
//! would be localized by the cdylib version script, see [crate::data_symbols!]),
//! so they sit at different addresses; callers never compare them.

/// Export `implementation` as `$first` and `$second`.
///
/// ```ignore
/// export_pair! {
///     "_ZN6librbd3RBDC1Ev" => rbd_ctor_c1, "_ZN6librbd3RBDC2Ev" => rbd_ctor_c2;
///     unsafe extern "C-unwind" fn rbd_ctor(this: *mut Rbd) { /* ... */ }
/// }
/// ```
/// The implementation keeps its own (private) name; `rbd_ctor_c1` and
/// `rbd_ctor_c2` are the exported forwarding functions.
#[macro_export]
macro_rules! export_pair {
    (
        $s1:literal => $n1:ident, $s2:literal => $n2:ident;
        unsafe extern "C-unwind" fn $imp:ident($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)? $body:block
    ) => {
        unsafe extern "C-unwind" fn $imp($($arg: $ty),*) $(-> $ret)? $body

        #[unsafe(export_name = $s1)]
        pub unsafe extern "C-unwind" fn $n1($($arg: $ty),*) $(-> $ret)? {
            unsafe { $imp($($arg),*) }
        }

        #[unsafe(export_name = $s2)]
        pub unsafe extern "C-unwind" fn $n2($($arg: $ty),*) $(-> $ret)? {
            unsafe { $imp($($arg),*) }
        }
    };
}
