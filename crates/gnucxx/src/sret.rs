// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Hidden-result-pointer (`sret`) export for non-trivial by-value returns
//! (doc/spec/rustyrbd/cxx-abi.md section 6).
//!
//! Itanium C++ ABI: a method returning a non-trivial class by value receives
//! a hidden result pointer.
//! - x86_64: the hidden pointer is the first integer register (`rdi`, before
//!   `this`) and is returned in `rax`; the Rust impl
//!   `extern "C-unwind" fn(out, this, ...) -> out` matches the ABI and is
//!   exported directly.
//! - aarch64: the hidden pointer is in `x8` and `this` stays in `x0`; a
//!   `global_asm!` shim under the mangled name shifts the integer argument
//!   registers up by one (`x(n)->x(n+1)`, highest first), moves `x8` to `x0`
//!   and branches to the impl. The impl's return value is ignored (AAPCS64
//!   does not require `x8` to be returned). The shim refuses an arity above
//!   7 (the 8th C++ argument would land in `x8`).
//!
//! Usage:
//!
//! ```ignore
//! sret! {
//!     symbol = "_ZNK6librbd5Image19get_block_name_prefixB5cxx11Ev";
//!     pub(crate) unsafe extern "C-unwind" fn get_block_name_prefix(
//!         out: *mut gnucxx::GnuString,
//!         this: *const Image,
//!     ) -> *mut gnucxx::GnuString {
//!         // construct `out` in place; return `out`
//!     }
//! }
//! ```
//!
//! The impl must construct the result in place at `out` (ADR 0309) and return
//! `out`; on error it constructs the empty value.

#[doc(hidden)]
#[macro_export]
macro_rules! __sret_movs {
    (0) => {
        ""
    };
    (1) => {
        "mov x1, x0\n"
    };
    (2) => {
        concat!("mov x2, x1\n", $crate::__sret_movs!(1))
    };
    (3) => {
        concat!("mov x3, x2\n", $crate::__sret_movs!(2))
    };
    (4) => {
        concat!("mov x4, x3\n", $crate::__sret_movs!(3))
    };
    (5) => {
        concat!("mov x5, x4\n", $crate::__sret_movs!(4))
    };
    (6) => {
        concat!("mov x6, x5\n", $crate::__sret_movs!(5))
    };
    (7) => {
        concat!("mov x7, x6\n", $crate::__sret_movs!(6))
    };
}

/// Export a method that returns a non-trivial class by value (hidden result
/// pointer). See the module docs for the per-arch behaviour and the arity
/// limit (7 arguments after the hidden result pointer).
#[macro_export]
macro_rules! sret {
    (
        symbol = $sym:literal;
        $vis:vis unsafe extern "C-unwind" fn $name:ident($out:ident: $out_ty:ty) -> $ret:ty $body:block
    ) => {
        $crate::__sret_arm!(
            0, $sym, $vis, $name,
            ($out: $out_ty),
            $ret, $body
        );
    };
    (
        symbol = $sym:literal;
        $vis:vis unsafe extern "C-unwind" fn $name:ident($out:ident: $out_ty:ty, $($arg:ident: $ty:ty),+) -> $ret:ty $body:block
    ) => {
        $crate::__sret_count!($sym, $vis, $name, ($out: $out_ty), $($arg: $ty),+; $ret, $body);
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __sret_count {
    ($sym:literal, $vis:vis, $name:ident, ($out:ident: $out_ty:ty), $a1:ident: $t1:ty; $ret:ty, $body:block) => {
        $crate::__sret_arm!(1, $sym, $vis, $name, ($out: $out_ty, $a1: $t1), $ret, $body);
    };
    ($sym:literal, $vis:vis, $name:ident, ($out:ident: $out_ty:ty), $a1:ident: $t1:ty, $a2:ident: $t2:ty; $ret:ty, $body:block) => {
        $crate::__sret_arm!(2, $sym, $vis, $name, ($out: $out_ty, $a1: $t1, $a2: $t2), $ret, $body);
    };
    ($sym:literal, $vis:vis, $name:ident, ($out:ident: $out_ty:ty), $a1:ident: $t1:ty, $a2:ident: $t2:ty, $a3:ident: $t3:ty; $ret:ty, $body:block) => {
        $crate::__sret_arm!(3, $sym, $vis, $name, ($out: $out_ty, $a1: $t1, $a2: $t2, $a3: $t3), $ret, $body);
    };
    ($sym:literal, $vis:vis, $name:ident, ($out:ident: $out_ty:ty), $a1:ident: $t1:ty, $a2:ident: $t2:ty, $a3:ident: $t3:ty, $a4:ident: $t4:ty; $ret:ty, $body:block) => {
        $crate::__sret_arm!(4, $sym, $vis, $name, ($out: $out_ty, $a1: $t1, $a2: $t2, $a3: $t3, $a4: $t4), $ret, $body);
    };
    ($sym:literal, $vis:vis, $name:ident, ($out:ident: $out_ty:ty), $a1:ident: $t1:ty, $a2:ident: $t2:ty, $a3:ident: $t3:ty, $a4:ident: $t4:ty, $a5:ident: $t5:ty; $ret:ty, $body:block) => {
        $crate::__sret_arm!(5, $sym, $vis, $name, ($out: $out_ty, $a1: $t1, $a2: $t2, $a3: $t3, $a4: $t4, $a5: $t5), $ret, $body);
    };
    ($sym:literal, $vis:vis, $name:ident, ($out:ident: $out_ty:ty), $a1:ident: $t1:ty, $a2:ident: $t2:ty, $a3:ident: $t3:ty, $a4:ident: $t4:ty, $a5:ident: $t5:ty, $a6:ident: $t6:ty; $ret:ty, $body:block) => {
        $crate::__sret_arm!(6, $sym, $vis, $name, ($out: $out_ty, $a1: $t1, $a2: $t2, $a3: $t3, $a4: $t4, $a5: $t5, $a6: $t6), $ret, $body);
    };
    ($sym:literal, $vis:vis, $name:ident, ($out:ident: $out_ty:ty), $a1:ident: $t1:ty, $a2:ident: $t2:ty, $a3:ident: $t3:ty, $a4:ident: $t4:ty, $a5:ident: $t5:ty, $a6:ident: $t6:ty, $a7:ident: $t7:ty; $ret:ty, $body:block) => {
        $crate::__sret_arm!(7, $sym, $vis, $name, ($out: $out_ty, $a1: $t1, $a2: $t2, $a3: $t3, $a4: $t4, $a5: $t5, $a6: $t6, $a7: $t7), $ret, $body);
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __sret_arm {
    (
        $n:tt, $sym:literal, $vis:vis, $name:ident,
        ($out:ident: $out_ty:ty $(, $arg:ident: $ty:ty)*),
        $ret:ty, $body:block
    ) => {
        #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
        #[unsafe(export_name = $sym)]
        $vis unsafe extern "C-unwind" fn $name($out: $out_ty $(, $arg: $ty)*) -> $ret $body

        #[cfg(all(target_arch = "aarch64", target_pointer_width = "64"))]
        $vis unsafe extern "C-unwind" fn $name($out: $out_ty $(, $arg: $ty)*) -> $ret $body

        #[cfg(all(target_arch = "aarch64", target_pointer_width = "64"))]
        ::core::arch::global_asm!(
            concat!(
                ".text\n",
                ".p2align 3\n",
                ".type ", $sym, ",%function\n",
                ".globl ", $sym, "\n",
                $sym, ":\n",
                $crate::__sret_movs!($n),
                "mov x0, x8\n",
                "b {target}\n",
                ".size ", $sym, ",.-", $sym, "\n"
            ),
            target = sym $name,
        );

        #[cfg(not(all(
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_pointer_width = "64"
        )))]
        compile_error!("sret! requires Linux x86_64 or aarch64 LP64");
    };
}
