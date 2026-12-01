// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Unwind-profile guard for the C++ ABI layers (spec section 11).
//!
//! C++ exceptions must unwind through the C++ entry points and the Rust
//! cleanup frames, so a C++ ABI profile only builds with `panic = "unwind"`
//! (the `rados` cargo profile).

/// `compile_error!` unless the crate is built with `panic = "unwind"`.
///
/// Invoke it once at the root of every C++ ABI profile module.
#[macro_export]
macro_rules! cxx_unwind_profile_guard {
    () => {
        #[cfg(not(panic = "unwind"))]
        compile_error!(
            "the C++ ABI profile requires panic = \"unwind\"; build with --profile rados"
        );
    };
}
