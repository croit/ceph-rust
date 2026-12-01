// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! GNU libstdc++ (`_GLIBCXX_USE_CXX11_ABI=1`, Linux LP64) containers and ABI
//! helpers for the C++ FFI profiles (doc/spec/rustyrbd/cxx-abi.md section 3).
//!
//! Every container is bit-compatible with its libstdc++ counterpart: C++ code
//! can read, iterate, modify and destroy what Rust builds, and the reverse.
//! - Objects live in caller-provided storage (often a C++ object) and are
//!   handled through raw pointers; list, set and map point into themselves and
//!   never move except through [GnuElement::relocate].
//! - Node algorithms are libstdc++'s own exported functions (`_M_hook`,
//!   `_M_unhook`, `_Rb_tree_insert_and_rebalance`,
//!   `_Rb_tree_rebalance_for_erase`, `_Rb_tree_increment`/`_decrement`);
//!   strings use the `basic_string` out-of-line members (ADR 0309).
//! - Memory comes from the global `operator new` and returns through the sized
//!   `operator delete` ([gnu_new], [gnu_delete]), as `std::allocator` does.
//!
//! Also: [sret!] (by-value class returns), [data_symbols!] (Itanium RTTI data
//! symbols), [export_pair!] (C1/C2 and D1/D2 pairs) and
//! [cxx_unwind_profile_guard!].
//!
//! Round-trip test against libstdc++: `tests/containers.rs` (compiles
//! `tests/gnucxx-containers.cc` into a shared object and calls it in-process).
#![no_std]
#[cfg(test)]
extern crate std;

mod guard;
mod pair;
mod sret;
mod symbols;

#[cfg(target_os = "linux")]
mod element;
#[cfg(target_os = "linux")]
mod heap;
#[cfg(target_os = "linux")]
mod list;
#[cfg(target_os = "linux")]
mod string;
#[cfg(target_os = "linux")]
mod tree;
#[cfg(target_os = "linux")]
mod vector;

#[cfg(target_os = "linux")]
pub use element::{GnuElement, GnuPair};
#[cfg(target_os = "linux")]
pub use heap::{gnu_delete, gnu_new};
#[cfg(target_os = "linux")]
pub use list::{GnuList, ListIter};
#[cfg(target_os = "linux")]
pub use string::GnuString;
#[cfg(target_os = "linux")]
pub use symbols::{__class_type_info_vptr, cxa_pure_virtual};
pub use symbols::{__symbol_bytes, Word};
#[cfg(target_os = "linux")]
pub use tree::{GnuKey, GnuMap, GnuSet, MapIter, SetIter, StringPairProbe};
#[cfg(target_os = "linux")]
pub use vector::GnuVector;

#[cfg(all(test, target_os = "linux"))]
mod tests;
