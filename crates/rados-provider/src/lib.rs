// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Run-time provider helpers shared by the FFI adapters (adr 0526, adr 0709
//! OQ 180): the librados symbol resolver and the `ceph::bufferlist`
//! reader/builder over the librados instance the process already loaded.
//!
//! rbd-ffi (`librbd`) and striper-ffi (`libradosstriper`) both consume librados
//! only through the public entry points of the consumer's library instance,
//! never through a second copy (adr 0526). Each crate keeps its own symbol
//! table; this crate owns the mechanism.

#![deny(clippy::print_stderr, clippy::print_stdout)]
#![cfg_attr(test, allow(clippy::print_stderr, clippy::print_stdout))]

mod symbols;

pub use symbols::{MissingSymbol, Symbols};

#[cfg(feature = "cxx")]
pub mod bufferlist;
