// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Host `libibverbs.so.1` loaded at run time (adr 0809).
//!
//! No artifact links rdma-core. The shim (`csrc/shim.c`) compiles against the rdma-core headers and keeps one table of
//! the exported entry points it references (name, version node, pointer slot); this module resolves every row from the
//! host package's library once per process, at the first RDMA use, and publishes the pointers together. The library is
//! never `dlclose`d: provider objects and the shim's slots stay valid for the process lifetime.
//!
//! A host without the library, or one whose library lacks a row at its version node, gets [`failure`]'s reason. That is
//! the same outcome as "no RoCE port": the caller keeps every connection on TCP and logs [`off_line`] once. Nothing here
//! runs on a data path: the load happens on the control path (device open, start-up check).

use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::OnceLock;

/// The library every artifact loads at run time: Debian `libibverbs1`, rpm `libibverbs`.
pub const SONAME: &str = "libibverbs.so.1";

/// Install fix of a host without a usable library, identical in every artifact and in `hwcheck`.
pub const INSTALL_HINT: &str = "install libibverbs1 ibverbs-providers (deb) / libibverbs (rpm)";

unsafe extern "C" {
    fn rv_sym_count() -> usize;
    fn rv_sym_name(i: usize) -> *const c_char;
    fn rv_sym_node(i: usize) -> *const c_char;
    fn rv_sym_set(i: usize, f: *mut c_void);
}

/// Load state of the process: `None` once [`SONAME`] serves every entry point, else the reason.
static STATE: OnceLock<Option<String>> = OnceLock::new();

/// Resolve every row of the shim's table from `soname` and publish the pointers. `None` when every entry point is there,
/// else `missing` (the library cannot be loaded) or `lacks SYMBOL@NODE` (below the floor of adr 0809). A failed resolve
/// publishes nothing, so the shim stays on its no-device path.
fn probe(soname: &str) -> Option<String> {
    let name = CString::new(soname).expect("library name without NUL");
    // SAFETY: `name` is NUL-terminated; the handle stays open for the process lifetime (no dlclose, the shim's slots and
    // the provider objects of this process remain walkable).
    let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return Some("missing".to_owned());
    }
    let mut fns: Vec<*mut c_void> = Vec::new();
    // SAFETY: the table is static and its entries below rv_sym_count() are valid; the names and nodes are NUL-terminated
    // string literals with the process lifetime.
    unsafe {
        for i in 0..rv_sym_count() {
            let (sym, node) = (
                CStr::from_ptr(rv_sym_name(i)),
                CStr::from_ptr(rv_sym_node(i)),
            );
            let f = libc::dlvsym(handle, sym.as_ptr(), node.as_ptr());
            if f.is_null() {
                return Some(format!(
                    "lacks {}@{}",
                    sym.to_string_lossy(),
                    node.to_string_lossy()
                ));
            }
            fns.push(f);
        }
        for (i, f) in fns.into_iter().enumerate() {
            rv_sym_set(i, f);
        }
    }
    None
}

/// Why RDMA is off on this host, if it is: `None` when [`SONAME`] provides every entry point the shim needs, else the
/// reason (`missing`, or `lacks SYMBOL@NODE`). The first call loads the library and publishes the shim's entry points.
pub fn failure() -> Option<String> {
    STATE.get_or_init(|| probe(SONAME)).clone()
}

/// The one start-up line of a process that has RDMA configured but no usable [`SONAME`] (adr 0809).
pub fn off_line(reason: &str) -> String {
    format!("RDMA off: {SONAME} {reason}; {INSTALL_HINT}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A library that does not exist takes the no-device path with the "missing" reason, never a start failure, and the
    /// line names the install fix of the host package.
    #[test]
    fn an_absent_library_is_missing_and_the_line_names_the_install_fix() {
        assert_eq!(
            probe("libibverbs-absent-for-test.so.1").as_deref(),
            Some("missing")
        );
        assert_eq!(
            off_line("missing"),
            "RDMA off: libibverbs.so.1 missing; install libibverbs1 ibverbs-providers (deb) / libibverbs (rpm)"
        );
    }

    /// A library below the floor names the symbol and its version node.
    #[test]
    fn a_symbol_below_the_floor_is_named_with_its_version_node() {
        assert_eq!(
            off_line("lacks ibv_query_gid_ex@IBVERBS_1.11"),
            "RDMA off: libibverbs.so.1 lacks ibv_query_gid_ex@IBVERBS_1.11; install libibverbs1 ibverbs-providers (deb) / libibverbs (rpm)"
        );
    }

    /// The production name resolves every entry point of the shim's table on the host this test runs on (the build
    /// environment's rdma-core, like every artifact's host). A host without it takes the no-device path instead.
    #[test]
    fn the_host_library_serves_every_entry_point() {
        assert_eq!(failure(), None, "host libibverbs: {:?}", failure());
    }
}
