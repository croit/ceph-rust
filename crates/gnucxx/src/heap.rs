// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Global `operator new` / `operator delete` of the loaded libstdc++.
//!
//! Resolved by the dynamic linker, so an application that interposes the
//! global operators keeps interposing them (spec section 3). Container storage
//! and nodes use these exactly like `std::allocator`, so C++ and Rust may free
//! what the other side allocated.
use core::ffi::c_void;
use core::mem::size_of;

#[link(name = "libstdc++.so.6", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C-unwind" {
    /// Global `operator new(std::size_t)`. Throws `std::bad_alloc` (a C++
    /// unwind) instead of returning null.
    #[link_name = "_Znwm"]
    pub fn gnu_new(bytes: usize) -> *mut c_void;
    /// Global sized `operator delete(void*, std::size_t)`, which
    /// `std::allocator<T>::deallocate` calls.
    #[link_name = "_ZdlPvm"]
    pub fn gnu_delete(ptr: *mut c_void, bytes: usize);
}

/// Owns a container node that is allocated but not linked yet: if the value
/// construction unwinds, [`Drop`] returns the node through the sized
/// `operator delete`, as libstdc++'s `_M_create_node` does in its `catch`.
pub(crate) struct NodeGuard<N> {
    node: *mut N,
}

impl<N> NodeGuard<N> {
    /// Take ownership of a node from [`gnu_new`].
    pub(crate) fn new(node: *mut N) -> Self {
        Self { node }
    }

    /// The node is constructed and linked; stop owning it.
    pub(crate) fn defuse(self) {
        core::mem::forget(self);
    }
}

impl<N> Drop for NodeGuard<N> {
    fn drop(&mut self) {
        #[cfg(test)]
        FREED_NODES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        // SAFETY: the node came from `gnu_new(size_of::<N>())` and was never linked.
        unsafe { gnu_delete(self.node.cast(), size_of::<N>()) }
    }
}

/// Node frees through [`NodeGuard`], so a unit test can observe that an
/// unwinding construction returns its node. Production builds have no counter.
#[cfg(test)]
pub(crate) static FREED_NODES: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
