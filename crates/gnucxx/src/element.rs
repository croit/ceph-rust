// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Element contract shared by every container, and `std::pair`.

/// A type the containers can relocate and destroy in place.
///
/// Every `Copy` type is an element (bitwise relocation, no destructor). A
/// struct with non-trivial members implements both functions member by member.
///
/// # Safety
///
/// `relocate` must leave `dst` live with the value `src` held, and leave `src`
/// needing no destructor. `destroy` must run the stock C++ destructor.
pub unsafe trait GnuElement: Sized {
    /// Move the live value at `src` into uninitialised `dst`. Afterwards `src`
    /// is dead and must not be destroyed.
    ///
    /// # Safety
    ///
    /// `src` is live, `dst` is uninitialised storage of `Self`, and they do
    /// not overlap.
    unsafe fn relocate(dst: *mut Self, src: *mut Self);

    /// Destroy the live value in place.
    ///
    /// # Safety
    ///
    /// `this` is live; afterwards it is uninitialised.
    unsafe fn destroy(this: *mut Self);
}

unsafe impl<T: Copy> GnuElement for T {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe { core::ptr::copy_nonoverlapping(src, dst, 1) };
    }

    unsafe fn destroy(_this: *mut Self) {}
}

/// `std::pair<K, V>` (also the `std::map` node value `pair<const K, V>`):
/// `first`, then `second` at its natural alignment.
#[repr(C)]
#[derive(Debug)]
pub struct GnuPair<K, V> {
    pub first: K,
    pub second: V,
}

unsafe impl<K: GnuElement, V: GnuElement> GnuElement for GnuPair<K, V> {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            K::relocate(&raw mut (*dst).first, &raw mut (*src).first);
            V::relocate(&raw mut (*dst).second, &raw mut (*src).second);
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            K::destroy(&raw mut (*this).first);
            V::destroy(&raw mut (*this).second);
        }
    }
}
