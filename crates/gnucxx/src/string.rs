// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! In-place `std::string` (`std::__cxx11::basic_string<char>`), 32 bytes:
//! `{_M_p, _M_string_length, _M_local_buf[16] | _M_allocated_capacity}`.
//!
//! Every operation calls the libstdc++ out-of-line member function, so the
//! small-string pointer and the heap buffer stay owned by libstdc++ code
//! (ADR 0309). The object is never moved bytewise.
use crate::element::GnuElement;
use crate::tree::GnuKey;
use core::cmp::Ordering;
use core::mem::MaybeUninit;

#[link(name = "libstdc++.so.6", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C-unwind" {
    #[link_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC1Ev"]
    fn ctor(this: *mut GnuString);
    #[link_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC1EOS4_"]
    fn move_ctor(this: *mut GnuString, src: *mut GnuString);
    #[link_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED1Ev"]
    fn dtor(this: *mut GnuString);
    #[link_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6assignEPKcm"]
    fn assign(this: *mut GnuString, data: *const u8, len: usize) -> *mut GnuString;
    #[link_name = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv"]
    fn size(this: *const GnuString) -> usize;
    #[link_name = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4dataEv"]
    fn data(this: *const GnuString) -> *const u8;
}

/// `std::string` storage. Only ever handled through raw pointers to live
/// C++ objects or to storage the caller constructs in place.
#[repr(C, align(8))]
#[derive(Debug)]
pub struct GnuString {
    storage: [MaybeUninit<u8>; 32],
}

const _: () = assert!(size_of::<GnuString>() == 32 && align_of::<GnuString>() == 8);

impl GnuString {
    /// Default-construct (empty) in place.
    ///
    /// # Safety
    ///
    /// `this` is writable, 8-aligned, uninitialised storage of 32 bytes.
    pub unsafe fn construct(this: *mut Self) {
        unsafe { ctor(this) };
    }

    /// Construct in place holding `bytes` (binary-safe).
    ///
    /// # Safety
    ///
    /// As [GnuString::construct].
    pub unsafe fn construct_from(this: *mut Self, bytes: &[u8]) {
        unsafe {
            ctor(this);
            Self::assign(this, bytes);
        }
    }

    /// Destroy in place; the storage becomes uninitialised.
    ///
    /// # Safety
    ///
    /// `this` is a live string.
    pub unsafe fn destroy(this: *mut Self) {
        unsafe { dtor(this) };
    }

    /// Replace the contents with `bytes` (binary-safe).
    ///
    /// # Safety
    ///
    /// `this` is a live string.
    pub unsafe fn assign(this: *mut Self, bytes: &[u8]) {
        // An empty slice may carry a dangling pointer; libstdc++ only needs a
        // readable address for zero bytes.
        let source = if bytes.is_empty() {
            EMPTY.as_ptr()
        } else {
            bytes.as_ptr()
        };
        unsafe { assign(this, source, bytes.len()) };
    }

    /// Length in bytes.
    ///
    /// # Safety
    ///
    /// `this` is a live string.
    pub unsafe fn len(this: *const Self) -> usize {
        unsafe { size(this) }
    }

    /// The contents (binary-safe).
    ///
    /// # Safety
    ///
    /// `this` is a live string that stays alive and unmodified for `'a`.
    pub unsafe fn as_bytes<'a>(this: *const Self) -> &'a [u8] {
        let len = unsafe { size(this) };
        if len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(data(this), len) }
        }
    }
}

static EMPTY: [u8; 1] = [0];

unsafe impl GnuElement for GnuString {
    /// Move-construct `dst` from `src`, then destroy the moved-from `src`.
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            move_ctor(dst, src);
            dtor(src);
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe { dtor(this) };
    }
}

/// `std::less<std::string>`: bytewise unsigned compare, then length.
unsafe impl GnuKey for GnuString {
    type Probe = [u8];

    unsafe fn compare(this: *const Self, probe: &[u8]) -> Ordering {
        unsafe { Self::as_bytes(this) }.cmp(probe)
    }

    unsafe fn construct_key(this: *mut Self, probe: &[u8]) {
        unsafe { Self::construct_from(this, probe) };
    }
}
