// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! In-place `std::vector<T>`, 24 bytes: `{_M_start, _M_finish, _M_end_of_storage}`.
//!
//! Storage comes from the global `operator new` and goes back through the
//! sized `operator delete` with the capacity in bytes, as `std::allocator<T>`
//! does. Growth follows `_M_check_len`: the new capacity is
//! `len + max(len, 1)`; elements move by [GnuElement::relocate].
use crate::element::GnuElement;
use crate::heap::{gnu_delete, gnu_new};
use core::ptr::null_mut;

/// `std::vector<T>`.
#[repr(C)]
#[derive(Debug)]
pub struct GnuVector<T> {
    start: *mut T,
    finish: *mut T,
    end_of_storage: *mut T,
}

const _: () = assert!(size_of::<GnuVector<u64>>() == 24);

impl<T: GnuElement> GnuVector<T> {
    /// Construct an empty vector in place (no storage).
    ///
    /// # Safety
    ///
    /// `this` is writable, 8-aligned storage of 24 bytes.
    pub unsafe fn construct(this: *mut Self) {
        unsafe {
            this.write(Self {
                start: null_mut(),
                finish: null_mut(),
                end_of_storage: null_mut(),
            })
        };
    }

    /// Destroy every element and free the storage.
    ///
    /// # Safety
    ///
    /// `this` is a live vector.
    pub unsafe fn destroy(this: *mut Self) {
        unsafe {
            Self::clear(this);
            Self::free(this);
        }
    }

    /// Number of elements.
    ///
    /// # Safety
    ///
    /// `this` is a live vector.
    pub unsafe fn len(this: *const Self) -> usize {
        let this = unsafe { &*this };
        if this.start.is_null() {
            0
        } else {
            unsafe { this.finish.offset_from_unsigned(this.start) }
        }
    }

    /// Allocated capacity in elements.
    ///
    /// # Safety
    ///
    /// `this` is a live vector.
    pub unsafe fn capacity(this: *const Self) -> usize {
        let this = unsafe { &*this };
        if this.start.is_null() {
            0
        } else {
            unsafe { this.end_of_storage.offset_from_unsigned(this.start) }
        }
    }

    /// The elements.
    ///
    /// # Safety
    ///
    /// `this` is a live vector that is not resized for `'a`.
    pub unsafe fn as_slice<'a>(this: *const Self) -> &'a [T] {
        let len = unsafe { Self::len(this) };
        if len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts((*this).start, len) }
        }
    }

    /// Pointer to element `index`, or null when out of range.
    ///
    /// # Safety
    ///
    /// `this` is a live vector.
    pub unsafe fn get(this: *mut Self, index: usize) -> *mut T {
        if index < unsafe { Self::len(this) } {
            unsafe { (*this).start.add(index) }
        } else {
            null_mut()
        }
    }

    /// Append one element: `init` constructs it in place at the end. Grows
    /// first when the storage is full. Returns the new element.
    ///
    /// # Safety
    ///
    /// `this` is a live vector; `init` fully constructs the element.
    pub unsafe fn push_with(this: *mut Self, init: impl FnOnce(*mut T)) -> *mut T {
        unsafe {
            if (*this).finish == (*this).end_of_storage {
                let len = Self::len(this);
                Self::reallocate(this, len + len.max(1));
            }
            let slot = (*this).finish;
            init(slot);
            (*this).finish = slot.add(1);
            slot
        }
    }

    /// Ensure capacity for at least `additional` more elements.
    ///
    /// # Safety
    ///
    /// `this` is a live vector.
    pub unsafe fn reserve(this: *mut Self, additional: usize) {
        unsafe {
            let need = Self::len(this)
                .checked_add(additional)
                .expect("vector length overflow");
            if need > Self::capacity(this) {
                Self::reallocate(this, need);
            }
        }
    }

    /// Erase element `index` (destroy it, move the tail down by one).
    ///
    /// # Safety
    ///
    /// `this` is a live vector and `index < len`.
    pub unsafe fn remove(this: *mut Self, index: usize) {
        unsafe {
            let len = Self::len(this);
            assert!(index < len, "vector index out of range");
            let base = (*this).start;
            T::destroy(base.add(index));
            for at in index + 1..len {
                T::relocate(base.add(at - 1), base.add(at));
            }
            (*this).finish = base.add(len - 1);
        }
    }

    /// Keep only the elements for which `keep` returns true, in order.
    ///
    /// # Safety
    ///
    /// `this` is a live vector.
    pub unsafe fn retain(this: *mut Self, mut keep: impl FnMut(*const T) -> bool) {
        unsafe {
            let len = Self::len(this);
            let base = (*this).start;
            let mut kept = 0;
            for at in 0..len {
                let element = base.add(at);
                if keep(element) {
                    if at != kept {
                        T::relocate(base.add(kept), element);
                    }
                    kept += 1;
                } else {
                    T::destroy(element);
                }
            }
            if !base.is_null() {
                (*this).finish = base.add(kept);
            }
        }
    }

    /// Destroy every element; the capacity stays.
    ///
    /// # Safety
    ///
    /// `this` is a live vector.
    pub unsafe fn clear(this: *mut Self) {
        unsafe {
            let len = Self::len(this);
            let base = (*this).start;
            for at in 0..len {
                T::destroy(base.add(at));
            }
            (*this).finish = base;
        }
    }

    unsafe fn reallocate(this: *mut Self, capacity: usize) {
        unsafe {
            let bytes = capacity
                .checked_mul(size_of::<T>())
                .expect("vector capacity overflow");
            let fresh = gnu_new(bytes).cast::<T>();
            let len = Self::len(this);
            let old = (*this).start;
            for at in 0..len {
                T::relocate(fresh.add(at), old.add(at));
            }
            Self::free(this);
            (*this).start = fresh;
            (*this).finish = fresh.add(len);
            (*this).end_of_storage = fresh.add(capacity);
        }
    }

    unsafe fn free(this: *mut Self) {
        unsafe {
            let start = (*this).start;
            if !start.is_null() {
                gnu_delete(start.cast(), Self::capacity(this) * size_of::<T>());
            }
            (*this).start = null_mut();
            (*this).finish = null_mut();
            (*this).end_of_storage = null_mut();
        }
    }
}

/// Bitwise relocation: the three pointers do not point into the object.
unsafe impl<T: GnuElement> GnuElement for GnuVector<T> {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe { core::ptr::copy_nonoverlapping(src, dst, 1) };
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe { Self::destroy(this) };
    }
}
