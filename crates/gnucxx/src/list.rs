// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! In-place `std::list<T>`, 24 bytes: the sentinel `_List_node_header`
//! `{_M_next, _M_prev, _M_size}`. A node is `{_M_next, _M_prev, T}`.
//!
//! Linking and unlinking call libstdc++'s `_List_node_base::_M_hook` /
//! `_M_unhook`; nodes come from the global `operator new` and go back through
//! the sized `operator delete`, as `std::allocator` does.
use crate::element::GnuElement;
use crate::heap::{NodeGuard, gnu_delete, gnu_new};
use core::marker::PhantomData;
use core::ptr::null_mut;

/// `std::__detail::_List_node_base`.
#[repr(C)]
#[derive(Debug)]
struct ListNodeBase {
    next: *mut ListNodeBase,
    prev: *mut ListNodeBase,
}

#[link(name = "libstdc++.so.6", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C-unwind" {
    /// Link `node` in front of `position`.
    #[link_name = "_ZNSt8__detail15_List_node_base7_M_hookEPS0_"]
    fn hook(node: *mut ListNodeBase, position: *mut ListNodeBase);
    /// Unlink `node` from its list.
    #[link_name = "_ZNSt8__detail15_List_node_base9_M_unhookEv"]
    fn unhook(node: *mut ListNodeBase);
}

#[repr(C)]
struct ListNode<T> {
    base: ListNodeBase,
    value: T,
}

/// `std::list<T>`.
#[repr(C)]
#[derive(Debug)]
pub struct GnuList<T> {
    head: ListNodeBase,
    size: usize,
    marker: PhantomData<T>,
}

const _: () = assert!(size_of::<GnuList<u64>>() == 24);

/// Forward iterator over the element pointers of a [GnuList].
#[derive(Debug)]
pub struct ListIter<T> {
    node: *mut ListNodeBase,
    end: *mut ListNodeBase,
    marker: PhantomData<T>,
}

impl<T> Iterator for ListIter<T> {
    type Item = *mut T;

    fn next(&mut self) -> Option<*mut T> {
        if self.node == self.end {
            return None;
        }
        let node = self.node.cast::<ListNode<T>>();
        // SAFETY: the list was live when the iterator was made and is not
        // modified while iterating (contract of `GnuList::iter`).
        unsafe {
            self.node = (*self.node).next;
            Some(&raw mut (*node).value)
        }
    }
}

impl<T: GnuElement> GnuList<T> {
    /// Construct an empty list in place.
    ///
    /// # Safety
    ///
    /// `this` is writable, 8-aligned storage of 24 bytes that does not move
    /// while the list lives.
    pub unsafe fn construct(this: *mut Self) {
        unsafe {
            let head = &raw mut (*this).head;
            head.write(ListNodeBase {
                next: head,
                prev: head,
            });
            (&raw mut (*this).size).write(0);
        }
    }

    /// Destroy every element and free every node.
    ///
    /// # Safety
    ///
    /// `this` is a live list.
    pub unsafe fn destroy(this: *mut Self) {
        unsafe { Self::clear(this) };
    }

    /// Number of elements (`_M_size`).
    ///
    /// # Safety
    ///
    /// `this` is a live list.
    pub unsafe fn len(this: *const Self) -> usize {
        unsafe { (*this).size }
    }

    /// Element pointers front to back.
    ///
    /// # Safety
    ///
    /// `this` is a live list that is not modified while the iterator is used.
    pub unsafe fn iter(this: *mut Self) -> ListIter<T> {
        let end = unsafe { &raw mut (*this).head };
        ListIter {
            node: unsafe { (*end).next },
            end,
            marker: PhantomData,
        }
    }

    /// First element, or null when empty.
    ///
    /// # Safety
    ///
    /// `this` is a live list.
    pub unsafe fn front(this: *mut Self) -> *mut T {
        unsafe { Self::value(this, (*this).head.next) }
    }

    /// Last element, or null when empty.
    ///
    /// # Safety
    ///
    /// `this` is a live list.
    pub unsafe fn back(this: *mut Self) -> *mut T {
        unsafe { Self::value(this, (*this).head.prev) }
    }

    /// Append one element constructed in place by `init`; returns it.
    ///
    /// # Safety
    ///
    /// `this` is a live list; `init` fully constructs the element.
    pub unsafe fn push_back_with(this: *mut Self, init: impl FnOnce(*mut T)) -> *mut T {
        unsafe { Self::insert_before(this, &raw mut (*this).head, init) }
    }

    /// Erase the first element; false when empty.
    ///
    /// # Safety
    ///
    /// `this` is a live list.
    pub unsafe fn pop_front(this: *mut Self) -> bool {
        unsafe { Self::erase_node(this, (*this).head.next) }
    }

    /// Keep only the elements for which `keep` returns true.
    ///
    /// # Safety
    ///
    /// `this` is a live list.
    pub unsafe fn retain(this: *mut Self, mut keep: impl FnMut(*const T) -> bool) {
        unsafe {
            let end = &raw mut (*this).head;
            let mut node = (*end).next;
            while node != end {
                let next = (*node).next;
                if !keep(&raw const (*node.cast::<ListNode<T>>()).value) {
                    Self::erase_node(this, node);
                }
                node = next;
            }
        }
    }

    /// Erase every element.
    ///
    /// # Safety
    ///
    /// `this` is a live list.
    pub unsafe fn clear(this: *mut Self) {
        unsafe { while Self::pop_front(this) {} }
    }

    unsafe fn value(this: *mut Self, node: *mut ListNodeBase) -> *mut T {
        if node == unsafe { &raw mut (*this).head } {
            null_mut()
        } else {
            unsafe { &raw mut (*node.cast::<ListNode<T>>()).value }
        }
    }

    unsafe fn insert_before(
        this: *mut Self,
        position: *mut ListNodeBase,
        init: impl FnOnce(*mut T),
    ) -> *mut T {
        unsafe {
            let node = gnu_new(size_of::<ListNode<T>>()).cast::<ListNode<T>>();
            let guard = NodeGuard::new(node);
            let value = &raw mut (*node).value;
            init(value);
            guard.defuse();
            hook(node.cast(), position);
            (*this).size += 1;
            value
        }
    }

    unsafe fn erase_node(this: *mut Self, node: *mut ListNodeBase) -> bool {
        unsafe {
            if node == &raw mut (*this).head {
                return false;
            }
            unhook(node);
            (*this).size -= 1;
            let node = node.cast::<ListNode<T>>();
            T::destroy(&raw mut (*node).value);
            gnu_delete(node.cast(), size_of::<ListNode<T>>());
            true
        }
    }
}

/// Moves the sentinel and re-points the first and last node at it, like the
/// `_List_node_header` move constructor.
unsafe impl<T: GnuElement> GnuElement for GnuList<T> {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            let src_head = &raw mut (*src).head;
            if (*src_head).next == src_head {
                Self::construct(dst);
                return;
            }
            core::ptr::copy_nonoverlapping(src, dst, 1);
            let dst_head = &raw mut (*dst).head;
            (*(*dst_head).next).prev = dst_head;
            (*(*dst_head).prev).next = dst_head;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe { Self::destroy(this) };
    }
}
