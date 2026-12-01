// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! In-place `std::set<K>` and `std::map<K, V>` (`std::less`), 48 bytes each:
//! the empty comparator padded to 8 bytes, the `_Rb_tree_header`
//! `{_M_color, _M_parent (root), _M_left (leftmost), _M_right (rightmost)}`,
//! and `_M_node_count`. A node is the 32-byte `_Rb_tree_node_base` followed by
//! the value (`K`, or `pair<const K, V>` for a map).
//!
//! Rebalancing and in-order stepping call libstdc++'s
//! `_Rb_tree_insert_and_rebalance`, `_Rb_tree_rebalance_for_erase` and
//! `_Rb_tree_increment` / `_Rb_tree_decrement`; only the unique-insert
//! position search (`_M_get_insert_unique_pos`) and the subtree teardown
//! (`_M_erase`) are done here. Nodes use the global `operator new` and the
//! sized `operator delete`.
use crate::element::{GnuElement, GnuPair};
use crate::heap::{NodeGuard, gnu_delete, gnu_new};
use crate::string::GnuString;
use core::cmp::Ordering;
use core::marker::PhantomData;
use core::ptr::null_mut;
use core::slice::from_raw_parts;

/// A key with the `std::less` order of its C++ type.
///
/// # Safety
///
/// `compare` must be the strict weak order of `std::less<Self>`, and
/// `construct_key` must construct a key equal to `probe`.
pub unsafe trait GnuKey: GnuElement {
    /// The borrowed form used for lookups (`[u8]` for strings, `Self` for
    /// integers).
    type Probe: ?Sized;

    /// Order of the live key `this` relative to `probe`.
    ///
    /// # Safety
    ///
    /// `this` is a live key.
    unsafe fn compare(this: *const Self, probe: &Self::Probe) -> Ordering;

    /// Construct a key equal to `probe` in uninitialised storage.
    ///
    /// # Safety
    ///
    /// `this` is writable, aligned, uninitialised storage of `Self`.
    unsafe fn construct_key(this: *mut Self, probe: &Self::Probe);
}

macro_rules! integer_keys {
    ($($t:ty),*) => {$(
        unsafe impl GnuKey for $t {
            type Probe = $t;

            unsafe fn compare(this: *const Self, probe: &$t) -> Ordering {
                unsafe { *this }.cmp(probe)
            }

            unsafe fn construct_key(this: *mut Self, probe: &$t) {
                unsafe { this.write(*probe) };
            }
        }
    )*};
}
integer_keys!(i8, u8, i16, u16, i32, u32, i64, u64);

/// A borrowed `std::pair<std::string, std::string>` key probe (the
/// `Image::list_children` set key): both byte strings must outlive the probe.
/// Nothing is allocated until the key is inserted.
#[derive(Clone, Copy, Debug)]
pub struct StringPairProbe {
    first: (*const u8, usize),
    second: (*const u8, usize),
}

impl StringPairProbe {
    /// Probe `first` then `second` as one pair key.
    pub fn new(first: &[u8], second: &[u8]) -> Self {
        Self {
            first: (first.as_ptr(), first.len()),
            second: (second.as_ptr(), second.len()),
        }
    }

    fn first_bytes(&self) -> &[u8] {
        // SAFETY: the constructor borrowed both slices for the probe's lifetime.
        unsafe { from_raw_parts(self.first.0, self.first.1) }
    }

    fn second_bytes(&self) -> &[u8] {
        // SAFETY: as `first_bytes`.
        unsafe { from_raw_parts(self.second.0, self.second.1) }
    }
}

/// A constructed key that a later step of the same node still has to complete:
/// dropping it runs the key destructor, so a construction that unwinds after
/// the key does not leak it. [`ConstructedKey::defuse`] hands it to the node.
struct ConstructedKey<K: GnuElement> {
    key: *mut K,
}

impl<K: GnuElement> ConstructedKey<K> {
    fn new(key: *mut K) -> Self {
        Self { key }
    }

    fn defuse(self) {
        core::mem::forget(self);
    }
}

impl<K: GnuElement> Drop for ConstructedKey<K> {
    fn drop(&mut self) {
        unsafe { K::destroy(self.key) };
    }
}

/// `std::less<std::pair<std::string, std::string>>`: the first string, then
/// the second, each in the `std::less<std::string>` order.
unsafe impl GnuKey for GnuPair<GnuString, GnuString> {
    type Probe = StringPairProbe;

    unsafe fn compare(this: *const Self, probe: &StringPairProbe) -> Ordering {
        let first = unsafe { GnuString::as_bytes(&raw const (*this).first) };
        let second = unsafe { GnuString::as_bytes(&raw const (*this).second) };
        first
            .cmp(probe.first_bytes())
            .then_with(|| second.cmp(probe.second_bytes()))
    }

    unsafe fn construct_key(this: *mut Self, probe: &StringPairProbe) {
        unsafe {
            GnuString::construct_from(&raw mut (*this).first, probe.first_bytes());
            let first = ConstructedKey::new(&raw mut (*this).first);
            GnuString::construct_from(&raw mut (*this).second, probe.second_bytes());
            first.defuse();
        }
    }
}

/// `std::_Rb_tree_node_base`. `color`: 0 red, 1 black.
#[repr(C)]
#[derive(Debug)]
struct TreeNodeBase {
    color: u32,
    parent: *mut TreeNodeBase,
    left: *mut TreeNodeBase,
    right: *mut TreeNodeBase,
}

#[link(name = "libstdc++.so.6", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C-unwind" {
    #[link_name = "_ZSt18_Rb_tree_incrementPKSt18_Rb_tree_node_base"]
    fn increment(node: *const TreeNodeBase) -> *mut TreeNodeBase;
    #[link_name = "_ZSt18_Rb_tree_decrementPKSt18_Rb_tree_node_base"]
    fn decrement(node: *const TreeNodeBase) -> *mut TreeNodeBase;
    #[link_name = "_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_"]
    fn insert_and_rebalance(
        insert_left: bool,
        node: *mut TreeNodeBase,
        parent: *mut TreeNodeBase,
        header: *mut TreeNodeBase,
    );
    #[link_name = "_ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_"]
    fn rebalance_for_erase(node: *mut TreeNodeBase, header: *mut TreeNodeBase)
    -> *mut TreeNodeBase;
}

#[repr(C)]
struct TreeNode<T> {
    base: TreeNodeBase,
    value: T,
}

/// Value stored in a tree node and how to reach its key.
trait NodeValue: GnuElement {
    type Key: GnuKey;
    fn key(this: *const Self) -> *const Self::Key;
}

impl<K: GnuKey> NodeValue for SetValue<K> {
    type Key = K;
    fn key(this: *const Self) -> *const K {
        this.cast()
    }
}

impl<K: GnuKey, V: GnuElement> NodeValue for GnuPair<K, V> {
    type Key = K;
    fn key(this: *const Self) -> *const K {
        unsafe { &raw const (*this).first }
    }
}

/// A set node value: the key itself (a newtype so [NodeValue] stays coherent).
#[repr(transparent)]
#[derive(Debug)]
struct SetValue<K>(K);

unsafe impl<K: GnuElement> GnuElement for SetValue<K> {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe { K::relocate(dst.cast(), src.cast()) };
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe { K::destroy(this.cast()) };
    }
}

#[repr(C)]
#[derive(Debug)]
struct Tree<T> {
    compare: usize,
    header: TreeNodeBase,
    count: usize,
    marker: PhantomData<T>,
}

impl<T: NodeValue> Tree<T> {
    unsafe fn construct(this: *mut Self) {
        unsafe {
            (&raw mut (*this).compare).write(0);
            Self::reset(this);
        }
    }

    unsafe fn reset(this: *mut Self) {
        unsafe {
            let header = &raw mut (*this).header;
            header.write(TreeNodeBase {
                color: 0,
                parent: null_mut(),
                left: header,
                right: header,
            });
            (&raw mut (*this).count).write(0);
        }
    }

    fn value(node: *mut TreeNodeBase) -> *mut T {
        unsafe { &raw mut (*node.cast::<TreeNode<T>>()).value }
    }

    /// The node holding `probe`, or the header (end) when absent.
    unsafe fn find(this: *mut Self, probe: &<T::Key as GnuKey>::Probe) -> *mut TreeNodeBase {
        unsafe {
            let header = &raw mut (*this).header;
            let mut node = (*header).parent;
            let mut candidate = header;
            while !node.is_null() {
                if T::Key::compare(T::key(Self::value(node)), probe) == Ordering::Less {
                    node = (*node).right;
                } else {
                    candidate = node;
                    node = (*node).left;
                }
            }
            if candidate != header
                && T::Key::compare(T::key(Self::value(candidate)), probe) == Ordering::Greater
            {
                candidate = header;
            }
            candidate
        }
    }

    /// Unique insert. `init` constructs the value when the key is new; it must
    /// produce a key equal to `probe`. Returns the node value and whether it
    /// was inserted.
    unsafe fn insert_with(
        this: *mut Self,
        probe: &<T::Key as GnuKey>::Probe,
        init: impl FnOnce(*mut T),
    ) -> (*mut T, bool) {
        unsafe {
            let header = &raw mut (*this).header;
            // `_M_get_insert_unique_pos`.
            let mut node = (*header).parent;
            let mut parent = header;
            let mut less = true;
            while !node.is_null() {
                parent = node;
                less = T::Key::compare(T::key(Self::value(node)), probe) == Ordering::Greater;
                node = if less { (*node).left } else { (*node).right };
            }
            let mut before = parent;
            if less {
                if before == (*header).left {
                    return (Self::link(this, parent, probe, init), true);
                }
                before = decrement(before);
            }
            if T::Key::compare(T::key(Self::value(before)), probe) == Ordering::Less {
                return (Self::link(this, parent, probe, init), true);
            }
            (Self::value(before), false)
        }
    }

    unsafe fn link(
        this: *mut Self,
        parent: *mut TreeNodeBase,
        probe: &<T::Key as GnuKey>::Probe,
        init: impl FnOnce(*mut T),
    ) -> *mut T {
        unsafe {
            let header = &raw mut (*this).header;
            let insert_left = parent == header
                || T::Key::compare(T::key(Self::value(parent)), probe) == Ordering::Greater;
            let node = gnu_new(size_of::<TreeNode<T>>()).cast::<TreeNode<T>>();
            let guard = NodeGuard::new(node);
            let value = &raw mut (*node).value;
            init(value);
            guard.defuse();
            insert_and_rebalance(insert_left, node.cast(), parent, header);
            (*this).count += 1;
            value
        }
    }

    unsafe fn erase(this: *mut Self, node: *mut TreeNodeBase) {
        unsafe {
            let header = &raw mut (*this).header;
            let node = rebalance_for_erase(node, header);
            (*this).count -= 1;
            Self::free(node);
        }
    }

    unsafe fn free(node: *mut TreeNodeBase) {
        unsafe {
            T::destroy(Self::value(node));
            gnu_delete(node.cast(), size_of::<TreeNode<T>>());
        }
    }

    /// `_M_erase`: free a subtree without rebalancing.
    unsafe fn free_subtree(mut node: *mut TreeNodeBase) {
        unsafe {
            while !node.is_null() {
                Self::free_subtree((*node).right);
                let left = (*node).left;
                Self::free(node);
                node = left;
            }
        }
    }

    unsafe fn clear(this: *mut Self) {
        unsafe {
            Self::free_subtree((*this).header.parent);
            Self::reset(this);
        }
    }

    unsafe fn retain(this: *mut Self, mut keep: impl FnMut(*const T) -> bool) {
        unsafe {
            let header = &raw mut (*this).header;
            let mut node = (*header).left;
            while node != header {
                let next = increment(node);
                if !keep(Self::value(node)) {
                    Self::erase(this, node);
                }
                node = next;
            }
        }
    }

    /// Erase `node` unless it is the header (end); false for the header.
    unsafe fn erase_unless_end(this: *mut Self, node: *mut TreeNodeBase) -> bool {
        unsafe {
            if node == &raw mut (*this).header {
                return false;
            }
            Self::erase(this, node);
            true
        }
    }

    unsafe fn remove(this: *mut Self, probe: &<T::Key as GnuKey>::Probe) -> bool {
        unsafe { Self::erase_unless_end(this, Self::find(this, probe)) }
    }

    unsafe fn iter(this: *mut Self) -> TreeIter<T> {
        let header = unsafe { &raw mut (*this).header };
        TreeIter {
            node: unsafe { (*header).left },
            end: header,
            marker: PhantomData,
        }
    }

    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            if (*src).header.parent.is_null() {
                Self::construct(dst);
                return;
            }
            core::ptr::copy_nonoverlapping(src, dst, 1);
            (*(*dst).header.parent).parent = &raw mut (*dst).header;
        }
    }
}

#[derive(Debug)]
struct TreeIter<T> {
    node: *mut TreeNodeBase,
    end: *mut TreeNodeBase,
    marker: PhantomData<T>,
}

impl<T: NodeValue> Iterator for TreeIter<T> {
    type Item = *mut T;

    fn next(&mut self) -> Option<*mut T> {
        if self.node == self.end {
            return None;
        }
        let value = Tree::<T>::value(self.node);
        // SAFETY: the tree is live and unmodified while iterating.
        self.node = unsafe { increment(self.node) };
        Some(value)
    }
}

/// `std::set<K>`.
#[repr(C)]
#[derive(Debug)]
pub struct GnuSet<K> {
    tree: Tree<SetValue<K>>,
}

/// `std::map<K, V>`; the node value is `pair<const K, V>`.
#[repr(C)]
#[derive(Debug)]
pub struct GnuMap<K, V> {
    tree: Tree<GnuPair<K, V>>,
}

const _: () = assert!(size_of::<GnuSet<u64>>() == 48 && size_of::<GnuMap<u64, u64>>() == 48);

/// In-order iterator over the keys of a [GnuSet].
#[derive(Debug)]
pub struct SetIter<K>(TreeIter<SetValue<K>>);

impl<K: GnuKey> Iterator for SetIter<K> {
    type Item = *mut K;

    fn next(&mut self) -> Option<*mut K> {
        self.0.next().map(|value| value.cast())
    }
}

/// In-order iterator over the `(key, value)` pointers of a [GnuMap].
#[derive(Debug)]
pub struct MapIter<K, V>(TreeIter<GnuPair<K, V>>);

impl<K: GnuKey, V: GnuElement> Iterator for MapIter<K, V> {
    type Item = (*const K, *mut V);

    fn next(&mut self) -> Option<(*const K, *mut V)> {
        self.0
            .next()
            .map(|pair| unsafe { (&raw const (*pair).first, &raw mut (*pair).second) })
    }
}

impl<K: GnuKey> GnuSet<K> {
    /// Construct an empty set in place.
    ///
    /// # Safety
    ///
    /// `this` is writable, 8-aligned storage of 48 bytes that does not move
    /// while the set lives.
    pub unsafe fn construct(this: *mut Self) {
        unsafe { Tree::construct(&raw mut (*this).tree) };
    }

    /// Destroy every key and free every node.
    ///
    /// # Safety
    ///
    /// `this` is a live set.
    pub unsafe fn destroy(this: *mut Self) {
        unsafe { Tree::clear(&raw mut (*this).tree) };
    }

    /// Number of keys.
    ///
    /// # Safety
    ///
    /// `this` is a live set.
    pub unsafe fn len(this: *const Self) -> usize {
        unsafe { (*this).tree.count }
    }

    /// Insert `probe` unless present; returns the key in the set and whether
    /// it was inserted.
    ///
    /// # Safety
    ///
    /// `this` is a live set.
    pub unsafe fn insert(this: *mut Self, probe: &K::Probe) -> (*mut K, bool) {
        let (value, inserted) = unsafe {
            Tree::insert_with(&raw mut (*this).tree, probe, |value| {
                K::construct_key(value.cast(), probe)
            })
        };
        (value.cast(), inserted)
    }

    /// Whether `probe` is present.
    ///
    /// # Safety
    ///
    /// `this` is a live set.
    pub unsafe fn contains(this: *mut Self, probe: &K::Probe) -> bool {
        unsafe {
            let tree = &raw mut (*this).tree;
            Tree::find(tree, probe) != &raw mut (*tree).header
        }
    }

    /// Erase `probe`; false when absent.
    ///
    /// # Safety
    ///
    /// `this` is a live set.
    pub unsafe fn remove(this: *mut Self, probe: &K::Probe) -> bool {
        unsafe { Tree::remove(&raw mut (*this).tree, probe) }
    }

    /// Keep only the keys for which `keep` returns true.
    ///
    /// # Safety
    ///
    /// `this` is a live set; `keep` does not modify it.
    pub unsafe fn retain(this: *mut Self, mut keep: impl FnMut(*const K) -> bool) {
        unsafe { Tree::retain(&raw mut (*this).tree, |value| keep(value.cast())) };
    }

    /// Erase every key.
    ///
    /// # Safety
    ///
    /// `this` is a live set.
    pub unsafe fn clear(this: *mut Self) {
        unsafe { Tree::clear(&raw mut (*this).tree) };
    }

    /// Keys in ascending order.
    ///
    /// # Safety
    ///
    /// `this` is a live set that is not modified while the iterator is used.
    pub unsafe fn iter(this: *mut Self) -> SetIter<K> {
        SetIter(unsafe { Tree::iter(&raw mut (*this).tree) })
    }
}

impl<K: GnuKey, V: GnuElement> GnuMap<K, V> {
    /// Construct an empty map in place.
    ///
    /// # Safety
    ///
    /// `this` is writable, 8-aligned storage of 48 bytes that does not move
    /// while the map lives.
    pub unsafe fn construct(this: *mut Self) {
        unsafe { Tree::construct(&raw mut (*this).tree) };
    }

    /// Destroy every entry and free every node.
    ///
    /// # Safety
    ///
    /// `this` is a live map.
    pub unsafe fn destroy(this: *mut Self) {
        unsafe { Tree::clear(&raw mut (*this).tree) };
    }

    /// Number of entries.
    ///
    /// # Safety
    ///
    /// `this` is a live map.
    pub unsafe fn len(this: *const Self) -> usize {
        unsafe { (*this).tree.count }
    }

    /// `try_emplace`: when `probe` is absent, insert it with a value that
    /// `init` constructs in place. Returns the mapped value and whether it was
    /// inserted (`init` is not called for an existing key).
    ///
    /// # Safety
    ///
    /// `this` is a live map; `init` fully constructs the value.
    pub unsafe fn insert_with(
        this: *mut Self,
        probe: &K::Probe,
        init: impl FnOnce(*mut V),
    ) -> (*mut V, bool) {
        let (pair, inserted) = unsafe {
            Tree::insert_with(&raw mut (*this).tree, probe, |pair: *mut GnuPair<K, V>| {
                K::construct_key(&raw mut (*pair).first, probe);
                let key = ConstructedKey::new(&raw mut (*pair).first);
                init(&raw mut (*pair).second);
                key.defuse();
            })
        };
        (unsafe { &raw mut (*pair).second }, inserted)
    }

    /// The value mapped to `probe`, or null.
    ///
    /// # Safety
    ///
    /// `this` is a live map.
    pub unsafe fn get(this: *mut Self, probe: &K::Probe) -> *mut V {
        unsafe {
            let tree = &raw mut (*this).tree;
            let node = Tree::find(tree, probe);
            if node == &raw mut (*tree).header {
                null_mut()
            } else {
                &raw mut (*Tree::<GnuPair<K, V>>::value(node)).second
            }
        }
    }

    /// Erase `probe`; false when absent.
    ///
    /// # Safety
    ///
    /// `this` is a live map.
    pub unsafe fn remove(this: *mut Self, probe: &K::Probe) -> bool {
        unsafe { Tree::remove(&raw mut (*this).tree, probe) }
    }

    /// Keep only the entries for which `keep` returns true.
    ///
    /// # Safety
    ///
    /// `this` is a live map; `keep` does not modify it.
    pub unsafe fn retain(this: *mut Self, mut keep: impl FnMut(*const K, *const V) -> bool) {
        unsafe {
            Tree::retain(&raw mut (*this).tree, |pair| {
                keep(&raw const (*pair).first, &raw const (*pair).second)
            })
        };
    }

    /// Erase every entry.
    ///
    /// # Safety
    ///
    /// `this` is a live map.
    pub unsafe fn clear(this: *mut Self) {
        unsafe { Tree::clear(&raw mut (*this).tree) };
    }

    /// Entries in ascending key order.
    ///
    /// # Safety
    ///
    /// `this` is a live map that is not modified while the iterator is used.
    pub unsafe fn iter(this: *mut Self) -> MapIter<K, V> {
        MapIter(unsafe { Tree::iter(&raw mut (*this).tree) })
    }
}

/// Moves the header and re-points the root at it, like the `_Rb_tree_header`
/// move constructor.
unsafe impl<K: GnuKey> GnuElement for GnuSet<K> {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe { Tree::relocate(&raw mut (*dst).tree, &raw mut (*src).tree) };
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe { Self::destroy(this) };
    }
}

/// As for [GnuSet].
unsafe impl<K: GnuKey, V: GnuElement> GnuElement for GnuMap<K, V> {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe { Tree::relocate(&raw mut (*dst).tree, &raw mut (*src).tree) };
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe { Self::destroy(this) };
    }
}
