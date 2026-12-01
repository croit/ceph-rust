// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `ceph::bufferlist` reader and builder over the consumer's loaded librados
//! (doc/spec/rustyrbd/cxx-abi.md section 8).
//!
//! Layout (identical for ours and stock, doc/spec/rados-client/206):
//! `list = {head, tail, carriage, len u32, num u32}` (32 B, root sentinel is
//! the list's own address), `ptr_node = {next, ptr}` (24 B),
//! `ptr = {raw, off u32, len u32}` (16 B). Only the allowed librados buffer
//! exports are used: `ptr(unsigned)`, `ptr(const ptr&)` (S7 retained
//! references), `ptr(const ptr&, unsigned, unsigned)`,
//! `ptr::release`, `ptr::c_str`, `list::append(ptr&&)`, `list::swap(list&)`,
//! `ptr_node::dispose_if_hypercombined` and `list::always_empty_bptr` (a data object).
//! The symbols are resolved through the [`crate::Symbols`] resolver
//! (RTLD_DEFAULT with an RTLD_NOLOAD fallback); a missing symbol makes the
//! calling method return -ENOSYS and logs once.

use crate::Symbols;
use core::ffi::c_void;
use std::sync::OnceLock;

/// `ceph::buffer::v15_2_0::list` (32 B): head@0, tail@8, carriage@16,
/// len@24, num@28.
#[repr(C)]
#[derive(Debug, Default)]
pub struct Blist {
    head: *mut Bnode,
    tail: *mut Bnode,
    carriage: *mut Bnode,
    len: u32,
    num: u32,
}

/// `ceph::buffer::v15_2_0::ptr_node` (24 B): next@0, ptr@8.
#[repr(C)]
#[derive(Debug)]
pub struct Bnode {
    next: *mut Bnode,
    ptr: Bptr,
}

/// `ceph::buffer::v15_2_0::ptr` (16 B): raw@0, off@8, len@12.
#[repr(C)]
#[derive(Debug, Default)]
pub struct Bptr {
    raw: *mut c_void,
    off: u32,
    len: u32,
}

const _: () = assert!(core::mem::size_of::<Blist>() == 32);
const _: () = assert!(core::mem::size_of::<Bnode>() == 24);
const _: () = assert!(core::mem::size_of::<Bptr>() == 16);
const _: () = assert!(core::mem::offset_of!(Blist, head) == 0);
const _: () = assert!(core::mem::offset_of!(Blist, tail) == 8);
const _: () = assert!(core::mem::offset_of!(Blist, carriage) == 16);
const _: () = assert!(core::mem::offset_of!(Blist, len) == 24);
const _: () = assert!(core::mem::offset_of!(Blist, num) == 28);
const _: () = assert!(core::mem::offset_of!(Bnode, next) == 0);
const _: () = assert!(core::mem::offset_of!(Bnode, ptr) == 8);
const _: () = assert!(core::mem::offset_of!(Bptr, raw) == 0);
const _: () = assert!(core::mem::offset_of!(Bptr, off) == 8);
const _: () = assert!(core::mem::offset_of!(Bptr, len) == 12);

// `ptr(unsigned)` and `list::append(ptr&&)` allocate and can throw
// `std::bad_alloc`; they are `C-unwind` so the exception reaches the C++
// caller's frame instead of aborting in the Rust frame. The non-allocating
// entry points stay `C`.
type PtrSizeCtor = unsafe extern "C-unwind" fn(*mut Bptr, u32);
type PtrCopyCtor = unsafe extern "C" fn(*mut Bptr, *const Bptr);
type PtrSliceCtor = unsafe extern "C" fn(*mut Bptr, *const Bptr, u32, u32);
type PtrRelease = unsafe extern "C" fn(*mut Bptr);
type PtrCStr = unsafe extern "C" fn(*const Bptr) -> *mut u8;
type ListAppendMove = unsafe extern "C-unwind" fn(*mut Blist, *mut Bptr);
type ListSwap = unsafe extern "C" fn(*mut Blist, *mut Blist);
type IterCopyAll = unsafe extern "C-unwind" fn(*mut c_void, *mut Blist);
type IterAdvance = unsafe extern "C-unwind" fn(*mut c_void, u32) -> *mut c_void;
type NodeDispose = unsafe extern "C" fn(*mut Bnode) -> bool;
/// Address of the exported `list::always_empty_bptr` object (a data symbol, 24 zero bytes).
type EmptyBptr = usize;

/// The librados buffer entry points of the consumer's library instance.
#[derive(Clone, Copy, Debug)]
pub struct BufferFns {
    ptr_size: PtrSizeCtor,
    ptr_copy: PtrCopyCtor,
    ptr_slice: PtrSliceCtor,
    ptr_release: PtrRelease,
    ptr_cstr: PtrCStr,
    list_append_move: ListAppendMove,
    list_swap: ListSwap,
    iter_copy_all: IterCopyAll,
    iter_advance: IterAdvance,
    node_dispose: NodeDispose,
    empty_bptr: EmptyBptr,
}

/// Resolve the buffer functions once; `None` (and one log line) when the
/// loaded librados does not export them.
pub fn fns() -> Option<&'static BufferFns> {
    static FNS: OnceLock<BufferFns> = OnceLock::new();
    FNS.get().or_else(|| {
        let symbols = Symbols;
        let fns = BufferFns {
            ptr_size: unsafe { symbols.get(b"_ZN4ceph6buffer7v15_2_03ptrC1Ej\0") }.ok()?,
            ptr_copy: unsafe { symbols.get(b"_ZN4ceph6buffer7v15_2_03ptrC1ERKS2_\0") }.ok()?,
            ptr_slice: unsafe { symbols.get(b"_ZN4ceph6buffer7v15_2_03ptrC1ERKS2_jj\0") }.ok()?,
            ptr_release: unsafe { symbols.get(b"_ZN4ceph6buffer7v15_2_03ptr7releaseEv\0") }.ok()?,
            ptr_cstr: unsafe { symbols.get(b"_ZNK4ceph6buffer7v15_2_03ptr5c_strEv\0") }.ok()?,
            list_append_move: unsafe {
                symbols.get(b"_ZN4ceph6buffer7v15_2_04list6appendEONS1_3ptrE\0")
            }
            .ok()?,
            list_swap: unsafe { symbols.get(b"_ZN4ceph6buffer7v15_2_04list4swapERS2_\0") }.ok()?,
            iter_copy_all: unsafe {
                symbols.get(b"_ZN4ceph6buffer7v15_2_04list13iterator_implILb1EE8copy_allERS2_\0")
            }
            .ok()?,
            iter_advance: unsafe {
                symbols.get(b"_ZN4ceph6buffer7v15_2_04list13iterator_implILb1EEpLEj\0")
            }
            .ok()?,
            node_dispose: unsafe {
                symbols.get(b"_ZN4ceph6buffer7v15_2_08ptr_node24dispose_if_hypercombinedEPS2_\0")
            }
            .ok()?,
            empty_bptr: unsafe {
                symbols.get(b"_ZN4ceph6buffer7v15_2_04list17always_empty_bptrE\0")
            }
            .ok()?,
        };
        Some(FNS.get_or_init(|| fns))
    })
}

/// The resolved buffer functions, or -ENOSYS with one log line (spec
/// section 3: a missing librados buffer export makes the calling method
/// return -ENOSYS and logs once).
pub fn fns_or_status() -> Result<&'static BufferFns, i64> {
    static LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    match fns() {
        Some(fns) => Ok(fns),
        None => {
            if !LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                diag::diag!(
                    "WARNING C++ bufferlist functions missing from the loaded librados: -ENOSYS"
                );
            }
            Err(-libc::ENOSYS as i64)
        }
    }
}

impl BufferFns {
    /// The total logical bytes of `list` (`list::_len`); 0 for a null list.
    ///
    /// # Safety
    /// `list` is null or a live list.
    pub unsafe fn length(&self, list: *const Blist) -> u32 {
        if list.is_null() {
            0
        } else {
            unsafe { (*list).len }
        }
    }

    /// Walk `list` and collect at most `max` bytes as borrowed segments
    /// `(data, len)`: the zero-copy input of the synchronous writers
    /// (section 8).
    ///
    /// # Safety
    /// `list` is null or a live list; the returned segments stay valid while
    /// the list is unchanged.
    pub unsafe fn segments(&self, list: *const Blist, max: usize) -> Vec<(*const u8, usize)> {
        let mut out = Vec::new();
        if list.is_null() || max == 0 {
            return out;
        }
        let root = list.cast::<Bnode>().cast_mut();
        let mut node = unsafe { (*list).head };
        let mut left = max;
        while !node.is_null() && node != root && left > 0 {
            let ptr = unsafe { &(*node).ptr };
            let take = (ptr.len as usize).min(left);
            if take > 0 {
                out.push((unsafe { (self.ptr_cstr)(ptr) }, take));
                left -= take;
            }
            node = unsafe { (*node).next };
        }
        out
    }

    /// Walk `list` and collect at most `max` bytes as retained segments
    /// (section 8 input walk): one `ptr(const ptr&)` copy per used node
    /// (refcount only, no payload copy) plus the node's data address and
    /// length for the zero-copy iovec. The retained copies keep the data
    /// valid after the caller mutates or destroys its list; the caller moves
    /// them into the completion finisher.
    ///
    /// # Safety
    /// `list` is null or a live list; the returned segments stay valid while
    /// the list is unchanged.
    pub unsafe fn retained_segments(
        &self,
        list: *const Blist,
        max: usize,
    ) -> (Retained, Vec<(*const u8, usize)>) {
        let mut retained = Retained::new(*self);
        let mut segments = Vec::new();
        if list.is_null() || max == 0 {
            return (retained, segments);
        }
        let root = list.cast::<Bnode>().cast_mut();
        let mut node = unsafe { (*list).head };
        let mut left = max;
        while !node.is_null() && node != root && left > 0 {
            let ptr = unsafe { &(*node).ptr };
            let take = (ptr.len as usize).min(left);
            if take > 0 {
                let mut copy = Bptr::default();
                unsafe { (self.ptr_copy)(&mut copy, ptr) };
                retained.push(copy);
                segments.push((unsafe { (self.ptr_cstr)(ptr) }, take));
                left -= take;
            }
            node = unsafe { (*node).next };
        }
        (retained, segments)
    }

    /// Construct a fresh `ptr(len)` with its own raw backing.
    ///
    /// # Safety
    /// The returned `Bptr` owns one reference to its raw.
    pub unsafe fn fresh_ptr(&self, len: u32) -> Bptr {
        let mut ptr = Bptr::default();
        unsafe { (self.ptr_size)(&mut ptr, len) };
        ptr
    }

    /// The data of `ptr` (`ptr::c_str()`), null when `ptr` is empty.
    ///
    /// # Safety
    /// `ptr` is a live ptr.
    pub unsafe fn data(&self, ptr: &Bptr) -> *mut u8 {
        if ptr.len == 0 || ptr.raw.is_null() {
            core::ptr::null_mut()
        } else {
            unsafe { (self.ptr_cstr)(ptr) }
        }
    }

    /// `ptr(const ptr&, 0, len)`: a retained slice of `source`.
    ///
    /// # Safety
    /// `len` is within `source.len`; the result owns one reference.
    pub unsafe fn slice(&self, source: &Bptr, len: u32) -> Bptr {
        let mut ptr = Bptr::default();
        unsafe { (self.ptr_slice)(&mut ptr, source, 0, len) };
        ptr
    }

    /// Drop one reference of `ptr` and null it.
    ///
    /// # Safety
    /// `ptr` owns one reference to its raw.
    pub unsafe fn release(&self, ptr: &mut Bptr) {
        unsafe { (self.ptr_release)(ptr) };
    }

    /// Append `ptr` to `list` by move; the source is cleared.
    ///
    /// # Safety
    /// `list` is a live list; `ptr` is a live ptr.
    pub unsafe fn append_move(&self, list: *mut Blist, ptr: &mut Bptr) {
        unsafe { (self.list_append_move)(list, ptr) };
    }

    /// Swap the contents of two lists (section 8 clear idiom).
    ///
    /// # Safety
    /// Both arguments are live lists.
    pub unsafe fn swap(&self, a: *mut Blist, b: *mut Blist) {
        unsafe { (self.list_swap)(a, b) };
    }

    /// `const_iterator::copy_all(list&)`: copy the iterator's remaining bytes
    /// into `out` without moving the iterator.
    ///
    /// # Safety
    /// `iterator` is a live `list::iterator_impl<true>` (32 bytes); `out` is a
    /// live list.
    pub unsafe fn copy_all(&self, iterator: *mut c_void, out: *mut Blist) {
        unsafe { (self.iter_copy_all)(iterator, out) };
    }

    /// `const_iterator::operator+=(unsigned)`: advance the iterator by `len`
    /// bytes.
    ///
    /// # Safety
    /// `iterator` is a live `list::iterator_impl<true>` and `len` does not pass
    /// its end.
    pub unsafe fn advance(&self, iterator: *mut c_void, len: u32) {
        unsafe { (self.iter_advance)(iterator, len) };
    }
}

/// Construct an empty list in place: head and tail are the list's own root
/// sentinel, the carriage is the exported `always_empty_bptr` (section 8).
///
/// # Safety
/// `list` is writable, 8-aligned storage of 32 bytes that does not move while
/// the list lives.
pub unsafe fn construct_empty(fns: &BufferFns, list: *mut Blist) {
    unsafe {
        (*list).head = list.cast::<Bnode>();
        (*list).tail = list.cast::<Bnode>();
        (*list).carriage = fns.empty_bptr as *mut Bnode;
        (*list).len = 0;
        (*list).num = 0;
    }
}

/// Destroy one temporary list (section 8; mirrors the inline destructor,
/// spec 273a): `dispose_if_hypercombined` per node, which releases the
/// embedded ptr of a hypercombined node itself; a non-hypercombined node
/// returns false, so release its ptr and free it with the global sized
/// `operator delete(node, 24)`.
///
/// # Safety
/// `list` is a live list; its nodes were not handed to any other list.
pub unsafe fn destroy_list(fns: &BufferFns, list: *mut Blist) {
    unsafe {
        let root = list.cast::<Bnode>();
        let mut node = (*list).head;
        while !node.is_null() && node != root {
            let next = (*node).next;
            let hypercombined = (fns.node_dispose)(node);
            if !hypercombined {
                fns.release(&mut (*node).ptr);
                gnucxx::gnu_delete(node.cast::<c_void>(), core::mem::size_of::<Bnode>());
            }
            node = next;
        }
    }
}

/// Clear the contents of `list` (section 8 clear idiom): swap with an empty
/// local list and destroy the old nodes. The empty local list's carriage is
/// the exported `always_empty_bptr`, which is never destroyed.
///
/// # Safety
/// `list` is a live list; after the call its contents are empty.
pub unsafe fn clear(fns: &BufferFns, list: *mut Blist) {
    unsafe {
        let mut local = Blist::default();
        construct_empty(fns, &mut local);
        fns.swap(list, &mut local);
        destroy_list(fns, &mut local);
    }
}

/// Replace `bl`'s contents with a retained `len`-byte slice of `fresh` and
/// release the original `fresh` reference (spec section 8 output fill, the
/// zero-copy single-bufferptr path shared by the synchronous and aio reads).
///
/// # Safety
/// `len` is within `fresh.len`; `bl` is a live list.
pub unsafe fn replace_with_slice(fns: &BufferFns, bl: *mut Blist, fresh: &mut Bptr, len: u32) {
    let mut trimmed = unsafe { fns.slice(fresh, len) };
    unsafe { fns.release(fresh) };
    unsafe { clear(fns, bl) };
    unsafe { fns.append_move(bl, &mut trimmed) };
}

/// Replace `bl`'s contents with `len` bytes of `data`, split into u32-sized
/// bufferptrs (the multi-segment path for reads beyond one bufferptr; the same
/// observable contents, spec section 8).
///
/// # Safety
/// `data` is valid for `len` bytes until the call returns; `bl` is a live
/// list.
pub unsafe fn replace_from_contiguous(
    fns: &BufferFns,
    bl: *mut Blist,
    data: *const u8,
    len: usize,
) {
    unsafe { clear(fns, bl) };
    let mut cursor = 0usize;
    while cursor < len {
        let chunk = (len - cursor).min(u32::MAX as usize);
        let mut ptr = unsafe { fns.fresh_ptr(chunk as u32) };
        unsafe { core::ptr::copy_nonoverlapping(data.add(cursor), fns.data(&ptr), chunk) };
        cursor += chunk;
        unsafe { fns.append_move(bl, &mut ptr) };
    }
}

/// References to a caller's bufferlist segments retained until completion:
/// one `ptr(const ptr&)` copy per used segment (refcount only, no payload
/// copy), so the caller may mutate or destroy its list after submit. The
/// completion finisher holds one of these per input list; releasing on drop
/// also covers a completion dropped before its finisher runs (submit refused).
#[derive(Debug)]
pub struct Retained {
    fns: BufferFns,
    ptrs: Vec<Bptr>,
}

// SAFETY: each `Bptr` owns one reference to a raw buffer whose refcount is
// atomic (the librados `buffer::raw`); the raw pointer is only an address
// handed back to `ptr::release` at completion, never dereferenced here. A
// `Retained` can therefore move to the completion thread and release there.
unsafe impl Send for Retained {}

impl Retained {
    pub fn new(fns: BufferFns) -> Self {
        Self {
            fns,
            ptrs: Vec::new(),
        }
    }

    pub fn push(&mut self, ptr: Bptr) {
        self.ptrs.push(ptr);
    }

    /// Release every retained reference now (idempotent: clears the list).
    ///
    /// # Safety
    /// Every held `Bptr` owns one reference.
    pub unsafe fn release(&mut self) {
        for ptr in &mut self.ptrs {
            unsafe { self.fns.release(ptr) };
        }
        self.ptrs.clear();
    }

    /// Hand the retained references out, transferring the release obligation
    /// to the caller (the read finisher passes the fresh bufferptr on).
    pub fn into_ptrs(mut self) -> Vec<Bptr> {
        std::mem::take(&mut self.ptrs)
    }
}

impl Drop for Retained {
    fn drop(&mut self) {
        unsafe { self.release() };
    }
}

// SAFETY: a live list is moved by value. The 32 bytes and the whole node chain
// travel to `dst`; only the root sentinel is retargeted, because the nodes and
// the carriage either live outside the list (heap nodes, `always_empty_bptr`)
// or keep their address. A list whose head is its own root is empty, so its
// head and tail become the destination's root; every other list ends in a node
// whose `next` is the source root, which becomes the destination root. No node
// is allocated, no buffer reference is taken or released and no byte is
// copied, so `src` is dead and needs no destructor (the contract in
// `gnucxx::GnuElement`).
unsafe impl gnucxx::GnuElement for Blist {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            core::ptr::copy_nonoverlapping(src, dst, 1);
            let src_root = src.cast::<Bnode>();
            let dst_root = dst.cast::<Bnode>();
            if (*dst).head == src_root {
                (*dst).head = dst_root;
                (*dst).tail = dst_root;
            } else if !(*dst).tail.is_null() {
                (*(*dst).tail).next = dst_root;
            }
        }
    }

    unsafe fn destroy(this: *mut Self) {
        if let Some(fns) = fns() {
            unsafe { destroy_list(fns, this) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnucxx::{GnuElement, GnuVector};
    use std::cell::Cell;

    /// A fake `buffer::raw`: the only state the test needs is its reference
    /// count, which the list's nodes hold one of each, exactly like librados.
    struct FakeRaw {
        refs: Cell<u32>,
    }

    /// The roots and nodes the test allocated, to be freed after the asserts.
    struct Fixture {
        nodes: Vec<*mut Bnode>,
        raws: Vec<*mut FakeRaw>,
    }

    /// Construct the empty-list sentinel in place (`head == tail == self`).
    fn construct_sentinel(bl: *mut Blist) {
        unsafe {
            (*bl).head = bl.cast::<Bnode>();
            (*bl).tail = bl.cast::<Bnode>();
            (*bl).carriage = core::ptr::null_mut();
            (*bl).len = 0;
            (*bl).num = 0;
        }
    }

    /// Build a live list of `count` 3-byte nodes in `bl`, each node holding one
    /// reference on its own fake raw; the chain ends in `bl`'s root sentinel.
    fn build_list(bl: *mut Blist, count: usize) -> Fixture {
        let mut fixture = Fixture {
            nodes: Vec::new(),
            raws: Vec::new(),
        };
        for _ in 0..count {
            let raw = Box::into_raw(Box::new(FakeRaw { refs: Cell::new(1) }));
            let node = Box::into_raw(Box::new(Bnode {
                next: core::ptr::null_mut(),
                ptr: Bptr {
                    raw: raw.cast(),
                    off: 0,
                    len: 3,
                },
            }));
            fixture.raws.push(raw);
            fixture.nodes.push(node);
        }
        unsafe {
            (*bl).carriage = core::ptr::null_mut();
            (*bl).len = 3 * count as u32;
            (*bl).num = count as u32;
            if count == 0 {
                (*bl).head = bl.cast::<Bnode>();
                (*bl).tail = bl.cast::<Bnode>();
            } else {
                for pair in fixture.nodes.windows(2) {
                    (*pair[0]).next = pair[1];
                }
                (*fixture.nodes[count - 1]).next = bl.cast::<Bnode>();
                (*bl).head = fixture.nodes[0];
                (*bl).tail = fixture.nodes[count - 1];
            }
        }
        fixture
    }

    fn free_fixture(fixture: &Fixture) {
        for node in &fixture.nodes {
            unsafe { drop(Box::from_raw(*node)) };
        }
        for raw in &fixture.raws {
            unsafe { drop(Box::from_raw(*raw)) };
        }
    }

    /// The mirrors are the pinned layouts (section 4): 32/24/16 bytes with
    /// the field offsets of doc/spec/rados-client/206.
    #[test]
    fn layout_matches_the_pinned_buffer_abi() {
        assert_eq!(core::mem::size_of::<Blist>(), 32);
        assert_eq!(core::mem::size_of::<Bnode>(), 24);
        assert_eq!(core::mem::size_of::<Bptr>(), 16);
        assert_eq!(core::mem::offset_of!(Blist, len), 24);
        assert_eq!(core::mem::offset_of!(Blist, num), 28);
        assert_eq!(core::mem::offset_of!(Bnode, ptr), 8);
        assert_eq!(core::mem::offset_of!(Bptr, off), 8);
        assert_eq!(core::mem::offset_of!(Bptr, len), 12);
    }

    /// An empty list is the root sentinel: head and tail point at the list
    /// itself, the counters are zero. `length` reads `_len` directly.
    #[test]
    fn empty_list_reads_zero_length() {
        let list = fns();
        let mut storage = [0u64; 4];
        let bl = storage.as_mut_ptr().cast::<Blist>();
        unsafe {
            (*bl).head = bl.cast::<Bnode>();
            (*bl).tail = bl.cast::<Bnode>();
            (*bl).carriage = core::ptr::null_mut();
            (*bl).len = 0;
            (*bl).num = 0;
        }
        assert!(list.is_none() || unsafe { list.unwrap().length(bl) } == 0);
        assert_eq!(unsafe { (*bl).len }, 0);
        // A null list has no length and no segments.
        assert!(
            list.is_none() || unsafe { list.unwrap().segments(core::ptr::null(), 16) }.is_empty()
        );
    }

    /// `GnuElement::relocate` moves the value: the node chain, the counters and
    /// the buffer references travel to the destination and only the root
    /// sentinel is retargeted. `GnuVector::remove` relocates the tail down over
    /// the erased element, so a list that rebuilds itself node by node would
    /// show up as different node addresses and raised reference counts.
    #[test]
    fn relocate_moves_nodes_and_references_through_vector_remove() {
        let mut vector_storage = [0u64; 3];
        let vector = vector_storage.as_mut_ptr().cast::<GnuVector<Blist>>();
        let mut moved = Fixture {
            nodes: Vec::new(),
            raws: Vec::new(),
        };
        unsafe {
            GnuVector::construct(vector);
            // Element 0 is an empty list (the vector only destroys its
            // sentinel when it erases it); element 1 is the two-node list.
            GnuVector::push_with(vector, construct_sentinel);
            GnuVector::push_with(vector, |slot| moved = build_list(slot, 2));
            GnuVector::remove(vector, 0);

            assert_eq!(GnuVector::len(vector), 1);
            let list = GnuVector::get(vector, 0);
            assert_eq!((*list).head, moved.nodes[0]);
            assert_eq!((*list).tail, moved.nodes[1]);
            assert_eq!((*moved.nodes[0]).next, moved.nodes[1]);
            // The moved chain now ends in the destination's own root.
            assert_eq!((*moved.nodes[1]).next, list.cast::<Bnode>());
            assert_eq!((*list).num, 2);
            assert_eq!((*list).len, 6);
            for raw in &moved.raws {
                assert_eq!((**raw).refs.get(), 1, "a relocation took a reference");
            }
            GnuVector::destroy(vector);
        }
        free_fixture(&moved);
    }

    /// The move also retargets the sentinel of an empty list, and leaves a
    /// default-constructed (all-null) list alone instead of dereferencing a
    /// null tail.
    #[test]
    fn relocate_retargets_the_sentinel_of_an_empty_list() {
        let mut source = [0u64; 4];
        let mut target = [0u64; 4];
        let src = source.as_mut_ptr().cast::<Blist>();
        let dst = target.as_mut_ptr().cast::<Blist>();
        unsafe {
            construct_sentinel(src);
            Blist::relocate(dst, src);
            assert_eq!((*dst).head, dst.cast::<Bnode>());
            assert_eq!((*dst).tail, dst.cast::<Bnode>());

            let mut empty = Blist::default();
            Blist::relocate(dst, &mut empty);
            assert!((*dst).head.is_null());
            assert!((*dst).tail.is_null());
            assert_eq!((*dst).num, 0);
        }
    }
}
