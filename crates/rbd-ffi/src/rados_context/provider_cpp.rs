// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! GNU LP64 provider-owned IoCtx/string lifetime shared by metadata adapters.
//!
//! Foreign boundary (doc/adr/0745-rbd-provider-foreign-boundary.md): these are
//! GNU C++ ABI entry points, so they are called as `C-unwind`. An allocation
//! exception (`std::bad_alloc`) unwinds through these frames with every
//! provider object that finished construction destroyed exactly once, and then
//! terminates at the nearest containment point (a provider callback's
//! `catch_unwind` or the public C export) with a loud message. That is the
//! provider's fatal public-C boundary policy: it is never converted into a
//! fabricated successful/empty metadata reply.
//!
//! A guard arms only after its provider constructor returned. Unwinding out of
//! a constructor must not run the destructor of an object that was never
//! constructed.

use super::Symbols;
use rustyrados::diag;
use std::{
    ffi::{CStr, c_char, c_void},
    mem::MaybeUninit,
    ptr,
};
#[repr(C, align(8))]
pub(super) struct StringStorage([MaybeUninit<u8>; 32]);
type IoInit = unsafe extern "C-unwind" fn(*mut *mut c_void);
type IoFrom = unsafe extern "C-unwind" fn(*mut c_void, *mut *mut c_void);
type StringInit = unsafe extern "C-unwind" fn(*mut StringStorage);
type StringAssign =
    unsafe extern "C-unwind" fn(*mut StringStorage, *const c_char, usize) -> *mut StringStorage;
pub(super) type Delete = unsafe extern "C-unwind" fn(*mut c_void);

pub(super) struct OwnedIo {
    pub(super) raw: *mut c_void,
    /// `Some` only after the provider constructor returned; a niche keeps the
    /// guard the size of the bare destructor pointer.
    destroy: Option<IoInit>,
}
impl Drop for OwnedIo {
    fn drop(&mut self) {
        if let Some(destroy) = self.destroy {
            unsafe { destroy(&mut self.raw) };
        }
    }
}
pub(super) struct OwnedString {
    pub(super) raw: Box<StringStorage>,
    /// `Some` only after the provider constructor returned.
    destroy: Option<StringInit>,
}
impl Drop for OwnedString {
    fn drop(&mut self) {
        if let Some(destroy) = self.destroy {
            unsafe { destroy(&mut *self.raw) };
        }
    }
}

/// Resolve on the consumer's already loaded provider/runtime.
pub(super) fn load(name: &[u8]) -> Result<*mut c_void, i32> {
    unsafe { Symbols.get::<*mut c_void>(name) }.map_err(|_| -libc::EOPNOTSUPP)
}

/// Resolve destruction before constructing any provider-owned values.
pub(super) struct Request {
    pub(super) context: OwnedIo,
    pub(super) name: OwnedString,
    pub(super) delete: Delete,
}

#[derive(Clone, Copy)]
pub(super) struct RequestFns {
    init: IoInit,
    from: IoFrom,
    destroy: IoInit,
    string_init: StringInit,
    string_destroy: StringInit,
    assign: StringAssign,
    delete: Delete,
}

impl Request {
    pub(super) fn new(io: *mut c_void, object: &CStr) -> Result<Self, i32> {
        Ok(unsafe { RequestFns::resolve(load)?.create(io, object) })
    }
}

impl RequestFns {
    /// Resolve every ABI function before constructing any provider values.
    pub(super) fn resolve(load: impl Fn(&[u8]) -> Result<*mut c_void, i32>) -> Result<Self, i32> {
        let init: IoInit =
            unsafe { std::mem::transmute(load(b"_ZN8librados7v14_2_05IoCtxC1Ev\0")?) };
        let from: IoFrom = unsafe {
            std::mem::transmute(load(
                b"_ZN8librados7v14_2_05IoCtx18from_rados_ioctx_tEPvRS1_\0",
            )?)
        };
        let destroy: IoInit =
            unsafe { std::mem::transmute(load(b"_ZN8librados7v14_2_05IoCtxD1Ev\0")?) };
        let string_init: StringInit = unsafe {
            std::mem::transmute(load(
                b"_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC1Ev\0",
            )?)
        };
        let string_destroy: StringInit = unsafe {
            std::mem::transmute(load(
                b"_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED1Ev\0",
            )?)
        };
        let assign: StringAssign = unsafe {
            std::mem::transmute(load(
                b"_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6assignEPKcm\0",
            )?)
        };
        let delete: Delete = unsafe { std::mem::transmute(load(b"_ZdlPv\0")?) };
        Ok(Self {
            init,
            from,
            destroy,
            string_init,
            string_destroy,
            assign,
            delete,
        })
    }

    /// Construct an owned request from an already resolved provider ABI.
    ///
    /// # Safety
    /// `io` is a live `rados_ioctx_t` of the loaded provider. A provider
    /// exception leaves every constructed object destroyed exactly once and
    /// the request unconstructed.
    pub(super) unsafe fn create(self, io: *mut c_void, object: &CStr) -> Request {
        let mut context = OwnedIo {
            raw: ptr::null_mut(),
            destroy: None,
        };
        unsafe {
            (self.init)(&mut context.raw);
            context.destroy = Some(self.destroy);
            (self.from)(io, &mut context.raw);
        }
        let mut name = OwnedString {
            raw: Box::new(StringStorage([MaybeUninit::uninit(); 32])),
            destroy: None,
        };
        unsafe {
            (self.string_init)(&mut *name.raw);
            name.destroy = Some(self.string_destroy);
            (self.assign)(&mut *name.raw, object.as_ptr(), object.to_bytes().len());
        }
        Request {
            context,
            name,
            delete: self.delete,
        }
    }
}

/// One provider `ceph::buffer::ptr`: a shared raw block plus a window.
#[repr(C)]
pub(super) struct BufferPtr {
    pub(super) raw: *mut c_void,
    pub(super) offset: u32,
    pub(super) length: u32,
}

/// One provider `ceph::buffer::ptr_node`: an intrusive list node.
#[repr(C)]
pub(super) struct BufferNode {
    pub(super) next: *mut BufferNode,
    pub(super) value: BufferPtr,
}

/// One provider `ceph::buffer::list`: intrusive nodes between sentinels.
#[repr(C)]
pub(super) struct BufferList {
    pub(super) head: *mut BufferNode,
    pub(super) tail: *mut BufferNode,
    pub(super) carriage: *mut BufferNode,
    pub(super) length: u32,
    pub(super) count: u32,
}

const _: () = {
    assert!(std::mem::size_of::<BufferNode>() == 24);
    assert!(std::mem::size_of::<BufferList>() == 32);
};

pub(super) type Dispose = unsafe extern "C-unwind" fn(*mut BufferNode) -> bool;
pub(super) type Release = unsafe extern "C-unwind" fn(*mut BufferPtr);

/// A provider-owned `ceph::buffer::list` whose nodes are released with the
/// owning provider's destructor symbols. The provider may empty it inline;
/// whatever is left is released here.
pub(super) struct BufferOwner {
    pub(super) list: Box<BufferList>,
    dispose: Dispose,
    release: Release,
    delete: Delete,
}

impl BufferOwner {
    pub(super) fn new(
        empty: *mut BufferNode,
        dispose: Dispose,
        release: Release,
        delete: Delete,
    ) -> Self {
        let mut list = Box::new(BufferList {
            head: ptr::null_mut(),
            tail: ptr::null_mut(),
            carriage: empty,
            length: 0,
            count: 0,
        });
        let head = ptr::from_mut(&mut *list).cast::<BufferNode>();
        list.head = head;
        list.tail = head;
        Self {
            list,
            dispose,
            release,
            delete,
        }
    }

    /// Check all links before any node is released or passed to `c_str`.
    /// A cycle cannot reach the sentinel again in a singly linked list.
    pub(super) fn validate_links(&mut self) -> Result<(), i32> {
        let head = ptr::from_mut(&mut *self.list).cast::<BufferNode>();
        let mut node = self.list.head;
        let mut tail = head;
        let mut bytes = 0u64;
        for _ in 0..self.list.count {
            if node.is_null() || node == head {
                return Err(-libc::EIO);
            }
            tail = node;
            bytes = bytes
                .checked_add(unsafe { u64::from((*node).value.length) })
                .ok_or(-libc::EIO)?;
            node = unsafe { (*node).next };
        }
        if node != head || self.list.tail != tail || bytes != u64::from(self.list.length) {
            return Err(-libc::EIO);
        }
        Ok(())
    }
}

impl Drop for BufferOwner {
    fn drop(&mut self) {
        if self.validate_links().is_err() {
            diag!("WARNING malformed provider buffer links; cannot safely release nodes");
            return;
        }
        let mut node = self.list.head;
        for _ in 0..self.list.count {
            let next = unsafe { (*node).next };
            if !unsafe { (self.dispose)(node) } {
                unsafe {
                    (self.release)(ptr::addr_of_mut!((*node).value));
                    (self.delete)(node.cast());
                }
            }
            node = next;
        }
    }
}

#[cfg(feature = "experimental-write")]
type TmapUpdate =
    unsafe extern "C-unwind" fn(*const *mut c_void, *const StringStorage, *mut BufferList) -> i32;
#[cfg(feature = "experimental-write")]
type ListAppend = unsafe extern "C-unwind" fn(*mut BufferList, *const c_char, u32);

/// Provider TMAPUP entry points. librbd updates `rbd_directory` through the
/// C++ `IoCtx::tmap_update`; the C `rados_tmap_update` default answers
/// `-EOPNOTSUPP` in the pinned release, so it is never used.
#[cfg(feature = "experimental-write")]
pub(super) struct TmapUpdateFns {
    call: TmapUpdate,
    append: ListAppend,
    empty: usize,
    dispose: Dispose,
    release: Release,
    request: RequestFns,
}

#[cfg(feature = "experimental-write")]
impl TmapUpdateFns {
    pub(super) fn resolve(load: impl Fn(&[u8]) -> Result<*mut c_void, i32>) -> Result<Self, i32> {
        let call: TmapUpdate = unsafe {
            std::mem::transmute(load(
                b"_ZN8librados7v14_2_05IoCtx11tmap_updateERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEERN4ceph6buffer7v15_2_04listE\0",
            )?)
        };
        let append: ListAppend =
            unsafe { std::mem::transmute(load(b"_ZN4ceph6buffer7v15_2_04list6appendEPKcj\0")?) };
        let empty = load(b"_ZN4ceph6buffer7v15_2_04list17always_empty_bptrE\0")? as usize;
        let dispose: Dispose = unsafe {
            std::mem::transmute(load(
                b"_ZN4ceph6buffer7v15_2_08ptr_node24dispose_if_hypercombinedEPS2_\0",
            )?)
        };
        let release: Release =
            unsafe { std::mem::transmute(load(b"_ZN4ceph6buffer7v15_2_03ptr7releaseEv\0")?) };
        Ok(Self {
            call,
            append,
            empty,
            dispose,
            release,
            request: RequestFns::resolve(load)?,
        })
    }

    /// Apply one TMAPUP command stream to `object` in a single atomic op.
    pub(super) fn apply(&self, io: *mut c_void, object: &CStr, commands: &[u8]) -> i32 {
        let Ok(length) = u32::try_from(commands.len()) else {
            return -libc::E2BIG;
        };
        let request = unsafe { self.request.create(io, object) };
        let mut buffer = BufferOwner::new(
            self.empty as *mut BufferNode,
            self.dispose,
            self.release,
            request.delete,
        );
        unsafe {
            (self.append)(
                &mut *buffer.list,
                commands.as_ptr().cast::<c_char>(),
                length,
            );
            (self.call)(&request.context.raw, &*request.name.raw, &mut *buffer.list)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::provider_shim;
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    /// Child half of the allocation tests: `RBD_PROVIDER_SHIM_MODE` selects
    /// where the provider throws, and the parent asserts the process outcome.
    #[test]
    fn provider_boundary_child() {
        let Ok(mode) = std::env::var(provider_shim::MODE_ENV) else {
            return;
        };
        let shim = provider_shim::Shim::load(&mode);
        // Resolve on the shim's own handle: a real libstdc++ also exports the
        // string symbols and must not answer this test.
        let fns = RequestFns::resolve(|name| shim.resolve(name)).expect("shim ABI");
        let request = unsafe { fns.create(ptr::dangling_mut::<c_void>(), c"rbd_header.0102") };
        panic!(
            "the throwing provider returned a request (context={:?})",
            request.context.raw
        );
    }

    fn assert_aborted(output: &std::process::Output, mode: &str) {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            None,
            "child ({mode}) exited normally instead of aborting: {stderr}"
        );
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGABRT),
            "child ({mode}) did not abort: {stderr}"
        );
        assert!(
            stderr.contains("fatal runtime error"),
            "child ({mode}) aborted without the documented message: {stderr}"
        );
    }

    /// A provider constructor exception is fatal (the provider's public-C
    /// boundary policy) and must not run the destructor of the object whose
    /// construction did not finish.
    #[test]
    fn provider_constructor_exception_never_destroys_an_unconstructed_object() {
        let output = provider_shim::run_child("provider_boundary_child", "ctor");
        assert_aborted(&output, "ctor");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("SHIM iocx-destroyed"),
            "the constructed IoCtx was not destroyed during unwinding: {stderr}"
        );
        assert!(
            !stderr.contains("UNCONSTRUCTED-STRING-DESTROYED"),
            "the string destructor ran on an unconstructed object: {stderr}"
        );
    }

    /// A provider assignment exception destroys every object that finished
    /// construction exactly once, then terminates the process.
    #[test]
    fn provider_assignment_exception_destroys_constructed_objects_once() {
        let output = provider_shim::run_child("provider_boundary_child", "assign");
        assert_aborted(&output, "assign");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("SHIM iocx-destroyed") && stderr.contains("SHIM string-destroyed"),
            "a constructed provider object leaked during unwinding: {stderr}"
        );
        assert!(
            !stderr.contains("UNCONSTRUCTED-STRING-DESTROYED"),
            "the string destructor ran twice or on an unconstructed object: {stderr}"
        );
    }
}
