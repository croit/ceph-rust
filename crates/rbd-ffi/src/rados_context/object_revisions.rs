// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Physical child-object revisions from the consumer's provider.

use super::RadosContextPair;
use opwire::ObjListSnapResponse;
use std::ffi::CStr;

#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
mod gnu {
    use super::super::provider_cpp::{Delete, Request, StringStorage, load};
    use super::*;
    use rustyrados::diag;
    use std::{
        ffi::{c_char, c_void},
        ptr,
    };

    type PrivateList =
        unsafe extern "C" fn(*mut c_void, *const c_char, *mut *mut c_char, *mut usize) -> i32;
    type BufferFree = unsafe extern "C" fn(*mut c_char);

    struct PrivateBuffer {
        data: *mut c_char,
        free: BufferFree,
    }

    impl Drop for PrivateBuffer {
        fn drop(&mut self) {
            unsafe { (self.free)(self.data) };
        }
    }

    fn decode_private(bytes: &[u8]) -> Result<ObjListSnapResponse, i32> {
        denc::from_slice(bytes).map_err(|_| -libc::EIO)
    }

    fn private_query(io: *mut c_void, object: &CStr) -> Result<Option<ObjListSnapResponse>, i32> {
        use super::super::sparse_read::{ProviderScope, same_provider};
        let Ok(read) = load(b"rados_read\0") else {
            return Ok(None);
        };
        let Ok(scope) = ProviderScope::from_symbol(read) else {
            return Ok(None);
        };
        let Ok(list) = scope.load(b"rustyrados_list_object_revisions\0") else {
            return Ok(None);
        };
        if !same_provider(list, read) {
            return Ok(None);
        }
        let free = scope.load(b"rados_buffer_free\0")?;
        if !same_provider(free, read) {
            return Err(-libc::EOPNOTSUPP);
        }
        let list: PrivateList = unsafe { std::mem::transmute(list) };
        let free: BufferFree = unsafe { std::mem::transmute(free) };
        let mut buffer = PrivateBuffer {
            data: ptr::null_mut(),
            free,
        };
        let mut length = 0;
        let status = unsafe { list(io, object.as_ptr(), &mut buffer.data, &mut length) };
        if status < 0 {
            return Err(status);
        }
        if buffer.data.is_null() || length > isize::MAX as usize {
            return Err(-libc::EIO);
        }
        let bytes = unsafe { std::slice::from_raw_parts(buffer.data.cast::<u8>(), length) };
        decode_private(bytes).map(Some)
    }

    #[repr(C)]
    struct Vector<T> {
        begin: *mut T,
        end: *mut T,
        capacity_end: *mut T,
    }
    impl<T> Vector<T> {
        const fn empty() -> Self {
            Self {
                begin: ptr::null_mut(),
                end: ptr::null_mut(),
                capacity_end: ptr::null_mut(),
            }
        }

        fn length(&self) -> Result<usize, i32> {
            if self.begin.is_null() {
                return if self.end.is_null() && self.capacity_end.is_null() {
                    Ok(0)
                } else {
                    Err(-libc::EIO)
                };
            }
            let begin = self.begin as usize;
            let end = self.end as usize;
            let capacity_end = self.capacity_end as usize;
            let size = size_of::<T>();
            if size == 0
                || !begin.is_multiple_of(align_of::<T>())
                || end < begin
                || capacity_end < end
                || capacity_end - begin > isize::MAX as usize
                || !(end - begin).is_multiple_of(size)
                || !(capacity_end - begin).is_multiple_of(size)
            {
                return Err(-libc::EIO);
            }
            Ok((end - begin) / size)
        }

        /// The provider owns the allocation described by a valid vector header.
        unsafe fn slice(&self) -> Result<&[T], i32> {
            let length = self.length()?;
            if length == 0 {
                return Ok(&[]);
            }
            Ok(unsafe { std::slice::from_raw_parts(self.begin, length) })
        }

        unsafe fn release(&mut self, delete: Delete) {
            if self.length().is_err() {
                // Invalid foreign addresses cannot safely be handed to delete.
                diag!("WARNING malformed provider LIST_SNAPS vector; cannot release allocation");
            } else if !self.begin.is_null() {
                unsafe { delete(self.begin.cast()) };
            }
            *self = Self::empty();
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Pair {
        offset: u64,
        length: u64,
    }
    #[repr(C)]
    struct Clone {
        id: u64,
        snapshots: Vector<u64>,
        overlap: Vector<Pair>,
        size: u64,
    }
    #[repr(C)]
    struct SnapSet {
        clones: Vector<Clone>,
        sequence: u64,
    }
    struct OwnedSnapSet {
        raw: SnapSet,
        delete: Delete,
    }
    impl Drop for OwnedSnapSet {
        fn drop(&mut self) {
            match self.raw.clones.length() {
                Ok(count) => {
                    for index in 0..count {
                        let clone = unsafe { &mut *self.raw.clones.begin.add(index) };
                        unsafe {
                            clone.snapshots.release(self.delete);
                            clone.overlap.release(self.delete);
                        }
                    }
                    unsafe { self.raw.clones.release(self.delete) };
                }
                Err(_) => diag!(
                    "WARNING malformed provider LIST_SNAPS clone vector; cannot release allocations"
                ),
            }
        }
    }

    const _: () = {
        assert!(size_of::<Vector<u64>>() == 24);
        assert!(size_of::<Clone>() == 64);
        assert!(std::mem::offset_of!(Clone, snapshots) == 8);
        assert!(std::mem::offset_of!(Clone, overlap) == 32);
        assert!(std::mem::offset_of!(Clone, size) == 56);
        assert!(size_of::<SnapSet>() == 32);
        assert!(std::mem::offset_of!(SnapSet, sequence) == 24);
    };
    type ListSnaps =
        unsafe extern "C-unwind" fn(*const *mut c_void, *const StringStorage, *mut SnapSet) -> i32;

    pub(super) fn query(io: *mut c_void, object: &CStr) -> Result<ObjListSnapResponse, i32> {
        if let Some(revisions) = private_query(io, object)? {
            return Ok(revisions);
        }
        let query: ListSnaps = unsafe {
            std::mem::transmute(load(b"_ZN8librados7v14_2_05IoCtx10list_snapsERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPNS_10snap_set_tE\0")?)
        };
        let request = Request::new(io, object)?;
        let mut output = OwnedSnapSet {
            raw: SnapSet {
                clones: Vector::empty(),
                sequence: 0,
            },
            delete: request.delete,
        };
        let status = unsafe { query(&request.context.raw, &*request.name.raw, &mut output.raw) };
        if status < 0 {
            return Err(status);
        }
        let clones = unsafe { output.raw.clones.slice() }?;
        let mut result = ObjListSnapResponse {
            clones: Vec::new(),
            seq: output.raw.sequence,
        };
        result
            .clones
            .try_reserve_exact(clones.len())
            .map_err(|_| -libc::ENOMEM)?;
        for clone in clones {
            let snapshots = unsafe { clone.snapshots.slice() }?;
            let overlap = unsafe { clone.overlap.slice() }?;
            let mut copied = opwire::CloneInfo {
                cloneid: clone.id,
                snaps: Vec::new(),
                overlap: Vec::new(),
                size: clone.size,
            };
            copied
                .snaps
                .try_reserve_exact(snapshots.len())
                .map_err(|_| -libc::ENOMEM)?;
            copied.snaps.extend_from_slice(snapshots);
            copied
                .overlap
                .try_reserve_exact(overlap.len())
                .map_err(|_| -libc::ENOMEM)?;
            copied
                .overlap
                .extend(overlap.iter().map(|pair| (pair.offset, pair.length)));
            result.clones.push(copied);
        }
        Ok(result)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use denc::Encode;

        #[test]
        fn private_revision_reply_preserves_physical_history() {
            let expected = ObjListSnapResponse {
                clones: vec![opwire::CloneInfo {
                    cloneid: 9,
                    snaps: vec![7, 9],
                    overlap: vec![(1024, 512)],
                    size: 4096,
                }],
                seq: 11,
            };
            assert_eq!(
                decode_private(&expected.encode_to_vec().unwrap()),
                Ok(expected)
            );
            assert_eq!(decode_private(b"bad"), Err(-libc::EIO));
        }

        #[test]
        fn foreign_vector_headers_validate_before_memory_access() {
            assert_eq!(Vector::<u64>::empty().length(), Ok(0));
            let mut values = [3u64, 7, 11];
            let begin = values.as_mut_ptr();
            let mut vector = Vector {
                begin,
                end: unsafe { begin.add(2) },
                capacity_end: unsafe { begin.add(3) },
            };
            assert_eq!(unsafe { vector.slice() }.unwrap(), &[3, 7]);
            vector.capacity_end = begin;
            assert_eq!(vector.length(), Err(-libc::EIO));
            vector.capacity_end = unsafe { begin.add(3) };
            vector.end = begin.cast::<u8>().wrapping_add(1).cast();
            assert_eq!(vector.length(), Err(-libc::EIO));
            vector.begin = ptr::null_mut();
            assert_eq!(vector.length(), Err(-libc::EIO));
        }
    }
}

impl RadosContextPair {
    /// Fill one selected-revision map from physical CHILD versions. The caller
    /// owns an independent DATA ioctx selected at SNAPDIR throughout the scan.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn scan_object_map(
        &self,
        layout: &rustyrbd::ImageLayout,
        plan: &rustyrbd::ObjectMapRebuild,
        map: &mut rustyrbd::LoadedObjectMap,
        mut validate: impl FnMut() -> Result<(), crate::rados_context::WritePermitError>,
        mut progress: impl FnMut(u64, u64) -> i32,
    ) -> Result<(), crate::rados_context::WritePermitError> {
        use crate::rados_context::WritePermitError;
        if map.object_count() != layout.object_count() {
            return Err(WritePermitError::Status(-libc::EINVAL));
        }
        let count = map.object_count();
        let mut name = Vec::new();
        for number in 0..count {
            validate()?;
            layout.write_object_name(number, &mut name);
            let name = std::ffi::CString::new(name.as_slice())
                .map_err(|_| WritePermitError::Status(-libc::EIO))?;
            let revisions = match self.list_data_object_revisions(&name) {
                Ok(revisions) => revisions,
                Err(status) if status == -libc::ENOENT => ObjListSnapResponse::default(),
                Err(status) => return Err(WritePermitError::Status(status)),
            };
            validate()?;
            let state = plan
                .state(&revisions)
                .map_err(super::map_decode_errno)
                .map_err(WritePermitError::Status)?;
            map.note_confirmed_state(number, state)
                .map_err(super::map_decode_errno)
                .map_err(WritePermitError::Status)?;
            validate()?;
            let status = progress(number, count);
            if status < 0 {
                return Err(WritePermitError::Status(status));
            }
            validate()?;
        }
        Ok(())
    }

    /// Enumerate physical revisions using this independent SNAPDIR data pair.
    /// Callers create one pair for the scan, never switch an active read lane.
    /// The provider adapter requires GNU LP64 C++ ABI support; other targets
    /// return `-EOPNOTSUPP`. The result contains physical child revisions and
    /// never includes parent or migration-source fallback allocations.
    pub fn list_data_object_revisions(&self, object: &CStr) -> Result<ObjListSnapResponse, i32> {
        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
        {
            gnu::query(self.data_handle(), object)
        }
        #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64")))]
        {
            let _ = object;
            Err(-libc::EOPNOTSUPP)
        }
    }

    /// Read one object's physical snapshot-set metadata for committed lab
    /// oracles. This exposes raw RADOS history only in lab-diagnostics builds.
    #[cfg(feature = "lab-diagnostics")]
    pub fn inspect_data_object_revisions(
        &self,
        object: &CStr,
    ) -> Result<opwire::ObjListSnapResponse, i32> {
        self.list_data_object_revisions(object)
    }
}
