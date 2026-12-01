// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Read of the image object map (the `BitVector<2>` allocation map).

use super::RadosContextPair;
use crate::image_api::read_errno;
use std::ffi::CString;

/// One decoded object map: the per-object two-bit states.
///
/// The states are the pinned `OBJECT_*` values: 0 non-existent (sparse), 1
/// exists, 2 pending, 3 exists-clean.
#[derive(Debug)]
pub struct ObjectMap {
    /// Bounded packed two-bit states, shared with the native decoder.
    map: rustyrbd::LoadedObjectMap,
}

impl ObjectMap {
    /// The number of objects described by this map.
    pub fn object_count(&self) -> u64 {
        self.map.object_count()
    }

    /// The two-bit state of one object; objects past the end are sparse.
    pub fn object_state(&self, index: u64) -> u8 {
        self.map.state(index).map_or(0, |state| state as u8)
    }

    /// Whether one object holds data (any non-sparse two-bit state).
    pub fn is_allocated(&self, index: u64) -> bool {
        self.object_state(index) != 0
    }
}

pub(crate) fn map_decode_errno(error: rustyrbd::ObjectMapDecodeError) -> i32 {
    match error {
        rustyrbd::ObjectMapDecodeError::Allocation => -libc::ENOMEM,
        rustyrbd::ObjectMapDecodeError::Malformed => -libc::EIO,
    }
}

impl RadosContextPair {
    /// The map object name of one snapshot: `rbd_object_map.<id>.<snapshot>`.
    pub(super) fn object_map_snapshot_name(
        image_id: &[u8],
        snapshot_id: u64,
    ) -> Result<CString, i32> {
        let mut name = b"rbd_object_map.".to_vec();
        name.extend_from_slice(image_id);
        name.extend_from_slice(format!(".{snapshot_id:016x}").as_bytes());
        CString::new(name).map_err(|_| -libc::EINVAL)
    }

    /// The map object name of one image version: `rbd_object_map.<id>` for
    /// HEAD and `rbd_object_map.<id>.<snapshot>` for a snapshot.
    pub(super) fn version_map_name(image_id: &[u8], snapshot_id: u64) -> Result<CString, i32> {
        if snapshot_id == opwire::NOSNAP {
            let mut name = b"rbd_object_map.".to_vec();
            name.extend_from_slice(image_id);
            return CString::new(name).map_err(|_| -libc::EINVAL);
        }
        Self::object_map_snapshot_name(image_id, snapshot_id)
    }

    /// Read and decode the object map captured at one snapshot.
    pub fn read_snapshot_object_map(
        &self,
        image_id: &[u8],
        snapshot_id: u64,
    ) -> Result<ObjectMap, i32> {
        let name = Self::version_map_name(image_id, snapshot_id)?;
        let payload = self
            .read_class_object_in(&name, c"rbd", c"object_map_load", &[])
            .map_err(read_errno)?;
        rustyrbd::LoadedObjectMap::decode(&payload)
            .map(|map| ObjectMap { map })
            .map_err(map_decode_errno)
    }

    /// Resize the map object of one version to `object_count` objects with
    /// the supplied default state. The class creates an absent map object;
    /// the caller supplies the version's own object count.
    #[cfg(feature = "experimental-write")]
    pub fn resize_object_map_version(
        &mut self,
        image_id: &[u8],
        snapshot_id: u64,
        object_count: u64,
        default: rustyrbd::ObjectState,
    ) -> i32 {
        let object = match Self::version_map_name(image_id, snapshot_id) {
            Ok(object) => object,
            Err(status) => return status,
        };
        let mut input = Vec::with_capacity(9);
        input.extend_from_slice(&object_count.to_le_bytes());
        input.push(default as u8);
        self.class_write_object(&object, c"object_map_resize", &input)
    }

    /// Remove the HEAD map object. An already absent object is in the
    /// desired state.
    #[cfg(feature = "experimental-write")]
    pub fn remove_head_object_map(&mut self, image_id: &[u8]) -> i32 {
        let object = match Self::version_map_name(image_id, opwire::NOSNAP) {
            Ok(object) => object,
            Err(status) => return status,
        };
        self.remove_image_object(&object, false)
    }
}
