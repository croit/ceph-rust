// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C migration source-spec entry point on the image head object.

use super::wire::{dec, dec_i64, dec_u8, dec_u32, dec_u64};
use super::{ImageHandle, read_errno};
use std::{
    ffi::{c_char, c_int, c_void},
    ptr,
    sync::Arc,
};

/// The source-spec fields of a pinned `MigrationSpec`, enough to build the
/// `rbd_get_migration_source_spec` reply.
struct MigrationSourceSpec {
    pool_id: i64,
    pool_namespace: Vec<u8>,
    image_name: Vec<u8>,
    image_id: Vec<u8>,
    source_spec: Vec<u8>,
}

/// One pinned `cls::rbd::MigrationSpec`, in the wire field order of
/// `MigrationSpec::encode` (version 3): header type, the cross-referenced
/// pool/namespace/name/id, `snap_seqs`, overlap, flatten, mirroring, state,
/// state description, mirror image mode, and the import `source_spec`.
#[cfg(feature = "experimental-write")]
#[derive(Clone)]
pub(crate) struct MigrationSpec {
    pub(crate) header_type: u8,
    pub(crate) pool_id: i64,
    pub(crate) pool_namespace: Vec<u8>,
    pub(crate) image_name: Vec<u8>,
    pub(crate) image_id: Vec<u8>,
    pub(crate) snap_seqs: Vec<(u64, u64)>,
    pub(crate) overlap: u64,
    pub(crate) flatten: bool,
    pub(crate) mirroring: bool,
    pub(crate) state: u8,
    pub(crate) state_description: Vec<u8>,
    pub(crate) mirror_image_mode: u8,
    pub(crate) source_spec: Vec<u8>,
}

#[cfg(feature = "experimental-write")]
impl MigrationSpec {
    /// Whether a reopened migration source is the one this record names.
    ///
    /// A paired record (`pool_id >= 0`) carries the source's identity and the
    /// reopened source must match it. An import record (`pool_id == -1`)
    /// identifies its source through the persisted `source_spec`; its
    /// name/id fields are optional metadata that another writer may leave
    /// empty, so they bind nothing.
    pub(crate) fn names_source(&self, name: &[u8], id: &[u8]) -> bool {
        self.pool_id < 0 || (self.image_id == id && self.image_name == name)
    }
}

/// Pinned `MIGRATION_HEADER_TYPE_SRC` / `_DST` (written by the staged flow).
#[cfg(feature = "experimental-write")]
pub(crate) const MIGRATION_HEADER_TYPE_SRC: u8 = 1;
#[cfg(feature = "experimental-write")]
pub(crate) const MIGRATION_HEADER_TYPE_DST: u8 = 2;

/// Pinned `MIGRATION_STATE_*` values the staged flow writes (the C status
/// enum maps to these 1:1).
#[cfg(feature = "experimental-write")]
pub(crate) const MIGRATION_STATE_PREPARING: u8 = 1;
#[cfg(feature = "experimental-write")]
pub(crate) const MIGRATION_STATE_PREPARED: u8 = 2;
#[cfg(feature = "experimental-write")]
pub(crate) const MIGRATION_STATE_EXECUTING: u8 = 3;
#[cfg(feature = "experimental-write")]
pub(crate) const MIGRATION_STATE_EXECUTED: u8 = 4;
#[cfg(feature = "experimental-write")]
pub(crate) const MIGRATION_STATE_ABORTING: u8 = 5;

/// Pinned `MIRROR_IMAGE_MODE_JOURNAL` (written by the staged flow).
#[cfg(feature = "experimental-write")]
pub(crate) const MIRROR_IMAGE_MODE_JOURNAL: u8 = 0;

fn migration_frame(input: &[u8]) -> Result<&[u8], c_int> {
    let mut rest = input;
    if dec_u8(&mut rest)? != 3 {
        return Err(-libc::EIO);
    }
    dec_u8(&mut rest)?; // struct_compat
    let len = usize::try_from(dec_u32(&mut rest)?).map_err(|_| -libc::EIO)?;
    if len != rest.len() {
        return Err(-libc::EIO);
    }
    Ok(rest)
}

fn migration_snap_count(input: &mut &[u8]) -> Result<usize, c_int> {
    let count = usize::try_from(dec_u32(input)?).map_err(|_| -libc::EIO)?;
    if count > input.len() / 16 {
        return Err(-libc::EIO);
    }
    Ok(count)
}

/// Skip the version-3 header and the fields that precede `source_spec`, then
/// read the source-spec fields the `rbd_get_migration_source_spec` reply
/// needs. The layout is a version-3 header (`struct_v`, `struct_compat`,
/// `struct_len`) followed by the fields in the `MigrationSpec::encode` order.
fn dec_migration_source_spec(input: &[u8]) -> Result<MigrationSourceSpec, c_int> {
    let mut rest = migration_frame(input)?;
    dec_u8(&mut rest)?; // header_type
    let pool_id = dec_i64(&mut rest)?;
    let pool_namespace = dec(&mut rest)?;
    let image_name = dec(&mut rest)?;
    let image_id = dec(&mut rest)?;
    let snap_count = migration_snap_count(&mut rest)?;
    for _ in 0..snap_count {
        dec_u64(&mut rest)?;
        dec_u64(&mut rest)?;
    }
    dec_u64(&mut rest)?; // overlap
    dec_u8(&mut rest)?; // flatten
    dec_u8(&mut rest)?; // mirroring
    dec_u8(&mut rest)?; // state
    dec(&mut rest)?; // state_description
    dec_u8(&mut rest)?; // mirror_image_mode
    let source_spec = dec(&mut rest)?;
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(MigrationSourceSpec {
        pool_id,
        pool_namespace,
        image_name,
        image_id,
        source_spec,
    })
}

/// Decode one pinned `MigrationSpec` reply. The layout is a version-3 header
/// (`struct_v`, `struct_compat`, `struct_len`) followed by the fields in the
/// `MigrationSpec::encode` order: `header_type`, `pool_id`,
/// `pool_namespace`, `image_name`, `image_id`, the `snap_seqs` map, `overlap`,
/// `flatten`, `mirroring`, `state`, `state_description`,
/// `mirror_image_mode`, and finally `source_spec`.
#[cfg(feature = "experimental-write")]
pub(crate) fn dec_migration_spec(input: &[u8]) -> Result<MigrationSpec, c_int> {
    let mut rest = migration_frame(input)?;
    let header_type = dec_u8(&mut rest)?;
    let pool_id = dec_i64(&mut rest)?;
    let pool_namespace = dec(&mut rest)?;
    let image_name = dec(&mut rest)?;
    let image_id = dec(&mut rest)?;
    let snap_count = migration_snap_count(&mut rest)?;
    let mut snap_seqs = Vec::new();
    snap_seqs
        .try_reserve_exact(snap_count)
        .map_err(|_| -libc::ENOMEM)?;
    for _ in 0..snap_count {
        let key = dec_u64(&mut rest)?;
        let value = dec_u64(&mut rest)?;
        snap_seqs.push((key, value));
    }
    let overlap = dec_u64(&mut rest)?;
    let flatten = dec_u8(&mut rest)? != 0;
    let mirroring = dec_u8(&mut rest)? != 0;
    let state = dec_u8(&mut rest)?;
    let state_description = dec(&mut rest)?;
    let mirror_image_mode = dec_u8(&mut rest)?;
    let source_spec = dec(&mut rest)?;
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(MigrationSpec {
        header_type,
        pool_id,
        pool_namespace,
        image_name,
        image_id,
        snap_seqs,
        overlap,
        flatten,
        mirroring,
        state,
        state_description,
        mirror_image_mode,
        source_spec,
    })
}

/// Encode one pinned `MigrationSpec` in the `MigrationSpec::encode` field
/// order. `struct_compat` is the oldest decodable version: 1 when the import
/// `source_spec` is empty, 3 when it is set.
#[cfg(feature = "experimental-write")]
pub(crate) fn enc_migration_spec(spec: &MigrationSpec) -> Result<Vec<u8>, c_int> {
    let mut body = Vec::new();
    body.push(spec.header_type);
    body.extend_from_slice(&spec.pool_id.to_le_bytes());
    enc_field(&spec.pool_namespace, &mut body)?;
    enc_field(&spec.image_name, &mut body)?;
    enc_field(&spec.image_id, &mut body)?;
    body.extend_from_slice(
        &u32::try_from(spec.snap_seqs.len())
            .map_err(|_| -libc::E2BIG)?
            .to_le_bytes(),
    );
    for (key, value) in &spec.snap_seqs {
        body.extend_from_slice(&key.to_le_bytes());
        body.extend_from_slice(&value.to_le_bytes());
    }
    body.extend_from_slice(&spec.overlap.to_le_bytes());
    body.push(spec.flatten as u8);
    body.push(spec.mirroring as u8);
    body.push(spec.state);
    enc_field(&spec.state_description, &mut body)?;
    body.push(spec.mirror_image_mode);
    enc_field(&spec.source_spec, &mut body)?;
    let mut out = Vec::with_capacity(6 + body.len());
    out.push(3u8); // struct_v
    out.push(if spec.source_spec.is_empty() { 1 } else { 3 }); // struct_compat
    out.extend_from_slice(
        &u32::try_from(body.len())
            .map_err(|_| -libc::E2BIG)?
            .to_le_bytes(),
    ); // struct_len
    out.extend_from_slice(&body);
    Ok(out)
}

#[cfg(feature = "experimental-write")]
fn enc_field(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), c_int> {
    let len = u32::try_from(bytes.len()).map_err(|_| -libc::E2BIG)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Escape a byte string for a JSON value, matching the reference writer.
fn json_escape(bytes: &[u8], out: &mut String) {
    for &byte in bytes {
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0..=0x1f => out.push_str(&format!("\\u{:04x}", byte)),
            _ => out.push(byte as char),
        }
    }
}

/// Build the native-format source spec JSON with keys in the reference order.
fn build_native_source_spec(spec: &MigrationSourceSpec) -> Vec<u8> {
    let mut parts: Vec<String> = Vec::new();
    if !spec.image_id.is_empty() {
        let mut value = String::new();
        json_escape(&spec.image_id, &mut value);
        parts.push(format!("\"image_id\":\"{value}\""));
    }
    let mut value = String::new();
    json_escape(&spec.image_name, &mut value);
    parts.push(format!("\"image_name\":\"{value}\""));
    parts.push(format!("\"pool_id\":{}", spec.pool_id));
    let mut value = String::new();
    json_escape(&spec.pool_namespace, &mut value);
    parts.push(format!("\"pool_namespace\":\"{value}\""));
    parts.push("\"type\":\"native\"".to_string());
    format!("{{{}}}", parts.join(",")).into_bytes()
}

/// Read the image's migration source spec.
///
/// # Safety
/// `image` must be a live handle returned by this library; a non-null
/// `source_spec` is writable for `*max_len` bytes and `max_len` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_migration_source_spec(
    image: *mut c_void,
    source_spec: *mut c_char,
    max_len: *mut usize,
) -> c_int {
    if image.is_null() || max_len.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    if let Some(selected) = handle.selected_view() {
        return unsafe {
            rbd_get_migration_source_spec(
                Arc::as_ptr(&selected).cast_mut().cast(),
                source_spec,
                max_len,
            )
        };
    }
    let image_id = handle.observed.image_id.clone();
    let Ok(object) = super::head_object_name(&image_id) else {
        return -libc::EINVAL;
    };
    let reply = match handle
        ._contexts
        .read_class_object_in(&object, c"rbd", c"migration_get", &[])
    {
        Ok(reply) => reply,
        Err(error) => return read_errno(error),
    };
    let spec = match dec_migration_source_spec(&reply) {
        Ok(spec) => spec,
        Err(status) => return status,
    };
    let spec_bytes = if spec.source_spec.is_empty() {
        build_native_source_spec(&spec)
    } else {
        spec.source_spec
    };
    let needed = spec_bytes.len().saturating_add(1);
    if unsafe { *max_len } < needed {
        unsafe { *max_len = needed };
        return -libc::ERANGE;
    }
    if source_spec.is_null() {
        return -libc::EINVAL;
    }
    unsafe {
        *max_len = needed;
        ptr::copy_nonoverlapping(
            spec_bytes.as_ptr(),
            source_spec.cast::<u8>(),
            spec_bytes.len(),
        );
        source_spec.add(spec_bytes.len()).write(0);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_migration_source_spec_rejects_missing_arguments() {
        let mut size = 0usize;
        let spec = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe { rbd_get_migration_source_spec(ptr::null_mut(), spec, &mut size) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_get_migration_source_spec(ptr::null_mut(), spec, ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    fn full_spec() -> MigrationSpec {
        MigrationSpec {
            header_type: MIGRATION_HEADER_TYPE_DST,
            pool_id: 7,
            pool_namespace: b"ns".to_vec(),
            image_name: b"img".to_vec(),
            image_id: b"abcd".to_vec(),
            snap_seqs: vec![(11, 22)],
            overlap: 4096,
            flatten: false,
            mirroring: true,
            state: MIGRATION_STATE_EXECUTED,
            state_description: b"desc".to_vec(),
            mirror_image_mode: MIRROR_IMAGE_MODE_JOURNAL,
            source_spec: Vec::new(),
        }
    }

    #[test]
    fn native_source_spec_uses_the_reference_key_order() {
        let spec = MigrationSourceSpec {
            pool_id: 7,
            pool_namespace: b"ns".to_vec(),
            image_name: b"img".to_vec(),
            image_id: b"abcd".to_vec(),
            source_spec: Vec::new(),
        };
        let built = build_native_source_spec(&spec);
        assert_eq!(
            built,
            b"{\"image_id\":\"abcd\",\"image_name\":\"img\",\"pool_id\":7,\"pool_namespace\":\"ns\",\"type\":\"native\"}"
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn decodes_a_full_migration_spec() {
        let encoded = enc_migration_spec(&full_spec()).unwrap();
        let spec = dec_migration_spec(&encoded).unwrap();
        assert_eq!(spec.header_type, MIGRATION_HEADER_TYPE_DST);
        assert_eq!(spec.pool_id, 7);
        assert_eq!(spec.pool_namespace, b"ns");
        assert_eq!(spec.image_name, b"img");
        assert_eq!(spec.image_id, b"abcd");
        assert_eq!(spec.snap_seqs, vec![(11, 22)]);
        assert_eq!(spec.overlap, 4096);
        assert!(!spec.flatten);
        assert!(spec.mirroring);
        assert_eq!(spec.state, MIGRATION_STATE_EXECUTED);
        assert_eq!(spec.state_description, b"desc");
        assert_eq!(spec.mirror_image_mode, MIRROR_IMAGE_MODE_JOURNAL);
        assert!(spec.source_spec.is_empty());
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn migration_decoders_reject_bad_frame_and_unbounded_snapshot_count() {
        let valid = enc_migration_spec(&full_spec()).unwrap();
        for declared in [0u32, u32::MAX] {
            let mut malformed = valid.clone();
            malformed[2..6].copy_from_slice(&declared.to_le_bytes());
            assert!(dec_migration_spec(&malformed).is_err());
            assert!(dec_migration_source_spec(&malformed).is_err());
        }
        let mut malformed = valid;
        // frame + header type + pool + three length-prefixed strings
        let count_offset = 6 + 1 + 8 + (4 + 2) + (4 + 3) + (4 + 4);
        malformed[count_offset..count_offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(dec_migration_spec(&malformed).is_err());
        assert!(dec_migration_source_spec(&malformed).is_err());
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn migration_spec_round_trips_with_an_import_source_spec() {
        let mut spec = full_spec();
        spec.source_spec = b"{\"type\":\"remote\"}".to_vec();
        let encoded = enc_migration_spec(&spec).unwrap();
        // A non-empty import source_spec raises struct_compat to 3.
        assert_eq!(encoded[1], 3);
        let decoded = dec_migration_spec(&encoded).unwrap();
        assert_eq!(decoded.source_spec, b"{\"type\":\"remote\"}");
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn migration_spec_empty_source_spec_uses_compat_one() {
        let encoded = enc_migration_spec(&full_spec()).unwrap();
        assert_eq!(encoded[0], 3); // struct_v
        assert_eq!(encoded[1], 1); // struct_compat
    }

    #[test]
    fn native_source_spec_omits_an_empty_image_id() {
        let spec = MigrationSourceSpec {
            pool_id: 7,
            pool_namespace: b"ns".to_vec(),
            image_name: b"img".to_vec(),
            image_id: Vec::new(),
            source_spec: Vec::new(),
        };
        let built = build_native_source_spec(&spec);
        assert_eq!(
            built,
            b"{\"image_name\":\"img\",\"pool_id\":7,\"pool_namespace\":\"ns\",\"type\":\"native\"}"
        );
    }
}
