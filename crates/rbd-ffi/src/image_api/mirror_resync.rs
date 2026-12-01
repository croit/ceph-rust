// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Durable mirror-daemon resync requests; no local replay or data deletion.

use super::mirror_image::{MODE_JOURNAL, MODE_SNAPSHOT};
use super::mirror_image_enable::get_mirror_record;
use super::mirror_image_info::get_mirror_info;
use super::wire::{dec, enc_string_input};
use super::{ImageHandle, context_errno, head_object_name, read_errno};
use crate::rados_context::ClassReadError;
use std::ffi::{c_int, c_void};

fn validate_meta(bytes: &[u8]) -> Result<(), c_int> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| -libc::EBADMSG)?;
    value
        .as_object()
        .and_then(|obj| obj.get("resync_requested"))
        .and_then(serde_json::Value::as_bool)
        .ok_or(-libc::EBADMSG)?;
    Ok(())
}

fn request(handle: &ImageHandle) -> Result<(), c_int> {
    let _activity = handle.activity.reserve()?;
    // The format-1 admission row: a name-keyed head has no mirror record, so
    // the class calls of the reference target an empty image ID.
    handle
        .admin_writer(super::AdminOp::MirrorImageResync)
        .map(|_| ())?;
    let view = handle.refreshed_view()?;
    let id = &view.observed.image_id;
    let mut contexts = view
        .contexts()
        .duplicate_metadata_pair()
        .map_err(context_errno)?;
    let record = get_mirror_record(&contexts, id)?.ok_or(-libc::EINVAL)?;
    if !matches!(record.mode, MODE_JOURNAL | MODE_SNAPSHOT) {
        return Err(-libc::EINVAL);
    }
    if record.state != 1 || get_mirror_info(&contexts, id)?.primary {
        return Err(-libc::EINVAL);
    }
    match record.mode {
        MODE_JOURNAL => super::mirror_image_promote::request_journal_resync(&contexts, id),
        MODE_SNAPSHOT => {
            let pool_contexts = contexts
                .for_pool_namespace(contexts.metadata_location().0, b"")
                .map_err(context_errno)?;
            let uuid = pool_contexts
                .read_class_object_in(c"rbd_mirroring", c"rbd", c"mirror_uuid_get", &[])
                .map_err(read_errno)?;
            let mut reply = uuid.as_slice();
            let uuid = dec(&mut reply)?;
            if !reply.is_empty() {
                return Err(-libc::EIO);
            }
            let mut key = b".rbd_mirror.".to_vec();
            key.extend_from_slice(&uuid);
            let encoded_key = enc_string_input(&key)?;
            match contexts.read_header_class(id, c"metadata_get", &encoded_key) {
                Ok(reply) => {
                    let mut rest = reply.as_slice();
                    validate_meta(&dec(&mut rest)?)?;
                    if !rest.is_empty() {
                        return Err(-libc::EBADMSG);
                    }
                }
                Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {}
                Err(error) => return Err(read_errno(error)),
            }
            let mut input = 1u32.to_le_bytes().to_vec();
            input.extend_from_slice(&encoded_key);
            input.extend_from_slice(&enc_string_input(br#"{"resync_requested":true}"#)?);
            let object = head_object_name(id)?;
            let status = contexts.class_write_exec_op(&object, c"rbd", c"metadata_set", &input);
            if status < 0 {
                return Err(status);
            }
            let status = contexts.notify_metadata_object(&object, &[], 5000);
            if status < 0 {
                return Err(status);
            }
            Ok(())
        }
        _ => Err(-libc::EINVAL),
    }
}

/// Ask the mirror daemon to resynchronize a non-primary image.
/// # Safety
/// `image` must be a live image handle for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_resync(image: *mut c_void) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    request(unsafe { &*image.cast::<ImageHandle>() })
        .err()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshot_metadata_requires_boolean_and_valid_json() {
        for bytes in [
            b"{}".as_slice(),
            b"null",
            b"{\"resync_requested\":1}",
            b"invalid",
        ] {
            assert_eq!(validate_meta(bytes), Err(-libc::EBADMSG));
        }
        assert_eq!(validate_meta(br#"{"resync_requested":false}"#), Ok(()));
    }
    #[test]
    fn null_resync_is_rejected() {
        assert_eq!(
            unsafe { rbd_mirror_image_resync(std::ptr::null_mut()) },
            -libc::EINVAL
        );
    }
}
