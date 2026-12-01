// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C mirror-image read-only entry points on the `rbd_mirroring` object.

use super::wire::{c_string, copy_bytes, dec, dec_i32, dec_i64, dec_u8, dec_u32, enc_string_input};
use super::{
    ImageHandle, context_errno, mirror_pool::dec_peer_records, mirror_pool::enc_mirror_peer,
    open_contexts, read_errno,
};
use crate::rados_context::ClassReadError;
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr,
    sync::Arc,
};

/// Current pinned class wire discriminants, shared by all mirror families.
pub(super) const MODE_JOURNAL: i32 = 0;
pub(super) const MODE_SNAPSHOT: i32 = 1;
pub(super) const SNAP_STATE_PRIMARY: u8 = 0;
pub(super) const SNAP_STATE_PRIMARY_DEMOTED: u8 = 1;
pub(super) const SNAP_STATE_NON_PRIMARY: u8 = 2;
pub(super) const SNAP_STATE_NON_PRIMARY_DEMOTED: u8 = 3;

const MIRROR_OBJECT: &CStr = c"rbd_mirroring";

/// Pinned mirror-image state values.
const STATE_DISABLED: i32 = 2;
const STATE_ENABLED: i32 = 1;

/// Maximum number of entries accepted from one class reply.
const MAX_WIRE_ENTRIES: usize = 65_536;
/// Minimum bytes occupied by one `entity_inst_t` map value.
const MIN_ENTITY_INST_BYTES: usize = 28;
/// Minimum bytes occupied by one status-summary map entry.
const MIN_STATUS_SUMMARY_ENTRY_BYTES: usize = 5;
/// Number of defined `MirrorImageStatusState` values.
const STATUS_STATE_COUNT: usize = 7;

/// One decoded `MirrorImage` record.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct MirrorImageRecord {
    pub(super) mode: i32,
    pub(super) global_image_id: Vec<u8>,
    pub(super) state: i32,
}

/// Map a journal struct decode failure on the mirror paths (pinned `-EIO`).
#[cfg(feature = "experimental-write")]
pub(super) fn journal_decode_errno(error: denc::Error) -> c_int {
    match error {
        denc::Error::NoSpace => -libc::ENOMEM,
        _ => -libc::EIO,
    }
}

/// Map a journal geometry/position validation or cls input encoding failure.
pub(crate) fn journal_codec_errno(error: denc::Error) -> c_int {
    match error {
        denc::Error::NoSpace => -libc::ENOMEM,
        denc::Error::TooLong => -libc::EOVERFLOW,
        _ => -libc::EBADMSG,
    }
}

/// Decode one `MirrorImage` record at the front of the buffer.
pub(super) fn dec_mirror_image(input: &[u8]) -> Result<(MirrorImageRecord, &[u8]), c_int> {
    let mut rest = input;
    let Some(struct_v) = rest.first() else {
        return Err(-libc::EIO);
    };
    if *struct_v != 2 {
        return Err(-libc::EIO);
    }
    rest = &rest[1..];
    let Some(struct_compat) = rest.first() else {
        return Err(-libc::EIO);
    };
    if *struct_compat > 1 {
        return Err(-libc::EIO);
    }
    rest = &rest[1..];
    let struct_len = dec_u32(&mut rest)? as usize;
    let body_start = rest.len();
    let global_image_id = dec(&mut rest)?;
    let state = dec_u8(&mut rest)? as i32;
    let mode = dec_u8(&mut rest)? as i32;
    if body_start - rest.len() != struct_len {
        return Err(-libc::EIO);
    }
    Ok((
        MirrorImageRecord {
            mode,
            global_image_id,
            state,
        },
        rest,
    ))
}

/// Decode a `mirror_image_get` reply: exactly one `MirrorImage` record.
pub(super) fn dec_mirror_image_reply(input: &[u8]) -> Result<MirrorImageRecord, c_int> {
    let (record, rest) = dec_mirror_image(input)?;
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(record)
}

/// Decode one `entity_inst_t`: a one-byte entity type, an `i64` entity
/// number, and the complete entity address.
fn dec_entity_inst_num(input: &mut &[u8]) -> Result<i64, c_int> {
    let _entity_type = dec_u8(input)?;
    let num = dec_i64(input)?;
    dec_entity_addr(input)?;
    Ok(num)
}

/// Consume one `entity_addr_t` in either the pinned legacy or MSG_ADDR2
/// layout. Only framing is validated; the address itself is not exposed by
/// the mirror-instance API.
fn dec_entity_addr(input: &mut &[u8]) -> Result<(), c_int> {
    let marker = dec_u8(input)?;
    match marker {
        0 => {
            // Legacy encoding: a zero `u32` type slot, `u32` nonce, and a
            // 128-byte sockaddr storage.
            let Some(rest) = input.get(..3) else {
                return Err(-libc::EIO);
            };
            if rest.iter().any(|byte| *byte != 0) {
                return Err(-libc::EIO);
            }
            *input = &input[3..];
            dec_u32(input)?; // nonce
            let Some(_storage) = input.get(..128) else {
                return Err(-libc::EIO);
            };
            *input = &input[128..];
            Ok(())
        }
        1 => {
            let version = dec_u8(input)?;
            let compat = dec_u8(input)?;
            let body_len = dec_u32(input)? as usize;
            if version != 1 || compat > 1 {
                return Err(-libc::EIO);
            }
            let body_start = input.len();
            dec_u32(input)?; // address type
            dec_u32(input)?; // nonce
            let address_len = dec_u32(input)? as usize;
            if address_len != 0 {
                if !(2..=28).contains(&address_len) {
                    return Err(-libc::EIO);
                }
                let Some(_address) = input.get(..address_len) else {
                    return Err(-libc::EIO);
                };
                *input = &input[address_len..];
            }
            if body_start - input.len() != body_len {
                return Err(-libc::EIO);
            }
            Ok(())
        }
        _ => Err(-libc::EIO),
    }
}

/// Decode a `std::map<std::string, entity_inst_t>` reply, returning each key
/// and the entity name number. The complete instance and address are consumed.
fn dec_instance_map(input: &[u8]) -> Result<Vec<(Vec<u8>, i64)>, c_int> {
    if input.is_empty() {
        return Err(-libc::EIO);
    }
    let mut rest = input;
    let count = dec_u32(&mut rest)? as usize;
    if count > MAX_WIRE_ENTRIES || count > rest.len() / MIN_ENTITY_INST_BYTES {
        return Err(-libc::EIO);
    }
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(count)
        .map_err(|_| -libc::ENOMEM)?;
    for _ in 0..count {
        let key = dec(&mut rest)?;
        let num = dec_entity_inst_num(&mut rest)?;
        entries.push((key, num));
    }
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(entries)
}

fn collection_result<T>(
    reply: Result<Vec<u8>, ClassReadError>,
    decode: impl FnOnce(&[u8]) -> Result<Vec<T>, c_int>,
) -> Result<Vec<T>, c_int> {
    match reply {
        Ok(reply) => decode(&reply),
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => Ok(Vec::new()),
        Err(error) => Err(read_errno(error)),
    }
}

/// Decode a `std::map<MirrorImageStatusState, int32>` reply. The enum key is
/// encoded as one byte; its value is a four-byte signed count.
fn dec_status_summary(input: &[u8]) -> Result<Vec<(i32, i32)>, c_int> {
    if input.is_empty() {
        return Err(-libc::EIO);
    }
    let mut rest = input;
    let count = dec_u32(&mut rest)? as usize;
    if count > STATUS_STATE_COUNT || count > rest.len() / MIN_STATUS_SUMMARY_ENTRY_BYTES {
        return Err(-libc::EIO);
    }
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(count)
        .map_err(|_| -libc::ENOMEM)?;
    for _ in 0..count {
        let state = dec_u8(&mut rest)? as i32;
        let count = dec_i32(&mut rest)?;
        entries.push((state, count));
    }
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(entries)
}

/// List the mirror-image instance IDs of a pool.
///
/// # Safety
/// `io` is a live ioctx; `start_id` is NUL-terminated or null; non-null
/// `image_ids` and `instance_ids` are writable for `max` slots; `len` is
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_instance_id_list(
    io: *mut c_void,
    start_id: *const c_char,
    max: usize,
    image_ids: *mut *mut c_char,
    instance_ids: *mut *mut c_char,
    len: *mut usize,
) -> c_int {
    if io.is_null() || len.is_null() {
        return -libc::EINVAL;
    }
    if max > 0 && (image_ids.is_null() || instance_ids.is_null()) {
        return -libc::EINVAL;
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let start = if start_id.is_null() {
        Vec::new()
    } else {
        match copy_bytes(unsafe { CStr::from_ptr(start_id) }.to_bytes()) {
            Ok(start) => start,
            Err(status) => return status,
        }
    };
    let mut input = match enc_string_input(&start) {
        Ok(input) => input,
        Err(status) => return status,
    };
    input.extend_from_slice(&(max as u64).to_le_bytes());
    let entries = match collection_result(
        contexts.read_class_object_in(MIRROR_OBJECT, c"rbd", c"mirror_image_instance_list", &input),
        dec_instance_map,
    ) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    if entries.len() > max {
        return -libc::ERANGE;
    }
    let mut output = Vec::new();
    if output.try_reserve_exact(entries.len()).is_err() {
        return -libc::ENOMEM;
    }
    for (image_id, num) in &entries {
        let image_c = match c_string(image_id) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let instance_c = match c_string(num.to_string().as_bytes()) {
            Ok(value) => value,
            Err(status) => return status,
        };
        output.push((image_c, instance_c));
    }
    for (slot, (image_c, instance_c)) in output.into_iter().enumerate() {
        unsafe {
            (*image_ids.add(slot)) = image_c.into_raw();
            (*instance_ids.add(slot)) = instance_c.into_raw();
        }
    }
    unsafe { *len = entries.len() };
    0
}

/// Free the strings allocated by `rbd_mirror_image_instance_id_list`.
///
/// # Safety
/// `image_ids` and `instance_ids` are live arrays of `len` slots from
/// `rbd_mirror_image_instance_id_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_instance_id_list_cleanup(
    image_ids: *mut *mut c_char,
    instance_ids: *mut *mut c_char,
    len: usize,
) {
    for slot in 0..len {
        let id = unsafe { *image_ids.add(slot) };
        let instance = unsafe { *instance_ids.add(slot) };
        unsafe {
            if !id.is_null() {
                let _ = CString::from_raw(id);
            }
            if !instance.is_null() {
                let _ = CString::from_raw(instance);
            }
        }
    }
}

/// Summarize the mirror-image status states of a pool.
///
/// # Safety
/// `io` is a live ioctx; non-null `states` and `counts` are writable for
/// `*maxlen` slots and `maxlen` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_status_summary(
    io: *mut c_void,
    states: *mut c_int,
    counts: *mut c_int,
    maxlen: *mut usize,
) -> c_int {
    if io.is_null() || states.is_null() || counts.is_null() || maxlen.is_null() {
        return -libc::EINVAL;
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    // The reference obtains the peer direction from the default namespace,
    // while the status records themselves belong to the selected namespace.
    let pool = contexts.metadata_location().0;
    let default_contexts = match contexts.for_pool_namespace(pool, b"") {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let peers_reply = match default_contexts.read_class_object_in(
        MIRROR_OBJECT,
        c"rbd",
        c"mirror_peer_list",
        &[],
    ) {
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => Vec::new(),
        Err(error) => return read_errno(error),
        Ok(reply) => reply,
    };
    let mut peer_input = Vec::new();
    if !peers_reply.is_empty() {
        let mut rest = peers_reply.as_slice();
        let peers = match dec_peer_records(&mut rest) {
            Ok(peers) => peers,
            Err(status) => return status,
        };
        if !rest.is_empty() {
            return -libc::EIO;
        }
        if peer_input.try_reserve_exact(4).is_err() {
            return -libc::ENOMEM;
        }
        peer_input.extend_from_slice(&(peers.len() as u32).to_le_bytes());
        for peer in &peers {
            if let Err(status) = enc_mirror_peer(
                &mut peer_input,
                &peer.uuid,
                peer.direction,
                &peer.site_name,
                &peer.client_name,
                &peer.mirror_uuid,
                (peer.last_seen_sec, peer.last_seen_nsec),
            ) {
                return status;
            }
        }
    }
    let entries = match collection_result(
        contexts.read_class_object_in(
            MIRROR_OBJECT,
            c"rbd",
            c"mirror_image_status_get_summary",
            &peer_input,
        ),
        dec_status_summary,
    ) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    if entries.is_empty() {
        unsafe { *maxlen = 0 };
        return 0;
    }
    let mut slot = 0usize;
    for (state, count) in &entries {
        if slot >= unsafe { *maxlen } {
            return -libc::ERANGE;
        }
        unsafe {
            *states.add(slot) = *state;
            *counts.add(slot) = *count;
        }
        slot += 1;
    }
    unsafe { *maxlen = slot };
    0
}

/// Read the image's mirror mode.
///
/// # Safety
/// `image` must be a live handle returned by this library and a non-null
/// `mode` is writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_get_mode(image: *mut c_void, mode: *mut c_int) -> c_int {
    if image.is_null() || mode.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    if let Some(selected) = handle.selected_view() {
        return unsafe {
            rbd_mirror_image_get_mode(Arc::as_ptr(&selected).cast_mut().cast(), mode)
        };
    }
    let image_id = handle.observed.image_id.clone();
    let input = match enc_string_input(&image_id) {
        Ok(input) => input,
        Err(status) => return status,
    };
    let reply = match handle._contexts.read_class_object_in(
        MIRROR_OBJECT,
        c"rbd",
        c"mirror_image_get",
        &input,
    ) {
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => return -libc::EINVAL,
        Ok(reply) if reply.is_empty() => return -libc::EINVAL,
        Err(error) => return read_errno(error),
        Ok(reply) => reply,
    };
    let record = match dec_mirror_image_reply(&reply) {
        Ok(record) => record,
        Err(status) => return status,
    };
    if record.state == STATE_DISABLED {
        return -libc::EINVAL;
    }
    unsafe { *mode = record.mode as c_int };
    0
}

/// Read the instance ID of the site mirroring the image.
///
/// # Safety
/// `image` must be a live handle returned by this library; a non-null
/// `instance_id` is writable for `*instance_id_max_length` bytes and
/// `instance_id_max_length` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_get_instance_id(
    image: *mut c_void,
    instance_id: *mut c_char,
    instance_id_max_length: *mut usize,
) -> c_int {
    if image.is_null() || instance_id_max_length.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    if let Some(selected) = handle.selected_view() {
        return unsafe {
            rbd_mirror_image_get_instance_id(
                Arc::as_ptr(&selected).cast_mut().cast(),
                instance_id,
                instance_id_max_length,
            )
        };
    }
    let image_id = handle.observed.image_id.clone();
    let input = match enc_string_input(&image_id) {
        Ok(input) => input,
        Err(status) => return status,
    };
    let record = match handle._contexts.read_class_object_in(
        MIRROR_OBJECT,
        c"rbd",
        c"mirror_image_get",
        &input,
    ) {
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => return -libc::EINVAL,
        Ok(reply) if reply.is_empty() => return -libc::EINVAL,
        Err(error) => return read_errno(error),
        Ok(reply) => match dec_mirror_image_reply(&reply) {
            Ok(record) => record,
            Err(status) => return status,
        },
    };
    if record.state != STATE_ENABLED {
        return -libc::EINVAL;
    }
    let instance_input = match enc_string_input(&record.global_image_id) {
        Ok(input) => input,
        Err(status) => return status,
    };
    let reply = match handle._contexts.read_class_object_in(
        MIRROR_OBJECT,
        c"rbd",
        c"mirror_image_instance_get",
        &instance_input,
    ) {
        Ok(reply) if reply.is_empty() => return -libc::ENOENT,
        Err(error) => return read_errno(error),
        Ok(reply) => reply,
    };
    let mut reply_rest = reply.as_slice();
    let num = match dec_entity_inst_num(&mut reply_rest) {
        Ok(num) => num,
        Err(status) => return status,
    };
    if !reply_rest.is_empty() {
        return -libc::EIO;
    }
    let id_bytes = num.to_string().into_bytes();
    let needed = id_bytes.len().saturating_add(1);
    if unsafe { *instance_id_max_length } < needed {
        unsafe { *instance_id_max_length = needed };
        return -libc::ERANGE;
    }
    if instance_id.is_null() {
        return -libc::EINVAL;
    }
    unsafe {
        *instance_id_max_length = needed;
        ptr::copy_nonoverlapping(id_bytes.as_ptr(), instance_id.cast::<u8>(), id_bytes.len());
        instance_id.add(id_bytes.len()).write(0);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_mirror_collections_are_empty_without_accepting_bad_success_replies() {
        assert!(
            collection_result(Err(ClassReadError::Remote(-libc::ENOENT)), dec_instance_map)
                .unwrap()
                .is_empty()
        );
        assert!(
            collection_result(
                Err(ClassReadError::Remote(-libc::ENOENT)),
                dec_status_summary
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            collection_result(Ok(0u32.to_le_bytes().to_vec()), dec_instance_map)
                .unwrap()
                .is_empty()
        );
        assert!(
            collection_result(Ok(0u32.to_le_bytes().to_vec()), dec_status_summary)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            collection_result(Ok(Vec::new()), dec_instance_map),
            Err(-libc::EIO)
        );
        assert_eq!(
            collection_result(Ok(Vec::new()), dec_status_summary),
            Err(-libc::EIO)
        );
        assert_eq!(
            collection_result(Err(ClassReadError::Remote(-libc::EACCES)), dec_instance_map),
            Err(-libc::EACCES)
        );
        assert_eq!(
            collection_result(
                Err(ClassReadError::Remote(-libc::EACCES)),
                dec_status_summary
            ),
            Err(-libc::EACCES)
        );
    }

    #[test]
    fn mirror_image_get_mode_rejects_missing_arguments() {
        let mut mode = 0;
        assert_eq!(
            unsafe { rbd_mirror_image_get_mode(ptr::null_mut(), &mut mode) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_image_get_mode(ptr::null_mut(), ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn mirror_image_get_instance_id_rejects_missing_arguments() {
        let mut size = 0usize;
        let instance_id = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe { rbd_mirror_image_get_instance_id(ptr::null_mut(), instance_id, &mut size) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_image_get_instance_id(ptr::null_mut(), instance_id, ptr::null_mut())
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn mirror_image_decodes_a_journal_record() {
        let mut record = Vec::new();
        record.push(2); // struct_v
        record.push(1); // struct_compat
        record.extend_from_slice(&13u32.to_le_bytes()); // struct_len
        record.extend_from_slice(&7u32.to_le_bytes()); // global_image_id len
        record.extend_from_slice(b"glob-id");
        record.push(1); // state
        record.push(0); // mode
        let decoded = dec_mirror_image_reply(&record).unwrap();
        assert_eq!(decoded.mode, 0);
        assert_eq!(decoded.global_image_id, b"glob-id");
        assert_eq!(decoded.state, STATE_ENABLED);
    }

    #[test]
    fn mirror_image_rejects_trailing_bytes() {
        let mut record = Vec::new();
        record.push(2); // struct_v
        record.push(1); // struct_compat
        record.extend_from_slice(&6u32.to_le_bytes()); // struct_len
        record.extend_from_slice(&0u32.to_le_bytes()); // global_image_id (empty)
        record.push(2); // state
        record.push(0); // mode
        record.push(0); // trailing byte
        assert_eq!(dec_mirror_image_reply(&record), Err(-libc::EIO));
    }

    fn legacy_entity_inst(num: i64) -> Vec<u8> {
        let mut record = Vec::new();
        record.push(3); // entity type
        record.extend_from_slice(&num.to_le_bytes());
        record.push(0); // legacy address marker
        record.extend_from_slice(&[0, 0, 0]); // legacy type remainder
        record.extend_from_slice(&42u32.to_le_bytes()); // nonce
        record.extend_from_slice(&[0; 128]); // sockaddr storage
        record
    }

    #[test]
    fn entity_inst_uses_a_one_byte_type_and_consumes_the_address() {
        let record = legacy_entity_inst(28473);
        let mut rest = record.as_slice();
        assert_eq!(dec_entity_inst_num(&mut rest), Ok(28473));
        assert!(rest.is_empty());
    }

    #[test]
    fn instance_id_list_rejects_missing_arguments() {
        let mut len = 0usize;
        assert_eq!(
            unsafe {
                rbd_mirror_image_instance_id_list(
                    ptr::null_mut(),
                    ptr::null(),
                    4,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut len,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_image_instance_id_list(
                    ptr::null_mut(),
                    ptr::null(),
                    4,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn status_summary_rejects_missing_arguments() {
        let mut maxlen = 0usize;
        assert_eq!(
            unsafe {
                rbd_mirror_image_status_summary(
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut maxlen,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_image_status_summary(
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn instance_map_decodes_keys_and_consumes_each_address() {
        let mut record = Vec::new();
        record.extend_from_slice(&2u32.to_le_bytes());
        for (image, num) in [(b"img-1".as_slice(), 77i64), (b"img-2".as_slice(), 88)] {
            record.extend_from_slice(&(image.len() as u32).to_le_bytes());
            record.extend_from_slice(image);
            record.extend_from_slice(&legacy_entity_inst(num));
        }
        let entries = dec_instance_map(&record).unwrap();
        assert_eq!(
            entries,
            vec![(b"img-1".to_vec(), 77), (b"img-2".to_vec(), 88)]
        );
    }

    #[test]
    fn status_summary_map_decodes_the_pinned_one_byte_key() {
        // Pinned capture: rbdrec_status_summary__rbd_mirroring.cap.
        let record = [
            1, 0, 0, 0, // map count
            0, // MirrorImageStatusState::UNKNOWN
            3, 0, 0, 0, // count
        ];
        let entries = dec_status_summary(&record).unwrap();
        assert_eq!(entries, vec![(0, 3)]);
    }

    #[test]
    fn empty_instance_and_summary_replies_are_rejected() {
        assert_eq!(dec_instance_map(&[]), Err(-libc::EIO));
        assert_eq!(dec_status_summary(&[]), Err(-libc::EIO));
    }

    #[test]
    fn status_summary_map_rejects_an_unbounded_count() {
        let record = u32::MAX.to_le_bytes();
        assert_eq!(dec_status_summary(&record), Err(-libc::EIO));
    }
}
