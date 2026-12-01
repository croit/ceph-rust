// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C mirror-image info entry points: the promotion state of
//! `rbd_mirror_image_get_info` and `rbd_mirror_image_info_list`.

use super::mirror_image::{
    MODE_JOURNAL, MODE_SNAPSHOT, SNAP_STATE_NON_PRIMARY, SNAP_STATE_NON_PRIMARY_DEMOTED,
    SNAP_STATE_PRIMARY, SNAP_STATE_PRIMARY_DEMOTED,
};
use super::wire::{c_string, copy_bytes, dec, dec_u32, enc_string_input};
use super::{
    ImageHandle, context_errno, head_errno,
    mirror_image::{
        MirrorImageRecord, dec_mirror_image, dec_mirror_image_reply, journal_codec_errno,
    },
    mirror_status::RbdMirrorImageInfo,
    open_contexts, read_errno,
};
use crate::rados_context::{ClassReadError, RadosContextPair};
use rustyrbd::{
    SnapshotNamespace, decode_journal_tag_set, decode_tag_data, journal_tag_list_input,
};
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    sync::Arc,
};

const MIRROR_OBJECT: &CStr = c"rbd_mirroring";
const JOURNAL_CLASS: &CStr = c"journal";

/// Pinned journal tag-list page size.
const TAG_LIST_MAX_RETURN: u64 = 64;

/// Maximum number of entries accepted from one class reply.
const MAX_WIRE_ENTRIES: usize = 65_536;
/// Minimum bytes occupied by one mirror-image map entry.
const MIN_MIRROR_IMAGE_MAP_ENTRY_BYTES: usize = 17;

/// Pinned `cls::rbd::MirrorImageState` values.
const STATE_CREATING: i32 = 3;
const STATE_ENABLED: i32 = 1;
const STATE_DISABLED: i32 = 2;

/// Pinned journal tag owner UUID of the local mirror daemon.
const LOCAL_MIRROR_UUID: &[u8] = b"";
const ORPHAN_MIRROR_UUID: &[u8] = b"<orphan>";

/// The promotion state of a mirrored image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PromotionState {
    Primary,
    NonPrimary,
    Orphan,
    Unknown,
}

/// Decoded promotion state of one image.
pub(super) struct MirrorInfo {
    pub(super) global_id: Vec<u8>,
    pub(super) state: i32,
    pub(super) primary: bool,
}

/// Decode `map<std::string, cls::rbd::MirrorImage>`; the trailing status map
/// of the `mirror_image_status_list` reply is left unconsumed because the
/// promotion state only needs the image records.
fn dec_mirror_image_map(input: &[u8]) -> Result<Vec<(Vec<u8>, MirrorImageRecord)>, c_int> {
    if input.is_empty() {
        return Err(-libc::EIO);
    }
    let mut rest = input;
    let count = dec_u32(&mut rest)? as usize;
    if count > MAX_WIRE_ENTRIES || count > rest.len() / MIN_MIRROR_IMAGE_MAP_ENTRY_BYTES {
        return Err(-libc::EIO);
    }
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(count)
        .map_err(|_| -libc::ENOMEM)?;
    for _ in 0..count {
        let image_id = dec(&mut rest)?;
        let (record, tail) = dec_mirror_image(rest)?;
        rest = tail;
        entries.push((image_id, record));
    }
    Ok(entries)
}

/// Read the mirror UUID owning the newest tag of the image journal. Returns
/// `None` when no tag can be read, matching the reference's suppressed
/// -ENOENT.
fn journal_tag_owner(
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> Result<Option<Vec<u8>>, c_int> {
    let mut object = Vec::new();
    object
        .try_reserve_exact(image_id.len().saturating_add(8))
        .map_err(|_| -libc::ENOMEM)?;
    object.extend_from_slice(b"journal.");
    object.extend_from_slice(image_id);
    let object = c_string(&object)?;
    match newest_journal_tag(contexts, &object, None)? {
        Some(tag) => decode_tag_data(&tag.1)
            .map_err(|_| -libc::EIO)
            .map(|data| Some(data.owner)),
        None => Ok(None),
    }
}

/// Zero is both a valid first tag and the class API's initial cursor.
fn valid_tag_page(tags: &[rustyrbd::JournalTag<'_>], cursor: u64, first_page: bool) -> bool {
    (first_page || tags.iter().all(|tag| tag.tid > cursor))
        && tags.windows(2).all(|pair| pair[0].tid < pair[1].tid)
}

/// Read all pages with a monotonic cursor; retain only the newest matching tag.
pub(super) fn newest_journal_tag(
    contexts: &RadosContextPair,
    object: &std::ffi::CStr,
    class: Option<u64>,
) -> Result<Option<(u64, Vec<u8>)>, c_int> {
    let mut cursor = 0u64;
    let mut first_page = true;
    let mut newest = None;
    loop {
        let input = journal_tag_list_input(cursor, TAG_LIST_MAX_RETURN, b"", class)
            .map_err(journal_codec_errno)?;
        let reply = match contexts.read_class_object_in(object, JOURNAL_CLASS, c"tag_list", &input)
        {
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => return Ok(None),
            Err(error) => return Err(read_errno(error)),
            Ok(reply) => reply,
        };
        let tags = decode_journal_tag_set(&reply).map_err(|error| {
            if error == denc::Error::NoSpace {
                -libc::ENOMEM
            } else {
                -libc::EBADMSG
            }
        })?;
        if tags.len() > TAG_LIST_MAX_RETURN as usize {
            return Err(-libc::EBADMSG);
        }
        if !valid_tag_page(&tags, cursor, first_page) {
            return Err(-libc::EBADMSG);
        }
        first_page = false;
        let full = tags.len() == TAG_LIST_MAX_RETURN as usize;
        if let Some(last) = tags.into_iter().last() {
            cursor = last.tid;
            newest = Some((last.tid, last.data.to_vec()));
        }
        if !full {
            return Ok(newest);
        }
    }
}

/// Determine the promotion state from the journal tag owner. A missing
/// journal or tag set is an error, matching the reference's
/// `is_tag_owner` failure.
pub(super) fn journal_promotion(
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> Result<PromotionState, c_int> {
    let owner = journal_tag_owner(contexts, image_id)?;
    let Some(owner) = owner else {
        return Err(-libc::ENOENT);
    };
    if owner == LOCAL_MIRROR_UUID {
        Ok(PromotionState::Primary)
    } else if owner == ORPHAN_MIRROR_UUID {
        Ok(PromotionState::Orphan)
    } else {
        Ok(PromotionState::NonPrimary)
    }
}

/// Determine the promotion state from the newest snapshot carrying a mirror
/// namespace.
pub(super) fn snapshot_promotion(
    contexts: &RadosContextPair,
    image_id: &[u8],
    state: i32,
) -> Result<PromotionState, c_int> {
    let mut pair = contexts.duplicate_metadata_pair().map_err(context_errno)?;
    let image_id_owned = copy_bytes(image_id)?;
    let observed = match pair.observe_read_only_head_by_id_allocated(image_id_owned) {
        Ok(observed) => observed,
        Err(error) => {
            if head_errno(error) == -libc::ENOENT && state == STATE_CREATING {
                return Ok(PromotionState::Unknown);
            }
            return Err(head_errno(error));
        }
    };
    for &snapshot_id in &observed.head.snap_context().ids {
        let info = match pair.observe_snapshot_info_allocated(image_id, snapshot_id) {
            Ok(info) => info,
            Err(error) => return Err(read_errno(error)),
        };
        if info.user_version != observed.head.user_version() {
            return Err(-libc::EAGAIN);
        }
        let SnapshotNamespace::Mirror {
            state, complete, ..
        } = info.value.namespace
        else {
            continue;
        };
        return Ok(match state {
            SNAP_STATE_PRIMARY => PromotionState::Primary,
            SNAP_STATE_NON_PRIMARY => PromotionState::NonPrimary,
            SNAP_STATE_PRIMARY_DEMOTED => PromotionState::Orphan,
            SNAP_STATE_NON_PRIMARY_DEMOTED => {
                if complete {
                    PromotionState::Orphan
                } else {
                    PromotionState::NonPrimary
                }
            }
            _ => PromotionState::Unknown,
        });
    }
    Ok(PromotionState::Unknown)
}

/// Run the pinned get-info algorithm for one image ID: the `rbd_mirroring`
/// record, then the journal tag owner (journal mode) or the snapshot mirror
/// namespace (snapshot mode). A missing mirroring record reports the pinned
/// disabled state without an error.
pub(super) fn get_mirror_info(
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> Result<MirrorInfo, c_int> {
    let input = enc_string_input(image_id)?;
    let reply =
        match contexts.read_class_object_in(MIRROR_OBJECT, c"rbd", c"mirror_image_get", &input) {
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {
                return Ok(MirrorInfo {
                    global_id: Vec::new(),
                    state: STATE_DISABLED,
                    primary: false,
                });
            }
            Ok(reply) if reply.is_empty() => return Err(-libc::EIO),
            Err(error) => return Err(read_errno(error)),
            Ok(reply) => reply,
        };
    let record = dec_mirror_image_reply(&reply)?;
    let promotion = match record.mode {
        MODE_JOURNAL => match journal_promotion(contexts, image_id) {
            Ok(promotion) => promotion,
            // A missing journal tag set is suppressed by the reference: the
            // record state is reported and the image is not primary.
            Err(status) if status == -libc::ENOENT => PromotionState::NonPrimary,
            Err(status) => return Err(status),
        },
        MODE_SNAPSHOT => snapshot_promotion(contexts, image_id, record.state)?,
        _ => return Err(-libc::EOPNOTSUPP),
    };
    Ok(MirrorInfo {
        global_id: record.global_image_id,
        state: record.state,
        primary: promotion == PromotionState::Primary,
    })
}

/// The get-info algorithm with the reference's "not found is not an error"
/// rule: a `-ENOENT` from the read reports the pinned disabled info.
pub(super) fn get_mirror_info_or_disabled(
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> Result<MirrorInfo, c_int> {
    match get_mirror_info(contexts, image_id) {
        Err(status) if status == -libc::ENOENT => Ok(MirrorInfo {
            global_id: Vec::new(),
            state: STATE_DISABLED,
            primary: false,
        }),
        result => result,
    }
}

fn fill_info(info: &mut RbdMirrorImageInfo, result: &MirrorInfo) -> c_int {
    let global_id = match c_string(result.global_id.as_slice()) {
        Ok(value) => value,
        Err(status) => return status,
    };
    info.global_id = global_id.into_raw();
    info.state = result.state;
    info.primary = result.primary;
    0
}

/// Read the mirror promotion state of an opened image.
///
/// # Safety
/// `image` must be a live handle returned by this library; `info` is
/// writable for one `RbdMirrorImageInfo` and `info_size` is its size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_get_info(
    image: *mut c_void,
    info: *mut RbdMirrorImageInfo,
    info_size: usize,
) -> c_int {
    if std::mem::size_of::<RbdMirrorImageInfo>() != info_size {
        return -libc::ERANGE;
    }
    if image.is_null() || info.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    if let Some(selected) = handle.selected_view() {
        return unsafe {
            rbd_mirror_image_get_info(Arc::as_ptr(&selected).cast_mut().cast(), info, info_size)
        };
    }
    let image_id = handle.observed.image_id.clone();
    let result = match get_mirror_info(&handle._contexts, &image_id) {
        Ok(result) => result,
        Err(status) => return status,
    };
    unsafe { fill_info(&mut *info, &result) }
}

/// Free the string allocated by `rbd_mirror_image_get_info`.
///
/// # Safety
/// `info` is a live `RbdMirrorImageInfo` filled by
/// `rbd_mirror_image_get_info` or `rbd_mirror_image_info_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_get_info_cleanup(info: *mut RbdMirrorImageInfo) {
    if info.is_null() {
        return;
    }
    let global_id = unsafe { (*info).global_id };
    if !global_id.is_null() {
        unsafe {
            let _ = CString::from_raw(global_id);
        }
    }
}

/// List the mirror promotion state of the pool's enabled images.
///
/// # Safety
/// `io` is a live ioctx; non-null `mode_filter` is readable, `start_id` is
/// NUL-terminated or null; non-null `image_ids`, `mode_entries` and
/// `info_entries` are writable for `max` slots; `num_entries` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_info_list(
    io: *mut c_void,
    mode_filter: *const c_int,
    start_id: *const c_char,
    max: usize,
    image_ids: *mut *mut c_char,
    mode_entries: *mut c_int,
    info_entries: *mut RbdMirrorImageInfo,
    num_entries: *mut usize,
) -> c_int {
    if io.is_null() || num_entries.is_null() {
        return -libc::EINVAL;
    }
    if max > 0 && (image_ids.is_null() || mode_entries.is_null() || info_entries.is_null()) {
        return -libc::EINVAL;
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let filter = if mode_filter.is_null() {
        None
    } else {
        Some(unsafe { *mode_filter })
    };
    let mut last_read = if start_id.is_null() {
        Vec::new()
    } else {
        match copy_bytes(unsafe { CStr::from_ptr(start_id) }.to_bytes()) {
            Ok(start) => start,
            Err(status) => return status,
        }
    };
    let mut slot = 0usize;
    while slot < max {
        let mut input = match enc_string_input(&last_read) {
            Ok(input) => input,
            Err(status) => return status,
        };
        input.extend_from_slice(&(max as u64).to_le_bytes());
        let reply = match contexts.read_class_object_in(
            MIRROR_OBJECT,
            c"rbd",
            c"mirror_image_status_list",
            &input,
        ) {
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => break,
            Err(error) => return read_errno(error),
            Ok(reply) => reply,
        };
        let page = match dec_mirror_image_map(&reply) {
            Ok(page) => page,
            Err(status) => return status,
        };
        if page.is_empty() {
            break;
        }
        let next_last_read = page.last().expect("non-empty page").0.clone();
        for (image_id, record) in page {
            if filter.is_some_and(|wanted| wanted != record.mode) || record.state != STATE_ENABLED {
                continue;
            }
            let result = match get_mirror_info(&contexts, &image_id) {
                Ok(result) => result,
                Err(_) => continue,
            };
            if slot >= max {
                break;
            }
            let image_id_c = match c_string(image_id.as_slice()) {
                Ok(value) => value,
                Err(status) => return status,
            };
            let global_id_c = match c_string(result.global_id.as_slice()) {
                Ok(value) => value,
                Err(status) => return status,
            };
            unsafe {
                *image_ids.add(slot) = image_id_c.into_raw();
                *mode_entries.add(slot) = record.mode;
                *info_entries.add(slot) = RbdMirrorImageInfo {
                    global_id: global_id_c.into_raw(),
                    state: result.state,
                    primary: result.primary,
                };
            };
            slot += 1;
        }
        last_read = next_last_read;
    }
    unsafe { *num_entries = slot };
    0
}

/// Free the strings allocated by `rbd_mirror_image_info_list`.
///
/// # Safety
/// `image_ids` and `info_entries` are live arrays of `num_entries` slots
/// from `rbd_mirror_image_info_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_info_list_cleanup(
    image_ids: *mut *mut c_char,
    info_entries: *mut RbdMirrorImageInfo,
    num_entries: usize,
) {
    if image_ids.is_null() || info_entries.is_null() {
        return;
    }
    for slot in 0..num_entries {
        let id = unsafe { *image_ids.add(slot) };
        let global_id = unsafe { (*info_entries.add(slot)).global_id };
        unsafe {
            if !id.is_null() {
                let _ = CString::from_raw(id);
            }
            if !global_id.is_null() {
                let _ = CString::from_raw(global_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn get_info_rejects_missing_arguments() {
        let info = ptr::null_mut::<RbdMirrorImageInfo>();
        assert_eq!(
            unsafe { rbd_mirror_image_get_info(ptr::null_mut(), info, 16) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_image_get_info(ptr::null_mut(), ptr::null_mut(), 16) },
            -libc::EINVAL
        );
    }

    #[test]
    fn get_info_rejects_a_wrong_struct_size() {
        let mut info = RbdMirrorImageInfo {
            global_id: ptr::null_mut(),
            state: 0,
            primary: false,
        };
        assert_eq!(
            unsafe { rbd_mirror_image_get_info(ptr::null_mut(), &mut info, 15) },
            -libc::ERANGE
        );
    }

    #[test]
    fn get_info_cleanup_frees_the_global_id() {
        let global_id = CString::new("global-1").unwrap().into_raw();
        let mut info = RbdMirrorImageInfo {
            global_id,
            state: 1,
            primary: true,
        };
        unsafe { rbd_mirror_image_get_info_cleanup(&mut info) };
    }

    #[test]
    fn info_list_rejects_missing_arguments() {
        let mut count = 0usize;
        assert_eq!(
            unsafe {
                rbd_mirror_image_info_list(
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                    4,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut count,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_image_info_list(
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_image_info_list(
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                    4,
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
    fn info_list_rejects_missing_output_arrays() {
        let mut count = 0usize;
        assert_eq!(
            unsafe {
                rbd_mirror_image_info_list(
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                    4,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut count,
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn journal_tag_zero_is_valid_only_on_the_initial_page() {
        let tag = |tid: u64| rustyrbd::JournalTag {
            tid,
            tag_class: 0,
            data: &[],
        };
        let tags = vec![tag(0), tag(1)];
        assert!(valid_tag_page(&tags, 0, true));
        assert!(!valid_tag_page(&tags, 0, false));
        assert!(!valid_tag_page(&[tag(1), tag(1)], 0, true));
        assert!(valid_tag_page(&[tag(2)], 1, false));
    }

    #[test]
    fn empty_mirror_image_reply_is_rejected() {
        assert_eq!(dec_mirror_image_map(&[]), Err(-libc::EIO));
    }

    #[test]
    fn mirror_image_map_decodes_keys_and_records() {
        let mut record = Vec::new();
        record.extend_from_slice(&2u32.to_le_bytes());
        for (key, state, mode) in [(b"img-a", 1i32, 0i32), (b"img-b", 2, 1)] {
            record.extend_from_slice(&(key.len() as u32).to_le_bytes());
            record.extend_from_slice(key);
            record.push(2); // struct_v
            record.push(1); // struct_compat
            record.extend_from_slice(&13u32.to_le_bytes()); // struct_len
            record.extend_from_slice(&7u32.to_le_bytes()); // global id len
            record.extend_from_slice(b"glob-id");
            record.push(state as u8);
            record.push(mode as u8);
        }
        let entries = dec_mirror_image_map(&record).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, b"img-a");
        assert_eq!(entries[0].1.mode, MODE_JOURNAL);
        assert_eq!(entries[0].1.state, STATE_ENABLED);
        assert_eq!(entries[1].0, b"img-b");
        assert_eq!(entries[1].1.mode, MODE_SNAPSHOT);
        assert_eq!(entries[1].1.state, STATE_DISABLED);
    }
}
