// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C pool trash mutation entry points (move, restore, remove, purge).

use super::diff_iterate::allocated_head_bytes;
use super::{
    context_errno, open_contexts, open_read_only_with_pair, read_errno,
    wire::{dec, enc},
};
use crate::rados_context::{ClassReadError, MonCommand, RadosContextPair};
use denc::types::Time;
use rustyrados::diag;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr,
    time::{SystemTime, UNIX_EPOCH},
};

type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

pub(super) const TRASH_IMAGE_SOURCE_USER: u8 = 0;
const TRASH_IMAGE_SOURCE_MIRRORING: u8 = 1;
pub(super) const TRASH_IMAGE_SOURCE_REMOVING: u8 = 3;
pub(super) const TRASH_IMAGE_SOURCE_USER_PARENT: u8 = 4;
const TRASH_LIST_PAGE_SIZE: u64 = 1024;
pub(super) const STATE_NORMAL: u8 = 0;
pub(super) const STATE_MOVING: u8 = 1;
pub(super) const STATE_REMOVING: u8 = 2;
const STATE_RESTORING: u8 = 3;

/// `EUCLEAN` ("Structure needs cleaning") is not exposed by `libc` on every
/// target; the pinned wire contract uses its Linux value.
pub(super) const EUCLEAN: i32 = 117;

#[derive(Clone, Debug, PartialEq)]
struct PoolUsage {
    name: Vec<u8>,
    percent_used: f64,
    bytes_used: u64,
    max_avail: u64,
}

#[derive(Clone)]
struct UsageCandidate {
    image_id: Vec<u8>,
    deferment_end_time: u32,
    deferment_end_nsec: u32,
    data_pool_id: i64,
    data_pool_name: Vec<u8>,
}

fn u32_at(input: &mut &[u8]) -> Result<u32, c_int> {
    let Some(prefix) = input.get(..4) else {
        return Err(-libc::EIO);
    };
    let value = u32::from_le_bytes(prefix.try_into().map_err(|_| -libc::EIO)?);
    *input = &input[4..];
    Ok(value)
}

/// One decoded trash entry: image ID plus the fields the mutation and public
/// list paths use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TrashRecord {
    pub(crate) image_id: Vec<u8>,
    pub(crate) source: u8,
    pub(crate) name: Vec<u8>,
    pub(crate) deletion_time: u32,
    pub(crate) deferment_end_time: u32,
    pub(crate) deferment_end_nsec: u32,
    pub(crate) state: u8,
}

/// The `TrashImageSpec` fields without the image ID.
struct TrashSpecFields {
    source: u8,
    name: Vec<u8>,
    deletion_time: u32,
    deferment_end_time: u32,
    deferment_end_nsec: u32,
    state: u8,
}

/// Encode one `TrashImageSpec` (version 2, compat 1) with `u8` source and
/// state and `utime_t` (u32 seconds plus u32 nanoseconds) timestamps.
fn encode_trash_spec(
    source: u8,
    name: &[u8],
    deletion: (u32, u32),
    deferment: (u32, u32),
    state: u8,
) -> Result<Vec<u8>, c_int> {
    let mut body = Vec::new();
    body.push(source);
    enc(name, &mut body)?;
    body.extend_from_slice(&deletion.0.to_le_bytes());
    body.extend_from_slice(&deletion.1.to_le_bytes());
    body.extend_from_slice(&deferment.0.to_le_bytes());
    body.extend_from_slice(&deferment.1.to_le_bytes());
    body.push(state);
    let mut out = Vec::with_capacity(6 + body.len());
    out.push(2u8);
    out.push(1u8);
    let len = u32::try_from(body.len()).map_err(|_| -libc::E2BIG)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode one `TrashImageSpec` from the start of `input`.
///
/// Version 1 has no state field. Version 2 appends the one-byte state.
fn decode_trash_spec(input: &mut &[u8]) -> Result<TrashSpecFields, c_int> {
    let Some(version) = input.first() else {
        return Err(-libc::EIO);
    };
    if !matches!(*version, 1 | 2) {
        return Err(-libc::EIO);
    }
    let version = *version;
    let Some(compat) = input.get(1) else {
        return Err(-libc::EIO);
    };
    if *compat != 1 {
        return Err(-libc::EIO);
    }
    let Some(len_prefix) = input.get(2..6) else {
        return Err(-libc::EIO);
    };
    let len = u32::from_le_bytes(len_prefix.try_into().map_err(|_| -libc::EIO)?) as usize;
    let Some(body) = input.get(6..6 + len) else {
        return Err(-libc::EIO);
    };
    *input = &input[6 + len..];
    let mut rest = body;
    let Some(&source) = rest.first() else {
        return Err(-libc::EIO);
    };
    rest = &rest[1..];
    let name = dec(&mut rest)?;
    let deletion_time = u32_at(&mut rest)?;
    let _deletion_nsec = u32_at(&mut rest)?;
    let deferment_end_time = u32_at(&mut rest)?;
    let deferment_end_nsec = u32_at(&mut rest)?;
    let state = if version >= 2 {
        let Some(&state) = rest.first() else {
            return Err(-libc::EIO);
        };
        rest = &rest[1..];
        state
    } else {
        0
    };
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(TrashSpecFields {
        source,
        name,
        deletion_time,
        deferment_end_time,
        deferment_end_nsec,
        state,
    })
}

/// Decode a `trash_list` reply: a `u32` count of (image ID, spec) pairs.
fn decode_trash_list(reply: &[u8]) -> Result<Vec<TrashRecord>, c_int> {
    let mut rest = reply;
    let count = u32_at(&mut rest)? as usize;
    // Match the core denc count bound before reserving from provider input.
    // Every entry consumes bytes; a count-only corrupt reply cannot allocate.
    if count > rest.len() {
        return Err(-libc::EIO);
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let image_id = dec(&mut rest)?;
        let fields = decode_trash_spec(&mut rest)?;
        records.push(TrashRecord {
            image_id,
            source: fields.source,
            name: fields.name,
            deletion_time: fields.deletion_time,
            deferment_end_time: fields.deferment_end_time,
            deferment_end_nsec: fields.deferment_end_nsec,
            state: fields.state,
        });
    }
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(records)
}

fn now_sec() -> u32 {
    Time::now().to_wire().sec
}

pub(crate) fn trash_list_all(contexts: &RadosContextPair) -> Result<Vec<TrashRecord>, c_int> {
    let mut cursor = Vec::new();
    let mut records = Vec::new();
    loop {
        let mut input = Vec::new();
        enc(&cursor, &mut input)?;
        // Match the public listing page bound; u64::MAX narrows to a
        // negative internal class batch count and cannot bound the reply.
        input.extend_from_slice(&TRASH_LIST_PAGE_SIZE.to_le_bytes());
        let reply = match contexts.read_class_object_in(c"rbd_trash", c"rbd", c"trash_list", &input)
        {
            Ok(reply) => reply,
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => return Ok(records),
            Err(error) => return Err(read_errno(error)),
        };
        let page = decode_trash_list(&reply)?;
        if page.is_empty() {
            return Ok(records);
        }
        validate_trash_page(&page, &cursor)?;
        cursor = page.last().expect("nonempty trash page").image_id.clone();
        records.extend(page);
        // Only an empty page proves completion. A capped/partial nonempty
        // reply advances its last raw ID, including hidden REMOVING entries.
    }
}

fn validate_trash_page(page: &[TrashRecord], cursor: &[u8]) -> Result<(), c_int> {
    if page.len() as u64 > TRASH_LIST_PAGE_SIZE {
        return Err(-libc::EBADMSG);
    }
    let mut previous = cursor;
    for record in page {
        if record.image_id.as_slice() <= previous {
            return Err(-libc::EBADMSG);
        }
        previous = &record.image_id;
    }
    Ok(())
}

pub(super) fn trash_get(
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> Result<TrashRecord, c_int> {
    let mut input = Vec::new();
    enc(image_id, &mut input)?;
    let reply = contexts
        .read_class_object_in(c"rbd_trash", c"rbd", c"trash_get", &input)
        .map_err(read_errno)?;
    let mut rest = reply.as_slice();
    let fields = decode_trash_spec(&mut rest)?;
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(TrashRecord {
        image_id: image_id.to_vec(),
        source: fields.source,
        name: fields.name,
        deletion_time: fields.deletion_time,
        deferment_end_time: fields.deferment_end_time,
        deferment_end_nsec: fields.deferment_end_nsec,
        state: fields.state,
    })
}

fn trash_state_set_input(image_id: &[u8], state: u8, expect: u8) -> Result<Vec<u8>, c_int> {
    let mut input = Vec::new();
    enc(image_id, &mut input)?;
    input.push(state);
    input.push(expect);
    Ok(input)
}

pub(super) fn trash_state_set(
    contexts: &mut RadosContextPair,
    image_id: &[u8],
    state: u8,
    expect: u8,
) -> c_int {
    let input = match trash_state_set_input(image_id, state, expect) {
        Ok(input) => input,
        Err(status) => return status,
    };
    contexts.class_write_object(c"rbd_trash", c"trash_state_set", &input)
}

/// Read the image ID stored in one `rbd_id.<name>` object. A missing object
/// is `Ok(None)`.
pub(super) fn id_object_value(
    contexts: &RadosContextPair,
    object: &CStr,
) -> Result<Option<Vec<u8>>, c_int> {
    let reply = match contexts.read_class_object_in(object, c"rbd", c"get_id", b"") {
        Ok(reply) => reply,
        Err(error) => match read_errno(error) {
            status if status == -libc::ENOENT => return Ok(None),
            status => return Err(status),
        },
    };
    let mut rest = reply.as_slice();
    let id = dec(&mut rest)?;
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(Some(id))
}

/// Move one image into the pool trash.
/// # Safety
/// `io` is a live ioctx and `name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_trash_move(io: *mut c_void, name: *const c_char, delay: u64) -> c_int {
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { CStr::from_ptr(name) };
    let name_bytes = name.to_bytes();
    if name_bytes.is_empty() {
        return -libc::EINVAL;
    }
    trash_move_with_source(io, name, delay, TRASH_IMAGE_SOURCE_USER)
        .map_or_else(|status| status, |_| 0)
}

fn resumable_move_state(source: u8, state: u8) -> bool {
    state == STATE_MOVING
        || (source == TRASH_IMAGE_SOURCE_REMOVING
            && (state == STATE_NORMAL || state == STATE_REMOVING))
}

/// Whether `<name>.rbd` exists, the format-1 detection of the addendum's
/// `rbd_remove`/`rbd_trash_move` steps. The probe is shared with the migration
/// source detection (one implementation).
pub(super) fn legacy_header_present(
    contexts: &RadosContextPair,
    name: &CStr,
) -> Result<bool, c_int> {
    contexts.legacy_header_present(name.to_bytes())
}

/// The interrupted trash record this call may resume: same original name,
/// matching source (and expected image ID), in a resumable state.
pub(super) fn resumable_trash_record(
    contexts: &RadosContextPair,
    name: &CStr,
    source: u8,
    expected_id: Option<&[u8]>,
) -> Result<Option<TrashRecord>, c_int> {
    Ok(trash_list_all(contexts)?.into_iter().find(|record| {
        record.source == source
            && record.name == name.to_bytes()
            && expected_id.is_none_or(|expected| expected == record.image_id)
            && resumable_move_state(source, record.state)
    }))
}

/// Where the move stage of one name continues.
#[derive(Debug, PartialEq, Eq)]
enum MoveTarget {
    /// The durable record already records the finished move stage.
    Settled(Vec<u8>),
    /// Run the move stage, fresh or resuming a `MOVING` record.
    Continue { id: Vec<u8>, already_moving: bool },
}

/// A resumable record is already past its move stage in `NORMAL`/`REMOVING`
/// and only needs the permanent removal; a `MOVING` one resumes the stage.
fn record_target(record: TrashRecord) -> MoveTarget {
    if record.state == STATE_NORMAL || record.state == STATE_REMOVING {
        MoveTarget::Settled(record.image_id)
    } else {
        MoveTarget::Continue {
            id: record.image_id,
            already_moving: true,
        }
    }
}

/// What `rbd_remove` found for a name without a format-2 directory identity.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RemovalMove {
    /// A trash record owns the name: continue the format-2 removal by ID.
    Trash(Vec<u8>),
    /// A format-1 image exists and is removed directly.
    LegacyImage,
    /// Neither identity exists: the unknown-format branch of the addendum.
    Absent,
}

/// The identity a name without a directory entry resolves to.
#[derive(Debug, PartialEq, Eq)]
enum MissingName {
    /// An interrupted move or removal record owns the name.
    Record(TrashRecord),
    /// Only a format-1 `<name>.rbd` header exists.
    LegacyImage,
    /// Neither a record nor a header exists.
    Absent,
}

/// `rbd_trash_move` for a missing directory identity: a real format-1 header
/// refuses before the interrupted-move search, which then ends `-ENOENT`.
fn move_missing_name(
    legacy_header_present: impl FnOnce() -> Result<bool, c_int>,
    record: impl FnOnce() -> Result<Option<TrashRecord>, c_int>,
) -> Result<TrashRecord, c_int> {
    if legacy_header_present()? {
        return Err(-libc::EOPNOTSUPP);
    }
    record()?.ok_or(-libc::ENOENT)
}

/// `rbd_remove` for a missing directory identity: an interrupted removal
/// record wins over a format-1 image of the same name, so the header probe is
/// never consulted when a record exists. `rbd_move_to_trash_on_remove` is not
/// consulted either (ffi-format1-image.md, "Remove" steps 2-3).
fn removal_missing_name(
    record: impl FnOnce() -> Result<Option<TrashRecord>, c_int>,
    legacy_header_present: impl FnOnce() -> Result<bool, c_int>,
) -> Result<MissingName, c_int> {
    if let Some(record) = record()? {
        return Ok(MissingName::Record(record));
    }
    Ok(if legacy_header_present()? {
        MissingName::LegacyImage
    } else {
        MissingName::Absent
    })
}

pub(super) fn trash_move_with_source(
    io: *mut c_void,
    name: &CStr,
    delay: u64,
    source: u8,
) -> Result<Vec<u8>, c_int> {
    trash_move_checked(io, name, delay, source, None)
}

/// Move one name into the trash (`rbd_trash_move` and the failed-clone
/// rollback). A real format-1 header refuses with `-EOPNOTSUPP` before the
/// interrupted-move search (image-removal-lifecycle.md, "Trash move").
pub(super) fn trash_move_checked(
    io: *mut c_void,
    name: &CStr,
    delay: u64,
    source: u8,
    expected_id: Option<&[u8]>,
) -> Result<Vec<u8>, c_int> {
    let mut contexts = open_contexts(io)?;
    trash_move_pair(&mut contexts, name, delay, source, expected_id, false)
}

/// The trash move over an owned context pair. A migration source move
/// (`allow_group`) keeps a group membership the user trash move refuses with
/// `-EMLINK` (spec Q2).
pub(super) fn trash_move_pair(
    contexts: &mut RadosContextPair,
    name: &CStr,
    delay: u64,
    source: u8,
    expected_id: Option<&[u8]>,
    allow_group: bool,
) -> Result<Vec<u8>, c_int> {
    let target = match contexts.image_directory_id(name) {
        Ok(id) => MoveTarget::Continue {
            id,
            already_moving: false,
        },
        Err(status) if status == -libc::ENOENT => record_target(move_missing_name(
            || legacy_header_present(contexts, name),
            || resumable_trash_record(contexts, name, source, expected_id),
        )?),
        Err(status) => return Err(status),
    };
    match target {
        MoveTarget::Settled(id) => Ok(id),
        MoveTarget::Continue { id, already_moving } => commit_trash_move(
            contexts,
            &MoveRequest {
                name,
                delay,
                source,
                expected_id,
                allow_group,
            },
            &id,
            already_moving,
        ),
    }
}

/// Resolve the name for `rbd_remove`: the interrupted removal record wins over
/// a format-1 image of the same name, and only an unknown name reaches the
/// unknown-format branch (ffi-format1-image.md, "Remove" steps 1-3).
pub(super) fn removal_move_checked(
    io: *mut c_void,
    name: &CStr,
    delay: u64,
    source: u8,
    expected_id: Option<&[u8]>,
) -> Result<RemovalMove, c_int> {
    let mut contexts = open_contexts(io)?;
    let target = match contexts.image_directory_id(name) {
        Ok(id) => MoveTarget::Continue {
            id,
            already_moving: false,
        },
        Err(status) if status == -libc::ENOENT => {
            match removal_missing_name(
                || resumable_trash_record(&contexts, name, source, expected_id),
                || legacy_header_present(&contexts, name),
            )? {
                MissingName::Record(record) => record_target(record),
                MissingName::LegacyImage => return Ok(RemovalMove::LegacyImage),
                MissingName::Absent => return Ok(RemovalMove::Absent),
            }
        }
        Err(status) => return Err(status),
    };
    match target {
        MoveTarget::Settled(id) => Ok(RemovalMove::Trash(id)),
        MoveTarget::Continue { id, already_moving } => commit_trash_move(
            &mut contexts,
            &MoveRequest {
                name,
                delay,
                source,
                expected_id,
                allow_group: false,
            },
            &id,
            already_moving,
        )
        .map(RemovalMove::Trash),
    }
}

/// One trash move request: the name, the record fields and the caller's
/// identity and group policy.
#[derive(Clone, Copy)]
struct MoveRequest<'a> {
    name: &'a CStr,
    delay: u64,
    source: u8,
    expected_id: Option<&'a [u8]>,
    /// A migration source move keeps a group membership (spec Q2).
    allow_group: bool,
}

/// Run the durable move stage and its notification for one resolved identity.
fn commit_trash_move(
    contexts: &mut RadosContextPair,
    request: &MoveRequest<'_>,
    id: &[u8],
    already_moving: bool,
) -> Result<Vec<u8>, c_int> {
    let MoveRequest {
        name,
        delay,
        source,
        expected_id,
        allow_group,
    } = *request;
    let id = id.to_vec();
    if id.is_empty() {
        return Err(-libc::EINVAL);
    }
    if expected_id.is_some_and(|expected| expected != id) {
        return Err(-libc::ESTALE);
    }
    let temporary = contexts.duplicate_metadata_pair().map_err(context_errno)?;
    let mut retained = match crate::metadata_lifecycle::MetadataLifecycle::open(temporary, &id) {
        Ok(mut image) => {
            let mirror = image.with_head(|contexts, _, _| {
                super::mirror_image_enable::get_mirror_record(contexts, &id)
            })??;
            if mirror
                .as_ref()
                .is_some_and(|record| record.mode == super::mirror_image_enable::MODE_SNAPSHOT)
            {
                let status =
                    super::mirror_image_enable::disable_for_removal(contexts, &id, false, true);
                if status != 0 {
                    return Err(status);
                }
            }
            image.prepare().map_err(|_| -libc::EBUSY)?;
            image.with_head(|_, head, migration_active| {
                if migration_active {
                    Err(-libc::EBUSY)
                } else if head.group().is_some() && !allow_group {
                    Err(-libc::EMLINK)
                } else {
                    Ok(())
                }
            })??;
            if mirror
                .as_ref()
                .is_some_and(|record| record.mode != super::mirror_image_enable::MODE_SNAPSHOT)
            {
                let status = super::mirror_image_enable::disable_for_removal_with(
                    contexts,
                    &id,
                    false,
                    true,
                    |namespace, name| image.remove_snapshot(namespace, name),
                );
                if status != 0 {
                    return Err(status);
                }
            }
            Some(image)
        }
        Err(status) if status == -libc::ENOENT => None,
        Err(status) => return Err(status),
    };
    // Preparation closes before durable name/trash mutation, as in classic.
    if let Some(image) = retained.take() {
        let status = image.close();
        if status != 0 {
            diag!("WARNING RBD trash preparation close failed ({status})");
        }
    }
    let deletion = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| -libc::EIO)?;
    let seconds = u32::try_from(deletion.as_secs()).unwrap_or(u32::MAX);
    let deletion = (seconds, deletion.subsec_nanos());
    let deferment = (
        u64::from(seconds)
            .saturating_add(delay)
            .min(u64::from(u32::MAX)) as u32,
        deletion.1,
    );
    let moving = encode_trash_spec(source, name.to_bytes(), deletion, deferment, STATE_MOVING)?;
    let mut input = Vec::new();
    enc(&id, &mut input)?;
    input.extend_from_slice(&moving);
    let status = contexts.class_write_object(c"rbd_trash", c"trash_add", &input);
    if status < 0 && status != -libc::EEXIST {
        return Err(status);
    }

    if !already_moving {
        remove_move_identity(&mut *contexts, name, &id)?;
    }
    let normalized = trash_state_set(&mut *contexts, &id, STATE_NORMAL, STATE_MOVING);
    if normalized < 0 && normalized != -libc::EOPNOTSUPP {
        return Err(normalized);
    }
    let normal = encode_trash_spec(source, name.to_bytes(), deletion, deferment, STATE_NORMAL)?;
    let payload = trash_add_notification(&id, &normal)?;
    let status = contexts.notify_metadata_object(c"rbd_trash", &payload, 5_000);
    if status != 0 {
        diag!("WARNING RBD trash addition notification failed ({status})");
    }
    Ok(id)
}

/// Delete `rbd_id.<name>` only while it still names exactly `id`: the
/// versioned remove refuses a replacement between the identity read and the
/// delete. A foreign or malformed identity is `-ESTALE`; an absent one is done.
fn remove_identity_object(
    contexts: &mut RadosContextPair,
    name: &[u8],
    id: &[u8],
) -> Result<(), c_int> {
    let object = id_object_name(name)?;
    match contexts.read_metadata_class_versioned(&object, c"rbd", c"get_id", &[]) {
        Ok(record) => {
            let mut rest = record.value.as_slice();
            if dec(&mut rest)? != id || !rest.is_empty() {
                return Err(-libc::ESTALE);
            }
            let status = contexts.remove_metadata_object_version(&object, record.user_version);
            if status < 0 && status != -libc::ENOENT {
                return Err(status);
            }
            Ok(())
        }
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => Ok(()),
        Err(error) => Err(read_errno(error)),
    }
}

/// Guard ID-object deletion against replacement between its identity read and
/// removal. The directory class independently asserts both name/ID mappings.
fn remove_move_identity(
    contexts: &mut RadosContextPair,
    name: &CStr,
    id: &[u8],
) -> Result<(), c_int> {
    remove_identity_object(contexts, name.to_bytes(), id)?;
    let status = contexts.remove_image_directory_entry(name, id);
    if status < 0 && status != -libc::ENOENT {
        return Err(status);
    }
    Ok(())
}

fn trash_add_notification(id: &[u8], spec: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut body = 0u32.to_le_bytes().to_vec();
    enc(id, &mut body)?;
    body.extend_from_slice(spec);
    let mut output = vec![1, 1];
    output.extend_from_slice(
        &u32::try_from(body.len())
            .map_err(|_| -libc::E2BIG)?
            .to_le_bytes(),
    );
    output.extend_from_slice(&body);
    Ok(output)
}

fn trash_remove_notification(id: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut body = 1u32.to_le_bytes().to_vec();
    enc(id, &mut body)?;
    let mut output = vec![1, 1];
    output.extend_from_slice(
        &u32::try_from(body.len())
            .map_err(|_| -libc::E2BIG)?
            .to_le_bytes(),
    );
    output.extend_from_slice(&body);
    Ok(output)
}

pub(super) fn notify_trash_removed(contexts: &RadosContextPair, id: &[u8]) {
    let payload = match trash_remove_notification(id) {
        Ok(payload) => payload,
        Err(status) => {
            diag!("WARNING RBD trash removal notification encode failed ({status})");
            return;
        }
    };
    let status = contexts.notify_metadata_object(c"rbd_trash", &payload, 5_000);
    if status != 0 {
        diag!("WARNING RBD trash removal notification failed ({status})");
    }
}

/// Remove one trash entry record whose image is already retired (commit K4 and
/// the final step of the trash removal). A failed class call keeps the
/// (REMOVING) row so a later by-ID call can finish this idempotent step;
/// `-ENOENT` is the completed removal.
pub(super) fn trash_entry_remove(contexts: &mut RadosContextPair, id: &[u8]) -> Result<(), c_int> {
    let mut remove_input = Vec::new();
    enc(id, &mut remove_input)?;
    let status = contexts.class_write_object(c"rbd_trash", c"trash_remove", &remove_input);
    if status < 0 && status != -libc::ENOENT {
        diag!("WARNING RBD trash entry removal failed ({status})");
        return Ok(());
    }
    notify_trash_removed(contexts, id);
    Ok(())
}

#[cfg(feature = "lab-diagnostics")]
type RestoreLabHook = (unsafe extern "C" fn(u32, *mut c_void), usize);
#[cfg(feature = "lab-diagnostics")]
static RESTORE_LAB_HOOK: std::sync::Mutex<Option<RestoreLabHook>> = std::sync::Mutex::new(None);
#[cfg(feature = "lab-diagnostics")]
static RESTORE_LAB_MUTATIONS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Observe every successful durable restore mutation with its 1-based index.
/// The lab crash matrix stops the process at one index and resumes elsewhere.
/// # Safety
/// `callback` and `data` stay valid until the hook is replaced or the process
/// exits.
#[cfg(feature = "lab-diagnostics")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lab_arm_trash_restore_stop(
    callback: unsafe extern "C" fn(u32, *mut c_void),
    data: *mut c_void,
) {
    RESTORE_LAB_MUTATIONS.store(0, std::sync::atomic::Ordering::Release);
    *RESTORE_LAB_HOOK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner()) = Some((callback, data as usize));
}

/// Report one successful durable restore mutation to the diagnostics hook.
/// Production builds compile the call away.
#[inline]
fn lab_restore_mutated() {
    #[cfg(feature = "lab-diagnostics")]
    {
        use std::sync::atomic::Ordering;
        let index = RESTORE_LAB_MUTATIONS.fetch_add(1, Ordering::AcqRel) + 1;
        let hook = *RESTORE_LAB_HOOK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some((callback, data)) = hook {
            unsafe { callback(index, data as *mut c_void) };
        }
    }
}

/// The durable surface of `rbd_trash_restore`: one method call is one durable
/// mutation. The production implementation drives the `rbd_trash`,
/// `rbd_directory` and `rbd_id.<name>` class operations; the unit tests use an
/// in-memory provider to stop at every mutation boundary.
trait RestoreStore {
    fn record(&mut self, id: &[u8]) -> Result<TrashRecord, c_int>;
    fn set_state(&mut self, id: &[u8], state: u8, expect: u8) -> c_int;
    fn directory_id(&mut self, name: &[u8]) -> Result<Vec<u8>, c_int>;
    fn id_value(&mut self, name: &[u8]) -> Result<Option<Vec<u8>>, c_int>;
    fn create_id(&mut self, name: &[u8], id: &[u8]) -> c_int;
    fn remove_id(&mut self, name: &[u8], id: &[u8]) -> c_int;
    fn add_directory(&mut self, name: &[u8], id: &[u8]) -> c_int;
    fn remove_entry(&mut self, id: &[u8]) -> c_int;
    fn notify_removed(&mut self, id: &[u8]);
    /// The restored image's header features (read-only).
    fn image_features(&mut self, id: &[u8]) -> Result<u64, c_int>;
    /// The pool mirror mode; `-ENOENT` is a pool without `rbd_mirroring`.
    fn pool_mirror_mode(&mut self) -> Result<u32, c_int>;
    /// Internal journal-mode mirror enable by image ID (E1, E2, E4).
    fn enable_journal_mirror(&mut self, id: &[u8]) -> Result<(), c_int>;
}

fn id_object_name(name: &[u8]) -> Result<CString, c_int> {
    let mut object = b"rbd_id.".to_vec();
    object.extend_from_slice(name);
    CString::new(object).map_err(|_| -libc::EINVAL)
}

struct RadosRestore<'a> {
    contexts: &'a mut RadosContextPair,
}

impl RestoreStore for RadosRestore<'_> {
    fn record(&mut self, id: &[u8]) -> Result<TrashRecord, c_int> {
        trash_get(self.contexts, id)
    }

    fn set_state(&mut self, id: &[u8], state: u8, expect: u8) -> c_int {
        trash_state_set(self.contexts, id, state, expect)
    }

    fn directory_id(&mut self, name: &[u8]) -> Result<Vec<u8>, c_int> {
        let name = CString::new(name).map_err(|_| -libc::EINVAL)?;
        self.contexts.image_directory_id(&name)
    }

    fn id_value(&mut self, name: &[u8]) -> Result<Option<Vec<u8>>, c_int> {
        let object = id_object_name(name)?;
        id_object_value(self.contexts, &object)
    }

    fn create_id(&mut self, name: &[u8], id: &[u8]) -> c_int {
        let object = match id_object_name(name) {
            Ok(object) => object,
            Err(status) => return status,
        };
        let mut input = Vec::new();
        if let Err(status) = enc(id, &mut input) {
            return status;
        }
        self.contexts
            .exclusive_class_write_object(&object, c"set_id", &input)
    }

    fn remove_id(&mut self, name: &[u8], id: &[u8]) -> c_int {
        match remove_identity_object(self.contexts, name, id) {
            // Another identity owns this name now: it is never deleted.
            Ok(()) => 0,
            Err(status) if status == -libc::ESTALE => 0,
            Err(status) => status,
        }
    }

    fn add_directory(&mut self, name: &[u8], id: &[u8]) -> c_int {
        let mut input = Vec::new();
        if let Err(status) = enc(name, &mut input).and_then(|()| enc(id, &mut input)) {
            return status;
        }
        self.contexts
            .class_write_object(c"rbd_directory", c"dir_add_image", &input)
    }

    fn remove_entry(&mut self, id: &[u8]) -> c_int {
        let mut input = Vec::new();
        if let Err(status) = enc(id, &mut input) {
            return status;
        }
        self.contexts
            .class_write_object(c"rbd_trash", c"trash_remove", &input)
    }

    fn notify_removed(&mut self, id: &[u8]) {
        notify_trash_removed(self.contexts, id)
    }

    fn image_features(&mut self, id: &[u8]) -> Result<u64, c_int> {
        super::mirror_pool::image_features_for_pool_mode(self.contexts, id)
    }

    fn pool_mirror_mode(&mut self) -> Result<u32, c_int> {
        super::mirror_pool::read_mirror_mode(self.contexts)
    }

    fn enable_journal_mirror(&mut self, id: &[u8]) -> Result<(), c_int> {
        match super::mirror_image_enable::enable_journal_mirror(self.contexts, id) {
            0 => Ok(()),
            status => Err(status),
        }
    }
}

/// The restore mirror step (`ffi-trash-write.md` addendum "v21.2.0 addendum:
/// mirroring on trash move and restore"): after the identity object and the
/// directory entry are in place and before the trash record is retired,
/// re-enable JOURNAL mirroring when the image is JOURNALING and the pool is in
/// POOL mode. The whole step is non-fatal: a feature read, mode read or enable
/// failure is logged and never changes the restore result.
fn restore_mirror_step(store: &mut impl RestoreStore, id: &[u8]) {
    let features = match store.image_features(id) {
        Ok(features) => features,
        Err(status) => {
            diag!(
                "WARNING RBD trash restore mirror feature read failed ({status}, id={})",
                String::from_utf8_lossy(id)
            );
            return;
        }
    };
    if features & super::mirror_image_enable::FEATURE_JOURNALING == 0 {
        return;
    }
    let mode = match store.pool_mirror_mode() {
        Ok(mode) => mode,
        // A pool without `rbd_mirroring` is DISABLED: nothing to re-enable.
        Err(status) if status == -libc::ENOENT => super::mirror_pool::MODE_DISABLED,
        Err(status) => {
            diag!(
                "WARNING RBD trash restore mirror mode read failed ({status}, id={})",
                String::from_utf8_lossy(id)
            );
            return;
        }
    };
    if mode != super::mirror_pool::MODE_POOL {
        return;
    }
    match store.enable_journal_mirror(id) {
        Ok(()) => lab_restore_mutated(),
        Err(status) => diag!(
            "WARNING RBD trash restore mirror enable failed ({status}, id={})",
            String::from_utf8_lossy(id)
        ),
    }
}

/// Roll a RESTORING record back to NORMAL. A class without state support or a
/// record another client already retired has nothing to roll back; any other
/// failure is reported and never replaces the caller's error.
fn rollback_restoring(store: &mut impl RestoreStore, id: &[u8]) {
    let status = store.set_state(id, STATE_NORMAL, STATE_RESTORING);
    if status == 0 {
        lab_restore_mutated();
    }
    if status < 0 && status != -libc::EOPNOTSUPP && status != -libc::ENOENT {
        diag!(
            "WARNING RBD trash restore rollback failed ({status}, id={})",
            String::from_utf8_lossy(id)
        );
    }
}

/// An existing directory entry is a resumable restore only when it names this
/// exact image. Never retire the trash record for a conflicting identity.
pub(super) fn restore_directory_result(
    status: c_int,
    image_id: &[u8],
    lookup: impl FnOnce() -> Result<Vec<u8>, c_int>,
) -> c_int {
    if status != -libc::EEXIST {
        return status;
    }
    match lookup() {
        Ok(existing) if existing == image_id => 0,
        Ok(_) => -libc::EEXIST,
        Err(error) if error == -libc::ENOENT => -libc::EEXIST,
        Err(error) => error,
    }
}

fn restorable_source(source: u8, allow_removing: bool) -> bool {
    source == TRASH_IMAGE_SOURCE_USER
        || source == TRASH_IMAGE_SOURCE_MIRRORING
        || source == TRASH_IMAGE_SOURCE_USER_PARENT
        || (allow_removing && source == TRASH_IMAGE_SOURCE_REMOVING)
}

/// Restore one trash record over `store`.
///
/// Order (spec `ffi-trash-write.md`): read the record, refuse a foreign source
/// or state, set RESTORING expecting NORMAL, publish the `rbd_id.<name>` object
/// and the directory entry, re-enable journal mirroring (non-fatal), then
/// retire the trash record. The directory add is
/// identity checked, so a name that belongs to another image is never retired
/// here (spec deviation, ADR 0256).
fn restore_with(
    store: &mut impl RestoreStore,
    id: &[u8],
    new_name: &[u8],
    allow_removing: bool,
) -> c_int {
    let record = match store.record(id) {
        Ok(record) => record,
        Err(status) => return status,
    };
    if !restorable_source(record.source, allow_removing) {
        return -libc::EINVAL;
    }
    if record.state != STATE_NORMAL && record.state != STATE_RESTORING {
        return -libc::EBUSY;
    }
    let image_name = if new_name.is_empty() {
        record.name.clone()
    } else {
        new_name.to_vec()
    };
    // An empty or unencodable resolved name cannot be published; refuse it
    // before the first durable transition (OPEN-1).
    if image_name.is_empty() || CString::new(image_name.as_slice()).is_err() {
        return -libc::EINVAL;
    }
    let status = store.set_state(id, STATE_RESTORING, STATE_NORMAL);
    if status < 0 && status != -libc::EOPNOTSUPP {
        return status;
    }
    if status == 0 {
        lab_restore_mutated();
    }
    match store.directory_id(&image_name) {
        Ok(existing) if existing != id => {
            rollback_restoring(store, id);
            return -libc::EEXIST;
        }
        Ok(_) => {}
        Err(status) if status == -libc::ENOENT => {}
        Err(status) => {
            rollback_restoring(store, id);
            return status;
        }
    }
    match store.id_value(&image_name) {
        Ok(Some(existing)) => {
            if existing != id {
                rollback_restoring(store, id);
                return -libc::EEXIST;
            }
        }
        Ok(None) => {
            let status = store.create_id(&image_name, id);
            if status < 0 {
                // Another client published the identity object between the
                // probe and the exclusive create (or the write failed): this
                // step did not complete, so leave the pre-call NORMAL state
                // instead of blocking purge/move with RESTORING.
                rollback_restoring(store, id);
                return status;
            }
            lab_restore_mutated();
        }
        Err(status) => {
            rollback_restoring(store, id);
            return status;
        }
    }
    let added = store.add_directory(&image_name, id);
    if added == 0 {
        lab_restore_mutated();
    }
    let status = restore_directory_result(added, id, || store.directory_id(&image_name));
    if status < 0 {
        if status == -libc::EEXIST {
            // The name belongs to another identity. Drop the pre-publication
            // ID object of this image again and roll the record back; the
            // caller still sees the collision.
            let cleanup = store.remove_id(&image_name, id);
            if cleanup == 0 {
                lab_restore_mutated();
            } else {
                diag!(
                    "WARNING RBD trash restore identity cleanup failed ({cleanup}, id={})",
                    String::from_utf8_lossy(id)
                );
            }
            rollback_restoring(store, id);
        }
        return status;
    }
    // Stock re-enables journal mirroring here, after the image is published
    // again and before the trash record is retired (RBD-026).
    restore_mirror_step(store, id);
    let removed = store.remove_entry(id);
    if removed == 0 {
        lab_restore_mutated();
    }
    if removed < 0 && removed != -libc::ENOENT {
        return removed;
    }
    store.notify_removed(id);
    0
}

/// Restore one trashed image, optionally renaming it.
/// # Safety
/// `io` is a live ioctx; `id` and any non-null `name` are NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_trash_restore(
    io: *mut c_void,
    id: *const c_char,
    name: *const c_char,
) -> c_int {
    unsafe { trash_restore(io, id, name, false) }
}

/// Restore the internal source-REMOVING row after ordinary removal is refused.
/// This path is private; public trash restore continues to reject that source.
pub(super) unsafe fn restore_removing(io: *mut c_void, id: *const c_char) -> c_int {
    unsafe { trash_restore(io, id, ptr::null(), true) }
}

unsafe fn trash_restore(
    io: *mut c_void,
    id: *const c_char,
    name: *const c_char,
    allow_removing: bool,
) -> c_int {
    if id.is_null() {
        return -libc::EINVAL;
    }
    let id_bytes = unsafe { CStr::from_ptr(id) }.to_bytes();
    if id_bytes.is_empty() {
        return -libc::EINVAL;
    }
    let new_name = if name.is_null() {
        Vec::new()
    } else {
        unsafe { CStr::from_ptr(name) }.to_bytes().to_vec()
    };
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    restore_with(
        &mut RadosRestore {
            contexts: &mut contexts,
        },
        id_bytes,
        &new_name,
        allow_removing,
    )
}

/// Remove one trash entry: force-free its owned objects and drop its record.
/// # Safety
/// `io` is a live ioctx, `image_id` is NUL-terminated, and `force` is read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_trash_remove(
    io: *mut c_void,
    image_id: *const c_char,
    force: bool,
) -> c_int {
    unsafe { trash_remove(io, image_id, force, None, ptr::null_mut()) }
}

/// Remove one trash entry with one progress callback per data-object slot.
/// # Safety
/// `io` and `image_id` follow `rbd_trash_remove`; `data` stays valid for
/// callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_trash_remove_with_progress(
    io: *mut c_void,
    image_id: *const c_char,
    force: bool,
    callback: Progress,
    data: *mut c_void,
) -> c_int {
    unsafe { trash_remove(io, image_id, force, callback, data) }
}

/// Retire only an expired NORMAL USER_PARENT entry after its snapshots have
/// been removed. The ordinary trash lifecycle owns all image deletion stages.
pub(crate) fn remove_expired_user_parent(
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> Result<(), c_int> {
    let record = match trash_get(contexts, image_id) {
        Ok(record) => record,
        Err(status) if status == -libc::ENOENT => return Ok(()),
        Err(status) => return Err(status),
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| -libc::EIO)?;
    if !eligible_parent_cleanup(&record, now) {
        return Ok(());
    }
    let id = CString::new(image_id).map_err(|_| -libc::EINVAL)?;
    // The retained pair keeps this borrowed metadata ioctx alive while the
    // normal trash path duplicates it and owns its own deletion lifecycle.
    let status = unsafe {
        trash_remove(
            contexts.metadata_handle(),
            id.as_ptr(),
            false,
            None,
            ptr::null_mut(),
        )
    };
    if status == 0 { Ok(()) } else { Err(status) }
}

fn deferment_expired(record: &TrashRecord, now: std::time::Duration) -> bool {
    (now.as_secs(), now.subsec_nanos())
        >= (
            u64::from(record.deferment_end_time),
            record.deferment_end_nsec,
        )
}

fn eligible_parent_cleanup(record: &TrashRecord, now: std::time::Duration) -> bool {
    record.source == TRASH_IMAGE_SOURCE_USER_PARENT
        && record.state == STATE_NORMAL
        && deferment_expired(record, now)
}

pub(super) unsafe fn trash_remove(
    io: *mut c_void,
    image_id: *const c_char,
    force: bool,
    callback: Progress,
    data: *mut c_void,
) -> c_int {
    if io.is_null() || image_id.is_null() {
        return -libc::EINVAL;
    }
    let id_bytes = unsafe { CStr::from_ptr(image_id) }.to_bytes();
    if id_bytes.is_empty() {
        return -libc::EINVAL;
    }
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let record = match trash_get(&contexts, id_bytes) {
        Ok(record) => record,
        Err(status) => return status,
    };
    if !force {
        let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(now) => now,
            Err(_) => return -libc::EIO,
        };
        if !deferment_expired(&record, now) {
            return -libc::EPERM;
        }
    }
    if record.state == STATE_MOVING {
        return -EUCLEAN;
    }
    if record.state != STATE_NORMAL && record.state != STATE_REMOVING {
        return -libc::EBUSY;
    }
    let status = trash_state_set(&mut contexts, id_bytes, STATE_REMOVING, STATE_NORMAL);
    if status < 0 && status != -libc::EOPNOTSUPP {
        return status;
    }
    let header_name = match super::head_object_name(id_bytes) {
        Ok(name) => name,
        Err(_) => {
            rollback_removing(&mut contexts, id_bytes);
            return -libc::EINVAL;
        }
    };
    match contexts.metadata_object_exists(&header_name) {
        0 => {
            let status =
                super::remove::remove_owned_objects(&mut contexts, id_bytes, callback, data, force);
            if status < 0 {
                rollback_removing(&mut contexts, id_bytes);
                return status;
            }
        }
        status if status == -libc::ENOENT => {
            let status = super::remove::remove_auxiliary_objects(&mut contexts, id_bytes, true);
            if status != 0 {
                rollback_removing(&mut contexts, id_bytes);
                return status;
            }
        }
        status => {
            rollback_removing(&mut contexts, id_bytes);
            return status;
        }
    }
    // Image retirement is durable; the entry removal is the idempotent final
    // step (a failed class call keeps the REMOVING row for a later by-ID call).
    let _ = trash_entry_remove(&mut contexts, id_bytes);
    0
}

pub(super) fn rollback_removing(contexts: &mut RadosContextPair, id: &[u8]) {
    let status = trash_state_set(contexts, id, STATE_NORMAL, STATE_REMOVING);
    if status < 0 && status != -libc::ENOENT {
        diag!("WARNING RBD trash removal state rollback failed ({status})");
    }
}

/// Remove eligible trash entries selected by deferment expiry or pool usage.
///
/// `threshold == -1` disables usage selection; finite values in `0..=1`
/// request the monitor's pool usage and estimate reclaimable bytes from
/// allocated HEAD extents, excluding parent data. Candidates are considered
/// in full deferment-time order, including nanoseconds. The estimate is logical
/// allocated extent length, not a promise of physical bytes freed. A selected
/// entry is passed to the shared trash removal path; its error is returned and
/// does not report completion as though deletion succeeded. Expiry selection
/// is unioned with usage selection even when usage selection finds no entries;
/// non-finite thresholds return `-EINVAL` after the trash list is read.
/// A whole-second expiry does not select a deferment later in that second.
/// Ceph 21.2.0 can select that entry early; this implementation retains it.
/// # Safety
/// `io` is a live ioctx; `expire_ts` and `threshold` are read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_trash_purge(io: *mut c_void, expire_ts: i64, threshold: f32) -> c_int {
    unsafe { trash_purge(io, expire_ts, threshold, None, ptr::null_mut()) }
}

/// Purge expired trash entries with one progress callback per entry.
/// # Safety
/// `io` follows `rbd_trash_purge`; `data` stays valid for callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_trash_purge_with_progress(
    io: *mut c_void,
    expire_ts: i64,
    threshold: f32,
    callback: Progress,
    data: *mut c_void,
) -> c_int {
    unsafe { trash_purge(io, expire_ts, threshold, callback, data) }
}

fn decode_pool_usage(reply: &[u8]) -> Result<Vec<PoolUsage>, c_int> {
    let value: serde_json::Value = serde_json::from_slice(reply).map_err(|_| -libc::EBADMSG)?;
    let pools = value
        .get("pools")
        .and_then(serde_json::Value::as_array)
        .ok_or(-libc::EBADMSG)?;
    pools
        .iter()
        .map(|pool| {
            let name = pool
                .get("name")
                .and_then(serde_json::Value::as_str)
                .ok_or(-libc::EBADMSG)?;
            let stats = pool.get("stats").ok_or(-libc::EBADMSG)?;
            let percent_used = stats
                .get("percent_used")
                .and_then(serde_json::Value::as_f64)
                .ok_or(-libc::EBADMSG)?;
            let bytes_used = stats
                .get("bytes_used")
                .and_then(serde_json::Value::as_u64)
                .ok_or(-libc::EBADMSG)?;
            let max_avail = stats
                .get("max_avail")
                .and_then(serde_json::Value::as_u64)
                .ok_or(-libc::EBADMSG)?;
            if !percent_used.is_finite() || !(0.0..=1.0).contains(&percent_used) {
                return Err(-libc::EBADMSG);
            }
            Ok(PoolUsage {
                name: name.as_bytes().to_vec(),
                percent_used,
                bytes_used,
                max_avail,
            })
        })
        .collect()
}

fn usage_reclaim_target(pool: &PoolUsage, threshold: f32) -> Result<u64, c_int> {
    if pool.percent_used <= f64::from(threshold) {
        return Ok(0);
    }
    let total = pool
        .bytes_used
        .checked_add(pool.max_avail)
        .ok_or(-libc::EOVERFLOW)?;
    let target = total as f64 * (pool.percent_used - f64::from(threshold));
    if !target.is_finite() || target < 0.0 || target >= u64::MAX as f64 {
        return Err(-libc::EOVERFLOW);
    }
    Ok(target.trunc() as u64)
}

fn select_pool_candidates(
    candidates: &mut [UsageCandidate],
    target: u64,
    mut estimate: impl FnMut(&UsageCandidate) -> Result<u64, c_int>,
) -> Result<BTreeSet<Vec<u8>>, c_int> {
    candidates.sort_unstable_by_key(|candidate| {
        (candidate.deferment_end_time, candidate.deferment_end_nsec)
    });
    let mut selected = BTreeSet::new();
    let mut bytes_to_free = 0u64;
    for candidate in candidates {
        if bytes_to_free >= target {
            break;
        }
        let bytes = match estimate(candidate) {
            Ok(bytes) => bytes,
            Err(status) => {
                diag!("WARNING rbd_trash_purge skips image after estimate error: {status}");
                continue;
            }
        };
        bytes_to_free = bytes_to_free.checked_add(bytes).ok_or(-libc::EOVERFLOW)?;
        selected.insert(candidate.image_id.clone());
    }
    Ok(selected)
}

fn read_pool_usage(contexts: &RadosContextPair) -> Result<Vec<PoolUsage>, c_int> {
    let monitor = unsafe { MonCommand::from_ioctx(contexts.metadata_handle()) }?;
    load_pool_usage(|| monitor.send(r#"{"prefix":"df","format":"json"}"#))
}

fn load_pool_usage(send: impl FnOnce() -> Result<Vec<u8>, c_int>) -> Result<Vec<PoolUsage>, c_int> {
    decode_pool_usage(&send()?)
}

fn usage_selected_ids(
    contexts: &RadosContextPair,
    eligible: &[TrashRecord],
    threshold: f32,
) -> Result<BTreeSet<Vec<u8>>, c_int> {
    let metadata_pool = contexts.metadata_location().0;
    let pool_usage = read_pool_usage(contexts)?;
    let mut targets = BTreeMap::new();
    for pool in &pool_usage {
        let target = usage_reclaim_target(pool, threshold)?;
        if target != 0 {
            targets.insert(pool.name.clone(), target);
        }
    }
    let namespace = contexts.metadata_location().1;
    let mut candidates = BTreeMap::<Vec<u8>, Vec<UsageCandidate>>::new();
    let mut by_deferment: Vec<_> = eligible.iter().collect();
    by_deferment
        .sort_unstable_by_key(|record| (record.deferment_end_time, record.deferment_end_nsec));
    for record in by_deferment {
        let mut head_contexts = match contexts.duplicate_metadata_pair() {
            Ok(pair) => pair,
            Err(error) => return Err(context_errno(error)),
        };
        let data_pool_id =
            match head_contexts.read_header_class(&record.image_id, c"get_data_pool", &[]) {
                Ok(reply) => {
                    let encoded: [u8; 8] =
                        reply.as_slice().try_into().map_err(|_| -libc::EBADMSG)?;
                    let pool_id = i64::from_le_bytes(encoded);
                    if pool_id < -1 {
                        return Err(-libc::EBADMSG);
                    }
                    if pool_id == -1 {
                        metadata_pool
                    } else {
                        pool_id
                    }
                }
                Err(ClassReadError::Remote(status))
                    if status == -libc::ENOENT || status == -libc::EOPNOTSUPP =>
                {
                    metadata_pool
                }
                Err(error) => return Err(read_errno(error)),
            };
        let data_pool_name = match contexts.pool_name(data_pool_id) {
            Ok(name) => name,
            Err(error)
                if data_pool_id != metadata_pool
                    && matches!(error, crate::rados_context::ContextError::Remote(status) if status == -libc::ENOENT) =>
            {
                diag!("WARNING rbd_trash_purge skips missing data pool {data_pool_id}");
                continue;
            }
            Err(error) => return Err(context_errno(error)),
        };
        if !targets.contains_key(data_pool_name.as_slice()) {
            continue;
        }
        let data_contexts = match contexts.for_pool_namespace(data_pool_id, namespace) {
            Ok(pair) => pair,
            Err(error) => {
                diag!("WARNING rbd_trash_purge skips data pool {data_pool_id}: {error}");
                continue;
            }
        };
        drop(data_contexts);
        candidates
            .entry(data_pool_name.clone())
            .or_default()
            .push(UsageCandidate {
                image_id: record.image_id.clone(),
                deferment_end_time: record.deferment_end_time,
                deferment_end_nsec: record.deferment_end_nsec,
                data_pool_id,
                data_pool_name,
            });
    }

    let mut selected = BTreeSet::new();
    for (pool_name, target) in targets {
        let Some(pool_candidates) = candidates.get_mut(&pool_name) else {
            continue;
        };
        let pool_selected = select_pool_candidates(pool_candidates, target, |candidate| {
            let pair = contexts.duplicate_metadata_pair().map_err(context_errno)?;
            let image = open_read_only_with_pair(pair, &candidate.image_id, true, None)?;
            if image._contexts.data_pool_id() != candidate.data_pool_id
                || candidate.data_pool_name != pool_name
            {
                return Err(-libc::EAGAIN);
            }
            allocated_head_bytes(&image)
        })?;
        selected.extend(pool_selected);
    }
    Ok(selected)
}

fn validate_threshold(threshold: f32) -> Result<(), c_int> {
    if threshold == -1.0 {
        return Ok(());
    }
    if !threshold.is_finite() || !(0.0..=1.0).contains(&threshold) {
        return Err(-libc::EINVAL);
    }
    Ok(())
}

fn source_eligible(record: &TrashRecord) -> bool {
    record.source == TRASH_IMAGE_SOURCE_USER || record.source == TRASH_IMAGE_SOURCE_USER_PARENT
}

fn expired_ids(eligible: &[TrashRecord], expire: i64) -> BTreeSet<Vec<u8>> {
    eligible
        .iter()
        .filter(|record| {
            expire > i64::from(record.deferment_end_time)
                || (expire == i64::from(record.deferment_end_time)
                    && record.deferment_end_nsec == 0)
        })
        .map(|record| record.image_id.clone())
        .collect()
}

fn remove_selected(
    mut pending: Vec<Vec<u8>>,
    mut remove: impl FnMut(&[u8]) -> c_int,
    mut progress: impl FnMut(u64, u64),
) -> c_int {
    pending.sort_unstable();
    let list_size = pending.len() as u64;
    let mut processed = 0u64;
    loop {
        let mut remaining = Vec::with_capacity(pending.len());
        let mut removed_any = false;
        let mut last_error = 0;
        for image_id in pending {
            let status = remove(&image_id);
            if status < 0 {
                if status == -libc::ENOENT {
                    processed += 1;
                    removed_any = true;
                    progress(processed, list_size);
                    continue;
                }
                if status == -libc::ENOTEMPTY
                    || status == -libc::EBUSY
                    || status == -libc::EMLINK
                    || status == -EUCLEAN
                {
                    if last_error == 0 {
                        last_error = status;
                    }
                    remaining.push(image_id);
                    continue;
                }
                return status;
            }
            processed += 1;
            removed_any = true;
            progress(processed, list_size);
        }
        if remaining.is_empty() {
            return 0;
        }
        if !removed_any {
            return last_error;
        }
        pending = remaining;
    }
}

unsafe fn trash_purge(
    io: *mut c_void,
    expire_ts: i64,
    threshold: f32,
    callback: Progress,
    data: *mut c_void,
) -> c_int {
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let records = match trash_list_all(&contexts) {
        Ok(records) => records,
        Err(status) => return status,
    };
    let eligible: Vec<TrashRecord> = records.into_iter().filter(source_eligible).collect();
    if let Err(status) = validate_threshold(threshold) {
        return status;
    }
    let mut selected = if threshold == -1.0 {
        BTreeSet::new()
    } else {
        match usage_selected_ids(&contexts, &eligible, threshold) {
            Ok(ids) => ids,
            Err(status) => return status,
        }
    };
    let expire = if expire_ts == 0 {
        now_sec() as i64
    } else {
        expire_ts
    };
    selected.extend(expired_ids(&eligible, expire));
    remove_selected(
        selected.into_iter().collect(),
        |image_id| {
            let Ok(id_cstr) = CString::new(image_id) else {
                return -libc::EINVAL;
            };
            unsafe { trash_remove(io, id_cstr.as_ptr(), true, None, ptr::null_mut()) }
        },
        |completed, total| {
            if let Some(callback) = callback {
                let _ = unsafe { callback(completed, total, data) };
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trash_pages_advance_across_short_replies_and_reject_repeated_ids() {
        let record = |id: &[u8]| TrashRecord {
            image_id: id.to_vec(),
            source: TRASH_IMAGE_SOURCE_REMOVING,
            name: b"resume".to_vec(),
            deletion_time: 0,
            deferment_end_time: 0,
            deferment_end_nsec: 0,
            state: STATE_MOVING,
        };
        assert_eq!(validate_trash_page(&[record(b"b")], b"a"), Ok(()));
        assert_eq!(validate_trash_page(&[record(b"c")], b"b"), Ok(()));
        assert_eq!(
            validate_trash_page(&[record(b"b")], b"b"),
            Err(-libc::EBADMSG)
        );
        assert_eq!(
            validate_trash_page(&[record(b"c"), record(b"b")], b"a"),
            Err(-libc::EBADMSG)
        );
        assert_eq!(
            validate_trash_page(&[record(b"b"), record(b"b")], b"a"),
            Err(-libc::EBADMSG)
        );
    }

    #[test]
    fn image_removal_resumes_durable_removing_row_after_interruption() {
        for state in [STATE_MOVING, STATE_NORMAL, STATE_REMOVING] {
            assert!(resumable_move_state(TRASH_IMAGE_SOURCE_REMOVING, state));
        }
        assert!(!resumable_move_state(
            TRASH_IMAGE_SOURCE_REMOVING,
            STATE_RESTORING
        ));
        assert!(resumable_move_state(TRASH_IMAGE_SOURCE_USER, STATE_MOVING));
        assert!(!resumable_move_state(TRASH_IMAGE_SOURCE_USER, STATE_NORMAL));
        assert!(!resumable_move_state(
            TRASH_IMAGE_SOURCE_USER,
            STATE_REMOVING
        ));
    }

    fn record(state: u8) -> TrashRecord {
        TrashRecord {
            image_id: b"record-id".to_vec(),
            source: TRASH_IMAGE_SOURCE_REMOVING,
            name: b"img".to_vec(),
            deletion_time: 0,
            deferment_end_time: 0,
            deferment_end_nsec: 0,
            state,
        }
    }

    #[test]
    fn a_removal_record_settles_or_resumes_its_move_stage() {
        assert_eq!(
            record_target(record(STATE_NORMAL)),
            MoveTarget::Settled(b"record-id".to_vec())
        );
        assert_eq!(
            record_target(record(STATE_REMOVING)),
            MoveTarget::Settled(b"record-id".to_vec())
        );
        assert_eq!(
            record_target(record(STATE_MOVING)),
            MoveTarget::Continue {
                id: b"record-id".to_vec(),
                already_moving: true,
            }
        );
    }

    #[test]
    fn a_removing_trash_record_wins_over_a_format1_image() {
        // The record is consulted first and the format-1 probe is never
        // reached, so a v1 image of the same name cannot block the resume.
        let mut header_probed = false;
        let outcome = removal_missing_name(
            || Ok(Some(record(STATE_REMOVING))),
            || {
                header_probed = true;
                Ok(true)
            },
        );
        assert_eq!(outcome, Ok(MissingName::Record(record(STATE_REMOVING))));
        assert!(!header_probed, "a settled record must not probe the header");
    }

    #[test]
    fn a_name_without_a_record_is_a_format1_image_or_unknown() {
        assert_eq!(
            removal_missing_name(|| Ok(None), || Ok(true)),
            Ok(MissingName::LegacyImage)
        );
        assert_eq!(
            removal_missing_name(|| Ok(None), || Ok(false)),
            Ok(MissingName::Absent)
        );
        assert_eq!(
            removal_missing_name(|| Ok(None), || Err(-libc::EIO)),
            Err(-libc::EIO)
        );
    }

    #[test]
    fn a_trash_move_refuses_a_format1_name_before_the_search() {
        let mut searched = false;
        assert_eq!(
            move_missing_name(
                || Ok(true),
                || {
                    searched = true;
                    Ok(Some(record(STATE_MOVING)))
                }
            ),
            Err(-libc::EOPNOTSUPP)
        );
        assert!(!searched, "a format-1 name refuses before the search");
        assert_eq!(
            move_missing_name(|| Ok(false), || Ok(Some(record(STATE_MOVING)))),
            Ok(record(STATE_MOVING))
        );
        assert_eq!(
            move_missing_name(|| Ok(false), || Ok(None)),
            Err(-libc::ENOENT)
        );
    }

    fn candidate(image_id: &[u8], deferment_end_time: u32) -> UsageCandidate {
        UsageCandidate {
            image_id: image_id.to_vec(),
            deferment_end_time,
            deferment_end_nsec: 0,
            data_pool_id: 7,
            data_pool_name: b"pool".to_vec(),
        }
    }

    #[test]
    fn df_reply_decodes_pool_usage_and_rejects_incomplete_or_invalid_values() {
        let pools = decode_pool_usage(
            br#"{"pools":[{"name":"rbd","stats":{"percent_used":0.75,"bytes_used":60,"max_avail":40}}]}"#,
        )
        .unwrap();
        assert_eq!(
            pools,
            vec![PoolUsage {
                name: b"rbd".to_vec(),
                percent_used: 0.75,
                bytes_used: 60,
                max_avail: 40,
            }]
        );
        assert_eq!(decode_pool_usage(br#"{"pools":[]}"#), Ok(Vec::new()));
        assert_eq!(
            decode_pool_usage(br#"{"pools":[{"name":"rbd","stats":{"bytes_used":1}}]}"#),
            Err(-libc::EBADMSG)
        );
        assert_eq!(
            decode_pool_usage(br#"{"pools":[{"name":"rbd","stats":{"percent_used":1.1,"bytes_used":1,"max_avail":1}}]}"#),
            Err(-libc::EBADMSG)
        );
        assert_eq!(
            decode_pool_usage(br#"{"pools":[{"name":"rbd","stats":{"percent_used":1,"bytes_used":1,"max_avail":1}}]}"#)
                .unwrap()[0]
                .percent_used,
            1.0
        );
    }

    #[test]
    fn monitor_usage_provider_errors_are_returned_without_becoming_empty_usage() {
        assert_eq!(load_pool_usage(|| Err(-libc::EACCES)), Err(-libc::EACCES));
    }

    #[test]
    fn usage_target_uses_truncated_total_bytes_delta() {
        let pool = PoolUsage {
            name: b"rbd".to_vec(),
            percent_used: 0.75,
            bytes_used: 60,
            max_avail: 40,
        };
        assert_eq!(usage_reclaim_target(&pool, 0.5), Ok(25));
        assert_eq!(usage_reclaim_target(&pool, 0.75), Ok(0));
        assert_eq!(usage_reclaim_target(&pool, 0.9), Ok(0));
        assert_eq!(
            usage_reclaim_target(
                &PoolUsage {
                    max_avail: u64::MAX,
                    ..pool
                },
                0.5
            ),
            Err(-libc::EOVERFLOW)
        );
    }

    #[test]
    fn parent_cleanup_requires_expired_normal_user_parent_entry() {
        let mut record = TrashRecord {
            image_id: b"parent".to_vec(),
            source: TRASH_IMAGE_SOURCE_USER_PARENT,
            name: Vec::new(),
            deletion_time: 0,
            deferment_end_time: 11,
            deferment_end_nsec: 0,
            state: STATE_NORMAL,
        };
        record.deferment_end_nsec = 900;
        assert!(!eligible_parent_cleanup(
            &record,
            std::time::Duration::new(11, 899)
        ));
        assert!(eligible_parent_cleanup(
            &record,
            std::time::Duration::new(11, 900)
        ));
        record.source = TRASH_IMAGE_SOURCE_USER;
        assert!(!eligible_parent_cleanup(
            &record,
            std::time::Duration::from_secs(12)
        ));
        record.source = TRASH_IMAGE_SOURCE_USER_PARENT;
        record.state = STATE_REMOVING;
        assert!(!eligible_parent_cleanup(
            &record,
            std::time::Duration::from_secs(12)
        ));
    }

    #[test]
    fn threshold_validation_preserves_disabled_value_and_rejects_non_finite() {
        assert_eq!(validate_threshold(-1.0), Ok(()));
        assert_eq!(validate_threshold(0.0), Ok(()));
        assert_eq!(validate_threshold(1.0), Ok(()));
        for threshold in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.01, 1.01] {
            assert_eq!(validate_threshold(threshold), Err(-libc::EINVAL));
        }
    }

    #[test]
    fn usage_selection_orders_subsecond_deferments() {
        let mut later = candidate(b"later", 10);
        later.deferment_end_nsec = 900;
        let mut earlier = candidate(b"earlier", 10);
        earlier.deferment_end_nsec = 100;
        let mut candidates = [later, earlier];
        let selected = select_pool_candidates(&mut candidates, 1, |_| Ok(1)).unwrap();
        assert_eq!(selected, BTreeSet::from([b"earlier".to_vec()]));
    }

    #[test]
    fn usage_selection_orders_by_deferment_and_skips_failed_estimates() {
        let mut candidates = [
            candidate(b"later", 20),
            candidate(b"failed", 5),
            candidate(b"first", 10),
        ];
        let mut calls = Vec::new();
        let selected = select_pool_candidates(&mut candidates, 8, |candidate| {
            calls.push(candidate.image_id.clone());
            match candidate.image_id.as_slice() {
                b"failed" => Err(-libc::EIO),
                b"first" => Ok(4),
                _ => Ok(4),
            }
        })
        .unwrap();
        assert_eq!(
            calls,
            [b"failed".to_vec(), b"first".to_vec(), b"later".to_vec()]
        );
        assert_eq!(
            selected,
            BTreeSet::from([b"first".to_vec(), b"later".to_vec()])
        );
    }

    #[test]
    fn expiry_union_includes_only_selected_source_entries() {
        let eligible = [
            TrashRecord {
                image_id: b"expired".to_vec(),
                source: TRASH_IMAGE_SOURCE_USER,
                name: Vec::new(),
                deletion_time: 0,
                deferment_end_time: 10,
                deferment_end_nsec: 0,
                state: STATE_NORMAL,
            },
            TrashRecord {
                image_id: b"future".to_vec(),
                source: TRASH_IMAGE_SOURCE_USER_PARENT,
                name: Vec::new(),
                deletion_time: 0,
                deferment_end_time: 11,
                deferment_end_nsec: 0,
                state: STATE_NORMAL,
            },
        ];
        assert_eq!(
            expired_ids(&eligible, 10),
            BTreeSet::from([b"expired".to_vec()])
        );
    }

    #[test]
    fn selected_removal_orders_ids_retries_retryable_error_and_reports_each_completion() {
        let mut calls = Vec::new();
        let mut progress = Vec::new();
        let status = remove_selected(
            vec![b"b".to_vec(), b"a".to_vec()],
            |id| {
                calls.push(id.to_vec());
                if id == b"a" && calls.iter().filter(|call| call.as_slice() == b"a").count() == 1 {
                    -libc::EBUSY
                } else if id == b"b" {
                    -libc::ENOENT
                } else {
                    0
                }
            },
            |completed, total| progress.push((completed, total)),
        );
        assert_eq!(status, 0);
        assert_eq!(calls, [b"a".to_vec(), b"b".to_vec(), b"a".to_vec()]);
        assert_eq!(progress, [(1, 2), (2, 2)]);
    }

    #[test]
    fn selected_deletion_error_is_returned_without_false_success_or_progress() {
        let mut progress = Vec::new();
        let status = remove_selected(
            vec![b"selected".to_vec()],
            |_| -libc::EOPNOTSUPP,
            |completed, total| progress.push((completed, total)),
        );
        assert_eq!(status, -libc::EOPNOTSUPP);
        assert!(progress.is_empty());
    }

    #[test]
    fn target_zero_does_not_estimate_and_zero_allocations_do_not_hide_expiry() {
        let mut candidates = [candidate(b"zero-a", 1), candidate(b"zero-b", 2)];
        let mut estimates = 0;
        assert!(
            select_pool_candidates(&mut candidates, 0, |_| {
                estimates += 1;
                Ok(0)
            })
            .unwrap()
            .is_empty()
        );
        assert_eq!(estimates, 0);
        let mut selected = select_pool_candidates(&mut candidates, 1, |_| Ok(0)).unwrap();
        let expired = TrashRecord {
            image_id: b"expired".to_vec(),
            source: TRASH_IMAGE_SOURCE_USER,
            name: Vec::new(),
            deletion_time: 0,
            deferment_end_time: 10,
            deferment_end_nsec: 0,
            state: STATE_NORMAL,
        };
        selected.extend(expired_ids(&[expired], 10));
        assert_eq!(
            selected,
            BTreeSet::from([b"expired".to_vec(), b"zero-a".to_vec(), b"zero-b".to_vec()])
        );
    }

    #[test]
    fn eligible_sources_and_expiry_boundaries_are_independent_of_usage() {
        let rows: Vec<_> = (0..=4)
            .map(|source| TrashRecord {
                image_id: vec![source],
                source,
                name: Vec::new(),
                deletion_time: 0,
                deferment_end_time: 10,
                deferment_end_nsec: 0,
                state: STATE_NORMAL,
            })
            .collect();
        let eligible: Vec<_> = rows.into_iter().filter(source_eligible).collect();
        assert_eq!(
            eligible.iter().map(|row| row.source).collect::<Vec<_>>(),
            [0, 4]
        );
        assert!(expired_ids(&eligible, i64::MIN).is_empty());
        assert!(expired_ids(&eligible, 9).is_empty());
        assert_eq!(expired_ids(&eligible, 10).len(), 2);
        assert_eq!(expired_ids(&eligible, i64::MAX).len(), 2);
        let mut subsecond = eligible;
        subsecond[0].deferment_end_nsec = 1;
        assert_eq!(expired_ids(&subsecond, 10).len(), 1);
        assert_eq!(expired_ids(&subsecond, 11).len(), 2);
    }

    #[test]
    fn no_progress_pass_returns_first_id_error_without_an_unbounded_retry() {
        let mut calls = Vec::new();
        let mut progress = Vec::new();
        let status = remove_selected(
            vec![b"b".to_vec(), b"a".to_vec()],
            |id| {
                calls.push(id.to_vec());
                if id == b"a" {
                    -libc::EMLINK
                } else {
                    -libc::EBUSY
                }
            },
            |done, total| progress.push((done, total)),
        );
        assert_eq!(status, -libc::EMLINK);
        assert_eq!(calls, [b"a".to_vec(), b"b".to_vec()]);
        assert!(progress.is_empty());
    }

    #[test]
    fn fatal_error_after_removal_preserves_only_actual_completion_progress() {
        let mut progress = Vec::new();
        let status = remove_selected(
            vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()],
            |id| {
                if id == b"a" {
                    0
                } else if id == b"b" {
                    -libc::EACCES
                } else {
                    panic!("fatal error must stop the pass")
                }
            },
            |done, total| progress.push((done, total)),
        );
        assert_eq!(status, -libc::EACCES);
        assert_eq!(progress, [(1, 3)]);
    }

    #[test]
    fn malformed_df_fields_are_errors_not_an_empty_pool_list() {
        for input in [b"not-json".as_slice(),br#"{}"#,br#"{"pools":{}}"#,br#"{"pools":[{"name":1,"stats":{}}]}"#,br#"{"pools":[{"name":"rbd","stats":{"percent_used":0.5,"bytes_used":-1,"max_avail":1}}]}"#] {
            assert_eq!(decode_pool_usage(input),Err(-libc::EBADMSG));
        }
    }

    #[test]
    fn trash_list_rejects_unbacked_provider_count_before_reserving_entries() {
        assert!(
            matches!(decode_trash_list(&u32::MAX.to_le_bytes()), Err(status) if status == -libc::EIO)
        );
    }

    #[test]
    fn addition_notification_frames_normal_spec_after_opcode_and_immutable_id() {
        let spec = encode_trash_spec(0, b"image", (7, 8), (10, 8), STATE_NORMAL).unwrap();
        let encoded = trash_add_notification(b"abc", &spec).unwrap();
        assert_eq!(&encoded[..2], &[1, 1]);
        assert_eq!(
            u32::from_le_bytes(encoded[2..6].try_into().unwrap()) as usize,
            encoded.len() - 6
        );
        assert_eq!(&encoded[6..17], &[0, 0, 0, 0, 3, 0, 0, 0, b'a', b'b', b'c']);
        let mut framed_spec = &encoded[17..];
        let decoded = decode_trash_spec(&mut framed_spec).unwrap();
        assert!(framed_spec.is_empty());
        assert_eq!(decoded.name, b"image");
        assert_eq!(decoded.source, 0);
        assert_eq!(decoded.state, STATE_NORMAL);
        assert_eq!(decoded.deferment_end_time, 10);
    }

    #[test]
    fn removal_notification_frames_only_opcode_and_immutable_id() {
        let encoded = trash_remove_notification(b"abc").unwrap();
        assert_eq!(
            encoded,
            [1, 1, 11, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, b'a', b'b', b'c']
        );
    }

    #[test]
    fn trash_move_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_trash_move(ptr::null_mut(), c"img".as_ptr(), 0) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_trash_move(ptr::null_mut(), ptr::null(), 0) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_trash_move(ptr::null_mut(), c"".as_ptr(), 0) },
            -libc::EINVAL
        );
    }

    #[test]
    fn trash_restore_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_trash_restore(ptr::null_mut(), c"id".as_ptr(), ptr::null()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_trash_restore(ptr::null_mut(), ptr::null(), ptr::null()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_trash_restore(ptr::null_mut(), c"".as_ptr(), ptr::null()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn trash_restore_directory_collision_requires_matching_identity() {
        let id = b"image123";
        assert_eq!(
            restore_directory_result(0, id, || panic!("unexpected lookup")),
            0
        );
        assert_eq!(
            restore_directory_result(-libc::EEXIST, id, || Ok(id.to_vec())),
            0
        );
        assert_eq!(
            restore_directory_result(-libc::EEXIST, id, || Ok(b"other".to_vec())),
            -libc::EEXIST
        );
        assert_eq!(
            restore_directory_result(-libc::EEXIST, id, || Err(-libc::ENOENT)),
            -libc::EEXIST
        );
        assert_eq!(
            restore_directory_result(-libc::EEXIST, id, || Err(-libc::EIO)),
            -libc::EIO
        );
        assert_eq!(
            restore_directory_result(-libc::EPERM, id, || panic!("unexpected lookup")),
            -libc::EPERM
        );
    }

    #[test]
    fn only_internal_removal_restore_admits_source_removing() {
        for source in [
            TRASH_IMAGE_SOURCE_USER,
            TRASH_IMAGE_SOURCE_MIRRORING,
            TRASH_IMAGE_SOURCE_USER_PARENT,
        ] {
            assert!(restorable_source(source, false));
            assert!(restorable_source(source, true));
        }
        assert!(!restorable_source(TRASH_IMAGE_SOURCE_REMOVING, false));
        assert!(restorable_source(TRASH_IMAGE_SOURCE_REMOVING, true));
        assert!(!restorable_source(2, true));
    }

    // ---- Restore lifecycle over the in-memory provider (RBD-027). ----------
    //
    // The provider models the pinned class semantics: `trash_state_set` is
    // idempotent for the requested state and returns ESTALE on another
    // mismatch, `trash_add`/`set_id` refuse an occupied key, `dir_add_image`
    // refuses an occupied name and `trash_remove` reports a missing record.
    // Every mutation goes through `FaultPlan`, so `crash_after`/`fail_at`
    // stop the lifecycle at exactly one durable boundary.

    use rustyrbd::fault_plan::{CRASH_ERRNO, FaultPlan};

    use super::super::mirror_image_enable::{FEATURE_JOURNALING, MODE_JOURNAL};
    use super::super::mirror_pool::{MODE_DISABLED, MODE_IMAGE, MODE_INIT_ONLY, MODE_POOL};

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct FakeEntry {
        source: u8,
        name: Vec<u8>,
        state: u8,
    }

    /// The durable state one restore can observe and change.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct FakeDurable {
        trash: BTreeMap<Vec<u8>, FakeEntry>,
        directory: BTreeMap<Vec<u8>, Vec<u8>>,
        ids: BTreeMap<Vec<u8>, Vec<u8>>,
        /// Enabled journal mirror records by image ID.
        mirror: BTreeMap<Vec<u8>, u32>,
    }

    /// A foreign client acts after our `applied`-th mutation.
    type ForeignAction = (u64, fn(&mut FakeRestore));

    struct FakeRestore {
        durable: FakeDurable,
        plan: Option<FaultPlan>,
        state_supported: bool,
        applied: u64,
        notified: Vec<Vec<u8>>,
        foreign_after: Option<ForeignAction>,
        /// A foreign client acts between our `id_value` probe and `set_id`.
        before_create: Option<fn(&mut FakeRestore)>,
        /// The image's header features and the pool's mirror mode.
        features: Result<u64, c_int>,
        pool_mode: Result<u32, c_int>,
        /// The enable's result.
        mirror_enable: c_int,
        /// The restore's provider calls in order: features, mode, mirror.
        steps: Vec<&'static str>,
        /// `applied` when the mirror enable ran, i.e. the step's position.
        mirror_after: Option<u64>,
    }

    impl FakeRestore {
        fn new() -> Self {
            Self {
                durable: FakeDurable::default(),
                plan: None,
                state_supported: true,
                applied: 0,
                notified: Vec::new(),
                foreign_after: None,
                before_create: None,
                features: Ok(0),
                pool_mode: Ok(MODE_DISABLED),
                mirror_enable: 0,
                steps: Vec::new(),
                mirror_after: None,
            }
        }

        fn with_entry(id: &[u8], source: u8, name: &[u8], state: u8) -> Self {
            let mut store = Self::new();
            store.durable.trash.insert(
                id.to_vec(),
                FakeEntry {
                    source,
                    name: name.to_vec(),
                    state,
                },
            );
            store
        }

        fn from_durable(durable: &FakeDurable) -> Self {
            Self {
                durable: durable.clone(),
                ..Self::new()
            }
        }

        fn gate(&mut self) -> Result<(), c_int> {
            match &self.plan {
                Some(plan) => plan.record(),
                None => Ok(()),
            }
        }

        fn applied(&mut self) {
            self.applied += 1;
            if let Some((at, inject)) = self.foreign_after
                && at == self.applied
            {
                self.foreign_after = None;
                inject(self);
            }
        }

        fn state(&self, id: &[u8]) -> Option<u8> {
            self.durable.trash.get(id).map(|entry| entry.state)
        }
    }

    impl RestoreStore for FakeRestore {
        fn record(&mut self, id: &[u8]) -> Result<TrashRecord, c_int> {
            self.durable
                .trash
                .get(id)
                .map(|entry| TrashRecord {
                    image_id: id.to_vec(),
                    source: entry.source,
                    name: entry.name.clone(),
                    deletion_time: 0,
                    deferment_end_time: 0,
                    deferment_end_nsec: 0,
                    state: entry.state,
                })
                .ok_or(-libc::ENOENT)
        }

        fn set_state(&mut self, id: &[u8], state: u8, expect: u8) -> c_int {
            if let Err(status) = self.gate() {
                return status;
            }
            if !self.state_supported {
                return -libc::EOPNOTSUPP;
            }
            let Some(entry) = self.durable.trash.get_mut(id) else {
                return -libc::ENOENT;
            };
            if entry.state == state {
                self.applied();
                return 0;
            }
            if entry.state != expect {
                return -libc::ESTALE;
            }
            entry.state = state;
            self.applied();
            0
        }

        fn directory_id(&mut self, name: &[u8]) -> Result<Vec<u8>, c_int> {
            self.durable
                .directory
                .get(name)
                .cloned()
                .ok_or(-libc::ENOENT)
        }

        fn id_value(&mut self, name: &[u8]) -> Result<Option<Vec<u8>>, c_int> {
            Ok(self.durable.ids.get(name).cloned())
        }

        fn create_id(&mut self, name: &[u8], id: &[u8]) -> c_int {
            if let Some(inject) = self.before_create.take() {
                inject(self);
            }
            if let Err(status) = self.gate() {
                return status;
            }
            if self.durable.ids.contains_key(name) {
                return -libc::EEXIST;
            }
            self.durable.ids.insert(name.to_vec(), id.to_vec());
            self.applied();
            0
        }

        fn remove_id(&mut self, name: &[u8], id: &[u8]) -> c_int {
            if let Err(status) = self.gate() {
                return status;
            }
            match self.durable.ids.get(name) {
                // Already absent, or owned by another identity: leave it.
                None => 0,
                Some(existing) if existing != id => 0,
                Some(_) => {
                    self.durable.ids.remove(name);
                    self.applied();
                    0
                }
            }
        }

        fn add_directory(&mut self, name: &[u8], id: &[u8]) -> c_int {
            if let Err(status) = self.gate() {
                return status;
            }
            if self.durable.directory.contains_key(name) {
                return -libc::EEXIST;
            }
            self.durable.directory.insert(name.to_vec(), id.to_vec());
            self.applied();
            0
        }

        fn remove_entry(&mut self, id: &[u8]) -> c_int {
            if let Err(status) = self.gate() {
                return status;
            }
            if self.durable.trash.remove(id).is_none() {
                return -libc::ENOENT;
            }
            self.applied();
            0
        }

        fn notify_removed(&mut self, id: &[u8]) {
            self.notified.push(id.to_vec());
        }

        fn image_features(&mut self, _: &[u8]) -> Result<u64, c_int> {
            self.steps.push("features");
            self.features
        }

        fn pool_mirror_mode(&mut self) -> Result<u32, c_int> {
            self.steps.push("mode");
            self.pool_mode
        }

        fn enable_journal_mirror(&mut self, id: &[u8]) -> Result<(), c_int> {
            self.steps.push("mirror");
            self.mirror_after = Some(self.applied);
            self.gate()?;
            if self.mirror_enable != 0 {
                return Err(self.mirror_enable);
            }
            // An already enabled image is a no-op for the record, but the step
            // still completed: it counts like the idempotent RESTORING write.
            self.durable.mirror.insert(id.to_vec(), MODE_JOURNAL as u32);
            self.applied();
            Ok(())
        }
    }

    /// The reference restore algorithm exactly as `ffi-trash-write.md` states
    /// it: no directory pre-check, and `dir_add_image` EEXIST is tolerated.
    /// Used only to prove that a crashed own restore is resumable by classic.
    fn classic_restore(store: &mut FakeRestore, id: &[u8], new_name: &[u8]) -> c_int {
        let record = match store.record(id) {
            Ok(record) => record,
            Err(status) => return status,
        };
        if !restorable_source(record.source, false) {
            return -libc::EINVAL;
        }
        if record.state != STATE_NORMAL && record.state != STATE_RESTORING {
            return -libc::EBUSY;
        }
        let status = store.set_state(id, STATE_RESTORING, STATE_NORMAL);
        if status < 0 && status != -libc::EOPNOTSUPP {
            return status;
        }
        let name = if new_name.is_empty() {
            record.name
        } else {
            new_name.to_vec()
        };
        match store.id_value(&name) {
            Ok(Some(existing)) if existing != id => {
                store.set_state(id, STATE_NORMAL, STATE_RESTORING);
                return -libc::EEXIST;
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                let status = store.create_id(&name, id);
                if status < 0 {
                    return status;
                }
            }
            Err(status) => {
                store.set_state(id, STATE_NORMAL, STATE_RESTORING);
                return status;
            }
        }
        let added = store.add_directory(&name, id);
        if added < 0 && added != -libc::EEXIST {
            return added;
        }
        // The reference restore re-enables journal mirroring at this position
        // (non-fatal), so a mirrored crashed own restore resumes identically.
        restore_mirror_step(store, id);
        let removed = store.remove_entry(id);
        if removed < 0 && removed != -libc::ENOENT {
            return removed;
        }
        0
    }

    fn assert_restored(store: &FakeRestore, id: &[u8], name: &[u8]) {
        assert_eq!(store.durable.directory.get(name), Some(&id.to_vec()));
        assert_eq!(store.durable.ids.get(name), Some(&id.to_vec()));
        assert!(
            !store.durable.trash.contains_key(id),
            "the restored record is retired"
        );
        assert_eq!(store.state(id), None);
    }

    #[test]
    fn restore_mutates_exactly_four_durable_objects_and_counts_them() {
        const ID: &[u8] = b"countid1";
        const NAME: &[u8] = b"count-name";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        assert_eq!(restore_with(&mut store, ID, b"", false), 0);
        assert_eq!(
            store.applied, 4,
            "set RESTORING, create rbd_id, dir_add_image, trash_remove"
        );
        assert_restored(&store, ID, NAME);
        assert_eq!(store.notified, [ID.to_vec()]);

        // An already published identity object removes the create step.
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        store.durable.ids.insert(NAME.to_vec(), ID.to_vec());
        assert_eq!(restore_with(&mut store, ID, b"", false), 0);
        assert_eq!(store.applied, 3, "state, dir_add_image, trash_remove");
        assert_restored(&store, ID, NAME);
    }

    #[test]
    fn restore_crash_points_leave_documented_state_and_both_clients_resume() {
        const ID: &[u8] = b"crashid1";
        const NAME: &[u8] = b"crash-name";
        for k in 0..=4 {
            let mut crashed =
                FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
            crashed.plan = Some(FaultPlan::crash_after(k));
            let crashed_status = restore_with(&mut crashed, ID, b"", false);
            if k < 4 {
                assert_eq!(
                    crashed_status, CRASH_ERRNO,
                    "crash {k} must stop at the fault plan"
                );
                assert_eq!(crashed.applied, k, "crash {k} keeps only earlier mutations");
            } else {
                // Every mutation completed: the durable state is the finished
                // restore, which is also the state a crash before the return
                // would leave.
                assert_eq!(crashed_status, 0);
                assert_eq!(crashed.applied, 4);
            }
            // Every durable state after a crash is one the spec lists.
            assert!(
                crashed
                    .state(ID)
                    .is_none_or(|state| state == STATE_NORMAL || state == STATE_RESTORING)
            );
            assert!(
                crashed
                    .durable
                    .directory
                    .get(NAME)
                    .is_none_or(|id| id == ID)
            );
            assert!(crashed.durable.ids.get(NAME).is_none_or(|id| id == ID));

            let expected = if k == 4 { -libc::ENOENT } else { 0 };
            let durable = crashed.durable.clone();
            let mut own = FakeRestore::from_durable(&durable);
            assert_eq!(
                restore_with(&mut own, ID, b"", false),
                expected,
                "own resume after crash {k}"
            );
            let mut classic = FakeRestore::from_durable(&durable);
            assert_eq!(
                classic_restore(&mut classic, ID, b""),
                expected,
                "classic resume after crash {k}"
            );
            assert_eq!(
                own.durable, classic.durable,
                "own and classic resume must reach the same final state after crash {k}"
            );
            assert_restored(&own, ID, NAME);
        }
    }

    #[test]
    fn restore_live_failure_at_each_mutation_is_retried_to_completion() {
        const ID: &[u8] = b"failid01";
        const NAME: &[u8] = b"fail-name";
        for k in 0..4 {
            let mut store =
                FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
            store.plan = Some(FaultPlan::fail_at(k));
            assert_eq!(restore_with(&mut store, ID, b"", false), CRASH_ERRNO);
            // A failed identity publication (mutation 2) rolls the record back;
            // every other failure keeps the listed RESTORING state for the retry.
            assert_eq!(
                store.state(ID),
                Some(match k {
                    // Before the state transition, or after its rollback.
                    0 | 1 => STATE_NORMAL,
                    // The published identity is complete; only the retry remains.
                    _ => STATE_RESTORING,
                })
            );
            assert_eq!(store.applied, if k == 1 { 2 } else { k });
            store.plan = None;
            assert_eq!(
                restore_with(&mut store, ID, b"", false),
                0,
                "retry after the failed mutation {k}"
            );
            assert_restored(&store, ID, NAME);
        }
    }

    #[test]
    fn restore_identity_created_by_another_client_rolls_back_without_publishing() {
        const ID: &[u8] = b"raceid02";
        const NAME: &[u8] = b"race-create";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        // Another client creates rbd_id.<name> between our probe and set_id.
        store.before_create = Some(|store| {
            store
                .durable
                .ids
                .insert(NAME.to_vec(), b"other-id".to_vec());
        });
        assert_eq!(restore_with(&mut store, ID, b"", false), -libc::EEXIST);
        assert_eq!(
            store.state(ID),
            Some(STATE_NORMAL),
            "a failed identity create must roll the record back"
        );
        assert_eq!(
            store.durable.ids.get(NAME),
            Some(&b"other-id".to_vec()),
            "the other identity object is never replaced or removed"
        );
        assert!(store.durable.directory.is_empty());
        assert_eq!(store.applied, 2, "RESTORING and its rollback");
        assert!(store.notified.is_empty());
        // A rerun is a stable refusal that leaves the foreign identity alone.
        assert_eq!(restore_with(&mut store, ID, b"", false), -libc::EEXIST);
        assert_eq!(store.state(ID), Some(STATE_NORMAL));
    }

    #[test]
    fn restore_rolls_back_a_foreign_directory_identity_without_publishing() {
        const ID: &[u8] = b"dirid001";
        const NAME: &[u8] = b"dir-name";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        store
            .durable
            .directory
            .insert(NAME.to_vec(), b"other-id".to_vec());
        assert_eq!(restore_with(&mut store, ID, b"", false), -libc::EEXIST);
        assert_eq!(store.state(ID), Some(STATE_NORMAL), "RESTORING rolled back");
        assert!(store.durable.ids.is_empty(), "no identity object published");
        assert_eq!(store.applied, 2, "RESTORING and its rollback");
        assert!(store.notified.is_empty());
        assert_eq!(
            store.durable.directory.get(NAME),
            Some(&b"other-id".to_vec()),
            "the foreign directory identity is never retired"
        );
    }

    #[test]
    fn restore_collision_after_identity_creation_cleans_up_and_stays_refused() {
        const ID: &[u8] = b"raceid01";
        const NAME: &[u8] = b"race-name";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        // A foreign image takes the name after our ID object is published.
        store.foreign_after = Some((2, |store| {
            store
                .durable
                .directory
                .insert(NAME.to_vec(), b"other-id".to_vec());
        }));
        assert_eq!(restore_with(&mut store, ID, b"", false), -libc::EEXIST);
        assert_eq!(
            store.durable.directory.get(NAME),
            Some(&b"other-id".to_vec())
        );
        assert!(
            store.durable.ids.is_empty(),
            "our pre-publication identity object is removed again"
        );
        assert_eq!(store.state(ID), Some(STATE_NORMAL));
        assert_eq!(store.applied, 4, "RESTORING, create, cleanup, rollback");
        // The refusal is stable: the record is kept for a later retry.
        assert_eq!(restore_with(&mut store, ID, b"", false), -libc::EEXIST);
        assert_eq!(store.durable.trash.len(), 1);
        assert!(store.notified.is_empty());
    }

    #[test]
    fn restore_rollback_failure_never_replaces_the_collision_error() {
        const ID: &[u8] = b"rollid01";
        const NAME: &[u8] = b"roll-name";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        store
            .durable
            .directory
            .insert(NAME.to_vec(), b"other-id".to_vec());
        // The rollback is the second mutation and fails on the live cluster.
        store.plan = Some(FaultPlan::fail_at(1));
        assert_eq!(restore_with(&mut store, ID, b"", false), -libc::EEXIST);
        assert_eq!(
            store.state(ID),
            Some(STATE_RESTORING),
            "a failed rollback keeps the listed RESTORING state"
        );
        store.plan = None;
        assert_eq!(restore_with(&mut store, ID, b"", false), -libc::EEXIST);
        assert_eq!(store.state(ID), Some(STATE_NORMAL));
    }

    #[test]
    fn restore_refuses_foreign_state_identity_and_arguments_without_mutation() {
        const ID: &[u8] = b"refuse01";
        const NAME: &[u8] = b"refuse-name";
        for state in [STATE_MOVING, STATE_REMOVING, 9] {
            let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, state);
            assert_eq!(restore_with(&mut store, ID, b"", false), -libc::EBUSY);
            assert_eq!(store.applied, 0);
        }
        let mut store = FakeRestore::with_entry(ID, 2, NAME, STATE_NORMAL);
        assert_eq!(restore_with(&mut store, ID, b"", false), -libc::EINVAL);
        assert_eq!(store.applied, 0);
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, b"", STATE_NORMAL);
        assert_eq!(restore_with(&mut store, ID, b"", false), -libc::EINVAL);
        assert_eq!(store.applied, 0, "an unpublishable name is refused first");
        assert_eq!(
            restore_with(&mut store, ID, b"renamed", false),
            0,
            "a supplied name restores an entry with an empty stored name"
        );
        assert_restored(&store, ID, b"renamed");
    }

    #[test]
    fn restore_refuses_a_foreign_identity_object_and_resumes_partial_publication() {
        const ID: &[u8] = b"ident001";
        const NAME: &[u8] = b"ident-name";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        store
            .durable
            .ids
            .insert(NAME.to_vec(), b"other-id".to_vec());
        assert_eq!(restore_with(&mut store, ID, b"", false), -libc::EEXIST);
        assert_eq!(store.state(ID), Some(STATE_NORMAL));
        assert_eq!(store.durable.ids.get(NAME), Some(&b"other-id".to_vec()));

        // A matching identity object and directory entry are resumable.
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_RESTORING);
        store.durable.ids.insert(NAME.to_vec(), ID.to_vec());
        store.durable.directory.insert(NAME.to_vec(), ID.to_vec());
        assert_eq!(restore_with(&mut store, ID, b"", false), 0);
        assert_eq!(store.applied, 2, "idempotent state, dir_add EEXIST, remove");
        assert_restored(&store, ID, NAME);
    }

    #[test]
    fn restore_tolerates_an_unsupported_state_transition() {
        const ID: &[u8] = b"nostate1";
        const NAME: &[u8] = b"nostate-name";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        store.state_supported = false;
        assert_eq!(restore_with(&mut store, ID, b"", false), 0);
        assert_eq!(store.applied, 3, "no durable state write");
        assert_restored(&store, ID, NAME);
    }

    #[test]
    fn restore_enables_journal_mirroring_after_publishing_in_a_pool_pool() {
        const ID: &[u8] = b"mirror01";
        const NAME: &[u8] = b"mirror-name";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        store.features = Ok(FEATURE_JOURNALING);
        store.pool_mode = Ok(MODE_POOL);
        assert_eq!(restore_with(&mut store, ID, b"", false), 0);
        assert_eq!(store.steps, ["features", "mode", "mirror"]);
        // The enable runs after the state write, the identity object and the
        // directory entry, and before the trash record is retired.
        assert_eq!(store.mirror_after, Some(3));
        assert_eq!(store.durable.mirror.get(ID), Some(&(MODE_JOURNAL as u32)));
        assert_eq!(store.applied, 5, "state, id, directory, mirror, remove");
        assert_restored(&store, ID, NAME);
    }

    #[test]
    fn restore_skips_the_mirror_step_outside_a_pool_pool() {
        const ID: &[u8] = b"mirror02";
        const NAME: &[u8] = b"mirror-off";
        for mode in [MODE_DISABLED, MODE_IMAGE, MODE_INIT_ONLY] {
            let mut store =
                FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
            store.features = Ok(FEATURE_JOURNALING);
            store.pool_mode = Ok(mode);
            assert_eq!(restore_with(&mut store, ID, b"", false), 0);
            assert_eq!(store.steps, ["features", "mode"], "mode {mode}");
            assert!(
                store.durable.mirror.is_empty(),
                "mode {mode} enables nothing"
            );
            assert_restored(&store, ID, NAME);
        }
        // A pool without `rbd_mirroring` is DISABLED.
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        store.features = Ok(FEATURE_JOURNALING);
        store.pool_mode = Err(-libc::ENOENT);
        assert_eq!(restore_with(&mut store, ID, b"", false), 0);
        assert_eq!(store.steps, ["features", "mode"]);
        assert!(store.durable.mirror.is_empty());
        assert_restored(&store, ID, NAME);
    }

    #[test]
    fn restore_skips_the_mirror_step_without_the_journaling_feature() {
        const ID: &[u8] = b"mirror03";
        const NAME: &[u8] = b"mirror-plain";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        store.pool_mode = Ok(MODE_POOL);
        assert_eq!(restore_with(&mut store, ID, b"", false), 0);
        assert_eq!(store.steps, ["features"], "the pool mode is not even read");
        assert!(store.durable.mirror.is_empty());
        assert_restored(&store, ID, NAME);
    }

    #[test]
    fn restore_ignores_every_mirror_step_failure() {
        const ID: &[u8] = b"mirror04";
        const NAME: &[u8] = b"mirror-fail";
        let cases: [fn(&mut FakeRestore); 3] = [
            |store| store.features = Err(-libc::EIO),
            |store| store.pool_mode = Err(-libc::EACCES),
            |store| store.mirror_enable = -libc::EINVAL,
        ];
        for (index, break_step) in cases.into_iter().enumerate() {
            let mut store =
                FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
            store.features = Ok(FEATURE_JOURNALING);
            store.pool_mode = Ok(MODE_POOL);
            break_step(&mut store);
            assert_eq!(
                restore_with(&mut store, ID, b"", false),
                0,
                "case {index}: the restore still succeeds"
            );
            assert!(
                store.durable.mirror.is_empty(),
                "case {index}: nothing is enabled"
            );
            assert_restored(&store, ID, NAME);
        }
    }

    #[test]
    fn restore_mirror_step_crash_states_resume_and_repeat_the_enable() {
        const ID: &[u8] = b"mirror05";
        const NAME: &[u8] = b"mirror-crash";
        // 3 = the enable was refused (and ignored), 4 = it completed; the
        // trash removal then stops the process.
        for k in 3..=4 {
            let mut crashed =
                FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
            crashed.features = Ok(FEATURE_JOURNALING);
            crashed.pool_mode = Ok(MODE_POOL);
            crashed.plan = Some(FaultPlan::crash_after(k));
            assert_eq!(restore_with(&mut crashed, ID, b"", false), CRASH_ERRNO);
            assert_eq!(crashed.applied, k);
            assert_eq!(crashed.durable.mirror.contains_key(ID), k == 4);
            assert_eq!(crashed.state(ID), Some(STATE_RESTORING));
            assert_eq!(crashed.durable.directory.get(NAME), Some(&ID.to_vec()));
            let durable = crashed.durable.clone();

            let mut own = FakeRestore::from_durable(&durable);
            own.features = Ok(FEATURE_JOURNALING);
            own.pool_mode = Ok(MODE_POOL);
            assert_eq!(restore_with(&mut own, ID, b"", false), 0, "own resume {k}");
            let mut classic = FakeRestore::from_durable(&durable);
            classic.features = Ok(FEATURE_JOURNALING);
            classic.pool_mode = Ok(MODE_POOL);
            assert_eq!(
                classic_restore(&mut classic, ID, b""),
                0,
                "classic resume {k}"
            );
            assert_eq!(
                own.durable, classic.durable,
                "own and classic resume must reach the same final state after crash {k}"
            );
            assert_restored(&own, ID, NAME);
            assert_eq!(
                own.durable.mirror.get(ID),
                Some(&(MODE_JOURNAL as u32)),
                "the resumed restore enables the image"
            );
        }
    }

    #[test]
    fn restore_concurrent_same_name_restore_is_idempotent() {
        const ID: &[u8] = b"conc001";
        const NAME: &[u8] = b"conc-name";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        store.foreign_after = Some((1, |store| {
            // Another client completes the same restore first.
            store.durable.ids.insert(NAME.to_vec(), b"conc001".to_vec());
            store
                .durable
                .directory
                .insert(NAME.to_vec(), b"conc001".to_vec());
            store.durable.trash.remove(b"conc001".as_slice());
        }));
        assert_eq!(restore_with(&mut store, ID, b"", false), 0);
        assert_restored(&store, ID, NAME);
        assert_eq!(store.applied, 1, "only our state write; the rest was done");
        assert_eq!(store.notified, [ID.to_vec()]);
    }

    #[test]
    fn restore_concurrent_same_id_removal_leaves_the_classic_outcome() {
        const ID: &[u8] = b"conc002";
        const NAME: &[u8] = b"conc-removed";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        store.foreign_after = Some((1, |store| {
            // Another client retires the same record while we publish.
            store.durable.trash.remove(b"conc002".as_slice());
        }));
        assert_eq!(restore_with(&mut store, ID, b"", false), 0);
        // No cross-client fence: both clients publish the name and tolerate
        // the already removed record, exactly like the reference.
        assert_restored(&store, ID, NAME);
        assert_eq!(store.applied, 3);
    }

    #[test]
    fn restore_concurrent_other_name_publishes_both_names_without_a_fence() {
        const ID: &[u8] = b"conc003";
        const NAME: &[u8] = b"conc-a";
        const OTHER: &[u8] = b"conc-b";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, NAME, STATE_NORMAL);
        store.foreign_after = Some((1, |store| {
            // Another client restores the same id under a different name.
            store
                .durable
                .ids
                .insert(OTHER.to_vec(), b"conc003".to_vec());
            store
                .durable
                .directory
                .insert(OTHER.to_vec(), b"conc003".to_vec());
            store.durable.trash.remove(b"conc003".as_slice());
        }));
        assert_eq!(restore_with(&mut store, ID, b"", false), 0);
        assert_eq!(store.durable.directory.get(NAME), Some(&ID.to_vec()));
        assert_eq!(store.durable.directory.get(OTHER), Some(&ID.to_vec()));
        assert!(store.durable.trash.is_empty());
        assert_eq!(
            store.applied, 3,
            "state, create, dir_add; removal tolerated"
        );
    }

    #[test]
    fn restore_rename_publishes_the_supplied_name() {
        const ID: &[u8] = b"rename01";
        const OLD: &[u8] = b"rename-old";
        const NEW: &[u8] = b"rename-new";
        let mut store = FakeRestore::with_entry(ID, TRASH_IMAGE_SOURCE_USER, OLD, STATE_NORMAL);
        assert_eq!(restore_with(&mut store, ID, NEW, false), 0);
        assert_restored(&store, ID, NEW);
        assert!(!store.durable.directory.contains_key(OLD));
    }

    #[test]
    fn trash_remove_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_trash_remove(ptr::null_mut(), c"id".as_ptr(), true) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_trash_remove(ptr::null_mut(), ptr::null(), true) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_trash_remove(ptr::null_mut(), c"".as_ptr(), true) },
            -libc::EINVAL
        );
    }

    #[test]
    fn trash_purge_rejects_out_of_range_threshold() {
        assert_eq!(
            unsafe { rbd_trash_purge(ptr::null_mut(), 0, 1.5) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_trash_purge(ptr::null_mut(), 0, -2.0) },
            -libc::EINVAL
        );
    }

    #[test]
    fn trash_spec_uses_pinned_one_byte_source_and_state() {
        let spec = encode_trash_spec(
            TRASH_IMAGE_SOURCE_USER,
            b"n",
            (100, 50),
            (200, 60),
            STATE_MOVING,
        )
        .unwrap();
        assert_eq!(
            spec,
            vec![
                2, 1, 23, 0, 0, 0, 0, 1, 0, 0, 0, b'n', 100, 0, 0, 0, 50, 0, 0, 0, 200, 0, 0, 0,
                60, 0, 0, 0, 1,
            ]
        );
        let mut rest = spec.as_slice();
        let fields = decode_trash_spec(&mut rest).unwrap();
        assert!(rest.is_empty());
        assert_eq!(fields.source, TRASH_IMAGE_SOURCE_USER);
        assert_eq!(fields.name, b"n".to_vec());
        assert_eq!(fields.deferment_end_time, 200);
        assert_eq!(fields.deferment_end_nsec, 60);
        assert_eq!(fields.state, STATE_MOVING);
    }

    #[test]
    fn trash_spec_v1_has_no_state_field() {
        let mut spec = vec![1, 1, 24, 0, 0, 0];
        spec.push(TRASH_IMAGE_SOURCE_USER);
        spec.extend_from_slice(&3u32.to_le_bytes());
        spec.extend_from_slice(b"old");
        spec.extend_from_slice(&1u32.to_le_bytes());
        spec.extend_from_slice(&0u32.to_le_bytes());
        spec.extend_from_slice(&2u32.to_le_bytes());
        spec.extend_from_slice(&0u32.to_le_bytes());

        let mut rest = spec.as_slice();
        let fields = decode_trash_spec(&mut rest).unwrap();
        assert!(rest.is_empty());
        assert_eq!(fields.source, TRASH_IMAGE_SOURCE_USER);
        assert_eq!(fields.name, b"old".to_vec());
        assert_eq!(fields.deferment_end_time, 2);
        assert_eq!(fields.state, STATE_NORMAL);
    }

    #[test]
    fn trash_state_set_uses_one_byte_states() {
        let input = trash_state_set_input(b"abc", STATE_NORMAL, STATE_MOVING).unwrap();
        assert_eq!(
            input,
            vec![3, 0, 0, 0, b'a', b'b', b'c', STATE_NORMAL, STATE_MOVING]
        );
    }

    #[test]
    fn trash_list_reply_decodes_pairs() {
        let spec_a =
            encode_trash_spec(TRASH_IMAGE_SOURCE_USER, b"a", (1, 0), (10, 0), STATE_NORMAL)
                .unwrap();
        let spec_b = encode_trash_spec(3, b"b", (2, 0), (20, 0), STATE_REMOVING).unwrap();
        let mut reply = Vec::new();
        reply.extend_from_slice(&2u32.to_le_bytes());
        reply.extend_from_slice(&4u32.to_le_bytes());
        reply.extend_from_slice(b"id-a");
        reply.extend_from_slice(&spec_a);
        reply.extend_from_slice(&4u32.to_le_bytes());
        reply.extend_from_slice(b"id-b");
        reply.extend_from_slice(&spec_b);
        let records = decode_trash_list(&reply).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].image_id, b"id-a".to_vec());
        assert_eq!(records[0].source, 0);
        assert_eq!(records[1].image_id, b"id-b".to_vec());
        assert_eq!(records[1].state, STATE_REMOVING);
    }
}
