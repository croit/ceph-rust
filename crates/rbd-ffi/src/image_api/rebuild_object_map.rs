// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The pinned `rbd_rebuild_object_map` entry point.

use super::{ImageHandle, ImageOpenKind, context_errno, read_errno};
use crate::rados_context::{
    ClassReadError, MetadataWriteCondition, RadosContextPair, WritePermitError, map_decode_errno,
};
use rustyrados::diag;
use rustyrbd::{LoadedObjectMap, ObjectMapRebuild, ObjectState};
use std::ffi::{c_int, c_void};

/// Execute a rebuild accepted by the current owner. This deliberately uses
/// only an already-held owner/map lease; a forwarded request may not replace
/// ownership after its accepted epoch.
pub(crate) fn execute_forwarded_rebuild(
    writer: &std::sync::Arc<std::sync::Mutex<crate::flat_writer::FlatImageWriter>>,
    epoch: u64,
    mut progress: impl FnMut(u64, u64) -> c_int,
) -> Result<crate::flat_writer::CommittedUpdate, c_int> {
    use crate::rados_context::WritePermitError;
    let mut scan = writer
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .prepare_forwarded_object_map_rebuild(epoch)?;
    let validate = || {
        writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .validate_rebuild_owner(epoch)
            .map_err(WritePermitError::Status)
    };
    validate().map_err(|error| match error {
        WritePermitError::Status(status) => status,
        WritePermitError::OwnershipRestart => -crate::ERESTART,
    })?;
    let trim = writer
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .prepare_rebuild_geometry(&scan)?;
    if let Some(range) = trim {
        for (index, number) in range.clone().enumerate() {
            validate().map_err(|error| match error {
                WritePermitError::Status(status) => status,
                WritePermitError::OwnershipRestart => -crate::ERESTART,
            })?;
            writer
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .trim_rebuild_object(&scan, number)?;
            let status = progress(index as u64, range.end - range.start);
            if status < 0 {
                return Err(status);
            }
            validate().map_err(|error| match error {
                WritePermitError::Status(status) => status,
                WritePermitError::OwnershipRestart => -crate::ERESTART,
            })?;
        }
        writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .finish_rebuild_trim(&scan, range)?;
    }
    scan.run(validate, progress).map_err(|error| match error {
        WritePermitError::Status(status) => status,
        WritePermitError::OwnershipRestart => -crate::ERESTART,
    })?;
    writer
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .commit_object_map_rebuild(scan)
}

/// The pinned `librbd_progress_fn_t`: `(offset, total, arg)`.
type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

/// Rebuild the object map of a writable image, re-probing every data object.
///
/// # Safety
/// `image` is a live writable image handle; `cb` is a live progress callback
/// or null, and `cbdata` stays valid for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_rebuild_object_map(
    image: *mut c_void,
    cb: Progress,
    cbdata: *mut c_void,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    if handle.selected_view().is_none() {
        return rebuild_head(handle, cb, cbdata);
    }
    loop {
        match rebuild_attempt(handle, cb, cbdata) {
            Ok(status) | Err(WritePermitError::Status(status)) => return status,
            Err(WritePermitError::OwnershipRestart) => {}
        }
    }
}

/// HEAD rebuild: always the owner route (the pinned request is a common
/// invoke). A peer-owned image forwards the request to the owner; progress of
/// a forwarded request is advisory.
fn rebuild_head(handle: &ImageHandle, cb: Progress, cbdata: *mut c_void) -> c_int {
    super::drive_forwardable_admin(
        handle,
        |activity| activity.reserve_snapshot_metadata_write(),
        |writer| {
            // The refresh followed by the read-only gate is the stock
            // async-request gate; it precedes the missing-feature `-EINVAL` of
            // the local rebuild path.
            writer.refresh()?;
            writer.refuse_read_only()
        },
        || {
            let (view, _) = refreshed_rebuild_target(handle)?;
            if crate::flat_writer::operations_disabled(view.observed.head.op_features()) {
                return Err(-libc::EROFS);
            }
            Ok(())
        },
        super::AdminForwardSpec {
            operation: Some(&rustyrbd::AdminOperation::RebuildObjectMap),
            label: "rebuild_object_map",
            admission: super::AdminOp::RebuildObjectMap,
            forward_if_features: 0,
            rebuild: true,
            disabled_journal_policy: false,
        },
        |offset, total| {
            if let Some(callback) = cb {
                unsafe { callback(offset, total, cbdata) };
            }
        },
        |writer, _turn| match rebuild_head_local(handle, writer, cb, cbdata) {
            Ok(status) | Err(WritePermitError::Status(status)) => {
                super::AdminLocal::Settled(status)
            }
            Err(WritePermitError::OwnershipRestart) => super::AdminLocal::Restart,
        },
    )
}

/// Restart is driven by an accepted owner-release epoch, never by a timer or
/// an application errno. Each attempt drops its serial ticket before waiting
/// for ownership again, while the outer entry point retains the image pin.
fn rebuild_attempt(
    handle: &ImageHandle,
    cb: Progress,
    cbdata: *mut c_void,
) -> Result<c_int, WritePermitError> {
    let turn = match handle.activity.reserve_snapshot_metadata_write() {
        Ok(turn) => turn,
        Err(status) => return Err(WritePermitError::Status(status)),
    };
    turn.wait_turn();
    // The one image-level read-only state (USER or NON_PRIMARY) gates the
    // rebuild before the missing-feature `-EINVAL` of the local path.
    if handle.read_only() {
        return Err(WritePermitError::Status(-libc::EROFS));
    }
    let (view, generation) = match refreshed_rebuild_target(handle) {
        Ok(view) => view,
        Err(status) => return Err(WritePermitError::Status(status)),
    };
    if crate::flat_writer::operations_disabled(view.observed.head.op_features()) {
        return Err(WritePermitError::Status(-libc::EROFS));
    }
    if view.selected_snapshot.is_some() {
        let status = rebuild_snapshot(handle, &view, generation, |object, count| {
            cb.map_or(0, |cb| unsafe { cb(object, count, cbdata) })
        });
        return Ok(status.map_or_else(|status| status, |()| handle.notify_committed_update()));
    }
    let writer = match handle.admin_writer(super::AdminOp::RebuildObjectMap) {
        Ok(writer) => writer,
        Err(status) => return Err(WritePermitError::Status(status)),
    };
    rebuild_head_local(handle, writer, cb, cbdata)
}

/// Scan and save the HEAD map of an image this handle owns or can acquire.
fn rebuild_head_local(
    handle: &ImageHandle,
    writer: &std::sync::Arc<std::sync::Mutex<crate::flat_writer::FlatImageWriter>>,
    cb: Progress,
    cbdata: *mut c_void,
) -> Result<c_int, WritePermitError> {
    let mut scan = {
        let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        match writer.prepare_object_map_rebuild() {
            Ok(scan) => scan,
            Err(status) => return Err(WritePermitError::Status(status)),
        }
    };
    scan.check()?;
    let trim = {
        let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        match writer.prepare_rebuild_geometry(&scan) {
            Ok(trim) => trim,
            Err(status) => return Err(WritePermitError::Status(status)),
        }
    };
    if let Some(range) = trim {
        for (index, number) in range.clone().enumerate() {
            scan.check()?;
            let status = writer
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .trim_rebuild_object(&scan, number);
            if let Err(status) = status {
                return Err(WritePermitError::Status(status));
            }
            let status = cb.map_or(0, |cb| unsafe {
                cb(index as u64, range.end - range.start, cbdata)
            });
            if status < 0 {
                return Err(WritePermitError::Status(status));
            }
        }
        scan.check()?;
        let status = writer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .finish_rebuild_trim(&scan, range);
        if let Err(status) = status {
            return Err(WritePermitError::Status(status));
        }
    }
    scan.run(
        || Ok(()),
        |object, count| {
            if handle.activity.operations_closing() {
                return -libc::ESHUTDOWN;
            }
            cb.map_or(0, |cb| unsafe { cb(object, count, cbdata) })
        },
    )?;
    scan.check()?;
    let committed = {
        let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        match writer.commit_object_map_rebuild(scan) {
            Ok(committed) => committed,
            Err(status) => return Err(WritePermitError::Status(status)),
        }
    };
    Ok(committed.finish(|| handle.notify_committed_update()))
}

/// Capture the selected revision and gate the rebuild on the one image-level
/// read-only state. A USER read-only handle is permanent; a writable handle's
/// NON_PRIMARY state is tested by the caller's writer admission, which also
/// performs the refresh the stock gate follows.
fn refreshed_rebuild_target(handle: &ImageHandle) -> Result<(Box<ImageHandle>, u64), c_int> {
    if handle.open_kind == ImageOpenKind::UserReadOnly {
        return Err(-libc::EROFS);
    }
    loop {
        let generation = handle
            .updates
            .as_ref()
            .map_or(0, |updates| updates.generation());
        if generation == u64::MAX {
            return Err(-libc::EOVERFLOW);
        }
        let selected = handle.selected_view();
        let view = selected.as_deref().unwrap_or(handle).refreshed_view()?;
        if handle
            .updates
            .as_ref()
            .is_some_and(|updates| updates.generation() != generation)
        {
            continue;
        }
        return Ok((view, generation));
    }
}

/// Repair only immutable selected-snapshot metadata. No HEAD owner/map lock,
/// data trim, current HEAD map mutation or DATA write is part of this path.
fn snapshot_header_name(image_id: &[u8]) -> Result<std::ffi::CString, c_int> {
    super::head_object_name(image_id)
}

fn write_snapshot_flags(
    contexts: &mut RadosContextPair,
    header: &std::ffi::CStr,
    id: u64,
    flags: u64,
    mask: u64,
    condition: Option<MetadataWriteCondition>,
) -> Result<u64, c_int> {
    let mut payload = flags.to_le_bytes().to_vec();
    payload.extend_from_slice(&mask.to_le_bytes());
    payload.extend_from_slice(&id.to_le_bytes());
    let status = if let Some(condition) = condition {
        contexts.write_metadata_class_conditioned(header, c"rbd", c"set_flags", &payload, condition)
    } else {
        contexts.write_metadata_class_object(header, c"rbd", c"set_flags", &payload)
    };
    if status != 0 {
        return Err(status);
    }
    Ok(contexts.metadata_last_version())
}

fn invalidate_raced_snapshot(
    contexts: &mut RadosContextPair,
    handle: &ImageHandle,
    header: &std::ffi::CStr,
    id: u64,
    flags: u64,
) -> Result<(), c_int> {
    write_snapshot_flags(contexts, header, id, flags, flags, None)?;
    if let Some(updates) = &handle.updates {
        updates.mark_metadata_dirty()?;
    }
    Ok(())
}

fn rebuild_snapshot(
    handle: &ImageHandle,
    view: &ImageHandle,
    mut generation: u64,
    progress: impl FnMut(u64, u64) -> c_int,
) -> Result<(), c_int> {
    let snapshot = view.selected_snapshot.as_ref().ok_or(-libc::EINVAL)?;
    let id = snapshot.info().id;
    let features = view.observed.head.header().features;
    if features & 8 == 0 {
        return Err(-libc::EINVAL);
    }
    let mut contexts = view
        ._contexts
        .duplicate_write_pair()
        .map_err(context_errno)?;
    let mut name = b"rbd_object_map.".to_vec();
    name.extend_from_slice(&view.observed.image_id);
    name.extend_from_slice(format!(".{id:016x}").as_bytes());
    let name = std::ffi::CString::new(name).map_err(|_| -libc::EINVAL)?;
    let header = snapshot_header_name(&view.observed.image_id)?;
    let count = view.layout.object_count();
    let (previous, condition) =
        match contexts.read_metadata_class_versioned(&name, c"rbd", c"object_map_load", &[]) {
            Ok(reply) => (
                Some(LoadedObjectMap::decode(&reply.value).map_err(map_decode_errno)?),
                MetadataWriteCondition::Version(reply.user_version),
            ),
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {
                (None, MetadataWriteCondition::Absent)
            }
            Err(ClassReadError::Remote(status)) if status == -libc::EINVAL => {
                let version = contexts
                    .metadata_object_version(&name)
                    .map_err(read_errno)?;
                (None, MetadataWriteCondition::Version(version))
            }
            Err(error) => return Err(read_errno(error)),
        };
    let invalid = snapshot.flags() & 3 != 0
        || previous
            .as_ref()
            .is_none_or(|map| map.object_count() != count);
    let invalid_flags = 1u64 | if features & 16 != 0 { 2 } else { 0 };
    let mut header_version = view.observed.head.user_version();
    if invalid {
        header_version = write_snapshot_flags(
            &mut contexts,
            &header,
            id,
            invalid_flags,
            invalid_flags,
            Some(MetadataWriteCondition::Version(header_version)),
        )?;
        if let Some(updates) = &handle.updates {
            generation = updates.mark_metadata_dirty_if_current(generation)?;
        }
    }
    let plan = ObjectMapRebuild::new(
        &view.observed.head.snap_context().ids,
        id,
        features & 16 != 0,
    )
    .map_err(map_decode_errno)?;
    let mut map =
        LoadedObjectMap::filled(count, ObjectState::Nonexistent).map_err(map_decode_errno)?;
    contexts.select_data_snapshot(u64::MAX);
    contexts
        .scan_object_map(
            &view.layout,
            &plan,
            &mut map,
            || {
                if handle.activity.operations_closing() {
                    return Err(WritePermitError::Status(-libc::ESHUTDOWN));
                }
                if handle
                    .updates
                    .as_ref()
                    .is_some_and(|updates| updates.generation() != generation)
                {
                    return Err(WritePermitError::Status(-libc::EAGAIN));
                }
                Ok(())
            },
            progress,
        )
        .map_err(|error| match error {
            WritePermitError::Status(status) => status,
            WritePermitError::OwnershipRestart => -crate::ERESTART,
        })?;
    // A prior dirty state can be a predecessor-removal merge already committed
    // before its header record is deleted. Do not clean that state again.
    // Invalid maps carry no trusted clean evidence; repair keeps allocation
    // conservative until a later verified snapshot transition establishes it.
    for number in 0..count {
        if map.state(number) == Some(ObjectState::ExistsClean)
            && (invalid
                || previous.as_ref().and_then(|map| map.state(number))
                    != Some(ObjectState::ExistsClean))
        {
            map.note_confirmed_state(number, ObjectState::Exists)
                .map_err(map_decode_errno)?;
        }
    }
    if handle
        .updates
        .as_ref()
        .is_some_and(|updates| updates.generation() != generation)
        || contexts
            .metadata_object_version(&header)
            .map_err(read_errno)?
            != header_version
    {
        return Err(-libc::EAGAIN);
    }
    let encoded = map.encode().map_err(map_decode_errno)?;
    let status = contexts.write_metadata_class_conditioned(
        &name,
        c"rbd",
        c"object_map_save",
        &encoded,
        condition,
    );
    if status != 0 {
        return Err(status);
    }
    let clear = write_snapshot_flags(
        &mut contexts,
        &header,
        id,
        0,
        3,
        Some(MetadataWriteCondition::Version(header_version)),
    );
    if let Err(status) = clear {
        if let Err(invalidation) =
            invalidate_raced_snapshot(&mut contexts, handle, &header, id, invalid_flags)
        {
            diag!(
                "WARNING RBD raced snapshot rebuild invalidation failed (snapshot={id} status={invalidation})"
            );
        }
        return Err(status);
    }
    if let Some(updates) = &handle.updates
        && let Err(status) = updates.mark_metadata_dirty_if_current(generation)
    {
        invalidate_raced_snapshot(&mut contexts, handle, &header, id, invalid_flags)?;
        return Err(status);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn progress(_offset: u64, _total: u64, _arg: *mut c_void) -> c_int {
        0
    }

    #[test]
    fn rebuild_object_map_rejects_a_null_image() {
        let status = unsafe {
            rbd_rebuild_object_map(std::ptr::null_mut(), Some(progress), std::ptr::null_mut())
        };
        assert_eq!(status, -libc::EINVAL);
    }
}
