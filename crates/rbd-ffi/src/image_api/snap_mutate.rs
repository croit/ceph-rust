// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! User snapshot create and remove on a watched writable head.

use super::{
    ImageHandle, WriteActivityPermit, context_errno, read_errno,
    snap_query::{snapshot_info, snapshots},
};
use rustyrbd::{AdminSnapshotNamespace, SnapshotNamespace};
use std::ffi::{CStr, c_char, c_int, c_void};

const SNAP_CREATE2_SKIP_QUIESCE: u32 = 1;
const SNAP_CREATE2_IGNORE_QUIESCE_ERROR: u32 = 2;

const SNAP_REMOVE_UNPROTECT: u32 = 1;
const SNAP_REMOVE_FLATTEN: u32 = 2;
const SNAP_REMOVE_FORCE: u32 = 3;

const FEATURE_FAST_DIFF: u64 = 1 << 4;
const FEATURE_JOURNALING: u64 = 1 << 6;
const ADMIN_SNAPSHOT_SKIP_QUIESCE: u64 = 1 << 1;
const ADMIN_SNAPSHOT_IGNORE_QUIESCE_ERROR: u64 = 1 << 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Remove2Action {
    Remove,
    Unprotect,
}

fn valid_create2_flags(flags: u32) -> bool {
    matches!(
        flags,
        0 | SNAP_CREATE2_SKIP_QUIESCE | SNAP_CREATE2_IGNORE_QUIESCE_ERROR
    )
}

fn remove2_action(flags: u32, protected: bool, legacy: bool) -> Result<Remove2Action, c_int> {
    // A format-1 USER snapshot is never protected and has no clone children,
    // so every remove2 flag form is the ordinary removal (write path addendum
    // "Snapshot remove"; OPEN-4 measured `0` for FLATTEN and FORCE against
    // classic v21.2.0).
    if legacy {
        return Ok(Remove2Action::Remove);
    }
    match flags & 3 {
        0 => {
            if protected {
                Err(-libc::EBUSY)
            } else {
                Ok(Remove2Action::Remove)
            }
        }
        SNAP_REMOVE_UNPROTECT => Ok(if protected {
            Remove2Action::Unprotect
        } else {
            Remove2Action::Remove
        }),
        SNAP_REMOVE_FLATTEN => {
            if protected {
                Err(-libc::EBUSY)
            } else {
                Err(-libc::EPERM)
            }
        }
        SNAP_REMOVE_FORCE => {
            if protected {
                Ok(Remove2Action::Unprotect)
            } else {
                Err(-libc::EPERM)
            }
        }
        _ => unreachable!(),
    }
}

type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

unsafe fn remove(image: *mut c_void, name: *const c_char) -> c_int {
    if image.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let name = unsafe { CStr::from_ptr(name) }.to_bytes();
    if handle.read_only() {
        // Stock resolves the name to its snapshot ID before the read-only
        // gate (image-removal-lifecycle.md "Public operations on a NON_PRIMARY
        // handle"), so a name that does not exist answers `-ENOENT` on every
        // handle kind and only an existing one reaches the `-EROFS` gate. A
        // writable handle needs no separate lookup: its removal core reports
        // the same `-ENOENT`.
        let entries = match snapshots(handle) {
            Ok(entries) => entries,
            Err(status) => return status,
        };
        return if entries.iter().any(|entry| entry.name == name) {
            -libc::EROFS
        } else {
            -libc::ENOENT
        };
    }
    let operation = rustyrbd::AdminOperation::SnapshotRemove {
        name,
        namespace: AdminSnapshotNamespace::user(),
    };
    super::drive_forwardable_admin(
        handle,
        |activity| activity.reserve_write(),
        |writer| {
            writer.refresh()?;
            if writer.operations_disabled() {
                return Err(-libc::EROFS);
            }
            Ok(())
        },
        || Ok(()),
        super::AdminForwardSpec {
            operation: Some(&operation),
            label: "snapshot remove",
            admission: super::AdminOp::SnapRemove,
            forward_if_features: FEATURE_FAST_DIFF | FEATURE_JOURNALING,
            rebuild: false,
            disabled_journal_policy: false,
        },
        |_, _| {},
        |writer, _turn| match crate::FlatImageWriter::commit_remove_snapshot(writer, name) {
            Ok(committed) => {
                super::AdminLocal::Settled(committed.finish(|| handle.notify_committed_update()))
            }
            Err(status) if status == -crate::ERESTART => super::AdminLocal::Restart,
            Err(status) => super::AdminLocal::Settled(status),
        },
    )
}

/// Create a user snapshot of a writable image.
/// # Safety
/// `image` is live and `name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_create(image: *mut c_void, name: *const c_char) -> c_int {
    unsafe { rbd_snap_create2(image, name, 0, None, std::ptr::null_mut()) }
}

/// Remove one unprotected user snapshot.
/// # Safety
/// `image` is live and `name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_remove(image: *mut c_void, name: *const c_char) -> c_int {
    unsafe { remove(image, name) }
}

/// Remove a snapshot by its stable ID and current stored namespace.
///
/// User, Group, Trash and Mirror snapshots share the ordinary removal path.
/// Unknown namespaces remain unsupported.
/// # Safety
/// `image` is a live image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_remove_by_id(image: *mut c_void, id: u64) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    // The read-only gate is first, before the refresh and every other
    // validation (gate table `rbd_snap_remove*`).
    if handle.read_only() {
        return -libc::EROFS;
    }
    let turn = match handle.activity.reserve_write() {
        Ok(turn) => turn,
        Err(status) => return status,
    };
    turn.wait_turn();
    let snapshot = match snapshot_info(handle, id) {
        Ok(snapshot) => snapshot,
        Err(status) => return status,
    };
    let writer = match handle.admin_writer(super::AdminOp::SnapRemove) {
        Ok(writer) => writer,
        Err(status) => return status,
    };
    if matches!(snapshot.namespace, SnapshotNamespace::Unknown(_)) {
        return -libc::EOPNOTSUPP;
    }
    let mut contexts = match handle._contexts.duplicate_metadata_pair() {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    // A format-1 USER snapshot is never protected (spec "Supported legacy
    // operations"): skip the v2 protection class call on `rbd_header.<id>`.
    let protection = if handle.is_legacy() {
        0
    } else {
        match contexts.read_header_class(
            &handle.observed.image_id,
            c"get_protection_status",
            &id.to_le_bytes(),
        ) {
            Ok(reply) => match reply.as_slice() {
                [status @ 0..=2] => *status,
                _ => return -libc::EIO,
            },
            Err(error) => return read_errno(error),
        }
    };
    if protection != 0 {
        return -libc::EBUSY;
    }
    let committed = {
        match crate::FlatImageWriter::commit_remove_snapshot_in_namespace(
            writer,
            id,
            &snapshot.namespace,
        ) {
            Ok(committed) => committed,
            Err(status) => return status,
        }
    };
    committed.finish(|| handle.notify_committed_update())
}

unsafe fn rollback(
    image: *mut c_void,
    name: *const c_char,
    callback: Progress,
    data: *mut c_void,
) -> c_int {
    if image.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    if let Some(selected) = &handle.selected_snapshot {
        // A vanished selected snapshot is `-ENOENT`; any other read-only view
        // is `-EROFS` before the name lookup (gate table `rbd_snap_rollback*`).
        return match snapshot_info(handle, selected.info().id) {
            Ok(_) => -libc::EROFS,
            Err(status) if status == -libc::ENOENT => -libc::ENOENT,
            Err(_) => -libc::EROFS,
        };
    }
    if handle.read_only() {
        return -libc::EROFS;
    }
    let turn = match handle.activity.reserve_write() {
        Ok(turn) => turn,
        Err(status) => return status,
    };
    turn.wait_turn();
    let writer = match handle.admin_writer(super::AdminOp::SnapRemove) {
        Ok(writer) => writer,
        Err(status) => return status,
    };
    let name = unsafe { CStr::from_ptr(name) }.to_bytes();
    let committed = {
        let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        match writer.commit_rollback_snapshot(name, |offset, total| {
            callback.map_or(0, |callback| unsafe { callback(offset, total, data) })
        }) {
            Ok(committed) => committed,
            Err(status) => return status,
        }
    };
    committed.finish(|| handle.notify_committed_update())
}

/// Restore the image head from a user snapshot without deleting the snapshot.
/// # Safety
/// `image` is live and `name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_rollback(image: *mut c_void, name: *const c_char) -> c_int {
    unsafe { rollback(image, name, None, std::ptr::null_mut()) }
}

/// Restore the image head from a user snapshot and report object progress.
/// # Safety
/// `image` is live, `name` is NUL-terminated, and callback data remains valid
/// for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_rollback_with_progress(
    image: *mut c_void,
    name: *const c_char,
    callback: Progress,
    data: *mut c_void,
) -> c_int {
    unsafe { rollback(image, name, callback, data) }
}

/// Rename one user snapshot, retaining its ID, data and protection state.
/// # Safety
/// `image` is live and both names are NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_rename(
    image: *mut c_void,
    source: *const c_char,
    destination: *const c_char,
) -> c_int {
    if image.is_null() || source.is_null() || destination.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    // The read-only gate is first, before the refresh and every other
    // validation (gate table `rbd_snap_rename`).
    if handle.read_only() {
        return -libc::EROFS;
    }
    let source = unsafe { CStr::from_ptr(source) }.to_bytes();
    let destination = unsafe { CStr::from_ptr(destination) }.to_bytes();
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let writer = match handle.admin_writer(super::AdminOp::SnapRollback) {
        Ok(writer) => writer,
        Err(status) => return status,
    };
    {
        let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        if let Err(status) = writer.refresh() {
            return status;
        }
        if writer.operations_disabled() {
            return -libc::EROFS;
        }
    }
    let snapshots = match snapshots(handle) {
        Ok(snapshots) => snapshots,
        Err(status) => return status,
    };
    let Some(source_snapshot) = snapshots.iter().find(|entry| entry.name == source) else {
        return -libc::ENOENT;
    };
    if snapshots.iter().any(|entry| entry.name == destination) {
        return -libc::EEXIST;
    }
    let operation = rustyrbd::AdminOperation::SnapshotRename {
        source_id: source_snapshot.id,
        destination,
        namespace: AdminSnapshotNamespace::user(),
    };
    super::drive_forwardable_admin(
        handle,
        |activity| activity.reserve_write(),
        |writer| {
            writer.refresh()?;
            if writer.operations_disabled() {
                return Err(-libc::EROFS);
            }
            Ok(())
        },
        || Ok(()),
        super::AdminForwardSpec {
            operation: Some(&operation),
            label: "snapshot rename",
            admission: super::AdminOp::SnapRename,
            forward_if_features: FEATURE_JOURNALING,
            rebuild: false,
            disabled_journal_policy: false,
        },
        |_, _| {},
        |writer, _turn| {
            let destination = match &operation {
                rustyrbd::AdminOperation::SnapshotRename { destination, .. } => destination,
                _ => unreachable!("snapshot rename forwarding operation"),
            };
            let result = writer
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .commit_rename_snapshot(source, destination);
            match result {
                Ok(committed) => super::AdminLocal::Settled(
                    committed.finish(|| handle.notify_committed_update()),
                ),
                Err(status) if status == -crate::ERESTART => super::AdminLocal::Restart,
                Err(status) => super::AdminLocal::Settled(status),
            }
        },
    )
}

/// Create a user snapshot with pinned quiesce flags and progress callback.
/// # Safety
/// `image` is live, `name` is NUL-terminated and `data` remains valid for
/// the callback invocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_create2(
    image: *mut c_void,
    name: *const c_char,
    flags: u32,
    callback: Progress,
    data: *mut c_void,
) -> c_int {
    if image.is_null() || name.is_null() || !valid_create2_flags(flags) {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let name = unsafe { CStr::from_ptr(name) }.to_bytes();
    create_snapshot(handle, name, flags, callback, data)
}

fn create_snapshot(
    handle: &ImageHandle,
    name: &[u8],
    flags: u32,
    callback: Progress,
    data: *mut c_void,
) -> c_int {
    if name.is_empty() {
        return -libc::EINVAL;
    }
    // The read-only gate is first, before the refresh and every other
    // validation (gate table `rbd_snap_create*`).
    if handle.read_only() {
        return -libc::EROFS;
    }
    // Pin close without reserving a write turn: quiesce callbacks may flush
    // and write, so the serial turn is admitted only after local quiesce.
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    if handle.activity.lock().snapshot_selected {
        return -libc::EROFS;
    }
    let writer = match handle.admin_writer(super::AdminOp::SnapRename) {
        Ok(writer) => writer,
        Err(status) => return status,
    };
    let entries = match snapshots(handle) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    if entries
        .iter()
        .any(|entry| entry.namespace == SnapshotNamespace::User && entry.name == name)
    {
        return -libc::EEXIST;
    }

    let mut admin_sequence = super::AdminSequence::default();
    let internal_flags = (if flags & SNAP_CREATE2_SKIP_QUIESCE != 0 {
        ADMIN_SNAPSHOT_SKIP_QUIESCE
    } else {
        0
    }) | (if flags & SNAP_CREATE2_IGNORE_QUIESCE_ERROR != 0 {
        ADMIN_SNAPSHOT_IGNORE_QUIESCE_ERROR
    } else {
        0
    });
    let operation = rustyrbd::AdminOperation::SnapshotCreate {
        name,
        namespace: AdminSnapshotNamespace::user(),
        flags: internal_flags,
    };

    loop {
        if handle.activity.operations_closing() {
            return -crate::ERESTART;
        }
        let forward = {
            let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
            if let Err(status) = writer.refresh() {
                if status == -crate::ERESTART {
                    continue;
                }
                return status;
            }
            if writer.operations_disabled() {
                return -libc::EROFS;
            }
            if writer.has_exclusive_lock_feature() {
                match writer.try_acquire_managed_owner() {
                    Ok(()) => false,
                    Err(error) if error.waits_for_peer() => true,
                    Err(error) if error.status() == -crate::ERESTART => continue,
                    Err(error) => return error.status(),
                }
            } else {
                false
            }
        };

        if !forward {
            // Sender lifetime surrounds snapshot publication; its cleanup is
            // intentionally after the serial turn is released.
            let mut quiesce = if flags & SNAP_CREATE2_SKIP_QUIESCE != 0 {
                None
            } else {
                match writer
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .quiesce_request_transport()
                {
                    Ok(request) => Some(request),
                    Err(status) => return status,
                }
            };
            if let Some(request) = &mut quiesce {
                let status = request.quiesce(|attempt, total| {
                    if let Some(callback) = callback {
                        unsafe { callback(attempt, total, data) };
                    }
                });
                if status < 0 && flags & SNAP_CREATE2_IGNORE_QUIESCE_ERROR == 0 {
                    return status;
                }
            }
            let turn = match handle.activity.reserve_write() {
                Ok(turn) => turn,
                Err(status) => return status,
            };
            turn.wait_turn();
            let committed = writer
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .commit_create_snapshot(name);
            drop(turn);
            drop(quiesce);
            match committed {
                Ok(committed) => return committed.finish(|| handle.notify_committed_update()),
                // Create can report an owner-loss error after the header has
                // published the snapshot (for example during map publication).
                // Retrying here could turn a committed create into -EEXIST.
                Err(status) => return status,
            }
        }

        let sequence = match admin_sequence.get() {
            Ok(sequence) => sequence,
            Err(status) => return status,
        };
        let resources = writer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .admin_forwarding_resources();
        match super::forward_admin_request(
            resources,
            sequence,
            operation.clone(),
            "snapshot create",
            |offset, total| {
                if let Some(callback) = callback {
                    unsafe { callback(offset, total, data) };
                }
            },
        ) {
            super::ForwardedAdmin::OwnerRefused => {
                let acquired = handle.activity.acquire_managed_owner();
                if acquired < 0 {
                    return acquired;
                }
            }
            super::ForwardedAdmin::Settled(status) if super::forwarded_result_reselects(status) => {
            }
            super::ForwardedAdmin::Settled(status) => {
                writer
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .publish_forwarded_admin_result();
                return status;
            }
        }
    }
}

/// Remove one user snapshot using pinned remove flags.
///
/// # Safety
/// `image` is live and `name` is NUL-terminated. `data` must remain valid
/// if a future supported path invokes `callback`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_remove2(
    image: *mut c_void,
    name: *const c_char,
    flags: u32,
    _callback: Progress,
    _data: *mut c_void,
) -> c_int {
    if image.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    // The read-only gate is first, before the refresh and every other
    // validation (gate table `rbd_snap_remove*`).
    if unsafe { &*image.cast::<ImageHandle>() }.read_only() {
        return -libc::EROFS;
    }
    // The no-action form (including ignored unknown high bits) has the same
    // contract as rbd_snap_remove and can use its owner-forwarding route.
    if flags & 3 == 0 {
        return unsafe { rbd_snap_remove(image, name) };
    }
    // UNPROTECT on an already unprotected snapshot is exactly ordinary
    // removal. Query before reserving the local write turn so an owner can
    // execute it; the remove receiver revalidates protection at commit.
    if flags & 3 == SNAP_REMOVE_UNPROTECT {
        let mut is_protected = 0;
        let status = unsafe { rbd_snap_is_protected(image, name, &mut is_protected) };
        if status != 0 {
            return status;
        }
        if is_protected == 0 {
            return unsafe { rbd_snap_remove(image, name) };
        }
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let turn = match handle.activity.reserve_write() {
        Ok(turn) => turn,
        Err(status) => return status,
    };
    turn.wait_turn();
    let writer = match handle.admin_writer(super::AdminOp::SnapRemove) {
        Ok(writer) => writer,
        Err(status) => return status,
    };
    let name = unsafe { CStr::from_ptr(name) }.to_bytes();
    let entries = match snapshots(handle) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    let Some(entry) = entries.iter().find(|entry| entry.name == name) else {
        return -libc::ENOENT;
    };
    let mut contexts = match handle._contexts.duplicate_metadata_pair() {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    // A format-1 USER snapshot is never protected (spec "Supported legacy
    // operations"): its protection status is 0 without a class call.
    let protection = if handle.is_legacy() {
        0
    } else {
        match contexts.read_header_class(
            &handle.observed.image_id,
            c"get_protection_status",
            &entry.id.to_le_bytes(),
        ) {
            Ok(reply) => match reply.as_slice() {
                [status @ 0..=2] => *status,
                _ => return -libc::EIO,
            },
            Err(error) => return read_errno(error),
        }
    };
    let action = match remove2_action(flags, protection != 0, handle.is_legacy()) {
        Ok(action) => action,
        Err(status) => return status,
    };
    if action == Remove2Action::Unprotect {
        let namespace = entry.namespace.clone();
        let unprotect = rustyrbd::AdminOperation::SnapshotUnprotect {
            name,
            namespace: AdminSnapshotNamespace::user(),
        };
        let remove = rustyrbd::AdminOperation::SnapshotRemove {
            name,
            namespace: AdminSnapshotNamespace::user(),
        };
        let (unprotected_remotely, turn) = match forward_remove2_stage(
            handle,
            writer,
            turn,
            unprotect,
            "snapshot remove2 unprotect",
        ) {
            Ok(result) => result,
            Err(status) => return status,
        };
        if !unprotected_remotely {
            let committed = {
                let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
                match writer.commit_protect_snapshot_by_id(entry.id, false) {
                    Ok(committed) => committed,
                    Err(status) => return status,
                }
            };
            let status = committed.finish(|| handle.notify_committed_update());
            if status != 0 {
                return status;
            }
        }
        let (removed_remotely, turn) =
            match forward_remove2_stage(handle, writer, turn, remove, "snapshot remove2") {
                Ok(result) => result,
                Err(status) => return status,
            };
        if removed_remotely {
            return 0;
        }
        let committed = {
            match crate::FlatImageWriter::commit_remove_snapshot_in_namespace(
                writer, entry.id, &namespace,
            ) {
                Ok(committed) => committed,
                Err(status) => return status,
            }
        };
        let _turn = turn;
        return committed.finish(|| handle.notify_committed_update());
    }
    let committed = {
        match crate::FlatImageWriter::commit_remove_snapshot_in_namespace(
            writer,
            entry.id,
            &entry.namespace,
        ) {
            Ok(committed) => committed,
            Err(status) => return status,
        }
    };
    committed.finish(|| handle.notify_committed_update())
}

fn forward_remove2_stage(
    handle: &ImageHandle,
    writer: &std::sync::Arc<std::sync::Mutex<crate::FlatImageWriter>>,
    mut turn: WriteActivityPermit,
    operation: rustyrbd::AdminOperation<'_>,
    label: &str,
) -> Result<(bool, WriteActivityPermit), c_int> {
    let mut sequence = super::AdminSequence::default();
    loop {
        if handle.activity.operations_closing() {
            return Err(-crate::ERESTART);
        }
        let forward = {
            let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
            if let Err(status) = writer.refresh() {
                if status == -crate::ERESTART {
                    continue;
                }
                return Err(status);
            }
            if writer.operations_disabled() {
                return Err(-libc::EROFS);
            }
            let route_enabled = match writer.current() {
                Ok((head, _)) => {
                    head.header().features & (FEATURE_FAST_DIFF | FEATURE_JOURNALING) != 0
                }
                Err(status) => return Err(status),
            };
            if route_enabled && writer.has_exclusive_lock_feature() {
                match writer.try_acquire_managed_owner() {
                    Ok(()) => false,
                    Err(error) if error.waits_for_peer() => true,
                    Err(error) if error.status() == -crate::ERESTART => continue,
                    Err(error) => return Err(error.status()),
                }
            } else {
                false
            }
        };
        if !forward {
            return Ok((false, turn));
        }
        let sequence = sequence.get()?;
        let resources = writer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .admin_forwarding_resources();
        match super::forward_admin_request(resources, sequence, operation.clone(), label, |_, _| {})
        {
            super::ForwardedAdmin::OwnerRefused => {
                drop(turn);
                let acquired = handle.activity.acquire_managed_owner();
                if acquired < 0 {
                    return Err(acquired);
                }
                turn = handle.activity.reserve_write()?;
                turn.wait_turn();
            }
            super::ForwardedAdmin::Settled(status) if super::forwarded_result_reselects(status) => {
            }
            super::ForwardedAdmin::Settled(status) => {
                writer
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .publish_forwarded_admin_result();
                if status != 0 {
                    return Err(status);
                }
                return Ok((true, turn));
            }
        }
    }
}

/// Protect a user snapshot against removal and use as a clone parent.
/// # Safety
/// `image` is live and `name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_protect(image: *mut c_void, name: *const c_char) -> c_int {
    unsafe { change_protection(image, name, true) }
}

/// Remove protection after verifying that no v2 clone child is attached.
/// # Safety
/// `image` is live and `name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_unprotect(image: *mut c_void, name: *const c_char) -> c_int {
    unsafe { change_protection(image, name, false) }
}

unsafe fn change_protection(image: *mut c_void, name: *const c_char, protect: bool) -> c_int {
    if image.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    // The read-only gate is first, before the refresh and every other
    // validation (gate table `rbd_snap_protect`/`_unprotect`).
    if handle.read_only() {
        return -libc::EROFS;
    }
    let name = unsafe { CStr::from_ptr(name) }.to_bytes();
    let operation = if protect {
        rustyrbd::AdminOperation::SnapshotProtect {
            name,
            namespace: AdminSnapshotNamespace::user(),
        }
    } else {
        rustyrbd::AdminOperation::SnapshotUnprotect {
            name,
            namespace: AdminSnapshotNamespace::user(),
        }
    };
    super::drive_forwardable_admin(
        handle,
        |activity| activity.reserve_write(),
        |_| Ok(()),
        || prepare_snapshot_protection(handle, name, protect),
        super::AdminForwardSpec {
            operation: Some(&operation),
            label: if protect {
                "snapshot protect"
            } else {
                "snapshot unprotect"
            },
            admission: if protect {
                super::AdminOp::SnapProtect
            } else {
                super::AdminOp::SnapUnprotect
            },
            forward_if_features: FEATURE_JOURNALING,
            rebuild: false,
            disabled_journal_policy: false,
        },
        |_, _| {},
        |writer, _turn| {
            let committed = writer
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .commit_protect_snapshot(name, protect);
            match committed {
                Ok(committed) => super::AdminLocal::Settled(
                    committed.finish(|| handle.notify_committed_update()),
                ),
                Err(status) if status == -crate::ERESTART => super::AdminLocal::Restart,
                Err(status) => super::AdminLocal::Settled(status),
            }
        },
    )
}

fn prepare_snapshot_protection(
    handle: &ImageHandle,
    name: &[u8],
    protect: bool,
) -> Result<(), c_int> {
    const FEATURE_LAYERING: u64 = 1;
    if protect && handle.observed.head.header().features & FEATURE_LAYERING == 0 {
        return Err(-libc::ENOSYS);
    }
    let snapshots = snapshots(handle)?;
    let Some(entry) = snapshots.iter().find(|entry| entry.name == name) else {
        return Err(-libc::ENOENT);
    };
    // A format-1 USER snapshot is never protected, so no class call runs on a
    // name-keyed head (same rule as `rbd_snap_is_protected`): unprotect answers
    // the stock `-EINVAL`, and protect already failed the LAYERING check above.
    let status = if handle.is_legacy() {
        0
    } else {
        let mut contexts = handle
            ._contexts
            .duplicate_metadata_pair()
            .map_err(context_errno)?;
        let reply = contexts
            .read_header_class(
                &handle.observed.image_id,
                c"get_protection_status",
                &entry.id.to_le_bytes(),
            )
            .map_err(read_errno)?;
        match reply.as_slice() {
            [status @ 0..=2] => *status,
            _ => return Err(-libc::EIO),
        }
    };
    if protect && status == 2 {
        return Err(-libc::EBUSY);
    }
    if !protect && status == 0 {
        return Err(-libc::EINVAL);
    }
    Ok(())
}

/// Query protection of a user snapshot, preserving the caller's value on error.
/// # Safety
/// `image` is live, `name` is NUL-terminated and `is_protected` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_is_protected(
    image: *mut c_void,
    name: *const c_char,
    is_protected: *mut c_int,
) -> c_int {
    if image.is_null() || name.is_null() || is_protected.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let name = unsafe { CStr::from_ptr(name) }.to_bytes();
    let entries = match snapshots(handle) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    let Some(entry) = entries.iter().find(|entry| entry.name == name) else {
        return -libc::ENOENT;
    };
    // A format-1 USER snapshot is never protected.
    #[cfg(feature = "experimental-open")]
    if handle.is_legacy() {
        unsafe { is_protected.write(0) };
        return 0;
    }
    let mut contexts = match handle._contexts.duplicate_metadata_pair() {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let reply = match contexts.read_header_class(
        &handle.observed.image_id,
        c"get_protection_status",
        &entry.id.to_le_bytes(),
    ) {
        Ok(reply) => reply,
        Err(error) => return read_errno(error),
    };
    let status = match reply.as_slice() {
        [status @ 0..=2] => *status,
        _ => return -libc::EIO,
    };
    unsafe { is_protected.write(c_int::from(status != 0)) };
    0
}

#[cfg(test)]
mod tests {
    use super::{Remove2Action, remove2_action, valid_create2_flags};

    #[test]
    fn create2_accepts_only_the_pinned_flag_values() {
        assert!(valid_create2_flags(0));
        assert!(valid_create2_flags(1));
        assert!(valid_create2_flags(2));
        assert!(!valid_create2_flags(3));
        assert!(!valid_create2_flags(4));
    }

    #[test]
    fn remove2_flags_follow_the_pinned_protection_matrix() {
        assert_eq!(remove2_action(0, false, false), Ok(Remove2Action::Remove));
        assert_eq!(remove2_action(0, true, false), Err(-libc::EBUSY));
        assert_eq!(remove2_action(1, false, false), Ok(Remove2Action::Remove));
        assert_eq!(remove2_action(1, true, false), Ok(Remove2Action::Unprotect));
        assert_eq!(remove2_action(2, false, false), Err(-libc::EPERM));
        assert_eq!(remove2_action(2, true, false), Err(-libc::EBUSY));
        assert_eq!(remove2_action(3, false, false), Err(-libc::EPERM));
        assert_eq!(remove2_action(3, true, false), Ok(Remove2Action::Unprotect));
    }

    #[test]
    fn remove2_ignores_unknown_flag_bits() {
        assert_eq!(remove2_action(4, false, false), Ok(Remove2Action::Remove));
        assert_eq!(remove2_action(5, true, false), Ok(Remove2Action::Unprotect));
        assert_eq!(remove2_action(6, false, false), Err(-libc::EPERM));
    }

    /// A format-1 snapshot is never protected and has no children: every flag
    /// form is the ordinary removal (OPEN-4, measured against v21.2.0).
    #[test]
    fn remove2_on_a_format1_snapshot_is_the_ordinary_removal() {
        for flags in [0, 1, 2, 3, 4, 5, 6, 7] {
            assert_eq!(
                remove2_action(flags, false, true),
                Ok(Remove2Action::Remove),
                "flags {flags}"
            );
        }
    }
}
