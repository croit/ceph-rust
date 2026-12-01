// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C mirror-image snapshot create entry points.
//!
//! `rbd_mirror_image_create_snapshot(image, snap_id)` and
//! `rbd_mirror_image_create_snapshot2(image, flags, snap_id)` create a
//! primary mirror snapshot of an opened, snapshot-mode mirrored image and
//! report the allocated snapshot id. Both are under `experimental-write`
//! and require a writable image handle. The gate mirrors the pinned
//! `C_ImageSnapshotCreate`: the `MirrorImage` record must be in snapshot
//! mode and enabled, and the primary-snapshot gate (no force, no demoted)
//! must pass. The shared `create_mirror_snapshot` core performs the
//! `snapshot_add`, the object-map copy, the update notification, and the
//! `unlink_peer` maintenance.

use super::mirror_image::MODE_SNAPSHOT;
use super::{
    ImageHandle,
    mirror_image_enable::{
        MirrorSnapshotCommit, MirrorSnapshotKind, PrimarySnapshotGate, SNAP_STATE_PRIMARY,
        can_create_primary_snapshot, create_mirror_snapshot, get_mirror_record, observe_snapshots,
    },
};
use std::os::raw::{c_int, c_void};
use std::sync::Arc;

const STATE_ENABLED: i32 = 1;

/// Pinned `snap_create_flags_api_to_internal` mask: only
/// `RBD_SNAP_CREATE_SKIP_QUIESCE` (bit 0) and
/// `RBD_SNAP_CREATE_IGNORE_QUIESCE_ERROR` (bit 1) are valid.
const FLAGS_VALID_MASK: u32 = 0b11;

/// Validate the pinned API snapshot-create flags; any other bit is
/// `-EINVAL`.
fn validate_create_flags(flags: u32) -> c_int {
    if flags & !FLAGS_VALID_MASK != 0 {
        return -libc::EINVAL;
    }
    0
}

/// The pinned create flow: the record gate, the primary-snapshot gate, and
/// the shared snapshot core. Returns the allocated snapshot id.
fn create_snapshot_preflight(handle: &ImageHandle, flags: u32) -> Result<Vec<u8>, c_int> {
    if validate_create_flags(flags) != 0 {
        return Err(-libc::EINVAL);
    }
    let image_id = handle.observed.image_id.clone();
    let contexts = &handle._contexts;
    let record = match get_mirror_record(contexts, &image_id) {
        Ok(Some(record)) => record,
        Ok(None) => return Err(-libc::EINVAL),
        Err(status) => return Err(status),
    };
    if record.mode != MODE_SNAPSHOT || record.state != STATE_ENABLED {
        return Err(-libc::EINVAL);
    }
    let (_, snaps) = observe_snapshots(contexts, &image_id)?;
    match can_create_primary_snapshot(&snaps, false, false) {
        PrimarySnapshotGate::Allowed { .. } => {}
        PrimarySnapshotGate::Denied => return Err(-libc::EINVAL),
    }
    Ok(record.global_image_id)
}

fn create_snapshot_impl(handle: &ImageHandle, flags: u32) -> Result<MirrorSnapshotCommit, c_int> {
    let global_id = create_snapshot_preflight(handle, flags)?;
    create_mirror_snapshot(
        handle,
        &handle.observed.image_id,
        &global_id,
        b".mirror.primary.",
        MirrorSnapshotKind {
            state: SNAP_STATE_PRIMARY,
            complete: false,
            clean_since: super::mirror_image_enable::NO_SNAP,
            ignore_empty_peers: false,
        },
    )
}

fn create_snapshot_entry(image: *mut c_void, flags: u32, snap_id: *mut u64) -> c_int {
    if image.is_null() || snap_id.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    if let Err(status) = handle.admin_writer(super::AdminOp::MirrorImageCreateSnapshot) {
        return status;
    }
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    if let Some(selected) = handle.selected_view() {
        return create_snapshot_entry(Arc::as_ptr(&selected).cast_mut().cast(), flags, snap_id);
    }
    if let Err(status) = create_snapshot_preflight(handle, flags) {
        return status;
    }
    // A subscriber may flush this same handle. Do not reserve a serial ticket
    // or hold its writer mutex while delivering callbacks.
    let mut sender = if flags & 1 != 0 {
        None
    } else {
        let sender = handle
            .writer
            .as_ref()
            .unwrap()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .quiesce_request_transport();
        match sender {
            Ok(sender) => Some(sender),
            Err(status) => return status,
        }
    };
    if let Some(sender) = &mut sender {
        let status = sender.quiesce(|_, _| {});
        if status < 0 && flags & 2 == 0 {
            return status;
        }
    }
    let turn = match handle.activity.reserve_write() {
        Ok(turn) => turn,
        Err(status) => return status,
    };
    turn.wait_turn();
    let pending = match create_snapshot_impl(handle, flags) {
        Ok(pending) => pending,
        Err(status) => return status,
    };
    drop(turn);
    drop(sender);
    match pending.finish(handle) {
        Ok(id) => {
            unsafe { *snap_id = id };
            0
        }
        Err(status) => status,
    }
}

/// Create a mirror snapshot of an opened mirrored image.
///
/// # Safety
/// `image` is a live, writable image handle and `snap_id` remains valid for
/// the store on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_create_snapshot(
    image: *mut c_void,
    snap_id: *mut u64,
) -> c_int {
    create_snapshot_entry(image, 0, snap_id)
}

/// Create a mirror snapshot of an opened mirrored image with pinned flags.
///
/// # Safety
/// `image` is a live, writable image handle and `snap_id` remains valid for
/// the store on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_create_snapshot2(
    image: *mut c_void,
    flags: u32,
    snap_id: *mut u64,
) -> c_int {
    create_snapshot_entry(image, flags, snap_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_flags_validate_the_pinned_mask() {
        assert_eq!(validate_create_flags(0), 0);
        assert_eq!(validate_create_flags(1), 0); // SKIP_QUIESCE
        assert_eq!(validate_create_flags(2), 0); // IGNORE_QUIESCE_ERROR
        assert_eq!(validate_create_flags(3), 0);
        assert_eq!(validate_create_flags(4), -libc::EINVAL);
        assert_eq!(validate_create_flags(0xFFFF_FFFF), -libc::EINVAL);
    }

    #[test]
    fn create_snapshot_rejects_a_null_handle() {
        let mut snap_id = 0u64;
        assert_eq!(
            unsafe { rbd_mirror_image_create_snapshot(std::ptr::null_mut(), &mut snap_id) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_image_create_snapshot2(std::ptr::null_mut(), 0, &mut snap_id) },
            -libc::EINVAL
        );
    }

    #[test]
    fn create_snapshot_rejects_a_null_snap_id() {
        let image = std::ptr::NonNull::dangling().as_ptr() as *mut c_void;
        assert_eq!(
            unsafe { rbd_mirror_image_create_snapshot(image, std::ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_image_create_snapshot2(image, 0, std::ptr::null_mut()) },
            -libc::EINVAL
        );
    }
}
