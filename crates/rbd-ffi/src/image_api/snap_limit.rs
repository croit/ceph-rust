// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned snapshot-limit C calls on a watched image head.

use super::{ImageHandle, context_errno, read_errno};
use std::ffi::{c_int, c_void};

/// Read the current snapshot limit; `u64::MAX` means unlimited.
///
/// The class call runs on the handle's header object: `rbd_header.<id>` for
/// format 2, `<name>.rbd` for format 1.
/// # Safety
/// `image` is live and `limit` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_get_limit(image: *mut c_void, limit: *mut u64) -> c_int {
    if image.is_null() || limit.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let contexts = match handle._contexts.duplicate_metadata_pair() {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let object = match handle.header_object_name() {
        Ok(object) => object,
        Err(status) => return status,
    };
    let reply = match contexts.read_class_object_in(&object, c"rbd", c"snapshot_get_limit", &[]) {
        Ok(reply) => reply,
        Err(error) => return read_errno(error),
    };
    let Ok(bytes): Result<[u8; 8], _> = reply.as_slice().try_into() else {
        return -libc::EIO;
    };
    unsafe { limit.write(u64::from_le_bytes(bytes)) };
    0
}

/// Set the snapshot limit; `u64::MAX` clears it.
/// # Safety
/// `image` is a live writable image.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_set_limit(image: *mut c_void, limit: u64) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    // The read-only gate is first, before the refresh and every other
    // validation (gate table `rbd_snap_set_limit`).
    if handle.read_only() {
        return -libc::EROFS;
    }
    let turn = match handle.activity.reserve_write() {
        Ok(turn) => turn,
        Err(status) => return status,
    };
    turn.wait_turn();
    let writer = match handle.admin_writer(super::AdminOp::SnapSetLimit) {
        Ok(writer) => writer,
        Err(status) => return status,
    };
    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    writer.set_snapshot_limit(limit)
}
