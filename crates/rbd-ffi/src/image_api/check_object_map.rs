// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The `check_object_map` core function (spec section 11): the stock C++ API
//! has no C entry point for it, so it is a crate-internal function called by
//! the `librbd::Image::check_object_map` adapter.
//!
//! It takes the same owner route as `rbd_rebuild_object_map` (serial write
//! turn, managed exclusive lock, object-map geometry) but never forwards: a
//! peer that owns the lock answers -EOPNOTSUPP because the pinned wire
//! protocol has no request for this operation.

use super::ImageHandle;
use crate::rados_context::WritePermitError;
use std::ffi::{c_int, c_void};

/// The pinned `librbd_progress_fn_t`: `(offset, total, arg)`.
type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

/// Compare the stored object map with the objects' actual existence and set
/// the object-map INVALID flag on the first real mismatch.
///
/// # Safety
/// `image` is a live image handle; `cb` is a live progress callback or null,
/// and `cbdata` stays valid for the duration of the call.
pub(crate) unsafe fn check_object_map(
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
    super::drive_forwardable_admin(
        handle,
        |activity| activity.reserve_snapshot_metadata_write(),
        |writer| {
            writer.refresh()?;
            if writer.operations_disabled() {
                return Err(-libc::EROFS);
            }
            Ok(())
        },
        || Ok(()),
        super::AdminForwardSpec {
            operation: None,
            label: "check_object_map",
            admission: super::AdminOp::CheckObjectMap,
            forward_if_features: 0,
            rebuild: true,
            disabled_journal_policy: false,
        },
        |offset, total| {
            if let Some(callback) = cb {
                unsafe { callback(offset, total, cbdata) };
            }
        },
        |writer, _turn| {
            let mut scan = match writer
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .prepare_object_map_check()
            {
                Ok(scan) => scan,
                Err(status) => return super::AdminLocal::Settled(status),
            };
            // The walk releases the writer mutex around every revision query
            // and progress callback; closing the image or losing the owner
            // restarts or aborts it (spec section 11 step 5).
            let mismatch = match scan.run(
                || {
                    if handle.activity.operations_closing() {
                        return Err(WritePermitError::Status(-libc::ESHUTDOWN));
                    }
                    Ok(())
                },
                |offset, total| cb.map_or(0, |callback| unsafe { callback(offset, total, cbdata) }),
            ) {
                Ok(mismatch) => mismatch,
                Err(WritePermitError::Status(status)) => {
                    return super::AdminLocal::Settled(status);
                }
                Err(WritePermitError::OwnershipRestart) => return super::AdminLocal::Restart,
            };
            if !mismatch {
                return super::AdminLocal::Settled(0);
            }
            let status = {
                let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
                match writer.invalidate_object_map() {
                    Ok(()) => writer.refresh().err().unwrap_or(0),
                    Err(status) => status,
                }
            };
            if status != 0 {
                return super::AdminLocal::Settled(status);
            }
            super::AdminLocal::Settled(handle.notify_committed_update())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_object_map_rejects_a_null_image() {
        let status =
            unsafe { check_object_map(std::ptr::null_mut(), Some(progress), std::ptr::null_mut()) };
        assert_eq!(status, -libc::EINVAL);
    }

    unsafe extern "C" fn progress(_offset: u64, _total: u64, _arg: *mut c_void) -> c_int {
        0
    }
}
