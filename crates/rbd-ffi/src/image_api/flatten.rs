// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The pinned `rbd_flatten` entry points.

use super::ImageHandle;
use std::ffi::{c_int, c_void};

/// The pinned `librbd_progress_fn_t`: `(offset, total, arg)`.
type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

/// Detach a clone from its parent after copying the inherited object data
/// into the clone.
///
/// # Safety
/// `image` is a live writable image handle; `cb` is a live progress callback
/// or null, and `cbdata` stays valid for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_flatten_with_progress(
    image: *mut c_void,
    cb: Progress,
    cbdata: *mut c_void,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    super::drive_forwardable_admin(
        handle,
        |activity| {
            activity
                .reserve_data_submission()
                .and_then(crate::image_api::WriteSubmission::admit)
        },
        |writer| {
            writer.refresh()?;
            if writer.operations_disabled() {
                return Err(-libc::EROFS);
            }
            // The async-request gate precedes the no-parent `-EINVAL`
            // (gate table `rbd_flatten*`).
            writer.refuse_read_only()
        },
        || Ok(()),
        super::AdminForwardSpec {
            operation: Some(&rustyrbd::AdminOperation::Flatten),
            label: "flatten",
            admission: super::AdminOp::Flatten,
            forward_if_features: 0,
            rebuild: false,
            disabled_journal_policy: false,
        },
        |offset, total| {
            if let Some(callback) = cb {
                unsafe { callback(offset, total, cbdata) };
            }
        },
        |writer, turn| {
            let mut callback_failed = false;
            match crate::FlatImageWriter::commit_flatten(writer, |offset, total| {
                turn.progress(|| {
                    let status =
                        cb.map_or(0, |callback| unsafe { callback(offset, total, cbdata) });
                    callback_failed = status < 0;
                    status
                })
            }) {
                Ok(committed) => super::AdminLocal::Settled(
                    committed.finish(|| handle.notify_accepted_data_update()),
                ),
                Err(status) if status == -crate::ERESTART && !callback_failed => {
                    super::AdminLocal::Restart
                }
                Err(status) => super::AdminLocal::Settled(status),
            }
        },
    )
}

/// Detach a clone from its parent without a progress callback.
///
/// # Safety
/// `image` is a live writable image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_flatten(image: *mut c_void) -> c_int {
    unsafe { rbd_flatten_with_progress(image, None, std::ptr::null_mut()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn progress(_offset: u64, _total: u64, _arg: *mut c_void) -> c_int {
        0
    }

    #[test]
    fn flatten_rejects_a_null_image() {
        assert_eq!(unsafe { rbd_flatten(std::ptr::null_mut()) }, -libc::EINVAL);
        assert_eq!(
            unsafe {
                rbd_flatten_with_progress(
                    std::ptr::null_mut(),
                    Some(progress),
                    std::ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }
}
