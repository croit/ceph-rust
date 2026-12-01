// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The pinned `rbd_sparsify` entry points.

use super::ImageHandle;
use std::ffi::{c_int, c_void};

/// The pinned `librbd_progress_fn_t`: `(offset, total, arg)`.
type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

/// Sparsify a writable image, dropping the fully-zero regions of its objects.
/// A local owner's negative progress result stops further object work. When
/// this call is forwarded to another owner, progress is advisory and callback
/// return values do not cancel the remote operation.
///
/// # Safety
/// `image` is a live writable image handle; `cb` is a live progress callback
/// or null, and `cbdata` stays valid for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_sparsify_with_progress(
    image: *mut c_void,
    sparse_size: usize,
    cb: Progress,
    cbdata: *mut c_void,
) -> c_int {
    if image.is_null() || sparse_size == 0 {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let sparse_size = sparse_size as u64;
    super::drive_forwardable_admin(
        handle,
        |activity| activity.reserve_write(),
        |writer| {
            let status = writer.validate_sparsify_size(sparse_size);
            if status != 0 {
                return Err(status);
            }
            writer.refresh()?;
            if writer.operations_disabled() {
                return Err(-libc::EROFS);
            }
            // Argument errors precede the async-request gate (gate table
            // `rbd_sparsify*`).
            writer.refuse_read_only()
        },
        || Ok(()),
        super::AdminForwardSpec {
            operation: Some(&rustyrbd::AdminOperation::Sparsify { sparse_size }),
            label: "sparsify",
            admission: super::AdminOp::Sparsify,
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
            match crate::FlatImageWriter::commit_sparsify(
                writer.as_ref(),
                sparse_size,
                |offset, total| {
                    let status = turn.progress(|| match cb {
                        Some(callback) => unsafe { callback(offset, total, cbdata) },
                        None => 0,
                    });
                    callback_failed |= status < 0;
                    status
                },
            ) {
                Ok(committed) => super::AdminLocal::Settled(
                    committed.finish(|| handle.notify_committed_update()),
                ),
                Err(status) if status == -crate::ERESTART && !callback_failed => {
                    super::AdminLocal::Restart
                }
                Err(status) => super::AdminLocal::Settled(status),
            }
        },
    )
}

/// Sparsify a writable image without a progress callback.
///
/// # Safety
/// `image` is a live writable image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_sparsify(image: *mut c_void, sparse_size: usize) -> c_int {
    unsafe { rbd_sparsify_with_progress(image, sparse_size, None, std::ptr::null_mut()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_restart_and_request_timeout_reselect_owner() {
        use super::super::forwarded_result_reselects;
        assert!(forwarded_result_reselects(-crate::ERESTART));
        assert!(forwarded_result_reselects(-libc::ETIMEDOUT));
        assert!(!forwarded_result_reselects(-libc::EOPNOTSUPP));
        assert!(!forwarded_result_reselects(-libc::EIO));
        assert!(!forwarded_result_reselects(0));
    }

    unsafe extern "C" fn progress(_offset: u64, _total: u64, _arg: *mut c_void) -> c_int {
        0
    }

    #[test]
    fn sparsify_rejects_a_null_image() {
        assert_eq!(
            unsafe { rbd_sparsify(std::ptr::null_mut(), 4096) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_sparsify_with_progress(
                    std::ptr::null_mut(),
                    4096,
                    Some(progress),
                    std::ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn sparsify_rejects_a_zero_size() {
        assert_eq!(
            unsafe { rbd_sparsify(std::ptr::null_mut(), 0) },
            -libc::EINVAL
        );
    }
}
