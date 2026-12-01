// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C cache-invalidation entry point.

use super::ImageHandle;
use std::{
    ffi::{c_int, c_void},
    sync::Arc,
};

/// Invalidate the image's read/write cache.
///
/// # Safety
/// `image` must be a live handle returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_invalidate_cache(image: *mut c_void) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    if let Some(selected) = handle.selected_view() {
        return unsafe { rbd_invalidate_cache(Arc::as_ptr(&selected).cast_mut().cast()) };
    }
    // The direct-RADOS path holds no in-memory cache: every read goes to the
    // pool, so there is nothing to invalidate.
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn invalidate_cache_rejects_a_missing_image() {
        assert_eq!(
            unsafe { rbd_invalidate_cache(ptr::null_mut()) },
            -libc::EINVAL
        );
    }
}
