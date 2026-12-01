// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Image-local C update subscriptions, independent of provider watch health.

use super::ImageHandle;
use crate::rados_context::UpdateCallback;
use std::ffi::{c_int, c_void};

/// Register a local update callback without creating or testing a provider watch.
/// Opaque handles remain valid through provider watch loss and replacement.
/// # Safety
/// Image is live; output is writable; callback and arg remain valid through
/// successful unwatch or image close, including already accepted invocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_update_watch(
    image: *mut c_void,
    output: *mut u64,
    callback: UpdateCallback,
    arg: *mut c_void,
) -> c_int {
    if image.is_null() || output.is_null() || callback as usize == 0 {
        return -libc::EINVAL;
    }
    let image = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match image.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let Some(updates) = image.updates.as_ref() else {
        return -libc::EINVAL;
    };
    match updates.register(callback, arg) {
        Ok(handle) => {
            unsafe { output.write(handle) };
            0
        }
        Err(status) => status,
    }
}

/// Remove future scheduling and drain accepted invocations of one local token.
/// Reentrant removal returns EDEADLK without removing the token if another
/// accepted invocation needs this same strand to make progress.
/// # Safety
/// Image and token belong together; callback storage remains valid until return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_update_unwatch(image: *mut c_void, handle: u64) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let image = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match image.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let Some(updates) = image.updates.as_ref() else {
        return -libc::EINVAL;
    };
    updates.unregister(handle)
}
