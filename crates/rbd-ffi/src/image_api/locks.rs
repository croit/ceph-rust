// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C lock entry points on the image head object.

use super::ImageHandle;
use std::{
    ffi::{CStr, c_char, c_int, c_void},
    sync::Arc,
};

/// Resolve a nullable C string to its view, treating null as empty to match
/// the reference `cookie ? cookie : ""` contract.
fn resolve<'a>(pointer: *const c_char) -> Result<&'a CStr, c_int> {
    if pointer.is_null() {
        Ok(c"")
    } else {
        unsafe { Ok(CStr::from_ptr(pointer)) }
    }
}

/// The legacy lock/unlock calls mutate the header object: a format-1 success
/// notifies peers on `<name>.rbd` (spec "Legacy advisory locks"). Format 2
/// keeps the stock no-notify behaviour.
fn finish_legacy(header: &ImageHandle, status: c_int) -> c_int {
    if status != 0 {
        return status;
    }
    if header.is_legacy() {
        header.notify_header_committed_update()
    } else {
        0
    }
}

/// Take an exclusive lock on the image.
///
/// # Safety
/// `image` must be a live handle returned by this library; a non-null `cookie`
/// is a NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lock_exclusive(image: *mut c_void, cookie: *const c_char) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let cookie = match resolve(cookie) {
        Ok(cookie) => cookie,
        Err(status) => return status,
    };
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    if let Some(selected) = handle.selected_view() {
        return unsafe {
            rbd_lock_exclusive(Arc::as_ptr(&selected).cast_mut().cast(), cookie.as_ptr())
        };
    }
    let object = match handle.header_object_name() {
        Ok(object) => object,
        Err(status) => return status,
    };
    finish_legacy(handle, handle._contexts.lock_exclusive(&object, cookie))
}

/// Take a shared lock on the image.
///
/// # Safety
/// `image` must be a live handle returned by this library; non-null `cookie`
/// and `tag` are NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lock_shared(
    image: *mut c_void,
    cookie: *const c_char,
    tag: *const c_char,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let cookie = match resolve(cookie) {
        Ok(cookie) => cookie,
        Err(status) => return status,
    };
    let tag = match resolve(tag) {
        Ok(tag) => tag,
        Err(status) => return status,
    };
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    if let Some(selected) = handle.selected_view() {
        return unsafe {
            rbd_lock_shared(
                Arc::as_ptr(&selected).cast_mut().cast(),
                cookie.as_ptr(),
                tag.as_ptr(),
            )
        };
    }
    let object = match handle.header_object_name() {
        Ok(object) => object,
        Err(status) => return status,
    };
    finish_legacy(handle, handle._contexts.lock_shared(&object, cookie, tag))
}

/// Release a lock on the image.
///
/// # Safety
/// `image` must be a live handle returned by this library; a non-null `cookie`
/// is a NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_unlock(image: *mut c_void, cookie: *const c_char) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let cookie = match resolve(cookie) {
        Ok(cookie) => cookie,
        Err(status) => return status,
    };
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    if let Some(selected) = handle.selected_view() {
        return unsafe { rbd_unlock(Arc::as_ptr(&selected).cast_mut().cast(), cookie.as_ptr()) };
    }
    let object = match handle.header_object_name() {
        Ok(object) => object,
        Err(status) => return status,
    };
    finish_legacy(handle, handle._contexts.unlock(&object, cookie))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn lock_exclusive_rejects_a_missing_image() {
        assert_eq!(
            unsafe { rbd_lock_exclusive(ptr::null_mut(), c"cookie".as_ptr()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn lock_shared_rejects_a_missing_image() {
        assert_eq!(
            unsafe { rbd_lock_shared(ptr::null_mut(), c"cookie".as_ptr(), c"tag".as_ptr()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn unlock_rejects_a_missing_image() {
        assert_eq!(
            unsafe { rbd_unlock(ptr::null_mut(), c"cookie".as_ptr()) },
            -libc::EINVAL
        );
    }
}
