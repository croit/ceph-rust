// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Header watcher enumeration over the consumer's provider instance.
use super::ImageHandle;
use std::ffi::{CString, c_char, c_int, c_void};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ImageWatcher {
    pub addr: *mut c_char,
    pub id: i64,
    pub cookie: u64,
}

/// List all registered header watchers, preserving provider order.
/// # Safety
/// `image` is live; `count` is writable and `watchers` holds its input capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_watchers_list(
    image: *mut c_void,
    watchers: *mut ImageWatcher,
    count: *mut usize,
) -> c_int {
    if image.is_null() || count.is_null() {
        return -libc::EINVAL;
    }
    let capacity = unsafe { *count };
    if capacity != 0 && watchers.is_null() {
        return -libc::EINVAL;
    }
    if capacity > isize::MAX as usize / size_of::<ImageWatcher>() {
        return -libc::EINVAL;
    }
    if capacity != 0 {
        unsafe { std::ptr::write_bytes(watchers, 0, capacity) };
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _activity = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    let object = match handle.header_object_name() {
        Ok(object) => object,
        Err(status) => return status,
    };
    let result = match handle.contexts().list_object_watchers(&object) {
        Ok(result) => result,
        Err(status) => return status,
    };
    unsafe { *count = result.len() };
    if capacity < result.len() {
        return -libc::ERANGE;
    }
    for (index, watcher) in result.into_iter().enumerate() {
        let address = match CString::new(watcher.address) {
            Ok(address) => address,
            Err(_) => {
                unsafe { rbd_watchers_list_cleanup(watchers, index) };
                return -libc::EIO;
            }
        };
        // The cleanup entry point uses the same Rust allocation as publication.
        unsafe {
            watchers.add(index).write(ImageWatcher {
                addr: address.into_raw(),
                id: watcher.id,
                cookie: watcher.cookie,
            })
        };
    }
    0
}

/// Release addresses returned by watcher enumeration; the array stays borrowed.
/// # Safety
/// Every non-null address was returned by this library and has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_watchers_list_cleanup(watchers: *mut ImageWatcher, count: usize) {
    if watchers.is_null() {
        return;
    }
    for index in 0..count {
        let slot = unsafe { &mut *watchers.add(index) };
        if !slot.addr.is_null() {
            unsafe { drop(CString::from_raw(slot.addr)) };
            slot.addr = std::ptr::null_mut();
        }
    }
}
