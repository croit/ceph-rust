// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C lock-listing entry point on the image head object.

use super::ImageHandle;
use std::{
    ffi::{c_char, c_void},
    ptr,
    sync::Arc,
};

/// Write each entry, NUL-terminated, consecutively into the caller buffer.
fn write_entries(entries: &[Vec<u8>], out: *mut c_char) {
    let mut offset = 0usize;
    for entry in entries {
        unsafe {
            ptr::copy_nonoverlapping(entry.as_ptr(), out.add(offset).cast::<u8>(), entry.len());
            out.add(offset + entry.len()).write(0);
        }
        offset += entry.len() + 1;
    }
}

fn entry_total(entries: &[Vec<u8>]) -> usize {
    entries.iter().map(|entry| entry.len() + 1).sum()
}

/// List the clients that currently hold the image lock.
///
/// # Safety
/// `image` must be a live handle returned by this library; non-null `exclusive`,
/// `tag_len`, `clients_len`, `cookies_len`, and `addrs_len` are writable, and the
/// corresponding buffers are writable for the number of bytes each length names.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_list_lockers(
    image: *mut c_void,
    exclusive: *mut i32,
    tag: *mut c_char,
    tag_len: *mut usize,
    clients: *mut c_char,
    clients_len: *mut usize,
    cookies: *mut c_char,
    cookies_len: *mut usize,
    addrs: *mut c_char,
    addrs_len: *mut usize,
) -> isize {
    if image.is_null()
        || exclusive.is_null()
        || tag_len.is_null()
        || clients_len.is_null()
        || cookies_len.is_null()
        || addrs_len.is_null()
    {
        return -(libc::EINVAL as isize);
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status as isize,
    };
    if let Some(selected) = handle.selected_view() {
        return unsafe {
            rbd_list_lockers(
                Arc::as_ptr(&selected).cast_mut().cast(),
                exclusive,
                tag,
                tag_len,
                clients,
                clients_len,
                cookies,
                cookies_len,
                addrs,
                addrs_len,
            )
        };
    }
    let object = match handle.header_object_name() {
        Ok(object) => object,
        Err(status) => return status as isize,
    };
    let listed = match handle._contexts.list_lockers(&object) {
        Ok(listed) => listed,
        Err(status) => return status as isize,
    };
    let tag_total = listed.tag.len().saturating_add(1);
    let clients_total = entry_total(&listed.clients);
    let cookies_total = entry_total(&listed.cookies);
    let addrs_total = entry_total(&listed.addrs);
    let too_short = clients_total > unsafe { *clients_len }
        || cookies_total > unsafe { *cookies_len }
        || addrs_total > unsafe { *addrs_len }
        || tag_total > unsafe { *tag_len };
    unsafe {
        *exclusive = listed.exclusive;
        *tag_len = tag_total;
        *clients_len = clients_total;
        *cookies_len = cookies_total;
        *addrs_len = addrs_total;
    }
    if too_short {
        return -(libc::ERANGE as isize);
    }
    write_entries(std::slice::from_ref(&listed.tag), tag);
    write_entries(&listed.clients, clients);
    write_entries(&listed.cookies, cookies);
    write_entries(&listed.addrs, addrs);
    listed.clients.len() as isize
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn list_lockers_rejects_a_missing_image() {
        let mut exclusive = 0;
        let mut tag_len = 0usize;
        let mut clients_len = 0usize;
        let mut cookies_len = 0usize;
        let mut addrs_len = 0usize;
        let buffer = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe {
                rbd_list_lockers(
                    ptr::null_mut(),
                    &mut exclusive,
                    buffer,
                    &mut tag_len,
                    buffer,
                    &mut clients_len,
                    buffer,
                    &mut cookies_len,
                    buffer,
                    &mut addrs_len,
                )
            },
            -(libc::EINVAL as isize)
        );
    }

    #[test]
    fn list_lockers_rejects_a_missing_length() {
        let mut exclusive = 0;
        let mut tag_len = 0usize;
        let mut clients_len = 0usize;
        let mut cookies_len = 0usize;
        let buffer = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe {
                rbd_list_lockers(
                    ptr::null_mut(),
                    &mut exclusive,
                    buffer,
                    &mut tag_len,
                    buffer,
                    &mut clients_len,
                    buffer,
                    &mut cookies_len,
                    buffer,
                    ptr::null_mut(),
                )
            },
            -(libc::EINVAL as isize)
        );
    }
}
