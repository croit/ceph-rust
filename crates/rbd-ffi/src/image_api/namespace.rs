// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C pool-namespace entry points on the `rbd_namespace` class object.

use super::{
    context_errno, open_contexts, read_errno,
    wire::{dec, dec_u32, enc},
};
use crate::rados_context::RadosContextPair;
use std::{
    ffi::{CStr, c_char, c_int, c_void},
    ptr,
};

const DIRECTORY_STATE_READY: u32 = 0;
#[cfg(feature = "experimental-write")]
const DIRECTORY_STATE_ADD_DISABLED: u32 = 1;
#[cfg(feature = "experimental-write")]
const MIRROR_MODE_DISABLED: u32 = 0;
const NAMESPACE_LIST_PAGE: u64 = 1024;

/// Decode one `namespace_list` reply: a vector count followed by that many
/// length-prefixed names.
fn dec_namespace_page(reply: &[u8]) -> Result<Vec<Vec<u8>>, c_int> {
    let mut rest = reply;
    let count = dec_u32(&mut rest)? as usize;
    if count > rest.len() / 4 {
        return Err(-libc::EIO);
    }
    let mut names = Vec::new();
    names.try_reserve_exact(count).map_err(|_| -libc::ENOMEM)?;
    for _ in 0..count {
        let name = dec(&mut rest)?;
        if name.contains(&0) {
            return Err(-libc::EIO);
        }
        names.push(name);
    }
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(names)
}

fn namespace_contexts(
    base: &RadosContextPair,
    namespace: &[u8],
) -> Result<RadosContextPair, c_int> {
    if namespace.contains(&0) {
        return Err(-libc::EINVAL);
    }
    let (pool, _) = base.metadata_location();
    base.for_pool_namespace(pool, namespace)
        .map_err(context_errno)
}

fn name_bytes(name: *const c_char) -> Result<Vec<u8>, c_int> {
    if name.is_null() {
        return Err(-libc::EINVAL);
    }
    let bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
    if bytes.is_empty() {
        return Err(-libc::EINVAL);
    }
    Ok(bytes.to_vec())
}

fn dir_state_input(state: u32) -> Vec<u8> {
    state.to_le_bytes().to_vec()
}

#[cfg(feature = "experimental-write")]
fn namespace_name_input(name: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut input = Vec::with_capacity(4 + name.len());
    enc(name, &mut input)?;
    Ok(input)
}

/// Report whether one pool namespace exists.
/// # Safety
/// `io` is a live ioctx, `name` is NUL-terminated, and `exists` is live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_namespace_exists(
    io: *mut c_void,
    name: *const c_char,
    exists: *mut bool,
) -> c_int {
    if io.is_null() || exists.is_null() {
        return -libc::EINVAL;
    }
    unsafe { exists.write(false) };
    let name = match name_bytes(name) {
        Ok(name) => name,
        Err(status) => return status,
    };
    let base = match open_contexts(io) {
        Ok(base) => base,
        Err(status) => return status,
    };
    let contexts = match namespace_contexts(&base, &name) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    match contexts.read_class_object_in(
        c"rbd_directory",
        c"rbd",
        c"dir_state_assert",
        &dir_state_input(DIRECTORY_STATE_READY),
    ) {
        Ok(_) => {
            unsafe { exists.write(true) };
            0
        }
        Err(error) => match read_errno(error) {
            status if status == -libc::ENOENT => {
                unsafe { exists.write(false) };
                0
            }
            status => status,
        },
    }
}

/// The pool's named namespaces (the default namespace is not listed), paged
/// through the `rbd_namespace` class object.
pub(super) fn list_pool_namespaces(base: &RadosContextPair) -> Result<Vec<Vec<u8>>, c_int> {
    let contexts = namespace_contexts(base, b"")?;
    let mut after: Vec<u8> = Vec::new();
    let mut result: Vec<Vec<u8>> = Vec::new();
    loop {
        let mut input = Vec::new();
        enc(&after, &mut input)?;
        input.extend_from_slice(&NAMESPACE_LIST_PAGE.to_le_bytes());
        let reply = match contexts.read_class_object_in(
            c"rbd_namespace",
            c"rbd",
            c"namespace_list",
            &input,
        ) {
            Ok(reply) => reply,
            Err(error) => match read_errno(error) {
                status if status == -libc::ENOENT => break,
                status => return Err(status),
            },
        };
        let page = dec_namespace_page(&reply)?;
        let count = page.len();
        let mut last = None;
        for entry in page {
            result.push(entry.clone());
            last = Some(entry);
        }
        let Some(last) = last else {
            break;
        };
        after = last;
        if count < NAMESPACE_LIST_PAGE as usize {
            break;
        }
    }
    Ok(result)
}

/// List the pool namespaces into a caller-owned NUL-terminated buffer.
/// # Safety
/// `io` is a live ioctx, `names` holds `*size` bytes, and `size` is live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_namespace_list(
    io: *mut c_void,
    names: *mut c_char,
    size: *mut usize,
) -> c_int {
    if names.is_null() || size.is_null() {
        return -libc::EINVAL;
    }
    let base = match open_contexts(io) {
        Ok(base) => base,
        Err(status) => return status,
    };
    let result = match list_pool_namespaces(&base) {
        Ok(namespaces) => namespaces,
        Err(status) => return status,
    };
    let mut total = 0usize;
    for name in &result {
        total = match total.checked_add(name.len() + 1) {
            Some(total) => total,
            None => return -libc::EOVERFLOW,
        };
    }
    if unsafe { *size } < total {
        unsafe { *size = total };
        return -libc::ERANGE;
    }
    unsafe { *size = total };
    let mut cursor = names;
    for name in &result {
        unsafe {
            ptr::copy_nonoverlapping(name.as_ptr(), cursor.cast::<u8>(), name.len());
            cursor.add(name.len()).write(0);
            cursor = cursor.add(name.len() + 1);
        }
    }
    match i32::try_from(total) {
        Ok(value) => value,
        Err(_) => -libc::EOVERFLOW,
    }
}

/// Create one pool namespace: register it, seed its trash object, and mark
/// its image directory ready. Failed later stages roll back completed ones.
/// # Safety
/// `io` is a live ioctx and `name` is NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_namespace_create(io: *mut c_void, name: *const c_char) -> c_int {
    let name = match name_bytes(name) {
        Ok(name) => name,
        Err(status) => return status,
    };
    let base = match open_contexts(io) {
        Ok(base) => base,
        Err(status) => return status,
    };
    let default = match namespace_contexts(&base, b"") {
        Ok(default) => default,
        Err(status) => return status,
    };
    let input = match namespace_name_input(&name) {
        Ok(input) => input,
        Err(status) => return status,
    };
    let mut default = default;
    let status = default.class_write_object(c"rbd_namespace", c"namespace_add", &input);
    if status != 0 {
        return status;
    }
    let ns = match namespace_contexts(&base, &name) {
        Ok(ns) => ns,
        Err(status) => {
            let _ = default.class_write_object(c"rbd_namespace", c"namespace_remove", &input);
            return status;
        }
    };
    let mut ns = ns;
    let status = ns.create_pool_object(c"rbd_trash");
    if status != 0 {
        let _ = default.class_write_object(c"rbd_namespace", c"namespace_remove", &input);
        return status;
    }
    let status = ns.class_write_object(
        c"rbd_directory",
        c"dir_state_set",
        &dir_state_input(DIRECTORY_STATE_READY),
    );
    if status != 0 {
        let _ = ns.remove_image_object(c"rbd_directory", false);
        let _ = ns.remove_image_object(c"rbd_trash", false);
        let _ = default.class_write_object(c"rbd_namespace", c"namespace_remove", &input);
        return status;
    }
    0
}

/// Remove one pool namespace after its directory and trash are empty. A
/// not-empty directory rolls its state back and reports `-EBUSY`.
/// # Safety
/// `io` is a live ioctx and `name` is NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_namespace_remove(io: *mut c_void, name: *const c_char) -> c_int {
    let name = match name_bytes(name) {
        Ok(name) => name,
        Err(status) => return status,
    };
    let base = match open_contexts(io) {
        Ok(base) => base,
        Err(status) => return status,
    };
    let default = match namespace_contexts(&base, b"") {
        Ok(default) => default,
        Err(status) => return status,
    };
    let ns = match namespace_contexts(&base, &name) {
        Ok(ns) => ns,
        Err(status) => return status,
    };
    let mut ns = ns;
    let status = ns.class_write_remove_object(
        c"rbd_directory",
        c"dir_state_set",
        &dir_state_input(DIRECTORY_STATE_ADD_DISABLED),
    );
    if status == -libc::EBUSY {
        let _ = ns.class_write_object(
            c"rbd_directory",
            c"dir_state_set",
            &dir_state_input(DIRECTORY_STATE_READY),
        );
        return -libc::EBUSY;
    }
    if status < 0 && status != -libc::ENOENT {
        return status;
    }
    // The pool's paged trash reader: an absent trash object is an empty
    // trash (doc/spec/cls_rbd.md B.7), so any record means the namespace is
    // still in use.
    let trash = match super::trash_write::trash_list_all(&ns) {
        Ok(trash) => trash,
        Err(status) => return status,
    };
    if !trash.is_empty() {
        let _ = ns.class_write_object(
            c"rbd_directory",
            c"dir_state_set",
            &dir_state_input(DIRECTORY_STATE_READY),
        );
        return -libc::EBUSY;
    }
    let status = ns.class_write_object(
        c"rbd_mirroring",
        c"mirror_mode_set",
        &MIRROR_MODE_DISABLED.to_le_bytes(),
    );
    if status != 0 {
        return status;
    }
    for object in [
        c"rbd_children",
        c"rbd_group_directory",
        c"rbd_info",
        c"rbd_mirroring",
        c"rbd_task",
        c"rbd_trash",
        c"rbd_directory",
    ] {
        let status = ns.remove_image_object(object, false);
        if status != 0 {
            return status;
        }
    }
    let mut default = default;
    let input = match namespace_name_input(&name) {
        Ok(input) => input,
        Err(status) => return status,
    };
    default.class_write_object(c"rbd_namespace", c"namespace_remove", &input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_exists_rejects_missing_arguments() {
        let exists = ptr::dangling_mut::<bool>();
        assert_eq!(
            unsafe { rbd_namespace_exists(ptr::null_mut(), c"ns".as_ptr(), exists) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_namespace_exists(ptr::null_mut(), ptr::null(), exists) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_namespace_exists(ptr::null_mut(), c"".as_ptr(), exists) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_namespace_exists(ptr::null_mut(), c"ns".as_ptr(), ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn namespace_list_rejects_missing_arguments() {
        let names = ptr::dangling_mut::<c_char>();
        let mut size = 0usize;
        assert_eq!(
            unsafe { rbd_namespace_list(ptr::null_mut(), names, &mut size) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_namespace_list(ptr::null_mut(), ptr::null_mut(), &mut size) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_namespace_list(ptr::null_mut(), names, ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn namespace_mutate_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_namespace_create(ptr::null_mut(), c"ns".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_namespace_create(ptr::null_mut(), ptr::null()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_namespace_create(ptr::null_mut(), c"".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_namespace_remove(ptr::null_mut(), c"ns".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_namespace_remove(ptr::null_mut(), ptr::null()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_namespace_remove(ptr::null_mut(), c"".as_ptr()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn namespace_list_page_retains_every_name() {
        let mut reply = Vec::new();
        reply.extend_from_slice(&2u32.to_le_bytes());
        reply.extend_from_slice(&1u32.to_le_bytes());
        reply.push(b'a');
        reply.extend_from_slice(&1u32.to_le_bytes());
        reply.push(b'b');
        assert_eq!(
            dec_namespace_page(&reply).unwrap(),
            vec![b"a".to_vec(), b"b".to_vec()]
        );
    }

    #[test]
    fn namespace_list_rejects_count_larger_than_reply() {
        assert_eq!(dec_namespace_page(&u32::MAX.to_le_bytes()), Err(-libc::EIO));
    }

    #[test]
    fn namespace_dir_state_input_is_a_plain_u32() {
        assert_eq!(dir_state_input(DIRECTORY_STATE_READY), vec![0, 0, 0, 0]);
    }
}
