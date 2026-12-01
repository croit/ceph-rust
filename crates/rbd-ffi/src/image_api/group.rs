// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C image-group entry points (create, list, rename, remove, and image
//! membership).

use super::group_snap::GroupSnapRecord;
use super::wire::{dec, dec_u32, dec_u64, enc};
use super::{clear_output, context_errno, open_contexts, read_errno};
use crate::rados_context::RadosContextPair;
use crate::rados_context::random_image_id;
use rustyrados::diag;
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr,
};

const GROUP_DIRECTORY: &CStr = c"rbd_group_directory";
const IMAGE_DIRECTORY: &CStr = c"rbd_directory";
const GROUP_HEADER_PREFIX: &[u8] = b"rbd_group_header.";
const IMAGE_HEADER_PREFIX: &[u8] = b"rbd_header.";
/// Pinned maximum RBD image/group ID length.
const MAX_ID_LENGTH: usize = 14;
/// Entries per `group_dir_list` / `group_image_list` page.
const LIST_PAGE: u64 = 1024;

/// `GroupImageLinkState` values (one byte on the wire).
const LINK_ATTACHED: u8 = 0;
const LINK_INCOMPLETE: u8 = 1;

/// Pinned Linux LP64 layout of the public `rbd_group_image_info_t` struct.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdGroupImageInfo {
    pub name: *mut c_char,
    pub pool: i64,
    pub state: c_int,
}

/// Read a pinned `ENCODE_START(1, 1)` versioned-struct header and return its
/// exact body. The body length and compatibility byte are enforced.
fn dec_versioned_body<'a>(input: &mut &'a [u8], expected_version: u8) -> Result<&'a [u8], c_int> {
    let Some(header) = input.get(..6) else {
        return Err(-libc::EIO);
    };
    let version = header[0];
    let compat = header[1];
    if version != expected_version || compat != 1 {
        return Err(-libc::EIO);
    }
    let len = u32::from_le_bytes(header[2..6].try_into().map_err(|_| -libc::EIO)?) as usize;
    let end = 6usize.checked_add(len).ok_or(-libc::EIO)?;
    let Some(body) = input.get(6..end) else {
        return Err(-libc::EIO);
    };
    *input = &input[end..];
    Ok(body)
}

/// Encode a `GroupImageSpec` (pinned version 1): image ID string plus pool ID.
fn enc_group_image_spec(image_id: &[u8], pool: i64, out: &mut Vec<u8>) -> Result<(), c_int> {
    out.push(1); // struct_v
    out.push(1); // struct_compat
    let len_pos = out.len();
    out.extend_from_slice(&0u32.to_le_bytes()); // struct_len (patched below)
    let body_start = out.len();
    enc(image_id, out)?;
    out.extend_from_slice(&pool.to_le_bytes());
    let len = (out.len() - body_start) as u32;
    out[len_pos..len_pos + 4].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

/// Encode a `GroupImageStatus` (pinned version 1): a `GroupImageSpec` plus a
/// one-byte state.
fn enc_group_image_status(
    image_id: &[u8],
    pool: i64,
    state: u8,
    out: &mut Vec<u8>,
) -> Result<(), c_int> {
    out.push(1); // struct_v
    out.push(1); // struct_compat
    let len_pos = out.len();
    out.extend_from_slice(&0u32.to_le_bytes()); // struct_len (patched below)
    let body_start = out.len();
    enc_group_image_spec(image_id, pool, out)?;
    out.push(state);
    let len = (out.len() - body_start) as u32;
    out[len_pos..len_pos + 4].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

/// Encode a `GroupSpec` (pinned version 1): pool ID first, then group ID.
pub(super) fn enc_group_spec(group_id: &[u8], pool: i64, out: &mut Vec<u8>) -> Result<(), c_int> {
    out.push(1); // struct_v
    out.push(1); // struct_compat
    let len_pos = out.len();
    out.extend_from_slice(&0u32.to_le_bytes()); // struct_len (patched below)
    let body_start = out.len();
    out.extend_from_slice(&pool.to_le_bytes());
    enc(group_id, out)?;
    let len = (out.len() - body_start) as u32;
    out[len_pos..len_pos + 4].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

fn group_header_name(group_id: &[u8]) -> Result<CString, c_int> {
    let mut name = GROUP_HEADER_PREFIX.to_vec();
    name.extend_from_slice(group_id);
    CString::new(name).map_err(|_| -libc::EINVAL)
}

fn image_header_name(image_id: &[u8]) -> Result<CString, c_int> {
    let mut name = IMAGE_HEADER_PREFIX.to_vec();
    name.extend_from_slice(image_id);
    CString::new(name).map_err(|_| -libc::EINVAL)
}

/// A random group ID, truncated to the pinned maximum length.
pub(super) fn random_group_id() -> Result<String, c_int> {
    let id = random_image_id()?;
    let start = id.len().saturating_sub(MAX_ID_LENGTH);
    Ok(id[start..].to_string())
}

/// Read a directory entry's ID by name (`dir_get_id`).
fn dir_get_id(
    contexts: &RadosContextPair,
    directory: &CStr,
    name: &[u8],
) -> Result<Vec<u8>, c_int> {
    let mut input = Vec::new();
    enc(name, &mut input)?;
    let reply = contexts
        .read_class_object_in(directory, c"rbd", c"dir_get_id", &input)
        .map_err(read_errno)?;
    let mut rest = reply.as_slice();
    let id = dec(&mut rest)?;
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(id)
}

/// Read a directory entry's name by ID (`dir_get_name`).
fn dir_get_name(
    contexts: &RadosContextPair,
    directory: &CStr,
    id: &[u8],
) -> Result<Vec<u8>, c_int> {
    let mut input = Vec::new();
    enc(id, &mut input)?;
    let reply = contexts
        .read_class_object_in(directory, c"rbd", c"dir_get_name", &input)
        .map_err(read_errno)?;
    let mut rest = reply.as_slice();
    let name = dec(&mut rest)?;
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(name)
}

fn checked_page_count(input: &mut &[u8], minimum_entry_size: usize) -> Result<usize, c_int> {
    let count = dec_u32(input)? as usize;
    if count > input.len() / minimum_entry_size {
        return Err(-libc::EIO);
    }
    Ok(count)
}

/// List every group name via paginated `group_dir_list`.
fn list_group_names(contexts: &RadosContextPair) -> Result<Vec<Vec<u8>>, c_int> {
    let mut names = Vec::new();
    let mut last = Vec::new();
    loop {
        let mut input = Vec::new();
        enc(&last, &mut input)?;
        input.extend_from_slice(&LIST_PAGE.to_le_bytes());
        let reply =
            match contexts.read_class_object_in(GROUP_DIRECTORY, c"rbd", c"group_dir_list", &input)
            {
                Ok(reply) => reply,
                Err(error) => match read_errno(error) {
                    status if status == -libc::ENOENT => return Ok(names),
                    status => return Err(status),
                },
            };
        let mut rest = reply.as_slice();
        let count = checked_page_count(&mut rest, 8)?;
        let mut page = Vec::new();
        page.try_reserve_exact(count).map_err(|_| -libc::ENOMEM)?;
        for _ in 0..count {
            let name = dec(&mut rest)?;
            let _id = dec(&mut rest)?;
            page.push(name);
        }
        if !rest.is_empty() {
            return Err(-libc::EIO);
        }
        if page.is_empty() {
            break;
        }
        last = page.last().expect("non-empty page").clone();
        let full = page.len() == LIST_PAGE as usize;
        names.extend(page);
        if !full {
            break;
        }
    }
    Ok(names)
}

/// One group member image: ID, pool, and link state.
pub(crate) struct GroupImage {
    pub(crate) image_id: Vec<u8>,
    pub(crate) pool: i64,
    pub(crate) state: u8,
}

/// List a group's member images via paginated `group_image_list`.
pub(crate) fn list_group_images(
    contexts: &RadosContextPair,
    header: &CStr,
) -> Result<Vec<GroupImage>, c_int> {
    let mut images = Vec::new();
    let mut last_pool: i64 = -1;
    let mut last_id: Vec<u8> = Vec::new();
    loop {
        let mut input = Vec::new();
        enc_group_image_spec(&last_id, last_pool, &mut input)?;
        input.extend_from_slice(&LIST_PAGE.to_le_bytes());
        let reply = match contexts.read_class_object_in(header, c"rbd", c"group_image_list", &input)
        {
            Ok(reply) => reply,
            Err(error) => match read_errno(error) {
                status if status == -libc::ENOENT => return Ok(images),
                status => return Err(status),
            },
        };
        let mut rest = reply.as_slice();
        let count = checked_page_count(&mut rest, 25)?;
        let mut page = Vec::new();
        page.try_reserve_exact(count).map_err(|_| -libc::ENOMEM)?;
        for _ in 0..count {
            let mut status = dec_versioned_body(&mut rest, 1)?;
            let mut spec = dec_versioned_body(&mut status, 1)?;
            let image_id = dec(&mut spec)?;
            let pool = dec_u64(&mut spec)? as i64;
            if !spec.is_empty() {
                return Err(-libc::EIO);
            }
            let Some(&state) = status.first() else {
                return Err(-libc::EIO);
            };
            status = &status[1..];
            if !status.is_empty() {
                return Err(-libc::EIO);
            }
            page.push(GroupImage {
                image_id,
                pool,
                state,
            });
        }
        if !rest.is_empty() {
            return Err(-libc::EIO);
        }
        if page.is_empty() {
            break;
        }
        let last = page.last().expect("non-empty page");
        last_id = last.image_id.clone();
        last_pool = last.pool;
        let full = page.len() == LIST_PAGE as usize;
        images.extend(page);
        if !full {
            break;
        }
    }
    Ok(images)
}

/// Send the one `HeaderUpdate` of a committed group membership change to the
/// member image header, so an open handle (stock or Rust) refreshes its group
/// spec and every `rbd_update_watch` subscriber fires its callback. A failed
/// notify never undoes the commit: it is logged, like the other
/// committed-update paths.
fn notify_membership_change(mut notify: impl FnMut(&[u8]) -> i32, image_id: &[u8]) {
    let status = notify(image_id);
    if status != 0 && status != -libc::ENOENT {
        diag!(
            "WARNING RBD group image update notify image={} status={status}",
            String::from_utf8_lossy(image_id)
        );
    }
}

/// Remove every listed group-snapshot record, in list order, stopping at the
/// first failure that is not a benign `-ENOENT` (stock removes the group's
/// snapshots one record at a time and returns the first error).
fn remove_group_snapshots(
    records: &[GroupSnapRecord],
    mut remove: impl FnMut(&GroupSnapRecord) -> c_int,
) -> c_int {
    for record in records {
        let status = remove(record);
        if status < 0 && status != -libc::ENOENT {
            return status;
        }
    }
    0
}

/// Remove one image from a group: mark `INCOMPLETE`, drop the image's group
/// reference, then drop the group's image reference.
fn remove_group_image(
    group_ctx: &mut RadosContextPair,
    image_ctx: &mut RadosContextPair,
    group_id: &[u8],
    image_id: &[u8],
    image_pool: i64,
) -> c_int {
    let group_pool = group_ctx.metadata_location().0;
    let Ok(group_header) = group_header_name(group_id) else {
        return -libc::EINVAL;
    };
    let Ok(image_header) = image_header_name(image_id) else {
        return -libc::EINVAL;
    };
    let mut set_input = Vec::new();
    if let Err(status) =
        enc_group_image_status(image_id, image_pool, LINK_INCOMPLETE, &mut set_input)
    {
        return status;
    }
    let status = group_ctx.class_write_object(&group_header, c"group_image_set", &set_input);
    if status < 0 {
        return status;
    }
    let mut ref_input = Vec::new();
    if let Err(status) = enc_group_spec(group_id, group_pool, &mut ref_input) {
        return status;
    }
    let ref_status = image_ctx.class_write_object(&image_header, c"image_group_remove", &ref_input);
    if ref_status < 0 && ref_status != -libc::ENOENT {
        return ref_status;
    }
    if ref_status == 0 {
        notify_membership_change(|id| image_ctx.notify_image_update(id), image_id);
    }
    let mut remove_input = Vec::new();
    if let Err(status) = enc_group_image_spec(image_id, image_pool, &mut remove_input) {
        return status;
    }
    group_ctx.class_write_object(&group_header, c"group_image_remove", &remove_input)
}

/// Create one empty group.
/// # Safety
/// `io` is a live ioctx and `name` is a NUL-terminated group name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_create(io: *mut c_void, name: *const c_char) -> c_int {
    if name.is_null() {
        return -libc::EINVAL;
    }
    let name_bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
    if name_bytes.is_empty() {
        return -libc::EINVAL;
    }
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let group_id = match random_group_id() {
        Ok(id) => id,
        Err(status) => return status,
    };
    let mut add_input = Vec::new();
    if let Err(status) = enc(name_bytes, &mut add_input) {
        return status;
    }
    if let Err(status) = enc(group_id.as_bytes(), &mut add_input) {
        return status;
    }
    let status = contexts.class_write_object(GROUP_DIRECTORY, c"group_dir_add", &add_input);
    if status < 0 {
        return status;
    }
    let Ok(header) = group_header_name(group_id.as_bytes()) else {
        return -libc::EINVAL;
    };
    let header_status = contexts.create_pool_object(&header);
    if header_status < 0 {
        let mut rollback = Vec::new();
        let _ = enc(name_bytes, &mut rollback);
        let _ = enc(group_id.as_bytes(), &mut rollback);
        let _ = contexts.class_write_object(GROUP_DIRECTORY, c"group_dir_remove", &rollback);
        return header_status;
    }
    0
}

/// Read one group's ID.
/// # Safety
/// `io` is a live ioctx; `name` is NUL-terminated; a non-null `id` is writable
/// for `*size` bytes and `size` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_get_id(
    io: *mut c_void,
    name: *const c_char,
    id: *mut c_char,
    size: *mut usize,
) -> c_int {
    if name.is_null() || size.is_null() {
        return -libc::EINVAL;
    }
    let name_bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
    if name_bytes.is_empty() {
        return -libc::EINVAL;
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let group_id = match dir_get_id(&contexts, GROUP_DIRECTORY, name_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let total = group_id.len() + 1;
    if unsafe { *size } < total {
        unsafe { size.write(total) };
        return -libc::ERANGE;
    }
    if id.is_null() {
        return -libc::EINVAL;
    }
    unsafe { size.write(total) };
    unsafe {
        ptr::copy_nonoverlapping(group_id.as_ptr(), id.cast::<u8>(), group_id.len());
        *id.add(group_id.len()) = 0;
    };
    0
}

/// List every group name.
/// # Safety
/// `io` is a live ioctx; a non-null `names` is writable for `*size` bytes and
/// `size` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_list(
    io: *mut c_void,
    names: *mut c_char,
    size: *mut usize,
) -> c_int {
    if size.is_null() {
        return -libc::EINVAL;
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let group_names = match list_group_names(&contexts) {
        Ok(names) => names,
        Err(status) => return status,
    };
    let expected: usize = group_names.iter().map(|name| name.len() + 1).sum();
    if unsafe { *size } < expected {
        unsafe { size.write(expected) };
        return -libc::ERANGE;
    }
    if names.is_null() {
        return -libc::EINVAL;
    }
    let mut offset = 0;
    for name in &group_names {
        unsafe {
            ptr::copy_nonoverlapping(name.as_ptr(), names.cast::<u8>().add(offset), name.len());
        }
        offset += name.len();
        unsafe { *names.cast::<u8>().add(offset) = 0 };
        offset += 1;
    }
    expected as c_int
}

/// Rename one group.
/// # Safety
/// `io` is a live ioctx and both names are NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_rename(
    io: *mut c_void,
    src: *const c_char,
    dest: *const c_char,
) -> c_int {
    if src.is_null() || dest.is_null() {
        return -libc::EINVAL;
    }
    let src_bytes = unsafe { CStr::from_ptr(src) }.to_bytes();
    let dest_bytes = unsafe { CStr::from_ptr(dest) }.to_bytes();
    if src_bytes.is_empty() || dest_bytes.is_empty() {
        return -libc::EINVAL;
    }
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let group_id = match dir_get_id(&contexts, GROUP_DIRECTORY, src_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let mut input = Vec::new();
    if let Err(status) = enc(src_bytes, &mut input) {
        return status;
    }
    if let Err(status) = enc(dest_bytes, &mut input) {
        return status;
    }
    if let Err(status) = enc(&group_id, &mut input) {
        return status;
    }
    contexts.class_write_object(GROUP_DIRECTORY, c"group_dir_rename", &input)
}

/// Remove one group, its member references, and its header object.
/// # Safety
/// `io` is a live ioctx and `name` is a NUL-terminated group name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_remove(io: *mut c_void, name: *const c_char) -> c_int {
    if name.is_null() {
        return -libc::EINVAL;
    }
    let name_bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
    if name_bytes.is_empty() {
        return -libc::EINVAL;
    }
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let group_id = match dir_get_id(&contexts, GROUP_DIRECTORY, name_bytes) {
        Ok(id) => id,
        Err(status) if status == -libc::ENOENT => return 0,
        Err(status) => return status,
    };
    let Ok(header) = group_header_name(&group_id) else {
        return -libc::EINVAL;
    };
    // Stock `Group::remove` removes the group's snapshots (and with them the
    // member-image snapshots of the GROUP namespace) before it detaches the
    // images, so a group with snapshots is removable.
    let snapshots = match super::group_snap::list_group_snaps(&contexts, &group_id) {
        Ok(snapshots) => snapshots,
        Err(status) if status == -libc::ENOENT => Vec::new(),
        Err(status) => return status,
    };
    let status = remove_group_snapshots(&snapshots, |record| {
        super::group_snap::remove_group_snapshot(&mut contexts, &group_id, record)
    });
    if status < 0 {
        return status;
    }
    let images = match list_group_images(&contexts, &header) {
        Ok(images) => images,
        Err(status) if status == -libc::ENOENT => Vec::new(),
        Err(status) => return status,
    };
    for image in &images {
        let mut image_ctx =
            match contexts.for_pool_namespace(image.pool, contexts.metadata_location().1) {
                Ok(ctx) => ctx,
                Err(error) => return context_errno(error),
            };
        let status = remove_group_image(
            &mut contexts,
            &mut image_ctx,
            &group_id,
            &image.image_id,
            image.pool,
        );
        if status < 0 && status != -libc::ENOENT {
            return status;
        }
    }
    let header_status = contexts.remove_image_object(&header, false);
    if header_status < 0 && header_status != -libc::ENOENT {
        return header_status;
    }
    let mut remove_input = Vec::new();
    let _ = enc(name_bytes, &mut remove_input);
    let _ = enc(&group_id, &mut remove_input);
    let status = contexts.class_write_object(GROUP_DIRECTORY, c"group_dir_remove", &remove_input);
    if status < 0 && status != -libc::ENOENT {
        return status;
    }
    0
}

/// Add one image to a group.
/// # Safety
/// `group_io` and `image_io` are live ioctxs; the names are NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_image_add(
    group_io: *mut c_void,
    group_name: *const c_char,
    image_io: *mut c_void,
    image_name: *const c_char,
) -> c_int {
    if group_name.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    let group_name_bytes = unsafe { CStr::from_ptr(group_name) }.to_bytes();
    let image_name_bytes = unsafe { CStr::from_ptr(image_name) }.to_bytes();
    if group_name_bytes.is_empty() || image_name_bytes.is_empty() {
        return -libc::EINVAL;
    }
    let mut group_ctx = match open_contexts(group_io) {
        Ok(ctx) => ctx,
        Err(status) => return status,
    };
    let mut image_ctx = match open_contexts(image_io) {
        Ok(ctx) => ctx,
        Err(status) => return status,
    };
    if group_ctx.metadata_location().1 != image_ctx.metadata_location().1 {
        return -libc::EINVAL;
    }
    let group_id = match dir_get_id(&group_ctx, GROUP_DIRECTORY, group_name_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let image_id = match dir_get_id(&image_ctx, IMAGE_DIRECTORY, image_name_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let group_pool = group_ctx.metadata_location().0;
    let image_pool = image_ctx.metadata_location().0;
    attach_group_image(
        &mut group_ctx,
        &mut image_ctx,
        &group_id,
        &image_id,
        group_pool,
        image_pool,
    )
}

/// Attach one image ID to one group ID: mark `INCOMPLETE`, add the group
/// reference to the image header, then mark it `ATTACHED`. The inverse of
/// [`remove_group_image`]; abort B11 restores the remembered group with it.
pub(super) fn attach_group_image(
    group_ctx: &mut RadosContextPair,
    image_ctx: &mut RadosContextPair,
    group_id: &[u8],
    image_id: &[u8],
    group_pool: i64,
    image_pool: i64,
) -> c_int {
    let Ok(group_header) = group_header_name(group_id) else {
        return -libc::EINVAL;
    };
    let Ok(image_header) = image_header_name(image_id) else {
        return -libc::EINVAL;
    };
    let mut incomplete_input = Vec::new();
    if let Err(status) =
        enc_group_image_status(image_id, image_pool, LINK_INCOMPLETE, &mut incomplete_input)
    {
        return status;
    }
    let status = group_ctx.class_write_object(&group_header, c"group_image_set", &incomplete_input);
    if status < 0 {
        return status;
    }
    let mut ref_input = Vec::new();
    if let Err(status) = enc_group_spec(group_id, group_pool, &mut ref_input) {
        return status;
    }
    let ref_status = image_ctx.class_write_object(&image_header, c"image_group_add", &ref_input);
    if ref_status < 0 {
        let mut cleanup = Vec::new();
        let _ = enc_group_image_spec(image_id, image_pool, &mut cleanup);
        let _ = group_ctx.class_write_object(&group_header, c"group_image_remove", &cleanup);
        return ref_status;
    }
    notify_membership_change(|id| image_ctx.notify_image_update(id), image_id);
    let mut attached_input = Vec::new();
    if let Err(status) =
        enc_group_image_status(image_id, image_pool, LINK_ATTACHED, &mut attached_input)
    {
        return status;
    }
    group_ctx.class_write_object(&group_header, c"group_image_set", &attached_input)
}

/// Remove one image from a group by name.
/// # Safety
/// `group_io` and `image_io` are live ioctxs; the names are NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_image_remove(
    group_io: *mut c_void,
    group_name: *const c_char,
    image_io: *mut c_void,
    image_name: *const c_char,
) -> c_int {
    if group_name.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    let group_name_bytes = unsafe { CStr::from_ptr(group_name) }.to_bytes();
    let image_name_bytes = unsafe { CStr::from_ptr(image_name) }.to_bytes();
    if group_name_bytes.is_empty() || image_name_bytes.is_empty() {
        return -libc::EINVAL;
    }
    let mut group_ctx = match open_contexts(group_io) {
        Ok(ctx) => ctx,
        Err(status) => return status,
    };
    let mut image_ctx = match open_contexts(image_io) {
        Ok(ctx) => ctx,
        Err(status) => return status,
    };
    if group_ctx.metadata_location().1 != image_ctx.metadata_location().1 {
        return -libc::EINVAL;
    }
    let group_id = match dir_get_id(&group_ctx, GROUP_DIRECTORY, group_name_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let image_id = match dir_get_id(&image_ctx, IMAGE_DIRECTORY, image_name_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let image_pool = image_ctx.metadata_location().0;
    remove_group_image(
        &mut group_ctx,
        &mut image_ctx,
        &group_id,
        &image_id,
        image_pool,
    )
}

/// Remove one image from a group by ID.
/// # Safety
/// `group_io` and `image_io` are live ioctxs; the names are NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_image_remove_by_id(
    group_io: *mut c_void,
    group_name: *const c_char,
    image_io: *mut c_void,
    image_id: *const c_char,
) -> c_int {
    if group_name.is_null() || image_id.is_null() {
        return -libc::EINVAL;
    }
    let group_name_bytes = unsafe { CStr::from_ptr(group_name) }.to_bytes();
    let image_id_bytes = unsafe { CStr::from_ptr(image_id) }.to_bytes();
    if group_name_bytes.is_empty() || image_id_bytes.is_empty() {
        return -libc::EINVAL;
    }
    let mut group_ctx = match open_contexts(group_io) {
        Ok(ctx) => ctx,
        Err(status) => return status,
    };
    let mut image_ctx = match open_contexts(image_io) {
        Ok(ctx) => ctx,
        Err(status) => return status,
    };
    if group_ctx.metadata_location().1 != image_ctx.metadata_location().1 {
        return -libc::EINVAL;
    }
    let group_id = match dir_get_id(&group_ctx, GROUP_DIRECTORY, group_name_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let image_pool = image_ctx.metadata_location().0;
    remove_group_image(
        &mut group_ctx,
        &mut image_ctx,
        &group_id,
        image_id_bytes,
        image_pool,
    )
}

/// List a group's member images.
/// # Safety
/// `group_io` is a live ioctx; `group_name` is NUL-terminated; a non-null
/// `images` is writable for `*image_size` slots and `image_size` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_image_list(
    group_io: *mut c_void,
    group_name: *const c_char,
    images: *mut RbdGroupImageInfo,
    info_size: usize,
    image_size: *mut usize,
) -> c_int {
    if group_name.is_null() || image_size.is_null() {
        return -libc::EINVAL;
    }
    if info_size != std::mem::size_of::<RbdGroupImageInfo>() {
        unsafe { image_size.write(0) };
        return -libc::ERANGE;
    }
    let capacity = unsafe { *image_size };
    if !images.is_null()
        && let Err(status) = unsafe { clear_output(images, capacity) }
    {
        return status;
    }
    let group_name_bytes = unsafe { CStr::from_ptr(group_name) }.to_bytes();
    if group_name_bytes.is_empty() {
        return -libc::EINVAL;
    }
    let contexts = match open_contexts(group_io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let group_id = match dir_get_id(&contexts, GROUP_DIRECTORY, group_name_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let Ok(header) = group_header_name(&group_id) else {
        return -libc::EINVAL;
    };
    let members = match list_group_images(&contexts, &header) {
        Ok(members) => members,
        Err(status) => return status,
    };
    if unsafe { *image_size } < members.len() {
        unsafe { image_size.write(members.len()) };
        return -libc::ERANGE;
    }
    if images.is_null() && !members.is_empty() {
        return -libc::EINVAL;
    }
    let mut names = Vec::with_capacity(members.len());
    for member in &members {
        let member_ctx =
            match contexts.for_pool_namespace(member.pool, contexts.metadata_location().1) {
                Ok(ctx) => ctx,
                Err(error) => return context_errno(error),
            };
        let name = match dir_get_name(&member_ctx, IMAGE_DIRECTORY, &member.image_id) {
            Ok(name) => name,
            Err(status) => return status,
        };
        let name_cstr = match CString::new(name) {
            Ok(name) => name,
            Err(_) => return -libc::EINVAL,
        };
        names.push(name_cstr);
    }
    for (slot, (member, name_cstr)) in members.iter().zip(names).enumerate() {
        let target = unsafe { images.add(slot) };
        unsafe {
            (*target).name = name_cstr.into_raw();
            (*target).pool = member.pool;
            (*target).state = c_int::from(member.state);
        }
    }
    unsafe { image_size.write(members.len()) };
    c_int::try_from(members.len()).unwrap_or(-libc::EOVERFLOW)
}

/// Free the names allocated by `rbd_group_image_list`.
/// # Safety
/// `images` is a live array of `len` slots from `rbd_group_image_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_image_list_cleanup(
    images: *mut RbdGroupImageInfo,
    info_size: usize,
    len: usize,
) -> c_int {
    if info_size != std::mem::size_of::<RbdGroupImageInfo>() {
        return -libc::ERANGE;
    }
    if images.is_null() {
        return 0;
    }
    for slot in 0..len {
        let name = unsafe { (*images.add(slot)).name };
        if !name.is_null() {
            let _ = unsafe { CString::from_raw(name) };
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &[u8]) -> GroupSnapRecord {
        GroupSnapRecord {
            id: id.to_vec(),
            name: b"snap".to_vec(),
            state: 0,
            snaps: Vec::new(),
        }
    }

    /// A group with two snapshots: `rbd_group_remove` removes both records in
    /// list order before it detaches images, so the ENOTEMPTY refusal the
    /// earlier gate returned is gone.
    #[test]
    fn group_remove_takes_every_group_snapshot() {
        let records = [record(b"a"), record(b"b")];
        let mut removed = Vec::new();
        assert_eq!(
            remove_group_snapshots(&records, |record| {
                removed.push(record.id.clone());
                0
            }),
            0
        );
        assert_eq!(removed, vec![b"a".to_vec(), b"b".to_vec()]);
    }

    /// The first failing record stops the walk (stock returns it), while a
    /// record already gone (`-ENOENT`) is skipped.
    #[test]
    fn group_snapshot_removal_stops_at_the_first_error() {
        let records = [record(b"a"), record(b"b"), record(b"c")];
        let mut removed = Vec::new();
        assert_eq!(
            remove_group_snapshots(&records, |record| {
                removed.push(record.id.clone());
                match record.id.as_slice() {
                    b"a" => -libc::ENOENT,
                    b"b" => -libc::EIO,
                    _ => 0,
                }
            }),
            -libc::EIO
        );
        assert_eq!(removed, vec![b"a".to_vec(), b"b".to_vec()]);
    }

    /// A committed membership change sends exactly one header notify for the
    /// member image, and a failed notify never turns the commit into an error:
    /// it is logged only, like stock.
    #[test]
    fn group_membership_sends_one_header_notify() {
        let mut notified = Vec::new();
        notify_membership_change(
            |id| {
                notified.push(id.to_vec());
                0
            },
            b"img",
        );
        assert_eq!(notified, vec![b"img".to_vec()]);

        let mut notified = Vec::new();
        notify_membership_change(
            |id| {
                notified.push(id.to_vec());
                -libc::ENOENT
            },
            b"img",
        );
        assert_eq!(notified, vec![b"img".to_vec()]);

        // Any other failure is logged and dropped; the caller keeps its status.
        notify_membership_change(|_| -libc::EIO, b"img");
    }

    #[test]
    fn page_count_is_bounded_by_encoded_entries() {
        for minimum in [8, 25] {
            let bytes = u32::MAX.to_le_bytes();
            assert_eq!(
                checked_page_count(&mut bytes.as_slice(), minimum),
                Err(-libc::EIO)
            );
            let mut valid = 1u32.to_le_bytes().to_vec();
            valid.resize(4 + minimum, 0);
            assert_eq!(checked_page_count(&mut valid.as_slice(), minimum), Ok(1));
        }
    }

    #[test]
    fn group_image_list_rejects_an_overflowing_capacity_before_touching_a_group() {
        let mut size = usize::MAX;
        assert_eq!(
            unsafe {
                rbd_group_image_list(
                    ptr::dangling_mut::<c_void>(),
                    c"group".as_ptr(),
                    ptr::dangling_mut::<RbdGroupImageInfo>(),
                    std::mem::size_of::<RbdGroupImageInfo>(),
                    &mut size,
                )
            },
            -libc::EOVERFLOW
        );
    }

    #[test]
    fn group_id_stays_within_the_pinned_length() {
        let id = random_group_id().unwrap();
        assert!(id.len() <= MAX_ID_LENGTH);
        assert!(!id.is_empty());
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn group_image_spec_round_trips() {
        let mut out = Vec::new();
        enc_group_image_spec(b"img", 7, &mut out).unwrap();
        let mut rest = out.as_slice();
        let mut body = dec_versioned_body(&mut rest, 1).unwrap();
        assert_eq!(dec(&mut body).unwrap(), b"img".to_vec());
        assert_eq!(dec_u64(&mut body).unwrap(), 7u64);
        assert!(body.is_empty());
        assert!(rest.is_empty());
    }

    #[test]
    fn group_image_status_round_trips() {
        let mut out = Vec::new();
        enc_group_image_status(b"img", 3, LINK_INCOMPLETE, &mut out).unwrap();
        let mut rest = out.as_slice();
        let mut status = dec_versioned_body(&mut rest, 1).unwrap();
        let mut spec = dec_versioned_body(&mut status, 1).unwrap();
        assert_eq!(dec(&mut spec).unwrap(), b"img".to_vec());
        assert_eq!(dec_u64(&mut spec).unwrap(), 3u64);
        assert!(spec.is_empty());
        assert_eq!(status.first().copied(), Some(LINK_INCOMPLETE));
        assert_eq!(status.len(), 1);
        assert!(rest.is_empty());
    }

    #[test]
    fn versioned_decoder_rejects_a_short_body() {
        let malformed = vec![1, 1, 1, 0, 0, 0, 0, 0];
        let mut rest = malformed.as_slice();
        let mut body = dec_versioned_body(&mut rest, 1).unwrap();
        assert_eq!(dec(&mut body), Err(-libc::EIO));
    }

    #[test]
    fn group_create_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_group_create(ptr::null_mut(), c"g".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_create(ptr::null_mut(), ptr::null()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_create(ptr::null_mut(), c"".as_ptr()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn group_get_id_rejects_missing_arguments() {
        let mut size = 0usize;
        assert_eq!(
            unsafe { rbd_group_get_id(ptr::null_mut(), c"g".as_ptr(), ptr::null_mut(), &mut size) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_group_get_id(
                    ptr::null_mut(),
                    c"g".as_ptr(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn group_list_rejects_missing_size() {
        assert_eq!(
            unsafe { rbd_group_list(ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn group_rename_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_group_rename(ptr::null_mut(), c"a".as_ptr(), c"b".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_rename(ptr::null_mut(), ptr::null(), c"b".as_ptr()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn group_remove_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_group_remove(ptr::null_mut(), c"g".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_remove(ptr::null_mut(), ptr::null()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn group_image_add_rejects_missing_arguments() {
        assert_eq!(
            unsafe {
                rbd_group_image_add(
                    ptr::null_mut(),
                    c"g".as_ptr(),
                    ptr::null_mut(),
                    c"i".as_ptr(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn group_image_list_rejects_bad_struct_size() {
        let mut count = 4usize;
        assert_eq!(
            unsafe {
                rbd_group_image_list(
                    ptr::null_mut(),
                    c"g".as_ptr(),
                    ptr::null_mut(),
                    8,
                    &mut count,
                )
            },
            -libc::ERANGE
        );
        assert_eq!(count, 0);
    }

    #[test]
    fn group_image_list_cleanup_rejects_bad_struct_size() {
        assert_eq!(
            unsafe { rbd_group_image_list_cleanup(ptr::null_mut(), 8, 0) },
            -libc::ERANGE
        );
    }
}
