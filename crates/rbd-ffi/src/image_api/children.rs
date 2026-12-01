// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C image child and descendant queries.

use super::parent_group::RbdLinkedImageSpec;
use super::trash_write::trash_list_all;
use super::wire::alloc_string;
use super::{ImageHandle, clear_output, context_errno, head_errno, read_errno};
use crate::rados_context::{ClassReadError, ContextError, ImageHeadObserveError, RadosContextPair};
use rustyrbd::{
    FEATURE_LAYERING, children_list_input, decode_children_list_reply, decode_children_set_reply,
    get_children_input,
};
use std::{
    collections::HashMap,
    ffi::{c_char, c_int, c_void},
    ptr,
};

/// Pinned Ceph 21.2.0 LP64 `rbd_child_info_t` layout.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdChildInfo {
    pub pool_name: *const c_char,
    pub image_name: *const c_char,
    pub image_id: *const c_char,
    pub trash: bool,
}

/// One child before its strings are resolved. A v1 child inherits its
/// parent's namespace for index lookup, image access and public reporting.
#[derive(Clone, Debug)]
struct ChildRecord {
    pool: i64,
    namespace: Vec<u8>,
    image_id: Vec<u8>,
}

/// A child with its pool and image names resolved.
#[derive(Clone, Debug)]
struct NamedChild {
    pool: i64,
    pool_name: Vec<u8>,
    namespace: Vec<u8>,
    image_id: Vec<u8>,
    image_name: Vec<u8>,
    trash: bool,
}

/// The next recursion level: `None` stops the walk, `Some(level)` continues.
fn child_level(max_level: Option<u32>) -> Option<Option<u32>> {
    match max_level {
        None => Some(None),
        Some(0) => None,
        Some(level) => Some(Some(level - 1)),
    }
}

/// Observe one child by ID in its pool and namespace, then walk its snapshots
/// one level down. A child that no longer exists is skipped.
fn open_and_recurse(
    base: &RadosContextPair,
    child: &ChildRecord,
    level: Option<u32>,
    pools: &[(i64, Vec<u8>)],
    records: &mut Vec<ChildRecord>,
) -> c_int {
    let mut ctx = match base.for_pool_namespace(child.pool, &child.namespace) {
        Ok(ctx) => ctx,
        Err(ContextError::Remote(status)) if status == -libc::ENOENT => return 0,
        Err(error) => return context_errno(error),
    };
    let head = match ctx.observe_read_only_head_by_id_allocated(child.image_id.clone()) {
        Ok(head) => head,
        Err(ImageHeadObserveError::Read(ClassReadError::Remote(status)))
            if status == -libc::ENOENT =>
        {
            return 0;
        }
        Err(error) => return head_errno(error),
    };
    let features = head.head.header().features;
    for &snapshot_id in &head.head.snap_context().ids {
        let status = walk_snapshot(base, child, features, snapshot_id, level, pools, records);
        if status != 0 {
            return status;
        }
    }
    0
}

/// The v1 registrations of one (parent, snapshot) across every base-tier pool,
/// as (child pool, child image id). A v1 child lives in its parent's namespace.
pub(super) fn v1_registrations(
    base: &RadosContextPair,
    parent_pool: i64,
    parent_namespace: &[u8],
    parent_id: &[u8],
    snapshot_id: u64,
    pools: &[(i64, Vec<u8>)],
) -> Result<Vec<(i64, Vec<u8>)>, c_int> {
    let input =
        get_children_input(parent_pool, parent_id, snapshot_id).map_err(|_| -libc::EINVAL)?;
    let mut found = Vec::new();
    for (pool_id, _) in pools {
        let base_tier = match base.pool_base_tier(*pool_id) {
            Ok(tier) => tier,
            Err(ContextError::Remote(status)) if status == -libc::ENOENT => continue,
            Err(error) => return Err(context_errno(error)),
        };
        if base_tier != *pool_id {
            // A cache tier holds no child registrations of its own.
            continue;
        }
        let ctx = match base.for_pool_namespace(*pool_id, parent_namespace) {
            Ok(ctx) => ctx,
            Err(ContextError::Remote(status)) if status == -libc::ENOENT => continue,
            Err(error) => return Err(context_errno(error)),
        };
        let reply = ctx.read_class_object_in(c"rbd_children", c"rbd", c"get_children", &input);
        let ids: Vec<Vec<u8>> = match reply {
            Ok(reply) => decode_children_set_reply(reply.as_slice()).map_err(|_| -libc::EIO)?,
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => Vec::new(),
            Err(error) => return Err(read_errno(error)),
        };
        found.extend(ids.into_iter().map(|id| (*pool_id, id)));
    }
    Ok(found)
}

/// Record the v1 children of one (parent, snapshot) across every base-tier pool.
fn walk_v1(
    base: &RadosContextPair,
    parent: &ChildRecord,
    snapshot_id: u64,
    level: Option<u32>,
    pools: &[(i64, Vec<u8>)],
    records: &mut Vec<ChildRecord>,
) -> c_int {
    let registered = match v1_registrations(
        base,
        parent.pool,
        &parent.namespace,
        &parent.image_id,
        snapshot_id,
        pools,
    ) {
        Ok(registered) => registered,
        Err(status) => return status,
    };
    for (pool, image_id) in registered {
        let child = ChildRecord {
            pool,
            namespace: parent.namespace.clone(),
            image_id,
        };
        records.push(child.clone());
        let status = open_and_recurse(base, &child, level, pools, records);
        if status != 0 {
            return status;
        }
    }
    0
}

/// Record the v2 children of one (parent, snapshot) from the parent header.
fn walk_v2(
    base: &RadosContextPair,
    parent: &ChildRecord,
    snapshot_id: u64,
    level: Option<u32>,
    pools: &[(i64, Vec<u8>)],
    records: &mut Vec<ChildRecord>,
) -> c_int {
    let mut ctx = match base.for_pool_namespace(parent.pool, &parent.namespace) {
        Ok(ctx) => ctx,
        Err(error) => return context_errno(error),
    };
    let input = children_list_input(snapshot_id);
    let reply = ctx.read_header_class(&parent.image_id, c"children_list", &input);
    let specs: Vec<rustyrbd::ChildImageSpec> = match reply {
        Ok(reply) => match decode_children_list_reply(reply.as_slice()) {
            Ok(specs) => specs,
            Err(_) => return -libc::EIO,
        },
        Err(ClassReadError::Remote(status))
            if status == -libc::ENOENT || status == -libc::EOPNOTSUPP =>
        {
            Vec::new()
        }
        Err(error) => return read_errno(error),
    };
    for spec in specs {
        let child = ChildRecord {
            pool: spec.pool,
            namespace: spec.namespace.clone(),
            image_id: spec.image_id,
        };
        records.push(child.clone());
        let status = open_and_recurse(base, &child, level, pools, records);
        if status != 0 {
            return status;
        }
    }
    0
}

/// Record the children of one (parent, snapshot) at both clone generations.
fn walk_snapshot(
    base: &RadosContextPair,
    parent: &ChildRecord,
    parent_features: u64,
    snapshot_id: u64,
    max_level: Option<u32>,
    pools: &[(i64, Vec<u8>)],
    records: &mut Vec<ChildRecord>,
) -> c_int {
    if parent_features & FEATURE_LAYERING == 0 {
        return 0;
    }
    let Some(level) = child_level(max_level) else {
        return 0;
    };
    let status = walk_v1(base, parent, snapshot_id, level, pools, records);
    if status != 0 {
        return status;
    }
    walk_v2(base, parent, snapshot_id, level, pools, records)
}

/// The pinned trash source of an image that is being removed right now. Such
/// an entry is not a trash image yet.
const TRASH_SOURCE_REMOVING: i32 = 3;

/// Resolve each record's pool and image names, grouping the directory and
/// trash reads by (pool, namespace).
fn resolve_names(
    base: &RadosContextPair,
    pool_names: &HashMap<i64, Vec<u8>>,
    records: Vec<ChildRecord>,
) -> Result<Vec<NamedChild>, c_int> {
    let mut named = Vec::with_capacity(records.len());
    let mut current_pool = i64::MIN;
    let mut current_namespace: Vec<u8> = Vec::new();
    let mut directory: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut trash: Vec<(Vec<u8>, Vec<u8>, bool)> = Vec::new();
    for record in records {
        if record.pool != current_pool || record.namespace != current_namespace {
            current_pool = record.pool;
            current_namespace = record.namespace.clone();
            let ctx = base
                .for_pool_namespace(current_pool, &current_namespace)
                .map_err(context_errno)?;
            directory = ctx.list_images()?;
            trash = trash_list_all(&ctx)?
                .into_iter()
                .map(|entry| {
                    let is_trash = i32::from(entry.source) != TRASH_SOURCE_REMOVING;
                    (entry.image_id, entry.name, is_trash)
                })
                .collect();
        }
        let (image_name, trash_flag) = directory
            .iter()
            .find(|(_, id)| *id == record.image_id)
            .map(|(name, _)| (name.clone(), false))
            .or_else(|| {
                trash
                    .iter()
                    .find(|(id, _, _)| *id == record.image_id)
                    .map(|(_, name, is_trash)| (name.clone(), *is_trash))
            })
            .ok_or(-libc::ENOENT)?;
        let pool_name = pool_names.get(&record.pool).cloned().ok_or(-libc::ENOENT)?;
        named.push(NamedChild {
            pool: record.pool,
            pool_name,
            namespace: record.namespace,
            image_id: record.image_id,
            image_name,
            trash: trash_flag,
        });
    }
    named.sort_by(|a, b| {
        a.pool_name
            .cmp(&b.pool_name)
            .then_with(|| a.pool.cmp(&b.pool))
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.image_name.cmp(&b.image_name))
            .then_with(|| a.image_id.cmp(&b.image_id))
    });
    Ok(named)
}

/// Run the shared child walk and resolve the record strings.
fn list_children_records(
    handle: &ImageHandle,
    max_level: Option<u32>,
) -> Result<Vec<NamedChild>, c_int> {
    let view = handle.refreshed_view()?;
    let handle = &*view;
    let base = &handle._contexts;
    let (pool, namespace) = base.metadata_location();
    let parent = ChildRecord {
        pool,
        namespace: namespace.to_vec(),
        image_id: handle.observed.image_id.clone(),
    };
    let parent_features = handle.observed.head.header().features;
    let snap_ids: Vec<u64> = if let Some(snapshot) = &handle.selected_snapshot {
        vec![snapshot.info().id]
    } else {
        handle.observed.head.snap_context().ids.clone()
    };
    let pools = base.pool_list().map_err(context_errno)?;
    // One pool listing per query: the names are resolved once, not once per
    // child.
    let pool_names: HashMap<i64, Vec<u8>> = pools.iter().cloned().collect();
    let mut records = Vec::new();
    for &snapshot_id in &snap_ids {
        let status = walk_snapshot(
            base,
            &parent,
            parent_features,
            snapshot_id,
            max_level,
            &pools,
            &mut records,
        );
        if status != 0 {
            return Err(status);
        }
    }
    resolve_names(base, &pool_names, records)
}

fn alloc_named_field(bytes: &[u8]) -> Result<*const c_char, c_int> {
    Ok(alloc_string(bytes)?.cast_const())
}

/// The direct children as NUL-terminated (pool name, image name) pairs.
///
/// # Safety
/// `image` is a live handle; both buffers are writable for their input
/// capacities and both length pointers are valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_list_children(
    image: *mut c_void,
    pools: *mut c_char,
    pools_len: *mut usize,
    images: *mut c_char,
    images_len: *mut usize,
) -> libc::ssize_t {
    if image.is_null()
        || pools.is_null()
        || images.is_null()
        || pools_len.is_null()
        || images_len.is_null()
    {
        return -libc::EINVAL as libc::ssize_t;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status as libc::ssize_t,
    };
    let named = match list_children_records(handle, Some(1)) {
        Ok(named) => named,
        Err(status) => return status as libc::ssize_t,
    };
    // Drop trash records and de-duplicate by (pool name, image name), keeping
    // the sorted order the reference std::set produces.
    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = named
        .into_iter()
        .filter(|child| !child.trash)
        .map(|child| (child.pool_name, child.image_name))
        .collect();
    pairs.sort();
    pairs.dedup();
    let pools_total = pairs.iter().map(|(pool, _)| pool.len() + 1).sum::<usize>();
    let images_total = pairs
        .iter()
        .map(|(_, image)| image.len() + 1)
        .sum::<usize>();
    let pools_capacity = unsafe { *pools_len };
    let images_capacity = unsafe { *images_len };
    unsafe {
        pools_len.write(pools_total);
        images_len.write(images_total);
    }
    if pools_total > pools_capacity || images_total > images_capacity {
        return -libc::ERANGE as libc::ssize_t;
    }
    let mut pools_cursor = pools;
    let mut images_cursor = images;
    for (pool, image) in &pairs {
        copy_bytes(pool, &mut pools_cursor);
        copy_bytes(image, &mut images_cursor);
    }
    pairs.len() as libc::ssize_t
}

/// Copy one NUL-terminated string, advancing the cursor past the terminator.
fn copy_bytes(bytes: &[u8], cursor: &mut *mut c_char) {
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), (*cursor).cast::<u8>(), bytes.len());
        (*cursor).add(bytes.len()).write(0);
        *cursor = cursor.add(bytes.len() + 1);
    };
}

/// The direct children of the image or snapshot.
///
/// # Safety
/// `image` is a live handle; `children` is writable for `*max_children` slots
/// and `max_children` is valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_list_children2(
    image: *mut c_void,
    children: *mut RbdChildInfo,
    max_children: *mut c_int,
) -> c_int {
    if image.is_null() || max_children.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    let capacity = unsafe { *max_children };
    if capacity < 0 {
        return -libc::EINVAL;
    }
    let capacity = capacity as usize;
    // Zero the caller buffer before any read, matching the reference. A null
    // array at capacity zero is the sizing probe the list entry points accept.
    if let Err(status) = unsafe { clear_output(children, capacity) } {
        return status;
    }
    let named = match list_children_records(handle, Some(1)) {
        Ok(named) => named,
        Err(status) => return status,
    };
    if capacity < named.len() + 1 {
        unsafe { max_children.write((named.len() + 1) as c_int) };
        return -libc::ERANGE;
    }
    let status = unsafe { fill_child_info(children, &named) };
    if status != 0 {
        return status;
    }
    // The sentinel slot stays zeroed from the initial memset.
    (named.len()) as c_int
}

unsafe fn fill_child_info(children: *mut RbdChildInfo, named: &[NamedChild]) -> c_int {
    for (index, child) in named.iter().enumerate() {
        let pool_name = match alloc_named_field(&child.pool_name) {
            Ok(pointer) => pointer,
            Err(status) => {
                unsafe { rbd_list_children_cleanup(children, index) };
                return status;
            }
        };
        let image_name = match alloc_named_field(&child.image_name) {
            Ok(pointer) => pointer,
            Err(status) => {
                unsafe { libc::free(pool_name.cast_mut().cast()) };
                unsafe { rbd_list_children_cleanup(children, index) };
                return status;
            }
        };
        let image_id = match alloc_named_field(&child.image_id) {
            Ok(pointer) => pointer,
            Err(status) => {
                unsafe {
                    libc::free(pool_name.cast_mut().cast());
                    libc::free(image_name.cast_mut().cast());
                    rbd_list_children_cleanup(children, index);
                };
                return status;
            }
        };
        unsafe {
            children.add(index).write(RbdChildInfo {
                pool_name,
                image_name,
                image_id,
                trash: child.trash,
            });
        };
    }
    0
}

/// The direct children as linked image specs.
///
/// # Safety
/// `image` is a live handle; `images` is writable for `*max_images` slots and
/// `max_images` is valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_list_children3(
    image: *mut c_void,
    images: *mut RbdLinkedImageSpec,
    max_images: *mut usize,
) -> c_int {
    unsafe { fill_linked_specs(image, images, max_images, Some(1)) }
}

/// The full descendant tree as linked image specs.
///
/// # Safety
/// `image` is a live handle; `images` is writable for `*max_images` slots and
/// `max_images` is valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_list_descendants(
    image: *mut c_void,
    images: *mut RbdLinkedImageSpec,
    max_images: *mut usize,
) -> c_int {
    unsafe { fill_linked_specs(image, images, max_images, None) }
}

/// Shared body for `rbd_list_children3` and `rbd_list_descendants`.
unsafe fn fill_linked_specs(
    image: *mut c_void,
    images: *mut RbdLinkedImageSpec,
    max_images: *mut usize,
    max_level: Option<u32>,
) -> c_int {
    if image.is_null() || images.is_null() || max_images.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    let capacity = unsafe { *max_images };
    // The reference zeroes the caller buffer before it reads anything.
    if let Err(status) = unsafe { clear_output(images, capacity) } {
        return status;
    }
    let named = match list_children_records(handle, max_level) {
        Ok(named) => named,
        Err(status) => return status,
    };
    if capacity < named.len() {
        unsafe { max_images.write(named.len()) };
        return -libc::ERANGE;
    }
    let status = unsafe { fill_linked_info(images, &named) };
    if status != 0 {
        return status;
    }
    unsafe { max_images.write(named.len()) };
    0
}

unsafe fn fill_linked_info(images: *mut RbdLinkedImageSpec, named: &[NamedChild]) -> c_int {
    for (index, child) in named.iter().enumerate() {
        let pool_name = match alloc_string(&child.pool_name) {
            Ok(pointer) => pointer,
            Err(status) => {
                unsafe { super::parent_group::rbd_linked_image_spec_list_cleanup(images, index) };
                return status;
            }
        };
        let pool_namespace = match alloc_string(&child.namespace) {
            Ok(pointer) => pointer,
            Err(status) => {
                unsafe { libc::free(pool_name.cast()) };
                unsafe { super::parent_group::rbd_linked_image_spec_list_cleanup(images, index) };
                return status;
            }
        };
        let image_id = match alloc_string(&child.image_id) {
            Ok(pointer) => pointer,
            Err(status) => {
                unsafe {
                    libc::free(pool_name.cast());
                    libc::free(pool_namespace.cast());
                    super::parent_group::rbd_linked_image_spec_list_cleanup(images, index);
                };
                return status;
            }
        };
        let image_name = match alloc_string(&child.image_name) {
            Ok(pointer) => pointer,
            Err(status) => {
                unsafe {
                    libc::free(pool_name.cast());
                    libc::free(pool_namespace.cast());
                    libc::free(image_id.cast());
                    super::parent_group::rbd_linked_image_spec_list_cleanup(images, index);
                };
                return status;
            }
        };
        unsafe {
            images.add(index).write(RbdLinkedImageSpec {
                pool_id: child.pool,
                pool_name,
                pool_namespace,
                image_id,
                image_name,
                trash: child.trash,
            });
        };
    }
    0
}

/// Free the strings of one `rbd_child_info_t` slot.
///
/// # Safety
/// `child` points to a slot whose strings came from this library and have not
/// already been cleaned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_list_child_cleanup(child: *mut RbdChildInfo) {
    if child.is_null() {
        return;
    }
    let child = unsafe { &mut *child };
    for slot in [
        &mut child.pool_name,
        &mut child.image_name,
        &mut child.image_id,
    ] {
        if !slot.is_null() {
            let freed = *slot;
            unsafe { libc::free(freed.cast_mut().cast()) };
            *slot = ptr::null();
        }
    }
}

/// Free the strings of a caller-owned `rbd_child_info_t` array.
///
/// # Safety
/// `children` is writable for `num_children` slots returned by this library
/// and has not already been cleaned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_list_children_cleanup(
    children: *mut RbdChildInfo,
    num_children: usize,
) {
    if children.is_null() {
        return;
    }
    for index in 0..num_children {
        unsafe { rbd_list_child_cleanup(children.add(index)) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_child_construction_cleans_completed_entries() {
        let child = NamedChild {
            pool: 1,
            pool_name: b"pool".to_vec(),
            namespace: b"ns".to_vec(),
            image_id: b"id".to_vec(),
            image_name: b"image".to_vec(),
            trash: false,
        };
        let mut bad = child.clone();
        bad.image_name = b"bad\0name".to_vec();
        let named = [child, bad];
        let mut children: [RbdChildInfo; 2] = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { fill_child_info(children.as_mut_ptr(), &named) },
            -libc::EINVAL
        );
        assert!(
            children
                .iter()
                .all(|c| c.pool_name.is_null() && c.image_name.is_null() && c.image_id.is_null())
        );
        let mut linked: [RbdLinkedImageSpec; 2] = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { fill_linked_info(linked.as_mut_ptr(), &named) },
            -libc::EINVAL
        );
        assert!(linked.iter().all(|c| c.pool_name.is_null()
            && c.pool_namespace.is_null()
            && c.image_id.is_null()
            && c.image_name.is_null()));
    }

    #[test]
    fn child_info_matches_pinned_lp64_layout() {
        // Three pointers plus a bool field pad to the pointer alignment, so
        // the pinned LP64 `rbd_child_info_t` is 32 bytes, not 25.
        assert_eq!(std::mem::size_of::<RbdChildInfo>(), 32);
    }

    #[test]
    fn child_level_stops_at_zero_and_counts_down() {
        assert_eq!(child_level(None), Some(None));
        assert_eq!(child_level(Some(0)), None);
        assert_eq!(child_level(Some(1)), Some(Some(0)));
        assert_eq!(child_level(Some(3)), Some(Some(2)));
    }

    #[test]
    fn alloc_named_field_rejects_embedded_nul() {
        assert_eq!(alloc_named_field(b"a\0b"), Err(-libc::EINVAL));
    }
}
