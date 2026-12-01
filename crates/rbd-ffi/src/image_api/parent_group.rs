// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C image parent and group relationship queries.

use super::wire::{alloc_string, dec, enc};
use super::{ImageHandle, context_errno, read_errno, snap_query::RbdSnapSpec};
use rustyrbd::SnapshotNamespace;
#[cfg(feature = "experimental-write")]
use rustyrbd::migration_terminal::ImageRef;
use std::{
    ffi::{c_char, c_int, c_void},
    mem::size_of,
    ptr,
};

/// Pinned Ceph 21.2.0 LP64 `rbd_linked_image_spec_t` layout.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdLinkedImageSpec {
    pub pool_id: i64,
    pub pool_name: *mut c_char,
    pub pool_namespace: *mut c_char,
    pub image_id: *mut c_char,
    pub image_name: *mut c_char,
    pub trash: bool,
}

/// Pinned Ceph 21.2.0 LP64 `rbd_group_info_t` layout.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdGroupInfo {
    pub name: *mut c_char,
    pub pool: i64,
}

const GROUP_DIRECTORY: &std::ffi::CStr = c"rbd_group_directory";

fn namespace_type(namespace: &SnapshotNamespace) -> c_int {
    match namespace {
        SnapshotNamespace::User => 0,
        SnapshotNamespace::Group { .. } => 1,
        SnapshotNamespace::Trash { .. } => 2,
        SnapshotNamespace::Mirror { .. } => 3,
        SnapshotNamespace::Unknown(value) => c_int::try_from(*value).unwrap_or(-1),
    }
}

/// Decode a reply that must be exactly one length-prefixed field.
fn dec_string_reply(reply: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut rest = reply;
    let value = dec(&mut rest)?;
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(value)
}

/// Resolve a group ID to its current name in the group pool's default
/// namespace.
fn resolve_group_name(
    handle: &ImageHandle,
    group_pool: i64,
    group_id: &[u8],
) -> Result<Vec<u8>, c_int> {
    let contexts = handle
        ._contexts
        .for_pool_namespace(group_pool, handle._contexts.metadata_location().1)
        .map_err(context_errno)?;
    let mut input = Vec::new();
    enc(group_id, &mut input)?;
    let reply = contexts
        .read_class_object_in(GROUP_DIRECTORY, c"rbd", c"dir_get_name", &input)
        .map_err(read_errno)?;
    dec_string_reply(&reply)
}

/// The child's immediate parent, resolved against the parent pool/namespace.
struct ParentResolution {
    pool_id: i64,
    pool_name: Vec<u8>,
    namespace: Vec<u8>,
    image_id: Vec<u8>,
    image_name: Vec<u8>,
    snapshot_id: u64,
    snapshot_name: Vec<u8>,
    snapshot_namespace: SnapshotNamespace,
}

/// Resolve one ParentImageSpec into named parent strings against the parent's
/// own pool and namespace.
fn resolve_parent_strings(
    handle: &ImageHandle,
    spec: &rustyrbd::ParentSpec,
) -> Result<ParentResolution, c_int> {
    let mut contexts = handle._contexts.for_parent(spec).map_err(context_errno)?;
    let pool_name = contexts.pool_name(spec.pool).map_err(context_errno)?;
    let entries = contexts.list_images()?;
    let image_name = entries
        .into_iter()
        .find(|(_, id)| id.as_slice() == spec.image_id.as_slice())
        .map(|(name, _)| name)
        .ok_or(-libc::ENOENT)?;
    let (snapshot_name, snapshot_namespace) = if spec.snapshot_id == u64::MAX {
        // CEPH_NOSNAP: the parent is the head, so no snapshot name exists.
        (Vec::new(), SnapshotNamespace::User)
    } else {
        match contexts.observe_snapshot_info_allocated(&spec.image_id, spec.snapshot_id) {
            Ok(info) => (info.value.name.clone(), info.value.namespace.clone()),
            Err(error) => return Err(read_errno(error)),
        }
    };
    Ok(ParentResolution {
        pool_id: spec.pool,
        pool_name,
        namespace: spec.namespace.clone(),
        image_id: spec.image_id.clone(),
        image_name,
        snapshot_id: spec.snapshot_id,
        snapshot_name,
        snapshot_namespace,
    })
}

/// The ordinary (non-migration) parent: the head's ParentImageSpec, refused
/// with `-ENOENT` when the selected view's parent overlap record is absent or
/// zero.
fn resolve_ordinary_parent(handle: &ImageHandle) -> Result<ParentResolution, c_int> {
    let parent_overlap = match &handle.selected_snapshot {
        Some(snapshot) => snapshot.parent_overlap().unwrap_or(0),
        None => handle.observed.head.parent_overlap().unwrap_or(0),
    };
    if parent_overlap == 0 {
        return Err(-libc::ENOENT);
    }
    let Some(spec) = handle.observed.head.parent() else {
        return Err(-libc::ENOENT);
    };
    resolve_parent_strings(handle, spec)
}

/// The parent of a MIGRATING head: a live destination reports the migration
/// source's HEAD parent; every other case falls back to the ordinary parent.
#[cfg(feature = "experimental-write")]
fn resolve_migration_parent(handle: &ImageHandle) -> Result<ParentResolution, c_int> {
    let mut contexts = handle
        ._contexts
        .duplicate_metadata_pair()
        .map_err(context_errno)?;
    let spec = match crate::migration_api::read_migration_spec(
        &mut contexts,
        &ImageRef::by_id(&handle.observed.image_id),
    )? {
        Some(spec) => spec,
        None => return resolve_ordinary_parent(handle),
    };
    if !crate::migration_api::is_live_migration_destination(&spec) {
        return resolve_ordinary_parent(handle);
    }
    // Live: the answer is the migration source view's own HEAD parent, not the
    // destination header's parent spec and not the source itself.
    let Some(parent) = crate::migration_api::live_migration_parent(handle, &spec)? else {
        return Err(-libc::ENOENT);
    };
    resolve_parent_strings(handle, &parent)
}

/// Resolve the child's immediate parent.
///
/// The caller must hold an activity permit for `handle`.
fn resolve_parent(handle: &ImageHandle) -> Result<ParentResolution, c_int> {
    // A format-1 image never has a parent.
    #[cfg(feature = "experimental-open")]
    if handle.is_legacy() {
        return Err(-libc::ENOENT);
    }
    let view = handle.refreshed_view()?;
    let handle = &*view;
    const FEATURE_MIGRATING: u64 = 1 << 9;
    if handle.observed.head.header().features & FEATURE_MIGRATING != 0 {
        #[cfg(feature = "experimental-write")]
        {
            return resolve_migration_parent(handle);
        }
        #[cfg(not(feature = "experimental-write"))]
        {
            return Err(-libc::EOPNOTSUPP);
        }
    }
    resolve_ordinary_parent(handle)
}

/// Copy one NUL-terminated string into an in-only capacity buffer.
/// A null destination is skipped; an oversized value returns `-ERANGE`.
fn copy_inonly(buffer: *mut c_char, capacity: usize, bytes: &[u8]) -> c_int {
    if buffer.is_null() {
        return 0;
    }
    if bytes.len() + 1 > capacity {
        return -libc::ERANGE;
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), buffer.cast::<u8>(), bytes.len());
        buffer.add(bytes.len()).write(0);
    }
    0
}

/// Report the child's immediate parent image and snapshot.
///
/// # Safety
/// `image` is a live handle, and both output pointers are writable for one
/// struct each. Successful strings are freed by `rbd_linked_image_spec_cleanup`
/// and `rbd_snap_spec_cleanup`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_parent(
    image: *mut c_void,
    parent_image: *mut RbdLinkedImageSpec,
    parent_snap: *mut RbdSnapSpec,
) -> c_int {
    if image.is_null() || parent_image.is_null() || parent_snap.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    let parent = match resolve_parent(handle) {
        Ok(parent) => parent,
        Err(status) => {
            // The reference zeroes both output slots on failure; a caller may
            // read them without checking the status.
            unsafe {
                parent_image.write(RbdLinkedImageSpec {
                    pool_id: 0,
                    pool_name: ptr::null_mut(),
                    pool_namespace: ptr::null_mut(),
                    image_id: ptr::null_mut(),
                    image_name: ptr::null_mut(),
                    trash: false,
                });
                parent_snap.write(RbdSnapSpec {
                    id: 0,
                    namespace_type: 0,
                    name: ptr::null_mut(),
                });
            }
            return status;
        }
    };
    let pool_name_ptr = match alloc_string(&parent.pool_name) {
        Ok(pointer) => pointer,
        Err(status) => return status,
    };
    let pool_namespace_ptr = match alloc_string(&parent.namespace) {
        Ok(pointer) => pointer,
        Err(status) => {
            unsafe { libc::free(pool_name_ptr.cast()) };
            return status;
        }
    };
    let image_id_ptr = match alloc_string(&parent.image_id) {
        Ok(pointer) => pointer,
        Err(status) => {
            unsafe {
                libc::free(pool_name_ptr.cast());
                libc::free(pool_namespace_ptr.cast());
            };
            return status;
        }
    };
    let image_name_ptr = match alloc_string(&parent.image_name) {
        Ok(pointer) => pointer,
        Err(status) => {
            unsafe {
                libc::free(pool_name_ptr.cast());
                libc::free(pool_namespace_ptr.cast());
                libc::free(image_id_ptr.cast());
            };
            return status;
        }
    };
    let snap_name_ptr = match alloc_string(&parent.snapshot_name) {
        Ok(pointer) => pointer,
        Err(status) => {
            unsafe {
                libc::free(pool_name_ptr.cast());
                libc::free(pool_namespace_ptr.cast());
                libc::free(image_id_ptr.cast());
                libc::free(image_name_ptr.cast());
            };
            return status;
        }
    };
    unsafe {
        parent_image.write(RbdLinkedImageSpec {
            pool_id: parent.pool_id,
            pool_name: pool_name_ptr,
            pool_namespace: pool_namespace_ptr,
            image_id: image_id_ptr,
            image_name: image_name_ptr,
            trash: false,
        });
        parent_snap.write(RbdSnapSpec {
            id: parent.snapshot_id,
            namespace_type: namespace_type(&parent.snapshot_namespace),
            name: snap_name_ptr,
        });
    }
    0
}

/// Report the parent pool name, image name and snapshot name (deprecated).
///
/// # Safety
/// `image` is a live handle; each non-null destination is writable for its
/// input capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_parent_info(
    image: *mut c_void,
    parent_pool_name: *mut c_char,
    pool_name_len: usize,
    parent_name: *mut c_char,
    name_len: usize,
    parent_snap_name: *mut c_char,
    snap_name_len: usize,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    let parent = match resolve_parent(handle) {
        Ok(parent) => parent,
        Err(status) => return status,
    };
    // The reference copies every buffer it can and reports -ERANGE when one
    // of them was too short.
    let mut result = 0;
    for (buffer, capacity, bytes) in [
        (parent_pool_name, pool_name_len, &parent.pool_name),
        (parent_name, name_len, &parent.image_name),
        (parent_snap_name, snap_name_len, &parent.snapshot_name),
    ] {
        let status = copy_inonly(buffer, capacity, bytes);
        if status != 0 && result == 0 {
            result = status;
        }
    }
    result
}

/// Report the parent pool name, image name, ID and snapshot name (deprecated).
///
/// # Safety
/// `image` is a live handle; each non-null destination is writable for its
/// input capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_parent_info2(
    image: *mut c_void,
    parent_pool_name: *mut c_char,
    pool_name_len: usize,
    parent_name: *mut c_char,
    name_len: usize,
    parent_id: *mut c_char,
    id_len: usize,
    parent_snap_name: *mut c_char,
    snap_name_len: usize,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    let parent = match resolve_parent(handle) {
        Ok(parent) => parent,
        Err(status) => return status,
    };
    // The reference copies every buffer it can and reports -ERANGE when one
    // of them was too short.
    let mut result = 0;
    for (buffer, capacity, bytes) in [
        (parent_pool_name, pool_name_len, &parent.pool_name),
        (parent_name, name_len, &parent.image_name),
        (parent_id, id_len, &parent.image_id),
        (parent_snap_name, snap_name_len, &parent.snapshot_name),
    ] {
        let status = copy_inonly(buffer, capacity, bytes);
        if status != 0 && result == 0 {
            result = status;
        }
    }
    result
}

/// Report the image's group reference.
///
/// # Safety
/// `image` is a live handle and `group_info` is writable for `size` bytes. The
/// successful `name` is freed by `rbd_group_info_cleanup`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_group(
    image: *mut c_void,
    group_info: *mut RbdGroupInfo,
    size: usize,
) -> c_int {
    if image.is_null() || group_info.is_null() {
        return -libc::EINVAL;
    }
    if size != size_of::<RbdGroupInfo>() {
        return -libc::ERANGE;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    // A format-1 image is never in a group: pool -1 and an empty name.
    #[cfg(feature = "experimental-open")]
    if handle.is_legacy() {
        let name_ptr = match alloc_string(b"") {
            Ok(pointer) => pointer,
            Err(status) => return status,
        };
        unsafe {
            group_info.write(RbdGroupInfo {
                name: name_ptr,
                pool: -1,
            });
        }
        return 0;
    }
    let view = match handle.refreshed_view() {
        Ok(view) => view,
        Err(status) => return status,
    };
    let handle = &*view;
    let Some(group) = handle.observed.head.group() else {
        let name_ptr = match alloc_string(b"") {
            Ok(pointer) => pointer,
            Err(status) => return status,
        };
        unsafe {
            group_info.write(RbdGroupInfo {
                name: name_ptr,
                pool: -1,
            });
        }
        return 0;
    };
    let name = match resolve_group_name(handle, group.pool, &group.group_id) {
        Ok(name) => name,
        Err(status) => {
            unsafe {
                group_info.write(RbdGroupInfo {
                    name: ptr::null_mut(),
                    pool: 0,
                });
            }
            return status;
        }
    };
    let name_ptr = match alloc_string(&name) {
        Ok(pointer) => pointer,
        Err(status) => return status,
    };
    unsafe {
        group_info.write(RbdGroupInfo {
            name: name_ptr,
            pool: group.pool,
        });
    }
    0
}

/// Free the strings of one linked image spec without freeing its slot.
///
/// # Safety
/// `image` points to a slot whose strings came from this library and have not
/// already been cleaned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_linked_image_spec_cleanup(image: *mut RbdLinkedImageSpec) {
    if image.is_null() {
        return;
    }
    let spec = unsafe { &mut *image };
    for slot in [
        &mut spec.pool_name,
        &mut spec.pool_namespace,
        &mut spec.image_id,
        &mut spec.image_name,
    ] {
        if !slot.is_null() {
            let freed = *slot;
            unsafe { libc::free(freed.cast()) };
            *slot = ptr::null_mut();
        }
    }
}

/// Free the strings of a caller-owned linked image spec array.
///
/// # Safety
/// `images` is writable for `num_images` slots returned by this library and
/// has not already been cleaned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_linked_image_spec_list_cleanup(
    images: *mut RbdLinkedImageSpec,
    num_images: usize,
) {
    if images.is_null() {
        return;
    }
    for index in 0..num_images {
        unsafe { rbd_linked_image_spec_cleanup(images.add(index)) };
    }
}

/// Free the group name when the caller's struct has the pinned size.
///
/// # Safety
/// `group_info` points to a slot whose `name` came from this library and has
/// not already been cleaned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_info_cleanup(
    group_info: *mut RbdGroupInfo,
    size: usize,
) -> c_int {
    if group_info.is_null() {
        return -libc::EINVAL;
    }
    if size != size_of::<RbdGroupInfo>() {
        return -libc::ERANGE;
    }
    let info = unsafe { &mut *group_info };
    if !info.name.is_null() {
        unsafe { libc::free(info.name.cast()) };
        info.name = ptr::null_mut();
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_structs_match_pinned_lp64_layout() {
        // The pool ID, four pointers and a bool field are padded to the
        // pointer alignment, so the pinned LP64 `rbd_linked_image_spec_t` is
        // 48 bytes, not 33.
        assert_eq!(size_of::<RbdLinkedImageSpec>(), 48);
        assert_eq!(
            size_of::<RbdGroupInfo>(),
            size_of::<*mut c_char>() + size_of::<i64>()
        );
    }

    #[test]
    fn namespace_type_maps_the_four_known_and_unknown_variants() {
        assert_eq!(namespace_type(&SnapshotNamespace::User), 0);
        assert_eq!(
            namespace_type(&SnapshotNamespace::Group {
                pool: 1,
                group_id: vec![],
                group_snapshot_id: vec![]
            }),
            1
        );
        assert_eq!(
            namespace_type(&SnapshotNamespace::Trash {
                original_name: vec![],
                original_namespace_type: 0
            }),
            2
        );
        assert_eq!(
            namespace_type(&SnapshotNamespace::Mirror {
                state: 0,
                complete: false,
                peer_uuids: vec![],
                primary_mirror_uuid: vec![],
                primary_snap_id: 0,
                last_copied_object_number: 0,
                snap_seqs: vec![]
            }),
            3
        );
        assert_eq!(namespace_type(&SnapshotNamespace::Unknown(7)), 7);
    }

    #[test]
    fn alloc_string_rejects_embedded_nul_and_empty() {
        assert_eq!(alloc_string(b"a\0b"), Err(-libc::EINVAL));
        let pointer = alloc_string(b"").expect("empty string allocates one byte");
        assert!(!pointer.is_null());
        unsafe { libc::free(pointer.cast()) };
    }

    #[test]
    fn group_name_reply_is_exact() {
        let reply = [2, 0, 0, 0, b'g', b'1'];
        assert_eq!(dec_string_reply(&reply).unwrap(), b"g1".to_vec());
        assert_eq!(dec_string_reply(&reply[..5]), Err(-libc::EIO));
        let mut trailing = reply.to_vec();
        trailing.push(0);
        assert_eq!(dec_string_reply(&trailing), Err(-libc::EIO));
    }

    #[test]
    fn copy_inonly_skips_null_reports_oversize_and_fits_exactly() {
        assert_eq!(copy_inonly(ptr::null_mut(), 0, b"any"), 0);
        assert_eq!(copy_inonly(ptr::null_mut(), 0, b""), 0);
        let mut buffer = [0i8; 5];
        assert_eq!(
            copy_inonly(buffer.as_mut_ptr().cast(), 5, b"12345"),
            -libc::ERANGE
        );
        assert_eq!(copy_inonly(buffer.as_mut_ptr().cast(), 4, b"abc"), 0);
        assert_eq!(&buffer[..4], [b'a' as i8, b'b' as i8, b'c' as i8, 0]);
        // An empty value still writes the terminal NUL into a live buffer.
        let mut empty = [7i8; 2];
        assert_eq!(copy_inonly(empty.as_mut_ptr().cast(), 2, b""), 0);
        assert_eq!(empty[0], 0);
    }
}
