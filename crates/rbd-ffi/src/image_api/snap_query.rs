// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned snapshot query C calls and caller-owned list storage.

use super::{ImageHandle, context_errno, head_errno, read_errno};
use rustyrbd::{SnapshotInfo, SnapshotNamespace};
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr,
};

pub type RbdSnapNamespaceType = c_int;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdSnapGroupNamespace {
    pub group_pool: i64,
    pub group_name: *mut c_char,
    pub group_snap_name: *mut c_char,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdSnapTrashNamespace {
    pub original_namespace_type: c_int,
    pub original_name: *mut c_char,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdSnapMirrorNamespace {
    pub state: c_int,
    pub mirror_peer_uuids_count: usize,
    pub mirror_peer_uuids: *mut c_char,
    pub complete: bool,
    pub primary_mirror_uuid: *mut c_char,
    pub primary_snap_id: u64,
    pub last_copied_object_number: u64,
}

pub(super) fn snapshot_info(handle: &ImageHandle, id: u64) -> Result<SnapshotInfo, c_int> {
    #[cfg(feature = "experimental-open")]
    if let Some(snapshots) = handle.legacy_snapshots() {
        return snapshots
            .iter()
            .find(|snapshot| snapshot.id == id)
            .cloned()
            .ok_or(-libc::ENOENT);
    }
    let mut contexts = handle
        ._contexts
        .duplicate_metadata_pair()
        .map_err(context_errno)?;
    let observed = contexts
        .observe_read_only_head_by_id_allocated(handle.observed.image_id.clone())
        .map_err(head_errno)?;
    if !observed.head.snap_context().ids.contains(&id) {
        return Err(-libc::ENOENT);
    }
    let info = contexts
        .observe_snapshot_info_allocated(&observed.image_id, id)
        .map_err(read_errno)?;
    if info.user_version != observed.head.user_version() {
        return Err(-libc::EAGAIN);
    }
    Ok(info.value)
}

fn malloc_c_string(bytes: &[u8]) -> Result<*mut c_char, c_int> {
    let bytes = &bytes[..bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len())];
    let length = bytes.len().checked_add(1).ok_or(-libc::EOVERFLOW)?;
    let result = unsafe { libc::malloc(length) }.cast::<u8>();
    if result.is_null() {
        return Err(-libc::ENOMEM);
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), result, bytes.len());
        result.add(bytes.len()).write(0);
    }
    Ok(result.cast())
}

fn take_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, c_int> {
    let end = cursor.checked_add(4).ok_or(-libc::EIO)?;
    let value = u32::from_le_bytes(
        bytes
            .get(*cursor..end)
            .ok_or(-libc::EIO)?
            .try_into()
            .map_err(|_| -libc::EIO)?,
    );
    *cursor = end;
    Ok(value)
}

fn take_u64(bytes: &[u8], cursor: &mut usize) -> Result<u64, c_int> {
    let end = cursor.checked_add(8).ok_or(-libc::EIO)?;
    let value = u64::from_le_bytes(
        bytes
            .get(*cursor..end)
            .ok_or(-libc::EIO)?
            .try_into()
            .map_err(|_| -libc::EIO)?,
    );
    *cursor = end;
    Ok(value)
}

fn take_bytes<'a>(bytes: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], c_int> {
    let length = take_u32(bytes, cursor)? as usize;
    let end = cursor.checked_add(length).ok_or(-libc::EIO)?;
    let value = bytes.get(*cursor..end).ok_or(-libc::EIO)?;
    *cursor = end;
    Ok(value)
}

fn group_snapshot_name(bytes: &[u8]) -> Result<Vec<u8>, c_int> {
    if bytes.len() < 6 || bytes[0] != 1 || bytes[1] > 1 {
        return Err(-libc::EIO);
    }
    let body_len = u32::from_le_bytes(bytes[2..6].try_into().map_err(|_| -libc::EIO)?) as usize;
    if bytes.len() != 6usize.checked_add(body_len).ok_or(-libc::EIO)? {
        return Err(-libc::EIO);
    }
    let body = &bytes[6..];
    let mut cursor = 0;
    let _id = take_bytes(body, &mut cursor)?;
    let name = take_bytes(body, &mut cursor)?.to_vec();
    cursor = cursor
        .checked_add(1)
        .filter(|end| *end <= body.len())
        .ok_or(-libc::EIO)?;
    let count = take_u32(body, &mut cursor)? as usize;
    for _ in 0..count {
        let _pool = take_u64(body, &mut cursor)?;
        let _image_id = take_bytes(body, &mut cursor)?;
        let _snap = take_u64(body, &mut cursor)?;
    }
    if cursor != body.len() || name.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(name)
}

fn group_namespace_names(
    handle: &ImageHandle,
    pool: i64,
    group_id: &[u8],
    snap_id: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), c_int> {
    let contexts = handle
        ._contexts
        .for_pool_namespace(pool, handle._contexts.metadata_location().1)
        .map_err(context_errno)?;
    let mut input = Vec::with_capacity(4 + group_id.len());
    input.extend_from_slice(
        &u32::try_from(group_id.len())
            .map_err(|_| -libc::E2BIG)?
            .to_le_bytes(),
    );
    input.extend_from_slice(group_id);
    let reply = contexts
        .read_class_object_in(c"rbd_group_directory", c"rbd", c"dir_get_name", &input)
        .map_err(read_errno)?;
    if reply.len() < 4
        || reply.len()
            != 4 + u32::from_le_bytes(reply[..4].try_into().map_err(|_| -libc::EIO)?) as usize
    {
        return Err(-libc::EIO);
    }
    let group_name = reply[4..].to_vec();
    let object = CString::new([b"rbd_group_header.".as_slice(), group_id].concat())
        .map_err(|_| -libc::EIO)?;
    let mut input = Vec::with_capacity(4 + snap_id.len());
    input.extend_from_slice(
        &u32::try_from(snap_id.len())
            .map_err(|_| -libc::E2BIG)?
            .to_le_bytes(),
    );
    input.extend_from_slice(snap_id);
    let reply = contexts
        .read_class_object_in(&object, c"rbd", c"group_snap_get_by_id", &input)
        .map_err(read_errno)?;
    Ok((group_name, group_snapshot_name(&reply)?))
}

#[cfg(test)]
mod namespace_tests {
    use super::{group_snapshot_name, take_bytes};

    fn put_bytes(output: &mut Vec<u8>, bytes: &[u8]) {
        output.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        output.extend_from_slice(bytes);
    }

    fn group_snapshot_reply(name: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        put_bytes(&mut body, b"group-snapshot-id");
        put_bytes(&mut body, name);
        body.push(0);
        body.extend_from_slice(&0u32.to_le_bytes());
        let mut reply = vec![1, 1];
        reply.extend_from_slice(&(body.len() as u32).to_le_bytes());
        reply.extend_from_slice(&body);
        reply
    }

    #[test]
    fn decodes_group_snapshot_name_and_checks_envelope() {
        let reply = group_snapshot_reply(b"nightly");
        assert_eq!(group_snapshot_name(&reply).unwrap(), b"nightly");

        let mut truncated = reply.clone();
        truncated.pop();
        assert_eq!(group_snapshot_name(&truncated), Err(-libc::EIO));

        let mut unsupported = reply;
        unsupported[0] = 2;
        assert_eq!(group_snapshot_name(&unsupported), Err(-libc::EIO));
    }

    #[test]
    fn length_prefixed_strings_reject_trailing_or_truncated_bytes() {
        let valid = [3, 0, 0, 0, b'g', b'r', b'p'];
        let mut cursor = 0;
        assert_eq!(take_bytes(&valid, &mut cursor).unwrap(), b"grp");
        assert_eq!(cursor, valid.len());

        let truncated = [4, 0, 0, 0, b'g'];
        let mut cursor = 0;
        assert_eq!(take_bytes(&truncated, &mut cursor), Err(-libc::EIO));
    }
}

/// Pinned Ceph 21.2.0 LP64 `rbd_snap_info_t` layout.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdSnapInfo {
    pub id: u64,
    pub size: u64,
    pub name: *mut c_char,
}

/// Pinned Ceph 21.2.0 LP64 `rbd_snap_spec_t` layout.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdSnapSpec {
    pub id: u64,
    pub namespace_type: c_int,
    pub name: *mut c_char,
}

/// Release the name allocated in a snapshot specification.
/// # Safety
/// `snap` points to a live snapshot spec whose name came from librbd.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_spec_cleanup(snap: *mut RbdSnapSpec) {
    if snap.is_null() {
        return;
    }
    let snap = unsafe { &mut *snap };
    unsafe { libc::free(snap.name.cast()) };
    snap.name = ptr::null_mut();
}

/// The USER namespace predicate: a by-name lookup never resolves a group,
/// trash or mirror record (stock resolves names inside `snap_info`, whose
/// entries are keyed by ID and carry their namespace; `rbd_snap_get_id`,
/// `rbd_snap_exists`, `rbd_snap_get_name`, `rbd_snap_rename`,
/// `rbd_snap_remove` and `rbd_snap_rollback` all take a user name).
fn user_namespace(entry: &SnapshotInfo) -> bool {
    entry.namespace == SnapshotNamespace::User
}

/// Walk a snapshot ID vector in ascending ID order (the header stores the
/// IDs descending) and keep the observed records `keep` accepts. A record
/// observed at another header version than the ID vector means the header
/// moved between the two reads; the caller retries (`-EAGAIN`).
fn collect_snapshots(
    ids: &[u64],
    head_user_version: u64,
    mut observe: impl FnMut(u64) -> Result<rustyrbd::Versioned<SnapshotInfo>, c_int>,
    keep: impl Fn(&SnapshotInfo) -> bool,
) -> Result<Vec<SnapshotInfo>, c_int> {
    let mut entries = Vec::new();
    for id in ids.iter().rev() {
        let entry = observe(*id)?;
        if entry.user_version != head_user_version {
            return Err(-libc::EAGAIN);
        }
        if keep(&entry.value) {
            entries.push(entry.value);
        }
    }
    Ok(entries)
}

/// Every snapshot record of the head, of any namespace, in ascending ID
/// order. `rbd_snap_list` serves this view: stock lists `snap_info` without a
/// namespace filter, so `rbd snap ls --all`, the Python `list_snaps()` and
/// every mirror-snapshot discovery see group, trash and mirror records.
pub(super) fn snapshots_all(handle: &ImageHandle) -> Result<Vec<SnapshotInfo>, c_int> {
    snapshots_where(handle, |_| true)
}

/// The USER snapshots of the head in ascending ID order, for by-name
/// lookups.
pub(super) fn snapshots(handle: &ImageHandle) -> Result<Vec<SnapshotInfo>, c_int> {
    snapshots_where(handle, user_namespace)
}

fn snapshots_where(
    handle: &ImageHandle,
    keep: impl Fn(&SnapshotInfo) -> bool,
) -> Result<Vec<SnapshotInfo>, c_int> {
    #[cfg(feature = "experimental-open")]
    if let Some(snapshots) = handle.legacy_snapshots() {
        // A format-1 header stores user snapshots only.
        return Ok(snapshots
            .iter()
            .filter(|entry| keep(entry))
            .cloned()
            .collect());
    }
    let mut contexts = handle
        ._contexts
        .duplicate_metadata_pair()
        .map_err(context_errno)?;
    let observed = contexts
        .observe_read_only_head_by_id_allocated(handle.observed.image_id.clone())
        .map_err(head_errno)?;
    let head_user_version = observed.head.user_version();
    collect_snapshots(
        &observed.head.snap_context().ids,
        head_user_version,
        |id| {
            contexts
                .observe_snapshot_info_allocated(&observed.image_id, id)
                .map_err(read_errno)
        },
        keep,
    )
}

/// Return one snapshot's creation timestamp by its stable ID.
/// # Safety
/// `image` is live and `timestamp` is writable for one `timespec`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_get_timestamp(
    image: *mut c_void,
    id: u64,
    timestamp: *mut libc::timespec,
) -> c_int {
    if image.is_null() || timestamp.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    #[cfg(feature = "experimental-open")]
    if let Some(snapshots) = handle.legacy_snapshots() {
        if !snapshots.iter().any(|snapshot| snapshot.id == id) {
            return -libc::ENOENT;
        }
        unsafe {
            timestamp.write(libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            });
        }
        return 0;
    }
    let mut contexts = match handle._contexts.duplicate_metadata_pair() {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let observed =
        match contexts.observe_read_only_head_by_id_allocated(handle.observed.image_id.clone()) {
            Ok(observed) => observed,
            Err(error) => return head_errno(error),
        };
    if !observed.head.snap_context().ids.contains(&id) {
        return -libc::ENOENT;
    }
    let entry = match contexts.observe_snapshot_info_allocated(&observed.image_id, id) {
        Ok(entry) => entry,
        Err(error) => return read_errno(error),
    };
    if entry.user_version != observed.head.user_version() {
        return -libc::EAGAIN;
    }
    unsafe {
        timestamp.write(libc::timespec {
            tv_sec: entry.value.timestamp_seconds.into(),
            tv_nsec: entry.value.timestamp_nanoseconds.into(),
        });
    }
    0
}

/// Return every snapshot of any namespace in ascending ID order. A capacity
/// includes one sentinel entry; the returned count excludes it.
/// # Safety
/// `image` is live, `max_snaps` is writable and `snaps` is writable for the
/// supplied input capacity when that capacity is nonzero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_list(
    image: *mut c_void,
    snaps: *mut RbdSnapInfo,
    max_snaps: *mut c_int,
) -> c_int {
    if image.is_null() || max_snaps.is_null() {
        return -libc::EINVAL;
    }
    let capacity = unsafe { *max_snaps };
    if capacity < 0 || (capacity > 0 && snaps.is_null()) {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let entries = match snapshots_all(handle) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    let Some(needed) = entries
        .len()
        .checked_add(1)
        .and_then(|v| c_int::try_from(v).ok())
    else {
        return -libc::EOVERFLOW;
    };
    if capacity > 0 {
        unsafe { ptr::write_bytes(snaps, 0, capacity as usize) };
    }
    if capacity < needed {
        unsafe { max_snaps.write(needed) };
        return -libc::ERANGE;
    }
    let mut names = Vec::with_capacity(entries.len());
    for entry in &entries {
        let Ok(name) = CString::new(entry.name.as_slice()) else {
            return -libc::EIO;
        };
        names.push(name);
    }
    for (index, (entry, name)) in entries.iter().zip(names).enumerate() {
        unsafe {
            snaps.add(index).write(RbdSnapInfo {
                id: entry.id,
                size: entry.image_size,
                name: name.into_raw(),
            })
        };
    }
    c_int::try_from(entries.len()).unwrap_or(-libc::EOVERFLOW)
}

/// Free names returned by `rbd_snap_list` until its NUL pointer sentinel.
/// # Safety
/// `snaps` points to an array previously filled by `rbd_snap_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_list_end(snaps: *mut RbdSnapInfo) {
    if snaps.is_null() {
        return;
    }
    let mut current = snaps;
    unsafe {
        while !(*current).name.is_null() {
            drop(CString::from_raw((*current).name));
            (*current).name = ptr::null_mut();
            current = current.add(1);
        }
    }
}

/// Return the namespace kind for a stable snapshot ID.
/// # Safety
/// `image` is live and `namespace_type` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_get_namespace_type(
    image: *mut c_void,
    id: u64,
    namespace_type: *mut RbdSnapNamespaceType,
) -> c_int {
    if image.is_null() || namespace_type.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let info = match snapshot_info(handle, id) {
        Ok(info) => info,
        Err(status) => return status,
    };
    let kind = match info.namespace {
        SnapshotNamespace::User => 0,
        SnapshotNamespace::Group { .. } => 1,
        SnapshotNamespace::Trash { .. } => 2,
        SnapshotNamespace::Mirror { .. } => 3,
        SnapshotNamespace::Unknown(kind) => match c_int::try_from(kind) {
            Ok(kind) => kind,
            Err(_) => return -libc::EIO,
        },
    };
    unsafe { namespace_type.write(kind) };
    0
}

/// Return names resolved from a group snapshot namespace.
/// # Safety
/// `group_snap` is writable for one structure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_get_group_namespace(
    image: *mut c_void,
    id: u64,
    group_snap: *mut RbdSnapGroupNamespace,
    size: usize,
) -> c_int {
    if size != std::mem::size_of::<RbdSnapGroupNamespace>() {
        return -libc::ERANGE;
    }
    if image.is_null() || group_snap.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let info = match snapshot_info(handle, id) {
        Ok(info) => info,
        Err(status) => return status,
    };
    let SnapshotNamespace::Group {
        pool,
        group_id,
        group_snapshot_id,
    } = info.namespace
    else {
        return -libc::EINVAL;
    };
    let (group_name, snap_name) =
        match group_namespace_names(handle, pool, &group_id, &group_snapshot_id) {
            Ok(names) => names,
            Err(status) => return status,
        };
    let group_name = match malloc_c_string(&group_name) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let snap_name = match malloc_c_string(&snap_name) {
        Ok(value) => value,
        Err(status) => {
            unsafe { libc::free(group_name.cast()) };
            return status;
        }
    };
    unsafe {
        group_snap.write(RbdSnapGroupNamespace {
            group_pool: pool,
            group_name,
            group_snap_name: snap_name,
        })
    };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_group_namespace_cleanup(
    value: *mut RbdSnapGroupNamespace,
    size: usize,
) -> c_int {
    if size != std::mem::size_of::<RbdSnapGroupNamespace>() {
        return -libc::ERANGE;
    }
    if value.is_null() {
        return -libc::EINVAL;
    }
    let value = unsafe { &mut *value };
    unsafe {
        libc::free(value.group_name.cast());
        libc::free(value.group_snap_name.cast());
    }
    value.group_name = ptr::null_mut();
    value.group_snap_name = ptr::null_mut();
    0
}

/// Copy the original name from a trash snapshot namespace.
/// # Safety
/// `image` is live; output points to `max_length` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_get_trash_namespace(
    image: *mut c_void,
    id: u64,
    output: *mut c_char,
    max_length: usize,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let info = match snapshot_info(handle, id) {
        Ok(info) => info,
        Err(status) => return status,
    };
    let SnapshotNamespace::Trash { original_name, .. } = info.namespace else {
        return -libc::EINVAL;
    };
    let length = original_name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(original_name.len());
    if length >= max_length {
        return -libc::ERANGE;
    }
    if output.is_null() {
        return -libc::EINVAL;
    }
    unsafe {
        ptr::copy_nonoverlapping(original_name.as_ptr(), output.cast(), length);
        output.add(length).write(0);
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_get_trash_namespace2(
    image: *mut c_void,
    id: u64,
    value: *mut RbdSnapTrashNamespace,
    size: usize,
) -> c_int {
    if size != std::mem::size_of::<RbdSnapTrashNamespace>() {
        return -libc::ERANGE;
    }
    if image.is_null() || value.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let info = match snapshot_info(handle, id) {
        Ok(info) => info,
        Err(status) => return status,
    };
    let SnapshotNamespace::Trash {
        original_name,
        original_namespace_type,
    } = info.namespace
    else {
        return -libc::EINVAL;
    };
    let original_name = match malloc_c_string(&original_name) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let Ok(original_namespace_type) = c_int::try_from(original_namespace_type) else {
        unsafe { libc::free(original_name.cast()) };
        return -libc::EIO;
    };
    unsafe {
        value.write(RbdSnapTrashNamespace {
            original_namespace_type,
            original_name,
        })
    };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_trash_namespace_cleanup(
    value: *mut RbdSnapTrashNamespace,
    size: usize,
) -> c_int {
    if size != std::mem::size_of::<RbdSnapTrashNamespace>() {
        return -libc::ERANGE;
    }
    if value.is_null() {
        return -libc::EINVAL;
    }
    let value = unsafe { &mut *value };
    unsafe { libc::free(value.original_name.cast()) };
    value.original_name = ptr::null_mut();
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_get_mirror_namespace(
    image: *mut c_void,
    id: u64,
    value: *mut RbdSnapMirrorNamespace,
    size: usize,
) -> c_int {
    if size != std::mem::size_of::<RbdSnapMirrorNamespace>() {
        return -libc::ERANGE;
    }
    if image.is_null() || value.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let info = match snapshot_info(handle, id) {
        Ok(info) => info,
        Err(status) => return status,
    };
    let SnapshotNamespace::Mirror {
        state,
        complete,
        peer_uuids,
        primary_mirror_uuid,
        primary_snap_id,
        last_copied_object_number,
        ..
    } = info.namespace
    else {
        return -libc::EINVAL;
    };
    let peers_len = match peer_uuids.iter().try_fold(0usize, |sum, peer| {
        sum.checked_add(peer.len().saturating_add(1))
    }) {
        Some(len) => len,
        None => return -libc::EOVERFLOW,
    };
    let peers: *mut c_char = if peers_len == 0 {
        ptr::null_mut()
    } else {
        let p = unsafe { libc::malloc(peers_len) }.cast::<u8>();
        if p.is_null() {
            return -libc::ENOMEM;
        }
        let mut offset = 0;
        for peer in &peer_uuids {
            let len = peer.iter().position(|b| *b == 0).unwrap_or(peer.len());
            unsafe {
                ptr::copy_nonoverlapping(peer.as_ptr(), p.add(offset), len);
                p.add(offset + len).write(0);
            }
            offset += len + 1;
        }
        p.cast()
    };
    let primary = match malloc_c_string(&primary_mirror_uuid) {
        Ok(value) => value,
        Err(status) => {
            unsafe { libc::free(peers.cast()) };
            return status;
        }
    };
    let state = c_int::from(state);
    unsafe {
        value.write(RbdSnapMirrorNamespace {
            state,
            mirror_peer_uuids_count: peer_uuids.len(),
            mirror_peer_uuids: peers,
            complete,
            primary_mirror_uuid: primary,
            primary_snap_id,
            last_copied_object_number,
        })
    };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_mirror_namespace_cleanup(
    value: *mut RbdSnapMirrorNamespace,
    size: usize,
) -> c_int {
    if size != std::mem::size_of::<RbdSnapMirrorNamespace>() {
        return -libc::ERANGE;
    }
    if value.is_null() {
        return -libc::EINVAL;
    }
    let value = unsafe { &mut *value };
    unsafe {
        libc::free(value.primary_mirror_uuid.cast());
        libc::free(value.mirror_peer_uuids.cast());
    }
    value.primary_mirror_uuid = ptr::null_mut();
    value.mirror_peer_uuids = ptr::null_mut();
    value.mirror_peer_uuids_count = 0;
    0
}

/// Resolve one user snapshot name to its ID.
/// # Safety
/// `image` is live, `name` is NUL-terminated and `id` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_get_id(
    image: *mut c_void,
    name: *const c_char,
    id: *mut u64,
) -> c_int {
    if image.is_null() || name.is_null() || id.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let entries = match snapshots(handle) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    let requested = unsafe { CStr::from_ptr(name) }.to_bytes();
    if let Some(entry) = entries.iter().find(|entry| entry.name == requested) {
        unsafe { id.write(entry.id) };
        0
    } else {
        unsafe { id.write(u64::MAX - 1) };
        -libc::ENOENT
    }
}

/// Query whether a user snapshot exists.
/// # Safety
/// `image` is live, `name` is NUL-terminated and `exists` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_exists(
    image: *mut c_void,
    name: *const c_char,
    exists: *mut bool,
) -> c_int {
    if image.is_null() || name.is_null() || exists.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let entries = match snapshots(handle) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    let requested = unsafe { CStr::from_ptr(name) }.to_bytes();
    unsafe { exists.write(entries.iter().any(|entry| entry.name == requested)) };
    0
}

/// Copy a user snapshot's name and NUL terminator into caller storage.
/// # Safety
/// `image` is live, `name_len` is writable and `name` is writable for its
/// input capacity when sufficient.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_get_name(
    image: *mut c_void,
    id: u64,
    name: *mut c_char,
    name_len: *mut usize,
) -> c_int {
    if image.is_null() || name_len.is_null() {
        return -libc::EINVAL;
    }
    let capacity = unsafe { *name_len };
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let entries = match snapshots(handle) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    let Some(entry) = entries.iter().find(|entry| entry.id == id) else {
        if capacity > 0 && !name.is_null() {
            unsafe { name.write(0) };
        }
        unsafe { name_len.write(1) };
        return -libc::ENOENT;
    };
    let Some(needed) = entry.name.len().checked_add(1) else {
        return -libc::EOVERFLOW;
    };
    if capacity < needed {
        unsafe { name_len.write(needed) };
        return -libc::ERANGE;
    }
    if name.is_null() {
        return -libc::EINVAL;
    }
    unsafe {
        ptr::copy_nonoverlapping(entry.name.as_ptr().cast(), name, entry.name.len());
        name.add(entry.name.len()).write(0);
        name_len.write(needed);
    }
    0
}

#[cfg(test)]
mod list_tests {
    use super::{SnapshotInfo, SnapshotNamespace, collect_snapshots, user_namespace};
    use rustyrbd::Versioned;

    /// The header stores the snapshot IDs of a head that carries one record of
    /// each namespace, descending.
    const IDS: [u64; 4] = [4, 3, 2, 1];

    fn namespace_of(id: u64) -> SnapshotNamespace {
        match id {
            1 => SnapshotNamespace::User,
            2 => SnapshotNamespace::Group {
                pool: -1,
                group_id: b"group".to_vec(),
                group_snapshot_id: b"group-snap".to_vec(),
            },
            3 => SnapshotNamespace::Trash {
                original_name: b"gone".to_vec(),
                original_namespace_type: 0,
            },
            _ => SnapshotNamespace::Mirror {
                state: 0,
                complete: false,
                peer_uuids: Vec::new(),
                primary_mirror_uuid: Vec::new(),
                primary_snap_id: 0,
                last_copied_object_number: 0,
                snap_seqs: Vec::new(),
            },
        }
    }

    fn observe(id: u64) -> Result<Versioned<SnapshotInfo>, i32> {
        Ok(Versioned {
            value: SnapshotInfo {
                id,
                namespace: namespace_of(id),
                name: format!("snap{id}").into_bytes(),
                image_size: 4096,
                timestamp_seconds: 0,
                timestamp_nanoseconds: 0,
                child_count: 0,
            },
            user_version: 7,
        })
    }

    fn ids(entries: &[SnapshotInfo]) -> Vec<u64> {
        entries.iter().map(|entry| entry.id).collect()
    }

    #[test]
    fn the_snapshot_list_serves_every_namespace_in_ascending_id_order() {
        let all = collect_snapshots(&IDS, 7, observe, |_| true).unwrap();
        assert_eq!(ids(&all), [1, 2, 3, 4]);
        assert_eq!(all[1].namespace, namespace_of(2), "group record kept");
        assert_eq!(all[2].namespace, namespace_of(3), "trash record kept");

        let user = collect_snapshots(&IDS, 7, observe, user_namespace).unwrap();
        assert_eq!(ids(&user), [1]);
    }

    #[test]
    fn a_header_change_between_the_id_vector_and_a_record_is_retried() {
        assert_eq!(
            collect_snapshots(&IDS, 8, observe, |_| true),
            Err(-libc::EAGAIN)
        );
    }
}
