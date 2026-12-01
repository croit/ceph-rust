// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C group-snapshot metadata and coordinated member operations.

use super::wire::{dec, dec_i64, dec_u32, dec_u64, enc};
use super::{clear_output, context_errno, open_contexts, read_errno};
use crate::rados_context::RadosContextPair;
#[cfg(feature = "experimental-write")]
use rustyrados::diag;
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr,
};

/// The pinned `librbd_progress_fn_t`: `(offset, total, arg)`.
#[cfg(feature = "experimental-write")]
type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

const GROUP_DIRECTORY: &CStr = c"rbd_group_directory";
const GROUP_HEADER_PREFIX: &CStr = c"rbd_group_header.";
const IMAGE_DIRECTORY: &CStr = c"rbd_directory";
const MAX_RETURN: u64 = 1024;
/// Pinned Linux LP64 layout of the public `rbd_group_image_snap_info_t`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdGroupImageSnapInfo {
    pub image_name: *mut c_char,
    pub pool_id: i64,
    pub snap_id: u64,
}

/// Pinned Linux LP64 layout of the public `rbd_group_snap_info_t` (v1).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdGroupSnapInfo {
    pub name: *mut c_char,
    pub state: c_int,
}

/// Pinned Linux LP64 layout of the public `rbd_group_snap_info2_t` (v2).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdGroupSnapInfo2 {
    pub id: *mut c_char,
    pub name: *mut c_char,
    pub image_snap_name: *mut c_char,
    pub state: c_int,
    pub namespace_type: c_int,
    pub image_snaps_count: usize,
    pub image_snaps: *mut RbdGroupImageSnapInfo,
}

/// Read a pinned `ENCODE_START(1, 1)` versioned-struct header and return its
/// exact body. The body length and compatibility byte are enforced so a
/// malformed reply cannot consume bytes from the following envelope.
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

/// Encode a `GroupSnapshot` (pinned version 1) with its `ENCODE_START` header,
/// and each member `ImageSnapshotSpec` with its own header.
fn enc_group_snap(record: &GroupSnapRecord, out: &mut Vec<u8>) -> Result<(), c_int> {
    out.push(1); // struct_v
    out.push(1); // struct_compat
    let snap_len_pos = out.len();
    out.extend_from_slice(&0u32.to_le_bytes()); // struct_len (patched below)
    let body_start = out.len();
    enc(&record.id, out)?;
    enc(&record.name, out)?;
    out.push(record.state);
    out.extend_from_slice(&(record.snaps.len() as u32).to_le_bytes());
    for snap in &record.snaps {
        out.push(1); // struct_v
        out.push(1); // struct_compat
        let spec_len_pos = out.len();
        out.extend_from_slice(&0u32.to_le_bytes()); // struct_len (patched below)
        let spec_body_start = out.len();
        out.extend_from_slice(&snap.pool.to_le_bytes());
        enc(&snap.image_id, out)?;
        out.extend_from_slice(&snap.snap_id.to_le_bytes());
        let spec_len = (out.len() - spec_body_start) as u32;
        out[spec_len_pos..spec_len_pos + 4].copy_from_slice(&spec_len.to_le_bytes());
    }
    let body_len = (out.len() - body_start) as u32;
    out[snap_len_pos..snap_len_pos + 4].copy_from_slice(&body_len.to_le_bytes());
    Ok(())
}

/// One member-image snapshot reference inside a group snapshot.
#[derive(Clone, Debug)]
pub(super) struct ImageSnapSpec {
    pool: i64,
    image_id: Vec<u8>,
    snap_id: u64,
}

/// One decoded `GroupSnapshot` record.
#[derive(Clone, Debug)]
pub(super) struct GroupSnapRecord {
    pub(super) id: Vec<u8>,
    pub(super) name: Vec<u8>,
    pub(super) state: u8,
    pub(super) snaps: Vec<ImageSnapSpec>,
}

/// Decode a `GroupSnapshot` vector reply. Each record and each member spec is
/// a versioned struct with a pinned `ENCODE_START` header.
fn dec_group_snap_records(input: &mut &[u8]) -> Result<Vec<GroupSnapRecord>, c_int> {
    let count = dec_u32(input)? as usize;
    if count > input.len() / 19 {
        return Err(-libc::EIO);
    }
    let mut records = Vec::new();
    records
        .try_reserve_exact(count)
        .map_err(|_| -libc::ENOMEM)?;
    for _ in 0..count {
        let mut body = dec_versioned_body(input, 1)?;
        let id = dec(&mut body)?;
        let name = dec(&mut body)?;
        let Some(&state) = body.first() else {
            return Err(-libc::EIO);
        };
        body = &body[1..];
        let snap_count = dec_u32(&mut body)? as usize;
        if snap_count > body.len() / 26 {
            return Err(-libc::EIO);
        }
        let mut snaps = Vec::new();
        snaps
            .try_reserve_exact(snap_count)
            .map_err(|_| -libc::ENOMEM)?;
        for _ in 0..snap_count {
            let mut spec = dec_versioned_body(&mut body, 1)?;
            let pool = dec_i64(&mut spec)?;
            let image_id = dec(&mut spec)?;
            let snap_id = dec_u64(&mut spec)?;
            if !spec.is_empty() {
                return Err(-libc::EIO);
            }
            snaps.push(ImageSnapSpec {
                pool,
                image_id,
                snap_id,
            });
        }
        if !body.is_empty() {
            return Err(-libc::EIO);
        }
        records.push(GroupSnapRecord {
            id,
            name,
            state,
            snaps,
        });
    }
    Ok(records)
}

/// Read the group ID for a group name from the group directory object.
fn group_id(contexts: &RadosContextPair, group_name: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut input = Vec::new();
    enc(group_name, &mut input)?;
    let reply = contexts
        .read_class_object_in(GROUP_DIRECTORY, c"rbd", c"dir_get_id", &input)
        .map_err(read_errno)?;
    let mut rest = reply.as_slice();
    let id = dec(&mut rest)?;
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(id)
}

/// List the group's snapshots from the group header object.
pub(super) fn list_group_snaps(
    contexts: &RadosContextPair,
    group_id: &[u8],
) -> Result<Vec<GroupSnapRecord>, c_int> {
    let mut object = GROUP_HEADER_PREFIX.to_bytes().to_vec();
    object.extend_from_slice(group_id);
    let object = CString::new(object).map_err(|_| -libc::EINVAL)?;
    let mut records = Vec::new();
    let mut start_after = GroupSnapRecord {
        id: Vec::new(),
        name: Vec::new(),
        state: 0,
        snaps: Vec::new(),
    };
    loop {
        let mut input = Vec::new();
        enc_group_snap(&start_after, &mut input)?;
        input.extend_from_slice(&MAX_RETURN.to_le_bytes());
        let reply = contexts
            .read_class_object_in(&object, c"rbd", c"group_snap_list", &input)
            .map_err(read_errno)?;
        let mut rest = reply.as_slice();
        let page = dec_group_snap_records(&mut rest).map_err(|_| -libc::EBADMSG)?;
        let page_len = page.len();
        if page.is_empty() {
            break;
        }
        let next = page.last().expect("non-empty page").clone();
        if page_len >= MAX_RETURN as usize && next.id <= start_after.id {
            return Err(-libc::EBADMSG);
        }
        records.extend(page);
        if page_len < MAX_RETURN as usize {
            break;
        }
        start_after = next;
    }
    Ok(records)
}

/// Public list ordering is a separate phase: other internal callers need
/// record lookup without introducing order-query failures or extra I/O.
fn list_group_snaps_sorted(
    contexts: &RadosContextPair,
    group_id: &[u8],
) -> Result<Vec<GroupSnapRecord>, c_int> {
    let object = CString::new([GROUP_HEADER_PREFIX.to_bytes(), group_id].concat())
        .map_err(|_| -libc::EINVAL)?;
    let mut orders = std::collections::BTreeMap::new();
    let mut start = Vec::new();
    loop {
        let mut input = Vec::new();
        enc(&start, &mut input)?;
        input.extend_from_slice(&MAX_RETURN.to_le_bytes());
        let reply = match contexts.read_class_object_in(
            &object,
            c"rbd",
            c"group_snap_list_order",
            &input,
        ) {
            Ok(reply) => reply,
            Err(error) => {
                let status = read_errno(error);
                if status == -libc::EOPNOTSUPP {
                    break;
                }
                return Err(status);
            }
        };
        let mut rest = reply.as_slice();
        let count = dec_u32(&mut rest).map_err(|_| -libc::EBADMSG)?;
        let mut page = std::collections::BTreeMap::new();
        for _ in 0..count {
            let id = dec(&mut rest).map_err(|_| -libc::EBADMSG)?;
            let order = dec_u64(&mut rest).map_err(|_| -libc::EBADMSG)?;
            page.insert(id, order);
        }
        if let Some((last, _)) = page.last_key_value() {
            if last <= &start {
                return Err(-libc::EBADMSG);
            }
            start = last.clone();
        }
        orders.extend(page);
        if u64::from(count) < MAX_RETURN {
            break;
        }
    }
    let mut records = list_group_snaps(contexts, group_id)?;
    if records.iter().all(|record| orders.contains_key(&record.id)) {
        records.sort_unstable_by_key(|record| orders[&record.id]);
    }
    Ok(records)
}

fn member_snapshot_name(pool: i64, group: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let mut name = format!(".group.{pool:x}_").into_bytes();
    name.extend_from_slice(group);
    name.push(b'_');
    name.extend_from_slice(snapshot);
    name
}

/// One built member-image snapshot with an owned name.
struct BuiltImageSnap {
    name: CString,
    pool_id: i64,
    snap_id: u64,
}

/// One built v2 group-snapshot record with owned strings.
struct BuiltV2 {
    id: CString,
    name: CString,
    image_snap_name: CString,
    state: c_int,
    namespace_type: c_int,
    image_snaps: Vec<BuiltImageSnap>,
}

/// Resolve each member image name in its own pool and build one v2 record.
fn build_v2(
    contexts: &RadosContextPair,
    group_pool: i64,
    group_id: &[u8],
    record: &GroupSnapRecord,
) -> Result<BuiltV2, c_int> {
    let id = CString::new(record.id.as_slice()).map_err(|_| -libc::EINVAL)?;
    let name = CString::new(record.name.as_slice()).map_err(|_| -libc::EINVAL)?;
    let mut image_snaps = Vec::with_capacity(record.snaps.len());
    for snap in &record.snaps {
        let member = contexts
            .for_pool_namespace(snap.pool, contexts.metadata_location().1)
            .map_err(context_errno)?;
        let mut input = Vec::new();
        enc(&snap.image_id, &mut input)?;
        let reply = member
            .read_class_object_in(IMAGE_DIRECTORY, c"rbd", c"dir_get_name", &input)
            .map_err(read_errno)?;
        let mut rest = reply.as_slice();
        let member_name = dec(&mut rest)?;
        let member_name = CString::new(member_name).map_err(|_| -libc::EINVAL)?;
        image_snaps.push(BuiltImageSnap {
            name: member_name,
            pool_id: snap.pool,
            snap_id: snap.snap_id,
        });
    }
    let image_snap_name = if image_snaps.is_empty() {
        CString::new("").unwrap()
    } else {
        CString::new(member_snapshot_name(group_pool, group_id, &record.id))
            .map_err(|_| -libc::EINVAL)?
    };
    Ok(BuiltV2 {
        id,
        name,
        image_snap_name,
        state: record.state as c_int,
        namespace_type: 0,
        image_snaps,
    })
}

/// Write one built v2 record into a caller slot, transferring ownership.
fn fill_v2(slot: *mut RbdGroupSnapInfo2, built: BuiltV2) {
    let BuiltV2 {
        id,
        name,
        image_snap_name,
        state,
        namespace_type,
        image_snaps,
    } = built;
    let slots: Box<[RbdGroupImageSnapInfo]> = image_snaps
        .into_iter()
        .map(|snap| RbdGroupImageSnapInfo {
            image_name: snap.name.into_raw(),
            pool_id: snap.pool_id,
            snap_id: snap.snap_id,
        })
        .collect();
    let count = slots.len();
    let image_snaps = if slots.is_empty() {
        ptr::null_mut()
    } else {
        Box::into_raw(slots).cast::<RbdGroupImageSnapInfo>()
    };
    unsafe {
        (*slot).id = id.into_raw();
        (*slot).name = name.into_raw();
        (*slot).image_snap_name = image_snap_name.into_raw();
        (*slot).state = state;
        (*slot).namespace_type = namespace_type;
        (*slot).image_snaps_count = count;
        (*slot).image_snaps = image_snaps;
    }
}

/// List the group's snapshots (v1 info).
///
/// # Safety
/// `group` is a live ioctx; `group_name` is NUL-terminated; when
/// `group_snap_info_size` matches the pinned size, `snaps` is writable for
/// `*snaps_size` slots and `snaps_size` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_snap_list(
    group: *mut c_void,
    group_name: *const c_char,
    snaps: *mut RbdGroupSnapInfo,
    group_snap_info_size: usize,
    snaps_size: *mut usize,
) -> c_int {
    if group.is_null() || group_name.is_null() || snaps_size.is_null() {
        return -libc::EINVAL;
    }
    if group_snap_info_size != std::mem::size_of::<RbdGroupSnapInfo>() {
        unsafe { *snaps_size = 0 };
        return -libc::ERANGE;
    }
    let capacity = unsafe { *snaps_size };
    if !snaps.is_null()
        && let Err(status) = unsafe { clear_output(snaps, capacity) }
    {
        return status;
    }
    let name_bytes = unsafe { CStr::from_ptr(group_name) }.to_bytes();
    let contexts = match open_contexts(group) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let id = match group_id(&contexts, name_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let records = match list_group_snaps_sorted(&contexts, &id) {
        Ok(records) => records,
        Err(status) => return status,
    };
    let mut built = Vec::with_capacity(records.len());
    for record in &records {
        match build_v2(&contexts, contexts.metadata_location().0, &id, record) {
            Ok(value) => built.push(value),
            Err(status) => return status,
        }
    }
    let count = built.len();
    if capacity < count {
        unsafe { *snaps_size = count };
        return -libc::ERANGE;
    }
    if snaps.is_null() && count != 0 {
        return -libc::EINVAL;
    }
    for (slot, value) in built.into_iter().enumerate() {
        unsafe {
            (*snaps.add(slot)).name = value.name.into_raw();
            (*snaps.add(slot)).state = value.state;
        }
    }
    unsafe { *snaps_size = count };
    c_int::try_from(count).unwrap_or(-libc::EOVERFLOW)
}

/// List the group's snapshots (v2 info).
///
/// # Safety
/// `group` is a live ioctx; `group_name` is NUL-terminated; `snaps` is writable
/// for `*snaps_size` slots and `snaps_size` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_snap_list2(
    group: *mut c_void,
    group_name: *const c_char,
    snaps: *mut RbdGroupSnapInfo2,
    snaps_size: *mut usize,
) -> c_int {
    if group.is_null() || group_name.is_null() || snaps_size.is_null() {
        return -libc::EINVAL;
    }
    let capacity = unsafe { *snaps_size };
    if !snaps.is_null()
        && let Err(status) = unsafe { clear_output(snaps, capacity) }
    {
        return status;
    }
    let name_bytes = unsafe { CStr::from_ptr(group_name) }.to_bytes();
    let contexts = match open_contexts(group) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let group_pool = contexts.metadata_location().0;
    let id = match group_id(&contexts, name_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let records = match list_group_snaps_sorted(&contexts, &id) {
        Ok(records) => records,
        Err(status) => return status,
    };
    let mut built = Vec::with_capacity(records.len());
    for record in &records {
        let value = match build_v2(&contexts, group_pool, &id, record) {
            Ok(value) => value,
            Err(status) => return status,
        };
        built.push(value);
    }
    let count = records.len();
    if unsafe { *snaps_size } < count {
        unsafe { *snaps_size = count };
        return -libc::ERANGE;
    }
    if snaps.is_null() && !records.is_empty() {
        return -libc::EINVAL;
    }
    for (slot, value) in built.into_iter().enumerate() {
        let target = unsafe { snaps.add(slot) };
        fill_v2(target, value);
    }
    unsafe { *snaps_size = count };
    0
}

/// Free the strings allocated by `rbd_group_snap_list`.
///
/// # Safety
/// `snaps` is a live array of `len` slots from `rbd_group_snap_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_snap_list_cleanup(
    snaps: *mut RbdGroupSnapInfo,
    group_snap_info_size: usize,
    len: usize,
) -> c_int {
    if group_snap_info_size != std::mem::size_of::<RbdGroupSnapInfo>() {
        return -libc::ERANGE;
    }
    if snaps.is_null() {
        return 0;
    }
    for slot in 0..len {
        let target = unsafe { snaps.add(slot) };
        unsafe {
            if !(*target).name.is_null() {
                let _ = CString::from_raw((*target).name);
            }
        }
    }
    0
}

/// Free the strings allocated by `rbd_group_snap_list2`.
///
/// # Safety
/// `snaps` is a live array of `len` slots from `rbd_group_snap_list2`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_snap_list2_cleanup(snaps: *mut RbdGroupSnapInfo2, len: usize) {
    if snaps.is_null() {
        return;
    }
    for slot in 0..len {
        unsafe { rbd_group_snap_get_info_cleanup(snaps.add(slot)) };
    }
}

/// Read one group snapshot's v2 info by name.
///
/// # Safety
/// `group` is a live ioctx; `group_name` and `snap_name` are NUL-terminated;
/// `group_snap` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_snap_get_info(
    group: *mut c_void,
    group_name: *const c_char,
    snap_name: *const c_char,
    group_snap: *mut RbdGroupSnapInfo2,
) -> c_int {
    if group.is_null() || group_name.is_null() || snap_name.is_null() || group_snap.is_null() {
        return -libc::EINVAL;
    }
    unsafe {
        group_snap.write(std::mem::zeroed::<RbdGroupSnapInfo2>());
    }
    let name_bytes = unsafe { CStr::from_ptr(group_name) }.to_bytes();
    let snap_bytes = unsafe { CStr::from_ptr(snap_name) }.to_bytes();
    let contexts = match open_contexts(group) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let group_pool = contexts.metadata_location().0;
    let id = match group_id(&contexts, name_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let records = match list_group_snaps(&contexts, &id) {
        Ok(records) => records,
        Err(status) => return status,
    };
    let Some(record) = records
        .iter()
        .find(|record| record.name.as_slice() == snap_bytes)
    else {
        return -libc::ENOENT;
    };
    let built = match build_v2(&contexts, group_pool, &id, record) {
        Ok(built) => built,
        Err(status) => return status,
    };
    fill_v2(group_snap, built);
    0
}

/// Free the strings allocated by `rbd_group_snap_get_info`.
///
/// # Safety
/// `group_snap` is a live slot from `rbd_group_snap_get_info` or
/// `rbd_group_snap_list2`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_snap_get_info_cleanup(group_snap: *mut RbdGroupSnapInfo2) {
    if group_snap.is_null() {
        return;
    }
    let slot = unsafe { &*group_snap };
    let count = slot.image_snaps_count;
    if !slot.image_snaps.is_null() {
        for index in 0..count {
            let target = unsafe { slot.image_snaps.add(index) };
            unsafe {
                if !(*target).image_name.is_null() {
                    let _ = CString::from_raw((*target).image_name);
                }
            }
        }
        unsafe {
            drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                slot.image_snaps,
                count,
            )));
        }
    }
    unsafe {
        if !slot.id.is_null() {
            let _ = CString::from_raw(slot.id);
        }
        if !slot.name.is_null() {
            let _ = CString::from_raw(slot.name);
        }
        if !slot.image_snap_name.is_null() {
            let _ = CString::from_raw(slot.image_snap_name);
        }
    }
}

/// Rename one of the group's snapshots (a pure group-record operation).
/// # Safety
/// `group` is a live ioctx; the names are NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_snap_rename(
    group: *mut c_void,
    group_name: *const c_char,
    old_snap_name: *const c_char,
    new_snap_name: *const c_char,
) -> c_int {
    if group_name.is_null() || old_snap_name.is_null() || new_snap_name.is_null() {
        return -libc::EINVAL;
    }
    let name_bytes = unsafe { CStr::from_ptr(group_name) }.to_bytes();
    let old_bytes = unsafe { CStr::from_ptr(old_snap_name) }.to_bytes();
    let new_bytes = unsafe { CStr::from_ptr(new_snap_name) }.to_bytes();
    if name_bytes.is_empty() || old_bytes.is_empty() || new_bytes.is_empty() {
        return -libc::EINVAL;
    }
    if old_bytes == new_bytes {
        return -libc::EEXIST;
    }
    if group.is_null() {
        return -libc::EINVAL;
    }
    let mut contexts = match open_contexts(group) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let id = match group_id(&contexts, name_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let records = match list_group_snaps(&contexts, &id) {
        Ok(records) => records,
        Err(status) => return status,
    };
    let mut record = records
        .into_iter()
        .find(|snap| snap.name.as_slice() == old_bytes);
    let Some(record) = record.as_mut() else {
        return -libc::ENOENT;
    };
    record.name = new_bytes.to_vec();
    let mut object = GROUP_HEADER_PREFIX.to_bytes().to_vec();
    object.extend_from_slice(&id);
    let object = match CString::new(object) {
        Ok(object) => object,
        Err(_) => return -libc::EINVAL,
    };
    let mut input = Vec::new();
    if let Err(status) = enc_group_snap(record, &mut input) {
        return status;
    }
    contexts.class_write_object(&object, c"group_snap_set", &input)
}

/// Remove one of the group's snapshots and its member-image snapshots.
/// # Safety
/// `group` is a live ioctx; the names are NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_snap_remove(
    group: *mut c_void,
    group_name: *const c_char,
    snap_name: *const c_char,
) -> c_int {
    if group.is_null() || group_name.is_null() || snap_name.is_null() {
        return -libc::EINVAL;
    }
    let group_name = unsafe { CStr::from_ptr(group_name) }.to_bytes();
    let snap_name = unsafe { CStr::from_ptr(snap_name) }.to_bytes();
    if group_name.is_empty() || snap_name.is_empty() {
        return -libc::EINVAL;
    }

    let mut contexts = match open_contexts(group) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let id = match group_id(&contexts, group_name) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let records = match list_group_snaps(&contexts, &id) {
        Ok(records) => records,
        Err(status) => return status,
    };
    let Some(record) = records.into_iter().find(|record| record.name == snap_name) else {
        return -libc::ENOENT;
    };
    remove_group_snapshot(&mut contexts, &id, &record)
}

/// Remove one resolved group-snapshot record and its member-image snapshots,
/// then the record itself. The caller resolved the record (by name or by ID);
/// every member is opened before any mutation and the record survives every
/// member failure for inspection and retry. Shared by `rbd_group_snap_remove`
/// and `rbd_group_remove`.
#[cfg(feature = "experimental-write")]
pub(super) fn remove_group_snapshot(
    contexts: &mut RadosContextPair,
    id: &[u8],
    record: &GroupSnapRecord,
) -> c_int {
    let namespace = rustyrbd::SnapshotNamespace::Group {
        pool: contexts.metadata_location().0,
        group_id: id.to_vec(),
        group_snapshot_id: record.id.clone(),
    };
    // Open ALL recorded members before mutating any. GroupImageSpec carries
    // pool/id only; the pinned lifecycle inherits the group's image namespace.
    // Owned handles synchronously retire their watches on every error path.
    let mut pairs = Vec::with_capacity(record.snaps.len());
    for member in &record.snaps {
        let writer_contexts =
            match contexts.for_pool_namespace(member.pool, contexts.metadata_location().1) {
                Ok(contexts) => contexts,
                Err(error) => return context_errno(error),
            };
        let reader_contexts = match writer_contexts.duplicate_metadata_pair() {
            Ok(contexts) => contexts,
            Err(error) => return context_errno(error),
        };
        pairs.push((writer_contexts, reader_contexts));
    }
    let mut members = Vec::with_capacity(record.snaps.len());
    let mut open_error = 0;
    for ((writer_contexts, reader_contexts), member) in pairs.into_iter().zip(&record.snaps) {
        match super::write::open_with_pairs(
            writer_contexts,
            Some(reader_contexts),
            &member.image_id,
            None,
            true,
        ) {
            Ok(handle) => members.push(handle),
            Err(status) => open_error = status,
        }
    }
    if open_error != 0 {
        return open_error;
    }
    // INCOMPLETE records are removable too. Submit every member before
    // waiting for any, then select the last negative in RECORD order.
    let result = std::thread::scope(|scope| {
        let mut jobs = Vec::with_capacity(members.len());
        for member in &members {
            let Some(writer) = &member.writer else {
                jobs.push(Err(-libc::EROFS));
                continue;
            };
            let writer = std::sync::Arc::clone(writer);
            let activity = std::sync::Arc::clone(&member.activity);
            let namespace = namespace.clone();
            let job = std::thread::Builder::new()
                .name("rustyrbd-group-remove".into())
                .spawn_scoped(scope, move || {
                    let turn = activity.reserve_write()?;
                    turn.wait_turn();
                    let snapshot = {
                        let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
                        writer.snapshot_in_namespace(&namespace)?
                    };
                    let Some(snapshot) = snapshot else {
                        return Ok(None);
                    };
                    crate::FlatImageWriter::commit_remove_snapshot_in_namespace(
                        &writer,
                        snapshot.id,
                        &namespace,
                    )
                    .map(Some)
                })
                .map_err(|error| {
                    diag!("WARNING RBD group member removal could not start ({error})");
                    -error.raw_os_error().unwrap_or(libc::EIO)
                });
            jobs.push(job);
        }
        let mut result = 0;
        for (job, member) in jobs.into_iter().zip(&members) {
            let status = match job {
                Err(status) => status,
                Ok(job) => match job.join() {
                    Ok(Ok(None)) => 0,
                    Ok(Ok(Some(committed))) => {
                        committed.finish(|| member.notify_committed_update())
                    }
                    Ok(Err(status)) => status,
                    Err(_) => {
                        diag!("WARNING RBD group member removal worker panicked");
                        -libc::EIO
                    }
                },
            };
            if status < 0 && status != -libc::ENOENT {
                result = status;
            }
        }
        result
    });
    if result != 0 {
        return result;
    }
    // Retain the group record on every member failure for inspection/retry.
    // An empty group reaches the same record-removal boundary naturally.
    let mut header = GROUP_HEADER_PREFIX.to_bytes().to_vec();
    header.extend_from_slice(id);
    let header = match CString::new(header) {
        Ok(header) => header,
        Err(_) => return -libc::EINVAL,
    };
    let mut input = Vec::new();
    if let Err(status) = enc(&record.id, &mut input) {
        return status;
    }
    contexts.class_write_object(&header, c"group_snap_remove", &input)
}

#[cfg(feature = "experimental-write")]
fn group_header(id: &[u8]) -> Result<CString, c_int> {
    CString::new([GROUP_HEADER_PREFIX.to_bytes(), id].concat()).map_err(|_| -libc::EINVAL)
}

#[cfg(feature = "experimental-write")]
fn store_record(contexts: &mut RadosContextPair, header: &CStr, record: &GroupSnapRecord) -> c_int {
    let mut input = Vec::new();
    if let Err(status) = enc_group_snap(record, &mut input) {
        return status;
    }
    contexts.class_write_object(header, c"group_snap_set", &input)
}

#[cfg(feature = "experimental-write")]
fn remove_record(contexts: &mut RadosContextPair, header: &CStr, id: &[u8]) -> c_int {
    let mut input = Vec::new();
    if let Err(status) = enc(id, &mut input) {
        return status;
    }
    contexts.class_write_object(header, c"group_snap_remove", &input)
}

#[cfg(feature = "experimental-write")]
enum GroupOpenError {
    Context(c_int),
    Image(c_int),
}

#[cfg(feature = "experimental-write")]
#[derive(Clone)]
enum MemberMutation {
    Create(Vec<u8>, rustyrbd::SnapshotNamespace),
    Remove(rustyrbd::SnapshotNamespace),
    Rollback(rustyrbd::SnapshotNamespace, Progress, usize),
}

/// Temporary handles retain their GENERAL exclusions through unquiesce and
/// actual image shutdown. No worker ever borrows a raw ImageHandle pointer.
#[cfg(feature = "experimental-write")]
#[derive(Default)]
struct GroupImages {
    images: Vec<super::ImageHandle>,
    blocked: Vec<Option<crate::rados_context::RequestBlock>>,
    quiesce: Vec<crate::rados_context::QuiesceRequestTransport>,
}

#[cfg(feature = "experimental-write")]
impl GroupImages {
    fn open(
        contexts: &RadosContextPair,
        members: &[ImageSnapSpec],
    ) -> Result<Self, GroupOpenError> {
        let mut pairs = Vec::with_capacity(members.len());
        for member in members {
            let writer = contexts
                .for_pool_namespace(member.pool, contexts.metadata_location().1)
                .map_err(|error| GroupOpenError::Context(context_errno(error)))?;
            let reader = writer
                .duplicate_metadata_pair()
                .map_err(|error| GroupOpenError::Context(context_errno(error)))?;
            pairs.push((writer, reader));
        }
        let mut result = Self::default();
        let mut error = 0;
        // Attempt every open before selecting the last failure; no mutation
        // occurs before this entire phase has completed successfully.
        for ((writer, reader), member) in pairs.into_iter().zip(members) {
            match super::write::open_with_pairs(writer, Some(reader), &member.image_id, None, true)
            {
                Ok(image) => result.images.push(*image),
                Err(status) => error = status,
            }
        }
        if error != 0 {
            Err(GroupOpenError::Image(error))
        } else {
            Ok(result)
        }
    }

    fn quiesce_all(&mut self) -> c_int {
        std::thread::scope(|scope| {
            let mut jobs = Vec::with_capacity(self.images.len());
            for image in &self.images {
                let Some(writer) = &image.writer else {
                    jobs.push(Err(-libc::EROFS));
                    continue;
                };
                let writer = std::sync::Arc::clone(writer);
                jobs.push(
                    std::thread::Builder::new()
                        .name("rustyrbd-group-quiesce".into())
                        .spawn_scoped(scope, move || {
                            let mut request = writer
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .group_quiesce_request_transport()?;
                            // The writer mutex is gone before application callbacks.
                            let status = request.quiesce(|_, _| {});
                            Ok::<_, c_int>((request, status))
                        })
                        .map_err(|error| -error.raw_os_error().unwrap_or(libc::EIO)),
                );
            }
            let mut result = 0;
            for job in jobs {
                let status = match job {
                    Err(status) => status,
                    Ok(job) => match job.join() {
                        Ok(Ok((request, status))) => {
                            self.quiesce.push(request);
                            status
                        }
                        Ok(Err(status)) => status,
                        Err(_) => {
                            diag!("WARNING RBD group quiesce worker panicked");
                            -libc::EIO
                        }
                    },
                };
                if status < 0 {
                    result = status;
                }
            }
            result
        })
    }

    fn unquiesce_all(&mut self) {
        std::thread::scope(|scope| {
            let mut jobs = Vec::with_capacity(self.quiesce.len());
            for request in self.quiesce.drain(..) {
                // Request Drop sends the paired UNQUIESCE and waits. All
                // workers are submitted before any completion is joined.
                match std::thread::Builder::new()
                    .name("rustyrbd-group-unquiesce".into())
                    .spawn_scoped(scope, move || drop(request))
                {
                    Ok(job) => jobs.push(job),
                    Err(error) => {
                        // The rejected closure drops its owned sender here;
                        // its cleanup still runs with all image handles alive.
                        diag!("WARNING RBD group unquiesce worker could not start ({error})");
                    }
                }
            }
            for job in jobs {
                if job.join().is_err() {
                    diag!("WARNING RBD group unquiesce worker panicked");
                }
            }
        });
    }

    fn acquire_all(&mut self) -> c_int {
        for image in &self.images {
            let Some(writer) = &image.writer else {
                return -libc::EROFS;
            };
            match writer
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .block_group_requests()
            {
                Ok(block) => self.blocked.push(block),
                Err(status) => return status,
            }
        }
        // Submit all FULL acquisitions through the existing recovery engine.
        // No public manual-acquire policy is installed by this coordinator.
        let pending: Vec<_> = self
            .images
            .iter()
            .zip(&self.blocked)
            .map(|(image, block)| {
                if block.is_some() {
                    image.activity.submit_managed_acquire().map(Some)
                } else {
                    Ok(None)
                }
            })
            .collect();
        let mut result = 0;
        for completion in pending {
            let status = match completion {
                Ok(Some(completion)) => completion.wait(),
                Ok(None) => 0,
                Err(status) => status,
            };
            if status < 0 {
                result = status;
            }
        }
        result
    }

    fn mutate_all(&self, mutation: MemberMutation) -> c_int {
        let ignore_missing = !matches!(mutation, MemberMutation::Create(..));
        std::thread::scope(|scope| {
            let mut jobs = Vec::with_capacity(self.images.len());
            for image in &self.images {
                let Some(writer) = &image.writer else {
                    jobs.push(Err(-libc::EROFS));
                    continue;
                };
                let publisher = match image.owned_update_publisher() {
                    Ok(publisher) => publisher,
                    Err(status) => {
                        jobs.push(Err(status));
                        continue;
                    }
                };
                let writer = std::sync::Arc::clone(writer);
                let activity = std::sync::Arc::clone(&image.activity);
                let mutation = mutation.clone();
                jobs.push(
                    std::thread::Builder::new()
                        .name("rustyrbd-group-mutation".into())
                        .spawn_scoped(scope, move || {
                            let turn = activity.reserve_write()?;
                            turn.wait_turn();
                            let committed = match mutation {
                                MemberMutation::Create(name, namespace) => writer
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .commit_create_snapshot_in_namespace(&name, &namespace)?,
                                MemberMutation::Remove(namespace) => {
                                    let snapshot = writer
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .snapshot_in_namespace(&namespace)?;
                                    let Some(snapshot) = snapshot else {
                                        return Ok::<_, c_int>(());
                                    };
                                    crate::FlatImageWriter::commit_remove_snapshot_in_namespace(
                                        &writer,
                                        snapshot.id,
                                        &namespace,
                                    )?
                                }
                                MemberMutation::Rollback(namespace, callback, data) => {
                                    let mut writer =
                                        writer.lock().unwrap_or_else(|p| p.into_inner());
                                    let Some(snapshot) =
                                        writer.snapshot_in_namespace(&namespace)?
                                    else {
                                        return Ok(());
                                    };
                                    writer.commit_rollback_to(&snapshot, |offset, total| {
                                        callback.map_or(0, |callback| unsafe {
                                            callback(offset, total, data as *mut c_void)
                                        })
                                    })?
                                }
                            };
                            let status = committed.finish(|| publisher.publish());
                            if status < 0 { Err(status) } else { Ok(()) }
                        })
                        .map_err(|error| -error.raw_os_error().unwrap_or(libc::EIO)),
                );
            }
            let mut result = 0;
            for job in jobs {
                let status = match job {
                    Err(status) => status,
                    Ok(job) => match job.join() {
                        Ok(Ok(())) => 0,
                        Ok(Err(status)) => status,
                        Err(_) => {
                            diag!("WARNING RBD group mutation worker panicked");
                            -libc::EIO
                        }
                    },
                };
                if status < 0 && !(ignore_missing && status == -libc::ENOENT) {
                    result = status;
                }
            }
            result
        })
    }
}

#[cfg(feature = "experimental-write")]
impl Drop for GroupImages {
    fn drop(&mut self) {
        self.unquiesce_all();
        // GENERAL exclusion remains live until actual watch/owner close.
        self.images.clear();
        self.blocked.clear();
    }
}

/// Create a group snapshot with the pinned default flags.
/// # Safety
/// `group` is a live ioctx; the names are NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_snap_create(
    group: *mut c_void,
    group_name: *const c_char,
    snap_name: *const c_char,
) -> c_int {
    unsafe { rbd_group_snap_create2(group, group_name, snap_name, 0) }
}

/// Create a group snapshot: record the group snapshot, create a snapshot on
/// every member image, and finalize the record with the created snapshot IDs.
/// # Safety
/// `group` is a live ioctx; the names are NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_snap_create2(
    group: *mut c_void,
    group_name: *const c_char,
    snap_name: *const c_char,
    flags: u32,
) -> c_int {
    if group.is_null() || group_name.is_null() || snap_name.is_null() {
        return -libc::EINVAL;
    }
    let group_name = unsafe { CStr::from_ptr(group_name) }.to_bytes();
    let snap_name = unsafe { CStr::from_ptr(snap_name) }.to_bytes();
    if group_name.is_empty() || snap_name.is_empty() {
        return -libc::EINVAL;
    }

    if !matches!(flags, 0..=2) {
        return -libc::EINVAL;
    }
    let mut contexts = match open_contexts(group) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let id = match group_id(&contexts, group_name) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let header = match group_header(&id) {
        Ok(header) => header,
        Err(status) => return status,
    };
    let members = match super::group::list_group_images(&contexts, &header) {
        Ok(members) => members,
        Err(status) => return status,
    };
    let snap_id = match crate::rados_context::random_image_id() {
        Ok(id) => id.into_bytes(),
        Err(status) => return status,
    };
    let mut record = GroupSnapRecord {
        id: snap_id,
        name: snap_name.to_vec(),
        state: 0,
        snaps: members
            .into_iter()
            .map(|member| ImageSnapSpec {
                pool: member.pool,
                image_id: member.image_id,
                snap_id: 0,
            })
            .collect(),
    };
    let status = store_record(&mut contexts, &header, &record);
    if status != 0 {
        return status;
    }
    let mut images = match GroupImages::open(&contexts, &record.snaps) {
        Ok(images) => images,
        // The pin leaves this newly persisted INCOMPLETE record on a pool-
        // context failure; a completed image-open failure removes the record.
        Err(GroupOpenError::Context(status)) => return status,
        Err(GroupOpenError::Image(status)) => {
            let cleanup = remove_record(&mut contexts, &header, &record.id);
            if cleanup < 0 {
                diag!("WARNING RBD group open record cleanup failed ({cleanup})");
            }
            return status;
        }
    };
    let namespace = rustyrbd::SnapshotNamespace::Group {
        pool: contexts.metadata_location().0,
        group_id: id.clone(),
        group_snapshot_id: record.id.clone(),
    };
    let prepared = if flags == 1 { 0 } else { images.quiesce_all() };
    if prepared < 0 {
        // The group quiesce helper retires failed cycles before returning,
        // including IGNORE: successful participants resume before acquisition.
        images.unquiesce_all();
        if flags != 2 {
            let cleanup = remove_record(&mut contexts, &header, &record.id);
            if cleanup < 0 {
                diag!("WARNING RBD group quiesce record cleanup failed ({cleanup})");
            }
            return prepared;
        }
    }
    let status = images.acquire_all();
    if status < 0 {
        images.unquiesce_all();
        let cleanup = remove_record(&mut contexts, &header, &record.id);
        if cleanup < 0 {
            diag!("WARNING RBD group acquire record cleanup failed ({cleanup})");
        }
        return status;
    }
    let name = member_snapshot_name(contexts.metadata_location().0, &id, &record.id);
    let mut status = images.mutate_all(MemberMutation::Create(name, namespace.clone()));
    if status == 0 {
        for (image, member) in images.images.iter().zip(&mut record.snaps) {
            let Some(writer) = &image.writer else {
                status = -libc::EROFS;
                break;
            };
            match writer
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .snapshot_in_namespace(&namespace)
            {
                Ok(Some(snapshot)) => member.snap_id = snapshot.id,
                Ok(None) => {
                    status = -libc::ENOENT;
                    break;
                }
                Err(error) => {
                    status = error;
                    break;
                }
            }
        }
        if status == 0 {
            record.state = 1;
            status = store_record(&mut contexts, &header, &record);
        }
    }
    // Group cleanup quiesce completion precedes any member/record removal.
    images.unquiesce_all();
    if status < 0 {
        let cleanup = images.mutate_all(MemberMutation::Remove(namespace));
        if cleanup < 0 {
            diag!("WARNING RBD group member snapshot cleanup failed ({cleanup})");
        }
        let cleanup = remove_record(&mut contexts, &header, &record.id);
        if cleanup < 0 {
            diag!("WARNING RBD group snapshot record cleanup failed ({cleanup})");
        }
    }
    status
}

/// Roll the group back to one of its snapshots, restoring every member image.
/// # Safety
/// `group` is a live ioctx; the names are NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_snap_rollback(
    group: *mut c_void,
    group_name: *const c_char,
    snap_name: *const c_char,
) -> c_int {
    unsafe {
        rbd_group_snap_rollback_with_progress(group, group_name, snap_name, None, ptr::null_mut())
    }
}

/// Roll the group back to one of its snapshots, reporting object progress.
/// # Safety
/// `group` is a live ioctx; the names are NUL-terminated; `cbdata` stays valid
/// for the progress callbacks. Different member images may invoke the callback
/// concurrently, each with its own object index/count; no group aggregation is
/// performed. Negative progress stops that member, not other submitted members.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_group_snap_rollback_with_progress(
    group: *mut c_void,
    group_name: *const c_char,
    snap_name: *const c_char,
    callback: Progress,
    data: *mut c_void,
) -> c_int {
    if group.is_null() || group_name.is_null() || snap_name.is_null() {
        return -libc::EINVAL;
    }
    let group_name = unsafe { CStr::from_ptr(group_name) }.to_bytes();
    let snap_name = unsafe { CStr::from_ptr(snap_name) }.to_bytes();
    if group_name.is_empty() || snap_name.is_empty() {
        return -libc::EINVAL;
    }

    let contexts = match open_contexts(group) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let id = match group_id(&contexts, group_name) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let header = match group_header(&id) {
        Ok(header) => header,
        Err(status) => return status,
    };
    let records = match list_group_snaps(&contexts, &id) {
        Ok(records) => records,
        Err(status) => return status,
    };
    let Some(record) = records.into_iter().find(|record| record.name == snap_name) else {
        return -libc::ENOENT;
    };
    if record.state != 1 {
        return -libc::EINVAL;
    }
    let attached = match super::group::list_group_images(&contexts, &header) {
        Ok(members) => members
            .into_iter()
            .filter(|member| member.state == 0)
            .collect::<Vec<_>>(),
        Err(status) => return status,
    };
    if attached.len() != record.snaps.len()
        || attached.iter().zip(&record.snaps).any(|(current, saved)| {
            current.pool != saved.pool || current.image_id != saved.image_id
        })
    {
        return -libc::EINVAL;
    }
    let mut images = match GroupImages::open(&contexts, &record.snaps) {
        Ok(images) => images,
        Err(GroupOpenError::Context(status) | GroupOpenError::Image(status)) => return status,
    };
    let status = images.acquire_all();
    if status < 0 {
        return status;
    }
    // Rollback has no group quiesce phase. Every member receives the same
    // borrowed progress context; callbacks may run concurrently across images.
    images.mutate_all(MemberMutation::Rollback(
        rustyrbd::SnapshotNamespace::Group {
            pool: contexts.metadata_location().0,
            group_id: id,
            group_snapshot_id: record.id,
        },
        callback,
        data as usize,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_struct_matches_the_pinned_lp64_layout() {
        assert_eq!(std::mem::size_of::<RbdGroupSnapInfo>(), 16);
        assert_eq!(std::mem::size_of::<RbdGroupSnapInfo2>(), 48);
        assert_eq!(std::mem::size_of::<RbdGroupImageSnapInfo>(), 24);
    }

    #[test]
    fn list_rejects_missing_arguments() {
        let mut size = 0usize;
        assert_eq!(
            unsafe {
                rbd_group_snap_list(
                    ptr::null_mut(),
                    c"group".as_ptr(),
                    ptr::null_mut(),
                    std::mem::size_of::<RbdGroupSnapInfo>(),
                    &mut size,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_group_snap_list2(
                    ptr::null_mut(),
                    c"group".as_ptr(),
                    ptr::null_mut(),
                    &mut size,
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn list_rejects_a_mismatched_v1_size() {
        let mut size = 4usize;
        assert_eq!(
            unsafe {
                rbd_group_snap_list(
                    ptr::dangling_mut(),
                    c"group".as_ptr(),
                    ptr::null_mut(),
                    8,
                    &mut size,
                )
            },
            -libc::ERANGE
        );
        assert_eq!(size, 0);
    }

    #[test]
    fn list_rejects_an_overflowing_capacity_before_touching_a_group() {
        let mut size = usize::MAX;
        assert_eq!(
            unsafe {
                rbd_group_snap_list(
                    ptr::dangling_mut::<c_void>(),
                    c"group".as_ptr(),
                    ptr::dangling_mut::<RbdGroupSnapInfo>(),
                    std::mem::size_of::<RbdGroupSnapInfo>(),
                    &mut size,
                )
            },
            -libc::EOVERFLOW
        );
        let mut size = usize::MAX;
        assert_eq!(
            unsafe {
                rbd_group_snap_list2(
                    ptr::dangling_mut::<c_void>(),
                    c"group".as_ptr(),
                    ptr::dangling_mut::<RbdGroupSnapInfo2>(),
                    &mut size,
                )
            },
            -libc::EOVERFLOW
        );
    }

    #[test]
    fn list_cleanup_rejects_a_mismatched_v1_size() {
        assert_eq!(
            unsafe { rbd_group_snap_list_cleanup(ptr::null_mut(), 8, 0) },
            -libc::ERANGE
        );
    }

    #[test]
    fn get_info_rejects_missing_arguments() {
        assert_eq!(
            unsafe {
                rbd_group_snap_get_info(
                    ptr::null_mut(),
                    c"group".as_ptr(),
                    c"snap".as_ptr(),
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn decodes_a_group_snapshot_with_member_images() {
        let record = GroupSnapRecord {
            id: b"s1".to_vec(),
            name: b"snap".to_vec(),
            state: 1,
            snaps: vec![ImageSnapSpec {
                pool: 5,
                image_id: b"img".to_vec(),
                snap_id: 9,
            }],
        };
        let mut input = Vec::new();
        input.extend_from_slice(&1u32.to_le_bytes()); // one record
        enc_group_snap(&record, &mut input).unwrap();
        let mut rest = input.as_slice();
        let records = dec_group_snap_records(&mut rest).unwrap();
        assert!(rest.is_empty());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id, b"s1");
        assert_eq!(records[0].name, b"snap");
        assert_eq!(records[0].state, 1);
        assert_eq!(records[0].snaps.len(), 1);
        assert_eq!(records[0].snaps[0].pool, 5);
        assert_eq!(records[0].snaps[0].image_id, b"img");
        assert_eq!(records[0].snaps[0].snap_id, 9);
    }

    #[test]
    fn group_snapshot_uses_the_pinned_one_byte_state_vector() {
        let record = GroupSnapRecord {
            id: b"s1".to_vec(),
            name: b"snap".to_vec(),
            state: 1,
            snaps: vec![ImageSnapSpec {
                pool: 5,
                image_id: b"img".to_vec(),
                snap_id: 9,
            }],
        };
        let mut encoded = Vec::new();
        enc_group_snap(&record, &mut encoded).unwrap();
        assert_eq!(
            encoded,
            vec![
                1, 1, 48, 0, 0, 0, // version, compat, body length
                2, 0, 0, 0, b's', b'1', // id
                4, 0, 0, 0, b's', b'n', b'a', b'p', // name
                1,    // state
                1, 0, 0, 0, // member count
                1, 1, 23, 0, 0, 0, // member version, compat, body length
                5, 0, 0, 0, 0, 0, 0, 0, // member pool
                3, 0, 0, 0, b'i', b'm', b'g', // member image ID
                9, 0, 0, 0, 0, 0, 0, 0, // member snapshot ID
            ]
        );
    }

    #[test]
    fn group_snapshot_decoder_rejects_unbounded_counts() {
        let count = u32::MAX.to_le_bytes();
        assert!(
            matches!(dec_group_snap_records(&mut count.as_slice()), Err(status) if status == -libc::EIO)
        );
        let record = GroupSnapRecord {
            id: Vec::new(),
            name: Vec::new(),
            state: 0,
            snaps: Vec::new(),
        };
        let mut input = 1u32.to_le_bytes().to_vec();
        enc_group_snap(&record, &mut input).unwrap();
        let count_offset = input.len() - 4;
        input[count_offset..].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(
            matches!(dec_group_snap_records(&mut input.as_slice()), Err(status) if status == -libc::EIO)
        );
    }

    #[test]
    fn group_snapshot_decoder_rejects_a_short_versioned_body() {
        let malformed = vec![1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0];
        let mut rest = malformed.as_slice();
        assert!(matches!(
            dec_group_snap_records(&mut rest),
            Err(status) if status == -libc::EIO
        ));
    }

    #[test]
    fn cleanup_frees_a_synthetic_v2_slot() {
        let slot = RbdGroupSnapInfo2 {
            id: CString::new("id").unwrap().into_raw(),
            name: CString::new("name").unwrap().into_raw(),
            image_snap_name: CString::new("").unwrap().into_raw(),
            state: 1,
            namespace_type: 0,
            image_snaps_count: 1,
            image_snaps: Box::into_raw(
                vec![RbdGroupImageSnapInfo {
                    image_name: CString::new("img").unwrap().into_raw(),
                    pool_id: 5,
                    snap_id: 9,
                }]
                .into_boxed_slice(),
            )
            .cast::<RbdGroupImageSnapInfo>(),
        };
        let mut slot = slot;
        unsafe { rbd_group_snap_get_info_cleanup(&mut slot as *mut RbdGroupSnapInfo2) };
    }

    #[test]
    fn fill_v2_publishes_a_boxed_member_array_that_cleanup_frees() {
        let built = BuiltV2 {
            id: CString::new("id").unwrap(),
            name: CString::new("name").unwrap(),
            image_snap_name: CString::new("").unwrap(),
            state: 1,
            namespace_type: 0,
            image_snaps: vec![
                BuiltImageSnap {
                    name: CString::new("img").unwrap(),
                    pool_id: 5,
                    snap_id: 9,
                },
                BuiltImageSnap {
                    name: CString::new("img2").unwrap(),
                    pool_id: 6,
                    snap_id: 10,
                },
            ],
        };
        let mut slot: RbdGroupSnapInfo2 = unsafe { std::mem::zeroed() };
        fill_v2(&mut slot, built);
        assert_eq!(slot.image_snaps_count, 2);
        assert!(!slot.image_snaps.is_null());
        unsafe { rbd_group_snap_get_info_cleanup(&mut slot) };
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn group_snap_rename_rejects_missing_arguments() {
        assert_eq!(
            unsafe {
                rbd_group_snap_rename(ptr::null_mut(), c"g".as_ptr(), c"a".as_ptr(), c"b".as_ptr())
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_group_snap_rename(ptr::null_mut(), ptr::null(), c"a".as_ptr(), c"b".as_ptr())
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_group_snap_rename(ptr::null_mut(), c"g".as_ptr(), ptr::null(), c"b".as_ptr())
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_group_snap_rename(ptr::null_mut(), c"g".as_ptr(), c"a".as_ptr(), ptr::null())
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_group_snap_rename(ptr::null_mut(), c"".as_ptr(), c"a".as_ptr(), c"b".as_ptr())
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_group_snap_rename(ptr::null_mut(), c"g".as_ptr(), c"".as_ptr(), c"b".as_ptr())
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_group_snap_rename(ptr::null_mut(), c"g".as_ptr(), c"a".as_ptr(), c"".as_ptr())
            },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn group_snap_remove_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_group_snap_remove(ptr::null_mut(), c"g".as_ptr(), c"s".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_snap_remove(ptr::null_mut(), ptr::null(), c"s".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_snap_remove(ptr::null_mut(), c"g".as_ptr(), ptr::null()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_snap_remove(ptr::null_mut(), c"".as_ptr(), c"s".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_snap_remove(ptr::null_mut(), c"g".as_ptr(), c"".as_ptr()) },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn group_snap_create_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_group_snap_create(ptr::null_mut(), c"g".as_ptr(), c"s".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_snap_create(ptr::null_mut(), ptr::null(), c"s".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_snap_create(ptr::null_mut(), c"g".as_ptr(), ptr::null()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_snap_create2(ptr::null_mut(), c"g".as_ptr(), c"s".as_ptr(), 0) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_snap_create2(ptr::null_mut(), c"g".as_ptr(), c"s".as_ptr(), 7) },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn group_snap_rollback_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_group_snap_rollback(ptr::null_mut(), c"g".as_ptr(), c"s".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_snap_rollback(ptr::null_mut(), ptr::null(), c"s".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_snap_rollback(ptr::null_mut(), c"g".as_ptr(), ptr::null()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_snap_rollback(ptr::null_mut(), c"".as_ptr(), c"s".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_group_snap_rollback(ptr::null_mut(), c"g".as_ptr(), c"".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_group_snap_rollback_with_progress(
                    ptr::null_mut(),
                    c"g".as_ptr(),
                    c"s".as_ptr(),
                    None,
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn group_snap_rename_rejects_a_noop_rename() {
        assert_eq!(
            unsafe {
                rbd_group_snap_rename(ptr::null_mut(), c"g".as_ptr(), c"a".as_ptr(), c"a".as_ptr())
            },
            -libc::EEXIST
        );
    }
}
