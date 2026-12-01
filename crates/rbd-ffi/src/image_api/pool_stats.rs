// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C pool init and pool-stats entry points.

use super::trash_write::trash_list_all;
use super::{context_errno, head_object_name as header_name, open_contexts, read_errno};
use crate::rados_context::RadosContextPair;
use std::ffi::{CStr, c_int, c_void};

/// `CEPH_NOSNAP`: the head (non-snapshot) extent.
const NOSNAP: u64 = u64::MAX;
/// `RBD_TRASH_IMAGE_SOURCE_REMOVING`.
const TRASH_IMAGE_SOURCE_REMOVING: u8 = 3;
const RBD_INFO: &CStr = c"rbd_info";
const OVERWRITE_VALIDATED: &[u8] = b"overwrite validated";
const VALIDATE: &[u8] = b"validate";

/// Option slots within one group, in `rbd_pool_stat_option_t` order.
const GROUP_SIZE: usize = 4;

/// The opaque `rbd_pool_stats_t`: the requested options and their output
/// pointers.
struct PoolStats {
    options: Vec<(i32, *mut u64)>,
}

/// Read one extent's size from an image header: `get_size` takes a `u64`
/// snap ID and replies with a `u8` order plus a `u64` size.
fn get_extent_size(contexts: &RadosContextPair, id: &[u8], snap_id: u64) -> Result<u64, c_int> {
    let Ok(header) = header_name(id) else {
        return Err(-libc::EIO);
    };
    let reply = contexts
        .read_class_object_in(&header, c"rbd", c"get_size", &snap_id.to_le_bytes())
        .map_err(read_errno)?;
    let Some(size_prefix) = reply.get(1..9) else {
        return Err(-libc::EIO);
    };
    Ok(u64::from_le_bytes(
        size_prefix.try_into().map_err(|_| -libc::EIO)?,
    ))
}

/// Read an image header's snapshot IDs: `get_snapcontext` replies with a
/// `u64` snap sequence, a `u32` count, and that many `u64` snap IDs.
fn get_snap_ids(contexts: &RadosContextPair, id: &[u8]) -> Result<Vec<u64>, c_int> {
    let Ok(header) = header_name(id) else {
        return Err(-libc::EIO);
    };
    let reply = contexts
        .read_class_object_in(&header, c"rbd", c"get_snapcontext", b"")
        .map_err(read_errno)?;
    decode_snap_ids(&reply)
}

fn decode_snap_ids(reply: &[u8]) -> Result<Vec<u64>, c_int> {
    let Some(count_prefix) = reply.get(8..12) else {
        return Err(-libc::EIO);
    };
    let count = u32::from_le_bytes(count_prefix.try_into().map_err(|_| -libc::EIO)?) as usize;
    if count > (reply.len() - 12) / 8 {
        return Err(-libc::EIO);
    }
    let mut ids = Vec::new();
    ids.try_reserve_exact(count).map_err(|_| -libc::ENOMEM)?;
    let mut offset = 12;
    for _ in 0..count {
        let Some(prefix) = reply.get(offset..offset + 8) else {
            return Err(-libc::EIO);
        };
        ids.push(u64::from_le_bytes(
            prefix.try_into().map_err(|_| -libc::EIO)?,
        ));
        offset += 8;
    }
    Ok(ids)
}

/// Fill the requested stat slots for one set of image IDs.
fn compute_stats(
    contexts: &RadosContextPair,
    ids: &[Vec<u8>],
    count: Option<*mut u64>,
    provisioned: Option<*mut u64>,
    max_provisioned: Option<*mut u64>,
    snapshots: Option<*mut u64>,
) -> c_int {
    let scan_snaps = max_provisioned.is_some() || snapshots.is_some();
    let mut total_count = 0u64;
    let mut total_provisioned = 0u64;
    let mut total_max = 0u64;
    let mut total_snaps = 0u64;
    for id in ids {
        let head_size = match get_extent_size(contexts, id, NOSNAP) {
            Ok(size) => size,
            Err(status) => return status,
        };
        total_count += 1;
        total_provisioned += head_size;
        if scan_snaps {
            let snap_ids = match get_snap_ids(contexts, id) {
                Ok(ids) => ids,
                Err(status) => return status,
            };
            total_snaps += snap_ids.len() as u64;
            if max_provisioned.is_some() {
                let mut max_size = head_size;
                for snap_id in &snap_ids {
                    let snap_size = match get_extent_size(contexts, id, *snap_id) {
                        Ok(size) => size,
                        Err(status) => return status,
                    };
                    if snap_size > max_size {
                        max_size = snap_size;
                    }
                }
                total_max += max_size;
            }
        }
    }
    if let Some(out) = count {
        unsafe { out.write(total_count) };
    }
    if let Some(out) = provisioned {
        unsafe { out.write(total_provisioned) };
    }
    if let Some(out) = max_provisioned {
        unsafe { out.write(total_max) };
    }
    if let Some(out) = snapshots {
        unsafe { out.write(total_snaps) };
    }
    0
}

fn option_slot(option: i32) -> Option<(usize, usize)> {
    match option {
        0..=3 => Some((0, option as usize)),
        4..=7 => Some((1, (option - 4) as usize)),
        _ => None,
    }
}

/// Allocate one pool-stats handle.
/// # Safety
/// `stats` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_pool_stats_create(stats: *mut *mut c_void) {
    if stats.is_null() {
        return;
    }
    let pool_stats = Box::new(PoolStats {
        options: Vec::new(),
    });
    unsafe { stats.write(Box::into_raw(pool_stats).cast::<c_void>()) };
}

/// Free one pool-stats handle.
/// # Safety
/// `stats` is a handle from `rbd_pool_stats_create` or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_pool_stats_destroy(stats: *mut c_void) {
    if stats.is_null() {
        return;
    }
    let _ = unsafe { Box::from_raw(stats.cast::<PoolStats>()) };
}

/// Request one pool stat, writing its value to `stat_val` during
/// `rbd_pool_stats_get`.
/// # Safety
/// `stats` is a live handle and `stat_val` stays valid until the handle is
/// destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_pool_stats_option_add_uint64(
    stats: *mut c_void,
    stat_option: i32,
    stat_val: *mut u64,
) -> c_int {
    if stats.is_null() || stat_val.is_null() {
        return -libc::EINVAL;
    }
    if option_slot(stat_option).is_none() {
        return -libc::ENOENT;
    }
    let pool_stats = unsafe { &mut *stats.cast::<PoolStats>() };
    if !pool_stats
        .options
        .iter()
        .any(|(existing, _)| *existing == stat_option)
    {
        pool_stats.options.push((stat_option, stat_val));
    }
    0
}

/// Compute the requested pool stats.
/// # Safety
/// `io` is a live ioctx, `stats` is a live handle, and every registered
/// `stat_val` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_pool_stats_get(io: *mut c_void, stats: *mut c_void) -> c_int {
    if stats.is_null() {
        return -libc::EINVAL;
    }
    let pool_stats = unsafe { &*stats.cast::<PoolStats>() };
    let mut image_slots = [None::<*mut u64>; GROUP_SIZE];
    let mut trash_slots = [None::<*mut u64>; GROUP_SIZE];
    for &(option, value) in &pool_stats.options {
        let Some((group, slot)) = option_slot(option) else {
            continue;
        };
        let target = if group == 0 {
            &mut image_slots
        } else {
            &mut trash_slots
        };
        target[slot] = Some(value);
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let entries = match contexts.list_images() {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    let trash_entries = match trash_list_all(&contexts) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    if image_slots.iter().any(Option::is_some) {
        let mut ids: Vec<Vec<u8>> = entries.iter().map(|(_, id)| id.clone()).collect();
        for entry in &trash_entries {
            if entry.source == TRASH_IMAGE_SOURCE_REMOVING {
                ids.push(entry.image_id.clone());
            }
        }
        let status = compute_stats(
            &contexts,
            &ids,
            image_slots[0],
            image_slots[1],
            image_slots[2],
            image_slots[3],
        );
        if status < 0 {
            return status;
        }
    }
    if trash_slots.iter().any(Option::is_some) {
        let ids: Vec<Vec<u8>> = trash_entries
            .iter()
            .filter(|entry| entry.source != TRASH_IMAGE_SOURCE_REMOVING)
            .map(|entry| entry.image_id.clone())
            .collect();
        let status = compute_stats(
            &contexts,
            &ids,
            trash_slots[0],
            trash_slots[1],
            trash_slots[2],
            trash_slots[3],
        );
        if status < 0 {
            return status;
        }
    }
    0
}

/// Validate one pool for RBD use in the default namespace: mark `rbd_info`
/// validated, proving self-managed snapshot and overwrite support.
fn validate_pool(contexts: &RadosContextPair) -> c_int {
    match contexts.read_pool_object(RBD_INFO) {
        Ok(Some(contents)) => {
            if contents.as_slice() == OVERWRITE_VALIDATED {
                return 0;
            }
            if contents.as_slice() == VALIDATE {
                return contexts.write_full_pool_object(RBD_INFO, OVERWRITE_VALIDATED);
            }
        }
        Ok(None) => {}
        Err(status) => return status,
    }
    let snap_id = match contexts.self_snap_create() {
        Ok(id) => id,
        Err(status) => return status,
    };
    let write_status = contexts.exclusive_write_full_pool_object(RBD_INFO, VALIDATE);
    let mut ret_val = 0;
    if write_status == -libc::EOPNOTSUPP {
        ret_val = -libc::EINVAL;
    } else if write_status < 0 && write_status != -libc::EEXIST {
        ret_val = write_status;
    }
    let _ = contexts.self_snap_remove(snap_id);
    if ret_val < 0 {
        return ret_val;
    }
    contexts.write_full_pool_object(RBD_INFO, OVERWRITE_VALIDATED)
}

/// Initialize one pool for RBD: enable the application, create the trash
/// object, and validate the pool.
/// # Safety
/// `io` is a live ioctx and `force` is read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_pool_init(io: *mut c_void, force: bool) -> c_int {
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let status = contexts.pool_app_enable(force);
    if status < 0 {
        return status;
    }
    let status = contexts.create_pool_object(c"rbd_trash");
    if status < 0 {
        return status;
    }
    let pool = contexts.metadata_location().0;
    let default_contexts = match contexts.for_pool_namespace(pool, &[]) {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    validate_pool(&default_contexts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn snap_ids_reject_unbounded_count_and_decode_valid_entries() {
        let mut malformed = vec![0u8; 8];
        malformed.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(decode_snap_ids(&malformed), Err(-libc::EIO));
        let mut valid = vec![0u8; 8];
        valid.extend_from_slice(&2u32.to_le_bytes());
        valid.extend_from_slice(&7u64.to_le_bytes());
        valid.extend_from_slice(&3u64.to_le_bytes());
        assert_eq!(decode_snap_ids(&valid), Ok(vec![7, 3]));
    }

    #[test]
    fn pool_stats_create_and_destroy_round_trip() {
        let mut handle: *mut c_void = ptr::null_mut();
        unsafe { rbd_pool_stats_create(&mut handle) };
        assert!(!handle.is_null());
        unsafe { rbd_pool_stats_destroy(handle) };
    }

    #[test]
    fn pool_stats_create_tolerates_null() {
        unsafe { rbd_pool_stats_create(ptr::null_mut()) };
        unsafe { rbd_pool_stats_destroy(ptr::null_mut()) };
    }

    #[test]
    fn pool_stats_option_rejects_bad_arguments() {
        let mut handle: *mut c_void = ptr::null_mut();
        unsafe { rbd_pool_stats_create(&mut handle) };
        let mut value = 0u64;
        assert_eq!(
            unsafe { rbd_pool_stats_option_add_uint64(ptr::null_mut(), 0, &mut value) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_pool_stats_option_add_uint64(handle, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_pool_stats_option_add_uint64(handle, 8, &mut value) },
            -libc::ENOENT
        );
        assert_eq!(
            unsafe { rbd_pool_stats_option_add_uint64(handle, 7, &mut value) },
            0
        );
        let mut duplicate = 0u64;
        assert_eq!(
            unsafe { rbd_pool_stats_option_add_uint64(handle, 7, &mut duplicate) },
            0
        );
        let pool_stats = unsafe { &*handle.cast::<PoolStats>() };
        assert_eq!(pool_stats.options.len(), 1);
        assert_eq!(pool_stats.options[0].1, std::ptr::addr_of_mut!(value));
        unsafe { rbd_pool_stats_destroy(handle) };
    }

    #[test]
    fn pool_stats_get_rejects_null_handle() {
        assert_eq!(
            unsafe { rbd_pool_stats_get(ptr::null_mut(), ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn pool_init_rejects_null_ioctx() {
        assert_eq!(
            unsafe { rbd_pool_init(ptr::null_mut(), false) },
            -libc::EINVAL
        );
    }

    #[test]
    fn option_slot_maps_groups() {
        assert_eq!(option_slot(0), Some((0, 0)));
        assert_eq!(option_slot(3), Some((0, 3)));
        assert_eq!(option_slot(4), Some((1, 0)));
        assert_eq!(option_slot(7), Some((1, 3)));
        assert_eq!(option_slot(8), None);
        assert_eq!(option_slot(-1), None);
    }
}
