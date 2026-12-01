// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Read-only pool trash listing and lookup through the loaded librados ABI.

use super::trash_write::{TrashRecord, trash_list_all};
use super::wire::alloc_string;
use super::{clear_output, context_errno, read_errno};
use crate::rados_context::RadosContextPair;
use rustyrbd::decode_trash_get_reply;
use std::{
    ffi::{CStr, c_char, c_int, c_void},
    ptr,
};

/// C `rbd_trash_image_info_t`: caller-owned strings plus the trash source and
/// the two timestamps in seconds.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdTrashImageInfo {
    pub id: *mut c_char,
    pub name: *mut c_char,
    pub source: c_int,
    pub deletion_time: i64,
    pub deferment_end_time: i64,
}

const TRASH_IMAGE_SOURCE_REMOVING: i32 = 3;

/// Filter the partially removed source that the pinned public trash list
/// excludes. The read itself is the one paged [trash_list_all] reader.
fn visible_trash_entries(entries: Vec<TrashRecord>) -> Vec<TrashRecord> {
    entries
        .into_iter()
        .filter(|entry| i32::from(entry.source) != TRASH_IMAGE_SOURCE_REMOVING)
        .collect()
}

/// Read every trash entry in the pool and namespace of `io`.
/// # Safety
/// `io` is a live ioctx; `entries` holds `*num_entries` slots and `num_entries`
/// is live. On `-ERANGE` the slots are zeroed and `*num_entries` is the count.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_trash_list(
    io: *mut c_void,
    entries: *mut RbdTrashImageInfo,
    num_entries: *mut usize,
) -> c_int {
    if io.is_null() || num_entries.is_null() {
        return -libc::EINVAL;
    }
    let capacity = unsafe { *num_entries };
    // A null array at capacity zero is the sizing probe every list entry
    // point accepts: it zeroes nothing and reports the count through -ERANGE.
    if let Err(status) = unsafe { clear_output(entries, capacity) } {
        return status;
    }
    let contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let trash_entries = match trash_list_all(&contexts) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    let trash_entries = visible_trash_entries(trash_entries);
    unsafe { write_trash_list(entries, capacity, num_entries, &trash_entries) }
}

/// Report the count through `-ERANGE` when the capacity is short, otherwise
/// fill the caller slots and return the entry count. A null array with entries
/// to write keeps `-EINVAL`; only the zero-capacity probe reaches the count
/// report (`clear_output` already refuses a null array above capacity zero).
unsafe fn write_trash_list(
    entries: *mut RbdTrashImageInfo,
    capacity: usize,
    num_entries: *mut usize,
    trash_entries: &[TrashRecord],
) -> c_int {
    if capacity < trash_entries.len() {
        unsafe { num_entries.write(trash_entries.len()) };
        return -libc::ERANGE;
    }
    if entries.is_null() && !trash_entries.is_empty() {
        return -libc::EINVAL;
    }
    let count = unsafe { fill_and_count(entries, trash_entries) };
    if count < 0 {
        return count;
    }
    unsafe { num_entries.write(trash_entries.len()) };
    count
}

/// Write the visible entries into the caller slots and return their number.
/// A successful `rbd_trash_list` reports the entry count as its return value
/// (stock and own; live cell `mirror-wp8-pool`).
unsafe fn fill_and_count(entries: *mut RbdTrashImageInfo, trash_entries: &[TrashRecord]) -> c_int {
    let count = match c_int::try_from(trash_entries.len()) {
        Ok(count) => count,
        Err(_) => return -libc::EOVERFLOW,
    };
    let status = unsafe { fill_trash_entries(entries, trash_entries) };
    if status != 0 {
        return status;
    }
    count
}

unsafe fn fill_trash_entries(
    entries: *mut RbdTrashImageInfo,
    trash_entries: &[TrashRecord],
) -> c_int {
    for (index, entry) in trash_entries.iter().enumerate() {
        let id = match alloc_string(&entry.image_id) {
            Ok(id) => id,
            Err(status) => {
                unsafe { rbd_trash_list_cleanup(entries, index) };
                unsafe { ptr::write_bytes(entries, 0, index) };
                return status;
            }
        };
        let name = match alloc_string(&entry.name) {
            Ok(name) => name,
            Err(status) => {
                unsafe { libc::free(id.cast()) };
                unsafe { rbd_trash_list_cleanup(entries, index) };
                unsafe { ptr::write_bytes(entries, 0, index) };
                return status;
            }
        };
        unsafe {
            entries.add(index).write(RbdTrashImageInfo {
                id,
                name,
                source: i32::from(entry.source),
                deletion_time: i64::from(entry.deletion_time),
                deferment_end_time: i64::from(entry.deferment_end_time),
            });
        }
    }
    0
}

/// Read one trash entry by image ID.
/// # Safety
/// `io` is a live ioctx, `id` is NUL-terminated, and `info` is live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_trash_get(
    io: *mut c_void,
    id: *const c_char,
    info: *mut RbdTrashImageInfo,
) -> c_int {
    if io.is_null() || id.is_null() || info.is_null() {
        return -libc::EINVAL;
    }
    let id_bytes = unsafe { CStr::from_ptr(id) }.to_bytes();
    if id_bytes.is_empty() {
        return -libc::EINVAL;
    }
    let contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let mut input = Vec::with_capacity(4 + id_bytes.len());
    input.extend_from_slice(&(id_bytes.len() as u32).to_le_bytes());
    input.extend_from_slice(id_bytes);
    let reply = match contexts.read_class_object_in(c"rbd_trash", c"rbd", c"trash_get", &input) {
        Ok(reply) => reply,
        Err(error) => return read_errno(error),
    };
    let (name, source, deletion_time, deferment_end_time) = match decode_trash_get_reply(&reply) {
        Ok(spec) => spec,
        Err(_) => return -libc::EIO,
    };
    let id_string = match alloc_string(id_bytes) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let name_string = match alloc_string(&name) {
        Ok(name) => name,
        Err(status) => {
            unsafe { libc::free(id_string.cast()) };
            return status;
        }
    };
    unsafe {
        info.write(RbdTrashImageInfo {
            id: id_string,
            name: name_string,
            source,
            deletion_time,
            deferment_end_time,
        });
    }
    0
}

/// Free the two strings of one `rbd_trash_image_info_t` slot.
/// # Safety
/// `info` is a slot produced by `rbd_trash_get`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_trash_get_cleanup(info: *mut RbdTrashImageInfo) {
    if info.is_null() {
        return;
    }
    unsafe {
        if !(*info).id.is_null() {
            libc::free((*info).id.cast::<c_void>());
        }
        if !(*info).name.is_null() {
            libc::free((*info).name.cast::<c_void>());
        }
    }
}

/// Free the strings of `num_entries` `rbd_trash_image_info_t` slots.
/// # Safety
/// `entries` holds `num_entries` slots produced by `rbd_trash_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_trash_list_cleanup(
    entries: *mut RbdTrashImageInfo,
    num_entries: usize,
) {
    if entries.is_null() {
        return;
    }
    for index in 0..num_entries {
        unsafe { rbd_trash_get_cleanup(entries.add(index)) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A null array at capacity zero is the sizing probe: it reports the entry
    /// count through `-ERANGE`, and an empty trash answers 0 (stock lists with
    /// no null check).
    #[test]
    fn a_null_zero_probe_reports_the_trash_count() {
        let entry = |id: &[u8]| TrashRecord {
            image_id: id.to_vec(),
            name: b"name".to_vec(),
            source: 0,
            deletion_time: 0,
            deferment_end_time: 0,
            deferment_end_nsec: 0,
            state: 0,
        };
        let entries = [entry(b"one"), entry(b"two")];
        let mut count = 0usize;
        assert_eq!(
            unsafe { write_trash_list(ptr::null_mut(), 0, &mut count, &entries) },
            -libc::ERANGE
        );
        assert_eq!(count, entries.len());

        let mut count = 0usize;
        assert_eq!(
            unsafe { write_trash_list(ptr::null_mut(), 0, &mut count, &[]) },
            0
        );
        assert_eq!(count, 0);

        // A short capacity with real slots also reports the count first.
        let mut slots: [RbdTrashImageInfo; 2] = unsafe { std::mem::zeroed() };
        let mut count = 0usize;
        assert_eq!(
            unsafe { write_trash_list(slots.as_mut_ptr(), 1, &mut count, &entries) },
            -libc::ERANGE
        );
        assert_eq!(count, entries.len());
        assert!(slots.iter().all(|slot| slot.id.is_null()));
    }

    #[test]
    fn failed_trash_entry_construction_cleans_completed_entries() {
        let entry = TrashRecord {
            image_id: b"id".to_vec(),
            name: b"name".to_vec(),
            source: 0,
            deletion_time: 0,
            deferment_end_time: 0,
            deferment_end_nsec: 0,
            state: 0,
        };
        let mut bad = entry.clone();
        bad.name = b"bad\0name".to_vec();
        let mut slots: [RbdTrashImageInfo; 2] = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { fill_trash_entries(slots.as_mut_ptr(), &[entry, bad]) },
            -libc::EINVAL
        );
        assert!(slots.iter().all(|s| s.id.is_null() && s.name.is_null()));
    }

    #[test]
    fn trash_list_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_trash_list(ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) },
            -libc::EINVAL
        );
        let mut count = 0usize;
        let slot = ptr::dangling_mut::<RbdTrashImageInfo>();
        assert_eq!(
            unsafe { rbd_trash_list(ptr::null_mut(), slot, &mut count) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_trash_list(ptr::null_mut(), ptr::null_mut(), &mut count) },
            -libc::EINVAL
        );
    }

    #[test]
    fn trash_list_rejects_an_overflowing_capacity_before_touching_a_context() {
        let mut slots: [RbdTrashImageInfo; 1] = unsafe { std::mem::zeroed() };
        let mut count = usize::MAX;
        assert_eq!(
            unsafe {
                rbd_trash_list(
                    ptr::dangling_mut::<c_void>(),
                    slots.as_mut_ptr(),
                    &mut count,
                )
            },
            -libc::EOVERFLOW
        );
    }

    #[test]
    fn trash_get_rejects_missing_arguments() {
        let slot = ptr::dangling_mut::<RbdTrashImageInfo>();
        assert_eq!(
            unsafe { rbd_trash_get(ptr::null_mut(), c"id".as_ptr(), slot) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_trash_get(ptr::null_mut(), ptr::null(), slot) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_trash_get(ptr::null_mut(), c"id".as_ptr(), ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_trash_get(ptr::null_mut(), c"".as_ptr(), slot) },
            -libc::EINVAL
        );
    }

    #[test]
    fn trash_list_reports_the_entry_count_as_its_status() {
        let entry = |name: &str| TrashRecord {
            image_id: name.as_bytes().to_vec(),
            name: name.as_bytes().to_vec(),
            source: 0,
            deletion_time: 1,
            deferment_end_time: 2,
            deferment_end_nsec: 0,
            state: 0,
        };
        let entries = vec![entry("one"), entry("two")];
        let mut slots: [RbdTrashImageInfo; 2] = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { fill_and_count(slots.as_mut_ptr(), &entries) }, 2);
        assert_eq!(
            unsafe { CStr::from_ptr(slots[1].name) }.to_bytes(),
            b"two".as_slice()
        );
        unsafe { rbd_trash_list_cleanup(slots.as_mut_ptr(), 2) };
        assert_eq!(unsafe { fill_and_count(slots.as_mut_ptr(), &[]) }, 0);
    }

    #[test]
    fn trash_list_excludes_the_removing_source() {
        let entries = vec![
            TrashRecord {
                image_id: b"visible".to_vec(),
                name: b"visible".to_vec(),
                source: 0,
                deletion_time: 1,
                deferment_end_time: 2,
                deferment_end_nsec: 0,
                state: 0,
            },
            TrashRecord {
                image_id: b"removing".to_vec(),
                name: b"removing".to_vec(),
                source: TRASH_IMAGE_SOURCE_REMOVING as u8,
                deletion_time: 1,
                deferment_end_time: 2,
                deferment_end_nsec: 0,
                state: 0,
            },
        ];
        let visible = visible_trash_entries(entries);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].image_id, b"visible");
    }

    #[test]
    fn trash_cleanup_tolerates_null() {
        unsafe { rbd_trash_get_cleanup(ptr::null_mut()) };
        unsafe { rbd_trash_list_cleanup(ptr::null_mut(), 4) };
    }
}
