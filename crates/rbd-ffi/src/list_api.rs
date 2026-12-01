// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned legacy and structured C image directory listing.

use crate::{
    image_api::{clear_output, context_errno, wire::alloc_string},
    rados_context::{DirectoryEntries, RadosContextPair},
};
use std::{
    ffi::{c_char, c_int, c_void},
    ptr,
};

/// Caller-owned output slot. Each non-null field is freed by this library's
/// cleanup entry points; the containing array remains caller owned.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdImageSpec {
    pub id: *mut c_char,
    pub name: *mut c_char,
}

fn listing(io: *mut c_void) -> Result<DirectoryEntries, c_int> {
    if io.is_null() {
        return Err(-libc::EINVAL);
    }
    let contexts = unsafe { RadosContextPair::duplicate_from(io) }.map_err(context_errno)?;
    contexts.list_visible_images()
}

/// Write NUL-separated image names and return their byte count. When the
/// destination is too short, set `size` to the needed count and return ERANGE.
///
/// # Safety
/// `io` is a live ioctx. `size` is writable, and `names` is writable for its
/// input capacity when that capacity is sufficient.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_list(io: *mut c_void, names: *mut c_char, size: *mut usize) -> c_int {
    if size.is_null() {
        return -libc::EINVAL;
    }
    let entries = match listing(io) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    let needed = entries.iter().try_fold(0usize, |total, (name, _)| {
        name.len()
            .checked_add(1)
            .and_then(|length| total.checked_add(length))
    });
    let Some(needed) = needed else {
        return -libc::EOVERFLOW;
    };
    let Ok(result) = c_int::try_from(needed) else {
        return -libc::EOVERFLOW;
    };
    let capacity = unsafe { *size };
    if capacity < needed {
        unsafe { size.write(needed) };
        return -libc::ERANGE;
    }
    if names.is_null() {
        return -libc::EINVAL;
    }
    let mut offset = 0usize;
    for (name, _) in entries {
        unsafe {
            ptr::copy_nonoverlapping(name.as_ptr().cast(), names.add(offset), name.len());
            names.add(offset + name.len()).write(0);
        }
        offset += name.len() + 1;
    }
    result
}

/// List image IDs and names in a caller-owned structure array.
///
/// # Safety
/// `io` is a live ioctx, `max_images` is writable, and `images` is writable
/// for its input capacity. All supplied slots are cleared before listing.
/// Successful strings must be freed with `rbd_image_spec_list_cleanup`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_list2(
    io: *mut c_void,
    images: *mut RbdImageSpec,
    max_images: *mut usize,
) -> c_int {
    if max_images.is_null() {
        return -libc::EINVAL;
    }
    let capacity = unsafe { *max_images };
    if let Err(status) = unsafe { clear_output(images, capacity) } {
        return status;
    }
    let entries = match listing(io) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    if capacity < entries.len() {
        unsafe { max_images.write(entries.len()) };
        return -libc::ERANGE;
    }
    if !entries.is_empty() && images.is_null() {
        return -libc::EINVAL;
    }
    let mut allocated = Vec::with_capacity(entries.len());
    for (name, id) in entries {
        let id = match alloc_string(&id) {
            Ok(id) => id,
            Err(status) => {
                for spec in allocated {
                    unsafe { free_spec(spec) }
                }
                return status;
            }
        };
        let name = match alloc_string(&name) {
            Ok(name) => name,
            Err(status) => {
                unsafe { libc::free(id.cast()) };
                for spec in allocated {
                    unsafe { free_spec(spec) }
                }
                return status;
            }
        };
        allocated.push(RbdImageSpec { id, name });
    }
    let count = allocated.len();
    if count != 0 {
        unsafe { ptr::copy_nonoverlapping(allocated.as_ptr(), images, count) };
    }
    unsafe { max_images.write(count) };
    0
}

unsafe fn free_spec(spec: RbdImageSpec) {
    if !spec.id.is_null() {
        unsafe { libc::free(spec.id.cast()) }
    }
    if !spec.name.is_null() {
        unsafe { libc::free(spec.name.cast()) }
    }
}

/// Free fields of one image spec without freeing its containing slot.
///
/// # Safety
/// `image` points to a slot returned by this library's `rbd_list2` and has
/// not already been cleaned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_image_spec_cleanup(image: *mut RbdImageSpec) {
    if !image.is_null() {
        let spec = unsafe { *image };
        unsafe { free_spec(spec) };
        unsafe {
            image.write(RbdImageSpec {
                id: ptr::null_mut(),
                name: ptr::null_mut(),
            })
        };
    }
}

/// Free fields of a caller-owned image-spec array.
///
/// # Safety
/// `images` is writable for `num_images` slots returned by `rbd_list2` and
/// has not already been cleaned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_image_spec_list_cleanup(images: *mut RbdImageSpec, num_images: usize) {
    if !images.is_null() {
        for index in 0..num_images {
            unsafe { rbd_image_spec_cleanup(images.add(index)) };
        }
    }
}

#[cfg(test)]
mod list_tests {
    use super::*;

    #[test]
    fn output_slots_are_cleared_before_listing() {
        let mut slots = [
            RbdImageSpec {
                id: ptr::dangling_mut::<c_char>(),
                name: ptr::dangling_mut::<c_char>(),
            },
            RbdImageSpec {
                id: ptr::dangling_mut::<c_char>(),
                name: ptr::dangling_mut::<c_char>(),
            },
        ];
        unsafe { clear_output(slots.as_mut_ptr(), slots.len()) }.unwrap();
        assert!(
            slots
                .iter()
                .all(|slot| slot.id.is_null() && slot.name.is_null())
        );
    }

    #[test]
    fn output_slot_clearing_rejects_a_missing_buffer() {
        assert_eq!(
            unsafe { clear_output(ptr::null_mut::<RbdImageSpec>(), 1) },
            Err(-libc::EINVAL)
        );
        assert_eq!(
            unsafe { clear_output(ptr::null_mut::<RbdImageSpec>(), 0) },
            Ok(())
        );
    }
}
