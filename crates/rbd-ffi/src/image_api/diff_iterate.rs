// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The pinned `rbd_diff_iterate` family: report allocated and hole extents.

use super::{ImageHandle, snap_query::snapshots};
use rustyrbd::SnapshotInfo;
use std::ffi::{CStr, c_char, c_int, c_void};

/// Pinned `rbd_diff_iterate3` flag bits.
const FLAG_INCLUDE_PARENT: u32 = 1 << 0;
const FLAG_WHOLE_OBJECT: u32 = 1 << 1;

/// The pinned per-extent callback. A non-zero return stops the iteration and
/// is propagated to the caller.
pub(crate) type DiffCallback =
    unsafe extern "C" fn(offset: u64, length: usize, exists: c_int, arg: *mut c_void) -> c_int;

#[path = "diff_walk.rs"]
mod diff_walk;

/// Walk the differences between the selected version and `from` over one range,
/// reporting coalesced extents (`exists=1` present, `exists=0` absent since
/// `from`). Whole-object reporting, no inherited parent data: the single place
/// that fixes this flag set for the trash estimate and the abort revert (B5).
///
/// # Safety
/// `cb` is a live callback and `arg` stays valid until the call returns.
#[cfg(feature = "experimental-write")]
pub(crate) unsafe fn walk(
    handle: &ImageHandle,
    from: u64,
    offset: u64,
    length: u64,
    cb: DiffCallback,
    arg: *mut c_void,
) -> c_int {
    unsafe { diff_iterate_impl(handle, from, offset, length, FLAG_WHOLE_OBJECT, cb, arg) }
}

/// Report physical history differences in clipped logical stripe coordinates.
/// # Safety
/// The callback and its argument remain valid until the call returns.
unsafe fn diff_iterate_impl(
    handle: &ImageHandle,
    from: u64,
    offset: u64,
    length: u64,
    flags: u32,
    cb: DiffCallback,
    arg: *mut c_void,
) -> c_int {
    diff_walk::run(handle, from, offset, length, flags, cb, arg)
}

/// Count allocated HEAD extents using whole-object reporting and excluding
/// inherited parent data. Trash usage selection uses this as its reclaim
/// estimate; it is not a prediction of replicated bytes freed.
#[cfg(feature = "experimental-write")]
pub(crate) fn allocated_head_bytes(handle: &ImageHandle) -> Result<u64, c_int> {
    unsafe extern "C" fn add_allocated(
        _offset: u64,
        length: usize,
        exists: c_int,
        data: *mut c_void,
    ) -> c_int {
        if exists == 0 {
            return 0;
        }
        let total = unsafe { &mut *data.cast::<u64>() };
        let Some(updated) = u64::try_from(length)
            .ok()
            .and_then(|length| total.checked_add(length))
        else {
            return -libc::EOVERFLOW;
        };
        *total = updated;
        0
    }

    let mut bytes = 0u64;
    let status = unsafe {
        walk(
            handle,
            0,
            0,
            handle.layout.image_size(),
            add_allocated,
            std::ptr::from_mut(&mut bytes).cast(),
        )
    };
    if status < 0 { Err(status) } else { Ok(bytes) }
}

/// Reinterpret a C callback pointer as the pinned callback type.
///
/// # Safety
/// `pointer` is a live, non-null C function pointer with the callback signature.
unsafe fn as_callback(pointer: *mut c_void) -> DiffCallback {
    unsafe { std::mem::transmute(pointer) }
}

/// `rbd_diff_iterate` reports the allocated regions of the selected version.
///
/// # Safety
/// `image` is a live image handle; `fromsnapname` is a NUL-terminated snapshot
/// name or null; `cb` is a live callback and `arg` is valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_diff_iterate(
    image: *mut c_void,
    fromsnapname: *const c_char,
    ofs: u64,
    len: u64,
    cb: *mut c_void,
    arg: *mut c_void,
) -> c_int {
    if image.is_null() || cb.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let from_snap_id = match resolve_fromsnapname(handle, fromsnapname) {
        Ok(id) => id,
        Err(status) => return status,
    };
    // Pinned: include_parent=true, whole_object=false.
    let cb = unsafe { as_callback(cb) };
    unsafe { diff_iterate_impl(handle, from_snap_id, ofs, len, FLAG_INCLUDE_PARENT, cb, arg) }
}

/// `rbd_diff_iterate2` adds the include-parent and whole-object selectors.
///
/// # Safety
/// `image` is a live image handle; `fromsnapname` is a NUL-terminated snapshot
/// name or null; `cb` is a live callback and `arg` is valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_diff_iterate2(
    image: *mut c_void,
    fromsnapname: *const c_char,
    ofs: u64,
    len: u64,
    include_parent: u8,
    whole_object: u8,
    cb: *mut c_void,
    arg: *mut c_void,
) -> c_int {
    if image.is_null() || cb.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let from_snap_id = match resolve_fromsnapname(handle, fromsnapname) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let cb = unsafe { as_callback(cb) };
    unsafe {
        diff_iterate_impl(
            handle,
            from_snap_id,
            ofs,
            len,
            if whole_object != 0 {
                FLAG_WHOLE_OBJECT
            } else {
                0
            } | if include_parent != 0 {
                FLAG_INCLUDE_PARENT
            } else {
                0
            },
            cb,
            arg,
        )
    }
}

/// `rbd_diff_iterate3` takes a numeric from-snapshot id and a flag word.
///
/// # Safety
/// `image` is a live image handle; `cb` is a live callback and `arg` is valid
/// for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_diff_iterate3(
    image: *mut c_void,
    from_snap_id: u64,
    ofs: u64,
    len: u64,
    flags: u32,
    cb: *mut c_void,
    arg: *mut c_void,
) -> c_int {
    if (flags & !(FLAG_INCLUDE_PARENT | FLAG_WHOLE_OBJECT)) != 0 {
        return -libc::EINVAL;
    }
    if image.is_null() || cb.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let cb = unsafe { as_callback(cb) };
    unsafe { diff_iterate_impl(handle, from_snap_id, ofs, len, flags, cb, arg) }
}

/// Resolve a `fromsnapname` to a user snapshot id. Null is the beginning of
/// time (id 0).
fn resolve_fromsnapname(handle: &ImageHandle, fromsnapname: *const c_char) -> Result<u64, c_int> {
    if fromsnapname.is_null() {
        return Ok(0);
    }
    let name = unsafe { CStr::from_ptr(fromsnapname) }.to_bytes();
    let entries = snapshots(handle)?;
    named_snapshot_id(&entries, name).ok_or(-libc::ENOENT)
}

fn named_snapshot_id(entries: &[SnapshotInfo], name: &[u8]) -> Option<u64> {
    entries
        .iter()
        .find(|entry| entry.name.as_slice() == name)
        .map(|entry| entry.id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyrbd::SnapshotNamespace;

    /// A callback that records nothing; used only for the null-check tests.
    unsafe extern "C" fn test_callback(
        _offset: u64,
        _length: usize,
        _exists: c_int,
        _arg: *mut c_void,
    ) -> c_int {
        0
    }

    fn test_callback_pointer() -> *mut c_void {
        test_callback as *mut c_void
    }

    #[test]
    fn diff_iterate_rejects_missing_arguments() {
        let status = unsafe {
            rbd_diff_iterate(
                std::ptr::null_mut(),
                std::ptr::null(),
                0,
                0,
                test_callback_pointer(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(status, -libc::EINVAL);
        let status = unsafe {
            rbd_diff_iterate(
                std::ptr::null_mut(),
                std::ptr::null(),
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(status, -libc::EINVAL);
    }

    #[test]
    fn diff_iterate2_rejects_missing_arguments() {
        let status = unsafe {
            rbd_diff_iterate2(
                std::ptr::null_mut(),
                std::ptr::null(),
                0,
                0,
                0,
                0,
                test_callback_pointer(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(status, -libc::EINVAL);
    }

    #[test]
    fn diff_iterate3_rejects_unknown_flags() {
        let status = unsafe {
            rbd_diff_iterate3(
                std::ptr::null_mut(),
                0,
                0,
                0,
                FLAG_INCLUDE_PARENT | FLAG_WHOLE_OBJECT | (1 << 2),
                test_callback_pointer(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(status, -libc::EINVAL);
    }

    #[test]
    fn named_fromsnapname_resolves_to_its_snapshot_id() {
        let entries = vec![SnapshotInfo {
            id: 17,
            namespace: SnapshotNamespace::User,
            name: b"snapshot".to_vec(),
            image_size: 4096,
            timestamp_seconds: 0,
            timestamp_nanoseconds: 0,
            child_count: 0,
        }];
        assert_eq!(named_snapshot_id(&entries, b"snapshot"), Some(17));
        assert_eq!(named_snapshot_id(&entries, b"missing"), None);
    }
}
