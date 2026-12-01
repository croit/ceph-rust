// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::RBD` image-group family (spec section 13, step S12): group
//! create/list/rename/remove, membership and group snapshots.
//!
//! Every one is a non-static member of the stateless `RBD` class, so the
//! implicit `this` comes first (spec section 5). A `librados::IoCtx&` is read
//! as one pointer word: its `rados_ioctx_t`. A null word answers the section
//! 12 value (-EINVAL), and every out-parameter stays untouched on every error.
//!
//! Container effects follow the row notes: `group_list`, `group_snap_list` and
//! `group_image_list` append (`app`), `group_snap_list2` replaces only after
//! success (`rep-ok`), and the two `Z` rows compare the C++ `sizeof` before
//! anything else, then hand the C core its own C struct size (spec section 9).
//!
//! Every body helper takes the `rados_ioctx_t` as a parameter and passes it to
//! the core; a body that dropped it fails the unit tests below, not only a
//! live run.

use super::layout::{
    GroupImageInfo, GroupImageSnapInfo, GroupSnapInfo, GroupSnapInfo2, ProgressContext, Rbd,
};
use super::{cstr_bytes, first_word, guarded, progress_callback, read_growing, string_probe};
use crate::image_api::{
    RbdGroupImageInfo, RbdGroupSnapInfo, RbdGroupSnapInfo2, rbd_group_create, rbd_group_get_id,
    rbd_group_image_add, rbd_group_image_list, rbd_group_image_list_cleanup,
    rbd_group_image_remove, rbd_group_image_remove_by_id, rbd_group_list, rbd_group_remove,
    rbd_group_rename, rbd_group_snap_create, rbd_group_snap_create2, rbd_group_snap_get_info,
    rbd_group_snap_get_info_cleanup, rbd_group_snap_list, rbd_group_snap_list_cleanup,
    rbd_group_snap_list2, rbd_group_snap_list2_cleanup, rbd_group_snap_remove,
    rbd_group_snap_rename, rbd_group_snap_rollback, rbd_group_snap_rollback_with_progress,
};
use core::ffi::{c_char, c_int, c_void};
use gnucxx::{GnuString, GnuVector};

// ---- bodies (testable through fakes standing in for the C core) ----

/// The C core signature of `rbd_group_list`.
type GroupList = unsafe extern "C" fn(*mut c_void, *mut c_char, *mut usize) -> c_int;

/// Body of `group_list` (V R0 app): read the NUL-separated buffer through
/// [read_growing] and append the names — existing entries stay, the vector is
/// never cleared. Success is 0; on every error the vector is untouched
/// (spec section 13, S12). The read starts with a one-byte non-null buffer,
/// which keeps the core's "names != null" contract for an empty pool (it
/// returns 0 there instead of -EINVAL) and still reports -ERANGE plus the needed
/// byte count when groups exist.
fn group_list_body(io: *mut c_void, names: *mut GnuVector<GnuString>, list: GroupList) -> c_int {
    let filled = match read_growing("group name list", 1, 0u8, |pointer, capacity| unsafe {
        list(io, pointer.cast::<c_char>(), capacity)
    }) {
        Ok(filled) => filled,
        Err(rc) => return rc,
    };
    // The C entry returns its buffer size, not the group count (see the Note
    // (S12) in the spec), so the names are split from the exact buffer the
    // read reported instead of trusting the return value.
    let used = filled.count.min(filled.entries.len());
    for name in filled.entries[..used].split(|byte| *byte == 0) {
        if name.is_empty() {
            continue;
        }
        unsafe {
            GnuVector::push_with(names, |slot| {
                GnuString::construct_from(slot, name);
            });
        }
    }
    0
}

/// The C core signature of `rbd_group_get_id`.
type GroupGetId =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_char, *mut usize) -> c_int;

/// Body of `group_get_id` (S-out `set`): the two-phase string read assigns the
/// id only on success (spec section 13, S12); on every error the string stays as
/// it was.
fn group_get_id_body(
    io: *mut c_void,
    name: *const c_char,
    id: *mut GnuString,
    get: GroupGetId,
) -> c_int {
    match string_probe(
        |buffer, size| unsafe { get(io, name, buffer, size) },
        -libc::ERANGE,
    ) {
        Ok(bytes) => {
            unsafe { GnuString::assign(id, &bytes) };
            0
        }
        Err(rc) => rc,
    }
}

/// The C core signature of `rbd_group_snap_list`.
type GroupSnapList = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *mut RbdGroupSnapInfo,
    usize,
    *mut usize,
) -> c_int;
type GroupSnapListCleanup = unsafe extern "C" fn(*mut RbdGroupSnapInfo, usize, usize) -> c_int;

/// Body of `group_snap_list` (V R0 Z app): read the array through
/// [read_growing] and append the entries — existing entries stay (spec section
/// 13, S12). The C names are freed with the C cleanup; on every error the
/// vector is untouched.
fn group_snap_list_body(
    io: *mut c_void,
    name: *const c_char,
    snaps: *mut GnuVector<GroupSnapInfo>,
    get: GroupSnapList,
    cleanup: GroupSnapListCleanup,
) -> c_int {
    let entry_size = core::mem::size_of::<RbdGroupSnapInfo>();
    let filled = match read_growing(
        "group snapshot list",
        0,
        RbdGroupSnapInfo {
            name: core::ptr::null_mut(),
            state: 0,
        },
        |pointer, capacity| unsafe { get(io, name, pointer, entry_size, capacity) },
    ) {
        Ok(filled) => filled,
        Err(rc) => return rc,
    };
    let filled_count = filled.count.min(filled.entries.len());
    if filled_count == 0 {
        return 0;
    }
    unsafe {
        for entry in &filled.entries[..filled_count] {
            GnuVector::push_with(snaps, |slot| {
                GnuString::construct_from(&raw mut (*slot).name, cstr_bytes(entry.name));
                (*slot).state = entry.state;
            });
        }
        cleanup(filled.entries.as_ptr().cast_mut(), entry_size, filled_count);
    }
    0
}

/// The C core signature of `rbd_group_image_list`.
type GroupImageList = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *mut RbdGroupImageInfo,
    usize,
    *mut usize,
) -> c_int;
type GroupImageListCleanup = unsafe extern "C" fn(*mut RbdGroupImageInfo, usize, usize) -> c_int;

/// Body of `group_image_list` (V R0 Z app): as `group_snap_list_body`, over
/// the C image-info array (spec section 13, S12).
fn group_image_list_body(
    io: *mut c_void,
    name: *const c_char,
    images: *mut GnuVector<GroupImageInfo>,
    get: GroupImageList,
    cleanup: GroupImageListCleanup,
) -> c_int {
    let entry_size = core::mem::size_of::<RbdGroupImageInfo>();
    let filled = match read_growing(
        "group image list",
        0,
        RbdGroupImageInfo {
            name: core::ptr::null_mut(),
            pool: 0,
            state: 0,
        },
        |pointer, capacity| unsafe { get(io, name, pointer, entry_size, capacity) },
    ) {
        Ok(filled) => filled,
        Err(rc) => return rc,
    };
    let filled_count = filled.count.min(filled.entries.len());
    if filled_count == 0 {
        return 0;
    }
    unsafe {
        for entry in &filled.entries[..filled_count] {
            GnuVector::push_with(images, |slot| {
                GnuString::construct_from(&raw mut (*slot).name, cstr_bytes(entry.name));
                (*slot).pool = entry.pool;
                (*slot).state = entry.state;
            });
        }
        cleanup(filled.entries.as_ptr().cast_mut(), entry_size, filled_count);
    }
    0
}

/// Append a C record's member-image snapshots to a C++ vector built in place.
///
/// # Safety
/// `target` is a live `std::vector<group_image_info_t>`-shaped vector;
/// `record` is a live C record whose pointers stay valid for the call.
unsafe fn push_image_snaps(target: *mut GnuVector<GroupImageSnapInfo>, record: &RbdGroupSnapInfo2) {
    if record.image_snaps_count == 0 || record.image_snaps.is_null() {
        return;
    }
    let nested =
        unsafe { core::slice::from_raw_parts(record.image_snaps, record.image_snaps_count) };
    for snap in nested {
        unsafe {
            GnuVector::push_with(target, |slot| {
                GnuString::construct_from(&raw mut (*slot).image_name, cstr_bytes(snap.image_name));
                (*slot).pool_id = snap.pool_id;
                (*slot).snap_id = snap.snap_id;
            });
        }
    }
}

/// Fill one C++ `group_snap_info2_t` from one C record: the strings are built
/// in place and the nested image-snapshot vector is built from the C array.
///
/// # Safety
/// `slot` is uninitialised storage for `GroupSnapInfo2`; `entry` is a live C
/// record whose pointers stay valid for the call.
unsafe fn fill_snap_info2(slot: *mut GroupSnapInfo2, entry: &RbdGroupSnapInfo2) {
    unsafe {
        GnuString::construct_from(&raw mut (*slot).id, cstr_bytes(entry.id));
        GnuString::construct_from(&raw mut (*slot).name, cstr_bytes(entry.name));
        GnuString::construct_from(
            &raw mut (*slot).image_snap_name,
            cstr_bytes(entry.image_snap_name),
        );
        (*slot).state = entry.state;
        (*slot).namespace_type = entry.namespace_type;
        GnuVector::construct(&raw mut (*slot).image_snaps);
        push_image_snaps(&raw mut (*slot).image_snaps, entry);
    }
}

/// The C core signature of `rbd_group_snap_list2`.
type GroupSnapList2 =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut RbdGroupSnapInfo2, *mut usize) -> c_int;
type GroupSnapList2Cleanup = unsafe extern "C" fn(*mut RbdGroupSnapInfo2, usize);

/// Body of `group_snap_list2` (V rep-ok): the caller's vector is replaced only
/// after the core call succeeded; on every error it is untouched
/// (spec section 13, S12). The C records are freed with the C cleanup.
fn group_snap_list2_body(
    io: *mut c_void,
    name: *const c_char,
    snaps: *mut GnuVector<GroupSnapInfo2>,
    get: GroupSnapList2,
    cleanup: GroupSnapList2Cleanup,
) -> c_int {
    let filled = match read_growing(
        "group snapshot list",
        0,
        unsafe { core::mem::zeroed::<RbdGroupSnapInfo2>() },
        |pointer, capacity| unsafe { get(io, name, pointer, capacity) },
    ) {
        Ok(filled) => filled,
        Err(rc) => return rc,
    };
    let filled_count = filled.count.min(filled.entries.len());
    unsafe {
        GnuVector::clear(snaps);
        for entry in &filled.entries[..filled_count] {
            GnuVector::push_with(snaps, |slot| fill_snap_info2(slot, entry));
        }
        if filled_count != 0 {
            cleanup(filled.entries.as_ptr().cast_mut(), filled_count);
        }
    }
    0
}

/// The C core signature of `rbd_group_snap_get_info`.
type GroupSnapGetInfo = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    *mut RbdGroupSnapInfo2,
) -> c_int;
type GroupSnapGetInfoCleanup = unsafe extern "C" fn(*mut RbdGroupSnapInfo2);

/// Body of `group_snap_get_info` (X `set`): the C record is converted in place
/// and freed with the C cleanup; on every error the C++ struct is untouched
/// (spec section 13, S12).
fn group_snap_get_info_body(
    io: *mut c_void,
    group: *const c_char,
    snap: *const c_char,
    info: *mut GroupSnapInfo2,
    get: GroupSnapGetInfo,
    cleanup: GroupSnapGetInfoCleanup,
) -> c_int {
    let mut record: RbdGroupSnapInfo2 = unsafe { core::mem::zeroed() };
    let rc = unsafe { get(io, group, snap, &mut record) };
    if rc < 0 {
        // The core leaves its own slot zeroed on error; the C++ struct is
        // untouched.
        return rc;
    }
    unsafe {
        GnuString::assign(&raw mut (*info).id, cstr_bytes(record.id));
        GnuString::assign(&raw mut (*info).name, cstr_bytes(record.name));
        GnuString::assign(
            &raw mut (*info).image_snap_name,
            cstr_bytes(record.image_snap_name),
        );
        (*info).state = record.state;
        (*info).namespace_type = record.namespace_type;
        GnuVector::clear(&raw mut (*info).image_snaps);
        push_image_snaps(&raw mut (*info).image_snaps, &record);
        cleanup(&mut record);
    }
    0
}

// ---- exports ----

/// `RBD::group_list(IoCtx&, std::vector<std::string>*)`: V R0 app — existing
/// entries stay, new ones are appended; the C count is dropped, success is 0
/// (spec section 13, S12); on error the vector is untouched.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `names` is null or a live
/// `std::vector<std::string>`.
#[unsafe(export_name = "_ZN6librbd3RBD10group_listERN8librados7v14_2_05IoCtxEPSt6vectorINSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESaISB_EE")]
pub unsafe extern "C-unwind" fn rbd_group_list_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    names: *mut GnuVector<GnuString>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || names.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || group_list_body(io, names, rbd_group_list))
}

/// `RBD::group_create(IoCtx&, char const*)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `name` is a NUL-terminated group name.
#[unsafe(export_name = "_ZN6librbd3RBD12group_createERN8librados7v14_2_05IoCtxEPKc")]
pub unsafe extern "C-unwind" fn rbd_group_create_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_group_create(io, name) })
}

/// `RBD::group_get_id(IoCtx&, char const*, std::string*)`: S-out `set` — the
/// id is assigned only on success (spec section 13, S12).
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `name` is NUL-terminated; `id` is null
/// or a live `std::string`.
#[unsafe(export_name = "_ZN6librbd3RBD12group_get_idERN8librados7v14_2_05IoCtxEPKcPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn rbd_group_get_id_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    name: *const c_char,
    id: *mut GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() || id.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        group_get_id_body(io, name, id, rbd_group_get_id)
    })
}

/// `RBD::group_remove(IoCtx&, char const*)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `name` is a NUL-terminated group name.
#[unsafe(export_name = "_ZN6librbd3RBD12group_removeERN8librados7v14_2_05IoCtxEPKc")]
pub unsafe extern "C-unwind" fn rbd_group_remove_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_group_remove(io, name) })
}

/// `RBD::group_rename(IoCtx&, char const*, char const*)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; both names are NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD12group_renameERN8librados7v14_2_05IoCtxEPKcS6_")]
pub unsafe extern "C-unwind" fn rbd_group_rename_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    source: *const c_char,
    destination: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || source.is_null() || destination.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_group_rename(io, source, destination)
    })
}

/// `RBD::group_image_add(IoCtx&, char const*, IoCtx&, char const*)`: W — both
/// ioctx words are read (spec section 5).
///
/// # Safety
/// Both `io` and `image_io` are live `librados::IoCtx&`; the names are
/// NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD15group_image_addERN8librados7v14_2_05IoCtxEPKcS4_S6_")]
pub unsafe extern "C-unwind" fn rbd_group_image_add_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    group_name: *const c_char,
    image_io: *mut c_void,
    image_name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    let image_io = unsafe { first_word(image_io) };
    if io.is_null() || image_io.is_null() || group_name.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_group_image_add(io, group_name, image_io, image_name)
    })
}

/// `RBD::group_snap_list(IoCtx&, char const*, std::vector<group_snap_info_t>*,
/// size_t)`: V R0 Z app — the C++ `sizeof` check (-ERANGE) precedes
/// everything; then existing entries stay and the C list is appended
/// (spec section 13, S12); on error the vector is untouched.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `name` is NUL-terminated; `snaps` is null
/// or a live `std::vector<group_snap_info_t>`.
#[unsafe(export_name = "_ZN6librbd3RBD15group_snap_listERN8librados7v14_2_05IoCtxEPKcPSt6vectorINS_17group_snap_info_tESaIS8_EEm")]
pub unsafe extern "C-unwind" fn rbd_group_snap_list_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    name: *const c_char,
    snaps: *mut GnuVector<GroupSnapInfo>,
    info_size: usize,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if info_size != core::mem::size_of::<GroupSnapInfo>() {
        return -libc::ERANGE;
    }
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() || snaps.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        group_snap_list_body(
            io,
            name,
            snaps,
            rbd_group_snap_list,
            rbd_group_snap_list_cleanup,
        )
    })
}

/// `RBD::group_image_list(IoCtx&, char const*, std::vector<group_image_info_t>*,
/// size_t)`: V R0 Z app — the C++ `sizeof` check (-ERANGE) precedes
/// everything; then the C list is appended (spec section 13, S12); on error
/// the vector is untouched.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `name` is NUL-terminated; `images` is
/// null or a live `std::vector<group_image_info_t>`.
#[unsafe(export_name = "_ZN6librbd3RBD16group_image_listERN8librados7v14_2_05IoCtxEPKcPSt6vectorINS_18group_image_info_tESaIS8_EEm")]
pub unsafe extern "C-unwind" fn rbd_group_image_list_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    name: *const c_char,
    images: *mut GnuVector<GroupImageInfo>,
    info_size: usize,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if info_size != core::mem::size_of::<GroupImageInfo>() {
        return -libc::ERANGE;
    }
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() || images.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        group_image_list_body(
            io,
            name,
            images,
            rbd_group_image_list,
            rbd_group_image_list_cleanup,
        )
    })
}

/// `RBD::group_snap_list2(IoCtx&, char const*, std::vector<group_snap_info2_t>*)`:
/// V rep-ok — the vector is replaced only after success (spec section 13, S12).
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `name` is NUL-terminated; `snaps` is null
/// or a live `std::vector<group_snap_info2_t>`.
#[unsafe(export_name = "_ZN6librbd3RBD16group_snap_list2ERN8librados7v14_2_05IoCtxEPKcPSt6vectorINS_18group_snap_info2_tESaIS8_EE")]
pub unsafe extern "C-unwind" fn rbd_group_snap_list2_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    name: *const c_char,
    snaps: *mut GnuVector<GroupSnapInfo2>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() || snaps.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        group_snap_list2_body(
            io,
            name,
            snaps,
            rbd_group_snap_list2,
            rbd_group_snap_list2_cleanup,
        )
    })
}

/// `RBD::group_snap_create(IoCtx&, char const*, char const*)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; the names are NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD17group_snap_createERN8librados7v14_2_05IoCtxEPKcS6_")]
pub unsafe extern "C-unwind" fn rbd_group_snap_create_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    group_name: *const c_char,
    snap_name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || group_name.is_null() || snap_name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_group_snap_create(io, group_name, snap_name)
    })
}

/// `RBD::group_snap_remove(IoCtx&, char const*, char const*)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; the names are NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD17group_snap_removeERN8librados7v14_2_05IoCtxEPKcS6_")]
pub unsafe extern "C-unwind" fn rbd_group_snap_remove_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    group_name: *const c_char,
    snap_name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || group_name.is_null() || snap_name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_group_snap_remove(io, group_name, snap_name)
    })
}

/// `RBD::group_snap_rename(IoCtx&, char const*, char const*, char const*)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; the names are NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD17group_snap_renameERN8librados7v14_2_05IoCtxEPKcS6_S6_")]
pub unsafe extern "C-unwind" fn rbd_group_snap_rename_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    group_name: *const c_char,
    old_snap_name: *const c_char,
    new_snap_name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || group_name.is_null() || old_snap_name.is_null() || new_snap_name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_group_snap_rename(io, group_name, old_snap_name, new_snap_name)
    })
}

/// `RBD::group_image_remove(IoCtx&, char const*, IoCtx&, char const*)`: W.
///
/// # Safety
/// Both ioctx references are live; the names are NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD18group_image_removeERN8librados7v14_2_05IoCtxEPKcS4_S6_")]
pub unsafe extern "C-unwind" fn rbd_group_image_remove_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    group_name: *const c_char,
    image_io: *mut c_void,
    image_name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    let image_io = unsafe { first_word(image_io) };
    if io.is_null() || image_io.is_null() || group_name.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_group_image_remove(io, group_name, image_io, image_name)
    })
}

/// `RBD::group_snap_create2(IoCtx&, char const*, char const*, uint32_t)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; the names are NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD18group_snap_create2ERN8librados7v14_2_05IoCtxEPKcS6_j")]
pub unsafe extern "C-unwind" fn rbd_group_snap_create2_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    group_name: *const c_char,
    snap_name: *const c_char,
    flags: u32,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || group_name.is_null() || snap_name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_group_snap_create2(io, group_name, snap_name, flags)
    })
}

/// `RBD::group_snap_get_info(IoCtx&, char const*, char const*,
/// group_snap_info2_t*)`: X `set` — the C record is converted in place and
/// freed; on every error the C++ struct is untouched (spec section 13, S12).
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; the names are NUL-terminated; `info` is
/// null or a live `group_snap_info2_t`.
#[unsafe(export_name = "_ZN6librbd3RBD19group_snap_get_infoERN8librados7v14_2_05IoCtxEPKcS6_PNS_18group_snap_info2_tE")]
pub unsafe extern "C-unwind" fn rbd_group_snap_get_info_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    group_name: *const c_char,
    snap_name: *const c_char,
    info: *mut GroupSnapInfo2,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || group_name.is_null() || snap_name.is_null() || info.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        group_snap_get_info_body(
            io,
            group_name,
            snap_name,
            info,
            rbd_group_snap_get_info,
            rbd_group_snap_get_info_cleanup,
        )
    })
}

/// `RBD::group_snap_rollback(IoCtx&, char const*, char const*)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; the names are NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD19group_snap_rollbackERN8librados7v14_2_05IoCtxEPKcS6_")]
pub unsafe extern "C-unwind" fn rbd_group_snap_rollback_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    group_name: *const c_char,
    snap_name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || group_name.is_null() || snap_name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_group_snap_rollback(io, group_name, snap_name)
    })
}

/// `RBD::group_image_remove_by_id(IoCtx&, char const*, IoCtx&, char const*)`:
/// W.
///
/// # Safety
/// Both ioctx references are live; the names are NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD24group_image_remove_by_idERN8librados7v14_2_05IoCtxEPKcS4_S6_")]
pub unsafe extern "C-unwind" fn rbd_group_image_remove_by_id_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    group_name: *const c_char,
    image_io: *mut c_void,
    image_id: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    let image_io = unsafe { first_word(image_io) };
    if io.is_null() || image_io.is_null() || group_name.is_null() || image_id.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_group_image_remove_by_id(io, group_name, image_io, image_id)
    })
}

/// `RBD::group_snap_rollback_with_progress(IoCtx&, char const*, char const*,
/// ProgressContext&)`: P — the app object goes to the core as the progress
/// callback data; a null reference disables the callback and the operation
/// proceeds (spec section 12).
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; the names are NUL-terminated; `pctx` is
/// null or an app-owned `ProgressContext` that outlives the call.
#[unsafe(export_name = "_ZN6librbd3RBD33group_snap_rollback_with_progressERN8librados7v14_2_05IoCtxEPKcS6_RNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn rbd_group_snap_rollback_with_progress_cxx(
    _this: *mut Rbd,
    io: *mut c_void,
    group_name: *const c_char,
    snap_name: *const c_char,
    pctx: *mut ProgressContext,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || group_name.is_null() || snap_name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_group_snap_rollback_with_progress(
            io,
            group_name,
            snap_name,
            progress_callback(pctx),
            pctx.cast::<c_void>(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_api::RbdGroupImageSnapInfo;
    use std::ffi::CString;

    const FAKE_IO: *mut c_void = 0x5eed_0000 as *mut c_void;

    /// `std::vector<std::string>` storage with one sentinel entry.
    fn name_vector() -> (Box<[u64; 3]>, *mut GnuVector<GnuString>) {
        let mut storage = Box::new([0u64; 3]);
        let vector = storage.as_mut_ptr().cast::<GnuVector<GnuString>>();
        unsafe {
            GnuVector::construct(vector);
            GnuVector::push_with(vector, |slot| {
                GnuString::construct_from(slot, b"sentinel");
            });
        }
        (storage, vector)
    }

    fn name_at(vector: *mut GnuVector<GnuString>, index: usize) -> Vec<u8> {
        unsafe {
            let entry = GnuVector::get(vector, index);
            GnuString::as_bytes(entry).to_vec()
        }
    }

    /// A fake `rbd_group_list`: two NUL-separated names; -ERANGE with the byte
    /// count on the probe. The return value is the buffer size, as in the C
    /// core, so the body must not treat it as a name count. Asserts that the
    /// core receives the ioctx handle.
    extern "C" fn fake_group_list(io: *mut c_void, names: *mut c_char, size: *mut usize) -> c_int {
        assert_eq!(io, FAKE_IO);
        const NAMES: &[u8] = b"alpha\0beta\0";
        let capacity = unsafe { *size };
        if capacity < NAMES.len() {
            unsafe { *size = NAMES.len() };
            return -libc::ERANGE;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(NAMES.as_ptr(), names.cast::<u8>(), NAMES.len());
        }
        NAMES.len() as c_int
    }

    /// app: the prefilled entry stays, the C names follow in order; an error
    /// leaves the vector untouched.
    #[test]
    fn group_list_appends_on_success_and_keeps_entries_on_error() {
        let (_storage, names) = name_vector();
        assert_eq!(group_list_body(FAKE_IO, names, fake_group_list), 0);
        assert_eq!(unsafe { GnuVector::len(names) }, 3);
        assert_eq!(name_at(names, 0), b"sentinel".to_vec());
        assert_eq!(name_at(names, 1), b"alpha".to_vec());
        assert_eq!(name_at(names, 2), b"beta".to_vec());
        unsafe { GnuVector::destroy(names) };

        let (_error_storage, error_names) = name_vector();
        extern "C" fn fake_group_list_error(
            io: *mut c_void,
            _names: *mut c_char,
            _size: *mut usize,
        ) -> c_int {
            assert_eq!(io, FAKE_IO);
            -libc::EIO
        }
        assert_eq!(
            group_list_body(FAKE_IO, error_names, fake_group_list_error),
            -libc::EIO
        );
        assert_eq!(unsafe { GnuVector::len(error_names) }, 1);
        assert_eq!(name_at(error_names, 0), b"sentinel".to_vec());
        unsafe { GnuVector::destroy(error_names) };

        // An empty pool: the probe answers 0, nothing is appended.
        let (_empty_storage, empty_names) = name_vector();
        extern "C" fn fake_group_list_empty(
            io: *mut c_void,
            _names: *mut c_char,
            size: *mut usize,
        ) -> c_int {
            assert_eq!(io, FAKE_IO);
            unsafe { *size = 0 };
            0
        }
        assert_eq!(
            group_list_body(FAKE_IO, empty_names, fake_group_list_empty),
            0
        );
        assert_eq!(unsafe { GnuVector::len(empty_names) }, 1);
        unsafe { GnuVector::destroy(empty_names) };
    }

    /// `rbd_group_get_id`: -ERANGE with the needed size on the probe, then the
    /// id.
    extern "C" fn fake_group_get_id(
        io: *mut c_void,
        _name: *const c_char,
        id: *mut c_char,
        size: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        const ID: &[u8] = b"4f0a9d2c\0";
        let capacity = unsafe { *size };
        if capacity < ID.len() {
            unsafe { *size = ID.len() };
            return -libc::ERANGE;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(ID.as_ptr(), id.cast::<u8>(), ID.len());
            *size = ID.len();
        }
        0
    }

    /// set: the id is assigned on success; every error leaves it untouched.
    #[test]
    fn group_get_id_sets_on_success_and_leaves_on_error() {
        let mut storage = [0u64; 4];
        let id = storage.as_mut_ptr().cast::<GnuString>();
        unsafe {
            GnuString::construct(id);
            GnuString::assign(id, b"sentinel");
        }
        assert_eq!(
            group_get_id_body(FAKE_IO, c"group".as_ptr(), id, fake_group_get_id),
            0
        );
        assert_eq!(unsafe { GnuString::as_bytes(id) }, b"4f0a9d2c");

        extern "C" fn fake_group_get_id_error(
            io: *mut c_void,
            _name: *const c_char,
            _id: *mut c_char,
            _size: *mut usize,
        ) -> c_int {
            assert_eq!(io, FAKE_IO);
            -libc::ENOENT
        }
        assert_eq!(
            group_get_id_body(FAKE_IO, c"group".as_ptr(), id, fake_group_get_id_error),
            -libc::ENOENT
        );
        assert_eq!(unsafe { GnuString::as_bytes(id) }, b"4f0a9d2c");
        unsafe { GnuString::destroy(id) };
    }

    /// `std::vector<group_snap_info_t>` storage with one sentinel entry.
    fn snap_vector() -> (Box<[u64; 3]>, *mut GnuVector<GroupSnapInfo>) {
        let mut storage = Box::new([0u64; 3]);
        let vector = storage.as_mut_ptr().cast::<GnuVector<GroupSnapInfo>>();
        unsafe {
            GnuVector::construct(vector);
            GnuVector::push_with(vector, |slot| {
                GnuString::construct_from(&raw mut (*slot).name, b"sentinel");
                (*slot).state = 7;
            });
        }
        (storage, vector)
    }

    /// `rbd_group_snap_list`: one COMPLETE snapshot; -ERANGE with the count on
    /// the probe. Asserts that the core receives the ioctx handle.
    extern "C" fn fake_group_snap_list(
        io: *mut c_void,
        _name: *const c_char,
        snaps: *mut RbdGroupSnapInfo,
        info_size: usize,
        count: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        assert_eq!(info_size, core::mem::size_of::<RbdGroupSnapInfo>());
        let capacity = unsafe { *count };
        unsafe { *count = 1 };
        if capacity < 1 {
            return -libc::ERANGE;
        }
        unsafe {
            snaps.write(RbdGroupSnapInfo {
                name: CString::new("gs1").unwrap().into_raw(),
                state: 1,
            });
        }
        1
    }

    /// app: the sentinel stays, the C entry is appended and its name freed by
    /// the C cleanup; an error leaves the vector untouched.
    #[test]
    fn group_snap_list_appends_on_success_and_leaves_on_error() {
        let (_storage, snaps) = snap_vector();
        assert_eq!(
            group_snap_list_body(
                FAKE_IO,
                c"group".as_ptr(),
                snaps,
                fake_group_snap_list,
                rbd_group_snap_list_cleanup,
            ),
            0
        );
        assert_eq!(unsafe { GnuVector::len(snaps) }, 2);
        unsafe {
            let sentinel = GnuVector::get(snaps, 0);
            assert_eq!(
                GnuString::as_bytes(&raw const (*sentinel).name),
                b"sentinel"
            );
            assert_eq!((*sentinel).state, 7);
            let appended = GnuVector::get(snaps, 1);
            assert_eq!(GnuString::as_bytes(&raw const (*appended).name), b"gs1");
            assert_eq!((*appended).state, 1);
            GnuVector::destroy(snaps);
        }

        let (_error_storage, error_snaps) = snap_vector();
        extern "C" fn fake_group_snap_list_error(
            io: *mut c_void,
            _name: *const c_char,
            _snaps: *mut RbdGroupSnapInfo,
            _info_size: usize,
            _count: *mut usize,
        ) -> c_int {
            assert_eq!(io, FAKE_IO);
            -libc::ENOENT
        }
        assert_eq!(
            group_snap_list_body(
                FAKE_IO,
                c"group".as_ptr(),
                error_snaps,
                fake_group_snap_list_error,
                rbd_group_snap_list_cleanup,
            ),
            -libc::ENOENT
        );
        assert_eq!(unsafe { GnuVector::len(error_snaps) }, 1);
        unsafe { GnuVector::destroy(error_snaps) };
    }

    /// `std::vector<group_image_info_t>` storage with one sentinel entry.
    fn image_vector() -> (Box<[u64; 3]>, *mut GnuVector<GroupImageInfo>) {
        let mut storage = Box::new([0u64; 3]);
        let vector = storage.as_mut_ptr().cast::<GnuVector<GroupImageInfo>>();
        unsafe {
            GnuVector::construct(vector);
            GnuVector::push_with(vector, |slot| {
                GnuString::construct_from(&raw mut (*slot).name, b"sentinel");
                (*slot).pool = 7;
                (*slot).state = 7;
            });
        }
        (storage, vector)
    }

    /// `rbd_group_image_list`: one ATTACHED image; -ERANGE with the count on
    /// the probe.
    extern "C" fn fake_group_image_list(
        io: *mut c_void,
        _name: *const c_char,
        images: *mut RbdGroupImageInfo,
        info_size: usize,
        count: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        assert_eq!(info_size, core::mem::size_of::<RbdGroupImageInfo>());
        let capacity = unsafe { *count };
        unsafe { *count = 1 };
        if capacity < 1 {
            return -libc::ERANGE;
        }
        unsafe {
            images.write(RbdGroupImageInfo {
                name: CString::new("image").unwrap().into_raw(),
                pool: 3,
                state: 0,
            });
        }
        1
    }

    /// app: the sentinel stays, the C entry is appended and its name freed.
    #[test]
    fn group_image_list_appends_on_success_and_leaves_on_error() {
        let (_storage, images) = image_vector();
        assert_eq!(
            group_image_list_body(
                FAKE_IO,
                c"group".as_ptr(),
                images,
                fake_group_image_list,
                rbd_group_image_list_cleanup,
            ),
            0
        );
        assert_eq!(unsafe { GnuVector::len(images) }, 2);
        unsafe {
            let appended = GnuVector::get(images, 1);
            assert_eq!(GnuString::as_bytes(&raw const (*appended).name), b"image");
            assert_eq!((*appended).pool, 3);
            assert_eq!((*appended).state, 0);
            GnuVector::destroy(images);
        }

        let (_error_storage, error_images) = image_vector();
        extern "C" fn fake_group_image_list_error(
            io: *mut c_void,
            _name: *const c_char,
            _images: *mut RbdGroupImageInfo,
            _info_size: usize,
            _count: *mut usize,
        ) -> c_int {
            assert_eq!(io, FAKE_IO);
            -libc::EIO
        }
        assert_eq!(
            group_image_list_body(
                FAKE_IO,
                c"group".as_ptr(),
                error_images,
                fake_group_image_list_error,
                rbd_group_image_list_cleanup,
            ),
            -libc::EIO
        );
        assert_eq!(unsafe { GnuVector::len(error_images) }, 1);
        unsafe { GnuVector::destroy(error_images) };
    }

    /// `std::vector<group_snap_info2_t>` storage with one sentinel entry.
    fn snap2_vector() -> (Box<[u64; 3]>, *mut GnuVector<GroupSnapInfo2>) {
        let mut storage = Box::new([0u64; 3]);
        let vector = storage.as_mut_ptr().cast::<GnuVector<GroupSnapInfo2>>();
        unsafe {
            GnuVector::construct(vector);
            GnuVector::push_with(vector, |slot| {
                GnuString::construct_from(&raw mut (*slot).id, b"sentinel-id");
                GnuString::construct_from(&raw mut (*slot).name, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).image_snap_name, b"sentinel-snap");
                (*slot).state = 7;
                (*slot).namespace_type = 7;
                GnuVector::construct(&raw mut (*slot).image_snaps);
            });
        }
        (storage, vector)
    }

    /// One v2 record with one member image snapshot, owned by the caller.
    fn snap2_record() -> RbdGroupSnapInfo2 {
        let member = Box::new([RbdGroupImageSnapInfo {
            image_name: CString::new("image").unwrap().into_raw(),
            pool_id: 3,
            snap_id: 42,
        }]);
        RbdGroupSnapInfo2 {
            id: CString::new("snap-id").unwrap().into_raw(),
            name: CString::new("gs1").unwrap().into_raw(),
            image_snap_name: CString::new("gs1-member").unwrap().into_raw(),
            state: 1,
            namespace_type: 0,
            image_snaps_count: 1,
            image_snaps: Box::into_raw(member).cast::<RbdGroupImageSnapInfo>(),
        }
    }

    /// `rbd_group_snap_list2`: one v2 record; 0 with the count on success,
    /// -ERANGE with the count on the probe.
    extern "C" fn fake_group_snap_list2(
        io: *mut c_void,
        _name: *const c_char,
        snaps: *mut RbdGroupSnapInfo2,
        count: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        let capacity = unsafe { *count };
        unsafe { *count = 1 };
        if capacity < 1 {
            return -libc::ERANGE;
        }
        unsafe { snaps.write(snap2_record()) };
        0
    }

    /// rep-ok: the prefilled sentinel is replaced on success (all fields and
    /// the nested vector converted, the C record freed by the C cleanup); an
    /// error leaves the vector untouched.
    #[test]
    fn group_snap_list2_replaces_on_success_and_leaves_on_error() {
        let (_storage, snaps) = snap2_vector();
        assert_eq!(
            group_snap_list2_body(
                FAKE_IO,
                c"group".as_ptr(),
                snaps,
                fake_group_snap_list2,
                rbd_group_snap_list2_cleanup,
            ),
            0
        );
        assert_eq!(unsafe { GnuVector::len(snaps) }, 1);
        unsafe {
            let entry = GnuVector::get(snaps, 0);
            assert_eq!(GnuString::as_bytes(&raw const (*entry).id), b"snap-id");
            assert_eq!(GnuString::as_bytes(&raw const (*entry).name), b"gs1");
            assert_eq!(
                GnuString::as_bytes(&raw const (*entry).image_snap_name),
                b"gs1-member"
            );
            assert_eq!((*entry).state, 1);
            assert_eq!((*entry).namespace_type, 0);
            assert_eq!(GnuVector::len(&raw mut (*entry).image_snaps), 1);
            let member = GnuVector::get(&raw mut (*entry).image_snaps, 0);
            assert_eq!(
                GnuString::as_bytes(&raw const (*member).image_name),
                b"image"
            );
            assert_eq!((*member).pool_id, 3);
            assert_eq!((*member).snap_id, 42);
            GnuVector::destroy(snaps);
        }

        let (_error_storage, error_snaps) = snap2_vector();
        extern "C" fn fake_group_snap_list2_error(
            io: *mut c_void,
            _name: *const c_char,
            _snaps: *mut RbdGroupSnapInfo2,
            _count: *mut usize,
        ) -> c_int {
            assert_eq!(io, FAKE_IO);
            -libc::EIO
        }
        assert_eq!(
            group_snap_list2_body(
                FAKE_IO,
                c"group".as_ptr(),
                error_snaps,
                fake_group_snap_list2_error,
                rbd_group_snap_list2_cleanup,
            ),
            -libc::EIO
        );
        assert_eq!(unsafe { GnuVector::len(error_snaps) }, 1);
        unsafe {
            let entry = GnuVector::get(error_snaps, 0);
            assert_eq!(GnuString::as_bytes(&raw const (*entry).name), b"sentinel");
            GnuVector::destroy(error_snaps);
        }
    }

    /// `rbd_group_snap_get_info`: one v2 record.
    extern "C" fn fake_group_snap_get_info(
        io: *mut c_void,
        _group: *const c_char,
        _snap: *const c_char,
        info: *mut RbdGroupSnapInfo2,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        unsafe { info.write(snap2_record()) };
        0
    }

    /// A live C++ `group_snap_info2_t` with sentinel values.
    fn snap2_slot() -> (Box<[u64; 16]>, *mut GroupSnapInfo2) {
        let mut storage = Box::new([0u64; 16]);
        let slot = storage.as_mut_ptr().cast::<GroupSnapInfo2>();
        unsafe {
            GnuString::construct(&raw mut (*slot).id);
            GnuString::construct(&raw mut (*slot).name);
            GnuString::construct(&raw mut (*slot).image_snap_name);
            GnuString::assign(&raw mut (*slot).id, b"sentinel-id");
            GnuString::assign(&raw mut (*slot).name, b"sentinel");
            GnuString::assign(&raw mut (*slot).image_snap_name, b"sentinel-snap");
            (*slot).state = 7;
            (*slot).namespace_type = 7;
            GnuVector::construct(&raw mut (*slot).image_snaps);
        }
        (storage, slot)
    }

    /// X set: the struct is fully written on success and the C record freed;
    /// an error leaves every field untouched.
    #[test]
    fn group_snap_get_info_converts_and_leaves_on_error() {
        let (_storage, slot) = snap2_slot();
        assert_eq!(
            group_snap_get_info_body(
                FAKE_IO,
                c"group".as_ptr(),
                c"gs1".as_ptr(),
                slot,
                fake_group_snap_get_info,
                rbd_group_snap_get_info_cleanup,
            ),
            0
        );
        unsafe {
            assert_eq!(GnuString::as_bytes(&raw const (*slot).id), b"snap-id");
            assert_eq!(GnuString::as_bytes(&raw const (*slot).name), b"gs1");
            assert_eq!(
                GnuString::as_bytes(&raw const (*slot).image_snap_name),
                b"gs1-member"
            );
            assert_eq!((*slot).state, 1);
            assert_eq!((*slot).namespace_type, 0);
            assert_eq!(GnuVector::len(&raw mut (*slot).image_snaps), 1);
            let member = GnuVector::get(&raw mut (*slot).image_snaps, 0);
            assert_eq!(
                GnuString::as_bytes(&raw const (*member).image_name),
                b"image"
            );
            assert_eq!((*member).snap_id, 42);
            GnuVector::destroy(&raw mut (*slot).image_snaps);
            GnuString::destroy(&raw mut (*slot).id);
            GnuString::destroy(&raw mut (*slot).name);
            GnuString::destroy(&raw mut (*slot).image_snap_name);
        }

        let (_error_storage, error_slot) = snap2_slot();
        extern "C" fn fake_group_snap_get_info_error(
            io: *mut c_void,
            _group: *const c_char,
            _snap: *const c_char,
            _info: *mut RbdGroupSnapInfo2,
        ) -> c_int {
            assert_eq!(io, FAKE_IO);
            -libc::ENOENT
        }
        assert_eq!(
            group_snap_get_info_body(
                FAKE_IO,
                c"group".as_ptr(),
                c"missing".as_ptr(),
                error_slot,
                fake_group_snap_get_info_error,
                rbd_group_snap_get_info_cleanup,
            ),
            -libc::ENOENT
        );
        unsafe {
            assert_eq!(
                GnuString::as_bytes(&raw const (*error_slot).id),
                b"sentinel-id"
            );
            assert_eq!(
                GnuString::as_bytes(&raw const (*error_slot).name),
                b"sentinel"
            );
            assert_eq!((*error_slot).state, 7);
            assert_eq!((*error_slot).namespace_type, 7);
            assert_eq!(GnuVector::len(&raw mut (*error_slot).image_snaps), 0);
            GnuString::destroy(&raw mut (*error_slot).id);
            GnuString::destroy(&raw mut (*error_slot).name);
            GnuString::destroy(&raw mut (*error_slot).image_snap_name);
            GnuVector::destroy(&raw mut (*error_slot).image_snaps);
        }
    }

    /// Every S12 export refuses a null `IoCtx` word (and a null out-pointer)
    /// with -EINVAL before touching anything (spec section 12), and the two Z
    /// rows answer -ERANGE before the handle check.
    #[test]
    fn s12_null_handle_argument_checks() {
        let mut rbd = Rbd { empty: 0 };
        let this = &raw mut rbd;
        let group = c"group".as_ptr();
        let name = c"name".as_ptr();
        // A pointer to a zero word: `first_word` reads it as a null ioctx.
        let mut null_word = [0u64; 1];
        let null_io = null_word.as_mut_ptr().cast::<c_void>();
        // A non-null word, so the null out-pointer check is the one that fires.
        let mut io_word = [1u64; 1];
        let io = io_word.as_mut_ptr().cast::<c_void>();
        let mut id_storage = [0u64; 4];
        let id = id_storage.as_mut_ptr().cast::<GnuString>();
        let mut names_storage = [0u64; 3];
        let names = names_storage.as_mut_ptr().cast::<GnuVector<GnuString>>();
        let mut image_storage = [0u64; 3];
        let images = image_storage
            .as_mut_ptr()
            .cast::<GnuVector<GroupImageInfo>>();
        let mut snap_storage = [0u64; 3];
        let group_snaps = snap_storage.as_mut_ptr().cast::<GnuVector<GroupSnapInfo>>();
        let mut snap2_storage = [0u64; 3];
        let snap2s = snap2_storage
            .as_mut_ptr()
            .cast::<GnuVector<GroupSnapInfo2>>();
        let mut info_storage = [0u64; 16];
        let info = info_storage.as_mut_ptr().cast::<GroupSnapInfo2>();
        let mut progress_storage = [0u64; 1];
        let progress = progress_storage.as_mut_ptr().cast::<ProgressContext>();

        unsafe {
            GnuString::construct(id);
            GnuVector::construct(names);
            GnuVector::construct(images);
            GnuVector::construct(group_snaps);
            GnuVector::construct(snap2s);

            assert_eq!(rbd_group_list_cxx(this, null_io, names), -libc::EINVAL);
            assert_eq!(rbd_group_create_cxx(this, null_io, group), -libc::EINVAL);
            assert_eq!(
                rbd_group_get_id_cxx(this, null_io, group, id),
                -libc::EINVAL
            );
            assert_eq!(rbd_group_remove_cxx(this, null_io, group), -libc::EINVAL);
            assert_eq!(
                rbd_group_rename_cxx(this, null_io, group, name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_image_add_cxx(this, null_io, group, null_io, name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_image_add_cxx(this, io, group, null_io, name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_snap_list_cxx(
                    this,
                    null_io,
                    group,
                    group_snaps,
                    core::mem::size_of::<GroupSnapInfo>(),
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_image_list_cxx(
                    this,
                    null_io,
                    group,
                    images,
                    core::mem::size_of::<GroupImageInfo>(),
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_snap_list2_cxx(this, null_io, group, snap2s),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_snap_create_cxx(this, null_io, group, name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_snap_remove_cxx(this, null_io, group, name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_snap_rename_cxx(this, null_io, group, name, name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_image_remove_cxx(this, null_io, group, null_io, name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_snap_create2_cxx(this, null_io, group, name, 0),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_snap_get_info_cxx(this, null_io, group, name, info),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_snap_rollback_cxx(this, null_io, group, name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_image_remove_by_id_cxx(this, null_io, group, null_io, name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_snap_rollback_with_progress_cxx(this, null_io, group, name, progress),
                -libc::EINVAL
            );

            // Null out-pointers, with a non-null ioctx word.
            assert_eq!(
                rbd_group_list_cxx(this, io, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_get_id_cxx(this, io, group, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_snap_list_cxx(
                    this,
                    io,
                    group,
                    core::ptr::null_mut(),
                    core::mem::size_of::<GroupSnapInfo>(),
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_image_list_cxx(
                    this,
                    io,
                    group,
                    core::ptr::null_mut(),
                    core::mem::size_of::<GroupImageInfo>(),
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_snap_list2_cxx(this, io, group, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_group_snap_get_info_cxx(this, io, group, name, core::ptr::null_mut()),
                -libc::EINVAL
            );

            // Z: the C++ sizeof check precedes the handle checks.
            assert_eq!(
                rbd_group_snap_list_cxx(
                    this,
                    null_io,
                    group,
                    group_snaps,
                    core::mem::size_of::<GroupSnapInfo>() - 8,
                ),
                -libc::ERANGE
            );
            assert_eq!(
                rbd_group_image_list_cxx(
                    this,
                    null_io,
                    group,
                    images,
                    core::mem::size_of::<GroupImageInfo>() - 8,
                ),
                -libc::ERANGE
            );

            GnuString::destroy(id);
            GnuVector::destroy(names);
            GnuVector::destroy(images);
            GnuVector::destroy(group_snaps);
            GnuVector::destroy(snap2s);
        }
    }
}
