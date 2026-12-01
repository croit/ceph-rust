// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::Image` getters and small setters (spec section 13, step S5):
//! `stat`, `size`, `features`, `update_features`, `get_op_features`,
//! `get_flags`, `old_format`, `get_name`, `get_id`,
//! `get_block_name_prefix` (the first `sret` export), `parent_info` /
//! `parent_info2` / `get_parent`, `overlap`, `get_data_pool_id`,
//! `get_stripe_unit` / `get_stripe_count` (const members), `get_group`,
//! `get_migration_source_spec`, the create/access/modify timestamps,
//! `is_exclusive_lock_owner` and `set_image_notification`.
//!
//! Every one is a non-static member: the implicit `this` (the `Image`
//! object, one word: the C handle) comes first. A closed image
//! (`ctx == null`) answers the section 12 values: -EINVAL, 0, an empty
//! string, and out-parameters stay untouched on every error.
use super::layout::{GroupInfo, Image, LinkedImageSpec, SnapSpec};
use super::{cstr_bytes, guarded, image_ctx, string_fixed, string_probe};
use crate::{
    RbdGroupInfo, RbdImageInfo, RbdLinkedImageSpec, RbdSnapSpec, rbd_get_access_timestamp,
    rbd_get_block_name_prefix, rbd_get_create_timestamp, rbd_get_data_pool_id, rbd_get_features,
    rbd_get_flags, rbd_get_group, rbd_get_id, rbd_get_migration_source_spec,
    rbd_get_modify_timestamp, rbd_get_name, rbd_get_old_format, rbd_get_op_features,
    rbd_get_overlap, rbd_get_parent, rbd_get_size, rbd_get_stripe_count, rbd_get_stripe_unit,
    rbd_group_info_cleanup, rbd_is_exclusive_lock_owner, rbd_linked_image_spec_cleanup,
    rbd_set_image_notification, rbd_snap_spec_cleanup, rbd_stat, rbd_update_features,
};
use core::ffi::{c_int, c_void};
use gnucxx::GnuString;
use libc::timespec;

/// The C core signature of `rbd_stat`.
type StatGet = unsafe extern "C" fn(*mut c_void, *mut RbdImageInfo, usize) -> c_int;

/// One `stat` call; the core receives the real `RbdImageInfo` capacity.
unsafe fn stat_read(image: *mut c_void, stat: StatGet, info: *mut RbdImageInfo) -> c_int {
    unsafe { stat(image, info, core::mem::size_of::<RbdImageInfo>()) }
}

/// The C core signature of `rbd_get_group`.
type GroupGet = unsafe extern "C" fn(*mut c_void, *mut RbdGroupInfo, usize) -> c_int;

/// One `get_group` call: the core receives the real `RbdGroupInfo` capacity,
/// the name is taken over and the C struct freed with the C cleanup.
unsafe fn group_read(image: *mut c_void, get: GroupGet) -> Result<(Vec<u8>, i64), c_int> {
    let mut c_info: RbdGroupInfo = unsafe { core::mem::zeroed() };
    let rc = unsafe { get(image, &mut c_info, core::mem::size_of::<RbdGroupInfo>()) };
    if rc < 0 {
        return Err(rc);
    }
    let name = unsafe { cstr_bytes(c_info.name) }.to_vec();
    let pool = c_info.pool;
    unsafe { rbd_group_info_cleanup(&mut c_info, core::mem::size_of::<RbdGroupInfo>()) };
    Ok((name, pool))
}

/// The C core signature of `rbd_get_parent`.
type ParentGet =
    unsafe extern "C" fn(*mut c_void, *mut RbdLinkedImageSpec, *mut RbdSnapSpec) -> c_int;

/// The parent names taken over from one `rbd_get_parent` reply (allocated
/// strings, so names of any length).
#[derive(Debug, PartialEq)]
struct ParentNames {
    pool_name: Vec<u8>,
    image_name: Vec<u8>,
    image_id: Vec<u8>,
    snap_name: Vec<u8>,
}

/// One parent read through `rbd_get_parent`: the allocated strings are
/// taken over into byte vectors, then the C structs are freed with the C
/// cleanups (no fixed buffer, so parent names of any length work).
unsafe fn parent_names(image: *mut c_void, get: ParentGet) -> Result<ParentNames, c_int> {
    let mut c_image: RbdLinkedImageSpec = unsafe { core::mem::zeroed() };
    let mut c_snap: RbdSnapSpec = unsafe { core::mem::zeroed() };
    let rc = unsafe { get(image, &mut c_image, &mut c_snap) };
    let result = if rc < 0 {
        // Untouched: the caller's outs are not assigned.
        Err(rc)
    } else {
        Ok(ParentNames {
            pool_name: unsafe { cstr_bytes(c_image.pool_name) }.to_vec(),
            image_name: unsafe { cstr_bytes(c_image.image_name) }.to_vec(),
            image_id: unsafe { cstr_bytes(c_image.image_id) }.to_vec(),
            snap_name: unsafe { cstr_bytes(c_snap.name) }.to_vec(),
        })
    };
    // The core nulls both structs on failure, so the cleanups are no-ops
    // there and free the allocated strings on success.
    unsafe {
        rbd_linked_image_spec_cleanup(&mut c_image);
        rbd_snap_spec_cleanup(&mut c_snap);
    }
    result
}

/// Assign one parent name to its out; a null out is skipped.
unsafe fn parent_assign_string(out: *mut GnuString, bytes: &[u8]) {
    if !out.is_null() {
        unsafe { GnuString::assign(out, bytes) };
    }
}

/// `Image::stat(rbd_image_info_t&, size_t)`: W; the C++ layer ignores
/// `infosize` — stock ignores it too (spec section 9: `stat` has no size
/// check). The `rbd_image_info_t` is passed to the C core as-is (spec
/// section 4).
///
/// # Safety
/// `this` is a live `Image`; a non-null `info` is writable for one
/// `RbdImageInfo`.
#[unsafe(export_name = "_ZN6librbd5Image4statER16rbd_image_info_tm")]
pub unsafe extern "C-unwind" fn image_stat(
    this: *mut Image,
    info: *mut RbdImageInfo,
    _infosize: u64,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || info.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { stat_read(ctx, rbd_stat, info) })
}

/// `Image::size(uint64_t*)`: W, `set`.
///
/// # Safety
/// `this` is a live `Image`; a non-null `size` is writable for one `uint64_t`.
#[unsafe(export_name = "_ZN6librbd5Image4sizeEPm")]
pub unsafe extern "C-unwind" fn image_size(this: *mut Image, size: *mut u64) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || size.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_get_size(ctx, size) })
}

/// `Image::features(uint64_t*)`: W, `set`.
///
/// # Safety
/// As `image_size`; `features` is the image feature bits.
#[unsafe(export_name = "_ZN6librbd5Image8featuresEPm")]
pub unsafe extern "C-unwind" fn image_features(this: *mut Image, features: *mut u64) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || features.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_get_features(ctx, features) })
}

/// `Image::update_features(uint64_t, bool)`: W.
///
/// # Safety
/// `this` is a live, writable `Image`; `features` are the feature bits.
#[unsafe(export_name = "_ZN6librbd5Image15update_featuresEmb")]
pub unsafe extern "C-unwind" fn image_update_features(
    this: *mut Image,
    features: u64,
    enable: bool,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_update_features(ctx, features, u8::from(enable))
    })
}

/// `Image::get_op_features(uint64_t*)`: W, `set`.
///
/// # Safety
/// As `image_features`; `op_features` are the operation feature bits.
#[unsafe(export_name = "_ZN6librbd5Image15get_op_featuresEPm")]
pub unsafe extern "C-unwind" fn image_op_features(
    this: *mut Image,
    op_features: *mut u64,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || op_features.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_get_op_features(ctx, op_features)
    })
}

/// `Image::get_flags(uint64_t*)`: W, `set`.
///
/// # Safety
/// As `image_features`; `flags` are the head flags.
#[unsafe(export_name = "_ZN6librbd5Image9get_flagsEPm")]
pub unsafe extern "C-unwind" fn image_flags(this: *mut Image, flags: *mut u64) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || flags.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_get_flags(ctx, flags) })
}

/// `Image::old_format(uint8_t*)`: W, `set`.
///
/// # Safety
/// `this` is a live `Image`; a non-null `old` is writable for one byte.
#[unsafe(export_name = "_ZN6librbd5Image10old_formatEPh")]
pub unsafe extern "C-unwind" fn image_old_format(this: *mut Image, old: *mut u8) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || old.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_get_old_format(ctx, old) })
}

/// `Image::overlap(uint64_t*)`: W, `set`.
///
/// # Safety
/// As `image_size`; `overlap` is the parent overlap.
#[unsafe(export_name = "_ZN6librbd5Image7overlapEPm")]
pub unsafe extern "C-unwind" fn image_overlap(this: *mut Image, overlap: *mut u64) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || overlap.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_get_overlap(ctx, overlap) })
}

/// `Image::get_name(std::string*)`: S-out, `set`, always 0 (spec section 13, S5).
/// Two-phase read (probe, then the real capacity); the length is the one the
/// C core reports minus its NUL (spec section 9).
///
/// # Safety
/// `this` is a live `Image`; a non-null `name` is a live `std::string`.
#[unsafe(export_name = "_ZN6librbd5Image8get_nameEPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn image_get_name(this: *mut Image, name: *mut GnuString) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        match string_probe(
            |buffer, size| rbd_get_name(ctx, buffer, size),
            -libc::EINVAL,
        ) {
            Ok(bytes) => {
                GnuString::assign(name, &bytes);
                0
            }
            Err(rc) => rc,
        }
    })
}

/// `Image::get_id(std::string*)`: S-out, `set`; format-1 images are -EINVAL
/// with the string untouched (spec section 13, S5).
///
/// # Safety
/// As `image_get_name`.
#[unsafe(export_name = "_ZN6librbd5Image6get_idEPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn image_get_id(this: *mut Image, id: *mut GnuString) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || id.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        // An image id is a UUID (36 bytes); the core reports -ERANGE for
        // anything longer, so the capacity is part of the contract.
        match string_fixed::<256, _>(|buffer, capacity| rbd_get_id(ctx, buffer, capacity)) {
            Ok(bytes) => {
                GnuString::assign(id, &bytes);
                0
            }
            Err(rc) => rc,
        }
    })
}

// `Image::get_block_name_prefix()`: the first `sret` export — a non-trivial
// class returned by value. Never fails: a closed image or any core error
// constructs the empty string at the hidden result pointer (spec sections 6
// and 9).
//
// Safety: `out` is live `std::string` storage for the return value; `this`
// is a live `Image`.
gnucxx::sret! {
    symbol = "_ZN6librbd5Image21get_block_name_prefixB5cxx11Ev";
    pub unsafe extern "C-unwind" fn image_block_name_prefix(
        out: *mut GnuString,
        this: *mut Image
    ) -> *mut GnuString {
        let bytes = {
            let ctx = unsafe { image_ctx(this) };
            if ctx.is_null() {
                None
            } else {
                guarded(None, || unsafe {
                    string_fixed::<256, _>(|buffer, capacity| {
                        rbd_get_block_name_prefix(ctx, buffer, capacity)
                    })
                    .ok()
                })
            }
        };
        // Construct the result in place (ADR 0309); an error gives the empty
        // string.
        unsafe {
            GnuString::construct(out);
            if let Some(bytes) = bytes {
                GnuString::assign(out, &bytes);
            }
        }
        out
    }
}

/// `Image::get_data_pool_id()`: returns the pool id as C does; error -> 0.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image16get_data_pool_idEv")]
pub unsafe extern "C-unwind" fn image_data_pool_id(this: *mut Image) -> i64 {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return 0;
    }
    guarded(0, || unsafe {
        let id = rbd_get_data_pool_id(ctx);
        if id < 0 { 0 } else { id }
    })
}

/// `Image::get_parent(linked_image_spec_t*, snap_spec_t*)`: X, `set` — fully
/// written on success, untouched on every error; the C structs are converted
/// in place and freed with the C cleanups (spec section 13, S5 and its Note).
///
/// # Safety
/// `this` is a live `Image`; non-null `parent_image` and `parent_snap` are
/// live C++ structs.
#[unsafe(export_name = "_ZN6librbd5Image10get_parentEPNS_19linked_image_spec_tEPNS_11snap_spec_tE")]
pub unsafe extern "C-unwind" fn image_get_parent(
    this: *mut Image,
    parent_image: *mut LinkedImageSpec,
    parent_snap: *mut SnapSpec,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || parent_image.is_null() || parent_snap.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        let mut c_image: RbdLinkedImageSpec = core::mem::zeroed();
        let mut c_snap: RbdSnapSpec = core::mem::zeroed();
        let rc = rbd_get_parent(ctx, &mut c_image, &mut c_snap);
        if rc < 0 {
            // Untouched on every error (the C core zeros its own slots).
            return rc;
        }
        (*parent_image).pool_id = c_image.pool_id;
        GnuString::assign(
            &raw mut (*parent_image).pool_name,
            cstr_bytes(c_image.pool_name),
        );
        GnuString::assign(
            &raw mut (*parent_image).pool_namespace,
            cstr_bytes(c_image.pool_namespace),
        );
        GnuString::assign(
            &raw mut (*parent_image).image_id,
            cstr_bytes(c_image.image_id),
        );
        GnuString::assign(
            &raw mut (*parent_image).image_name,
            cstr_bytes(c_image.image_name),
        );
        (*parent_image).trash = c_image.trash;
        (*parent_snap).id = c_snap.id;
        (*parent_snap).namespace_type = c_snap.namespace_type;
        GnuString::assign(&raw mut (*parent_snap).name, cstr_bytes(c_snap.name));
        rbd_linked_image_spec_cleanup(&mut c_image);
        rbd_snap_spec_cleanup(&mut c_snap);
        0
    })
}

/// `Image::parent_info(std::string*, std::string*, std::string*)`: S-out x3,
/// `set`; a null out is skipped; on error all three stay untouched
/// (spec section 13, S5). Implemented over `rbd_get_parent` (allocated strings),
/// so parent names of any length work.
///
/// # Safety
/// `this` is a live `Image`; non-null outs are live `std::string`s.
#[unsafe(export_name = "_ZN6librbd5Image11parent_infoEPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEES7_S7_")]
pub unsafe extern "C-unwind" fn image_parent_info(
    this: *mut Image,
    pool_name: *mut GnuString,
    image_name: *mut GnuString,
    snap_name: *mut GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        let names = match parent_names(ctx, rbd_get_parent) {
            Ok(names) => names,
            // Untouched, all three.
            Err(rc) => return rc,
        };
        parent_assign_string(pool_name, &names.pool_name);
        parent_assign_string(image_name, &names.image_name);
        parent_assign_string(snap_name, &names.snap_name);
        0
    })
}

/// `Image::parent_info2(std::string*, std::string*, std::string*, std::string*)`:
/// S-out x4, `set`; null out = skip; on error all four stay untouched
/// (spec section 13, S5). Implemented over `rbd_get_parent` (allocated strings),
/// so parent names of any length work.
///
/// # Safety
/// As `image_parent_info`; the third out receives the parent image id.
#[unsafe(export_name = "_ZN6librbd5Image12parent_info2EPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEES7_S7_S7_")]
pub unsafe extern "C-unwind" fn image_parent_info2(
    this: *mut Image,
    pool_name: *mut GnuString,
    image_name: *mut GnuString,
    image_id: *mut GnuString,
    snap_name: *mut GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        let names = match parent_names(ctx, rbd_get_parent) {
            Ok(names) => names,
            // Untouched, all four.
            Err(rc) => return rc,
        };
        parent_assign_string(pool_name, &names.pool_name);
        parent_assign_string(image_name, &names.image_name);
        parent_assign_string(image_id, &names.image_id);
        parent_assign_string(snap_name, &names.snap_name);
        0
    })
}

/// `Image::get_group(group_info_t*, size_t)`: Z X, `set` — the C++ `sizeof`
/// check (-ERANGE) precedes everything, untouched; fully written on success
/// (spec section 13, S5).
///
/// # Safety
/// `this` is a live `Image`; a non-null `group_info` is a live C++ struct.
#[unsafe(export_name = "_ZN6librbd5Image9get_groupEPNS_12group_info_tEm")]
pub unsafe extern "C-unwind" fn image_get_group(
    this: *mut Image,
    group_info: *mut GroupInfo,
    size: u64,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if size != core::mem::size_of::<GroupInfo>() as u64 {
        return -libc::ERANGE;
    }
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || group_info.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        match group_read(ctx, rbd_get_group) {
            Ok((name, pool)) => {
                GnuString::assign(&raw mut (*group_info).name, &name);
                (*group_info).pool = pool;
                0
            }
            // Untouched on every error.
            Err(rc) => rc,
        }
    })
}

/// `Image::get_migration_source_spec(std::string*)`: S-out, `set`; on error
/// the string is untouched (spec section 13, S5). Two-phase read (probe,
/// then the real capacity).
///
/// # Safety
/// As `image_get_name`.
#[unsafe(export_name = "_ZN6librbd5Image25get_migration_source_specEPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn image_migration_source_spec(
    this: *mut Image,
    source_spec: *mut GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || source_spec.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        match string_probe(
            |buffer, size| rbd_get_migration_source_spec(ctx, buffer, size),
            -libc::ERANGE,
        ) {
            Ok(bytes) => {
                GnuString::assign(source_spec, &bytes);
                0
            }
            Err(rc) => rc,
        }
    })
}

/// `Image::get_create_timestamp(struct timespec*)`: W; the C core always
/// writes and always returns 0 (spec section 13, S5).
///
/// # Safety
/// `this` is a live `Image`; a non-null `timestamp` is writable for one
/// `timespec`.
#[unsafe(export_name = "_ZN6librbd5Image20get_create_timestampEP8timespec")]
pub unsafe extern "C-unwind" fn image_create_timestamp(
    this: *mut Image,
    timestamp: *mut timespec,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || timestamp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_get_create_timestamp(ctx, timestamp)
    })
}

/// `Image::get_access_timestamp(struct timespec*)`: W; always 0, always
/// written (spec section 13, S5).
///
/// # Safety
/// As `image_create_timestamp`.
#[unsafe(export_name = "_ZN6librbd5Image20get_access_timestampEP8timespec")]
pub unsafe extern "C-unwind" fn image_access_timestamp(
    this: *mut Image,
    timestamp: *mut timespec,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || timestamp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_get_access_timestamp(ctx, timestamp)
    })
}

/// `Image::get_modify_timestamp(struct timespec*)`: W; always 0, always
/// written (spec section 13, S5).
///
/// # Safety
/// As `image_create_timestamp`.
#[unsafe(export_name = "_ZN6librbd5Image20get_modify_timestampEP8timespec")]
pub unsafe extern "C-unwind" fn image_modify_timestamp(
    this: *mut Image,
    timestamp: *mut timespec,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || timestamp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_get_modify_timestamp(ctx, timestamp)
    })
}

/// `Image::is_exclusive_lock_owner(bool*)`: W, `set` — the C int is read into
/// a local and converted, as stock does, so the one-byte `bool` is never
/// written with a wider store.
///
/// # Safety
/// `this` is a live `Image`; a non-null `is_owner` is writable for one byte.
#[unsafe(export_name = "_ZN6librbd5Image23is_exclusive_lock_ownerEPb")]
pub unsafe extern "C-unwind" fn image_is_exclusive_lock_owner(
    this: *mut Image,
    is_owner: *mut bool,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || is_owner.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        let mut owner: c_int = 0;
        let rc = rbd_is_exclusive_lock_owner(ctx, &mut owner);
        if rc < 0 {
            // Untouched.
            return rc;
        }
        *is_owner = owner != 0;
        0
    })
}

/// `Image::set_image_notification(int, int)`: W.
///
/// # Safety
/// `this` is a live `Image`; `fd` is a valid descriptor of the given
/// `type` (`EVENT_TYPE_PIPE` / `EVENT_TYPE_EVENTFD`).
#[unsafe(export_name = "_ZN6librbd5Image22set_image_notificationEii")]
pub unsafe extern "C-unwind" fn image_set_image_notification(
    this: *mut Image,
    fd: c_int,
    type_: c_int,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_set_image_notification(ctx, fd, type_)
    })
}

/// `Image::get_stripe_unit() const`: returns the stripe unit; error -> 0.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZNK6librbd5Image15get_stripe_unitEv")]
pub unsafe extern "C-unwind" fn image_stripe_unit(this: *const Image) -> u64 {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return 0;
    }
    guarded(0, || unsafe {
        let mut unit = 0u64;
        if rbd_get_stripe_unit(ctx, &mut unit) < 0 {
            0
        } else {
            unit
        }
    })
}

/// `Image::get_stripe_count() const`: returns the stripe count; error -> 0.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZNK6librbd5Image16get_stripe_countEv")]
pub unsafe extern "C-unwind" fn image_stripe_count(this: *const Image) -> u64 {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return 0;
    }
    guarded(0, || unsafe {
        let mut count = 0u64;
        if rbd_get_stripe_count(ctx, &mut count) < 0 {
            0
        } else {
            count
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::c_char;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A closed `Image` on u64-aligned storage (a pointer needs 8-byte
    /// alignment); guard words after the 8-byte object catch any write through
    /// the implicit `this`.
    #[test]
    fn s5_closed_image_argument_checks() {
        let mut storage = [0u64; 3];
        storage[1] = 0x5a5a_5a5a_5a5a_5a5a;
        storage[2] = 0x5a5a_5a5a_5a5a_5a5a;
        let this = storage.as_mut_ptr().cast::<Image>();
        unsafe { (*this).ctx = core::ptr::null_mut() };
        let mut size = 0xDEAD_BEEF;
        let mut features = 0xDEAD_BEEF;
        let mut op_features = 0xDEAD_BEEF;
        let mut flags = 0xDEAD_BEEF;
        let mut overlap = 0xDEAD_BEEF;
        let mut old = 0xA5u8;
        let mut info: RbdImageInfo = unsafe { core::mem::zeroed() };
        let mut ts = timespec {
            tv_sec: 0xDEAD_BEEF,
            tv_nsec: 0xDEAD_BEEF,
        };
        let mut owner = true;
        unsafe {
            assert_eq!(
                image_stat(this, &mut info, core::mem::size_of::<RbdImageInfo>() as u64),
                -libc::EINVAL
            );
            assert_eq!(image_size(this, &mut size), -libc::EINVAL);
            assert_eq!(image_features(this, &mut features), -libc::EINVAL);
            assert_eq!(image_op_features(this, &mut op_features), -libc::EINVAL);
            assert_eq!(image_flags(this, &mut flags), -libc::EINVAL);
            assert_eq!(image_overlap(this, &mut overlap), -libc::EINVAL);
            assert_eq!(image_old_format(this, &mut old), -libc::EINVAL);
            assert_eq!(image_create_timestamp(this, &mut ts), -libc::EINVAL);
            assert_eq!(image_access_timestamp(this, &mut ts), -libc::EINVAL);
            assert_eq!(image_modify_timestamp(this, &mut ts), -libc::EINVAL);
            assert_eq!(
                image_is_exclusive_lock_owner(this, &mut owner),
                -libc::EINVAL
            );
            assert_eq!(image_set_image_notification(this, 0, 1), -libc::EINVAL);
            assert_eq!(image_update_features(this, 4, true), -libc::EINVAL);
            // String outs: null out and closed image are both -EINVAL.
            assert_eq!(image_get_name(this, core::ptr::null_mut()), -libc::EINVAL);
            assert_eq!(image_get_id(this, core::ptr::null_mut()), -libc::EINVAL);
            assert_eq!(
                image_migration_source_spec(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_get_parent(this, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_parent_info(
                    this,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_parent_info2(
                    this,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_get_group(this, core::ptr::null_mut(), 39),
                -libc::ERANGE
            );
            // Z: the sizeof check precedes the handle checks.
            assert_eq!(
                image_get_group(this, core::ptr::null_mut(), 41),
                -libc::ERANGE
            );
            assert_eq!(
                image_get_group(this, core::ptr::null_mut(), 40),
                -libc::EINVAL
            );
            // Value returns: a closed image gives 0.
            assert_eq!(image_data_pool_id(this), 0);
            assert_eq!(image_stripe_unit(this), 0);
            assert_eq!(image_stripe_count(this), 0);
            // sret: a closed image constructs the empty string at `out`.
            let mut str_storage = [0u64; 4];
            let out = str_storage.as_mut_ptr().cast::<GnuString>();
            assert_eq!(image_block_name_prefix(out, this), out);
            assert_eq!(GnuString::as_bytes(out), b"");
            GnuString::destroy(out);
        }
        // The outs stayed untouched and `this` was never written through.
        assert_eq!(size, 0xDEAD_BEEF);
        assert_eq!(features, 0xDEAD_BEEF);
        assert_eq!(op_features, 0xDEAD_BEEF);
        assert_eq!(flags, 0xDEAD_BEEF);
        assert_eq!(overlap, 0xDEAD_BEEF);
        assert_eq!(old, 0xA5);
        assert_eq!(ts.tv_sec, 0xDEAD_BEEF);
        assert_eq!(ts.tv_nsec, 0xDEAD_BEEF);
        assert!(owner);
        assert_eq!(storage[1], 0x5a5a_5a5a_5a5a_5a5a);
        assert_eq!(storage[2], 0x5a5a_5a5a_5a5a_5a5a);
    }

    /// Null out-arguments are refused before the core; the word is never
    /// dereferenced because every call is refused first.
    #[test]
    fn s5_null_out_arguments() {
        let mut storage = [0x1234_5678_9abc_def0_u64, 0u64, 0u64];
        let this = storage.as_mut_ptr().cast::<Image>();
        unsafe { (*this).ctx = storage.as_ptr() as *mut c_void };
        unsafe {
            assert_eq!(image_stat(this, core::ptr::null_mut(), 100), -libc::EINVAL);
            assert_eq!(image_size(this, core::ptr::null_mut()), -libc::EINVAL);
            assert_eq!(image_features(this, core::ptr::null_mut()), -libc::EINVAL);
            assert_eq!(
                image_op_features(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(image_flags(this, core::ptr::null_mut()), -libc::EINVAL);
            assert_eq!(image_overlap(this, core::ptr::null_mut()), -libc::EINVAL);
            assert_eq!(image_old_format(this, core::ptr::null_mut()), -libc::EINVAL);
            assert_eq!(
                image_create_timestamp(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_access_timestamp(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_modify_timestamp(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_is_exclusive_lock_owner(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            // The Z check precedes the out-pointer check.
            assert_eq!(
                image_get_group(this, core::ptr::null_mut(), 39),
                -libc::ERANGE
            );
        }
    }

    // ---- capacity-to-the-core proofs (S4 list2 regression pattern) ----
    //
    // Every C entry point with an in/out size or count argument must receive
    // the real capacity of the buffer it writes into. The helpers below are
    // called with recording fakes that stand in for the C core: the recorded
    // capacity is what the core would see.

    static PROBE_CAPACITY: AtomicUsize = AtomicUsize::new(usize::MAX);
    static REAL_CAPACITY: AtomicUsize = AtomicUsize::new(usize::MAX);

    /// In/out-size string getter: the probe (null buffer) reports the
    /// required length and the refusal status; the real call fills the
    /// buffer. Records the capacity argument of both calls.
    extern "C" fn fake_inout_string(
        _image: *mut c_void,
        buffer: *mut c_char,
        size: *mut usize,
    ) -> c_int {
        const REQUIRED: usize = 5; // "abcd\0"
        if buffer.is_null() {
            PROBE_CAPACITY.store(unsafe { size.read() }, Ordering::SeqCst);
            unsafe { size.write(REQUIRED) };
            return -libc::EINVAL;
        }
        REAL_CAPACITY.store(unsafe { size.read() }, Ordering::SeqCst);
        unsafe {
            core::ptr::copy_nonoverlapping(b"abcd".as_ptr(), buffer.cast::<u8>(), 4);
            buffer.add(4).cast::<u8>().write(0);
            size.write(REQUIRED);
        }
        0
    }

    /// The two-phase probe passes capacity 0 to the probe call and the real
    /// buffer length to the read call (the capacity reaches the core).
    #[test]
    fn string_probe_passes_the_real_capacity_to_the_core() {
        let bytes = string_probe(
            |buffer, size| fake_inout_string(core::ptr::null_mut(), buffer, size),
            -libc::EINVAL,
        )
        .unwrap();
        assert_eq!(bytes, b"abcd");
        assert_eq!(PROBE_CAPACITY.load(Ordering::SeqCst), 0);
        assert_eq!(REAL_CAPACITY.load(Ordering::SeqCst), 5);
    }

    /// A core status other than the null-buffer refusal is returned as-is,
    /// before any read call.
    #[test]
    fn string_probe_returns_other_core_statuses_before_the_read() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        extern "C" fn failing_probe(
            _image: *mut c_void,
            _buffer: *mut c_char,
            _size: *mut usize,
        ) -> c_int {
            CALLS.fetch_add(1, Ordering::SeqCst);
            -libc::EIO
        }
        assert_eq!(
            string_probe(
                |buffer, size| failing_probe(core::ptr::null_mut(), buffer, size),
                -libc::EINVAL,
            ),
            Err(-libc::EIO)
        );
        // Only the probe call was made; the read call never happened.
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    }

    static FIXED_CAPACITY: AtomicUsize = AtomicUsize::new(usize::MAX);

    /// Fixed-capacity string getter; records the capacity argument.
    extern "C" fn fake_fixed_string(
        _image: *mut c_void,
        buffer: *mut c_char,
        capacity: usize,
    ) -> c_int {
        FIXED_CAPACITY.store(capacity, Ordering::SeqCst);
        if capacity < 5 {
            return -libc::ERANGE;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(b"abcd".as_ptr(), buffer.cast::<u8>(), 4);
            buffer.add(4).cast::<u8>().write(0);
        }
        0
    }

    /// The fixed-capacity read passes the buffer length to the core.
    #[test]
    fn string_fixed_passes_the_buffer_capacity_to_the_core() {
        let bytes = string_fixed::<256, _>(|buffer, capacity| {
            fake_fixed_string(core::ptr::null_mut(), buffer, capacity)
        })
        .unwrap();
        assert_eq!(bytes, b"abcd");
        assert_eq!(FIXED_CAPACITY.load(Ordering::SeqCst), 256);
    }

    static STAT_SIZE: AtomicUsize = AtomicUsize::new(usize::MAX);

    /// `stat` core: records the `infosize` argument.
    extern "C" fn fake_stat(
        _image: *mut c_void,
        info: *mut RbdImageInfo,
        infosize: usize,
    ) -> c_int {
        STAT_SIZE.store(infosize, Ordering::SeqCst);
        if infosize < core::mem::size_of::<RbdImageInfo>() {
            return -libc::ERANGE;
        }
        unsafe { info.write(core::mem::zeroed()) };
        0
    }

    /// `stat` passes the real `RbdImageInfo` capacity to the core.
    #[test]
    fn stat_read_passes_the_struct_size_to_the_core() {
        let mut info: RbdImageInfo = unsafe { core::mem::zeroed() };
        assert_eq!(
            unsafe { stat_read(core::ptr::null_mut(), fake_stat, &mut info) },
            0
        );
        assert_eq!(
            STAT_SIZE.load(Ordering::SeqCst),
            core::mem::size_of::<RbdImageInfo>()
        );
    }

    static GROUP_SIZE: AtomicUsize = AtomicUsize::new(usize::MAX);

    /// `get_group` core: records the `size` argument and fills a real
    /// NUL-terminated name (the C cleanup frees it).
    extern "C" fn fake_group(_image: *mut c_void, info: *mut RbdGroupInfo, size: usize) -> c_int {
        GROUP_SIZE.store(size, Ordering::SeqCst);
        if size != core::mem::size_of::<RbdGroupInfo>() {
            return -libc::ERANGE;
        }
        let name = unsafe { libc::strdup(c"ungrouped".as_ptr()) };
        unsafe { info.write(RbdGroupInfo { name, pool: -1 }) };
        0
    }

    /// `get_group` passes the real `RbdGroupInfo` capacity to the core (and
    /// the cleanup sees it too, via the same struct).
    #[test]
    fn group_read_passes_the_struct_size_to_the_core() {
        let (name, pool) = unsafe { group_read(core::ptr::null_mut(), fake_group) }.unwrap();
        assert_eq!(name, b"ungrouped");
        assert_eq!(pool, -1);
        assert_eq!(
            GROUP_SIZE.load(Ordering::SeqCst),
            core::mem::size_of::<RbdGroupInfo>()
        );
    }

    /// `parent` core: allocates all strings, with a pool name longer than
    /// the old fixed 4096-byte slots; the C cleanups free them.
    extern "C" fn fake_parent_long(
        _image: *mut c_void,
        parent_image: *mut RbdLinkedImageSpec,
        parent_snap: *mut RbdSnapSpec,
    ) -> c_int {
        const LEN: usize = 5000;
        let allocate = |bytes: &[u8]| -> *mut c_char {
            let mut with_nul = Vec::with_capacity(bytes.len() + 1);
            with_nul.extend_from_slice(bytes);
            with_nul.push(0);
            let pointer = unsafe { libc::malloc(with_nul.len()) }.cast::<c_char>();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    with_nul.as_ptr(),
                    pointer.cast::<u8>(),
                    with_nul.len(),
                )
            };
            pointer
        };
        let pool_name = allocate(&vec![b'x'; LEN]);
        let image_name = allocate(b"parent-image");
        let image_id = allocate(b"parent-id");
        let snap_name = allocate(b"parent-snap");
        unsafe {
            parent_image.write(RbdLinkedImageSpec {
                pool_id: 1,
                pool_name,
                pool_namespace: core::ptr::null_mut(),
                image_id,
                image_name,
                trash: false,
            });
            parent_snap.write(RbdSnapSpec {
                id: 7,
                namespace_type: 0,
                name: snap_name,
            });
        };
        0
    }

    /// The parent read carries names of any length (no fixed buffer).
    #[test]
    fn parent_names_carries_names_longer_than_the_old_fixed_slots() {
        let names = unsafe { parent_names(core::ptr::null_mut(), fake_parent_long) }.unwrap();
        assert_eq!(names.pool_name.len(), 5000);
        assert!(names.pool_name.iter().all(|b| *b == b'x'));
        assert_eq!(names.image_name, b"parent-image");
        assert_eq!(names.image_id, b"parent-id");
        assert_eq!(names.snap_name, b"parent-snap");
    }

    /// `parent` core failure: zeroed structs, no allocation; the cleanups
    /// are no-ops and the status is returned.
    extern "C" fn fake_parent_enoent(
        _image: *mut c_void,
        parent_image: *mut RbdLinkedImageSpec,
        parent_snap: *mut RbdSnapSpec,
    ) -> c_int {
        unsafe {
            parent_image.write(core::mem::zeroed());
            parent_snap.write(core::mem::zeroed());
        };
        -libc::ENOENT
    }

    #[test]
    fn parent_names_error_returns_the_status() {
        assert_eq!(
            unsafe { parent_names(core::ptr::null_mut(), fake_parent_enoent) },
            Err(-libc::ENOENT)
        );
    }

    /// In/out-size string getter: the probe reports the length, the read
    /// "succeeds" but reports a zero length — the guard refuses it.
    extern "C" fn fake_inout_zero_len(
        _image: *mut c_void,
        buffer: *mut c_char,
        size: *mut usize,
    ) -> c_int {
        if buffer.is_null() {
            unsafe { size.write(5) };
            return -libc::EINVAL;
        }
        unsafe { size.write(0) };
        0
    }

    #[test]
    fn string_probe_refuses_a_zero_length_success() {
        assert_eq!(
            string_probe(
                |buffer, size| fake_inout_zero_len(core::ptr::null_mut(), buffer, size),
                -libc::EINVAL,
            ),
            Err(-libc::EIO)
        );
    }
}
