// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::RBD` image management exports (spec section 13, steps S3 and S4):
//! the open family (S3) and create/create2/3/4, clone/2/3/4,
//! remove/remove_with_progress, rename, list, list2 and the feature string
//! conversions (S4), plus the two librbd-internal feature string symbols that
//! rbd-mirror imports (OQ 176 b, not in librbd.hpp).
//!
//! All are non-static members of `RBD`: the implicit `this` (the stateless
//! `RBD` object, unused) comes first. An `Image&` that already holds
//! a `ctx` is closed first and `ctx` is nulled before the attempt; on failure
//! it stays null (spec section 9). The asynchronous variants close
//! synchronously inside the call (which nulls `ctx`) and target `&image.ctx`:
//! the C core leaves the slot untouched until the completion fires, then
//! publishes the new handle (null on failure) before the callback, so the
//! observable state at callback time matches stock.
use super::layout::{AioCompletion, Image, ImageOptions, ImageSpec, ProgressContext};
use super::{cstr_bytes, first_word, guarded, progress_callback, read_growing};
use crate::aio_completion::{
    rbd_aio_open, rbd_aio_open_by_id, rbd_aio_open_by_id_read_only, rbd_aio_open_read_only,
};
use crate::create_api::{rbd_create, rbd_create2, rbd_create3, rbd_create4};
use crate::image_api::{rbd_open, rbd_open_by_id, rbd_open_by_id_read_only, rbd_open_read_only};
use crate::{
    RbdImageSpec, rbd_clone, rbd_clone2, rbd_clone3, rbd_clone4, rbd_features_from_string,
    rbd_image_spec_list_cleanup, rbd_list2, rbd_remove, rbd_remove_with_progress, rbd_rename,
};
use core::ffi::{c_char, c_int, c_void};
use gnucxx::{GnuString, GnuVector};

type SyncOpen =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut *mut c_void, *const c_char) -> c_int;
type AioOpen = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *mut *mut c_void,
    *const c_char,
    *mut c_void,
) -> c_int;

// Close the prior image of `image`, if any, and null `ctx` (spec section 9).
unsafe fn close_prior(image: *mut Image) {
    let ctx = unsafe { (*image).ctx };
    if !ctx.is_null() {
        let _ = guarded(-libc::EIO, || unsafe { crate::image_api::rbd_close(ctx) });
        unsafe { (*image).ctx = core::ptr::null_mut() };
    }
}

// Common body of the synchronous open exports.
unsafe fn open_sync(
    io: *mut c_void,
    image: *mut Image,
    name: *const c_char,
    snap_name: *const c_char,
    open: SyncOpen,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    unsafe { close_prior(image) };
    guarded(-libc::EIO, || unsafe {
        open(io, name, &raw mut (*image).ctx, snap_name)
    })
}

// Common body of the asynchronous open exports.
unsafe fn open_async(
    io: *mut c_void,
    image: *mut Image,
    name: *const c_char,
    snap_name: *const c_char,
    completion: *mut AioCompletion,
    open: AioOpen,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    unsafe { close_prior(image) };
    guarded(-libc::EIO, || unsafe {
        open(
            io,
            name,
            &raw mut (*image).ctx,
            snap_name,
            first_word(completion.cast::<c_void>()),
        )
    })
}

// ---- RBD::open / open_by_id ----

/// `RBD::open(IoCtx&, Image&, char const*)`.
///
/// # Safety
/// `io` and `image` are live objects; `name` is a NUL-terminated string.
#[unsafe(export_name = "_ZN6librbd3RBD4openERN8librados7v14_2_05IoCtxERNS_5ImageEPKc")]
pub unsafe extern "C-unwind" fn rbd_open_name(
    _this: *mut c_void,
    io: *mut c_void,
    image: *mut Image,
    name: *const c_char,
) -> c_int {
    unsafe { open_sync(io, image, name, core::ptr::null(), rbd_open) }
}

/// `RBD::open(IoCtx&, Image&, char const*, char const*)`.
///
/// # Safety
/// As `rbd_open_name`; `snap_name` is null or NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD4openERN8librados7v14_2_05IoCtxERNS_5ImageEPKcS8_")]
pub unsafe extern "C-unwind" fn rbd_open_name_snap(
    _this: *mut c_void,
    io: *mut c_void,
    image: *mut Image,
    name: *const c_char,
    snap_name: *const c_char,
) -> c_int {
    unsafe { open_sync(io, image, name, snap_name, rbd_open) }
}

/// `RBD::open_by_id(IoCtx&, Image&, char const*)`.
///
/// # Safety
/// As `rbd_open_name`; `id` is a NUL-terminated image id.
#[unsafe(export_name = "_ZN6librbd3RBD10open_by_idERN8librados7v14_2_05IoCtxERNS_5ImageEPKc")]
pub unsafe extern "C-unwind" fn rbd_open_id(
    _this: *mut c_void,
    io: *mut c_void,
    image: *mut Image,
    id: *const c_char,
) -> c_int {
    unsafe { open_sync(io, image, id, core::ptr::null(), rbd_open_by_id) }
}

/// `RBD::open_by_id(IoCtx&, Image&, char const*, char const*)`.
///
/// # Safety
/// As `rbd_open_id`; `snap_name` is null or NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD10open_by_idERN8librados7v14_2_05IoCtxERNS_5ImageEPKcS8_")]
pub unsafe extern "C-unwind" fn rbd_open_id_snap(
    _this: *mut c_void,
    io: *mut c_void,
    image: *mut Image,
    id: *const c_char,
    snap_name: *const c_char,
) -> c_int {
    unsafe { open_sync(io, image, id, snap_name, rbd_open_by_id) }
}

// ---- RBD::open_read_only / open_by_id_read_only ----

/// `RBD::open_read_only(IoCtx&, Image&, char const*, char const*)`.
///
/// # Safety
/// As `rbd_open_name`.
#[unsafe(export_name = "_ZN6librbd3RBD14open_read_onlyERN8librados7v14_2_05IoCtxERNS_5ImageEPKcS8_")]
pub unsafe extern "C-unwind" fn rbd_open_read_only_name_snap(
    _this: *mut c_void,
    io: *mut c_void,
    image: *mut Image,
    name: *const c_char,
    snap_name: *const c_char,
) -> c_int {
    unsafe { open_sync(io, image, name, snap_name, rbd_open_read_only) }
}

/// `RBD::open_by_id_read_only(IoCtx&, Image&, char const*, char const*)`.
///
/// # Safety
/// As `rbd_open_id`.
#[unsafe(export_name = "_ZN6librbd3RBD20open_by_id_read_onlyERN8librados7v14_2_05IoCtxERNS_5ImageEPKcS8_")]
pub unsafe extern "C-unwind" fn rbd_open_by_id_read_only_id_snap(
    _this: *mut c_void,
    io: *mut c_void,
    image: *mut Image,
    id: *const c_char,
    snap_name: *const c_char,
) -> c_int {
    unsafe { open_sync(io, image, id, snap_name, rbd_open_by_id_read_only) }
}

// ---- RBD::aio_open / aio_open_by_id / aio_open_read_only / aio_open_by_id_read_only ----

/// `RBD::aio_open(IoCtx&, Image&, char const*, char const*, AioCompletion*)`.
///
/// # Safety
/// As `rbd_open_name_snap`; `completion` is null or a live wrapper.
#[unsafe(export_name = "_ZN6librbd3RBD8aio_openERN8librados7v14_2_05IoCtxERNS_5ImageEPKcS8_PNS0_13AioCompletionE")]
pub unsafe extern "C-unwind" fn rbd_aio_open_name_snap(
    _this: *mut c_void,
    io: *mut c_void,
    image: *mut Image,
    name: *const c_char,
    snap_name: *const c_char,
    completion: *mut AioCompletion,
) -> c_int {
    unsafe { open_async(io, image, name, snap_name, completion, rbd_aio_open) }
}

/// `RBD::aio_open_by_id(IoCtx&, Image&, char const*, char const*, AioCompletion*)`.
///
/// # Safety
/// As `rbd_open_id_snap`; `completion` is null or a live wrapper.
#[unsafe(export_name = "_ZN6librbd3RBD14aio_open_by_idERN8librados7v14_2_05IoCtxERNS_5ImageEPKcS8_PNS0_13AioCompletionE")]
pub unsafe extern "C-unwind" fn rbd_aio_open_id_snap(
    _this: *mut c_void,
    io: *mut c_void,
    image: *mut Image,
    id: *const c_char,
    snap_name: *const c_char,
    completion: *mut AioCompletion,
) -> c_int {
    unsafe { open_async(io, image, id, snap_name, completion, rbd_aio_open_by_id) }
}

/// `RBD::aio_open_read_only(IoCtx&, Image&, char const*, char const*, AioCompletion*)`.
///
/// # Safety
/// As `rbd_open_read_only_name_snap`; `completion` is null or a live wrapper.
#[unsafe(export_name = "_ZN6librbd3RBD18aio_open_read_onlyERN8librados7v14_2_05IoCtxERNS_5ImageEPKcS8_PNS0_13AioCompletionE")]
pub unsafe extern "C-unwind" fn rbd_aio_open_read_only_name_snap(
    _this: *mut c_void,
    io: *mut c_void,
    image: *mut Image,
    name: *const c_char,
    snap_name: *const c_char,
    completion: *mut AioCompletion,
) -> c_int {
    unsafe {
        open_async(
            io,
            image,
            name,
            snap_name,
            completion,
            rbd_aio_open_read_only,
        )
    }
}

/// `RBD::aio_open_by_id_read_only(IoCtx&, Image&, char const*, char const*, AioCompletion*)`.
///
/// # Safety
/// As `rbd_open_by_id_read_only_id_snap`; `completion` is null or a live wrapper.
#[unsafe(export_name = "_ZN6librbd3RBD24aio_open_by_id_read_onlyERN8librados7v14_2_05IoCtxERNS_5ImageEPKcS8_PNS0_13AioCompletionE")]
pub unsafe extern "C-unwind" fn rbd_aio_open_by_id_read_only_id_snap(
    _this: *mut c_void,
    io: *mut c_void,
    image: *mut Image,
    id: *const c_char,
    snap_name: *const c_char,
    completion: *mut AioCompletion,
) -> c_int {
    unsafe {
        open_async(
            io,
            image,
            id,
            snap_name,
            completion,
            rbd_aio_open_by_id_read_only,
        )
    }
}

// ---- S4: create family ----

/// `RBD::create(IoCtx&, char const*, uint64_t, int*)`.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `name` is NUL-terminated; a non-null
/// `order` is writable for one `int`.
#[unsafe(export_name = "_ZN6librbd3RBD6createERN8librados7v14_2_05IoCtxEPKcmPi")]
pub unsafe extern "C-unwind" fn rbd_create_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    name: *const c_char,
    size: u64,
    order: *mut c_int,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_create(io, name, size, order) })
}

/// `RBD::create2(IoCtx&, char const*, uint64_t, uint64_t, int*)`.
///
/// # Safety
/// As `rbd_create_cxx`; `features` are the image feature bits.
#[unsafe(export_name = "_ZN6librbd3RBD7create2ERN8librados7v14_2_05IoCtxEPKcmmPi")]
pub unsafe extern "C-unwind" fn rbd_create2_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    name: *const c_char,
    size: u64,
    features: u64,
    order: *mut c_int,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_create2(io, name, size, features, order)
    })
}

/// `RBD::create3(IoCtx&, char const*, uint64_t, uint64_t, int*, uint64_t, uint64_t)`.
///
/// # Safety
/// As `rbd_create2_cxx`; `stripe_unit` and `stripe_count` are the stripe
/// geometry.
#[unsafe(export_name = "_ZN6librbd3RBD7create3ERN8librados7v14_2_05IoCtxEPKcmmPimm")]
pub unsafe extern "C-unwind" fn rbd_create3_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    name: *const c_char,
    size: u64,
    features: u64,
    order: *mut c_int,
    stripe_unit: u64,
    stripe_count: u64,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_create3(io, name, size, features, order, stripe_unit, stripe_count)
    })
}

/// `RBD::create4(IoCtx&, char const*, uint64_t, ImageOptions&)`.
///
/// # Safety
/// As `rbd_create_cxx`; `options` is null or a live `ImageOptions`.
#[unsafe(export_name = "_ZN6librbd3RBD7create4ERN8librados7v14_2_05IoCtxEPKcmRNS_12ImageOptionsE")]
pub unsafe extern "C-unwind" fn rbd_create4_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    name: *const c_char,
    size: u64,
    options: *mut ImageOptions,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let opts = if options.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { (*options).opts }
    };
    if opts.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_create4(io, name, size, opts) })
}

// ---- S4: clone family ----

/// `RBD::clone(IoCtx&, char const*, char const*, IoCtx&, char const*, uint64_t, int*)`.
///
/// # Safety
/// `p_io` and `c_io` are live `librados::IoCtx&`; `p_name`, `p_snapname` and
/// `c_name` are NUL-terminated; a non-null `c_order` is writable for one
/// `int`.
#[unsafe(export_name = "_ZN6librbd3RBD5cloneERN8librados7v14_2_05IoCtxEPKcS6_S4_S6_mPi")]
pub unsafe extern "C-unwind" fn rbd_clone_cxx(
    _this: *mut c_void,
    p_io: *mut c_void,
    p_name: *const c_char,
    p_snapname: *const c_char,
    c_io: *mut c_void,
    c_name: *const c_char,
    features: u64,
    c_order: *mut c_int,
) -> c_int {
    let p_io = unsafe { first_word(p_io) };
    let c_io = unsafe { first_word(c_io) };
    if p_io.is_null()
        || c_io.is_null()
        || p_name.is_null()
        || p_snapname.is_null()
        || c_name.is_null()
    {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_clone(p_io, p_name, p_snapname, c_io, c_name, features, c_order)
    })
}

/// `RBD::clone2(IoCtx&, char const*, char const*, IoCtx&, char const*, uint64_t, int*, uint64_t, int)`.
///
/// # Safety
/// As `rbd_clone_cxx`; `stripe_unit` and `stripe_count` are the stripe
/// geometry. The C++ `stripe_count` is an `int`, widened to the C core's
/// `uint64_t` as stock does.
#[unsafe(export_name = "_ZN6librbd3RBD6clone2ERN8librados7v14_2_05IoCtxEPKcS6_S4_S6_mPimi")]
pub unsafe extern "C-unwind" fn rbd_clone2_cxx(
    _this: *mut c_void,
    p_io: *mut c_void,
    p_name: *const c_char,
    p_snapname: *const c_char,
    c_io: *mut c_void,
    c_name: *const c_char,
    features: u64,
    c_order: *mut c_int,
    stripe_unit: u64,
    stripe_count: c_int,
) -> c_int {
    let p_io = unsafe { first_word(p_io) };
    let c_io = unsafe { first_word(c_io) };
    if p_io.is_null()
        || c_io.is_null()
        || p_name.is_null()
        || p_snapname.is_null()
        || c_name.is_null()
    {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_clone2(
            p_io,
            p_name,
            p_snapname,
            c_io,
            c_name,
            features,
            c_order,
            stripe_unit,
            stripe_count as u64,
        )
    })
}

/// `RBD::clone3(IoCtx&, char const*, char const*, IoCtx&, char const*, ImageOptions&)`.
///
/// # Safety
/// As `rbd_clone_cxx`; `options` is null or a live `ImageOptions`.
#[unsafe(export_name = "_ZN6librbd3RBD6clone3ERN8librados7v14_2_05IoCtxEPKcS6_S4_S6_RNS_12ImageOptionsE")]
pub unsafe extern "C-unwind" fn rbd_clone3_cxx(
    _this: *mut c_void,
    p_io: *mut c_void,
    p_name: *const c_char,
    p_snapname: *const c_char,
    c_io: *mut c_void,
    c_name: *const c_char,
    options: *mut ImageOptions,
) -> c_int {
    let p_io = unsafe { first_word(p_io) };
    let c_io = unsafe { first_word(c_io) };
    if p_io.is_null()
        || c_io.is_null()
        || p_name.is_null()
        || p_snapname.is_null()
        || c_name.is_null()
    {
        return -libc::EINVAL;
    }
    let opts = if options.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { (*options).opts }
    };
    if opts.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_clone3(p_io, p_name, p_snapname, c_io, c_name, opts)
    })
}

/// `RBD::clone4(IoCtx&, char const*, uint64_t, IoCtx&, char const*, ImageOptions&)`.
///
/// # Safety
/// As `rbd_clone3_cxx`; `p_snap_id` is the parent snapshot id.
#[unsafe(export_name = "_ZN6librbd3RBD6clone4ERN8librados7v14_2_05IoCtxEPKcmS4_S6_RNS_12ImageOptionsE")]
pub unsafe extern "C-unwind" fn rbd_clone4_cxx(
    _this: *mut c_void,
    p_io: *mut c_void,
    p_name: *const c_char,
    p_snap_id: u64,
    c_io: *mut c_void,
    c_name: *const c_char,
    options: *mut ImageOptions,
) -> c_int {
    let p_io = unsafe { first_word(p_io) };
    let c_io = unsafe { first_word(c_io) };
    if p_io.is_null() || c_io.is_null() || p_name.is_null() || c_name.is_null() {
        return -libc::EINVAL;
    }
    let opts = if options.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { (*options).opts }
    };
    if opts.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_clone4(
            p_io,
            p_name,
            p_snap_id,
            c_io,
            c_name,
            opts,
            core::ptr::null(),
            core::ptr::null(),
        )
    })
}

// ---- S4: remove / rename ----

/// `RBD::remove(IoCtx&, char const*)`.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `name` is NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD6removeERN8librados7v14_2_05IoCtxEPKc")]
pub unsafe extern "C-unwind" fn rbd_remove_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_remove(io, name) })
}

/// `RBD::remove_with_progress(IoCtx&, char const*, ProgressContext&)`.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `name` is NUL-terminated; `pctx` is
/// null or an app-owned `ProgressContext` that outlives the call.
#[unsafe(export_name = "_ZN6librbd3RBD20remove_with_progressERN8librados7v14_2_05IoCtxEPKcRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn rbd_remove_with_progress_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    name: *const c_char,
    pctx: *mut ProgressContext,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_remove_with_progress(io, name, progress_callback(pctx), pctx.cast::<c_void>())
    })
}

/// `RBD::rename(IoCtx&, char const*, char const*)`.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; both names are NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD6renameERN8librados7v14_2_05IoCtxEPKcS6_")]
pub unsafe extern "C-unwind" fn rbd_rename_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    srcname: *const c_char,
    destname: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || srcname.is_null() || destname.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_rename(io, srcname, destname) })
}

// ---- S4: list / list2 ----

/// Every entry of `rbd_list2`: read through [read_growing], which grows on
/// `-ERANGE` when the directory changed between probe and read, and hand back
/// the filled caller-owned C array.
///
/// # Safety
/// `io` is a live ioctx.
unsafe fn list2_entries(io: *mut c_void) -> Result<Vec<RbdImageSpec>, c_int> {
    let filled = read_growing(
        "image list",
        0,
        RbdImageSpec {
            id: core::ptr::null_mut(),
            name: core::ptr::null_mut(),
        },
        |pointer, capacity| unsafe { rbd_list2(io, pointer, capacity) },
    )?;
    let mut entries = filled.entries;
    entries.truncate(filled.count.min(entries.len()));
    Ok(entries)
}

/// `RBD::list(IoCtx&, std::vector<std::string>&)`: V rep-ok — the caller's
/// vector is replaced only on success, with the `list2` names in `list2`
/// order (spec section 13, S4).
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `names` is null or a live
/// `std::vector<std::string>`.
#[unsafe(export_name = "_ZN6librbd3RBD4listERN8librados7v14_2_05IoCtxERSt6vectorINSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESaISB_EE")]
pub unsafe extern "C-unwind" fn rbd_list_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    names: *mut GnuVector<GnuString>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || names.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        let entries = match list2_entries(io) {
            Ok(entries) => entries,
            Err(rc) => return rc,
        };
        GnuVector::clear(names);
        for entry in &entries {
            GnuVector::push_with(names, |slot| {
                GnuString::construct_from(slot, cstr_bytes(entry.name));
            });
        }
        rbd_image_spec_list_cleanup(entries.as_ptr().cast_mut(), entries.len());
        0
    })
}

/// `RBD::list2(IoCtx&, std::vector<image_spec_t>*)`: V rep — cleared first
/// (spec section 13, S4).
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `images` is null or a live
/// `std::vector<image_spec_t>`.
#[unsafe(export_name = "_ZN6librbd3RBD5list2ERN8librados7v14_2_05IoCtxEPSt6vectorINS_12image_spec_tESaIS6_EE")]
pub unsafe extern "C-unwind" fn rbd_list2_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    images: *mut GnuVector<ImageSpec>,
) -> c_int {
    if images.is_null() {
        return -libc::EINVAL;
    }
    // V rep: cleared first; on every error the vector is left cleared
    // (spec section 13, S4).
    unsafe { GnuVector::clear(images) };
    let io = unsafe { first_word(io) };
    if io.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        let entries = match list2_entries(io) {
            Ok(entries) => entries,
            Err(rc) => return rc,
        };
        for entry in &entries {
            GnuVector::push_with(images, |slot| {
                GnuString::construct_from(&raw mut (*slot).id, cstr_bytes(entry.id));
                GnuString::construct_from(&raw mut (*slot).name, cstr_bytes(entry.name));
            });
        }
        rbd_image_spec_list_cleanup(entries.as_ptr().cast_mut(), entries.len());
        0
    })
}

// ---- S4: feature strings ----

/// `RBD::features_to_string(uint64_t, std::string*)`: S-out set-any — the
/// known names are assigned before the error check, so -EINVAL still leaves
/// them (spec section 13, S4).
///
/// # Safety
/// `out` is null or a live `std::string`.
#[unsafe(export_name = "_ZN6librbd3RBD18features_to_stringEmPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn rbd_features_to_string_cxx(
    _this: *mut c_void,
    features: u64,
    out: *mut GnuString,
) -> c_int {
    if out.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        let (names, rc) = crate::feature_api::feature_string_partial(features);
        unsafe { GnuString::assign(out, &names) };
        rc
    })
}

/// `RBD::features_from_string(std::string, uint64_t*)`: the by-value string
/// is read, never destroyed; set-any — -EINVAL still leaves the bits parsed
/// so far (spec section 13, S4).
///
/// # Safety
/// `str_features` is null or a live `std::string`; `out` is null or
/// writable for one `uint64_t`.
#[unsafe(export_name = "_ZN6librbd3RBD20features_from_stringENSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPm")]
pub unsafe extern "C-unwind" fn rbd_features_from_string_cxx(
    _this: *mut c_void,
    str_features: *const GnuString,
    out: *mut u64,
) -> c_int {
    if str_features.is_null() || out.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        let bytes = GnuString::as_bytes(str_features);
        // The core parses a C string: an interior NUL would be truncated
        // silently, so reject it (spec section 9).
        if bytes.contains(&0) {
            return -libc::EINVAL;
        }
        let mut input = Vec::with_capacity(bytes.len() + 1);
        input.extend_from_slice(bytes);
        input.push(0);
        rbd_features_from_string(input.as_ptr().cast::<c_char>(), out)
    })
}

// ---- S4: librbd-internal feature strings (OQ 176 b, rbd-mirror imports) ----
//
// Not in librbd.hpp, so not in the 286-symbol manifest. The `std::ostream*`
// is a diagnostics channel that we do not write: `basic_ostream::write` and
// `operator<<` are inlined templates with no exported symbol, so a generic
// stream write would need fragile vtable surgery; the exact stock diagnostic
// text is not confirmed against stock (spec section 13, S4 OPEN note). The
// return value — the feature names / bits that rbd-mirror consumes — is the
// contract.

// `librbd::rbd_features_to_string[abi:cxx11](uint64_t, std::ostream*)`:
// returns the feature name list by value (`sret`); the stream is untouched.
gnucxx::sret! {
    symbol = "_ZN6librbd22rbd_features_to_stringB5cxx11EmPSo";
    pub unsafe extern "C-unwind" fn rbd_features_to_string_stream(
        out: *mut GnuString,
        features: u64,
        _stream: *mut c_void
    ) -> *mut GnuString {
        guarded(out, || {
            let (names, _) = crate::feature_api::feature_string_partial(features);
            unsafe { GnuString::construct_from(out, &names) };
            out
        })
    }
}

/// `librbd::rbd_features_from_string(std::string const&, std::ostream*)`:
/// returns the feature bits parsed (all of them on success); on a parse
/// error the bits parsed so far are returned, as in the C set-any contract.
/// The stream is untouched (see the section note).
///
/// # Safety
/// `str_features` is null or a live `std::string`.
#[unsafe(export_name = "_ZN6librbd24rbd_features_from_stringERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSo")]
pub unsafe extern "C-unwind" fn rbd_features_from_string_stream(
    str_features: *const GnuString,
    _stream: *mut c_void,
) -> u64 {
    let mut features = 0u64;
    let _ = guarded(-libc::EIO, || unsafe {
        if str_features.is_null() {
            return -libc::EINVAL;
        }
        let bytes = GnuString::as_bytes(str_features);
        if bytes.contains(&0) {
            return -libc::EINVAL;
        }
        let mut input = Vec::with_capacity(bytes.len() + 1);
        input.extend_from_slice(bytes);
        input.push(0);
        rbd_features_from_string(input.as_ptr().cast::<c_char>(), &mut features)
    });
    features
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One live-looking `librados::IoCtx&`: its first word is non-null so the
    /// wrappers pass the io check and reach the name/out checks. The word is
    /// never dereferenced because every call is refused before the core.
    fn fake_io() -> *mut c_void {
        static FAKE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x1234);
        FAKE.as_ptr().cast::<c_void>()
    }

    /// Every S4 method takes the implicit `this` first and never writes
    /// through it: guard words after the 1-byte `RBD` catch it. A null
    /// `IoCtx` first word is -EINVAL (spec section 12).
    #[test]
    fn s4_methods_take_this_first_and_check_the_io() {
        let mut storage = [0x5a5a_5a5a_5a5a_5a5a_u64; 3];
        let this = storage.as_mut_ptr().cast::<c_void>();
        let name = c"s4test".as_ptr();
        let mut order = 0;
        unsafe {
            assert_eq!(
                rbd_create_cxx(this, core::ptr::null_mut(), name, 1 << 20, &mut order),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_create2_cxx(this, core::ptr::null_mut(), name, 1 << 20, 61, &mut order),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_create3_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    1 << 20,
                    61,
                    &mut order,
                    4096,
                    2
                ),
                -libc::EINVAL
            );
            let mut options = [0u64; 1];
            assert_eq!(
                rbd_create4_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    1 << 20,
                    options.as_mut_ptr().cast::<ImageOptions>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_clone_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    name,
                    core::ptr::null_mut(),
                    name,
                    61,
                    &mut order
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_clone2_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    name,
                    core::ptr::null_mut(),
                    name,
                    61,
                    &mut order,
                    4096,
                    2
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_clone3_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    name,
                    core::ptr::null_mut(),
                    name,
                    options.as_mut_ptr().cast::<ImageOptions>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_clone4_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    1,
                    core::ptr::null_mut(),
                    name,
                    options.as_mut_ptr().cast::<ImageOptions>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_remove_cxx(this, core::ptr::null_mut(), name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_remove_with_progress_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_rename_cxx(this, core::ptr::null_mut(), name, name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_list_cxx(this, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_list2_cxx(this, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_features_to_string_cxx(this, 61, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_features_from_string_cxx(this, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL
            );
        }
        assert_eq!(storage[1], 0x5a5a_5a5a_5a5a_5a5a);
        assert_eq!(storage[2], 0x5a5a_5a5a_5a5a_5a5a);
    }

    /// Null names and null containers are refused before the core; a null
    /// `ImageOptions` handle is -EINVAL (spec section 12).
    #[test]
    fn s4_null_names_and_containers() {
        let io = fake_io();
        let name = c"s4test".as_ptr();
        let mut order = 0;
        let mut options = [0u64; 1];
        let opts = options.as_mut_ptr().cast::<ImageOptions>();
        unsafe {
            assert_eq!(
                rbd_create_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null_mut(),
                    1,
                    &mut order
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_create2_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null_mut(),
                    1,
                    61,
                    &mut order
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_create3_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null_mut(),
                    1,
                    61,
                    &mut order,
                    0,
                    0
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_create4_cxx(core::ptr::null_mut(), io, name, 1, opts),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_clone_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null_mut(),
                    name,
                    io,
                    name,
                    61,
                    &mut order
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_clone_cxx(
                    core::ptr::null_mut(),
                    io,
                    name,
                    core::ptr::null_mut(),
                    io,
                    name,
                    61,
                    &mut order
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_clone2_cxx(
                    core::ptr::null_mut(),
                    io,
                    name,
                    name,
                    io,
                    core::ptr::null_mut(),
                    61,
                    &mut order,
                    0,
                    0
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_clone3_cxx(
                    core::ptr::null_mut(),
                    io,
                    name,
                    name,
                    io,
                    name,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_clone3_cxx(core::ptr::null_mut(), io, name, name, io, name, opts),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_clone4_cxx(core::ptr::null_mut(), io, name, 1, io, name, opts),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_remove_cxx(core::ptr::null_mut(), io, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_remove_with_progress_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_rename_cxx(core::ptr::null_mut(), io, core::ptr::null_mut(), name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_rename_cxx(core::ptr::null_mut(), io, name, core::ptr::null_mut()),
                -libc::EINVAL
            );
            // A live (empty) vector with a null io is refused.
            let mut vec_storage = [0u64; 3];
            let names = vec_storage.as_mut_ptr().cast::<GnuVector<GnuString>>();
            GnuVector::construct(names);
            assert_eq!(
                rbd_list_cxx(core::ptr::null_mut(), core::ptr::null_mut(), names),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_list2_cxx(core::ptr::null_mut(), core::ptr::null_mut(), names.cast()),
                -libc::EINVAL
            );
            GnuVector::destroy(names);
            assert_eq!(
                rbd_list_cxx(core::ptr::null_mut(), io, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_list2_cxx(core::ptr::null_mut(), io, core::ptr::null_mut()),
                -libc::EINVAL
            );
        }
    }

    /// `features_to_string` and `features_from_string` round trip, including
    /// the default mask for empty input (spec section 9).
    #[test]
    fn feature_strings_round_trip() {
        let mut storage = [0u64; 4];
        let str = storage.as_mut_ptr().cast::<GnuString>();
        unsafe { GnuString::construct(str) };
        let mut features = 0u64;
        unsafe {
            let rc = rbd_features_to_string_cxx(core::ptr::null_mut(), 61, str);
            assert_eq!(rc, 0);
            assert_eq!(
                GnuString::as_bytes(str),
                b"deep-flatten,exclusive-lock,fast-diff,layering,object-map"
            );
            let rc = rbd_features_from_string_cxx(core::ptr::null_mut(), str, &mut features);
            assert_eq!(rc, 0);
            assert_eq!(features, 61);
            // Empty input selects the default mask.
            GnuString::assign(str, b"");
            let rc = rbd_features_from_string_cxx(core::ptr::null_mut(), str, &mut features);
            assert_eq!(rc, 0);
            assert_eq!(features, 61);
        }
        unsafe { GnuString::destroy(str) };
    }

    /// The set-any error state: -EINVAL still leaves the known names
    /// (features_to_string) and the bits parsed so far (features_from_string).
    #[test]
    fn feature_strings_keep_the_partial_state_on_error() {
        let mut storage = [0u64; 4];
        let str = storage.as_mut_ptr().cast::<GnuString>();
        unsafe { GnuString::construct(str) };
        let mut features = 0xDEAD_BEEF;
        unsafe {
            // Unknown bit 20: the five known names are assigned before the
            // error check.
            let rc = rbd_features_to_string_cxx(core::ptr::null_mut(), 61 | (1 << 20), str);
            assert_eq!(rc, -libc::EINVAL);
            assert_eq!(
                GnuString::as_bytes(str),
                b"deep-flatten,exclusive-lock,fast-diff,layering,object-map"
            );
            // Unknown name: the known bits are written before the error.
            GnuString::assign(str, b"layering,bogus");
            let rc = rbd_features_from_string_cxx(core::ptr::null_mut(), str, &mut features);
            assert_eq!(rc, -libc::EINVAL);
            assert_eq!(features, 1);
            // An interior NUL is rejected (spec section 9).
            let nul = [b'a', 0, b'b'];
            GnuString::assign(str, &nul);
            let rc = rbd_features_from_string_cxx(core::ptr::null_mut(), str, &mut features);
            assert_eq!(rc, -libc::EINVAL);
            assert_eq!(features, 1);
        }
        unsafe { GnuString::destroy(str) };
    }

    /// The rbd-mirror internal symbols: with a null stream the conversion is
    /// pure and the result is constructed in place at `out` (spec section 6,
    /// ADR 0309). The stream write path is asserted by `s4-create.cc`.
    #[test]
    fn internal_feature_strings_with_a_null_stream() {
        let mut storage = [0u64; 4];
        let str = storage.as_mut_ptr().cast::<GnuString>();
        unsafe { GnuString::construct(str) };
        let mut out_storage = [0u64; 4];
        let out = out_storage.as_mut_ptr().cast::<GnuString>();
        unsafe {
            let rc = rbd_features_to_string_stream(out, 61, core::ptr::null_mut());
            assert_eq!(rc, out);
            assert_eq!(
                GnuString::as_bytes(out),
                b"deep-flatten,exclusive-lock,fast-diff,layering,object-map"
            );
            let rc = rbd_features_to_string_stream(out, 61 | (1 << 20), core::ptr::null_mut());
            assert_eq!(rc, out);
            assert_eq!(
                GnuString::as_bytes(out),
                b"deep-flatten,exclusive-lock,fast-diff,layering,object-map"
            );
            GnuString::assign(str, b"layering");
            assert_eq!(
                rbd_features_from_string_stream(str, core::ptr::null_mut()),
                1
            );
            GnuString::assign(str, b"layering,bogus");
            assert_eq!(
                rbd_features_from_string_stream(str, core::ptr::null_mut()),
                1
            );
            GnuString::assign(str, b"bogus");
            assert_eq!(
                rbd_features_from_string_stream(str, core::ptr::null_mut()),
                0
            );
            assert_eq!(
                rbd_features_from_string_stream(core::ptr::null_mut(), core::ptr::null_mut()),
                0
            );
        }
        unsafe {
            GnuString::destroy(str);
            GnuString::destroy(out);
        }
    }
}
