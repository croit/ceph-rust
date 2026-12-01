// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::RBD`, `librbd::ImageOptions` and `librbd::PoolStats` exports
//! (spec section 13, step S2).
//!
//! Each class is one word holding our C handle (spec section 4): the C++
//! entry point reads it from `this`, calls the C core, and writes results
//! back. A null `this`, null handle or null out-pointer returns `-EINVAL`
//! (`bool` false, spec section 12) where stock would crash. `C1`/`C2` and
//! `D1`/`D2` are two exports of one implementation ([gnucxx::export_pair]).
use super::guarded;
use super::layout::{ImageOptions, PoolStats, Rbd};
use crate::image_api::{
    rbd_pool_stats_create, rbd_pool_stats_destroy, rbd_pool_stats_option_add_uint64,
};
use crate::image_options::{
    self, rbd_image_options_clear, rbd_image_options_create, rbd_image_options_destroy,
    rbd_image_options_get_uint64, rbd_image_options_is_empty, rbd_image_options_is_set,
    rbd_image_options_set_uint64, rbd_image_options_unset,
};
use core::ffi::{c_int, c_void};
use gnucxx::{GnuString, export_pair};

/// The options handle of `this`, null for a null object.
unsafe fn handle(this: *const ImageOptions) -> *mut c_void {
    if this.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { (*this).opts }
    }
}

// ---- librbd::RBD (empty class) ----

export_pair! {
    "_ZN6librbd3RBDC1Ev" => rbd_ctor_1, "_ZN6librbd3RBDC2Ev" => rbd_ctor_2;
    unsafe extern "C-unwind" fn rbd_ctor(_this: *mut Rbd) {}
}

export_pair! {
    "_ZN6librbd3RBDD1Ev" => rbd_dtor_1, "_ZN6librbd3RBDD2Ev" => rbd_dtor_2;
    unsafe extern "C-unwind" fn rbd_dtor(_this: *mut Rbd) {}
}

/// `RBD::version(int*, int*, int*)`: a non-static member, so the implicit
/// `this` comes first (Itanium C++ ABI) and is unused.
///
/// # Safety
/// Every non-null pointer is writable for one `int`.
#[unsafe(export_name = "_ZN6librbd3RBD7versionEPiS1_S1_")]
pub unsafe extern "C-unwind" fn rbd_version_cxx(
    _this: *mut Rbd,
    major: *mut c_int,
    minor: *mut c_int,
    extra: *mut c_int,
) {
    unsafe { crate::rbd_version(major, minor, extra) }
}

// ---- librbd::ImageOptions ----

export_pair! {
    "_ZN6librbd12ImageOptionsC1Ev" => options_ctor_default_1, "_ZN6librbd12ImageOptionsC2Ev" => options_ctor_default_2;
    unsafe extern "C-unwind" fn options_ctor_default(this: *mut ImageOptions) {
        if !this.is_null() {
            unsafe { rbd_image_options_create(&raw mut (*this).opts) }
        }
    }
}

export_pair! {
    "_ZN6librbd12ImageOptionsC1EPv" => options_ctor_ref_1, "_ZN6librbd12ImageOptionsC2EPv" => options_ctor_ref_2;
    unsafe extern "C-unwind" fn options_ctor_ref(this: *mut ImageOptions, opts: *mut c_void) {
        if !this.is_null() {
            let created = guarded(core::ptr::null_mut(), || unsafe {
                image_options::options_create_ref(opts)
            });
            unsafe { (*this).opts = created };
        }
    }
}

export_pair! {
    "_ZN6librbd12ImageOptionsC1ERKS0_" => options_ctor_copy_1, "_ZN6librbd12ImageOptionsC2ERKS0_" => options_ctor_copy_2;
    unsafe extern "C-unwind" fn options_ctor_copy(this: *mut ImageOptions, src: *const ImageOptions) {
        if !this.is_null() {
            let created = guarded(core::ptr::null_mut(), || unsafe {
                image_options::options_copy(handle(src))
            });
            unsafe { (*this).opts = created };
        }
    }
}

export_pair! {
    "_ZN6librbd12ImageOptionsD1Ev" => options_dtor_1, "_ZN6librbd12ImageOptionsD2Ev" => options_dtor_2;
    unsafe extern "C-unwind" fn options_dtor(this: *mut ImageOptions) {
        unsafe { rbd_image_options_destroy(handle(this)) }
    }
}

/// `ImageOptions::set(int, const std::string&)`.
///
/// # Safety
/// `this` is a live `ImageOptions` and `value` a live `std::string`.
#[unsafe(export_name = "_ZN6librbd12ImageOptions3setEiRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn options_set_string(
    this: *mut ImageOptions,
    name: c_int,
    value: *const GnuString,
) -> c_int {
    if value.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        image_options::options_set_bytes(handle(this), name, GnuString::as_bytes(value))
    })
}

/// `ImageOptions::set(int, uint64_t)`.
///
/// # Safety
/// `this` is a live `ImageOptions`.
#[unsafe(export_name = "_ZN6librbd12ImageOptions3setEim")]
pub unsafe extern "C-unwind" fn options_set_u64(
    this: *mut ImageOptions,
    name: c_int,
    value: u64,
) -> c_int {
    unsafe { rbd_image_options_set_uint64(handle(this), name, value) }
}

/// `ImageOptions::clear()`.
///
/// # Safety
/// `this` is a live `ImageOptions`.
#[unsafe(export_name = "_ZN6librbd12ImageOptions5clearEv")]
pub unsafe extern "C-unwind" fn options_clear(this: *mut ImageOptions) {
    unsafe { rbd_image_options_clear(handle(this)) }
}

/// `ImageOptions::unset(int)`.
///
/// # Safety
/// `this` is a live `ImageOptions`.
#[unsafe(export_name = "_ZN6librbd12ImageOptions5unsetEi")]
pub unsafe extern "C-unwind" fn options_unset(this: *mut ImageOptions, name: c_int) -> c_int {
    unsafe { rbd_image_options_unset(handle(this), name) }
}

/// `ImageOptions::is_set(int, bool*)`; `*out` is written only on success.
///
/// # Safety
/// `this` is a live `ImageOptions`; `out` is null or writable for one `bool`.
#[unsafe(export_name = "_ZN6librbd12ImageOptions6is_setEiPb")]
pub unsafe extern "C-unwind" fn options_is_set(
    this: *mut ImageOptions,
    name: c_int,
    out: *mut bool,
) -> c_int {
    unsafe { rbd_image_options_is_set(handle(this), name, out) }
}

/// `ImageOptions::get(int, std::string*) const`; `*out` is untouched on error.
///
/// # Safety
/// `this` is a live `ImageOptions`; `out` is null or a live `std::string`.
#[unsafe(export_name = "_ZNK6librbd12ImageOptions3getEiPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn options_get_string(
    this: *const ImageOptions,
    name: c_int,
    out: *mut GnuString,
) -> c_int {
    if out.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        match unsafe { image_options::options_get_bytes(handle(this), name) } {
            Ok(bytes) => {
                unsafe { GnuString::assign(out, &bytes) };
                0
            }
            Err(rc) => rc,
        }
    })
}

/// `ImageOptions::get(int, uint64_t*) const`; `*out` is untouched on error.
///
/// # Safety
/// `this` is a live `ImageOptions`; `out` is null or writable for one `u64`.
#[unsafe(export_name = "_ZNK6librbd12ImageOptions3getEiPm")]
pub unsafe extern "C-unwind" fn options_get_u64(
    this: *const ImageOptions,
    name: c_int,
    out: *mut u64,
) -> c_int {
    unsafe { rbd_image_options_get_uint64(handle(this), name, out) }
}

/// `ImageOptions::empty() const`; false for a null handle.
///
/// # Safety
/// `this` is a live `ImageOptions`.
#[unsafe(export_name = "_ZNK6librbd12ImageOptions5emptyEv")]
pub unsafe extern "C-unwind" fn options_empty(this: *const ImageOptions) -> bool {
    unsafe { rbd_image_options_is_empty(handle(this)) == 1 }
}

// ---- librbd::PoolStats ----

export_pair! {
    "_ZN6librbd9PoolStatsC1Ev" => pool_stats_ctor_1, "_ZN6librbd9PoolStatsC2Ev" => pool_stats_ctor_2;
    unsafe extern "C-unwind" fn pool_stats_ctor(this: *mut PoolStats) {
        if !this.is_null() {
            unsafe { rbd_pool_stats_create(&raw mut (*this).pool_stats) }
        }
    }
}

export_pair! {
    "_ZN6librbd9PoolStatsD1Ev" => pool_stats_dtor_1, "_ZN6librbd9PoolStatsD2Ev" => pool_stats_dtor_2;
    unsafe extern "C-unwind" fn pool_stats_dtor(this: *mut PoolStats) {
        if !this.is_null() {
            unsafe { rbd_pool_stats_destroy((*this).pool_stats) }
        }
    }
}

/// `PoolStats::add(rbd_pool_stat_option_t, uint64_t*)`.
///
/// # Safety
/// `this` is a live `PoolStats`; `value` stays writable until it is destroyed.
#[unsafe(export_name = "_ZN6librbd9PoolStats3addE22rbd_pool_stat_option_tPm")]
pub unsafe extern "C-unwind" fn pool_stats_add(
    this: *mut PoolStats,
    option: c_int,
    value: *mut u64,
) -> c_int {
    let stats = if this.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { (*this).pool_stats }
    };
    unsafe { rbd_pool_stats_option_add_uint64(stats, option, value) }
}
