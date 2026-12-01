// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::Image` mirror-image exports (spec section 13, step S14): the
//! enable/disable/promote/demote/resync transitions, mirror snapshots, the
//! per-image info/mode/status/global-status/instance-id reads and their aio
//! variants.
//!
//! Every one is a non-static member: the implicit `this` (the `Image` object,
//! one word: the C handle) comes first, and the body helpers take that handle
//! as a parameter, so a body that drops it fails in the unit tests, not only
//! on a cluster. A closed image (`ctx == null`) answers the section 12 values:
//! -EINVAL, and every out-parameter stays untouched on every error.
//!
//! The struct rows are `Z X`: the C++ `sizeof` check (-ERANGE) precedes
//! everything, and on success the C struct is converted in place and freed
//! with its C cleanup (spec section 9). The aio variants convert in the
//! completion finisher (spec section 7), which runs after the core result and
//! before the app callback, so the callback already sees the filled C++
//! struct.
use super::layout::{
    AioCompletion, Image, MirrorImageGlobalStatus, MirrorImageInfo, MirrorImageStatus,
};
use super::{cstr_bytes, first_word, guarded, image_ctx, string_probe};
use crate::aio_completion::submit_with_finisher;
use crate::image_api::{
    RbdMirrorImageGlobalStatus, RbdMirrorImageInfo, RbdMirrorImageStatus,
    rbd_aio_mirror_image_create_snapshot, rbd_aio_mirror_image_demote,
    rbd_aio_mirror_image_get_global_status, rbd_aio_mirror_image_get_info,
    rbd_aio_mirror_image_get_mode, rbd_aio_mirror_image_get_status, rbd_aio_mirror_image_promote,
    rbd_mirror_image_create_snapshot, rbd_mirror_image_create_snapshot2, rbd_mirror_image_demote,
    rbd_mirror_image_disable, rbd_mirror_image_enable, rbd_mirror_image_enable2,
    rbd_mirror_image_get_global_status, rbd_mirror_image_get_info,
    rbd_mirror_image_get_info_cleanup, rbd_mirror_image_get_instance_id, rbd_mirror_image_get_mode,
    rbd_mirror_image_get_status, rbd_mirror_image_global_status_cleanup, rbd_mirror_image_promote,
    rbd_mirror_image_resync, rbd_mirror_image_status_list_cleanup,
};
use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;
use gnucxx::{GnuString, GnuVector};

/// `RBD_MIRROR_IMAGE_DISABLED` (pinned `rbd_mirror_image_state_t`).
const MIRROR_IMAGE_DISABLED: c_int = 2;

/// The C completion handle of a `AioCompletion*`: its `pc` word, null for a
/// null wrapper or a failed constructor (spec section 7).
///
/// # Safety
/// `comp` is null or a live wrapper.
unsafe fn completion_handle(comp: *mut AioCompletion) -> *mut c_void {
    unsafe { first_word(comp.cast::<c_void>()) }
}

/// One C++ string member written from a C string in place (spec section 9).
///
/// # Safety
/// `dst` is a live `std::string`; `src` is the core's NUL-terminated string.
unsafe fn assign_string(dst: *mut GnuString, src: *const c_char) {
    unsafe { GnuString::assign(dst, cstr_bytes(src.cast_mut())) };
}

/// A zeroed `rbd_mirror_image_info_t` (the core fills it on success).
fn empty_c_info() -> RbdMirrorImageInfo {
    RbdMirrorImageInfo {
        global_id: null_mut(),
        state: 0,
        primary: false,
    }
}

/// A zeroed `rbd_mirror_image_status_t` (the core fills it on success).
fn empty_c_status() -> RbdMirrorImageStatus {
    RbdMirrorImageStatus {
        name: null_mut(),
        info: empty_c_info(),
        state: 0,
        description: null_mut(),
        last_update: 0,
        up: false,
    }
}

/// A zeroed `rbd_mirror_image_global_status_t` (the core fills it on success).
fn empty_c_global_status() -> RbdMirrorImageGlobalStatus {
    RbdMirrorImageGlobalStatus {
        name: null_mut(),
        info: empty_c_info(),
        site_statuses_count: 0,
        site_statuses: null_mut(),
    }
}

/// Free one C info slot (the C cleanup is null-safe).
fn free_info(info: &mut RbdMirrorImageInfo) {
    unsafe { rbd_mirror_image_get_info_cleanup(info) };
}

/// Free one C status slot: the C list cleanup over a single-entry array.
fn free_status(status: &mut RbdMirrorImageStatus) {
    let mut image_id: *mut c_char = null_mut();
    unsafe { rbd_mirror_image_status_list_cleanup(&mut image_id, status, 1) };
}

/// Free one C global-status slot.
fn free_global_status(status: &mut RbdMirrorImageGlobalStatus) {
    unsafe { rbd_mirror_image_global_status_cleanup(status) };
}

/// C `rbd_mirror_image_info_t` → C++ `mirror_image_info_t` in place (X).
///
/// # Safety
/// `info` is a live C++ struct; `c` is the core's filled C struct.
unsafe fn fill_info(info: *mut MirrorImageInfo, c: &RbdMirrorImageInfo) {
    unsafe {
        assign_string(&raw mut (*info).global_id, c.global_id);
        (*info).state = c.state;
        (*info).primary = c.primary;
    }
}

/// The `-ENOENT` suppression of the info rows: an image without a mirror
/// record is reported as disabled with status 0 (doc/spec/rustyrbd/
/// ffi-mirror-image.md, `rbd_mirror_image_get_info`).
///
/// # Safety
/// `info` is a live C++ struct.
unsafe fn fill_disabled_info(info: *mut MirrorImageInfo) {
    unsafe {
        GnuString::assign(&raw mut (*info).global_id, b"");
        (*info).state = MIRROR_IMAGE_DISABLED;
        (*info).primary = false;
    }
}

/// C `rbd_mirror_image_status_t` → C++ `mirror_image_status_t` in place (X).
///
/// # Safety
/// `status` is a live C++ struct; `c` is the core's filled C struct.
unsafe fn fill_status(status: *mut MirrorImageStatus, c: &RbdMirrorImageStatus) {
    unsafe {
        assign_string(&raw mut (*status).name, c.name);
        fill_info(&raw mut (*status).info, &c.info);
        (*status).state = c.state;
        assign_string(&raw mut (*status).description, c.description);
        (*status).last_update = c.last_update;
        (*status).up = c.up;
    }
}

/// C `rbd_mirror_image_global_status_t` → C++ `mirror_image_global_status_t`
/// in place (X `set`): the site statuses replace the caller's vector.
///
/// # Safety
/// `status` is a live C++ struct; `c` is the core's filled C struct.
unsafe fn fill_global_status(status: *mut MirrorImageGlobalStatus, c: &RbdMirrorImageGlobalStatus) {
    unsafe {
        assign_string(&raw mut (*status).name, c.name);
        fill_info(&raw mut (*status).info, &c.info);
        let sites = &raw mut (*status).site_statuses;
        GnuVector::clear(sites);
        for index in 0..c.site_statuses_count as usize {
            if c.site_statuses.is_null() {
                break;
            }
            let site = &*c.site_statuses.add(index);
            // A pushed element is uninitialised: its strings are constructed in
            // place (spec section 3), never assigned over.
            GnuVector::push_with(sites, |slot| {
                GnuString::construct_from(
                    &raw mut (*slot).mirror_uuid,
                    cstr_bytes(site.mirror_uuid),
                );
                (*slot).state = site.state;
                GnuString::construct_from(
                    &raw mut (*slot).description,
                    cstr_bytes(site.description),
                );
                (*slot).last_update = site.last_update;
                (*slot).up = site.up;
            });
        }
    }
}

// ---- bodies (testable through fakes standing in for the C core) ----

/// The C core signature of `rbd_mirror_image_get_info`.
type InfoGet = unsafe extern "C" fn(*mut c_void, *mut RbdMirrorImageInfo, usize) -> c_int;
/// The C core signature of `rbd_mirror_image_get_status`.
type StatusGet = unsafe extern "C" fn(*mut c_void, *mut RbdMirrorImageStatus, usize) -> c_int;
/// The C core signature of `rbd_mirror_image_get_global_status`.
type GlobalStatusGet =
    unsafe extern "C" fn(*mut c_void, *mut RbdMirrorImageGlobalStatus, usize) -> c_int;
/// The C core signature of `rbd_mirror_image_get_instance_id`.
type InstanceIdGet = unsafe extern "C" fn(*mut c_void, *mut c_char, *mut usize) -> c_int;

/// Body of `mirror_image_get_info` (X `set`): `-ENOENT` is suppressed to 0
/// with state DISABLED; every other error leaves the C++ struct untouched.
fn info_body(ctx: *mut c_void, info: *mut MirrorImageInfo, get: InfoGet) -> c_int {
    let mut c = empty_c_info();
    let rc = unsafe { get(ctx, &mut c, core::mem::size_of::<RbdMirrorImageInfo>()) };
    if rc == -libc::ENOENT {
        unsafe { fill_disabled_info(info) };
        free_info(&mut c);
        return 0;
    }
    if rc < 0 {
        return rc;
    }
    unsafe { fill_info(info, &c) };
    free_info(&mut c);
    0
}

/// Body of `mirror_image_get_status` (X `set`): on every error the C++ struct
/// is untouched.
fn status_body(ctx: *mut c_void, status: *mut MirrorImageStatus, get: StatusGet) -> c_int {
    let mut c = empty_c_status();
    let rc = unsafe { get(ctx, &mut c, core::mem::size_of::<RbdMirrorImageStatus>()) };
    if rc < 0 {
        return rc;
    }
    unsafe { fill_status(status, &c) };
    free_status(&mut c);
    0
}

/// Body of `mirror_image_get_global_status` (X `set`): on every error the
/// C++ struct is untouched.
fn global_status_body(
    ctx: *mut c_void,
    status: *mut MirrorImageGlobalStatus,
    get: GlobalStatusGet,
) -> c_int {
    let mut c = empty_c_global_status();
    let rc = unsafe {
        get(
            ctx,
            &mut c,
            core::mem::size_of::<RbdMirrorImageGlobalStatus>(),
        )
    };
    if rc < 0 {
        return rc;
    }
    unsafe { fill_global_status(status, &c) };
    free_global_status(&mut c);
    0
}

/// Body of `mirror_image_get_instance_id` (S-out `set`): two-phase read, the
/// string is assigned only on success (api/Mirror.cc image_get_instance_id).
fn instance_id_body(ctx: *mut c_void, id: *mut GnuString, get: InstanceIdGet) -> c_int {
    match string_probe(
        |buffer, size| unsafe { get(ctx, buffer, size) },
        -libc::ERANGE,
    ) {
        Ok(bytes) => {
            unsafe { GnuString::assign(id, &bytes) };
            0
        }
        Err(rc) => rc,
    }
}

// ---- aio conversion slots (spec section 7) ----

/// The app's C++ out-parameter of an in-flight aio call: the finisher on the
/// completing thread is its only writer.
struct OutPtr<T>(*mut T);

// SAFETY: the pointer moves into exactly one finisher; the caller keeps the
// object alive until the completion delivers (spec section 7).
unsafe impl<T> Send for OutPtr<T> {}

impl<T> OutPtr<T> {
    /// The app's out pointer; the method keeps the closure capture on the
    /// wrapper (a plain field read would capture the raw pointer itself and
    /// lose the `Send` impl above).
    fn ptr(&self) -> *mut T {
        self.0
    }
}

/// One C mirror struct owned by an in-flight aio call: the worker fills it,
/// the finisher converts it into the app's C++ struct and frees the C
/// allocations. The guard frees on drop too, so a synchronously refused
/// submit (its finisher is dropped unrun) leaks nothing.
struct COutput<T> {
    slot: Box<T>,
    free: fn(&mut T),
}

// SAFETY: the slot is owned by the completion's finisher alone; the core
// worker writes it before the finisher runs (spec section 7).
unsafe impl<T> Send for COutput<T> {}

impl<T> COutput<T> {
    fn new(value: T, free: fn(&mut T)) -> Self {
        Self {
            slot: Box::new(value),
            free,
        }
    }

    fn ptr(&mut self) -> *mut T {
        self.slot.as_mut()
    }

    fn value(&self) -> &T {
        &self.slot
    }
}

impl<T> Drop for COutput<T> {
    fn drop(&mut self) {
        (self.free)(self.slot.as_mut());
    }
}

/// The conversion finisher of `aio_mirror_image_get_info`.
fn info_finisher(
    c: COutput<RbdMirrorImageInfo>,
    out: OutPtr<MirrorImageInfo>,
) -> Box<dyn FnOnce(&mut isize) + Send> {
    Box::new(move |result| {
        if *result >= 0 {
            unsafe { fill_info(out.ptr(), c.value()) };
        }
        drop(c);
    })
}

/// The conversion finisher of `aio_mirror_image_get_status`.
fn status_finisher(
    c: COutput<RbdMirrorImageStatus>,
    out: OutPtr<MirrorImageStatus>,
) -> Box<dyn FnOnce(&mut isize) + Send> {
    Box::new(move |result| {
        if *result >= 0 {
            unsafe { fill_status(out.ptr(), c.value()) };
        }
        drop(c);
    })
}

/// The conversion finisher of `aio_mirror_image_get_global_status`.
fn global_status_finisher(
    c: COutput<RbdMirrorImageGlobalStatus>,
    out: OutPtr<MirrorImageGlobalStatus>,
) -> Box<dyn FnOnce(&mut isize) + Send> {
    Box::new(move |result| {
        if *result >= 0 {
            unsafe { fill_global_status(out.ptr(), c.value()) };
        }
        drop(c);
    })
}

/// Body of `aio_mirror_image_get_info` (A Z X): the C struct is filled on the
/// worker, converted into the app's C++ struct in the finisher and freed
/// there; on error the C++ struct is untouched.
fn aio_info_body(ctx: *mut c_void, info: *mut MirrorImageInfo, comp: *mut AioCompletion) -> c_int {
    let completion = unsafe { completion_handle(comp) };
    let mut c = COutput::new(empty_c_info(), free_info);
    let c_ptr = c.ptr();
    let finisher = info_finisher(c, OutPtr(info));
    unsafe {
        submit_with_finisher(completion, finisher, || {
            rbd_aio_mirror_image_get_info(
                ctx,
                c_ptr,
                core::mem::size_of::<RbdMirrorImageInfo>(),
                completion,
            )
        })
    }
}

/// Body of `aio_mirror_image_get_status` (A Z X): as `aio_info_body`.
fn aio_status_body(
    ctx: *mut c_void,
    status: *mut MirrorImageStatus,
    comp: *mut AioCompletion,
) -> c_int {
    let completion = unsafe { completion_handle(comp) };
    let mut c = COutput::new(empty_c_status(), free_status);
    let c_ptr = c.ptr();
    let finisher = status_finisher(c, OutPtr(status));
    unsafe {
        submit_with_finisher(completion, finisher, || {
            rbd_aio_mirror_image_get_status(
                ctx,
                c_ptr,
                core::mem::size_of::<RbdMirrorImageStatus>(),
                completion,
            )
        })
    }
}

/// Body of `aio_mirror_image_get_global_status` (A Z X): as `aio_info_body`.
fn aio_global_status_body(
    ctx: *mut c_void,
    status: *mut MirrorImageGlobalStatus,
    comp: *mut AioCompletion,
) -> c_int {
    let completion = unsafe { completion_handle(comp) };
    let mut c = COutput::new(empty_c_global_status(), free_global_status);
    let c_ptr = c.ptr();
    let finisher = global_status_finisher(c, OutPtr(status));
    unsafe {
        submit_with_finisher(completion, finisher, || {
            rbd_aio_mirror_image_get_global_status(
                ctx,
                c_ptr,
                core::mem::size_of::<RbdMirrorImageGlobalStatus>(),
                completion,
            )
        })
    }
}

// ---- exports ----

/// `Image::mirror_image_demote()`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image19mirror_image_demoteEv")]
pub unsafe extern "C-unwind" fn image_mirror_image_demote(this: *mut Image) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_mirror_image_demote(ctx) })
}

/// `Image::mirror_image_enable()`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image19mirror_image_enableEv")]
pub unsafe extern "C-unwind" fn image_mirror_image_enable(this: *mut Image) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_mirror_image_enable(ctx) })
}

/// `Image::mirror_image_resync()`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image19mirror_image_resyncEv")]
pub unsafe extern "C-unwind" fn image_mirror_image_resync(this: *mut Image) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_mirror_image_resync(ctx) })
}

/// `Image::mirror_image_disable(bool)`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image20mirror_image_disableEb")]
pub unsafe extern "C-unwind" fn image_mirror_image_disable(this: *mut Image, force: bool) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_mirror_image_disable(ctx, force)
    })
}

/// `Image::mirror_image_enable2(rbd_mirror_image_mode_t)`: W.
///
/// # Safety
/// `this` is a live `Image`; `mode` is a pinned `rbd_mirror_image_mode_t`.
#[unsafe(export_name = "_ZN6librbd5Image20mirror_image_enable2E23rbd_mirror_image_mode_t")]
pub unsafe extern "C-unwind" fn image_mirror_image_enable2(this: *mut Image, mode: c_int) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_mirror_image_enable2(ctx, mode)
    })
}

/// `Image::mirror_image_promote(bool)`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image20mirror_image_promoteEb")]
pub unsafe extern "C-unwind" fn image_mirror_image_promote(this: *mut Image, force: bool) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_mirror_image_promote(ctx, force)
    })
}

/// `Image::mirror_image_get_info(mirror_image_info_t*, uint64_t)`: Z X `set` —
/// the C++ `sizeof` check (-ERANGE) precedes everything; `-ENOENT` is
/// suppressed to 0 with state DISABLED (doc/spec/rustyrbd/
/// ffi-mirror-image.md, `rbd_mirror_image_get_info`).
///
/// # Safety
/// `this` is a live `Image`; a non-null `info` is a live C++ struct.
#[unsafe(export_name = "_ZN6librbd5Image21mirror_image_get_infoEPNS_19mirror_image_info_tEm")]
pub unsafe extern "C-unwind" fn image_mirror_image_get_info(
    this: *mut Image,
    info: *mut MirrorImageInfo,
    size: usize,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if size != core::mem::size_of::<MirrorImageInfo>() {
        return -libc::ERANGE;
    }
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || info.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        info_body(ctx, info, rbd_mirror_image_get_info)
    })
}

/// `Image::mirror_image_get_mode(rbd_mirror_image_mode_t*)`: W `set`; a
/// disabled image is -EINVAL and the out stays untouched (doc/spec/rustyrbd/
/// ffi-mirror-image.md, `rbd_mirror_image_get_mode`).
///
/// # Safety
/// `this` is a live `Image`; a non-null `mode` is writable for one `int`.
#[unsafe(export_name = "_ZN6librbd5Image21mirror_image_get_modeEP23rbd_mirror_image_mode_t")]
pub unsafe extern "C-unwind" fn image_mirror_image_get_mode(
    this: *mut Image,
    mode: *mut c_int,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || mode.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_mirror_image_get_mode(ctx, mode)
    })
}

/// `Image::aio_mirror_image_demote(RBD::AioCompletion*)`: A.
///
/// # Safety
/// `this` is a live `Image`; `comp` is a live wrapper kept alive through the
/// callback.
#[unsafe(export_name = "_ZN6librbd5Image23aio_mirror_image_demoteEPNS_3RBD13AioCompletionE")]
pub unsafe extern "C-unwind" fn image_aio_mirror_image_demote(
    this: *mut Image,
    comp: *mut AioCompletion,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_aio_mirror_image_demote(ctx, completion_handle(comp))
    })
}

/// `Image::mirror_image_get_status(mirror_image_status_t*, uint64_t)`: Z X
/// `set` — -ERANGE first, untouched; on every error untouched. A non-enabled
/// image reports 0 with the synthetic local site status (`UNKNOWN`,
/// "status not found") like stock (doc/spec/rustyrbd/
/// ffi-mirror-image-status.md, `rbd_mirror_image_get_status`).
///
/// # Safety
/// `this` is a live `Image`; a non-null `status` is a live C++ struct.
#[unsafe(export_name = "_ZN6librbd5Image23mirror_image_get_statusEPNS_21mirror_image_status_tEm")]
pub unsafe extern "C-unwind" fn image_mirror_image_get_status(
    this: *mut Image,
    status: *mut MirrorImageStatus,
    size: usize,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if size != core::mem::size_of::<MirrorImageStatus>() {
        return -libc::ERANGE;
    }
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || status.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        status_body(ctx, status, rbd_mirror_image_get_status)
    })
}

/// `Image::aio_mirror_image_promote(bool, RBD::AioCompletion*)`: A.
///
/// # Safety
/// `this` is a live `Image`; `comp` is a live wrapper kept alive through the
/// callback.
#[unsafe(export_name = "_ZN6librbd5Image24aio_mirror_image_promoteEbPNS_3RBD13AioCompletionE")]
pub unsafe extern "C-unwind" fn image_aio_mirror_image_promote(
    this: *mut Image,
    force: bool,
    comp: *mut AioCompletion,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_aio_mirror_image_promote(ctx, force, completion_handle(comp))
    })
}

/// `Image::aio_mirror_image_get_info(mirror_image_info_t*, uint64_t,
/// RBD::AioCompletion*)`: A Z X — -ERANGE first, the conversion runs in the
/// finisher before the callback (spec section 7).
///
/// # Safety
/// `this` is a live `Image`; a non-null `info` stays alive until the
/// completion delivers; `comp` is a live wrapper.
#[unsafe(export_name = "_ZN6librbd5Image25aio_mirror_image_get_infoEPNS_19mirror_image_info_tEmPNS_3RBD13AioCompletionE")]
pub unsafe extern "C-unwind" fn image_aio_mirror_image_get_info(
    this: *mut Image,
    info: *mut MirrorImageInfo,
    size: usize,
    comp: *mut AioCompletion,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if size != core::mem::size_of::<MirrorImageInfo>() {
        return -libc::ERANGE;
    }
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || info.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || aio_info_body(ctx, info, comp))
}

/// `Image::aio_mirror_image_get_mode(rbd_mirror_image_mode_t*,
/// RBD::AioCompletion*)`: A Z — the mode is the C layout, no conversion.
///
/// # Safety
/// `this` is a live `Image`; a non-null `mode` stays alive until the
/// completion delivers; `comp` is a live wrapper.
#[unsafe(export_name = "_ZN6librbd5Image25aio_mirror_image_get_modeEP23rbd_mirror_image_mode_tPNS_3RBD13AioCompletionE")]
pub unsafe extern "C-unwind" fn image_aio_mirror_image_get_mode(
    this: *mut Image,
    mode: *mut c_int,
    comp: *mut AioCompletion,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || mode.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_aio_mirror_image_get_mode(ctx, mode, completion_handle(comp))
    })
}

/// `Image::aio_mirror_image_get_status(mirror_image_status_t*, uint64_t,
/// RBD::AioCompletion*)`: A Z X.
///
/// # Safety
/// `this` is a live `Image`; a non-null `status` stays alive until the
/// completion delivers; `comp` is a live wrapper.
#[unsafe(export_name = "_ZN6librbd5Image27aio_mirror_image_get_statusEPNS_21mirror_image_status_tEmPNS_3RBD13AioCompletionE")]
pub unsafe extern "C-unwind" fn image_aio_mirror_image_get_status(
    this: *mut Image,
    status: *mut MirrorImageStatus,
    size: usize,
    comp: *mut AioCompletion,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if size != core::mem::size_of::<MirrorImageStatus>() {
        return -libc::ERANGE;
    }
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || status.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || aio_status_body(ctx, status, comp))
}

/// `Image::mirror_image_create_snapshot(uint64_t*)`: W `set`; the snapshot id
/// is written only on success.
///
/// # Safety
/// `this` is a live `Image`; a non-null `snap_id` is writable for one
/// `uint64_t`.
#[unsafe(export_name = "_ZN6librbd5Image28mirror_image_create_snapshotEPm")]
pub unsafe extern "C-unwind" fn image_mirror_image_create_snapshot(
    this: *mut Image,
    snap_id: *mut u64,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || snap_id.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_mirror_image_create_snapshot(ctx, snap_id)
    })
}

/// `Image::mirror_image_get_instance_id(std::string*)`: S-out `set`; on error
/// the string is untouched (api/Mirror.cc image_get_instance_id).
///
/// # Safety
/// `this` is a live `Image`; a non-null `id` is a live `std::string`.
#[unsafe(export_name = "_ZN6librbd5Image28mirror_image_get_instance_idEPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn image_mirror_image_get_instance_id(
    this: *mut Image,
    id: *mut GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || id.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        instance_id_body(ctx, id, rbd_mirror_image_get_instance_id)
    })
}

/// `Image::mirror_image_create_snapshot2(uint32_t, uint64_t*)`: W `set`.
///
/// # Safety
/// `this` is a live `Image`; a non-null `snap_id` is writable for one
/// `uint64_t`; `flags` is the pinned create flag word.
#[unsafe(export_name = "_ZN6librbd5Image29mirror_image_create_snapshot2EjPm")]
pub unsafe extern "C-unwind" fn image_mirror_image_create_snapshot2(
    this: *mut Image,
    flags: u32,
    snap_id: *mut u64,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || snap_id.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_mirror_image_create_snapshot2(ctx, flags, snap_id)
    })
}

/// `Image::mirror_image_get_global_status(mirror_image_global_status_t*,
/// uint64_t)`: Z X `set` — -ERANGE first, untouched; on every error
/// untouched. A non-enabled image reports 0 with the synthetic local site
/// entry (doc/spec/rustyrbd/ffi-aio-mirror.md,
/// `rbd_mirror_image_get_global_status`).
///
/// # Safety
/// `this` is a live `Image`; a non-null `status` is a live C++ struct.
#[unsafe(export_name = "_ZN6librbd5Image30mirror_image_get_global_statusEPNS_28mirror_image_global_status_tEm")]
pub unsafe extern "C-unwind" fn image_mirror_image_get_global_status(
    this: *mut Image,
    status: *mut MirrorImageGlobalStatus,
    size: usize,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if size != core::mem::size_of::<MirrorImageGlobalStatus>() {
        return -libc::ERANGE;
    }
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || status.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        global_status_body(ctx, status, rbd_mirror_image_get_global_status)
    })
}

/// `Image::aio_mirror_image_create_snapshot(uint32_t, uint64_t*,
/// RBD::AioCompletion*)`: A `set`; the snapshot id is written only on success.
///
/// # Safety
/// `this` is a live `Image`; a non-null `snap_id` stays alive until the
/// completion delivers; `comp` is a live wrapper.
#[unsafe(export_name = "_ZN6librbd5Image32aio_mirror_image_create_snapshotEjPmPNS_3RBD13AioCompletionE")]
pub unsafe extern "C-unwind" fn image_aio_mirror_image_create_snapshot(
    this: *mut Image,
    flags: u32,
    snap_id: *mut u64,
    comp: *mut AioCompletion,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || snap_id.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_aio_mirror_image_create_snapshot(ctx, flags, snap_id, completion_handle(comp))
    })
}

/// `Image::aio_mirror_image_get_global_status(mirror_image_global_status_t*,
/// uint64_t, RBD::AioCompletion*)`: A Z X.
///
/// # Safety
/// `this` is a live `Image`; a non-null `status` stays alive until the
/// completion delivers; `comp` is a live wrapper.
#[unsafe(export_name = "_ZN6librbd5Image34aio_mirror_image_get_global_statusEPNS_28mirror_image_global_status_tEmPNS_3RBD13AioCompletionE")]
pub unsafe extern "C-unwind" fn image_aio_mirror_image_get_global_status(
    this: *mut Image,
    status: *mut MirrorImageGlobalStatus,
    size: usize,
    comp: *mut AioCompletion,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if size != core::mem::size_of::<MirrorImageGlobalStatus>() {
        return -libc::ERANGE;
    }
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || status.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || aio_global_status_body(ctx, status, comp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    /// The image handle the bodies hand to the core; every fake asserts it, so
    /// a body that drops the handle fails here, not only on a cluster.
    const FAKE_CTX: *mut c_void = 0x5eed_0000 as *mut c_void;

    // The backing storage of every struct is a `Box`, so its address is stable
    // when the helper returns it; a stack array would move and the returned
    // pointer would dangle.

    fn image_storage() -> (Box<[u64; 3]>, *mut Image) {
        let mut storage = Box::new([0u64; 3]);
        storage[1] = 0x5a5a_5a5a_5a5a_5a5a;
        storage[2] = 0x5a5a_5a5a_5a5a_5a5a;
        let this = storage.as_mut_ptr().cast::<Image>();
        unsafe { (*this).ctx = null_mut() };
        (storage, this)
    }

    /// One live-looking `Image` whose `ctx` is a non-null word (never
    /// dereferenced: the bodies run only against fakes).
    fn live_image() -> (Box<[u64; 3]>, *mut Image) {
        let mut storage = Box::new([0u64; 3]);
        let this = storage.as_mut_ptr().cast::<Image>();
        unsafe { (*this).ctx = FAKE_CTX };
        (storage, this)
    }

    fn info_out() -> (Box<[u64; 5]>, *mut MirrorImageInfo) {
        let mut storage = Box::new([0u64; 5]);
        let info = storage.as_mut_ptr().cast::<MirrorImageInfo>();
        unsafe {
            GnuString::construct_from(&raw mut (*info).global_id, b"sentinel");
            (*info).state = 0xA5;
            (*info).primary = false;
        }
        (storage, info)
    }

    fn status_out() -> (Box<[u64; 16]>, *mut MirrorImageStatus) {
        let mut storage = Box::new([0u64; 16]);
        let status = storage.as_mut_ptr().cast::<MirrorImageStatus>();
        unsafe {
            GnuString::construct_from(&raw mut (*status).name, b"sentinel");
            GnuString::construct_from(&raw mut (*status).info.global_id, b"sentinel");
            (*status).info.state = 0xA5;
            (*status).info.primary = false;
            (*status).state = 0xA5;
            GnuString::construct_from(&raw mut (*status).description, b"sentinel");
            (*status).last_update = 0xA5;
            (*status).up = false;
        }
        (storage, status)
    }

    fn global_status_out() -> (Box<[u64; 12]>, *mut MirrorImageGlobalStatus) {
        let mut storage = Box::new([0u64; 12]);
        let status = storage.as_mut_ptr().cast::<MirrorImageGlobalStatus>();
        unsafe {
            GnuString::construct_from(&raw mut (*status).name, b"sentinel");
            GnuString::construct_from(&raw mut (*status).info.global_id, b"sentinel");
            (*status).info.state = 0xA5;
            (*status).info.primary = false;
            let sites = &raw mut (*status).site_statuses;
            GnuVector::construct(sites);
            GnuVector::push_with(sites, |slot| {
                GnuString::construct_from(&raw mut (*slot).mirror_uuid, b"sentinel");
                (*slot).state = 0xA5;
                GnuString::construct_from(&raw mut (*slot).description, b"sentinel");
                (*slot).last_update = 0xA5;
                (*slot).up = false;
            });
        }
        (storage, status)
    }

    fn string_out() -> (Box<[u64; 4]>, *mut GnuString) {
        let mut storage = Box::new([0u64; 4]);
        let string = storage.as_mut_ptr().cast::<GnuString>();
        unsafe {
            GnuString::construct(string);
            GnuString::assign(string, b"sentinel");
        }
        (storage, string)
    }

    /// The four Z rows refuse any size but the C++ `sizeof` before the handle
    /// checks, so a null image and a null out still answer -ERANGE
    /// (spec section 9).
    #[test]
    fn size_checks_precede_the_handle_checks() {
        let closed = null_mut::<Image>();
        let info_size = core::mem::size_of::<MirrorImageInfo>();
        let status_size = core::mem::size_of::<MirrorImageStatus>();
        let global_size = core::mem::size_of::<MirrorImageGlobalStatus>();
        unsafe {
            for size in [0, info_size - 1, info_size + 1] {
                assert_eq!(
                    image_mirror_image_get_info(closed, null_mut(), size),
                    -libc::ERANGE
                );
                assert_eq!(
                    image_aio_mirror_image_get_info(closed, null_mut(), size, null_mut()),
                    -libc::ERANGE
                );
            }
            for size in [0, status_size - 1, status_size + 1] {
                assert_eq!(
                    image_mirror_image_get_status(closed, null_mut(), size),
                    -libc::ERANGE
                );
                assert_eq!(
                    image_aio_mirror_image_get_status(closed, null_mut(), size, null_mut()),
                    -libc::ERANGE
                );
            }
            for size in [0, global_size - 1, global_size + 1] {
                assert_eq!(
                    image_mirror_image_get_global_status(closed, null_mut(), size),
                    -libc::ERANGE
                );
                assert_eq!(
                    image_aio_mirror_image_get_global_status(closed, null_mut(), size, null_mut()),
                    -libc::ERANGE
                );
            }
        }
    }

    /// Every S14 method takes the implicit `this` first and answers -EINVAL on
    /// a closed image (spec section 12); the out storage is never written.
    #[test]
    fn closed_image_is_einval() {
        let (storage, this) = image_storage();
        let mut info_storage = Box::new([0u64; 5]);
        let info = info_storage.as_mut_ptr().cast::<MirrorImageInfo>();
        let mut status_storage = Box::new([0u64; 16]);
        let status = status_storage.as_mut_ptr().cast::<MirrorImageStatus>();
        let mut global_storage = Box::new([0u64; 12]);
        let global = global_storage
            .as_mut_ptr()
            .cast::<MirrorImageGlobalStatus>();
        let mut mode: c_int = 0xA5A5_A5A5u32 as c_int;
        let mut snap_id = 0xA5A5_A5A5_A5A5_A5A5u64;
        let (_id_storage, id) = string_out();
        let comp = null_mut::<AioCompletion>();
        unsafe {
            assert_eq!(image_mirror_image_demote(this), -libc::EINVAL);
            assert_eq!(image_mirror_image_enable(this), -libc::EINVAL);
            assert_eq!(image_mirror_image_resync(this), -libc::EINVAL);
            assert_eq!(image_mirror_image_disable(this, false), -libc::EINVAL);
            assert_eq!(image_mirror_image_enable2(this, 0), -libc::EINVAL);
            assert_eq!(image_mirror_image_promote(this, false), -libc::EINVAL);
            assert_eq!(
                image_mirror_image_get_info(this, info, core::mem::size_of::<MirrorImageInfo>()),
                -libc::EINVAL
            );
            assert_eq!(image_mirror_image_get_mode(this, &mut mode), -libc::EINVAL);
            assert_eq!(
                image_mirror_image_get_status(
                    this,
                    status,
                    core::mem::size_of::<MirrorImageStatus>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_mirror_image_get_global_status(
                    this,
                    global,
                    core::mem::size_of::<MirrorImageGlobalStatus>()
                ),
                -libc::EINVAL
            );
            assert_eq!(image_mirror_image_get_instance_id(this, id), -libc::EINVAL);
            assert_eq!(
                image_mirror_image_create_snapshot(this, &mut snap_id),
                -libc::EINVAL
            );
            assert_eq!(
                image_mirror_image_create_snapshot2(this, 0, &mut snap_id),
                -libc::EINVAL
            );
            // The aio family: a closed image is refused synchronously, the
            // completion is never claimed.
            assert_eq!(image_aio_mirror_image_demote(this, comp), -libc::EINVAL);
            assert_eq!(
                image_aio_mirror_image_promote(this, false, comp),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_mirror_image_get_info(
                    this,
                    info,
                    core::mem::size_of::<MirrorImageInfo>(),
                    comp
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_mirror_image_get_mode(this, &mut mode, comp),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_mirror_image_get_status(
                    this,
                    status,
                    core::mem::size_of::<MirrorImageStatus>(),
                    comp
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_mirror_image_create_snapshot(this, 0, &mut snap_id, comp),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_mirror_image_get_global_status(
                    this,
                    global,
                    core::mem::size_of::<MirrorImageGlobalStatus>(),
                    comp
                ),
                -libc::EINVAL
            );
        }
        assert_eq!(storage[1], 0x5a5a_5a5a_5a5a_5a5a);
        assert_eq!(storage[2], 0x5a5a_5a5a_5a5a_5a5a);
        assert_eq!(mode, 0xA5A5_A5A5u32 as c_int);
        assert_eq!(snap_id, 0xA5A5_A5A5_A5A5_A5A5);
        assert_eq!(info_storage[0], 0);
        assert_eq!(status_storage[0], 0);
        assert_eq!(global_storage[0], 0);
        unsafe { GnuString::destroy(id) };
    }

    /// Null out-pointers are refused before the core (spec section 12).
    #[test]
    fn null_out_pointers_are_einval() {
        let (_storage, this) = live_image();
        let comp = null_mut::<AioCompletion>();
        unsafe {
            assert_eq!(
                image_mirror_image_get_info(
                    this,
                    null_mut(),
                    core::mem::size_of::<MirrorImageInfo>()
                ),
                -libc::EINVAL
            );
            assert_eq!(image_mirror_image_get_mode(this, null_mut()), -libc::EINVAL);
            assert_eq!(
                image_mirror_image_get_status(
                    this,
                    null_mut(),
                    core::mem::size_of::<MirrorImageStatus>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_mirror_image_get_global_status(
                    this,
                    null_mut(),
                    core::mem::size_of::<MirrorImageGlobalStatus>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_mirror_image_get_instance_id(this, null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_mirror_image_create_snapshot(this, null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_mirror_image_create_snapshot2(this, 0, null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_mirror_image_get_info(
                    this,
                    null_mut(),
                    core::mem::size_of::<MirrorImageInfo>(),
                    comp
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_mirror_image_get_mode(this, null_mut(), comp),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_mirror_image_get_status(
                    this,
                    null_mut(),
                    core::mem::size_of::<MirrorImageStatus>(),
                    comp
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_mirror_image_get_global_status(
                    this,
                    null_mut(),
                    core::mem::size_of::<MirrorImageGlobalStatus>(),
                    comp
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_mirror_image_create_snapshot(this, 0, null_mut(), comp),
                -libc::EINVAL
            );
        }
    }

    // ---- bodies against fakes standing in for the C core ----

    extern "C" fn fake_info(
        image: *mut c_void,
        info: *mut RbdMirrorImageInfo,
        size: usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        assert_eq!(size, core::mem::size_of::<RbdMirrorImageInfo>());
        unsafe {
            *info = RbdMirrorImageInfo {
                global_id: CString::new("global-1").unwrap().into_raw(),
                state: 1,
                primary: true,
            };
        }
        0
    }

    extern "C" fn fake_info_absent(
        image: *mut c_void,
        _info: *mut RbdMirrorImageInfo,
        _size: usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        -libc::ENOENT
    }

    extern "C" fn fake_info_error(
        image: *mut c_void,
        _info: *mut RbdMirrorImageInfo,
        _size: usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        -libc::EIO
    }

    /// X `set`: the C struct is converted in place and freed; -ENOENT is
    /// suppressed to 0 with state DISABLED; any other error leaves the C++
    /// struct untouched.
    #[test]
    fn get_info_converts_suppresses_enoent_and_leaves_on_error() {
        let (_storage, info) = info_out();
        assert_eq!(info_body(FAKE_CTX, info, fake_info), 0);
        unsafe {
            assert_eq!(
                GnuString::as_bytes(&raw const (*info).global_id),
                b"global-1"
            );
            assert_eq!((*info).state, 1);
            assert!((*info).primary);
        }
        let (_absent_storage, absent) = info_out();
        assert_eq!(info_body(FAKE_CTX, absent, fake_info_absent), 0);
        unsafe {
            assert_eq!(GnuString::as_bytes(&raw const (*absent).global_id), b"");
            assert_eq!((*absent).state, MIRROR_IMAGE_DISABLED);
            assert!(!(*absent).primary);
        }
        let (_error_storage, error) = info_out();
        assert_eq!(info_body(FAKE_CTX, error, fake_info_error), -libc::EIO);
        unsafe {
            assert_eq!(
                GnuString::as_bytes(&raw const (*error).global_id),
                b"sentinel"
            );
            assert_eq!((*error).state, 0xA5);
            GnuString::destroy(&raw mut (*info).global_id);
            GnuString::destroy(&raw mut (*absent).global_id);
            GnuString::destroy(&raw mut (*error).global_id);
        }
    }

    extern "C" fn fake_status(
        image: *mut c_void,
        status: *mut RbdMirrorImageStatus,
        size: usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        assert_eq!(size, core::mem::size_of::<RbdMirrorImageStatus>());
        unsafe {
            *status = RbdMirrorImageStatus {
                name: CString::new("img").unwrap().into_raw(),
                info: RbdMirrorImageInfo {
                    global_id: CString::new("global-1").unwrap().into_raw(),
                    state: 1,
                    primary: true,
                },
                state: 4,
                description: CString::new("replaying").unwrap().into_raw(),
                last_update: 1700,
                up: true,
            };
        }
        0
    }

    extern "C" fn fake_status_error(
        image: *mut c_void,
        _status: *mut RbdMirrorImageStatus,
        _size: usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        -libc::EIO
    }

    /// X `set` for the deprecated status: every field is converted; on error
    /// the C++ struct is untouched.
    #[test]
    fn get_status_converts_and_leaves_on_error() {
        let (_storage, status) = status_out();
        assert_eq!(status_body(FAKE_CTX, status, fake_status), 0);
        unsafe {
            assert_eq!(GnuString::as_bytes(&raw const (*status).name), b"img");
            assert_eq!(
                GnuString::as_bytes(&raw const (*status).info.global_id),
                b"global-1"
            );
            assert_eq!((*status).info.state, 1);
            assert!((*status).info.primary);
            assert_eq!((*status).state, 4);
            assert_eq!(
                GnuString::as_bytes(&raw const (*status).description),
                b"replaying"
            );
            assert_eq!((*status).last_update, 1700);
            assert!((*status).up);
        }
        let (_error_storage, error) = status_out();
        assert_eq!(status_body(FAKE_CTX, error, fake_status_error), -libc::EIO);
        unsafe {
            assert_eq!(GnuString::as_bytes(&raw const (*error).name), b"sentinel");
            assert_eq!((*error).state, 0xA5);
            GnuString::destroy(&raw mut (*status).name);
            GnuString::destroy(&raw mut (*status).info.global_id);
            GnuString::destroy(&raw mut (*status).description);
            GnuString::destroy(&raw mut (*error).name);
            GnuString::destroy(&raw mut (*error).info.global_id);
            GnuString::destroy(&raw mut (*error).description);
        }
    }

    extern "C" fn fake_global_status(
        image: *mut c_void,
        status: *mut RbdMirrorImageGlobalStatus,
        size: usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        assert_eq!(size, core::mem::size_of::<RbdMirrorImageGlobalStatus>());
        let sites = Box::new([
            crate::image_api::RbdMirrorImageSiteStatus {
                mirror_uuid: CString::new("local").unwrap().into_raw(),
                state: 2,
                description: CString::new("syncing").unwrap().into_raw(),
                last_update: 100,
                up: true,
            },
            crate::image_api::RbdMirrorImageSiteStatus {
                mirror_uuid: CString::new("remote").unwrap().into_raw(),
                state: 4,
                description: CString::new("replaying").unwrap().into_raw(),
                last_update: 200,
                up: false,
            },
        ]);
        let len = sites.len() as u32;
        unsafe {
            *status = RbdMirrorImageGlobalStatus {
                name: CString::new("img").unwrap().into_raw(),
                info: RbdMirrorImageInfo {
                    global_id: CString::new("global-1").unwrap().into_raw(),
                    state: 1,
                    primary: true,
                },
                site_statuses_count: len,
                site_statuses: Box::into_raw(sites).cast(),
            };
        }
        0
    }

    extern "C" fn fake_global_status_error(
        image: *mut c_void,
        _status: *mut RbdMirrorImageGlobalStatus,
        _size: usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        -libc::EIO
    }

    /// X `set` for the global status: the site statuses replace the caller's
    /// vector; any error leaves everything untouched.
    #[test]
    fn get_global_status_replaces_sites_and_leaves_on_error() {
        let (_storage, status) = global_status_out();
        assert_eq!(global_status_body(FAKE_CTX, status, fake_global_status), 0);
        unsafe {
            assert_eq!(GnuString::as_bytes(&raw const (*status).name), b"img");
            assert_eq!(
                GnuString::as_bytes(&raw const (*status).info.global_id),
                b"global-1"
            );
            assert_eq!((*status).info.state, 1);
            let sites = &raw const (*status).site_statuses;
            assert_eq!(GnuVector::len(sites), 2);
            let first = GnuVector::get(&raw mut (*status).site_statuses, 0);
            assert_eq!(
                GnuString::as_bytes(&raw const (*first).mirror_uuid),
                b"local"
            );
            assert_eq!((*first).state, 2);
            assert_eq!(
                GnuString::as_bytes(&raw const (*first).description),
                b"syncing"
            );
            assert_eq!((*first).last_update, 100);
            assert!((*first).up);
            let second = GnuVector::get(&raw mut (*status).site_statuses, 1);
            assert_eq!(
                GnuString::as_bytes(&raw const (*second).mirror_uuid),
                b"remote"
            );
            assert!(!(*second).up);
        }
        let (_error_storage, error) = global_status_out();
        assert_eq!(
            global_status_body(FAKE_CTX, error, fake_global_status_error),
            -libc::EIO
        );
        unsafe {
            assert_eq!(GnuVector::len(&raw const (*error).site_statuses), 1);
            assert_eq!(GnuString::as_bytes(&raw const (*error).name), b"sentinel");
            for status in [status, error] {
                GnuString::destroy(&raw mut (*status).name);
                GnuString::destroy(&raw mut (*status).info.global_id);
                GnuVector::destroy(&raw mut (*status).site_statuses);
            }
        }
    }

    extern "C" fn fake_instance_id(
        image: *mut c_void,
        buffer: *mut c_char,
        length: *mut usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        const VALUE: &[u8] = b"42";
        let needed = VALUE.len() + 1;
        if unsafe { *length } < needed {
            unsafe { *length = needed };
            return -libc::ERANGE;
        }
        if buffer.is_null() {
            return -libc::EINVAL;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(VALUE.as_ptr(), buffer.cast::<u8>(), VALUE.len());
            buffer.add(VALUE.len()).write(0);
            *length = needed;
        }
        0
    }

    extern "C" fn fake_instance_id_error(
        image: *mut c_void,
        _buffer: *mut c_char,
        _length: *mut usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        -libc::EINVAL
    }

    /// S-out `set`: the two-phase read assigns the instance id; on error the
    /// caller's string stays untouched.
    #[test]
    fn get_instance_id_sets_and_leaves_on_error() {
        let (_storage, id) = string_out();
        assert_eq!(instance_id_body(FAKE_CTX, id, fake_instance_id), 0);
        unsafe { assert_eq!(GnuString::as_bytes(id), b"42") };
        assert_eq!(
            instance_id_body(FAKE_CTX, id, fake_instance_id_error),
            -libc::EINVAL
        );
        unsafe {
            assert_eq!(GnuString::as_bytes(id), b"42");
            GnuString::destroy(id);
        }
    }

    // ---- aio finishers (spec section 7) ----

    thread_local! {
        /// Per-test free counter. Each test's finisher runs on the test's own
        /// thread (also under `--test-threads=1`, where the tests are
        /// sequential), so a thread-local counter isolates the counts without
        /// a shared static that parallel tests would race on.
        static FREED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// A free function that records the drop of the C slot: proves the
    /// finisher (and a refused submit, which drops it unrun) frees.
    fn counting_free<T>(slot: &mut T) {
        let _ = slot;
        FREED.with(|freed| freed.set(freed.get() + 1));
    }

    fn freed() -> usize {
        FREED.with(|freed| freed.get())
    }

    fn reset_freed() {
        FREED.with(|freed| freed.set(0));
    }

    /// The aio conversion runs after a successful result and leaves the C++
    /// struct untouched on an error; the C slot is freed either way.
    #[test]
    fn aio_finishers_convert_on_success_only() {
        reset_freed();
        let (_storage, info) = info_out();
        let c = COutput::new(
            RbdMirrorImageInfo {
                global_id: CString::new("global-1").unwrap().into_raw(),
                state: 1,
                primary: true,
            },
            counting_free,
        );
        let mut result: isize = 0;
        let finisher = info_finisher(c, OutPtr(info));
        finisher(&mut result);
        unsafe {
            assert_eq!(
                GnuString::as_bytes(&raw const (*info).global_id),
                b"global-1"
            );
            assert_eq!((*info).state, 1);
            assert!((*info).primary);
            GnuString::destroy(&raw mut (*info).global_id);
        }

        let (_error_storage, error) = info_out();
        let c = COutput::new(
            RbdMirrorImageInfo {
                global_id: CString::new("unused").unwrap().into_raw(),
                state: 1,
                primary: true,
            },
            counting_free,
        );
        let mut result: isize = -libc::EIO as isize;
        let finisher = info_finisher(c, OutPtr(error));
        finisher(&mut result);
        unsafe {
            assert_eq!(
                GnuString::as_bytes(&raw const (*error).global_id),
                b"sentinel"
            );
            GnuString::destroy(&raw mut (*error).global_id);
        }

        let (_status_storage, status) = status_out();
        let c = COutput::new(
            RbdMirrorImageStatus {
                name: CString::new("img").unwrap().into_raw(),
                info: RbdMirrorImageInfo {
                    global_id: CString::new("global-1").unwrap().into_raw(),
                    state: 1,
                    primary: true,
                },
                state: 4,
                description: CString::new("replaying").unwrap().into_raw(),
                last_update: 1700,
                up: true,
            },
            counting_free,
        );
        let mut result: isize = 0;
        let finisher = status_finisher(c, OutPtr(status));
        finisher(&mut result);
        unsafe {
            assert_eq!(GnuString::as_bytes(&raw const (*status).name), b"img");
            assert_eq!((*status).state, 4);
            GnuString::destroy(&raw mut (*status).name);
            GnuString::destroy(&raw mut (*status).info.global_id);
            GnuString::destroy(&raw mut (*status).description);
        }

        let (_global_storage, global) = global_status_out();
        let c = COutput::new(
            RbdMirrorImageGlobalStatus {
                name: CString::new("img").unwrap().into_raw(),
                info: RbdMirrorImageInfo {
                    global_id: CString::new("global-1").unwrap().into_raw(),
                    state: 1,
                    primary: true,
                },
                site_statuses_count: 0,
                site_statuses: null_mut(),
            },
            counting_free,
        );
        let mut result: isize = 0;
        let finisher = global_status_finisher(c, OutPtr(global));
        finisher(&mut result);
        unsafe {
            // A C global status without sites clears the caller's site list.
            assert_eq!(GnuVector::len(&raw const (*global).site_statuses), 0);
            assert_eq!(GnuString::as_bytes(&raw const (*global).name), b"img");
            assert_eq!(
                GnuString::as_bytes(&raw const (*global).info.global_id),
                b"global-1"
            );
            GnuString::destroy(&raw mut (*global).name);
            GnuString::destroy(&raw mut (*global).info.global_id);
            GnuVector::destroy(&raw mut (*global).site_statuses);
        }
        assert_eq!(freed(), 4);
    }

    /// A dropped, unrun finisher (a synchronously refused submit) frees the C
    /// slot: nothing leaks.
    #[test]
    fn dropped_finisher_frees_the_c_slot() {
        reset_freed();
        let (_storage, info) = info_out();
        let c = COutput::new(empty_c_info(), counting_free);
        drop(info_finisher(c, OutPtr(info)));
        assert_eq!(freed(), 1);
        unsafe { GnuString::destroy(&raw mut (*info).global_id) };
    }

    /// The C cleanup wrappers are null-safe on an empty slot (a submit refused
    /// before the core filled it).
    #[test]
    fn cleanups_accept_an_empty_slot() {
        let mut info = empty_c_info();
        free_info(&mut info);
        let mut status = empty_c_status();
        free_status(&mut status);
        let mut global = empty_c_global_status();
        free_global_status(&mut global);
    }
}
