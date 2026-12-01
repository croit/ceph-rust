// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::RBD` migration family (spec section 13, step S11):
//! `migration_prepare`, `migration_prepare_import`, `migration_execute`,
//! `migration_abort`, `migration_commit` and their `*_with_progress` forms
//! plus `migration_status`.
//!
//! Every one is a non-static member of `RBD`: the implicit `this` (the
//! stateless `RBD` object, unused) comes first, then the `librados::IoCtx&`
//! arguments whose first word is the `rados_ioctx_t` (spec section 5). A null
//! word, a null `ImageOptions` handle or a null out-pointer is -EINVAL
//! (section 12). `migration_status` performs the C++ `sizeof` check first
//! (-ERANGE, untouched) and then calls the C core with the C `sizeof`, because
//! the two structs differ (248 vs 96 bytes, section 4). Each body helper takes
//! the resolved handle(s) as parameters, so a body that drops them fails in the
//! unit tests, not only on a cluster.

use super::layout::{ImageMigrationStatus, ImageOptions, ProgressContext};
use super::{cstr_bytes, cstr_input, first_word, guarded, progress_callback};
use crate::migration_api::{
    RbdImageMigrationStatus, rbd_migration_abort, rbd_migration_abort_with_progress,
    rbd_migration_commit, rbd_migration_commit_with_progress, rbd_migration_execute,
    rbd_migration_execute_with_progress, rbd_migration_prepare, rbd_migration_prepare_import,
    rbd_migration_status, rbd_migration_status_cleanup,
};
use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;
use gnucxx::GnuString;

/// The pinned `librbd_progress_fn_t`: `(offset, total, arg)`.
type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

/// The C handle of one `ImageOptions&` (first word, spec section 5); null when
/// the reference or its handle is null.
unsafe fn options_handle(options: *const ImageOptions) -> *mut c_void {
    if options.is_null() {
        null_mut()
    } else {
        unsafe { (*options).opts }
    }
}

// ---- bodies (testable through fakes standing in for the C core) ----

/// The C core signature of the three name-only operations.
type MigrationNamed = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;

/// Body of `migration_execute`, `migration_abort` and `migration_commit` (W).
fn migration_named_body(ctx: *mut c_void, name: &[u8], op: MigrationNamed) -> c_int {
    let Ok(name) = cstr_input(name) else {
        return -libc::EINVAL;
    };
    unsafe { op(ctx, name.as_ptr().cast::<c_char>()) }
}

/// The C core signature of `rbd_migration_execute_with_progress` and friends.
type MigrationNamedWithProgress =
    unsafe extern "C" fn(*mut c_void, *const c_char, Progress, *mut c_void) -> c_int;

/// Body of `migration_execute_with_progress`, `migration_abort_with_progress`
/// and `migration_commit_with_progress` (P): a null `ProgressContext`
/// reference disables the callback and the operation proceeds (spec
/// section 12).
fn migration_named_with_progress_body(
    ctx: *mut c_void,
    name: &[u8],
    pctx: *mut ProgressContext,
    op: MigrationNamedWithProgress,
) -> c_int {
    let Ok(name) = cstr_input(name) else {
        return -libc::EINVAL;
    };
    unsafe {
        op(
            ctx,
            name.as_ptr().cast::<c_char>(),
            progress_callback(pctx),
            pctx.cast::<c_void>(),
        )
    }
}

/// The C core signature of `rbd_migration_prepare`.
type MigrationPrepare = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *mut c_void,
    *const c_char,
    *mut c_void,
) -> c_int;

/// Body of `migration_prepare` (W): both ioctx handles and the options handle
/// reach the core.
fn migration_prepare_body(
    ctx: *mut c_void,
    name: &[u8],
    dest: *mut c_void,
    dest_name: &[u8],
    options: *mut c_void,
    prepare: MigrationPrepare,
) -> c_int {
    let Ok(name) = cstr_input(name) else {
        return -libc::EINVAL;
    };
    let Ok(dest_name) = cstr_input(dest_name) else {
        return -libc::EINVAL;
    };
    unsafe {
        prepare(
            ctx,
            name.as_ptr().cast::<c_char>(),
            dest,
            dest_name.as_ptr().cast::<c_char>(),
            options,
        )
    }
}

/// The C core signature of `rbd_migration_prepare_import`.
type MigrationPrepareImport =
    unsafe extern "C" fn(*const c_char, *mut c_void, *const c_char, *mut c_void) -> c_int;

/// Body of `migration_prepare_import` (W): the source spec is a C string, the
/// destination ioctx handle and the options handle go through.
fn migration_prepare_import_body(
    source_spec: &[u8],
    dest: *mut c_void,
    dest_name: &[u8],
    options: *mut c_void,
    prepare: MigrationPrepareImport,
) -> c_int {
    let Ok(source_spec) = cstr_input(source_spec) else {
        return -libc::EINVAL;
    };
    let Ok(dest_name) = cstr_input(dest_name) else {
        return -libc::EINVAL;
    };
    unsafe {
        prepare(
            source_spec.as_ptr().cast::<c_char>(),
            dest,
            dest_name.as_ptr().cast::<c_char>(),
            options,
        )
    }
}

/// The C core signature of `rbd_migration_status` and its cleanup.
type MigrationStatus =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut RbdImageMigrationStatus, usize) -> c_int;
type MigrationStatusCleanup = unsafe extern "C" fn(*mut RbdImageMigrationStatus);

/// Body of `migration_status` (X `set`): the C struct is requested with its own
/// `sizeof`, converted into the live C++ struct and then freed with the C
/// cleanup; on every error the caller's struct stays untouched
/// (spec section 13, S11).
fn migration_status_body(
    ctx: *mut c_void,
    name: &[u8],
    status: *mut ImageMigrationStatus,
    get: MigrationStatus,
    cleanup: MigrationStatusCleanup,
) -> c_int {
    let Ok(name) = cstr_input(name) else {
        return -libc::EINVAL;
    };
    let mut c_status = RbdImageMigrationStatus {
        source_pool_id: 0,
        source_pool_namespace: null_mut(),
        source_image_name: null_mut(),
        source_image_id: null_mut(),
        dest_pool_id: 0,
        dest_pool_namespace: null_mut(),
        dest_image_name: null_mut(),
        dest_image_id: null_mut(),
        state: 0,
        state_description: null_mut(),
    };
    let rc = unsafe {
        get(
            ctx,
            name.as_ptr().cast::<c_char>(),
            &mut c_status,
            core::mem::size_of::<RbdImageMigrationStatus>(),
        )
    };
    if rc < 0 {
        return rc;
    }
    unsafe {
        (*status).source_pool_id = c_status.source_pool_id;
        GnuString::assign(
            &raw mut (*status).source_pool_namespace,
            cstr_bytes(c_status.source_pool_namespace),
        );
        GnuString::assign(
            &raw mut (*status).source_image_name,
            cstr_bytes(c_status.source_image_name),
        );
        GnuString::assign(
            &raw mut (*status).source_image_id,
            cstr_bytes(c_status.source_image_id),
        );
        (*status).dest_pool_id = c_status.dest_pool_id;
        GnuString::assign(
            &raw mut (*status).dest_pool_namespace,
            cstr_bytes(c_status.dest_pool_namespace),
        );
        GnuString::assign(
            &raw mut (*status).dest_image_name,
            cstr_bytes(c_status.dest_image_name),
        );
        GnuString::assign(
            &raw mut (*status).dest_image_id,
            cstr_bytes(c_status.dest_image_id),
        );
        (*status).state = c_status.state;
        GnuString::assign(
            &raw mut (*status).state_description,
            cstr_bytes(c_status.state_description),
        );
        cleanup(&mut c_status);
    }
    0
}

// ---- exports ----

/// `RBD::migration_prepare(IoCtx&, char const*, IoCtx&, char const*,
/// ImageOptions&)`: W.
///
/// # Safety
/// `io` and `dest_io` are live `librados::IoCtx&`; both names are
/// NUL-terminated; `options` is a live `ImageOptions`.
#[unsafe(export_name = "_ZN6librbd3RBD17migration_prepareERN8librados7v14_2_05IoCtxEPKcS4_S6_RNS_12ImageOptionsE")]
pub unsafe extern "C-unwind" fn rbd_migration_prepare_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    image_name: *const c_char,
    dest_io: *mut c_void,
    dest_image_name: *const c_char,
    options: *mut ImageOptions,
) -> c_int {
    let io = unsafe { first_word(io) };
    let dest_io = unsafe { first_word(dest_io) };
    let opts = unsafe { options_handle(options) };
    if io.is_null() || dest_io.is_null() || image_name.is_null() || dest_image_name.is_null() {
        return -libc::EINVAL;
    }
    if opts.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { cstr_bytes(image_name.cast_mut()) }.to_vec();
    let dest_name = unsafe { cstr_bytes(dest_image_name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        migration_prepare_body(io, &name, dest_io, &dest_name, opts, rbd_migration_prepare)
    })
}

/// `RBD::migration_prepare_import(char const*, IoCtx&, char const*,
/// ImageOptions&)`: W.
///
/// # Safety
/// `source_spec` and `dest_image_name` are NUL-terminated; `dest_io` is a live
/// `librados::IoCtx&`; `options` is a live `ImageOptions`.
#[unsafe(export_name = "_ZN6librbd3RBD24migration_prepare_importEPKcRN8librados7v14_2_05IoCtxES2_RNS_12ImageOptionsE")]
pub unsafe extern "C-unwind" fn rbd_migration_prepare_import_cxx(
    _this: *mut c_void,
    source_spec: *const c_char,
    dest_io: *mut c_void,
    dest_image_name: *const c_char,
    options: *mut ImageOptions,
) -> c_int {
    let dest_io = unsafe { first_word(dest_io) };
    let opts = unsafe { options_handle(options) };
    if dest_io.is_null() || source_spec.is_null() || dest_image_name.is_null() {
        return -libc::EINVAL;
    }
    if opts.is_null() {
        return -libc::EINVAL;
    }
    let source = unsafe { cstr_bytes(source_spec.cast_mut()) }.to_vec();
    let dest_name = unsafe { cstr_bytes(dest_image_name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        migration_prepare_import_body(
            &source,
            dest_io,
            &dest_name,
            opts,
            rbd_migration_prepare_import,
        )
    })
}

/// `RBD::migration_execute(IoCtx&, char const*)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `image_name` is NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD17migration_executeERN8librados7v14_2_05IoCtxEPKc")]
pub unsafe extern "C-unwind" fn rbd_migration_execute_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    image_name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { cstr_bytes(image_name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        migration_named_body(io, &name, rbd_migration_execute)
    })
}

/// `RBD::migration_abort(IoCtx&, char const*)`: W.
///
/// # Safety
/// As `rbd_migration_execute_cxx`.
#[unsafe(export_name = "_ZN6librbd3RBD15migration_abortERN8librados7v14_2_05IoCtxEPKc")]
pub unsafe extern "C-unwind" fn rbd_migration_abort_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    image_name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { cstr_bytes(image_name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        migration_named_body(io, &name, rbd_migration_abort)
    })
}

/// `RBD::migration_commit(IoCtx&, char const*)`: W.
///
/// # Safety
/// As `rbd_migration_execute_cxx`.
#[unsafe(export_name = "_ZN6librbd3RBD16migration_commitERN8librados7v14_2_05IoCtxEPKc")]
pub unsafe extern "C-unwind" fn rbd_migration_commit_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    image_name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { cstr_bytes(image_name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        migration_named_body(io, &name, rbd_migration_commit)
    })
}

/// `RBD::migration_execute_with_progress(IoCtx&, char const*,
/// ProgressContext&)`: P.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `image_name` is NUL-terminated; `pctx`
/// is null or an app-owned `ProgressContext` that outlives the call.
#[unsafe(export_name = "_ZN6librbd3RBD31migration_execute_with_progressERN8librados7v14_2_05IoCtxEPKcRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn rbd_migration_execute_with_progress_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    image_name: *const c_char,
    pctx: *mut ProgressContext,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { cstr_bytes(image_name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        migration_named_with_progress_body(io, &name, pctx, rbd_migration_execute_with_progress)
    })
}

/// `RBD::migration_abort_with_progress(IoCtx&, char const*, ProgressContext&)`:
/// P.
///
/// # Safety
/// As `rbd_migration_execute_with_progress_cxx`.
#[unsafe(export_name = "_ZN6librbd3RBD29migration_abort_with_progressERN8librados7v14_2_05IoCtxEPKcRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn rbd_migration_abort_with_progress_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    image_name: *const c_char,
    pctx: *mut ProgressContext,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { cstr_bytes(image_name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        migration_named_with_progress_body(io, &name, pctx, rbd_migration_abort_with_progress)
    })
}

/// `RBD::migration_commit_with_progress(IoCtx&, char const*,
/// ProgressContext&)`: P.
///
/// # Safety
/// As `rbd_migration_execute_with_progress_cxx`.
#[unsafe(export_name = "_ZN6librbd3RBD30migration_commit_with_progressERN8librados7v14_2_05IoCtxEPKcRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn rbd_migration_commit_with_progress_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    image_name: *const c_char,
    pctx: *mut ProgressContext,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { cstr_bytes(image_name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        migration_named_with_progress_body(io, &name, pctx, rbd_migration_commit_with_progress)
    })
}

/// `RBD::migration_status(IoCtx&, char const*, image_migration_status_t*,
/// size_t)`: Z X `set` — the C++ `sizeof` check (-ERANGE) precedes everything
/// and leaves the out untouched; on success the struct is fully written
/// (spec section 13, S11).
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `image_name` is NUL-terminated; a
/// non-null `status` is a live C++ struct.
#[unsafe(export_name = "_ZN6librbd3RBD16migration_statusERN8librados7v14_2_05IoCtxEPKcPNS_24image_migration_status_tEm")]
pub unsafe extern "C-unwind" fn rbd_migration_status_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    image_name: *const c_char,
    status: *mut ImageMigrationStatus,
    status_size: usize,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if status_size != core::mem::size_of::<ImageMigrationStatus>() {
        return -libc::ERANGE;
    }
    let io = unsafe { first_word(io) };
    if io.is_null() || image_name.is_null() || status.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { cstr_bytes(image_name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        migration_status_body(
            io,
            &name,
            status,
            rbd_migration_status,
            rbd_migration_status_cleanup,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;
    use std::ffi::CString;

    /// The ioctx handle the bodies hand to the core; every fake asserts it, so
    /// a body that drops the handle fails here, not only on a cluster.
    const FAKE_CTX: *mut c_void = 0x5eed_0000 as *mut c_void;
    const FAKE_DEST: *mut c_void = 0x5eed_1000 as *mut c_void;
    const FAKE_OPTS: *mut c_void = 0x5eed_2000 as *mut c_void;
    const FAKE_PCTX: *mut c_void = 0x5eed_3000 as *mut c_void;

    fn fake_io() -> *mut c_void {
        static FAKE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x1234);
        FAKE.as_ptr().cast::<c_void>()
    }

    fn options(handle: *mut c_void) -> ImageOptions {
        ImageOptions { opts: handle }
    }

    /// One live `image_migration_status_t` prefilled with sentinels.
    fn status_storage() -> (Box<[u64; 31]>, *mut ImageMigrationStatus) {
        let mut storage = Box::new([0u64; 31]);
        let status = storage.as_mut_ptr().cast::<ImageMigrationStatus>();
        unsafe {
            (*status).source_pool_id = 0xA5;
            GnuString::construct_from(&raw mut (*status).source_pool_namespace, b"sentinel");
            GnuString::construct_from(&raw mut (*status).source_image_name, b"sentinel");
            GnuString::construct_from(&raw mut (*status).source_image_id, b"sentinel");
            (*status).dest_pool_id = 0xA5;
            GnuString::construct_from(&raw mut (*status).dest_pool_namespace, b"sentinel");
            GnuString::construct_from(&raw mut (*status).dest_image_name, b"sentinel");
            GnuString::construct_from(&raw mut (*status).dest_image_id, b"sentinel");
            (*status).state = 9;
            GnuString::construct_from(&raw mut (*status).state_description, b"sentinel");
        }
        (storage, status)
    }

    unsafe fn destroy_status(status: *mut ImageMigrationStatus) {
        unsafe {
            for string in [
                &raw mut (*status).source_pool_namespace,
                &raw mut (*status).source_image_name,
                &raw mut (*status).source_image_id,
                &raw mut (*status).dest_pool_namespace,
                &raw mut (*status).dest_image_name,
                &raw mut (*status).dest_image_id,
                &raw mut (*status).state_description,
            ] {
                GnuString::destroy(string);
            }
        }
    }

    /// Every migration method takes the implicit `this` first; a null `IoCtx`
    /// first word, a null `ImageOptions` handle and a null out-pointer are
    /// -EINVAL (spec sections 5 and 12).
    #[test]
    fn s11_migration_methods_check_the_io_and_options() {
        let mut storage = [0x5a5a_5a5a_5a5a_5a5a_u64; 3];
        let this = storage.as_mut_ptr().cast::<c_void>();
        let name = c"mig".as_ptr();
        let mut opts = options(core::ptr::null_mut());
        let mut live_opts = options(FAKE_OPTS);
        let (_status_storage, status) = status_storage();
        unsafe {
            assert_eq!(
                rbd_migration_prepare_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    core::ptr::null_mut(),
                    name,
                    &mut live_opts
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_prepare_import_cxx(
                    this,
                    name,
                    core::ptr::null_mut(),
                    name,
                    &mut live_opts
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_execute_cxx(this, core::ptr::null_mut(), name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_abort_cxx(this, core::ptr::null_mut(), name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_commit_cxx(this, core::ptr::null_mut(), name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_execute_with_progress_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_abort_with_progress_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_commit_with_progress_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_status_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    status,
                    core::mem::size_of::<ImageMigrationStatus>()
                ),
                -libc::EINVAL
            );

            // A live ioctx with a null ImageOptions handle or reference.
            let io = fake_io();
            assert_eq!(
                rbd_migration_prepare_cxx(this, io, name, io, name, &mut opts),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_prepare_cxx(this, io, name, io, name, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_prepare_import_cxx(this, name, io, name, &mut opts),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_prepare_import_cxx(this, name, io, name, core::ptr::null_mut()),
                -libc::EINVAL
            );
            // Null names.
            assert_eq!(
                rbd_migration_execute_cxx(this, io, core::ptr::null()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_abort_with_progress_cxx(
                    this,
                    io,
                    core::ptr::null(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_migration_status_cxx(
                    this,
                    io,
                    name,
                    core::ptr::null_mut(),
                    core::mem::size_of::<ImageMigrationStatus>()
                ),
                -libc::EINVAL
            );
            // The Z check precedes everything, even the handle checks.
            assert_eq!(
                rbd_migration_status_cxx(
                    this,
                    core::ptr::null_mut(),
                    core::ptr::null(),
                    core::ptr::null_mut(),
                    core::mem::size_of::<ImageMigrationStatus>() - 8
                ),
                -libc::ERANGE
            );
            destroy_status(status);
        }
        assert_eq!(storage[1], 0x5a5a_5a5a_5a5a_5a5a);
        assert_eq!(storage[2], 0x5a5a_5a5a_5a5a_5a5a);
    }

    // ---- bodies against fakes standing in for the C core ----

    extern "C" fn fake_named(ctx: *mut c_void, name: *const c_char) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(name) }, c"mig");
        0
    }

    #[test]
    fn migration_named_ops_forward_the_handle() {
        assert_eq!(migration_named_body(FAKE_CTX, b"mig", fake_named), 0);
        assert_eq!(
            migration_named_body(FAKE_CTX, b"m\0ig", fake_named),
            -libc::EINVAL
        );
    }

    extern "C" fn fake_named_with_progress(
        ctx: *mut c_void,
        name: *const c_char,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(name) }, c"mig");
        assert!(cb.is_some());
        assert_eq!(data, FAKE_PCTX);
        0
    }

    extern "C" fn fake_named_without_progress(
        ctx: *mut c_void,
        _name: *const c_char,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert!(cb.is_none());
        assert!(data.is_null());
        0
    }

    #[test]
    fn migration_progress_forms_forward_the_trampoline() {
        assert_eq!(
            migration_named_with_progress_body(
                FAKE_CTX,
                b"mig",
                FAKE_PCTX.cast::<ProgressContext>(),
                fake_named_with_progress
            ),
            0
        );
        assert_eq!(
            migration_named_with_progress_body(
                FAKE_CTX,
                b"mig",
                core::ptr::null_mut(),
                fake_named_without_progress
            ),
            0
        );
    }

    extern "C" fn fake_prepare(
        ctx: *mut c_void,
        name: *const c_char,
        dest: *mut c_void,
        dest_name: *const c_char,
        options: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(dest, FAKE_DEST);
        assert_eq!(unsafe { CStr::from_ptr(name) }, c"mig");
        assert_eq!(unsafe { CStr::from_ptr(dest_name) }, c"mig-dest");
        assert_eq!(options, FAKE_OPTS);
        0
    }

    #[test]
    fn migration_prepare_forwards_both_handles_and_the_options() {
        assert_eq!(
            migration_prepare_body(
                FAKE_CTX,
                b"mig",
                FAKE_DEST,
                b"mig-dest",
                FAKE_OPTS,
                fake_prepare
            ),
            0
        );
        assert_eq!(
            migration_prepare_body(
                FAKE_CTX,
                b"mi\0g",
                FAKE_DEST,
                b"mig-dest",
                FAKE_OPTS,
                fake_prepare
            ),
            -libc::EINVAL
        );
    }

    extern "C" fn fake_prepare_import(
        source_spec: *const c_char,
        dest: *mut c_void,
        dest_name: *const c_char,
        options: *mut c_void,
    ) -> c_int {
        assert_eq!(dest, FAKE_DEST);
        assert_eq!(unsafe { CStr::from_ptr(source_spec) }, c"rbd:pool/img@snap");
        assert_eq!(unsafe { CStr::from_ptr(dest_name) }, c"mig-dest");
        assert_eq!(options, FAKE_OPTS);
        0
    }

    #[test]
    fn migration_prepare_import_forwards_the_source_spec() {
        assert_eq!(
            migration_prepare_import_body(
                b"rbd:pool/img@snap",
                FAKE_DEST,
                b"mig-dest",
                FAKE_OPTS,
                fake_prepare_import
            ),
            0
        );
    }

    /// `rbd_migration_status`: one import-only record; the C `sizeof` is the
    /// size argument, -ENOENT on the error path.
    extern "C" fn fake_migration_status(
        ctx: *mut c_void,
        name: *const c_char,
        status: *mut RbdImageMigrationStatus,
        status_size: usize,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(name) }, c"mig");
        assert_eq!(status_size, core::mem::size_of::<RbdImageMigrationStatus>());
        unsafe {
            status.write(RbdImageMigrationStatus {
                source_pool_id: 3,
                source_pool_namespace: CString::new("src-ns").unwrap().into_raw(),
                source_image_name: CString::new("src-img").unwrap().into_raw(),
                source_image_id: CString::new("src-id").unwrap().into_raw(),
                dest_pool_id: 4,
                dest_pool_namespace: CString::new("").unwrap().into_raw(),
                dest_image_name: CString::new("dst-img").unwrap().into_raw(),
                dest_image_id: CString::new("dst-id").unwrap().into_raw(),
                state: 2,
                state_description: CString::new("prepared").unwrap().into_raw(),
            });
        }
        0
    }

    extern "C" fn fake_migration_status_error(
        ctx: *mut c_void,
        _name: *const c_char,
        _status: *mut RbdImageMigrationStatus,
        _status_size: usize,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        -libc::ENOENT
    }

    /// X `set`: every field is converted and the C strings are freed with the
    /// C cleanup; on error the caller's struct stays untouched
    /// (spec section 13, S11).
    #[test]
    fn migration_status_sets_and_leaves_on_error() {
        let (_storage, status) = status_storage();
        assert_eq!(
            migration_status_body(
                FAKE_CTX,
                b"mig",
                status,
                fake_migration_status,
                rbd_migration_status_cleanup
            ),
            0
        );
        unsafe {
            assert_eq!((*status).source_pool_id, 3);
            assert_eq!(
                GnuString::as_bytes(&raw const (*status).source_pool_namespace),
                b"src-ns"
            );
            assert_eq!(
                GnuString::as_bytes(&raw const (*status).source_image_name),
                b"src-img"
            );
            assert_eq!(
                GnuString::as_bytes(&raw const (*status).source_image_id),
                b"src-id"
            );
            assert_eq!((*status).dest_pool_id, 4);
            assert_eq!(
                GnuString::as_bytes(&raw const (*status).dest_pool_namespace),
                b""
            );
            assert_eq!(
                GnuString::as_bytes(&raw const (*status).dest_image_name),
                b"dst-img"
            );
            assert_eq!(
                GnuString::as_bytes(&raw const (*status).dest_image_id),
                b"dst-id"
            );
            assert_eq!((*status).state, 2);
            assert_eq!(
                GnuString::as_bytes(&raw const (*status).state_description),
                b"prepared"
            );
        }
        assert_eq!(
            migration_status_body(
                FAKE_CTX,
                b"gone",
                status,
                fake_migration_status_error,
                rbd_migration_status_cleanup
            ),
            -libc::ENOENT
        );
        unsafe {
            assert_eq!((*status).source_pool_id, 3);
            assert_eq!(
                GnuString::as_bytes(&raw const (*status).state_description),
                b"prepared"
            );
            assert_eq!(
                migration_status_body(
                    FAKE_CTX,
                    b"m\0ig",
                    status,
                    fake_migration_status,
                    rbd_migration_status_cleanup
                ),
                -libc::EINVAL
            );
            destroy_status(status);
        }
    }
}
