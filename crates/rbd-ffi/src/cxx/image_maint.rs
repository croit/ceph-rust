// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::Image` maintenance family (spec section 13, step S9):
//! `resize`/`resize2`/`resize_with_progress`, `flatten`/`flatten_with_progress`,
//! `sparsify`/`sparsify_with_progress`, `copy`/`copy2`/`copy3`/`copy4` and
//! their `*_with_progress` forms, `deep_copy`/`deep_copy_with_progress`,
//! `rebuild_object_map`, `check_object_map` (no C API) and the three
//! encryption entry points.
//!
//! Every one is a non-static member: the implicit `this` (the `Image` object,
//! one word: the C handle) comes first. A closed image (`ctx == null`) answers
//! -EINVAL (spec section 12). `Image&` destinations (`copy2`,
//! `copy_with_progress2`) contribute their `ctx`; a null `ctx` there is
//! -EINVAL (spec section 5). `IoCtx&` arguments contribute their first word.
//! Each body helper takes the resolved handle(s) as parameters so the unit
//! tests prove the core receives the real handle, never a placeholder.

use super::layout::{
    EncryptionLuks1FormatOptions, EncryptionLuks2FormatOptions, EncryptionLuksFormatOptions, Image,
    ImageOptions, ProgressContext,
};
use super::{first_word, guarded, image_ctx, progress_callback};
use crate::clone_copy_api::{
    rbd_copy, rbd_copy_with_progress, rbd_copy_with_progress2, rbd_copy_with_progress3,
    rbd_copy_with_progress4, rbd_copy2, rbd_copy3, rbd_copy4, rbd_deep_copy,
    rbd_deep_copy_with_progress,
};
use crate::image_api::{
    EncryptionSpec, Luks12FormatOptions, LuksFormatOptions, rbd_encryption_format,
    rbd_encryption_load, rbd_encryption_load2, rbd_flatten, rbd_flatten_with_progress,
    rbd_rebuild_object_map, rbd_resize, rbd_resize_with_progress, rbd_resize2, rbd_sparsify,
    rbd_sparsify_with_progress,
};
use core::ffi::{c_char, c_int, c_void};
use core::mem::size_of;
use gnucxx::GnuString;

/// The pinned `librbd_progress_fn_t`: `(offset, total, arg)`.
type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

// ---- bodies (testable through fakes standing in for the C core) ----

/// The C core signature of `rbd_resize`.
type Resize = unsafe extern "C" fn(*mut c_void, u64) -> c_int;

/// Body of `resize` (W): the size reaches the core unchanged.
fn resize_body(ctx: *mut c_void, size: u64, resize: Resize) -> c_int {
    unsafe { resize(ctx, size) }
}

/// The C core signature of `rbd_resize2`.
type Resize2 = unsafe extern "C" fn(*mut c_void, u64, bool, Progress, *mut c_void) -> c_int;

/// Body of `resize2` (P): the shrink permission and the progress trampoline
/// (disabled for a null reference, spec section 12) reach the core.
fn resize2_body(
    ctx: *mut c_void,
    size: u64,
    allow_shrink: bool,
    pctx: *mut ProgressContext,
    resize2: Resize2,
) -> c_int {
    unsafe {
        resize2(
            ctx,
            size,
            allow_shrink,
            progress_callback(pctx),
            pctx.cast::<c_void>(),
        )
    }
}

/// The C core signature of `rbd_resize_with_progress`.
type ResizeWithProgress = unsafe extern "C" fn(*mut c_void, u64, Progress, *mut c_void) -> c_int;

/// Body of `resize_with_progress` (P).
fn resize_with_progress_body(
    ctx: *mut c_void,
    size: u64,
    pctx: *mut ProgressContext,
    resize: ResizeWithProgress,
) -> c_int {
    unsafe { resize(ctx, size, progress_callback(pctx), pctx.cast::<c_void>()) }
}

/// The C core signature of `rbd_flatten` / `rbd_sparsify`.
type NoProgress = unsafe extern "C" fn(*mut c_void) -> c_int;

/// Body of `flatten` (W).
fn flatten_body(ctx: *mut c_void, flatten: NoProgress) -> c_int {
    unsafe { flatten(ctx) }
}

/// The C core signature of `rbd_flatten_with_progress`.
type WithProgress = unsafe extern "C" fn(*mut c_void, Progress, *mut c_void) -> c_int;

/// Body of `flatten_with_progress` (P).
fn flatten_with_progress_body(
    ctx: *mut c_void,
    pctx: *mut ProgressContext,
    flatten: WithProgress,
) -> c_int {
    unsafe { flatten(ctx, progress_callback(pctx), pctx.cast::<c_void>()) }
}

/// The C core signature of `rbd_sparsify`.
type Sparsify = unsafe extern "C" fn(*mut c_void, usize) -> c_int;

/// Body of `sparsify` (W): `size_t` reaches the core unchanged.
fn sparsify_body(ctx: *mut c_void, sparse_size: usize, sparsify: Sparsify) -> c_int {
    unsafe { sparsify(ctx, sparse_size) }
}

/// The C core signature of `rbd_sparsify_with_progress`.
type SparsifyWithProgress =
    unsafe extern "C" fn(*mut c_void, usize, Progress, *mut c_void) -> c_int;

/// Body of `sparsify_with_progress` (P).
fn sparsify_with_progress_body(
    ctx: *mut c_void,
    sparse_size: usize,
    pctx: *mut ProgressContext,
    sparsify: SparsifyWithProgress,
) -> c_int {
    unsafe {
        sparsify(
            ctx,
            sparse_size,
            progress_callback(pctx),
            pctx.cast::<c_void>(),
        )
    }
}

/// The C core signature of `rbd_copy` / `rbd_copy3` / `rbd_copy4`.
type Copy = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> c_int;

/// Body of `copy` (W).
fn copy_body(ctx: *mut c_void, dest_io: *mut c_void, name: *const c_char, copy: Copy) -> c_int {
    unsafe { copy(ctx, dest_io, name) }
}

/// The C core signature of `rbd_copy2`.
type Copy2 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;

/// Body of `copy2` (dest `Image&` contributes its `ctx`).
fn copy2_body(ctx: *mut c_void, dest: *mut c_void, copy: Copy2) -> c_int {
    unsafe { copy(ctx, dest) }
}

/// The C core signature of `rbd_copy_with_progress`.
type CopyWithProgress =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char, Progress, *mut c_void) -> c_int;

/// Body of `copy_with_progress` (P).
fn copy_with_progress_body(
    ctx: *mut c_void,
    dest_io: *mut c_void,
    name: *const c_char,
    pctx: *mut ProgressContext,
    copy: CopyWithProgress,
) -> c_int {
    unsafe {
        copy(
            ctx,
            dest_io,
            name,
            progress_callback(pctx),
            pctx.cast::<c_void>(),
        )
    }
}

/// The C core signature of `rbd_copy_with_progress2`.
type CopyWithProgress2 =
    unsafe extern "C" fn(*mut c_void, *mut c_void, Progress, *mut c_void) -> c_int;

/// Body of `copy_with_progress2` (P, dest `Image&` contributes its `ctx`).
fn copy_with_progress2_body(
    ctx: *mut c_void,
    dest: *mut c_void,
    pctx: *mut ProgressContext,
    copy: CopyWithProgress2,
) -> c_int {
    unsafe { copy(ctx, dest, progress_callback(pctx), pctx.cast::<c_void>()) }
}

/// The C core signature of `rbd_copy3` / `rbd_deep_copy`.
type CopyWithOptions =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char, *mut c_void) -> c_int;

/// Body of `copy3` and `deep_copy` (W): the destination option handle is the
/// caller's `ImageOptions` handle.
fn copy_with_options_body(
    ctx: *mut c_void,
    dest_io: *mut c_void,
    name: *const c_char,
    opts: *mut c_void,
    copy: CopyWithOptions,
) -> c_int {
    unsafe { copy(ctx, dest_io, name, opts) }
}

/// The C core signature of `rbd_copy4`.
type CopyWithSparse =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char, *mut c_void, u64) -> c_int;

/// Body of `copy4` (W): the sparse size reaches the core unchanged.
fn copy_with_sparse_body(
    ctx: *mut c_void,
    dest_io: *mut c_void,
    name: *const c_char,
    opts: *mut c_void,
    sparse_size: u64,
    copy: CopyWithSparse,
) -> c_int {
    unsafe { copy(ctx, dest_io, name, opts, sparse_size) }
}

/// The C core signature of `rbd_copy_with_progress3` /
/// `rbd_deep_copy_with_progress`.
type CopyWithOptionsProgress = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *const c_char,
    *mut c_void,
    Progress,
    *mut c_void,
) -> c_int;

/// Body of `copy_with_progress3` and `deep_copy_with_progress` (P).
fn copy_with_options_progress_body(
    ctx: *mut c_void,
    dest_io: *mut c_void,
    name: *const c_char,
    opts: *mut c_void,
    pctx: *mut ProgressContext,
    copy: CopyWithOptionsProgress,
) -> c_int {
    unsafe {
        copy(
            ctx,
            dest_io,
            name,
            opts,
            progress_callback(pctx),
            pctx.cast::<c_void>(),
        )
    }
}

/// The C core signature of `rbd_copy_with_progress4`.
type CopyWithSparseProgress = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *const c_char,
    *mut c_void,
    u64,
    Progress,
    *mut c_void,
) -> c_int;

/// Body of `copy_with_progress4` (P).
fn copy_with_sparse_progress_body(
    ctx: *mut c_void,
    dest_io: *mut c_void,
    name: *const c_char,
    opts: *mut c_void,
    sparse_size: u64,
    pctx: *mut ProgressContext,
    copy: CopyWithSparseProgress,
) -> c_int {
    unsafe {
        copy(
            ctx,
            dest_io,
            name,
            opts,
            sparse_size,
            progress_callback(pctx),
            pctx.cast::<c_void>(),
        )
    }
}

/// The C core signature of `rbd_encryption_format` / `rbd_encryption_load`.
type Encryption = unsafe extern "C" fn(*mut c_void, c_int, *const c_void, usize) -> c_int;

/// Pinned C `rbd_encryption_format_t` values (librbd.h).
const FORMAT_LUKS1: c_int = 0;
const FORMAT_LUKS2: c_int = 1;
const FORMAT_LUKS: c_int = 2;

/// One converted packed C options struct. It owns the pointer and length the
/// core reads, so it must outlive the core call.
enum ConvertedOptions {
    Luks12(Luks12FormatOptions),
    Luks(LuksFormatOptions),
}

impl ConvertedOptions {
    fn as_c(&self) -> (*const c_void, usize) {
        match self {
            Self::Luks12(opts) => (
                core::ptr::from_ref(opts).cast::<c_void>(),
                size_of::<Luks12FormatOptions>(),
            ),
            Self::Luks(opts) => (
                core::ptr::from_ref(opts).cast::<c_void>(),
                size_of::<LuksFormatOptions>(),
            ),
        }
    }
}

/// Convert one C++ encryption options struct to the packed C struct the core
/// takes. The C++ structs carry a `std::string` passphrase while the C ones
/// carry a pointer plus length, so the options argument (a `void*` whose type
/// only the format determines) cannot be passed through. `opts_size` is
/// checked against the C++ `sizeof` of the format's struct; the passphrase
/// bytes are borrowed from the caller and stay valid through the call.
fn convert_options(
    format: c_int,
    opts: *const c_void,
    opts_size: usize,
) -> Result<ConvertedOptions, c_int> {
    if opts.is_null() {
        return Err(-libc::EINVAL);
    }
    match format {
        FORMAT_LUKS1 => {
            if opts_size != size_of::<EncryptionLuks1FormatOptions>() {
                return Err(-libc::EINVAL);
            }
            let cxx = unsafe { &*opts.cast::<EncryptionLuks1FormatOptions>() };
            Ok(ConvertedOptions::Luks12(luks12_options(cxx.alg, unsafe {
                GnuString::as_bytes(&raw const cxx.passphrase)
            })))
        }
        FORMAT_LUKS2 => {
            if opts_size != size_of::<EncryptionLuks2FormatOptions>() {
                return Err(-libc::EINVAL);
            }
            let cxx = unsafe { &*opts.cast::<EncryptionLuks2FormatOptions>() };
            Ok(ConvertedOptions::Luks12(luks12_options(cxx.alg, unsafe {
                GnuString::as_bytes(&raw const cxx.passphrase)
            })))
        }
        FORMAT_LUKS => {
            if opts_size != size_of::<EncryptionLuksFormatOptions>() {
                return Err(-libc::EINVAL);
            }
            let cxx = unsafe { &*opts.cast::<EncryptionLuksFormatOptions>() };
            let passphrase = unsafe { GnuString::as_bytes(&raw const cxx.passphrase) };
            Ok(ConvertedOptions::Luks(LuksFormatOptions {
                passphrase: passphrase.as_ptr().cast::<c_char>(),
                passphrase_size: passphrase.len(),
            }))
        }
        _ => Err(-libc::EINVAL),
    }
}

fn luks12_options(alg: c_int, passphrase: &[u8]) -> Luks12FormatOptions {
    Luks12FormatOptions {
        alg,
        passphrase: passphrase.as_ptr().cast::<c_char>(),
        passphrase_size: passphrase.len(),
    }
}

/// Body of `encryption_format` and `encryption_load` (W plus the C++ options
/// conversion): the converted C struct and its size reach the core.
fn encryption_body(
    ctx: *mut c_void,
    format: c_int,
    opts: *const c_void,
    opts_size: usize,
    encryption: Encryption,
) -> c_int {
    match convert_options(format, opts, opts_size) {
        Ok(converted) => {
            let (c_opts, c_size) = converted.as_c();
            unsafe { encryption(ctx, format, c_opts, c_size) }
        }
        Err(status) => status,
    }
}

/// The C core signature of `rbd_encryption_load2`.
type EncryptionLoad2 = unsafe extern "C" fn(*mut c_void, *const EncryptionSpec, usize) -> c_int;

/// Body of `encryption_load2` (W): every spec's options are converted first
/// (child-first order), so the core sees a fully packed C spec array.
fn encryption_load2_body(
    ctx: *mut c_void,
    specs: *const EncryptionSpec,
    spec_count: usize,
    load: EncryptionLoad2,
) -> c_int {
    if specs.is_null() || spec_count == 0 {
        return -libc::EINVAL;
    }
    let input = unsafe { core::slice::from_raw_parts(specs, spec_count) };
    let mut converted = Vec::with_capacity(spec_count);
    for spec in input {
        match convert_options(spec.format, spec.opts, spec.opts_size) {
            Ok(options) => converted.push(options),
            Err(status) => return status,
        }
    }
    // The converted structs are complete before their addresses are taken, so
    // the pointers stay valid for the call.
    let c_specs: Vec<EncryptionSpec> = input
        .iter()
        .zip(converted.iter())
        .map(|(spec, options)| {
            let (opts, opts_size) = options.as_c();
            EncryptionSpec {
                format: spec.format,
                opts,
                opts_size,
            }
        })
        .collect();
    unsafe { load(ctx, c_specs.as_ptr(), spec_count) }
}

/// The C core signature of `rbd_rebuild_object_map`.
type RebuildObjectMap = unsafe extern "C" fn(*mut c_void, Progress, *mut c_void) -> c_int;

/// Body of `rebuild_object_map` (P).
fn rebuild_object_map_body(
    ctx: *mut c_void,
    pctx: *mut ProgressContext,
    rebuild: RebuildObjectMap,
) -> c_int {
    unsafe { rebuild(ctx, progress_callback(pctx), pctx.cast::<c_void>()) }
}

/// The Rust core signature of `check_object_map` (spec section 11; no C API).
type CheckObjectMap = unsafe fn(*mut c_void, Progress, *mut c_void) -> c_int;

/// Body of `check_object_map` (N P).
fn check_object_map_body(
    ctx: *mut c_void,
    pctx: *mut ProgressContext,
    check: CheckObjectMap,
) -> c_int {
    unsafe { check(ctx, progress_callback(pctx), pctx.cast::<c_void>()) }
}

// ---- exports ----

/// `Image::resize(uint64_t)`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image6resizeEm")]
pub unsafe extern "C-unwind" fn image_maint_resize(this: *mut Image, size: u64) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || resize_body(ctx, size, rbd_resize))
}

/// `Image::resize2(uint64_t, bool, ProgressContext&)`: P.
///
/// # Safety
/// `this` is a live `Image`; `pctx` is null or an app-owned
/// `ProgressContext` that outlives the call.
#[unsafe(export_name = "_ZN6librbd5Image7resize2EmbRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_maint_resize2(
    this: *mut Image,
    size: u64,
    allow_shrink: bool,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        resize2_body(ctx, size, allow_shrink, pctx, rbd_resize2)
    })
}

/// `Image::resize_with_progress(uint64_t, ProgressContext&)`: P.
///
/// # Safety
/// As `image_maint_resize2`.
#[unsafe(export_name = "_ZN6librbd5Image20resize_with_progressEmRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_maint_resize_with_progress(
    this: *mut Image,
    size: u64,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        resize_with_progress_body(ctx, size, pctx, rbd_resize_with_progress)
    })
}

/// `Image::flatten()`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image7flattenEv")]
pub unsafe extern "C-unwind" fn image_maint_flatten(this: *mut Image) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || flatten_body(ctx, rbd_flatten))
}

/// `Image::flatten_with_progress(ProgressContext&)`: P.
///
/// # Safety
/// `this` is a live `Image`; `pctx` is null or an app-owned
/// `ProgressContext` that outlives the call.
#[unsafe(export_name = "_ZN6librbd5Image21flatten_with_progressERNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_maint_flatten_with_progress(
    this: *mut Image,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        flatten_with_progress_body(ctx, pctx, rbd_flatten_with_progress)
    })
}

/// `Image::sparsify(size_t)`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image8sparsifyEm")]
pub unsafe extern "C-unwind" fn image_maint_sparsify(
    this: *mut Image,
    sparse_size: usize,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || sparsify_body(ctx, sparse_size, rbd_sparsify))
}

/// `Image::sparsify_with_progress(size_t, ProgressContext&)`: P.
///
/// # Safety
/// `this` is a live `Image`; `pctx` is null or an app-owned
/// `ProgressContext` that outlives the call.
#[unsafe(export_name = "_ZN6librbd5Image22sparsify_with_progressEmRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_maint_sparsify_with_progress(
    this: *mut Image,
    sparse_size: usize,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        sparsify_with_progress_body(ctx, sparse_size, pctx, rbd_sparsify_with_progress)
    })
}

/// `Image::copy(IoCtx&, char const*)`: W.
///
/// # Safety
/// `this` is a live `Image`; `io` is a live `librados::IoCtx&`; `name` is
/// NUL-terminated.
#[unsafe(export_name = "_ZN6librbd5Image4copyERN8librados7v14_2_05IoCtxEPKc")]
pub unsafe extern "C-unwind" fn image_maint_copy(
    this: *mut Image,
    io: *mut c_void,
    name: *const c_char,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    let dest_io = unsafe { first_word(io) };
    if ctx.is_null() || dest_io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || copy_body(ctx, dest_io, name, rbd_copy))
}

/// `Image::copy2(Image&)`: the destination contributes its `ctx` (spec
/// section 5); a null destination handle is -EINVAL.
///
/// # Safety
/// `this` is a live `Image`; `dest` is null or a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image5copy2ERS0_")]
pub unsafe extern "C-unwind" fn image_maint_copy2(this: *mut Image, dest: *mut Image) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    let dest = unsafe { image_ctx(dest) };
    if ctx.is_null() || dest.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || copy2_body(ctx, dest, rbd_copy2))
}

/// `Image::copy3(IoCtx&, char const*, ImageOptions&)`: W.
///
/// # Safety
/// As `image_maint_copy`; `options` is null or a live `ImageOptions`.
#[unsafe(export_name = "_ZN6librbd5Image5copy3ERN8librados7v14_2_05IoCtxEPKcRNS_12ImageOptionsE")]
pub unsafe extern "C-unwind" fn image_maint_copy3(
    this: *mut Image,
    io: *mut c_void,
    name: *const c_char,
    options: *mut ImageOptions,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    let dest_io = unsafe { first_word(io) };
    let opts = if options.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { (*options).opts }
    };
    if ctx.is_null() || dest_io.is_null() || name.is_null() || opts.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        copy_with_options_body(ctx, dest_io, name, opts, rbd_copy3)
    })
}

/// `Image::copy4(IoCtx&, char const*, ImageOptions&, size_t)`: W.
///
/// # Safety
/// As `image_maint_copy3`; `sparse_size` is the destination sparse size.
#[unsafe(export_name = "_ZN6librbd5Image5copy4ERN8librados7v14_2_05IoCtxEPKcRNS_12ImageOptionsEm")]
pub unsafe extern "C-unwind" fn image_maint_copy4(
    this: *mut Image,
    io: *mut c_void,
    name: *const c_char,
    options: *mut ImageOptions,
    sparse_size: usize,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    let dest_io = unsafe { first_word(io) };
    let opts = if options.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { (*options).opts }
    };
    if ctx.is_null() || dest_io.is_null() || name.is_null() || opts.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        copy_with_sparse_body(ctx, dest_io, name, opts, sparse_size as u64, rbd_copy4)
    })
}

/// `Image::copy_with_progress(IoCtx&, char const*, ProgressContext&)`: P.
///
/// # Safety
/// As `image_maint_copy`; `pctx` is null or an app-owned `ProgressContext`
/// that outlives the call.
#[unsafe(export_name = "_ZN6librbd5Image18copy_with_progressERN8librados7v14_2_05IoCtxEPKcRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_maint_copy_with_progress(
    this: *mut Image,
    io: *mut c_void,
    name: *const c_char,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    let dest_io = unsafe { first_word(io) };
    if ctx.is_null() || dest_io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        copy_with_progress_body(ctx, dest_io, name, pctx, rbd_copy_with_progress)
    })
}

/// `Image::copy_with_progress2(Image&, ProgressContext&)`: P, the destination
/// contributes its `ctx`.
///
/// # Safety
/// As `image_maint_copy2`; `pctx` is null or an app-owned `ProgressContext`
/// that outlives the call.
#[unsafe(export_name = "_ZN6librbd5Image19copy_with_progress2ERS0_RNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_maint_copy_with_progress2(
    this: *mut Image,
    dest: *mut Image,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    let dest = unsafe { image_ctx(dest) };
    if ctx.is_null() || dest.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        copy_with_progress2_body(ctx, dest, pctx, rbd_copy_with_progress2)
    })
}

/// `Image::copy_with_progress3(IoCtx&, char const*, ImageOptions&,
/// ProgressContext&)`: P.
///
/// # Safety
/// As `image_maint_copy3`; `pctx` is null or an app-owned `ProgressContext`
/// that outlives the call.
#[unsafe(export_name = "_ZN6librbd5Image19copy_with_progress3ERN8librados7v14_2_05IoCtxEPKcRNS_12ImageOptionsERNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_maint_copy_with_progress3(
    this: *mut Image,
    io: *mut c_void,
    name: *const c_char,
    options: *mut ImageOptions,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    let dest_io = unsafe { first_word(io) };
    let opts = if options.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { (*options).opts }
    };
    if ctx.is_null() || dest_io.is_null() || name.is_null() || opts.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        copy_with_options_progress_body(ctx, dest_io, name, opts, pctx, rbd_copy_with_progress3)
    })
}

/// `Image::copy_with_progress4(IoCtx&, char const*, ImageOptions&,
/// ProgressContext&, size_t)`: P.
///
/// # Safety
/// As `image_maint_copy_with_progress3`; `sparse_size` is the destination
/// sparse size.
#[unsafe(export_name = "_ZN6librbd5Image19copy_with_progress4ERN8librados7v14_2_05IoCtxEPKcRNS_12ImageOptionsERNS_15ProgressContextEm")]
pub unsafe extern "C-unwind" fn image_maint_copy_with_progress4(
    this: *mut Image,
    io: *mut c_void,
    name: *const c_char,
    options: *mut ImageOptions,
    pctx: *mut ProgressContext,
    sparse_size: usize,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    let dest_io = unsafe { first_word(io) };
    let opts = if options.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { (*options).opts }
    };
    if ctx.is_null() || dest_io.is_null() || name.is_null() || opts.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        copy_with_sparse_progress_body(
            ctx,
            dest_io,
            name,
            opts,
            sparse_size as u64,
            pctx,
            rbd_copy_with_progress4,
        )
    })
}

/// `Image::deep_copy(IoCtx&, char const*, ImageOptions&)`: W.
///
/// # Safety
/// As `image_maint_copy3`.
#[unsafe(export_name = "_ZN6librbd5Image9deep_copyERN8librados7v14_2_05IoCtxEPKcRNS_12ImageOptionsE")]
pub unsafe extern "C-unwind" fn image_maint_deep_copy(
    this: *mut Image,
    io: *mut c_void,
    name: *const c_char,
    options: *mut ImageOptions,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    let dest_io = unsafe { first_word(io) };
    let opts = if options.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { (*options).opts }
    };
    if ctx.is_null() || dest_io.is_null() || name.is_null() || opts.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        copy_with_options_body(ctx, dest_io, name, opts, rbd_deep_copy)
    })
}

/// `Image::deep_copy_with_progress(IoCtx&, char const*, ImageOptions&,
/// ProgressContext&)`: P.
///
/// # Safety
/// As `image_maint_copy_with_progress3`.
#[unsafe(export_name = "_ZN6librbd5Image23deep_copy_with_progressERN8librados7v14_2_05IoCtxEPKcRNS_12ImageOptionsERNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_maint_deep_copy_with_progress(
    this: *mut Image,
    io: *mut c_void,
    name: *const c_char,
    options: *mut ImageOptions,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    let dest_io = unsafe { first_word(io) };
    let opts = if options.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { (*options).opts }
    };
    if ctx.is_null() || dest_io.is_null() || name.is_null() || opts.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        copy_with_options_progress_body(ctx, dest_io, name, opts, pctx, rbd_deep_copy_with_progress)
    })
}

/// `Image::encryption_format(rbd_encryption_format_t, void*, size_t)`: W.
///
/// # Safety
/// `this` is a live `Image`; `opts` obeys the pinned C contract for
/// `opts_size` bytes.
#[unsafe(export_name = "_ZN6librbd5Image17encryption_formatE23rbd_encryption_format_tPvm")]
pub unsafe extern "C-unwind" fn image_maint_encryption_format(
    this: *mut Image,
    format: c_int,
    opts: *const c_void,
    opts_size: usize,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        encryption_body(ctx, format, opts, opts_size, rbd_encryption_format)
    })
}

/// `Image::encryption_load(rbd_encryption_format_t, void*, size_t)`: W.
///
/// # Safety
/// As `image_maint_encryption_format`.
#[unsafe(export_name = "_ZN6librbd5Image15encryption_loadE23rbd_encryption_format_tPvm")]
pub unsafe extern "C-unwind" fn image_maint_encryption_load(
    this: *mut Image,
    format: c_int,
    opts: *const c_void,
    opts_size: usize,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        encryption_body(ctx, format, opts, opts_size, rbd_encryption_load)
    })
}

/// `Image::encryption_load2(rbd_encryption_spec_t const*, size_t)`: W, the
/// spec array is passed through as-is (spec section 4).
///
/// # Safety
/// `this` is a live `Image`; `specs` is null or `spec_count` packed
/// `rbd_encryption_spec_t` entries valid through the call.
#[unsafe(export_name = "_ZN6librbd5Image16encryption_load2EPK21rbd_encryption_spec_tm")]
pub unsafe extern "C-unwind" fn image_maint_encryption_load2(
    this: *mut Image,
    specs: *const EncryptionSpec,
    spec_count: usize,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        encryption_load2_body(ctx, specs, spec_count, rbd_encryption_load2)
    })
}

/// `Image::rebuild_object_map(ProgressContext&)`: P.
///
/// # Safety
/// `this` is a live `Image`; `pctx` is null or an app-owned
/// `ProgressContext` that outlives the call.
#[unsafe(export_name = "_ZN6librbd5Image18rebuild_object_mapERNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_maint_rebuild_object_map(
    this: *mut Image,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        rebuild_object_map_body(ctx, pctx, rbd_rebuild_object_map)
    })
}

/// `Image::check_object_map(ProgressContext&)`: N P (no C API, spec
/// section 11).
///
/// # Safety
/// `this` is a live `Image`; `pctx` is null or an app-owned
/// `ProgressContext` that outlives the call.
#[unsafe(export_name = "_ZN6librbd5Image16check_object_mapERNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_maint_check_object_map(
    this: *mut Image,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        check_object_map_body(ctx, pctx, crate::image_api::check_object_map)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE_CTX: *mut c_void = 0x5eed_0000 as *mut c_void;
    const FAKE_DEST: *mut c_void = 0x5eed_1000 as *mut c_void;
    const FAKE_OPTS: *mut c_void = 0x5eed_2000 as *mut c_void;

    /// Every method on a closed image is refused before the core, and a null
    /// destination `Image&`/`ImageOptions` is -EINVAL (sections 5 and 12).
    #[test]
    fn s9_closed_image_and_null_destination_checks() {
        let mut this = Image {
            ctx: core::ptr::null_mut(),
        };
        let pctx = core::ptr::null_mut();
        unsafe {
            assert_eq!(image_maint_resize(&mut this, 1), -libc::EINVAL);
            assert_eq!(image_maint_resize2(&mut this, 1, true, pctx), -libc::EINVAL);
            assert_eq!(
                image_maint_resize_with_progress(&mut this, 1, pctx),
                -libc::EINVAL
            );
            assert_eq!(image_maint_flatten(&mut this), -libc::EINVAL);
            assert_eq!(
                image_maint_flatten_with_progress(&mut this, pctx),
                -libc::EINVAL
            );
            assert_eq!(image_maint_sparsify(&mut this, 4096), -libc::EINVAL);
            assert_eq!(
                image_maint_sparsify_with_progress(&mut this, 4096, pctx),
                -libc::EINVAL
            );
            let name = c"dest".as_ptr();
            assert_eq!(
                image_maint_copy(&mut this, core::ptr::null_mut(), name),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_copy2(&mut this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_copy3(
                    &mut this,
                    core::ptr::null_mut(),
                    name,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_copy4(
                    &mut this,
                    core::ptr::null_mut(),
                    name,
                    core::ptr::null_mut(),
                    4096
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_copy_with_progress(
                    &mut this,
                    core::ptr::null_mut(),
                    name,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_copy_with_progress2(&mut this, core::ptr::null_mut(), pctx),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_copy_with_progress3(
                    &mut this,
                    core::ptr::null_mut(),
                    name,
                    core::ptr::null_mut(),
                    pctx
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_copy_with_progress4(
                    &mut this,
                    core::ptr::null_mut(),
                    name,
                    core::ptr::null_mut(),
                    pctx,
                    4096
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_deep_copy(
                    &mut this,
                    core::ptr::null_mut(),
                    name,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_deep_copy_with_progress(
                    &mut this,
                    core::ptr::null_mut(),
                    name,
                    core::ptr::null_mut(),
                    pctx
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_encryption_format(&mut this, 0, core::ptr::null(), 0),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_encryption_load(&mut this, 0, core::ptr::null(), 0),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_encryption_load2(&mut this, core::ptr::null(), 0),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_rebuild_object_map(&mut this, pctx),
                -libc::EINVAL
            );
            assert_eq!(image_maint_check_object_map(&mut this, pctx), -libc::EINVAL);

            // A live source with a closed/null destination image.
            this.ctx = FAKE_CTX;
            assert_eq!(
                image_maint_copy2(&mut this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            let mut closed_dest = Image {
                ctx: core::ptr::null_mut(),
            };
            assert_eq!(
                image_maint_copy2(&mut this, &mut closed_dest),
                -libc::EINVAL
            );
            assert_eq!(
                image_maint_copy_with_progress2(&mut this, &mut closed_dest, pctx),
                -libc::EINVAL
            );
            // A null ImageOptions reference is -EINVAL for the copy family.
            assert_eq!(
                image_maint_copy3(
                    &mut this,
                    core::ptr::null_mut(),
                    c"d".as_ptr(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            let mut options = ImageOptions {
                opts: core::ptr::null_mut(),
            };
            assert_eq!(
                image_maint_copy3(
                    &mut this,
                    core::ptr::null_mut(),
                    c"d".as_ptr(),
                    &mut options
                ),
                -libc::EINVAL
            );
        }
    }

    extern "C" fn fake_resize(ctx: *mut c_void, size: u64) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(size, u64::MAX);
        0
    }

    #[test]
    fn resize_forwards_the_handle_and_the_full_size() {
        assert_eq!(resize_body(FAKE_CTX, u64::MAX, fake_resize), 0);
    }

    extern "C" fn fake_resize2(
        ctx: *mut c_void,
        size: u64,
        allow_shrink: bool,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(size, 1234);
        assert!(allow_shrink);
        assert!(cb.is_some());
        assert_eq!(data, FAKE_DEST);
        0
    }

    #[test]
    fn resize2_forwards_shrink_permission_and_progress() {
        assert_eq!(
            resize2_body(
                FAKE_CTX,
                1234,
                true,
                FAKE_DEST.cast::<ProgressContext>(),
                fake_resize2
            ),
            0
        );
    }

    extern "C" fn fake_no_progress_callback(
        ctx: *mut c_void,
        size: u64,
        allow_shrink: bool,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(size, 1234);
        assert!(!allow_shrink);
        assert!(cb.is_none());
        assert!(data.is_null());
        0
    }

    #[test]
    fn resize2_null_progress_reference_disables_the_callback() {
        assert_eq!(
            resize2_body(
                FAKE_CTX,
                1234,
                false,
                core::ptr::null_mut(),
                fake_no_progress_callback
            ),
            0
        );
    }

    extern "C" fn fake_resize_with_progress(
        ctx: *mut c_void,
        size: u64,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(size, 0xA5A5);
        assert!(cb.is_some());
        assert_eq!(data, FAKE_DEST);
        0
    }

    #[test]
    fn resize_with_progress_forwards_the_handle() {
        assert_eq!(
            resize_with_progress_body(
                FAKE_CTX,
                0xA5A5,
                FAKE_DEST.cast::<ProgressContext>(),
                fake_resize_with_progress
            ),
            0
        );
    }

    extern "C" fn fake_flatten(ctx: *mut c_void) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        0
    }

    #[test]
    fn flatten_forwards_the_handle() {
        assert_eq!(flatten_body(FAKE_CTX, fake_flatten), 0);
    }

    extern "C" fn fake_flatten_with_progress(
        ctx: *mut c_void,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert!(cb.is_some());
        assert_eq!(data, FAKE_DEST);
        0
    }

    #[test]
    fn flatten_with_progress_forwards_the_handle() {
        assert_eq!(
            flatten_with_progress_body(
                FAKE_CTX,
                FAKE_DEST.cast::<ProgressContext>(),
                fake_flatten_with_progress
            ),
            0
        );
    }

    extern "C" fn fake_sparsify(ctx: *mut c_void, sparse_size: usize) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(sparse_size, usize::MAX);
        0
    }

    #[test]
    fn sparsify_forwards_the_full_size_argument() {
        assert_eq!(sparsify_body(FAKE_CTX, usize::MAX, fake_sparsify), 0);
    }

    extern "C" fn fake_sparsify_with_progress(
        ctx: *mut c_void,
        sparse_size: usize,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(sparse_size, 4096);
        assert!(cb.is_some());
        assert_eq!(data, FAKE_DEST);
        0
    }

    #[test]
    fn sparsify_with_progress_forwards_the_handle_and_size() {
        assert_eq!(
            sparsify_with_progress_body(
                FAKE_CTX,
                4096,
                FAKE_DEST.cast::<ProgressContext>(),
                fake_sparsify_with_progress
            ),
            0
        );
    }

    extern "C" fn fake_copy(ctx: *mut c_void, dest_io: *mut c_void, name: *const c_char) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(dest_io, FAKE_DEST);
        assert_eq!(
            unsafe { core::ffi::CStr::from_ptr(name) }.to_bytes(),
            b"dest"
        );
        0
    }

    #[test]
    fn copy_forwards_source_and_destination_handles() {
        assert_eq!(
            copy_body(FAKE_CTX, FAKE_DEST, c"dest".as_ptr(), fake_copy),
            0
        );
    }

    extern "C" fn fake_copy2(ctx: *mut c_void, dest: *mut c_void) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(dest, FAKE_DEST);
        0
    }

    #[test]
    fn copy2_forwards_the_destination_image_handle() {
        assert_eq!(copy2_body(FAKE_CTX, FAKE_DEST, fake_copy2), 0);
    }

    extern "C" fn fake_copy_with_progress(
        ctx: *mut c_void,
        dest_io: *mut c_void,
        name: *const c_char,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(dest_io, FAKE_DEST);
        assert_eq!(
            unsafe { core::ffi::CStr::from_ptr(name) }.to_bytes(),
            b"dest"
        );
        assert!(cb.is_some());
        assert_eq!(data, FAKE_OPTS);
        0
    }

    #[test]
    fn copy_with_progress_forwards_both_handles() {
        assert_eq!(
            copy_with_progress_body(
                FAKE_CTX,
                FAKE_DEST,
                c"dest".as_ptr(),
                FAKE_OPTS.cast::<ProgressContext>(),
                fake_copy_with_progress
            ),
            0
        );
    }

    extern "C" fn fake_copy_with_progress2(
        ctx: *mut c_void,
        dest: *mut c_void,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(dest, FAKE_DEST);
        assert!(cb.is_some());
        assert_eq!(data, FAKE_OPTS);
        0
    }

    #[test]
    fn copy_with_progress2_forwards_the_destination_image_handle() {
        assert_eq!(
            copy_with_progress2_body(
                FAKE_CTX,
                FAKE_DEST,
                FAKE_OPTS.cast::<ProgressContext>(),
                fake_copy_with_progress2
            ),
            0
        );
    }

    extern "C" fn fake_copy_with_options(
        ctx: *mut c_void,
        dest_io: *mut c_void,
        name: *const c_char,
        opts: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(dest_io, FAKE_DEST);
        assert_eq!(
            unsafe { core::ffi::CStr::from_ptr(name) }.to_bytes(),
            b"dest"
        );
        assert_eq!(opts, FAKE_OPTS);
        0
    }

    #[test]
    fn copy_with_options_forwards_source_destination_and_options() {
        assert_eq!(
            copy_with_options_body(
                FAKE_CTX,
                FAKE_DEST,
                c"dest".as_ptr(),
                FAKE_OPTS,
                fake_copy_with_options
            ),
            0
        );
    }

    extern "C" fn fake_copy_with_sparse(
        ctx: *mut c_void,
        dest_io: *mut c_void,
        name: *const c_char,
        opts: *mut c_void,
        sparse_size: u64,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(dest_io, FAKE_DEST);
        assert_eq!(
            unsafe { core::ffi::CStr::from_ptr(name) }.to_bytes(),
            b"dest"
        );
        assert_eq!(opts, FAKE_OPTS);
        assert_eq!(sparse_size, u64::MAX);
        0
    }

    #[test]
    fn copy_with_sparse_forwards_the_full_sparse_size() {
        assert_eq!(
            copy_with_sparse_body(
                FAKE_CTX,
                FAKE_DEST,
                c"dest".as_ptr(),
                FAKE_OPTS,
                u64::MAX,
                fake_copy_with_sparse
            ),
            0
        );
    }

    extern "C" fn fake_copy_with_options_progress(
        ctx: *mut c_void,
        dest_io: *mut c_void,
        name: *const c_char,
        opts: *mut c_void,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(dest_io, FAKE_DEST);
        assert_eq!(
            unsafe { core::ffi::CStr::from_ptr(name) }.to_bytes(),
            b"dest"
        );
        assert_eq!(opts, FAKE_OPTS);
        assert!(cb.is_some());
        assert_eq!(data, FAKE_OPTS);
        0
    }

    #[test]
    fn copy_with_options_progress_forwards_every_argument() {
        assert_eq!(
            copy_with_options_progress_body(
                FAKE_CTX,
                FAKE_DEST,
                c"dest".as_ptr(),
                FAKE_OPTS,
                FAKE_OPTS.cast::<ProgressContext>(),
                fake_copy_with_options_progress
            ),
            0
        );
    }

    extern "C" fn fake_copy_with_sparse_progress(
        ctx: *mut c_void,
        dest_io: *mut c_void,
        name: *const c_char,
        opts: *mut c_void,
        sparse_size: u64,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(dest_io, FAKE_DEST);
        assert_eq!(
            unsafe { core::ffi::CStr::from_ptr(name) }.to_bytes(),
            b"dest"
        );
        assert_eq!(opts, FAKE_OPTS);
        assert_eq!(sparse_size, 4096);
        assert!(cb.is_some());
        assert_eq!(data, FAKE_OPTS);
        0
    }

    #[test]
    fn copy_with_sparse_progress_forwards_every_argument() {
        assert_eq!(
            copy_with_sparse_progress_body(
                FAKE_CTX,
                FAKE_DEST,
                c"dest".as_ptr(),
                FAKE_OPTS,
                4096,
                FAKE_OPTS.cast::<ProgressContext>(),
                fake_copy_with_sparse_progress
            ),
            0
        );
    }

    /// Construct a C++ LUKS1/LUKS2 options struct (a `std::string`
    /// passphrase) in place: `std::string` SSO storage is self-referential, so
    /// it must never be moved bytewise (ADR 0309).
    fn luks1_cxx(options: *mut EncryptionLuks1FormatOptions, alg: c_int, passphrase: &[u8]) {
        unsafe {
            (*options).alg = alg;
            GnuString::construct_from(&raw mut (*options).passphrase, passphrase);
        }
    }

    /// Construct a C++ auto-LUKS options struct in place.
    fn luks_cxx(options: *mut EncryptionLuksFormatOptions, passphrase: &[u8]) {
        unsafe { GnuString::construct_from(&raw mut (*options).passphrase, passphrase) };
    }

    extern "C" fn fake_encryption(
        ctx: *mut c_void,
        format: c_int,
        opts: *const c_void,
        opts_size: usize,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(format, FORMAT_LUKS1);
        assert_eq!(opts_size, size_of::<Luks12FormatOptions>());
        let c = unsafe { &*opts.cast::<Luks12FormatOptions>() };
        assert_eq!(c.alg, 1);
        assert_eq!(
            unsafe { core::slice::from_raw_parts(c.passphrase.cast::<u8>(), c.passphrase_size) },
            b"secret"
        );
        0
    }

    #[test]
    fn encryption_converts_the_cxx_options_to_the_packed_c_struct() {
        let mut options: EncryptionLuks1FormatOptions = unsafe { core::mem::zeroed() };
        luks1_cxx(&raw mut options, 1, b"secret");
        assert_eq!(
            encryption_body(
                FAKE_CTX,
                FORMAT_LUKS1,
                (&raw const options).cast::<c_void>(),
                size_of::<EncryptionLuks1FormatOptions>(),
                fake_encryption
            ),
            0
        );
        unsafe { GnuString::destroy(&raw mut options.passphrase) };
    }

    extern "C" fn fake_luks_options(
        ctx: *mut c_void,
        format: c_int,
        opts: *const c_void,
        opts_size: usize,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(format, FORMAT_LUKS);
        assert_eq!(opts_size, size_of::<LuksFormatOptions>());
        let c = unsafe { &*opts.cast::<LuksFormatOptions>() };
        assert_eq!(
            unsafe { core::slice::from_raw_parts(c.passphrase.cast::<u8>(), c.passphrase_size) },
            b"auto"
        );
        0
    }

    #[test]
    fn encryption_auto_luks_converts_the_passphrase_only_struct() {
        let mut options: EncryptionLuksFormatOptions = unsafe { core::mem::zeroed() };
        luks_cxx(&raw mut options, b"auto");
        assert_eq!(
            encryption_body(
                FAKE_CTX,
                FORMAT_LUKS,
                (&raw const options).cast::<c_void>(),
                size_of::<EncryptionLuksFormatOptions>(),
                fake_luks_options
            ),
            0
        );
        unsafe { GnuString::destroy(&raw mut options.passphrase) };
    }

    extern "C" fn fake_encryption_never(
        _ctx: *mut c_void,
        _format: c_int,
        _opts: *const c_void,
        _opts_size: usize,
    ) -> c_int {
        123
    }

    /// The options size is checked against the C++ `sizeof` of the format's
    /// struct before the core runs (spec section 13 S9 encryption rows).
    #[test]
    fn encryption_rejects_a_wrong_options_size_before_the_core() {
        let mut options: EncryptionLuks1FormatOptions = unsafe { core::mem::zeroed() };
        luks1_cxx(&raw mut options, 0, b"secret");
        assert_eq!(
            encryption_body(
                FAKE_CTX,
                FORMAT_LUKS1,
                (&raw const options).cast::<c_void>(),
                size_of::<EncryptionLuks1FormatOptions>() - 8,
                fake_encryption_never
            ),
            -libc::EINVAL
        );
        assert_eq!(
            encryption_body(
                FAKE_CTX,
                FORMAT_LUKS,
                (&raw const options).cast::<c_void>(),
                size_of::<EncryptionLuks1FormatOptions>(),
                fake_encryption_never
            ),
            -libc::EINVAL
        );
        assert_eq!(
            encryption_body(
                FAKE_CTX,
                99,
                (&raw const options).cast::<c_void>(),
                size_of::<EncryptionLuks1FormatOptions>(),
                fake_encryption_never
            ),
            -libc::EINVAL
        );
        unsafe { GnuString::destroy(&raw mut options.passphrase) };
    }

    extern "C" fn fake_encryption_load2(
        ctx: *mut c_void,
        specs: *const EncryptionSpec,
        spec_count: usize,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert_eq!(spec_count, 1);
        let spec = unsafe { &*specs };
        assert_eq!(spec.format, FORMAT_LUKS1);
        assert_eq!(spec.opts_size, size_of::<Luks12FormatOptions>());
        let c = unsafe { &*spec.opts.cast::<Luks12FormatOptions>() };
        assert_eq!(c.alg, 0);
        assert_eq!(
            unsafe { core::slice::from_raw_parts(c.passphrase.cast::<u8>(), c.passphrase_size) },
            b"chain"
        );
        0
    }

    #[test]
    fn encryption_load2_converts_every_spec_before_the_core() {
        let mut options: EncryptionLuks1FormatOptions = unsafe { core::mem::zeroed() };
        luks1_cxx(&raw mut options, 0, b"chain");
        let input = EncryptionSpec {
            format: FORMAT_LUKS1,
            opts: (&raw const options).cast::<c_void>(),
            opts_size: size_of::<EncryptionLuks1FormatOptions>(),
        };
        assert_eq!(
            encryption_load2_body(FAKE_CTX, &raw const input, 1, fake_encryption_load2),
            0
        );
        unsafe { GnuString::destroy(&raw mut options.passphrase) };
    }

    #[test]
    fn encryption_load2_rejects_an_empty_or_null_spec_array() {
        assert_eq!(
            encryption_load2_body(FAKE_CTX, core::ptr::null(), 1, fake_encryption_load2),
            -libc::EINVAL
        );
        let mut options: EncryptionLuks1FormatOptions = unsafe { core::mem::zeroed() };
        luks1_cxx(&raw mut options, 0, b"chain");
        let input = EncryptionSpec {
            format: FORMAT_LUKS1,
            opts: (&raw const options).cast::<c_void>(),
            opts_size: size_of::<EncryptionLuks1FormatOptions>(),
        };
        assert_eq!(
            encryption_load2_body(FAKE_CTX, &raw const input, 0, fake_encryption_load2),
            -libc::EINVAL
        );
        unsafe { GnuString::destroy(&raw mut options.passphrase) };
    }

    extern "C" fn fake_rebuild(ctx: *mut c_void, cb: Progress, data: *mut c_void) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert!(cb.is_some());
        assert_eq!(data, FAKE_DEST);
        0
    }

    #[test]
    fn rebuild_object_map_forwards_the_handle() {
        assert_eq!(
            rebuild_object_map_body(FAKE_CTX, FAKE_DEST.cast::<ProgressContext>(), fake_rebuild),
            0
        );
    }

    unsafe fn fake_check(ctx: *mut c_void, cb: Progress, data: *mut c_void) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert!(cb.is_some());
        assert_eq!(data, FAKE_DEST);
        0
    }

    #[test]
    fn check_object_map_forwards_the_handle() {
        assert_eq!(
            check_object_map_body(FAKE_CTX, FAKE_DEST.cast::<ProgressContext>(), fake_check),
            0
        );
    }

    unsafe fn fake_check_without_progress(
        ctx: *mut c_void,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(ctx, FAKE_CTX);
        assert!(cb.is_none());
        assert!(data.is_null());
        0
    }

    #[test]
    fn check_object_map_null_progress_reference_disables_the_callback() {
        assert_eq!(
            check_object_map_body(FAKE_CTX, core::ptr::null_mut(), fake_check_without_progress),
            0
        );
    }
}
