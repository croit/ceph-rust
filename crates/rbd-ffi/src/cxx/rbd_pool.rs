// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::RBD` pool and namespace family (spec section 13, step S11):
//! trash (list/get/move/restore/remove/purge and the two progress forms), the
//! pool config list, namespace create/exists/remove/list, `pool_init`,
//! `pool_stats_get` and the pool metadata get/set/remove/list.
//!
//! Every one is a non-static member of `RBD`: the implicit `this` (the
//! stateless `RBD` object, unused) comes first, then the
//! `librados::IoCtx&` whose first word is the `rados_ioctx_t` of whichever
//! librados is loaded (spec section 5). A null word is -EINVAL (section 12).
//! Each body helper takes the resolved handle as a parameter, so a body that
//! drops it fails in the unit tests, not only on a cluster. Container outputs
//! follow their row exactly: `app` keeps the caller's entries, `rep` clears
//! first, and the error-path state is the row's (untouched, cleared or
//! partially filled).

use super::bufferlist::{self, Blist, BufferFns};
use super::image_meta::config_list_body;
use super::layout::{ConfigOption, PoolStats, ProgressContext, TrashImageInfo};
use super::{cstr_bytes, cstr_input, first_word, guarded, progress_callback};
use crate::image_api::{
    RbdTrashImageInfo, pool_metadata_get_bytes, pool_metadata_list_bytes,
    pool_metadata_remove_bytes, pool_metadata_set_bytes, rbd_config_pool_list,
    rbd_config_pool_list_cleanup, rbd_namespace_create, rbd_namespace_exists, rbd_namespace_list,
    rbd_namespace_remove, rbd_pool_init, rbd_pool_stats_get, rbd_trash_get, rbd_trash_get_cleanup,
    rbd_trash_list, rbd_trash_list_cleanup, rbd_trash_move, rbd_trash_purge,
    rbd_trash_purge_with_progress, rbd_trash_remove, rbd_trash_remove_with_progress,
    rbd_trash_restore,
};
use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;
use gnucxx::{GnuMap, GnuString, GnuVector};

/// The pinned `librbd_progress_fn_t`: `(offset, total, arg)`.
type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

// ---- bodies (testable through fakes standing in for the C core) ----

/// One zeroed C trash slot.
fn empty_trash_info() -> RbdTrashImageInfo {
    RbdTrashImageInfo {
        id: null_mut(),
        name: null_mut(),
        source: 0,
        deletion_time: 0,
        deferment_end_time: 0,
    }
}

/// Fill one C++ `trash_image_info_t` from the C struct (X conversion): the
/// element is freshly constructed in place.
unsafe fn fill_trash_info(slot: *mut TrashImageInfo, entry: &RbdTrashImageInfo) {
    unsafe {
        GnuString::construct_from(&raw mut (*slot).id, cstr_bytes(entry.id));
        GnuString::construct_from(&raw mut (*slot).name, cstr_bytes(entry.name));
        (*slot).source = entry.source;
        (*slot).deletion_time = entry.deletion_time;
        (*slot).deferment_end_time = entry.deferment_end_time;
    }
}

/// The C core signature of `rbd_trash_list` and its cleanup.
type TrashList = unsafe extern "C" fn(*mut c_void, *mut RbdTrashImageInfo, *mut usize) -> c_int;
type TrashListCleanup = unsafe extern "C" fn(*mut RbdTrashImageInfo, usize);

/// Body of `trash_list` (V R0 app): probe the count with one slot, grow on
/// -ERANGE, append the entries to the caller's vector (existing entries stay,
/// spec section 9, `app`), free the C strings with the C cleanup and
/// return 0 (the C core returns the count).
fn trash_list_body(
    ctx: *mut c_void,
    entries: *mut GnuVector<TrashImageInfo>,
    list: TrashList,
    cleanup: TrashListCleanup,
) -> c_int {
    let mut capacity = 1usize;
    let mut array = vec![empty_trash_info(); 1];
    let mut rc = unsafe { list(ctx, array.as_mut_ptr(), &mut capacity) };
    if rc == -libc::ERANGE {
        array = vec![empty_trash_info(); capacity.max(1)];
        rc = unsafe { list(ctx, array.as_mut_ptr(), &mut capacity) };
    }
    if rc < 0 {
        // Untouched.
        return rc;
    }
    array.truncate(capacity.min(array.len()));
    for entry in &array {
        unsafe { GnuVector::push_with(entries, |slot| fill_trash_info(slot, entry)) };
    }
    unsafe { cleanup(array.as_mut_ptr(), array.len()) };
    0
}

/// The C core signature of `rbd_trash_get` and its cleanup.
type TrashGet = unsafe extern "C" fn(*mut c_void, *const c_char, *mut RbdTrashImageInfo) -> c_int;
type TrashGetCleanup = unsafe extern "C" fn(*mut RbdTrashImageInfo);

/// Body of `trash_get` (X `set`): the C slot is converted into the live C++
/// struct and then freed with the C cleanup; on every error the caller's
/// struct stays untouched (spec section 13, `set`).
fn trash_get_body(
    ctx: *mut c_void,
    id: &[u8],
    info: *mut TrashImageInfo,
    get: TrashGet,
    cleanup: TrashGetCleanup,
) -> c_int {
    let Ok(id) = cstr_input(id) else {
        return -libc::EINVAL;
    };
    let mut entry = empty_trash_info();
    let rc = unsafe { get(ctx, id.as_ptr().cast::<c_char>(), &mut entry) };
    if rc < 0 {
        return rc;
    }
    unsafe {
        GnuString::assign(&raw mut (*info).id, cstr_bytes(entry.id));
        GnuString::assign(&raw mut (*info).name, cstr_bytes(entry.name));
        (*info).source = entry.source;
        (*info).deletion_time = entry.deletion_time;
        (*info).deferment_end_time = entry.deferment_end_time;
        cleanup(&mut entry);
    }
    0
}

/// The C core signature of `rbd_trash_move`.
type TrashMove = unsafe extern "C" fn(*mut c_void, *const c_char, u64) -> c_int;

/// Body of `trash_move` (W): the name is a C string and the delay reaches the
/// core unchanged.
fn trash_move_body(ctx: *mut c_void, name: &[u8], delay: u64, move_: TrashMove) -> c_int {
    let Ok(name) = cstr_input(name) else {
        return -libc::EINVAL;
    };
    unsafe { move_(ctx, name.as_ptr().cast::<c_char>(), delay) }
}

/// The C core signature of `rbd_trash_purge`.
type TrashPurge = unsafe extern "C" fn(*mut c_void, i64, f32) -> c_int;

/// Body of `trash_purge` (W): `time_t` (LP64 `i64`) and the threshold reach
/// the core unchanged.
fn trash_purge_body(ctx: *mut c_void, expire_ts: i64, threshold: f32, purge: TrashPurge) -> c_int {
    unsafe { purge(ctx, expire_ts, threshold) }
}

/// The C core signature of `rbd_trash_purge_with_progress`.
type TrashPurgeWithProgress =
    unsafe extern "C" fn(*mut c_void, i64, f32, Progress, *mut c_void) -> c_int;

/// Body of `trash_purge_with_progress` (P): the progress trampoline is
/// disabled for a null reference (spec section 12) and the operation proceeds.
fn trash_purge_with_progress_body(
    ctx: *mut c_void,
    expire_ts: i64,
    threshold: f32,
    pctx: *mut ProgressContext,
    purge: TrashPurgeWithProgress,
) -> c_int {
    unsafe {
        purge(
            ctx,
            expire_ts,
            threshold,
            progress_callback(pctx),
            pctx.cast::<c_void>(),
        )
    }
}

/// The C core signature of `rbd_trash_remove`.
type TrashRemove = unsafe extern "C" fn(*mut c_void, *const c_char, bool) -> c_int;

/// Body of `trash_remove` (W): the image id is a C string and `force` reaches
/// the core unchanged.
fn trash_remove_body(ctx: *mut c_void, id: &[u8], force: bool, remove: TrashRemove) -> c_int {
    let Ok(id) = cstr_input(id) else {
        return -libc::EINVAL;
    };
    unsafe { remove(ctx, id.as_ptr().cast::<c_char>(), force) }
}

/// The C core signature of `rbd_trash_remove_with_progress`.
type TrashRemoveWithProgress =
    unsafe extern "C" fn(*mut c_void, *const c_char, bool, Progress, *mut c_void) -> c_int;

/// Body of `trash_remove_with_progress` (P).
fn trash_remove_with_progress_body(
    ctx: *mut c_void,
    id: &[u8],
    force: bool,
    pctx: *mut ProgressContext,
    remove: TrashRemoveWithProgress,
) -> c_int {
    let Ok(id) = cstr_input(id) else {
        return -libc::EINVAL;
    };
    unsafe {
        remove(
            ctx,
            id.as_ptr().cast::<c_char>(),
            force,
            progress_callback(pctx),
            pctx.cast::<c_void>(),
        )
    }
}

/// The C core signature of `rbd_trash_restore`.
type TrashRestore = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;

/// Body of `trash_restore` (W): the id is a C string and the optional new name
/// stays null when the caller passes none.
fn trash_restore_body(
    ctx: *mut c_void,
    id: &[u8],
    name: Option<&[u8]>,
    restore: TrashRestore,
) -> c_int {
    let Ok(id) = cstr_input(id) else {
        return -libc::EINVAL;
    };
    let name = match name {
        Some(name) => match cstr_input(name) {
            Ok(name) => name,
            Err(rc) => return rc,
        },
        None => Vec::new(),
    };
    let name = if name.is_empty() {
        core::ptr::null()
    } else {
        name.as_ptr().cast::<c_char>()
    };
    unsafe { restore(ctx, id.as_ptr().cast::<c_char>(), name) }
}

/// The entries of one NUL-separated C transport buffer. A truncated last run
/// (no terminating NUL) is a core contract violation, never a silent drop.
fn split_nul(buffer: &[u8]) -> Result<Vec<&[u8]>, c_int> {
    let mut entries = Vec::new();
    let mut start = 0usize;
    for (index, byte) in buffer.iter().enumerate() {
        if *byte == 0 {
            entries.push(&buffer[start..index]);
            start = index + 1;
        }
    }
    if start != buffer.len() {
        return Err(-libc::EIO);
    }
    Ok(entries)
}

/// The C core signature of `rbd_namespace_list`.
type NamespaceList = unsafe extern "C" fn(*mut c_void, *mut c_char, *mut usize) -> c_int;

/// Body of `namespace_list` (V R0 app): probe the NUL-separated buffer size
/// with one byte, grow on -ERANGE, append every name (existing entries stay,
/// spec section 9, `app`) and return 0 (the C core returns the count).
fn namespace_list_body(
    ctx: *mut c_void,
    names: *mut GnuVector<GnuString>,
    list: NamespaceList,
) -> c_int {
    let mut capacity = 1usize;
    let mut buffer = vec![0u8; capacity];
    let mut rc = unsafe { list(ctx, buffer.as_mut_ptr().cast::<c_char>(), &mut capacity) };
    if rc == -libc::ERANGE {
        buffer = vec![0u8; capacity];
        rc = unsafe { list(ctx, buffer.as_mut_ptr().cast::<c_char>(), &mut capacity) };
    }
    if rc < 0 {
        // Untouched.
        return rc;
    }
    if capacity > buffer.len() {
        return -libc::EIO;
    }
    let entries = match split_nul(&buffer[..capacity]) {
        Ok(entries) => entries,
        Err(rc) => return rc,
    };
    for name in entries {
        unsafe { GnuVector::push_with(names, |slot| GnuString::construct_from(slot, name)) };
    }
    0
}

/// The C core signature of `rbd_namespace_create` / `rbd_namespace_remove`.
type NamespaceMutate = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;

/// Body of `namespace_create` and `namespace_remove` (W).
fn namespace_mutate_body(ctx: *mut c_void, name: &[u8], mutate: NamespaceMutate) -> c_int {
    let Ok(name) = cstr_input(name) else {
        return -libc::EINVAL;
    };
    unsafe { mutate(ctx, name.as_ptr().cast::<c_char>()) }
}

/// The C core signature of `rbd_namespace_exists`.
type NamespaceExists = unsafe extern "C" fn(*mut c_void, *const c_char, *mut bool) -> c_int;

/// Body of `namespace_exists` (W): the caller's flag is the C out-parameter.
fn namespace_exists_body(
    ctx: *mut c_void,
    name: &[u8],
    exists: *mut bool,
    query: NamespaceExists,
) -> c_int {
    let Ok(name) = cstr_input(name) else {
        return -libc::EINVAL;
    };
    unsafe { query(ctx, name.as_ptr().cast::<c_char>(), exists) }
}

/// The C core signature of `rbd_pool_init`.
type PoolInit = unsafe extern "C" fn(*mut c_void, bool) -> c_int;

/// Body of `pool_init` (W).
fn pool_init_body(ctx: *mut c_void, force: bool, init: PoolInit) -> c_int {
    unsafe { init(ctx, force) }
}

/// The C core signature of `rbd_pool_stats_get`.
type PoolStatsGet = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;

/// Body of `pool_stats_get`: the `PoolStats` first word is the C stats handle.
fn pool_stats_get_body(ctx: *mut c_void, stats: *mut c_void, get: PoolStatsGet) -> c_int {
    unsafe { get(ctx, stats) }
}

/// The byte-slice core of `rbd_pool_metadata_get` (spec section 11).
type PoolMetadataGet = fn(*mut c_void, &[u8]) -> Result<Vec<u8>, c_int>;

/// Body of `pool_metadata_get` (S-out S-in `set`): the key and the value are
/// binary-safe (spec section 11); on every error the string stays untouched
/// (api/PoolMetadata.cc get).
fn pool_metadata_get_body(
    ctx: *mut c_void,
    key: &[u8],
    value: *mut GnuString,
    get: PoolMetadataGet,
) -> c_int {
    match get(ctx, key) {
        Ok(bytes) => {
            unsafe { GnuString::assign(value, &bytes) };
            0
        }
        Err(rc) => rc,
    }
}

/// The byte-slice core of `rbd_pool_metadata_set` (spec section 11).
type PoolMetadataSet = fn(*mut c_void, &[u8], &[u8]) -> c_int;

/// Body of `pool_metadata_set` (S-in x2): key and value are binary-safe (spec
/// section 11).
fn pool_metadata_set_body(
    ctx: *mut c_void,
    key: &[u8],
    value: &[u8],
    set: PoolMetadataSet,
) -> c_int {
    set(ctx, key, value)
}

/// The byte-slice core of `rbd_pool_metadata_remove` (spec section 11).
type PoolMetadataRemove = fn(*mut c_void, &[u8]) -> c_int;

/// Body of `pool_metadata_remove` (S-in): the key is binary-safe (spec section
/// 11).
fn pool_metadata_remove_body(ctx: *mut c_void, key: &[u8], remove: PoolMetadataRemove) -> c_int {
    remove(ctx, key)
}

/// The entries of the byte-slice pool lister (spec section 11).
type PoolMetadataEntries = Vec<(Vec<u8>, Vec<u8>)>;

/// The byte-slice core of `rbd_pool_metadata_list` (spec section 11).
type PoolMetadataList = fn(*mut c_void, &[u8], u64) -> Result<PoolMetadataEntries, c_int>;

/// Body of `pool_metadata_list` (M rep): the caller's map is cleared first,
/// then every binary-safe pair is inserted (spec section 9, `rep`). Our core
/// is all-or-nothing, so the map is cleared on every error.
fn pool_metadata_list_body(
    ctx: *mut c_void,
    start: &[u8],
    max: u64,
    pairs: *mut GnuMap<GnuString, Blist>,
    list: PoolMetadataList,
    fill: impl Fn(*mut Blist, &[u8]),
) -> c_int {
    unsafe { GnuMap::clear(pairs) };
    let entries = match list(ctx, start, max) {
        Ok(entries) => entries,
        Err(rc) => return rc,
    };
    for (key, value) in &entries {
        unsafe { GnuMap::insert_with(pairs, key, |slot| fill(slot, value)) };
    }
    0
}

// ---- exports ----

/// `RBD::trash_list(IoCtx&, std::vector<trash_image_info_t>&)`: V R0 app.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `entries` is a live vector.
#[unsafe(export_name = "_ZN6librbd3RBD10trash_listERN8librados7v14_2_05IoCtxERSt6vectorINS_18trash_image_info_tESaIS6_EE")]
pub unsafe extern "C-unwind" fn rbd_trash_list_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    entries: *mut GnuVector<TrashImageInfo>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || entries.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        trash_list_body(io, entries, rbd_trash_list, rbd_trash_list_cleanup)
    })
}

/// `RBD::trash_get(IoCtx&, char const*, trash_image_info_t*)`: X `set`.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `id` is NUL-terminated; `info` is a live
/// C++ struct.
#[unsafe(export_name = "_ZN6librbd3RBD9trash_getERN8librados7v14_2_05IoCtxEPKcPNS_18trash_image_info_tE")]
pub unsafe extern "C-unwind" fn rbd_trash_get_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    id: *const c_char,
    info: *mut TrashImageInfo,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || id.is_null() || info.is_null() {
        return -libc::EINVAL;
    }
    let id = unsafe { cstr_bytes(id.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        trash_get_body(io, &id, info, rbd_trash_get, rbd_trash_get_cleanup)
    })
}

/// `RBD::trash_move(IoCtx&, char const*, uint64_t)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `name` is NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD10trash_moveERN8librados7v14_2_05IoCtxEPKcm")]
pub unsafe extern "C-unwind" fn rbd_trash_move_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    name: *const c_char,
    delay: u64,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { cstr_bytes(name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        trash_move_body(io, &name, delay, rbd_trash_move)
    })
}

/// `RBD::trash_purge(IoCtx&, time_t, float)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`.
#[unsafe(export_name = "_ZN6librbd3RBD11trash_purgeERN8librados7v14_2_05IoCtxElf")]
pub unsafe extern "C-unwind" fn rbd_trash_purge_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    expire_ts: i64,
    threshold: f32,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        trash_purge_body(io, expire_ts, threshold, rbd_trash_purge)
    })
}

/// `RBD::trash_purge_with_progress(IoCtx&, time_t, float, ProgressContext&)`:
/// P.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `pctx` is null or an app-owned
/// `ProgressContext` that outlives the call.
#[unsafe(export_name = "_ZN6librbd3RBD25trash_purge_with_progressERN8librados7v14_2_05IoCtxElfRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn rbd_trash_purge_with_progress_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    expire_ts: i64,
    threshold: f32,
    pctx: *mut ProgressContext,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        trash_purge_with_progress_body(
            io,
            expire_ts,
            threshold,
            pctx,
            rbd_trash_purge_with_progress,
        )
    })
}

/// `RBD::trash_remove(IoCtx&, char const*, bool)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `image_id` is NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD12trash_removeERN8librados7v14_2_05IoCtxEPKcb")]
pub unsafe extern "C-unwind" fn rbd_trash_remove_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    image_id: *const c_char,
    force: bool,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || image_id.is_null() {
        return -libc::EINVAL;
    }
    let id = unsafe { cstr_bytes(image_id.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        trash_remove_body(io, &id, force, rbd_trash_remove)
    })
}

/// `RBD::trash_remove_with_progress(IoCtx&, char const*, bool,
/// ProgressContext&)`: P.
///
/// # Safety
/// As `rbd_trash_remove_cxx`; `pctx` is null or an app-owned
/// `ProgressContext` that outlives the call.
#[unsafe(export_name = "_ZN6librbd3RBD26trash_remove_with_progressERN8librados7v14_2_05IoCtxEPKcbRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn rbd_trash_remove_with_progress_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    image_id: *const c_char,
    force: bool,
    pctx: *mut ProgressContext,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || image_id.is_null() {
        return -libc::EINVAL;
    }
    let id = unsafe { cstr_bytes(image_id.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        trash_remove_with_progress_body(io, &id, force, pctx, rbd_trash_remove_with_progress)
    })
}

/// `RBD::trash_restore(IoCtx&, char const*, char const*)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `id` is NUL-terminated and `name` is
/// null or NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD13trash_restoreERN8librados7v14_2_05IoCtxEPKcS6_")]
pub unsafe extern "C-unwind" fn rbd_trash_restore_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    id: *const c_char,
    name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || id.is_null() {
        return -libc::EINVAL;
    }
    let id = unsafe { cstr_bytes(id.cast_mut()) }.to_vec();
    let name = if name.is_null() {
        None
    } else {
        Some(unsafe { cstr_bytes(name.cast_mut()) }.to_vec())
    };
    guarded(-libc::EIO, || {
        trash_restore_body(io, &id, name.as_deref(), rbd_trash_restore)
    })
}

/// `RBD::namespace_list(IoCtx&, std::vector<std::string>*)`: V R0 app.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `names` is a live vector.
#[unsafe(export_name = "_ZN6librbd3RBD14namespace_listERN8librados7v14_2_05IoCtxEPSt6vectorINSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESaISB_EE")]
pub unsafe extern "C-unwind" fn rbd_namespace_list_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    names: *mut GnuVector<GnuString>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || names.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        namespace_list_body(io, names, rbd_namespace_list)
    })
}

/// `RBD::namespace_create(IoCtx&, char const*)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `name` is NUL-terminated.
#[unsafe(export_name = "_ZN6librbd3RBD16namespace_createERN8librados7v14_2_05IoCtxEPKc")]
pub unsafe extern "C-unwind" fn rbd_namespace_create_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { cstr_bytes(name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        namespace_mutate_body(io, &name, rbd_namespace_create)
    })
}

/// `RBD::namespace_remove(IoCtx&, char const*)`: W.
///
/// # Safety
/// As `rbd_namespace_create_cxx`.
#[unsafe(export_name = "_ZN6librbd3RBD16namespace_removeERN8librados7v14_2_05IoCtxEPKc")]
pub unsafe extern "C-unwind" fn rbd_namespace_remove_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    name: *const c_char,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { cstr_bytes(name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        namespace_mutate_body(io, &name, rbd_namespace_remove)
    })
}

/// `RBD::namespace_exists(IoCtx&, char const*, bool*)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `name` is NUL-terminated; `exists` is
/// writable for one `bool`.
#[unsafe(export_name = "_ZN6librbd3RBD16namespace_existsERN8librados7v14_2_05IoCtxEPKcPb")]
pub unsafe extern "C-unwind" fn rbd_namespace_exists_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    name: *const c_char,
    exists: *mut bool,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || name.is_null() || exists.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { cstr_bytes(name.cast_mut()) }.to_vec();
    guarded(-libc::EIO, || {
        namespace_exists_body(io, &name, exists, rbd_namespace_exists)
    })
}

/// `RBD::pool_init(IoCtx&, bool)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`.
#[unsafe(export_name = "_ZN6librbd3RBD9pool_initERN8librados7v14_2_05IoCtxEb")]
pub unsafe extern "C-unwind" fn rbd_pool_init_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    force: bool,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || pool_init_body(io, force, rbd_pool_init))
}

/// `RBD::pool_stats_get(IoCtx&, PoolStats*)`: the `PoolStats` first word is
/// the C stats handle (spec section 5).
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `stats` is a live `PoolStats`.
#[unsafe(export_name = "_ZN6librbd3RBD14pool_stats_getERN8librados7v14_2_05IoCtxEPNS_9PoolStatsE")]
pub unsafe extern "C-unwind" fn rbd_pool_stats_get_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    stats: *mut PoolStats,
) -> c_int {
    let io = unsafe { first_word(io) };
    let handle = if stats.is_null() {
        null_mut()
    } else {
        unsafe { (*stats).pool_stats }
    };
    if io.is_null() || handle.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        pool_stats_get_body(io, handle, rbd_pool_stats_get)
    })
}

/// `RBD::config_list(IoCtx&, std::vector<config_option_t>*)`: V app.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `options` is a live vector.
#[unsafe(export_name = "_ZN6librbd3RBD11config_listERN8librados7v14_2_05IoCtxEPSt6vectorINS_15config_option_tESaIS6_EE")]
pub unsafe extern "C-unwind" fn rbd_pool_config_list_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    options: *mut GnuVector<ConfigOption>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || options.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        config_list_body(
            io,
            options,
            rbd_config_pool_list,
            rbd_config_pool_list_cleanup,
        )
    })
}

/// `RBD::pool_metadata_get(IoCtx&, std::string const&, std::string*)`:
/// S-out S-in `set`; key and value binary-safe (spec section 11).
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; non-null `key` and `value` are live
/// strings.
#[unsafe(export_name = "_ZN6librbd3RBD17pool_metadata_getERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSA_")]
pub unsafe extern "C-unwind" fn rbd_pool_metadata_get_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    key: *const GnuString,
    value: *mut GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || key.is_null() || value.is_null() {
        return -libc::EINVAL;
    }
    let key = unsafe { GnuString::as_bytes(key) }.to_vec();
    guarded(-libc::EIO, || {
        pool_metadata_get_body(io, &key, value, pool_metadata_get_bytes)
    })
}

/// `RBD::pool_metadata_set(IoCtx&, std::string const&, std::string const&)`:
/// S-in; key and value binary-safe (spec section 11).
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; non-null `key` and `value` are live
/// strings.
#[unsafe(export_name = "_ZN6librbd3RBD17pool_metadata_setERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESC_")]
pub unsafe extern "C-unwind" fn rbd_pool_metadata_set_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    key: *const GnuString,
    value: *const GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || key.is_null() || value.is_null() {
        return -libc::EINVAL;
    }
    let key = unsafe { GnuString::as_bytes(key) }.to_vec();
    let value = unsafe { GnuString::as_bytes(value) }.to_vec();
    guarded(-libc::EIO, || {
        pool_metadata_set_body(io, &key, &value, pool_metadata_set_bytes)
    })
}

/// `RBD::pool_metadata_remove(IoCtx&, std::string const&)`: S-in; key
/// binary-safe (spec section 11).
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `key` is a live string.
#[unsafe(export_name = "_ZN6librbd3RBD20pool_metadata_removeERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn rbd_pool_metadata_remove_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    key: *const GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || key.is_null() {
        return -libc::EINVAL;
    }
    let key = unsafe { GnuString::as_bytes(key) }.to_vec();
    guarded(-libc::EIO, || {
        pool_metadata_remove_body(io, &key, pool_metadata_remove_bytes)
    })
}

/// `RBD::pool_metadata_list(IoCtx&, std::string const&, uint64_t,
/// std::map<std::string, ceph::bufferlist>*)`: M rep; keys and values
/// binary-safe (spec section 11).
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `start` is a live string and
/// a non-null `pairs` is a live map.
#[unsafe(export_name = "_ZN6librbd3RBD18pool_metadata_listERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEmPSt3mapISA_N4ceph6buffer7v15_2_04listESt4lessISA_ESaISt4pairISB_SH_EEE")]
pub unsafe extern "C-unwind" fn rbd_pool_metadata_list_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    start: *const GnuString,
    max: u64,
    pairs: *mut GnuMap<GnuString, Blist>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || start.is_null() || pairs.is_null() {
        return -libc::EINVAL;
    }
    let fns: &'static BufferFns = match bufferlist::fns_or_status() {
        Ok(fns) => fns,
        Err(_) => return -libc::ENOSYS,
    };
    let start = unsafe { GnuString::as_bytes(start) }.to_vec();
    guarded(-libc::EIO, || {
        pool_metadata_list_body(
            io,
            &start,
            max,
            pairs,
            pool_metadata_list_bytes,
            |slot, value| unsafe {
                bufferlist::construct_empty(fns, slot);
                bufferlist::replace_from_contiguous(fns, slot, value.as_ptr(), value.len());
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_api::RbdConfigOption;
    use core::ffi::CStr;
    use std::ffi::CString;

    /// The ioctx handle the bodies hand to the core; every fake asserts it, so
    /// a body that drops the handle fails here, not only on a cluster.
    const FAKE_CTX: *mut c_void = 0x5eed_0000 as *mut c_void;
    /// The `ProgressContext` reference handed to the progress forms.
    const FAKE_PCTX: *mut c_void = 0x5eed_1000 as *mut c_void;
    /// The C stats handle behind a `PoolStats`.
    const FAKE_STATS: *mut c_void = 0x5eed_2000 as *mut c_void;

    /// One live-looking `librados::IoCtx&`: its first word is non-null so the
    /// wrappers pass the io check; the word is never dereferenced.
    fn fake_io() -> *mut c_void {
        static FAKE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x1234);
        FAKE.as_ptr().cast::<c_void>()
    }

    fn string_storage() -> (Box<[u64; 4]>, *mut GnuString) {
        let mut storage = Box::new([0u64; 4]);
        let string = storage.as_mut_ptr().cast::<GnuString>();
        unsafe {
            GnuString::construct(string);
            GnuString::assign(string, b"sentinel");
        }
        (storage, string)
    }

    fn trash_vector() -> (Box<[u64; 3]>, *mut GnuVector<TrashImageInfo>) {
        let mut storage = Box::new([0u64; 3]);
        let vector = storage.as_mut_ptr().cast::<GnuVector<TrashImageInfo>>();
        unsafe {
            GnuVector::construct(vector);
            GnuVector::push_with(vector, |slot| {
                GnuString::construct_from(&raw mut (*slot).id, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).name, b"sentinel");
                (*slot).source = 99;
                (*slot).deletion_time = 1;
                (*slot).deferment_end_time = 2;
            });
        }
        (storage, vector)
    }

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

    fn config_vector() -> (Box<[u64; 3]>, *mut GnuVector<ConfigOption>) {
        let mut storage = Box::new([0u64; 3]);
        let vector = storage.as_mut_ptr().cast::<GnuVector<ConfigOption>>();
        unsafe {
            GnuVector::construct(vector);
            GnuVector::push_with(vector, |slot| {
                GnuString::construct_from(&raw mut (*slot).name, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).value, b"sentinel");
                (*slot).source = 99;
            });
        }
        (storage, vector)
    }

    /// Every S11 pool method takes the implicit `this` first and never writes
    /// through it; a null `IoCtx` first word is -EINVAL (spec section 12).
    #[test]
    fn s11_pool_methods_take_this_first_and_check_the_io() {
        let mut storage = [0x5a5a_5a5a_5a5a_5a5a_u64; 3];
        let this = storage.as_mut_ptr().cast::<c_void>();
        let name = c"s11".as_ptr();
        let mut exists = false;
        let mut stats = [0u64; 1];
        unsafe {
            assert_eq!(
                rbd_trash_list_cxx(this, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_trash_get_cxx(this, core::ptr::null_mut(), name, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_trash_move_cxx(this, core::ptr::null_mut(), name, 0),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_trash_purge_cxx(this, core::ptr::null_mut(), 0, 1.0),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_trash_purge_with_progress_cxx(
                    this,
                    core::ptr::null_mut(),
                    0,
                    1.0,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_trash_remove_cxx(this, core::ptr::null_mut(), name, false),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_trash_remove_with_progress_cxx(
                    this,
                    core::ptr::null_mut(),
                    name,
                    false,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_trash_restore_cxx(this, core::ptr::null_mut(), name, name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_namespace_list_cxx(this, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_namespace_create_cxx(this, core::ptr::null_mut(), name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_namespace_remove_cxx(this, core::ptr::null_mut(), name),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_namespace_exists_cxx(this, core::ptr::null_mut(), name, &mut exists),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_pool_init_cxx(this, core::ptr::null_mut(), true),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_pool_stats_get_cxx(
                    this,
                    core::ptr::null_mut(),
                    stats.as_mut_ptr().cast::<PoolStats>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_pool_config_list_cxx(this, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_pool_metadata_get_cxx(
                    this,
                    core::ptr::null_mut(),
                    core::ptr::null(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_pool_metadata_set_cxx(
                    this,
                    core::ptr::null_mut(),
                    core::ptr::null(),
                    core::ptr::null()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_pool_metadata_remove_cxx(this, core::ptr::null_mut(), core::ptr::null()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_pool_metadata_list_cxx(
                    this,
                    core::ptr::null_mut(),
                    core::ptr::null(),
                    0,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
        }
        assert_eq!(storage[1], 0x5a5a_5a5a_5a5a_5a5a);
        assert_eq!(storage[2], 0x5a5a_5a5a_5a5a_5a5a);
    }

    /// Null out-pointers are refused before the core (spec section 12).
    #[test]
    fn s11_pool_null_arguments() {
        let io = fake_io();
        let (_key_storage, key) = string_storage();
        let mut stats = [0u64; 1];
        unsafe {
            assert_eq!(
                rbd_trash_list_cxx(core::ptr::null_mut(), io, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_trash_get_cxx(
                    core::ptr::null_mut(),
                    io,
                    c"i".as_ptr(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_trash_move_cxx(core::ptr::null_mut(), io, core::ptr::null(), 0),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_trash_remove_cxx(core::ptr::null_mut(), io, core::ptr::null(), false),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_trash_remove_with_progress_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null(),
                    false,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_trash_restore_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null(),
                    core::ptr::null()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_namespace_list_cxx(core::ptr::null_mut(), io, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_namespace_create_cxx(core::ptr::null_mut(), io, core::ptr::null()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_namespace_exists_cxx(
                    core::ptr::null_mut(),
                    io,
                    c"n".as_ptr(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_pool_stats_get_cxx(core::ptr::null_mut(), io, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_pool_config_list_cxx(core::ptr::null_mut(), io, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_pool_metadata_get_cxx(core::ptr::null_mut(), io, key, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_pool_metadata_list_cxx(
                    core::ptr::null_mut(),
                    io,
                    key,
                    0,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            // A live IoCtx with a null stats handle word.
            assert_eq!(
                rbd_pool_stats_get_cxx(
                    core::ptr::null_mut(),
                    io,
                    stats.as_mut_ptr().cast::<PoolStats>()
                ),
                -libc::EINVAL
            );
        }
    }

    // ---- bodies against fakes standing in for the C core ----

    /// `rbd_trash_list`: two entries; -ERANGE with the count on the probe.
    extern "C" fn fake_trash_list(
        io: *mut c_void,
        entries: *mut RbdTrashImageInfo,
        num_entries: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        const ROWS: [(&str, &str, c_int, i64, i64); 2] =
            [("id-a", "img-a", 0, 11, 12), ("id-b", "img-b", 4, 21, 22)];
        let capacity = unsafe { *num_entries };
        unsafe { *num_entries = ROWS.len() };
        if capacity < ROWS.len() {
            return -libc::ERANGE;
        }
        for (index, (id, name, source, deletion, deferment)) in ROWS.iter().enumerate() {
            unsafe {
                entries.add(index).write(RbdTrashImageInfo {
                    id: CString::new(*id).unwrap().into_raw(),
                    name: CString::new(*name).unwrap().into_raw(),
                    source: *source,
                    deletion_time: *deletion,
                    deferment_end_time: *deferment,
                });
            }
        }
        ROWS.len() as c_int
    }

    extern "C" fn fake_trash_list_error(
        io: *mut c_void,
        _entries: *mut RbdTrashImageInfo,
        _num_entries: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        -libc::EIO
    }

    /// V R0 app: the prefilled entry stays and both entries are appended; on
    /// error the vector is untouched (spec section 9, `app`).
    #[test]
    fn trash_list_appends_and_leaves_on_error() {
        let (_storage, entries) = trash_vector();
        assert_eq!(
            trash_list_body(FAKE_CTX, entries, fake_trash_list, rbd_trash_list_cleanup),
            0
        );
        assert_eq!(unsafe { GnuVector::len(entries) }, 3);
        unsafe {
            let sentinel = GnuVector::get(entries, 0);
            assert_eq!(GnuString::as_bytes(&raw const (*sentinel).id), b"sentinel");
            let first = GnuVector::get(entries, 1);
            assert_eq!(GnuString::as_bytes(&raw const (*first).id), b"id-a");
            assert_eq!(GnuString::as_bytes(&raw const (*first).name), b"img-a");
            assert_eq!((*first).source, 0);
            assert_eq!((*first).deletion_time, 11);
            assert_eq!((*first).deferment_end_time, 12);
            let second = GnuVector::get(entries, 2);
            assert_eq!((*second).source, 4);
        }
        let (_error_storage, error_entries) = trash_vector();
        assert_eq!(
            trash_list_body(
                FAKE_CTX,
                error_entries,
                fake_trash_list_error,
                rbd_trash_list_cleanup
            ),
            -libc::EIO
        );
        assert_eq!(unsafe { GnuVector::len(error_entries) }, 1);
        unsafe {
            GnuVector::destroy(entries);
            GnuVector::destroy(error_entries);
        }
    }

    /// `rbd_trash_get`: one entry with a NUL-free name.
    extern "C" fn fake_trash_get(
        io: *mut c_void,
        id: *const c_char,
        info: *mut RbdTrashImageInfo,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(id) }, c"id-a");
        unsafe {
            info.write(RbdTrashImageInfo {
                id: CString::new("id-a").unwrap().into_raw(),
                name: CString::new("img-a").unwrap().into_raw(),
                source: 1,
                deletion_time: 31,
                deferment_end_time: 32,
            });
        }
        0
    }

    extern "C" fn fake_trash_get_error(
        io: *mut c_void,
        _id: *const c_char,
        _info: *mut RbdTrashImageInfo,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        -libc::ENOENT
    }

    /// X `set`: on success every field is written and the C strings are freed
    /// with the C cleanup; on error the caller's struct stays untouched
    /// (spec section 13, `set`).
    #[test]
    fn trash_get_sets_and_leaves_on_error() {
        let mut storage = [0u64; 11];
        let info = storage.as_mut_ptr().cast::<TrashImageInfo>();
        unsafe {
            GnuString::construct_from(&raw mut (*info).id, b"sentinel");
            GnuString::construct_from(&raw mut (*info).name, b"sentinel");
            (*info).source = 9;
            (*info).deletion_time = 0xA5;
            (*info).deferment_end_time = 0xA5;
        }
        assert_eq!(
            trash_get_body(
                FAKE_CTX,
                b"id-a",
                info,
                fake_trash_get,
                rbd_trash_get_cleanup
            ),
            0
        );
        unsafe {
            assert_eq!(GnuString::as_bytes(&raw const (*info).id), b"id-a");
            assert_eq!(GnuString::as_bytes(&raw const (*info).name), b"img-a");
            assert_eq!((*info).source, 1);
            assert_eq!((*info).deletion_time, 31);
            assert_eq!((*info).deferment_end_time, 32);
        }
        assert_eq!(
            trash_get_body(
                FAKE_CTX,
                b"gone",
                info,
                fake_trash_get_error,
                rbd_trash_get_cleanup
            ),
            -libc::ENOENT
        );
        unsafe {
            assert_eq!(GnuString::as_bytes(&raw const (*info).id), b"id-a");
            assert_eq!((*info).deletion_time, 31);
            // An interior NUL id is rejected before the core (section 9).
            assert_eq!(
                trash_get_body(
                    FAKE_CTX,
                    b"i\x00d",
                    info,
                    fake_trash_get,
                    rbd_trash_get_cleanup
                ),
                -libc::EINVAL
            );
            GnuString::destroy(&raw mut (*info).id);
            GnuString::destroy(&raw mut (*info).name);
        }
    }

    extern "C" fn fake_trash_move(io: *mut c_void, name: *const c_char, delay: u64) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(name) }, c"img-a");
        assert_eq!(delay, 3600);
        0
    }

    #[test]
    fn trash_move_forwards_the_name_and_delay() {
        assert_eq!(
            trash_move_body(FAKE_CTX, b"img-a", 3600, fake_trash_move),
            0
        );
        assert_eq!(
            trash_move_body(FAKE_CTX, b"i\x00mg", 3600, fake_trash_move),
            -libc::EINVAL
        );
    }

    extern "C" fn fake_trash_purge(io: *mut c_void, expire_ts: i64, threshold: f32) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(expire_ts, 1_700_000_000);
        assert!((threshold - 0.25).abs() < f32::EPSILON);
        0
    }

    #[test]
    fn trash_purge_forwards_time_and_threshold() {
        assert_eq!(
            trash_purge_body(FAKE_CTX, 1_700_000_000, 0.25, fake_trash_purge),
            0
        );
    }

    extern "C" fn fake_trash_purge_with_progress(
        io: *mut c_void,
        expire_ts: i64,
        threshold: f32,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(expire_ts, 1_700_000_000);
        assert!((threshold - 0.25).abs() < f32::EPSILON);
        assert!(cb.is_some());
        assert_eq!(data, FAKE_PCTX);
        0
    }

    #[test]
    fn trash_purge_with_progress_forwards_the_trampoline() {
        assert_eq!(
            trash_purge_with_progress_body(
                FAKE_CTX,
                1_700_000_000,
                0.25,
                FAKE_PCTX.cast::<ProgressContext>(),
                fake_trash_purge_with_progress
            ),
            0
        );
    }

    extern "C" fn fake_trash_remove(
        io: *mut c_void,
        image_id: *const c_char,
        force: bool,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(image_id) }, c"id-a");
        assert!(force);
        0
    }

    #[test]
    fn trash_remove_forwards_the_id_and_force() {
        assert_eq!(
            trash_remove_body(FAKE_CTX, b"id-a", true, fake_trash_remove),
            0
        );
    }

    extern "C" fn fake_trash_remove_with_progress(
        io: *mut c_void,
        image_id: *const c_char,
        force: bool,
        cb: Progress,
        data: *mut c_void,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(image_id) }, c"id-a");
        assert!(!force);
        assert!(cb.is_some());
        assert_eq!(data, FAKE_PCTX);
        0
    }

    #[test]
    fn trash_remove_with_progress_forwards_the_trampoline() {
        assert_eq!(
            trash_remove_with_progress_body(
                FAKE_CTX,
                b"id-a",
                false,
                FAKE_PCTX.cast::<ProgressContext>(),
                fake_trash_remove_with_progress
            ),
            0
        );
        // A null reference disables the callback (spec section 12).
        extern "C" fn no_progress(
            io: *mut c_void,
            _image_id: *const c_char,
            _force: bool,
            cb: Progress,
            data: *mut c_void,
        ) -> c_int {
            assert_eq!(io, FAKE_CTX);
            assert!(cb.is_none());
            assert!(data.is_null());
            0
        }
        assert_eq!(
            trash_remove_with_progress_body(
                FAKE_CTX,
                b"id-a",
                false,
                core::ptr::null_mut(),
                no_progress
            ),
            0
        );
    }

    extern "C" fn fake_trash_restore(
        io: *mut c_void,
        id: *const c_char,
        name: *const c_char,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(id) }, c"id-a");
        assert_eq!(unsafe { CStr::from_ptr(name) }, c"renamed");
        0
    }

    extern "C" fn fake_trash_restore_unnamed(
        io: *mut c_void,
        id: *const c_char,
        name: *const c_char,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(id) }, c"id-a");
        assert!(name.is_null());
        0
    }

    #[test]
    fn trash_restore_forwards_the_optional_name() {
        assert_eq!(
            trash_restore_body(FAKE_CTX, b"id-a", Some(b"renamed"), fake_trash_restore),
            0
        );
        assert_eq!(
            trash_restore_body(FAKE_CTX, b"id-a", None, fake_trash_restore_unnamed),
            0
        );
    }

    /// `rbd_namespace_list`: "ns-a\0ns-b\0"; -ERANGE with the byte count.
    extern "C" fn fake_namespace_list(
        io: *mut c_void,
        names: *mut c_char,
        size: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        const NAMES: &[u8] = b"ns-a\0ns-b\0";
        let capacity = unsafe { *size };
        unsafe { *size = NAMES.len() };
        if capacity < NAMES.len() {
            return -libc::ERANGE;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(NAMES.as_ptr(), names.cast::<u8>(), NAMES.len());
        }
        2
    }

    extern "C" fn fake_namespace_list_error(
        io: *mut c_void,
        _names: *mut c_char,
        _size: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        -libc::EIO
    }

    /// V R0 app: the prefilled entry stays and both names are appended; on
    /// error the vector is untouched (spec section 9, `app`).
    #[test]
    fn namespace_list_appends_and_leaves_on_error() {
        let (_storage, names) = name_vector();
        assert_eq!(namespace_list_body(FAKE_CTX, names, fake_namespace_list), 0);
        assert_eq!(unsafe { GnuVector::len(names) }, 3);
        unsafe {
            let sentinel = GnuVector::get(names, 0);
            assert_eq!(GnuString::as_bytes(sentinel), b"sentinel");
            let first = GnuVector::get(names, 1);
            assert_eq!(GnuString::as_bytes(first), b"ns-a");
            let second = GnuVector::get(names, 2);
            assert_eq!(GnuString::as_bytes(second), b"ns-b");
        }
        let (_error_storage, error_names) = name_vector();
        assert_eq!(
            namespace_list_body(FAKE_CTX, error_names, fake_namespace_list_error),
            -libc::EIO
        );
        assert_eq!(unsafe { GnuVector::len(error_names) }, 1);
        unsafe {
            GnuVector::destroy(names);
            GnuVector::destroy(error_names);
        }
    }

    extern "C" fn fake_namespace_create(io: *mut c_void, name: *const c_char) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(name) }, c"ns-a");
        0
    }

    extern "C" fn fake_namespace_exists(
        io: *mut c_void,
        name: *const c_char,
        exists: *mut bool,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(name) }, c"ns-a");
        unsafe { exists.write(true) };
        0
    }

    #[test]
    fn namespace_create_and_exists_forward_the_name() {
        assert_eq!(
            namespace_mutate_body(FAKE_CTX, b"ns-a", fake_namespace_create),
            0
        );
        let mut exists = false;
        assert_eq!(
            namespace_exists_body(FAKE_CTX, b"ns-a", &mut exists, fake_namespace_exists),
            0
        );
        assert!(exists);
    }

    extern "C" fn fake_pool_init(io: *mut c_void, force: bool) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert!(force);
        0
    }

    #[test]
    fn pool_init_forwards_force() {
        assert_eq!(pool_init_body(FAKE_CTX, true, fake_pool_init), 0);
    }

    extern "C" fn fake_pool_stats_get(io: *mut c_void, stats: *mut c_void) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(stats, FAKE_STATS);
        0
    }

    #[test]
    fn pool_stats_get_forwards_the_stats_handle() {
        assert_eq!(
            pool_stats_get_body(FAKE_CTX, FAKE_STATS, fake_pool_stats_get),
            0
        );
    }

    /// `rbd_config_pool_list`: one option; -ERANGE with the count.
    extern "C" fn fake_pool_config_list(
        io: *mut c_void,
        options: *mut c_void,
        max_options: *mut c_int,
    ) -> c_int {
        assert_eq!(io, FAKE_CTX);
        let capacity = unsafe { *max_options };
        unsafe { *max_options = 1 };
        if capacity < 1 {
            return -libc::ERANGE;
        }
        unsafe {
            options.cast::<RbdConfigOption>().write(RbdConfigOption {
                name: CString::new("rbd_cache").unwrap().into_raw(),
                value: CString::new("true").unwrap().into_raw(),
                source: 1,
            });
        }
        0
    }

    /// V app: the prefilled entry stays and the pool option is appended.
    #[test]
    fn pool_config_list_appends() {
        let (_storage, options) = config_vector();
        assert_eq!(
            config_list_body(
                FAKE_CTX,
                options,
                fake_pool_config_list,
                rbd_config_pool_list_cleanup
            ),
            0
        );
        assert_eq!(unsafe { GnuVector::len(options) }, 2);
        unsafe {
            let sentinel = GnuVector::get(options, 0);
            assert_eq!(
                GnuString::as_bytes(&raw const (*sentinel).name),
                b"sentinel"
            );
            let first = GnuVector::get(options, 1);
            assert_eq!(GnuString::as_bytes(&raw const (*first).name), b"rbd_cache");
            assert_eq!(GnuString::as_bytes(&raw const (*first).value), b"true");
            assert_eq!((*first).source, 1);
            GnuVector::destroy(options);
        }
    }

    /// The byte-slice core of `rbd_pool_metadata_get`: "k1" -> "pool-value",
    /// the binary key "pk\0x" -> the binary value "v\0w".
    fn fake_pool_metadata_get(io: *mut c_void, key: &[u8]) -> Result<Vec<u8>, c_int> {
        assert_eq!(io, FAKE_CTX);
        if key == b"k1" {
            Ok(b"pool-value".to_vec())
        } else if key == b"pk\0x" {
            Ok(b"v\0w".to_vec())
        } else {
            Err(-libc::ENOENT)
        }
    }

    /// S-out `set`: the value (binary included) is assigned on success and the
    /// string stays untouched on every error.
    #[test]
    fn pool_metadata_get_sets_binary_values_and_leaves_on_error() {
        let (_storage, value) = string_storage();
        assert_eq!(
            pool_metadata_get_body(FAKE_CTX, b"k1", value, fake_pool_metadata_get),
            0
        );
        assert_eq!(unsafe { GnuString::as_bytes(value) }, b"pool-value");
        // A binary key and a binary value survive (spec section 11).
        assert_eq!(
            pool_metadata_get_body(FAKE_CTX, b"pk\0x", value, fake_pool_metadata_get),
            0
        );
        assert_eq!(unsafe { GnuString::as_bytes(value) }, b"v\0w");
        assert_eq!(
            pool_metadata_get_body(FAKE_CTX, b"pk\0y", value, fake_pool_metadata_get),
            -libc::ENOENT
        );
        assert_eq!(unsafe { GnuString::as_bytes(value) }, b"v\0w");
        unsafe { GnuString::destroy(value) };
    }

    /// The byte-slice core of `rbd_pool_metadata_set`.
    fn fake_pool_metadata_set(io: *mut c_void, key: &[u8], value: &[u8]) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(key, b"pk\0x");
        assert_eq!(value, b"v\0w");
        0
    }

    /// S-in: a binary key and value reach the core unchanged (spec section 11).
    #[test]
    fn pool_metadata_set_passes_binary_keys_and_values() {
        assert_eq!(
            pool_metadata_set_body(FAKE_CTX, b"pk\0x", b"v\0w", fake_pool_metadata_set),
            0
        );
    }

    /// The byte-slice core of `rbd_pool_metadata_remove`.
    fn fake_pool_metadata_remove(io: *mut c_void, key: &[u8]) -> c_int {
        assert_eq!(io, FAKE_CTX);
        assert_eq!(key, b"pk\0x");
        0
    }

    /// S-in: a binary key reaches the core unchanged (spec section 11).
    #[test]
    fn pool_metadata_remove_passes_a_binary_key() {
        assert_eq!(
            pool_metadata_remove_body(FAKE_CTX, b"pk\0x", fake_pool_metadata_remove),
            0
        );
    }

    /// The byte-slice core of `rbd_pool_metadata_list`: one plain and one
    /// binary pair; a binary start is passed through.
    fn fake_pool_metadata_list(
        io: *mut c_void,
        start: &[u8],
        _max: u64,
    ) -> Result<PoolMetadataEntries, c_int> {
        assert_eq!(io, FAKE_CTX);
        if start == b"pk\0x" {
            return Ok(vec![(b"k2".to_vec(), b"v2".to_vec())]);
        }
        assert_eq!(start, b"");
        Ok(vec![
            (b"k1".to_vec(), b"v1".to_vec()),
            (b"pk\0x".to_vec(), b"v\0w".to_vec()),
        ])
    }

    fn fake_pool_metadata_list_error(
        io: *mut c_void,
        _start: &[u8],
        _max: u64,
    ) -> Result<PoolMetadataEntries, c_int> {
        assert_eq!(io, FAKE_CTX);
        Err(-libc::EIO)
    }

    /// M rep: the prefilled entry is cleared and both pairs arrive, the binary
    /// one included; on error the map is cleared (spec section 9, `rep`).
    #[test]
    fn pool_metadata_list_replaces_and_clears_on_error() {
        let mut map_storage = [0u64; 6];
        let map = map_storage.as_mut_ptr().cast::<GnuMap<GnuString, Blist>>();
        unsafe {
            GnuMap::construct(map);
            GnuMap::insert_with(map, b"sentinel", |slot| slot.write(Blist::default()));
        }
        assert_eq!(
            pool_metadata_list_body(
                FAKE_CTX,
                b"",
                0,
                map,
                fake_pool_metadata_list,
                |slot, _value| unsafe { slot.write(Blist::default()) }
            ),
            0
        );
        unsafe {
            assert_eq!(GnuMap::len(map), 2);
            assert!(GnuMap::get(map, b"sentinel").is_null());
            assert!(!GnuMap::get(map, b"k1").is_null());
            // The binary key survives (spec section 11).
            assert!(!GnuMap::get(map, b"pk\0x").is_null());
        }
        // A binary start reaches the core instead of being refused.
        assert_eq!(
            pool_metadata_list_body(
                FAKE_CTX,
                b"pk\0x",
                0,
                map,
                fake_pool_metadata_list,
                |slot, _value| unsafe { slot.write(Blist::default()) }
            ),
            0
        );
        unsafe {
            assert_eq!(GnuMap::len(map), 1);
            assert!(!GnuMap::get(map, b"k2").is_null());
            GnuMap::insert_with(map, b"sentinel", |slot| slot.write(Blist::default()));
        }
        assert_eq!(
            pool_metadata_list_body(
                FAKE_CTX,
                b"",
                0,
                map,
                fake_pool_metadata_list_error,
                |slot, _value| unsafe { slot.write(Blist::default()) }
            ),
            -libc::EIO
        );
        unsafe {
            assert_eq!(GnuMap::len(map), 0);
            GnuMap::destroy(map);
        }
    }
}
