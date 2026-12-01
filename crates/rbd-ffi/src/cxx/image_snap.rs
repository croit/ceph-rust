// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::Image` snapshot family (spec section 13, step S8):
//! `snap_create`/`snap_create2`, `snap_exists`/`snap_exists2`,
//! `snap_get_id` (by-value string, set-any), `snap_remove`/`snap_remove2`/
//! `snap_remove_by_id`, `snap_rename`, `snap_protect`/`snap_unprotect`/
//! `snap_is_protected`, `snap_rollback`/`snap_rollback_with_progress`,
//! `snap_get_name`, `snap_get_limit`/`snap_set_limit`,
//! `snap_set`/`snap_set_by_id`, `snap_get_timestamp`,
//! `snap_get_namespace_type` and the group/trash/mirror namespace getters
//! (Z X), `snap_list` (V R0 app).
//!
//! Every one is a non-static member: the implicit `this` (the `Image`
//! object, one word: the C handle) comes first. A closed image
//! (`ctx == null`) answers the section 12 values: -EINVAL, false, and
//! out-parameters stay untouched on every error.

use super::layout::{
    Image, ProgressContext, SnapGroupNamespace, SnapInfo, SnapMirrorNamespace, SnapTrashNamespace,
};
use super::{
    cstr_bytes, guarded, image_ctx, progress_callback, read_growing, string_fixed, string_probe,
};
use crate::image_api::{
    RbdSnapGroupNamespace, RbdSnapInfo, RbdSnapMirrorNamespace, RbdSnapNamespaceType,
    RbdSnapTrashNamespace, rbd_snap_create, rbd_snap_create2, rbd_snap_exists,
    rbd_snap_get_group_namespace, rbd_snap_get_id, rbd_snap_get_limit,
    rbd_snap_get_mirror_namespace, rbd_snap_get_name, rbd_snap_get_namespace_type,
    rbd_snap_get_timestamp, rbd_snap_get_trash_namespace, rbd_snap_get_trash_namespace2,
    rbd_snap_group_namespace_cleanup, rbd_snap_is_protected, rbd_snap_list, rbd_snap_list_end,
    rbd_snap_mirror_namespace_cleanup, rbd_snap_protect, rbd_snap_remove, rbd_snap_remove_by_id,
    rbd_snap_remove2, rbd_snap_rename, rbd_snap_rollback, rbd_snap_rollback_with_progress,
    rbd_snap_set, rbd_snap_set_by_id, rbd_snap_set_limit, rbd_snap_trash_namespace_cleanup,
    rbd_snap_unprotect,
};
use core::ffi::{c_char, c_int, c_void};
use gnucxx::{GnuSet, GnuString, GnuVector};
use libc::timespec;

/// `CEPH_NOSNAP`: the head (no snapshot) id, `u64::MAX - 1` (the pinned
/// Ceph definition, as in `opwire::NOSNAP`).
const CEPH_NOSNAP: u64 = u64::MAX - 1;

/// `snap_get_trash_namespace` buffer: the pinned Ceph image name limit is
/// 255 bytes, so a 256-byte capacity takes every name.
const TRASH_NAME_CAPACITY: usize = 256;

// ---- bodies (testable through fakes standing in for the C core) ----

/// The C core signature of `rbd_snap_get_id`.
type SnapGetId = unsafe extern "C" fn(*mut c_void, *const c_char, *mut u64) -> c_int;

/// Body of `snap_get_id` (set-any): `CEPH_NOSNAP` is written before the name
/// is checked, and the core's id is written only on success, so -ENOENT
/// leaves `CEPH_NOSNAP` (spec section 13, S8: set-any).
fn snap_get_id_body(ctx: *mut c_void, name: &[u8], id: *mut u64, get: SnapGetId) -> c_int {
    unsafe { *id = CEPH_NOSNAP };
    // The core resolves a C string: an interior NUL would be truncated
    // silently, so reject it (spec section 9).
    if name.contains(&0) {
        return -libc::EINVAL;
    }
    let mut input = Vec::with_capacity(name.len() + 1);
    input.extend_from_slice(name);
    input.push(0);
    let mut resolved = CEPH_NOSNAP;
    let rc = unsafe { get(ctx, input.as_ptr().cast::<c_char>(), &mut resolved) };
    if rc == 0 {
        unsafe { *id = resolved };
    }
    rc
}

/// The C core signature of `rbd_snap_get_limit`.
type SnapGetLimit = unsafe extern "C" fn(*mut c_void, *mut u64) -> c_int;

/// Body of `snap_get_limit` (`set`): -EOPNOTSUPP maps to `UINT64_MAX` with
/// return 0 (spec section 13, S8); every other error leaves the limit
/// untouched.
fn snap_get_limit_body(ctx: *mut c_void, limit: *mut u64, get: SnapGetLimit) -> c_int {
    let mut value = 0u64;
    let rc = unsafe { get(ctx, &mut value) };
    if rc == -libc::EOPNOTSUPP {
        unsafe { *limit = u64::MAX };
        return 0;
    }
    if rc < 0 {
        return rc;
    }
    unsafe { *limit = value };
    0
}

/// The C core signature of `rbd_snap_list`.
type SnapListGet = unsafe extern "C" fn(*mut c_void, *mut RbdSnapInfo, *mut c_int) -> c_int;
type SnapListCleanup = unsafe extern "C" fn(*mut RbdSnapInfo);

/// Body of `snap_list` (V R0 app): read the array through
/// [read_growing], append the entries to the caller's vector (existing entries
/// stay), free the C names with the C cleanup, and return 0 (the C core reports
/// the count through the size argument and as its return value, spec section
/// 13, S8).
fn snap_list_body(
    ctx: *mut c_void,
    snaps: *mut GnuVector<SnapInfo>,
    get: SnapListGet,
    cleanup: SnapListCleanup,
) -> c_int {
    let filled = match read_growing(
        "snapshot list",
        0,
        RbdSnapInfo {
            id: 0,
            size: 0,
            name: core::ptr::null_mut(),
        },
        |pointer, capacity| {
            let Ok(mut count) = c_int::try_from(*capacity) else {
                return -libc::EIO;
            };
            let status = unsafe { get(ctx, pointer, &mut count) };
            *capacity = count.max(0) as usize;
            status
        },
    ) {
        Ok(filled) => filled,
        Err(rc) => return rc,
    };
    // R0: the C core returns the item count, the C++ method returns 0.
    let entries = filled.status as usize;
    for entry in filled.entries.iter().take(entries) {
        let entry = *entry;
        unsafe {
            GnuVector::push_with(snaps, |slot| {
                (*slot).id = entry.id;
                (*slot).size = entry.size;
                GnuString::construct_from(&raw mut (*slot).name, cstr_bytes(entry.name));
            });
        }
    }
    unsafe { cleanup(filled.entries.as_ptr().cast_mut()) };
    0
}

/// The C core signature of `rbd_snap_get_group_namespace`.
type GroupNsGet =
    unsafe extern "C" fn(*mut c_void, u64, *mut RbdSnapGroupNamespace, usize) -> c_int;
type GroupNsCleanup = unsafe extern "C" fn(*mut RbdSnapGroupNamespace, usize) -> c_int;

/// Body of `snap_get_group_namespace` (X `set`): the C struct is converted in
/// place (strings assigned) and freed with the C cleanup; on every error the
/// C++ struct is untouched.
fn group_namespace_body(
    ctx: *mut c_void,
    id: u64,
    ns: *mut SnapGroupNamespace,
    get: GroupNsGet,
    cleanup: GroupNsCleanup,
) -> c_int {
    let mut c_ns: RbdSnapGroupNamespace = unsafe { core::mem::zeroed() };
    let rc = unsafe {
        get(
            ctx,
            id,
            &mut c_ns,
            core::mem::size_of::<RbdSnapGroupNamespace>(),
        )
    };
    if rc < 0 {
        // Untouched.
        return rc;
    }
    unsafe {
        (*ns).group_pool = c_ns.group_pool;
        GnuString::assign(&raw mut (*ns).group_name, cstr_bytes(c_ns.group_name));
        GnuString::assign(
            &raw mut (*ns).group_snap_name,
            cstr_bytes(c_ns.group_snap_name),
        );
    }
    unsafe {
        cleanup(&mut c_ns, core::mem::size_of::<RbdSnapGroupNamespace>());
    };
    0
}

/// The C core signature of `rbd_snap_get_trash_namespace2`.
type TrashNsGet =
    unsafe extern "C" fn(*mut c_void, u64, *mut RbdSnapTrashNamespace, usize) -> c_int;
type TrashNsCleanup = unsafe extern "C" fn(*mut RbdSnapTrashNamespace, usize) -> c_int;

/// Body of `snap_get_trash_namespace2` (X `set`): as `group_namespace_body`.
fn trash_namespace_body(
    ctx: *mut c_void,
    id: u64,
    ns: *mut SnapTrashNamespace,
    get: TrashNsGet,
    cleanup: TrashNsCleanup,
) -> c_int {
    let mut c_ns: RbdSnapTrashNamespace = unsafe { core::mem::zeroed() };
    let rc = unsafe {
        get(
            ctx,
            id,
            &mut c_ns,
            core::mem::size_of::<RbdSnapTrashNamespace>(),
        )
    };
    if rc < 0 {
        // Untouched.
        return rc;
    }
    unsafe {
        (*ns).original_namespace_type = c_ns.original_namespace_type;
        GnuString::assign(&raw mut (*ns).original_name, cstr_bytes(c_ns.original_name));
    }
    unsafe {
        cleanup(&mut c_ns, core::mem::size_of::<RbdSnapTrashNamespace>());
    };
    0
}

/// The C core signature of `rbd_snap_get_mirror_namespace`.
type MirrorNsGet =
    unsafe extern "C" fn(*mut c_void, u64, *mut RbdSnapMirrorNamespace, usize) -> c_int;
type MirrorNsCleanup = unsafe extern "C" fn(*mut RbdSnapMirrorNamespace, usize) -> c_int;

/// Body of `snap_get_mirror_namespace` (X `set`): the peer uuids (one
/// NUL-separated buffer in the C struct) become the C++ set, the strings are
/// assigned in place, and the C struct is freed with the C cleanup; on every
/// error the C++ struct is untouched.
fn mirror_namespace_body(
    ctx: *mut c_void,
    id: u64,
    ns: *mut SnapMirrorNamespace,
    get: MirrorNsGet,
    cleanup: MirrorNsCleanup,
) -> c_int {
    let mut c_ns: RbdSnapMirrorNamespace = unsafe { core::mem::zeroed() };
    let rc = unsafe {
        get(
            ctx,
            id,
            &mut c_ns,
            core::mem::size_of::<RbdSnapMirrorNamespace>(),
        )
    };
    if rc < 0 {
        // Untouched.
        return rc;
    }
    unsafe {
        (*ns).state = c_ns.state;
        let mut offset = 0usize;
        for _ in 0..c_ns.mirror_peer_uuids_count {
            if c_ns.mirror_peer_uuids.is_null() {
                break;
            }
            let uuid = cstr_bytes(c_ns.mirror_peer_uuids.add(offset));
            let (_, _) = GnuSet::insert(&raw mut (*ns).mirror_peer_uuids, uuid);
            offset += uuid.len() + 1;
        }
        (*ns).complete = c_ns.complete;
        GnuString::assign(
            &raw mut (*ns).primary_mirror_uuid,
            cstr_bytes(c_ns.primary_mirror_uuid),
        );
        (*ns).primary_snap_id = c_ns.primary_snap_id;
        (*ns).last_copied_object_number = c_ns.last_copied_object_number;
    }
    unsafe {
        cleanup(&mut c_ns, core::mem::size_of::<RbdSnapMirrorNamespace>());
    };
    0
}

// ---- exports ----

/// `Image::snap_create(char const*)`: W.
///
/// # Safety
/// `this` is a live `Image`; `name` is a NUL-terminated snapshot name.
#[unsafe(export_name = "_ZN6librbd5Image11snap_createEPKc")]
pub unsafe extern "C-unwind" fn image_snap_create(this: *mut Image, name: *const c_char) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_snap_create(ctx, name) })
}

/// `Image::snap_exists(char const*)`: returns `bool`; any error gives false
/// (spec section 9).
///
/// # Safety
/// `this` is a live `Image`; `name` is a NUL-terminated snapshot name.
#[unsafe(export_name = "_ZN6librbd5Image11snap_existsEPKc")]
pub unsafe extern "C-unwind" fn image_snap_exists(this: *mut Image, name: *const c_char) -> bool {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() {
        return false;
    }
    guarded(false, || unsafe {
        let mut exists = false;
        rbd_snap_exists(ctx, name, &mut exists) == 0 && exists
    })
}

/// `Image::snap_get_id(std::string, uint64_t*)`: the by-value string is an
/// invisible reference (read, never destroyed); set-any — written before the
/// -ENOENT check, so -ENOENT leaves `CEPH_NOSNAP` (spec section 13, S8: set-any).
///
/// # Safety
/// `this` is a live `Image`; `name` is null or a live `std::string`; a
/// non-null `id` is writable for one `uint64_t`.
#[unsafe(export_name = "_ZN6librbd5Image11snap_get_idENSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPm")]
pub unsafe extern "C-unwind" fn image_snap_get_id(
    this: *mut Image,
    name: *const GnuString,
    id: *mut u64,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() || id.is_null() {
        return -libc::EINVAL;
    }
    let bytes = unsafe { GnuString::as_bytes(name) }.to_vec();
    guarded(-libc::EIO, || {
        snap_get_id_body(ctx, &bytes, id, rbd_snap_get_id)
    })
}

/// `Image::snap_remove(char const*)`: W.
///
/// # Safety
/// As `image_snap_create`.
#[unsafe(export_name = "_ZN6librbd5Image11snap_removeEPKc")]
pub unsafe extern "C-unwind" fn image_snap_remove(this: *mut Image, name: *const c_char) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_snap_remove(ctx, name) })
}

/// `Image::snap_rename(char const*, char const*)`: W.
///
/// # Safety
/// `this` is a live `Image`; both names are NUL-terminated.
#[unsafe(export_name = "_ZN6librbd5Image11snap_renameEPKcS2_")]
pub unsafe extern "C-unwind" fn image_snap_rename(
    this: *mut Image,
    source: *const c_char,
    destination: *const c_char,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || source.is_null() || destination.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_snap_rename(ctx, source, destination)
    })
}

/// `Image::snap_create2(char const*, unsigned int, ProgressContext&)`: P.
///
/// # Safety
/// `this` is a live `Image`; `name` is NUL-terminated; `pctx` is null or an
/// app-owned `ProgressContext` that outlives the call.
#[unsafe(export_name = "_ZN6librbd5Image12snap_create2EPKcjRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_snap_create2(
    this: *mut Image,
    name: *const c_char,
    flags: u32,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_snap_create2(
            ctx,
            name,
            flags,
            progress_callback(pctx),
            pctx.cast::<c_void>(),
        )
    })
}

/// `Image::snap_exists2(char const*, bool*)`: W, `set` — the C core writes
/// the out only on success, so the caller's `bool` is untouched on every
/// error.
///
/// # Safety
/// `this` is a live `Image`; `name` is NUL-terminated; a non-null `exists`
/// is writable for one byte.
#[unsafe(export_name = "_ZN6librbd5Image12snap_exists2EPKcPb")]
pub unsafe extern "C-unwind" fn image_snap_exists2(
    this: *mut Image,
    name: *const c_char,
    exists: *mut bool,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() || exists.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_snap_exists(ctx, name, exists) })
}

/// `Image::snap_protect(char const*)`: W.
///
/// # Safety
/// As `image_snap_create`.
#[unsafe(export_name = "_ZN6librbd5Image12snap_protectEPKc")]
pub unsafe extern "C-unwind" fn image_snap_protect(this: *mut Image, name: *const c_char) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_snap_protect(ctx, name) })
}

/// `Image::snap_remove2(char const*, unsigned int, ProgressContext&)`: P.
///
/// # Safety
/// As `image_snap_create2`.
#[unsafe(export_name = "_ZN6librbd5Image12snap_remove2EPKcjRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_snap_remove2(
    this: *mut Image,
    name: *const c_char,
    flags: u32,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_snap_remove2(
            ctx,
            name,
            flags,
            progress_callback(pctx),
            pctx.cast::<c_void>(),
        )
    })
}

/// `Image::snap_get_name(uint64_t, std::string*)`: S-out, `set`; on error
/// (a missing id) the string is untouched (spec section 13, S8). Two-phase
/// read: the null-buffer probe reports the required length as -ERANGE, and
/// -ENOENT means the id is absent.
///
/// # Safety
/// `this` is a live `Image`; `name` is null or a live `std::string`.
#[unsafe(export_name = "_ZN6librbd5Image13snap_get_nameEmPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn image_snap_get_name(
    this: *mut Image,
    id: u64,
    name: *mut GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        match string_probe(
            |buffer, size| rbd_snap_get_name(ctx, id, buffer, size),
            -libc::ERANGE,
        ) {
            Ok(bytes) => {
                GnuString::assign(name, &bytes);
                0
            }
            Err(rc) => rc,
        }
    })
}

/// `Image::snap_rollback(char const*)`: W.
///
/// # Safety
/// As `image_snap_create`.
#[unsafe(export_name = "_ZN6librbd5Image13snap_rollbackEPKc")]
pub unsafe extern "C-unwind" fn image_snap_rollback(
    this: *mut Image,
    name: *const c_char,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_snap_rollback(ctx, name) })
}

/// `Image::snap_get_limit(uint64_t*)`: W, `set`; -EOPNOTSUPP maps to
/// `UINT64_MAX` with return 0 (spec section 13, S8).
///
/// # Safety
/// `this` is a live `Image`; a non-null `limit` is writable for one
/// `uint64_t`.
#[unsafe(export_name = "_ZN6librbd5Image14snap_get_limitEPm")]
pub unsafe extern "C-unwind" fn image_snap_get_limit(this: *mut Image, limit: *mut u64) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || limit.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        snap_get_limit_body(ctx, limit, rbd_snap_get_limit)
    })
}

/// `Image::snap_set_by_id(uint64_t)`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image14snap_set_by_idEm")]
pub unsafe extern "C-unwind" fn image_snap_set_by_id(this: *mut Image, id: u64) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_snap_set_by_id(ctx, id) })
}

/// `Image::snap_set_limit(uint64_t)`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image14snap_set_limitEm")]
pub unsafe extern "C-unwind" fn image_snap_set_limit(this: *mut Image, limit: u64) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_snap_set_limit(ctx, limit) })
}

/// `Image::snap_unprotect(char const*)`: W.
///
/// # Safety
/// As `image_snap_create`.
#[unsafe(export_name = "_ZN6librbd5Image14snap_unprotectEPKc")]
pub unsafe extern "C-unwind" fn image_snap_unprotect(
    this: *mut Image,
    name: *const c_char,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_snap_unprotect(ctx, name) })
}

/// `Image::snap_is_protected(char const*, bool*)`: W, `set` — the C int is
/// read into a local and converted, so the one-byte `bool` is untouched on
/// every error (the C core preserves the caller's value there too).
///
/// # Safety
/// `this` is a live `Image`; `name` is NUL-terminated; a non-null
/// `is_protected` is writable for one byte.
#[unsafe(export_name = "_ZN6librbd5Image17snap_is_protectedEPKcPb")]
pub unsafe extern "C-unwind" fn image_snap_is_protected(
    this: *mut Image,
    name: *const c_char,
    is_protected: *mut bool,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() || is_protected.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        let mut value = 0;
        let rc = rbd_snap_is_protected(ctx, name, &mut value);
        if rc < 0 {
            // Untouched.
            return rc;
        }
        *is_protected = value != 0;
        0
    })
}

/// `Image::snap_remove_by_id(uint64_t)`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image17snap_remove_by_idEm")]
pub unsafe extern "C-unwind" fn image_snap_remove_by_id(this: *mut Image, id: u64) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_snap_remove_by_id(ctx, id) })
}

/// `Image::snap_get_timestamp(uint64_t, timespec*)`: W, `set`.
///
/// # Safety
/// `this` is a live `Image`; a non-null `timestamp` is writable for one
/// `timespec`.
#[unsafe(export_name = "_ZN6librbd5Image18snap_get_timestampEmP8timespec")]
pub unsafe extern "C-unwind" fn image_snap_get_timestamp(
    this: *mut Image,
    id: u64,
    timestamp: *mut timespec,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || timestamp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_snap_get_timestamp(ctx, id, timestamp)
    })
}

/// `Image::snap_get_namespace_type(uint64_t, rbd_snap_namespace_type_t*)`:
/// W, `set` — the C core writes the type only on success.
///
/// # Safety
/// `this` is a live `Image`; a non-null `namespace_type` is writable for one
/// int.
#[unsafe(export_name = "_ZN6librbd5Image23snap_get_namespace_typeEmP25rbd_snap_namespace_type_t")]
pub unsafe extern "C-unwind" fn image_snap_get_namespace_type(
    this: *mut Image,
    id: u64,
    namespace_type: *mut RbdSnapNamespaceType,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || namespace_type.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_snap_get_namespace_type(ctx, id, namespace_type)
    })
}

/// `Image::snap_get_group_namespace(uint64_t, snap_group_namespace_t*, uint64_t)`:
/// Z X, `set` — the C++ `sizeof` check (-ERANGE) precedes everything,
/// untouched; else fully written on success (spec section 13, S8).
///
/// # Safety
/// `this` is a live `Image`; a non-null `group_ns` is a live C++ struct.
#[unsafe(export_name = "_ZN6librbd5Image24snap_get_group_namespaceEmPNS_22snap_group_namespace_tEm")]
pub unsafe extern "C-unwind" fn image_snap_get_group_namespace(
    this: *mut Image,
    id: u64,
    group_ns: *mut SnapGroupNamespace,
    size: u64,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if size != core::mem::size_of::<SnapGroupNamespace>() as u64 {
        return -libc::ERANGE;
    }
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || group_ns.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        group_namespace_body(
            ctx,
            id,
            group_ns,
            rbd_snap_get_group_namespace,
            rbd_snap_group_namespace_cleanup,
        )
    })
}

/// `Image::snap_get_trash_namespace(uint64_t, std::string*)`: S-out
/// (original name), `set`; on error the string is untouched (spec section 13,
/// S8). Fixed-capacity read (the pinned Ceph image name limit).
///
/// # Safety
/// `this` is a live `Image`; `name` is null or a live `std::string`.
#[unsafe(export_name = "_ZN6librbd5Image24snap_get_trash_namespaceEmPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn image_snap_get_trash_namespace(
    this: *mut Image,
    id: u64,
    name: *mut GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        match string_fixed::<TRASH_NAME_CAPACITY, _>(|buffer, capacity| {
            rbd_snap_get_trash_namespace(ctx, id, buffer, capacity)
        }) {
            Ok(bytes) => {
                GnuString::assign(name, &bytes);
                0
            }
            Err(rc) => rc,
        }
    })
}

/// `Image::snap_get_mirror_namespace(uint64_t, snap_mirror_namespace_t*, uint64_t)`:
/// Z X, `set` — -ERANGE first, untouched; else written on success
/// (spec section 13, S8).
///
/// # Safety
/// `this` is a live `Image`; a non-null `mirror_ns` is a live C++ struct.
#[unsafe(export_name = "_ZN6librbd5Image25snap_get_mirror_namespaceEmPNS_23snap_mirror_namespace_tEm")]
pub unsafe extern "C-unwind" fn image_snap_get_mirror_namespace(
    this: *mut Image,
    id: u64,
    mirror_ns: *mut SnapMirrorNamespace,
    size: u64,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if size != core::mem::size_of::<SnapMirrorNamespace>() as u64 {
        return -libc::ERANGE;
    }
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || mirror_ns.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        mirror_namespace_body(
            ctx,
            id,
            mirror_ns,
            rbd_snap_get_mirror_namespace,
            rbd_snap_mirror_namespace_cleanup,
        )
    })
}

/// `Image::snap_get_trash_namespace2(uint64_t, snap_trash_namespace_t*, uint64_t)`:
/// Z X, `set` — -ERANGE first, untouched (spec section 13, S8).
///
/// # Safety
/// `this` is a live `Image`; a non-null `trash_ns` is a live C++ struct.
#[unsafe(export_name = "_ZN6librbd5Image25snap_get_trash_namespace2EmPNS_22snap_trash_namespace_tEm")]
pub unsafe extern "C-unwind" fn image_snap_get_trash_namespace2(
    this: *mut Image,
    id: u64,
    trash_ns: *mut SnapTrashNamespace,
    size: u64,
) -> c_int {
    // Z: the C++ sizeof check before the handle checks (spec section 9).
    if size != core::mem::size_of::<SnapTrashNamespace>() as u64 {
        return -libc::ERANGE;
    }
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || trash_ns.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        trash_namespace_body(
            ctx,
            id,
            trash_ns,
            rbd_snap_get_trash_namespace2,
            rbd_snap_trash_namespace_cleanup,
        )
    })
}

/// `Image::snap_rollback_with_progress(char const*, ProgressContext&)`: P.
///
/// # Safety
/// `this` is a live `Image`; `name` is NUL-terminated; `pctx` is null or an
/// app-owned `ProgressContext` that outlives the call.
#[unsafe(export_name = "_ZN6librbd5Image27snap_rollback_with_progressEPKcRNS_15ProgressContextE")]
pub unsafe extern "C-unwind" fn image_snap_rollback_with_progress(
    this: *mut Image,
    name: *const c_char,
    pctx: *mut ProgressContext,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_snap_rollback_with_progress(ctx, name, progress_callback(pctx), pctx.cast::<c_void>())
    })
}

/// `Image::snap_set(char const*)`: W.
///
/// # Safety
/// `this` is a live `Image`; `name` is null (head) or NUL-terminated.
#[unsafe(export_name = "_ZN6librbd5Image8snap_setEPKc")]
pub unsafe extern "C-unwind" fn image_snap_set(this: *mut Image, name: *const c_char) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_snap_set(ctx, name) })
}

/// `Image::snap_list(std::vector<snap_info_t>&)`: V R0 app — existing
/// entries stay, new ones are appended; the count the C core returns is
/// dropped, success is 0 (spec section 13, S8); on error the vector is
/// untouched.
///
/// # Safety
/// `this` is a live `Image`; `snaps` is null or a live
/// `std::vector<snap_info_t>`.
#[unsafe(export_name = "_ZN6librbd5Image9snap_listERSt6vectorINS_11snap_info_tESaIS2_EE")]
pub unsafe extern "C-unwind" fn image_snap_list(
    this: *mut Image,
    snaps: *mut GnuVector<SnapInfo>,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || snaps.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        snap_list_body(ctx, snaps, rbd_snap_list, rbd_snap_list_end)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;
    use core::mem::size_of;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Every S8 method on a closed image is refused before the core, and
    /// every out-parameter stays untouched (spec sections 9 and 12).
    #[test]
    fn s8_closed_image_argument_checks() {
        let mut storage = [0u64; 3];
        storage[1] = 0x5a5a_5a5a_5a5a_5a5a;
        storage[2] = 0x5a5a_5a5a_5a5a_5a5a;
        let this = storage.as_mut_ptr().cast::<Image>();
        unsafe { (*this).ctx = core::ptr::null_mut() };
        let name = c"s8".as_ptr();
        let mut id = 0xDEAD_BEEF;
        let mut exists2 = true;
        let mut protected = true;
        let mut limit = 0xDEAD_BEEF;
        let mut ts = timespec {
            tv_sec: 0xDEAD_BEEF,
            tv_nsec: 0xDEAD_BEEF,
        };
        let mut ns_type = 9;
        let mut str_storage = [0u64; 4];
        let name_out = str_storage.as_mut_ptr().cast::<GnuString>();
        unsafe { GnuString::construct(name_out) };
        unsafe { GnuString::assign(name_out, b"sentinel") };
        let mut group: SnapGroupNamespace = unsafe { core::mem::zeroed() };
        unsafe {
            GnuString::construct(&raw mut group.group_name);
            GnuString::construct(&raw mut group.group_snap_name);
            GnuString::assign(&raw mut group.group_name, b"sentinel");
            GnuString::assign(&raw mut group.group_snap_name, b"sentinel");
        }
        group.group_pool = 0xA5;
        let mut trash: SnapTrashNamespace = unsafe { core::mem::zeroed() };
        unsafe {
            GnuString::construct(&raw mut trash.original_name);
            GnuString::assign(&raw mut trash.original_name, b"sentinel");
        }
        trash.original_namespace_type = 9;
        let mut mirror: SnapMirrorNamespace = unsafe { core::mem::zeroed() };
        unsafe {
            GnuSet::construct(&raw mut mirror.mirror_peer_uuids);
            GnuString::construct(&raw mut mirror.primary_mirror_uuid);
            GnuString::assign(&raw mut mirror.primary_mirror_uuid, b"sentinel");
        }
        mirror.state = 9;
        mirror.complete = true;
        mirror.primary_snap_id = 0xA5;
        mirror.last_copied_object_number = 0xA5;
        let mut snaps_storage = [0u64; 3];
        let snaps = snaps_storage.as_mut_ptr().cast::<GnuVector<SnapInfo>>();
        unsafe {
            GnuVector::construct(snaps);
            GnuVector::push_with(snaps, |slot| {
                (*slot).id = 99;
                (*slot).size = 99;
                GnuString::construct_from(&raw mut (*slot).name, b"sentinel");
            });
            assert_eq!(image_snap_create(this, name), -libc::EINVAL);
            assert!(!image_snap_exists(this, name));
            assert_eq!(image_snap_get_id(this, name_out, &mut id), -libc::EINVAL);
            assert_eq!(image_snap_remove(this, name), -libc::EINVAL);
            assert_eq!(image_snap_rename(this, name, name), -libc::EINVAL);
            assert_eq!(
                image_snap_create2(this, name, 0, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(image_snap_exists2(this, name, &mut exists2), -libc::EINVAL);
            assert_eq!(image_snap_protect(this, name), -libc::EINVAL);
            assert_eq!(
                image_snap_remove2(this, name, 0, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(image_snap_get_name(this, 1, name_out), -libc::EINVAL);
            assert_eq!(image_snap_rollback(this, name), -libc::EINVAL);
            assert_eq!(image_snap_get_limit(this, &mut limit), -libc::EINVAL);
            assert_eq!(image_snap_set_by_id(this, 1), -libc::EINVAL);
            assert_eq!(image_snap_set_limit(this, 1), -libc::EINVAL);
            assert_eq!(image_snap_unprotect(this, name), -libc::EINVAL);
            assert_eq!(
                image_snap_is_protected(this, name, &mut protected),
                -libc::EINVAL
            );
            assert_eq!(image_snap_remove_by_id(this, 1), -libc::EINVAL);
            assert_eq!(image_snap_get_timestamp(this, 1, &mut ts), -libc::EINVAL);
            assert_eq!(
                image_snap_get_namespace_type(this, 1, &mut ns_type),
                -libc::EINVAL
            );
            // Z: the sizeof check precedes the handle checks.
            assert_eq!(
                image_snap_get_group_namespace(this, 1, core::ptr::null_mut(), 71),
                -libc::ERANGE
            );
            assert_eq!(
                image_snap_get_trash_namespace(this, 1, name_out),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_get_mirror_namespace(this, 1, core::ptr::null_mut(), 111),
                -libc::ERANGE
            );
            assert_eq!(
                image_snap_get_trash_namespace2(this, 1, core::ptr::null_mut(), 39),
                -libc::ERANGE
            );
            assert_eq!(
                image_snap_rollback_with_progress(this, name, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(image_snap_set(this, name), -libc::EINVAL);
            assert_eq!(image_snap_list(this, snaps), -libc::EINVAL);
        }
        // The outs stayed untouched.
        assert_eq!(id, 0xDEAD_BEEF);
        assert!(exists2);
        assert!(protected);
        assert_eq!(limit, 0xDEAD_BEEF);
        assert_eq!(ts.tv_sec, 0xDEAD_BEEF);
        assert_eq!(ts.tv_nsec, 0xDEAD_BEEF);
        assert_eq!(ns_type, 9);
        unsafe {
            assert_eq!(GnuString::as_bytes(name_out), b"sentinel");
            assert_eq!(group.group_pool, 0xA5);
            assert_eq!(
                GnuString::as_bytes(&raw const group.group_name),
                b"sentinel"
            );
            assert_eq!(
                GnuString::as_bytes(&raw const group.group_snap_name),
                b"sentinel"
            );
            assert_eq!(trash.original_namespace_type, 9);
            assert_eq!(
                GnuString::as_bytes(&raw const trash.original_name),
                b"sentinel"
            );
            assert_eq!(mirror.state, 9);
            assert!(mirror.complete);
            assert_eq!(GnuSet::len(&raw const mirror.mirror_peer_uuids), 0);
            assert_eq!(
                GnuString::as_bytes(&raw const mirror.primary_mirror_uuid),
                b"sentinel"
            );
            assert_eq!(mirror.primary_snap_id, 0xA5);
            assert_eq!(mirror.last_copied_object_number, 0xA5);
            // app: the prefilled entry stays on error.
            assert_eq!(GnuVector::len(snaps), 1);
            let slot = GnuVector::get(snaps, 0);
            assert_eq!((*slot).id, 99);
            assert_eq!(GnuString::as_bytes(&raw const (*slot).name), b"sentinel");
            GnuVector::destroy(snaps);
            GnuString::destroy(name_out);
            GnuString::destroy(&raw mut group.group_name);
            GnuString::destroy(&raw mut group.group_snap_name);
            GnuString::destroy(&raw mut trash.original_name);
            GnuSet::destroy(&raw mut mirror.mirror_peer_uuids);
            GnuString::destroy(&raw mut mirror.primary_mirror_uuid);
        }
        assert_eq!(storage[1], 0x5a5a_5a5a_5a5a_5a5a);
        assert_eq!(storage[2], 0x5a5a_5a5a_5a5a_5a5a);
    }

    /// Null out-arguments are refused before the core; the word is never
    /// dereferenced because every call is refused first.
    #[test]
    fn s8_null_out_arguments() {
        let mut storage = [0x1234_5678_9abc_def0_u64, 0u64, 0u64];
        let this = storage.as_mut_ptr().cast::<Image>();
        unsafe { (*this).ctx = storage.as_ptr() as *mut c_void };
        let name = c"s8".as_ptr();
        unsafe {
            assert_eq!(
                image_snap_get_id(this, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_get_name(this, 1, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_get_limit(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_exists2(this, name, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_is_protected(this, name, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_get_timestamp(this, 1, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_get_namespace_type(this, 1, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_get_trash_namespace(this, 1, core::ptr::null_mut()),
                -libc::EINVAL
            );
            // The Z check precedes the out-pointer check.
            assert_eq!(
                image_snap_get_group_namespace(this, 1, core::ptr::null_mut(), 71),
                -libc::ERANGE
            );
            assert_eq!(
                image_snap_get_mirror_namespace(this, 1, core::ptr::null_mut(), 111),
                -libc::ERANGE
            );
            assert_eq!(
                image_snap_get_trash_namespace2(this, 1, core::ptr::null_mut(), 39),
                -libc::ERANGE
            );
            assert_eq!(image_snap_list(this, core::ptr::null_mut()), -libc::EINVAL);
            // Null input names (refused before the core; the fake ctx word is
            // never dereferenced).
            assert_eq!(
                image_snap_create(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert!(!image_snap_exists(this, core::ptr::null_mut()));
            assert_eq!(
                image_snap_remove(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_rename(this, core::ptr::null_mut(), name),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_rename(this, name, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_create2(this, core::ptr::null_mut(), 0, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_rollback(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_snap_rollback_with_progress(
                    this,
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
        }
    }

    // ---- bodies against fakes standing in for the C core ----

    /// The image handle the bodies hand to the core; every fake asserts it,
    /// so a body that drops the handle fails here, not only on a cluster.
    const FAKE_CTX: *mut c_void = 0x5eed_0000 as *mut c_void;

    /// `snap_get_id` core: success writes the id; -ENOENT writes
    /// `CEPH_NOSNAP` (the head value), as the real C core does.
    extern "C" fn fake_snap_get_id(image: *mut c_void, name: *const c_char, id: *mut u64) -> c_int {
        assert_eq!(image, FAKE_CTX);
        let name = unsafe { CStr::from_ptr(name) };
        if name == c"s1" {
            unsafe { *id = 7 };
            0
        } else {
            unsafe { *id = CEPH_NOSNAP };
            -libc::ENOENT
        }
    }

    /// set-any: `CEPH_NOSNAP` is written before the name is checked; success
    /// adopts the core's id, -ENOENT leaves `CEPH_NOSNAP`, an interior NUL is
    /// -EINVAL with `CEPH_NOSNAP` left.
    #[test]
    fn snap_get_id_set_any_leaves_ceph_nosnap_on_error() {
        let mut id = 0;
        assert_eq!(
            snap_get_id_body(FAKE_CTX, b"s1", &mut id, fake_snap_get_id),
            0
        );
        assert_eq!(id, 7);
        assert_eq!(
            snap_get_id_body(FAKE_CTX, b"nope", &mut id, fake_snap_get_id),
            -libc::ENOENT
        );
        assert_eq!(id, CEPH_NOSNAP);
        let nul = [b'a', 0, b'b'];
        assert_eq!(
            snap_get_id_body(FAKE_CTX, &nul, &mut id, fake_snap_get_id),
            -libc::EINVAL
        );
        assert_eq!(id, CEPH_NOSNAP);
    }

    extern "C" fn fake_snap_get_limit_eopnotsupp(image: *mut c_void, limit: *mut u64) -> c_int {
        assert_eq!(image, FAKE_CTX);
        unsafe { *limit = 42 };
        -libc::EOPNOTSUPP
    }

    extern "C" fn fake_snap_get_limit_error(image: *mut c_void, _limit: *mut u64) -> c_int {
        assert_eq!(image, FAKE_CTX);
        -libc::EIO
    }

    /// -EOPNOTSUPP maps to `UINT64_MAX` with return 0; the core's own write
    /// is not observable; every other error leaves the limit untouched.
    #[test]
    fn snap_get_limit_maps_eopnotsupp_to_uint64_max() {
        let mut limit = 0;
        assert_eq!(
            snap_get_limit_body(FAKE_CTX, &mut limit, fake_snap_get_limit_eopnotsupp),
            0
        );
        assert_eq!(limit, u64::MAX);
        let mut untouched = 0xDEAD_BEEF;
        assert_eq!(
            snap_get_limit_body(FAKE_CTX, &mut untouched, fake_snap_get_limit_error),
            -libc::EIO
        );
        assert_eq!(untouched, 0xDEAD_BEEF);
        // The real core's value reaches the out on success.
        extern "C" fn fake_snap_get_limit_ok(image: *mut c_void, limit: *mut u64) -> c_int {
            assert_eq!(image, FAKE_CTX);
            unsafe { *limit = 100 };
            0
        }
        assert_eq!(
            snap_get_limit_body(FAKE_CTX, &mut limit, fake_snap_get_limit_ok),
            0
        );
        assert_eq!(limit, 100);
    }

    static SNAPSHOT_NAMES: [&core::ffi::CStr; 2] = [c"s1", c"s2"];

    /// `snap_list` core: reports -ERANGE with the needed capacity (entries
    /// plus one NUL sentinel) on a probe, then fills and returns the count.
    extern "C" fn fake_snap_list(
        image: *mut c_void,
        snaps: *mut RbdSnapInfo,
        count: *mut c_int,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        const N: usize = 2;
        let needed = (N + 1) as c_int;
        let capacity = unsafe { *count };
        if capacity < needed {
            unsafe { *count = needed };
            return -libc::ERANGE;
        }
        unsafe {
            core::ptr::write_bytes(
                snaps.cast::<u8>(),
                0,
                capacity as usize * size_of::<RbdSnapInfo>(),
            );
            for (at, name) in SNAPSHOT_NAMES.iter().enumerate() {
                let name = libc::strdup(name.as_ptr());
                snaps.add(at).write(RbdSnapInfo {
                    id: at as u64 + 1,
                    size: 4 << 20,
                    name,
                });
            }
        };
        N as c_int
    }

    static SNAPSHOT_CLEANUPS: AtomicUsize = AtomicUsize::new(0);

    /// `snap_list` cleanup: records the call.
    extern "C" fn fake_snap_list_end(_snaps: *mut RbdSnapInfo) {
        SNAPSHOT_CLEANUPS.fetch_add(1, Ordering::SeqCst);
    }

    /// V R0 app: the prefilled entry stays, the two core entries are
    /// appended, the C cleanup runs, and the return is 0 (not the count).
    #[test]
    fn snap_list_appends_and_returns_zero() {
        let mut storage = [0u64; 3];
        let snaps = storage.as_mut_ptr().cast::<GnuVector<SnapInfo>>();
        unsafe {
            GnuVector::construct(snaps);
            GnuVector::push_with(snaps, |slot| {
                (*slot).id = 99;
                (*slot).size = 99;
                GnuString::construct_from(&raw mut (*slot).name, b"sentinel");
            });
            let rc = snap_list_body(FAKE_CTX, snaps, fake_snap_list, fake_snap_list_end);
            assert_eq!(rc, 0);
            assert_eq!(GnuVector::len(snaps), 3);
            let expect_id = [99u64, 1, 2];
            let expect_name: [&[u8]; 3] = [b"sentinel", b"s1", b"s2"];
            for index in 0..3 {
                let slot = GnuVector::get(snaps, index);
                assert_eq!((*slot).id, expect_id[index]);
                assert_eq!(
                    GnuString::as_bytes(&raw const (*slot).name),
                    expect_name[index]
                );
            }
            assert_eq!(SNAPSHOT_CLEANUPS.load(Ordering::SeqCst), 1);
            GnuVector::destroy(snaps);
        }
    }

    /// `snap_list` core failure: the vector is untouched (app).
    #[test]
    fn snap_list_error_leaves_the_vector_untouched() {
        extern "C" fn fake_snap_list_failing(
            image: *mut c_void,
            _snaps: *mut RbdSnapInfo,
            _count: *mut c_int,
        ) -> c_int {
            assert_eq!(image, FAKE_CTX);
            -libc::ENOENT
        }
        let mut storage = [0u64; 3];
        let snaps = storage.as_mut_ptr().cast::<GnuVector<SnapInfo>>();
        unsafe {
            GnuVector::construct(snaps);
            GnuVector::push_with(snaps, |slot| {
                (*slot).id = 99;
                (*slot).size = 99;
                GnuString::construct_from(&raw mut (*slot).name, b"sentinel");
            });
            let rc = snap_list_body(FAKE_CTX, snaps, fake_snap_list_failing, fake_snap_list_end);
            assert_eq!(rc, -libc::ENOENT);
            assert_eq!(GnuVector::len(snaps), 1);
            GnuVector::destroy(snaps);
        }
    }

    /// `group_namespace` core: fills the C struct with allocated strings
    /// (the C cleanup frees them); records the size arguments.
    static GROUP_NS_SIZE: AtomicUsize = AtomicUsize::new(usize::MAX);
    static GROUP_NS_CLEANUP_SIZE: AtomicUsize = AtomicUsize::new(usize::MAX);

    extern "C" fn fake_group_ns(
        image: *mut c_void,
        _id: u64,
        ns: *mut RbdSnapGroupNamespace,
        size: usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        GROUP_NS_SIZE.store(size, Ordering::SeqCst);
        if size != size_of::<RbdSnapGroupNamespace>() {
            return -libc::ERANGE;
        }
        unsafe {
            ns.write(RbdSnapGroupNamespace {
                group_pool: 3,
                group_name: libc::strdup(c"gname".as_ptr()),
                group_snap_name: libc::strdup(c"gnsnap".as_ptr()),
            });
        };
        0
    }

    extern "C" fn fake_group_ns_cleanup(ns: *mut RbdSnapGroupNamespace, size: usize) -> c_int {
        GROUP_NS_CLEANUP_SIZE.store(size, Ordering::SeqCst);
        unsafe {
            let group = &mut *ns;
            libc::free(group.group_name.cast());
            libc::free(group.group_snap_name.cast());
            group.group_name = core::ptr::null_mut();
            group.group_snap_name = core::ptr::null_mut();
        };
        if size != size_of::<RbdSnapGroupNamespace>() {
            -libc::ERANGE
        } else {
            0
        }
    }

    /// X `set`: the C struct is converted in place, the C cleanup sees the C
    /// sizeof, and the C++ strings hold the taken-over bytes.
    #[test]
    fn group_namespace_body_converts_and_frees_the_c_struct() {
        let mut cxx_ns: SnapGroupNamespace = unsafe { core::mem::zeroed() };
        unsafe {
            GnuString::construct(&raw mut cxx_ns.group_name);
            GnuString::construct(&raw mut cxx_ns.group_snap_name);
        }
        assert_eq!(
            group_namespace_body(
                FAKE_CTX,
                1,
                &mut cxx_ns,
                fake_group_ns,
                fake_group_ns_cleanup
            ),
            0
        );
        assert_eq!(cxx_ns.group_pool, 3);
        unsafe {
            assert_eq!(GnuString::as_bytes(&raw const cxx_ns.group_name), b"gname");
            assert_eq!(
                GnuString::as_bytes(&raw const cxx_ns.group_snap_name),
                b"gnsnap"
            );
        }
        assert_eq!(
            GROUP_NS_SIZE.load(Ordering::SeqCst),
            size_of::<RbdSnapGroupNamespace>()
        );
        assert_eq!(
            GROUP_NS_CLEANUP_SIZE.load(Ordering::SeqCst),
            size_of::<RbdSnapGroupNamespace>()
        );
        unsafe {
            GnuString::destroy(&raw mut cxx_ns.group_name);
            GnuString::destroy(&raw mut cxx_ns.group_snap_name);
        }
    }

    extern "C" fn fake_group_ns_enoent(
        image: *mut c_void,
        _id: u64,
        _ns: *mut RbdSnapGroupNamespace,
        _size: usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        -libc::EINVAL
    }

    /// X `set`: on error the C++ struct is untouched.
    #[test]
    fn group_namespace_body_error_leaves_the_cxx_struct_untouched() {
        let mut cxx_ns: SnapGroupNamespace = unsafe { core::mem::zeroed() };
        unsafe {
            GnuString::construct(&raw mut cxx_ns.group_name);
            GnuString::construct(&raw mut cxx_ns.group_snap_name);
            GnuString::assign(&raw mut cxx_ns.group_name, b"sentinel");
            GnuString::assign(&raw mut cxx_ns.group_snap_name, b"sentinel");
        }
        cxx_ns.group_pool = 0xA5;
        assert_eq!(
            group_namespace_body(
                FAKE_CTX,
                1,
                &mut cxx_ns,
                fake_group_ns_enoent,
                fake_group_ns_cleanup
            ),
            -libc::EINVAL
        );
        assert_eq!(cxx_ns.group_pool, 0xA5);
        unsafe {
            assert_eq!(
                GnuString::as_bytes(&raw const cxx_ns.group_name),
                b"sentinel"
            );
            assert_eq!(
                GnuString::as_bytes(&raw const cxx_ns.group_snap_name),
                b"sentinel"
            );
            GnuString::destroy(&raw mut cxx_ns.group_name);
            GnuString::destroy(&raw mut cxx_ns.group_snap_name);
        }
    }

    /// `trash_namespace2` core: fills the C struct with an allocated name.
    extern "C" fn fake_trash_ns(
        image: *mut c_void,
        _id: u64,
        ns: *mut RbdSnapTrashNamespace,
        size: usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        if size != size_of::<RbdSnapTrashNamespace>() {
            return -libc::ERANGE;
        }
        unsafe {
            ns.write(RbdSnapTrashNamespace {
                original_namespace_type: 2,
                original_name: libc::strdup(c"original".as_ptr()),
            });
        };
        0
    }

    extern "C" fn fake_trash_ns_cleanup(ns: *mut RbdSnapTrashNamespace, _size: usize) -> c_int {
        unsafe {
            let trash = &mut *ns;
            libc::free(trash.original_name.cast());
            trash.original_name = core::ptr::null_mut();
        };
        0
    }

    /// X `set` (trash2): the original name and type reach the C++ struct.
    #[test]
    fn trash_namespace_body_converts_and_frees_the_c_struct() {
        let mut cxx_ns: SnapTrashNamespace = unsafe { core::mem::zeroed() };
        unsafe { GnuString::construct(&raw mut cxx_ns.original_name) };
        assert_eq!(
            trash_namespace_body(
                FAKE_CTX,
                1,
                &mut cxx_ns,
                fake_trash_ns,
                fake_trash_ns_cleanup
            ),
            0
        );
        assert_eq!(cxx_ns.original_namespace_type, 2);
        unsafe {
            assert_eq!(
                GnuString::as_bytes(&raw const cxx_ns.original_name),
                b"original"
            );
            GnuString::destroy(&raw mut cxx_ns.original_name);
        }
    }

    /// `mirror_namespace` core: fills the C struct with a two-peer
    /// NUL-separated buffer and an allocated primary uuid. The fake owns the
    /// storage; the body's C cleanup frees it.
    extern "C" fn fake_mirror_ns(
        image: *mut c_void,
        _id: u64,
        ns: *mut RbdSnapMirrorNamespace,
        size: usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        if size != size_of::<RbdSnapMirrorNamespace>() {
            return -libc::ERANGE;
        }
        // NUL-separated peer uuids, the last one NUL-terminated; the
        // allocation is sized from the data so the two cannot diverge.
        let peers_data: &[u8] = b"p1\0p2\0";
        let peers = unsafe { libc::malloc(peers_data.len()) }.cast::<u8>();
        unsafe {
            core::ptr::copy_nonoverlapping(peers_data.as_ptr(), peers, peers_data.len());
            ns.write(RbdSnapMirrorNamespace {
                state: 1,
                mirror_peer_uuids_count: 2,
                mirror_peer_uuids: peers.cast(),
                complete: true,
                primary_mirror_uuid: libc::strdup(c"primary".as_ptr()),
                primary_snap_id: 11,
                last_copied_object_number: 22,
            });
        };
        0
    }

    extern "C" fn fake_mirror_ns_cleanup(ns: *mut RbdSnapMirrorNamespace, _size: usize) -> c_int {
        unsafe {
            let mirror = &mut *ns;
            libc::free(mirror.primary_mirror_uuid.cast());
            libc::free(mirror.mirror_peer_uuids.cast());
            mirror.primary_mirror_uuid = core::ptr::null_mut();
            mirror.mirror_peer_uuids = core::ptr::null_mut();
        };
        0
    }

    /// X `set` (mirror): the peer uuids become the C++ set, the scalars and
    /// the primary uuid reach the C++ struct, and the C struct is freed.
    #[test]
    fn mirror_namespace_body_converts_and_frees_the_c_struct() {
        let mut cxx_ns: SnapMirrorNamespace = unsafe { core::mem::zeroed() };
        unsafe {
            GnuSet::construct(&raw mut cxx_ns.mirror_peer_uuids);
            GnuString::construct(&raw mut cxx_ns.primary_mirror_uuid);
        }
        assert_eq!(
            mirror_namespace_body(
                FAKE_CTX,
                1,
                &mut cxx_ns,
                fake_mirror_ns,
                fake_mirror_ns_cleanup
            ),
            0
        );
        assert_eq!(cxx_ns.state, 1);
        assert!(cxx_ns.complete);
        assert_eq!(cxx_ns.primary_snap_id, 11);
        assert_eq!(cxx_ns.last_copied_object_number, 22);
        unsafe {
            assert_eq!(GnuSet::len(&raw const cxx_ns.mirror_peer_uuids), 2);
            let mut seen: Vec<&[u8]> = Vec::new();
            for key in GnuSet::iter((&raw const cxx_ns.mirror_peer_uuids).cast_mut()) {
                seen.push(GnuString::as_bytes(key));
            }
            assert_eq!(seen, vec![b"p1", b"p2"]);
            assert_eq!(
                GnuString::as_bytes(&raw const cxx_ns.primary_mirror_uuid),
                b"primary"
            );
            GnuSet::destroy(&raw mut cxx_ns.mirror_peer_uuids);
            GnuString::destroy(&raw mut cxx_ns.primary_mirror_uuid);
        }
    }
}
