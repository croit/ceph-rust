// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::RBD` pool mirroring exports (spec section 13, step S13): the
//! pool mirror mode, mirror uuid, peer and peer-site management, the site
//! name, the bootstrap token, and the pool-level image status summaries and
//! lists.
//!
//! All are non-static members of `RBD`: the implicit `this` (the stateless
//! `RBD` object, unused) comes first. Every body helper takes the real
//! `IoCtx` (or `Rados`) handle as its first parameter and passes it to the C
//! core, so a body that drops the handle fails in the unit tests, not only on
//! a cluster. The two `mirror_site_name_*` methods take a `librados::Rados&`:
//! its first word is the `rados_t` (stock's `Rados` holds the `RadosClient*`
//! that `rados_create` returns), the same single-read rule as `IoCtx&`; see
//! [rados_handle].
//!
//! A null `IoCtx`/`Rados` first word and a null out-pointer are -EINVAL
//! (spec section 12): stock crashes on them, we do not.

use super::layout::{
    MirrorImageGlobalStatus, MirrorImageInfo, MirrorImageStatus, MirrorPeer, MirrorPeerSite,
};
use super::{
    cstr_bytes, cstr_input, first_word, guarded, read_growing, string_probe, string_probe_nonnull,
};
use crate::image_api::{
    RbdMirrorImageGlobalStatus, RbdMirrorImageInfo, RbdMirrorImageStatus, RbdMirrorPeer,
    RbdMirrorPeerSite, rbd_mirror_image_global_status_list,
    rbd_mirror_image_global_status_list_cleanup, rbd_mirror_image_info_list,
    rbd_mirror_image_info_list_cleanup, rbd_mirror_image_instance_id_list,
    rbd_mirror_image_instance_id_list_cleanup, rbd_mirror_image_status_list,
    rbd_mirror_image_status_list_cleanup, rbd_mirror_image_status_summary, rbd_mirror_mode_get,
    rbd_mirror_mode_set, rbd_mirror_peer_add, rbd_mirror_peer_bootstrap_create,
    rbd_mirror_peer_bootstrap_import, rbd_mirror_peer_get_attributes, rbd_mirror_peer_list,
    rbd_mirror_peer_list_cleanup, rbd_mirror_peer_remove, rbd_mirror_peer_set_attributes,
    rbd_mirror_peer_set_client, rbd_mirror_peer_set_cluster, rbd_mirror_peer_site_add,
    rbd_mirror_peer_site_get_attributes, rbd_mirror_peer_site_list,
    rbd_mirror_peer_site_list_cleanup, rbd_mirror_peer_site_remove,
    rbd_mirror_peer_site_set_attributes, rbd_mirror_peer_site_set_client_name,
    rbd_mirror_peer_site_set_direction, rbd_mirror_peer_site_set_name,
    rbd_mirror_remote_namespace_get, rbd_mirror_remote_namespace_set, rbd_mirror_site_name_get,
    rbd_mirror_site_name_set, rbd_mirror_uuid_get,
};
use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;
use gnucxx::{GnuMap, GnuPair, GnuString, GnuVector};

// The nil UUID: the set-any placeholder a failed peer add leaves behind
// (spec section 13, S13 rows; stock assigns the generated uuid before the
// add, so a failed add leaves an unused uuid).
const NIL_UUID: &[u8] = b"00000000-0000-0000-0000-000000000000";

/// The `rados_t` behind a `librados::Rados&` (spec section 5): its first word
/// is the `rados_t` — stock's `Rados` holds the `RadosClient*` that
/// `rados_create` returns, and our librados keeps the `rados_t` there too —
/// the same single-read rule as `IoCtx&`. A null `Rados&` is null.
///
/// # Safety
/// `rados` is null or a live `librados::Rados` readable for one pointer word.
unsafe fn rados_handle(rados: *mut c_void) -> *mut c_void {
    unsafe { first_word(rados) }
}

// ---- C core signatures (fakes stand in for them in the unit tests) ----

type ModeGet = unsafe extern "C" fn(*mut c_void, *mut c_int) -> c_int;
type ModeSet = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type PeerAdd =
    unsafe extern "C" fn(*mut c_void, *mut c_char, usize, *const c_char, *const c_char) -> c_int;
type PeerSiteAdd = unsafe extern "C" fn(
    *mut c_void,
    *mut c_char,
    usize,
    c_int,
    *const c_char,
    *const c_char,
) -> c_int;
type UuidGet = unsafe extern "C" fn(*mut c_void, *mut c_char, *mut usize) -> c_int;
type SiteNameGet = unsafe extern "C" fn(*mut c_void, *mut c_char, *mut usize) -> c_int;
type RemoteNamespaceGet = unsafe extern "C" fn(*mut c_void, *mut c_char, *mut usize) -> c_int;
type BootstrapCreate = unsafe extern "C" fn(*mut c_void, *mut c_char, *mut usize) -> c_int;
type SiteNameSet = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
type RemoteNamespaceSet = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
type BootstrapImport = unsafe extern "C" fn(*mut c_void, c_int, *const c_char) -> c_int;
type TwoStringSet = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;
type StringSet = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
type PeerSiteSetDirection = unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> c_int;
type PeerList = unsafe extern "C" fn(*mut c_void, *mut RbdMirrorPeer, *mut c_int) -> c_int;
type PeerListCleanup = unsafe extern "C" fn(*mut RbdMirrorPeer, c_int);
type PeerSiteList = unsafe extern "C" fn(*mut c_void, *mut RbdMirrorPeerSite, *mut c_int) -> c_int;
type PeerSiteListCleanup = unsafe extern "C" fn(*mut RbdMirrorPeerSite, c_int);
type ImageInfoList = unsafe extern "C" fn(
    *mut c_void,
    *const c_int,
    *const c_char,
    usize,
    *mut *mut c_char,
    *mut c_int,
    *mut RbdMirrorImageInfo,
    *mut usize,
) -> c_int;
type ImageInfoListCleanup = unsafe extern "C" fn(*mut *mut c_char, *mut RbdMirrorImageInfo, usize);
type ImageStatusList = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    usize,
    *mut *mut c_char,
    *mut RbdMirrorImageStatus,
    *mut usize,
) -> c_int;
type ImageStatusListCleanup =
    unsafe extern "C" fn(*mut *mut c_char, *mut RbdMirrorImageStatus, usize);
type GlobalStatusList = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    usize,
    *mut *mut c_char,
    *mut RbdMirrorImageGlobalStatus,
    *mut usize,
) -> c_int;
type GlobalStatusListCleanup =
    unsafe extern "C" fn(*mut *mut c_char, *mut RbdMirrorImageGlobalStatus, usize);
type InstanceIdList = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    usize,
    *mut *mut c_char,
    *mut *mut c_char,
    *mut usize,
) -> c_int;
type InstanceIdListCleanup = unsafe extern "C" fn(*mut *mut c_char, *mut *mut c_char, usize);
type StatusSummary = unsafe extern "C" fn(*mut c_void, *mut c_int, *mut c_int, *mut usize) -> c_int;
type PeerGetAttributes = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *mut c_char,
    *mut usize,
    *mut c_char,
    *mut usize,
    *mut usize,
) -> c_int;
type PeerSetAttributes =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, *const c_char, usize) -> c_int;

// ---- bodies (testable through fakes standing in for the C core) ----

/// Body of `mirror_mode_get` (W).
fn mode_get_body(io: *mut c_void, mode: *mut c_int, get: ModeGet) -> c_int {
    unsafe { get(io, mode) }
}

/// Body of `mirror_mode_set` (W).
fn mode_set_body(io: *mut c_void, mode: c_int, set: ModeSet) -> c_int {
    unsafe { set(io, mode) }
}

/// The NUL-terminated bytes of one C core uuid reply (36 bytes + NUL).
fn uuid_bytes(buffer: &[u8]) -> &[u8] {
    &buffer[..buffer.iter().position(|b| *b == 0).unwrap_or(buffer.len())]
}

/// Body of `mirror_peer_add` (S-out S-in `set-any`): the uuid is assigned
/// before the add, so a failed add leaves an unused uuid (spec section 13,
/// S13 row).
fn peer_add_body(
    io: *mut c_void,
    uuid: *mut GnuString,
    cluster_name: &[u8],
    client_name: &[u8],
    add: PeerAdd,
) -> c_int {
    let Ok(cluster) = cstr_input(cluster_name) else {
        return -libc::EINVAL;
    };
    let Ok(client) = cstr_input(client_name) else {
        return -libc::EINVAL;
    };
    unsafe { GnuString::assign(uuid, NIL_UUID) };
    let mut buffer = vec![0u8; 37];
    let rc = unsafe {
        add(
            io,
            buffer.as_mut_ptr().cast::<c_char>(),
            buffer.len(),
            cluster.as_ptr().cast::<c_char>(),
            client.as_ptr().cast::<c_char>(),
        )
    };
    if rc == 0 {
        unsafe { GnuString::assign(uuid, uuid_bytes(&buffer)) };
    }
    rc
}

/// Body of `mirror_peer_site_add` (S-out S-in `set-any`), with the direction.
fn peer_site_add_body(
    io: *mut c_void,
    uuid: *mut GnuString,
    direction: c_int,
    site_name: &[u8],
    client_name: &[u8],
    add: PeerSiteAdd,
) -> c_int {
    let Ok(site) = cstr_input(site_name) else {
        return -libc::EINVAL;
    };
    let Ok(client) = cstr_input(client_name) else {
        return -libc::EINVAL;
    };
    unsafe { GnuString::assign(uuid, NIL_UUID) };
    let mut buffer = vec![0u8; 37];
    let rc = unsafe {
        add(
            io,
            buffer.as_mut_ptr().cast::<c_char>(),
            buffer.len(),
            direction,
            site.as_ptr().cast::<c_char>(),
            client.as_ptr().cast::<c_char>(),
        )
    };
    if rc == 0 {
        unsafe { GnuString::assign(uuid, uuid_bytes(&buffer)) };
    }
    rc
}

/// Body of `mirror_uuid_get` (S-out `set`; err: cleared to "" on every error,
/// spec section 13, S13 row).
fn uuid_get_body(io: *mut c_void, uuid: *mut GnuString, get: UuidGet) -> c_int {
    match string_probe(
        |buffer, length| unsafe { get(io, buffer, length) },
        -libc::ERANGE,
    ) {
        Ok(bytes) => {
            unsafe { GnuString::assign(uuid, &bytes) };
            0
        }
        Err(rc) => {
            unsafe { GnuString::assign(uuid, b"") };
            rc
        }
    }
}

/// Body of `mirror_site_name_get` (S-out `set`): the C core already maps
/// -ENOENT to the cluster fsid and returns 0 (spec section 13, S13 row). The
/// core refuses a null `name` with -EINVAL, so the read goes through
/// `string_probe_nonnull` (section 3 helpers).
fn site_name_get_body(cluster: *mut c_void, name: *mut GnuString, get: SiteNameGet) -> c_int {
    match string_probe_nonnull(|buffer, length| unsafe { get(cluster, buffer, length) }) {
        Ok(bytes) => {
            unsafe { GnuString::assign(name, &bytes) };
            0
        }
        Err(rc) => rc,
    }
}

/// Body of `mirror_site_name_set` (S-in).
fn site_name_set_body(cluster: *mut c_void, name: &[u8], set: SiteNameSet) -> c_int {
    let Ok(name) = cstr_input(name) else {
        return -libc::EINVAL;
    };
    unsafe { set(cluster, name.as_ptr().cast::<c_char>()) }
}

/// Body of `mirror_remote_namespace_get` (S-out `set`): the C core already
/// maps -ENOENT/-EOPNOTSUPP to the selected namespace and returns 0 (spec
/// section 13, S13 row).
fn remote_namespace_get_body(
    io: *mut c_void,
    namespace: *mut GnuString,
    get: RemoteNamespaceGet,
) -> c_int {
    match string_probe(
        |buffer, length| unsafe { get(io, buffer, length) },
        -libc::ERANGE,
    ) {
        Ok(bytes) => {
            unsafe { GnuString::assign(namespace, &bytes) };
            0
        }
        Err(rc) => rc,
    }
}

/// Body of `mirror_remote_namespace_set` (S-in).
fn remote_namespace_set_body(io: *mut c_void, namespace: &[u8], set: RemoteNamespaceSet) -> c_int {
    let Ok(namespace) = cstr_input(namespace) else {
        return -libc::EINVAL;
    };
    unsafe { set(io, namespace.as_ptr().cast::<c_char>()) }
}

/// Body of `mirror_peer_bootstrap_create` (S-out `set`; err: untouched).
fn bootstrap_create_body(io: *mut c_void, token: *mut GnuString, create: BootstrapCreate) -> c_int {
    match string_probe(
        |buffer, length| unsafe { create(io, buffer, length) },
        -libc::ERANGE,
    ) {
        Ok(bytes) => {
            unsafe { GnuString::assign(token, &bytes) };
            0
        }
        Err(rc) => rc,
    }
}

/// Body of `mirror_peer_bootstrap_import` (S-in).
fn bootstrap_import_body(
    io: *mut c_void,
    direction: c_int,
    token: &[u8],
    import: BootstrapImport,
) -> c_int {
    let Ok(token) = cstr_input(token) else {
        return -libc::EINVAL;
    };
    unsafe { import(io, direction, token.as_ptr().cast::<c_char>()) }
}

/// Body of `mirror_peer_remove` / `mirror_peer_site_remove` (S-in).
fn peer_remove_body(io: *mut c_void, uuid: &[u8], remove: StringSet) -> c_int {
    let Ok(uuid) = cstr_input(uuid) else {
        return -libc::EINVAL;
    };
    unsafe { remove(io, uuid.as_ptr().cast::<c_char>()) }
}

/// Body of `mirror_peer_set_client` / `mirror_peer_set_cluster` /
/// `mirror_peer_site_set_name` / `mirror_peer_site_set_client_name` (S-in x2).
fn two_string_set_body(io: *mut c_void, uuid: &[u8], value: &[u8], set: TwoStringSet) -> c_int {
    let Ok(uuid) = cstr_input(uuid) else {
        return -libc::EINVAL;
    };
    let Ok(value) = cstr_input(value) else {
        return -libc::EINVAL;
    };
    unsafe {
        set(
            io,
            uuid.as_ptr().cast::<c_char>(),
            value.as_ptr().cast::<c_char>(),
        )
    }
}

/// Body of `mirror_peer_site_set_direction` (S-in).
fn peer_site_set_direction_body(
    io: *mut c_void,
    uuid: &[u8],
    direction: c_int,
    set: PeerSiteSetDirection,
) -> c_int {
    let Ok(uuid) = cstr_input(uuid) else {
        return -libc::EINVAL;
    };
    unsafe { set(io, uuid.as_ptr().cast::<c_char>(), direction) }
}

/// Read one `rbd_mirror_peer_list` array through [read_growing]: it grows on
/// `-ERANGE` when the peer set changed between probe and read, and hands back
/// the filled caller-owned C array.
///
/// # Safety
/// `io` is a live ioctx.
unsafe fn probe_peers(io: *mut c_void, get: PeerList) -> Result<Vec<RbdMirrorPeer>, c_int> {
    let filled = read_growing(
        "mirror peer list",
        0,
        RbdMirrorPeer {
            uuid: null_mut(),
            cluster_name: null_mut(),
            client_name: null_mut(),
        },
        |pointer, capacity| {
            let Ok(mut count) = c_int::try_from(*capacity) else {
                return -libc::EIO;
            };
            let status = unsafe { get(io, pointer, &mut count) };
            *capacity = count.max(0) as usize;
            status
        },
    )?;
    let mut entries = filled.entries;
    entries.truncate(filled.count.min(entries.len()));
    Ok(entries)
}

/// Read one `rbd_mirror_peer_site_list` array (probe/grow as `probe_peers`).
///
/// # Safety
/// `io` is a live ioctx.
unsafe fn probe_peer_sites(
    io: *mut c_void,
    get: PeerSiteList,
) -> Result<Vec<RbdMirrorPeerSite>, c_int> {
    let filled = read_growing(
        "mirror peer site list",
        0,
        RbdMirrorPeerSite {
            uuid: null_mut(),
            direction: 0,
            site_name: null_mut(),
            mirror_uuid: null_mut(),
            client_name: null_mut(),
            last_seen: 0,
        },
        |pointer, capacity| {
            let Ok(mut count) = c_int::try_from(*capacity) else {
                return -libc::EIO;
            };
            let status = unsafe { get(io, pointer, &mut count) };
            *capacity = count.max(0) as usize;
            status
        },
    )?;
    let mut entries = filled.entries;
    entries.truncate(filled.count.min(entries.len()));
    Ok(entries)
}

/// Body of `mirror_peer_list` (V rep-ok: cleared on success; err: untouched,
/// spec section 13, S13 row).
fn peer_list_body(
    io: *mut c_void,
    peers: *mut GnuVector<MirrorPeer>,
    get: PeerList,
    cleanup: PeerListCleanup,
) -> c_int {
    let entries = match unsafe { probe_peers(io, get) } {
        Ok(entries) => entries,
        Err(rc) => return rc,
    };
    unsafe { GnuVector::clear(peers) };
    for entry in &entries {
        unsafe {
            GnuVector::push_with(peers, |slot| {
                GnuString::construct_from(&raw mut (*slot).uuid, cstr_bytes(entry.uuid));
                GnuString::construct_from(
                    &raw mut (*slot).cluster_name,
                    cstr_bytes(entry.cluster_name),
                );
                GnuString::construct_from(
                    &raw mut (*slot).client_name,
                    cstr_bytes(entry.client_name),
                );
            });
        }
    }
    unsafe { cleanup(entries.as_ptr().cast_mut(), entries.len() as c_int) };
    0
}

/// Body of `mirror_peer_site_list` (V rep-ok, spec section 13, S13 row).
fn peer_site_list_body(
    io: *mut c_void,
    peers: *mut GnuVector<MirrorPeerSite>,
    get: PeerSiteList,
    cleanup: PeerSiteListCleanup,
) -> c_int {
    let entries = match unsafe { probe_peer_sites(io, get) } {
        Ok(entries) => entries,
        Err(rc) => return rc,
    };
    unsafe { GnuVector::clear(peers) };
    for entry in &entries {
        unsafe {
            GnuVector::push_with(peers, |slot| {
                GnuString::construct_from(&raw mut (*slot).uuid, cstr_bytes(entry.uuid));
                (*slot).direction = entry.direction;
                GnuString::construct_from(&raw mut (*slot).site_name, cstr_bytes(entry.site_name));
                GnuString::construct_from(
                    &raw mut (*slot).mirror_uuid,
                    cstr_bytes(entry.mirror_uuid),
                );
                GnuString::construct_from(
                    &raw mut (*slot).client_name,
                    cstr_bytes(entry.client_name),
                );
                (*slot).last_seen = entry.last_seen;
            });
        }
    }
    unsafe { cleanup(entries.as_ptr().cast_mut(), entries.len() as c_int) };
    0
}

/// Body of `mirror_image_info_list` (M S-in rep: cleared first; err:
/// cleared/partial, spec section 13, S13 row). The C core fills up to `max`
/// entries and never returns -ERANGE, so no grow loop is needed.
fn image_info_list_body(
    io: *mut c_void,
    mode_filter: *const c_int,
    start: &[u8],
    max: u64,
    map: *mut GnuMap<GnuString, GnuPair<i32, MirrorImageInfo>>,
    get: ImageInfoList,
    cleanup: ImageInfoListCleanup,
) -> c_int {
    let Ok(start) = cstr_input(start) else {
        return -libc::EINVAL;
    };
    unsafe { GnuMap::clear(map) };
    let max = max as usize;
    let mut image_ids = vec![null_mut(); max];
    let mut mode_entries = vec![0i32; max];
    let mut info_entries = vec![
        RbdMirrorImageInfo {
            global_id: null_mut(),
            state: 0,
            primary: false,
        };
        max
    ];
    let mut num_entries = 0usize;
    let rc = unsafe {
        get(
            io,
            mode_filter,
            start.as_ptr().cast::<c_char>(),
            max,
            image_ids.as_mut_ptr(),
            mode_entries.as_mut_ptr(),
            info_entries.as_mut_ptr(),
            &mut num_entries,
        )
    };
    if rc < 0 {
        return rc;
    }
    if num_entries > max {
        // The core is not fully trusted: a count above the caller's `max`
        // would index past the arrays we allocated. Free every slot the core
        // could have written into (unwritten slots are null, a no-op for the
        // cleanup) and report an internal error.
        unsafe { cleanup(image_ids.as_mut_ptr(), info_entries.as_mut_ptr(), max) };
        return -libc::EIO;
    }
    for slot in 0..num_entries {
        let key = unsafe { cstr_bytes(image_ids[slot]) };
        let mode = mode_entries[slot];
        let info = &info_entries[slot];
        unsafe {
            GnuMap::insert_with(map, key, |pair| {
                (*pair).first = mode;
                GnuString::construct_from(
                    &raw mut (*pair).second.global_id,
                    cstr_bytes(info.global_id),
                );
                (*pair).second.state = info.state;
                (*pair).second.primary = info.primary;
            });
        }
    }
    unsafe {
        cleanup(
            image_ids.as_mut_ptr(),
            info_entries.as_mut_ptr(),
            num_entries,
        )
    };
    0
}

/// Body of `mirror_image_status_list` (M S-in rep-ok: cleared on success,
/// err: untouched, spec section 13, S13 row). The C core reports -ERANGE
/// without the required count, so the capacity doubles.
fn image_status_list_body(
    io: *mut c_void,
    start: &[u8],
    max: u64,
    map: *mut GnuMap<GnuString, MirrorImageStatus>,
    get: ImageStatusList,
    cleanup: ImageStatusListCleanup,
) -> c_int {
    let Ok(start) = cstr_input(start) else {
        return -libc::EINVAL;
    };
    let max = max as usize;
    if max == 0 {
        // rep-ok: on success the map is cleared, so an empty max clears it
        // and returns 0 (spec section 13, S13 row).
        unsafe { GnuMap::clear(map) };
        return 0;
    }
    let empty = RbdMirrorImageStatus {
        name: null_mut(),
        info: RbdMirrorImageInfo {
            global_id: null_mut(),
            state: 0,
            primary: false,
        },
        state: 0,
        description: null_mut(),
        last_update: 0,
        up: false,
    };
    let (mut image_ids, mut images, len) =
        match grow_status_list(io, &start, max, empty, get, cleanup) {
            Ok(value) => value,
            Err(rc) => return rc,
        };
    unsafe { GnuMap::clear(map) };
    for slot in 0..len {
        let key = unsafe { cstr_bytes(image_ids[slot]) };
        let status = &images[slot];
        unsafe {
            GnuMap::insert_with(map, key, |slot| {
                GnuString::construct_from(&raw mut (*slot).name, cstr_bytes(status.name));
                GnuString::construct_from(
                    &raw mut (*slot).info.global_id,
                    cstr_bytes(status.info.global_id),
                );
                (*slot).info.state = status.info.state;
                (*slot).info.primary = status.info.primary;
                (*slot).state = status.state;
                GnuString::construct_from(
                    &raw mut (*slot).description,
                    cstr_bytes(status.description),
                );
                (*slot).last_update = status.last_update;
                (*slot).up = status.up;
            });
        }
    }
    unsafe { cleanup(image_ids.as_mut_ptr(), images.as_mut_ptr(), len) };
    0
}

/// Body of `mirror_image_global_status_list` (M S-in app: no clear,
/// `operator[]` merges and `site_statuses` is appended; err: untouched, spec
/// section 13, S13 row). Reusing a non-empty map therefore duplicates site
/// statuses (stock quirk, matched).
fn global_status_list_body(
    io: *mut c_void,
    start: &[u8],
    max: u64,
    map: *mut GnuMap<GnuString, MirrorImageGlobalStatus>,
    get: GlobalStatusList,
    cleanup: GlobalStatusListCleanup,
) -> c_int {
    let Ok(start) = cstr_input(start) else {
        return -libc::EINVAL;
    };
    let max = max as usize;
    if max == 0 {
        return 0;
    }
    let empty = RbdMirrorImageGlobalStatus {
        name: null_mut(),
        info: RbdMirrorImageInfo {
            global_id: null_mut(),
            state: 0,
            primary: false,
        },
        site_statuses_count: 0,
        site_statuses: null_mut(),
    };
    let (mut image_ids, mut images, len) =
        match grow_status_list(io, &start, max, empty, get, cleanup) {
            Ok(value) => value,
            Err(rc) => return rc,
        };
    for slot in 0..len {
        let key = unsafe { cstr_bytes(image_ids[slot]) };
        let status = &images[slot];
        // `operator[]`: create the entry when absent, keep it when present.
        let present = !unsafe { GnuMap::get(map, key) }.is_null();
        if !present {
            unsafe {
                GnuMap::insert_with(map, key, |slot| {
                    GnuString::construct_from(&raw mut (*slot).name, cstr_bytes(status.name));
                    GnuString::construct_from(
                        &raw mut (*slot).info.global_id,
                        cstr_bytes(status.info.global_id),
                    );
                    (*slot).info.state = status.info.state;
                    (*slot).info.primary = status.info.primary;
                    GnuVector::construct(&raw mut (*slot).site_statuses);
                });
            }
        }
        // `site_statuses` is appended on every pass.
        let entry = unsafe { GnuMap::get(map, key) };
        for site_slot in 0..status.site_statuses_count as usize {
            let site = unsafe { &*status.site_statuses.add(site_slot) };
            unsafe {
                GnuVector::push_with(&raw mut (*entry).site_statuses, |out| {
                    GnuString::construct_from(
                        &raw mut (*out).mirror_uuid,
                        cstr_bytes(site.mirror_uuid),
                    );
                    (*out).state = site.state;
                    GnuString::construct_from(
                        &raw mut (*out).description,
                        cstr_bytes(site.description),
                    );
                    (*out).last_update = site.last_update;
                    (*out).up = site.up;
                });
            }
        }
    }
    unsafe { cleanup(image_ids.as_mut_ptr(), images.as_mut_ptr(), len) };
    0
}

/// Body of `mirror_image_instance_id_list` (M S-in app: no clear, entries
/// merged; err: untouched, spec section 13, S13 row).
fn instance_id_list_body(
    io: *mut c_void,
    start: &[u8],
    max: u64,
    map: *mut GnuMap<GnuString, GnuString>,
    get: InstanceIdList,
    cleanup: InstanceIdListCleanup,
) -> c_int {
    let Ok(start) = cstr_input(start) else {
        return -libc::EINVAL;
    };
    let max = max as usize;
    if max == 0 {
        return 0;
    }
    let mut capacity = max;
    let (mut image_ids, mut instance_ids, len) = loop {
        let mut image_ids = vec![null_mut(); capacity];
        let mut instance_ids = vec![null_mut(); capacity];
        let mut len = 0usize;
        let rc = unsafe {
            get(
                io,
                start.as_ptr().cast::<c_char>(),
                capacity,
                image_ids.as_mut_ptr(),
                instance_ids.as_mut_ptr(),
                &mut len,
            )
        };
        if rc == -libc::ERANGE {
            if capacity > usize::MAX / 2 {
                return -libc::EIO;
            }
            capacity *= 2;
            continue;
        }
        if rc < 0 {
            return rc;
        }
        break (image_ids, instance_ids, len);
    };
    for slot in 0..len {
        let key = unsafe { cstr_bytes(image_ids[slot]) };
        let value = unsafe { cstr_bytes(instance_ids[slot]) };
        unsafe {
            GnuMap::insert_with(map, key, |slot| {
                GnuString::construct_from(slot, value);
            });
        }
    }
    unsafe { cleanup(image_ids.as_mut_ptr(), instance_ids.as_mut_ptr(), len) };
    0
}

/// Body of `mirror_image_status_summary` (M app: no clear, per-state entries
/// merged; err: untouched, spec section 13, S13 row). The C core reports
/// -ERANGE without the required count, so the capacity doubles.
fn status_summary_body(io: *mut c_void, map: *mut GnuMap<i32, i32>, get: StatusSummary) -> c_int {
    let mut capacity = 8usize;
    let (states, counts, len) = loop {
        let mut states = vec![0i32; capacity];
        let mut counts = vec![0i32; capacity];
        let mut maxlen = capacity;
        let rc = unsafe { get(io, states.as_mut_ptr(), counts.as_mut_ptr(), &mut maxlen) };
        if rc == -libc::ERANGE {
            if capacity > usize::MAX / 2 {
                return -libc::EIO;
            }
            capacity *= 2;
            continue;
        }
        if rc < 0 {
            return rc;
        }
        break (states, counts, maxlen);
    };
    for slot in 0..len {
        let state = states[slot];
        let count = counts[slot];
        let existing = unsafe { GnuMap::get(map, &state) };
        if existing.is_null() {
            unsafe { GnuMap::insert_with(map, &state, |slot| *slot = count) };
        } else {
            unsafe {
                let current = *existing;
                *existing = current.saturating_add(count);
            }
        }
    }
    0
}

/// Body of `mirror_peer_get_attributes` / `mirror_peer_site_get_attributes`
/// (M S-in rep: cleared first; err: cleared, spec section 13, S13 row). The
/// C core reports the required key/value buffer sizes on -ERANGE, so probe
/// with zero capacity and grow once.
fn peer_get_attributes_body(
    io: *mut c_void,
    uuid: &[u8],
    map: *mut GnuMap<GnuString, GnuString>,
    get: PeerGetAttributes,
) -> c_int {
    let Ok(uuid) = cstr_input(uuid) else {
        return -libc::EINVAL;
    };
    unsafe { GnuMap::clear(map) };
    let mut key_len = 0usize;
    let mut val_len = 0usize;
    let mut count = 0usize;
    let mut keys: Vec<u8> = Vec::new();
    let mut values: Vec<u8> = Vec::new();
    let rc = loop {
        keys.resize(key_len, 0);
        values.resize(val_len, 0);
        let rc = unsafe {
            get(
                io,
                uuid.as_ptr().cast::<c_char>(),
                keys.as_mut_ptr().cast::<c_char>(),
                &mut key_len,
                values.as_mut_ptr().cast::<c_char>(),
                &mut val_len,
                &mut count,
            )
        };
        if rc != -libc::ERANGE {
            break rc;
        }
        if key_len == 0 && val_len == 0 {
            return -libc::EIO;
        }
    };
    if rc < 0 {
        return rc;
    }
    let mut key_offset = 0usize;
    let mut val_offset = 0usize;
    for _ in 0..count {
        if key_offset >= keys.len() || val_offset >= values.len() {
            // The core is not fully trusted: it reported more strings than its
            // buffers hold. Drop what this call filled rather than slice past
            // the end, and report an internal error.
            unsafe { GnuMap::clear(map) };
            return -libc::EIO;
        }
        let key_end = key_offset + keys[key_offset..].iter().position(|b| *b == 0).unwrap_or(0);
        let key = &keys[key_offset..key_end];
        let val_end = val_offset
            + values[val_offset..]
                .iter()
                .position(|b| *b == 0)
                .unwrap_or(0);
        let value = &values[val_offset..val_end];
        unsafe {
            GnuMap::insert_with(map, key, |slot| {
                GnuString::construct_from(slot, value);
            });
        }
        key_offset = key_end + 1;
        val_offset = val_end + 1;
    }
    0
}

/// Body of `mirror_peer_set_attributes` / `mirror_peer_site_set_attributes`
/// (M in S-in): the map is walked in ascending key order and handed to the C
/// core as two NUL-terminated string arrays.
fn peer_set_attributes_body(
    io: *mut c_void,
    uuid: &[u8],
    map: *const GnuMap<GnuString, GnuString>,
    set: PeerSetAttributes,
) -> c_int {
    let Ok(uuid) = cstr_input(uuid) else {
        return -libc::EINVAL;
    };
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut values: Vec<Vec<u8>> = Vec::new();
    let iter = unsafe { GnuMap::iter(map as *mut GnuMap<GnuString, GnuString>) };
    for (key, value) in iter {
        keys.push(unsafe { GnuString::as_bytes(key) }.to_vec());
        values.push(unsafe { GnuString::as_bytes(value) }.to_vec());
    }
    let mut key_array: Vec<u8> = Vec::new();
    let mut val_array: Vec<u8> = Vec::new();
    for key in &keys {
        key_array.extend_from_slice(key);
        key_array.push(0);
    }
    for value in &values {
        val_array.extend_from_slice(value);
        val_array.push(0);
    }
    unsafe {
        set(
            io,
            uuid.as_ptr().cast::<c_char>(),
            key_array.as_ptr().cast::<c_char>(),
            val_array.as_ptr().cast::<c_char>(),
            keys.len(),
        )
    }
}

// ---- the grow helper shared by the status/global-status lists ----

/// Probe/grow one `max`-capacity status list that reports -ERANGE without the
/// required count: the capacity doubles until the C core fits. Returns the
/// filled caller-owned C arrays (image ids and value structs) and their
/// length; the caller frees them with the matching C cleanup.
fn grow_status_list<T>(
    io: *mut c_void,
    start: &[u8],
    max: usize,
    empty: T,
    get: unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        usize,
        *mut *mut c_char,
        *mut T,
        *mut usize,
    ) -> c_int,
    cleanup: unsafe extern "C" fn(*mut *mut c_char, *mut T, usize),
) -> Result<(Vec<*mut c_char>, Vec<T>, usize), c_int>
where
    T: Copy,
{
    let mut capacity = max;
    loop {
        let mut image_ids = vec![null_mut(); capacity];
        let mut images = vec![empty; capacity];
        let mut len = 0usize;
        let rc = unsafe {
            get(
                io,
                start.as_ptr().cast::<c_char>(),
                capacity,
                image_ids.as_mut_ptr(),
                images.as_mut_ptr(),
                &mut len,
            )
        };
        if rc == -libc::ERANGE {
            if capacity > usize::MAX / 2 {
                return Err(-libc::EIO);
            }
            capacity *= 2;
            continue;
        }
        if rc < 0 {
            return Err(rc);
        }
        if len > capacity {
            // The core is not fully trusted: a length above the arrays it was
            // given would index past them. Free every slot it could have
            // written (unwritten slots are null, a no-op for the cleanup) and
            // report an internal error.
            unsafe { cleanup(image_ids.as_mut_ptr(), images.as_mut_ptr(), capacity) };
            return Err(-libc::EIO);
        }
        image_ids.truncate(len);
        images.truncate(len);
        return Ok((image_ids, images, len));
    }
}

// ---- exports ----

/// `RBD::mirror_mode_get(IoCtx&, rbd_mirror_mode_t*)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `mode` is writable for one
/// `int`.
#[unsafe(export_name = "_ZN6librbd3RBD15mirror_mode_getERN8librados7v14_2_05IoCtxEP17rbd_mirror_mode_t")]
pub unsafe extern "C-unwind" fn rbd_mirror_mode_get_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    mode: *mut c_int,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || mode.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || mode_get_body(io, mode, rbd_mirror_mode_get))
}

/// `RBD::mirror_mode_set(IoCtx&, rbd_mirror_mode_t)`: W.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`.
#[unsafe(export_name = "_ZN6librbd3RBD15mirror_mode_setERN8librados7v14_2_05IoCtxE17rbd_mirror_mode_t")]
pub unsafe extern "C-unwind" fn rbd_mirror_mode_set_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    mode: c_int,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || mode_set_body(io, mode, rbd_mirror_mode_set))
}

/// `RBD::mirror_peer_add(IoCtx&, string*, string&, string&)`: S-out S-in
/// `set-any`.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `uuid` is a live
/// `std::string`; `cluster_name` and `client_name` are live strings.
#[unsafe(export_name = "_ZN6librbd3RBD15mirror_peer_addERN8librados7v14_2_05IoCtxEPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEERKSA_SD_")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_add_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *mut GnuString,
    cluster_name: *const GnuString,
    client_name: *const GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() || cluster_name.is_null() || client_name.is_null() {
        return -libc::EINVAL;
    }
    let cluster = unsafe { GnuString::as_bytes(cluster_name) }.to_vec();
    let client = unsafe { GnuString::as_bytes(client_name) }.to_vec();
    guarded(-libc::EIO, || {
        peer_add_body(io, uuid, &cluster, &client, rbd_mirror_peer_add)
    })
}

/// `RBD::mirror_uuid_get(IoCtx&, string*)`: S-out `set`; err: cleared to "".
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `uuid` is a live
/// `std::string`.
#[unsafe(export_name = "_ZN6librbd3RBD15mirror_uuid_getERN8librados7v14_2_05IoCtxEPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_uuid_get_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *mut GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || uuid_get_body(io, uuid, rbd_mirror_uuid_get))
}

/// `RBD::mirror_peer_list(IoCtx&, vector<mirror_peer_t>*)`: V rep-ok.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `peers` is a live
/// `std::vector`.
#[unsafe(export_name = "_ZN6librbd3RBD16mirror_peer_listERN8librados7v14_2_05IoCtxEPSt6vectorINS_13mirror_peer_tESaIS6_EE")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_list_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    peers: *mut GnuVector<MirrorPeer>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || peers.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        peer_list_body(
            io,
            peers,
            rbd_mirror_peer_list,
            rbd_mirror_peer_list_cleanup,
        )
    })
}

/// `RBD::mirror_peer_remove(IoCtx&, string&)`: S-in.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `uuid` is a live string.
#[unsafe(export_name = "_ZN6librbd3RBD18mirror_peer_removeERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_remove_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *const GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() {
        return -libc::EINVAL;
    }
    let uuid = unsafe { GnuString::as_bytes(uuid) }.to_vec();
    guarded(-libc::EIO, || {
        peer_remove_body(io, &uuid, rbd_mirror_peer_remove)
    })
}

/// `RBD::mirror_peer_site_add(IoCtx&, string*, rbd_mirror_peer_direction_t, string&, string&)`:
/// S-out S-in `set-any`.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `uuid` is a live
/// `std::string`; `site_name` and `client_name` are live strings.
#[unsafe(export_name = "_ZN6librbd3RBD20mirror_peer_site_addERN8librados7v14_2_05IoCtxEPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE27rbd_mirror_peer_direction_tRKSA_SE_")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_site_add_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *mut GnuString,
    direction: c_int,
    site_name: *const GnuString,
    client_name: *const GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() || site_name.is_null() || client_name.is_null() {
        return -libc::EINVAL;
    }
    let site = unsafe { GnuString::as_bytes(site_name) }.to_vec();
    let client = unsafe { GnuString::as_bytes(client_name) }.to_vec();
    guarded(-libc::EIO, || {
        peer_site_add_body(
            io,
            uuid,
            direction,
            &site,
            &client,
            rbd_mirror_peer_site_add,
        )
    })
}

/// `RBD::mirror_site_name_get(Rados&, string*)`: Rados& first word (the
/// `rados_t`, see [rados_handle]); S-out `set`.
///
/// # Safety
/// `rados` is a live `librados::Rados&`; a non-null `name` is a live
/// `std::string`.
#[unsafe(export_name = "_ZN6librbd3RBD20mirror_site_name_getERN8librados7v14_2_05RadosEPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_site_name_get_cxx(
    _this: *mut c_void,
    rados: *mut c_void,
    name: *mut GnuString,
) -> c_int {
    let cluster = unsafe { rados_handle(rados) };
    if cluster.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        site_name_get_body(cluster, name, rbd_mirror_site_name_get)
    })
}

/// `RBD::mirror_site_name_set(Rados&, string&)`: Rados& first word (the
/// `rados_t`, see [rados_handle]); S-in.
///
/// # Safety
/// `rados` is a live `librados::Rados&`; a non-null `name` is a live string.
#[unsafe(export_name = "_ZN6librbd3RBD20mirror_site_name_setERN8librados7v14_2_05RadosERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_site_name_set_cxx(
    _this: *mut c_void,
    rados: *mut c_void,
    name: *const GnuString,
) -> c_int {
    let cluster = unsafe { rados_handle(rados) };
    if cluster.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { GnuString::as_bytes(name) }.to_vec();
    guarded(-libc::EIO, || {
        site_name_set_body(cluster, &name, rbd_mirror_site_name_set)
    })
}

/// `RBD::mirror_peer_site_list(IoCtx&, vector<mirror_peer_site_t>*)`: V
/// rep-ok.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `peers` is a live
/// `std::vector`.
#[unsafe(export_name = "_ZN6librbd3RBD21mirror_peer_site_listERN8librados7v14_2_05IoCtxEPSt6vectorINS_18mirror_peer_site_tESaIS6_EE")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_site_list_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    peers: *mut GnuVector<MirrorPeerSite>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || peers.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        peer_site_list_body(
            io,
            peers,
            rbd_mirror_peer_site_list,
            rbd_mirror_peer_site_list_cleanup,
        )
    })
}

/// `RBD::mirror_image_info_list(IoCtx&, rbd_mirror_image_mode_t*, string&, u64, map<string, pair<rbd_mirror_image_mode_t, mirror_image_info_t>>*)`:
/// M S-in rep.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `mode_filter` is null or readable; a
/// non-null `start` is a live string and a non-null `map` is a live
/// `std::map`.
#[unsafe(export_name = "_ZN6librbd3RBD22mirror_image_info_listERN8librados7v14_2_05IoCtxEP23rbd_mirror_image_mode_tRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEmPSt3mapISC_St4pairIS5_NS_19mirror_image_info_tEESt4lessISC_ESaISG_ISD_SI_EEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_image_info_list_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    mode_filter: *const c_int,
    start: *const GnuString,
    max: u64,
    map: *mut GnuMap<GnuString, GnuPair<i32, MirrorImageInfo>>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || start.is_null() || map.is_null() {
        return -libc::EINVAL;
    }
    let start = unsafe { GnuString::as_bytes(start) }.to_vec();
    guarded(-libc::EIO, || {
        image_info_list_body(
            io,
            mode_filter,
            &start,
            max,
            map,
            rbd_mirror_image_info_list,
            rbd_mirror_image_info_list_cleanup,
        )
    })
}

/// `RBD::mirror_peer_set_client(IoCtx&, string&, string&)`: S-in.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `uuid` and `client_name` are live
/// strings.
#[unsafe(export_name = "_ZN6librbd3RBD22mirror_peer_set_clientERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESC_")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_set_client_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *const GnuString,
    client_name: *const GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() || client_name.is_null() {
        return -libc::EINVAL;
    }
    let uuid = unsafe { GnuString::as_bytes(uuid) }.to_vec();
    let client = unsafe { GnuString::as_bytes(client_name) }.to_vec();
    guarded(-libc::EIO, || {
        two_string_set_body(io, &uuid, &client, rbd_mirror_peer_set_client)
    })
}

/// `RBD::mirror_peer_set_cluster(IoCtx&, string&, string&)`: S-in.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `uuid` and `cluster_name` are live
/// strings.
#[unsafe(export_name = "_ZN6librbd3RBD23mirror_peer_set_clusterERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESC_")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_set_cluster_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *const GnuString,
    cluster_name: *const GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() || cluster_name.is_null() {
        return -libc::EINVAL;
    }
    let uuid = unsafe { GnuString::as_bytes(uuid) }.to_vec();
    let cluster = unsafe { GnuString::as_bytes(cluster_name) }.to_vec();
    guarded(-libc::EIO, || {
        two_string_set_body(io, &uuid, &cluster, rbd_mirror_peer_set_cluster)
    })
}

/// `RBD::mirror_peer_site_remove(IoCtx&, string&)`: S-in.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `uuid` is a live string.
#[unsafe(export_name = "_ZN6librbd3RBD23mirror_peer_site_removeERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_site_remove_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *const GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() {
        return -libc::EINVAL;
    }
    let uuid = unsafe { GnuString::as_bytes(uuid) }.to_vec();
    guarded(-libc::EIO, || {
        peer_remove_body(io, &uuid, rbd_mirror_peer_site_remove)
    })
}

/// `RBD::mirror_image_status_list(IoCtx&, string&, u64, map<string, mirror_image_status_t>*)`:
/// M S-in rep-ok.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `start` is a live string and
/// a non-null `map` is a live `std::map`.
#[unsafe(export_name = "_ZN6librbd3RBD24mirror_image_status_listERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEmPSt3mapISA_NS_21mirror_image_status_tESt4lessISA_ESaISt4pairISB_SE_EEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_image_status_list_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    start: *const GnuString,
    max: u64,
    map: *mut GnuMap<GnuString, MirrorImageStatus>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || start.is_null() || map.is_null() {
        return -libc::EINVAL;
    }
    let start = unsafe { GnuString::as_bytes(start) }.to_vec();
    guarded(-libc::EIO, || {
        image_status_list_body(
            io,
            &start,
            max,
            map,
            rbd_mirror_image_status_list,
            rbd_mirror_image_status_list_cleanup,
        )
    })
}

/// `RBD::mirror_peer_site_set_name(IoCtx&, string&, string&)`: S-in.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `uuid` and `site_name` are live
/// strings.
#[unsafe(export_name = "_ZN6librbd3RBD25mirror_peer_site_set_nameERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESC_")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_site_set_name_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *const GnuString,
    site_name: *const GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() || site_name.is_null() {
        return -libc::EINVAL;
    }
    let uuid = unsafe { GnuString::as_bytes(uuid) }.to_vec();
    let site = unsafe { GnuString::as_bytes(site_name) }.to_vec();
    guarded(-libc::EIO, || {
        two_string_set_body(io, &uuid, &site, rbd_mirror_peer_site_set_name)
    })
}

/// `RBD::mirror_peer_get_attributes(IoCtx&, string&, map<string, string>*)`:
/// M S-in rep.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `uuid` is a live string and
/// a non-null `map` is a live `std::map`.
#[unsafe(export_name = "_ZN6librbd3RBD26mirror_peer_get_attributesERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSt3mapISA_SA_St4lessISA_ESaISt4pairISB_SA_EEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_get_attributes_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *const GnuString,
    map: *mut GnuMap<GnuString, GnuString>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() || map.is_null() {
        return -libc::EINVAL;
    }
    let uuid = unsafe { GnuString::as_bytes(uuid) }.to_vec();
    guarded(-libc::EIO, || {
        peer_get_attributes_body(io, &uuid, map, rbd_mirror_peer_get_attributes)
    })
}

/// `RBD::mirror_peer_set_attributes(IoCtx&, string&, map<string, string>&)`:
/// M in S-in.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `uuid` is a live string and
/// a non-null `map` is a live `std::map`.
#[unsafe(export_name = "_ZN6librbd3RBD26mirror_peer_set_attributesERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEERKSt3mapISA_SA_St4lessISA_ESaISt4pairISB_SA_EEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_set_attributes_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *const GnuString,
    map: *const GnuMap<GnuString, GnuString>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() || map.is_null() {
        return -libc::EINVAL;
    }
    let uuid = unsafe { GnuString::as_bytes(uuid) }.to_vec();
    guarded(-libc::EIO, || {
        peer_set_attributes_body(io, &uuid, map, rbd_mirror_peer_set_attributes)
    })
}

/// `RBD::mirror_image_status_summary(IoCtx&, map<rbd_mirror_image_status_state_t, int>*)`:
/// M app.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `map` is a live `std::map`.
#[unsafe(export_name = "_ZN6librbd3RBD27mirror_image_status_summaryERN8librados7v14_2_05IoCtxEPSt3mapI31rbd_mirror_image_status_state_tiSt4lessIS6_ESaISt4pairIKS6_iEEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_image_status_summary_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    map: *mut GnuMap<i32, i32>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || map.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        status_summary_body(io, map, rbd_mirror_image_status_summary)
    })
}

/// `RBD::mirror_remote_namespace_get(IoCtx&, string*)`: S-out `set`.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `namespace` is a live
/// `std::string`.
#[unsafe(export_name = "_ZN6librbd3RBD27mirror_remote_namespace_getERN8librados7v14_2_05IoCtxEPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_remote_namespace_get_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    namespace: *mut GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || namespace.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        remote_namespace_get_body(io, namespace, rbd_mirror_remote_namespace_get)
    })
}

/// `RBD::mirror_remote_namespace_set(IoCtx&, string&)`: S-in.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `namespace` is a live
/// string.
#[unsafe(export_name = "_ZN6librbd3RBD27mirror_remote_namespace_setERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_remote_namespace_set_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    namespace: *const GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || namespace.is_null() {
        return -libc::EINVAL;
    }
    let namespace = unsafe { GnuString::as_bytes(namespace) }.to_vec();
    guarded(-libc::EIO, || {
        remote_namespace_set_body(io, &namespace, rbd_mirror_remote_namespace_set)
    })
}

/// `RBD::mirror_peer_bootstrap_create(IoCtx&, string*)`: S-out `set`.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `token` is a live
/// `std::string`.
#[unsafe(export_name = "_ZN6librbd3RBD28mirror_peer_bootstrap_createERN8librados7v14_2_05IoCtxEPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_bootstrap_create_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    token: *mut GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || token.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        bootstrap_create_body(io, token, rbd_mirror_peer_bootstrap_create)
    })
}

/// `RBD::mirror_peer_bootstrap_import(IoCtx&, rbd_mirror_peer_direction_t, string&)`:
/// S-in.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `token` is a live string.
#[unsafe(export_name = "_ZN6librbd3RBD28mirror_peer_bootstrap_importERN8librados7v14_2_05IoCtxE27rbd_mirror_peer_direction_tRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_bootstrap_import_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    direction: c_int,
    token: *const GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || token.is_null() {
        return -libc::EINVAL;
    }
    let token = unsafe { GnuString::as_bytes(token) }.to_vec();
    guarded(-libc::EIO, || {
        bootstrap_import_body(io, direction, &token, rbd_mirror_peer_bootstrap_import)
    })
}

/// `RBD::mirror_image_instance_id_list(IoCtx&, string&, u64, map<string, string>*)`:
/// M S-in app.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `start` is a live string and
/// a non-null `map` is a live `std::map`.
#[unsafe(export_name = "_ZN6librbd3RBD29mirror_image_instance_id_listERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEmPSt3mapISA_SA_St4lessISA_ESaISt4pairISB_SA_EEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_image_instance_id_list_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    start: *const GnuString,
    max: u64,
    map: *mut GnuMap<GnuString, GnuString>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || start.is_null() || map.is_null() {
        return -libc::EINVAL;
    }
    let start = unsafe { GnuString::as_bytes(start) }.to_vec();
    guarded(-libc::EIO, || {
        instance_id_list_body(
            io,
            &start,
            max,
            map,
            rbd_mirror_image_instance_id_list,
            rbd_mirror_image_instance_id_list_cleanup,
        )
    })
}

/// `RBD::mirror_peer_site_set_direction(IoCtx&, string&, rbd_mirror_peer_direction_t)`:
/// S-in.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `uuid` is a live string.
#[unsafe(export_name = "_ZN6librbd3RBD30mirror_peer_site_set_directionERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE27rbd_mirror_peer_direction_t")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_site_set_direction_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *const GnuString,
    direction: c_int,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() {
        return -libc::EINVAL;
    }
    let uuid = unsafe { GnuString::as_bytes(uuid) }.to_vec();
    guarded(-libc::EIO, || {
        peer_site_set_direction_body(io, &uuid, direction, rbd_mirror_peer_site_set_direction)
    })
}

/// `RBD::mirror_image_global_status_list(IoCtx&, string&, u64, map<string, mirror_image_global_status_t>*)`:
/// M S-in app.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `start` is a live string and
/// a non-null `map` is a live `std::map`.
#[unsafe(export_name = "_ZN6librbd3RBD31mirror_image_global_status_listERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEmPSt3mapISA_NS_28mirror_image_global_status_tESt4lessISA_ESaISt4pairISB_SE_EEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_image_global_status_list_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    start: *const GnuString,
    max: u64,
    map: *mut GnuMap<GnuString, MirrorImageGlobalStatus>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || start.is_null() || map.is_null() {
        return -libc::EINVAL;
    }
    let start = unsafe { GnuString::as_bytes(start) }.to_vec();
    guarded(-libc::EIO, || {
        global_status_list_body(
            io,
            &start,
            max,
            map,
            rbd_mirror_image_global_status_list,
            rbd_mirror_image_global_status_list_cleanup,
        )
    })
}

/// `RBD::mirror_peer_site_get_attributes(IoCtx&, string&, map<string, string>*)`:
/// M S-in rep.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `uuid` is a live string and
/// a non-null `map` is a live `std::map`.
#[unsafe(export_name = "_ZN6librbd3RBD31mirror_peer_site_get_attributesERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSt3mapISA_SA_St4lessISA_ESaISt4pairISB_SA_EEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_site_get_attributes_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *const GnuString,
    map: *mut GnuMap<GnuString, GnuString>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() || map.is_null() {
        return -libc::EINVAL;
    }
    let uuid = unsafe { GnuString::as_bytes(uuid) }.to_vec();
    guarded(-libc::EIO, || {
        peer_get_attributes_body(io, &uuid, map, rbd_mirror_peer_site_get_attributes)
    })
}

/// `RBD::mirror_peer_site_set_attributes(IoCtx&, string&, map<string, string>&)`:
/// M in S-in.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; a non-null `uuid` is a live string and
/// a non-null `map` is a live `std::map`.
#[unsafe(export_name = "_ZN6librbd3RBD31mirror_peer_site_set_attributesERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEERKSt3mapISA_SA_St4lessISA_ESaISt4pairISB_SA_EEE")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_site_set_attributes_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *const GnuString,
    map: *const GnuMap<GnuString, GnuString>,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() || map.is_null() {
        return -libc::EINVAL;
    }
    let uuid = unsafe { GnuString::as_bytes(uuid) }.to_vec();
    guarded(-libc::EIO, || {
        peer_set_attributes_body(io, &uuid, map, rbd_mirror_peer_site_set_attributes)
    })
}

/// `RBD::mirror_peer_site_set_client_name(IoCtx&, string&, string&)`: S-in.
///
/// # Safety
/// `io` is a live `librados::IoCtx&`; `uuid` and `client_name` are live
/// strings.
#[unsafe(export_name = "_ZN6librbd3RBD32mirror_peer_site_set_client_nameERN8librados7v14_2_05IoCtxERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESC_")]
pub unsafe extern "C-unwind" fn rbd_mirror_peer_site_set_client_name_cxx(
    _this: *mut c_void,
    io: *mut c_void,
    uuid: *const GnuString,
    client_name: *const GnuString,
) -> c_int {
    let io = unsafe { first_word(io) };
    if io.is_null() || uuid.is_null() || client_name.is_null() {
        return -libc::EINVAL;
    }
    let uuid = unsafe { GnuString::as_bytes(uuid) }.to_vec();
    let client = unsafe { GnuString::as_bytes(client_name) }.to_vec();
    guarded(-libc::EIO, || {
        two_string_set_body(io, &uuid, &client, rbd_mirror_peer_site_set_client_name)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_api::RbdMirrorImageSiteStatus;
    use core::ffi::CStr;
    use std::ffi::CString;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The handle the bodies hand to the core; every fake asserts it, so a
    /// body that drops the handle fails here, not only on a cluster.
    const FAKE_IO: *mut c_void = 0x5eed_0001 as *mut c_void;
    const FAKE_CLUSTER: *mut c_void = 0x5eed_0002 as *mut c_void;

    /// A live-looking `librados::IoCtx&`: its first word is non-null so the
    /// wrappers pass the io check and reach the name/out checks. The word is
    /// never dereferenced because every call is refused before the core.
    fn fake_io_ref() -> *mut c_void {
        static FAKE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x1234_5678);
        FAKE.as_ptr().cast::<c_void>()
    }

    fn string_storage(bytes: &[u8]) -> (Box<[u64; 4]>, *mut GnuString) {
        let mut storage = Box::new([0u64; 4]);
        let string = storage.as_mut_ptr().cast::<GnuString>();
        unsafe {
            GnuString::construct(string);
            GnuString::assign(string, bytes);
        }
        (storage, string)
    }

    fn map_storage() -> (Box<[u64; 6]>, *mut GnuMap<GnuString, GnuString>) {
        let mut storage = Box::new([0u64; 6]);
        let map = storage.as_mut_ptr().cast::<GnuMap<GnuString, GnuString>>();
        unsafe { GnuMap::construct(map) };
        (storage, map)
    }

    // ---- argument checks (spec section 12) ----

    /// Every S13 method on a null `IoCtx` first word is refused before the
    /// core and every out stays untouched.
    #[test]
    fn s13_null_io_is_refused() {
        let io = core::ptr::null_mut();
        let name = c"s13".as_ptr();
        let mut mode = 0;
        let (_token_storage, token) = string_storage(b"sentinel");
        let (map_storage, map) = map_storage();
        let (vec_storage, vec) = peer_vector();
        unsafe {
            assert_eq!(
                rbd_mirror_mode_get_cxx(core::ptr::null_mut(), io, &mut mode),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_mode_set_cxx(core::ptr::null_mut(), io, 1),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_add_cxx(
                    core::ptr::null_mut(),
                    io,
                    token,
                    name.cast::<GnuString>(),
                    name.cast::<GnuString>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_uuid_get_cxx(core::ptr::null_mut(), io, token),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_list_cxx(core::ptr::null_mut(), io, vec),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_remove_cxx(core::ptr::null_mut(), io, name.cast::<GnuString>()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_site_add_cxx(
                    core::ptr::null_mut(),
                    io,
                    token,
                    1,
                    name.cast::<GnuString>(),
                    name.cast::<GnuString>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_site_name_get_cxx(core::ptr::null_mut(), io, token),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_site_name_set_cxx(core::ptr::null_mut(), io, name.cast::<GnuString>()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_site_list_cxx(core::ptr::null_mut(), io, vec.cast()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_image_info_list_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null(),
                    name.cast::<GnuString>(),
                    0,
                    map.cast()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_set_client_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    name.cast::<GnuString>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_set_cluster_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    name.cast::<GnuString>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_site_remove_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_image_status_list_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    0,
                    map.cast()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_site_set_name_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    name.cast::<GnuString>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_get_attributes_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    map
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_set_attributes_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    map
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_image_status_summary_cxx(core::ptr::null_mut(), io, map.cast()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_remote_namespace_get_cxx(core::ptr::null_mut(), io, token),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_remote_namespace_set_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_bootstrap_create_cxx(core::ptr::null_mut(), io, token),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_bootstrap_import_cxx(
                    core::ptr::null_mut(),
                    io,
                    1,
                    name.cast::<GnuString>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_image_instance_id_list_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    0,
                    map
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_site_set_direction_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    1
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_image_global_status_list_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    0,
                    map.cast()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_site_get_attributes_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    map
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_site_set_attributes_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    map
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_site_set_client_name_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    name.cast::<GnuString>()
                ),
                -libc::EINVAL
            );
        }
        unsafe {
            GnuMap::destroy(map);
            GnuVector::destroy(vec);
            GnuString::destroy(token);
        }
        drop(map_storage);
        drop(vec_storage);
    }

    /// Null out-pointers are refused before the core.
    #[test]
    fn s13_null_outs_are_refused() {
        let io = fake_io_ref();
        let name = c"s13".as_ptr();
        let (_token_storage, token) = string_storage(b"sentinel");
        unsafe {
            assert_eq!(
                rbd_mirror_mode_get_cxx(core::ptr::null_mut(), io, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_add_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null_mut(),
                    name.cast::<GnuString>(),
                    name.cast::<GnuString>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_uuid_get_cxx(core::ptr::null_mut(), io, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_list_cxx(core::ptr::null_mut(), io, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_site_add_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null_mut(),
                    1,
                    name.cast::<GnuString>(),
                    name.cast::<GnuString>()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_site_name_get_cxx(core::ptr::null_mut(), io, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_site_list_cxx(core::ptr::null_mut(), io, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_image_info_list_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null(),
                    name.cast::<GnuString>(),
                    0,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_image_status_list_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    0,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_get_attributes_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_image_status_summary_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_remote_namespace_get_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_bootstrap_create_cxx(
                    core::ptr::null_mut(),
                    io,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_image_instance_id_list_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    0,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_image_global_status_list_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    0,
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                rbd_mirror_peer_site_get_attributes_cxx(
                    core::ptr::null_mut(),
                    io,
                    name.cast::<GnuString>(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            // The sentinel token is untouched by the refused calls.
            assert_eq!(GnuString::as_bytes(token), b"sentinel");
        }
        unsafe { GnuString::destroy(token) };
    }

    // ---- bodies against fakes standing in for the C core ----

    fn peer_vector() -> (Box<[u64; 3]>, *mut GnuVector<MirrorPeer>) {
        let mut storage = Box::new([0u64; 3]);
        let vector = storage.as_mut_ptr().cast::<GnuVector<MirrorPeer>>();
        unsafe {
            GnuVector::construct(vector);
            GnuVector::push_with(vector, |slot| {
                GnuString::construct_from(&raw mut (*slot).uuid, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).cluster_name, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).client_name, b"sentinel");
            });
        }
        (storage, vector)
    }

    /// `rbd_mirror_mode_get`: the handle is passed, the mode is written.
    extern "C" fn fake_mode_get(io: *mut c_void, mode: *mut c_int) -> c_int {
        assert_eq!(io, FAKE_IO);
        unsafe { *mode = 2 };
        0
    }

    #[test]
    fn mode_get_passes_the_handle() {
        let mut mode = 0;
        assert_eq!(mode_get_body(FAKE_IO, &mut mode, fake_mode_get), 0);
        assert_eq!(mode, 2);
    }

    /// `rbd_mirror_peer_add`: success writes the core's uuid; a failed add
    /// leaves the nil uuid (set-any).
    extern "C" fn fake_peer_add_ok(
        io: *mut c_void,
        uuid: *mut c_char,
        len: usize,
        _cluster: *const c_char,
        _client: *const c_char,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        assert!(len >= 37);
        let value = b"11111111-2222-3333-4444-555555555555\0";
        unsafe {
            core::ptr::copy_nonoverlapping(value.as_ptr(), uuid.cast::<u8>(), value.len());
        };
        0
    }

    extern "C" fn fake_peer_add_fail(
        io: *mut c_void,
        _uuid: *mut c_char,
        _len: usize,
        _cluster: *const c_char,
        _client: *const c_char,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        -libc::EBUSY
    }

    #[test]
    fn peer_add_set_any() {
        let (_storage, uuid) = string_storage(b"");
        unsafe {
            assert_eq!(
                peer_add_body(FAKE_IO, uuid, b"cluster", b"client", fake_peer_add_ok),
                0
            );
            assert_eq!(
                GnuString::as_bytes(uuid),
                b"11111111-2222-3333-4444-555555555555"
            );
            // A failed add leaves the nil uuid (set-any).
            GnuString::assign(uuid, b"");
            assert_eq!(
                peer_add_body(FAKE_IO, uuid, b"cluster", b"client", fake_peer_add_fail),
                -libc::EBUSY
            );
            assert_eq!(GnuString::as_bytes(uuid), NIL_UUID);
            // An interior NUL name is refused.
            let nul = [b'a', 0, b'b'];
            assert_eq!(
                peer_add_body(FAKE_IO, uuid, &nul, b"client", fake_peer_add_ok),
                -libc::EINVAL
            );
        }
        unsafe { GnuString::destroy(uuid) };
    }

    /// `rbd_mirror_uuid_get`: success assigns; every error clears to "".
    extern "C" fn fake_uuid_get(io: *mut c_void, buffer: *mut c_char, length: *mut usize) -> c_int {
        assert_eq!(io, FAKE_IO);
        const VALUE: &[u8] = b"uuid-value\0";
        let needed = VALUE.len();
        if unsafe { *length } < needed {
            unsafe { *length = needed };
            return -libc::ERANGE;
        }
        if buffer.is_null() {
            return -libc::EINVAL;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(VALUE.as_ptr(), buffer.cast::<u8>(), VALUE.len());
        };
        0
    }

    extern "C" fn fake_uuid_get_error(
        io: *mut c_void,
        _buffer: *mut c_char,
        _length: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        -libc::ENOENT
    }

    #[test]
    fn uuid_get_clears_on_error() {
        let (_storage, uuid) = string_storage(b"sentinel");
        unsafe {
            assert_eq!(uuid_get_body(FAKE_IO, uuid, fake_uuid_get), 0);
            assert_eq!(GnuString::as_bytes(uuid), b"uuid-value");
            // Every error clears the string to "".
            GnuString::assign(uuid, b"sentinel");
            assert_eq!(
                uuid_get_body(FAKE_IO, uuid, fake_uuid_get_error),
                -libc::ENOENT
            );
            assert_eq!(GnuString::as_bytes(uuid), b"");
        }
        unsafe { GnuString::destroy(uuid) };
    }

    /// `rbd_mirror_peer_list`: two peers; -ERANGE with the count on the probe.
    extern "C" fn fake_peer_list(
        io: *mut c_void,
        peers: *mut RbdMirrorPeer,
        max: *mut c_int,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        const ROWS: [(&str, &str, &str); 2] = [
            ("uuid-1", "site-1", "client-1"),
            ("uuid-2", "site-2", "client-2"),
        ];
        let capacity = unsafe { *max };
        unsafe { *max = ROWS.len() as c_int };
        if capacity < ROWS.len() as c_int {
            return -libc::ERANGE;
        }
        for (index, (uuid, site, client)) in ROWS.iter().enumerate() {
            unsafe {
                peers.add(index).write(RbdMirrorPeer {
                    uuid: CString::new(*uuid).unwrap().into_raw(),
                    cluster_name: CString::new(*site).unwrap().into_raw(),
                    client_name: CString::new(*client).unwrap().into_raw(),
                });
            }
        }
        0
    }

    extern "C" fn fake_peer_list_error(
        io: *mut c_void,
        _peers: *mut RbdMirrorPeer,
        _max: *mut c_int,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        -libc::EIO
    }

    /// V rep-ok: the prefilled entry is replaced on success and left
    /// untouched on error.
    #[test]
    fn peer_list_rep_ok() {
        let (storage, peers) = peer_vector();
        assert_eq!(
            peer_list_body(FAKE_IO, peers, fake_peer_list, rbd_mirror_peer_list_cleanup),
            0
        );
        assert_eq!(unsafe { GnuVector::len(peers) }, 2);
        unsafe {
            let first = GnuVector::get(peers, 0);
            assert_eq!(GnuString::as_bytes(&raw const (*first).uuid), b"uuid-1");
            assert_eq!(
                GnuString::as_bytes(&raw const (*first).cluster_name),
                b"site-1"
            );
            let second = GnuVector::get(peers, 1);
            assert_eq!(GnuString::as_bytes(&raw const (*second).uuid), b"uuid-2");
            GnuVector::destroy(peers);
        }
        drop(storage);
        // On error the prefilled vector is untouched.
        let (error_storage, error_peers) = peer_vector();
        assert_eq!(
            peer_list_body(
                FAKE_IO,
                error_peers,
                fake_peer_list_error,
                rbd_mirror_peer_list_cleanup
            ),
            -libc::EIO
        );
        assert_eq!(unsafe { GnuVector::len(error_peers) }, 1);
        unsafe {
            GnuVector::destroy(error_peers);
        }
        drop(error_storage);
    }

    /// `rbd_mirror_site_name_get`: the cluster handle is passed, the name is
    /// assigned. Mirrors the real core's check order: a null `buffer` is
    /// -EINVAL before any size report (so a null-probe body fails here).
    extern "C" fn fake_site_name_get(
        cluster: *mut c_void,
        buffer: *mut c_char,
        length: *mut usize,
    ) -> c_int {
        assert_eq!(cluster, FAKE_CLUSTER);
        if buffer.is_null() {
            return -libc::EINVAL;
        }
        const VALUE: &[u8] = b"site-name\0";
        let needed = VALUE.len();
        if unsafe { *length } < needed {
            unsafe { *length = needed };
            return -libc::ERANGE;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(VALUE.as_ptr(), buffer.cast::<u8>(), VALUE.len());
        };
        0
    }

    #[test]
    fn site_name_get_passes_the_cluster() {
        let (_storage, name) = string_storage(b"");
        unsafe {
            assert_eq!(
                site_name_get_body(FAKE_CLUSTER, name, fake_site_name_get),
                0
            );
            assert_eq!(GnuString::as_bytes(name), b"site-name");
        }
        unsafe { GnuString::destroy(name) };
    }

    /// The `rados_t` is the first word of the `Rados&` (stock's `Rados` holds
    /// the `RadosClient*` that `rados_create` returns); a null `Rados&` is
    /// null.
    #[test]
    fn rados_handle_reads_the_first_word() {
        let mut first_word = FAKE_CLUSTER;
        let rados = core::ptr::addr_of_mut!(first_word) as *mut c_void;
        assert_eq!(unsafe { rados_handle(rados) }, FAKE_CLUSTER);
        assert_eq!(
            unsafe { rados_handle(core::ptr::null_mut()) },
            core::ptr::null_mut()
        );
        let mut null_first: *mut c_void = core::ptr::null_mut();
        let rados_null = core::ptr::addr_of_mut!(null_first) as *mut c_void;
        assert_eq!(unsafe { rados_handle(rados_null) }, core::ptr::null_mut());
    }

    /// `rbd_mirror_peer_get_attributes`: two attributes; -ERANGE with the
    /// required buffer sizes on the probe.
    extern "C" fn fake_peer_get_attributes(
        io: *mut c_void,
        uuid: *const c_char,
        keys: *mut c_char,
        max_key_len: *mut usize,
        values: *mut c_char,
        max_val_len: *mut usize,
        count: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        assert_eq!(unsafe { CStr::from_ptr(uuid) }, c"uuid-1");
        const ROWS: [(&str, &str); 2] = [("mon_host", "host1"), ("key", "AAAA")];
        let key_total: usize = ROWS.iter().map(|(k, _)| k.len() + 1).sum();
        let val_total: usize = ROWS.iter().map(|(_, v)| v.len() + 1).sum();
        let original_key = unsafe { *max_key_len };
        let original_val = unsafe { *max_val_len };
        unsafe {
            *max_key_len = key_total;
            *max_val_len = val_total;
            *count = ROWS.len();
        }
        if original_key < key_total || original_val < val_total {
            return -libc::ERANGE;
        }
        let mut key_offset = 0usize;
        let mut val_offset = 0usize;
        for (key, value) in ROWS {
            let key_bytes = format!("{key}\0").into_bytes();
            let val_bytes = format!("{value}\0").into_bytes();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    key_bytes.as_ptr(),
                    keys.add(key_offset).cast::<u8>(),
                    key_bytes.len(),
                );
                core::ptr::copy_nonoverlapping(
                    val_bytes.as_ptr(),
                    values.add(val_offset).cast::<u8>(),
                    val_bytes.len(),
                );
            };
            key_offset += key_bytes.len();
            val_offset += val_bytes.len();
        }
        0
    }

    /// `rbd_mirror_peer_get_attributes`: a core that reports two attributes
    /// but fills the buffers of only one.
    extern "C" fn fake_peer_get_attributes_count_above_buffers(
        io: *mut c_void,
        uuid: *const c_char,
        keys: *mut c_char,
        max_key_len: *mut usize,
        values: *mut c_char,
        max_val_len: *mut usize,
        count: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        assert_eq!(unsafe { CStr::from_ptr(uuid) }, c"uuid-1");
        const KEY: &[u8] = b"mon_host\0";
        const VALUE: &[u8] = b"host1\0";
        let original_key = unsafe { *max_key_len };
        let original_val = unsafe { *max_val_len };
        unsafe {
            *max_key_len = KEY.len();
            *max_val_len = VALUE.len();
            *count = 2;
        }
        if original_key < KEY.len() || original_val < VALUE.len() {
            return -libc::ERANGE;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(KEY.as_ptr(), keys.cast::<u8>(), KEY.len());
            core::ptr::copy_nonoverlapping(VALUE.as_ptr(), values.cast::<u8>(), VALUE.len());
        }
        0
    }

    /// A count above the strings the buffers hold is an internal error: the
    /// walk stops at the buffer end, the map this call filled is cleared and
    /// -EIO is returned instead of slicing past the buffers.
    #[test]
    fn peer_get_attributes_rejects_a_count_above_the_buffers() {
        let (storage, map) = map_storage();
        unsafe {
            GnuMap::insert_with(map, b"sentinel", |slot| {
                GnuString::construct_from(slot, b"sentinel");
            });
            assert_eq!(
                peer_get_attributes_body(
                    FAKE_IO,
                    b"uuid-1",
                    map,
                    fake_peer_get_attributes_count_above_buffers
                ),
                -libc::EIO
            );
            assert_eq!(GnuMap::len(map), 0, "the partial fill is cleared");
            assert!(GnuMap::get(map, b"sentinel").is_null());
            GnuMap::destroy(map);
        }
        drop(storage);
    }

    /// M rep: cleared first; the two attributes arrive.
    #[test]
    fn peer_get_attributes_rep() {
        let (storage, map) = map_storage();
        // Prefill a sentinel entry to prove the clear.
        unsafe {
            GnuMap::insert_with(map, b"sentinel", |slot| {
                GnuString::construct_from(slot, b"sentinel");
            });
        }
        assert_eq!(
            peer_get_attributes_body(FAKE_IO, b"uuid-1", map, fake_peer_get_attributes),
            0
        );
        assert_eq!(unsafe { GnuMap::len(map) }, 2);
        unsafe {
            let mon_host = GnuMap::get(map, b"mon_host");
            assert!(!mon_host.is_null());
            assert_eq!(GnuString::as_bytes(mon_host), b"host1");
            let key = GnuMap::get(map, b"key");
            assert!(!key.is_null());
            assert_eq!(GnuString::as_bytes(key), b"AAAA");
            // The sentinel was cleared.
            assert!(GnuMap::get(map, b"sentinel").is_null());
            GnuMap::destroy(map);
        }
        drop(storage);
    }

    /// `rbd_mirror_image_status_summary`: the handle is passed, per-state
    /// entries are merged (app).
    extern "C" fn fake_status_summary(
        io: *mut c_void,
        states: *mut c_int,
        counts: *mut c_int,
        maxlen: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        const ROWS: [(c_int, c_int); 2] = [(1, 3), (2, 4)];
        let capacity = unsafe { *maxlen };
        if capacity < ROWS.len() {
            return -libc::ERANGE;
        }
        for (index, (state, count)) in ROWS.iter().enumerate() {
            unsafe {
                *states.add(index) = *state;
                *counts.add(index) = *count;
            }
        }
        unsafe { *maxlen = ROWS.len() };
        0
    }

    /// M app: no clear, per-state entries merged; the prefilled state is
    /// added to, not replaced.
    #[test]
    fn status_summary_app_merges() {
        let mut storage = Box::new([0u64; 6]);
        let map = storage.as_mut_ptr().cast::<GnuMap<i32, i32>>();
        unsafe {
            GnuMap::construct(map);
            // Prefill state 1 with a count of 10.
            GnuMap::insert_with(map, &1, |slot| *slot = 10);
            assert_eq!(status_summary_body(FAKE_IO, map, fake_status_summary), 0);
            // State 1: 10 + 3 = 13 (merged). State 2: 4 (new).
            let state1 = GnuMap::get(map, &1);
            assert!(!state1.is_null());
            assert_eq!(*state1, 13);
            let state2 = GnuMap::get(map, &2);
            assert!(!state2.is_null());
            assert_eq!(*state2, 4);
            assert_eq!(GnuMap::len(map), 2);
            GnuMap::destroy(map);
        }
    }

    /// `rbd_mirror_image_instance_id_list`: the handle is passed, entries are
    /// appended (app).
    extern "C" fn fake_instance_id_list(
        io: *mut c_void,
        start: *const c_char,
        max: usize,
        image_ids: *mut *mut c_char,
        instance_ids: *mut *mut c_char,
        len: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        assert_eq!(unsafe { CStr::from_ptr(start) }, c"");
        const ROWS: [(&str, &str); 2] = [("img-1", "1"), ("img-2", "2")];
        if max < ROWS.len() {
            return -libc::ERANGE;
        }
        for (index, (image, instance)) in ROWS.iter().enumerate() {
            unsafe {
                *image_ids.add(index) = CString::new(*image).unwrap().into_raw();
                *instance_ids.add(index) = CString::new(*instance).unwrap().into_raw();
            }
        }
        unsafe { *len = ROWS.len() };
        0
    }

    /// M app: no clear, entries merged; the prefilled entry stays.
    #[test]
    fn instance_id_list_app() {
        let (storage, map) = map_storage();
        unsafe {
            GnuMap::insert_with(map, b"sentinel", |slot| {
                GnuString::construct_from(slot, b"sentinel");
            });
            assert_eq!(
                instance_id_list_body(
                    FAKE_IO,
                    b"",
                    10,
                    map,
                    fake_instance_id_list,
                    rbd_mirror_image_instance_id_list_cleanup
                ),
                0
            );
            assert_eq!(GnuMap::len(map), 3);
            let img1 = GnuMap::get(map, b"img-1");
            assert!(!img1.is_null());
            assert_eq!(GnuString::as_bytes(img1), b"1");
            let img2 = GnuMap::get(map, b"img-2");
            assert!(!img2.is_null());
            assert_eq!(GnuString::as_bytes(img2), b"2");
            // The sentinel stays (app).
            let sentinel = GnuMap::get(map, b"sentinel");
            assert!(!sentinel.is_null());
            assert_eq!(GnuString::as_bytes(sentinel), b"sentinel");
            GnuMap::destroy(map);
        }
        drop(storage);
    }

    /// `rbd_mirror_image_status_list`: one entry; -ERANGE on a too-small
    /// capacity (the C core does not report the required count), so the body
    /// doubles.
    extern "C" fn fake_image_status_list(
        io: *mut c_void,
        start: *const c_char,
        max: usize,
        image_ids: *mut *mut c_char,
        images: *mut RbdMirrorImageStatus,
        len: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        assert_eq!(unsafe { CStr::from_ptr(start) }, c"");
        const ROWS: [(i32, &str); 1] = [(1, "img-1")];
        if max < ROWS.len() {
            return -libc::ERANGE;
        }
        for (index, (state, name)) in ROWS.iter().enumerate() {
            unsafe {
                *image_ids.add(index) = CString::new(*name).unwrap().into_raw();
                *images.add(index) = RbdMirrorImageStatus {
                    name: CString::new(*name).unwrap().into_raw(),
                    info: RbdMirrorImageInfo {
                        global_id: CString::new("global-1").unwrap().into_raw(),
                        state: *state,
                        primary: true,
                    },
                    state: *state,
                    description: CString::new("desc").unwrap().into_raw(),
                    last_update: 99,
                    up: true,
                };
            }
        }
        unsafe { *len = ROWS.len() };
        0
    }

    /// M rep-ok: cleared on success; the entry arrives with its fields.
    #[test]
    fn image_status_list_rep_ok() {
        let mut storage = Box::new([0u64; 6]);
        let map = storage
            .as_mut_ptr()
            .cast::<GnuMap<GnuString, MirrorImageStatus>>();
        unsafe {
            GnuMap::construct(map);
            // Prefill a fully-initialized sentinel entry to prove the clear on
            // success (every GnuString member must be constructed, or the clear
            // would destroy uninitialised memory).
            GnuMap::insert_with(map, b"sentinel", |slot| {
                GnuString::construct_from(&raw mut (*slot).name, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).info.global_id, b"sentinel");
                (*slot).info.state = 0;
                (*slot).info.primary = false;
                (*slot).state = 0;
                GnuString::construct_from(&raw mut (*slot).description, b"sentinel");
                (*slot).last_update = 0;
                (*slot).up = false;
            });
            assert_eq!(
                image_status_list_body(
                    FAKE_IO,
                    b"",
                    10,
                    map,
                    fake_image_status_list,
                    rbd_mirror_image_status_list_cleanup
                ),
                0
            );
            assert_eq!(GnuMap::len(map), 1);
            let entry = GnuMap::get(map, b"img-1");
            assert!(!entry.is_null());
            assert_eq!(GnuString::as_bytes(&raw const (*entry).name), b"img-1");
            assert_eq!((*entry).state, 1);
            assert_eq!((*entry).last_update, 99);
            assert!((*entry).up);
            // The sentinel was cleared (rep-ok).
            assert!(GnuMap::get(map, b"sentinel").is_null());
            GnuMap::destroy(map);
        }
    }

    /// M rep-ok with an empty max: the pre-filled map is cleared and the body
    /// returns 0 without calling the core.
    #[test]
    fn image_status_list_max_zero_clears() {
        let mut storage = Box::new([0u64; 6]);
        let map = storage
            .as_mut_ptr()
            .cast::<GnuMap<GnuString, MirrorImageStatus>>();
        unsafe {
            GnuMap::construct(map);
            // Prefill a fully-initialized sentinel entry (every GnuString
            // member must be constructed, or the clear would destroy
            // uninitialised memory).
            GnuMap::insert_with(map, b"sentinel", |slot| {
                GnuString::construct_from(&raw mut (*slot).name, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).info.global_id, b"sentinel");
                (*slot).info.state = 0;
                (*slot).info.primary = false;
                (*slot).state = 0;
                GnuString::construct_from(&raw mut (*slot).description, b"sentinel");
                (*slot).last_update = 0;
                (*slot).up = false;
            });
            assert_eq!(
                image_status_list_body(
                    FAKE_IO,
                    b"",
                    0,
                    map,
                    fake_image_status_list,
                    rbd_mirror_image_status_list_cleanup
                ),
                0
            );
            assert_eq!(GnuMap::len(map), 0);
            GnuMap::destroy(map);
        }
    }

    static STATUS_CLEANUP_CALLS: AtomicUsize = AtomicUsize::new(0);
    static STATUS_CLEANUP_FREED: AtomicUsize = AtomicUsize::new(0);

    /// `rbd_mirror_image_status_list`: a core that fills its `max` slots and
    /// reports one entry more than the arrays hold.
    extern "C" fn fake_image_status_list_len_above_max(
        io: *mut c_void,
        start: *const c_char,
        max: usize,
        image_ids: *mut *mut c_char,
        images: *mut RbdMirrorImageStatus,
        len: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        assert_eq!(unsafe { CStr::from_ptr(start) }, c"");
        for slot in 0..max {
            unsafe {
                *image_ids.add(slot) = CString::new(format!("img-{slot}")).unwrap().into_raw();
                *images.add(slot) = RbdMirrorImageStatus {
                    name: CString::new(format!("name-{slot}")).unwrap().into_raw(),
                    info: RbdMirrorImageInfo {
                        global_id: CString::new(format!("global-{slot}")).unwrap().into_raw(),
                        state: 1,
                        primary: true,
                    },
                    state: 1,
                    description: CString::new(format!("desc-{slot}")).unwrap().into_raw(),
                    last_update: 0,
                    up: true,
                };
            }
        }
        unsafe { *len = max + 1 };
        0
    }

    /// Frees the slots the body hands over and counts them, so a leak (too
    /// few slots) fails here as loudly as a second free does.
    extern "C" fn fake_image_status_list_cleanup(
        image_ids: *mut *mut c_char,
        images: *mut RbdMirrorImageStatus,
        len: usize,
    ) {
        let mut freed = 0usize;
        for slot in 0..len {
            unsafe {
                let status = &*images.add(slot);
                for pointer in [
                    *image_ids.add(slot),
                    status.name,
                    status.info.global_id,
                    status.description,
                ] {
                    if !pointer.is_null() {
                        let _ = CString::from_raw(pointer);
                        freed += 1;
                    }
                }
            }
        }
        STATUS_CLEANUP_FREED.fetch_add(freed, Ordering::SeqCst);
        STATUS_CLEANUP_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    /// A core-reported length above the arrays' capacity is an internal
    /// error: no index past them, -EIO, and every slot the core wrote is
    /// freed (the map stays untouched, err rule).
    #[test]
    fn image_status_list_rejects_a_len_above_capacity() {
        let mut storage = Box::new([0u64; 6]);
        let map = storage
            .as_mut_ptr()
            .cast::<GnuMap<GnuString, MirrorImageStatus>>();
        unsafe {
            GnuMap::construct(map);
            GnuMap::insert_with(map, b"sentinel", |slot| {
                GnuString::construct_from(&raw mut (*slot).name, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).info.global_id, b"sentinel");
                (*slot).info.state = 0;
                (*slot).info.primary = false;
                (*slot).state = 0;
                GnuString::construct_from(&raw mut (*slot).description, b"sentinel");
                (*slot).last_update = 0;
                (*slot).up = false;
            });
            assert_eq!(
                image_status_list_body(
                    FAKE_IO,
                    b"",
                    2,
                    map,
                    fake_image_status_list_len_above_max,
                    fake_image_status_list_cleanup
                ),
                -libc::EIO
            );
            assert_eq!(STATUS_CLEANUP_CALLS.load(Ordering::SeqCst), 1);
            // Two slots x (image id, name, global id, description).
            assert_eq!(STATUS_CLEANUP_FREED.load(Ordering::SeqCst), 8);
            assert_eq!(GnuMap::len(map), 1, "err leaves the map untouched");
            assert!(!GnuMap::get(map, b"sentinel").is_null());
            GnuMap::destroy(map);
        }
        drop(storage);
    }

    /// `rbd_mirror_image_global_status_list`: the handle is passed,
    /// `operator[]` merges and `site_statuses` is appended (app).
    extern "C" fn fake_global_status_list(
        io: *mut c_void,
        start: *const c_char,
        max: usize,
        image_ids: *mut *mut c_char,
        images: *mut RbdMirrorImageGlobalStatus,
        len: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        assert_eq!(unsafe { CStr::from_ptr(start) }, c"");
        // One image with one site status.
        if max < 1 {
            return -libc::ERANGE;
        }
        let site = RbdMirrorImageSiteStatus {
            mirror_uuid: CString::new("site-uuid").unwrap().into_raw(),
            state: 1,
            description: CString::new("desc").unwrap().into_raw(),
            last_update: 123,
            up: true,
        };
        let site_statuses = Box::into_raw(Box::new(site));
        unsafe {
            *image_ids.add(0) = CString::new("img-1").unwrap().into_raw();
            *images.add(0) = RbdMirrorImageGlobalStatus {
                name: CString::new("img-1").unwrap().into_raw(),
                info: RbdMirrorImageInfo {
                    global_id: CString::new("global-1").unwrap().into_raw(),
                    state: 1,
                    primary: true,
                },
                site_statuses_count: 1,
                site_statuses,
            };
            *len = 1;
        }
        0
    }

    /// M app: `operator[]` merges and `site_statuses` is appended; calling
    /// twice on the same map duplicates the site statuses (stock quirk).
    #[test]
    fn global_status_list_app_merges() {
        let mut storage = Box::new([0u64; 6]);
        let map = storage
            .as_mut_ptr()
            .cast::<GnuMap<GnuString, MirrorImageGlobalStatus>>();
        unsafe {
            GnuMap::construct(map);
            assert_eq!(
                global_status_list_body(
                    FAKE_IO,
                    b"",
                    10,
                    map,
                    fake_global_status_list,
                    rbd_mirror_image_global_status_list_cleanup
                ),
                0
            );
            assert_eq!(GnuMap::len(map), 1);
            let entry = GnuMap::get(map, b"img-1");
            assert!(!entry.is_null());
            assert_eq!(GnuString::as_bytes(&raw const (*entry).name), b"img-1");
            assert_eq!(GnuVector::len(&raw const (*entry).site_statuses), 1);
            // A second call appends the site status again (duplication).
            assert_eq!(
                global_status_list_body(
                    FAKE_IO,
                    b"",
                    10,
                    map,
                    fake_global_status_list,
                    rbd_mirror_image_global_status_list_cleanup
                ),
                0
            );
            let entry = GnuMap::get(map, b"img-1");
            assert!(!entry.is_null());
            assert_eq!(GnuVector::len(&raw const (*entry).site_statuses), 2);
            GnuMap::destroy(map);
        }
    }

    static INFO_CLEANUP_CALLS: AtomicUsize = AtomicUsize::new(0);
    static INFO_CLEANUP_FREED: AtomicUsize = AtomicUsize::new(0);

    /// `rbd_mirror_image_info_list`: a core that reports more entries than
    /// the caller's `max`.
    extern "C" fn fake_image_info_list_count_above_max(
        io: *mut c_void,
        _mode_filter: *const c_int,
        start: *const c_char,
        max: usize,
        image_ids: *mut *mut c_char,
        mode_entries: *mut c_int,
        info_entries: *mut RbdMirrorImageInfo,
        num_entries: *mut usize,
    ) -> c_int {
        assert_eq!(io, FAKE_IO);
        assert_eq!(unsafe { CStr::from_ptr(start) }, c"");
        for slot in 0..max {
            unsafe {
                *image_ids.add(slot) = CString::new(format!("img-{slot}")).unwrap().into_raw();
                *mode_entries.add(slot) = 1;
                *info_entries.add(slot) = RbdMirrorImageInfo {
                    global_id: CString::new(format!("global-{slot}")).unwrap().into_raw(),
                    state: 1,
                    primary: true,
                };
            }
        }
        unsafe { *num_entries = max + 3 };
        0
    }

    /// Frees the slots the body hands over and counts them, so a leak (too
    /// few slots) fails here as loudly as a second free does.
    extern "C" fn fake_image_info_list_cleanup(
        image_ids: *mut *mut c_char,
        info_entries: *mut RbdMirrorImageInfo,
        num_entries: usize,
    ) {
        let mut freed = 0usize;
        for slot in 0..num_entries {
            unsafe {
                let id = *image_ids.add(slot);
                let global_id = (*info_entries.add(slot)).global_id;
                if !id.is_null() {
                    let _ = CString::from_raw(id);
                    freed += 1;
                }
                if !global_id.is_null() {
                    let _ = CString::from_raw(global_id);
                    freed += 1;
                }
            }
        }
        INFO_CLEANUP_FREED.fetch_add(freed, Ordering::SeqCst);
        INFO_CLEANUP_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    /// A core-reported `num_entries` above `max` is an internal error: no
    /// index past the arrays, -EIO, and everything the core wrote is freed.
    #[test]
    fn image_info_list_rejects_a_count_above_max() {
        let mut storage = Box::new([0u64; 6]);
        let map = storage
            .as_mut_ptr()
            .cast::<GnuMap<GnuString, GnuPair<i32, MirrorImageInfo>>>();
        unsafe { GnuMap::construct(map) };
        assert_eq!(
            image_info_list_body(
                FAKE_IO,
                core::ptr::null(),
                b"",
                2,
                map,
                fake_image_info_list_count_above_max,
                fake_image_info_list_cleanup,
            ),
            -libc::EIO
        );
        assert_eq!(INFO_CLEANUP_CALLS.load(Ordering::SeqCst), 1);
        // Two slots x (image id + global id).
        assert_eq!(INFO_CLEANUP_FREED.load(Ordering::SeqCst), 4);
        assert_eq!(unsafe { GnuMap::len(map) }, 0);
        unsafe { GnuMap::destroy(map) };
    }
}
