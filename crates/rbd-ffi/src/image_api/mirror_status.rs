// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C mirror-image global-status listing on the `rbd_mirroring` object.

use super::wire::{c_string, copy_bytes, dec, dec_u8, dec_u32, enc_string_input};
use super::{
    ImageHandle,
    mirror_image_info::{MirrorInfo, get_mirror_info_or_disabled},
    open_contexts, read_errno,
};
use crate::rados_context::{ClassReadError, RadosContextPair};
use std::{
    collections::HashMap,
    ffi::{CStr, CString, c_char, c_int, c_void},
    sync::Arc,
};

pub(super) const MIRROR_OBJECT: &CStr = c"rbd_mirroring";

/// Pinned mirror-image state values (class `MirrorImageState`).
const STATE_ENABLED: i32 = 1;
const STATE_DISABLED: i32 = 2;
/// Pinned status-state values (class `MirrorImageStatusState`).
pub(super) const STATUS_STATE_UNKNOWN: i32 = 0;
/// The description substituted for a site status in the unknown state.
pub(super) const STATUS_NOT_FOUND: &[u8] = b"status not found";

/// Maximum number of entries accepted from one status-list reply.
const MAX_WIRE_ENTRIES: usize = 65_536;
/// Minimum bytes occupied by one image-map entry.
const MIN_IMAGE_MAP_ENTRY_BYTES: usize = 17;
/// Minimum bytes occupied by one status-map entry.
const MIN_STATUS_MAP_ENTRY_BYTES: usize = 24;
/// Minimum bytes occupied by one remote site-status body.
const MIN_REMOTE_SITE_BYTES: usize = 18;

/// Pinned Linux LP64 layout of the public `rbd_mirror_image_info_t`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdMirrorImageInfo {
    pub global_id: *mut c_char,
    pub state: c_int,
    pub primary: bool,
}

/// Pinned Linux LP64 layout of the public `rbd_mirror_image_site_status_t`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdMirrorImageSiteStatus {
    pub mirror_uuid: *mut c_char,
    pub state: c_int,
    pub description: *mut c_char,
    pub last_update: i64,
    pub up: bool,
}

/// Pinned Linux LP64 layout of the public `rbd_mirror_image_global_status_t`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdMirrorImageGlobalStatus {
    pub name: *mut c_char,
    pub info: RbdMirrorImageInfo,
    pub site_statuses_count: u32,
    pub site_statuses: *mut RbdMirrorImageSiteStatus,
}

struct OwnedString(*mut c_char);

impl OwnedString {
    fn new(bytes: &[u8]) -> Result<Self, c_int> {
        to_c_string(bytes).map(Self)
    }

    fn into_raw(mut self) -> *mut c_char {
        std::mem::replace(&mut self.0, std::ptr::null_mut())
    }
}

impl Drop for OwnedString {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { drop(CString::from_raw(self.0)) };
        }
    }
}

struct OwnedSites(Vec<RbdMirrorImageSiteStatus>);

impl OwnedSites {
    fn build(sites: Vec<SiteStatus>, normalize_unknown: bool) -> Result<Self, c_int> {
        let mut result = Self(Vec::new());
        result
            .0
            .try_reserve_exact(sites.len())
            .map_err(|_| -libc::ENOMEM)?;
        for site in sites {
            let uuid = OwnedString::new(&site.mirror_uuid)?;
            let description = if normalize_unknown && site.state == STATUS_STATE_UNKNOWN {
                STATUS_NOT_FOUND
            } else {
                &site.description
            };
            let description = OwnedString::new(description)?;
            result.0.push(RbdMirrorImageSiteStatus {
                mirror_uuid: uuid.into_raw(),
                state: site.state,
                description: description.into_raw(),
                last_update: site.last_update_sec as i64,
                up: site.up,
            });
        }
        Ok(result)
    }

    fn into_raw(mut self) -> (u32, *mut RbdMirrorImageSiteStatus) {
        let entries = std::mem::take(&mut self.0).into_boxed_slice();
        let count = entries.len() as u32;
        (count, Box::into_raw(entries).cast())
    }
}

impl Drop for OwnedSites {
    fn drop(&mut self) {
        for site in &self.0 {
            unsafe {
                drop(CString::from_raw(site.mirror_uuid));
                drop(CString::from_raw(site.description));
            }
        }
    }
}

struct GlobalStatusPrefix {
    image_ids: *mut *mut c_char,
    images: *mut RbdMirrorImageGlobalStatus,
    len: usize,
}

impl Drop for GlobalStatusPrefix {
    fn drop(&mut self) {
        if self.len != 0 {
            unsafe {
                rbd_mirror_image_global_status_list_cleanup(self.image_ids, self.images, self.len);
                std::ptr::write_bytes(self.image_ids, 0, self.len);
                std::ptr::write_bytes(self.images, 0, self.len);
            }
        }
    }
}

/// One decoded class `MirrorImage` record.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct MirrorImageRecord {
    pub(super) mode: i32,
    pub(super) global_image_id: Vec<u8>,
    pub(super) state: i32,
}

/// One decoded site status (local or remote).
#[derive(Clone, Debug, PartialEq)]
pub(super) struct SiteStatus {
    pub(super) mirror_uuid: Vec<u8>,
    pub(super) state: i32,
    pub(super) description: Vec<u8>,
    pub(super) last_update_sec: u32,
    pub(super) up: bool,
}

/// Decode a `MirrorImage` record: a pinned version-2 header, then
/// `global_image_id`, a one-byte state, and a one-byte mode.
pub(super) fn dec_mirror_image(input: &mut &[u8]) -> Result<MirrorImageRecord, c_int> {
    let Some(struct_v) = input.first() else {
        return Err(-libc::EIO);
    };
    if *struct_v != 2 {
        return Err(-libc::EIO);
    }
    *input = &input[1..];
    let Some(struct_compat) = input.first() else {
        return Err(-libc::EIO);
    };
    if *struct_compat > 1 {
        return Err(-libc::EIO);
    }
    *input = &input[1..];
    let struct_len = dec_u32(input)? as usize;
    let body_start = input.len();
    let global_image_id = dec(input)?;
    let state = dec_u8(input)? as i32;
    let mode = dec_u8(input)? as i32;
    if body_start - input.len() != struct_len {
        return Err(-libc::EIO);
    }
    Ok(MirrorImageRecord {
        mode,
        global_image_id,
        state,
    })
}

/// Decode one site-status body. Version 2 carries a leading `mirror_uuid`;
/// version 1 (the local status) omits it, which means the empty local UUID.
fn dec_site_status_meta(input: &mut &[u8], version: u8) -> Result<SiteStatus, c_int> {
    let mirror_uuid = if version >= 2 {
        dec(input)?
    } else {
        Vec::new()
    };
    let state = dec_u8(input)? as i32;
    let description = dec(input)?;
    let last_update_sec = dec_u32(input)?;
    let _last_update_nsec = dec_u32(input)?;
    let Some(up) = input.first() else {
        return Err(-libc::EIO);
    };
    *input = &input[1..];
    Ok(SiteStatus {
        mirror_uuid,
        state,
        description,
        last_update_sec,
        up: *up != 0,
    })
}

/// Decode a class `MirrorImageStatus` reply into its site-status list. The
/// list is the local status (when valid) followed by the remote statuses.
pub(super) fn dec_mirror_image_status(input: &mut &[u8]) -> Result<Vec<SiteStatus>, c_int> {
    let Some(struct_v) = input.first() else {
        return Err(-libc::EIO);
    };
    let struct_v = *struct_v;
    *input = &input[1..];
    let Some(struct_compat) = input.first() else {
        return Err(-libc::EIO);
    };
    if *struct_compat > 1 {
        return Err(-libc::EIO);
    }
    *input = &input[1..];
    let struct_len = dec_u32(input)? as usize;
    if !(1..=2).contains(&struct_v) {
        return Err(-libc::EIO);
    }
    let body_start = input.len();
    let local_status = dec_site_status_meta(input, 1)?;
    if struct_v < 2 {
        if body_start - input.len() != struct_len {
            return Err(-libc::EIO);
        }
        return Ok(vec![local_status]);
    }
    let Some(local_status_valid) = input.first() else {
        return Err(-libc::EIO);
    };
    *input = &input[1..];
    let valid = *local_status_valid != 0;
    let remote_count = dec_u32(input)? as usize;
    if remote_count > MAX_WIRE_ENTRIES || remote_count > input.len() / MIN_REMOTE_SITE_BYTES {
        return Err(-libc::EIO);
    }
    let status_count = remote_count
        .checked_add(usize::from(valid))
        .ok_or(-libc::EOVERFLOW)?;
    let mut statuses = Vec::new();
    statuses
        .try_reserve_exact(status_count)
        .map_err(|_| -libc::ENOMEM)?;
    for index in 0..status_count {
        if valid && index == 0 {
            statuses.push(local_status.clone());
        } else {
            statuses.push(dec_site_status_meta(input, struct_v)?);
        }
    }
    if body_start - input.len() != struct_len {
        return Err(-libc::EIO);
    }
    Ok(statuses)
}

/// One pool-wide mirror status row of a `mirror_image_status_list` page: the
/// image ID, the directory name it resolves to, the decoded mirror record and
/// the image's site-status list (with the local entry ensured).
pub(super) struct PoolStatusRow {
    pub(super) image_id: Vec<u8>,
    pub(super) name: Vec<u8>,
    pub(super) record: MirrorImageRecord,
    pub(super) sites: Vec<SiteStatus>,
}

/// Read one page of the pool's mirror-image status: the `max` entries from
/// `start_id`, every `DISABLED` record filtered out, each image ID resolved to
/// its directory name (the ID itself when the directory has none), and each
/// image's site list looked up in a map instead of a scan per image.
///
/// `-ENOENT` is an empty page. A page that would exceed `max` is `-ERANGE`
/// before anything is written. Both the legacy status list and the global
/// status list convert these rows; stock builds the legacy listing from the
/// global one.
pub(super) fn read_pool_status_page(
    contexts: &RadosContextPair,
    start_id: *const c_char,
    max: usize,
) -> Result<Vec<PoolStatusRow>, c_int> {
    let entries = contexts.list_images()?;
    let mut id_to_name: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    if id_to_name.try_reserve(entries.len()).is_err() {
        return Err(-libc::ENOMEM);
    }
    for (name, id) in entries {
        id_to_name.insert(id, name);
    }
    let start = if start_id.is_null() {
        Vec::new()
    } else {
        copy_bytes(unsafe { CStr::from_ptr(start_id) }.to_bytes())?
    };
    let mut input = enc_string_input(&start)?;
    input.extend_from_slice(&(max as u64).to_le_bytes());
    let reply = match contexts.read_class_object_in(
        MIRROR_OBJECT,
        c"rbd",
        c"mirror_image_status_list",
        &input,
    ) {
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => return Ok(Vec::new()),
        Err(error) => return Err(read_errno(error)),
        Ok(reply) => reply,
    };
    let decoded = dec_status_list_reply(&reply)?;
    status_rows(decoded, &id_to_name, max)
}

/// Build the rows of one decoded status page: `DISABLED` records are dropped,
/// each image ID resolves to its directory name (itself when the directory has
/// none), and the site list comes from the status map (the empty list when the
/// image has no stored status). One entry more than `max` is `-ERANGE`.
fn status_rows(
    decoded: StatusListReply,
    id_to_name: &HashMap<Vec<u8>, Vec<u8>>,
    max: usize,
) -> Result<Vec<PoolStatusRow>, c_int> {
    let mut statuses: HashMap<Vec<u8>, Vec<SiteStatus>> = HashMap::new();
    if statuses.try_reserve(decoded.statuses.len()).is_err() {
        return Err(-libc::ENOMEM);
    }
    for (image_id, sites) in decoded.statuses {
        statuses.insert(image_id, sites);
    }
    let mut rows = Vec::new();
    if rows.try_reserve(decoded.images.len()).is_err() {
        return Err(-libc::ENOMEM);
    }
    for (image_id, record) in decoded.images {
        if record.state == STATE_DISABLED {
            continue;
        }
        if rows.len() == max {
            return Err(-libc::ERANGE);
        }
        let name = id_to_name
            .get(&image_id)
            .cloned()
            .unwrap_or_else(|| image_id.clone());
        let sites = statuses.remove(&image_id).unwrap_or_default();
        let sites = build_site_statuses(sites)?;
        rows.push(PoolStatusRow {
            image_id,
            name,
            record,
            sites,
        });
    }
    Ok(rows)
}

/// A decoded `mirror_image_status_list` reply.
pub(super) struct StatusListReply {
    pub(super) images: Vec<(Vec<u8>, MirrorImageRecord)>,
    pub(super) statuses: Vec<(Vec<u8>, Vec<SiteStatus>)>,
}

/// Decode a `mirror_image_status_list` reply: a `map<string, MirrorImage>`
/// followed by a `map<string, MirrorImageStatus>`.
pub(super) fn dec_status_list_reply(input: &[u8]) -> Result<StatusListReply, c_int> {
    if input.is_empty() {
        return Err(-libc::EIO);
    }
    let mut rest = input;
    let image_count = dec_u32(&mut rest)? as usize;
    if image_count > MAX_WIRE_ENTRIES || image_count > rest.len() / MIN_IMAGE_MAP_ENTRY_BYTES {
        return Err(-libc::EIO);
    }
    let mut images = Vec::new();
    images
        .try_reserve_exact(image_count)
        .map_err(|_| -libc::ENOMEM)?;
    for _ in 0..image_count {
        let key = dec(&mut rest)?;
        let record = dec_mirror_image(&mut rest)?;
        images.push((key, record));
    }
    let status_count = dec_u32(&mut rest)? as usize;
    if status_count > MAX_WIRE_ENTRIES || status_count > rest.len() / MIN_STATUS_MAP_ENTRY_BYTES {
        return Err(-libc::EIO);
    }
    let mut statuses = Vec::new();
    statuses
        .try_reserve_exact(status_count)
        .map_err(|_| -libc::ENOMEM)?;
    for _ in 0..status_count {
        let key = dec(&mut rest)?;
        let list = dec_mirror_image_status(&mut rest)?;
        statuses.push((key, list));
    }
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(StatusListReply { images, statuses })
}

/// List the pool's mirrored images with their global status.
///
/// # Safety
/// `io` is a live ioctx; `start_id` is NUL-terminated or null; non-null
/// `image_ids`, `images`, and `len` are writable for `max` slots and `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_global_status_list(
    io: *mut c_void,
    start_id: *const c_char,
    max: usize,
    image_ids: *mut *mut c_char,
    images: *mut RbdMirrorImageGlobalStatus,
    len: *mut usize,
) -> c_int {
    if io.is_null() || len.is_null() {
        return -libc::EINVAL;
    }
    if max > 0 && (image_ids.is_null() || images.is_null()) {
        return -libc::EINVAL;
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let rows = match read_pool_status_page(&contexts, start_id, max) {
        Ok(rows) => rows,
        Err(status) => return status,
    };
    let mut prefix = GlobalStatusPrefix {
        image_ids,
        images,
        len: 0,
    };
    for row in rows {
        let name = match OwnedString::new(&row.name) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let global_id = match OwnedString::new(&row.record.global_image_id) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let image_id_c = match OwnedString::new(&row.image_id) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let sites = match OwnedSites::build(row.sites, true) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let (site_count, site_ptr) = sites.into_raw();
        unsafe {
            image_ids.add(prefix.len).write(image_id_c.into_raw());
            images.add(prefix.len).write(RbdMirrorImageGlobalStatus {
                name: name.into_raw(),
                info: RbdMirrorImageInfo {
                    global_id: global_id.into_raw(),
                    state: row.record.state,
                    primary: false,
                },
                site_statuses_count: site_count,
                site_statuses: site_ptr,
            });
        }
        prefix.len += 1;
    }
    unsafe { *len = prefix.len };
    prefix.len = 0;
    0
}

/// The pinned synthetic local site entry: the local mirror UUID (empty), the
/// unknown state, the "status not found" description, a zero timestamp and
/// `up = false`.
pub(super) fn synthetic_local_site() -> SiteStatus {
    SiteStatus {
        mirror_uuid: Vec::new(),
        state: STATUS_STATE_UNKNOWN,
        description: STATUS_NOT_FOUND.to_vec(),
        last_update_sec: 0,
        up: false,
    }
}

/// The site list of a per-image global status: the synthetic local entry,
/// replaced by the stored site list when one exists.
pub(super) fn seeded_sites(stored: Option<Vec<SiteStatus>>) -> Vec<SiteStatus> {
    stored.unwrap_or_else(|| vec![synthetic_local_site()])
}

/// One per-image global status at the C boundary: the image name, the mirror
/// info, and the site-status list.
pub(super) struct GlobalStatus {
    pub(super) name: Vec<u8>,
    pub(super) info: MirrorInfo,
    pub(super) sites: Vec<SiteStatus>,
}

/// The pinned per-image global-status read: the get-info algorithm, then, for
/// an enabled image, the `mirror_image_status_get` class read. The site list
/// starts with the synthetic local entry; a stored status replaces it, and a
/// missing stored status (`-ENOENT`) keeps it.
pub(super) fn read_global_status(handle: &ImageHandle) -> Result<GlobalStatus, c_int> {
    let image_id = handle.observed.image_id.clone();
    let info = get_mirror_info_or_disabled(&handle._contexts, &image_id)?;
    let stored = if info.state == STATE_ENABLED {
        let input = enc_string_input(&info.global_id)?;
        match handle._contexts.read_class_object_in(
            MIRROR_OBJECT,
            c"rbd",
            c"mirror_image_status_get",
            &input,
        ) {
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => None,
            Err(error) => return Err(read_errno(error)),
            Ok(reply) => Some(dec_mirror_image_status(&mut reply.as_slice())?),
        }
    } else {
        None
    };
    Ok(GlobalStatus {
        name: handle.current_image_name(),
        info,
        sites: seeded_sites(stored),
    })
}

/// The pinned per-image global status: the get-info algorithm (name and
/// info) and, for an enabled image, the stored site-status list. The site
/// list is pre-seeded with the synthetic local entry and replaced by the
/// stored status; unlike the pool-wide list, no "status not found"
/// substitution is applied to a stored entry.
fn get_global_status_impl(handle: &ImageHandle, status: *mut RbdMirrorImageGlobalStatus) -> c_int {
    let global = match read_global_status(handle) {
        Ok(global) => global,
        Err(status) => return status,
    };
    let name = match OwnedString::new(&global.name) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let global_id = match OwnedString::new(&global.info.global_id) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let sites = match OwnedSites::build(global.sites, false) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let (site_count, site_ptr) = sites.into_raw();
    unsafe {
        *status = RbdMirrorImageGlobalStatus {
            name: name.into_raw(),
            info: RbdMirrorImageInfo {
                global_id: global_id.into_raw(),
                state: global.info.state,
                primary: global.info.primary,
            },
            site_statuses_count: site_count,
            site_statuses: site_ptr,
        };
    }
    0
}

/// Get the global status of an opened image.
///
/// A non-enabled image (including a missing mirror record) reports the image
/// name, the disabled info, and exactly one synthetic local site entry
/// (`mirror_uuid ""`, state `UNKNOWN`, description "status not found") with
/// status zero; an enabled image replaces that entry with its stored status,
/// and a missing stored status keeps it.
///
/// # Safety
/// `image` is a live image handle; `status` is writable for one
/// `RbdMirrorImageGlobalStatus` and `status_size` is its size; on success the
/// caller owns the allocated strings and array, freed by
/// `rbd_mirror_image_global_status_cleanup`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_get_global_status(
    image: *mut c_void,
    status: *mut RbdMirrorImageGlobalStatus,
    status_size: usize,
) -> c_int {
    if std::mem::size_of::<RbdMirrorImageGlobalStatus>() != status_size {
        return -libc::ERANGE;
    }
    if image.is_null() || status.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    if let Some(selected) = handle.selected_view() {
        return unsafe {
            rbd_mirror_image_get_global_status(
                Arc::as_ptr(&selected).cast_mut().cast(),
                status,
                status_size,
            )
        };
    }
    get_global_status_impl(handle, status)
}

/// Build the site-status list, substituting the "status not found" description
/// for the unknown state and appending a synthetic local entry when the local
/// status is absent.
pub(super) fn build_site_statuses(site_list: Vec<SiteStatus>) -> Result<Vec<SiteStatus>, c_int> {
    let mut result = site_list;
    let has_local = result.iter().any(|site| site.mirror_uuid.is_empty());
    if !has_local {
        result.try_reserve(1).map_err(|_| -libc::ENOMEM)?;
        result.push(SiteStatus {
            mirror_uuid: Vec::new(),
            state: STATUS_STATE_UNKNOWN,
            description: STATUS_NOT_FOUND.to_vec(),
            last_update_sec: 0,
            up: false,
        });
    }
    Ok(result)
}

pub(super) fn to_c_string(bytes: &[u8]) -> Result<*mut c_char, c_int> {
    Ok(c_string(bytes)?.into_raw())
}

/// Free the entries allocated by `rbd_mirror_image_global_status_list`.
///
/// # Safety
/// `image_ids` and `images` are live arrays of `len` slots from
/// `rbd_mirror_image_global_status_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_global_status_list_cleanup(
    image_ids: *mut *mut c_char,
    images: *mut RbdMirrorImageGlobalStatus,
    len: usize,
) {
    if image_ids.is_null() || images.is_null() {
        return;
    }
    unsafe {
        for slot in 0..len {
            let image_id = *image_ids.add(slot);
            if !image_id.is_null() {
                let _ = CString::from_raw(image_id);
            }
            let status = &*images.add(slot);
            if !status.name.is_null() {
                let _ = CString::from_raw(status.name);
            }
            if !status.info.global_id.is_null() {
                let _ = CString::from_raw(status.info.global_id);
            }
            if !status.site_statuses.is_null() {
                let count = status.site_statuses_count as usize;
                for index in 0..count {
                    let site = &*status.site_statuses.add(index);
                    if !site.mirror_uuid.is_null() {
                        let _ = CString::from_raw(site.mirror_uuid);
                    }
                    if !site.description.is_null() {
                        let _ = CString::from_raw(site.description);
                    }
                }
                let _ = Vec::from_raw_parts(status.site_statuses, count, count);
            }
        }
    }
}

/// Free one entry allocated by `rbd_mirror_image_global_status_list`.
///
/// # Safety
/// `global_status` is a live entry from `rbd_mirror_image_global_status_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_global_status_cleanup(
    global_status: *mut RbdMirrorImageGlobalStatus,
) {
    if global_status.is_null() {
        return;
    }
    let status = unsafe { &*global_status };
    if !status.name.is_null() {
        unsafe {
            let _ = CString::from_raw(status.name);
        }
    }
    if !status.info.global_id.is_null() {
        unsafe {
            let _ = CString::from_raw(status.info.global_id);
        }
    }
    if !status.site_statuses.is_null() {
        let count = status.site_statuses_count as usize;
        for index in 0..count {
            let site = unsafe { &*status.site_statuses.add(index) };
            if !site.mirror_uuid.is_null() {
                unsafe {
                    let _ = CString::from_raw(site.mirror_uuid);
                }
            }
            if !site.description.is_null() {
                unsafe {
                    let _ = CString::from_raw(site.description);
                }
            }
        }
        unsafe {
            let _ = Vec::from_raw_parts(status.site_statuses, count, count);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn global_status_seeds_one_synthetic_local_entry() {
        let sites = seeded_sites(None);
        assert_eq!(sites.len(), 1);
        assert!(sites[0].mirror_uuid.is_empty());
        assert_eq!(sites[0].state, STATUS_STATE_UNKNOWN);
        assert_eq!(sites[0].description, STATUS_NOT_FOUND);
        assert_eq!(sites[0].last_update_sec, 0);
        assert!(!sites[0].up);
    }

    fn decoded(images: &[(&[u8], i32)], statuses: &[(&[u8], Vec<SiteStatus>)]) -> StatusListReply {
        StatusListReply {
            images: images
                .iter()
                .map(|(id, state)| {
                    (
                        id.to_vec(),
                        MirrorImageRecord {
                            mode: 0,
                            global_image_id: b"global".to_vec(),
                            state: *state,
                        },
                    )
                })
                .collect(),
            statuses: statuses
                .iter()
                .map(|(id, sites)| (id.to_vec(), sites.clone()))
                .collect(),
        }
    }

    /// The legacy and the global status list convert the same rows: DISABLED
    /// records are dropped, a directory-less image keeps its ID as the name,
    /// and every row carries a site list with the local entry.
    #[test]
    fn one_status_page_row_builder_serves_both_lists() {
        let mut names = HashMap::new();
        names.insert(b"img-a".to_vec(), b"disk-a".to_vec());
        let stored = vec![SiteStatus {
            mirror_uuid: Vec::new(),
            state: 1,
            description: b"replaying".to_vec(),
            last_update_sec: 5,
            up: true,
        }];
        let rows = status_rows(
            decoded(
                &[
                    (b"img-a", STATE_ENABLED),
                    (b"img-b", STATE_ENABLED),
                    (b"img-c", STATE_DISABLED),
                ],
                &[(b"img-a", stored.clone())],
            ),
            &names,
            4,
        )
        .unwrap();
        assert_eq!(rows.len(), 2, "the disabled record is dropped");
        assert_eq!(rows[0].name, b"disk-a");
        assert_eq!(rows[0].sites, stored);
        assert_eq!(rows[1].image_id, b"img-b");
        assert_eq!(rows[1].name, b"img-b", "no directory entry: ID as name");
        assert_eq!(rows[1].sites.len(), 1, "local entry seeded");

        // One entry more than the caller's capacity is -ERANGE.
        assert_eq!(
            status_rows(
                decoded(&[(b"a", STATE_ENABLED), (b"b", STATE_ENABLED)], &[]),
                &names,
                1
            )
            .err(),
            Some(-libc::ERANGE)
        );
    }

    #[test]
    fn a_stored_status_replaces_the_seeded_entry() {
        let stored = vec![SiteStatus {
            mirror_uuid: b"remote".to_vec(),
            state: 4,
            description: b"replaying".to_vec(),
            last_update_sec: 7,
            up: true,
        }];
        assert_eq!(seeded_sites(Some(stored.clone())), stored);
    }

    #[test]
    fn malformed_later_site_unwinds_partial_construction() {
        let site = SiteStatus {
            mirror_uuid: b"uuid".to_vec(),
            state: 1,
            description: b"ok".to_vec(),
            last_update_sec: 0,
            up: true,
        };
        let mut malformed = site.clone();
        malformed.description = b"bad\0value".to_vec();
        assert_eq!(
            OwnedSites::build(vec![site, malformed], false).err(),
            Some(-libc::EINVAL)
        );
    }

    #[test]
    fn global_status_prefix_clears_owned_outputs_on_failure() {
        let mut ids = [to_c_string(b"image").unwrap()];
        let mut statuses = [RbdMirrorImageGlobalStatus {
            name: to_c_string(b"name").unwrap(),
            info: RbdMirrorImageInfo {
                global_id: to_c_string(b"global").unwrap(),
                state: 0,
                primary: false,
            },
            site_statuses_count: 0,
            site_statuses: ptr::null_mut(),
        }];
        drop(GlobalStatusPrefix {
            image_ids: ids.as_mut_ptr(),
            images: statuses.as_mut_ptr(),
            len: 1,
        });
        assert!(ids[0].is_null());
        assert!(statuses[0].name.is_null());
        assert!(statuses[0].info.global_id.is_null());
    }

    fn empty_global_status() -> RbdMirrorImageGlobalStatus {
        RbdMirrorImageGlobalStatus {
            name: ptr::null_mut(),
            info: RbdMirrorImageInfo {
                global_id: ptr::null_mut(),
                state: 0,
                primary: false,
            },
            site_statuses_count: 0,
            site_statuses: ptr::null_mut(),
        }
    }

    #[test]
    fn get_global_status_rejects_missing_arguments() {
        let mut status = empty_global_status();
        let size = std::mem::size_of::<RbdMirrorImageGlobalStatus>();
        assert_eq!(
            unsafe { rbd_mirror_image_get_global_status(ptr::null_mut(), &mut status, size) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_image_get_global_status(ptr::null_mut(), ptr::null_mut(), size) },
            -libc::EINVAL
        );
    }

    #[test]
    fn get_global_status_rejects_a_bad_size() {
        let image = std::ptr::NonNull::dangling().as_ptr();
        let mut status = empty_global_status();
        assert_eq!(
            unsafe { rbd_mirror_image_get_global_status(image, &mut status, 0) },
            -libc::ERANGE
        );
    }

    fn push_str(buffer: &mut Vec<u8>, bytes: &[u8]) {
        buffer.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        buffer.extend_from_slice(bytes);
    }

    fn site_meta(
        buffer: &mut Vec<u8>,
        version: u8,
        uuid: &[u8],
        state: i32,
        description: &[u8],
        sec: u32,
        up: bool,
    ) {
        if version >= 2 {
            push_str(buffer, uuid);
        }
        buffer.push(state as u8);
        push_str(buffer, description);
        buffer.extend_from_slice(&sec.to_le_bytes());
        buffer.extend_from_slice(&0u32.to_le_bytes());
        buffer.push(u8::from(up));
    }

    fn decode_hex(input: &str) -> Vec<u8> {
        let bytes = input.as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let digit = |value: u8| match value {
                    b'0'..=b'9' => value - b'0',
                    b'a'..=b'f' => value - b'a' + 10,
                    _ => panic!("invalid hex"),
                };
                (digit(pair[0]) << 4) | digit(pair[1])
            })
            .collect()
    }

    #[test]
    fn global_status_list_rejects_missing_arguments() {
        let mut len = 0usize;
        assert_eq!(
            unsafe {
                rbd_mirror_image_global_status_list(
                    ptr::null_mut(),
                    ptr::null(),
                    4,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut len,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_image_global_status_list(
                    ptr::null_mut(),
                    ptr::null(),
                    4,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn decodes_a_status_with_local_and_remote_sites() {
        let mut record = Vec::new();
        record.push(2);
        record.push(1);
        record.extend_from_slice(&0u32.to_le_bytes()); // struct_len (patched below)
        let body_start = record.len();
        // local status (version 1 meta)
        site_meta(&mut record, 1, b"", 2, b"syncing", 100, true);
        record.push(1); // local_status_valid
        record.extend_from_slice(&1u32.to_le_bytes()); // n (remote count)
        // remote status (version 2 meta)
        site_meta(&mut record, 2, b"remote-uuid", 4, b"replaying", 200, true);
        let body_len = record.len() - body_start;
        // patch the struct_len field (bytes 2..6)
        record[2..6].copy_from_slice(&(body_len as u32).to_le_bytes());
        let mut rest = record.as_slice();
        let statuses = dec_mirror_image_status(&mut rest).unwrap();
        assert_eq!(statuses.len(), 2);
        assert_eq!(statuses[0].mirror_uuid, b"");
        assert_eq!(statuses[0].state, 2);
        assert_eq!(statuses[0].description, b"syncing");
        assert_eq!(statuses[0].last_update_sec, 100);
        assert!(statuses[0].up);
        assert_eq!(statuses[1].mirror_uuid, b"remote-uuid");
        assert_eq!(statuses[1].state, 4);
        assert_eq!(statuses[1].description, b"replaying");
        assert_eq!(statuses[1].last_update_sec, 200);
    }

    #[test]
    fn decodes_the_pinned_status_capture() {
        // Pinned capture: rbdrec_status_lifecycle__rbd_mirroring.cap.
        let record = decode_hex(
            "02013b00000004090000007265706c6179696e67b8b7cb6aada4c92000010100000006000000706565722d61020700000073796e63696e67b8b7cb6a9b79da2000",
        );
        let mut rest = record.as_slice();
        let statuses = dec_mirror_image_status(&mut rest).unwrap();
        assert!(rest.is_empty());
        assert_eq!(statuses.len(), 2);
        assert_eq!(statuses[0].state, 4);
        assert_eq!(statuses[0].description, b"replaying");
        assert_eq!(statuses[1].mirror_uuid, b"peer-a");
        assert_eq!(statuses[1].state, 2);
        assert_eq!(statuses[1].description, b"syncing");
    }

    #[test]
    fn decodes_an_invalid_local_status() {
        let mut record = Vec::new();
        record.push(2);
        record.push(1);
        record.extend_from_slice(&0u32.to_le_bytes()); // struct_len (patched below)
        let body_start = record.len();
        site_meta(&mut record, 1, b"", 0, b"", 0, false);
        record.push(0); // local_status_valid = false
        record.extend_from_slice(&1u32.to_le_bytes()); // n = 1 remote
        site_meta(&mut record, 2, b"remote-uuid", 6, b"stopped", 300, false);
        let body_len = record.len() - body_start;
        record[2..6].copy_from_slice(&(body_len as u32).to_le_bytes());
        let mut rest = record.as_slice();
        let statuses = dec_mirror_image_status(&mut rest).unwrap();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].mirror_uuid, b"remote-uuid");
        assert_eq!(statuses[0].state, 6);
    }

    #[test]
    fn build_site_statuses_appends_a_missing_local() {
        let sites = vec![SiteStatus {
            mirror_uuid: b"remote".to_vec(),
            state: 4,
            description: b"replaying".to_vec(),
            last_update_sec: 1,
            up: true,
        }];
        let result = build_site_statuses(sites).unwrap();
        assert_eq!(result.len(), 2);
        assert!(result[1].mirror_uuid.is_empty());
        assert_eq!(result[1].state, STATUS_STATE_UNKNOWN);
        assert_eq!(result[1].description, STATUS_NOT_FOUND);
    }

    #[test]
    fn build_site_statuses_keeps_an_existing_local() {
        let sites = vec![SiteStatus {
            mirror_uuid: Vec::new(),
            state: 2,
            description: b"syncing".to_vec(),
            last_update_sec: 1,
            up: true,
        }];
        let result = build_site_statuses(sites).unwrap();
        assert_eq!(result.len(), 1);
    }

    #[test]
    fn cleans_up_a_single_global_status_entry() {
        let name = CString::new(b"img-name").unwrap().into_raw();
        let global_id = CString::new(b"global-1").unwrap().into_raw();
        let uuid = CString::new(b"").unwrap().into_raw();
        let description = CString::new(b"syncing").unwrap().into_raw();
        let site = RbdMirrorImageSiteStatus {
            mirror_uuid: uuid,
            state: 2,
            description,
            last_update: 100,
            up: true,
        };
        let mut sites = vec![site];
        let site_ptr = sites.as_mut_ptr();
        sites.leak();
        let mut status = RbdMirrorImageGlobalStatus {
            name,
            info: RbdMirrorImageInfo {
                global_id,
                state: 1,
                primary: false,
            },
            site_statuses_count: 1,
            site_statuses: site_ptr,
        };
        unsafe { rbd_mirror_image_global_status_cleanup(&mut status) };
    }

    #[test]
    fn empty_status_reply_is_rejected() {
        assert!(matches!(
            dec_status_list_reply(&[]),
            Err(status) if status == -libc::EIO
        ));
    }

    #[test]
    fn status_list_rejects_an_unbounded_count() {
        let record = u32::MAX.to_le_bytes();
        assert!(matches!(
            dec_status_list_reply(&record),
            Err(status) if status == -libc::EIO
        ));
    }

    #[test]
    fn decodes_a_full_status_list_reply() {
        let mut record = Vec::new();
        // map<string, MirrorImage>: 1 entry
        record.extend_from_slice(&1u32.to_le_bytes());
        push_str(&mut record, b"img-1");
        record.push(2); // struct_v
        record.push(1); // struct_compat
        record.extend_from_slice(&14u32.to_le_bytes()); // struct_len
        push_str(&mut record, b"global-1");
        record.push(1); // state ENABLED
        record.push(0); // mode
        // map<string, MirrorImageStatus>: 1 entry
        record.extend_from_slice(&1u32.to_le_bytes());
        push_str(&mut record, b"img-1");
        record.push(2);
        record.push(1);
        record.extend_from_slice(&0u32.to_le_bytes()); // struct_len (patched below)
        let body_start = record.len();
        site_meta(&mut record, 1, b"", 2, b"syncing", 100, true);
        record.push(1);
        record.extend_from_slice(&0u32.to_le_bytes());
        let body_len = record.len() - body_start;
        record[body_start - 4..body_start].copy_from_slice(&(body_len as u32).to_le_bytes());
        let reply = dec_status_list_reply(&record).unwrap();
        let images = reply.images;
        let statuses = reply.statuses;
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].0, b"img-1");
        assert_eq!(images[0].1.global_image_id, b"global-1");
        assert_eq!(images[0].1.state, 1);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].1.len(), 1);
        assert!(statuses[0].1[0].mirror_uuid.is_empty());
    }
}
