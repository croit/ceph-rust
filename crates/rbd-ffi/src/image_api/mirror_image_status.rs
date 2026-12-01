// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C mirror-image status entry points (deprecated).
//!
//! `rbd_mirror_image_get_status`, `rbd_mirror_image_status_list`, and
//! `rbd_mirror_image_status_list_cleanup` are the deprecated per-image and
//! pool-wide status entry points, superseded by the `global_status` family.
//! They share the `mirror_image_status_*` class-method reads of
//! `mirror_status`; `rbd_mirror_image_get_status` converts the per-image
//! global status into the older layout, and the pool-wide list flattens the
//! local site status.

use super::{
    ImageHandle, RbdMirrorImageInfo,
    mirror_status::{
        SiteStatus, read_global_status, read_pool_status_page, synthetic_local_site, to_c_string,
    },
    open_contexts,
};
use crate::rados_context::RadosContextPair;
use std::ffi::{CString, c_char, c_void};
use std::os::raw::c_int;
use std::ptr;

/// Pinned Linux LP64 layout of the public `rbd_mirror_image_status_t`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdMirrorImageStatus {
    pub name: *mut c_char,
    pub info: RbdMirrorImageInfo,
    pub state: c_int,
    pub description: *mut c_char,
    pub last_update: i64,
    pub up: bool,
}

/// One zeroed-out status slot, ready to be filled.
fn empty_status(state: i32) -> RbdMirrorImageStatus {
    RbdMirrorImageStatus {
        name: ptr::null_mut(),
        info: RbdMirrorImageInfo {
            global_id: ptr::null_mut(),
            state,
            primary: false,
        },
        state: 0,
        description: ptr::null_mut(),
        last_update: 0,
        up: false,
    }
}

/// The local site status of a site list; the local mirror UUID is the empty
/// string.
fn local_site(site_list: &[SiteStatus]) -> Option<&SiteStatus> {
    site_list.iter().find(|site| site.mirror_uuid.is_empty())
}

/// The local site status of a global status: the list's empty-UUID entry, or
/// the pinned synthetic "status not found" entry when the stored list has
/// none (the reference leaves those fields uninitialized there).
fn local_site_or_not_found(site_list: &[SiteStatus]) -> SiteStatus {
    local_site(site_list)
        .cloned()
        .unwrap_or_else(synthetic_local_site)
}

/// Fill one `RbdMirrorImageStatus` from the image name, the mirror info, and
/// the local site status. The local fields are flattened into the top-level
/// fields. On failure every allocated string is freed, leaving the slot
/// empty.
fn fill_status(
    name: &[u8],
    global_id: &[u8],
    state: i32,
    local: &SiteStatus,
    out: &mut RbdMirrorImageStatus,
) -> c_int {
    let name_c = match to_c_string(name) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let global_id_c = match to_c_string(global_id) {
        Ok(value) => value,
        Err(status) => {
            unsafe {
                let _ = CString::from_raw(name_c);
            }
            return status;
        }
    };
    let description_c = match to_c_string(&local.description) {
        Ok(value) => value,
        Err(status) => {
            unsafe {
                let _ = CString::from_raw(name_c);
                let _ = CString::from_raw(global_id_c);
            }
            return status;
        }
    };
    out.name = name_c;
    out.info.global_id = global_id_c;
    out.info.state = state;
    out.state = local.state;
    out.description = description_c;
    out.last_update = local.last_update_sec as i64;
    out.up = local.up;
    0
}

/// The pinned per-image status: the global-status read, then the local site
/// entry flattened into the legacy layout. A non-enabled image (including a
/// missing mirror record) or an image without a stored status therefore
/// reports `UNKNOWN` / "status not found" / zero timestamp / `up = false`.
fn get_status_impl(handle: &ImageHandle) -> Result<RbdMirrorImageStatus, c_int> {
    let global = read_global_status(handle)?;
    let local = local_site_or_not_found(&global.sites);
    let mut out = empty_status(global.info.state);
    let status = fill_status(
        &global.name,
        &global.info.global_id,
        global.info.state,
        &local,
        &mut out,
    );
    if status != 0 {
        return Err(status);
    }
    Ok(out)
}

/// Get the status of an opened mirrored image.
///
/// The global status converted to the legacy layout through its local site
/// entry.
///
/// # Safety
/// `image` is a live image handle and `status` is writable for
/// `size_of::<RbdMirrorImageStatus>()` bytes; on success the caller owns the
/// allocated strings and frees them with the matching cleanup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_get_status(
    image: *mut c_void,
    status: *mut RbdMirrorImageStatus,
    status_size: usize,
) -> c_int {
    if image.is_null() || status.is_null() {
        return -libc::EINVAL;
    }
    if status_size != std::mem::size_of::<RbdMirrorImageStatus>() {
        return -libc::ERANGE;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let out = match get_status_impl(handle) {
        Ok(out) => out,
        Err(status) => return status,
    };
    unsafe { *status = out };
    0
}

/// List the pool's mirrored images with their status (deprecated).
///
/// # Safety
/// `io` is a live ioctx; `start_id` is NUL-terminated or null; non-null
/// `image_ids`, `images`, and `len` are writable for `max` slots and `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_status_list(
    io: *mut c_void,
    start_id: *const c_char,
    max: usize,
    image_ids: *mut *mut c_char,
    images: *mut RbdMirrorImageStatus,
    len: *mut usize,
) -> c_int {
    if io.is_null() || len.is_null() {
        return -libc::EINVAL;
    }
    if max > 0 && (image_ids.is_null() || images.is_null()) {
        return -libc::EINVAL;
    }
    let contexts: RadosContextPair = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let rows = match read_pool_status_page(&contexts, start_id, max) {
        Ok(rows) => rows,
        Err(status) => return status,
    };
    struct Prefix {
        image_ids: *mut *mut c_char,
        images: *mut RbdMirrorImageStatus,
        len: usize,
    }
    impl Drop for Prefix {
        fn drop(&mut self) {
            if self.len != 0 {
                unsafe {
                    rbd_mirror_image_status_list_cleanup(self.image_ids, self.images, self.len);
                    std::ptr::write_bytes(self.image_ids, 0, self.len);
                    std::ptr::write_bytes(self.images, 0, self.len);
                }
            }
        }
    }
    let mut prefix = Prefix {
        image_ids,
        images,
        len: 0,
    };
    for row in rows {
        let local = local_site_or_not_found(&row.sites);
        let mut out = empty_status(row.record.state);
        let status = fill_status(
            &row.name,
            &row.record.global_image_id,
            row.record.state,
            &local,
            &mut out,
        );
        if status != 0 {
            return status;
        }
        let image_id_c = match to_c_string(&row.image_id) {
            Ok(value) => value,
            Err(status) => {
                unsafe {
                    drop(CString::from_raw(out.name));
                    drop(CString::from_raw(out.info.global_id));
                    drop(CString::from_raw(out.description));
                }
                return status;
            }
        };
        unsafe {
            (*image_ids.add(prefix.len)) = image_id_c;
            (*images.add(prefix.len)) = out;
        }
        prefix.len += 1;
    }
    unsafe { *len = prefix.len };
    prefix.len = 0;
    0
}

/// Free the entries allocated by `rbd_mirror_image_status_list`.
///
/// # Safety
/// `image_ids` and `images` are live arrays of `len` slots from
/// `rbd_mirror_image_status_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_status_list_cleanup(
    image_ids: *mut *mut c_char,
    images: *mut RbdMirrorImageStatus,
    len: usize,
) {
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
            if !status.description.is_null() {
                let _ = CString::from_raw(status.description);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_api::mirror_status::{STATUS_NOT_FOUND, STATUS_STATE_UNKNOWN, seeded_sites};
    use std::ffi::CStr;

    /// Pinned mirror-image state value (class `MirrorImageState`).
    const STATE_DISABLED: i32 = 2;

    #[test]
    fn status_rejects_a_null_handle() {
        let mut status = empty_status(0);
        assert_eq!(
            unsafe {
                rbd_mirror_image_get_status(
                    std::ptr::null_mut(),
                    &mut status,
                    std::mem::size_of::<RbdMirrorImageStatus>(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn status_rejects_a_bad_size() {
        let image = std::ptr::NonNull::dangling().as_ptr();
        let mut status = empty_status(0);
        assert_eq!(
            unsafe { rbd_mirror_image_get_status(image, &mut status, 0) },
            -libc::ERANGE
        );
    }

    #[test]
    fn status_list_rejects_missing_arguments() {
        let mut len = 0usize;
        assert_eq!(
            unsafe {
                rbd_mirror_image_status_list(
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    4,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut len,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_image_status_list(
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    4,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn fill_status_flattens_the_local_site() {
        let sites = vec![
            SiteStatus {
                mirror_uuid: b"remote".to_vec(),
                state: 4,
                description: b"replaying".to_vec(),
                last_update_sec: 200,
                up: true,
            },
            SiteStatus {
                mirror_uuid: Vec::new(),
                state: 2,
                description: b"syncing".to_vec(),
                last_update_sec: 100,
                up: true,
            },
        ];
        let local = local_site_or_not_found(&sites);
        let mut out = empty_status(1);
        assert_eq!(fill_status(b"img", b"global-1", 1, &local, &mut out), 0);
        assert_eq!(unsafe { CStr::from_ptr(out.name).to_bytes() }, b"img");
        assert_eq!(
            unsafe { CStr::from_ptr(out.info.global_id).to_bytes() },
            b"global-1"
        );
        assert_eq!(out.state, 2);
        assert_eq!(
            unsafe { CStr::from_ptr(out.description).to_bytes() },
            b"syncing"
        );
        assert_eq!(out.last_update, 100);
        assert!(out.up);
        let mut image_id = CString::new(b"img-id").unwrap().into_raw();
        unsafe { rbd_mirror_image_status_list_cleanup(&mut image_id, &mut out, 1) };
    }

    #[test]
    fn a_disabled_image_converts_to_the_synthetic_local_site() {
        // The global status of a non-enabled image carries exactly the
        // synthetic local entry; the legacy flatten reports its pinned
        // values with the disabled info.
        let sites = seeded_sites(None);
        let local = local_site_or_not_found(&sites);
        let mut out = empty_status(STATE_DISABLED);
        assert_eq!(
            fill_status(b"img", b"", STATE_DISABLED, &local, &mut out),
            0
        );
        assert_eq!(unsafe { CStr::from_ptr(out.name).to_bytes() }, b"img");
        assert_eq!(out.info.state, STATE_DISABLED);
        assert_eq!(out.state, STATUS_STATE_UNKNOWN);
        assert_eq!(
            unsafe { CStr::from_ptr(out.description).to_bytes() },
            STATUS_NOT_FOUND
        );
        assert_eq!(out.last_update, 0);
        assert!(!out.up);
        let mut image_id = CString::new(b"img-id").unwrap().into_raw();
        unsafe { rbd_mirror_image_status_list_cleanup(&mut image_id, &mut out, 1) };
    }

    #[test]
    fn a_stored_list_without_a_local_site_uses_the_synthetic_entry() {
        let sites = vec![SiteStatus {
            mirror_uuid: b"remote".to_vec(),
            state: 4,
            description: b"replaying".to_vec(),
            last_update_sec: 200,
            up: true,
        }];
        let local = local_site_or_not_found(&sites);
        assert!(local.mirror_uuid.is_empty());
        assert_eq!(local.state, STATUS_STATE_UNKNOWN);
        assert_eq!(local.description, STATUS_NOT_FOUND);
    }

    #[test]
    fn cleanup_frees_a_status_entry() {
        let sites = vec![SiteStatus {
            mirror_uuid: Vec::new(),
            state: 2,
            description: b"syncing".to_vec(),
            last_update_sec: 1,
            up: true,
        }];
        let local = local_site_or_not_found(&sites);
        let mut out = empty_status(1);
        assert_eq!(fill_status(b"img", b"global-1", 1, &local, &mut out), 0);
        let mut image_id = CString::new(b"img-id").unwrap().into_raw();
        unsafe { rbd_mirror_image_status_list_cleanup(&mut image_id, &mut out, 1) };
    }
}
