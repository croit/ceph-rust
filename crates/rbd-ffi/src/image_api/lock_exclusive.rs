// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C exclusive-lock entry points on the image head object.

use super::{ImageHandle, head_object_name};
use std::ffi::{CStr, CString, c_char, c_int, c_void};

/// The pinned exclusive lock mode value.
const LOCK_MODE_EXCLUSIVE: c_int = 0;
/// Public shared mode1 is unsupported; transient exclusive mode is2.
const LOCK_MODE_EXCLUSIVE_TRANSIENT: c_int = 2;

/// Pinned RBD feature bits used by `rbd_update_features` validation.
const FEATURE_EXCLUSIVE_LOCK: u64 = 1 << 2;
const FEATURE_OBJECT_MAP: u64 = 1 << 3;
const FEATURE_FAST_DIFF: u64 = 1 << 4;
const FEATURE_DEEP_FLATTEN: u64 = 1 << 5;
const FEATURE_JOURNALING: u64 = 1 << 6;
const FEATURE_NON_PRIMARY: u64 = 1 << 10;
const FEATURE_DIRTY_CACHE: u64 = 1 << 11;

/// Features that may be dynamically enabled or disabled.
const FEATURES_MUTABLE: u64 = FEATURE_EXCLUSIVE_LOCK
    | FEATURE_OBJECT_MAP
    | FEATURE_FAST_DIFF
    | FEATURE_JOURNALING
    | FEATURE_NON_PRIMARY
    | FEATURE_DIRTY_CACHE;
/// Internally mutable features (the only ones that may carry no public bit).
const FEATURES_MUTABLE_INTERNAL: u64 = FEATURE_NON_PRIMARY | FEATURE_DIRTY_CACHE;
/// Features that may only be disabled, never enabled.
const FEATURES_DISABLE_ONLY: u64 = FEATURE_DEEP_FLATTEN;

/// Validate a feature transition against the head's current features and
/// return the effective mask to apply.
///
/// Public prechecks run in the pinned order: mask/immutability checks,
/// object-map/fast-diff request expansion, empty request, then the
/// already-enabled/already-disabled state checks evaluated against the
/// EXPANDED request, not the caller mask. JOURNALING is accepted here; its
/// journal lifecycle and exclusive-lock dependency are executed by the owner
/// (ADR 0700). The exclusive-lock dependency of the resulting set is
/// rechecked by the owner executor after ownership is established.
pub(crate) fn validate_feature_update(
    current: u64,
    features: u64,
    enabled: bool,
) -> Result<u64, c_int> {
    let disable_mask = FEATURES_MUTABLE | FEATURES_DISABLE_ONLY;
    if (enabled && (features & FEATURES_MUTABLE) != features)
        || (!enabled && (features & disable_mask) != features)
        || (features & !FEATURES_MUTABLE_INTERNAL) != features
    {
        return Err(-libc::EINVAL);
    }
    // object-map / fast-diff request expansion: enabling one requires the
    // other; disabling object-map with fast-diff present removes both.
    let mut effective = features;
    let set_object_map = (features & FEATURE_OBJECT_MAP) == FEATURE_OBJECT_MAP;
    let set_fast_diff = (features & FEATURE_FAST_DIFF) == FEATURE_FAST_DIFF;
    let exist_fast_diff = current & FEATURE_FAST_DIFF != 0;
    let exist_object_map = current & FEATURE_OBJECT_MAP != 0;
    if (enabled && ((set_object_map && !exist_fast_diff) || (set_fast_diff && !exist_object_map)))
        || (!enabled && (set_object_map && exist_fast_diff))
    {
        effective |= FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF;
    }
    if effective == 0 {
        return Err(-libc::EINVAL);
    }
    // The state checks evaluate the expanded request.
    if enabled && (effective & current) != 0 {
        return Err(-libc::EINVAL);
    }
    if !enabled && (effective & !current) != 0 {
        return Err(-libc::EINVAL);
    }
    Ok(effective)
}

/// Whether the handle currently exposes an immutable snapshot view.
fn snapshot_selected(handle: &ImageHandle) -> bool {
    handle.selected_snapshot.is_some() || handle.selected_view().is_some()
}

/// Query the current head without joining the serial DATA writer. Manual
/// lock operations may run while that writer is waiting for peer callbacks.
pub(crate) fn current_exclusive_lock_feature(handle: &ImageHandle) -> Result<bool, c_int> {
    let object = head_object_name(&handle.observed.image_id)?;
    let mut input = opwire::NOSNAP.to_le_bytes().to_vec();
    input.push(0); // writable feature compatibility mask
    let reply = handle
        .contexts()
        .read_class_object_in(&object, c"rbd", c"get_features", &input)
        .map_err(super::read_errno)?;
    if reply.len() != 16 {
        return Err(-libc::EIO);
    }
    let features = u64::from_le_bytes(reply[..8].try_into().map_err(|_| -libc::EIO)?);
    Ok(features & FEATURE_EXCLUSIVE_LOCK != 0)
}

/// Whether a writable head exposes a current managed exclusive lock.
///
/// A read-only handle (USER or NON_PRIMARY) has no exclusive-lock object: the
/// reference creates it only in a refresh whose read-only state is false, so
/// every managed-lock entry point answers its no-lock row (gate table).
fn exclusive_lock_admission(
    snapshot: bool,
    writable: bool,
    read_only: bool,
    current_feature: impl FnOnce() -> Result<bool, c_int>,
) -> Result<bool, c_int> {
    if snapshot || !writable || read_only {
        return Ok(false);
    }
    current_feature()
}

fn exclusive_lock_supported(handle: &ImageHandle) -> Result<bool, c_int> {
    exclusive_lock_admission(
        snapshot_selected(handle),
        handle.writer.is_some(),
        handle.read_only(),
        || {
            // The format-1 admission row of the managed-lock calls (WP-5 S9).
            handle.admin_writer(super::AdminOp::Lock).map(|_| ())?;
            // No format-1 head carries the exclusive-lock feature: no managed lock
            // exists, so `rbd_lock_acquire`/`_release`/`_get_owners` answer the
            // stock `-EINVAL`, `rbd_lock_break` keeps `-EOPNOTSUPP` for a
            // non-exclusive mode first, and `rbd_is_exclusive_lock_owner` reports
            // "not owner" without a class call.
            if handle.is_legacy() {
                return Ok(false);
            }
            current_exclusive_lock_feature(handle)
        },
    )
}

/// Require the managed exclusive-lock state created by the pinned reference.
fn require_exclusive_lock(handle: &ImageHandle) -> Result<(), c_int> {
    if exclusive_lock_supported(handle)? {
        Ok(())
    } else {
        Err(-libc::EINVAL)
    }
}

/// Require the state needed to break a managed exclusive lock.
fn require_exclusive_lock_break(handle: &ImageHandle) -> Result<(), c_int> {
    if snapshot_selected(handle) {
        return Err(-libc::EINVAL);
    }
    if handle.writer.is_none() || handle.read_only() {
        // A read-only handle has no lock to break (gate table
        // `rbd_lock_break`).
        return Err(-libc::EROFS);
    }
    require_exclusive_lock(handle)
}

/// Acquire the exclusive RBD lock on the image.
/// Existing managed ownership installs the requested policy without waiting
/// for its enclosing operation; it does not cancel an accepted release.
/// An unowned caller joins owner work without reserving a DATA ticket; peer
/// replies and hints only trigger actual class acquisition and preparation.
///
/// # Safety
/// `image` is a live image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lock_acquire(image: *mut c_void, lock_mode: c_int) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    if let Err(status) = require_exclusive_lock(handle) {
        return status;
    }
    let policy = match lock_mode {
        LOCK_MODE_EXCLUSIVE => crate::rados_context::LockPolicy::Standard,
        LOCK_MODE_EXCLUSIVE_TRANSIENT => crate::rados_context::LockPolicy::Transient,
        _ => return -libc::EOPNOTSUPP,
    };
    let Some(managed) = handle.activity.managed_owner() else {
        return -libc::EINVAL;
    };
    match managed.install_manual_policy(policy) {
        Ok(true) => return 0,
        Ok(false) => {}
        Err(status) => return status,
    }
    let status = handle.activity.acquire_managed_owner();
    if status < 0 {
        return status;
    }
    // Completion only settles that cohort; another operation may already
    // have changed the lock object or accepted a release before we resume.
    if let Err(status) = require_exclusive_lock(handle) {
        return status;
    }
    match managed.manual_owner() {
        Ok(true) => 0,
        Ok(false) => managed.unlocked_op_error(),
        Err(status) => status,
    }
}

/// Report whether this client owns the exclusive RBD lock.
/// The remote assertion snapshots the stored managed cookie and does not
/// mutate leases. A true result does not complete local DATA preparation.
///
/// # Safety
/// `image` is a live image handle; `is_owner` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_is_exclusive_lock_owner(
    image: *mut c_void,
    is_owner: *mut c_int,
) -> c_int {
    if image.is_null() || is_owner.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    unsafe { *is_owner = 0 };
    match exclusive_lock_supported(handle) {
        Ok(true) => {}
        Ok(false) => return 0,
        Err(status) => return status,
    }
    let Some(managed) = handle.activity.managed_owner() else {
        return 0;
    };
    // Encode the managed cookie while its state is locked, then perform the
    // remote assertion without the serial writer or a DATA admission ticket.
    let assertion = match managed.probe_assertion() {
        Ok(assertion) => assertion,
        Err(status) => return status,
    };
    let object = match head_object_name(&handle.observed.image_id) {
        Ok(object) => object,
        Err(status) => return status,
    };
    match handle
        .contexts()
        .read_class_object_in(&object, c"lock", c"assert_locked", &assertion)
    {
        Ok(reply) if reply.is_empty() => {
            unsafe { *is_owner = 1 };
            0
        }
        Ok(_) => -libc::EIO,
        Err(crate::rados_context::ClassReadError::Remote(status))
            if status == -libc::EBUSY || status == -libc::ENOENT =>
        {
            0
        }
        Err(error) => super::read_errno(error),
    }
}

/// Release the exclusive RBD lock on the image.
///
/// # Safety
/// `image` is a live image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lock_release(image: *mut c_void) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    if let Err(status) = require_exclusive_lock(handle) {
        return status;
    }
    handle.activity.release_managed_owner()
}

/// Parse an entity name string (`<type>.<id>`) into its Ceph entity type and
/// numeric ID. This follows the pinned `entity_name_t::parse` grammar.
fn parse_entity_name(name: &[u8]) -> Option<(u8, i64)> {
    let text = std::str::from_utf8(name).ok()?;
    let (entity_type, id) = text.split_once('.')?;
    let entity_type = match entity_type {
        "mon" => 0x01,
        "mds" => 0x02,
        "osd" => 0x04,
        "client" => 0x08,
        "mgr" => 0x10,
        _ => return None,
    };
    if id.is_empty() || id.as_bytes()[0].is_ascii_whitespace() {
        return None;
    }
    let entity_num = id.parse::<i64>().ok()?;
    Some((entity_type, entity_num))
}

/// Break the lock held by the specified client and cookie.
///
/// # Safety
/// `image` is a live image handle; `client` is a NUL-terminated entity name and
/// `cookie` a NUL-terminated lock cookie (or null for the empty cookie).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_break_lock(
    image: *mut c_void,
    client: *const c_char,
    cookie: *const c_char,
) -> c_int {
    if image.is_null() || client.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    let client_name = unsafe { CStr::from_ptr(client) };
    let (entity_type, entity_num) = match parse_entity_name(client_name.to_bytes()) {
        Some(parsed) => parsed,
        None => return -libc::EINVAL,
    };
    let cookie_bytes = if cookie.is_null() {
        Vec::new()
    } else {
        unsafe { CStr::from_ptr(cookie) }.to_bytes().to_vec()
    };
    let object = match handle.header_object_name() {
        Ok(object) => object,
        Err(status) => return status,
    };
    let status =
        handle
            .contexts()
            .break_legacy_header(&object, entity_type, entity_num, &cookie_bytes);
    if status == 0 {
        handle.notify_header_committed_update()
    } else {
        status
    }
}

/// Break the exclusive lock held by the owner identified by its address.
///
/// # Safety
/// `image` is a live image handle; `lock_owner` is a NUL-terminated owner
/// address as reported by `rbd_list_lockers`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lock_break(
    image: *mut c_void,
    lock_mode: c_int,
    lock_owner: *const c_char,
) -> c_int {
    if image.is_null() || lock_owner.is_null() {
        return -libc::EINVAL;
    }
    if lock_mode != LOCK_MODE_EXCLUSIVE {
        return -libc::EOPNOTSUPP;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    if let Err(status) = require_exclusive_lock_break(handle) {
        return status;
    }
    let owner = unsafe { CStr::from_ptr(lock_owner) };
    let head_object = match head_object_name(&handle.observed.image_id) {
        Ok(object) => object,
        Err(status) => return status,
    };
    let holder = match handle.contexts().managed_header_holder(&head_object) {
        Ok(holder) => holder,
        Err(status) => return status,
    };
    if owner.to_bytes() != holder.legacy_address().as_bytes() {
        return -libc::EBUSY;
    }
    let Some(managed) = handle.activity.managed_owner() else {
        return -libc::EINVAL;
    };
    handle.contexts().break_managed_header(
        &handle.observed.image_id,
        holder,
        true,
        managed.blocklist_settings(),
    )
}

/// Report the exclusive-lock owners. Fills `lock_owners` with malloc'd strings.
///
/// # Safety
/// `image` is a live image handle; `lock_mode`, `lock_owners` (writable for
/// `*max_lock_owners` entries), and `max_lock_owners` are valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lock_get_owners(
    image: *mut c_void,
    lock_mode: *mut c_int,
    lock_owners: *mut *mut c_char,
    max_lock_owners: *mut usize,
) -> c_int {
    if image.is_null() || lock_mode.is_null() || max_lock_owners.is_null() {
        return -libc::EINVAL;
    }
    let capacity = unsafe { *max_lock_owners };
    if capacity != 0 && lock_owners.is_null() {
        return -libc::EINVAL;
    }
    // The pinned wrapper clears the caller's INPUT capacity even when the
    // managed-object check or provider query subsequently fails.
    for index in 0..capacity {
        unsafe { lock_owners.add(index).write(std::ptr::null_mut()) };
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    if let Err(status) = require_exclusive_lock(handle) {
        return status;
    }
    let object = match head_object_name(&handle.observed.image_id) {
        Ok(object) => object,
        Err(status) => return status,
    };
    let owner = match handle.contexts().managed_header_holder(&object) {
        Ok(owner) => owner,
        Err(status) => return status,
    };
    unsafe { *lock_mode = LOCK_MODE_EXCLUSIVE };
    if capacity == 0 {
        unsafe { *max_lock_owners = 1 };
        return -libc::ERANGE;
    }
    let address = CString::new(owner.legacy_address()).expect("rendered socket address has no NUL");
    let owned = unsafe { libc::strdup(address.as_ptr()) };
    if owned.is_null() {
        return -libc::ENOMEM;
    }
    unsafe {
        lock_owners.write(owned);
        *max_lock_owners = 1;
    }
    0
}

/// Free the owner strings from `rbd_lock_get_owners`.
///
/// # Safety
/// `lock_owners` holds `lock_owner_count` malloc'd strings from
/// `rbd_lock_get_owners`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lock_get_owners_cleanup(
    lock_owners: *mut *mut c_char,
    lock_owner_count: usize,
) {
    for index in 0..lock_owner_count {
        let pointer = unsafe { *lock_owners.add(index) };
        if !pointer.is_null() {
            unsafe { libc::free(pointer as *mut std::ffi::c_void) };
        }
    }
}

/// Enable or disable the given image features.
///
/// The public API reaches the features with a public bit: exclusive-lock
/// enable/disable, object-map/fast-diff enable/disable, and deep-flatten
/// disable. When the image carries the exclusive-lock feature and another
/// client owns it, the validated request is forwarded to the actual owner
/// executor. The object-map and fast-diff transitions durably set/clear the
/// per-version invalid flags, update the feature mask, and create/remove the
/// per-version map objects; the open handles reconfigure on the header-update
/// notification. JOURNALING enable/disable runs the ADR 0700 journal
/// lifecycle in the owner executor (create/open before the feature bit is
/// set, close/remove before it is cleared).
///
/// # Safety
/// `image` is a live, writable image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_update_features(
    image: *mut c_void,
    features: u64,
    enabled: u8,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let features_enabled = enabled != 0;
    let disable_journaling = !features_enabled && features & FEATURE_JOURNALING != 0;
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    super::drive_forwardable_admin(
        handle,
        |activity| {
            if disable_journaling {
                activity.reserve_write_blocking_owner_acquisition()
            } else {
                activity.reserve_write()
            }
        },
        |writer| {
            if snapshot_selected(handle) {
                return Err(-libc::EROFS);
            }
            let (head, _) = writer.current()?;
            let current_features = head.header().features;
            // The read-only gate follows the refresh and precedes the format
            // `-EINVAL` (gate table `rbd_update_features`).
            writer.refuse_read_only()?;
            validate_feature_update(current_features, features, features_enabled).map(|_| ())
        },
        || Ok(()),
        super::AdminForwardSpec {
            operation: Some(&rustyrbd::AdminOperation::UpdateFeatures {
                features,
                enabled: features_enabled,
            }),
            label: "update_features",
            admission: super::AdminOp::UpdateFeatures,
            forward_if_features: 0,
            rebuild: false,
            disabled_journal_policy: disable_journaling,
        },
        |_, _| {},
        |writer, _turn| match crate::FlatImageWriter::commit_update_features(
            writer.as_ref(),
            features,
            features_enabled,
            None,
        ) {
            Ok(committed) => {
                super::AdminLocal::Settled(committed.finish(|| handle.notify_committed_update()))
            }
            Err(status) if status == -crate::ERESTART => super::AdminLocal::Restart,
            Err(status) => super::AdminLocal::Settled(status),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_lock_admission_follows_current_features_after_enable_and_disable() {
        let current = std::cell::Cell::new(false);
        let query = || Ok(current.get());
        assert_eq!(
            exclusive_lock_admission(false, true, false, query),
            Ok(false)
        );
        current.set(true);
        assert_eq!(
            exclusive_lock_admission(false, true, false, query),
            Ok(true)
        );
        current.set(false);
        assert_eq!(
            exclusive_lock_admission(false, true, false, query),
            Ok(false)
        );
        assert_eq!(
            exclusive_lock_admission(false, true, false, || Err(-libc::EACCES)),
            Err(-libc::EACCES)
        );
        for (snapshot, writable, read_only) in [
            (true, true, false),
            (false, false, false),
            (false, true, true),
        ] {
            assert_eq!(
                exclusive_lock_admission(snapshot, writable, read_only, || panic!(
                    "ineligible view queried"
                )),
                Ok(false)
            );
        }
    }

    #[test]
    fn lock_acquire_rejects_a_missing_image() {
        assert_eq!(
            unsafe { rbd_lock_acquire(std::ptr::null_mut(), LOCK_MODE_EXCLUSIVE) },
            -libc::EINVAL
        );
    }

    #[test]
    fn is_exclusive_lock_owner_rejects_missing_arguments() {
        let mut is_owner = 0;
        assert_eq!(
            unsafe { rbd_is_exclusive_lock_owner(std::ptr::null_mut(), &mut is_owner) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_is_exclusive_lock_owner(std::ptr::null_mut(), std::ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn lock_release_rejects_a_missing_image() {
        assert_eq!(
            unsafe { rbd_lock_release(std::ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn head_object_name_uses_the_image_id() {
        assert_eq!(
            head_object_name(b"abcd").unwrap().to_str().unwrap(),
            "rbd_header.abcd"
        );
    }

    #[test]
    fn lock_get_owners_rejects_missing_arguments() {
        let mut lock_mode = 0;
        let mut max_owners = 0;
        assert_eq!(
            unsafe {
                rbd_lock_get_owners(
                    std::ptr::null_mut(),
                    &mut lock_mode,
                    std::ptr::null_mut(),
                    &mut max_owners,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_lock_get_owners(
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut max_owners,
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn break_lock_rejects_missing_arguments() {
        assert_eq!(
            unsafe {
                rbd_break_lock(
                    std::ptr::null_mut(),
                    c"client.0".as_ptr(),
                    c"cookie".as_ptr(),
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_break_lock(std::ptr::null_mut(), std::ptr::null(), c"cookie".as_ptr()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn lock_break_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_lock_break(std::ptr::null_mut(), LOCK_MODE_EXCLUSIVE, c"addr".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_lock_break(std::ptr::null_mut(), LOCK_MODE_EXCLUSIVE, std::ptr::null()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn parse_entity_name_maps_the_pinned_types_and_numeric_ids() {
        assert_eq!(parse_entity_name(b"client.0"), Some((0x08, 0)));
        assert_eq!(parse_entity_name(b"osd.5"), Some((0x04, 5)));
        assert_eq!(parse_entity_name(b"mon.-1"), Some((0x01, -1)));
        assert_eq!(parse_entity_name(b"mgr.7"), Some((0x10, 7)));
        assert_eq!(parse_entity_name(b"unknown.0"), None);
        assert_eq!(parse_entity_name(b"auth.0"), None);
        assert_eq!(parse_entity_name(b"client."), None);
        assert_eq!(parse_entity_name(b"client.name"), None);
        assert_eq!(parse_entity_name(b"client. 0"), None);
        assert_eq!(parse_entity_name(b"client0"), None);
    }

    #[test]
    fn update_features_rejects_a_missing_image() {
        assert_eq!(
            unsafe { rbd_update_features(std::ptr::null_mut(), 4, 1) },
            -libc::EINVAL
        );
    }

    mod validate_feature_update_checks {
        use super::*;

        #[test]
        fn simple_enable_and_disable_pass() {
            // Exclusive-lock is a supported transition in both directions;
            // DEEP_FLATTEN disable is the other disable-only feature.
            assert_eq!(
                validate_feature_update(0, FEATURE_EXCLUSIVE_LOCK, true),
                Ok(FEATURE_EXCLUSIVE_LOCK)
            );
            assert_eq!(
                validate_feature_update(FEATURE_EXCLUSIVE_LOCK, FEATURE_EXCLUSIVE_LOCK, false),
                Ok(FEATURE_EXCLUSIVE_LOCK)
            );
            assert_eq!(
                validate_feature_update(FEATURE_DEEP_FLATTEN, FEATURE_DEEP_FLATTEN, false),
                Ok(FEATURE_DEEP_FLATTEN)
            );
        }

        #[test]
        fn internal_features_have_no_public_bit() {
            assert_eq!(
                validate_feature_update(0, FEATURE_NON_PRIMARY, true),
                Err(-libc::EINVAL)
            );
            assert_eq!(
                validate_feature_update(0, FEATURE_DIRTY_CACHE, true),
                Err(-libc::EINVAL)
            );
            assert_eq!(
                validate_feature_update(FEATURE_NON_PRIMARY, FEATURE_NON_PRIMARY, false),
                Err(-libc::EINVAL)
            );
        }

        #[test]
        fn deep_flatten_is_disable_only() {
            assert_eq!(
                validate_feature_update(0, FEATURE_DEEP_FLATTEN, true),
                Err(-libc::EINVAL)
            );
        }

        #[test]
        fn unknown_bits_and_zero_masks_are_rejected() {
            assert_eq!(
                validate_feature_update(0, 1 << 16, true),
                Err(-libc::EINVAL)
            );
            assert_eq!(validate_feature_update(0, 0, true), Err(-libc::EINVAL));
            assert_eq!(validate_feature_update(0, 0, false), Err(-libc::EINVAL));
        }

        #[test]
        fn object_map_fast_diff_and_journaling_accepted() {
            // Object-map and fast-diff transitions are accepted in both
            // directions; journaling remains refused until ADR 0700.
            assert_eq!(
                validate_feature_update(5, FEATURE_OBJECT_MAP, true),
                Ok(FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF)
            );
            assert_eq!(
                validate_feature_update(5, FEATURE_FAST_DIFF, true),
                Ok(FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF)
            );
            assert_eq!(
                validate_feature_update(5, FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF, true),
                Ok(FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF)
            );
            assert_eq!(
                validate_feature_update(
                    FEATURE_EXCLUSIVE_LOCK | FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF,
                    FEATURE_OBJECT_MAP,
                    false
                ),
                Ok(FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF)
            );
            // Disabling fast-diff alone expands nowhere in the public
            // precheck; the executor interlocks it with object-map.
            assert_eq!(
                validate_feature_update(
                    FEATURE_EXCLUSIVE_LOCK | FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF,
                    FEATURE_FAST_DIFF,
                    false
                ),
                Ok(FEATURE_FAST_DIFF)
            );
            assert_eq!(
                validate_feature_update(0, FEATURE_JOURNALING, true),
                Ok(FEATURE_JOURNALING)
            );
            assert_eq!(
                validate_feature_update(
                    FEATURE_EXCLUSIVE_LOCK | FEATURE_JOURNALING,
                    FEATURE_JOURNALING,
                    false
                ),
                Ok(FEATURE_JOURNALING)
            );
        }

        #[test]
        fn expansion_precedes_the_state_checks() {
            // Disabling object-map with fast-diff present expands to both
            // bits before the state checks; the returned mask is expanded.
            assert_eq!(
                validate_feature_update(29, FEATURE_OBJECT_MAP, false),
                Ok(FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF)
            );
            // Enabling object-map without fast-diff expands to both bits.
            assert_eq!(
                validate_feature_update(FEATURE_EXCLUSIVE_LOCK, FEATURE_OBJECT_MAP, true),
                Ok(FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF)
            );
            // No public expansion when the other bit is not requested
            // (disable) or already present (enable): the executor
            // interlocks the request itself.
            assert_eq!(
                validate_feature_update(29, FEATURE_FAST_DIFF, false),
                Ok(FEATURE_FAST_DIFF)
            );
            assert_eq!(
                validate_feature_update(
                    FEATURE_EXCLUSIVE_LOCK | FEATURE_OBJECT_MAP,
                    FEATURE_FAST_DIFF,
                    true
                ),
                Ok(FEATURE_FAST_DIFF)
            );
            // The state checks evaluate the expanded request: enabling a
            // bit that is already enabled refuses; disabling a bit that is
            // not enabled refuses.
            assert_eq!(
                validate_feature_update(29, FEATURE_OBJECT_MAP, true),
                Err(-libc::EINVAL)
            );
            assert_eq!(
                validate_feature_update(FEATURE_EXCLUSIVE_LOCK, FEATURE_FAST_DIFF, false),
                Err(-libc::EINVAL)
            );
        }

        #[test]
        fn already_enabled_and_already_disabled_mixtures_are_rejected() {
            assert_eq!(
                validate_feature_update(FEATURE_EXCLUSIVE_LOCK, FEATURE_EXCLUSIVE_LOCK, true),
                Err(-libc::EINVAL)
            );
            assert_eq!(
                validate_feature_update(0, FEATURE_EXCLUSIVE_LOCK, false),
                Err(-libc::EINVAL)
            );
        }
    }

    #[cfg(test)]
    mod feature_mask_checks {
        use super::*;

        // The validation logic is exercised through the public entry point only
        // with a live handle; here we assert the constant relationships that the
        // validation depends on.
        #[test]
        fn mutable_and_disable_masks_are_consistent() {
            const {
                assert!(FEATURES_MUTABLE & FEATURE_EXCLUSIVE_LOCK != 0);
                assert!(FEATURES_DISABLE_ONLY & FEATURE_DEEP_FLATTEN != 0);
                assert!(FEATURES_MUTABLE_INTERNAL & !FEATURES_MUTABLE == 0);
            }
        }
    }
}
