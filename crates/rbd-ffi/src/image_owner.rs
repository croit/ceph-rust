// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Actual image-owner leases and retained post-acquisition cleanup failures.

use crate::rados_context::{
    HeaderLockLease, HeaderWatch, ManagedOwner, PreparedMapAccess, PreparedMapLeases,
    RadosContextPair,
};
use rustyrados::diag;
use rustyrbd::LoadedObjectMap;
use std::{ffi::c_int, mem::MaybeUninit};

/// Only raw HEADER contention enters the peer-request state machine. Setup
/// errors can have identical errnos and must still roll back and propagate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerAcquireError {
    Header(c_int),
    Preparation(c_int),
}
impl OwnerAcquireError {
    pub(crate) fn status(self) -> c_int {
        let status = match self {
            Self::Header(status) | Self::Preparation(status) => status,
        };
        if status < 0 { status } else { -libc::EIO }
    }
    pub(crate) fn waits_for_peer(self) -> bool {
        matches!(self, Self::Header(status) if status == -libc::EBUSY || status == -libc::EAGAIN)
    }
}
impl From<c_int> for OwnerAcquireError {
    fn from(status: c_int) -> Self {
        Self::Preparation(status)
    }
}

/// Proven ownership during setup is not DATA readiness. Keep the actual
/// resources available when both preparation and its rollback fail.
#[derive(Debug)]
pub(crate) enum PreparingOwner {
    Header(Box<HeaderLockLease>),
    Map(Box<PreparedMapLeases>),
}
pub(crate) trait PreparationCleanup {
    fn cleanup(&mut self) -> c_int;
}
impl PreparationCleanup for PreparingOwner {
    fn cleanup(&mut self) -> c_int {
        match self {
            Self::Header(header) => header.try_release(),
            Self::Map(leases) => leases.release(),
        }
    }
}
#[derive(Debug)]
pub(crate) struct FailedOwnerPreparation<T> {
    pub(crate) owner: T,
    pub(crate) status: c_int,
}
pub(crate) fn rollback_preparation<T: PreparationCleanup>(
    mut owner: T,
    setup_error: c_int,
) -> (OwnerAcquireError, Option<FailedOwnerPreparation<T>>) {
    let cleanup_error = owner.cleanup();
    let failed = if cleanup_error == 0 {
        None
    } else {
        Some(FailedOwnerPreparation {
            owner,
            status: if cleanup_error < 0 {
                cleanup_error
            } else {
                -libc::EIO
            },
        })
    };
    (OwnerAcquireError::Preparation(setup_error), failed)
}

#[derive(Debug)]
pub(crate) struct ObjectMapOwner {
    pub(crate) leases: PreparedMapLeases,
    pub(crate) map: LoadedObjectMap,
}

impl ObjectMapOwner {
    /// Update cached state before completion, including filtered class errors.
    /// The class EXISTS predicate also matches EXISTS_CLEAN.
    pub(crate) fn update(
        &mut self,
        watch: &HeaderWatch,
        range: std::ops::Range<u64>,
        state: rustyrbd::ObjectState,
        old: Option<rustyrbd::ObjectState>,
    ) -> c_int {
        if range.start >= range.end || range.end > self.map.object_count() {
            return -libc::ERANGE;
        }
        if let Err(status) = self.check_authority(watch) {
            return status;
        }
        if let Err(error) = self.map.note_submitted_update(range.clone(), state, old) {
            return match error {
                rustyrbd::ObjectMapDecodeError::Allocation => -libc::ENOMEM,
                rustyrbd::ObjectMapDecodeError::Malformed => -libc::EIO,
            };
        }
        self.leases
            .map_access
            .update(watch, &mut self.leases.header_lease, range, state, old)
    }

    pub(crate) fn check_authority(&mut self, watch: &HeaderWatch) -> Result<(), c_int> {
        let status = watch.check();
        if status < 0 {
            return Err(status);
        }
        let status = self.leases.header_lease.check();
        if status != 0 {
            return Err(status);
        }
        Ok(())
    }
}

/// Decode a map that covers every logical object required by its caller.
/// A valid physical tail is retained; rebuild callers may inspect any length.
pub(crate) fn decode_prepared_map(
    reply: &[u8],
    minimum_objects: Option<u64>,
) -> Result<LoadedObjectMap, c_int> {
    let map = LoadedObjectMap::decode(reply).map_err(|error| match error {
        rustyrbd::ObjectMapDecodeError::Allocation => -libc::ENOMEM,
        rustyrbd::ObjectMapDecodeError::Malformed => -libc::EIO,
    })?;
    if minimum_objects.is_some_and(|count| map.object_count() < count) {
        return Err(-libc::EIO);
    }
    Ok(map)
}

/// A proven header lease not yet advertised as prepared ownership.
/// Reserve the optional map rollback slot before acquiring any class lease.
/// The image may refresh metadata between this phase and map preparation.
pub(crate) struct HeaderPreparation {
    header: Box<HeaderLockLease>,
    map_slot: Option<Box<MaybeUninit<PreparedMapLeases>>>,
}

/// Map acquisition failed without publishing a map lease. The actual header
/// remains owned so the caller can apply its continuation or rollback policy.
pub(crate) struct MapPreparationFailure {
    pub(crate) header: Box<HeaderLockLease>,
    pub(crate) status: c_int,
}

impl HeaderPreparation {
    /// Resume map preparation with the same actual held header lease.
    pub(crate) fn from_header(header: HeaderLockLease) -> Self {
        Self {
            header: Box::new(header),
            map_slot: Some(Box::new_uninit()),
        }
    }

    pub(crate) fn into_header(self) -> Box<HeaderLockLease> {
        self.header
    }

    /// Prepare actual map access while preserving lease provenance and cleanup.
    /// Map loading and image admission must finish before publishing readiness.
    pub(crate) fn acquire_map(
        mut self,
        contexts: &RadosContextPair,
        watch: &HeaderWatch,
        image_id: &[u8],
        fast_diff: bool,
    ) -> Result<Box<PreparedMapLeases>, MapPreparationFailure> {
        let Some(slot) = self.map_slot.take() else {
            return Err(MapPreparationFailure {
                header: self.header,
                status: -libc::EINVAL,
            });
        };
        let map = match PreparedMapAccess::acquire(
            contexts,
            watch,
            &mut self.header,
            image_id,
            fast_diff,
        ) {
            Ok(map) => map,
            Err(status) => {
                return Err(MapPreparationFailure {
                    header: self.header,
                    status,
                });
            }
        };
        Ok(Box::write(
            slot,
            PreparedMapLeases {
                map_access: map,
                header_lease: *self.header,
            },
        ))
    }
}

/// Why prepared header ownership has no actual object-map resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeaderMap {
    FeatureAbsent,
    Oversized,
}

#[derive(Debug)]
pub(crate) struct HeaderOwner {
    pub(crate) lease: HeaderLockLease,
    pub(crate) map: HeaderMap,
}

/// Metadata needed by ownership, independent of DATA I/O admission.
#[derive(Clone, Copy)]
pub(crate) struct OwnerState {
    pub(crate) exclusive_lock: bool,
    pub(crate) object_map: bool,
    pub(crate) fast_diff: bool,
    pub(crate) object_count: u64,
    pub(crate) flags: u64,
    pub(crate) refresh_required: bool,
    pub(crate) map_refresh_required: bool,
}

pub(crate) struct OwnerParts<'a> {
    pub(crate) resources: &'a mut ImageOwner,
    pub(crate) contexts: &'a mut RadosContextPair,
    pub(crate) watch: &'a HeaderWatch,
}

/// Caller-specific metadata observation/admission over actual owned resources.
/// Refresh must install a coherent watched head and synchronize invalid flags
/// with an existing cached map. It must not publish ownership on its own.
pub(crate) trait OwnerObservation {
    fn state(&self) -> OwnerState;
    fn image_id(&self) -> &[u8];
    fn parts(&mut self) -> OwnerParts<'_>;
    fn refresh_head(&mut self) -> Result<(), c_int>;
    fn map_current(&mut self);
}

fn abort_owner(
    view: &mut impl OwnerObservation,
    owner: PreparingOwner,
    status: c_int,
) -> OwnerAcquireError {
    let parts = view.parts();
    parts
        .resources
        .abort_preparation(owner, status, &parts.watch.managed_owner())
}

/// Shared FULL preparation. Only raw header contention permits peer handoff.
pub(crate) fn prepare_owner(
    view: &mut impl OwnerObservation,
    require_coverage: bool,
) -> Result<(), OwnerAcquireError> {
    {
        let parts = view.parts();
        if let Some(failed) = &parts.resources.failed {
            return Err(failed.status.into());
        }
        if let Some(status) = parts.watch.owner_failure() {
            return Err(status.into());
        }
    }
    if view.state().refresh_required {
        view.refresh_head()?;
    }
    if !view.state().exclusive_lock {
        return Ok(());
    }
    if !view.state().object_map {
        {
            let parts = view.parts();
            if let Some(owner) = &mut parts.resources.header {
                let status = parts.watch.check();
                if status < 0 {
                    return Err(status.into());
                }
                let status = owner.lease.check();
                return if status == 0 {
                    Ok(())
                } else {
                    Err(status.into())
                };
            }
        }
        let image_id = view.image_id().to_vec();
        let mut header = {
            let parts = view.parts();
            ImageOwner::acquire_header(parts.contexts, parts.watch, &image_id, false)?.into_header()
        };
        let status = view.parts().watch.check();
        if status < 0 {
            return Err(abort_owner(view, PreparingOwner::Header(header), status));
        }
        if let Err(status) = view.refresh_head() {
            return Err(abort_owner(view, PreparingOwner::Header(header), status));
        }
        header.publish_ready();
        view.parts().resources.header = Some(HeaderOwner {
            lease: *header,
            map: HeaderMap::FeatureAbsent,
        });
        return Ok(());
    }
    if view.state().object_count > rustyrbd::MAX_OBJECT_MAP_OBJECTS
        && view.parts().resources.mapped.is_some()
    {
        drop_oversized_map(view)?;
    }
    if view.state().object_count > rustyrbd::MAX_OBJECT_MAP_OBJECTS {
        let header_status = {
            let parts = view.parts();
            if let Some(owner) = &mut parts.resources.header
                && owner.map == HeaderMap::Oversized
            {
                let status = parts.watch.check();
                Some(if status < 0 {
                    status
                } else {
                    owner.lease.check()
                })
            } else {
                None
            }
        };
        if let Some(status) = header_status {
            if status != 0 {
                return Err(status.into());
            }
            invalidate_oversized_header(view)?;
            return Ok(());
        }
    }
    if view.parts().resources.mapped.is_some() {
        {
            let parts = view.parts();
            parts
                .resources
                .mapped
                .as_mut()
                .ok_or(-libc::EINVAL)?
                .check_authority(parts.watch)?;
        }
        let state = view.state();
        if state.map_refresh_required {
            let parts = view.parts();
            let owner = parts.resources.mapped.as_mut().ok_or(-libc::EINVAL)?;
            owner.map = owner.leases.map_access.load(
                parts.watch,
                &mut owner.leases.header_lease,
                state.object_count,
                require_coverage,
                state.flags,
            )?;
            view.map_current();
        }
        return Ok(());
    }
    let image_id = view.image_id().to_vec();
    let preparation = {
        let parts = view.parts();
        if let Some(owner) = parts.resources.header.take() {
            HeaderPreparation::from_header(owner.lease)
        } else {
            ImageOwner::acquire_header(parts.contexts, parts.watch, &image_id, true)?
        }
    };
    if let Err(status) = view.refresh_head() {
        return Err(abort_owner(
            view,
            PreparingOwner::Header(preparation.into_header()),
            status,
        ));
    }
    if view.state().object_count > rustyrbd::MAX_OBJECT_MAP_OBJECTS {
        let mut header = preparation.into_header();
        let prepared = (|| -> Result<(), c_int> {
            let status = view.parts().watch.check();
            if status < 0 {
                return Err(status);
            }
            let state = view.state();
            if state.flags & 1 == 0 {
                let status =
                    crate::rados_context::invalidate_map_header(&mut header, state.fast_diff);
                if status != 0 {
                    return Err(status);
                }
                view.refresh_head()?;
            }
            let status = header.check();
            if status != 0 {
                return Err(status);
            }
            Ok(())
        })();
        if let Err(status) = prepared {
            return Err(abort_owner(view, PreparingOwner::Header(header), status));
        }
        header.publish_ready();
        view.parts().resources.header = Some(HeaderOwner {
            lease: *header,
            map: HeaderMap::Oversized,
        });
        view.map_current();
        return Ok(());
    }
    let fast_diff = view.state().fast_diff;
    let mut leases = {
        let parts = view.parts();
        match preparation.acquire_map(parts.contexts, parts.watch, &image_id, fast_diff) {
            Ok(leases) => leases,
            Err(failed) => {
                return Err(abort_owner(
                    view,
                    PreparingOwner::Header(failed.header),
                    failed.status,
                ));
            }
        }
    };
    let prepared = (|| -> Result<LoadedObjectMap, c_int> {
        let status = view.parts().watch.check();
        if status < 0 {
            return Err(status);
        }
        let status = leases.check_header();
        if status != 0 {
            return Err(status);
        }
        view.refresh_head()?;
        let state = view.state();
        if !state.object_map {
            return Err(-libc::EOPNOTSUPP);
        }
        leases.map_access.load(
            view.parts().watch,
            &mut leases.header_lease,
            state.object_count,
            require_coverage,
            state.flags,
        )
    })();
    let map = match prepared {
        Ok(map) => map,
        Err(status) if status == -libc::EFBIG => {
            if leases.map_access.take_metadata_dirty()
                && let Err(status) = view.refresh_head()
            {
                return Err(abort_owner(view, PreparingOwner::Map(leases), status));
            }
            let mut header = match leases.into_header() {
                Ok(header) => header,
                Err((status, leases)) => {
                    return Err(abort_owner(view, PreparingOwner::Map(leases), status));
                }
            };
            header.publish_ready();
            view.parts().resources.header = Some(HeaderOwner {
                lease: header,
                map: HeaderMap::Oversized,
            });
            view.map_current();
            return Ok(());
        }
        Err(status) => return Err(abort_owner(view, PreparingOwner::Map(leases), status)),
    };
    if leases.map_access.take_metadata_dirty()
        && let Err(status) = view.refresh_head()
    {
        return Err(abort_owner(view, PreparingOwner::Map(leases), status));
    }
    leases.header_lease.publish_ready();
    view.parts().resources.mapped = Some(ObjectMapOwner {
        leases: *leases,
        map,
    });
    view.map_current();
    Ok(())
}

pub(crate) fn drop_oversized_map(view: &mut impl OwnerObservation) -> Result<(), c_int> {
    let dirty = {
        let parts = view.parts();
        let owner = parts.resources.mapped.as_mut().ok_or(-libc::EINVAL)?;
        let status = owner
            .leases
            .map_access
            .invalidate_owned(parts.watch, &mut owner.leases.header_lease);
        if status != 0 {
            return Err(status);
        }
        owner.leases.map_access.take_metadata_dirty()
    };
    if dirty {
        view.refresh_head()?;
    }
    let ObjectMapOwner { leases, map } =
        view.parts().resources.mapped.take().ok_or(-libc::EINVAL)?;
    match Box::new(leases).into_header() {
        Ok(lease) => {
            view.parts().resources.header = Some(HeaderOwner {
                lease,
                map: HeaderMap::Oversized,
            });
            view.map_current();
            Ok(())
        }
        Err((status, leases)) => {
            view.parts().resources.mapped = Some(ObjectMapOwner {
                leases: *leases,
                map,
            });
            Err(status)
        }
    }
}

pub(crate) fn invalidate_oversized_header(view: &mut impl OwnerObservation) -> Result<(), c_int> {
    let state = view.state();
    if state.flags & 1 != 0 {
        return Ok(());
    }
    let parts = view.parts();
    let owner = parts.resources.header.as_mut().ok_or(-libc::EINVAL)?;
    let status = crate::rados_context::invalidate_map_header(&mut owner.lease, state.fast_diff);
    if status != 0 {
        return Err(status);
    }
    view.refresh_head()
}

/// Concrete owner resources shared by DATA writers and lifecycle contexts.
/// Field order keeps every lease ahead of the enclosing watch's teardown.
#[derive(Debug, Default)]
pub(crate) struct ImageOwner {
    pub(crate) mapped: Option<ObjectMapOwner>,
    pub(crate) header: Option<HeaderOwner>,
    pub(crate) failed: Option<FailedOwnerPreparation<PreparingOwner>>,
}

impl ImageOwner {
    /// Release the dependent map lease while retaining the actual header
    /// lease. Image retirement can then delete the map and header without an
    /// ownership gap; a failed map release leaves the complete lease pair.
    pub(crate) fn retain_header_only(&mut self) -> Result<(), i32> {
        if self.mapped.is_none() {
            return Ok(());
        }
        let ObjectMapOwner { leases, map } = self.mapped.take().ok_or(-libc::EINVAL)?;
        match Box::new(leases).into_header() {
            Ok(lease) => {
                self.header = Some(HeaderOwner {
                    lease,
                    map: HeaderMap::FeatureAbsent,
                });
                Ok(())
            }
            Err((status, leases)) => {
                self.mapped = Some(ObjectMapOwner {
                    leases: *leases,
                    map,
                });
                Err(status)
            }
        }
    }

    /// Consume the specific header lease after its header object was
    /// successfully removed. The destroyed lock resource cannot send a
    /// meaningful post-removal LOCK_RELEASED announcement.
    pub(crate) fn retire_destroyed_header(&mut self) -> Result<(), i32> {
        if self.mapped.is_some() {
            return Err(-libc::EBUSY);
        }
        if let Some(mut owner) = self.header.take() {
            owner.lease.retain_remote();
        }
        Ok(())
    }

    /// Delete the exact header while its retained class lease is asserted in
    /// the same RADOS write operation.
    pub(crate) fn remove_owned_header(&mut self, image_id: &[u8]) -> Result<bool, i32> {
        if self.mapped.is_some() {
            return Err(-libc::EBUSY);
        }
        let owner = self.header.as_mut().ok_or(-libc::EINVAL)?;
        if !owner.lease.owns_image(image_id) {
            return Err(-libc::EINVAL);
        }
        owner.lease.remove_owned_header()
    }

    /// Start actual class acquisition with failure stages preserved. No DATA
    /// geometry, map contents or readiness is inferred from the header lease.
    pub(crate) fn acquire_header(
        contexts: &RadosContextPair,
        watch: &HeaderWatch,
        image_id: &[u8],
        prepare_map: bool,
    ) -> Result<HeaderPreparation, OwnerAcquireError> {
        let header_slot = Box::<HeaderLockLease>::new_uninit();
        let map_slot = prepare_map.then(Box::<PreparedMapLeases>::new_uninit);
        let header = HeaderLockLease::acquire_proven(contexts, watch, image_id)
            .map_err(OwnerAcquireError::Header)?;
        Ok(HeaderPreparation {
            header: Box::write(header_slot, header),
            map_slot,
        })
    }

    pub(crate) fn has_owner(&self) -> bool {
        self.has_prepared_owner() || self.failed.is_some()
    }

    pub(crate) fn has_prepared_owner(&self) -> bool {
        self.mapped.is_some() || self.header.is_some()
    }

    /// Replace the actual held header cookie without clearing cleanup fences.
    /// The image refreshes metadata only after this replacement succeeds.
    pub(crate) fn reacquire_cookie(&mut self, watch: &HeaderWatch) -> c_int {
        // A successful header recookie does not prove an uncertain previous
        // map/header unlock failed before committing. Retry drained cleanup
        // and full acquisition instead of clearing that safety fence.
        if let Some(failed) = &self.failed {
            return failed.status;
        }
        if let Some(status) = watch.owner_failure() {
            return status;
        }
        if let Some(owner) = &mut self.mapped {
            owner.leases.header_lease.reacquire_cookie(watch)
        } else if let Some(owner) = &mut self.header {
            owner.lease.reacquire_cookie(watch)
        } else {
            0
        }
    }

    /// Release failed setup first, then map/header leases, retaining failures.
    pub(crate) fn release(&mut self, managed: &ManagedOwner) -> c_int {
        if let Some(failed) = &mut self.failed {
            let status = failed.owner.cleanup();
            if status != 0 {
                failed.status = if status < 0 { status } else { -libc::EIO };
                managed.release_failed(failed.status);
                return failed.status;
            }
            self.failed.take();
        }
        let status = self
            .mapped
            .as_mut()
            .map_or(0, |owner| owner.leases.release());
        if status != 0 {
            let status = if status < 0 { status } else { -libc::EIO };
            managed.release_failed(status);
            return status;
        }
        self.mapped.take();
        let status = self
            .header
            .as_mut()
            .map_or(0, |owner| owner.lease.try_release());
        if status == 0 {
            self.header.take();
        }
        if status < 0 {
            status
        } else if status == 0 {
            0
        } else {
            managed.release_failed(-libc::EIO);
            -libc::EIO
        }
    }

    pub(crate) fn abort_preparation(
        &mut self,
        owner: PreparingOwner,
        setup_error: c_int,
        managed: &ManagedOwner,
    ) -> OwnerAcquireError {
        let (error, failed) = rollback_preparation(owner, setup_error);
        if let Some(failed) = &failed {
            managed.release_failed(failed.status);
            diag!(
                "WARNING RBD post-acquire cleanup failed (cleanup={}, preparation={setup_error}); retaining ownership resources",
                failed.status
            );
        }
        self.failed = failed;
        error
    }
}

#[cfg(test)]
mod tests {
    use super::decode_prepared_map;
    use rustyrbd::{LoadedObjectMap, ObjectState};

    #[test]
    fn loaded_map_preserves_physical_tail_and_all_states() {
        for state in [
            ObjectState::Nonexistent,
            ObjectState::Exists,
            ObjectState::Pending,
            ObjectState::ExistsClean,
        ] {
            let original = LoadedObjectMap::filled(4, state).unwrap();
            let reply = original.encode().unwrap();
            for minimum in [Some(0), Some(1), Some(4), None] {
                let map = decode_prepared_map(&reply, minimum).unwrap();
                assert_eq!(map, original);
                assert_eq!(map.state(3), Some(state));
            }
            assert_eq!(decode_prepared_map(&reply, Some(5)), Err(-libc::EIO));
        }
    }

    #[test]
    fn map_coverage_never_accepts_truncated_encoding_or_insufficient_coverage() {
        let reply = LoadedObjectMap::filled(4, ObjectState::Exists)
            .unwrap()
            .encode()
            .unwrap();
        for end in 0..reply.len() {
            assert_eq!(decode_prepared_map(&reply[..end], Some(1)), Err(-libc::EIO));
        }
        let empty = LoadedObjectMap::filled(0, ObjectState::Nonexistent)
            .unwrap()
            .encode()
            .unwrap();
        assert!(decode_prepared_map(&empty, Some(0)).is_ok());
        assert_eq!(decode_prepared_map(&empty, Some(1)), Err(-libc::EIO));
    }
}
