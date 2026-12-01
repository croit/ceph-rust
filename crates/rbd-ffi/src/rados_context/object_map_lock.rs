// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Exclusive class lock for one RBD head object map.

use super::{HeaderLockLease, HeaderWatch, RadosContextPair};
use crate::image_api::{context_errno, read_errno};
use rustyrados::diag;
use rustyrbd::{MAX_OBJECT_MAP_OBJECTS, ObjectMapLockWire, ObjectState};

trait AcquireMap {
    fn authority(&mut self) -> i32;
    fn acquire(&mut self) -> i32;
    fn assert_owned(&mut self) -> i32;
    fn holders(&mut self) -> Result<Vec<Vec<u8>>, i32>;
    fn break_one(&mut self, input: &[u8]) -> i32;
}

// The public DATA ABI uses nonnegative values for byte counts. Never let an
// invalid positive class status escape as an apparently successful short write.
fn acquisition_error(status: i32) -> i32 {
    if status < 0 { status } else { -libc::EIO }
}

/// Losing actual header/watch authority cannot be filtered as a map-open
/// continuation, even when its errno matches a provider map operation error.
#[derive(Debug, PartialEq, Eq)]
enum MapAcquireError {
    Authority(i32),
    Operation(i32),
}
impl MapAcquireError {
    fn status(self) -> i32 {
        match self {
            Self::Authority(status) | Self::Operation(status) => status,
        }
    }
}

fn acquire_map(driver: &mut impl AcquireMap) -> Result<(), i32> {
    acquire_map_checked(driver).map_err(MapAcquireError::status)
}

fn acquire_map_checked(driver: &mut impl AcquireMap) -> Result<(), MapAcquireError> {
    let mut broke = false;
    loop {
        let status = driver.authority();
        if status != 0 {
            return Err(MapAcquireError::Authority(acquisition_error(status)));
        }
        match driver.acquire() {
            0 => return Ok(()),
            status if status == -libc::EEXIST => {
                // Class lock checks the existing cookie before lock type.
                // Do not turn an existing shared entry into an exclusive lease.
                let status = driver.assert_owned();
                return if status == 0 {
                    Ok(())
                } else {
                    Err(MapAcquireError::Operation(acquisition_error(status)))
                };
            }
            status if status == -libc::EBUSY && !broke => {}
            status => return Err(MapAcquireError::Operation(acquisition_error(status))),
        }
        let inputs = match driver.holders() {
            Ok(inputs) => inputs,
            Err(status) if status == -libc::ENOENT => continue,
            Err(status) => return Err(MapAcquireError::Operation(acquisition_error(status))),
        };
        // These class methods replace a whole xattr. Separate completed
        // operations make each removal observe the preceding committed value;
        // a compound can read the same original xattr for every class call.
        for input in &inputs {
            let status = driver.authority();
            if status != 0 {
                return Err(MapAcquireError::Authority(acquisition_error(status)));
            }
            let status = driver.break_one(input);
            if status != 0 && status != -libc::ENOENT {
                return Err(MapAcquireError::Operation(acquisition_error(status)));
            }
        }
        broke = true;
    }
}

struct MapAcquire<'a> {
    contexts: &'a mut RadosContextPair,
    watch: &'a HeaderWatch,
    header: &'a mut HeaderLockLease,
    image_id: &'a [u8],
    object: std::ffi::CString,
    managed: std::sync::Arc<super::ManagedOwner>,
}
impl AcquireMap for MapAcquire<'_> {
    fn authority(&mut self) -> i32 {
        if self.managed.closing() {
            return -libc::ESHUTDOWN;
        }
        let status = self.watch.check();
        if status < 0 {
            status
        } else {
            self.header.check()
        }
    }
    fn acquire(&mut self) -> i32 {
        self.contexts.write_object_map_class_in(
            self.image_id,
            c"lock",
            c"lock",
            &ObjectMapLockWire.acquire(),
        )
    }
    fn assert_owned(&mut self) -> i32 {
        match self.contexts.read_object_map_class_in(
            self.image_id,
            c"lock",
            c"assert_locked",
            &ObjectMapLockWire.assert_owned(),
        ) {
            Ok(reply) if reply.is_empty() => 0,
            Ok(_) => -libc::EIO,
            Err(error) => read_errno(error),
        }
    }
    fn holders(&mut self) -> Result<Vec<Vec<u8>>, i32> {
        let reply = self
            .contexts
            .read_object_map_class_in(self.image_id, c"lock", c"get_info", &rustyrbd::info())
            .map_err(read_errno)?;
        let holders = rustyrbd::decode_holders(&reply).map_err(|_| -libc::EBADMSG)?;
        holders
            .iter()
            .map(|holder| {
                rustyrbd::HeaderLockWire::break_lock_input(
                    &holder.cookie,
                    holder.entity.ty,
                    holder.entity.num,
                )
                .map_err(|_| -libc::EBADMSG)
            })
            .collect()
    }
    fn break_one(&mut self, input: &[u8]) -> i32 {
        self.contexts
            .class_write_exec_op(&self.object, c"lock", c"break_lock", input)
    }
}

/// Ordered owner cleanup, statically dispatched for the two concrete leases.
trait OwnerLock {
    fn try_release(&mut self) -> i32;
    fn release_on_drop(&mut self) -> i32;
    fn retain_remote(&mut self);
}

macro_rules! owner_lock {
    ($kind:ty) => {
        impl OwnerLock for $kind {
            fn try_release(&mut self) -> i32 {
                <$kind>::try_release(self)
            }
            fn release_on_drop(&mut self) -> i32 {
                <$kind>::release_on_drop(self)
            }
            fn retain_remote(&mut self) {
                <$kind>::retain_remote(self)
            }
        }
    };
}
owner_lock!(ObjectMapLockLease);
owner_lock!(HeaderLockLease);

fn release_in_order(map: &mut impl OwnerLock, header: &mut impl OwnerLock) -> i32 {
    let status = map.try_release();
    if status != 0 {
        return status;
    }
    header.try_release()
}

fn drop_in_order(map: &mut impl OwnerLock, header: &mut impl OwnerLock) {
    let mut status = map.release_on_drop();
    if status == 0 {
        status = header.release_on_drop();
    }
    if status != 0 {
        map.retain_remote();
        header.retain_remote();
        diag!("WARNING RBD owner lock cleanup failed ({status}); automatic cleanup stopped");
    }
}

/// Owned map/header pair whose header cannot move before map unlock completes.
/// Failed explicit releases retain the resources for inspection or retry.
#[derive(Debug)]
pub struct MapHeaderLeases {
    pub(crate) map_lease: ObjectMapLockLease,
    pub(crate) header_lease: HeaderLockLease,
}

impl MapHeaderLeases {
    /// Acquire both locks using the same validated watched image identity.
    pub fn acquire(
        contexts: &RadosContextPair,
        watch: &HeaderWatch,
        image_id: &[u8],
    ) -> Result<Self, i32> {
        let mut header_lease = HeaderLockLease::acquire(contexts, watch, image_id)?;
        let map_lease = ObjectMapLockLease::acquire(contexts, watch, &mut header_lease, image_id)?;
        Ok(Self {
            map_lease,
            header_lease,
        })
    }

    /// Check current header ownership without transferring it.
    pub fn check_header(&mut self) -> i32 {
        self.header_lease.check()
    }

    /// Borrow both leases for an asserted map operation without separating
    /// their ordered cleanup lifetime.
    pub fn map_operation(
        &mut self,
        operation: impl FnOnce(&mut ObjectMapLockLease, &mut HeaderLockLease) -> i32,
    ) -> i32 {
        operation(&mut self.map_lease, &mut self.header_lease)
    }

    /// Release the dependent map while retaining header ownership. Failure
    /// also prevents the pair's destructor from releasing the header.
    pub fn release_map(&mut self) -> i32 {
        self.map_lease.try_release()
    }

    /// Release map then header, retaining the local leases on error.
    /// A completed unlock is not undone if its later notification fails.
    pub fn release(&mut self) -> i32 {
        release_in_order(&mut self.map_lease, &mut self.header_lease)
    }
}

impl Drop for MapHeaderLeases {
    fn drop(&mut self) {
        drop_in_order(&mut self.map_lease, &mut self.header_lease);
    }
}

/// Actual metadata I/O and map identity, without any claim of lock ownership.
/// HEAD mutations assert the map lock in the same provider operation; snapshot
/// targets retain the existing watched-header guard at the caller.
#[derive(Debug)]
struct MapIo {
    contexts: RadosContextPair,
    image_id: Vec<u8>,
}
impl MapIo {
    fn resize(&mut self, object_count: u64, default_state: ObjectState) -> i32 {
        let mut input = Vec::with_capacity(9);
        input.extend_from_slice(&object_count.to_le_bytes());
        input.push(default_state as u8);
        self.contexts.write_object_map_asserted(
            &self.image_id,
            &ObjectMapLockWire.assert_owned(),
            c"object_map_resize",
            &input,
        )
    }
    fn update(
        &mut self,
        range: std::ops::Range<u64>,
        new_state: ObjectState,
        current_state: Option<ObjectState>,
    ) -> i32 {
        // Two u64 offsets, state, presence tag and optional old state.
        let mut input = Vec::with_capacity(18 + usize::from(current_state.is_some()));
        input.extend_from_slice(&range.start.to_le_bytes());
        input.extend_from_slice(&range.end.to_le_bytes());
        input.push(new_state as u8);
        input.push(u8::from(current_state.is_some()));
        if let Some(state) = current_state {
            input.push(state as u8);
        }
        self.contexts.write_object_map_asserted(
            &self.image_id,
            &ObjectMapLockWire.assert_owned(),
            c"object_map_update",
            &input,
        )
    }
    fn snapshot_added(&mut self) -> i32 {
        self.contexts.write_object_map_asserted(
            &self.image_id,
            &ObjectMapLockWire.assert_owned(),
            c"object_map_snap_add",
            &[],
        )
    }
    fn snapshot_removed(&mut self, successor: Option<u64>, snapshot_map: &[u8]) -> i32 {
        if let Some(successor) = successor {
            let object = match RadosContextPair::object_map_snapshot_name(&self.image_id, successor)
            {
                Ok(object) => object,
                Err(status) => return status,
            };
            self.contexts.write_metadata_class_object(
                &object,
                c"rbd",
                c"object_map_snap_remove",
                snapshot_map,
            )
        } else {
            self.contexts.write_object_map_asserted(
                &self.image_id,
                &ObjectMapLockWire.assert_owned(),
                c"object_map_snap_remove",
                snapshot_map,
            )
        }
    }
    fn restore_snapshot_map(&mut self, snapshot_map: &[u8]) -> i32 {
        self.contexts.write_object_map_asserted(
            &self.image_id,
            &ObjectMapLockWire.assert_owned(),
            c"object_map_save",
            snapshot_map,
        )
    }
}

/// A prepared map access path, distinguishing proven locks from filtered
/// acquisition without making the latter into a lease.
#[derive(Debug)]
enum PreparedMapResource {
    Proven(ObjectMapLockLease),
    Unproven(MapIo),
}
#[derive(Debug)]
pub(crate) struct PreparedMapAccess {
    resource: PreparedMapResource,
    invalid: bool,
    metadata_dirty: bool,
    fast_diff: bool,
    release_error: Option<i32>,
    retained: bool,
}

/// Class `set_flags` input for one header version: value, mask and snapshot
/// ID (NOSNAP for HEAD), each u64 LE.
pub(crate) fn set_flags_payload(value: u64, mask: u64, snapshot_id: u64) -> [u8; 24] {
    let mut input = [0u8; 24];
    input[..8].copy_from_slice(&value.to_le_bytes());
    input[8..16].copy_from_slice(&mask.to_le_bytes());
    input[16..].copy_from_slice(&snapshot_id.to_le_bytes());
    input
}

/// Asserted invalidation shared by mapped and genuinely mapless preparation.
pub(crate) fn invalidate_map_header(header: &mut HeaderLockLease, fast_diff: bool) -> i32 {
    let bits = if fast_diff { 3u64 } else { 1 };
    header.mutate(c"set_flags", &set_flags_payload(bits, bits, opwire::NOSNAP))
}

fn invalid_snapshot_flags_payload(successor: Option<u64>, fast_diff: bool) -> [u8; 24] {
    let bits = if fast_diff { 3u64 } else { 1 };
    set_flags_payload(bits, bits, successor.unwrap_or(opwire::NOSNAP))
}

fn mark_successor_invalidation_state(
    successor: Option<u64>,
    invalid: &mut bool,
    metadata_dirty: &mut bool,
) {
    if successor.is_none() {
        *invalid = true;
        *metadata_dirty = true;
    }
}

impl PreparedMapAccess {
    fn io(&self) -> &MapIo {
        match &self.resource {
            PreparedMapResource::Proven(lease) => &lease.io,
            PreparedMapResource::Unproven(io) => io,
        }
    }
    fn io_mut(&mut self) -> &mut MapIo {
        match &mut self.resource {
            PreparedMapResource::Proven(lease) => &mut lease.io,
            PreparedMapResource::Unproven(io) => io,
        }
    }
    pub(crate) fn acquire(
        contexts: &RadosContextPair,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        image_id: &[u8],
        fast_diff: bool,
    ) -> Result<Self, i32> {
        if !watch.matches_context(contexts) || !header.owns_image(image_id) {
            return Err(-libc::EINVAL);
        }
        let mut io = MapIo {
            contexts: contexts.duplicate_metadata_pair().map_err(context_errno)?,
            image_id: image_id.to_vec(),
        };
        let object = std::ffi::CString::new([b"rbd_object_map.".as_slice(), image_id].concat())
            .map_err(|_| -libc::EINVAL)?;
        let result = acquire_map_checked(&mut MapAcquire {
            contexts: &mut io.contexts,
            watch,
            header,
            image_id,
            object,
            managed: watch.managed_owner(),
        });
        let resource = match result {
            Ok(()) => PreparedMapResource::Proven(ObjectMapLockLease {
                io,
                active: true,
                release_error: None,
            }),
            Err(MapAcquireError::Authority(status)) => return Err(status),
            Err(MapAcquireError::Operation(_)) => PreparedMapResource::Unproven(io),
        };
        Ok(Self {
            resource,
            invalid: false,
            metadata_dirty: false,
            fast_diff,
            release_error: None,
            retained: false,
        })
    }
    fn check_header(&self, watch: &HeaderWatch, header: &mut HeaderLockLease) -> i32 {
        if self.retained
            || !watch.matches_context(&self.io().contexts)
            || !header.owns_image(&self.io().image_id)
        {
            return -libc::EINVAL;
        }
        if let PreparedMapResource::Proven(lease) = &self.resource
            && !lease.active
        {
            return -libc::ENOENT;
        }
        let status = watch.check();
        if status < 0 { status } else { header.check() }
    }
    /// Validate an already acquired map lease without acquiring a replacement.
    pub(crate) fn check_retained_owner(
        &self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
    ) -> i32 {
        let status = self.check_header(watch, header);
        if status != 0 {
            return status;
        }
        match &self.resource {
            PreparedMapResource::Proven(lease) => lease.check(),
            PreparedMapResource::Unproven(_) => -crate::ERESTART,
        }
    }
    /// Observed invalidation is sticky until an authoritative rebuild succeeds.
    /// A header-only flag clear cannot validate the cached map.
    pub(crate) fn observe_flags(&mut self, flags: u64) {
        self.invalid |= flags & 1 != 0;
    }
    pub(crate) fn rebuilt(&mut self) {
        self.invalid = false;
    }
    pub(crate) fn shortcuts_valid(&self) -> bool {
        !self.invalid
    }
    pub(crate) fn take_metadata_dirty(&mut self) -> bool {
        std::mem::take(&mut self.metadata_dirty)
    }
    fn flags(&mut self) -> Result<u64, i32> {
        let io = self.io_mut();
        let bytes = io
            .contexts
            .read_header_class(&io.image_id, c"get_flags", &(u64::MAX - 1).to_le_bytes())
            .map_err(read_errno)?;
        Ok(u64::from_le_bytes(
            bytes.try_into().map_err(|_| -libc::EIO)?,
        ))
    }
    fn timeout_may_invalidate(&self, status: i32) -> Result<bool, i32> {
        if status != -libc::ETIMEDOUT {
            return Ok(true);
        }
        diag!(
            "WARNING TIMEOUT RBD object-map operation exceeded provider deadline (duration unavailable)"
        );
        match self
            .io()
            .contexts
            .rbd_config_bool(c"rbd_invalidate_object_map_on_timeout")
        {
            Ok(value) => Ok(value),
            Err(status) if status == -libc::ENOENT => Ok(true),
            Err(status) => Err(status),
        }
    }
    fn set_invalid_flags(&mut self, header: &mut HeaderLockLease) -> i32 {
        self.invalid = true;
        self.metadata_dirty = true;
        invalidate_map_header(header, self.fast_diff)
    }
    /// Mark the map invalid under a retained header lease (spec section 11
    /// step 4, and the oversize drop): the flag an authoritative rebuild
    /// clears.
    pub(crate) fn invalidate_owned(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
    ) -> i32 {
        let status = self.check_header(watch, header);
        if status != 0 {
            return status;
        }
        self.invalidate(header)
    }

    fn invalidate(&mut self, header: &mut HeaderLockLease) -> i32 {
        self.invalid = true;
        let flags = match self.flags() {
            Ok(flags) => flags,
            Err(status) => return status,
        };
        if flags & 1 != 0 {
            0
        } else {
            self.set_invalid_flags(header)
        }
    }
    fn finish_update(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        status: i32,
    ) -> i32 {
        if status == 0 {
            return 0;
        }
        let authority = self.check_header(watch, header);
        if authority != 0 {
            return authority;
        }
        match self.timeout_may_invalidate(status) {
            Ok(false) => return status,
            Ok(true) => {}
            Err(error) => return error,
        }
        self.invalid = true;
        // The reference filters an update error when flags are already invalid
        // or unavailable. Shortcut use remains conservatively disabled locally.
        match self.flags() {
            Ok(flags) if flags & 1 != 0 => 0,
            // Unknown global flags cannot prove durable invalidation. Issue an
            // asserted idempotent flag write, rather than only trusting cache.
            _ => self.set_invalid_flags(header),
        }
    }
    pub(crate) fn load(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        objects: u64,
        require_coverage: bool,
        observed_flags: u64,
    ) -> Result<rustyrbd::LoadedObjectMap, i32> {
        self.observe_flags(observed_flags);
        let status = self.check_header(watch, header);
        if status != 0 {
            return Err(status);
        }
        if objects > MAX_OBJECT_MAP_OBJECTS {
            let status = self.invalidate(header);
            return Err(if status == 0 { -libc::EFBIG } else { status });
        }
        let io = self.io();
        let loaded = io
            .contexts
            .read_object_map(&io.image_id)
            .map_err(read_errno);
        let (status, repair, truncate) = match loaded {
            Ok(bytes) => match crate::image_owner::decode_prepared_map(&bytes, None) {
                Ok(map) if !require_coverage || map.object_count() >= objects => return Ok(map),
                Ok(_) => (-libc::EIO, true, false),
                Err(status) if status == -libc::ENOMEM => return Err(status),
                Err(_) => (-libc::EINVAL, true, true),
            },
            Err(status) if status == -libc::ENOMEM => return Err(status),
            Err(status) => (status, status == -libc::EINVAL, status == -libc::EINVAL),
        };
        if !self.timeout_may_invalidate(status)? {
            return Err(status);
        }
        let map = rustyrbd::LoadedObjectMap::filled(objects, ObjectState::Exists)
            .map_err(super::object_map::map_decode_errno)?;
        let invalidation = self.invalidate(header);
        if invalidation != 0 {
            return Err(invalidation);
        }
        if repair {
            let io = self.io_mut();
            let repaired = io.contexts.repair_object_map_asserted(
                &io.image_id,
                &ObjectMapLockWire.assert_owned(),
                objects,
                truncate,
            );
            if repaired != 0 {
                diag!("WARNING RBD conservative map repair failed ({repaired})");
            }
        }
        Ok(map)
    }
    pub(crate) fn update(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        range: std::ops::Range<u64>,
        state: ObjectState,
        old: Option<ObjectState>,
    ) -> i32 {
        if range.start >= range.end || range.end > MAX_OBJECT_MAP_OBJECTS {
            return -libc::EINVAL;
        }
        let status = self.check_header(watch, header);
        if status != 0 {
            return status;
        }
        let status = self.io_mut().update(range, state, old);
        self.finish_update(watch, header, status)
    }
    pub(crate) fn resize(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        count: u64,
        state: ObjectState,
    ) -> i32 {
        if count > MAX_OBJECT_MAP_OBJECTS {
            return -libc::EINVAL;
        }
        let status = self.check_header(watch, header);
        if status != 0 {
            return status;
        }
        let status = self.io_mut().resize(count, state);
        self.finish_update(watch, header, status)
    }
    /// Rebuild must see the actual resize result: ESTALE triggers DATA trim.
    /// Filtering it to success would allow save/flag-clear over stale DATA.
    pub(crate) fn resize_for_rebuild(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        count: u64,
        state: ObjectState,
    ) -> i32 {
        if count > MAX_OBJECT_MAP_OBJECTS {
            return -libc::EINVAL;
        }
        let status = self.check_header(watch, header);
        if status != 0 {
            return status;
        }
        self.io_mut().resize(count, state)
    }
    pub(crate) fn snapshot_added(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
    ) -> i32 {
        let status = self.check_header(watch, header);
        if status != 0 {
            return status;
        }
        // Snapshot-specific error publication belongs to its existing caller.
        self.io_mut().snapshot_added()
    }
    pub(crate) fn snapshot_removed(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        successor: Option<u64>,
        bytes: &[u8],
    ) -> i32 {
        let status = self.check_header(watch, header);
        if status != 0 {
            return status;
        }
        self.io_mut().snapshot_removed(successor, bytes)
    }

    /// Conservatively invalidate the actual chronological successor. This
    /// uses header authority only; snapshot successors have no HEAD map lock.
    pub(crate) fn invalidate_successor(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        successor: Option<u64>,
        fast_diff: bool,
    ) -> i32 {
        let status = self.check_header(watch, header);
        if status != 0 {
            return status;
        }
        mark_successor_invalidation_state(successor, &mut self.invalid, &mut self.metadata_dirty);
        let input = invalid_snapshot_flags_payload(successor, fast_diff);
        header.mutate(c"set_flags", &input)
    }
    pub(crate) fn restore_snapshot_map(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        bytes: &[u8],
    ) -> i32 {
        let status = self.check_header(watch, header);
        if status != 0 {
            return status;
        }
        self.io_mut().restore_snapshot_map(bytes)
    }
    fn try_release(&mut self) -> i32 {
        if self.retained {
            return 0;
        }
        let status = match &mut self.resource {
            PreparedMapResource::Proven(lease) => lease.try_release(),
            PreparedMapResource::Unproven(io) => {
                // A filtered operation can have uncertain delivery. Inspect the
                // actual exclusive identity before cleaning a possible own lock;
                // never unlock another entity's or an existing shared lock.
                match io.contexts.read_object_map_class_in(
                    &io.image_id,
                    c"lock",
                    c"assert_locked",
                    &ObjectMapLockWire.assert_owned(),
                ) {
                    Ok(reply) if reply.is_empty() => {
                        let status = io.contexts.write_object_map_class_in(
                            &io.image_id,
                            c"lock",
                            c"unlock",
                            &ObjectMapLockWire.release(),
                        );
                        if status == -libc::ENOENT { 0 } else { status }
                    }
                    Ok(_) => -libc::EIO,
                    Err(error) => match read_errno(error) {
                        status if [-libc::ENOENT, -libc::EBUSY].contains(&status) => 0,
                        status => status,
                    },
                }
            }
        };
        self.release_error = (status != 0).then_some(status);
        status
    }
    fn release_on_drop(&mut self) -> i32 {
        match self.release_error {
            Some(status) => status,
            None => self.try_release(),
        }
    }
    fn retain_remote(&mut self) {
        if let PreparedMapResource::Proven(lease) = &mut self.resource {
            lease.retain_remote();
        }
        self.retained = true;
    }
}
owner_lock!(PreparedMapAccess);

/// Actual header plus separately represented map access. This type does not
/// claim both class leases were acquired; MapHeaderLeases remains strict.
#[derive(Debug)]
pub(crate) struct PreparedMapLeases {
    pub(crate) map_access: PreparedMapAccess,
    pub(crate) header_lease: HeaderLockLease,
}
impl PreparedMapLeases {
    /// Close only actual map resources. On failure the full pair is returned
    /// intact; on success the existing header lease is moved, never recreated.
    pub(crate) fn into_header(mut self: Box<Self>) -> Result<HeaderLockLease, (i32, Box<Self>)> {
        let status = self.map_access.try_release();
        if status != 0 {
            return Err((status, self));
        }
        self.map_access.retain_remote();
        let mut leases = std::mem::ManuallyDrop::new(*self);
        // SAFETY: successful ordered map close precedes this transfer. Suppress
        // the pair's Drop so it cannot release the transferred header. Move that
        // field exactly once and destroy the other field exactly once; its remote
        // cleanup is retired above. No fields remain to be dropped afterward.
        unsafe {
            let header = std::ptr::read(&leases.header_lease);
            std::ptr::drop_in_place(&mut leases.map_access);
            Ok(header)
        }
    }

    pub(crate) fn check_header(&mut self) -> i32 {
        self.header_lease.check()
    }
    pub(crate) fn release(&mut self) -> i32 {
        release_in_order(&mut self.map_access, &mut self.header_lease)
    }
}
impl Drop for PreparedMapLeases {
    fn drop(&mut self) {
        drop_in_order(&mut self.map_access, &mut self.header_lease);
    }
}

/// An object-map lock held by this RADOS entity while its watched header
/// owner remains valid. A separate class assertion fences every map write.
pub struct ObjectMapLockLease {
    io: MapIo,
    active: bool,
    release_error: Option<i32>,
}

impl std::fmt::Debug for ObjectMapLockLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectMapLockLease")
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl ObjectMapLockLease {
    fn check_owner(&self, watch: &HeaderWatch, header: &mut HeaderLockLease) -> i32 {
        if !self.active
            || !watch.matches_context(&self.io.contexts)
            || !header.owns_image(&self.io.image_id)
        {
            return -libc::EINVAL;
        }
        let status = watch.check();
        if status < 0 {
            return status;
        }
        let status = header.check();
        if status != 0 {
            return status;
        }
        self.check()
    }

    /// Acquire the map after establishing watched header authority. The first
    /// contention removes captured map lockers in separate completed writes,
    /// then reattempts actual acquisition.
    /// Only proven map ownership creates a lease; real failures remain errors.
    pub fn acquire(
        contexts: &RadosContextPair,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        image_id: &[u8],
    ) -> Result<Self, i32> {
        let mut lease = Self::acquire_proven(contexts, watch, header, image_id)?;
        let watch_status = watch.check();
        let status = if watch_status < 0 {
            watch_status
        } else {
            header.check()
        };
        if status != 0 {
            if lease.try_release() != 0 {
                // The acquired map might still be held. Its header owner
                // must not move while this dependent cleanup is uncertain.
                header.retain_remote();
            }
            return Err(status);
        }
        Ok(lease)
    }

    /// Class-proven map lease, with postchecks owned by the preparation scope.
    pub(crate) fn acquire_proven(
        contexts: &RadosContextPair,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        image_id: &[u8],
    ) -> Result<Self, i32> {
        if !watch.matches_context(contexts) || !header.owns_image(image_id) {
            return Err(-libc::EINVAL);
        }
        let owned_image_id = image_id.to_vec();
        let mut contexts = contexts.duplicate_metadata_pair().map_err(context_errno)?;
        let mut object = b"rbd_object_map.".to_vec();
        object.extend_from_slice(image_id);
        let object = std::ffi::CString::new(object).map_err(|_| -libc::EINVAL)?;
        acquire_map(&mut MapAcquire {
            contexts: &mut contexts,
            watch,
            header,
            image_id,
            object,
            managed: watch.managed_owner(),
        })?;
        let lease = Self {
            io: MapIo {
                contexts,
                image_id: owned_image_id,
            },
            active: true,
            release_error: None,
        };
        Ok(lease)
    }

    /// Check this entity's map-lock ownership. This does not fence a later
    /// mutation; that mutation needs the class assertion in the same op.
    pub fn check(&self) -> i32 {
        if !self.active {
            return -libc::ENOENT;
        }
        match self.io.contexts.read_object_map_class_in(
            &self.io.image_id,
            c"lock",
            c"assert_locked",
            &ObjectMapLockWire.assert_owned(),
        ) {
            Ok(reply) if reply.is_empty() => 0,
            Ok(_) => -libc::EIO,
            Err(error) => read_errno(error),
        }
    }

    /// Resize the map under the proven lease and atomic class assertion.
    pub fn resize(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        object_count: u64,
        default_state: ObjectState,
    ) -> i32 {
        if object_count > MAX_OBJECT_MAP_OBJECTS {
            return -libc::EINVAL;
        }
        let status = self.check_owner(watch, header);
        if status != 0 {
            return status;
        }
        self.io.resize(object_count, default_state)
    }

    /// Update a nonempty range under the actual map lease.
    pub fn update(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        range: std::ops::Range<u64>,
        new_state: ObjectState,
        current_state: Option<ObjectState>,
    ) -> i32 {
        if range.start >= range.end || range.end > MAX_OBJECT_MAP_OBJECTS {
            return -libc::EINVAL;
        }
        let status = self.check_owner(watch, header);
        if status != 0 {
            return status;
        }
        self.io.update(range, new_state, current_state)
    }

    /// Apply snapshot creation to the actual locked HEAD map.
    pub fn snapshot_added(&mut self, watch: &HeaderWatch, header: &mut HeaderLockLease) -> i32 {
        let status = self.check_owner(watch, header);
        if status != 0 {
            return status;
        }
        self.io.snapshot_added()
    }

    /// Snapshot successors require real header authority; only HEAD requires
    /// this map's class lock assertion in the same mutation.
    pub fn snapshot_removed(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        successor: Option<u64>,
        snapshot_map: &[u8],
    ) -> i32 {
        if successor.is_none() {
            let status = self.check_owner(watch, header);
            if status != 0 {
                return status;
            }
        } else {
            if !self.active
                || !watch.matches_context(&self.io.contexts)
                || !header.owns_image(&self.io.image_id)
            {
                return -libc::EINVAL;
            }
            let status = watch.check();
            if status < 0 {
                return status;
            }
            let status = header.check();
            if status != 0 {
                return status;
            }
        }
        self.io.snapshot_removed(successor, snapshot_map)
    }

    /// Replace HEAD contents from a validated snapshot under actual authority.
    pub fn restore_snapshot_map(
        &mut self,
        watch: &HeaderWatch,
        header: &mut HeaderLockLease,
        snapshot_map: &[u8],
    ) -> i32 {
        let status = self.check_owner(watch, header);
        if status != 0 {
            return status;
        }
        self.io.restore_snapshot_map(snapshot_map)
    }

    fn finish(&mut self) -> i32 {
        if !self.active {
            return 0;
        }
        let status = self.io.contexts.write_object_map_class_in(
            &self.io.image_id,
            c"lock",
            c"unlock",
            &ObjectMapLockWire.release(),
        );
        if status != 0 && status != -libc::ENOENT {
            return status;
        }
        self.active = false;
        0
    }

    pub(crate) fn try_release(&mut self) -> i32 {
        let status = self.finish();
        self.release_error = (status != 0).then_some(status);
        status
    }

    pub(crate) fn release_on_drop(&mut self) -> i32 {
        if let Some(status) = self.release_error {
            status
        } else {
            self.try_release()
        }
    }

    pub(crate) fn retain_remote(&mut self) {
        self.active = false;
        self.release_error = None;
    }
}

impl Drop for ObjectMapLockLease {
    fn drop(&mut self) {
        let status = self.release_on_drop();
        if status != 0 {
            diag!("WARNING RBD object-map lock cleanup failed ({status})");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AcquireMap, OwnerLock, acquire_map, drop_in_order, invalid_snapshot_flags_payload,
        mark_successor_invalidation_state, release_in_order,
    };
    use std::{cell::RefCell, collections::VecDeque, rc::Rc};

    #[derive(Default)]
    struct MapProbe {
        locks: VecDeque<i32>,
        authority: VecDeque<i32>,
        holders: VecDeque<Result<Vec<Vec<u8>>, i32>>,
        breaks: VecDeque<i32>,
        assertion: i32,
        events: Vec<&'static str>,
        removed: Vec<Vec<u8>>,
    }
    impl MapProbe {
        fn locks(statuses: &[i32]) -> Self {
            Self {
                locks: statuses.iter().copied().collect(),
                ..Self::default()
            }
        }
        fn stale(second: i32, broken: i32) -> Self {
            Self {
                holders: [Ok(vec![vec![7], vec![8]])].into(),
                breaks: [broken, broken].into(),
                ..Self::locks(&[-libc::EBUSY, second])
            }
        }
    }
    impl AcquireMap for MapProbe {
        fn authority(&mut self) -> i32 {
            self.events.push("authority");
            self.authority.pop_front().unwrap_or(0)
        }
        fn acquire(&mut self) -> i32 {
            self.events.push("lock");
            self.locks.pop_front().expect("scripted class lock")
        }
        fn assert_owned(&mut self) -> i32 {
            self.events.push("assert");
            self.assertion
        }
        fn holders(&mut self) -> Result<Vec<Vec<u8>>, i32> {
            self.events.push("list");
            self.holders.pop_front().expect("scripted holder read")
        }
        fn break_one(&mut self, input: &[u8]) -> i32 {
            self.events.push("break");
            self.removed.push(input.to_vec());
            self.breaks.pop_front().expect("scripted committed break")
        }
    }

    #[test]
    fn acquisition_stage_keeps_header_loss_distinct_from_map_failures() {
        use super::{MapAcquireError, acquire_map_checked};
        let mut authority = MapProbe {
            authority: [-libc::EIO].into(),
            ..MapProbe::default()
        };
        assert_eq!(
            acquire_map_checked(&mut authority),
            Err(MapAcquireError::Authority(-libc::EIO))
        );
        assert_eq!(authority.events, ["authority"]);
        let mut operation = MapProbe::locks(&[-libc::EIO]);
        assert_eq!(
            acquire_map_checked(&mut operation),
            Err(MapAcquireError::Operation(-libc::EIO))
        );
        assert_eq!(operation.events, ["authority", "lock"]);
        let mut before_break = MapProbe {
            authority: [0, -libc::EIO].into(),
            ..MapProbe::stale(0, 0)
        };
        assert_eq!(
            acquire_map_checked(&mut before_break),
            Err(MapAcquireError::Authority(-libc::EIO))
        );
        assert_eq!(
            before_break.events,
            ["authority", "lock", "list", "authority"]
        );
        let mut locker_query = MapProbe {
            holders: [Err(-libc::EIO)].into(),
            ..MapProbe::locks(&[-libc::EBUSY])
        };
        assert_eq!(
            acquire_map_checked(&mut locker_query),
            Err(MapAcquireError::Operation(-libc::EIO))
        );
        assert_eq!(locker_query.events, ["authority", "lock", "list"]);
    }

    #[test]
    fn uncontended_map_and_existing_exclusive_owner_are_proven() {
        let mut probe = MapProbe::locks(&[0]);
        assert_eq!(acquire_map(&mut probe), Ok(()));
        assert_eq!(probe.events, ["authority", "lock"]);
        for assertion in [0, -libc::EBUSY, 7] {
            let mut probe = MapProbe {
                assertion,
                ..MapProbe::locks(&[-libc::EEXIST])
            };
            assert_eq!(
                acquire_map(&mut probe),
                if assertion == 0 {
                    Ok(())
                } else {
                    Err(if assertion < 0 { assertion } else { -libc::EIO })
                }
            );
            assert_eq!(probe.events, ["authority", "lock", "assert"]);
        }
    }

    #[test]
    fn stale_map_removals_each_observe_the_preceding_commit() {
        for (broken, second) in [
            (0, 0),
            (-libc::ENOENT, 0),
            (0, -libc::EBUSY),
            (0, -libc::EIO),
        ] {
            let mut probe = MapProbe::stale(second, broken);
            assert_eq!(
                acquire_map(&mut probe),
                if second == 0 { Ok(()) } else { Err(second) }
            );
            assert_eq!(
                probe.events,
                [
                    "authority",
                    "lock",
                    "list",
                    "authority",
                    "break",
                    "authority",
                    "break",
                    "authority",
                    "lock"
                ]
            );
            assert_eq!(probe.removed, [vec![7], vec![8]]);
        }
    }

    #[test]
    fn disappeared_map_retries_authoritative_acquire_without_a_break_attempt() {
        let mut probe = MapProbe {
            holders: [Err(-libc::ENOENT), Err(-libc::ENOENT)].into(),
            ..MapProbe::locks(&[-libc::EBUSY, -libc::EBUSY, 0])
        };
        assert_eq!(acquire_map(&mut probe), Ok(()));
        assert_eq!(
            probe.events,
            [
                "authority",
                "lock",
                "list",
                "authority",
                "lock",
                "list",
                "authority",
                "lock"
            ]
        );
        assert!(probe.removed.is_empty());
    }

    #[test]
    fn empty_map_report_still_marks_the_single_cleanup_attempt() {
        let mut probe = MapProbe {
            holders: [Ok(Vec::new())].into(),
            ..MapProbe::stale(-libc::EBUSY, 0)
        };
        assert_eq!(acquire_map(&mut probe), Err(-libc::EBUSY));
        assert!(probe.removed.is_empty());
    }

    #[test]
    fn lost_header_authority_and_close_prevent_map_break() {
        for status in [-libc::EBUSY, -libc::ESHUTDOWN] {
            let mut probe = MapProbe {
                authority: [0, status].into(),
                ..MapProbe::stale(0, 0)
            };
            assert_eq!(acquire_map(&mut probe), Err(status));
            assert_eq!(probe.events, ["authority", "lock", "list", "authority"]);
            assert!(probe.removed.is_empty());
        }
    }

    #[test]
    fn loss_of_authority_or_error_between_commits_stops_remaining_removals() {
        for status in [-libc::EBUSY, -libc::ESHUTDOWN] {
            let mut probe = MapProbe {
                authority: [0, 0, status].into(),
                ..MapProbe::stale(0, 0)
            };
            assert_eq!(acquire_map(&mut probe), Err(status));
            assert_eq!(probe.removed, [vec![7]]);
            assert_eq!(
                probe.events,
                [
                    "authority",
                    "lock",
                    "list",
                    "authority",
                    "break",
                    "authority"
                ]
            );
        }
        let mut probe = MapProbe {
            breaks: [0, -libc::EIO].into(),
            ..MapProbe::stale(0, 0)
        };
        assert_eq!(acquire_map(&mut probe), Err(-libc::EIO));
        assert_eq!(probe.removed, [vec![7], vec![8]]);
        assert_eq!(probe.locks.len(), 1);
    }

    #[test]
    fn successor_invalidation_payload_targets_snapshot_or_head_and_sets_required_bits() {
        let snapshot = invalid_snapshot_flags_payload(Some(42), true);
        assert_eq!(u64::from_le_bytes(snapshot[..8].try_into().unwrap()), 3);
        assert_eq!(u64::from_le_bytes(snapshot[8..16].try_into().unwrap()), 3);
        assert_eq!(u64::from_le_bytes(snapshot[16..].try_into().unwrap()), 42);

        let head = invalid_snapshot_flags_payload(None, false);
        assert_eq!(u64::from_le_bytes(head[..8].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(head[8..16].try_into().unwrap()), 1);
        assert_eq!(
            u64::from_le_bytes(head[16..].try_into().unwrap()),
            u64::MAX - 1
        );
    }

    #[test]
    fn only_head_invalidation_disables_cached_map_shortcuts_and_marks_metadata_dirty() {
        let (mut invalid, mut metadata_dirty) = (false, false);
        mark_successor_invalidation_state(Some(42), &mut invalid, &mut metadata_dirty);
        assert!(!invalid && !metadata_dirty);
        mark_successor_invalidation_state(None, &mut invalid, &mut metadata_dirty);
        assert!(invalid && metadata_dirty);
    }

    #[test]
    fn failed_map_probe_or_break_never_creates_a_successful_lease() {
        for status in [-libc::EIO, 7] {
            let mut probe = MapProbe::locks(&[status]);
            assert_eq!(acquire_map(&mut probe), Err(-libc::EIO));
        }
        for status in [-libc::EBADMSG, -libc::EIO] {
            let mut probe = MapProbe {
                holders: [Err(status)].into(),
                ..MapProbe::locks(&[-libc::EBUSY])
            };
            assert_eq!(acquire_map(&mut probe), Err(status));
            assert_eq!(probe.events, ["authority", "lock", "list"]);
        }
        let mut probe = MapProbe::stale(0, -libc::EPERM);
        assert_eq!(acquire_map(&mut probe), Err(-libc::EPERM));
        assert_eq!(
            probe.events,
            ["authority", "lock", "list", "authority", "break"]
        );
    }

    struct OwnerLeases<M: OwnerLock, H: OwnerLock> {
        map_lease: M,
        header_lease: H,
    }
    impl<M: OwnerLock, H: OwnerLock> OwnerLeases<M, H> {
        fn release(&mut self) -> i32 {
            release_in_order(&mut self.map_lease, &mut self.header_lease)
        }
    }
    impl<M: OwnerLock, H: OwnerLock> Drop for OwnerLeases<M, H> {
        fn drop(&mut self) {
            drop_in_order(&mut self.map_lease, &mut self.header_lease);
        }
    }

    type Events = Rc<RefCell<Vec<&'static str>>>;

    struct Lease {
        name: &'static str,
        retained: &'static str,
        events: Events,
        replies: VecDeque<i32>,
        active: bool,
        failed: Option<i32>,
    }

    impl OwnerLock for Lease {
        fn try_release(&mut self) -> i32 {
            if !self.active {
                return 0;
            }
            self.events.borrow_mut().push(self.name);
            let status = self.replies.pop_front().expect("scripted unlock outcome");
            self.failed = (status != 0).then_some(status);
            if status == 0 {
                self.active = false;
            }
            status
        }
        fn release_on_drop(&mut self) -> i32 {
            if let Some(status) = self.failed {
                status
            } else {
                self.try_release()
            }
        }
        fn retain_remote(&mut self) {
            if self.active {
                self.events.borrow_mut().push(self.retained);
            }
            self.active = false;
            self.failed = None;
        }
    }

    fn leases(map: &[i32], header: &[i32]) -> (OwnerLeases<Lease, Lease>, Events) {
        let events = Rc::new(RefCell::new(Vec::new()));
        let pair = OwnerLeases {
            map_lease: Lease {
                name: "map",
                retained: "retain-map",
                events: Rc::clone(&events),
                replies: map.iter().copied().collect(),
                active: true,
                failed: None,
            },
            header_lease: Lease {
                name: "header",
                retained: "retain-header",
                events: Rc::clone(&events),
                replies: header.iter().copied().collect(),
                active: true,
                failed: None,
            },
        };
        (pair, events)
    }

    #[test]
    fn map_unlock_failure_keeps_header_and_can_be_explicitly_retried() {
        let (mut pair, events) = leases(&[-libc::EIO, 0], &[0]);
        assert_eq!(pair.release(), -libc::EIO);
        assert_eq!(*events.borrow(), ["map"]);
        assert!(pair.map_lease.active && pair.header_lease.active);
        assert_eq!(pair.release(), 0);
        assert_eq!(*events.borrow(), ["map", "map", "header"]);
        drop(pair);
        assert_eq!(*events.borrow(), ["map", "map", "header"]);
    }

    #[test]
    fn close_after_failed_map_unlock_never_moves_header_authority() {
        let (mut pair, events) = leases(&[-libc::EIO], &[]);
        assert_eq!(pair.release(), -libc::EIO);
        drop(pair);
        assert_eq!(*events.borrow(), ["map", "retain-map", "retain-header"]);
    }

    #[test]
    fn header_failure_retains_resources_without_repeating_map_unlock() {
        let (mut pair, events) = leases(&[0], &[-libc::EACCES, 0]);
        assert_eq!(pair.release(), -libc::EACCES);
        assert!(!pair.map_lease.active && pair.header_lease.active);
        assert_eq!(pair.release(), 0);
        drop(pair);
        assert_eq!(*events.borrow(), ["map", "header", "header"]);
    }

    #[test]
    fn implicit_cleanup_uses_the_same_order_and_preserves_failed_authority() {
        let (pair, events) = leases(&[-libc::EIO], &[]);
        drop(pair);
        assert_eq!(*events.borrow(), ["map", "retain-map", "retain-header"]);
        let (pair, events) = leases(&[0], &[0]);
        drop(pair);
        assert_eq!(*events.borrow(), ["map", "header"]);
    }
}
