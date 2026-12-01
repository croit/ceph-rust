// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Temporary writable metadata ownership without a DATA writer or parent open.

use crate::{
    image_api::{ImageActivity, context_errno, head_errno, read_errno},
    image_owner::{self, ImageOwner, OwnerAcquireError, OwnerObservation, OwnerParts, OwnerState},
    rados_context::{
        BlocklistSettings, ClassReadError, HeaderWatch, LockPolicy, ManagedOwner, RadosContextPair,
        RecoveryCancelled, RequestBlock, WatchedHeadError, WatchedHeadObservation,
    },
    writer_recovery::{AcquireStep, RecoveryDriver, RequestStep, WriterRecovery},
};
use rustyrados::diag;
use rustyrbd::{HeadObservation, ImageLayout};
use std::ffi::CString;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

const EXCLUSIVE_LOCK: u64 = 1 << 2;
const OBJECT_MAP: u64 = 1 << 3;
const FAST_DIFF: u64 = 1 << 4;
const NON_PRIMARY: u64 = 1 << 10;
const OWNER_FEATURES: u64 = EXCLUSIVE_LOCK | OBJECT_MAP | FAST_DIFF | NON_PRIMARY;
const FEATURES_ALL: u64 = (1 << 12) - 1;

/// Run one removal stage over every logical object slot and report each slot
/// after its delete stage, including the absent ones: the public progress
/// contract of `rbd_remove_with_progress` (and of every other per-object
/// removal loop). Format 1 reuses it for the same stepping.
pub(crate) fn run_removal_slots(
    count: u64,
    mut remove: impl FnMut(u64) -> Result<(), i32>,
    mut progress: impl FnMut(u64, u64) -> i32,
) -> Result<(), i32> {
    for object in 0..count {
        remove(object)?;
        let status = progress(object, count);
        if status < 0 {
            return Err(status);
        }
    }
    Ok(())
}

/// Parse a plugin list with the default Boost `escaped_list_separator`
/// grammar (doc/spec/rustyrbd/plugin-lifecycle.md, "List grammar"): comma
/// separates tokens; a double quote anywhere toggles a quoted run in which
/// commas are literal; a backslash followed by backslash, comma or quote
/// yields that byte and followed by `n` yields a newline, in or out of quotes.
/// Quotes and escapes are consumed. A separator always opens one more token,
/// so a trailing comma ends with an empty token; empty input has none. An
/// unterminated quote ends with the input. Any other escape, or a backslash
/// at the end, is malformed and refused.
fn parse_escaped_list(input: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut tokens = Vec::new();
    let mut token = Vec::new();
    let mut quoted = false;
    let mut bytes = input.iter();
    while let Some(&byte) = bytes.next() {
        match byte {
            b'\\' => match bytes.next() {
                Some(b'n') => token.push(b'\n'),
                Some(&escaped @ (b'\\' | b',' | b'"')) => token.push(escaped),
                _ => return Err(-libc::EIO),
            },
            b',' if !quoted => tokens.push(std::mem::take(&mut token)),
            b'"' => quoted = !quoted,
            byte => token.push(byte),
        }
    }
    tokens.push(token);
    Ok(tokens)
}

/// Admission of a selected `rbd_plugins` string (decision WP-13,
/// doc/spec/rustyrbd/plugin-lifecycle.md "Absent plugin library"): this
/// provider installs no librbd plugin module at all, so the registry's module
/// lookup for every token fails with `-ENOSYS` and the open fails exactly like
/// stock with the plugin library absent. An empty string initializes no
/// plugin and opens normally. The list is parsed before the first lookup, so a
/// malformed escaped list is refused with `-EIO` before any module is named.
fn plugin_status(selected: &[u8]) -> Result<(), i32> {
    if selected.is_empty() {
        return Ok(());
    }
    parse_escaped_list(selected)?;
    Err(-libc::ENOSYS)
}

/// Registry initialization of one open: after the metadata/config refresh and
/// before watch registration (the pinned order). A format-1 open has no image
/// header, so only the pool and global overrides apply to it.
pub(crate) fn init_plugins(contexts: &RadosContextPair, image_id: &[u8]) -> Result<(), i32> {
    plugin_status(&contexts.effective_rbd_plugins(image_id)?)
}

#[cfg(test)]
mod plugin_admission_tests {
    use super::plugin_status;

    /// Every token is a module lookup. With no plugin library installed the
    /// first lookup fails, so any nonempty selection refuses the open with
    /// ENOSYS; the empty selection initializes nothing.
    #[test]
    fn every_nonempty_selection_is_enosys_and_empty_opens() {
        assert_eq!(plugin_status(b""), Ok(()));
        for selection in [
            b"pwl_cache".as_slice(),
            b"parent_cache",
            b"pwl_cache,parent_cache",
            b"bogus",
            b" pwl_cache",
            b"pwl_cache,",
            b",",
        ] {
            assert_eq!(plugin_status(selection), Err(-libc::ENOSYS));
        }
    }

    /// The list is parsed before the first lookup: a malformed escaped list is
    /// refused with EIO, never reported as an absent plugin.
    #[test]
    fn malformed_escaped_list_is_eio_before_the_lookup() {
        assert_eq!(plugin_status(br"pwl_cache\x"), Err(-libc::EIO));
        assert_eq!(plugin_status(br"pwl_cache\"), Err(-libc::EIO));
        assert_eq!(plugin_status(br"pwl_cache,\x"), Err(-libc::EIO));
    }
}

/// None restarts observation after a completed metadata query, with no timer
/// or fixed retry count. True is the effective destination migration state.
fn migration_state(
    contexts: &RadosContextPair,
    id: &[u8],
    head: &HeadObservation,
    administrative: bool,
) -> Result<Option<bool>, i32> {
    // An administrative open (pinned `OPEN_FLAG_IGNORE_MIGRATING`) accepts every
    // record type and state, including the source record and an ABORTING
    // destination, and never loads the migration fallback or read-through.
    if administrative {
        return Ok(Some(false));
    }
    use crate::image_api::migration::{
        MIGRATION_HEADER_TYPE_DST, MIGRATION_HEADER_TYPE_SRC, MIGRATION_STATE_EXECUTED,
        MIGRATION_STATE_EXECUTING, MIGRATION_STATE_PREPARED, MIGRATION_STATE_PREPARING,
        dec_migration_spec,
    };
    if head.header().features & (1 << 9) == 0 {
        return Ok(Some(false));
    }
    let mut object = b"rbd_header.".to_vec();
    object.extend_from_slice(id);
    let object = CString::new(object).map_err(|_| -libc::EINVAL)?;
    let record =
        match contexts.read_metadata_class_versioned(&object, c"rbd", c"migration_get", &[]) {
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => return Ok(None),
            Err(error) => return Err(read_errno(error)),
            Ok(record) => record,
        };
    if record.user_version != head.user_version() {
        return Ok(None);
    }
    let spec = dec_migration_spec(&record.value)?;
    match spec.header_type {
        MIGRATION_HEADER_TYPE_SRC => Err(-libc::EROFS),
        MIGRATION_HEADER_TYPE_DST => match spec.state {
            MIGRATION_STATE_PREPARING => Ok(None),
            MIGRATION_STATE_PREPARED | MIGRATION_STATE_EXECUTING => {
                Ok(Some(spec.pool_id != -1 || !spec.source_spec.is_empty()))
            }
            MIGRATION_STATE_EXECUTED => Ok(Some(false)),
            5 => Err(-libc::EROFS), // pinned ABORTING
            _ => Err(-libc::EINVAL),
        },
        _ => Err(-libc::EBADMSG),
    }
}

fn watched_errno(error: WatchedHeadError) -> i32 {
    match error {
        WatchedHeadError::Watch(status) => status,
        WatchedHeadError::Stale => -libc::EAGAIN,
        WatchedHeadError::MismatchedContext => -libc::EINVAL,
        WatchedHeadError::Observe(error) => head_errno(error),
        WatchedHeadError::Legacy(error) => crate::image_api::legacy_errno(error),
    }
}

/// All provider contexts remain private: no API exposes DATA access, including
/// when the configured DATA pool disappeared. Metadata ownership is still FULL.
struct MetadataImage {
    contexts: RadosContextPair,
    ownership: ImageOwner,
    watch: HeaderWatch,
    observed: WatchedHeadObservation,
    layout: ImageLayout,
    owner_features: u64,
    refresh_required: bool,
    map_refresh_required: bool,
    migration_active: bool,
    header_retired: bool,
    administrative: bool,
}
// SAFETY: the owner mutex serializes provider metadata/version operations.
// Watches use their independent callback state; no borrowed provider pointer
// or DATA lane escapes this concrete owner.
unsafe impl Send for MetadataImage {}

impl OwnerObservation for MetadataImage {
    fn state(&self) -> OwnerState {
        OwnerState {
            exclusive_lock: self.owner_features & (EXCLUSIVE_LOCK | NON_PRIMARY) == EXCLUSIVE_LOCK,
            object_map: self.owner_features & OBJECT_MAP != 0,
            fast_diff: self.owner_features & FAST_DIFF != 0,
            object_count: self.layout.object_count(),
            flags: self.observed.observed.head.flags(),
            refresh_required: self.refresh_required,
            map_refresh_required: self.map_refresh_required,
        }
    }
    fn image_id(&self) -> &[u8] {
        &self.observed.observed.image_id
    }
    fn parts(&mut self) -> OwnerParts<'_> {
        OwnerParts {
            resources: &mut self.ownership,
            contexts: &mut self.contexts,
            watch: &self.watch,
        }
    }
    fn refresh_head(&mut self) -> Result<(), i32> {
        self.refresh_required = true;
        loop {
            let updated = match self.watch.observe_writable_head(&mut self.contexts) {
                Ok(updated) => updated,
                Err(WatchedHeadError::Stale) => continue,
                Err(error) => return Err(watched_errno(error)),
            };
            if updated.observed.head.header().incompatible_features & !FEATURES_ALL != 0 {
                return Err(-libc::ENOSYS);
            }
            let new_owner_features = updated.observed.head.header().features & OWNER_FEATURES;
            let feature_change = new_owner_features != self.owner_features;
            let layout = ImageLayout::from_header_with_stripe(
                updated.observed.head.header(),
                updated.observed.head.stripe(),
            )
            .map_err(|_| -libc::EIO)?;
            let Some(migration_active) = migration_state(
                &self.contexts,
                &updated.observed.image_id,
                &updated.observed.head,
                self.administrative,
            )?
            else {
                continue;
            };
            match self.watch.validate_generation(updated.generation()) {
                Ok(()) => {}
                Err(WatchedHeadError::Stale) => continue,
                Err(error) => return Err(watched_errno(error)),
            }
            if let Some(owner) = &mut self.ownership.mapped {
                owner
                    .leases
                    .map_access
                    .observe_flags(updated.observed.head.flags());
            }
            self.layout = layout;
            self.migration_active = migration_active;
            self.observed = updated;
            self.refresh_required = false;
            // A committed owner feature-set change reconfigures the retained
            // metadata owner the same way the DATA writer does; it never
            // publishes readiness with resources for the old feature set.
            if feature_change {
                self.owner_features = new_owner_features;
                self.follow_owner_features()?;
            }
            return Ok(());
        }
    }
    fn map_current(&mut self) {
        self.map_refresh_required = false;
    }
}

impl MetadataImage {
    /// Reconfigure the retained ownership after a committed owner feature-set
    /// change. Losing the exclusive lock releases the retained owner; a map
    /// gone drops the map lease; a map newly present loads under the map
    /// lease on the retained header. A handle without a retained owner loads
    /// nothing.
    fn follow_owner_features(&mut self) -> Result<(), i32> {
        if !self.state().exclusive_lock {
            let status = self.release_owner();
            if status != 0 {
                return Err(status);
            }
            return Ok(());
        }
        match crate::flat_writer::feature_refresh_action(
            self.ownership.header.is_some(),
            self.ownership.mapped.is_some(),
            self.owner_features & OBJECT_MAP != 0,
        ) {
            Some(crate::flat_writer::FeatureRefreshAction::LoadMap) => {
                image_owner::prepare_owner(self, true).map_err(OwnerAcquireError::status)?;
            }
            Some(crate::flat_writer::FeatureRefreshAction::DropMap) => {
                self.ownership.retain_header_only()?;
            }
            None => {}
        }
        Ok(())
    }

    /// Release the metadata owner through the one release path. A
    /// metadata-only context never opens a DATA journal (JOURNALING is a
    /// writable DATA-writer lifecycle), so this only releases the leases.
    fn release_owner(&mut self) -> i32 {
        self.ownership.release(&self.watch.managed_owner())
    }

    fn open(
        mut contexts: RadosContextPair,
        image_id: &[u8],
        policy_override: Option<LockPolicy>,
        administrative: bool,
    ) -> Result<Self, i32> {
        let (initial, migration_active) = loop {
            let initial = contexts
                .observe_writable_head_by_id_allocated(image_id.to_vec())
                .map_err(head_errno)?;
            if initial.head.header().incompatible_features & !FEATURES_ALL != 0 {
                return Err(-libc::ENOSYS);
            }
            if let Some(active) =
                migration_state(&contexts, image_id, &initial.head, administrative)?
            {
                break (initial, active);
            }
        };
        let layout =
            ImageLayout::from_header_with_stripe(initial.head.header(), initial.head.stripe())
                .map_err(|_| -libc::EIO)?;
        let owner_features = initial.head.header().features & OWNER_FEATURES;
        contexts
            .bind_lifecycle_data_pool(initial.head.header())
            .map_err(context_errno)?;
        init_plugins(&contexts, image_id)?;
        // Keep constructor policy, including global Automatic selection. No DATA
        // gate or write lane is installed on this metadata-only owner.
        let policy = match policy_override {
            Some(policy) => policy,
            None if contexts
                .rbd_config_bool(c"rbd_auto_exclusive_lock_until_manual_request")? =>
            {
                LockPolicy::Automatic
            }
            None => LockPolicy::Standard,
        };
        let watch = contexts.watch_header(image_id).map_err(context_errno)?;
        let managed = watch.managed_owner();
        managed.set_policy(policy);
        if owner_features & (EXCLUSIVE_LOCK | NON_PRIMARY) == EXCLUSIVE_LOCK {
            managed.capture_blocklist(BlocklistSettings::load(
                &contexts,
                &crate::image_api::head_object_name(image_id)?,
            )?);
        }
        let observed = WatchedHeadObservation::initial(initial, &watch);
        Ok(Self {
            contexts,
            ownership: ImageOwner::default(),
            watch,
            observed,
            layout,
            owner_features,
            refresh_required: true,
            map_refresh_required: false,
            migration_active,
            header_retired: false,
            administrative,
        })
    }
    fn acquire(&mut self) -> Result<(), OwnerAcquireError> {
        let status = self.watch.flush_announcements();
        if status != 0 {
            return Err(status.into());
        }
        image_owner::prepare_owner(self, true)
    }
    fn drained(
        &mut self,
        reacquire: bool,
        closing: &dyn Fn() -> bool,
    ) -> Result<i32, RecoveryCancelled> {
        let status = self.watch.flush_announcements();
        if status != 0 {
            return Ok(status);
        }
        let status = self.release_owner();
        if status != 0 {
            return Ok(status);
        }
        let status = self.watch.flush_announcements();
        if status != 0 {
            return Ok(status);
        }
        self.refresh_required = true;
        self.map_refresh_required = false;
        if !reacquire {
            return Ok(0);
        }
        if closing() {
            return Err(RecoveryCancelled);
        }
        Ok(self.acquire().map_or_else(|error| error.status(), |_| 0))
    }
    fn close(mut self) -> i32 {
        let owner_status = if self.header_retired {
            self.ownership
                .retire_destroyed_header()
                .map(|()| 0)
                .unwrap_or_else(|status| status)
        } else {
            self.release_owner()
        };
        let watch_status = self.watch.close();
        if owner_status != 0 {
            owner_status
        } else {
            watch_status
        }
    }

    fn check_retained_owner(&mut self) -> Result<(), i32> {
        if self.state().exclusive_lock && !self.ownership.has_prepared_owner() {
            return Err(-libc::EBUSY);
        }
        let status = self.watch.check();
        if status < 0 {
            return Err(status);
        }
        if let Some(owner) = &mut self.ownership.mapped {
            let status = owner.leases.header_lease.check();
            if status != 0 {
                return Err(status);
            }
        } else if let Some(owner) = &mut self.ownership.header {
            let status = owner.lease.check();
            if status != 0 {
                return Err(status);
            }
        }
        Ok(())
    }

    fn check_snapshot_removal_authority(
        &mut self,
        permit: &crate::rados_context::WritePermit,
        generation: u64,
    ) -> Result<(), i32> {
        permit
            .check_generation(generation)
            .map_err(|error| match error {
                crate::rados_context::WritePermitError::Status(status)
                    if status == -libc::EAGAIN && permit.generation_changed(generation) =>
                {
                    -crate::ERESTART
                }
                crate::rados_context::WritePermitError::Status(status) => status,
                crate::rados_context::WritePermitError::OwnershipRestart => -crate::ERESTART,
            })?;
        self.check_retained_owner()
    }

    fn mutate_header(&mut self, method: &std::ffi::CStr, input: &[u8]) -> i32 {
        let status = if let Some(owner) = &mut self.ownership.mapped {
            owner.leases.header_lease.mutate(method, input)
        } else if let Some(owner) = &mut self.ownership.header {
            owner.lease.mutate(method, input)
        } else if self.state().exclusive_lock {
            -libc::EBUSY
        } else {
            self.contexts
                .write_header_class(&self.observed.observed.image_id, method, input)
        };
        if status == 0 {
            self.refresh_required = true;
        }
        status
    }

    fn snapshot_has_live_children(&mut self, image_id: &[u8], id: u64) -> Result<bool, i32> {
        loop {
            let info = self
                .contexts
                .observe_snapshot_info_allocated(image_id, id)
                .map_err(read_errno)?
                .value;
            if info.child_count == 0 {
                return Ok(false);
            }
            let reply = match self.contexts.read_header_class(
                image_id,
                c"children_list",
                &rustyrbd::children_list_input(id),
            ) {
                Ok(reply) => reply,
                Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => return Ok(false),
                Err(error) => return Err(read_errno(error)),
            };
            let children = rustyrbd::decode_children_list_reply(&reply).map_err(|_| -libc::EIO)?;
            let mut detached = false;
            let mut live = false;
            for child in children {
                match self
                    .contexts
                    .for_pool_namespace(child.pool, &child.namespace)
                {
                    Ok(_) => live = true,
                    Err(crate::rados_context::ContextError::Remote(status))
                        if status == -libc::ENOENT =>
                    {
                        let input =
                            rustyrbd::child_link_input(id, &child).map_err(|_| -libc::E2BIG)?;
                        let status = self.mutate_header(c"child_detach", &input);
                        if status != 0 && status != -libc::ENOENT {
                            return Err(status);
                        }
                        detached = true;
                    }
                    Err(error) => return Err(context_errno(error)),
                }
            }
            if !detached {
                return Ok(live);
            }
        }
    }

    fn update_removal_map_state(
        &mut self,
        number: u64,
        next: rustyrbd::ObjectState,
    ) -> Result<(), i32> {
        let MetadataImage {
            ownership, watch, ..
        } = self;
        let Some(owner) = &mut ownership.mapped else {
            return Ok(());
        };
        let old = owner.map.state(number).ok_or(-libc::EIO)?;
        if old == next {
            return Ok(());
        }
        let status = owner.update(watch, number..number + 1, next, Some(old));
        if status != 0 {
            return Err(status);
        }
        owner
            .map
            .note_confirmed_state(number, next)
            .map_err(|_| -libc::EIO)
    }

    fn remove_data_object_slot(&mut self, number: u64, has_data: bool) -> Result<(), i32> {
        let map_state = self
            .ownership
            .mapped
            .as_ref()
            .map(|owner| owner.map.state(number).ok_or(-libc::EIO))
            .transpose()?;
        let map_says_absent = self.ownership.mapped.as_ref().is_some_and(|owner| {
            owner.leases.map_access.shortcuts_valid()
                && map_state == Some(rustyrbd::ObjectState::Nonexistent)
        });
        if !has_data || map_says_absent {
            return Ok(());
        }
        let mut object_name = Vec::new();
        self.layout.write_object_name(number, &mut object_name);
        let object = std::ffi::CString::new(object_name).map_err(|_| -libc::EIO)?;
        self.update_removal_map_state(number, rustyrbd::ObjectState::Pending)?;
        let status = self.contexts.remove_data_object(&object);
        if status != 0 {
            return Err(status);
        }
        self.update_removal_map_state(number, rustyrbd::ObjectState::Nonexistent)
    }
}

struct MetadataDriver {
    image: Weak<Mutex<MetadataImage>>,
    managed: Arc<ManagedOwner>,
}
impl MetadataDriver {
    fn image(&self) -> Result<Arc<Mutex<MetadataImage>>, RecoveryCancelled> {
        self.image.upgrade().ok_or(RecoveryCancelled)
    }
}
impl RecoveryDriver for MetadataDriver {
    fn acquire(&self, closing: &dyn Fn() -> bool) -> Result<AcquireStep, RecoveryCancelled> {
        let image = self.image()?;
        if closing() {
            return Err(RecoveryCancelled);
        }
        let result = image.lock().unwrap_or_else(|p| p.into_inner()).acquire();
        Ok(match result {
            Ok(()) => AcquireStep::Complete(0),
            Err(error) if error.waits_for_peer() => AcquireStep::Contended,
            Err(error) => AcquireStep::Complete(error.status()),
        })
    }
    fn request_owner(&self) -> Result<RequestStep, i32> {
        let image = self.image.upgrade().ok_or(-libc::ESHUTDOWN)?;
        let request = {
            let image = image.lock().unwrap_or_else(|p| p.into_inner());
            image
                .contexts
                .owner_request_transport(image.image_id(), image.watch.client_id())
                .map_err(context_errno)?
        };
        let status = request.send();
        Ok(match status {
            status if status == -libc::EROFS => RequestStep::Refused(status),
            status if status == -libc::ETIMEDOUT => RequestStep::Recheck,
            status if status >= 0 => RequestStep::Resend(request.resend_delay()?),
            _ => RequestStep::Resend(Duration::from_secs(1)),
        })
    }
    fn release_failed(&self, status: i32) {
        self.managed.release_failed(status);
    }
    fn begin_explicit_release(&self) -> Result<(), i32> {
        self.managed.begin_explicit_release()
    }
    fn rewatch(&self, closing: &dyn Fn() -> bool) -> Result<i32, RecoveryCancelled> {
        let image = self.image()?;
        let mut image = image.lock().unwrap_or_else(|p| p.into_inner());
        let result = image.watch.rewatch(closing);
        image.refresh_required = true;
        image.map_refresh_required = image.ownership.mapped.is_some();
        result.map(|status| if status < 0 { status } else { 0 })
    }
    fn publish_update(&self) {
        if let Some(image) = self.image.upgrade() {
            image
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .watch
                .publish_recovery_update();
        }
    }
    fn recover_cookie(&self) -> Result<(bool, i32), RecoveryCancelled> {
        let image = self.image()?;
        let mut image = image.lock().unwrap_or_else(|p| p.into_inner());
        let owned = image.ownership.has_owner();
        let status = {
            let MetadataImage {
                ownership, watch, ..
            } = &mut *image;
            ownership.reacquire_cookie(watch)
        };
        let status = if status != 0 {
            status
        } else {
            image.refresh_head().map_or_else(|status| status, |_| 0)
        };
        Ok((owned, status))
    }
    fn cooperative_release(&self, closing: &dyn Fn() -> bool) -> Result<i32, RecoveryCancelled> {
        if closing() {
            return Err(RecoveryCancelled);
        }
        let image = self.image()?;
        let status = image
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drained(false, closing)?;
        if status != 0 {
            self.managed.release_failed(status);
        }
        Ok(status)
    }
    fn begin_close(&self) {
        self.managed.close();
    }
    fn is_release_owner(&self) -> bool {
        self.managed.is_release_owner()
    }
    fn has_prepared_owner(&self) -> bool {
        self.managed.retained_failure().is_none()
            && self.image.upgrade().is_some_and(|image| {
                image
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .ownership
                    .has_prepared_owner()
            })
    }
    fn fallback(
        &self,
        reacquire: bool,
        closing: &dyn Fn() -> bool,
    ) -> Result<i32, RecoveryCancelled> {
        self.image()?
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drained(reacquire, closing)
    }
}

/// Fresh temporary lifecycle image. Its shared recovery engine is joined before
/// releasing metadata leases, watch and provider contexts, including on error.
pub(crate) struct MetadataLifecycle {
    activity: Arc<ImageActivity>,
    image: Option<Arc<Mutex<MetadataImage>>>,
    block: Option<RequestBlock>,
    removal: bool,
    administrative: bool,
}
impl MetadataLifecycle {
    pub(crate) fn open(contexts: RadosContextPair, image_id: &[u8]) -> Result<Self, i32> {
        Self::open_with_policy(contexts, image_id, None, false, false)
    }

    /// Open a temporary owner for destructive image retirement. Standard
    /// policy refuses incoming lock transfers while the retained request block
    /// keeps the removal stage fenced.
    pub(crate) fn open_removal(contexts: RadosContextPair, image_id: &[u8]) -> Result<Self, i32> {
        Self::open_with_policy(contexts, image_id, Some(LockPolicy::Standard), true, false)
    }

    /// Open a temporary owner for administrative removal of a migrating image
    /// (commit K3 / abort B9, ADR 0705 S3/S5): the migration record is accepted,
    /// never loaded, and the removal runs on the ignored-migration lifecycle.
    pub(crate) fn open_administrative(
        contexts: RadosContextPair,
        image_id: &[u8],
    ) -> Result<Self, i32> {
        Self::open_with_policy(contexts, image_id, Some(LockPolicy::Standard), true, true)
    }

    fn open_with_policy(
        contexts: RadosContextPair,
        image_id: &[u8],
        policy: Option<LockPolicy>,
        removal: bool,
        administrative: bool,
    ) -> Result<Self, i32> {
        let image = Arc::new(Mutex::new(MetadataImage::open(
            contexts,
            image_id,
            policy,
            administrative,
        )?));
        let activity = Arc::new(ImageActivity::default());
        let managed = image
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .watch
            .managed_owner();
        let recovery = WriterRecovery::with_managed_driver(
            &activity,
            Arc::new(MetadataDriver {
                image: Arc::downgrade(&image),
                managed: Arc::clone(&managed),
            }),
            managed,
        );
        let weak = Arc::downgrade(&recovery);
        image
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .watch
            .attach_recovery(Arc::new(move || {
                if let Some(recovery) = weak.upgrade() {
                    recovery.request();
                }
            }));
        Ok(Self {
            activity,
            image: Some(image),
            block: None,
            removal,
            administrative,
        })
    }
    pub(crate) fn prepare(&mut self) -> Result<(), i32> {
        let managed = {
            let mut image = self
                .image
                .as_ref()
                .expect("live metadata lifecycle")
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            image.refresh_head()?;
            if !image.state().exclusive_lock {
                return Ok(());
            }
            image.watch.managed_owner()
        };
        self.block = Some(managed.block_requests(if self.removal { -libc::EROFS } else { 0 })?);
        let status = self.activity.acquire_managed_owner();
        if status < 0 {
            Err(-libc::EBUSY)
        } else {
            Ok(())
        }
    }
    pub(crate) fn with_head<T>(
        &self,
        operation: impl FnOnce(&RadosContextPair, &HeadObservation, bool) -> T,
    ) -> Result<T, i32> {
        let mut image = self
            .image
            .as_ref()
            .expect("live metadata lifecycle")
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        image.refresh_head()?;
        if self.block.is_some() {
            // A completed cohort is not a permanent authority token. Watch
            // recovery may have drained it before this observation acquired
            // the mutex. Never restart acquisition behind the coordinator.
            if !image.ownership.has_prepared_owner() {
                return Err(-libc::EBUSY);
            }
            image_owner::prepare_owner(&mut *image, true).map_err(OwnerAcquireError::status)?;
        }
        Ok(operation(
            &image.contexts,
            &image.observed.observed.head,
            image.migration_active,
        ))
    }

    fn finish(&mut self) -> i32 {
        let Some(image) = self.image.take() else {
            return 0;
        };
        self.activity.close_and_wait_operations();
        let status = match Arc::try_unwrap(image) {
            Ok(image) => image
                .into_inner()
                .unwrap_or_else(|p| p.into_inner())
                .close(),
            Err(_) => -libc::EBUSY,
        };
        self.block.take();
        status
    }
    pub(crate) fn close(mut self) -> i32 {
        self.finish()
    }

    /// Forced internal mirror disable can change NON_PRIMARY and thereby
    /// create an exclusive-lock object. Snapshot promotion runs its own
    /// temporary writer, which would wait on this lifecycle's retained removal
    /// lease, so this lifecycle closes first (releasing any owner) and reopens
    /// after promotion. The caller must re-trim HEAD (promotion can restore it)
    /// and revalidate watchers under the reopened owner.
    pub(crate) fn promote_mirror(
        &mut self,
        contexts: &RadosContextPair,
        image_id: &[u8],
        global_id: &[u8],
        mode: i32,
    ) -> i32 {
        const MIRROR_MODE_JOURNAL: i32 = 0;
        if mode == MIRROR_MODE_JOURNAL {
            return crate::image_api::mirror_image_promote::promote_for_disable(
                contexts, image_id, global_id, mode,
            );
        }
        if self.image.is_none() {
            return -libc::ESHUTDOWN;
        }
        let pair = match contexts.duplicate_metadata_pair() {
            Ok(pair) => pair,
            Err(error) => return context_errno(error),
        };
        let removal = self.removal;
        let administrative = self.administrative;
        let status = self.finish();
        if status != 0 {
            return status;
        }
        let status = crate::image_api::mirror_image_promote::promote_for_disable(
            contexts, image_id, global_id, mode,
        );
        if status != 0 {
            return status;
        }
        let reopened = if administrative {
            Self::open_administrative(pair, image_id)
        } else if removal {
            Self::open_removal(pair, image_id)
        } else {
            Self::open(pair, image_id)
        };
        let mut reopened = match reopened {
            Ok(reopened) => reopened,
            Err(status) => return status,
        };
        if let Err(status) = reopened.prepare() {
            return status;
        }
        *self = reopened;
        0
    }

    /// Retire a snapshot using this lifecycle's already retained owner. Mirror
    /// disable must not open a second independent owner after DATA trimming.
    pub(crate) fn remove_snapshot(
        &self,
        namespace: &rustyrbd::SnapshotNamespace,
        name: &[u8],
    ) -> i32 {
        let notification = std::cell::RefCell::new(None);
        let operation = || -> Result<(), i32> {
            let image = self.image.as_ref().ok_or(-libc::ESHUTDOWN)?;
            let mut current = image.lock().unwrap_or_else(|p| p.into_inner());
            current.refresh_head()?;
            current.check_retained_owner()?;
            let image_id = current.image_id().to_vec();
            let notifier = current
                .contexts
                .duplicate_metadata_pair()
                .map_err(context_errno)?;
            if crate::flat_writer::operations_disabled(current.observed.observed.head.op_features())
            {
                return Err(-libc::EROFS);
            }
            let mut selected = None;
            let snapshot_ids = current.observed.observed.head.snap_context().ids.clone();
            for id in snapshot_ids {
                let info = current
                    .contexts
                    .observe_snapshot_info_allocated(&image_id, id)
                    .map_err(read_errno)?
                    .value;
                if info.namespace == *namespace && info.name == name {
                    selected = Some(info);
                    break;
                }
            }
            let info = selected.ok_or(-libc::ENOENT)?;
            let id = info.id;
            let generation = current.observed.generation();
            let permit = current
                .watch
                .admit_write(generation)
                .map_err(watched_errno)?;
            let protection = current
                .contexts
                .read_header_class(&image_id, c"get_protection_status", &id.to_le_bytes())
                .map_err(read_errno)?;
            match protection.as_slice() {
                [0] => {}
                [1 | 2] => return Err(-libc::EBUSY),
                _ => return Err(-libc::EIO),
            }
            // Any later failure can leave committed namespace/map changes.
            // Publish after dropping the mutex on success and failure alike.
            *notification.borrow_mut() = Some((notifier, image_id.clone()));
            let newly_trashed =
                if matches!(info.namespace, rustyrbd::SnapshotNamespace::Trash { .. }) {
                    false
                } else {
                    match current.mutate_header(c"snapshot_trash_add", &id.to_le_bytes()) {
                        0 => true,
                        status if status == -libc::EEXIST => true,
                        status if status == -libc::EOPNOTSUPP => false,
                        status => return Err(status),
                    }
                };
            if current.snapshot_has_live_children(&image_id, id)? {
                if !newly_trashed {
                    return Err(-libc::EBUSY);
                }
                drop(permit);
                current.refresh_head()?;
                drop(current);
                return Ok(());
            }
            current.refresh_head()?;
            let head = current.observed.observed.head.clone();
            let target = current
                .contexts
                .observe_snapshot_allocated(&head, &image_id, id)
                .map_err(crate::image_api::snapshot_errno)?;
            let mut others = Vec::new();
            if target.parent_overlap().is_some() && head.parent_overlap().is_none() {
                for &other in &head.snap_context().ids {
                    if other != id {
                        others.push(
                            current
                                .contexts
                                .observe_snapshot_allocated(&head, &image_id, other)
                                .map_err(crate::image_api::snapshot_errno)?,
                        );
                    }
                }
            }
            let parent = rustyrbd::snapshot_parent_to_detach(&head, &target, &others)
                .map_err(|_| -libc::EIO)?;
            let upstream = if let Some(parent) = parent {
                let clone_v2 = head.op_features().unwrap_or(0) & (1 << 1) != 0;
                let contexts = if clone_v2 {
                    match current.contexts.for_parent(&parent) {
                        Ok(contexts) => Some(contexts),
                        Err(error) => {
                            let status = context_errno(error);
                            if status == -libc::ENOENT {
                                None
                            } else {
                                return Err(status);
                            }
                        }
                    }
                } else {
                    Some(
                        current
                            .contexts
                            .duplicate_metadata_pair()
                            .map_err(context_errno)?,
                    )
                };
                let (pool, object_namespace) = current.contexts.metadata_location();
                contexts.map(|contexts| crate::snapshot_remove::Upstream {
                    parent,
                    contexts,
                    clone_v2,
                    child: rustyrbd::ChildImageSpec {
                        pool,
                        namespace: object_namespace.to_vec(),
                        image_id: image_id.clone(),
                    },
                })
            } else {
                None
            };
            // Upstream cleanup can recursively retire another image. Release
            // this mutex, retaining the admitted watch/owner permit throughout.
            drop(current);
            if let Some(upstream) = upstream {
                let (pool, namespace) = {
                    let mut current = image.lock().unwrap_or_else(|p| p.into_inner());
                    // Refreshing into a new generation does not validate the
                    // admitted removal. Fence upstream effects using its
                    // original permit, without acquiring a replacement owner.
                    current.check_snapshot_removal_authority(&permit, generation)?;
                    let (pool, namespace) = current.contexts.metadata_location();
                    (pool, namespace.to_vec())
                };
                let identity = rustyrbd::ParentSpec {
                    pool,
                    namespace,
                    image_id: image_id.clone(),
                    snapshot_id: id,
                };
                if upstream.parent.pool == identity.pool
                    && upstream.parent.namespace == identity.namespace
                    && upstream.parent.image_id == identity.image_id
                {
                    return Err(-libc::ELOOP);
                }
                upstream.detach(&mut vec![identity])?;
            }
            let mut current = image.lock().unwrap_or_else(|p| p.into_inner());
            current.check_snapshot_removal_authority(&permit, generation)?;
            current.refresh_head()?;
            let head = current.observed.observed.head.clone();
            if current.ownership.mapped.is_some() && current.owner_features & FAST_DIFF != 0 {
                let successor =
                    crate::snapshot_remove::snapshot_successor(&head.snap_context().ids, id);
                let map = current.contexts.read_object_map_snapshot(&image_id, id);
                let valid = match &map {
                    Ok(bytes) if rustyrbd::LoadedObjectMap::decode(bytes).is_ok() => current
                        .contexts
                        .observe_snapshot_allocated(&head, &image_id, id)
                        .ok()
                        .filter(|snapshot| snapshot.user_version() == head.user_version())
                        .map(|snapshot| snapshot.flags() & 1 == 0)
                        .ok_or(()),
                    _ => Err(()),
                };
                let MetadataImage {
                    contexts,
                    ownership,
                    watch,
                    ..
                } = &mut *current;
                let owner = ownership.mapped.as_mut().ok_or(-libc::EINVAL)?;
                let mut provider = crate::flat_writer::SnapshotMapRemovalIo {
                    contexts,
                    watch,
                    map_access: &mut owner.leases.map_access,
                    header: &mut owner.leases.header_lease,
                    image_id: &image_id,
                    snapshot_id: id,
                };
                let status = crate::snapshot_remove::finish_object_map_removal(
                    map,
                    valid,
                    successor,
                    true,
                    &mut provider,
                );
                if status != 0 {
                    return Err(status);
                }
                if successor.is_none() {
                    current.map_refresh_required = true;
                }
            } else if current.ownership.mapped.is_some() {
                let status = current.contexts.remove_object_map_snapshot(&image_id, id);
                if status != 0 && status != -libc::ENOENT {
                    return Err(status);
                }
            }
            let saved = if matches!(info.namespace, rustyrbd::SnapshotNamespace::Mirror { .. })
                && !crate::snapshot_remove::is_orphan_mirror(&info.namespace)
            {
                match crate::snapshot_remove::remove_mirror_state(&current.contexts, &image_id, id)
                {
                    Err(status) if status == -libc::ENOENT => Ok(()),
                    result => result,
                }
            } else {
                Ok(())
            };
            crate::snapshot_remove::clean_mirror_state_before_retirement(
                &info.namespace,
                saved,
                || {
                    // A removed DATA pool has no remaining snapshot storage.
                    // Metadata-only opens retain a null DATA handle; never pass
                    // that sentinel through the provider's ioctx ABI.
                    if !current.contexts.data_handle().is_null() {
                        let status = current.contexts.release_data_snapshot(id);
                        if status != 0 && status != -libc::ENOENT {
                            return Err(status);
                        }
                    }
                    let status = current.mutate_header(c"snapshot_remove", &id.to_le_bytes());
                    if status == 0 || status == -libc::ENOENT {
                        Ok(())
                    } else {
                        Err(status)
                    }
                },
            )?;
            drop(permit);
            current.refresh_head()?;
            current.check_retained_owner()?;
            if current.map_refresh_required {
                image_owner::prepare_owner(&mut *current, true)
                    .map_err(OwnerAcquireError::status)?;
            }
            drop(current);
            Ok(())
        };
        let status = operation().map_or_else(|status| status, |()| 0);
        let notified = notification.into_inner().map_or(0, |(contexts, image_id)| {
            contexts.notify_committed_image_update(&image_id)
        });
        if status != 0 { status } else { notified }
    }

    pub(crate) fn watch_client_id(&self) -> Result<rustyrbd::LockClientId, i32> {
        let image = self.image.as_ref().ok_or(-libc::ESHUTDOWN)?;
        Ok(image
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .watch
            .client_id())
    }

    /// Release only the dependent object-map lease, retaining header
    /// ownership for the final map/header deletion sequence.
    pub(crate) fn release_map_lease(&mut self) -> Result<(), i32> {
        let image = self.image.as_ref().ok_or(-libc::ESHUTDOWN)?;
        let mut image = image.lock().unwrap_or_else(|p| p.into_inner());
        image.ownership.retain_header_only()
    }

    /// Mark only after header removal succeeded or returned ENOENT. Close then
    /// consumes the lock lease as a destroyed resource without issuing an
    /// unlock notification against the missing header.
    pub(crate) fn mark_header_retired(&mut self) -> Result<(), i32> {
        let image = self.image.as_ref().ok_or(-libc::ESHUTDOWN)?;
        let mut image = image.lock().unwrap_or_else(|p| p.into_inner());
        image.watch.mark_header_gone()?;
        image.header_retired = true;
        Ok(())
    }

    /// Remove the header through the retained lease's atomic class assertion.
    /// Only an OSD-level ENOENT is reported as a proven absent header.
    pub(crate) fn remove_owned_header(&mut self) -> Result<bool, i32> {
        let image = self.image.as_ref().ok_or(-libc::ESHUTDOWN)?;
        let mut image = image.lock().unwrap_or_else(|p| p.into_inner());
        if !image.watch.is_retiring() {
            return Err(-libc::EINVAL);
        }
        let image_id = image.observed.observed.image_id.clone();
        let version = image.observed.observed.head.user_version();
        if image.state().exclusive_lock {
            image.ownership.remove_owned_header(&image_id)
        } else {
            // Plain images have no managed class lease. Fence their header
            // deletion with the exact version used for the coherent head
            // observation instead of fabricating lock ownership.
            image.contexts.remove_header_versioned(&image_id, version)
        }
    }

    /// Close callback admission before deleting the watched header. The
    /// retained class lease remains active through the header and map stages.
    pub(crate) fn begin_header_retirement(&mut self) -> Result<(), i32> {
        let image = self.image.as_ref().ok_or(-libc::ESHUTDOWN)?;
        let status = image
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .watch
            .begin_retirement();
        if status == 0 { Ok(()) } else { Err(status) }
    }

    /// Remove every logical object while retaining the real metadata owner and
    /// map/header leases. An absent DATA context still completes one progress
    /// step per logical slot without fabricating a provider handle.
    pub(crate) fn remove_data_objects(
        &mut self,
        mut progress: impl FnMut(u64, u64) -> i32,
    ) -> Result<(), i32> {
        let image = self.image.as_ref().ok_or(-libc::ESHUTDOWN)?;
        let mut image = image.lock().unwrap_or_else(|p| p.into_inner());
        image.refresh_head()?;
        if self.block.is_some() && !image.ownership.has_prepared_owner() {
            return Err(-libc::EBUSY);
        }
        image_owner::prepare_owner(&mut *image, true).map_err(OwnerAcquireError::status)?;
        let generation = image.observed.generation();
        let permit = image.watch.admit_write(generation).map_err(watched_errno)?;
        let count = image.layout.object_count();
        let has_data = !image.contexts.data_handle().is_null();
        image
            .contexts
            .select_removal_snap_context(image.observed.observed.head.snap_context())?;
        run_removal_slots(
            count,
            |number| {
                permit
                    .check_generation(generation)
                    .map_err(|error| match error {
                        crate::rados_context::WritePermitError::Status(status) => status,
                        crate::rados_context::WritePermitError::OwnershipRestart => {
                            -crate::ERESTART
                        }
                    })?;
                image.remove_data_object_slot(number, has_data)
            },
            &mut progress,
        )?;
        drop(permit);
        Ok(())
    }
}
impl Drop for MetadataLifecycle {
    fn drop(&mut self) {
        let status = self.finish();
        if status != 0 {
            diag!("WARNING RBD metadata lifecycle close failed ({status})");
        }
    }
}

#[cfg(test)]
mod removal_tests {
    use super::run_removal_slots;

    #[test]
    fn removal_reports_every_logical_slot_after_its_delete_stage() {
        let events = std::cell::RefCell::new(Vec::new());
        run_removal_slots(
            3,
            |object| {
                events.borrow_mut().push(("remove", object));
                Ok(())
            },
            |object, total| {
                assert_eq!(total, 3);
                events.borrow_mut().push(("progress", object));
                0
            },
        )
        .unwrap();
        assert_eq!(
            events.into_inner(),
            [
                ("remove", 0),
                ("progress", 0),
                ("remove", 1),
                ("progress", 1),
                ("remove", 2),
                ("progress", 2),
            ]
        );
    }

    #[test]
    fn provider_failure_stops_before_progress_and_later_slots() {
        let mut attempted = Vec::new();
        let mut reported = Vec::new();
        let result = run_removal_slots(
            4,
            |object| {
                attempted.push(object);
                if object == 2 { Err(-libc::EIO) } else { Ok(()) }
            },
            |object, _| {
                reported.push(object);
                0
            },
        );
        assert_eq!(result, Err(-libc::EIO));
        assert_eq!(attempted, [0, 1, 2]);
        assert_eq!(reported, [0, 1]);
    }

    #[test]
    fn cancellation_preserves_the_completed_prefix_and_stops_after_callback() {
        let mut attempted = Vec::new();
        let mut reported = Vec::new();
        let result = run_removal_slots(
            4,
            |object| {
                attempted.push(object);
                Ok(())
            },
            |object, _| {
                reported.push(object);
                if object == 1 { -libc::ECANCELED } else { 0 }
            },
        );
        assert_eq!(result, Err(-libc::ECANCELED));
        assert_eq!(attempted, [0, 1]);
        assert_eq!(reported, [0, 1]);
    }
}

#[cfg(test)]
mod plugin_list_tests {
    use super::parse_escaped_list;

    fn tokens(input: &str) -> Vec<Vec<u8>> {
        parse_escaped_list(input.as_bytes()).unwrap()
    }

    #[test]
    fn simple_comma_split_has_no_trimming_or_dedup() {
        assert_eq!(
            tokens("a,b,c"),
            [b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]
        );
        assert_eq!(tokens("a, a"), [b"a".to_vec(), b" a".to_vec()]);
        assert_eq!(tokens("solo"), [b"solo".to_vec()]);
        assert!(tokens("").is_empty());
    }

    #[test]
    fn quoted_token_keeps_inner_comma_and_drops_quotes() {
        assert_eq!(tokens("\"a,b\""), [b"a,b".to_vec()]);
        assert_eq!(
            tokens("x,\"a,b\",y"),
            [b"x".to_vec(), b"a,b".to_vec(), b"y".to_vec()]
        );
    }

    #[test]
    fn escaped_comma_is_literal_and_escape_is_consumed() {
        assert_eq!(tokens(r"a\,b"), [b"a,b".to_vec()]);
        assert_eq!(tokens(r"a\,b,c"), [b"a,b".to_vec(), b"c".to_vec()]);
    }

    #[test]
    fn quotes_toggle_anywhere_and_escapes_apply_inside_quotes() {
        assert_eq!(tokens("a\"b,c\"d,e"), [b"ab,cd".to_vec(), b"e".to_vec()]);
        assert_eq!(tokens(r#""a\"b""#), [b"a\"b".to_vec()]);
        assert_eq!(tokens(r"a\\b\nc"), [b"a\\b\nc".to_vec()]);
    }

    #[test]
    fn every_separator_opens_one_more_token() {
        let empty = Vec::<u8>::new();
        assert_eq!(tokens("a,"), [b"a".to_vec(), empty.clone()]);
        assert_eq!(tokens(","), [empty.clone(), empty.clone()]);
        assert_eq!(tokens(",a"), [empty, b"a".to_vec()]);
    }

    #[test]
    fn unterminated_quote_ends_with_the_input() {
        assert_eq!(tokens("\"abc"), [b"abc".to_vec()]);
        assert_eq!(tokens("a,\"b,c"), [b"a".to_vec(), b"b,c".to_vec()]);
    }

    #[test]
    fn unknown_or_trailing_escape_is_malformed() {
        assert_eq!(parse_escaped_list(br"a\x"), Err(-libc::EIO));
        assert_eq!(parse_escaped_list(br"a\"), Err(-libc::EIO));
    }
}
