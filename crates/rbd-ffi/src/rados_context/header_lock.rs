// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! One Ceph-compatible internal lock bound to an owned header watch.

use super::{HeaderWatch, ManagedOwner, RadosContextPair, lock_break::ManagedHeaderProbe};
use crate::image_api::{context_errno, read_errno};
use rustyrados::diag;
use rustyrbd::{HeaderLockWire, LockClientId};
use std::ffi::CString;
use std::sync::Arc;

trait AcquireHeader {
    type Holder;
    fn check(&mut self) -> i32;
    fn holder(&mut self) -> Result<Option<Self::Holder>, i32>;
    fn acquire(&mut self) -> i32;
    fn break_stale(&mut self, holder: &Self::Holder) -> i32;
}

fn acquire_header(driver: &mut impl AcquireHeader) -> Result<(), i32> {
    let status = driver.check();
    if status != 0 {
        return Err(status);
    }
    let mut holder = driver.holder()?;
    loop {
        let status = driver.check();
        if status != 0 {
            return Err(status);
        }
        match driver.acquire() {
            0 => return Ok(()),
            status if status == -libc::EBUSY => {}
            status if status < 0 => return Err(status),
            _ => return Err(-libc::EIO),
        }
        let Some(captured) = holder.as_ref() else {
            // A racing first holder is inspected, then class lock is retried
            // before break. A new observation by itself never triggers break.
            holder = driver.holder()?;
            continue;
        };
        let status = driver.check();
        if status != 0 {
            return Err(status);
        }
        let status = driver.break_stale(captured);
        if status != 0 {
            return Err(if status < 0 { status } else { -libc::EIO });
        }
        // Completed break (including absence) retries class immediately. Only
        // another EBUSY requires a fresh locker observation.
        holder = None;
    }
}

struct HeaderAcquire<'a> {
    contexts: &'a mut RadosContextPair,
    watch: &'a HeaderWatch,
    image_id: &'a [u8],
    object: CString,
    wire: &'a HeaderLockWire,
    managed: &'a ManagedOwner,
}
impl AcquireHeader for HeaderAcquire<'_> {
    type Holder = rustyrbd::ManagedLockHolder;
    fn check(&mut self) -> i32 {
        if self.managed.closing() {
            return -libc::ESHUTDOWN;
        }
        let status = self.watch.check();
        if status < 0 { status } else { 0 }
    }
    fn holder(&mut self) -> Result<Option<Self::Holder>, i32> {
        match self.contexts.probe_managed_header(&self.object)? {
            ManagedHeaderProbe::Vacant => Ok(None),
            ManagedHeaderProbe::Internal(holder) => Ok(Some(holder)),
            ManagedHeaderProbe::External => Err(-libc::EBUSY),
        }
    }
    fn acquire(&mut self) -> i32 {
        self.contexts
            .write_header_class_in(self.image_id, c"lock", c"lock", &self.wire.acquire())
    }
    fn break_stale(&mut self, holder: &Self::Holder) -> i32 {
        self.contexts.break_managed_header(
            self.image_id,
            holder.clone(),
            false,
            self.managed.blocklist_settings(),
        )
    }
}

/// An internal `rbd_lock` entry held by this client's watch cookie. Its
/// context remains live until the unlock attempt and notification finish.
pub struct HeaderLockLease {
    contexts: RadosContextPair,
    image_id: Vec<u8>,
    wire: HeaderLockWire,
    active: bool,
    prepared: bool,
    client: LockClientId,
    managed: Arc<ManagedOwner>,
    announcements: Arc<super::announcements::Announcements>,
    release_error: Option<i32>,
}

impl std::fmt::Debug for HeaderLockLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderLockLease")
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl HeaderLockLease {
    pub(crate) fn owns_image(&self, image_id: &[u8]) -> bool {
        self.active && self.image_id == image_id
    }

    /// Validate the current locker before attempting an uncontended lock.
    /// External holders fail this subrequest with EBUSY. A recognized stale
    /// holder is revalidated and nonforcibly broken; a live one returns EAGAIN.
    /// Only actual class success creates a lease. Outer peer waiting is separate.
    pub fn acquire(
        contexts: &RadosContextPair,
        watch: &HeaderWatch,
        image_id: &[u8],
    ) -> Result<Self, i32> {
        let lease = Self::acquire_proven(contexts, watch, image_id)?;
        let checked = watch.check();
        if checked < 0 {
            return Err(checked);
        }
        Ok(lease)
    }

    /// Return actual class ownership before fallible post-acquire work, so
    /// the image coordinator can retain the lease if rollback also fails.
    pub(crate) fn acquire_proven(
        contexts: &RadosContextPair,
        watch: &HeaderWatch,
        image_id: &[u8],
    ) -> Result<Self, i32> {
        if !watch.matches_context(contexts) || image_id.is_empty() || watch.cookie() == 0 {
            return Err(-libc::EINVAL);
        }
        let checked = watch.check();
        if checked < 0 {
            return Err(checked);
        }
        let announcements = watch.announcements().ok_or(-libc::EINVAL)?;
        let wire = HeaderLockWire::new(watch.cookie());
        let managed = watch.managed_owner();
        managed.set_probe_cookie(wire.cookie());
        let owned_image_id = image_id.to_vec();
        let mut contexts = contexts.duplicate_metadata_pair().map_err(context_errno)?;
        let mut object = b"rbd_header.".to_vec();
        object.extend_from_slice(image_id);
        let object = CString::new(object).map_err(|_| -libc::EINVAL)?;
        acquire_header(&mut HeaderAcquire {
            contexts: &mut contexts,
            watch,
            image_id,
            object,
            wire: &wire,
            managed: &managed,
        })?;
        let client = watch.client_id();
        managed.acquired(client);
        let lease = Self {
            contexts,
            image_id: owned_image_id,
            wire,
            active: true,
            prepared: false,
            client,
            managed,
            announcements,
            release_error: None,
        };
        Ok(lease)
    }

    /// Advertise only after the owner's refresh, map and other required setup
    /// have succeeded. Delivery errors cannot fail the completed acquisition.
    pub(crate) fn publish_ready(&mut self) {
        if self.active && !self.prepared {
            self.prepared = true;
            self.managed.ready(self.client);
            self.announcements
                .send(&rustyrbd::encode_lock_acquired(self.client));
        }
    }

    /// Replace the server-side owner cookie after transport recovery. A failed
    /// class mutation preserves the old wire identity for drained release.
    pub(crate) fn reacquire_cookie(&mut self, watch: &HeaderWatch) -> i32 {
        if !self.active || watch.cookie() == 0 {
            return -libc::ENOENT;
        }
        let replacement = HeaderLockWire::new(watch.cookie());
        let skip = self.wire == replacement && self.managed.blocklist_settings().enabled;
        if skip {
            let status = self.check();
            if status != 0 {
                return status;
            }
        } else {
            let status = self.contexts.write_header_class_in(
                &self.image_id,
                c"lock",
                c"set_cookie",
                &self.wire.set_cookie(watch.cookie()),
            );
            if status != 0 {
                return status;
            }
        }
        self.wire = replacement;
        self.managed.set_probe_cookie(self.wire.cookie());
        self.client = watch.client_id();
        if self.prepared {
            self.managed.ready(self.client);
            self.announcements
                .send(&rustyrbd::encode_lock_acquired(self.client));
        }
        0
    }

    /// Verify that the class still recognizes this client and cookie as its
    /// owner. A successful check does not fence a later data operation.
    pub fn check(&mut self) -> i32 {
        if !self.active {
            return -libc::ENOENT;
        }
        match self.contexts.read_header_class_in(
            &self.image_id,
            c"lock",
            c"assert_locked",
            &self.wire.assert_owned(),
        ) {
            Ok(reply) if reply.is_empty() => 0,
            Ok(_) => -libc::EIO,
            Err(error) => read_errno(error),
        }
    }

    /// Execute a header class mutation atomically with this lock assertion.
    pub fn mutate(&mut self, method: &std::ffi::CStr, payload: &[u8]) -> i32 {
        let status = self.check();
        if status != 0 {
            return status;
        }
        let assertion = self.wire.assert_owned();
        self.contexts
            .write_header_asserted(&self.image_id, &assertion, method, payload)
    }

    /// Remove this lease's header in the same compound operation as its
    /// `assert_locked` class call. `Ok(false)` means the OSD reported the exact
    /// header object absent; a class-level ENOENT remains an error.
    pub(crate) fn remove_owned_header(&mut self) -> Result<bool, i32> {
        if !self.active {
            return Err(-libc::ENOENT);
        }
        let assertion = self.wire.assert_owned();
        self.contexts
            .remove_header_asserted(&self.image_id, &assertion)
    }

    fn finish(&mut self) -> i32 {
        if !self.active {
            return 0;
        }
        self.managed.releasing(self.client);
        let status = self.contexts.write_header_class_in(
            &self.image_id,
            c"lock",
            c"unlock",
            &self.wire.release(),
        );
        if status != 0 && status != -libc::ENOENT {
            self.managed.release_failed(status);
            return status;
        }
        self.active = false;
        self.managed.clear_probe_cookie(self.wire.cookie());
        self.managed.released(self.client);
        if self.prepared {
            self.announcements
                .send(&rustyrbd::encode_lock_released(self.client));
        }
        0
    }

    /// Unlock before the matching header watch is closed.
    pub fn release(mut self) -> i32 {
        self.try_release()
    }

    /// Retain the local release result for explicit inspection or retry.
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

    /// Suppress further automatic unlocks after uncertain dependent cleanup.
    /// Local ioctx ownership can end; recovery must inspect remaining locks.
    pub(crate) fn retain_remote(&mut self) {
        self.managed.released(self.client);
        self.active = false;
        self.release_error = None;
    }
}

impl Drop for HeaderLockLease {
    fn drop(&mut self) {
        let status = self.release_on_drop();
        if status != 0 {
            diag!("WARNING RBD header lock cleanup failed ({status})");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct Probe {
        holders: VecDeque<Result<Option<u64>, i32>>,
        classes: VecDeque<i32>,
        breaks: VecDeque<i32>,
        checks: VecDeque<i32>,
        events: Vec<&'static str>,
    }
    impl Probe {
        fn new(
            holders: impl IntoIterator<Item = Result<Option<u64>, i32>>,
            classes: impl IntoIterator<Item = i32>,
            breaks: impl IntoIterator<Item = i32>,
        ) -> Self {
            Self {
                holders: holders.into_iter().collect(),
                classes: classes.into_iter().collect(),
                breaks: breaks.into_iter().collect(),
                checks: VecDeque::new(),
                events: Vec::new(),
            }
        }
    }
    impl AcquireHeader for Probe {
        type Holder = u64;
        fn check(&mut self) -> i32 {
            self.checks.pop_front().unwrap_or(0)
        }
        fn holder(&mut self) -> Result<Option<u64>, i32> {
            self.events.push("get");
            self.holders.pop_front().expect("unexpected locker probe")
        }
        fn acquire(&mut self) -> i32 {
            self.events.push("lock");
            self.classes.pop_front().expect("unexpected class attempt")
        }
        fn break_stale(&mut self, holder: &u64) -> i32 {
            assert_eq!(*holder, 42);
            self.events.push("break");
            self.breaks.pop_front().expect("unexpected stale break")
        }
    }

    #[test]
    fn a_racing_holder_requires_another_class_attempt_before_break() {
        let mut probe = Probe::new(
            [Ok(None), Ok(Some(42))],
            [-libc::EBUSY, -libc::EBUSY],
            [-libc::EAGAIN],
        );
        assert_eq!(acquire_header(&mut probe), Err(-libc::EAGAIN));
        assert_eq!(probe.events, ["get", "lock", "get", "lock", "break"]);
        // A holder that disappears before that class attempt needs no break.
        let mut probe = Probe::new([Ok(None), Ok(Some(42))], [-libc::EBUSY, 0], []);
        assert_eq!(acquire_header(&mut probe), Ok(()));
        assert_eq!(probe.events, ["get", "lock", "get", "lock"]);
    }

    #[test]
    fn a_completed_stale_break_retries_class_without_an_extra_probe() {
        let mut probe = Probe::new([Ok(Some(42))], [-libc::EBUSY, 0], [0]);
        assert_eq!(acquire_header(&mut probe), Ok(()));
        assert_eq!(probe.events, ["get", "lock", "break", "lock"]);
        let mut probe = Probe::new(
            [Ok(Some(42)), Err(-libc::EBUSY)],
            [-libc::EBUSY, -libc::EBUSY],
            [0],
        );
        assert_eq!(acquire_header(&mut probe), Err(-libc::EBUSY));
        assert_eq!(probe.events, ["get", "lock", "break", "lock", "get"]);
    }

    #[test]
    fn external_or_malformed_locker_never_reaches_class_mutation() {
        for status in [-libc::EBUSY, -libc::EBADMSG, -libc::EIO, -libc::ESHUTDOWN] {
            let mut probe = Probe::new([Err(status)], [], []);
            assert_eq!(acquire_header(&mut probe), Err(status));
            assert_eq!(probe.events, ["get"]);
        }
    }

    #[test]
    fn header_eexist_and_break_errors_never_become_success() {
        for (status, expected) in [
            (-libc::EEXIST, -libc::EEXIST),
            (-libc::EIO, -libc::EIO),
            (1, -libc::EIO),
        ] {
            let mut probe = Probe::new([Ok(Some(42))], [status], []);
            assert_eq!(acquire_header(&mut probe), Err(expected));
            assert_eq!(probe.events, ["get", "lock"]);
        }
        for status in [-libc::EAGAIN, -libc::EIO, -libc::ESHUTDOWN] {
            let mut probe = Probe::new([Ok(Some(42))], [-libc::EBUSY], [status]);
            assert_eq!(acquire_header(&mut probe), Err(status));
            assert_eq!(probe.events, ["get", "lock", "break"]);
        }
    }

    #[test]
    fn close_interrupts_before_class_or_stale_break() {
        let mut probe = Probe::new([Ok(Some(42))], [], []);
        probe.checks = [0, -libc::ESHUTDOWN].into();
        assert_eq!(acquire_header(&mut probe), Err(-libc::ESHUTDOWN));
        assert_eq!(probe.events, ["get"]);
        let mut probe = Probe::new([Ok(Some(42))], [-libc::EBUSY], []);
        probe.checks = [0, 0, -libc::ESHUTDOWN].into();
        assert_eq!(acquire_header(&mut probe), Err(-libc::ESHUTDOWN));
        assert_eq!(probe.events, ["get", "lock"]);
    }
}
