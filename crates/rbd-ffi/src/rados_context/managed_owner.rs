// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Callback-owned policy and publication state, separate from the serial writer.

use rustyrbd::LockClientId;
use std::{
    ffi::c_int,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI32, AtomicU64, Ordering},
    },
};

type Release = Arc<dyn Fn() -> Result<(), i32> + Send + Sync>;
type Wake = Arc<dyn Fn() + Send + Sync>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LockPolicy {
    Automatic,
    #[default]
    Standard,
    Transient,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Preparing,
    Ready,
    Reacquiring,
    PreReleasing,
    Releasing,
    Closing,
}
#[derive(Clone, Copy, Debug)]
struct LocalOwner {
    client: LockClientId,
    phase: Phase,
    failure: Option<i32>,
}
/// Result of [`ManagedOwner::follow_lock_feature`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LockFeatureFollow {
    /// Nothing further for the caller: no local owner, or the bound release
    /// hook already released it.
    Handled,
    /// A local owner exists without a release hook: the caller releases it.
    ReleaseDirectly,
}
#[derive(Default)]
struct State {
    policy: LockPolicy,
    /// The watched header carries the exclusive-lock feature. Release
    /// restores the DATA gate only while the feature is present.
    lock_feature: bool,
    write_lock_required: bool,
    blocklist: super::BlocklistSettings,
    local: Option<LocalOwner>,
    known: Option<LockClientId>,
    release: Option<Release>,
    wake: Option<Wake>,
    closing: bool,
    request_blocks: usize,
    request_block_status: i32,
    /// Assertion identity is not proof of prepared ownership. Failed acquire
    /// attempts can leave it set while no local lease exists.
    probe_cookie: Vec<u8>,
    /// This handle's own forwarded requester table. A changed owner makes the
    /// requests it sent to the previous owner obsolete.
    admin_requests: Option<Arc<rustyrbd::AdminRequests>>,
}
#[derive(Default)]
pub(crate) struct ManagedOwner {
    state: Mutex<State>,
    epoch: AtomicU64,
    cleanup_failure: AtomicI32,
    blocked_status: AtomicI32,
}
/// One nested GENERAL-request exclusion. Its status is retained until the
/// final guard retires, independently of ownership/watch lifecycle changes.
#[must_use]
pub(crate) struct RequestBlock {
    owner: Arc<ManagedOwner>,
}
impl Drop for RequestBlock {
    fn drop(&mut self) {
        let mut state = self.owner.state.lock().unwrap_or_else(|p| p.into_inner());
        state.request_blocks -= 1;
        if state.request_blocks == 0 {
            state.request_block_status = 0;
        }
    }
}

impl std::fmt::Debug for ManagedOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        f.debug_struct("ManagedOwner")
            .field("policy", &state.policy)
            .field("local", &state.local)
            .field("known", &state.known)
            .finish_non_exhaustive()
    }
}
impl ManagedOwner {
    /// Strict GENERAL admission is independent of DATA auto-acquire policy
    /// and advertised owner hints. Preparing/releasing/closing are not ready.
    pub(crate) fn accepts_general_requests(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        !state.closing
            && state.request_blocks == 0
            && state
                .local
                .is_some_and(|local| local.phase == Phase::Ready && local.failure.is_none())
    }

    /// Receiver admission retains the blocked error independently of DATA
    /// policy. A zero-status block and every non-ready owner answer empty.
    pub(crate) fn admin_admission(&self) -> Result<bool, i32> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closing
            || !state
                .local
                .is_some_and(|local| local.phase == Phase::Ready && local.failure.is_none())
        {
            return Ok(false);
        }
        if state.request_blocks != 0 {
            return if state.request_block_status < 0 {
                Err(state.request_block_status)
            } else {
                Ok(false)
            };
        }
        Ok(true)
    }

    /// Block default-policy GENERAL requests without changing DATA/manual
    /// acquisition policy. First nonzero status sticks until the last guard.
    pub(crate) fn block_requests(self: &Arc<Self>, status: i32) -> Result<RequestBlock, i32> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closing {
            return Err(-libc::ESHUTDOWN);
        }
        state.request_blocks = state
            .request_blocks
            .checked_add(1)
            .ok_or(-libc::EOVERFLOW)?;
        if state.request_block_status == 0 {
            state.request_block_status = status;
        }
        Ok(RequestBlock {
            owner: Arc::clone(self),
        })
    }

    pub(crate) fn initialize_data_gate(&self, enabled: bool) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.lock_feature = enabled;
        state.write_lock_required = enabled;
    }

    /// Follow a committed exclusive-lock feature transition observed on the
    /// watched header. Enabling installs the DATA gate for a client without
    /// a local owner. Disabling removes the gate; a local owner moves to
    /// PRE_RELEASING (new owner epoch, so retained forwarded requests
    /// restart) and its bound release hook drains the admitted write prefix
    /// before unlocking. [`LockFeatureFollow::ReleaseDirectly`] means a local
    /// owner exists but no release hook is bound: the caller has no DATA path
    /// to drain and releases directly.
    pub(crate) fn follow_lock_feature(&self, enabled: bool) -> Result<LockFeatureFollow, i32> {
        let release = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.lock_feature = enabled;
            if enabled {
                if state.local.is_none() {
                    state.write_lock_required = true;
                }
                return Ok(LockFeatureFollow::Handled);
            }
            state.write_lock_required = false;
            if state.closing {
                return Ok(LockFeatureFollow::Handled);
            }
            let Some(phase) = state.local.map(|local| local.phase) else {
                return Ok(LockFeatureFollow::Handled);
            };
            if !matches!(phase, Phase::Preparing | Phase::Ready | Phase::Reacquiring) {
                return Ok(LockFeatureFollow::Handled);
            }
            let Some(release) = state.release.clone() else {
                return Ok(LockFeatureFollow::ReleaseDirectly);
            };
            self.epoch
                .try_update(Ordering::AcqRel, Ordering::Acquire, |epoch| {
                    epoch.checked_add(1)
                })
                .map_err(|_| -libc::EOVERFLOW)?;
            if let Some(local) = state.local.as_mut() {
                local.phase = Phase::PreReleasing;
            }
            release
        };
        release()
            .map(|()| LockFeatureFollow::Handled)
            .inspect_err(|&status| self.release_failed(status))
    }
    /// True requires an Automatic acquisition before DATA admission; false
    /// means prepared ownership or no managed gate. Standard refusal does not
    /// join a pending manual acquisition. Release restores the gate.
    pub(crate) fn data_admission(&self) -> Result<bool, i32> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(status) = state.local.and_then(|local| local.failure) {
            return Err(status);
        }
        if state.write_lock_required && state.policy != LockPolicy::Automatic {
            Err(self.unlocked_op_error())
        } else {
            Ok(state.write_lock_required)
        }
    }
    pub(crate) fn install_manual_policy(&self, policy: LockPolicy) -> Result<bool, i32> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closing {
            return Err(-libc::ESHUTDOWN);
        }
        state.policy = policy;
        Self::manual_owner_locked(&state)
    }
    fn manual_owner_locked(state: &State) -> Result<bool, i32> {
        if state.closing {
            return Err(-libc::ESHUTDOWN);
        }
        match state.local {
            Some(LocalOwner {
                failure: Some(status),
                ..
            }) => Err(status),
            Some(local) => Ok(matches!(
                local.phase,
                Phase::Preparing | Phase::Ready | Phase::Reacquiring | Phase::PreReleasing
            )),
            None => Ok(false),
        }
    }
    pub(crate) fn begin_explicit_release(&self) -> Result<(), i32> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closing {
            return Err(-libc::ESHUTDOWN);
        }
        let local = state.local.as_mut().ok_or(-libc::EINVAL)?;
        if local.phase == Phase::Releasing || local.phase == Phase::Closing {
            return Err(-libc::EINVAL);
        }
        if local.phase != Phase::PreReleasing {
            self.epoch
                .try_update(Ordering::AcqRel, Ordering::Acquire, |epoch| {
                    epoch.checked_add(1)
                })
                .map_err(|_| -libc::EOVERFLOW)?;
        }
        local.phase = Phase::PreReleasing;
        Ok(())
    }
    pub(crate) fn manual_owner(&self) -> Result<bool, i32> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        Self::manual_owner_locked(&state)
    }
    pub(crate) fn bind_wake(&self, wake: Wake) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).wake = Some(wake);
    }
    /// Attach this handle's forwarded requester table, so an advertised owner
    /// change can cancel waits whose owner is obsolete.
    pub(crate) fn bind_admin_requests(&self, requests: Arc<rustyrbd::AdminRequests>) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .admin_requests = Some(requests);
    }
    pub(crate) fn set_probe_cookie(&self, cookie: &[u8]) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.probe_cookie.clear();
        state.probe_cookie.extend_from_slice(cookie);
    }
    pub(crate) fn clear_probe_cookie(&self, released: &[u8]) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.probe_cookie == released {
            state.probe_cookie.clear();
        }
    }
    pub(crate) fn probe_assertion(&self) -> Result<Vec<u8>, c_int> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        rustyrbd::HeaderLockWire::assert_cookie(&state.probe_cookie).map_err(|_| -libc::EINVAL)
    }
    pub(crate) fn closing(&self) -> bool {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).closing
    }
    pub(crate) fn capture_blocklist(&self, settings: super::BlocklistSettings) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .blocklist = settings;
    }
    pub(crate) fn blocklist_settings(&self) -> super::BlocklistSettings {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .blocklist
    }

    pub(crate) fn may_auto_request(&self) -> bool {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).policy == LockPolicy::Automatic
    }
    pub(crate) fn set_policy(&self, policy: LockPolicy) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).policy = policy;
    }
    pub(crate) fn bind_release(&self, release: Release) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).release = Some(release);
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }
    pub(crate) fn scan_status(&self) -> Result<(), super::WritePermitError> {
        use super::WritePermitError;
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match state.local {
            Some(local) if local.phase == Phase::Closing => {
                Err(WritePermitError::Status(-libc::ESHUTDOWN))
            }
            Some(local) if matches!(local.phase, Phase::PreReleasing | Phase::Releasing) => {
                Err(WritePermitError::OwnershipRestart)
            }
            Some(LocalOwner {
                failure: Some(status),
                ..
            }) => Err(WritePermitError::Status(status)),
            _ => Ok(()),
        }
    }
    pub(crate) fn acquired(&self, client: LockClientId) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.write_lock_required = true;
        state.local = Some(LocalOwner {
            client,
            phase: if state.closing {
                Phase::Closing
            } else {
                Phase::Preparing
            },
            failure: None,
        });
        self.cleanup_failure.store(0, Ordering::Release);
    }
    pub(crate) fn ready(&self, client: LockClientId) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.write_lock_required = false;
        let releasing = state
            .local
            .is_some_and(|local| local.phase == Phase::PreReleasing);
        let failure = state.local.and_then(|local| local.failure);
        state.local = Some(LocalOwner {
            client,
            phase: if state.closing {
                Phase::Closing
            } else if releasing {
                Phase::PreReleasing
            } else {
                Phase::Ready
            },
            failure,
        });
        state.known = (client != LockClientId::default()).then_some(client);
    }
    pub(crate) fn lost_watch(&self) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).known = None;
    }
    pub(crate) fn reacquiring(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !state.closing
            && let Some(local) = &mut state.local
            && local.phase != Phase::PreReleasing
        {
            local.phase = Phase::Reacquiring;
        }
    }
    pub(crate) fn releasing(&self, client: LockClientId) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(local) = &mut state.local
            && local.client == client
        {
            local.phase = Phase::Releasing;
            state.write_lock_required = state.lock_feature;
        }
    }
    pub(crate) fn released(&self, client: LockClientId) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.local.is_some_and(|local| local.client == client) {
            state.local = None;
            state.write_lock_required = state.lock_feature;
            self.cleanup_failure.store(0, Ordering::Release);
        }
        if state.known == Some(client) {
            state.known = None;
        }
    }
    pub(crate) fn release_failed(&self, status: i32) {
        let status = if status < 0 { status } else { -libc::EIO };
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !state.closing
            && let Some(local) = &mut state.local
        {
            local.phase = Phase::Ready;
            local.failure = Some(status);
            self.cleanup_failure.store(status, Ordering::Release);
        }
    }
    pub(crate) fn observe_watch_error(&self, status: i32) {
        if status == -super::CEPH_EBLOCKLISTED {
            self.blocked_status.store(status, Ordering::Release);
        }
    }
    pub(crate) fn unlocked_op_error(&self) -> i32 {
        let blocked = self.blocked_status.load(Ordering::Acquire);
        if blocked != 0 { blocked } else { -libc::EROFS }
    }
    pub(crate) fn retained_failure(&self) -> Option<i32> {
        let status = self.cleanup_failure.load(Ordering::Acquire);
        (status != 0).then_some(status)
    }
    pub(crate) fn is_release_owner(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .local
            .is_some_and(|local| local.phase != Phase::Releasing)
    }
    pub(crate) fn close(&self) {
        let wake = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.closing = true;
            if let Some(local) = &mut state.local {
                local.phase = Phase::Closing;
            }
            state.wake.clone()
        };
        if let Some(wake) = wake {
            wake();
        }
    }
    pub(crate) fn acquired_hint(&self, client: LockClientId) {
        let (wake, obsolete) = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let advertised = (client != LockClientId::default()).then_some(client);
            let changed = state.known != advertised;
            state.known = advertised;
            // A changed owner invalidates every request this handle forwarded
            // to the previous owner. The requests restart and reselect against
            // the advertised owner; a repeated announcement is not an owner
            // change and leaves unrelated work alone. Holding the lock for the
            // advertised identity means the hint describes this handle.
            let obsolete = (changed && !state.local.is_some_and(|local| local.client == client))
                .then(|| state.admin_requests.clone())
                .flatten();
            (state.wake.clone(), obsolete)
        };
        // Cancellation and the wakeup run outside the managed mutex: both
        // touch state that callbacks also take (never the other way around).
        if let Some(requests) = obsolete {
            requests.cancel_pending();
        }
        if let Some(wake) = wake {
            wake();
        }
    }
    pub(crate) fn released_hint(&self, client: LockClientId) {
        let wake = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if state.known == Some(client) {
                state.known = None;
            }
            state.wake.clone()
        };
        if let Some(wake) = wake {
            wake();
        }
    }
    /// Return only the owner's framed response. Nonowners/self return empty.
    /// Automatic acceptance gates admission through the hook before ACK0.
    pub(crate) fn request(&self, requester: LockClientId, current: LockClientId) -> Option<i32> {
        let release = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if requester == current {
                return None;
            }
            let local = state.local?;
            if local.phase == Phase::Releasing {
                return None;
            }
            if local.phase != Phase::Ready {
                return Some(0);
            }
            if let Some(status) = local.failure {
                return Some(status);
            }
            // Admission precedes advertised-owner validation and policy:
            // a blocked GENERAL request never asks Automatic to release.
            if state.request_blocks != 0 {
                return Some(state.request_block_status);
            }
            state.known?;
            match state.policy {
                LockPolicy::Standard => return Some(-libc::EROFS),
                LockPolicy::Transient => return Some(0),
                LockPolicy::Automatic => {}
            }
            let release = state.release.clone()?;
            if self
                .epoch
                .try_update(Ordering::AcqRel, Ordering::Acquire, |epoch| {
                    epoch.checked_add(1)
                })
                .is_err()
            {
                return Some(-libc::EOVERFLOW);
            }
            state.local.as_mut()?.phase = Phase::PreReleasing;
            release
        };
        match release() {
            Ok(()) => Some(0),
            Err(status) => {
                self.release_failed(status);
                Some(status)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    const OWNER: LockClientId = LockClientId {
        instance: 42,
        watch_cookie: 99,
    };

    #[test]
    fn own_zero_status_block_makes_the_receiver_admission_not_ready() {
        let managed = Arc::new(ManagedOwner::default());
        managed.acquired(OWNER);
        managed.ready(OWNER);
        assert_eq!(managed.admin_admission(), Ok(true));
        let block = managed.block_requests(0).unwrap();
        // An executor must validate its retained admission before taking its
        // own block, or the forwarded request restarts forever.
        assert_eq!(managed.admin_admission(), Ok(false));
        drop(block);
        assert_eq!(managed.admin_admission(), Ok(true));
    }

    #[test]
    fn standard_data_gate_requires_preparation_not_a_pending_manual_acquisition() {
        let managed = ManagedOwner::default();
        managed.initialize_data_gate(true);
        assert_eq!(
            managed.install_manual_policy(LockPolicy::Standard),
            Ok(false)
        );
        assert_eq!(managed.data_admission().map(|_| ()), Err(-libc::EROFS));
        managed.acquired(OWNER);
        assert_eq!(managed.data_admission().map(|_| ()), Err(-libc::EROFS));
        managed.ready(OWNER);
        assert_eq!(managed.data_admission().map(|_| ()), Ok(()));
        managed.reacquiring();
        assert_eq!(managed.data_admission().map(|_| ()), Ok(()));
        managed.releasing(OWNER);
        assert_eq!(managed.data_admission().map(|_| ()), Err(-libc::EROFS));
        managed.released(OWNER);
        managed.set_policy(LockPolicy::Transient);
        assert_eq!(managed.data_admission().map(|_| ()), Err(-libc::EROFS));
        managed.observe_watch_error(-super::super::CEPH_EBLOCKLISTED);
        assert_eq!(
            managed.data_admission().map(|_| ()),
            Err(-super::super::CEPH_EBLOCKLISTED)
        );
        managed.set_policy(LockPolicy::Automatic);
        assert_eq!(managed.data_admission().map(|_| ()), Ok(()));
        managed.initialize_data_gate(false);
        managed.set_policy(LockPolicy::Standard);
        assert_eq!(managed.data_admission().map(|_| ()), Ok(()));
    }

    #[test]
    fn data_policy_retains_actual_cleanup_failure_after_ready_republication() {
        let managed = ManagedOwner::default();
        managed.initialize_data_gate(true);
        managed.acquired(OWNER);
        managed.ready(OWNER);
        managed.releasing(OWNER);
        managed.release_failed(-libc::EIO);
        assert_eq!(managed.data_admission().map(|_| ()), Err(-libc::EIO));
        managed.ready(OWNER);
        assert_eq!(managed.data_admission().map(|_| ()), Err(-libc::EIO));
        managed.released(OWNER);
        assert_eq!(managed.data_admission().map(|_| ()), Err(-libc::EROFS));
    }

    #[test]
    fn manual_policy_acknowledges_existing_owner_without_waiting_for_its_operation() {
        let (owner, releases) = owner(LockPolicy::Automatic);
        assert_eq!(
            owner.install_manual_policy(LockPolicy::Transient),
            Ok(false)
        );
        assert!(!owner.may_auto_request());
        owner.acquired(OWNER);
        assert_eq!(owner.install_manual_policy(LockPolicy::Standard), Ok(true));
        owner.ready(OWNER);
        assert_eq!(owner.install_manual_policy(LockPolicy::Transient), Ok(true));
        owner.reacquiring();
        assert_eq!(owner.install_manual_policy(LockPolicy::Standard), Ok(true));
        owner.ready(OWNER);
        owner.set_policy(LockPolicy::Automatic);
        assert_eq!(owner.request(PEER, OWNER), Some(0));
        assert_eq!(releases.load(Ordering::SeqCst), 1);
        assert_eq!(owner.install_manual_policy(LockPolicy::Transient), Ok(true));
        assert_eq!(releases.load(Ordering::SeqCst), 1);
        owner.releasing(OWNER);
        assert_eq!(owner.install_manual_policy(LockPolicy::Standard), Ok(false));
        owner.close();
        assert_eq!(
            owner.install_manual_policy(LockPolicy::Transient),
            Err(-libc::ESHUTDOWN)
        );
    }

    #[test]
    fn failed_release_does_not_become_a_successful_manual_owner_ack() {
        let (owner, _) = owner(LockPolicy::Automatic);
        owner.acquired(OWNER);
        owner.ready(OWNER);
        owner.release_failed(-libc::EIO);
        assert_eq!(
            owner.install_manual_policy(LockPolicy::Standard),
            Err(-libc::EIO)
        );
    }

    #[test]
    fn assertion_cookie_is_independent_of_prepared_ownership_and_remote_hints() {
        use rustyrbd::HeaderLockWire;
        let (owner, _) = owner(LockPolicy::Automatic);
        let old = HeaderLockWire::new(42);
        let new = HeaderLockWire::new(99);
        let old_client = LockClientId {
            watch_cookie: 42,
            ..OWNER
        };
        let new_client = LockClientId {
            watch_cookie: 99,
            ..OWNER
        };
        assert_eq!(
            owner.probe_assertion(),
            Ok(HeaderLockWire::assert_cookie(b"").unwrap())
        );
        owner.set_probe_cookie(old.cookie());
        assert_eq!(owner.probe_assertion(), Ok(old.assert_owned()));
        owner.acquired_hint(PEER);
        owner.released_hint(PEER);
        assert_eq!(owner.probe_assertion(), Ok(old.assert_owned()));
        assert_eq!(owner.install_manual_policy(LockPolicy::Standard), Ok(false));
        owner.acquired(old_client);
        owner.ready(old_client);
        owner.reacquiring();
        assert_eq!(owner.probe_assertion(), Ok(old.assert_owned()));
        owner.set_probe_cookie(new.cookie());
        owner.ready(new_client);
        owner.clear_probe_cookie(old.cookie());
        assert_eq!(owner.probe_assertion(), Ok(new.assert_owned()));
        owner.releasing(new_client);
        assert_eq!(owner.probe_assertion(), Ok(new.assert_owned()));
        owner.clear_probe_cookie(new.cookie());
        owner.released(new_client);
        assert_eq!(
            owner.probe_assertion(),
            Ok(HeaderLockWire::assert_cookie(b"").unwrap())
        );
    }
    const PEER: LockClientId = LockClientId {
        instance: 43,
        watch_cookie: 100,
    };

    fn owner(policy: LockPolicy) -> (Arc<ManagedOwner>, Arc<AtomicUsize>) {
        let owner = Arc::new(ManagedOwner::default());
        owner.set_policy(policy);
        let releases = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&releases);
        owner.bind_release(Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        (owner, releases)
    }
    #[test]
    fn exclusive_lock_disable_releases_owner_and_removes_data_gate() {
        let (owner, releases) = owner(LockPolicy::Standard);
        owner.initialize_data_gate(true);
        owner.acquired(OWNER);
        owner.ready(OWNER);
        let epoch = owner.epoch();
        assert_eq!(
            owner.follow_lock_feature(false),
            Ok(LockFeatureFollow::Handled)
        );
        assert_eq!(releases.load(Ordering::SeqCst), 1);
        assert_eq!(owner.epoch(), epoch + 1);
        // A retained forwarded request observes the epoch change and the
        // owner is no longer admitting GENERAL requests.
        assert_eq!(owner.admin_admission(), Ok(false));
        owner.releasing(OWNER);
        owner.released(OWNER);
        // Without the feature, a released client writes without a lock even
        // under Standard policy.
        assert_eq!(owner.data_admission(), Ok(false));
        // A second observation of the same transition is idempotent.
        assert_eq!(
            owner.follow_lock_feature(false),
            Ok(LockFeatureFollow::Handled)
        );
        assert_eq!(releases.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn exclusive_lock_enable_installs_data_gate_and_release_restores_it() {
        let (owner, releases) = owner(LockPolicy::Standard);
        owner.initialize_data_gate(false);
        assert_eq!(owner.data_admission(), Ok(false));
        assert_eq!(
            owner.follow_lock_feature(true),
            Ok(LockFeatureFollow::Handled)
        );
        assert_eq!(owner.data_admission(), Err(-libc::EROFS));
        owner.acquired(OWNER);
        owner.ready(OWNER);
        assert_eq!(owner.data_admission(), Ok(false));
        owner.releasing(OWNER);
        owner.released(OWNER);
        assert_eq!(owner.data_admission(), Err(-libc::EROFS));
        assert_eq!(releases.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn exclusive_lock_disable_without_release_hook_asks_caller_to_release() {
        let owner = ManagedOwner::default();
        owner.initialize_data_gate(true);
        owner.acquired(OWNER);
        owner.ready(OWNER);
        assert_eq!(
            owner.follow_lock_feature(false),
            Ok(LockFeatureFollow::ReleaseDirectly)
        );
        let unowned = ManagedOwner::default();
        unowned.initialize_data_gate(true);
        assert_eq!(
            unowned.follow_lock_feature(false),
            Ok(LockFeatureFollow::Handled)
        );
        assert_eq!(unowned.data_admission(), Ok(false));
    }

    #[test]
    fn nested_general_blocks_keep_first_nonzero_until_final_guard_and_skip_policy() {
        for policy in [
            LockPolicy::Automatic,
            LockPolicy::Standard,
            LockPolicy::Transient,
        ] {
            let (owner, releases) = owner(policy);
            owner.acquired(OWNER);
            owner.ready(OWNER);
            assert!(owner.accepts_general_requests());
            assert_eq!(owner.admin_admission(), Ok(true));
            let zero = owner.block_requests(0).unwrap();
            assert!(!owner.accepts_general_requests());
            assert_eq!(owner.admin_admission(), Ok(false));
            assert_eq!(owner.request(PEER, OWNER), Some(0));
            let busy = owner.block_requests(-libc::EBUSY).unwrap();
            let later = owner.block_requests(-libc::EIO).unwrap();
            assert_eq!(owner.admin_admission(), Err(-libc::EBUSY));
            assert_eq!(owner.request(PEER, OWNER), Some(-libc::EBUSY));
            assert_eq!(owner.request(OWNER, OWNER), None);
            owner.lost_watch();
            assert_eq!(owner.request(PEER, OWNER), Some(-libc::EBUSY));
            owner.ready(OWNER);
            drop(busy);
            assert_eq!(owner.request(PEER, OWNER), Some(-libc::EBUSY));
            drop(later);
            assert_eq!(owner.request(PEER, OWNER), Some(-libc::EBUSY));
            assert_eq!(releases.load(Ordering::SeqCst), 0);
            drop(zero);
            assert!(owner.accepts_general_requests());
            assert_eq!(owner.admin_admission(), Ok(true));
            assert_eq!(
                owner.request(PEER, OWNER),
                Some(if policy == LockPolicy::Standard {
                    -libc::EROFS
                } else {
                    0
                })
            );
            assert_eq!(
                releases.load(Ordering::SeqCst),
                usize::from(policy == LockPolicy::Automatic)
            );
        }
    }

    #[test]
    fn request_blocks_do_not_fabricate_owner_or_override_preparing_phase() {
        let (owner, releases) = owner(LockPolicy::Automatic);
        let block = owner.block_requests(-libc::EBUSY).unwrap();
        assert_eq!(owner.request(PEER, OWNER), None);
        owner.acquired(OWNER);
        assert_eq!(owner.request(PEER, OWNER), Some(0));
        owner.ready(OWNER);
        assert_eq!(owner.request(PEER, OWNER), Some(-libc::EBUSY));
        owner.close();
        assert!(matches!(owner.block_requests(0), Err(status) if status == -libc::ESHUTDOWN));
        drop(block);
        assert_eq!(releases.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn admin_block_status_only_belongs_to_a_ready_actual_owner() {
        for policy in [
            LockPolicy::Automatic,
            LockPolicy::Standard,
            LockPolicy::Transient,
        ] {
            let (owner, _) = owner(policy);
            let blocked = owner.block_requests(-libc::EBUSY).unwrap();
            assert_eq!(owner.admin_admission(), Ok(false));
            owner.acquired(OWNER);
            assert_eq!(owner.admin_admission(), Ok(false));
            owner.ready(OWNER);
            assert_eq!(owner.admin_admission(), Err(-libc::EBUSY));
            owner.reacquiring();
            assert_eq!(owner.admin_admission(), Ok(false));
            owner.ready(OWNER);
            assert_eq!(owner.admin_admission(), Err(-libc::EBUSY));
            drop(blocked);
            assert_eq!(owner.admin_admission(), Ok(true));
            owner.close();
            assert_eq!(owner.admin_admission(), Ok(false));
        }
    }

    #[test]
    fn overflowing_request_block_does_not_change_status_or_create_guard() {
        let (owner, _) = owner(LockPolicy::Standard);
        {
            let mut state = owner.state.lock().unwrap();
            state.request_blocks = usize::MAX;
            state.request_block_status = -libc::EBUSY;
        }
        assert!(
            matches!(owner.block_requests(-libc::EIO), Err(status) if status == -libc::EOVERFLOW)
        );
        let state = owner.state.lock().unwrap();
        assert_eq!(state.request_blocks, usize::MAX);
        assert_eq!(state.request_block_status, -libc::EBUSY);
    }

    #[test]
    fn only_ready_automatic_owner_queues_release_and_duplicate_request_does_not() {
        let (owner, count) = owner(LockPolicy::Automatic);
        assert!(owner.may_auto_request());
        assert_eq!(owner.request(PEER, OWNER), None);
        owner.acquired(OWNER);
        assert_eq!(owner.request(PEER, OWNER), Some(0));
        assert_eq!(count.load(Ordering::SeqCst), 0);
        owner.ready(OWNER);
        assert_eq!(owner.request(OWNER, OWNER), None);
        assert_eq!(owner.request(PEER, OWNER), Some(0));
        assert_eq!(owner.epoch(), 1);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert_eq!(owner.request(PEER, OWNER), Some(0));
        assert_eq!(count.load(Ordering::SeqCst), 1);
        owner.releasing(OWNER);
        assert_eq!(owner.request(PEER, OWNER), None);
        owner.released(OWNER);
        assert_eq!(owner.request(PEER, OWNER), None);
    }
    #[test]
    fn explicit_policies_persist_and_do_not_queue_automatic_release() {
        let (owner, count) = owner(LockPolicy::Standard);
        owner.ready(OWNER);
        assert!(!owner.may_auto_request());
        assert_eq!(owner.request(PEER, OWNER), Some(-libc::EROFS));
        owner.set_policy(LockPolicy::Transient);
        assert!(!owner.may_auto_request());
        assert_eq!(owner.request(PEER, OWNER), Some(0));
        assert_eq!(count.load(Ordering::SeqCst), 0);
        assert_eq!(owner.epoch(), 0);
    }
    #[test]
    fn invalid_advertisement_and_reacquiring_are_distinct() {
        let (owner, count) = owner(LockPolicy::Automatic);
        owner.ready(OWNER);
        owner.lost_watch();
        assert_eq!(owner.request(PEER, OWNER), None);
        owner.reacquiring();
        assert_eq!(owner.request(PEER, OWNER), Some(0));
        owner.ready(OWNER);
        assert_eq!(owner.request(PEER, OWNER), Some(0));
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn stale_release_does_not_erase_new_owner_and_hints_never_grant_ownership() {
        let (owner, _) = owner(LockPolicy::Standard);
        owner.acquired_hint(OWNER);
        assert_eq!(owner.request(PEER, OWNER), None);
        owner.ready(PEER);
        owner.released(OWNER);
        owner.released_hint(OWNER);
        assert_eq!(owner.request(OWNER, PEER), Some(-libc::EROFS));
        owner.close();
        assert_eq!(owner.request(OWNER, PEER), Some(0));
    }
    #[test]
    fn failed_release_retains_real_error_without_false_acceptance() {
        let (owner, _) = owner(LockPolicy::Automatic);
        owner.ready(OWNER);
        owner.release_failed(-libc::EIO);
        assert_eq!(owner.request(PEER, OWNER), Some(-libc::EIO));
        owner.ready(OWNER);
        assert_eq!(owner.request(PEER, OWNER), Some(-libc::EIO));
        // Readiness alone cannot prove an uncertain unlock did not commit.
        // Confirm cleanup, then model fresh class ownership and preparation.
        owner.released(OWNER);
        owner.acquired(OWNER);
        owner.ready(OWNER);
        assert_eq!(owner.request(PEER, OWNER), Some(0));
    }
    #[test]
    fn partial_nonzero_advertisements_are_valid_per_pinned_client_id() {
        let (owner, _) = owner(LockPolicy::Standard);
        owner.ready(OWNER);
        for hint in [
            LockClientId {
                instance: 1,
                watch_cookie: 0,
            },
            LockClientId {
                instance: 0,
                watch_cookie: 1,
            },
        ] {
            owner.acquired_hint(hint);
            assert_eq!(owner.request(PEER, OWNER), Some(-libc::EROFS));
        }
        owner.acquired_hint(LockClientId::default());
        assert_eq!(owner.request(PEER, OWNER), None);
    }
    #[test]
    fn explicit_release_during_preparation_survives_ready_publication_and_policy_change() {
        let (owner, _) = owner(LockPolicy::Automatic);
        assert_eq!(owner.begin_explicit_release(), Err(-libc::EINVAL));
        owner.acquired(OWNER);
        assert_eq!(owner.begin_explicit_release(), Ok(()));
        owner.ready(OWNER);
        assert_eq!(
            owner.state.lock().unwrap().local.unwrap().phase,
            Phase::PreReleasing
        );
        assert_eq!(owner.install_manual_policy(LockPolicy::Transient), Ok(true));
        assert_eq!(
            owner.state.lock().unwrap().local.unwrap().phase,
            Phase::PreReleasing
        );
        owner.releasing(OWNER);
        assert_eq!(owner.begin_explicit_release(), Err(-libc::EINVAL));
        owner.released(OWNER);
        assert_eq!(owner.manual_owner(), Ok(false));
    }

    #[test]
    fn owner_change_cancels_obsolete_forwarded_waits() {
        use std::time::{Duration, Instant};

        let (owner, _) = owner(LockPolicy::Standard);
        let requests = Arc::new(rustyrbd::AdminRequests::new(LockClientId {
            instance: 7,
            watch_cookie: 8,
        }));
        owner.bind_admin_requests(Arc::clone(&requests));
        let now = Instant::now();
        // The first advertisement has no previous owner to compare with.
        owner.acquired_hint(PEER);
        let pending = requests.register(1, now, Duration::from_secs(30)).unwrap();
        // A repeated announcement of the same owner is not an owner change.
        owner.acquired_hint(PEER);
        assert_eq!(pending.result(), None);
        // A different advertised owner makes the request forwarded to the old
        // owner obsolete: it restarts instead of waiting for that owner.
        owner.acquired_hint(LockClientId {
            instance: 43,
            watch_cookie: 101,
        });
        assert_eq!(pending.result(), Some(rustyrbd::ADMIN_REQUEST_RESTART));
        // An advertisement of our own prepared lease never cancels our waits.
        {
            let mut state = owner.state.lock().unwrap();
            state.local = Some(LocalOwner {
                client: OWNER,
                phase: Phase::Ready,
                failure: None,
            });
            state.known = Some(PEER);
        }
        let own = requests
            .register(2, Instant::now(), Duration::from_secs(30))
            .unwrap();
        owner.acquired_hint(OWNER);
        assert_eq!(own.result(), None);
    }

    #[test]
    fn owner_hint_wakeup_runs_outside_the_managed_mutex() {
        let owner = Arc::new(ManagedOwner::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let weak = Arc::downgrade(&owner);
        let counter = Arc::clone(&calls);
        owner.bind_wake(Arc::new(move || {
            let owner = weak.upgrade().unwrap();
            assert!(owner.state.try_lock().is_ok());
            counter.fetch_add(1, Ordering::SeqCst);
        }));
        owner.acquired_hint(PEER);
        owner.released_hint(OWNER);
        owner.close();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }
    #[test]
    fn recookie_publication_does_not_reverse_an_accepted_release() {
        let (owner, _) = owner(LockPolicy::Automatic);
        owner.acquired(OWNER);
        owner.ready(OWNER);
        owner.begin_explicit_release().unwrap();
        owner.reacquiring();
        let replacement = LockClientId {
            instance: OWNER.instance,
            watch_cookie: OWNER.watch_cookie + 1,
        };
        owner.ready(replacement);
        let local = owner.state.lock().unwrap().local.unwrap();
        assert_eq!(local.client, replacement);
        assert_eq!(local.phase, Phase::PreReleasing);
    }

    #[test]
    fn ready_or_recookie_cannot_clear_a_retained_cleanup_error() {
        let (owner, _) = owner(LockPolicy::Automatic);
        owner.acquired(OWNER);
        owner.ready(OWNER);
        owner.release_failed(-libc::EIO);
        owner.reacquiring();
        owner.ready(OWNER);
        assert_eq!(owner.retained_failure(), Some(-libc::EIO));
        assert_eq!(owner.manual_owner(), Err(-libc::EIO));
        owner.begin_explicit_release().unwrap();
        owner.released(OWNER);
        owner.acquired(OWNER);
        owner.ready(OWNER);
        assert_eq!(owner.retained_failure(), None);
    }
    #[test]
    fn explicit_release_invalidates_old_owner_permissions_once() {
        let (owner, _) = owner(LockPolicy::Automatic);
        owner.acquired(OWNER);
        owner.ready(OWNER);
        let before = owner.epoch();
        owner.begin_explicit_release().unwrap();
        assert_eq!(owner.epoch(), before + 1);
        owner.begin_explicit_release().unwrap();
        assert_eq!(owner.epoch(), before + 1);
        owner.released(OWNER);
        assert_eq!(owner.epoch(), before + 1);
    }

    #[test]
    fn stale_release_cannot_clear_another_owners_cleanup_fence() {
        let (owner, _) = owner(LockPolicy::Automatic);
        owner.acquired(PEER);
        owner.ready(PEER);
        owner.release_failed(-libc::EIO);
        owner.released(OWNER);
        assert_eq!(owner.retained_failure(), Some(-libc::EIO));
        owner.released(PEER);
        assert_eq!(owner.retained_failure(), None);
    }
    #[test]
    fn unlocked_error_preserves_blocklisted_watch_even_after_an_earlier_error() {
        let owner = ManagedOwner::default();
        assert_eq!(owner.unlocked_op_error(), -libc::EROFS);
        owner.observe_watch_error(-libc::ENOTCONN);
        assert_eq!(owner.unlocked_op_error(), -libc::EROFS);
        owner.observe_watch_error(-super::super::CEPH_EBLOCKLISTED);
        owner.observe_watch_error(-libc::EIO);
        assert_eq!(owner.unlocked_op_error(), -super::super::CEPH_EBLOCKLISTED);
    }
}
