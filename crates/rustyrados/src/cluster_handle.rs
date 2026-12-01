// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Connection parameters of a live librados cluster handle, for a CephFS mount
//! in the same process.
//!
//! `librados` and `libcephfs` are separate C ABI libraries, and a `rados_t` is
//! a live client of the librados adapter. `ceph_create_from_rados` builds a
//! CephFS mount from it, but the two clients cannot share one session (each
//! owns its monitor session, maps and I/O owner; `doc/adr/0766-cephfs-rados-mount.md`).
//! What a second session needs is the connection parameters the handle resolved
//! from its configuration: the cephx principal and its key, the monitor
//! vectors, the expected fsid, the transport modes, the startup budget and the
//! RDMA opt-in. [`ClusterHandle`] is that set.
//!
//! A [`Publication`] is a reference-counted snapshot *function*, not a value:
//! the CephFS mount evaluates it when it mounts, so configuration the
//! application changes after `ceph_create_from_rados` still reaches the mount,
//! and the mount holds the publication until `ceph_release`, so a
//! `rados_shutdown` of the publishing handle cannot free it under the mount.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError},
    time::Duration,
};

use cephx::CryptoKey;
use denc::types::{EntityAddrVec, Uuid};

use crate::MessengerMode;

/// The connection parameters one CephFS mount copies from a live librados
/// cluster handle.
///
/// The cephx key is never rendered by [`Debug`].
#[derive(Clone)]
pub struct ClusterHandle {
    /// Full entity name the librados handle authenticates as, e.g.
    /// `client.admin` or `osd.1`; the bytes are kept as they are, so a C
    /// adapter copies them through the first NUL.
    pub entity: Vec<u8>,
    /// cephx secret of [`ClusterHandle::entity`].
    pub key: CryptoKey,
    /// Monitor address vectors (`mon_host` shape, one entry per mon).
    pub monitors: Vec<EntityAddrVec>,
    /// Cluster fsid the librados handle expects; `None` learns it from the
    /// first monmap.
    pub expected_fsid: Option<Uuid>,
    /// msgr2 modes of the data sessions (the ceph.conf option `ms_client_mode`).
    pub mode: MessengerMode,
    /// msgr2 modes of the monitor session (the ceph.conf option
    /// `ms_mon_client_mode`).
    pub mon_mode: MessengerMode,
    /// Budget for reaching an authenticated monitor session and the maps (the
    /// ceph.conf option `client_mount_timeout`).
    pub startup_timeout: Duration,
    /// Opt-in RoCEv2 upgrade of the data sessions (the ceph.conf option
    /// `rustyrados_rdma`).
    pub rdma: bool,
}

impl std::fmt::Debug for ClusterHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterHandle")
            .field("entity", &String::from_utf8_lossy(&self.entity))
            .field("monitors", &self.monitors)
            .field("expected_fsid", &self.expected_fsid)
            .field("mode", &self.mode)
            .field("mon_mode", &self.mon_mode)
            .field("startup_timeout", &self.startup_timeout)
            .field("rdma", &self.rdma)
            .finish_non_exhaustive()
    }
}

/// A published cluster handle: the reference-counted snapshot of one live
/// librados cluster handle.
///
/// The cephx principal is fixed when the librados handle is created, so it is
/// carried directly; everything else is answered by the snapshot when a CephFS
/// mount asks. Cloning adds a reference; the last one drops the snapshot and
/// everything it captured (the librados handle's own reference included).
#[derive(Clone)]
pub struct Publication {
    entity: Arc<Vec<u8>>,
    snapshot: Arc<Snapshot>,
}

/// The snapshot function behind a [`Publication`]: it answers the connection
/// parameters of the published handle as its configuration reads today, or the
/// negative errno of a configuration that cannot describe a session.
type Snapshot = dyn Fn() -> Result<ClusterHandle, i32> + Send + Sync;

impl Publication {
    /// A publication of `entity` whose session parameters `snapshot` answers
    /// when a CephFS mount asks.
    pub fn new(
        entity: Vec<u8>,
        snapshot: impl Fn() -> Result<ClusterHandle, i32> + Send + Sync + 'static,
    ) -> Self {
        Self {
            entity: Arc::new(entity),
            snapshot: Arc::new(snapshot),
        }
    }

    /// The cephx principal of the published handle, e.g. `client.admin`.
    pub fn entity(&self) -> &[u8] {
        &self.entity
    }

    /// The connection parameters of the published handle, resolved now.
    ///
    /// The principal is always [`Publication::entity`]: the snapshot answers
    /// the session parameters, and a principal it reports is replaced.
    pub fn parameters(&self) -> Result<ClusterHandle, i32> {
        let mut parameters = (self.snapshot)()?;
        parameters.entity.clone_from(&self.entity);
        Ok(parameters)
    }
}

impl std::fmt::Debug for Publication {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Publication").finish_non_exhaustive()
    }
}

/// The publications of this process, keyed by the `rados_t` value they belong
/// to.
fn publications() -> &'static Mutex<BTreeMap<usize, Publication>> {
    static PUBLICATIONS: OnceLock<Mutex<BTreeMap<usize, Publication>>> = OnceLock::new();
    PUBLICATIONS.get_or_init(Default::default)
}

/// The publication registry; a poisoned lock (a panic while it was held) is
/// taken over instead of failing the C caller.
fn registry() -> MutexGuard<'static, BTreeMap<usize, Publication>> {
    publications()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Publish `publication` under `handle`; `true` when it replaced an entry of
/// the same value, which no live handle leaves behind (a handle that was never
/// released, or a new handle at the address of an old one).
pub fn publish(handle: usize, publication: Publication) -> bool {
    registry().insert(handle, publication).is_some()
}

/// Take back the publication of `handle` (`rados_shutdown`). A mount that
/// already holds the publication keeps it; an unpublished handle changes
/// nothing.
pub fn withdraw(handle: usize) {
    registry().remove(&handle);
}

/// The publication of `handle`, or `None` for a value this process never
/// published (or already withdrew).
pub fn lookup(handle: usize) -> Option<Publication> {
    registry().get(&handle).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cephx::key::KeyType;
    use denc::types::EntityAddr;

    /// The parameters of a handle that reaches one monitor.
    fn handle() -> ClusterHandle {
        let monitor = EntityAddr::v4(EntityAddr::TYPE_MSGR2, 1, [192, 0, 2, 1], 3300);
        ClusterHandle {
            entity: b"client.test".to_vec(),
            key: CryptoKey::new(KeyType::Aes, Default::default(), &[7; 16]),
            monitors: vec![EntityAddrVec::single(monitor)],
            expected_fsid: None,
            mode: MessengerMode::PreferCrc,
            mon_mode: MessengerMode::PreferSecure,
            startup_timeout: Duration::from_secs(7),
            rdma: false,
        }
    }

    #[test]
    fn a_publication_answers_the_parameters_it_was_built_with() {
        let publication = Publication::new(b"client.test".to_vec(), || Ok(handle()));
        let parameters = publication.parameters().expect("the snapshot succeeds");
        assert_eq!(parameters.entity, b"client.test");
        assert_eq!(parameters.monitors.len(), 1);
        assert_eq!(parameters.mode, MessengerMode::PreferCrc);
        assert_eq!(parameters.startup_timeout, Duration::from_secs(7));
        assert!(
            !format!("{parameters:?}").contains("key"),
            "no secret in Debug"
        );
        let failing = Publication::new(b"client.test".to_vec(), || Err(-22));
        assert_eq!(failing.parameters().err(), Some(-22));
        let renamed = Publication::new(b"client.pinned".to_vec(), || Ok(handle()));
        assert_eq!(renamed.entity(), b"client.pinned");
        assert_eq!(
            renamed.parameters().expect("the snapshot succeeds").entity,
            b"client.pinned",
            "the principal is the one the librados handle was created with"
        );
    }

    #[test]
    fn publishing_replaces_a_stale_entry_and_withdraw_is_idempotent() {
        assert!(!publish(
            0x1000,
            Publication::new(b"client.test".to_vec(), || Ok(handle())),
        ));
        assert!(lookup(0x1000).is_some());
        assert!(
            publish(
                0x1000,
                Publication::new(b"client.test".to_vec(), || Err(-22))
            ),
            "the second publication of the same value replaces the first"
        );
        assert_eq!(
            lookup(0x1000).and_then(|publication| publication.parameters().err()),
            Some(-22),
            "the registry holds the newer publication"
        );
        withdraw(0x1000);
        withdraw(0x1000);
        assert!(lookup(0x1000).is_none());
    }

    #[test]
    fn a_looked_up_publication_outlives_the_withdraw() {
        let captured = Arc::new(());
        let weak = Arc::downgrade(&captured);
        let publication = Publication::new(b"client.test".to_vec(), move || {
            let _ = &captured;
            Ok(handle())
        });
        assert!(!publish(0x2000, publication));
        assert_eq!(weak.strong_count(), 1, "the registry holds the snapshot");
        let mount = lookup(0x2000).expect("published");
        withdraw(0x2000);
        assert!(
            lookup(0x2000).is_none(),
            "the handle withdrew its publication"
        );
        assert_eq!(
            weak.strong_count(),
            1,
            "the mount's copy keeps the snapshot alive"
        );
        drop(mount);
        assert_eq!(weak.strong_count(), 0, "the last reference is gone");
        assert!(weak.upgrade().is_none());
    }
}
