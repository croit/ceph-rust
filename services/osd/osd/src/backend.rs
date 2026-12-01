// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Static dispatch of the OSD's stores (adr 0024-zero-cost-lab-backends): [`Osd`](crate::Osd) is generic over a
//! [`Backend`] that names the meta store and the PG store types; everything is monomorphized, no trait objects.
use crate::meta::MetaStore;
use peering::PgStoreOps;
use store::olsm::manifest::KeySpan;
use store::olsm::manual::{ManualCompactStart, ManualCompactStatus};

/// Names the two store types of one OSD flavor.
pub trait Backend {
    type Meta: MetaStore + crate::meta::MetaQueue;
    type Pg: PgStoreOps + opexec::ObjView;
    fn wal_tail_loss_count(_pg: &Self::Pg) -> usize {
        0
    }
    fn wal_tail_loss_entries(_pg: &Self::Pg) -> Vec<store::wal_tail_loss::Entry> {
        Vec::new()
    }
    fn wal_tail_loss_pgs(_pg: &Self::Pg, _id: &str) -> Vec<denc::types::PgT> {
        Vec::new()
    }
    fn wal_tail_loss_origins(_pg: &Self::Pg) -> Vec<store::wal_tail_loss::Origin> {
        Vec::new()
    }
    fn wal_tail_loss_reported(_pg: &Self::Pg, _id: &str) -> bool {
        false
    }
    fn wal_tail_loss_mark_reported(_pg: &Self::Pg, _shard: u32, _id: &str) -> Result<(), String> {
        Ok(())
    }
    fn wal_tail_loss_acknowledge(
        _pg: &Self::Pg,
        _id: &str,
        _size_one: impl Fn(denc::types::SpgT) -> bool,
    ) -> Result<Vec<u64>, String> {
        Ok(Vec::new())
    }
    fn wal_tail_loss_drop_pools(
        _pg: &Self::Pg,
        _gone: impl Fn(denc::types::SpgT) -> bool,
    ) -> Result<(), String> {
        Ok(())
    }
    fn wal_tail_loss_waiting(_pg: &Self::Pg, _token: u64) -> bool {
        false
    }
    /// Update the range-removal policy of every mounted store shard owned by this core.
    fn set_omap_delete_range_threshold(_pg: &Self::Pg, _threshold: u64) {}
    fn set_olsm_debt(_pg: &Self::Pg, _cfg: store::debt::Config) {}
    /// Objects per PG deletion txn before the first bounded step measured its cost, from `osd_target_transaction_size`
    /// (adr 0524 am. 7); a store without a deletion batch of its own ignores it.
    fn set_remove_batch(_pg: &Self::Pg, _objs: usize) {}
    /// The commit-relevant state of this core's store, read when a store commit is reported slow; none by default.
    fn commit_state(_pg: &Self::Pg) -> store::shard::CommitState {
        Default::default()
    }
    fn helpers_configured(_pg: &Self::Pg) -> bool {
        false
    }
    /// Before each store poll: `helpers` = other cores take helper jobs, `credit` = helper cores with room for a job of this core.
    fn compaction_helpers(_pg: &Self::Pg, _helpers: bool, _credit: usize) {}
    fn take_compaction(_pg: &Self::Pg) -> Option<store::shard::HelperJob> {
        None
    }
    fn return_compaction(_pg: &Self::Pg, _job: store::shard::HelperJob, _publish: bool) -> bool {
        false
    }
    fn compaction_activity(_pg: &Self::Pg, _queued: usize, _completed: bool) {}
    fn manual_compaction_engine(_pg: &Self::Pg) -> Option<&'static str> {
        None
    }
    fn start_manual_compaction(
        _pg: &Self::Pg,
        _job_id: u64,
        _spans: &[KeySpan],
    ) -> ManualCompactStart {
        ManualCompactStart::Unsupported
    }
    fn manual_compaction_status(_pg: &Self::Pg) -> Vec<ManualCompactStatus> {
        Vec::new()
    }
}

/// Legacy dev mode: identity/maps in a directory, PGs in RAM (lost on restart). DEV/LAB ONLY.
#[cfg(any(feature = "lab", test))]
#[derive(Debug)]
pub struct LabDir;

#[cfg(any(feature = "lab", test))]
impl Backend for LabDir {
    type Meta = crate::meta::FileMetaStore;
    type Pg = crate::devstore::DevMemStore;
}
