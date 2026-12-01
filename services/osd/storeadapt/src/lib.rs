// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! storeadapt: the NVMe object store (crate `store`, L2) behind the PG machinery's seam,
//! `peering::PgStoreOps` (adr 0008, spec replication.md 1/4/6, peering.md).
//!
//! * One PG = collection `Pg(spg)`; its pgmeta object carries the PG's durable state as omap keys (spec 4.1,
//!   local format, see [`meta`]). Objects of the PG, incl. recovery temp objects, live in the same collection
//!   (temp objects are told apart by their pool, as in hobject order they sort first).
//! * A `StoreTxn` (info + log + missing + object ops) is ONE `store::obj::OTxn` = one atomic WAL record.
//! * [`apply`] maps every `replwire::TxnOp`; unsupported ops fail loudly (`Err`), nothing is applied.
//! * Multi-txn operations run as queued store work (adr 0756 step 4): `RemovePg` (chunked deletion behind a durable
//!   `_remove` marker) and split / merge ([`split`] jobs), one txn in flight, driven by `poll_store`.
//!
//! The adapter is single-threaded (`RefCell`): the owner core drives it. The OSD core queues (`queue_txn`, acks through
//! `poll_store`); `try_submit` waits until durable (mount, tools, tests).

pub mod apply;
pub mod dedup;
pub mod meta;
pub mod migrate;
pub mod reformat;
pub mod scrub;
pub mod snapmap;
pub mod split;
pub mod view;
mod wal_tail_loss;
pub mod wrec;

use denc::errno::{EIO, ENOENT};
use denc::types::{CollT, Eversion, Ghobject, Hobject, SpgT};
use opexec::view::gate_why;
use peering::WriteErr;
use peering::store::{
    MemObj, PersistedPg, PgStoreOps, Queued, ShardSpace, StashCursor, StoreOp, StoreReadError,
    StoreTxn,
};
use replwire::{ObjectInfo, ObjectRecoveryInfo, ObjectRecoveryProgress, PushOp, SnapSet};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use store::Mounting;
use store::dev::{BlockDev, Clock};
use store::obj::{OTxn, ObjError, Store, TOp};

pub use store::obj::ObjError as Error;

pub fn pg_coll(spg: SpgT) -> CollT {
    CollT::Pg(spg)
}
pub fn temp_coll(spg: SpgT) -> CollT {
    CollT::PgTemp(spg)
}
/// pgmeta object of a PG.
pub fn pgmeta(spg: SpgT) -> Ghobject {
    Ghobject::pgmeta(spg.pgid.pool as i64, spg.pgid.seed, spg.shard)
}
pub fn gh(spg: SpgT, h: &Hobject) -> Ghobject {
    Ghobject::new(h.clone(), Ghobject::NO_GEN, spg.shard)
}
/// A user object of the PG: not a temp object, not pgmeta (nor the SnapMapper object), no stash generation.
pub(crate) fn is_user_object(g: &Ghobject) -> bool {
    !g.hobj.is_temp() && !g.is_pgmeta() && g.generation == Ghobject::NO_GEN
}

/// Stock default of `osd_target_transaction_size`: the objects a PG deletion txn removes before the first bounded step
/// measured its own cost (spec peering.md 7.5). The OSD installs the option into [`StoreAdapter::remove_batch`] at start
/// and on every runtime change; this constant is that option's default (and the batch of the synchronous test drivers).
pub const REMOVE_BATCH: usize = 30;

/// EWMA 1/8 of an increasing measurement (`old` = 0 = not measured yet).
fn ewma(old: u64, sample: u64) -> u64 {
    if old == 0 {
        sample
    } else {
        (old * 7 + sample) / 8
    }
}

/// The smallest key strictly greater than `k`: where a listing that resumes after `k` starts, or
/// the exclusive end of a range that ends at `k` inclusive.
pub(crate) fn key_after(mut k: Vec<u8>) -> Vec<u8> {
    k.push(0);
    k
}

/// Store error -> negative errno of the EC shard reads: absent object = -ENOENT, anything else
/// (a missing collection included) = -EIO. (The replicated read view maps differently: view.rs.)
fn errno(e: ObjError) -> i32 {
    if e == ObjError::NoEnt { -ENOENT } else { -EIO }
}

fn peering_meta_growth_failure(
    f: store::shard::MetaGrowthFailure,
) -> peering::store::MetaGrowthFailure {
    peering::store::MetaGrowthFailure {
        sequence: f.sequence,
        reason: match f.reason {
            store::shard::MetaGrowthFailureReason::ImageLimit => "image_limit",
            store::shard::MetaGrowthFailureReason::InsufficientFreeBlocks => {
                "insufficient_free_blocks"
            }
            store::shard::MetaGrowthFailureReason::NoContiguousRun => "no_contiguous_run",
        },
        unix_time_ns: f.unix_time_ns,
        store_poll_time_ns: f.store_poll_time_ns,
        requested_free_pages: f.requested_free_pages,
        free_meta_pages: f.free_meta_pages,
        cell_blocks: f.cell_blocks,
        pages_per_cell: f.pages_per_cell,
        free_data_blocks: f.free_data_blocks,
        held_data_blocks: f.held_data_blocks,
        reserved_data_blocks: f.reserved_data_blocks,
        reserve_data_blocks: f.reserve_data_blocks,
        image_bytes: f.image_bytes,
        image_reserve_bytes: f.image_reserve_bytes,
        deferred_image_bytes: f.deferred_image_bytes,
        image_needed_bytes: f.image_needed_bytes,
        image_limit_bytes: f.image_limit_bytes,
        free_windows: f.free_windows,
    }
}
/// Token of the PG txns applied synchronously (`try_submit`): its own completion, never reported. The OSD's tokens count
/// up from 1.
const SYNC_TOKEN: u64 = u64::MAX;

/// The PGs `txn` of `spg` touches: `spg`, split children, merge sources.
pub(crate) fn pgs_of(spg: SpgT, txn: &StoreTxn) -> Vec<SpgT> {
    let mut v = vec![spg];
    for op in &txn.ops {
        match op {
            StoreOp::SplitOut { children, .. } => v.extend(children.iter().map(|c| c.spg)),
            StoreOp::MergeIn { sources, .. } => v.extend(sources.iter().copied()),
            _ => {}
        }
    }
    v
}

/// Structural shape of a PG txn, from one pass over its ops (`queue_txn`).
#[derive(Clone, Copy, Debug, Default)]
struct TxnKind {
    /// A `CreatePg` op is present.
    create: bool,
    /// A split or merge op is present.
    split_merge: bool,
    tail_complete: bool,
    /// The last op is `RemovePg`; the flag = its pool is gone.
    remove: Option<bool>,
}

impl TxnKind {
    /// A txn that creates its PG (no split / merge / removal): refused for space it waits instead of failing the store.
    fn is_create(self) -> bool {
        self.create && !self.split_merge && self.remove.is_none()
    }
}

/// Classify `txn` in one pass and validate that a `RemovePg` is its last op: it deletes the whole collection, an op
/// after it would be acknowledged but never applied.
fn txn_kind(txn: &StoreTxn) -> Result<TxnKind, ObjError> {
    let mut k = TxnKind::default();
    for (i, o) in txn.ops.iter().enumerate() {
        match o {
            StoreOp::CreatePg => k.create = true,
            StoreOp::WalTailLossComplete => k.tail_complete = true,
            StoreOp::SplitOut { .. } | StoreOp::MergeIn { .. } => k.split_merge = true,
            StoreOp::RemovePg { pool_gone } => {
                if i + 1 != txn.ops.len() {
                    return Err(ObjError::Invalid(format!(
                        "RemovePg with {} ops after it",
                        txn.ops.len() - i - 1
                    )));
                }
                k.remove = Some(*pool_gone);
            }
            _ => {}
        }
    }
    Ok(k)
}

/// `RemovePg` deletes the whole collection: an op after it would be acknowledged but never applied.
fn remove_pg_last(txn: &StoreTxn) -> Result<(), ObjError> {
    txn_kind(txn).map(|_| ())
}

/// A deletion txn queued in the store and not yet durable: store token, PG, objects in it, closes the PG (`step_removals`).
#[derive(Clone, Copy, Debug)]
struct RmFlight {
    tok: u64,
    spg: SpgT,
    objs: u64,
    last: bool,
}
/// Value of the durable REMOVE marker of a PG deletion (pgmeta omap `_remove`).
const MARK_REMOVE: u8 = 1;
/// REMOVE marker of a PG whose pool is gone: its removal steps queue UNREF (doc/spec/dedup-linking.md 8). Any other
/// value (an older build's marker, an empty one) reads as "not gone": that removal queues no UNREF. Safe default: a
/// leaked master reference only costs space, a wrong UNREF would free data a link still uses.
const MARK_POOL_GONE: u8 = 2;
/// Txns waiting for the deletion of their PG (`deferred`). Above this the adapter takes no new input for the PGs whose
/// txns wait (`admission_ready_for`): the producer is throttled and the paced deletion drains the set. Never a
/// fail-stop (adr 0175).
pub const DEFERRED_MAX: usize = 4096;
/// Wire bytes of a client txn below which `check_write` returns at once (cannot reach the store size limits).
const CHECK_MIN_WIRE: usize = 64 << 10;

/// Is the stall report of a blocking PG deletion due? `since`: when the current stretch without progress began, `last`:
/// its previous report (None: none yet), `now`: the caller's clock, `period`: the store's parked-head stall period. A
/// report holds the next one back for one more full period; any progress resets `since`.
fn removal_stall_due(
    since: std::time::Instant,
    last: Option<std::time::Instant>,
    now: std::time::Instant,
    period: std::time::Duration,
) -> bool {
    now.saturating_duration_since(since) >= period
        && last.is_none_or(|l| now.saturating_duration_since(l) >= period)
}

/// The loud line of a blocking PG deletion that waits without progress: the stall period, the PG, the objects left and
/// the deletion txns in flight.
fn removal_stall_line(spg: SpgT, left: u64, flights: usize, period: std::time::Duration) -> String {
    format!(
        "WARNING TIMEOUT pg removal exceeded {}s (pg {spg}, {left} objects left, {flights} batches in flight, still waiting)",
        period.as_secs()
    )
}

/// The txns another user of the shared store (the OSD's meta store, adr 0756 step 5) queued with its own tokens: the
/// adapter reaps every ack of the store, moves theirs to `acked` and fails on a refused one (a meta write is never
/// retried; the OSD stops).
#[derive(Debug, Default)]
pub struct Foreign {
    /// Tokens queued and not yet durable.
    pub inflight: RefCell<BTreeSet<u64>>,
    /// Tokens that became durable, in completion order, until their owner takes them.
    pub acked: RefCell<Vec<u64>>,
}

pub struct StoreAdapter<D: BlockDev, C: Clock> {
    tail_loss: RefCell<store::wal_tail_loss::Snapshot>,
    tail_changes: RefCell<BTreeMap<u64, Vec<store::wal_tail_loss::Change>>>,
    /// Shared with the OSD's meta store (same device; single owner thread, never borrowed re-entrantly).
    st: Rc<RefCell<Store<D, C>>>,
    /// Dropped executor owners hand cleanup to the adapter, avoiding a reentrant store borrow during Drop.
    read_releases: Rc<RefCell<Vec<(u64, u64)>>>,
    /// Mutations addressed to a PG that does not exist: dropped (like `MemStore`) and failing the store (review
    /// 2026-11-03 #10).
    pub orphan_writes: Rc<Cell<u64>>,
    /// Operator-visible notes (slow or large structural operations), drained by the OSD.
    pub notes: RefCell<Vec<String>>,
    /// Scratch of `take_wake_set`, kept: a stack `Toks` is zero-filled (258 B memset) on every poll spin.
    wake_toks: store::toks::Toks<32>,
    /// Objects moved / copied and bytes copied by split and merge since mount.
    pub sm_moved: Cell<u64>,
    pub sm_copied: Cell<u64>,
    pub sm_copied_bytes: Cell<u64>,
    /// Objects deleted per txn by a PG deletion (`step_removals`).
    pub remove_batch: Cell<usize>,
    /// Current slice size: `remove_batch` halved on every NoSpace / TooLarge of a deletion txn (down to 1), doubled back
    /// on success.
    remove_cur: Cell<usize>,
    /// The deletion txn queued in the store and not yet durable (`step_removals`).
    rm_flight: Cell<Option<RmFlight>>,
    /// Residency lease of a refused deletion step (adr 0756 form R) and its PG: opened at the step's first refusal,
    /// released when its plan succeeds, so cache churn cannot refuse a deletion forever.
    rm_lease: Cell<Option<(SpgT, u64)>>,
    /// Deletion steps refused for a cold page or a parked txn of the collection (run again under `rm_lease`).
    pub rm_refused: Cell<u64>,
    /// Split / merge step runs (`split::Job`): a refused step runs again only after store progress, not at every poll.
    pub job_runs: Cell<u64>,
    /// Learned CPU ns a deletion step spends before it stages its first object: the collection lookups and the listing
    /// that finds the batch ([`Self::batch_fit`] keeps that fixed cost out of the per-object part).
    rm_fixed_ns: Cell<u64>,
    /// Learned CPU ns per object a deletion step stages (0 = not measured yet).
    rm_ns_per_obj: Cell<u64>,
    /// ns the last successful plan spent finding its batch (`rm_fixed_ns` sample).
    rm_list_ns: Cell<u64>,
    /// Where the next deletion step of a PG resumes its listing: the last object a durable batch removed.
    rm_cursor: RefCell<Option<(SpgT, CollT, Ghobject)>>,
    /// Last object of the deletion batch being queued (`rm_cursor` on its durability: a refused batch removes nothing).
    rm_plan_end: RefCell<Option<(SpgT, CollT, Ghobject)>>,
    /// The object each PG's "pg removal blocked" line named: a blocking object warns once, not at every store progress
    /// (one entry per PG, so another PG finishing does not re-arm it).
    rm_blocked: RefCell<BTreeMap<SpgT, Ghobject>>,
    /// Store progress when a queued removal's one-object step was refused for space: the stalled PGs are eligible again
    /// once it differs (form Q, no timer).
    rm_wait: Cell<Option<store::obj::Progress>>,
    /// PGs whose one-object deletion step was refused for space: `step_removals` serves the other queued removals first
    /// and retries these once the store moved.
    rm_stalled: RefCell<BTreeSet<SpgT>>,
    /// PGs whose one-object deletion step cannot fit the shard's txn page budget (TooLarge, OQ 283). Store progress
    /// cannot change that: the collection takes no writes while it is being deleted and its own steps skip it, so the
    /// set is released only by an OSD restart (it is in memory).
    rm_too_large: RefCell<BTreeSet<SpgT>>,
    /// PG deletion step ns since the last store poll: background work like the store's own (`PgStoreOps::bg_ns`).
    rm_step_ns: Cell<u64>,
    /// Scratch of `poll_store` (durable tokens of one poll), kept for its capacity.
    acked_scratch: RefCell<Vec<u64>>,
    /// TEST ONLY (feature `test-knobs`): deletion txns of at least this many objects fail with NoSpace (0 = off).
    #[cfg(feature = "test-knobs")]
    pub remove_nospace_from: Cell<usize>,
    /// TEST ONLY (feature `test-knobs`): deletion txns of at least this many objects fail with TooLarge (0 = off).
    #[cfg(feature = "test-knobs")]
    pub remove_toolarge_from: Cell<usize>,
    /// TEST ONLY (feature `test-knobs`): "pg removal blocked" lines printed (one per PG and object).
    #[cfg(feature = "test-knobs")]
    pub rm_blocked_warned: Cell<u64>,
    /// TEST ONLY (feature `test-knobs`): deletion steps run (`queue_removal` calls) since mount.
    #[cfg(feature = "test-knobs")]
    pub rm_steps: Cell<u64>,
    /// TEST ONLY (feature `test-knobs`): `(fixed ns, ns per object)` charged to a deletion step instead of the measured
    /// wall clock, so a test pins the batch the cost model yields.
    #[cfg(feature = "test-knobs")]
    pub remove_cost_ns: Cell<Option<(u64, u64)>>,
    /// TEST ONLY (feature `test-knobs`): objects deletion steps listed (a step resumes after its last object).
    #[cfg(feature = "test-knobs")]
    pub rm_listed: Cell<u64>,
    /// TEST ONLY (feature `test-knobs`): `admission_ready_for` is false for PGs of this physical shard (a congested shard).
    #[cfg(feature = "test-knobs")]
    pub deny_admission_shard: Cell<Option<u32>>,
    /// TEST ONLY (feature `test-knobs`): `apply_room` is false for PGs of this physical shard (a shard at its system floor).
    #[cfg(feature = "test-knobs")]
    pub deny_room_shard: Cell<Option<u32>>,
    /// TEST ONLY: key/value bytes materialized by EC omap source scans, before reply budgeting.
    #[cfg(feature = "test-knobs")]
    pub ec_omap_scan_bytes: Cell<u64>,
    /// TEST ONLY (feature `test-knobs`): one migration import refusal with NoSpace after this many more applied batches
    /// (one-shot; a destination that runs out of room in the middle of a copy).
    #[cfg(feature = "test-knobs")]
    pub import_nospace_after: Cell<Option<u32>>,
    /// TEST ONLY (feature `test-knobs`): this many more held-instance listing batches (adr 0756 step 13) answer
    /// [`peering::store::MigError::Later`], as a listing that needs store loads does.
    #[cfg(feature = "test-knobs")]
    pub mig_pgs_waits: Cell<u32>,
    /// PGs whose deletion is in progress (durable REMOVE marker set), worked off in slices by `step_removals`: deleting a PG
    /// of 100k+ objects in one go blocked the core for seconds (heartbeats missed, OSD marked down; found by the RGW e2e).
    removing: RefCell<std::collections::VecDeque<SpgT>>,
    /// Placements of PGs whose old copy is still being deleted here: their deletion txns keep routing to the shard that
    /// holds the collection (the store resolves a collection's shard from its placement), the new placement - a migrated
    /// PG's destination shard, which this core does not mount - is applied when the deletion finished (`place`).
    pending_place: RefCell<BTreeMap<denc::types::PgT, u32>>,
    /// Queued removals of PGs whose pool is gone (marker [`MARK_POOL_GONE`]): their steps queue UNREF.
    pool_gone: RefCell<std::collections::BTreeSet<SpgT>>,
    /// Migration headroom held for PGs moving into this store (adr 0031 am. 4): `pgid -> (device shard, bytes left)`.
    mig_holds: RefCell<BTreeMap<denc::types::PgT, (u32, u64)>>,
    /// Txns of PGs that wait for a queued deletion (a re-create or a split / merge over a PG still being deleted, a
    /// `CreatePg` over a `leftover`) or for a split / merge holding one of their PGs (`jobs`): kept in order and applied
    /// by `apply_deferred` once the deletion or the job is done. `queue_txn` answers `Pending`;
    /// `poll_store` reports the token only once that apply is durable (adr 0008). Unlike a parked txn it is not visible
    /// before; nothing reads such a PG (OQ 127): every later txn of it or of its split children waits behind it
    /// (`behind_deferred`), its activation too, so the PG neither goes active nor acks its activation and its primary
    /// stays inactive. Peering reads (`read_oi`, listings, stats) see an empty PG, never the old one.
    deferred: RefCell<std::collections::VecDeque<(SpgT, StoreTxn, u64)>>,
    /// The PGs whose txns wait in `deferred` (its own, split children, merge sources): O(log n) membership on the
    /// `queue_txn` hot path, and above `DEFERRED_MAX` exactly these PGs take no new input (`admission_ready_for`).
    deferred_pgs: RefCell<BTreeSet<SpgT>>,
    /// Per-pool inline compression settings (adr 0059 am. 1), set from the osdmap pool options; absent = mode none.
    pool_comp: RefCell<BTreeMap<u64, store::compress::PoolComp>>,
    /// Per-pool deep-scrub reformat engines (adr 0593-dedup-deep-scrub-reformat); absent = none.
    pool_reformat: RefCell<BTreeMap<u64, reformat::Engines>>,
    /// Pools whose engines this adapter has been given (the first push of a pool reconciles its tracking, `track_pool`).
    pool_seen: RefCell<std::collections::BTreeSet<u64>>,
    /// Dedup tier pools (doc/spec/dedup-linking.md 9): a deep scrub checks the masters of these pools.
    dedup_tiers: RefCell<std::collections::BTreeSet<u64>>,
    rf_stats: reformat::ReformatCounters,
    /// Compression estimates of the recompress engine.
    rf_codec: RefCell<store::compress::SoftCodec>,
    /// Dedup info collection (adr 0593-dedup-deep-scrub-reformat): all-zero objects recorded too, PGs whose next scrub
    /// maps are the primary's own (`scrub_role`), counters.
    dd_zero: Cell<bool>,
    /// Deep scrub data read size in bytes and omap keys per page (`PgStoreOps::set_deep_scrub_reads`).
    scrub_stride: Cell<u64>,
    scrub_keys: Cell<usize>,
    /// Smallest object size dedup info collection records (`flashstore_dedup_min_object_size`).
    dd_min: Cell<u64>,
    scrub_primary: RefCell<std::collections::BTreeSet<SpgT>>,
    dd_stats: dedup::DedupCounters,
    /// Deferred write-time dedup records (wrec.rs).
    wrec: wrec::Wrec,
    /// Queued `bluestore dedup clear` runs (adr 0756 step 10, form Q): caller token -> its state; store token -> caller
    /// token of each del-range txn in flight; finished runs not taken by `dedup_clear_poll` yet.
    dd_clear: RefCell<BTreeMap<u64, dedup::DedupClear>>,
    dd_clear_tok: RefCell<BTreeMap<u64, u64>>,
    dd_clear_done: RefCell<std::collections::VecDeque<(u64, Result<(), String>)>>,
    dd_next: Cell<u64>,
    /// EC source fingerprint state per PG (doc/spec/dedup-collection.md 12.3).
    ecfp: RefCell<BTreeMap<SpgT, dedup::EcFpPg>>,
    /// Store-local record deletions awaiting durability, by store token (source RESOLVE fences).
    dd_fences: RefCell<BTreeMap<u64, (SpgT, Vec<u8>)>>,
    /// Deferred txns applied that were durable at once: reported by the next `poll_store`.
    deferred_done: RefCell<Vec<(SpgT, u64)>>,
    /// PG deletions finished since mount, and the count of finished deletions and jobs `apply_deferred` last ran at (it
    /// only has work after one of them).
    removals_done: Cell<u64>,
    deferred_at: Cell<u64>,
    /// A `CreatePg` txn refused for space waits in `deferred` with no deletion or job to wait for: the store's progress
    /// fingerprint at the refusal. `apply_deferred` retries once it differs (form Q, no timer); `None` = no such wait.
    space_wait: Cell<Option<store::obj::Progress>>,
    /// The loud NoSpace line of the current space wait was printed (re-armed once the wait is over).
    space_warned: Cell<bool>,
    /// Structural txns (`CreatePg`) refused for space and deferred since mount.
    pub space_deferred: Cell<u64>,
    /// The `CreatePg` txns in flight by store token: a refusal while staging (`poll`) re-queues them, never fail-stops.
    create_txns: RefCell<HashMap<u64, StoreTxn, foldhash::fast::RandomState>>,
    /// `CreatePg` txns acknowledged since mount: `apply_deferred` unblocks on it (the txns held behind a create apply
    /// once it is durable).
    creates_done: Cell<u64>,
    /// Splits and merges queued as store work (adr 0756 step 4), worked off in order one step at a time
    /// (`drive_jobs`), and the number finished since mount.
    jobs: RefCell<std::collections::VecDeque<split::Job>>,
    jobs_done: Cell<u64>,
    /// PG collections without complete PG state that no job holds: the leftover of an interrupted copy (`_mig_in`
    /// without `_mig_done`) or split. Booked at mount (`resume_removals`) and by the first batch of an import; a
    /// `CreatePg` over one deletes it first (`queue_txn`), so does a new import (`drive_import`).
    leftover: RefCell<BTreeSet<SpgT>>,
    /// Migration imports into this store by PG instance (adr 0756 step 7, `migrate::ImportQ`), the store token ->
    /// (instance, caller token, last batch) of each batch in flight, and the outcomes not taken by `mig_poll` yet.
    imports: RefCell<BTreeMap<SpgT, migrate::ImportQ>>,
    import_toks: RefCell<BTreeMap<u64, (SpgT, u64, bool)>>,
    #[expect(clippy::type_complexity)]
    imported: RefCell<Vec<(SpgT, u64, Result<(), peering::store::MigImportError>)>>,
    /// Store token -> PG of the `_remove` markers queued without a caller token (`remove_pg_async`).
    markers: RefCell<BTreeMap<u64, SpgT>>,
    /// Store token -> PG of the `_remove` markers queued and not yet durable: a repeated `RemovePg` completes only
    /// with its marker, never on queue membership alone (adr 0008).
    marker_tok: RefCell<BTreeMap<u64, SpgT>>,
    /// Caller tokens that wait for the durability of a marker (store token), acked with it in order.
    marker_wait: RefCell<BTreeMap<u64, Vec<(SpgT, u64)>>>,
    /// Objects deleted by PG deletions since mount; `est_total` = objects the queued PGs held when queued (since the queue was last
    /// empty, `est_base` = `removed_objs` then): `left = est_total - (removed_objs - est_base)`, an estimate (writes meanwhile).
    removed_objs: Cell<u64>,
    est_total: Cell<u64>,
    est_base: Cell<u64>,
    /// Sticky local failure (EIO / ENOSPC / dead device on commit or read): the OSD must stop and exit.
    failed: RefCell<Option<String>>,
    /// The store error of `failed` and of the last refused txn, for the synchronous callers (`run_blocking`).
    fail_err: RefCell<Option<ObjError>>,
    rejected_err: RefCell<Option<ObjError>>,
    /// Store token -> (pg, caller token) of txns queued but not yet durable.
    inflight: RefCell<HashMap<u64, (SpgT, u64), foldhash::fast::RandomState>>,
    /// The meta store's txns on the shared store ([`Foreign`]).
    foreign: Rc<Foreign>,
    /// TEST ONLY: token-specific staging errors, never durability acknowledgements (production logs and classifies
    /// them; nothing drains this list).
    #[cfg(feature = "test-knobs")]
    pub queue_errors: RefCell<Vec<(SpgT, u64, ObjError)>>,
    next_tok: Cell<u64>,
    /// Adaptive cold-page probe per physical shard (`PgStoreOps::probe_cold_for`): page loads seen at the last call, and
    /// the number of further probes the last load pays for.
    cold_shards: Vec<(Cell<u64>, Cell<u32>)>,
    /// The store carries `FEAT_LAZY_PGINFO` (read once at construction = the mounted superblock): client writes may leave
    /// `_info` / `_loghead` behind the log (`PgStoreOps::lazy_info`).
    lazy_info: bool,
    /// Malformed transactions rejected through the infallible `submit` / `queue` paths.
    pub rejected: Cell<u64>,
    pub last_rejected: RefCell<Option<String>>,
    /// `check_write` calls that needed the full decode + staging (big txns only; ordinary writes must stay at 0).
    pub slow_checks: Cell<u64>,
    /// `check_write` calls refused with `WriteErr::Blocked` (a metadata page of the check was loading, or the PG's
    /// shard has parked transactions).
    pub check_blocks: Cell<u64>,
    /// Store probes (`warm*`) refused, per `opexec::view::gate_why` store code (`ADMISSION..=DATA`; the write check's
    /// codes are named through `refusal` only and are not counted), and the code of the last refusal since
    /// `ov_cause_begin` (`ObjView::ov_refusal`). Diagnostics: perf `probe_refused_*`, op trace.
    probe_refused: [Cell<u64>; 8],
    refusal: Cell<u8>,
    /// `bluestore_log_scrub_op_age` in ns (0 = off): a scrub store op at or above this age counts as slow.
    scrub_op_age_ns: Cell<u64>,
    /// Slow scrub store ops since the last [`Self::take_slow_scrub_ops`] and the worst age among them, ns.
    slow_scrub_ops: Cell<u64>,
    slow_scrub_worst_ns: Cell<u64>,
    /// Parked deep-scrub data/omap digest, one slot per PG (`scrub`): PGs of this core scrub
    /// concurrently (own chunks, replica chunks), a shared slot made each one restart the other's object forever.
    scrub_park: RefCell<BTreeMap<SpgT, scrub::OmapPark>>,
}

impl<D: BlockDev, C: Clock> std::fmt::Debug for StoreAdapter<D, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StoreAdapter")
    }
}

impl<D: BlockDev, C: Clock> StoreAdapter<D, C> {
    /// Start an asynchronous native omap compaction on the shards this adapter owns.
    pub fn start_manual_compaction(
        &self,
        job_id: u64,
        spans: &[store::olsm::manifest::KeySpan],
    ) -> store::olsm::manual::ManualCompactStart {
        self.st.borrow_mut().start_manual_compaction(job_id, spans)
    }

    /// Latest native omap compaction status of the shards this adapter owns.
    pub fn manual_compaction_status(&self) -> Vec<store::olsm::manual::ManualCompactStatus> {
        self.st.borrow().manual_compaction_status()
    }

    /// A store probe refused for `why` (an `opexec::view::gate_why` store code): count it and remember it for
    /// `ObjView::ov_refusal`. Always false (the probe's result).
    fn refused(&self, why: u8) -> bool {
        let c = &self.probe_refused[why as usize];
        c.set(c.get() + 1);
        self.refusal.set(why);
        false
    }

    /// The last refusal since `ov_cause_begin` reset it (`ObjView::ov_refusal`).
    pub(crate) fn refusal(&self) -> &Cell<u8> {
        &self.refusal
    }

    /// The next adapter-local id: a store-token stand-in for internal txns, and the scrub media-read session id.
    fn take_tok(&self) -> u64 {
        let t = self.next_tok.get();
        self.next_tok.set(t + 1);
        t
    }

    /// Admission gate plus one non-blocking store probe: `true` = the operation may proceed now. A refused probe is
    /// counted for `why` and remembered for `ObjView::ov_refusal`; a store error counts as ready (the operation itself
    /// then reports it).
    fn warm_probe(
        &self,
        spg: SpgT,
        why: u8,
        probe: impl FnOnce(&mut Store<D, C>) -> Result<bool, ObjError>,
    ) -> bool {
        if !self.admission_ready_for(spg) {
            return self.refused(gate_why::ADMISSION);
        }
        probe(&mut self.st.borrow_mut()).unwrap_or(true) || self.refused(why)
    }

    pub fn new(st: Store<D, C>) -> Self {
        Self::from_shared(Rc::new(RefCell::new(st)))
    }
    /// The txn's compression: the pool's mode resolved against the alloc hints its ops carried.
    fn set_comp(&self, spg: SpgT, hints: u32, t: &mut OTxn<'_>) {
        if let Some(p) = self.pool_comp.borrow().get(&spg.pgid.pool) {
            t.comp = p.resolve(hints);
        }
    }
    /// Set (or clear with `None`) the compression settings of `pool`; takes effect for the next txn.
    pub fn set_pool_comp(&self, pool: u64, c: Option<store::compress::PoolComp>) {
        // the idle recompaction compresses plain ranges as a write without client hints would (adr 0533)
        self.st
            .borrow_mut()
            .set_pool_comp(pool, c.as_ref().and_then(|p| p.resolve(0)));
        let mut m = self.pool_comp.borrow_mut();
        match c {
            Some(c) => m.insert(pool, c),
            None => m.remove(&pool),
        };
    }
    /// Adapter over a store that other users (the OSD meta store) share.
    pub fn from_shared(st: Rc<RefCell<Store<D, C>>>) -> Self {
        let lazy_info = st.borrow().features() & store::layout::FEAT_LAZY_PGINFO != 0;
        let cold_shards = (0..st.borrow().nshards())
            .map(|_| (Cell::new(0), Cell::new(0)))
            .collect();
        let tail_loss = RefCell::new(st.borrow_mut().take_wal_tail_loss());
        StoreAdapter {
            tail_loss,
            tail_changes: RefCell::default(),
            lazy_info,
            read_releases: Rc::default(),
            st,
            orphan_writes: Rc::new(Cell::new(0)),
            notes: RefCell::new(Vec::new()),
            wake_toks: store::toks::Toks::new(),
            sm_moved: Cell::new(0),
            sm_copied: Cell::new(0),
            sm_copied_bytes: Cell::new(0),
            remove_batch: Cell::new(REMOVE_BATCH),
            remove_cur: Cell::new(usize::MAX),
            rm_flight: Cell::new(None),
            rm_lease: Cell::new(None),
            rm_refused: Cell::new(0),
            job_runs: Cell::new(0),
            rm_ns_per_obj: Cell::new(0),
            rm_fixed_ns: Cell::new(0),
            rm_list_ns: Cell::new(0),
            rm_cursor: RefCell::new(None),
            rm_plan_end: RefCell::new(None),
            rm_blocked: RefCell::new(BTreeMap::new()),
            rm_wait: Cell::new(None),
            rm_stalled: RefCell::new(Default::default()),
            rm_too_large: RefCell::new(Default::default()),
            rm_step_ns: Cell::new(0),
            acked_scratch: RefCell::new(Vec::new()),
            #[cfg(feature = "test-knobs")]
            remove_nospace_from: Cell::new(0),
            #[cfg(feature = "test-knobs")]
            remove_toolarge_from: Cell::new(0),
            #[cfg(feature = "test-knobs")]
            rm_blocked_warned: Cell::new(0),
            #[cfg(feature = "test-knobs")]
            rm_steps: Cell::new(0),
            #[cfg(feature = "test-knobs")]
            remove_cost_ns: Cell::new(None),
            #[cfg(feature = "test-knobs")]
            rm_listed: Cell::new(0),
            #[cfg(feature = "test-knobs")]
            deny_admission_shard: Cell::new(None),
            #[cfg(feature = "test-knobs")]
            deny_room_shard: Cell::new(None),
            #[cfg(feature = "test-knobs")]
            ec_omap_scan_bytes: Cell::new(0),
            #[cfg(feature = "test-knobs")]
            import_nospace_after: Cell::new(None),
            #[cfg(feature = "test-knobs")]
            mig_pgs_waits: Cell::new(0),
            removing: RefCell::new(Default::default()),
            pending_place: RefCell::new(BTreeMap::new()),
            pool_gone: RefCell::new(Default::default()),
            mig_holds: RefCell::new(BTreeMap::new()),
            deferred: RefCell::new(Default::default()),
            deferred_pgs: RefCell::new(Default::default()),
            pool_comp: RefCell::new(BTreeMap::new()),
            pool_reformat: RefCell::new(BTreeMap::new()),
            pool_seen: RefCell::new(Default::default()),
            dedup_tiers: RefCell::new(std::collections::BTreeSet::new()),
            rf_stats: Default::default(),
            rf_codec: RefCell::new(Default::default()),
            dd_zero: Cell::new(false),
            scrub_stride: Cell::new(scrub::DEFAULT_STRIDE),
            scrub_keys: Cell::new(scrub::DEFAULT_KEYS),
            dd_min: Cell::new(dedup::DEDUP_MIN_OBJECT_DEFAULT),
            scrub_primary: RefCell::new(Default::default()),
            dd_stats: Default::default(),
            wrec: Default::default(),
            dd_clear: Default::default(),
            dd_clear_tok: Default::default(),
            dd_clear_done: Default::default(),
            dd_next: Cell::new(0),
            ecfp: Default::default(),
            dd_fences: Default::default(),
            deferred_done: RefCell::new(Vec::new()),
            removals_done: Cell::new(0),
            removed_objs: Cell::new(0),
            est_total: Cell::new(0),
            est_base: Cell::new(0),
            deferred_at: Cell::new(0),
            space_wait: Cell::new(None),
            space_warned: Cell::new(false),
            space_deferred: Cell::new(0),
            create_txns: RefCell::new(HashMap::default()),
            creates_done: Cell::new(0),
            jobs: RefCell::new(Default::default()),
            jobs_done: Cell::new(0),
            leftover: RefCell::new(BTreeSet::new()),
            imports: RefCell::new(BTreeMap::new()),
            import_toks: RefCell::new(BTreeMap::new()),
            imported: RefCell::new(Vec::new()),
            markers: RefCell::new(BTreeMap::new()),
            marker_tok: RefCell::new(BTreeMap::new()),
            marker_wait: RefCell::new(BTreeMap::new()),
            failed: RefCell::new(None),
            fail_err: RefCell::new(None),
            rejected_err: RefCell::new(None),
            inflight: RefCell::new(HashMap::default()),
            foreign: Rc::default(),
            #[cfg(feature = "test-knobs")]
            queue_errors: RefCell::new(Vec::new()),
            next_tok: Cell::new(1),
            cold_shards,
            rejected: Cell::new(0),
            last_rejected: RefCell::new(None),
            slow_checks: Cell::new(0),
            check_blocks: Cell::new(0),
            probe_refused: Default::default(),
            refusal: Cell::new(gate_why::STORE),
            scrub_op_age_ns: Cell::new(0),
            slow_scrub_ops: Cell::new(0),
            slow_scrub_worst_ns: Cell::new(0),
            scrub_park: RefCell::new(Default::default()),
        }
    }
    /// `bluestore_log_scrub_op_age` (ns, 0 = off): scrub store ops (`scrub_slice`) at or above this age are counted as
    /// slow (`bluestore_slow_scrub_ops_warn_threshold` is the OSD-side alert threshold). One `Cell` write, read once
    /// per scrub slice: the client path never sees it.
    pub fn set_scrub_op_age(&self, ns: u64) {
        self.scrub_op_age_ns.set(ns);
    }

    /// The core loop's clock for the pass that starts now: the store's devices stamp this pass's commands with it
    /// (`Store::note_pass`). Called after every idle wait, before the op path submits.
    pub fn note_pass(&self, now: u64) {
        self.st.borrow_mut().note_pass(now);
    }

    /// `flashstore_slow_io_ms` (0 = off, adr 0785): device commands at or above this latency are slow. Runtime option:
    /// every store completion compares against it.
    pub fn set_slow_io_ms(&self, ms: u64) {
        self.st.borrow_mut().set_slow_io_ms(ms);
    }

    /// This core's store has headroom for background work that adds to its deferred work (adr 0524 am. 8). A store
    /// borrowed elsewhere reads as not calm (the caller then keeps the scheduled pace).
    pub fn bg_calm(&self) -> bool {
        self.st.try_borrow().is_ok_and(|s| s.bg_calm())
    }

    /// Slow device commands of this core's store since the last call and the worst latency seen: `(count, ns)`. Drained
    /// once per store poll by the OSD's `FLASHSTORE_SLOW_IO` alert path.
    pub fn take_slow_io(&self) -> (u64, u64) {
        self.st.borrow_mut().take_slow_io()
    }

    /// Slow scrub store ops since the last call: `(count, worst age ns)`. Drained by the OSD's per-poll slow-op path.
    pub fn take_slow_scrub_ops(&self) -> (u64, u64) {
        let n = self.slow_scrub_ops.replace(0);
        let worst = self.slow_scrub_worst_ns.replace(0);
        (n, worst)
    }

    /// One scrub store op of `age_ns` finished: count it if it is at or above the configured age.
    fn note_scrub_op(&self, age_ns: u64) {
        if scrub::is_slow_scrub_op(self.scrub_op_age_ns.get(), age_ns) {
            self.slow_scrub_ops.set(self.slow_scrub_ops.get() + 1);
            self.slow_scrub_worst_ns
                .set(self.slow_scrub_worst_ns.get().max(age_ns));
        }
    }

    /// The shared store handle.
    pub fn shared(&self) -> Rc<RefCell<Store<D, C>>> {
        self.st.clone()
    }
    /// Unwrap the store (fails if the handle is still shared).
    pub fn into_inner(self) -> Store<D, C> {
        self.release_read_sessions();
        match Rc::try_unwrap(self.st) {
            Ok(c) => c.into_inner(),
            Err(_) => panic!("store handle still shared"),
        }
    }
    /// Access to the underlying store (statfs, checkpoint, scrub, tests).
    pub fn with_store<R>(&self, f: impl FnOnce(&mut Store<D, C>) -> R) -> R {
        self.release_read_sessions();
        f(&mut self.st.borrow_mut())
    }

    /// Pure read: no read-session cleanup, `None` while the store is borrowed.
    pub fn try_with_store<R>(&self, f: impl FnOnce(&Store<D, C>) -> R) -> Option<R> {
        self.st.try_borrow().ok().map(|s| f(&s))
    }

    fn release_read_sessions(&self) {
        if self.read_releases.borrow().is_empty() {
            return;
        }
        let mut st = self.st.borrow_mut();
        for key in self.read_releases.borrow_mut().drain(..) {
            st.read_session_release(key);
        }
    }

    /// Clean shutdown (review M2): make everything durable in the store's checkpoint so the next mount replays nothing
    /// (a replay re-dirties every logged page and its first checkpoint freezes them all). Blocking: tools and tests
    /// hold the [`Mounting`] token; the event loop asks [`PgStoreOps::request_exit_checkpoint`] instead (adr 0756 step
    /// 12). `Err` = the reason it could not (logged; the next mount replays as after a crash).
    pub fn checkpoint_on_exit(&self, _mount: &Mounting) -> Result<(), String> {
        if let Some(f) = self.failure() {
            return Err(format!("store failed: {f}"));
        }
        self.st
            .borrow_mut()
            .checkpoint(_mount)
            .map_err(|e| e.to_string())
    }

    /// Blocking commit (mount, tools, tests): [`Mounting`] proves the caller may block (adr 0756 Decision 8).
    fn commit(&self, _mount: &Mounting, t: &OTxn) -> Result<(), ObjError> {
        self.st.borrow_mut().commit(_mount, t)
    }

    /// Is `e` a property of the transaction (remote input) rather than of the local store?
    pub fn is_input_error(e: &ObjError) -> bool {
        !matches!(e, ObjError::Eio(_) | ObjError::NoSpace | ObjError::Store(_))
    }

    /// Record a local failure (sticky) and return it as `Queued::Failed`.
    fn fail(&self, what: &str, e: &ObjError) -> Queued {
        let m = format!("{what}: {e}");
        let mut f = self.failed.borrow_mut();
        if f.is_none() {
            *f = Some(m.clone());
            *self.fail_err.borrow_mut() = Some(e.clone());
        }
        Queued::Failed(m)
    }

    fn classify(&self, what: &str, e: ObjError) -> Queued {
        if Self::is_input_error(&e) {
            self.rejected.set(self.rejected.get() + 1);
            let m = format!("{what}: {e}");
            *self.last_rejected.borrow_mut() = Some(m.clone());
            *self.rejected_err.borrow_mut() = Some(e);
            Queued::Rejected(m)
        } else {
            self.fail(what, &e)
        }
    }

    /// Asynchronous apply: parked input fences reads until applied; durability arrives through `poll_store`.
    /// Immediate input errors are Rejected; a deferred error reports its token and fail-stops (ADR 0066). Never blocks:
    /// PG create, remove, split and merge are queued store work too (adr 0756 step 4), and logged input is never refused
    /// for a full shard FIFO (admission closes before it, OQ 207).
    pub fn queue_txn(&self, spg: SpgT, txn: &StoreTxn, token: u64) -> Queued {
        let _s = wprof::span(wprof::S::Translate);
        if let Some(m) = self.failed.borrow().clone() {
            return Queued::Failed(m);
        }
        let kind = match txn_kind(txn) {
            Ok(k) => k,
            Err(e) => return self.classify(&format!("pg {spg}"), e),
        };
        if !self.deferred.borrow().is_empty() && self.touches_deferred(spg, txn) {
            // a PG of it (its own, a split child, a merge source) waits for its old copy's deletion or for a job: keep
            // this txn behind those in order. The PG it belongs to takes no new input while its txns wait
            // (`admission_ready_for`), and the deletion or job finishes - never a fail-stop (adr 0175).
            return self.defer(spg, txn, token);
        }
        if !self.create_txns.borrow().is_empty() && self.create_pending(spg, txn) {
            // a PG of it has a `CreatePg` queued and not yet durable: the store drops only the failing head of a shard
            // FIFO and keeps the txns behind it, so a txn queued now would be staged against a collection the refused
            // create never made (orphan write). Keep it behind the create in order; the create's ack replays it.
            return self.defer(spg, txn, token);
        }
        if kind.create || kind.split_merge {
            // A PG it brings (back) into existence under the same collection (`CreatePg` of `spg`, split children, merge
            // sources and target) whose deletion is queued: in the doomed collection (old pgmeta + REMOVE marker) the
            // deletion or the next start would delete acked data, a merge would resurrect the deleted source's objects.
            // The txn waits for the deletion, which runs unpaced meanwhile (`hurry_removals`).
            let mut wait = pgs_of(spg, txn).into_iter().any(|p| self.removal_queued(p));
            if kind.create && !self.job_holds(spg) && self.leftover.borrow().contains(&spg) {
                // A collection without complete PG state (`leftover`): a split redo or a new instance would adopt its
                // objects and markers, the PG would not load at the next start and its acknowledged writes would be
                // garbage-collected. Delete it first, exactly like a copy importing over it (migrate.rs).
                if let Err(e) = self.remove_pg_async(spg, false) {
                    return self.classify(&format!("pg {spg}"), e);
                }
                wait = true;
            }
            if wait {
                return self.defer(spg, txn, token);
            }
        }
        if !self.jobs.borrow().is_empty() && pgs_of(spg, txn).into_iter().any(|p| self.job_holds(p))
        {
            // a split or merge holds a PG of it: its txns follow the job in order (`apply_deferred`)
            return self.defer(spg, txn, token);
        }
        if kind.split_merge {
            let job = self.new_job(spg, txn, Some(token));
            self.jobs.borrow_mut().push_back(job);
            return Queued::Pending;
        }
        if let Some(pool_gone) = kind.remove {
            // the ops before it go with the PG
            return match self.queue_remove_pg(spg, token, pool_gone) {
                Ok(q) => q,
                Err(e) => self.classify(&format!("pg {spg}"), e),
            };
        }
        let tok = self.take_tok();
        let tail = if kind.tail_complete {
            self.tail_entries(spg)
        } else {
            Vec::new()
        };
        let make = || {
            Box::new(QueuedInput {
                spg,
                tail: (!tail.is_empty()).then(|| tail.clone().into_boxed_slice()),
                txn: txn.clone(),
                hidden: self.removal_queued(spg),
                comp: self.pool_comp.borrow().get(&spg.pgid.pool).cloned(),
                orphans: self.orphan_writes.clone(),
            }) as Box<dyn store::obj::QueueBuilder<D, C>>
        };
        let queued = self.queue_store(spg, txn, tok, &make, &tail);
        if matches!(queued, Ok(true)) && !tail.is_empty() {
            self.tail_changes.borrow_mut().insert(
                tok,
                tail.into_iter()
                    .map(store::wal_tail_loss::Change::Delete)
                    .collect(),
            );
        }
        match queued {
            Ok(true) => {
                self.inflight.borrow_mut().insert(tok, (spg, token));
                if kind.is_create() {
                    self.create_txns.borrow_mut().insert(tok, txn.clone());
                }
                Queued::Pending
            }
            Ok(false) => Queued::Durable,
            Err(ObjError::NoSpace) if kind.is_create() => self.defer_space(spg, txn, token),
            Err(e) => self.classify(&format!("pg {spg}"), e),
        }
    }

    /// Translate + queue (or park) one PG txn under store token `tok`. `Ok(true)` = queued: its durability is
    /// reported through `poll_store`. `Ok(false)` = nothing to write and nothing volatile behind it: durable now.
    /// Logged input is never refused for a full shard FIFO (OQ 207); a txn the store would drop is an error
    /// ([`orphan_write`]).
    fn queue_store(
        &self,
        spg: SpgT,
        txn: &StoreTxn,
        tok: u64,
        make: &dyn Fn() -> Box<dyn store::obj::QueueBuilder<D, C>>,
        tail: &[store::wal_tail_loss::Entry],
    ) -> Result<bool, ObjError> {
        let mut st = self.st.borrow_mut();
        if st.shard_queued(&pg_coll(spg)).unwrap_or(false) {
            // QueuedInput supplies object names from the same translator used at build time.
            // These collections remain the routing and conservative error fallback fence.
            return st
                .queue_builder(&[pg_coll(spg), temp_coll(spg)], tok, make(), false)
                .map(|_| true);
        }
        let scope = st.begin_queue_build(&pg_coll(spg), tok)?;
        let built = self
            .build_in(&mut st, spg, txn)
            .map(|t| add_tail_clear(&st, spg, t, tail));
        st.end_queue_build(scope, matches!(built, Err(ObjError::WouldBlock)));
        match built {
            Ok(Some(t)) => st.queue_with_builder(&t, tok, make).map(|_| true),
            // Nothing to write now, but what the txn translated against may still be volatile (a repeated `CreatePg`
            // behind the first one's unacked WAL): it completes only once the shard's durable prefix covers that. A
            // caught-up shard needs no fence (its state is durable), a lagging one parks the builder, which the pump
            // completes under the queued no-op fence.
            Ok(None) if st.shard_durable(&pg_coll(spg))? => Ok(false),
            Ok(None) => st
                .queue_builder(&[pg_coll(spg), temp_coll(spg)], tok, make(), false)
                .map(|_| true),
            Err(ObjError::WouldBlock) => st
                .queue_builder(&[pg_coll(spg), temp_coll(spg)], tok, make(), true)
                .map(|_| true),
            Err(e) => Err(e),
        }
    }

    /// Reap durable txns: appends `(spg, token)` in completion order, then runs the work that waited for them (the next
    /// step of a job, an urgent deletion, the txns that waited for either). A store error makes the adapter failed.
    pub fn poll_store(&self, out: &mut Vec<(SpgT, u64)>) {
        self.release_read_sessions();
        // the completion scratch keeps its capacity across polls (one allocation per nonempty poll otherwise)
        let mut acked = std::mem::take(&mut *self.acked_scratch.borrow_mut());
        acked.clear();
        self.poll_store_into(out, &mut acked);
        acked.clear();
        *self.acked_scratch.borrow_mut() = acked;
    }

    fn poll_store_into(&self, out: &mut Vec<(SpgT, u64)>, acked: &mut Vec<u64>) {
        if self.failed.borrow().is_some() {
            return;
        }
        self.rm_step_ns.set(0);
        let r = self.st.borrow_mut().poll(acked);

        let mut errors = Vec::new();
        self.st.borrow_mut().take_queue_errors(&mut errors);
        let mut refused = None;
        for (tok, e) in errors {
            if self.tail_changes.borrow_mut().remove(&tok).is_some()
                && !self.import_toks.borrow().contains_key(&tok)
            {
                self.fail("WAL tail loss metadata", &e);
            }
            if let Some(spg) = self.marker_tok.borrow_mut().remove(&tok) {
                // This internally generated txn is the durability barrier for every removal of
                // the PG. Even an input-class error here is a local failure.
                self.markers.borrow_mut().remove(&tok);
                self.inflight.borrow_mut().remove(&tok);
                self.marker_wait.borrow_mut().remove(&tok);
                self.removing.borrow_mut().retain(|s| *s != spg);
                self.pool_gone.borrow_mut().remove(&spg);
                self.fail(&format!("pg {spg}: deletion marker"), &e);
            } else if self.import_reaped(tok, Some(&e)) {
                // an import batch found no room while staging (`poll` reports the same error): the copy is refused,
                // the OSD undoes it (adr 0031 am. 4); any other error failed the adapter
                if e == ObjError::NoSpace {
                    refused = Some(e);
                }
            } else if let Some(f) = self.rm_flight.get().filter(|f| f.tok == tok) {
                // a deletion txn refused while staging: retried smaller (NoSpace / TooLarge, `poll` reports the same
                // error), else the store fails
                self.rm_flight.set(None);
                if matches!(e, ObjError::NoSpace | ObjError::TooLarge) {
                    self.removal_refused(f.spg, f.objs, e == ObjError::TooLarge);
                    refused = Some(e);
                } else {
                    self.fail("pg deletion", &e);
                }
            } else if self.job_refused(tok, &e) || self.dedup_clear_refused(tok, &e) {
            } else if self.foreign.inflight.borrow_mut().remove(&tok) {
                self.fail("meta write", &e);
            } else if let Some((spg, token)) = self.inflight.borrow_mut().remove(&tok) {
                let create = self.create_txns.borrow_mut().remove(&tok);
                if let (ObjError::NoSpace, Some(txn)) = (&e, &create) {
                    // a PG create refused while staging: it waits for space, the PG stays as it was (adr 0021 S4)
                    self.defer_space(spg, txn, token);
                    refused = Some(e);
                    continue;
                }
                #[cfg(feature = "test-knobs")]
                self.queue_errors.borrow_mut().push((spg, token, e.clone()));
                self.classify(&format!("pg {spg}, token {token}"), e);
            }
        }
        if let Some(f) = self.rm_flight.get()
            && acked.contains(&f.tok)
        {
            self.removal_done(f);
        }
        if !self.dd_fences.borrow().is_empty() {
            self.dd_fences
                .borrow_mut()
                .retain(|tok, _| !acked.contains(tok));
        }
        if !acked.is_empty() {
            let mut tail_changes = self.tail_changes.borrow_mut();
            if !tail_changes.is_empty() {
                for t in acked.iter() {
                    if let Some(changes) = tail_changes.remove(t) {
                        self.apply_tail_changes(changes);
                    }
                }
            }
        }
        {
            let mut inf = self.inflight.borrow_mut();
            let mut markers = self.markers.borrow_mut();
            for t in acked.iter() {
                if !self.marker_tok.borrow().is_empty() {
                    self.marker_tok.borrow_mut().remove(t);
                }
                if let Some(a) = inf.remove(t) {
                    if !self.create_txns.borrow().is_empty()
                        && self.create_txns.borrow_mut().remove(t).is_some()
                    {
                        self.creates_done.set(self.creates_done.get() + 1);
                    }
                    out.push(a);
                } else if self.foreign.inflight.borrow_mut().remove(t) {
                    self.foreign.acked.borrow_mut().push(*t);
                } else if self.dedup_clear_acked(*t) {
                } else if markers.remove(t).is_none() && !self.import_reaped(*t, None) {
                    self.job_acked(*t);
                }
                // a repeated structural op completes with the marker it waited for, never before it
                if !self.marker_wait.borrow().is_empty()
                    && let Some(w) = self.marker_wait.borrow_mut().remove(t)
                {
                    out.extend(w);
                }
            }
        }
        if let Err(e) = r
            && refused.as_ref() != Some(&e)
        {
            self.fail("poll", &e);
        }
        if self.failed.borrow().is_some() {
            return;
        }
        self.drive_jobs();
        self.drive_imports();
        self.hurry_removals();
        self.apply_deferred();
        self.dedup_clear_drive();
        out.append(&mut self.deferred_done.borrow_mut());
    }

    /// A queued deletion that a deferred txn waits for (a re-create, a split child, a merge) or a migration import (a
    /// PG moving back in, the leftover of an interrupted copy) runs unpaced: a full batch at every store poll instead of
    /// the paced background slices, so the waiting PG is held neither by `osd_delete_sleep` nor behind the deletions
    /// queued before it.
    fn hurry_removals(&self) {
        if self.rm_flight.get().is_some()
            || (self.deferred.borrow().is_empty() && self.imports.borrow().is_empty())
        {
            return;
        }
        let urgent = {
            let d = self.deferred_pgs.borrow();
            let im = self.imports.borrow();
            // an import waits for every deletion of its PG (its placement follows the last one, `place_pending`)
            let waits = |s: &SpgT| {
                im.iter()
                    .any(|(i, q)| i.pgid == s.pgid && !q.batches.is_empty())
            };
            self.removing
                .borrow()
                .iter()
                .position(|s| d.contains(s) || waits(s))
        };
        let Some(i) = urgent else {
            return;
        };
        if i > 0 {
            let mut r = self.removing.borrow_mut();
            let s = r.remove(i).expect("position in range");
            r.push_front(s);
        }
        if let Err(e) = self.step_removals(u64::MAX) {
            // a local store failure like any commit error (the durable marker finishes the deletion at the next start)
            self.fail("pg deletion", &e);
        }
    }

    /// Does a queued split or merge hold `spg`?
    fn job_holds(&self, spg: SpgT) -> bool {
        self.jobs.borrow().iter().any(|j| j.pgs.contains(&spg))
    }

    /// Queue `txn` and drive the store until it is durable (synchronous callers: `submit`, tools, tests). The acks of
    /// other txns wait in `deferred_done` for the next `poll_store`.
    fn run_blocking(&self, spg: SpgT, txn: &StoreTxn) -> Result<(), ObjError> {
        match self.queue_txn(spg, txn, SYNC_TOKEN) {
            Queued::Durable => Ok(()),
            Queued::Pending => self.wait_until(|out| {
                let at = out.iter().position(|a| *a == (spg, SYNC_TOKEN));
                at.map(|i| out.remove(i)).is_some()
            }),
            Queued::Rejected(m) => Err(self.rejected_err.take().unwrap_or(ObjError::Invalid(m))),
            Queued::Failed(m) => Err(self.failure_err(m)),
        }
    }

    /// The store error that failed the adapter (`Invalid` with message `m` for a failure without one).
    fn failure_err(&self, m: String) -> ObjError {
        self.fail_err
            .borrow()
            .clone()
            .unwrap_or(ObjError::Invalid(m))
    }

    /// Poll the store (and idle) until `done` finds what it waits for among the acks (synchronous drivers only: the
    /// OSD loop polls the store itself). The other acks wait in `deferred_done` for the next `poll_store`.
    fn wait_until(
        &self,
        mut done: impl FnMut(&mut Vec<(SpgT, u64)>) -> bool,
    ) -> Result<(), ObjError> {
        loop {
            if let Some(m) = self.failed.borrow().clone() {
                return Err(self.failure_err(m));
            }
            let mut out = Vec::new();
            self.poll_store(&mut out);
            let fin = done(&mut out);
            self.deferred_done.borrow_mut().extend(out);
            if fin {
                return Ok(());
            }
            self.st.borrow_mut().idle();
        }
    }

    /// Drive the queued jobs to completion (mount recovery).
    fn run_jobs_blocking(&self) -> Result<(), ObjError> {
        self.wait_until(|_| self.jobs.borrow().is_empty())
    }

    /// Number of txns queued and not yet durable (tests).
    #[cfg(any(test, feature = "test-knobs"))]
    pub fn pending(&self) -> usize {
        self.inflight.borrow().len()
            + usize::from(self.rm_flight.get().is_some())
            + self.deferred.borrow().len()
            + self.deferred_done.borrow().len()
            + self.jobs.borrow().len()
            + self.markers.borrow().len()
            + self
                .imports
                .borrow()
                .values()
                .map(|q| q.batches.len() + usize::from(q.flight.is_some()))
                .sum::<usize>()
            + self.imported.borrow().len()
    }

    /// The link through which the meta store on the same store queues its own txns ([`Foreign`]).
    pub fn foreign(&self) -> Rc<Foreign> {
        self.foreign.clone()
    }

    /// Sticky failure text.
    pub fn failure(&self) -> Option<String> {
        self.failed.borrow().clone()
    }

    /// Stage the txn; `None` = nothing to write.
    fn build<'a>(&self, spg: SpgT, txn: &'a StoreTxn) -> Result<Option<OTxn<'a>>, ObjError> {
        self.build_in(&mut self.st.borrow_mut(), spg, txn)
    }
    fn build_in<'a>(
        &self,
        st: &mut Store<D, C>,
        spg: SpgT,
        txn: &'a StoreTxn,
    ) -> Result<Option<OTxn<'a>>, ObjError> {
        build_input(
            st,
            spg,
            txn,
            self.removal_queued(spg),
            self.pool_comp.borrow().get(&spg.pgid.pool).cloned(),
            &self.orphan_writes,
        )
    }

    /// Size pre-flight shared by `check_write` / `check_write_split`: `mlen`/`dlen` = wire bytes (floor test), `mk` = the
    /// op to translate when the txn is big enough to need the real check.
    fn check_write_op(
        &self,
        spg: SpgT,
        mlen: usize,
        dlen: usize,
        expands: bool,
        mk: impl FnOnce() -> StoreOp,
    ) -> Result<(), WriteErr> {
        // Small txns cannot reach the SIZE limits: no decode, no staging (hot path). The floor is derived from the
        // store (page budget, WAL ring), never a fixed constant: a small cache must not let a few-KiB txn of tiny ops
        // through. Per-item limits (key lengths) are not size limits: the op executor enforces them (rule 9a).
        let (wire_floor, data_floor) = {
            let st = self.st.borrow();
            (
                CHECK_MIN_WIRE.min(st.check_wire_floor()),
                st.check_data_floor(),
            )
        };
        if mlen <= wire_floor && dlen <= data_floor && !expands {
            return Ok(());
        }
        self.slow_checks.set(self.slow_checks.get() + 1);
        let txn = StoreTxn { ops: vec![mk()] };
        // the PG core never waits for a store page here (adr 0021 S8): the translation and the record check run
        // non-blocking; a cold page submits its load and the write is submitted again after the wake
        let nb = self.st.borrow_mut().begin_nonblock();
        let r = match self.build(spg, &txn) {
            Ok(Some(t)) => {
                let mut st = self.st.borrow_mut();
                if st.txn_needs_check(&t) {
                    st.check_txn(&t)
                } else {
                    Ok(())
                }
            }
            Ok(None) => Ok(()),
            Err(e) => Err(e),
        };
        self.st.borrow_mut().end_nonblock(nb);
        let e = match r {
            Ok(()) => return Ok(()),
            Err(ObjError::WouldBlock) => {
                self.check_blocks.set(self.check_blocks.get() + 1);
                // the store's reason for the refusal, named by the PG's refused-write timeout line; a translation
                // refusal (no check ran) is a cold page of the txn's records
                let parked = self.st.borrow().check_parked();
                self.refusal.set(if parked {
                    gate_why::CHECK_PARKED
                } else {
                    gate_why::CHECK_PAGE
                });
                return Err(WriteErr::Blocked);
            }
            Err(ObjError::TooLarge) => denc::errno::EMSGSIZE,
            Err(ObjError::NameTooLong) => denc::errno::ENAMETOOLONG,
            Err(ObjError::NoSpace) => denc::errno::ENOSPC,
            Err(e) => {
                // a txn the translator or the store refuses as malformed input: never apply, never exit
                *self.last_rejected.borrow_mut() = Some(format!("check_write: {e}"));
                denc::errno::EINVAL
            }
        };
        Err(WriteErr::TooBig(e))
    }

    /// Apply a PG transaction atomically and durably, blocking (tools and tests only, adr 0756 Decision 8: the caller
    /// holds the [`Mounting`] token). PG create, remove, split and merge run the queued path to completion
    /// (`run_blocking`). `Err` = nothing applied, except `RemovePg` progress and the steps of a split or merge
    /// (redoable, see `split`).
    pub fn try_submit(&self, _mount: &Mounting, spg: SpgT, txn: &StoreTxn) -> Result<(), ObjError> {
        remove_pg_last(txn)?;
        if txn.ops.iter().any(|o| {
            matches!(
                o,
                StoreOp::CreatePg
                    | StoreOp::WalTailLossComplete
                    | StoreOp::RemovePg { .. }
                    | StoreOp::SplitOut { .. }
                    | StoreOp::MergeIn { .. }
            )
        }) {
            return self.run_blocking(spg, txn);
        }
        let ops = txn.ops.as_slice();
        if ops.is_empty() {
            return Ok(());
        }
        if !self.pg_live(spg)? {
            return Err(orphan_write(&self.orphan_writes));
        }
        let mut t = OTxn::internal();
        t.sys = true;
        t.unref = queues_unref(ops);
        let mut store = self.st.borrow_mut();
        let mut tr = meta::Translator::new(&mut store, spg, true).for_ops(ops);
        for op in ops {
            tr.op(op, &mut t)?;
        }
        self.set_comp(spg, tr.hints, &mut t);
        drop(tr);
        drop(store);
        if !t.is_empty() {
            self.commit(_mount, &t)?;
        }
        Ok(())
    }

    /// Does `spg` have to queue behind a deferred txn (its own PG, or a split child / merge source of one)?
    fn behind_deferred(&self, spg: SpgT) -> bool {
        self.deferred_pgs.borrow().contains(&spg)
    }

    /// Does `txn` (of a PG that is not deferred) split into / merge from a PG with deferred txns? Such a txn waits behind
    /// them too (order kept; the PG it belongs to takes no new input while it waits).
    fn touches_deferred(&self, spg: SpgT, txn: &StoreTxn) -> bool {
        pgs_of(spg, txn)
            .into_iter()
            .any(|p| self.behind_deferred(p))
    }

    /// Is a `CreatePg` of `spg` queued and not yet durable?
    fn create_pending_pg(&self, spg: SpgT) -> bool {
        let c = self.create_txns.borrow();
        if c.is_empty() {
            return false;
        }
        let inf = self.inflight.borrow();
        c.keys().any(|t| inf.get(t).is_some_and(|(s, _)| *s == spg))
    }

    /// Does a PG of `txn` (its own, a split child, a merge source) have an unacked `CreatePg`?
    fn create_pending(&self, spg: SpgT, txn: &StoreTxn) -> bool {
        pgs_of(spg, txn)
            .into_iter()
            .any(|p| self.create_pending_pg(p))
    }

    /// Keep `txn` until the deletion its PG waits for is done (`apply_deferred`). Above `DEFERRED_MAX` the producer is
    /// throttled instead of the store failing (`admission_ready_for` closes for the PGs that wait) and the paced
    /// deletion drains the set: space pressure throttles, it never fail-stops (adr 0175).
    fn defer(&self, spg: SpgT, txn: &StoreTxn, token: u64) -> Queued {
        self.deferred_pgs.borrow_mut().extend(pgs_of(spg, txn));
        self.deferred
            .borrow_mut()
            .push_back((spg, txn.clone(), token));
        Queued::Pending
    }

    /// [`Self::defer`] for a create refused for space: it goes ahead of every deferred txn that shares a PG with it.
    /// A txn of its PG that arrived while the create was in flight is already deferred (`queue_txn`); when the create
    /// is then refused while staging, appending it would replay that txn first - against the collection the create
    /// never made (orphan write). Its PG set is the one entry of `pgs_of`; everything else keeps its order.
    fn defer_ahead(&self, spg: SpgT, txn: &StoreTxn, token: u64) -> Queued {
        let pgs = pgs_of(spg, txn);
        self.deferred_pgs.borrow_mut().extend(pgs.iter().copied());
        let mut d = self.deferred.borrow_mut();
        let at = d
            .iter()
            .position(|(s, t, _)| pgs_of(*s, t).iter().any(|p| pgs.contains(p)));
        match at {
            Some(i) => d.insert(i, (spg, txn.clone(), token)),
            None => d.push_back((spg, txn.clone(), token)),
        }
        Queued::Pending
    }

    /// `defer` for a structural txn the store refused for space with nothing queued that would free any (adr 0021 S4: the
    /// create is admission-like, never a fail-stop; split / merge keep theirs). It is retried by `apply_deferred` once
    /// the store's progress moved (frees, releases, IO completions), and the PG takes no new input meanwhile.
    fn defer_space(&self, spg: SpgT, txn: &StoreTxn, token: u64) -> Queued {
        self.space_deferred.set(self.space_deferred.get() + 1);
        if !self.space_warned.replace(true) {
            let (used, total) = self
                .st
                .try_borrow()
                .map_or((0, 0), |s| (s.statfs().used_bytes, s.statfs().total_bytes));
            eprintln!(
                "WARNING NOSPACE structural op CreatePg of pg {spg} refused: store used {used} of {total} bytes, no deletion queued; the PG waits for freed space and is retried on store progress"
            );
        }
        if let Ok(s) = self.st.try_borrow() {
            self.space_wait.set(Some(s.progress()));
        }
        self.defer_ahead(spg, txn, token)
    }

    /// The store moved since a `CreatePg` was refused for space: the retry may succeed now.
    fn space_moved(&self) -> bool {
        self.space_wait
            .get()
            .is_some_and(|p| self.st.try_borrow().is_ok_and(|s| s.progress() != p))
    }

    /// No deferred txn needs the driver to keep polling: none, or only space waits and the store has not moved.
    fn deferred_idle(&self) -> bool {
        self.deferred.borrow().is_empty()
            || (self.removing.borrow().is_empty()
                && self.jobs.borrow().is_empty()
                && self.space_wait.get().is_some()
                && !self.space_moved())
    }

    /// Apply the txns that waited for a PG deletion, a job or a create (see `deferred`) that is done now, and retry the
    /// creates refused for space once the store moved. The rebuilt queue keeps the pass order: an entry that still
    /// waits is pushed back in pass order, and anything re-deferred in the pass blocks every later entry of its PGs.
    /// Runs only then (nothing else can unblock them).
    fn apply_deferred(&self) {
        let unblocks = self.removals_done.get() + self.jobs_done.get() + self.creates_done.get();
        if self.deferred.borrow().is_empty() {
            self.space_wait.set(None);
            self.space_warned.set(false);
            return;
        }
        if self.deferred_at.get() == unblocks && !self.space_moved() {
            return;
        }
        self.deferred_at.set(unblocks);
        self.space_wait.set(None);
        let q = std::mem::take(&mut *self.deferred.borrow_mut());
        // `defer` / `defer_ahead` rebuild it for anything that waits again in this pass; the entries still waiting by
        // the checks below are pushed after them (pass order).
        self.deferred_pgs.borrow_mut().clear();
        let mut blocked: Vec<SpgT> = Vec::new();
        for (spg, txn, token) in q {
            let pgs = pgs_of(spg, &txn);
            if pgs.iter().any(|p| {
                blocked.contains(p)
                    || self.removal_queued(*p)
                    || self.job_holds(*p)
                    || self.create_pending_pg(*p)
            }) {
                // still waiting (or behind one that waits): every later txn of these PGs stays behind it
                blocked.extend(pgs);
                self.deferred.borrow_mut().push_back((spg, txn, token));
                continue;
            }
            let deferred_before = self.deferred.borrow().len();
            match self.queue_txn(spg, &txn, token) {
                // queued in the store, or refused for space again (deferred behind the next deletion)
                Queued::Pending => {
                    if self.deferred.borrow().len() > deferred_before {
                        // `defer` / `defer_ahead` put it back: every later txn of its PGs waits behind it
                        blocked.extend(pgs);
                    }
                }
                Queued::Durable => self.deferred_done.borrow_mut().push((spg, token)),
                // refused (counted in `rejected`): fail-stop like a refused txn that was not deferred (adr 0066): the PG
                // logged it in memory already, an unacked drop would hold its writes until the next interval
                Queued::Rejected(w) => {
                    let mut f = self.failed.borrow_mut();
                    if f.is_none() {
                        *f = Some(format!(
                            "pg {spg}: deferred transaction refused (not applied): {w}"
                        ));
                    }
                }
                Queued::Failed(_) => {}
            }
        }
        // The final queue is the pass order; its PG membership drives admission and `queue_txn`'s wait checks.
        {
            let d = self.deferred.borrow();
            self.deferred_pgs
                .borrow_mut()
                .extend(d.iter().flat_map(|(s, t, _)| pgs_of(*s, t)));
        }
        if self.space_wait.get().is_none() {
            self.space_warned.set(false);
        }
    }

    fn removal_queued(&self, spg: SpgT) -> bool {
        let r = self.removing.borrow();
        !r.is_empty() && r.contains(&spg)
    }

    /// The PG exists and is not being deleted (a write to a PG whose deletion is queued is an orphan write).
    fn pg_live(&self, spg: SpgT) -> Result<bool, ObjError> {
        Ok(!self.removal_queued(spg) && self.st.borrow_mut().coll_exists(&pg_coll(spg))?)
    }

    /// Start deleting a PG without blocking: its `_remove` marker is queued (`queue_marker`), the objects go in
    /// `step_removals` slices. `pool_gone`: the PG's pool was deleted, the removal releases its links (UNREF queue; kept
    /// in the marker).
    pub fn remove_pg_async(&self, spg: SpgT, pool_gone: bool) -> Result<(), ObjError> {
        if let Some(m) = self.failure() {
            return Err(self.failure_err(m));
        }
        if self.removal_queued(spg) {
            return Ok(());
        }
        let tok = self.queue_marker(spg, pool_gone)?;
        self.markers.borrow_mut().insert(tok, spg);
        Ok(())
    }

    /// Queue the `_remove` marker of `spg` behind its shard's FIFO and book the deletion at once: the deletion steps read
    /// the collection behind the marker (a non-blocking read refuses while it is parked), so in the shard's WAL order
    /// the marker and its incident-entry deletions are durable before the first object goes. Returns the marker's token.
    fn queue_marker(&self, spg: SpgT, pool_gone: bool) -> Result<u64, ObjError> {
        // residency leases of ops of the PG (adr 0043 am. 18) end with it
        self.st.borrow_mut().lease_release_coll(&pg_coll(spg));
        let tok = self.take_tok();
        let tail = self.tail_entries(spg);
        self.queue_removal_marker(spg, pool_gone, tok, &tail)?;
        self.marker_tok.borrow_mut().insert(tok, spg);
        self.leftover.borrow_mut().remove(&spg);
        self.enqueue_removal(spg, pool_gone);
        Ok(tok)
    }

    fn queue_removal_marker(
        &self,
        spg: SpgT,
        pool_gone: bool,
        tok: u64,
        tail: &[store::wal_tail_loss::Entry],
    ) -> Result<(), ObjError> {
        self.st.borrow_mut().queue_builder(
            &[pg_coll(spg)],
            tok,
            Box::new(RemoveMarker(spg, pool_gone, tail.to_vec())),
            false,
        )?;
        if !tail.is_empty() {
            self.tail_changes.borrow_mut().insert(
                tok,
                tail.iter()
                    .cloned()
                    .map(store::wal_tail_loss::Change::Delete)
                    .collect(),
            );
        }
        Ok(())
    }

    /// Queue a PG whose marker is set or queued for `step_removals` (once) and book its object count for the progress
    /// estimate. `pool_gone`: its steps queue UNREF ([`MARK_POOL_GONE`]).
    fn enqueue_removal(&self, spg: SpgT, pool_gone: bool) {
        if pool_gone {
            self.pool_gone.borrow_mut().insert(spg);
        }
        if self.removal_queued(spg) {
            return;
        }
        if self.removing.borrow().is_empty() {
            self.est_total.set(0);
            self.est_base.set(self.removed_objs.get());
        }
        let n = self
            .st
            .borrow()
            .coll_stats(&pg_coll(spg))
            .ok()
            .flatten()
            .map_or(0, |s| s.nobj);
        self.est_total.set(self.est_total.get() + n);
        self.removing.borrow_mut().push_back(spg);
    }

    /// The txn that sets the durable REMOVE marker of `spg`: value [`MARK_REMOVE`], or [`MARK_POOL_GONE`] for a PG whose
    /// pool was deleted (a restart must still know that its removal releases links).
    fn marker_txn(spg: SpgT, pool_gone: bool) -> OTxn<'static> {
        let mut t = OTxn::internal();
        t.sys = true;
        t.frees = true; // tiny, and the first step of freeing space: staged as a pure shrink (adr 0021 S4)
        t.push(TOp::OmapSetKeys {
            cid: pg_coll(spg),
            oid: pgmeta(spg),
            pairs: vec![(
                replwire::pgmeta::REMOVE_KEY.as_bytes().to_vec().into(),
                vec![if pool_gone {
                    MARK_POOL_GONE
                } else {
                    MARK_REMOVE
                }]
                .into(),
            )],
        });
        t
    }

    /// `RemovePg` without waiting: the marker goes through the store queue like any PG txn (durable = acked to the PG
    /// through `poll_store`) and the PG is booked for `step_removals` at once (`queue_marker`). A pure-input PG layer
    /// sees the same contract as before (the PG's token completes when the marker is durable).
    fn queue_remove_pg(&self, spg: SpgT, token: u64, pool_gone: bool) -> Result<Queued, ObjError> {
        if self.removal_queued(spg) {
            // The first removal is queued already, but its marker may still be volatile: this one completes only with
            // that marker (a power cut before it would resurrect an acked deletion). Once the marker is durable the
            // deletion itself is durable: the objects are deleted again at the next start. The queued removal keeps its
            // marker value: a stray removal that stays one queues no UNREF, which is the safe side (dedup linking).
            if let Some(tok) = self.pending_marker(spg) {
                self.marker_wait
                    .borrow_mut()
                    .entry(tok)
                    .or_default()
                    .push((spg, token));
                return Ok(Queued::Pending);
            }
            return Ok(Queued::Durable);
        }
        let tok = self.queue_marker(spg, pool_gone)?;
        self.inflight.borrow_mut().insert(tok, (spg, token));
        Ok(Queued::Pending)
    }

    /// The store token of a PG's `_remove` marker while it is not durable.
    fn pending_marker(&self, spg: SpgT) -> Option<u64> {
        let m = self.marker_tok.borrow();
        m.iter().find(|(_, s)| **s == spg).map(|(t, _)| *t)
    }

    /// The store moved since the one-object step of a queued removal was refused: the stalled PGs are eligible again
    /// (the same progress fingerprint as the space wait, form Q, no timer).
    fn removal_wait_progress(&self) {
        let Some(p) = self.rm_wait.get() else {
            return;
        };
        if self.st.try_borrow().is_ok_and(|s| s.progress() == p) {
            return;
        }
        self.rm_wait.set(None);
        self.rm_stalled.borrow_mut().clear();
    }

    /// The queued deletion of `spg` cannot step now (a one-object step was refused, or its object cannot fit): callers
    /// that cannot hold a txn get `NoSpace`. A space stall ends when the store moves; a TooLarge one waits for a restart.
    pub fn removal_stalled(&self, spg: SpgT) -> bool {
        self.rm_too_large.borrow().contains(&spg)
            || (self.rm_stalled.borrow().contains(&spg)
                && !self
                    .rm_wait
                    .get()
                    .is_some_and(|p| self.st.try_borrow().is_ok_and(|s| s.progress() != p)))
    }

    /// Deletions are queued or a deletion txn is in flight.
    fn removal_pending(&self) -> bool {
        self.rm_flight.get().is_some() || !self.removing.borrow().is_empty()
    }

    /// One non-blocking step of the queued PG deletions: queue the next batch (<= `remove_batch` objects, or the closing
    /// txn of a PG) in the store like any PG txn and return. It never waits for a page load or for durability: a cold leaf
    /// is loaded in the background and the step retries, the ack of the txn arrives through `poll_store`. One deletion txn
    /// is in flight at a time, so the next step has nothing to do until the previous one is durable (`poll_store` reaps it).
    /// `bound_ns` caps the CPU time of the step (client work waits on this core): the batch is cut to the objects that fit
    /// in it after the step's measured fixed cost (`batch_fit`); `u64::MAX` = synchronous drivers, full batches. True =
    /// deletions are still pending. `Err` = a local store failure only: NoSpace and TooLarge never escape (the batch is
    /// halved down to one object, an irreducible one is blocked with a loud line and moves behind the other queued
    /// removals - a space stall waits for store progress, a TooLarge one for a restart, `removal_refused`), space
    /// pressure is never fatal (adr 0175).
    pub fn step_removals(&self, bound_ns: u64) -> Result<bool, ObjError> {
        if let Some(m) = self.failure() {
            return Err(self.failure_err(m));
        }
        self.removal_wait_progress();
        if self.rm_flight.get().is_some() {
            return Ok(self.removal_pending());
        }
        // the first removal the store did not stall: a stalled PG moved behind the others (`removal_stall`)
        let next = {
            let stalled = self.rm_stalled.borrow();
            let too_large = self.rm_too_large.borrow();
            let removing = self.removing.borrow();
            removing
                .iter()
                .copied()
                .find(|s| !stalled.contains(s) && !too_large.contains(s))
        };
        let Some(spg) = next else {
            return Ok(self.removal_pending());
        };
        // Only a txn of the removal's own collections still parked holds it (its non-blocking reads refuse behind it, its
        // marker first). Txns parked for other PGs, on its shard or others, must not stop the deletion: its txn queues
        // behind them in FIFO order. Under sustained write load that is the step that frees space, at failsafe fill it
        // has to keep running, and a re-create waits for it.
        let t0 = std::time::Instant::now();
        let r = self.queue_removal(spg, bound_ns);
        let ns = t0.elapsed().as_nanos() as u64;
        self.rm_step_ns.set(self.rm_step_ns.get() + ns);
        if let Some(f) = self.rm_flight.get().filter(|f| f.objs > 0) {
            // learn the step's cost split (EWMA 1/8): what it spent finding the batch, and per object staged
            let (fixed, per) = self.step_cost_samples(ns, f.objs);
            self.rm_fixed_ns.set(ewma(self.rm_fixed_ns.get(), fixed));
            self.rm_ns_per_obj.set(ewma(self.rm_ns_per_obj.get(), per));
        }
        match r {
            Ok(()) => {}
            // the store's queue is full: the next step tries again
            Err(ObjError::WouldBlock) => {}
            Err(e) => {
                // the durable marker finishes it at the next start
                self.removing.borrow_mut().retain(|s| *s != spg);
                self.removal_left(spg);
                *self.rm_cursor.borrow_mut() = None;
                return Err(e);
            }
        }
        Ok(self.removal_pending())
    }

    /// The cost split of the deletion step that just queued `objs` after `ns`: the fixed part of the step (the listing
    /// that found the batch), and the rest per object. Test builds can pin the model (`remove_cost_ns`).
    fn step_cost_samples(&self, ns: u64, objs: u64) -> (u64, u64) {
        #[cfg(feature = "test-knobs")]
        if let Some(pin) = self.remove_cost_ns.get() {
            return pin;
        }
        let list_ns = self.rm_list_ns.get().min(ns);
        (list_ns, (ns - list_ns).max(1) / objs)
    }

    /// Objects a bounded step stages: what is left of `bound_ns` after the step's fixed cost, at the learned per-object
    /// cost. Nothing measured yet = the whole cap: a fixed cost is never charged per object, so a step that lists
    /// expensively cannot pin the batch at one object (adr 0524 am. 6).
    fn batch_fit(&self, bound_ns: u64) -> usize {
        let per = self.rm_ns_per_obj.get();
        if per == 0 {
            return usize::MAX;
        }
        let left = bound_ns.saturating_sub(self.rm_fixed_ns.get());
        usize::try_from(left / per).unwrap_or(usize::MAX).max(1)
    }

    /// Queue the next deletion txn of `spg`: a batch of objects of its collections, then (nothing left) the closing txn.
    fn queue_removal(&self, spg: SpgT, bound_ns: u64) -> Result<(), ObjError> {
        #[cfg(feature = "test-knobs")]
        self.rm_steps.set(self.rm_steps.get() + 1);
        let mut n = self.remove_cur.get().clamp(1, self.remove_batch.get());
        if bound_ns != u64::MAX {
            n = n.min(self.batch_fit(bound_ns));
        }
        self.rm_list_ns.set(0);
        let mut t = OTxn::internal();
        // the objects of a deleted pool exist nowhere else: removing a linked one releases its link
        t.unref = self.pool_gone.borrow().contains(&spg);
        // Every read is non-blocking: a cold leaf or a txn of the collection still parked (its marker, a txn queued
        // before the deletion) must not stall the core; the next step finds the page loaded / the txn applied.
        let planned = {
            let mut st = self.st.borrow_mut();
            let lease = match self.rm_lease.get() {
                Some((s, l)) if s == spg && st.lease_held(l) => l,
                other => {
                    // another PG's step (reordered by `hurry_removals`) or a lease released with the collection
                    if let Some((_, l)) = other {
                        st.lease_release(l);
                    }
                    self.rm_lease.set(None);
                    0
                }
            };
            st.lease_use(lease);
            let old = st.begin_nonblock();
            let r = self.plan_removal(&mut st, spg, n, &mut t);
            st.end_nonblock(old);
            st.lease_use(0);
            if matches!(r, Err(ObjError::WouldBlock)) {
                // re-runs keep what this run loaded (a shard of another core has no lease; it re-runs unleased)
                self.rm_refused.set(self.rm_refused.get() + 1);
                if lease == 0 {
                    self.rm_lease
                        .set(st.lease_open(&pg_coll(spg)).ok().map(|l| (spg, l)));
                }
            } else if lease != 0 {
                st.lease_release(lease);
                self.rm_lease.set(None);
            }
            r
        };
        let objs = match planned {
            Ok(Some(objs)) => objs,
            Ok(None) => {
                // the collection is gone
                self.removals_done.set(self.removals_done.get() + 1);
                self.removing.borrow_mut().retain(|s| *s != spg);
                self.removal_left(spg);
                self.place_pending(spg.pgid);
                self.pool_gone.borrow_mut().remove(&spg);
                self.rm_plan_end.take();
                *self.rm_cursor.borrow_mut() = None;
                return Ok(());
            }
            Err(ObjError::WouldBlock) => return Ok(()),
            Err(e) => return Err(e),
        };
        if objs == 0 {
            // A resumed removal can have entries from a cut detected after its marker was written.
            let tail = self.tail_entries(spg);
            let shard = self.st.borrow().shard_of(&pg_coll(spg)) as u32;
            wal_tail_loss::clear_in(&mut t, shard, &tail);
        }
        let tok = self.take_tok();
        #[cfg(feature = "test-knobs")]
        let queued = if (1..=objs as usize).contains(&self.remove_nospace_from.get()) {
            Err(ObjError::NoSpace)
        } else if (1..=objs as usize).contains(&self.remove_toolarge_from.get()) {
            Err(ObjError::TooLarge)
        } else {
            self.st.borrow_mut().queue(&t, tok)
        };
        #[cfg(not(feature = "test-knobs"))]
        let queued = self.st.borrow_mut().queue(&t, tok);
        match queued {
            Ok(_) => {
                if objs == 0 {
                    self.track_tail_changes(tok, &t);
                }
                self.rm_flight.set(Some(RmFlight {
                    tok,
                    spg,
                    objs,
                    last: objs == 0,
                }));
            }
            // NoSpace / TooLarge: the next step tries a smaller batch, never a failed core
            Err(ObjError::NoSpace) => self.removal_refused(spg, objs, false),
            Err(ObjError::TooLarge) => self.removal_refused(spg, objs, true),
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// The next deletion txn of `spg` into `t`: up to `n` objects from where the previous batch of the PG stopped, or
    /// (nothing left) the closing txn. Returns the objects in it, `None` = the collection is gone.
    ///
    /// The cursor resumes the listing after the last object of the previous batch (adr 0524 am. 6): a step never lists
    /// the objects it already removed, nor the retained pgmeta / SnapMapper pair. A listing that finds nothing after the
    /// cursor is confirmed from the collection start once, so the closing txn never removes a collection that still holds
    /// an object (a write into the deleting PG, an object that sorts before the cursor).
    fn plan_removal(
        &self,
        st: &mut Store<D, C>,
        spg: SpgT,
        n: usize,
        t: &mut OTxn<'static>,
    ) -> Result<Option<u64>, ObjError> {
        let t0 = std::time::Instant::now();
        let (pc, tc) = (pg_coll(spg), temp_coll(spg));
        if !st.coll_exists(&pc)? {
            return Ok(None);
        }
        let mut begin_at = self
            .rm_cursor
            .borrow()
            .clone()
            .filter(|(s, _, _)| *s == spg);
        *self.rm_plan_end.borrow_mut() = None;
        let mut objs = 0u64;
        loop {
            for cid in [pc, tc] {
                if !st.coll_exists(&cid)? {
                    continue;
                }
                // Both pgmeta and SnapMapper stay until the closing txn. Account for both before filtering:
                // a one-object batch must not see only metadata and mistake the collection for empty.
                let retained = if cid == pc { 2 } else { 0 };
                let begin = match &begin_at {
                    Some((_, c, o)) if *c == cid => o.clone(),
                    _ => Ghobject::MIN(),
                };
                // resuming after the cursor: pgmeta and SnapMapper sort before the first user object, no slack needed
                let slack = if begin == Ghobject::MIN() {
                    retained
                } else {
                    0
                };
                let (list, _) = st.list(&cid, &begin, None, n.saturating_add(slack))?;
                #[cfg(feature = "test-knobs")]
                self.rm_listed.set(self.rm_listed.get() + list.len() as u64);
                for o in list
                    .into_iter()
                    .filter(|o| !(o.is_pgmeta() && cid == pc))
                    .take(n)
                {
                    *self.rm_plan_end.borrow_mut() = Some((spg, cid, o.clone()));
                    t.push(TOp::Remove { cid, oid: o });
                    objs += 1;
                }
                if objs > 0 {
                    break;
                }
            }
            if objs > 0 || begin_at.is_none() {
                break;
            }
            // nothing after the cursor: list from the start once before the closing txn
            begin_at = None;
            *self.rm_cursor.borrow_mut() = None;
        }
        self.rm_list_ns.set(t0.elapsed().as_nanos() as u64);
        if objs == 0 {
            t.push(TOp::Remove {
                cid: pc,
                oid: snapmap::mapper_obj(spg),
            });
            t.push(TOp::Remove {
                cid: pc,
                oid: pgmeta(spg),
            });
            t.push(TOp::RmColl { cid: pc });
            if st.coll_exists(&tc)? {
                t.push(TOp::RmColl { cid: tc });
            }
        }
        Ok(Some(objs))
    }

    /// The queued deletion of `spg` left `removing` (done, or dropped on a store error): its stall and blocked-line
    /// bookkeeping goes with it.
    fn removal_left(&self, spg: SpgT) {
        self.rm_stalled.borrow_mut().remove(&spg);
        self.rm_too_large.borrow_mut().remove(&spg);
        self.rm_blocked.borrow_mut().remove(&spg);
    }

    /// The in-flight deletion txn is durable.
    fn removal_done(&self, f: RmFlight) {
        self.rm_flight.set(None);
        self.removed_objs.set(self.removed_objs.get() + f.objs);
        if f.objs > 0 {
            self.remove_cur
                .set((f.objs as usize * 2).min(self.remove_batch.get()));
            // its objects are gone: the next step resumes after the last of them
            *self.rm_cursor.borrow_mut() = self.rm_plan_end.take();
        } else {
            // the closing txn removed no object: the next PG starts at the window this one reached
            self.rm_plan_end.take();
            *self.rm_cursor.borrow_mut() = None;
        }
        if f.last {
            self.removals_done.set(self.removals_done.get() + 1);
            self.removing.borrow_mut().retain(|s| *s != f.spg);
            self.removal_left(f.spg);
            self.place_pending(f.spg.pgid);
            self.pool_gone.borrow_mut().remove(&f.spg);
        }
    }

    /// A deletion txn of `objs` objects was refused for space or for its size (by `queue` or as a staging error): half
    /// the batch next time. A one-object batch refused as TooLarge cannot be made smaller: one loud line names the
    /// object, and that PG waits like a one-object NoSpace (adr 0524 am. 6) - the store cannot free that object in
    /// bounded steps yet (OQ 283), so the PG deletion waits, it never fails the core.
    fn removal_refused(&self, spg: SpgT, objs: u64, toolarge: bool) {
        if objs > 1 {
            self.remove_cur.set(objs as usize / 2);
            return;
        }
        if toolarge {
            self.removal_blocked(spg);
        }
        self.removal_stall(spg, toolarge);
    }

    /// The loud line of a PG deletion an object blocks: its own removal txn exceeds the shard's txn page budget. One
    /// line per PG and object (the retry runs at every store progress), not a `WARNING TIMEOUT` - nothing timed out.
    fn removal_blocked(&self, spg: SpgT) {
        let Some((_, _, oid)) = self
            .rm_plan_end
            .borrow()
            .clone()
            .filter(|(s, _, _)| *s == spg)
        else {
            return;
        };
        if self.rm_blocked.borrow().get(&spg) == Some(&oid) {
            return;
        }
        eprintln!(
            "WARNING pg removal blocked: object {} of pg {spg} exceeds the txn page budget (store-level bounded removal missing, OQ 283)",
            String::from_utf8_lossy(&oid.hobj.oid)
        );
        self.rm_blocked.borrow_mut().insert(spg, oid);
        #[cfg(feature = "test-knobs")]
        self.rm_blocked_warned.set(self.rm_blocked_warned.get() + 1);
    }

    /// Hold the one-object deletion of `spg`: a TooLarge object can never fit while its PG is being deleted (OQ 283), so
    /// that PG is skipped until a restart; a NoSpace step waits for the store moving (`rm_wait`, form Q, no timer).
    /// Either way the PG moves behind the other queued removals, which keep deleting. A NoSpace stall is noted once per
    /// stall and PG (a TooLarge object names itself in `removal_blocked`).
    fn removal_stall(&self, spg: SpgT, toolarge: bool) {
        if toolarge {
            self.rm_too_large.borrow_mut().insert(spg);
        } else {
            let Some(p) = self.st.try_borrow().ok().map(|s| s.progress()) else {
                // the store is borrowed: no fingerprint to wait for, the next step just tries again
                return;
            };
            if self.rm_stalled.borrow_mut().insert(spg) {
                self.notes.borrow_mut().push(format!(
                    "pg {spg}: deletion hit ENOSPC with a 1-object slice; the deletion waits for store progress"
                ));
            }
            self.rm_wait.set(Some(p));
        }
        let mut r = self.removing.borrow_mut();
        if let Some(i) = r.iter().position(|s| *s == spg) {
            r.remove(i);
            r.push_back(spg);
        }
    }

    /// Let the store make progress and reap the in-flight deletion txn (synchronous drivers only: the OSD loop polls the
    /// store itself). The acks of other txns wait in `deferred_done` for the next `poll_store`.
    fn reap_removal(&self) {
        let mut out = Vec::new();
        self.poll_store(&mut out);
        self.deferred_done.borrow_mut().extend(out);
        self.st.borrow_mut().idle();
    }

    /// `step_removals` for synchronous test drivers: when it queued a deletion txn, wait until the store has
    /// made it durable. True = deletions are still pending.
    #[cfg(any(test, feature = "test-knobs"))]
    pub fn step_removals_sync(&self) -> Result<bool, ObjError> {
        self.step_removals_bound_sync(u64::MAX)
    }

    /// [`Self::step_removals_sync`] with the CPU bound of the step (`step_removals`).
    #[cfg(any(test, feature = "test-knobs"))]
    pub fn step_removals_bound_sync(&self, bound_ns: u64) -> Result<bool, ObjError> {
        let more = self.step_removals(bound_ns)?;
        if more && self.rm_flight.get().is_none() {
            self.reap_removal(); // nothing queued (cold page, back-off): let the page loads finish
        }
        while self.rm_flight.get().is_some() {
            self.reap_removal();
        }
        Ok(more && self.removal_pending())
    }

    /// Finish every queued PG deletion now and block (synchronous drivers: tests, tools).
    pub fn finish_removals(&self) -> Result<(), ObjError> {
        loop {
            let Some(spg) = self.removing.borrow().front().copied() else {
                return Ok(());
            };
            self.finish_removal_blocking(spg)?;
        }
    }

    /// Finish the deletion of `spg` now and block until it is done (synchronous drivers: tests, tools). Its
    /// txns go through the same queue as the sliced ones. `Err(NoSpace)` is not a store failure: the PG stays queued,
    /// its one-object step waits for store progress (or, for a TooLarge object, for a restart) and the paced step
    /// (`step_removals`) finishes it once it may step; the callers that cannot hold a txn wait for it (`defer`,
    /// `MigImportError::NoSpace`), never a fail-stop (adr 0175). The store fails a parked FIFO head only after its
    /// stall period, so a stretch without progress prints the loud line once per period: diagnostics only, the wait
    /// itself is unchanged.
    fn finish_removal_blocking(&self, spg: SpgT) -> Result<(), ObjError> {
        {
            let mut r = self.removing.borrow_mut();
            r.retain(|s| *s != spg);
            r.push_front(spg);
        }
        let period = std::time::Duration::from_nanos(store::obj::STALL_NS);
        let (_, done, left) = self.removal_progress();
        let mut seen = (done, left);
        let mut since = std::time::Instant::now();
        let mut warned = None;
        loop {
            if let Some(m) = self.failed.borrow().clone() {
                return Err(ObjError::Invalid(m));
            }
            let (_, done, left) = self.removal_progress();
            let now = std::time::Instant::now();
            if (done, left) != seen {
                seen = (done, left);
                since = now;
                warned = None;
            } else if removal_stall_due(since, warned, now, period) {
                let flights = usize::from(self.rm_flight.get().is_some());
                eprintln!("{}", removal_stall_line(spg, left, flights, period));
                warned = Some(now);
            }
            if self.rm_flight.get().is_some() {
                self.reap_removal();
                continue;
            }
            if !self.removal_queued(spg) {
                return Ok(());
            }
            if self.removal_stalled(spg) {
                return Err(ObjError::NoSpace);
            }
            self.step_removals(u64::MAX)?;
            if self.rm_flight.get().is_none() {
                self.reap_removal(); // nothing queued (cold page, parked txn): let the store progress
            }
        }
    }

    /// PGs whose deletion was started but not finished (crash during a deletion).
    pub fn pending_removals(&self) -> Result<Vec<SpgT>, ObjError> {
        Ok(self
            .pending_removal_marks()?
            .into_iter()
            .map(|(s, _)| s)
            .collect())
    }

    /// [`Self::pending_removals`] with the pool-gone bit of each marker.
    fn pending_removal_marks(&self) -> Result<Vec<(SpgT, bool)>, ObjError> {
        let mut out = Vec::new();
        let colls = self.st.borrow_mut().list_colls()?;
        for c in colls {
            if let CollT::Pg(s) = c
                && let Some(m) = self.removal_mark(s)?
            {
                out.push((s, m == MARK_POOL_GONE));
            }
        }
        Ok(out)
    }

    /// Is the removal of `spg` (queued or interrupted) one of a PG whose pool is gone?
    pub fn removal_pool_gone(&self, spg: SpgT) -> bool {
        self.pool_gone.borrow().contains(&spg)
    }

    /// Interrupted PG deletions (call after mount): queued, never run here. `step_removals` works them off in paced slices
    /// once the OSD serves (a synchronous resume of a 50M-object pool kept the OSD down for over an hour and ignored SIGTERM).
    /// The marker is durable, so a crash or stop at any time resumes again. The other collections without complete PG
    /// state (no `_info`, or `_mig_in` without `_mig_done`) are booked as `leftover`.
    pub fn resume_removals(&self) -> Result<usize, ObjError> {
        let colls = self.st.borrow_mut().list_colls()?;
        let mut n = 0;
        for c in colls {
            let CollT::Pg(s) = c else {
                continue;
            };
            let names: [&[u8]; 4] = [
                replwire::pgmeta::REMOVE_KEY.as_bytes(),
                replwire::pgmeta::INFO_KEY.as_bytes(),
                migrate::MIG_KEY,
                migrate::MIG_DONE_KEY,
            ];
            let keys = match self
                .st
                .borrow_mut()
                .omap_get(&pg_coll(s), &pgmeta(s), &names)
            {
                Ok(k) => k,
                Err(ObjError::NoEnt) => BTreeMap::new(),
                Err(e) => return Err(e),
            };
            if let Some(m) = keys.get(names[0]) {
                // the marker value keeps whether the removal releases links (its pool is gone)
                self.enqueue_removal(s, m.first() == Some(&MARK_POOL_GONE));
                n += 1;
            } else if !keys.contains_key(names[1])
                || (keys.contains_key(names[2]) && !keys.contains_key(names[3]))
            {
                self.leftover.borrow_mut().insert(s);
            }
        }
        Ok(n)
    }

    /// `(PGs queued, objects deleted since mount, estimated objects left)`.
    pub fn removal_progress(&self) -> (u32, u64, u64) {
        let done = self.removed_objs.get().saturating_sub(self.est_base.get());
        (
            self.removing.borrow().len() as u32,
            self.removed_objs.get(),
            self.est_total.get().saturating_sub(done),
        )
    }

    pub(crate) fn is_removing(&self, spg: SpgT) -> Result<bool, ObjError> {
        Ok(self.removal_mark(spg)?.is_some())
    }

    /// The REMOVE marker value of `spg` (`None` = no marker).
    fn removal_mark(&self, spg: SpgT) -> Result<Option<u8>, ObjError> {
        let mut st = self.st.borrow_mut();
        Ok(st
            .omap_get(
                &pg_coll(spg),
                &pgmeta(spg),
                &[replwire::pgmeta::REMOVE_KEY.as_bytes()],
            )
            .or_else(|e| {
                if e == ObjError::NoEnt {
                    Ok(BTreeMap::new())
                } else {
                    Err(e)
                }
            })?
            .into_values()
            .next()
            .map(|v| v.first().copied().unwrap_or(MARK_REMOVE)))
    }

    /// The queued deletion of `pgid` finished: apply the placement that arrived meanwhile (`place`).
    fn place_pending(&self, pgid: denc::types::PgT) {
        if self.removing.borrow().iter().any(|s| s.pgid == pgid) {
            return; // another instance of the PG is still being deleted here
        }
        if let Some(shard) = self.pending_place.borrow_mut().remove(&pgid) {
            self.st
                .borrow_mut()
                .set_placement(pgid.pool, pgid.seed, shard);
        }
    }

    // ------------------------------------------------------------------ reads

    fn xattr(&self, spg: SpgT, h: &Hobject, name: &[u8]) -> Result<Option<Vec<u8>>, ObjError> {
        match self
            .st
            .borrow_mut()
            .getattr(&pg_coll(spg), &gh(spg, h), name)
        {
            Err(ObjError::NoEnt) => Ok(None),
            r => r,
        }
    }

    /// Full object (data, xattrs, omap, header) as `MemObj` (tests, tools).
    pub fn object(&self, spg: SpgT, h: &Hobject) -> Option<MemObj> {
        let (c, g) = (pg_coll(spg), gh(spg, h));
        let mut st = self.st.borrow_mut();
        let size = st.stat(&c, &g).ok()??.size;
        Some(MemObj {
            data: st.read(&c, &g, 0, size).ok()?,
            xattrs: st.getattrs(&c, &g).ok()?,
            omap: st.omap_all(&c, &g).ok()?,
            omap_header: st.omap_header(&c, &g).ok()?,
        })
    }

    /// All objects of the PG in hobject order (excluding pgmeta), temp objects included.
    pub fn all_object_names(&self, spg: SpgT) -> Vec<Hobject> {
        let c = pg_coll(spg);
        let mut st = self.st.borrow_mut();
        let mut out = Vec::new();
        let mut cur = Ghobject::MIN();
        loop {
            let Ok((v, n)) = st.list(&c, &cur, None, 256) else {
                return out;
            };
            out.extend(
                v.into_iter()
                    .filter(|o| !o.is_pgmeta() && o.generation == Ghobject::NO_GEN)
                    .map(|o| o.hobj),
            );
            match n {
                Some(x) => cur = x,
                None => return out,
            }
        }
    }

    /// Non-temp objects (like `MemStore::objects`).
    pub fn objects(&self, spg: SpgT) -> BTreeMap<Hobject, MemObj> {
        if self.removal_queued(spg) {
            return BTreeMap::new(); // being deleted: empty, never the old objects (`list_objects`)
        }
        self.all_object_names(spg)
            .into_iter()
            .filter(|h| !h.is_temp())
            .filter_map(|h| self.object(spg, &h).map(|o| (h, o)))
            .collect()
    }

    /// Number of temp objects of the PG (tests).
    #[cfg(any(test, feature = "test-knobs"))]
    pub fn temp_objects(&self, spg: SpgT) -> usize {
        self.all_object_names(spg)
            .iter()
            .filter(|h| h.is_temp())
            .count()
    }

    /// Operator-visible note about local damage (capped; drained by the OSD into the cluster log).
    pub(crate) fn note_damage(&self, msg: String) {
        let mut n = self.notes.borrow_mut();
        if n.len() < 64 {
            n.push(msg);
        }
    }

    /// object_info of an object, absent / damaged / unreadable kept apart (never fold them into "no object").
    fn read_oi(&self, spg: SpgT, h: &Hobject) -> Result<ObjectInfo, StoreReadError> {
        if self.removal_queued(spg) {
            return Err(StoreReadError::NoObject); // a PG being deleted (its re-create may wait: `deferred`) is empty
        }
        let r = self
            .st
            .borrow_mut()
            .getattr(&pg_coll(spg), &gh(spg, h), b"_");
        self.decode_oi(spg, h, r.as_ref().map(Option::as_deref))
    }

    /// [`Self::read_oi`] from an already read `_` attribute (`Ok(None)` = absent).
    fn decode_oi(
        &self,
        spg: SpgT,
        h: &Hobject,
        r: Result<Option<&[u8]>, &ObjError>,
    ) -> Result<ObjectInfo, StoreReadError> {
        match r {
            Ok(Some(b)) => denc::from_slice::<ObjectInfo>(b).map_err(|e| {
                self.note_damage(format!(
                    "pg {spg}: object_info of {} undecodable: {e}",
                    oname(h)
                ));
                StoreReadError::Corrupt
            }),
            Ok(None) => {
                self.note_damage(format!("pg {spg}: object {} has no object_info", oname(h)));
                Err(StoreReadError::Corrupt)
            }
            Err(ObjError::NoEnt | ObjError::NoColl) => Err(StoreReadError::NoObject),
            Err(ObjError::WouldBlock) => Err(StoreReadError::Later),
            Err(e) => {
                self.note_damage(format!(
                    "pg {spg}: reading object_info of {}: {e}",
                    oname(h)
                ));
                Err(StoreReadError::Io)
            }
        }
    }
}

/// A failed store read of a recovery path: a refused non-blocking read ([`PgStoreOps::reads_later`]) is
/// [`StoreReadError::Later`], never damage; anything else is unreadable.
fn read_err(e: ObjError) -> StoreReadError {
    match e {
        ObjError::WouldBlock => StoreReadError::Later,
        _ => StoreReadError::Io,
    }
}

impl<D: BlockDev, C: Clock> PgStoreOps for StoreAdapter<D, C> {
    fn list_temps(&self, spg: SpgT) -> Vec<Hobject> {
        // temp objects (pool -2 - pool) sort before every object of the PG (same shard, smaller pool): list only up
        // to the first possible regular object, never the whole PG (runs for every PG at load)
        let c = pg_coll(spg);
        let end = Ghobject::new(
            Hobject {
                pool: spg.pgid.pool as i64,
                ..Hobject::MIN()
            },
            Ghobject::NO_GEN,
            spg.shard,
        );
        let mut st = self.st.borrow_mut();
        let mut out = Vec::new();
        let mut cur = Ghobject::MIN();
        loop {
            let Ok((v, n)) = st.list(&c, &cur, Some(&end), 256) else {
                return out;
            };
            out.extend(v.into_iter().filter(|o| o.hobj.is_temp()).map(|o| o.hobj));
            match n {
                Some(x) => cur = x,
                None => return out,
            }
        }
    }
    fn list_pgs(&self) -> Vec<SpgT> {
        let colls = match self.st.borrow_mut().list_colls() {
            Ok(c) => c,
            Err(e) => {
                self.fail("list collections", &e);
                return Vec::new();
            }
        };
        let mut v: Vec<SpgT> = colls
            .into_iter()
            .filter_map(|c| match c {
                CollT::Pg(s) => Some(s),
                _ => None,
            })
            .filter(|s| !self.is_removing(*s).unwrap_or(false))
            .collect();
        v.sort();
        v
    }

    fn wal_tail_loss_pending(&self, spg: SpgT) -> bool {
        self.tail_loss
            .borrow()
            .entries
            .iter()
            .any(|e| e.pending_pg == spg)
    }

    fn load_pg(&self, spg: SpgT) -> Option<PersistedPg> {
        match meta::load(self, spg) {
            Ok(p) => p,
            Err(e) => {
                self.fail(&format!("load pg {spg}"), &e);
                None
            }
        }
    }

    fn list_pgs_later(&self) -> Result<Vec<SpgT>, StoreReadError> {
        // a cold collection index page (or a parked txn of the index) refuses the listing in the caller's
        // `reads_later` run; a store error is the failure the blocking form records
        self.reads_refusable(|| {
            let colls = match self.st.borrow_mut().list_colls() {
                Ok(c) => c,
                Err(ObjError::WouldBlock) => return Err(StoreReadError::Later),
                Err(e) => {
                    self.fail("list collections", &e);
                    return Err(StoreReadError::Io);
                }
            };
            let mut v: Vec<SpgT> = colls
                .into_iter()
                .filter_map(|c| match c {
                    CollT::Pg(s) => Some(s),
                    _ => None,
                })
                .filter(|s| !self.is_removing(*s).unwrap_or(false))
                .collect();
            v.sort();
            Ok(v)
        })?
    }

    fn load_pg_later(&self, spg: SpgT) -> Result<Option<PersistedPg>, StoreReadError> {
        // a cold metadata page (the PG's omap index, a log entry's page) or a txn of the PG still parked refuses the
        // load in the caller's `reads_later` run: the load is submitted, the PG set runs it again on the store wake
        self.reads_refusable(|| match meta::load(self, spg) {
            Ok(p) => Ok(p),
            Err(ObjError::WouldBlock) => Err(StoreReadError::Later),
            Err(e) => {
                self.fail(&format!("load pg {spg}"), &e);
                Err(StoreReadError::Io)
            }
        })?
    }

    fn list_temps_later(&self, spg: SpgT) -> Result<Vec<Hobject>, StoreReadError> {
        // same listing as `list_temps` (temp objects sort before every object of the PG), refusable: the blocking form
        // ends the listing at a store error, a refusal is the wait
        let c = pg_coll(spg);
        let end = Ghobject::new(
            Hobject {
                pool: spg.pgid.pool as i64,
                ..Hobject::MIN()
            },
            Ghobject::NO_GEN,
            spg.shard,
        );
        self.reads_refusable(|| {
            let mut st = self.st.borrow_mut();
            let mut out = Vec::new();
            let mut cur = Ghobject::MIN();
            loop {
                let (v, n) = match st.list(&c, &cur, Some(&end), 256) {
                    Ok(x) => x,
                    Err(ObjError::WouldBlock) => return Err(StoreReadError::Later),
                    Err(_) => return Ok(out),
                };
                out.extend(v.into_iter().filter(|o| o.hobj.is_temp()).map(|o| o.hobj));
                match n {
                    Some(x) => cur = x,
                    None => return Ok(out),
                }
            }
        })?
    }

    fn boot_load_pg(&self, spg: SpgT) -> Result<Option<PersistedPg>, String> {
        meta::load(self, spg).map_err(|e| e.to_string())
    }

    fn pg_epoch(&self, spg: SpgT) -> Option<u32> {
        match meta::stored_epoch(self, spg) {
            Ok(e) => e,
            Err(e) => {
                self.fail(&format!("load pg {spg}"), &e);
                None
            }
        }
    }

    fn queue(&mut self, spg: SpgT, txn: &StoreTxn, token: u64) -> Queued {
        self.queue_txn(spg, txn, token)
    }

    fn poll_commits(&mut self, out: &mut Vec<(SpgT, u64)>) {
        self.poll_store(out);
    }

    fn end_pass(&mut self) {
        if self.failed.borrow().is_none() {
            self.st.borrow_mut().end_pass();
        }
    }

    fn failed(&self) -> Option<String> {
        self.failure()
    }

    fn comp_perf(&self) -> peering::store::CompPerf {
        let c = self.st.borrow().comp_counters();
        peering::store::CompPerf {
            ok: c.ok,
            rejected: c.rejected,
            sampled_out: c.sampled_out,
            gc_merged: c.gc_merged,
            decomp: c.decomp,
            comp_ns: c.comp_ns,
            decomp_ns: c.decomp_ns,
            staged_bytes: c.staged_bytes,
            zc_bytes: c.zc_bytes,
            crc_reused_bytes: c.crc_reused_bytes,
            placement_crc_reblocked_bytes: c.placement_crc_reblocked_bytes,
            placement_crc_hashed_bytes: c.placement_crc_hashed_bytes,
            probe_refused_admission: self.probe_refused[gate_why::ADMISSION as usize].get(),
            probe_refused_obj: self.probe_refused[gate_why::OBJ as usize].get(),
            probe_refused_log: self.probe_refused[gate_why::LOG as usize].get(),
            probe_refused_data: self.probe_refused[gate_why::DATA as usize].get(),
        }
    }

    fn removal_progress(&self) -> peering::store::RemovalProgress {
        let (pgs, objs_done, objs_left) = StoreAdapter::removal_progress(self);
        peering::store::RemovalProgress {
            pgs,
            objs_done,
            objs_left,
        }
    }

    fn step_removals(&self, bound_ns: u64) -> u64 {
        let queued = || -> u64 {
            if !self.removal_pending() {
                return 0; // the common case: no clock read per driver loop pass
            }
            // failed: nothing happens, the driver may idle (it polls again within its idle sleep)
            if self.failed.borrow().is_some() {
                return 0;
            }
            let was_in_flight = self.rm_flight.get().is_some();
            match StoreAdapter::step_removals(self, bound_ns) {
                // progress = this call queued a deletion txn; waiting for its durability (or for a cold page) is store I/O in
                // flight, which keeps the driver polling without spinning
                Ok(_) if !was_in_flight => self.rm_flight.get().map_or(0, |f| f.objs.max(1)),
                Ok(_) => 0,
                Err(e) => {
                    // a local store failure like any commit error: sticky, the OSD stops (the durable marker finishes the
                    // deletion at the next start)
                    self.fail("pg deletion", &e);
                    0
                }
            }
        }();
        self.apply_deferred(); // txns that waited for a deletion that has finished now
        queued
    }

    fn write_room(&self, spg: SpgT, bytes: u64, entries: u64) -> bool {
        self.st.borrow().write_room(&pg_coll(spg), bytes, entries)
    }

    fn request_exit_checkpoint(&mut self) -> Result<(), String> {
        if let Some(f) = self.failure() {
            return Err(format!("store failed: {f}"));
        }
        self.st
            .borrow_mut()
            .request_exit_checkpoint()
            .map_err(|e| e.to_string())
    }

    fn exit_checkpoint(&mut self) -> Result<bool, String> {
        if let Some(f) = self.failure() {
            return Err(format!("store failed: {f}"));
        }
        self.st
            .borrow_mut()
            .exit_checkpoint()
            .map_err(|e| e.to_string())
    }

    fn apply_room(&self, spg: SpgT, bytes: u64, entries: u64) -> bool {
        let st = self.st.borrow();
        #[cfg(feature = "test-knobs")]
        if self.deny_room_shard.get() == Some(st.pg_shard(spg.pgid.pool, spg.pgid.seed)) {
            return false;
        }
        st.apply_room(&pg_coll(spg), bytes, entries)
    }

    fn check_write(
        &self,
        spg: SpgT,
        middle: &bytes::Bytes,
        data: &bytes::Bytes,
    ) -> Result<(), WriteErr> {
        self.check_write_op(
            spg,
            middle.len(),
            data.len(),
            replwire::Transaction::expands_objects(middle, data).unwrap_or(false),
            || StoreOp::ApplyTxn {
                middle: middle.clone(),
                data: data.clone(),
            },
        )
    }

    fn check_write_split(
        &self,
        spg: SpgT,
        skel: &bytes::Bytes,
        refs: &[bytes::Bytes],
    ) -> Result<(), WriteErr> {
        let n = skel.len() + refs.iter().map(|r| r.len()).sum::<usize>();
        self.check_write_op(
            spg,
            0,
            n,
            replwire::Transaction::expands_objects(&[], skel).unwrap_or(false),
            || StoreOp::ApplyTxnSplit {
                skel: skel.clone(),
                refs: refs.to_vec(),
                hints: Vec::new(),
            },
        )
    }

    fn warm(&self, spg: SpgT, soid: &Hobject, off: u64, len: u64) -> bool {
        self.warm_probe(spg, gate_why::OBJ, |st| {
            st.warm(&pg_coll(spg), &gh(spg, soid), off, len)
        })
    }

    fn warm_rm(&self, spg: SpgT, soid: &Hobject) -> bool {
        self.warm_probe(spg, gate_why::OBJ, |st| {
            st.warm_rm(&pg_coll(spg), &gh(spg, soid))
        })
    }

    fn lease_open(&self, spg: SpgT) -> u64 {
        self.st.borrow_mut().lease_open(&pg_coll(spg)).unwrap_or(0)
    }

    fn lease_use(&self, lease: u64) {
        self.st.borrow_mut().lease_use(lease);
    }

    fn lease_open_client(&self, spg: SpgT) -> u64 {
        self.st
            .borrow_mut()
            .lease_open_client(&pg_coll(spg))
            .unwrap_or(0)
    }

    fn lease_use_client(&self, lease: u64, first: bool) {
        self.st.borrow_mut().lease_use_client(lease, first);
    }

    fn reads_later<R>(&self, lease: u64, f: impl FnOnce() -> R) -> R
    where
        Self: Sized,
    {
        // lease 0 keeps the lease in use: an EC run inside a client op's probes pins under the op's client lease
        let old = {
            let mut st = self.st.borrow_mut();
            if lease != 0 {
                st.lease_use(lease);
            }
            st.begin_nonblock()
        };
        let r = f();
        let mut st = self.st.borrow_mut();
        st.end_nonblock(old);
        if lease != 0 {
            st.lease_use(0);
        }
        r
    }

    fn reads_refusable<R>(&self, f: impl FnOnce() -> R) -> Result<R, StoreReadError>
    where
        Self: Sized,
    {
        // a scope of its own: a refusal inside is this run's (the EC reads map it to an errno), never the caller's
        let old = self.st.borrow_mut().begin_nonblock();
        let r = f();
        let mut st = self.st.borrow_mut();
        let refused = st.take_blocked();
        st.end_nonblock(old);
        if refused {
            Err(StoreReadError::Later)
        } else {
            Ok(r)
        }
    }

    fn lease_session<R>(
        &self,
        lease: u64,
        f: impl FnOnce() -> Result<R, StoreReadError>,
    ) -> Result<R, StoreReadError>
    where
        Self: Sized,
    {
        if lease == 0 {
            return f();
        }
        self.st.borrow_mut().lease_session(lease);
        let r = f();
        let refused = matches!(r, Err(StoreReadError::Later));
        self.st.borrow_mut().read_session(None, refused);
        r
    }

    fn lease_release(&self, lease: u64) {
        self.st.borrow_mut().lease_release(lease);
    }

    fn lease_release_pg(&self, spg: SpgT) {
        self.st.borrow_mut().lease_release_coll(&pg_coll(spg));
    }

    fn warm_log(&self, spg: SpgT, head: Eversion) -> bool {
        // No shard write gate (adr 0082 am. 2): a write behind parked txns of other PGs queues behind them in the FIFO;
        // its own PG's parked txns do not hold the append (it queues behind them, adr 0082 am. 5); a big txn's size
        // pre-flight refuses while the FIFO is non-empty (`Store::check_txn`, non-blocking).
        let next = Eversion::new(head.epoch, head.version.saturating_add(1));
        let k = meta::log_key(next);
        self.warm_probe(spg, gate_why::LOG, |st| {
            st.warm_omap_append(&pg_coll(spg), &pgmeta(spg), &[k.as_slice()])
        })
    }

    fn lazy_info(&self) -> bool {
        self.lazy_info
    }

    fn set_dedup_zero_objects(&self, on: bool) {
        self.dd_zero.set(on);
    }

    /// Every read makes progress: at least one block of data, at least one omap key.
    fn set_scrub_op_age(&self, ns: u64) {
        StoreAdapter::set_scrub_op_age(self, ns);
    }

    fn take_slow_scrub_ops(&self) -> (u64, u64) {
        StoreAdapter::take_slow_scrub_ops(self)
    }

    fn set_slow_io_ms(&self, ms: u64) {
        StoreAdapter::set_slow_io_ms(self, ms);
    }

    fn note_pass(&self, now: u64) {
        StoreAdapter::note_pass(self, now);
    }

    fn take_slow_io(&self) -> (u64, u64) {
        StoreAdapter::take_slow_io(self)
    }

    fn bg_calm(&self) -> bool {
        StoreAdapter::bg_calm(self)
    }

    fn set_deep_scrub_reads(&self, stride: u64, keys: u64) {
        self.scrub_stride.set(stride.max(store::BLK as u64));
        self.scrub_keys
            .set(usize::try_from(keys.max(1)).unwrap_or(usize::MAX));
    }

    fn set_dedup_min_object(&self, bytes: u64) {
        self.dd_min.set(bytes);
    }

    fn dedup_write_cfg(&self, spg: SpgT) -> Option<peering::store::DedupWriteCfg> {
        self.wrec_cfg(spg)
    }

    fn dedup_admit(&self, bytes: &[u8]) -> Option<peering::store::DedupTicket> {
        self.wrec_admit(bytes)
    }

    fn dedup_cand_push(&self, spg: SpgT, interval: u32, cand: peering::store::DedupCand) {
        self.wrec_push(spg, interval, cand);
    }

    fn dedup_write_pending(&self) -> bool {
        self.wrec.pending()
    }

    fn dedup_write_run(&self, client_busy: bool, live: &dyn Fn(SpgT, u32) -> bool) -> bool {
        self.wrec_run(client_busy, live)
    }

    fn set_dedup_write_records(&self, on: bool) {
        self.wrec_set(on);
    }

    fn set_dedup_write_budget(&self, bytes: u64) {
        self.wrec.set_cap(bytes);
        self.st.borrow_mut().set_write_cache_budget(bytes);
    }

    fn set_dedup_write_slice(&self, bytes: usize) {
        self.wrec.set_slice(bytes);
    }

    fn dedup_list(
        &self,
        r: &peering::store::DedupListReq,
    ) -> Option<Result<peering::store::DedupListPart, String>> {
        Some(self.dedup_list_local(r))
    }

    fn dedup_stats_step(
        &self,
        pool: i64,
        s: &mut peering::store::DedupStats,
    ) -> Result<bool, peering::store::StoreReadError> {
        self.dedup_stats_step_local(pool, s)
    }

    fn dedup_stats_end(&self, s: &mut peering::store::DedupStats) {
        self.dedup_stats_end_local(s);
    }

    fn dedup_skipped(&self) -> peering::store::DedupSkipped {
        peering::store::DedupSkipped {
            zero: self.dd_stats.zero_skipped.get(),
            small: self.dd_stats.small_skipped.get(),
            large: self.dd_stats.large_skipped.get(),
            current: self.dd_stats.current_skipped.get(),
            wrec: self.wrec_counters(),
            ec_hashed: self.dd_stats.ec_hashed.get(),
            ec_recorded: self.dd_stats.ec_recorded.get(),
            ec_incomplete: self.dd_stats.ec_incomplete.get(),
            ec_version_mismatch: self.dd_stats.ec_version_mismatch.get(),
            ecfp_dropped: self.dd_stats.ecfp_dropped.get(),
        }
    }

    fn dedup_clear_start(&self, pool: i64) -> Option<u64> {
        self.dedup_clear_start_local(pool)
    }

    fn dedup_clear_poll(&self) -> Option<(u64, Result<(), String>)> {
        self.dedup_clear_poll_local()
    }

    fn dedup_wall_ns(&self) -> Option<u64> {
        Some(dedup::now_ns())
    }

    fn dedup_record_pending(&self, spg: SpgT, key: &[u8]) -> bool {
        self.dd_fences
            .borrow()
            .values()
            .any(|(s, k)| *s == spg && k == key)
    }

    fn dedup_record_del(&self, spg: SpgT, key: &[u8], incarnation: u64) -> bool {
        self.dedup_record_del_local(spg, key, incarnation)
    }

    fn unref_added(&self) -> u64 {
        self.st.borrow().unref_added()
    }

    fn unref_scan(
        &self,
        after: Option<&[u8]>,
        max: usize,
    ) -> Result<Vec<peering::store::UnrefRec>, peering::store::UnrefScanErr> {
        self.unref_scan_local(after, max)
    }

    fn dedup_kv_del(&self, shard: u32, key: &[u8]) -> bool {
        self.dedup_kv_del_local(shard, key)
    }

    fn pend_added(&self) -> u64 {
        self.st.borrow().pend_added()
    }

    fn pend_scan(
        &self,
        after: Option<&[u8]>,
        max: usize,
    ) -> Result<Vec<peering::store::PendRec>, peering::store::UnrefScanErr> {
        self.pend_scan_local(after, max)
    }

    fn pend_del(&self, spg: SpgT, oid: &Hobject) -> Option<bool> {
        self.pend_del_local(spg, oid)
    }

    fn scrub_role(&self, spg: SpgT, primary: bool) {
        self.set_scrub_primary(spg, primary);
    }

    fn set_pool_reformat(&self, pool: u64, engines: &str) -> Vec<String> {
        let (e, unknown) = reformat::Engines::parse(engines);
        self.set_pool_engines(pool, e);
        unknown
    }

    fn set_dedup_tiers(&self, pools: std::collections::BTreeSet<u64>) {
        *self.dedup_tiers.borrow_mut() = pools;
    }

    fn is_dedup_tier(&self, pool: u64) -> bool {
        self.dedup_tiers.borrow().contains(&pool)
    }

    fn set_pool_compression(&self, pool: u64, o: &peering::store::PoolCompOpts) {
        use store::compress::{Alg, Mode, PoolComp};
        let mode = Mode::parse(&o.mode);
        // classic default algorithm: snappy; an unknown name stores uncompressed
        let alg = if o.algorithm.is_empty() {
            Some(Alg::Snappy)
        } else {
            Alg::parse(&o.algorithm)
        };
        let pc = match alg {
            Some(alg) if mode != Mode::None => {
                let mut p = PoolComp::new(mode, alg);
                if o.required_ratio > 0.0 {
                    p.ratio_permille = (o.required_ratio.clamp(0.0, 1.0) * 1000.0) as u32;
                }
                if o.min_blob > 0 {
                    p.min_blob = o.min_blob.min(1 << 24) as u32;
                }
                if o.max_blob > 0 {
                    p.max_blob = o.max_blob.min(1 << 24) as u32;
                }
                Some(p)
            }
            _ => None,
        };
        self.set_pool_comp(pool, pc);
    }

    /// Probing every write costs ~2 us of a ~9 us write on a warm cache: probe only while the shard's tree cache is
    /// missing (a page load happened in the last 256 probes' worth of writes), its queue holds txns or lacks headroom.
    fn probe_cold_for(&self, spg: SpgT) -> bool {
        let store = self.st.borrow();
        if !store.admission_ready_for(&pg_coll(spg))
            || store.shard_queued(&pg_coll(spg)).unwrap_or(true)
        {
            return true;
        }
        let Ok(loads) = store.shard_page_loads(&pg_coll(spg)) else {
            return true;
        };
        let (seen, budget) = &self.cold_shards[store.shard_of(&pg_coll(spg))];
        if loads != seen.get() {
            seen.set(loads);
            budget.set(256);
        }
        let remaining = budget.get();
        if remaining == 0 {
            return false;
        }
        budget.set(remaining - 1);
        true
    }

    fn warm_data(&self, spg: SpgT, soid: &Hobject, off: u64, len: u64) -> bool {
        self.warm_probe(spg, gate_why::DATA, |st| {
            st.warm_data(&pg_coll(spg), &gh(spg, soid), off, len)
        })
    }

    fn warm_clone_src(&self, spg: SpgT, soid: &Hobject, off: u64, len: u64) -> bool {
        self.st
            .borrow_mut()
            .warm_clone_src(&pg_coll(spg), &gh(spg, soid), off, len)
            .unwrap_or(true)
    }

    fn take_wake(&mut self) -> bool {
        self.st.borrow_mut().take_wake()
    }

    fn pool_take(&self, out: &mut Vec<peering::PoolMsg>) {
        use peering::PoolMsg as P;
        use store::lend::LendMsg as L;
        let mut st = self.st.borrow_mut();
        if !st.lend_active() {
            return;
        }
        let mut v = Vec::new();
        st.take_lend_out(&mut v);
        out.extend(v.into_iter().map(|m| match m {
            L::Request { shard, short } => P::Request { shard, short },
            L::Grant {
                shard,
                slot,
                phys,
                pool,
            } => P::Grant {
                shard,
                slot,
                phys,
                pool,
            },
            L::Deny { shard, pool } => P::Deny { shard, pool },
            L::Return { shard, slot, phys } => P::Return { shard, slot, phys },
            L::Grew { shard, pool } => P::Grew { shard, pool },
            L::Size {
                shard,
                pool,
                spare,
                target,
                prog,
            } => P::Size {
                shard,
                pool,
                spare,
                target,
                prog,
            },
            L::Spare {
                shard,
                chunks,
                prog,
            } => P::Spare {
                shard,
                chunks,
                prog,
            },
        }));
    }

    fn pool_in(&self, m: peering::PoolMsg) {
        use peering::PoolMsg as P;
        use store::lend::LendMsg as L;
        self.st.borrow_mut().lend_in(match m {
            P::Request { shard, short } => L::Request { shard, short },
            P::Grant {
                shard,
                slot,
                phys,
                pool,
            } => L::Grant {
                shard,
                slot,
                phys,
                pool,
            },
            P::Deny { shard, pool } => L::Deny { shard, pool },
            P::Return { shard, slot, phys } => L::Return { shard, slot, phys },
            P::Grew { shard, pool } => L::Grew { shard, pool },
            P::Size {
                shard,
                pool,
                spare,
                target,
                prog,
            } => L::Size {
                shard,
                pool,
                spare,
                target,
                prog,
            },
            P::Spare {
                shard,
                chunks,
                prog,
            } => L::Spare {
                shard,
                chunks,
                prog,
            },
        });
    }

    fn take_wake_set(&mut self, ws: &mut peering::wake::WakeSet) -> bool {
        let toks = &mut self.wake_toks;
        toks.clear();
        let mut all = false;
        let any = self.st.borrow_mut().take_wake_set(toks, &mut all);
        ws.all |= all;
        for &t in toks.as_slice() {
            ws.push(t);
        }
        any
    }

    fn diag(&self) -> String {
        self.st.try_borrow().map(|s| s.diag()).unwrap_or_default()
    }

    fn io_quiet(&self) -> bool {
        // a job waiting for its txn or for store progress after a refusal keeps nothing busy: the store is not quiet while
        // what it waits for is in flight, and the poll that completes it runs the job (`drive_jobs`)
        self.failed.borrow().is_none()
            && self.jobs.borrow().front().is_none_or(|j| {
                !j.runnable(|| {
                    self.st
                        .try_borrow()
                        .map_or_else(|_| Default::default(), |s| s.progress())
                })
            })
            && self.deferred_idle()
            && self.deferred_done.borrow().is_empty()
            && self.foreign.acked.borrow().is_empty()
            && self.dd_clear.borrow().is_empty()
            && self.dd_clear_done.borrow().is_empty()
            && self.removing.borrow().is_empty()
            // an import batch waits for its predecessor's ack (the store is busy) or for a job (as above), else it runs
            && self.imported.borrow().is_empty()
            && self
                .imports
                .borrow()
                .iter()
                .all(|(s, q)| q.batches.is_empty() || q.flight.is_some() || self.job_holds(*s))
            && self.st.try_borrow().is_ok_and(|s| s.quiet())
    }

    fn set_owner_wake(&mut self, w: std::sync::Arc<dyn Fn() + Send + Sync>) {
        if let Ok(s) = self.st.try_borrow() {
            s.set_owner_wake(w);
        }
    }

    fn handed_completion(&self) -> bool {
        // An unexpected outstanding borrow means "cannot prove idle": do not sleep.
        self.st.try_borrow().map_or(true, |s| s.handed_completion())
    }

    fn io_wait_hint(&mut self) -> Option<std::time::Duration> {
        if self.failed.borrow().is_some()
            || !self.deferred_idle()
            || !self.deferred_done.borrow().is_empty()
            || !self.removing.borrow().is_empty()
            || !self.imported.borrow().is_empty()
        {
            return None;
        }
        self.st.try_borrow_mut().ok()?.wait_hint()
    }

    fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes.borrow_mut())
    }

    fn gc_orphans_after_load(&mut self) {
        if let Err(e) = self.gc_orphans() {
            self.fail("gc orphan collections", &e);
        }
    }

    fn place(&self, pgid: denc::types::PgT, shard: u32) {
        // No queue barrier (adr 0756 step 7): the store routes a txn by the placement when it is queued and resolves its
        // collection's shard again when it stages, so a placement may change only while no txn of the PG is queued under
        // the old one. That holds without draining: a migration source's txns all queue before its deletion marker and
        // the placement waits for that deletion (below); a destination's import batches wait for the placement
        // (`drive_import`); an arriving PG placed without data has no txn here; an undone import's batches queue
        // before its deletion.
        if self.removing.borrow().iter().any(|s| s.pgid == pgid) {
            // the old copy of the PG is still being deleted here: its deletion txns must keep resolving to the shard that
            // holds its collection (a migrated PG's new placement is a shard of another core, not mounted here), so the
            // placement follows the finished deletion
            self.pending_place.borrow_mut().insert(pgid, shard);
            return;
        }
        self.st
            .borrow_mut()
            .set_placement(pgid.pool, pgid.seed, shard);
    }

    fn shards(&self) -> u32 {
        self.st.borrow().nshards() as u32
    }

    fn shard_of_pg(&self, pgid: denc::types::PgT) -> Option<u32> {
        Some(self.st.borrow().pg_shard(pgid.pool, pgid.seed))
    }

    fn mig_export(
        &self,
        spg: SpgT,
        cur: &mut peering::store::ExportCursor,
        budget: usize,
    ) -> Result<(Vec<peering::store::MigOp>, bool), peering::store::MigError> {
        self.mig_export_r(spg, cur, budget)
    }

    fn mig_import(
        &self,
        spg: SpgT,
        ops: Vec<peering::store::MigOp>,
        token: u64,
    ) -> Result<(), peering::store::MigImportError> {
        use peering::store::MigImportError as E;
        self.import_queue(spg, ops, token).map_err(|e| match e {
            ObjError::NoSpace => E::NoSpace,
            e => E::Failed(e.to_string()),
        })
    }

    fn mig_poll(&self, out: &mut Vec<(SpgT, u64, Result<(), peering::store::MigImportError>)>) {
        out.append(&mut self.imported.borrow_mut());
    }

    fn mig_size(
        &self,
        spg: SpgT,
        cur: &mut peering::store::SizeCursor,
        budget: usize,
    ) -> Result<Option<u64>, peering::store::MigError> {
        self.mig_size_r(spg, cur, budget)
    }

    fn progress(&self) -> peering::store::StoreProgress {
        self.mig_progress()
    }

    fn mig_gen(&self, spg: SpgT) -> Result<u64, String> {
        StoreAdapter::mig_gen(self, spg).map_err(|e| e.to_string())
    }

    fn mig_complete(&self, spg: SpgT) -> bool {
        self.pg_is_complete(spg)
    }

    fn mig_pgs(
        &self,
        cur: &mut peering::store::PgListCursor,
        batch: usize,
    ) -> Result<(Vec<SpgT>, bool), peering::store::MigError> {
        self.mig_pgs_r(cur, batch)
    }

    fn mig_pgs_release(&self, cur: &mut peering::store::PgListCursor) {
        self.mig_pgs_release(cur);
    }

    fn refusal_reasons(&self) -> Vec<(u32, String)> {
        self.st.borrow().refusal_reasons()
    }

    /// The source copy of a migrated PG, or an undone import: queues the REMOVE marker and the deletion (no inline
    /// delete on the core's loop); `step_removals` deletes the objects in slices, a NoSpace pause waits instead of
    /// failing, and a crash or stop resumes from the marker (`resume_removals`). Import batches not queued yet are
    /// dropped; the one in flight queues before the marker.
    fn mig_remove(&self, spg: SpgT) -> Result<(), String> {
        self.import_drop(spg);
        self.remove_pg_async(spg, false).map_err(|e| e.to_string())
    }

    fn admission_ready(&self) -> bool {
        self.st.borrow().admission_ready()
    }

    fn bg_ns(&self) -> u64 {
        self.st.borrow().bg_ns() + self.rm_step_ns.get()
    }

    fn pre_write(&self, spg: SpgT, piece: &bytes::Bytes) -> Option<peering::store::PreTicket> {
        if !self.pre_pool(spg.pgid.pool) {
            return None;
        }
        let (shard, id) = self
            .st
            .borrow_mut()
            .pre_write(&pg_coll(spg), piece)?
            .parts();
        Some(peering::store::PreTicket { shard, id })
    }

    fn pre_piece(&self) -> usize {
        self.st.borrow().pre_piece()
    }

    fn pre_pool(&self, pool: u64) -> bool {
        !self.pool_comp.borrow().contains_key(&pool)
    }

    fn pre_closed(&self) -> u64 {
        self.st.borrow().pre_closed()
    }

    fn pre_open(&self, t: peering::store::PreTicket) -> bool {
        self.st
            .borrow()
            .pre_open(store::obj::PreTicket::from_parts(t.shard, t.id))
    }

    fn pre_release(&self, t: peering::store::PreTicket) {
        self.st
            .borrow_mut()
            .pre_release(store::obj::PreTicket::from_parts(t.shard, t.id));
    }
    fn admission_ready_for(&self, spg: SpgT) -> bool {
        #[cfg(feature = "test-knobs")]
        if self.deny_admission_shard.get()
            == Some(self.st.borrow().pg_shard(spg.pgid.pool, spg.pgid.seed))
        {
            return false;
        }
        // The txns that wait for a PG deletion reached their bound: the PGs whose txns wait take no new input until the
        // paced deletion drains the set. Back-pressure instead of a fail-stop (adr 0175).
        if self.deferred.borrow().len() >= DEFERRED_MAX && self.behind_deferred(spg) {
            return false;
        }
        self.st.borrow().admission_ready_for(&pg_coll(spg))
    }

    fn mig_reserve(&self, pgid: denc::types::PgT, shard: u32, bytes: u64) -> bool {
        StoreAdapter::mig_reserve(self, pgid, shard, bytes)
    }

    fn mig_release_all(&self) {
        StoreAdapter::mig_release_all(self)
    }

    fn mig_rooms(&self) -> Vec<(u32, u64)> {
        self.st.borrow().mig_rooms()
    }

    fn mig_want(&self, shard: u32, bytes: u64) {
        self.st.borrow_mut().mig_want(shard, bytes);
    }

    fn request_checkpoint(&mut self) {
        self.st.borrow_mut().request_checkpoint();
    }

    fn cache_status(&self) -> Vec<(&'static str, u64)> {
        self.st.borrow().cache_status()
    }

    fn drop_caches(&mut self) -> Vec<(&'static str, u64)> {
        let d = self.st.borrow_mut().drop_caches();
        vec![
            ("dropped_tree_pages", d.tree_pages),
            ("dropped_tree_bytes", d.tree_bytes),
            ("dropped_data_bytes", d.data_bytes),
            ("dropped_other_bytes", d.decomp_bytes + d.omap_run_bytes),
        ]
    }

    fn olsm_inventory(&self, detail: bool) -> String {
        self.st.borrow().olsm_inventory_value(detail).to_string()
    }

    fn store_census(&mut self, request: bool) -> Vec<(&'static str, u64)> {
        let mut st = self.st.borrow_mut();
        if request {
            st.request_census();
        }
        let (c, seq) = st.census();
        let r = st.rc_stats();
        vec![
            ("census_seq", seq),
            ("objects", c.objects),
            ("records", c.records),
            ("plain_blocks", c.plain_blocks),
            ("chunks", c.chunks),
            ("chunk_blocks", c.chunk_blocks),
            ("comp_logical_blocks", c.comp_logical),
            ("windows", c.windows),
            ("cut_chunks", c.cut_chunks),
            ("cut_live_blocks", c.cut_live),
            ("cut_span_blocks", c.cut_span),
            ("unc_objects", c.unc_objects),
            ("unc_records", c.unc_records),
            ("unc_blocks", c.unc_blocks),
            ("recompact_sweeps", r.sweeps),
            ("recompact_chunks", r.chunks),
            ("recompact_freed_blocks", r.freed_blocks),
            ("recompact_new_blocks", r.new_blocks),
            ("recompact_no_gain", r.no_gain),
            ("recompact_skipped", r.skipped),
        ]
    }

    fn store_counters(&self) -> Vec<(&'static str, bool, u64)> {
        self.st.borrow().perf_counters()
    }

    fn mem_pools(&self) -> Vec<(&'static str, u64, u64)> {
        let m = self.st.borrow().mem();
        let t = &m.tree;
        vec![
            (
                "nvme_tree_pages",
                t.pages,
                t.page_bytes + t.touched_bytes + t.slab_bytes,
            ),
            ("nvme_tree_free_slots", t.free_slots, t.free_bytes),
            ("nvme_point_cache", m.point_entries, m.point_bytes),
            ("nvme_delta_chains", t.chains, t.chain_bytes),
            ("nvme_tree_dependencies", 0, t.dependency_bytes),
            ("nvme_alloc_bitmaps", m.alloc_chunks, m.alloc_bytes),
            // a counter, not memory: heap allocations of allocator chunks on the write path (should stay 0)
            ("nvme_alloc_pool_misses", m.alloc_pool_misses, 0),
            ("nvme_ckpt_arena", 0, m.ckpt_bytes),
            ("nvme_omap_runs", m.run_entries, m.run_bytes),
            ("nvme_olsm_memtables", 0, m.olsm_memtable_bytes),
            ("nvme_olsm_run_cache", 0, m.olsm_cache_bytes),
            ("nvme_olsm_run_meta", 0, m.olsm_meta_bytes),
            (
                "nvme_free_lists",
                m.free_q_extents + m.limbo_extents + t.dead + t.retired,
                0,
            ),
            (
                "nvme_wal_units",
                m.ring_units + m.pipeline_units,
                m.pipeline_bytes,
            ),
        ]
    }

    fn free_report(&self) -> Option<(u64, Vec<(u64, u64)>)> {
        let st = self.st.borrow();
        Some((st.data_blocks() * store::BLK as u64, st.free_extents()))
    }

    fn space(&self) -> Option<peering::Space> {
        let s = self.st.borrow().statfs();
        Some(peering::Space {
            total: s.total_bytes,
            available: s.avail_bytes,
            // DATA matches the control core's NvmeMeta report. Metadata and the fullness charge are
            // accounted separately; charging them here inflates DATA on every worker core.
            allocated: s.real_used_bytes.saturating_sub(s.real_meta_bytes),
            internal_metadata: s.meta_used_bytes,
            pooled: s.pooled,
            fullest: f64::from(s.fullest_shard_pct) / 100.0,
        })
    }

    fn space_shards(&self) -> Vec<ShardSpace> {
        let st = self.st.borrow();
        let pooled = st.statfs().pooled;
        st.shards
            .iter()
            .map(|s| {
                let f = s.sh.statfs();
                let used = (f.fill_ratio() * f.data_blocks as f64) as u64 * store::BLK as u64;
                let allocated =
                    (f.used_blocks() * store::BLK as u64).saturating_sub(f.meta_in_data_bytes());
                let total = f.data_blocks * store::BLK as u64;
                ShardSpace {
                    shard: s.idx,
                    space: peering::Space {
                        total,
                        available: total - used,
                        allocated,
                        internal_metadata: f.meta_used * f.meta_bpp * store::BLK as u64,
                        pooled,
                        fullest: f.pooled_fill_ratio(),
                    },
                    data_used_bytes: f.data_used * store::BLK as u64,
                    data_held_bytes: f.data_held * store::BLK as u64,
                    data_reserved_bytes: f.data_reserved * store::BLK as u64,
                    data_reserve_bytes: f.data_reserve * store::BLK as u64,
                    meta_used_pages: f.meta_used,
                    meta_cell_used_pages: f.meta_cell_used,
                    meta_base_pages: f.meta_base_pages,
                    meta_cell_blocks: f.meta_cell_blocks,
                    meta_blocks_per_page: f.meta_bpp,
                    meta_dirty_pages: f.dirty_pages,
                    meta_run_pages: f.run_pages,
                    meta_usable_pages: f.meta_usable_pages(),
                    meta_grow_blocked: f.meta_grow_blocked,
                    elastic: f.elastic,
                    meta_growth_failure: s
                        .sh
                        .last_meta_growth_failure()
                        .map(peering_meta_growth_failure),
                }
            })
            .collect()
    }

    fn recovery_info_checked(
        &self,
        spg: SpgT,
        soid: &Hobject,
    ) -> Result<ObjectRecoveryInfo, StoreReadError> {
        let oi = self.read_oi(spg, soid)?;
        // a clone carries its head's SnapSet (spec replication 6.2): the receiver derives the mapper entry from it
        let ss_src = if peering::snaps::is_clone(soid) {
            let mut h = soid.clone();
            h.snap = denc::types::SnapId::NOSNAP;
            h
        } else {
            soid.clone()
        };
        let ss = match self.xattr(spg, &ss_src, b"snapset") {
            Ok(Some(b)) => denc::from_slice::<SnapSet>(&b).map_err(|e| {
                self.note_damage(format!(
                    "pg {spg}: snapset of {} undecodable: {e}",
                    oname(&ss_src)
                ));
                StoreReadError::Corrupt
            })?,
            Ok(None) => SnapSet::default(),
            Err(e) => return Err(read_err(e)),
        };
        let (c, g) = (pg_coll(spg), gh(spg, soid));
        let mut st = self.st.borrow_mut();
        let size = match st.stat(&c, &g) {
            Ok(Some(s)) => s.size,
            Ok(None) => return Err(StoreReadError::NoObject),
            Err(e) => return Err(read_err(e)),
        };
        Ok(ObjectRecoveryInfo {
            soid: soid.clone(),
            version: oi.version,
            size,
            copy_subset: BTreeMap::from([(0, size)]),
            clone_subset: BTreeMap::new(),
            object_exist: true,
            // omap keys are not counted (adr 0610); the push is chunked by key cursor
            num_omap_keys: 0,
            oi,
            ss,
        })
    }

    fn build_push(
        &self,
        spg: SpgT,
        ri: &ObjectRecoveryInfo,
        before: &ObjectRecoveryProgress,
        max_chunk: u64,
        max_omap_entries: usize,
    ) -> Result<PushOp, StoreReadError> {
        let (c, g) = (pg_coll(spg), gh(spg, &ri.soid));
        let size = self
            .st
            .borrow_mut()
            .stat(&c, &g)
            .map_err(read_err)?
            .ok_or(StoreReadError::NoObject)?
            .size;
        // the first chunk reads all xattrs anyway: object_info comes from them (same checks as read_oi)
        let (oi, attrs) = if before.first {
            if self.removal_queued(spg) {
                return Err(StoreReadError::NoObject);
            }
            let r = self.st.borrow_mut().getattrs(&c, &g);
            let oi = self.decode_oi(
                spg,
                &ri.soid,
                r.as_ref()
                    .map(|m| m.get(b"_".as_slice()).map(Vec::as_slice)),
            )?;
            (oi, r.unwrap_or_default())
        } else {
            (self.read_oi(spg, &ri.soid)?, BTreeMap::new())
        };
        if oi.version != ri.version {
            return Err(StoreReadError::VersionMismatch);
        }
        let mut after = before.clone();
        let mut budget = max_chunk;
        let mut op = PushOp {
            soid: ri.soid.clone(),
            version: ri.version,
            recovery_info: ri.clone(),
            before_progress: before.clone(),
            ..Default::default()
        };
        let mut st = self.st.borrow_mut();
        // a linked object (dedup linking, doc/spec/dedup-linking.md 8) has no data blocks: its data range goes as one
        // sparse hole (no store read, nothing on the wire), the link attr travels with the attrs and the target frees
        // the range (zero) and gets `F_LINK` from the attr
        let linked = st.is_linked(&c, &g).map_err(read_err)?.unwrap_or(false);
        if before.first {
            op.omap_header = st.omap_header(&c, &g).map_err(read_err)?;
            op.attrset.extend(attrs);
            after.first = false;
        }
        if !before.omap_complete {
            let (kv, next) = st
                .omap_recovery_range(&c, &g, &before.omap_recovered_to, max_omap_entries, budget)
                .map_err(read_err)?;
            for (k, v) in kv {
                budget = budget.saturating_sub((k.len() + v.len()) as u64);
                op.omap_entries.insert(k, v);
            }
            if let Some(next) = next {
                after.omap_recovered_to = next;
            } else {
                after.omap_complete = true;
            }
        }
        let range_end = ri
            .copy_subset
            .iter()
            .map(|(s, l)| s.saturating_add(*l))
            .max()
            .unwrap_or(0);
        if linked {
            // EC pools never link (DEDUP refuses EC user pools; EC shards are pushed by ecrec, not here)
            debug_assert_eq!(spg.shard, denc::types::ShardId::NO_SHARD);
            if range_end > size {
                return Err(StoreReadError::Corrupt);
            }
            after.data_recovered_to = range_end;
        } else if budget > 0 && !ri.copy_subset.is_empty() {
            // one chunk per copy_subset range, concatenated in interval order (= `data`, spec 6.2)
            let mut parts: Vec<bytes::Bytes> = Vec::new();
            for (&off, &len) in &ri.copy_subset {
                let end = off.checked_add(len).ok_or(StoreReadError::Corrupt)?;
                if end <= after.data_recovered_to {
                    continue;
                }
                let start = off.max(after.data_recovered_to);
                let to = end.min(start.saturating_add(budget));
                if to > size {
                    return Err(StoreReadError::Corrupt);
                }
                if to > start {
                    let bytes = st.read(&c, &g, start, to - start).map_err(read_err)?;
                    if bytes.len() as u64 != to - start {
                        return Err(StoreReadError::Corrupt);
                    }
                    parts.push(bytes.into());
                    op.data_included.insert(start, to - start);
                    budget -= to - start;
                }
                after.data_recovered_to = to;
                if budget == 0 {
                    break;
                }
            }
            if parts.len() > 1 {
                let mut v = Vec::with_capacity(parts.iter().map(bytes::Bytes::len).sum());
                for p in &parts {
                    v.extend_from_slice(p);
                }
                op.data = v.into();
            } else if let Some(p) = parts.pop() {
                op.data = p;
            }
        } else if ri.copy_subset.is_empty() {
            after.data_recovered_to = 0;
        }
        if after.data_recovered_to >= range_end {
            after.data_complete = true;
        }
        // A multi-chunk receiver builds a fresh temp object: even clean omap must
        // be sent before that temp can replace the live copy (replication.md 6.3).
        if before.first && before.omap_complete && !after.data_complete {
            after.omap_complete = false;
        }
        op.after_progress = after;
        Ok(op)
    }

    fn list_objects(
        &self,
        spg: SpgT,
        begin: &Hobject,
        _min: usize,
        max: usize,
    ) -> Result<peering::ObjListing, StoreReadError> {
        let c = pg_coll(spg);
        let mut out = peering::ObjListing::empty();
        if self.removal_queued(spg) {
            return Ok(out); // being deleted: empty, never the old objects (`deferred`)
        }
        let mut cur = gh(spg, begin);
        // no partial list: callers must not derive anything from a scan that did not finish; a refused non-blocking read
        // (`reads_later`) is `Later`, never damage: the caller lists again after the store wake
        let fail = |e: ObjError| {
            if !matches!(e, ObjError::WouldBlock) {
                self.note_damage(format!("pg {spg}: list objects: {e}"));
            }
            read_err(e)
        };
        let exists = self.st.borrow_mut().coll_exists(&c);
        if !exists.map_err(fail)? {
            return Ok(out);
        }
        loop {
            let r = self.st.borrow_mut().list(&c, &cur, None, 64);
            let (objs, next) = r.map_err(fail)?;
            for o in objs {
                if !is_user_object(&o) {
                    continue;
                }
                if out.objs.len() + out.corrupt.len() >= max {
                    out.next = o.hobj;
                    return Ok(out);
                }
                match self.read_oi(spg, &o.hobj) {
                    Ok(oi) => out.objs.push((o.hobj, oi.version)),
                    Err(StoreReadError::Corrupt) => out.corrupt.push(o.hobj),
                    Err(StoreReadError::Later) => return Err(StoreReadError::Later),
                    // listed a moment ago and gone / unreadable: the scan cannot be trusted
                    Err(_) => return Err(StoreReadError::Io),
                }
            }
            match next {
                Some(n) => cur = n,
                None => return Ok(out),
            }
        }
    }

    fn object_version(&self, spg: SpgT, soid: &Hobject) -> Result<Eversion, StoreReadError> {
        self.read_oi(spg, soid).map(|oi| oi.version)
    }

    #[cfg(feature = "lab-object-blocks")]
    fn object_blocks(
        &self,
        spg: SpgT,
        soid: &Hobject,
    ) -> Result<Option<peering::store::ObjectBlocks>, StoreReadError> {
        // non-blocking (`adr 0756` step 10 form R): a cold page submits its read and the command asks again after the
        // store wake, never waiting for the device on an event-loop core
        let r = self.reads_later(0, || {
            self.st
                .borrow_mut()
                .object_blocks(&pg_coll(spg), &gh(spg, soid))
        });
        match r {
            Ok(Some(b)) => Ok(Some(peering::store::ObjectBlocks {
                size: b.size,
                inline: b.inline,
                device: b.device,
                lba_size: b.lba_size,
                extents: b
                    .extents
                    .into_iter()
                    .map(|e| peering::store::ObjectExtent {
                        offset: e.offset,
                        length: e.length,
                        pba: e.pba,
                        blocks: e.blocks,
                        compressed: e.compressed,
                        shared: e.shared,
                        crc: e.crc,
                    })
                    .collect(),
            })),
            Ok(None) => Ok(None),
            Err(ObjError::WouldBlock) => Err(StoreReadError::Later),
            Err(e) => Err(read_err(e)),
        }
    }

    fn omap_keys_over(
        &self,
        spg: SpgT,
        soid: &Hobject,
        limit: u64,
    ) -> Result<bool, StoreReadError> {
        // keys only (no values copied); at least one key is admitted, like the recovery scan
        let limit = usize::try_from(limit).unwrap_or(usize::MAX).max(1);
        self.st
            .borrow_mut()
            .omap_range(
                &pg_coll(spg),
                &gh(spg, soid),
                &[],
                &[],
                limit,
                usize::MAX,
                false,
            )
            .map(|(_, more)| more)
            .map_err(|e| match e {
                ObjError::NoEnt | ObjError::NoColl => StoreReadError::NoObject,
                e => read_err(e),
            })
    }

    fn reset_scrub(&self, spg: SpgT) {
        self.reset_scrub_state(spg);
        self.ecfp_reset(spg);
    }

    fn dedup_ec_enabled(&self, pool: u64) -> bool {
        self.reformat_engines(pool).collect_csum
    }

    fn scrub_ec_fp(&self, spg: SpgT, role: Option<peering::ecfp::EcFpRole>) {
        self.ecfp_set_role(spg, role);
    }

    fn scrub_ec_fp_take(&self, spg: SpgT) -> Vec<replwire::EcFpEntry> {
        self.ecfp_take(spg)
    }

    fn dedup_ec_eligible(&self, size: u64, count: bool) -> bool {
        self.ec_eligible(size, count)
    }

    fn dedup_record_ec(
        &self,
        spg: SpgT,
        oid: &Hobject,
        f: &[u8; 32],
        all_zero: bool,
        version: denc::types::Eversion,
    ) {
        self.ecfp_record(spg, oid, f, all_zero, version);
    }

    fn dedup_ec_event(&self, e: peering::store::EcFpEvent) {
        use peering::store::EcFpEvent;
        let c = match e {
            EcFpEvent::Incomplete => &self.dd_stats.ec_incomplete,
            EcFpEvent::VersionMismatch => &self.dd_stats.ec_version_mismatch,
            EcFpEvent::Dropped => &self.dd_stats.ecfp_dropped,
        };
        c.set(c.get() + 1);
    }

    fn build_scrub_map(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
        deep: bool,
        max_objects: usize,
        max_bytes: u64,
    ) -> Result<peering::ScrubPart, StoreReadError> {
        self.scrub_slice(spg, start, end, deep, max_objects, max_bytes)
    }

    fn build_scrub_map_ec(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
        deep: bool,
        max_objects: usize,
        max_bytes: u64,
        mode: replwire::ecscrub::EcScrubMode,
        chunk: u32,
    ) -> Result<peering::ScrubPart, StoreReadError> {
        self.scrub_slice_ec(spg, start, end, deep, max_objects, max_bytes, mode, chunk)
    }

    fn ec_read(
        &self,
        spg: SpgT,
        soid: &Hobject,
        off: u64,
        len: u64,
    ) -> Result<(Vec<u8>, u64), i32> {
        let (c, g) = (pg_coll(spg), gh(spg, soid));
        let mut st = self.st.borrow_mut();
        let size = st.stat(&c, &g).map_err(errno)?.ok_or(-ENOENT)?.size;
        if off >= size || len == 0 {
            return Ok((Vec::new(), size));
        }
        let n = len.min(size - off);
        let data = st.read(&c, &g, off, n).map_err(errno)?;
        Ok((data, size))
    }

    fn ec_read_crc(
        &self,
        spg: SpgT,
        soid: &Hobject,
        off: u64,
        len: u64,
    ) -> Result<(Vec<u8>, u64, Option<u32>), i32> {
        let (c, g) = (pg_coll(spg), gh(spg, soid));
        let mut st = self.st.borrow_mut();
        let size = st.stat(&c, &g).map_err(errno)?.ok_or(-ENOENT)?.size;
        if off >= size || len == 0 {
            return Ok((Vec::new(), size, None));
        }
        let (data, crc) = st
            .read_crc(&c, &g, off, len.min(size - off))
            .map_err(errno)?;
        Ok((data, size, crc))
    }

    fn ec_read_shared(
        &self,
        spg: SpgT,
        soid: &Hobject,
        off: u64,
        len: u64,
    ) -> Result<(Vec<(bytes::Bytes, Option<u32>)>, u64), i32> {
        let (c, g) = (pg_coll(spg), gh(spg, soid));
        let mut st = self.st.borrow_mut();
        let size = st.stat(&c, &g).map_err(errno)?.ok_or(-ENOENT)?.size;
        if off >= size || len == 0 {
            return Ok((Vec::new(), size));
        }
        let parts = st
            .read_shared(&c, &g, off, len.min(size - off))
            .map_err(errno)?;
        Ok((parts, size))
    }

    fn ec_getattr(&self, spg: SpgT, soid: &Hobject, name: &[u8]) -> Result<Option<Vec<u8>>, i32> {
        let (c, g) = (pg_coll(spg), gh(spg, soid));
        self.st.borrow_mut().getattr(&c, &g, name).map_err(errno)
    }

    fn ec_getattrs(&self, spg: SpgT, soid: &Hobject) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, i32> {
        let (c, g) = (pg_coll(spg), gh(spg, soid));
        self.st
            .borrow_mut()
            .getattrs(&c, &g)
            .map(|m| m.into_iter().collect())
            .map_err(errno)
    }

    fn ec_omap_header(&self, spg: SpgT, soid: &Hobject) -> Result<Vec<u8>, i32> {
        let (c, g) = (pg_coll(spg), gh(spg, soid));
        self.st.borrow_mut().omap_header(&c, &g).map_err(errno)
    }

    fn ec_omap_read(
        &self,
        spg: SpgT,
        soid: &Hobject,
        after: Option<&[u8]>,
        max_bytes: u64,
        max_entries: usize,
    ) -> Result<(Vec<(Vec<u8>, Vec<u8>)>, bool), i32> {
        let (c, g) = (pg_coll(spg), gh(spg, soid));
        // The store scan starts at `from` inclusive: first key, or smallest key above `after`.
        let from = after.map_or_else(Vec::new, |a| key_after(a.to_vec()));
        let want = if max_entries == 0 {
            usize::MAX
        } else {
            max_entries
        };
        let mut st = self.st.borrow_mut();
        // Recovery's scan stops at >= budget; EC stops at > budget. The one-byte
        // adjustment admits an exact fit without loading the next value just to reject it.
        let (mut kv, mut next) = st
            .omap_recovery_range(&c, &g, &from, want, max_bytes.saturating_add(1))
            .map_err(errno)?;
        // The wire cursor cannot resume after an empty key. Match omap_batch:
        // a nonfinal batch containing it must also include the next key, even
        // if the empty-key value consumed the whole byte/entry budget.
        if kv.len() == 1
            && kv[0].0.is_empty()
            && let Some(from) = next.take()
        {
            let remaining = max_bytes.saturating_sub(kv[0].1.len() as u64);
            let (tail, tail_next) = st
                .omap_recovery_range(
                    &c,
                    &g,
                    &from,
                    want.saturating_sub(1).max(1),
                    remaining.saturating_add(1),
                )
                .map_err(errno)?;
            kv.extend(tail);
            next = tail_next;
        }
        #[cfg(feature = "test-knobs")]
        self.ec_omap_scan_bytes.set(
            self.ec_omap_scan_bytes.get()
                + kv.iter()
                    .map(|(k, v)| (k.len() + v.len()) as u64)
                    .sum::<u64>(),
        );
        Ok((kv, next.is_none()))
    }

    fn ec_list_stash(
        &self,
        spg: SpgT,
        cur: &mut StashCursor,
        batch: usize,
    ) -> Result<(Vec<(Hobject, u64)>, bool), StoreReadError> {
        self.ec_stash_batch(spg, cur, batch)
    }

    fn snapmap_next(
        &self,
        spg: SpgT,
        snap: u64,
        max: usize,
    ) -> Result<Vec<Hobject>, StoreReadError> {
        self.map_next(spg, snap, max)
    }

    fn snapmap_get_checked(
        &self,
        spg: SpgT,
        clone: &Hobject,
    ) -> Result<Option<Vec<u64>>, StoreReadError> {
        self.map_snaps_checked(spg, clone)
    }

    fn snapmap_seek_snap(&self, spg: SpgT, snap: u64) -> Result<Option<u64>, StoreReadError> {
        self.map_seek_snap(spg, snap)
    }

    fn snapmap_scan(
        &self,
        spg: SpgT,
        from: &[u8],
        max: usize,
    ) -> Result<(Vec<u64>, Option<Vec<u8>>), StoreReadError> {
        self.map_scan(spg, from, max)
    }

    fn snapmap_check(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
    ) -> Result<(Vec<peering::snaps::MapOp>, Vec<String>), StoreReadError> {
        self.map_check(spg, start, end)
    }

    fn snapmap_key_scan(&self, spg: SpgT) -> Result<Vec<String>, StoreReadError> {
        self.map_key_scan(spg)
    }

    fn object_stats(&self, spg: SpgT) -> (u64, u64) {
        if self.removal_queued(spg) {
            return (0, 0);
        }
        self.st
            .borrow()
            .coll_stats(&pg_coll(spg))
            .ok()
            .flatten()
            .map_or((0, 0), |s| (s.nobj, s.nbytes))
    }

    fn may_hold_links(&self) -> bool {
        self.st.borrow().dedup_on()
    }

    fn link_bytes(&self, spg: SpgT) -> u64 {
        if self.removal_queued(spg) {
            return 0;
        }
        self.st
            .borrow()
            .coll_stats(&pg_coll(spg))
            .ok()
            .flatten()
            .map_or(0, |s| s.link_bytes)
    }

    fn link_objs(&self, spg: SpgT) -> u64 {
        if self.removal_queued(spg) {
            return 0;
        }
        self.st
            .borrow()
            .coll_stats(&pg_coll(spg))
            .ok()
            .flatten()
            .map_or(0, |s| s.link_objs)
    }

    fn compress_stats(&self, spg: SpgT) -> (u64, u64) {
        if self.removal_queued(spg) {
            return (0, 0);
        }
        self.st
            .borrow()
            .coll_stats(&pg_coll(spg))
            .ok()
            .flatten()
            .map_or((0, 0), |s| (s.comp, s.comp_orig))
    }
}

impl<D: BlockDev, C: Clock> StoreAdapter<D, C> {
    /// One batch of the activation's EC stash listing ([`PgStoreOps::ec_list_stash`], adr 0756 step 13, form R): one
    /// `list` of the PG's collection from the cursor's position, in the store's non-blocking mode as the caller's
    /// [`PgStoreOps::reads_later`] set it, so a cold name-index page (or a parked txn of the collection) refuses the
    /// batch ([`StoreReadError::Later`]) instead of waiting on the core. A store error ends the listing with what the
    /// batch read, as the blocking listing did.
    pub(crate) fn ec_stash_batch(
        &self,
        spg: SpgT,
        cur: &mut StashCursor,
        batch: usize,
    ) -> Result<(Vec<(Hobject, u64)>, bool), StoreReadError> {
        let c = pg_coll(spg);
        let from = cur.after.clone().unwrap_or_else(Ghobject::MIN);
        let (objs, next) = self
            .st
            .borrow_mut()
            .list(&c, &from, None, batch.max(1))
            .map_err(|e| match e {
                // a refusal is the wait, never damage
                ObjError::WouldBlock => StoreReadError::Later,
                _ => StoreReadError::Io,
            })?;
        let out: Vec<(Hobject, u64)> = objs
            .into_iter()
            .filter(|g| !g.is_pgmeta() && g.generation != Ghobject::NO_GEN)
            .map(|g| (g.hobj, g.generation))
            .collect();
        cur.after = next;
        Ok((out, cur.after.is_none()))
    }

    /// Read exactly `len` bytes of a copy source. A short read means the object is smaller than the size the copy
    /// planned with (it shrank since that stat), which must fail the copy: advancing by the requested length would
    /// leave the rest of the chunk as a hole in the destination (`build_push` refuses the same mismatch).
    pub(crate) fn read_copy(
        &self,
        c: &CollT,
        g: &Ghobject,
        off: u64,
        len: u64,
    ) -> Result<Vec<u8>, ObjError> {
        let data = self.st.borrow_mut().read(c, g, off, len)?;
        if data.len() as u64 != len {
            return Err(ObjError::Eio(format!(
                "short read of {g:?} at {off}+{len}: {} bytes (object shrank under the copy)",
                data.len()
            )));
        }
        Ok(data)
    }
}

#[cfg(any(test, feature = "test-knobs"))]
impl<D: BlockDev, C: Clock> StoreAdapter<D, C> {
    /// Test helper: `CreatePg` for `spg`.
    pub fn submit_create(&self, spg: SpgT) {
        self.try_submit(
            &Mounting::for_tests(),
            spg,
            &StoreTxn {
                ops: vec![StoreOp::CreatePg],
            },
        )
        .expect("create pg");
    }
}

/// The `_remove` marker of a PG (`StoreAdapter::queue_marker`), built at its turn in the shard FIFO: a collection that
/// does not exist then (never created, deleted already) acks as a no-op.
/// The flag: the PG's pool is gone ([`MARK_POOL_GONE`]).
struct RemoveMarker(SpgT, bool, Vec<store::wal_tail_loss::Entry>);

impl<D: BlockDev, C: Clock> store::obj::QueueBuilder<D, C> for RemoveMarker {
    fn build(&mut self, st: &mut Store<D, C>) -> Result<Option<OTxn<'_>>, ObjError> {
        if !st.coll_exists(&pg_coll(self.0))? {
            return Ok(add_tail_clear(st, self.0, None, &self.2));
        }
        Ok(add_tail_clear(
            st,
            self.0,
            Some(StoreAdapter::<D, C>::marker_txn(self.0, self.1)),
            &self.2,
        ))
    }
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

/// Short printable object name for operator notes.
fn oname(h: &Hobject) -> String {
    format!("{}:{:x}", String::from_utf8_lossy(&h.oid), h.snap.0)
}

/// Count the encoding without allocating or retaining a serialized copy. Version envelopes
/// only patch lengths, so patching is a bounds check in this sink.
fn encoded_input_len<T: denc::Encode + ?Sized>(v: &T) -> denc::Result<usize> {
    struct Count(usize);
    impl denc::BufMut for Count {
        fn len(&self) -> usize {
            self.0
        }
        fn put_slice(&mut self, s: &[u8]) -> denc::Result<()> {
            self.0 = self.0.checked_add(s.len()).ok_or(denc::Error::TooLong)?;
            Ok(())
        }
        fn patch(&mut self, pos: usize, s: &[u8]) {
            assert!(pos.checked_add(s.len()).is_some_and(|end| end <= self.0));
        }
    }
    let mut e = denc::Encoder::from_buf(Count(0));
    v.encode(&mut e)?;
    Ok(e.len())
}

fn queued_input_bytes(txn: &StoreTxn) -> usize {
    fn size<T: denc::Encode + ?Sized>(v: &T) -> usize {
        encoded_input_len(v).map_or(usize::MAX / 4, |len| {
            len.saturating_mul(4)
                .saturating_add(std::mem::size_of_val(v))
        })
    }
    txn.ops
        .iter()
        .map(|o| {
            std::mem::size_of::<StoreOp>()
                + match o {
                    StoreOp::CacheWrite { soid, .. } => {
                        soid.oid.len() + soid.key.len() + soid.nspace.len()
                    }
                    StoreOp::ApplyTxn { middle, data } | StoreOp::RecoveryTxn { middle, data } => {
                        middle.len() + data.len()
                    }
                    StoreOp::ApplyTxnSplit { skel, refs, .. } => {
                        skel.len() + refs.iter().map(bytes::Bytes::len).sum::<usize>()
                    }
                    StoreOp::PutInfo(v) => encoded_input_len(&**v).unwrap_or(usize::MAX / 2),
                    StoreOp::PutPastIntervals(v) => {
                        encoded_input_len(&**v).unwrap_or(usize::MAX / 2)
                    }
                    StoreOp::TxnHint(_) | StoreOp::LogTrim { .. } => 0,
                    StoreOp::LogReplace(v) => encoded_input_len(&**v).unwrap_or(usize::MAX / 2),
                    StoreOp::LogAppendFast(v) => v.iter().map(|e| e.bl.len()).sum(),
                    StoreOp::LogAppend(v) | StoreOp::LogAppendKeep(v) => v
                        .iter()
                        .map(|e| encoded_input_len(e).unwrap_or(usize::MAX / 2))
                        .sum(),
                    StoreOp::LogDups(v) => v.iter().map(size).sum(),
                    StoreOp::Missing(v) => v
                        .iter()
                        .map(|(o, m)| size(o) + m.as_ref().map_or(0, size))
                        .sum(),
                    StoreOp::RemoveObject(o) | StoreOp::LinkPunch(o) => size(o),
                    StoreOp::SnapMap(v) => v
                        .iter()
                        .map(|o| match o {
                            peering::snaps::MapOp::Set { clone, snaps } => {
                                size(clone) + snaps.len() * 8
                            }
                            peering::snaps::MapOp::Remove { clone } => size(clone),
                        })
                        .sum(),
                    StoreOp::Shard(v) => v
                        .iter()
                        .map(|o| {
                            std::mem::size_of_val(o)
                                + match o {
                                    peering::store::ShardOp::Remove { soid, .. }
                                    | peering::store::ShardOp::Rename { soid, .. }
                                    | peering::store::ShardOp::Truncate { soid, .. }
                                    | peering::store::ShardOp::CloneRange { soid, .. } => {
                                        size(soid)
                                    }
                                    peering::store::ShardOp::SetAttrs { soid, attrs, .. } => {
                                        size(soid)
                                            + attrs
                                                .iter()
                                                .map(|(k, v)| {
                                                    k.len() + v.as_ref().map_or(0, Vec::len) + 64
                                                })
                                                .sum::<usize>()
                                    }
                                    peering::store::ShardOp::Omap { soid, omap, .. } => {
                                        size(soid)
                                            + omap.header.as_ref().map_or(0, Vec::len)
                                            + omap
                                                .ups
                                                .iter()
                                                .map(|u| match u {
                                                    ec::moddesc::OmapUp::Remove(v) => {
                                                        v.iter().map(|k| k.len() + 32).sum()
                                                    }
                                                    ec::moddesc::OmapUp::Insert(v) => v
                                                        .iter()
                                                        .map(|(k, v)| k.len() + v.len() + 64)
                                                        .sum(),
                                                    ec::moddesc::OmapUp::RemoveRange(a, b) => {
                                                        a.len() + b.len() + 64
                                                    }
                                                })
                                                .sum::<usize>()
                                    }
                                }
                        })
                        .sum(),
                    // Fixed-size operations retain no additional payload.
                    StoreOp::CreatePg
                    | StoreOp::WalTailLossComplete
                    | StoreOp::RemovePg { .. }
                    | StoreOp::SplitOut { .. }
                    | StoreOp::MergeIn { .. }
                    | StoreOp::PutEpoch(_)
                    | StoreOp::LogRewind { .. }
                    | StoreOp::LogSetHead(_)
                    | StoreOp::LogSetHeadKeep(_)
                    | StoreOp::MissingClear { .. }
                    | StoreOp::LogCursors { .. }
                    | StoreOp::LogHeadIs(..) => 0,
                }
        })
        .sum::<usize>()
}

struct QueuedInput {
    spg: SpgT,
    tail: Option<Box<[store::wal_tail_loss::Entry]>>,
    txn: StoreTxn,
    hidden: bool,
    comp: Option<store::compress::PoolComp>,
    orphans: Rc<Cell<u64>>,
}
impl<D: BlockDev, C: Clock> store::obj::QueueBuilder<D, C> for QueuedInput {
    fn build(&mut self, st: &mut Store<D, C>) -> Result<Option<OTxn<'_>>, ObjError> {
        build_input(
            st,
            self.spg,
            &self.txn,
            self.hidden,
            self.comp,
            &self.orphans,
        )
        .map(|t| add_tail_clear(st, self.spg, t, self.tail.as_deref().unwrap_or_default()))
    }
    fn visibility_fence(&self) -> Option<store::obj::QueueFence> {
        meta::input_fence(self.spg, &self.txn.ops).ok()
    }
    fn retained_bytes(&self) -> usize {
        queued_input_bytes(&self.txn)
    }
    fn payload_owners(&self) -> Vec<bytes::Bytes> {
        let mut owners = Vec::new();
        for op in &self.txn.ops {
            match op {
                StoreOp::ApplyTxn { middle, data } | StoreOp::RecoveryTxn { middle, data } => {
                    owners.push(middle.clone());
                    owners.push(data.clone());
                }
                StoreOp::ApplyTxnSplit { skel, refs, .. } => {
                    owners.push(skel.clone());
                    owners.extend(refs.iter().cloned());
                }
                _ => {}
            }
        }
        owners
    }
}
/// Does a PG txn queue UNREF for the links it removes (doc/spec/dedup-linking.md 8)? Exactly the PG-log-driven ones: a
/// txn that appends log entries (a replicated op txn, on the primary and on every replica). Recovery / backfill pushes
/// and every other txn append none: the authoritative copy of what they replace or remove still holds its link.
fn queues_unref(ops: &[StoreOp]) -> bool {
    ops.iter().any(|o| {
        matches!(
            o,
            StoreOp::LogAppend(_) | StoreOp::LogAppendFast(_) | StoreOp::LogAppendKeep(_)
        )
    })
}

/// A mutation of a PG this store does not hold (no collection, or its deletion is queued): the PG layer and the store
/// disagree, a caller bug. The txn is dropped and counted (`orphan_writes`) and the result is a local failure (the
/// adapter fail-stops), never "nothing to write": the PG already logged the txn in memory, a `Durable` would ack a write
/// that is not on disk (review 2026-11-03 #10).
fn orphan_write(orphans: &Cell<u64>) -> ObjError {
    orphans.set(orphans.get() + 1);
    ObjError::Store(store::StoreError::Invalid(
        "mutation of a PG the store does not hold (orphan write)",
    ))
}

fn add_tail_clear<'a, D: BlockDev, C: Clock>(
    st: &Store<D, C>,
    spg: SpgT,
    txn: Option<OTxn<'a>>,
    tail: &[store::wal_tail_loss::Entry],
) -> Option<OTxn<'a>> {
    if tail.is_empty() {
        return txn;
    }
    let mut txn = txn.unwrap_or_else(OTxn::internal);
    txn.sys = true;
    wal_tail_loss::clear_in(&mut txn, st.shard_of(&pg_coll(spg)) as u32, tail);
    Some(txn)
}

/// Translate one PG txn: `None` = nothing to write (empty txn or no-op ops); a PG the store does not hold is an
/// [`orphan_write`] error.
fn build_input<'a, D: BlockDev, C: Clock>(
    st: &mut Store<D, C>,
    spg: SpgT,
    txn: &'a StoreTxn,
    hidden: bool,
    comp: Option<store::compress::PoolComp>,
    orphans: &Cell<u64>,
) -> Result<Option<OTxn<'a>>, ObjError> {
    let ops = txn.ops.as_slice();
    if ops.is_empty() {
        return Ok(None);
    }
    let exists = !hidden && st.coll_exists(&pg_coll(spg))?;
    if !exists && !matches!(ops[0], StoreOp::CreatePg) {
        return Err(orphan_write(orphans));
    }
    let mut t = OTxn::internal();
    t.sys = true;
    t.unref = queues_unref(ops);
    let mut tr = meta::Translator::new(st, spg, exists).for_ops(ops);
    for op in ops {
        tr.op(op, &mut t)?;
    }
    if let Some(comp) = comp {
        t.comp = comp.resolve(tr.hints);
    }
    Ok(if t.is_empty() { None } else { Some(t) })
}

#[cfg(test)]
mod meta_growth_failure_snapshot_tests {
    use super::*;
    use store::shard::{MetaGrowthFailure, MetaGrowthFailureReason};

    #[test]
    fn conversion_preserves_failure_reason_and_all_captured_counters() {
        let source = MetaGrowthFailure {
            sequence: 3,
            reason: MetaGrowthFailureReason::NoContiguousRun,
            unix_time_ns: 10,
            store_poll_time_ns: 20,
            requested_free_pages: 30,
            free_meta_pages: 40,
            cell_blocks: 256,
            pages_per_cell: 128,
            free_data_blocks: 50,
            held_data_blocks: 60,
            reserved_data_blocks: 70,
            reserve_data_blocks: 80,
            image_bytes: 90,
            image_reserve_bytes: 100,
            deferred_image_bytes: 110,
            image_needed_bytes: 120,
            image_limit_bytes: 130,
            free_windows: 140,
        };
        let converted = peering_meta_growth_failure(source);
        assert_eq!(converted.reason, "no_contiguous_run");
        assert_eq!(converted.sequence, source.sequence);
        assert_eq!(converted.unix_time_ns, source.unix_time_ns);
        assert_eq!(converted.store_poll_time_ns, source.store_poll_time_ns);
        assert_eq!(converted.requested_free_pages, source.requested_free_pages);
        assert_eq!(converted.free_meta_pages, source.free_meta_pages);
        assert_eq!(converted.cell_blocks, source.cell_blocks);
        assert_eq!(converted.pages_per_cell, source.pages_per_cell);
        assert_eq!(converted.free_data_blocks, source.free_data_blocks);
        assert_eq!(converted.held_data_blocks, source.held_data_blocks);
        assert_eq!(converted.reserved_data_blocks, source.reserved_data_blocks);
        assert_eq!(converted.reserve_data_blocks, source.reserve_data_blocks);
        assert_eq!(converted.image_bytes, source.image_bytes);
        assert_eq!(converted.image_reserve_bytes, source.image_reserve_bytes);
        assert_eq!(converted.deferred_image_bytes, source.deferred_image_bytes);
        assert_eq!(converted.image_needed_bytes, source.image_needed_bytes);
        assert_eq!(converted.image_limit_bytes, source.image_limit_bytes);
        assert_eq!(converted.free_windows, source.free_windows);
    }
}

#[cfg(test)]
mod queue_size_tests {
    use super::*;

    #[test]
    fn counting_encoder_preserves_nested_envelope_and_map_sizes() {
        struct Nested;
        impl denc::Encode for Nested {
            fn encode<B: denc::BufMut>(&self, e: &mut denc::Encoder<B>) -> denc::Result<()> {
                e.versioned(3, 1, |e| {
                    e.bytes(b"some metadata")?;
                    e.versioned(2, 1, |e| {
                        for i in 0..1000 {
                            e.varint(i)?;
                        }
                        Ok(())
                    })
                })
            }
        }
        assert_eq!(
            encoded_input_len(&Nested).unwrap(),
            denc::to_vec(&Nested).unwrap().len()
        );
        let map = BTreeMap::from([(vec![0x42u8; 4000], vec![vec![1u32; 1000]; 8])]);
        assert_eq!(
            encoded_input_len(&map).unwrap(),
            denc::to_vec(&map).unwrap().len()
        );
    }
}

#[cfg(test)]
mod removal_stall_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn failed_marker_surfaces_the_error_to_repeated_removals() {
        use store::dev::{SimClock, SimConfig, SimDev, SimDisk};
        use store::layout::{MkfsParams, mkfs};
        use store::obj::{QueueBuilder, StoreCfg};

        struct InvalidMarker;
        impl QueueBuilder<SimDev, SimClock> for InvalidMarker {
            fn build(
                &mut self,
                _: &mut Store<SimDev, SimClock>,
            ) -> Result<Option<OTxn<'_>>, ObjError> {
                Err(ObjError::Invalid("injected marker error".into()))
            }

            fn retained_bytes(&self) -> usize {
                0
            }
        }

        let disk = SimDisk::new(SimConfig::new(40 << 20));
        let mut clk = SimClock::default();
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 512,
            align_blocks: 1,
            meta_pct: 8,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut clk, &p).unwrap();
        let (st, _) = Store::mount(|| disk.queue(), clk, StoreCfg::default()).unwrap();
        let ad = StoreAdapter::new(st);
        let spg = SpgT::parse("1.0").unwrap();
        ad.submit_create(spg);

        let marker = ad.take_tok();
        ad.with_store(|st| {
            st.queue_builder(&[pg_coll(spg)], marker, Box::new(InvalidMarker), false)
        })
        .unwrap();
        ad.marker_tok.borrow_mut().insert(marker, spg);
        ad.inflight.borrow_mut().insert(marker, (spg, 1));
        ad.enqueue_removal(spg, false);
        let rm = StoreTxn {
            ops: vec![StoreOp::RemovePg { pool_gone: false }],
        };
        assert_eq!(ad.queue_txn(spg, &rm, 2), Queued::Pending);
        assert_eq!(ad.marker_wait.borrow().get(&marker).unwrap(), &[(spg, 2)]);

        let mut acked = Vec::new();
        ad.poll_store(&mut acked);
        assert!(acked.is_empty());
        let failure = ad.failure().expect("marker error fails the adapter");
        assert!(failure.contains("deletion marker"));
        assert_eq!(
            ad.wait_until(|out| out.contains(&(spg, 2))),
            Err(ObjError::Invalid("injected marker error".into()))
        );
        assert!(ad.marker_wait.borrow().is_empty());
        assert!(!ad.inflight.borrow().contains_key(&marker));
        assert!(!ad.removal_queued(spg));
        assert_eq!(ad.queue_txn(spg, &rm, 3), Queued::Failed(failure));
    }

    /// The loud line of a stalled blocking deletion: once per stall period, never again before a full period more.
    #[test]
    fn pg_removal_stall_reports_once_per_period() {
        let period = Duration::from_secs(30);
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert!(!removal_stall_due(t0, None, at(29), period));
        assert!(removal_stall_due(t0, None, at(30), period));
        // the report at 30 s holds the next one back for one more full period
        assert!(!removal_stall_due(t0, Some(at(30)), at(59), period));
        assert!(removal_stall_due(t0, Some(at(30)), at(60), period));
    }

    /// The line names the store's parked-head stall period, the PG, the objects left and the deletion txns in flight.
    #[test]
    fn pg_removal_stall_line_names_pg_objects_and_flights() {
        let s = SpgT::parse("1.0").unwrap();
        let period = Duration::from_nanos(store::obj::STALL_NS);
        assert_eq!(
            removal_stall_line(s, 4096, 1, period),
            format!(
                "WARNING TIMEOUT pg removal exceeded 30s (pg {s}, 4096 objects left, 1 batches in flight, still waiting)"
            )
        );
    }
}

#[cfg(test)]
mod perf_audit;

/// Regression for the order of `apply_deferred`'s rebuilt queue when a `CreatePg` is refused for space again in the
/// pass: the kept txns must not be moved ahead of the ones `defer_ahead` / `defer` put back during the pass.
#[cfg(test)]
mod deferred_order_tests {
    use super::*;
    use denc::types::{PgT, ShardId, SnapId};
    use store::dev::{SimClock, SimConfig, SimDisk};
    use store::layout::{MkfsParams, mkfs};
    use store::obj::StoreCfg;

    fn pg(pool: u64, seed: u32) -> SpgT {
        SpgT {
            pgid: PgT::new(pool, seed),
            shard: ShardId::NO_SHARD,
        }
    }

    /// Queue `[CreateB, StateA, StateB, Merge(A<-B)]` with A's `CreatePg` queued but not durable, then retry the queue
    /// while the store is full so `CreateB` is refused for space again (`defer_ahead` puts it back into `deferred`).
    /// `StateB` re-defers behind it and `StateA` / `Merge` still wait (A's create is unacked, and the merge shares B
    /// with the waiting entries). The rebuilt queue must keep the merge behind B's create and state: the buggy
    /// `keep.append(&mut *d)` produced `[StateA, Merge, CreateB, StateB]`, so the merge ran before B existed again.
    #[test]
    fn deferred_merge_stays_behind_the_source_create_and_state_it_depends_on() {
        let disk = SimDisk::new(SimConfig::new(24 << 20));
        let mut clk = SimClock::default();
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 1024,
            align_blocks: 1,
            meta_pct: 8,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut clk, &p).unwrap();
        let (st, _) = Store::mount(|| disk.queue(), clk, StoreCfg::default()).unwrap();
        let ad = StoreAdapter::new(st);

        // A separate PG fills the single shard down to its system floor, so a `CreatePg` is refused for space.
        let filler = pg(3, 0);
        let fc = CollT::Pg(filler);
        let obj = |n: u32| {
            let h = Hobject::new(
                format!("o{n:06}").as_bytes(),
                SnapId::NOSNAP,
                n,
                filler.pgid.pool as i64,
                b"",
            );
            Ghobject::new(h, Ghobject::NO_GEN, ShardId::NO_SHARD)
        };
        let val = vec![7u8; 200];
        let keys: Vec<String> = (0..16).map(|k| format!("k{k:04}")).collect();
        ad.with_store(|st| {
            let mut t = OTxn::new();
            t.mkcoll(fc);
            st.commit(&Mounting::for_tests(), &t).unwrap();
        });
        let n = ad.with_store(|st| {
            let mut n = 0u32;
            loop {
                let mut t = OTxn::new();
                t.sys = true;
                t.write(fc, &obj(n), 0, &[1u8; 512]);
                for k in &keys {
                    t.omap_set(fc, &obj(n), k.as_bytes(), &val);
                }
                if st.commit(&Mounting::for_tests(), &t).is_err() {
                    break n;
                }
                n += 1;
                assert!(n < 100_000);
            }
        });
        assert!(n > 0, "the filler never wrote one object");
        ad.with_store(|st| {
            for k in 0..100_000u32 {
                let key = format!("z{k:06}");
                let mut t = OTxn::new();
                t.sys = true;
                t.omap_set(fc, &obj(n - 1), key.as_bytes(), b"v");
                if st.commit(&Mounting::for_tests(), &t).is_err() {
                    return;
                }
            }
            panic!("never reached the store's system floor");
        });

        let (a, b) = (pg(1, 0), pg(1, 1));
        // A's `CreatePg` is queued but not durable (simulated: its ack is what `apply_deferred` waits for).
        let ac = ad.take_tok();
        ad.create_txns.borrow_mut().insert(
            ac,
            StoreTxn {
                ops: vec![StoreOp::CreatePg],
            },
        );
        ad.inflight.borrow_mut().insert(ac, (a, 100));
        assert!(ad.create_pending_pg(a));

        let create_b = StoreTxn {
            ops: vec![StoreOp::CreatePg],
        };
        let state = |epoch: u32| StoreTxn {
            ops: vec![StoreOp::PutEpoch(epoch)],
        };
        // The merge only needs its source set here: `pgs_of` decides the wait, translation is never reached.
        let merge = StoreTxn {
            ops: vec![StoreOp::MergeIn {
                sources: vec![b],
                bits: 0,
            }],
        };
        assert_eq!(ad.queue_txn(b, &create_b, 1), Queued::Pending);
        assert_eq!(
            ad.space_deferred.get(),
            1,
            "the store is not at its system floor: CreateB was not refused for space"
        );
        assert_eq!(ad.queue_txn(a, &state(9), 2), Queued::Pending);
        assert_eq!(ad.queue_txn(b, &state(10), 3), Queued::Pending);
        assert_eq!(ad.queue_txn(a, &merge, 4), Queued::Pending);
        let queued = || -> Vec<u64> { ad.deferred.borrow().iter().map(|(_, _, t)| *t).collect() };
        assert_eq!(
            queued(),
            [1, 2, 3, 4],
            "the waiting queue is not the scenario's"
        );

        // A create became durable elsewhere: `apply_deferred` runs its retry pass. CreateB is refused for space again
        // and re-deferred; B's state and the merge still wait.
        ad.creates_done.set(ad.creates_done.get() + 1);
        ad.apply_deferred();
        assert_eq!(
            ad.space_deferred.get(),
            2,
            "CreateB was not retried and refused again in the pass"
        );
        assert!(ad.failure().is_none(), "{:?}", ad.failure());
        let order = queued();
        assert_eq!(
            order.len(),
            4,
            "a waiting txn was lost or applied: {order:?}"
        );
        let pos = |t: u64| {
            order
                .iter()
                .position(|x| *x == t)
                .unwrap_or_else(|| panic!("txn {t} left the waiting queue: {order:?}"))
        };
        assert!(
            pos(1) < pos(3),
            "B's state runs before B's create: {order:?}"
        );
        assert!(
            pos(1) < pos(4),
            "the merge runs before B's create it re-creates: {order:?}"
        );
        assert!(
            pos(3) < pos(4),
            "the merge runs before B's state: {order:?}"
        );
        assert!(
            pos(2) < pos(4),
            "the merge runs before A's state it builds on: {order:?}"
        );
    }
}
