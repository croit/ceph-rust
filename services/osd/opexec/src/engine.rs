// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! The per-PG op engine (client-ops.md s5): checks, per-object ordering, dup detection, execution, submit, replies.

use crate::backoff::Backoffs;
use crate::caps::{self, Caps};
use crate::clsx;
use crate::exec::{Exec, load_state};
use crate::pgop;
use crate::snap::{RemovedSnaps, Target, resolve_snap};
use crate::types::*;
use crate::view::{ObjView, gate_why};
use crate::watch::{Mono, Watches};
use denc::types::{
    EntityAddr, EntityName, Eversion, Hobject, ObjectLocator, OsdReqId, SnapId, SpgT, Time,
};
use opwire::{
    MOSDBackoff, MOSDOp, MOSDOpReply, MWatchNotify, OpInfo, OsdOp, errno, flag as mflag, op as code,
};
use peering::wake::{CAUSE_MAX, Cause, ORDER_TOK, WakeSet};
use peering::{WriteErr, WriteReq};
use replwire::ObjectInfo;
use replwire::SnapContext;
use std::collections::{BTreeMap, HashMap, VecDeque};

/// Hash map with a fast, per-map randomly seeded hasher (keys include client-chosen object names: no fixed seed, no SipHash cost).
type FastMap<K, V> = HashMap<K, V, foldhash::fast::RandomState>;

mod client;
mod copy;
mod dedup;
mod linkserve;
mod parked;
mod queue;
pub use client::step_serves_client;
pub use copy::{COPY_BIT, COPY_CONN, COPY_MEM_BUDGET, COPY_SLOTS, CopyBudget, oid_show};
pub use dedup::{DEDUP_CONN, MAX_PENDING, MAX_SOURCES, SrcCall, SrcKind, SrcReply};
pub use linkserve::LINK_CONN;
use parked::ParkQueue;
use queue::Queue;

/// What step 1 of a DEDUP needs from the OSD ([`Env::dedup_master`]; this PG's pool is the tier pool).
#[derive(Debug, Clone, Copy)]
pub struct DedupMaster<'a> {
    /// Name and application metadata of the user pool (cap check).
    pub user_name: &'a [u8],
    pub user_apps: Option<&'a caps::AppMeta>,
    /// The tier topology (positive errno): this pool is the user pool's tier, no other pool's, not itself mapped to a
    /// tier, the user pool is replicated (or optimized EC with `flashstore_dedup_ec_link`); tier pool EC: needs
    /// `FLAG_EC_OPTIMIZATIONS` and `FLAG_OMAP` (EINVAL).
    pub topology: Result<(), i32>,
    /// Every OSD of this PG's acting set advertises the dedup link feature.
    pub features: bool,
    /// `flashstore_dedup_link_max` (0 = no cap).
    pub link_max: u64,
    /// Valid sources a new master needs (at least 2): the space rule of the current map (adr 0776-ec-dedup). Existing
    /// masters take every valid source.
    pub min_refs: u32,
    /// `(k, stripe_unit)` of an optimized EC user pool (the geometry of its `ecsha256` fingerprints), `None` for a
    /// replicated one.
    pub ec_src: Option<(u32, u32)>,
}

/// Pseudo connection id of engine-internal requests (watch timeouts): never replied to.
pub const INTERNAL_CONN: u64 = u64::MAX;
const MAX_PARKED: usize = 4096;
/// Store block size (data probes of partial-block writes).
const DATA_BLK: u64 = 4096;
/// Gated ops probed (store residency) per `retry` slice.
const RETRY_PROBES: usize = 64;
/// Retry visits per slice: named hits, sweep skips and ready ops share this bound.
const RETRY_STEPS: usize = 128;

/// What [`Engine::cold_why`] found an op waiting for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cold {
    Ready,
    /// Store residency / admission, or a refused store read of the EC object state (`Env::ec_wait`): named by the
    /// store's cause log, or unknown.
    Store,
    /// The PG log head a write appends to (`Env::warm_log`: its pgmeta page, admission; never the PG's own parked txns,
    /// adr 0082 am. 5). PG-wide: every later write of the PG is refused the same way until a store wake.
    Log,
    /// EC primary state of the object (`Env::ec_wait`): the client read that covers the op (its wake token) or the
    /// write of the object in flight (the object's token).
    Ec(u64),
    /// An EC `LINK_PROBE` with data while another one holds the warm slot (`Engine::probe_slot`): woken by
    /// [`peering::wake::EC_SLOT_TOK`] when the holder leaves the gate.
    Slot,
}
/// EC pools: bytes of an object a cls call is warmed for (its data reads are served from the decoded cache).
const EC_CLS_WARM: u64 = 4 << 20;
/// Store wakes a refused op sits out while page loads are still in flight before it runs again anyway.
const MAX_SCAN_WAKES: u8 = 8;

/// What refused the last run of a refused op ([`Refused::last`]): the executor site that dropped it and, where the
/// store named one in the same bracket, the store's own reason for the refused read or write (`ObjView::ov_refusal`, a
/// [`gate_why`] code). `Copy` and allocation-free: the refusal path only stores it, it is formatted for the timeout
/// warning alone ([`Refuse::cause`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refuse {
    /// The op's object state (onode, extents, snapset) needs a store page; the store's reason for the refused read.
    State(u8),
    /// The stored object_info of a snap read's clone needs a store page; the store's reason.
    Snap(u8),
    /// The op's run itself needs a store page (omap scan, cls read, RMW read, data block); the store's reason.
    Run(u8),
    /// The store's write path refused the write (`WriteErr::Blocked`, its write check or the prior-version read); the
    /// store's reason for it ([`gate_why::STORE`] when it named none).
    Write(u8),
    /// The PG op's listing needs a store page; the store's reason.
    Listing(u8),
}

/// What the store named for a refused read ([`gate_why`] code), as the timeout warning's cause text.
/// [`gate_why::STORE`] (nothing recorded) and codes of other layers are a cold store page.
fn store_reason(why: u8) -> &'static str {
    match why {
        gate_why::ADMISSION => "shard has no admission headroom",
        gate_why::CHECK_PARKED => "shard has parked txns",
        gate_why::CHECK_PAGE => "cold metadata page",
        gate_why::OBJ => "cold object page",
        gate_why::LOG => "cold log page",
        gate_why::DATA => "cold data block",
        _ => "cold store page",
    }
}

impl Refuse {
    /// The cause text of the timeout warning: the site (`state read`, `prior version read`, ...) and what the store
    /// named for it.
    fn cause(self) -> String {
        match self {
            Refuse::State(w) => format!("state read: {}", store_reason(w)),
            Refuse::Snap(w) => format!("prior version read: {}", store_reason(w)),
            Refuse::Run(w) => format!("op run: {}", store_reason(w)),
            Refuse::Listing(w) => format!("PG listing: {}", store_reason(w)),
            Refuse::Write(w) if w != gate_why::STORE => {
                format!("write refused: {}", store_reason(w))
            }
            // the store named nothing: a write the PG refuses before it reaches the store check (prior-version read)
            Refuse::Write(_) => "write refused: store blocked".to_string(),
        }
    }
}

/// A gated op whose last non-blocking run was refused (adr 0021 S8). Liveness without a retry bound or a blocking run
/// (adr 0756 step 6): from its first refusal the op's probes and runs use its residency lease, which keeps what they
/// loaded resident until the op leaves the gate, so every re-run gets at least one load further.
#[derive(Debug)]
struct Refused {
    /// [`Env::mono`] of the op's first refused run (`None`: a deferred listing that has not run yet).
    since: Option<Mono>,
    /// `peering::REPOP_HELD_COMPLAINT_NS` periods since `since` already reported (`WARNING TIMEOUT`, adr 0756 Decision 6).
    warned: u64,
    /// Waiting for the loads its run queued (or the wake of its listing slice).
    waiting: bool,
    /// Admission is still pending, even if an ordering or budget hold consumed its wake.
    admission: bool,
    /// Wakes seen while loads were still in flight.
    wakes: u8,
    /// Last wake observed by this request at a budgeted retry visit.
    wake_at: u64,
    /// The last refused run made progress: it runs again on its next wake.
    progressed: bool,
    /// Residency lease of its probes and re-runs (`Env::lease_open`, 0 = none): released when the op leaves the gate
    /// (completes, parks elsewhere, is dropped), at an interval change and at teardown.
    lease: u64,
    /// A PG listing message: where its next run continues.
    pgls: Option<Box<pgop::PgLsRun>>,
    session: Option<std::rc::Rc<crate::view::ReadSessionOwner>>,
    /// What refused its last run/write (`None`: a deferred listing that has not run yet, or a probe-only refusal).
    last: Option<Refuse>,
    /// Refused runs/writes since `since` (saturating): how often the op was turned away, for the timeout warning.
    refusals: u64,
}

impl Refused {
    /// The `WARNING TIMEOUT` text of this period (`None`: `since` is unset, or the period is reported already): the op
    /// has been refused for at least one `REPOP_HELD_COMPLAINT_NS` period since its first refusal. Marks the period
    /// reported, so the op complains once per period and keeps waiting (adr 0756 Decision 6).
    fn complaint(&mut self, now: Mono, req: &ClientReq, pg: SpgT) -> Option<String> {
        let periods = now.saturating_sub(self.since?) / peering::REPOP_HELD_COMPLAINT_NS;
        if periods <= self.warned {
            return None;
        }
        self.warned = periods;
        let last = self.last?;
        Some(refused_warning(req, pg, last, self.refusals))
    }
}

/// The refused ops (`(conn, tid)` -> [`Refused`]) and the order of their residency leases (adr 0756 step 6): the oldest
/// live lease of the engine is its first ([`Scan::first`]), which the store lets pin past its client lease budget, so
/// one waiting op of every PG completes whatever the cache size and the leases of other ops. O(1) per lease: released
/// leases leave `order` lazily at its front, a compaction bounds it to twice the live leases.
#[derive(Default)]
struct Scan {
    m: FastMap<(u64, u64), Refused>,
    /// `(op, lease)` in lease open order.
    order: VecDeque<((u64, u64), u64)>,
    /// Entries of `m` that hold a lease.
    leased: usize,
}

impl Scan {
    fn get(&self, k: &(u64, u64)) -> Option<&Refused> {
        self.m.get(k)
    }
    fn insert(&mut self, k: (u64, u64), r: Refused) {
        self.leased += usize::from(r.lease != 0);
        if let Some(old) = self.m.insert(k, r) {
            self.leased -= usize::from(old.lease != 0);
        }
    }
    /// Take the entry of `k`: its lease goes with it (the caller releases it or parks it again).
    fn take(&mut self, k: &(u64, u64)) -> Option<Refused> {
        if self.m.is_empty() {
            return None;
        }
        let r = self.m.remove(k)?;
        self.leased -= usize::from(r.lease != 0);
        Some(r)
    }
    /// Drop every entry, handing each lease to `lease` and each op's read session to `session`: the ops are gone.
    fn clear(&mut self, mut lease: impl FnMut(u64), mut session: impl FnMut((u64, u64))) {
        for (k, r) in self.m.drain() {
            if r.lease != 0 {
                lease(r.lease);
            }
            session(k);
        }
        self.order.clear();
        self.leased = 0;
    }
    /// Release the leases of the entries of connection `conn` to `release` and their read sessions to `session`: the
    /// entries stay (the ops are still gated), without a lease.
    fn release_conn(
        &mut self,
        conn: u64,
        mut release: impl FnMut(u64),
        session: impl FnMut((u64, u64)),
    ) {
        if self.leased == 0 && self.m.is_empty() {
            return;
        }
        let mut session = session;
        for (k, r) in &mut self.m {
            if k.0 == conn {
                if r.lease != 0 {
                    release(std::mem::take(&mut r.lease));
                    self.leased -= 1;
                }
                session(*k);
            }
        }
    }
    /// Lease `lease` of op `k` was opened: it is the youngest.
    fn opened(&mut self, k: (u64, u64), lease: u64) {
        if self.order.len() > 2 * self.leased + 32 {
            let m = &self.m;
            self.order
                .retain(|(k, l)| m.get(k).is_some_and(|r| r.lease == *l));
        }
        self.order.push_back((k, lease));
    }
    /// The lease the probes of gated op `k` use and whether it is the engine's first (`(0, false)`: none).
    fn lease_of(&mut self, k: (u64, u64)) -> (u64, bool) {
        if self.leased == 0 {
            return (0, false);
        }
        match self.m.get(&k) {
            Some(r) if r.lease != 0 => {
                let l = r.lease;
                (l, self.first(k, l))
            }
            _ => (0, false),
        }
    }
    /// Is `lease` (of op `k`, in `m` or taken out for its run) the oldest live lease of the engine? An op whose order
    /// entry is gone (a nested run took it for released) becomes first once no older live lease is left.
    fn first(&mut self, k: (u64, u64), lease: u64) -> bool {
        while let Some(&(fk, fl)) = self.order.front() {
            if (fk, fl) == (k, lease) {
                return true;
            }
            if self.m.get(&fk).is_some_and(|r| r.lease == fl) {
                return false;
            }
            self.order.pop_front();
        }
        self.order.push_front((k, lease));
        true
    }
}

/// What an execution keeps of the op's earlier refused runs ([`Refused`]).
#[derive(Clone, Default)]
struct Prev {
    session: Option<std::rc::Rc<crate::view::ReadSessionOwner>>,
    since: Option<Mono>,
    warned: u64,
    lease: u64,
    refusals: u64,
}

impl Prev {
    fn of(r: Option<&Refused>) -> Prev {
        r.map_or_else(Prev::default, |r| Prev {
            session: r.session.clone(),
            since: r.since,
            warned: r.warned,
            lease: r.lease,
            refusals: r.refusals,
        })
    }
}

/// Drop the refused-run entry of `key` from `scan` and release its lease and its read session: the op left the refusal
/// cycle (adr 0756 step 6). An associated fn so it runs while another field of the engine is borrowed.
fn drop_refused<E: Env>(scan: &mut Scan, env: &E, key: &(u64, u64)) {
    if let Some(r) = scan.take(key)
        && r.lease != 0
    {
        env.lease_release(r.lease);
    }
    env.ov_read_session_release(*key);
}

/// The PG as the engine sees it.
pub trait Env: ObjView {
    fn spg(&self) -> SpgT;
    fn epoch(&self) -> u32;
    /// `require_osd_release` of the client's map / the PG's pool (osdmap): log entry types an older peer of the
    /// cluster can replay are gated on it (client-ops 16.5).
    fn require_osd_release(&self) -> u8;
    /// OSD wall clock.
    fn wall(&self) -> Time;
    /// Monotonic ns since start (same clock as `Engine::tick`).
    fn mono(&self) -> Mono;
    /// PG is primary and active.
    fn is_active(&self) -> bool;
    /// Primary lease valid (reads may be served).
    fn is_readable(&self) -> bool;
    /// Version the next log entry gets.
    fn next_version(&self) -> Eversion;
    fn last_update(&self) -> Eversion;
    fn last_user_version(&self) -> u64;
    /// pg log / dup list lookup: `(version, user_version, return_code)`.
    fn find_reqid(&self, r: &OsdReqId) -> Option<(Eversion, u64, i32)>;
    /// Per-op results stored with a RETURNVEC write's log entry or dup record (replayed to resent requests).
    fn dup_op_returns(&self, r: &OsdReqId) -> Vec<pgwire::LogOpReturnItem>;
    /// The head or one of its clones is missing on the primary (not readable here): park the op.
    fn is_missing(&self, soid: &Hobject) -> bool;
    /// The head is missing here and no location can supply it (unfound): an unreadable object that will not recover on
    /// its own, so the client is backed off instead of parked (client-ops 16.6).
    fn is_unfound(&self, head: &Hobject) -> bool;
    /// Get recovery of a client-visible unreadable / degraded object going (client-ops 16.6: an object-level BLOCK
    /// kicks recovery of that object).
    fn kick_recovery(&mut self, head: &Hobject);
    /// Start recovery of the object a client op is blocked on now (spec replication.md 6.7): before the op joins its
    /// unreadable / degraded wait queue, so it is served in milliseconds instead of at the PG's next background
    /// recovery round. An attempt only: an object that needs no recovery, is already recovering or is unfound starts
    /// nothing, and the op is parked either way.
    fn start_object_recovery(&mut self, oid: &Hobject);
    /// The primary's missing objects in `[from, to)` (`to` = `Hobject::MAX()`: to the end), ascending, each with its
    /// "pending delete" flag: a listing (s9) shows the missing ones, hides the ones to be deleted. Return at most
    /// `max` entries; the caller uses an extra entry to bound the merged scan and preserve inclusive continuation.
    fn missing_range(&self, from: &Hobject, to: &Hobject, max: usize) -> Vec<(Hobject, bool)>;
    /// A write of the head must wait (missing here or on a recovery / backfill peer, inside the backfill window):
    /// a write-ordered op parks before its dup lookup (s5.4).
    fn write_degraded(&self, head: &Hobject) -> bool;
    /// A local read of `soid` (head or clone) failed with EIO / its object_info does not decode: ask the PG to repair
    /// the object from a peer (adr 0065). `true` = it is now missing locally, park the op until it is recovered;
    /// `false` = no repair possible (EC pool, not active, deleted, not a store fault): answer the error.
    fn local_damage(&mut self, soid: &Hobject, known: Option<Eversion>) -> bool;
    /// Start of an op execution: forget store read errors seen so far (see [`Env::local_damage`]).
    fn eio_clear(&self);
    /// `PgSet::submit_write` + immediate local apply of the resulting `Persist` actions.
    fn submit_write(&mut self, w: WriteReq) -> Result<u64, WriteErr>;
    /// Send-first window (adr 0008 am. 2): `true` while the engine runs the one fresh client op of [`Engine::on_op`],
    /// whose `submit_write` is its last store access in this call. Inside it the env may hold the local `Persist` back
    /// until the replica messages left; outside it every `Persist` applies at once.
    fn send_first(&mut self, on: bool);
    /// Client io of one executed message (spec pg-io-stats.md 1): add it to the PG's `num_read*` / `num_write*`
    /// stats. Plain counters of the PG this core owns: no lock, no allocation.
    fn note_io(&mut self, io: &pgwire::IoCount);
    /// The engine starts a run of the client op `r` (each run: the first and every re-run after a wait). Op tracing hook.
    fn run_start(&mut self, r: &OsdReqId);
    /// The client op `r` arrived and waits in the PG gate for `why` ([`crate::view::gate_why`]). Op tracing hook.
    fn gate_in(&mut self, r: &OsdReqId, why: u8);
    /// Apply a local txn held back under [`Env::send_first`] now: the engine is about to read the store again.
    fn settle(&mut self);
    fn pg_num(&self) -> u32;
    /// Epoch the PG's current interval started at (`same_interval_since`): a dedup linking CONVERT sent before it is
    /// refused (doc/spec/dedup-linking.md 6).
    fn interval_since(&self) -> u32;
    /// Dedup linking: delete the dedup record `key` of this PG's store shard now (`peering::PgStoreOps::dedup_record_del`);
    /// `false` = not possible right now.
    fn dedup_record_del(&self, key: &[u8], incarnation: u64) -> bool;
    /// Dedup linking master side: step-1 inputs of a DEDUP for `user_pool`. Err (positive errno): EOPNOTSUPP linking
    /// off, ENOENT no such user pool.
    fn dedup_master(&self, user_pool: i64) -> Result<DedupMaster<'_>, i32>;
    /// Placement of an object in any pool: `(pgid with NO_SHARD, raw object hash)`; `None` = no such pool (copy-from
    /// source lookup).
    fn locate(&self, name: &[u8], oloc: &ObjectLocator) -> Option<(SpgT, u32)>;
    /// This OSD's id (identity of engine-internal source reads).
    fn whoami(&self) -> i64;
    fn blocklisted(&self, addr: &EntityAddr) -> bool;
    /// Is client connection `conn` still open? A watch that completes after its connection closed starts its
    /// timeout at once (classic `Watch::connect` checks the session); `true` where no connection can close.
    fn conn_open(&self, _conn: u64) -> bool {
        true
    }
    /// Snap ids removed in the pool (`(start, len)` intervals), borrowed from the map: filtered from write snapcs,
    /// hidden from snap reads and rollbacks. An empty view where the map has none.
    fn removed_snaps(&self) -> crate::snap::RemovedSnaps<'_>;
    /// Pool-snap mode (`rados mksnap`): the pool's snap context (seq, snaps descending), `None` for pools that are
    /// not in pool-snap mode. Writes use it instead of the client's unless ENFORCE_SNAPC.
    fn pool_snapc(&self) -> Option<SnapContext>;
    /// Admission preflight for a write of about `bytes` payload setting or removing `entries` omap keys / xattrs: false = the local store has no room beyond its
    /// reserves (failsafe full, ADR 0021 amendment 6).
    fn write_room(&self, bytes: usize, entries: usize) -> bool;
    /// Temporary core backpressure. Park without consuming a cold-read fallback budget.
    fn admission_ready(&self) -> bool;
    /// `history.last_epoch_marked_full` of the PG (client-ops 5.4 #11).
    fn marked_full_epoch(&self) -> u32;
    /// `(full, full_quota)` of the pool.
    fn pool_full(&self) -> (bool, bool);
    /// Pool FLAG_EIO: normal object requests must fail or wait for a new map.
    fn pool_eio(&self) -> bool;
    /// The local store is above its failsafe fill (client-ops 5.4 rule 12).
    fn failsafe_full(&self) -> bool;
    /// Osdmap values object classes read for this PG's pool.
    fn cls_map(&self) -> crate::ClsMap;
    /// `rados list-inconsistent-obj|snapset` source (pg op SCRUBLS): `(interval, encoded findings)` or a positive errno.
    fn scrub_ls(&self, arg: &peering::scrubls::LsArg) -> Result<(u32, Vec<Vec<u8>>), i32>;
    /// PG is down, incomplete or peered-but-not-active: clients get a PG-wide BLOCK backoff instead of parking (s5.3 step 2).
    fn pg_blocked(&self) -> bool;
    /// The op was sent before this PG's last split / primary change (`last_epoch_split`, `same_primary_since`): drop it,
    /// the client re-sends against the new map. Checked again when parked ops run: after a split they may belong
    /// to a child.
    fn op_stale(&self, op_epoch: u32) -> bool;
    /// Non-blocking readiness of the store pages an op on `head` over `[off, off+len)` walks (adr 0021 am. 8). false =
    /// the loads were submitted: park the op at the gate, `retry` re-checks (never block the core on a page miss).
    fn warm(&self, head: &Hobject, off: u64, len: u64) -> bool;
    /// [`warm`](Self::warm) for the removal of `head` (adr 0021 am. 33): every store page the remove visits; false = park.
    fn warm_rm(&self, head: &Hobject) -> bool;
    /// Non-blocking readiness of the PG log head a write appends to (adr 0021 am. 30); false = park like `warm`.
    fn warm_log(&self) -> bool;
    /// Should the op gate probe [`warm`](Self::warm) at all? Adaptive (false while the tree cache is warm: the probe walks the
    /// object's paths a second time, ~1.3 us of a ~15 us write); the data probes stay unconditional.
    fn probe_meta(&self) -> bool;
    /// Data prefetch of a read of `head` over `[off, off+len)` (ADR 0043); false = park like `warm`.
    fn warm_data(&self, head: &Hobject, off: u64, len: u64) -> bool;
    /// Open a residency lease for a refused op of this PG (adr 0756 step 6, `PgStoreOps::lease_open_client`; 0 = the
    /// store needs none): the probes and non-blocking runs under it ([`Env::lease_use`]) keep what they missed resident
    /// until [`Env::lease_release`].
    fn lease_open(&self) -> u64 {
        0
    }
    /// The lease of the probes and non-blocking runs that follow (0 = none). `first`: the oldest lease of this engine,
    /// which pins past the store's client lease budget; another one refused room waits for a client lease release.
    fn lease_use(&self, _lease: u64, _first: bool) {}
    /// Release a lease of [`Env::lease_open`] (the op left the refusal cycle).
    fn lease_release(&self, _lease: u64) {}
    /// Decoded object-state cache of this PG (adr 0160 D5): `(object-state generation, capacity in heads)`; `None` or
    /// capacity 0 = no cache. The generation must change whenever a txn other than this engine's replicated client
    /// writes may change an object of the PG, when it is queued and when it commits (`peering::Pg::obj_gen`).
    fn obj_cache(&self) -> Option<(u64, usize)>;
    /// This PG is an erasure-coded pool led here (EC rules for WRITEFULL).
    fn ec_pool(&self) -> bool;
    /// EC pool capabilities of this PG's pool: the SYNC_READ gate and the legacy append-only write forms (client-ops
    /// 16.4). Meaningless for a replicated pool.
    fn ec_caps(&self) -> EcCaps;
    /// Logical stripe width for bounded copy staging (1 for replicated pools).
    fn copy_stripe_width(&self) -> u64;
    /// EC primary: `None` = the logical bytes of `head` over `[off, off+len)` (clipped to the object) are decoded and
    /// ready for `ov_read`; else the op parks like a cold one on the returned wake token (the shard read that covers the
    /// range, started now or in flight, or the write of the object in flight). Replicated: `None`.
    /// `Err(StoreReadError::Later)`: a store read of the object's state (object_info, SnapSet) needs a store load, submitted
    /// under the lease in use (adr 0756 step 8): the op waits for the store wake like a cold probe.
    fn ec_wait(
        &mut self,
        head: &Hobject,
        snapid: u64,
        off: u64,
        len: u64,
    ) -> Result<Option<u64>, peering::StoreReadError>;
    /// EC primary: the wake token of a client read of `head`'s shards in flight (its sub-reads may still be held on a
    /// shard), `None` when there is none. Replicated: `None`.
    fn ec_read_on(&self, head: &Hobject) -> Option<u64>;
    /// EC PG: every OSD of the PG's up and acting sets (backfill targets are up members) advertises
    /// `FEATUREMASK_OSD_DEDUP_ECLINK` (doc/spec/dedup-linking.md 13). Replicated: `false`.
    fn ec_link_peers(&self) -> bool;
    /// Pool name and application metadata for cap checks of this PG's pool.
    fn pool_caps_info(&self) -> (&[u8], Option<&caps::AppMeta>);
    /// [`Env::pool_caps_info`] of `pool`: a copy-from source may live in a pool other than this PG's (its read is
    /// authorized against the source pool, osdcaps.md s4). An unknown pool or no map answers `("", None)`.
    fn pool_caps_info_of(&self, pool: i64) -> (&[u8], Option<&caps::AppMeta>);
    // ---- snap trimmer (spec snaptrim 7)
    /// Gate + slot: what the trimmer may do now (`No` = idle until the PG kicks again). `in_flight`: trim steps are in
    /// flight, so the PG keeps its OSD-wide Trim slot even if it may not trim any more (only the drain stops the run).
    fn trim_poll(&mut self, in_flight: bool) -> peering::TrimPoll;
    /// Pre-slot batch of a trim run (spec snaptrim 7.3, adr 0037 am. 3): one SnapMapper seek purges the queued snaps
    /// that have no clone in this PG, before any slot request and without a QoS charge. Between runs only.
    fn trim_seek(&mut self) -> peering::TrimSeek;
    fn trim_cfg(&self) -> crate::trim::TrimCfg;
    /// May one trim step writing `cost` bytes (its own write, [`crate::trim::step_cost`]) start now (the core's op QoS,
    /// best-effort class)? `Go` charges it, and an empty pass costs nothing. Asked after the mapper answered
    /// and before the step is submitted: a step that fails planning is never charged.
    fn trim_admit(&mut self, cost: u64) -> peering::qos::Admit;
    /// SnapMapper: up to `max` clones mapped to `snap`. `Ok(empty)` = the index has none (the snap is purged);
    /// `Err` = the index could not be read / decoded: SNAPTRIM_ERROR, never "purged". A form R read (adr 0756
    /// step 9): [`peering::StoreReadError::Later`] = refused for a store load, the run keeps its work item and
    /// waits for the store wake ([`Engine::retry_woken`] -> [`Engine::trim_wake`]).
    fn snap_mapper_next(
        &mut self,
        snap: u64,
        max: usize,
    ) -> Result<Vec<Hobject>, peering::StoreReadError>;
    /// No clone of `snap` is left: the PG records it as purged.
    fn trim_snap_done(&mut self, snap: u64);
    /// Leave the run (`error` = SNAPTRIM_ERROR).
    fn trim_stop(&mut self, error: bool);
    /// `n` clones / whiteout heads were deleted by trim steps.
    fn trim_counted(&mut self, n: i64);
    /// Drop a stale mapper entry (no clone object, not in the SnapSet).
    fn trim_unmap(&mut self, clone: &Hobject);
    /// Operator-visible error line (cluster log).
    fn trim_note(&mut self, msg: String);
    /// Cost share of the PG core (adr 0522): may a listing that continues where its last run stopped (CPU slice, cold
    /// leaf with progress) run now? `false` = not in this loop iteration (the host runs the PG again in the next one,
    /// [`Engine::runs_again`]). `held`: the listing holds later ops of its object (`Engine::holds_later`): no
    /// background work, always admitted.
    fn list_turn(&mut self, held: bool) -> bool;
    /// The continuation [`Env::list_turn`] admitted has run.
    fn list_ran(&mut self);
    /// No point or control work waits for the PG core (adr 0817: neither the last loop iteration nor this one so far
    /// accepted other messages than listing requests): a listing run lists whole, without the CPU slice of adr 0021 S8
    /// (the core share would admit every pass anyway). Hosts without a core share: never.
    fn list_alone(&self) -> bool {
        false
    }
    /// A loud log line of dedup linking (an unservable link or an exhausted PROBE deadline).
    fn link_warn(&mut self, msg: String);
}

/// One client message at the PG.
#[derive(Debug)]
pub struct ClientReq {
    /// `Some` = the attempt's retry number, set only after the transport
    /// validated a live placement descriptor.
    pub placement_read: Option<u32>,
    /// Session caps (osdcaps.md); `None` = unrestricted (engine-internal and test requests).
    pub caps: Option<std::sync::Arc<Caps>>,
    /// Opaque connection handle for replies.
    pub conn: u64,
    /// msgr2 header tid.
    pub tid: u64,
    pub op: Box<MOSDOp>,
    pub who: EntityName,
    /// Client-advertised identity (blocklist/watch semantics).
    pub addr: EntityAddr,
    /// Accepted transport source, independent of advertised identity.
    pub peer_addr: EntityAddr,
    /// Connection feature mask.
    pub features: u64,
}

/// A client op the engine dropped without a reply ([`Engine::take_dropped`]). The client resends it (UNBLOCK, new map)
/// or supersedes it with a new tid (linger re-registration); either way this `(conn, tid)` is never answered, so the
/// OSD ends its op-tracker record here and shares its map with the session (a copy read of another engine is answered
/// EAGAIN there and re-sent by its origin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dropped {
    pub conn: u64,
    pub tid: u64,
    /// The map epoch the client sent the op with.
    pub epoch: u32,
}

impl Dropped {
    fn of(req: &ClientReq) -> Self {
        Dropped {
            conn: req.conn,
            tid: req.tid,
            epoch: req.op.osdmap_epoch,
        }
    }
}

/// Who sent a request to the engine. Every rule that depends on it goes through here: which object hold it passes
/// ([`ObjEntry::held_against`]), dup detection, committed-state reads, the engine-internal opcodes, where its reply goes.
/// Decoded from the (pseudo) connection id, which stays the request's identity for keys and the OSD's reply routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// A client, or the OSD calling as one (its own client ops, a link fetch of another OSD, a watch timeout).
    Client,
    /// A same-PG source read of copy-from (engine/copy.rs).
    Copy,
    /// An internal op of a DEDUP run on its master (engine/dedup.rs).
    DedupRun,
    /// A promote txn of a link run (engine/linkserve.rs).
    LinkRun,
    /// A dedup linking call of the OSD (link.rs, [`crate::link::LINK_CALL`]).
    LinkCall,
    /// Master verification / quarantine of a tier deep scrub (OSD client op facility, [`VERIFY_CALL`]): decides on
    /// committed state only, may send engine-internal master operations.
    Verify,
}

/// Marks the pseudo connection (an OSD client op, bit 61) of a master verification call. Never set in a link id
/// (`core << 48 | counter`), a link call (bit 60) or a mon session (bit 62).
pub const VERIFY_CALL: u64 = 1 << 59;

/// Is `conn` the pseudo connection of a master verification call?
#[inline]
pub fn is_verify_call(conn: u64) -> bool {
    conn & (VERIFY_CALL | crate::link::LINK_CALL | 3 << 61) == VERIFY_CALL | 1 << 61
}

impl Origin {
    pub fn of(conn: u64) -> Origin {
        match conn {
            COPY_CONN => Origin::Copy,
            DEDUP_CONN => Origin::DedupRun,
            LINK_CONN => Origin::LinkRun,
            c if crate::link::is_link_call(c) => Origin::LinkCall,
            c if is_verify_call(c) => Origin::Verify,
            _ => Origin::Client,
        }
    }

    /// An op of one of the engine's own runs: its reply (or drop) goes to the run ([`RunInbox`]), never out.
    fn run(self) -> bool {
        matches!(self, Origin::Copy | Origin::DedupRun | Origin::LinkRun)
    }

    /// May send the engine-internal opcodes ([`OpInfo::internal_only`]); never a resent client op: no dup detection
    /// (idempotent by the master / link attrs).
    fn internal(self) -> bool {
        matches!(
            self,
            Origin::DedupRun | Origin::LinkRun | Origin::LinkCall | Origin::Verify
        )
    }

    /// Decides on committed state only: even its writes wait for the writes in flight on the object (link.rs).
    fn committed_only(self) -> bool {
        matches!(self, Origin::LinkCall | Origin::Verify)
    }
}

impl ClientReq {
    pub fn origin(&self) -> Origin {
        Origin::of(self.conn)
    }

    /// A request of the OSD or the engine itself on pseudo connection `conn` from `who`: unrestricted (no caps), no
    /// addresses, not a placement read, feature mask 0 (the engine's own ops; the OSD's calls into an engine set
    /// `features` to everything it speaks).
    pub fn internal(conn: u64, tid: u64, who: EntityName, op: MOSDOp) -> ClientReq {
        ClientReq {
            placement_read: None,
            caps: None,
            conn,
            tid,
            op: Box::new(op),
            who,
            addr: EntityAddr::default(),
            peer_addr: EntityAddr::default(),
            features: 0,
        }
    }

    /// The client session the op came from; `None` = engine-internal ([`is_internal_conn`]): never backed off, no drop
    /// notice, never indexed by reqid, never answered as a client.
    pub fn session(&self) -> Option<u64> {
        (!is_internal_conn(self.conn)).then_some(self.conn)
    }
}

/// `conn` has no client session: an engine-internal op ([`INTERNAL_CONN`]: watch timeout / blocklist UNWATCH), a
/// copy-from source read of this PG ([`COPY_CONN`]) or an OSD client op another engine of this OSD runs ([`COPY_BIT`]:
/// copy-from source reads and the dedup calls, host `clientop`). The internal ops of a DEDUP or link run
/// ([`DEDUP_CONN`], [`LINK_CONN`]) keep their pseudo session: they are logged with the OSD's reqid and their drops go
/// to their run ([`Origin::run`]).
///
/// [`COPY_BIT`] never marks a link: link ids are `core << 48 | counter` (bits 0..56, the core 8 bits) and mon ids carry
/// bit 62, so every `conn` of a client session has bit 61 clear.
#[inline]
pub fn is_internal_conn(conn: u64) -> bool {
    matches!(conn, INTERNAL_CONN | COPY_CONN)
        || (conn & COPY_BIT != 0 && !matches!(conn, DEDUP_CONN | LINK_CONN))
}

/// `conn` is a copy-from source read another engine of this OSD runs: the host routes it to that engine and answers its
/// origin with EAGAIN when it is not run.
#[inline]
pub fn is_routed_copy(conn: u64) -> bool {
    conn & COPY_BIT != 0 && conn != COPY_CONN
}

/// Engine output.
#[derive(Debug)]
pub enum Out {
    Reply {
        conn: u64,
        tid: u64,
        /// `Some` = the admitted attempt's retry number: transport admission
        /// follows success and error replies to the link core.
        placement_read: Option<u32>,
        /// Counter class of the request's op codes (spec ops-observability.md 2d).
        class: opwire::OpClass,
        reply: Box<MOSDOpReply>,
    },
    Notify {
        conn: u64,
        msg: MWatchNotify,
    },
    /// MOSDBackoff BLOCK / UNBLOCK.
    Backoff {
        conn: u64,
        msg: MOSDBackoff,
    },
    /// A client op on an object of another PG (any pool; engine/client.rs): send `op` to the primary of `spg` and
    /// answer with [`Engine::on_client_reply`] (`step` identifies it and its consumer).
    ClientOp {
        /// The PG that asked (its engine is told the answer).
        origin: SpgT,
        step: u64,
        /// Target PG.
        spg: SpgT,
        op: Box<MOSDOp>,
    },
    /// A dedup linking source call of a DEDUP (engine/dedup.rs): an OSD-addressed message; answer with
    /// [`Engine::on_src_reply`].
    SrcCall {
        origin: SpgT,
        step: u64,
        call: Box<SrcCall>,
    },
    /// Call `step` of this PG ([`Out::ClientOp`] / [`Out::SrcCall`]) is not wanted any more (its run ended without
    /// it): the OSD forgets it (no answer, its in-flight slot is freed). An unknown step is ignored.
    CallCancel {
        origin: SpgT,
        step: u64,
    },
}

#[derive(Default)]
struct ObjEntry {
    state: Option<ObjState>,
    /// Object-state generation `state` started from (its load or cache hit; 0 = never cache it): the post-write state
    /// goes into the object-state cache when the object becomes idle only while the PG is still at it.
    gen_: u64,
    inflight: u32,
    waiters: VecDeque<ClientReq>,
    /// A copy-from is fetching into this object: other ops wait (copy.md).
    copying: bool,
    /// A DEDUP runs on this master: other writes wait, reads pass (engine/dedup.rs).
    dedup: bool,
    /// The master data of this linked head is fetched / it is promoted: other ops wait (engine/linkserve.rs).
    linking: bool,
}

impl ObjEntry {
    /// The object is held by a run (copy fills it, DEDUP on its master, link fetch / promote) against an op of `o`
    /// (`write`: it may write): the holding run's own ops pass, a DEDUP holds against writes only (reads, link fetches
    /// of its data, pass: the data of a master incarnation never changes, doc/spec/dedup-linking.md 7).
    fn held_against(&self, o: Origin, write: bool) -> bool {
        (self.copying && o != Origin::Copy)
            || (self.dedup && write && o != Origin::DedupRun)
            || (self.linking && o != Origin::LinkRun)
    }

    /// The object's hold belongs to `o`'s run.
    fn held_by(&self, o: Origin) -> bool {
        match o {
            Origin::Copy => self.copying,
            Origin::DedupRun => self.dedup,
            Origin::LinkRun => self.linking,
            Origin::Client | Origin::LinkCall | Origin::Verify => false,
        }
    }

    /// Nothing in flight, nobody waiting, no copy filling it, no DEDUP on it: the entry has nothing to say any more.
    fn is_idle(&self) -> bool {
        self.inflight == 0
            && !self.copying
            && !self.dedup
            && !self.linking
            && self.waiters.is_empty()
    }
}

/// Replies (`got`, by tid) and drops (tids) of the internal ops of one kind of run, routed there by [`Origin`] when
/// pushed: a run takes only its own, nothing scans the output.
#[derive(Default)]
struct RunInbox {
    got: Vec<(u64, Box<MOSDOpReply>)>,
    dropped: Vec<u64>,
}

impl RunInbox {
    fn is_empty(&self) -> bool {
        self.got.is_empty() && self.dropped.is_empty()
    }
}

struct Inflight {
    head: Hobject,
    reply: Box<MOSDOpReply>,
    effects: Vec<Effect>,
    final_oi: Option<ObjectInfo>,
    reqid: OsdReqId,
    version: Eversion,
    user_version: u64,
    rc: i32,
    dups: Vec<ClientReq>,
    /// The request itself: re-queued (not dropped) on a new interval, the client does not resend when the primary stays.
    req: ClientReq,
}

/// Counters (diagnostics / tell).
#[derive(Debug, Default, Clone)]
pub struct Counters {
    /// Successful primary-side link serving and source conversions (dedup-linking.md 8).
    pub dedup_promotes: u64,
    pub dedup_promote_bytes: u64,
    pub dedup_promote_ns: u64,
    pub dedup_master_reads: u64,
    pub dedup_master_read_bytes: u64,
    pub dedup_sources_linked: u64,

    pub ops: u64,
    pub reads: u64,
    pub writes: u64,
    /// Writes that ran the plain-overwrite executor (`fast`) instead of the general one.
    pub fast_writes: u64,
    pub errors: u64,
    pub dups: u64,
    pub parked_gate: u64,
    pub backoffs: u64,
    pub parked_obj: u64,
    /// Ops parked because a local read hit a damaged object that is being repaired from a peer.
    pub parked_repair: u64,
    pub pg_ops: u64,
    /// Re-queued ops dropped because a split (or primary change) happened after the client sent them.
    pub stale: u64,
    /// Ops dropped without a reply because the pool was full: a growing write at a FULL pool, or a write-ordered op
    /// sent before the epoch that marked the pool full (the client resends after it learns the map).
    pub full_drops: u64,
    /// Backoff protocol of this PG (client-ops s6, the liveness suite's path coverage): BLOCK / UNBLOCK messages sent,
    /// ACK_BLOCKs received, ACKs that named no live record (the client holds a BLOCK of a PG incarnation this OSD no
    /// longer has) and ops dropped because a live record covered them ([`Backoffs::covers`]).
    pub backoff_block_sent: u64,
    pub backoff_unblock_sent: u64,
    pub backoff_ack_rcvd: u64,
    pub backoff_ack_unknown: u64,
    /// Ops dropped without a reply at intake because a live backoff record of their session covered them: > 0 with no
    /// live record left is the signature of a lost UNBLOCK (the client never resends).
    pub backoff_covered_drop: u64,
    /// Client ops dropped without a reply, one per [`DropReason`] (index [`DropReason::index`]).
    pub dropped_noreply: [u64; DropReason::COUNT],
    /// Snap trim steps submitted / failed steps.
    pub trim_steps: u64,
    pub trim_errors: u64,
    /// Trim steps committed (every replica acked) and the clones those steps deleted (OSD perf counter
    /// `snaptrim_steps` / `snaptrim_clones_removed`; a shrink deletes no clone).
    pub trim_committed: u64,
    pub trim_clones_removed: u64,
    /// Snap ids the pre-slot batch retired (no clone in this PG; OSD perf counter `snaptrim_snaps_purged_empty`).
    pub trim_purged_empty: u64,
    /// Executions refused by a cold store page (omap scan, cls read, ...) and parked until the load finished (ADR 0021 am. 11).
    pub parked_scan: u64,
    /// Object-state cache (adr 0160 D5, only counted while it is on): states served from it / loaded from the store.
    pub obj_hits: u64,
    pub obj_misses: u64,
    /// Copies that waited for the OSD-wide copy memory budget (copy.md 4.6).
    pub copy_waits: u64,
    /// Best-effort removals of copy temp objects (or their txn encoding) the store refused; the temp stays until the
    /// next interval change.
    pub copy_discard_errors: u64,
    /// Gated ops a store wake probed / skipped because its tokens did not name them (or a write behind the PG log head an
    /// earlier write of the same scan found not ready) / wake batches that woke every gated op (an unnamed change, token
    /// overflow, EC or tick wake; adr 0043 am. 9).
    pub wake_probes: u64,
    pub wake_skips: u64,
    /// Work of the gate scans of [`Engine::retry`] (ops noted and ordering queries answered): linear in the gate.
    pub gate_scan_steps: u64,
    /// Entries visited by retry sweeps, including named skips and successful runs.
    pub gate_visit_steps: u64,
    /// Refused read sessions checked at budgeted retry visits.
    pub scan_wake_steps: u64,
    /// Parked requests examined or moved in bounded retry slices.
    pub parked_retry_steps: u64,
    /// Gate visits held for the transferring object or a PG-wide operation.
    pub parked_transfer_holds: u64,
    /// Op-vector classifications run on the message path (a `CALL` op allocates its class/method names there): tests
    /// assert one per run, never one per precheck plus one per execution.
    pub classify_calls: u64,
    /// Lookups of the first parked op of an object (tests: the per-object index keeps each one O(1)).
    pub parked_probes: u64,
    /// Gated replicated reads a wake hit ran straight away (no second probe of data the wake says arrived).
    pub wake_direct: u64,
    pub wake_all: u64,
    /// Listing continuations `Env::list_turn` left for the next loop iteration (adr 0522).
    pub list_deferred: u64,
    /// Store refusals (probe or run) that left the gated op without a named cause: the store tracked no token
    /// (`notoken`) / more than [`CAUSE_MAX`] tokens (`overflow`). Such an op has no wake of its own (issue #5).
    pub gate_refused_notoken: u64,
    pub gate_refused_overflow: u64,
    /// Gate arrivals that walked the gate for the ops without a named cause, and the probes those walks ran.
    pub gate_arrival_passes: u64,
    pub gate_arrival_probes: u64,
}

impl Counters {
    /// One row per counter: `(name, value)`, the names `dump_pgs` reports for this engine's counters (the same numbers
    /// the OSD perf counters sum, see `perfx::EngCum`); a row of [`Self::dropped_noreply`] is named
    /// [`DropReason::counter_name`]. The single place a new field is added to the dump; [`Counters::ROW_COUNT`] keeps it
    /// exhaustive (test `counters_rows_cover_every_field`).
    pub fn rows(&self) -> Vec<(&'static str, u64)> {
        let mut v = vec![
            ("dedup_promotes", self.dedup_promotes),
            ("dedup_promote_bytes", self.dedup_promote_bytes),
            ("dedup_promote_ns", self.dedup_promote_ns),
            ("dedup_master_reads", self.dedup_master_reads),
            ("dedup_master_read_bytes", self.dedup_master_read_bytes),
            ("dedup_sources_linked", self.dedup_sources_linked),
            ("ops", self.ops),
            ("reads", self.reads),
            ("writes", self.writes),
            ("fast_writes", self.fast_writes),
            ("errors", self.errors),
            ("dups", self.dups),
            ("parked_gate", self.parked_gate),
            ("backoffs", self.backoffs),
            ("parked_obj", self.parked_obj),
            ("parked_repair", self.parked_repair),
            ("pg_ops", self.pg_ops),
            ("stale", self.stale),
            ("full_drops", self.full_drops),
            ("backoff_block_sent", self.backoff_block_sent),
            ("backoff_unblock_sent", self.backoff_unblock_sent),
            ("backoff_ack_rcvd", self.backoff_ack_rcvd),
            ("backoff_ack_unknown", self.backoff_ack_unknown),
            ("backoff_covered_drop", self.backoff_covered_drop),
            ("trim_steps", self.trim_steps),
            ("trim_errors", self.trim_errors),
            ("trim_committed", self.trim_committed),
            ("trim_clones_removed", self.trim_clones_removed),
            ("trim_purged_empty", self.trim_purged_empty),
            ("parked_scan", self.parked_scan),
            ("obj_hits", self.obj_hits),
            ("obj_misses", self.obj_misses),
            ("copy_waits", self.copy_waits),
            ("copy_discard_errors", self.copy_discard_errors),
            ("wake_probes", self.wake_probes),
            ("wake_skips", self.wake_skips),
            ("gate_scan_steps", self.gate_scan_steps),
            ("gate_visit_steps", self.gate_visit_steps),
            ("scan_wake_steps", self.scan_wake_steps),
            ("parked_retry_steps", self.parked_retry_steps),
            ("parked_transfer_holds", self.parked_transfer_holds),
            ("classify_calls", self.classify_calls),
            ("parked_probes", self.parked_probes),
            ("wake_direct", self.wake_direct),
            ("wake_all", self.wake_all),
            ("list_deferred", self.list_deferred),
            ("gate_refused_notoken", self.gate_refused_notoken),
            ("gate_refused_overflow", self.gate_refused_overflow),
            ("gate_arrival_passes", self.gate_arrival_passes),
            ("gate_arrival_probes", self.gate_arrival_probes),
        ];
        for r in DropReason::ALL {
            v.push((r.counter_name(), self.dropped_noreply[r.index()]));
        }
        v
    }

    /// Number of rows [`Self::rows`] must return (`dropped_noreply` expands to one row per reason).
    pub const ROW_COUNT: usize = 50 + DropReason::COUNT;
}

/// Why a client op was dropped without a reply: one `client_ops_dropped_noreply_<reason>` counter each, in `perf dump`
/// and in the engine's `dump_pgs` object. The `text` of the OSD-level reasons is the key of
/// `PgCounters::dropped_ops` (the classic names, unchanged).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DropReason {
    NotInActingSet,
    PassivePg,
    NotPrimary,
    OsdStopping,
    ConnectionGone,
    NoConnectionInfo,
    PastIntervalBoundsStop,
    StaleEpoch,
    PoolEio,
    PgHostDead,
    ObjectNotInPg,
    /// The op was sent before the PG's last split / primary change (`Counters::stale`).
    Stale,
    /// The pool or the local store is full (`Counters::full_drops`).
    Full,
    /// The session was just BLOCKed (PG-wide or object-level) or is at the gate / park bound: BLOCK sent, op dropped,
    /// the client resends on the UNBLOCK. A drop covered by a record that was already live is
    /// `Counters::backoff_covered_drop` instead.
    BackoffBlock,
    /// The PG (engine) is gone: merge source, not its primary any more, teardown.
    Teardown,
}

impl DropReason {
    pub const ALL: [DropReason; 15] = [
        DropReason::NotInActingSet,
        DropReason::PassivePg,
        DropReason::NotPrimary,
        DropReason::OsdStopping,
        DropReason::ConnectionGone,
        DropReason::NoConnectionInfo,
        DropReason::PastIntervalBoundsStop,
        DropReason::StaleEpoch,
        DropReason::PoolEio,
        DropReason::PgHostDead,
        DropReason::ObjectNotInPg,
        DropReason::Stale,
        DropReason::Full,
        DropReason::BackoffBlock,
        DropReason::Teardown,
    ];
    pub const COUNT: usize = Self::ALL.len();

    #[inline]
    pub fn index(self) -> usize {
        self as usize
    }

    /// The reason text: the `PgCounters::dropped_ops` key and the drop log line.
    pub fn text(self) -> &'static str {
        match self {
            DropReason::NotInActingSet => "not in acting set",
            DropReason::PassivePg => "passive pg",
            DropReason::NotPrimary => "not primary",
            DropReason::OsdStopping => "osd stopping",
            DropReason::ConnectionGone => "connection gone",
            DropReason::NoConnectionInfo => "no connection info",
            DropReason::PastIntervalBoundsStop => "past interval bounds stop",
            DropReason::StaleEpoch => "stale epoch",
            DropReason::PoolEio => "pool EIO",
            DropReason::PgHostDead => "pg host dead",
            DropReason::ObjectNotInPg => "object not in this pg",
            DropReason::Stale => "stale",
            DropReason::Full => "full",
            DropReason::BackoffBlock => "backoff",
            DropReason::Teardown => "teardown",
        }
    }

    /// Name of this reason's counter in `perf dump` and `dump_pgs`.
    pub fn counter_name(self) -> &'static str {
        match self {
            DropReason::NotInActingSet => "client_ops_dropped_noreply_not_in_acting_set",
            DropReason::PassivePg => "client_ops_dropped_noreply_passive_pg",
            DropReason::NotPrimary => "client_ops_dropped_noreply_not_primary",
            DropReason::OsdStopping => "client_ops_dropped_noreply_osd_stopping",
            DropReason::ConnectionGone => "client_ops_dropped_noreply_connection_gone",
            DropReason::NoConnectionInfo => "client_ops_dropped_noreply_no_connection_info",
            DropReason::PastIntervalBoundsStop => {
                "client_ops_dropped_noreply_past_interval_bounds_stop"
            }
            DropReason::StaleEpoch => "client_ops_dropped_noreply_stale_epoch",
            DropReason::PoolEio => "client_ops_dropped_noreply_pool_eio",
            DropReason::PgHostDead => "client_ops_dropped_noreply_pg_host_dead",
            DropReason::ObjectNotInPg => "client_ops_dropped_noreply_object_not_in_this_pg",
            DropReason::Stale => "client_ops_dropped_noreply_stale",
            DropReason::Full => "client_ops_dropped_noreply_full",
            DropReason::BackoffBlock => "client_ops_dropped_noreply_backoff",
            DropReason::Teardown => "client_ops_dropped_noreply_teardown",
        }
    }
}

/// Causes of the gated ops (adr 0043 am. 9) plus a token index: "does this wake name any of them" and "which ops does it
/// hit" are a few lookups, not a walk of the gate. Each op keeps its slot in every token list it is on, so taking it
/// out is O(its tokens) however many ops share a token ([`ORDER_TOK`], a hot page).
#[derive(Default)]
struct Waits {
    /// op -> its cause and, per token of the cause, its slot in that token's list (`u32::MAX`: a repeated token)
    m: FastMap<(u64, u64), (Cause, [u32; CAUSE_MAX])>,
    /// token -> the ops whose cause names it
    idx: FastMap<u64, Vec<(u64, u64)>>,
    epoch: u64,
    idle_epoch: u64,
    all_epoch: u64,
    all_idle_epoch: u64,
    token_wakes: FastMap<u64, (u64, u64)>,
}

impl Waits {
    fn wake(&mut self, w: &WakeSet, pending: bool) {
        if !w.any() {
            return;
        }
        self.epoch += 1;
        if !pending {
            self.idle_epoch = self.epoch;
        }
        if w.all {
            self.all_epoch = self.epoch;
            if !pending {
                self.all_idle_epoch = self.epoch;
            }
        } else {
            for t in w.tokens() {
                if self.idx.contains_key(t) {
                    let e = self.token_wakes.entry(*t).or_default();
                    e.0 = self.epoch;
                    if !pending {
                        e.1 = self.epoch;
                    }
                }
            }
        }
    }
    fn wake_of(&self, key: &(u64, u64)) -> (u64, u64) {
        let Some(c) = self.get(key).filter(|c| !c.is_unknown()) else {
            return (self.epoch, self.idle_epoch);
        };
        c.tokens()
            .iter()
            .filter_map(|t| self.token_wakes.get(t))
            .fold(
                (self.all_epoch, self.all_idle_epoch),
                |(w, i), &(tw, ti)| (w.max(tw), i.max(ti)),
            )
    }
    fn get(&self, k: &(u64, u64)) -> Option<&Cause> {
        self.m.get(k).map(|e| &e.0)
    }
    fn contains(&self, k: &(u64, u64)) -> bool {
        self.m.contains_key(k)
    }
    fn len(&self) -> usize {
        self.m.len()
    }
    fn insert(&mut self, k: (u64, u64), c: Cause) {
        self.remove(&k);
        let mut at = [u32::MAX; CAUSE_MAX];
        let toks = c.tokens();
        for (i, t) in toks.iter().enumerate() {
            if toks[..i].contains(t) {
                continue;
            }
            let v = self.idx.entry(*t).or_default();
            at[i] = v.len() as u32;
            v.push(k);
        }
        self.m.insert(k, (c, at));
    }
    fn remove(&mut self, k: &(u64, u64)) {
        let Some((c, at)) = self.m.remove(k) else {
            return;
        };
        for (i, t) in c.tokens().iter().enumerate() {
            if at[i] == u32::MAX {
                continue;
            }
            let j = at[i] as usize;
            let Some(v) = self.idx.get_mut(t) else {
                continue;
            };
            let last = v.len() - 1;
            v.swap_remove(j);
            if j < last {
                // the token's last op moved into the freed slot: it records that slot now
                let moved = v[j];
                if let Some((mc, mat)) = self.m.get_mut(&moved)
                    && let Some(s) = (0..mc.tokens().len())
                        .find(|&s| mc.tokens()[s] == *t && mat[s] as usize == last)
                {
                    mat[s] = j as u32;
                }
            } else if v.is_empty() {
                self.idx.remove(t);
                self.token_wakes.remove(t);
            }
        }
    }
    /// Drop the cause of every op that names `t` (they are probed on the next walk).
    fn drop_token(&mut self, t: u64) {
        while let Some(&k) = self.idx.get(&t).and_then(|v| v.last()) {
            self.remove(&k);
        }
    }
    fn clear(&mut self) {
        if !self.m.is_empty() {
            self.m.clear();
            self.idx.clear();
            self.token_wakes.clear();
        }
    }
    /// Does `w` name a token some cause waits for?
    fn named(&self, w: &WakeSet) -> bool {
        w.tokens().iter().any(|t| self.idx.contains_key(t))
    }
    /// The ops whose cause `w` hits (not `all`), each once, into `out`.
    fn hit(&self, w: &WakeSet, queued: &FastMap<(u64, u64), ()>, out: &mut Vec<(u64, u64)>) {
        out.clear();
        for t in w.tokens() {
            if let Some(v) = self.idx.get(t) {
                // Retained hits already have an ordered queue position. Do not
                // copy, sort, or resolve their gate rank again on overlapping wakes.
                out.extend(v.iter().filter(|k| !queued.contains_key(k)).copied());
            }
        }
        out.sort_unstable();
        out.dedup();
    }
}

/// One trim step in flight: the head its txn rewrites (the completion drains that object) and its clone (the mapper keeps
/// listing it until the txn commits, so a refill filters it out).
#[derive(Debug)]
struct TrimStep {
    head: Hobject,
    clone: Hobject,
    /// The step deletes the clone (its last snap) instead of shrinking it: counted as `snaptrim_clones_removed` when it
    /// commits.
    clone_deleted: bool,
}

/// Snap trimmer state of the engine (spec snaptrim 7.3).
#[derive(Debug, Default)]
struct TrimRun {
    /// Earliest time of the next refill (pacing sleep / QoS hold / retry); 0 = none.
    wake_at: Mono,
    /// A step failed: no refill starts any more; SNAPTRIM_ERROR once the in-flight steps finish.
    error: bool,
    /// The run was aborted (interval change, failed repop): stop quietly when the in-flight steps finish.
    aborted: bool,
    /// The current wait for a refused step (not active / object degraded) was reported to the operator; cleared when
    /// a step is submitted again.
    blocked_noted: bool,
    /// A pass stopped with nothing started and waits for the event that ends its wait, never a timer:
    /// [`Engine::trim_wake`] resumes it.
    waiting: bool,
    /// Residency lease of the run's refused state reads (0 = none): opened at the run's first refusal, used by
    /// its re-runs (a run answered without a refusal releases it), released when the run ends (nothing left to
    /// trim), is cancelled (error, interval change, teardown) or yields (stale entries); a wait for the trim slot or
    /// for a store load keeps it (adr 0756 am. 10, [`Engine::trim_lease_release`]).
    lease: u64,
}

pub struct Engine {
    spg: SpgT,
    limits: Limits,
    /// Class load/default lists of this OSD (cls.md 2.1).
    classes: clsx::ClassPolicy,
    objs: FastMap<Hobject, ObjEntry>,
    /// Decoded state of idle heads (adr 0160 D5).
    cache: crate::objcache::ObjCache,
    inflight: BTreeMap<u64, Inflight>,
    by_reqid: FastMap<OsdReqId, u64>,
    gate: Gate,
    /// Resume a budget-limited gate sweep; Some(0) schedules its wrapped prefix.
    retry_from: Option<usize>,
    /// A wake or insertion before the cursor needs a wrapped prefix pass.
    retry_wrap: bool,
    /// `ahead` holds exactly the ops before `retry_from` (the walk stopped at the budget cursor and can resume there
    /// without re-walking the prefix). Anything that removes or inserts a gate op before the cursor clears it.
    ahead_ok: bool,
    /// The pending sweep started on an `all` wake: its later slices probe every op too, named or not.
    sweep_all: bool,
    /// Scratch of the targeted pass of [`Engine::retry_inner`] (no allocation per wake).
    hit_keys: Vec<(u64, u64)>,
    hit_pos: Vec<(usize, (u64, u64))>,
    /// Named hits deferred by the visit budget; deduplicated across overlapping wakes.
    hit_pending: VecDeque<(u64, u64)>,
    hit_queued: FastMap<(u64, u64), ()>,
    slot_wake_pending: bool,
    /// Retained work sleeps until a store/admission wake can make progress.
    admission_wait: bool,
    /// The last retry left only cold gated requests or a completed blocked parked
    /// sweep (PG active and readable). A device wake or PG-state change can advance it.
    cold_only: bool,
    /// The last retry left a listing continuation for the next loop iteration (`Env::list_turn`).
    list_deferred: bool,
    /// Ops waiting for their object (degraded / missing / scrubbed / repaired), in arrival order per object.
    parked_obj: ParkQueue,
    parked_retry: ParkQueue,
    /// A fresh request or wake requests one parked sweep; blocked snapshots then sleep.
    park_ready: bool,
    /// A wake during a snapshot must also revisit its already-reparked prefix.
    park_again: bool,
    park_current: Option<(u64, (u64, u64))>,
    /// Head whose older parked followers must reach the gate before it may run.
    park_move: Option<(Hobject, Option<(u64, u64)>)>,

    out: Vec<Out>,
    /// Every client op dropped WITHOUT a reply (inside a backoff, stale after a split, gate full, PG torn down): the
    /// OSD ends its tracker record and shares its map with these clients, otherwise a client that learns nothing waits
    /// for its own tick (10 s).
    dropped: Vec<Dropped>,
    /// Replies / drops of the internal ops of copy, DEDUP and link runs ([`Engine::push_reply`], [`Engine::note_dropped`]).
    copy_in: RunInbox,
    dedup_in: RunInbox,
    link_in: RunInbox,
    watch: Watches,
    backoffs: Backoffs,
    /// Gate bound for NEW ops: MAX_PARKED, raised to what a reset re-queued (those must never be dropped).
    gate_cap: usize,
    /// Arrival order of the gated ops and of the dups waiting on an in-flight write (`stamp`): a failed write puts its
    /// dups back among the gated ops by it. Pruned to the live ops when it outgrows the gate.
    stamps: FastMap<(u64, u64), u64>,
    arrival: u64,
    /// Scratch of the gate scan (capacity kept between wakes).
    ahead: Ahead,
    last_epoch: u32,
    internal_tid: u64,
    /// Trim steps in flight: write tid -> step. Up to `osd_pg_max_concurrent_snap_trims` per PG; a commit refills its
    /// slot at once (adr 0037 am. 5).
    trims: BTreeMap<u64, TrimStep>,
    trim: TrimRun,
    /// Ops whose last run was refused by a cold page or a listing slice, with their residency leases ([`Scan`]).
    scan: Scan,
    /// What a gated op waited for at its last probe (store tokens, adr 0043 am. 9): `(conn, tid)` -> cause. Only ops whose
    /// last cold probe named a cause are here; every other gated op is probed on every wake. Dropped whenever the gate loop
    /// cannot probe (not active, admission, probe cap), so a consumed wake never leaves an op behind.
    waits: Waits,
    /// The EC `LINK_PROBE` with data that may warm the decoded read cache now (`(conn, tid)`; valid while it is gated):
    /// one such PROBE per PG, the cache holds 64 MiB (doc/spec/dedup-linking.md 13).
    probe_slot: Option<(u64, u64)>,
    pub c: Counters,
    /// Copies in flight (copy.rs), by id; fetched sources waiting for their message to run; copies over the cap.
    copies: BTreeMap<u64, copy::CopyState>,
    copy_id: u64,
    /// Sequence of client op steps (client.rs).
    call_seq: u64,
    copy_done: FastMap<(u64, u64), std::sync::Arc<CopySrc>>,
    /// Writes of staged copy chunks in flight: write tid -> copy id.
    stage_tids: FastMap<u64, u64>,
    /// Temp objects of finished copies whose message did not use them: removed at the next entry point.
    temp_garbage: Vec<Hobject>,
    copy_queue: VecDeque<ClientReq>,
    in_copy_poll: bool,
    /// Memory budget shared by the copies of the whole OSD; time queued copies try for it again (0 = none).
    copy_budget: std::sync::Arc<copy::CopyBudget>,
    copy_wake: Mono,
    /// DEDUP runs (dedup.rs) by id.
    dedups: BTreeMap<u64, dedup::DedupRun>,
    /// Internal op tid / source call step of a DEDUP run -> its id.
    dedup_steps: FastMap<u64, u64>,
    in_dedup_poll: bool,
    /// Fetches / promotes of linked heads (linkserve.rs) by id; data fetched for a message waiting to run (with its
    /// budget); time runs waiting for budget try again (0 = none).
    links: BTreeMap<u64, linkserve::LinkRun>,
    /// Master read step / promote tid of a link run -> its id.
    link_steps: FastMap<u64, u64>,
    link_seq: u64,
    link_done: FastMap<(u64, u64), (std::sync::Arc<LinkData>, Option<copy::Hold>)>,
    link_wake: Mono,
    in_link_poll: bool,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("spg", &self.spg)
            .field("inflight", &self.inflight.len())
            .finish_non_exhaustive()
    }
}

/// Debug builds: an object-state cache hit must equal what the store holds (adr 0160 D5). A store read error is no
/// verdict (the cache then serves the last good state, like a store-level cache would).
#[cfg(debug_assertions)]
fn verify_hit<E: Env>(env: &E, spg: SpgT, head: &Hobject, hit: &ObjState) {
    let stored = load_state(env, spg, head);
    env.eio_clear();
    if let Ok(s) = stored {
        assert_eq!(
            &s, hit,
            "pg {spg}: stale object-state cache entry for {head:?}"
        );
    }
}

/// The message changes the object: any write-mode op in it (computed after the gate's cheap skips; walking the op vector
/// costs more than a hash lookup).
#[inline]
fn writes(m: &MOSDOp) -> bool {
    m.ops.iter().any(|o| o.op & code::MODE_WR != 0)
}

/// Only reads the object: no state change, no effect (watch / notify / cls), no read-ordering flag. Two such messages on
/// one object give the same replies in either order, so neither waits for the other at the gate, whatever their sessions
/// (spec client-ops 5.5: reads share the object lock; 5.7 step 9: replies of different ops are not ordered, the client
/// matches them by tid; 5.12: no reply-order contract on EC or replicated pools). A cold page or an EC shard read of one
/// read holds no other read of the object: a sequential reader's queue of small reads does not wait for the slowest read
/// ahead of it (adr 0043 am. 21). Every other pair keeps its order.
fn pure_read(m: &MOSDOp) -> bool {
    m.flags & opwire::consts::flag::RWORDERED == 0
        && !m.oid.is_empty()
        && m.ops.iter().all(|o| {
            matches!(
                o.op,
                code::READ
                    | code::SYNC_READ
                    | code::SPARSE_READ
                    | code::STAT
                    | code::GETXATTR
                    | code::GETXATTRS
                    | code::CMPXATTR
                    | code::OMAP_GET_KEYS
                    | code::OMAP_GET_VALS
                    | code::OMAP_GET_HEADER
                    | code::OMAP_GET_VALS_BY_KEYS
                    | code::OMAP_CMP
                    | code::CHECKSUM
                    | code::CMPEXT
            )
        })
}

/// An op waiting for its object in `Engine::parked_obj` (client-ops 5.4 #15, #16; adr 0065).
struct Parked {
    req: ClientReq,
    /// Parked at a gate only write-ordered ops wait for (client-ops 5.4 #16: the object, or a clone the write makes, is
    /// degraded / backfilling on a peer; scrub write block): nothing of it ran (no log entry, no repop, nothing applied).
    /// While it is the first parked op of its object, a pure read that arrives later passes it and returns the state before
    /// it (5.5 (6)); the read still waits for writes in flight and for its own gates (object missing here). `false`: the
    /// object is unreadable here (missing, being repaired: reads wait too), or the op only queued behind an earlier parked
    /// op of its object (never passed until a retry judged it).
    write_gate: bool,
}

/// `b` (later) must stay behind `a` (earlier, gated): same object, unless both only read it.
fn ordered(a: &ClientReq, b: &ClientReq) -> bool {
    // the op-kind test first: the gate walk compares every gated op with the ones ahead of it, and listings of one
    // object would otherwise compare their names each time
    !(pure_read(&a.op) && pure_read(&b.op)) && same_obj(&a.op, &b.op)
}

/// The ops ahead of the scan position of [`Engine::retry_inner`], by object: answers "does an op ahead order before `r`"
/// ([`ordered`]) in O(1), so a scan of the gate is linear. Objects are keyed by the 64-bit hash [`Gate`] keeps per op
/// (a collision only holds an op back one more wake: its blocker leaves the gate). Counted, so an op that leaves the
/// gate before a pending sweep's cursor leaves the set too ([`Ahead::remove`]) and the sweep resumes where it stopped.
#[derive(Default)]
struct Ahead {
    any: FastMap<u64, u32>,
    writers: FastMap<u64, u32>,
    /// Ops added that do not write ([`writes`]): with the [`Gate`] count it tells whether any op past the scan position
    /// could run while the PG log head is not ready.
    nonwrites: usize,
    /// Ops added that had no cause entry ([`Waits`]) when added, or lost it since: with the gate and cause counts it
    /// tells whether any unnamed op is left past the scan position.
    unnamed: usize,
    /// Entries added and queries answered: the scan's work (tests).
    steps: u64,
}

/// What the gate scan needs of one op for [`Ahead`] (kept per op by [`Gate`]).
#[derive(Clone, Copy)]
struct AheadKey {
    obj: u64,
    read: bool,
    nonwrite: bool,
}

/// 64-bit hash of the target object of `m` (as [`same_obj`]) under `seed`.
fn obj_hash(seed: &foldhash::fast::RandomState, m: &MOSDOp) -> u64 {
    use std::hash::{BuildHasher, Hash, Hasher};
    let mut h = seed.build_hasher();
    m.hash.hash(&mut h);
    m.oid.hash(&mut h);
    m.oloc.nspace.hash(&mut h);
    let key = if m.oloc.key == m.oid {
        &[][..]
    } else {
        m.oloc.key.as_slice()
    };
    key.hash(&mut h);
    h.finish()
}

impl Ahead {
    fn add(&mut self, k: AheadKey, unnamed: bool) {
        self.steps += 1;
        self.nonwrites += usize::from(k.nonwrite);
        self.unnamed += usize::from(unnamed);
        *self.any.entry(k.obj).or_default() += 1;
        if !k.read {
            *self.writers.entry(k.obj).or_default() += 1;
        }
    }
    /// Undo [`Self::add`] of an op that left the gate before the scan position.
    fn remove(&mut self, k: AheadKey, unnamed: bool) {
        fn dec(m: &mut FastMap<u64, u32>, o: u64) {
            if let Some(n) = m.get_mut(&o) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&o);
                }
            }
        }
        self.nonwrites -= usize::from(k.nonwrite);
        // saturating: a cause cleared wholesale (`Waits::clear`) leaves the count high, never low
        self.unnamed = self.unnamed.saturating_sub(usize::from(unnamed));
        dec(&mut self.any, k.obj);
        if !k.read {
            dec(&mut self.writers, k.obj);
        }
    }
    /// Some op added before orders ahead of the op of `k` (same object, unless both only read it).
    fn blocks(&mut self, k: AheadKey) -> bool {
        self.steps += 1;
        self.any.contains_key(&k.obj) && (!k.read || self.writers.contains_key(&k.obj))
    }
    fn clear(&mut self) {
        self.any.clear();
        self.writers.clear();
        self.nonwrites = 0;
        self.unnamed = 0;
    }
}

/// The gated ops of one object in gate order: (key, not a pure read), and how many of them are not pure reads.
#[derive(Default)]
struct ObjOrder {
    q: Queue<((u64, u64), bool)>,
    nonreads: u32,
}

/// One gated op as the gate indexes it.
#[derive(Clone, Copy)]
struct Slot {
    key: (u64, u64),
    ak: AheadKey,
    object_handle: usize,
}

/// A request and its index metadata share one global sequence node.
struct GateEntry {
    req: ClientReq,
    slot: Slot,
}

/// Stable-handle balanced sequences for entries and per-object ordering.
/// Named wakes look up only their hit keys; rank lookup and removal are logarithmic
/// and never scan or move unrelated requests. Object queues carry subtree writer
/// counts, so read ordering also needs no prefix scan.
#[derive(Default)]
struct Gate {
    q: Queue<GateEntry>,
    keys: FastMap<(u64, u64), usize>,
    nonwrites: usize,
    /// The deepest the gate ever was (per-PG diagnostic, [`Engine::gate_depth`]).
    max: usize,
    /// object hash -> its gated ops in gate order
    objs: FastMap<u64, ObjOrder>,
    seed: foldhash::fast::RandomState,
    /// Ops a [`Gate::remove`] left without an earlier gated op of their object ordering ahead of them (they were
    /// [`Gate::blocked_at`] before, not now); the engine takes them after every removal ([`Engine::gate_remove`]).
    freed: Vec<(u64, u64)>,
}

impl std::ops::Index<usize> for Gate {
    type Output = ClientReq;
    fn index(&self, pos: usize) -> &ClientReq {
        &self.q[pos].req
    }
}

// Resends refresh transport metadata without replacing the original logical operation.
fn refresh_delivery(old: &mut ClientReq, r: &ClientReq) {
    old.op.osdmap_epoch = old.op.osdmap_epoch.max(r.op.osdmap_epoch);
    if r.op.retry_attempt >= old.op.retry_attempt {
        old.op.retry_attempt = r.op.retry_attempt;
        old.placement_read = r.placement_read;
        old.op.placement_read = r.op.placement_read;
    }
}

impl Gate {
    fn len(&self) -> usize {
        self.q.len()
    }
    fn is_empty(&self) -> bool {
        self.q.is_empty()
    }
    fn front(&self) -> Option<&ClientReq> {
        self.q.front().map(|entry| &entry.req)
    }
    fn iter(&self) -> impl Iterator<Item = &ClientReq> {
        self.q.iter().map(|entry| &entry.req)
    }
    fn iter_from(&self, pos: usize) -> impl Iterator<Item = &ClientReq> {
        self.q.iter_from(pos).map(|entry| &entry.req)
    }
    fn slot_at(&self, pos: usize) -> Slot {
        self.q[pos].slot
    }
    fn slot(&self, r: &ClientReq) -> Slot {
        Slot {
            key: (r.conn, r.tid),
            ak: AheadKey {
                obj: obj_hash(&self.seed, &r.op),
                read: pure_read(&r.op),
                nonwrite: !writes(&r.op),
            },
            object_handle: 0,
        }
    }
    fn akey(&self, i: usize) -> AheadKey {
        self.slot_at(i).ak
    }
    /// A resend keeps the original logical operation, arrival order and read session.
    /// Only delivery metadata advances; older duplicates cannot roll it back.
    fn coalesce(&mut self, r: &ClientReq) -> bool {
        let Some(&handle) = self.keys.get(&(r.conn, r.tid)) else {
            return false;
        };
        refresh_delivery(&mut self.q.get_handle_mut(handle).req, r);
        true
    }
    fn put(&mut self, at: usize, r: ClientReq) -> bool {
        if self.coalesce(&r) {
            return false;
        }
        let mut s = self.slot(&r);
        self.nonwrites += usize::from(s.ak.nonwrite);
        let l = self.objs.entry(s.ak.obj).or_default();
        let before = if at == 0 {
            0
        } else if at == self.q.len() {
            l.q.len()
        } else {
            // Existing entries retain their relative order. Search only this object's
            // balanced queue, comparing stable handles in the global sequence.
            l.q.partition_point(|(key, _)| self.q.rank(self.keys[key]) < at)
        };
        s.object_handle =
            l.q.insert_weighted(before, (s.key, !s.ak.read), usize::from(!s.ak.read));
        l.nonreads += u32::from(!s.ak.read);
        let key = s.key;
        let handle = self.q.insert(at, GateEntry { req: r, slot: s });
        self.keys.insert(key, handle);
        self.max = self.max.max(self.q.len());
        true
    }
    /// Append new parked followers of one object; duplicates use normal insertion.
    fn append_followers(&mut self, reqs: Vec<ClientReq>) -> Vec<((u64, u64), bool)> {
        let mut entries: Vec<_> = reqs
            .into_iter()
            .map(|req| {
                let slot = self.slot(&req);
                debug_assert!(!self.keys.contains_key(&slot.key));
                GateEntry { req, slot }
            })
            .collect();
        let obj = entries[0].slot.ak.obj;
        let lane = self.objs.entry(obj).or_default();
        let mut count = lane.q.len();
        let mut result = Vec::with_capacity(entries.len());
        let handles = lane.q.extend_weighted(entries.iter().map(|entry| {
            let s = entry.slot;
            debug_assert_eq!(s.ak.obj, obj);
            let blocked = count > 0 && (!s.ak.read || lane.nonreads > 0);
            result.push((s.key, blocked));
            count += 1;
            lane.nonreads += u32::from(!s.ak.read);
            ((s.key, !s.ak.read), usize::from(!s.ak.read))
        }));
        for (entry, handle) in entries.iter_mut().zip(handles) {
            entry.slot.object_handle = handle;
            self.nonwrites += usize::from(entry.slot.ak.nonwrite);
        }
        let handles = self
            .q
            .extend_weighted(entries.into_iter().map(|entry| (entry, 0)));
        for (&(key, _), handle) in result.iter().zip(handles) {
            self.keys.insert(key, handle);
        }
        self.max = self.max.max(self.q.len());
        result
    }
    fn push_back(&mut self, r: ClientReq) -> bool {
        self.put(self.q.len(), r)
    }
    fn push_front(&mut self, r: ClientReq) -> bool {
        self.put(0, r)
    }
    fn insert(&mut self, at: usize, r: ClientReq) -> bool {
        self.put(at, r)
    }
    fn remove(&mut self, i: usize) -> Option<ClientReq> {
        let GateEntry { req: r, slot: s } = self.q.remove(i)?;
        self.nonwrites -= usize::from(s.ak.nonwrite);
        self.keys.remove(&s.key);
        if let Some(l) = self.objs.get_mut(&s.ak.obj) {
            let j = l.q.rank(s.object_handle);
            let (_, nonread) = l.q.remove_handle(s.object_handle);
            l.nonreads -= u32::from(nonread);
            Self::free(l, j, nonread, &mut self.freed);
            if l.q.is_empty() {
                self.objs.remove(&s.ak.obj);
            }
        }
        Some(r)
    }
    /// The op at `j` of the object's gated ops `l` left (`nonread`: it was not a pure read): push the ops of `l` it was
    /// the last to order ahead of. A non-read is blocked unless it is first; a read while a non-read is ahead of it.
    fn free(l: &ObjOrder, j: usize, nonread: bool, out: &mut Vec<(u64, u64)>) {
        let reads_from = |at: usize, out: &mut Vec<(u64, u64)>| {
            out.extend(l.q.iter_from(at).take_while(|x| !x.1).map(|x| x.0));
        };
        match l.q.front() {
            // the new first op was behind the one that left
            Some(&(k, true)) if j == 0 => out.push(k),
            // the reads up to the next non-read were behind the non-read that led
            Some(_) if j == 0 && nonread => reads_from(0, out),
            // a non-read behind only reads left: the reads behind it up to the next non-read join the leading reads
            Some(_) if nonread && l.q.prefix_weight(j) == 0 => reads_from(j, out),
            _ => {}
        }
    }
    fn take(&mut self) -> VecDeque<ClientReq> {
        self.nonwrites = 0;
        self.keys.clear();
        self.objs.clear();
        self.freed.clear();
        std::mem::take(&mut self.q).into_deque(|entry| entry.req)
    }
    fn replace(&mut self, q: VecDeque<ClientReq>) {
        self.take();
        for r in q {
            self.push_back(r);
        }
    }
    /// Find only the named requests, then sort their ranks into gate order.
    /// O(hits * log(gate) + hits * log(hits)); no walk of unrelated requests.
    fn positions(&self, keys: &[(u64, u64)], out: &mut Vec<(usize, (u64, u64))>) {
        out.clear();
        out.extend(
            keys.iter()
                .filter_map(|&key| self.position(key).map(|p| (p, key))),
        );
        out.sort_unstable();
    }
    fn position(&self, k: (u64, u64)) -> Option<usize> {
        self.keys.get(&k).map(|&handle| self.q.rank(handle))
    }
    /// Does a gated op before position `p` order ahead of the (object) op at `p` ([`ordered`], objects compared by
    /// hash as [`Ahead`])? A non-read waits unless first for its object; a pure read
    /// waits for a preceding non-read. Both queries are logarithmic.
    fn blocked_at(&self, p: usize) -> bool {
        let s = self.slot_at(p);
        let Some(l) = self.objs.get(&s.ak.obj) else {
            return false;
        };
        let rank = l.q.rank(s.object_handle);
        if !s.ak.read {
            rank > 0
        } else {
            l.q.prefix_weight(rank) > 0
        }
    }
    /// Does a gated op order ahead of `m` arriving now, behind every gated op ([`ordered`], objects compared by hash as
    /// [`Ahead`])? O(1) at any gate depth: a pure read waits only for a gated op of its object that is not a pure read,
    /// any other op for any gated op of its object. A PG op (no object) never asks: it waits for every gated op.
    fn orders_before(&self, m: &MOSDOp) -> bool {
        self.objs.get(&obj_hash(&self.seed, m)).is_some_and(|l| {
            if pure_read(m) {
                l.nonreads > 0
            } else {
                !l.q.is_empty()
            }
        })
    }
}

/// A listing request (omap_get_vals / omap_get_keys, PGLS / PGNLS): its passes share the core with the other work (adr
/// 0522, [`Env::list_turn`]).
pub fn is_listing(op: &MOSDOp) -> bool {
    op.ops.iter().any(|o| {
        matches!(
            o.op,
            code::OMAP_GET_VALS
                | code::OMAP_GET_KEYS
                | code::PGLS
                | code::PGLS_FILTER
                | code::PGNLS
                | code::PGNLS_FILTER
        )
    })
}

/// Same target object (head) of two ops of this PG. A locator key equal to the oid is the empty key (as `head_of`).
fn same_obj(a: &MOSDOp, b: &MOSDOp) -> bool {
    fn key(o: &MOSDOp) -> &[u8] {
        if o.oloc.key == o.oid {
            &[]
        } else {
            &o.oloc.key
        }
    }
    a.hash == b.hash && a.oid == b.oid && a.oloc.nspace == b.oloc.nspace && key(a) == key(b)
}

pub fn head_of(op: &MOSDOp) -> Hobject {
    let mut h = Hobject::new(
        &op.oid,
        SnapId::NOSNAP,
        op.hash,
        op.pgid.pgid.pool as i64,
        &op.oloc.nspace,
    );
    h.set_key(&op.oloc.key);
    h
}

/// Classification with the cls registry and its load policy (unknown class = EPERM, unknown method = EOPNOTSUPP,
/// class off `osd_class_load_list` = EPERM, cls.md 2.1).
pub fn classify(op: &MOSDOp, classes: &clsx::ClassPolicy) -> Result<OpInfo, i32> {
    for o in &op.ops {
        if o.op == code::CALL {
            let c = o.cls_call().map_err(|_| errno::EINVAL)?;
            if let Err(e) = clsx::lookup(c.class, c.method, classes) {
                // per-class cls_unsupported counter (rgw-gap G26; the executor exports it)
                cls::unsupported::note(std::str::from_utf8(c.class).unwrap_or("?"));
                return Err(e);
            }
        }
    }
    OpInfo::classify(&op.ops, op.flags, &|c, m| clsx::lookup(c, m, classes).ok())
}

impl Engine {
    /// The OSD config changed: later messages run under `limits`.
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }
    /// `osd_class_load_list` / `osd_class_default_list` changed: later messages classify under `classes`.
    pub fn set_class_policy(&mut self, classes: clsx::ClassPolicy) {
        self.classes = classes;
    }
    pub fn new(spg: SpgT, limits: Limits, classes: clsx::ClassPolicy) -> Self {
        Engine {
            spg,
            limits,
            classes,
            objs: FastMap::default(),
            cache: Default::default(),
            inflight: BTreeMap::new(),
            by_reqid: FastMap::default(),
            dropped: Vec::new(),
            copy_in: RunInbox::default(),
            dedup_in: RunInbox::default(),
            link_in: RunInbox::default(),
            gate: Gate::default(),
            retry_from: None,
            retry_wrap: false,
            ahead_ok: false,
            sweep_all: false,
            hit_keys: Vec::new(),
            hit_pos: Vec::new(),
            hit_pending: VecDeque::new(),
            hit_queued: FastMap::default(),
            slot_wake_pending: false,
            admission_wait: false,
            cold_only: false,
            list_deferred: false,
            parked_obj: ParkQueue::default(),
            parked_retry: ParkQueue::default(),
            park_ready: false,
            park_again: false,
            park_current: None,
            park_move: None,
            out: Vec::new(),
            watch: Watches::default(),
            backoffs: Backoffs::default(),
            gate_cap: MAX_PARKED,
            stamps: FastMap::default(),
            arrival: 0,
            ahead: Ahead::default(),
            last_epoch: 0,
            internal_tid: 0,
            trims: BTreeMap::new(),
            trim: TrimRun::default(),
            scan: Scan::default(),
            waits: Waits::default(),
            probe_slot: None,
            copies: BTreeMap::new(),
            copy_id: 0,
            call_seq: 0,
            copy_done: FastMap::default(),
            stage_tids: FastMap::default(),
            temp_garbage: Vec::new(),
            copy_queue: VecDeque::new(),
            in_copy_poll: false,
            copy_budget: copy::CopyBudget::global(),
            copy_wake: 0,
            dedups: BTreeMap::new(),
            dedup_steps: FastMap::default(),
            in_dedup_poll: false,
            links: BTreeMap::new(),
            link_steps: FastMap::default(),
            link_seq: 0,
            link_done: FastMap::default(),
            link_wake: 0,
            in_link_poll: false,
            c: Counters::default(),
        }
    }

    /// Use `b` instead of the process-wide copy memory budget (tests, several OSDs in one process).
    pub fn set_copy_budget(&mut self, b: std::sync::Arc<CopyBudget>) {
        self.copy_budget = b;
    }

    pub fn take_out(&mut self) -> Vec<Out> {
        std::mem::take(&mut self.out)
    }

    /// Move the pending outputs to the end of `dst`; the engine keeps its buffer capacity (no allocation per reply).
    pub fn out_into(&mut self, dst: &mut Vec<Out>) {
        dst.append(&mut self.out);
    }

    /// The PG is gone (merge source) or this OSD is not its primary any more: release every live backoff (UNBLOCK) so
    /// no client stays blocked on a PG that will not answer, and hand back what has to be sent. Every residency lease of
    /// a refused op (and of a waiting trim run) goes to `release` (`PgStoreOps::lease_release`), every refused op's read
    /// session to `session` (`ObjView::ov_read_session_release`).
    pub fn teardown(
        &mut self,
        mut release: impl FnMut(u64),
        session: impl FnMut((u64, u64)),
    ) -> Vec<Out> {
        let trim = std::mem::take(&mut self.trim.lease);
        if trim != 0 {
            release(trim);
        }
        self.scan.clear(release, session);
        // every op still held here is dropped: its client must learn the map that moved the PG
        let mut held: Vec<&ClientReq> = Vec::new();
        for i in self.inflight.values() {
            held.push(&i.req);
            held.extend(i.dups.iter());
        }
        for e in self.objs.values() {
            held.extend(e.waiters.iter());
        }
        held.extend(
            self.parked_obj
                .iter()
                .chain(self.parked_retry.iter())
                .map(|p| &p.req),
        );
        held.extend(self.gate.iter());
        held.extend(self.copy_held());
        held.extend(self.dedup_held());
        held.extend(self.link_held());
        let d: Vec<Dropped> = held
            .into_iter()
            // the ops of the engine's own runs go to their inbox (`dedup_held` / `link_held`); a copy source read of
            // another engine goes back to its origin as EAGAIN (a loopback read has no origin)
            .filter(|r| !r.origin().run())
            .filter(|r| r.session().is_some() || is_routed_copy(r.conn))
            .map(Dropped::of)
            .collect();
        // every held op of a torn-down PG is dropped without a reply: one `client_ops_dropped_noreply_teardown` each
        self.c.dropped_noreply[DropReason::Teardown.index()] += d.len() as u64;
        self.dropped.extend(d);
        let _ = self.dedup_reqs();
        let _ = self.link_reqs();
        self.c.backoff_unblock_sent +=
            self.backoffs
                .release_all(self.spg, self.last_epoch, &mut self.out);
        self.backoffs.clear();
        self.take_out()
    }

    /// Client ops dropped without a reply since the last call.
    pub fn take_dropped(&mut self) -> Vec<Dropped> {
        std::mem::take(&mut self.dropped)
    }

    /// A client op dropped without reply: reported by `take_dropped`. Every drop of a session op goes through here (no
    /// op-tracker record may outlive the op). An op without a session waits in the gate or is parked instead: nobody
    /// would resend a dropped copy source read.
    fn note_dropped(&mut self, req: &ClientReq) {
        if let Some(i) = self.inbox(req.origin()) {
            i.dropped.push(req.tid);
        } else if req.session().is_some() {
            self.dropped.push(Dropped::of(req));
        }
    }

    /// [`Engine::note_dropped`] with its reason counted (`client_ops_dropped_noreply_<reason>`, [`DropReason`]).
    #[inline]
    fn note_dropped_reason(&mut self, req: &ClientReq, why: DropReason) {
        self.c.dropped_noreply[why.index()] += 1;
        self.note_dropped(req);
    }

    /// Nothing in flight, parked or watched: the engine may be dropped.
    pub fn is_idle(&self) -> bool {
        self.inflight.is_empty()
            && self.trims.is_empty()
            && self.trim.wake_at == 0
            && !self.trim.waiting
            && self.objs.is_empty()
            && self.gate.is_empty()
            && (self.parked_obj.is_empty() && self.parked_retry.is_empty())
            && self.watch.is_empty()
            && self.dedups.is_empty()
            && self.links.is_empty()
    }

    /// Writes submitted to the PG and not yet completed: `((client conn, client tid), PG write tid)` (slow-op dumps ask
    /// the PG which peers still owe a commit).
    pub fn inflight_writes(&self) -> impl Iterator<Item = ((u64, u64), u64)> + '_ {
        self.inflight
            .iter()
            .map(|(wtid, i)| ((i.req.conn, i.req.tid), *wtid))
    }

    /// Decoded object states cached for this PG (`cache status` object_ctx).
    pub fn obj_cache_len(&self) -> usize {
        self.cache.len()
    }

    /// Operator `cache drop`: forget every cached object state of this PG (a read cache: the next op loads from the
    /// store). Returns the entries dropped.
    pub fn drop_obj_cache(&mut self) -> usize {
        let n = self.cache.len();
        self.cache.clear();
        n
    }

    /// Watchers of this PG (`dump_watchers`).
    pub fn watchers(
        &self,
    ) -> Vec<(
        Hobject,
        crate::types::WatchKey,
        u32,
        denc::types::EntityAddr,
    )> {
        self.watch.all()
    }

    /// The last retry left work for the next loop iteration: a listing continuation over the core share
    /// (`Env::list_turn`) or an unfinished probe sweep (`retry_from`). Run the PG again then, no store wake names it.
    pub fn runs_again(&self) -> bool {
        !self.admission_wait
            && (self.list_deferred
                || self.retry_from.is_some()
                || !self.hit_pending.is_empty()
                || self.slot_wake_pending
                || self.park_again
                || !self.parked_retry.is_empty()
                || self.park_move.is_some())
    }

    /// Ops waiting at the gate or on a degraded / scrubbed object (lab diagnostics).
    pub fn parked_len(&self) -> usize {
        self.gate.len() + (self.parked_obj.len() + self.parked_retry.len())
    }

    /// The gated ops now, and the deepest the gate ever was (`dump_pgs`, the `gate_depth` / `gate_depth_max` gauges).
    /// The queue keeps its length at O(1) on every insert and removal; `max` is bumped on the insert paths only.
    pub fn gate_depth(&self) -> (usize, usize) {
        (self.gate.len(), self.gate.max)
    }

    pub fn has_parked(&self) -> bool {
        !self.gate.is_empty()
            || !(self.parked_obj.is_empty() && self.parked_retry.is_empty())
            || self.backoffs.has_live()
            || self.copy_waits_store()
            || self.trim.waiting
    }

    /// One-line state for diagnostics (tell dump_pgs). The counters are a JSON object of their own
    /// (`dump_pgs` `engine_counters`, [`Counters::rows`]).
    pub fn dump_state(&self) -> String {
        let waiters: usize = self.objs.values().map(|o| o.waiters.len()).sum();
        format!(
            "inflight={} obj_cache={} gate={} cold_only={} scan={:?} gate_head={} {}parked_obj={} obj_waiters={} backoffs_live={}",
            self.inflight.len(),
            self.cache.len(),
            self.gate.len(),
            self.cold_only,
            self.scan.m.values().collect::<Vec<_>>(),
            self.gate.front().map_or(String::new(), |r| format!(
                "{}:{} {} {:?}",
                r.conn,
                r.tid,
                String::from_utf8_lossy(&r.op.oid),
                r.op.ops.iter().map(|o| o.op).collect::<Vec<_>>()
            )),
            self.gate
                .front()
                .and_then(|r| self.waits.get(&(r.conn, r.tid)))
                .map_or(String::new(), |c| format!("cause={:x?} ", c.tokens())),
            (self.parked_obj.len() + self.parked_retry.len()),
            waiters,
            self.backoffs.has_live(),
        )
    }

    /// Backoff records this engine holds now (the OSD's `backoffs_live` gauge sums them over its engines).
    pub fn backoff_live(&self) -> u64 {
        self.backoffs.live()
    }

    pub fn in_flight(&self) -> usize {
        self.inflight.len()
    }

    /// New interval at the same primary: nothing is answered, every unanswered op (in flight, per-object waiters,
    /// parked) is re-queued at the gate in arrival order and re-runs once the PG is active again. The client does NOT
    /// resend when only replicas changed (its target primary is the same), so dropping would hang it; ops that did
    /// commit are caught by the dup check (client-ops 5.11). Every residency lease of a refused op (and of a waiting
    /// trim run) goes to `release` (`PgStoreOps::lease_release`): the re-queued ops lease again at their next
    /// refusal.
    pub fn reset(&mut self, mut release: impl FnMut(u64), session: impl FnMut((u64, u64))) {
        self.requeue_all();
        let trim = std::mem::take(&mut self.trim.lease);
        if trim != 0 {
            release(trim);
        }
        self.scan.clear(release, session);
        self.waits.clear();
        self.trims.clear();
        self.trim = TrimRun::default();
        self.watch.clear();
        self.out.clear();
        self.copy_in = RunInbox::default();
        self.dedup_in = RunInbox::default();
        self.link_in = RunInbox::default();
        // new interval: release backoffs (UNBLOCK); a DELETING record stays until the client's ACK (s6.2: classic keeps
        // it in the session, ops sent before the client saw the BLOCK stay dropped). A torn-down PG drops the engine.
        self.c.backoff_unblock_sent +=
            self.backoffs
                .release_all(self.spg, self.last_epoch, &mut self.out);
    }

    /// Every unanswered op (in flight in tid order with its dups, copies, per-object waiters, parked, gated) back to
    /// the gate in arrival order; object states are reloaded when they run again.
    fn requeue_all(&mut self) {
        let mut re: Vec<ClientReq> = Vec::new();
        for (_, mut i) in std::mem::take(&mut self.inflight) {
            re.push(i.req);
            re.append(&mut i.dups);
        }
        re.extend(self.copy_reqs());
        re.extend(self.dedup_reqs());
        re.extend(self.link_reqs());
        for (_, mut e) in std::mem::take(&mut self.objs) {
            re.extend(e.waiters.drain(..));
        }
        // Finish the in-progress follower transfer before flattening queues: its
        // head is already gated and must precede every remaining follower.
        while self.move_parked_followers(RETRY_STEPS) > 0 {}
        self.parked_obj
            .append(std::mem::take(&mut self.parked_retry));
        re.extend(self.parked_obj.drain(..).map(|p| p.req));
        self.park_move = None;
        self.park_current = None;
        self.park_again = false;
        self.park_ready = false;
        re.extend(self.gate.take());
        re.retain(|r| !r.origin().run());
        self.gate.replace(re.into());
        // the order changed: what waited for an op ahead of it is probed again
        self.waits.drop_token(ORDER_TOK);
        self.cold_only = false;
        self.gate_cap = MAX_PARKED.max(self.gate.len());
        self.retry_from = None;
        self.hit_pending.clear();
        self.hit_queued.clear();
        self.slot_wake_pending = false;
        self.admission_wait = false;
        self.retry_wrap = false;
        self.ahead_ok = false;
        self.sweep_all = false;
        self.by_reqid.clear();
    }

    // ------------------------------------------------------------------ ingress

    /// A client message for this PG (already routed, epoch-checked and permission-checked by the OSD).
    pub fn on_op<E: Env>(&mut self, env: &mut E, req: ClientReq) {
        let _s = wprof::span(wprof::S::Opexec);
        self.on_op_inner(env, req);
        self.copy_poll(env);
    }

    fn on_op_inner<E: Env>(&mut self, env: &mut E, mut req: ClientReq) {
        self.c.ops += 1;
        crate::exec::normalize_extents(&mut req.op.ops);
        self.last_epoch = env.epoch();
        if self.admission_wait && env.admission_ready() {
            // Intake can be the first event after admission reopens.
            self.waits.wake(&WakeSet::ALL, env.ov_loads_pending());
            // Replay skipped wakes for sleeping snapshots and their blocked prefix too.
            self.parked_changed();
            self.admission_wait = false;
            self.cold_only = false;
        }
        // Do not probe a resend: that would overwrite the original's wait cause
        // or release its read session before discovering the duplicate.
        let head = head_of(&req.op);
        // A waiter is older than any resend that could enter the gate. Coalesce
        // before probing, so admission/cold reads cannot create a second queue
        // position and later move its followers ahead of the original request.
        let key = (req.conn, req.tid);
        // Objecter first sends use attempt 0; only resends need an identity search.
        if req.op.retry_attempt > 0
            && let Some(old) = self
                .objs
                .get_mut(&head)
                .and_then(|e| e.waiters.iter_mut().find(|w| (w.conn, w.tid) == key))
        {
            refresh_delivery(old, &req);
            return;
        }
        if req.op.retry_attempt > 0
            && let Some(old) = self
                .parked_retry
                .get_mut(&key)
                .or_else(|| self.parked_obj.get_mut(&key))
        {
            refresh_delivery(&mut old.req, &req);
            return;
        }
        if self.gate.coalesce(&req) {
            return;
        }
        // internal ops (watch timeout / blocklist UNWATCH) and copy source reads have no session: never backed off or
        // dropped at intake, they wait in the gate like any op (bounded by the watchers / the running copies of the PG)
        let session = req.session();
        if let Some(conn) = session {
            if self.backoffs.covers(conn, &head) {
                // inside a live backoff of this session (PG-wide or this object): dropped, the client resends on
                // UNBLOCK (s6.5) or, for a linger op, re-registers under a new tid and never resends this one
                self.c.backoff_covered_drop += 1;
                self.note_dropped(&req);
                return;
            }
            if !env.is_active() && env.pg_blocked() {
                self.c.backoffs += 1;
                let (spg, pg_num, epoch) = (self.spg, env.pg_num(), env.epoch());
                if self.backoffs.block(spg, pg_num, epoch, conn, &mut self.out) {
                    self.c.backoff_block_sent += 1;
                }
                self.note_dropped_reason(&req, DropReason::BackoffBlock);
                return;
            }
        }
        // a gated op of its object orders before it: it waits for that op ([`ORDER_TOK`]), whatever its probe finds
        let ordered = env.is_active()
            && !req.op.oid.is_empty()
            && !self.gate.is_empty()
            && self.gate.orders_before(&req.op);
        // also kicks the page loads of an op that queues behind others (overlap instead of one miss after the other)
        let why = if env.is_active() {
            // the probe's reads are the request's too (adr 0756 am. 21): a `V_EXT` value it loads is read again by the
            // run, and a sessionless probe would consume what the run submits. The op has not run yet, so what it read
            // is released here (nothing is kept for an op that may only queue)
            env.ov_read_session(Some((req.conn, req.tid)), true);
            let why = if ordered {
                // held by its object's order, it takes no lease and no prefetch admission place (adr 0043 am. 29):
                // the op it waits for may itself wait for admission and would never fit behind its reservation
                Self::probe_once(
                    env,
                    &mut self.c,
                    &mut self.waits,
                    &mut self.probe_slot,
                    &self.gate,
                    &req,
                    &head,
                    (0, false),
                )
            } else {
                Self::probe(
                    env,
                    &mut self.c,
                    &mut self.waits,
                    &mut self.scan,
                    &mut self.probe_slot,
                    &self.gate,
                    &req,
                    &head,
                )
            };
            Self::probe_session_out(env, &self.scan, (req.conn, req.tid), false);
            why
        } else {
            Cold::Ready
        };
        let cold = why != Cold::Ready;
        // Ordering is per object (an op that is not a pure read keeps its place among the object's ops), not per PG: a
        // warm op of another object runs even while cold ops wait (only when every gated op waits for the store,
        // `cold_only`), however deep the gate: the gate's object index answers the order in O(1) (adr 0043 am. 27).
        let warm_obj = !cold && env.is_active() && env.is_readable() && !req.op.oid.is_empty();
        let ordered_behind = warm_obj && ordered;
        let behind = !self.gate.is_empty() && (!(self.cold_only && warm_obj) || ordered_behind);
        if cold || behind || !env.is_active() || !env.is_readable() {
            if self.gate.len() >= self.gate_cap
                && let Some(conn) = session
            {
                // Never lose an op silently (a client that is current gets nothing from a map share and would wait
                // for its own timeout): BLOCK its session, it resends on the UNBLOCK that `retry` sends when the PG is
                // active again (client-ops s6). The map share stays as the fallback for clients without backoff.
                self.c.backoffs += 1;
                let (spg, pg_num, epoch) = (self.spg, env.pg_num(), env.epoch());
                if self.backoffs.block(spg, pg_num, epoch, conn, &mut self.out) {
                    self.c.backoff_block_sent += 1;
                }
                self.waits.remove(&(conn, req.tid));
                self.scan_drop(env, &(conn, req.tid));
                self.note_dropped_reason(&req, DropReason::BackoffBlock);
                return;
            }
            self.c.parked_gate += 1;
            let why = match why {
                _ if !env.is_active() || !env.is_readable() => gate_why::INACTIVE,
                Cold::Ec(_) | Cold::Slot => gate_why::EC,
                Cold::Store | Cold::Log => match env.ov_refusal() {
                    gate_why::STORE if !env.admission_ready() => gate_why::ADMISSION,
                    r => r,
                },
                Cold::Ready => gate_why::BEHIND,
            };
            if req.session().is_some() {
                env.gate_in(&req.op.effective_reqid(req.who, req.tid), why);
            }
            self.stamp(&req);
            if ordered {
                // it waits for a gated op of its object: named, so neither this pass nor a wake that names none
                // of the gated ops walks a deep gate for it (the op ahead leaving the gate drops the name and its
                // next probe asks for its loads and admission again)
                self.waits
                    .insert((req.conn, req.tid), Cause::one(ORDER_TOK));
            }
            self.gate.push_back(req);
            // only ops without a named cause are probed (the new one among them); the others wait for their tokens
            let probes = self.c.wake_probes;
            self.retry_inner(env, &WakeSet::NONE);
            self.c.gate_arrival_passes += 1;
            self.c.gate_arrival_probes += self.c.wake_probes - probes;
            self.copy_poll(env);
            return;
        }
        // a listing's first pass takes its turn of the core share like its continuations (adr 0522): over the share it
        // waits in the gate, ready, for the next loop iteration
        let listing = is_listing(&req.op);
        if listing && !env.list_turn(false) {
            self.defer_listing(req);
            return;
        }
        // a fresh op: its submit (if any) is the last store access of `process` (only bookkeeping follows it)
        env.send_first(true);
        self.process(env, req, head);
        env.send_first(false);
        if listing {
            env.list_ran();
        }
    }

    /// `req` (a listing; gated ops from `gate[from..]` on arrived after it) holds a later op of its object: one that must
    /// stay behind it (`ordered`: an op that is not a pure read, a PG op behind a PG op), gated or waiting for the
    /// object. Such a listing is no background work (adr 0522 am. 1): every pass it waits for the core share or ends
    /// early delays those ops as well, so it runs outside the background share (`ObjView::ov_list_whole`).
    /// The store still enforces its hard visit quantum; the listing keeps its ordering position across yields.
    fn holds_later(&self, req: &ClientReq, from: usize) -> bool {
        self.gate.iter_from(from).any(|g| ordered(req, g))
            || self
                .objs
                .get(&head_of(&req.op))
                .is_some_and(|e| e.waiters.iter().any(|w| ordered(req, w)))
    }

    /// A fresh listing request over the core share (adr 0522): gated as a listing that may continue (no store wake names
    /// it, `list_deferred` makes the host run the PG in the next loop iteration). Point ops of other objects keep passing
    /// the gate (`cold_only`, as next to a sliced listing).
    fn defer_listing(&mut self, req: ClientReq) {
        self.scan.insert(
            (req.conn, req.tid),
            Refused {
                since: None,
                warned: 0,
                waiting: false,
                admission: false,
                wakes: 0,
                wake_at: self.waits.epoch,
                progressed: true,
                lease: 0,
                pgls: None,
                session: None,
                last: None,
                refusals: 0,
            },
        );
        self.stamp(&req);
        self.gate.push_back(req);
        self.gate_cap = self.gate_cap.max(self.gate.len());
        self.list_deferred = true;
        self.c.list_deferred += 1;
        self.cold_only = (self.parked_obj.is_empty() && self.parked_retry.is_empty())
            && !self.backoffs.has_live();
    }

    /// Something changed (readable, active, recovery progress): run parked ops again, oldest first.
    pub fn retry<E: Env>(&mut self, env: &mut E) {
        self.retry_inner(env, &WakeSet::ALL);
        self.copy_poll(env);
        self.trim_wake(env);
    }

    /// Probe under the op's lease. First store refusals open one; an admission refusal re-probes immediately under
    /// it so the FIFO contains only leased waiters, even at intake. Warm ops open no lease.
    #[expect(clippy::too_many_arguments)]
    fn probe<E: Env>(
        env: &mut E,
        ctr: &mut Counters,
        waits: &mut Waits,
        scan: &mut Scan,
        slot: &mut Option<(u64, u64)>,
        gate: &Gate,
        req: &ClientReq,
        head: &Hobject,
    ) -> Cold {
        let key = (req.conn, req.tid);
        let lease = scan.lease_of(key);
        let mut why = Self::probe_once(env, ctr, waits, slot, gate, req, head, lease);
        if matches!(why, Cold::Store | Cold::Log) {
            let admission = waits.get(&key).is_some_and(Cause::unleased_admission);
            Self::probe_refused(env, waits, scan, key);
            if admission && lease.0 == 0 && scan.get(&key).is_some_and(|r| r.lease != 0) {
                let lease = scan.lease_of(key);
                why = Self::probe_once(env, ctr, waits, slot, gate, req, head, lease);
            }
        }
        if let Some(r) = scan.m.get_mut(&key) {
            r.admission = waits.get(&key).is_some_and(Cause::admission);
        }
        why
    }

    /// Remember the named store or EC cause of one probe; an unindexed refusal stays unnamed.
    #[expect(clippy::too_many_arguments)]
    fn probe_once<E: Env>(
        env: &mut E,
        ctr: &mut Counters,
        waits: &mut Waits,
        slot: &mut Option<(u64, u64)>,
        gate: &Gate,
        req: &ClientReq,
        head: &Hobject,
        lease: (u64, bool),
    ) -> Cold {
        env.ov_cause_begin();
        // a refused op probes under its lease (adr 0043 am. 18): what the probe misses stays resident for its run
        if lease.0 != 0 {
            env.lease_use(lease.0, lease.1);
        }
        let why = match Self::ec_data_probe(env, req, head) {
            // the object size read needs a store load: the op waits for it like a cold probe
            Err(c) => c,
            Ok(data) if Self::probe_slot(data.is_some(), slot, gate, req) => {
                Self::cold_why(env, req, head, data)
            }
            Ok(_) => Cold::Slot,
        };
        if lease.0 != 0 {
            env.lease_use(0, false);
        }
        let key = (req.conn, req.tid);
        let c = match why {
            Cold::Ready => Cause::default(),
            Cold::Store | Cold::Log => env.ov_cause_take(),
            // only that EC read / write makes `ec_wait` ready: the store loads it started on the way (own shard) end in
            // that read's completion
            Cold::Ec(tok) => Cause::one(tok),
            // the slot holder left the gate (`retry_inner`, `check_blocklist`)
            Cold::Slot => Cause::one(peering::wake::EC_SLOT_TOK),
        };
        if c.is_unknown() {
            if why != Cold::Ready {
                Self::count_unknown(ctr, &c);
            }
            waits.remove(&key);
        } else {
            waits.insert(key, c);
        }
        why
    }

    /// Count a store refusal that names no cause (issue #5): no token tracked, or more than [`CAUSE_MAX`].
    fn count_unknown(c: &mut Counters, cause: &Cause) {
        if cause.overflow {
            c.gate_refused_overflow += 1;
        } else {
            c.gate_refused_notoken += 1;
        }
    }

    /// End the read session a gated probe opened ([`Self::probe`]): `ready` = the op runs now and its run hands over what
    /// the probe read; a refused op keeps it while it stays in the cycle (a [`Scan`] entry, released with the entry);
    /// one that leaves the probe unnamed releases it.
    fn probe_session_out<E: Env>(env: &E, scan: &Scan, key: (u64, u64), ready: bool) {
        env.ov_read_session(None, ready || scan.get(&key).is_some());
    }

    /// Take the gated op at `i` out of the gate. The ops of its object that waited only for it ([`ORDER_TOK`]) lose
    /// that cause: they lie behind `i`, where the walk that follows (or the next one, the gate now holding unnamed ops)
    /// probes them. O(the ops freed), no allocation.
    fn gate_remove(&mut self, i: usize) -> ClientReq {
        // Blocklisting can leave an unrelated predecessor as the transfer's
        // boundary. It may now run while the transferring object stays held.
        if let Some((_, anchor)) = &mut self.park_move
            && *anchor == Some(self.gate.slot_at(i).key)
        {
            *anchor = i.checked_sub(1).map(|p| self.gate.slot_at(p).key);
        }
        let r = self.gate.remove(i).expect("gated op at the position");
        for k in self.gate.freed.drain(..) {
            if self
                .waits
                .get(&k)
                .is_some_and(|c| c.tokens() == [ORDER_TOK])
            {
                self.waits.remove(&k);
            }
        }
        r
    }

    /// Debug check: only gated ops have a cause entry (the `waits.len() == gate.len()` fast path of `retry_woken` needs it).
    #[cfg(debug_assertions)]
    fn check_waits(&self) {
        let keys: std::collections::HashSet<(u64, u64)> =
            self.gate.iter().map(|r| (r.conn, r.tid)).collect();
        for k in self.waits.m.keys() {
            assert!(
                keys.contains(k),
                "cause entry of an op that is not gated: {k:?}"
            );
        }
        // an op waits for an op of its object ahead of it only while one is (its removal unnames it)
        let mut ord: Vec<(u64, u64)> = self.waits.idx.get(&ORDER_TOK).cloned().unwrap_or_default();
        ord.sort_unstable();
        let mut pos = Vec::new();
        self.gate.positions(&ord, &mut pos);
        for (p, k) in pos {
            assert!(
                self.gate.blocked_at(p),
                "{k:?} named for an op ahead of it at {p}, none is"
            );
        }
    }

    /// Apply eligible wakes only when the session receives a budgeted visit. A refused op runs again on a wake with no
    /// store load pending, after `MAX_SCAN_WAKES` wakes, or, when its run made progress, on its next wake, unless it is
    /// an omap listing parked on a cold leaf whose read-ahead has not half loaded yet (`ov_listing_ready`, adr 0818).
    fn wake_refused<E: Env>(&mut self, env: &E, key: &(u64, u64)) {
        let (wake, idle) = self.waits.wake_of(key);
        if let Some(s) = self.scan.m.get_mut(key) {
            self.c.scan_wake_steps += 1;
            if wake > s.wake_at {
                if idle > s.wake_at
                    || s.wakes >= MAX_SCAN_WAKES
                    || (s.progressed && env.ov_listing_ready(*key))
                {
                    s.waiting = false;
                } else {
                    s.wakes += 1;
                }
                s.wake_at = self.waits.epoch;
            }
        }
    }

    /// Only this object's requests and PG-wide operations wait for a transfer.
    /// Compare borrowed identity fields: unrelated gate visits allocate no head.
    fn transfer_blocks(&self, op: &MOSDOp) -> bool {
        self.park_move.as_ref().is_some_and(|(head, _)| {
            let key = if op.oloc.key == op.oid {
                &[][..]
            } else {
                &op.oloc.key
            };
            op.oid.is_empty()
                || (head.hash == op.hash
                    && head.pool == op.pgid.pgid.pool as i64
                    && head.oid == op.oid
                    && head.nspace == op.oloc.nspace
                    && head.key == key)
        })
    }

    /// Run the gated op at `p` whose named cause the wake hit ([`Self::retry_inner`]): its cause is consumed; it runs
    /// unless an op ahead orders before it, its refused run waits for more loads, the probe budget is spent (a probe is
    /// needed: a write, an EC op), a write waits for the log head (`log_cold`) or the store is still not ready. True
    /// when it left the gate.
    fn run_hit<E: Env>(
        &mut self,
        env: &mut E,
        p: usize,
        probed: &mut usize,
        probe_limit: usize,
        log_cold: &mut bool,
        slot_freed: &mut bool,
    ) -> bool {
        let key = self.gate.slot_at(p).key;
        self.wake_refused(env, &key);
        let admission = self.scan.get(&key).is_some_and(|r| r.admission);
        self.waits.remove(&key);
        let r = &self.gate[p];
        if self.transfer_blocks(&r.op) {
            // Keep this request unnamed: its wake was consumed, and transfer
            // completion schedules a wrap so it runs without another IO wake.
            self.c.parked_transfer_holds += 1;
            return false;
        }
        let scan = self.scan.get(&key);
        let waiting = scan.is_some_and(|s| s.waiting);
        // a PG op waits for every op ahead of it, unless it already ran (a refused listing, adr 0021 S8)
        let pg_op_waits = r.op.oid.is_empty() && !scan.is_some_and(|s| s.pgls.is_some());
        let ord = p > 0 && !pg_op_waits && self.gate.blocked_at(p);
        let blocked = ord || (p > 0 && pg_op_waits);
        let w = writes(&r.op);
        let direct = !env.ec_pool() && !w && !admission;
        if ord {
            if !waiting {
                // waits for an op of its object ahead of it now, not for a store load
                self.waits.insert(key, Cause::one(ORDER_TOK));
            }
            self.unqueue(env, &key);
            return false;
        }
        if blocked || waiting || (!direct && (*probed >= probe_limit || (*log_cold && w))) {
            return false;
        }
        let cont = scan.is_some_and(|s| s.progressed);
        if cont && !env.list_turn(self.holds_later(r, p + 1)) {
            self.list_deferred = true;
            self.c.list_deferred += 1;
            return false;
        }
        if !direct {
            self.c.wake_probes += 1;
            // the probe's reads are the request's: what it loads (the EC object state, a `V_EXT` SnapSet the run reads
            // again) stays retained while the op is gated (adr 0756 am. 21)
            env.ov_read_session(Some(key), true);
            let why = Self::probe(
                env,
                &mut self.c,
                &mut self.waits,
                &mut self.scan,
                &mut self.probe_slot,
                &self.gate,
                r,
                &head_of(&r.op),
            );
            *log_cold |= why == Cold::Log;
            let ready = why == Cold::Ready;
            if !ready {
                *probed += 1;
            }
            Self::probe_session_out(env, &self.scan, key, ready);
            if !ready {
                return false;
            }
        }
        let r = self.gate_remove(p);
        self.waits.remove(&key);
        let head = head_of(&r.op);
        self.c.wake_direct += u64::from(direct);
        self.process(env, r, head);
        if cont {
            env.list_ran();
        }
        // the warm slot holder ran and left the gate: its waiters probe in the next pass
        if self.probe_slot == Some(key) && self.gate.position(key).is_none() {
            self.probe_slot = None;
            *slot_freed = true;
        }
        true
    }

    /// `wake`: the gated ops whose named cause it does not hit stay (no probe); `WakeSet::ALL` probes every one. A pass
    /// in which the EC PROBE warm slot holder left the gate is followed by one that wakes the slot's waiters.
    fn retry_inner<E: Env>(&mut self, env: &mut E, wake: &WakeSet) {
        self.park_ready |= wake.any();
        if wake.any()
            && (!self.parked_retry.is_empty() || self.park_move.is_some())
            && !self.parked_obj.is_empty()
        {
            self.park_again = true;
        }
        let mut wake = *wake;
        if std::mem::take(&mut self.slot_wake_pending) {
            wake.push(peering::wake::EC_SLOT_TOK);
        }
        let mut remaining = RETRY_STEPS;
        loop {
            let before = self.c.gate_visit_steps + self.c.parked_retry_steps;
            let freed = self.retry_pass(env, &wake, remaining);
            remaining -= (self.c.gate_visit_steps + self.c.parked_retry_steps - before) as usize;
            if !freed {
                break;
            }
            if remaining == 0 {
                self.slot_wake_pending = true;
                break;
            }
            wake.clear();
            wake.push(peering::wake::EC_SLOT_TOK);
        }
    }

    /// A blocklist edit released the EC warm slot. Its waiters share the normal
    /// visit budget and retain a continuation if they cannot all run now.
    fn slot_released<E: Env>(&mut self, env: &mut E) {
        let mut slot = WakeSet::default();
        slot.push(peering::wake::EC_SLOT_TOK);
        self.retry_inner(env, &slot);
    }

    /// One pass of [`Self::retry_inner`]: did the warm slot holder leave the gate?
    fn retry_pass<E: Env>(&mut self, env: &mut E, wake: &WakeSet, visit_limit: usize) -> bool {
        let mut slot_freed = false;
        self.list_deferred = false;
        if !env.admission_ready() {
            // Keep both causes and sweep progress. A resumed ALL clock below
            // accounts for wakes consumed by the host while admission slept;
            // no full cause-index clear or prefix rebuild is needed per flap.
            self.sweep_all = true;
            self.retry_wrap = true;
            self.admission_wait = true;
            return false;
        }
        if self.admission_wait {
            self.waits.wake(&WakeSet::ALL, env.ov_loads_pending());
            // Replay skipped wakes for sleeping snapshots and their blocked prefix too.
            self.parked_changed();
        }
        self.admission_wait = false;
        self.last_epoch = env.epoch();
        if self.gate.is_empty() {
            // nothing is waiting for a store load any more (drops stale entries and their leases)
            self.scan
                .clear(|l| env.lease_release(l), |k| env.ov_read_session_release(k));
            self.waits.clear();
        }
        if env.is_active() && self.backoffs.has_live() {
            // PG-wide backoffs end with activation; an object-level one ends only when its object is readable again or
            // left the degraded set (client-ops s6.4, 16.6)
            self.c.backoff_unblock_sent += self.backoffs.release_ready(
                self.spg,
                env.epoch(),
                |head| !env.is_missing(head) && !env.write_degraded(head),
                &mut self.out,
            );
        }
        // Ops whose named cause this wake hits run first, found by the cause index (`Waits::hit`), not by a walk: a
        // replicated read without probing again (the probe would resolve the object and its extents a second time only
        // to find the data in; the non-blocking execution resolves them once and re-gates on whatever is still
        // missing), a write or an EC op with a probe (the log head readiness is a probe-only check; the decoded EC read
        // cache is filled by the probe's `ec_wait`). Each such op's ordering is answered by the gate's object index
        // (`Gate::blocked_at`). Its cause is consumed either way: an op that cannot run now is unnamed (probed on the
        // next walk). Finding/removing hits costs O(hits * log(gate)), independent of unrelated entries.
        let mut from = self.retry_from.take().unwrap_or(0).min(self.gate.len());
        // `ahead` holds exactly gate[..from) when a sweep stopped at its budget cursor (`ahead_ok`)
        let mut ahead_live = self.ahead_ok && from > 0;
        self.sweep_all |= wake.all;
        let all = self.sweep_all;
        let (mut probed, mut log_cold) = (0, false);
        let mut transfer_yield = false;
        if !wake.all && self.waits.named(wake) {
            let mut keys = std::mem::take(&mut self.hit_keys);
            let mut pos = std::mem::take(&mut self.hit_pos);
            self.waits.hit(wake, &self.hit_queued, &mut keys);
            self.gate.positions(&keys, &mut pos);
            for &(_, key) in &pos {
                if self.hit_queued.insert(key, ()).is_none() {
                    self.hit_pending.push_back(key);
                }
            }
            self.hit_keys = keys;
            self.hit_pos = pos;
        }
        let only_transfer = self.park_move.is_some()
            && self.gate.objs.len() == 1
            && self
                .gate
                .front()
                .is_some_and(|r| self.transfer_blocks(&r.op));
        let gate_limit = if only_transfer {
            // No unrelated gate work can run. Give all visits to moving followers,
            // preserving the single-hot-object drain rate without rescanning holds.
            0
        } else if self.park_move.is_some() {
            // Even with half of gate visits spent on hits, the ordered sweep
            // must advance faster than new followers grow its prefix.
            visit_limit * 3 / 4
        } else if (self.parked_obj.is_empty() || !self.park_ready) && self.parked_retry.is_empty() {
            visit_limit
        } else {
            visit_limit / 2
        };
        // Reserve both visits and cold-probe capacity for the ordered sweep.
        // A busy named-hit queue must not starve requests without a wake token.
        let sweep_work = all || self.gate.len() > self.waits.len();
        let hit_limit = if sweep_work {
            gate_limit / 2
        } else {
            gate_limit
        };
        let hit_probes = if sweep_work {
            RETRY_PROBES / 2
        } else {
            RETRY_PROBES
        };
        let mut visited = 0;
        while visited < hit_limit {
            let Some(k) = self.hit_pending.pop_front() else {
                break;
            };
            self.hit_queued.remove(&k);
            visited += 1;
            // Resolve the current rank: earlier hits may have removed or reinserted
            // entries, but stable handles never require a fallback scan.
            let Some(p) = self.gate.position(k) else {
                continue;
            };
            if !(env.is_active() && env.is_readable()) {
                // not reached: its wake is consumed, probe it next time
                self.waits.remove(&k);
                if ahead_live && p < from {
                    self.ahead.unnamed += 1;
                }
                continue;
            }
            let (n0, ak) = (self.gate.len(), self.gate.akey(p));
            let was_unnamed = !self.waits.contains(&k);
            let ran = self.run_hit(
                env,
                p,
                &mut probed,
                hit_probes,
                &mut log_cold,
                &mut slot_freed,
            );
            transfer_yield |= ran && self.park_move.is_some();
            if ahead_live && p < from {
                // the op was in the ordering set of the pending sweep, named
                if ran {
                    self.ahead.remove(ak, was_unnamed);
                    from -= 1;
                } else if !was_unnamed && !self.waits.contains(&k) {
                    self.ahead.unnamed += 1;
                } else if was_unnamed && self.waits.contains(&k) {
                    self.ahead.unnamed = self.ahead.unnamed.saturating_sub(1);
                }
            }
            let regated = (self.gate.len() + usize::from(ran)).saturating_sub(n0);
            if ahead_live && regated > 0 {
                // re-gated ops went to the front: ahead of the cursor
                for j in 0..regated {
                    let (ak, key) = (self.gate.akey(j), self.gate.slot_at(j).key);
                    self.ahead.add(ak, !self.waits.contains(&key));
                }
                from += regated;
            }
        }
        if from == 0 {
            ahead_live = false;
        }
        // Then a walk of the gate in order for what no cause names: a cold op (store loads in flight) and every later op
        // of the same object stay, everything else runs (a slow op never holds ops of other objects). Probe budget
        // (adr 0043 am. 23): the walk stops at the cursor where the budget ran out and the next slice resumes there with
        // the ordering set (`ahead`) it built: a sweep is linear in the gate, a slice O(budget) beyond what it skips.
        // Unless the sweep started on an `all` wake (every op probed), a named op is skipped (its wake comes), and once
        // no unnamed op is left past the scan position the walk ends there.
        // `log_cold`: a write found the PG log head not ready (`Cold::Log`, adr 0082 am. 4). Every later write appends to
        // the same head and is refused the same way (pgmeta loads and admission change in the store poll; a FIFO drain
        // inside the scan wakes the PG again), so they stay unprobed and unnamed (probed on the next wake), outside the
        // probe bound: one log probe per scan. Once no op that does not write is left past the scan position, the scan
        // stops there (adr 0082 am. 5).
        let start = if ahead_live { from } else { 0 };
        let wrap = std::mem::take(&mut self.retry_wrap) || (start > 0 && wake.any());
        let mut next = None;
        let mut i = start;
        if start == 0 {
            self.ahead.clear();
        }
        let mut budget_stop = false;
        while i < self.gate.len() && env.is_active() && env.is_readable() {
            if log_cold && self.ahead.nonwrites == self.gate.nonwrites {
                // `ahead` holds exactly gate[..i]: every op from here on writes and waits for the log head
                debug_assert!(self.gate.iter_from(i).all(|r| writes(&r.op)));
                self.c.wake_skips += (self.gate.len() - i) as u64;
                break;
            }
            if !all && self.gate.len().saturating_sub(self.waits.len()) <= self.ahead.unnamed {
                // every op from here on is named and this wake does not hit it (the hits ran above)
                debug_assert!(
                    self.gate
                        .q
                        .iter_from(i)
                        .all(|entry| self.waits.contains(&entry.slot.key))
                );
                self.c.wake_skips += (self.gate.len() - i) as u64;
                break;
            }
            // A cold head can hold a whole object's transferred write queue.
            // ORDER causes remain valid across ALL wakes: gate removal explicitly
            // releases them. If the only non-ORDER entry is the visited head,
            // there is no reason to walk its entire ordered suffix again.
            if i == 1
                && self
                    .waits
                    .idx
                    .get(&ORDER_TOK)
                    .is_some_and(|v| v.len() == self.gate.len() - 1)
                && !self
                    .waits
                    .get(&self.gate.slot_at(0).key)
                    .is_some_and(|c| c.tokens() == [ORDER_TOK])
            {
                self.c.wake_skips += (self.gate.len() - i) as u64;
                break;
            }
            if visited == gate_limit {
                next = Some(i);
                budget_stop = true;
                break;
            }
            visited += 1;
            let r = &self.gate[i];
            let key = (r.conn, r.tid);
            let k = self.gate.akey(i);
            if !all && self.waits.contains(&key) {
                // named cause the wake does not hit: not probed, does not count against the probe bound
                self.c.wake_skips += 1;
                self.ahead.add(k, false);
                i += 1;
                continue;
            }
            self.wake_refused(env, &key);
            let r = &self.gate[i];
            if self.transfer_blocks(&r.op) {
                self.c.parked_transfer_holds += 1;
                self.waits.remove(&key);
                self.ahead.add(k, true);
                i += 1;
                continue;
            }
            let waiting = self.scan.get(&key).is_some_and(|s| s.waiting);
            // a PG op waits for every op ahead of it, unless it already ran (a refused listing, adr 0021 S8): the ops
            // re-gated in front of it since arrived after it, and under a steady stream of refusals it would starve
            let pg_op_waits =
                r.op.oid.is_empty() && !self.scan.get(&key).is_some_and(|s| s.pgls.is_some());
            let blocked = i > 0 && (pg_op_waits || self.ahead.blocks(k));
            if blocked || waiting || (log_cold && writes(&r.op)) {
                // its wake is consumed while it cannot run (or, a write, waits for the log head): probed as soon as
                // it can (an op unnamed again), not when some token it no longer waits for arrives. One that waits only
                // for an op of its object ahead of it is named for that ([`ORDER_TOK`]): the op ahead leaving the gate
                // unnames it, and no other walk or wake visits it before
                if blocked && !pg_op_waits {
                    self.unqueue(env, &key);
                }
                let ord = blocked && !pg_op_waits && !waiting;
                if ord {
                    debug_assert!(self.gate.blocked_at(i), "ordering set out of step at {i}");
                    self.waits.insert(key, Cause::one(ORDER_TOK));
                } else {
                    self.waits.remove(&key);
                }
                if !blocked && !waiting {
                    self.c.wake_skips += 1;
                }
                self.ahead.add(k, !ord);
                i += 1;
                continue;
            }
            // ops before the cursor `start` were probed by an earlier slice, ops past the budget wait for the next one
            // (they keep their causes; the cursor op is not in `ahead` yet, so it does not block itself). The budget counts
            // probes that found the op not ready: no cold prefix owns it. Before the listing turn: a skipped continuation must not start the share's clock.
            if probed >= RETRY_PROBES {
                next = Some(i);
                budget_stop = true;
                break;
            }
            // a listing that continues where its last run stopped takes its turn of the core share (adr 0522): over
            // the share it stays (ready, unnamed) for the next loop iteration
            let cont = self.scan.get(&key).is_some_and(|s| s.progressed);
            if cont && !env.list_turn(self.holds_later(r, i + 1)) {
                self.waits.remove(&key);
                self.list_deferred = true;
                self.c.list_deferred += 1;
                self.ahead.add(k, true);
                i += 1;
                continue;
            }
            self.c.wake_probes += 1;
            env.ov_read_session(Some(key), true);
            let why = Self::probe(
                env,
                &mut self.c,
                &mut self.waits,
                &mut self.scan,
                &mut self.probe_slot,
                &self.gate,
                r,
                &head_of(&r.op),
            );
            log_cold |= why == Cold::Log;
            if why != Cold::Ready {
                probed += 1;
                Self::probe_session_out(env, &self.scan, key, false);
                self.ahead.add(k, !self.waits.contains(&key));
                i += 1;
                continue;
            }
            Self::probe_session_out(env, &self.scan, key, true);
            let r = self.gate_remove(i);
            let n = self.gate.len();
            let head = head_of(&r.op);
            self.waits.remove(&key);
            self.process(env, r, head);
            transfer_yield |= self.park_move.is_some();
            if cont {
                env.list_ran();
            }
            let regated = self.gate.len().saturating_sub(n); // re-gated ops went to the front
            for j in 0..regated {
                let (ak, key) = (self.gate.akey(j), self.gate.slot_at(j).key);
                self.ahead.add(ak, !self.waits.contains(&key));
            }
            // the warm slot holder ran and left the gate: its waiters probe in the next pass
            if self.probe_slot == Some(key)
                && !self
                    .gate
                    .iter()
                    .take(regated)
                    .any(|g| (g.conn, g.tid) == key)
            {
                self.probe_slot = None;
                slot_freed = true;
            }
            i += regated;
        }
        self.c.gate_visit_steps += visited as u64;
        // A new wake consumed while skipping the prefix must be revisited after
        // the suffix. Continuations without a wake finish the sweep and sleep.
        self.retry_wrap = next.is_some() && wrap;
        self.retry_from = next.or_else(|| (start > 0 && wrap).then_some(0));
        self.c.gate_scan_steps += std::mem::take(&mut self.ahead.steps);
        // `ahead` holds exactly gate[0..retry_from) only when the walk stopped at the budget cursor; it is dropped
        // whenever the sweep ends or restarts from the front.
        self.ahead_ok = budget_stop;
        if self.retry_from.is_none() {
            self.ahead.clear();
            self.sweep_all = false;
        }
        // an `all` wake the walk did not get to (the PG is not active / readable): it is consumed for the ops past the
        // scan position, probe them next time
        if wake.all && !budget_stop && !(env.is_active() && env.is_readable()) {
            for r in self.gate.iter_from(i) {
                self.waits.remove(&(r.conn, r.tid));
            }
        }
        #[cfg(debug_assertions)]
        self.check_waits();
        let live = env.is_active() && env.is_readable();
        if live {
            // Once unrelated work runs, keep its callback short: skipping an
            // ordered suffix must not donate the whole gate share to followers.
            let parked_budget = if transfer_yield {
                (visit_limit - visited).min(visit_limit - gate_limit)
            } else {
                visit_limit - visited
            };
            self.retry_parked(env, parked_budget);
        }
        self.cold_only = live
            && (!self.gate.is_empty() || !self.parked_obj.is_empty())
            && self.parked_retry.is_empty()
            && (self.parked_obj.is_empty() || !self.park_ready)
            && !self.backoffs.has_live();
        slot_freed
    }

    fn move_parked_followers(&mut self, budget: usize) -> usize {
        let Some((head, anchor)) = self.park_move.take() else {
            return 0;
        };
        let Some((_, p)) = self.parked_retry.pop_head(&head) else {
            // Requests already visited while held have consumed their causes.
            // Revisit them after the suffix, even without another device wake.
            self.retry_wrap = true;
            self.retry_from.get_or_insert(0);
            return 0;
        };
        let key = (p.req.conn, p.req.tid);
        // None is an explicit boundary before the gate, not a missing live key.
        let at = anchor.map_or(0, |key| {
            self.gate
                .position(key)
                .expect("live parked transfer anchor")
                + 1
        });
        if budget > 1 && at == self.gate.len() && !self.gate.keys.contains_key(&key) {
            let mut reqs = vec![p.req];
            while reqs.len() < budget
                && self
                    .parked_retry
                    .head_key(&head)
                    .is_some_and(|k| !self.gate.keys.contains_key(&k))
            {
                reqs.push(self.parked_retry.pop_head(&head).unwrap().1.req);
            }
            let added = self.gate.append_followers(reqs);
            for (offset, &(key, blocked)) in added.iter().enumerate() {
                if blocked {
                    self.waits.insert(key, Cause::one(ORDER_TOK));
                }
                self.note_gate_insert(at + offset);
            }
            self.park_move = Some((head, Some(added.last().unwrap().0)));
            return added.len();
        }
        if self.gate.insert(at, p.req) {
            // Record the dependency while inserting, rather than spending another
            // sweep visiting every follower just to discover the same blocker.
            if self.gate.blocked_at(at) {
                self.waits.insert(key, Cause::one(ORDER_TOK));
            }
            self.note_gate_insert(at);
        }
        self.park_move = Some((head, Some(key)));
        1
    }

    /// One bounded sweep. Re-parked requests retain their arrival IDs and are not
    /// tried again until this snapshot finishes. Follower moves use the object index.
    fn retry_parked<E: Env>(&mut self, env: &mut E, budget: usize) {
        if budget == 0 {
            return;
        }
        if self.parked_retry.is_empty() && self.park_move.is_none() {
            if !self.park_ready && !self.park_again {
                return;
            }
            self.park_ready = false;
            self.park_again = false;
            self.parked_retry = std::mem::take(&mut self.parked_obj);
            self.parked_obj.next = self.parked_retry.next;
        }
        let mut remaining = budget;
        while remaining > 0 {
            let moved = self.move_parked_followers(remaining);
            if moved > 0 {
                self.c.parked_retry_steps += moved as u64;
                remaining -= moved;
                continue;
            }
            let Some((id, p)) = self.parked_retry.pop_front() else {
                break;
            };
            self.c.parked_retry_steps += 1;
            remaining -= 1;
            let r = p.req;
            let (key, head) = ((r.conn, r.tid), head_of(&r.op));
            self.park_current = Some((id, key));
            let n0 = self.gate.len();
            let queued = self.objs.get(&head).is_some_and(|e| !e.waiters.is_empty());
            if env.ec_pool() && !queued && self.cold_gated(env, &r, &head) {
                self.regate(r);
            } else {
                self.process(env, r, head.clone());
            }
            self.park_current = None;
            if self.gate.front().is_some_and(|g| (g.conn, g.tid) == key) {
                let last = self.gate.len().saturating_sub(n0).saturating_sub(1);
                self.park_move = Some((head, Some(self.gate.slot_at(last).key)));
            }
        }
    }

    /// PG state or local write completion changed without a store/EC token.
    /// Retry parked objects without turning unrelated named gate causes into ALL.
    pub fn parked_changed(&mut self) {
        if self.parked_obj.is_empty() && self.parked_retry.is_empty() {
            return;
        }
        self.park_ready = true;
        self.park_again |= !self.parked_obj.is_empty()
            && (!self.parked_retry.is_empty() || self.park_move.is_some());
        self.cold_only = false;
    }

    /// [`Engine::retry`] for the PG post loop: nothing to do while only store misses gate the ops and no store load
    /// completed (`woke`), so an op arriving elsewhere does not cost a probe of every parked op.
    pub fn retry_woken<E: Env>(&mut self, env: &mut E, woke: &WakeSet) {
        if woke.all && !self.gate.is_empty() {
            self.c.wake_all += 1;
        }
        if woke.any() {
            self.waits.wake(woke, env.ov_loads_pending());
        }
        if self.skip_wake(woke, env.is_active() && env.is_readable(), || {
            env.admission_ready()
        }) {
            return;
        }
        self.retry_inner(env, woke);
        self.copy_poll(env);
        if woke.any() {
            // a store load (or an EC read / write) ended: a trim run whose refused step waited for it resumes now
            self.trim_wake(env);
        }
    }

    /// Is [`Self::retry_woken`] with `woke` a no-op for this engine (then counted as skipped)? Answerable without an
    /// [`Env`], so the PG host can leave the engine alone (no per-PG run setup for every parked PG on every store
    /// wake). `live` = the PG is active and readable here, `admission` = the store admits its ops.
    pub fn skip_wake(
        &mut self,
        woke: &WakeSet,
        live: bool,
        admission: impl FnOnce() -> bool,
    ) -> bool {
        if self.admission_wait {
            // FIFO/admission progress need not name any old read token. Do not
            // mutate here: the host updates its parked indexes after pg_run.
            return live && !admission();
        }
        // an op that bypassed the gate since the last retry may have parked on a degraded object (`parked_obj`), or a
        // full gate blocked a session (backoff); those wait for recovery / release, not the store
        if !live || !self.waits_for_wake() {
            return false;
        }
        // a copy waiting for the store is resumed by this wake (its blocked / pending chunk goes back to the store):
        // never leave it out, whatever the wake names
        if self.copy_waits_store() {
            return false;
        }
        // a trim run waiting for the store load its step was refused on resumes on this wake: never leave it out
        if self.trim.waiting {
            return false;
        }
        if !woke.any() {
            // No device wake or explicit state change since the last blocked sweep.
            return self.cold_only;
        }
        // every gated op names its cause and the wake names none of them: nothing to probe, no walk of the gate (a
        // named op's refused run, `scan`, waits for its own tokens too)
        if woke.all
            || !self.parked_obj.is_empty()
            || self.gate.is_empty()
            || self.waits.len() != self.gate.len()
            || self.waits.named(woke)
            || !admission()
        {
            return false;
        }
        self.c.wake_skips += self.gate.len() as u64;
        true
    }

    /// Only device wakes or explicit PG-state changes can advance the waiting
    /// work: no runnable parked snapshot, backoff release or gate continuation.
    fn waits_for_wake(&self) -> bool {
        (self.parked_obj.is_empty() || !self.park_ready)
            && self.parked_retry.is_empty()
            && !self.backoffs.has_live()
            && !self.list_deferred
            && self.retry_from.is_none()
            && self.hit_pending.is_empty()
            && !self.slot_wake_pending
            && self.park_move.is_none()
            && !self.park_again
    }

    /// Is a live PG's engine a no-op for [`Self::retry_woken`] when nothing woke ([`Self::skip_wake`] with an empty wake)?
    /// Then only a store / EC wake or a PG state change (the PG is visited as touched) can unpark its ops; the PG host
    /// leaves it out of the pass that follows an op. A copy waiting for the store is never quiet (its chunk write goes
    /// back to the store on the wake). Every engine state change goes through the host's `eng_note`, which keeps the
    /// index of the engines for which this is `false` (they are visited on every pass).
    pub fn quiet_without_wake(&self) -> bool {
        (self.admission_wait || (self.cold_only && self.waits_for_wake()))
            && !self.copy_waits_store()
            && !self.trim.waiting
    }

    /// Does the op read the omap of its object (EC: the stored omap lags the in-flight writes)?
    fn ec_omap_read(op: u16) -> bool {
        matches!(
            op,
            code::OMAP_GET_KEYS
                | code::OMAP_GET_VALS
                | code::OMAP_GET_HEADER
                | code::OMAP_GET_VALS_BY_KEYS
                | code::OMAP_CMP
                | code::COPY_GET
                | code::CALL
                // a master's keys (EC tier, doc/spec/dedup-linking.md 12.2): a DEDUP txn behind another one must read
                // the committed key set
                | code::DEDUP_READ
                | code::DEDUP_PENDING
                | code::DEDUP_VERIFY
                | code::DEDUP_APPLY
                | code::UNREF
        )
    }

    /// [`Self::cold_why`] is not ready for an op about to be re-gated, the EC PROBE warm slot included
    /// ([`Self::probe_slot`]).
    fn cold_gated<E: Env>(&mut self, env: &mut E, req: &ClientReq, head: &Hobject) -> bool {
        let key = (req.conn, req.tid);
        env.ov_read_session(Some(key), true);
        let why = Self::probe(
            env,
            &mut self.c,
            &mut self.waits,
            &mut self.scan,
            &mut self.probe_slot,
            &self.gate,
            req,
            head,
        );
        Self::probe_session_out(env, &self.scan, key, why == Cold::Ready);
        why != Cold::Ready
    }

    /// The EC `LINK_PROBE` with data among `req`'s ops: `Some(object size)` while the object exists.
    /// The size read is non-blocking like every executor read (adr 0756 step 6): `Err(Cold::Store)` when it needs a store
    /// load (submitted).
    fn ec_data_probe<E: Env>(
        env: &E,
        req: &ClientReq,
        head: &Hobject,
    ) -> Result<Option<u64>, Cold> {
        if !env.ec_pool() {
            return Ok(None);
        }
        let Some(o) = req.op.ops.iter().find(|o| o.op == code::LINK_PROBE) else {
            return Ok(None);
        };
        if !o
            .indata_as::<crate::link::LinkIn>()
            .is_ok_and(|inp| inp.want_data)
        {
            return Ok(None);
        }
        env.ov_nb_begin();
        let size = env.ov_stat(env.spg(), head);
        env.ov_nb_end();
        if env.ov_take_blocked() {
            return Err(Cold::Store);
        }
        Ok(size.ok().flatten())
    }

    /// May `req` warm the decoded cache now? Only one EC `LINK_PROBE` with data per PG does (the holder of `slot`, valid
    /// while it waits in `gate`): its 64 MiB would evict another one's data. Every other op (`data_probe` false: not
    /// such a PROBE, [`Self::ec_data_probe`]): yes.
    fn probe_slot(
        data_probe: bool,
        slot: &mut Option<(u64, u64)>,
        gate: &Gate,
        req: &ClientReq,
    ) -> bool {
        if !data_probe {
            return true;
        }
        let key = (req.conn, req.tid);
        if let Some(k) = *slot
            && k != key
            && gate.keys.contains_key(&k)
        {
            return false;
        }
        *slot = Some(key);
        true
    }

    /// The store pages `req` needs are not all resident (loads submitted): what the op waits for. Only the first
    /// extent-style range is probed, capped at 4 MiB; anything missed later blocks as before. `data`: its
    /// [`Self::ec_data_probe`].
    fn cold_why<E: Env>(env: &mut E, req: &ClientReq, head: &Hobject, data: Option<u64>) -> Cold {
        if !env.admission_ready() {
            return Cold::Store;
        }
        if req.op.oid.is_empty() {
            return Cold::Ready;
        }
        let (mut lo, mut hi) = (u64::MAX, 0u64);
        let mut read_only = true;
        let mut reads = false;
        // EC (omap + cls): ops reading the object's omap / running cls code wait for its in-flight writes
        let mut omap_gate = false;
        for o in &req.op.ops {
            if o.op == code::SPARSE_READ && o.extent().length == 0 {
                continue;
            }
            if matches!(
                o.op,
                code::WRITE | code::APPEND | code::ZERO | code::TRUNCATE | code::CMPEXT
            ) {
                read_only = false;
            }
            if matches!(
                o.op,
                code::READ | code::SYNC_READ | code::SPARSE_READ | code::CMPEXT | code::CHECKSUM
            ) {
                reads = true;
            }
            // TMAPUP / TMAPGET read the whole object from offset 0 (spec osd-tmap.md s3.2, s5): probe its head
            if matches!(o.op, code::TMAPUP | code::TMAPGET) {
                lo = 0;
                hi = u64::MAX;
            }
            if env.ec_pool() && Self::ec_omap_read(o.op) {
                omap_gate = true;
            }
            // cls methods may read the data (`cls_cxx_read`): warm what a method can reach, `EC_CLS_WARM` bytes
            if env.ec_pool() && o.op == code::CALL {
                reads = true;
                lo = 0;
                hi = hi.max(EC_CLS_WARM);
            }
            if matches!(
                o.op,
                code::READ
                    | code::SYNC_READ
                    | code::WRITE
                    | code::ZERO
                    | code::TRUNCATE
                    | code::SPARSE_READ
                    | code::CMPEXT
                    | code::CHECKSUM
            ) {
                let e = o.extent();
                lo = lo.min(e.offset);
                // Plain READ/CHECKSUM zero length reach EOF; sparse zero is an empty range.
                let to_end =
                    e.length == 0 && matches!(o.op, code::READ | code::SYNC_READ | code::CHECKSUM);
                hi = hi.max(if to_end {
                    u64::MAX
                } else {
                    e.offset.saturating_add(e.length)
                });
            }
        }
        if env.ec_pool() {
            // EC dedup linking (doc/spec/dedup-linking.md 13): a CONVERT waits for the client reads in flight on its
            // object (a held sub-read must not be overtaken by the sub-write that later carries the punch); a PROBE
            // with data reads the whole object through the decoded cache (up to the linkable cap; larger: -EFBIG)
            if req.op.ops.iter().any(|o| o.op == code::LINK_CONVERT)
                && let Some(tok) = env.ec_read_on(head)
            {
                return Cold::Ec(tok);
            }
            if let Some(size) = data
                && size > 0
                && size <= opwire::dedup_link::DEDUP_MAX_OBJECT
            {
                lo = 0;
                hi = hi.max(size);
                reads = true;
            }
            // EC: copy-get (the source side of a copy-from) reads the chunk at its cursor through `ov_read`, i.e. the
            // decoded cache: warm it like a read
            for o in &req.op.ops {
                if o.op == code::COPY_GET
                    && let Ok(i) = o.copy_get_in()
                    && !i.cursor.data_complete
                    && i.max > 0
                {
                    lo = lo.min(i.cursor.data_offset);
                    hi = hi.max(i.cursor.data_offset.saturating_add(i.max));
                    reads = true;
                }
            }
        }
        let (off, len, full) = if lo == u64::MAX {
            (0, 0, 0)
        } else {
            (lo, (hi - lo).min(4 << 20), hi - lo)
        };
        if env.probe_meta() {
            // both probes always run: their page loads overlap
            let mut obj = env.warm(head, off, len);
            // a removal also walks every extent and key range of the object (adr 0021 am. 33): probe those too, in
            // the same pass (no short circuit: the loads overlap)
            if req.op.ops.iter().any(|o| o.op == code::DELETE) {
                obj &= env.warm_rm(head);
            }
            let log = !req.op.ops.iter().any(|o| o.op & code::MODE_WR != 0) || env.warm_log();
            if !log {
                return Cold::Log;
            }
            if !obj {
                return Cold::Store;
            }
        }
        // data probes: submit every missing device read at once (no short circuit: a write's head and tail block are
        // read in parallel), the op parks until all are in
        let mut cold = false;
        if env.ec_pool() {
            // EC: no data probe at logical offsets (the local shard holds chunks): `ec_wait` reads our shard and asks
            // the peers in one pass (a probe here first serialized local device read -> remote sub-reads, and its
            // prefetch runs never matched the shard read: pinned until expiry, adr 0116)
        } else if read_only {
            cold |= len > 0 && !env.warm_data(head, off, len);
        } else {
            // EC: the local shard holds chunks, not the logical bytes (probes at logical offsets would read blocks the
            // EC read-modify-write never consumes: device reads, table capacity and pins held for the TTL); `ec_wait`
            // covers the reads
            for o in &req.op.ops {
                let e = o.extent();
                match o.op {
                    code::READ
                    | code::SYNC_READ
                    | code::SPARSE_READ
                    | code::CMPEXT
                    | code::CHECKSUM => {
                        let n = if e.length == 0
                            && matches!(o.op, code::READ | code::SYNC_READ | code::CHECKSUM)
                        {
                            u64::MAX
                        } else {
                            e.length
                        };
                        let n = n.min(4 << 20);
                        cold |= n > 0 && !env.warm_data(head, e.offset, n);
                    }
                    code::APPEND => {
                        // the size read is non-blocking like every executor read (adr 0756 step 6): refused, the op
                        // parks on what it missed
                        env.ov_nb_begin();
                        let size = env.ov_stat(env.spg(), head);
                        env.ov_nb_end();
                        if env.ov_take_blocked() {
                            cold = true;
                        } else if let Ok(Some(size)) = size
                            && e.length > 0
                            && size % DATA_BLK != 0
                        {
                            cold |= !env.warm_data(head, size, 1);
                        }
                    }
                    // read-modify-write: a partial head / tail block is read from the device first
                    code::WRITE | code::ZERO => {
                        let end = e.offset.saturating_add(e.length);
                        if e.length > 0 && e.offset % DATA_BLK != 0 {
                            cold |= !env.warm_data(head, e.offset, 1);
                        }
                        let head_probed = e.offset % DATA_BLK != 0;
                        if e.length > 0
                            && end % DATA_BLK != 0
                            && !(head_probed && (end - 1) / DATA_BLK == e.offset / DATA_BLK)
                        {
                            cold |= !env.warm_data(head, end - 1, 1);
                        }
                    }
                    code::TRUNCATE | code::TRIMTRUNC if e.offset % DATA_BLK != 0 => {
                        cold |= !env.warm_data(head, e.offset, 1);
                    }
                    _ => {}
                }
            }
        }
        if cold {
            return Cold::Store;
        }
        let data = if reads && full > 0 {
            env.ec_wait(head, req.op.snapid, off, full)
        } else {
            Ok(None)
        };
        let wait = match data {
            Ok(None) if omap_gate => env.ec_wait(head, req.op.snapid, 0, 0),
            w => w,
        };
        match wait {
            Ok(None) => Cold::Ready,
            Ok(Some(tok)) => Cold::Ec(tok),
            Err(_) => Cold::Store,
        }
    }

    /// Rule 12: a client write-ordered op that is not FULL_TRY and not a pure shrink is dropped while the local store is
    /// above its failsafe fill. Deliberate deviation (adr 0021 am. 6): a pure shrink passes, it is how space comes back;
    /// not on an EIO pool, which refuses every object request, so the classic outcome (drop) holds there.
    fn failsafe_refuses<E: Env>(env: &E, req: &ClientReq, info: &OpInfo) -> bool {
        info.rwordered
            && req.op.flags & mflag::FULL_TRY == 0
            && env.failsafe_full()
            && req.session().is_some()
            && (!pure_shrink(&req.op.ops) || env.pool_eio())
    }

    /// Fences of client-ops 5.4 in classic order: #11 write-ordered op sent before the pool was marked full (discard,
    /// client resends after the flag clears), #12 local failsafe full (drop), #13 pool EIO (drop for SUPPORTSPOOLEIO
    /// clients, else EIO). `true` = the op is answered or dropped here. Runs before an op queues behind an object
    /// (`process`) and again at every execution: a queued op never reaches `execute_req` unchecked. Dropping needs a
    /// client that resends: an op without a session (a copy source read) is answered instead or runs.
    fn fence<E: Env>(
        &mut self,
        env: &mut E,
        req: &ClientReq,
        info: &OpInfo,
        reqid: &OsdReqId,
    ) -> bool {
        if info.rwordered
            && reqid.name.ty != denc::types::EntityName::MDS
            && req.op.flags & (mflag::FULL_TRY | mflag::FULL_FORCE) == 0
            && env.marked_full_epoch() > req.op.osdmap_epoch
            && req.session().is_some()
        {
            self.c.full_drops += 1;
            self.note_dropped_reason(req, DropReason::Full);
            return true;
        }
        if Self::failsafe_refuses(env, req, info) {
            self.c.full_drops += 1;
            self.note_dropped_reason(req, DropReason::Full);
            return true;
        }
        if env.pool_eio() {
            if req.op.flags & mflag::SUPPORTSPOOLEIO != 0 && req.session().is_some() {
                self.note_dropped_reason(req, DropReason::PoolEio);
            } else {
                self.reply_plain(env, req, -errno::EIO);
            }
            return true;
        }
        false
    }

    fn precheck<E: Env>(&mut self, env: &E, req: &ClientReq) -> Result<OpInfo, i32> {
        let op = &req.op;
        self.c.classify_calls += 1;
        let info = classify(op, &self.classes)?;
        if info.internal_only && !req.origin().internal() {
            return Err(errno::EOPNOTSUPP);
        }
        if info.osd_only && req.who.ty != denc::types::EntityName::OSD {
            return Err(errno::EPERM);
        }
        if info.rwordered && op.flags & mflag::DIRECT_READ != 0 {
            // a write-ordered op (mutating message, or client RWORDERED) carrying BALANCE/LOCALIZE/EC_DIRECT_READ:
            // plain -EINVAL before execution (client-ops 16.8)
            return Err(errno::EINVAL);
        }
        if op.flags & mflag::PARALLELEXEC != 0 {
            return Err(errno::EINVAL);
        }
        if let Some(c) = &req.caps
            && !c.allows_op(op, &info.cls, &req.peer_addr, move || env.pool_caps_info())
        {
            return Err(errno::EPERM);
        }
        if info.pg_op {
            return Ok(info);
        }
        let lim = &self.limits;
        if op.oid.len() > lim.max_oid_len
            || op.oloc.key.len() > lim.max_oid_len
            || op.oloc.nspace.len() > lim.max_nspace_len
        {
            return Err(errno::ENAMETOOLONG);
        }
        if op.oid.is_empty() {
            return Err(errno::EINVAL);
        }
        // the store's own name-key limit (rule 9a): cheap sound bound first, the exact store check only above it
        if name_key_upper_bound(&op.oid, &op.oloc.key, &op.oloc.nspace)
            > env.ov_max_item_key().saturating_add(15)
            && !env.ov_name_fits(env.spg(), &head_of(op))
        {
            return Err(errno::ENAMETOOLONG);
        }
        // a name that needs the long-name index is accepted for writes only when every replica can store it
        if info.may_write
            && name_key_upper_bound(&op.oid, &op.oloc.key, &op.oloc.nspace)
                > env.ov_max_item_key().saturating_add(15)
            && !env.ov_name_repl_ok(env.spg(), &head_of(op))
        {
            return Err(errno::ENAMETOOLONG);
        }
        // fencing (client-ops 5.2 #10), classic position: after the name checks, pg ops (reads) not fenced
        if env.blocklisted(&req.addr) {
            return Err(errno::EBLOCKLISTED);
        }
        // Rules 12 and 13 precede snapshot, size and LIST_SNAPS validation. The execution
        // gate drops (12) or decides EIO versus drop (13) after the stale-full epoch.
        if Self::failsafe_refuses(env, req, &info) || env.pool_eio() {
            return Ok(info);
        }
        if info.may_write {
            if op.snapid != opwire::NOSNAP {
                return Err(errno::EINVAL);
            }
            if op.data_len() > lim.max_write_size {
                return Err(errno::EMSGSIZE);
            }
        }
        // ADR 0808 P1 / spec 3.5: a pulled op has no other data source than the erased window, and this build has no
        // OOB executor. Recognize it here, before any store access and before the executor's inline length check, and
        // fail the whole request (nothing pulled, nothing written).
        if let Some(e) = op.pull_refusal() {
            return Err(e);
        }
        // a payload refused at intake (msgr2 data probe, client-ops 5.4.1) is gone: the op is answered as intake decided
        // and never executes without its data, also when the limit was raised or the class changed since intake
        if op.refused_data > 0 {
            return Err(errno::EMSGSIZE);
        }
        let has_ls = op.ops.iter().any(|o| o.op == code::LIST_SNAPS);
        if op.snapid == opwire::SNAPDIR {
            if op.ops.iter().any(|o| o.op != code::LIST_SNAPS) {
                return Err(errno::EINVAL);
            }
        } else if has_ls {
            return Err(errno::EINVAL);
        }
        Ok(info)
    }

    fn process<E: Env>(&mut self, env: &mut E, req: ClientReq, head: Hobject) {
        if !env.admission_ready() {
            self.scan_drop(env, &(req.conn, req.tid));
            self.regate(req);
            return;
        }
        // a stale client op is dropped to be resent with a current map; an op without a session (a copy source read)
        // has nobody to resend it, and it targets this PG either way: it runs
        if env.op_stale(req.op.osdmap_epoch) && req.session().is_some() {
            self.scan_drop(env, &(req.conn, req.tid));
            self.copy_done_drop(&(req.conn, req.tid));
            self.link_done_drop(&(req.conn, req.tid));
            self.c.stale += 1;
            self.note_dropped_reason(&req, DropReason::Stale);
            return;
        }
        let info = match self.precheck(env, &req) {
            Ok(i) => i,
            Err(e) => {
                self.c.errors += 1;
                self.scan_drop(env, &(req.conn, req.tid));
                // a fetched copy source / link data of a re-run that ends here is not needed any more
                self.copy_done_drop(&(req.conn, req.tid));
                self.link_done_drop(&(req.conn, req.tid));
                return self.reply_plain(env, &req, -e);
            }
        };
        if info.pg_op {
            // `LINK_FIND` decides on committed state (link.rs): it waits behind the writes in flight on every object of
            // its hash (an executed CONVERT not yet committed would be invisible to it)
            if let Some(h) = self.link_find_blocker(&req) {
                self.scan_drop(env, &(req.conn, req.tid));
                self.objs.entry(h).or_default().waiters.push_back(req);
                return;
            }
            return self.do_pg_op(env, req);
        }
        // precheck stopped before validation when a fence applies: decide it now, before any queuing or probing
        if (Self::failsafe_refuses(env, &req, &info) || env.pool_eio()) && {
            let reqid = req.op.effective_reqid(req.who, req.tid);
            self.fence(env, &req, &info, &reqid)
        } {
            self.scan_drop(env, &(req.conn, req.tid));
            self.copy_done_drop(&(req.conn, req.tid));
            self.link_done_drop(&(req.conn, req.tid));
            return;
        }
        // Only budget-dependent blockers can cycle with a PROBE reservation. Ordinary
        // commit waits and ordering queues keep their normal queueing semantics.
        let probe =
            req.origin() == Origin::LinkCall && req.op.ops.iter().any(|o| o.op == code::LINK_PROBE);
        let probe_busy = probe && self.probe_budget_blocked(env, &head);
        // an op that waits for its object from here on (parked, queued behind its writes) no longer waits for the store:
        // the entry of its refused runs and their lease go (adr 0756 step 6)
        if let Some(write_gate) = {
            self.c.parked_probes += 1;
            parked::first(
                &self.parked_obj,
                &self.parked_retry,
                self.park_current,
                &head,
            )
        } && !(write_gate && pure_read(&req.op))
        {
            if probe_busy {
                self.scan_drop(env, &(req.conn, req.tid));
                return self.reply_plain(env, &req, -errno::EBUSY);
            }
            self.c.parked_obj += 1;
            self.scan_drop(env, &(req.conn, req.tid));
            self.park(req, false);
            return;
        }
        if let Some(e) = self.objs.get_mut(&head) {
            // a dropped projected state (failed write, EC) is reloaded once nothing is in flight: everything waits; a dedup
            // linking call decides on committed state only (link.rs)
            let origin = req.origin();
            let read_waits =
                (!info.may_write || e.state.is_none() || origin.committed_only()) && e.inflight > 0;
            // a copy's source read of an object a copy is writing into (its own clone, A<->B) never queues behind the ops
            // that copy blocks: they would wait for each other (copy.md 4.5); same for a DEDUP's own ops on its master
            let own = e.held_by(origin);
            // a link fetch (another OSD reading a master's data, doc/spec/dedup-linking.md 7) passes a DEDUP's hold and
            // the writes queued behind it: a master's data never changes within an incarnation, and the fetch checks
            // the incarnation with every read. It still waits for writes in flight (a creation not yet committed).
            let fetch = !info.may_write && is_link_fetch(&req, &head);
            if own || fetch {
                if read_waits {
                    drop_refused(&mut self.scan, &*env, &(req.conn, req.tid));
                    e.waiters.push_front(req);
                    return;
                }
            } else if !e.waiters.is_empty() || e.held_against(origin, info.may_write) || read_waits
            {
                drop_refused(&mut self.scan, &*env, &(req.conn, req.tid));
                if probe_busy {
                    return self.reply_plain(env, &req, -errno::EBUSY);
                }
                e.waiters.push_back(req);
                return;
            }
        }
        self.execute_req(env, req, head, Some(info));
    }

    /// A newly started budget-dependent hold can invalidate the projected-state check made when a PROBE queued.
    /// Release those reservations now so the holder can acquire budget and the DEDUP can retry its probe round.
    fn busy_queued_probes<E: Env>(&mut self, env: &mut E, head: &Hobject) {
        let Some(e) = self.objs.get_mut(head) else {
            return;
        };
        let (probes, waiters): (VecDeque<ClientReq>, VecDeque<ClientReq>) =
            e.waiters.drain(..).partition(|req| {
                req.origin() == Origin::LinkCall
                    && req.op.ops.iter().any(|o| o.op == code::LINK_PROBE)
            });
        e.waiters = waiters;
        for req in probes {
            self.scan_drop(env, &(req.conn, req.tid));
            self.reply_plain(env, &req, -errno::EBUSY);
        }
    }

    /// Can an earlier operation on this object wait for the budget the PROBE holds?
    fn probe_budget_blocked<E: Env>(&self, env: &E, head: &Hobject) -> bool {
        let entry = self.objs.get(head);
        if entry.is_some_and(|e| e.copying || e.linking || e.dedup) {
            return true;
        }
        let state = entry.and_then(|e| e.state.as_ref());
        let needs_budget = |req: &ClientReq| {
            if self.needs_copy(req) || req.op.ops.iter().any(|o| o.op == code::DEDUP) {
                return true;
            }
            let Some(st) = state.filter(|st| st.link.is_some()) else {
                return false;
            };
            if req.origin().internal() {
                return false;
            }
            let Ok(info) = classify(&req.op, &self.classes) else {
                return false;
            };
            let pool_snapc = (req.op.flags & mflag::ENFORCE_SNAPC == 0)
                .then(|| env.pool_snapc())
                .flatten();
            let snaps = pool_snapc
                .as_ref()
                .map_or(&req.op.snaps[..], |s| &s.snaps[..]);
            let need_clone = info.may_write && snaps.iter().any(|s| *s > st.ss.seq);
            matches!(
                linkserve::plan(
                    &req.op.ops,
                    info.may_write,
                    &st.oi.clone().unwrap_or_default(),
                    need_clone,
                    env.ec_pool(),
                ),
                linkserve::Plan::Fetch(_) | linkserve::Plan::Promote
            )
        };
        entry.is_some_and(|e| e.waiters.iter().any(&needs_budget))
            || self
                .parked_obj
                .iter()
                .chain(self.parked_retry.iter())
                .any(|p| head_of(&p.req.op) == *head && needs_budget(&p.req))
    }

    // ------------------------------------------------------------------ pg ops

    /// An object with a write in flight that `LINK_FIND` `req` must wait for: one of the hash it looks at (only link
    /// calls send it; a scan of the object table, rare: RESOLVE of a source without a record).
    fn link_find_blocker(&self, req: &ClientReq) -> Option<Hobject> {
        if req.origin() != Origin::LinkCall {
            return None;
        }
        let o = req.op.ops.iter().find(|o| o.op == code::LINK_FIND)?;
        let hash = o.indata_as::<crate::link::LinkIn>().ok()?.hash;
        self.objs
            .iter()
            .find(|(h, e)| h.hash == hash && e.inflight > 0)
            .map(|(h, _)| h.clone())
    }

    fn do_pg_op<E: Env>(&mut self, env: &mut E, mut req: ClientReq) {
        let key = (req.conn, req.tid);
        let prev = self.scan.take(&key);
        if prev.is_none() {
            self.c.pg_ops += 1;
        }
        let pv = Prev::of(prev.as_ref());
        let mut run = prev.and_then(|s| s.pgls).map(|b| *b).unwrap_or_default();
        self.waits.remove(&key);
        let spg = env.spg();
        let nspace = req.op.oloc.nspace.clone();
        let snapid = req.op.snapid;
        // adr 0021 S8: non-blocking and resumable like an object op's run; a refused run keeps its listing position
        let examined = run.examined;
        env.ov_cause_begin();
        env.ov_read_session(Some(key), true);
        // not when alone (adr 0817): a PG listing's page bounds the objects it returns, not those it examines (other
        // namespaces, snapshots, filtered ones), so a whole pass could walk the PG's name index in one run
        if self.holds_later(&req, 0) {
            env.ov_list_whole();
        }
        self.lease_in(env, key, pv.lease);
        env.ov_nb_begin();
        let r = pgop::pg_ops(
            &*env,
            spg,
            env.pg_num(),
            &nspace,
            snapid,
            self.limits.max_pgls,
            &mut req.op.ops,
            &mut run,
        );
        env.ov_nb_end();
        Self::lease_out(env, pv.lease);
        let blocked = r.is_none();
        if !blocked {
            let stray = env.ov_take_blocked();
            debug_assert!(!stray, "a PG op run swallowed a refused store read");
        }
        env.ov_read_session(None, blocked);
        let Some(r) = r else {
            let progressed = env.ov_take_progress() || run.examined > examined;
            let mut refused =
                self.refusal(env, &req, pv, progressed, Refuse::Listing(env.ov_refusal()));
            refused.pgls = Some(Box::new(run));
            self.park_scan(env, req, refused);
            return;
        };
        if pv.lease != 0 {
            env.lease_release(pv.lease);
        }
        let lu = env.last_update();
        let luv = env.last_user_version();
        let mut rep = MOSDOpReply::for_request(&req.op, env.epoch());
        rep.result = r;
        if r >= 0 {
            let mut bad = lu;
            if luv != 0 {
                bad.version = luv;
            }
            rep.replay_version = lu;
            rep.user_version = luv;
            rep.bad_replay_version = bad;
        }
        fill_ops(&mut rep, &mut req.op.ops);
        self.push_reply(&req, Box::new(rep));
    }

    // ------------------------------------------------------------------ execution

    /// Run `req`; `info` = its classification (the caller's, when it already classified the message this run).
    fn execute_req<E: Env>(
        &mut self,
        env: &mut E,
        req: ClientReq,
        head: Hobject,
        info: Option<OpInfo>,
    ) {
        // refused non-blocking runs so far (taken here: every way out of this call but a new refusal ends the entry)
        let key = (req.conn, req.tid);
        let prev = Prev::of(self.scan.take(&key).as_ref());
        // One read session for the whole request: the state load, the run and the write's size check and plan (its prior
        // object_info, the clone's attributes) are one request's non-blocking reads (adr 0756 am. 21). A re-run finds the
        // value block of the earlier run (a `V_EXT` SnapSet: the state load, then the clone's size check) retained
        // instead of consuming it and reading it again.
        env.ov_read_session(Some(key), true);
        self.execute_req_inner(env, req, head, info, prev.clone());
        // refused: the session stays (the re-run needs what it read); the request left the cycle (replied, parked, in
        // flight, dropped): its reads are done, its slot goes back
        if self.scan.get(&key).is_none() {
            env.ov_read_session(None, false);
        } else {
            env.ov_read_session(None, true);
        }
        if !self.copy_done.is_empty() || !self.link_done.is_empty() {
            // a fetched copy source / link data stays only while its message waits (parked / re-gated) for a later run
            let held = self
                .gate
                .iter()
                .chain(
                    self.parked_obj
                        .iter()
                        .chain(self.parked_retry.iter())
                        .map(|p| &p.req),
                )
                .any(|r| (r.conn, r.tid) == key);
            if !held {
                self.copy_done_drop(&key);
                self.link_done_drop(&key);
            }
        }
        // the lease of its refused runs goes unless a new refusal kept it (adr 0756 step 6): completed, parked, dropped
        if prev.lease != 0 && self.scan.get(&key).is_none_or(|s| s.lease != prev.lease) {
            env.lease_release(prev.lease);
        }
    }

    fn execute_req_inner<E: Env>(
        &mut self,
        env: &mut E,
        mut req: ClientReq,
        head: Hobject,
        info: Option<OpInfo>,
        prev: Prev,
    ) {
        let key = (req.conn, req.tid);
        self.waits.remove(&key);
        // see `process`: a stale op without a session (a copy source read) has no client to resend it and runs
        if env.op_stale(req.op.osdmap_epoch) && req.session().is_some() {
            self.c.stale += 1;
            self.note_dropped_reason(&req, DropReason::Stale);
            return;
        }
        // fencing again with the map of THIS run: per-object waiters (drain) and a finished copy-from source reach
        // here without the intake check, possibly after a map that blocklisted the client (classic requeues them
        // through do_op)
        if env.blocklisted(&req.addr) {
            return self.reply_err(env, &req, -errno::EBLOCKLISTED);
        }
        let spg = env.spg();
        let info = match info {
            Some(i) => i,
            None => {
                self.c.classify_calls += 1;
                match classify(&req.op, &self.classes) {
                    Ok(i) => i,
                    Err(e) => return self.reply_plain(env, &req, -e),
                }
            }
        };
        // internal ops are logged with the empty reqid (never indexed, never a dup: their tids restart with every
        // engine, a reused reqid would be answered from an old log entry instead of executed)
        let origin = req.origin();
        let internal = req.session().is_none();
        let reqid = if internal {
            OsdReqId::default()
        } else {
            req.op.effective_reqid(req.who, req.tid)
        };
        env.run_start(&reqid);
        // ---- #11 - #13: full / failsafe / EIO fences (rechecked on every execution, waiters included)
        if self.fence(env, &req, &info, &reqid) {
            return;
        }
        // ---- missing / degraded object before dup detection (s5.4 rules 15-17): a resent write is answered only once
        // every copy of the object is back (a dup reply while degraded acknowledges data held by fewer copies)
        let missing = env.is_missing(&head);
        if missing || (info.rwordered && env.write_degraded(&head)) {
            // spec replication.md 6.7: the object's own recovery starts now, before the op joins its queue — a direct
            // start at HIGH, not the PG's next background round
            env.start_object_recovery(&head);
            // Object-level backoff (client-ops 16.6): an unfound head never recovers on its own, and with
            // osd_backoff_on_degraded a degraded one does not either -> BLOCK that object and drop the op (the client
            // holds it and resends after UNBLOCK) instead of retaining it here. Otherwise the op waits on the object.
            let backoff = if missing && env.is_unfound(&head) {
                self.limits.backoff_on_unfound || self.limits.backoff_on_degraded
            } else {
                self.limits.backoff_on_degraded
            };
            if backoff && let Some(conn) = req.session() {
                self.c.backoffs += 1;
                // the block is the whole object's wait: keep the PG's background round going as well (client-ops 16.6)
                env.kick_recovery(&head);
                let (spg, epoch) = (self.spg, env.epoch());
                if self
                    .backoffs
                    .block_obj(spg, epoch, conn, &head, &mut self.out)
                {
                    self.c.backoff_block_sent += 1;
                }
                self.note_dropped_reason(&req, DropReason::BackoffBlock);
                return;
            }
            self.c.parked_obj += 1;
            self.park(req, !missing);
            return;
        }
        // ---- dup detection (s5.6)
        if info.may_write && !internal && !origin.internal() {
            if let Some(tid) = self.by_reqid.get(&reqid).copied()
                && self.inflight.contains_key(&tid)
            {
                self.c.dups += 1;
                self.stamp(&req);
                if let Some(i) = self.inflight.get_mut(&tid) {
                    i.dups.push(req);
                }
                return;
            }
            if let Some((ver, uv, rc)) = env.find_reqid(&reqid) {
                self.c.dups += 1;
                return self.reply_dup(env, &req, &reqid, ver, uv, rc);
            }
        }
        if info.may_write
            && origin != Origin::DedupRun
            && req.op.ops.iter().any(|o| o.op == code::DEDUP)
        {
            return self.dedup_start(env, req, head);
        }
        // ---- object state: loaded non-blocking like the run below (adr 0021 am. 11): a cold onode / attribute page
        // refuses the load and re-gates the op on that page load instead of waiting for the device with the core
        env.eio_clear();
        env.ov_cause_begin();
        self.lease_in(env, key, prev.lease);
        env.ov_nb_begin();
        let loaded = self.state_of(&*env, spg, &head, info.may_write);
        env.ov_nb_end();
        Self::lease_out(env, prev.lease);
        if env.ov_take_blocked() {
            return self.refused(env, req, prev, false, Refuse::State(env.ov_refusal()));
        }
        let (mut st, st_gen) = match loaded {
            Ok(s) => s,
            Err(e) => {
                if e == errno::EIO && env.local_damage(&head, None) {
                    // spec replication.md 6.7: the damaged object is pulled now, before the op joins its queue
                    env.start_object_recovery(&head);
                    self.c.parked_repair += 1;
                    self.park(req, false);
                    return;
                }
                return self.reply_err(env, &req, -e);
            }
        };
        let now = env.mono();
        if let Some(oi) = &st.oi
            && !oi.watchers.is_empty()
        {
            let w: Vec<(WatchKey, u32, EntityAddr)> = oi
                .watchers
                .iter()
                .map(|(k, i)| (*k, i.timeout_seconds, i.addr))
                .collect();
            self.watch.populate(&head, &w, now);
        }
        // only a write's fast path takes the object info over (its state is owned: the cache entry was taken out for a
        // write); a read borrows the cache's shared entry, no object-info copy per warm read
        let fast = if info.may_write {
            crate::fast::overwrite(
                &*env,
                &mut req,
                &head,
                &reqid,
                st.materialize(),
                &self.limits,
            )
        } else {
            None
        };
        let st: &ObjState = &st;
        let (mut out, saved, dmg_hint) = if let Some(out) = fast {
            self.c.fast_writes += 1;
            (out, None, None)
        } else {
            // ---- snapshot context (writes)
            // The removed-snaps view is borrowed from the map, so ask for it only where it is read: the client snapc
            // to filter (a plain head write has none), a snap read, and a ROLLBACK (which resolves through it later,
            // in the executor). It is no copy: the view is two map references.
            let snaps_read = req.op.snapid != opwire::NOSNAP && req.op.snapid != opwire::SNAPDIR;
            let removed =
                if info.rollback || snaps_read || (info.may_write && !req.op.snaps.is_empty()) {
                    env.removed_snaps()
                } else {
                    RemovedSnaps::empty()
                };
            let mut snapc = SnapContext {
                seq: req.op.snap_seq,
                snaps: req.op.snaps.to_vec(),
            };
            if info.may_write {
                // pool-snap mode (rados mksnap): the POOL's snap context rules, the client's is ignored (client-ops 5.7.1)
                let pool_snapc = if req.op.flags & mflag::ENFORCE_SNAPC == 0 {
                    env.pool_snapc()
                } else {
                    None
                };
                if let Some(p) = pool_snapc {
                    snapc = p;
                } else {
                    if !snapc.is_valid() {
                        return self.reply_err(env, &req, -errno::EINVAL);
                    }
                    if !snapc.snaps.is_empty() {
                        snapc.snaps.retain(|s| !removed.contains(*s));
                    }
                }
                if req.op.flags & mflag::ORDERSNAP != 0 && snapc.seq < st.ss.seq {
                    return self.reply_err(env, &req, -errno::EOLDSNAPC);
                }
            }
            // ---- target (snap reads)
            let snapid = req.op.snapid;
            let clone_pre: ObjState;
            let (tgt, pre): (Hobject, &ObjState) =
                if info.may_write || snapid == opwire::NOSNAP || snapid == opwire::SNAPDIR {
                    (head.clone(), st)
                } else {
                    // the clone's object info is read non-blocking like the state above
                    env.ov_cause_begin();
                    self.lease_in(env, key, prev.lease);
                    env.ov_nb_begin();
                    let r = resolve_snap(&*env, spg, &head, st, snapid, req.op.flags, &removed);
                    env.ov_nb_end();
                    Self::lease_out(env, prev.lease);
                    if env.ov_take_blocked() {
                        return self.refused(env, req, prev, false, Refuse::Snap(env.ov_refusal()));
                    }
                    match r {
                        Ok(Target::Head) => (head.clone(), st),
                        Ok(Target::Clone(c, oi)) => {
                            clone_pre = ObjState {
                                oi: Some(oi),
                                ss: st.ss.clone(),
                                ss_stored: st.ss_stored,
                                // clones never carry links
                                link: None,
                            };
                            (c, &clone_pre)
                        }
                        Ok(Target::None) => return self.reply_enoent_guard(env, &req),
                        Ok(Target::Damaged(c)) => {
                            // the clone's object_info is unreadable: repair it from a peer, the snap read waits (adr 0065)
                            if env.local_damage(&c, None) {
                                // spec replication.md 6.7: that clone's recovery starts now
                                env.start_object_recovery(&c);
                                self.c.parked_repair += 1;
                                self.park(req, false);
                                return;
                            }
                            return self.reply_err(env, &req, -errno::EIO);
                        }
                        Err(e) => {
                            return self.reply_err(env, &req, -e);
                        }
                    }
                };
            // ---- ENOENT guard (#24)
            if !info.may_write {
                let gone = if snapid == opwire::SNAPDIR {
                    pre.oi.is_none()
                } else {
                    !pre.present()
                };
                if gone {
                    return self.reply_enoent_guard(env, &req);
                }
            }
            // ---- dedup link (linkserve.rs, spec 8): what a message on a linked head needs before it runs
            let mut link_data = None;
            let mut unlink = false;
            if let Some(l) = pre.link.as_ref().filter(|_| tgt == head) {
                if origin.internal() {
                    // the engine's own calls read no linked data (the promote carries the master data in its op)
                    link_data = self.link_done.get(&key).map(|d| d.0.clone());
                } else if let Some((d, _)) = self.link_done.get(&key).filter(|d| d.0.link == *l) {
                    link_data = Some(d.clone());
                } else {
                    self.link_done_drop(&key);
                    let need_clone = info.may_write
                        && pre.present()
                        && snapc.snaps.first().is_some_and(|s| *s > pre.ss.seq);
                    let oi = pre.oi.clone().unwrap_or_default();
                    match linkserve::plan(
                        &req.op.ops,
                        info.may_write,
                        &oi,
                        need_clone,
                        env.ec_pool(),
                    ) {
                        linkserve::Plan::Run => {}
                        linkserve::Plan::Fold => unlink = true,
                        linkserve::Plan::Fetch(r) => {
                            return self.link_start(env, req, head, l.clone(), r, false);
                        }
                        linkserve::Plan::Promote => {
                            // a promote writes the whole object: growth for the full checks, never a pure shrink
                            // (doc/spec/dedup-linking.md 8)
                            match linkserve::promote_full(&*env, &req, reqid.name.ty) {
                                None => {}
                                Some(None) => {
                                    drop_refused(&mut self.scan, env, &(req.conn, req.tid));
                                    self.copy_done_drop(&(req.conn, req.tid));
                                    self.c.full_drops += 1;
                                    self.note_dropped_reason(&req, DropReason::Full);
                                    return;
                                }
                                Some(Some(e)) => return self.reply_plain(env, &req, e),
                            }
                            let all = vec![(0, l.size)];
                            return self.link_start(env, req, head, l.clone(), all, true);
                        }
                    }
                }
            }
            let (full, quota) = env.pool_full();
            let (write_bytes, write_entries) = admission_cost(&req.op.ops);
            let features = if req.op.features != 0 {
                req.op.features
            } else {
                req.features
            };
            let msg = Msg {
                spg,
                placement_read: req.placement_read.is_some()
                    && req.op.placement_read_eligible()
                    && pre.link.is_none(),
                source_pull_error: req.op.source_pull_error,
                head: head.clone(),
                flags: req.op.flags,
                snapid,
                snapc,
                reqid,
                mtime: Time::from_wire(req.op.mtime),
                now: env.wall(),
                caller: Caller {
                    name: req.who,
                    addr: req.addr,
                    features,
                },
                at_version: env.next_version(),
                last_user_version: env.last_user_version(),
                info: info.clone(),
                limits: self.limits,
                require_osd_release: env.require_osd_release(),
                connected: self.watch.connected_keys(&head),
                pool_full: full,
                pool_full_quota: quota,
                no_room: info.may_write
                    && !pure_shrink(&req.op.ops)
                    && !env.write_room(write_bytes, write_entries),
                removed_snaps: removed,
                copy: self.copy_done.get(&key).cloned(),
                ec_pool: env.ec_pool(),
                ec_caps: env.ec_caps(),
                // osdmap values only cls methods read: looked up for messages with a CALL op only
                cls_map: if info.cls.is_empty() {
                    crate::ClsMap::default()
                } else {
                    env.cls_map()
                },
                link_since: (origin == Origin::LinkCall).then(|| env.interval_since()),
                link_ec: origin == Origin::LinkCall && env.ec_pool() && env.ec_link_peers(),
                dedup_internal: matches!(origin, Origin::DedupRun | Origin::Verify),
                link: link_data,
                unlink,
                promote: origin == Origin::LinkRun,
            };
            // ---- run
            req.op.ops.iter_mut().for_each(OsdOp::reset_result);
            let saved = SavedOps::new(&req.op.ops);
            // ADR 0021 am. 11: run non-blocking: a cold store page (omap scan, cls read, RMW read) refuses the read instead of
            // spinning the core; the whole run is dropped (it only built an in-memory plan) and repeated after the load,
            // under the op's residency lease from its first refusal on (adr 0756 step 6: no retry bound, no blocking run).
            env.ov_cause_begin();
            // a listing lists whole when it holds later ops of its object (adr 0522 am. 1) or no other work waits for
            // the core (adr 0817); otherwise it ends after its CPU slice (adr 0021 S8). The O(1) share check goes first:
            // `holds_later` walks the gate behind the op (adr 0818)
            if is_listing(&req.op) && (env.list_alone() || self.holds_later(&req, 0)) {
                env.ov_list_whole();
            }
            self.lease_in(env, key, prev.lease);
            env.ov_nb_begin();
            let tgt_alt = (tgt != head).then(|| tgt.clone());
            let tgt_ver = pre.oi.as_ref().map(|o| o.version);
            let mut x = Exec::new(&*env, &msg, tgt, pre);
            x.copy_self = self.copy_self_op(&*env, &req, &head);
            let result = x.run(&mut req.op.ops);
            let mut out = x.finish(&mut req.op.ops, result);
            // a cls method's writes are not in the admission cost (its input only): check the real plan before any log
            // entry or repop; no room = the plain -ENOSPC of the admission check (adr 0021 S4, review F6)
            if out.disp == Disposition::Write
                && out.plan.room != (0, 0)
                && !env.write_room(out.plan.room.0 as usize, out.plan.room.1 as usize)
            {
                out.result = -errno::ENOSPC;
                out.disp = Disposition::Reply;
                out.plan = WritePlan::default();
                out.effects.clear();
            }
            env.ov_nb_end();
            Self::lease_out(env, prev.lease);
            // a refusal (a cold load, a local OMAP ownership another request holds) returns to the executor, never an EIO
            let blocked = env.ov_take_blocked();
            if blocked {
                // a refused run that advanced a resumable scan (listing slice, admitted data wait) runs again at its wake
                let progressed = env.ov_take_progress();
                saved.restore(&mut req.op.ops);
                return self.refused(env, req, prev, progressed, Refuse::Run(env.ov_refusal()));
            }
            if result == -errno::EINPROGRESS && self.needs_copy(&req) {
                // The prefix has passed its guards, but its planned mutations/effects remain uncommitted.
                // Fetch the source, then rerun the complete compound with that source installed.
                saved.restore(&mut req.op.ops);
                req.op.ops.iter_mut().for_each(OsdOp::reset_result);
                return self.copy_start(env, req);
            }
            (out, Some(saved), Some((tgt_alt, tgt_ver)))
        };
        // a read of a damaged local object: repair it from a peer and run the op again afterwards (classic: EIO on a
        // primary read marks the object missing, the op waits). Only a store / decode fault counts (checked by the PG).
        if out.result == -errno::EIO || req.op.ops.iter().any(|o| o.rval == -errno::EIO) {
            let (dmg_obj, dmg_ver) = match (out.damaged.take(), dmg_hint) {
                (Some(o), _) => (o, None),
                (None, Some((alt, ver))) => (alt.unwrap_or_else(|| head.clone()), ver),
                (None, None) => (head.clone(), None),
            };
            if env.local_damage(&dmg_obj, dmg_ver) {
                if let Some(s) = &saved {
                    s.restore(&mut req.op.ops);
                }
                req.op.ops.iter_mut().for_each(OsdOp::reset_result);
                // spec replication.md 6.7: the damaged object's recovery starts now, before the op joins its queue
                env.start_object_recovery(&dmg_obj);
                self.c.parked_repair += 1;
                self.park(req, false);
                return;
            }
        }
        // Reply ops keep execution's echo; restore request opcodes and unions for a possible re-execution.
        let mut rops: Vec<OsdOp> = req
            .op
            .ops
            .iter_mut()
            .map(|o| {
                let mut e = o.echo();
                e.rval = o.rval;
                (
                    e.outdata,
                    e.outdata_crc,
                    e.outdata_more,
                    e.outdata_block_crcs,
                ) = o.take_outdata();
                e
            })
            .collect();
        if let Some(s) = &saved {
            s.restore(&mut req.op.ops);
        }
        let epoch = env.epoch();
        let mut rep = MOSDOpReply::for_request_ops(&req.op, epoch, Vec::new());
        rep.result = out.result;
        match out.disp {
            Disposition::Reply => {
                // a read (or a refused write) is answered now: its client io counts (spec pg-io-stats.md 1)
                if out.result >= 0 && !internal && !out.io.is_zero() {
                    env.note_io(&out.io);
                }
                self.c.reads += 1;
                if out.result >= 0 {
                    // a reply carries no log entry: report the current versions, no replay position
                    rep.set_versions(Eversion::default(), out.user_version);
                } else if !info.may_write {
                    rep.user_version = env.last_user_version();
                    rep.bad_replay_version = env.last_update();
                }
                // the oi only matters to watch effects (no copy on a plain read)
                let fin = if out.result >= 0 && !out.effects.is_empty() {
                    out.new_state.oi.take().or(st.oi.clone())
                } else {
                    None
                };
                let eff = std::mem::take(&mut out.effects);
                let ids = self.apply_effects(env, &req, &head, fin.as_ref(), eff, &mut rops);
                rep.ops = rops;
                self.push_reply(&req, Box::new(rep));
                for id in ids {
                    self.watch.check_complete(id, &mut self.out);
                }
            }
            Disposition::Drop => {
                // growing write to a full pool (step 5): no reply; the client resends after it learns the map
                self.scan_drop(env, &(req.conn, req.tid));
                self.copy_done_drop(&(req.conn, req.tid));
                self.c.full_drops += 1;
                self.note_dropped_reason(&req, DropReason::Full);
            }
            Disposition::LogOnly | Disposition::Write => {
                self.c.writes += 1;
                let log_only = out.disp == Disposition::LogOnly;
                // a staged copy: this write renames its temp object into place (replicas forget it with it)
                let staged = if log_only {
                    None
                } else {
                    self.copy_done
                        .get(&(req.conn, req.tid))
                        .and_then(|c| c.staged.clone())
                };
                let wr = WriteReq {
                    reqid,
                    entries: std::mem::take(&mut out.plan.entries),
                    txn_middle: bytes::Bytes::new(),
                    txn_refs: if log_only {
                        Vec::new()
                    } else {
                        std::mem::take(&mut out.plan.txn_refs)
                    },
                    txn_ref_crcs: std::mem::take(&mut out.plan.txn_ref_crcs),
                    txn_data: if log_only {
                        replwire::Transaction::new()
                            .encode_v9()
                            .unwrap_or_default()
                            .into()
                    } else {
                        std::mem::take(&mut out.plan.txn)
                    },
                    discard_temp: staged.clone(),
                    cand: if log_only { None } else { out.plan.cand.take() },
                    stat: out.plan.stat,
                    ..Default::default()
                };
                let ver_first = env.next_version();
                let lu_before = env.last_update();
                match env.submit_write(wr) {
                    Ok(tid) => {
                        // a write's client io counts when it is submitted (spec pg-io-stats.md 1); a log-only entry
                        // (failed or no-op message) counts nothing
                        if !log_only && !internal && !out.io.is_zero() {
                            env.note_io(&out.io);
                        }
                        if staged.is_some() {
                            self.copy_done.remove(&(req.conn, req.tid));
                            self.link_done.remove(&(req.conn, req.tid));
                        }
                        // a log-only entry (failed or no-op message): its own version, the object unchanged
                        let (ver, uv, state) = if log_only {
                            let uv = if out.result < 0 {
                                env.last_user_version()
                            } else {
                                out.user_version
                            };
                            (ver_first, uv, st.clone())
                        } else {
                            if !out.keep_outdata {
                                for o in rops.iter_mut() {
                                    o.clear_outdata();
                                }
                            }
                            (
                                out.replay_version,
                                out.user_version,
                                std::mem::take(&mut out.new_state),
                            )
                        };
                        rep.set_versions(ver, uv);
                        if log_only && out.result < 0 {
                            self.c.errors += 1;
                            rep.bad_replay_version = lu_before;
                        }
                        rep.ops = rops;
                        // the post-write oi goes along only for watch effects at completion (failed messages carry
                        // none); the state moves into the object cache (no copy of oi + snapset per write)
                        let final_oi = if out.effects.is_empty() {
                            None
                        } else {
                            state.oi.clone()
                        };
                        let e = self.objs.entry(head.clone()).or_default();
                        e.inflight += 1;
                        if let Some(g) = st_gen {
                            e.gen_ = g;
                        }
                        e.state = Some(state);
                        if !internal {
                            self.by_reqid.insert(reqid, tid);
                        }
                        self.inflight.insert(
                            tid,
                            Inflight {
                                head,
                                reply: Box::new(rep),
                                effects: std::mem::take(&mut out.effects),
                                final_oi,
                                reqid,
                                version: ver,
                                user_version: uv,
                                rc: out.result,
                                dups: Vec::new(),
                                req,
                            },
                        );
                    }
                    Err(WriteErr::NotActive) => {
                        self.c.parked_gate += 1;
                        self.regate(req);
                        self.cold_only = false;
                    }
                    // scrub write block, an object of the write degraded / backfilling on a peer: a write-only gate,
                    // nothing of the write was logged, sent or applied (client-ops 5.4 #16)
                    Err(WriteErr::Degraded(soid)) => {
                        self.c.parked_obj += 1;
                        // spec replication.md 6.7: the object the write waits for starts its recovery now
                        env.start_object_recovery(&soid);
                        self.park(req, true);
                    }
                    Err(WriteErr::TooBig(e)) => {
                        // the store can never apply this txn: plain error, no log entry, nothing cached
                        self.reply_err(env, &req, -e);
                    }
                    // the store's size check needs a metadata page that is loading or a parked txn of the PG (adr
                    // 0021 S8): nothing was logged, sent or applied; the op runs again after the wake, like a refused read
                    Err(WriteErr::Blocked) => {
                        self.c.writes -= 1;
                        let progressed = env.ov_take_progress();
                        self.refused(env, req, prev, progressed, Refuse::Write(env.ov_refusal()));
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ completion

    /// `Action::WriteDone` from the PG.
    pub fn on_write_done<E: Env>(
        &mut self,
        env: &mut E,
        tid: u64,
        _version: Eversion,
        result: i32,
    ) {
        let _s = wprof::span(wprof::S::Opexec);
        if let Some(step) = self.trims.remove(&tid) {
            return self.trim_step_done(env, step, result);
        }
        if self.copy_stage_done(env, tid, result) {
            return self.copy_poll(env);
        }
        if result == -errno::EAGAIN && self.inflight.contains_key(&tid) {
            // aborted: only an interval change aborts writes, and it aborts all in flight. The PG resets the engine
            // before it delivers the aborts (they then find nothing here); one still in flight re-queues everything at
            // once in arrival order (per completion would put a later write ahead of an earlier one, and per-object
            // waiters would run on the aborted state)
            self.requeue_all();
            return self.copy_poll(env);
        }
        let Some(mut i) = self.inflight.remove(&tid) else {
            return;
        };
        self.by_reqid.remove(&i.reqid);
        let head = std::mem::take(&mut i.head);
        if result != 0 {
            // the backend failed the write for good (EC: a stripe it needed cannot be decoded): the client gets the
            // error, nothing was logged; its dups run again
            self.reply_plain(env, &i.req, result);
            self.cold_only = false;
            // the cached post-write state never happened: reload from the store once nothing is in flight (the backend
            // fails the later writes planned on top of it, EC ecprim)
            if let Some(e) = self.objs.get_mut(&head) {
                e.state = None;
            }
            // back among the gated ops where their arrival put them (not ahead of ops gated before them)
            for d in i.dups.drain(..) {
                let at = self
                    .stamps
                    .get(&(d.conn, d.tid))
                    .copied()
                    .unwrap_or(u64::MAX);
                let pos = self
                    .gate
                    .iter()
                    .position(|g| self.stamps.get(&(g.conn, g.tid)).is_some_and(|s| *s > at))
                    .unwrap_or(self.gate.len());
                if self.gate.insert(pos, d) {
                    self.note_gate_insert(pos);
                }
            }
        } else {
            // effects at the completion point (s5.7 step 8), then the reply
            let mut rops = std::mem::take(&mut i.reply.ops);
            let eff = std::mem::take(&mut i.effects);
            let ids = self.apply_effects(env, &i.req, &head, i.final_oi.as_ref(), eff, &mut rops);
            i.reply.ops = rops;
            self.push_reply(&i.req, i.reply);
            for id in ids {
                self.watch.check_complete(id, &mut self.out);
            }
            // dups that arrived while this one was in flight: same answer
            for d in std::mem::take(&mut i.dups) {
                self.reply_dup(env, &d, &i.reqid, i.version, i.user_version, i.rc);
            }
        }
        // release the object
        self.drain_obj(env, &head, true);
        self.copy_poll(env);
        // a trim run waiting for writes of this head to drain (a failed write dropped its projected state) resumes now
        self.trim_wake(env);
    }

    /// A non-blocking state load or run of `req` was refused (cold store page): the op goes back to the gate, named by
    /// what the refused reads wait for (`ov_cause_begin` before the refused part), and runs again on that wake. `why`
    /// is the site that refused it, kept for the timeout warning ([`refused_warning`]).
    fn refused<E: Env>(
        &mut self,
        env: &mut E,
        mut req: ClientReq,
        prev: Prev,
        progressed: bool,
        why: Refuse,
    ) {
        req.op.ops.iter_mut().for_each(OsdOp::reset_result);
        let refused = self.refusal(env, &req, prev, progressed, why);
        self.park_scan(env, req, refused);
    }

    /// The scan entry of a refused run of `req` (`prev`: of its earlier refusals; `why`: what refused this one). Its
    /// first refusal opens the op's residency lease (adr 0756 step 6): its later probes and runs pin what they miss, so
    /// it completes after at most as many refusals as it has cold pages and runs; no retry bound, no blocking run.
    /// Refused for `REPOP_HELD_COMPLAINT_NS` since its first refusal, it reports once per period (`WARNING TIMEOUT`,
    /// adr 0756 Decision 6) and keeps waiting.
    fn refusal<E: Env>(
        &mut self,
        env: &E,
        req: &ClientReq,
        prev: Prev,
        progressed: bool,
        why: Refuse,
    ) -> Refused {
        let now = env.mono();
        let since = prev.since.unwrap_or(now);
        let mut lease = prev.lease;
        if lease == 0 {
            lease = env.lease_open();
            if lease != 0 {
                self.scan.opened((req.conn, req.tid), lease);
            }
        }
        let refusals = prev.refusals.saturating_add(1);
        let mut refused = Refused {
            since: Some(since),
            warned: prev.warned,
            waiting: true,
            admission: false,
            wakes: 0,
            wake_at: self.waits.epoch,
            progressed,
            lease,
            pgls: None,
            session: prev
                .session
                .or_else(|| env.ov_read_session_owner((req.conn, req.tid))),
            last: Some(why),
            refusals,
        };
        if let Some(line) = refused.complaint(now, req, env.spg()) {
            eprintln!("{line}");
        }
        refused
    }

    /// The first named store refusal opens a residency lease (page misses and prefetch admission alike).
    fn probe_refused<E: Env>(env: &E, waits: &Waits, scan: &mut Scan, key: (u64, u64)) {
        if waits.get(&key).is_none_or(|c| c.is_unknown()) {
            return;
        }
        if scan.get(&key).is_some_and(|r| r.lease != 0) {
            return;
        }
        let lease = env.lease_open();
        if lease == 0 {
            return;
        }
        scan.opened(key, lease);
        if let Some(r) = scan.m.get_mut(&key) {
            scan.leased += 1;
            r.lease = lease;
            if r.session.is_none() {
                r.session = env.ov_read_session_owner(key);
            }
        } else {
            scan.insert(
                key,
                Refused {
                    since: Some(env.mono()),
                    warned: 0,
                    waiting: false,
                    admission: waits.get(&key).is_some_and(Cause::admission),
                    wakes: 0,
                    wake_at: waits.epoch,
                    progressed: false,
                    lease,
                    pgls: None,
                    session: env.ov_read_session_owner(key),
                    last: None,
                    refusals: 0,
                },
            );
        }
    }

    /// Gated op `key` waits for an op of its object ahead of it (adr 0043 am. 29): its lease goes, and with it any
    /// admission place it holds. Unconditional: its last cause does not tell (a probe that stopped at a page miss keeps
    /// the place an earlier probe took). The op ahead may wait for admission itself and would never fit behind this
    /// op's reservation while this op never runs before it (a cycle that stalls the shard's whole admission queue).
    /// The op keeps its gate entry, and takes a lease and a place again at its first refusal after the order hold ends
    /// ([`Self::gate_remove`] unnames it). Parked ops re-entering the gate behind an op of their object
    /// ([`Self::move_parked_followers`]) hold no lease: [`Self::process`] took their refusal entry before they parked.
    fn unqueue<E: Env>(&mut self, env: &E, key: &(u64, u64)) {
        if let Some(r) = self.scan.m.get_mut(key)
            && r.lease != 0
        {
            env.lease_release(std::mem::take(&mut r.lease));
            r.admission = false;
            self.scan.leased -= 1;
        }
    }

    /// Use lease `lease` of the refused op `key` (0 = none) for the non-blocking run that follows.
    fn lease_in<E: Env>(&mut self, env: &E, key: (u64, u64), lease: u64) {
        if lease != 0 {
            let first = self.scan.first(key, lease);
            env.lease_use(lease, first);
        }
    }

    /// End the use of [`Self::lease_in`].
    fn lease_out<E: Env>(env: &E, lease: u64) {
        if lease != 0 {
            env.lease_use(0, false);
        }
    }

    /// The op `key` left the refusal cycle: drop its entry and release its lease.
    fn scan_drop<E: Env>(&mut self, env: &E, key: &(u64, u64)) {
        drop_refused(&mut self.scan, env, key);
    }

    /// Park `req` (refused store read) under `refused`: remember what its reads wait for, back to the gate.
    fn park_scan<E: Env>(&mut self, env: &mut E, req: ClientReq, refused: Refused) {
        let key = (req.conn, req.tid);
        self.scan.insert(key, refused);
        let cause = env.ov_cause_take();
        if cause.is_unknown() {
            Self::count_unknown(&mut self.c, &cause);
        } else {
            self.waits.insert(key, cause);
        }
        self.c.parked_scan += 1;
        self.regate(req);
        self.cold_only = (self.parked_obj.is_empty() && self.parked_retry.is_empty())
            && !self.backoffs.has_live();
    }

    /// State of `head` for an execution: the post-write state of its in-flight writes, else the object-state cache (a
    /// write takes the entry out: its post-write state comes back once the object is idle), else the store. Second
    /// value: the generation a state not taken from in-flight writes is valid for (0 = never cache it).
    ///
    /// A read of a hot object gets the cache's shared owner ([`PreState::Shared`]): no object-info copy per read.
    fn state_of<E: Env>(
        &mut self,
        env: &E,
        spg: SpgT,
        head: &Hobject,
        write: bool,
    ) -> Result<(PreState, Option<u64>), i32> {
        if let Some(e) = self.objs.get(head) {
            return match &e.state {
                Some(s) => Ok((PreState::Owned(s.clone()), None)),
                // unknown after a failed write, or a copy is filling the object: the store, uncached
                None => load_state(env, spg, head).map(|s| (PreState::Owned(s), Some(0))),
            };
        }
        let on = self.cache.sync(env.obj_cache());
        if let Some(g) = on {
            let hit = if write {
                self.cache.take(head).map(PreState::Shared)
            } else {
                self.cache.get_shared(head).map(PreState::Shared)
            };
            if let Some(s) = hit {
                self.c.obj_hits += 1;
                #[cfg(debug_assertions)]
                verify_hit(env, spg, head, &s);
                return Ok((s, Some(g)));
            }
        }
        let s = load_state(env, spg, head)?;
        self.c.obj_misses += u64::from(on.is_some());
        if let Some(g) = on
            && !write
        {
            self.cache.put(head.clone(), std::sync::Arc::new(s.clone()));
            return Ok((PreState::Owned(s), Some(g)));
        }
        Ok((PreState::Owned(s), Some(on.unwrap_or(0))))
    }

    /// `head` became idle (nothing in flight, nobody waiting): its post-write state goes into the object-state cache
    /// while the PG is still at the generation the state started from.
    fn idle<E: Env>(&mut self, env: &E, head: Hobject, e: ObjEntry) {
        match e.state {
            Some(s) if e.gen_ != 0 && self.cache.sync(env.obj_cache()) == Some(e.gen_) => {
                self.cache.put(head, std::sync::Arc::new(s))
            }
            _ => self.cache.remove(&head),
        }
    }

    /// Run the ops queued on `head` that may run now; an object left with nothing in flight and nobody waiting leaves
    /// the table. `released`: a write of the object finished (counted here: one lookup less than counting it apart).
    fn drain_obj<E: Env>(&mut self, env: &mut E, head: &Hobject, released: bool) {
        let mut released = released;
        // does the table entry qualify to leave, as the last pass of the loop saw it (`None`: not known, look again)
        let idle: Option<bool> = loop {
            let Some(e) = self.objs.get_mut(head) else {
                return;
            };
            if std::mem::take(&mut released) {
                e.inflight = e.inflight.saturating_sub(1);
            }
            let Some(front) = e.waiters.front() else {
                break Some(e.is_idle());
            };
            // one classification for the object's ordering decision and for the run itself (`None`: an error reply)
            self.c.classify_calls += 1;
            let info = classify(&front.op, &self.classes).ok();
            let writes = info.as_ref().is_some_and(|i| i.may_write);
            if e.held_against(front.origin(), writes) {
                break Some(false);
            }
            // an op of the object drained before was parked (degraded write, missing, repair): the rest queue behind
            // it there, never overtake it (a parked write and the ordered read after it). Pure reads pass a write-only
            // gate (`Parked::write_gate`): they stay here and wait only for the writes in flight.
            if let Some(write_gate) = {
                self.c.parked_probes += 1;
                parked::first(
                    &self.parked_obj,
                    &self.parked_retry,
                    self.park_current,
                    head,
                )
            } && !(write_gate && pure_read(&front.op))
            {
                let (stay, park): (VecDeque<ClientReq>, VecDeque<ClientReq>) = e
                    .waiters
                    .drain(..)
                    .partition(|w| write_gate && pure_read(&w.op));
                self.c.parked_obj += park.len() as u64;
                // field-wise (the object entry `e` stays borrowed); every waiter here is an op of `head`
                self.park_ready |= !park.is_empty();
                self.parked_obj.extend(park.into_iter().map(|req| Parked {
                    req,
                    write_gate: false,
                }));
                e.waiters = stay;
                if e.waiters.is_empty() {
                    break Some(e.is_idle());
                }
                continue; // a pure read is in front now
            }
            // reads wait for the writes in flight; everything waits while the state is unknown (a write failed)
            if (!writes || e.state.is_none() || front.origin().committed_only()) && e.inflight > 0 {
                break Some(false);
            }
            let Some(r) = e.waiters.pop_front() else {
                break None;
            };
            // a PG op waiting for this object's writes (`LINK_FIND`): it runs as a PG op (and may wait for another
            // object of its hash)
            if info.as_ref().is_some_and(|i| i.pg_op) {
                self.process(env, r, head.clone());
                continue;
            }
            // EC: a read that queued here was warmed before the writes ahead of it ran (they dropped the decoded
            // cache): warm it again at the gate, the object's later ops stay behind it
            if env.ec_pool()
                && (!writes
                    || r.op
                        .ops
                        .iter()
                        .any(|o| Self::ec_omap_read(o.op) || o.op == code::LINK_CONVERT))
                && self.cold_gated(env, &r, head)
            {
                self.regate(r);
                break None;
            }
            self.execute_req(env, r, head.clone(), info);
        };
        if idle.unwrap_or_else(|| self.objs.get(head).is_some_and(ObjEntry::is_idle)) {
            let Some((k, e)) = self.objs.remove_entry(head) else {
                return;
            };
            self.idle(env, k, e);
        }
    }

    /// Note the arrival of an op that waits (gated, or a dup of an in-flight write); an op keeps its first stamp.
    fn stamp(&mut self, r: &ClientReq) {
        if self.stamps.len() > 2 * self.gate.len() + 256 {
            let live: std::collections::HashSet<(u64, u64)> = self
                .gate
                .iter()
                .chain(self.inflight.values().flat_map(|i| i.dups.iter()))
                .map(|g| (g.conn, g.tid))
                .collect();
            self.stamps.retain(|k, _| live.contains(k));
        }
        self.arrival += 1;
        self.stamps.entry((r.conn, r.tid)).or_insert(self.arrival);
    }

    /// Park `req` on its object until the PG retries (recovery, scrub, repair progress); see [`Parked::write_gate`].
    /// The parked set is bounded (`MAX_PARKED`): beyond it the head gets an object-level BLOCK and the op is dropped,
    /// so a client cannot make the OSD retain an unbounded number of messages with payload (client-ops 16.6).
    fn park(&mut self, req: ClientReq, write_gate: bool) {
        if (self.parked_obj.len() + self.parked_retry.len()) >= MAX_PARKED
            && let Some(conn) = req.session()
        {
            let head = head_of(&req.op);
            self.c.backoffs += 1;
            if self
                .backoffs
                .block_obj(self.spg, self.last_epoch, conn, &head, &mut self.out)
            {
                self.c.backoff_block_sent += 1;
            }
            self.note_dropped_reason(&req, DropReason::BackoffBlock);
            return;
        }
        self.park_push(Parked { req, write_gate });
    }

    /// Append a parked op; the first op of a head decides the `write_gate` later arrivals of the object see.
    fn park_push(&mut self, p: Parked) {
        if let Some((id, key)) = self.park_current
            && key == (p.req.conn, p.req.tid)
        {
            self.parked_obj.insert(id, p);
        } else {
            self.park_ready = true;
            self.parked_obj.push(p);
        }
    }

    /// Put an op that already left the gate back at its front (a refused non-blocking run, a PG that stopped being
    /// active) and keep the object's later ops behind it: its per-object waiters would otherwise run next (drain loop)
    /// and overtake it (ADR 0043 am. 1, per-object order).
    fn regate(&mut self, req: ClientReq) {
        let head = head_of(&req.op);
        if self.gate.push_front(req) {
            self.note_gate_insert(0);
        }
        let waiters = self
            .objs
            .get_mut(&head)
            .map(|e| std::mem::take(&mut e.waiters))
            .unwrap_or_default();
        let mut at = 1;
        for w in waiters {
            if self.gate.insert(at, w) {
                self.note_gate_insert(at);
                at += 1;
            }
        }
        self.gate_cap = self.gate_cap.max(self.gate.len());
    }

    /// Preserve the next unvisited op when a callback inserts before a pending sweep.
    fn note_gate_insert(&mut self, pos: usize) {
        if let Some(from) = &mut self.retry_from
            && pos <= *from
        {
            // Keep the same next unvisited request. Rebuilding the prefix on
            // every inserted follower would starve unrelated requests beyond it.
            if self.ahead_ok {
                let slot = self.gate.slot_at(pos);
                self.ahead.add(slot.ak, !self.waits.contains(&slot.key));
                *from += 1;
            } else {
                *from = 0;
            }
            self.retry_wrap = true;
        }
    }

    // ------------------------------------------------------------------ effects (watch / notify)

    fn apply_effects<E: Env>(
        &mut self,
        env: &E,
        req: &ClientReq,
        head: &Hobject,
        oi: Option<&ObjectInfo>,
        effects: Vec<Effect>,
        rops: &mut [OsdOp],
    ) -> Vec<u64> {
        let now = env.mono();
        let mut ids = Vec::new();
        for e in effects {
            match e {
                Effect::WatchConnect {
                    key,
                    timeout,
                    will_ping,
                    addr,
                } => self.watch.connect(
                    head,
                    key,
                    env.conn_open(req.conn).then_some(req.conn),
                    addr,
                    timeout,
                    will_ping,
                    now,
                    &mut self.out,
                ),
                Effect::WatchPing { key } => self.watch.ping(head, &key, now),
                Effect::WatchRemove { key } => self.watch.remove(head, &key, false, &mut self.out),
                Effect::WatchRemoveAll => self.watch.remove_all(head, &mut self.out),
                Effect::Notify {
                    op_index,
                    cookie,
                    timeout,
                    payload,
                } => {
                    let (watchers, ver): (Vec<WatchKey>, u64) = oi.map_or((Vec::new(), 0), |o| {
                        (o.watchers.keys().copied().collect(), o.user_version)
                    });
                    let id = self.watch.notify(
                        env.epoch(),
                        head,
                        &watchers,
                        req.conn,
                        req.who.num as u64,
                        cookie,
                        payload,
                        timeout,
                        ver,
                        now,
                        &mut self.out,
                    );
                    if let Some(o) = rops.get_mut(op_index) {
                        o.outdata = id.to_le_bytes().to_vec().into();
                    }
                    ids.push(id);
                }
                Effect::NotifyAck {
                    notify_id,
                    cookie,
                    reply,
                    legacy,
                } => self.watch.ack(
                    head,
                    req.who,
                    notify_id,
                    cookie,
                    legacy,
                    reply,
                    &mut self.out,
                ),
                Effect::DedupRecordDel {
                    key,
                    incarnation,
                    answer,
                } => {
                    if !env.dedup_record_del(&key, incarnation)
                        && let Some(o) = answer.and_then(|i| rops.get_mut(i))
                    {
                        o.outdata = crate::link::resolve_answer(-errno::EAGAIN);
                    }
                }
            }
        }
        ids
    }

    // ------------------------------------------------------------------ timers / events

    pub fn next_deadline(&self) -> Option<Mono> {
        let w = self.watch.next_deadline();
        let t = (self.trim.wake_at != 0).then_some(self.trim.wake_at);
        let c = self.copies.values().map(|c| c.deadline).min();
        let q = (self.copy_wake != 0).then_some(self.copy_wake);
        let l = (self.link_wake != 0).then_some(self.link_wake);
        let d = self.dedups.values().filter_map(Self::dedup_deadline).min();
        [w, t, c, q, l, d].into_iter().flatten().min()
    }

    /// Run watch/notify timers: expired watchers are removed through a PG write (oi update), expired notifies
    /// complete with ETIMEDOUT.
    pub fn tick<E: Env>(&mut self, env: &mut E, now: Mono) {
        let dead = self.watch.tick(now, &mut self.out);
        for (h, k) in dead {
            self.drop_watcher(env, h, k);
        }
        if self.trim.wake_at != 0 && now >= self.trim.wake_at {
            self.trim.wake_at = 0;
            self.trim_drive(env);
        }
        self.copy_expire(env, now);
        self.copy_retry_wait(env, now);
        self.link_retry_wait(env, now);
        self.dedup_retry_wait(env, now);
        self.copy_poll(env);
    }

    /// Osdmap changed: watchers whose address got blocklisted go away at once.
    pub fn check_blocklist<E: Env>(&mut self, env: &mut E) {
        // parked ops of blocklisted clients are refused now, not whenever they next get to run
        let mut dead: Vec<ClientReq> = Vec::new();
        let mut keep: VecDeque<ClientReq> = VecDeque::new();
        // pg ops (listings) are not fenced (classic order, see precheck)
        let fenced = |r: &ClientReq| {
            env.blocklisted(&r.addr) && !classify(&r.op, &self.classes).is_ok_and(|i| i.pg_op)
        };
        let mut removed_before_cursor = 0;
        for (index, r) in self.gate.take().into_iter().enumerate() {
            if fenced(&r) {
                if let Some((_, anchor)) = &mut self.park_move
                    && *anchor == Some((r.conn, r.tid))
                {
                    // Keep the insertion boundary at this point in the filtered
                    // gate. A later same-object entry may be a newer arrival;
                    // anchoring at the object's tail would let it overtake the
                    // followers still parked. None means no earlier survivor.
                    *anchor = keep.back().map(|r| (r.conn, r.tid));
                }
                removed_before_cursor +=
                    usize::from(self.retry_from.is_some_and(|from| index < from));
                dead.push(r)
            } else {
                keep.push_back(r)
            }
        }
        self.gate.replace(keep);
        // a refused op may have been what an op of its object waited for: probe those again
        self.waits.drop_token(ORDER_TOK);
        if removed_before_cursor > 0
            && let Some(from) = &mut self.retry_from
        {
            // the ordering set of a pending sweep no longer matches (an op before its cursor left): restart it
            *from = 0;
            self.ahead_ok = false;
        }
        for q in [&mut self.parked_obj, &mut self.parked_retry] {
            let mut old = std::mem::take(q);
            q.next = old.next;
            while let Some((id, p)) = old.pop_front() {
                if fenced(&p.req) {
                    dead.push(p.req);
                } else {
                    q.insert(id, p);
                }
            }
        }
        let slot_freed = self
            .probe_slot
            .is_some_and(|k| dead.iter().any(|r| (r.conn, r.tid) == k));
        for r in dead {
            self.scan_drop(env, &(r.conn, r.tid));
            self.waits.remove(&(r.conn, r.tid));
            self.copy_done_drop(&(r.conn, r.tid));
            self.reply_err(env, &r, -errno::EBLOCKLISTED);
        }
        if slot_freed {
            self.probe_slot = None;
            self.slot_released(env);
        }
        let dead = self.watch.matching(|a| env.blocklisted(a));
        for (h, k) in dead {
            self.drop_watcher(env, h, k);
        }
    }

    fn drop_watcher<E: Env>(&mut self, env: &mut E, head: Hobject, key: WatchKey) {
        self.watch.remove(&head, &key, true, &mut self.out);
        self.internal_tid += 1;
        let mut op = MOSDOp {
            pgid: env.spg(),
            hash: head.hash,
            osdmap_epoch: env.epoch(),
            // an OSD-internal maintenance write: passes a full pool like classic's watch-timeout update
            flags: mflag::WRITE | mflag::ONDISK | mflag::FULL_FORCE,
            oid: head.oid.clone(),
            ops: vec![OsdOp::watch_op(key.0, opwire::consts::watch_op::UNWATCH, 0)],
            ..Default::default()
        };
        op.oloc.pool = head.pool;
        op.oloc.nspace = head.nspace.clone();
        op.oloc.key = head.key.clone();
        let req = ClientReq::internal(INTERNAL_CONN, (1 << 63) | self.internal_tid, key.1, op);
        self.on_op(env, req);
    }

    /// A connection closed. Returns whether a timer or the parked state of this engine changed (the caller refreshes
    /// its deadline index and parked sets). The residency leases of its refused ops go to `release`
    /// (`PgStoreOps::lease_release`) and their read sessions to `session` (`ObjView::ov_read_session_release`): the ops
    /// keep their place and run (no reply reaches the client, which resends), they lease again at their next refusal,
    /// behind the leases of live clients.
    pub fn conn_closed(
        &mut self,
        conn: u64,
        now: Mono,
        release: impl FnMut(u64),
        session: impl FnMut((u64, u64)),
    ) -> bool {
        self.scan.release_conn(conn, release, session);
        let backoffs = self.backoffs.conn_closed(conn);
        self.watch.conn_closed(conn, now) | backoffs
    }

    /// MOSDBackoff ACK_BLOCK from a client (any PG state, s6.2).
    pub fn on_backoff_ack(&mut self, conn: u64, m: &MOSDBackoff) {
        if m.op == opwire::consts::backoff::ACK_BLOCK {
            if self.backoffs.ack(conn, m.id, &m.begin) {
                self.c.backoff_ack_rcvd += 1;
            } else {
                // the client acks a BLOCK this engine incarnation does not hold (an ended interval, a re-created PG):
                // harmless, but a rising count with live records is a bookkeeping slip
                self.c.backoff_ack_unknown += 1;
            }
        }
    }

    // ------------------------------------------------------------------ replies

    /// The inbox of the runs of `o` ([`Origin::run`]).
    fn inbox(&mut self, o: Origin) -> Option<&mut RunInbox> {
        match o {
            Origin::Copy => Some(&mut self.copy_in),
            Origin::DedupRun => Some(&mut self.dedup_in),
            Origin::LinkRun => Some(&mut self.link_in),
            Origin::Client | Origin::LinkCall | Origin::Verify => None,
        }
    }

    /// Queue a reply to the request, routing engine runs to their inbox.
    fn push_reply(&mut self, req: &ClientReq, mut reply: Box<MOSDOpReply>) {
        // spec 2.4: results ride only on replies to requests that carried descriptors, and with no OOB executor every
        // requested op was served inline (spec 3.3 rule 5, spec 3.4 error path). Requests without descriptors: no tail.
        reply.attach_declined_results(&req.op);
        if let Some(i) = self.inbox(req.origin()) {
            i.got.push((req.tid, reply));
        } else if req.conn != INTERNAL_CONN {
            // the counter class comes from the request's op codes (spec ops-observability.md 2d), also when the reply
            // is an error: the accounting decides on the reply result
            let class = opwire::OpClass::of(&req.op.ops, &|c, m| clsx::flags(c, m).ok());
            self.out.push(Out::Reply {
                conn: req.conn,
                tid: req.tid,
                placement_read: req.placement_read,
                class,
                reply,
            });
        }
    }

    fn reply_plain<E: Env>(&mut self, env: &E, req: &ClientReq, result: i32) {
        let mut rep = MOSDOpReply::for_request(&req.op, env.epoch());
        rep.result = result;
        self.push_reply(req, Box::new(rep));
    }

    /// Error reply that counts as a failed op.
    fn reply_err<E: Env>(&mut self, env: &E, req: &ClientReq, result: i32) {
        self.c.errors += 1;
        self.reply_plain(env, req, result);
    }

    /// ENOENT guard reply (client-ops 5.4 #24 + s15): flags echoed unchanged, all versions zero, rvals 0.
    fn reply_enoent_guard<E: Env>(&mut self, env: &E, req: &ClientReq) {
        let mut rep = MOSDOpReply::for_request(&req.op, env.epoch());
        rep.result = -errno::ENOENT;
        rep.flags = u64::from(req.op.flags);
        self.push_reply(req, Box::new(rep));
    }

    fn reply_dup<E: Env>(
        &mut self,
        env: &E,
        req: &ClientReq,
        reqid: &OsdReqId,
        ver: Eversion,
        uv: u64,
        rc: i32,
    ) {
        let mut rep = MOSDOpReply::for_request(&req.op, env.epoch());
        rep.result = rc;
        rep.set_versions(ver, uv);
        // replay (G24): the original per-op rvals and outdata come from the log whenever it has them (RETURNVEC
        // writes and every failed write), whatever the resend's flags say (classic `reply_op_error` + set_op_returns)
        {
            let opr = env.dup_op_returns(reqid);
            if !opr.is_empty() && opr.len() == rep.ops.len() {
                for (r, o) in rep.ops.iter_mut().zip(opr) {
                    r.rval = o.rval;
                    r.outdata = o.outdata.into();
                }
            }
        }
        self.push_reply(req, Box::new(rep));
    }
}

/// A link fetch of a master (engine/linkserve.rs `link_read`): an `osd.N` read of an object with a master name that
/// starts with `GETXATTR dedup_inc` and has only STAT / READ after it.
fn is_link_fetch(req: &ClientReq, head: &Hobject) -> bool {
    req.who.ty == denc::types::EntityName::OSD
        && head.nspace.is_empty()
        && opwire::dedup_link::is_master_name(&head.oid)
        && req.op.ops.first().is_some_and(|o| {
            o.op == code::GETXATTR
                && o.xattr_name_value()
                    .is_ok_and(|(n, _)| n == opwire::dedup_link::ATTR_INC)
        })
        && req.op.ops[1..]
            .iter()
            .all(|o| matches!(o.op, code::STAT | code::READ))
}

/// Copy rval/outdata of executed ops into the reply echo (pg ops).
fn fill_ops(rep: &mut MOSDOpReply, ops: &mut [OsdOp]) {
    for (r, o) in rep.ops.iter_mut().zip(ops.iter_mut()) {
        r.rval = o.rval;
        (
            r.outdata,
            r.outdata_crc,
            r.outdata_more,
            r.outdata_block_crcs,
        ) = o.take_outdata();
    }
}

// ---------------------------------------------------------------------------------------------------- snap trimmer

/// Why a step was not submitted.
enum StepFail {
    /// Inconsistent snap metadata: SNAPTRIM_ERROR.
    Fatal(String),
    /// PG-wide (not active) or store-wide (pages loading): every clone waits, try again later (the reason, reported
    /// once per wait).
    Later(String),
    /// This clone waits for its own object (a degraded peer, or a failed write of its head still in flight), the other
    /// clones of the snap are independent (the reason, reported once per wait).
    Blocked(String),
    /// The stale mapper entry was dropped: nothing to do for this clone.
    Skipped,
    /// The core's QoS budget has no room for this step now (the cost was not charged): the run retries at the given
    /// time (`None` = in the next loop iteration). Steps already in flight finish first.
    Hold(Option<Mono>),
}

impl Engine {
    /// The PG says the trimmer may run (or continue). Idempotent.
    pub fn trim_kick<E: Env>(&mut self, env: &mut E) {
        self.last_epoch = env.epoch();
        self.trim_drive(env);
    }

    /// A blocked run's event happened: resume it (a no-op when no run waits). The waits and the events that end
    /// them: PG not active -> activation, a degraded clone -> recovery progress (both reach the trimmer as the PG's kick
    /// and [`Self::retry`]); store pages loading -> the store wake ([`Self::retry_woken`]); writes of a clone's head in
    /// flight -> their drain ([`Self::on_write_done`]).
    fn trim_wake<E: Env>(&mut self, env: &mut E) {
        if self.trim.waiting {
            self.trim_drive(env);
        }
    }

    /// A step's repop finished (`result != 0`: aborted by an interval change, or failed by the backend). Its slot is free
    /// again: the pipeline refills it at once — behind `osd_snap_trim_sleep`, the pacing between a commit and its refill
    /// ([`Self::trim_drive`] holds the refill until then) — without waiting for the other steps. With the run's last
    /// step finished the snap completes (nothing mapped is left) or the run ends with its error / abort.
    fn trim_step_done<E: Env>(&mut self, env: &mut E, step: TrimStep, result: i32) {
        let head = step.head;
        if result == 0 {
            // committed on every replica: the trim counters of the osd perf dump count work that happened
            self.c.trim_committed += 1;
            self.c.trim_clones_removed += u64::from(step.clone_deleted);
        }
        if result != 0 {
            // the head state the step projected never happened: reload once nothing is in flight (a failed client
            // write does the same)
            if let Some(e) = self.objs.get_mut(&head) {
                e.state = None;
            }
            self.trim.aborted = true;
        }
        self.drain_obj(env, &head, true);
        if self.trim.error || self.trim.aborted {
            if !self.trims.is_empty() {
                return; // the rest of the run finishes first
            }
            let error = self.trim.error;
            self.trim_run_reset(env);
            env.trim_stop(error);
            return;
        }
        let sleep = env.trim_cfg().sleep_ns;
        if sleep > 0 {
            self.trim.wake_at = env.mono() + sleep;
        }
        self.trim_drive(env);
    }

    /// Drive the trim pipeline (adr 0037 am. 5): keep up to `osd_pg_max_concurrent_snap_trims` steps of the run's snap
    /// in flight, one logged repop per clone, and refill a slot as soon as its step commits ([`Self::trim_step_done`]
    /// calls this again). This loop is the ONE place that decides the next refill; there is no round barrier, so the
    /// depth never drops to 0 between rounds. The gates (`trim_poll`: active+clean, no scrub, no NOSNAPTRIM), the QoS
    /// charge ([`Self::trim_one`]) and the pacing sleep apply per refill.
    ///
    /// The run's residency lease (adr 0756 am. 10) lives as long as the run keeps a work item: it is opened at the first
    /// refused state read ([`Self::trim_one`]), used by every re-run and released where the run ends or is cancelled —
    /// [`peering::TrimPoll::No`] (nothing left to trim), the error / abort reset ([`Self::trim_run_reset`]), the interval
    /// change and the PG teardown (`Engine::reset` / `Engine::teardown`), the stale-entry yield below, and a pass
    /// answered without a refusal. [`peering::TrimPoll::Wait`] is not an end: the PG left `Trimming` and requested the
    /// trim slot again, so the run waits for the grant's kick with its lease held.
    fn trim_drive<E: Env>(&mut self, env: &mut E) {
        // driven now (an event or one of the run's own timers): a wait recorded before is over
        self.trim.waiting = false;
        if self.trim.error || self.trim.aborted {
            return; // no refill: the in-flight steps finish, then trim_step_done ends the run
        }
        if self.trim.wake_at != 0 {
            if env.mono() < self.trim.wake_at {
                return;
            }
            self.trim.wake_at = 0;
        }
        // Pre-slot batch (spec snaptrim 7.3, adr 0037 am. 3): between runs (nothing in flight) one mapper seek purges
        // every queued snap with no clone in this PG before the run asks for a slot, so an empty snap costs neither a
        // slot cycle nor a QoS charge. The PG answers `Go` when there is nothing to purge (or it is mid-run).
        if self.trims.is_empty() {
            match env.trim_seek() {
                peering::TrimSeek::Go { purged } => self.c.trim_purged_empty += purged,
                // a refused store read (form R): the run keeps its work item and continues after the store wake
                peering::TrimSeek::Later => {
                    if !self.trim.blocked_noted {
                        self.trim.blocked_noted = true;
                        let spg = env.spg();
                        env.trim_note(format!(
                            "pg {spg}: snap trim pre-slot seek waits for a store load"
                        ));
                    }
                    env.trim_stop(false);
                    self.trim.waiting = true;
                    return;
                }
                // an unreadable mapper: SNAPTRIM_ERROR, nothing purged (the PG noted it), no run before the next epoch
                peering::TrimSeek::Error => {
                    self.c.trim_errors += 1;
                    self.trim_run_reset(env);
                    env.trim_stop(true);
                    return;
                }
            }
        }
        for _ in 0..64 {
            let cfg = env.trim_cfg();
            let max = cfg.max_concurrent.max(1);
            if self.trims.len() >= max {
                return; // every slot is busy: a commit refills
            }
            let snap = match env.trim_poll(!self.trims.is_empty()) {
                peering::TrimPoll::Go(s) => s,
                // a slot was requested (the stop of a pass that started nothing left `Trimming`): the run waits for the
                // grant's kick and keeps the lease of its refused state reads — released here, the evicted pages make
                // the granted run start cold and the trimmer never gets a load further. A wait without a lease is
                // unaffected.
                peering::TrimPoll::Wait => {
                    self.trim.waiting = true;
                    return;
                }
                // nothing left to trim now: the run is over, its wait (and lease) go with it
                peering::TrimPoll::No => {
                    self.trim_lease_release(env);
                    return;
                }
            };
            // An in-flight clone stays in the mapper until its txn commits, so a read lists it again: ask for the full
            // depth (at most `in_flight` of the entries are filtered out, so one refill per free slot survives) and drop
            // the in-flight clones. Clones of the snap are independent (one clone per head), so they fill the slots.
            let clones = match env.snap_mapper_next(snap, max) {
                // the mapper listing is resident (the PG side releases its own lease, `Pg::trim_read`); the run's
                // state-read lease stays for its steps
                Ok(c) => c,
                // a store load the mapper read needs (adr 0756 step 9): the run keeps its work item (`trim.waiting`)
                // and runs again after the store wake (`retry_woken`), like a refused step
                Err(peering::StoreReadError::Later) => {
                    if !self.trim.blocked_noted {
                        self.trim.blocked_noted = true;
                        let spg = env.spg();
                        env.trim_note(format!(
                            "pg {spg}: snap trim of snap {snap:#x} waits for a store load"
                        ));
                    }
                    self.trim_wait(env);
                    return;
                }
                Err(e) => {
                    self.c.trim_errors += 1;
                    env.trim_note(format!(
                        "snap trim of snap {snap:#x}: mapper unreadable ({e:?}), not marked purged"
                    ));
                    // the steps in flight drain first: they keep the Trim slot and the error state until then
                    self.trim.error = true;
                    if self.trims.is_empty() {
                        self.trim_run_reset(env);
                        env.trim_stop(true);
                    }
                    return;
                }
            };
            let free: Vec<&Hobject> = clones.iter().filter(|c| !self.trim_in_flight(c)).collect();
            if free.is_empty() {
                if !self.trims.is_empty() {
                    // only the in-flight clones are left: their commits decide, never a poll or a timer
                    return;
                }
                // nothing mapped for the snap and nothing in flight: it is purged, the run goes on with the next snap
                env.trim_snap_done(snap);
                continue;
            }
            let queue = env.removed_snaps().union();
            let (mut submitted, mut skipped, mut blocked) = (0usize, 0usize, 0usize);
            for c in free {
                if self.trims.len() >= max {
                    break;
                }
                match self.trim_one(env, snap, c, &queue) {
                    Ok(()) => submitted += 1,
                    Err(StepFail::Skipped) => skipped += 1,
                    // this clone waits for its own object: the later clones of the snap are independent, try them
                    Err(StepFail::Blocked(why)) => {
                        blocked += 1;
                        if !self.trim.blocked_noted {
                            self.trim.blocked_noted = true;
                            env.trim_note(why);
                        }
                    }
                    Err(StepFail::Later(why)) => {
                        if !self.trim.blocked_noted {
                            self.trim.blocked_noted = true;
                            env.trim_note(why);
                        }
                        break;
                    }
                    // the core's QoS budget is spent for now: the step was not charged and not submitted, the run
                    // retries at the admission's time (or in the next loop iteration); steps already in flight
                    // finish first (their commits drive the run on)
                    Err(StepFail::Hold(at)) => {
                        self.trim.wake_at = at.unwrap_or_else(|| env.mono() + 1);
                        return;
                    }
                    Err(StepFail::Fatal(m)) => {
                        self.c.trim_errors += 1;
                        env.trim_note(m);
                        self.trim.error = true;
                        break;
                    }
                }
            }
            if self.trim.error {
                if self.trims.is_empty() {
                    self.trim_run_reset(env);
                    env.trim_stop(true);
                }
                return;
            }
            if submitted > 0 {
                // the submitted steps go on; the other free slots refill as they commit. A clone after them may have
                // been refused (`Later`) and waits under the lease this pass opened for it, so nothing is released here.
                return;
            }
            if skipped == 0 || blocked > 0 {
                // nothing started: the PG is not active, the store's pages load, or a clone's own object is blocked
                // (degraded, writes of its head in flight; reported above once per wait). Each wait ends on the event
                // that causes it, never on a timer: activation / recovery progress (the PG kicks the trimmer, `retry`),
                // the store load the refused step waited for (`retry_woken`), the head's drain (`on_write_done`). The
                // wait keeps the lease of a refused step (`StepFail::Later`); a wait for a non-store event has none.
                self.trim_wait(env);
                return;
            }
        }
        // a pathological run of stale entries: yield, continue at the next tick
        self.trim_lease_release(env);
        self.trim.wake_at = env.mono() + 1_000_000;
    }

    /// The run cannot refill now (a store load it needs, or a clone's own object): record the wait so the store wake, the
    /// recovery progress or the drain of the in-flight steps drives it again. A step in flight keeps the PG's Trim slot
    /// and its Trimming state: [`crate::Env::trim_stop`] would release the OSD-wide slot (`osd_max_trimming_pgs`) and a
    /// second PG would start its own depth next to the steps still in flight. Only a run with nothing in flight leaves
    /// Trimming.
    fn trim_wait<E: Env>(&mut self, env: &mut E) {
        self.trim.waiting = true;
        if self.trims.is_empty() {
            env.trim_stop(false);
        }
    }

    /// Is `clone` the clone of a trim step in flight? The mapper keeps listing it until its txn commits, so a refill
    /// filters it out: a second step for it would revert the head state the first one projected.
    fn trim_in_flight(&self, clone: &Hobject) -> bool {
        self.trims.values().any(|s| s.clone == *clone)
    }

    /// Open the residency lease of the run's refused state reads (adr 0756 am. 10) at its first refusal: the
    /// re-runs find the head and clone state their refused run loaded still resident, so each wake gets further.
    fn trim_lease_open<E: Env>(&mut self, env: &mut E) {
        if self.trim.lease == 0 {
            self.trim.lease = env.lease_open();
        }
    }

    /// Release the run's lease: a run answered without a refusal (it consumed what the lease held) or the run
    /// ended or was abandoned. Never inside a run's `lease_use` bracket.
    ///
    /// The run's work item outlives the passes it takes to trim a snap, so the release points are the ones where the
    /// item is gone or abandoned: [`peering::TrimPoll::No`] (nothing left to trim), a stale-entry yield, the error /
    /// abort reset ([`Self::trim_run_reset`]), and the interval change / PG teardown (`Engine::reset`,
    /// `Engine::teardown`). A [`peering::TrimPoll::Wait`] is none of them: the PG requested the trim slot again and
    /// kicks the run when it grants it, and that next pass needs the state this lease pins.
    fn trim_lease_release<E: Env>(&mut self, env: &mut E) {
        let lease = std::mem::take(&mut self.trim.lease);
        if lease != 0 {
            env.lease_release(lease);
        }
    }

    /// End the trim run: its wait and its residency lease go with it.
    fn trim_run_reset<E: Env>(&mut self, env: &mut E) {
        self.trim_lease_release(env);
        self.trim = TrimRun::default();
    }

    fn trim_one<E: Env>(
        &mut self,
        env: &mut E,
        snap: u64,
        clone: &Hobject,
        queue: &peering::snaps::Ivs,
    ) -> Result<(), StepFail> {
        let spg = env.spg();
        let mut head = clone.clone();
        head.snap = SnapId::NOSNAP;
        let what = |m: &str| {
            format!(
                "pg {spg}: snap trim of {}: {m}, repair needed",
                obj_name(clone)
            )
        };
        let cached = match self.objs.get(&head) {
            Some(ObjEntry { state: Some(s), .. }) => Some(s.clone()),
            // a failed write dropped the projected state while later writes of the head are in flight: the store does
            // not hold them yet, a step planned from it would revert their object info and SnapSet. Wait for the drain
            // (the read gate's rule); the next pass loads the state again.
            Some(e) if e.inflight > 0 => {
                return Err(StepFail::Blocked(format!(
                    "pg {spg}: snap trim of {} waits: writes of the head in flight after a failed write",
                    obj_name(clone)
                )));
            }
            _ => None,
        };
        // non-blocking like every executor read (adr 0756 step 6): refused, the run waits for the store load like a
        // refused submit (`trim.waiting`, resumed by `retry_woken`). The run's residency lease (adr 0756 am. 10)
        // pins the head and clone state its refused run loaded: the first refusal opens it, a run answered without one
        // releases it, so under cache churn each wake still gets a load further instead of reloading from the start.
        let lease = self.trim.lease;
        if lease != 0 {
            env.lease_use(lease, false);
        }
        env.ov_nb_begin();
        let st = cached.map_or_else(|| load_state(env, spg, &head), Ok);
        let coi = crate::exec::load_oi(env, spg, clone);
        env.ov_nb_end();
        let blocked = env.ov_take_blocked();
        if lease != 0 {
            env.lease_use(0, false);
        }
        if blocked {
            self.trim_lease_open(env);
            return Err(StepFail::Later(format!(
                "pg {spg}: snap trim of {} waits for a store load",
                obj_name(clone)
            )));
        }
        self.trim_lease_release(env);
        let st = st.map_err(|e| StepFail::Fatal(what(&format!("head unreadable (errno {e})"))))?;
        let coi =
            coi.map_err(|e| StepFail::Fatal(what(&format!("clone unreadable (errno {e})"))))?;
        let Some(coi) = coi else {
            if !st.ss.clones.contains(&clone.snap) {
                // stale mapping: the object and its SnapSet entry are gone; drop it (spec 11)
                env.trim_unmap(clone);
                return Err(StepFail::Skipped);
            }
            return Err(StepFail::Fatal(what("clone object missing")));
        };
        let Some(hoi) = st.oi.as_ref() else {
            return Err(StepFail::Fatal(what("head object missing")));
        };
        let step = crate::trim::plan_step(&crate::trim::StepIn {
            head: &head,
            clone,
            snap,
            queue,
            head_oi: hoi,
            ss: &st.ss,
            clone_oi: &coi,
            now: env.wall(),
            v: env.next_version(),
        })
        .map_err(|e| StepFail::Fatal(what(e.text())))?;
        let (txn, txn_refs, _) = crate::exec::encode_txn(spg, &step.txn, &[], false)
            .map_err(|_| StepFail::Fatal(what("transaction encode failed")))?;
        let wr = WriteReq {
            reqid: OsdReqId::default(),
            entries: step.entries,
            txn_middle: bytes::Bytes::new(),
            txn_data: txn,
            txn_refs,
            stat: step.stat,
            ..Default::default()
        };
        // The step's own QoS cost (adr 0752 am. 6): charged here, with the step planned and about to be submitted —
        // an empty snap, a stale mapper entry and a step that fails planning cost nothing. Held, the run waits and
        // retries; nothing of this step was logged or sent.
        if let peering::qos::Admit::Wait(at) = env.trim_admit(crate::trim::step_cost(&wr)) {
            return Err(StepFail::Hold(at));
        }
        match env.submit_write(wr) {
            Ok(tid) => {
                self.c.trim_steps += 1;
                self.trim.blocked_noted = false;
                let e = self.objs.entry(head.clone()).or_default();
                e.inflight += 1;
                e.gen_ = 0; // a trimmed head is not cached (adr 0160 D5: coarse)
                e.state = Some(ObjState {
                    oi: step.head_oi,
                    ss: if step.head_deleted {
                        replwire::SnapSet::default()
                    } else {
                        step.ss
                    },
                    ss_stored: !step.head_deleted,
                    // a head with clones carries no link (clones are made only from promoted heads)
                    link: if step.head_deleted {
                        None
                    } else {
                        st.link.clone()
                    },
                });
                self.trims.insert(
                    tid,
                    TrimStep {
                        head,
                        clone: clone.clone(),
                        clone_deleted: step.clone_deleted,
                    },
                );
                env.trim_counted(i64::from(step.clone_deleted) + i64::from(step.head_deleted));
                Ok(())
            }
            Err(WriteErr::TooBig(e)) => Err(StepFail::Fatal(what(&format!(
                "trim transaction refused by the store (errno {e})"
            )))),
            Err(WriteErr::NotActive) => Err(StepFail::Later(format!(
                "pg {spg}: snap trim of {} waits: PG not active",
                obj_name(clone)
            ))),
            Err(WriteErr::Degraded(o)) => Err(StepFail::Blocked(format!(
                "pg {spg}: snap trim of {} waits: object {} degraded",
                obj_name(clone),
                obj_name(&o)
            ))),
            Err(WriteErr::Blocked) => Err(StepFail::Later(format!(
                "pg {spg}: snap trim of {} waits: store pages loading",
                obj_name(clone)
            ))),
        }
    }
}

fn obj_name(h: &Hobject) -> String {
    format!("{}:{:x}", String::from_utf8_lossy(&h.oid), h.snap.0)
}

/// The stall warning of a refused op ([`Engine::refusal`], `refusals` refusals since `since`): the PG, the client
/// request, the object it works on, its opcodes and what refused it last. Pure, so the text is asserted without
/// capturing stderr; the refusal path calls it once per complaint period.
fn refused_warning(req: &ClientReq, pg: SpgT, last: Refuse, refusals: u64) -> String {
    let ops = req
        .op
        .ops
        .iter()
        .map(|o| code::name(o.op).map_or_else(|| format!("op{:#06x}", o.op), str::to_string))
        .collect::<Vec<_>>()
        .join(", ");
    let oid = if req.op.oid.is_empty() {
        "-".to_string()
    } else {
        copy::oid_show(&req.op.oid)
    };
    format!(
        "WARNING TIMEOUT refused op runs exceeded {}s (pg {pg}, client {} tid {}, object {oid}, ops [{ops}], \
         last refusal: {}, refusals {refusals})",
        peering::REPOP_HELD_COMPLAINT_NS / 1_000_000_000,
        req.who,
        req.tid,
        last.cause(),
    )
}

/// Sound upper bound of the store's name key of an object: 46 fixed bytes plus 2 per byte (NUL-escaping) of the
/// namespace, the effective key (the oid when there is no locator) and the oid.
pub fn name_key_upper_bound(oid: &[u8], key: &[u8], nspace: &[u8]) -> usize {
    let eff = if key.is_empty() { oid.len() } else { key.len() };
    46 + 2 * (oid.len() + eff + nspace.len())
}

/// Request opcodes and unions, kept to rerun a message after refusal, repair or an aborted write. Execution may
/// rewrite ZERO to TRUNCATE when it reaches the working EOF; a later run must reevaluate the original ZERO range.
/// Up to four ops inline, no heap.
struct SavedOps {
    inline: [(u16, [u8; opwire::UNION_LEN]); 4],
    more: Vec<(u16, [u8; opwire::UNION_LEN])>,
}

impl SavedOps {
    fn new(ops: &[OsdOp]) -> Self {
        let mut inline = [(0, [0u8; opwire::UNION_LEN]); 4];
        for (d, o) in inline.iter_mut().zip(ops) {
            *d = (o.op, o.u);
        }
        SavedOps {
            inline,
            more: ops.iter().skip(4).map(|o| (o.op, o.u)).collect(),
        }
    }

    fn restore(&self, ops: &mut [OsdOp]) {
        for (i, o) in ops.iter_mut().enumerate() {
            (o.op, o.u) = if i < 4 {
                self.inline[i]
            } else {
                self.more[i - 4]
            };
        }
    }
}

/// Admission cost of a write for [`Env::write_room`] (adr 0021 am. 45): (expanded payload bytes, omap / xattr entries it sets or
/// removes). Random keys each dirty a leaf of their own (a 1024-key `omap-set-vals` of 330 KiB payload dirtied ~1000
/// pages, the payload estimate admitted 83): an underestimate admits a txn the store then refuses with NoSpace, which
/// is fatal for the PG.
pub(crate) fn admission_cost(ops: &[OsdOp]) -> (usize, usize) {
    ops.iter()
        .map(|o| {
            let entries = match o.op {
                code::OMAP_SET_VALS | code::OMAP_RM_KEYS | code::SETXATTRS => o
                    .indata
                    .get(..4)
                    .map_or(1, |b| u32::from_le_bytes(b.try_into().unwrap()) as usize),
                code::SETXATTR | code::RMXATTR | code::OMAP_SET_HEADER | code::OMAP_CLEAR => 1,
                _ => 0,
            };
            let bytes = if o.op == code::WRITESAME {
                // The wire carries only the pattern; the store must allocate the whole repeated extent.
                usize::try_from(o.write_same().length)
                    .unwrap_or(usize::MAX)
                    .max(o.indata.len())
            } else {
                o.indata.len()
            };
            (bytes, entries.min(o.indata.len()))
        })
        .fold((0usize, 0usize), |a, (b, e)| {
            (a.0.saturating_add(b), a.1.saturating_add(e))
        })
}

#[cfg(test)]
mod refused_warning_tests {
    use super::*;

    fn req(oid: &[u8], ops: Vec<OsdOp>) -> ClientReq {
        ClientReq {
            placement_read: None,
            caps: None,
            conn: 1,
            tid: 77,
            op: Box::new(MOSDOp {
                oid: oid.to_vec(),
                ops,
                ..Default::default()
            }),
            who: EntityName::client(4418),
            addr: EntityAddr::default(),
            peer_addr: EntityAddr::default(),
            features: 0,
        }
    }

    /// The refused-op timeout line names the request, its object, its opcodes and what refused it last, so the
    /// production line `refused op runs exceeded 30s` is diagnosed from the log alone.
    #[test]
    fn refused_warning_names_the_request_object_and_cause() {
        let pg = SpgT {
            pgid: denc::types::PgT::new(508, 0x1a),
            shard: denc::types::ShardId::NO_SHARD,
        };
        let w = req(
            b"rbd_data.abc",
            vec![
                OsdOp::alloc_hint_op(4 << 20, 4096, 0),
                OsdOp::write(0, vec![1; 8]),
            ],
        );
        assert_eq!(
            refused_warning(&w, pg, Refuse::State(gate_why::ADMISSION), 5),
            "WARNING TIMEOUT refused op runs exceeded 30s (pg 508.1a, client client.4418 tid 77, \
             object rbd_data.abc, ops [set-alloc-hint, write], last refusal: state read: shard has no \
             admission headroom, refusals 5)"
        );
        // a PG op has no object, the store's log/data pages are named, and a refused write names what the store's
        // write check refused for (or nothing, when the PG refused it before the check)
        let l = req(b"", vec![OsdOp::new(code::PGLS)]);
        assert_eq!(
            refused_warning(&l, pg, Refuse::Write(gate_why::STORE), 2),
            "WARNING TIMEOUT refused op runs exceeded 30s (pg 508.1a, client client.4418 tid 77, \
             object -, ops [pgls], last refusal: write refused: store blocked, refusals 2)"
        );
        assert_eq!(
            refused_warning(&l, pg, Refuse::Write(gate_why::CHECK_PARKED), 3),
            "WARNING TIMEOUT refused op runs exceeded 30s (pg 508.1a, client client.4418 tid 77, \
             object -, ops [pgls], last refusal: write refused: shard has parked txns, refusals 3)"
        );
        assert_eq!(
            refused_warning(&l, pg, Refuse::Write(gate_why::CHECK_PAGE), 4),
            "WARNING TIMEOUT refused op runs exceeded 30s (pg 508.1a, client client.4418 tid 77, \
             object -, ops [pgls], last refusal: write refused: cold metadata page, refusals 4)"
        );
        assert_eq!(
            refused_warning(&l, pg, Refuse::Run(gate_why::DATA), 1),
            "WARNING TIMEOUT refused op runs exceeded 30s (pg 508.1a, client client.4418 tid 77, \
             object -, ops [pgls], last refusal: op run: cold data block, refusals 1)"
        );
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    #[test]
    fn admission_cost_counts_omap_and_xattr_entries() {
        let m: BTreeMap<Vec<u8>, Vec<u8>> = (0..1024u32)
            .map(|i| (i.to_be_bytes().repeat(16), vec![7u8; 256]))
            .collect();
        let set = OsdOp::omap_set_vals(&m);
        let (b, e) = admission_cost(&[
            set.clone(),
            OsdOp::setxattr(b"_", b"v"),
            OsdOp::write(0, vec![1; 8192]),
        ]);
        assert_eq!(e, 1024 + 1);
        assert_eq!(
            b,
            set.indata.len() + OsdOp::setxattr(b"_", b"v").indata.len() + 8192
        );
        // a hostile count never exceeds the payload bytes
        let mut bad = OsdOp::omap_set_vals(&BTreeMap::new());
        let mut d = bad.indata.to_vec();
        d[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        bad.indata = d.into();
        assert!(admission_cost(&[bad]).1 <= 4);
    }
}

#[cfg(test)]
mod gate_order_tests {
    use super::*;

    fn rnd(s: &mut u64) -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }

    /// A random op of one of a few objects (a locator key and a namespace make distinct objects of one name): a pure
    /// read, a read-ordered read, a write or a PG op (no object).
    fn op(s: &mut u64, tid: u64) -> ClientReq {
        let kind = rnd(s) % 8;
        let (oid, key, nspace): (&[u8], &[u8], &[u8]) = match rnd(s) % 5 {
            0 => (b"a", b"", b""),
            1 => (b"a", b"a", b""), // a key equal to the oid is the empty key: same object as 0
            2 => (b"a", b"k", b""),
            3 => (b"a", b"", b"ns"),
            _ => (b"b", b"", b""),
        };
        let mut m = MOSDOp {
            hash: 0x1234_5678,
            oid: if kind == 7 { Vec::new() } else { oid.to_vec() },
            ops: vec![match kind {
                0..=3 => OsdOp::read(0, 8),
                4 => OsdOp::stat(),
                _ => OsdOp::write(0, vec![1; 8]),
            }],
            ..Default::default()
        };
        m.oloc.key = key.to_vec();
        m.oloc.nspace = nspace.to_vec();
        if kind == 3 {
            m.flags |= mflag::RWORDERED;
        }
        ClientReq {
            placement_read: None,
            caps: None,
            conn: 1,
            tid,
            op: Box::new(m),
            who: EntityName::client(1),
            addr: EntityAddr::default(),
            peer_addr: EntityAddr::default(),
            features: 0,
        }
    }

    /// Model test against the old rule (a linear `ordered` scan of the gate, used up to 64 gated ops): the object index
    /// answers "does a gated op order ahead of a new op" and "of the op at position p" exactly as the scan, under random
    /// insertions at both ends and in the middle and random removals, at any gate depth.
    #[test]
    fn object_index_orders_like_the_linear_scan() {
        for seed in 1..=200u64 {
            let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut g = Gate::default();
            let mut tid = 0u64;
            let max = if seed % 3 == 0 { 400 } else { 70 };
            for _ in 0..600 {
                tid += 1;
                match rnd(&mut s) % 10 {
                    0..=4 if g.len() < max => {
                        g.push_back(op(&mut s, tid));
                    }
                    5 if g.len() < max => {
                        g.push_front(op(&mut s, tid));
                    }
                    6 if g.len() < max => {
                        let at = (rnd(&mut s) % (g.len() as u64 + 1)) as usize;
                        g.insert(at, op(&mut s, tid));
                    }
                    _ if !g.is_empty() => {
                        let at = (rnd(&mut s) % g.len() as u64) as usize;
                        let before: Vec<((u64, u64), bool)> = (0..g.len())
                            .map(|p| (g.slot_at(p).key, g.blocked_at(p)))
                            .collect();
                        g.remove(at);
                        // exactly the ops blocked before the removal and not after it are freed, each once
                        let mut freed = std::mem::take(&mut g.freed);
                        freed.sort_unstable();
                        let mut want: Vec<(u64, u64)> = (0..g.len())
                            .filter(|&p| !g.blocked_at(p))
                            .map(|p| g.slot_at(p).key)
                            .filter(|k| before.iter().any(|(b, was)| b == k && *was))
                            .collect();
                        want.sort_unstable();
                        assert_eq!(freed, want, "seed {seed}, removed at {at}");
                    }
                    _ => {}
                }
                for _ in 0..4 {
                    tid += 1;
                    let r = op(&mut s, tid);
                    let scan = g.iter().any(|x| ordered(x, &r));
                    assert_eq!(
                        g.orders_before(&r.op),
                        scan,
                        "seed {seed}, gate {}",
                        g.len()
                    );
                    if g.len() <= RETRY_PROBES {
                        // the bypass decision is unchanged where the old rule applied
                        let old = !scan;
                        assert_eq!(!g.orders_before(&r.op), old);
                    }
                }
                assert_eq!(g.keys.len(), g.len());
                for p in 0..g.len() {
                    let key = (g[p].conn, g[p].tid);
                    assert_eq!(g.slot_at(p).key, key);
                    assert_eq!(g.position(key), Some(p));
                    let scan = (0..p).any(|j| ordered(&g[j], &g[p]));
                    // a PG op waits for every op ahead of it (the callers check that first)
                    if !g[p].op.oid.is_empty() {
                        assert_eq!(g.blocked_at(p), scan, "seed {seed}, position {p}");
                    }
                }
                let nonreads: usize = g.objs.values().map(|l| l.nonreads as usize).sum();
                assert_eq!(nonreads, g.iter().filter(|r| !pure_read(&r.op)).count());
            }
        }
    }

    #[test]
    fn batched_followers_keep_mixed_read_write_order_and_release_dependencies() {
        for seed in 1..=50 {
            let mut rng = seed;
            let mut g = Gate::default();
            for tid in 1..=7 {
                g.push_back(op(&mut rng, tid));
            }
            let batch: Vec<_> = (8..=135)
                .map(|tid| {
                    let mut r = op(&mut rng, tid);
                    r.op.oid = b"a".to_vec();
                    r.op.oloc.key.clear();
                    r.op.oloc.nspace.clear();
                    r
                })
                .collect();
            let marks = g.append_followers(batch);
            for (pos, &(key, blocked)) in (7..g.len()).zip(&marks) {
                assert_eq!(g.position(key), Some(pos));
                assert_eq!(blocked, (0..pos).any(|i| ordered(&g[i], &g[pos])));
            }
            while !g.is_empty() {
                let before: Vec<_> = (0..g.len())
                    .map(|p| (g.slot_at(p).key, g.blocked_at(p)))
                    .collect();
                g.remove(0).unwrap();
                let mut want: Vec<_> = (0..g.len())
                    .filter(|&p| !g.blocked_at(p))
                    .map(|p| g.slot_at(p).key)
                    .filter(|key| before.iter().any(|(k, blocked)| k == key && *blocked))
                    .collect();
                let mut freed = std::mem::take(&mut g.freed);
                want.sort_unstable();
                freed.sort_unstable();
                assert_eq!(freed, want);
            }
        }
    }

    #[test]
    fn resend_refresh_preserves_handles_and_payload_after_slot_reuse() {
        let mut g = Gate::default();
        let mut seed = 31;
        for tid in 1..=128 {
            g.push_back(op(&mut seed, tid));
        }
        for pos in [64, 0, 125, 32] {
            g.remove(pos).unwrap();
        }
        for tid in 129..=132 {
            g.insert(32, op(&mut seed, tid));
        }
        let order: Vec<_> = g.iter().map(|r| (r.conn, r.tid)).collect();
        for (pos, &key) in order.iter().enumerate() {
            let handle = g.keys[&key];
            let oid = g[pos].op.oid.clone();
            let opcode = g[pos].op.ops[0].op;
            let mut resend = op(&mut seed, key.1);
            resend.op.oid = b"must-not-replace-payload".to_vec();
            resend.op.retry_attempt = 3;
            resend.op.osdmap_epoch = 19;
            assert!(!g.push_front(resend));
            assert_eq!(g.keys[&key], handle);
            assert_eq!(g.position(key), Some(pos));
            assert_eq!(g[pos].op.oid, oid);
            assert_eq!(g[pos].op.ops[0].op, opcode);
            assert_eq!(g[pos].op.retry_attempt, 3);
            assert_eq!(g[pos].op.osdmap_epoch, 19);
        }
        let drained = g.take();
        assert!(g.is_empty() && g.keys.is_empty() && g.objs.is_empty());
        assert_eq!(
            drained.iter().map(|r| (r.conn, r.tid)).collect::<Vec<_>>(),
            order
        );
        g.replace(drained);
        assert_eq!(g.iter().map(|r| (r.conn, r.tid)).collect::<Vec<_>>(), order);
        for (pos, &key) in order.iter().enumerate() {
            assert_eq!(g.position(key), Some(pos));
        }
    }

    /// Count actual tree-node accesses in lookup, object ordering and removal,
    /// including a middle removal. Counter-only wake tests missed the old dense
    /// key scan and VecDeque shifts.
    #[test]
    fn named_lookup_and_removal_do_not_visit_unrelated_gate_entries() {
        for n in [512usize, 4096, 16384] {
            for shared in [false, true] {
                let mut g = Gate::default();
                let mut seed = 19;
                for tid in 0..n {
                    let mut r = op(&mut seed, tid as u64);
                    r.op.oid = if shared {
                        b"shared".to_vec()
                    } else {
                        tid.to_string().into_bytes()
                    };
                    r.op.oloc.key.clear();
                    r.op.oloc.nspace.clear();
                    g.push_back(r);
                }
                for pos in [n - 1, n / 2, 0] {
                    let key = g.slot_at(pos).key;
                    g.q.steps.set(0);
                    for obj in g.objs.values() {
                        obj.q.steps.set(0);
                    }
                    let mut hits = Vec::new();
                    g.positions(&[key], &mut hits);
                    assert_eq!(hits, vec![(pos, key)]);
                    let _ = g.blocked_at(pos);
                    g.remove(pos).unwrap();
                    assert_eq!(g.position(key), None);
                    let work =
                        g.q.steps.get() + g.objs.values().map(|o| o.q.steps.get()).sum::<usize>();
                    let log = usize::BITS - n.leading_zeros();
                    // A generous bound on accesses, not timing: both trees
                    // must remain logarithmic, even for one hot object.
                    assert!(
                        work <= 160 * log as usize,
                        "n={n} shared={shared} pos={pos}: {work} node accesses"
                    );
                }
            }
        }
    }

    /// The cause index under random inserts (shared and repeated tokens), removals and token drops: every op is on
    /// exactly the lists of its distinct tokens, at the slot it records, and no list is empty.
    #[test]
    fn cause_index_slots_stay_exact() {
        for seed in 1..=100u64 {
            let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut w = Waits::default();
            for _ in 0..2000 {
                let k = (1, rnd(&mut s) % 40);
                match rnd(&mut s) % 8 {
                    0..=3 => {
                        let n = 1 + (rnd(&mut s) % CAUSE_MAX as u64) as usize;
                        let toks: Vec<u64> = (0..n).map(|_| rnd(&mut s) % 6).collect();
                        w.insert(k, Cause::from_tokens(&toks, false));
                    }
                    4..=6 => w.remove(&k),
                    _ => w.drop_token(rnd(&mut s) % 6),
                }
                for (k, (c, at)) in &w.m {
                    for (i, t) in c.tokens().iter().enumerate() {
                        if c.tokens()[..i].contains(t) {
                            assert_eq!(at[i], u32::MAX);
                        } else {
                            assert_eq!(w.idx[t][at[i] as usize], *k, "seed {seed}");
                        }
                    }
                }
                for (t, v) in &w.idx {
                    assert!(!v.is_empty());
                    for k in v {
                        assert!(w.m[k].0.tokens().contains(t));
                    }
                    let mut d = v.clone();
                    d.sort_unstable();
                    d.dedup();
                    assert_eq!(d.len(), v.len(), "an op twice on one list");
                }
                let entries: usize = w.idx.values().map(Vec::len).sum();
                let distinct: usize =
                    w.m.values()
                        .map(|(c, _)| {
                            let t = c.tokens();
                            (0..t.len()).filter(|&i| !t[..i].contains(&t[i])).count()
                        })
                        .sum();
                assert_eq!(entries, distinct);
            }
        }
    }
}

#[cfg(test)]
mod read_session_lifetime_tests {
    use super::*;
    use std::{cell::Cell, rc::Rc};

    #[test]
    fn retry_hands_the_owner_on_and_dropping_the_scan_releases_it() {
        let released = Rc::new(Cell::new(0));
        let count = released.clone();
        let owner = Rc::new(crate::view::ReadSessionOwner::new(move || {
            count.set(count.get() + 1)
        }));
        let key = (9, 1);
        let mut scan = Scan::default();
        scan.insert(
            key,
            Refused {
                since: None,
                warned: 0,
                waiting: true,
                admission: false,
                wakes: 0,
                wake_at: 0,
                progressed: false,
                lease: 0,
                pgls: None,
                session: Some(owner),
                last: None,
                refusals: 0,
            },
        );
        let mut entry = scan.take(&key).unwrap();
        let running = Prev::of(Some(&entry));
        // A re-run keeps the same owner while its refused entry is temporarily absent.
        entry.session = running.session.clone();
        scan.insert(key, entry);
        drop(running);
        assert_eq!(released.get(), 0);
        // Engine/PG destruction without reset or teardown still drops its Scan.
        drop(scan);
        assert_eq!(released.get(), 1);
    }
}

#[cfg(test)]
mod counter_rows_tests {
    use super::*;

    /// Every field of [`Counters`] is in [`Counters::rows`]: the exhaustive struct literal below stops compiling when
    /// a field is added without its dump row (the counter dumps and `dump_pgs` would otherwise grow a counter nobody
    /// sees), and no two rows share a name.
    #[test]
    fn counters_rows_cover_every_field() {
        let c = Counters {
            dedup_promotes: 0,
            dedup_promote_bytes: 0,
            dedup_promote_ns: 0,
            dedup_master_reads: 0,
            dedup_master_read_bytes: 0,
            dedup_sources_linked: 0,
            ops: 0,
            reads: 0,
            writes: 0,
            fast_writes: 0,
            errors: 0,
            dups: 0,
            parked_gate: 0,
            backoffs: 0,
            parked_obj: 0,
            parked_repair: 0,
            pg_ops: 0,
            stale: 0,
            full_drops: 0,
            backoff_block_sent: 0,
            backoff_unblock_sent: 0,
            backoff_ack_rcvd: 0,
            backoff_ack_unknown: 0,
            backoff_covered_drop: 0,
            dropped_noreply: [0; DropReason::COUNT],
            trim_steps: 0,
            trim_errors: 0,
            trim_committed: 0,
            trim_clones_removed: 0,
            trim_purged_empty: 0,
            parked_scan: 0,
            obj_hits: 0,
            obj_misses: 0,
            copy_waits: 0,
            copy_discard_errors: 0,
            wake_probes: 0,
            wake_skips: 0,
            gate_scan_steps: 0,
            gate_visit_steps: 7,
            scan_wake_steps: 11,
            parked_retry_steps: 13,
            parked_transfer_holds: 17,
            classify_calls: 0,
            parked_probes: 0,
            wake_direct: 0,
            wake_all: 0,
            list_deferred: 0,
            gate_refused_notoken: 0,
            gate_refused_overflow: 0,
            gate_arrival_passes: 0,
            gate_arrival_probes: 0,
        };
        let rows = c.rows();
        assert_eq!(rows.len(), Counters::ROW_COUNT);
        for row in [
            ("gate_visit_steps", 7),
            ("scan_wake_steps", 11),
            ("parked_retry_steps", 13),
            ("parked_transfer_holds", 17),
        ] {
            assert!(rows.contains(&row), "missing counter value: {row:?}");
        }
        let mut names: Vec<&str> = rows.iter().map(|(n, _)| *n).collect();
        let n = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), n, "a dump name is used twice");
        for r in DropReason::ALL {
            assert!(
                names.contains(&r.counter_name()),
                "{}: no dump row",
                r.counter_name()
            );
            assert!(
                rows.iter().any(|(n, v)| *n == r.counter_name() && *v == 0),
                "{}: row has the wrong value",
                r.counter_name()
            );
        }
        // a set reason shows in its own row, no other row moves
        let reason = DropReason::StaleEpoch;
        let c = Counters {
            dropped_noreply: {
                let mut d = [0; DropReason::COUNT];
                d[reason.index()] = 7;
                d
            },
            ..Counters::default()
        };
        let hits: Vec<&str> = c
            .rows()
            .into_iter()
            .filter(|(_, v)| *v != 0)
            .map(|(n, _)| n)
            .collect();
        assert_eq!(hits, vec![reason.counter_name()]);
    }
}
